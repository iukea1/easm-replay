"""Migrations against real PostgreSQL: new databases, upgrades with data, and refusals that change nothing."""
import shutil
import tempfile
import threading
import unittest
import uuid
from pathlib import Path

import support
from easm import inventory, migrate

ALL = [path.name for path in sorted(migrate.DIRECTORY.glob("*.sql"))]


@support.needs_postgres
class Migrate(unittest.TestCase):
    def setUp(self):
        import psycopg
        from psycopg.conninfo import make_conninfo

        name = f"easm_test_{uuid.uuid4().hex[:12]}"
        self.dsn = make_conninfo(support.ADMIN, dbname=name)
        with psycopg.connect(support.ADMIN, autocommit=True) as conn:
            conn.execute(f"CREATE DATABASE {name}")
        self.addCleanup(self.drop, name)
        self.conn = self.connect()

    def drop(self, name):
        import psycopg

        with psycopg.connect(support.ADMIN, autocommit=True) as conn:
            conn.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")

    def connect(self):
        import psycopg

        conn = psycopg.connect(self.dsn, autocommit=True)
        self.addCleanup(conn.close)
        return conn

    def one(self, query, *args):
        return self.conn.execute(query, args).fetchone()[0]

    def folder(self):
        """A copy of the migrations that a test may change."""
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        for name in ALL:
            shutil.copy(migrate.DIRECTORY / name, temporary.name)
        return Path(temporary.name)

    def as_first_release(self, tenant="acme"):
        """What the first release left behind: 001.sql run by the postgres container, no record of it, and data."""
        self.conn.execute((migrate.DIRECTORY / "001.sql").read_text())
        self.conn.execute("INSERT INTO tenants VALUES(%s,NULL)", (tenant,))
        self.conn.execute("INSERT INTO pipeline_versions VALUES('1.1.0','{}')")
        self.conn.execute(
            "INSERT INTO evidence_objects(tenant,object_key,sha256,record_count) VALUES(%s,%s,'00',3)",
            (tenant, f"tenants/{tenant}/runs/1/events/000001.jsonl.gz"),
        )
        p = self.one(
            "INSERT INTO projections(tenant,pipeline,status,watermark) VALUES(%s,'1.1.0','active',1) RETURNING id",
            tenant,
        )
        self.conn.execute(
            "INSERT INTO assets VALUES(%s,%s,'a1','domain','example.test','2026-10-01Z','2026-11-01Z')", (tenant, p)
        )
        self.conn.execute(
            "INSERT INTO ownership_decisions(tenant,asset_id,label,actor,reason) VALUES(%s,'a1','owned','sam','ours')",
            (tenant,),
        )
        self.conn.execute("UPDATE tenants SET active_projection=%s WHERE id=%s", (p, tenant))
        self.conn.execute("RESET search_path")
        return p

    def test_fresh_database(self):
        self.assertEqual(migrate.migrate(self.conn), ALL)
        self.assertEqual(self.one("SELECT count(*) FROM easm.schema_migrations"), len(ALL))
        self.assertIsNotNone(self.one("SELECT to_regclass('easm.memberships')"))

    def test_every_table_with_a_tenant_has_row_level_security(self):
        migrate.migrate(self.conn)
        open_tables = self.conn.execute(
            "SELECT c.relname FROM pg_class c JOIN pg_attribute a ON a.attrelid=c.oid AND a.attname='tenant' "
            "WHERE c.relnamespace='easm'::regnamespace AND c.relkind='r' AND NOT c.relrowsecurity").fetchall()
        self.assertEqual(open_tables, [])
        # Functions that ignore it are for the worker alone.
        self.assertEqual(self.conn.execute(
            "SELECT p.proname, r.rolname FROM pg_proc p CROSS JOIN pg_roles r WHERE p.prosecdef AND "
            "p.pronamespace='easm'::regnamespace AND r.rolname IN ('easm_app','easm_auth') "
            "AND has_function_privilege(r.oid, p.oid, 'EXECUTE')").fetchall(), [])

    def test_foreign_key_checks_use_the_primary_key_without_statistics(self):
        """Otherwise each one reads the whole projection, and the first large scan of a new installation never ends."""
        migrate.migrate(self.conn)
        self.conn.execute("SET search_path=easm,public")
        self.conn.execute("SET enable_seqscan=off")

        def plan(query):
            return "\n".join(row[0] for row in self.conn.execute(f"EXPLAIN {query}"))

        for table, key in (("assets", "id"), ("observations", "id"), ("asset_edges", "src relation dst")):
            columns = " AND ".join(f"{name}='x'" for name in key.split())
            with self.subTest(table=table):  # what PostgreSQL itself asks
                shown = plan(f"SELECT 1 FROM ONLY {table} x WHERE tenant='t' AND projection=1 AND {columns} FOR KEY SHARE")
                self.assertIn(f"using {table}_pkey", shown)
        # The lists still find their own indexes.
        for index, query in (("assets_key", "assets a WHERE a.{} AND a.projection=1 ORDER BY a.kind, a.canonical_key"),
                             ("edge_reverse", "asset_edges e WHERE e.{} AND e.projection=1 AND e.dst='x'")):
            with self.subTest(index=index):
                self.assertIn(f"using {index}", plan("SELECT 1 FROM " + query.format(inventory.BY_KEY.replace("%s", "'t'"))))

    def test_running_again_changes_nothing(self):
        migrate.migrate(self.conn)
        before = self.conn.execute("SELECT * FROM easm.schema_migrations ORDER BY name").fetchall()
        self.assertEqual(migrate.migrate(self.conn), [])
        self.assertEqual(self.conn.execute("SELECT * FROM easm.schema_migrations ORDER BY name").fetchall(), before)

    def test_database_of_the_first_release_keeps_its_data(self):
        p = self.as_first_release()
        self.assertEqual(migrate.migrate(self.conn), ALL)
        self.assertEqual(
            self.conn.execute("SELECT id, name, active_projection FROM easm.tenants").fetchall(), [("acme", "acme", p)]
        )
        self.assertEqual(self.one("SELECT canonical_key FROM easm.assets"), "example.test")
        self.assertEqual(self.one("SELECT label FROM easm.ownership_decisions"), "owned")
        self.assertEqual(self.conn.execute("SELECT kind, run FROM easm.evidence_objects").fetchall(), [("events", None)])
        self.assertEqual(self.one("SELECT max_intensity FROM easm.tenants"), "standard")

    def test_tenant_that_the_new_rules_refuse_leaves_the_database_as_it_was(self):
        import psycopg

        self.as_first_release("Acme_Corp")
        with self.assertRaisesRegex(psycopg.errors.CheckViolation, "tenants_id_form"):
            migrate.migrate(self.conn)
        self.assertIsNone(self.one("SELECT to_regclass('easm.schema_migrations')"))
        self.assertIsNone(self.one("SELECT to_regclass('easm.users')"))
        self.assertEqual(self.one("SELECT id FROM easm.tenants"), "Acme_Corp")

    def test_changed_file_is_refused(self):
        folder = self.folder()
        migrate.migrate(self.conn, folder)
        with (folder / "001.sql").open("a") as file:
            file.write("\nCREATE TABLE easm.sneaked_in(id int);\n")
        (folder / "999_next.sql").write_text("CREATE TABLE easm.next(id int);")
        with self.assertRaisesRegex(ValueError, "001.sql was changed"):
            migrate.migrate(self.conn, folder)
        self.assertIsNone(self.one("SELECT to_regclass('easm.sneaked_in')"))
        self.assertIsNone(self.one("SELECT to_regclass('easm.next')"))

    def test_broken_migration_applies_nothing_at_all(self):
        import psycopg

        folder = self.folder()
        (folder / "998_fine.sql").write_text("CREATE TABLE easm.fine(id int);")
        (folder / "999_broken.sql").write_text("CREATE TABLE easm.half(id int); SELECT no_such_function();")
        with self.assertRaises(psycopg.errors.UndefinedFunction):
            migrate.migrate(self.conn, folder)
        self.assertIsNone(self.one("SELECT to_regnamespace('easm')"))
        (folder / "999_broken.sql").unlink()
        self.assertEqual(migrate.migrate(self.conn, folder), [*ALL, "998_fine.sql"])

    def test_empty_folder_is_refused(self):
        with tempfile.TemporaryDirectory() as empty, self.assertRaisesRegex(ValueError, "EASM_MIGRATIONS"):
            migrate.migrate(self.conn, empty)

    def test_concurrent_runs_apply_each_file_once(self):
        connections = [self.connect() for _ in range(4)]
        start, results = threading.Barrier(len(connections)), []

        def run(conn):
            start.wait()
            try:
                results.append(migrate.migrate(conn))
            except Exception as exc:
                results.append(exc)

        threads = [threading.Thread(target=run, args=(conn,)) for conn in connections]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        self.assertCountEqual(results, [ALL, [], [], []])

    def test_passwords_are_only_for_the_restricted_roles(self):
        with self.assertRaisesRegex(ValueError, "unknown role"):
            migrate.set_passwords(self.conn, {"postgres": "x"})


if __name__ == "__main__":
    unittest.main()
