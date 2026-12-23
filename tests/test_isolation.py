"""Attacks on tenant isolation, with the two database roles the service has.

The tables come from the catalogue, not from a list: a table that a later migration adds fails here until it
has row-level security and rows to attack, or is named in SHARED on purpose.
"""
import logging
import secrets
import tempfile
import threading
import unittest
import uuid
from unittest import mock

import support
from easm import db, inventory, replay
from easm.evidence import LocalEvidence, digest, encode
from easm.pipeline import asset_id

# Tables that belong to no tenant. Think before adding one: every tenant's service can reach it.
SHARED = {"pipeline_versions", "schema_migrations", "users", "sessions", "login_attempts"}
ROLES = ("app", "auth")
ALL = {"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}
ADD, KEEP = {"SELECT", "INSERT"}, {"SELECT", "INSERT", "UPDATE"}
# {table: {privilege or (privilege, column)}}. Everything else must be refused.
GRANTS = {
    "easm_app": {
        "tenants": {"SELECT", ("UPDATE", "active_projection")},
        **dict.fromkeys(
            ("pipeline_versions", "evidence_objects", "observations", "edge_evidence", "quarantine",
             "ownership_decisions", "audit_log"), ADD),
        **dict.fromkeys(("projections", "replay_runs", "assets", "asset_edges"), KEEP),
    },
    "easm_auth": {
        "tenants": {("SELECT", "id"), ("SELECT", "name")},
        "users": ADD | {("UPDATE", "name"), ("UPDATE", "password_hash")},
        "audit_log": ADD,
        **dict.fromkeys(("sessions", "memberships"), KEEP | {"DELETE"}),
        "login_attempts": ADD | {"DELETE"},
        "invitations": ADD | {("UPDATE", "accepted_at"), ("UPDATE", "revoked_at")},
    },
}
EVENTS = [
    {"type": "DNS_RESOLUTION", "data": {"name": "example.test", "ip": "192.0.2.1"}, "timestamp": 0},
    {"type": "OPEN_TCP_PORT", "data": "example.test:443", "timestamp": 0},
]
ONLY = {"type": "DNS_NAME", "timestamp": 0}


@support.needs_postgres
class Isolation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg

        cls.pg = psycopg
        cls.dsn = support.database()
        cls.admin = psycopg.connect(cls.dsn["admin"], autocommit=True)
        cls.addClassCleanup(cls.admin.close)
        cls.admin.execute("SET search_path=easm,public")
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.store = LocalEvidence(directory.name)
        cls.a, cls.b = support.new_tenant("a"), support.new_tenant("b")
        cls.projection, cls.evidence, cls.user, cls.token = {}, {}, {}, {}
        for t in (cls.a, cls.b):
            cls.populate(t)
        cls.pools = {}
        for role in ROLES:
            # One connection each, so that every scope meets what the one before it left behind.
            cls.pools[role] = pool = db.pool(cls.dsn[role], min_size=1, max_size=1)
            pool.open()
            cls.addClassCleanup(pool.close)
        cls.tables = {
            name: (kind, rls, columns)
            for name, kind, rls, columns in cls.admin.execute(
                "SELECT c.relname, c.relkind::text, c.relrowsecurity, array_agg(a.attname::text ORDER BY a.attnum) "
                "FROM pg_class c JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped "
                "WHERE c.relnamespace='easm'::regnamespace AND c.relkind IN ('r','p','v','m','f') GROUP BY c.oid"
            )
        }
        cls.owned = {name: "id" if name == "tenants" else "tenant" for name in cls.tables if name not in SHARED}

    @classmethod
    def populate(cls, t):
        """At least one row for the tenant in every table that has a tenant."""
        with db.connect(cls.dsn["app"], t) as conn:
            key, data = f"tenants/{t}/1.gz", encode([*EVENTS, {**ONLY, "data": f"only-{t}.test"}])
            cls.evidence[t] = replay.register(conn, t, key, cls.store.put(key, data), digest(data), 3)
            cls.projection[t] = p = replay.start(conn, t)
            replay.run(conn, cls.store, t, p)
            replay.promote(conn, t, p, allow_quarantine=True)
            inventory.decide(conn, t, asset_id(("domain", f"only-{t}.test")), "owned", "ours", uuid.uuid4(), "ann")
        cls.user[t] = cls.admin.execute(
            "INSERT INTO users(email, password_hash) VALUES(%s,'x') RETURNING id", (f"{t}@example.test",)
        ).fetchone()[0]
        cls.admin.execute("INSERT INTO memberships(tenant, user_id, role) VALUES(%s,%s,'owner')", (t, cls.user[t]))
        cls.token[t] = secrets.token_bytes(32)
        cls.admin.execute(
            "INSERT INTO invitations(tenant, email, role, token_hash, invited_by, expires_at) "
            "VALUES(%s,'new@example.test','viewer',%s,'operator',now()+interval '1 day')", (t, cls.token[t]))

    def scope(self, role, tenant=None, **settings):
        return db.scope(self.pools[role], tenant=tenant, **settings)

    def may(self, role, table, privilege):
        """The columns this role may use the privilege on."""
        return [c for c in self.tables[table][2] if self.admin.execute(
            "SELECT has_column_privilege(%s, %s::regclass, %s, %s)",
            (f"easm_{role}", table, c, privilege)).fetchone()[0]]

    def readable(self):
        """(role, table, its tenant column) for all a role may read."""
        for role in ROLES:
            for table, column in self.owned.items():
                if column in self.may(role, table, "SELECT"):
                    yield role, table, column

    def refused(self, error, scope, query, params=(), message=""):
        with self.assertRaisesRegex(error, message), scope as conn:
            conn.execute(query, params)

    def snapshot(self, t):
        return {table: self.admin.execute(
            f"SELECT to_jsonb(x) FROM {table} x WHERE {column}=%s ORDER BY to_jsonb(x)::text", (t,)).fetchall()
            for table, column in self.owned.items()}

    # The catalogue

    def test_every_table_is_isolated_or_shared_on_purpose(self):
        self.assertGreaterEqual(len(self.owned), 13)
        for table in self.owned:
            with self.subTest(table=table):
                kind, rls, columns = self.tables[table]
                self.assertEqual(kind, "r", "a view reads as its owner, whom row-level security does not bind")
                self.assertTrue(rls, "row-level security is off")
                self.assertIn(self.owned[table], columns)
        for table in SHARED:
            with self.subTest(table=table):
                self.assertNotIn("tenant", self.tables[table][2])

    def test_every_table_with_a_tenant_has_rows_to_attack(self):
        for t in (self.a, self.b):
            for table, rows in self.snapshot(t).items():
                with self.subTest(table=table):
                    self.assertTrue(rows, "add a row in populate()")

    def test_roles_have_exactly_the_intended_grants(self):
        for role, expected in GRANTS.items():
            for table, (_, _, columns) in self.tables.items():
                found = set()
                for privilege in ALL:
                    if self.admin.execute("SELECT has_table_privilege(%s,%s::regclass,%s)",
                                          (role, table, privilege)).fetchone()[0]:
                        found.add(privilege)
                    elif privilege in ("SELECT", "INSERT", "UPDATE", "REFERENCES"):
                        found |= {(privilege, c) for c in columns if self.admin.execute(
                            "SELECT has_column_privilege(%s,%s::regclass,%s,%s)",
                            (role, table, c, privilege)).fetchone()[0]}
                with self.subTest(role=role, table=table):
                    self.assertEqual(found, expected.get(table, set()))
            with self.subTest(role=role):
                self.assertEqual(self.admin.execute(
                    "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication, "
                    "has_schema_privilege(rolname,'easm','CREATE'), "
                    "EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid) FROM pg_roles r WHERE rolname=%s",
                    (role,)).fetchone(), (False,) * 7)

    def test_no_function_runs_as_the_owner(self):
        self.assertEqual(self.admin.execute(
            "SELECT proname FROM pg_proc WHERE pronamespace='easm'::regnamespace AND prosecdef").fetchall(), [])

    # Reading

    def test_nothing_is_visible_without_a_setting(self):
        for role, table, column in self.readable():
            with self.subTest(role=role, table=table), self.scope(role) as conn:
                self.assertEqual(conn.execute(f"SELECT count({column}) FROM {table}").fetchone(), (0,))
            with self.subTest(role=role, table=table, raw=True), self.pg.connect(self.dsn[role]) as conn:
                self.assertEqual(conn.execute(f"SELECT count({column}) FROM easm.{table}").fetchone(), (0,))

    def test_a_scope_sees_its_own_tenant_only(self):
        seen = set()
        for role, table, column in self.readable():
            with self.subTest(role=role, table=table), self.scope(role, self.a) as conn:
                self.assertEqual(conn.execute(f"SELECT DISTINCT {column} FROM {table}").fetchall(), [(self.a,)])
                self.assertEqual(
                    conn.execute(f"SELECT count({column}) FROM {table} WHERE {column}=%s", (self.b,)).fetchone(), (0,))
            seen.add(table)
        self.assertEqual(seen, set(self.owned))

    def test_a_person_sees_only_their_own_memberships(self):
        with self.scope("auth", user=self.user[self.a]) as conn:
            self.assertEqual(conn.execute("SELECT tenant FROM memberships").fetchall(), [(self.a,)])
            for table in ("invitations", "audit_log"):
                self.assertEqual(conn.execute(f"SELECT count(*) FROM {table}").fetchone(), (0,))

    def test_an_invitation_shows_only_itself(self):
        with self.scope("auth", invitation=self.token[self.a]) as conn:
            self.assertEqual(conn.execute("SELECT tenant FROM invitations").fetchall(), [(self.a,)])
            self.assertEqual(conn.execute("SELECT count(*) FROM memberships").fetchone(), (0,))

    def test_the_api_functions_show_nothing_of_another_tenant(self):
        a, b, p = self.a, self.b, self.projection[self.b]
        only = asset_id(("domain", f"only-{b}.test"))
        with self.scope("app", a) as conn:
            for t in (a, b):  # with the right name, and with the name of the tenant under attack
                self.assertFalse(inventory.exists(conn, t, p))
                for work in (lambda: inventory.assets(conn, t, projection=p), lambda: inventory.quarantine(conn, t, p),
                             lambda: replay.compare(conn, t, p), lambda: inventory.asset(conn, t, only, projection=p),
                             lambda: inventory.decide(conn, t, only, "owned", "mine now", uuid.uuid4(), "mallory")):
                    with self.assertRaises(LookupError):
                        work()
                with self.assertRaises(ValueError):
                    replay.promote(conn, t, p)
            self.assertIsNone(inventory.asset(conn, a, only))
            self.assertEqual(inventory.projections(conn, b), [])
            self.assertEqual(inventory.audit_entries(conn, b)["entries"], [])
            with self.assertRaises(LookupError):
                inventory.assets(conn, b)

    # Writing

    def test_nothing_of_another_tenant_can_be_written(self):
        before = self.snapshot(self.b)
        for role in ROLES:
            for table, column in self.owned.items():
                columns = ", ".join(self.tables[table][2])
                row = self.admin.execute(
                    f"SELECT to_jsonb(x)::text FROM {table} x WHERE {column}=%s LIMIT 1", (self.b,)).fetchone()[0]
                insert = (f"INSERT INTO {table}({columns}) OVERRIDING SYSTEM VALUE "
                          f"SELECT {columns} FROM jsonb_populate_record(NULL::{table}, %s::jsonb)")
                denied, name = self.pg.errors.InsufficientPrivilege, {"role": role, "table": table}
                for tenant in (self.a, None):
                    with self.subTest(**name, does="insert", scope=tenant):
                        allowed = len(self.may(role, table, "INSERT")) == len(self.tables[table][2])
                        self.refused(denied, self.scope(role, tenant), insert, (row,),
                                     "row-level security" if allowed else "permission denied")
                if allowed:  # the same statement works for the tenant itself, up to the row that is there already
                    with self.subTest(**name, does="insert, as its own tenant"):
                        self.refused(self.pg.errors.UniqueViolation, self.scope(role, self.b), insert, (row,))
                with self.subTest(**name, does="update"):
                    changeable = self.may(role, table, "UPDATE")
                    if changeable:
                        update = f"UPDATE {table} SET {changeable[0]}={changeable[0]}"
                        for tenant in (self.a, None):
                            with self.scope(role, tenant) as conn:
                                self.assertEqual(conn.execute(f"{update} WHERE {column}=%s", (self.b,)).rowcount, 0)
                    else:
                        self.refused(denied, self.scope(role, self.a), f"UPDATE {table} SET {column}={column}")
                if column in changeable:
                    with self.subTest(**name, does="give away"):
                        self.refused(denied, self.scope(role, self.a), f"UPDATE {table} SET {column}=%s", (self.b,),
                                     "row-level security")
                with self.subTest(**name, does="delete"):
                    if self.admin.execute("SELECT has_table_privilege(%s,%s::regclass,'DELETE')",
                                          (f"easm_{role}", table)).fetchone()[0]:
                        for tenant in (self.a, None):
                            with self.scope(role, tenant) as conn:
                                self.assertEqual(
                                    conn.execute(f"DELETE FROM {table} WHERE {column}=%s", (self.b,)).rowcount, 0)
                    else:
                        self.refused(denied, self.scope(role, self.a), f"DELETE FROM {table}")
                with self.subTest(**name, does="truncate"):
                    self.refused(denied, self.scope(role, self.a), f"TRUNCATE {table} CASCADE")
        self.assertEqual(self.snapshot(self.b), before)

    def test_rows_cannot_refer_to_another_tenant(self):
        a, pa, pb = self.a, self.projection[self.a], self.projection[self.b]
        own, foreign = asset_id(("domain", f"only-{a}.test")), asset_id(("domain", f"only-{self.b}.test"))
        observation = self.admin.execute("SELECT id FROM observations WHERE tenant=%s LIMIT 1", (self.b,)).fetchone()[0]
        edge = self.admin.execute("SELECT src, relation, dst FROM asset_edges WHERE tenant=%s", (a,)).fetchone()
        observe = "INSERT INTO observations VALUES(%s,%s,'x',%s,1,now(),'{}')"
        link = "INSERT INTO asset_edges VALUES(%s,%s,%s,'x',%s,now(),now())"
        attacks = {
            "observation of its evidence": (observe, (a, pa, self.evidence[self.b])),
            "observation in its projection": (observe, (a, pb, self.evidence[a])),
            "quarantine of its evidence": (
                "INSERT INTO quarantine VALUES(%s,%s,%s,1,'x')", (a, pa, self.evidence[self.b])),
            "asset in its projection": ("INSERT INTO assets VALUES(%s,%s,'x','x','x',now(),now())", (a, pb)),
            "edge to its asset": (link, (a, pa, own, foreign)),
            "edge from its asset": (link, (a, pa, foreign, own)),
            "edge in its projection": (link, (a, pb, own, own)),
            "edge evidence": ("INSERT INTO edge_evidence VALUES(%s,%s,%s,%s,%s,%s)", (a, pa, *edge, observation)),
            "replay run": ("INSERT INTO replay_runs(tenant, projection) VALUES(%s,%s)", (a, pb)),
            "active projection": ("UPDATE tenants SET active_projection=%s WHERE id=%s", (pb, a)),
        }
        for name, (query, params) in attacks.items():
            with self.subTest(name):
                self.refused(self.pg.errors.ForeignKeyViolation, self.scope("app", a), query, params)
        with self.assertRaises(self.pg.errors.CheckViolation), self.scope("app", a) as conn:
            conn.execute("INSERT INTO evidence_objects(tenant, object_key, sha256, record_count) VALUES(%s,%s,'x',1)",
                         (a, f"tenants/{a}/../{self.b}/1.gz"))

    def test_history_cannot_be_rewritten(self):
        for role in ROLES:
            for table in ("evidence_objects", "observations", "edge_evidence", "ownership_decisions", "audit_log"):
                for query in (f"UPDATE {table} SET tenant=tenant", f"DELETE FROM {table}"):
                    with self.subTest(role=role, query=query):
                        self.refused(self.pg.errors.InsufficientPrivilege, self.scope(role, self.a), query,
                                     message="permission denied")

    def test_the_inventory_role_cannot_write_an_audit_row_without_a_tenant(self):
        self.refused(self.pg.errors.InsufficientPrivilege, self.scope("app", self.a),
                     "INSERT INTO audit_log(actor, action) VALUES('x','login')", message="row-level security")

    # Connections

    def test_settings_end_with_the_scope(self):
        def fail(conn):
            raise KeyError("a bug")

        def swallow(conn):
            with self.assertRaises(self.pg.errors.UndefinedTable):
                conn.execute("SELECT * FROM nope")

        endings = {"normally": lambda conn: None, "with an exception": fail, "with a swallowed error": swallow,
                   "with a failed statement": lambda conn: conn.execute("SELECT * FROM nope")}
        for role in ROLES:
            table = {"app": "assets", "auth": "memberships"}[role]
            for name, end in endings.items():
                with self.subTest(role=role, ends=name):
                    try:
                        with self.scope(role, self.a, user=self.user[self.a], invitation=self.token[self.a]) as conn:
                            pid = conn.info.backend_pid
                            self.assertNotEqual(conn.execute(f"SELECT count(*) FROM {table}").fetchone(), (0,))
                            end(conn)
                    except (KeyError, self.pg.errors.UndefinedTable):
                        pass
                    with self.pools[role].connection() as conn:
                        self.assertEqual(conn.info.backend_pid, pid, "the pool replaced the connection")
                        left = [conn.execute("SELECT current_setting(%s, true)", (f"easm.{s}",)).fetchone()[0]
                                for s in db.SETTINGS]
                        self.assertFalse(any(left), left)
                        self.assertEqual(conn.execute(f"SELECT count(*) FROM {table}").fetchone(), (0,))

    def test_a_scope_ignores_settings_left_on_the_connection(self):
        with self.pools["auth"].connection() as conn:
            for name, value in (("tenant", self.b), ("user", str(self.user[self.b])),
                                ("invitation", self.token[self.b].hex())):
                conn.execute("SELECT set_config(%s,%s,false)", (f"easm.{name}", value))
        try:
            with self.scope("auth") as conn:
                for table in ("memberships", "invitations", "audit_log"):
                    self.assertEqual(conn.execute(f"SELECT count(*) FROM {table}").fetchone(), (0,))
        finally:
            with self.pools["auth"].connection() as conn:
                conn.execute("RESET ALL")
                conn.execute("SET search_path=easm,public")

    def test_scopes_at_the_same_time_stay_apart(self):
        found, wrong = [], []

        def work(t):
            for _ in range(25):
                with db.scope(pool, tenant=t) as conn:
                    rows = conn.execute("SELECT DISTINCT tenant FROM assets").fetchall()
                (found if rows == [(t,)] else wrong).append(t)

        with db.pool(self.dsn["app"], min_size=2, max_size=2) as pool:
            threads = [threading.Thread(target=work, args=(t,)) for t in (self.a, self.b) * 3]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        self.assertEqual((len(found), wrong), (150, []))

    def test_a_tenant_must_be_named_properly(self):
        for bad in ("", "A", "a/b", f"{self.a}\n", f"{self.a}' OR ''='", 1):
            with self.subTest(tenant=bad), self.assertRaises(ValueError), self.scope("app", bad):
                self.fail("a scope was opened")
            with self.subTest(tenant=bad, how="connect"), self.assertRaises(ValueError):
                db.connect(self.dsn["app"], bad)
        with self.assertRaisesRegex(ValueError, "easm-admin tenant create"):
            db.connect(self.dsn["app"], "nobody")

    def test_users_who_can_bypass_the_isolation_are_refused(self):
        from psycopg.conninfo import make_conninfo
        from psycopg_pool import PoolTimeout

        owner = self.admin.execute("SELECT current_user").fetchone()[0]
        dsns, word = {"superuser and owner": self.dsn["admin"]}, secrets.token_hex(16)
        for name, options in (("bypassrls", "BYPASSRLS"), ("member of the owner", f'IN ROLE "{owner}"')):
            role = f"easm_test_{secrets.token_hex(6)}"
            self.admin.execute(f"CREATE ROLE {role} LOGIN PASSWORD '{word}' {options}")
            self.addCleanup(self.admin.execute, f"DROP ROLE {role}")
            dsns[name] = make_conninfo(self.dsn["admin"], user=role, password=word)
            self.admin.execute(f"GRANT USAGE ON SCHEMA easm TO {role}")
            self.addCleanup(self.admin.execute, f"REVOKE USAGE ON SCHEMA easm FROM {role}")
        for name, dsn in dsns.items():
            with self.subTest(name, how="connect"), self.assertRaisesRegex(db.Misconfigured, "bypass tenant isolation"):
                db.connect(dsn, self.a)
            # The pool gives the reason in its log only, and to the caller just that it has no connection.
            with self.subTest(name, how="pool"), mock.patch.object(logging.getLogger("psycopg.pool"), "disabled", True):
                with self.assertRaises((PoolTimeout, db.Misconfigured)):
                    with db.pool(dsn, timeout=0.5) as pool, db.scope(pool, tenant=self.a):
                        self.fail("the pool gave out the connection")

    # Replay

    def test_replay_cannot_process_another_tenants_evidence(self):
        a, b = self.a, self.b
        before = self.snapshot(b)
        with db.connect(self.dsn["app"], a) as conn:
            for t in (a, b):
                with self.subTest(names=t), self.assertRaisesRegex(ValueError, "invalid projection"):
                    replay.run(conn, self.store, t, self.projection[b], catch_up=True)
            for work in (lambda: replay.start(conn, b),
                         lambda: replay.register(conn, b, f"tenants/{b}/2.gz", None, "x", 1)):
                with self.assertRaisesRegex(ValueError, "no tenant"):
                    work()
        self.assertEqual(self.snapshot(b), before)

    def test_replay_does_not_follow_a_link_to_another_tenants_evidence(self):
        a, b = support.new_tenant("link"), self.b
        key, secret = f"tenants/{a}/1.gz", self.store.read(f"tenants/{b}/1.gz")
        link = self.store.root / key
        link.parent.mkdir(parents=True)
        link.symlink_to(self.store.root / f"tenants/{b}/1.gz")
        with db.connect(self.dsn["app"], a) as conn:
            replay.register(conn, a, key, None, digest(secret), 3)
            p = replay.start(conn, a)
            with self.assertRaisesRegex(ValueError, "evidence key"):
                replay.run(conn, self.store, a, p)
            self.assertEqual(set(replay.summary(conn, a, p).values()), {0})


if __name__ == "__main__":
    unittest.main()
