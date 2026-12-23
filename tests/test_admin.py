"""`easm-admin`: what the operator gets to see, and what is refused."""
import contextlib
import io
import os
import sys
import tempfile
import types
import unittest
import uuid
from unittest import mock

import support
from easm import accounts, admin


def run(*args, **env):
    """(exit code, stdout, stderr) of a command. Only the variables given here are set."""
    clean = {k: v for k, v in os.environ.items() if not k.startswith("EASM_") and k != "DATABASE_URL"}
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.dict(os.environ, {**clean, **env}, clear=True):
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = admin.main(list(args))
    return code, out.getvalue(), err.getvalue()


class WithoutDatabase(unittest.TestCase):
    def refused(self, result, *, says):
        code, out, err = result
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(err.count("\n"), 1, err)
        self.assertIn(says, err)

    def test_connection_string_is_required(self):
        self.refused(run("tenant", "list"), says="EASM_ADMIN_DATABASE_URL")

    def test_broken_connection_string_is_not_repeated(self):
        code, out, err = run("tenant", "list", EASM_ADMIN_DATABASE_URL="host=x password='half'hunter2 and more")
        self.refused((code, out, err), says="not a valid connection string")
        self.assertNotIn("hunter2", err)

    def test_secret_key_needs_no_database(self):
        from cryptography.fernet import Fernet

        keys = {run("secret-key")[1].strip() for _ in range(2)}
        self.assertEqual(len(keys), 2)
        for key in keys:
            Fernet(key)

    def test_missing_web_extra_is_one_line(self):
        with mock.patch.dict(sys.modules, {"easm.accounts": None}):
            self.refused(run("invite", "acme", "sam@example.test"), says="easm-replay[web]")

    def test_unreachable_server_is_one_line(self):
        dsn = "host=127.0.0.1 port=1 user=easm password=hunter2 dbname=easm"
        code, out, err = run("tenant", "list", EASM_ADMIN_DATABASE_URL=dsn)
        self.refused((code, out, err), says="connection")
        self.assertNotIn("hunter2", err)


@support.needs_postgres
class Admin(unittest.TestCase):
    def setUp(self):
        import psycopg

        self.dsn = support.database()["admin"]
        self.conn = psycopg.connect(self.dsn, autocommit=True, options="-c search_path=easm,public")
        self.addCleanup(self.conn.close)
        self.tenant = f"adm-{uuid.uuid4().hex[:12]}"
        self.email = f"{self.tenant}@example.test"

    def run_(self, *args, **env):
        return run(*args, EASM_ADMIN_DATABASE_URL=self.dsn, **env)

    def ok(self, *args, **env):
        code, out, err = self.run_(*args, **env)
        self.assertEqual(code, 0, err)
        return out

    def refused(self, *args, says):
        code, out, err = self.run_(*args)
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(err.count("\n"), 1, err)
        self.assertRegex(err, says)

    def one(self, query, *args):
        row = self.conn.execute(query, args).fetchone()
        return row and row[0]

    def join(self):
        """A person who accepted the invitation to be the owner of self.tenant. Returns the session token."""
        from easm import db

        self.ok("tenant", "create", self.tenant)
        token = self.ok("invite", self.tenant, self.email).strip().rpartition("/")[2]
        with db.pool(support.database()["auth"], max_size=1) as pool:
            return accounts.Accounts(pool).accept(token, name="Sam", password="correct horse battery")[1]

    def sessions(self):
        return self.one("SELECT count(*) FROM sessions JOIN users u ON u.id=user_id WHERE email=%s", self.email)

    def test_migrate_twice(self):
        self.assertEqual(self.ok("migrate"), "already up to date\n")

    def test_migrate_sets_only_the_passwords_it_is_given(self):
        with mock.patch.object(admin.migrations, "set_passwords") as set_passwords:
            self.ok("migrate")
            self.assertEqual(set_passwords.call_args.args[1], {})
            out = self.ok("migrate", EASM_APP_PASSWORD="hunter2", EASM_AUTH_PASSWORD="")
            self.assertEqual(set_passwords.call_args.args[1], {"easm_app": "hunter2"})
        self.assertIn("easm_app", out)
        self.assertNotIn("hunter2", out)

    def test_create_tenant(self):
        self.ok("tenant", "create", self.tenant, "--name", "Acme Corp")
        self.assertEqual(self.one("SELECT name FROM tenants WHERE id=%s", self.tenant), "Acme Corp")
        self.assertEqual(self.one("SELECT actor || ' ' || action FROM audit_log WHERE tenant=%s", self.tenant),
                         "operator tenant_created")
        self.assertRegex(self.ok("tenant", "list"), rf"(?m)^{self.tenant} +Acme Corp +0 +- ")

    def test_existing_tenant(self):
        self.ok("tenant", "create", self.tenant, "--name", "First")
        self.refused("tenant", "create", self.tenant, "--name", "Second", says="already exists")
        self.ok("tenant", "create", self.tenant, "--name", "Second", "--if-missing")
        self.assertEqual(self.one("SELECT name FROM tenants WHERE id=%s", self.tenant), "First")
        self.assertEqual(self.one("SELECT count(*) FROM audit_log WHERE tenant=%s", self.tenant), 1)

    def test_bad_tenant(self):
        for bad in ("Acme", "a/b", "..", "a" * 64, ""):
            with self.subTest(bad):
                self.refused("tenant", "create", bad, says="lower-case")
        self.refused("tenant", "create", self.tenant, "--name", " ", says="name is empty")

    def test_invite_prints_the_link_alone_on_stdout(self):
        self.ok("tenant", "create", self.tenant)
        code, out, err = self.run_("invite", self.tenant, self.email, EASM_PUBLIC_URL="https://easm.example.test/")
        self.assertEqual(code, 0, err)
        self.assertRegex(out, r"\Ahttps://easm\.example\.test/#/invite/[\w-]{20,}\n\Z")
        self.assertIn(self.email, err)
        self.assertEqual(self.one("SELECT role || ' ' || invited_by FROM invitations WHERE tenant=%s", self.tenant),
                         "owner operator")

    def test_invite_refusals(self):
        self.refused("invite", self.tenant, self.email, says="no tenant .*tenant create")
        self.ok("tenant", "create", self.tenant)
        self.refused("invite", self.tenant, "not an email", says=".")
        self.refused("invite", self.tenant, self.email, "--role", "god", says=".")
        self.assertEqual(self.one("SELECT count(*) FROM invitations WHERE tenant=%s", self.tenant), 0)

    def test_reset_password_ends_sessions(self):
        from easm import db

        self.join()
        self.assertEqual(self.sessions(), 1)
        password = self.ok("user", "reset-password", self.email).strip()
        self.assertEqual(self.sessions(), 0)
        with db.pool(support.database()["auth"], max_size=1) as pool:
            self.assertEqual(accounts.Accounts(pool).login(self.email, password)[0].email, self.email)

    def test_disable_and_enable(self):
        self.join()
        self.ok("user", "disable", self.email)
        self.assertEqual(self.sessions(), 0)
        self.assertRegex(self.ok("user", "list"), rf"(?m)^{self.email} +Sam +disabled +{self.tenant} \(owner\)$")
        self.ok("user", "enable", self.email)
        self.assertRegex(self.ok("user", "list"), rf"(?m)^{self.email} +Sam +active ")

    def test_unknown_person(self):
        for command in ("reset-password", "disable", "enable"):
            with self.subTest(command):
                self.refused("user", command, self.email, says=".")

    def test_names_cannot_control_the_terminal(self):
        self.ok("tenant", "create", self.tenant, "--name", "x\x1b[2Jy\nz")
        self.assertIn("x?[2Jy?z", self.ok("tenant", "list"))

    def test_database_without_migrations(self):
        from psycopg.conninfo import make_conninfo

        code, _, err = run("tenant", "list", EASM_ADMIN_DATABASE_URL=make_conninfo(self.dsn, dbname="postgres"))
        self.assertEqual((code, err), (1, "easm-admin: the database is not up to date. Run: easm-admin migrate\n"))

    # What only an operator may allow

    def test_limit(self):
        self.refused("tenant", "limit", self.tenant, "full", says="no tenant")
        self.ok("tenant", "create", self.tenant)
        self.assertEqual(self.one("SELECT max_intensity FROM tenants WHERE id=%s", self.tenant), "standard")
        self.ok("tenant", "limit", self.tenant, "full")
        self.assertRegex(self.ok("tenant", "list"), rf"(?m)^{self.tenant} .* full +\d")
        self.assertEqual(self.one("SELECT detail->>'max_intensity' FROM audit_log WHERE tenant=%s AND "
                                  "action='scan_limit_set'", self.tenant), "full")
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            admin.main(["tenant", "limit", self.tenant, "extreme"])

    def test_approve_and_withdraw(self):
        self.refused("target", "approve", self.tenant, "8.8.8.0/24", says="no tenant")
        self.ok("tenant", "create", self.tenant)
        for bad in ("co.uk", "10.0.0.0/8", "www.acme-corp.com", "nonsense"):
            with self.subTest(bad):
                self.refused("target", "approve", self.tenant, bad, says=".")
        self.assertIn("scan 8.8.8.0/24", self.ok("target", "approve", self.tenant, "8.8.8.0/24"))
        self.assertIn("supplier vendor-inc.com", self.ok("target", "approve", self.tenant, "Vendor-Inc.com", "--supplier"))
        self.assertEqual(self.conn.execute(
            "SELECT value, method, token FROM scan_proofs WHERE tenant=%s AND verified_at IS NOT NULL ORDER BY value",
            (self.tenant,)).fetchall(), [("8.8.8.0/24", "operator", "operator"), ("vendor-inc.com", "operator", "supplier")])
        self.ok("target", "withdraw", self.tenant, "8.8.8.0/24")
        self.refused("target", "withdraw", self.tenant, "8.8.8.0/24", says="not approved")

    def test_platform_stop(self):
        self.addCleanup(self.conn.execute, "DELETE FROM platform_stop")
        self.ok("stop")
        self.ok("stop")
        self.assertEqual(self.one("SELECT count(*) FROM platform_stop"), 1)
        self.assertIn("start again", self.ok("resume"))
        self.assertIn("nothing", self.ok("resume"))
        self.assertEqual(self.one("SELECT count(*) FROM platform_stop"), 0)

    def test_lists_refresh(self):
        from easm.recon import KitError

        def fail(old):
            raise KitError("could not update the ranges")

        intel = types.SimpleNamespace(download=lambda old: {"kev": {}, "problems": ["EPSS list"], "old": old})
        lists = types.SimpleNamespace(intel=intel, ranges=types.SimpleNamespace(download=fail))
        with mock.patch.multiple("easm.recon", create=True, intel=lists.intel, ranges=lists.ranges,
                                 family=types.SimpleNamespace(download=lambda old: {"links": [], "companies": []})):
            for _ in range(2):  # the second time with the old copy
                code, out, err = self.run_("lists", "refresh")
                self.assertEqual((code, out), (1, "updated intel, but not EPSS list\nupdated companies\n"))
                self.assertIn("could not update the ranges", err)
        self.assertIsNotNone(self.one("SELECT body->'old'->'problems' FROM public_lists WHERE name='intel'"))
        self.conn.execute("DELETE FROM public_lists")

    def test_demo_needs_a_place_for_evidence(self):
        self.refused("demo", self.tenant, says="EASM_EVIDENCE")
        self.assertIsNone(self.one("SELECT 1 FROM tenants WHERE id=%s", self.tenant))

    def test_demo(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertIn("made up", self.ok("demo", self.tenant, EASM_EVIDENCE=folder))
        found = self.conn.execute("SELECT id, demo FROM targets WHERE tenant=%s", (self.tenant,)).fetchall()
        self.assertTrue(found and all(demo for _, demo in found))
        self.assertIsNotNone(self.one("SELECT active_projection FROM tenants WHERE id=%s", self.tenant))


if __name__ == "__main__":
    unittest.main()
