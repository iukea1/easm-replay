"""Settings of other services: encrypted, never shown again, and kept apart per customer. Nothing is really sent."""
import json
import os
import threading
import unittest
from unittest import mock

import psycopg
from cryptography.fernet import Fernet
from support import database, needs_postgres, new_tenant

from easm import db, integrations, outbound
from easm.recon import KitError
from test_recon_feeds import a_state, stand_in
from test_recon_tickets import FIXED, ISSUE

HOOK = "https://hooks.slack.com/services/T0/B0/s3cret"
SPLUNK = {"url": "https://splunk.example.com:8088/services/collector/event", "hectoken": "s3cret-hec", "index": "sec"}
ELASTIC = {"url": "https://es.example.com:9200/issues/_doc", "username": "u", "password": "s3cret"}
JIRA = {"url": "https://corp.atlassian.net", "email": "a@corp.example", "token": "s3cret-jira", "project": "SEC"}
GITHUB = {"repository": "corp/security", "token": "s3cret-gh"}


class SettingsTest(unittest.TestCase):
    """What needs no database."""

    def merge(self, kind, fields, old=None):
        return integrations._merge(kind, fields, old or {})

    def test_what_is_refused(self):
        for kind, fields, message in (
            ("slack", {}, "needs: webhook_url"), ("slack", {"webhook_url": "https://evil.test/services/s3cret"},
                                                  "must look like"),
            ("slack", {"webhook_url": "https://hooks.slack.com/s3cret"}, "must look like"),
            ("splunk", {"url": SPLUNK["url"]}, "needs: hectoken"),
            ("splunk", {**SPLUNK, "url": "http://splunk.example.com/services/collector"}, "must look like https"),
            ("splunk", {**SPLUNK, "url": "https://splunk.example.com/admin"}, "must look like"),
            ("splunk", {**SPLUNK, "url": "https://127.0.0.1:8088/services/collector"}, "must look like"),
            ("splunk", {**SPLUNK, "url": "https://splunk.example.com:22/services/collector"}, "port must be"),
            ("elastic", {**ELASTIC, "url": "https://es.example.com"}, "must look like"),
            ("elastic", {**ELASTIC, "url": "https://es.example.com/x?a=/_doc"}, "must look like"),
            ("jira", {"url": "https://x.atlassian.net", "token": "s3cret"}, "needs: email, project"),
            ("jira", {**JIRA, "url": "https://u:s3cret@x.atlassian.net"}, "must look like"),
            ("jira", {**JIRA, "url": "https://x.atlassian.net/wiki"}, "must look like"),
            ("servicenow", {"url": "https://x.example", "username": "u", "password": "s3cret"}, "must look like"),
            ("github", {"repository": "s3cret", "token": "b"}, "owner/name"),
            ("github", {"repository": "../..", "token": "b"}, "owner/name"),
            ("github", {"repository": "a/b/../../user", "token": "b"}, "owner/name"),
            ("github", {**GITHUB, "token": "s3cret\r\nX-Evil: 1"}, "character that is not allowed"),
            ("github", {**GITHUB, "token": ["s3cret"]}, "must be a text"),
            ("github", {**GITHUB, "resolve": "s3cret"}, "has only these fields"),
            ("github", {**GITHUB, "token": "s3cret" * 500}, "at most"),
        ):
            with self.subTest(kind=kind, message=message), self.assertRaisesRegex(KitError, message) as e:
                self.merge(kind, fields)
            self.assertNotIn("s3cret", str(e.exception))

    def test_one_field_can_change_alone(self):
        new = self.merge("splunk", {"index": "other", "hectoken": ""}, SPLUNK)
        self.assertEqual(new, {**SPLUNK, "index": "other"})
        self.assertEqual(self.merge("splunk", {"index": ""}, SPLUNK), {k: v for k, v in SPLUNK.items() if k != "index"})
        self.assertEqual(self.merge("splunk", {"hectoken": "new"}, SPLUNK)["hectoken"], "new")

    def test_a_stored_secret_never_goes_to_a_new_address(self):
        for url in ("https://evil.example.com:8088/services/collector/event",
                    "https://splunk.example.com:9200/services/collector/event",
                    "https://splunk.example.com:8088/evil/services/collector/event"):
            for more in ({}, {"hectoken": ""}, {"hectoken": None}, {"hectoken": "  "}):
                with self.assertRaisesRegex(KitError, "enter this again: hectoken"):
                    self.merge("splunk", {"url": url, **more}, SPLUNK)
            self.assertEqual(self.merge("splunk", {"url": url, "hectoken": "new"}, SPLUNK)["hectoken"], "new")
        for kind, old in (("jira", JIRA), ("elastic", ELASTIC)):
            with self.assertRaisesRegex(KitError, "enter this again"):
                self.merge(kind, {"url": old["url"].replace("corp.", "evil.").replace("es.", "evil.")}, old)
        same = "HTTPS://Splunk.Example.Com:8088/services/collector/event"
        self.assertEqual(self.merge("splunk", {"url": same}, SPLUNK), SPLUNK)

    def test_api_keys(self):
        merge = integrations._merge_keys
        old = merge({"shodan_dns": {"api_key": "one"}, "virustotal": {"api_key": ["a", "", "b"]}}, {})
        self.assertEqual(old, {"shodan_dns": {"api_key": "one"}, "virustotal": {"api_key": ["a", "b"]}})
        self.assertEqual(merge({"shodan_dns": {"api_key": ""}, "c99": {"api_key": "x"}}, old),
                         {**old, "c99": {"api_key": "x"}})
        self.assertEqual(merge({"shodan_dns": None, "virustotal": {"api_key": None}}, old), {})
        for fields in ({"slack": {"api_key": "s3cret"}}, {"c99": "s3cret"}, {"c99": {"url": "s3cret"}}, {"c99": {}},
                       {"c99": {"api_key": {"s3cret": 1}}}, {"c99": {"api_key": ["s3cret"] * 11}},
                       {"c99": {"api_key": "s3cret\n!"}}):
            with self.assertRaises(KitError) as e:
                merge(fields, {})
            self.assertNotIn("s3cret", str(e.exception))

    def test_printed_settings_show_no_secret(self):
        settings = integrations.Settings(SPLUNK, inner=integrations.Settings(api_key="s3cret"))
        for text in (repr(settings), str(settings), f"{settings}", "%s" % settings, repr([settings]),
                     repr(settings["inner"])):
            self.assertNotIn("s3cret", text)
        self.assertEqual(settings["hectoken"], "s3cret-hec")

    def test_a_wrong_key_is_the_operators_problem(self):
        with mock.patch.dict(os.environ, {integrations.KEY: "s3cret"}):
            with self.assertRaisesRegex(db.Misconfigured, "easm-admin secret-key") as e:
                integrations.available()
        self.assertNotIn("s3cret", str(e.exception))


@needs_postgres
class DatabaseTest(unittest.TestCase):
    def setUp(self):
        patch = mock.patch.dict(os.environ, {integrations.KEY: Fernet.generate_key().decode()})
        patch.start()
        self.addCleanup(patch.stop)
        self.t = new_tenant()
        self.conn = self.connect(self.t)

    def connect(self, tenant, role="app"):
        conn = db.connect(database()[role], tenant)
        self.addCleanup(conn.close)
        return conn

    def save(self, kind, fields):
        return integrations.save(self.conn, self.t, kind, fields, "Ada", None)

    def everything(self):
        """All that is stored about the tenant and could be read without the key."""
        with psycopg.connect(database()["admin"]) as conn:
            rows = [conn.execute(f"SELECT * FROM easm.{table} WHERE tenant=%s", (self.t,)).fetchall()
                    for table in ("integrations", "audit_log", "target_records")]
        return repr(rows)

    def test_settings_come_back_and_secrets_are_not_shown(self):
        entry = self.save("splunk", SPLUNK)
        self.assertEqual((entry["kind"], entry["configured"]), ("splunk", True))
        self.assertEqual(entry["shown"], {**SPLUNK, "hectoken": True})
        self.save("slack", {"webhook_url": HOOK})
        self.save("bbot", {"c99": {"api_key": "s3cret-c99"}})
        self.assertEqual(integrations.load(self.conn, self.t, "splunk"), SPLUNK)
        self.assertEqual(integrations.load(self.conn, self.t, "bbot"), {"c99": {"api_key": "s3cret-c99"}})
        self.assertIsNone(integrations.load(self.conn, self.t, "elastic"))
        shown = integrations.shown(self.conn, self.t)
        self.assertEqual([row["kind"] for row in shown], list(integrations.KINDS))
        self.assertEqual({row["kind"]: row["shown"] for row in shown if row["configured"]},
                         {"slack": {"webhook_url": True}, "splunk": {**SPLUNK, "hectoken": True},
                          "bbot": {"c99": True}})
        self.assertNotIn("s3cret", repr(shown) + self.everything() + repr(integrations.load(self.conn, self.t, "bbot")))
        self.save("splunk", {"index": "new"})
        self.assertEqual(integrations.load(self.conn, self.t, "splunk"), {**SPLUNK, "index": "new"})
        self.assertIn("{'kind': 'splunk', 'changed': ['index']}", self.everything())

    def test_a_refused_change_changes_nothing(self):
        self.save("splunk", SPLUNK)
        before = self.everything()
        with self.assertRaisesRegex(KitError, "enter this again"):
            self.save("splunk", {"url": "https://evil.example.com/services/collector"})
        self.assertEqual(self.everything(), before)

    def test_delete(self):
        self.save("github", GITHUB)
        integrations.delete(self.conn, self.t, "github", "Ada", None)
        self.assertIsNone(integrations.load(self.conn, self.t, "github"))
        with self.assertRaises(LookupError):
            integrations.delete(self.conn, self.t, "github", "Ada", None)
        self.save("bbot", {"c99": {"api_key": "x"}})
        self.save("bbot", {"c99": None})
        self.assertFalse(any(row["configured"] for row in integrations.shown(self.conn, self.t)))

    def test_there_is_one_ticket_system(self):
        self.assertIsNone(integrations.ticket_system(self.conn, self.t))
        with self.assertRaisesRegex(KitError, "no ticket system"):
            integrations.ticket_settings(self.conn, self.t)
        self.save("jira", JIRA)
        self.assertEqual(integrations.ticket_system(self.conn, self.t), "Jira")
        self.assertEqual(integrations.ticket_settings(self.conn, self.t), {**JIRA, "system": "jira"})
        with self.assertRaisesRegex(KitError, "Remove it first"):
            self.save("github", GITHUB)

    def test_without_a_key_integrations_are_off(self):
        self.save("jira", JIRA)
        with mock.patch.dict(os.environ, {integrations.KEY: ""}):
            self.assertFalse(integrations.available())
            self.assertIsNone(integrations.load(self.conn, self.t, "jira"))
            self.assertIsNone(integrations.ticket_system(self.conn, self.t))
            self.assertFalse(any(row["configured"] for row in integrations.shown(self.conn, self.t)))
            with self.assertRaisesRegex(KitError, "switched off"):
                self.save("jira", JIRA)

    def test_keys_can_be_replaced(self):
        self.save("jira", JIRA)
        old, new = os.environ[integrations.KEY], Fernet.generate_key().decode()
        with mock.patch.dict(os.environ, {integrations.KEY: f"{new},{old}"}):
            self.save("jira", {"project": "OPS"})
        with mock.patch.dict(os.environ, {integrations.KEY: new}):
            self.assertEqual(integrations.load(self.conn, self.t, "jira")["project"], "OPS")
        with self.assertRaisesRegex(KitError, "Enter them again"):
            integrations.load(self.conn, self.t, "jira")
        with self.assertRaisesRegex(KitError, "needs: "):  # and not a mix of old and new
            self.save("jira", {"project": "X"})

    def test_another_customer_gets_nothing(self):
        self.save("splunk", SPLUNK)
        other = new_tenant()
        for role in ("app", "worker"):
            conn = self.connect(other, role)
            self.assertIsNone(integrations.load(conn, other, "splunk"))
            self.assertIsNone(integrations.load(conn, self.t, "splunk"))
        with psycopg.connect(database()["admin"], autocommit=True) as conn:  # even if the row were copied
            conn.execute("INSERT INTO easm.integrations SELECT %s, kind, shown, secret, actor, updated_at "
                         "FROM easm.integrations WHERE tenant=%s", (other, self.t))
        with self.assertRaisesRegex(KitError, "Enter them again"):
            integrations.load(self.connect(other), other, "splunk")
        self.assertEqual(integrations.load(self.connect(self.t, "worker"), self.t, "splunk"), SPLUNK)

    # Tickets

    def target(self, demo=False):
        self.conn.execute("INSERT INTO targets(tenant, id, demo) VALUES(%s,'a',%s)", (self.t, demo))

    def ticket(self, send, issue=ISSUE, demo=False):
        pool = db.pool(database()["app"], min_size=0, max_size=1)  # a request during a transaction would block
        with pool:
            def post(*request):
                with db.scope(pool, tenant=self.t) as conn:
                    conn.execute("SELECT 1")
                return send(*request)

            return integrations.ticket(lambda: db.scope(pool, tenant=self.t), self.t, "a", issue, "Ada", None, demo,
                                       post)

    def record(self):
        return self.conn.execute("SELECT body FROM target_records WHERE tenant=%s AND kind='tickets'",
                                 (self.t,)).fetchone()[0]

    def actions(self):
        return [row[0] for row in self.conn.execute(
            "SELECT action FROM audit_log WHERE tenant=%s AND action LIKE 'ticket%%' ORDER BY id", (self.t,))]

    def test_a_ticket_is_opened_and_updated_without_holding_a_connection(self):
        self.target()
        self.save("jira", JIRA)
        sent = []

        def send(*request):
            sent.append(request[2])
            return 201, b'{"key": "SEC-7"}'

        ticket = self.ticket(send)
        self.assertEqual((ticket["key"], self.record()), ("SEC-7", {ISSUE["id"]: ticket}))
        self.assertEqual(self.ticket(send), ticket)  # it knows already
        self.assertEqual(self.ticket(send, FIXED)["told"], "fixed")
        self.assertEqual([url.rsplit("/", 1)[1] for url in sent], ["issue", "comment"])
        self.assertEqual(self.actions(), ["ticket_opened", "ticket_updated"])
        self.assertNotIn("s3cret", self.everything())

    def test_two_clicks_open_one_ticket(self):
        self.target()
        self.save("jira", JIRA)
        asked, go, sent = threading.Event(), threading.Event(), []

        def send(*request):
            sent.append(request)
            asked.set()
            go.wait(5)
            return 201, b'{"key": "SEC-7"}'

        first = threading.Thread(target=self.ticket, args=(send,))
        first.start()
        self.assertTrue(asked.wait(5))
        with self.assertRaisesRegex(KitError, "already doing this"):
            self.ticket(send)
        go.set()
        first.join()
        self.assertEqual((len(sent), self.record()[ISSUE["id"]]["key"]), (1, "SEC-7"))

    def test_after_a_failure_one_can_try_again(self):
        self.target()
        self.save("jira", JIRA)
        for error in (outbound.Failed("can't connect"), RuntimeError("bug")):
            with self.assertRaises((KitError, RuntimeError)):
                self.ticket(mock.Mock(side_effect=error))
            self.assertEqual((self.record(), self.actions()), ({}, []))
        ticket = self.ticket(lambda *_: (201, b'{"key": "SEC-7"}'))
        with self.assertRaisesRegex(KitError, "^SEC-7 was not updated: can't connect"):
            self.ticket(mock.Mock(side_effect=outbound.Failed("can't connect")), FIXED)
        self.assertEqual(self.record(), {ISSUE["id"]: ticket})
        # A process that died in the middle left its mark, which expires.
        stale = {"busy": {"at": "2026-01-01T00:00:00+00:00", "by": "x"}}
        self.conn.execute("UPDATE target_records SET body=%s WHERE tenant=%s",
                          (json.dumps({ISSUE["id"]: stale}), self.t))
        self.assertEqual(self.ticket(lambda *_: (201, b'{"key": "SEC-8"}'))["key"], "SEC-8")

    def test_a_demo_opens_pretend_tickets(self):
        self.target(demo=True)
        self.save("jira", JIRA)
        ticket = self.ticket(mock.Mock(side_effect=AssertionError("contacted")), demo=True)
        self.assertEqual((ticket["system"], ticket["url"]), ("demo", ""))

    # After a scan, with the real state module

    def test_after_a_scan_of_a_target_without_results(self):
        try:
            from easm import state  # noqa: F401
        except ImportError as e:
            self.skipTest(f"not there yet: {e}")
        from easm.recon import alerts, feeds
        self.target()
        self.save("slack", {"webhook_url": HOOK})
        self.save("splunk", SPLUNK)
        said, post = [], mock.Mock(side_effect=AssertionError("contacted"))
        for conn in (self.connect(self.t, "worker"), self.conn):
            for module in (alerts, feeds):
                module.after_scan(conn, None, self.t, "a", "a.full.20270101-000000", post, said.append)
        self.assertEqual(said, ["Feed: 0 events sent to splunk"] * 2)

    def test_the_worker_remembers_what_the_feed_delivered(self):
        from easm.recon import feeds
        self.target()
        self.save("splunk", SPLUNK)
        worker, sent, said = self.connect(self.t, "worker"), [], []

        def post(*request):
            self.assertEqual(worker.info.transaction_status, psycopg.pq.TransactionStatus.IDLE)
            sent.append(request)
            return 200, b"{}"

        for events in (("found",), ("found", "fixed"), ("found", "fixed")):
            with stand_in(state=lambda *_, now=a_state(*events): now):
                feeds.after_scan(worker, None, self.t, "a", "run", post, said.append)
        self.assertEqual(len(sent), 2)
        self.assertEqual(said, [f"Feed: {n} sent to splunk" for n in ("1 event", "1 event", "0 events")])
        version, body = self.conn.execute("SELECT version, body FROM target_records WHERE tenant=%s AND kind='feed'",
                                          (self.t,)).fetchone()
        self.assertEqual((version, [len(ids) for ids in body.values()]), (2, [2]))
        self.assertNotIn("s3cret", self.everything())


if __name__ == "__main__":
    unittest.main()
