"""PostgreSQL integration tests for the replay lifecycle.

They work as easm_app, like the command line, in a database of their own (support.py). Skipped unless
EASM_TEST_DATABASE_URL is set. Each test uses its own tenant.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

import support
from easm import db, replay
from easm.evidence import LocalEvidence, digest, encode

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def load(name):
    return [json.loads(l) for l in (EXAMPLES / name).read_text().splitlines() if l.strip()]


@support.needs_postgres
class ReplayLifecycle(unittest.TestCase):
    def setUp(self):
        self.tenant = support.new_tenant()
        self.conn = db.connect(support.database()["app"], self.tenant)
        self._dir = tempfile.TemporaryDirectory()
        self.store = LocalEvidence(self._dir.name)

    def tearDown(self):
        self.conn.close()
        self._dir.cleanup()

    def register(self, records, n):
        key = f"tenants/{self.tenant}/runs/t/events/{n:06d}.jsonl.gz"
        data = encode(records)
        version = self.store.put(key, data)
        return replay.register(self.conn, self.tenant, key, version, digest(data), len(records))

    def build(self, catch_up=False, projection=None):
        p = projection or replay.start(self.conn, self.tenant)
        replay.run(self.conn, self.store, self.tenant, p, catch_up)
        return p

    def test_demo_counts(self):
        self.register(load("events.jsonl"), 1)
        p = self.build()
        self.assertEqual(
            replay.summary(self.conn, self.tenant, p),
            {"observations": 3, "assets": 3, "asset_edges": 2, "quarantine": 0},
        )

    def test_registration_is_idempotent(self):
        first = self.register(load("events.jsonl"), 1)
        self.assertEqual(first, self.register(load("events.jsonl"), 1))
        p = self.build()
        self.assertEqual(replay.summary(self.conn, self.tenant, p)["observations"], 3)

    def test_replay_is_deterministic(self):
        self.register(load("events.jsonl"), 1)
        p1 = self.build()
        replay.promote(self.conn, self.tenant, p1)
        p2 = self.build()
        diff = replay.compare(self.conn, self.tenant, p2)
        self.assertEqual((diff["added"], diff["removed"]), (0, 0))
        self.assertEqual(diff["candidate"], diff["active"])

    def test_late_event_keeps_widest_time_window(self):
        self.register(load("events.jsonl"), 1)
        p = self.build()
        rows = self.conn.execute(
            "SELECT canonical_key, first_seen::text, last_seen::text FROM assets "
            "WHERE tenant=%s AND projection=%s AND kind='ip'",
            (self.tenant, p),
        ).fetchall()
        # 192.0.2.10 was seen on 2026-10-01 (old.example.test) and 2026-11-01 (example.test)
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0][1].startswith("2026-10-01"))
        self.assertTrue(rows[0][2].startswith("2026-11-01"))

    def test_stale_candidate_cannot_be_promoted(self):
        self.register(load("events.jsonl"), 1)
        p = self.build()
        self.register(load("late-evidence.jsonl"), 2)
        with self.assertRaisesRegex(ValueError, "stale"):
            replay.promote(self.conn, self.tenant, p)

    def test_quarantine_blocks_promotion_until_allowed(self):
        self.register(load("events.jsonl"), 1)
        self.register(load("late-evidence.jsonl"), 2)
        p = self.build()
        self.assertEqual(replay.summary(self.conn, self.tenant, p)["quarantine"], 1)
        with self.assertRaisesRegex(ValueError, "quarantine"):
            replay.promote(self.conn, self.tenant, p)
        replay.promote(self.conn, self.tenant, p, allow_quarantine=True)
        active = self.conn.execute("SELECT active_projection FROM tenants WHERE id=%s", (self.tenant,)).fetchone()[0]
        self.assertEqual(active, p)

    def test_promotion_retires_previous_projection(self):
        self.register(load("events.jsonl"), 1)
        p1 = self.build()
        replay.promote(self.conn, self.tenant, p1)
        p2 = self.build()
        replay.promote(self.conn, self.tenant, p2)
        status = dict(
            self.conn.execute("SELECT id, status FROM projections WHERE tenant=%s", (self.tenant,)).fetchall()
        )
        self.assertEqual(status, {p1: "retired", p2: "active"})

    def test_hostile_events_are_quarantined_and_do_not_stop_the_run(self):
        at = "2026-11-01T00:00:00Z"
        good = {"type": "IP_ADDRESS", "data": "192.0.2.77", "timestamp": at}
        hostile = [
            {**good, "type": "A\0B"},
            {**good, "type": "\ud800"},
            {**good, "module": "x\0y"},
            {**good, "module": "\udfff"},
            {**good, "data": "fe80::1%\0"},
            {**good, "data": "fe80::1%" + "x7" * 3000},
            {**good, "timestamp": 1e300},
            {**good, "timestamp": 10**400},
        ]
        self.register([*hostile, good], 1)
        p = self.build()
        counts = replay.summary(self.conn, self.tenant, p)
        self.assertEqual((counts["observations"], counts["quarantine"]), (1, len(hostile)))

    def test_promotion_does_not_wait_for_a_run(self):
        self.register(load("events.jsonl"), 1)
        p = self.build()
        with db.connect(support.database()["app"], self.tenant) as runner, runner.transaction():
            runner.execute("SELECT 1 FROM projections WHERE tenant=%s AND id=%s FOR UPDATE", (self.tenant, p))
            with self.assertRaisesRegex(ValueError, "still being built"):
                replay.promote(self.conn, self.tenant, p)
        replay.promote(self.conn, self.tenant, p)

    def test_tampered_evidence_fails_the_run(self):
        key = self.register(load("events.jsonl"), 1)
        path = Path(self._dir.name) / f"tenants/{self.tenant}/runs/t/events/000001.jsonl.gz"
        path.write_bytes(encode(load("late-evidence.jsonl")))  # swap bytes behind the catalog's back
        p = replay.start(self.conn, self.tenant)
        with self.assertRaisesRegex(ValueError, "checksum"):
            replay.run(self.conn, self.store, self.tenant, p)
        status = self.conn.execute(
            "SELECT status FROM replay_runs WHERE tenant=%s AND projection=%s", (self.tenant, p)
        ).fetchone()[0]
        self.assertEqual(status, "failed")
        self.assertIsNotNone(key)

    def test_unknown_tenant_is_refused_and_not_created(self):
        missing = f"missing-{uuid.uuid4().hex[:12]}"
        for work in (
            lambda: replay.register(self.conn, missing, f"tenants/{missing}/x", None, "0", 0),
            lambda: replay.start(self.conn, missing),
        ):
            with self.assertRaisesRegex(ValueError, f"easm-admin tenant create {missing}"):
                work()
        import psycopg

        with psycopg.connect(support.database()["admin"]) as conn:
            self.assertIsNone(conn.execute("SELECT 1 FROM easm.tenants WHERE id=%s", (missing,)).fetchone())

    def test_evidence_outside_the_tenants_folder_is_not_catalogued(self):
        for key in ("tenants/other/x", f"tenants/{self.tenant}/../other/x"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "evidence key"):
                replay.register(self.conn, self.tenant, key, None, "0", 0)

    def test_compare_refuses_an_unknown_projection(self):
        for projection in (0, -1, 2**31, 2**63, 10**40):
            with self.subTest(projection=projection), self.assertRaises(LookupError):
                replay.compare(self.conn, self.tenant, projection)

    def audit(self):
        return self.conn.execute(
            "SELECT action, actor, actor_id, detail FROM audit_log WHERE tenant=%s ORDER BY id", (self.tenant,)
        ).fetchall()

    def test_promotion_is_audited(self):
        self.register(load("events.jsonl"), 1)
        p1 = self.build()
        replay.promote(self.conn, self.tenant, p1)
        self.register(load("late-evidence.jsonl"), 2)
        p2, person = self.build(), uuid.uuid4()
        with self.assertRaises(ValueError):
            replay.promote(self.conn, self.tenant, p2)
        replay.promote(self.conn, self.tenant, p2, True, actor="ann@example.test", actor_id=person)
        self.assertEqual(
            self.audit(),
            [
                ("projection_promoted", "operator", None, {"projection": p1, "previous": None, "quarantined": 0}),
                (
                    "projection_promoted",
                    "ann@example.test",
                    person,
                    {"projection": p2, "previous": p1, "quarantined": 1},
                ),
            ],
        )

    def test_promotion_without_an_audit_row_does_not_happen(self):
        self.register(load("events.jsonl"), 1)
        p = self.build()
        import psycopg

        with self.assertRaises(psycopg.errors.NotNullViolation):
            replay.promote(self.conn, self.tenant, p, actor=None)
        status = self.conn.execute("SELECT status FROM projections WHERE id=%s", (p,)).fetchone()[0]
        self.assertEqual((status, self.audit()), ("ready", []))


@support.needs_postgres
class CommandLine(unittest.TestCase):
    """`easm` as scripts/demo.sh and collector/collect.sh use it."""

    def setUp(self):
        self.tenant = support.new_tenant()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def easm(self, *arguments, tenant=None, dsn=None):
        return subprocess.run(
            [sys.executable, "-m", "easm", "--tenant", tenant or self.tenant, "--local", str(self.root), *arguments],
            env={**os.environ, "DATABASE_URL": dsn or support.database()["app"], "EVIDENCE_BUCKET": ""},
            capture_output=True,
            text=True,
        )

    def accepted(self, *arguments):
        done = self.easm(*arguments)
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        return json.loads(done.stdout)

    def refused(self, message, *arguments, **options):
        done = self.easm(*arguments, **options)
        self.assertEqual((done.returncode, done.stdout), (1, ""), done.stderr)
        self.assertRegex(done.stderr, rf"\Aerror: [^\n]*{message}[^\n]*\n\Z")
        return done.stderr

    def test_the_demo(self):
        key = f"tenants/{self.tenant}/runs/example/events"
        self.accepted("register", str(EXAMPLES / "events.jsonl"), "--key", f"{key}/1.gz")
        p1 = self.easm("start").stdout.strip()
        self.assertTrue(p1.isdigit())
        self.assertIsNone(self.accepted("run", p1))
        self.assertEqual(self.accepted("summary", p1)["assets"], 3)
        self.assertIsNone(self.accepted("promote", p1))
        p2 = self.easm("start").stdout.strip()
        self.accepted("run", p2)
        self.accepted("register", str(EXAMPLES / "late-evidence.jsonl"), "--key", f"{key}/2.gz")
        self.refused("stale", "promote", p2)
        self.accepted("run", p2, "--catch-up")
        self.assertEqual(self.accepted("compare", p2)["added"], 2)
        self.refused("quarantined records", "promote", p2)
        with db.connect(support.database()["app"], self.tenant) as conn:
            actors = conn.execute("SELECT actor FROM audit_log WHERE action='projection_promoted'").fetchall()
        self.assertEqual(actors, [("operator",)])

    def test_user_errors_are_one_line(self):
        events, key = str(EXAMPLES / "events.jsonl"), f"tenants/{self.tenant}/x"
        self.refused("no projection 0", "compare", "0")
        self.refused("invalid projection", "run", "0")
        self.refused("easm-admin tenant create nobody", "start", tenant="nobody")
        self.refused("lower-case", "start", tenant="../x")
        self.refused("bypass tenant isolation", "start", dsn=support.database()["admin"])
        self.refused("connection", "start", dsn="postgresql://easm_app:x@127.0.0.1:1/easm")
        self.refused("No such file", "register", str(self.root / "missing"), "--key", key)
        broken = self.root / "broken.jsonl"
        broken.write_text("{\n")
        self.refused("Expecting", "register", str(broken), "--key", key)
        self.refused("evidence key", "register", events, "--key", "tenants/other/x")
        self.refused("evidence key", "register", events, "--key", f"tenants/{self.tenant}/../other/x")
        self.assertFalse((self.root / "tenants").exists())

    def test_errors_do_not_show_the_password(self):
        for dsn in ("postgres//easm_app:hunter2@localhost/easm", "postgresql://easm_app:hunter2@127.0.0.1:1/easm"):
            with self.subTest(dsn=dsn):
                self.assertNotIn("hunter2", self.refused("", "start", dsn=dsn))

    def test_unusual_line_separators_belong_to_the_record(self):
        event = {"type": "IP_ADDRESS", "data": "192.0.2.1", "timestamp": "2026-11-01T00:00:00Z", "title": "a\u2028b\u0085c"}
        path = self.root / "events.jsonl"
        path.write_text(json.dumps(event, ensure_ascii=False) + "\n", encoding="utf-8")
        self.accepted("register", str(path), "--key", f"tenants/{self.tenant}/runs/t/events/000001.jsonl.gz")


if __name__ == "__main__":
    unittest.main()
