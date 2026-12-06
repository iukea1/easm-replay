"""PostgreSQL integration tests for the replay lifecycle.

Skipped unless DATABASE_URL points at a database with migrations/001.sql applied
(`docker compose run --rm test` does this). Each test uses its own tenant, so runs
never interfere with each other or with demo data.
"""
import os
import tempfile
import unittest
import uuid
from pathlib import Path

from easm import replay
from easm.evidence import LocalEvidence, digest, encode

DSN = os.getenv("DATABASE_URL")
EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def load(name):
    import json

    return [json.loads(l) for l in (EXAMPLES / name).read_text().splitlines() if l.strip()]


@unittest.skipUnless(DSN, "DATABASE_URL not set")
class ReplayLifecycle(unittest.TestCase):
    def setUp(self):
        import psycopg

        self.conn = psycopg.connect(DSN, autocommit=True)
        self.conn.execute("SET search_path=easm,public")
        self.tenant = f"test-{uuid.uuid4().hex[:12]}"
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


if __name__ == "__main__":
    unittest.main()
