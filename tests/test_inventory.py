"""What the service reads and changes in one tenant's inventory. See support.py for the database."""
import base64
import json
import tempfile
import unittest
import uuid
from datetime import datetime

import support
from easm import db, inventory, replay
from easm.evidence import LocalEvidence, digest, encode
from easm.pipeline import asset_id

HUGE = (0, -1, 2**31, 2**63, 10**40)


def resolution(name, ip, at="2026-11-01T00:00:00Z"):
    return {"type": "DNS_RESOLUTION", "data": {"name": name, "ip": ip}, "timestamp": at}


def damaged(*values):
    return base64.urlsafe_b64encode(json.dumps(values).encode()).decode()


@support.needs_postgres
class Inventory(unittest.TestCase):
    def setUp(self):
        self.t = support.new_tenant()
        self.conn = db.connect(support.database()["app"], self.t)
        self.addCleanup(self.conn.close)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store, self.registered = LocalEvidence(directory.name), 0

    def register(self, *records):
        self.registered += 1
        key, data = f"tenants/{self.t}/{self.registered}.gz", encode(records)
        replay.register(self.conn, self.t, key, self.store.put(key, data), digest(data), len(records))
        return key

    def build(self, promote=True):
        p = replay.start(self.conn, self.t)
        replay.run(self.conn, self.store, self.t, p)
        if promote:
            replay.promote(self.conn, self.t, p, allow_quarantine=True)
        return p

    def keys(self, **options):
        return [a["key"] for a in inventory.assets(self.conn, self.t, **options)["assets"]]

    def pages(self, read, field):
        """Every page of `read(after)`, which must end."""
        after, pages = None, []
        while True:
            page = read(after)
            pages.append(page[field])
            after = page["next"]
            if after is None:
                return pages
            self.assertIsInstance(after, str)
            self.assertLess(len(pages), 50)

    def test_tenant_without_inventory(self):
        self.assertEqual(
            inventory.tenant(self.conn, self.t), {"id": self.t, "name": self.t.title(), "active_projection": None}
        )
        self.assertEqual(inventory.projections(self.conn, self.t), [])
        self.assertEqual(
            inventory.assets(self.conn, self.t), {"projection": None, "assets": [], "next": None}
        )
        self.assertIsNone(inventory.asset(self.conn, self.t, "x"))
        self.assertEqual(inventory.audit_entries(self.conn, self.t), {"entries": [], "next": None})
        with self.assertRaises(LookupError):
            inventory.tenant(self.conn, "nobody")

    def test_projections_newest_first(self):
        self.register(resolution("example.test", "192.0.2.1"))
        p1, p2 = self.build(), self.build(promote=False)
        found = inventory.projections(self.conn, self.t)
        self.assertEqual([(p["id"], p["status"]) for p in found], [(p2, "ready"), (p1, "active")])
        self.assertEqual(set(found[0]), {"id", "pipeline", "status", "watermark", "checkpoint", "error"})
        self.assertEqual(found[0]["checkpoint"], found[0]["watermark"])
        self.assertEqual(inventory.tenant(self.conn, self.t)["active_projection"], p1)
        self.assertTrue(inventory.exists(self.conn, self.t, p2))

    def test_unknown_projections(self):
        self.register(resolution("example.test", "192.0.2.1"))
        self.build()
        for p in HUGE:
            with self.subTest(projection=p):
                self.assertFalse(inventory.exists(self.conn, self.t, p))
                for work in (
                    lambda: inventory.assets(self.conn, self.t, projection=p),
                    lambda: inventory.asset(self.conn, self.t, "x", projection=p),
                    lambda: inventory.quarantine(self.conn, self.t, p),
                ):
                    with self.assertRaises(LookupError):
                        work()

    def test_assets_default_to_the_active_projection(self):
        self.register(resolution("example.test", "192.0.2.1"))
        p1 = self.build()
        self.register(resolution("new.test", "192.0.2.1"))
        p2 = self.build(promote=False)
        page = inventory.assets(self.conn, self.t)
        self.assertEqual((page["projection"], page["next"]), (p1, None))
        self.assertEqual([a["key"] for a in page["assets"]], ["example.test", "192.0.2.1"])
        self.assertEqual(
            set(page["assets"][0]), {"id", "kind", "key", "first_seen", "last_seen", "ownership"}
        )
        self.assertEqual(page["assets"][0]["ownership"], "unreviewed")
        self.assertIsInstance(page["assets"][0]["first_seen"], datetime)
        self.assertEqual(self.keys(projection=p2), ["example.test", "new.test", "192.0.2.1"])

    def test_pages_have_every_asset_once_in_order(self):
        self.register(*(resolution(f"h{n}.test", f"192.0.2.{n}") for n in range(12)))
        self.build()
        everything = [(a["kind"], a["key"]) for a in inventory.assets(self.conn, self.t)["assets"]]
        self.assertEqual(len(everything), 24)
        for limit in (1, 5, 8, 12, 23, 24, 25):
            with self.subTest(limit=limit):
                pages = self.pages(
                    lambda after: inventory.assets(self.conn, self.t, after=after, limit=limit), "assets")
                self.assertEqual([(a["kind"], a["key"]) for page in pages for a in page], everything)
                self.assertEqual(len(pages), -(-24 // limit))
        filtered = self.pages(
            lambda after: inventory.assets(self.conn, self.t, kind="ip", q="2.1", after=after, limit=2), "assets")
        self.assertEqual(sorted(a["key"] for page in filtered for a in page), ["192.0.2.1", "192.0.2.10", "192.0.2.11"])

    def test_limit_is_clamped(self):
        self.register(*(resolution(f"h{n}.test", "192.0.2.1") for n in range(501)))
        self.build()
        for limit, expected in ((-5, 1), (0, 1), (1, 1), (500, 500), (10**40, 500)):
            with self.subTest(limit=limit):
                self.assertEqual(len(self.keys(limit=limit)), expected)

    def test_search(self):
        self.register(
            resolution("Example.test", "192.0.2.1"), resolution("a_b.test", "192.0.2.2"),
            resolution("axb.test", "192.0.2.3"),
        )
        self.build()
        self.assertEqual(self.keys(q="EXAMPLE"), ["example.test"])
        self.assertEqual(self.keys(q="a_b"), ["a_b.test"])
        self.assertEqual(self.keys(kind="ip", q="2.3"), ["192.0.2.3"])
        self.assertEqual(self.keys(kind="domain"), ["a_b.test", "axb.test", "example.test"])
        self.assertEqual(len(self.keys(q="", kind="")), 6)
        for nothing in ("%", "\\", "\\%", "a%b", "'; DROP TABLE assets; --", "%s"):
            with self.subTest(q=nothing):
                self.assertEqual(self.keys(q=nothing), [])
        self.assertEqual(self.keys(kind="nope"), [])
        for bad in ("a\0b", "\ud800"):
            for option in ("q", "kind"):
                with self.subTest(**{option: bad}), self.assertRaises(ValueError):
                    self.keys(**{option: bad})

    def test_damaged_cursors(self):
        self.register(resolution("example.test", "192.0.2.1"))
        p = self.build()
        good = inventory.assets(self.conn, self.t, limit=1)["next"]
        cursors = ["", "x", "é", "!!!!", good[:-3], good + "A", base64.b64encode(b"[" * 100000).decode()]
        cursors += [damaged(), damaged("a"), damaged("a", "b", 1), damaged("a", "b", "\0"), damaged("a", "b", "\ud800")]
        cursors += [damaged(1, None), damaged(1, True), damaged(-1, 1), damaged(1, 2**63), damaged(1, 1.5)]
        for cursor in cursors:
            with self.subTest(cursor=cursor[:40]):
                with self.assertRaises(ValueError):
                    inventory.assets(self.conn, self.t, after=cursor)
                with self.assertRaises(ValueError):
                    inventory.quarantine(self.conn, self.t, p, after=cursor)
        for before in ("", "x", "-1", "1.5", str(2**63), "9" * 5000, good, "1\0"):
            with self.subTest(before=before[:40]), self.assertRaises(ValueError):
                inventory.audit_entries(self.conn, self.t, before=before)

    def test_quarantine(self):
        bad = {"type": "OPEN_TCP_PORT", "data": "x:1", "timestamp": "2026-11-01T00:00:00Z"}
        first, second = self.register(bad, bad, bad), self.register(resolution("a.test", "192.0.2.1"), bad)
        p = self.build(promote=False)
        pages = self.pages(lambda after: inventory.quarantine(self.conn, self.t, p, after, limit=2), "records")
        self.assertEqual([len(page) for page in pages], [2, 2])
        records = [r for page in pages for r in page]
        self.assertEqual([(r["object_key"], r["seq"]) for r in records],
                         [(first, 1), (first, 2), (first, 3), (second, 2)])
        self.assertEqual(set(records[0]), {"evidence_id", "object_key", "seq", "reason"})
        self.assertIn("OPEN_TCP_PORT", records[0]["reason"])

    def test_asset_has_edges_in_both_directions(self):
        self.register(resolution("a.test", "192.0.2.1"), resolution("b.test", "192.0.2.1", "2026-11-02T00:00:00Z"))
        self.build()
        domain, ip = asset_id(("domain", "a.test")), asset_id(("ip", "192.0.2.1"))
        found = inventory.asset(self.conn, self.t, domain)
        self.assertEqual((found["id"], found["kind"], found["key"]), (domain, "domain", "a.test"))
        self.assertEqual((found["ownership"], found["decisions"]), ("unreviewed", []))
        self.assertEqual([(e["relation"], e["direction"], e["id"]) for e in found["edges"]],
                         [("resolves_to", "out", ip)])
        self.assertEqual(
            set(found["edges"][0]), {"relation", "direction", "id", "kind", "key", "first_seen", "last_seen"}
        )
        edges = inventory.asset(self.conn, self.t, ip)["edges"]
        self.assertEqual([(e["direction"], e["key"]) for e in edges], [("in", "a.test"), ("in", "b.test")])
        for missing in ("", "nope", "\0", "\ud800"):
            self.assertIsNone(inventory.asset(self.conn, self.t, missing))

    def test_decisions(self):
        self.register(resolution("a.test", "192.0.2.1"))
        self.build()
        domain, ann = asset_id(("domain", "a.test")), uuid.uuid4()
        made = inventory.decide(self.conn, self.t, domain, "owned", "  ours  ", ann, "ann@example.test")
        self.assertEqual((made["label"], made["actor"], made["reason"]), ("owned", "ann@example.test", "ours"))
        inventory.decide(self.conn, self.t, domain, "not_owned", "sold", ann, "ann@example.test")
        found = inventory.asset(self.conn, self.t, domain)
        self.assertEqual(found["ownership"], "not_owned")
        self.assertEqual([d["label"] for d in found["decisions"]], ["not_owned", "owned"])
        self.assertEqual(found["decisions"][1], made)
        self.assertEqual(
            {a["key"]: a["ownership"] for a in inventory.assets(self.conn, self.t)["assets"]},
            {"a.test": "not_owned", "192.0.2.1": "unreviewed"},
        )
        entry = inventory.audit_entries(self.conn, self.t)["entries"][0]
        self.assertEqual((entry["action"], entry["actor"]), ("asset_decided", "ann@example.test"))
        self.assertEqual((entry["detail"]["key"], entry["detail"]["label"]), ("a.test", "not_owned"))
        row = self.conn.execute("SELECT actor_id FROM audit_log WHERE id=%s", (entry["id"],)).fetchone()
        self.assertEqual(row, (ann,))

    def test_refused_decisions_leave_nothing_behind(self):
        self.register(resolution("a.test", "192.0.2.1"))
        self.build(promote=False)  # an asset of any projection can be decided on
        domain, ann = asset_id(("domain", "a.test")), uuid.uuid4()
        for label, reason in (("mine", "x"), (None, "x"), ("owned", ""), ("owned", " \n"), ("owned", "a\0"),
                              ("owned", None), ("owned", "\ud800")):
            with self.subTest(label=label, reason=reason), self.assertRaises(ValueError):
                inventory.decide(self.conn, self.t, domain, label, reason, ann, "ann@example.test")
        for missing in ("nope", "\0"):
            with self.subTest(asset=missing), self.assertRaises(LookupError):
                inventory.decide(self.conn, self.t, missing, "owned", "x", ann, "ann@example.test")
        self.assertEqual(self.conn.execute("SELECT count(*) FROM ownership_decisions").fetchone(), (0,))
        self.assertEqual(inventory.audit_entries(self.conn, self.t)["entries"], [])
        inventory.decide(self.conn, self.t, domain, "owned", "x", ann, "ann@example.test")

    def test_audit_pages_newest_first(self):
        for n in range(5):
            inventory.audit(self.conn, self.t, "tested", {"n": n}, "operator")
        pages = self.pages(lambda before: inventory.audit_entries(self.conn, self.t, before, limit=2), "entries")
        self.assertEqual([[e["detail"]["n"] for e in page] for page in pages], [[4, 3], [2, 1], [0]])
        self.assertEqual(set(pages[0][0]), {"id", "at", "actor", "action", "detail"})


if __name__ == "__main__":
    unittest.main()
