"""Native BBOT 3.x event normalization, using a real (permitted) scan of scanme.nmap.org."""
import json
import unittest
from pathlib import Path

from easm.pipeline import normalize

FIXTURE = Path(__file__).resolve().parent.parent / "examples" / "bbot-scanme.jsonl"


def events():
    return [json.loads(l) for l in FIXTURE.read_text().splitlines() if l.strip()]


class NativeBbot(unittest.TestCase):
    def setUp(self):
        self.out = [normalize(e, 1, i) for i, e in enumerate(events(), 1)]

    def test_every_event_normalizes_without_quarantine(self):
        self.assertEqual(len(self.out), 13)

    def test_epoch_timestamps_become_utc(self):
        self.assertTrue(all(o["observed_at"].endswith("+00:00") for o in self.out))

    def test_in_scope_domain_and_its_ips(self):
        assets = {a for o in self.out for a in o["assets"]}
        self.assertEqual(
            assets,
            {("domain", "scanme.nmap.org"), ("ip", "45.33.32.156"), ("ip", "2600:3c01::f03c:91ff:fe18:bb2f")},
        )

    def test_resolved_hosts_become_edges(self):
        edges = {(a[1], r, b[1]) for o in self.out for a, r, b in o["edges"]}
        self.assertEqual(
            edges,
            {
                ("scanme.nmap.org", "resolves_to", "45.33.32.156"),
                ("scanme.nmap.org", "resolves_to", "2600:3c01::f03c:91ff:fe18:bb2f"),
            },
        )

    def test_uninterpreted_types_are_kept_without_assets(self):
        kept = [(e["type"], o) for e, o in zip(events(), self.out) if e["type"] in ("SCAN", "OPEN_TCP_PORT", "URL", "ORG_STUB")]
        self.assertEqual(len(kept), 7)
        self.assertTrue(all(o["assets"] == [] and o["edges"] == [] for _, o in kept))

    def test_out_of_scope_names_are_not_assets(self):
        e = dict(events()[1], data="affiliate.example", scope_distance=1)
        self.assertEqual(normalize(e, 1, 1)["assets"], [])

    def test_underscore_labels_are_valid(self):
        e = dict(events()[1], data="_dmarc.scanme.nmap.org", resolved_hosts=[])
        self.assertEqual(normalize(e, 1, 1)["assets"], [("domain", "_dmarc.scanme.nmap.org")])

    def test_unknown_non_bbot_types_still_quarantine(self):
        with self.assertRaises(ValueError):
            normalize({"type": "OPEN_TCP_PORT", "data": "x.test:443", "timestamp": "2026-11-02T00:00:00Z"}, 1, 1)


if __name__ == "__main__":
    unittest.main()
