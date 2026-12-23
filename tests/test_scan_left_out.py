"""What people said is not theirs, against the real BBOT: exactly that is left out, and never a thing more allowed."""
import datetime as dt
import importlib.util
import tempfile
import unittest
from pathlib import Path

import yaml

if not importlib.util.find_spec("bbot"):
    raise unittest.SkipTest("needs BBOT: runs in the scanner image")

from easm.recon import KitError, assets, scope
from easm.scan import PRESETS, checks, gate
from test_scan_checks import GOOD_MAIL, found, lookalike, run
from test_scan_scanner import GIT, Case, make_scope

NAME = "x.passive.20300101-000000"
NOON = dt.datetime(2029, 1, 1, 12, tzinfo=dt.timezone.utc)
SHOP = [{"host": "shop.example.com", "keeps": ["api.shop.example.com"]}, {"host": "192.0.2.7", "keeps": []},
        {"host": "old.api.shop.example.com", "keeps": []}, {"host": "stranger.test", "keeps": []}]
OUT = ["shop.example.com", "a.shop.example.com", "a.b.shop.example.com", "myapi.shop.example.com", "192.0.2.7",
       "old.api.shop.example.com", "x.old.api.shop.example.com", "stranger.test", "www.stranger.test"]
IN = ["example.com", "www.example.com", "notshop.example.com", "api.shop.example.com", "v1.api.shop.example.com",
      "192.0.2.8", "shop.example.com.www.example.com"]


class Bbot(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "s.yml"

    def bake(self, allowed, **preset):
        self.path.write_text(yaml.safe_dump(allowed.as_preset() | preset))
        return gate.resolve(["-p", str(PRESETS / "passive.yml"), str(self.path), "-n", NAME])

    def authorize(self, allowed, baked, **options):
        return gate.authorize(allowed, baked, NAME, False, NOON, **options)

    def refused(self, message):
        return self.assertRaisesRegex(KitError, message)

    def test_bbot_leaves_out_exactly_that(self):
        allowed = gate.without(make_scope(), SHOP)
        baked = self.bake(allowed)
        self.assertTrue(self.authorize(allowed, baked))
        same = assets.LeftOut(SHOP).by  # what the page and the register say
        for hosts, left_out in ((OUT, True), (IN, False)):
            for host in hosts:
                with self.subTest(host):
                    self.assertEqual(bool(same(host)), left_out)
                    for text in (host, f"http://{host}/", f"https://{host}:8443/a?b=http://shop.example.com/",
                                 f"{host}:22"):
                        self.assertEqual(baked.blacklisted(text), left_out, text)

    def test_it_never_allows_more(self):
        """With any exclusions, everything in scope was in scope without them."""
        for permission in (make_scope(), make_scope(blacklist=["api.shop.example.com"]), make_scope(strict=True)):
            before, after = self.bake(permission), self.bake(gate.without(permission, SHOP))
            for host in [*OUT, *IN, "evil.test", "10.0.0.1"]:
                self.assertLessEqual(after.in_scope(host), before.in_scope(host), host)
            self.assertEqual(after.target.target.inputs, before.target.target.inputs)

    def test_a_scan_that_forgets_one_is_refused(self):
        allowed = gate.without(make_scope(), SHOP)
        for entry in allowed.off_limits[len(allowed.blacklist):]:
            left = [e for e in allowed.off_limits if e != entry]
            with self.subTest(entry), self.refused("not yours"):
                self.authorize(allowed, self.bake(allowed, blacklist=left))

    def test_a_scan_that_starts_there_is_refused(self):
        allowed = gate.without(make_scope(), SHOP)
        for seed in ("shop.example.com", "a.shop.example.com", "192.0.2.7"):
            with self.subTest(seed), self.refused("would start at"):
                self.authorize(allowed, self.bake(allowed, seeds=[*allowed.targets, seed]), known=[seed])
        self.assertTrue(self.authorize(allowed, self.bake(allowed, seeds=[*allowed.targets, "api.shop.example.com"]),
                                       known=["api.shop.example.com"]))

    def test_a_target_of_the_permission_can_not_be_left_out(self):
        for host in ("example.com", "test"):
            with self.subTest(host), self.refused("."):
                gate.without(make_scope(targets=["example.com", "a.example.com"]), [{"host": host, "keeps": []}])
        # Off limits by the permission itself is something an admin wrote, and stays possible.
        odd = make_scope(blacklist=["example.com"], targets=["example.com", "other.com"])
        self.assertTrue(self.authorize(odd, self.bake(odd)))

    def test_only_plain_hosts(self):
        for row in ({"host": "RE:.*", "keeps": []}, {"host": "a.com|b", "keeps": []},
                    {"host": "192.0.2.0/24", "keeps": []},
                    {"host": "a.com", "keeps": ["b.com"]}, {"host": "a.com", "keeps": [".*.a.com"]}, {}, "a.com"):
            with self.subTest(row), self.refused("damaged"):
                gate.without(make_scope(), [row])

    def test_rechecks(self):
        allowed = gate.without(make_scope(), SHOP)
        with self.refused("not yours"):
            gate.may_recheck(allowed, "a.shop.example.com", NOON)
        with self.refused("192.0.2.7, which is marked as not yours"):
            gate.may_recheck(allowed, "www.example.com", NOON, active=True, addresses=["192.0.2.7"])
        gate.may_recheck(allowed, "api.shop.example.com", NOON)


class OwnChecks(unittest.TestCase):
    def test_certificates_are_not_read_there(self):
        from test_scan_checks import make_snapshot

        allowed = gate.without(scope.Scope("x", "J", dt.date(2099, 1, 1), ["example.com"]), SHOP)
        snap = make_snapshot(hosts={"www.example.com": ["192.0.2.7"]}, ports=[
            ("shop.example.com", 443), ("api.shop.example.com", 443), ("www.example.com", 443)])
        self.assertEqual(set(checks.places(allowed, snap)), {("api.shop.example.com", 443)})

    def test_a_lookalike_that_is_not_ours_is_still_a_lookalike(self):
        """Of course it is not ours. Without the lookup, the scan would call the finding fixed."""
        records = {**GOOD_MAIL, ("examp1e.com", "NS"): ["ns1.evil.test"], ("examp1e.com", "A"): ["198.51.100.1"]}
        allowed = gate.without(scope.Scope("x", "J", dt.date(2099, 1, 1), ["example.com"]),
                               [{"host": "examp1e.com", "keeps": []}])
        result = run(records, scope=allowed, known=[lookalike("examp1e.com")])
        self.assertTrue(found(result, "lookalike"))


class Scanner(Case):
    def test_bbot_gets_the_exclusions_and_the_log_names_them(self):
        self.scan(allowed=gate.without(make_scope(), SHOP))
        preset = self.preset()
        self.assertIn("192.0.2.7", preset["blacklist"])
        self.assertEqual(preset["targets"], ["example.com", "192.0.2.0/24"])
        said = next(line for line in self.said if line.startswith("Not yours:"))
        self.assertIn("shop.example.com", said)
        self.assertNotIn("REGEX", "\n".join(self.said))

    def test_an_issue_there_is_not_checked_again(self):
        from easm.recon import model

        finding = model.read("acme.lab.20270101-000000", [GIT | {"scope_description": "in-scope"}]).findings[0]
        issue = {**finding, "status": "open", "needs": []}
        allowed = gate.without(make_scope(), [{"host": "dev.example.com", "keeps": []}])
        from easm.scan import scanner

        with self.refused("not yours"):
            scanner.verify(self.job(allowed=allowed, verify=True, issue=issue))
        self.assertFalse(self.started())


del Case

if __name__ == "__main__":
    unittest.main()
