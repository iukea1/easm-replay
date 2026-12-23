"""The gate against the real BBOT. Nothing here scans. Runs in the scanner image, and is skipped without bbot."""
import ast
import datetime as dt
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

import easm.scan
from easm.recon import KitError, limits, modules, scope
from easm.scan import PRESETS, gate

NAME = "x.test.20300101-000000"
MONDAY_NOON = dt.datetime(2029, 1, 1, 12, tzinfo=dt.timezone.utc)
SLOW = limits.Limits(max_rate=20)


def make_scope(**changes):
    values = {
        "name": "x",
        "granted_by": "Jane",
        "expires": dt.date(2030, 1, 1),
        "targets": ["Example.com", "192.0.2.0/24"],
        "blacklist": ["legacy.example.com"],
        "max_intensity": "standard",
    }
    return gate.guarded(scope.Scope(**{**values, **changes}))


@unittest.skipUnless(importlib.util.find_spec("bbot"), "needs BBOT")
class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)

    def refused(self, message):
        return self.assertRaisesRegex(KitError, message)

    def run_(self, scope_, *extra, profile="passive", interactive=False, now=MONDAY_NOON, **options):
        path = self.tmp / "scope.yml"
        path.write_text(yaml.safe_dump(scope_.as_preset()))
        args = ["-p", str(PRESETS / f"{profile}.yml"), str(path), "-n", NAME, *extra]
        return gate.authorize(scope_, gate.resolve(args), NAME, interactive, now, **options)

    def recheck(self, scope_, host, *extra, seeds=None, seeds_given=None, profile="lab", interactive=False, **preset):
        seeds = seeds or [f"http://{host}:8081/"]
        path = self.tmp / "recheck.yml"
        narrowed = {"targets": [host], "seeds": seeds_given or seeds, "config": {"scope": {"strict": True}}}
        path.write_text(yaml.safe_dump(narrowed | {"blacklist": scope_.blacklist} | preset))
        baked = gate.resolve(["-p", str(PRESETS / f"{profile}.yml"), str(path), "-n", NAME, *extra])
        return gate.authorize_recheck(scope_, host, seeds, baked, NAME, interactive, MONDAY_NOON)


class Scans(Case):
    def test_allowed_scans(self):
        self.assertEqual(gate.intensity(self.run_(make_scope())), "passive")
        self.assertEqual(gate.intensity(self.run_(make_scope(), profile="standard")), "standard")
        self.assertIn("nuclei", self.run_(make_scope(max_intensity="full"), profile="full", interactive=True))

    def test_harmless_bbot_options_pass(self):
        self.run_(make_scope(), "-c", "web.http_timeout=5", "-b", "also-excluded.example.com")

    def test_expired(self):
        with self.refused("expired"):
            self.run_(make_scope(), now=dt.datetime(2030, 1, 2, tzinfo=dt.timezone.utc))

    def test_every_way_to_widen_a_scan_is_refused(self):
        for extra, message in [
            (["-t", "evil.example"], "targets differ"),
            (["-tevil.example"], "targets differ"),
            (["--targ", "evil.example"], "targets differ"),  # argparse accepts abbreviations
            (["-s", "evil.example"], "seeds"),
            (["-c", "scope.search_distance=1"], "search_distance"),
            (["-n", "other"], "scan name"),
        ]:
            with self.subTest(extra), self.refused(message):
                self.run_(make_scope(), *extra)

    def authorize_seeds(self, allowed, seeds, known):
        path = self.tmp / "scope.yml"
        path.write_text(yaml.safe_dump(allowed.as_preset() | {"seeds": seeds}))
        baked = gate.resolve(["-p", str(PRESETS / "passive.yml"), str(path), "-n", NAME])
        return gate.authorize(allowed, baked, NAME, False, MONDAY_NOON, known=known)

    def test_confirmed_assets_may_be_seeds_only_inside_the_permission(self):
        for seed, strict in [
            ("vpn.example.com", True),
            ("evil.example", False),
            ("example.com.evil.example", False),
            ("legacy.example.com", False),  # on the blacklist
            ("https://vpn.example.com/", False),  # only plain hosts
        ]:
            allowed = make_scope(strict=strict)
            with self.subTest(seed), self.refused("outside the permission"):
                self.authorize_seeds(allowed, [*allowed.targets, seed], [seed])
        allowed = make_scope()
        with self.refused("seeds that are neither"):
            self.authorize_seeds(allowed, [*allowed.targets, "AS1234"], ["AS1234"])
        for seed in ("vpn.example.com", "192.0.2.7"):
            with self.subTest(seed):
                self.assertTrue(self.authorize_seeds(allowed, [*allowed.targets, seed], [seed]))
                with self.refused("neither in the permission nor confirmed"):
                    self.authorize_seeds(allowed, [*allowed.targets, seed], [])
                with self.refused("doesn't start at every target"):
                    self.authorize_seeds(allowed, [seed], [seed])

    def test_targets_hidden_in_a_profile(self):
        (self.tmp / "scope.yml").write_text(yaml.safe_dump(make_scope().as_preset()))
        (self.tmp / "sneaky.yml").write_text("targets: [evil.example]\nmodules: [http]\n")
        baked = gate.resolve(["-p", str(self.tmp / "sneaky.yml"), str(self.tmp / "scope.yml"), "-n", NAME])
        with self.refused("targets differ"):
            gate.authorize(make_scope(), baked, NAME, False, MONDAY_NOON)

    def test_louder_modules_cannot_be_added(self):
        for module in ("nuclei", "portscan"):
            with self.subTest(module), self.refused("'full' intensity"):
                self.run_(make_scope(), "-m", module, profile="lab")
        # The profile's own filters win over -m, before the gate is even needed.
        self.assertNotIn("nuclei", self.run_(make_scope(), "-m", "nuclei", profile="standard"))

    def test_strict_scope_cannot_be_turned_off(self):
        self.run_(make_scope(strict=True))
        with self.refused("strict_scope"):
            self.run_(make_scope(strict=True), "-c", "scope.strict=false")

    def test_intensity_ceiling(self):
        with self.refused("only allows 'passive'"):
            self.run_(make_scope(max_intensity="passive"), profile="standard")

    def test_invasive_never_runs_unattended(self):
        with self.refused("need a person"):
            self.run_(make_scope(max_intensity="full"), profile="full", interactive=False)

    def test_bbot_errors_are_readable(self):
        with self.refused("BBOT rejected"):
            self.run_(make_scope(), "-p", "web-basic")

    def test_a_stop_is_refused_with_its_reason(self):
        with self.refused("^stopped by Sam$"):
            self.run_(make_scope(), stopped="stopped by Sam")

    def test_only_inside_the_allowed_hours(self):
        night = make_scope(limits=limits.Limits(hours=(22 * 60, 6 * 60)))
        with self.refused("may only be scanned 22:00-06:00 UTC. Try again after 2029-01-01 22:00"):
            self.run_(night)
        self.run_(night, now=MONDAY_NOON.replace(hour=23))

    def test_hours_that_never_come(self):
        """A change of the clock can swallow a window."""
        s = make_scope(limits=limits.Limits(hours=(60, 120)))
        with mock.patch.object(limits.Limits, "is_open", lambda *_: False), \
                mock.patch.object(limits.Limits, "next_change", lambda *_: None):
            with self.assertRaises(KitError) as refusal:
                gate.in_force(s, MONDAY_NOON)
        self.assertIn("may only be scanned", str(refusal.exception))
        self.assertNotIn("Try again", str(refusal.exception))

    def test_the_rate_reaches_bbot(self):
        everything = make_scope(max_intensity="full", limits=SLOW)
        self.assertIn("nuclei", self.run_(everything, profile="full", interactive=True))
        self.run_(everything, "-c", "web.http_rate_limit=5", profile="full", interactive=True)

    def test_a_faster_scan_is_refused(self):
        for setting in [
            "web.http_rate_limit=0",
            "web.http_rate_limit=21",
            "dns.brute_rate_limit=0",
            "modules.nuclei.ratelimit=150",
            "modules.portscan.rate=300",
            "modules.webbrute_shortnames.rate=0",
            "modules.gowitness.threads=0",
        ]:
            with self.subTest(setting), self.refused(setting.split("=")[0]):
                allowed = make_scope(max_intensity="full", limits=SLOW)
                self.run_(allowed, "-c", setting, profile="full", interactive=True)

    def test_modules_without_a_speed_limit_are_refused(self):
        with self.refused("legba, medusa can't keep to"):
            allowed = make_scope(max_intensity="full", limits=SLOW)
            self.run_(allowed, "-m", "legba", "medusa", profile="lab", interactive=True)

    def test_suppliers_are_only_watched(self):
        self.assertTrue(self.run_(make_scope(kind="supplier", max_intensity="passive")))
        # Even if someone builds a Scope that the parser would have refused.
        with self.refused("is a supplier"):
            self.run_(make_scope(kind="supplier"), profile="standard")

    def test_edited_files_are_read_again(self):
        path = self.tmp / "p.yml"
        path.write_text("modules: [http]")
        self.assertEqual(set(gate.module_flags(gate.resolve(["-p", str(path)]))), {"http"})
        path.write_text("modules: [nuclei]\nconfig: {scope: {search_distance: 1}}")
        baked = gate.resolve(["-p", str(path)])
        self.assertIn("nuclei", gate.module_flags(baked))
        self.assertEqual(baked.config["scope"]["search_distance"], 1)
        from bbot.core import CORE

        with mock.patch.object(CORE.files_config, "get_custom_config", lambda: {"scope": {"search_distance": 2}}):
            self.assertEqual(gate.resolve(["-m", "http"]).config["scope"]["search_distance"], 2)


class OurOwnNetwork(Case):
    PRIVATE = ["10.1.2.3", "127.0.0.1", "169.254.169.254", "172.17.0.1", "192.168.1.1", "100.100.100.200",
               "168.63.129.16", "0.0.0.0", "::1", "fd00:ec2::254", "fe80::1", "::ffff:10.0.0.1", "64:ff9b::a00:1",
               "2002:a00:1::"]  # fmt: skip

    def test_a_scan_without_the_exclusion_is_refused(self):
        bare = scope.Scope(name="x", granted_by="Jane", expires=dt.date(2030, 1, 1), targets=["example.com"])
        with self.refused("does not exclude private addresses"):
            self.run_(bare)
        self.assertTrue(self.run_(bare, lab=True))

    def test_bbot_sees_every_private_address_as_blacklisted(self):
        allowed = make_scope()
        (self.tmp / "s.yml").write_text(yaml.safe_dump(allowed.as_preset()))
        baked = gate.resolve(["-p", str(PRESETS / "passive.yml"), str(self.tmp / "s.yml"), "-n", NAME])
        for address in self.PRIVATE:
            with self.subTest(address):
                self.assertTrue(baked.blacklisted(address))
                with self.refused("which is on the blacklist"):
                    gate.may_recheck(allowed, "dev.example.com", MONDAY_NOON, active=True, addresses=[address])
        for address in ("192.0.2.7", "1.1.1.1", "2606:4700::1111"):
            self.assertFalse(baked.blacklisted(address))

    def test_a_private_seed_is_refused(self):
        allowed = make_scope(targets=["example.com", "10.0.0.0/24"])
        with self.refused("outside the permission"):
            Scans.authorize_seeds(self, allowed, [*allowed.targets, "10.0.0.7"], ["10.0.0.7"])


class Rechecks(Case):
    def test_one_host_inside_the_scope_can_be_checked_again(self):
        for host in ("example.com", "dev.example.com", "192.0.2.7"):
            with self.subTest(host):
                self.assertIn("git", self.recheck(make_scope(), host))

    def test_a_narrowed_scan_is_not_a_normal_scan(self):
        """The normal way in keeps asking for exactly the permitted targets."""
        path = self.tmp / "narrow.yml"
        path.write_text(yaml.safe_dump(make_scope(targets=["dev.example.com"]).as_preset()))
        baked = gate.resolve(["-p", str(PRESETS / "lab.yml"), str(path), "-n", NAME])
        with self.refused("targets differ"):
            gate.authorize(make_scope(), baked, NAME, False, MONDAY_NOON)

    def test_rechecks_that_are_refused(self):
        for changes, host, message in [
            ({}, "evil.example", "outside the permission"),
            ({}, "notexample.com", "outside the permission"),
            ({}, "198.51.100.1", "outside the permission"),
            ({"strict": True}, "dev.example.com", "outside the permission"),
            ({}, "legacy.example.com", "blacklist"),
            ({}, "old.legacy.example.com", "blacklist"),
            ({"blacklist": ["192.0.2.0/28"]}, "192.0.2.7", "blacklist"),
            ({"kind": "supplier", "max_intensity": "passive"}, "example.com", "is a supplier"),
            ({"expires": dt.date(2028, 1, 1)}, "example.com", "expired"),
            ({"limits": limits.Limits(hours=(0, 60))}, "example.com", "may only be scanned"),
            ({"max_intensity": "passive"}, "example.com", "only allows 'passive'"),
            ({"limits": SLOW}, "example.com", "rate_limit is unlimited"),
        ]:
            with self.subTest(changes=changes, host=host), self.refused(message):
                self.recheck(make_scope(**changes), host)

    def test_a_recheck_needs_one_plain_host(self):
        for host in ("", "192.0.2.0/24", "example.com/path", "example.com -t evil.example", "-t"):
            with self.subTest(host), self.refused("no single host"):
                gate.may_recheck(make_scope(), host, MONDAY_NOON)

    def test_a_stopped_target_is_not_checked_again(self):
        with self.refused("halt"):
            gate.may_recheck(make_scope(), "example.com", MONDAY_NOON, stopped="halt")

    def test_passive_permissions_allow_no_connections(self):
        quiet = make_scope(max_intensity="passive")
        gate.may_recheck(quiet, "example.com", MONDAY_NOON)
        with self.refused("only allows passive"):
            gate.may_recheck(quiet, "example.com", MONDAY_NOON, active=True)

    def test_a_recheck_cannot_be_widened(self):
        for extra, preset, message in [
            (["-t", "www.example.com"], {}, "other targets"),
            (["-s", "http://www.example.com/"], {}, "seeds outside"),
            (["-s", "http://dev.example.com/other"], {}, "seeds outside"),
            ([], {"config": {"scope": {"strict": False}}}, "strict scope"),
            ([], {"blacklist": []}, "drops blacklist"),
            (["-c", "scope.search_distance=1"], {}, "search_distance"),
            (["-n", "other"], {}, "scan name"),
            (["-m", "nuclei"], {}, "'full' intensity"),
        ]:
            with self.subTest(extra=extra, preset=preset), self.refused(message):
                self.recheck(make_scope(), "dev.example.com", *extra, **preset)

    def test_an_invasive_recheck_needs_a_person(self):
        s = make_scope(max_intensity="full")
        with self.refused("need a person"):
            self.recheck(s, "example.com", profile="full")
        self.assertIn("nuclei", self.recheck(s, "example.com", profile="full", interactive=True))

    def test_recheck_seeds_are_compared_as_bbot_writes_them(self):
        for asked in ("https://dev.example.com:443/", "http://dev.example.com:80//a//b?q=1", "dev.example.com:22"):
            with self.subTest(asked):
                self.assertTrue(self.recheck(make_scope(), "dev.example.com", seeds=[asked]))

    def test_rechecks_with_other_seeds_are_refused(self):
        for seeds in [
            ["https://dev.example.com/", "https://evil.example/"],
            ["https://dev.example.com:8443/"],
            ["http://dev.example.com/"],
            ["https://dev.example.com/", "https://dev.example.com/more"],
            ["https://sub.dev.example.com/"],
        ]:
            with self.subTest(seeds), self.refused("seeds outside"):
                self.recheck(make_scope(), "dev.example.com", seeds=["https://dev.example.com/"], seeds_given=seeds)
        with self.refused("seeds outside"):  # even when it was asked for
            self.recheck(make_scope(), "dev.example.com", seeds=["https://evil.example/"])

    def test_recheck_refuses_an_address_on_the_blacklist(self):
        s = make_scope(targets=["example.com"], blacklist=["203.0.113.0/24"])
        gate.may_recheck(s, "dev.example.com", active=True, addresses=["192.0.2.1"])
        with self.refused("203.0.113.5, which is on the blacklist"):
            gate.may_recheck(s, "dev.example.com", active=True, addresses=["192.0.2.1", "203.0.113.5"])


class Profiles(Case):
    def test_every_profile_keeps_what_its_name_promises(self):
        """An upstream flag change must fail here instead of quietly making a profile louder."""
        for name in ("passive", "standard", "full"):
            with self.subTest(name):
                flags = gate.module_flags(gate.resolve(["-p", str(PRESETS / f"{name}.yml")]))
                self.assertEqual(gate.intensity(flags), name)
                self.assertEqual(bool(gate.with_flag(flags, "invasive")), name == "full")

    def constant(self, file, name):
        """A constant of a module that needs PostgreSQL, which this image does not have."""
        path = Path(easm.scan.__file__).parent.parent / file
        if not path.is_file():
            self.skipTest(f"{file} is not in this image")
        for node in ast.parse(path.read_text()).body:
            if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == name:
                value = node.value
                return ast.literal_eval(value)
        raise AssertionError(f"{file} has no {name}")

    def test_what_people_were_told_is_what_runs(self):
        """The web service shows and judges the profiles without BBOT, from constants."""
        for name, about in self.constant("jobs.py", "PROFILES").items():
            with self.subTest(name):
                flags = gate.module_flags(gate.resolve(["-p", str(PRESETS / f"{name}.yml")]))
                self.assertEqual(about["intensity"], gate.intensity(flags))
                self.assertEqual(about["invasive"], bool(gate.with_flag(flags, "invasive")))
                self.assertEqual(about["modules"], len(flags))

    def test_loud_and_invasive_modules_are_known(self):
        flags = gate.module_flags(gate.resolve(["-p", str(PRESETS / "full.yml")]))
        for name, flag in (("INVASIVE", "invasive"), ("LOUD", "loud")):
            with self.subTest(name):
                self.assertLessEqual(set(gate.with_flag(flags, flag)), getattr(modules, name))


if __name__ == "__main__":
    unittest.main()
