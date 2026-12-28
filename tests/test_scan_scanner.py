"""A stand-in for the bbot command writes small results. The gate and its parser are the real ones."""
import dataclasses
import datetime as dt
import importlib.util
import inspect
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import yaml

if not importlib.util.find_spec("bbot"):
    raise unittest.SkipTest("needs BBOT: runs in the scanner image")

from easm.recon import KitError, health, limits, model, scope
from easm.scan import checks, gate, runner, scanner, spool, tools

FAKE = """#!{python}
import json, os, pathlib, signal, sys, time
args = sys.argv
name, out = args[args.index("-n") + 1], pathlib.Path(args[args.index("-o") + 1])
plan = json.loads(pathlib.Path(__file__).with_name("plan.json").read_text())
preset = pathlib.Path(args[args.index("-n") - 1]).read_text()
pathlib.Path(__file__).with_name("seen.json").write_text(json.dumps(
    {{"args": args, "env": dict(os.environ), "stdin": sys.stdin.read(), "preset": preset,
      "networks": json.loads(pathlib.Path(args[1]).read_text())["networks"]}}))
order = json.loads(pathlib.Path(args[1]).read_text())
if not plan.get("unbounded"):
    pathlib.Path(order["skipped"]).write_text("".join(json.dumps(row) + "\\n" for row in plan.get("skipped", [])))
folder = out / name
folder.mkdir(parents=True)
if plan.get("stubborn"):
    signal.signal(signal.SIGINT, signal.SIG_IGN)
scan = lambda status: {{"type": "SCAN", "data_json": {{"status": status, "preset": {{"modules": []}}}}}}
with (folder / "output.json").open("w") as f:
    for event in [scan("RUNNING"), *plan.get("events", [])]:
        f.write(json.dumps(event) + "\\n")
    f.flush()
    for line in [*([] if plan.get("silent") else ["[INFO] Starting"]), *plan.get("lines", [])]:
        print(line, flush=True)
    try:
        time.sleep(plan.get("sleep", 0))
    except KeyboardInterrupt:
        print("[WARN] Aborting scan", flush=True)
        if not plan.get("finishes_anyway"):
            sys.exit(0)
    if not plan.get("unfinished"):
        f.write(json.dumps(scan("FINISHED")) + "\\n")
sys.exit(plan.get("code", 0))
"""

URL = "http://dev.example.com:8080/"
SITE = {"type": "URL", "host": "dev.example.com", "port": 8080, "module": "http", "tags": ["status-200"],
        "data_json": {"url": URL}}
GIT = {"type": "FINDING", "host": "dev.example.com", "port": 8080, "module": "git",
       "data_json": {"name": "Exposed .git config", "url": f"{URL}app/.git/config", "severity": "MEDIUM",
                     "description": "x"}}
PORT = {"type": "OPEN_TCP_PORT", "host": "dev.example.com", "port": 8080, "data": "dev.example.com:8080"}
REDIS = {"type": "FINDING", "host": "192.0.2.7", "port": 6379, "module": "nuclei",
         "data_json": {"name": "Open Redis", "host": "192.0.2.7", "severity": "HIGH", "description": "x"}}


def answer(status, path=""):
    return {**SITE, "tags": [f"status-{status}"], "data_json": {"url": URL + path}}


def make_scope(**changes):
    values = {"name": "acme", "granted_by": "Jane", "expires": dt.date(2199, 1, 1),
              "targets": ["example.com", "192.0.2.0/24"], "max_intensity": "full"}
    return gate.guarded(scope.Scope(**{**values, **changes}))


class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        self.home = self.tmp / "bin"
        self.home.mkdir()
        script = self.home / "bbot"
        script.write_text(FAKE.format(python=sys.executable))
        script.chmod(0o755)
        self.patch(scanner, "BBOT", [str(script)])
        self.patch(checks, "run", lambda *a, **k: {"findings": [], "failed": {}, "ran": ["email"]})
        self.patch(tools, "run", lambda *a, **k: {"events": [], "facts": {}, "ran": [], "failed": {}})
        self.patch(checks, "_resolver", lambda: self.fail("a test must not ask DNS"))
        self.why, self.said, self.number = None, [], 0
        self.plan()

    def patch(self, *args):
        patch = mock.patch.object(*args)
        patch.start()
        self.addCleanup(patch.stop)

    def plan(self, **what):
        (self.home / "plan.json").write_text(json.dumps(what))
        (self.home / "seen.json").unlink(missing_ok=True)

    def started(self):
        return (self.home / "seen.json").exists()

    def seen(self):
        return json.loads((self.home / "seen.json").read_text())

    def preset(self):
        return yaml.safe_load(self.seen()["preset"])

    def job(self, profile="lab", allowed=None, verify=False, **options):
        self.number += 1
        name = f"acme.{'verify-' if verify else ''}{profile}.20270101-{self.number:06d}"
        options = {"networks": ["192.0.2.0/24"], "emit": self.said.append, "stopped": lambda: self.why, **options}
        return scanner.Job(name=name, scope=allowed or make_scope(), profile=profile, out=self.tmp / "out", **options)

    def scan(self, *args, **options):
        job = self.job(*args, **options)
        scanner.scan(job)
        return job

    def refused(self, message):
        return self.assertRaisesRegex(KitError, message)

    def kit(self, job):
        return json.loads((job.folder / "kit.json").read_text())

    def snapshot(self, job):
        return scanner._read(job)

    def issue(self, event=GIT, profile="lab"):
        """The issue on record that a scan with this event leads to."""
        self.plan(events=[event])
        found = self.snapshot(self.scan(profile, interactive=True)).findings[0]
        self.plan()
        return {**found, "profile": profile, "path": found.get("path") or []}

    def verify(self, issue, profile="lab", **options):
        job = self.job(profile, verify=True, issue=issue, **options)
        return scanner.verify(job)[0]


class Scans(Case):
    def test_a_scan(self):
        self.plan(events=[SITE, GIT],
                  lines=["\x1b[31m[INFO]\x1b[0m Setup soft-failed for otx: No API key set", "[URL]  x"])
        with mock.patch.dict(os.environ, {"_BBOT_ANYTHING": "1"}):
            job = self.scan()
        self.assertIn("Target:     example.com, 192.0.2.0/24", self.said)
        self.assertIn("[INFO] Setup soft-failed for otx: No API key set", self.said)
        self.assertEqual((job.folder / "console.log").read_text(),
                         "[INFO] Starting\n[INFO] Setup soft-failed for otx: No API key set\n")
        kit = self.kit(job)
        self.assertLessEqual({"git", "http", "excavate", "email"}, set(kit["modules"]))
        self.assertEqual(health.report(scanner._logs(job), kit["failed"])["skipped"], {"otx": "No API key set"})
        seen = self.seen()
        self.assertEqual(seen["stdin"], "")  # BBOT must never wait on its own prompt
        self.assertNotIn("--yes", seen["args"])  # it would also trust custom module folders
        self.assertIn("--no-deps", seen["args"])  # everything is in the image
        self.assertFalse([key for key in seen["env"] if key.startswith("_BBOT_")])  # or it writes empty log files
        self.assertEqual([f["name"] for f in self.snapshot(job).findings], ["Exposed .git config"])

    def test_our_own_network_is_excluded_but_not_mentioned(self):
        self.scan(allowed=make_scope(blacklist=["old.example.com"]))
        self.assertIn("Excluded:   old.example.com", self.said)
        self.assertLessEqual({"10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16"}, set(self.preset()["blacklist"]))

    def test_without_the_exclusion_nothing_starts(self):
        plain = dataclasses.replace(make_scope(), blacklist=[])
        with self.refused("does not exclude private"):
            self.scan(allowed=plain)
        self.assertFalse(self.started())
        self.scan(allowed=plain, lab=True)
        self.assertTrue(self.started())

    def test_known_assets_are_starting_points_and_keep_their_history(self):
        self.scan()
        self.assertNotIn("seeds", self.preset())
        origins = {"dev.example.com": [{"host": "dev.example.com", "module": "crt"}]}
        job = self.scan(seeds=["vpn.example.com", "dev.example.com"], origins=origins)
        self.assertEqual(self.preset()["targets"], ["example.com", "192.0.2.0/24"])
        self.assertEqual(self.preset()["seeds"], ["example.com", "192.0.2.0/24", "vpn.example.com", "dev.example.com"])
        self.assertTrue(any("2 known assets" in line for line in self.said))
        self.assertEqual(json.loads((job.folder / "origins.json").read_text()), origins)

    def test_a_seed_outside_the_permission(self):
        with self.refused("outside the permission"):
            self.scan(seeds=["elsewhere.test"])
        self.assertFalse(self.started())

    def test_unknown_profiles(self):
        for profile in ("nope", "../presets/lab", "/etc/passwd", ""):
            with self.subTest(profile), self.refused("no profile"):
                self.scan(profile)

    def test_secrets_are_masked(self):
        secret = "Raw result: [AKIAABCDEFGHIJKLMNOP]"
        self.plan(lines=[f"[FINDING]           \tFound. {secret}\ttrufflehog\t(in-scope)", f"[WARN] {secret} hunter22"])
        job = self.scan(secrets=["hunter22"])
        self.assertIn("[FINDING]           \tFound. Raw result: [AKI…OP]\ttrufflehog\t(in-scope)", self.said)
        everything = "\n".join(self.said) + (job.folder / "console.log").read_text()
        self.assertNotIn("ABCDEFGHIJKL", everything)
        self.assertNotIn("hunter22", everything)

    def test_a_mistake_in_a_rule_shows_before_the_scan(self):
        with self.assertRaises(KitError):
            self.scan(rules=[{"id": "x", "nonsense": 1}])
        self.assertFalse(self.started())

    def test_certificates_are_read_only_in_active_scans(self):
        for profile, kind, active in (("passive", "owned", False), ("lab", "owned", True),
                                      ("passive", "supplier", False)):
            asked = []
            with self.subTest(profile=profile, kind=kind), mock.patch.object(
                    checks, "run", lambda s, snap, active, **_: asked.append(active) or
                    {"findings": [], "failed": {}, "ran": []}):
                self.scan(profile, make_scope(kind=kind, max_intensity="passive" if kind == "supplier" else "full"))
            self.assertEqual(asked, [active])

    def test_places_without_a_certificate_are_written_down(self):
        found = {"findings": [], "failed": {}, "ran": [], "silent": ["dev.example.com:443"]}
        with mock.patch.object(checks, "run", lambda *a, **k: found):
            self.assertEqual(self.kit(self.scan())["silent"], ["dev.example.com:443"])


class Tools(Case):
    def test_what_the_tools_find_belongs_to_the_scan(self):
        site = {**SITE, "host": "new.example.com", "port": 443, "module": "httpx",
                "data_json": {"url": "https://new.example.com/"}}
        asked, checked = [], []

        def run(allowed, events, name, profile, **options):
            asked.append((events, name, profile, options["networks"], options["may_continue"]()))
            return {"events": [site], "facts": {"web": ["x"]}, "ran": ["httpx"], "failed": {"tlsx": "exit code 1"}}

        self.patch(tools, "run", run)
        self.patch(checks, "run", lambda s, snap, active, **_: checked.extend(snap.sites) or
                   {"findings": [], "failed": {}, "ran": ["email"], "tls": [{"host": "new.example.com"}]})
        self.plan(events=[SITE])
        job = self.scan()
        (events, name, profile, networks, why), = asked
        self.assertIn(SITE, events)
        self.assertEqual((name, profile, networks, why), (job.name, "lab", ["192.0.2.0/24"], None))
        self.assertIn("https://new.example.com:443", checked)  # so its certificate is read too
        snap, kit = self.snapshot(job), self.kit(job)
        self.assertTrue(snap.finished)
        self.assertEqual(len(snap.sites), 2)
        self.assertLessEqual({"http", "httpx", "email"}, set(kit["modules"]))
        self.assertEqual((kit["failed"], kit["tools"], kit["tls"]),
                         ({"tlsx": "exit code 1"}, {"web": ["x"]}, [{"host": "new.example.com"}]))
        model.read(job.name, [], extra=kit)  # today's reader has no problem with the new parts

    def test_a_rule_about_what_they_found_can_be_checked_again(self):
        issue = {**self.issue(), "module": "rule-x", "rule": "1", "needs": ["httpx", "subfinder"]}
        self.patch(scanner, "_rules", lambda job: {"rule-x": {"mark": "1"}})
        self.patch(scanner.rules, "findings", lambda *_: [])
        self.plan(events=[SITE])
        self.assertEqual(self.verify(issue), "gone")

    def test_a_recheck_uses_none_of_them(self):
        issue = self.issue()
        self.patch(tools, "run", lambda *a, **k: self.fail("a recheck looks at one place only"))
        self.plan(events=[SITE])
        self.verify(issue)


class NameGuessing(Case):
    """BBOT asks thousands of DNS questions for it, one after the other when the agreed speed is low."""

    def guessed(self, profile, rate, **about):
        """(the guessing modules that ran, those left out, what the scan's health says)"""
        allowed = make_scope(limits=limits.Limits(max_rate=rate), **about)
        job = self.scan(profile, allowed, interactive=True)
        kit = self.kit(job)
        excluded = set(self.preset().get("exclude_modules", []))
        ran = scanner.GUESSING & set(kit["modules"])
        self.assertFalse(ran & excluded)
        return ran, excluded, health.report(scanner._logs(job), kit["failed"])

    def test_a_slow_scan_leaves_it_out_and_says_so(self):
        for profile, modules in (("standard", {"dnscommonsrv"}), ("full", scanner.GUESSING)):
            with self.subTest(profile=profile):
                ran, excluded, report = self.guessed(profile, 1)
                self.assertEqual((ran, excluded), (set(), modules))
                self.assertEqual(set(report["failed"]), modules)
                self.assertIn("1 requests/s", report["failed"]["dnscommonsrv"])
                self.assertEqual(report["blind"], ["Subdomains found by guessing may be missing"])

    def test_a_faster_scan_keeps_it(self):
        for rate in (scanner.GUESSING_RATE, None):
            with self.subTest(rate=rate):
                self.assertEqual(self.guessed("standard", rate)[:2], ({"dnscommonsrv"}, set()))
        self.assertEqual(self.guessed("standard", scanner.GUESSING_RATE - 1)[0], set())

    def test_twenty_a_second_is_too_slow(self):
        """In a real scan, one domain took longer than the hour that BBOT gives it."""
        self.assertEqual(self.guessed("full", 20)[0], set())

    def test_a_strict_scope_needs_no_guesses_and_misses_nothing(self):
        for rate in (1, None):
            with self.subTest(rate=rate):
                ran, excluded, report = self.guessed("full", rate, strict=True)
                self.assertEqual((ran, excluded), (set(), scanner.GUESSING))
                self.assertEqual((report["failed"], report["blind"]), ({}, []))

    def test_nothing_is_missing_from_a_profile_that_never_guesses(self):
        ran, excluded, report = self.guessed("passive", 1)
        self.assertEqual((ran, excluded, report["blind"]), (set(), set(), []))


class SilentWeb(Case):
    """In a real scan the network gave way at the start. It ended well, with seven web servers and no website."""

    def blind(self, *events, profile="standard", failed={}):
        self.plan(events=events)
        ran = [tool for tool in tools.PROFILES[profile] if tool == "httpx"]
        self.patch(tools, "run", lambda *a, **k: {"events": [], "facts": {}, "ran": ran, "failed": failed})
        job = self.scan(profile, interactive=True)
        return health.report(scanner._logs(job), self.kit(job)["failed"])

    def test_web_ports_without_any_website_are_a_blind_spot(self):
        ports = [{**PORT, "port": port, "data": f"dev.example.com:{port}"} for port in (80, 443, 22)]
        report = self.blind(*ports)
        for module in ("http", "httpx"):  # both look for websites
            self.assertEqual(report["failed"][module], "none of 2 web servers answered, so the network may have failed")
        self.assertIn("Websites may be missing", report["blind"])

    def test_what_httpx_says_itself_counts_more(self):
        web = {**PORT, "port": 80, "data": "dev.example.com:80"}
        failed = self.blind(web, failed={"httpx": "exit code 2"})["failed"]
        self.assertEqual((failed["httpx"], "http" in failed), ("exit code 2", True))

    def test_one_website_is_enough(self):
        web = {**PORT, "port": 80, "data": "dev.example.com:80"}
        self.assertFalse({"http", "httpx"} & self.blind(web, SITE)["failed"].keys())

    def test_nothing_to_visit_and_nobody_visiting_is_no_gap(self):
        self.assertFalse({"http", "httpx"} & self.blind({**PORT, "port": 22, "data": "dev.example.com:22"})["failed"].keys())
        web = {**PORT, "port": 80, "data": "dev.example.com:80"}
        self.assertFalse({"http", "httpx"} & self.blind(web, profile="passive")["failed"].keys())


class PortProbes(Case):
    """Only in networks that the operator approved, see test_scan_bounded for BBOT's part."""

    def test_what_was_left_out_is_a_blind_spot(self):
        self.plan(events=[SITE], skipped=[["portscan", "8.8.8.8/32"], ["portscan", "8.8.4.4/32"]])
        job = self.scan()
        self.assertEqual(self.seen()["networks"], ["192.0.2.0/24"])
        report = health.report(scanner._logs(job), self.kit(job)["failed"])
        self.assertEqual(report["failed"], {
            "portscan": "2 not probed, such as 8.8.8.8/32: the operator has not approved the network"})
        self.assertIn("Open ports may be missing", report["blind"])

    def test_a_scan_without_the_limits_does_not_count(self):
        self.plan(events=[SITE], unbounded=True)
        job = self.job()
        with self.refused("did not finish"):
            scanner.scan(job)
        self.assertFalse(self.snapshot(job).finished)

    def test_a_service_at_a_strangers_address_is_not_contacted(self):
        issue = self.issue(REDIS, "full")
        rule = {**issue, "module": "rule-x", "rule": "1", "needs": ["portscan"]}
        with mock.patch.object(scanner.asyncio, "open_connection", side_effect=AssertionError("it connected")):
            for about in (issue, rule):
                for networks in ([], ["192.0.3.0/24"], ["10.0.0.0/8", "192.0.2.6/32"]):
                    with self.subTest(module=about["module"], networks=networks):
                        job = self.job("full", verify=True, issue=about, networks=networks, interactive=True)
                        result, detail = scanner.verify(job)
                        self.assertEqual(result, "inconclusive")
                        self.assertIn("in no network that the operator approved", detail)
        self.assertFalse(self.started())

    def test_one_foreign_address_is_enough(self):
        async def lookup(name, kind):
            return ["192.0.2.5", "8.8.8.8"] if kind == "A" else []

        issue = {**self.issue(REDIS, "full"), "module": "rule-x", "rule": "1", "needs": [], "host": "db.example.com"}
        with mock.patch.object(checks, "_resolver", lambda: lookup), \
                mock.patch.object(scanner.asyncio, "open_connection", side_effect=AssertionError("it connected")):
            self.assertEqual(self.verify(issue, "full"), "inconclusive")

    def test_an_approved_port_is_checked(self):
        issue = {**self.issue(REDIS, "full"), "module": "rule-x", "rule": "1", "needs": []}
        with mock.patch.object(scanner.asyncio, "open_connection", side_effect=ConnectionRefusedError):
            self.assertEqual(self.verify(issue, "full"), "gone")

    def test_a_recheck_that_was_left_out_proves_nothing(self):
        issue = self.issue(REDIS, "full")
        self.plan(events=[{"type": "PROTOCOL", "host": "192.0.2.7", "port": 6379, "data_json": {"protocol": "REDIS"}}],
                  skipped=[["fingerprintx", "192.0.2.7:6379"]])
        self.assertEqual(self.verify(issue, "full", interactive=True), "inconclusive")


class Confirmation(Case):
    def test_it_is_off_by_default(self):
        self.assertIs(inspect.signature(scanner.Job).parameters["interactive"].default, False)
        self.assertIs(inspect.signature(scanner.Job).parameters["lab"].default, False)

    def test_full_scans_need_a_confirmed_person(self):
        for given in (False, None, 1, "yes"):
            with self.subTest(given), self.refused("need a person"):
                self.scan("full", interactive=given)
        self.assertFalse(self.started())
        self.scan("full", interactive=True)
        self.assertTrue(self.started())

    def test_it_does_not_lift_the_ceiling(self):
        with self.refused("only allows 'standard'"):
            self.scan("full", make_scope(max_intensity="standard"), interactive=True)


class Ends(Case):
    def unfinished(self, job):
        self.assertFalse(self.snapshot(job).finished)
        self.assertFalse((job.folder / "kit.json").exists())

    def test_unfinished_scans_do_not_count(self):
        for plan in ({"unfinished": True}, {"code": 2}):
            self.plan(**plan, lines=["[ERRR] out of disk"])
            job = self.job()
            with self.subTest(plan), self.refused("did not finish.*out of disk"):
                scanner.scan(job)
            self.unfinished(job)

    def stop_when_started(self, line):
        if line == "[INFO] started":
            self.why = "Stopped by Sam."

    def test_the_emergency_stop(self):
        for finishes_anyway in (False, True):
            self.why = None
            self.plan(sleep=60, lines=["[INFO] started"], finishes_anyway=finishes_anyway)
            job, started = self.job(emit=self.stop_when_started), time.monotonic()
            with self.subTest(finishes_anyway), self.refused("ended early.*Stopped by Sam"):
                scanner.scan(job)
            self.assertLess(time.monotonic() - started, 8)
            self.unfinished(job)
        self.plan()
        with self.refused("Stopped by Sam"):
            self.scan()
        self.assertFalse(self.started())

    def test_bbot_is_killed_if_it_ignores_the_stop(self):
        self.patch(scanner, "GRACE", 0.5)
        self.plan(sleep=60, lines=["[INFO] started"], stubborn=True)
        job, started = self.job(emit=self.stop_when_started), time.monotonic()
        with self.refused("ended early"):
            scanner.scan(job)
        self.assertLess(time.monotonic() - started, 8)
        self.unfinished(job)

    def test_a_scan_ends_when_the_permission_does(self):
        for change in ("window", "expiry"):
            allowed = make_scope(limits=limits.Limits(max_rate=5)) if change == "window" else make_scope()
            self.plan(sleep=60, lines=["[INFO] started"])

            def later(line):
                if line == "[INFO] started":
                    now = dt.datetime.now(dt.timezone.utc)
                    if change == "window":  # a window that closed a minute ago
                        minute = now.hour * 60 + now.minute
                        allowed.limits = limits.Limits(hours=((minute + 2) % 1440, (minute - 1) % 1440))
                    else:
                        allowed.expires = now.date() - dt.timedelta(days=1)

            job = self.job(allowed=allowed, emit=later)
            with self.subTest(change), self.refused("ended early.*(may only be scanned|expired)"):
                scanner.scan(job)
            self.unfinished(job)

    def test_an_interrupt_ends_bbot_in_order(self):
        self.plan(sleep=60, lines=["[INFO] started"], finishes_anyway=True)

        def interrupt(line):
            if line == "[INFO] started":
                raise KeyboardInterrupt

        job = self.job(emit=interrupt)
        with self.assertRaises(KeyboardInterrupt):
            scanner.scan(job)
        self.unfinished(job)

    def test_checks_can_be_stopped_too(self):
        seen = []

        def run(allowed, snapshot, active, *, known, may_continue):
            seen.append((list(known), may_continue()))
            self.why = "Stopped by Sam."
            return {"findings": [], "failed": {"email": may_continue()}, "ran": ["email"]}

        with mock.patch.object(checks, "run", run):
            job = self.scan()
        self.assertEqual(seen, [([], None)])
        self.assertIn("Stopped by Sam", self.kit(job)["failed"]["email"])


class Fixes(Case):
    def test_a_fix_is_proven(self):
        issue = self.issue()
        self.plan(events=[SITE])
        self.assertEqual(self.verify(issue), "gone")

    def test_a_recheck_touches_one_host(self):
        issue = self.issue()
        self.plan(events=[SITE])
        self.verify(issue, allowed=make_scope(blacklist=["legacy.example.com"], limits=limits.Limits(max_rate=9)))
        preset = self.preset()
        self.assertEqual(preset["targets"], ["dev.example.com"])
        self.assertEqual(preset["blacklist"], ["legacy.example.com", *gate.NOT_PUBLIC])
        self.assertIs(preset["config"]["scope"]["strict"], True)
        self.assertEqual(preset["config"]["web"]["http_rate_limit"], 9)
        self.assertEqual(preset["seeds"], [URL, f"{URL}app/", f"{URL}app/.git/", f"{URL}app/.git/config"])

    def test_only_a_healthy_answer_proves_a_fix(self):
        issue = self.issue()
        boom = "Setting error state: boom"
        for plan, result in [
            ({"events": [SITE, GIT]}, "still-there"),
            ({"events": [SITE, GIT], "lines": [f"[ERRR] git: {boom}"]}, "still-there"),
            ({"events": []}, "unreachable"),
            # The seed itself, and the port BBOT derives from it, are not an answer.
            ({"events": [PORT]}, "unreachable"),
            ({"events": [{**SITE, "port": 80, "data_json": {"url": "http://dev.example.com/"}}]}, "unreachable"),
            ({"events": [answer(503)]}, "inconclusive"),
            # A firewall in front of the whole site hides the problem. A lock on the page itself is a fix.
            ({"events": [answer(401)]}, "inconclusive"),
            ({"events": [answer(403)]}, "inconclusive"),
            ({"events": [answer(407)]}, "inconclusive"),
            ({"events": [SITE, answer(403, "app/.git/config")]}, "gone"),
            ({"events": [answer(403, "app/.git/config")]}, "unreachable"),
            ({"events": [SITE, answer(429, "app/")]}, "inconclusive"),
            ({"events": [SITE], "lines": [f"[ERRR] git: {boom}"]}, "inconclusive"),
            ({"events": [SITE], "lines": [f"[ERRR] http: {boom}"]}, "inconclusive"),
            ({"events": [SITE], "lines": ["[INFO] Setup soft-failed for git: no"]}, "inconclusive"),
            ({"events": [SITE], "lines": ["[ERRR] Error in git.handle_event(URL(x)): a.py:1:f(): boom"]},
             "inconclusive"),
            ({"events": [SITE], "lines": [f"[ERRR] gowitness: {boom}"]}, "gone"),
            ({"events": [SITE], "unfinished": True}, "inconclusive"),
            ({"events": [SITE], "code": 1}, "inconclusive"),
            ({"events": [SITE], "silent": True}, "inconclusive"),  # nothing shows that BBOT worked
        ]:
            with self.subTest(plan):
                self.plan(**plan)
                self.assertEqual(self.verify(issue), result)

    def test_a_stopped_recheck_proves_nothing(self):
        issue = self.issue()
        self.plan(events=[SITE], sleep=60, lines=["[INFO] started"])

        def emit(line):
            if line == "[INFO] started":
                self.why = "Stopped by Sam."

        self.assertEqual(self.verify(issue, emit=emit), "inconclusive")

    def test_refused_rechecks(self):
        issue = self.issue()
        for changes, message in [
            ({"targets": ["other.example"]}, "outside the permission"),
            ({"strict": True}, "outside the permission"),
            ({"blacklist": ["dev.example.com"]}, "blacklist"),
            ({"kind": "supplier", "max_intensity": "passive"}, "supplier"),
            ({"expires": dt.date(2020, 1, 1)}, "expired"),
            ({"max_intensity": "passive"}, "only allows 'passive'"),
        ]:
            with self.subTest(changes), self.refused(message):
                self.verify(issue, allowed=make_scope(**changes))
        self.assertFalse(self.started())

    def test_rechecks_leave_out_what_is_not_needed(self):
        issue = self.issue({**GIT, "module": "badsecrets"}, "full")
        self.plan(events=[SITE])
        job = self.job("full", verify=True, issue=issue)  # nuclei had no part in it, so nobody has to confirm
        self.assertEqual(scanner.verify(job)[0], "gone")
        ran = set(self.kit(job)["modules"])
        self.assertLessEqual({"badsecrets", "http", "excavate"}, ran)
        self.assertFalse(ran & {"nuclei", "portscan", "dnsbrute", "crt"})

    def test_an_invasive_recheck_needs_a_person(self):
        issue = self.issue({**GIT, "module": "nuclei"}, "full")
        with self.refused("need a person"):
            self.verify(issue, "full")
        self.assertFalse(self.started())
        self.plan(events=[SITE])
        self.assertEqual(self.verify(issue, "full", interactive=True), "gone")

    def test_every_web_address_can_be_checked_again(self):
        for origin in ("http://dev.example.com:80", "https://dev.example.com:443", "https://dev.example.com:8443"):
            for path in ("/", "//a//b", "/a/b?x=1&y=%2F", "/a;b/?q"):
                with self.subTest(origin + path):
                    data = {**GIT["data_json"], "url": origin + path}
                    issue = self.issue({**GIT, "port": int(origin.rsplit(":")[-1]), "data_json": data})
                    self.plan(events=[{**SITE, "data_json": {"url": origin + "/"}}])
                    self.assertEqual(self.verify(issue), "gone")

    def test_services_that_are_not_websites(self):
        issue = self.issue(REDIS, "full")
        for event, result in [
            ({"type": "PROTOCOL", "host": "192.0.2.7", "port": 6379, "data_json": {"protocol": "REDIS"}}, "gone"),
            ({"type": "PROTOCOL", "host": "192.0.2.7", "port": 22, "data_json": {"protocol": "SSH"}}, "unreachable"),
            ({"type": "OPEN_TCP_PORT", "host": "192.0.2.7", "port": 6379, "data": "192.0.2.7:6379"}, "unreachable"),
            (REDIS, "still-there"),
        ]:
            with self.subTest(event["type"], port=event["port"]):
                self.plan(events=[event])
                self.assertEqual(self.verify(issue, "full", interactive=True), result)
                self.assertIn("192.0.2.7:6379", self.seen()["preset"])
                self.assertIn("fingerprintx", self.seen()["preset"])

    def test_where_a_recheck_starts(self):
        for url, host, seeds in [
            ("https://a.example.com/", "a.example.com", ["https://a.example.com/"]),
            ("https://a.example.com/x/y?q=1#z", "a.example.com",
             ["https://a.example.com" + p for p in ("/", "/x/", "/x/y?q=1")]),
            ("https://user:pw@a.example.com/", "a.example.com", ["https://a.example.com/"]),
            ("http://a.example.com:80//x//y", "a.example.com",
             ["http://a.example.com" + p for p in ("/", "/x/", "/x/y")]),
            ("http://a.example.com:443/", "a.example.com", ["http://a.example.com:443/"]),
            ("http://[2001:db8::1]:81/", "2001:db8::1", ["http://[2001:db8::1]:81/"]),
            ("", "h", ["h:22"]),
        ]:
            with self.subTest(url):
                self.assertEqual(scanner._place({"host": "h", "port": 22, "url": url}), (host, seeds))

    def test_damaged_addresses_are_refused(self):
        for url in ("http://evil.example\\@a.example.com/", "http://a.example.com/ -t x", "http://a.example.com:x/",
                    "http://[a/"):
            with self.subTest(url), self.refused("is damaged"):
                scanner._place({"host": "h", "port": 22, "url": url})

    def test_every_module_can_be_the_one_that_found_it(self):
        """Leaving modules out must never break the profile for the one that is needed."""
        for profile in ("standard", "full"):
            original = gate.module_flags(gate.resolve(["-p", str(scanner.PRESETS / f"{profile}.yml")]))
            for finder in (m for m, flags in original.items()
                           if "loud" in flags or "web" in flags or m in ("crt", "dnscaa", "retirejs")):
                left_out = [m for m, flags in original.items() if not scanner._needed(m, flags, finder, set())]
                with self.subTest(profile=profile, finder=finder), tempfile.TemporaryDirectory() as tmp:
                    args = scanner._arguments(tmp, self.job(profile), {
                        "targets": ["dev.example.com"], "seeds": [URL], "exclude_modules": left_out})
                    self.assertIn(finder, gate.resolve(args).scan_modules)


class OwnChecks(Case):
    def setUp(self):
        super().setUp()
        self.calls, self.reply = [], {}

        def run(allowed, snapshot, active, **_):
            self.calls.append((allowed.targets, active, dict(snapshot.sites), dict(snapshot.hosts)))
            return {"findings": [], "failed": {}, "ran": ["email", "lookalike", "certificate"], **self.reply}

        self.patch(checks, "run", run)

    def found(self, **about):
        issue = model.finding("Problem", **about)
        self.reply.update(findings=[issue])
        return {**issue, "profile": "lab"}

    def resolves_to(self, *addresses, fails=False):
        async def lookup(name, kind):
            if fails:
                raise checks.NoAnswer(name)
            return [a for a in addresses if (":" in a) == (kind == "AAAA")]

        self.patch(checks, "_resolver", lambda: lookup)

    def test_mail_issues_are_checked_without_bbot(self):
        issue = self.found(module="email", host="example.com")
        self.assertEqual(self.verify(issue), "still-there")
        for change, result in (({"findings": [], "failed": {"email": "no DNS answer for example.com"}}, "inconclusive"),
                               ({"failed": {}, "ran": []}, "inconclusive"), ({"ran": ["email"]}, "gone")):
            self.reply.update(change)
            self.assertEqual(self.verify(issue), result)
        self.assertEqual(self.calls[0][:2], (["example.com"], False))
        self.assertFalse(self.started())

    def test_certificates_are_read_again_at_the_present_address(self):
        self.resolves_to("192.0.2.77", "2001:db8::7")
        issue = self.found(module="certificate", host="dev.example.com", port=8443)
        self.reply.update(findings=[], silent=["dev.example.com:8443"])
        self.assertEqual(self.verify(issue), "unreachable")
        targets, active, sites, hosts = self.calls[0]
        self.assertEqual((targets, active), (["dev.example.com"], True))
        place = "https://dev.example.com:8443"
        self.assertEqual(sites, {place: {"url": place, "host": "dev.example.com", "port": 8443}})
        self.assertEqual(hosts["dev.example.com"]["ips"], ["192.0.2.77", "2001:db8::7"])
        self.calls.clear()
        with self.refused("only allows passive"):
            self.verify(issue, allowed=make_scope(max_intensity="passive"))
        self.assertFalse(self.calls)

    def test_addresses_that_must_not_be_contacted(self):
        for addresses, fails, message in [
            ([], False, "no longer resolves"),
            ([], True, "no DNS answer"),
            (["192.0.2.9", "203.0.113.5"], False, "now points to 203.0.113.5, which is on the blacklist"),
            (["10.0.0.5"], False, "now points to 10.0.0.5, which is on the blacklist"),  # our own network
            (["169.254.169.254"], False, "now points to 169.254.169.254"),
        ]:
            with self.subTest(addresses):
                issue = self.found(module="certificate", host="dev.example.com", port=443)
                self.resolves_to(*addresses, fails=fails)
                with self.refused(message):
                    self.verify(issue, allowed=make_scope(blacklist=["203.0.113.0/24"]))
        self.assertFalse(self.calls)

    def test_supplier_checks_are_not_repeated(self):
        with self.refused("supplier"):
            self.verify(self.found(module="email", host="example.com"),
                        allowed=make_scope(kind="supplier", max_intensity="passive"))
        self.assertFalse(self.calls)


class WholeJob(Case):
    """An order from the worker, from job.json to result.json, within one process."""

    def order(self, **changes):
        permission = {"authorization": {"granted_by": "Jane", "expires": "2199-01-01", "max_intensity": "standard"},
                      "targets": ["example.com"]}
        return {"name": "acme.lab.20270101-000000", "target": "acme", "kind": "scan", "profile": "lab",
                "scope": permission, "owned": "owned", "interactive": False, "lab": False, "seeds": [], "origins": {},
                "keys": {}, "rules": [], "issue": None, "known": [], **changes}

    def run_(self, **changes):
        root = self.tmp / "spool"
        root.mkdir(exist_ok=True)
        folder = spool.put(root, f"00000000-0000-0000-0000-{self.number:012d}", self.order(**changes))
        self.number += 1
        box = runner.claim(root)
        self.assertEqual(box, folder / spool.BOX)
        with mock.patch.dict(os.environ, {"HOME": str(self.tmp / "home")}):
            runner.work(box, runner._take_order(folder))
        return box, spool.result(box)

    def test_a_scan(self):
        self.plan(events=[SITE, GIT], lines=["[URL]  \thttp://dev.example.com:8080/\thttp"])
        box, result = self.run_(keys={"shodan_dns": {"api_key": "s3cret-key"}})
        self.assertEqual(result, {"status": "done", "error": "", "check": None})
        self.assertEqual(sorted(p.name for p in box.parent.iterdir()), ["alive", "box"])  # the order had the keys
        self.assertIn("10.0.0.0/8", self.preset()["blacklist"])
        saved = self.tmp / "home/.config/bbot/secrets.yml"
        self.assertEqual(yaml.safe_load(saved.read_text()), {"modules": {"shodan_dns": {"api_key": "s3cret-key"}}})
        self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
        self.assertIn("dev.example.com:8080", (box / spool.PROGRESS).read_text())
        into = self.tmp / "into"
        into.mkdir()
        spool.take(box, "acme.lab.20270101-000000", into)
        self.assertLessEqual({"output.json", "kit.json", "console.log"}, {p.name for p in into.iterdir()})

    def test_a_recheck(self):
        issue = self.issue()
        self.plan(events=[SITE])
        _, result = self.run_(kind="verify", issue=issue, name="acme.verify-lab.20270101-000000")
        self.assertEqual((result["status"], result["check"]["result"]), ("done", "gone"))

    def test_refusals_and_accidents(self):
        _, result = self.run_(profile="full")
        self.assertEqual(result["status"], "failed")
        self.assertIn("only allows 'standard'", result["error"])
        self.assertFalse(self.started())
        with mock.patch("traceback.print_exc"):
            _, result = self.run_(scope=5)
        self.assertEqual(result["status"], "failed")
        self.assertNotIn("Traceback", result["error"])

    def test_a_stop_before_it_begins(self):
        with mock.patch.object(spool, "stopped", lambda *_: "Stopped by Sam."):
            _, result = self.run_()
        self.assertEqual(result["status"], "stopped")
        self.assertFalse(self.started())


if __name__ == "__main__":
    unittest.main()
