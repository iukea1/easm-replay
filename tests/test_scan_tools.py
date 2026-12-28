"""The ProjectDiscovery tools: what each may be told, and what we make of its answers. Stand-ins play the tools here;
the last class asks the real ones, in the scanner image."""
import datetime as dt
import json
import os
import re
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from easm.recon import health, limits, model, scope
from easm.scan import door, names, tools

FAKE = """#!{python}
import json, os, pathlib, sys, time
here = pathlib.Path(__file__)
plan = json.loads(here.with_name("plan.json").read_text()).get(here.name, {{}})
with here.with_name("seen.jsonl").open("a") as out:
    out.write(json.dumps({{"tool": here.name, "args": sys.argv[1:], "stdin": sys.stdin.read(), "env": dict(os.environ)}}) + "\\n")
for row in plan.get("rows", []):
    print(row if isinstance(row, str) else json.dumps(row), flush=True)
print(plan.get("stderr", ""), file=sys.stderr, flush=True)
time.sleep(plan.get("sleep", 0))
sys.exit(plan.get("code", 0))
"""
ROOT = "acme.{}.20270101-000000"
STATS = """
 Source               Duration      Results     Requests     Errors
 crtname              2ms                 {}          1          {}
 digitorus            1ms                 0          1          1
"""


def make_scope(**changes):
    values = {"name": "acme", "granted_by": "Jane", "expires": dt.date(2199, 1, 1), "targets": ["example.com"],
              "blacklist": ["old.example.com", "203.0.113.0/24"], "max_intensity": "full"}
    return scope.Scope(**{**values, **changes})


def event(kind, value, host, module="crt", **more):
    key = "data_json" if isinstance(value, dict) else "data"
    return {"type": kind, "uuid": f"{kind}:{host}:{more.get('port')}", "id": f"{kind}:{host}", key: value, "host": host,
            "module": module, "scan": "SCAN:abc", "scope_distance": 0, "tags": ["in-scope"], "timestamp": 1.0,
            "parent_chain": [f"{kind}:{host}:{more.get('port')}"], "discovery_path": ["Scan seeded"], **more}


SEED = event("DNS_NAME", "example.com", "example.com", "SEED", resolved_hosts=["192.0.2.1"])
WWW = event("DNS_NAME", "www.example.com", "www.example.com", resolved_hosts=["192.0.2.2"])
SITE = event("URL", {"url": "https://www.example.com/", "http_title": "Home"}, "www.example.com", "http", port=443)
SITE["tags"] = ["in-scope", "status-200"]


class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name)
        for name in tools.TOOLS:
            (self.home / name).write_text(FAKE.format(python=sys.executable))
            (self.home / name).chmod(0o755)
        self.patch(tools, "HOME", self.home)
        self.patch(tools, "_resolvers", lambda: ["198.51.100.53:53"])
        self.patch(tools, "LOOK_EVERY", 0.01)
        self.said, self.why = [], None
        self.plan()

    def patch(self, *args):
        patch = mock.patch.object(*args)
        patch.start()
        self.addCleanup(patch.stop)

    def plan(self, **about):
        (self.home / "plan.json").write_text(json.dumps(about))
        (self.home / "seen.jsonl").unlink(missing_ok=True)

    def calls(self):
        path = self.home / "seen.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def call(self, name):
        return next(c for c in self.calls() if c["tool"] == name)

    def run_(self, profile="standard", allowed=None, events=(SEED, WWW, SITE), networks=()):
        self.events = list(events)
        return tools.run(allowed or make_scope(), self.events, ROOT.format(profile), profile, networks=list(networks),
                         may_continue=lambda: self.why, emit=self.said.append)

    def snapshot(self, found, profile="standard"):
        done = {"type": "SCAN", "data_json": {"status": "FINISHED"}}
        return model.read(ROOT.format(profile), [*self.events, *found["events"], done])


class Choice(Case):
    def used(self, *args, **options):
        return set(self.run_(*args, **options)["ran"])

    def test_louder_profiles_use_more(self):
        self.assertEqual(self.used("passive"), {"subfinder", "dnsx", "cdncheck"})
        self.assertEqual(self.used("standard"), {"subfinder", "dnsx", "cdncheck", "httpx", "tlsx"})
        self.assertEqual(self.used("full", networks=["192.0.2.0/24"]), set(tools.TOOLS))
        self.assertNotIn("subfinder", self.used("lab"))  # it has no internet

    def test_the_permission_is_the_ceiling(self):
        self.assertEqual(self.used("full", make_scope(max_intensity="passive")), {"subfinder", "dnsx", "cdncheck"})
        self.assertEqual(self.used("full", make_scope(kind="supplier")), {"subfinder", "dnsx", "cdncheck"})
        self.assertNotIn("naabu", self.used("full", make_scope(max_intensity="standard"), networks=["192.0.2.0/24"]))

    def test_strict_scope_looks_for_no_other_names(self):
        self.assertNotIn("subfinder", self.used(allowed=make_scope(strict=True)))

    def test_an_unknown_profile_uses_none(self):
        self.assertEqual(self.used("verify-standard"), set())


class Safety(Case):
    def test_every_tool_is_told_to_stay_quiet(self):
        """No update check, no cloud, no public DNS server of its own choice, nothing of our environment."""
        with mock.patch.dict(os.environ, {"EASM_ANYTHING": "1", "PDCP_API_KEY": "x"}):
            self.run_("full", networks=["192.0.2.0/24"])
        self.assertEqual({c["tool"] for c in self.calls()}, set(tools.TOOLS))
        for call in self.calls():
            with self.subTest(call["tool"]):
                self.assertIn("-duc", call["args"])
                self.assertFalse({"-pd", "-dashboard", "-auth", "-asn", "-up", "-update", "-fr", "-passive"} & set(call["args"]))
                self.assertFalse({k for k in call["env"] if k.startswith(("EASM", "PDCP"))})
                self.assertNotEqual(call["env"]["HOME"], os.environ.get("HOME"))
                if call["tool"] in ("httpx", "tlsx", "katana"):
                    self.assertRegex(call["args"][call["args"].index("-r") + 1], r"^127\.0\.0\.1:\d+$")
                    self.assertRegex(call["args"][call["args"].index("-proxy") + 1], r"^socks5://127\.0\.0\.1:\d+$")

    def test_what_is_off_limits_is_never_handed_over(self):
        bad = event("DNS_NAME", "bad.example.com", "bad.example.com", resolved_hosts=["203.0.113.9"])
        mixed = event("DNS_NAME", "mixed.example.com", "mixed.example.com", resolved_hosts=["192.0.2.3", "203.0.113.9"])
        rows = [event("URL", {"url": f"https://{h}/"}, h, "http", port=443)
                for h in ("bad.example.com", "mixed.example.com", "other.test", "old.example.com")]
        self.run_("full", events=[SEED, WWW, SITE, bad, mixed, *rows], networks=["192.0.2.0/24", "203.0.113.0/24"])
        for name in ("httpx", "tlsx", "katana", "naabu"):
            with self.subTest(name):
                text = self.call(name)["stdin"]
                self.assertTrue(text)
                for word in ("bad", "mixed", "other.test", "old.example.com", "203.0.113"):
                    self.assertNotIn(word, text)

    def test_what_a_person_denied_is_never_handed_over(self):
        self.run_(allowed=make_scope(excluded=[{"host": "www.example.com", "keeps": []}]))
        self.assertNotIn("www.example.com", json.dumps([c["stdin"] for c in self.calls()]))

    def test_nor_what_leads_there(self):
        """An alias or address of a denied host, also if DNS says so only now."""
        denied = [{"host": "shop.example.com", "keeps": ["api.shop.example.com"]}, {"host": "192.0.2.50", "keeps": []}]
        rows = [event("DNS_NAME", h, h, resolved_hosts=to) for h, to in (
            ("alias.example.com", ["shop.example.com", "192.0.2.6"]), ("a.shop.example.com", ["192.0.2.6"]),
            ("there.example.com", ["192.0.2.50"]), ("moved.example.com", ["192.0.2.6"]),
            ("api.shop.example.com", ["192.0.2.6"]))]
        self.plan(dnsx={"rows": [{"host": "moved.example.com", "a": ["192.0.2.50"]}]})
        sites = [event("URL", {"url": f"https://{e['host']}/"}, e["host"], "http", port=443) for e in rows]
        self.run_("full", make_scope(excluded=denied), [SEED, WWW, SITE, *rows, *sites], ["192.0.2.0/24"])
        self.assertEqual(set(self.call("tlsx")["stdin"].split()), {"www.example.com:443", "api.shop.example.com:443"})
        self.assertNotIn("192.0.2.50", self.call("naabu")["stdin"])

    def test_ports_are_probed_on_approved_networks_only(self):
        found = self.run_("full", networks=["192.0.2.2/32"])
        self.assertEqual(self.call("naabu")["stdin"].split(), ["192.0.2.2"])
        self.assertIn("192.0.2.1", found["failed"]["naabu"])  # not looked at is not "nothing there"
        self.assertIn("not approved", found["failed"]["naabu"])
        self.plan()
        found = self.run_("full")
        self.assertNotIn("naabu", {c["tool"] for c in self.calls()})
        self.assertIn("not approved", found["failed"]["naabu"])

    def test_answers_about_strangers_are_dropped(self):
        self.plan(subfinder={"rows": [{"host": h} for h in ("new.example.com", "evil.test", "old.example.com", "x y", "")]
                             + ["no json", "[]", '{"host": 5}'], "stderr": STATS.format(3, 0)},
                  dnsx={"rows": [{"host": "new.example.com", "a": ["203.0.113.4"]}, {"host": "evil.test", "a": ["192.0.2.9"]}]},
                  httpx={"rows": [{"url": "https://evil.test/", "input": "x", "status_code": 200}]})
        found = self.run_()
        asked = "".join(c["stdin"] for c in self.calls() if c["tool"] == "dnsx").split()
        self.assertIn("new.example.com", asked)
        self.assertFalse({"evil.test", "old.example.com"} & set(asked))
        self.assertEqual(found["events"], [])  # its address is on the blacklist
        self.assertNotIn("evil", json.dumps(found["facts"]))

    def test_the_agreed_speed(self):
        self.run_("full", make_scope(limits=limits.Limits(max_rate=7)), networks=["192.0.2.0/24"])
        for name, option in (("httpx", "-rl"), ("katana", "-rl"), ("dnsx", "-rl"), ("subfinder", "-rl"), ("naabu", "-rate")):
            with self.subTest(name):
                args = self.call(name)["args"]
                self.assertEqual(args[args.index(option) + 1], "7")
        args = self.call("tlsx")["args"]
        self.assertEqual((args[args.index("-c") + 1], args[args.index("-delay") + 1]), ("7", "1s"))
        self.assertNotIn("-ve", args)  # several connections for each place


class Results(Case):
    def test_a_new_name_becomes_an_asset(self):
        self.plan(subfinder={"rows": [{"host": "New.Example.com"}, {"host": "www.example.com"}], "stderr": STATS.format(2, 0)},
                  dnsx={"rows": [{"host": "new.example.com", "a": ["192.0.2.7"], "cname": ["b.cdn.test", "a.cdn.test"]}]},
                  httpx={"rows": [{"url": "https://new.example.com", "input": "https://new.example.com/", "status_code": 302,
                                   "title": "Moved", "location": "https://new.example.com/login?token=abcdef",
                                   "webserver": "nginx/1.18.0", "tech": ["Nginx:1.18.0", "HSTS"]}]})
        found = self.run_()
        snap = self.snapshot(found)
        self.assertTrue(snap.finished)
        self.assertEqual(snap.hosts["new.example.com"]["ips"], ["192.0.2.7", "a.cdn.test", "b.cdn.test"])  # as BBOT does
        self.assertEqual([s["module"] for s in snap.hosts["new.example.com"]["path"]], ["SEED", "subfinder"])
        site = snap.sites["https://new.example.com:443"]
        self.assertEqual((site["title"], site["status"], site["port"]), ("Moved", 302, 443))
        self.assertIn("new.example.com:443", snap.ports)
        self.assertIn(("nginx", "1.18.0"), {(t["name"], t["version"]) for t in snap.tech})
        self.assertEqual(found["facts"]["names"]["new.example.com"]["cname"], ["b.cdn.test", "a.cdn.test"])
        web = found["facts"]["web"][0]
        self.assertEqual((web["host"], web["port"], web["server"]), ("new.example.com", 443, "nginx/1.18.0"))
        self.assertNotIn("abcdef", json.dumps(found))
        self.assertTrue(any("1 new name" in line for line in self.said))

    def test_the_events_can_be_replayed(self):
        from easm import pipeline
        self.plan(subfinder={"rows": [{"host": "new.example.com"}], "stderr": STATS.format(1, 0)},
                  dnsx={"rows": [{"host": "new.example.com", "a": ["192.0.2.7"]}]})
        for number, one in enumerate(self.run_()["events"]):
            self.assertTrue(pipeline.is_bbot(one))
            pipeline.normalize(one, "object", number)

    def test_known_places_are_not_reported_twice(self):
        self.plan(httpx={"rows": [{"url": "https://www.example.com", "input": "https://www.example.com/", "status_code": 200,
                                   "title": "Other", "tech": ["Nginx"]}]})
        found = self.run_()
        self.assertEqual(found["events"], [])
        self.assertEqual(found["facts"]["web"][0]["title"], "Other")

    def test_open_ports(self):
        twin = event("DNS_NAME", "twin.example.com", "twin.example.com", resolved_hosts=["192.0.2.2"])
        self.plan(naabu={"rows": [{"ip": "192.0.2.2", "port": 8443}, {"ip": "192.0.2.2", "port": 443}, {"ip": "192.0.2.99", "port": 1},
                                  {"ip": "192.0.2.2", "port": 99999}]})
        snap = self.snapshot(self.run_("full", events=[SEED, WWW, SITE, twin], networks=["192.0.2.0/24"]), "full")
        self.assertEqual(set(snap.ports), {"www.example.com:8443", "twin.example.com:8443", "twin.example.com:443"})
        self.assertIn("www.example.com:8443", " ".join(c["stdin"] for c in self.calls() if c["tool"] == "httpx"))

    def test_a_firewall_that_says_yes_to_everything(self):
        """Each port times each name would be more events than a scan may have, and then all of it is lost."""
        self.plan(naabu={"rows": [{"ip": "192.0.2.2", "port": p} for p in range(1, 1001)] + [{"ip": "192.0.2.1", "port": 22}]})
        found = self.run_("full", networks=["192.0.2.0/24"])
        self.assertEqual([e["data"] for e in found["events"]], ["example.com:22"])
        self.assertIn("192.0.2.2 says that 1000 ports are open", found["failed"]["naabu"])

    def test_there_is_a_most_of_events(self):
        self.patch(tools, "MAX_EVENTS", 3)
        self.plan(naabu={"rows": [{"ip": "192.0.2.2", "port": p} for p in range(1, 9)]})
        found = self.run_("full", networks=["192.0.2.0/24"])
        self.assertEqual(len(found["events"]), 3)
        self.assertIn("more than 3", found["failed"]["naabu"])
        self.patch(tools, "ROOM", 2)  # BBOT has filled it
        self.assertEqual(self.run_("full", networks=["192.0.2.0/24"])["events"], [])

    def test_names_that_lead_nowhere_or_away(self):
        new = [f"{n}.example.com" for n in ("dangling", "six", "away", "alias", "empty")]
        self.plan(subfinder={"rows": [{"host": h} for h in new], "stderr": STATS.format(5, 0)}, dnsx={"rows": [
            {"host": new[0], "cname": ["gone.cloud.test"]}, {"host": new[1], "aaaa": ["2001:4860::1"]},
            {"host": new[2], "a": ["192.0.2.8"], "aaaa": ["2001:db8:bad::1"]},
            {"host": new[3], "a": ["192.0.2.8"], "cname": ["old.example.com"]}, {"host": new[4]}]})
        found = self.run_(allowed=make_scope(blacklist=["old.example.com", "2001:db8:bad::/48"]))
        self.assertEqual([e["host"] for e in found["events"]], new[:2])  # the first is what others can take over
        self.assertEqual(found["events"][0]["resolved_hosts"], ["gone.cloud.test"])
        self.assertTrue(any("2 more lead to a place that is off limits" in line for line in self.said))
        visited = "".join(c["stdin"] for c in self.calls() if c["tool"] in ("httpx", "tlsx"))
        self.assertFalse([h for h in new if h in visited])

    def test_names_without_an_answer_are_written_down(self):
        """dnsx says nothing about them. Guesses of a source are left out: it drops those of a wildcard as well."""
        self.plan(subfinder={"rows": [{"host": "guess.example.com"}], "stderr": STATS.format(1, 0)},
                  dnsx={"rows": [{"host": "example.com", "a": ["192.0.2.1"]}]})
        found = self.run_()
        self.assertIn("guess.example.com", "".join(c["stdin"] for c in self.calls() if c["tool"] == "dnsx"))
        self.assertEqual((found["facts"]["unanswered"], "dnsx" in found["failed"]), (["www.example.com"], False))
        self.plan(dnsx={"rows": [{"host": "example.com", "a": ["192.0.2.1"]}, {"host": "www.example.com", "cname": ["x.test"]}]})
        self.assertEqual(self.run_()["facts"]["unanswered"], [])
        self.patch(tools, "MAX_HOSTS", 1)
        self.plan(dnsx={})
        self.assertEqual(self.run_()["facts"]["unanswered"], ["example.com"])  # nobody asked for the other one

    def test_what_was_cut_is_written_down(self):
        self.patch(tools, "MAX_HOSTS", 1)
        self.patch(tools, "MAX_PLACES", 0)
        failed = self.run_()["failed"]
        self.assertIn("only 1 were looked up", failed["dnsx"])
        self.assertIn("only 0 were looked at", failed["tlsx"])

    def test_facts_about_certificates_networks_and_pages(self):
        self.plan(tlsx={"rows": [{"host": "www.example.com", "port": "443", "tls_version": "tls13", "cipher": "X",
                                  "version_enum": ["tls10", "tls12", "tls13"]}]},
                  cdncheck={"rows": [{"ip": "192.0.2.2", "waf": True, "waf_name": "cloudflare"}]},
                  katana={"rows": [{"request": {"endpoint": "https://www.example.com/login?next=secret"},
                                    "response": {"status_code": 200, "forms": [{"parameters": ["user", "password"]}]}},
                                   {"request": {"endpoint": "https://evil.test/"}, "response": {"status_code": 200}}]})
        facts = self.run_("full", networks=["192.0.2.0/24"])["facts"]
        self.assertEqual(facts["tls"], [{"host": "www.example.com", "port": 443, "version": "tls13", "cipher": "X",
                                         "versions": ["tls10", "tls12", "tls13"]}])
        self.assertEqual(facts["networks"], {"192.0.2.2": {"kind": "waf", "name": "cloudflare"}})
        self.assertEqual(facts["pages"], [{"url": "https://www.example.com/login", "status": 200, "login": True}])
        self.assertEqual(facts["versions"], {name: tool.version for name, tool in tools.TOOLS.items()})


class Trouble(Case):
    def test_a_broken_tool_is_a_blind_spot_and_not_the_end(self):
        self.plan(httpx={"code": 2, "stderr": "[FTL] no such option"})
        found = self.run_()
        self.assertIn("exit code 2", found["failed"]["httpx"])
        self.assertIn("tlsx", {c["tool"] for c in self.calls()})
        self.assertNotIn("exit code", found["failed"]["tlsx"])
        report = health.report({"console.log": "[INFO] Starting"}, found["failed"])
        self.assertIn("Websites may be missing", report["blind"])

    def test_a_missing_tool(self):
        (self.home / "dnsx").unlink()
        self.assertIn("missing", self.run_()["failed"]["dnsx"])

    def test_sources_that_all_failed_are_no_empty_answer(self):
        self.plan(subfinder={"stderr": STATS.format(0, 1)})
        self.assertIn("none of the 2 sources", self.run_()["failed"]["subfinder"])
        self.plan(subfinder={"stderr": "nothing we know"})
        self.assertIn("sources", self.run_()["failed"]["subfinder"])
        self.plan(subfinder={"stderr": STATS.format(0, 0)})  # one of them did answer
        self.assertNotIn("subfinder", self.run_()["failed"])

    def test_silence_about_places_that_just_answered(self):
        failed = self.run_()["failed"]
        for name in ("dnsx", "httpx", "tlsx"):
            self.assertIn("no", failed[name])
        self.assertIn("1 of 1 websites did not answer", self.run_("full")["failed"]["katana"])
        self.plan(httpx={"rows": [{"url": "https://www.example.com", "status_code": 200}]},
                  tlsx={"rows": [{"host": "www.example.com", "port": "443"}]}, dnsx={"rows": [{"host": "www.example.com"}]})
        self.assertEqual(set(self.run_()["failed"]), {"subfinder"})
        self.assertEqual(set(self.run_(events=[SEED])["failed"]) & {"httpx", "tlsx"}, set())  # nothing to ask

    def test_a_tool_that_hangs_or_talks_too_much(self):
        slow = {"rows": [{"url": "https://www.example.com", "status_code": 200, "title": "Slow"}], "sleep": 30}
        self.plan(httpx=slow)
        self.patch(tools, "TOOLS", {**tools.TOOLS, "httpx": tools.TOOLS["httpx"]._replace(seconds=1)})
        started = time.monotonic()
        found = self.run_()
        self.assertLess(time.monotonic() - started, 15)
        self.assertIn("1 second", found["failed"]["httpx"])
        self.assertEqual(found["facts"]["web"][0]["title"], "Slow")  # what it said until then is true
        self.patch(tools, "MAX_OUTPUT", 5)
        self.assertIn("too much", self.run_()["failed"]["httpx"])

    def test_a_stop_ends_the_running_tool_and_starts_no_other(self):
        self.plan(dnsx={"sleep": 30})
        threading.Timer(1, lambda: setattr(self, "why", "Stopped by Sam.")).start()
        started = time.monotonic()
        found = self.run_()
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(found["failed"]["dnsx"], "Stopped by Sam.")
        self.assertEqual(found["failed"]["httpx"], "Stopped by Sam.")
        self.assertNotIn("httpx", {c["tool"] for c in self.calls()})


class Names(unittest.TestCase):
    def ask(self, server, name, kind=1):
        question = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"".join(
            bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", kind, 1)
        host, port = server.address.split(":")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(3)
            s.sendto(question, (host, int(port)))
            return s.recv(4096)

    def test_it_knows_only_what_was_approved(self):
        with names.Pinned({"www.example.com": ["192.0.2.2", "192.0.2.3"]}) as server:
            answer = self.ask(server, "WWW.example.com")
            self.assertTrue(answer.endswith(socket.inet_aton("192.0.2.3")))
            self.assertEqual((answer[3] & 15, answer[7]), (0, 2))
            self.assertEqual(self.ask(server, "www.example.com", 28)[7], 0)  # no IPv6 behind the fence

    def test_other_names_lead_nowhere_instead_of_not_existing(self):
        """katana and tlsx ask the system's DNS server when they hear that a name does not exist."""
        with names.Pinned({}) as server:
            answer = self.ask(server, "evil.test")
            self.assertEqual((answer[3] & 15, answer[7]), (0, 1))
            self.assertTrue(answer.endswith(socket.inet_aton(names.NOWHERE)))
        self.assertTrue(any(__import__("ipaddress").ip_address(names.NOWHERE) in n for n in scope.FORBIDDEN if n.version == 4))

    def test_nonsense_does_not_end_it(self):
        with names.Pinned({"a.test": ["192.0.2.1"]}) as server:
            host, port = server.address.split(":")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                for junk in (b"", b"x", b"\0" * 12, b"\x12\x34\x01\x00\x00\x01" + b"\0" * 6 + b"\x3fabc", os.urandom(300)):
                    s.sendto(junk, (host, int(port)))
            self.assertTrue(self.ask(server, "a.test").endswith(socket.inet_aton("192.0.2.1")))


class TheDoor(unittest.TestCase):
    def setUp(self):
        self.servers = {}
        for address in ("127.0.0.1", "127.0.0.9"):
            server = ThreadingHTTPServer((address, self.servers["127.0.0.1"].server_port if self.servers else 0), Handler)
            server.asked = []
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            self.servers[address] = server
        self.port = self.servers["127.0.0.1"].server_port

    def knock(self, way, where, port, command=1):
        """What it answers, and the connection."""
        s = socket.create_connection(("127.0.0.1", int(way.address.rsplit(":", 1)[1])), 5)
        self.addCleanup(s.close)
        s.sendall(b"\5\1\0")
        self.assertEqual(s.recv(2), b"\5\0")
        kind = b"\1" + socket.inet_aton(where) if where[0].isdigit() else b"\3" + bytes([len(where)]) + where.encode()
        s.sendall(bytes([5, command, 0]) + kind + struct.pack(">H", port))
        return s.recv(10)[1], s

    def test_it_opens_to_approved_places_only(self):
        with door.Door({"www.example.com": ["127.0.0.1"], "b.example.com": ["127.0.0.9"]}, {("www.example.com", self.port)}) as way:
            for where in ("www.example.com", "WWW.example.com", "127.0.0.1"):
                code, s = self.knock(way, where, self.port)
                self.assertEqual(code, door.DONE)
                s.sendall(b"GET /x HTTP/1.0\r\n\r\n")
                self.assertIn(b"200", s.recv(100))
            for where, port in (("www.example.com", self.port + 1), ("b.example.com", self.port), ("127.0.0.9", self.port),
                                ("evil.test", self.port), ("10.0.0.1", 80)):
                with self.subTest(where):
                    self.assertEqual(self.knock(way, where, port)[0], door.REFUSED)
            self.assertEqual(self.knock(way, "www.example.com", self.port, command=2)[0], door.REFUSED)
        self.assertEqual(self.servers["127.0.0.9"].asked, [])

    def test_nonsense_does_not_end_it(self):
        with door.Door({"a.test": ["127.0.0.1"]}, {("a.test", self.port)}) as way:
            for junk in (b"", b"GET / HTTP/1.1\r\n\r\n", b"\5\1\0\5\1\0\x09", os.urandom(200)):
                with socket.create_connection(("127.0.0.1", int(way.address.rsplit(":", 1)[1])), 5) as s:
                    s.sendall(junk)
            self.assertEqual(self.knock(way, "a.test", self.port)[0], door.DONE)

    def test_the_agreed_speed(self):
        with door.Door({"a.test": ["127.0.0.1"]}, {("a.test", self.port)}, rate=5) as way:
            started = time.monotonic()
            for _ in range(6):
                self.knock(way, "a.test", self.port)
            self.assertGreaterEqual(time.monotonic() - started, 0.95)


class Image(unittest.TestCase):
    FILE = Path(__file__).resolve().parent.parent / "collector/scanner.Dockerfile"

    def test_versions_agree_and_every_download_is_checked(self):
        if not self.FILE.is_file():
            self.skipTest("no Dockerfile here")
        text = self.FILE.read_text()
        found = dict(re.findall(r"ADD --checksum=sha256:[0-9a-f]{64} \S+/projectdiscovery/\w+/releases/download/v[\d.]+/(\w+?)_([\d.]+)_linux_amd64\.zip", text))
        self.assertEqual(found, {name: tool.version for name, tool in tools.TOOLS.items()})
        self.assertEqual(text.count("ADD "), len(found))


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.asked.append((self.headers.get("Host"), self.path))
        body = (b'<title>Lab</title><a href="/login">in</a><a href="/logout">out</a><a href="http://stranger:%d/x">s</a>'
                b'<form action="/in"><input name="password" type="password"></form>' % self.server.server_port)
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def answers_everything(address, served):
    """A DNS server that sends every name to this address."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 53))

    def serve():
        while True:
            question, sender = s.recvfrom(4096)
            end = question.index(b"\0", 12) + 5
            served.append(question[12:end])
            is_a = question[end - 4:end - 2] == b"\0\1"
            s.sendto(question[:2] + struct.pack(">HHHHH", 0x8180, 1, int(is_a), 0, 0) + question[12:end] + (
                b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(address) if is_a else b""), sender)

    threading.Thread(target=serve, daemon=True).start()


def certified(name):
    """A server's TLS settings, with a certificate that was just made."""
    import ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key, who, now = ec.generate_private_key(ec.SECP256R1()), x509.Name(
        [x509.NameAttribute(x509.NameOID.COMMON_NAME, name)]), dt.datetime.now(dt.timezone.utc)
    made = x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key()).serial_number(
        1).not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30)).sign(key, hashes.SHA256())
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with tempfile.NamedTemporaryFile() as file:
        file.write(made.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        file.flush()
        context.load_cert_chain(file.name)
    return context


@unittest.skipUnless((tools.HOME / "httpx").is_file(), "needs the tools: runs in the scanner image")
class RealTools(unittest.TestCase):
    """Without a network. They are the ones that break when a new version drops an option or changes its answer."""

    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.server.asked = []
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.port = cls.server.server_port
        cls.secure = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.secure.asked, cls.tls = [], cls.secure.server_port
        cls.secure.socket = certified("www.example.com").wrap_socket(cls.secure.socket, server_side=True)
        threading.Thread(target=cls.secure.serve_forever, daemon=True).start()
        rows = [event("URL", {"url": f"https://www.example.com:{cls.tls}/"}, "www.example.com", "http", port=cls.tls),
                event("DNS_NAME", "www.example.com", "www.example.com", resolved_hosts=["127.0.0.1"]),
                event("URL", {"url": f"http://www.example.com:{cls.port}/"}, "www.example.com", "http", port=cls.port)]
        cls.found = tools.run(make_scope(blacklist=[]), [SEED, *rows], ROOT.format("full"), "full",
                              networks=["127.0.0.0/8"], may_continue=lambda: None, emit=lambda *_: None)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.secure.shutdown()

    def test_each_has_the_version_we_say(self):
        import subprocess
        for name, tool in tools.TOOLS.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as home:
                said = subprocess.run([tools.HOME / name, "-version"], capture_output=True, text=True, env={"HOME": home})
                self.assertIn(tool.version, said.stdout + said.stderr)

    def test_all_options_are_known(self):
        """Without internet, subfinder and dnsx must say so. The rest has all it needs."""
        self.assertEqual(self.found["ran"], sorted(tools.TOOLS))
        self.assertIn("sources", self.found["failed"].pop("subfinder", ""))
        self.found["failed"].pop("dnsx", None)
        self.assertIn("192.0.2.1", self.found["failed"].pop("naabu"))  # the one address outside the approved network
        self.assertEqual(self.found["failed"], {})

    def test_they_see_the_website_and_its_login(self):
        web = [w for w in self.found["facts"]["web"] if w["port"] == self.port]
        self.assertEqual([(w["title"], w["status"]) for w in web], [("Lab", 200)])
        self.assertTrue(any(p["login"] for p in self.found["facts"]["pages"]))

    def test_the_versions_of_tls(self):
        (row,) = [t for t in self.found["facts"]["tls"] if t["port"] == self.tls]
        self.assertEqual((row["host"], row["version"]), ("www.example.com", "tls13"))
        self.assertLessEqual({"tls12", "tls13"}, set(row["versions"]))

    def test_nobody_logs_out_or_leaves(self):
        self.assertIn("/login", {path for _, path in self.server.asked})
        self.assertNotIn("/logout", {path for _, path in self.server.asked})
        self.assertEqual({host for host, _ in self.server.asked}, {f"www.example.com:{self.port}"})


@unittest.skipUnless((tools.HOME / "httpx").is_file() and tools._resolvers() == ["127.0.0.1:53"],
                     "needs the tools, and a container with --dns 127.0.0.1: see make test-scanner")
class MovedAway(unittest.TestCase):
    """After the check, the names' own DNS sends them to a server that is off limits. katana asks it, too."""

    def test_the_tools_go_where_it_was_checked(self):
        questions, port = [], None
        answers_everything("127.0.0.9", questions)
        servers = []
        for address in ("127.0.0.1", "127.0.0.9"):
            server = ThreadingHTTPServer((address, port or 0), Handler)
            server.asked, port = [], server.server_port
            server.verify_request = lambda request, client, s=server: s.asked.append(("connected", "")) or True
            threading.Thread(target=server.serve_forever, daemon=True).start()
            servers.append(server)
        hosts, rows = [f"h{n}.example.com" for n in range(6)], [SEED]
        for host in hosts:
            rows += [event("DNS_NAME", host, host, resolved_hosts=["127.0.0.1"]),
                     event("URL", {"url": f"http://{host}:{port}/"}, host, "http", port=port),
                     event("OPEN_TCP_PORT", f"{host}:{port}", host, port=port)]
        with mock.patch.object(tools, "TLS_PORTS", {port}), mock.patch.object(tools, "choose", lambda *_: ["httpx", "tlsx", "katana"]):
            found = tools.run(make_scope(blacklist=["127.0.0.9/32"]), rows, ROOT.format("full"), "full", emit=lambda *_: None)
        self.assertEqual({w["host"] for w in found["facts"]["web"]}, set(hosts))
        self.assertEqual(servers[1].asked, [])
        crawled = {p["url"].split("/")[2] for p in found["facts"]["pages"]}
        if missed := len(hosts) - len(crawled):  # it dials what it was told, and the door stays shut
            self.assertIn(f"{missed} of 6 websites", found["failed"]["katana"])
        self.assertEqual(set(found["failed"]) - {"katana"}, {"tlsx"})  # these speak no TLS
        self.assertTrue(questions)  # somebody did ask, so this test means something


if __name__ == "__main__":
    unittest.main()
