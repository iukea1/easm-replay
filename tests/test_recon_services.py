"""The rows of the service inventory, built from small made-up scans."""
import dataclasses
import json
import unittest

from test_recon_view import NOW, PERMISSION, event, host, problem, scan, site, workspace

from easm.recon import assets, model, ranges, service_history, services, view


def rows(*runs, **changes):
    ws = workspace(*runs, **changes)
    found = services.rows(ws, view.body(ws))
    json.dumps(found)
    return {(r["host"], r["port"]): r for r in found}


def port(name, number):
    return event("OPEN_TCP_PORT", f"{name}:{number}", f"{name}:{number}", host=name, port=number, module="portscan")


def software(name, url=None, **more):
    data = {"technology": name, **({"url": url} if url else {})}
    return event("TECHNOLOGY", data, f"{name}{url}", host="www.corp.test", module="gowitness", **more)


def named(tech):
    return [(t["name"], t["version"]) for t in tech]


def page(url, number, status, title, name="www.corp.test"):
    data = {"url": url, "http_title": title}
    return event("URL", data, url, host=name, port=number, module="http", tags=[f"status-{status}"])


def certificate(**more):
    """The facts of one, as the scanner keeps them."""
    return {"host": "www.corp.test", "port": 443, "issuer": "Example CA", "subject": "www.corp.test", "names": ["www.corp.test"],
            "not_before": "2025-12-01T00:00:00Z", "not_after": "2026-03-01T00:00:00Z", "self_signed": False,
            "sha256": "a" * 64, **more}


def checked(stamp, *events, tls=(), silent=(), tools=None, failed=None, **more):
    """A scan of www.corp.test in which the certificate check ran. tls=None: by a scanner that kept no facts."""
    extra = {"modules": ["http", "certificate"], "silent": list(silent), "tools": tools or {}, "failed": failed or {},
             **({} if tls is None else {"tls": list(tls)})}
    return scan(stamp, host("www.corp.test"), site("www.corp.test"), *events, extra=extra, **more)


class Rows(unittest.TestCase):
    def test_one_row_for_each_port(self):
        found = rows(scan("20260101-000000", host("www.corp.test"), site("www.corp.test"), port("www.corp.test", 22)))
        self.assertEqual(set(found), {("www.corp.test", 443), ("www.corp.test", 22)})
        web, ssh = found["www.corp.test", 443], found["www.corp.test", 22]
        self.assertEqual((web["title"], web["status"], web["domain"], web["ips"], web["tracked"]),
                         ("Hello", 200, "corp.test", ["192.0.2.1"], False))
        self.assertEqual((ssh["title"], ssh["status"], ssh["url"]), ("", None, ""))

    def test_software_belongs_to_its_port(self):
        found = rows(scan("20260101-000000", host("www.corp.test"), site("www.corp.test"), port("www.corp.test", 9090),
                          software("nginx:1.24.0", "https://www.corp.test/"),
                          software("prometheus:2.47", "http://www.corp.test:9090/"), software("openssh")))
        self.assertEqual(named(found["www.corp.test", 443]["tech"]), [("Nginx", "1.24.0")])
        self.assertEqual(named(found["www.corp.test", 9090]["tech"]), [("Prometheus", "2.47")])
        self.assertEqual(named(found["www.corp.test", 443]["host_tech"]), [("OpenSSH", "")])
        self.assertEqual(found["www.corp.test", 443]["categories"], ["server"])  # not that of the whole address

    def test_each_technology_says_what_it_is(self):
        address = "https://www.corp.test/"
        row = rows(scan("20260101-000000", host("www.corp.test"), site("www.corp.test"),
                        software("http_server:2.4", address), software("apache:2.4", address), software("apache", address),
                        software("made up", address)))["www.corp.test", 443]
        apache = {"name": "Apache HTTP Server", "category": "server", "text": "Serves websites."}
        self.assertEqual(row["tech"], [  # two spellings of one product and version are one
            {**apache, "version": "", "raw": ["apache"]}, {**apache, "version": "2.4", "raw": ["apache", "http_server"]},
            {"name": "made up", "category": "other", "text": "", "version": "", "raw": ["made up"]}])
        self.assertEqual(row["categories"], ["other", "server"])

    def test_the_cpe_names_the_software(self):
        event_ = event("TECHNOLOGY", {"technology": "web thing", "url": "https://www.corp.test/",
                                      "cpe": "cpe:/a:apache:http_server:2.4"}, "cpe", host="www.corp.test", module="nmap")
        row = rows(scan("20260101-000000", host("www.corp.test"), site("www.corp.test"), event_))["www.corp.test", 443]
        self.assertEqual((named(row["tech"]), row["tech"][0]["raw"]), ([("Apache HTTP Server", "")], ["web thing"]))

    def test_a_patched_server_loses_its_old_version(self):
        def with_version(stamp, version, **more):
            return scan(stamp, host("www.corp.test"), site("www.corp.test"),
                        software(f"nginx:{version}", "https://www.corp.test/"), **more)

        found = rows(with_version("20260101-000000", "1.14.0", profile="full"),
                     with_version("20260102-000000", "1.24.0"))
        self.assertEqual([t["version"] for t in found["www.corp.test", 443]["tech"]], ["1.24.0"])

    def test_an_issue_always_has_a_row(self):
        found = rows(scan("20260101-000000", host("www.corp.test"), problem("www.corp.test")))  # no port, no site
        row = found["www.corp.test", 443]
        self.assertEqual(len(row["issues"]), 1)
        self.assertEqual(row["score"], row["issues"][0]["score"])
        self.assertGreater(row["score"], 0)

    def test_a_service_known_only_from_an_issue_is_dated_by_it(self):
        ws = workspace(scan("20260101-000000", host("www.corp.test"), problem("www.corp.test")))
        ws = dataclasses.replace(ws, runs=[])  # the register remembers it, the scan is not at hand
        [row] = services.rows(ws, view.body(ws))
        self.assertEqual((row["host"], row["port"], row["ips"], row["mine"]), ("www.corp.test", 443, [], ""))
        self.assertEqual((row["first_seen"], row["last_seen"], row["new"]),
                         ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", False))

    def test_first_and_last_seen_are_those_of_the_service(self):
        one = scan("20260101-000000", host("www.corp.test"), site("www.corp.test"))
        two = scan("20260102-000000", host("www.corp.test"), site("www.corp.test"), port("www.corp.test", 22))
        found = rows(one, two)
        self.assertEqual([found["www.corp.test", 443][k] for k in ("first_seen", "last_seen", "new")],
                         ["2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z", False])
        self.assertTrue(found["www.corp.test", 22]["new"])

    def test_the_site_that_works_is_shown_first(self):
        found = rows(scan("20260101-000000", host("www.corp.test"),
                          page("http://www.corp.test:443/", 443, 500, "Broken"),
                          page("https://www.corp.test/login", 443, 200, "Sign in")))
        row = found["www.corp.test", 443]
        self.assertEqual((row["url"], row["title"], row["status"]), ("https://www.corp.test/login", "Sign in", 200))
        self.assertEqual([s["title"] for s in row["sites"]], ["Sign in", "Broken"])

    def test_an_ipv6_address_has_no_domain(self):
        found = rows(scan("20260101-000000", port("2001:db8::1", 8080),
                          event("TECHNOLOGY", {"technology": "jetty", "url": "http://[2001:db8::1]:8080/"}, "jetty",
                                host="2001:db8::1", module="gowitness")))
        row = found["2001:db8::1", 8080]
        self.assertEqual((row["domain"], named(row["tech"])), ("", [("Jetty", "")]))

    def test_a_host_that_is_an_address_is_its_own(self):
        lists = [("192.0.2.0/24", "eu-1", False), ("2001:db8::/32", "eu-2", False)]
        edge = ranges.Ranges({"aws": ranges.table(lists)})
        found = rows(scan("20260101-000000", port("192.0.2.7", 22), port("2001:db8::1", 8080)), ranges=edge)
        for key, region in ((("192.0.2.7", 22), "eu-1"), (("2001:db8::1", 8080), "eu-2")):
            self.assertEqual(found[key]["ips"], [key[0]])
            self.assertEqual(found[key]["network"], {"provider": "aws", "region": region, "shared": False})

    def test_the_asset_says_whose_it_is_and_where_it_runs(self):
        record = {"assets": {"www.corp.test": {"mine": "yes", "tags": ["shop"]}}}
        edge = ranges.Ranges({"cloudflare": ranges.table([("192.0.2.0/24", "", True)])})
        row = rows(scan("20260101-000000", host("www.corp.test"), site("www.corp.test")),
                   records=record, ranges=edge)["www.corp.test", 443]
        self.assertEqual((row["mine"], row["tags"], row["tracked"], row["cloud"]), ("confirmed", ["shop"], True, None))
        self.assertEqual(row["network"], {"provider": "cloudflare", "region": "", "shared": True})

    def test_ownership_is_not_judged_where_the_newest_scans_miss_the_host(self):
        """One failed module must not send verified services to "To confirm"."""
        corp = start("corp.test")
        mail = below(corp, host("www.corp.test", module="MX"))
        ours = {"body": {**PERMISSION, "targets": ["corp.test", "192.0.2.0/24"]}}
        first = day(1, mail, below(mail, site("www.corp.test")))
        self.assertEqual(rows(first, **ours)[WEB]["mine"], "verified")
        removed = (day(2, bare()), day(3))  # its name lost its address, and the newest scan doesn't have it at all
        for later, seen in (((day(2, extra={"failed": {"http": "x"}}),), "unseen"), (removed, "gone")):
            row = rows(first, *later, **ours)[WEB]
            self.assertEqual((row["seen"], row["mine"], row["tags"]), (seen, "", []))
        answered = {**ours, "records": {"assets": {"www.corp.test": {"mine": "yes", "tags": ["shop"]}}}}
        row = rows(first, *removed, **answered)[WEB]
        self.assertEqual((row["seen"], row["mine"], row["tags"]), ("gone", "confirmed", ["shop"]))

    def test_a_certificate_that_was_read(self):
        row = rows(checked("20260101-000000", tls=[certificate()]))["www.corp.test", 443]
        self.assertEqual({key: row["tls"][key] for key in ("state", "why", "at", "not_after", "issuer", "names", "self_signed")},
                         {"state": "read", "why": "", "at": "2026-01-01T00:00:00Z", "not_after": "2026-03-01T00:00:00Z",
                          "issuer": "Example CA", "names": ["www.corp.test"], "self_signed": False})

    def test_a_renewed_certificate_replaces_the_old_one(self):
        old, new = certificate(sha256="a" * 64), certificate(sha256="b" * 64, not_after="2026-06-01T00:00:00Z")
        for profiles in (("standard", "standard"), ("full", "standard"), ("standard", "full")):
            row = rows(*(checked(stamp, tls=[found], profile=profile) for stamp, found, profile in zip(
                ("20260101-000000", "20260102-000000"), (old, new), profiles, strict=True)))["www.corp.test", 443]
            self.assertEqual((row["tls"]["sha256"], row["tls"]["at"]), ("b" * 64, "2026-01-02T00:00:00Z"))

    def test_a_place_that_did_not_answer(self):
        row = rows(checked("20260101-000000", tls=[certificate()]),
                   checked("20260102-000000", silent=["www.corp.test:443"]))["www.corp.test", 443]
        self.assertEqual(row["tls"], {"state": "silent", "why": "no_certificate", "at": "2026-01-02T00:00:00Z",
                                      "before": {"at": "2026-01-01T00:00:00Z", "not_after": "2026-03-01T00:00:00Z"}})
        row = rows(checked("20260101-000000", silent=["www.corp.test:443"]))["www.corp.test", 443]
        self.assertEqual(row["tls"], {"state": "silent", "why": "no_certificate", "at": "2026-01-01T00:00:00Z"})

    def test_the_older_reading_is_the_newest_of_them(self):
        silent = {"silent": ["www.corp.test:443"]}
        found = rows(checked("20260101-000000", tls=[certificate(not_after="2026-01-20T00:00:00Z")]),
                     checked("20260102-000000", tls=[certificate()], profile="full"),
                     checked("20260103-000000", **silent), checked("20260104-000000", **silent))
        self.assertEqual(found["www.corp.test", 443]["tls"]["before"], {"at": "2026-01-02T00:00:00Z", "not_after": "2026-03-01T00:00:00Z"})

    def test_newer_https_overrules_not_encrypted(self):
        def on_8080(stamp, scheme, make=checked, **more):
            url = f"{scheme}://www.corp.test:8080/"
            return make(stamp, event("URL", {"url": url}, url, host="www.corp.test", port=8080, tags=["status-200"]), **more)

        for why, more in (("failed", {"failed": {"certificate": "stopped"}}), ("not_since", {"make": scan})):
            with self.subTest(why):
                newer = on_8080("20260102-000000", "https", **more)
                row = rows(on_8080("20260101-000000", "http"), newer)["www.corp.test", 8080]
                self.assertEqual(row["url"], "https://www.corp.test:8080/")
                self.assertEqual(row["tls"], {"state": "unknown", "why": why, "at": "2026-01-02T00:00:00Z"})
                # The check ran before anybody saw the service at all
                row = rows(checked("20260101-000000"), newer)["www.corp.test", 8080]
                self.assertEqual(row["tls"], {"state": "unknown", "why": why, "at": "2026-01-02T00:00:00Z"})
        row = rows(on_8080("20260101-000000", "https", scan), on_8080("20260102-000000", "http"))["www.corp.test", 8080]
        self.assertEqual(row["tls"]["state"], "none")  # the https was before

    def test_no_versions_of_tls_beside_not_encrypted(self):
        facts = {"tls": [{"host": "www.corp.test", "port": 80, "version": "tls10", "versions": ["tls10"]}]}
        plain = page("http://www.corp.test/", 80, 200, "Hi")
        row = rows(checked("20260101-000000", profile="full", tools=facts), checked("20260102-000000", plain))["www.corp.test", 80]
        self.assertEqual((row["tls"]["state"], row["protocols"]), ("none", None))

    def test_a_port_with_only_http_is_not_encrypted(self):
        plain, both = page("http://www.corp.test/", 80, 200, "Hi"), page("http://www.corp.test:443/", 443, 400, "Bad")
        found = rows(checked("20260101-000000", plain, both))
        self.assertEqual((found["www.corp.test", 80]["tls"]["state"], found["www.corp.test", 80]["tls"]["why"]), ("none", ""))
        self.assertEqual(found["www.corp.test", 443]["tls"]["state"], "unknown")  # there is https, too

    def test_why_nothing_is_known_of_a_certificate(self):
        www, ssh = host("www.corp.test"), port("www.corp.test", 22)
        for why, at, run, number in (
                ("no_scan", None, scan("20260101-000000", www, site("www.corp.test"), extra={"tls": []}), 443),
                ("old_scan", "2026-01-01T00:00:00Z", checked("20260101-000000", tls=None), 443),
                ("no_website", "2026-01-01T00:00:00Z", checked("20260101-000000", ssh), 22),
                ("unreadable", "2026-01-01T00:00:00Z", checked("20260101-000000"), 443),
                ("unreadable", "2026-01-01T00:00:00Z", checked("20260101-000000", tls=[certificate(not_after="soon")]), 443)):
            with self.subTest(why):
                self.assertEqual(rows(run)["www.corp.test", number]["tls"], {"state": "unknown", "why": why, "at": at})

    def test_a_scan_that_did_not_look_changes_nothing(self):
        read = checked("20260101-000000", tls=[certificate()])
        passive = scan("20260102-000000", host("www.corp.test"), profile="passive", extra={"tls": [], "modules": ["crt"]})
        self.assertTrue(passive.snapshot.tls_read)
        tls = rows(read, passive)["www.corp.test", 443]["tls"]
        self.assertEqual((tls["state"], tls["at"]), ("read", "2026-01-01T00:00:00Z"))

    def test_a_check_that_failed_says_nothing_about_other_places(self):
        """It is listed as run, and has the facts of the places it came to before it broke."""
        www, read, plain = ("www.corp.test", 443), certificate(), page("http://www.corp.test/", 80, 200, "Hi")
        for broken in ({"failed": {"certificate": "it took too long"}}, {"log": "2026-01-01 00:00:00,000 [ERROR] "
                       "bbot.modules.certificate base.py:1 Setting error state: x\n"}):
            with self.subTest(broken):
                self.assertEqual(rows(checked("20260102-000000", **broken))[www]["tls"],
                                 {"state": "unknown", "why": "failed", "at": "2026-01-02T00:00:00Z"})
                self.assertEqual(rows(checked("20260102-000000", plain, **broken))["www.corp.test", 80]["tls"]["why"], "failed")
                tls = rows(checked("20260101-000000", tls=[read]), checked("20260102-000000", **broken))[www]["tls"]
                self.assertEqual((tls["state"], tls["at"]), ("read", "2026-01-01T00:00:00Z"))
                for facts, state, why in (({"tls": [read]}, "read", ""), ({"silent": ["www.corp.test:443"]}, "silent", "failed")):
                    tls = rows(checked("20260101-000000"), checked("20260102-000000", **facts, **broken))[www]["tls"]
                    self.assertEqual((tls["state"], tls["why"], tls["at"]), (state, why, "2026-01-02T00:00:00Z"))

    def test_a_failed_check_is_the_reason_where_only_that_scan_saw_the_place(self):
        before = scan("20260101-000000", host("www.corp.test"), extra={"modules": ["certificate"], "tls": []})
        tls = rows(before, checked("20260102-000000", failed={"certificate": "stopped"}))["www.corp.test", 443]["tls"]
        self.assertEqual((tls["state"], tls["why"], tls["at"]), ("unknown", "failed", "2026-01-02T00:00:00Z"))

    def test_a_scan_that_did_not_see_the_service_did_not_look_there(self):
        other = event("URL", {"url": "https://www.corp.test:9443/"}, "9443", host="www.corp.test", port=9443, tags=["status-200"])
        full = checked("20260101-000000", other, tls=[certificate(port=9443)], profile="full")
        found = rows(full, checked("20260102-000000", tls=[certificate()]))
        self.assertEqual([found["www.corp.test", number]["tls"]["at"][:10] for number in (443, 9443)], ["2026-01-02", "2026-01-01"])

    def test_a_website_that_gave_up_encryption(self):
        def seen(stamp, scheme, **more):
            url = f"{scheme}://www.corp.test:8080/"
            return checked(stamp, event("URL", {"url": url}, url, host="www.corp.test", port=8080, tags=["status-200"]), **more)

        found = rows(seen("20260101-000000", "https", tls=[certificate(port=8080)]), seen("20260102-000000", "http"))
        self.assertEqual(found["www.corp.test", 8080]["tls"], {"state": "none", "why": "", "at": "2026-01-02T00:00:00Z"})

    def test_facts_of_an_ipv6_host(self):
        six = "2001:db8::1"
        opened = event("OPEN_TCP_PORT", f"[{six}]:443", "six", host=six, port=443, module="portscan")
        facts = {"tls": [{"host": six, "port": 443, "version": "tls13", "versions": ["tls12", "tls13"]}]}
        found = rows(checked("20260101-000000", opened, tls=[certificate(host=six)], tools=facts))[six, 443]
        self.assertEqual((found["tls"]["state"], found["protocols"]), ("read", {"version": "tls13", "versions": ["tls12", "tls13"]}))
        self.assertEqual(rows(checked("20260101-000000", opened, silent=[f"{six}:443"]))[six, 443]["tls"]["state"], "silent")
        self.assertEqual(rows(checked("20260101-000000", opened))[six, 443]["tls"]["why"], "unreadable")

    def test_aliases_redirect_and_server(self):
        name = "www.corp.test"
        facts = {"names": {name: {"cname": ["a.cdn.test"]}, "a.cdn.test": {"cname": ["b.cdn.test"]}},
                 "web": [{"url": f"https://{name}/", "location": "/login", "server": "nginx"}]}
        found = rows(checked("20260101-000000", port(name, 22), tools=facts))
        web, ssh = found[name, 443], found[name, 22]
        self.assertEqual((web["cname"], web["redirect"], web["server"]), (["a.cdn.test", "b.cdn.test"], "/login", "nginx"))
        self.assertEqual((web["sites"][0]["redirect"], web["sites"][0]["server"]), ("/login", "nginx"))
        self.assertEqual((ssh["cname"], ssh["redirect"], ssh["server"], ssh["protocols"]), (web["cname"], "", "", None))

    def test_aliases_are_those_of_the_newest_scan_that_knows_some(self):
        name = "www.corp.test"

        def pointing(stamp, *aliases):
            return checked(stamp, tools={"names": {name: {"cname": list(aliases)}}})

        moved = [pointing("20260101-000000", "old.cdn.test"), pointing("20260102-000000", "new.cdn.test")]
        self.assertEqual(rows(*moved)[name, 443]["cname"], ["new.cdn.test"])
        self.assertEqual(rows(*moved, pointing("20260103-000000"))[name, 443]["cname"], ["new.cdn.test"])
        self.assertEqual(rows(pointing("20260101-000000"))[name, 443]["cname"], [])
        self.assertIsNone(rows(pointing("20260101-000000", "a.test", "b.test"))[name, 443]["cname"])  # in an unknown order

    def test_a_network_that_only_the_tools_know(self):
        run = checked("20260101-000000", tools={"networks": {"192.0.2.1": {"kind": "waf", "name": "akamai"}}})
        self.assertEqual(rows(run)["www.corp.test", 443]["network"], {"provider": "akamai", "region": "", "shared": True})
        edge = ranges.Ranges({"aws": ranges.table([("192.0.2.0/24", "eu-1", False)])})
        self.assertEqual(rows(run, ranges=edge)["www.corp.test", 443]["network"]["provider"], "aws")

    def test_a_rejected_host_has_no_row(self):
        marks = {"www.corp.test": {"mine": "no", "tags": []}}
        run = scan("20260101-000000", host("www.corp.test"), site("www.corp.test"), problem("www.corp.test"))
        found = rows(*view.report_runs([run], marks, ["corp.test"]), records={"assets": marks})
        self.assertNotIn("www.corp.test", {name for name, _ in found})

    def test_a_target_without_scans_has_no_rows(self):
        self.assertEqual(rows(), {})


WEB, SSH = ("www.corp.test", 443), ("www.corp.test", 22)
ALL = ("git", "http", "crt", "portscan", "gowitness")
NGINX = "https://www.corp.test/"
NO_ANSWER = ("unseen", "DNS gave no answer for www.corp.test", [])


def dns(*events):
    """What scan/tools.py writes down when dnsx works: it is asked for the names of BBOT, and finds the same."""
    names = {e["data"]: e["resolved_hosts"] for e in events if e["type"] == "DNS_NAME" and not e["scope_distance"]}
    return {"names": {name: {"a": found, "cname": []} for name, found in names.items() if found},
            "unanswered": sorted(name for name, found in names.items() if not found)}


def kit(events, extra=None, dnsx=None):
    """kit.json. dnsx: what it said, if that is not what BBOT found, or False if it did not run."""
    if extra is None or dnsx is False:
        return extra
    return {"modules": ["dnsx"], "tools": dns(*events) if dnsx is None else dnsx, **extra}


def about(name, text, module, **more):
    """kit.json with a finding of one of our own checks."""
    return {"findings": [model.finding(text, module=module, host=name, **more)]}


def day(number, *events, extra={}, dnsx=None, **more):
    """The scan of one day in January. Its own checks ended, unless `extra` is None."""
    extra = kit([start("corp.test"), *events], extra, dnsx)
    return scan(f"202601{number:02}-000000", *events, **{"modules": ALL, "extra": extra, **more})


def start(name, kind="DNS_NAME"):
    """What the scan was told to look at. BBOT tags it, also where `origins` replaces its path."""
    return event(kind, name, name, host=name, module="SEED", resolved_hosts=["192.0.2.1"], tags=["in-scope", "seed"])


def bare(name="www.corp.test", *tags):
    """A starting point without an address. BBOT names it all the same."""
    return {**start(name), "resolved_hosts": [], "tags": ["seed", *tags]}


def seeded(number, origins, *events, corp=None, extra={}, dnsx=None, **more):
    """The scan of one day, which knows how its starting points were found before."""
    events = [corp or start("corp.test"), *events]
    rows = [{"type": "SCAN", "data_json": {"status": "STARTING", "preset": {"modules": list(ALL)}}},
            *events, {"type": "SCAN", "data_json": {"status": "FINISHED"}}]
    paths = {name: [{"type": "DNS_NAME", "value": value, "module": module, "text": ""} for value, module in path]
             for name, path in origins.items()}
    run = day(number, extra=extra, **more)
    return dataclasses.replace(run, snapshot=model.read(run.snapshot.name, rows, kit(events, extra, dnsx), paths))


def next_scan(runs, number, answers, **more):
    """The scan that the worker would order after `runs`. www.corp.test has an address and a website if it `answers`, and
    only then can `crt` lead to it. None: BBOT got no answer for any name."""
    ws = workspace(*runs)
    seeds = [name for name in assets.seeds(view.body(ws)["assets"]) if name != "corp.test"]
    known = assets.origins([run.snapshot for run in runs], seeds)
    origins = {name: [(step["value"], step["module"]) for step in path] for name, path in known.items()}
    events = [start(name) if answers else bare(name) for name in seeds]
    if answers:
        events = [*(events or [below(start("corp.test"), host("www.corp.test"))]), site("www.corp.test")]
    return seeds, seeded(number, origins, *events, corp=bare("corp.test") if answers is None else None, **more)


def below(parent, found):
    """An event that `parent` led to."""
    return {**found, "parent_chain": [*parent["parent_chain"], found["uuid"]], "discovery_path": []}


def at(number):
    return f"2026-01-{number:02}T00:00:00Z"


def www(*more, ips=("192.0.2.1",)):
    return {**host("www.corp.test"), "resolved_hosts": list(ips)}, site("www.corp.test"), *more


def changes(row, *whats):
    return [(c["at"][8:10], c["what"], c["before"], c["after"], c["sure"]) for c in row["changes"]
            if not whats or c["what"] in whats]


class History(unittest.TestCase):
    def test_a_service_that_vanished_is_gone_with_its_last_details(self):
        found = rows(day(1, *www(software("nginx:1.24.0", NGINX), port("www.corp.test", 22), ips=["192.0.2.9"])),
                     day(2, host("www.corp.test")))
        web = found[WEB]
        self.assertEqual((web["seen"], web["seen_why"], web["title"], web["status"], web["ips"]),
                         ("gone", "The standard scan looked there and didn't find it", "Hello", 200, ["192.0.2.9"]))
        self.assertEqual(named(web["tech"]), [("Nginx", "1.24.0")])
        self.assertEqual((web["first_seen"], web["last_seen"], web["changed_at"]), (at(1), at(1), at(2)))
        self.assertEqual(changes(web), [("02", "service", "here", "gone", True)])
        self.assertEqual(found[SSH]["seen"], "gone")

    def test_details_are_those_of_the_last_scan_that_saw_it(self):
        def titled(number, title, **more):
            return day(number, host("www.corp.test"), page(NGINX, 443, 200, title), **more)

        found = rows(titled(1, "Old", profile="full"), titled(2, "Newer"), day(3, host("www.corp.test")))
        self.assertEqual((found[WEB]["seen"], found[WEB]["title"]), ("gone", "Newer"))

    def test_a_service_that_is_there_or_was_never_looked_for_again_is_here(self):
        for runs in ([day(1, *www())], [day(1, *www()), day(2, *www())],
                     [day(1, *www()), day(2, profile="passive")], [day(1), day(2, *www())]):
            row = rows(*runs)[WEB]
            self.assertEqual((row["seen"], row["seen_why"], row["changes"], row["changed_at"]), ("here", "", [], None))

    def test_the_newest_later_scan_of_the_same_profile_judges(self):
        # The passive scan saw it last, so the standard one of the third day says nothing about it.
        runs = [day(1, *www()), day(2, *www(), profile="passive"), day(3)]
        self.assertEqual(rows(*runs)[WEB]["seen"], "here")
        self.assertEqual(rows(*runs, day(4, bare(), profile="passive"))[WEB]["seen"], "gone")
        broken = day(3, extra={"failed": {"http": "x"}})
        self.assertEqual(rows(day(1, *www()), day(2, bare()), broken)[WEB]["seen"], "gone")  # that one takes nothing back
        self.assertEqual(rows(day(1, *www()), broken, day(4, bare()))[WEB]["seen"], "gone")

    def test_a_scan_that_did_not_finish_and_a_check_of_a_fix_judge_nothing(self):
        for more in ({"status": "ABORTED"}, {"profile": "verify-standard"}):
            self.assertEqual(rows(day(1, *www()), day(2, **more))[WEB]["seen"], "here", more)

    def test_what_the_scan_could_not_see_is_not_gone(self):
        left = day(2, host("www.corp.test"))
        left.excluded = [{"host": "www.corp.test", "keeps": []}]
        ended = day(2)
        ended.health = {"ok": False, "failed": {"*": "killed"}, "skipped": {}, "blind": []}
        skipped = day(2)
        skipped.health = {"ok": True, "failed": {}, "skipped": {"http": "no key"}, "blind": []}
        for later, why in ((day(2, extra={"failed": {"http": "x"}}), "http failed"), (left, "Left out as not yours"),
                           (ended, "http failed"), (skipped, "http did not run"),
                           (day(2, modules=("git", "crt")), "http did not run")):
            row = rows(day(1, *www()), later)[WEB]
            self.assertEqual((row["seen"], row["seen_why"], row["title"]), ("unseen", why, "Hello"))
            self.assertEqual((row["changes"], row["changed_at"]), ([], None))

    def test_only_the_module_that_found_it_counts(self):
        found = rows(day(1, *www(port("www.corp.test", 22))),
                     day(2, host("www.corp.test"), extra={"failed": {"portscan": "x"}}))
        self.assertEqual((found[WEB]["seen"], found[SSH]["seen"]), ("gone", "unseen"))

    def test_a_host_that_nothing_led_to_is_not_gone(self):
        """The module that named the host broke, so the others never got to look at it."""
        named = {**site("www.corp.test"), "parent_chain": ["DNS_NAME:www.corp.test", "URL:www.corp.test"]}
        first, failed = day(1, host("www.corp.test"), named), {"failed": {"crt": "x"}}
        row = rows(first, day(2, extra=failed))[WEB]
        self.assertEqual((row["seen"], row["seen_why"]), ("unseen", "crt failed"))
        self.assertEqual(rows(first, day(2, host("www.corp.test"), extra=failed))[WEB]["seen"], "gone")

    def test_a_service_known_from_a_problem_alone_is_never_gone(self):
        row = rows(day(1, host("www.corp.test"), problem("www.corp.test")), day(2, host("www.corp.test")))[WEB]
        self.assertEqual((row["seen"], row["seen_why"]), ("unseen", "No scan has seen its port or website"))

    def test_a_service_known_from_a_problem_alone_keeps_the_aliases_of_its_host(self):
        """No scan showed its port or website, so there is no last look that they could be from."""
        named = {"extra": {"tools": {"names": {"www.corp.test": {"cname": ["edge.cdn.test"]}}}}}
        row = rows(day(1, host("www.corp.test"), problem("www.corp.test"), **named), day(2, host("www.corp.test")))[WEB]
        self.assertEqual((row["seen"], row["cname"]), ("unseen", ["edge.cdn.test"]))

    def test_a_service_that_came_back_tells_of_the_gap(self):
        found = rows(day(1, *www()), day(2, bare()), day(3), day(4, *www()))
        self.assertEqual((found[WEB]["seen"], found[WEB]["changed_at"]), ("here", at(4)))
        self.assertEqual(changes(found[WEB]), [("04", "service", "gone", "here", True), ("02", "service", "here", "gone", True)])
        blind = rows(day(1, *www()), day(2, extra={"failed": {"http": "x"}}), day(3, *www()))
        self.assertEqual((blind[WEB]["seen"], blind[WEB]["changes"]), ("here", []))

    def test_status_and_title(self):
        def shows(number, status, title, url=NGINX, **more):
            return day(number, host("www.corp.test"), page(url, 443, status, title), **more)

        row = rows(shows(1, 200, "Shop"), shows(2, 503, "Down"))[WEB]
        self.assertEqual(changes(row), [("02", "status", "200", "503", True), ("02", "title", "Shop", "Down", True)])
        self.assertEqual(row["changed_at"], at(2))
        # Another profile, another page, and a title that nobody read are no change.
        self.assertEqual(rows(shows(1, 200, "Shop"), shows(2, 503, "Down", profile="full"))[WEB]["changes"], [])
        self.assertEqual(rows(shows(1, 200, "Shop"), shows(2, 404, "Lost", NGINX + "login"))[WEB]["changes"], [])
        self.assertEqual(changes(rows(shows(1, 200, "Shop"), shows(2, 200, ""), shows(3, 200, "Shop"))[WEB]), [])
        self.assertEqual(changes(rows(shows(1, 200, "Shop"), shows(2, 200, ""), shows(3, 200, "New"))[WEB]),
                         [("03", "title", "Shop", "New", True)])

    def test_addresses(self):
        edge = ranges.Ranges({"cloudflare": ranges.table([("198.51.100.0/24", "", True)])})

        def moved(*lists):
            return changes(rows(*(day(n, *www(ips=ips)) for n, ips in enumerate(lists, 1)), ranges=edge)[WEB])

        self.assertEqual(moved(["192.0.2.1"], ["192.0.2.2", "192.0.2.1"]),
                         [("02", "ips", "192.0.2.1", "192.0.2.1, 192.0.2.2", True)])
        self.assertEqual(moved(["192.0.2.1"], ["192.0.2.1", "alias.corp.test"]), [])  # the same address
        self.assertEqual(moved(["192.0.2.1"], [], ["192.0.2.1"]), [])  # nobody got an answer
        self.assertEqual(moved(["198.51.100.1"], ["198.51.100.2"]), [])  # both are shared by many
        self.assertEqual(moved(["192.0.2.1"], ["198.51.100.2"]), [("02", "ips", "192.0.2.1", "198.51.100.2", True)])

    def test_a_move_before_the_service_was_there_is_not_its_change(self):
        found = rows(day(1, *www()), day(2, *www(port("www.corp.test", 22), ips=["192.0.2.2"])))
        self.assertEqual((len(found[WEB]["changes"]), found[SSH]["changes"]), (1, []))

    def versions(self, *lists, **more):
        runs = [day(n, *www(*(software(name, NGINX) for name in names)), **more.get(f"day{n}", {}))
                for n, names in enumerate(lists, 1)]
        return rows(*runs)[WEB]

    def test_a_version_is_sure_once_two_scans_show_it(self):
        row = self.versions(["nginx:1.14"], ["nginx:1.24"])
        self.assertEqual(changes(row), [("02", "software", "Nginx 1.14", "Nginx 1.24", False)])
        self.assertIsNone(row["changed_at"])  # it counts once it is sure
        row = self.versions(["nginx:1.14"], ["nginx:1.24"], ["nginx:1.24"])
        self.assertEqual(changes(row), [("02", "software", "Nginx 1.14", "Nginx 1.24", True)])
        self.assertEqual(row["changed_at"], at(2))
        row = self.versions(["nginx:1.14"], ["nginx:1.24"], ["nginx:1.14"])
        self.assertEqual([c["sure"] for c in row["changes"]], [False, False])
        # A scan that recognised no software at all is not in between.
        self.assertTrue(self.versions(["nginx:1.14"], ["nginx:1.24"], [], ["nginx:1.24"])["changes"][0]["sure"])
        # Only the next scan of the same profile confirms it, as the page says of a change that was "seen once".
        row = self.versions(["nginx:1.24"], ["nginx:1.25"], ["nginx:1.25"], day3={"profile": "full"})
        self.assertEqual([c["sure"] for c in row["changes"]], [False])
        row = self.versions(["nginx:1.24"], ["nginx:1.25"], ["nginx:1.24"], ["nginx:1.25"])
        self.assertEqual([c["sure"] for c in row["changes"]], [False, False, False])

    def test_another_spelling_is_no_change(self):
        """One scanner says http_server, the next one Apache HTTP Server."""
        for one, two in ((["http_server:2.4"], ["Apache HTTP Server:2.4"]), (["httpd:2.4", "apache:2.4"], ["apache:2.4"]),
                         (["apache:2.4", "httpd"], ["httpd:2.4"]), (["made up:1"], ["Made Up:1"])):
            self.assertEqual(self.versions(one, two, one)["changes"], [], one)
        row = self.versions(["http_server:2.4"], ["apache:2.5"], ["httpd:2.5"])
        self.assertEqual(changes(row), [("02", "software", "Apache HTTP Server 2.4", "Apache HTTP Server 2.5", True)])
        # The order of two versions doesn't depend on who said which
        self.assertEqual(self.versions(["apache:2.4", "httpd:2.5"], ["apache:2.5", "httpd:2.4"])["changes"], [])
        # Under any spelling, only a scan with a working finder says that it went.
        broken = {"extra": {"failed": {"gowitness": "x"}}}
        self.assertEqual(self.versions(["httpd:2.4", "php:8.1"], ["php:8.1"], day2=broken)["changes"], [])

    def test_software_that_came_and_went(self):
        row = self.versions(["nginx:1.14", "php:8.1"], ["nginx:1.14"], ["nginx:1.14"], ["nginx:1.14", "jquery"])
        self.assertEqual(changes(row), [("04", "software", "", "jQuery", False), ("02", "software", "PHP 8.1", "", True)])

    def test_changes_of_one_scan_are_always_in_the_same_order(self):
        names = [f"tool{n}" for n in range(9)]
        row = self.versions([f"{name}:1.0" for name in names], [f"{name}:2.0" for name in reversed(names)])
        self.assertEqual([c["after"] for c in row["changes"]], [f"{name} 2.0" for name in names])

    def test_a_version_that_nobody_read_is_no_change(self):
        self.assertEqual(self.versions(["nginx:1.14"], ["nginx"], ["nginx:1.14"])["changes"], [])
        self.assertEqual(self.versions(["nginx"], ["nginx:1.14"])["changes"], [])
        self.assertEqual(changes(self.versions(["nginx:1.14"], ["nginx"], ["nginx:1.24"])),
                         [("03", "software", "Nginx 1.14", "Nginx 1.24", False)])

    def test_software_is_not_missed_by_a_module_that_broke(self):
        both, one, broken = ["nginx:1.14", "php:8.1"], ["nginx:1.14"], {"extra": {"failed": {"gowitness": "x"}}}
        self.assertEqual(self.versions(both, one, both, day2=broken)["changes"], [])
        self.assertEqual(self.versions(one, both, day1=broken)["changes"], [])

    def test_a_new_certificate_is_one_change(self):
        """With the facts as the scanner writes them. An issuer that changed says enough about the fingerprint."""
        def shows(stamp, *facts, **more):
            return checked(stamp, tls=[certificate(issuer=ca, sha256=print_ * 64) for ca, print_ in facts], **more)
        www, one, two, three = ("www.corp.test", 443), "20260101-000000", "20260102-000000", "20260103-000000"
        self.assertEqual(changes(rows(shows(one, ("Old CA", "a")), shows(two), shows(three, ("New CA", "b")))[www]),
                         [("03", "issuer", "Old CA", "New CA", True)])
        self.assertEqual(changes(rows(shows(one, ("CA", "a")), shows(two, ("CA", "b")))[www]),
                         [("02", "fingerprint", "a" * 64, "b" * 64, True)])
        self.assertEqual(changes(rows(shows(one, ("", "a")), shows(two, ("CA", "b")))[www]),
                         [("02", "fingerprint", "a" * 64, "b" * 64, True)])
        self.assertEqual(rows(checked(one, tls=None), shows(two, ("New CA", "b")))[www]["changes"], [])
        self.assertEqual(rows(shows(one, ("CA", "a")), shows(two, ("Other", "b"), profile="full"))[www]["changes"], [])

    def test_a_new_certificate_of_an_ipv6_host(self):
        six = "2001:db8::1"
        opened = event("OPEN_TCP_PORT", f"[{six}]:443", f"[{six}]:443", host=six, port=443, module="portscan")
        found = rows(*(checked(stamp, opened, tls=[certificate(host=six, sha256=print_ * 64)]) for stamp, print_ in
                       (("20260101-000000", "a"), ("20260102-000000", "b"))))
        self.assertEqual(changes(found[six, 443]), [("02", "fingerprint", "a" * 64, "b" * 64, True)])

    def test_a_gone_service_keeps_what_was_read_of_it(self):
        """Its certificate, aliases, redirect, server and versions of TLS are those of the last look at it."""
        def web(url="https://www.corp.test/"):
            data = {"url": url, "http_title": "Hello", "redirect_location": "/login"}
            return event("URL", data, url, host="www.corp.test", port=443, module="http", tags=["status-302"])
        def named(alias):
            return event("DNS_NAME", "www.corp.test", "www.corp.test", host="www.corp.test", tags=["in-scope"],
                         resolved_hosts=["192.0.2.1"], dns_children={"A": ["192.0.2.1"], "CNAME": [alias]})
        def looked(number, *events, tls=(), modules=("certificate", "http"), tools=None, **more):
            return day(number, *events, extra={"modules": list(modules), "tls": list(tls), "tools": tools or {}}, **more)
        facts = {"tls": [{"host": "www.corp.test", "port": 443, "version": "tls13", "versions": ["tls13"]}],
                 "web": [{"host": "www.corp.test", "port": 443, "server": "nginx"}]}
        seen = looked(1, named("old.cdn.test"), web(), tls=[certificate()], tools=facts)
        row = rows(seen, looked(2, named("new.cdn.test")), looked(3, named("new.cdn.test")))[WEB]
        self.assertEqual(row["seen"], "gone")
        self.assertEqual((row["tls"]["state"], row["tls"]["at"][:10], row["tls"]["sha256"]), ("read", "2026-01-01", "a" * 64))
        self.assertEqual((row["cname"], row["redirect"], row["protocols"]),
                         (["old.cdn.test"], "/login", {"version": "tls13", "versions": ["tls13"]}))
        # The check for certificates ran only after it was gone, so that check says nothing about it.
        unread = rows(looked(1, web(), modules=["http"]), looked(2, host("www.corp.test")))[WEB]
        self.assertEqual((unread["seen"], unread["tls"]), ("gone", {"state": "unknown", "why": "no_scan", "at": None}))
        ssh = rows(day(1, host("www.corp.test"), port("www.corp.test", 22), extra={"modules": ["portscan"]}),
                   looked(2, host("www.corp.test"), modules=["portscan", "certificate"]))["www.corp.test", 22]
        self.assertEqual((ssh["seen"], ssh["tls"]), ("gone", {"state": "unknown", "why": "no_scan", "at": None}))

    def test_a_gone_service_keeps_its_labels_and_technologies(self):
        def crawled(number, *events, login=(), **more):
            pages = [{"url": NGINX, "login": yes} for yes in login]
            return day(number, *events, extra={"modules": [*ALL, "katana"], "tools": {"pages": pages}}, **more)
        shown = crawled(1, *www(software("http_server:2.4", NGINX)), login=[True])
        found = rows(shown, crawled(2, host("www.corp.test")), records={"assets": {"www.corp.test": {"hidden": ["public-site"]}}})[WEB]
        self.assertEqual(found["seen"], "gone")
        self.assertEqual([tech["name"] for tech in found["tech"]], ["Apache HTTP Server"])
        self.assertEqual((found["tech"][0]["text"], found["categories"]), ("Serves websites.", ["server"]))
        # The later crawl didn't see the page, so it says nothing about its password field.
        self.assertEqual([(label["id"], label["why"]) for label in found["labels"]],
                         [("sign-in", "One of its pages has a password field")])
        self.assertEqual([label["id"] for label in found["hidden_labels"]], ["public-site"])
        # What the last look showed counts, not what an older one did.
        found = rows(shown, crawled(2, *www(), login=[False]), crawled(3, host("www.corp.test")))[WEB]
        self.assertEqual((found["seen"], [label["id"] for label in found["labels"]]), ("gone", ["public-site"]))

    def test_the_newest_20_changes_are_kept(self):
        runs = [day(n, host("www.corp.test"), page(NGINX, 443, 200, f"Page {n}")) for n in range(1, 25)]
        found = rows(*runs, now=NOW.replace(day=30))[WEB]["changes"]
        self.assertEqual((len(found), found[0]["after"], found[-1]["after"]), (20, "Page 24", "Page 5"))

    def test_a_rejected_host_has_no_history(self):
        marks = {"www.corp.test": {"mine": "no", "tags": []}}
        runs = view.report_runs([day(1, *www()), day(2)], marks, ["corp.test"])
        self.assertEqual(service_history.history(runs).keys() & {WEB, SSH}, set())
        self.assertNotIn(WEB, rows(*runs, records={"assets": marks}))

    def test_an_ipv6_host_can_be_gone(self):
        net = start("2001:db8::/64", "IP_RANGE")
        one, two = (below(net, port(f"2001:db8::{n}", 8080)) for n in (1, 2))
        found = rows(day(1, net, one, two), day(2, net, two))
        self.assertEqual((found["2001:db8::1", 8080]["seen"], found["2001:db8::1", 8080]["ips"]), ("gone", ["2001:db8::1"]))
        # Nothing shows that the later scan was told to look there.
        for runs in ([day(1, net, one, two), day(2)], [day(1, one), day(2)]):
            self.assertEqual(rows(*runs)["2001:db8::1", 8080]["seen"], "unseen")

    def judged(self, *runs):
        row = rows(*runs)[WEB]
        return row["seen"], row["seen_why"], row["changes"]

    def test_a_host_the_scan_did_not_start_from_is_not_gone(self):
        first = day(1, start("www.corp.test"), site("www.corp.test"))
        self.assertEqual(self.judged(first, day(2)), ("unseen", "The scan did not start from www.corp.test", []))
        self.assertEqual(self.judged(first, day(2, start("www.corp.test")))[0], "gone")

    def test_what_a_starting_point_led_to_is_not_gone_without_it(self):
        shop = start("shop.test")
        named = below(shop, host("www.corp.test"))
        first = day(1, shop, named, below(named, site("www.corp.test")))
        self.assertEqual(self.judged(first, day(2)), ("unseen", "The scan did not start from shop.test", []))
        self.assertEqual(self.judged(first, day(2, shop, bare()))[0], "gone")
        self.assertEqual(self.judged(first, day(2, shop)), ("unseen", "The scan did not find www.corp.test", []))

    def test_a_confirmed_host_that_another_profile_found_is_not_gone(self):
        found = {"www.corp.test": [("corp.test", "SEED"), ("www.corp.test", "dnsbrute")]}
        first = seeded(1, found, start("www.corp.test"), site("www.corp.test"))
        self.assertEqual(self.judged(first, seeded(2, {})), ("unseen", "The scan did not start from www.corp.test", []))
        self.assertEqual(self.judged(first, seeded(2, found, start("www.corp.test")))[0], "gone")
        # Without BBOT's tag, the path alone still says enough.
        plain = seeded(1, found, {**start("www.corp.test"), "tags": []}, site("www.corp.test"))
        self.assertEqual(self.judged(plain, seeded(2, {})), ("unseen", "dnsbrute did not run", []))

    def test_a_host_that_was_a_starting_point_for_a_while(self):
        """Its path tells of the module that found it first, not that the scan was told to look there."""
        corp, found = start("corp.test"), {"www.corp.test": [("corp.test", "SEED"), ("www.corp.test", "crt")]}
        named = below(corp, host("www.corp.test"))
        runs = [seeded(1, {}, named, below(named, site("www.corp.test"))),
                seeded(2, found, start("www.corp.test"), site("www.corp.test"))]
        why = "The scan did not start from www.corp.test"
        self.assertEqual(self.judged(*runs, seeded(3, {})), ("unseen", why, []))
        # Put on the blacklist: what still names it is out of scope.
        away = {**named, "scope_distance": 1}
        self.assertEqual(self.judged(*runs, seeded(3, {}, away)), ("unseen", why, []))
        self.assertEqual(self.judged(*runs, seeded(3, {}), seeded(4, {})), ("unseen", why, []))
        self.assertEqual(self.judged(*runs, seeded(3, {}, away), seeded(4, {}, away)), ("unseen", why, []))
        # BBOT names a starting point also when it has no address any more.
        self.assertEqual(self.judged(*runs, seeded(3, found, bare()))[0], "gone")

    def follow(self, *days):
        """Scans one after the other, each ordered from what the ones before found: [(answers, settings of the scan)]."""
        runs, started = [], []
        for number, (answers, more) in enumerate(days, 1):
            seeds, run = next_scan(runs, number, answers, **more)
            runs.append(run)
            started.append("www.corp.test" in seeds)
        return runs, started

    def test_a_name_that_was_removed_stays_gone(self):
        """It answered, so it was a starting point. It stopped answering, so later it is none any more."""
        for fourth in ({}, {"extra": {"failed": {"http": "x"}}}, {"extra": None}):
            runs, started = self.follow((True, {}), (True, {}), (False, {}), (False, fourth), (False, {}))
            self.assertEqual(started, [False, True, True, False, False])
            for some in (runs[:3], runs[:4], runs):
                row = rows(*some)[WEB]
                self.assertEqual((row["seen"], row["seen_why"]),
                                 ("gone", "The standard scan found no address for www.corp.test"))
                self.assertEqual(changes(row), [("03", "service", "here", "gone", True)])

    def test_a_name_that_was_removed_can_return(self):
        runs, _ = self.follow((True, {}), (True, {}), (False, {}), (False, {"extra": {"failed": {"http": "x"}}}), (True, {}))
        row = rows(*runs)[WEB]
        self.assertEqual((row["seen"], row["seen_why"]), ("here", ""))
        self.assertEqual(changes(row), [("05", "service", "gone", "here", True), ("03", "service", "here", "gone", True)])

    def test_a_rejection_removes_a_service_that_is_gone(self):
        marks = {"www.corp.test": {"mine": "no", "tags": []}}
        runs = view.report_runs([day(1, *www()), day(2, host("www.corp.test"))], marks, ["corp.test"])
        self.assertNotIn(WEB, rows(*runs, records={"assets": marks}))

    def test_another_profile_can_tell_that_a_name_has_no_address(self):
        passive = {"profile": "passive", "modules": ("crt",)}
        runs, started = self.follow((True, {}), (True, {}), (False, passive), (False, {}))
        self.assertTrue(started[2])
        for some in (runs[:3], runs):
            row = rows(*some)[WEB]
            self.assertEqual((row["seen"], row["seen_why"]),
                             ("gone", "The passive scan found no address for www.corp.test"))
            self.assertEqual(changes(row), [("03", "service", "here", "gone", True)])

    def test_a_name_without_an_address_proves_nothing_if_dns_did_not_work(self):
        first, passive = day(1, *www()), {"profile": "passive"}
        self.assertEqual(rows(first, day(2, bare(), **passive))[WEB]["seen"], "gone")
        nobody = {"names": {}, "unanswered": ["corp.test", "www.corp.test"]}
        for doubt in ({"dnsx": nobody}, {"dnsx": False}, {"extra": None}, {"extra": {"failed": {"dnsresolve": "x"}}},
                      {"extra": {"failed": {"dnsx": "x"}}}):
            with self.subTest(doubt):
                self.assertEqual(rows(first, day(2, bare(), **doubt, **passive))[WEB]["seen"], "here")
                self.assertEqual(self.judged(first, day(2, bare(), **doubt)), NO_ANSWER)
        # BBOT says itself that it timed out, so what dnsx could not find either may have been the same.
        self.assertEqual(rows(first, day(2, bare("www.corp.test", "a-error"), **passive))[WEB]["seen"], "here")
        self.assertEqual(self.judged(first, day(2, bare("www.corp.test", "a-error"))), NO_ANSWER)
        # A port that answers says that there is an address, whatever DNS says.
        self.assertEqual(rows(first, day(2, bare(), port("www.corp.test", 22), **passive))[WEB]["seen"], "here")

    def test_an_outage_of_dns_in_the_last_scan(self):
        """BBOT writes nothing down when a DNS server fails. Its data looks as if all names had been removed."""
        everyone = {"names": {}, "unanswered": ["corp.test", "www.corp.test"]}
        failed = {"dnsx": everyone, "extra": {"failed": {"dnsx": "no DNS server answered"}}}
        runs, started = self.follow((True, {}), (True, {}), (None, failed))
        self.assertTrue(started[2])
        self.assertEqual(self.judged(*runs), NO_ANSWER)
        # It works again when dnsx asks.
        names = {name: {"a": ["192.0.2.1"], "cname": []} for name in ("corp.test", "www.corp.test")}
        runs, _ = self.follow((True, {}), (True, {}), (None, {"dnsx": {"names": names, "unanswered": []}}))
        self.assertEqual(self.judged(*runs), ("unseen", "BBOT found no address for www.corp.test, but dnsx did", []))
        # A name that is no starting point is missing then, and dnsx is not asked for what BBOT doesn't have.
        away = seeded(2, {}, corp=bare("corp.test"), dnsx=dns(start("corp.test")))
        self.assertEqual(self.judged(day(1, *www()), away), ("unseen", "The scan did not find www.corp.test", []))
        # It answered for the others, and not for this one.
        runs, _ = self.follow((True, {}), (True, {}), (None, {"dnsx": dns(start("corp.test"), bare())}))
        self.assertEqual(self.judged(*runs)[:2], ("gone", "The standard scan found no address for www.corp.test"))

    def test_an_outage_after_a_name_was_removed(self):
        for later in ({"dnsx": False}, {"extra": {"failed": {"dnsx": "x"}}}, {}):
            runs, _ = self.follow((True, {}), (True, {}), (False, {}), (None, later), (True, {}))
            self.assertEqual(self.judged(*runs[:4])[0], "gone")
            row = rows(*runs)[WEB]
            self.assertEqual((row["seen"], [c[:4] for c in changes(row)]),
                             ("here", [("05", "service", "gone", "here"), ("03", "service", "here", "gone")]))

    def test_a_scan_without_dnsx_cannot_tell_that_a_name_was_removed(self):
        runs, _ = self.follow((True, {}), (True, {}), (False, {"dnsx": False}), (False, {}))
        self.assertEqual(self.judged(*runs[:3]), NO_ANSWER)
        self.assertEqual(self.judged(*runs)[0], "unseen")
        # Nor can a scan from the time before it was written down which names had no answer.
        old = {"names": dns(start("corp.test"))["names"]}
        self.assertEqual(self.judged(day(1, *www()), day(2, bare(), dnsx=old)), NO_ANSWER)

    def test_the_answer_has_to_come_from_the_same_domain(self):
        first, shop = day(1, *www()), start("shop.test")
        lost = {"names": {"shop.test": {"a": ["192.0.2.5"], "cname": []}}, "unanswered": ["corp.test", "www.corp.test"]}
        self.assertEqual(self.judged(first, day(2, shop, bare(), dnsx=lost)), NO_ANSWER)
        # The only name of its domain can only be compared with others.
        single = day(1, start("shop.test"), port("shop.test", 22))
        row = rows(single, day(2, bare("shop.test")))["shop.test", 22]
        self.assertEqual((row["seen"], row["seen_why"]), ("gone", "The standard scan found no address for shop.test"))

    def test_a_name_that_is_only_an_alias_has_no_address(self):
        alias = {**bare(), "resolved_hosts": ["old.cdn.test"]}
        told = dns(start("corp.test"))
        told["names"]["www.corp.test"] = {"a": [], "cname": ["old.cdn.test"]}
        self.assertEqual(self.judged(day(1, *www()), day(2, alias, dnsx=told))[0], "gone")
        self.assertEqual(self.judged(day(1, *www()), day(2, alias, dnsx=False)),
                         ("unseen", "DNS gave only an alias for www.corp.test, and no address", []))

    def test_a_finding_without_a_port_is_no_answer_of_the_host(self):
        """Our own checks ask DNS for the mail records of a domain, and for its lookalikes. That reaches no server."""
        first, key = seeded(1, {}, site("corp.test")), ("corp.test", 443)
        mail, alike = (about("corp.test", name, module) for name, module in (("No DMARC record", "email"), ("Lookalike", "lookalike")))
        works, silent = dns(start("corp.test")), dns(bare("corp.test"))
        but, nothing = "BBOT found no address for corp.test, but dnsx did", "DNS gave no answer for corp.test"
        for what, tags, more, why in (
                ("dnsx found it", (), {"dnsx": works}, but),
                ("and a finding", (), {"dnsx": works, "extra": mail}, but),
                ("dnsx failed", (), {"dnsx": silent, "extra": {**mail, "failed": {"dnsx": "x"}}}, nothing),
                ("no dnsx", (), {"dnsx": False, "extra": alike}, nothing),
                ("BBOT timed out", ("a-error",), {"dnsx": silent, "extra": mail}, nothing)):
            with self.subTest(what):
                row = rows(first, seeded(2, {}, corp=bare("corp.test", *tags), **more))[key]
                self.assertEqual((row["seen"], row["seen_why"], row["changes"]), ("unseen", why, []))
        # Nor does it keep a name that was removed.
        row = rows(first, seeded(2, {}, start("www.corp.test"), corp=bare("corp.test"), extra=mail))[key]
        self.assertEqual((row["seen"], row["seen_why"]), ("gone", "The standard scan found no address for corp.test"))

    def test_a_host_that_only_a_finding_names_was_not_reached(self):
        found = about("www.corp.test", "Lookalike", "lookalike")
        self.assertEqual(self.judged(day(1, *www()), day(2, extra=found)), ("unseen", "The scan did not find www.corp.test", []))
        shop = start("shop.test")
        behind, key = day(1, shop, below(shop, port("192.0.2.7", 22))), ("192.0.2.7", 22)
        row = rows(behind, day(2, extra=about("shop.test", "No DMARC record", "email")))[key]
        self.assertEqual((row["seen"], row["seen_why"]), ("unseen", "The scan did not start from shop.test"))
        row = rows(behind, day(2, extra=about("192.0.2.7", "Odd", "email")))[key]
        self.assertEqual((row["seen"], row["seen_why"]), ("unseen", "The scan did not start from shop.test"))
        # One with a port has reached the server, so the modules had their chance.
        self.assertEqual(self.judged(day(1, *www()), day(2, extra=about("www.corp.test", "Odd", "git", port=8443)))[0], "gone")

    def test_an_address_behind_a_name_that_got_no_answer_is_not_gone(self):
        shop = start("shop.test")
        behind = below(shop, port("192.0.2.7", 22))
        first, key = day(1, shop, behind), ("192.0.2.7", 22)
        for later, seen, why in ((day(2, bare("shop.test"), dnsx=False), "unseen", "DNS gave no answer for shop.test"),
                                 (day(2), "unseen", "The scan did not start from shop.test"),
                                 (day(2, bare("shop.test")), "gone", "The standard scan found nothing that leads to 192.0.2.7 any more"),
                                 (day(2, shop), "gone", "The standard scan found nothing that leads to 192.0.2.7 any more")):
            row = rows(first, later)[key]
            self.assertEqual((row["seen"], row["seen_why"]), (seen, why))

    def test_what_such_a_host_led_to_is_not_gone_without_it(self):
        found = {"shop.test": [("corp.test", "SEED"), ("shop.test", "crt")]}
        shop = start("shop.test")
        named = below(shop, host("www.corp.test", module="excavate"))
        first = seeded(1, found, shop, named, below(named, site("www.corp.test")))
        self.assertEqual(self.judged(first, seeded(2, {})), ("unseen", "The scan did not start from shop.test", []))
        self.assertEqual(self.judged(first, seeded(2, found, shop, bare()))[0], "gone")

    def test_a_silent_address_may_have_been_looked_at(self):
        ip = start("192.0.2.7", "IP_ADDRESS")
        row = rows(day(1, ip, below(ip, port("192.0.2.7", 22))), day(2, ip))["192.0.2.7", 22]
        self.assertEqual((row["seen"], row["seen_why"]), ("unseen", "Nothing shows that the scan looked at 192.0.2.7"))

    def test_a_host_that_dns_names_no_longer_may_still_have_its_address(self):
        corp = start("corp.test")
        mail = below(corp, host("www.corp.test", module="MX"))
        first = day(1, mail, below(mail, site("www.corp.test")))
        self.assertEqual(self.judged(first, day(2)), ("unseen", "The scan did not find www.corp.test", []))
        self.assertEqual(self.judged(first, day(2, bare()))[0], "gone")
        self.assertEqual(self.judged(first, day(2, extra={"failed": {"dnsresolve": "x"}}))[:2], ("unseen", "dnsresolve failed"))

    def test_a_scan_whose_own_checks_did_not_end_makes_nothing_gone(self):
        self.assertEqual(self.judged(day(1, *www()), day(2, host("www.corp.test"), extra=None)),
                         ("unseen", "Not every check ended", []))
        self.assertEqual(self.judged(day(1, *www()), day(2, host("www.corp.test"), extra=None), day(3, bare()))[0], "gone")
        self.assertEqual(self.versions(["nginx:1.14", "php:8.1"], ["nginx:1.14"], day2={"extra": None})["changes"], [])

    def test_only_a_scan_that_looked_makes_missing_software_sure(self):
        both, one, broken = ["nginx:1.14", "php:8.1"], ["nginx:1.14"], {"extra": {"failed": {"gowitness": "x"}}}
        row = self.versions(both, one, one, day3=broken)
        self.assertEqual((changes(row), row["changed_at"]), ([("02", "software", "PHP 8.1", "", False)], None))
        row = self.versions(both, one, one, one, day3=broken)
        self.assertEqual((changes(row), row["changed_at"]), ([("02", "software", "PHP 8.1", "", True)], at(2)))

    def test_software_that_went_during_a_broken_scan_is_reported_later(self):
        both, one, broken = ["nginx:1.14", "php:8.1"], ["nginx:1.14"], {"extra": {"failed": {"gowitness": "x"}}}
        self.assertEqual(changes(self.versions(both, one, one, one, one, day2=broken)),
                         [("03", "software", "PHP 8.1", "", True)])

    def test_software_that_came_during_a_broken_scan_is_reported(self):
        both, one, broken = ["nginx:1.14", "php:8.1"], ["nginx:1.14"], {"extra": {"failed": {"gowitness": "x"}}}
        self.assertEqual(changes(self.versions(one, one, both, both, day2=broken)),
                         [("03", "software", "", "PHP 8.1", True)])

    def test_an_open_issue_stays_on_a_gone_service(self):
        ws = workspace(day(1, *www(problem("www.corp.test"))), day(2, host("www.corp.test")))
        body = view.body(ws)
        row = next(r for r in services.rows(ws, body) if (r["host"], r["port"]) == WEB)
        issue, = body["issues"]
        self.assertIn(issue["status"], view.UNRESOLVED)
        self.assertEqual((row["seen"], [i["id"] for i in row["issues"]], row["score"]),
                         ("gone", [issue["id"]], issue["score"]["value"]))
