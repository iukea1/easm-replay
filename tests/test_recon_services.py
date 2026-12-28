"""The rows of the service inventory, built from small made-up scans."""
import dataclasses
import json
import unittest

from test_recon_view import event, host, problem, scan, site, workspace

from easm.recon import ranges, services, view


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
        self.assertEqual((row["host"], row["port"], row["ips"], row["mine"]), ("www.corp.test", 443, [], "unsure"))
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
                for facts, state in (({"tls": [read]}, "read"), ({"silent": ["www.corp.test:443"]}, "silent")):
                    tls = rows(checked("20260101-000000"), checked("20260102-000000", **facts, **broken))[www]["tls"]
                    self.assertEqual((tls["state"], tls["at"]), (state, "2026-01-02T00:00:00Z"))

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
