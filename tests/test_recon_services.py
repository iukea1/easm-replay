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

    def test_a_rejected_host_has_no_row(self):
        marks = {"www.corp.test": {"mine": "no", "tags": []}}
        run = scan("20260101-000000", host("www.corp.test"), site("www.corp.test"), problem("www.corp.test"))
        found = rows(*view.report_runs([run], marks, ["corp.test"]), records={"assets": marks})
        self.assertNotIn("www.corp.test", {name for name, _ in found})

    def test_a_target_without_scans_has_no_rows(self):
        self.assertEqual(rows(), {})
