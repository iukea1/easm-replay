"""The rows of the service inventory, built from small made-up scans."""
import dataclasses
import json
import unittest

from test_recon_view import NOW, event, host, problem, scan, site, workspace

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
        self.assertEqual(found["www.corp.test", 443]["tech"], [{"name": "nginx", "version": "1.24.0"}])
        self.assertEqual(found["www.corp.test", 9090]["tech"], [{"name": "prometheus", "version": "2.47"}])
        self.assertEqual(found["www.corp.test", 443]["host_tech"], [{"name": "openssh", "version": ""}])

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
        self.assertEqual((row["domain"], row["tech"]), ("", [{"name": "jetty", "version": ""}]))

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


WEB, SSH = ("www.corp.test", 443), ("www.corp.test", 22)
ALL = ("git", "http", "crt", "portscan", "gowitness")
NGINX = "https://www.corp.test/"


def day(number, *events, **more):
    """The scan of one day in January. Its own checks ended, unless `extra` is None."""
    return scan(f"202601{number:02}-000000", *events, **{"modules": ALL, "extra": {}, **more})


def start(name, kind="DNS_NAME"):
    """What the scan was told to look at. BBOT tags it, also where `origins` replaces its path."""
    return event(kind, name, name, host=name, module="SEED", resolved_hosts=["192.0.2.1"], tags=["in-scope", "seed"])


def seeded(number, origins, *events, **more):
    """The scan of one day, which knows how its starting points were found before."""
    rows = [{"type": "SCAN", "data_json": {"status": "STARTING", "preset": {"modules": list(ALL)}}},
            start("corp.test"), *events, {"type": "SCAN", "data_json": {"status": "FINISHED"}}]
    paths = {name: [{"type": "DNS_NAME", "value": value, "module": module, "text": ""} for value, module in path]
             for name, path in origins.items()}
    run = day(number, **more)
    return dataclasses.replace(run, snapshot=model.read(run.snapshot.name, rows, {}, paths))


def next_scan(runs, number, answers, **more):
    """The scan that the worker would order after `runs`. www.corp.test has an address and a website if it `answers`, and
    only then can `crt` lead to it."""
    ws = workspace(*runs)
    seeds = [name for name in assets.seeds(view.body(ws)["assets"]) if name != "corp.test"]
    known = assets.origins([run.snapshot for run in runs], seeds)
    origins = {name: [(step["value"], step["module"]) for step in path] for name, path in known.items()}
    events = [start(name) if answers else {**start(name), "resolved_hosts": []} for name in seeds]
    if answers:
        events = [*(events or [below(start("corp.test"), host("www.corp.test"))]), site("www.corp.test")]
    return seeds, seeded(number, origins, *events, **more)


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
                         ("gone", "Not in the standard scan of 2026-01-02", "Hello", 200, ["192.0.2.9"]))
        self.assertEqual(web["tech"], [{"name": "nginx", "version": "1.24.0"}])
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
        self.assertEqual(rows(*runs, day(4, profile="passive"))[WEB]["seen"], "gone")
        broken = day(3, extra={"failed": {"http": "x"}})
        self.assertEqual(rows(day(1, *www()), day(2), broken)[WEB]["seen"], "gone")  # that one takes nothing back
        self.assertEqual(rows(day(1, *www()), broken, day(4))[WEB]["seen"], "gone")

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

    def test_a_service_that_came_back_tells_of_the_gap(self):
        found = rows(day(1, *www()), day(2), day(3), day(4, *www()))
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
        self.assertEqual(changes(row), [("02", "software", "nginx 1.14", "nginx 1.24", False)])
        self.assertIsNone(row["changed_at"])  # it counts once it is sure
        row = self.versions(["nginx:1.14"], ["nginx:1.24"], ["nginx:1.24"])
        self.assertEqual(changes(row), [("02", "software", "nginx 1.14", "nginx 1.24", True)])
        self.assertEqual(row["changed_at"], at(2))
        row = self.versions(["nginx:1.14"], ["nginx:1.24"], ["nginx:1.14"])
        self.assertEqual([c["sure"] for c in row["changes"]], [False, False])
        # A scan that recognised no software at all is not in between.
        self.assertTrue(self.versions(["nginx:1.14"], ["nginx:1.24"], [], ["nginx:1.24"])["changes"][0]["sure"])

    def test_software_that_came_and_went(self):
        row = self.versions(["nginx:1.14", "php:8.1"], ["nginx:1.14"], ["nginx:1.14"], ["nginx:1.14", "jquery"])
        self.assertEqual(changes(row), [("04", "software", "", "jquery", False), ("02", "software", "php 8.1", "", True)])

    def test_changes_of_one_scan_are_always_in_the_same_order(self):
        names = [f"tool{n}" for n in range(9)]
        row = self.versions([f"{name}:1.0" for name in names], [f"{name}:2.0" for name in reversed(names)])
        self.assertEqual([c["after"] for c in row["changes"]], [f"{name} 2.0" for name in names])

    def test_a_version_that_nobody_read_is_no_change(self):
        self.assertEqual(self.versions(["nginx:1.14"], ["nginx"], ["nginx:1.14"])["changes"], [])
        self.assertEqual(self.versions(["nginx"], ["nginx:1.14"])["changes"], [])
        self.assertEqual(changes(self.versions(["nginx:1.14"], ["nginx"], ["nginx:1.24"])),
                         [("03", "software", "nginx 1.14", "nginx 1.24", False)])

    def test_software_is_not_missed_by_a_module_that_broke(self):
        both, one, broken = ["nginx:1.14", "php:8.1"], ["nginx:1.14"], {"extra": {"failed": {"gowitness": "x"}}}
        self.assertEqual(self.versions(both, one, both, day2=broken)["changes"], [])
        self.assertEqual(self.versions(one, both, day1=broken)["changes"], [])

    def test_certificates(self):
        def shows(number, *facts, **more):
            run = day(number, *www(), **more)
            run.snapshot.tls = {"www.corp.test:443": dict(zip(("issuer", "sha256"), facts))} if facts else {}
            run.snapshot.tls_read = bool(facts)
            return run

        self.assertEqual(changes(rows(shows(1, "Old CA", "a" * 64), shows(2), shows(3, "New CA", "b" * 64))[WEB]),
                         [("03", "issuer", "Old CA", "New CA", True), ("03", "fingerprint", "a" * 64, "b" * 64, True)])
        self.assertEqual(rows(day(1, *www()), shows(2, "New CA", "b" * 64))[WEB]["changes"], [])
        self.assertEqual(rows(shows(1, "CA", "a"), shows(2, "Other", "b", profile="full"))[WEB]["changes"], [])
        self.assertEqual(changes(rows(shows(1, "", "a"), shows(2, "CA", "b"))[WEB]), [("02", "fingerprint", "a", "b", True)])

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
        self.assertEqual(self.judged(first, day(2, shop))[0], "gone")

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
        still = {**start("www.corp.test"), "resolved_hosts": []}
        self.assertEqual(self.judged(*runs, seeded(3, found, still))[0], "gone")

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
                                 ("gone", "The standard scan of 2026-01-03 found no address for www.corp.test"))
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
                             ("gone", "The passive scan of 2026-01-03 found no address for www.corp.test"))
            self.assertEqual(changes(row), [("03", "service", "here", "gone", True)])

    def test_a_name_without_an_address_proves_nothing_if_dns_did_not_work(self):
        def bare(*tags, **more):
            return {**start("www.corp.test"), "resolved_hosts": [], "tags": ["seed", *tags], **more}

        first, passive = day(1, *www()), {"profile": "passive"}
        self.assertEqual(rows(first, day(2, bare(), **passive))[WEB]["seen"], "gone")
        nobody = day(2, bare(), **passive)
        nobody.snapshot.hosts["corp.test"]["ips"] = []  # so this scan may not have asked at all
        for later in (nobody, day(2, bare("a-error"), **passive), day(2, bare(), extra=None, **passive),
                      day(2, bare(), extra={"failed": {"dnsresolve": "x"}}, **passive)):
            self.assertEqual(rows(first, later)[WEB]["seen"], "here")
        self.assertEqual(self.judged(first, day(2, bare("a-error"))), ("unseen", "DNS gave no answer for www.corp.test", []))
        # A port that answers says that there is an address, whatever DNS says.
        self.assertEqual(rows(first, day(2, bare(), port("www.corp.test", 22), **passive))[WEB]["seen"], "here")

    def test_what_such_a_host_led_to_is_not_gone_without_it(self):
        found = {"shop.test": [("corp.test", "SEED"), ("shop.test", "crt")]}
        shop = start("shop.test")
        named = below(shop, host("www.corp.test", module="excavate"))
        first = seeded(1, found, shop, named, below(named, site("www.corp.test")))
        self.assertEqual(self.judged(first, seeded(2, {})), ("unseen", "The scan did not start from shop.test", []))
        self.assertEqual(self.judged(first, seeded(2, found, shop))[0], "gone")

    def test_a_silent_address_may_have_been_looked_at(self):
        ip = start("192.0.2.7", "IP_ADDRESS")
        row = rows(day(1, ip, below(ip, port("192.0.2.7", 22))), day(2, ip))["192.0.2.7", 22]
        self.assertEqual((row["seen"], row["seen_why"]), ("unseen", "Nothing shows that the scan looked at 192.0.2.7"))

    def test_a_host_that_dns_named_is_gone_when_dns_does_so_no_longer(self):
        corp = start("corp.test")
        mail = below(corp, host("www.corp.test", module="MX"))
        first = day(1, mail, below(mail, site("www.corp.test")))
        self.assertEqual(self.judged(first, day(2))[0], "gone")
        self.assertEqual(self.judged(first, day(2, extra={"failed": {"dnsresolve": "x"}}))[:2], ("unseen", "dnsresolve failed"))

    def test_a_scan_whose_own_checks_did_not_end_makes_nothing_gone(self):
        self.assertEqual(self.judged(day(1, *www()), day(2, host("www.corp.test"), extra=None)),
                         ("unseen", "Not every check ended", []))
        self.assertEqual(self.judged(day(1, *www()), day(2, host("www.corp.test"), extra=None), day(3))[0], "gone")
        self.assertEqual(self.versions(["nginx:1.14", "php:8.1"], ["nginx:1.14"], day2={"extra": None})["changes"], [])

    def test_only_a_scan_that_looked_makes_missing_software_sure(self):
        both, one, broken = ["nginx:1.14", "php:8.1"], ["nginx:1.14"], {"extra": {"failed": {"gowitness": "x"}}}
        row = self.versions(both, one, one, day3=broken)
        self.assertEqual((changes(row), row["changed_at"]), ([("02", "software", "php 8.1", "", False)], None))
        row = self.versions(both, one, one, one, day3=broken)
        self.assertEqual((changes(row), row["changed_at"]), ([("02", "software", "php 8.1", "", True)], at(2)))

    def test_software_that_went_during_a_broken_scan_is_reported_later(self):
        both, one, broken = ["nginx:1.14", "php:8.1"], ["nginx:1.14"], {"extra": {"failed": {"gowitness": "x"}}}
        self.assertEqual(changes(self.versions(both, one, one, one, one, day2=broken)),
                         [("03", "software", "php 8.1", "", True)])

    def test_software_that_came_during_a_broken_scan_is_reported(self):
        both, one, broken = ["nginx:1.14", "php:8.1"], ["nginx:1.14"], {"extra": {"failed": {"gowitness": "x"}}}
        self.assertEqual(changes(self.versions(one, one, both, both, day2=broken)),
                         [("03", "software", "", "php 8.1", True)])

    def test_an_open_issue_stays_on_a_gone_service(self):
        ws = workspace(day(1, *www(problem("www.corp.test"))), day(2, host("www.corp.test")))
        body = view.body(ws)
        row = next(r for r in services.rows(ws, body) if (r["host"], r["port"]) == WEB)
        issue, = body["issues"]
        self.assertIn(issue["status"], view.UNRESOLVED)
        self.assertEqual((row["seen"], [i["id"] for i in row["issues"]], row["score"]),
                         ("gone", [issue["id"]], issue["score"]["value"]))
