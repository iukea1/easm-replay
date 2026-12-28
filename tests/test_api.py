"""Targets, issues, pictures, exports and the model over HTTP, against a real PostgreSQL and the demo's companies.

Who may do what, and that no customer sees another one's, is tested for every route in test_web.Isolation.
"""
import asyncio
import csv
import io
import json
import threading
import time
import unittest
from unittest import mock
from urllib.parse import quote

import support

if support.ADMIN:
    import seed
    from easm import api, db, integrations, runs, services, state, targets, web
    from easm.evidence import LocalEvidence
    from easm.recon import KitError, analyst, cloud, exports, family, view
    from test_web import JSON, PERMISSION, URL, WebCase
    from starlette.testclient import TestClient
else:
    WebCase = unittest.TestCase

REAL, SUPPLIER, SMALL = "northwind-robotics", "quillfeather-freight", "pocket-heron"
SECRET = "hunter2-hunter2"


@support.needs_postgres
class ApiCase(WebCase):
    SEEDED = True

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.tenant, cls.ids = seed.DEMO, cls.seed[seed.DEMO]
        cls.owner = cls().person(cls.tenant, "owner")
        cls.base = f"/api/tenants/{cls.tenant}"
        cls.real = f"{cls.base}/targets/{REAL}"

    def ok(self, answer, status=200):
        self.assertEqual(answer.status_code, status, answer.text[:500])
        return answer.json()

    def get(self, path, **options):
        return self.ok(self.owner.get(path, **options))

    def post(self, path, body=None, status=200):
        return self.ok(self.owner.post(path, json=body or {}), status)

    def refused(self, path, body, part=""):
        """A 400 that says what to do about it."""
        answer = self.owner.post(path, json=body)
        self.assertRefused(answer, 400, "refused")
        self.assertIn(part, answer.json()["message"])

    def assertIdle(self):
        """No database connection is in use at this moment."""
        stats = self.app.state.app_pool.get_stats()
        self.assertEqual(stats["pool_available"], stats["pool_size"])

    def idle(self, module, name):
        """Patch a slow function so that it fails when a connection waits for it. Counts its calls."""
        real = getattr(module, name)

        def checked(*args, **options):
            self.assertIdle()
            return real(*args, **options)

        return mock.patch.object(module, name, side_effect=checked)


class Reading(ApiCase):
    def test_the_shapes_the_page_relies_on(self):
        listed = self.get(self.base + "/targets")
        self.assertEqual(listed.keys(), {"targets", "profiles", "job", "demo", "role"})
        self.assertEqual({t["name"] for t in listed["targets"]}, {REAL, SUPPLIER, SMALL})
        self.assertEqual((listed["role"], listed["demo"]), ("owner", False))
        self.assertEqual([p["name"] for p in listed["profiles"]], ["passive", "standard", "full"])
        about = self.get(self.real)
        self.assertEqual(about.keys(), {"permission", "history", "proofs", "proposed", "unproven", "schedule"})
        self.assertEqual(about["permission"], about["history"][0]["permission"])
        self.assertEqual(about["history"][0].keys(), {"id", "at", "actor", "permission"})
        self.assertEqual(about["proofs"][0].keys(), {
            "value", "method", "supplier_only", "record", "token", "created_at", "checked_at", "verified_at",
            "failed_at"})
        shown = self.get(self.real + "/state")
        self.assertLessEqual({"target", "generated", "issues", "assets", "map", "family", "owners", "scans", "demo"},
                             shown.keys())
        self.assertIn(shown["target"], listed["targets"])

    def test_state_is_compressed_when_asked(self):
        path = self.real + "/state"
        small, large = (self.owner.get(path, headers={"Accept-Encoding": e}) for e in ("gzip", "identity"))
        self.assertEqual(small.headers["content-encoding"], "gzip")
        self.assertNotIn("content-encoding", large.headers)
        self.assertLess(int(small.headers["content-length"]), int(large.headers["content-length"]) / 4)
        self.assertEqual({**small.json(), "generated": 0}, {**large.json(), "generated": 0})
        for answer in (small, large):
            self.assertEqual(answer.headers["vary"], "Accept-Encoding")
            self.assertEqual(answer.headers["cache-control"], "no-store")
            self.assertEqual(answer.headers["content-security-policy"], web.API_CSP)
        self.assertNotIn("content-encoding", self.owner.get(path, headers={"Accept-Encoding": "gzip;q=0"}).headers)

    def test_answers_with_input_or_secrets_are_never_compressed(self):
        self.post(self.base + "/proofs", {"value": "packed.example"})
        for path in (self.real, self.real + "/affected?q=nginx", self.base + "/proofs", self.base + "/integrations",
                     self.base + "/jobs", self.real + "/rules", self.base + "/audit", self.real + "/affected?q=%3C",
                     self.real + "/services/groups?by=host&chosen=" + "x" * 1500):
            answer = self.owner.get(path, headers={"Accept-Encoding": "gzip"})
            self.assertNotIn("content-encoding", answer.headers, path)

    def test_a_row_can_be_old_or_broken(self):
        self.admin.execute("DELETE FROM easm.target_states WHERE tenant=%s AND target=%s", (self.tenant, SMALL))
        with mock.patch.object(state, "OVERVIEW_SECONDS", 0), \
                mock.patch.object(state.time, "monotonic", side_effect=iter(range(0, 10**6, 100)).__next__):
            rows = {t["name"]: t for t in self.get(self.base + "/targets")["targets"]}
        self.assertIs(rows[SMALL]["stale"], True)
        self.assertEqual(rows[SMALL].keys() - {"stale"}, rows[REAL].keys() - {"stale"})
        with mock.patch.object(state, "_scope", side_effect=KitError("the permission is damaged")):
            rows = self.get(self.base + "/targets")["targets"]
        self.assertEqual({t["error"] for t in rows}, {"the permission is damaged"})

    def test_affected(self):
        found = self.get(self.real + "/affected", params={"q": " nginx "})
        self.assertEqual((found["kind"], found["query"]), ("product", "nginx"))
        for q in ("", " ", "cve-1"):
            self.assertRefused(self.owner.get(self.real + "/affected", params={"q": q}), 400, "refused")
        self.assertRefused(self.owner.get(self.real + "/affected", params={"q": "x" * 201}), 422, "invalid")

    def test_only_an_admin_sees_what_to_publish(self):
        self.post(self.base + "/proofs", {"value": "secretive.example"})
        for role, shown in (("viewer", False), ("analyst", False), ("admin", True)):
            proofs = self.ok(self.person(self.tenant, role).get(self.real))["proofs"]
            proof = next(p for p in proofs if p["value"] == "secretive.example")
            self.assertEqual((bool(proof["token"]), bool(proof["record"])), (shown, shown), role)

    def test_the_audit_log_names_every_asset(self):
        hosts = [f"h{n}.{REAL}.example" for n in range(150)]
        self.post(self.real + "/assets", {"hosts": hosts, "tags": ["many"]})
        self.assertEqual(self.get(self.base + "/audit?limit=1")["entries"][0]["detail"]["hosts"], hosts)
        self.post(self.real + "/assets", {"hosts": hosts, "forget": True})

    def test_searching_and_telling_the_story_hold_no_connection(self):
        self.admin.execute("DELETE FROM easm.target_states WHERE tenant=%s", (self.tenant,))
        with self.idle(state.register, "fold") as folds:
            self.get(self.real + "/affected?q=nginx")
            self.get(self.real + "/state")
        self.assertEqual(folds.call_count, 2)
        state._scopes.kept.clear()
        with self.idle(state.scope, "parse") as parsed:
            self.get(self.base + "/targets")
        self.assertGreaterEqual(parsed.call_count, 3)

    def test_nothing_slow_holds_a_connection(self):
        self.admin.execute("DELETE FROM easm.target_states WHERE tenant=%s", (self.tenant,))
        with self.idle(view, "body") as build:
            self.get(self.real + "/state")
            self.get(self.base + "/targets")
        self.assertEqual(build.call_count, 3)
        with self.idle(runs, "_fetch") as read:
            self.assertEqual(self.owner.get(f"{self.real}/shots/{self.ids['run']}/{self.ids['shot']}").status_code, 200)
        self.assertEqual(read.call_count, 1)
        with self.idle(cloud, "add") as add:
            self.post(self.real + "/cloud", {"export": json.dumps({"Addresses": [{"PublicIp": "192.0.2.77"}]})})
        self.assertEqual(add.call_count, 1)
        with self.idle(targets, "look_up") as dns:
            self.post(self.base + "/proofs", {"value": "slow.example"})
            self.assertFalse(self.post(self.base + "/proofs/check", {"value": "slow.example"})["found"])
        self.assertEqual(dns.call_count, 1)


class Exports(ApiCase):
    def export(self, file, target=REAL):
        answer = self.owner.get(f"{self.base}/targets/{target}/export/{file}")
        self.assertEqual(answer.status_code, 200, answer.text[:300])
        return answer

    def test_denial_hides_saved_findings_and_undo_restores_them(self):
        host = f"files.{REAL}.example"
        before = self.get(self.real + "/state")
        issues = {i["id"] for i in before["issues"] if i["host"] == host}
        self.assertTrue(issues)
        self.post(self.real + "/assets", {"hosts": [host.upper() + "."], "mine": "no"})
        self.addCleanup(self.post, self.real + "/assets", {"hosts": [host], "forget": True})
        after = self.get(self.real + "/state")
        self.assertFalse(issues.intersection(i["id"] for i in after["issues"]))
        self.assertLess(after["target"]["open"], before["target"]["open"])
        self.assertNotIn(host, [a["name"] for a in after["cloud"]["unseen"]])
        for file in api.EXPORTS:
            with self.subTest(file=file):
                self.assertNotIn(host, self.export(file).text)
        self.post(self.real + "/assets", {"hosts": [host], "mine": ""})
        self.assertEqual(self.get(self.real + "/state")["issues"], before["issues"])

    def test_names_and_types(self):
        for file, (_, kind) in api.EXPORTS.items():
            with self.subTest(file=file):
                answer = self.export(file)
                shown = "inline" if file == "report.html" else "attachment"
                self.assertEqual(answer.headers["content-disposition"], f'{shown}; filename="{REAL}-{file}"')
                self.assertEqual(answer.headers["content-type"], kind)
                self.assertEqual(answer.headers["x-content-type-options"], "nosniff")
                self.assertEqual(answer.headers["cache-control"], "no-store")
                csp = api.REPORT_CSP if file == "report.html" else web.API_CSP
                self.assertEqual(answer.headers["content-security-policy"], csp)
        self.assertNotIn("script-src", api.REPORT_CSP)
        self.assertNotIn("<script", self.export("report.html").text.lower())
        self.assertEqual(json.loads(self.export("results.sarif").text)["version"], "2.1.0")

    def test_other_names_do_not_exist(self):
        for name in ("issues.xlsx", "ISSUES.CSV", "..%2f..%2fetc%2fpasswd", "issues.csv%0d%0aX-Evil:%201", "%00",
                     "issues.csv%22", "issues.csv/x"):
            answer = self.owner.get(f"{self.real}/export/{name}")
            self.assertRefused(answer, 404, "not_found")
            self.assertNotIn("x-evil", answer.headers)
        for target in ("nope", "..", "%22", "a%0d%0ab", "x" * 63):
            answer = self.owner.get(f"{self.base}/targets/{target}/export/issues.csv")
            self.assertRefused(answer, 404, "not_found")

    def test_cells_are_no_formulas(self):
        evil = '=HYPERLINK("https://evil.test","x")'
        for owner in (evil, "+1+1", "-2+3", "@SUM(1)", "\t=1+1", "x;=1+1"):
            self.post(f"{self.real}/issues/{self.ids['issue']}", {"action": "assign", "owner": owner})
            self.post(self.real + "/assets", {"hosts": [f"www.{REAL}.example"], "tags": [owner]})
            for file in ("issues.csv", "assets.csv", "evidence.csv"):
                text = self.export(file).text
                self.assertIn("SUM" if "SUM" in owner else "'", text)
                for mark in ",;":  # some spreadsheets split at semicolons
                    for row in csv.reader(io.StringIO(text.removeprefix("\ufeff")), delimiter=mark):
                        for cell in row:
                            self.assertNotRegex(cell, r"^\s*[=+@|%-]")


class Services(ApiCase):
    def rows(self, query="", path=None):
        return self.get(f"{path or self.real}/services?{query}")["rows"]

    def csv(self, query="", path=None):
        answer = self.owner.get(f"{path or self.real}/services.csv?{query}")
        self.assertEqual(answer.status_code, 200, answer.text[:300])
        return answer, list(csv.DictReader(io.StringIO(answer.text.removeprefix("\ufeff"))))

    def scan(self, target, when, *events, profile="standard", **files):
        with db.connect(self.dsn["worker"], self.tenant) as conn:
            store = LocalEvidence(self.folder)
            seed.scan(conn, store, self.tenant, target, profile, when, events, **files)
            self.assertTrue(runs.refresh(conn, store, self.tenant)["promoted"])

    def scanned(self, target, *events):
        """A target of its own with one finished scan. Returns its path."""
        self.post(self.base + "/targets", {"id": target}, 201)
        self.scan(target, seed.at(-1), *events)
        return f"{self.base}/targets/{target}"

    def test_services_of_a_target(self):
        first = self.get(self.real + "/services?limit=5")
        self.assertEqual((len(first["rows"]), first["total"] > 5), (5, True))
        shown = self.get(self.real + "/state")
        self.assertEqual(first["rows"][0]["score"], max(
            i["score"]["value"] for i in shown["issues"] if i["status"] in view.UNRESOLVED and i["port"]))
        self.assertEqual(first["scanned"], shown["target"]["last_scan"])
        row = first["rows"][0]
        self.assertEqual(self.get(f"{self.real}/services/{quote(row['host'], safe='')}/{row['port']}"), row)
        self.assertEqual(self.rows("limit=2&offset=1"), first["rows"][1:3])
        past = self.get(self.real + "/services?offset=5000")
        self.assertEqual((past["rows"], past["total"]), ([], first["total"]))

    def test_filters_and_groups_agree(self):
        groups = self.get(self.real + "/services/groups?by=tech")["groups"]
        self.assertEqual(groups[0].keys(), {"value", "count", "score"})
        one, two = [g["value"] for g in groups if g["value"]][:2]
        for group in groups:  # a value of nothing is asked for with an empty text
            found = self.get(self.real + "/services", params={"tech": group["value"] or ""})
            self.assertEqual(found["total"], group["count"], group)
        both = self.get(self.real + "/services", params={"tech": [one, two], "limit": 200})["rows"]
        names = [{t["name"].lower() for t in row["tech"]} for row in both]
        self.assertTrue(all(found & {one.lower(), two.lower()} for found in names))
        self.assertEqual({one.lower(), two.lower()} - set().union(*names), set())
        within = self.get(self.real + "/services/groups", params={"by": "tech", "tech": ""})["groups"]
        self.assertEqual([g["value"] for g in within], [None])
        # In the order asked, in the spelling of the groups. They don't filter.
        spelled = self.get(self.real + "/services/groups", params={"by": "tech", "chosen": ["httpd", "", "made up"]})
        self.assertEqual(spelled, {"groups": groups, "chosen": ["Apache HTTP Server", "", "made up"]})
        tags = self.get(self.real + "/services/groups", params={"by": "tag", "chosen": "httpd"})
        self.assertEqual(tags["chosen"], ["httpd"])
        self.assertEqual(self.rows("q="), self.rows())

    def test_not_right_hides_a_label_on_all_ports_of_the_host(self):
        host, other = "staging.hide.example", "test.hide.example"
        path = self.scanned("hide", *(seed.event("OPEN_TCP_PORT", f"{name}:{port}", port=port, host=name)
                                      for name, port in ((host, 22), (host, 8443), (other, 8443))))

        permission = {**PERMISSION, "targets": ["hide.example"]}
        self.ok(self.owner.put(path + "/permission", json={"permission": permission}))

        def shown():
            return {(r["host"], r["port"]): ([x["name"] for x in r["labels"]], [x["id"] for x in r["hidden_labels"]])
                    for r in self.rows(path=path)}

        before = shown()
        self.assertEqual(before, {(host, 22): (["Remote access", "Test or old"], []), (host, 8443): (["Test or old"], []),
                                  (other, 8443): (["Test or old"], [])})
        viewer = self.person(self.tenant, "viewer")
        for body in ({"hide": ["test-or-old"]}, {"show": ["test-or-old"]}):
            self.assertRefused(viewer.post(path + "/assets", json={"hosts": [host], **body}), 403, "forbidden")
        self.assertEqual(shown(), before)
        self.refused(path + "/assets", {"hosts": [host], "hide": ["made-up"]}, "there is no label")

        for body in ({"hide": ["test-or-old"]}, {"show": ["test-or-old"]}):  # or the log would tell what didn't happen
            self.refused(path + "/assets", {"hosts": [host], "forget": True, **body}, "forget")
        self.assertFalse([e for e in self.get(self.base + "/audit")["entries"]
                          if e["action"] == "assets_marked" and e["detail"].get("hosts") == [host]])

        self.ok(self.person(self.tenant, "analyst").post(path + "/assets", json={"hosts": [host], "hide": ["test-or-old"]}))
        self.assertEqual(shown(), {(host, 22): (["Remote access"], ["test-or-old"]), (host, 8443): ([], ["test-or-old"]),
                                   (other, 8443): (["Test or old"], [])})
        self.assertEqual([r["host"] for r in self.rows("label=Test or old", path)], [other])
        self.post(path + "/assets", {"hosts": [host], "add": ["Berlin"]})  # another marking leaves it hidden
        self.assertEqual(shown()[host, 8443], ([], ["test-or-old"]))
        self.post(path + "/assets", {"hosts": [host], "show": ["test-or-old"]})
        self.assertEqual(shown(), before)
        log = [e["detail"] for e in self.get(self.base + "/audit")["entries"] if e["action"] == "assets_marked"]
        self.assertEqual([(d["hosts"], d["hide"], d["show"]) for d in log[:3]],
                         [([host], None, ["test-or-old"]), ([host], None, None), ([host], ["test-or-old"], None)])

    def test_what_there_is_to_filter_by(self):
        found = self.get(self.real + "/services/known")
        self.assertEqual(found["total"], self.get(self.real + "/services")["total"])
        for by in services.GROUPS:
            values = [g["value"] for g in self.get(f"{self.real}/services/groups?by={by}")["groups"]]
            self.assertEqual(by in found["groups"], values != [None], by)

    def test_what_is_not_known_is_refused(self):
        for path, part in (("/services?colour=red", "a filter must be one of"), ("/services?tenant=x", "a filter"),
                           ("/services?by=tech", "a filter"), ("/services?sort=body", "sort must be one of"),
                           ("/services?way=left", "way must be one of"), ("/services/groups?by=body", "a group must be"),
                           ("/services/groups", "a group must be"), ("/services/groups?by=tech&colour=red", "a filter"),
                           ("/services/changes?colour=red", "a filter"),
                           ("/services.csv?colour=red", "a filter"), ("/services.csv?limit=5", "a filter"),
                           ("/services.csv?sort=body", "sort must"), ("/services?seen_since=soon", "enter a date")):
            with self.subTest(path):
                answer = self.owner.get(self.real + path)
                self.assertRefused(answer, 400, "refused")
                self.assertIn(part, answer.json()["message"])
        for path in ("?limit=ten", "?limit=0", "?limit=201", "?limit=", "?offset=-1", "?offset=1.5", f"?offset={10**30}",
                     "/www.example.test/https", "/www.example.test/0", "/www.example.test/65536",
                     f"/www.example.test/{10**30}", "/" + "x" * 301 + "/443"):
            with self.subTest(path):
                self.assertRefused(self.owner.get(f"{self.real}/services{path}"), 422, "invalid")
        for path in ("/services/www.example.test/443", "/services/%00/443", "/services/%ff/443"):
            self.assertRefused(self.owner.get(self.real + path), 404, "not_found")
        for path in ("/services", "/services/groups?by=tech", "/services/known", "/services/changes", "/services.csv",
                     "/services/a.test/443"):
            self.assertRefused(self.owner.get(f"{self.base}/targets/nope{path}"), 404, "not_found")
        self.assertEqual(self.rows("q=%00&title=%ff"), [])

    def test_a_target_that_was_never_scanned(self):
        self.post(self.base + "/targets", {"id": "empty"}, 201)  # and has no permission
        path = self.base + "/targets/empty"
        self.assertEqual(self.get(path + "/services"), {"rows": [], "total": 0, "hosts": 0, "scanned": None})
        self.assertEqual(self.get(path + "/services/groups?by=host"), {"groups": [], "chosen": []})
        self.assertEqual(self.get(path + "/services/known"), {"total": 0, "groups": []})
        self.assertEqual(self.csv(path=path)[1], [])

    def test_only_a_finished_scan_counts_as_scanned(self):
        path = self.scanned("cut")
        first = view.iso(seed.at(-1))
        self.assertEqual(self.get(path + "/services"), {"rows": [], "total": 0, "hosts": 0, "scanned": first})
        self.scan("cut", seed.at(hours=1), **{"output.json": json.dumps(seed.host("www.cut.example"))})
        self.scan("cut", seed.at(hours=2), profile=f"{runs.VERIFY}standard")
        self.assertEqual(self.get(path + "/services")["scanned"], first)
        self.assertEqual(self.get(path + "/state")["target"]["last_scan"], first)

    def test_the_csv_has_every_row(self):
        path = self.scanned("shelf", *(seed.event("OPEN_TCP_PORT", f"h{n:03}.shelf.example:443", port=443,
                                                  host=f"h{n:03}.shelf.example") for n in range(60)))
        self.assertEqual((len(self.rows(path=path)), self.get(path + "/services")["total"]), (50, 60))
        answer, rows = self.csv("sort=host&way=down", path)
        self.assertEqual([row["host"] for row in rows], [f"h{n:03}.shelf.example" for n in reversed(range(60))])
        self.assertEqual(tuple(rows[0]), exports.SERVICE_COLUMNS)
        self.assertEqual(answer.headers["content-type"], api.CSV)
        self.assertEqual(answer.headers["content-disposition"], 'attachment; filename="shelf-services.csv"')
        self.assertEqual([row["host"] for row in self.csv("host=h007.shelf.example", path)[1]], ["h007.shelf.example"])

    def test_a_service_that_is_gone_is_shown_only_when_asked_for(self):
        shop = seed.event("URL", {"url": "https://www.moved.example/", "http_title": "Shop"}, host="www.moved.example",
                          port=443, module="http", tags=["in-scope", "status-200"], uuid="URL:shop", parent_chain=["URL:shop"])
        shop["parent_chain"].insert(0, "DNS_NAME:www")  # the module that named the host works in both scans
        path = self.scanned("moved", {**seed.host("www.moved.example"), "uuid": "DNS_NAME:www"}, shop)
        self.assertEqual(self.get(path + "/services")["total"], 1)
        self.scan("moved", seed.at(hours=1))
        found = self.get(path + "/services")
        self.assertEqual((found["rows"], found["total"], found["hosts"]), ([], 0, 0))
        self.assertEqual(self.get(path + "/services/groups?by=host"), {"groups": [], "chosen": []})
        self.assertEqual(self.get(path + "/services/known"), {"total": 0, "groups": []})
        self.assertEqual(self.csv(path=path)[1], [])
        row, = self.rows("gone=yes", path)
        self.assertEqual((row["seen"], row["title"], len(self.csv("gone=yes", path)[1])), ("gone", "Shop", 1))
        self.assertEqual(self.get(path + "/services/www.moved.example/443"), row)
        told = self.get(path + "/services/changes?gone=yes&gone=no")
        self.assertEqual([(r["host"], r["what"], r["after"]) for r in told["rows"]], [("www.moved.example", "service", "gone")])
        self.assertEqual((told["total"], told["scanned"]), (1, found["scanned"]))
        self.assertEqual(self.get(path + "/services/changes")["rows"], [])

    def test_the_csv_says_what_the_list_says(self):
        listed = self.rows("limit=200")
        rows = self.csv()[1]
        self.assertEqual([(r["host"], r["port"]) for r in rows], [(r["host"], str(r["port"])) for r in listed])
        row, shown = rows[0], listed[0]
        self.assertEqual((row["url"], row["top_score"], row["open_issues"], row["ownership"], row["new"]),
                         (shown["url"], str(shown["score"]), str(len(shown["issues"])), shown["mine"],
                          "yes" if shown["new"] else "no"))
        self.assertEqual(row["issues"], "; ".join(issue["title"] for issue in shown["issues"]))

    def test_an_ipv6_host_and_a_title_that_is_a_formula(self):
        ip = "2001:db8::5"
        path = self.scanned("six", seed.event("URL", {"url": f"https://[{ip}]:8443/", "http_title": "=1+1"}, host=ip,
                                              port=8443, module="http", tags=["in-scope", "status-200"]))
        row, = self.rows(path=path)
        self.assertEqual((row["host"], row["port"], row["title"]), (ip, 8443, "=1+1"))
        for host in (ip, quote(ip, safe="")):
            self.assertEqual(self.get(f"{path}/services/{host}/8443"), row)
        for network, found in ((ip, [row]), ("2001:db8::/32", [row]), ("2001:DB8:0::5", [row]), ("2001:db8:1::/48", [])):
            self.assertEqual(self.get(path + "/services", params={"ip": network})["rows"], found, network)
        cells, = self.csv(f"ip={ip}", path)[1]
        self.assertEqual((cells["host"], cells["ips"], cells["url"], cells["title"]),
                         (ip, ip, f"https://[{ip}]:8443/", "'=1+1"))

    def test_nothing_slow_holds_a_connection(self):
        for path in ("/services", "/services/groups?by=tech", "/services/known", "/services/changes", "/services.csv"):
            self.admin.execute("DELETE FROM easm.target_states WHERE tenant=%s", (self.tenant,))
            with self.idle(view, "body") as build:
                self.assertEqual(self.owner.get(self.real + path).status_code, 200)
            self.assertEqual(build.call_count, 1)

    # Tags of many

    def tags(self, host):
        return self.rows(f"host={host}")[0]["tags"]

    def test_adding_a_tag_keeps_the_others(self):
        hosts = list(dict.fromkeys(r["host"] for r in self.rows("sort=host")))[:2]
        self.addCleanup(self.post, self.real + "/assets", {"hosts": hosts, "forget": True})
        self.post(self.real + "/assets", {"hosts": hosts[:1], "tags": ["Berlin"]})
        marked = self.post(self.real + "/assets", {"hosts": hosts, "add": ["PCI"]})
        self.assertEqual([marked[host]["tags"] for host in hosts], [["Berlin", "PCI"], ["PCI"]])
        self.assertEqual([self.tags(host) for host in hosts], [["Berlin", "PCI"], ["PCI"]])
        entry = self.get(self.base + "/audit?limit=1")["entries"][0]
        self.assertEqual((entry["action"], entry["detail"]["hosts"], entry["detail"]["add"], entry["detail"]["tags"]),
                         ("assets_marked", hosts, ["PCI"], None))
        self.post(self.real + "/assets", {"hosts": hosts, "add": ["Shop"], "drop": ["pci"]})
        self.assertEqual([self.tags(host) for host in hosts], [["Berlin", "Shop"], ["Shop"]])
        self.assertEqual({row["host"] for row in self.rows("tag=shop&limit=200")}, set(hosts))

    def test_tags_are_added_to_all_hosts_or_to_none(self):
        free, full = list(dict.fromkeys(r["host"] for r in self.rows("sort=host")))[:2]
        self.addCleanup(self.post, self.real + "/assets", {"hosts": [full], "forget": True})
        self.post(self.real + "/assets", {"hosts": [full], "tags": [f"t{n}" for n in range(10)]})
        before = self.get(self.base + "/audit?limit=1")
        path = self.real + "/assets"
        self.refused(path, {"hosts": [free, full], "add": ["one more"]}, "at most 10 tags")
        self.refused(path, {"hosts": [free], "add": ["x" * 41]}, "at most 40 characters")
        for more in ({"add": ["b"]}, {"drop": ["b"]}, {"add": []}):
            self.refused(path, {"hosts": [free], "tags": ["a"], **more}, "either")
        self.assertEqual((self.tags(free), len(self.tags(full))), ([], 10))
        self.assertEqual(self.get(self.base + "/audit?limit=1"), before)

    def test_a_view_can_keep_the_filters_of_services(self):
        path, filters = self.real + "/preferences", {"tech": "nginx", "seen_since": "2026-01-01", "q": "shop"}
        self.assertEqual(self.post(path, {"name": "Shops", "filters": filters})["views"]["Shops"], filters)
        self.refused(path, {"name": "Odd", "filters": {"colour": "red"}}, "unknown filter")
        self.assertLessEqual(max(map(len, services.FILTERS)), 20)  # what Preference takes

    def test_a_view_can_keep_all_that_the_page_can_filter(self):
        path = self.real + "/preferences"
        filters = {"q": ["x" * services.LONGEST], "tech": ["nginx", "php"], "title": [""], "tag": ["Berlin", "PCI"]}
        self.addCleanup(self.post, path, {"name": "Long"})
        self.assertEqual(self.post(path, {"name": "Long", "filters": filters})["views"]["Long"], filters)
        self.assertEqual(self.get(self.real + "/state")["preferences"]["views"]["Long"], filters)
        for bad in ({"q": ["x" * (services.LONGEST + 1)]}, {"tech": [["nginx"]]}, {"tech": [1]}, {"tech": None}):
            self.assertRefused(self.owner.post(path, json={"name": "Odd", "filters": bad}), 422, "invalid")
        self.refused(path, {"name": "Odd", "filters": {"title": ["é" * 990] * 11}}, "too long")
        self.refused(path, {"name": "Odd", "filters": {"title": [""] * 10_001}}, "too long")
        self.assertNotIn("Odd", self.get(self.real + "/state")["preferences"]["views"])

    def test_a_view_of_one_page_does_not_replace_one_of_another(self):
        path, exposures, shown = self.real + "/preferences", {"owner": "+Web", "filter": "open"}, {"tech": ["nginx"]}
        for name, first, second in (("One", exposures, shown), ("Two", shown, exposures)):
            self.addCleanup(self.post, path, {"name": name})
            self.post(path, {"name": name, "filters": first})
            self.refused(path, {"name": name, "filters": second}, "another page")
            self.assertEqual(self.post(path, {"name": name, "filters": {**first, "tag": first.get("tech", "x")}})["views"][name]["tag"],
                             first.get("tech", "x"))


class Pictures(ApiCase):
    def shot(self, run, file, **headers):
        return self.owner.get(f"{self.base}/targets/{REAL}/shots/{run}/{file}", headers=headers)

    def plant(self, file, data, target=REAL, kind="file", run=None):
        """A file in the catalogue, as if a scan had brought it. Returns the run."""
        run = run or f"{target}.passive.20200101-{time.monotonic_ns() % 10**6:06d}"
        key = f"tenants/{self.tenant}/runs/{run}/files/{file}"
        LocalEvidence(self.folder).put(key, data)
        number, = self.admin.execute(
            "INSERT INTO easm.evidence_objects(tenant, run, path, object_key, sha256, record_count, kind) "
            "VALUES(%s,%s,%s,%s,%s,0,%s) RETURNING id",
            (self.tenant, run, file, key, web.digest(data), kind)).fetchone()
        self.admin.execute(
            "INSERT INTO easm.scan_runs(tenant, id, target, purpose, at, manifest, last_evidence) "
            "VALUES(%s,%s,%s,'scan','2020-01-01Z','{}',%s) ON CONFLICT DO NOTHING", (self.tenant, run, target, number))
        self.addCleanup(self.forget, run)
        return run

    def forget(self, run):
        self.admin.execute("DELETE FROM easm.scan_runs WHERE tenant=%s AND id=%s", (self.tenant, run))
        self.admin.execute("DELETE FROM easm.evidence_objects WHERE tenant=%s AND run=%s", (self.tenant, run))

    def test_a_picture(self):
        answer = self.shot(self.ids["run"], self.ids["shot"])
        self.assertEqual((answer.status_code, answer.headers["content-type"]), (200, "image/jpeg"))
        self.assertTrue(answer.content.startswith(b"\xff\xd8\xff"))
        self.assertEqual(answer.headers["x-content-type-options"], "nosniff")
        self.assertEqual(answer.headers["content-security-policy"], web.API_CSP)
        self.assertEqual(answer.headers["cache-control"], "private, no-cache")
        with mock.patch.object(runs, "_fetch") as fetch:
            again = self.shot(self.ids["run"], self.ids["shot"], **{"If-None-Match": answer.headers["etag"]})
        self.assertEqual((again.status_code, again.content, fetch.called), (304, b"", False))
        # What the browser kept helps nobody who may not see it any more.
        stranger = self.person(support.new_tenant(), "owner")
        path = f"{self.real}/shots/{self.ids['run']}/{self.ids['shot']}"
        self.assertRefused(stranger.get(path, headers={"If-None-Match": answer.headers["etag"]}), 404, "not_found")

    def test_only_the_bytes_say_what_is_a_picture(self):
        for name, data, kind in [("a.jpg", b"\x89PNG\r\n\x1a\nxx", "image/png"),
                                 ("b.png", b"\xff\xd8\xffxx", "image/jpeg"),
                                 ("c.png", b"<svg onload=alert(1)>", None), ("d.jpg", b"<html><script>", None),
                                 ("e.jpeg", b"", None), ("f.png", b"GIF89a", None), ("g.png", b" \xff\xd8\xff", None)]:
            with self.subTest(name=name):
                answer = self.shot(self.plant(f"{runs.SHOTS}/{name}", data), f"{runs.SHOTS}/{name}")
                if kind:
                    self.assertEqual((answer.status_code, answer.headers["content-type"]), (200, kind))
                else:
                    self.assertRefused(answer, 404, "not_found")

    def test_only_pictures_come_out_of_a_run(self):
        run = self.plant("console.log", b"\xff\xd8\xff not a picture")
        self.assertRefused(self.shot(run, "console.log"), 404, "not_found")
        run = self.plant(f"{runs.SHOTS}/events.jpg", b"\xff\xd8\xff", kind="events")
        self.assertRefused(self.shot(run, f"{runs.SHOTS}/events.jpg"), 404, "not_found")
        run = self.plant(f"{runs.SHOTS}/other.jpg", b"\xff\xd8\xff", target=SMALL)  # of another target
        self.assertRefused(self.shot(run, f"{runs.SHOTS}/other.jpg"), 404, "not_found")
        for file in ("kit.json", "output.json", runs.SHOTS, runs.SHOTS + "/"):
            self.assertRefused(self.shot(self.ids["run"], file), 404, "not_found")

    def test_paths_lead_nowhere_else(self):
        run, shot = self.ids["run"], self.ids["shot"]
        name = shot.rpartition("/")[2]
        for file in ("..%2f..%2f..%2f..%2fetc%2fpasswd", "%2e%2e/%2e%2e/etc/passwd", "%2fetc%2fpasswd", "//etc/passwd",
                     f"{runs.SHOTS}/%2e%2e/screenshots/{name}", f"{runs.SHOTS}//{name}", f"./{shot}", f"%2e/{shot}",
                     f"{runs.SHOTS}%5c{name}", f"{shot}%00", f"{shot}%00.png", f"{shot}%0a", "%ff%fe", "x" * 1000,
                     "x" * 2000):
            with self.subTest(file=file):
                # httpx tidies plain dots, which is why most of them are escaped.
                answer = self.shot(run, file)
                if answer.status_code != 200:  # "./x" is "x" before it leaves the browser
                    self.assertIn(answer.status_code, (404, 422))
                    self.assertEqual(answer.json().keys(), {"error", "message"})
                else:
                    self.assertEqual(file, f"./{shot}")
        for other in ("..", "%2e%2e", f"..%2f{run}", f"{run}%00", "*", f"{REAL}.standard.20200101-000000"):
            self.assertIn(self.shot(other, shot).status_code, (404, 422), other)

    def test_a_damaged_picture_is_no_crash_and_names_no_file(self):
        run = self.plant(f"{runs.SHOTS}/x.png", b"\x89PNG\r\n\x1a\nxx")
        path = LocalEvidence(self.folder).path(f"tenants/{self.tenant}/runs/{run}/files/{runs.SHOTS}/x.png")
        path.write_bytes(b"\x89PNG\r\n\x1a\nyy")
        for _ in range(2):
            with self.assertLogs("easm.web"):
                answer = self.shot(run, f"{runs.SHOTS}/x.png")
            self.assertRefused(answer, 503, "unavailable")
            self.assertNotIn("tenants/", answer.text)
            path.unlink(missing_ok=True)


class Changing(ApiCase):
    def test_an_issue(self):
        path = f"{self.real}/issues/{self.ids['issue']}"
        shown = self.post(path, {"action": "assign", "owner": "Sam"})
        self.assertEqual((shown["id"], shown["owner"]), (self.ids["issue"], "Sam"))
        self.assertIn(shown, self.get(self.real + "/state")["issues"])
        entry = self.get(self.base + "/audit")["entries"][0]
        self.assertEqual((entry["action"], entry["actor"]), ("issue_decided", self.owner.email))
        self.assertEqual(self.post(path, {"action": "note", "text": "seen"})["id"], self.ids["issue"])
        # Nothing to change is no error: the issue as it is.
        self.assertEqual(self.post(path, {"action": "reopen"})["status"], "open")
        self.refused(path, {"action": "explode"}, "unknown action")
        self.refused(path, {"action": "accept", "until": "yesterday", "reason": "x"})
        self.assertRefused(self.owner.post(path, json={"action": "note", "text": "x" * 2001}), 422, "invalid")
        self.assertRefused(self.owner.post(self.real + "/issues/none", json={"action": "note", "text": "x"}),
                           404, "not_found")

    def test_assets_domains_companies_and_owners(self):
        host = f"www.{REAL}.example"
        marked = self.post(self.real + "/assets", {"hosts": [host.upper()], "mine": "yes", "tags": ["Berlin"]})
        self.assertEqual((marked[host]["state"], marked[host]["tags"]), ("confirmed", ["Berlin"]))
        self.assertEqual(self.post(self.real + "/assets", {"hosts": [host], "forget": True})[host]["tags"], [])
        self.refused(self.real + "/assets", {"hosts": []}, "name at least one asset")
        self.admin.execute("""UPDATE easm.target_records SET body=body || '{"bramblelabs.example": {"hidden": ["mail"]}}' """
                           "WHERE tenant=%s AND target=%s AND kind='assets'", (self.tenant, REAL))
        related = self.post(self.real + "/domains", {"domain": "bramblelabs.example", "ours": False})
        self.assertNotIn("bramblelabs.example", [d["domain"] for d in related["domains"]])
        related = self.post(self.real + "/domains", {"domain": "BrambleLabs.example.", "ours": True})
        self.assertIn("bramblelabs.example", [d["domain"] for d in related["domains"]])
        [said] = self.admin.execute("SELECT body->'bramblelabs.example' FROM easm.target_records WHERE tenant=%s AND "
                                    "target=%s AND kind='assets'", (self.tenant, REAL)).fetchone()
        self.assertEqual(said, {"hidden": ["mail"]})  # a decision about a domain tracks nothing
        companies = self.real + "/companies"
        for body in ({"action": "enter", "name": "Kite", "domains": "kite.example"},
                     {"action": "import", "list": "company,domains\nKite,kite.example\n"}):
            self.assertIn("Kite", [c["name"] for c in self.post(companies, body)["companies"]])
            self.post(companies, {"action": "remove", "name": "Kite"})
        self.refused(companies, {"action": "sell"}, "unknown action")
        rule = {"what": "tag:Kite", "owner": "Kim"}
        self.assertIn(rule, self.post(self.real + "/owners", rule))
        self.assertNotIn(rule, self.post(self.real + "/owners", {**rule, "owner": ""}))

    def test_companies_are_looked_up_in_the_public_list(self):
        path = self.real + "/companies"
        demo_path = f"{self.base}/targets/{SUPPLIER}/companies"
        self.refused(path, {"action": "look_up", "company": "Acme"}, "has not been downloaded yet")
        links = [[1, 2, "", ""]]
        known = [[number, name, family._key(name), site, ""] for number, name, site in
                 [(1, "Acme", "https://acme.test"), (2, "Acme Kites", "https://kites.test"),
                  (3, "Twin", "https://twin.test"), (4, "Twin", "https://other.test")]]
        self.admin.execute("INSERT INTO easm.public_lists(name, body) VALUES('companies', %s)",
                           (json.dumps({"links": links, "companies": known}),))
        self.addCleanup(self.admin.execute, "DELETE FROM easm.public_lists WHERE name='companies'")
        for company in ("Acme", "q1", ""):  # nothing means the same as last time
            found = self.post(path, {"action": "look_up", "company": company})
            self.assertEqual((found["id"], found["name"]), ("Q1", "Acme"))
            self.assertLessEqual({"Acme", "Acme Kites"}, {c["name"] for c in found["companies"]})
        entry = self.get(self.base + "/audit")["entries"][1]
        self.assertEqual((entry["action"], entry["detail"]), ("companies_looked_up", {"target": REAL, "company": "q1"}))
        self.refused(path, {"action": "look_up", "company": "Twin"}, "Q3")
        self.refused(path, {"action": "look_up", "company": "Nobody"}, "no company called")
        self.refused(demo_path, {"action": "look_up", "company": "Acme"}, "made up")
        answer = self.owner.post(path, json={"action": "look_up", "company": "x" * 201})
        self.assertRefused(answer, 422, "invalid")

    def test_an_upload_can_be_large_but_only_from_a_signed_in_person(self):
        path, rows = self.real + "/cloud", [{"PublicIp": "192.0.2.55", "Tags": "x" * 1000}] * 2000
        body = json.dumps({"export": json.dumps({"Addresses": rows})})
        self.assertGreater(len(body), 20 * web.BODY_LIMIT)
        before = {s["name"] for s in self.get(self.real + "/state")["cloud"]["sources"]}
        answer = self.ok(self.owner.post(path, content=body))
        self.assertIn("Added 2000", answer["message"])
        self.assertLessEqual(before, {s["name"] for s in answer["cloud"]["sources"]})  # what was there stays
        self.assertRefused(self.browser().post(path, content=body), 413, "too_large")
        self.assertRefused(self.browser(Cookie="easm=" + "x" * 43).post(path, content=body), 413, "too_large")
        self.assertRefused(self.person(self.tenant, "viewer").post(path, content=body), 403, "forbidden")
        self.assertRefused(self.owner.post(path, content=b"x" * (web.UPLOAD_LIMIT + 1)), 413, "too_large")
        chunks = (b"x" * 2**20 for _ in range(9))
        self.assertRefused(self.owner.post(path, content=chunks), 413, "too_large")
        self.assertRefused(self.owner.post(self.real + "/owners", content=body), 413, "too_large")
        self.refused(path, {"export": "hello"}, "not JSON")
        with mock.patch.object(cloud, "MAX_ROWS", 10):
            self.refused(path, {"export": json.dumps({"Addresses": rows[:11]})}, "too many")

    def test_a_ticket_in_the_demo(self):
        path = f"{self.base}/targets/{SUPPLIER}/issues/{self.ids['demo_issue']}/ticket"
        self.assertEqual(self.post(path).keys(), {"key", "url", "system", "behind"})
        self.refused(f"{self.real}/issues/{self.ids['issue']}/ticket", {}, "no ticket system")

    def test_a_ticket_system_is_asked_without_a_connection(self):
        fields = {"repository": "a/b", "token": "t"}
        self.ok(self.owner.put(self.base + "/integrations/github", json={"fields": fields}))
        self.addCleanup(self.owner.delete, self.base + "/integrations/github")
        asked = []

        def send(kind, method, url, headers, data):
            self.assertIdle()
            asked.append(url)
            return 200, b'{"number": 7, "private": true}'

        real = integrations.ticket
        with mock.patch.object(integrations, "ticket", lambda *args, **options: real(*args, **options, send=send)):
            made = self.post(f"{self.real}/issues/{self.ids['issue']}/ticket")
        self.assertTrue(asked)
        self.assertEqual((made["key"], made["system"]), ("#7", "GitHub"))


class SettingUp(ApiCase):
    def test_a_target_from_its_permission_to_a_scan(self):
        made = self.post(self.base + "/targets", {"id": "kite", "description": "Kite", "kind": "owned",
                                                  "permission": {**PERMISSION, "targets": ["kite.example"]}}, 201)
        path = self.base + "/targets/kite"
        self.assertEqual(made, self.get(path))
        self.assertEqual(made["unproven"], ["kite.example"])
        self.refused(path + "/scan", {"profile": "passive"}, "no proof yet")
        proof = self.post(self.base + "/proofs", {"value": "www.kite.example"})
        self.assertEqual((proof["value"], proof["verified_at"]), ("kite.example", None))
        checked = self.post(self.base + "/proofs/check", {"value": "kite.example"})
        self.assertEqual((checked["found"], checked["verified_at"]), (False, None))
        self.assertIn("was not found", checked["message"])
        self.refused(self.base + "/proofs/check", {"value": "never-asked.example"}, "ask for the DNS record")
        with mock.patch.object(targets, "look_up", lambda value: lambda name: [proof["token"]]):
            self.assertTrue(self.post(self.base + "/proofs/check", {"value": "kite.example"})["found"])
        self.refused(path + "/scan", {"profile": "full", "confirm": "kite"}, "only allows")
        job = self.post(path + "/scan", {"profile": "passive"}, 202)
        self.assertEqual(job.keys(), {"id", "target", "kind", "profile", "issue_id", "status", "started", "ended",
                                      "error", "run", "actor", "found", "last", "recent"})
        self.assertEqual(self.get(self.base + "/jobs?target=kite")["job"], job)
        self.refused(path + "/scan", {"profile": "passive"}, "being scanned")
        plan = self.post(path + "/schedule", {"profile": "passive", "every_hours": 24})["schedule"]
        self.assertEqual((plan["profile"], plan["every_hours"], plan["actor"]), ("passive", 24, self.owner.email))
        self.assertEqual(self.post(path + "/schedule", {"every_hours": None}), {"schedule": None})
        self.refused(path + "/schedule", {"profile": "full", "every_hours": 24}, "only passive")
        self.assertEqual(self.post(self.base + "/stop", {"target": "kite"}), {"stopped": True})
        self.assertEqual(self.get(self.base + "/jobs?target=kite")["job"]["status"], "stopped")
        self.assertEqual(self.post(self.base + "/stop"), {"stopped": True})
        self.assertEqual(self.post(self.base + "/resume", {"target": "kite"}), {"stopped": True})  # all still are
        self.assertEqual(self.post(self.base + "/resume"), {"stopped": False})
        changed = {**PERMISSION, "targets": ["kite.example", "kite.test"]}
        self.assertEqual(len(self.ok(self.owner.put(path + "/permission", json={"permission": changed}))["history"]), 2)
        self.ok(self.owner.delete(path))
        self.assertRefused(self.owner.get(path), 404, "not_found")
        self.assertNotIn("kite", [t["name"] for t in self.get(self.base + "/targets")["targets"]])

    def test_from_ours_to_the_permission(self):
        """An analyst says it is ours, and an admin proves and adds it. Nobody is scanned by saying so."""
        permission = {**PERMISSION, "targets": ["den.example"]}
        before = self.post(self.base + "/targets", {"id": "den", "permission": permission}, 201)
        analyst, den = self.person(self.tenant, "analyst"), self.base + "/targets/den"
        marked = self.ok(analyst.post(den + "/assets", json={"hosts": ["shop.fox.test-corp.com"], "mine": "yes"}))
        self.assertEqual(marked["shop.fox.test-corp.com"]["seed"], False)
        about = self.ok(analyst.get(den))
        self.assertEqual(about["permission"], before["permission"])
        self.assertIn({"host": "shop.fox.test-corp.com", "domain": "test-corp.com", "proven": False, "problem": ""},
                      about["proposed"])
        add = den + "/additions", {"host": "Shop.fox.test-corp.com"}
        self.assertRefused(analyst.post(add[0], json=add[1]), 403, "forbidden")
        self.refused(*add, "no proof yet")
        proof = self.post(self.base + "/proofs", {"value": "shop.fox.test-corp.com"})
        self.assertEqual(proof["record"], "_easm-challenge.test-corp.com")
        with mock.patch.object(targets, "look_up", lambda value: lambda name: [proof["token"]]):
            self.assertTrue(self.post(self.base + "/proofs/check", {"value": "test-corp.com"})["found"])
        self.assertRefused(analyst.post(add[0], json=add[1]), 403, "forbidden")  # a proof changes no role
        about = self.post(*add)
        self.assertEqual(about["permission"]["targets"], [*before["permission"]["targets"], "shop.fox.test-corp.com"])
        self.assertNotIn("shop.fox.test-corp.com", [p["host"] for p in about["proposed"]])
        self.refused(*add, "covered already")

    def test_not_ours_says_what_the_next_scan_does(self):
        host = f"www.{REAL}.example"
        said = self.post(self.real + "/assets", {"hosts": [host], "mine": "no"})[host]
        self.assertEqual((said["state"], said["seed"], bool(said["left_out"])), ("rejected", False, True))
        shown = self.get(self.real + "/state")
        self.assertIn(host, [e["host"] for e in shown["excluded"]])
        self.assertEqual(shown["target"]["left_out"], 1)
        said = self.post(self.real + "/assets", {"hosts": [host], "mine": ""})[host]
        self.assertEqual((said["left_out"], self.get(self.real + "/state")["excluded"]), ("", []))

    def test_a_refused_permission_leaves_no_target(self):
        self.refused(self.base + "/targets", {"id": "half", "permission": {**PERMISSION, "targets": ["com"]}})
        self.assertRefused(self.owner.get(self.base + "/targets/half"), 404, "not_found")
        for name in ("", "UP", "a/b", "../x", "x" * 63 + "y"):
            self.assertIn(self.owner.post(self.base + "/targets", json={"id": name}).status_code, (400, 422))

    def test_only_an_owner_confirms_what_is_loud(self):
        limit = "UPDATE easm.tenants SET max_intensity=%s WHERE id=%s"
        self.admin.execute(limit, ("full", self.tenant))
        self.addCleanup(self.admin.execute, limit, ("standard", self.tenant))
        admin, path = self.person(self.tenant, "admin"), self.real + "/scan"
        self.assertRefused(admin.post(path, json={"profile": "full", "confirm": REAL}), 400, "refused")
        self.refused(path, {"profile": "full"}, "to confirm it")
        self.refused(path, {"profile": "full", "confirm": "yes"}, "to confirm it")
        loud = next(i["id"] for i in self.get(self.real + "/state")["issues"] if i["needs_confirm"])
        verify = f"{self.real}/issues/{loud}/verify"
        self.assertRefused(admin.post(verify, json={"confirm": REAL}), 400, "refused")
        self.refused(verify, {}, "to confirm it")
        self.assertEqual(self.post(verify, {"confirm": REAL}, 202)["issue_id"], loud)
        self.post(self.base + "/stop", {"target": REAL})
        self.post(self.base + "/resume", {"target": REAL})

    def test_rules(self):
        path = self.real + "/rules"
        text = ("no-robots:\n  title: Robots\n  risk: They walk\n  severity: HIGH\n  when: {host: '^www'}\n"
                "  steps: [Catch them]\n")
        found = self.post(path, {"text": text})
        self.assertEqual((found["text"], found), (text, self.get(path)))
        self.assertEqual(found["common"][0].keys(), {"id", "title", "severity"})
        for bad in ("- a", "x: 1", "a: [", text.replace("^www", "(a+)+$")):
            self.refused(path, {"text": bad})
        self.assertEqual(self.get(path)["text"], text)

    def test_integrations_keep_their_secrets(self):
        path = self.base + "/integrations"
        self.assertEqual(self.get(path).keys(), {"integrations", "available"})
        saved = self.owner.put(path + "/jira", json={"fields": {
            "url": "https://x.atlassian.net", "email": "a@b.test", "token": SECRET, "project": "SEC"}})
        self.assertEqual({i["kind"]: i["configured"] for i in self.ok(saved)["integrations"]}["jira"], True)
        audit = self.owner.get(self.base + "/audit")
        everywhere = [saved, audit, *map(self.owner.get, (path, self.real + "/state", self.real))]
        everywhere += [self.owner.put(path + f"/{kind}", json={"fields": fields}) for kind, fields in [
            ("jira", {"token": SECRET + "\n\x07"}), ("jira", {SECRET: SECRET}),
            ("jira", {"url": f"https://{SECRET}.test"}),
            ("github", {"token": SECRET}), ("bbot", {SECRET: {"api_key": SECRET}}), ("bbot", {"c99": {SECRET: SECRET}}),
            ("bbot", {"c99": SECRET}), ("bbot", {"c99": {"api_key": [SECRET] * 50}}),
            ("slack", {"webhook_url": SECRET}),
            (SECRET, {"token": SECRET}), ("splunk", {"url": SECRET, "hectoken": SECRET})]]
        everywhere.append(self.owner.put(path + "/jira", json={"fields": SECRET, SECRET: SECRET}))
        for answer in everywhere:
            self.assertNotIn(SECRET, answer.text)
        self.assertEqual({a.status_code for a in everywhere[5:]}, {400, 422})
        self.assertFalse(any(i["configured"] for i in self.ok(self.owner.delete(path + "/jira"))["integrations"]))
        self.assertRefused(self.owner.delete(path + "/jira"), 404, "not_found")

    def test_strange_values_are_never_a_crash(self):
        huge, x = 10**30, "\ud800\0\x1b[31m\n<b>"
        for method, path, body in [
                ("GET", "/targets/%00", None), ("GET", "/targets/%ff", None), ("GET", "/jobs?target=%00", None),
                ("GET", "/targets/" + "x" * 64, None), ("GET", f"/targets/{REAL}/affected?q=%00", None),
                ("POST", f"/targets/{REAL}/issues/%00", {"action": "note", "text": "x"}),
                ("POST", f"/targets/{REAL}/issues/x%22%27/verify", {}),
                ("POST", f"/targets/{REAL}/issues/x/ticket", {}),
                ("POST", f"/targets/{REAL}/assets", {"hosts": [x]}),
                ("POST", f"/targets/{REAL}/assets", {"hosts": "a"}),
                ("POST", f"/targets/{REAL}/assets", {"hosts": ["a.example"], "mine": "maybe"}),
                ("POST", f"/targets/{REAL}/domains", {"domain": "a b", "ours": False}),
                ("POST", f"/targets/{REAL}/domains", {"domain": "a.example", "ours": 1}),
                ("POST", f"/targets/{REAL}/companies", {"action": "import", "list": '"'}),
                ("POST", f"/targets/{REAL}/owners", {"what": "", "owner": ""}),
                ("POST", f"/targets/{REAL}/schedule", {"profile": "passive", "every_hours": huge}),
                ("POST", f"/targets/{REAL}/schedule", {"profile": "passive"}),
                ("POST", f"/targets/{REAL}/ask", {"question": "x", "earlier": [["a"]]}),
                ("POST", f"/targets/{REAL}/ask", {"question": "x" * 501}),
                ("POST", "/targets", {"id": "odd", "permission": {x: x}}),
                ("POST", "/targets", {"id": "odd", "permission": {**PERMISSION, "targets": [x]}}),
                ("POST", "/targets", {"id": "odd", "permission": {**PERMISSION, "targets": huge}}),
                ("POST", "/targets", {"id": "odd", "permission": {**PERMISSION, "limits": {"hours": [x]}}}),
                ("POST", "/targets", {"id": "odd", "kind": "stolen"}), ("POST", "/proofs", {"value": x}),
                ("POST", "/proofs", {"value": "192.0.2.0/24"}), ("POST", "/proofs/check", {"value": "\0"}),
                ("POST", "/stop", {"target": "\0"}), ("POST", "/resume", {"target": "nope"}),
                ("PUT", "/integrations/%00", {"fields": {}}), ("DELETE", "/integrations/x", None),
                ("PUT", "/integrations/jira", {"fields": {x: [x]}})]:
            with self.subTest(method=method, path=path, body=body):
                sent = None if body is None else json.dumps(body)
                answer = self.owner.request(method, self.base + path, content=sent)
                self.assertIn(answer.status_code, (400, 404, 422), answer.text)
                self.assertEqual(answer.json().keys(), {"error", "message"})
                self.assertTrue(answer.json()["message"].isprintable())
                self.assertLessEqual(len(answer.json()["message"]), 1000)


class Asking(ApiCase):
    def lines(self, answer):
        return [json.loads(line) for line in answer.text.splitlines()]

    def test_the_demo_answers_line_by_line(self):
        path = f"{self.base}/targets/{SUPPLIER}/ask"
        answer = self.owner.post(path, json={"question": analyst.IDEAS[0], "earlier": [["a", "b"]]})
        self.assertEqual((answer.status_code, answer.headers["content-type"]), (200, web.STREAM))
        self.assertNotIn("content-encoding", answer.headers)
        first, *pieces, last = self.lines(answer)
        self.assertEqual(first.keys(), {"model", "refs", "read", "of"})
        self.assertIn("Start with", "".join(p["text"] for p in pieces))
        self.assertEqual(last, {"done": True, "doubts": []})
        self.refused(path, {"question": " "}, "type a question")
        self.refused(path, {"question": "x", "issue": "none"}, "no such issue")
        self.refused(self.real + "/ask", {"question": "x"}, "no model is set up")
        self.assertEqual(self.app.state.asking.taken, {})

    def test_a_long_answer_holds_no_turn_and_no_connection(self):
        go, closed = threading.Event(), []

        def pieces():
            try:
                while not go.is_set():
                    time.sleep(0.01)
                    yield ""
                yield "Yes"
            finally:
                closed.append(True)

        path, body = self.real + "/ask", {"question": "x"}
        with mock.patch.object(analyst, "ask", lambda *args: ({"model": "m"}, pieces())), \
                mock.patch.object(analyst, "doubts", return_value=[]):
            found = []
            asking = threading.Thread(target=lambda: found.append(self.owner.post(path, json=body)))
            asking.start()
            try:
                until = time.monotonic() + 5
                while not self.app.state.asking.taken and time.monotonic() < until:
                    time.sleep(0.01)
                time.sleep(0.1)
                self.assertIdle()
                guard = self.app.middleware_stack
                while not isinstance(guard, web.Guard):
                    guard = guard.app
                self.assertEqual(guard.turns.open, {})
                self.assertRefused(self.owner.post(path, json=body), 409, "busy")
                self.get(self.real + "/state")
            finally:
                go.set()
                asking.join(10)
        self.assertEqual(self.lines(found[0])[-2:], [{"text": "Yes"}, {"done": True, "doubts": []}])
        self.assertEqual((closed, self.app.state.asking.taken), ([True], {}))

    def test_an_answer_ends_in_time(self):
        def forever():
            while True:
                yield ""

        def broken():
            yield "a"
            raise KitError("the model stopped")

        for pieces, seconds, part in [(forever, 0, "took too long"), (broken, 9, "the model stopped")]:
            with mock.patch.object(analyst, "ask", lambda *args: ({}, pieces())), \
                    mock.patch.object(api, "ASK_SECONDS", seconds):
                last = self.lines(self.owner.post(self.real + "/ask", json={"question": "x"}))[-1]
            self.assertIn(part, last["error"])
            self.assertEqual(self.app.state.asking.taken, {})


@unittest.skipUnless(support.ADMIN, "needs what the web tests need")
class Streams(unittest.IsolatedAsyncioTestCase):
    """How an answer ends when nobody reads it. Needs no database."""

    async def run_answer(self, receive, send):
        ended = []
        answer = api.Answer({}, iter(lambda: "x", None), lambda said: [], lambda: ended.append(True))
        scope = {"type": "http", "asgi": {"spec_version": "2.3"}}
        async with asyncio.timeout(5):
            await answer(scope, receive, send)
        self.assertEqual(ended, [True])

    async def test_the_reader_leaves(self):
        async def receive():
            await asyncio.sleep(0.05)
            return {"type": "http.disconnect"}

        async def send(message):
            await asyncio.sleep(0)

        await self.run_answer(receive, send)

    async def test_the_reader_stops_reading(self):
        async def never(*_):
            await asyncio.sleep(60)

        with mock.patch.object(api, "ASK_SECONDS", -29.9), self.assertLogs("easm.web"):
            await self.run_answer(never, never)

    def test_places(self):
        places = api.Places(2)
        one, two = places.take("a", 60), places.take("b", 60)
        self.assertIsNone(places.take("a", 60))
        self.assertIsNone(places.take("c", 60))
        places.give(one)
        late = places.take("c", 0)  # whoever never gives it back loses it
        again = places.take("c", 60)
        places.give(late)
        self.assertIsNone(places.take("c", 60))
        places.give(again)
        places.give(two)
        self.assertEqual(places.taken, {})


class Page(ApiCase):
    def test_the_page(self):
        plain = TestClient(self.app, base_url=URL)
        page = plain.get("/")
        self.assertEqual((page.status_code, page.headers["content-type"]), (200, "text/html; charset=utf-8"))
        self.assertEqual(page.headers["content-security-policy"], web.PAGE_CSP)
        self.assertNotIn("unsafe", web.PAGE_CSP)
        for path, file in web.packaged(web.UI).items():
            answer = plain.get(path)
            self.assertEqual((answer.status_code, answer.content), (200, file["body"]), path)
            self.assertEqual(answer.headers["cache-control"], "no-cache")
            self.assertEqual(answer.headers["x-content-type-options"], "nosniff")
            self.assertEqual(answer.headers["x-frame-options"], "DENY")
            again = plain.get(path, headers={"If-None-Match": answer.headers["etag"]})
            self.assertEqual((again.status_code, again.content), (304, b""))
            self.assertEqual(plain.head(path).status_code, 200)
            self.assertRefused(plain.post(path, headers=JSON), 405, "method_not_allowed")

    def test_only_packaged_files(self):
        plain = TestClient(self.app, base_url=URL)
        for path in ("/web.py", "/..%2fweb.py", "/%2e%2e/web.py", "/fonts", "/fonts/", "/fonts/LICENSE", "/index.html/",
                     "/%2e%2e%2f%2e%2e%2f%2e%2e%2fpyproject.toml", "//etc/passwd", "/app.js%00", "/app.js/", "/APP.JS",
                     "/fonts/%2e%2e/app.js", "/fonts%5carchivo.woff2", "/.gitignore"):
            self.assertRefused(plain.get(path), 404, "not_found")

    def test_links_and_hidden_files_are_not_packaged(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root)
            (folder / ".git").mkdir()
            for name in ("index.html", ".env.js", ".git/a.js", "notes.txt", "a.py"):
                (folder / name).write_text("x")
            (folder / "link.js").symlink_to(folder / "a.py")
            self.assertEqual(list(web.packaged(folder)), ["/"])


if __name__ == "__main__":
    unittest.main()
