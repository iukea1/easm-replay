"""External clients use the same tenant, target, roles and synthetic evidence as the Assets page."""
from urllib.parse import quote

import support
from test_api import ApiCase, REAL

if support.ADMIN:
    import seed
    from easm import services


class AssetsAPI(ApiCase):
    def test_host_sections_and_search(self):
        shown = self.get(self.real + "/state")
        hosts = {a["host"]: a for a in shown["assets"]}
        ours = [a for a in hosts.values() if a["mine"]["state"] != "rejected"]
        sections = {
            "all": shown["assets"],
            "review": [a for a in ours if a["mine"]["review"]],
            "portless": [a for a in ours if not a["listed"]],
            "rejected": [a for a in hosts.values() if a not in ours],
            "unseen": (shown["cloud"] or {}).get("unseen", []),
            "retire": [r for r in shown["retire"] if r["host"] not in hosts or hosts[r["host"]] in ours],
        }
        path = self.real + "/assets"
        for section, rows in sections.items():
            page = self.get(path, params={"section": section, "limit": 2, "offset": 1})
            self.assertEqual(page, {"rows": rows[1:3], "total": len(rows), "scanned": shown["target"]["last_scan"]})
        host = f"www.{REAL}.example"
        self.assertIn(hosts[host], self.get(path, params={"q": f'host:"{host.upper()}" -absent'})["rows"])
        self.assertEqual(self.get(path, params={"q": f"{host} -{host}"})["total"], 0)
        self.assertRefused(self.owner.get(path + "?tenant=other"), 400, "refused")
        for bad in ("section=unknown", "offset=-1", "limit=201", "q=" + "a" * 1001):
            self.assertRefused(self.owner.get(path + "?" + bad), 422, "invalid")

    def test_service_context_is_optional_and_scoped(self):
        viewer = self.person(self.tenant, "viewer")
        path = self.real + "/services"
        row = self.get(path, params={"host": f"www.{REAL}.example"})["rows"][0]
        detail = f"{path}/{quote(row['host'], safe='')}/{row['port']}"
        self.assertEqual(self.get(detail), row)
        expanded = self.ok(viewer.get(detail + "?context=true"))
        context = expanded.pop("context")
        self.assertEqual(expanded, row)
        shown = self.get(self.real + "/state")
        asset = next(a for a in shown["assets"] if a["host"] == row["host"])
        self.assertEqual(context["asset"], asset)
        issues = [i for i in shown["issues"] if i["host"] == row["host"] and i["status"] in ("open", "unseen")]
        self.assertEqual(context["issues"], issues)
        ports = set(asset["ports"]) | {i["port"] for i in issues}
        self.assertEqual(context["other_ports"], sorted(p for p in ports if p and p != row["port"]))
        self.assertEqual(context["targets"], shown["target"]["targets"])
        stranger = self.person(seed.NEIGHBOUR, "owner")
        for url in (detail + "?context=true", path + "/known?options=true", self.real + "/assets"):
            self.assertEqual(stranger.get(url).status_code, 404)
            self.assertEqual(self.browser().get(url).status_code, 401)
        self.assertRefused(viewer.post(self.real + "/assets", json={"hosts": [row["host"]], "mine": "no"}),
                           403, "forbidden")

    def test_discover_filters_and_follow_evidence(self):
        path = self.real + "/services"
        known = self.get(path + "/known?options=true")
        options = known.pop("options")
        self.assertEqual(known, self.get(path + "/known"))
        self.assertEqual(set(options["filters"]), set(services.FILTERS))
        self.assertEqual(options["sort"]["priority"], "down")
        self.assertLessEqual(set(known["groups"]), set(options["groups"]))
        labels = {label["id"]: label["name"] for label in options["labels"]}
        pictured = self.get(path + "?picture=yes&limit=1")["rows"][0]
        self.assertTrue(pictured["src"].startswith(self.real + "/shots/"))
        self.assertIn(self.owner.get(pictured["src"]).headers["content-type"], ("image/jpeg", "image/png"))
        rows = self.get(path + "?limit=200")["rows"]
        label = next(label for row in rows for label in row["labels"])
        self.assertEqual(labels[label["id"]], label["name"])
        self.assertTrue(self.get(path, params={"label": label["name"]})["total"])
        tech = next(t for row in rows for t in row["tech"])
        self.assertTrue(self.get(path, params={"category": tech["category"], "tech": tech["name"]})["total"])
        fingerprint = next(r["tls"]["sha256"] for r in rows if r["tls"].get("sha256"))
        shared = self.get(path, params={"sha256": fingerprint, "sort": "name"})
        self.assertTrue(shared["rows"])
        self.assertEqual({r["tls"]["sha256"] for r in shared["rows"]}, {fingerprint})
        changed = self.get(path + "/changes?gone=yes&gone=no&limit=1")
        self.assertEqual(len(changed["rows"]), 1)
        event = changed["rows"][0]
        service = self.get(f"{path}/{quote(event['host'], safe='')}/{event['port']}")
        self.assertIn(event["at"], [change["at"] for change in service["changes"]])
