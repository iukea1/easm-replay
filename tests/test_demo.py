"""The demo must look real to the pipeline and name nobody real, and its State must be the one recon-recursion shows.

The comparison is the main proof that the port is right: the same story goes through our evidence, replay, decisions,
records and view, and through the code it was ported from (fixtures/make_demo_state.py).
"""
import copy
import datetime as dt
import gzip
import ipaddress
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support
from easm import db, demo, jobs, replay, runs, state, targets
from easm.evidence import LocalEvidence
from easm.recon import KitError, view

NOW = dt.datetime(2026, 12, 23, 12, 0, tzinfo=dt.timezone.utc)
FIXTURE = Path(__file__).with_name("fixtures") / "demo_state.json.gz"
MAIN, SUPPLIER, SMALL = NAMES = ("northwind-robotics", "quillfeather-freight", "pocket-heron")
RESERVED = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
PEOPLE = ("accepted", "assigned", "note")  # what the story's person did, in an issue's history


def expected(reference, tenant, found, made):
    """The reference's State with every difference that we want. Anything else that differs is a bug."""
    want = copy.deepcopy(reference)
    name = want["target"]["name"]

    def reword(row, key, old, new):
        assert row[key].startswith(old), row[key]
        row[key] = new + row[key][len(old):]

    def picture(row, key):
        # Pictures are served per tenant, behind the sign-in.
        if row[key]:
            reword(row, key, f"/shot/{name}/", f"/api/tenants/{tenant}/targets/{name}/shots/")

    # There are no scope files. What stands in their place is called a permission.
    reword(want["map"]["nodes"][0], "via", "scope file", "permission")
    for row in want["issues"] + want["assets"]:
        for step in row["path"]:
            if step["module"] == "SEED":
                reword(step, "label", "Listed in the scope file", "Listed in the permission")
    for asset in want["assets"]:
        for site in asset["sites"]:
            picture(site, "screenshot")
    # Whose an asset is, is judged by other rules here. test_whose_the_assets_are checks the answers.
    for asset, ours in zip(want["assets"], found["assets"]):
        if asset["mine"]["state"] in ("verified", "unsure"):
            asset["mine"]["state"] = ours["mine"]["state"]
        asset["mine"] |= {key: ours["mine"][key] for key in ("score", "why", "name", "server")}
        asset["mine"]["review"] = name != SUPPLIER and asset["mine"]["state"] in ("unsure", "vendor")
    for row in want["retire"]:
        picture(row, "src")
    for row in want["visual"]:
        picture(row["before"], "src")
        picture(row["after"], "src")
    # Several people share a tenant, so an issue says who did something.
    for issue in want["issues"]:
        for event in issue["history"]:
            if event["event"] == "returned":
                issue["opened_at"] = event["at"]
        for row in issue["notes"] + [row for row in issue["history"] if row["event"] in PEOPLE]:
            row["actor"] = demo.PERSON
    # A scan needs proof of control, and the UI has to know whether it may offer one. A demo is never scanned.
    want["target"] |= {"can_scan": False, "unproven": found["target"]["unproven"]}
    # What people said is not theirs is left out of scans here. Nobody in the story said so about anything.
    want["excluded"], want["target"]["left_out"] = [], 0
    # Whether a host has a row in the list of services. In the story a port is always seen as one, or has an issue.
    ports = {i["host"] for i in want["issues"] if i["port"] and i["status"] in view.UNRESOLVED}
    for asset in want["assets"]:
        asset["mine"] |= {"left_out": "", "held": ""}
        asset["listed"] = bool(asset["ports"]) or asset["host"] in ports
        if asset["host"].startswith("forms."):  # its only service is gone, and the list leaves those out
            asset["listed"] = False
    for row in want["scans"]:
        row["left_out"] = {"count": 0, "hosts": []}
    # The story's public lists are as old as the target.
    want["intel_updated"] = made
    return want


def differences(want, found, place=""):
    if isinstance(want, dict) and isinstance(found, dict):
        for key in sorted(want.keys() | found.keys()):
            if key not in want or key not in found:
                yield f"{place}.{key}: only in {'ours' if key in found else 'the reference'}"
            else:
                yield from differences(want[key], found[key], f"{place}.{key}")
    elif isinstance(want, list) and isinstance(found, list):
        if len(want) != len(found):
            yield f"{place}: {len(want)} rows expected, found {len(found)}"
        for i, pair in enumerate(zip(want, found)):
            yield from differences(*pair, f"{place}[{i}]")
    elif type(want) is not type(found) or want != found:
        yield f"{place}: expected {want!r}, found {found!r}"


class Story(unittest.TestCase):
    def test_between(self):
        for spec, inside in (("1-3,6-", {1, 2, 3, 6, 7}), ("2", {2}), (None, set(range(1, 8)))):
            with self.subTest(spec):
                self.assertEqual({n for n in range(1, 8) if demo._between(spec, n)}, inside)

    def test_screenshots_are_small_baseline_jpegs_and_all_used(self):
        files = {path.stem: path.read_bytes() for path in demo.SHOTS.iterdir()}
        self.assertEqual(set(files), set(re.findall(r"shot: ([a-z0-9-]+)", demo.STORY.read_text())))
        self.assertLess(sum(map(len, files.values())), 700_000)
        for name, data in files.items():
            with self.subTest(name):
                self.assertTrue(data[:2] == b"\xff\xd8" and b"\xff\xc0" in data and b"\xff\xc2" not in data[:700])


@support.needs_postgres
class Demo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg

        cls.enterClassContext(mock.patch.dict("os.environ"))
        for name in ("EASM_ANALYST_URL", "EASM_ANALYST_MODEL"):
            os.environ.pop(name, None)
        cls.store = LocalEvidence(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.t = support.new_tenant("demo")
        cls.admin = psycopg.connect(support.database()["admin"], autocommit=True)
        cls.addClassCleanup(cls.admin.close)
        cls.admin.execute("SET search_path=easm,public")
        cls.conn = db.connect(support.database()["app"], cls.t)
        cls.addClassCleanup(cls.conn.close)
        cls.made = demo.create(cls.conn, cls.store, cls.t, NOW)
        cls.states = {name: cls.shown(cls.conn, cls.t, name) for name in NAMES}
        cls.reference = json.loads(gzip.decompress(FIXTURE.read_bytes()))

    @classmethod
    def shown(cls, conn, t, name):
        return json.loads(json.dumps(state.state(conn, cls.store, t, name, NOW)))

    def snapshots(self, name):
        return [run.snapshot for run in state.workspace(self.conn, self.store, self.t, name, NOW).runs]

    def issue(self, name, host):
        found = [i for i in self.states[MAIN]["issues"] if i["name"] == name and i["host"].startswith(host)]
        self.assertEqual(len(found), 1)
        return found[0]

    # The same as in recon-recursion

    def created(self, tenant, name):
        at, = self.admin.execute("SELECT created_at FROM targets WHERE tenant=%s AND id=%s", (tenant, name)).fetchone()
        return at.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def same(self, states, tenant):
        self.assertEqual(set(states), set(self.reference))
        for name, found in states.items():
            with self.subTest(target=name):
                wrong = list(differences(expected(self.reference[name], tenant, found, self.created(tenant, name)), found))
                self.assertEqual(wrong[:20], [], f"{len(wrong)} differences")

    def test_the_state_is_that_of_the_reference(self):
        self.same(self.states, self.t)

    def test_a_replay_gives_it_again(self):
        t = support.new_tenant("demo")
        with db.connect(support.database()["app"], t) as conn:
            demo.create(conn, self.store, t, NOW)
        with db.connect(support.database()["worker"], t) as conn:  # the worker replays and builds States as well
            p = replay.start(conn, t)
            replay.run(conn, self.store, t, p)
            replay.promote(conn, t, p)
            conn.execute("UPDATE target_states SET signature='old'")
            self.same({name: self.shown(conn, t, name) for name in NAMES}, t)

    # The story, as recon-recursion's own tests check it

    def test_every_scan_parses_and_is_complete(self):
        for target, scans in ((MAIN, 7), (SUPPLIER, 3), (SMALL, 3)):
            history = self.snapshots(target)
            self.assertEqual(len(history), scans)
            for snap in history:
                self.assertTrue(snap.finished and snap.modules and snap.hosts)
                for site in snap.sites.values():
                    if site["screenshot"]:
                        shot = runs.read_file(self.conn, self.store, self.t, snap.name, site["screenshot"])
                        self.assertIsNotNone(shot)
                for host, row in snap.hosts.items():
                    self.assertEqual(row["path"][-1]["value"], host)
                    self.assertTrue(len(row["path"]) <= 6 and all(step["text"] for step in row["path"]))
        self.assertEqual(self.conn.execute("SELECT count(*) FROM quarantine").fetchone(), (0,))

    def test_certificates_of_every_kind(self):
        history = self.snapshots(MAIN)
        newest = history[-1]
        left = {place.split(".")[0]: (dt.datetime.fromisoformat(row["not_after"]) - NOW).days
                for place, row in newest.tls.items() if "northwind" in place}
        self.assertEqual([left[host] for host in ("training", "support", "docs", "api")], [-6, 8, 11, 79])
        own = [place for place, row in newest.tls.items() if row["self_signed"]]
        self.assertEqual(own, ["dev.northwind-robotics.example:443"])
        shared = {}
        for row in newest.tls.values():
            shared.setdefault(row["sha256"], []).append(row["host"].split(".")[0])
        self.assertEqual([hosts for hosts in shared.values() if len(hosts) > 1], [["careers", "investors"]])
        self.assertEqual(newest.silent, {"media.northwind-robotics.example:443"})
        for snap in history:
            places = {f"{site['host']}:{site['port']}" for key, site in snap.sites.items() if key.startswith("https:")}
            self.assertTrue(snap.tls_read and places <= snap.tls.keys() | snap.silent)
            self.assertFalse(snap.tls.keys() & snap.silent)
            self.assertTrue(all(row["not_before"] < snap.at for row in snap.tls.values()))
        self.assertEqual([(snap.tls, snap.tls_read) for snap in self.snapshots(SUPPLIER)], [({}, False)] * 3)

    def test_main_company_is_big_enough_and_recent(self):
        newest = self.snapshots(MAIN)[-1]
        self.assertTrue(len(newest.hosts) >= 45 and len(newest.sites) >= 30)
        age = NOW - dt.datetime.fromisoformat(newest.at)
        self.assertTrue(dt.timedelta(0) < age < dt.timedelta(days=1))

    def test_supplier_was_only_watched_passively(self):
        for snap in self.snapshots(SUPPLIER):
            self.assertEqual((snap.profile, snap.sites), ("passive", {}))
        about = self.states[SUPPLIER]["target"]
        self.assertEqual((about["kind"], about["max_intensity"]), ("supplier", "passive"))

    def test_only_reserved_names_and_addresses(self):
        text = json.dumps(self.states)
        for path in (self.store.root / "tenants" / self.t).rglob("*"):
            if path.name.endswith(".jsonl.gz"):
                text += gzip.decompress(path.read_bytes()).decode()
            elif path.suffix in (".json", ".log"):
                text += path.read_text()
        text = re.sub(r'"(product|vendor|name|title)": ?"[^"]*"', "", text)
        text = re.sub(r'"playbook": \{.*?\}', "", text)  # our advice names real documentation
        for address in set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)):
            self.assertTrue(any(ipaddress.ip_address(address) in net for net in RESERVED), address)
        for name in NAMES:
            for snap in self.snapshots(name):
                self.assertTrue(all(host.endswith(".example") for host in snap.hosts))
                self.assertTrue(all(site["host"].endswith(".example") for site in snap.sites.values()))

    def test_the_story_is_told(self):
        staging = self.issue("Exposed .git config", "staging-shop")
        self.assertTrue(staging["new"] and staging["status"] == "open")
        exploited = self.issue("Nuclei Vuln - Apache 2.4.49 - Path Traversal and Remote Code Execution", "files")
        self.assertEqual((exploited["status"], exploited["last_check"]["result"]), ("open", "still-there"))
        self.assertTrue(exploited["exploited"] and exploited["likelihood"] > 0.9)
        proven = self.issue("Nuclei Vuln - Prometheus Metrics - Detect", "telemetry")
        self.assertEqual((proven["status"], proven["last_check"]["result"]), ("fixed", "gone"))
        self.assertEqual(self.issue("Exposed .git config", "dev")["status"], "fixed")
        self.assertEqual(self.issue("Exposed source map", "portal")["returned"], 1)
        self.assertEqual(self.issue("NTLM Authentication", "mail")["status"], "accepted")
        self.assertEqual(self.issue("Vulnerable JavaScript Library", "forms")["status"], "unseen")
        self.assertEqual({i["status"] for i in self.states[SMALL]["issues"]}, {"fixed"})

    def test_whose_the_assets_are(self):
        found = {a["host"].split(".")[0]: a["mine"] for a in self.states[MAIN]["assets"]
                 if a["host"].endswith(".northwind-robotics.example")}
        for host, whose in (("www", "verified"),  # its address is in the cloud account
                            ("status", "vendor"),  # behind Cloudflare
                            ("staging-shop", "unsure"),  # in none of the accounts
                            ("promo", "unsure"),  # somebody else may take it over
                            ("shop", "confirmed")):
            with self.subTest(host):
                self.assertEqual((found[host]["state"], found[host]["name"]), (whose, "yours"))
        # No cloud export and no approved network, so a person has to say it. Scans still start there.
        self.assertEqual({(a["mine"]["state"], a["mine"]["seed"]) for a in self.states[SMALL]["assets"]},
                         {("unsure", True)})
        self.assertEqual({a["mine"]["state"] for a in self.states[SUPPLIER]["assets"]}, {"unsure"})

    def test_the_leaked_key_is_masked(self):
        self.assertIn("ppk…7Q", self.issue("TruffleHog - PartsPay", "careers")["description"])
        rows = self.conn.execute("SELECT body::text FROM run_snapshots "
                                 "UNION ALL SELECT body::text FROM target_states").fetchall()
        self.assertNotIn("not-a-real-key", "".join(body for body, in rows))

    def test_newest_scan_lost_a_source(self):
        health = self.states[MAIN]["health"]
        self.assertEqual((health["ok"], set(health["failed"])), (False, {"wayback"}))

    # What only a platform has

    def test_it_is_marked_and_cannot_be_scanned(self):
        self.assertEqual(self.made, list(NAMES))
        self.assertEqual({row["id"] for row in targets.listing(self.conn, self.t) if row["demo"]}, set(NAMES))
        self.assertFalse(any(found["target"]["can_scan"] for found in self.states.values()))
        for name in NAMES:
            with self.subTest(name), self.assertRaises(KitError):
                jobs.start(self.conn, self.t, name, "scan", "passive", None, False, "ann", None, "owner")

    def test_only_the_operator_can_add_proofs(self):
        self.assertEqual(self.conn.execute("SELECT count(*) FROM scan_proofs").fetchone(), (0,))
        t = support.new_tenant("demo")
        self.admin.execute("SELECT set_config('easm.tenant',%s,false)", (t,))
        demo.create(self.admin, self.store, t, NOW)
        proofs = self.admin.execute("SELECT method, verified_at FROM scan_proofs WHERE tenant=%s", (t,)).fetchall()
        self.assertEqual((len(proofs), set(proofs)), (4, {("operator", NOW)}))
        states = {name: self.shown(self.admin, t, name) for name in NAMES}
        self.assertEqual([found["target"]["unproven"] for found in states.values()], [[]] * 3)
        self.same(states, t)

    def test_it_does_not_mix_with_what_is_there(self):
        with self.assertRaisesRegex(KitError, "already has a target"):
            demo.create(self.conn, self.store, self.t, NOW)
        t = support.new_tenant("demo")
        self.admin.execute("INSERT INTO targets(tenant, id) VALUES(%s,%s)", (t, MAIN))
        with db.connect(support.database()["app"], t) as conn, self.assertRaisesRegex(KitError, "already has a target"):
            demo.create(conn, self.store, t, NOW)

    def test_a_crash_is_repeatable(self):
        t = support.new_tenant("demo")
        with db.connect(support.database()["app"], t) as conn:
            for name, broken in (("while storing", "catalogue"), ("before the refresh", "refresh")):
                with self.subTest(name), mock.patch.object(runs, broken, side_effect=KeyboardInterrupt):
                    with self.assertRaises(KeyboardInterrupt):
                        demo.create(conn, self.store, t, NOW)
            self.assertEqual(conn.execute("SELECT active_projection FROM tenants").fetchone(), (None,))
            self.assertEqual(demo.create(conn, self.store, t, NOW), list(NAMES))
            self.same({name: self.shown(conn, t, name) for name in NAMES}, t)
            self.assertEqual(conn.execute("SELECT count(*) FROM audit_log WHERE action='demo_created'").fetchone(),
                             (1,))


if __name__ == "__main__":
    unittest.main()
