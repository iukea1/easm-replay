"""The queue, against people who may not scan, and against changes while a job waits or runs."""
import datetime as dt
import json
import threading
import time
import unittest
import uuid
from unittest import mock

import support
from easm import db, jobs, targets
from easm.recon import KitError

NOW = dt.datetime(2027, 1, 4, 12, 0, tzinfo=dt.timezone.utc)  # a Monday
# On 2027-03-28 this hour doesn't exist, so the next window is a week later.
SKIPPED = {"hours": "02:00-03:00", "days": ["sun"], "timezone": "Europe/Berlin"}
BEFORE_SKIPPED = dt.datetime(2027, 3, 23, 12, 0, tzinfo=dt.timezone.utc)


class Constants(unittest.TestCase):
    def test_profiles(self):
        self.assertEqual([(p["name"], p["intensity"], p["invasive"]) for p in jobs.profiles()],
                         [("passive", "passive", False), ("standard", "standard", False), ("full", "full", True)])

    def test_invasive_modules_are_those_of_the_page(self):
        from easm.recon import view

        self.assertEqual(jobs.INVASIVE, view.INVASIVE)

    def test_progress_is_cut_to_what_the_page_shows(self):
        made = jobs._progress({"found": {"hosts": 3, "ports": -1, "sites": "9", "issues": True, "x": 1}, "evil": "x",
                               "last": "\x1b[2J" + "a" * 999, "recent": ["x", *[{"type": "URL", "value": "\0é", "z": 1}] * 99]})
        self.assertEqual(made["found"], {"hosts": 3, "ports": 0, "sites": 0, "issues": 0})
        self.assertEqual((len(made["last"]), len(made["recent"])), (200, 80))
        self.assertNotIn("\x1b", made["last"])
        self.assertEqual(made["recent"][0], {"type": "URL", "value": "é"})
        self.assertEqual(set(made), {"found", "last", "recent"})
        for bad in (None, [], "x", {"found": [], "recent": {}, "last": 5}):
            jobs._progress(bad)


@support.needs_postgres
class Case(unittest.TestCase):
    """A database of its own per class would be slow, so each test clears the queue: claim() takes any tenant's job."""

    def setUp(self):
        import psycopg

        dsn = support.database()
        self.owner = psycopg.connect(dsn["admin"], autocommit=True, options="-c search_path=easm,public")
        self.addCleanup(self.owner.close)
        self.owner.execute("UPDATE scan_jobs SET status='done' WHERE status IN ('queued','running')")
        self.owner.execute("UPDATE schedules SET next_at='2999-01-01'")
        self.addCleanup(self.owner.execute, "DELETE FROM platform_stop")
        self.pool = db.pool(dsn["worker"], min_size=1, max_size=4)
        self.pool.open()
        self.addCleanup(self.pool.close)
        self.t = support.new_tenant("job")
        self.app = self.connect()
        self.person = {role: self.member(role) for role in ("viewer", "analyst", "admin", "owner")}
        self.target("web")

    def connect(self, tenant=None, role="app"):
        conn = db.connect(support.database()[role], tenant or self.t)
        self.addCleanup(conn.close)
        return conn

    def member(self, role, t=None):
        email = f"{uuid.uuid4().hex}@example.test"
        user = self.owner.execute("INSERT INTO users(email,password_hash) VALUES(%s,'x') RETURNING id",
                                  (email,)).fetchone()[0]
        self.owner.execute("INSERT INTO memberships VALUES(%s,%s,%s)", (t or self.t, user, role))
        return email, user

    def target(self, name, kind="owned", domain="acme-corp.com", **more):
        targets.create(self.app, self.t, name, "", kind, *self.person["owner"])
        if kind == "supplier":
            targets.approve(self.owner, self.t, domain, supplier=True)
        else:
            asked = targets.ask_proof(self.app, self.t, domain)
            targets.check_proof(self.app, self.t, domain, lambda record: [asked["token"]])
        self.grant(name, domain, **more)

    def grant(self, name="web", domain="acme-corp.com", intensity=None, expires="2099-01-01", **more):
        auth = {"granted_by": "Sam", "expires": expires, **({"max_intensity": intensity} if intensity else {})}
        targets.grant(self.app, self.t, name, {"authorization": auth, "targets": [domain], **more},
                      *self.person["owner"])

    def limit(self, intensity):
        self.owner.execute("UPDATE tenants SET max_intensity=%s WHERE id=%s", (intensity, self.t))

    def loud(self):
        self.limit("full")
        self.grant(intensity="full")

    def start(self, profile="passive", role="admin", target="web", confirmed=None, kind="scan", issue=None, now=None,
              conn=None):
        return jobs.start(conn or self.app, self.t, target, kind, profile, issue, confirmed, *self.person[role], role,
                          now)

    def refused(self, pattern, *args, **options):
        with self.assertRaisesRegex(KitError, pattern):
            self.start(*args, **options)
        self.assertEqual(self.count("status IN ('queued','running')"), 0)

    def count(self, where="true"):
        return self.owner.execute(f"SELECT count(*) FROM scan_jobs WHERE tenant=%s AND {where}", (self.t,)).fetchone()[0]

    def beat(self, job, progress=None, now=None, attempt=None):
        with db.scope(self.pool, tenant=self.t) as conn:
            return jobs.heartbeat(conn, self.t, job["id"], attempt or job["attempt"], progress, now=now)

    def finish(self, job, *args, **options):
        with db.scope(self.pool, tenant=self.t) as conn:
            return jobs.finish(conn, self.t, job["id"], job["attempt"], *args, **options)

    def shown(self, job):
        return jobs.get(self.app, self.t, job["id"])


class Start(Case):
    def test_job(self):
        job = self.start("standard")
        self.assertEqual({k: job[k] for k in ("target", "kind", "profile", "issue_id", "status", "ended", "error",
                                              "found", "last", "recent")},
                         {"target": "web", "kind": "scan", "profile": "standard", "issue_id": None, "status": "queued",
                          "ended": None, "error": None, "found": {"hosts": 0, "ports": 0, "sites": 0, "issues": 0},
                          "last": "Waiting to start", "recent": []})
        self.assertRegex(job["started"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(jobs.latest(self.app, self.t)["id"], job["id"])
        self.assertIsNone(jobs.latest(self.app, self.t, "other"))

    def test_roles(self):
        for role in ("viewer", "analyst"):
            self.refused("needs the role admin", role=role)
        for role in (None, "", "root", "Owner"):
            with self.subTest(role), self.assertRaises(KitError):
                jobs.start(self.app, self.t, "web", "scan", "passive", None, None, "x", None, role)

    def test_full_needs_an_owner_who_typed_the_name(self):
        self.refused("only allows 'standard'", "full", "owner", confirmed="web")
        self.loud()
        self.refused("needs the role owner", "full", "admin", confirmed="web")
        for typed in (None, False, True, "", "WEB", "web ", "shop", 1, ["web"], {"web": 1}):
            with self.subTest(typed):
                self.refused("Type 'web'", "full", "owner", confirmed=typed)
        self.assertEqual(self.start("full", "owner", confirmed="web")["status"], "queued")

    def test_only_a_loud_scan_counts_as_confirmed(self):
        """The scanner lets confirmed scans use attack-like modules, so an admin's typed name must not get there."""
        self.start("standard", confirmed="web")
        self.assertIs(jobs.claim(self.pool)["confirmed"], False)

    def test_unknown_profile(self):
        for profile in ("lab", "../passive", "", None, ["passive"], "Passive"):
            with self.subTest(profile):
                self.refused("no such profile", profile)

    def test_permission(self):
        targets.create(self.app, self.t, "new", "", "owned", *self.person["owner"])
        self.refused("no permission yet", target="new")
        self.grant(domain="not-ours.com")
        self.refused("no proof yet for not-ours.com")
        self.grant(expires="2027-01-04")
        self.refused("expired on 2027-01-04", now=NOW + dt.timedelta(days=1))
        self.assertEqual(self.start(now=NOW)["status"], "queued")  # the last day counts

    def test_hours(self):
        self.grant(limits={"hours": "22:00-06:00"})
        self.refused("may only be scanned 22:00-06:00 UTC.*2027-01-04 22:00", now=NOW)
        self.assertEqual(self.start(now=NOW.replace(hour=23))["status"], "queued")

    def test_hours_that_a_clock_change_skips(self):
        self.grant(limits=SKIPPED)
        self.refused("Try again after 2027-04-04 00:00 UTC", now=BEFORE_SKIPPED)
        with mock.patch("easm.recon.limits.Limits.next_change", return_value=None):
            self.refused("may only be scanned Sun 02:00-03:00 Europe/Berlin", now=BEFORE_SKIPPED)

    def fill(self, number):
        for n in range(number):
            self.owner.execute("INSERT INTO targets(tenant,id) VALUES(%s,%s)", (self.t, f"q{n}"))
            self.owner.execute("INSERT INTO scan_jobs(tenant,target,kind,profile,grant_id,actor) SELECT %s,%s,'scan',"
                               "'passive',max(id),'x' FROM scan_grants WHERE tenant=%s", (self.t, f"q{n}", self.t))

    def test_twenty_wait_at_most(self):
        self.fill(20)
        with self.assertRaisesRegex(KitError, "20 scans are waiting"):
            self.start()
        jobs.cancel(self.app, self.t, jobs.latest(self.app, self.t)["id"], "x", None)
        self.start()
        self.assertEqual(self.count("status='queued'"), 20)

    def test_twenty_wait_at_most_when_many_start_at_once(self):
        self.fill(18)
        names, results, barrier = [f"p{n}" for n in range(5)], [], threading.Barrier(5)
        for name in names:
            self.target(name)

        def go(name, conn):
            barrier.wait()
            try:
                results.append(self.start(target=name, conn=conn)["status"])
            except KitError as exc:
                results.append(str(exc)[:2])

        threads = [threading.Thread(target=go, args=(name, self.connect())) for name in names]
        [thread.start() for thread in threads]
        [thread.join(30) for thread in threads]
        self.assertEqual(sorted(results), ["20"] * 3 + ["queued"] * 2)

    def test_stops(self):
        targets.stop(self.app, self.t, "web", *self.person["analyst"])
        self.refused("scans of 'web' are stopped")
        targets.stop(self.app, self.t, None, *self.person["analyst"])
        self.refused("all scans are stopped")
        self.owner.execute("INSERT INTO platform_stop(actor) VALUES('operator')")
        self.refused("operator has stopped")

    def test_supplier_is_only_watched(self):
        self.owner.execute("UPDATE tenants SET max_intensity='full' WHERE id=%s", (self.t,))
        self.target("vendor", "supplier", "vendor-inc.com")
        self.refused("only allows 'passive'", "standard", "owner", target="vendor")
        self.refused("only allows 'passive'", "full", "owner", target="vendor", confirmed="vendor")
        self.assertEqual(self.start(target="vendor")["status"], "queued")

    def test_demo_is_never_scanned(self):
        self.owner.execute("UPDATE targets SET demo=true WHERE tenant=%s", (self.t,))
        self.refused("demo")

    def test_two_starts_at_once(self):
        results, barrier = [], threading.Barrier(6)
        connections = [self.connect() for _ in range(6)]

        def go(conn):
            barrier.wait()
            try:
                results.append(self.start(conn=conn)["status"])
            except KitError as exc:
                results.append(str(exc))

        threads = [threading.Thread(target=go, args=(c,)) for c in connections]
        [thread.start() for thread in threads]
        [thread.join(30) for thread in threads]
        self.assertEqual(sorted(results), ["'web' is being scanned. Wait for it or stop it first"] * 5 + ["queued"])
        self.assertEqual(self.count(), 1)

    def test_other_tenants_job(self):
        job = self.start()
        other = support.new_tenant("job")
        theirs = self.connect(other)
        self.assertIsNone(jobs.latest(theirs, other))
        for call in (lambda: jobs.get(theirs, other, job["id"]), lambda: jobs.cancel(theirs, other, job["id"], "x", None),
                     lambda: jobs.get(self.app, self.t, "nonsense"), lambda: self.start(target="\0"),
                     lambda: targets.stop(self.app, self.t, "\ud800", "x", None)):
            with self.assertRaises(LookupError):
                call()
        self.assertEqual(self.shown(job)["status"], "queued")


class Verify(Case):
    def issues(self, target, *issues):
        from psycopg.types.json import Jsonb

        self.app.execute("INSERT INTO target_states(tenant,target,signature,body) VALUES(%s,%s,'x',%s)",
                         (self.t, target, Jsonb({"summary": {}, "state": {"issues": list(issues)}})))

    def verify(self, issue, role="analyst", **options):
        return self.start("full", role, kind="verify", issue=issue, **options)

    def test_profile_comes_from_the_issue(self):
        self.issues("web", {"id": "a1", "profile": "standard", "module": "http", "path": [], "needs_confirm": False})
        job = self.verify("a1")
        self.assertEqual((job["kind"], job["profile"], job["issue_id"]), ("verify", "standard", "a1"))
        self.assertEqual(jobs.claim(self.pool)["confirmed"], False)

    def test_issue_of_another_target(self):
        self.target("shop")
        self.issues("shop", {"id": "a1", "profile": "standard", "module": "http", "path": []})
        self.issues("web")
        for issue in ("a1", "", None, 5, "\0", "\ud800", "' OR true --"):
            with self.subTest(repr(issue)), self.assertRaises(LookupError):
                self.verify(issue, "owner")
        self.assertEqual(self.count(), 0)

    def test_viewer(self):
        self.issues("web", {"id": "a1", "profile": "standard", "module": "http", "path": []})
        with self.assertRaisesRegex(KitError, "analyst"):
            self.verify("a1", "viewer")

    def test_invasive_needs_an_owner_and_the_name(self):
        step = [{"module": "nuclei"}]  # not marked, but found with it
        self.issues("web", {"id": "a1", "profile": "full", "module": "http", "path": step, "needs_confirm": False},
                    {"id": "a2", "profile": "full", "module": "portscan", "path": []})
        for issue in ("a1", "a2"):
            with self.assertRaisesRegex(KitError, "only allows 'standard'"):
                self.verify(issue, "owner", confirmed="web")
        self.loud()
        with self.assertRaisesRegex(KitError, "role owner"):
            self.verify("a1", "admin", confirmed="web")
        with self.assertRaisesRegex(KitError, "Type 'web'"):
            self.verify("a1", "owner", confirmed=True)
        with self.assertRaisesRegex(KitError, "Type 'web'"):
            self.verify("a1", "owner")
        self.verify("a1", "owner", confirmed="web")
        self.assertIs(jobs.claim(self.pool)["confirmed"], True)

    def test_loud_needs_an_owner_and_the_name(self):
        """Like a full scan: a port scan or brute force is loud, even if nothing about it looks like an attack."""
        self.loud()
        self.issues("web", {"id": "a1", "profile": "full", "module": "webbrute", "path": [{"module": "portscan"}],
                            "needs_confirm": False})
        for role in ("analyst", "admin"):
            with self.assertRaisesRegex(KitError, "role owner"):
                self.verify("a1", role, confirmed="web")
        with self.assertRaisesRegex(KitError, "Type 'web'"):
            self.verify("a1", "owner")
        self.verify("a1", "owner", confirmed="web")
        self.assertIs(jobs.claim(self.pool)["confirmed"], True)

    def test_loud_without_confirmation_in_the_table(self):
        self.loud()
        self.issues("web", {"id": "a1", "profile": "full", "module": "portscan", "path": []})
        self.verify("a1", "owner", confirmed="web")
        self.owner.execute("UPDATE scan_jobs SET confirmed=false WHERE tenant=%s", (self.t,))
        self.assertIsNone(jobs.claim(self.pool))
        self.assertIn("nobody confirmed", jobs.latest(self.app, self.t)["error"])

    def test_passive_permission_allows_no_active_recheck(self):
        self.issues("web", {"id": "a1", "profile": "standard", "module": "http", "path": []},
                    {"id": "a2", "profile": "passive", "module": "crt", "path": []})
        self.grant(intensity="passive")
        with self.assertRaisesRegex(KitError, "only allows 'passive'"):
            self.verify("a1", "owner")
        self.assertEqual(self.verify("a2")["profile"], "passive")

    def test_limit_lowered_while_waiting_or_running(self):
        """The permission stays the same row then, so its number says nothing."""
        self.loud()
        self.issues("web", {"id": "a1", "profile": "full", "module": "nuclei", "path": []},
                    {"id": "a2", "profile": "full", "module": "portscan", "path": []})
        for issue, role, confirmed in (("a1", "owner", "web"), ("a2", "owner", "web")):
            with self.subTest(issue):
                self.limit("full")
                self.verify(issue, role, confirmed=confirmed)
                self.limit("standard")
                self.assertIsNone(jobs.claim(self.pool))
                self.assertIn("only allows 'standard'", jobs.latest(self.app, self.t)["error"])
                self.limit("full")
                self.verify(issue, role, confirmed=confirmed)
                job = jobs.claim(self.pool)
                self.assertEqual(self.beat(job, {"last": "x", "intensity": "passive"}), "go")
                self.limit("standard")
                self.assertEqual(self.beat(job), "stop")
                self.finish(job, "failed", "x")

    def test_analyst_demoted_while_waiting(self):
        self.issues("web", {"id": "a1", "profile": "standard", "module": "http", "path": []})
        self.verify("a1")
        self.owner.execute("UPDATE memberships SET role='viewer' WHERE user_id=%s", (self.person["analyst"][1],))
        self.assertIsNone(jobs.claim(self.pool))
        self.assertIn("role analyst", jobs.latest(self.app, self.t)["error"])

    def test_supplier(self):
        self.target("vendor", "supplier", "vendor-inc.com")
        self.issues("vendor", {"id": "a1", "profile": "passive", "module": "crt", "path": []})
        with self.assertRaisesRegex(KitError, "supplier"):
            self.verify("a1", "owner", target="vendor")


class Claim(Case):
    def test_whole_life(self):
        self.assertIsNone(jobs.claim(self.pool))
        started = self.start("standard")
        job = jobs.claim(self.pool)
        self.assertEqual((job["tenant"], job["id"], job["target"], job["profile"]), (self.t, started["id"], "web", "standard"))
        self.assertEqual(job["scope"].targets, ["acme-corp.com"])
        self.assertIsNone(jobs.claim(self.pool))
        self.assertEqual(self.beat(job, {"found": {"hosts": 2}, "last": "a.acme-corp.com",
                                         "recent": [{"type": "DNS_NAME", "value": "a.acme-corp.com"}]}), "go")
        self.assertEqual(self.beat(job), "go")  # keeps the progress
        shown = self.shown(job)
        self.assertEqual((shown["status"], shown["found"]["hosts"], shown["last"]), ("running", 2, "a.acme-corp.com"))
        self.assertTrue(self.finish(job, "done", None, "web.standard.20270104-120000"))
        shown = self.shown(job)
        self.assertEqual((shown["status"], shown["last"], shown["run"]), ("done", "Finished", "web.standard.20270104-120000"))
        self.assertFalse(self.finish(job, "failed", "again"))
        self.assertEqual(self.beat(job), "stop")
        self.start()

    def not_started(self, pattern):
        self.assertIsNone(jobs.claim(self.pool))
        shown = jobs.latest(self.app, self.t)
        self.assertEqual(shown["status"], "stopped")
        self.assertRegex(shown["error"], pattern)

    def test_permission_edited_while_waiting(self):
        self.start()
        self.grant()
        self.not_started("permission was changed")

    def test_expired_while_waiting(self):
        self.grant(expires="2027-01-04")
        self.start(now=NOW)
        self.assertIsNone(jobs.claim(self.pool, now=NOW + dt.timedelta(days=1)))
        self.assertIn("expired", jobs.latest(self.app, self.t)["error"])

    def test_proof_gone_while_waiting(self):
        self.start()
        targets.withdraw(self.owner, self.t, "acme-corp.com")
        self.not_started("no proof")

    def test_limit_lowered_while_waiting(self):
        self.start("standard")
        self.owner.execute("UPDATE tenants SET max_intensity='passive' WHERE id=%s", (self.t,))
        self.not_started("only allows 'passive'")

    def test_person_removed_disabled_or_demoted_while_waiting(self):
        for change in ("DELETE FROM memberships WHERE user_id=%s", "UPDATE users SET disabled_at=now() WHERE id=%s",
                       "UPDATE memberships SET role='analyst' WHERE user_id=%s"):
            with self.subTest(change):
                self.person["admin"] = self.member("admin")
                self.start()
                self.owner.execute(change, (self.person["admin"][1],))
                self.not_started("no longer a member|role admin")

    def test_membership_elsewhere_does_not_count(self):
        self.person["admin"] = self.member("owner", support.new_tenant("job"))
        self.start()
        self.not_started("no longer a member")

    def test_stopped_while_waiting(self):
        self.start()
        targets.stop(self.app, self.t, None, *self.person["analyst"])
        self.not_started("Stopped by")
        targets.resume(self.app, self.t, None, *self.person["admin"])
        self.assertIsNone(jobs.claim(self.pool))  # resuming doesn't bring it back

    def test_platform_stop_holds_the_queue(self):
        self.start()
        self.owner.execute("INSERT INTO platform_stop(actor) VALUES('operator')")
        self.assertIsNone(jobs.claim(self.pool))
        self.owner.execute("DELETE FROM platform_stop")
        self.assertIsNotNone(jobs.claim(self.pool))

    def test_refused_job_does_not_block_the_next(self):
        self.start()
        self.grant()
        self.target("shop")
        self.start(target="shop")
        self.assertEqual(jobs.claim(self.pool)["target"], "shop")

    def test_tenants_take_turns(self):
        for n in range(12):
            self.target(f"t{n}")
            self.start(target=f"t{n}")
        other = support.new_tenant("job")
        theirs, person = self.connect(other), self.member("admin", other)
        targets.create(theirs, other, "web", "", "owned", *person)
        asked = targets.ask_proof(theirs, other, "other-corp.com")
        targets.check_proof(theirs, other, "other-corp.com", lambda record: [asked["token"]])
        targets.grant(theirs, other, "web", {"authorization": {"granted_by": "Kim", "expires": "2099-01-01"},
                                             "targets": ["other-corp.com"]}, *person)
        jobs.start(theirs, other, "web", "scan", "passive", None, None, *person, "admin")
        order = []
        while job := jobs.claim(self.pool):
            order.append(job["tenant"])
            with db.scope(self.pool, tenant=job["tenant"]) as conn:
                jobs.finish(conn, job["tenant"], job["id"], job["attempt"], "done")
        self.assertEqual(len(order), 13)
        self.assertIn(other, order[:2])

    def test_hours_that_a_clock_change_skips(self):
        self.start()
        self.owner.execute("UPDATE scan_grants SET body=body || %s::jsonb WHERE tenant=%s",
                           (json.dumps({"limits": SKIPPED}), self.t))
        self.assertIsNone(jobs.claim(self.pool, now=BEFORE_SKIPPED))
        self.assertIn("may only be scanned", jobs.latest(self.app, self.t)["error"])

    def test_a_job_that_breaks_ends_and_the_next_one_runs(self):
        def bad_sql(conn, *args):
            conn.execute("SELECT 1/0")

        self.target("shop")
        for name, error in (("_still_allowed", RuntimeError("secret detail")), ("_still_allowed", KeyError("detail")),
                            ("_still_allowed", bad_sql), ("_work", ValueError("detail")), ("_work", bad_sql)):
            with self.subTest(name=name, error=error):
                first = self.start()
                self.start(target="shop")
                real, calls = getattr(jobs, name), []

                def once(*args, **options):
                    calls.append(1)
                    if len(calls) > 1:
                        return real(*args, **options)
                    if callable(error):
                        return error(*args)
                    raise error

                with mock.patch.object(jobs, name, once), self.assertLogs("easm.jobs", "ERROR"):
                    job = jobs.claim(self.pool)
                self.assertEqual(job["target"], "shop")
                shown = self.shown(first)
                self.assertEqual((shown["status"], shown["error"]), ("failed", jobs.BROKEN))
                self.assertIsNotNone(shown["ended"])
                self.finish(job, "done")

    def test_each_job_goes_to_one_worker(self):
        for n in range(4):
            self.target(f"t{n}")
            self.start(target=f"t{n}")
        got, barrier = [], threading.Barrier(4)

        def go():
            barrier.wait()
            while job := jobs.claim(self.pool):
                got.append(job["id"])

        threads = [threading.Thread(target=go) for _ in range(4)]
        [thread.start() for thread in threads]
        [thread.join(30) for thread in threads]
        self.assertEqual((len(got), len(set(got))), (4, 4))

    def test_stop_racing_with_claim(self):
        """Whoever wins, nothing goes on after the stop."""
        for _ in range(8):
            started, results = self.start(), []
            barrier, conn = threading.Barrier(2), self.connect()

            def claim():
                barrier.wait()
                results.append(jobs.claim(self.pool))

            def stop():
                barrier.wait()
                targets.stop(conn, self.t, "web", *self.person["analyst"])

            threads = [threading.Thread(target=claim), threading.Thread(target=stop)]
            [thread.start() for thread in threads]
            [thread.join(30) for thread in threads]
            if results[0]:
                self.assertEqual(self.beat(results[0]), "stop")
                self.finish(results[0], "failed", "BBOT ended")
            shown = self.shown(started)
            self.assertEqual(shown["status"], "stopped")
            self.assertIn("Stopped by", shown["error"])
            targets.resume(self.app, self.t, "web", *self.person["admin"])


class Running(Case):
    def setUp(self):
        super().setUp()
        self.grant(limits={"hours": "08:00-20:00"})
        self.start("standard", now=NOW)
        self.job = jobs.claim(self.pool, now=NOW)
        self.assertEqual(self.beat(self.job, now=NOW), "go")

    def ends(self, pattern, now=NOW):
        self.assertEqual(self.beat(self.job, now=now), "stop")
        shown = self.shown(self.job)
        self.assertEqual((shown["status"], shown["last"]), ("running", "Stopping"))
        with self.assertRaisesRegex(KitError, "being scanned|stopped|proof|no permission"):  # not before it really ended
            self.start(now=NOW)
        self.assertEqual(self.beat(self.job, now=NOW), "stop")  # also when the reason goes away
        self.assertTrue(self.finish(self.job, "failed", "BBOT exit code 1"))
        shown = self.shown(self.job)
        self.assertEqual(shown["status"], "stopped")
        self.assertRegex(shown["error"], pattern)

    def test_permission_replaced(self):
        self.grant(limits={"hours": "08:00-20:00"})
        self.ends("permission was changed")

    def test_permission_expired(self):
        self.owner.execute("UPDATE scan_grants SET body=jsonb_set(body,'{authorization,expires}','\"2027-01-04\"')")
        self.ends("expired", NOW + dt.timedelta(days=1))

    def test_hours_over(self):
        self.ends("may only be scanned", NOW.replace(hour=20))

    def test_proof_lapsed(self):
        targets.withdraw(self.owner, self.t, "acme-corp.com")
        self.ends("no proof")

    def test_stopped(self):
        targets.stop(self.app, self.t, "web", *self.person["analyst"])
        self.ends("Stopped by")

    def test_platform_stopped(self):
        self.owner.execute("INSERT INTO platform_stop(actor) VALUES('operator')")
        self.ends("operator has stopped")

    def test_person_removed(self):
        self.owner.execute("DELETE FROM memberships WHERE user_id=%s", (self.person["admin"][1],))
        self.ends("no longer a member")

    def test_person_disabled(self):
        self.owner.execute("UPDATE users SET disabled_at=now() WHERE id=%s", (self.person["admin"][1],))
        self.ends("no longer a member")

    def test_person_demoted(self):
        self.owner.execute("UPDATE memberships SET role='analyst' WHERE user_id=%s", (self.person["admin"][1],))
        self.ends("role admin")

    def test_owner_of_a_loud_scan_demoted(self):
        self.finish(self.job, "done")
        self.loud()
        self.start("full", "owner", confirmed="web")
        self.job = jobs.claim(self.pool)
        self.assertEqual(self.beat(self.job), "go")
        self.owner.execute("UPDATE memberships SET role='admin' WHERE user_id=%s", (self.person["owner"][1],))
        self.assertEqual(self.beat(self.job), "stop")
        self.assertIn("role owner", self.shown(self.job)["error"])

    def test_job_of_a_schedule_follows_who_made_it(self):
        self.finish(self.job, "done")
        jobs.schedule(self.app, self.t, "web", "passive", 24, *self.person["admin"], "admin", NOW)
        with db.scope(self.pool, tenant=self.t) as conn:
            jobs.run_schedule(conn, self.t, "web", NOW)
        self.job = jobs.claim(self.pool, now=NOW)
        self.owner.execute("DELETE FROM memberships WHERE user_id=%s", (self.person["admin"][1],))
        self.ends("no longer a member")

    def test_job_of_nobody_goes_on(self):
        self.owner.execute("UPDATE scan_jobs SET actor_id=NULL WHERE tenant=%s", (self.t,))
        self.assertEqual(self.beat(self.job, now=NOW), "go")

    def test_cancelled(self):
        jobs.cancel(self.app, self.t, self.job["id"], *self.person["analyst"])
        self.ends("Stopped by")

    def test_archived(self):
        targets.archive(self.app, self.t, "web", *self.person["admin"])
        self.assertEqual(self.beat(self.job, now=NOW), "stop")

    def test_cancelled_too_late(self):
        jobs.cancel(self.app, self.t, self.job["id"], *self.person["analyst"])
        self.finish(self.job, "done", None, "web.standard.20270104-120000")
        self.assertEqual((self.shown(self.job)["status"], self.shown(self.job)["error"]), ("done", None))

    def test_lost_worker(self):
        self.owner.execute("UPDATE scan_jobs SET lease_until=now()-interval '1 second' WHERE id=%s", (self.job["id"],))
        self.assertIsNone(jobs.claim(self.pool))  # not started again by itself
        self.assertEqual(self.shown(self.job)["status"], "failed")
        self.start(now=NOW)
        self.assertEqual(self.beat(self.job, now=NOW), "stop")
        self.assertFalse(self.finish(self.job, "done"))

    def test_wrong_attempt(self):
        self.assertEqual(self.beat(self.job, now=NOW, attempt=str(uuid.uuid4())), "stop")
        self.assertIsNone(self.shown(self.job)["error"])
        self.assertEqual(self.beat(self.job, now=NOW), "go")


class Schedules(Case):
    def schedule(self, profile="passive", hours=24, now=NOW, role="admin"):
        return jobs.schedule(self.app, self.t, "web", profile, hours, *self.person[role], role, now)

    def due(self, now=NOW):
        with db.scope(self.pool, tenant=self.t) as conn:
            return jobs.run_schedule(conn, self.t, "web", now)

    def next_at(self):
        return jobs.schedules(self.app, self.t)[0]["next_at"]

    def test_refused(self):
        self.loud()
        for profile, hours in (("full", 24), ("lab", 24), (None, 24), ("passive", 5), ("passive", 2161),
                               ("passive", "24"), ("passive", True), ("passive", 24.0)):
            with self.subTest((profile, hours)), self.assertRaises(KitError):
                self.schedule(profile, hours)
        with self.assertRaisesRegex(KitError, "role admin"):
            self.schedule(role="analyst")
        self.assertEqual(jobs.schedules(self.app, self.t), [])

    def test_no_deadlock_with_someone_who_changes_the_target(self):
        """Archiving locks the tenant's queue and then the schedule, so a due schedule must do the same."""
        self.schedule()
        results = []

        def run():
            try:
                results.append(self.due())
            except Exception as exc:
                results.append(exc)

        thread = threading.Thread(target=run)
        with self.app.transaction():
            targets.lock(self.app, self.t)
            thread.start()
            for _ in range(200):
                if self.owner.execute("SELECT 1 FROM pg_locks l JOIN pg_database d ON d.oid=l.database WHERE "
                                      "d.datname=current_database() AND l.locktype='advisory' AND NOT l.granted").fetchone():
                    break
                time.sleep(0.02)
            else:
                self.fail("the worker did not wait")
            targets.archive(self.app, self.t, "web", *self.person["admin"])
        thread.join(30)
        self.assertEqual(results, [None])

    def test_runs_and_moves_on(self):
        self.schedule()
        self.assertIsNone(self.due(NOW - dt.timedelta(hours=1)))
        self.assertEqual(self.due()["profile"], "passive")
        self.assertEqual(self.next_at(), NOW + dt.timedelta(hours=24))
        self.assertIsNone(self.due())
        self.owner.execute("UPDATE scan_jobs SET status='done' WHERE tenant=%s", (self.t,))
        self.assertIsNotNone(self.due(NOW + dt.timedelta(hours=100)))  # missed ones aren't caught up
        self.assertEqual(self.next_at(), NOW + dt.timedelta(hours=120))

    def test_person_removed_since(self):
        self.schedule()
        self.owner.execute("DELETE FROM memberships WHERE user_id=%s", (self.person["admin"][1],))
        self.assertIsNone(self.due())
        shown = jobs.latest(self.app, self.t)
        self.assertEqual(shown["status"], "failed")
        self.assertIn("no longer a member", shown["error"])
        self.assertIsNone(jobs.claim(self.pool))

    def test_person_demoted_since(self):
        self.schedule()
        self.owner.execute("UPDATE memberships SET role='analyst' WHERE user_id=%s", (self.person["admin"][1],))
        self.assertIsNone(self.due())
        self.assertIn("role admin", jobs.latest(self.app, self.t)["error"])

    def test_loud_profile_in_the_table(self):
        self.loud()
        self.schedule()
        self.owner.execute("UPDATE schedules SET profile='full' WHERE tenant=%s", (self.t,))
        self.assertIsNone(self.due())
        self.assertEqual(self.count("status='queued'"), 0)

    def test_waits_for_the_hours(self):
        self.grant(limits={"hours": "22:00-06:00"})
        self.schedule()
        self.assertIsNone(self.due())
        self.assertEqual(self.next_at(), NOW.replace(hour=22))
        self.assertEqual(self.count(), 0)
        self.assertIsNotNone(self.due(NOW.replace(hour=22)))

    def test_waits_for_hours_that_a_clock_change_skips(self):
        self.grant(limits=SKIPPED)
        self.schedule(hours=2160, now=BEFORE_SKIPPED)
        self.assertIsNone(self.due(BEFORE_SKIPPED))
        self.assertEqual(self.next_at(), dt.datetime(2027, 4, 4, tzinfo=dt.timezone.utc))
        self.owner.execute("UPDATE schedules SET next_at=%s WHERE tenant=%s", (BEFORE_SKIPPED, self.t))
        with mock.patch("easm.recon.limits.Limits.next_change", return_value=None):
            self.assertIsNone(self.due(BEFORE_SKIPPED))
        self.assertEqual(self.next_at(), BEFORE_SKIPPED + dt.timedelta(hours=2160))

    def test_moves_on_when_something_breaks(self):
        def bad_sql(conn, *args):
            conn.execute("SELECT 1/0")

        for name in ("start", "_role"):
            for error in (RuntimeError("hidden"), KeyError("hidden"), bad_sql):
                with self.subTest(name=name, error=error):
                    self.schedule()
                    before = self.count("status='failed'")
                    with mock.patch.object(jobs, name, side_effect=error), self.assertLogs("easm.jobs", "ERROR"):
                        self.assertIsNone(self.due())
                    self.assertEqual(self.next_at(), NOW + dt.timedelta(hours=24))
                    self.assertEqual(self.count("status='failed'"), before + 1)
                    shown = jobs.latest(self.app, self.t)
                    self.assertIn("did not start", shown["error"])
                    self.assertRegex(shown["error"], "something went wrong")
                    self.assertNotIn("hidden", shown["error"])

    def test_failure_without_a_permission_is_in_the_audit_log(self):
        self.schedule()
        self.owner.execute("DELETE FROM scan_grants WHERE tenant=%s", (self.t,))
        self.assertIsNone(self.due())
        self.assertEqual(self.next_at(), NOW + dt.timedelta(hours=24))
        found = self.owner.execute("SELECT detail->>'error' FROM audit_log WHERE tenant=%s "
                                   "AND action='schedule_failed'", (self.t,)).fetchall()
        self.assertEqual(len(found), 1)
        self.assertIn("no permission", found[0][0])

    def test_full_queue_only_delays_it(self):
        self.schedule()
        with mock.patch.object(jobs, "MOST_QUEUED", 0):
            self.assertIsNone(self.due())
        self.assertEqual(self.count(), 0)
        self.assertEqual(self.next_at(), NOW + dt.timedelta(hours=1))

    def test_two_workers(self):
        self.schedule()
        with ConcurrentCalls(self.due) as results:
            pass
        self.assertEqual(sum(r is not None for r in results), 1)
        self.assertEqual(self.count(), 1)

    def test_change_and_remove(self):
        self.schedule()
        self.schedule("standard", 48)
        self.assertEqual([(s["profile"], s["every_hours"]) for s in jobs.schedules(self.app, self.t)], [("standard", 48)])
        jobs.unschedule(self.app, self.t, "web", *self.person["admin"])
        self.assertIsNone(self.due())

    def test_archiving_removes_it(self):
        self.schedule()
        targets.archive(self.app, self.t, "web", *self.person["admin"])
        self.assertEqual(jobs.schedules(self.app, self.t), [])


class ConcurrentCalls:
    """Call something from three threads at the same moment and collect the results."""

    def __init__(self, call):
        self.call, self.results, self.barrier = call, [], threading.Barrier(3)

    def _go(self):
        self.barrier.wait()
        self.results.append(self.call())

    def __enter__(self):
        self.threads = [threading.Thread(target=self._go) for _ in range(3)]
        [thread.start() for thread in self.threads]
        return self.results

    def __exit__(self, *_):
        [thread.join(30) for thread in self.threads]


if __name__ == "__main__":
    unittest.main()
