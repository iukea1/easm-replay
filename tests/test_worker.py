"""The worker against a scanner that lies, breaks or never ends. No BBOT, no network: a stand-in writes the box."""
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock

import support
from easm import db, jobs, runs, targets, worker
from easm.evidence import LocalEvidence
from easm.recon import KitError
from easm.scan import runner, spool

JPEG = b"\xff\xd8\xff\xe0 picture"
LOG = "2026-11-01 00:00:01,000 [INFO] bbot.scanner scanner.py:300 Starting scan\n"
SITE = "http://www.acme-corp.com/.git/config"


def event(kind, data, **more):
    key = "data" if isinstance(data, str) else "data_json"
    return {"type": kind, key: data, "timestamp": 1793491200.5, "scan": "SCAN:x", "scope_distance": 0, "module": "http",
            "scope_description": "in-scope", "tags": ["in-scope"], "uuid": f"{kind}:{uuid.uuid4()}", **more}


def status(text):
    return event("SCAN", {"status": text, "preset": {"modules": ["http", "git"]}}, tags=[])


HOST = event("DNS_NAME", "www.acme-corp.com", host="www.acme-corp.com", resolved_hosts=["192.0.2.1"])
GIT = event("FINDING", {"name": "Exposed .git config", "url": SITE, "severity": "MEDIUM", "description": "x"},
            host="www.acme-corp.com", port=80, module="git")
EVENTS = [status("RUNNING"), HOST, GIT, status("FINISHED")]


def results(box, name, events=EVENTS, **files):
    """What an honest scanner leaves."""
    folder = box / spool.OUT / name
    folder.mkdir(parents=True)
    (folder / "output.json").write_text("".join(json.dumps(e) + "\n" for e in events))
    (folder / "kit.json").write_text(json.dumps({"modules": ["http", "git"], "failed": {}, "findings": []}))
    (folder / "console.log").write_text("[INFO] fine\n")
    (folder / "scan.log").write_text(LOG)
    for path, body in files.items():
        (folder / path).write_text(body)
    return folder


def honest(box, order):
    (box / spool.PROGRESS).write_text(json.dumps({"line": "[DNS_NAME]  \twww.acme-corp.com\tcrt"}) + "\n")
    results(box, order["name"])
    runner.answer(box.parent, "done")


class Lines(unittest.TestCase):
    def test_what_the_page_shows(self):
        for line, found in [
            ("[URL]  \t[200] http://lab.test/ - [Home]\thttp", ("URL", "http://lab.test/")),
            ("[FINDING]  \tSeverity: [HIGH] Confidence: [HIGH] Open door\tgit", ("FINDING", "Open door")),
            ("[OPEN_TCP_PORT]  \tlab.test:80\tx", ("OPEN_TCP_PORT", "lab.test:80")),
            ("[INFO] hello", None),
        ]:
            with self.subTest(line):
                got = worker.found_in(line)
                self.assertEqual(got and (got["type"], got["value"]), found)

    def test_hostile_progress(self):
        with tempfile.TemporaryDirectory() as tmp:
            box = Path(tmp)
            good = json.dumps({"line": "[DNS_NAME]  \ta.test\tx"}).encode() + b"\n"
            bad = b"[" * 50000 + b"\n{}\n[]\nnull\n\xff\n"
            (box / spool.PROGRESS).write_bytes(bad + good + good + b'{"line": "[DNS')
            progress = worker.Progress(box)
            self.assertEqual(progress.read()["found"]["hosts"], 1)  # the same thing counts once
            with (box / spool.PROGRESS).open("ab") as log:
                log.write(b'_NAME]  \\tb.test\\tx"}\n')
            self.assertEqual(progress.read()["found"]["hosts"], 2)
            (box / spool.PROGRESS).write_bytes(b"x" * (worker.READ * 3))
            again = worker.Progress(box)
            for _ in range(4):
                again.read()
            self.assertEqual(again.at, worker.READ * 3)  # an endless line can't hold it up


@support.needs_postgres
class Case(unittest.TestCase):
    def setUp(self):
        import psycopg

        self.dsn = support.database()
        self.owner = psycopg.connect(self.dsn["admin"], autocommit=True, options="-c search_path=easm,public")
        self.addCleanup(self.owner.close)
        self.owner.execute("UPDATE scan_jobs SET status='done' WHERE status IN ('queued','running')")
        self.owner.execute("UPDATE schedules SET next_at='2999-01-01'")
        self.t = support.new_tenant("work")
        self.app = db.connect(self.dsn["app"], self.t)
        self.addCleanup(self.app.close)
        email = f"{uuid.uuid4().hex}@example.test"
        user = self.owner.execute("INSERT INTO users(email,password_hash) VALUES(%s,'x') RETURNING id",
                                  (email,)).fetchone()[0]
        self.owner.execute("INSERT INTO memberships VALUES(%s,%s,'owner')", (self.t, user))
        self.person = (email, user)
        targets.create(self.app, self.t, "web", "", "owned", *self.person)
        targets.approve(self.owner, self.t, "acme-corp.com")
        self.permission = {"authorization": {"granted_by": "Sam", "expires": "2099-01-01"},
                           "targets": ["acme-corp.com"]}
        targets.grant(self.app, self.t, "web", self.permission, *self.person)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name) / "spool"
        self.root.mkdir()
        self.evidence = Path(folder.name) / "evidence"
        self.worker = worker.Worker(self.dsn["worker"], LocalEvidence(self.evidence), self.root)
        self.pool = db.pool(self.dsn["worker"], min_size=1, max_size=2)
        self.pool.open()
        self.addCleanup(self.pool.close)
        for name, value in (("BEAT", 0.05), ("MEASURE", 0.2), ("GRACE", 1)):
            patch = mock.patch.object(worker, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def queue(self, profile="passive", kind="scan", issue=None, confirmed=None):
        return jobs.start(self.app, self.t, "web", kind, profile, issue, confirmed, *self.person, "owner")

    def scanner(self, behave):
        """A scanner that takes one job. Returns the thread and the list that will hold its order."""
        orders = []

        def serve():
            until = time.monotonic() + 10
            while time.monotonic() < until:
                if box := runner.claim(self.root):
                    orders.append(json.loads((box.parent / spool.CLAIMED).read_text()))
                    (box.parent / spool.PULSE).touch()
                    return behave(box, orders[0])
                time.sleep(0.02)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        return thread, orders

    def work(self, behave=honest, **options):
        """Queue a job, run it against this scanner, and return (job as shown, order)."""
        job = self.queue(**options)
        thread, orders = self.scanner(behave)
        self.worker.work(jobs.claim(self.pool))
        thread.join(5)
        return jobs.get(self.app, self.t, job["id"]), orders and orders[0]

    def nothing_kept(self):
        for table in ("scan_runs", "evidence_objects", "run_snapshots", "projections"):
            found = self.owner.execute(f"SELECT count(*) FROM {table} WHERE tenant=%s", (self.t,)).fetchone()[0]
            self.assertEqual(found, 0, table)
        self.assertEqual([p.name for p in self.root.iterdir()], [])

    def failed(self, behave, error, **options):
        job, _ = self.work(behave, **options)
        self.assertEqual(job["status"], "failed", job)
        self.assertRegex(job["error"], error)
        self.nothing_kept()
        return job


class Honest(Case):
    def test_a_scan_ends_in_the_inventory(self):
        from easm import state

        job, order = self.work()
        self.assertEqual((job["status"], job["error"], job["found"]["hosts"]), ("done", None, 1))
        self.assertRegex(job["run"], r"^web\.passive\.\d{8}-\d{6}$")
        self.assertEqual([p.name for p in self.root.iterdir()], [])
        found = state.state(self.app, self.worker.store, self.t, "web")
        self.assertEqual([i["name"] for i in found["issues"]], ["Exposed .git config"])
        manifest = self.owner.execute("SELECT manifest FROM scan_runs WHERE tenant=%s", (self.t,)).fetchone()[0]
        self.assertEqual((manifest["job"], manifest["profile"], manifest["actor"]),
                         (job["id"], "passive", self.person[0]))
        self.assertEqual((order["target"], order["interactive"], order["lab"]), ("web", False, False))
        self.assertNotIn(self.t, json.dumps(order))  # the scanner never learns whose job it is

    def test_the_fix_of_an_issue(self):
        from easm import state

        self.work()
        issue = state.state(self.app, self.worker.store, self.t, "web")["issues"][0]
        asked = []

        def check(box, order):
            asked.append(order)
            results(box, order["name"], [status("RUNNING"), HOST, status("FINISHED")])
            runner.answer(box.parent, "done", None, {"result": "gone", "detail": "x" * 9999 + "\0"})

        time.sleep(1)  # names of runs have seconds
        job, order = self.work(check, kind="verify", issue=issue["id"])
        self.assertEqual(job["status"], "done", job)
        self.assertEqual((order["kind"], order["issue"]["id"], order["seeds"]), ("verify", issue["id"], []))
        self.assertRegex(order["name"], r"^web\.verify-passive\.")
        self.assertEqual(state.state(self.app, self.worker.store, self.t, "web")["issues"][0]["status"], "fixed")

        for answer in (None, {"result": "fixed", "detail": ""}):
            with self.subTest(answer):
                job, _ = self.work(lambda box, order: runner.answer(box.parent, "done", None, answer), kind="verify",
                                   issue=issue["id"])
                self.assertEqual(job["status"], "failed")
        self.assertEqual(len(runs.checks(self.app, self.t, "web")), 1)

    def test_the_limit_of_today_reaches_the_scanner(self):
        self.owner.execute("UPDATE tenants SET max_intensity='passive' WHERE id=%s", (self.t,))
        _, order = self.work()
        self.assertEqual(order["scope"]["authorization"]["max_intensity"], "passive")

    def test_the_scanner_is_told_which_networks_were_approved(self):
        self.assertEqual(self.work()[1]["networks"], [])  # a proven domain says nothing about addresses
        targets.approve(self.owner, self.t, "203.0.113.0/24")
        time.sleep(1)  # names of runs have seconds
        self.assertEqual(self.work()[1]["networks"], ["203.0.113.0/24"])

    def test_api_keys_go_to_the_scanner_and_no_further(self):
        from easm import integrations

        secret = "s3cret-key-of-this-customer"

        def leak(box, order):
            results(box, order["name"], [status("RUNNING"), {**HOST, "tags": [secret]}, status("FINISHED")],
                    **{"error.log": f"asked with {secret}\n", "preset.yml": f"key: {secret}\n"})
            runner.answer(box.parent, "done")

        with mock.patch.object(integrations, "load", lambda *_: {"shodan_dns": {"api_key": secret}}):
            job, order = self.work(leak)
        self.assertEqual(job["status"], "done", job)
        self.assertEqual(order["keys"], {"shodan_dns": {"api_key": secret}})
        import gzip

        for path in filter(Path.is_file, self.evidence.rglob("*")):
            data = path.read_bytes()
            self.assertNotIn(secret.encode(), gzip.decompress(data) if path.suffix == ".gz" else data, path.name)


    def test_a_scan_right_after_a_check_counts_as_later(self):
        """Both carry whole seconds. In the same one, the proof would win, and what is back would stay fixed."""
        from easm import state

        def issues():
            return state.state(self.app, self.worker.store, self.t, "web")["issues"]

        self.work()
        time.sleep(1 - time.time() % 1)  # the first scan has its second to itself

        def check(box, order):
            results(box, order["name"], [status("RUNNING"), HOST, status("FINISHED")])
            runner.answer(box.parent, "done", None, {"result": "gone", "detail": "404"})

        job, _ = self.work(check, kind="verify", issue=issues()[0]["id"])
        self.assertEqual(job["status"], "done", job)
        self.assertEqual([issue["status"] for issue in issues()], ["fixed"])
        self.work()
        self.assertEqual([(issue["status"], issue["returned"]) for issue in issues()], [("open", 1)])


class Hostile(Case):
    def test_links(self):
        private = self.root.parent / "private"
        private.mkdir()
        (private / "output.json").write_text("the platform's own file")
        (private / "secret.jpg").write_bytes(JPEG)

        def folder(box, order):
            (box / spool.OUT).symlink_to(private)

        def run(box, order):
            (box / spool.OUT).mkdir()
            (box / spool.OUT / order["name"]).symlink_to(private)

        def one_file(box, order):
            file = results(box, order["name"]) / "scan.log"
            file.unlink()
            file.symlink_to(private / "output.json")

        def pictures(box, order):
            (results(box, order["name"]) / "gowitness").symlink_to(private)

        def one_picture(box, order):
            shots = results(box, order["name"]) / "gowitness/screenshots"
            shots.mkdir(parents=True)
            (shots / "a.jpg").symlink_to(private / "secret.jpg")

        def pipe(box, order):
            file = results(box, order["name"]) / "scan.log"
            file.unlink()
            os.mkfifo(file)

        for trick in (folder, run, one_file, pictures, one_picture, pipe):
            with self.subTest(trick.__name__):
                self.failed(lambda box, order: (trick(box, order), runner.answer(box.parent, "done")), "do not count")
        self.assertTrue((private / "output.json").exists())

    def test_a_linked_answer(self):
        (self.root.parent / "answer").write_text('{"status": "done"}')
        self.failed(lambda box, order: (box.parent / spool.RESULT).symlink_to(self.root.parent / "answer"), "do not count")

    def test_answers_that_are_none(self):
        for text in ("", "[]", "null", '"done"', '{"status": "fine"}', '{"status": "done", "check": 5}', "[" * 100000,
                     '{"status": "done", "error": "' + "x" * spool.MAX_SMALL + '"}'):
            with self.subTest(text[:40]):
                self.failed(lambda box, order: (box.parent / spool.RESULT).write_text(text), "do not count")

    def test_the_run_of_somebody_else(self):
        """Neither the answer nor a folder decides where results go: the worker does."""
        victim = support.new_tenant("victim")

        def other(box, order):
            results(box, "other.passive.20260101-000000")
            (box.parent / spool.RESULT).write_text(json.dumps(
                {"status": "done", "run": "other.passive.20260101-000000", "tenant": victim, "target": "other"}))

        self.failed(other, "do not count")

        def both(box, order):
            results(box, order["name"])
            other(box, order)

        job, order = self.work(both)
        self.assertEqual((job["status"], job["run"]), ("done", order["name"]))
        rows = self.owner.execute("SELECT DISTINCT tenant, run FROM evidence_objects WHERE tenant IN (%s,%s)",
                                  (self.t, victim)).fetchall()
        self.assertEqual(rows, [(self.t, order["name"])])

    def test_missing_results(self):
        self.failed(lambda box, order: runner.answer(box.parent, "done"), "do not count")
        self.failed(lambda box, order: ((results(box, order["name"]) / "kit.json").unlink(),
                                        runner.answer(box.parent, "done")), "do not count")

    def test_giant_files(self):
        def huge(box, order):
            with (results(box, order["name"]) / "output.json").open("r+b") as out:
                out.truncate(4 * 2**40)  # it takes no room on the disk, but would when copied
            runner.answer(box.parent, "done")

        with mock.patch.object(spool, "MAX_FILE", 2**20):
            self.failed(huge, "do not count")

    def test_a_scan_that_fills_the_disk_is_ended(self):
        ended = []

        def fill(box, order):
            (box / "junk").write_bytes(b"x" * 2**20)
            while not spool.stopped(box.parent):
                time.sleep(0.02)
            ended.append((box.parent / spool.STOP).read_text())
            runner.answer(box.parent, "stopped", "x")

        with mock.patch.object(worker, "MAX_SPOOL", 2**19):
            self.failed(fill, "more data than allowed")
        self.assertEqual(ended, ["The scan wrote more data than allowed."])

    def test_more_events_than_the_database_can_take(self):
        def many(box, order):
            results(box, order["name"], [status("RUNNING"), *[HOST] * 50, status("FINISHED")])
            runner.answer(box.parent, "done")

        with mock.patch.object(runs, "MAX_RECORDS", 20), self.assertLogs("easm.worker", "ERROR"):
            self.failed(many, "does not count")

    def test_what_the_scan_writes_about_itself_is_no_answer(self):
        """Only the scanner's first process can write next to the box, and it does so when all else is dead."""
        def early(box, order):
            results(box, order["name"])
            (box / spool.RESULT).write_text('{"status": "done"}')
            (box / spool.PULSE).touch()

        with mock.patch.object(worker, "SILENT", 0.5):
            self.failed(early, "stopped answering")

    def test_the_lock_can_be_held_by_the_worker_only(self):
        self.worker._alone().close()
        self.assertEqual((self.root / ".worker.lock").stat().st_mode & 0o777, 0o600)
        (self.root / ".worker.lock").unlink()

    def test_a_scan_that_never_ends(self):
        with mock.patch.object(worker, "LONGEST", 0.5):
            self.failed(lambda box, order: None, "longer than")

    def test_a_scanner_that_is_gone(self):
        with mock.patch.object(worker, "SILENT", 0.5):
            self.failed(lambda box, order: None, "stopped answering")
        self.queue()
        with mock.patch.object(worker, "PICKUP", 0.2):
            self.worker.work(jobs.claim(self.pool))
        self.assertRegex(jobs.latest(self.app, self.t)["error"], "No scanner took the job")
        self.nothing_kept()

    def test_a_scanner_that_dies_midway(self):
        """Docker starts it again. The new one finds the job half done and says so."""
        def die(box, order):
            results(box, order["name"])
            self.assertIsNone(runner.claim(self.root))

        self.failed(die, "restarted during the scan")

    def test_a_scan_that_failed_says_why_without_secrets(self):
        self.failed(lambda box, order: runner.answer(box.parent, "failed", "no\x1b[2J Raw result: [AKIAABCDEFGHIJKLMNOP]"),
                    r"^no \[2J Raw result: \[AKI…OP\]$")


class Ends(Case):
    def test_a_stop_reaches_the_scanner_within_seconds(self):
        moments = {}

        def endless(box, order):
            targets.stop(self.app, self.t, "web", *self.person)
            moments["asked"] = time.monotonic()
            while not spool.stopped(box.parent):
                time.sleep(0.02)
            moments["heard"] = time.monotonic()
            results(box, order["name"])
            runner.answer(box.parent, "done")  # it claims to have finished anyway

        job, _ = self.work(endless)
        self.assertEqual((job["status"], job["error"]), ("stopped", f"Stopped by {self.person[0]}."))
        self.assertLess(moments["heard"] - moments["asked"], 3)
        self.nothing_kept()

    def test_a_change_while_the_order_is_prepared(self):
        """Between `claim` and the scanner: the scanner must never see the job."""
        def stop():
            targets.stop(self.app, self.t, "web", *self.person)

        def change():
            targets.resume(self.app, self.t, "web", *self.person)
            targets.grant(self.app, self.t, "web", self.permission, *self.person)

        prepare = self.worker._order
        for happens, error in ((stop, "Stopped by"), (change, "permission was changed")):
            if happens is change:
                targets.resume(self.app, self.t, "web", *self.person)
            with self.subTest(happens.__name__), mock.patch.object(spool, "put") as put, mock.patch.object(
                    self.worker, "_order", side_effect=lambda *args: (prepare(*args), happens())[0]):
                job = self.queue()
                self.worker.work(jobs.claim(self.pool))
                put.assert_not_called()
                shown = jobs.get(self.app, self.t, job["id"])
                self.assertEqual(shown["status"], "stopped")
                self.assertIn(error, shown["error"])
        self.nothing_kept()

    def test_progress_keeps_how_loud_the_job_is(self):
        """jobs.start notes it, and without the note a job counts as the loudest."""
        job, _ = self.work()
        self.assertEqual(self.owner.execute("SELECT progress->>'intensity' FROM scan_jobs WHERE id=%s",
                                            (job["id"],)).fetchone()[0], "passive")

    def test_a_new_permission_ends_the_scan(self):
        def endless(box, order):
            targets.grant(self.app, self.t, "web", self.permission, *self.person)
            while not spool.stopped(box.parent):
                time.sleep(0.02)
            runner.answer(box.parent, "stopped", "x")

        job, _ = self.work(endless)
        self.assertEqual(job["status"], "stopped")
        self.assertIn("permission was changed", job["error"])
        self.nothing_kept()

    def test_a_scanner_that_ignores_the_stop(self):
        started = time.monotonic()
        job, _ = self.work(lambda box, order: targets.stop(self.app, self.t, None, *self.person))
        self.assertEqual(job["status"], "stopped")
        self.assertLess(time.monotonic() - started, 5)
        self.nothing_kept()

    def test_a_worker_that_crashes(self):
        """kill -9 while a scan runs: the job fails when its lease ends, and nothing is half there."""
        job = self.queue()
        env = {**os.environ, "EASM_WORKER_DATABASE_URL": self.dsn["worker"], "EASM_SPOOL": str(self.root),
               "EASM_EVIDENCE": str(self.evidence), "PYTHONPATH": str(Path(worker.__file__).parents[1])}
        self.owner.execute("INSERT INTO public_lists VALUES('intel','{}'),('ranges','{}'),('companies','{}') "
                           "ON CONFLICT (name) DO UPDATE SET updated_at=now()")  # or it would download them
        crashed = subprocess.Popen([sys.executable, "-m", "easm.worker"], env=env, stderr=subprocess.DEVNULL)
        self.addCleanup(crashed.kill)
        boxes = []
        thread, _ = self.scanner(lambda box, order: (results(box, order["name"]), boxes.append(box)))
        thread.join(12)
        self.assertTrue(boxes, "the worker never handed out the job")
        crashed.send_signal(signal.SIGKILL)
        crashed.wait(5)
        self.assertEqual(jobs.get(self.app, self.t, job["id"])["status"], "running")
        self.assertIsNone(jobs.claim(self.pool))  # the lease still holds
        self.owner.execute("UPDATE scan_jobs SET lease_until=now()-interval '1 second' WHERE tenant=%s", (self.t,))
        self.assertIsNone(jobs.claim(self.pool))
        shown = jobs.get(self.app, self.t, job["id"])
        self.assertEqual(shown["status"], "failed")
        self.assertIn("stopped answering", shown["error"])
        self.assertIsNone(spool.stopped(boxes[0].parent))
        self.assertIsNotNone(spool.stopped(boxes[0].parent, silent=0))  # the scan ends itself after a while
        spool.discard(self.root)  # what the next worker does first
        (self.root / ".worker.lock").unlink()
        self.nothing_kept()
        self.assertEqual(self.work()[0]["status"], "done")

    def test_a_crash_while_storing_leaves_no_half_run(self):
        with mock.patch.object(runs, "catalogue", side_effect=RuntimeError("power cut")), \
                self.assertLogs("easm.worker", "ERROR"):
            self.failed(honest, "on our side")

    def test_a_restart_ends_the_scan_in_order(self):
        def endless(box, order):
            self.worker.ending.set()
            while not spool.stopped(box.parent):
                time.sleep(0.02)
            runner.answer(box.parent, "stopped", "x")

        self.failed(endless, "platform was restarted")

    def test_two_workers_never_share_a_folder(self):
        with self.worker._alone(), self.assertRaisesRegex(db.Misconfigured, "another worker"):
            self.worker._alone()


class Start(unittest.TestCase):
    def test_wrong_settings_end_it_with_one_line(self):
        with tempfile.TemporaryDirectory() as folder:
            damaged = {"EASM_WORKER_DATABASE_URL": "x", "EASM_SECRET_KEY": "short"}
            for settings, message in (({}, "EASM_WORKER_DATABASE_URL"), (damaged, "EASM_SECRET_KEY")):
                with self.subTest(message), mock.patch.dict(os.environ, {"EASM_SPOOL": folder, **settings}), \
                        mock.patch.object(signal, "signal"), mock.patch("logging.basicConfig"):
                    if not settings:
                        os.environ.pop("EASM_WORKER_DATABASE_URL", None)
                    with self.assertRaises(SystemExit) as end:
                        worker.main()
                    self.assertRegex(str(end.exception), message)
                    self.assertNotIn("\n", str(end.exception))


class Chores(Case):
    def test_schedules_start_scans(self):
        jobs.schedule(self.app, self.t, "web", "passive", 24, *self.person, "owner")
        self.worker._schedules(self.pool)
        self.worker._schedules(self.pool)
        found = self.owner.execute("SELECT status, profile FROM scan_jobs WHERE tenant=%s", (self.t,)).fetchall()
        self.assertEqual(found, [("queued", "passive")])

    def test_a_proof_lapses_with_the_second_failure_a_day_later(self):
        asked = targets.ask_proof(self.app, self.t, "acme-two.com")
        targets.check_proof(self.app, self.t, "acme-two.com", lambda name: [asked["token"]])

        def check(answers):
            self.owner.execute("UPDATE scan_proofs SET checked_at=now()-interval '25 hours', "
                               "failed_at=failed_at-interval '25 hours' WHERE tenant=%s", (self.t,))
            with self.assertLogs("easm.worker") as said:
                worker.log.info("start")
                self.worker._proofs(self.pool, lambda name: answers)
            row = self.owner.execute("SELECT verified_at IS NOT NULL, failed_at IS NOT NULL FROM scan_proofs "
                                     "WHERE tenant=%s AND value='acme-two.com'", (self.t,)).fetchone()
            return row, len(said.output) > 1

        self.assertEqual(check([asked["token"]]), ((True, False), False))
        self.assertEqual(check([]), ((True, True), True))
        self.assertEqual(check([]), ((False, True), True))

    def test_public_lists(self):
        from easm.recon import family, intel, ranges

        self.owner.execute("DELETE FROM public_lists")
        self.addCleanup(self.owner.execute, "DELETE FROM public_lists")

        def kept():
            return dict(self.owner.execute("SELECT name, body FROM public_lists").fetchall())

        def round_(days=0):
            self.owner.execute("UPDATE public_lists SET updated_at=updated_at-%s*interval '1 day'", (days,))
            self.worker.again.clear()  # an hour later
            self.worker._lists(self.pool)
            self.worker.spare_time(self.pool)

        with mock.patch.object(intel, "download", return_value={"a": 1}) as first, \
                mock.patch.object(ranges, "download", side_effect=KitError("no answer")) as second, \
                mock.patch.object(family, "download", return_value={"c": 1}) as third, \
                self.assertLogs("easm.worker", "WARNING"):
            def calls():
                return first.call_count, second.call_count, third.call_count

            round_()
            self.assertEqual(kept(), {"intel": {"a": 1}, "companies": {"c": 1}})  # no empty list for a failure
            self.worker._lists(self.pool)
            self.worker.spare_time(self.pool)
            self.assertEqual(calls(), (1, 1, 1))  # a failure waits too
            round_(days=2)
            self.assertEqual(calls(), (2, 2, 1))  # companies only once a week
            first.assert_called_with({"a": 1})
            third.side_effect = first.side_effect = KitError("no answer")
            round_(days=6)
            self.assertEqual(calls(), (3, 3, 2))
            self.assertEqual(kept(), {"intel": {"a": 1}, "companies": {"c": 1}})  # the old ones stay

    def test_no_customer_can_end_the_worker(self):
        """Whatever breaks for one of them, the next one is served."""
        turns = iter([ValueError("limits"), RecursionError(), KeyError("x"), None])

        def claim(pool):
            if error := next(turns):
                raise error
            self.worker.ending.set()

        with mock.patch.object(jobs, "claim", claim), mock.patch.object(worker, "IDLE", 0.01), \
                mock.patch.object(self.worker, "chores"), mock.patch.object(self.worker, "spare_time"), \
                self.assertLogs("easm.worker", "ERROR") as said:
            self.worker.run()
        self.assertEqual(len(said.records), 3)

    def test_what_breaks_during_a_scan_fails_only_that_job(self):
        for where in ("heartbeat", "_order"):
            place = jobs if where == "heartbeat" else self.worker
            with self.subTest(where), mock.patch.object(place, where, side_effect=ValueError("no such hour")), \
                    self.assertLogs("easm.worker", "ERROR"):
                job = self.queue()
                self.worker.work(jobs.claim(self.pool))
            shown = jobs.get(self.app, self.t, job["id"])
            self.assertEqual(shown["status"], "failed")
            self.assertIn("on our side", shown["error"])
            self.assertNotIn("hour", shown["error"])
        with mock.patch.object(jobs, "finish", side_effect=ValueError), self.assertLogs("easm.worker", "ERROR"):
            self.work()  # its lease ends it

    def test_a_broken_schedule_or_proof_goes_to_the_end_of_the_line(self):
        jobs.schedule(self.app, self.t, "web", "passive", 24, *self.person, "owner")
        targets.check_proof(self.app, self.t, "acme-two.com", lambda name, asked=targets.ask_proof(
            self.app, self.t, "acme-two.com"): [asked["token"]])
        self.owner.execute("UPDATE scan_proofs SET checked_at=now()-interval '2 days' WHERE tenant=%s", (self.t,))
        with mock.patch.object(jobs, "run_schedule", side_effect=ValueError), \
                mock.patch.object(targets, "check_proof", side_effect=ValueError), \
                self.assertLogs("easm.worker", "ERROR"):
            self.worker._schedules(self.pool)
            self.worker._proofs(self.pool, lambda name: [])
        self.assertNotIn((self.t, "web"), self.owner.execute("SELECT * FROM due_schedules()").fetchall())
        self.assertNotIn(self.t, [t for t, _ in self.owner.execute("SELECT * FROM due_proofs()").fetchall()])
        self.assertIsNone(self.owner.execute("SELECT failed_at FROM scan_proofs WHERE tenant=%s AND method='dns'",
                                             (self.t,)).fetchone()[0])  # our mistake is no failed proof

    def test_companies_wait_for_the_jobs(self):
        done = []
        self.queue()
        with mock.patch.object(self.worker, "chores"), \
                mock.patch.object(self.worker, "work", side_effect=lambda job: done.append("job")), \
                mock.patch.object(self.worker, "spare_time",
                                  side_effect=lambda pool: (done.append("list"), self.worker.ending.set())):
            self.worker.run()
        self.assertEqual(done, ["job", "list"])

    def test_one_broken_chore_does_not_hold_up_the_others(self):
        ran = []
        with mock.patch.object(self.worker, "_schedules", side_effect=ValueError, __name__="x"), \
                mock.patch.object(self.worker, "_proofs", side_effect=lambda pool: ran.append(1)), \
                mock.patch.object(self.worker, "_lists", side_effect=lambda pool: ran.append(2)), \
                self.assertLogs("easm.worker", "ERROR"):
            self.worker.chores_at = 0
            self.worker.chores(self.pool)
            self.worker.chores(self.pool)
        self.assertEqual(ran, [1, 2])


if __name__ == "__main__":
    unittest.main()
