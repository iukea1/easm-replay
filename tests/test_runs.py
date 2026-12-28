"""Scan folders become evidence, evidence becomes snapshots. Who wrote the folder has talked to strangers."""
import gzip
import json
import os
import shutil
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

import support
from easm import db, replay, runs
from easm.evidence import LocalEvidence, S3Evidence, digest, encode

JPEG, PNG = b"\xff\xd8\xff\xe0 picture", b"\x89PNG\r\n\x1a\n picture"
LOG = "2026-11-01 00:00:01,000 [INFO] bbot.scanner scanner.py:300 Starting scan\n"
BROKEN = "2026-11-01 00:01:00,000 [ERROR] bbot.modules.crt base.py:1165 Setting error state: no answer\n"


def event(kind, data, **more):
    key = "data" if isinstance(data, str) else "data_json"
    return {"type": kind, key: data, "timestamp": 1793491200.5, "scan": "SCAN:x", "scope_distance": 0,
            "scope_description": "in-scope", "tags": ["in-scope"], "uuid": f"{kind}:{uuid.uuid4()}", **more}


def scan(status):
    return event("SCAN", {"status": status, "preset": {"modules": ["http"]}}, tags=[])


HOST = event("DNS_NAME", "www.example.test", host="www.example.test", resolved_hosts=["192.0.2.1"])
EVENTS = [scan("RUNNING"), HOST, scan("FINISHED")]


class FakeS3:
    """As a versioned bucket answers, including the refusal to overwrite."""

    class Refused(Exception):
        response = {"Error": {"Code": "PreconditionFailed"}}

    def __init__(self):
        self.kept = {}

    def put_object(self, Bucket, Key, Body, IfNoneMatch, ContentType):
        if Key in self.kept:
            raise self.Refused
        self.kept[Key] = Body
        return {"VersionId": "v1"}

    def get_object(self, Bucket, Key, VersionId="v1"):
        import contextlib
        import io

        return {"Body": contextlib.closing(io.BytesIO(self.kept[Key])), "VersionId": "v1"}


class Folder(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def folder(self, name="corp.passive.20261101-000000", events=EVENTS, files=None):
        path = self.root / name
        path.mkdir(parents=True, exist_ok=True)
        lines = events if isinstance(events, (str, bytes)) else "".join(json.dumps(e) + "\n" for e in events)
        (path / "output.json").write_bytes(lines if isinstance(lines, bytes) else lines.encode())
        for file, body in ({"scan.log": LOG} | (files or {})).items():
            (path / file).parent.mkdir(parents=True, exist_ok=True)
            (path / file).write_bytes(body if isinstance(body, bytes) else body.encode())
        return path


class Names(unittest.TestCase):
    def test_only_names_of_runs(self):
        self.assertEqual(runs.parse_name("a-b.verify-full.20261101-000102")[:2], ("a-b", "verify-full"))
        for bad in ("", "a", "a.b", "../a.b.20261101-000000", "a.b.20261101-000000\n", "a.b.20269901-000000", None,
                    "A.b.20261101-000000", "a.b/c.20261101-000000", "a." + "b" * 300 + ".20261101-000000"):
            with self.subTest(name=bad), self.assertRaises(ValueError):
                runs.parse_name(bad)

    def test_plain_text(self):
        found = runs.plain({"a\0": ["\ud800x", float("nan"), (1, True, None)]})
        self.assertEqual(found, {"a\ufffd": ["?x", None, [1, True, None]]})

    def test_logs_are_all_or_nothing(self):
        packed = gzip.compress(LOG.encode())
        self.assertEqual(runs._logs({"scan.log": LOG.encode(), "scan.log.1.gz": packed, "kit.json": b"{}"}, {}),
                         {"scan.log": LOG, "scan.log.1.gz": LOG})
        for name, body in (("broken", b"\x1f\x8b\x08nope"), ("cut", packed[:-9]),
                           ("damaged", packed[:14] + b"\xff" * 20)):
            with self.subTest(name):
                self.assertEqual(runs._logs({"scan.log": LOG.encode(), "scan.log.1.gz": body}, {}), {})
        with mock.patch.object(runs, "MAX_LOG_TEXT", 100):
            self.assertEqual(runs._logs({"error.log.gz": gzip.compress(b"0" * 10**6)}, {}), {})
        self.assertEqual(runs._logs({"scan.log": LOG.encode()}, {"left_out_logs": True}), {})


@support.needs_postgres
class Runs(Folder):
    ROLE = "worker"

    def setUp(self):
        super().setUp()
        import psycopg

        self.t = support.new_tenant()
        self.admin = psycopg.connect(support.database()["admin"], autocommit=True)
        self.addCleanup(self.admin.close)
        self.admin.execute("SET search_path=easm,public")
        self.admin.execute("INSERT INTO targets(tenant, id) VALUES(%s,'corp')", (self.t,))
        self.conn = db.connect(support.database()[self.ROLE], self.t)
        self.addCleanup(self.conn.close)
        self.store = LocalEvidence(self.root / "evidence")

    def keep(self, folder=None, manifest=None, target="corp"):
        return runs.store_run(self.conn, self.store, self.t, target, folder or self.folder(), manifest or {})

    def paths(self, run):
        return {path: (kind, count) for path, kind, count in self.conn.execute(
            "SELECT path, kind, record_count FROM evidence_objects WHERE tenant=%s AND run=%s", (self.t, run))}

    def manifest(self, run):
        return self.conn.execute("SELECT manifest FROM scan_runs WHERE tenant=%s AND id=%s",
                                 (self.t, run)).fetchone()[0]

    def body(self, run, projection=None):
        row = self.conn.execute("SELECT body FROM run_snapshots WHERE tenant=%s AND run=%s "
                                "ORDER BY projection DESC LIMIT 1",
                                (self.t, run)).fetchone()
        return row and row[0]

    def quarantine(self, p):
        return self.conn.execute("SELECT seq, reason FROM quarantine WHERE tenant=%s AND projection=%s "
                                 "ORDER BY evidence_id, seq",
                                 (self.t, p)).fetchall()

    def refresh(self):
        return runs.refresh(self.conn, self.store, self.t)

    # Keeping

    def test_a_scan_becomes_evidence_and_a_snapshot(self):
        shot = "gowitness/screenshots/https---www.example.test-443-.jpeg"
        run = self.keep(self.folder(files={
            shot: JPEG, "kit.json": json.dumps({"modules": ["email"], "failed": {"email": "no DNS"}}),
            "preset.yml": "x: 1",
            "console.log": "[INFO] x\n", "error.log": BROKEN, "subdomains.txt": "x", "gowitness/other.jpeg": JPEG}))
        self.assertEqual(self.paths(run), {
            "events/000001": ("events", 3), **dict.fromkeys(
                (shot, "kit.json", "preset.yml", "console.log", "error.log", "scan.log"), ("file", 0))})
        self.assertEqual(runs.read_file(self.conn, self.store, self.t, run, shot), JPEG)
        for path in ("events/000001", "subdomains.txt", "../kit.json", "kit.json\0", None):
            self.assertIsNone(runs.read_file(self.conn, self.store, self.t, run, path))
        done = self.refresh()
        self.assertEqual((done["promoted"], done["reason"]), (True, ""))
        body = self.body(run)
        self.assertEqual(set(body), {"snapshot", "health", "complete", "excluded"})
        self.assertTrue(body["complete"] and body["snapshot"]["finished"])
        self.assertEqual(body["snapshot"]["modules"], ["email", "http"])
        self.assertEqual(set(body["health"]["failed"]), {"email", "crt"})
        count = "SELECT count(*) FROM assets WHERE projection=%s"
        self.assertEqual(self.conn.execute(count, (done["projection"],)).fetchone(), (2,))

    def test_storing_again_changes_nothing(self):
        folder = self.folder()
        first = self.keep(folder, {"n": 1})
        before = self.conn.execute("SELECT max(id), count(*) FROM evidence_objects").fetchone()
        self.assertEqual(self.keep(folder, {"n": 2}), first)
        self.assertEqual(self.conn.execute("SELECT max(id), count(*) FROM evidence_objects").fetchone(), before)
        self.assertEqual(self.manifest(first)["n"], 1)

    def test_a_crash_before_the_catalogue_is_repeatable(self):
        folder = self.folder()
        with mock.patch.object(runs, "catalogue", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.keep(folder)
        self.assertEqual(self.paths(folder.name), {})
        self.assertEqual(self.conn.execute("SELECT count(*) FROM scan_runs").fetchone(), (0,))
        self.assertEqual(self.keep(folder), folder.name)
        self.assertTrue(self.refresh()["promoted"])

    def test_the_same_with_a_bucket_that_never_overwrites(self):
        self.store = S3Evidence("bucket", FakeS3())
        self.test_a_crash_before_the_catalogue_is_repeatable()

    def test_a_file_that_a_crash_cut_off_is_completed(self):
        folder = self.folder(files={"kit.json": "{}"})
        prefix = f"tenants/{self.t}/runs/{folder.name}"
        for key, start in ((f"{prefix}/files/kit.json", b""), (f"{prefix}/files/scan.log", LOG[:9].encode())):
            self.store.put(key, start)
        run = self.keep(folder)
        self.assertEqual(runs.read_file(self.conn, self.store, self.t, run, "scan.log"), LOG.encode())
        self.assertEqual([p.name for p in self.root.glob("evidence/**/*") if p.is_file() and "part" in p.name], [])
        self.assertTrue(self.refresh()["promoted"])

    def test_a_run_cannot_be_replaced(self):
        run = self.keep()
        for name, change in {
            "events": lambda f: (f / "output.json").write_text(json.dumps(HOST) + "\n"),
            "more": lambda f: (f / "kit.json").write_text("{}"),
            "less": lambda f: (f / "scan.log").unlink(),
        }.items():
            with self.subTest(name):
                folder = self.folder()
                change(folder)
                with self.assertRaisesRegex(ValueError, "stored before"):
                    self.keep(folder)
                shutil.rmtree(folder)
        self.assertEqual(self.paths(run), {"events/000001": ("events", 3), "scan.log": ("file", 0)})
        # bytes that a crash left there, but others
        folder = self.folder("corp.passive.20261102-000000")
        for store in (self.store, S3Evidence("bucket", FakeS3())):
            self.store = store
            key = f"tenants/{self.t}/runs/{folder.name}/files/scan.log"
            store.put(key, b"other")
            with self.assertRaisesRegex(ValueError, "immutable key collision"):
                self.keep(folder)

    def test_it_belongs_to_its_target_and_tenant(self):
        with self.assertRaisesRegex(ValueError, "does not belong"):
            self.keep(target="other")
        with self.assertRaisesRegex(LookupError, "no target"):
            self.keep(self.folder("gone.passive.20261101-000000"), target="gone")
        with self.assertRaises(ValueError):
            self.keep(self.root / "missing.passive.20261101-000000", target="missing")
        other = support.new_tenant()
        with self.assertRaises(ValueError):
            runs.store_run(self.conn, self.store, other, "corp", self.folder(), {})

    def test_links_and_pipes_are_not_read(self):
        secret = self.root / "secret"
        secret.write_bytes(JPEG)
        folder = self.folder(files={"gowitness/screenshots/good.png": PNG})
        for name in ("kit.json", "gowitness/screenshots/link.jpeg"):
            (folder / name).symlink_to(secret)
        os.mkfifo(folder / "console.log")
        (folder / "preset.yml").mkdir()
        run = self.keep(folder)
        self.assertEqual(set(self.paths(run)), {"events/000001", "scan.log", "gowitness/screenshots/good.png"})
        self.assertEqual(self.manifest(run)["left_out"],
                         ["console.log", "kit.json", "preset.yml", "gowitness/screenshots/link.jpeg"])
        # without all of its logs, nobody knows what failed
        self.refresh()
        self.assertFalse(self.body(run)["health"]["ok"])
        self.assertIn("http", self.body(run)["health"]["failed"])

        shots = self.folder("corp.passive.20261103-000000")
        (shots / "gowitness").symlink_to(folder / "gowitness")
        self.assertEqual(set(self.paths(self.keep(shots))), {"events/000001", "scan.log"})
        linked = self.folder("corp.passive.20261104-000000")
        (linked / "output.json").unlink()
        with self.assertRaisesRegex(ValueError, "no output.json"):
            self.keep(linked)
        (linked / "output.json").symlink_to(folder / "output.json")
        with self.assertRaisesRegex(ValueError, "no output.json"):
            self.keep(linked)
        whole = self.root / "corp.passive.20261105-000000"
        whole.symlink_to(folder)
        with self.assertRaisesRegex(ValueError, "not a folder"):
            self.keep(whole)

    def test_too_much_is_left_out(self):
        names = [f"gowitness/screenshots/{n}.jpeg" for n in range(6)]
        folder = self.folder(files={name: JPEG for name in names} | {"kit.json": " " * 200})
        with mock.patch.multiple(runs, MAX_PICTURES=3, MAX_FILE=150):
            run = self.keep(folder)
        self.assertEqual(set(self.paths(run)), {"events/000001", "scan.log", *names[:3]})
        self.assertEqual(self.manifest(run)["left_out"], ["kit.json", f"{names[3]} and all after it"])
        folder = self.folder("corp.passive.20261102-000000", files={name: JPEG for name in names})
        with mock.patch.multiple(runs, MAX_PICTURE_BYTES=2 * len(JPEG)):
            self.assertEqual(len(self.paths(self.keep(folder))), 4)
        folder = self.folder("corp.passive.20261103-000000")
        with mock.patch.object(runs, "MAX_EVENTS", 100), self.assertRaisesRegex(ValueError, "larger than"):
            self.keep(folder)

    def test_logs_are_limited_together(self):
        folder = self.folder(files={f"scan.log.{n}": LOG for n in range(4)})
        with mock.patch.object(runs, "MAX_LOG_TEXT", 3 * len(LOG)):
            run = self.keep(folder)
        self.assertEqual(self.manifest(run)["left_out"], ["scan.log.2", "scan.log.3"])
        self.assertTrue(self.manifest(run)["left_out_logs"])

    def test_only_pictures_with_sane_names(self):
        shots = {"a.jpeg": JPEG, "b.png": PNG, "c.JPG": JPEG, "svg.png": b"<svg onload=alert(1)>", "empty.jpeg": b"",
                 "x.svg": JPEG,
                 "x y.jpeg": JPEG, ".hidden.jpeg": JPEG, "caf\u00e9.jpeg": JPEG,
                 "back\\slash.jpeg": JPEG, "new\nline.jpeg": JPEG}
        run = self.keep(self.folder(files={f"gowitness/screenshots/{name}": body for name, body in shots.items()}))
        self.assertEqual({path.rpartition("/")[2] for path in self.paths(run) if "gowitness" in path},
                         {"a.jpeg", "b.png", "c.JPG"})

    def test_events_are_cut_into_chunks(self):
        with mock.patch.object(runs, "CHUNK_LINES", 2):
            run = self.keep(self.folder(events=[scan("RUNNING"), *[HOST] * 4, scan("FINISHED"), HOST]))
        self.assertEqual({path: n for path, (_, n) in self.paths(run).items() if path.startswith("events")},
                         {"events/000001": 2, "events/000002": 2, "events/000003": 2, "events/000004": 1})
        self.refresh()
        self.assertTrue(self.body(run)["snapshot"]["finished"])
        with mock.patch.object(runs, "CHUNK_BYTES", 100):
            run = self.keep(self.folder("corp.passive.20261102-000000"))
        self.assertEqual(len(self.paths(run)), 4)

    def test_an_empty_scan_is_a_run_too(self):
        run = self.keep(self.folder(events="\n\n"))
        self.assertEqual(self.paths(run)["events/000001"], ("events", 0))
        self.assertTrue(self.refresh()["promoted"])
        self.assertFalse(self.body(run)["snapshot"]["finished"])

    def test_half_a_last_line_means_unfinished_but_not_suspicious(self):
        whole = "".join(json.dumps(e) + "\n" for e in EVENTS)
        run = self.keep(self.folder(events=whole + '{"type": "DNS_NA'))
        self.assertTrue(self.manifest(run)["cut"])
        self.assertTrue(self.refresh()["promoted"])
        self.assertEqual((self.body(run)["snapshot"]["finished"], len(self.body(run)["snapshot"]["hosts"])), (False, 1))
        # a whole line of which only the end is missing
        run = self.keep(self.folder("corp.passive.20261102-000000", events=whole.rstrip("\n")))
        self.refresh()
        self.assertTrue(self.body(run)["snapshot"]["finished"])

    def test_a_line_that_is_too_long(self):
        with mock.patch.object(runs, "MAX_LINE", 6000):
            run = self.keep(self.folder(events=[scan("RUNNING"), HOST, {**HOST, "x": "y" * 20000}, scan("FINISHED")]))
        self.assertEqual(self.paths(run)["events/000001"], ("events", 4))
        done = self.refresh()
        self.assertFalse(done["promoted"])
        self.assertEqual([seq for seq, _ in self.quarantine(done["projection"])], [3])
        self.assertFalse(self.body(run)["snapshot"]["finished"])

    def test_the_manifest_is_checked(self):
        for bad in ({"x": "y" * 70000}, {"at": "yesterday"}, {"at": "2026-11-01T00:00:00"}):
            with self.subTest(bad=str(bad)[:40]), self.assertRaises(ValueError):
                self.keep(manifest=bad)
        with self.assertRaisesRegex(ValueError, "unknown result"):
            self.keep(self.folder("corp.verify-full.20261101-000000"), {"result": "fine"})
        run = self.keep(manifest={"error": "a\0b", "left_out": "mine", "cut": True})
        self.assertEqual(self.manifest(run), {"error": "a\ufffdb", "left_out": [],
                                              "left_out_logs": False, "cut": False})
        self.refresh()
        self.assertFalse(self.body(run)["health"]["ok"])

    def test_checks(self):
        proof = {"issue_id": "abc", "result": "gone", "detail": "closed"}
        self.keep(self.folder("corp.verify-full.20261103-000000"), {**proof, "at": "2026-11-03T02:00:00+01:00"})
        self.keep(self.folder("corp.verify-full.20261102-000000"), proof)
        self.keep(self.folder("corp.verify-full.20261101-000000"), {"error": "stopped"})
        self.keep()
        self.assertEqual(runs.checks(self.conn, self.t, "corp"), [
            {**proof, "scan": "corp.verify-full.20261102-000000", "at": "2026-11-02T00:00:00Z"},
            {**proof, "scan": "corp.verify-full.20261103-000000", "at": "2026-11-03T01:00:00Z"}])
        self.assertEqual(runs.checks(self.conn, self.t, "other"), [])

    # Replaying

    def test_strange_results_do_not_stop_the_replay(self):
        good = self.keep()
        odd = self.keep(self.folder("corp.passive.20261102-000000", events=[
            *EVENTS[:2], event("FINDING", {"description": "a\0b \ud800", "name": "x"}, host="www.example.test",
                               module="git",
                               port=float("nan")), scan("FINISHED")], files={"kit.json": "[" * 100000}))
        bad = self.keep(self.folder("corp.passive.20261103-000000", files={"kit.json": '{"findings": [{"id": 1}]}'}))
        done = self.refresh()
        self.assertFalse(done["promoted"])
        self.assertIsNotNone(self.body(good))
        self.assertEqual((self.body(odd)["complete"], len(self.body(odd)["snapshot"]["findings"])), (False, 1))
        self.assertIsNone(self.body(bad))
        reasons = self.quarantine(done["projection"])
        self.assertEqual([seq for seq, _ in reasons], [0])
        self.assertRegex(reasons[0][1], f"^run {bad}: ")
        # an admin looked at it, so the next scan goes on by itself
        replay.promote(self.conn, self.t, done["projection"], allow_quarantine=True)
        self.keep(self.folder("corp.passive.20261104-000000"))
        again = self.refresh()
        self.assertEqual((again["promoted"], len(self.quarantine(again["projection"]))), (True, 1))

    def test_a_snapshot_that_postgresql_cannot_hold_is_quarantined(self):
        import psycopg

        good, bad = self.keep(), self.keep(self.folder("corp.passive.20261102-000000", events=[HOST] * 9))
        real = runs.snapshot

        def refuse(conn, store, t, run, manifest):
            if run == bad:
                raise psycopg.errors.ProgramLimitExceeded("total size of jsonb object elements exceeds the maximum")
            return real(conn, store, t, run, manifest)

        for name, patch in (("by PostgreSQL", mock.patch.object(runs, "snapshot", refuse)),
                            ("by us", mock.patch.object(runs, "MAX_SNAPSHOT", 10))):
            with self.subTest(name), patch:
                p = replay.start(self.conn, self.t)
                replay.run(self.conn, self.store, self.t, p)
                self.assertRegex(self.quarantine(p)[-1][1], f"^run {bad}: ")
        self.assertIsNotNone(self.body(good))

    def test_changed_or_missing_files_stop_the_replay(self):
        run = self.keep()
        path = self.root / f"evidence/tenants/{self.t}/runs/{run}/files/scan.log"
        path.write_text("nothing failed")
        with self.assertRaisesRegex(ValueError, "checksum"):
            self.refresh()
        with self.assertRaisesRegex(ValueError, "checksum"):
            runs.read_file(self.conn, self.store, self.t, run, "scan.log")
        path.unlink()
        with self.assertRaisesRegex(ValueError, "cannot read"):
            self.refresh()
        self.assertEqual(self.conn.execute("SELECT status FROM replay_runs").fetchall(), [("failed",)])
        path.write_text(LOG)
        self.assertTrue(self.refresh()["promoted"])

    def test_a_crash_between_runs_is_resumed(self):
        names = [self.keep(self.folder(f"corp.passive.2026110{n}-000000")) for n in (1, 2, 3)]
        p, real, built = replay.start(self.conn, self.t), runs.snapshot, []

        def crash(conn, store, t, run, manifest):
            if len(built) == 1:
                raise KeyboardInterrupt
            built.append(run)
            return real(conn, store, t, run, manifest)

        with mock.patch.object(runs, "snapshot", crash), self.assertRaises(KeyboardInterrupt):
            replay.run(self.conn, self.store, self.t, p)
        kept = "SELECT run FROM run_snapshots WHERE projection=%s ORDER BY run"
        self.assertEqual(self.conn.execute(kept, (p,)).fetchall(), [(names[0],)])
        with mock.patch.object(runs, "snapshot", side_effect=real) as again:
            replay.run(self.conn, self.store, self.t, p)
        self.assertEqual([call.args[3] for call in again.call_args_list], names[1:])
        self.assertEqual(self.conn.execute(kept, (p,)).fetchall(), [(name,) for name in names])

    def test_the_projection_is_locked_for_one_run_at_a_time(self):
        for n in (1, 2):
            self.keep(self.folder(f"corp.passive.2026110{n}-000000"))
        p, real, free = replay.start(self.conn, self.t), runs.write_snapshot, []

        def watch(*arguments):
            with db.connect(support.database()["app"], self.t) as other:
                free.append(other.execute("SELECT count(*) FROM run_snapshots WHERE projection=%s", (p,)).fetchone()[0])
            return real(*arguments)

        with mock.patch.object(runs, "write_snapshot", watch):
            replay.run(self.conn, self.store, self.t, p)
        self.assertEqual(free, [0, 1, 2], "each run is committed before the next one starts")

    def test_replaying_twice_gives_the_same(self):
        run = self.keep(self.folder(files={"kit.json": "{}"}))
        bodies = []
        for _ in range(2):
            p = replay.start(self.conn, self.t)
            replay.run(self.conn, self.store, self.t, p)
            bodies.append(self.conn.execute("SELECT body FROM run_snapshots WHERE projection=%s AND run=%s",
                                            (p, run)).fetchone())
        self.assertEqual(*bodies)

    def test_a_projection_without_the_newest_run_is_stale(self):
        self.keep()
        p = replay.start(self.conn, self.t)
        replay.run(self.conn, self.store, self.t, p)
        last = self.conn.execute("SELECT max(id) FROM evidence_objects").fetchone()[0]
        self.conn.execute("INSERT INTO scan_runs(tenant, id, target, purpose, at, manifest, last_evidence) "
                          "VALUES(%s,'corp.passive.20261109-000000','corp','scan',now(),'{}',%s)", (self.t, last))
        with self.assertRaisesRegex(ValueError, "stale"):
            replay.promote(self.conn, self.t, p)

    def test_evidence_without_a_run_is_replayed_as_before(self):
        records = [{"type": "IP_ADDRESS", "data": "192.0.2.9", "timestamp": "2026-11-01T00:00:00Z"}]
        key, data = f"tenants/{self.t}/runs/20261101/events/000001.jsonl.gz", encode(records)
        replay.register(self.conn, self.t, key, self.store.put(key, data), digest(data), 1)
        self.keep()
        self.assertTrue(self.refresh()["promoted"])
        self.assertEqual(self.conn.execute("SELECT count(*) FROM assets").fetchone(), (3,))

    # Refreshing

    def test_refresh_does_nothing_twice(self):
        self.keep()
        first = self.refresh()
        self.assertEqual(self.refresh(), first)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM projections").fetchone(), (1,))
        self.keep(self.folder("corp.passive.20261102-000000"))
        second = self.refresh()
        self.assertTrue(second["promoted"] and second["projection"] != first["projection"])
        self.assertEqual(self.conn.execute("SELECT actor FROM audit_log WHERE action='projection_promoted'").fetchall(),
                         [("scan",)] * 2)

    def test_refresh_leaves_a_new_pipeline_to_an_admin(self):
        self.keep()
        with mock.patch.object(replay, "VERSION", "0.9.0"):
            old = self.refresh()
        self.keep(self.folder("corp.passive.20261102-000000"))
        for _ in range(2):  # the candidate is continued, not built again
            done = self.refresh()
            self.assertEqual((done["promoted"], self.conn.execute("SELECT active_projection FROM tenants").fetchone()),
                             (False, (old["projection"],)))
            self.assertIn("0.9.0", done["reason"])
        self.assertEqual(self.conn.execute("SELECT count(*) FROM projections").fetchone(), (2,))
        replay.promote(self.conn, self.t, done["projection"])

    def test_1_4_0_waits_for_an_admin(self):
        self.assertEqual(replay.VERSION, "1.4.0")
        facts = {"host": "www.corp.test", "port": 443, "issuer": "CA", "subject": "www.corp.test", "names": [],
                 "not_before": "2026-10-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z", "self_signed": False, "sha256": "a"}
        run = self.keep(self.folder(files={"kit.json": json.dumps({"tls": [facts]})}))
        with mock.patch.object(replay, "VERSION", "1.3.0"):
            old = self.refresh()
        done = self.refresh()
        self.assertEqual((old["promoted"], done["promoted"]), (True, False))
        active = self.conn.execute("SELECT p.id, p.pipeline FROM tenants t JOIN projections p ON p.tenant=t.id "
                                   "AND p.id=t.active_projection").fetchall()
        self.assertEqual(active, [(old["projection"], "1.3.0")])
        self.assertEqual(self.body(run)["snapshot"]["tls"], {"www.corp.test:443": facts})  # that of the candidate

    def test_refresh_continues_after_a_crash(self):
        self.keep()
        with mock.patch.object(runs, "write_snapshot", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.refresh()
        self.assertTrue(self.refresh()["promoted"])
        self.assertEqual(self.conn.execute("SELECT count(*) FROM projections").fetchone(), (1,))

    def test_evidence_that_arrives_meanwhile_is_caught_up(self):
        self.keep()
        real, late = replay.promote, []

        def promote(*arguments, **options):
            if not late:
                late.append(self.keep(self.folder("corp.passive.20261102-000000")))
            return real(*arguments, **options)

        with mock.patch.object(replay, "promote", promote):
            self.assertTrue(self.refresh()["promoted"])
        self.assertIsNotNone(self.body(late[0]))

    def test_a_job_that_was_lost_meanwhile_leaves_nothing(self):
        with self.assertRaises(runs.Lost):
            runs.store_run(self.conn, self.store, self.t, "corp", self.folder(), {}, lambda conn: False)
        for table in ("scan_runs", "evidence_objects"):
            self.assertEqual(self.conn.execute(f"SELECT count(*) FROM {table} WHERE tenant=%s", (self.t,)).fetchone()[0], 0)


@support.needs_postgres
class RunsAsTheService(Runs):
    ROLE = "app"


if __name__ == "__main__":
    unittest.main()
