"""The shared folder and the scanner's outer process. Needs no BBOT."""
import json
import os
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock

from easm.scan import fence, runner, spool

SOURCE = Path(spool.__file__).parents[2]


class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def put(self, **job):
        return spool.put(self.root, str(uuid.uuid4()), {"target": "web", **job})

    def answer(self, box):
        """What the worker is told."""
        return json.loads((box.parent / spool.RESULT).read_text())


class Folder(Case):
    def test_only_a_uuid_names_an_attempt(self):
        for name in ("", "..", "../x", "x", "/tmp/x"):
            with self.subTest(name), self.assertRaises(ValueError):
                spool.put(self.root, name, {})

    def test_one_scanner_gets_a_job_once(self):
        folder = self.put()
        self.assertEqual(runner.claim(self.root), folder / spool.BOX)
        self.assertFalse((folder / spool.JOB).exists())

    def test_the_rights_that_keep_a_tool_away_from_other_jobs(self):
        """It runs as another user and without the group, so what `others` may do is what it may do."""
        spool.prepare(self.root)
        folder = self.put(keys={"shodan": {"api_key": "x"}})
        for path, mode in ((self.root, 0o751), (folder, 0o771), (folder / spool.JOB, 0o640)):
            self.assertEqual(path.stat().st_mode & 0o777, mode, path.name)
        self.assertFalse((folder / spool.BOX).exists())  # there is nothing to write to before the scanner made it
        box = runner.claim(self.root)
        self.assertEqual((folder / spool.CLAIMED).stat().st_mode & 0o777, 0o640)
        self.assertEqual(box.stat().st_mode & 0o022, 0)

    def test_what_a_hostile_scan_hides_counts_as_too_much(self):
        box = self.put() / spool.BOX
        (box / "locked").mkdir(parents=True)
        self.assertLess(spool.size(box, 10**9), 10**9)
        if os.geteuid():  # for root nothing is locked, unless it has no capabilities as in the container
            (box / "locked").chmod(0)
            self.assertEqual(spool.size(box, 10**9), 10**9 + 1)
            (box / "locked").chmod(0o700)
        here = os.open(".", os.O_RDONLY)
        try:
            os.chdir(box)
            for _ in range(45):
                os.mkdir("d" * 100)
                os.chdir("d" * 100)
        finally:
            os.fchdir(here)
            os.close(here)
        self.assertEqual(spool.size(box, 10**9), 10**9 + 1)
        spool.discard(self.root)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_a_full_disk_is_emptied(self):
        folder = self.put()
        with mock.patch.object(spool, "write", side_effect=OSError(28, "No space left on device")):
            spool.discard(self.root)
        self.assertFalse(folder.exists())
        self.assertEqual(list(self.root.iterdir()), [])

    def test_locked_folders_are_emptied(self):
        box = self.root / f"{spool.TRASH}x" / spool.BOX
        (box / "a" / "b").mkdir(parents=True)
        (box / "a" / "b" / "file").write_text("x")
        (box / "a" / "b").chmod(0)
        (box / "a").chmod(0o500)
        spool.tidy(self.root)
        self.assertFalse(box.exists())

    def test_names_that_are_no_attempt_are_not_taken(self):
        folder = self.root / "evil"
        folder.mkdir()
        (folder / spool.JOB).write_text("{}")
        self.assertIsNone(runner.claim(self.root))

    def test_a_scanner_faster_than_the_worker(self):
        """It may take the job in the moment it appears."""
        replace, taken = os.replace, []

        def publish(old, new):
            replace(old, new)
            if Path(new).name == spool.JOB:
                taken.append(runner.claim(self.root))

        with mock.patch.object(spool.os, "replace", publish):
            folder = self.put()
        self.assertEqual(taken, [folder / spool.BOX])

    def test_discarding_ends_the_scan(self):
        folder = self.put()
        self.assertIsNone(spool.stopped(folder))
        spool.discard(self.root)
        self.assertEqual(spool.stopped(folder), "The worker stopped answering.")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_discarding_follows_no_links(self):
        keep = self.root / "keep"
        keep.mkdir()
        (keep / "file").write_text("x")
        self.put()
        (runner.claim(self.root) / spool.OUT).symlink_to(keep)
        spool.discard(self.root)
        self.assertEqual((keep / "file").read_text(), "x")

    def test_a_silent_worker_and_a_stop(self):
        folder = self.put()
        os.utime(folder / spool.ALIVE, (0, 0))
        self.assertEqual(spool.stopped(folder), "The worker stopped answering.")
        spool.write(folder / spool.STOP, "Stopped by Sam.")
        self.assertEqual(spool.stopped(folder), "Stopped by Sam.")

    def test_writing_never_follows_a_link(self):
        victim = self.root / "victim"
        victim.write_text("x")
        (self.root / ".stop.tmp").symlink_to(victim)
        (self.root / "stop").symlink_to(victim)
        spool.write(self.root / "stop", "new")
        self.assertEqual((victim.read_text(), (self.root / "stop").read_text()), ("x", "new"))

    def test_only_wanted_files_are_taken(self):
        box, into = self.put() / spool.BOX, self.root / "into"
        into.mkdir()
        run = box / spool.OUT / "a.b.c"
        shots = run / "gowitness" / "screenshots"
        shots.mkdir(parents=True)
        for name in ("output.json", "scan.log", "scan.log.1.gz", "output.csv", ".bashrc", "kit.json.bak"):
            (run / name).write_text(f"key {name}")
        for name in ("a.jpeg", "b.PNG", "evil.html", ".x.jpg"):
            (shots / name).write_text("key")
        spool.take(box, "a.b.c", into, [b"key"])
        found = {str(p.relative_to(into)): p.read_text() for p in into.rglob("*") if p.is_file()}
        self.assertEqual(found, {
            "output.json": "*** output.json", "scan.log": "*** scan.log", "scan.log.1.gz": "key scan.log.1.gz",
            "gowitness/screenshots/a.jpeg": "key", "gowitness/screenshots/b.PNG": "key"})

    def test_all_files_together_have_a_limit(self):
        box, into = self.put() / spool.BOX, self.root / "into"
        into.mkdir()
        run = box / spool.OUT / "a"
        run.mkdir(parents=True)
        for name in ("output.json", "scan.log"):
            (run / name).write_bytes(b"x\n" * 400)
        with mock.patch.object(spool, "MAX_TOTAL", 1000), self.assertRaisesRegex(spool.Hostile, "larger"):
            spool.take(box, "a", into)


class Supervisor(Case):
    """`supervise` around a stand-in for the second process."""

    def supervise(self, code, before=None, **options):
        self.put(secret="s3cret")
        box = runner.claim(self.root)
        start, children = subprocess.Popen, []

        def popen(args, **more):
            children.append(start([sys.executable, "-c", code, str(box)], **more))
            return children[0]

        with mock.patch.object(runner.subprocess, "Popen", popen):
            if before:
                threading.Timer(0.3, before, [box]).start()
            runner.supervise(box, **options)
        self.assertIsNotNone(children[0].poll())
        return box

    def test_a_crash_leaves_an_answer(self):
        answer = self.answer(self.supervise("import os; os.kill(os.getpid(), 9)"))
        self.assertEqual(answer["status"], "failed")
        self.assertIn("exit code -9", answer["error"])

    def test_the_answer_of_the_scan_counts(self):
        code = "import sys, pathlib; pathlib.Path(sys.argv[1], 'result.json').write_text('{\"status\": \"done\"}')"
        box = self.supervise(code)
        self.assertEqual(self.answer(box), {"status": "done", "error": "", "check": None})
        self.assertIsNotNone(spool.pulse(box.parent))

    def test_the_worker_hears_nothing_before_all_of_the_scan_is_dead(self):
        """Otherwise a tool that was taken over could answer early, and be there when the next customer's job comes."""
        early, killed = [], []
        code = ("import sys, pathlib, time; "
                "pathlib.Path(sys.argv[1], 'result.json').write_text('{\"status\": \"done\"}'); time.sleep(1.5)")
        with mock.patch.object(runner, "_end_all", lambda: killed.append((self.box.parent / spool.RESULT).exists())):
            def look(box):
                self.box = box
                time.sleep(0.5)
                early.append(((box / spool.RESULT).exists(), (box.parent / spool.RESULT).exists()))
            box = self.supervise(code, before=look)
        self.assertEqual((early, killed), ([(True, False)], [False]))
        self.assertEqual(self.answer(box)["status"], "done")

    def test_a_damaged_answer_is_none(self):
        for trick in ("symlink_to('/etc/hosts')", "write_text('[' * 99999)", "mkdir()"):
            with self.subTest(trick):
                box = self.supervise(f"import sys, pathlib; pathlib.Path(sys.argv[1], 'result.json').{trick}")
                self.assertEqual(self.answer(box)["status"], "failed")

    def test_the_order_is_off_the_disk_before_anything_starts(self):
        code = ("import sys, pathlib; box = pathlib.Path(sys.argv[1]); "
                "(box / 'seen').write_text(str(sorted(p.name for p in box.parent.iterdir())) + sys.stdin.read())")
        seen = (self.supervise(code) / "seen").read_text()
        self.assertNotIn(spool.CLAIMED, seen)
        self.assertNotIn(spool.JOB, seen)
        self.assertIn("s3cret", seen)  # from its standard input

    def test_a_scan_that_fills_the_disk_is_killed_at_once(self):
        """It does not get the time that a stopped scan gets to clean up."""
        code = "import sys, pathlib, time; pathlib.Path(sys.argv[1], 'x').write_bytes(b'x' * 99999); time.sleep(60)"
        for name, value, error in (("MAX_BOX", 5000, "more data"), ("MIN_FREE", 2**62, "almost full")):
            with self.subTest(name), mock.patch.object(spool, name, value), mock.patch.object(runner, "PULSE", 0.2):
                started = time.monotonic()
                self.assertIn(error, self.answer(self.supervise(code))["error"])
                self.assertLess(time.monotonic() - started, 10)

    def test_a_scan_that_does_not_listen_is_killed(self):
        started = time.monotonic()
        box = self.supervise("import time; time.sleep(60)", patience=0.3,
                             before=lambda box: spool.write(box.parent / spool.STOP, "Stopped by Sam."))
        self.assertEqual(self.answer(box), {"status": "stopped", "error": "Stopped by Sam.", "check": None})
        self.assertLess(time.monotonic() - started, 5)

    def test_its_children_do_not_outlive_it(self):
        code = ("import subprocess, sys, pathlib; p = subprocess.Popen(['sleep', '60']); "
                "pathlib.Path(sys.argv[1], 'pid').write_text(str(p.pid))")
        pid = int((self.supervise(code) / "pid").read_text())

        def state():
            if Path("/proc/self").exists():  # an image may have no `ps`
                try:
                    return Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].strip()
                except (FileNotFoundError, ProcessLookupError):  # it may end between the open and the read
                    return ""
            return subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()

        for _ in range(50):
            if state()[:1] in ("", "Z"):
                return
            time.sleep(0.05)
        self.fail("a tool is still running")

    def test_docker_stops_the_container(self):
        """SIGTERM in the middle of a job: the worker learns it at once."""
        home = self.root / "home"
        home.mkdir()
        root = self.root / "spool"
        root.mkdir()
        # Without a permission the second process fails quickly, so it is replaced by one that takes its time.
        program = ("import sys, subprocess; from easm.scan import runner; start = subprocess.Popen; "
                   "runner.subprocess.Popen = lambda args, **more: start(['sleep', '60'], **more); "
                   "runner.prepare_home = lambda home: None; "
                   "sys.argv = ['runner']; sys.exit(runner.main())")
        env = {**os.environ, "PYTHONPATH": str(SOURCE), "HOME": str(home), "EASM_SPOOL": str(root)}
        process = subprocess.Popen([sys.executable, "-c", program], env=env, stdout=subprocess.DEVNULL)
        self.addCleanup(process.kill)
        box = spool.put(root, str(uuid.uuid4()), {}) / spool.BOX
        for _ in range(200):
            if spool.pulse(box.parent):
                break
            time.sleep(0.05)
        process.send_signal(signal.SIGTERM)
        process.wait(10)
        self.assertIn("restarted", self.answer(box)["error"])


class Home(Case):
    def test_tools_are_linked_and_the_rest_is_new(self):
        image, home = self.root / "image", self.root / "home"
        (image / "tools").mkdir(parents=True)
        (image / "tools" / "nuclei").write_text("x")
        (image / "cache").mkdir()
        (image / "scans" / "old").mkdir(parents=True)
        home.mkdir()
        runner.prepare_home(home, image)
        self.assertTrue((home / ".bbot/tools/nuclei").is_symlink())
        self.assertFalse((home / ".bbot/cache").is_symlink())
        self.assertFalse((home / ".bbot/scans").exists())

    def test_a_file_that_bbot_writes_again_is_no_link(self):
        """The port scan of `full` does. Through a link it would write into the image, which is read-only."""
        image, home = self.root / "image", self.root / "home"
        (image / "tools").mkdir(parents=True)
        (image / "tools" / "sudo_askpass.py").write_text("of the image")
        home.mkdir()
        runner.prepare_home(home, image)
        (home / ".bbot/tools/sudo_askpass.py").write_text("new")
        self.assertEqual((image / "tools" / "sudo_askpass.py").read_text(), "of the image")


class Fence(Case):
    """What it asks the kernel for. tests/lab.sh tries the real one."""

    TABLE = ("Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
             "eth0 00000000 010011AC 0003 0 0 0 00000000 0 0 0\n"
             "eth0 000011AC 00000000 0001 0 0 0 0000FFFF 0 0 0\n")

    def close(self, table, v6=""):
        (self.root / "route").write_text(table)
        (self.root / "if_inet6").write_text(v6)
        done, self.kept = [], []

        def change(link, action, network, *_, **__):
            done.append((action, str(network)))

        with mock.patch.object(fence, "change", change), \
                mock.patch.object(fence, "_filter", lambda *kept: self.kept.append(kept)), \
                mock.patch.object(fence.socket, "socket"), \
                mock.patch.object(fence.socket, "AF_NETLINK", 16, create=True):
            fence.close(self.root)
        return done

    def test_only_the_way_out_stays(self):
        done = self.close(self.TABLE)
        refused = {network for action, network in done if action == fence.NEW}
        self.assertLessEqual({"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "172.17.0.1/32"},
                             refused)
        self.assertNotIn("0.0.0.0/8", refused)  # masscan would not find the default route any more
        self.assertEqual([n for action, n in done if action == fence.DELETE], ["172.17.0.0/16"])
        self.assertLess(done.index((fence.NEW, "0.0.0.0/0")), done.index((fence.DELETE, "172.17.0.0/16")))
        self.assertEqual(self.kept, [([], {"eth0"})])  # the filter lets no neighbour through

    def test_the_filter_has_a_rule_for_every_forbidden_network(self):
        class Link:
            errors = {}

            def send(self, data):
                self.kinds, self.data = [], data
                while data:
                    length, kind, _, number, _ = struct.unpack_from("IHHII", data)
                    self.kinds.append((kind, number))
                    data = data[length:]

            def recv(self, _):
                return b"".join(struct.pack("IHHIIi16x", 36, 2, 0, number, 0, self.errors.get(number, 0))
                                for kind, number in self.kinds if kind >= 0xA00)

        link = Link()
        fence.drop(link, fence.IPV4, 3, [], [])
        networks = [n for n in fence.FORBIDDEN if n.version == 4]
        self.assertEqual([k for k, _ in link.kinds].count(fence.NEW_RULE), len(networks))
        for network in networks:
            self.assertIn(network.network_address.packed, link.data)
        link.errors = {5: -1}
        with self.assertRaises(OSError):  # no filter, no scan
            fence.drop(link, fence.IPV4, 3, [], [])

    def test_a_network_without_a_way_out_keeps_its_neighbours(self):
        head, _, neighbours = self.TABLE.splitlines()
        self.assertNotIn(fence.DELETE, [action for action, _ in self.close(f"{head}\n{neighbours}\n")])

    def test_ipv6_is_refused(self):
        self.close(self.TABLE, "00000000000000000000000000000001 01 80 10 80 lo\n")
        with self.assertRaisesRegex(SystemExit, "IPv6"):
            self.close(self.TABLE, "fe800000000000000000000000000001 02 40 20 80 eth0\n")

    def test_only_full_scans_get_a_raw_socket(self):
        with mock.patch.object(runner.os, "geteuid", lambda: 0), \
                mock.patch.object(runner.shutil, "which", lambda _: "x"):
            start = ["setpriv", "--regid=0", "--clear-groups"]  # and none gets the group of the spool folder
            for order in ("", "[]", '{"profile": "standard"}'):
                self.assertEqual(runner.unprivileged(order), [*start, "--bounding-set=-all"])
            self.assertEqual(runner.unprivileged('{"profile": "full"}'), [*start, "--bounding-set=-all,+net_raw"])


class Imports(unittest.TestCase):
    def test_the_scanner_needs_nothing_from_the_platform(self):
        """It runs in BBOT's Python, without a database driver and without the modules that use one."""
        program = """
import sys
class No:
    def find_spec(self, name, path=None, target=None):
        if name.split(".")[0] in {"psycopg", "psycopg_pool", "boto3", "fastapi"}:
            raise ImportError(name + " must not be needed")
sys.meta_path.insert(0, No())
from easm.scan import fence, gate, runner, scanner, spool
from easm.recon import register
extra = {m for m in sys.modules if m.startswith("easm.")} - {"easm.recon", "easm.scan"}
extra = {m for m in extra if not m.startswith(("easm.recon.", "easm.scan."))}
sys.exit(f"it also loads {extra}" if extra else 0)
"""
        done = subprocess.run([sys.executable, "-c", program], env={**os.environ, "PYTHONPATH": str(SOURCE)},
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)


if __name__ == "__main__":
    unittest.main()
