"""What scripts/worktree.py writes and removes, and how the runs of the tests take turns (server.py)."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import server

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import worktree  # noqa: E402


class Settings(unittest.TestCase):
    def test_names_differ_by_folder_and_are_safe_in_sql(self):
        a, b = worktree.names(Path("/a/My feature-1")), worktree.names(Path("/b/My feature-1"))
        self.assertNotEqual(a, b)
        self.assertRegex(a["database"], r"^easm_dev_my_feature_1_[0-9a-f]{8}$")
        self.assertRegex(a["project"], worktree.PROJECT)
        self.assertLessEqual(len(worktree.names(Path("/x/" + "é9" * 90))["database"]), 63)  # what PostgreSQL keeps

    def test_what_a_person_wrote_into_env_stays(self):
        values = worktree.settings(worktree.names(Path("/a/b")), 26001, Path("/a/b"))
        first = worktree.with_settings("TENANT=acme\n", values)
        self.assertTrue(first.startswith("TENANT=acme\n\n" + worktree.BEGIN))
        self.assertEqual(worktree.with_settings(first, values), first)
        other = worktree.with_settings(first + "EASM_WEB_PORT=1\n", {**values, "EASM_WEB_PORT": 26002})
        self.assertEqual(other.count(worktree.BEGIN), 1)
        self.assertGreater(other.index("EASM_WEB_PORT='26002'"), other.index("EASM_WEB_PORT=1\n"))  # the last one wins


class Leftovers(unittest.TestCase):
    """Which databases are removed without anybody asking."""

    def left(self, requests=None, head="c1", **about):
        note = {"project": "easm-dev-00000001", "worktree": "/w/gone", "clone": "/repo/.git", "branch": "b", "active": False,
                "quiet": 9999, "since_up": 9999, **about}

        def git(*command, **_):
            if command[:2] == ("worktree", "list"):
                return f"worktree /repo\nHEAD x\n\nworktree {tempfile.gettempdir()}\nHEAD y\n"

        def out(*command, **_):
            return "b" if "--abbrev-ref" in command else head

        with mock.patch.multiple(worktree, databases=lambda: {"easm_dev_x": note}, common=lambda: Path("/repo/.git"),
                                 git=git, out=out, projects=dict, pull_requests=lambda: requests):
            return [(why, wait) for _, _, why, wait in worktree.leftovers()]

    def test_a_worktree_that_is_gone(self):
        self.assertEqual(self.left(), [("its worktree is gone", None)])
        self.assertEqual(self.left(clone="/another/.git"), [("its worktree is gone", None)])

    def test_a_folder_that_is_no_worktree_any_more(self):
        self.assertEqual(self.left(worktree="/"), [("its worktree is gone", None)])
        self.assertEqual(self.left(worktree="/", clone="/another/.git"), [])  # that clone knows, we don't

    def test_what_is_in_use_waits(self):
        self.assertEqual(self.left(active=True), [("its worktree is gone", "something runs in it")])
        self.assertEqual(self.left(since_up=10), [("its worktree is gone", "it was just used")])
        merged = {"b": [{"state": "MERGED", "number": 1, "headRefOid": "c1"}]}
        self.assertEqual(self.left(merged, worktree=tempfile.gettempdir(), quiet=10),
                         [("pull request #1 is merged", "it was just used")])

    def test_a_worker_that_was_left_running_does_not_keep_its_database(self):
        self.assertEqual(self.left(quiet=1), [("its worktree is gone", None)])

    def test_a_pull_request_that_is_over(self):
        here = tempfile.gettempdir()

        def one(state, number=1, head="c1"):
            return {"state": state, "number": number, "headRefOid": head}

        for requests, expected in (
                (None, []), ({}, []), ({"other": [one("MERGED")]}, []), ({"b": [one("OPEN")]}, []),
                ({"b": [one("MERGED")]}, [("pull request #1 is merged", None)]),
                ({"b": [one("CLOSED")]}, [("pull request #1 is closed", None)]),
                ({"b": [one("MERGED"), one("OPEN", 2)]}, []),
                ({"b": [one("MERGED", head="c0")]}, [])):  # there is new work on the branch
            with self.subTest(requests):
                self.assertEqual(self.left(requests, worktree=here), expected)

    def test_a_folder_that_we_may_not_see_is_not_gone(self):
        with mock.patch.object(os, "stat", side_effect=PermissionError):
            self.assertFalse(worktree.is_gone("/secret"))

    def test_only_our_own_names_are_ever_removed(self):
        with mock.patch.object(worktree, "out") as out, mock.patch.object(worktree, "psql") as psql:
            for project in ("easm-replay", "fundinggraph", "easm-dev-1", "easm-dev-00000001x", ""):
                with self.subTest(project), self.assertRaises(worktree.Failed):
                    worktree.remove(project, None, "x")
            out.assert_not_called()
            out.return_value = ""
            for database in ("easm", "easm_tpl_schema_1", "easm_dev_x; DROP DATABASE easm"):
                with self.subTest(database), self.assertRaises(worktree.Failed):
                    worktree.remove("easm-dev-00000001", database, "x")
            psql.assert_not_called()

    def test_a_database_without_our_note_is_none_of_ours(self):
        def row(name, note):
            return json.dumps({"name": name, "note": note, "size": 1, "active": False, "idle": None})

        note = json.dumps({"project": "easm-dev-00000001", "worktree": "/w", "clone": "/c", "branch": "b", "used": time.time()})
        rows = "\n".join([row("easm_dev_a", None), row("easm_dev_b", "by hand"), row("easm_dev_c", "{}"), row("easm_dev_d", note)])
        with mock.patch.multiple(worktree, running=lambda: True, psql=lambda *_: rows):
            self.assertEqual(list(worktree.databases()), ["easm_dev_d"])


class Refusal(unittest.TestCase):
    """The tests write and drop, so they only do it to a server that is made for that."""

    def test_an_address_elsewhere_is_refused_without_a_connection(self):
        with mock.patch("psycopg.connect") as connect, mock.patch.dict(os.environ):
            for variable in ("PGHOST", "PGHOSTADDR", "PGSERVICE"):
                os.environ.pop(variable, None)
            for dsn in ("postgresql://u:hunter2@prod-db.example.invalid/easm", "host=192.0.2.1", "service=prod",
                        "host=127.0.0.1,prod-db.example.invalid", "host=localhost hostaddr=192.0.2.1", "host='hunter2"):
                with self.subTest(dsn), self.assertRaises(server.Refused) as caught:
                    server.check(dsn)
                self.assertNotIn("hunter2", str(caught.exception))
            for dsn in ("postgresql://u@127.0.0.1:25432/easm", "host=db", "host=/run/postgresql", "dbname=easm"):
                server.check(dsn)
            os.environ["PGHOST"] = "prod-db.example.invalid"
            with self.assertRaises(server.Refused):
                server.check("dbname=easm")
            connect.assert_not_called()

    def test_a_server_here_that_keeps_its_data_is_refused(self):
        conn = mock.Mock()
        conn.execute.return_value.fetchone.return_value = ("on",)
        with self.assertRaisesRegex(server.Refused, "keeps its data"):
            server.check("host=127.0.0.1", conn)
        conn.execute.return_value.fetchone.return_value = ("off",)
        server.check("host=127.0.0.1", conn)

    def test_pytest_does_not_start(self):
        done = subprocess.run([sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "tests/test_guard.py"], cwd=ROOT,
                              capture_output=True, text=True,
                              env={**os.environ, "EASM_TEST_DATABASE_URL": "postgresql://u:hunter2@prod-db.example.invalid/x"})
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("not prod-db.example.invalid", done.stderr)
        self.assertNotIn("hunter2", done.stdout + done.stderr)


@unittest.skipUnless(server.fcntl, "no turns on Windows")
class Turns(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder, self.said = Path(folder.name), []

    def other(self):
        """Another process that has a turn, until it is killed."""
        run = subprocess.Popen([sys.executable, "-c", "import sys, time, pathlib, server\n"
                                "held = server.turn(folder=pathlib.Path(sys.argv[1]), limit=9)\nprint('has it', flush=True)\n"
                                "time.sleep(60)", self.folder], cwd=ROOT / "tests", stdout=subprocess.PIPE, text=True)
        self.addCleanup(run.stdout.close)
        self.addCleanup(run.wait)
        self.addCleanup(run.kill)
        self.assertEqual(run.stdout.readline(), "has it\n")
        return run

    def take(self, limit):
        return contextlib.closing(server.turn(self.said.append, self.folder, limit, pause=0.01))

    def test_the_next_waits_and_says_how_many_are_ahead(self):
        first, second = self.other(), self.other()

        def say(text):
            self.said.append(text)
            (first if len(self.said) == 1 else second).kill()  # also what a crash looks like

        with contextlib.closing(server.turn(say, self.folder, 1, pause=0.01)):
            self.assertEqual([text.split(":")[1].split(",")[0] for text in self.said],
                             [" 2 test runs are ahead", " 1 test runs are ahead"])

    def test_nobody_waits_below_the_limit(self):
        self.other()
        with self.take(2):
            self.assertEqual(self.said, [])

    def test_a_turn_ends_when_it_is_closed(self):
        with self.take(1):
            pass
        with self.take(1):
            self.assertEqual(self.said, [])

    def test_the_numbers_fit_the_computer(self):
        for cores, workers, runs in ((1, 1, 1), (2, 2, 1), (4, 4, 1), (8, 4, 2), (28, 14, 2)):
            with self.subTest(cores), mock.patch.object(server, "CORES", cores), mock.patch.dict(os.environ):
                os.environ.pop("EASM_TEST_RUNS", None)
                self.assertEqual((server.workers(), server.runs()), (workers, runs))
                os.environ["EASM_TEST_RUNS"] = "3"
                self.assertEqual(server.runs(), 3)


class Status(unittest.TestCase):
    def test_another_postgres_is_named(self):
        rows = "easm-test-db-1\tpostgres:16-trixie\teasm-test\ncopy-1\tpostgres:16\t\nweb\tnginx\tx\nlab\tpostgres:16\teasm-lab-1"
        text = io.StringIO()
        with mock.patch.multiple(worktree, databases=dict, running=lambda: False, out=lambda *_, **__: rows), \
                contextlib.redirect_stdout(text):
            worktree.status()
        self.assertEqual([line for line in text.getvalue().splitlines() if "WARNING" in line],
                         ["WARNING: another PostgreSQL is running: copy-1 (no project)"])
