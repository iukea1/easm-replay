"""The table of services: written together with the State, and only where something changed."""
import contextlib
import unittest
from pathlib import Path
from unittest import mock

import psycopg
import support
from test_recon_view import host, problem, site
from test_state import FIRST, ME, NOW, SECOND, SHOTS, Case, picture

from easm import db, runs, services, state, targets
from easm.recon import view


def row(name, port, **changes):
    """A row as recon.services.rows makes it."""
    return {
        "host": name, "port": port, "domain": "corp.test", "ips": [], "network": None, "url": "", "title": "",
        "status": None, "src": "", "sites": [], "tech": [], "host_tech": [], "issues": [], "score": 0,
        "mine": "unsure", "tags": [], "cloud": None, "first_seen": "2026-01-11T00:00:00Z",
        "last_seen": "2026-01-12T00:00:00Z", "new": False, **changes,
    }  # fmt: skip


class Columns(unittest.TestCase):
    def test_what_is_searched_and_filtered(self):
        found = services.columns(row(
            "www.corp.test", 443, url="https://www.corp.test/Shop", title="Our Shop", ips=["192.0.2.1"], network="aws",
            tech=[{"name": "PHP", "version": "8.1"}, {"name": "PHP", "version": "8.2"}, {"name": "Nginx", "version": ""}],
            tags=["Berlin"], issues=[{"id": "x", "title": "Exposed .git", "severity": "HIGH", "score": 70}], score=70,
            mine="confirmed", new=True))
        self.assertEqual(found["search"], "www.corp.test https://www.corp.test/shop our shop 192.0.2.1 php 8.1 php 8.2 "
                                          "nginx berlin exposed .git")
        self.assertEqual(found["tech"], ["nginx", "php"])  # once each, or a group would count the service twice
        self.assertEqual((found["network"], found["ownership"], found["issues"], found["is_new"]),
                         ("aws", "confirmed", 1, True))

    def test_what_later_scans_will_tell(self):
        found = services.columns(row("a.corp.test", 22))
        self.assertEqual((found["present"], found["tls_state"], found["cname"], found["labels"], found["changed_at"]),
                         (True, "unknown", [], [], None))
        found = services.columns(row("a.corp.test", 22, present=False, tls_state="read", cname=["b.test"]))
        self.assertEqual((found["present"], found["tls_state"], found["cname"]), (False, "read", ["b.test"]))


class Saving(Case):
    def kept(self):
        return dict(self.conn.execute("SELECT host||':'||port, xmin::text FROM services WHERE tenant=%s",
                                      (self.t,)).fetchall())

    def ready(self, target="corp"):
        with db.pool(support.database()["app"], max_size=1) as pool:
            state.ready(lambda: db.scope(pool, tenant=self.t), self.store, self.t, target, NOW)

    def pictures(self):
        """Two scans of a page with a picture each, so that a State wants to compare them."""
        file = f"{SHOTS}/a.jpeg"
        for name in (FIRST, SECOND):
            self.scan(name, site("www.corp.test"), picture("www.corp.test", file), files={file: b"no picture"})

    def no_store(self):
        """The store is down, and no picture is remembered from before."""
        for patch in (mock.patch.object(runs, "read_file", side_effect=runs.Unreadable("no answer")),
                      mock.patch.object(state, "_signs", state._Recent(10))):
            patch.start()
            self.addCleanup(patch.stop)

    def test_the_rows_come_with_the_state(self):
        self.scan(FIRST, host("www.corp.test", "corp.test"), site("www.corp.test"))
        self.state()
        self.assertEqual(set(self.kept()), {"www.corp.test:443"})

    def test_only_what_changed_is_written(self):
        self.scan(FIRST, host("www.corp.test", "corp.test"), site("www.corp.test"),
                  host("a.corp.test", "corp.test"), site("a.corp.test"))
        self.state()
        before = self.kept()
        self.record("assets", lambda r: {"a.corp.test": {"mine": "yes", "tags": ["shop"], "at": "2026-01-01"}})
        self.state()
        self.assertEqual({k for k, v in self.kept().items() if before[k] != v}, {"a.corp.test:443"})

    def test_a_host_that_is_not_ours_leaves_the_table(self):
        self.scan(FIRST, host("www.corp.test", "corp.test"), site("www.corp.test"))
        self.state()
        self.record("assets", lambda r: {"www.corp.test": {"mine": "no", "tags": [], "at": "2026-01-01"}})
        self.state()
        self.assertEqual(self.kept(), {})

    def test_an_emptied_table_is_filled_again_with_the_next_state(self):
        def rows():
            return self.conn.execute("SELECT * FROM services WHERE tenant=%s ORDER BY host, port", (self.t,)).fetchall()

        self.scan(FIRST, host("www.corp.test", "corp.test"), site("www.corp.test"), problem("a.corp.test"))
        self.state()
        before = rows()
        self.assertEqual(len(before), 2)
        for table in ("services", "target_states"):
            self.admin.execute(f"DELETE FROM {table} WHERE tenant=%s", (self.t,))
        self.state()
        self.assertEqual(rows(), before)

    def test_a_lost_picture_does_not_keep_the_rows_old(self):
        self.pictures()
        self.no_store()
        with self.assertLogs(state.log, "WARNING"):
            self.state()
        self.assertEqual(set(self.kept()), {"www.corp.test:443"})
        self.assertFalse(self.conn.execute("SELECT 1 FROM target_states WHERE tenant=%s", (self.t,)).fetchone())

    def test_rows_without_a_state_never_pass_as_fresh(self):
        # Another process may have saved a newer State while this one computed and lost a picture.
        self.pictures()
        self.state()
        self.no_store()
        with self.assertLogs(state.log, "WARNING"):
            state._build(lambda: contextlib.nullcontext(self.conn), self.store, self.t, "corp", NOW)
            with self.builds() as made:
                self.ready()
        self.assertEqual(made, ["corp"])

    def test_ready_builds_once_and_then_only_looks(self):
        self.scan(FIRST, host("www.corp.test", "corp.test"), site("www.corp.test"))
        with self.builds() as made:
            self.ready()
            self.ready()
        self.assertEqual(made, ["corp"])
        self.assertEqual(set(self.kept()), {"www.corp.test:443"})

    def test_rows_and_state_are_saved_together_or_not_at_all(self):
        self.scan(FIRST, host("www.corp.test", "corp.test"), site("www.corp.test"))
        with mock.patch.object(view, "summary", return_value=float("nan")), self.assertRaises(psycopg.DataError):
            self.state()  # on a connection with autocommit. PostgreSQL refuses the State, after the rows
        self.assertEqual(self.kept(), {})

    def test_a_target_without_scans_or_permission(self):
        targets.create(self.conn, self.t, "empty", "Nothing yet", "supplier", *ME)
        self.ready("empty")
        self.assertEqual(self.kept(), {})

    def test_a_target_that_is_archived_while_its_state_is_built(self):
        self.scan(FIRST, host("www.corp.test", "corp.test"), site("www.corp.test"))
        real = view.body

        def body(ws):
            targets.archive(self.conn, self.t, "corp", *ME)
            return real(ws)

        with mock.patch.object(view, "body", body):
            self.ready()
        with self.assertRaises(LookupError):  # as for the State
            self.ready()

    def test_a_release_that_reads_a_row_differently_reaches_the_table(self):
        rows = [row("a.corp.test", 443), row("b.corp.test", 443)]
        services.save(self.conn, self.t, "corp", rows)
        before, real = self.kept(), services.columns

        def columns(row):  # the same body, but another column. Only one of the rows has a value there
            return {**real(row), "network": "aws" if row["host"] == "a.corp.test" else None}

        with mock.patch.object(services, "columns", columns):
            self.assertEqual(services.save(self.conn, self.t, "corp", rows), 1)
        self.assertEqual({k for k, v in self.kept().items() if before[k] != v}, {"a.corp.test:443"})
        self.assertEqual(self.conn.execute("SELECT network FROM services WHERE tenant=%s ORDER BY host",
                                           (self.t,)).fetchall(), [("aws",), (None,)])

    def test_a_release_that_changes_the_columns_makes_every_state_old(self):
        read, real = [], Path.read_bytes
        with mock.patch.object(Path, "read_bytes", lambda path: read.append(path) or real(path)):
            state._code.__wrapped__()  # without what it remembers
        self.assertIn(Path(services.__file__), read)

    def test_an_address_with_a_zone_does_not_stop_the_others(self):
        self.assertEqual(services.save(self.conn, self.t, "corp", [row("fe80::1%eth0", 22, ips=["fe80::1%eth0"])]), 1)
        self.assertEqual(self.conn.execute("SELECT host(ips[1]), body->'ips'->>0 FROM services WHERE tenant=%s",
                                           (self.t,)).fetchone(), ("fe80::1", "fe80::1%eth0"))

    def test_more_rows_than_one_batch(self):
        rows = [row(f"h{n}.corp.test", 443, ips=["192.0.2.1", "2001:db8::1"]) for n in range(5)]
        with mock.patch.object(services, "BATCH", 2):
            self.assertEqual(services.save(self.conn, self.t, "corp", rows), 5)
            self.assertEqual(services.save(self.conn, self.t, "corp", rows), 0)
            self.assertEqual(services.save(self.conn, self.t, "corp", [{**rows[0], "title": "New"}, *rows[1:3]]), 3)
        self.assertEqual(set(self.kept()), {"h0.corp.test:443", "h1.corp.test:443", "h2.corp.test:443"})
        self.assertEqual(services.save(self.conn, self.t, "corp", []), 3)
