"""The table of services: written together with the State, and only where something changed."""
import concurrent.futures
import contextlib
import csv
import datetime as dt
import io
import json
import unittest
from pathlib import Path
from unittest import mock

import psycopg
import support
from test_recon_services import certificate, page, software as detected
from test_recon_view import host, problem, site
from test_state import FIRST, ME, NOW, SECOND, SHOTS, Case, picture

from easm import db, replay, runs, services, state, targets
from easm.recon import KitError, exports, technology, view


def runs_at(provider):
    """`network` of a row, as recon.ranges tells it."""
    return {"provider": provider, "region": "eu-1", "shared": False}


def row(name, port, **changes):
    """A row as recon.services.rows makes it."""
    return {
        "host": name, "port": port, "domain": "corp.test", "ips": [], "network": None, "url": "", "title": "",
        "status": None, "src": "", "sites": [], "tech": [], "host_tech": [], "issues": [], "score": 0,
        "mine": "unsure", "tags": [], "cloud": None, "first_seen": "2026-01-11T00:00:00Z",
        "last_seen": "2026-01-12T00:00:00Z", "new": False, "seen": "here", "cname": [], "redirect": "", "server": "",
        "tls": {"state": "unknown", "why": "no_scan", "at": None}, "protocols": None, **changes,
    }  # fmt: skip


def read(days=80, **facts):
    """`tls` of a row whose certificate was read and ends in so many days."""
    return {"tls": {"state": "read", "why": "", "at": "2026-01-12T00:00:00Z", "not_after": in_days(days), "issuer": "Example CA",
                    "sha256": "a" * 64, "self_signed": False, **facts}}


def unread(state):
    return {"tls": {"state": state, "why": "", "at": "2026-01-12T00:00:00Z"}}


class Columns(unittest.TestCase):
    def test_what_is_searched_and_filtered(self):
        found = services.columns(row(
            "www.corp.test", 443, url="https://www.corp.test/Shop", title="Our Shop", ips=["192.0.2.1"],
            network=runs_at("aws"),
            tech=[{"name": "PHP", "version": "8.1"}, {"name": "PHP", "version": "8.2"}, {"name": "Nginx", "version": ""}],
            tags=["Berlin"], issues=[{"id": "x", "title": "Exposed .git", "severity": "HIGH", "score": 70}], score=70,
            mine="confirmed", new=True))
        self.assertEqual(found["search"], "www.corp.test https://www.corp.test/shop our shop 192.0.2.1 php 8.1 php 8.2 "
                                          "nginx berlin exposed .git")
        self.assertEqual(found["tech"], ["nginx", "php"])  # once each, or a group would count the service twice
        self.assertEqual((found["network"], found["ownership"], found["issues"], found["is_new"]),
                         ("aws", "confirmed", 1, True))

    def test_labels_are_found_by_plain_words_unless_somebody_hid_them(self):
        found = services.columns(row("a.corp.test", 443, labels=labeled("Sign-in", "Test or old"), hidden_labels=labeled("Mail")))
        self.assertEqual((found["labels"], found["search"]), (["Sign-in", "Test or old"], "a.corp.test sign-in test or old"))

    def test_the_search_knows_certificates_and_aliases_as_well_as_labels_and_every_spelling(self):
        tech = [{"name": "Apache HTTP Server", "raw": ["httpd"], "version": "2.4"}]
        found = services.columns(row("a.corp.test", 443, **read(issuer="Example CA"), cname=["edge.cdn.test"], tech=tech,
                                     labels=labeled("Sign-in"), categories=["server"]))
        self.assertEqual(found["search"], "a.corp.test edge.cdn.test httpd 2.4 apache http server 2.4 sign-in example ca")
        self.assertEqual((found["cname"], found["categories"], found["labels"], found["tls_issuer"]),
                         (["edge.cdn.test"], ["server"], ["Sign-in"], "Example CA"))

    def test_a_table_for_people_has_each_column_once(self):
        self.assertEqual(len(set(exports.SERVICE_COLUMNS)), len(exports.SERVICE_COLUMNS))
        self.assertLessEqual({"labels", "technologies", "certificate", "certificate_ends", "certificate_issuer"},
                             set(exports.SERVICE_COLUMNS))

    def test_a_table_for_people_names_the_provider(self):
        [found] = csv.DictReader(io.StringIO(exports.services_csv([row("a.corp.test", 22, network=runs_at("aws"))])
                                             .removeprefix("\ufeff")))
        self.assertEqual(found["network"], "aws")

    def test_a_table_for_people_says_which_are_gone(self):
        rows = [row("a.corp.test", 22, seen=seen) for seen in ("here", "unseen", "gone")]
        found = csv.DictReader(io.StringIO(exports.services_csv(rows).removeprefix("\ufeff")))
        self.assertEqual([r["seen"] for r in found], ["here", "not seen", "gone"])

    def test_a_table_for_people_names_the_labels(self):
        text = exports.services_csv([row("a.corp.test", 22, labels=labeled("Sign-in", "API"), hidden_labels=labeled("Mail"))])
        [found] = csv.DictReader(io.StringIO(text.removeprefix("\ufeff")))
        self.assertEqual(found["labels"], "Sign-in; API")

    def test_what_later_scans_will_tell(self):
        found = services.columns(row("a.corp.test", 22))
        self.assertEqual((found["present"], found["tls_state"], found["cname"], found["labels"], found["changed_at"]),
                         (True, "unknown", [], [], None))
        gone = services.columns(row("a.corp.test", 22, seen="gone", cname=["b.test"], **read()))
        self.assertEqual((gone["present"], gone["tls_state"], gone["cname"]), (False, "read", ["b.test"]))
        self.assertTrue(services.columns(row("a.corp.test", 22, seen="unseen"))["present"])

    def test_aliases_and_issuers_are_found_by_plain_words(self):
        found = services.columns(row("a.corp.test", 443, cname=["Shop.cdn.test", "edge.cdn.test"], **read(issuer="Example CA", sha256="b" * 64)))
        self.assertEqual((found["cname"], found["tls_state"], found["tls_issuer"], found["tls_sha256"], found["tls_self_signed"]),
                         (["Shop.cdn.test", "edge.cdn.test"], "read", "Example CA", "b" * 64, False))
        self.assertEqual(found["search"], "a.corp.test shop.cdn.test edge.cdn.test example ca")
        unknown = services.columns(row("a.corp.test", 443, cname=None, **unread("silent")))  # aliases without an order
        self.assertEqual((unknown["cname"], unknown["tls_state"], unknown["tls_not_after"], unknown["tls_self_signed"], unknown["search"]),
                         ([], "silent", None, None, "a.corp.test"))

    def test_a_table_for_people_tells_not_read_from_not_encrypted(self):
        end = read(-3)
        rows = [row("a.corp.test", 443, **end), *(row("b.corp.test", 443, **unread(state)) for state in ("silent", "unknown", "none"))]
        found = list(csv.DictReader(io.StringIO(exports.services_csv(rows).removeprefix("\ufeff"))))
        self.assertEqual([(r["certificate"], r["certificate_ends"], r["certificate_issuer"]) for r in found],
                         [("read", end["tls"]["not_after"], "Example CA"), ("not read", "", ""), ("not read", "", ""), ("not encrypted", "", "")])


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

    def test_asset_details_survive_a_new_projection(self):
        name, file = "www.corp.test", f"{SHOTS}/alternate.jpeg"
        alternate = f"http://{name}:443/"
        shot = picture(name, file)
        shot["data_json"]["url"] = alternate
        facts = {"modules": ["certificate"], "tls": [certificate()], "findings": [], "failed": {}}
        image = (Path(view.__file__).parent / "demo_shots/booking.jpg").read_bytes()
        self.scan(FIRST, host(name), site(name, "Before"))
        self.scan(SECOND, host(name), site(name, "Sign in"), page(alternate, 443, 200, "Alternate"), shot,
                  detected("http_server:2.4", f"https://{name}/"), detected("openssh"),
                  files={file: image, "kit.json": json.dumps(facts).encode()})
        self.record("assets", lambda r: {name: {"mine": "yes", "tags": ["Shop"], "hidden": ["public-site"],
                                                 "at": "2026-01-01"}})
        self.ready()
        saved = services.one(self.conn, self.t, "corp", name, 443)
        src = view.shot(self.t, "corp", SECOND, file)
        self.assertEqual((saved["title"], saved["src"]), ("Sign in", src))
        self.assertEqual([s["src"] for s in saved["sites"]], ["", src])
        self.assertEqual(runs.read_file(self.conn, self.store, self.t, SECOND, file), image)
        self.assertEqual(saved["tech"][0]["raw"], ["http_server"])
        self.assertEqual(saved["host_tech"][0]["name"], "OpenSSH")
        self.assertEqual(saved["labels"][0]["id"], "sign-in")
        self.assertEqual(saved["hidden_labels"][0]["id"], "public-site")
        self.assertEqual(saved["tls"]["names"], [name])
        self.assertIn("title", [c["what"] for c in saved["changes"]])

        with db.connect(support.database()["worker"], self.t) as conn:
            projection = replay.start(conn, self.t)
            replay.run(conn, self.store, self.t, projection)
            replay.promote(conn, self.t, projection)
        for table in ("services", "target_states"):
            self.admin.execute(f"DELETE FROM {table} WHERE tenant=%s", (self.t,))
        self.ready()
        filters = {"tag": ["Shop"], "mine": ["confirmed"], "tech": ["apache"], "picture": ["yes"],
                   "sha256": ["a" * 64], "tracked": ["yes"], "label": ["Sign-in"]}
        self.assertEqual(services.search(self.conn, self.t, "corp", filters)["rows"], [saved])
        self.assertEqual(services.changes(self.conn, self.t, "corp", filters)["total"], len(saved["changes"]))
        self.assertEqual(services.groups(self.conn, self.t, "corp", {}, "label")[0]["value"], "Sign-in")
        targets.create(self.conn, self.t, "second", "Second", "owned", *ME)
        self.assertEqual(services.changes(self.conn, self.t, "second", {})["total"], 0)
        other, conn = self.tenant()
        self.assertIsNone(runs.read_file(conn, self.store, self.t, SECOND, file))
        self.assertEqual(services.changes(conn, self.t, "corp", {})["total"], 0)
        self.assertEqual(services.changes(self.admin, other, "corp", {})["total"], 0)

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
            state._saved.kept.clear()  # as in a process that did not save these rows
            with self.builds() as made:
                self.ready()
        self.assertEqual(made, ["corp"])

    def test_one_unreadable_picture_does_not_build_for_every_request(self):
        self.pictures()
        self.no_store()
        with self.assertLogs(state.log, "WARNING"), self.builds() as made:
            for _ in range(10):
                self.ready()
            self.assertEqual(made, ["corp"])
            self.record("assets", lambda r: {"www.corp.test": {"mine": "yes", "tags": ["shop"], "at": "2026-01-01"}})
            self.ready()
            self.ready()
            self.assertEqual(made, ["corp"] * 2)  # what changed is built
            self.state()
            self.assertEqual(made, ["corp"] * 3)  # and the State tries the picture again
            with mock.patch.object(state.time, "monotonic", return_value=state.time.monotonic() + state.SAVED_SECONDS + 1):
                self.ready()
            self.assertEqual(made, ["corp"] * 4)

    def test_rows_that_another_process_saved_are_not_vouched_for(self):
        self.pictures()
        self.no_store()
        with self.assertLogs(state.log, "WARNING"), self.builds() as made:
            self.ready()
            for rows in ([row("www.corp.test", 443, title="Old")], []):  # it began earlier, ended later and lost a picture too
                services.save(self.conn, self.t, "corp", rows)
                self.ready()
                self.assertEqual(set(self.kept()), {"www.corp.test:443"})
        self.assertEqual(made, ["corp"] * 3)

    def test_a_long_save_does_not_fail_the_next_one(self):
        rows, waits = [row("a.corp.test", 443)], {**db.TIMEOUTS, "lock_timeout": "100ms"}
        first = db.connect(support.database()["app"], self.t)
        self.addCleanup(first.close)
        with db.pool(support.database()["app"], max_size=1) as pool, mock.patch.object(db, "TIMEOUTS", waits), \
                concurrent.futures.ThreadPoolExecutor(1) as other:
            def second():
                with db.scope(pool, tenant=self.t) as conn:
                    return services.save(conn, self.t, "corp", [{**rows[0], "title": "New"}])

            with first.transaction():
                services.save(first, self.t, "corp", rows)
                saving = other.submit(second)
                with self.assertRaises(concurrent.futures.TimeoutError):
                    saving.result(0.5)  # it waits, for longer than others may
            self.assertEqual(saving.result(10), 1)
            with db.scope(pool, tenant=self.t) as conn:
                self.assertEqual(conn.execute("SHOW lock_timeout").fetchone(), ("100ms",))
        self.assertEqual(self.conn.execute("SELECT title FROM services WHERE tenant=%s", (self.t,)).fetchall(), [("New",)])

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
            self.assertEqual(services.save(self.conn, self.t, "corp", iter(rows)), 5)
            self.assertEqual(services.save(self.conn, self.t, "corp", rows), 0)
            self.assertEqual(services.save(self.conn, self.t, "corp", [{**rows[0], "title": "New"}, *rows[1:3]]), 3)
        self.assertEqual(set(self.kept()), {"h0.corp.test:443", "h1.corp.test:443", "h2.corp.test:443"})
        self.assertEqual(services.save(self.conn, self.t, "corp", []), 3)


def software(*names):
    """The software of a row, from texts such as "nginx 1.25"."""
    return [{"name": name.partition(" ")[0], "version": name.partition(" ")[2]} for name in names]


def labeled(*names):
    """The labels of a row."""
    return [{"id": name.lower(), "name": name, "why": "It says so"} for name in names]


def in_days(days):
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)).isoformat()


A, B, C = "a.corp.test:443", "b.corp.test:443", "c.corp.test:443"


class Finding(Case):
    def keep(self, *rows, t=None, conn=None):
        services.save(conn or self.conn, t or self.t, "corp", rows)

    def three(self, *changes):
        """a, b and c.corp.test, each with its changes."""
        self.keep(*(row(f"{name}.corp.test", 443, **more) for name, more in zip("abc", changes, strict=True)))

    def hosts(self, sort="name", way=None, **filters):
        filters = {name: value if isinstance(value, list) else [value] for name, value in filters.items()}
        found = services.search(self.conn, self.t, "corp", filters, sort=sort, way=way)
        self.assertEqual(found["total"], len(found["rows"]))
        return [f"{r['host']}:{r['port']}" for r in found["rows"]]

    def check(self, name, *cases):
        for value, wanted in cases:
            with self.subTest(name=name, value=value):
                self.assertEqual(self.hosts(**{name: value}), wanted)

    def groups(self, by, **filters):
        return [(g["value"], g["count"], g["score"]) for g in services.groups(self.conn, self.t, "corp", filters, by)]

    # The search box

    def test_odd_searches_are_no_errors(self):
        self.keep(row("a_b.corp.test", 443, title="100% yours"), row("axb.corp.test", 443, title="it's"))
        one, other = "a_b.corp.test:443", "axb.corp.test:443"
        self.check("q", ("a_b", [one]), ("%", [one]), ("it's", [other]), ('"', [one, other]), ("tag:", [one, other]),
                   ("-tag:", [one, other]), ('tag:""', [one, other]), ("nokey:x", []), ("-a_b", [other]), ("-", []),
                   ("'; DROP TABLE services; --", []), ("ip:nonsense", []), ("port:99999999999999", []),
                   ("status:99999999999999", []), ("port:-1", []), ("cert:nonsense", []), ("title:%", [one]),
                   ("title:_", []), ("\\", []), ("%s %(x)s {}", []), ("a\0_b", [one]), ("\0", []),
                   ("\ud800", []), ("", [one, other]), ("  ", [one, other]))

    def test_words_keys_and_quotes(self):
        self.three({"title": "Our Shop", "tech": software("PHP 8.1"), "tags": ["Berlin"]},
                   {"title": "Shop, ours", "tech": software("nginx"), "labels": labeled("Sign-in page")}, {"status": 404})
        self.check("q", ("SHOP our", [A, B]), ('"our shop"', [A]), ('title:"OUR shop"', [A]), ("title:shop -tech:php", [B]),
                   ("technology:PhP", [A]), ('tech:"php 8"', [A]), ("tag:berl", [A]), ("label:sign", [B]),
                   ("label:berlin", [A]), ("status:4XX", [C]), ("-status:404", [A, B]), ("host:B.corp", [B]),
                   ("domain:corp", [A, B, C]), ("port:443 -shop", [C]), ("port:44", []), ("status:none", [A, B]),
                   ("tech:none", []), ("-title:none", [A, B, C]), ("https://nowhere.test", []))

    def test_without_also_finds_what_has_no_value(self):
        self.three({"network": runs_at("aws"), "cloud": "missing", **read(-1), "cname": ["x.cdn.test"], "ips": ["192.0.2.7"]}, {}, {})
        self.check("q", *((f"-{word}", [B, C]) for word in ("network:AWS", "net:aws", "cloud:missing", "cert:ended",
                                                           "certificate:ended", "issuer:example", "cname:cdn", "ip:192.0.2.0/24")))
        self.check("q", *((word, [A]) for word in ("network:AWS", "net:aws", "cloud:missing", "cert:ended",
                                                   "certificate:ended", "issuer:example", "cname:cdn", "ip:192.0.2.0/24")))

    def test_a_search_has_an_end(self):
        self.keep(row("a.corp.test", 443))
        self.assertEqual(self.hosts(q="corp " * services.MOST_WORDS), [A])
        self.assertEqual(self.hosts(title=["x"] * services.MOST_VALUES), [])
        for filters in ({"q": ["x " * (services.MOST_WORDS + 1)]}, {"q": ["x"] * (services.MOST_WORDS + 1)},
                        {"q": ["x" * (services.LONGEST + 1)]}, {"title": ["x"] * (services.MOST_VALUES + 1)}):
            with self.assertRaises(KitError):
                services.search(self.conn, self.t, "corp", filters)

    # Filters

    def test_every_spelling_of_a_technology(self):
        def apache(raw):
            return [{**technology.about(raw), "version": "2.4.49", "raw": [raw]}]

        self.three({"tech": apache("http_server"), "categories": ["server"]},
                   {"tech": apache("Apache HTTP Server"), "categories": ["server"]}, {"tech": software("made_up 1")})
        self.check("tech", *((name, [A, B]) for name in ("apache", "http_server", "HTTPD", "Apache HTTP Server")),
                   ("made_up", [C]), (["apache", "made_up"], [A, B, C]), ("", []))
        self.check("q", *((f"tech:{name}", [A, B]) for name in (
            "apache", "httpd", "http_server", '"apache http server"', '"apache 2.4"', '"httpd 2.4"', '"HTTP server 2.4.49"')),
                   ('tech:"apache 2.5"', []), ("-tech:httpd", [C]), ("tech:made_up", [C]),
                   ("http_server", [A]), ('"http_server 2.4.49"', [A]), ('"apache http server 2.4"', [A, B]))
        self.assertEqual(self.groups("tech"), [("apache http server", 2, 0), ("made_up", 1, 0)])
        self.assertEqual(self.groups("category"), [("server", 2, 0), (None, 1, 0)])

    def test_addresses_of_both_kinds(self):
        self.keep(row("a.corp.test", 443, ips=["192.0.2.7", "2001:db8::7"]), row("b.corp.test", 443, ips=["198.51.100.1"]),
                  row("c.corp.test", 443), row("fe80::1%eth0", 443, ips=["fe80::1%eth0"]))
        self.check("ip", *((ip, [A]) for ip in ("192.0.2.7", "192.0.2.0/24", "192.0.2.9/24", "2001:db8::7", "2001:db8::/32",
                                                "2001:DB8:0::7")),
                   ("", [C]), (["", "198.51.100.1"], [B, C]), ("none", []), ("192.0.2.0/99", []), ("fe80::1%eth0", ["fe80::1%eth0:443"]))
        self.check("q", ("ip:2001:db8::/32", [A]), ("2001:db8::7", [A]), ("ip:2001:db8::7", [A]))

    def test_exact_values_without_regard_to_case(self):
        self.three({"title": "Our Shop", "network": runs_at("aws"), **read(), "cname": ["x.cdn.test", "Y.cdn.test"],
                    "tech": software("PHP 8.1"), "categories": ["language"], "labels": labeled("Login"), "tags": ["Berlin"],
                    "domain": "one.test", "cloud": "missing", "mine": "confirmed"},
                   {"title": "Shop"}, {"domain": "", "title": "ΟΔΟΣ İ"})
        for name, value in (("title", "our shop"), ("network", "AWS"), ("issuer", "example ca"), ("cname", "y.CDN.test"),
                            ("tech", "Php"), ("category", "language"), ("label", "login"), ("tag", "BERLIN"),
                            ("domain", "ONE.test"), ("cloud", "missing"), ("mine", "confirmed"), ("host", "A.corp.test")):
            self.check(name, (value, [A]), (value[:-1], []), ([value, "nothing"], [A]))
        self.check("title", ("ΟΔΟΣ İ", [C]), ("our%", []), ("a\0b", []))
        self.check("domain", ("", [C]), ("none", []))
        for name in ("network", "issuer", "cname", "tech", "category", "label", "tag", "cloud"):
            self.check(name, ("", [B, C]), ("none", []), (["", "nothing"], [B, C]))
        self.assertEqual(self.hosts(title=["shop"], mine=["unsure"]), [B])
        self.assertEqual(self.hosts(title=["shop"], mine=["confirmed"]), [])
        self.assertEqual(self.hosts(tech=[]), [A, B, C])
        self.assertEqual(self.hosts(tech=["\0"]), [])  # not the empty text, which asks for those without software

    def test_a_value_that_is_the_word_none(self):
        self.three({"title": "none", "tags": ["None"], "tech": software("None 1")}, {"title": "None of yours"}, {})
        self.check("title", ("none", [A]), ("NONE", [A]), ("", [C]), (["", "none"], [A, C]))
        self.check("tag", ("none", [A]), ("", [B, C]))
        self.check("tech", ("none", [A]), ("", [B, C]))
        self.check("q", ("title:none", [A, B]), ("-title:none", [C]), ("tag:none", [A]), ("label:none", [A]), ("tech:none", [A]),
                   ("status:none", [A, B, C]), ("cert:none", []), ("-tag:none", [B, C]))

    def test_an_empty_text_is_no_value(self):
        empty = {name: [""] for name in ("tags", "categories", "cname")}
        self.three({**empty, "labels": labeled(""), "tech": software(""), "network": runs_at(""), **read(issuer=""), "cloud": "", "mine": ""},
                   {**{name: ["", "x"] for name in empty}, "labels": labeled("", "x"), "tech": software("", "x"), "network": runs_at("x"), **read(issuer="x"),
                    "cloud": "x", "mine": "x"}, {"mine": "x"})
        for name in ("tag", "label", "category", "cname", "tech", "network", "issuer", "cloud"):
            self.check(name, ("", [A, C]), ("x", [B]))
            if name in services.GROUPS:
                self.assertEqual(self.groups(name), [(None, 2, 0), ("x", 1, 0)], name)
        self.check("mine", ("", [A]))

    def test_priority_status_and_port(self):
        self.keep(*(row(f"s{score:03}.corp.test", 443, score=score) for score in (0, 1, 34, 35, 59, 60, 79, 80, 100)))
        for name, wanted in (("critical", (80, 100)), ("high", (60, 79)), ("medium", (35, 59)), ("low", (1, 34)), ("none", (0,)), ("", (0,)),
                             ("nonsense", ())):
            self.check("priority", (name, [f"s{score:03}.corp.test:443" for score in wanted]))
        self.keep(row("a.corp.test", 443, status=200), row("b.corp.test", 443, status=404), row("c.corp.test", 443),
                  row("a.corp.test", 22))
        ssh = "a.corp.test:22"
        self.check("status", ("2xx", [A]), ("200", [A]), (["200", "4XX"], [A, B]), ("none", [ssh, C]), ("", [ssh, C]), ("20", []))
        self.check("port", ("22", [ssh]), (22, [ssh]), ("9" * 40, []), ("none", []))

    def test_certificates(self):
        self.keep(*(row(f"{name}.corp.test", 443, **more) for name, more in {
            "ended": read(-1), "soon": read(29), "later": read(31, self_signed=True),
            "plain": unread("none"), "silent": unread("silent"), "unknown": unread("unknown"),
        }.items()))
        for value, wanted in (("ended", ["ended"]), ("soon", ["soon"]), ("later", ["later"]), ("self", ["later"]),
                              ("plain", ["plain"]), ("unread", ["silent", "unknown"]), ("none", ["plain"]), ("", ["plain"]),
                              (["ended", "soon"], ["ended", "soon"])):
            self.check("cert", (value, [f"{name}.corp.test:443" for name in wanted]))
        self.assertEqual({(value, count) for value, count, _ in self.groups("cert")},
                         {("ended", 1), ("soon", 1), ("later", 1), ("self", 1), ("plain", 1), ("unread", 2)})

    def test_the_border_of_30_days(self):
        self.three(read(), read(), read())
        with self.conn.transaction():  # in which now() stands still
            for name, left in (("a", "30 days"), ("b", "30 days 1 microsecond"), ("c", "0")):
                self.conn.execute("UPDATE services SET tls_not_after=now() + %s::interval WHERE tenant=%s AND host=%s",
                                  (left, self.t, f"{name}.corp.test"))
            self.check("cert", ("soon", [A, C]), ("later", [B]), ("ended", []))
            self.assertEqual(self.groups("cert"), [("soon", 2, 0), ("later", 1, 0)])

    def test_a_certificate_comes_nearer_to_its_end_without_a_new_row(self):
        """The day of the request counts. No row is written because a day has passed."""
        rows = [row("a.corp.test", 443, **read(31)), row("b.corp.test", 443, **read(29))]
        services.save(self.conn, self.t, "corp", rows)
        self.assertEqual((self.hosts(cert="soon"), self.hosts(cert="later")), ([B], [A]))
        # The clock of PostgreSQL can't be set, so two days pass by moving the one column that the filter reads.
        self.conn.execute("UPDATE services SET tls_not_after=tls_not_after - interval '2 days' WHERE tenant=%s", (self.t,))
        self.assertEqual(self.hosts(cert="soon"), [A, B])
        self.assertEqual([g[:2] for g in self.groups("cert")], [("soon", 2)])

    def test_services_with_the_same_certificate(self):
        self.three(read(sha256="a" * 64), read(sha256="b" * 64), read(sha256="a" * 64))
        self.check("sha256", ("a" * 64, [A, C]), ("a" * 63, []))

    def test_yes_and_no(self):
        self.three({"url": "https://a.corp.test/", "src": "/a.jpeg", "new": True}, {}, {})
        for name in ("web", "picture", "new"):
            self.check(name, ("yes", [A]), ("no", [B, C]), (["yes", "no"], [A, B, C]), ("maybe", []))

    def test_gone_ones_are_left_out_until_somebody_asks(self):
        self.three({"seen": "gone", "title": "Shop", "tags": ["x"]}, {"seen": "unseen"}, {"seen": "here"})
        self.check("gone", ("yes", [A]), ("no", [B, C]), (["yes", "no"], [A, B, C]), ("maybe", []), ([], [B, C]))
        self.check("title", ("Shop", []))
        self.check("q", ("shop", []))
        found = services.search(self.conn, self.t, "corp", {})
        self.assertEqual((len(found["rows"]), found["total"], found["hosts"]), (2, 2, 2))
        self.assertEqual(self.groups("host"), [("b.corp.test", 1, 0), ("c.corp.test", 1, 0)])
        self.assertEqual(self.groups("tag", gone=["yes"]), [("x", 1, 0)])
        known = services.known(self.conn, self.t, "corp")
        self.assertEqual((known["total"], {"tag", "title"} & set(known["groups"])), (2, set()))
        with self.conn.transaction():
            self.assertEqual([r["host"] for r in services.every(self.conn, self.t, "corp", {}, sort="name")],
                             ["b.corp.test", "c.corp.test"])
            self.assertEqual(len(list(services.every(self.conn, self.t, "corp", {"gone": ["yes", "no"]}))), 3)
        self.assertEqual(services.one(self.conn, self.t, "corp", "a.corp.test", 443)["seen"], "gone")

    def test_a_gone_certificate_ends_nowhere_in_the_list(self):
        self.three({"seen": "gone", **read(10)}, {"seen": "unseen", **read(10)}, read(80))
        self.check("cert", ("soon", [B]))
        self.assertEqual(self.hosts(cert="soon", gone="yes"), [A])
        self.assertEqual(self.groups("cert"), [("later", 1, 0), ("soon", 1, 0)])

    def test_changes_of_all_services_newest_first(self):
        def change(day, what="title", **more):
            return {"at": f"2026-01-{day}T00:00:00Z", "what": what, "before": "a", "after": "b", "sure": True, **more}
        self.three({"seen": "gone", "title": "Shop", "changes": [change("12", "service"), change("10")]},
                   {"changes": [change("12", "status"), change("12"), change("11", sure=False)]}, {})

        def told(offset=0, limit=50, **filters):
            found = services.changes(self.conn, self.t, "corp", filters, offset, limit)
            return [(r["host"][0], r["at"][8:10], r["what"], r["sure"]) for r in found["rows"]], found["total"]
        every = [("a", "12", "service", True), ("b", "12", "status", True), ("b", "12", "title", True),
                 ("b", "11", "title", False), ("a", "10", "title", True)]
        self.assertEqual(told(gone=["yes", "no"]), (every, 5))
        self.assertEqual(told(gone=["yes", "no"], offset=2, limit=2), (every[2:4], 5))
        self.assertEqual(told(gone=["yes", "no"], offset=9), ([], 5))
        self.assertEqual(told(), (every[1:4], 3))  # as the list, which leaves gone ones out
        self.assertEqual(told(q=["shop"], gone=["yes"]), ([every[0], every[4]], 2))
        found = services.changes(self.conn, self.t, "corp", {"gone": ["yes"]})["rows"][0]
        self.assertEqual(found, {"host": "a.corp.test", "port": 443, "title": "Shop", "seen": "gone", **change("12", "service")})

    def test_what_people_have_touched(self):
        self.three({"tracked": True}, {"tracked": False}, {})
        self.check("tracked", ("yes", [A]), ("", [B, C]), (["yes", ""], [A, B, C]))
        self.assertEqual(self.groups("tracked"), [(None, 2, 0), ("yes", 1, 0)])

    def test_ownership_that_nobody_judged_is_not_to_confirm(self):
        self.keep(row("a.corp.test", 443, mine="unsure"), row("b.corp.test", 443, mine=""), row("c.corp.test", 443, mine="verified"))
        self.check("mine", *((state, [f"{name}.corp.test:443"]) for state, name in (("unsure", "a"), ("", "b"), ("verified", "c"))))
        self.assertIn((None, 1, 0), self.groups("mine"))
        table = csv.DictReader(io.StringIO(exports.services_csv([row("b.corp.test", 443, mine="")]).removeprefix("\ufeff")))
        self.assertEqual([line["ownership"] for line in table], [""])

    def test_dates(self):
        self.three({"first_seen": "2026-01-01T00:00:00Z", "last_seen": "2026-02-01T12:00:00Z"},
                   {"first_seen": "2026-01-05T00:00:00Z", "last_seen": "2026-02-02T00:00:00Z",
                    "changed_at": "2026-01-20T00:00:00Z"}, {})
        self.check("seen_since", ("2026-02-02", [B]), ("2026-02-01T12:00:00Z", [A, B]), ("2026-02-01T14:00:00+02:00", [A, B]),
                   (["2026-02-02", "2026-02-01"], [A, B]))
        self.check("first_since", ("2026-01-05", [B, C]), ("9999-12-31", []), ("0001-01-01", [A, B, C]))
        self.check("changed_since", ("2026-01-20", [B]))
        for value in ("yesterday", "2026-02-30", "none", "", "0001-01-01T00:00:00+14:00", "9999-12-31T23:59:59-14:00"):
            with self.subTest(value), self.assertRaises(KitError):
                self.hosts(seen_since=value)
        self.assertEqual(self.hosts(seen_since="2026-01-01T00:00:00+23:59"), [A, B, C])  # PostgreSQL stops at 15:59

    # Sorting and pages

    def test_a_page_past_the_end_knows_the_total(self):
        self.keep(*(row(f"h{n}.corp.test", 443) for n in range(3)))
        self.assertEqual(services.search(self.conn, self.t, "corp", {}, offset=300), {"rows": [], "total": 3, "hosts": 3})

    def test_how_many_hosts_the_services_that_fit_are_on(self):
        self.keep(*(row(f"h{n}.corp.test", port, title="Shop" if n < 2 else "") for n in range(3) for port in (80, 443)),
                  row("2001:db8::7", 443))
        for filters, total, hosts in (({}, 7, 4), ({"title": ["shop"]}, 4, 2), ({"port": ["443"]}, 4, 4), ({"port": ["22"]}, 0, 0)):
            with self.subTest(filters):
                found = services.search(self.conn, self.t, "corp", filters, limit=1)
                self.assertEqual((found["total"], found["hosts"], len(found["rows"])), (total, hosts, min(total, 1)))

    def test_pages_and_nonsense(self):
        self.keep(*(row(f"h{n:03}.corp.test", 443) for n in range(205)))

        def names(**page):
            found = services.search(self.conn, self.t, "corp", {}, **page)
            self.assertEqual(found["total"], 205)
            return [int(r["host"][1:4]) for r in found["rows"]]

        self.assertEqual(names(), list(range(50)))
        self.assertEqual(names(offset=50, limit=3), [50, 51, 52])
        self.assertEqual(names(offset=-5, limit=10**30), list(range(200)))
        self.assertEqual(names(offset=10**30), [])
        self.assertEqual(names(limit=-1), [])

    def test_every_row_as_one_list_while_somebody_saves(self):
        rows = [row(f"h{n}.corp.test", 443, score=n) for n in range(5)]
        self.keep(*rows)
        with db.pool(support.database()["app"], max_size=1) as pool, db.scope(pool, tenant=self.t) as conn, \
                mock.patch.object(services, "BATCH", 2):
            found = services.every(conn, self.t, "corp", {}, "priority", "up")
            first = next(found)
            self.keep(*({**r, "score": 9 - r["score"]} for r in rows[1:]), row("new.corp.test", 443, score=3))
            self.assertEqual([first, *found], rows)
            self.assertEqual(len(list(services.every(conn, self.t, "corp", {"host": ["new.corp.test"]}))), 1)
            with self.assertRaisesRegex(KitError, "sort must be"):
                list(services.every(conn, self.t, "corp", {}, "body"))

    def test_each_sort_and_its_usual_way(self):
        self.three({"score": 5, "title": "b", "status": 404, "ips": ["198.51.100.1"], "domain": "x.test",
                    **read(1), "first_seen": "2026-01-01T00:00:00Z", "last_seen": "2026-01-02T00:00:00Z"},
                   {"score": 70, "title": "A", "status": 200, "ips": ["9.9.9.9"], "domain": "w.test",
                    **read(9), "first_seen": "2026-01-03T00:00:00Z", "last_seen": "2026-01-03T00:00:00Z"},
                   {"score": 5, "title": "c", "status": 500, "ips": ["2001:db8::1"], "domain": "y.test",
                    **read(5), "first_seen": "2026-01-02T00:00:00Z", "last_seen": "2026-01-04T00:00:00Z"})
        wanted = {"priority": (B, A, C), "name": (A, B, C), "host": (A, B, C), "domain": (B, A, C), "ip": (B, A, C),
                  "port": (A, B, C), "title": (B, A, C), "status": (B, A, C), "cert": (A, C, B), "first": (B, C, A),
                  "last": (C, B, A)}
        self.assertEqual(wanted.keys(), services.SORTS.keys())
        for sort, order in wanted.items():
            with self.subTest(sort):
                self.assertEqual(self.hosts(sort=sort), list(order))
                down = sort in ("priority", "first", "last")
                self.assertEqual(self.hosts(sort=sort, way="down" if down else "up"), list(order))
                other = {"priority": [A, C, B], "port": [A, B, C]}.get(sort, list(order[::-1]))  # equal ones stay by name
                self.assertEqual(self.hosts(sort=sort, way="up" if down else "down"), other)

    def test_the_name_goes_with_its_port(self):
        self.keep(row("a.corp.test", 443), row("a.corp.test", 80), row("b.corp.test", 22))
        self.assertEqual(self.hosts(sort="name"), ["a.corp.test:80", A, "b.corp.test:22"])
        self.assertEqual(self.hosts(sort="name", way="down"), ["b.corp.test:22", A, "a.corp.test:80"])
        self.assertEqual(self.hosts(sort="host", way="down"), ["b.corp.test:22", "a.corp.test:80", A])

    def test_empty_values_come_last_both_ways(self):
        self.three({}, {"status": 200, "title": "b", "ips": ["192.0.2.1"], **read(1)},
                   {"status": 404, "title": "c", "ips": ["192.0.2.2"], **read(2)})
        for sort in ("status", "title", "ip", "cert"):
            with self.subTest(sort):
                self.assertEqual(self.hosts(sort=sort, way="up"), [B, C, A])
                self.assertEqual(self.hosts(sort=sort, way="down"), [C, B, A])

    # Groups

    def test_groups(self):
        self.three({"score": 5, "title": "Shop", "status": 200, "tags": ["Berlin", "PCI"], "tech": software("PHP 8.1", "PHP 8.2")},
                   {"score": 70, "title": "shop", "status": 204, "tags": ["berlin"]}, {"status": 301})
        self.assertEqual(self.groups("status"), [("2xx", 2, 70), ("3xx", 1, 0)])
        self.assertEqual(self.groups("tech"), [(None, 2, 70), ("php", 1, 5)])
        self.assertEqual(self.groups("port"), [("443", 3, 70)])
        # One group for both spellings, because the filter finds both
        self.assertEqual([(v and v.lower(), *rest) for v, *rest in self.groups("title")], [("shop", 2, 70), (None, 1, 0)])
        self.assertEqual(self.groups("host", title=["shop"]), [("a.corp.test", 1, 5), ("b.corp.test", 1, 70)])

    def test_groups_of_a_few_words(self):
        self.three({"score": 80, "tags": ["Berlin"], "cloud": "missing", "mine": "unsure", "url": "https://a.corp.test/"},
                   {"score": 34, "mine": ""}, {"mine": ""})
        self.assertEqual(self.groups("priority"), [("critical", 1, 80), ("low", 1, 34), (None, 1, 0)])
        self.assertEqual(self.groups("tag"), [(None, 2, 34), ("Berlin", 1, 80)])
        self.assertEqual(self.groups("cloud"), [(None, 2, 34), ("missing", 1, 80)])
        self.assertEqual(self.groups("mine"), [(None, 2, 34), ("unsure", 1, 80)])
        self.assertEqual(self.groups("web"), [("no", 2, 34), ("yes", 1, 80)])

    def test_which_groups_have_more_than_none(self):
        self.assertEqual(services.known(self.conn, self.t, "corp"), {"total": 0, "groups": []})
        self.keep(row("a.corp.test", 22, domain="", mine=""), row("b.corp.test", 443, domain="", tags=[""]))
        found = services.known(self.conn, self.t, "corp")
        self.assertEqual((found["total"], set(found["groups"])), (2, {"host", "port", "mine", "web", "cert"}))
        self.keep(row("a.corp.test", 443, score=1, labels=labeled("Login"), **read(), ips=["192.0.2.1"], tags=["x"]))
        self.assertEqual(set(services.known(self.conn, self.t, "corp")["groups"]),
                         {"host", "port", "domain", "mine", "web", "cert", "priority", "label", "issuer", "ip", "tag"})
        other, conn = self.tenant()
        self.assertEqual(services.known(conn, other, "corp"), {"total": 0, "groups": []})
        self.assertEqual(services.known(self.conn, other, "corp"), {"total": 0, "groups": []})

    def test_groups_of_addresses_are_those_that_the_filter_names(self):
        """Or a service with a second address elsewhere would make a group that nobody asked for."""
        self.three({"ips": ["10.0.0.4", "198.51.100.9"], "score": 5}, {"ips": ["10.0.15.1", "2001:db8::7"]}, {"ips": []})
        self.assertEqual(self.groups("ip", ip=["10.0.0.0/20"]), [("10.0.0.4", 1, 5), ("10.0.15.1", 1, 0)])
        self.assertEqual(self.groups("ip", ip=["10.0.0.4", "2001:DB8:0::/48"]), [("10.0.0.4", 1, 5), ("2001:db8::7", 1, 0)])
        self.assertEqual(self.groups("ip", ip=["10.0.0.0/28", ""]), [("10.0.0.4", 1, 5), (None, 1, 0)])
        self.assertEqual(self.groups("ip", ip=["nonsense"]), [])
        self.assertEqual(len(self.groups("ip")), 5)
        self.assertEqual(self.groups("port", ip=["10.0.0.0/20"]), [("443", 2, 5)])

    def test_at_most_500_groups(self):
        self.keep(*(row(f"h{n}.corp.test", 443) for n in range(501)))
        self.assertEqual(len(self.groups("host")), 500)

    def test_list_groups_and_filters_agree(self):
        """Every value that a group shows finds exactly as many services as it says."""
        def some(n, every, value, empty):
            return value if n % every else empty

        self.keep(*(row(
            f"h{n % 13}.corp.test", 400 + n, score=n, tracked=n % 3 == 0, domain=some(n, 5, ("corp.test", "Corp.test", "b.test")[n % 3], ""),
            ips=some(n, 4, ["192.0.2.%d" % (n % 3), "2001:db8::%d" % (n % 2)], []), network=some(n, 3, runs_at("aws"), None),
            title=some(n, 6, ("Shop", "SHOP", "100% İ", "it's")[n % 4], ""), status=some(n, 7, 200 + 50 * (n % 6), None),
            tech=some(n, 5, software("PHP 8.1", "PHP 8.2", f"T{n % 3}"), []), categories=some(n, 4, ["web", "language"], []),
            labels=some(n, 3, labeled("Login", "login", f"L{n % 2}"), []), tags=some(n, 3, ["Berlin"], []),
            cname=some(n, 6, ["x.cdn.test", f"Y{n % 2}.cdn.test"], []), cloud=some(n, 4, "missing", None),
            mine=some(n, 5, ("confirmed", "unsure")[n % 2], ""), url=some(n, 3, f"https://h{n}.corp.test/", ""),
            **(read(n - 5, issuer=("CA", "ca", "Other")[n % 3], self_signed=n % 7 == 0) if n % 4 else unread(("none", "silent", "unknown")[n % 3])),
        ) for n in range(40)), *(row(
            f"none{n}.corp.test", 443, title=word, tags=[word], tech=software(word), labels=labeled(word), cname=[word],
            categories=[word], network=runs_at(word), **read(issuer=word), domain=word) for n, word in enumerate(("none", "None"))))
        for by in services.GROUPS:
            groups = services.groups(self.conn, self.t, "corp", {}, by)
            self.assertGreater(len(groups), 1, by)
            self.assertEqual(groups, sorted(groups, key=lambda g: -g["count"]))
            for group in groups:
                found = services.search(self.conn, self.t, "corp", {by: ["" if group["value"] is None else group["value"]]})
                self.assertEqual(found["total"], group["count"], (by, group))
                self.assertEqual(max(r["score"] for r in found["rows"]), group["score"], (by, group))

    # Names, one service, customers

    def test_unknown_names_are_refused(self):
        for bad in ("nonsense", "", "host; DROP TABLE services", "tenant"):
            with self.subTest(bad):
                with self.assertRaises(KitError):
                    services.search(self.conn, self.t, "corp", {bad: ["x"]})
                with self.assertRaises(KitError):
                    services.search(self.conn, self.t, "corp", {bad: []})
                with self.assertRaises(KitError):
                    services.search(self.conn, self.t, "corp", {}, sort=bad)
                with self.assertRaises(KitError):
                    services.search(self.conn, self.t, "corp", {}, way=bad)
                with self.assertRaises(KitError):
                    services.groups(self.conn, self.t, "corp", {}, bad)

    def test_the_names_of_the_design(self):
        self.assertEqual(set(services.FILTERS), set(
            "q priority status tech category label tag domain host port network issuer cname title ip cert sha256 cloud mine web picture tracked new "
            "gone seen_since first_since changed_since".split()))
        self.assertEqual(set(services.GROUPS), set(
            "tech label category tag domain host ip network port status issuer cname title cert priority cloud mine tracked web".split()))

    def test_one_service(self):
        kept = row("2001:db8::7", 443, title="Shop")
        self.keep(kept, row("a.corp.test", 443))
        self.assertEqual(services.one(self.conn, self.t, "corp", "2001:db8::7", 443), kept)
        for name, port in (("2001:db8::7", 80), ("%", 443), ("a.corp.test\0", 1), ("\ud800", 443), ("a.corp.test", 10**30)):
            self.assertIsNone(services.one(self.conn, self.t, "corp", name, port))

    def test_another_customer_has_the_same_target(self):
        other, conn = self.tenant()
        self.keep(row("a.corp.test", 443, title="Ours"))
        self.keep(row("a.corp.test", 443, title="Theirs"), row("b.corp.test", 443), t=other, conn=conn)
        for c, t, title, total in ((self.conn, self.t, "Ours", 1), (conn, other, "Theirs", 2)):
            found = services.search(c, t, "corp", {}, sort="name")
            self.assertEqual((found["total"], found["rows"][0]["title"]), (total, title))
            self.assertEqual(services.groups(c, t, "corp", {}, "port"), [{"value": "443", "count": total, "score": 0}])
            self.assertEqual(services.one(c, t, "corp", "a.corp.test", 443)["title"], title)
        # Row level security holds even when the query names somebody else, and OR in a filter doesn't get around the tenant.
        self.assertEqual(services.search(self.conn, other, "corp", {}), {"rows": [], "total": 0, "hosts": 0})
        self.assertIsNone(services.one(self.conn, other, "corp", "a.corp.test", 443))
        self.assertEqual(services.groups(self.conn, other, "corp", {}, "port"), [])
        self.admin.execute("SET search_path=easm,public")  # nothing hides rows from this one
        self.assertEqual(services.search(self.admin, self.t, "corp", {"tech": ["x", ""], "q": ["ours", "theirs"]})["total"], 1)

    def test_another_target_of_the_same_customer(self):
        targets.create(self.conn, self.t, "second", "Second", "owned", *ME)
        self.keep(row("a.corp.test", 443))
        services.save(self.conn, self.t, "second", [row("b.corp.test", 443)])
        self.assertEqual(self.hosts(), [A])
        self.assertIsNone(services.one(self.conn, self.t, "corp", "b.corp.test", 443))
