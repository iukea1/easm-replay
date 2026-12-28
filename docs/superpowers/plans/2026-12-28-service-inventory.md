# Service Inventory Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the Assets page into a searchable list with one row per service (host and port), with certificates, labels, technologies and history.

**Architecture:** `recon/services.py` makes plain rows from the scans already loaded for the State. `services.py` keeps them in a new table `services`, written in the same transaction as `target_states`, and answers list, groups, drawer and CSV from it. The page asks for 50 rows at a time. Facts live in `run_snapshots` alone, so the table can be emptied at any time.

**Tech Stack:** Python 3.11+, psycopg 3, FastAPI, PostgreSQL with row level security, plain ES modules without a build step.

**Spec:** [2026-12-28-service-inventory-design.md](../specs/2026-12-28-service-inventory-design.md), approved 2026-12-28. The look: [the prototype](../mockups/ui-redesign/) (Assets).

## Pull requests

Each stage is one pull request from `main`, works on its own, and can be released on its own.

| Stage | Tasks | Needs | People see |
|---|---|---|---|
| A. Table and API | 1-5 | - | nothing yet |
| B. The page | 6-8 | A | the new Assets page |
| C. Certificates | 9-10 | B, and pull request #29 | certificates, aliases, redirects. An admin promotes 1.4.0 once per customer |
| D. Labels and technologies | 11-13 | C | labels with reasons, technology types |
| E. History | 14-15 | B | gone services and changes |

## Global Constraints

- Every query names the tenant, and also relies on row level security. `services` gets the same two policies as `target_states`, plus DELETE.
- Sort columns, filter names and group names come from fixed dicts in the code. Nothing from a request is ever formatted into SQL.
- At most 200 rows per list request. 5,000 services answer in under 300 ms. 50,000 must not break, and saving them must fit the `statement_timeout` of 20 s.
- No database connection is held while a State is computed (`state.fresh` shows how).
- "Not read", "not seen" and "gone" are three different things, on the page and in the data.
- Texts from scans go through `model.clean` (they do, in `model.read`) and reach the page only through `h()`, never as HTML.
- No new kind of issue. Alerts and owner rules use people's tags only, never automatic labels.
- UI: plain ES modules, no build step, nothing loaded from elsewhere, works with keyboard and at 390 px width. Only `api.js` talks to the service.
- Tests: `make test T=...`, then `make lint test` before each push. Never start a PostgreSQL container. Made-up data only. A new shape of data needs its row in `tests/seed.py` and its line in `tests/SEED.md`.
- Comments and texts in the style of the repository: short, plain, and saying why.

## Review Focus

1. A search with `%`, `_`, `'`, a lone `"` or `tag:` and nothing behind it: taken literally or ignored, never an error. (Task 4)
2. IPv6 addresses as hosts, in the drawer's address, in `ip:` filters and in the CSV. (Tasks 4, 5)
3. Page 7 of a list that a new filter cut to two pages: the right total and no rows, and the page goes back to the first. (Tasks 4, 6)
4. A target that was never scanned or has no permission: an empty list that says so, not a 500. (Tasks 5, 6)
5. One tag added to 20 hosts must keep the other tags of each, also in Time Machine, which replays the audit log. (Task 5)

## Decisions made here

- **No country yet.** Nothing we store says it. The address lists know providers and regions only. The column `country` and its filter wait for the offline table of the study (IPtoASN), which the design doesn't include. `network` is the provider (`aws`, `google`, `azure`, `cloudflare`), and from stage C on also what cdncheck said.
- **`ips inet[]` instead of one `ip`,** so that a filter finds the second address too.
- **All columns come with the first migration,** also those that stages C to E fill. One migration instead of four.
- **Software comes from the newest scan that saw some on that service.** Today versions of several scans add up, so a patched server still shows its old one.
- **Software that Shodan names has no port.** It is shown in the drawer under "On this address" and is not counted for a service.
- **Rejected hosts** aren't in the table, as `view.report_runs` drops them. They keep a section on the page with Undo, from the State.
- **"Not right" hides a label for the whole host,** as the design says. (The study proposed one service.)

## Files

| File | Responsible for |
|---|---|
| `src/easm/recon/services.py` (new) | Pure: scans, assets and issues in, service rows out |
| `src/easm/services.py` (new) | The table: save, search, groups, one row |
| `migrations/008_services.sql` (new) | Table, rights, policies |
| `src/easm/recon/labels.py`, `labels.yml` (new) | Pure: one row in, labels with reasons out |
| `src/easm/recon/technology.py`, `technologies.yml` (new) | Pure: name in, spelling, type and sentence out |
| `src/easm/ui/services.js` (new) | The list: search, filters, groups, table, selection |
| `src/easm/ui/service.js` (new) | The drawer of one service |
| `src/easm/ui/tech.js` (new) | 16 icons |
| `src/easm/state.py`, `api.py`, `history.py`, `recon/exports.py`, `recon/assets.py`, `recon/model.py`, `pipeline.py`, `ui/views.js`, `ui/app.js`, `ui/style.css` | Changed where a task says so |

---

## Stage A: table and API

### Task 1: One row per service

**Files:**
- Create: `src/easm/recon/services.py`
- Test: `tests/test_recon_services.py`

**Interfaces:**
- Consumes: `view.Workspace` after `_complete`; `body["assets"]` and `body["issues"]` of `view.body(ws)`; `view.shot`, `view.UNRESOLVED`, `view._finished`; `scope.registrable`; `cloud.with_own(record, ranges).owner(ip)`.
- Produces: `rows(ws, body) -> list[dict]`, sorted by `(host, port)`. Keys of a row:

| Key | Value |
|---|---|
| `host`, `port`, `domain` | `domain` is `registrable(host)`, `""` for an address |
| `ips` | addresses only, sorted; names in `asset["ips"]` are aliases and dropped |
| `network` | `{provider, region, shared}` of the first address that has one, or `None` |
| `url`, `title`, `status`, `src` | of the site that is shown; `""`, `""`, `None`, `""` without one |
| `sites` | all sites of the port, the shown one first: `[{url, title, status, src}]` |
| `tech`, `host_tech` | `[{name, version}]` of the service, and of the address without a port |
| `issues` | unresolved issues of this host and port, worst first: `[{id, title, severity, score}]`; `title` is `issue["playbook"]["title"]` |
| `score` | the worst of them, or 0 |
| `mine`, `tags`, `cloud` | from the asset: `mine["state"]`, `mine["tags"]`, `cloud["verdict"]` or `None` |
| `first_seen`, `last_seen`, `new` | over all finished scans; `new` as in `view._assets`, for the service |

Keys are the union of `ports`, `sites`, software with a port, and places of unresolved issues with a port. An issue is never without a row. The port of software is that of its `url`, else its `port`. Shown site: status below 400 first, then https, then the shortest URL. Details come from the newest scan of each profile, newest first, as in `view._history`.

- [ ] **Step 1: Write the failing tests.** Build scans with `scan`, `host`, `site`, `problem`, `event` and `workspace` of `test_recon_view.py`.

```python
def rows(*runs, **changes):
    ws = workspace(*runs, **changes)
    return {(r["host"], r["port"]): r for r in services.rows(ws, view.body(ws))}

def port(name, number):
    return event("OPEN_TCP_PORT", f"{name}:{number}", f"{name}:{number}", host=name, port=number, module="portscan")

def software(name, url=None, **more):
    data = {"technology": name, **({"url": url} if url else {})}
    return event("TECHNOLOGY", data, f"{name}{url}", host="www.corp.test", module="gowitness", **more)

class Rows(unittest.TestCase):
    def test_one_row_for_each_port(self):
        found = rows(scan("20260101-000000", host("www.corp.test"), site("www.corp.test"), port("www.corp.test", 22)))
        self.assertEqual(set(found), {("www.corp.test", 443), ("www.corp.test", 22)})
        web, ssh = found["www.corp.test", 443], found["www.corp.test", 22]
        self.assertEqual((web["title"], web["status"], web["domain"], web["ips"]), ("Hello", 200, "corp.test", ["192.0.2.1"]))
        self.assertEqual((ssh["title"], ssh["status"], ssh["url"]), ("", None, ""))

    def test_software_belongs_to_its_port(self):
        found = rows(scan("20260101-000000", host("www.corp.test"), site("www.corp.test"), port("www.corp.test", 9090),
                          software("nginx:1.24.0", "https://www.corp.test/"), software("prometheus:2.47", "http://www.corp.test:9090/"),
                          software("openssh")))
        self.assertEqual(found["www.corp.test", 443]["tech"], [{"name": "nginx", "version": "1.24.0"}])
        self.assertEqual(found["www.corp.test", 9090]["tech"], [{"name": "prometheus", "version": "2.47"}])
        self.assertEqual(found["www.corp.test", 443]["host_tech"], [{"name": "openssh", "version": ""}])

    def test_a_patched_server_loses_its_old_version(self):
        old = scan("20260101-000000", host("www.corp.test"), site("www.corp.test"), software("nginx:1.14.0", "https://www.corp.test/"), profile="full")
        new = scan("20260102-000000", host("www.corp.test"), site("www.corp.test"), software("nginx:1.24.0", "https://www.corp.test/"))
        self.assertEqual([t["version"] for t in rows(old, new)["www.corp.test", 443]["tech"]], ["1.24.0"])

    def test_an_issue_always_has_a_row(self):
        found = rows(scan("20260101-000000", host("www.corp.test"), problem("www.corp.test")))  # no port, no site
        row = found["www.corp.test", 443]
        self.assertEqual(len(row["issues"]), 1)
        self.assertEqual(row["score"], row["issues"][0]["score"])
        self.assertGreater(row["score"], 0)

    def test_first_and_last_seen_are_those_of_the_service(self):
        one = scan("20260101-000000", host("www.corp.test"), site("www.corp.test"))
        two = scan("20260102-000000", host("www.corp.test"), site("www.corp.test"), port("www.corp.test", 22))
        found = rows(one, two)
        self.assertEqual([found["www.corp.test", 443][k] for k in ("first_seen", "last_seen", "new")], ["2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z", False])
        self.assertTrue(found["www.corp.test", 22]["new"])
```

Also, each with its own test: the https site that answers 200 is shown before the http one that answers 500, and both are in `sites`; an IPv6 host has `domain == ""`; a rejected host (`records={"assets": {host: {"mine": "no", "tags": []}}}`, with `runs` through `view.report_runs`) has no row; a target without scans gives `[]`.

- [ ] **Step 2: Run them.** `make test T=tests/test_recon_services.py`. Expected: FAIL, no module `easm.recon.services`.
- [ ] **Step 3: Implement `rows(ws, body)`.**
- [ ] **Step 4: Run them again.** Expected: PASS.
- [ ] **Step 5: Commit** `Make one row per service from saved scans`.

### Task 2: The table

**Files:**
- Create: `migrations/008_services.sql`
- Modify: `tests/test_isolation.py` (`GRANTS`: `easm_app` and `easm_worker` get `KEEP | {"DELETE"}` for `services`; a row in `populate`), `tests/seed.py`, `tests/SEED.md`

**Interfaces:**
- Produces: table `services` as below.

- [ ] **Step 1: Change the tests first:** the two lines in `GRANTS`, and the row in `populate`. Run `make test T=tests/test_isolation.py`. Expected: FAIL, no table `services`.
- [ ] **Step 2: Write the migration.**

```sql
SET search_path=easm,public;
-- A cache like target_states: one row for each host and port, made from run_snapshots and people's answers.
CREATE TABLE services(
 tenant text NOT NULL, target text NOT NULL, host text NOT NULL,
 port integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
 domain text NOT NULL, ips inet[] NOT NULL DEFAULT '{}', cname text[] NOT NULL DEFAULT '{}',
 title text NOT NULL DEFAULT '', status integer, network text,
 tls_not_after timestamptz, tls_issuer text, tls_sha256 text, tls_self_signed boolean,
 tls_state text NOT NULL DEFAULT 'unknown' CHECK (tls_state IN ('read','none','silent','unknown')),
 tech text[] NOT NULL DEFAULT '{}', categories text[] NOT NULL DEFAULT '{}',
 labels text[] NOT NULL DEFAULT '{}', tags text[] NOT NULL DEFAULT '{}',
 ownership text NOT NULL, cloud text, score integer NOT NULL DEFAULT 0, issues integer NOT NULL DEFAULT 0,
 is_new boolean NOT NULL DEFAULT false,
 present boolean NOT NULL DEFAULT true,  -- false: a scan that looked did not see it
 first_seen timestamptz NOT NULL, last_seen timestamptz NOT NULL, changed_at timestamptz,
 search text NOT NULL,  -- lower case: all that the search box looks through
 body jsonb NOT NULL,   -- the row as the page shows it. Every other column follows from it
 PRIMARY KEY (tenant, target, host, port),
 FOREIGN KEY (tenant, target) REFERENCES targets(tenant, id));
GRANT SELECT, INSERT, UPDATE, DELETE ON services TO easm_app, easm_worker;
ALTER TABLE services ENABLE ROW LEVEL SECURITY;
CREATE POLICY app_tenant ON services TO easm_app USING (tenant = (SELECT current_tenant()))
 WITH CHECK (tenant = (SELECT current_tenant()));
CREATE POLICY worker_tenant ON services TO easm_worker USING (tenant = (SELECT current_tenant()))
 WITH CHECK (tenant = (SELECT current_tenant()));
```

- [ ] **Step 3: Fill the seed.** `tests/seed.py` inserts four rows for `SHAPES`/`everything`, so that `test_seed_coverage.py` finds each `tls_state`, port 1 and port 65535. One line in `tests/SEED.md`.
- [ ] **Step 4: Run** `make test T="tests/test_isolation.py tests/test_migrate.py tests/test_seed_coverage.py"`. Expected: PASS.
- [ ] **Step 5: Commit** `Add the table of services, closed between customers`.

### Task 3: Write it together with the State

**Files:**
- Create: `src/easm/services.py`
- Modify: `src/easm/state.py` (`_build`, new `ready`)
- Test: `tests/test_services.py` (on `test_state.Case`)

**Interfaces:**
- Consumes: `recon.services.rows(ws, body)`.
- Produces:
  - `services.save(conn, t, target, rows) -> int`: how many rows were written or removed.
  - `services.columns(row) -> dict`: the table's columns for a row. `tech` holds lower-case names, `network` the provider, `search` the lower-case host, url, title, addresses, software with version, tags and issue titles.
  - `state.ready(connection, store, t, target, now=None) -> None`: afterwards the table is as fresh as the State. Compares signatures only, and doesn't read the body.

- [ ] **Step 1: Write the failing tests.**

```python
class Saving(Case):
    def kept(self):
        return dict(self.conn.execute("SELECT host||':'||port, xmin::text FROM services WHERE tenant=%s", (self.t,)).fetchall())

    def test_the_rows_come_with_the_state(self):
        self.scan(FIRST, host("www.corp.test", "corp.test"), site("www.corp.test"))
        self.state()
        self.assertEqual(set(self.kept()), {"www.corp.test:443"})

    def test_only_what_changed_is_written(self):
        self.scan(FIRST, host("www.corp.test", "corp.test"), site("www.corp.test"), host("a.corp.test", "corp.test"), site("a.corp.test"))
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

    def test_an_emptied_table_is_filled_again_with_the_next_state(self): ...
    def test_a_lost_picture_does_not_keep_the_rows_old(self): ...
    def test_ready_builds_once_and_then_only_looks(self): ...
```

The three last ones: delete all rows and the `target_states` row, build, compare with before; make `runs.read_file` raise `runs.Unreadable`, and the rows are there although no State was saved; call `state.ready` twice inside `self.builds()`, which counts one build.

- [ ] **Step 2: Run** `make test T=tests/test_services.py`. Expected: FAIL.
- [ ] **Step 3: Implement.** `save` takes `pg_advisory_xact_lock(hashtextextended(t || '/' || target, 0))` first, writes in batches of 1,000 with `INSERT ... ON CONFLICT (tenant,target,host,port) DO UPDATE ... WHERE services.body IS DISTINCT FROM excluded.body`, then deletes what is no longer there. `_build` wraps `save` and the write of `target_states` in one `conn.transaction()`. When pictures were lost it saves the services only.
- [ ] **Step 4: Run** `make test T="tests/test_services.py tests/test_state.py tests/test_executive.py"`. Expected: PASS.
- [ ] **Step 5: Commit** `Keep the services of a target together with its State`.

### Task 4: Search, sort and group

**Files:**
- Modify: `src/easm/services.py`
- Test: `tests/test_services.py`

**Interfaces:**
- Produces:
  - `search(conn, t, target, filters, sort="priority", way=None, offset=0, limit=50) -> {"rows": [body], "total": int}`. `limit` is cut to 200.
  - `groups(conn, t, target, filters, by) -> [{"value", "count", "score"}]`, most first, at most 500.
  - `one(conn, t, target, host, port) -> body or None`.
  - `where(t, target, filters) -> (sql, params)`: the only place that turns filters into SQL.
  - `FILTERS`, `SORTS`, `GROUPS`: the fixed dicts. An unknown name is a `KitError`.

`filters` is `{name: [values]}`. Values of one name are joined with OR, names with AND. The empty value (`?title=`) means "has none", because a title or tag can really read "none". Only `priority`, `status` and `cert`, which have fixed values, also take the word `none`.

| Filter | Matches |
|---|---|
| `q` | the search box, see below |
| `priority` | `critical` 80+, `high` 60-79, `medium` 35-59, `low` 1-34, `none` |
| `status` | `2xx` to `5xx`, or one code. The group shows the classes |
| `tech`, `category`, `label`, `tag`, `domain`, `host`, `port`, `network`, `issuer`, `cname`, `title` | exactly, without regard to case |
| `ip` | an address or a network such as `192.0.2.0/24`, IPv6 too |
| `cert` | `ended`, `soon` (30 days), `later`, `self`, `plain` (not encrypted), `unread` |
| `cloud`, `mine` | the verdict, the state |
| `web`, `new`, `gone` | `yes` or `no` |
| `seen_since`, `first_since`, `changed_since` | a date |

`q` is split as the prototype does: words, `key:value`, `key:"two words"`, a leading `-` for "without". Keys: `port tech status label tag ip network cname issuer host title domain cert cloud`, and the aliases `technology`, `net`, `certificate`. `tech:`, `title:`, `host:`, `domain:`, `issuer:`, `cname:`, `label:` and `tag:` match parts of the text. An unknown key makes the whole word plain text. Plain text is looked for in `search` with `position(%s IN search) > 0`, which knows no wildcards. A key without a value is ignored.

Sorts: `priority name host domain ip port title status cert first last`, each with the default direction of the prototype. Empty values go last in both directions (`way` is `up`, `down`, or None for the default), and every sort ends with `host, port`. Groups: `tech label category domain host ip network port status issuer cname title`.

- [ ] **Step 1: Write the failing tests.** Save made-up rows with a helper `row(host, port, **changes)`, without scans.

```python
class Finding(Case):
    def hosts(self, **filters):
        found = services.search(self.conn, self.t, "corp", {k: v if isinstance(v, list) else [v] for k, v in filters.items()}, sort="name")
        return [f"{r['host']}:{r['port']}" for r in found["rows"]]

    def test_odd_searches_are_no_errors(self):
        self.keep(row("a_b.corp.test", 443, title="100% yours"), row("axb.corp.test", 443, title="it's"))
        for text, wanted in (("a_b", ["a_b.corp.test:443"]), ("%", ["a_b.corp.test:443"]), ("it's", ["axb.corp.test:443"]),
                             ('"', ["a_b.corp.test:443", "axb.corp.test:443"]), ("tag:", ["a_b.corp.test:443", "axb.corp.test:443"]), ("nokey:x", []), ("-a_b", ["axb.corp.test:443"]),
                             ("'; DROP TABLE services; --", []), ("ip:nonsense", []), ("port:99999999999999", [])):
            with self.subTest(text):
                self.assertEqual(self.hosts(q=text), wanted)

    def test_a_page_past_the_end_knows_the_total(self):
        self.keep(*(row(f"h{n}.corp.test", 443) for n in range(3)))
        self.assertEqual(services.search(self.conn, self.t, "corp", {}, offset=300), {"rows": [], "total": 3})

    def test_addresses_of_both_kinds(self):
        self.keep(row("a.corp.test", 443, ips=["192.0.2.7", "2001:db8::7"]), row("b.corp.test", 443, ips=["198.51.100.1"]))
        for ip in ("192.0.2.7", "192.0.2.0/24", "2001:db8::7", "2001:db8::/32"):
            self.assertEqual(self.hosts(ip=ip), ["a.corp.test:443"])

    def test_list_groups_and_filters_agree(self):
        """Every value that a group shows finds exactly as many services as it says."""
        for by in services.GROUPS:
            for group in services.groups(self.conn, self.t, "corp", {}, by):
                found = services.search(self.conn, self.t, "corp", {by: [group["value"] or ""]})
                self.assertEqual(found["total"], group["count"], (by, group))

    def test_empty_values_come_last_both_ways(self): ...  # status, title, ip and cert, with way "up" and "down"
    def test_unknown_names_are_refused(self): ...  # filter, sort and group: KitError
    def test_another_customer_has_the_same_target(self): ...  # same names in two tenants, each sees its own
```

`test_list_groups_and_filters_agree` runs on 40 rows that between them have and lack every column.

- [ ] **Step 2: Run.** Expected: FAIL. **Step 3: Implement. Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Measure.** `tests/measure_services.py` saves 5,000 and then 50,000 made-up rows in a test database and prints the seconds for the first save, a second save without changes, one with 1% changed, and list, groups and search. Run it alone: `uv run python tests/measure_services.py`. List, groups and search at 5,000 are under 0.3 s, the first save of 50,000 under 20 s. If not, add an index and say in the migration which measurement asked for it. The numbers go into the pull request.
- [ ] **Step 6: Commit** `Search, sort and group services in the database`.

### Task 5: The API, the CSV and tags for many

**Files:**
- Modify: `src/easm/api.py`, `src/easm/history.py` (`ownership_history`), `src/easm/recon/exports.py`, `src/easm/services.py` (`every`)
- Test: `tests/test_api.py`, `tests/test_web.py` (`ROUTES`), `tests/test_history.py`

**Interfaces:**
- Produces, all for `Viewer`, below `/targets/{target}`:
  - `GET /services?<filters>&sort=&way=&offset=&limit=` → `{rows, total, scanned}`. `scanned` is the time of the newest finished scan, or null.
  - `GET /services/groups?by=&<filters>` → `{groups}`
  - `GET /services.csv?<filters>&sort=&way=`
  - `GET /services/{host}/{port}` → the row, or 404 `not_found`
  - `POST /assets` also takes `add` and `drop`, lists of tags. Together with `tags` it is refused.
  - `exports.services_csv(rows)` with columns `host port url ips status title technologies labels tags network certificate_ends certificate_issuer ownership open_issues top_score issues new first_seen last_seen`
- A filter may be given more than once: `?tech=nginx&tech=php`.

- [ ] **Step 1: Write the failing tests.** The four routes in `ROUTES` (role `viewer`), which brings the isolation tests. In `test_api.py`, on the demo target `REAL`:

```python
def test_services_of_a_target(self):
    first = self.get(self.real + "/services?limit=5")
    self.assertEqual((len(first["rows"]), first["total"] > 5), (5, True))
    self.assertEqual(first["rows"][0]["score"], max(i["score"]["value"] for i in self.get(self.real + "/state")["issues"] if i["status"] in view.UNRESOLVED and i["port"]))
    row = first["rows"][0]
    self.assertEqual(self.get(f"{self.real}/services/{quote(row['host'], safe='')}/{row['port']}"), row)

def test_adding_a_tag_keeps_the_others(self):
    hosts = [r["host"] for r in self.get(self.real + "/services?limit=2&sort=host")["rows"]]
    self.post(self.real + "/assets", {"hosts": hosts[:1], "tags": ["Berlin"]})
    self.post(self.real + "/assets", {"hosts": hosts, "add": ["PCI"]})
    self.assertEqual(self.get(self.real + f"/services?host={hosts[0]}")["rows"][0]["tags"], ["Berlin", "PCI"])
```

Further tests: a CSV cell for the title `=1+1` starts with `'`; the CSV has all rows although the list shows 50; an unknown filter is a 400 with a sentence; a target without permission or scan gives `{"rows": [], "total": 0, "scanned": None}`; an IPv6 host opens in the drawer; `self.idle(view, "body")` holds no connection while building. In `test_history.py`: `ownership_history` with `add` and `drop` in the detail gives the same tags as `assets.mark`.

- [ ] **Step 2: Run. Expected: FAIL. Step 3: Implement.** Each handler calls `state.ready(...)` first, then opens a connection. The audit detail of `assets_marked` carries `add` and `drop`. `preference` accepts the names in `services.FILTERS` too.
- [ ] **Step 4: Run** `make lint test`. Expected: PASS.
- [ ] **Step 5: Commit** `Offer the services of a target over the API and as CSV`, and open pull request A.

---

## Stage B: the page

### Task 6: The list

**Files:**
- Create: `src/easm/ui/services.js`
- Modify: `src/easm/ui/views.js` (`assetsView` goes; `assetSheet`, `assetForm`, `ownership`, `onlyInCloud`, `RETIRE` stay and are exported), `src/easm/ui/app.js`, `src/easm/ui/style.css`
- Test: `tests/test_ui.py`

**Interfaces:**
- Consumes: the endpoints of Task 5.
- Produces: `servicesView(s, { openIssue, refresh }) -> Element`; `showOnly(filters)` for links from Coverage and the Inbox; pure and testable: `query(state) -> URLSearchParams`, `ends(row, now) -> {text, tone}`.

Shows, as in the prototype: heading "46 services on 41 hosts", search box, quick filters with counts (Exposed, New, To confirm, Not in your cloud, Not a website), tabs, the table (Priority, Picture, Service, Runs on, Technologies, Seen), sort menu, 50 rows with "Show 50 more". Columns for labels and certificates come in stages C and D.

- [ ] **Step 1: Write the failing node tests** as `test_pending_ownership_survives...` does: `query` leaves out empty filters, repeats names with several values and never sends `offset` after a filter changed; `showOnly({mine: ["unsure"]})` sets that filter.
- [ ] **Step 2: Run** `make test T=tests/test_ui.py`. Expected: FAIL. **Step 3: Implement.** A request that was overtaken by a newer one is dropped. While waiting, the old rows stay and are dimmed.
- [ ] **Step 4: Empty states**, each with its own text: never scanned ("No scan yet"), nothing matches ("No match", with a button that clears the filters), no permission (the text of today).
- [ ] **Step 5: Run the tests, then `make web`,** and check with the demo: search, each quick filter, sorting, "Show 50 more", the keyboard (arrows, Enter, Escape), 390 px, both themes.
- [ ] **Step 6: Commit** `List services instead of hosts on the Assets page`.

### Task 7: Filters, groups and selection

**Files:** Modify `src/easm/ui/services.js`, `src/easm/ui/style.css`; Test `tests/test_ui.py`

**Interfaces:**
- Consumes: `/services/groups`, `POST /assets` with `add` and `drop`, `/services.csv`, `POST /preferences`.
- Produces: the filter menu (values with counts, from `/groups` with the other filters), chips, "Group by" (Services, Technology, Label, Domain, Host, More), saved views, export, and the bar for selected rows.

- [ ] **Step 1: Failing node tests** for `hostsOf(rows)`: three services on two hosts give two hosts and the text "3 services on 2 hosts".
- [ ] **Step 2: Implement.** The bar has "Add tag", "Remove tag", "Yes, ours" and "Not ours". "Not ours" asks first and says how many hosts and further services it covers, that names below them go too, and that Undo is possible. A new filter clears the selection. Tags say "for all ports of the host". There is no "Scan again".
- [ ] **Step 3: Check in the demo,** as in Task 6, and that the CSV holds the filtered list.
- [ ] **Step 4: Commit** `Filter, group and tag services`.

### Task 8: The drawer and the other tabs

**Files:** Create `src/easm/ui/service.js`; modify `src/easm/ui/services.js`, `views.js`, `app.js`, `operations.js`, `docs/analyst.md`, `docs/feature-map.md`

**Interfaces:**
- Produces: `serviceSheet(s, host, port, { openIssue, refresh })`.

- [ ] **Step 1: The drawer:** picture, address, status, all sites of the port, software, "On this address", issues that open the issue card, ownership and tags (`ownership` of `views.js`), how it was found, other ports of the host, first and last seen.
- [ ] **Step 2: The tabs:** Inventory, Screenshots (rows with a picture), Companies and Coverage (today's views). Below the inventory, each with a count and only if not empty: "Names without a port", "Not yours" with Undo, "Only in your cloud", "Could be shut down". "Cloud match", "Add asset" and "Confirm all" keep their buttons. History waits for stage E.
- [ ] **Step 3: Links that led to the old page** (Coverage, Inbox, search, map) open the right filter or the host's sheet. `git grep -n "assetsView\|showOnly"` shows no old use.
- [ ] **Step 4: Run** `make lint test`, and check in the demo that each function of the old page is still there. **Step 5: Commit** `Open one service, and keep every host in view`, and open pull request B with pictures.

---

## Stage C: certificates (pipeline 1.4.0)

### Task 9: Read the new facts

**Files:** Modify `src/easm/recon/model.py`, `src/easm/pipeline.py`, `src/easm/recon/view.py` (`report_runs`), `src/easm/demo.py`, `src/easm/recon/demo_story.yml`, `tests/seed.py`, `tests/SEED.md`; Test `tests/test_recon_model.py`, `tests/test_runs.py`

**Interfaces:**
- Consumes: `kit.json` of pull request #29: `tls` (`host port issuer subject names not_before not_after self_signed sha256`, maybe `more_names`) and `tools` (`names`, `networks`, `web`, `tls`, `pages`; shapes in `src/easm/scan/tools.py`).
- Produces, on `Snapshot`, all with defaults so that older snapshots load:
  - `tls: dict` `"host:port"` → the facts
  - `tls_read: bool`: this scan kept certificate facts (`tls` is in `kit.json`)
  - `aliases: dict` host → `[names in order]`, or `None` if the order is unknown
  - `networks: dict` address → `{kind, name}`
  - `protocols: dict` `"host:port"` → `{version, versions}`
  - `sites[...]["redirect"]`, `["server"]`, `["login"]`: texts and a bool, `""`/`False` if unknown
- `pipeline.VERSION = "1.4.0"`, with its line in the comment.

- [ ] **Step 1: Write the failing tests:** facts of a certificate arrive; 1,001 of them give 1,000; unknown keys are dropped; an end date that is none drops that row and not the scan; a name with a secret is masked; `www -> edge -> x9 -> pop` with unordered children comes out in order, and with `x9` missing gives `None`; `redirect_location` arrives; `Snapshot.from_json` reads a 1.3.0 body; a refresh with 1.4.0 waits for an admin and keeps 1.3.0 active.
- [ ] **Step 2: Run. Expected: FAIL. Step 3: Implement.** Order of aliases: collect `dns_children["CNAME"]` of every DNS_NAME before the scope test, and sort by how many names each one still leads to. `report_runs` drops rows and aliases of denied hosts.
- [ ] **Step 4: The demo and the seed** get certificates: ended, ending in 12 days, good for 80 days, self-signed, shared by two services, and one place that didn't answer. Run `make lint test`.
- [ ] **Step 5: Commit** `Read certificates, aliases and redirects (pipeline 1.4.0)`.

### Task 10: Show them

**Files:** Modify `src/easm/recon/services.py`, `src/easm/services.py`, `src/easm/ui/services.js`, `src/easm/ui/service.js`, `docs/analyst.md`, `docs/setup.md`, `tests/lab.sh`; Test `tests/test_recon_services.py`, `tests/test_services.py`, `tests/test_ui.py`

**Interfaces:**
- Produces: `row["tls"] = {"state", "why", "at", **facts}`, `row["cname"]`, `row["redirect"]`, `row["server"]`, `row["protocols"]`. The state, from the newest scan in which the certificate check ran:

| State | When | Text |
|---|---|---|
| `read` | there are facts | "31 days left", "Ended 12 days ago" |
| `silent` | the place is in `snap.silent` | "Not read", it didn't answer |
| `none` | the port has only http sites | "Not encrypted" |
| `unknown` | everything else | "Not read", and why: no scan of this kind yet, made before 1.4.0's scanner (`tls_read` is false), or no website there |

- [ ] **Step 1: Failing tests:** one for each line of the table and each `why`; a renewed certificate replaces the old one; `ends(row, now)` counts from today, and adds "read 9 days ago" after more than a week; the filter `cert=soon` counts on the day of the request, so no row is written when a day passes; `cert=unread` finds `silent` and `unknown`, and `later` finds neither.
- [ ] **Step 2: Run. Expected: FAIL. Step 3: Implement** the rows, the column, the quick filter "Certificate ends soon", the sort `cert`, and in the drawer dates, issuer, names, TLS versions, aliases in order, redirect, and the other services with the same fingerprint (`/services?q=` is not used for it: add the filter `sha256`).
- [ ] **Step 4: Say in `docs/setup.md`** that 1.4.0 waits for an admin once per customer, that results of new scans wait until then, that the first scan with the new tools can report old hosts as new, and that going back means promoting the 1.3.0 projection.
- [ ] **Step 5: Run** `make lint test` and `make lab`. The lab scan shows the end of its certificate, and a place without an answer shows "Not read". **Step 6: Commit** and open pull request C.

---

## Stage D: labels and technologies

### Task 11: Labels

**Files:** Create `src/easm/recon/labels.py`, `src/easm/recon/labels.yml`, `tests/fixtures/label_cases.json`; modify `src/easm/recon/services.py`, `src/easm/recon/assets.py`; Test `tests/test_recon_labels.py`

**Interfaces:**
- Produces: `labels.find(row, findings=()) -> [{"id", "name", "why"}]` in the order of the study. Ids: `database remote-access internal-tool test-or-old sign-in payments api mail files public-site error-page empty-page`. `row["labels"]`, `row["hidden_labels"]`.
- `assets.mark(..., hide=(), show=())`: label ids kept in the host's record as `hidden`. `mark` and `forget` keep it otherwise.

The rules are those of [labels.md](../mockups/ui-redesign/feasibility/labels.md), section 2. A tried version is in [label-rules.py.txt](../mockups/ui-redesign/feasibility/label-rules.py.txt), and its cases with the expected answers in [label-cases.json](../mockups/ui-redesign/feasibility/label-cases.json). Word lists and patterns move to `labels.yml`. The registered domain comes from `scope.registrable`, not from the draft's own list.

- [ ] **Step 1: Copy the cases** to `tests/fixtures/label_cases.json` and write the test: `first` has at least 86 of 87 fully right and `second` 55 of 60, and the misses are exactly those listed in the test with a reason. Do not tune the rules on `second`.
- [ ] **Step 2: More failing tests:** a redirect to `/login` gives `sign-in`, with the reason "It sends you to /login"; a page with a password field does too; a hidden label is in `hidden_labels` and not in `labels`, for all ports of that host; tagging a host keeps its hidden labels; an owner rule `tag:Mail` ignores the label Mail.
- [ ] **Step 3: Run. Expected: FAIL. Step 4: Implement. Step 5: Run** `make lint test`. Expected: PASS. **Step 6: Commit** `Label services by plain rules that say why`.

### Task 12: Technologies

**Files:** Create `src/easm/recon/technology.py`, `src/easm/recon/technologies.yml`; modify `src/easm/recon/services.py`, `src/easm/recon/model.py` (names with a colon); Test `tests/test_recon_technology.py`

**Interfaces:**
- Produces: `technology.about(name, cpe="") -> {"name", "category", "text"}`. Unknown: the name as it came, `"other"`, `""`. `row["tech"]` rows get `name` in its proper spelling, `category` and `text`. The column `tech` stays lower case, and the raw name stays in the snapshot, because rules match on it.
- Categories: `server proxy cdn cloud language framework library cms shop database analytics security sign-in mail operations other`.

An entry of the file, with one sentence in our own words. Nothing is copied from Wappalyzer or its forks:

```yaml
- {name: Apache HTTP Server, also: [apache, http_server, httpd], category: server, text: Serves websites.}
```

About 150 entries: every technology in `demo_story.yml` first, then

| Category | Names |
|---|---|
| server | Nginx, Apache HTTP Server, IIS, Caddy, LiteSpeed, OpenResty, Tomcat, Jetty, Kestrel, Gunicorn, Uvicorn, lighttpd, WebLogic, WebSphere, JBoss, WildFly |
| proxy | HAProxy, Envoy, Traefik, Varnish, Squid, F5 BIG-IP, NetScaler, Kong |
| cdn | Cloudflare, CloudFront, Akamai, Fastly, Azure Front Door, Google Cloud CDN, jsDelivr, cdnjs |
| cloud | Amazon Web Services, Amazon S3, Azure, Google Cloud, Vercel, Netlify, Heroku, GitHub Pages, DigitalOcean, Kubernetes |
| language | PHP, Python, Ruby, Java, Node.js, Go, Perl, ASP.NET, Microsoft .NET |
| framework | React, Next.js, Vue.js, Nuxt, Angular, Svelte, Ruby on Rails, Django, Flask, FastAPI, Laravel, Symfony, Express, Spring, Gatsby |
| library | jQuery, jQuery UI, jQuery Migrate, Bootstrap, Tailwind CSS, Lodash, Moment.js, core-js, Font Awesome, Google Font API, Modernizr, Underscore.js, webpack |
| cms | WordPress, Drupal, Joomla, TYPO3, Ghost, Contentful, Squarespace, Wix, Webflow, HubSpot CMS, Adobe Experience Manager, Confluence, MediaWiki, Docusaurus |
| shop | WooCommerce, Magento, Shopify, PrestaShop, Shopware, OpenCart, Stripe, PayPal |
| database | MySQL, MariaDB, PostgreSQL, MongoDB, Redis, Elasticsearch, phpMyAdmin, Adminer, InfluxDB, CouchDB |
| analytics | Google Analytics, Google Tag Manager, Matomo, Hotjar, Segment, New Relic, Sentry, Plausible |
| security | HSTS, reCAPTCHA, hCaptcha, Cloudflare Bot Management, Imperva, ModSecurity, Let's Encrypt |
| sign-in | Keycloak, Okta, Auth0, Microsoft Entra ID, ADFS, Authentik |
| mail | Microsoft Exchange, Outlook on the web, Roundcube, Zimbra, Postfix, Exim, Microsoft 365, Google Workspace |
| operations | Jenkins, GitLab, Gitea, Grafana, Prometheus, Kibana, SonarQube, Jira, OpenSSH, OpenVPN Access Server, Docker, Portainer, RabbitMQ, Zabbix, Ubuntu, Debian, CentOS, Windows Server |

- [ ] **Step 1: Failing tests:** `about("next.js")["name"] == "Next.js"`; `about("http_server")` is Apache; `about("made up thing")` is `other` with its name; every entry has a known category and a sentence of at most 90 letters; no `also` belongs to two entries; every technology of `demo_story.yml` is known; `re:guest` keeps its whole name while `nginx:1.24.0` is split.
- [ ] **Step 2: Run. Expected: FAIL. Step 3: Implement.** Look up by lower-case name, then by the CPE's product, then through `intel.variants`. A colon splits only before a digit or `v` and a digit. **Step 4: Run** `make lint test`. **Step 5: Commit** `Say what each technology is, in our own words`.

### Task 13: Show both

**Files:** Create `src/easm/ui/tech.js`; modify `src/easm/ui/services.js`, `service.js`, `settings.js` (audit sentence), `src/easm/api.py` (`Marks.hide`, `Marks.show`), `docs/analyst.md`; Test `tests/test_ui.py`, `tests/test_api.py`

**Interfaces:**
- Consumes: `row["labels"]`, `row["hidden_labels"]`, `row["tech"][...]["category"]`, and `POST /assets {hosts, hide|show}`.
- Produces: `techIcon(category) -> SVGElement`, for the 16 categories. Drawn by us, no logos of other companies.

- [ ] **Step 1: Failing tests:** every category of `technologies.yml` has an icon; `hide` is refused for a viewer; hiding a label takes it off all ports of the host, and `show` brings it back.
- [ ] **Step 2: Implement:** the column Labels (plain text; tags have an outline), the reason on hover, focus and click with "Not right" and Undo, filters and groups for label and technology type, the quick filter "Login pages", and the sentence of a technology in the drawer.
- [ ] **Step 3: Check in the demo,** keyboard and 390 px included. Run `make lint test`. **Step 4: Commit** and open pull request D.

---

## Stage E: history

### Task 14: Gone, not seen, changed

**Files:** Modify `src/easm/recon/services.py`; Test `tests/test_recon_services.py`

**Interfaces:**
- Produces, on each row: `seen` (`"here"`, `"unseen"` or `"gone"`), `seen_why`, `changes` (the newest 20: `{at, what, before, after, sure}`), `changed_at`. Column `present` is false for `gone` only.
- `history(runs) -> {(host, port): {...}}` over all finished scans.

Rules:
1. A service is judged by the newest later scan of the **same profile** as the one that last saw it. Without one, it is `here`.
2. `gone`: that scan finished, didn't leave the host out (`run.left_out.by`), and the module that found the port or site last time ran and did not break (`health.broke`). Otherwise `unseen`, with the reason.
3. Compared are `status`, `title`, `ips`, software with version, issuer and fingerprint, each only between two scans of one profile that both know the value. "Never collected" is no change.
4. A software change is `sure` once two scans in a row show it. Until then the page says "seen once".
5. No change of addresses if both are in a shared network (`network["shared"]`).

- [ ] **Step 1: Failing tests,** one for each rule and: a service that vanished is a row with `seen == "gone"` and its last details; the same with `extra={"failed": {"http": "x"}}` in the second scan is `unseen`; a passive scan after a standard one changes nothing; a service that came back is `here`, and its changes tell of the gap; a rejected host has no history.
- [ ] **Step 2: Run. Expected: FAIL. Step 3: Implement. Step 4: Run** `make lint test`, and `tests/measure_services.py` with 30 scans of 5,000 services: the State takes at most one second longer. **Step 5: Commit** `Tell gone services from those a scan could not see`.

### Task 15: Show the history

**Files:** Modify `src/easm/ui/services.js`, `src/easm/ui/service.js`, `docs/analyst.md`, `docs/feature-map.md`, `tests/lab.sh`; Test `tests/test_ui.py`

**Interfaces:**
- Consumes: `seen`, `seen_why`, `changes`, and the filters `gone`, `seen_since`, `first_since`, `changed_since`.

- [ ] **Step 1: Implement** the tab History (newest changes first), the menu "Any time" (first seen, changed or last seen in 7, 30 or 90 days), a mark on `gone` and `unseen` rows with the reason, and the changes in the drawer. The list leaves out `gone` ones until somebody asks for them, and says how many there are.
- [ ] **Step 2: The lab** stops one server between two scans: its service is `gone`. Then it scans with the port's module broken: that service is `unseen`.
- [ ] **Step 3: Run** `make lint test` and `make lab`. **Step 4: Commit** and open pull request E.

---

## Not in this plan

Scanning chosen services, end-of-support dates, favicons, country and network names from an offline table, and taking the asset list out of the State for targets above 5,000 hosts (part 6 of the design). The new look of the other pages is a design of its own.
