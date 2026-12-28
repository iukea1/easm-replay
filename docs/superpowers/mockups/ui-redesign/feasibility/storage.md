# Service inventory: storage, history and API

Judged against the snapshot of origin/main. Paths are relative to it (commit f2fdf95).
"Read" = seen in the code. "Measured" = run here in Python, with made-up data. "Assumed" = not checked. No database was used.

## Summary

- The Assets page reads **JSON**, not the SQL table `assets`. It gets the whole State of a target in one request and filters it in the browser.
- Going from host to host:port is mostly **a change of the view**. Saved scans already keep port, site and software with their port. The view then merges them per host.
- **Recommendation: one new SQL table `services`**, one row per target, host and port. It is a cache, filled together with `target_states`. The facts stay in `run_snapshots`, so a replay still rebuilds everything.
- First seen, last seen and field changes can be worked out **from scans already saved**, for the fields those scans kept.
- Leaving out works per **host** (and all names below it). Nothing exists per port. Rescanning one service does not exist; only a recheck of one issue does.
- The hard part is "rescan this service" (L). The list, filters, groups and export are ordinary work (S to M).

## The two asset stores

| | SQL `assets`, `asset_edges`, `observations` | JSON `run_snapshots` -> `target_states` |
|---|---|---|
| Written by | `replay.write_chunk`, replay.py:37-53 | `runs.write_snapshot`, runs.py:435-464; then `state._build`, state.py:374-393 |
| Unit | domain or IP address, per tenant | per scan: hosts, ports, sites, software, findings. Then one row per host, per target |
| Keeps | kind, name, first seen, last seen (001.sql:20-23) | ips, ports, title, status, screenshot, software and versions, discovery path |
| Ports, web pages, software | none. `interpret` returns nothing for those BBOT events (pipeline.py:45-58) | yes (recon/model.py:299-340) |
| People's answers | `ownership_decisions` | `target_records`, kind `assets` |
| Read by | `/api/tenants/{t}/assets` (web.py:579-592) and the before/after counts when an admin promotes a rebuild (replay.py:108-118) | **the whole web UI**, including Assets, reports and `assets.csv` |

No UI file calls `GET /api/tenants/{t}/assets` (all `get(` calls in `ui/*.js` were checked). The UI's `POST .../assets` is the per-target one.
**Do not extend the SQL `assets` table for this.** It has no target, no attributes, a different ownership list, and does not remove hosts marked "not ours".

## 1. From a scan to the page

1. The worker stores the scan folder as evidence that never changes (runs.py:228-316), then calls `refresh` (worker.py:225-229).
2. The replay reads the events again and builds one Snapshot per scan (runs.py:394-464, model.py:270-357). It goes to `run_snapshots`.
3. `state._build` reads **all** snapshots of the target (state.py:213-233), adds people's answers, and calls `view.body` (view.py:196-280).
4. `view._assets` makes **one row per host** (view.py:351-404), from the newest finished scan of each profile (view.py:205-208).
5. The result is saved in `target_states`. It is reused while its signature is the same (state.py:187-210, 396-411).
6. `GET /targets/{x}/state` sends it all (api.py:251-260). The page filters `s.assets` (ui/views.js:24-66).

**What the merge loses.** `sites` in a snapshot have host, port, title, status, body hash and screenshot (model.py:308-317); `tech` has host, port and url (model.py:327-334). `_assets` keeps software per host without the port (view.py:371-373) and drops the body hash. So ports, title, status, screenshot and software per service need **no new scan and no replay**.

**What must change**

- Add `view._services`: key = (host, port). Join `ports`, `sites` and `tech` on that key. Join issues on `host` and `port`; findings have both (model.py:170-171).
- Keep `_assets` per host. Ownership, owners, the map, seeds, leaving out and exports all depend on it.
- Services inherit ownership, tags and "left out" from their host, because answers are kept per host (recon/assets.py:21, 82-102).
- **Hosts without a port need a place.** In the demo, 8 of 49 hosts have no port. A list of services alone would hide them. Show them under "Hosts", or as rows without a port.
- New facts (DNS alias order, redirects, network owner, certificate dates, favicon) need new Snapshot fields. Then `pipeline.VERSION` must go up (now 1.3.0, pipeline.py:9), because an existing snapshot is never written again (runs.py:456). A new version **waits until an admin promotes it** (runs.py:507-509).
- Certificates today keep host, organisation and domains. They have no port, issuer or end date (model.py:367-371, scan/checks.py:397, 452-453). A result with a port exists only as a finding. Old scans cannot give these back unless an event has them. That needs a new scan.

## 2. Where service records should live

**Sizes, measured** (`feas/measure.py`, `feas/snap_cost.py`; one core of this computer; made-up rows of about 1.2 kB with all prototype fields except pictures)

| Services | Service list as JSON | Compressed | One page of 50 rows | One scan's snapshot | `_assets` today | Read list JSON in Python |
|---|---|---|---|---|---|---|
| 50 | 62 kB | 7 kB | 62 kB (at most) | 0.1 MiB | 0.00 s | 0.00 s |
| 5,000 | 6.2 MB | 0.6 MB | 62 kB | 8.7 MiB | 0.07 s | 0.04 s |
| 50,000 | 62 MB | 5.8 MB | 62 kB | 87 MiB | 2.1 s | 0.68 s |

The demo State today is 214 kB (25 kB compressed): 77 kB for 49 hosts, 88 kB for 29 issues, 28 kB for the map. In the shape of today's demo, 5,000 hosts are about 8 MB and 50,000 about 79 MB.

**Limits in the code**

- Snapshot: 200 MiB (runs.py:46). The State has **no such check**, and one jsonb value cannot hold much more than 255 MiB. State, summary and executive part share one value (state.py:389-392).
- Snapshots in memory: 256 runs and 300,000 KiB of text, for all tenants together (state.py:28-29). At 50,000 services only three runs fit, so a State would read old scans from the database on nearly every build.
- One scan: 500,000 event lines (runs.py:41) and **2,000 pictures** (runs.py:44). 50,000 services is near the first limit (assumed 5 to 10 lines per service) and far above the second. Most rows would have no picture.
- Tracked assets: 5,000 (recon/assets.py:36). Query time: 20 s (db.py:16).

**Comparison**

| | More JSON in the State | SQL table `services` |
|---|---|---|
| 50 services | best: nothing to build | works; small extra cost |
| 5,000 | usable, but every open and every saved answer loads megabytes again | easy: 50 rows at a time |
| 50,000 | not usable in a browser; the server must read 62 MB for each page | the database filters, sorts, counts and pages |
| Filter and group by software or label | loop over everything | `unnest` or `&&` on a text array |
| Recompute | yes | yes, if it stays a cache |
| Tenant isolation | already there | same two policies as `target_states`; tests enforce it |
| Work | S | M |

**Recommendation: the SQL table, from the start.** Going by way of JSON would mean writing filter, sort and count twice. Rules for it:

1. Facts live only in `run_snapshots`. `services` can be emptied at any time.
2. It has no projection number, like `target_states`. The active projection is part of the State's signature (state.py:193-209), so a promotion or a way back rebuilds it.
3. `_build` writes `target_states` and `services` in **one transaction**, `target_states` first. Its row lock keeps two builders apart.
4. A list request first makes sure that the State is fresh. It then checks the signature and reads the rows in one statement, so it never mixes two builds.
5. Write only rows that changed. The signature changes every day and with every answer (state.py:197-209). Rewriting 50,000 rows each time would be wasteful.

Sketch of `migrations/008_services.sql` (not run):

```sql
SET search_path=easm,public;
-- A cache like target_states: one row for each host and port, made from run_snapshots and people's answers.
CREATE TABLE services(
 tenant text NOT NULL, target text NOT NULL, host text NOT NULL,
 port integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
 domain text NOT NULL, ip inet, title text NOT NULL DEFAULT '', status integer,
 cname text, asn bigint, favicon text,
 tech text[] NOT NULL DEFAULT '{}', labels text[] NOT NULL DEFAULT '{}', tags text[] NOT NULL DEFAULT '{}',
 ownership text NOT NULL, score integer NOT NULL DEFAULT 0,
 present boolean NOT NULL,                          -- false: a scan that looked did not see it
 first_seen timestamptz NOT NULL, last_seen timestamptz NOT NULL, changed_at timestamptz,
 search text NOT NULL,                              -- lower case: host, title, software, tags, addresses
 body jsonb NOT NULL,                               -- the row as the page shows it
 PRIMARY KEY (tenant, target, host, port),
 FOREIGN KEY (tenant, target) REFERENCES targets(tenant, id));
GRANT SELECT, INSERT, UPDATE, DELETE ON services TO easm_app, easm_worker;
ALTER TABLE services ENABLE ROW LEVEL SECURITY;
CREATE POLICY app_tenant ON services TO easm_app USING (tenant = (SELECT current_tenant()))
 WITH CHECK (tenant = (SELECT current_tenant()));
CREATE POLICY worker_tenant ON services TO easm_worker USING (tenant = (SELECT current_tenant()))
 WITH CHECK (tenant = (SELECT current_tenant()));
```

- Both roles need the rights: web and worker both build States (worker.py:364). DELETE is new for a table of this kind; `target_states` has none (003.sql:149).
- Start with the primary key only. Reading one target's rows should be quick at 5,000 and acceptable at 50,000 (assumed; measure it). Add a GIN index on `tech` only if needed. Never index `title`; index entries have a size limit.
- The project had slow foreign-key checks because of a badly chosen index (005.sql). Nothing refers to `services`, so that trap does not apply. Keep it so.
- UDP is not read today: only `OPEN_TCP_PORT` is (model.py:299). If it comes later, the protocol must join the key.
- Tests that will demand work: table rights (test_isolation.py:33-55), row level security (test_migrate.py:66-73), a filled row in the seed (test_seed_coverage.py:188-192), plus `tests/SEED.md`.

**One existing case to solve.** If a picture cannot be read, `_build` returns the State without saving it (state.py:383-387). The list would then stay old. Service rows need no picture bytes, so save the services anyway and mark only the picture part as unfinished.

## 3. History

| Wanted | Today | Missing |
|---|---|---|
| First seen, last seen | per host, from finished scans of all profiles (view.py:375-398) | per service. Same loop with `ports` and `sites` as key |
| New | host first seen in the newest scan (view.py:398) | same per service |
| Last 30 days | not on the Assets page. Coverage counts old hosts (operations.js:42) | a filter on `last_seen`, `first_seen` or `changed_at` |
| Services that are gone | **lost from the page**: rows come only from the newest scan of each profile (view.py:205-208), except hosts that somebody tracked | keep them with `present=false`. Without this, "All time" is not true |
| Changes between scans | host and port new or gone, newest two scans of one profile (view.py:308-348); any two scans, `/compare` | changes of title, status, software, address per service |
| Any past day | `/timeline` rebuilds hosts, addresses and ports (history.py:126-174) | service details for that day |

**Can it be filled from saved scans? Yes** for port, address, title, status, software, page hash and picture name. `_build` already reads all saved scans, so the walk costs little: 5,000 services over 30 scans took 0.23 s (measured, reading from the database not included). For new fields, only as far as the kept events have them, and only after a replay.

Rules, so that the history does not lie:

- Compare only scans of the **same profile**. A passive scan does not look at ports. The code already does this (view.py:318).
- "Not seen" is not "gone". Reuse the present tests: module ran, module did not fail, host not left out, scan finished (view.py:324-337, register.py:136-157).
- An empty old value that was never collected is "not known", not a change.
- All snapshots of one projection are read by the same version, so comparing within it shows changes outside, not a better reader. This keeps the rule in docs/replayable-pipeline.md ("Interpretation changes must not fire new-exposure alerts").
- Hide noise: addresses behind a shared network, titles with numbers that change, software seen every other time. Ask for two scans in a row before showing a software change as sure.
- Keep the newest 20 changes in the row. Work out the full list on request, as `issue_history` does (state.py:571-592). Do not store one row per service per scan: 50,000 services in 100 scans would be 5 million rows that repeat the snapshots.

## 4. API

**There today:** `GET /targets/{x}/state` (everything), `POST /targets/{x}/assets` (answers and tags), `GET /targets/{x}/export/assets.csv` (per host, no filter; exports.py:84-101), `/shots/...`, `/affected?q=`, `/compare`, `/timeline`. The tenant-wide SQL list has kind, search and paging, but no sort and no counts (inventory.py:114-133).

**The browser loads today:** all targets, then the whole State: all issues with their guides, all assets with discovery paths, the map, scans, changes. Showing 48 cards at first (views.js:30, 61) saves drawing, not loading. After an ownership answer it loads everything again (views.js:90).

**Needed**

| Endpoint | Does |
|---|---|
| `GET /targets/{x}/services?q=&tech=&label=&domain=&host=&port=&status=&asn=&tag=&owner=&present=&seen_since=&sort=&dir=&offset=&limit=` | `{rows, total}`; limit at most 200 |
| `GET /targets/{x}/services/groups?by=tech\|label\|domain\|host\|asn\|status\|port` + same filters | `[{value, count}]`. Category and description of software come from a file in the code |
| `GET /targets/{x}/services/{host}/{port}` | the drawer: row, all changes, issues, how it was found |
| `GET /targets/{x}/services.csv` + same filters | what the person sees, all pages |

- One function turns filters into SQL for all four, so list, counts and file cannot disagree.
- Sort columns come from a fixed list in the code, never from the request. End every sort with host and port. Put empty values last.
- Use `offset`: the design shows page numbers and totals, and one target has at most tens of thousands of rows. `inventory.py` pages with a cursor; that suits endless lists better.
- The CSV must use `exports._csv`, which stops cells from running as formulas (exports.py:30-54).
- Do not repeat the search text in a compressed answer (warning in api.py:186-188).
- Saved views accept fixed filter names only (api.py:718). Add the new ones.
- Keep `assets` in `/state` at first: search, issue queue, triage, Coverage and the review inbox use it (app.js:519, queue.js:28, triage.js:11, operations.js:39-43, 229). Taking it out later is what makes 50,000 workable. The new list alone does not.

## 5. Row actions

**Leave out of scans: exists per host.** "Not ours" is `POST .../assets {mine:"no"}` (api.py:369-381).

- It covers the host **and every name below it**, except nearer permissions and confirmations (recon/assets.py:383-418, 432-448).
- The host also disappears from reports, issues, counts and changes, for past scans too (view.py:148-173). The evidence stays, and it can be undone.
- The worker takes it out of the scan order (worker.py:261-287). Every scan records what it left out (worker.py:223-224).
- **Not there:** "ours, but do not scan". Today only an admin can do that, with the blacklist in the permission.
- **Not there:** one port. `Border` knows hosts only (scope.py:361-366).
- So the lock should say "Leave out this host". The delete button should be "Not ours", never delete: evidence is kept for ever by design.

**Rescan one service: does not exist.** A job is `scan` (whole target) or `verify` (one issue) (003.sql:64, jobs.py:172-188). `verify` shows the way: one host, strict limits, fewer modules (scan/scanner.py:398-440). But:

- Its run has the purpose `verify`, which `_runs` skips (state.py:219), so the service row would not change.
- Storing it as a normal scan would be **harmful**: it would be the newest scan of its profile, and every other service would look gone (view.py:205-208).
- It needs a new job kind and run purpose (both have a CHECK), a rule for laying one result over the newest scan, and the scanner's permission checks for the new kind.
- One target can have only one waiting or running job (003.sql:70). Rescanning 20 services must be one job with a list.
- Until then, offer "Check again" on a service with an open issue, and "Scan target" for admins.

**Select many: partly there.** Assets have one bulk button, "Confirm all" for unsure hosts (views.js:39-51). The API takes many hosts at once. Issues have a real selection, up to 200 (state.py:550-568).

- **Trap:** the API replaces all tags of each host (api.py:91-95, 378). Adding one tag to 20 hosts would erase their other tags. `assets.mark` already has `add` and `drop` (recon/assets.py:82-99); the API only has to pass them on.
- Several services of one host give one answer. Say so: "12 services on 9 hosts".

## Changes

| # | Change | Files | Size | Depends on |
|---|---|---|---|---|
| 1 | `view._services`: join port, site, software, issues per host:port | recon/view.py, tests/test_recon_view.py | M | - |
| 2 | First and last seen per service, keep gone ones, field changes | recon/view.py or new recon/services.py | M | 1 |
| 3 | Table, rights, policies, seed, isolation tests | migrations/008, tests/seed.py, SEED.md, test_isolation.py | S | - |
| 4 | Write only changed rows, together with the State | state.py | M | 1, 3 |
| 5 | List, groups, detail, CSV | new services.py, api.py, recon/exports.py | M | 4 |
| 6 | Pass on `add` and `drop` tags; new saved filters | api.py | S | - |
| 7 | New Assets page on the new endpoints | ui/views.js, new ui/services.js | L | 5, 6 |
| 8 | New facts in the Snapshot, version 1.4.0, promotion | recon/model.py, pipeline.py, scan/checks.py, demo.py | M | 1 |
| 9 | Take full assets out of `/state` | view.py, ui/app.js, queue.js, triage.js, operations.js | M | 5, 7 |
| 10 | "Ours, but do not scan" per host | recon/assets.py, view.py, worker.py, scan/gate.py | M | - |
| 11 | Rescan chosen services | migration, jobs.py, worker.py, scan/*, runs.py, state.py | L | 1, 4 |

## Risks

- **Existing: no size check on the State.** A very large target can fail to save it. Service rows in the State would bring that nearer. This is another reason for the table.
- **Writes during a page view.** Viewing builds the State when it is old. Saving 50,000 rows must fit in 20 s. Not measured. Use batches and measure on the test database before relying on it.
- **Promotion.** New fields appear only after an admin promotes version 1.4.0. Until then a new scan's results wait too (runs.py:507-509). Tell people before the release.
- **Way back.** Old code cannot read snapshots with unknown fields (model.py:87-90 passes them all to the constructor). It must stay on the old projection.
- **Text from strangers.** Titles, software names and certificate names must go through `model.clean` before the table, and be escaped on the page.
- **Two lists.** `assets.csv` (hosts) and `services.csv` count different things. Name the unit everywhere.

## Order to ship

1. **Rows per service from data we already have** (1, 3, 4, 5, 6). No replay, no new scan.
2. **The new page** (7): list, groups, filters, sort, CSV, selection. Real port, title, status, software and picture.
3. **History** (2): gone services, time filter, changes. Filled from saved scans at once.
4. **New facts** (8), in one version step, so that admins promote only once.
5. **Large customers** (9), when a target passes about 5,000 hosts.
6. **Scan control** (10, then 11).
