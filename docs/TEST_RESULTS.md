# Test results

What was checked, on what, and what nobody has checked yet. Read the *Not verified* parts before you rely on something.

## Time Machine and Fix durability (2026-12-28)

Checked the web app with made-up targets at desktop width and a 375 × 780 browser viewport. No live systems were scanned.

- **Time Machine** loaded all 17 recorded Northwind dates in both interpretations. Checked playback, pause, stopping on the last day, the activity chart, date picker, slider, search and bookmark creation, persistence after reload, rename, navigation and removal.
- **Fix durability** showed three fixes holding at 30 days and three too recent for that milestone on Northwind. The observed return took 49 days. The linked issue opened in Exposure. Pocket Heron had only a recent fix and Quillfeather had no verified fixes.
- **Automated checks** passed lint and 1,121 tests with 44 skipped. Tests cover manual closures, missing follow-up, incomplete scans, multiple verification periods, changes in ownership and dated intelligence.

The narrow viewport check used the desktop browser. The cross-team pattern calculation was covered by automated tests. The demo had no shared pattern to inspect in the browser.

## Faster tests, and a faster platform (2026-12-28)

On x86_64 Linux with 4 cores, Python 3.12, PostgreSQL 16 and BBOT 3.1.1. [testing.md](testing.md) says how the tests work now.

| Check | Result |
|---|---|
| `make test` | 1,065 tests: all pass, 44 skipped because they need BBOT. 37 to 42 seconds; one after the other it was 208 |
| Gate, scanner and checks inside the BBOT image | 179 tests: all pass, 9 skipped |
| Two labs at the same time, from two worktrees, with the test suite beside them | 50 of 50 checks in both, in 97 and 99 seconds. Nothing was left behind |
| A test run that was killed | the next run dropped its database |
| An upgrade of a database with three customers to migration 005 | every asset, neighbour and page of the inventory reads the same as before |
| Another customer's inventory after that upgrade | nothing read |
| The first 5,000 records of a new installation | stored in 0.7 seconds instead of 9.8 |
| Old and new masking of secrets, on 150,000 made-up texts | the same |
| Old and new reading of 700 damaged screenshots | the same |

The lab found a mistake: when a scan began in the same second in which a check had proven a fix, an issue that was back stayed fixed. That is corrected and has a test.

**Not verified:** the gains on a real large scan (the measurements used made-up events), how long migration 005 takes on a large database on a disk (2.2 seconds for 600,000 assets in memory, during which nobody can write to the inventory), and the lab on macOS.

## Multi-tenant platform (2026-12-23, version 0.4.0)

Run on macOS (Apple Silicon) with Docker 29.10.2, PostgreSQL 16, Python 3.12 and BBOT 3.1.1.

| Check | Result |
|---|---|
| Whole test suite on a fresh Docker installation (Linux) | 961 tests: all pass, 45 skipped because they need BBOT |
| Gate, scanner and checks inside the BBOT image (`make test-scanner`) | 164 tests: all pass, 8 skipped |
| Real BBOT scans in a network without a way out (`make lab`) | 36 of 36 checks |
| The made-up company, compared field by field with recon-recursion | the same, apart from documented wording and addresses |
| Every page in a browser, on the fresh installation | no script errors |
| Isolation: every tenant table and address attacked from another tenant | nothing read or changed |
| Another customer's results page while one customer overloads the service | 0.2 seconds |

Run again the same day on x86_64 Linux (kernel 6.8, Docker 29.10.1), without emulation:

| Check | Result |
|---|---|
| Test suite, split into six parallel runs | 960 tests: no failures, 42 skipped. The three test files that need BBOT ran in the next check instead |
| Gate, scanner and checks inside the BBOT image | 164 tests: all pass, 8 skipped |
| Real BBOT scans in a network without a way out (`make lab`) | 36 of 36 checks |

After `easm-admin accuracy` was added, on the same Linux machine:

| Check | Result |
|---|---|
| Test suite, split into parallel runs | 998 tests: no failures, 42 skipped. The three test files that need BBOT were not run again |
| `easm-admin accuracy` in Docker on the made-up company | report, JSON, a file of labels and a baseline all work |
| Its measurement on real customers | not done. The numbers in [ownership-accuracy.md](ownership-accuracy.md) come from made-up hosts |

**Not verified:** `standard` and `full` scans against public sources from start to finish, proof of a real domain, S3, real Jira, ServiceNow, GitHub, Slack, Splunk or Elastic accounts, a real Ollama model, and the service behind an HTTPS proxy.

## Scans against a list of known hosts (2026-12-23)

`make coverage` and [the guide to a first real scan](first-real-scan.md), on x86_64 Linux. No real domain was scanned or looked up.

| Check | Result |
|---|---|
| Test suite, in three parts | 979 tests: no failures, 42 skipped. The three test files that need BBOT ran in the next check instead |
| Gate, scanner and checks inside the BBOT image | 164 tests: all pass, 8 skipped |
| Real BBOT scans in a network without a way out (`make lab`) | 37 of 37 checks |
| The lab's five known hosts | 2 found, 2 given to the scan, 1 missed: a website that nothing links to |
| The guide's commands that turn a zone file and a list of hosts into the known list | work with a made-up zone |

**Not verified:** everything in the guide that needs a real domain, which is the DNS proof and the `passive` and `standard` scans, and zone files as real DNS providers write them.

## Executive view (2026-12-24)

On x86_64 Linux with Python 3.12, PostgreSQL 16, Node 24 and Chrome, with the made-up company.

| Check | Result |
|---|---|
| Test suite, each file in a process of its own | 1,101 tests: no failures, 44 skipped. The test files that need BBOT were not run |
| Open, new and fixed on every scan day, as the page counts them, compared with the register's trend | the same for all three targets |
| Roll-up and last visit asked for by another customer, whose targets have the same names | nothing read or changed. Members can't see each other's visits either |
| In a browser: every figure, decision, path, control and owner opened; the time line dragged and replayed; all eight questions presented with the arrow keys | no script errors. The slider stays under the pointer |
| Light and dark, at 1280, 1100 and 390 pixels | nothing wider than the screen |
| With reduced motion | nothing moves, and dragging works |
| A customer without problems, one that was never scanned, and a viewer | the page says what it knows, and that it knows nothing without a scan |

**Not verified:** real scan results, a customer with hundreds of targets or thousands of issues, Firefox and Safari, a screen reader, and full screen on a projector.

## Before accounts (2026-12-06, version 0.2.0)

Verified from a clean slate (`make clean build test demo scan`; BBOT image `stable-full` = 3.1.0, digest `sha256:2816772ec3d9`).

| Component | Version |
|---|---|
| PostgreSQL (container) | 16.16 |
| Python (runtime image) | 3.12.16 |
| BBOT (collector image) | 3.1.0 (`stable-full`, all module tools pre-installed) |
| Docker Engine / Compose | 29.10.1 / 5.8.1 |

**Verified:** unit tests (including native BBOT 3.x parsing), PostgreSQL integration, the guided demo, the README's CLI examples, and a live end-to-end BBOT scan, promotion and replay. **Not verified:** AWS/S3 (the S3 adapter has no automated test).

## `make test` (Docker, against PostgreSQL)

```text
test_epoch_timestamps_become_utc (test_bbot.NativeBbot.test_epoch_timestamps_become_utc) ... ok
test_every_event_normalizes_without_quarantine (test_bbot.NativeBbot.test_every_event_normalizes_without_quarantine) ... ok
test_in_scope_domain_and_its_ips (test_bbot.NativeBbot.test_in_scope_domain_and_its_ips) ... ok
test_out_of_scope_names_are_not_assets (test_bbot.NativeBbot.test_out_of_scope_names_are_not_assets) ... ok
test_resolved_hosts_become_edges (test_bbot.NativeBbot.test_resolved_hosts_become_edges) ... ok
test_underscore_labels_are_valid (test_bbot.NativeBbot.test_underscore_labels_are_valid) ... ok
test_uninterpreted_types_are_kept_without_assets (test_bbot.NativeBbot.test_uninterpreted_types_are_kept_without_assets) ... ok
test_unknown_non_bbot_types_still_quarantine (test_bbot.NativeBbot.test_unknown_non_bbot_types_still_quarantine) ... ok
test_determinism (test_core.Core.test_determinism) ... ok
test_immutable (test_core.Core.test_immutable) ... ok
test_integrity (test_core.Core.test_integrity) ... ok
test_invalid_host (test_core.Core.test_invalid_host) ... ok
test_no_inferred_ownership (test_core.Core.test_no_inferred_ownership) ... ok
test_demo_counts (test_replay_postgres.ReplayLifecycle.test_demo_counts) ... ok
test_late_event_keeps_widest_time_window (test_replay_postgres.ReplayLifecycle.test_late_event_keeps_widest_time_window) ... ok
test_promotion_retires_previous_projection (test_replay_postgres.ReplayLifecycle.test_promotion_retires_previous_projection) ... ok
test_quarantine_blocks_promotion_until_allowed (test_replay_postgres.ReplayLifecycle.test_quarantine_blocks_promotion_until_allowed) ... ok
test_registration_is_idempotent (test_replay_postgres.ReplayLifecycle.test_registration_is_idempotent) ... ok
test_replay_is_deterministic (test_replay_postgres.ReplayLifecycle.test_replay_is_deterministic) ... ok
test_stale_candidate_cannot_be_promoted (test_replay_postgres.ReplayLifecycle.test_stale_candidate_cannot_be_promoted) ... ok
test_tampered_evidence_fails_the_run (test_replay_postgres.ReplayLifecycle.test_tampered_evidence_fails_the_run) ... ok
Ran 21 tests in 0.690s
OK
```

## `make scan` (live, end to end)

Target: `scanme.nmap.org`, which the Nmap project provides for scan testing. Run with `BBOT_PRESETS=` and `BBOT_ARGS="--strict-scope -m http"` to keep it minimal.

```text
== 1. BBOT scan 20261206T235220Z (tenant: homelab)
   targets: scanme.nmap.org 
   presets: none
== 2. Register raw BBOT events as immutable evidence
   tenants/homelab/runs/20261206T235220Z/events/000001.jsonl.gz (11 events)
== 3. Build a candidate projection
{
  "candidate": {
    "observations": 11,
    "assets": 3,
    "asset_edges": 2,
    "quarantine": 0
  },
  "active": null
}
Candidate projection: 13
Review the comparison above, then promote it:
  make promote TENANT=homelab P=13
```

Then `make promote TENANT=homelab P=13`, and a fresh replay of the same evidence into a new projection:

```json
{
  "candidate": {
    "observations": 11,
    "assets": 3,
    "asset_edges": 2,
    "quarantine": 0
  },
  "active": {
    "observations": 11,
    "assets": 3,
    "asset_edges": 2,
    "quarantine": 0
  },
  "added": 0,
  "removed": 0
}
```

## `make demo`

```text
== 1. Register immutable evidence (tenant: demo-1796601132)
   3 synthetic events stored as gzip JSONL, catalogued with SHA-256 and record count
== 2. Build a projection from that evidence and promote it
{
  "observations": 3,
  "assets": 3,
  "asset_edges": 2,
  "quarantine": 0
}
   projection 11 is now the active inventory
== 3. Replay the same evidence into a fresh projection
{
  "candidate": {
    "observations": 3,
    "assets": 3,
    "asset_edges": 2,
    "quarantine": 0
  },
  "active": {
    "observations": 3,
    "assets": 3,
    "asset_edges": 2,
    "quarantine": 0
  },
  "added": 0,
  "removed": 0
}
   same pinned input + same pipeline version => identical result (added 0, removed 0)
== 4. New evidence arrives while projection 12 is waiting
   refused: ValueError: candidate not ready or stale; catch up first
   a candidate built before the new evidence is stale and cannot be promoted
== 5. Catch up, then compare
{
  "candidate": {
    "observations": 4,
    "assets": 5,
    "asset_edges": 3,
    "quarantine": 1
  },
  "active": {
    "observations": 3,
    "assets": 3,
    "asset_edges": 2,
    "quarantine": 0
  },
  "added": 2,
  "removed": 0
}
== 6. Quarantine gate
   refused: ValueError: quarantined records require explicit review
   the OPEN_TCP_PORT event is outside this normalizer's subset, so it was quarantined, not dropped
   after review an operator can run: easm --tenant demo-1796601132 promote 12 --allow-quarantine
Done. Browse the data: psql postgresql://easm:local-dev-only@127.0.0.1:55432/easm (schema easm)
```
