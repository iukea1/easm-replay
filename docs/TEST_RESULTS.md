# Test results

Last verified **2026-12-06** from a clean slate (`make clean build test demo`).

| Component | Version |
|---|---|
| PostgreSQL (container) | 16.16 |
| Python (runtime image) | 3.12.16 |
| Python (local, non-Docker run) | 3.14.8 |
| Docker Engine / Compose | 29.10.1 / 5.8.1 |

**Verified:** unit tests, PostgreSQL integration, the guided demo, and the README's CLI examples. **Not verified:** AWS/S3 (the S3 adapter has no automated test).

## `make test` (Docker, against PostgreSQL)

```text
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
Ran 13 tests in 0.293s
OK
```

## `make demo`

```text
== 1. Register immutable evidence (tenant: demo-1796585215)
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
   after review an operator can run: easm --tenant demo-1796585215 promote 12 --allow-quarantine
Done. Browse the data: psql postgresql://easm:local-dev-only@127.0.0.1:55432/easm (schema easm)
```
