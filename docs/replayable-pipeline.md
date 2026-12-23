# Replayable discovery pipeline

**Scan once. Re-read what you found as often as your tools improve.**

Most of what an attack surface tool tells you is interpretation: which hosts belong together, who owns them, which finding matters. Interpretation gets better with every release. The internet it describes keeps changing too, so a rescan with a better tool mixes two questions: what changed out there, and what changed in here?

This design keeps them apart. Scanners record what they observed, and that evidence is never overwritten. The application turns it into an inventory, relationships, ownership assessments and findings, and can do so again from the start whenever it improves. Because old and new results come from the same evidence, any difference between them comes from the software.

> [!NOTE]
> This page describes the target design. Today, BBOT is the only scanner, every replay is a full rebuild with one pipeline version, and there is no automated rollback. The [README](../README.md#know-before-you-rely-on-it) lists the current limits, and [setup.md](setup.md#replay-from-the-command-line) shows the commands that work now.

## Architecture

Live ingestion and historical replay share one processing path. Only collection touches targets.

```mermaid
flowchart TB
    subgraph collect["1 · Collect: the only step that touches targets"]
        direction LR
        keys[/"Provider API keys<br/>Shodan and others"/] -.-> bbot["BBOT modules"]
        pd["ProjectDiscovery"]
    end

    subgraph preserve["2 · Preserve: immutable"]
        direction LR
        s3[("S3 evidence<br/>events · artifacts · manifests")] --> catalog[("Evidence catalog<br/>append-only")]
    end

    subgraph interpret["3 · Interpret: versioned, no network access"]
        direction LR
        reader["Evidence reader<br/>live or replay"] --> normalize["Normalize"] --> correlate["Correlate"] --> attribute["Attribute<br/>ownership"] --> findings["Evaluate<br/>findings"]
    end

    subgraph serve["4 · Serve: rebuildable"]
        direction LR
        projection[("Shadow projection<br/>inventory · graph · findings")] -- "compare → promote" --> active(["Active inventory"])
    end

    collect --> preserve --> interpret --> serve
    decisions["Human ownership<br/>decisions"] -.-> interpret
```

## Evidence vs. interpretation

Scanner evidence is *what was observed*; projections are *what we currently understand*.

| Layer | Storage | Behavior |
|---|---|---|
| Raw evidence, scan manifests | S3 | Immutable |
| Evidence catalog | PostgreSQL | Append-only |
| Normalized observations, ownership assessments | PostgreSQL | Versioned |
| Asset inventory, relationships | PostgreSQL | Rebuildable |
| Security findings | PostgreSQL | Recomputable, lifecycle preserved |
| Human ownership decisions | PostgreSQL | Preserved independently |

## Evidence layout

Keep the original scanner output, not only normalized JSON. Every chunk carries a checksum, original timestamps, scanner version, record count and a stable ID. Manifests record coverage gaps and incomplete scans.

```text
easm-evidence/tenants/{tenant_id}/runs/{run_id}/
├── inputs/snapshot.json
└── attempts/{attempt_id}/
    ├── events/000001.jsonl.gz, 000002.jsonl.gz, …
    ├── artifacts/{screenshots,certificates,responses}/
    └── manifests/manifest.json
```

## Versioned processing

Every run records which versions interpreted the evidence:

```json
{
  "pipeline_version": "2.3.0",
  "normalizer_version": "1.4.0",
  "correlation_version": "2.1.0",
  "attribution_version": "1.8.0",
  "finding_rules_version": "3.2.0",
  "source": "historical_replay",
  "projection_id": "projection_002",
  "network_access": false
}
```

That answers: *Why did this asset appear? Which evidence supports this ownership call? Did the service change, or did the parser improve? Can an older version reproduce the inventory?*

## Database additions

| Table | Purpose |
|---|---|
| `pipeline_versions` | Immutable processing configurations and code versions |
| `replay_runs` | Scope, status, progress, input watermark and errors |
| `projections` | Active and historical inventory generations |

Derived tables carry a projection ID. Raw evidence and human decisions stay independent.

## Replay modes

| Mode | Reprocesses | Cost |
|---|---|---|
| Normalization | Raw scanner output | Medium |
| Correlation | Asset relationships | Medium |
| Attribution | Ownership confidence | Low |
| Findings | Updated security rules | Low–medium |
| Full rebuild | All derived inventory from retained evidence | High |

Correlation and attribution can run from normalized observations alone, without reading S3.

## Safe promotion

Never rebuild the active inventory in place.

```mermaid
flowchart LR
    freeze["Freeze evidence<br/>high-water mark"] --> build["Build shadow<br/>projection"]
    build --> compare["Compare with<br/>active"]
    compare --> valid{"Identity, graph and<br/>ownership valid?"}
    valid -- no --> build
    valid -- yes --> catchup["Catch up on<br/>new evidence"]
    catchup --> switch["Atomic switch"]
    switch --> keep["Keep previous<br/>for rollback"]
```

Interpretation changes must not fire new-exposure alerts.

## Acceptance criteria

| Requirement | Criterion |
|---|---|
| Idempotency | Reprocessing creates no duplicates within a projection |
| Determinism | Same pinned inputs and logic give equivalent results |
| Network isolation | Zero target requests during replay |
| Crash recovery | Resume from the last committed checkpoint |
| Temporal accuracy | Older evidence never overwrites newer observations |
| Ownership preservation | Human decisions survive rebuilds |
| Tenant isolation | No cross-tenant evidence or relationships |
| Availability | No scheduled downtime for replay |
| Alert correctness | Zero parser-only exposure alerts |
| Evidence integrity | Checksums verified before processing |

## Roadmap

- **Production-grade evidence collection:** native BBOT and ProjectDiscovery output, lossless preservation, scan manifests and automated S3 reconciliation.
- **Provider API keys through BBOT module configuration** (Shodan and other third-party sources).
- **Historical reconstruction:** what the attack surface looked like on any past date, and what was known then versus discovered later.
- **Regression corpus:** sanitized, authorized historical evidence in CI to catch regressions in discovery, attribution, relationships, false positives, runtime and memory. Today there is a small made-up one, for [ownership answers](ownership-accuracy.md#the-check-in-ci) only.

> [!NOTE]
> **Decision:** immutable evidence plus versioned, rebuildable PostgreSQL projections. No Kafka, Spark, Redis, separate graph database or workflow orchestrator initially.
> **Limit:** replay can only use evidence that was collected and retained. New observations still require fresh scanning.
