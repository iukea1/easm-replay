# Replayable discovery pipeline: design

For people who build on this project: the intended production design in detail, and the [data model](#data-model-as-implemented-in-migrations001sql) underneath it. [Replayable discovery pipeline](replayable-pipeline.md) explains why it is built this way.

The guiding idea is to separate discovering infrastructure from interpreting it. BBOT and ProjectDiscovery collect evidence; application code normalizes, correlates, attributes and evaluates findings. PostgreSQL remains the inventory and graph; S3 preserves original evidence. Avoid Kafka, Redis, Spark, Neo4j and additional workflow orchestration initially.

## Intended architecture

```mermaid
flowchart TD
 A[BBOT and ProjectDiscovery] --> B[Immutable S3 evidence]
 B --> C[Evidence reader: live or replay]
 C --> D[Versioned normalization]
 D --> E[Correlation and attribution]
 E --> F[Inventory and finding projection]
 F --> G[PostgreSQL]
 B --> H[Historical shadow replay]
 H --> C
```

Raw evidence and manifests are immutable. The evidence catalog is append-only; normalized observations and ownership assessments are versioned; inventory, relationships and findings are recomputable. Human ownership decisions remain independently preserved, including finding lifecycle state. Scanner evidence describes what was observed; projections describe what is understood. Replay cannot recover data that was never collected or retained.

Illustrative example (not measured): 2.4 million retained observations, no new target requests, 12,450 to 15,872 assets, 38,200 to 61,440 edges, 320 to 847 shadow IT candidates after a better interpretation engine.

## Evidence layout

`tenants/{tenant}/runs/{run}/inputs/{snapshot}.json`, `attempts/{attempt}/events/{chunk}.jsonl.gz`, `artifacts/{artifact_id}`, `manifests/{manifest_id}.json`. Preserve original event timestamps, IDs, parent links, source modules, scanner versions, coverage gaps and configuration snapshots without secrets. Record object versions, SHA-256, counts and stable record IDs. Chunk uploads periodically; reconcile the upload/catalog gap; mark partial attempts honestly. Never overwrite historical evidence. Retain artifact references, enforce expiry and restore database backups alongside S3. Replay uses retained evidence only.

## Processing version

Record pipeline, normalizer, correlation, attribution and finding-rule versions, code/config hashes, input watermark, projection ID, and historical versus live source. Use one processing path for both live and replay. Same pinned input and version must yield equivalent results. Separate observation time from ingestion time, never let late or partial results erase more recent successful state. Record malformed events and preserve raw bytes. No inferred ownership merely from shared hosting. Stable identities and provenance across projections enable human decision preservation; explicit identity migrations are required for canonicalization changes.

## Database extension

Add pipeline_versions, replay_runs and projections to the core inventory schema. Include tenant and projection keys on derived tables; raw evidence and human decisions are independent. Composite foreign keys protect graph endpoints; use restricted roles and RLS in production. Use bounded recursive queries for graph traversal. Preserve relationship episodes and finding status, not just min/max timestamps. Never infer removal from a single incomplete scan.

Modes: normalize raw evidence; correlate normalized records; attribute ownership; recompute findings; full rebuild. Lower-stage replays can reuse compatible upstream results; full replay costs more but is simpler to implement initially.

## Shadow promotion

Freeze catalog high-water mark; build candidate; compare assets, edges, finding and ownership changes; validate; catch up; atomically switch active projection; retain previous generation for rollback. Coordinate concurrent ingestion and promotion under a tenant-level fence. Suppress ordinary exposure-change alerts for interpretation changes; label newly interpreted historical findings separately. For true live operation, continue active ingestion while replay proceeds and route new evidence to the promoted projection after cutover. Never silently lose a human decision during promotion.

## Acceptance criteria

- Idempotency: duplicate input creates no duplicate observations, edges or changes.
- Determinism: identical pinned inputs produce equivalent projections.
- No target requests in replay; enforce egress policy, allow only required storage/database access.
- Resume after crash from committed chunk checkpoint.
- Temporal accuracy: late events do not regress state; incomplete coverage remains visible.
- Human decisions and tenant isolation preserved; no cross-tenant references or evidence reads.
- Atomic promotion and rollback, no planned downtime; suppress parser-only alerts.
- Verify evidence checksum, counts and object version before committing.

## Two extensions

1. Historical time travel: reconstruct what was exposed at a past time, distinguish what was known then from later interpretation (bitemporal history).
2. Sanitized historical regression corpus: use authorized fixtures in CI to test precision, recall, relationships, false positives, runtime and memory before promoting a new processor. Hold out tenants and time windows; avoid treating predictions as ground truth.

## Build order

Tenant scope and evidence catalog; durable collection; job queue and isolated scan workers; shared normalizer; replay checkpoints; projections and comparisons; promotion and rollback; ownership review and seed compiler; refresh and weekly rediscovery; UI and operational monitoring. Track queue age, replay duration, quarantine rate, evidence lag, coverage and cost. This package implements a subset, as specified in README.md.

## Data model (as implemented in `migrations/001.sql`)

Every derived table is keyed by `tenant` and `projection`, so a candidate is built next to the active projection without touching it. Evidence and human ownership decisions are independent of projections.

```mermaid
erDiagram
    tenants ||--o{ evidence_objects : catalogs
    tenants ||--o{ projections : has
    tenants ||--o{ ownership_decisions : records
    pipeline_versions ||--o{ projections : builds
    projections ||--|| replay_runs : "progress + checkpoint"
    projections ||--o{ observations : contains
    projections ||--o{ assets : contains
    projections ||--o{ quarantine : holds
    evidence_objects ||--o{ observations : "source of"
    evidence_objects ||--o{ quarantine : "source of"
    assets ||--o{ asset_edges : "src / dst"
    asset_edges ||--o{ edge_evidence : "backed by"
    observations ||--o{ edge_evidence : cites

    tenants {
        text id PK
        bigint active_projection
    }
    evidence_objects {
        bigint id PK
        text object_key
        text version_id
        text sha256
        int record_count
    }
    projections {
        bigint id PK
        text pipeline FK
        text status
        bigint watermark
    }
    replay_runs {
        bigint projection PK
        text status
        bigint checkpoint
        text error
    }
    observations {
        text id PK
        bigint evidence_id FK
        int seq
        timestamptz observed_at
        jsonb payload
    }
    assets {
        text id PK
        text kind
        text canonical_key
        timestamptz first_seen
        timestamptz last_seen
    }
    asset_edges {
        text src PK
        text relation PK
        text dst PK
        timestamptz first_seen
        timestamptz last_seen
    }
    edge_evidence {
        text src PK
        text relation PK
        text dst PK
        text observation PK
    }
    quarantine {
        bigint evidence_id PK
        int seq PK
        text reason
    }
    ownership_decisions {
        bigint id PK
        text asset_id
        text label
        text actor
        text reason
    }
    pipeline_versions {
        text id PK
        jsonb configuration
    }
```

`visits` (`migrations/004_visits.sql`) belongs to a membership and not to a projection: it holds when a member last looked at the executive view.

Projection status moves `building → ready → active → retired`; see the [lifecycle diagram](images/lifecycle.svg).
