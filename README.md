<p align="center">
  <img src="docs/images/hero.svg" alt="easm-replay: collect attack-surface evidence once, reinterpret it safely" width="100%">
</p>

# easm-replay

**A replayable external attack surface management (EASM) pipeline.** Scanners describe *what was observed*; this project keeps that evidence immutable and rebuilds *what it means* as versioned, comparable projections in PostgreSQL. When the interpretation improves, you replay old evidence instead of re-scanning anyone.

- **Evidence is immutable.** Gzip JSONL chunks on local disk or versioned S3, catalogued with SHA-256, record counts and object versions. Nothing is ever overwritten.
- **Interpretation is versioned.** A projection records the pipeline version and the exact evidence watermark it was built from. The same input and version always give the same result.
- **Changes are safe.** A new projection is built side by side, compared with the active one, and promoted atomically only when it is current and has no unreviewed quarantined records.
- **Replay never touches targets.** The only network step is the original scan.
- **Batteries included.** BBOT and PostgreSQL run in Docker: point it at your own domains with `make scan`.

> [!NOTE]
> This is a deliberately narrow **reference implementation**, not a production EASM platform. See [Scope](#scope) for exactly what is and is not implemented.

## How it works

<img src="docs/images/pipeline.svg" alt="Evidence chunks are verified, normalized by a versioned pipeline and written to projection tables, one transaction per chunk, with unsupported records quarantined" width="100%">

Every evidence chunk is processed in one database transaction: verify the checksum and record count, normalize each record, write observations, assets and edges (or quarantine the record), then advance the checkpoint. A crash simply resumes from the last committed chunk. See [docs/replayable-pipeline.md](docs/replayable-pipeline.md) for the target design (diagrams, replay modes, acceptance criteria, roadmap) and [docs/architecture.md](docs/architecture.md) for the data model.

## Quick start (Docker)

Requires Docker with Compose. Everything runs in containers; the demo and tests scan nothing.

```bash
docker compose up -d --wait postgres     # PostgreSQL 16 with the schema applied
docker compose run --rm demo             # guided walkthrough of the whole lifecycle
docker compose run --rm test             # unit + PostgreSQL integration tests
```

Use the CLI directly with the `easm` service (evidence is kept in a named volume):

```bash
easm() { docker compose run --rm -T easm "$@"; }

easm --tenant demo register /app/examples/events.jsonl \
  --key tenants/demo/runs/example/events/000001.jsonl.gz
P=$(easm --tenant demo start)          # prints the new projection ID
easm --tenant demo run "$P"
easm --tenant demo compare "$P"
easm --tenant demo promote "$P"
easm --tenant demo summary "$P"
```

The database is published on `127.0.0.1:55432` (user `easm`, password `local-dev-only`, schema `easm`) so you can explore it with `psql` or any SQL client. `make help` lists shortcuts for all of the above.

## Scan your own domains with BBOT

The `collector` container runs [BBOT](https://github.com/blacklanternsecurity/bbot) 3.x and feeds its raw output straight into the evidence store. Everything after the scan is the same replayable pipeline.

> [!IMPORTANT]
> Only scan domains, hosts and networks you own or have written permission to test.

```mermaid
flowchart LR
    targets[/"config/targets.txt"/] --> bbot["BBOT<br/>collector container"]
    keys[/"config/secrets.yml<br/>optional API keys"/] -.-> bbot
    bbot -- "raw output.json<br/>split into chunks" --> evidence[("Evidence store<br/>immutable")]
    evidence --> candidate["Candidate projection<br/>PostgreSQL"]
    candidate -- "make promote<br/>after review" --> active(["Active inventory"])
```

**1. Configure** (all three files are git-ignored):

```bash
cp config/targets.example.txt config/targets.txt       # one domain, host, IP or CIDR per line
cp config/secrets.example.yml config/secrets.yml       # optional: Shodan, SecurityTrails, VirusTotal, Censys...
cp config/blacklist.example.txt config/blacklist.txt   # optional: things BBOT must never touch
cp .env.example .env                                   # optional: tenant, presets, extra BBOT flags
```

**2. Scan** (the first build downloads the ~3 GB `bbot:stable-full` image, which ships every module's tools pre-installed, so scans start immediately):

```bash
make scan
```

This runs BBOT, registers its raw events as immutable gzip chunks, builds a candidate projection and prints how it compares with the active inventory.

**3. Review and promote:**

```bash
make promote TENANT=homelab P=<projection id printed by the scan>
```

| Setting (`.env`) | Default | Purpose |
|---|---|---|
| `BBOT_TAG` | `stable-full` | BBOT image tag. `stable-full` is the newest release with every module's tools pre-installed; `make update-bbot` pulls it. Pin (e.g. `3.1.0-full`) for reproducible builds |
| `TENANT` | `homelab` | Evidence and inventory namespace |
| `BBOT_PRESETS` | `subdomain-enum` | Space-separated presets (`web`, `baddns`, `web-screenshots`, `nuclei-budget`, ...); list them with `docker compose run --rm --entrypoint bbot collector -lp` |
| `BBOT_ARGS` | *(empty)* | Extra flags, e.g. `--strict-scope`, `-em dnsbrute`, `-m portscan` (also uncomment `cap_add` in `compose.yaml` for masscan) |

What pipeline 1.1.0 interprets from BBOT today: in-scope `DNS_NAME`s become domains, their A/AAAA results become IPs with `resolves_to` edges, and `IP_ADDRESS` events become IPs. Every other BBOT event (URLs, open ports, technologies, findings, ...) is kept as an observation without assets: the raw evidence is retained, so a future pipeline version can replay it. BBOT always runs inside the collector container (built from the official `blacklanternsecurity/bbot` image; each scan prints its version), never on the host. BBOT publishes `linux/amd64` images only; on Apple Silicon the collector runs under emulation (slower, but it works). BBOT's own scan folders (logs, CSV, TXT) stay in the `scans` volume.

## Running on a Mac

Works with [Docker Desktop](https://www.docker.com/products/docker-desktop/) on Apple Silicon and Intel Macs. PostgreSQL and the `easm` images run natively; only the BBOT collector needs emulation, because BBOT publishes `linux/amd64` images only (`compose.yaml` already sets `platform: linux/amd64` for it).

**1. Install the tools**

```bash
xcode-select --install          # provides make and git, if you don't have them
brew install --cask docker      # or download Docker Desktop from docker.com
```

**2. Turn on Rosetta (Apple Silicon only).** In Docker Desktop open **Settings → General**, choose **Apple Virtualization framework** under *Virtual Machine Options*, enable **Use Rosetta for x86_64/amd64 emulation on Apple Silicon**, then **Apply & restart**. It is on by default on macOS 14.1 and later. Check it works:

```bash
docker run --rm --platform linux/amd64 alpine uname -m    # prints x86_64
```

**3. Give Docker enough room.** In **Settings → Resources → Advanced**:

| Resource | Recommendation | Why |
|---|---|---|
| Disk | 10 GB free | The `bbot:stable-full` image is about 3.2 GB; PostgreSQL and the easm images add about 1 GB; scans and evidence grow from there |
| Memory | 8 GB or more | BBOT, nuclei and headless Chrome (screenshots) run side by side on larger presets |
| CPUs | 4 or more | Emulated code is CPU-heavy |

**4. Build and scan** as described in [Scan your own domains with BBOT](#scan-your-own-domains-with-bbot):

```bash
make build    # first run downloads ~3 GB for the BBOT image
make scan
```

**Good to know**

- **Emulation is slower** than running natively. Small scans are fine; for large or recurring scans, use an x86_64 Linux host, where the same `compose.yaml` runs BBOT natively.
- **Smaller download:** `BBOT_TAG=stable` in `.env` uses the ~850 MB image instead, but BBOT then installs its module tools at the start of every scan (there is no tool cache volume, so the `-full` tools are never hidden).
- **Clean up:** `make clean` deletes the database, evidence and scan volumes; `make purge` also removes this project's images, including the ~3 GB BBOT image.

## Projection lifecycle

<img src="docs/images/lifecycle.svg" alt="start, building, ready, then two gates (current with catalog, quarantine empty) before active; the previous active projection is retired in the same transaction" width="100%">

| Command | What it does |
|---|---|
| `register FILE --key KEY` | Stores a chunk immutably and adds it to the evidence catalog (idempotent) |
| `start` | Creates a projection with a frozen watermark (the catalog's high-water mark) |
| `run P [--catch-up]` | Builds the projection chunk by chunk; `--catch-up` extends it to newer evidence |
| `compare P` | Counts for the candidate and the active projection, plus assets added and removed |
| `promote P [--allow-quarantine]` | Atomically makes `P` active and retires the previous one; refuses stale or unreviewed candidates |
| `summary P` | Observation, asset, edge and quarantine counts |

## What the demo shows

<img src="docs/images/demo.svg" alt="Three synthetic events become two domains and one IP joined by two resolves_to edges; replaying gives an identical result" width="100%">

`docker compose run --rm demo` then adds [`examples/late-evidence.jsonl`](examples/late-evidence.jsonl) to show the two promotion gates in action: the waiting candidate is refused as stale, `--catch-up` pulls in the new chunk, and its `OPEN_TCP_PORT` event (outside this normalizer's subset) is quarantined, which blocks promotion until an operator reviews it.

## Repository layout

```text
.
├── collector/                BBOT 3.x + easm CLI image and the scan script behind `make scan`
├── config/                   *.example files for targets, API keys and blacklist
├── src/easm/                 Python package (CLI: `easm`)
│   ├── cli.py                argparse entry point
│   ├── evidence.py           immutable local/S3 evidence stores, checksums, chunk reader
│   ├── pipeline.py           versioned, deterministic normalization
│   └── replay.py             projections: build, compare, promote (PostgreSQL)
├── migrations/001.sql        schema (applied automatically by the postgres container)
├── examples/                 synthetic evidence, plus a real BBOT scan of scanme.nmap.org
├── tests/
│   ├── test_core.py          unit tests, no database needed
│   ├── test_bbot.py          native BBOT 3.x normalization
│   └── test_replay_postgres.py  lifecycle guarantees against real PostgreSQL
├── scripts/demo.sh           guided walkthrough used by `docker compose run --rm demo`
├── docs/
│   ├── replayable-pipeline.md  target design, replay modes, roadmap
│   ├── architecture.md       intended production design and data model
│   ├── images/               diagrams used in this README
│   └── TEST_RESULTS.md       latest verified test and demo run
├── Dockerfile                runtime image (non-root) + test stage
├── compose.yaml              postgres, collector, easm CLI, demo and test services
└── Makefile                  shortcuts
```

## Local development without Docker

Requires Python 3.11+ and a PostgreSQL database with `migrations/001.sql` applied (`docker compose up -d --wait postgres` is the easiest way).

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e .
export DATABASE_URL='postgresql://easm:local-dev-only@127.0.0.1:55432/easm'
python -m unittest discover -s tests -v    # integration tests run when DATABASE_URL is set
easm --help
```

## S3

Set `EVIDENCE_BUCKET` to a private, versioned bucket with restricted IAM permissions. The S3 adapter uses conditional writes and exact version IDs. Use a trusted administrative environment and tenant-scoped credentials. Enable encryption, block public access, configure retention, and consider Object Lock where required. S3 access is network access; the intended offline guarantee refers to no contact with discovery targets. Enforce outbound allowlisting at deployment. Local sample does not use S3.

## Scope

This is a deliberately narrow reference implementation, not a production-ready EASM platform.

### What's implemented

Immutable compressed local/S3 evidence adapters, checksums and counts, restartable chunk transactions, deterministic event IDs, normalization for a small BBOT-style DNS/IP subset (pipeline 1.1.0 also reads native BBOT 3.x events), a BBOT collector container (`make scan`), observed-time min/max state, evidence-backed edges, quarantine, versioned projections, candidate comparison and transactional promotion, ownership decision schema separate from projections.

### What's not implemented or verified

No ProjectDiscovery adapter, full BBOT event interpretation beyond DNS names and IPs (other BBOT events are retained but not yet turned into assets), scheduler, web UI, finding engine, ownership assessment persistence, full graph lifecycle, S3 reconciler, manifest writer, automated alert delivery, or live dual-ingestion. Registration is a trusted offline import, not lossless scanner collection (it parses and reserializes JSON). No production tenant authorization or RLS: tenant IDs must be supplied by a trusted operator; do not expose this CLI to untrusted users. No automated rollback of a retired projection. Pipeline version is a manually maintained constant and does not pin code hashes. No hard network sandbox. Evidence chunks are read into memory, and chunk sizes must be bounded by operators. S3 write/catalog registration is not atomic; orphan recovery is manual. PostgreSQL and AWS integration are not verified unless explicitly listed in test results. Read [docs/architecture.md](docs/architecture.md) for the intended production design.

PostgreSQL integration is verified: see [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md). AWS/S3 is not.

## License

[MIT](LICENSE). BBOT is a separate project with its own license.
