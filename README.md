<p align="center">
  <img src="docs/images/hero.svg" alt="easm-replay: collect attack-surface evidence once, reinterpret it safely" width="100%">
</p>

# easm-replay

**See everything your customers expose to the internet, what to fix first, and proof that it is fixed.** One installation serves many customers, each with their own people, targets and results.

![The exposure map, with what to fix first](docs/images/app-exposure.png)

Under it is a replayable pipeline. Scanners describe *what was observed*; this project keeps that evidence immutable and rebuilds *what it means* as versioned, comparable projections in PostgreSQL. When the interpretation improves, you replay old evidence instead of re-scanning anyone.

- **Evidence is immutable.** Gzip JSONL chunks on local disk or versioned S3, catalogued with SHA-256, record counts and object versions. Nothing is ever overwritten.
- **Interpretation is versioned.** A projection records the pipeline version and the exact evidence watermark it was built from. The same input and version always give the same result.
- **Changes are safe.** A new projection is built side by side, compared with the active one, and promoted atomically only when it is current and has no unreviewed quarantined records.
- **Replay never touches targets.** The only network step is the original scan.
- **Customers stay apart.** Each tenant has its own evidence, inventory and people, and PostgreSQL itself refuses to show one tenant's rows to another.
- **Only scan what is yours.** Customers prove control of a domain before they can scan it, and scans run in a container without access to anyone's data.
- **Batteries included.** BBOT and PostgreSQL run in Docker.

The browser app comes from [recon-recursion](https://github.com/iukea1/recon-recursion): exposure map, assets, companies, cloud match, changes, reports, your own rules, tickets and alerts. See [Scope](#scope) for what is and isn't there.

## How it works

<img src="docs/images/pipeline.svg" alt="Evidence chunks are verified, normalized by a versioned pipeline and written to projection tables, one transaction per chunk, with unsupported records quarantined" width="100%">

Every evidence chunk is processed in one database transaction: verify the checksum and record count, normalize each record, write observations, assets and edges (or quarantine the record), then advance the checkpoint. A crash simply resumes from the last committed chunk. See [docs/replayable-pipeline.md](docs/replayable-pipeline.md) for the target design (diagrams, replay modes, acceptance criteria, roadmap) and [docs/architecture.md](docs/architecture.md) for the data model.

## Try the app

Requires Docker with Compose. This opens a made-up company, so nothing gets scanned.

```bash
make web                                                             # http://127.0.0.1:8080
docker compose run --rm admin demo northwind
docker compose run --rm admin invite northwind you@example.com       # prints the link to open
```

## A look around

### For everyone who fixes things

| | |
|---|---|
| ![An issue with its steps](docs/images/app-issue.png)<br>**Fix it and prove it.** How it was found, what to do, who does it, and a check that proves the fix | ![Assets as screenshots](docs/images/app-assets.png)<br>**Assets.** Every system as a picture. Confirm and tag what is yours, and see what you could shut down or what is in none of your clouds |
| ![Before and after pictures](docs/images/app-changes.png)<br>**Changes.** What appeared, vanished or looks different since the last scan | ![Companies and domains](docs/images/app-companies.png)<br>**Companies.** What a customer owns, and domains they may have missed. The look-up runs on your server |
| ![Trend and key figures](docs/images/app-report.png)<br>**Report.** The trend, a page for management, and CSV, JSON or SARIF | ![Dark mode](docs/images/app-dark.png)<br>**Dark mode** follows the system. Everything works with the keyboard, too |

Press `/` to find a host or to ask whether a CVE affects you. **Ask** answers questions about the results, if you run a model for it.

### For each customer's admins

| | |
|---|---|
| ![Permission and proof of a domain](docs/images/app-permission.png)<br>**Targets.** What may be scanned, until when, and the DNS record that proves the domain. Schedules and the emergency stop are here, too | ![Members and roles](docs/images/app-members.png)<br>**Members.** One-time links, four roles, and an audit log of who did what |
| ![Integrations](docs/images/app-integrations.png)<br>**Integrations.** Tickets, alerts, feeds and API keys, stored encrypted | **More in Settings**<br>*Rules:* what must never be on the internet<br>*Inventory:* compare and switch versions of the results<br>*Audit log:* entries can't be changed or deleted |

The name at the top left switches between targets and customers. People see only the actions that their role allows.

<img src="docs/images/app-phone.png" alt="The exposure map on a phone" width="280">

It also works on a phone.

## Replay from the command line

Everything runs in containers; the demo and tests scan nothing.

```bash
docker compose up -d --wait postgres     # PostgreSQL 16
docker compose run --rm demo             # guided walkthrough of the whole lifecycle
docker compose run --rm test             # unit + PostgreSQL integration tests
```

A small `migrate` container applies the schema before anything else touches the database.

Use the CLI directly with the `easm` service (evidence is kept in a named volume). A tenant has to exist first, and only the operator's tool, `easm-admin`, can create one:

```bash
docker compose run --rm admin tenant create demo

easm() { docker compose run --rm -T easm "$@"; }

easm --tenant demo register /app/examples/events.jsonl \
  --key tenants/demo/runs/example/events/000001.jsonl.gz
P=$(easm --tenant demo start)          # prints the new projection ID
easm --tenant demo run "$P"
easm --tenant demo compare "$P"
easm --tenant demo promote "$P"
easm --tenant demo summary "$P"
```

The database is published on `127.0.0.1:55432` (user `easm`, password `local-dev-only`, schema `easm`) so you can explore it with `psql` or any SQL client. That user owns the tables and sees every tenant. If the port is taken, set `EASM_DB_PORT` in `.env`. `make help` lists shortcuts for all of the above.

## Customers and accounts

One installation serves many customers. Each customer is a **tenant**; a person has one account and can belong to several tenants with a different role in each (`viewer`, `analyst`, `admin`, `owner`). There is no sign-up: the operator creates the tenant and invites its first owner, who can then invite the others.

```bash
make web                                                   # the service, on http://127.0.0.1:8080
make tenant TENANT=acme TENANT_NAME="Acme Corp"
make invite TENANT=acme EMAIL=sam@example.com ROLE=owner   # prints a one-time link, valid for 7 days
```

Open the link in a browser to create the account. `make web` starts only the app; `make start` also starts the worker and the scanner.

| `docker compose run --rm admin ...` | What it does |
|---|---|
| `migrate` | Applies new migrations and sets the passwords of the restricted database users |
| `tenant create ID [--name NAME] [--if-missing]` | Creates a customer. The ID is part of every evidence key and cannot be changed |
| `tenant list` | Tenants with their member count and active projection |
| `tenant limit ID passive\|standard\|full` | The loudest scan this customer may start. `standard` at first |
| `invite TENANT EMAIL [--role owner]` | Prints a one-time link |
| `target approve TENANT VALUE [--supplier]`, `target withdraw TENANT VALUE` | Vouches for a network or supplier that a DNS record can't prove, or takes it back |
| `stop`, `resume` | Ends the scans of all customers and refuses new ones, until resumed |
| `demo TENANT` | Fills a tenant with made-up companies |
| `lists refresh` | Downloads the public lists now; the worker does it by itself |
| `secret-key` | Prints a new `EASM_SECRET_KEY` |
| `user list` | Accounts and their tenants |
| `user reset-password EMAIL` | Prints a temporary password and ends all their sessions |
| `user disable EMAIL`, `user enable EMAIL` | Closes an account at once, or opens it again |

| Setting (`.env`) | Default | Purpose |
|---|---|---|
| `EASM_WEB_PORT`, `EASM_DB_PORT` | `8080`, `55432` | Ports on this machine, reachable from this machine only |
| `EASM_PUBLIC_URL` | `http://127.0.0.1:<web port>` | The address people use. The service answers to no other (not even `localhost`) |
| `EASM_TRUSTED_PROXIES` | *(empty)* | Address of the HTTPS proxy in front of the service. Without it, all visitors count as one address for the sign-in limit |
| `EASM_SECRET_KEY` | *(empty)* | Encrypts the keys and passwords that customers save. Without it, integrations are off |
| `EASM_ANALYST_URL`, `EASM_ANALYST_MODEL` | *(empty)* | Your own Ollama server for "Ask your results". Off without them |
| `EASM_OWNER_PASSWORD`, `EASM_APP_PASSWORD`, `EASM_AUTH_PASSWORD`, `EASM_WORKER_PASSWORD` | for local development only | Database passwords. The scanner gets none of them |

> [!IMPORTANT]
> Before anyone else uses it: change the four passwords before the first start, and put the service behind HTTPS.

[docs/accounts-and-isolation.md](docs/accounts-and-isolation.md) describes the roles, the API, how isolation works and what it does not cover.

## Scan

> [!IMPORTANT]
> Only scan domains, hosts and networks you own or have written permission to test.

```bash
make start      # the app, the worker and the scanner; the first time downloads about 3 GB for BBOT
```

In the app, add a target under *Settings → Targets*, add the DNS record that it shows, and press *Scan*. When the scan is done, the results appear by themselves. From the command line:

```bash
make scan TENANT=acme TARGET=web PROFILE=standard EMAIL=sam@example.com
```

[docs/scanning.md](docs/scanning.md) explains permission, profiles, what ends a scan and how the scanner is kept apart. `make collect` is the older way for the operator alone: it scans `config/targets.txt` (see `config/*.example.*` and `.env.example`), without permission checks and without issues.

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
make build    # first run downloads ~3 GB for each of the two BBOT images
make start
```

**Good to know**

- **Emulation is slower** than running natively. Small scans are fine; for large or recurring scans, use an x86_64 Linux host, where the same `compose.yaml` runs BBOT natively.
- **Smaller download:** `BBOT_TAG=stable` in `.env` uses the ~850 MB image for `make collect` instead, but BBOT then installs its module tools at the start of every scan (there is no tool cache volume, so the `-full` tools are never hidden).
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
├── collector/                the scanner image, and the older collector behind `make collect`
├── config/                   *.example files for targets, API keys and blacklist
├── src/easm/                 Python package
│   ├── cli.py                `easm`: evidence and projections of one tenant
│   ├── admin.py              `easm-admin`: migrations, tenants and accounts, for the operator
│   ├── web.py, api.py        `easm-web`: pages and JSON API
│   ├── worker.py             `easm-worker`: queue, evidence, schedules, alerts
│   ├── scan/                 runs BBOT inside the scanner: gate, checks, presets
│   ├── targets.py, jobs.py   permission to scan, proofs, the queue
│   ├── runs.py, state.py     a scan as evidence; everything about one target
│   ├── recon/                issues, priorities, rules, companies, cloud, reports (from recon-recursion)
│   ├── integrations.py, outbound.py  customers' services, and the only way out to them
│   ├── ui/                   the browser app, plain JavaScript without a build step
│   ├── accounts.py           sign-in, sessions, members, invitations
│   ├── inventory.py          reading the inventory, ownership decisions, audit log
│   ├── db.py                 connections that are bound to one tenant
│   ├── migrate.py            applies migrations/ in order, once each
│   ├── evidence.py           immutable local/S3 evidence stores, checksums, chunk reader
│   ├── pipeline.py           versioned, deterministic normalization
│   └── replay.py             projections: build, compare, promote (PostgreSQL)
├── migrations/               schema, accounts and tenant isolation (applied by the `migrate` container)
├── examples/                 synthetic evidence, plus a real BBOT scan of scanme.nmap.org
├── tests/
│   ├── test_core.py          unit tests, no database needed
│   ├── test_bbot.py          native BBOT 3.x normalization
│   ├── support.py            a migrated database of its own for the tests below
│   ├── test_replay_postgres.py  lifecycle guarantees against real PostgreSQL
│   ├── lab.sh                real scans in a network without a way out
│   └── test_*.py             isolation, accounts, permission, scans, issues, API, pages
├── scripts/demo.sh           guided walkthrough used by `docker compose run --rm demo`
├── docs/
│   ├── accounts-and-isolation.md  tenants, roles, sessions and the API
│   ├── scanning.md           permission, profiles, scanner and worker
│   ├── feature-map.md        what came from recon-recursion, and how
│   ├── replayable-pipeline.md  target design, replay modes, roadmap
│   ├── architecture.md       intended production design and data model
│   ├── images/               diagrams used in this README
│   └── TEST_RESULTS.md       latest verified test and demo run
├── Dockerfile                runtime image (non-root) + test stage
├── compose.yaml              postgres, migrate, web, worker, scanner, admin, CLI, demo, test, collector
└── Makefile                  shortcuts
```

## Local development without Docker

Requires Python 3.11+ and a PostgreSQL database (`docker compose up -d --wait postgres` is the easiest way). There is a connection string for each database user:

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[test]'

# The owner: migrations and easm-admin only
export EASM_ADMIN_DATABASE_URL='postgresql://easm:local-dev-only@127.0.0.1:55432/easm'
# Inventory: easm and easm-web
export DATABASE_URL='postgresql://easm_app:app-local-dev-only@127.0.0.1:55432/easm'
# Accounts: easm-web
export EASM_AUTH_DATABASE_URL='postgresql://easm_auth:auth-local-dev-only@127.0.0.1:55432/easm'

EASM_APP_PASSWORD=app-local-dev-only EASM_AUTH_PASSWORD=auth-local-dev-only \
  EASM_WORKER_PASSWORD=worker-local-dev-only easm-admin migrate
easm-admin tenant create demo
easm --tenant demo start

# Integration tests make databases of their own, and are skipped without this variable
EASM_TEST_DATABASE_URL="$EASM_ADMIN_DATABASE_URL" python -m unittest discover -s tests -v

export EASM_EVIDENCE=./evidence
easm-web    # serves on http://127.0.0.1:8080 until you stop it
```

`easm` and `easm-web` refuse to run as the owner, because tenant isolation does not bind that user.

## Upgrading from 0.2

Existing volumes keep their data. Get the new version, rebuild the images and start as usual; `migrate` upgrades the database in one transaction:

```bash
docker compose build
make up
```

- `register` no longer creates tenants. Use `make tenant` or `easm-admin tenant create`; `make collect` does it for you.
- `make scan` is now for targets with a permission. The scan of `config/targets.txt` is called `make collect`.
- The processing version is new, so an admin decides when to switch: *Settings → Inventory*, or `easm start`, `run` and `promote`.
- Tenant IDs now have 1 to 63 lower-case letters, digits and hyphens, and evidence keys must lie below `tenants/<tenant>/`. If older rows break these rules, `migrate` stops, names the rule and leaves the database as it was.
- The `easm` command line and the collector now connect as `easm_app`. If you set `DATABASE_URL` yourself, change its user.

## S3

Set `EVIDENCE_BUCKET` to a private, versioned bucket with restricted IAM permissions. The S3 adapter uses conditional writes and exact version IDs. Use a trusted administrative environment and tenant-scoped credentials. Enable encryption, block public access, configure retention, and consider Object Lock where required. S3 access is network access; the intended offline guarantee refers to no contact with discovery targets. Enforce outbound allowlisting at deployment. Local sample does not use S3.

## Scope

### What's there

- **Customers:** tenants kept apart by PostgreSQL row-level security and separate database users, accounts by invitation, four roles, an audit log
- **Permission:** proof of domain control, approval of networks, hours and speed, schedules, emergency stop
- **Scans:** BBOT 3.1.1 in a container of its own, plus checks of email protection, lookalike domains and certificates
- **Results:** exposure map, priorities, steps to fix and proof of the fix, attack paths, your own rules, assets and tags, companies, cloud match, changes with pictures, reports, CSV, JSON and SARIF
- **Connections:** Jira, ServiceNow, GitHub, Slack, Splunk, Elastic, and questions to a model that you run
- **Replay:** immutable evidence, versioned projections, comparison and promotion

### What's not

- No second factor, single sign-on, sending of invitations by email, or API tokens. So recon-recursion's GitHub Action isn't here either.
- No ProjectDiscovery adapter, and no automated return to a retired projection.
- Evidence of all tenants shares one folder tree or bucket, kept apart by the application.
- S3 writing and cataloguing are not one step; orphans have to be cleaned up by hand. The S3 adapter is not tested against AWS.
- `easm` and `easm-admin` know no people. They are for the operator only.
- Known problems are in the [issues](https://github.com/iukea1/easm-replay/issues).
- The limits of scanning are in [docs/scanning.md](docs/scanning.md#known-limits), those of accounts in [docs/accounts-and-isolation.md](docs/accounts-and-isolation.md#not-covered).

PostgreSQL integration is verified: see [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md). AWS/S3 is not.

## License

[MIT](LICENSE). BBOT is a separate project with its own license.
