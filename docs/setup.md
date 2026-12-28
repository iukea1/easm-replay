# Set up and run easm-replay

You need Docker with Compose and Make for the shortcuts. Linked Git worktrees also use Python 3 and Git. The app alone, enough to look around with a made-up company, is one command. Scanning adds a download of about 3 GB for BBOT.

| You want to | Run | Then |
|---|---|---|
| Look around, scanning nobody | `make web` | [Try it with a made-up company](#try-it-with-a-made-up-company) |
| Watch evidence being replayed in a terminal | `make demo` | [Replay from the command line](#replay-from-the-command-line) |
| Scan domains you own | `make start` | [Scanning for customers](scanning.md) |
| Change the code | `make test` | [Testing](testing.md), [local development](#local-development-without-docker) |

> [!NOTE]
> **In a linked Git worktree**, start with `make web`, `make start` or `make demo`. Each runs `make up` first to configure Compose and prepare a disposable database on the shared test server. Use the web address printed by Make. The fixed ports and database passwords below are for the main checkout. See [worktree setup and cleanup](testing.md#a-development-database-for-each-worktree).

## Try it with a made-up company

```bash
make web                                                             # prints the web address
docker compose run --rm admin demo northwind
docker compose run --rm admin invite northwind you@example.com       # prints the link to open
```

Open the link to create your account. Every name in the demo is fictional, and nothing gets scanned. The **Executive** tab shows all of its companies on one page.

In the main checkout, you can change the default ports in `.env` before you start. For example, if ports 8080 and 55432 are taken, use these settings.

```bash
EASM_WEB_PORT=8088
EASM_DB_PORT=55442
```

`make help` lists every shortcut. `make down` stops everything and keeps your data; `make clean` deletes the data too.

## Customers and accounts

One installation serves many customers. Each customer is a **tenant**; a person has one account and can belong to several tenants with a different role in each (`viewer`, `analyst`, `admin`, `owner`). There is no sign-up: the operator creates the tenant and invites its first owner, who can then invite the others.

```bash
make web                                                   # prints the web address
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
| `accuracy TENANT TARGET [--labels FILE] [--json] [--baseline FILE]` | Measures the automatic ownership answers and reads only, see [ownership-accuracy.md](ownership-accuracy.md) |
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
> For a shared installation, use the main checkout, change the four passwords before the first start and put the service behind HTTPS. Linked worktrees use fixed local credentials and lose their databases when the shared server stops.

[accounts-and-isolation.md](accounts-and-isolation.md) describes the roles, the API, how isolation works and what it does not cover.

## Replay from the command line

The demo and tests scan nothing.

```bash
make demo    # guided walkthrough of the whole lifecycle
make test    # unit and PostgreSQL integration tests, see testing.md
```

`make demo` runs `make up` to prepare PostgreSQL and apply migrations. If you skip the demo, run `make up` before the Compose commands below.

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

Use `make psql` to open the database for the current checkout. In the main checkout the database is published on `127.0.0.1:55432` (user `easm`, password `local-dev-only`, schema `easm`) so you can explore it with `psql` or any SQL client. That user owns the tables and sees every tenant. If the port is taken, set `EASM_DB_PORT` in `.env`. A linked git worktree has a database elsewhere, see [testing.md](testing.md#a-development-database-for-each-worktree). `make help` lists shortcuts for all of the above.

### From candidate to active

<img src="images/lifecycle.svg" alt="start, building, ready, then two gates (current with catalog, quarantine empty) before active; the previous active projection is retired in the same transaction" width="100%">

| Command | What it does |
|---|---|
| `register FILE --key KEY` | Stores a chunk immutably and adds it to the evidence catalog (idempotent) |
| `start` | Creates a projection with a frozen watermark (the catalog's high-water mark) |
| `run P [--catch-up]` | Builds the projection chunk by chunk; `--catch-up` extends it to newer evidence |
| `compare P` | Counts for the candidate and the active projection, plus assets added and removed |
| `promote P [--allow-quarantine]` | Atomically makes `P` active and retires the previous one; refuses stale or unreviewed candidates |
| `summary P` | Observation, asset, edge and quarantine counts |

### What the demo shows

<img src="images/demo.svg" alt="Three synthetic events become two domains and one IP joined by two resolves_to edges; replaying gives an identical result" width="100%">

`docker compose run --rm demo` then adds [`examples/late-evidence.jsonl`](../examples/late-evidence.jsonl) to show the two promotion gates in action: the waiting candidate is refused as stale, `--catch-up` pulls in the new chunk, and its `OPEN_TCP_PORT` event (outside this normalizer's subset) is quarantined, which blocks promotion until an operator reviews it.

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

**4. Build and scan** as described in [scanning.md](scanning.md):

```bash
make build    # first run downloads ~3 GB for each of the two BBOT images
make start
```

**Good to know**

- **Emulation is slower** than running natively. Small scans are fine; for large or recurring scans, use an x86_64 Linux host, where the same `compose.yaml` runs BBOT natively.
- **Smaller download:** `BBOT_TAG=stable` in `.env` uses the ~850 MB image for `make collect` instead, but BBOT then installs its module tools at the start of every scan (there is no tool cache volume, so the `-full` tools are never hidden).
- **Clean up.** In the main checkout, `make clean` deletes the database, evidence and scan volumes. `make purge` also removes images, including the ~3 GB BBOT image. In a linked worktree, both commands remove that worktree’s database, containers, volumes and images.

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
│   ├── executive.py          all targets of a customer for the executive view, and each member's last visit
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
│   ├── support.py            databases for the tests: copies of a template, dropped at the end
│   ├── server.py, conftest.py  start the one database server that all worktrees share
│   ├── seed.py               the customers that the copies come with
│   ├── test_replay_postgres.py  lifecycle guarantees against real PostgreSQL
│   ├── ownership_corpus.py   made-up hosts with the truth, to notice a worse ownership scoring
│   ├── lab.sh                real scans in a network without a way out
│   └── test_*.py             isolation, accounts, permission, scans, issues, API, pages
├── scripts/
│   ├── worktree.py           a development database for each git worktree, see testing.md
│   ├── guard.py              stops coding agents from starting or copying databases
│   ├── demo.sh               guided walkthrough used by `docker compose run --rm demo`
│   ├── scan.py               one scan from the terminal, for `make scan`
│   └── coverage.py           scans against a list of known hosts, for `make coverage`
├── docs/
│   ├── setup.md              install, settings, operating, replay from the command line
│   ├── accounts-and-isolation.md  tenants, roles, sessions and the API
│   ├── scanning.md           permission, profiles, scanner and worker
│   ├── ownership-accuracy.md  measuring the automatic ownership answers
│   ├── first-real-scan.md    a first scan of a domain you own, and what it missed
│   ├── feature-map.md        what came from recon-recursion, and how
│   ├── replayable-pipeline.md  target design, replay modes, roadmap
│   ├── architecture.md       intended production design and data model
│   ├── images/               diagrams and screenshots
│   ├── testing.md            running the tests, how they get their databases, CI
│   └── TEST_RESULTS.md       latest verified test and demo run
├── Dockerfile                runtime image (non-root) + test stage
├── compose.yaml              postgres, migrate, web, worker, scanner, admin, CLI, demo, collector
├── compose.test.yaml         the database server of the tests, and the tests inside our image
├── compose.worktree.yaml     containers and a database of its own for each git worktree, see testing.md
├── uv.lock                   the exact versions that we test and ship
└── Makefile                  shortcuts
```

## Local development without Docker

Requires Python 3.11+ and a PostgreSQL database. The example assumes a persistent local database with the main checkout’s default settings. If you run Python on the host in a linked worktree, `make up` prepares the database and writes that worktree’s connection strings to `.env`. Use those values in place of the URLs below and skip the migration step.

```bash
uv sync --extra test && . .venv/bin/activate     # or: python -m venv .venv, activate it, pip install -e '.[test]'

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

export EASM_EVIDENCE=./evidence
easm-web    # serves on http://127.0.0.1:8080 until you stop it
```

`easm` and `easm-web` refuse to run as the owner, because tenant isolation does not bind that user.

## S3

Set `EVIDENCE_BUCKET` to a private, versioned bucket with restricted IAM permissions. The S3 adapter uses conditional writes and exact version IDs. Use a trusted administrative environment and tenant-scoped credentials. Enable encryption, block public access, configure retention, and consider Object Lock where required. S3 access is network access; the intended offline guarantee refers to no contact with discovery targets. Enforce outbound allowlisting at deployment. Local sample does not use S3.

## Upgrading to the inventory with certificates (1.4.0)

Processing version 1.4.0 also reads certificates, aliases, redirects and networks from the scans you have.

- **An admin switches once per customer**, under *Settings → Inventory* or with `easm compare` and `easm promote`. The worker prepares the new version after the next scan. Until somebody switches, people see the old inventory and **results of new scans wait**.
- **The first scan with the new tools can report old hosts as new.** They look in more places, so they find names, ports and websites that were there all along.
- Certificates of scans made before the scanner kept them stay "Not read" until the next active scan.
- **Going back** means starting the earlier release.
  - If a customer has an older inventory and no admin has switched them to 1.4.0 yet, that is all: the old one is still active.
  - Otherwise, and for every customer first scanned under 1.4.0, whose inventory went live without an admin, that release can't read the active inventory, and one that was replaced can't be switched on again. Build one of its own version with `easm start` and `easm run`, look at it with `easm compare`, and promote it. Until then this customer's results can't be shown, so plan for a break. If some records were quarantined, `easm promote` refuses until you have looked at them and add `--allow-quarantine`.
  - Scans and decisions stay as they are.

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
