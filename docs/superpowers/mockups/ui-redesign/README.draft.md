<!--
DRAFT for the root README.md. All links are relative to the repository root, so they break when you read this file where it is now.
The hero image (hero.png) shows a UI prototype. Replace it with a real screenshot of the shipped app before publishing.
The tour also uses the prototype's five places (Surface, Triage, Assets, Replay, Briefing). Check the names against the shipped app.
-->

# easm-replay

**Find what you expose to the internet, prove each fix, and replay old evidence with better parsers.**

[![CI](https://github.com/iukea1/easm-replay/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/iukea1/easm-replay/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Open source external attack surface management that runs on your own server.

![A 3D relief of a made-up company's attack surface, where height is priority, beside the ranked fix list](docs/superpowers/mockups/ui-redesign/hero.png)

## What sets it apart

- **Replay.** Your parser improves. Run it over the scan evidence you already kept and compare the results before you switch, without sending the target a single request.
- **Fixes need proof.** A scan marks an issue fixed only when the same check looks at the same place again and the problem is gone. If a check crashes or a server does not answer, the issue stays open.
- **Tenant isolation in the database.** One installation serves many customers, and PostgreSQL itself refuses to show one customer's rows to another.

## Try it

You need Make and Docker with Compose. The demo uses a made-up company, and nothing real gets scanned.

```bash
make web                                                             # prints the web address
docker compose run --rm admin demo northwind
docker compose run --rm admin invite northwind you@example.com       # prints the link to open
```

Open the link, create your account, and press the issue at the top of **Fix first**. Port taken, on a Mac, or ready for real domains? See [docs/setup.md](docs/setup.md).

## How it works

```mermaid
flowchart LR
    target(("Your target")) <--> scanner["Isolated scanner<br/>BBOT"]
    scanner -- "results, via the worker" --> evidence[("Immutable<br/>evidence")]
    evidence -- "live or replay" --> pipeline["Versioned<br/>pipeline"]
    pipeline --> db[("PostgreSQL")]
    db --> web["Web app"]
```

Only the scanner contacts targets. It runs in its own container, without the database, the evidence or any database password. Everything after the evidence can be rebuilt from it.

The same evidence and the same pipeline version give the same result. A candidate that is out of date is refused. So is one with unreadable records, until somebody has reviewed them. [How replay works](docs/replayable-pipeline.md)

## Tour

### Surface

See your exposure as a relief where height is priority, next to the list of what to fix first. Each issue has a score from 0 to 100 and shows the points that make it up.

### Triage

Work the full queue: filter it, save views, and assign issues or accept risk in bulk. Group related issues into a campaign with an owner, a due date and milestones. Only verified fixes count toward completion, and shared inbox watches tell you about returns and overdue fixes. [Analyst guide](docs/analyst.md)

![Opening the top issue: the map draws the route to it, and its steps are ticked off](docs/images/gifs/triage.gif)

### Assets

Browse every system you expose, with pictures, and say which ones are yours. **Companies** shows what a customer owns and domains they may have missed. **Coverage** compares scan results with your own DNS, cloud or CMDB list and names what the scan missed.

### Replay

Compare two scans to see what appeared, what is proven fixed and what is no longer seen.

![Dragging a slider between the pictures of a website before and after it was defaced](docs/images/gifs/changes.gif)

**Time Machine** shows a recorded day, as you knew it then or with what you know now. **Fix durability** shows how many verified fixes held for 30, 60 and 90 days. When your parser changes, replay the old evidence and switch only when you are happy. Try it in a terminal with `make demo`.

![The demo in a terminal: evidence is replayed with the same result, and two unsafe switches are refused](docs/images/gifs/replay.gif)

### Briefing

The executive view answers eight questions in plain sentences, over all your targets and suppliers, and says what the scans could not see. Take away a management report, or export CSV, JSON or SARIF.

## Scan your own domains

> [!IMPORTANT]
> Only scan domains, hosts and networks you own or have written permission to test.

Scanning downloads about 3 GB for BBOT on the first start. The scanner's block on private addresses needs Linux 5.16 or newer (Docker Desktop has it).

```bash
make tenant TENANT=acme TENANT_NAME="Acme Corp"
make invite TENANT=acme EMAIL=sam@example.com     # prints a one-time link for the owner
make start                                        # the first time downloads about 3 GB for BBOT
```

In the app, add a target under *Settings → Targets*, add the DNS record that it shows, and press *Scan*. The results appear by themselves when it is done. If the pipeline version changed or something could not be read, an admin decides first.

[BBOT](https://github.com/blacklanternsecurity/bbot) does the discovery, and our own checks add email protection, lookalike domains and certificates. Scans stop when permission expires or is withdrawn, or when somebody presses stop. [How scanning works](docs/scanning.md)

> [!IMPORTANT]
> For a shared installation, use the main checkout. Change the four database passwords before the first start, and put the service behind HTTPS. [All settings](docs/setup.md#customers-and-accounts)

## Known limits

This is version 0.6.0. The [test results](docs/TEST_RESULTS.md) say what has been checked and what has not.

- There is no second factor, single sign-on, invitation by email or API token yet. So recon-recursion's GitHub Action isn't here either.
- BBOT is the only scanner. There is no ProjectDiscovery adapter.
- You can switch to a new version of the results, but there is no automated way back to a retired one.
- `standard` and `full` scans against public sources, S3, and real accounts of the connected services have not been tested end to end.
- The evidence of all tenants shares one folder tree or bucket, kept apart by the application. With S3, orphaned files have to be cleaned up by hand.
- `easm` and `easm-admin` know no people. They are for the operator only.
- BBOT is licensed under AGPL-3.0. Get advice before you offer this as a hosted service.

More limits are listed for [scanning](docs/scanning.md#known-limits) and [accounts](docs/accounts-and-isolation.md#not-covered). Known problems are in the [issues](https://github.com/iukea1/easm-replay/issues).

## Documentation

| Read this | To find out |
|---|---|
| [Setup](docs/setup.md) | How to install, configure, operate, upgrade and develop it |
| [Analyst guide](docs/analyst.md) | How to prioritize issues, compare scans, explore Time Machine, measure fix durability and set up watches |
| [Replayable pipeline](docs/replayable-pipeline.md) | Why evidence and interpretation are kept apart, and where this is going |
| [Scanning](docs/scanning.md) | Who may scan what, how a scan runs, what ends it |
| [Ownership accuracy](docs/ownership-accuracy.md) | How to measure the automatic "is this yours?" answers, and what the numbers can't tell |
| [Your first real scan](docs/first-real-scan.md) | How to scan a domain you own and count what was missed |
| [Accounts and isolation](docs/accounts-and-isolation.md) | Roles, sessions, the API, and what isolation does not cover |
| [Architecture](docs/architecture.md) | The intended production design and the data model |
| [Feature map](docs/feature-map.md) | What came from [recon-recursion](https://github.com/iukea1/recon-recursion), and what had to change |
| [Testing](docs/testing.md) | Running the tests, and how each worktree gets databases of its own |
| [Test results](docs/TEST_RESULTS.md) | What was verified, when and on what |

## Development

To change the code, start with [Testing](docs/testing.md).

## License

[MIT](LICENSE). BBOT is a separate project under AGPL-3.0.
