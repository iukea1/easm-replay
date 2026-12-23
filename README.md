<p align="center">
  <img src="docs/images/hero.svg" alt="easm-replay: scan once, keep the evidence, and re-read it whenever your tools improve" width="100%">
</p>

# easm-replay

**Find what you expose to the internet, fix the worst of it first, and prove it is gone.**

An exposure you saw last month is missing from today's scan. Did somebody fix it, or did the check that finds it crash?

You upgrade your scanner's parser, and 23 exposures become 41. Did 18 new holes open overnight, or were they there all along?

You can only answer those questions if you kept what the scanner saw, and kept it apart from what your tools made of it. easm-replay does both. Every scan becomes evidence that is never overwritten. The map, the issues and the priorities are worked out from that evidence, and you can work them out again at any time without sending a single request to the target.

![The exposure map, with what to fix first](docs/images/app-exposure.png)

It is open source, runs on your own server, and serves many customers from one installation.

## See it in a few minutes

You need Docker with Compose. This opens a made-up company with a history of scans, so nothing real gets scanned:

```bash
make web                                                             # http://127.0.0.1:8080
docker compose run --rm admin demo northwind
docker compose run --rm admin invite northwind you@example.com       # prints the link to open
```

Open the link, create your account, and start with the issue at the top of **Fix first**. Port taken, on a Mac, or ready for real domains? See [docs/setup.md](docs/setup.md).

## What it does for you

### It tells you where to start

A long list of findings is homework. Each issue here gets a score from 0 to 100, with the points that make it up. Confirmed bugs that attackers are known to use, according to CISA's list, go to the top. The rest depends on severity, the published likelihood of an attack (EPSS), the kind of problem and where it was found. Issues that are worse together are shown as a path.

### It won't call something fixed until it has looked

![An issue with its steps](docs/images/app-issue.png)

Every issue says how it was found, what to do and who does it. A scan marks it fixed only when the same module looks at the same place again and the problem is gone. If the module crashed, a log is missing or the server didn't answer, the issue stays open, and what the scan could not see is listed as a blind spot.

### It lets you improve your tools without rescanning anyone

<img src="docs/images/pipeline.svg" alt="Evidence chunks are verified, normalized by a versioned pipeline and written to projection tables, one transaction per chunk, with unsupported records quarantined" width="100%">

When the interpretation gets better, replay the old evidence through it. The new version of the inventory is built beside the one people are using, and you compare the two before you switch. Built from the same evidence, the two can only differ because your tools did. The same evidence and the same version always give the same result.

Watch it happen in a terminal, with synthetic data:

```bash
docker compose run --rm demo
```

The demo tries to switch to an outdated version, then to one with records nobody has reviewed. Both are refused. [How the replayable pipeline works](docs/replayable-pipeline.md)

### It keeps customers apart, and scans inside their permission

PostgreSQL itself refuses to show one customer's rows to another, so a forgotten filter returns nothing instead of somebody else's data. Customers prove that they control a domain with a DNS record before they can scan it. Scans stop when that permission expires or is withdrawn, or when somebody presses stop. The scanner runs in a container of its own, without the database, the evidence or any database password.

[How isolation works](docs/accounts-and-isolation.md) · [How scanning works](docs/scanning.md)

## A look around

| | |
|---|---|
| ![Assets as screenshots](docs/images/app-assets.png)<br>**Assets.** Every system as a picture. Confirm and tag what is yours, and see what you could shut down or what is in none of your clouds | ![Before and after pictures](docs/images/app-changes.png)<br>**Changes.** What appeared, vanished or looks different since the last scan |
| ![Companies and domains](docs/images/app-companies.png)<br>**Companies.** What a customer owns, and domains they may have missed | ![Trend and key figures](docs/images/app-report.png)<br>**Report.** The trend, a page for management, and CSV, JSON or SARIF |
| ![Permission and proof of a domain](docs/images/app-permission.png)<br>**Targets.** What may be scanned, until when, and the DNS record that proves the domain. Schedules and the emergency stop are here, too | ![Members and roles](docs/images/app-members.png)<br>**Members.** One-time links, four roles, and an audit log that can't be edited |
| ![Integrations](docs/images/app-integrations.png)<br>**Integrations.** Jira, ServiceNow, GitHub, Slack, Splunk and Elastic. Keys are stored encrypted | ![Dark mode](docs/images/app-dark.png)<br>**Dark mode** follows the system. Everything works with the keyboard and [on a phone](docs/images/app-phone.png), too |

Press `/` to find a host or to ask whether a CVE affects you. **Ask** answers questions about the results, if you run a model for it. In Settings you can also write your own rules for what must never be on the internet.

The browser app comes from [recon-recursion](https://github.com/iukea1/recon-recursion), the single-user project this one grew out of. [What moved here, and how](docs/feature-map.md)

## Scan your own domains

> [!IMPORTANT]
> Only scan domains, hosts and networks you own or have written permission to test.

```bash
make tenant TENANT=acme TENANT_NAME="Acme Corp"
make invite TENANT=acme EMAIL=sam@example.com     # prints a one-time link for the owner
make start                                        # the first time downloads about 3 GB for BBOT
```

In the app, add a target under *Settings → Targets*, add the DNS record that it shows, and press *Scan*. The results appear by themselves when it is done. [BBOT](https://github.com/blacklanternsecurity/bbot) does the discovery, and our own checks add email protection, lookalike domains and certificates.

> [!IMPORTANT]
> Before anyone else uses your installation: change the four database passwords before the first start, and put the service behind HTTPS. [All settings](docs/setup.md#customers-and-accounts)

## Know before you rely on it

This is version 0.4.0. The [test results](docs/TEST_RESULTS.md) say what has been checked and what has not.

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
| [Replayable pipeline](docs/replayable-pipeline.md) | Why evidence and interpretation are kept apart, and where this is going |
| [Scanning](docs/scanning.md) | Who may scan what, how a scan runs, what ends it |
| [Accounts and isolation](docs/accounts-and-isolation.md) | Roles, sessions, the API, and what isolation does not cover |
| [Architecture](docs/architecture.md) | The intended production design and the data model |
| [Feature map](docs/feature-map.md) | What came from recon-recursion, and what had to change |
| [Test results](docs/TEST_RESULTS.md) | What was verified, when and on what |

## License

[MIT](LICENSE). BBOT is a separate project with its own license.
