<h1 align="center">easm-replay</h1>

<p align="center">
  <b>Find what you expose to the internet. Fix the worst of it first. Prove it is gone.</b><br>
  Open source. On your own server. Many customers from one installation.
</p>

<p align="center">
  <a href="#run-it-in-a-few-minutes"><b>Run it</b></a> ·
  <a href="#try-the-3d-map">Try 3D</a> ·
  <a href="#fix-the-worst-first">See it work</a> ·
  <a href="#scan-your-own-domains">Scan your domains</a> ·
  <a href="#know-before-you-rely-on-it">Known limits</a> ·
  <a href="#documentation">Docs</a>
</p>

![Rotating the experimental 3D Exposure map beside the ranked issues and scan timeline](docs/images/gifs/experimental-exposure.gif)

The screenshots and recordings use a made-up company in the real app. Some recordings are sped up. The classic interface opens by default.

## Run it in a few minutes

You need Make and Docker with Compose. In a linked Git worktree, you also need Python 3 and Git. Nothing real gets scanned:

```bash
make web                                                             # prints the web address
docker compose run --rm admin demo northwind
docker compose run --rm admin invite northwind you@example.com       # prints the link to open
```

Open the link, create your account, and press the issue at the top of **Fix first**. Port taken, on a Mac, or ready for real domains? See [docs/setup.md](docs/setup.md).

## Try the 3D map

Open your account menu and choose **Try experimental interface**. Select **Exposure** in the sidebar. Each peak represents an issue. The higher the peak, the higher its priority.

- Drag to rotate, Shift-drag to pan, or scroll to zoom. Select a peak to open its issue. The map shows up to 48 peaks and includes the issue you select from the list.
- Press **Play** or drag the timeline to see what each scan discovered for the first time. The counts come from that scan. Issue scores and status are current. Use **Time Machine** for historical status or **Now** to return to the current queue.
- Choose **Flat map** to keep the sidebar and timeline without 3D. The flat map also takes over if WebGL is unavailable.

Choose **Return to classic interface** in the account menu to switch back. This browser remembers your choice separately for each account.

## Fix the worst first

<p align="center">
  <img src="docs/images/gifs/hype.gif" alt="A 44-second tour of easm-replay: the exposure map, the worst issue first, a CVE search, every service with its picture, before and after, one page for the board, replay and dark mode" width="100%">
</p>

**One press, and the map draws the way an attacker would take.** Then you get the steps to close it.

![Opening the top issue: the map draws the route to it, and its steps are ticked off](docs/images/gifs/triage.gif)

Every issue has a score from 0 to 100, with the points that make it up. Confirmed bugs that attackers are known to use, according to CISA's list, go to the top. The rest depends on severity, the published likelihood of an attack (EPSS), the kind of problem and where it was found. Issues that are worse together are shown as a path.

**Working through a long queue?** Open *Filters* to combine owner, severity, asset tag, age and deadline. Save the result as a personal view, switch to a compact table, or group exposures that have the same fix. *Select* lets an analyst assign several issues or accept a risk with a reason and an end date.

**Tracking a fix across a team?** Select related issues and choose *Campaign* to give the work an owner, a due date and milestones. Work through each issue’s shared checklist. Only verified fixes count toward completion. If an issue returns, the campaign reopens.

In **Inbox**, create a shared watch for returning critical issues, overdue fixes or failed scan sources. Get updates as matches appear or in a daily or weekly digest. The worker must be running (`make start`) for ongoing checks. Admins can also send updates to Slack for real targets. [Walk through the analyst tools](docs/analyst.md)

## A new CVE is in the news. Does it affect you?

**Press `/`, type it, and see the hosts light up.** The answer comes from scans you already have.

![Typing a CVE, reading which hosts are affected, and showing them on the map](docs/images/gifs/cve.gif)

## See everything you own

**Every service in one table, with its picture, network, certificate and software.** Spot the forgotten trade fair page, the login nobody remembers and the server that is in none of your clouds. Then confirm it, tag it or shut it down.

![Scrolling the service inventory, filtering to login pages, opening one and viewing their screenshots](docs/images/gifs/assets.gif)

![Opening an Assets service, scrolling through its certificate and technologies, then viewing the screenshot gallery](docs/images/gifs/experimental-assets.gif)

Open **History** to see when services appeared, changed or disappeared. **Not seen** means the scan could not confirm removal. If you are upgrading an older installation, [switch each customer to the certificate inventory](docs/setup.md#upgrading-to-the-inventory-with-certificates-140) under **Settings → Inventory**.

**Using the data outside the app?** The [Assets API guide](docs/assets-api.md) shows how to page through hosts and services, discover filters, retrieve screenshots and certificates, and include ownership and other ports in service details. It uses your existing session and customer permissions.

## Catch what changed

**Drag to compare.** Last week a blog about robots, today somebody else's message. You also see each host, port and exposure that appeared or vanished since the last scan.

![Dragging a slider between the pictures of a website before and after it was defaced](docs/images/gifs/changes.gif)

Choose two scans with the same profile in *Changes*, or pin a baseline for next time. Mark individual changes as expected, reviewed or worth investigating and export the filtered comparison.

## Explore the estate on a recorded day

**What did we know on launch day?** Open [Time Machine](docs/analyst.md#explore-a-target-in-time-machine) on a target. Pick a day on the activity chart, press *Play* to move forward, or bookmark a milestone. Search the inventory and issues as they stood that day.

Switch from *What we knew then* to *What we know now* to see how today’s ownership and intelligence change priorities for the same evidence. Both views use the active replay and current scoring rules. Earlier days omit historical EPSS values, so scores are estimates.

## One page for the board

**Are we exposed right now? What needs a decision from me?** The Executive view answers eight questions like these in plain sentences, over all your targets and suppliers. Press a number to see what is behind it, or drag the time line and the whole page shows that day.

![The executive view: the verdict, the problems past their target, dragging back to an earlier scan, and the routes that make problems worse together](docs/images/gifs/executive.gif)

It has no score to argue about, and it says what the scans could not see. **Present** shows one question at a time, for a meeting.

## Replay: better tools, same evidence, zero new requests

You upgrade your scanner's parser, and 23 exposures become 41. Did 18 new holes open overnight, or were they there all along?

You can only tell if you kept what the scanner saw. easm-replay keeps every scan as evidence that is never overwritten. Replay the old evidence through the new version, compare the two results side by side, and switch when you are happy. **The target never gets a single request.**

![The demo in a terminal: evidence is replayed with the same result, and two unsafe switches are refused](docs/images/gifs/replay.gif)

The same evidence and the same version always give the same result. Outdated results, and results with records nobody has reviewed, are refused. Watch it yourself with `make demo`, or read [how the replayable pipeline works](docs/replayable-pipeline.md).

<img src="docs/images/pipeline.svg" alt="Evidence chunks are verified, normalized by a versioned pipeline and written to projection tables, one transaction per chunk, with unsupported records quarantined" width="100%">

## Fixed means proven

An exposure from last month is missing today. Did somebody fix it, or did the check that finds it crash?

A scan marks an issue fixed only when the same module looks at the same place again and the problem is gone. If the module crashed, a log is missing or the server didn't answer, **the issue stays open**, and what the scan could not see is listed as a blind spot.

Open an issue’s *View history* to see who did what, which checks ran and when the problem came back. Once the fix is verified, choose *Download proof of fix* to keep the evidence with the ticket.

**Did the scan find everything you expected?** In [Coverage](docs/analyst.md#measure-coverage), compare saved results with an independent DNS, cloud or CMDB inventory. See which hosts the scan found on its own, which it started with and which it missed. Importing the list leaves scan permissions unchanged.

## Did the fix last?

[Fix durability](docs/analyst.md#measure-fix-durability) shows how many verified fixes held for **30, 60 and 90 days**. Each percentage comes with the counts behind it. Fixes that are too recent or lack follow-up appear separately.

Start with the issues that returned most often. Open one to read its history, or look for the same problem across teams and locations. The average time to return measures when the problem was observed again.

## And there is more

| | |
|---|---|
| ![Asking what to fix first and getting an answer with links to the issues](docs/images/gifs/ask.gif)<br>**Ask your results.** In plain words, with links to the issues. Real answers need a model that you run; the demo's are written by rules | ![The trend draws itself above the key figures](docs/images/gifs/report.gif)<br>**Report.** The trend, a page for management, and CSV, JSON or SARIF |
| ![Switching to dark mode and stepping through issues](docs/images/gifs/dark.gif)<br>**Dark mode.** Step through the issues with `j` and `k`. It works [on a phone](docs/images/app-phone.png), too | ![Companies and domains](docs/images/app-companies.png)<br>**Companies.** What a customer owns, and domains they may have missed |
| ![Permission and proof of a domain](docs/images/app-permission.png)<br>**Targets.** What may be scanned, until when, and the DNS record that proves the domain. Schedules and the emergency stop are here, too | ![Integrations](docs/images/app-integrations.png)<br>**Integrations.** Jira, ServiceNow, GitHub, Slack, Splunk and Elastic. Keys are stored encrypted |

**Built for many customers.** PostgreSQL itself refuses to show one customer's rows to another, so a forgotten filter returns nothing instead of somebody else's data. There are four [roles](docs/images/app-members.png), one-time invitation links and an audit log that can't be edited. [How isolation works](docs/accounts-and-isolation.md)

**Scans stay inside their permission.** Customers prove that they control a domain before they can scan it. Scans stop when that permission expires or is withdrawn, or when somebody presses stop. The scanner runs in a container of its own, without the database, the evidence or any database password. [How scanning works](docs/scanning.md)

**Your rules.** In Settings you can write down what must never be on the internet.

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
> For a shared installation, use the main checkout. Change the four database passwords before the first start, and put the service behind HTTPS. [All settings](docs/setup.md#customers-and-accounts)

## Know before you rely on it

This is version 0.6.0. The [test results](docs/TEST_RESULTS.md) say what has been checked and what has not.

- There is no second factor, single sign-on, invitation by email or API token yet. So recon-recursion's GitHub Action isn't here either.
- BBOT is the only scanner. There is no ProjectDiscovery adapter.
- You can switch to a new version of the results, but there is no automated way back to a retired one.
- `standard` and `full` scans against public sources, S3, and real accounts of the connected services have not been tested end to end.
- The evidence of all tenants shares one folder tree or bucket, kept apart by the application. With S3, orphaned files have to be cleaned up by hand.
- `easm` and `easm-admin` know no people. They are for the operator only.
- BBOT is licensed under AGPL-3.0. Get advice before you offer this as a hosted service.

More limits are listed for [scanning](docs/scanning.md#known-limits) and [accounts](docs/accounts-and-isolation.md#not-covered). Known problems are in the [issues](https://github.com/iukea1/easm-replay/issues).

## Developing in parallel

In a linked Git worktree, `make web` gives you a separate development database, containers and web port. Use the address it prints. Worktrees share one in-memory PostgreSQL server, so keep disposable data there. The main checkout keeps its database on disk.

- Run `make test` for the suite or `make test T=tests/test_web.py` for one file. Test runs get isolated databases and clean up after themselves. If a full run queues, let it wait.
- Use `make db-status` to see which databases are in use. In a linked worktree, `make db-reset` removes that worktree’s containers, volumes and database, then creates a fresh database.
- For a bug that needs a new kind of record, add a made-up example to [the seed](tests/seed.py), describe it in [the seed guide](tests/SEED.md) and add a regression test. Run `make lint test` before pushing.

See [Testing](docs/testing.md) for prerequisites, cleanup and the optional pre-push hook.

## Documentation

| Read this | To find out |
|---|---|
| [Setup](docs/setup.md) | How to install, configure, operate, upgrade and develop it |
| [Analyst guide](docs/analyst.md) | How to prioritize issues, compare scans, explore Time Machine, measure fix durability and set up watches |
| [Replayable pipeline](docs/replayable-pipeline.md) | Why evidence and interpretation are kept apart, and where this is going |
| [Scanning](docs/scanning.md) | Who may scan what, how a scan runs, what ends it |
| [Ownership accuracy](docs/ownership-accuracy.md) | How to measure the automatic "is this yours?" answers, and what the numbers can't tell |
| [Your first real scan](docs/first-real-scan.md) | How to scan a domain you own and count what was missed |
| [Assets API](docs/assets-api.md) | HTTP examples for service inventory, host sections, history and ownership |
| [Accounts and isolation](docs/accounts-and-isolation.md) | Roles, sessions, the API, and what isolation does not cover |
| [Architecture](docs/architecture.md) | The intended production design and the data model |
| [Feature map](docs/feature-map.md) | What came from recon-recursion, and what had to change |
| [Testing](docs/testing.md) | Running the tests, and how each worktree gets databases of its own |
| [Test results](docs/TEST_RESULTS.md) | What was verified, when and on what |

## License

[MIT](LICENSE). BBOT is a separate project with its own license.
