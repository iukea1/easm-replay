# Bringing recon-recursion's features here

[recon-recursion](https://github.com/iukea1/recon-recursion) (MIT, same author) shows one person, on one computer, what their company exposes and what to fix first. easm-replay does that for many customers at once, and keeps the evidence behind every answer.

This page shows how each feature moved here, and in which order. All stages are built, except the GitHub Action, which needs API tokens. The page stays as the record of what moved and why; [scanning.md](scanning.md) and [accounts-and-isolation.md](accounts-and-isolation.md) describe the result.

**In short:** most of its rules can be reused, because they work on a cleaned-up copy of a scan. Its storage, web server and job handling can't: they assume one person, one computer and one scan at a time. And before "proven fixed" can work here, the collector has to keep more than BBOT's events.

## Order

| Stage | Builds | Why now |
|---|---|---|
| **1. Accounts and isolation** | Tenants, people, roles, row-level security, API | Everything else must be born inside a tenant. See [accounts-and-isolation.md](accounts-and-isolation.md) |
| **2. Permission and evidence** | Targets per tenant, permission to scan, proof of domain control, run manifests, logs and screenshots as evidence, job queue, isolated workers | Customers can't start scans safely without it, and fixes can't be proven |
| **3. Issues** | Findings, their history, decisions, priority, playbooks, attack paths | The core of recon-recursion |
| **4. Interface** | The browser app with sign-in, a tenant switcher and members. Assets first, since today's data already fills that view | Needs 1; grows with 3 |
| **5. The rest** | Reports, exports, tickets, alerts, feeds, cloud match, companies, screenshots compared, analyst | Each depends only on 2 to 4 |

## Features

*Reuse* means the logic can be copied nearly unchanged. *Adapt* means the rules stay and the input, storage or settings change. *Extend* adds workflows to features already moved. *Rewrite* means only the idea and the tests carry over.

| Feature | In recon-recursion | Move | What changes | Stage |
|---|---|---|---|---|
| Scope file | `scope.py` | Adapt | Becomes a versioned record per target. Must also refuse public suffixes (`co.uk` passes today) and private addresses | 2 |
| Hours, speed, stop | `limits.py` | Adapt | Stop flags become rows per target, tenant and platform | 2 |
| Safety gate | `gate.py` | Reuse | Runs in a fresh process per job, since it changes process-wide BBOT settings | 2 |
| Scanning and rechecks | `scanner.py` | Rewrite | Job queue and one throwaway container per job. Watching and stopping BBOT can be kept | 2 |
| Email, lookalike and certificate checks | `checks.py` | Adapt | The worker keeps the raw answers; the pipeline judges them | 2–3 |
| Blind spots | `health.py` | Reuse | Reads logs from evidence | 3 |
| API keys | `keys.py` | Rewrite | Encrypted per tenant, write-only, given to one job | 2 |
| Issue register | `register.py` | Adapt | Same rules, but results and human decisions are stored apart (below) | 3 |
| Priority, playbooks, worse together | `score.py`, `intel.py`, `playbook.py`, `kinds.py` | Reuse | A projection records which exploit list it used | 3 |
| Your own rules | `rules.py` | Adapt | Versioned per tenant. Never in `pipeline_versions`, which all tenants share | 3 |
| Changes between scans | `diff.py`, `visual.py` | Adapt | Compare runs in the database; screenshots come from evidence | 3–5 |
| Asset inventory, confirm and tag | `assets.py`, `view.py` | Adapt | Owned / not owned exists since stage 1. Tags, ports, sites and software come with stage 3 | 3–4 |
| Owners | `owners.py` | Reuse | Rules in a table | 3 |
| Are we affected? | `affected.py` | Adapt | Asks the projection | 3 |
| Sites to shut down | `retire.py` | Adapt | Takes runs instead of folders | 5 |
| Companies | `family.py` | Adapt | Must not reveal that another tenant scans the same domain | 5 |
| Cloud match | `cloud.py`, `ranges.py` | Adapt | Exports become evidence. One tenant's upload must not replace the address lists of all | 5 |
| Browser app | `ui/` | Adapt | Keeps its look and helpers. New: sign-in, tenant switcher, members, and actions hidden by role | 4 |
| Reports, CSV, JSON, audit evidence | `report.py`, `exports.py` | Reuse | Needs issues | 5 |
| Executive view | Not there: its report covers one target on one sheet | New | One page over all targets of a customer, with every earlier scan day (below) | after 5 |
| [Analyst workflows](#analyst-workflows) | Issue register, playbooks and scan differences | Extend | Personal queues and baselines, shared reviews and checklists, proof of fix, campaigns, coverage and watches | after 5 |
| Slack, Splunk, Elastic, Jira, ServiceNow, GitHub | `alerts.py`, `feeds.py`, `tickets.py` | Adapt | Settings and secrets per tenant, and protection against addresses that point into our own network | 5 |
| Ask your results | `analyst.py` | Adapt | A model on the user's own computer doesn't work for a hosted service, so this needs a decision about the model | 5 |
| GitHub Action | `action.yml` | Rewrite | Fetches results with an API token | 5 |

## What a scan must also keep

The old collector registers only `output.json`, and only if BBOT ends without an error. Without the rest, a crashed module looks the same as "nothing found", and a problem would be called fixed when nobody looked.

- A manifest per run: target, profile, times, how it ended, BBOT version, image digest, the permission it ran under
- The modules that really ran, and BBOT's console and scan logs
- Raw answers of our own checks, screenshots, and the rules in force
- Rechecks of a single issue, as runs of their own

## Results and decisions stay apart

A replay rebuilds results. It must never touch what a person decided. In recon-recursion one JSON record holds both, so stage 3 splits it:

| Rebuilt, keyed by tenant and projection | Kept, keyed by tenant |
|---|---|
| Finding, severity, place, how it was found | Accepted until, with the reason |
| First and last seen, seen / not reached / fixed per run | Owner and notes |
| Returned, fixed at | Closed or reopened by hand |

Status, "new" and open counts are worked out when read. Promotion has to stop if a decision would lose its issue, for example because a new version names a finding differently. Findings also belong to a *target*, or a scan of one domain would judge the issues of another.

## The executive view

`#/<customer>/~executive`, the first tab. It is for the person who reads the results once a month or shows them to a board, so the Report tab stays as it is for analysts. The [design](superpowers/specs/2026-12-24-executive-dashboard-design.md) says what it must never do.

| Question | Decision |
|---|---|
| Where the roll-up is worked out | `recon/executive.py` trims each target's State and keeps the result with it. `GET /executive` puts the targets together. The browser counts (`ui/figures.js`), so that dragging needs no request |
| Where an earlier day comes from | The register notes every change of a status while it tells the story (`states` in `register.fold`), so the open, new and fixed numbers are those it recorded. Scores, owners and the estate are today's, and the page says so |
| What "proven fixed" counts | Fixes that a scan or check proved. What somebody closed by hand is named apart until a scan has looked |
| What a good verdict needs | Every target scanned in the last 30 days, without a failed check, source or scan. Otherwise it reads "Not certain" |
| Fix-time targets | Administrators set deadlines for the customer in Campaigns. Defaults are 7 days for a score of 80 or more and 30 days from 60. When a problem comes back, the time starts again |
| The last visit | One row per member and customer in the table `visits`, because browsers may forget what a page stores within a week. Who comes back within 8 hours is still on the same visit |

## How the open questions were settled

- **Who may approve a `full` scan:** the operator allows it once per tenant, then an owner confirms each one.
- **Scanning strangers:** a DNS record proves a domain, the operator approves networks, and ports are only probed there.
- **A shared scanner:** its own container without database, evidence or passwords, emptied after each job.
- **Secrets in evidence:** hidden before they reach a projection. Raw evidence still has them.
- **"Ask your results":** only a model that the operator runs.
- **The key for customers' settings:** the operator holds it (`EASM_SECRET_KEY`).
- **BBOT's license** (AGPL-3.0): still open. Get advice before offering this as a hosted service.

## Analyst workflows

[Working through exposures](analyst.md) walks through the screens. The same distinction between evidence and decisions applies across them.

| Feature | What the app keeps and what it works out |
|---|---|
| Fix first | Each member can save filters per target. Grouping by the same fix leaves each issue separate. A batch assignment or risk acceptance succeeds only if every selected issue is still open. |
| Checklist and proof | Steps are shared decisions. A return starts a fresh checklist. History draws on observations, checks, decisions and tickets. Downloadable proof requires a verified fix, even if every step is ticked. |
| Changes | A pinned baseline is personal. Review labels are shared for a particular pair of finished scans with the same profile. |
| Campaigns | The team sets an owner, a due date and milestones. Progress counts only verified fixes, so a return can reopen a campaign. The customer's fix deadlines apply independently to individual issues. |
| [Time Machine](analyst.md#explore-a-target-in-time-machine) | Rebuilds a target through the selected UTC day from finished scans, checks, issue decisions and ownership audit entries. Bookmarks are personal. Both interpretations use the active projection and current scoring code. |
| [Fix durability](analyst.md#measure-fix-durability) | Tracks each verified fix through subsequent conclusive observations. Separates missing follow-up from immature fixes and groups repeated issues by name across teams and locations. |
| [Assets](analyst.md#find-a-service-in-assets) | One row per host and port, kept in a table that is made again from the scans and people's answers. Tags and answers are for hosts. Hosts without a port, rejected ones and those only a cloud account knows stay in sections below the list. |
| [History of services](analyst.md#what-is-gone-and-what-changed) | Told anew from the saved scans, comparing those of one profile. A service is gone only if a scan looked there with all that had found it before, or if its name has no address any more. Otherwise it is "not seen", with the reason. |
| Coverage | A reference inventory lets analysts compare expected assets with what a scan discovered or was given. Importing the list grants no scan permission. |
| Inbox | The worker evaluates shared watches against saved results, including overdue work and gaps in scan coverage. Read status is personal. Administrators can also send summaries to Slack for real targets. |

## Testing across worktrees

Linked worktrees share one in-memory PostgreSQL server. Each gets its own development database, containers and web port. Test runs use separate disposable databases, and parallel suites queue when all turns are taken. See [Testing](testing.md) for setup and cleanup and [the seed catalogue](../tests/SEED.md) for the made-up records that exercise these features.
