# Bringing recon-recursion's features here

How each feature of [recon-recursion](https://github.com/iukea1/recon-recursion) (MIT, same author) moves into this multi-tenant platform, and in which order. It comes from reading both code bases; nothing after stage 1 is built yet.

**In short:** most of its rules can be reused, because they work on a cleaned-up copy of a scan. Its storage, web server and job handling can't: they assume one person, one computer and one scan at a time. And before "proven fixed" can work here, the collector has to keep more than BBOT's events.

## Order

| Stage | Builds | Why now |
|---|---|---|
| **1. Accounts and isolation** (this change) | Tenants, people, roles, row-level security, API | Everything else must be born inside a tenant. See [accounts-and-isolation.md](accounts-and-isolation.md) |
| **2. Permission and evidence** | Targets per tenant, permission to scan, proof of domain control, run manifests, logs and screenshots as evidence, job queue, isolated workers | Customers can't start scans safely without it, and fixes can't be proven |
| **3. Issues** | Findings, their history, decisions, priority, playbooks, attack paths | The core of recon-recursion |
| **4. Interface** | The browser app with sign-in, a tenant switcher and members. Assets first, since today's data already fills that view | Needs 1; grows with 3 |
| **5. The rest** | Reports, exports, tickets, alerts, feeds, cloud match, companies, screenshots compared, analyst | Each depends only on 2 to 4 |

## Features

*Reuse* means the logic can be copied nearly unchanged. *Adapt* means the rules stay and the input, storage or settings change. *Rewrite* means only the idea and the tests carry over.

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
| Slack, Splunk, Elastic, Jira, ServiceNow, GitHub | `alerts.py`, `feeds.py`, `tickets.py` | Adapt | Settings and secrets per tenant, and protection against addresses that point into our own network | 5 |
| Ask your results | `analyst.py` | Adapt | A model on the user's own computer doesn't work for a hosted service, so this needs a decision about the model | 5 |
| GitHub Action | `action.yml` | Rewrite | Fetches results with an API token | 5 |

## What the collector must also keep

Today only `output.json` is registered, and only if BBOT ends without an error. Without the rest, a crashed module looks the same as "nothing found", and a problem would be called fixed when nobody looked.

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

## Risks to settle in stage 2

1. **Scanning strangers.** Domain control has to be proven, for example with a DNS record, and checked again regularly. Address ranges need a person to approve them.
2. **A shared scanner.** The collector mounts the evidence of all tenants and runs as root on data from hostile servers. A scan needs its own container, without the evidence volume or database access.
3. **Secrets in evidence.** BBOT's raw events can contain leaked passwords in full. Mask them before they reach a projection, and limit who can read raw evidence.
4. **BBOT's license** is AGPL-3.0, and the gate imports BBOT. Get advice before offering this as a hosted service.

## Decisions for the owner

- Who may approve a `full` scan? Suggested: an owner of the tenant, for each scan, and at first also an operator.
- Which model may "Ask your results" use, if any?
- Who holds the key that encrypts customers' API keys?
