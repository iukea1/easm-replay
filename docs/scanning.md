# Scanning for customers

A scanner that anyone can point anywhere is a weapon. One that calls an unreachable server "fixed" is worse than having none, because people stop looking.

So a scan here needs permission before it starts and keeps checking for it while it runs, and it marks an issue fixed only on proof. This page explains who may scan what, how a scan runs, what ends it and what is kept.

## From a domain to a scan

1. **An admin adds a target:** the domains, addresses or networks, who gave permission, until when, what is off limits, and optionally the hours and the speed.
2. **They prove that they control it.** *Settings → Targets* shows a DNS record to add, `_easm-challenge.<domain>` with a text such as `easm-verify=...`. It is checked again every day. If it is missing, and missing again a day later, scans of that domain stop.
3. **They start or schedule a scan.** `make start` has to run on the server; with `make web` alone, scans wait in the queue. Each customer has one scan per target at a time, and customers take turns in the queue.

What a DNS record can't prove, the operator approves after checking it:

```bash
docker compose run --rm admin target approve acme 203.0.113.0/24        # a network
docker compose run --rm admin target approve acme vendor.com --supplier # watched with public sources only
```

| Profile | Does | Who starts it |
|---|---|---|
| `passive` | Public sources and DNS | admin |
| `standard` | Also visits websites and takes pictures | admin |
| `full` | Also guesses names, probes ports and tests for vulnerabilities | owner, who types the target's name, after the operator allowed it with `tenant limit acme full` |

A recheck of one issue needs an analyst, or an owner if it is as loud as a full scan.

> [!WARNING]
> **A proven name doesn't prove the server behind it.** Customers can point a name of theirs at someone else's address. Ports are therefore only probed on networks that the operator approved; the rest is reported as a blind spot. Websites are still visited, and `full` still tests them, under the customer's own name. Allow `full` only to customers you know.

## What ends a scan

The permission is checked when a scan is requested, when it starts, and every few seconds while it runs. It ends when the permission is changed, withdrawn or expires, a proof lapses, the allowed hours are over, the person who started it loses their role, or somebody presses stop. Analysts can stop, admins can resume. `docker compose run --rm admin stop` stops everybody.

## How it runs

```mermaid
flowchart LR
    web["web<br/>API and pages"] --> db[("PostgreSQL")]
    worker["worker<br/>queue, evidence, alerts"] --> db
    worker --> evidence[("Evidence")]
    worker <-- "job, results<br/>(spool volume)" --> scanner["scanner<br/>BBOT 3.1.1"]
    scanner --> internet((Internet))
```

The scanner talks to servers that may be hostile, so it gets nothing but its job: no database, evidence, passwords or Docker, and private addresses are blocked. It exits after every job and starts again with empty temporary folders. The worker treats what comes back as hostile too.

A run keeps BBOT's events, its logs, the pictures, what our own checks found and which modules really ran. An issue is `fixed` only if the same module looked at the same place again and it was gone. If a module crashed, a log is missing or a server didn't answer, it stays open.

After a scan, the results go live by themselves, unless the processing version changed or something could not be read. Then an admin decides under *Settings → Inventory*.

## Settings that customers save

API keys, Jira, ServiceNow, GitHub, Slack, Splunk and Elastic are encrypted with `EASM_SECRET_KEY`, and nobody can read them again. Connections go only to the services' own addresses over HTTPS, never to private ones. "Ask your results" uses an Ollama server that you run (`EASM_ANALYST_URL`, `EASM_ANALYST_MODEL`); without one it is off.

## Try it without scanning anyone

`docker compose run --rm admin demo northwind` fills a tenant with a made-up company. `make lab` runs real scans against throwaway servers in a network without a way out.

## Known limits

- The scanner blocks private addresses with a packet filter, which needs Linux 5.16 or newer (Docker Desktop has it). On older kernels it prints a warning, and a tool that a hostile server took over during a `full` scan could get past the block. Either way, run the scanner where nothing private is in reach.
- If BBOT itself were taken over during a scan, it could fake the results of that one scan and read the API keys given to it. Rechecks get no keys, and no scan can reach other customers' jobs.
- A scan may bring up to 500,000 events. Storing takes roughly 15 minutes for one that large, and the worker does nothing else meanwhile.
- Update the worker and the scanner together.
- The scanner's network must stay IPv4-only; its block covers nothing else.
- `make lab` proves the whole way with its own offline profile. `standard` and `full` contact public sources, so they were not run end to end as part of this repository.
- One worker runs one scan at a time. For more, add another worker and scanner pair with a spool volume of its own.
- On Apple Silicon the scanner runs under emulation, which is slower.
- Leaked passwords that a scan finds are hidden in pages, exports and messages. The stored evidence still has them in full, so protect that volume or bucket.
- Every new version of the inventory reads all evidence again, which takes longer as it grows.
- `make collect` is the operator's old way to scan `config/targets.txt`. It checks no permission and knows no issues. Copy `config/*.example.*` to set it up; `.env.example` lists its settings.
- BBOT's license is AGPL-3.0. Get advice before you offer this as a hosted service.
