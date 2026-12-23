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

## Which assets are yours

A name in your domain can point at anybody's server: a forgotten one often does. So every asset gets two answers, one for the name and one for the server behind it.

- **The name is yours** when the permission covers it and somebody proved that domain or network. A company you entered yourself counts for its domains too. Public lists only suggest.
- **The server is yours** when all its addresses are in a network that the permission covers and the operator approved, or when your cloud export has it.
- **The server is a vendor's** when the name points to a hosting service we know, a content delivery network or a supplier of yours, or when its addresses are ones that a provider shares among customers. If the name points to a domain that isn't known as yours, a shared address isn't enough.
- **Otherwise nobody knows,** and answering a scan changes nothing about that.

| Evidence | Points | On its own |
|---|---|---|
| Name in the permission, proven | 60 | The name is yours |
| Name in the permission, not proven | 40 | Ask |
| Domain of a company: entered by you, likely, possible | 60, 45, 25 | The name is yours, ask, ask |
| A second reason for a likely domain | 10 | Ask |
| All addresses in an approved network of the permission | 40 | The server is yours |
| In your cloud account | 40 | The server is yours |
| Hosting service, content delivery network, shared addresses, supplier | 0 | The server is a vendor's |
| Certificate issued to a company of yours | 15 | A hint |
| Certificate issued to somebody else | -10 | A hint |
| Certificate that names other domains only | -10 | A hint |
| Points to a domain that isn't known as yours | -10 | A hint |
| Points to a name without an address | -10 | Ask |
| Not in the cloud accounts you exported | -20 | Ask |
| Somebody else may control what it points to | -50 | Ask |
| Not seen for 60 days, or no address | 0 | Ask |

| Result | When |
|---|---|
| Confirmed, not yours | A person said so. That beats all evidence |
| Verified | The name and the server are yours |
| Vendor's server | The name is yours, the server is a vendor's |
| Is this yours? | Everything else, also when the evidence contradicts itself |

The evidence never rejects an asset, only a person does. Verified assets have 80 points or more, and those that no person answered and that aren't verified stay below. The points show how much is known, but they don't decide. A certificate is only a hint because the check doesn't test who signed it, and vendors hold certificates of their customers.

**Where the next scan starts.** Besides your targets, a scan starts at the assets you confirmed and at every name that is yours and was seen in the last 60 days, also when a vendor runs the server or nobody knows whose it is. Asking DNS about your own name is safe, and a name that is dropped is a name nobody watches. It doesn't start at names that somebody else may control, that lead to an address missing from your cloud accounts, or that you rejected. This adds nothing to what a scan may touch: a `standard` scan visits the website behind any name it finds in the permission, on a vendor's server too. To keep it away from one, answer "Not ours" or put the name on the blacklist.

The answers are worked out from kept evidence, so nothing is looked up for them, and the same evidence gives the same answer.

## What your answer changes

Under *Assets*, an analyst says whether something is yours. The next scan follows the answer.

| Answer | Next scan | Messages |
|---|---|---|
| **Yes, ours**, and the permission covers it | Starts there too | As usual |
| **Yes, ours**, but the permission does not cover it | Stays away until an admin adds it, see below | – |
| **Not ours** | Stays away from it and from everything below it | No Slack messages about new issues there |

A "not ours" only ever takes away from a permission. These are the finer points:

- **The nearest answer counts.** If `shop.example.com` is not yours but `api.shop.example.com` is confirmed, or listed in the permission, the scan leaves out the first and visits the second.
- **BBOT also drops every name that points at something it must avoid**, by address or alias. So an answer is not followed if it would take away a target of the permission, or an asset that somebody confirmed. It is not followed either if a host outside the permission is rejected and a name inside points at it. The asset then says that it is still scanned, and why. Names that nobody confirmed are left out, and say so.
- **An entry of the permission itself** can't be taken away by an analyst. An admin has to change the permission.
- **Issues stay.** What was found there before remains on the page as not seen lately. A scan that left a host out never marks its issues fixed, and they can't be rechecked until somebody takes the answer back.
- **Taking an answer back** is enough: the next scan looks there again.
- **During a scan**, a new answer changes nothing about that scan, except that no message is sent. It counts from the next one. If the scan must not go on, stop it.
- **Every run keeps** the list of what it left out, and which answers were not followed (`excluded.json`, with the evidence).

Only answers of people count. An asset that merely scores low is still scanned.

### From "this is ours" to a scan

Confirming a domain gives no permission to scan it. *Add to permission*, at the asset, under *Companies* or in *Settings → Targets*, leads an admin through the rest:

1. Somebody confirms that it is theirs.
2. The page shows the DNS record that proves the domain, and checks it.
3. The admin adds it. Only what was confirmed is added, not the whole domain it belongs to, and it is a new version of the permission. A scan that is running ends.

The proof comes first because a permission with one unproven entry stops the scans of all its other entries. Addresses can't be proven by DNS, so the operator approves them.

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

A run keeps BBOT's events, its logs, the pictures, what our own checks found and which modules really ran. An issue is `fixed` only if the same module looked at the same place again and it was gone. If a module crashed, a log is missing or a server didn't answer, it stays open. The same goes for a public source that didn't answer a question, and the scan shows it as a blind spot.

After a scan, the results go live by themselves, unless the processing version changed or something could not be read. Then an admin decides under *Settings → Inventory*.

## Settings that customers save

API keys, Jira, ServiceNow, GitHub, Slack, Splunk and Elastic are encrypted with `EASM_SECRET_KEY`, and nobody can read them again. Connections go only to the services' own addresses over HTTPS, never to private ones. "Ask your results" uses an Ollama server that you run (`EASM_ANALYST_URL`, `EASM_ANALYST_MODEL`); without one it is off.

## Try it without scanning anyone

`docker compose run --rm admin demo northwind` fills a tenant with a made-up company. `make lab` runs real scans against throwaway servers in a network without a way out.

## Known limits

- What points where is known from earlier scans. If a target of the permission starts to point at something you marked as not yours, the next scan leaves that target out and finds little. Its issues stay open.
- A lookalike domain that the *permission* lists as off limits is no longer looked up, and an issue about it is then marked fixed. Mark it as not yours instead.
- The scanner blocks private addresses with a packet filter, which needs Linux 5.16 or newer (Docker Desktop has it). On older kernels it prints a warning, and a tool that a hostile server took over during a `full` scan could get past the block. Either way, run the scanner where nothing private is in reach.
- If BBOT itself were taken over during a scan, it could fake the results of that one scan and read the API keys given to it. Rechecks get no keys, and no scan can reach other customers' jobs.
- A scan may bring up to 500,000 events. Storing takes roughly 15 minutes for one that large, and the worker does nothing else meanwhile.
- Update the worker and the scanner together.
- Whose server it is can't be told from registration data (who holds an address or domain), because no scan collects it. Without an approved network or a cloud export, most servers stay a question for a person.
- The list of hosting services is short and kept by hand, in `src/easm/recon/assets.py`. A service that isn't on it stays a question.
- The scanner's network must stay IPv4-only; its block covers nothing else.
- `make lab` proves the whole way with its own offline profile. `standard` and `full` contact public sources, so they were not run end to end as part of this repository. [Your first real scan](first-real-scan.md) says how to do it, and how to count what it missed.
- One worker runs one scan at a time. For more, add another worker and scanner pair with a spool volume of its own.
- On Apple Silicon the scanner runs under emulation, which is slower.
- Leaked passwords that a scan finds are hidden in pages, exports and messages. The stored evidence still has them in full, so protect that volume or bucket.
- Every new version of the inventory reads all evidence again, which takes longer as it grows.
- `make collect` is the operator's old way to scan `config/targets.txt`. It checks no permission and knows no issues. Copy `config/*.example.*` to set it up; `.env.example` lists its settings.
- BBOT's license is AGPL-3.0. Get advice before you offer this as a hosted service.
