# Service inventory: production design

Status: approved by the owner on 2026-12-28, with the table (B). The [plan](../plans/2026-12-28-service-inventory.md) says how it gets built.
Parts 0 to 5 are built: the tools, certificates, the table and its API, the page, labels and technologies, and history.
Part 6 is not. Where the text below and the code differ, the code and the [guide for analysts](../../analyst.md) are right.

Prototype: `docs/superpowers/mockups/ui-redesign/` (Assets). Study: `FEASIBILITY.md` in the same folder.

## Why

Today the Assets page has one row per host. An analyst wants to ask about services: which login pages run on a network that
isn't ours, with a certificate that ends soon? ProjectDiscovery's inventory answers half of that. It doesn't say which
service to fix first. Ours will.

**Goals**

1. One row per service (host and port), with status, network, certificate, technologies, labels, picture and worst open issue.
2. Search, filter, sort, group and export 5,000 services without loading them all, and 50,000 without breaking.
3. Certificates first: when each one ends, who issued it, and which services share it.
4. Answers about the past from scans we already have, wherever they hold the fact.

**Not now:** scanning single services, UDP, logos of other companies, a favicon check.

**It would be a failure if** a gap reads as "nothing there"; if a fact changed because our reader changed and it looks like the
customer changed something; if a host without a port disappears from view; or if one customer's rows can reach another.

## Approaches

| | How | For | Against |
|---|---|---|---|
| A | Put services into the State, as JSON | Least work | The browser loads it all: 6 MB at 5,000 services, 62 MB at 50,000 |
| **B** | A table `services`, filled from the saved scans | Database filters, sorts, counts and pages. Can be emptied and refilled | One migration, a list API |
| C | Extend the SQL table `assets` | Exists already | No target, no ports, another ownership list, not used by the UI |

This design takes **B**, and the owner approved it.

## Part 0: ProjectDiscovery's tools in the scanner (built)

They run after BBOT in the same container. A container for each tool was considered and rejected: each would need its own
packet filter, permission check and stop switch, and one forgotten copy of those is a scan nobody allowed.

| Tool | Adds | From profile | New requests to the target |
|---|---|---|---|
| subfinder 2.17.0 | Names from public sources BBOT doesn't ask | passive | none |
| dnsx 1.3.1 | Addresses, and every alias on the way | passive | none (DNS only) |
| cdncheck 1.4.0 | Whose network an address is in | passive | none (list inside the tool) |
| httpx 1.13.1 | Websites on new names and ports, server header, redirect target | standard | about one per website |
| tlsx 1.5.0 | Which TLS versions a place accepts | standard | a few connections per place |
| naabu 2.8.0 | 1,000 common ports, on approved networks only | full | up to 1,000 connections per address |
| katana 1.9.0 | Pages of a website, and which ask for a password | full | up to 100 per website |
| nuclei | Known vulnerabilities | full | was there already, through BBOT |

Rules, each with a test:

- **What a tool may visit is decided before it starts.** In scope, not on the blacklist, not marked "not ours", and leading to no
  place that is.
- **The tools that visit hosts leave through one door.** It is a small proxy in the scanner that opens only to the approved hosts
  and ports, at the addresses that were checked, and keeps the agreed speed. A DNS server beside it gives them the right
  addresses. DNS alone was not enough. Found by trying: katana asks the system's DNS servers too, and followed a name
  that had moved to a blacklisted server.
- **What only these tools found proves no fix.** BBOT's modules never looked there, so an issue stays "not seen" and does not
  become "fixed". Our certificate check does look there, and rules about what the tools brought do too.
- No update checks, cloud account or lookups at ProjectDiscovery. Downloads are pinned by checksum.
- The agreed speed, the allowed hours and the emergency stop count for them too.
- A tool that broke, or got no answer from places that just answered BBOT, is a blind spot and not "nothing found".
- At most 20,000 new events in a scan, and none from an address that claims more than 100 open ports. Otherwise one firewall that
  says yes to everything could make a scan too big to keep.

New names, ports and websites become events like BBOT's, so they show up in today's pages without a new pipeline version. The
first scan after the update can therefore report several "new" hosts that were there all along. Say so in the release notes.

**Left out, and why:** `asnmap`, `chaos` and `vulnx` send names or addresses to ProjectDiscovery or need its account. `uncover`
needs keys of other services. `interactsh` needs a server that targets call back to. `notify` does what our alerts do.
`shuffledns` and `alterx` guess names, which BBOT does in `full`. `shuffledns` is also GPL-3.0.

## Part 1: certificates

**1a. Keep the facts (built).** Every active scan already reads each certificate and used to throw the good ones away. `kit.json`
now has `tls`: host, port, issuer, subject, up to 100 names, start, end, self-signed, fingerprint. No extra requests. Today's
reader ignores it. It stays in the evidence, so part 1b can read it from every scan made after this one is live.

**1b. Read them.** `Snapshot.tls`, checked like everything that comes from the scanner: known fields only, at most 1,000 per scan,
dates parsed, texts through `clean`. This raises `pipeline.VERSION` to 1.4.0. An admin compares and promotes it once per
customer, and new results wait until then. So 1.4.0 takes **everything** that needs a new reader: certificates, the order of
aliases, redirects, and the tools' facts.

Going back: 1.3.0 can't read a snapshot that 1.4.0 wrote. The old projection stays, so going back means promoting that one.

**1c. Show them.** Column: "31 days left", "Ended 12 days ago", "Not encrypted", or "Not read" with the reason. Filters: ended, ends within
30 days, issuer, self-signed. Drawer: dates, issuer, names, and the other services with the same fingerprint.

- "Not read" is never "no problem". `silent` already lists those places.
- The countdown uses today's date and not that of the scan. Beside it stands when it was read, if that was more than a week ago.
- No new kind of issue. The certificate check already opens one for ended, ending, wrong and self-signed certificates.

## Part 2: table and API

`services`, primary key `(tenant, target, host, port)`: domain, addresses, title, status, network (no country yet: nothing we store says it), `tls_not_after`, `tls_issuer`,
`tls_sha256`, tech[], labels[], tags[], ownership, score, present, first and last seen, last change, a search text, and `body`
(the row as the page shows it). Row level security and grants as for `target_states`, plus DELETE. The draft of the migration is
in [storage.md](../mockups/ui-redesign/feasibility/storage.md).

- `state._build` writes it in the same transaction as `target_states`, and only rows that changed.
- Facts live in `run_snapshots` alone. The table can be emptied at any time.
- If one port has an http and an https site, the row shows the one that works, then https. The drawer shows both.

| Endpoint | Does |
|---|---|
| `GET …/targets/{x}/services` | Filter, sort, page. At most 200 rows |
| `GET …/services/groups?by=` | Counts for the same filters |
| `GET …/services/{host}/{port}` | The drawer |
| `GET …/services.csv` | The filtered list, protected against spreadsheet formulas |

One function turns filters into SQL for all four. Sort columns come from a fixed list. `POST …/assets` gets `add` and `drop`, because
sending `tags` replaces them all.

## Part 3: the page

As in the prototype: Inventory, Screenshots, History, Companies, Coverage. Plain ES modules and no build step, as now. Differences:

- **Names without a port** keep their own section, with a count.
- "Leave hosts out" says how many hosts it covers. "Scan again" is not there until part 6.
- Labels are saved per host, and the page says so.
- The other pages (Surface, Triage, Replay, Briefing) are a design of their own. This one works inside today's navigation.

## Part 4: labels and technologies

- 12 labels by plain rules, worked out when the State is built, so old scans have them. Each says why. "Not right" hides it for that
  host, and is saved like a person's other answers. Alerts and owners keep using people's tags only.
- About 150 technologies with category and one sentence, written by us in one YAML file. Unknown ones are shown under "Other".
  This avoids the unclear licence of Wappalyzer's old list.
- 16 category icons, drawn by us.

## Part 5: history

First and last seen, gone services and changes per service, from the saved scans. Compare scans of one profile only. Say "not seen"
instead of "gone" when that scan had a blind spot. A software change counts once two scans in a row show it.

## Part 6: later

Scan chosen services. End-of-support dates. A favicon check (one or two more requests per website). Taking the full asset list out
of the State, for targets above 5,000 hosts.

## Order

| Step | Part | Ready when |
|---|---|---|
| 1 | 0 and 1a | Built. Live once that pull request is merged and the scanner image is rebuilt |
| 2 | 2 | A list of 5,000 made-up services answers in under 300 ms; the isolation tests cover the new table |
| 3 | 3 | Every filter of the prototype that uses a stored fact works on real data; keyboard and phone work |
| 4 | 1b, 1c | A scan of the lab with a certificate shows its end; a place that didn't answer shows "Not read" |
| 5 | 4 | The 60 tricky names of the study give the expected labels, or the miss is written down |
| 6 | 5 | A service that vanished in the lab is shown as such, and one behind a blind spot is not |

Step 4 comes after the page so that there is somewhere to show it. Nothing is lost meanwhile: 1a collects from the first day.

## Not tested yet

- A scan of a real target on the internet. The tests use the real tools, but without a way out: the lab, and made-up servers.
- subfinder's real sources, for the same reason. How many names it adds is unknown.
- How much longer a `full` scan of a large customer takes. The limits are 30 minutes for naabu and 15 for katana.

## Left to the builder

Index choice after measuring, exact SQL, the wording of errors, file names, how rows are compared before writing.

## What the approval covers

1. The table (B) instead of more JSON.
2. The first scan after the update reports hosts that BBOT had missed as new.
3. `full` scans now try 1,000 ports per approved address and read up to 100 pages per website. They take longer.
4. Our own technology list instead of Wappalyzer's.
