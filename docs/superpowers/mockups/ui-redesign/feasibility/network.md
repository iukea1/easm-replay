# Can we show the network facts of each service?

Yes, all of them. No field needs a new scan module.

- **stored**: today's product keeps it. **seen**: BBOT or our own check has it in hand, and we drop it. **new**: new work.
- Line numbers: product = the commit f2fdf95 snapshot. BBOT = `/usr/local/lib/python3.15/site-packages/bbot/` in the 3.1.1 image.
- "Run" = I ran BBOT in that image with `--network none`, a made-up DNS server, a local TLS server and a faked AS service.
  The scripts are in `feas/net/` (`t.py`, `d.py`, `p.py`). Everything else is from reading code, unless it says "assumed".
- Line counts are estimates, and leave out the new Assets page itself. Effort: S = up to a day, M = 2 to 4 days, L = more.

| Field | Verdict | Evidence | Smallest change | Effort | Old scans |
|---|---|---|---|---|---|
| IP addresses | stored | `DNS_NAME.resolved_hosts` -> `hosts[name].ips` (model.py:292). Per host, mixed with alias names | Split addresses from names in view.py. ~10 lines | S | yes |
| CNAME chain, in order | seen (the names are stored, the order is not) | `DNS_NAME.dns_children.CNAME`. The list has no order, but it can be rebuilt (run) | model.py + view.py, ~35 lines | S | yes |
| AS number and network name | seen, but with gaps; new to do it well | `ASN` event of module `asn`. One event per AS, not one per address (run) | Offline table: new `recon/networks.py`, ~120 lines | M | yes, with the table (today's owner of the old address) |
| Country | same as AS number | Only inside the text `discovery_context` of the ASN event | Same table, no extra work | in the M above | same |
| Open ports without a website | stored | `OPEN_TCP_PORT` -> `ports` (model.py:299) minus `sites` | view.py, ~10 lines. Say who saw the port: ~10 more | S | yes |
| TLS expiry date | seen | Our check reads it, and keeps it only as text in a finding (checks.py:409-424) | One TLS row per host:port in kit.json, ~50 lines for all TLS fields together | S to M for all TLS | no, except where there is a finding |
| TLS issuer | seen | checks.py:409, only in finding texts | same | same | no, same exception |
| TLS subject | seen | checks.py:409. Only the organization is kept, per host (383-397) | same | same | organization only |
| TLS all names | seen | checks.py:367. Cut down to registered domains, 50 at most (396-397) | same | same | partly |
| TLS self-signed | stored as a problem, not as a fact | Finding "Self-signed certificate" with host and port (checks.py:415-417) | same | same | yes: finding = self-signed. No finding is not proof |

"Old scans" works because the raw `output.json` is kept and read again (runs.py:399 `snapshot`). For that, `VERSION` in pipeline.py:9
must go up, and an admin then has to compare and promote the new version once per tenant (runs.py:507-509).

## What reaches our files

I resolved the three presets with BBOT itself (run):

| | passive (45 modules) | standard (66) | full (74) |
|---|---|---|---|
| dnsresolve, asn, shodan_idb, crt, cloudcheck | yes | yes | yes |
| http, sslcert, our certificate check | no | yes | yes |
| portscan | no | no | yes, only inside networks the operator approved |
| fingerprintx | no | no | no, only in some rechecks (scanner.py:431) |

- All three write `output.json` and leave out `HTTP_RESPONSE`, `RAW_DNS_RECORD`, `DNS_NAME_UNRESOLVED`, `URL_UNVERIFIED` and more.
- `report_distance` is 0, so only things in scope are written. Exceptions that matter here: events tagged `affiliate`
  (so names of outside CNAMEs are written) and events that always go out (`ASN`, `FINDING`).
- Our snapshot then drops everything with `scope_distance` other than 0 (model.py:287, diff.py:10-13). That throws away every ASN event
  and every outside CNAME name. Both are still in the saved raw file.

## IP addresses

BBOT puts A, AAAA **and CNAME** results in one list, `resolved_hosts` (modules/internal/dnsresolve.py, `check_scope`).
model.py:292 stores the list as `ips`, sorted by the alphabet. So the field called `ips` also holds alias names. cloud.py:501-503,
assets.py:204-206 and retire.py:215 know this and sort it out themselves. The new page must do the same.

- The addresses belong to the host, not to host:port. For a website that is right: DNS knows no ports.
- An open port on a bare address has no DNS row. Its address is the host itself.
- With several scan types, `_assets` joins the addresses of the newest scan of each (view.py:352). Old and new ones can show together.

## CNAME chain

In the run, `www -> edge -> x9 -> pop -> pop2 -> 8.8.8.8` gave:

    www   CNAME: [edge, pop2, x9, pop]     (no order: BBOT keeps a set)
    edge  CNAME: [x9, pop2, pop]           in scope
    x9    CNAME: [pop2, pop]               scope_distance 1, tag affiliate, but written
    pop   CNAME: [pop2]                    same
    pop2  no CNAME                         same

Each name knows all that come after it, so sorting by "how many names follow" gives the right order. With a DNS server that
answers only one step at a time, the chain is followed name by name. My first run did that: it still reached one name past the first outside one.

Change: in `_read_events` (model.py:270), before the in_scope test, collect `{name: CNAME children}` from every DNS_NAME.
Then store `hosts[name].cname` in order. If a middle name is missing, say "order unknown" and do not guess.
view.py must drop names a person marked as not ours, as it does for `ips` (view.py:233). No new setting, no request, no migration: the snapshot is jsonb.

## AS number, network name, country

### What BBOT does

`modules/report/asn.py` asks `https://asndb.api.bbot.io/v1/ip/<address>` for each public address. The event (run):

    type ASN, host none, scope_distance 1, data_json {"asn": 64500}
    discovery_context: "asn looked up 8.8.8.8 and got ASN: AS64500 (EXAMPLE-NET, Example Networks, Inc. (EU), NL)"

Problems:

1. **Only the first address of each AS gets an event.** Two addresses in AS64500 were looked up, one event came out.
   BBOT drops the second as a duplicate, because the event is only the number. The second address then has no AS in our files.
2. **Name and country exist only in a sentence.** Commas and brackets in a company name make it unsafe to split.
3. **Without a key, 10 questions a minute.** That is in the README of the bundled asndb 1.1.1. BBOT asks one at a time, waits when told to,
   gives up on an address after 120 seconds, and stops asking after 5 failures in a row. So on big scans gaps are likely (I did not time one).
   An answer brings all networks of that AS, which saves many questions.
4. `scan.log` may hold BBOT's table of AS numbers at the end. It has no addresses in it.

One could wrap the module, as `scan/bounded.py` wraps portscan, to write address -> AS. That is ~40 lines, but it stays tied to BBOT's
inner code, helps no old scan, and keeps problem 3.

### Offline tables

Sizes are from HEAD requests and one download today (2026-12-28).

| | Licence | Size | Notes |
|---|---|---|---|
| **[IPtoASN](https://iptoasn.com/)** | "Public Domain (PDDL v1.0)". [PDDL](https://opendatacommons.org/licenses/pddl/1-0/): no credit needed, commercial use fine | 11.1 MB gz, 55 MB plain, 726,367 rows, 584,893 with an AS | One file for IPv4 and IPv6: AS number, country, name. No account. Says "updated hourly"; the file was 5 days old |
| [DB-IP ASN Lite](https://db-ip.com/db/download/ip-to-asn-lite) + Country Lite | CC BY 4.0. **A link to DB-IP on every page that shows the data** | 7.2 MB + 4.5 MB gz (CSV) | Monthly. Two files |
| [IPinfo Lite](https://ipinfo.io/lite) | CC BY-SA 4.0: credit, and changed data must carry the same licence | not checked | Daily. Needs an account and a token |
| BBOT's asndb service | The program is AGPL-3.0. I found no terms for the data | none | 10 a minute without a key. Sends addresses out |

**Recommendation: IPtoASN.** The country is a registry-style country of the network, **not where the server stands**. The site does not define it.
Label it "Network country". A CDN shows "US" for a server in Frankfurt. Real location would need another table.

### The change

- New `src/easm/recon/networks.py` (~90 lines), modelled on `ranges.py`: `download(old)`, `parse(body)`, `owner(ip)`.
- `worker.py:432`: one line for the daily refresh. `state.py:271/324`: ~4 lines. `view.py`: ~10 lines. `demo.py`: ~10 lines of made-up networks.
- `ranges._fetch` can be reused: its limit is 40 MB, the file has 11.
- It fits the existing table `public_lists`, so no migration. **Do not store it as JSON rows** as ranges does: store the gz file as base64 text (~15 MB).
- Reading all rows took 0.5 seconds; compact arrays took 44 MB of memory in each web process (both measured). If that is too much, use a
  PostgreSQL table with an index instead: one migration more.
- No setting is strictly needed. An installation without internet shows no network name, and must say so.

**Privacy.** The table is downloaded whole, so no customer name or address leaves the machine. Only the installation's own address is seen.
Today, every scan **already sends the customer's IP addresses** to asndb.api.bbot.io, passive scans too. No host names go there.
With the table, `asn` could go into `exclude_modules` of the three presets. Check first that nothing else needs it: no reader of ASN events exists in
`src/easm`, except the names of discovery steps and the demo's module lists.

**Old scans.** Their addresses are stored, so all get an answer. It is today's owner of the address, not the owner at that time.

## Open ports without a website

Stored: all of `snap.ports` whose host:port has no row in `snap.sites`. In the run a plain service on port 2222 gave
OPEN_TCP_PORT and no URL, as expected. `_assets` already returns `ports` and `sites` per host, so the UI could work it out today.

What a person must know when reading the list:

- **passive and standard**: such a port comes from Shodan (module `shodan_idb`), so Shodan saw it at some time. We did not test it.
  Only **full** scans ports itself: BBOT's top 100, and only in approved networks. Show "Seen by Shodan" or "Found by our port scan": the module is in `path`.
- BBOT assumes 80 and 443 on every host. Those guesses stay out of the file unless a website answered (run). Good: no false ports.
- On CDN hosts BBOT keeps only 80 and 443 (`cdn_port_filter`).
- **A website can look like "no website".** If a firewall page answers with a 4xx, BBOT writes no URL event (modules/http.py:227). Say "No website seen".
- **What runs on the port is not known.** fingerprintx (SSH, MySQL, ...) is in none of our three presets, and model.py ignores its `PROTOCOL`
  events. A guess from the port number is possible, but must be called a guess. Adding fingerprintx means one preset line and ~12 lines in model.py, and
  one more connection per odd port. bounded.py already keeps it inside approved networks.

## TLS certificate

### BBOT

The `http` module reads the certificate into `HTTP_RESPONSE.data_json.cert_info`: `common_name, sans, emails, issuer, not_before, not_after,
fingerprint_sha256` (core/helpers/web/response_event.py, seen in the run). But HTTP_RESPONSE is left out of our files in every preset.
Only `sslcert` leaves a trace: a DNS_NAME per name in the certificate, with the page's address in the sentence. Names that do not resolve are lost.

Keeping HTTP_RESPONSE is the wrong way: it also writes whole pages and headers (big, and may hold secrets). It gives the common name of issuer and subject only,
and no self-signed answer.

### Our own check (checks.py)

- **When**: standard and full scans of owned targets. Never in passive scans, never for suppliers (checks.py:515-518, scanner.py:96).
- **Where** (353-365): every host:port that answered as https, on any port, plus every open 443. In scope only, at most 1,000 places (26, 434),
  150 seconds for all. It connects to **one** address: the first IPv4. Mail (465, 587, 993), LDAP and remote desktop are never read.
- **Reads** (409-411, 367): issuer, subject, start, end, DNS names. Ignores IP addresses among the names, serial number, key and signature type.
- **Saves**:
  - `kit.json` -> `certificates`: `{host, org, domains}` (453, 397). **No port, no date, no issuer.** Two ports of one host can't be told apart.
    Self-signed ones are skipped completely (392-393). Names are cut to registered domains.
  - findings with host and port, for: expired or nearly, self-signed, wrong name. The date is written only inside the sentence.
    A **healthy certificate leaves no date at all.** "Nearly" = 21 days, or a quarter of the lifetime if that is less (418-424).
  - `silent`: host:port where nothing could be read. Useful for "Not read" instead of an empty cell.
- **Uses**: family.py takes org and domains to suggest other domains (view.py:218-220). cloud.py and ranges.py do not touch certificates.

### The change

- `checks.py` (~25 lines): next to `describe_certificate`, make a row for each certificate read:
  `{host, port, address, starts, expires, issuer, subject, names (cap 100, plus the full count), self_signed, sha256}`. Return it as a new list `tls`.
  Leave `certificates` as it is: its rules (skip self-signed) are right for finding relatives, and wrong for an inventory.
- `scanner.py:283`: one line.
- `model.py` (~14 lines): new Snapshot field with a default, and copy the checked keys in `_add_extra` (360-373). It copies only known keys,
  so without this the new data silently disappears. Old snapshots still load, because the field has a default.
- `view.py` (~10 lines): the filter for hosts that are not ours (**line 170 must be repeated for the new list**), and the join on host:port.
- Tests ~60 lines, one new row in `tests/seed.py` and its line in `tests/SEED.md`, the demo story.

No new module, setting or data file. **No extra request**: the connection is made today already. Nothing goes to a third party.

"Self-signed" today means issuer = subject. A certificate from a private company CA is not self-signed by that test, but browsers reject it too.
We never check the chain. Do not write "Trusted".

**Old scans**: only what the findings say (date and issuer when expired or nearly, self-signed, some names on a mismatch), the organization, the registered
domains, and names found by `sslcert`. Parsing the sentences is not worth it. The next standard scan fills the field.

## Surprises

1. The field `ips` holds alias names too.
2. BBOT's AS event exists once per AS, so most addresses have no AS in our files, although all were asked.
3. Our scans, also passive ones, already send the customer's addresses to bbot.io (and to Shodan's free service).
4. A healthy certificate is read in every active scan and then thrown away. TLS is the best gain per line, but it can't be recovered for old scans,
   so **ship that part first**.
5. "Open ports" in passive and standard scans are what Shodan once saw.
6. A blocked website (firewall page) looks like a port without a website.
7. Passive scans and suppliers never get TLS facts. The table needs "Not checked" next to "No certificate".
8. Everything is grouped by host today (view.py:350 `_assets`). A row per host:port is a new grouping. That, not the data, is the larger work.

## Order

1. TLS row (no old data to recover, so each week of waiting costs history). 2. CNAME order, split of `ips`, ports without a website, in one
pipeline version, so admins promote once. 3. Network table.

## Not verified

- No real scan was run. Limits and gaps of the bbot.io service on a big scan are read from code and README.
- How exact IPtoASN is, and what its country means exactly. It has no promise of service, so the last copy must stay when a download fails.
- The licences are as the sites state them today. Not legal advice.
