# Can we show the web facts of each service?

Short answer: yes. Six of the eight fields need no new scan work. The server header and the favicon are new work.

Words used here:
- **stored**: today's product already saves it per site.
- **seen**: it is in the output file we keep, but our reader drops or merges it.
- **new**: it is not in any file we keep.

Old scans: we keep every line of `output.json` as evidence (`runs.py:102-135`, read again at `runs.py:394-425`). So a "seen" field also works for old scans, after a rebuild (see "Rebuild"). A "new" field starts empty.

| Field | Verdict | Where BBOT puts it | Where we lose it | Smallest change | Effort | Old scans |
|---|---|---|---|---|---|---|
| Status | stored | `URL` event, module `http`, tag `status-200` | Kept at `model.py:305,313`. One page per site: the shortest address wins (`model.py:307`) | None for a first version. About 15 lines in `model.py`/`view.py` to pick the right page | S | yes |
| Redirects | seen | `URL`, `data_json.redirect_location` | Never read, `model.py:308-317` | 25-40 lines in `model.py`, `view.py` | S | yes, not demo data |
| Title | stored | `URL`, `data_json.http_title` | Kept, `model.py:312`. Can be "301 Moved" with a picture of another page | Same 15 lines as status | S | yes |
| Server header | new | Only in `HTTP_RESPONSE`, `data_json.header.server`. That event is left out of the file | Never reaches us | 40-60 lines in `scan/bounded.py`, 5 in `model.py`. No extra requests | M | no. Partly replaced by technologies |
| Screenshot | stored | `WEBSCREENSHOT`, module `gowitness`, `data_json.path`, `.url` | Kept, `model.py:318-320,354-356`; dropped if the final address is on another site | About 5 lines | S | yes |
| Why no screenshot | seen in part | `WEBSCREENSHOT` whose path is a folder; status tags; which modules ran | Not looked at. Gives a broken picture link today | About 40 lines | S-M | partly |
| Favicon | new | Module `favicon` exists but is off, and reports a name, not the hash or picture | Never reaches us | Own check, 120-180 lines, plus storing the pictures | L | no |
| Technologies per service | seen (port and version are stored, then merged) | `TECHNOLOGY`, module `gowitness`, `data_json.technology` = `nginx:1.18.0`, `.url`, `port` | Port kept at `model.py:327-334`; **merged per host at `view.py:371-373,395`** | 15-25 lines in `view.py`. No rebuild | S | yes |
| Last seen | seen | Every event has `timestamp`; the run has a time | Per host only, `view.py:375-379`; `_hosts()` at `view.py:191-193` drops the port | About 25 lines in `view.py`. No rebuild | S | yes |

## What reaches our files

I resolved our four presets with BBOT's own code, offline.

| Preset | `http` | `gowitness` | `favicon` | `nuclei` | `shodan_idb` |
|---|---|---|---|---|---|
| passive | no | no | no | no | yes |
| standard | yes | yes | no | no | yes |
| full | yes | yes | no | yes | yes |
| lab | yes | yes | no | no | no |

- In all four, BBOT leaves these types out of `output.json`: `HTTP_RESPONSE`, `RAW_TEXT`, `URL_UNVERIFIED`, `DNS_NAME_UNRESOLVED`, `FILESYSTEM`, `WEB_PARAMETER`, `RAW_DNS_RECORD` (`defaults.yml:389-397`, applied at `scanner/manager.py:228-232` and `modules/output/base.py:42-47`). Our presets don't change the list.
- `URL`, `TECHNOLOGY` and `WEBSCREENSHOT` do reach the file.
- The passive preset visits no website. It has no status, title, picture or server header. Only Shodan names software.
- From the scan folder we copy `output.json`, `kit.json`, `origins.json`, `preset.yml`, logs and `gowitness/screenshots` (`spool.py:51-55`). Nothing else. So BBOT's `store_responses` setting would write files that we then throw away.

## Field by field

### Status
`http.py:230` adds the tag. We read it. Limits:
- 3xx is a real answer: `http` does not follow redirects itself (`http.py:320`).
- A 4xx page that looks like a firewall block is thrown away, status included (`http.py:223-228`). The service then looks as if it had no website.
- 429 answers are tried again, then dropped (`http.py:339-348`).
- On an unusual port both http and https are tried. If http gives a 400 and https a 200, both are saved (`http.py:325-336`). One host and port can then have two sites. A row per host and port must choose: prefer 2xx, then https.

### Redirects
`http.py:243-245` writes the target into the `URL` event. I built such an event offline and `redirect_location` was in its JSON. Each hop is an event of its own, so the chain is made by following the targets from event to event. Notes:
- The value is the raw header, so it can be relative (`/login`). Join it with the page address.
- It can hold tokens. `model.read` already masks every text, so use that path.
- The chain ends at the first address outside the permission, because we don't visit it. We still know that address.
- Our demo (`demo.py:197-207`) and `examples/` have no redirect target. Demo data needs a few more lines.

### Title
`http` reads it from the raw page, so a page that builds its title with JavaScript has none. `gowitness` knows the title in the browser, but BBOT does not pass it on.

### Server header
Three ways:
1. Take `HTTP_RESPONSE` off the left-out list. One setting, but every line then holds all headers three times, **including cookies**. It also changes the parent chain that "how was this found" uses. Not advised.
2. **Advised.** In `scan/bounded.py`, which already changes BBOT modules at load, let the JSON output accept `HTTP_RESPONSE` and write only a short list: address, status, location, server, certificate dates and names. BBOT has a rule for this: a type that an output module names is let through (`modules/output/base.py:43-45`). No extra requests. The same line would give the TLS facts, so share it with the TLS work.
3. Do nothing: technologies often say the same, such as `nginx:1.18.0`. They come partly from the headers (gowitness `chromedp.go:493`). Works for old scans, but is not the header itself.

For way 2 I read the code but did not run it. Test it in `tests/lab.sh`, and with the exact BBOT version, as `bounded.py` does for its other changes.

### Screenshot, and why one is missing
The picture is matched by the origin of the **final** address (`model.py:320`). If the page sends the browser to another site, the picture belongs to no site we show and is lost. Fix: match by the parent event.

What we can say:

| Reason | How we know | Old scans |
|---|---|---|
| This scan type takes no pictures | `gowitness` not in `Snapshot.modules` | yes |
| The page only redirects | status 300-309, skipped at `gowitness.py:120` | yes |
| The picture tool failed | `health.failed['gowitness']` | yes |
| The page answered, but the picture failed (often too slow) | `WEBSCREENSHOT` whose path is the folder `gowitness/screenshots` | yes |
| The picture was refused or over the limit of 2,000 | `left_out` in the run manifest, `runs.py:173-183` | yes |
| The browser got no page at all | Nothing is written. Only "no picture, reason not recorded" | no |

BBOT does not pass on gowitness's own text (`failed_reason`), and starts it without `--log-scan-errors` (`gowitness.py:279-304`). Exact reasons would need a wrapper of about 40 lines. I would leave that out.

### Favicon
- BBOT's `favicon` module fetches the icons a page names, then `/favicon.ico`. It reports only if the hash is in a public list, and then only a technology name (`favicon.py:91-108`). The hash stands in the sentence `discovery_context`. An unknown icon gives nothing. The picture is never saved.
- So switching it on gives some technology names, not a favicon column. It also downloads its list from raw.githubusercontent.com at the start.
- What works: our own check in `scan/checks.py`, built like the certificate check (`checks.py:432-460`). It has the list of sites, the scope test, the pinned address and the request rate already.
- Cost: 1-2 extra requests per site. The page's own icon link is in the page body, which we don't keep. So either ask only for `/favicon.ico` (misses many) or also load the page again.
- Pictures need a new folder in `spool.py:51-55` and `runs.py:34-37`, a size limit, and a route to serve them. Favicons are often `.ico` or SVG. An SVG can carry scripts: refuse SVG, or never serve it as a page.
- Hash only, without the picture: about 80 lines, effort M. That is enough to group and sort by favicon.

### Technologies per service
Confirmed: they are merged per host. The saved run has the port and the address; `view.py:373` keeps only name and version. Grouping by address in `view.py` is enough, so no rebuild is needed.
- Versions come after a colon, and only where the page or header shows one.
- BBOT makes all names lowercase (`event/base.py`, class `TECHNOLOGY`). Proper spelling needs our own list, the same one that holds category, sentence and logo. BBOT gives none of those.
- Shodan's names have no port. Show them on the host as "seen by Shodan, port unknown", not on a service.
- `nuclei` (full only) gives names without a version field.

### Last seen
Count a service as seen in each finished scan that has its port or its site. Two rules:
- A passive scan does not look at websites. It must not make a site look gone.
- Say what was seen: "port seen" and "page answered" can have different dates.

`view._history` keeps only a short summary of older scans (`view.py:176-188`). Add ports and origins to that summary. The first-seen date comes for free.

## Rebuild

- Technologies and last seen are changes in `view.py` only. The cache notices new code by itself (`state.py`, `_signature` uses `_code()`).
- Redirects, picture failures and a better choice of page change `model.py`, so the saved snapshots must be made again. Raise `VERSION` in `pipeline.py:9`. The next refresh then builds a new version, and **an admin must promote it for each customer** (`runs.py:507-509`). No contact with any target.
- No database migration: snapshots are JSON. Until the promotion, the view must accept old snapshots without the new keys.
- Put all changes of `model.py`, also those of the DNS and TLS work, in one version. Then there is one rebuild.

## Surprises

1. **Old and new versions show side by side.** `view.py:371-373` adds up the technologies of the newest scan of each profile. I ran it with a January scan (nginx 1.18) and a February scan (nginx 1.26) of another profile: it shows both as current. A patched server still looks unpatched.
2. **Title and picture can be of two pages.** I ran the model on `/` (301, "Moved") and `/login` (200, "Sign in"). It showed status 301, title "Moved" and the picture of `/login`.
3. **A failed screenshot gives a broken picture.** The saved path is then the folder, and `view.shot` makes a link of it. I ran our side; that BBOT writes this event I read in the source of gowitness 3.1.1 and of the module.
4. **The picture can be older than the title.** `view.py:370` takes the picture from another profile's scan if the newest has none, and does not say so.
5. **Shodan's versions are lost on the asset page.** The version is in `cpe`, but the row says `nginx` without one. `affected.py:74-80` reads it properly; `view.py` does not.
6. **gowitness knows nearly all of it** (headers, certificate, browser title, failure text), but BBOT deletes its database after each batch (`gowitness.py:194-196`).
7. **Firewall block pages vanish** instead of showing as 403.

## Suggested order

1. `view.py`: technologies per service, last seen, dates on pictures. Fixes surprises 1, 4, 5.
2. `model.py`, one new version: redirects, right page, right picture, reason for a missing one. Fixes 2 and 3.
3. `bounded.py`: server header, together with TLS facts.
4. Favicon hash, and later the picture.

## How sure

- **Run, offline:** the presets; the JSON of made-up `URL`, `TECHNOLOGY` and `HTTP_RESPONSE` events with BBOT's own classes; our `model.read`, `view._assets` and `view.shot` on made-up events.
- **Read only:** the BBOT modules in the image, gowitness 3.1.1's source on GitHub, all file:line places above.
- **Not checked:** a real scan. `examples/` has one real `URL` event, but no `TECHNOLOGY` or `WEBSCREENSHOT`. The advised server header change was not tried. Line counts are estimates. Runs made with another BBOT version may lack keys.
