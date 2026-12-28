# Technology catalogue: category, description, icon, end of support

## Summary
- **Possible, without a new scan and without a database migration.** Saved scans hold the technology's name, often the version, and usually the website it was seen on. Category, description and icon can be looked up when the page is built.
- BBOT's event has no category, description or icon. They are inside the gowitness program, but BBOT reads only the name.
- Recommended: one catalogue file in the package, plus our own category icons. Its base is the **last MIT-licensed Wappalyzer package (npm 6.10.54, January 2023)**, with about 150 entries written by us on top.
- Don't copy from today's Wappalyzer forks. They are GPL-3.0; this repository is MIT.
- End-of-support dates are cheap: endoflife.date is MIT, and the worker already downloads public lists whole. I would build this together with the catalogue.

How I checked: "read" = source code or file opened, "ran" = computed on the real file or image. No scan was run. This is not legal advice.

## 1. What we get today

### BBOT 3.1.1 (read in the image, no network)
The event is `TECHNOLOGY`. Its fields are `host`, `technology`, and optionally `url` and `cpe` (`bbot/core/event/base.py:2100`). The name is always put in lower case. There is no version field: the version is in the name, `nginx:1.24.0`, or in the CPE (a standard product id).

Which modules our presets turn on (ran: each preset resolved in the image):

| Module | passive | standard | full | What it sends |
|---|---|---|---|---|
| shodan_idb | yes | yes | yes | product name + `cpe`; no URL. Belongs to an address, not to a port |
| gowitness | - | yes | yes | `name:version` or `name`, with `url`. The main source |
| badsecrets | - | yes | yes | only "microsoft asp.net", with `url` |
| nuclei | - | - | yes | name of the template, for INFO results tagged `tech` |
| favicon, fingerprintx, dotnetnuke, ajaxpro, shodan_enterprise, censys_ip | - | - | - | off |

- `fingerprintx` sends PROTOCOL (SSH, MySQL, with banner), not TECHNOLOGY. `retirejs` sends FINDING, not TECHNOLOGY.
- `favicon` compares icon hashes with a nuclei template. BBOT's own `tech-detect` preset has it.
- `shodan_enterprise` is the only one that passes on categories (as tags). It needs a paid key and is off.

### Fingerprint data in the image

| Data | In the image? | Category / description? | Licence |
|---|---|---|---|
| wappalyzergo v0.2.56, inside the gowitness program | yes | yes, both, and icon file names; BBOT does not pass them on | code MIT, data from GPL-3.0 projects |
| wappalyzergo v0.2.91, inside nuclei | yes | not looked at separately | same |
| nuclei templates | no, only a few takeover ones in baddns | - | MIT |
| retire.js list | no; fetched from GitHub at the start of a scan | not opened; made for vulnerable versions | Apache-2.0 |

BBOT itself is AGPL-3.0. Don't copy its files into this repository.

### Our product (snapshot of origin/main)
- `src/easm/recon/model.py:321-339`: splits at the first `:` into name and version; keeps `name, version, cpe, host, port, url`. The event's lower-case name stays: "next.js", not "Next.js".
- `src/easm/recon/view.py:371-373, 395`: the Assets view keeps only name and version **per host**. It drops `url`, `port` and `cpe`. This must change for one row per service.
- `src/easm/recon/affected.py:78-84`: takes the version from the CPE, but only for the "are we affected" search. **So Assets shows a Shodan product without the version that we have.**
- `src/easm/recon/intel.py:33-130`: name cleaning (`words`, `variants`, `ALIASES`). Good to reuse for the catalogue lookup.
- CVEs are not worked out from versions. `affected.py` finds a CVE in issues that name it, or matches the product name with CISA's exploited list.
- `src/easm/recon/rules.py:255-290`: custom rules already match technologies by website.
- Small bug: a name that contains a colon is cut. "re:guest" becomes name "re", version "guest". Three names in today's list have this (RE:Guest, Re:amaze, Re:plain).

## 2. Sources compared (licences and sizes looked up 2026-12-28)

| Source | Gives | Size (ran) | Licence | Fits MIT + offline? |
|---|---|---|---|---|
| [Wappalyzer npm 6.10.54](https://registry.npmjs.org/wappalyzer/6.10.54), 2023-01-15 | 3,588 names, 108 categories, 2,998 descriptions, 279 CPEs, no pictures | 408 KB name+category+description, 125 KB gzipped | `MIT` in its package.json. The git LICENSE was MIT from 2020-04-08 to 2023-01-25, then GPLv3 | **Yes**, keep the notice. Frozen in 2023 |
| [dochne/wappalyzer](https://github.com/dochne/wappalyzer), last open commit | later copy | - | GPL-3.0 | No |
| [enthec/webappanalyzer](https://github.com/enthec/webappanalyzer) | the active fork, 7,043 icon files | icons 69 MB | GPL-3.0; the logos belong to their brands | No |
| [HTTPArchive/wappalyzer](https://github.com/HTTPArchive/wappalyzer) | another active fork | - | GPL-3.0 | No |
| [projectdiscovery/wappalyzergo](https://github.com/projectdiscovery/wappalyzergo) | 7,795 names, all with category, 7,165 descriptions | 3.9 MB; 1.2 MB trimmed, 364 KB gzipped | Says MIT, but its README and update program take the data from the two GPL-3.0 forks | **Doubtful.** An MIT label does not change the licence of somebody else's data |
| [simple-icons](https://github.com/simple-icons/simple-icons) 16.42.0 | 3,480 one-colour logos, no category or description | 16 MB; single logos I checked are 0.4-3.3 KB | CC0, but [its disclaimer](https://github.com/simple-icons/simple-icons/blob/develop/DISCLAIMER.md) says not every icon is CC0 (226 list their own licence) and trademarks still apply | Partly, picked one by one |
| [CPE dictionary](https://nvd.nist.gov/products/cpe) | official product ids; from general knowledge: no category or useful description | very large, not measured | Free to the public; [API terms](https://nvd.nist.gov/developers/terms-of-use) ask for a notice. Seen in search results only, the pages did not load | Not useful here |
| [endoflife.date](https://github.com/endoflife-date/endoflife.date) | 490 products, versions, end dates, CPEs for 293 | 3.1 MB; 349 KB trimmed to software, 81 KB gzipped | MIT | **Yes**, for dates |
| Own YAML, about 150 entries | our own plain words | about 30 KB (estimate) | ours | Yes, but the long tail has nothing |

Simple-icons does not have several names that we will see often: Apache HTTP Server (under that name), AWS, CloudFront, S3, ASP.NET, IIS, Azure, Microsoft 365, Java, Magento, Varnish, WebLogic, F5, Salesforce. It [refuses](https://github.com/simple-icons/simple-icons/blob/develop/CONTRIBUTING.md) Amazon, Microsoft and Oracle brands. A list with logos would always be patchy.

Test with our demo story: 32 of its 36 technologies are in the MIT copy. Missing: Keycloak, Microsoft Exchange, OpenVPN Access Server, Prometheus. OpenSSH and Kubernetes are missing even from today's big list. That is why our own entries are needed.

## 3. Recommendation

**One file, `src/easm/recon/technologies.json.gz`, about 130 KB, in the package.** Two inputs, merged by a small script that a developer runs:
1. Name, category, description and CPE from npm 6.10.54. No detection patterns: BBOT does the detecting.
2. `technologies.yml`, about 150 entries that we write: the most common names, what the old copy misses, and spellings ("http_server" = Apache). Ours win. Map the 108 categories to about 16 that people understand.

**Lookup:** by lower-case name, then by CPE maker + product, then through `intel.variants`. The catalogue also gives the proper spelling: "Next.js". Keep the raw name in the saved data, because rules match on it.

**Unknown technology:** still shown, still counted, in the group "Other", with a plain icon and no description. Never hidden and never guessed. A line in the worker's log says which names were unknown, for the maintainer of that installation only.

**Updates:** with each release, by hand. A category seldom changes. No download at run time.

**Icons:** draw about 16 category icons ourselves (server, CDN, shop, database...). They always work, and there is no trademark question.
- The CSP in `src/easm/web.py:48` has `default-src 'self'; img-src 'self' data:`. An SVG file from our own server is allowed. No change needed.
- `web.py:595` serves every `.svg` in `ui/` with gzip, and `pyproject.toml:33` already packs `ui/**/*`. No build step.
- Use one file, `ui/tech.svg`, with `<use href="/tech.svg#cdn">`, or paths in `ui.js` as its `PATHS` does today. I did not test this in a browser.
- Logos later, if the owner wants them: about 60 from simple-icons, each one's licence and brand rules checked by a person. Never load them from a CDN: the CSP blocks it, and it would tell others what a customer runs.

**End of support (do it):** a new list "support" next to `intel` and `ranges`.
- The worker downloads `https://endoflife.date/api/v1/products/full` whole, about once a week. Nobody outside learns what a customer has. Put a copy in the package too, so that a system without internet has dates.
- `public_lists` takes any name (`migrations/003_...sql:103`), so no migration. `worker.py:431` and `admin.py` (`lists_refresh`) need one entry each.
- Tested on real data: nginx 1.14 ended 2019-04-23, PHP 7.4 on 2022-11-28, Tomcat 8.5 on 2024-03-31. 27 of 36 demo technologies have an entry.
- Say it carefully: "The nginx project stopped fixing 1.14 on 23 April 2019. Your Linux distribution may still do so." Distributions repair old versions without changing the number.
- No version, or a version that fits no entry: say nothing. Not "supported".
- Some entries have no date (jQuery 1 is ended, date unknown). Some old versions still get fixes (WordPress 5.2 is not ended).
- Show it as a fact on the service and as a filter. Not as an issue with a score, at least at first.

## 4. Changes

| What | Files | Effort |
|---|---|---|
| Technology per service, not only per host; version from the CPE | `recon/view.py`, reuse `_from_cpe` of `recon/affected.py`, `tests/` | M (part of the service list) |
| Catalogue: script, our 150 entries, lookup | new `scripts/technologies.py`, `recon/technologies.yml`, `recon/technologies.json.gz`, `recon/technology.py`; `pyproject.toml` (package-data); licence notice | M, mostly writing |
| "Technologies" grouping with category, description, count | `recon/view.py` or the new service endpoint, `ui/views.js`, `ui/style.css` | M |
| 16 category icons | new `ui/tech.svg` or `ui/ui.js` | S |
| End-of-support list and match | new `recon/support.py`, `worker.py`, `admin.py`, `state.py`, `demo.py`, tests | M |
| Names with a colon | `recon/model.py:322`, plus a row in `tests/seed.py` and its line in `tests/SEED.md` | S |
| Optional: turn on BBOT's `favicon` module | `scan/presets/standard.yml`; one or more small requests per page, needs GitHub at scan start | S |
| Optional: about 60 logos | `ui/tech.svg`, licence notes | S-M |

## 5. Risks
- **Licence of the old copy.** The package says MIT, and that grant is public. But the project was GPL before April 2020, and I did not check whether every contributor agreed to the change. If the owner wants no doubt at all, use only our own entries. The code stays the same; more names land in "Other".
- **Old data.** Nothing after January 2023 is in the base. Our own file must cover new products.
- **Shodan's technologies have no port.** They belong to the whole address. Show them on the host, marked "from Shodan", never on one service.
- **Passive scans** find technologies only through Shodan, so the grouping is thin there.
- **Versions can be wrong.** A server can hide or change its version. Always say "seen as".
- **A new public list** makes `state.py:201` see changed inputs. Expect saved views to be computed again after each update; not tested.
