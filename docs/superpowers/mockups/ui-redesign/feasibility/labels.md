# Automatic labels

**Answer: yes, possible now.** 12 labels, plain rules, no AI. They can run when the state is computed, from data that saved scans already hold, so old scans get them too. Two things need more: login forms, and login pages behind a redirect.

Line numbers are in the snapshot of origin/main (commit f2fdf95). "Read" = I read the code. "Ran" = I ran it. "Assumed" is marked.

## 1. What the product has today (read)

| Topic | Today | Where |
|---|---|---|
| Tags | Free text by people. Kept in the target's `assets` record: `{host: {mine, tags, at}}` | `recon/assets.py:21`, `:82-102` |
| Level | **Per host, not per service** | same |
| Limits | 40 letters a tag, 10 tags a host, 5000 hosts. Same word in other case counts once | `assets.py:36`, `:69-79` |
| Saving | `POST /targets/{target}/assets`, analysts and up, written to the journal | `api.py:91-95`, `:369-381` |
| Bulk edit | One call takes many hosts, but **replaces every host's tags with the same list**. `mark()` can add and drop, the API does not offer it | `assets.py:82`, `api.py:378` |
| Bulk in the UI | Only "Confirm all" and the form for adding assets. That form also replaces tags | `ui/views.js:43`, `:122-126` |
| Owners | Rule `tag:Berlin office` gives an owner. Exact host and pattern win first | `owners.py:15-22`, `:38-48` |
| Alerts | A watch of kind `tag` tells when a tagged host changes | `watches.py:37-43`, `:74-81` |
| Filters | Issues by asset tag; assets by search only | `ui/triage.js:36`, `ui/queue.js:28`, `ui/views.js:31` |
| Export | `tags` column | `exports.py:18`, `:97` |
| Past dates | Tags are rebuilt from the journal | `history.py:97-106` |

There are no automatic labels on assets. But the word lists and patterns exist, spread over four files:
- `score.py:33-35`, `:58-72`: admin, login and test words in host names. Adds points to an issue ("Test system exposed").
- `retire.py:19-23`: test words, and names whose front page is often empty.
- `visual.py:24-57`: login, parked, welcome and "blocked" titles.
- `common_rules.yml:71-77`: admin tools by software and title. `rules.py` turns hits into issues.

`kinds.py` and `kinds.yml` sort issues, not assets. They are no help here.

## 2. The labels

Order in the table = order on screen, the most urgent first. "Name" means whole words before the registered domain, and digits at the end are dropped ("dev2" is "dev").

| Label | Helps to decide | Signals | Example of the reason shown |
|---|---|---|---|
| Database | Close it now | Database ports (`score.py:20`). phpMyAdmin, Adminer, Elasticsearch. Name: db, database | Port 5432 is open, which databases use |
| Remote access | Second factor? Up to date? | Ports 22, 23, 1194, 3389, 5900, 5901, 5985, 5986. OpenVPN, GlobalProtect, Citrix. Name: vpn, rdp, bastion | Port 22 is open: SSH |
| Internal tool | Put it behind the VPN | Jenkins, Grafana, Gitea, phpMyAdmin and so on. Title "… admin sign in". Name: intranet, admin, ci, git. Ports 2375, 2376, 2379, 10250. Only office addresses (10.x) in DNS | It runs Jenkins |
| Test or old | Still needed? | Name: staging, dev, test, uat, demo, old, legacy, or a past year. Title: [STAGING], (old), do not use | The name contains "staging" |
| Sign-in | Second factor? Password guessing? | Title "Sign in", "Log in" (6 languages). Status 401, if it is no API. Keycloak, Okta. Findings `ntlm`, `oauth` | The page title is "Partner sign-in" |
| Payments | Card rules (PCI), top priority | WooCommerce, Magento, Shopify. Name: shop, pay, checkout, billing | It runs WooCommerce |
| API | Who may call it? | Name: api, graphql, webhook. Title "… API", Swagger UI. Finding `graphql_introspection` | The name contains "api" |
| Mail | Ask the mail team | Ports 25, 110, 143, 465, 587, 993, 995. Exchange, Roundcube. Name: mail, webmail, smtp | Port 25 is open: mail delivery |
| Files | Anything private in there? | Ports 21, 139, 445, 873, 2049. Title "Index of /", "File drop". Bucket findings. Name: cdn, static, files | It is a cloud storage bucket |
| Public site | Meant to be public, so lower worry | Main name of the domain, or www, blog, careers, docs, press, status. Not if it is also a test system or internal tool | The name contains "www" |
| Error page | Broken, or can go | Status 5xx. Status 4xx except 401, 407, 429 | It answers with an error (502) |
| Empty page | Can go | Web server welcome page or parking page (`visual.py:43-57`) | The page only says "Welcome to nginx!" |

How the signals combine:
1. Port, then page, then name. The first match gives the reason. For "Test or old" the name comes first, because it is clearest.
2. What is there beats the name: an empty page called "shop" is not "Payments".
3. Test and internal words count for every port of the host. Words about purpose count only for websites.
4. A 4xx is no error for an API, a file server, mail or a sign-in. Their front page is often empty.
5. A bot check ("Just a moment…") is no error. We did not see the page.

Left out, on purpose:
- **Production**: we would have to guess it from "no test word". A wrong "Production" makes people trust it.
- **Logging**: part of "Internal tool".
- **Internal** next to Internal Tool: same question, same action.
- **DNS, SSH, MQTT**: the port says it already. (SSH is a reason for "Remote access".)

### Which signals do we have?

| Signal | State |
|---|---|
| Name, port, title, status, addresses | Stored per scan (`model.py:62-64`, `:289-317`) |
| Software **per website** | Stored per scan with port and URL (`model.py:65`). **Lost in the state**, which merges it per host (`view.py:371-373`). Labels must read the snapshot, or telemetry:443 would "run Prometheus" |
| Findings (`ntlm`, `oauth`, buckets, GraphQL) | Stored, with host and port |
| Where a redirect leads | BBOT writes it in the URL event (`redirect_location`). It is in our saved raw events, but `model.read` drops it, and keeps only the shortest URL of a site (`model.py:302-317`). So "/" → 302 → "/login" gets no "Sign-in". One of the reference rows is just that. A replay can bring it back for old scans |
| Login form | BBOT looks for a user and a password field and tags the answer `login-page` (`excavate.py`, LoginPageExtractor). That tag sits on `HTTP_RESPONSE`, which BBOT leaves out of its output by default (`defaults.yml:389`). So we never see it. Needs a small change in the scan, and works for **new scans only** |

I read BBOT in the copy that a scan image unpacked. I did not confirm that it is exactly 3.1.1. That the whole path works in a real scan is assumed, not tried.

### False positive traps

| Trap | What the rules do |
|---|---|
| dev in "device", test in "latest", api in "rapid", git in "digital", shop in "workshop" | Whole words only |
| Glued words: "apitest", "shopdev" | Split only if both halves are known words and one is a test word |
| Company called "Test" or "Shop" | The registered domain never counts. Use the full list of endings (`scope.registrable`), not "last two parts" as `score.py:64` does |
| demo-request, test-results, internal-medicine, stage-door, dev-docs, shop-floor | A short list of word pairs that don't count |
| "qa" as questions and answers | Ignored if the title says questions, FAQ or Q&A |
| "How to sign in", "Sign-in sheet" | Help words cancel it |
| "We moved from Jenkins to …" | A product must start or end the title |
| Blog that runs MySQL | Not "Database" |
| API that answers 401 | "API", not "Sign-in" |

Two of these also exist in production today. `common_rules.yml:77` finds a product anywhere in a title, so such a news page would become an **issue**. `visual.py:44` takes "Welcome to nginx training" for a welcome page.

### Correcting a wrong label
- Click a label: it shows the reason and one button, **"Not right"**. The label goes away for this service and stays away after new scans. Undo in the toast and in the service's drawer, under "Hidden labels".
- A missing label: add a tag. People's tags are never changed by rules.
- Store hidden labels in the same record, by port and by fixed id: `{host: {mine, tags, at, wrong: {"443": ["sign-in"]}}}`. Use the id and not the shown name, so we can rename labels.
- Watch out: `mark()` builds each row new and would drop the extra field (`assets.py:99`).

### Labels and tags, told apart
- Two lists in the data: `labels: [{id, name, why}]` per service, `tags` per host.
- On screen: labels are plain text, with the reason on hover, focus and click. Tags are outlined with a remove button. Two filters: "Labels" and "Tags". Never by colour alone.
- Owner rules and alerts use **tags only** at first. A rule change must not move issues to another team or send alerts.
- Tags stay per host. Owner rules and alerts work on hosts. The screen should say "Tag applies to all ports of this host".

### Where the rules run
**When the state is computed**: in `view.build`, next to `_assets` (`view.py:208`). Everything needed is in the snapshot. The saved state has a mark of the code in its signature (`state.py:99-105`, `:209`), so a changed rule relabels everything by itself. No new scan, no migration, no replay. Labels are not stored, only people's corrections are.

At scan time would be worse: old scans get nothing, and each fix needs a new scan.

## 3. Changes

| # | Change | Files | Effort |
|---|---|---|---|
| 1 | Rules and word lists in one place, tests with the tricky names | new `recon/labels.py`, `labels.yml`; `tests/test_labels.py`; rows in `tests/seed.py`, `tests/SEED.md` | M |
| 2 | Label each service, from snapshots with software per port | `recon/view.py` (needs the per-service rows, other part of this study) | S after that |
| 3 | "Not right" and undo, also for past dates | `recon/assets.py`, `api.py`, `history.py`, tests | M |
| 4 | Bulk tags: offer `add` and `drop`, stop replacing | `api.py`, `history.py`, `ui/views.js` | S |
| 5 | Show, filter, group, export | `ui/views.js`, `ui/style.css`, `recon/exports.py` | M |
| 6 | Keep the redirect target and use it for "Sign-in" | `recon/model.py`, `pipeline.py` version, replay | M |
| 7 | Bring the login form out of BBOT | `scan/scanner.py` or an own BBOT module, `recon/model.py` | M, needs a trial scan |
| 8 | Later: `score.py` and `retire.py` share the word lists | both, tests | S, but moves scores |

First version: 1 to 5. Then 6, then 7.

## 4. Test results (ran)

Scripts: `feas/labels/rules.py`, `cases.py`, `try.py`, `run.py`.

**Tricky names, 147 made-up services.** Expected answers were written before each first run.

| Set | First run | After changes |
|---|---|---|
| First, 87 | 78 fully right | 86 |
| Second, 60, written after the first changes | **53 fully right (88%)**, 40 labels right, 6 wrong, 1 missed | 55 |

The 53 of 60 is the honest number. The others were tuned on the same names. I wrote both names and rules, so real names will do worse. Try it on a real scan before release.

Changed after set 1: "dev-blog" is a blog; "qa" with a Q&A title; "apitest"; product names in titles; "Welcome to nginx training"; "intranet" only at the end of a title. A login form signal was added for one case, which today's data cannot give. I also corrected one of my own answers: "remote-jobs" is a public site.
Changed after set 2: dropped the words rest, mysql, postgres, mongodb, redis and the title "… shop"; 404 on a sign-in name is no error.

Still wrong: "route2010" (taken for a year), "beta-carotene", the title "Domain expired? Here is what to do", "rest" for an API (dropped on purpose). Two more differ from my answer but are fine to show: a www page with "[OLD]" is only "Test or old", and a 403 with "Sign in required" is only "Sign-in".

**Demo, 46 services**: 39 have a label, 7 have none (portal:443, fleet:443, training:443, wiki.tinkerfox:443, mqtt:8883, ns1:53, ns2:53). I checked the list by eye and saw no wrong label. portal probably has a login, but only the form would show it. Most labels on one service: 3 (test-api).
Saved in `feas/labels.json`. Two services needed `demo_story.yml` to know which port runs which software. Only issues that are not fixed were used as signals. In the file, software names have nice capitals; the app has them in lower case.

## 5. Open questions
1. Names: "Test or old" and "Empty page" are plain, but not the reference's words. Is that fine?
2. Should "Not right" be per service (proposed), or for the whole host?
3. May customers write their own label rules later? `rules.py` can check such patterns safely.
4. Should an owner rule on a label ("Mail goes to the mail team") come later?
5. Titles are matched mostly in English. Which other languages matter?
