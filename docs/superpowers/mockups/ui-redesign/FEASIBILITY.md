# The service inventory: can we build it?

> The design that followed: [2026-12-28-service-inventory-design.md](../../specs/2026-12-28-service-inventory-design.md). Step 1 below is built in a pull request of its own, which also gives the scanner httpx and tlsx, which read the server header.

Yes. No new scanner and no new BBOT module is needed for most of it. Judged against origin/main (f2fdf95) and BBOT 3.1.1, by
reading the code and running parts of it offline. No real scan was run, and nothing was measured on a database.

Today the Assets page has one row per **host**. The mockup has one row per **service** (host and port). Saved scans already
keep ports, sites and software with their port. The page then merges them per host (`recon/view.py:351-404`).

## Fact by fact

| Fact | Today | What it takes | Old scans too? |
|---|---|---|---|
| Host, port, IP, status, title, screenshot | Stored | Show it per service | Yes |
| Technology and version | Stored per port, merged on the page | Stop merging | Yes |
| First seen, last seen, what changed, gone services | In saved scans, shown per host or not at all | Work it out per service | Yes |
| Redirects, CNAME in order | In the scan output, not read | Read it; new pipeline version | Yes |
| Network and country | BBOT reports some, with gaps | A free offline table (IPtoASN, public domain, about 11 MB) | Yes, with today's owner |
| Certificate end, issuer, names | **Read in every active scan, then dropped** unless something is wrong | Save it. No extra requests | **No** |
| Automatic labels | Not there | 12 plain rules, each with its reason | Yes |
| Technology category and description | Not there | A bundled catalogue, about 130 KB | Yes |
| Server header | BBOT leaves it out of the file we keep | Small change in our scanner. No extra requests | No |
| Favicon | Not there | A check of our own, 1-2 more requests per website | No |
| Your own labels | Stored per host | Let the API add one label without replacing the others | - |
| Export, filter, sort, group, paging | The browser loads everything at once | New table and API, see below | - |

## Database

One new table, `services`: one row per target, host and port. It is a copy made for fast lists. The facts stay in the saved
scans, so it can be emptied and filled again, and replay keeps working. It gets the same tenant rules as `target_states`.

Why not send it all to the browser as now: 5,000 services are about 6 MB, 50,000 about 62 MB. A page of 50 rows is 62 KB.

## Steps

| Step | What | Size | Depends on |
|---|---|---|---|
| 1 | **Start saving certificate facts** (and the server header) with each scan | S-M | - |
| 2 | Table, list, filters, groups, sort, paging, CSV, from facts we have | M, several parts | - |
| 3 | The new Assets page | L | 2 |
| 4 | Labels, technology catalogue, category icons | M | 2 |
| 5 | History and gone services | M | 2 |
| 6 | Redirects, CNAME order, networks and certificates on the page, in **one** new pipeline version | M | 1, 2 |
| 7 | Favicons. End-of-support dates | M-L | 3 |
| 8 | Scan only chosen services | L | 2 |

Step 1 comes first because time counts: every scan until then loses its certificate facts for good.
Step 6 is one version on purpose: an admin must compare and promote a new version once per customer, and new scan results
wait until then.

## What the mockup shows, but the product cannot do yet

- **Scan again** for chosen services. A scan covers a whole target. Saved the usual way, a partial scan would make every other
  service look gone.
- **Leave out** works for a whole host and the names below it, not for one port. It also hides them from reports.
- **Labels for several services**: today's API replaces all labels of a host, so adding one would erase the rest.
- Passive scans visit no website. They have no status, title, picture or certificate.

## Found on the way

- **Every profile, passive too, asks bbot.io about customer IP addresses** (BBOT's `asn` module). The offline table can replace that.
- A patched server can still show its old software version, because versions of different scan profiles add up.
- A failed screenshot can become a broken picture.
- A site that a firewall blocks can look like "no website".

## Decisions for the owner

1. Catalogue: the last openly licensed Wappalyzer data (npm 6.10.54, marked MIT; it was GPL before 2020, and nobody here checked
   whether that change was clean), or only about 150 entries of our own.
2. Favicons: are 1-2 more requests per website fine?
3. "Production" is left out of the labels: we would have to guess it, and a wrong one makes people trust it.

## Details

[Web facts](feasibility/web.md), [network and certificates](feasibility/network.md), [storage, history and API](feasibility/storage.md),
[labels](feasibility/labels.md), [technology catalogue](feasibility/tech.md). Sizes there are estimates.
