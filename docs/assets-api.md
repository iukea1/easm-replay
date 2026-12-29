# Assets over HTTP

Use a member's existing session on the configured HTTPS origin. The examples use
synthetic identifiers. Replace the origin, tenant and target with ones available
to your account. The login response lists memberships under `tenants` with
`id`, `name` and `role`. Use the target's `name` from the targets list.

```bash
set -eu
origin=https://inventory.example
jar=$(mktemp)
trap 'rm -f "$jar"' EXIT
read -rs -p 'Password: ' password
printf '%s' "$password" | jq -Rs '{email:"member@example.test",password:.}' |
  curl -fsS -c "$jar" --json @- "$origin/api/auth/login"
unset password
tenant="$origin/api/tenants/seed-demo"
curl -fsS -b "$jar" "$tenant/targets"
target="$tenant/targets/northwind-robotics"
curl -fsS -b "$jar" "$target/services/known?options=true"
```

Paths below are relative to `$target`. All reads require at least viewer.
Send JSON on writes, even with an empty object. A session that has expired
returns 401. Insufficient role returns 403. A tenant outside your memberships,
a missing target or a missing service returns 404. For rejected input check
the JSON `error` and `message` on 400 or 422. Use the configured origin for
requests with an Origin header. End the session after the examples with
`curl -fsS -b "$jar" --json '{}' "$origin/api/auth/logout"`.

## Inventory

`GET /services` returns `rows`, matching service count `total`, distinct
matching `hosts` count and latest scan time `scanned` (null before any scan).
A service is a host and port. The default page starts at `offset=0` with
`limit=50` (1–200). Advance offset by the number of rows received until
it reaches total or a page is empty. Results can change between requests.

```bash
curl -fsS -b "$jar" -G "$target/services" \
  --data-urlencode 'q=host:northwind -title:"Coming soon"' \
  -d 'port=80&port=443&web=yes&sort=name&way=up&limit=20&offset=0'
curl -fsS -b "$jar" "$target/services/groups?by=tech&web=yes&chosen=httpd"
curl -fsS -b "$jar" "$target/services.csv?web=yes&sort=name" -o services.csv
```

* Repeat a filter for alternatives, up to 500 values. Different filters
  must all match. An empty value selects missing values for text and list
  filters. Unknown filter names are refused.
* `q` accepts up to 50 words and 1,000 characters across repeated queries.
  Each query requires all its words. Use quotes for phrases and a leading
  minus for exclusions. Search keys include `host`, `domain`, `title`, `issuer`,
  `tag`, `cname`, `label` (also searches tags), `tech` (includes version),
  `port`, `status`, `ip`, `network`, `cert` and `cloud`. Aliases include
  `technology`, `net` and `certificate`.
* `sort` accepts `priority` (default descending), `first`, `last` (descending),
  `name`, `host`, `domain`, `ip`, `port`, `title`, `status` or `cert` (ascending).
  Override with `way=up` or `way=down`. Host and port break ties.
* `GET /services/known` lists populated groups and total before filtering.
  Add `options=true` for all supported filters, search keys, grouping keys,
  sort defaults, directions, page and group limits, and label IDs and names.
* `GET /services/groups?by=tech` takes the same filters. Each group has
  `value`, service `count` and highest `score`. Null means missing. Groups
  can overlap. Up to 500 come back by count. Repeat `chosen` to get canonical
  spellings without narrowing the results.
* `GET /services.csv` takes filters and sort and exports every matching
  service. Omit pagination. For hosts use `GET /export/assets.csv`.

| Filter | Values |
| --- | --- |
| host, port, domain, title, network, issuer, cloud, mine | Exact value, case insensitive. Use groups to discover values |
| tech, category, label, tag, cname | Member of a list. Use display names for label searches |
| ip, status | Address or CIDR for ip. Code, class such as 4xx, or none for status |
| priority | critical, high, medium, low, none |
| cert | ended, soon (within 30 days), later, self, plain, unread |
| sha256 | Exact certificate fingerprint |
| web, picture, new, gone | yes or no. Omitted gone selects present services |
| tracked | yes or none |
| first_since, seen_since, changed_since | Inclusive ISO date or timestamp, UTC by default |

## Service details, screenshots and history

`GET /services/{host}/{port}` returns the same row as the list. Encode the
host as one path segment, including IPv6 without brackets. Add `context=true`
for the host's asset (including ownership evidence, tags, cloud comparison
and discovery path), unresolved issues across the host, other ports, retirement
candidate, target seeds and kind under `context`. The asset can be null for
an old service. This option reads the full target state internally.

```bash
curl -fsS -b "$jar" "$target/services/www.northwind-robotics.example/443?context=true"
curl -fsS -b "$jar" "$target/services?picture=yes&limit=20" | jq '.rows[] | {host,port,src}'
curl -fsS -b "$jar" "$target/services/changes?gone=yes&gone=no&limit=20"
```

* The Screenshots tab uses `picture=yes` alongside the current filters.
  Fetch a nonempty `src` from the row or its `sites` with the same session
  at the same origin, e.g. `curl -fsS -b "$jar" "$origin$src" -o picture`.
  This returns JPEG or PNG. Send the ETag in If-None-Match to revalidate
  (304 when unchanged). Treat observed site URLs as data.
* Inspect `sites` for web responses and redirects, `ips`, `network`, `cname`
  for addressing, `issues` and `score` for port findings. `tech` contains
  service software, version, category and description where known.
  `host_tech` is software observed without a port.
* `tls.state` is read, none (plain HTTP), silent or unknown. Check `why`,
  `at`, any prior reading in `before`, and `protocols`. A read certificate
  can include validity dates, issuer, subject, names, omitted name count,
  self-signature and fingerprint. Pass `tls.sha256` to `GET /services?sha256=…`
  and exclude the original host and port to find other services sharing it.
* The History tab includes gone services by repeating `gone=yes&gone=no`.
  `GET /services/changes` accepts service filters, offset and limit. It
  returns `rows`, `total` changes and `scanned`, newest first. Filters apply
  to services. To group events use `at`, `host` and `port` across page boundaries.
  Each service also has `changes`, `seen`, `seen_why`, `first_seen` and `last_seen`.

## Hosts and decisions

`GET /assets` pages through the target's host records, including hosts with
no service. It returns `rows`, `total` and `scanned` with the same offset
and limit bounds. This reads the target state internally. The separate
tenant-wide `GET /api/tenants/{tenant}/assets` uses projection IDs and cursors.

Choose `section=all` (default), `review`, `portless`, `rejected`, `unseen`
(cloud inventory entries) or `retire` (retirement candidates with reasons).
Use `q` for words, quoted phrases and exclusions across the section text.
Host searches include names, IPs, tags, software and site titles. Host keys
such as `tag:` are stripped before text matching. Service filters apply
only to service routes.

```bash
curl -fsS -b "$jar" "$target/assets?section=review&limit=20"
curl -fsS -b "$jar" --json '{"name":"Web","filters":{"web":["yes"],"port":["80","443"]}}' "$target/preferences"
```

Viewers can save personal searches with arrays under `filters`, read them in
`GET /state` under `preferences.views`, or delete one by posting its name alone.

Analysts can use `POST /assets` on one or more hosts. The response maps
remaining hosts to their current ownership records. Changes are audited.
They require existing target permission and never expand scan permission.

```bash
curl -fsS -b "$jar" --json '{"hosts":["www.northwind-robotics.example"],"mine":"yes","add":["Web"]}' "$target/assets"
curl -fsS -b "$jar" --json '{"hosts":["www.northwind-robotics.example"],"hide":["public-site"]}' "$target/assets"
```

* `mine` accepts `yes`, `no` (excludes from future scans and reports) or an
  empty string to undo. Use `tags` to replace all tags or `add` and `drop`
  for changes. Tracking can add a host before any scan sees it.
* Automatic `labels` and `hidden_labels` carry `id`, `name` and `why`.
  Use IDs in `hide` or `show` for all ports of a host. `forget:true` clears
  tracking, tags and the ownership answer while preserving hidden labels.
  Send it separately.
* For responsibility rules use `POST /owners` with
  `{"what":"tag:Web","owner":"Web team"}`. An empty owner removes the rule.
  Admins can extend permission for a confirmed host with proof via `POST /additions` with `{"host":"shop.example"}`.

## Companies and coverage

Read `family`, `owners`, `cloud` and scan names from `GET /state`. Analysts
can post to `/companies` with `{"action":"enter","name":"Kite","domains":"kite.example"}`,
use `remove` with a name, `import` with a CSV string in `list`, or `look_up`
with a company from the worker's local data. Decide a domain via
`POST /domains` with `{"domain":"kite.example","ours":true}`.
Upload cloud inventory via `POST /cloud` with the export text in `export`.

Use `GET /coverage` or `GET /coverage?run=…` for a particular scan.
Analysts can set a reference with `POST /coverage` and
`{"text":"www.example.test\nshop.example.test"}` or clear it with `{"clear":true}`.
