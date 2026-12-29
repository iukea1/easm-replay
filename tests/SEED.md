# What is in the seed, and why

[`seed.py`](seed.py) makes the customers that tests with `SEEDED = True` get a copy of. Each group of rows covers a case. [`test_seed_coverage.py`](test_seed_coverage.py) fails when a case has no row.

Everything is made up. Hosts end in `.example`, `.test` or `example.com`, and addresses come from the ranges for documentation. Slack, Jira, ServiceNow and AWS are the exception: the program accepts only their own host names, so a few invented names below those are in here as text. Nothing opens them.

## Customers

| Customer | What it is for |
|---|---|
| `seed-demo` | the made-up companies, as `easm-admin demo` creates them |
| `seed-customer`, `seed-neighbour` | equal to each other, to show that one never sees or changes the other |
| `seed-shapes` | every status, limit and odd record that those three lack |
| `seed-longest-xxx…` | the longest ID, and a customer who has no inventory yet |

Tests count the rows of the first three, so leave them as they are.

## Targets of `seed-shapes`

| Target | The case | Source |
|---|---|---|
| `everything` | may be scanned, up to `full`. Has all scans, decisions and records | schema, `targets.py` |
| `supplier` | is only watched; an operator approved it | `scope.KINDS`, `targets.unproven` |
| `archived` | its name can't be used again | `targets.archive` |
| `bare` | nobody gave permission, and it has no description | `state._targets` |
| `expired` | the permission is over; its proof is due for a check | `jobs.in_force`, `due_proofs()` |
| `stopped` | scans of this target are stopped | `targets.stopped_by` |
| `unproven` | proofs that were never checked, that failed once, and that lapsed | `targets.check_proof` |
| `closed` | outside its hours, on every day the template is used | `limits.py` |
| `damaged` | a permission that can't be read must not hide the other targets | `test_state.py`, `test_executive.py` |
| `x` | the shortest name, and rules that an older version accepted | schema, `state._ruleset` |

## Rows

| Rows | The case | Source |
|---|---|---|
| `users`, `memberships` | each role; an owner who is disabled and so doesn't count as the last one; someone who left; someone with two customers; an email of 254 letters; no name; a hash with older settings | schema, `accounts.py` |
| `sessions` | in use, idle for too long, expired | `accounts.session` |
| `login_attempts` | ten in a row lock an email; without an address, and with a /64 of IPv6; too old to count, old enough to delete | `accounts._attempt`, `_clean_up` |
| `invitations` | open, accepted, revoked, expired; each role; sent by the operator and by members | `accounts._invite`, `_revoke_from` |
| `visits` | the first one, and one after a while | `004_visits.sql`, `executive.visit` |
| `tenants` | a name that would control a terminal; a limit that was lowered below a permission | `test_admin.py`, `targets.current` |
| `scan_grants` | each intensity, every key of a permission and of its limits, an older version | `scope.SCOPE_KEYS`, `limits.KEYS` |
| `scan_proofs` | by DNS and by an operator; networks of IPv4 and IPv6; one domain that two customers prove | `targets.py` |
| `scan_stops` | one target, and everything | `targets.stopped_by` |
| `scan_jobs` | each status, kind and profile, and a profile that is gone; asked to end but still running; its worker is gone; never started; without a note about its intensity; of the operator and of someone who left | `jobs.py`, `claim_job()` |
| `schedules` | due and later; every 6 and every 2160 hours; a loud profile and one that is gone; without a permission | schema, `jobs.run_schedule` |
| Evidence without a run | the first release had no targets | `001.sql`, `runs.refresh` |
| `quarantine` | an unknown type, a NUL, half a surrogate pair, a name that is too long, a year that doesn't exist, half a line, a whole run | `replay.storable`, `test_replay_postgres.py` |
| `projections`, `replay_runs` | each status; the active one is of an older pipeline, so the next one waits for an admin; a replay that failed and one that was killed | `runs.refresh` |
| `assets` | names with an underscore and in punycode, IPv6 | b4185d6 |
| Scans that brought little | cut off, ended badly, without events, with files that were refused, not readable, with a packed log | `runs.py` |
| Checks of a fix | each result, and one that was stopped | `runs.RESULTS` |
| A check in the second in which a scan starts | the check counts as later. The worker avoids it now, but older rows have it | ad19ba2 |
| A source that did not answer | it is a blind spot | 4d176fe |
| Certificates | ended, ending in 12 days, good for 80 days, signed by itself, shared by two services, with more names than are kept, of a host that isn't ours, of an IPv6 address; one place that did not answer, one whose certificate could not be described, and scans that kept none | `model._certificates`, `services._certificates` |
| Screenshots | Only the secondary HTTP site on port 443 of `www.everything.example` has a picture. HTTPS remains the preferred site. | `recon.services.rows` |
| Aliases | in order, and in an order that nobody knows | `model._in_order` |
| What the tools after BBOT know | a name that dnsx got no answer for, a page that sends people to a login, its server, each kind of network, an old version of TLS | `scan/tools.py`, `model._add_tools` |
| Services that a later scan did not show | `removed.everything.example:443` is gone: BBOT and dnsx found no address for its name, and dnsx found one for `www`. `missed.everything.example:443` is not seen: its name is missing, which proves nothing. The table `services` has their rows as the program made them, beside those written by hand | `service_history._verdict` |
| What a scan left out, answers "not ours" | one that keeps a host below it, one that rejects a target listed in the permission | be18469 |
| Operations | Reference DNS list, campaign with one unavailable issue, daily coverage watch and both bounds of fix deadlines | `operations.py`, `watches.py` |
| Shared work | A checked step from an older playbook; a personal view of exposures, with one text per filter, and one of services, with lists | `register._step`, `api.preference` |
| `issue_decisions` | each action; accepted until later, until a day that is over, and before it got worse; closed while a scan ran; one that would be refused today; made first and stored last | `register.py`, `test_state.py` |
| Hidden labels | of an asset with an answer and tags, and of one that nobody tracks | `assets.mark` |
| `target_records` | each kind; tickets in each system and state, and one that is still being opened | schema, `integrations.ticket` |
| `integrations` | each kind. `seed-longest` has two ticket systems, which the table allows and `integrations.save` does not. Read them with `seed.KEY` as `EASM_SECRET_KEY` | schema, `integrations.py` |
| `ownership_decisions` | each label; a changed mind; an asset that is gone | schema, `inventory.OWNERSHIP` |
| `public_lists` | networks of three clouds, for each verdict about a host; one list is due for an update | `cloud._judge`, `worker._refresh` |
| `target_states` | up to date, and of an older version | `state._kept` |
| Software on a port that nothing else names | such a host has a service, though its asset names no port | `state._build` |
| `services` | each `tls_state`; one that a person confirmed and tagged; a technology with its type and the name the scan gave it; a label with its reason, and one that a person hid; a certificate that signed itself, one that has ended, and one that only an older scan read; aliases with and without an order; the lowest and highest port; an IPv6 host; a service that is gone, with a change that only one scan has shown; one that a scan could not see, on a host whose ownership is not judged now; one with every column empty that may be | `008_services.sql`, `service_history.py` |
| `audit_log` | each action, with and without a customer; tags added to and dropped from assets, labels hidden and shown | the calls of `audit`, `history.ownership_history` |

`NOT_SEEDED` in the test lists what is missing on purpose, with the reason.

## Adding one

1. Run `make test T=tests/test_seed_coverage.py`. It names the table, the column and the value.
2. Add a row to the function in `seed.py` that makes its neighbours. Take times from `at()` and IDs from `fixed()`, so that every run gives the same rows.
3. Add the case to a table here. If no constraint of the database lists it, add it to `BRANCHES` or `RECORDS` in the test as well.

Every row covers a case, so don't add any just to have more. If the program can't cope with a row, that is a bug to report, not a row to change.
