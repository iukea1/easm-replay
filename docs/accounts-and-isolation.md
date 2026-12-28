# Accounts and tenant isolation

A list of everything a company exposes is what an attacker would like to have. When one installation holds that list for many customers, a single forgotten filter in a query could hand one customer's weak spots to another.

Here the database itself refuses. If the application forgets to ask for the right customer, PostgreSQL returns nothing. This page explains how that works, who may do what, and [what it does not cover](#not-covered).

Each customer is a **tenant** with its own evidence, inventory, decisions and people. A person has one account and can belong to several tenants, with a different role in each.

## Decisions

| Decision | Why |
|---|---|
| PostgreSQL enforces isolation with row-level security; the application checks access as well | A forgotten `WHERE tenant=` returns nothing instead of another customer's data |
| Restricted database roles: `easm_app` for inventory, `easm_auth` for accounts, `easm_worker` for scans | A bug in the inventory code cannot reach password hashes or sessions, and the other way round |
| Accounts by invitation only; operators create tenants on the command line | A stranger must not be able to sign up and point the scanner at someone else |
| The tenant is part of every address (`/api/tenants/{tenant}/...`), never remembered in the session | Two browser tabs on two customers cannot get mixed up |
| Sessions are random tokens stored as hashes, not signed tokens | Signing out, removing a member and disabling an account work at once |
| Platform staff have no hidden access: to see a tenant they are added as members | The customer sees them in the member list and the audit log |

## Roles

Each role can do everything the one before it can.

| Role | Can |
|---|---|
| `viewer` | Read results, the executive view, inventory, projections and quarantine |
| `analyst` | Say what is yours and what is not, which narrows scans but never widens them. Work on issues, assets, companies, owners and tickets, recheck a fix, stop scans |
| `admin` | Targets, proofs, adding confirmed assets to a permission, `passive` and `standard` scans, schedules, rules, integrations, promote projections, read the audit log, invite, change and remove members up to `admin` |
| `owner` | The same for owners, and `full` scans. A tenant always keeps at least one owner |

### Who can change analyst work

- **Viewers** can compare scans, read issue history and export coverage, including the reference inventory. Saved filters, a pinned baseline and the point up to which someone has read the inbox are personal to that member on that target.
- **Analysts** can update shared checklists, assign issues or accept risk in batches, review changes, manage campaigns, replace or remove the reference inventory and manage shared inbox watches.
- **Admins** set critical and high priority fix deadlines across all targets of the customer. Only admins and owners can create or remove watches that also send to the customer’s Slack webhook. These require a real target.

See the [analyst guide](analyst.md) for what each action changes and what goes into exports.

## Database

`easm.tenant`, `easm.user` and `easm.invitation` are settings that last for one transaction. Policies compare each row with them. Always go through `easm.db`: `db.scope(pool, tenant=..., user=...)` in the service, `db.connect(dsn, tenant)` on the command line. Both refuse to run as a superuser or the owner of the tables, who are not bound by the policies.

One table is stricter. `visits` holds when each member last looked at the executive view. Its policy compares the person as well, so members can't see each other's visits. The row goes when the membership ends.

| Variable | Role | Used by |
|---|---|---|
| `DATABASE_URL` | `easm_app` | `easm`, collector, web service |
| `EASM_AUTH_DATABASE_URL` | `easm_auth` | web service |
| `EASM_WORKER_DATABASE_URL` | `easm_worker` | worker |
| `EASM_ADMIN_DATABASE_URL` | owner | `easm-admin` |

## Sessions and passwords

- Passwords have 12 to 256 characters and are stored with Argon2id.
- A session ends after 12 hours without use, or after 7 days. Changing the password ends all others.
- The cookie is `HttpOnly`, `SameSite=Lax`, and `Secure` with the `__Host-` prefix when `EASM_PUBLIC_URL` is https.
- Every request that changes something must be JSON and, if the browser sends an `Origin`, come from `EASM_PUBLIC_URL`.
- After 10 failed sign-ins for one email, or 50 from one address, within 15 minutes, further ones are refused until the window passes.
- An invitation is a one-time link that lasts 7 days. Someone who already has an account must be signed in with the invited email to accept it. When an admin is removed or demoted, the open invitations they could no longer send are withdrawn.

## API

The browser app uses this API. The table covers accounts and inventory; targets, issues, scans and integrations are the routes in `src/easm/api.py`.

All bodies and answers are JSON. Errors are `{"error": "<code>", "message": "<one sentence>"}`. A tenant you are not a member of answers 404, exactly like one that does not exist. Every request that changes something needs `Content-Type: application/json`, also without a body.

| Request | Role | Does |
|---|---|---|
| `GET /healthz` | – | Is the service up |
| `POST /api/auth/login` | – | `{email, password}` → `{user, tenants}` and the cookie |
| `POST /api/auth/logout` | – | End this session |
| `GET /api/auth/me` | signed in | `{user, tenants: [{id, name, role}]}` |
| `POST /api/auth/password` | signed in | `{current, new}`; ends all other sessions |
| `POST /api/auth/invitations/accept` | – | `{token}` when signed in, `{token, name, password}` to create the account → `{user, tenants}` |
| `GET /api/tenants/{t}` | viewer | `{id, name, role, active_projection}` |
| `GET /api/tenants/{t}/executive` | viewer | `{generated, controls, targets}`: a trimmed part of every target for the executive view. A target that is still being worked out has `waiting: true`; ask again |
| `POST /api/tenants/{t}/executive/visit` | viewer | `{since}`: when you looked at the executive view the last time, or null. Remembers this visit |
| `GET /api/tenants/{t}/members` | viewer | `{members: [{id, email, name, role, since}]}` |
| `PATCH /api/tenants/{t}/members/{user}` | admin | `{role}` |
| `DELETE /api/tenants/{t}/members/{user}` | admin, or yourself | Remove |
| `GET, POST /api/tenants/{t}/invitations` | admin | List the open ones; `{email, role}` → `{id, token, url, expires_at}`, shown once |
| `DELETE /api/tenants/{t}/invitations/{id}` | admin | Revoke |
| `GET /api/tenants/{t}/audit?before=&limit=` | admin | `{entries: [...], next}` newest first |
| `GET /api/tenants/{t}/projections` | viewer | `{projections: [{id, pipeline, status, watermark, checkpoint, error}]}` newest first |
| `GET /api/tenants/{t}/projections/{p}/compare` | viewer | Candidate and active counts |
| `GET /api/tenants/{t}/projections/{p}/quarantine?after=&limit=` | viewer | `{records: [{evidence_id, object_key, seq, reason}], next}` |
| `POST /api/tenants/{t}/projections/{p}/promote` | admin | `{allow_quarantine}` |
| `GET /api/tenants/{t}/assets?projection=&kind=&q=&after=&limit=` | viewer | `{projection, assets: [{id, kind, key, first_seen, last_seen, ownership}], next}`; the active projection by default |
| `GET /api/tenants/{t}/assets/{asset}?projection=` | viewer | One asset with `edges` and `decisions` |
| `POST /api/tenants/{t}/assets/{asset}/decision` | analyst | `{label, reason}` |

## One customer must not slow down the others

- Each person has at most 4 requests at work, each customer 6, and all sign-ins together 4. Others wait up to 10 seconds, then get 503 `busy`.
- A request normally has 10 seconds to arrive and at most 64 KiB. Signed-in uploads to a target’s `/cloud` or `/coverage` endpoint can take up to 60 seconds and carry up to 8 MiB of JSON. Each user can have one large upload in progress. A database query gets 20 seconds, and 5 to wait for a lock.
- Promoting a projection that is still being built is refused instead of waiting for it.
- These limits count per process. A proxy in front should add its own per address.

## Not covered

- The settings protect against mistakes in queries. Someone who can run arbitrary SQL as `easm_app` can set them too.
- The evidence store is shared; the application keeps each tenant below its own folder. For S3, add credentials limited to a prefix per tenant.
- No second factor, single sign-on, email delivery or API tokens yet. Put the service behind HTTPS before anyone else uses it.
- Email addresses are not verified. Whoever creates an invitation sees its link, so a tenant's admin can open an account in the name of someone who has none yet. That gives no access to other tenants, but the real person then can't create theirs. Remedy: `easm-admin user reset-password`. Sending the links by email will fix it.
- Projections, evidence and audit entries are numbered across all tenants, so gaps in the numbers hint at how busy the platform is.
- A change that was already on its way when someone lost their role can still complete within seconds.
- What a proof of domain control does not show is in [scanning.md](scanning.md).
