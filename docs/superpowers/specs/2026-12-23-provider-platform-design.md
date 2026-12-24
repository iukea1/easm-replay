# Provider platform: design

Status: approved on 2026-12-24. Phase 0 is built. Nothing of phases 1 to 5 is built yet.

## Why

The first customer is a security provider that watches many clients. The platform should find what each client exposes, track the risk, work out who owns what with few questions, and use the answers as starting points for the next scan.

Clients take part themselves. They sign in, use an API and work from Slack.

## Goals

- A provider adds a client, assigns a team and starts watching without help from the platform operator.
- An analyst works through many clients from one queue.
- A client can answer an ownership question in the browser, through the API or in Slack, with the same result and the same record.
- One client's data never reaches another client, and never reaches a provider that does not manage it.

## Not goals

- Reading full data of several clients in one database transaction.
- Starting `full` scans, changing a scan permission or managing members from Slack or with an API token.
- Reading Slack conversations.
- Billing, branded reports, moving a client to another provider, and deletion. They get their own design (phase 5).

## What would make this a failure

- Someone who left the provider can still reach a client, by any of the three ways in.
- A host name of client A shows up in client B's Slack channel.
- A provider's word is taken as a client's permission to scan.

## Approaches considered

| Approach | Trade-off |
|---|---|
| Memberships as they are today | Nothing to build, but staff are managed client by client and only the operator can create clients |
| The provider is the tenant and clients are targets | Quick, but roles cover the whole tenant, so clients with a login could see each other |
| **A provider layer above client tenants** | Chosen. Keeps today's isolation; the rules for access need careful changes |

Clients get logins, an API and Slack. That rules out the second approach.

## Shape

```mermaid
flowchart TB
    web["Browser"] --> door
    api["API token"] --> door
    slack["Slack app"] --> inbox["Verify and queue"] --> door
    door["One access check:<br/>who, which client, which role"] --> client
    subgraph client["One client = one tenant"]
        questions["Questions and answers"]
        assets["Assets, issues, evidence"]
    end
    client --> summary["Client summary:<br/>counts and scores only"]
    summary --> overview["Provider overview"]
    client --> outbox["Outbox"] --> notify["Slack, tickets"]
```

Browser, API and Slack are three doors to the same service functions. None of them has rules of its own.

## Providers and access

New tables:

| Table | Holds |
|---|---|
| `providers` | id, name |
| `provider_members` | provider, person, role: `admin` or `member` |
| `teams`, `team_members` | groups of a provider's people |
| `team_clients` | team, tenant, role in that client |
| `tenants.provider` | who manages the client. Empty for a customer without a provider |

A person's role in a client is the higher of their direct membership and what their teams give them. One database function works it out, and everything uses it: requests, `member_role()` for scans and schedules, Slack and tokens. It is read again for every request, as today, so removing someone from the provider ends all their client access at once.

Rules:

- A client has at most one managing provider. A team can only be given clients of its own provider.
- Teams can give up to `admin`. `owner` belongs to the client, so a client can always see and remove its provider. Until the client's owner has joined, the provider's admins can do the setup but no `full` scan can start.
- A client sees which provider staff can reach its data, and what they did, in its member list and audit log.
- Provider admins create clients through one narrow database function, because the web service cannot insert tenants.
- Provider staff need a second factor (an authenticator app, with recovery codes) before they reach any client. Clients can require it for their own people.

One new client role, `contact`, comes below `viewer`. A contact sees and answers the questions assigned to them, with the evidence for those assets, and nothing else.

## Ownership questions and answers

An answer today keeps the asset, the answer and the date; the person is only in the audit log. It becomes a record of its own.

- `ownership_questions`: tenant, target, the assets asked about, why we ask, who is asked, due date, state.
- `ownership_answers`: tenant, target, asset, yes or no, reason, person, side (`provider` or `client`), way (`browser`, `api`, `slack`), time. Rows are only added.

The answer that counts is the newest one from the client's side. If there is none, it is the newest one from the provider. A provider that disagrees with a client asks again; it cannot overrule.

To keep the noise down:

- Assets that share a reason, such as the same certificate or the same hosting account, become one question.
- Provider analysts see a question first. They answer it or pass it on to a client contact.
- A question is asked once. It comes back only when the evidence behind it changes, or when an answer gets old. The age is a setting per client and starts at 180 days (my choice, to be checked with real clients).

Answers feed scans as they do now. A yes inside the permission becomes a starting point. A no keeps the asset out of the next scan. A yes outside the permission leads to a proposal with a DNS record, and never to a scan by itself.

The two ownership records of today (`ownership_decisions` and the `assets` record) both move into `ownership_answers`. Tags stay where they are.

## API access

- Tokens belong to one client, or to a provider with a list of its clients. A provider token still names one client in every request.
- Permissions are chosen per token: read assets, read issues, answer questions, work on issues, start `passive` and `standard` scans.
- No token can manage members, tokens, permissions, proofs or integrations, or start a `full` scan.
- A token is shown once and stored as a hash, like an invitation. It must have an end date, at most a year away.
- An admin creates tokens and cannot give more than their own role allows. If that person leaves, the token ends after 7 days unless another admin takes it over.
- Tokens use the `Authorization` header. A request with one ignores cookies, so the browser's origin check does not apply to it. Limits count per token.
- The public API lives under `/api/v1` and is documented. The browser's own routes may change at any time.

## Slack

One Slack app, installed by many workspaces through Slack's OAuth flow. A workspace belongs to a client or to a provider. The bot token is encrypted like other integration secrets.

What it does:

- Posts urgent issues at once and the rest as a digest, to the channel an admin connected to that client.
- Asks ownership questions with buttons: *Ours*, *Not ours*, *Ask someone else*.
- Lets people assign an issue, accept it for a time with a reason, or ask for a recheck.
- Answers a command with a client's open issues and questions.

How it stays safe:

- **A person links their Slack account once**, by signing in to the platform through a link that works one time. Every click is then checked against that person's role now. Unlinked people get only the offer to link.
- **A channel belongs to one client.** An admin of that client connects it. Messages are built inside that client's tenant and can only go to its channels.
- **Channels shared with other companies** get counts and a link, without host names, unless an admin of the client allows more.
- **Every request is verified:** Slack's signature over the raw body, a time at most five minutes away, and each event handled once.
- **Slack wants an answer within three seconds** and otherwise sends the event again. So the web service only verifies, stores and confirms. The work happens afterwards.
- The app asks for permission to post and to offer commands. It never reads channel history.

Today's Slack webhook keeps working for those who only want messages.

## Provider overview

Today each request opens one tenant, and that stays. The overview reads `client_summaries`, one row per client: counts of issues by urgency, open questions, last good scan, blind spots, permission and proof dates. It has no host names and no findings.

A separate database role reads only that table, and only the rows of clients that the signed-in person can reach. Opening a row leads to that client's own pages.

## Scans at provider scale

- **Turns:** the queue goes by provider first, then by client. A customer without a provider counts as one of its own. Each provider has a limit of scans at a time.
- **Settings:** a provider's template holds schedule, rules and alert defaults. A client gets a copy with a link to its template, and may differ. The template never holds a permission.
- **API keys for BBOT:** per client as now, or a provider's own keys for its clients. Whether a source's terms allow that has to be checked for each source.
- **New processing versions:** results wait for an admin in each client today. Providers get one comparison across clients and can approve a chosen group. Clients with quarantined records or lost decisions are left out and shown.
- **Emergency stop:** for one client, for all clients of a provider, and for the platform.

## Build order

Each phase gets its own plan, tests and pull requests, and is useful alone.

| Phase | Builds | Done when |
|---|---|---|
| 0 | Ownership scoring, seed loop, accuracy, coverage tool (done) | Combined and tested |
| 1 | Providers, teams, one access check, second factor, creating clients | Every table and route is attacked from another client and another provider, and a removed person loses access everywhere |
| 2 | Questions, answers, the `contact` role, provider overview | One question reaches the right person, and the client's answer wins |
| 3 | API tokens and `/api/v1`, then the Slack app | The same answer through all three doors leaves the same record, and no message reaches another client's channel |
| 4 | Fair queue, templates, group approval, more workers | A load test with made-up clients of several providers shows fair turns |
| 5 | Billing, reports, export, moving and deleting a client | Own design |

API and Slack come after questions, because questions are most of what clients will do there.

## The first real scan

No public test host found so far clearly permits this tool:

- [Nmap's test host](https://nmap.org/book/man-examples.html) allows scanning with Nmap only.
- [Invicti's test sites](https://docs.invicti.com/ip/authorized-target-scanning-policy) are offered to try out Invicti's own product.
- `scanme.sh` appears in ProjectDiscovery's examples. No written permission was found.

So the first scan runs against a domain of our own, bought for this. It gives a clear permission, a real DNS proof, and a complete list of what should be found:

| Put there | Checks |
|---|---|
| 3 websites on our server, one of them a "staging" name | Plain discovery |
| A name pointing to a hosted service | The name is ours, the server is not |
| A second domain on the same certificate | Suggested, but not scanned |
| A name marked "not ours" after the first scan | Stays out of the second scan |
| A name without a working server | Not reported as a live system |

Nothing vulnerable is put online. A name that someone else could take over isn't either; the offline lab covers that case. Hosting providers have rules for scans too, so theirs are read first. The order is `passive`, then `standard`, never `full`.

## Open before launch

- BBOT's license (AGPL-3.0) for a hosted service: legal advice.
- The wording of the permission that a client gives through its provider: legal advice.
- Client sign-on through their own identity provider: probably asked for by larger clients, planned after phase 3.

## Left to the builder

Table details, names of routes, page layout and the text of Slack messages, as long as the rules above hold.
