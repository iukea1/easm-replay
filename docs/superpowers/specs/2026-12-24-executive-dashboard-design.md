# Executive dashboard: design

Date: 24 December 2026. Mockup: [`../mockups/executive-dashboard.html`](../mockups/executive-dashboard.html), which runs on the demo data in `tests/fixtures/demo_state.json.gz`.

## Intent

A CIO, CISO or IT director opens one screen and knows where the company stands on the internet and what is theirs to decide. The app's Report tab serves the analyst: it has the exports and a working-level list. Nothing serves the person who reads it once a month or shows it to a board.

## How it should feel

- Oriented in five seconds: good day or bad day, before any number is read.
- Calm: red only where something is urgent, so it keeps its meaning.
- In control: the reader leaves with the one or two decisions that are theirs.
- Defensible: every number opens the evidence behind it.
- Told the truth: the page says what it could not see.
- Fair: proven fixes are credited next to the open work, with the owner's name.

## Goals

1. Answer eight questions, in this order, each as a sentence worked out from the data:
   1. Are we exposed right now?
   2. What needs a decision from me?
   3. Are we getting better or worse?
   4. What could hurt us most?
   5. What do we fix first, and who does it?
   6. Do we know everything we own?
   7. Where do the audit controls stand?
   8. How far can we trust this?
2. Roll up every target of the customer that the member may see. Suppliers are named as suppliers.
3. Every figure, row and mark opens its detail in place, with a link to the place in the app where the work is done.
4. Replay: drag to any past scan and the page shows that day.
5. Presenting: one question at a time, with the arrow keys, for a meeting.

## Non-goals

- A letter grade or a single score for the company.
- Money at risk and comparison with other companies. There is no data for either.
- New scanning or scoring. The page only reads what exists.
- Replacing the Report tab or the printable report. The page links to the printable one.

## Anti-goals

- Motion that carries no meaning, a globe, a wall of red.
- A good verdict that hides a failed scan.
- A claim of compliance.
- A figure from a handful of cases shown without the number of cases.

## Constraints

- The app's stack: plain ES modules, no build step, no new libraries. The look comes from `style.css` and the motion from `motion.js`.
- All motion is off under `prefers-reduced-motion`, and the page reads the same without it.
- Tenant isolation and roles as everywhere else. A viewer may read the page.
- All text that came from a scan is escaped or set as text.
- Works on a phone and in dark mode, like the other views.

## Approaches

| Approach | Trade-off |
|---|---|
| **A new Executive view in the app, across targets (picked)** | Live data, drill-down into the real issue, one place to sign in. Needs a roll-up across targets, which the app does not have yet. |
| A standalone HTML file like the printable report | Easy to mail. Its numbers are frozen and nothing can be opened. |
| Rework the Report tab | No new tab. Loses the exports' home and mixes two readers on one page. |

The owner picked the first on 24 December 2026.

## What was decided

- **Fix-time targets:** 7 days for critical (score 80 or more), 30 days for high (60 to 79). Problems past them are "past target". Not configurable in this version.
- **Order of the page:** verdict, then decisions, then evidence. The verdict carries its own caveat (age of the scans, failed checks, sources not asked), which leads to question 8.
- **What needs a decision** lists only things a manager settles: problems past target, problems without an owner, a supplier's open problems, sources and clouds that are not connected, systems that look unused, and an accepted risk or a scan permission that ends within 60 days. When none of the last two exist, one quiet line says so.
- **The headline trend is new against proven fixed per scan**, with the open count as a line above it. Beside it: the age of the oldest critical problem, the typical time to fix with the number of fixes it comes from, and how many problems are open again after a fix.
- **"Since you last looked":** each key figure is compared with the member's last visit and counts up from that value. The reader can pick another scan to compare with.
- **Motion with a meaning, three kinds:** the replay along the time line, attack paths that draw from the first problem to the ones it opens, and figures that count from the earlier value. Sections also rise once when first seen.
- **Audit controls** are shown as evidence, one mark per control, with the sentence that outside scans cover a small part of a framework and do not show compliance.
- **Owners:** open work per owner as bars, "Nobody yet" first and in the route colour. Pressing an owner filters the list.

## Left to the builder (my calls, open to correction)

- **Where the roll-up is worked out.** The mockup derives everything in the browser from the State of each target. In the app a small endpoint per tenant (for example `GET /api/t/{tenant}/executive`) that returns the trimmed fields of every target the member may see is likely better than fetching each full State. The builder decides after reading `api.py` and `view.py`.
- **History.** The mockup rebuilds a past day from each issue's `first_seen` and `fixed_at`, which is close but not what the register recorded (an accepted risk counts as accepted on every day). If `register.trend` or the scan history can give the exact numbers per scan, use those.
- **Where the last visit is kept.** Per member and tenant. Local storage is enough for a first version; say so in the docs if that is what ships.
- **Where the view lives in the address.** It spans targets, so it does not fit `#/customer/target/view`. Something like `#/customer/~executive`, beside `~settings`, with a tab or a link in the bar.
- **Presenting** may use the Fullscreen API when it is available.
- **The links from each detail** to Exposure, Assets, Changes, Settings and the issue card.
- Words follow the app: plain, short, no jargon. The mockup's sentences are a starting point.

## Also part of this work

- README: a section for the page with a recording, and the hype recording at the top updated to include it.
- Docs: `docs/feature-map.md` and whichever of setup, accounts and architecture mention the views or the API.
- Tests in the style of `tests/`, and an entry in `docs/TEST_RESULTS.md` for what was checked.

## Known gaps of the mockup

- It follows the host page's theme when shown inline, and is light-only on its own.
- Estate figures (question 6) and blind spots are today's, also while replaying.
- Its buttons only describe what the app would open.
