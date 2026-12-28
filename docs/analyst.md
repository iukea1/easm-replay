# Working through exposures

These tools use saved results within one customer and target. Opening history or comparing scans sends no requests to the scanned systems.

Your saved views, Time Machine bookmarks, pinned baseline and read position in the inbox are personal, even if you're a viewer. Analysts and higher roles can change shared work, including checklists, review labels, campaigns, reference inventories and inbox watches. Administrators also control customer deadlines and Slack watches.

## Review asset ownership

Open **Inbox** on a target to see unanswered ownership questions. Analysts and higher roles can open a host to see the evidence or choose **Review in Assets**, which opens **Hosts to confirm** with the same hosts, also those without an open port. Marking notifications read leaves these questions open.

For an owned target, a score of 70 out of 100 or higher verifies the asset automatically. Lower scores need a decision. The score summarizes evidence about the name and the server. It is not a measured probability. Supplier targets have separate permissions and do not enter this queue.

- **Yes, ours** saves the answer for this target. Scan permissions still apply.
- **Not ours** excludes the host from future scans and removes its findings from reports, including comparisons of saved scans. A scan already running may finish.
- **Confirm all** in **Hosts to confirm** answers for all of them. It is only there if none of them runs on a vendor's server or is off limits.
- **Assets → Not yours → Undo** restores the saved evidence to reports and lets the system assess the host again.

## Find a service in Assets

**Assets → Inventory** has one row for each service, which is a host and a port. Search, filter and group the rows, and save what you use often under **Views**. **Add filter → Tracked by you** finds what somebody added, tagged or answered for.

**Certificate** counts the days from today, and says when a scan read it if that was more than a week ago. **Certificate ends soon** finds those with 30 days or less. "Not encrypted" means that the last scan that looked saw only plain http. "Not read" means that nobody knows. It never means that all is well. Open the row for the reason: the last scan that looked got no certificate, no scan has looked, the check failed, or no encrypted website was seen. If the last scan that looked got none but an older one did, the older reading stands there with its date.

Open a row to see its picture, all websites on the port, where they send visitors, the certificate with its names and the other services that show the same one, the names the host is an alias of, software, open issues, the evidence of ownership, tags, how the host was found and its other ports. An issue that belongs to the host and not to a port is listed apart. A tag or an answer is for the whole host. "No website seen" and "Not known" mean that no scan saw any. They don't mean that there is none.

**Labels** such as *Sign-in*, *Database* or *Test or old* come from plain rules about the name, the port, the page and the software. Point at one or press it to read why it is there. Analysts and higher roles can press **Not right**, which hides the label for all ports of the host, also after later scans. **Undo** beside it brings it back, and so does the drawer of the service. Tags are your own and have an outline. Rules for owners and alerts go by tags only, never by labels.

Each technology in the drawer says which type it has and what it does, if we know it. **Login pages** filters by the label *Sign-in*. Under **More** you can group by technology type.

**Any time** narrows the list to services first seen, changed or last seen in the last 7, 30 or 90 days.

**Screenshots** shows the pictures of the services that fit the search and filters of the inventory.

Below the list are the hosts that have no row in it or need a look as a whole. The search box looks in these too, the filters don't:

- **Hosts to confirm** are those the scans can't show to be yours.
- **Names without a port** have no open port or website that a scan has seen. An asset you just added is here until a scan finds a service on it.
- **Not yours** holds the hosts somebody rejected, with **Undo**.
- **Only in your cloud** are entries of your cloud accounts that no scan has seen.
- **Could be shut down** are hosts that look unused, each with the reason.

### What is gone, and what changed

- **Gone** means that a later scan of the same profile looked for the service with everything that had found it before, and didn't see it, or that its name has no address any more. For that, BBOT and dnsx both have to say so, and dnsx has to get answers for other names. The service stays gone until a scan sees it again, and its drawer says which kind of scan noticed, how and when. The list leaves these out. A line above it says how many there are, on how many hosts, and how many of them have open issues. **Show them** lists them. **Export** then saves them, and its column `seen` says here, not seen or gone. An issue there stays open until something proves it fixed.
- **Not seen** means that the newest scan couldn't tell, for example because a module failed, or because DNS gave no answer. The row stays in the list with the reason.

**Assets → History** lists what changed on the services, the newest first, also on those that are gone: whether they went or came back, status, page title, addresses, software and certificate. It goes by the search and filters of the inventory. A service shows its own changes in its drawer. Only scans of the same profile are compared, and the last 20 changes of each service are kept. A change of software counts once the next scan of the same profile that can tell shows it too. **Seen once** marks one where that has not happened, and **Changed in 7 days** doesn't count it. Scans of other profiles don't confirm it.

## Make a personal queue

1. Open **Exposure → Fix first → Filters**. Pick a status and combine search, owner, severity, asset tag, age and fix deadline.
2. Choose **Table** for a shorter row or **Cards** for the usual layout. **Same fix** groups issues with identical playbook titles and steps. Each issue keeps its own evidence and status.
3. Enter a name and press **Apply filters** to save the view. Leave the name empty for a temporary filter. Open **Filters** again to apply or remove a saved view. An existing name updates that view. Each member can save 30 views per target.
4. Use **Previous** and **Next** to move through pages of 50. Links to issues and the j and k keys can cross pages. If you open an issue outside your current filters, closing it brings you back.

For a weekly review, set **Show** to **Open**, **Owner** to **Unassigned** and **Fix deadline** to **Due within 7 days**. Save the view as *Needs an owner*. Run a separate pass with **Overdue** for work that has already missed its deadline.

**Open** includes issues that disappeared without evidence of a fix. Their clocks keep running. Age starts again when a fixed issue returns. The Executive view and Fix first use the same deadlines, based on the priority score. By default, scores of 80 and above get 7 days and scores of 60 to 79 get 30 days. Lower scores have no deadline.

Analysts can press **Select**, tick open issues and choose **Assign** or **Accept risk**. Selection applies to one page. Review the list before submitting. Risk acceptance requires a reason and an end date. If one issue is missing or no longer open, the whole batch is refused. Each decision appears in the audit log.

## Work together on a fix

A checklist belongs to one exposure. Everyone with access can read it. Analysts and higher roles can change it. Refresh to see another person's latest edits. Each change records the actor and time. An old tick only applies to the same instruction at the same position. If a fixed issue returns, its checklist starts empty. Ticks from older versions were local to a browser tab and are not imported.

Checking every step leaves the exposure open. Use **Check if fixed** where available, or wait for a scan that can verify the fix. **View history** reconstructs the issue from retained scans, decisions, ticket activity and checks. It includes the source scan for observations and explains changes in priority using today's scoring rules and intelligence. Those calculations cannot tell you the exact score displayed on an earlier day.

**Download proof of fix** produces a text file with the issue, dates, evidence and history. It appears only when the latest status is proven fixed. A manual closure alone does not qualify. The file can include internal notes, hostnames and member email addresses. Review it before sharing.

## Compare two scans

Under **Changes**, choose the later scan in **To**, then the earlier scan in **From**. Both must be finished scans of this target with the same profile. A check of one fix cannot stand in for a full inventory. **Week** and **30 days** pick the most recent eligible scan on or before the start of that period. Check the displayed dates, especially for infrequent scans. The summary counts differences between the two endpoints. It omits changes that came and went in between.

**Pin baseline** saves the earlier scan for you. Returning to Changes pairs it with the latest comparable scan. **Unpin baseline** clears that choice.

- **Appeared** means the later scan saw something the earlier one did not.
- **Proven fixed** means the later scan repeated the relevant checks, reached the place and found the issue gone. An even later scan may have found it again.
- **No longer seen** includes hosts and ports as well as findings without enough evidence for a fix. Check the coverage warnings.
- **Changed properties** compares recorded addresses and HTTP status codes. **Page changes** shows visual differences when available.

Filter by importance or review status. Analysts can label a change **Expected**, **Reviewed** or **Investigate**. Choose **Unreviewed** to clear it. These labels are shared for this pair of scans and do not close issues or accept risk. **Export comparison (JSON)** includes all matching rows, including those still behind **Show more**, plus dates, scan profile, coverage and counts.

## Coordinate a campaign

1. Select issues in **Fix first** and choose **Campaign**, or go to **Campaigns → New campaign**. Search by host, owner or remediation to add issues beyond the current queue page. Choose 1 to 500 issues from this target.
2. Enter a name, an owner and a deadline. The individual issues keep their assignees. Add up to 30 milestones dated on or before the deadline, then choose **Save campaign**. A target can have up to 100 campaigns.
3. Expand **Issues, checklists and tickets** to see progress and open an issue or its linked ticket. Tick milestones as you reach them. Editing a milestone's name or date resets its tick.

Only a verified fix contributes to completion. Risk acceptance, hand closure, completing a milestone and losing sight of an issue all leave it unfinished. A return reduces the count and reopens a completed campaign. Refresh before retrying if another analyst edited the same campaign. Removing a campaign discards its milestones but leaves the issues, tickets and evidence intact.

Administrators can use **Campaigns → Edit deadlines** to set the critical and high priority time limits for every target of this customer. Enter 1 to 3,650 days with the shorter or equal period for critical issues. Historical views use the current policy. Campaign due dates stay independent.

## Measure coverage

Under **Coverage → Import inventory**, paste or upload an independent DNS, cloud or CMDB list. Use one host or address per line, the [JSON Lines format used by the coverage command](first-real-scan.md#1-write-down-what-you-own), or a CSV like this one.

```csv
host,answer,source
shop.example.test,yes,CMDB
192.0.2.1,yes,cloud export
retired.example.test,no,DNS review
```

CSV requires only the host column. An omitted answer column means yes. Use `yes` for expected assets and `no` for assets known to belong to someone else. Duplicate hosts combine their sources. Conflicting answers reject the whole replacement. This shared reference list never grants permission or starts a scan. **Replace list** replaces the whole inventory for the target. **Remove list** keeps all scan evidence.

The comparison uses the latest finished scan of each profile or one scan you select. Accounted for means independently discovered plus supplied to the scan, divided by all expected entries. The denominator includes expected assets outside permission. A dash means there are no expected entries. Review the missing names, unexpected results, failed sources and skipped checks before relying on that fraction. **Current inventory** always shows today's ownership and 30-day freshness, even when comparing an older scan. The JSON export includes the reference list.

## Follow changes

Open **Inbox → New watch**. Each target can have up to 30 shared watches. Choose a condition, frequency and destination.

| Watch | What triggers a match |
| --- | --- |
| Critical exposures or critical issues that return | An unresolved issue scores at least 80. The return watch also requires the issue to have reappeared after closure. |
| Open work by owner or changes to tagged assets | The owner or asset tag matches the name you enter, ignoring case. Tag watches track changes after the initial baseline. |
| Accepted risks expiring within 7 days | An active acceptance ends within the next week. |
| Past fix deadline | An unresolved issue has passed the customer's priority deadline. Campaign and milestone dates are separate. |
| Product on the known exploited list | A product name matches the downloaded CISA catalog. Check whether the affected version is present on the target. |
| Coverage gaps | The last finished scan is missing or over 30 days old, the latest attempt failed or stopped, or the results show failed sources, skipped checks or blind spots. Use **Coverage** separately to find missing reference assets. |

- **When a match appears** includes existing matches at creation. Tag watches start with a baseline and report later changes in addresses, ports, technologies, sites or issue counts and top scores. Removing a tag also counts.
- **Daily** and **weekly** digests start one or seven days after creation. They summarize current matches, except for tag and product watches which collect changes over the period. Empty digests are skipped.
- The worker checks saved results roughly every five minutes. Changes that come and go between checks can be missed. Press **Refresh** to fetch the latest results. The inbox retains the latest 200 notifications with up to 30 matches each. **Mark all read** affects only you.
- For real targets, administrators can configure a Slack webhook in **Settings → Integrations**, then select **Inbox and customer Slack** when creating a watch. Messages include target names and example matches. Delivery retries on later worker turns and can repeat if the service accepts a message but its acknowledgement is lost. Removing a watch stops it for everyone and cancels queued deliveries. Existing scan alerts are independent.

## Upgrading

Rebuild the application images and start the updated services as described in [Setup](setup.md). Migration 006 extends the allowed values for issue decisions and target records. Migration 007 adds customer deadlines and records for campaigns, inventories and watches. Existing evidence and decisions stay in place.

## Explore a target in Time Machine

Choose a recorded UTC day from the menu, click an activity bar or drag the slider. **Play** advances through recorded days and stops at the latest one. Starting playback at the end begins again at the first day. The bars count scans, checks and decisions. The change summary compares the selected day with the last day you viewed. Name a day and press **Bookmark** to save it for yourself. Use **Bookmarks** to jump back to a saved day. Choose **Rename** after editing the name or **Remove bookmark** to clear it. You can keep one label per day and up to 100 per target.

Inventory combines the most recent finished scan of each profile available by the end of that day with tracked assets. A missing host may simply be outside the latest scan's coverage. Issues follow the recorded scans, checks and decisions, including findings from rules since removed. Search filters the lists while totals continue to describe the whole target.

- **What we knew then** uses recorded assignments, ownership changes and catalog entries dated by the selected day. An older ownership decision without an audit entry may be unknown.
- **What we know now** applies current ownership and intelligence to the same historical evidence. Later scans do not overwrite earlier observations.

Both modes use the active replay and today's scoring code. The earlier view omits historical EPSS values because they are overwritten. Catalog dates approximate when information became public. Neither mode reproduces an archived screen.

## Measure fix durability

**Fix durability** follows each verified fix until the same issue is observed again. A later verified fix starts another period. Manual closure, an unreachable system and an inconclusive check supply no proof. Average days to return uses observed returns only.

For each of 30, 60 and 90 days, divide held fixes by held plus returned fixes. A period younger than the threshold is shown separately. A mature fix counts as returned if seen again on or before the threshold. It counts as held if a clean observation reached or passed the threshold before any return. Everything else lacks follow-up. For example, a return on day 45 with no intervening checks leaves day 30 uncertain and counts as a return at day 60 once that period matures.

A dash means no periods qualify for the percentage. Expand **How we count a lasting fix** to check the calculation.

The issue list puts frequent returns first. Select a linked issue name to open its current details. Patterns combine issues with the same name across locations or teams, using the assignment or ownership rule recorded at each verification. A sustained issue has at least 90 days between its latest fix and a clean observation with no later observed return. Several sustained fixes suggest a broader improvement but cannot establish a shared cause or continuous coverage between scans.
