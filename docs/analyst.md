# Working through exposures

These tools use saved results within one customer and target. Opening history or comparing scans sends no requests to the scanned systems.

## Make a personal queue

1. Open **Exposure → Fix first → Filters**. Pick a status and combine search, owner, severity, asset tag, age and fix deadline.
2. Choose **Table** for a shorter row or **Cards** for the usual layout. **Same fix** groups issues with identical playbook titles and steps. Each issue keeps its own evidence and status.
3. Enter a name and press **Apply filters** to save the view. Leave the name empty for a temporary filter. Open **Filters** again to apply or remove a saved view. An existing name updates that view. Each member can save 30 views per target.
4. Use **Previous** and **Next** to move through pages of 50. Links to issues and the j and k keys can cross pages. If you open an issue outside your current filters, closing it brings you back.

Age starts again when a fixed issue returns. The Executive view and Fix first use the same deadlines. Scores of 80 and above get 7 days, scores of 60 to 79 get 30 days. Lower scores have no deadline.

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

## Upgrading

Rebuild the application images and start the updated services as described in [Setup](setup.md). Migration 006 extends the allowed values for issue decisions and target records. All existing evidence and decisions stay in place.
