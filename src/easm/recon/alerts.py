"""One Slack message per scan, about the issues that are new or came back.

BBOT's own Slack output is not used: it posts every event as it is, secrets included.
"""

import json
import logging

from .. import outbound
from . import assets, model, score

log = logging.getLogger("easm.alerts")
MAX_LINES = 15
MIN_SEVERITY = "MEDIUM"


def news(register, scan_name, intel, not_ours=lambda host: False):
    """[(score, issue, came back?)] for unresolved issues that this scan brought, the worst first.

    `not_ours(host)`: did a person say that? Such issues stay on the page, but nobody needs a message about them.
    """
    at = next((row["at"] for row in register["scans"] if row["name"] == scan_name), None)
    found = []
    for issue in register["issues"].values():
        back = any(e["event"] == "returned" and e["at"] == at for e in issue["history"])
        loud = model.SEVERITIES.index(issue["severity"]) >= model.SEVERITIES.index(MIN_SEVERITY)
        fresh = issue["status"] == "open" and (back or issue["first_scan"] == scan_name)
        if loud and fresh and not not_ours(issue["host"]):
            found.append((score.rate(issue, intel)["value"], issue, back))
    return sorted(found, key=lambda row: (-row[0], row[1]["name"], row[1]["host"]))


def message(target, found):
    """The text for Slack. Names and hosts come from other people's servers, so none of it may act as markup."""
    lines = [f"*{len(found)} new or returned issue{'s' if len(found) != 1 else ''} for {_plain(target)}*"]
    for value, issue, back in found[:MAX_LINES]:
        lines.append(f"• {value}  {_plain(issue['name'])} ({_plain(issue['host'])}){', came back' if back else ''}")
    if len(found) > MAX_LINES:
        lines.append(f"and {len(found) - MAX_LINES} more")
    return "\n".join(lines)


def _plain(text):
    return outbound.plain(text)[:150].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def send(register, scan_name, intel, url, post, emit, not_ours=lambda host: False):
    """Post the news of one scan. A failure is a warning: the scan itself is complete."""
    found = news(register, scan_name, intel, not_ours)
    if not found:
        return
    body = json.dumps({"text": message(register["target"], found), "unfurl_links": False}).encode()
    try:
        post("slack", "POST", url, {"Content-Type": "application/json"}, body)
    except outbound.KitError as e:  # its text never has the address, which is a secret
        emit(f"Warning: the Slack message could not be delivered ({e}). The scan is complete.")


def after_scan(conn, store, t, target, run, post=outbound.request, emit=log.info):
    """Tell the tenant's Slack channel what this run brought. The scan is complete, so a failure is only a warning.

    `conn` is the worker's own and scoped to the tenant. In autocommit, no transaction is open during the request.
    """
    from .. import integrations, state

    try:
        with conn.transaction():
            settings = integrations.load(conn, t, "slack")
            if not settings:
                return
            ws = state.workspace(conn, store, t, target)
        if not ws.demo:
            not_ours = assets.not_ours(ws.scope.targets if ws.scope else (), ws.records.get("assets") or {})
            send(ws.register, run, ws.intel, settings["webhook_url"], post, emit, not_ours)
    except Exception as e:  # whatever it is, the scan was stored and the job is done
        emit(f"Warning: the Slack message failed ({type(e).__name__}). The scan is complete.")
