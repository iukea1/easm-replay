"""Send what happened to each issue to Splunk or Elastic.

BBOT's own outputs are not used: they post every event as it is, secrets included. What was delivered is
remembered per destination, so nothing is lost while a server is down, and nothing is sent twice.
"""

import base64
import datetime as dt
import hashlib
import json
import logging

from psycopg.types.json import Jsonb

from .. import outbound
from . import KitError, model, register

log = logging.getLogger("easm.feeds")
BATCH = 500
FIELDS = (
    "id", "name", "severity", "status", "host", "port", "url", "place", "cves", "exploited", "owner", "module",
    "description", "first_seen", "last_seen",
)  # fmt: skip


def events(state, tenant):
    """What happened to each issue, oldest first. Routine sightings are left out."""
    target, found = state["target"]["name"], []
    for issue in state["issues"]:
        about = {key: issue[key] for key in FIELDS} | {"score": issue["score"]["value"]}
        for entry in issue["history"]:
            if entry["event"] in register.ROUTINE:
                continue
            # Two customers can have a target of the same name and send to the same server.
            key = "\n".join((tenant, target, issue["id"], entry["at"], entry["event"], entry["detail"]))
            row = {"time": entry["at"], "event": entry["event"], "detail": entry["detail"], "target": target}
            found.append(_masked({"event_id": hashlib.sha256(key.encode()).hexdigest()[:20], **row, "issue": about}))
    return sorted(found, key=lambda row: (row["time"], row["event_id"]))


def _masked(value):
    if isinstance(value, dict):
        return {key: _masked(v) for key, v in value.items()}
    if isinstance(value, list):
        return [_masked(v) for v in value]
    if not isinstance(value, str):
        return value
    # On one line, `mask` also finds what a control character or line break splits. Otherwise the lines stay.
    line = outbound.plain(value)
    return model.mask(value) if line == outbound.flat(value) else line


def lines(state, tenant):
    """One JSON object per line."""
    return "".join(json.dumps(row) + "\n" for row in events(state, tenant))


def send(state, tenant, found, record, post, emit, save=lambda record: None):
    """Deliver what each destination in `found` ({name: settings}) has not received yet.

    Returns (new record, whether everything arrived). `save` gets the record after each part, so that nothing is
    sent again if the rest fails. A failure is a warning, because the scan is complete; the next feed sends the rest.
    """
    rows, sent, complete = events(state, tenant), dict(record), True
    for name, settings in found.items():
        # Another address is another server, which starts from the beginning.
        key = f"{name}-{hashlib.sha256(settings['url'].encode()).hexdigest()[:12]}"
        known = set(sent.get(key, ()))
        waiting = [row for row in rows if row["event_id"] not in known]
        done = 0
        for start in range(0, len(waiting), BATCH):
            batch = waiting[start : start + BATCH]
            problem = _post(post, name, *{"splunk": _splunk, "elastic": _elastic}[name](settings, batch))
            if problem:
                emit(f"Warning: {name} did not accept the feed ({problem}). The next feed tries again.")
                complete = False
                break
            done += len(batch)
            known |= {row["event_id"] for row in batch}
            sent[key] = sorted(known & {row["event_id"] for row in rows})
            save(dict(sent))
        emit(f"Feed: {done} event{'s' if done != 1 else ''} sent to {name}")
    return sent, complete


def _splunk(settings, rows):
    envelope = {"source": settings.get("source") or "easm-replay", "sourcetype": "_json"}
    if settings.get("index"):
        envelope["index"] = settings["index"]
    body = "\n".join(json.dumps({"time": _seconds(row["time"]), **envelope, "event": row}) for row in rows)
    return settings["url"], body, {"Authorization": f"Splunk {settings['hectoken']}"}


def _elastic(settings, rows):
    # The same id again overwrites the same document.
    body = "".join(
        json.dumps({"index": {"_id": row["event_id"]}}) + "\n" + json.dumps({"@timestamp": row["time"], **row}) + "\n"
        for row in rows
    )
    login = base64.b64encode(f"{settings['username']}:{settings['password']}".encode()).decode()
    url = settings["url"].removesuffix("/_doc") + "/_bulk"
    return url, body, {"Authorization": f"Basic {login}", "Content-Type": "application/x-ndjson"}


def _seconds(text):
    return dt.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def _post(post, kind, url, body, headers):
    """None, or a short reason."""
    try:
        _, answer = post(kind, "POST", url, {"Content-Type": "application/json", **headers}, body.encode())
        reply = json.loads(answer or b"{}")
    except KitError as e:
        return str(e)
    except (ValueError, RecursionError):
        return "the answer can't be read"
    if isinstance(reply, dict) and (reply.get("errors") or reply.get("code")):
        return "it refused some events"  # Elastic says so with HTTP 200
    return None


def after_scan(conn, store, t, target, run, post=outbound.request, emit=log.info):
    """Bring the tenant's destinations up to date. The scan is complete, so a failure is only a warning.

    `conn` is the worker's own and scoped to the tenant. In autocommit, no transaction is open during a request.
    """
    from .. import integrations, state

    try:
        with conn.transaction():
            found = {name: settings for name in ("splunk", "elastic") if (settings := integrations.load(conn, t, name))}
            if not found:
                return
            now = state.state(conn, store, t, target)
            row = conn.execute(
                "SELECT body FROM target_records WHERE tenant=%s AND target=%s AND kind='feed'", (t, target)
            ).fetchone()
        if now["demo"]:
            return

        def save(record):
            conn.execute(
                "INSERT INTO target_records(tenant, target, kind, body) VALUES(%s,%s,'feed',%s) "
                "ON CONFLICT (tenant, target, kind) DO UPDATE "
                "SET body=EXCLUDED.body, version=target_records.version+1, updated_at=now()",
                (t, target, Jsonb(record)),
            )

        send(now, t, found, row[0] if row else {}, post, emit, save)
    except Exception as e:  # whatever it is, the scan was stored and the job is done
        emit(f"Warning: the feed failed ({type(e).__name__}). The scan is complete.")
