"""Open a ticket for an issue in Jira, ServiceNow or GitHub, and tell it when the issue is fixed.

A ticket is only opened when a person asks for it. Its text passes `outbound.plain`, and nothing from a scan can act
as markup. Settings and the record of what was opened are arguments: integrations.ticket keeps them.
"""

import base64
import datetime as dt
import json
import re
from urllib.parse import quote

from ..outbound import Failed, plain
from . import KitError

NAMES = {"jira": "Jira", "servicenow": "ServiceNow", "github": "GitHub"}
DEMO = {"system": "demo"}


def ready(settings):
    """The name of the ticket system, or None when it isn't set up."""
    return {**NAMES, "demo": "Demo"}.get((settings or {}).get("system"))


def _status(issue):
    return issue["status"] if issue["status"] in ("fixed", "accepted") else "open"


def about(ticket, issue):
    """What the page shows about a ticket."""
    if not ticket or "key" not in ticket:  # one that is being opened has none yet
        return None
    behind = ticket["told"] != _status(issue)
    return {"key": ticket["key"], "url": ticket["url"], "system": NAMES.get(ticket["system"], ""), "behind": behind}


# The text


def _plain(text, limit=2000):
    return plain(text)[:limit]


def _label(text):
    """A label can hold the name of a host, and unlike values it doesn't stand in a code span."""
    return re.sub(r"[^\w .:/(),'-]", "-", _plain(text, 100))


def _step(name, value):
    """One step of the way. The label comes from the scan too, so the two may only be a secret together."""
    label, value = _label(name), _plain(value, 300)
    return label, value if _plain(f"{label}: {value}") == f"{label}: {value}".strip() else "…"


def _title(issue):
    return _plain(f"{issue['playbook']['title']} on {issue['host'] or issue['place']}", 200)


def _body(issue, target):
    """[(heading, [(our words, text from the scan)], as steps?)]"""
    guide, score = issue["playbook"], issue["score"]
    facts = [
        ("Where", issue["place"]),
        ("Priority", f"{score['value']} of 100"),
        ("CVE", ", ".join(issue["cves"][:10])),
        ("First seen", issue["first_seen"][:10]),
        ("Owner", issue["owner"]),
        ("Found as", issue["name"]),
    ]
    way = [(step["label"], step["value"]) for step in issue["path"] if step.get("label")]
    return [
        (_plain(guide["risk"]), [(name, _plain(value, 500)) for name, value in facts if value], False),
        ("How to close it", [(_plain(step), "") for step in guide["steps"]], True),
        ("How it was found", [_step(name, value) for name, value in way[-8:]], False),
        (f"From easm-replay, {target}, issue {issue['id']}. Mark it as done there with a new check.", [], False),
    ]


def _text(parts):
    """Plain text, for ServiceNow."""
    lines = []
    for heading, rows, steps in parts:
        lines += [heading]
        lines += [f"{n}. {name}" if steps else f"- {name}: {value}" for n, (name, value) in enumerate(rows, 1)]
        lines += [""]
    return _inert("\n".join(lines).strip())


def _inert(text):
    """ServiceNow shows what stands between [code] and [/code] as HTML."""
    return re.sub(r"\[(?=\s*/?\s*code)", "(", text, flags=re.I)


def _code(value):
    """Inside a code span, GitHub follows no link, loads no picture and notifies nobody."""
    return f"`{value.replace('`', chr(39))}`" if value.strip() else ""


def _markdown(parts):
    lines = []
    for heading, rows, steps in parts:
        lines += [f"## {heading}" if steps else heading, ""]
        lines += [f"- [ ] {name}" if steps else f"- {name}: {_code(value)}" for name, value in rows]
        lines += [""] if rows else []
    return "\n".join(lines).strip() + "\n"


def _words(text):
    return {"type": "paragraph", "content": [{"type": "text", "text": text}]}


def _document(parts):
    """Atlassian's document format. Its text nodes are never read as markup."""
    content = []
    for heading, rows, steps in parts:
        content.append(_words(heading))
        if rows:
            texts = [name if steps else f"{name}: {value}" for name, value in rows]
            items = [{"type": "listItem", "content": [_words(text)]} for text in texts]
            content.append({"type": "orderedList" if steps else "bulletList", "content": items})
    return {"type": "doc", "version": 1, "content": content}


def _news(issue):
    """One sentence about what changed."""
    status = _status(issue)
    events = {"fixed": ("fixed",), "accepted": ("accepted",), "open": ("returned", "reopened")}[status]
    last = next((e for e in reversed(issue["history"]) if e["event"] in events), None)
    word = {"fixed": "Fixed", "accepted": "Risk accepted", "open": "Open again"}[status]
    return _plain(f"{word} on {last['at'][:10]}. {last['detail']}" if last else word, 500)


# Talking to the server


def _ask(server, method, url, body=None):
    """The JSON answer, or Failed with what to do about it."""
    headers = {"Accept": "application/json", "Content-Type": "application/json", "Authorization": server.login}
    data = json.dumps(body).encode() if body is not None else None
    hints = {401: "check the login", 403: "the login may not do this", 404: "check the project or address"}
    try:
        status, answer = server.send(server.kind, method, url, headers, data)
    except Failed as e:
        text = str(e)
        if e.status in hints:
            text += f", {hints[e.status]}"
        elif e.sent and not e.status:
            text += ". Look there before you try again, the ticket may exist"
        raise Failed(text, e.status, e.sent) from None
    try:
        found = json.loads(answer or b"{}")
    except (ValueError, RecursionError):
        found = None
    if not isinstance(found, dict):
        text = "the answer can't be read. Look there before you try again, the ticket may exist"
        raise Failed(text, status, True)
    return found


def _basic(user, password):
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


class Jira:
    kind = "jira"

    def __init__(self, s, send):
        self.send, self.s, self.login = send, s, _basic(s["email"], s["token"])
        self.api = f"{s['url']}/rest/api/3/issue"

    def create(self, issue, target):
        fields = {
            "project": {"key": self.s["project"]},
            "issuetype": {"name": self.s.get("type") or "Task"},
            "summary": _title(issue),
            "description": _document(_body(issue, target)),
            "labels": ["easm-replay"],
        }
        key = str(_ask(self, "POST", self.api, {"fields": fields}).get("key") or "")
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*-\d+", key):
            raise Failed("the answer names no ticket")
        return key, key, f"{self.s['url']}/browse/{key}"

    def tell(self, key, text, status):
        _ask(self, "POST", f"{self.api}/{quote(key)}/comment", {"body": _document([(text, [], False)])})


class ServiceNow:
    kind = "servicenow"

    def __init__(self, s, send):
        self.send, self.s, self.login = send, s, _basic(s["username"], s["password"])
        self.api = f"{s['url']}/api/now/table/incident"

    def create(self, issue, target):
        score = issue["score"]["value"]
        level = "1" if score >= 80 else "2" if score >= 60 else "3"
        fields = {"short_description": _title(issue), "description": _text(_body(issue, target))}
        fields |= {"urgency": level, "impact": level}
        if self.s.get("group"):
            fields["assignment_group"] = self.s["group"]
        made = _ask(self, "POST", f"{self.api}?sysparm_fields=number,sys_id", fields).get("result")
        made = made if isinstance(made, dict) else {}
        number, key = str(made.get("number") or ""), str(made.get("sys_id") or "")
        if not re.fullmatch(r"\w{1,40}", number, re.A) or not re.fullmatch(r"[0-9a-f]{32}", key):
            raise Failed("the answer names no ticket")
        return number, key, f"{self.s['url']}/nav_to.do?uri=incident.do?sys_id={key}"

    def tell(self, key, text, status):
        _ask(self, "PATCH", f"{self.api}/{quote(key)}?sysparm_fields=number", {"work_notes": _inert(text)})


class GitHub:
    kind = "github"

    def __init__(self, s, send):
        self.send, self.s, self.login = send, s, f"Bearer {s['token']}"
        self.api = f"https://api.github.com/repos/{s['repository']}"
        self.private = False

    def _check(self):
        """Tickets describe open weaknesses, so a public repository is refused."""
        if not self.private and _ask(self, "GET", self.api).get("private") is not True:
            raise Failed("this repository is public. Use a private one")
        self.private = True

    def create(self, issue, target):
        self._check()
        text = {"title": _title(issue), "body": _markdown(_body(issue, target))}
        number = _ask(self, "POST", f"{self.api}/issues", text).get("number")
        if type(number) is not int:
            raise Failed("the answer names no ticket")
        return f"#{number}", str(number), f"https://github.com/{self.s['repository']}/issues/{number}"

    def tell(self, key, text, status):
        self._check()
        _ask(self, "POST", f"{self.api}/issues/{quote(key)}/comments", {"body": _code(text)})
        reason = "completed" if status == "fixed" else "not_planned"
        change = {"state": "open"} if status == "open" else {"state": "closed", "state_reason": reason}
        _ask(self, "PATCH", f"{self.api}/issues/{quote(key)}", change)


class Pretend:
    """The demo's ticket system. It contacts nobody."""

    s = {"url": ""}

    def create(self, issue, target):
        key = f"DEMO-{int(issue['id'][:4], 16) % 900 + 100}"
        return key, key, ""

    def tell(self, key, text, status):
        pass


SYSTEMS = {"jira": Jira, "servicenow": ServiceNow, "github": GitHub}


def _connect(settings, send):
    system = settings["system"]
    return system, Pretend() if system == "demo" else SYSTEMS[system](settings, send)


def _place(system, server):
    """Which server a ticket is on, so that a new address never gets news meant for an old one."""
    return server.s.get("repository") or server.s.get("url", "") if system != "demo" else ""


# What people ask for. Both return a new record, {issue id: {system, on, key, id, url, at, told}}


def open_ticket(record, settings, issue, send, target=""):
    """Open a ticket for one issue, unless it has one."""
    if "key" in record.get(issue["id"], {}):
        return record
    name, server = _connect(settings, send)
    try:
        key, inner, url = server.create(issue, target)
    except Failed as e:
        raise KitError(f"{NAMES.get(name, name)} opened no ticket: {e}") from None
    at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ticket = {"system": name, "on": _place(name, server), "key": key, "id": inner, "url": url, "at": at}
    return {**record, issue["id"]: {**ticket, "told": _status(issue)}}


def update(record, settings, issues, send, emit):
    """Tell each ticket whose issue was fixed, accepted or came back since. (new record, whether all of them know)."""
    behind = [i for i in issues if "key" in (t := record.get(i["id"], {})) and t["told"] != _status(i)]
    if not behind:
        return record, True
    name, server = _connect(settings, send)
    record, complete = dict(record), True
    for issue in behind:
        ticket = record[issue["id"]]
        if (ticket["system"], ticket["on"]) != (name, _place(name, server)):
            why = "is in another ticket system than the one set up now, so it was not updated."
            emit(f"Warning: {ticket['key']} {why}")
            complete = False
            continue
        try:
            server.tell(ticket["id"], _news(issue), _status(issue))
        except Failed as e:
            emit(f"Warning: {ticket['key']} was not updated: {e}")
            complete = False
            continue
        record[issue["id"]] = {**ticket, "told": _status(issue)}
        emit(f"  {ticket['key']}  {_news(issue)}")
    return record, complete
