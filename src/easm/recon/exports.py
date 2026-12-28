"""Files for other tools: spreadsheets and tickets."""

import csv
import io
import json
import re
from urllib.parse import quote

from . import kinds, model

ISSUE_COLUMNS = (
    "score", "severity", "status", "name", "host", "place", "cves", "exploited", "owner", "first_seen", "last_seen",
    "fixed_at", "accepted_until", "reason", "effort", "first_step", "found_by", "found_through", "ticket",
    "description", "id",
)  # fmt: skip
ASSET_COLUMNS = (
    "host", "ips", "ports", "sites", "technologies", "open_issues", "top_score", "new", "first_seen", "last_seen",
    "found_through", "cloud", "ownership", "confidence", "tags",
)  # fmt: skip
SERVICE_COLUMNS = (
    "host", "port", "url", "ips", "status", "title", "technologies", "labels", "tags", "network", "certificate",
    "certificate_ends", "certificate_issuer", "ownership", "open_issues", "top_score", "issues", "new", "first_seen", "last_seen",
    "seen",
)  # fmt: skip


EVIDENCE_COLUMNS = (
    "framework", "control", "about", "problem", "place", "severity", "status", "owner", "first_seen", "last_seen",
    "fixed_at", "accepted_until", "proof", "ticket", "id",
)  # fmt: skip
LEVELS = ((80, "critical"), (60, "high"), (35, "medium"), (0, "low"))
SARIF_LIMIT = 5000  # GitHub shows no more than this


# A cell that starts like this runs as a formula. Where the decimal sign is a comma, spreadsheets
# split at semicolons instead, so the text after one can become a cell of its own.
FORMULA = re.compile(r"""(^|;)([\s"]*)(?=[=+\-@|%＝＋－＠])""")


def cell(value):
    """Text for one cell, on one line."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (int, float)):
        return value
    text = "; ".join(map(str, value)) if isinstance(value, (list, tuple)) else str(value)
    text = " ".join(text.split())
    return FORMULA.sub(r"\1\2'", text)


def _csv(columns, rows):
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(columns)
    for row in rows:
        writer.writerow([cell(row[column]) for column in columns])
    return "\ufeff" + out.getvalue()  # Excel reads UTF-8 only with this mark


def _software(tech):
    return [f"{t['name']} {t['version']}".strip() for t in tech]


def _ways(state):
    """{host: how it was found}, e.g. "certificate logs" or "link on www.example.com"."""
    from .view import found_through

    known = {asset["host"] for asset in state["assets"] if asset["mine"]["state"] != "rejected"}
    return {asset["host"]: found_through(asset["host"], asset["path"], known)[1] for asset in state["assets"]}


def issues_csv(state):
    ways = _ways(state)
    return _csv(
        ISSUE_COLUMNS,
        (
            {
                **issue,
                "score": issue["score"]["value"],
                "effort": issue["playbook"]["effort"],
                "first_step": next(iter(issue["playbook"]["steps"]), ""),
                "found_by": issue["module"],
                "found_through": ways.get(issue["host"], ""),
                "ticket": (issue["ticket"] or {}).get("key"),
            }
            for issue in state["issues"]
        ),
    )


def assets_csv(state):
    ways = _ways(state)
    return _csv(
        ASSET_COLUMNS,
        (
            {
                **asset,
                "sites": [site["url"] for site in asset["sites"]],
                "technologies": _software(asset["tech"]),
                "found_through": ways[asset["host"]],
                "cloud": (asset["cloud"] or {}).get("text"),
                "ownership": asset["mine"]["state"],
                "confidence": asset["mine"]["score"],
                "tags": asset["mine"]["tags"],
            }
            for asset in state["assets"] if asset["mine"]["state"] != "rejected"
        ),
    )


def services_csv(rows):
    """`rows` are those of recon.services, one at a time, as there can be many."""
    return _csv(
        SERVICE_COLUMNS,
        (
            {
                **row,
                "technologies": _software(row["tech"]),
                "labels": [label["name"] for label in row.get("labels", [])],
                "network": row["network"] and row["network"]["provider"],
                # An empty end alone would not tell a place without encryption from one that nobody could read.
                "certificate": {"read": "read", "none": "not encrypted"}.get(row["tls"]["state"], "not read"),
                "certificate_ends": row["tls"].get("not_after"),
                "certificate_issuer": row["tls"].get("issuer"),
                "ownership": row["mine"],
                "open_issues": len(row["issues"]),
                "top_score": row["score"],
                "issues": [issue["title"] for issue in row["issues"]],
                "seen": {"unseen": "not seen"}.get(row["seen"], row["seen"]),  # here, not seen or gone
            }
            for row in rows
        ),
    )


def issues_json(state):
    shown = {"target": state["target"]["name"], "generated": state["generated"], "issues": state["issues"]}
    return json.dumps(shown, indent=2) + "\n"


def _proof(issue):
    """What shows that it is fixed or allowed."""
    wanted = {"fixed": "fixed", "accepted": "accepted"}.get(issue["status"])
    return next((e["detail"] for e in reversed(issue["history"]) if e["event"] == wanted), "")


def evidence_csv(state):
    """One row per issue and audit control it touches."""
    about = {(row["framework"], row["control"]): row["about"] for row in state["controls"]}
    names, rows = kinds.book()["frameworks"], []
    for issue in state["issues"]:
        for key, control in kinds.touched(issue):
            row = {"framework": names[key], "control": control, "about": about[names[key], control]}
            ticket = (issue["ticket"] or {}).get("key")
            title = issue["playbook"]["title"]
            rows.append({**issue, **row, "problem": title, "proof": _proof(issue), "ticket": ticket})
    order = {key: n for n, key in enumerate(about)}
    return _csv(EVIDENCE_COLUMNS, sorted(rows, key=lambda row: order[row["framework"], row["control"]]))


def _message(text, limit=1000):
    """Text from a scan. In SARIF, [words](address) would become a link."""
    text = "".join(c if c.isprintable() else " " for c in model.mask(str(text)))[:limit]
    return text.replace("[", "(").replace("]", ")")


def _location(name, issue):
    """Where the problem is. GitHub wants a file and a line, and groups by the file: here, one for each host."""
    parts = [part for part in ("exposure", name, issue["host"].strip("./")) if part]
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": "/".join(quote(model.mask(part), safe="") for part in parts)},
            "region": {"startLine": 1},
        },
        "logicalLocations": [
            {"name": _message(issue["host"] or issue["place"]), "fullyQualifiedName": _message(issue["place"]),
             "kind": "resource"}
        ],
    }  # fmt: skip


def sarif(state):
    """The open issues for GitHub's Security tab.

    GitHub closes an alert that is missing from the next upload. So an issue that was not seen lately is
    still listed: only a proven fix, or an accepted risk, may close it.
    """
    name, rules, results = state["target"]["name"], {}, []
    for issue in [i for i in state["issues"] if i["status"] in ("open", "unseen")][:SARIF_LIMIT]:
        guide, score = issue["playbook"], issue["score"]["value"]
        # GitHub takes the severity from the rule, so each level of a problem is a rule of its own.
        level = next(word for limit, word in LEVELS if score >= limit)
        rule = f"{re.sub(r'[^a-z0-9]+', '-', guide['title'].lower()).strip('-')}/{level}"
        steps = [f"{n}. {step}" for n, step in enumerate(guide["steps"], 1)]
        rules.setdefault(rule, {
            "id": rule,
            "name": guide["title"],
            "shortDescription": {"text": guide["title"]},
            "fullDescription": {"text": guide["risk"]},
            "help": {"text": "\n".join(steps), "markdown": "\n".join([guide["risk"], "", *steps])},
            "defaultConfiguration": {
                "level": {"critical": "error", "high": "error", "medium": "warning"}.get(level, "note"),
            },
            "properties": {
                "tags": ["security", "exposure"],
                "security-severity": {"critical": "9.5", "high": "8.0", "medium": "5.0", "low": "2.0"}[level],
            },
        })  # fmt: skip
        about = f"{issue['place']}: {issue['name']}. Priority {score} of 100."
        if issue["owner"]:
            about += f" Owner: {issue['owner']}."
        results.append({
            "ruleId": rule,
            "message": {"text": _message(about)},
            "locations": [_location(name, issue)],
            "partialFingerprints": {"primaryLocationLineHash": f"{issue['id']}:1"},
        })  # fmt: skip
    page = "https://github.com/iukea1/easm-replay"
    driver = {"name": "easm-replay", "informationUri": page, "rules": list(rules.values())}
    run = {"tool": {"driver": driver}, "automationDetails": {"id": f"easm/{name}/"}, "results": results}
    schema = "https://json.schemastore.org/sarif-2.1.0.json"
    return json.dumps({"$schema": schema, "version": "2.1.0", "runs": [run]}, indent=2) + "\n"
