"""A one-page report for people who don't read scan results. Prints on one sheet.

The page is a single file without scripts, so it can be mailed or archived. All text that
came from a scan is escaped.
"""

import datetime as dt
from html import escape

from .view import UNRESOLVED

TOP = 5
RECENT_DAYS = 30
# The same limits as the priorities in the UI.
LEVELS = ((80, "critical", "Critical"), (60, "high", "High"), (35, "medium", "Medium"), (0, "low", "Low"))
EFFORT = {"minutes": "Minutes", "hours": "Hours", "days": "Days"}

# The look of a nautical chart, like the UI: hairlines, flat sea tints and one magenta mark.
STYLE = """
@page { size: A4; margin: 10mm 12mm }
* { box-sizing: border-box; margin: 0 }
body { font: 14px/1.45 Archivo, Arial, sans-serif; color: #16242b; background: #fff; font-variant-numeric: tabular-nums;
  -webkit-print-color-adjust: exact; print-color-adjust: exact }
main { max-width: 800px; margin: 0 auto; padding: 36px 28px }
header { display: flex; justify-content: space-between; gap: 24px; align-items: baseline }
h1 { font-size: 24px; line-height: 1.2; overflow-wrap: anywhere }
h2 { font-size: 16px; margin: 26px 0 8px }
.soft, small, .numbers span, th, dt { color: #50636b }
header .soft { white-space: nowrap }
.lead { font-size: 16px; margin: 8px 0 18px }
.numbers { display: flex; justify-content: space-between; gap: 20px; border: solid #cfdade; border-width: 1px 0;
  padding: 12px 0 }
.numbers b { display: block; font-size: 32px; line-height: 1.1; white-space: nowrap }
.numbers span { font-size: 13px }
svg { display: block; width: 100%; height: auto }
svg text { font-size: 12px; fill: #50636b }
svg .now { font-size: 14px; font-weight: 700; fill: #16242b }
table { width: 100%; border-collapse: collapse; table-layout: fixed }
th { text-align: left; font-weight: 400; font-size: 13px; padding: 0 14px 5px 0 }
th:nth-child(1) { width: 12% }
th:nth-child(3) { width: 31% }
th:nth-child(4) { width: 17% }
td { vertical-align: top; padding: 9px 14px 9px 0; border-top: 1px solid #cfdade; overflow-wrap: anywhere }
tr { break-inside: avoid }
small { display: block; font-size: 12.5px }
.score { display: inline-block; min-width: 38px; padding: 2px 6px; border: 1px solid transparent; border-radius: 2px;
  font-size: 18px; font-weight: 700; line-height: 1.3; text-align: center }
.critical { background: #c8281a; color: #fff }
.high { background: #bd5200; color: #fff }
.medium { background: #f0c02c }
.low { border-color: #50636b }
.columns { display: grid; grid-template-columns: 1fr 1fr; gap: 0 36px }
ul { list-style: none; padding: 0 }
li { padding: 4px 0; border-top: 1px solid #cfdade; overflow-wrap: anywhere }
dl { display: grid; grid-template-columns: max-content 1fr max-content 1fr; gap: 4px 16px;
  border-top: 1px solid #cfdade; padding-top: 8px }
dd { margin: 0; overflow-wrap: anywhere }
@media print {
  body { font-size: 11px }
  main { max-width: none; padding: 0 }
  h1 { font-size: 19px }
  h2 { font-size: 13px; margin: 10px 0 3px }
  .lead { font-size: 13px; margin: 4px 0 10px }
  .numbers { padding: 7px 0 }
  .numbers b { font-size: 24px }
  .numbers span, th, small { font-size: 10px }
  .score { font-size: 14px; min-width: 30px; padding: 0 5px }
  td { padding: 5px 12px 5px 0 }
  li { padding: 2px 0 }
  svg { height: 100px }
}
@media (max-width: 640px) {
  main { padding: 20px 16px }
  header, .columns { display: block }
  .numbers { flex-wrap: wrap }
  dl { grid-template-columns: max-content 1fr }
}
"""


def _day(text):
    """"2026-12-23T10:00:00Z" as "23 Dec 2026"."""
    if not text:
        return "never"
    moment = dt.date.fromisoformat(text[:10])
    return f"{moment.day} {moment:%b %Y}"


def _level(score):
    return next((name, label) for limit, name, label in LEVELS if score >= limit)


def _count(number, word, many=None):
    return f"{number} {word if number == 1 else many or word + 's'}"


def _list(entries, empty):
    if not entries:
        return f'<p class="soft">{escape(empty)}</p>'
    return "<ul>" + "".join(f"<li>{entry}</li>" for entry in entries) + "</ul>"


def _summary(urgent, unresolved, fixed):
    if urgent:
        first = f"{_count(urgent, 'problem needs', 'problems need')} attention now."
    elif unresolved:
        first = f"Nothing critical is open. {_count(unresolved, 'smaller problem remains', 'smaller problems remain')}."
    else:
        first = "No open problems were found."
    return f"{first} {_count(fixed, 'was', 'were')} fixed in the last {RECENT_DAYS} days."


def _trend(points):
    """Open problems per scan, as one line. Time runs to scale."""
    if len(points) < 2:
        return '<p class="soft">The trend appears after the second scan.</p>'
    width, height, left, right, top, bottom = 740, 130, 26, 74, 14, 22
    times = [dt.datetime.fromisoformat(p["at"].replace("Z", "+00:00")).timestamp() for p in points]
    span = (times[-1] - times[0]) or 1
    highest = max(max(p["open"] for p in points), 1)

    def y(value):
        return round(top + (height - top - bottom) * (1 - value / highest), 1)

    def x(when):
        return round(left + (width - left - right) * (when - times[0]) / span, 1)

    spots = [(x(when), y(p["open"])) for when, p in zip(times, points)]
    line = " ".join(f"{across},{down}" for across, down in spots)
    area = f"{spots[0][0]},{y(0)} {line} {spots[-1][0]},{y(0)}"
    grid = "".join(
        f'<line x1="{left}" x2="{width - right}" y1="{y(v)}" y2="{y(v)}" stroke="#cfdade"/>'
        f'<text x="{left - 8}" y="{y(v) + 4}" text-anchor="end">{v}</text>'
        for v in (0, highest)
    )
    hover = "".join(
        f'<circle cx="{across}" cy="{down}" r="9" fill="transparent">'
        f"<title>{_day(p['at'])}: {p['open']} open</title></circle>"
        for (across, down), p in zip(spots, points)
    )
    end_x, end_y = spots[-1]
    return (
        f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="Open problems went from {points[0]["open"]} on'
        f' {_day(points[0]["at"])} to {points[-1]["open"]} on {_day(points[-1]["at"])}">'
        f'<polygon points="{area}" fill="#cce6ed"/>{grid}'
        f'<polyline points="{line}" fill="none" stroke="#16242b" stroke-width="2" stroke-linejoin="round"/>'
        f'<circle cx="{end_x}" cy="{end_y}" r="5" fill="#b8146f" stroke="#fff" stroke-width="2"/>'
        f'<text class="now" x="{end_x + 9}" y="{end_y + 4}">{points[-1]["open"]} open</text>'
        f'<text x="{left}" y="{height - 4}">{_day(points[0]["at"])}</text>'
        f'<text x="{end_x}" y="{height - 4}" text-anchor="end">{_day(points[-1]["at"])}</text>{hover}</svg>'
    )


def _top(issues):
    if not issues:
        return '<p class="soft">Nothing is waiting to be fixed.</p>'
    rows = []
    for issue in issues[:TOP]:
        guide, score = issue["playbook"], issue["score"]["value"]
        name, label = _level(score)
        step = next(iter(guide["steps"]), "Look at the finding together with the owner.")
        exploited = "<small>Attackers use this today</small>" if issue["exploited"] else ""
        rows.append(
            f'<tr><td><span class="score {name}">{score}</span><small>{label}</small>{exploited}</td>'
            f"<td><strong>{escape(guide['title'])}</strong> on {escape(issue['host'] or issue['place'])}"
            f"<small>{escape(guide['risk'])}</small></td>"
            f"<td>{escape(step)}<small>Effort: {EFFORT.get(guide['effort'], '').lower() or 'unknown'}</small></td>"
            f"<td>{escape(issue['owner']) or 'Nobody yet'}"
            + ("" if issue["owner"] else f"<small>Suggested: {escape(guide['owner_hint'])}</small>")
            + "</td></tr>"
        )
    head = "<tr><th>Priority</th><th>Problem</th><th>First step</th><th>Owner</th></tr>"
    return f"<table><thead>{head}</thead><tbody>{''.join(rows)}</tbody></table>"


def _paths(state):
    """The two worst ways in which problems add up, each in one line, so that the report stays on one page."""
    hosts, first = {i["id"]: i["host"] for i in state["issues"]}, {}
    for path in state["paths"]:
        first.setdefault(path["title"], path)
    rows = []
    for path in list(first.values())[:2]:
        names = list(dict.fromkeys(hosts[key] for key in (path["start"], *path["others"])))
        more = f" and {len(names) - 2} more" if len(names) > 2 else ""
        rows.append(f"<strong>{escape(path['title'])}</strong><small>{escape(', '.join(names[:2]))}{more}</small>")
    return f"<h2>Worse together</h2>{_list(rows, '')}" if rows else ""


def _what(issue):
    return f"{issue['playbook']['title']} on {issue['host'] or issue['place']}"


def html(state):
    target, issues = state["target"], state["issues"]
    unresolved = [i for i in issues if i["status"] in UNRESOLVED]
    fixed = sorted((i for i in issues if i["status"] == "fixed"), key=lambda i: i["fixed_at"] or "", reverse=True)
    start = dt.datetime.fromisoformat(state["generated"].replace("Z", "+00:00")) - dt.timedelta(days=RECENT_DAYS)
    recent = [i for i in fixed if (i["fixed_at"] or "") >= start.strftime("%Y-%m-%dT%H:%M:%SZ")]
    accepted = [i for i in issues if i["status"] == "accepted"]
    urgent = sum(i["score"]["value"] >= LEVELS[0][0] for i in unresolved)
    speed = state["time_to_fix"]
    title = target["description"] or target["name"]

    numbers = (
        (len(unresolved), "open problems"),
        (urgent, "critical"),
        (len(recent), f"fixed in {RECENT_DAYS} days"),
        ("n/a" if speed is None else _count(max(round(speed), 1), "day"), "typical time to fix"),
        (sum(bool(a["last_seen"]) for a in state["assets"]), "systems found"),
    )
    blind = [escape(text) for text in state["health"]["blind"]]
    unseen = sum(i["status"] == "unseen" for i in issues)
    if unseen:
        blind.append(f"{_count(unseen, 'problem was', 'problems were')} not checked again in the latest scan")
    if accepted:
        blind.append(f"{_count(len(accepted), 'risk is', 'risks are')} accepted and not counted as open")
    done = [f"{escape(_what(i))}, {_day(i['fixed_at'])}" for i in fixed]
    until = "No permission yet"
    if target["expires"]:
        until = _day(target["expires"]) + (" (expired)" if target["expired"] else "")
    scope = (
        ("Scanned", ", ".join(target["targets"]) or "Nothing yet"),
        ("Allowed by", target["granted_by"] or "Nobody yet"),
        ("Valid until", until),
        ("Strongest scan", target["max_intensity"]),
        ("Latest scan", _day(target["last_scan"])),
        ("Scans so far", len(state["scans"])),
    )
    note = '<p class="soft">Demo data for a made-up company.</p>' if state["demo"] else ""
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)}: external exposure, {_day(state["generated"])}</title>
<style>{STYLE}</style>
</head>
<body>
<main>
<header><h1>{escape(title)}</h1><span class="soft">External exposure, {_day(state["generated"])}</span></header>
{note}<p class="lead">{_summary(urgent, len(unresolved), len(recent))}</p>
<div class="numbers">{"".join(f"<div><b>{value}</b><span>{label}</span></div>" for value, label in numbers)}</div>
<h2>Open problems over time</h2>
{_trend(state["trend"])}
<h2>Fix these first</h2>
{_top(unresolved)}
<div class="columns">
<section><h2>Recently fixed</h2>{_list(done[:TOP], "Nothing has been confirmed as fixed yet.")}</section>
<section>{_paths(state)}<h2>What this report may miss</h2>{_list(blind, "The latest scan ran without gaps.")}</section>
</div>
<h2>Scope and permission</h2>
<dl>{"".join(f"<dt>{key}</dt><dd>{escape(str(value))}</dd>" for key, value in scope)}</dl>
</main>
</body>
</html>
"""
