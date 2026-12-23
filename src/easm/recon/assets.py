"""Which assets are ours: what people said, how sure we are, and where the next scan starts.

A person can tag, confirm or reject an asset. For the rest, every sign adds or takes points,
and from AUTO points on an asset counts as verified. Confirmed and verified assets are extra
starting points (BBOT calls them seeds) for normal scans.

Being ours is no permission. Only assets that the permission covers become seeds, and the gate checks
that again on its own. Others are tracked, and wait until somebody adds them to a permission.

The record is {host: {mine: "yes", "no" or "", tags, at}}, only for assets that somebody touched.
"""

import datetime as dt
import ipaddress

from . import KitError, model
from .diff import VERIFY
from .family import registered
from .scope import HOST
from .score import TAKEOVER

AUTO = 80  # points from which nobody has to confirm
RECENT = dt.timedelta(days=60)
MAX_TRACKED, MAX_SEEDS, MAX_TAGS = 5000, 5000, 10
ORIGINS = "origins.json"  # a file of a run: how its seeds were found in earlier scans
LOOK_BACK = 10  # scans to search for that
FAMILY = {"yours": 90, "likely": 70, "possible": 40}


def _host(text):
    host = str(text or "").strip().strip(".").lower()
    try:
        if "%" not in host:  # anything may follow it
            return str(ipaddress.ip_address(host))
    except ValueError:
        if HOST.fullmatch(host) and len(host) <= 253:
            return host
    raise KitError(f"'{model.mask(host)[:80]}' is not a host name or IP address")


def _tags(names):
    found = {}
    for name in names:
        name = " ".join("".join(c if c.isprintable() else " " for c in str(name)).split())
        if len(name) > 40:
            raise KitError("a tag can have at most 40 characters")
        if name:
            found.setdefault(name.lower(), name)
    if len(found) > MAX_TAGS:
        raise KitError(f"an asset can have at most {MAX_TAGS} tags")
    return list(found.values())


def mark(record, allowed, hosts, *, mine=None, tags=None, add=(), drop=(), today=None):
    """The record with these assets tracked. `mine`: "yes", "no" or "" (undecided); None leaves it as it is.

    All or nothing. `today` is the moment, or the day, to write down."""
    if mine not in (None, "", "yes", "no"):
        raise KitError("say yes, no or nothing")
    if mine == "yes" and allowed.kind == "supplier":
        raise KitError(f"'{allowed.name}' is a supplier, so its assets can't be yours")
    hosts = list(dict.fromkeys(map(_host, hosts)))
    if not hosts:
        raise KitError("name at least one asset")
    dropped = {str(name).strip().lower() for name in drop}
    at = (today or dt.datetime.now(dt.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    data = dict(record)
    for host in hosts:
        row = data.get(host, {"mine": "", "tags": []})
        kept = [t for t in (row["tags"] if tags is None else tags) if str(t).strip().lower() not in dropped]
        data[host] = {"mine": row["mine"] if mine is None else mine, "tags": _tags([*kept, *add]), "at": at}
    if len(data) > MAX_TRACKED:
        raise KitError(f"at most {MAX_TRACKED} assets can be tracked")
    return data


def forget(record, hosts):
    """The record without the tags and the answer. The next scan decides again whether the asset exists."""
    data = dict(record)
    for host in map(_host, hosts):
        if data.pop(host, None) is None:
            raise KitError(f"{host} is not tracked")
    return data


# How sure


def _signs(asset, covered, related, takeovers, now):
    """[(points, text)] for and against an asset being ours."""
    if not covered:
        if not related:
            return []
        more = [(15, text) for text in related["why"][1:2] if related["certainty"] == "likely"]
        return [(FAMILY[related["certainty"]], related["why"][0]), *more]
    signs = [(60, f"In your permission, as part of {covered}")]
    seen = asset["last_seen"]
    if seen and dt.datetime.fromisoformat(seen.replace("Z", "+00:00")) >= now - RECENT:
        if asset["ips"] or asset["ports"] or asset["sites"]:
            signs.append((20, "It answered in a recent scan"))
    else:
        signs.append((0, "No recent scan has seen it"))
    verdict = (asset.get("cloud") or {}).get("verdict")
    if verdict == "yours":
        signs.append((20, "Its address is in your cloud account"))
    elif verdict == "missing":
        signs.append((-20, "Its address is not in your cloud account"))
    if verdict == "dangling" or asset["host"] in takeovers:
        signs.append((-50, "Somebody else may control what it points to"))
    return signs


def judge(allowed, rows, issues, domains, marks, now=None):
    """Give every asset its `mine`, and add those that are tracked but in no scan. Returns the new list.

    `marks` is the record. `rows` themselves are changed too."""
    now = now or dt.datetime.now(dt.timezone.utc)
    border = allowed.border
    related = {d["domain"]: d for d in domains}
    takeovers = {i["host"] for i in issues if TAKEOVER.search(f"{i['name']} {i.get('description') or ''}")}
    known = {row["host"] for row in rows}
    step = {"type": "DNS_NAME", "module": "confirmed", "text": "", "label": "Added by you"}
    blank = {"ips": [], "ports": [], "sites": [], "tech": [], "first_seen": None, "last_seen": None, "new": False,
             "open_issues": 0, "top_score": 0, "cloud": None}  # fmt: skip
    rows = rows + [{"host": h, **blank, "path": [{**step, "value": h}]} for h in sorted(set(marks) - known)]
    for row in rows:
        host, said = row["host"], marks.get(row["host"], {})
        refused = border.blacklisted(host)
        covered = "" if refused else border.covering(host)
        signs = _signs(row, covered, related.get(registered(host) or host), takeovers, now)
        score = max(0, min(100, sum(points for points, _ in signs)))
        answer = said.get("mine")
        if answer:
            state = "confirmed" if answer == "yes" else "rejected"
        else:
            state = "verified" if score >= AUTO and allowed.kind != "supplier" else "unsure"
        row["mine"] = {
            "state": state,
            "score": score,
            "why": [model.mask(text) for _, text in signs],
            "tags": said.get("tags", []),
            "tracked": bool(said),
            "scope": "excluded" if refused else "inside" if covered else "outside",
            "seed": bool(covered) and state in ("confirmed", "verified") and allowed.kind != "supplier",
        }
    return rows


# Where the next scan starts


def seeds(rows):
    """Hosts of the confirmed and verified assets that the permission covers. People's answers come first."""
    ready = [row for row in rows if row["mine"]["seed"]]
    ready.sort(key=lambda row: (row["mine"]["state"] != "confirmed", row["host"]))
    return [row["host"] for row in ready[:MAX_SEEDS]]


def origins(snaps, hosts):
    """{host: how it was found before it became a seed}. BBOT itself only says "seeded". `snaps`: oldest first."""
    missing, found = set(hosts), {}
    scans = [snap for snap in snaps if not snap.profile.startswith(VERIFY)]
    for snap in reversed(scans[-LOOK_BACK:]):
        for host in missing & snap.hosts.keys():
            if snap.hosts[host]["path"]:
                found[host] = snap.hosts[host]["path"]
        missing -= found.keys()
    step = {"type": "DNS_NAME", "module": "confirmed", "text": ""}
    return found | {host: [{**step, "value": host}] for host in missing}
