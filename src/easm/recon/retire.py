"""Suggest sites and names that could probably be shut down.

Every suggestion needs evidence that lasted: a wrong one costs trust, a late one costs nothing.
"""

import datetime as dt
import ipaddress
import re

from .diff import VERIFY
from .scope import registrable
from .visual import BLOCKED, PARKED, WELCOME, clean, shot

KINDS = ("parked", "dead-dns", "default-page", "broken", "stale")  # strongest first
BROKEN_SCANS, BROKEN_DAYS = 3, 7
STALE_SCANS, STALE_DAYS = 3, 90
RECENT, SPACING, MOST = 5, 7, 30  # the newest scans, then one a week, so that daily scans stay fast to read

STAGE = re.compile(
    r"staging|stage|stg|test(ing)?|dev|devel(opment)?|old|backup|bak|legacy|uat|qa|preprod|te?mp|deprecated"
)
# The front page of these is often empty or broken while the service behind it works.
SERVICE = re.compile(r"api|graphql|rest|ws|socket|gateway|gw|mail|smtp|imap|mx|auth|sso|login|cdn|static|assets|hooks?")
OTHER_RECORDS = {f"{kind}-record" for kind in ("a", "aaaa", "mx", "txt", "ns", "srv", "soa", "caa", "ptr")}
PRODUCTS = {
    "nginx": "nginx",
    "openresty": "OpenResty",
    "tomcat": "Tomcat",
    "internet information": "IIS",
    "iis": "IIS",
    "apache": "Apache",
}


def _front(host):
    """The part of a name before the registered domain."""
    host = host.lower()
    return host.removesuffix(_registered(host) or ".".join(host.split(".")[-2:]))


def _named(pattern, host):
    """True if a whole word fits: old-shop2.example.com has old and shop."""
    return any(map(pattern.fullmatch, re.findall(r"[a-z]+", _front(host))))


def _temporary(host, year):
    """Named like a test site, or after a year that is over."""
    years = re.findall(r"(?<!\d)20\d\d(?!\d)", _front(host))
    return _named(STAGE, host) or any(int(found) < year for found in years)


def _is_ip(value):
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


def _registered(host):
    return registrable(host, platforms=False)


def _main_names(allowed, snapshots):
    """Names that must never be suggested: the domains the target is about, and their www."""
    names = {entry.lower() for entry in allowed.targets} if allowed else set()  # scans can outlive a permission
    for snapshot in snapshots:
        for host, row in snapshot.hosts.items():
            names.add(_registered(host.lower()))
            if {"domain", "target"} & set(row["tags"]) or host.count(".") <= 1:
                names.add(host.lower())
        names |= {_registered(site["host"].lower()) for site in snapshot.sites.values()}
    return names | {f"www.{name}" for name in names}


def _snapshots(snaps):
    """Finished scans, oldest first: the newest few and about one a week before those."""
    kept, last = [], None
    for snapshot in sorted(snaps, key=lambda s: (s.stamp, s.name), reverse=True):
        day = _day(snapshot.stamp)
        if not snapshot.finished or snapshot.profile.startswith(VERIFY):
            continue
        if len(kept) >= RECENT and (last - day).days < SPACING:
            continue
        kept.append(snapshot)
        last = day
        if len(kept) == MOST:
            break
    return kept[::-1]


def _day(stamp):
    try:
        return dt.datetime.strptime(stamp, "%Y%m%d-%H%M%S")
    except ValueError:
        return dt.datetime.min


def _streak(rows, holds):
    """The newest rows in a row for which holds(row) is true, oldest first. Rows are (snapshot, value)."""
    found = []
    for row in reversed(rows):
        if not holds(row[1]):
            break
        found.append(row)
    return found[::-1]


def _days(streak):
    return (_day(streak[-1][0].stamp) - _day(streak[0][0].stamp)).days


def _lasted(streak, scans, days):
    return len(streak) >= scans and _days(streak) >= days


def _confirmed(streak, snapshots):
    """Seen twice in a row, unless there has only been one scan."""
    return len(streak) >= min(2, len(snapshots))


def _shown(site):
    return clean(site["title"], 200)


def _status(site):
    return site["status"] or 200


def _is_parked(site):
    return _status(site) < 500 and bool(PARKED.search(_shown(site)))


def _is_welcome(site):
    # Some systems send their welcome page with status 403.
    return _status(site) in (200, 403) and bool(WELCOME.fullmatch(_shown(site)))


def _is_broken(site):
    return _status(site) >= 500 and not BLOCKED.search(_shown(site))


def _is_live(site):
    """Somebody may well be using it. The usual redirect from port 80 to https does not count."""
    if 300 <= _status(site) < 400 and site["port"] == 80:
        return False
    return not (_is_parked(site) or _is_welcome(site) or _is_broken(site))


def _site_verdict(site, rows, snapshots):
    """(kind, reason, streak) for one site, or None. `rows` are all the times it was seen."""
    host, newest = site["host"], rows[-1][0]
    streak = _streak(rows, _is_parked)
    if streak and _confirmed(streak, snapshots):
        suspended = "suspended" in _shown(site).lower()
        return "parked", "The hosting is suspended." if suspended else "Only shows a parking page.", streak
    if _named(STAGE, host) or not _named(SERVICE, host):
        streak = _streak(rows, _is_welcome)
        if streak and _confirmed(streak, snapshots):
            title = _shown(site).lower()
            product = next((name for word, name in PRODUCTS.items() if word in title), "web server")
            port = "" if site["port"] in (80, 443, None) else f" on port {site['port']}"
            return "default-page", f"Only shows the {product} welcome page{port}.", streak
        streak = _streak(rows, _is_broken)
        if _lasted(streak, BROKEN_SCANS, BROKEN_DAYS):
            return "broken", f"Has shown an error ({site['status']}) for {_days(streak)} days.", streak
    if _temporary(host, int(newest.stamp[:4])) and _status(site) < 300 and site["body_hash"]:
        same = (site["body_hash"], site["title"])
        streak = _streak(rows, lambda old: _status(old) < 300 and (old["body_hash"], old["title"]) == same)
        if _lasted(streak, STALE_SCANS, STALE_DAYS):
            return "stale", f"Looks like a leftover. Nothing changed in {_days(streak)} days.", streak
    return None


def _in_use(origin, site, kind, snapshot):
    """True if the same host serves something else that looks alive."""
    others = [s for where, s in snapshot.sites.items() if where != origin and s["host"] == site["host"]]
    if kind == "default-page" and site["port"] not in (80, 443):
        return False  # a forgotten extra port can go even if the main site stays
    if kind == "stale":  # the same test site on another port is not a reason to keep it
        others = [s for s in others if s["body_hash"] != site["body_hash"]]
    return any(map(_is_live, others))


def _sites(snapshots):
    scans = [snapshot for snapshot in snapshots if snapshot.sites]  # passive scans see no websites
    if not scans:
        return
    newest = scans[-1]
    for origin, site in newest.sites.items():
        rows = [(snapshot, snapshot.sites[origin]) for snapshot in scans if origin in snapshot.sites]
        verdict = _site_verdict(site, rows, scans)
        if verdict and not _in_use(origin, site, verdict[0], newest):
            yield _entry(site["host"], site["url"], *verdict, newest, shot(newest, site))


def _points_nowhere(row):
    """No address, and no other record (mail, text) that would explain why the name exists."""
    tags = set(row["tags"])
    if any(_is_ip(ip) for ip in row["ips"]) or tags & {"a-error", "aaaa-error"}:
        return False
    return "unresolved" in tags or not tags & OTHER_RECORDS


def _names(snapshots):
    newest = snapshots[-1]
    busy = {site["host"] for site in newest.sites.values()} | {port["host"] for port in newest.ports.values()}
    for host, row in newest.hosts.items():
        # _dmarc, _wildcard and the like are not servers.
        if host in busy or _is_ip(host) or any(label.startswith("_") for label in host.split(".")):
            continue
        rows = [(snapshot, snapshot.hosts[host]) for snapshot in snapshots if host in snapshot.hosts]
        streak = _streak(rows, _points_nowhere)
        if streak and _confirmed(streak, snapshots):
            alias = clean(row["ips"][0], 80) if row["ips"] else ""
            reason = f"Points to {alias}, which has no address." if alias else "This name points nowhere."
            yield _entry(host, "", "dead-dns", reason, streak, newest, "")


def _entry(host, url, kind, reason, streak, snapshot, screenshot):
    return {
        "host": host,
        "url": url,
        "reason": reason,
        "kind": kind,
        "since": streak[0][0].at,
        "screenshot": screenshot,
        "scan": snapshot.name,
    }


def candidates(snaps, register, allowed):
    """At most one suggestion per host, the strongest first. `register` is not needed yet."""
    snapshots = _snapshots(snaps)
    if not snapshots:
        return []
    keep, best = _main_names(allowed, snapshots), {}
    for entry in [*_sites(snapshots), *_names(snapshots)]:
        host = entry["host"]
        if host.lower() in keep:
            continue
        if host not in best or KINDS.index(entry["kind"]) < KINDS.index(best[host]["kind"]):
            best[host] = entry
    return sorted(best.values(), key=lambda entry: (KINDS.index(entry["kind"]), entry["host"]))
