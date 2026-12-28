"""One row per service (host and port) of a target, for the inventory: plain JSON, from the scans and the State.

Like view.py, this module only arranges what it is given.
"""
from . import cloud, service_history, view
from .scope import registrable

NO_SCAN = {"first_seen": None, "last_seen": None, "seen": service_history.UNSEEN, "seen_why": "No scan at hand shows it",
           "changes": [], "changed_at": None}  # only the register remembers it


def rows(ws, body):
    """The rows, sorted by host and port. `body` is view.body(ws)."""
    scans = view._finished(ws.runs)[::-1]  # newest first
    newest, addresses = {}, cloud.with_own(ws.records.get("cloud") or {}, ws.ranges)
    for snap in scans:
        newest.setdefault(snap.profile, snap)
    past = service_history.history(ws.runs, lambda ip: (addresses.owner(ip) or {}).get("shared", False))
    lost = {}  # scan -> the services that later ones didn't show, so that their last details are here
    for key, known in past.items():
        if known["seen"] != service_history.HERE and known["scan"]:
            lost.setdefault(known["scan"], set()).add(key)
    sites, software, last_ips = {}, {}, {}
    for snap in scans:  # newest first, so newer details win
        whole, only = newest[snap.profile] is snap, lost.get(snap.name, ())
        if not whole and not only:
            continue
        for host, port in only:
            last_ips[host, port] = snap.hosts.get(host, {}).get("ips", ())
        for origin, site in snap.sites.items():
            key = (site["host"], site["port"])
            if whole or key in only:
                found = sites.setdefault(key, {})
                shown = {name: site[name] for name in ("url", "title", "status")}
                old = found.setdefault(origin, {**shown, "src": ""})
                old["src"] = old["src"] or view.shot(ws.tenant, ws.target, snap.name, site["screenshot"])
        # Only the newest scan that saw software on a service counts, or a patched server would keep its old version.
        for key, names in service_history.software(snap).items():
            if whole or key in only:
                software.setdefault(key, names)
    issues = {}
    for issue in body["issues"]:  # worst first
        if issue["status"] in view.UNRESOLVED:
            issues.setdefault((issue["host"], issue["port"]), []).append(issue)
    # What only a finding names is a service as long as the issue is open.
    keys = {key for key, known in past.items() if known["scan"]} | issues.keys()
    several = len(scans) > 1
    assets = {asset["host"]: asset for asset in body["assets"]}

    done = []
    # A port of None is software of the whole address, or an issue without a place to connect to.
    for host, port in sorted(key for key in keys if key[0] and key[1] and 0 < key[1] < 65536):
        key, asset = (host, port), assets.get(host, {})
        mine, found = asset.get("mine", {}), issues.get((host, port), [])
        known = past.get(key) or NO_SCAN
        # The other names are aliases. A host that is an address has no DNS answer: it is its own address.
        ips = sorted({ip for ip in (host, *(last_ips.get(key) or asset.get("ips", ()))) if cloud._is_ip(ip)})
        shown = sorted(sites.get(key, {}).values(), key=_preference)
        site = shown[0] if shown else {"url": "", "title": "", "status": None, "src": ""}
        since = known["first_seen"] or min(issue["first_seen"] for issue in found)  # only an issue knows of it
        done.append(
            {
                "host": host,
                "port": port,
                "domain": registrable(host),
                "ips": ips,
                "network": next(filter(None, map(addresses.owner, ips)), None),
                **site,
                "sites": shown,
                "tech": _named(software.get(key, ())),
                "host_tech": _named(software.get((host, None), ())),
                "issues": [
                    {
                        "id": issue["id"],
                        "title": issue["playbook"]["title"],
                        "severity": issue["severity"],
                        "score": issue["score"]["value"],
                    }
                    for issue in found
                ],
                "score": found[0]["score"]["value"] if found else 0,
                "mine": mine.get("state", "unsure"),
                "tags": list(mine.get("tags", ())),
                "tracked": bool(mine.get("tracked")),  # a person added, answered or tagged it
                "cloud": (asset.get("cloud") or {}).get("verdict"),
                "first_seen": since,
                "last_seen": known["last_seen"] or max(issue["last_seen"] for issue in found),
                "new": several and since == scans[0].at,
                **{name: known[name] for name in ("seen", "seen_why", "changes", "changed_at")},
            }
        )
    return done


def _preference(site):
    """A page that works before one that doesn't, then https, then the shortest address."""
    works = site["status"] is not None and site["status"] < 400
    return not works, not site["url"].startswith("https:"), len(site["url"]), site["url"]


def _named(software):
    return [{"name": name, "version": version} for name, version in sorted(software)]
