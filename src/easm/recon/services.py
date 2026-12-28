"""One row per service (host and port) of a target, for the inventory: plain JSON, from the scans and the State.

Like view.py, this module only arranges what it is given.
"""
from . import cloud, health, labels, model, technology, view
from .scope import registrable


def rows(ws, body):
    """The rows, sorted by host and port. `body` is view.body(ws)."""
    scans = view._finished(ws.runs)[::-1]  # newest first
    newest = {}
    for snap in scans:
        newest.setdefault(snap.profile, snap)
    logins = _logins(ws.runs, scans)
    sites, pages, software, keys = {}, {}, {}, set()
    for snap in newest.values():  # newest first, so newer details win
        keys.update((seen["host"], seen["port"]) for seen in snap.ports.values())
        for origin, site in snap.sites.items():
            found = sites.setdefault((site["host"], site["port"]), {})
            shown = {key: site[key] for key in ("url", "title", "status")}
            old = found.setdefault(origin, {**shown, "src": ""})
            pages.setdefault(site["url"], {**site, "login": logins.get(origin, False)})
            old["src"] = old["src"] or view.shot(ws.tenant, ws.target, snap.name, site["screenshot"])
        # Only the newest scan that saw software on a service counts, or a patched server would keep its old version.
        for key, names in _software(snap).items():
            software.setdefault(key, names)
    issues = {}
    for issue in body["issues"]:  # worst first
        if issue["status"] in view.UNRESOLVED:
            issues.setdefault((issue["host"], issue["port"]), []).append(issue)
    keys |= sites.keys() | software.keys() | issues.keys()

    first, last = {}, {}
    for snap in scans:
        for key in _seen(snap):
            first[key] = snap.at
            last.setdefault(key, snap.at)
    there = {}  # like `issues`, with the accepted ones: they tell what a service is, too
    for issue in body["issues"]:
        if issue["status"] not in ("fixed", "closed"):
            there.setdefault((issue["host"], issue["port"]), []).append(issue)
    marks = ws.records.get("assets") or {}
    several = len(scans) > 1
    assets = {asset["host"]: asset for asset in body["assets"]}
    addresses = cloud.with_own(ws.records.get("cloud") or {}, ws.ranges)

    done = []
    # A port of None is software of the whole address, or an issue without a place to connect to.
    for host, port in sorted(key for key in keys if key[0] and key[1] and 0 < key[1] < 65536):
        key, asset = (host, port), assets.get(host, {})
        mine, found = asset.get("mine", {}), issues.get((host, port), [])
        # The other names are aliases. A host that is an address has no DNS answer: it is its own address.
        ips = sorted({ip for ip in (host, *asset.get("ips", ())) if cloud._is_ip(ip)})
        shown = sorted(sites.get(key, {}).values(), key=_preference)
        site = shown[0] if shown else {"url": "", "title": "", "status": None, "src": ""}
        since = first.get(key) or min(issue["first_seen"] for issue in found)  # only an issue knows of it
        tech = _named(software.get(key, ()))
        done.append(
            {
                "host": host,
                "port": port,
                "domain": registrable(host),
                "ips": ips,
                "network": next(filter(None, map(addresses.owner, ips)), None),
                **site,
                "sites": shown,
                "tech": tech,
                "categories": sorted({each["category"] for each in tech}),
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
                "last_seen": last.get(key) or max(issue["last_seen"] for issue in found),
                "new": several and since == scans[0].at,
            }
        )
        done[-1] |= _labels(done[-1], pages.get(site["url"], {}), there.get(key, ()), marks.get(host, {}).get("hidden", ()))
    return done


def _logins(runs, scans):
    """{origin: whether a page there asks for a password}, by the newest scan that looked. `scans`: newest first.

    Only the crawler looks, and not every scan has it. If it left something out, nobody knows what, so then only a yes
    counts."""
    looked = {run.snapshot.name for run in runs
              if "katana" in run.snapshot.modules and not health.broke(run.health, "katana")}
    found = {}
    for snap in scans:
        for origin, site in snap.sites.items():
            if site["login"] or snap.name in looked:
                found.setdefault(origin, site["login"])
    return found


def _labels(row, page, findings, hidden):
    """The automatic labels, and apart from them those that a person called wrong for this host."""
    found = labels.find({**row, "redirect": page.get("redirect"), "login": page.get("login")}, findings)
    return {"labels": [label for label in found if label["id"] not in hidden],
            "hidden_labels": [label for label in found if label["id"] in hidden]}


def _software(snap):
    """{(host, port or None): {(name, version, cpe)}} of one scan."""
    found = {}
    for tech in snap.tech:
        # The address of the page says the port. Not urlsplit again: an origin with IPv6 has no brackets.
        port = int(model.origin(tech["url"]).rpartition(":")[2]) if tech["url"] else tech["port"]
        found.setdefault((tech["host"], port), set()).add((tech["name"], tech["version"], tech["cpe"]))
    return found


def _seen(snap):
    """The services one scan saw."""
    places = [*snap.ports.values(), *snap.sites.values(), *snap.findings]
    return {(row["host"], row["port"]) for row in places} | _software(snap).keys()


def _preference(site):
    """A page that works before one that doesn't, then https, then the shortest address."""
    works = site["status"] is not None and site["status"] < 400
    return not works, not site["url"].startswith("https:"), len(site["url"]), site["url"]


def _named(software):
    """One row for each product and version, with every name that the scan had for it in `raw`."""
    found = {}
    for name, version, cpe in sorted(software):
        about = technology.about(name, cpe)
        raw = found.setdefault((about["name"], version), {**about, "version": version, "raw": []})["raw"]
        if name not in raw:
            raw.append(name)
    return sorted(found.values(), key=lambda tech: (tech["name"].lower(), tech["name"], tech["version"]))
