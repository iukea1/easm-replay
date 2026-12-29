"""One row per service (host and port) of a target, for the inventory: plain JSON, from the scans and the State.

Like view.py, this module only arranges what it is given.
"""
from . import cloud, health, labels, service_history, technology, view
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
    logins = _logins(ws.runs, scans)
    sites, asks, software, last_ips, networks, protocols = {}, {}, {}, {}, {}, {}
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
                shown = {name: site[name] for name in ("url", "title", "status", "redirect", "server")}
                old = found.setdefault(origin, {**shown, "src": ""})
                asks.setdefault(site["url"], logins.get(origin, False))
                old["src"] = old["src"] or view.shot(ws.tenant, ws.target, snap.name, site["screenshot"])
        # Only the newest scan that saw software on a service counts, or a patched server would keep its old version.
        for key, names in service_history.software(snap).items():
            if whole or key in only:
                software.setdefault(key, names)
        places = {f"{host}:{port}" for host, port in only}
        ips = {ip for key in only for ip in (key[0], *last_ips[key])}
        networks = {ip: about for ip, about in snap.networks.items() if whole or ip in ips} | networks
        protocols = {place: about for place, about in snap.protocols.items() if whole or place in places} | protocols
    issues = {}
    for issue in body["issues"]:  # worst first
        if issue["status"] in view.UNRESOLVED:
            issues.setdefault((issue["host"], issue["port"]), []).append(issue)
    # What only a finding names is a service as long as the issue is open.
    keys = {key for key, known in past.items() if known["scan"]} | issues.keys()
    aliases, last_aliases = _aliases(scans, lost)
    there = {}  # like `issues`, with the accepted ones: they tell what a service is, too
    for issue in body["issues"]:
        if issue["status"] not in ("fixed", "closed"):
            there.setdefault((issue["host"], issue["port"]), []).append(issue)
    marks = ws.records.get("assets") or {}
    several = len(scans) > 1
    assets = {asset["host"]: asset for asset in body["assets"]}
    until = {key: known["last_seen"] for key, known in past.items() if known["seen"] != service_history.HERE}
    certificates = _certificates(keys, sites, scans, {run.snapshot.name: run.health for run in ws.runs}, until)

    done = []
    # A port of None is software of the whole address, or an issue without a place to connect to.
    for host, port in sorted(key for key in keys if key[0] and key[1] and 0 < key[1] < 65536):
        key, asset = (host, port), assets.get(host, {})
        mine, found = asset.get("mine", {}), issues.get((host, port), [])
        known = past.get(key) or NO_SCAN
        # The other names are aliases. A host that is an address has no DNS answer: it is its own address.
        ips = sorted({ip for ip in (host, *(last_ips.get(key) or asset.get("ips", ()))) if cloud._is_ip(ip)})
        shown = sorted(sites.get(key, {}).values(), key=_preference)
        site = shown[0] if shown else {"url": "", "title": "", "status": None, "redirect": "", "server": "", "src": ""}
        since = known["first_seen"] or min(issue["first_seen"] for issue in found)  # only an issue knows of it
        tech = _named(software.get(key, ()))
        done.append(
            {
                "host": host,
                "port": port,
                "domain": registrable(host),
                "ips": ips,
                "network": next(filter(None, map(addresses.owner, ips)), None) or _network(ips, networks),
                # In order. None: there are some, but nobody knows their order. What only a finding names has no last look.
                "cname": last_aliases.get(key, []) if key in until and known["scan"] else aliases.get(host, []),
                **site,
                # The gallery shows one picture per service. Each site still names only its own picture.
                "src": next((page["src"] for page in shown if page["src"]), ""),
                "sites": shown,
                "tls": certificates[key],
                # They have no date of their own, and may be older than a website without encryption.
                "protocols": None if certificates[key]["state"] == "none" else protocols.get(f"{host}:{port}"),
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
                "mine": mine.get("state", ""),  # without an asset the newest scans missed the host, and nobody judges it now
                "tags": list(mine.get("tags", ())),
                "tracked": bool(mine.get("tracked")),  # a person added, answered or tagged it
                "cloud": (asset.get("cloud") or {}).get("verdict"),
                "first_seen": since,
                "last_seen": known["last_seen"] or max(issue["last_seen"] for issue in found),
                "new": several and since == scans[0].at,
                **{name: known[name] for name in ("seen", "seen_why", "changes", "changed_at")},
            }
        )
        done[-1] |= _labels(done[-1], asks.get(site["url"]), there.get(key, ()), marks.get(host, {}).get("hidden", ()))
    return done


def _aliases(scans, lost):
    """({host: its aliases}, {service: those of its host when it was last seen}), for scans with the newest first.

    A scan without an entry says nothing, so an older one stays. lost: {scan: the services it was the last to show}
    """
    found, last, open_ = {}, {}, set()
    for snap in scans:
        found = snap.aliases | found
        open_ |= lost.get(snap.name, set())
        for key in [key for key in open_ if key[0] in snap.aliases]:
            last[key] = snap.aliases[key[0]]
            open_.remove(key)
    return found, last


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


def _labels(row, login, findings, hidden):
    """The automatic labels, and apart from them those that a person called wrong for this host.

    `login`: whether a page there asks for a password. The row itself has the redirect."""
    found = labels.find({**row, "login": login}, findings)
    return {"labels": [label for label in found if label["id"] not in hidden],
            "hidden_labels": [label for label in found if label["id"] in hidden]}


def _certificates(keys, sites, scans, reports, until):
    """{(host, port): {state, why, at, and the facts of its certificate}}, for scans with the newest first.

    The newest scan decides whose certificate check looked at the place. `state` is one of read, silent (the check got
    no certificate, or did not come to this place), none (only websites without encryption) and unknown, with a code in
    `why` for those without facts. `before` of a silent place is what an older scan read there.
    until: {service: when it was last seen} for those that later scans didn't show. These say nothing about it.
    """
    found, waiting, silent, encrypted, unsure = {}, {key for key in keys if key[1]}, set(), {}, {}
    worked, gave_up = [], []  # when a check for certificates did, the newest first
    for snap in scans:
        if not waiting and not silent:
            break
        for key in list(silent):
            if older := snap.tls.get(f"{key[0]}:{key[1]}"):
                found[key]["before"] = {"at": snap.at, "not_after": older["not_after"]}
                silent.remove(key)
        checked = "certificate" in snap.modules
        # It counts as run, but not all places had their turn
        failed = checked and health.broke(reports[snap.name], "certificate")
        if checked:
            (gave_up if failed else worked).append(snap.at)
        web = {(site["host"], site["port"]) for site in snap.sites.values()}
        https = {(site["host"], site["port"]) for site in snap.sites.values() if site["url"].startswith("https:")}
        opened = {(row["host"], row["port"]) for row in snap.ports.values() if row["port"] == 443}
        seen = _seen(snap) if checked else set()
        for key in list(waiting):
            place, about = f"{key[0]}:{key[1]}", {"at": snap.at}  # no brackets around IPv6
            if checked and place in snap.tls:
                about |= {"state": "read", "why": "", **snap.tls[place]}
            elif checked and place in snap.silent:
                about |= {"state": "silent", "why": "failed" if failed else "no_certificate"}
                silent.add(key)
            elif failed or not checked:
                if key in https:
                    encrypted.setdefault(key, {"state": "unknown", "why": "failed" if failed else "not_since", "at": snap.at})
                if key in seen:
                    unsure.setdefault(key, snap.at)
                continue
            elif key not in seen:
                continue
            elif key in https or key in opened:  # as checks.places
                about |= {"state": "unknown", "why": "unreadable" if snap.tls_read else "old_scan"}
            elif key in encrypted:  # a newer scan saw it, so what this one says about websites is over
                about = encrypted[key]
            elif key in web or key in sites and all(url.startswith("http:") for url in sites[key]):
                about |= {"state": "none", "why": ""}
            else:
                about |= {"state": "unknown", "why": "no_website"}
            found[key] = about
            waiting.remove(key)
    for key in waiting:
        sound, broken = (next((at for at in ats if key not in until or at <= until[key]), None) for ats in (worked, gave_up))
        if key in encrypted and sound and encrypted[key]["at"] > sound:
            found[key] = encrypted[key]
            continue
        at = unsure.get(key) or sound or broken
        why = "no_scan" if not at else "no_website" if sound and key not in unsure else "failed"
        found[key] = {"state": "unknown", "why": why, "at": at}
    return found


def _network(ips, networks):
    """What cdncheck knows, in the words of ranges.owner. For addresses that are in no provider's list."""
    known = next((networks[ip] for ip in ips if networks.get(ip, {}).get("name")), None)
    return known and {"provider": known["name"], "region": "", "shared": known["kind"] != "cloud"}


def _seen(snap):
    """The services one scan saw."""
    places = [*snap.ports.values(), *snap.sites.values(), *snap.findings]
    return {(row["host"], row["port"]) for row in places} | service_history.software(snap).keys()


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
