"""One row per service (host and port) of a target, for the inventory: plain JSON, from the scans and the State.

Like view.py, this module only arranges what it is given.
"""
from . import cloud, health, model, view
from .scope import registrable


def rows(ws, body):
    """The rows, sorted by host and port. `body` is view.body(ws)."""
    scans = view._finished(ws.runs)[::-1]  # newest first
    newest = {}
    for snap in scans:
        newest.setdefault(snap.profile, snap)
    sites, software, aliases, networks, protocols, keys = {}, {}, {}, {}, {}, set()
    for snap in newest.values():  # newest first, so newer details win
        keys.update((seen["host"], seen["port"]) for seen in snap.ports.values())
        for origin, site in snap.sites.items():
            found = sites.setdefault((site["host"], site["port"]), {})
            shown = {key: site[key] for key in ("url", "title", "status", "redirect", "server")}
            old = found.setdefault(origin, {**shown, "src": ""})
            old["src"] = old["src"] or view.shot(ws.tenant, ws.target, snap.name, site["screenshot"])
        # Only the newest scan that saw software on a service counts, or a patched server would keep its old version.
        for key, names in _software(snap).items():
            software.setdefault(key, names)
        for host in snap.hosts:  # without an entry nothing is known, which is not the same as having no alias
            aliases.setdefault(host, snap.aliases.get(host, []))
        networks = snap.networks | networks
        protocols = snap.protocols | protocols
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
    several = len(scans) > 1
    assets = {asset["host"]: asset for asset in body["assets"]}
    addresses = cloud.with_own(ws.records.get("cloud") or {}, ws.ranges)
    certificates = _certificates(keys, sites, scans, {run.snapshot.name: run.health for run in ws.runs})

    done = []
    # A port of None is software of the whole address, or an issue without a place to connect to.
    for host, port in sorted(key for key in keys if key[0] and key[1] and 0 < key[1] < 65536):
        key, asset = (host, port), assets.get(host, {})
        mine, found = asset.get("mine", {}), issues.get((host, port), [])
        # The other names are aliases. A host that is an address has no DNS answer: it is its own address.
        ips = sorted({ip for ip in (host, *asset.get("ips", ())) if cloud._is_ip(ip)})
        shown = sorted(sites.get(key, {}).values(), key=_preference)
        site = shown[0] if shown else {"url": "", "title": "", "status": None, "redirect": "", "server": "", "src": ""}
        since = first.get(key) or min(issue["first_seen"] for issue in found)  # only an issue knows of it
        done.append(
            {
                "host": host,
                "port": port,
                "domain": registrable(host),
                "ips": ips,
                "network": next(filter(None, map(addresses.owner, ips)), None) or _network(ips, networks),
                "cname": aliases.get(host, []),  # in order. None: there are some, but nobody knows their order
                **site,
                "sites": shown,
                "tls": certificates[key],
                "protocols": protocols.get(f"{host}:{port}"),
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
                "last_seen": last.get(key) or max(issue["last_seen"] for issue in found),
                "new": several and since == scans[0].at,
            }
        )
    return done


def _certificates(keys, sites, scans, reports):
    """{(host, port): {state, why, at, and the facts of its certificate}}, for scans with the newest first.

    The newest scan decides whose certificate check looked at the place. `state` is one of read, silent (it gave no
    certificate), none (only websites without encryption) and unknown, with a code in `why` for those without facts.
    """
    found, waiting, unsure, sound, broken = {}, {key for key in keys if key[1]}, {}, None, None
    for snap in scans:
        if "certificate" not in snap.modules or not waiting:
            continue
        failed = health.broke(reports[snap.name], "certificate")  # it counts as run, but not all places had their turn
        sound, broken = (sound, broken or snap.at) if failed else (sound or snap.at, broken)
        seen, http = _seen(snap), {(site["host"], site["port"]) for site in snap.sites.values()}
        https = {(site["host"], site["port"]) for site in snap.sites.values() if site["url"].startswith("https:")}
        https |= {(row["host"], row["port"]) for row in snap.ports.values() if row["port"] == 443}  # as checks.places
        for key in list(waiting):
            place, about = f"{key[0]}:{key[1]}", {"at": snap.at}  # no brackets around IPv6
            if place in snap.tls:
                about |= {"state": "read", "why": "", **snap.tls[place]}
            elif place in snap.silent:
                about |= {"state": "silent", "why": "no_answer"}
            elif key not in seen:
                continue
            elif failed:
                unsure.setdefault(key, snap.at)
                continue
            elif key in https:
                about |= {"state": "unknown", "why": "unreadable" if snap.tls_read else "old_scan"}
            elif key in http or key in sites and all(url.startswith("http:") for url in sites[key]):
                about |= {"state": "none", "why": ""}
            else:
                about |= {"state": "unknown", "why": "no_website"}
            found[key] = about
            waiting.remove(key)
    for key in waiting:
        at = unsure.get(key) or sound or broken
        why = "no_scan" if not at else "no_website" if sound and key not in unsure else "failed"
        found[key] = {"state": "unknown", "why": why, "at": at}
    return found


def _network(ips, networks):
    """What cdncheck knows, in the words of ranges.owner. For addresses that are in no provider's list."""
    known = next((networks[ip] for ip in ips if networks.get(ip, {}).get("name")), None)
    return known and {"provider": known["name"], "region": "", "shared": known["kind"] != "cloud"}


def _software(snap):
    """{(host, port or None): {(name, version)}} of one scan."""
    found = {}
    for tech in snap.tech:
        # The address of the page says the port. Not urlsplit again: an origin with IPv6 has no brackets.
        port = int(model.origin(tech["url"]).rpartition(":")[2]) if tech["url"] else tech["port"]
        found.setdefault((tech["host"], port), set()).add((tech["name"], tech["version"]))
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
    return [{"name": name, "version": version} for name, version in sorted(software)]
