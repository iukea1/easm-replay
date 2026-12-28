"""Everything the UI, the report and the exports show about one target, as plain dicts.

This module only arranges what it is given: no files, no database, no memory of other targets. The same State
feeds the browser, the printable report and the CSV files, so they can't disagree.
"""
import datetime as dt
from collections.abc import Callable
from dataclasses import dataclass, replace
from urllib.parse import quote, urlsplit

from . import KitError, cloud, family, kinds, model, owners, playbook, register, retire, rules, score, tickets, visual
from . import assets as owned
from .health import broke
from .modules import INVASIVE, LOUD
from .intel import Intel
from .ranges import Ranges
from .scope import Scope

UNRESOLVED = ("open", "unseen")  # "unseen" was not seen lately, but nothing shows that it was fixed
MAX_NODES = 250
MAX_ISSUES_PER_HOST = 6
# Stands in for the scope of a target that nobody may scan (yet).
NO_PERMISSION = Scope(name="", granted_by="", expires=dt.date.min, targets=[], max_intensity="passive")

# How BBOT's modules found something, in words. Anything else shows the module's own name.
SOURCES = {
    "certificate logs": "crt crt_db certspotter myssl censys_dns",
    "public name lists": "otx anubisdb bufferoverrun subdomainradar fullhunt trickest c99 leakix builtwith otilabs "
    "virustotal securitytrails rapiddns subdomaincenter dnsdumpster bevigil hackertarget chaos hunterio subfinder",
    "internet scan data": "shodan_dns shodan_idb ipneighbor",
    "web archive": "wayback urlscan",
    "public code": "github_codesearch github_org postman postman_download trufflehog",
    "DNS": "A AAAA CNAME MX NS SOA TXT SRV PTR host speculate dnsresolve dnsbimi dnscaa dnstlsrpt baddns",
    "name guessing": "dnsbrute dnsbrute_mutations dnscommonsrv",
    "zone transfer": "baddns_zone",
    "Microsoft tenant": "azure_tenant",
    "port scan": "portscan naabu",
    "similar name": "lookalike",
    "confirmed by you": "confirmed",
}
SOURCES = {module: words for words, modules in SOURCES.items() for module in modules.split()}
ON_PAGE = {"excavate": "link", "sslcert": "certificate", "http": "redirect", "robots": "robots.txt"}


@dataclass
class Workspace:
    """All that is known about one target of one tenant."""

    tenant: str
    target: str
    demo: bool
    kind: str
    description: str
    scope: Scope | None  # None: nobody gave permission yet
    now: dt.datetime
    runs: list  # register.Run, in any order
    register: dict
    records: dict  # kind -> body
    ruleset: rules.RuleSet
    intel: Intel
    ranges: Ranges
    others: list  # the scopes of the SAME tenant's other targets
    stopped: bool
    tickets: str | None  # the name of the ticket system
    analyst: str | None
    unproven: list  # targets entries that nobody proved to control
    picture: Callable  # (run, file) -> bytes or None
    signs: object = None  # a dict of this tenant alone, so that visual.compare reads each picture once


def iso(moment):
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if moment else None


def shot(tenant, target, scan, file):
    """The address the web service serves a screenshot at."""
    if not file:
        return ""
    return f"/api/tenants/{quote(tenant)}/targets/{quote(target)}/shots/{quote(scan)}/{quote(file)}"


def build(ws):
    """The State of one target."""
    return finish(ws, body(ws))


def finish(ws, shown):
    """The State from its `body`. Only this part depends on the time of day, stops and integrations."""
    return {"target": info(ws, summary(shown)), "generated": iso(ws.now), **shown, "demo": ws.demo}


def summary(shown):
    """The numbers about a target in the list of all targets."""
    unresolved = [i for i in shown["issues"] if i["status"] in UNRESOLVED]
    return {
        "open": len(unresolved),
        "new": sum(i["new"] for i in unresolved),
        "top_score": max((i["score"]["value"] for i in unresolved), default=0),
        "seeds": len(owned.seeds(shown["assets"])),
        "left_out": sum(not row["held"] for row in shown["excluded"]),
        "last_scan": shown["scans"][0]["at"] if shown["scans"] else None,
    }


def info(ws, numbers=None):
    """TargetInfo. Without `numbers` the counts are zero."""
    allowed = ws.scope
    window = allowed.limits if allowed else None
    expired = allowed.expired(ws.now.date()) if allowed else True
    return {
        "name": ws.target,
        "kind": "demo" if ws.demo and ws.kind == "owned" else ws.kind,
        "description": ws.description,
        "targets": allowed.targets if allowed else [],
        "granted_by": allowed.granted_by if allowed else "",
        "expires": allowed.expires.isoformat() if allowed else None,
        "expired": expired,
        "max_intensity": allowed.max_intensity if allowed else "passive",
        "limits": window
        and {
            "summary": window.summary,
            "open": window.is_open(ws.now),
            "next_change": iso(window.next_change(ws.now)),
            "max_rate": window.max_rate,
        },
        "stopped": ws.stopped,
        "unproven": list(ws.unproven),
        # The hours of `limits` are not counted: they pass by themselves. The companies of a demo do not exist.
        "can_scan": not (expired or ws.stopped or ws.unproven or ws.demo),
        "open": 0,
        "new": 0,
        "top_score": 0,
        "seeds": 0,
        "left_out": 0,
        "tickets": "Demo" if ws.demo else ws.tickets,
        "analyst": ws.analyst or ("Demo" if ws.demo else None),
        "last_scan": None,
        **(numbers or {}),
    }


def _finished(runs):
    """The Snapshots of finished scans, oldest first. Proof-of-fix scans look at one place only, so they don't count."""
    found = [run.snapshot for run in runs if run.snapshot.finished]
    return sorted((s for s in found if not s.profile.startswith(model.VERIFY)), key=lambda s: (s.stamp, s.name))


def report_runs(runs, marks, targets=()):
    """Remove denied hosts before replaying counts, issues and changes. Never edit cached evidence.

    Keep the DNS answers of other hosts for the scan exclusion check. The ownership record itself
    remains available to undo a denial and to enforce it even after the host disappears.
    """
    if not any(answer.get("mine") == "no" for answer in marks.values()):
        return runs

    denied = owned.not_ours(targets, marks)

    def visible(row):
        return not denied(row["host"])

    def allowed(place):  # "host:port"
        return not denied(place.rpartition(":")[0])

    def filtered(snap):
        aliases = {host: names and [name for name in names if not denied(name)]
                   for host, names in snap.aliases.items() if not denied(host)}
        hosts = {key: row for key, row in snap.hosts.items() if not denied(key)}
        # A host can be an address itself, and then only its ports and findings tell of it.
        left = {ip for row in hosts.values() for ip in row["ips"]} | {host for host in _hosts(snap) if not denied(host)}
        return replace(
            snap,
            hosts=hosts,
            ports={key: row for key, row in snap.ports.items() if visible(row)},
            sites={key: row for key, row in snap.sites.items() if visible(row)},
            tech=[row for row in snap.tech if visible(row)],
            findings=[row for row in snap.findings if not owned.finding_denied(row, denied)],
            certificates=[row for row in snap.certificates if visible(row)],
            silent=frozenset(filter(allowed, snap.silent)),
            tls={key: row for key, row in snap.tls.items() if allowed(key)},
            protocols={key: row for key, row in snap.protocols.items() if allowed(key)},
            aliases={host: names for host, names in aliases.items() if names != []},  # None: the order is unknown
            networks={address: row for address, row in snap.networks.items() if address in left and not denied(address)},
        )

    return [replace(run, snapshot=filtered(run.snapshot)) for run in runs]


def _history(runs):
    """(summaries of all finished scans, Snapshots still needed), both newest first.

    Only the newest scan of each profile, and the one before the very newest, are needed whole.
    """
    summaries, whole, kept = [], [], {}
    for snap in reversed(_finished(runs)):
        summaries.append({"profile": snap.profile, "at": snap.at, "hosts": _hosts(snap)})
        wanted = 2 if snap.profile == summaries[0]["profile"] else 1
        if kept.get(snap.profile, 0) < wanted:
            whole.append(snap)
            kept[snap.profile] = kept.get(snap.profile, 0) + 1
    return summaries, whole


def _hosts(snap):
    others = [*snap.ports.values(), *snap.sites.values(), *snap.findings]
    return frozenset(snap.hosts) | {row["host"] for row in others if row["host"]}


def body(ws):
    """The part of the State that follows from the scans, the decisions, the records, the proofs and the date alone."""
    allowed, issues = ws.scope or NO_PERMISSION, ws.register
    known, records, today = ws.intel, ws.records, ws.now.date()
    summaries, snaps = _history(ws.runs)
    rated = sorted(
        (_rated(issue, known, ws.ruleset, allowed.targets) for issue in issues["issues"].values()),
        key=lambda i: (-i["score"]["value"], i["name"], i["place"]),
    )
    newest = {}
    for snap in snaps:
        newest.setdefault(snap.profile, snap)
    assets = _assets(ws, allowed, summaries, list(newest.values()), rated)
    matched = cloud.compare(
        records.get("cloud") or {}, assets, allowed.targets, summaries[0]["at"] if summaries else None, ws.ranges
    )
    marks = records.get("assets") or {}
    denied = owned.not_ours(allowed.targets, marks)
    if matched:
        matched["unseen"] = [row for row in matched["unseen"] if not denied(row["name"])]
    for asset in assets:
        asset["cloud"] = matched["hosts"].get(asset["host"]) if matched else None
    certificates = [c for snap in newest.values() for c in snap.certificates]
    midnight = dt.datetime.combine(today, dt.time(), dt.timezone.utc)  # the same all day, like the rest of this part
    related = family.build(records.get("family") or {}, allowed, certificates, ws.others, now=midnight)
    discovered = tree(ws.target, allowed, assets, rated)
    unresolved = [i for i in rated if i["status"] in UNRESOLVED]
    assets = owned.gather(
        assets, marks, certificates=certificates, companies=related["companies"], others=ws.others,
        ranges=cloud.with_own(records.get("cloud") or {}, ws.ranges),
        unproven=() if ws.demo else ws.unproven,  # the companies of a demo do not exist
    )  # fmt: skip
    assets = owned.judge(allowed, assets, unresolved, related["domains"], marks, midnight)
    excluded = owned.leave_out(allowed, assets)
    # Preserve aliases through leave_out so a denial also blocks seeds pointing at that address.
    if any(answer.get("mine") == "no" for answer in marks.values()):
        for asset in assets:
            asset["ips"] = [place for place in asset["ips"] if not denied(place)]
    answers = {a["host"]: a["mine"]["state"] for a in assets if a["mine"]["tracked"]}
    related["domains"] = [d for d in related["domains"] if not denied(d["domain"])]
    for domain in related["domains"]:
        if answers.get(domain["domain"]) == "confirmed":
            domain.update(certainty="yours", why=["You confirmed it", *domain["why"]])
    who = owners.assign(records.get("owners") or {}, rated, assets)
    paths = kinds.paths(unresolved, assets, allowed.targets)
    opened, on = records.get("tickets") or {}, {}
    for path in paths:
        for issue in {path["start"], *path["others"]}:
            on.setdefault(issue, []).append(path["id"])
    for issue in rated:
        states = issues.get("states", {}).get(issue["id"], [])
        if states and states[-1][1] == "closed":
            issue["manual"] = True
        for previous, current in zip(states, states[1:]):
            if previous[1] in ("fixed", "closed") and current[1] not in ("fixed", "closed"):
                issue["opened_at"] = current[0]
        issue["paths"] = on.get(issue["id"], [])
        issue["ticket"] = tickets.about(opened.get(issue["id"]), issue)
    scans = sorted(issues["scans"], key=lambda s: s["at"], reverse=True)
    health = scans[0]["health"] if scans else {"ok": True, "failed": {}, "skipped": {}, "blind": []}
    if damaged := len(issues.get("unreadable", ())):
        health = {**health, "blind": [*health["blind"], f"{damaged} scan(s) could not be read"]}
    whole = _finished(ws.runs)
    return {
        "intel_updated": known.updated,
        "issues": rated,
        "assets": assets,
        "excluded": excluded,
        "map": discovered,
        "cloud": matched and {key: value for key, value in matched.items() if key != "hosts"},
        "family": related,
        "paths": paths,
        "owners": who,
        "controls": kinds.controls(rated),
        "health": health,
        "trend": register.trend(issues),
        "time_to_fix": register.time_to_fix(issues),
        "changes": _changes(snaps, scans, rated, {run.snapshot.name: run.left_out for run in ws.runs}),
        "scans": scans,
        "retire": [
            {**row, "src": shot(ws.tenant, ws.target, row["scan"], row["screenshot"])}
            for row in retire.candidates(whole, issues, allowed)
        ],
        "visual": [_with_shots(ws, row) for row in visual.compare(whole, ws.picture, ws.signs)],
    }


def needs_confirm(issue):
    """A recheck runs the module that found the issue, and those that led to it. An owner confirms attack-like or loud ones."""
    return not (INVASIVE | LOUD).isdisjoint({issue["module"], *(step["module"] for step in issue["path"])})


def _rated(issue, known, ruleset, domains):
    likely = [value for cve in issue["cves"] if (value := known.likelihood(cve)) is not None]
    return {
        **issue,
        "path": labelled(issue["path"], domains),
        "score": score.rate(issue, known),
        "exploited": any(known.exploited(cve) for cve in issue["cves"]),
        "likelihood": max(likely, default=None),
        "playbook": playbook.guide(issue, ruleset),
        "needs_confirm": needs_confirm(issue),
    }


def _with_shots(ws, row):
    def with_src(side):
        return {**side, "src": shot(ws.tenant, ws.target, side["scan"], side["file"])}

    return {**row, "before": with_src(row["before"]), "after": with_src(row["after"])}


def _inventory_difference(one, other, skipped):
    return {
        "hosts": sorted(host for host in one.hosts.keys() - other.hosts.keys() if not skipped(host)),
        "ports": sorted(port for port in one.ports.keys() - other.ports.keys() if not skipped(one.ports[port]["host"])),
    }


def _changes(snaps, scans, issues, left_out):
    """New and gone since the scan before, for the same profile. What the other scan left out is neither."""
    empty = {"hosts": [], "ports": [], "findings": []}
    pair = [s for s in snaps if s.profile == snaps[0].profile][:2]
    if len(pair) < 2:
        return {"since": None, "new": empty, "gone": dict(empty)}
    health = {row["name"]: row["health"] for row in scans}
    titles = {issue["id"]: issue["playbook"]["title"] for issue in issues}

    def only_in(one, other):
        """What one scan saw and the other did not, although it looked."""
        state = health.get(other.name, {"failed": {}, "skipped": {}})
        looked = (set(other.modules) | register.ALWAYS_ON) - set(state["skipped"])
        known, skipped = {f["id"] for f in other.findings}, left_out[other.name].by
        missing = [
            f
            for f in one.findings
            if f["id"] not in known
            and not skipped(f["host"])
            and f["module"] in looked
            and not broke(state, f["module"])
            and not (f["module"] == "certificate" and f["place"] in other.silent)
        ]
        missing.sort(key=lambda f: (-model.SEVERITIES.index(f["severity"]), f["host"], f["id"]))
        return {
            **_inventory_difference(one, other, skipped),
            "findings": [
                {"id": f["id"], "title": titles.get(f["id"], f["name"]), "host": f["host"], "severity": f["severity"]}
                for f in missing
            ],
        }

    new, old = pair
    return {"since": old.at, "new": only_in(new, old), "gone": only_in(old, new)}


def _assets(ws, allowed, summaries, snaps, issues):
    """One row per host. Profiles see different things, so the newest scan of each one counts."""
    rows = {}

    def row(host, path):
        if host not in rows:
            rows[host] = {"host": host, "ips": set(), "ports": set(), "sites": {}, "tech": {}, "path": path}
        return rows[host]

    for snap in snaps:  # newest first, so newer details win
        for host, seen in snap.hosts.items():
            row(host, seen["path"])["ips"].update(seen["ips"])
        for seen in snap.ports.values():
            row(seen["host"], seen["path"])["ports"].add(seen["port"])
        for origin, site in snap.sites.items():
            found = row(site["host"], site["path"])
            found["ports"].add(site["port"])
            shown = {key: site[key] for key in ("url", "title", "status")}
            old = found["sites"].setdefault(origin, {**shown, "screenshot": ""})
            old["screenshot"] = old["screenshot"] or shot(ws.tenant, ws.target, snap.name, site["screenshot"])
        for tech in snap.tech:
            if tech["host"]:
                row(tech["host"], [])["tech"].setdefault((tech["name"], tech["version"]))

    first, last = {}, {}
    for summary in summaries:  # newest first
        for host in summary["hosts"]:
            first[host] = summary["at"]
            last.setdefault(host, summary["at"])
    several = len(summaries) > 1
    unresolved = {}
    for issue in issues:
        if issue["status"] in UNRESOLVED:
            unresolved.setdefault(issue["host"], []).append(issue["score"]["value"])
    done = []
    for host, found in rows.items():
        if not host:
            continue
        done.append(
            {
                "host": host,
                "ips": sorted(found["ips"]),
                "ports": sorted(p for p in found["ports"] if p),
                "sites": list(found["sites"].values()),
                "tech": [{"name": name, "version": version} for name, version in sorted(found["tech"])],
                "first_seen": first.get(host),
                "last_seen": last.get(host),
                "new": several and first.get(host) == summaries[0]["at"],
                "open_issues": len(unresolved.get(host, [])),
                "top_score": max(unresolved.get(host, []), default=0),
                "path": labelled(found["path"], allowed.targets),
            }
        )
    return sorted(done, key=lambda a: (-a["top_score"], -a["open_issues"], a["host"]))


# How things were found

# Whole phrases for the sources above, for the steps of one path.
LISTED = {
    "certificate logs": "Listed in certificate logs",
    "public name lists": "Listed in public name lists",
    "internet scan data": "Seen in internet scan data",
    "web archive": "Seen in the web archive",
    "public code": "Named in public code",
    "DNS": "Named in the DNS record",
    "name guessing": "Found by guessing names",
    "zone transfer": "Listed in a zone transfer",
    "Microsoft tenant": "Listed in the Microsoft tenant",
    "similar name": "Registered with a similar name",
    "confirmed by you": "Added by you",
}
MENTIONED = {
    "link": "Linked on",
    "certificate": "Named in the certificate of",
    "redirect": "Redirected from",
    "robots.txt": "Listed in robots.txt of",
}
REACHED = {
    "URL": "Website opened",
    "URL_UNVERIFIED": "Link found on the page",
    "URL_HINT": "Address guessed",
    "HTTP_RESPONSE": "Page read",
    "IP_ADDRESS": "Address looked up",
    "TECHNOLOGY": "Software recognized",
    "PROTOCOL": "Service recognized",
    "FINDING": "Problem found",
    "WEBSCREENSHOT": "Screenshot taken",
    "STORAGE_BUCKET": "Cloud storage found",
    "CODE_REPOSITORY": "Code repository found",
    "FILESYSTEM": "File downloaded",
    "WEB_PARAMETER": "Input field found",
}


def _short(host, domains):
    """"www" instead of "www.example.com", when example.com is a target."""
    for domain in sorted(domains, key=len, reverse=True):
        if host.endswith(f".{domain}"):
            return host[: -len(domain) - 1]
    return host


def labelled(path, domains):
    """The path with a `label` on every step: a few plain words for how it was reached."""
    steps, before = [], ""  # the host the scan was at
    for step in path:
        host = _step_host(step)
        steps.append({**step, "label": _label(step, _short(before, domains) if before != host else "")})
        before = host or before
    return steps


def _label(step, before):
    kind, module = step["type"], step["module"]
    if module == "SEED":
        return "Listed in the permission"
    if kind == "OPEN_TCP_PORT":
        port = step["value"].rpartition(":")[2]
        return f"Answers on port {port}" if port else "Answers on a port"
    if kind == "DNS_NAME":
        if module in ON_PAGE:
            return f"{MENTIONED[ON_PAGE[module]]} {before or 'its own page'}"
        return LISTED.get(SOURCES.get(module), f"Found by {module}" if module else "Name found")
    return REACHED.get(kind, kind.replace("_", " ").capitalize() + " found")


# The map


def _step_host(step):
    value = step["value"]
    if "://" in value:
        return urlsplit(value).hostname or ""
    if step["type"] == "OPEN_TCP_PORT":
        return value.rpartition(":")[0]
    return value


def found_through(host, path, known):
    """(host it was found through or None, short words for how)."""
    before = [h for h in map(_step_host, path[:-1]) if h in known and h != host]
    parent = before[-1] if before else None
    # The host itself can appear several times in its own path; how it first appeared counts.
    first = next((s for s in path if _step_host(s) == host), path[-1] if path else None)
    if not first or first["module"] == "SEED":
        return parent, "starting point"
    module = first["module"]
    if module in ON_PAGE:
        return parent, ON_PAGE[module] + (f" on {parent}" if parent else "")
    return parent, SOURCES.get(module, module.replace("_", " ") or "DNS")


def _parents(rows):
    """{host: (parent or None, via)}, guaranteed to be free of loops."""
    known = {row["host"] for row in rows}
    links = {row["host"]: found_through(row["host"], row["path"], known) for row in rows}
    for host in links:
        seen, at = {host}, links[host][0]
        while at:
            if at in seen:  # two scans can disagree about who led to whom
                links[host] = (None, links[host][1])
                break
            seen.add(at)
            at = links[at][0]
    return links


def tree(name, allowed, assets, issues):
    """The discovery tree, with at most about MAX_NODES nodes.

    Hosts with problems come first, then the hosts that led to most others. `more` counts
    the hosts that are left out.
    """
    problems = {}
    for issue in issues:
        if issue["status"] in UNRESOLVED:
            problems.setdefault(issue["host"] or next(iter(allowed.targets), name), []).append(issue)
    rows = {a["host"]: a for a in assets}
    for host, found in problems.items():  # the scan that saw this host may be gone, or it is a lookalike domain
        blank = {"host": host, "path": found[0]["path"], "sites": [], "new": found[0]["new"]}
        rows.setdefault(host, {**blank, "top_score": found[0]["score"]["value"]})
    links = _parents(rows.values())
    children = {}
    for parent, _ in links.values():
        children[parent] = children.get(parent, 0) + 1

    root = {"id": "root", "kind": "root", "label": name, "parent": None, "via": "permission"}
    nodes = {"root": {**root, "score": 0, "new": False, "issue_id": None, "host": None}}

    def add(kind, key, label, parent, via, score, new, host, issue_id=None):
        nodes[f"{kind}:{key}"] = {
            "id": f"{kind}:{key}",
            "kind": kind,
            "label": label,
            "parent": parent,
            "via": via,
            "score": score,
            "new": new,
            "issue_id": issue_id,
            "host": host,
        }

    def add_host(host):
        """Add a host after everything between it and the root, so parents come first in the list."""
        missing = []
        while host and f"host:{host}" not in nodes:
            missing.append(host)
            host = links[host][0]
        for host in reversed(missing):
            (parent, via), row = links[host], rows[host]
            add("host", host, host, f"host:{parent}" if parent else "root", via, row["top_score"], row["new"], host)

    def add_site(site, row):
        origin = model.origin(site["url"])
        if f"site:{origin}" not in nodes:
            label, parent = site["title"] or origin, f"host:{row['host']}"
            add("site", origin, label, parent, "web server", 0, row["new"], row["host"])
        return f"site:{origin}"

    order = sorted(rows.values(), key=lambda a: (-a["top_score"], -children.get(a["host"], 0), a["host"]))
    for row in order:
        if len(nodes) >= MAX_NODES:
            break
        add_host(row["host"])
        sites = {model.origin(site["url"]): site for site in row["sites"]}
        for issue in problems.get(row["host"], [])[:MAX_ISSUES_PER_HOST]:
            site = sites.get(model.origin(issue["url"])) if issue["url"] else None
            parent = add_site(site, row) if site else f"host:{row['host']}"
            add("issue", issue["id"], issue["name"], parent, issue["module"], issue["score"]["value"],
                issue["new"], row["host"], issue["id"])  # fmt: skip
    for row in order:  # sites without problems only fill the room that is left
        for site in row["sites"]:
            if f"host:{row['host']}" in nodes and len(nodes) < MAX_NODES:
                add_site(site, row)
    shown = sum(node["kind"] == "host" for node in nodes.values())
    return {"nodes": list(nodes.values()), "more": len(rows) - shown}


def compare_runs(tenant, target, runs, before, after, picture, signs=None):
    """Compare observations at two endpoints. A missing finding needs independent proof of a fix."""
    by_name = {r.snapshot.name: r for r in runs if r.snapshot.target == target}
    snapshots = list(reversed(_finished(by_name.values())))
    if not before and not after:
        counts = {}
        for snap in snapshots:
            counts[snap.profile] = counts.get(snap.profile, 0) + 1
        profile = next((s.profile for s in snapshots if counts[s.profile] >= 2), None)
        if not profile:
            return None
        after, before = [s.name for s in snapshots if s.profile == profile][:2]
    pair = [s for s in snapshots if s.name in (before, after)]
    if len(pair) != 2 or pair[0].name != after or pair[0].profile != pair[1].profile:
        raise KitError('choose two finished scans in date order with the same profile')
    new, old = pair
    result = []
    for side, source, other in [('new', new, old), ('gone', old, new)]:
        inventory = _inventory_difference(source, other, by_name[other.name].left_out.by)
        for kind, labels in inventory.items():
            result.extend({'side': side, 'kind': kind, 'label': label} for label in labels)
    for host in sorted(old.hosts.keys() & new.hosts.keys()):
        was, now = (s.hosts[host]['ips'] for s in (old, new))
        if was and now and was != now:
            result.append({'side': 'changed', 'kind': 'addresses', 'label': host,
                           'before': ', '.join(was), 'after': ', '.join(now)})
    for origin in sorted(old.sites.keys() & new.sites.keys()):
        was, now = (s.sites[origin] for s in (old, new))
        if was['url'] == now['url'] and was['status'] and now['status'] and was['status'] != now['status']:
            result.append({'side': 'changed', 'kind': 'http', 'label': model.mask(now['url']),
                           'before': str(was['status']), 'after': str(now['status'])})
    # Include gaps too, even when the newer scan skipped a check. Never call those fixes.
    judge = register.judge_absence(by_name[before], by_name[after])
    for side, source, other in [('new', new, old), ('gone', old, new)]:
        seen = {f['id'] for f in other.findings}
        for f in source.findings:
            if f['id'] in seen:
                continue
            row = {'side': side, 'kind': 'findings', 'id': f['id'], 'label': f['name'],
                   'host': f['host'], 'severity': f['severity']}
            if side == 'gone':
                verdict, why = judge(f)
                if verdict == 'fixed':
                    row['side'] = 'fixed'
                else:
                    row['why'] = why or 'The later scan did not repeat the same checks'
            elif (by_name[before].left_out.by(f['host']) or broke(by_name[before].health, f['module'])
                  or f['module'] in by_name[before].health['skipped']
                  or f['module'] not in register.ALWAYS_ON and f['module'] not in old.modules):
                row['why'] = 'The earlier scan had a coverage gap'
            result.append(row)
    for change in visual.compare(pair, picture, signs):
        sides = {key: {**change[key], 'src': shot(tenant, target, change[key]['scan'], change[key]['file'])}
                 for key in ('before', 'after')}
        result.append({'side': 'visual', 'kind': 'sites', 'label': change['summary'], **change, **sides})
    return {'before': before, 'after': after, 'rows': result}
