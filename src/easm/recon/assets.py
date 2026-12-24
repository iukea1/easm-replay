"""Which assets are ours: what people said, how sure we are, and where the next scan starts.

A person can tag, confirm or reject an asset, and that always counts. For the rest, two questions are answered apart:

  name    is this name (or address) ours? A proven permission says so
  server  whose is the machine behind it? The permission can't tell, as a name can point anywhere. An approved
          network or a cloud account shows that it is ours, and a known service or supplier that it is not

Only when both are ours is the asset verified. Our name on somebody else's server is `vendor`. Everything else is
`unsure`, a question for a person: evidence that is weak, missing or contradicts itself never decides, and nothing
but a person's answer rejects an asset. The points say how much is known and decide nothing.

Assets are extra starting points (BBOT calls them seeds) for normal scans when a person confirmed them, or when the
name is ours and answered lately. Whose server it is doesn't matter for that, as long as nothing warns that a
stranger may have it.

Being ours is no permission. Only assets that the permission covers become seeds, and the gate checks
that again on its own. Others are tracked, and wait until somebody adds them to a permission.
What a person rejected is left out of the next scan, see `leave_out`.

The record is {host: {mine: "yes", "no" or "", tags, at}}, only for assets that somebody touched.
"""

import datetime as dt
import ipaddress

from . import KitError, cloud, model
from .diff import VERIFY
from .family import _key, registered
from .scope import HOST, Border
from .score import TAKEOVER

SCORING = "ownership-2"  # change it with every change of the rules below, so that measurements can name them
AUTO = 80  # verified assets have at least that many points, and assets that need a person have less
RECENT = dt.timedelta(days=60)
MAX_TRACKED, MAX_SEEDS, MAX_TAGS = 5000, 5000, 10
ORIGINS = "origins.json"  # a file of a run: how its seeds were found in earlier scans
LOOK_BACK = 10  # scans to search for that
PROVEN, UNPROVEN = 60, 40  # points for a name in the permission
FAMILY = {"yours": 60, "likely": 45, "possible": 25}  # and for one of a company that belongs to us
# Services that run the machines themselves: a name that leads there is on a vendor's server, whoever has the account.
# Only names that are sure. Clouds are missing on purpose, because a machine there can be ours (see cloud.ENDPOINTS),
# and so are dynamic DNS names, which lead to anybody's machine.
SERVICES = set("""
    github.io gitlab.io bitbucket.io blogspot.com wordpress.com herokuapp.com herokudns.com herokussl.com netlify.app
    netlify.com vercel.app vercel-dns.com pages.dev workers.dev web.app firebaseapp.com myshopify.com wixsite.com
    wixdns.net weebly.com squarespace.com webflow.io framer.app framer.website carrd.co ghost.io substack.com
    tumblr.com wpengine.com wpenginepowered.com pantheonsite.io kinsta.cloud notion.site gitbook.io readme.io fly.dev
    onrender.com surge.sh railway.app readthedocs.io zendesk.com freshdesk.com atlassian.net statuspage.io
    salesforce.com force.com service-now.com okta.com auth0.com sharepoint.com
""".split())  # fmt: skip
# Networks that stand in front of other servers. What is behind them can still be ours.
EDGES = set("""
    cdn.cloudflare.net fastly.net fastlylb.net akamaized.net edgekey.net edgesuite.net akamaiedge.net b-cdn.net
""".split())  # fmt: skip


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


# What there is to go by


def _tracked(rows, marks):
    """The rows, and one for every asset that is tracked but in no scan."""
    known = {row["host"] for row in rows}
    step = {"type": "DNS_NAME", "module": "confirmed", "text": "", "label": "Added by you"}
    blank = {"ips": [], "ports": [], "sites": [], "tech": [], "first_seen": None, "last_seen": None, "new": False,
             "open_issues": 0, "top_score": 0, "cloud": None}  # fmt: skip
    return rows + [{"host": h, **blank, "path": [{**step, "value": h}]} for h in sorted(set(marks) - known)]


def gather(rows, marks, *, certificates=(), companies=(), others=(), ranges=None, unproven=()):
    """The rows, also of tracked assets, each with the `evidence` that `judge` needs and takes away again.

    `companies` are those of family.build, `others` the scopes of the SAME tenant's other targets, and `unproven` the
    entries of the permission that nobody proved. The evidence is {
      unproven,
      suppliers: {address or alias: the supplier's target},
      known: [aliases in other targets that are ours],
      providers: {address: ranges.owner of it},
      certificates: [{org, ours: True, False or None for "can't tell", domains}]}. Whatever is missing says nothing.
    """
    ours = {_key(c["name"]) for c in companies if c["status"] != "sold"}
    issued = {}
    for cert in certificates:
        org = cert.get("org") or ""
        about = {"org": org, "ours": _key(org) in ours if org and ours else None, "domains": cert.get("domains") or []}
        if about not in (found := issued.setdefault(cert["host"], [])):
            found.append(about)
    anywhere = Border([entry for scope in others for entry in scope.targets])  # one look instead of one per target
    rows = _tracked(rows, marks)
    for row in rows:
        places = row["ips"]
        elsewhere = [(p, s) for p in places if anywhere.covering(p) for s in others if s.border.in_scope(p)]
        row["evidence"] = {
            "unproven": list(unproven),
            "suppliers": {p: s.name for p, s in elsewhere if s.kind == "supplier"},
            "known": sorted({p for p, s in elsewhere if s.kind != "supplier" and not cloud._is_ip(p)}),
            "providers": {p: found for p in places if ranges and cloud._is_ip(p) and (found := ranges.owner(p))},
            "certificates": issued.get(row["host"], []),
        }
    return rows


# How sure

YOURS, VENDOR, UNSURE = "yours", "vendor", "unsure"


def _name(covered, unproven, related):
    """(whose name it is, [(points, text)])"""
    if covered:
        text = f"In your permission, as part of {covered}"
        if covered in unproven:
            return UNSURE, [(UNPROVEN, text), (0, f"Nobody has proven control of {covered}")]
        return YOURS, [(PROVEN, text)]
    if not related:
        return UNSURE, []
    more = [(10, text) for text in related["why"][1:2] if related["certainty"] == "likely"]
    # "yours" is what a person entered. Public lists and certificates only suggest.
    whose = YOURS if related["certainty"] == "yours" else UNSURE
    return whose, [(FAMILY[related["certainty"]], related["why"][0]), *more]


def _below(name, domains):
    labels = name.split(".")
    return any(".".join(labels[start:]) in domains for start in range(len(labels)))


def _alias(name, evidence, border, related):
    """What a DNS alias says about the server: (VENDOR, "edge", "stranger" or "" for nothing, points, text)."""
    if name in evidence.get("suppliers", {}) or border.in_scope(name) or name in evidence.get("known", ()):
        return "", 0, ""
    known = cloud._endpoint(name)
    if _below(name, EDGES) or known and known[1] == "CDN":
        return "edge", 0, f"It points to {name}, which stands in front of many customers"
    if _below(name, SERVICES):
        return VENDOR, 0, f"It points to {name}, a service of someone else"
    if known:
        return "", 0, f"It points to {name} at {cloud.NAMES[known[0]]} ({known[1]}), in an unknown account"
    if (registered(name) or name) in related:
        return "", 0, ""
    return "stranger", -10, f"It points to {name}, a domain that is not known as yours"


def _server(row, allowed, related, unproven, evidence):
    """(whose server it is, [(points, text)]) of a host that answered in a recent scan."""
    border, verdict = allowed.border, (row.get("cloud") or {}).get("verdict")
    places = sorted(set(row["ips"]) | ({row["host"]} if cloud._is_ip(row["host"]) else set()))
    ips = [p for p in places if cloud._is_ip(p)]
    aliases = [p for p in places if not cloud._is_ip(p) and p != row["host"]]
    signs, found = [], set()

    networks = {ip: border.covering(ip) for ip in ips if border.in_scope(ip)}
    networks = {ip: network for ip, network in networks.items() if network not in unproven}
    if ips and len(networks) == len(ips):
        found.add(YOURS)
        signs.append((40, f"Its address is in your network {networks[ips[0]]}"))
    elif networks:
        signs.append((0, "Only some of its addresses are in your networks"))
    if verdict == "yours":
        found.add(YOURS)
        signs.append((40, "It is in your cloud account"))
    elif verdict == "missing":
        found.add(UNSURE)
        signs.append((-20, "Its address is not in your cloud account"))

    if aliases and not (ips or row["ports"] or row["sites"]):
        found.add(UNSURE)
        signs += [(-10, f"It points to {name}, which has no address") for name in aliases]
    else:
        for name in aliases:
            whose, points, text = _alias(name, evidence, border, related)
            found.add(whose)
            signs.append((points, text))
    suppliers = evidence.get("suppliers", {})
    led = {suppliers[p] for p in aliases if p in suppliers}
    if ips and all(ip in suppliers for ip in ips):
        led |= {suppliers[ip] for ip in ips}
    if led:
        found.add(VENDOR)
        signs += [(0, f"It leads to your supplier {name}") for name in sorted(led)]

    providers = {ip: evidence.get("providers", {}).get(ip) for ip in ips}
    if ips and all(p and p["shared"] for p in providers.values()):
        found.add("edge")
        name = cloud.NAMES[providers[ips[0]]["provider"]]
        signs.append((0, f"Behind {name} addresses that many customers share"))
    elif verdict == "shared":
        found.add("edge")
        signs.append((0, "Behind addresses that many customers share"))
    elif YOURS not in found and verdict != "missing":
        names = {cloud.NAMES[p["provider"]] for p in providers.values() if p and not p["shared"]}
        signs += [(0, f"Runs at {name}, in an unknown account") for name in sorted(names)]
    signs += _issued(row["host"], evidence.get("certificates", ()))

    if UNSURE in found or {YOURS, VENDOR} <= found:  # what contradicts itself is for a person to sort out
        return UNSURE, signs
    if YOURS in found:
        return YOURS, signs
    # Behind an edge can be anyone, also whoever registered a domain that a forgotten name still points to.
    if VENDOR in found or "edge" in found and "stranger" not in found:
        return VENDOR, signs
    return UNSURE, [*signs, (0, "Nothing shows yet whose server it is")]


def _issued(host, certificates):
    """Hints, never proof: nobody checked who signed the certificate, and vendors hold those of their customers."""
    signs = []
    ours = sorted({c["org"] for c in certificates if c["ours"]})
    others = sorted({c["org"] for c in certificates if c["ours"] is False})
    if ours:
        signs.append((15, f"Its certificate was issued to {ours[0]}, a company of yours"))
    elif others:
        signs.append((-10, f"Its certificate was issued to {others[0]}"))
    named = [c["domains"] for c in certificates if c["domains"]]
    if (domain := registered(host)) and named and not any(domain in domains for domains in named):
        signs.append((-10, "Its certificate names other domains only"))
    return signs


def judge(allowed, rows, issues, domains, marks, now=None):
    """Give every asset its `mine`, and add those that are tracked but in no scan. Returns the new list.

    `marks` is the record. `rows` themselves are changed too. They come from `gather`; without its evidence, the
    permission counts as proven and only the row and the permission speak.

    `state` is confirmed or rejected (a person said so), verified, vendor or unsure. `name` is yours or unsure, and
    `server` yours, vendor or unsure. Both say what the evidence shows, also when a person said something else."""
    now = now or dt.datetime.now(dt.timezone.utc)
    border = allowed.border
    related = {d["domain"]: d for d in domains}
    takeovers = {i["host"] for i in issues if TAKEOVER.search(f"{i['name']} {i.get('description') or ''}")}
    rows = _tracked(rows, marks)
    for row in rows:
        host, said, evidence = row["host"], marks.get(row["host"], {}), row.pop("evidence", {})
        unproven = evidence.get("unproven", ())
        refused = border.blacklisted(host)
        covered = "" if refused else border.covering(host)
        name, signs = _name(covered, unproven, related.get(registered(host) or host))
        verdict = (row.get("cloud") or {}).get("verdict")
        seen = row["last_seen"]
        recent = bool(seen) and dt.datetime.fromisoformat(seen.replace("Z", "+00:00")) >= now - RECENT
        answered = recent and bool(row["ips"] or row["ports"] or row["sites"])
        server = UNSURE
        if answered:
            server, more = _server(row, allowed, related, unproven, evidence)
            alive = row["ports"] or row["sites"] or any(map(cloud._is_ip, row["ips"]))
            signs += [(0, "It answered in a recent scan" if alive else "It was in DNS in a recent scan"), *more]
        elif covered or signs:
            signs.append((0, "It has no address" if recent else "No recent scan has seen it"))
        lost = verdict == "dangling" or host in takeovers
        if lost:
            server = UNSURE
            signs.append((-50, "Somebody else may control what it points to"))
        score = max(0, min(100, sum(points for points, _ in signs)))
        ours = name == YOURS and allowed.kind != "supplier"
        answer = said.get("mine")
        if answer:
            state = "confirmed" if answer == "yes" else "rejected"
        else:
            state = {YOURS: "verified", VENDOR: "vendor"}.get(server, "unsure") if ours else "unsure"
            score = max(score, AUTO) if state == "verified" else min(score, AUTO - 1)
        # The same names as before the server was judged apart, so that discovery reaches as far as it did.
        start = ours and answered and not lost and verdict != "missing"
        row["mine"] = {
            "state": state,
            "score": score,
            "why": [model.mask(text) for _, text in signs if text],
            "name": name,
            "server": server,
            "tags": said.get("tags", []),
            "tracked": bool(said),
            "scope": "excluded" if refused else "inside" if covered else "outside",
            "seed": bool(covered) and allowed.kind != "supplier" and (state == "confirmed" or start and not answer),
        }
    return rows


# Where the next scan starts


def seeds(rows):
    """Hosts that the permission covers and `judge` chose as starting points. People's answers come first."""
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


# What the next scan leaves out


def _above(host):
    """The host, then every name it is below. Nothing is above an address."""
    try:
        yield str(ipaddress.ip_address(host))
        return
    except ValueError:
        name = str(host).strip().rstrip(".").lower()
    while name:
        yield name
        name = name.partition(".")[2]


class LeftOut:
    """Answers whether exclusions, as `leave_out` lists them, cover a host. The scanner tells BBOT the same."""

    def __init__(self, excluded):
        self.keeps = {row["host"]: set(row["keeps"]) for row in excluded or () if not row.get("held")}

    def by(self, host):
        """The asset whose "not ours" covers this host, or "". The nearest answer counts."""
        passed = set()
        for name in _above(host) if self.keeps else ():
            passed.add(name)
            if name in self.keeps and not passed & self.keeps[name]:
                return name
        return ""


def leave_out(allowed, rows):
    """[{host, keeps, held}]: what people said is not theirs, for the next scan to stay away from.

    Such an answer covers the host and everything below it, but not `keeps`: names below it that the permission lists
    or a person confirmed. `held` says why an answer is not followed. BBOT also drops every name that points at an
    excluded host or address, so one answer could end the scan of a target, or of an asset that somebody confirmed.

    This only takes away. Each row's `mine` gets `left_out`, why the next scan stays away from it, and `held`; what is
    left out is no seed. `rows` come from `judge`. An automatic verdict is no answer of a person and excludes nothing.
    """
    said = {row["host"] for row in rows if row["mine"]["state"] == "rejected" and row["mine"]["scope"] != "excluded"}
    inside = [row for row in rows if row["mine"]["scope"] == "inside" and row["host"] not in said]
    listed = set(allowed.targets)
    keep = listed | {row["host"] for row in inside if row["mine"]["state"] == "confirmed"}
    covered = {row["host"] for row in rows if row["mine"]["scope"] == "inside"}
    # No scan contacts an address outside the permission. A name there can lead to a network of ours, or be a storage.
    said = {host for host in said if host in covered or not _is_address(host)}
    keeps, held = {host: set() for host in said}, {}
    for kept in keep:
        for name in list(_above(kept))[1:]:
            if name in keep:
                break  # that one is kept with everything below it
            if name in said:
                keeps[name].add(kept)
    for host in said & listed:
        held[host] = "Your permission lists it, so only an admin can take it out, by changing the permission"
    for row in sorted(inside, key=lambda row: row["host"]):
        for place in row["ips"]:
            for name in _above(place):
                if name in keep:
                    break
                # Nobody's "no" to a stranger's host is meant to take away what the permission covers.
                if name in said and (row["host"] in keep or name not in covered):
                    held.setdefault(name, f"{row['host']} points at it, and would be left out too")
    found = [{"host": host, "keeps": sorted(keeps[host]), "held": held.get(host, "")} for host in sorted(said)]
    _explain(rows, LeftOut(found), held)
    return found


def _explain(rows, left, held):
    for row in rows:
        mine, host = row["mine"], row["host"]
        mine["left_out"], mine["held"] = "", held.get(host, "")
        if by := left.by(host):
            mine["left_out"] = "It is not yours" if by == host else f"It is below {by}, which is not yours"
        elif by := next(filter(None, map(left.by, row["ips"])), ""):
            mine["left_out"] = f"It points at {by}, which is not yours"
        mine["seed"] = mine["seed"] and not mine["left_out"]


def _is_address(host):
    try:
        return bool(ipaddress.ip_address(host))
    except ValueError:
        return False


def not_ours(targets, marks):
    """A function that says whether a person's nearest answer about a host is "no". For messages: `marks` is the record.

    A "no" to a target of the permission is about that name alone, because scans go on below it.
    """
    listed = set(targets)

    def refused(host):
        for number, name in enumerate(_above(host)):
            answer = marks.get(name, {}).get("mine")
            if answer == "no" and (not number or name not in listed):
                return True
            if answer == "yes" or name in listed:
                return False
        return False

    return refused
