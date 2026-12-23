"""Which companies belong to yours, and which domains may belong to them.

You can enter companies yourself. The ownership graph is Wikidata's, downloaded whole, so nobody learns which company
we look at.
Domains come from those companies' websites and from certificates that past scans read.

Everything here is a suggestion. Owning a company is no permission to scan it: nothing is added
to a permission or scanned from here, and one suggestion never leads to the next.

The record is {id, name, at, companies, entered, not_ours}. Only targets of the same tenant may be compared with it.
"""

import csv
import datetime as dt
import gzip
import io
import re
import urllib.parse
import urllib.request
import zlib
from collections import deque
from functools import cached_property
from urllib.parse import urlsplit

from . import KitError, intel, model, ranges, scope

SERVICE = "https://query-next.wikidata.org/sparql?"
MAX_UNPACKED = 200 * 2**20
MAX_COMPANIES, MAX_DEPTH = 2000, 8
MAX_ON_CERTIFICATE = 10  # a certificate with more domains is a hosting provider's

# has part (P355) and is part of (P749), with the dates of the link
LINKS = """
PREFIX p: <http://www.wikidata.org/prop/> PREFIX ps: <http://www.wikidata.org/prop/statement/>
PREFIX pq: <http://www.wikidata.org/prop/qualifier/> PREFIX wikibase: <http://wikiba.se/ontology#>
SELECT ?a ?via ?o ?start ?end WHERE {
  { ?a p:P355 ?s . ?s ps:P355 ?o . BIND("P355" AS ?via) } UNION { ?a p:P749 ?s . ?s ps:P749 ?o . BIND("P749" AS ?via) }
  ?s wikibase:rank ?rank . FILTER(?rank != wikibase:DeprecatedRank)
  OPTIONAL { ?s pq:P580 ?start } OPTIONAL { ?s pq:P582 ?end } }"""
# their names, websites (P856) and when they were dissolved (P576)
COMPANIES = """
PREFIX wdt: <http://www.wikidata.org/prop/direct/> PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
SELECT ?c (SAMPLE(?en) AS ?name) (SAMPLE(?mu) AS ?mul) (GROUP_CONCAT(DISTINCT STR(?s); separator=" ") AS ?sites)
  (SAMPLE(?d) AS ?dissolved) WHERE {
  { SELECT DISTINCT ?c WHERE {
    { ?c wdt:P749 ?y } UNION { ?c wdt:P355 ?z } UNION { ?w wdt:P355 ?c } UNION { ?w wdt:P749 ?c } } }
  OPTIONAL { ?c wdt:P856 ?s } OPTIONAL { ?c wdt:P576 ?d }
  OPTIONAL { ?c rdfs:label ?en FILTER(LANG(?en) = "en") } OPTIONAL { ?c rdfs:label ?mu FILTER(LANG(?mu) = "mul") }
} GROUP BY ?c"""

LEGAL = set(
    "inc incorporated corp corporation co company ltd limited llc llp lp plc gmbh ag se sa sas sarl srl spa bv nv ab as"
    " asa oy oyj aps kg kgaa pty pte kk holding holdings group the".split()
)
# Many companies have pages here, so such a domain is nobody's own.
HOSTED = set(
    "archive.org github.io github.com gitlab.io wordpress.com blogspot.com wixsite.com weebly.com squarespace.com"
    " myshopify.com facebook.com linkedin.com instagram.com twitter.com x.com youtube.com amazonaws.com cloudfront.net"
    " azurewebsites.net herokuapp.com netlify.app vercel.app pages.dev web.app".split()
)
# DNS providers, whose names say nothing about who owns a domain.
SHARED_DNS = set(
    "registrar-servers.com domaincontrol.com dns-parking.com googledomains.com wixdns.net squarespacedns.com"
    " digitalocean.com vercel-dns.com worldnic.com name.com sedoparking.com parkingcrew.net bodis.com"
    " above.com afternic.com ui-dns.com ui-dns.org ui-dns.de ui-dns.biz gandi.net ovh.net dreamhost.com".split()
)


# The graph


def _ask(query):
    request = urllib.request.Request(
        SERVICE + urllib.parse.urlencode({"query": query}),
        headers={"Accept": "text/csv", "Accept-Encoding": "gzip", "User-Agent": "easm/1.0"},
    )
    body = ranges._fetch(request)
    if body[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as packed:
                body = packed.read(MAX_UNPACKED + 1)
        except zlib.error:
            raise ValueError("it is damaged") from None
        if len(body) > MAX_UNPACKED:
            raise ValueError("it is larger than expected")
    return csv.DictReader(io.StringIO(body.decode()))


def _id(url):
    match = re.fullmatch(r"http://www\.wikidata\.org/entity/Q(\d{1,15})", url or "")
    return int(match[1]) if match else None


def _date(text):
    return text[:10] if re.match(r"\d{4}-\d\d-\d\d", text or "") else ""


def _parse_links(rows):
    found = []
    for row in rows:
        one, other = _id(row["a"]), _id(row["o"])
        if one and other and one != other:
            pair = (one, other) if row["via"] == "P355" else (other, one)
            # An end without a readable date still is an end.
            found.append((*pair, _date(row["start"]), _date(row["end"]) or ("unknown" if row["end"] else "")))
    if not found:
        raise ValueError("it is empty")
    return found


def _parse_companies(rows):
    found = []
    for row in rows:
        number, name = _id(row["c"]), (row["name"] or row["mul"] or "").strip()[:200]
        if number and name:
            found.append((number, name, _key(name), row["sites"][:1000], _date(row["dissolved"])))
    if not found:
        raise ValueError("it is empty")
    return found


def _key(name):
    """The words of a name without legal forms: "Tinkerfox, Inc." is "tinkerfox"."""
    words = intel.words(name)
    return " ".join([w for w in words if w not in LEGAL] or words)


class Graph:
    """[(parent, child, start, end)] and [(number, name, key, sites, dissolved)], as `download` returns them."""

    def __init__(self, links, companies):
        self.companies = {row[0]: row[1:] for row in companies}
        self.below, self.by_key = {}, {}
        for parent, child, start, end in links:
            if child in self.companies:
                old = self.below.setdefault(parent, {}).get(child, ("", ""))
                self.below[parent][child] = (max(old[0], start), max(old[1], end))
        for number, (_, key, _, _) in self.companies.items():
            self.by_key.setdefault(key, []).append(number)

    @cached_property
    def by_domain(self):
        found = {}
        for number, (_, _, sites, _) in self.companies.items():
            for site in _sites(sites):
                if site["own"]:
                    found.setdefault(site["domain"], set()).add(number)
        return found


def parse(body):
    """The Graph from what `download` returned."""
    return Graph(body["links"], body["companies"])


def download(old=None):
    """The public list as it is stored, for the worker about once a week. `old` is for intel and ranges."""
    try:
        return {"links": _parse_links(_ask(LINKS)), "companies": _parse_companies(_ask(COMPANIES))}
    except (OSError, EOFError, ValueError, KeyError, TypeError, AttributeError, csv.Error) as error:
        why = " ".join(str(error).split())[:120] or type(error).__name__
        raise KitError(f"could not download the list of companies ({why}). Try again later") from None


def _find(graph, text):
    """The one company meant by a name or an id such as Q95. KitError with the choices otherwise."""
    if re.fullmatch(r"[Qq]\d{1,15}", text):
        rows = [int(text[1:])] if int(text[1:]) in graph.companies else []
    else:
        rows = sorted(graph.by_key.get(_key(text), ()), key=lambda n: (-len(graph.below.get(n, ())), n))[:9]
        exact = [n for n in rows if graph.companies[n][0].casefold() == text.casefold()]
        rows = exact if len(exact) == 1 else rows
    if not rows:
        shown = model.mask(text)[:80]
        raise KitError(f"no company called '{shown}' in Wikidata's list. Try its full name or its Q number")
    if len(rows) > 1:
        sites = {n: " ".join(graph.companies[n][2].split()[:1]) or "no website" for n in rows}
        choices = ", ".join(f"Q{n} ({site})" for n, site in sites.items())
        raise KitError(f"several companies have this name. Use the Q number of yours: {choices}")
    return rows[0], graph.companies[rows[0]][0]


def _walk(graph, root):
    """Everything below the company. Whoever is owned through any current link counts as owned."""
    found = {root: {"parent": "", "depth": 0, "since": "", "until": ""}}
    sold = []
    queue = deque([root])
    while queue and len(found) < MAX_COMPANIES:
        parent = queue.popleft()
        depth = found[parent]["depth"] + 1
        below = sorted(graph.below.get(parent, {}).items(), key=lambda row: (graph.companies[row[0]][0], row[0]))
        for child, (since, until) in below:
            row = {"parent": f"Q{parent}", "depth": depth, "since": since, "until": until}
            if until:
                sold.append((child, row))
            elif child not in found and depth <= MAX_DEPTH:
                found[child] = row
                queue.append(child)
    for child, row in sold:
        found.setdefault(child, row)
    return found


# Domains


def registered(host):
    """"example.co.uk" for "www.example.co.uk", or "" for something nobody can register."""
    return scope.registrable(host, platforms=False)


def _sites(text):
    """[{domain, own}] of a company's websites. `own`: the address is the domain itself, not a page or a part of it."""
    found = {}
    for url in text.split():
        try:
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
        except ValueError:
            continue
        domain = registered(host)
        if domain and domain not in HOSTED:
            plain = re.fullmatch(r"/?([a-z]{2}([-_][a-z]{2})?/?)?", parts.path, re.I) and not parts.query
            own = bool(plain) and host in (domain, f"www.{domain}")
            found[domain] = found.get(domain, False) or own
    return [{"domain": domain, "own": own} for domain, own in found.items()]


# What we keep per target


def look_up(record, company, graph, now=None):
    """The record with everything the company owns, and which one it is. Without `company`, the same as last time."""
    company = company or record.get("id")
    if not company:
        raise KitError("which company is it? Name it once")
    root, name = _find(graph, company.strip())
    family = _walk(graph, root)
    rows = []
    for number, about in family.items():
        label, _, sites, dissolved = graph.companies[number]
        domains = _sites(sites)
        for site in domains:
            # A sold company's website can lead to its buyer.
            site["shared"] = number != root and any(n not in family for n in graph.by_domain.get(site["domain"], ()))
        rows.append({"id": f"Q{number}", "name": label, **about, "dissolved": dissolved, "domains": domains})
    now = _moment(now)
    companies = _in_order(rows, now.date())
    return {**record, "id": f"Q{root}", "name": name, "at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "companies": companies}


def _moment(now):
    return (now or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)


def _in_order(rows, today):
    """Each company below its owner, and sold ones last. A sold company takes along what it owned."""
    known, below = {row["id"] for row in rows}, {}
    for row in rows:
        below.setdefault(row["parent"] if row["parent"] in known else "", []).append(row)
    done, seen = [], set()

    def visit(row, depth, sold):
        if row["id"] in seen or depth > 2 * MAX_DEPTH:
            return
        seen.add(row["id"])
        until = row["until"] or ("" if row.get("entered") else sold)
        done.append({**row, "depth": depth, "until": until})
        children = below.get(row["id"], [])
        for child in sorted(children, key=lambda r: (_is_past(r["until"], today), r["name"].casefold())):
            visit(child, depth + 1, until)

    for row in below.get("", []):
        visit(row, 0, "")
    for row in rows:  # companies that own each other in a circle
        visit(row, 0, "")
    return done


def _is_past(date, today):
    return bool(date) and (date == "unknown" or date <= today.isoformat())


# What you enter yourself

FIELDS = {  # column names of a list, as people write them
    "name": "company name subsidiary acquisition target",
    "domains": "domains domain website websites site url",
    "since": "acquired since date closed bought year",
    "until": "sold until divested",
    "owner": "owner parent",
}
MAX_ENTERED, MAX_LIST = 2000, 2 * 2**20


def _entry(row):
    """One company as a person typed it, checked. KitError says what is wrong."""
    given = {k: "".join(filter(str.isprintable, " ".join(str(row.get(k) or "").split()))) for k in FIELDS}
    name = given["name"]
    if not name or len(name) > 200:
        raise KitError("enter the company's name")
    domains = []
    for text in re.split(r"[\s,;|]+", given["domains"]):
        if not text:
            continue
        try:
            host = urlsplit(text if "://" in text else f"//{text}").hostname
        except ValueError:
            host = ""
        domain = registered(host)
        if not domain:
            raise KitError(f"'{text[:80]}' is not a domain ({name})")
        if domain not in domains:
            domains.append(domain)
    for key in ("since", "until"):
        if given[key] and not _is_date(given[key]):
            raise KitError(f"write the date '{given[key][:40]}' as 2025 or 2025-04-01 ({name})")
    if given["since"] and given["until"] and given["until"] < given["since"][: len(given["until"])]:
        raise KitError(f"{name} can't be sold before it was acquired")
    if given["owner"] and _key(given["owner"]) == _key(name):
        raise KitError(f"{name} can't own itself")
    dates = {"since": given["since"], "until": given["until"]}
    return {"name": name, "domains": domains, **dates, "owner": given["owner"][:200]}


def _is_date(text):
    match = re.fullmatch(r"([12]\d{3})(?:-(\d\d)(?:-(\d\d))?)?", text)
    try:
        return bool(match and dt.date(int(match[1]), int(match[2] or 1), int(match[3] or 1)))
    except ValueError:
        return False


def enter(record, rows, was=""):
    """The record with companies added, or changed if the name is known. All of them or, if one is wrong, none.

    `was` is the earlier name of a single company that gets a new one.
    """
    entries = [_entry(row) for row in rows]
    if not entries:
        raise KitError("there is no company in this list")
    known = {_key(e["name"]): e for e in record.get("entered", [])}
    if was:
        known.pop(_key(was), None)
    known |= {_key(e["name"]): e for e in entries}
    if len(known) > MAX_ENTERED:
        raise KitError(f"at most {MAX_ENTERED} companies can be entered")
    ours = {d for e in entries for d in e["domains"]}
    left = [d for d in record.get("not_ours", []) if d not in ours]
    return {**record, "entered": list(known.values()), "not_ours": left}


def remove(record, name):
    left = [e for e in record.get("entered", []) if _key(e["name"]) != _key(name)]
    if len(left) == len(record.get("entered", [])):
        raise KitError(f"you have not entered a company called '{model.mask(name)[:80]}'")
    return {**record, "entered": left}


def read_list(text):
    """The companies in a CSV file, as spreadsheets save it. Its first line names the columns."""
    if len(text) > MAX_LIST:
        raise KitError("the list is too long, at most 2 MB")
    lines = text.lstrip("\ufeff").strip().splitlines()
    if not lines:
        raise KitError("the list is empty")
    mark = max(",;\t", key=lines[0].count)
    try:
        header, *rows = csv.reader(lines, delimiter=mark)
    except csv.Error:
        raise KitError("the list is not a CSV file as spreadsheets save it") from None
    columns = {}
    for number, title in enumerate(header):
        word = title.strip().casefold()
        field = next((f for f, names in FIELDS.items() if word in names.split()), None)
        if field and field not in columns:
            columns[field] = number
    if "name" not in columns:
        raise KitError("the first line must name the columns: company,domains,acquired,sold,owner")
    rows = [row for row in rows if any(cell.strip() for cell in row)]
    return [{field: row[n] for field, n in columns.items() if n < len(row)} for row in rows]


def _together(data, today):
    """What the public list says, with what you entered on top. Yours wins."""
    rows = {row["id"]: {**row, "domains": [dict(d) for d in row["domains"]]} for row in data.get("companies", [])}
    ids = {_key(row["name"]): row["id"] for row in reversed(list(rows.values()))}
    entered = data.get("entered", [])
    for e in entered:
        key = _key(e["name"])
        if key not in ids:
            ids[key] = f"own-{key}"
            blank = {"parent": data.get("id") or "", "depth": 0, "since": "", "dissolved": "", "domains": []}
            rows[ids[key]] = {"id": ids[key], "name": e["name"], **blank}
    for e in entered:
        row = rows[ids[_key(e["name"])]]
        row |= {"entered": True, "until": e["until"], "since": e["since"] or row["since"]}
        if e["owner"]:
            row["parent"] = ids.get(_key(e["owner"]), row["parent"])
        said = [{"domain": d, "own": True, "shared": False, "entered": True} for d in e["domains"]]
        row["domains"] = said + [d for d in row["domains"] if d["domain"] not in e["domains"]]
    return _in_order(list(rows.values()), today)


def decide(record, domain, ours):
    """The record that says a suggested domain is not ours, or takes that back."""
    if not ours and (not domain or registered(domain) != domain):
        raise KitError("that is not a domain")
    rejected = set(record.get("not_ours", []))
    (rejected.discard if ours else rejected.add)(domain)
    if len(rejected) > MAX_ENTERED:
        raise KitError(f"at most {MAX_ENTERED} domains can be rejected")
    return {**record, "not_ours": sorted(rejected)}


# What the page shows


def _covered(allowed, domain):
    return any(t == domain or t.endswith(f".{domain}") for t in map(str.lower, allowed.targets))


def _refused(allowed, domain):
    return any(domain == b or domain.endswith(f".{b}") for b in map(str.lower, map(str, allowed.blacklist)))


def build(data, allowed, certificates=(), others=(), public=None, now=None):
    """{id, name, at, companies, domains, not_ours}. `data` is the record.

    `others`: scopes of the SAME tenant's other targets, which may cover a domain. `public`: a Graph, to look the
    company up again.
    """
    today = _moment(now).date()
    if public and data.get("id"):
        data = look_up(data, None, public, now)
    known, reasons, said = {}, {}, set()

    def suggest(domain, strong, text, company=""):
        found = reasons.setdefault(domain, {"strong": False, "company": company, "why": []})
        found["strong"] |= strong
        found["company"] = found["company"] or company
        if text not in found["why"]:
            found["why"].append(text)

    rows = _together(data, today)
    companies, names = [], {row["id"]: model.mask(row["name"]) for row in rows}
    for row in rows:
        status = "sold" if _is_past(row["until"], today) else "dissolved" if row["dissolved"] else "owned"
        name = model.mask(row["name"])
        if status != "sold":
            known[_key(row["name"])] = name
            for site in row["domains"]:
                text = f"You entered it for {name}" if site.get("entered") else f"Website of {name}"
                if site["shared"]:
                    text += ", and of a company outside the family"
                elif not site["own"]:
                    text += " is a part of this domain"
                if site.get("entered"):
                    said.add(site["domain"])
                suggest(site["domain"], site["own"] and not site["shared"], text, name)
        companies.append(
            {
                "id": row["id"], "name": name, "parent": names.get(row["parent"], ""), "depth": row["depth"],
                "since": row["since"], "until": row["until"], "status": status,
                "entered": bool(row.get("entered")),
                "domains": [
                    {"domain": s["domain"], "entered": bool(s.get("entered")),
                     "state": _state(allowed, others, s["domain"])}
                    for s in row["domains"]
                ],
            }  # fmt: skip
        )
    for cert in certificates:
        if len(cert["domains"]) > MAX_ON_CERTIFICATE or not any(_covered(allowed, d) for d in cert["domains"]):
            continue
        owner = known.get(_key(cert["org"])) if cert["org"] else None
        for domain in cert["domains"]:
            text = f"On the same certificate as {model.mask(cert['host'])}"
            suggest(domain, bool(owner), f"{text}, issued to {owner}" if owner else text, owner or "")
    rejected = set(data.get("not_ours", []))
    domains = []
    for domain, found in reasons.items():
        if domain in HOSTED or domain in SHARED_DNS or domain in rejected or _refused(allowed, domain):
            continue
        if _state(allowed, others, domain) != "open":
            continue
        certainty = "yours" if domain in said else "likely" if found["strong"] else "possible"
        domains.append({"domain": domain, "certainty": certainty, "company": found["company"], "why": found["why"][:5]})
    order = ("yours", "likely", "possible")
    return {
        "id": data.get("id"), "name": model.mask(data.get("name") or ""), "at": data.get("at"), "companies": companies,
        "domains": sorted(domains, key=lambda d: (order.index(d["certainty"]), d["domain"])),
        "not_ours": sorted(rejected),
    }  # fmt: skip


def _state(allowed, others, domain):
    """scanned: covered by a permission. off-limits: on the blacklist. Otherwise open."""
    if _refused(allowed, domain):
        return "off-limits"
    return "scanned" if any(_covered(one, domain) for one in (allowed, *others)) else "open"
