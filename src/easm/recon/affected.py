"""Answer "are we affected by this?" from scans that are already saved. Nothing is contacted.

Everything comes from one Workspace (view.py): `target`, `runs`, `register` and `intel`.

"likely" means a scan saw it. "possible" means it fits, but a person has to look. No match is
never proof of safety, and `note` says so.
"""

import re

from . import KitError, intel
from .diff import VERIFY

LONGEST = 200
CVE = re.compile(r"(?:cve[\s_-]*)?(\d{4})[\s_-]+(\d{4,7})", re.I)
VERSION = re.compile(r"v?(\d[\w.+~-]*)", re.I)
# Makers people put in front of a product name when they search.
VENDORS = """apache microsoft atlassian cisco citrix oracle adobe vmware broadcom fortinet ivanti f5 sonicwall progress
    hashicorp elastic ibm sap juniper zoho synacor vercel jetbrains mozilla google github palo-alto-networks""".split()
VENDORS = {intel.words(vendor) for vendor in VENDORS}


def search(ws, query, lists=None):
    lists = lists or ws.intel
    query = " ".join(str(query or "").split())
    if not query:
        raise KitError("type a CVE id such as CVE-2021-44228, or a product such as 'nginx 1.18'")
    if len(query) > LONGEST:
        raise KitError(f"the search text is too long; use at most {LONGEST} characters")
    cve = CVE.fullmatch(query)
    if cve:
        return _search_cve(ws, lists, query, f"CVE-{cve[1]}-{cve[2]}")
    if query.lower().startswith(("cve-", "cve ")):
        raise KitError(f"'{query}' is not a CVE id; they look like CVE-2021-44228")
    return _search_product(ws, query)


# --- what the saved scans saw


def _seen(snap):
    """The few parts of a scan that this module needs."""
    hosts = set(snap.hosts) | {row["host"] for row in [*snap.ports.values(), *snap.sites.values(), *snap.tech]}
    return {"scan": snap.name, "at": snap.at, "profile": snap.profile, "hosts": hosts, "tech": snap.tech}


def _scans(ws):
    """Finished ones, newest first."""
    snaps = sorted((run.snapshot for run in ws.runs), key=lambda s: (s.stamp, s.name), reverse=True)
    return [_seen(snap) for snap in snaps if snap.finished and not snap.profile.startswith(VERIFY)]


def _technology(scans):
    """Technology rows, per host from the newest scan that says anything about that host's software.

    A passive scan often sees no software at all, so it does not erase what a web scan found.
    A newer scan with the same profile that saw the host without the software does.
    """
    done, looked, profiles = set(), set(), set()
    for seen in scans:
        rows = {}
        for row in seen["tech"]:
            rows.setdefault(row["host"], []).append(row)
        for host in rows.keys() - done:
            if (host, seen["profile"]) not in looked:
                gone = seen["profile"] in profiles
                for row in rows[host]:
                    yield {**_from_cpe(row), "scan": seen["scan"], "at": seen["at"], "gone": gone}
        done |= rows.keys()
        looked |= {(host, seen["profile"]) for host in seen["hosts"]}
        profiles.add(seen["profile"])


def _from_cpe(row):
    """Fill in maker and version from the CPE, which is where Shodan puts them."""
    parts = re.sub(r"^cpe:(/|2\.3:)", "", row["cpe"]).split(":")
    parts = [re.sub(r"\\(.)", r"\1", part) for part in parts] + [""] * 4
    version = row["version"] or (parts[3] if parts[3] not in ("*", "-") else "")
    vendor = intel.words(parts[1])
    return {**row, "version": version, "vendor": vendor, "names": _names(vendor, intel.words(row["name"]))}


def _names(vendor, name):
    """Spellings of a product with and without its maker. "Oracle HTTP Server" is not just "HTTP Server"."""
    found = intel.variants(name if name[: len(vendor)] == vendor else vendor + name)
    for maker in {*VENDORS, vendor, ()}:
        rest = name[len(maker) :]
        if name[: len(maker)] == maker and rest and not (intel.is_generic(rest) and (maker or vendor)):
            found |= intel.variants(rest)
    return found


def _match(row, why, certainty):
    if row["gone"]:
        why += " A newer scan did not see this host."
    keys = ("host", "url", "name", "version", "scan", "at")
    return {**{key: row[key] for key in keys}, "certainty": certainty, "why": why, "issue_id": None}


def _tidy(matches):
    """One line per host, product and version. Likely ones first."""
    matches.sort(key=lambda m: (m["certainty"] != "likely", m["host"], m["name"].lower(), m["version"], m["url"]))
    kept = {}
    for match in matches:
        kept.setdefault((match["host"], match["issue_id"] or match["name"].lower(), match["version"]), match)
    return list(kept.values())


def _date(scans):
    return f"Data is from saved scans, the newest from {scans[0]['at'][:10]}."


# --- by CVE


def _issue_matches(register, cve):
    """(matches, date it was last fixed or None) from the issues that name the CVE themselves."""
    matches, fixed = [], None
    for issue in register["issues"].values():
        if cve not in issue["cves"]:
            continue
        if issue["status"] == "fixed":
            fixed = max(filter(None, (fixed, issue.get("fixed_at"))), default=None)
            continue
        guess = issue["confidence"] == "LOW"
        why = "An unconfirmed finding names this CVE." if guess else "A finding names this CVE."
        if issue["status"] == "unseen":
            why += " The newest scan did not see it again."
        if issue["status"] == "accepted":
            why += " The risk was accepted."
        matches.append(
            {
                "host": issue["host"],
                "url": issue["url"],
                "name": issue["name"],
                "version": "",
                "scan": issue["last_scan"],
                "at": issue["last_seen"],
                "certainty": "possible" if guess else "likely",
                "why": why,
                "issue_id": issue["id"],
            }
        )
    return matches, fixed


def _search_cve(ws, lists, query, cve):
    entry = lists.exploited(cve)
    scans = _scans(ws)
    matches, fixed = _issue_matches(ws.register, cve)
    product, names = "", set()
    if entry:
        vendor, product = entry["vendor"], entry["product"]
        product = product if product.lower().startswith(vendor.lower()) else f"{vendor} {product}"
        names = intel.product_names(vendor, entry["product"])
        sure = {match["host"] for match in matches}
        for row in _technology(scans):
            if row["host"] not in sure and row["names"] & names:
                matches.append(_match(row, "Runs this product. Check if this version has the bug.", "possible"))
    result = {"query": query, "kind": "cve", "products": [product] if product else [], "matches": _tidy(matches)}
    return {**result, "note": _cve_note(ws.target, cve, names, lists, scans, matches, fixed)}


def _cve_note(target, cve, names, lists, scans, matches, fixed):
    if not scans and not matches:
        return f"There is no finished scan of '{target}' yet, so this is unknown."
    parts = []
    if not matches:
        parts.append(f"No saved scan points to {cve}. That is not proof that you are safe.")
    if fixed:
        parts.append(f"A finding with this CVE was fixed on {fixed[:10]}.")
    if not names:
        if lists.empty:
            parts.append("The public lists are not downloaded, so the product is unknown.")
        elif lists.exploited(cve):
            parts.append("CISA's exploited list does not name one product for this CVE.")
        else:
            parts.append("The product is unknown, because CISA's exploited list does not have this CVE.")
        parts.append("Only findings that name the CVE were searched. Search for the product name too.")
    return " ".join([*parts, *([_date(scans)] if scans else [])])


# --- by product


def _parse_product(query):
    """("nginx", "1.18") from "nginx 1.18", "nginx/1.18.0" or "nginx v1.18.x"."""
    if re.search(r"[<>=^]", query):
        raise KitError("search for one version, such as 'nginx 1.18', or leave the version out")
    parts = re.sub(r"(?<=\w)[/:](?=v?\d)", " ", query).split()
    version = VERSION.fullmatch(parts[-1]) if len(parts) > 1 else None
    if version:
        return " ".join(parts[:-1]), re.sub(r"([.-][x*])+$", "", version[1], flags=re.I)
    return " ".join(parts), ""


def _pieces(version):
    return re.findall(r"\d+|[a-z]+", version.lower())


def _same_version(wanted, seen):
    """True, False, or None when the scan does not say enough. "1.18" covers 1.18.0 but not 1.180."""
    wanted, seen = _pieces(wanted), _pieces(seen)
    if seen[: len(wanted)] == wanted:
        return True
    return None if wanted[: len(seen)] == seen else False


def _relation(wanted, row):
    """ "same" product, "related" name (Apache and Apache Tomcat), or None."""
    if _names((), wanted) & row["names"]:
        return "same"
    if intel.is_generic(wanted):
        return None
    size = len(wanted)
    for name in (intel.words(row["name"]), row["vendor"] + intel.words(row["name"])):
        if any(name[i : i + size] == wanted for i in range(len(name) - size + 1)):
            return "related"
    return None


def _search_product(ws, query):
    product, version = _parse_product(query)
    wanted = intel.words(product)
    if not wanted:
        raise KitError("type a product name such as 'nginx' or 'confluence 8.5'")
    scans = _scans(ws)
    rows = [(row, _relation(wanted, row)) for row in _technology(scans)]
    same = [row for row, relation in rows if relation == "same"]
    versioned = {(row["host"], row["port"]) for row in same if row["version"]}
    matches, other = [], set()
    for row in same:
        fits = _same_version(version, row["version"])
        if not version:
            matches.append(_match(row, "A scan saw this product.", "likely"))
        elif fits:
            matches.append(_match(row, "A scan saw this version.", "likely"))
        elif fits is False:
            other.add(row["host"])
        elif row["version"] or (row["host"], row["port"]) not in versioned:
            matches.append(_match(row, "Runs this product, but the scan did not see the exact version.", "possible"))
    if not version:
        why = "The name is related. Check if it is the product you mean."
        matches += [_match(row, why, "possible") for row, relation in rows if relation == "related"]
    matches = _tidy(matches)
    note = _product_note(ws.target, query, product, scans, matches, other - {match["host"] for match in matches})
    return {"query": query, "kind": "product", "products": [product], "matches": matches, "note": note}


def _product_note(target, query, product, scans, matches, other):
    if not scans:
        return f"There is no finished scan of '{target}' yet, so this is unknown."
    parts = []
    if not matches:
        parts.append(f"No saved scan saw {query}. That is not proof that you do not run it.")
    if other:
        hosts = "1 host runs" if len(other) == 1 else f"{len(other)} hosts run"
        parts.append(f"{hosts} another version of {product}.")
    return " ".join([*parts, _date(scans)])
