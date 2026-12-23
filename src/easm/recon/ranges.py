"""Which addresses belong to a cloud provider: a local copy of the providers' own public lists.

Whole lists are downloaded, so nobody learns which addresses we ask about. Azure has no fixed
address for its list; each customer can upload it for themselves instead (see cloud.py).

The body is {provider: {"4": [[first, last, region, shared]], "6": [...]}}.
"""

import bisect
import http.client
import ipaddress
import itertools
import json
import logging
import time
import urllib.request

from . import KitError

AWS = "https://ip-ranges.amazonaws.com/ip-ranges.json"
GOOGLE = "https://www.gstatic.com/ipranges/cloud.json"
CLOUDFLARE = "https://api.cloudflare.com/client/v4/ips"
MAX_DOWNLOAD = 40 * 2**20
SILENCE, TOTAL = 20, 120  # seconds without data, seconds for one list


def _aws(data):
    rows = [(p["ip_prefix"], p) for p in data["prefixes"]] + [(p["ipv6_prefix"], p) for p in data["ipv6_prefixes"]]
    # Only EC2 addresses are handed to one customer. The others stand in front of many.
    return [(net, p["region"], p["service"] not in ("AMAZON", "EC2")) for net, p in rows if p["service"] != "AMAZON"]


def _google(data):
    return [(p.get("ipv4Prefix") or p["ipv6Prefix"], p.get("scope", ""), False) for p in data["prefixes"]]


def _cloudflare(data):
    return [(net, "", True) for net in data["result"]["ipv4_cidrs"] + data["result"]["ipv6_cidrs"]]


def azure(data):
    """Service tags, as `az network list-service-tags` prints them."""
    rows = []
    for tag in data["values"]:
        about, name = tag["properties"], tag["name"].partition(".")[0]
        shared = name != "AzureCloud"
        if shared and not about.get("systemService"):
            continue
        rows += [(net, about.get("region") or "", shared) for net in about["addressPrefixes"]]
    return rows


def table(rows):
    """[(net, region, shared)] as {"4": [[first, last, region, shared]], "6": ...}, sorted. ValueError if empty."""
    groups = {}
    for net, region, shared in rows:
        net = ipaddress.ip_network(net, strict=False)
        groups.setdefault((net.version, region, shared), []).append(net)
    found = {"4": [], "6": []}
    for (version, region, shared), nets in groups.items():
        for net in ipaddress.collapse_addresses(nets):
            found[str(version)].append([int(net[0]), int(net[-1]), region, shared])
    if not any(found.values()):
        raise ValueError("it is empty")
    return {version: sorted(rows) for version, rows in found.items()}


def _fetch(url):
    """The bytes behind a URL or Request. OSError or ValueError if anything goes wrong."""
    try:
        return _read(url)
    except http.client.HTTPException as error:
        raise OSError(f"the answer broke off ({type(error).__name__})") from None


def _read(url):
    end = time.monotonic() + TOTAL
    body = bytearray()
    with urllib.request.urlopen(url, timeout=SILENCE) as response:
        if not response.geturl().startswith("https://"):
            raise ValueError("it was moved to an address without https")
        while chunk := response.read(2**16):
            body += chunk
            if len(body) > MAX_DOWNLOAD:
                raise ValueError("it is larger than expected")
            if time.monotonic() > end:
                raise ValueError("the download took too long")
    return bytes(body)


def download(old=None):
    """The body with fresh lists, for the worker. A list that fails keeps its `old` copy. KitError if all fail."""
    found, problems = {}, []
    lists = ("aws", AWS, _aws), ("google", GOOGLE, _google), ("cloudflare", CLOUDFLARE, _cloudflare)
    for provider, url, read in lists:
        try:
            found[provider] = table(read(json.loads(_fetch(url))))
        except (OSError, ValueError, KeyError, TypeError) as error:
            problems.append(f"{provider} ({type(error).__name__})")
    if not found:
        raise KitError(f"could not update the address lists of {', '.join(problems)}. Try again later")
    if problems:
        logging.getLogger(__name__).warning("Cloud address lists not updated: %s", ", ".join(problems))
    return {**(old or {}), **found}


class Ranges:
    """The lists of a body, ready to be asked."""

    def __init__(self, body):
        self._tables = {provider: _tables(data) for provider, data in (body or {}).items()}

    def with_own(self, own):
        """A new Ranges with one customer's lists. This one, which everybody shares, stays as it is."""
        new = Ranges(own)
        new._tables = {**self._tables, **new._tables}
        return new

    def missing(self):
        """Providers without a list. Their addresses can't be recognized."""
        return [p for p in ("aws", "google", "azure", "cloudflare") if p not in self._tables]

    def owner(self, ip):
        """{provider, region, shared} of the provider's published range that holds the address, or None."""
        address = ipaddress.ip_address(ip)
        number, version = int(address), str(address.version)
        for provider in ("cloudflare", "aws", "google", "azure"):
            tables = self._tables.get(provider, {})
            for shared in (True, False):  # a shared service inside a normal range counts as shared
                starts, rows, reach = tables.get((version, shared), ((), (), ()))
                at = bisect.bisect_right(starts, number) - 1
                while at >= 0 and reach[at] >= number:  # ranges of different regions can nest
                    if number <= rows[at][1]:
                        return {"provider": provider, "region": rows[at][2], "shared": shared}
                    at -= 1
        return None


def _tables(data):
    tables = {}
    for version, rows in data.items():
        for shared in (True, False):  # each of them sorted by where it starts
            part = sorted(row for row in rows if row[3] == shared)
            reach = list(itertools.accumulate((row[1] for row in part), max))  # the furthest end so far
            tables[version, shared] = ([row[0] for row in part], part, reach)
    return tables
