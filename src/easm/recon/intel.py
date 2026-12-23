"""Which CVEs are attacked in practice: a local copy of two public lists.

`download` fetches both lists whole, and only the worker calls it. A lookup only reads the local copy, so nobody
outside learns which CVEs or products a customer has. Without a copy every answer is "not known".

The copy is one dict for the table public_lists:
  {"kev": {"at", "exploited": {cve: entry}}, "epss": {"at", "packed": text} or {"at", "scores": {cve: chance}}}
"""
import base64
import binascii
import bisect
import csv
import gzip
import http.client
import io
import json
import re
import struct
import time
import urllib.request
import zlib
from array import array
from datetime import datetime, timezone
from functools import cached_property

from . import KitError, model

KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz'
MAX_DOWNLOAD = 40 * 2**20
MAX_UNPACKED = 200 * 2**20
SILENCE, TOTAL = 20, 120  # seconds without data, seconds for one list

# Words at the end of a product name that do not tell products apart: 'Exchange Server' is 'Exchange'.
SUFFIXES = set('server servers software data center appliance appliances edition editions suite platform'.split())
SUFFIXES |= set('application enterprise community core kernel and ce ee'.split())
# Names made only of these say nothing without the vendor: 'Webmail', 'HTTP Server'.
GENERIC = SUFFIXES | set(
    """http https web webmail mail email media mobile file files portal gateway manager management service
    services framework client agent product products multiple os js net api cloud network security app
    applications remote desktop backup firewall firewalls router routers plugin sql console controller device
    devices nas gpu vpn access cms commerce config forms docs project reader runtime workspace workstation
    frontend controllers cameras cli ui udp ipv6 compact partner publisher replication viewer sense sentry
    tools""".split()
)
# One product, several names. A bare 'Apache' is the web server.
ALIASES = [
    ['apache', 'apache http server', 'apache httpd', 'http server', 'httpd'],
    ['iis', 'internet information services', 'internet information server'],
    ['exchange', 'exchange server', 'outlook web app', 'outlook web access', 'outlook on the web', 'owa'],
    [
        'netscaler',
        'netscaler adc',
        'netscaler gateway',
        'application delivery controller',
        'citrix adc',
        'citrix gateway',
    ],
    ['connect secure', 'pulse connect secure', 'ivanti connect secure', 'pulse secure'],
    ['zimbra', 'zimbra collaboration', 'zimbra collaboration suite', 'zimbra collaborate suite'],
    ['fortios', 'fortigate'],
    ['pan os', 'globalprotect'],
    ['big ip', 'bigip'],
    ['roundcube', 'roundcube webmail'],
    ['log4j', 'log4j2'],
    ['magento', 'adobe commerce'],
    ['node js', 'nodejs'],
    ['next js', 'nextjs'],
    ['postgresql', 'postgres'],
    ['kubernetes', 'k8s'],
    ['sql server', 'microsoft sql server', 'mssql'],
]
ALIASES = [{tuple(name.split()) for name in group} for group in ALIASES]


def words(text):
    """("next", "js") for "Next.js". Names are compared word by word, so "php" is not in "phpMyAdmin"."""
    return tuple(re.findall(r"[^\W_]+", str(text or "").casefold()))


def is_generic(name):
    return all(word in GENERIC for word in name)


def variants(name):
    """All spellings (tuples of words) that mean the same product as `name` (also a tuple)."""
    found = {name}
    short = name
    while short and short[-1] in SUFFIXES:
        short = short[:-1]
    if short and not is_generic(short):
        found.add(short)
    for group in ALIASES:
        if found & group:
            found |= group
    return found - {()}


def product_names(vendor, product):
    """Spellings of one entry of the exploited list, such as "Confluence Data Center and Server"."""
    vendor = words(vendor)
    if 'multiple' in words(product):
        return set()  # 'Multiple Products' names no product
    product = re.sub(r"\b(command line|user) interface\b", "", product, flags=re.I)  # a part of the product
    short_forms = re.findall(r"\(([^()]*)\)", product)
    names = set()
    for part in [*re.split(r",|/|&|\band\b|\bor\b", re.sub(r"\([^()]*\)", " ", product)), *short_forms]:
        part = words(part)
        if part and all(word in SUFFIXES for word in part):  # 'Core' of WordPress, 'Server'
            part = () if names else vendor
        if not part:
            continue
        if part[: len(vendor)] != vendor:
            names |= variants(vendor + part)
        if not is_generic(part) and len(''.join(part)) > 2:
            names |= variants(part)
    return names


def _key(cve):
    _, year, number = cve.split('-')
    return int(year) * 10**7 + int(number)


def _pack(scores):
    """Some 300,000 numbers in a short text. [(key, chance)] in any order."""
    keys, chances = zip(*sorted(dict(scores).items()))
    size = len(keys)
    return base64.b64encode(zlib.compress(struct.pack(f'<{size}Q{size}d', *keys, *chances))).decode()


def _unpack(text):
    """(sorted keys, their chances), two arrays."""
    unpacker = zlib.decompressobj()
    body = unpacker.decompress(base64.b64decode(text), MAX_UNPACKED)
    if not unpacker.eof:
        raise ValueError('cut off, or larger than expected')
    size = len(body) // 16
    numbers = struct.unpack(f'<{size}Q{size}d', body)
    return array('Q', numbers[:size]), array('d', numbers[size:])


class Intel:
    def __init__(self, kev=None, epss=None):
        """The two parts of the copy, see above. Both optional; a damaged one counts as missing."""
        kev, epss = (part if isinstance(part, dict) else {} for part in (kev, epss))
        self._kev = kev.get('exploited') or {}
        self._keys, self._chances = array('Q'), array('d')
        try:
            if 'packed' in epss:
                self._keys, self._chances = _unpack(epss['packed'])
            elif epss.get('scores'):
                rows = sorted((_key(cve), chance) for cve, chance in epss['scores'].items())
                self._keys, self._chances = array('Q', [r[0] for r in rows]), array('d', [r[1] for r in rows])
        except (ValueError, TypeError, struct.error, zlib.error, binascii.Error):
            epss = {}
        self.updated = min(filter(None, (kev.get('at'), epss.get('at'))), default=None)

    def exploited(self, cve):
        """The entry of CISA's exploited list, or None."""
        return self._kev.get(str(cve).upper())

    def likelihood(self, cve):
        """Chance (0 to 1) that someone attacks this bug in the next 30 days, or None."""
        cve = str(cve).upper()
        if not model.CVE.fullmatch(cve):
            return None
        key = _key(cve)
        place = bisect.bisect_left(self._keys, key)
        return self._chances[place] if place < len(self._keys) and self._keys[place] == key else None

    @cached_property
    def _by_name(self):
        found = {}
        for entry in self._kev.values():
            for name in product_names(entry['vendor'], entry['product']):
                found.setdefault(name, []).append(entry)
        return found

    def products(self, text):
        """Exploited bugs in the product called `text`, newest first."""
        found = {entry['cve']: entry for name in variants(words(text)) for entry in self._by_name.get(name, ())}
        return sorted(found.values(), key=lambda entry: (entry['added'], entry['cve']), reverse=True)

    @property
    def empty(self):
        return not self._kev


EMPTY = Intel()


def parse(body):
    """The Intel of a copy made by `download`. Reading it takes a moment, so keep the result, not the dict."""
    return Intel(body.get('kev'), body.get('epss')) if isinstance(body, dict) else EMPTY


def _download(url):
    end = time.monotonic() + TOTAL
    body = bytearray()
    with urllib.request.urlopen(url, timeout=SILENCE) as response:
        if not response.geturl().startswith('https://'):
            raise ValueError('it was moved to an address without https')
        while chunk := response.read(2**16):
            body += chunk
            if len(body) > MAX_DOWNLOAD:
                raise ValueError('it is larger than expected')
            if time.monotonic() > end:
                raise ValueError('the download took too long')
    return bytes(body)


def _parse_kev(body):
    found = {}
    for row in json.loads(body)['vulnerabilities']:
        cve = str(row['cveID']).upper()
        if model.CVE.fullmatch(cve):
            found[cve] = {
                'cve': cve,
                'vendor': str(row['vendorProject']).strip()[:200],
                'product': str(row['product']).strip()[:200],
                'name': str(row.get('vulnerabilityName') or '').strip()[:300],
                'ransomware': str(row.get('knownRansomwareCampaignUse')).lower() == 'known',
                'added': str(row.get('dateAdded') or '')[:10],
            }
    if not found:
        raise ValueError('it is empty')
    return {'exploited': found}


def _parse_epss(body):
    """The scores from the CSV: a comment line, then cve,epss,percentile."""
    with gzip.GzipFile(fileobj=io.BytesIO(body)) as packed:
        text = packed.read(MAX_UNPACKED + 1)
    if len(text) > MAX_UNPACKED:
        raise ValueError('it is larger than expected')
    lines = (line for line in io.StringIO(text.decode()) if not line.startswith('#'))
    rows = csv.DictReader(lines)
    if not {'cve', 'epss'} <= set(rows.fieldnames or ()):
        raise ValueError('its format changed')
    found = [(_key(r['cve']), float(r['epss'])) for r in rows if r['epss'] and model.CVE.fullmatch(r['cve'])]
    if not found or not all(0 <= score <= 1 for _, score in found):
        raise ValueError('its format changed')
    return {'packed': _pack(found)}


def download(old=None):
    """A new copy of both lists. One that fails keeps its part of `old`, and `problems` says why.
    KitError if both failed."""
    copy, problems = {}, []
    for part, label, url, read in (
        ('kev', 'CISA exploited list', KEV_URL, _parse_kev),
        ('epss', 'EPSS list', EPSS_URL, _parse_epss),
    ):
        try:
            found = read(_download(url))
        except (OSError, EOFError, ValueError, KeyError, TypeError, AttributeError, csv.Error, zlib.error,
                http.client.HTTPException) as error:
            problems.append(f"{label} ({' '.join(str(error).split())[:120] or type(error).__name__})")
            if (old or {}).get(part):
                copy[part] = old[part]
            continue
        copy[part] = {'at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'), **found}
    if len(problems) == 2:
        raise KitError(f"could not update the {' and the '.join(problems)}; any older copy stays in use")
    return {**copy, 'problems': problems}
