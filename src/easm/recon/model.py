"""Turn the events of one scan into a Snapshot: the clean data every other module works with.

BBOT writes one event per line. This is the only module that knows that format, apart
from `diff`. Everything in a Snapshot is untrusted text from other people's servers, and
secrets are masked here so that no caller can leak them.
"""
import dataclasses
import datetime as dt
import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from . import KitError
from .diff import SCAN_DIR, VERIFY, in_scope  # noqa: F401 (VERIFY is part of this module)

EXTRA = 'kit.json'  # written by the kit: {"modules": [all that ran], "findings": [...], "failed": {check: reason},
# "silent": ["host:port" without a readable certificate], "rules": {module: version},
# "certificates": [{host, org, domains}], "tls": [see `_certificates`], "tools": {see scan/tools.py}}
# How much of the facts is kept. The scanner writes no more than this, and `read` takes no more from it.
MAX_CERTIFICATES, MAX_NAMES = 1000, 100  # of one scan, and names on one certificate
MAX_ADDRESSES, MAX_PLACES, MAX_VERSIONS = 10_000, 2000, 10  # networks, places with TLS and versions of it at one place
MAX_LOOKUPS = 10_000  # names that dnsx was asked for
MAX_ALIASES = 20  # on the way from one name. DNS servers give up earlier
MAX_HOST, MAX_WHO, MAX_NETWORK, MAX_VERSION, MAX_TITLE, MAX_URL = 253, 200, 100, 20, 300, 500  # letters
SEVERITIES = ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')
CVE = re.compile(r'CVE-\d{4}-\d{4,7}', re.I)
# Everything after such a label is hidden, up to the end: a secret may contain brackets, spaces and line breaks.
RAW_SECRET = r'(Raw(?:V2)?\s*result|Secret|Extracted\s*Data)\s*:\s*\[(.*)'
VERSION = re.compile(r"[\"']?v?\d+(?:\.\d+){1,3}[\"']?", re.I)  # what nuclei extracts most, and what helps
FOUND_SECRET = r'(secret\s*\([A-Z_]+\)\s*:\s?).*'  # the last words of a discovery path
LABELS = re.compile(r'\b' + RAW_SECRET, re.I | re.S), re.compile(r'\b' + FOUND_SECRET, re.S)
# Where something invisible was taken out, two words may have become one: "My\x0bSecret: [" is "MySecret: [" then.
GLUED = re.compile(RAW_SECRET, re.I | re.S), re.compile(FOUND_SECRET, re.S)
# Terminal colours, control characters except tabs and line ends, and characters that take no room on the screen.
INVISIBLE = re.compile(
    r'\x1b\[[0-?]*[ -/]*[@-~]|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]|\r(?!\n)|[\u00ad\u034f\u061c\u115f\u1160'
    r'\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb'
    r'\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff]'
)
# Secrets that give themselves away without a label: a signed token, a login in an address, a value in a query.
# First what a text must hold for the pattern to match: that is quick to look for, and nearly no text has it.
TOKENS = (
    ('eyJ', re.compile(r'\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*'), 'eyJ…'),
    ('@', re.compile(r'(://[^\s/:@?#]*):[^\s/@?#]+@'), r'\1:…@'),
    ('@', re.compile(r'(://)[^\s/:@?#]{20,}@'), r'\1…@'),
    ('=', re.compile(r'([?&;#](?:(?:access|refresh|id|auth|session|csrf)[_-]?token|token|jwt'
                     r'|(?:api|access|secret)[_-]?key|key|(?:client[_-]?)?secret|password|passwd|pwd|sig|signature'
                     r'|session(?:id)?|x-amz-(?:signature|credential|security-token))=)[^\s&;#"\'<>\])]+', re.I),
     r'\1…'),
)
# All that people can type, except [ and ( of the labels, @, = and the J of eyJ. In a text of nothing else, no pattern
# can match and nothing is invisible. Most texts of a scan are like that, and there are millions.
HARMLESS = re.compile(r"[ !-')-<>?A-IK-Z\\-~]*")
HINT = re.compile(r'(?:.{3})?….{0,2}', re.S)  # what `mask` leaves of a secret; masking it again changes nothing
ID = re.compile(r'[a-z0-9-]{1,64}')
BEFORE_VERSION = re.compile(r':(?=v?\d)')  # "nginx:1.24.0", but not "re:guest", which is a name
PAGE = {'redirect': '', 'server': '', 'login': False}  # what is not known of a site


@dataclass
class Snapshot:
    name: str
    target: str
    profile: str
    stamp: str  # YYYYMMDD-HHMMSS, UTC
    finished: bool = False
    modules: list = field(default_factory=list)
    hosts: dict = field(default_factory=dict)  # name -> {host, ips, tags, path}
    ports: dict = field(default_factory=dict)  # "host:port" -> {host, port, path}
    sites: dict = field(default_factory=dict)  # origin -> {url, host, port, title, status, body_hash, screenshot, path,
    # redirect, server, login}: where it sends people, as the server wrote it, and whether a page asks for a password
    tech: list = field(default_factory=list)  # [{name, version, cpe, host, port, url}]
    tech_paths: dict = field(default_factory=dict)  # (origin, name, version) -> path
    findings: list = field(default_factory=list)  # see `finding`
    rules: dict = field(default_factory=dict)  # "rule-<id>" -> which version of the rule was checked
    certificates: list = field(default_factory=list)  # [{host, org, domains}]
    silent: frozenset = frozenset()  # "host:port" where the certificate check got no certificate to read
    tls: dict = field(default_factory=dict)  # "host:port" -> the facts of its certificate, always with an end
    tls_read: bool = False  # whether the scan kept such facts. Older ones did not, so there silence means nothing
    aliases: dict = field(default_factory=dict)  # host -> [names in order], or None if the order is unknown
    lookups: dict = field(default_factory=dict)  # name -> whether dnsx found an address, for those it was asked for
    networks: dict = field(default_factory=dict)  # address -> {kind: waf, cdn or cloud, name}
    protocols: dict = field(default_factory=dict)  # "host:port" -> {version, versions} of TLS

    @property
    def at(self):
        """ISO 8601 UTC time taken from the name of the run."""
        s = self.stamp
        return f'{s[:4]}-{s[4:6]}-{s[6:8]}T{s[9:11]}:{s[11:13]}:{s[13:15]}Z'

    def to_json(self):
        """Plain JSON. Lists of pairs, because PostgreSQL's jsonb forgets the order of keys."""
        body = {f.name: getattr(self, f.name) for f in dataclasses.fields(self)}
        for name in ('hosts', 'ports', 'sites'):
            body[name] = [[key, value] for key, value in body[name].items()]
        return {**body, 'tech_paths': [[*key, path] for key, path in self.tech_paths.items()],
                'silent': sorted(self.silent)}

    @classmethod
    def from_json(cls, body):
        paths = {tuple(key): path for *key, path in body['tech_paths']}
        pairs = {name: dict(body[name]) for name in ('hosts', 'ports', 'sites')}
        pairs['sites'] = {where: PAGE | site for where, site in pairs['sites'].items()}  # before 1.4.0 without
        return cls(**{**body, **pairs, 'tech_paths': paths, 'silent': frozenset(body['silent'])})


def origin(url):
    """scheme://host:port, always with the port."""
    parts = urlsplit(url)
    try:
        port = parts.port
    except ValueError:
        port = None
    return f"{parts.scheme}://{parts.hostname or ''}:{port or (443 if parts.scheme == 'https' else 80)}"


def mask(text):
    """Hide secret values that trufflehog, badsecrets and nuclei put in descriptions and terminal lines, and those
    in tokens and addresses."""
    text = str(text or '')
    if HARMLESS.fullmatch(text):
        return text.strip()
    text = _labelled(text)
    for sign, pattern, hint in TOKENS:
        if sign in text:
            text = pattern.sub(hint, text)
    return text


def _labelled(text):
    """Only what stands behind a label. Part of the ids of issues, so it must not change: decisions hang on them."""
    text, labels = str(text or ''), LABELS
    if not (text.isascii() and text.isprintable()):  # first, because a label with one inside looks normal to people
        text, taken = INVISIBLE.subn('', text)
        labels = GLUED if taken else LABELS
    if '[' not in text and '(' not in text:
        return text.strip()

    def hide(match):
        value = match[2].split(']')[0].strip()
        if HINT.fullmatch(value) or match[1].lower().startswith('extracted') and VERSION.fullmatch(value):
            return f'{match[1]}: [{value}]'
        # A hint, so that people can recognize which key it is. Short values give too much away.
        return f"{match[1]}: [{f'{value[:3]}…{value[-2:]}' if len(value) >= 16 else '…'}]"

    return labels[1].sub(r'\1…', labels[0].sub(hide, text)).strip()


def clean(value, known=None):
    """The same data with every text masked, and without characters that nobody sees or that PostgreSQL cannot store.

    known: {text: masked} of the same scan. Its paths repeat the same texts many times."""
    known = {} if known is None else known
    if isinstance(value, str):
        if (found := known.get(value)) is None:
            found = known[value] = mask(value if value.isascii() else value.encode('utf-8', 'replace').decode())
        return found
    if isinstance(value, dict):
        return {clean(key, known): clean(item, known) for key, item in value.items()}
    if isinstance(value, (list, tuple, frozenset)):
        return type(value)([clean(item, known) for item in value])
    return value


def finding(name, *, module, severity='INFO', confidence='MEDIUM', host='', port=None, url='', description='', cves=(),
            path=()):
    """One finding. `id` is stable across scans: same problem, same place, same id."""
    known, description = _labelled(description), mask(description)
    severity = str(severity).upper()
    if module == 'retirejs':  # reports INFO for everything and writes the real one in the text
        severity = next(iter(re.findall(r'Severity: (\w+)', description)), severity).upper()
    # A query string changes from scan to scan; the page is the place.
    place = url.split('?')[0].split('#')[0] if url else f'{host}:{port}' if port else host
    # One page can leak several secrets, so there the (masked) text is part of the identity.
    extra = known if module in ('trufflehog', 'badsecrets') else ''
    key = '\n'.join((module, name.strip().lower(), place.lower(), extra))
    found = {match.upper() for match in CVE.findall(f'{name} {description}')} | {str(c).upper() for c in cves or ()}
    return clean({
        'id': hashlib.sha256(key.encode('utf-8', 'replace')).hexdigest()[:12],
        'name': name.strip() or 'Finding',
        'module': module,
        'severity': severity if severity in SEVERITIES else 'INFO',
        'confidence': str(confidence).upper(),
        'host': host,
        'port': port,
        'url': url,
        'place': place,
        'description': description,
        'cves': sorted(found),
        'path': list(path),
    })


def _data(event):
    data = event.get('data_json') or event.get('data') or {}
    return data if isinstance(data, dict) else {'value': str(data)}


def _value(event):
    data = _data(event)
    return str(data.get('url') or data.get('name') or data.get('technology') or data.get('value') or event.get('host')
               or '')


def _path(event, by_uuid, origins, made=None):
    """How it was found: [{type, value, module, text}], from the scan's starting point to the event.

    BBOT's path begins at a seed. For a confirmed asset, `origins` knows how it was found before that.
    `made`: the steps of this scan so far, because all that was found on a host starts with the same ones.
    """
    steps, made = [], {} if made is None else made
    texts = event.get('discovery_path') or []
    for i, uuid in enumerate(event.get('parent_chain') or []):
        text = str(texts[i] or '') if i < len(texts) else ''
        if not (step := made.get((uuid, text))):
            known = by_uuid.get(uuid)
            step = made[uuid, text] = {
                'type': uuid.split(':')[0],
                'value': _value(known) if known else '',
                'module': str(known.get('module') or '') if known else '',
                'text': mask(text),
            }
        steps.append(step)
    for i, step in enumerate(steps):
        if step['module'] == 'SEED' and step['value'] in origins:
            return [*_steps(origins[step['value']]), *steps[i + 1:]]
    return steps


def _steps(path):
    return [{key: str(step.get(key) or '') for key in ('type', 'value', 'module', 'text')} for step in path]


def _port(value):
    return value if type(value) is int and 0 < value < 65536 else None


def _origin(url):
    """The origin, or None if a server came up with an address that is none."""
    try:
        return origin(url)
    except ValueError:
        return None


def events(lines):
    """The events of output.json. A line that is not one becomes None, and what follows it is not read:
    a killed scan can leave half a line. `read` then knows that the scan is not finished."""
    for line in lines:
        if line.strip():
            try:
                event = json.loads(line)
            except (ValueError, RecursionError):
                event = None
            yield event if isinstance(event, dict) else None
            if not isinstance(event, dict):
                return


def read(name, events, extra=None, origins=None):
    """The Snapshot of one run. events: dicts in the order BBOT wrote them, and None for a damaged line.
    extra: kit.json. origins: {host: how it was found before it became a seed}. KitError if they make no sense."""
    match = SCAN_DIR.fullmatch(name)
    if not match:
        raise KitError(f"'{name}' is not a scan folder made by this kit")
    snap = Snapshot(name, match['target'], match['profile'], match['stamp'])
    try:
        dt.datetime.fromisoformat(snap.at)
    except ValueError:
        raise KitError(f"'{name}' does not say when the scan started") from None
    try:
        whole, leads = _read_events(snap, events, origins or {})
        _add_extra(snap, extra)
        _add_tools(snap, (extra or {}).get('tools'), leads)
    except (LookupError, TypeError, ValueError, AttributeError) as error:
        raise KitError(f'the results of {name} are damaged ({type(error).__name__})') from None
    snap.finished = snap.finished and whole
    snap.findings = list({f['id']: f for f in snap.findings}.values())
    known = {}
    for item in dataclasses.fields(snap):
        setattr(snap, item.name, clean(getattr(snap, item.name), known))
    return snap


def _read_events(snap, source, origins):
    """Fill the snapshot. Returns whether no line was damaged, and {name: the aliases it leads to}."""
    kept, whole = [], True
    for event in source:
        if not isinstance(event, dict):
            whole = False
            break
        kept.append(event)
    by_uuid = {e['uuid']: e for e in kept if e.get('uuid')}
    shots, seen, made, leads = {}, set(), {}, {}
    for event in kept:
        kind, data = event.get('type'), _data(event)
        host, port = str(event.get('host') or ''), _port(event.get('port'))
        if kind == 'SCAN':
            snap.finished = data.get('status') == 'FINISHED'
            snap.modules = sorted(set(snap.modules) | set((data.get('preset') or {}).get('modules') or []))
            continue
        if kind == 'DNS_NAME' and isinstance(children := event.get('dns_children'), dict):
            # Also of names that are out of scope: only they know what comes after them.
            _lead(leads, str(event.get('data')), children.get('CNAME'))
        if not in_scope(event):
            continue
        if kind == 'DNS_NAME':
            name = str(event['data'])
            old = snap.hosts.get(name)
            ips = sorted(set(event.get('resolved_hosts') or []) | set(old['ips'] if old else []))
            snap.hosts[name] = {
                'host': name,
                'ips': ips,
                'tags': sorted(set(event.get('tags') or []) | set(old['tags'] if old else [])),
                'path': old['path'] if old else _path(event, by_uuid, origins, made),
            }
        elif kind == 'OPEN_TCP_PORT':
            path = _path(event, by_uuid, origins, made)
            snap.ports.setdefault(str(event['data']), {'host': host, 'port': port, 'path': path})
        elif kind == 'URL':
            url = str(data.get('url') or data.get('value') or '')
            where = _origin(url)
            status = next((int(t[7:]) for t in event.get('tags') or [] if re.fullmatch(r'status-\d{1,3}', t)), None)
            site = snap.sites.get(where)
            if where and (not site or len(url) < len(site['url'])):  # the shortest URL stands for the site
                snap.sites[where] = {
                    'url': url,
                    'host': host,
                    'port': port,
                    'title': str(data.get('http_title') or ''),
                    'status': status,
                    'body_hash': str((data.get('hash') or {}).get('body_mmh3') or ''),
                    'screenshot': '',
                    **PAGE,
                    'redirect': cut(mask(cut(data.get('redirect_location'), None)), MAX_URL),
                    'path': _path(event, by_uuid, origins, made),
                }
        elif kind == 'WEBSCREENSHOT':
            if data.get('url') and data.get('path'):
                shots.setdefault(_origin(str(data['url'])), str(data['path']))
        elif kind == 'TECHNOLOGY':
            name, version = [*BEFORE_VERSION.split(str(data.get('technology') or ''), maxsplit=1), ''][:2]
            if name.startswith('cpe') or name.startswith('/'):  # "cpe:/a:vendor:product:1.0"
                parts = str(data['technology']).replace('cpe:2.3:', '').replace('cpe:/', '').split(':')
                name = name.partition(':')[0]
                name, version = parts[2] if len(parts) > 2 else name, parts[3] if len(parts) > 3 else ''
            url = str(data.get('url') or '')
            row = {
                'name': name.strip(),
                'version': version.strip().strip('*'),
                'cpe': str(data.get('cpe') or ''),
                'host': host,
                'port': port,
                'url': url if _origin(url) else '',
            }
            if row['name'] and tuple(row.values()) not in seen:
                seen.add(tuple(row.values()))
                snap.tech.append(row)
                if row['url']:
                    key = (origin(row['url']), row['name'], row['version'])
                    snap.tech_paths.setdefault(key, _path(event, by_uuid, origins, made))
        elif kind == 'FINDING':
            snap.findings.append(finding(
                str(data.get('name') or data.get('description') or data.get('value') or 'Finding'),
                module=str(event.get('module') or ''),
                severity=data.get('severity') or 'INFO',
                confidence=data.get('confidence') or 'UNKNOWN',
                host=host,
                port=port,
                url=str(data.get('url') or ''),
                description=data.get('description'),
                cves=data.get('cves'),
                path=_path(event, by_uuid, origins, made),
            ))
    for where, shot in shots.items():
        if where in snap.sites:
            snap.sites[where]['screenshot'] = shot
    return whole, leads


def _add_extra(snap, extra):
    """What the kit's own checks found. The file comes from where the scan ran, so its shape is checked."""
    if extra is None:
        return
    snap.findings += [_known_finding(f) for f in extra.get('findings') or ()]
    snap.silent = frozenset(map(str, extra.get('silent') or ()))
    snap.rules = {str(module): str(version) for module, version in (extra.get('rules') or {}).items()}
    snap.certificates = [
        {'host': str(c.get('host') or ''), 'org': str(c.get('org') or ''),
         'domains': [str(domain) for domain in c.get('domains') or ()]}
        for c in extra.get('certificates') or ()
    ]
    snap.tls_read = isinstance(extra.get('tls'), list)
    snap.tls = _certificates(_rows(extra.get('tls')))
    # BBOT records presets and flags, not always every module they resolve to.
    snap.modules = sorted(set(snap.modules) | set(map(str, extra.get('modules') or ())))


def _certificates(rows):
    """{"host:port": facts}. One without an end is left out, so whoever reads them can rely on it."""
    found = {}
    for row in rows:
        host, port, end = _host(row.get('host')), _port(row.get('port')), _date(row.get('not_after'))
        if host and port and end and len(found) < MAX_CERTIFICATES:
            names, more = strings(row.get('names')), row.get('more_names')
            more = (more if type(more) is int and more > 0 else 0) + max(0, len(names) - MAX_NAMES)
            found[f'{host}:{port}'] = {
                'host': host,
                'port': port,
                **{key: cut(row.get(key), MAX_WHO) for key in ('issuer', 'subject')},
                'names': [cut(name, MAX_HOST) for name in names[:MAX_NAMES]],
                'not_before': _date(row.get('not_before')),
                'not_after': end,
                'self_signed': row.get('self_signed') is True,
                'sha256': cut(row.get('sha256'), 64),
                **({'more_names': more} if more else {}),
            }
    return found


def moment(at):
    """2026-12-28T00:00:00Z. Not strftime, which writes the year 900 with three digits, and then nobody can read it."""
    return at.astimezone(dt.timezone.utc).replace(tzinfo=None, microsecond=0).isoformat() + 'Z'


def _date(text):
    """The moment, always written in the same way, or "" if it is none."""
    try:
        at = dt.datetime.fromisoformat(text)
        return moment(at) if at.tzinfo else ''
    except (TypeError, ValueError, OverflowError):
        return ''


# The facts are extras: one of the wrong kind costs only itself, and never the scan. `findings` are another matter.


def strings(value):
    """The texts in a list. Nothing else is a list of texts, least of all a text."""
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def cut(value, most):
    return value[:most] if isinstance(value, str) else ''


def _host(value):
    """A name that is too long is none. Its beginning would be another one."""
    return value if isinstance(value, str) and len(value) <= MAX_HOST else ''


def _rows(value):
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def _table(value):
    return {key: row for key, row in value.items() if isinstance(row, dict)} if isinstance(value, dict) else {}


def _is_ip(text):
    try:
        return bool(ipaddress.ip_address(text))
    except ValueError:
        return False


def _add_tools(snap, facts, leads):
    """What the tools after BBOT know (scan/tools.py), and the aliases, which they and BBOT know together."""
    facts = facts if isinstance(facts, dict) else {}
    for host, about in _table(facts.get('names')).items():
        if host not in leads:
            _lead(leads, host, about.get('cname'))
    snap.aliases = _aliases(snap.hosts, leads)
    asked = dict.fromkeys(strings(facts.get('unanswered')), False) | {
        host: any(map(_is_ip, strings(about['a']))) for host, about in _table(facts.get('names')).items()
        if isinstance(about.get('a'), list)}
    snap.lookups = dict([(name, found) for name, found in asked.items() if _host(name)][:MAX_LOOKUPS])
    networks = [(address, {'kind': about['kind'], 'name': cut(about.get('name'), MAX_NETWORK)})
                for address, about in _table(facts.get('networks')).items()
                if about.get('kind') in ('waf', 'cdn', 'cloud') and _host(address) and _is_ip(address)]
    snap.networks = dict(networks[:MAX_ADDRESSES])
    for row in _rows(facts.get('tls')):
        host, port = _host(row.get('host')), _port(row.get('port'))
        if host and port and len(snap.protocols) < MAX_PLACES:
            versions = [cut(version, MAX_VERSION) for version in strings(row.get('versions'))[:MAX_VERSIONS]]
            snap.protocols[f'{host}:{port}'] = {'version': cut(row.get('version'), MAX_VERSION), 'versions': versions}
    for row in _rows(facts.get('web')):
        if site := snap.sites.get(_origin(cut(row.get('url'), MAX_URL))):
            site['redirect'] = site['redirect'] or cut(row.get('location'), MAX_URL)
            site['server'] = cut(row.get('server'), MAX_TITLE) or site['server']
    for page in _rows(facts.get('pages')):
        if page.get('login') is True and (site := snap.sites.get(_origin(cut(page.get('url'), MAX_URL)))):
            site['login'] = True


def _lead(leads, name, aliases):
    """Note where a name leads. One more than the maximum is enough to know that there are too many."""
    if found := {alias for alias in strings(aliases) if _host(alias)}:
        leads[name] = set(sorted(leads.get(name, set()) | found)[:MAX_ALIASES + 1])


def _aliases(hosts, leads):
    """{host: all aliases behind it, the next one first}. BBOT keeps them without an order, but the first leads to all
    others and the last to none. None if that does not settle it: a name in the middle was not looked up, a circle, or
    more names than any DNS server would follow."""
    known = {}

    def behind(name):
        """All of them, or enough to know that there are too many."""
        if name not in known:
            found, todo = set(), [name]
            while todo and len(found) <= MAX_ALIASES:
                new = leads.get(todo.pop(), set()) - found
                found |= new
                todo += new
            known[name] = found
        return known[name]

    def in_order(host):
        if len(found := behind(host)) > MAX_ALIASES:
            return None
        follow = {name: len(behind(name)) for name in found}
        names = sorted(follow, key=follow.get, reverse=True)
        return names if [follow[name] for name in names] == list(range(len(names)))[::-1] else None

    return {host: in_order(host) for host in hosts if host in leads}


def _known_finding(found):
    """A finding that has its id already. Losing one would look like a fix, so a broken one breaks the scan."""
    if not ID.fullmatch(found['id']) or found['severity'] not in SEVERITIES:
        raise ValueError('not a finding')
    port = found.get('port')
    row = {key: str(found.get(key) or '')
           for key in ('id', 'name', 'module', 'severity', 'confidence', 'host', 'url', 'place', 'description')}
    row |= {'port': int(port) if port else None, 'cves': sorted(map(str, found.get('cves') or ())),
            'path': _steps(found.get('path') or ())}
    return row | ({'rule': str(found['rule'])} if 'rule' in found else {})
