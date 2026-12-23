"""A tenant's settings for other services and its API keys, encrypted with EASM_SECRET_KEY.

Secrets go in and are never shown again: people see which ones are set. Without the key, integrations are off and
everything else works. Functions that take a connection need one scoped to the tenant `t` (db.scope or db.connect).
"""
import json
import os
import re
from datetime import datetime, timedelta, timezone

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from psycopg.types.json import Jsonb

from . import db, outbound
from .inventory import audit
from .recon import KitError, tickets

KEY = 'EASM_SECRET_KEY'
SECRET, NEEDED, OPTIONAL = 'secret', 'needed', 'optional'
FIELDS = {
    'slack': {'webhook_url': SECRET},
    'splunk': {'url': NEEDED, 'hectoken': SECRET, 'index': OPTIONAL, 'source': OPTIONAL},
    'elastic': {'url': NEEDED, 'username': NEEDED, 'password': SECRET},
    'jira': {'url': NEEDED, 'email': NEEDED, 'token': SECRET, 'project': NEEDED, 'type': OPTIONAL},
    'servicenow': {'url': NEEDED, 'username': NEEDED, 'password': SECRET, 'group': OPTIONAL},
    'github': {'repository': NEEDED, 'token': SECRET},
}
KINDS = (*FIELDS, 'bbot')
TICKETS = tuple(tickets.SYSTEMS)
# The modules of BBOT that take an API key, as in secrets.example.yml of recon-recursion.
MODULES = (
    'bevigil', 'bufferoverrun', 'builtwith', 'c99', 'censys_dns', 'certspotter', 'chaos', 'dnsdumpster', 'fullhunt',
    'leakix', 'otilabs', 'otx', 'securitytrails', 'shodan_dns', 'subdomainradar', 'trickest', 'virustotal',
    'github_codesearch', 'github_org', 'hunterio', 'postman', 'postman_download')
LONGEST = 1000
KEYS_PER_MODULE = 10
BUSY = timedelta(minutes=3)  # longer than all requests for one ticket take
PRINTABLE = re.compile(r'[\x20-\x7e]*')


class Settings(dict):
    """A dict with secrets that doesn't show them when it is printed or logged."""

    def __repr__(self):
        return f"<settings: {', '.join(map(str, self))}>"

    __str__ = __repr__


# Encryption

def available():
    """Whether settings can be stored at all."""
    return _box() is not None


def _box():
    """The keys of EASM_SECRET_KEY: the first one encrypts, and older ones after a comma still decrypt."""
    keys = [key.strip() for key in os.environ.get(KEY, '').split(',') if key.strip()]
    try:
        return MultiFernet([Fernet(key) for key in keys]) if keys else None
    except ValueError:
        pass
    raise db.Misconfigured(f'{KEY} is not a key. Make one with: easm-admin secret-key')


def _seal(box, t, kind, fields):
    return box.encrypt(json.dumps({'tenant': t, 'kind': kind, 'fields': fields}).encode())


def _unseal(box, t, kind, secret):
    """The fields, or None if they are from another key, tenant or kind."""
    try:
        found = json.loads(box.decrypt(bytes(secret)))
    except (InvalidToken, ValueError):
        return None
    return found['fields'] if (found.get('tenant'), found.get('kind')) == (t, kind) else None


# What an admin enters

def _kind(kind):
    if kind not in KINDS:
        raise KitError(f"there is no such integration. Choose one of: {', '.join(KINDS)}")
    return kind


def _text(name, value):
    if not isinstance(value, str) or len(value) > LONGEST:
        raise KitError(f'{name} must be a text of at most {LONGEST} characters')
    if not PRINTABLE.fullmatch(value.strip()):
        raise KitError(f'{name} has a character that is not allowed')
    return value.strip()


def _merge(kind, fields, old):
    """The new settings of a service. What isn't named stays, and an empty secret counts as not named."""
    known = FIELDS[kind]
    new = {}
    for name, value in fields.items():
        if name not in known:
            raise KitError(f"{kind} has only these fields: {', '.join(known)}")
        text = _text(name, '' if value is None else value)
        if text or known[name] != SECRET:
            new[name] = text
    merged = {name: text for name, text in {**old, **new}.items() if text}
    if missing := [name for name, rule in known.items() if rule != OPTIONAL and name not in merged]:
        raise KitError(f"{kind} needs: {', '.join(missing)}")
    _check(kind, merged)
    # Otherwise an admin could have a secret they can't see sent to a server of their own.
    secrets = [name for name, rule in known.items() if rule == SECRET]
    if 'url' in merged and old.get('url') not in (None, merged['url']) and not all(new.get(s) for s in secrets):
        raise KitError(f"the address changed, so enter this again: {', '.join(secrets)}")
    return merged


def _check(kind, fields):
    """Check the address of a service, and store it in one form."""
    if kind == 'slack':
        if not outbound.check('slack', fields['webhook_url']).path.startswith('/services/'):
            raise KitError(f"the address must look like {outbound.HOSTS['slack'][2]}")
    elif kind == 'github':
        owner, _, name = fields['repository'].partition('/')
        if not re.fullmatch(r'[\w.-]+/[\w.-]+', fields['repository'], re.A) or {owner, name} & {'.', '..'}:
            raise KitError('repository must look like owner/name')
    else:
        place = outbound.check(kind, fields['url'])
        end = {'splunk': ('/services/collector', '/services/collector/event'), 'elastic': ('/_doc',)}.get(kind)
        if '?' in place.path or not (place.path.endswith(end) if end else place.path == '/'):
            raise KitError(f'the address must look like {outbound.HOSTS[kind][2]}')
        fields['url'] = place.url if end else place.server


def _merge_keys(fields, old):
    """{module: {'api_key': text or texts}}. None removes a module's key, and an empty one changes nothing."""
    merged = dict(old)
    for module, options in fields.items():
        if module not in MODULES:
            raise KitError(f"these modules take a key: {', '.join(MODULES)}")
        if options is not None and (not isinstance(options, dict) or set(options) != {'api_key'}):
            raise KitError(f'{module} takes one field: api_key')
        value = options and options['api_key']
        if value is None:
            merged.pop(module, None)
            continue
        many = value if isinstance(value, list) else [value]
        if len(many) > KEYS_PER_MODULE:
            raise KitError(f'{module} takes at most {KEYS_PER_MODULE} keys')
        if texts := [text for text in (_text(module, one) for one in many) if text]:
            merged[module] = {'api_key': texts if len(texts) > 1 else texts[0]}
    return merged


def _seen(kind, fields):
    """What people may see again: {field: its text, or True for a secret that is set}."""
    if kind == 'bbot':
        return dict.fromkeys(fields, True)
    return {name: True if FIELDS[kind][name] == SECRET else text for name, text in fields.items()}


def save(conn, t, kind, fields, actor, actor_id):
    """Store settings, or change only the given ones. Returns the entry as in `shown`."""
    _kind(kind)
    if not isinstance(fields, dict):
        raise KitError('send the fields and their values')
    box = _box()
    if not box:
        raise KitError('integrations are switched off on this installation. The operator has to set a secret key')
    with conn.transaction():
        # Two admins at once: the second one changes what the first one stored.
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended('integrations/' || %s, 0))", (t,))
        rows = dict(conn.execute('SELECT kind, secret FROM integrations WHERE tenant=%s', (t,)).fetchall())
        if kind in TICKETS and (others := [k for k in TICKETS if k != kind and k in rows]):
            raise KitError(f'tickets go to {tickets.NAMES[others[0]]}. Remove it first')
        old = (_unseal(box, t, kind, rows[kind]) if kind in rows else None) or {}
        new = _merge_keys(fields, old) if kind == 'bbot' else _merge(kind, fields, old)
        if new:
            conn.execute(
                'INSERT INTO integrations(tenant, kind, shown, secret, actor) VALUES(%s,%s,%s,%s,%s) '
                'ON CONFLICT (tenant, kind) DO UPDATE SET shown=EXCLUDED.shown, secret=EXCLUDED.secret, '
                'actor=EXCLUDED.actor, updated_at=now()',
                (t, kind, Jsonb(_seen(kind, new)), _seal(box, t, kind, new), actor))
        else:
            conn.execute('DELETE FROM integrations WHERE tenant=%s AND kind=%s', (t, kind))
        changed = sorted(name for name in {*old, *new} if old.get(name) != new.get(name))
        audit(conn, t, 'integration_saved', {'kind': kind, 'changed': changed}, actor, actor_id)
    return next(row for row in shown(conn, t) if row['kind'] == kind)


def delete(conn, t, kind, actor, actor_id):
    """Forget the settings and secrets of a service. LookupError if there are none."""
    _kind(kind)
    with conn.transaction():
        if not conn.execute('DELETE FROM integrations WHERE tenant=%s AND kind=%s', (t, kind)).rowcount:
            raise LookupError('this integration is not set up')
        audit(conn, t, 'integration_deleted', {'kind': kind}, actor, actor_id)


def shown(conn, t):
    """[{kind, configured, shown, updated_at}] for every kind there is. A secret that is set is only `true`."""
    on = available()
    rows = {kind: row for kind, *row in conn.execute(
        'SELECT kind, shown, updated_at FROM integrations WHERE tenant=%s', (t,)).fetchall()}
    return [{'kind': kind, 'configured': on and kind in rows, 'shown': rows[kind][0] if kind in rows else {},
             'updated_at': rows[kind][1] if kind in rows else None} for kind in KINDS]


# For the code that uses them

def load(conn, t, kind):
    """The settings with their secrets, or None if there are none. KitError if the key no longer fits."""
    _kind(kind)
    box = _box()
    row = conn.execute('SELECT secret FROM integrations WHERE tenant=%s AND kind=%s', (t, kind)).fetchone()
    if not box or not row:
        return None
    fields = _unseal(box, t, kind, row[0])
    if fields is None:
        raise KitError(f'the settings of {kind} are from another secret key. Enter them again')
    if kind == 'bbot':
        fields = {module: Settings(options) for module, options in fields.items()}
    return Settings(fields)


def ticket_system(conn, t):
    """The name of the ticket system, or None when none is set up. Reads no secret."""
    if not available():
        return None
    row = conn.execute('SELECT kind FROM integrations WHERE tenant=%s AND kind=ANY(%s) LIMIT 1',
                       (t, list(TICKETS))).fetchone()
    return tickets.NAMES[row[0]] if row else None


def ticket_settings(conn, t):
    """The settings of the ticket system with its kind as `system`, or KitError when none is set up."""
    for kind in TICKETS:
        if found := load(conn, t, kind):
            return Settings(found, system=kind)
    raise KitError('no ticket system is set up. An admin can do that under Settings, Integrations')


# Tickets, which need the database before and after the request but not during it

def _change(conn, t, target, issue_id, change):
    """Replace one issue's entry with what `change` makes of it, under a lock."""
    conn.execute("INSERT INTO target_records(tenant, target, kind, body) VALUES(%s,%s,'tickets','{}') "
                 'ON CONFLICT DO NOTHING', (t, target))
    row = conn.execute("SELECT body FROM target_records WHERE tenant=%s AND target=%s AND kind='tickets' FOR UPDATE",
                       (t, target)).fetchone()
    entry = change(row[0].get(issue_id))
    body = {**row[0], issue_id: entry} if entry else {k: v for k, v in row[0].items() if k != issue_id}
    conn.execute("UPDATE target_records SET body=%s, version=version+1, updated_at=now() "
                 "WHERE tenant=%s AND target=%s AND kind='tickets'", (Jsonb(body), t, target))
    return entry


def ticket(scoped, t, target, issue, actor, actor_id, demo=False, send=outbound.request):
    """Open a ticket for an issue of the State, or tell the one it has what happened since. Returns the ticket.

    `scoped` makes a transaction for the tenant, such as `lambda: db.scope(pool, tenant=t)`. It is used twice, so
    that no connection waits for another company's server. In between, the entry is marked as busy, so that two
    clicks can't open two tickets.
    """
    now, token = datetime.now(timezone.utc), os.urandom(8).hex()

    def reserve(entry):
        busy = (entry or {}).get('busy')
        if busy and now - datetime.fromisoformat(busy['at']) < BUSY:
            raise KitError('somebody is already doing this. Wait a moment')
        return {**(entry or {}), 'busy': {'at': now.isoformat(), 'by': token}}

    def release(entry):
        """Only what we marked ourselves."""
        entry = dict(entry or {})
        if (entry.get('busy') or {}).get('by') == token:
            del entry['busy']
        return entry

    with scoped() as conn:
        settings = tickets.DEMO if demo else ticket_settings(conn, t)
        entry = _change(conn, t, target, issue['id'], reserve)
    old = {name: value for name, value in entry.items() if name != 'busy'}
    record, said, done = {issue['id']: old} if old else {}, [], None
    try:
        if old:
            changed, complete = tickets.update(record, settings, [issue], send, said.append)
            if not complete:
                raise KitError(said[-1].removeprefix('Warning: '))
        else:
            changed = tickets.open_ticket(record, settings, issue, send, target)
        done = changed[issue['id']]
    finally:
        with scoped() as conn:
            _change(conn, t, target, issue['id'], lambda entry: done or release(entry))
            if done and done != old:
                audit(conn, t, 'ticket_updated' if old else 'ticket_opened',
                      {'target': target, 'issue': issue['id'], 'ticket': done['key'], 'system': done['system']},
                      actor, actor_id)
    return done
