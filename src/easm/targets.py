"""What a tenant wants scanned, the permission for it, and the proof that it may give one.

Every function takes a connection scoped to the tenant `t` (db.scope). People's changes run as easm_app; the worker
reads the same rows as easm_worker, and `approve` runs as the owner, because only an operator may approve a network
or a supplier. Problems a person can fix are KitErrors; an unknown target is a LookupError.
"""
import dataclasses
import ipaddress
import re
import secrets

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .inventory import _storable, audit
from .recon import KitError, scope

ID = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
CHALLENGE = '_easm-challenge'
DNS_SECONDS = 5
# An operator's proof has no token to publish. This text in its place says that it covers suppliers only.
FOR_SUPPLIER = 'supplier'
OPERATOR = 'operator'
MOST_TARGETS = 100  # of one tenant, without the archived ones


def rows(conn, query, params=()):
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute(query, params).fetchall()


def lock(conn, t):
    """One change at a time to what a tenant may scan and to its queue, until the transaction ends."""
    conn.execute("SELECT pg_advisory_xact_lock(hashtextextended('easm-scan/' || %s, 0))", (t,))


# Targets


def create(conn, t, id, description, kind, actor, actor_id):
    """Add a target. It can't be scanned before it has a permission and proof."""
    if not isinstance(id, str) or not ID.fullmatch(id):
        raise KitError('a target name has 1 to 63 lower-case letters, digits and hyphens')
    if kind not in scope.KINDS:
        raise KitError(f"kind must be one of {', '.join(scope.KINDS)}")
    description = '' if description is None else description
    if not _storable(description) or len(description) > scope.LONGEST_TEXT:
        raise KitError(f'the description is a text of at most {scope.LONGEST_TEXT} characters')
    with conn.transaction():
        lock(conn, t)  # so that two at once don't both become the last one
        if conn.execute('SELECT count(*) FROM targets WHERE tenant=%s AND archived_at IS NULL',
                        (t,)).fetchone()[0] >= MOST_TARGETS:
            raise KitError(f'an account has at most {MOST_TARGETS} targets. Archive one you no longer need')
        if not conn.execute('INSERT INTO targets(tenant,id,description,kind) VALUES(%s,%s,%s,%s) '
                            'ON CONFLICT DO NOTHING', (t, id, description, kind)).rowcount:
            # Not brought back to life if it was archived: its old permission would count again.
            raise KitError(f"the name '{id}' is in use or was used before. Choose another one")
        audit(conn, t, 'target_created', {'target': id, 'kind': kind}, actor, actor_id)
    return get(conn, t, id)


def get(conn, t, target):
    """{id, description, kind, demo, created_at}, or LookupError if there is none or it was archived."""
    found = isinstance(target, str) and ID.fullmatch(target) and rows(
        conn, 'SELECT id, description, kind, demo, created_at FROM targets '
              'WHERE tenant=%s AND id=%s AND archived_at IS NULL', (t, target))
    if not found:
        raise LookupError('no such target')
    return found[0]


def listing(conn, t):
    return rows(conn, 'SELECT id, description, kind, demo, created_at FROM targets '
                      'WHERE tenant=%s AND archived_at IS NULL ORDER BY id', (t,))


def archive(conn, t, target, actor, actor_id):
    """Take a target away. Its history stays, its name can't be used again, and nothing scans it any more."""
    with conn.transaction():
        lock(conn, t)
        get(conn, t, target)
        conn.execute('UPDATE targets SET archived_at=now() WHERE tenant=%s AND id=%s', (t, target))
        conn.execute('DELETE FROM schedules WHERE tenant=%s AND target=%s', (t, target))
        _end_jobs(conn, t, target, 'The target was archived.')
        audit(conn, t, 'target_archived', {'target': target}, actor, actor_id)


def _end_jobs(conn, t, target, why):
    """End what is queued, and ask the worker to end what runs: its next heartbeat sees the reason."""
    conn.execute("UPDATE scan_jobs SET error=%s, status=CASE status WHEN 'queued' THEN 'stopped' ELSE status END, "
                 "ended_at=CASE status WHEN 'queued' THEN now() END WHERE tenant=%s AND status IN ('queued','running') "
                 'AND error IS NULL AND (%s::text IS NULL OR target=%s)', (why, t, target, target))


# Permission


def grant(conn, t, target, body, actor, actor_id):
    """Store a new version of the permission and return its Scope. A scan that runs under the old one ends."""
    if not isinstance(body, dict):
        raise KitError('permission: expected a mapping')
    with conn.transaction():
        lock(conn, t)
        about = get(conn, t, target)
        if body.get('kind', about['kind']) != about['kind']:
            raise KitError(f"'{target}' is {about['kind']}, and that can't be changed. Add another target instead")
        most = _most(conn, t)
        if not about['demo'] and about['kind'] == 'owned' and isinstance(body.get('authorization'), dict):
            # What is stored is what was agreed to, whatever the default will be one day.
            quiet = min('standard', most, key=scope.INTENSITIES.index)
            body = {**body, 'authorization': {'max_intensity': quiet, **body['authorization']}}
        allowed = scope.parse(target, {**body, 'kind': about['kind']}, 'permission')
        if not about['demo'] and _louder(allowed.max_intensity, most):
            raise KitError(f"permission: this account allows scans up to '{most}'. Ask the operator for more")
        body = {key: value for key, value in body.items() if key != 'kind'}
        # As it was understood, so that a scan covers what people read here.
        body['targets'], body['blacklist'] = allowed.targets, allowed.blacklist
        body['authorization'] = {'granted_by': allowed.granted_by, 'reference': allowed.reference,
                                 'expires': allowed.expires.isoformat(), 'max_intensity': allowed.max_intensity}
        if 'description' in body:
            body['description'] = allowed.description
        if not all(map(_storable, (allowed.granted_by, allowed.reference, allowed.description))):
            raise KitError("permission: a text has characters that can't be stored")
        number = conn.execute('INSERT INTO scan_grants(tenant,target,body,actor,actor_id) VALUES(%s,%s,%s,%s,%s) '
                              'RETURNING id', (t, target, Jsonb(body), actor, actor_id)).fetchone()[0]
        audit(conn, t, 'permission_granted', {'target': target, 'permission': number, 'targets': allowed.targets[:100],
                                              'expires': allowed.expires.isoformat(),
                                              'max_intensity': allowed.max_intensity}, actor, actor_id)
    return allowed


def proposed(conn, t, target):
    """[{host, domain, proven, problem}]: what people confirmed as theirs and the permission does not cover yet.

    Being ours is no permission. `domain` is what a DNS record has to prove, or "" for an address, which only the
    operator can approve. `problem` says why it can never be added as it is.
    """
    now = current(conn, t, target)
    if not now or now[1].kind == 'supplier':
        return []
    border, found = now[1].border, []
    marks = conn.execute("SELECT body FROM target_records WHERE tenant=%s AND target=%s AND kind='assets'",
                         (t, target)).fetchone()
    for host, said in sorted(marks[0].items() if marks else ()):
        if said.get('mine') != 'yes' or border.covering(host) or border.blacklisted(host):
            continue
        try:
            scope.parse(target, {'authorization': {'granted_by': 'x', 'expires': '9999-12-31'}, 'targets': [host]},
                        'permission')
            problem = ''
        except KitError as exc:
            problem = str(exc).removeprefix('permission: ')
        found.append({'host': host, 'domain': scope.registrable(host), 'problem': problem})
    missing = set(unproven(conn, t, dataclasses.replace(now[1], targets=[row['host'] for row in found])))
    return [{**row, 'proven': row['host'] not in missing} for row in found]


def extend(conn, t, target, host, actor, actor_id):
    """Add one confirmed and proven asset to the permission, and nothing else. Returns the new Scope.

    With the proof first, because a permission with an entry that nobody proved stops the scans of all the others. It
    is a new version of the permission like any other, so a scan that runs under the old one ends.
    """
    with conn.transaction():
        lock(conn, t)
        row = next((row for row in proposed(conn, t, target) if row['host'] == host), None)
        if not row:
            get(conn, t, target)
            raise KitError(f"'{host}' is covered already, off limits, or nobody confirmed that it is yours")
        if row['problem']:
            raise KitError(row['problem'])
        if not row['proven']:
            raise KitError(f'there is no proof yet for {host}')
        if (now := current(conn, t, target)[1]).expired():
            raise KitError(f"the permission for '{target}' expired on {now.expires}. Renew it first")
        body = history(conn, t, target, limit=1)[0]['permission']
        # The operator may allow less today than when it was given. That is in force already, so it is what counts.
        auth = {**body['authorization'], 'max_intensity': now.max_intensity}
        return grant(conn, t, target, {**body, 'authorization': auth, 'targets': [*body['targets'], host]},
                     actor, actor_id)


def _most(conn, t):
    found = conn.execute('SELECT max_intensity FROM tenants WHERE id=%s', (t,)).fetchone()
    if not found:
        raise LookupError('no such tenant')
    return found[0]


def _louder(intensity, than):
    return scope.INTENSITIES.index(intensity) > scope.INTENSITIES.index(than)


def current(conn, t, target):
    """(grant_id, Scope) of the permission in force, or None. The operator's limit of today is applied to it."""
    found = conn.execute(
        'SELECT g.id, g.body, x.kind, x.demo FROM targets x JOIN scan_grants g ON g.tenant=x.tenant AND g.target=x.id '
        'WHERE x.tenant=%s AND x.id=%s AND x.archived_at IS NULL ORDER BY g.id DESC LIMIT 1', (t, target)).fetchone()
    if not found:
        return None
    number, body, kind, demo = found
    allowed = scope.parse(target, {**body, 'kind': kind}, 'permission')
    if not demo and _louder(allowed.max_intensity, most := _most(conn, t)):
        allowed.max_intensity = most
    return number, allowed


def history(conn, t, target, limit=100):
    """The versions of the permission, newest first."""
    get(conn, t, target)
    return rows(conn, 'SELECT id, created_at AS at, actor, body AS permission FROM scan_grants '
                      'WHERE tenant=%s AND target=%s ORDER BY id DESC LIMIT %s', (t, target, limit))


# Proof


def _network(value):
    """The network, or None if it is no address at all."""
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None


def _domain(value):
    """The registrable domain of what a person typed, or KitError."""
    if not isinstance(value, str) or len(value) > 300:
        raise KitError('enter a domain such as example.com')
    if _network(value):
        raise KitError('a DNS record can only prove a domain. Ask the operator to approve addresses and networks')
    domain = scope.registrable(value)
    if not domain:
        shown = ''.join(c if c.isprintable() else '?' for c in value)[:100]
        raise KitError(f"'{shown}' is not a domain that one organization can own")
    return domain


def _shown(row):
    dns = row['method'] == 'dns'
    return {'value': row['value'], 'method': row['method'], 'supplier_only': not dns and row['token'] == FOR_SUPPLIER,
            'record': f"{CHALLENGE}.{row['value']}" if dns else None,
            'token': f"easm-verify={row['token']}" if dns else None,
            **{key: row[key] for key in ('created_at', 'checked_at', 'verified_at', 'failed_at')}}


def proofs(conn, t):
    """[{value, method, supplier_only, record, token, created_at, checked_at, verified_at, failed_at}]"""
    return [_shown(row) for row in rows(conn, 'SELECT * FROM scan_proofs WHERE tenant=%s ORDER BY value', (t,))]


def _proof(conn, t, value):
    found = rows(conn, 'SELECT * FROM scan_proofs WHERE tenant=%s AND value=%s', (t, value))
    return found[0] if found else None


def ask_proof(conn, t, value):
    """What to publish in DNS. The same again when asked twice.

    Always about the registrable domain: whoever controls one name below it doesn't speak for the rest. Another
    tenant may prove the same domain with a token of its own, and nobody learns about the other.
    """
    domain = _domain(value)
    conn.execute('INSERT INTO scan_proofs(tenant,value,token) VALUES(%s,%s,%s) ON CONFLICT DO NOTHING',
                 (t, domain, secrets.token_urlsafe(24)))
    return _shown(_proof(conn, t, domain))


def txt(name, resolver=None):
    """The texts of the TXT records at exactly this name. KitError if there is no clear answer.

    An alias (CNAME) is refused: with a wildcard alias to a service that strangers can sign up for, its content
    would not be the domain owner's.
    """
    import dns.exception
    import dns.name
    import dns.resolver

    question = dns.name.from_text(name)
    try:
        if resolver is None:
            resolver = dns.resolver.Resolver()
            resolver.lifetime = DNS_SECONDS
        answer = resolver.resolve(question, 'TXT', lifetime=DNS_SECONDS, search=False)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException:
        raise KitError(f'no DNS server gave an answer about {name}. Try again later') from None
    if answer.canonical_name != question:
        raise KitError(f'{name} is an alias (CNAME). Put a TXT record at the name itself')
    # A long text is cut into pieces of 255 bytes within one record.
    return [b''.join(record.strings).decode('utf-8', 'replace') for record in answer]


def look_up(value, resolve=txt):
    """Ask DNS now, and return a `resolve` for check_proof, so that no database connection waits for DNS."""
    try:
        found = resolve(f'{CHALLENGE}.{_domain(value)}')
    except KitError as exc:
        problem = exc

        def answer(name):
            raise problem
    else:
        def answer(name):
            return found
    return answer


def check_proof(conn, t, value, resolve=txt):
    """Look for the record: what `proofs` shows, with `found` and a `message`. People and the daily check use this.

    A proof that worked before lapses with the second failure at least 20 hours after the first: one DNS problem must
    not end scans, but a domain that changed hands must. This doesn't raise when the record is missing, because the
    failure has to be stored.
    """
    domain = _domain(value)
    row = _proof(conn, t, domain)
    if not row:
        raise KitError(f"ask for the DNS record of '{domain}' first")
    if row['method'] != 'dns':
        return {**_shown(row), 'found': True, 'message': 'The operator approved this.'}
    record, wanted = f'{CHALLENGE}.{domain}', f"easm-verify={row['token']}"
    try:
        found = any(secrets.compare_digest(text.strip().encode('utf-8', 'replace'), wanted.encode())
                    for text in resolve(record))
        message = (f'{domain} is proven.' if found else
                   f'The TXT record at {record} was not found. DNS can take a while.')
    except KitError as exc:
        found, message = False, str(exc)
    if found:
        change = 'checked_at=now(), verified_at=coalesce(verified_at, now()), failed_at=NULL'
    else:
        change = ("checked_at=now(), failed_at=coalesce(failed_at, now()), "
                  "verified_at=CASE WHEN failed_at < now() - interval '20 hours' THEN NULL ELSE verified_at END")
    # The token again, in case the row was replaced while DNS was asked.
    conn.execute(f"UPDATE scan_proofs SET {change} WHERE tenant=%s AND value=%s AND method='dns' AND token=%s",
                 (t, domain, row['token']))
    return {**_shown(_proof(conn, t, domain)), 'found': found, 'message': message}


def unproven(conn, t, allowed):
    """The entries of a permission that nobody has proven. A scan needs this to be empty."""
    domains, networks = set(), []
    supplier = allowed.kind == 'supplier'
    for value, method, token in conn.execute('SELECT value, method, token FROM scan_proofs WHERE tenant=%s '
                                             'AND verified_at IS NOT NULL', (t,)):
        # A supplier is someone else, so its DNS proves nothing about us; and being allowed to watch a supplier
        # doesn't make it ours.
        if (supplier and method != 'operator') or (not supplier and method == 'operator' and token == FOR_SUPPLIER):
            continue
        network = _network(value)
        if network is None:
            domains.add(value)
        elif method == 'operator':
            networks.append(network)

    def proven(entry):
        network = _network(entry)
        if network is None:
            return scope.registrable(entry) in domains
        return any(network.version == n.version and network.subnet_of(n) for n in networks)

    return [entry for entry in allowed.targets if not proven(entry)]


def networks(conn, t):
    """The networks the operator approved as the tenant's own, as sorted CIDR texts. Those of suppliers don't count."""
    found = conn.execute("SELECT value FROM scan_proofs WHERE tenant=%s AND method='operator' AND token<>%s "
                         'AND verified_at IS NOT NULL', (t, FOR_SUPPLIER)).fetchall()
    return sorted(str(network) for value, in found if (network := _network(value)))


def approve(conn, t, value, supplier=False):
    """The operator vouches for a domain or network. `conn` is the owner's: the service can't write such a proof."""
    if _network(value):
        # The same rules as for a permission: not too wide, not private.
        value = scope.parse('approval', {'authorization': {'granted_by': 'operator', 'expires': '9999-12-31'},
                                         'targets': [value]}, 'approval').targets[0]
        value = str(_network(value))
    else:
        domain = _domain(value)
        if domain != value.strip().lower().removesuffix('.'):
            raise KitError(f"'{value}' is part of {domain}. Approve that, or nothing")
        value = domain
    with conn.transaction():
        conn.execute(
            "INSERT INTO scan_proofs(tenant,value,token,method,checked_at,verified_at) "
            "VALUES(%s,%s,%s,'operator',now(),now()) ON CONFLICT (tenant,value) DO UPDATE SET token=excluded.token, "
            "method='operator', checked_at=now(), verified_at=now(), failed_at=NULL",
            (t, value, FOR_SUPPLIER if supplier else OPERATOR))
        audit(conn, t, 'proof_approved', {'value': value, 'supplier': supplier}, 'operator')
    return value


def withdraw(conn, t, value):
    """The operator takes a proof back, whoever gave it. Running scans that need it end."""
    network = _network(value)
    value = str(network) if network else value.strip().lower().removesuffix('.')
    with conn.transaction():
        if not conn.execute('DELETE FROM scan_proofs WHERE tenant=%s AND value=%s', (t, value)).rowcount:
            raise LookupError(f"'{value}' was not approved or proven")
        audit(conn, t, 'proof_withdrawn', {'value': value}, 'operator')
    return value


# Emergency stop


def stop(conn, t, target, actor, actor_id):
    """No scans of a target, or of any with None, until someone resumes. Ends what is queued or runs."""
    with conn.transaction():
        lock(conn, t)
        if target is not None:
            get(conn, t, target)
        conn.execute('INSERT INTO scan_stops(tenant,target,actor) VALUES(%s,%s,%s) ON CONFLICT DO NOTHING',
                     (t, target or '', actor))
        _end_jobs(conn, t, target, f'Stopped by {actor}.')
        audit(conn, t, 'scans_stopped', {'target': target}, actor, actor_id)
    return True


def resume(conn, t, target, actor, actor_id):
    """Lift one stop. Returns whether scans are still stopped: resuming a target doesn't lift a stop of everything."""
    with conn.transaction():
        lock(conn, t)
        if target is not None:
            get(conn, t, target)
        conn.execute('DELETE FROM scan_stops WHERE tenant=%s AND target=%s', (t, target or ''))
        audit(conn, t, 'scans_resumed', {'target': target}, actor, actor_id)
        return stopped(conn, t, target)


def stopped_by(conn, t, target=None):
    """'platform', 'tenant' or 'target', whichever stop reaches furthest, or None."""
    return conn.execute(
        "SELECT CASE WHEN EXISTS (SELECT 1 FROM platform_stop) THEN 'platform' "
        "WHEN EXISTS (SELECT 1 FROM scan_stops WHERE tenant=%s AND target='') THEN 'tenant' "
        "WHEN EXISTS (SELECT 1 FROM scan_stops WHERE tenant=%s AND target=%s) THEN 'target' END",
        (t, t, target or '')).fetchone()[0]


def stopped(conn, t, target=None):
    return stopped_by(conn, t, target) is not None
