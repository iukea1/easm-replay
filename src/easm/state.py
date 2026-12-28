"""One target of one tenant, read from the database: its State, its records and the decisions of people.

Every function takes a connection already scoped to the tenant `t` (db.scope or db.connect), and the queries name
the tenant as well. The State is a cache of what the pipeline and people wrote, so it can always be thrown away.

Building a State takes seconds for a large target. `fresh` and `fresh_overview` therefore take a way to open
connections instead of one, and hold none while they compute. The web service must use those.
"""
import collections
import contextlib
import functools
import hashlib
import json
import logging
import threading
import time
import weakref
from datetime import datetime, timezone
from pathlib import Path

from psycopg.types.json import Jsonb

from . import integrations, runs, services, targets
from .inventory import audit
from .recon import KitError, analyst, executive, family, intel, model, playbook, ranges, register, rules, scope, view
from .recon.services import rows as service_rows

RECORDS = ('family', 'cloud', 'assets', 'owners', 'tickets', 'rules', 'feed')
MAX_SNAPSHOTS = 256  # runs in memory, of all tenants together
MAX_KIB = 300_000  # of JSON text in all of them
MAX_ENTRIES = 300_000  # targets and blacklist entries of the permissions in memory
MAX_SIGNS = 20_000  # signatures of screenshots, 2 KiB each
SAVED_SECONDS = 60  # how long the services of a State with lost pictures count as up to date
OVERVIEW_SECONDS = 5  # after that, `overview` shows the numbers it knows, marked as stale

log = logging.getLogger(__name__)


def _utc(now):
    return now or datetime.now(timezone.utc)


# What is kept in memory

class _Recent:
    """The values used last: at most `most` of them, and at most `room` by weight. Every key starts with the tenant."""

    def __init__(self, most, room=float('inf'), weigh=lambda value: 0):
        self.most, self.room, self.weigh = most, room, weigh
        self.lock, self.kept, self.weight = threading.Lock(), collections.OrderedDict(), 0

    def get(self, key):
        with self.lock:
            if key not in self.kept:
                return None
            self.kept.move_to_end(key)
            return self.kept[key][0]

    def put(self, key, value, weight=None):
        weight = self.weigh(value) if weight is None else weight
        with self.lock:
            self.weight -= self.kept.pop(key, (None, 0))[1]
            if weight > self.room:  # it would push out everything else, and then itself
                return
            self.weight += weight
            self.kept[key] = (value, weight)
            while len(self.kept) > self.most or self.weight > self.room:
                self.weight -= self.kept.popitem(last=False)[1][1]


class _Signs:
    """What visual.compare remembers of one tenant's pictures. A run never changes, so neither does a signature."""

    def __init__(self, t):
        self.t = t

    def get(self, key):
        return _signs.get((self.t, *key))

    def __setitem__(self, key, sign):
        if sign[0]:  # a picture that is missing now may only be out of reach
            _signs.put((self.t, *key), sign)


# (tenant, projection, run) -> register.Run. Read-only for everybody
_snapshots = _Recent(MAX_SNAPSHOTS, MAX_KIB)
# (tenant, grant, kind, tenant's limit or None) -> Scope. A grant never changes. Read-only for everybody
_scopes = _Recent(10_000, MAX_ENTRIES, lambda allowed: 1 + len(allowed.targets) + len(allowed.blacklist))
_signs = _Recent(MAX_SIGNS)  # (tenant, run, file) -> see visual.compare
# (tenant, target) -> (signature, services.stamp, until when) of rows that this process saved without a State, see `ready`
_saved = _Recent(1000)
_lists = {}  # name of a public list -> (updated_at, parsed). The same for all tenants, and only these two
_building = weakref.WeakValueDictionary()  # (tenant, target) -> the lock of those who build its State now
_building_lock = threading.Lock()


def _lock(t, target):
    with _building_lock:
        return _building.setdefault((t, target), threading.Lock())


@functools.cache
def _code():
    """Changes with every version of the code and of the texts and rules that come with it."""
    here = Path(__file__).parent
    digest = hashlib.sha256()
    for path in sorted([Path(__file__), here / 'demo.py', here / 'services.py', *here.glob('recon/*.py'), *here.glob('recon/*.yml')]):
        digest.update(path.name.encode() + b'\0' + path.read_bytes())
    return digest.hexdigest()


# Reading

def _targets(conn, t):
    """{target: [kind, description, demo, grant, its Scope or body, tenant's limit, tenant, created]}.

    Without archived ones."""
    rows = conn.execute(
        'SELECT x.id, x.kind, x.description, x.demo, g.id, NULL, '
        '(SELECT max_intensity FROM tenants WHERE id=x.tenant), x.created_at FROM targets x LEFT JOIN LATERAL '
        '(SELECT s.id FROM scan_grants s WHERE s.tenant=x.tenant AND s.target=x.id '
        ' ORDER BY s.id DESC LIMIT 1) g ON true WHERE x.tenant=%s AND x.archived_at IS NULL ORDER BY x.id',
        (t,)).fetchall()
    known = {name: rest for name, *rest in rows}
    missing = {}
    for about in known.values():
        if about[3] and not (kept := _scopes.get(_scope_key(t, about))):
            missing[about[3]] = about
        elif about[3]:
            about[4] = kept
    if missing:
        for grant, body in conn.execute('SELECT id, body FROM scan_grants WHERE tenant=%s AND id=ANY(%s)',
                                        (t, list(missing))).fetchall():
            missing[grant][4] = body
    for about in known.values():
        about.insert(-1, t)
    return known


def _scope_key(t, about):
    kind, _, demo, grant, _, most, *_ = about
    return t, grant, kind, None if demo else most


def _known(connection, t):
    """What `_targets` says, with every permission understood. That takes a moment, so without a connection."""
    with connection() as conn:
        known = _targets(conn, t)
    for name, about in known.items():
        with contextlib.suppress(KitError):  # shown at that target
            _scope(name, about)
    return known


def _scope(name, known):
    kind, _, demo, grant, body, most, t, _ = known
    if not grant:
        return None
    if isinstance(body, scope.Scope):
        return body
    allowed = scope.parse(name, {**body, 'kind': kind}, 'permission')
    if not demo:  # as targets.current: the operator's limit of today counts
        allowed.max_intensity = min(allowed.max_intensity, most, key=scope.INTENSITIES.index)
    known[4] = allowed
    _scopes.put(_scope_key(t, known), allowed)
    return allowed


def _others(target, known):
    found = []
    for name, about in known.items():
        with contextlib.suppress(KitError):  # shown at that target
            if name != target and (allowed := _scope(name, about)):
                found.append(allowed)
    return found


def _about(conn, t, target, now, known):
    """A Workspace without scans: enough for the part of the State that is never cached."""
    if target not in known:
        raise LookupError(f"no target '{target}'")
    kind, description, demo, *_ = known[target]
    allowed = _scope(target, known[target])
    return view.Workspace(
        tenant=t, target=target, demo=demo, kind=kind, description=description, scope=allowed, now=now, runs=[],
        register={}, records={}, ruleset=None, intel=None, ranges=None, others=[],
        stopped=targets.stopped(conn, t, target), tickets=integrations.ticket_system(conn, t), analyst=analyst.ready(),
        unproven=targets.unproven(conn, t, allowed) if allowed else [], picture=lambda run, file: None)


def _signature(conn, t, target, now, known):
    """Changes whenever something that `view.body` uses has changed.

    Counts come with the highest number, because a row with a lower number can be committed later.
    """
    row = conn.execute(
        'SELECT x.active_projection, '
        '(SELECT array[count(*)::text, max(s.run)] FROM run_snapshots s '
        ' WHERE s.tenant=x.id AND s.projection=x.active_projection AND s.target=%(target)s), '
        '(SELECT array[count(*)::text, max(r.created_at)::text] FROM scan_runs r '
        ' WHERE r.tenant=x.id AND r.target=%(target)s), '
        '(SELECT array[count(*), max(d.id)] FROM issue_decisions d WHERE d.tenant=x.id AND d.target=%(target)s), '
        '(SELECT json_object_agg(r.kind, r.version ORDER BY r.kind) FROM target_records r '
        " WHERE r.tenant=x.id AND r.target=%(target)s AND r.kind NOT IN ('workspace','reference','campaigns','watches')), "
        '(SELECT json_object_agg(l.name, l.updated_at ORDER BY l.name) FROM public_lists l) '
        'FROM tenants x WHERE x.id=%(t)s', {'t': t, 'target': target}).fetchone()
    if not row:
        raise LookupError(f"no tenant '{t}'")
    grants = [(name, about[0], about[3]) for name, about in known.items()]  # another target may cover a domain
    # Which names are ours hangs on what is proven, but not on when that was checked last.
    proven = conn.execute('SELECT value, method, token FROM scan_proofs WHERE tenant=%s AND verified_at IS NOT NULL '
                          'ORDER BY value', (t,)).fetchall()
    parts = [_code(), now.date().isoformat(), t, target, grants, row, proven]
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()


def _runs(conn, t, target, selected=None):
    """The target's regular runs in the active projection, from memory where possible."""
    active = conn.execute('SELECT active_projection FROM tenants WHERE id=%s', (t,)).fetchone()
    if not active or active[0] is None:
        return []
    ended = dict(conn.execute(
        "SELECT s.run, r.manifest->>'ended' FROM run_snapshots s JOIN scan_runs r ON r.tenant=s.tenant AND r.id=s.run AND r.purpose='scan' "
        'WHERE s.tenant=%s AND s.projection=%s AND s.target=%s ORDER BY s.at, s.run', (t, active[0], target)).fetchall())
    names = [name for name in ended if selected is None or name in selected]
    found = {name: run for name in names if (run := _snapshots.get((t, active[0], name)))}
    missing = [name for name in names if name not in found]
    for start in range(0, len(missing), 10):  # not all of the text in memory at once
        for name, body in conn.execute(
                'SELECT run, body::text FROM run_snapshots WHERE tenant=%s AND projection=%s AND run=ANY(%s)',
                (t, active[0], missing[start:start + 10])).fetchall():
            weight, body = 1 + len(body) // 1024, json.loads(body)
            snapshot = model.Snapshot.from_json(body['snapshot'])
            found[name] = register.Run(snapshot, body['health'], body['complete'], ended[name],
                                       body.get('excluded') or [])
            _snapshots.put((t, active[0], name), found[name], weight)
    return [found[name] for name in names]


def _unreadable(conn, t, target):
    """Scans that the active projection could not make sense of, see runs.write_snapshot."""
    return [row[0] for row in conn.execute(
        "SELECT r.id FROM scan_runs r JOIN tenants x ON x.id=r.tenant "
        'JOIN projections p ON p.tenant=x.id AND p.id=x.active_projection '
        "WHERE r.tenant=%s AND r.target=%s AND r.purpose='scan' AND r.last_evidence<=p.watermark AND NOT EXISTS "
        '(SELECT 1 FROM run_snapshots s WHERE s.tenant=r.tenant AND s.projection=p.id AND s.run=r.id) ORDER BY r.id',
        (t, target))]


def _public(conn, name, parse, empty):
    """A list that is the same for everyone, parsed once."""
    row = conn.execute('SELECT updated_at FROM public_lists WHERE name=%s', (name,)).fetchone()
    if not row:
        return empty
    if _lists.get(name, (None,))[0] != row[0]:
        updated, body = conn.execute('SELECT updated_at, body FROM public_lists WHERE name=%s', (name,)).fetchone()
        _lists[name] = (updated, parse(body))
    return _lists[name][1]


def companies(conn):
    """The public list of who owns whom, to look a company up in. Nothing about the customer leaves for it."""
    graph = _public(conn, 'companies', lambda body: family.parse(body) if body else None, None)
    if not graph:
        raise KitError('the public list of companies has not been downloaded yet. Add your companies by hand')
    return graph


@functools.lru_cache(maxsize=16)
def _story(created):
    """The lists of the demo's story, as old as the target. Only demo targets are judged by them."""
    from . import demo

    lists = demo.lists(created)
    return intel.parse(lists['intel']), ranges.Ranges(lists['ranges'])


def _records(conn, t, target):
    rows = conn.execute("SELECT kind, body FROM target_records WHERE tenant=%s AND target=%s AND kind NOT IN ('workspace','reference','campaigns','watches')", (t, target))
    return dict(rows.fetchall())


def _decisions(conn, t, target):
    names = ('id', 'issue_id', 'action', 'fields', 'actor', 'at')
    rows = conn.execute('SELECT id, issue_id, action, fields, actor, decided_at FROM issue_decisions '
                        'WHERE tenant=%s AND target=%s ORDER BY id', (t, target)).fetchall()
    return [{**dict(zip(names, row)), 'at': view.iso(row[-1])} for row in rows]


def _ruleset(record):
    """Our rules and the tenant's own ones for this target."""
    try:
        return rules.compile(rules.common() + rules.parse(record.get('text')))
    except KitError:  # it was accepted once, by an older version of the parser
        return rules.compile(rules.common())


def _fold(conn, t, target, now):
    """(runs, register, records, rule set) of the target as they are now."""
    grant = targets.current(conn, t, target)
    return _told(*_gathered(conn, t, target, now), report_targets=grant[1].targets if grant else ())


def _gathered(conn, t, target, now):
    """All that `_told` needs, so that it can do its work without a connection."""
    records = _records(conn, t, target)
    return (target, now, records, _runs(conn, t, target), _decisions(conn, t, target), runs.checks(conn, t, target),
            _unreadable(conn, t, target))


def _told(target, now, records, found, decisions, checks, unreadable, *, report_targets=None):
    if report_targets is not None:
        found = view.report_runs(found, records.get('assets', {}), report_targets)
    ruleset = _ruleset(records.get('rules') or {})
    folded = register.fold(target, found, decisions, checks, now.date(), rules.versions(ruleset))
    folded['unreadable'] = unreadable
    return found, folded, records, ruleset


def _workspace(conn, store, t, target, now, known):
    """(Workspace, what `_told` needs to complete it)"""
    ws = _about(conn, t, target, now, known)
    parts = _gathered(conn, t, target, now)
    if ws.demo:
        ws.intel, ws.ranges = _story(known[target][-1])
    else:
        ws.intel = _public(conn, 'intel', intel.parse, intel.EMPTY)
        ws.ranges = _public(conn, 'ranges', ranges.Ranges, ranges.Ranges({}))
    ws.others, ws.signs = _others(target, known), _Signs(t)
    ws.picture = lambda run, file: runs.read_file(conn, store, t, run, file)
    return ws, parts


def _complete(ws, parts, *, reporting=True):
    listed = ws.scope.targets if ws.scope else ()
    ws.runs, ws.register, ws.records, ws.ruleset = _told(*parts, report_targets=listed if reporting else None)
    return ws


def workspace(conn, store, t, target, now=None):
    """Raw evidence for the worker and blind ownership audits. Web reports use fresh_workspace."""
    return _complete(*_workspace(conn, store, t, target, _utc(now), _targets(conn, t)), reporting=False)


def fresh_workspace(connection, store, t, target, now=None):
    """The same for the web service: no connection is held while computing. It has no pictures."""
    now, known = _utc(now), _known(connection, t)
    with connection() as conn:
        ws, parts = _workspace(conn, store, t, target, now, known)
    ws.picture = lambda run, file: None
    return _complete(ws, parts)


# The State

def _kept(conn, t, target, signature, part):
    """`part` ("state", "summary" or "executive") of what was built last: (it is up to date, it or None)."""
    row = conn.execute('SELECT signature, body->%s FROM target_states WHERE tenant=%s AND target=%s',
                       (part, t, target)).fetchone()
    return (row[0] == signature, row[1]) if row else (False, None)


def _pictures(connection, store, t, lost):
    def picture(run, file):
        if lost:  # when the store is down, every try takes long
            return None
        try:
            with connection() as conn:
                return runs.read_file(conn, store, t, run, file)
        except runs.Unreadable as problem:
            log.warning('tenant %s: a picture of %s cannot be read: %s', t, run, problem)
            lost.append(file)
            return None

    return picture


def _build(connection, store, t, target, now):
    """(Workspace, body of the State), freshly made and kept for the next one who asks."""
    known = _known(connection, t)
    with connection() as conn:
        # Taken before reading: if something changes in between, the next one who asks builds again.
        signature = _signature(conn, t, target, now, known)
        ws, parts = _workspace(conn, store, t, target, now, known)
    _complete(ws, parts)

    lost = []
    ws.picture = _pictures(connection, store, t, lost)
    body = view.body(ws)
    found = service_rows(ws, body)
    listed = {row['host'] for row in found}
    for asset in body['assets']:  # software and issues bring ports that the asset doesn't name
        asset['listed'] = asset['host'] in listed
    kept = None if lost else Jsonb({
        'summary': view.summary(body), 'state': body, 'executive': executive.part(ws, body)})
    with connection() as conn, conn.transaction():  # both or none, and one process after the other
        services.save(conn, t, target, found)
        if lost:  # everything else is right, so people see it, but the next one who asks tries again
            # Another process may have saved a newer State meanwhile. It must not vouch for these rows.
            conn.execute("UPDATE target_states SET signature='' WHERE tenant=%s AND target=%s", (t, target))
            stamp = services.stamp(conn, t, target)
        else:
            conn.execute('INSERT INTO target_states(tenant, target, signature, body) VALUES(%s,%s,%s,%s) '
                         'ON CONFLICT (tenant, target) DO UPDATE SET signature=excluded.signature, body=excluded.body, '
                         'built_at=now()', (t, target, signature, kept))
    if lost:  # only now, when the rows are really there
        _saved.put((t, target), (signature, stamp, time.monotonic() + SAVED_SECONDS))
    return ws, body


def _ready(connection, t, target, now):
    """The State, if nothing changed since it was built. Otherwise None."""
    known = _known(connection, t)
    with connection() as conn:
        about = _about(conn, t, target, now, known)
        current, body = _kept(conn, t, target, _signature(conn, t, target, now, known), 'state')
    return view.finish(about, body) if current else None


def fresh(connection, store, t, target, now=None):
    """The State of a target. `connection()` opens a scoped connection; none is held while computing."""
    now = _utc(now)
    if ready := _ready(connection, t, target, now):
        return ready
    with _lock(t, target):  # the others wait for the first one's work, without a connection
        return _ready(connection, t, target, now) or view.finish(*_build(connection, store, t, target, now))


def ready(connection, store, t, target, now=None):
    """Afterwards the table `services` is as fresh as the State. Doesn't read the State, which can be large.

    The rows don't depend on what the pictures show. So those that were saved while one could not be read are good for
    a while, as long as nobody else changed them, or every request would build the State again."""
    def current():
        known = _known(connection, t)
        with connection() as conn:
            row = conn.execute('SELECT signature FROM target_states WHERE tenant=%s AND target=%s', (t, target)).fetchone()
            signature = _signature(conn, t, target, now, known)
            if row and row[0] == signature:
                return True
            saved, stamp, until = _saved.get((t, target)) or (None, None, 0)
            return saved == signature and time.monotonic() < until and services.stamp(conn, t, target) == stamp

    now = _utc(now)
    if current():
        return
    with _lock(t, target):
        if not current():
            _build(connection, store, t, target, now)


def last_scan(conn, t, target):
    """When the newest finished scan began, or None. As `last_scan` in the State, but without reading that."""
    for run, projection, at in conn.execute(
            'SELECT s.run, s.projection, s.at FROM run_snapshots s '
            'JOIN tenants x ON x.id=s.tenant AND x.active_projection=s.projection '
            "JOIN scan_runs r ON r.tenant=s.tenant AND r.id=s.run AND r.purpose='scan' "
            'WHERE s.tenant=%s AND s.target=%s ORDER BY s.at DESC', (t, target)).fetchall():
        # One by one, because a snapshot can have megabytes and nearly always the first one is it.
        if conn.execute("SELECT body->'snapshot'->'finished' FROM run_snapshots "
                        'WHERE tenant=%s AND projection=%s AND run=%s', (t, projection, run)).fetchone()[0]:
            return view.iso(at)
    return None


def fresh_part(connection, store, t, target, now):
    """What the executive view needs of a target, made anew unless somebody else just did."""
    with _lock(t, target):
        known = _known(connection, t)
        with connection() as conn:
            current, part = _kept(conn, t, target, _signature(conn, t, target, now, known), 'executive')
        return part if current else executive.part(*_build(connection, store, t, target, now))


def state(conn, store, t, target, now=None):
    """The State of a target, all of it on this connection."""
    def connection():
        return contextlib.nullcontext(conn)

    now = _utc(now)
    return _ready(connection, t, target, now) or view.finish(*_build(connection, store, t, target, now))


def fresh_overview(connection, store, t, now=None, seconds=OVERVIEW_SECONDS):
    """TargetInfo of every target, the most urgent first. `connection()` opens a scoped connection.

    When there is no time to bring a target up to date, it has the numbers of last time and `stale: True`.
    """
    now, until, rows, old = _utc(now), time.monotonic() + seconds, {}, {}
    known = _known(connection, t)
    for target in known:
        with connection() as conn:  # one after the other, so that other customers get their turn in between
            try:
                about = _about(conn, t, target, now, known)
            except KitError as e:  # one broken permission must not hide the other targets
                rows[target] = {**view.info(_broken(t, target, now, known)), 'error': str(e)}
                continue
            current, numbers = _kept(conn, t, target, _signature(conn, t, target, now, known), 'summary')
        rows[target] = view.info(about, numbers)
        if not current:
            old[target] = about
    for target in old:
        if time.monotonic() >= until:
            rows[target]['stale'] = True
            continue
        try:
            rows[target] = fresh(connection, store, t, target, now)['target']
        except KitError as e:
            rows[target]['error'] = str(e)
        except LookupError:  # archived a moment ago
            del rows[target]
    return sorted(rows.values(), key=lambda row: (-row['top_score'], row['name']))


def _broken(t, target, now, known):
    kind, description, demo, *_ = known[target]
    return view.Workspace(t, target, demo, kind, description, None, now, [], {}, {}, None, None, None, [], False, None,
                          None, [], lambda run, file: None)


def overview(conn, store, t, now=None, seconds=OVERVIEW_SECONDS):
    """TargetInfo of every target, all of it on this connection."""
    return fresh_overview(lambda: contextlib.nullcontext(conn), store, t, now, seconds)


# What people change

def _exists(conn, t, target):
    if not conn.execute('SELECT 1 FROM targets WHERE tenant=%s AND id=%s AND archived_at IS NULL',
                        (t, target)).fetchone():
        raise LookupError(f"no target '{target}'")


def _json(value):
    """The value for a jsonb column. PostgreSQL holds neither NUL nor half of a surrogate pair."""
    text = json.dumps(value, ensure_ascii=False).replace('\\\\', '')  # so that only a real NUL has this form
    if '\\u0000' in text or any('\ud800' <= c <= '\udfff' for c in text):
        raise KitError('the text has characters that cannot be stored')
    return Jsonb(value)


def change_record(conn, t, target, kind, change, actor, actor_id, action, detail):
    """Replace a record by what `change` makes of it, and return the new one. One change waits for another."""
    if kind not in RECORDS and kind not in ('workspace', 'reference', 'campaigns', 'watches'):
        raise ValueError(f'no record {kind!r}')
    with conn.transaction():
        _exists(conn, t, target)
        conn.execute("INSERT INTO target_records(tenant, target, kind, body, version) VALUES(%s,%s,%s,'{}',0) "
                     'ON CONFLICT DO NOTHING', (t, target, kind))
        old = conn.execute('SELECT body FROM target_records WHERE tenant=%s AND target=%s AND kind=%s FOR UPDATE',
                           (t, target, kind)).fetchone()[0]
        new = change(old)
        conn.execute('UPDATE target_records SET body=%s, version=version+1, updated_at=now() '
                     'WHERE tenant=%s AND target=%s AND kind=%s', (_json(new), t, target, kind))
        audit(conn, t, action, {'target': target, **detail}, actor, actor_id)
    return new


def _issue(conn, t, target, issue_id, now):
    """The issue as it is now, or LookupError."""
    signature = _signature(conn, t, target, now, _targets(conn, t))
    row = conn.execute(
        "SELECT signature, jsonb_path_query_first(body, '$.state.issues[*] ? (@.id == $id)', %s) "
        'FROM target_states WHERE tenant=%s AND target=%s', (_json({'id': issue_id}), t, target)).fetchone()
    found = row[1] if row and row[0] == signature else _fold(conn, t, target, now)[1]['issues'].get(issue_id)
    if not found:
        raise LookupError(f"no issue '{issue_id}'")
    return found


def act(conn, t, target, issue_id, action, fields, actor, actor_id=None, now=None):
    """Store what a person decided about an issue. Returns the decision, or None if it changes nothing."""
    now = _utc(now)
    with conn.transaction():
        _exists(conn, t, target)
        issue = _issue(conn, t, target, issue_id, now)
        fields = register.check_action(action, fields, now.date(), issue)
        if action == 'step':
            guide = issue.get('playbook') or playbook.guide(issue, _ruleset(_records(conn, t, target).get('rules') or {}))
            steps = guide['steps']
            if fields['index'] >= len(steps) or steps[fields['index']] != fields['text']:
                raise KitError('the checklist has changed. Refresh the issue and try again')
        return _save_decision(conn, t, target, issue, action, fields, actor, actor_id)


def _save_decision(conn, t, target, issue, action, fields, actor, actor_id):
    issue_id = issue['id']
    if action == 'reopen' and issue['status'] in view.UNRESOLVED:
        return None
    if action == 'close' and issue['evidence'] == 'fixed' and not issue['accepted_until']:
        return None
    decision, at = conn.execute(
        'INSERT INTO issue_decisions(tenant, target, issue_id, action, fields, actor, actor_id) '
        'VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING id, decided_at',
        (t, target, issue_id, action, _json(fields), actor, actor_id)).fetchone()
    audit(conn, t, 'issue_decided', {'target': target, 'issue': issue_id, 'name': issue['name'],
                                     'action': action, 'fields': fields}, actor, actor_id)
    return {'id': decision, 'issue_id': issue_id, 'action': action, 'fields': fields, 'actor': actor,
            'at': view.iso(at)}


def bulk(connection, store, t, target, ids, action, fields, actor, actor_id):
    """Check the entire selection against one snapshot. Rebuilding after every decision would be quadratic."""
    if action not in ('assign', 'accept') or not 1 <= len(ids) <= 200 or len(set(ids)) != len(ids):
        raise KitError('choose up to 200 different issues to assign or accept')
    now = _utc(None)
    fresh(connection, store, t, target, now)
    with connection() as conn:
        _exists(conn, t, target)
        signature = _signature(conn, t, target, now, _targets(conn, t))
        current, shown = _kept(conn, t, target, signature, 'state')
        if not current:
            raise KitError('results changed. Refresh and review the selection')
        issues = {i['id']: i for i in shown['issues']}
        for key in ids:
            issue = issues.get(key)
            if not issue or issue['status'] not in view.UNRESOLVED:
                raise KitError('choose only open issues')
            clean = register.check_action(action, fields, now.date(), issue)
            _save_decision(conn, t, target, issue, action, clean, actor, actor_id)


def issue_history(connection, t, target, key):
    """Reconstruct the uncapped history on demand, including ticket events for just this issue."""
    now = _utc(None)
    with connection() as conn:
        _exists(conn, t, target)
        about = _targets(conn, t)[target]
        allowed = _scope(target, about)
        current = _story(about[-1])[0] if about[2] else _public(conn, 'intel', intel.parse, intel.EMPTY)
        _, _, records, found, decisions, checks, _ = _gathered(conn, t, target, now)
        tickets = conn.execute(
            "SELECT at, actor, action, detail->>'ticket' FROM audit_log WHERE tenant=%s "
            "AND action IN ('ticket_opened','ticket_updated') AND detail->>'target'=%s AND detail->>'issue'=%s "
            "ORDER BY at, id", (t, target, key)).fetchall()
    found = view.report_runs(found, records.get('assets', {}), allowed.targets if allowed else ())
    versions = rules.versions(_ruleset(records.get('rules') or {}))
    folded = register.fold(target, found, decisions, checks, now.date(), versions, full_history=key, current_intel=current)
    if key not in folded['issues']:
        raise LookupError('unknown issue')
    events = folded['issues'][key]['history']
    events.extend({'at': view.iso(at), 'actor': actor, 'event': event, 'detail': ticket}
                  for at, actor, event, ticket in tickets)
    return {'events': sorted(events, key=lambda e: e['at']), 'states': folded['states'][key]}


def workspace_record(conn, t, target, section):
    _exists(conn, t, target)
    row = conn.execute("SELECT body->%s FROM target_records WHERE tenant=%s AND target=%s AND kind='workspace'",
                       (section, t, target)).fetchone()
    return (row and row[0]) or {}


def comparison(connection, store, t, target, before, after):
    with connection() as conn:
        reviews = workspace_record(conn, t, target, 'reviews')
        marks = _records(conn, t, target).get('assets', {})
        grant = targets.current(conn, t, target)
        found = _runs(conn, t, target, {before, after} if before or after else None)
    lost = []
    found = view.report_runs(found, marks, grant[1].targets if grant else ())
    compared = view.compare_runs(t, target, found, before, after, _pictures(connection, store, t, lost), _Signs(t))
    if not compared:
        return {'rows': []}
    for row in compared['rows']:
        key = [compared['before'], compared['after'], row['side'], row['kind'],
               row.get('id') or row.get('url') or row['label']]
        row['key'] = hashlib.sha256(json.dumps(key).encode()).hexdigest()
        row['review'] = reviews.get(row['key'])
    return {**compared, 'missing_pictures': bool(lost)}
