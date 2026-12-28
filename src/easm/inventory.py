"""What the service shows and changes in one tenant's inventory.

Every function takes an easm_app connection already scoped to the tenant `t` (db.scope or db.connect). The
queries name the tenant as well, so a mistake in one of the two does not show another customer's data.
"""
import base64
import json
import re

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

LABELS = ('owned', 'not_owned', 'unreviewed')
OWNERSHIP = ("coalesce((SELECT d.label FROM ownership_decisions d WHERE d.tenant=a.tenant AND d.asset_id=a.id "
             "ORDER BY d.id DESC LIMIT 1), 'unreviewed') AS ownership")

# The indexes for lists have the tenant in this collation, so that no foreign-key check can take one by mistake
# (migrations/005). Without it these queries read the whole table.
BY_KEY = 'tenant COLLATE "C"=%s'


def _rows(conn, query, params):
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute(query, params).fetchall()


def _storable(text):
    """PostgreSQL text cannot hold a NUL or half of a surrogate pair."""
    return isinstance(text, str) and not any(c == '\0' or '\ud800' <= c <= '\udfff' for c in text)


def _text(value, what):
    if not _storable(value):
        raise ValueError(f'{what} must be text without NUL characters')
    return value


def _id(value):
    """The number, if it can be in a bigint column. Otherwise ValueError."""
    if type(value) is not int or not 0 <= value < 2**63:
        raise ValueError('bad cursor')
    return value


def _cursor(*values):
    return base64.urlsafe_b64encode(json.dumps(values, separators=(',', ':')).encode()).decode().rstrip('=')


def _position(cursor, *kinds):
    """The values in a cursor made by _cursor, each of the given type. ValueError if it is damaged."""
    try:
        data = base64.b64decode(cursor + '=' * (-len(cursor) % 4), altchars=b'-_', validate=True)
        values = json.loads(data)
    except (ValueError, TypeError, RecursionError):
        raise ValueError('bad cursor') from None
    if not isinstance(values, list) or len(values) != len(kinds):
        raise ValueError('bad cursor')
    for value, kind in zip(values, kinds):
        if kind is int:
            _id(value)
        elif not _storable(value):
            raise ValueError('bad cursor')
    return values


def _page(rows, limit, cursor):
    """The first `limit` rows, and the cursor of the last one if there are more."""
    return rows[:limit], cursor(rows[limit - 1]) if len(rows) > limit else None


def _limit(limit):
    return max(1, min(int(limit), 500))


def _projection(conn, t, projection):
    """The given projection, or the active one, which can be None. LookupError if the given one does not exist."""
    if projection is None:
        return tenant(conn, t)['active_projection']
    if not exists(conn, t, projection):
        raise LookupError(f'no projection {projection}')
    return projection


def tenant(conn, t):
    rows = _rows(conn, 'SELECT id, name, active_projection FROM tenants WHERE id=%s', (t,))
    if not rows:
        raise LookupError(f"no tenant '{t}'")
    return rows[0]


def projections(conn, t):
    """All projections with the state of their replay, newest first."""
    return _rows(conn, 'SELECT p.id, p.pipeline, p.status, p.watermark, r.checkpoint, r.error FROM projections p '
                       'LEFT JOIN replay_runs r ON r.tenant=p.tenant AND r.projection=p.id '
                       'WHERE p.tenant=%s ORDER BY p.id DESC', (t,))


def exists(conn, t, projection):
    return conn.execute('SELECT 1 FROM projections WHERE tenant=%s AND id=%s', (t, projection)).fetchone() is not None


def quarantine(conn, t, projection, after=None, limit=100):
    """The records this projection could not interpret, in the order of the evidence."""
    limit, position = _limit(limit), _position(after, int, int) if after is not None else (-1, -1)
    _projection(conn, t, projection)
    rows = _rows(conn, 'SELECT q.evidence_id, e.object_key, q.seq, q.reason FROM quarantine q '
                       'JOIN evidence_objects e ON e.tenant=q.tenant AND e.id=q.evidence_id '
                       'WHERE q.tenant=%s AND q.projection=%s AND (q.evidence_id, q.seq) > (%s, %s) '
                       'ORDER BY q.evidence_id, q.seq LIMIT %s', (t, projection, *position, limit + 1))
    rows, following = _page(rows, limit, lambda r: _cursor(r['evidence_id'], r['seq']))
    return {'records': rows, 'next': following}


def assets(conn, t, projection=None, kind=None, q=None, after=None, limit=100):
    """One page of a projection's assets, the active one by default. `q` is a part of the key, in any case."""
    limit, where, params = _limit(limit), '', []
    if kind:
        where += ' AND a.kind=%s'
        params.append(_text(kind, 'kind'))
    if q:
        where += ' AND a.canonical_key ILIKE %s'
        params.append('%' + re.sub(r'([\\%_])', r'\\\1', _text(q, 'q')) + '%')
    if after is not None:
        where += ' AND (a.kind, a.canonical_key) > (%s, %s)'
        params += _position(after, str, str)
    projection = _projection(conn, t, projection)
    if projection is None:
        return {'projection': None, 'assets': [], 'next': None}
    rows = _rows(conn, f'SELECT a.id, a.kind, a.canonical_key AS key, a.first_seen, a.last_seen, {OWNERSHIP} '
                       f'FROM assets a WHERE a.{BY_KEY} AND a.projection=%s{where} '
                       'ORDER BY a.kind, a.canonical_key LIMIT %s', (t, projection, *params, limit + 1))
    rows, following = _page(rows, limit, lambda r: _cursor(r['kind'], r['key']))
    return {'projection': projection, 'assets': rows, 'next': following}


def asset(conn, t, asset_id, projection=None):
    """One asset with its neighbours and the history of decisions. None if the projection does not have it."""
    projection = _projection(conn, t, projection)
    if projection is None or not _storable(asset_id):
        return None
    found = _rows(conn, f'SELECT a.id, a.kind, a.canonical_key AS key, a.first_seen, a.last_seen, {OWNERSHIP} '
                        'FROM assets a WHERE a.tenant=%s AND a.projection=%s AND a.id=%s', (t, projection, asset_id))
    if not found:
        return None
    edges = []
    for direction, here, there in (('out', 'src', 'dst'), ('in', 'dst', 'src')):
        edges += _rows(conn, f"SELECT e.relation, '{direction}' AS direction, o.id, o.kind, o.canonical_key AS key, "
                             'e.first_seen, e.last_seen FROM asset_edges e JOIN assets o '
                             f'ON o.tenant=e.tenant AND o.projection=e.projection AND o.id=e.{there} '
                             f'WHERE e.{BY_KEY if here == "dst" else "tenant=%s"} AND e.projection=%s AND e.{here}=%s '
                             'ORDER BY e.relation, o.kind, o.canonical_key', (t, projection, asset_id))
    decisions = _rows(conn, 'SELECT label, actor, reason, decided_at FROM ownership_decisions '
                            'WHERE tenant=%s AND asset_id=%s ORDER BY id DESC', (t, asset_id))
    return {**found[0], 'projection': projection, 'edges': edges, 'decisions': decisions}


def decide(conn, t, asset_id, label, reason, actor_id, actor):
    """Record who says whether an asset is owned, and why. Earlier decisions stay."""
    if label not in LABELS:
        raise ValueError(f"label must be one of {', '.join(LABELS)}")
    reason = _text(reason, 'reason').strip()
    if not reason:
        raise ValueError('give a reason')
    with conn.transaction():
        found = _storable(asset_id) and conn.execute(
            'SELECT kind, canonical_key FROM assets WHERE tenant=%s AND id=%s LIMIT 1', (t, asset_id)).fetchone()
        if not found:
            raise LookupError('no such asset')
        decision = _rows(conn, 'INSERT INTO ownership_decisions(tenant, asset_id, label, actor, actor_id, reason) '
                               'VALUES(%s,%s,%s,%s,%s,%s) RETURNING label, actor, reason, decided_at',
                         (t, asset_id, label, actor, actor_id, reason))[0]
        audit(conn, t, 'asset_decided', {'asset': asset_id, 'kind': found[0], 'key': found[1], 'label': label,
                                         'reason': reason}, actor, actor_id)
    return decision


def audit(conn, t, action, detail, actor, actor_id=None):
    """Add to the audit log, in the caller's transaction, so that it says neither more nor less than what happened."""
    conn.execute('INSERT INTO audit_log(tenant, actor_id, actor, action, detail) VALUES(%s,%s,%s,%s,%s)',
                 (t, actor_id, actor, action, Jsonb(detail)))


def audit_entries(conn, t, before=None, limit=100):
    """The tenant's audit log, newest first. `before` is the `next` of the page before."""
    limit = _limit(limit)
    if before is not None and not re.fullmatch('[0-9]{1,18}', str(before)):
        raise ValueError('before must be the next of an earlier page')
    position = int(before) if before is not None else 2**63 - 1
    rows = _rows(conn, 'SELECT id, at, actor, action, detail FROM audit_log WHERE tenant=%s AND id<%s '
                       'ORDER BY id DESC LIMIT %s', (t, position, limit + 1))
    rows, following = _page(rows, limit, lambda r: str(r['id']))
    return {'entries': rows, 'next': following}
