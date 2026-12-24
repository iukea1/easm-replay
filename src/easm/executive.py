"""The executive view of one customer: every target in one answer, and when each member last looked.

As in state.py, `connection()` opens a scoped connection, and none is held while computing.
"""
import time

from . import state
from .recon import KitError, executive, kinds, view

SECONDS = 5  # of building; after that, the targets that are still to be worked out are marked as waiting, and the page asks again
AWAY = '8 hours'  # who comes back sooner is still on the same visit


def shown(connection, store, t, now=None, seconds=SECONDS):
    """{generated, controls, targets}: owned targets first, then suppliers."""
    now, until, rows, made = state._utc(now), time.monotonic() + seconds, [], 0
    known = state._known(connection, t)
    for target in known:
        with connection() as conn:
            failed = _failed(conn, t, target)
            try:
                about = view.info(state._about(conn, t, target, now, known))
            except KitError as e:  # one broken permission must not hide the other targets
                rows.append({**_target(view.info(state._broken(t, target, now, known))), 'error': str(e)})
                continue
            current, part = state._kept(conn, t, target, state._signature(conn, t, target, now, known), 'executive')
        row = {**_target(about), 'failed_scan': failed}
        try:
            if not current and (not made or time.monotonic() < until):  # at least one, so that every look gets further
                made += 1
                current, part = True, state.fresh_part(connection, store, t, target, now)
            rows.append({**row, **part} if current else {**row, 'waiting': True})
        except KitError as e:
            rows.append({**row, 'error': str(e)})
        except LookupError:  # archived a moment ago
            continue
    return {'generated': view.iso(now), 'controls': kinds.catalogue(),
            'targets': sorted(rows, key=lambda row: (row['supplier'], row['name']))}


def _target(info):
    """What can change without a new State: the permission, and whether scans are stopped."""
    return {'title': executive.title(info['name'], info['description']), 'supplier': info['kind'] == 'supplier',
            'demo': info['kind'] == 'demo', 'domains': info['targets'],
            **{key: info[key] for key in ('name', 'expires', 'expired', 'stopped')}}


def _failed(conn, t, target):
    """When the last scan ended, if it did not end well. Such a scan leaves no trace in the State."""
    row = conn.execute("SELECT status, ended_at FROM scan_jobs WHERE tenant=%s AND target=%s AND kind='scan' "
                       "AND status IN ('done','failed','stopped') ORDER BY created_at DESC LIMIT 1", (t, target)).fetchone()
    return view.iso(row[1]) if row and row[0] != 'done' else None


def visit(conn, t, user):
    """The member looks at the page now. Returns when they did so the last time, or None."""
    row = conn.execute(
        'INSERT INTO visits AS v (tenant, user_id) VALUES(%s,%s) ON CONFLICT (tenant, user_id) DO UPDATE SET '
        'before_at=CASE WHEN v.seen_at < now() - %s::interval THEN v.seen_at ELSE v.before_at END, seen_at=now() '
        'RETURNING before_at', (t, user, AWAY)).fetchone()
    return view.iso(row[0])
