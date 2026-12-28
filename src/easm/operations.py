"""Tenant policy and shared work derived from saved evidence. Nothing here starts a scan."""
import datetime as dt
import uuid

from . import coverage, executive, state
from .recon import KitError, assets, view


def deadlines(conn, tenant):
    critical, high = conn.execute('SELECT critical_days, high_days FROM tenants WHERE id=%s', (tenant,)).fetchone()
    return {'critical': critical, 'high': high}


def record(conn, tenant, target, kind):
    row = conn.execute('SELECT body FROM target_records WHERE tenant=%s AND target=%s AND kind=%s',
                       (tenant, target, kind)).fetchone()
    return row[0] if row else {}


def coverage_report(connection, store, tenant, target, run):
    ws = state.fresh_workspace(connection, store, tenant, target)
    with connection() as conn:
        known = record(conn, tenant, target, 'reference')
        denied = assets.not_ours(ws.scope.targets if ws.scope else (), ws.records.get('assets', {}))
        known = {host: row for host, row in known.items() if not denied(host)}
        info = {'reference': known, 'failed_at': executive._failed(conn, tenant, target)}
    if not run and not ws.register['scans']:
        return {**info, 'runs': [], 'left_out': ws.register['unreadable']}
    return {**coverage.compare(ws, known, run), **info}


def date(value):
    try:
        return dt.date.fromisoformat(value).isoformat()
    except ValueError:
        raise KitError('choose a valid date') from None


def change_campaign(campaigns, edit, issues, actor):
    old = campaigns.get(edit.id)
    if edit.id and (not old or old['version'] != edit.version):
        raise KitError('the campaign changed. Refresh before editing')
    if edit.action == 'remove' and old:
        del campaigns[edit.id]
        return campaigns
    if edit.action == 'milestone' and old:
        if not 0 <= edit.index < len(old['milestones']):
            raise KitError('choose a milestone')
        old['milestones'][edit.index].update(done=edit.done, actor=actor)
        old['version'] += 1
        return campaigns
    if edit.action != 'save' or not edit.name.strip() or not edit.owner.strip():
        raise KitError('enter a campaign name and owner')
    if not old and len(campaigns) >= 100:
        raise KitError('remove a completed campaign first')
    if not 1 <= len(edit.issues) <= 500 or len(set(edit.issues)) != len(edit.issues):
        raise KitError('choose between 1 and 500 different issues')
    if set(edit.issues) - issues - set(old['issues'] if old else []):
        raise KitError('choose issues on this target')
    due = date(edit.due)
    milestones = []
    kept = {(m['name'], m['due']): m for m in old['milestones']} if old else {}
    for m in edit.milestones:
        key = m.name.strip(), date(m.due)
        if not key[0] or key[1] > due or len(milestones) >= 30:
            raise KitError('use up to 30 named milestones dated on or before the deadline')
        if any((row['name'], row['due']) == key for row in milestones):
            raise KitError('a milestone is listed twice')
        milestones.append(kept.get(key, {'name': key[0], 'due': key[1], 'done': False}))
    key = edit.id or uuid.uuid4().hex
    campaigns[key] = {'id': key, 'name': edit.name.strip(), 'owner': edit.owner.strip(), 'due': due,
                      'issues': edit.issues, 'milestones': milestones, 'version': old['version'] + 1 if old else 1}
    return campaigns


def progress(campaigns, issues, today):
    """Unknown, accepted and manually closed members remain in the denominator, even after a replay."""
    by_id = {i['id']: i for i in issues}
    rows = []
    for campaign in campaigns.values():
        members = [by_id[i] for i in campaign['issues'] if i in by_id]
        fixed = sum(i['status'] == 'fixed' and not i.get('manual') for i in members)
        total = len(campaign['issues'])
        rows.append({**campaign, 'fixed': fixed, 'total': total, 'missing': total - len(members),
                     'overdue': fixed < total and campaign['due'] < today,
                     'returned': sum(bool(i['returned']) and i['status'] in view.UNRESOLVED for i in members)})
    return sorted(rows, key=lambda c: (c['fixed'] == c['total'], c['due'], c['name']))
