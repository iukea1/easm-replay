"""Watch saved results. The inbox and delivery queue survive replay, restarts and overlapping workers."""
import datetime as dt
import hashlib
import json
import uuid

from . import db, executive, integrations, operations, outbound, state
from .recon import KitError, alerts, intel, view

LABELS = {'critical': 'Critical exposure', 'returned': 'Critical exposure returned',
          'tag': 'Tagged asset changed', 'acceptance': 'Acceptance ends within 7 days',
          'product': 'Known exploited vulnerability for a product', 'coverage': 'Coverage gap',
          'owner': 'Open work by owner', 'late': 'Past fix deadline'}
FREQUENCIES = {'instant': 0, 'daily': 1, 'weekly': 7}


def matches(rule, shown, now, lists, limits):
    """Stable key -> message. Include the incident in its key so another return counts again."""
    kind, value = rule['kind'], rule['value'].casefold()
    found = {}
    if kind == 'coverage':
        if not shown['scans']:
            found['none'] = 'No finished scan'
        elif now - dt.datetime.fromisoformat(shown['scans'][0]['at']) > dt.timedelta(days=30):
            found['old'] = 'Latest scan is over 30 days old'
        if shown.get('failed_at'):
            found['failed-' + shown['failed_at']] = 'Most recent scan failed or stopped'
        for source in shown['health'].get('failed', {}):
            found['failed-source-' + source] = f'{source} failed'
        for line in shown['health'].get('blind', []):
            found[line] = line
        for source in shown['health'].get('skipped', {}):
            found['skip-' + source] = f'{source} did not run'
    elif kind == 'product':
        for entry in lists.products(rule['value']):
            found[entry['cve']] = f"{entry['cve']} · {entry['vendor']} {entry['product']} (check applicability)"
    elif kind == 'tag':
        for a in shown['assets']:
            if value in [tag.casefold() for tag in a['mine']['tags']]:
                facts = [a[k] for k in ('ips', 'ports', 'tech', 'open_issues', 'top_score')]
                facts.append([(s.get('url'), s.get('title'), s.get('status')) for s in a['sites']])
                fingerprint = hashlib.sha256(json.dumps(facts, sort_keys=True).encode()).hexdigest()
                found[a['host'] + '/' + fingerprint] = a['host']
    else:
        for i in shown['issues']:
            key = i['id'] + '/' + str(i['returned'])
            text = f"{i['host']} · {i['playbook']['title']}"
            if kind == 'acceptance' and i['status'] == 'accepted':
                if i['accepted_until'] <= (now.date() + dt.timedelta(days=7)).isoformat():
                    found[key + '/' + i['accepted_until']] = text + ' · ' + i['accepted_until']
            if i['status'] not in view.UNRESOLVED:
                continue
            score = i['score']['value']
            if kind == 'owner' and i['owner'].casefold() == value:
                found[key] = text
            if score >= 80 and (kind == 'critical' or kind == 'returned' and i['returned']):
                found[key] = text
            if kind == 'late' and score >= 60:
                since = dt.datetime.fromisoformat(i.get('opened_at') or i['first_seen'])
                if now > since + dt.timedelta(days=limits['critical' if score >= 80 else 'high']):
                    found[key] = text
    return found


def evaluate(record, shown, now, lists, limits, only=None):
    for key, rule in record.get('rules', {}).items():
        if only and key != only:
            continue
        if rule['kind'] == 'product' and lists.empty:
            continue  # an unavailable list is not an empty list
        current = matches(rule, shown, now, lists, limits)
        previous = rule.get('seen')
        changed = {k: v for k, v in current.items() if k not in (previous or {})}
        if rule['kind'] == 'tag':
            if previous is None:
                changed = {}
            else:
                present = set(current.values())
                for k, host in previous.items():
                    if host not in present:
                        changed[k] = host + ' (no longer in the tagged set)'
        rule['seen'] = current
        days = FREQUENCIES[rule['frequency']]
        if days:
            if rule['kind'] in ('tag', 'product'):
                pending = rule.setdefault('pending', {})
                for incident, line in changed.items():
                    # A busy host gets one entry in a digest, even if it changes on every check.
                    pending[incident.split('/')[0]] = line
            if 'next' not in rule:
                rule['next'] = view.iso(now + dt.timedelta(days=days))
            if view.iso(now) < rule['next']:
                continue
            rule['next'] = view.iso(now + dt.timedelta(days=days))
            changed = rule.pop('pending', current)
        if not changed:
            continue
        record['serial'] = record.get('serial', 0) + 1
        entry = {'id': record['serial'], 'watch': key, 'at': view.iso(now), 'title': LABELS[rule['kind']],
                 'value': rule['value'], 'count': len(changed), 'lines': list(changed.values())[:30],
                 'issues': [k.split('/')[0] for k in list(changed)[:30]] if rule['kind'] in
                 ('critical', 'returned', 'late', 'acceptance', 'owner') else []}
        if rule['channel'] == 'slack' and not shown['demo']:
            entry['delivery'] = 'pending'
        record.setdefault('inbox', []).insert(0, entry)
        del record['inbox'][200:]
    return record


def settings(conn, tenant, target):
    about = state._targets(conn, tenant)[target]
    lists = state._story(about[-1])[0] if about[2] else state._public(conn, 'intel', intel.parse, intel.EMPTY)
    return lists, operations.deadlines(conn, tenant), executive._failed(conn, tenant, target)


def change(record, body, admin, shown, now, lists, limits):
    rules = record.setdefault('rules', {})
    if body.remove:
        if body.remove not in rules:
            raise KitError('choose a watch')
        if rules[body.remove]['channel'] == 'slack' and not admin:
            raise KitError('an admin must remove this Slack watch')
        del rules[body.remove]
        for entry in record.get('inbox', []):
            if entry['watch'] == body.remove and entry.get('delivery') == 'pending':
                entry['delivery'] = 'cancelled'
        return record
    if body.kind not in LABELS or body.frequency not in FREQUENCIES or body.channel not in ('slack', 'app'):
        raise KitError('choose a watch, frequency and destination')
    if body.channel == 'slack' and (not admin or shown['demo']):
        raise KitError('Slack watches require an admin on a real target')
    value = body.value.strip() if body.kind in ('tag', 'product', 'owner') else ''
    if body.kind in ('tag', 'product', 'owner') and not value:
        raise KitError('enter the name to watch')
    new = {'kind': body.kind, 'frequency': body.frequency, 'channel': body.channel, 'value': value}
    if len(rules) >= 30 or any(all(r[k].casefold() == v.casefold() for k, v in new.items()) for r in rules.values()):
        raise KitError('choose a different watch or remove an old one. Up to 30 watches per target')
    key = uuid.uuid4().hex
    rules[key] = {**new, 'id': key}
    return evaluate(record, shown, now, lists, limits, only=key)


def public(record):
    return {'rules': [{k: r[k] for k in ('id', 'kind', 'frequency', 'channel', 'value')}
                      for r in record.get('rules', {}).values()], 'inbox': record.get('inbox', [])}


def process(pool, store, tenant, target, send=outbound.request):
    """Claim a turn before doing expensive work. No database connection stays open during delivery."""
    def connection():
        return db.scope(pool, tenant=tenant)

    with connection() as conn:
        claimed = conn.execute("UPDATE target_records SET updated_at=now() WHERE tenant=%s AND target=%s "
                               "AND kind='watches' AND updated_at <= now()-interval '5 minutes' RETURNING version",
                               (tenant, target)).fetchone()
    if not claimed:
        return
    now = state._utc(None)
    shown = state.fresh(connection, store, tenant, target, now)
    with connection() as conn:
        lists, limits, failed_at = settings(conn, tenant, target)
        shown = {**shown, 'failed_at': failed_at}
        row = conn.execute("SELECT body FROM target_records WHERE tenant=%s AND target=%s AND kind='watches' "
                           "AND version=%s FOR UPDATE", (tenant, target, claimed[0])).fetchone()
        if not row:
            return
        record = evaluate(row[0], shown, now, lists, limits)
        conn.execute("UPDATE target_records SET body=%s, version=version+1 WHERE tenant=%s AND target=%s "
                     "AND kind='watches'", (state._json(record), tenant, target))
    pending = [e for e in record.get('inbox', []) if e.get('delivery') == 'pending']
    if not pending or shown['demo']:
        return
    with connection() as conn:
        slack = integrations.load(conn, tenant, 'slack')
    if not slack:
        return
    lines = [f"*{alerts._plain(target)}*"]
    for entry in pending[-10:]:
        lines.append(f"{entry['title']} {alerts._plain(entry['value'])} · {entry['count']}")
        lines.extend('• ' + alerts._plain(text) for text in entry['lines'][:3])
    body = json.dumps({'text': '\n'.join(lines), 'unfurl_links': False}).encode()
    send('slack', 'POST', slack['webhook_url'], {'Content-Type': 'application/json'}, body)
    sent = {e['id'] for e in pending[-10:]}
    with connection() as conn:
        current = conn.execute("SELECT body FROM target_records WHERE tenant=%s AND target=%s AND kind='watches' "
                               "FOR UPDATE", (tenant, target)).fetchone()[0]
        for entry in current['inbox']:
            if entry['id'] in sent:
                entry['delivery'] = 'sent'
        conn.execute("UPDATE target_records SET body=%s, version=version+1 WHERE tenant=%s AND target=%s "
                     "AND kind='watches'", (state._json(current), tenant, target))
