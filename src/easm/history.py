"""Read-only views of retained evidence for a single target."""
from collections import Counter, defaultdict
from datetime import timedelta
from statistics import mean

from . import state
from .recon import KitError, assets, intel, owners, register, score, view


def owner(records, host):
    tags = records.get('assets', {}).get(host, {}).get('tags', [])
    return owners.find(records.get('owners', {}), host, tags)[0]


def durability(parts, events=(), targets=()):
    target, now, records, found, decisions, checks, unreadable = parts
    found = view.report_runs(found, records.get('assets', {}), targets)
    cycles = defaultdict(list)
    ownership = ownership_history(events)
    next(ownership)

    def proof(issue, at, gone):
        rows = cycles[issue['id']]
        moment = register._moment(at)
        if rows and not rows[-1]['returned']:
            rows[-1]['last' if gone else 'returned'] = moment
        elif gone:
            rows.append({'start': moment, 'last': moment, 'returned': None,
                         'team': issue['owner'] or owner(ownership.send(at), issue['host'])})

    folded = register.fold(target, found, decisions, checks, now.date(), None, proof=proof)
    return summarize(cycles, folded['issues'], now, len(unreadable))


def summarize(cycles, issues, now, missing):
    periods = [dict(days=d, held=0, failed=0, unknown=0, pending=0) for d in (30, 60, 90)]
    delays, rows = [], []
    groups = defaultdict(list)
    for key, events in cycles.items():
        if not events:
            continue
        issue = issues[key]
        returns = 0
        for event in events:
            start, back = event['start'], event['returned']
            if back:
                returns += 1
                delays.append((back - start).total_seconds() / 86400)
            for period in periods:
                deadline = start + timedelta(days=period['days'])
                if now < deadline:
                    outcome = 'pending'
                elif back and back <= deadline:
                    outcome = 'failed'
                elif event['last'] >= deadline:
                    outcome = 'held'
                else:
                    outcome = 'unknown'
                period[outcome] += 1
        latest = events[-1]
        sustained = not latest['returned'] and latest['last'] - latest['start'] >= timedelta(days=90)
        row = dict(sustained=sustained, id=key, name=issue['name'], place=issue['place'],
                   returns=returns, fixes=len(events), verified=latest['start'].date().isoformat(),
                   returned=latest['returned'].date().isoformat() if latest['returned'] else None,
                   teams=sorted({e['team'] for e in events if e['team']}), last=events[-1]['last'].date().isoformat())
        rows.append(row)
        groups[issue['name']].append(row)
    patterns = []
    for name, members in groups.items():
        teams = sorted({team for m in members for team in m['teams']})
        if len(members) > 1 or len(teams) > 1:
            patterns.append(dict(name=name, teams=teams, issues=len(members), returns=sum(m['returns'] for m in members),
                                 sustained=sum(m['sustained'] for m in members)))
        else:
            members[0]['isolated'] = True
    return dict(periods=periods, average=round(mean(delays), 1) if delays else None, missing=missing,
                patterns=sorted(patterns, key=lambda p: -p['returns']), rows=sorted(rows, key=lambda r: -r['returns']))


def ownership_history(events):
    """Advance through the audit log once, in the same order as the register."""
    marks, rules = {}, {}
    records = {'assets': marks, 'owners': rules}
    through = yield
    for at, action, detail in events:
        while at > through:
            through = yield records
        if action == 'owner_changed':
            pattern = owners.pattern(detail['what'])
            if detail['owner'].strip():
                rules[pattern] = owners.save({}, pattern, detail['owner'])[pattern]
            else:
                rules.pop(pattern, None)
        elif 'domain' in detail:
            if assets.is_tracked(marks, detail['domain']):
                marks[detail['domain']]['mine'] = '' if detail['ours'] else 'no'
        else:
            for raw in detail.get('hosts', []):
                host = assets._host(raw)
                if detail.get('forget'):
                    if hidden := marks.pop(host, {}).get('hidden'):
                        marks[host] = {'hidden': hidden}
                else:
                    tracked = assets.is_tracked(marks, host) or not assets.only_labels(detail)
                    row = marks.setdefault(host, {})
                    if detail.get('mine') is not None:
                        row['mine'] = detail['mine']
                    if tracked:
                        row['tags'] = assets.retag(row.get('tags', []), detail.get('tags'), detail.get('add') or (),
                                                   detail.get('drop') or ())
                    if hidden := assets.relabel(row.pop('hidden', ()), detail.get('hide'), detail.get('show')):
                        row['hidden'] = hidden
                    if not row:
                        del marks[host]
    while True:
        through = yield records


class DatedIntel:
    """Use only catalog entries published by this day. EPSS snapshots are overwritten."""
    def __init__(self, current, day):
        self.current, self.day = current, day

    def exploited(self, cve):
        entry = self.current.exploited(cve)
        if entry and entry.get('added') and entry['added'] <= self.day:
            return entry

    def likelihood(self, cve):
        return None


def frame(parts, events, current, day, targets=()):
    target, now, records, found, decisions, checks, unreadable = parts
    marks = records.get('assets', {})
    denied = assets.not_ours(targets, marks)
    runs = [r for r in view.report_runs(found, marks, targets) if r.snapshot.finished]

    def date_of(run):
        return max(run.snapshot.at[:10], (run.ended or '')[:10])

    activity = Counter(date_of(r) for r in runs)
    activity.update(e['at'][:10] for e in decisions + checks)
    activity.update(e[0][:10] for e in events)
    today = now.date().isoformat()
    dates = sorted(set(activity) | {today})
    day = day or dates[-1]
    if day not in dates:
        raise KitError('choose a recorded date')
    ownership = ownership_history(events)
    next(ownership)
    past = records if day == today else ownership.send(day + 'T23:59:59Z')
    dated = current if day == today else DatedIntel(current, day)
    selected = [r for r in runs if date_of(r) <= day]
    folded = register.fold(target, selected, [d for d in decisions if d['at'][:10] <= day],
                           [c for c in checks if c['at'][:10] <= day], day, None)
    latest = {r.snapshot.profile: r.snapshot for r in selected}
    tracked = past.get('assets', {})
    hosts = {host for host in tracked if assets.is_tracked(tracked, host) and not denied(host)}
    addresses, ports = defaultdict(set), defaultdict(set)
    for snap in latest.values():
        hosts.update(snap.hosts)
        for host, info in snap.hosts.items():
            addresses[host].update(ip for ip in info.get('ips', []) if not denied(ip))
        for item in [*snap.ports.values(), *snap.sites.values()]:
            ports[item['host']].add(item['port'])
        hosts.update(x['host'] for x in [*snap.ports.values(), *snap.sites.values(), *snap.tech] if x['host'])
    inventory = []
    for host in sorted(hosts):
        inventory.append(dict(host=host, ips=sorted(addresses[host]), ports=sorted(ports[host]),
                              mine=[source.get('assets', {}).get(host, {}).get('mine', '')
                                    for source in (past, records)],
                              owner=[owner(source, host) for source in (past, records)]))
    assigned = {d['issue_id']: d['fields']['owner'] for d in decisions if d['action'] == 'assign'}
    issues = []
    for key, issue in folded['issues'].items():
        issues.append(dict(id=key, name=issue['name'], place=issue['place'], status=folded['states'][key][-1][1],
                           owner=[issue['owner'] or owner(past, issue['host']),
                                  assigned.get(key) or owner(records, issue['host'])],
                           priority=[score.rate(issue, lists)['value'] for lists in (dated, current)]))
    return dict(day=day, dates=dates, activity=activity, assets=inventory, issues=issues, missing=len(unreadable),
                scans=[f'{s.profile} · {s.at[:10]}' for s in latest.values()])


def report(connection, tenant, target, day):
    with connection() as conn:
        state._exists(conn, tenant, target)
        parts = state._gathered(conn, tenant, target, state._utc(None))
        about = state._targets(conn, tenant)[target]
        allowed = state._scope(target, about)
        listed = allowed.targets if allowed else ()
        if day is not None:
            current = state._story(about[-1])[0] if about[2] else state._public(conn, 'intel', intel.parse, intel.EMPTY)
        events = conn.execute(
            """SELECT to_char(at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"'), action, detail FROM audit_log
               WHERE tenant=%s AND detail->>'target'=%s AND action IN ('assets_marked','owner_changed')
               ORDER BY at,id""", (tenant, target)).fetchall()
    return durability(parts, events, listed) if day is None else frame(parts, events, current, day, listed)
