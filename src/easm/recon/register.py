"""The permanent record of every issue ever found for a target.

A scan that does not show an issue proves little: the profile may not look for it, the
module may have crashed, the server may have been down. So each scan gives one of these
answers about each known issue:

    seen     it is there
    fixed    the same place was probed again by the module that found it, and it was gone
    unseen   the scan looked for it, but could not reach the place or the module failed
    None     the scan does not look for this kind of thing; nothing changes

The last answer is kept in `evidence`, its time in `judged_at`. `status` is `evidence`,
unless a person accepted the risk for now.

Nothing is stored here. `fold` tells the whole story again from what scans, checks and people
said, in the order of time, so the same input always gives the same record.
"""
import bisect
import collections
import contextlib
import datetime as dt
import statistics
from dataclasses import dataclass, field
from functools import cached_property
from urllib.parse import urlsplit

from . import KitError, health, model, rules, score
from .assets import LeftOut, finding_denied

FINDING = ('name', 'module', 'severity', 'confidence', 'host', 'port', 'url', 'place', 'description', 'cves', 'path')
UNRESOLVED = ('open', 'unseen')
ALWAYS_ON = {'dnsresolve', 'excavate', 'speculate'}  # BBOT runs these in every scan and does not list them
# They run after BBOT, see scan/tools.py. Of BBOT's modules, none has looked at a place that only these found.
LATE = {'subfinder', 'naabu', 'httpx'}
LOCKED = (401, 403, 407)
MAX_HISTORY = 100
ROUTINE = ('seen', 'unseen', 'checked')  # dropped first when a history gets too long
CHATTER = ('note', 'assigned', 'step')  # then these: notes are kept in `notes` too, and none of them proves anything
RESULTS = ('gone', 'still-there', 'unreachable', 'inconclusive')


@dataclass
class Run:
    snapshot: model.Snapshot
    health: dict  # see health.report
    complete: bool  # did the kit's own checks finish? If not, nothing in this run proves a fix
    ended: str | None = None  # when the scan was over; its name only says when it began
    excluded: list = field(default_factory=list)  # [{host, keeps}]: "not yours", which it was told to stay away from

    @cached_property
    def left_out(self):
        return LeftOut(self.excluded)


def _moment(value):
    """A point in time from a datetime or an ISO 8601 text."""
    moment = value if isinstance(value, dt.datetime) else dt.datetime.fromisoformat(value)
    return moment.astimezone(dt.timezone.utc) if moment.tzinfo else moment.replace(tzinfo=dt.timezone.utc)


def _iso(moment):
    return moment.strftime('%Y-%m-%dT%H:%M:%SZ')


# What one scan says


def _needs(finding, snap):
    """The modules that led to the place. A scan without them can't be expected to get there."""
    steps = {step.get('module') for step in finding['path']}
    return sorted((steps & set(snap.modules)) - {finding['module']})


def _beyond(issue, run):
    """The modules that led from the probed place on to the issue, such as `git` for a secret in a repository.

    How the host itself was found does not matter: that the scan reached it is proof enough."""
    front = 0
    for number, step in enumerate(issue['path'], 1):
        with contextlib.suppress(ValueError):
            if step['type'] in ('DNS_NAME', 'OPEN_TCP_PORT', 'IP_ADDRESS') or (
                    step['type'] == 'URL' and urlsplit(step['value']).path in ('', '/')):
                front = number
    steps = issue['path'][front:]
    # BBOT leaves some events out of its output, such as unvisited links. Then only the text names the module first.
    known = {*run.snapshot.modules, *run.health['failed'], *health.PHRASES, 'robots'}
    unwritten = {(step.get('text') or '').partition(' ')[0] for step in steps if not step.get('module')}
    return {step.get('module') for step in steps} & set(issue['needs']) | unwritten & known


def turned_away(status, url):
    """Does this answer hide the rest of the site? A server that is down shows nothing about its pages, and
    neither does a firewall in front of it. A lock on any page but the front page can be the fix itself."""
    status = status or 0
    return status == 429 or status >= 500 or (status in LOCKED and urlsplit(url).path in ('', '/'))


def _places(snap):
    """What `_probed` looks up, prepared once per scan: a long story has many issues times many scans."""
    def reached(late):
        def rows(found):
            return [row for row in found.values() if late or not _late(row)]

        hosts = {host.lower() for host, row in snap.hosts.items() if late or not _late(row)}
        sites = rows(snap.sites)

        def known(found):
            pairs = {(row['host'].lower(), row['port']) for row in found}
            return pairs, hosts | {host for host, _ in pairs}

        return known([*rows(snap.ports), *sites]), known([s for s in sites if s['url'].startswith('https://')])

    return {late: reached(late) for late in (False, True)}


def _late(row):
    path = row.get('path')
    return bool(path) and path[-1]['module'] in LATE


def _probed(issue, snap, places):
    """Did this scan reach the place where the issue was?"""
    host, port = issue['host'].lower(), issue['port']
    # Who also looks at what the late tools found: our own check, and a rule about something they brought.
    late = issue['module'] == 'certificate' or 'rule' in issue and bool(LATE & set(issue['needs']))
    if issue['url']:
        try:
            site = snap.sites.get(model.origin(issue['url']))
        except ValueError:
            return False
        if not site or _late(site) and not late or turned_away(site['status'], site['url']):
            return False
        # Without an answer from the front page, a locked page says something about itself only.
        return site['status'] not in LOCKED or site['url'].split('?')[0] == issue['place']
    if issue['module'] == 'certificate' and issue['place'] in snap.silent:
        return False
    # The certificate check skips other ports unless they answered to HTTPS.
    pairs, hosts = places[late][issue['module'] == 'certificate' and port != 443]
    return (host, port) in pairs if port else host in hosts


def judge_absence(before, after):
    """Use the same proof for an arbitrary pair of scans as for the ongoing register."""
    places = _places(after.snapshot)

    def judge(finding):
        return _verdict({**finding, 'needs': _needs(finding, before.snapshot)}, after, places)

    return judge


def _verdict(issue, run, places=None):
    """(answer, why) for an issue that is missing from the scan. The answer is "fixed", "unseen" or None."""
    snap = run.snapshot
    ran = (set(snap.modules) | ALWAYS_ON) - set(run.health['skipped'])
    if issue['module'] not in ran:
        return None, ''
    if finding_denied(issue, run.left_out.by):  # nobody looked there, whatever the rest of the scan suggests
        return 'unseen', 'Left out as not yours'
    finders = {issue['module']} | _beyond(issue, run)
    if 'rule' in issue:
        finders |= set(issue['needs'])  # a rule sees only what these modules brought
    broken = next((module for module in sorted(finders) if health.broke(run.health, module)), None)
    failed = f'{broken} failed' if broken else ''
    if 'rule' in issue and snap.rules.get(issue['module']) != issue['rule']:
        return 'unseen', failed or 'Place not reached'  # the rule changed, not necessarily the place
    if _probed(issue, snap, places or _places(snap)):
        if not finders <= ran and 'rule' not in issue:
            return None, ''  # without them, nothing in this scan leads there
        if not finders <= ran or broken:
            return 'unseen', failed or 'Place not reached'
        return ('fixed', '') if run.complete else ('unseen', 'Not every check ended')
    return ('unseen', failed or 'Place not reached') if set(issue['needs']) <= ran else (None, '')


# Changing one issue. Everything happens in the order of time, so a new entry always goes to the end.


def _log(issue, at, event, detail='', actor=None):
    history = issue['history']
    history.append({'at': at, 'event': event, 'detail': detail} | ({'actor': actor} if actor else {}))
    if len(history) > MAX_HISTORY and not issue.get('_full_history'):
        for events in (ROUTINE, CHATTER):
            if (oldest := next((i for i, e in enumerate(history) if e['event'] in events), None)) is not None:
                break
        del history[1 if oldest is None else oldest]


def _settle(issue, at):
    """Work out the status, and remember in `states` when it changed, for whoever shows an earlier day."""
    issue['status'] = now = 'accepted' if issue['accepted_until'] else issue['evidence']
    if now == 'fixed' and issue['judged_at'] == issue['fixed_at']:  # if later, something has proven it since
        last = next((e for e in reversed(issue['history']) if e['event'] == 'fixed'), {})
        now = 'closed' if last.get('actor') else 'fixed'
    if not issue['states'] or issue['states'][-1][1] != now:
        issue['states'].append([at, now])


def _end_acceptance(issue):
    issue.update(accepted_until=None, reason='')


def _is_there(issue, at, detail):
    """New proof that the issue exists. Returns whether that was news."""
    if '_proof' in issue:
        issue['_proof'](issue, at, False)
    before = issue['evidence']
    if before == 'fixed':
        issue.pop('steps_done', None)
        issue['returned'] += 1
        issue['fixed_at'] = None
        if not issue['accepted_until']:
            issue['reason'] = ''
        _log(issue, at, 'returned', detail)
    elif before == 'unseen':
        _log(issue, at, 'seen', detail)
    issue.update(evidence='open', judged_at=at)
    return before != 'open'


def _is_gone(issue, at, detail, actor=None, *, verified=True):
    if verified and '_proof' in issue:
        issue['_proof'](issue, at, True)
    if issue['evidence'] != 'fixed':
        issue.update(evidence='fixed', fixed_at=at)
        _log(issue, at, 'fixed', detail, actor)
    elif issue.get('_full_history') and issue['states'][-1][1] == 'closed' and not actor:
        _log(issue, at, 'fixed', detail)
    issue['judged_at'] = at


def _new_issue(finding, snap):
    issue = {
        **finding,
        'profile': snap.profile,
        'first_seen': snap.at,
        'last_seen': snap.at,
        'first_scan': snap.name,
        'last_scan': snap.name,
        'status': 'open',
        'returned': 0,
        'new': False,
        'fixed_at': None,
        'accepted_until': None,
        'reason': '',
        'owner': '',
        'notes': [],
        'history': [],
        'states': [],
        'last_check': None,
        'evidence': 'open',
        'judged_at': snap.at,
        'needs': _needs(finding, snap),
    }
    _log(issue, snap.at, 'found', f'{snap.profile} scan')
    return issue


def _sighting(issue, finding, snap):
    """The scan shows a known issue."""
    if issue.get('_full_history') and finding['confidence'] != issue['confidence']:
        _log(issue, snap.at, 'confidence', f"Confidence changed from {issue['confidence']} to {finding['confidence']}")
    if finding['severity'] != issue['severity']:
        _log(issue, snap.at, 'seen', f"Severity changed from {issue['severity']} to {finding['severity']}")
        worse = model.SEVERITIES.index(finding['severity']) > model.SEVERITIES.index(issue['severity'])
        if worse and issue['accepted_until']:
            _end_acceptance(issue)  # a person accepted the smaller risk, not this one
            _log(issue, snap.at, 'reopened', 'It became more severe')
    issue.update({key: finding[key] for key in (*FINDING, 'rule') if key in finding})
    issue.update(last_seen=snap.at, last_scan=snap.name, profile=snap.profile, needs=_needs(finding, snap))
    _is_there(issue, snap.at, f'{snap.profile} scan')


def _absence(issue, run, places):
    """The scan does not show a known issue."""
    snap = run.snapshot
    verdict, why = _verdict(issue, run, places)
    if verdict == 'fixed':
        _is_gone(issue, snap.at, f'Gone in the {snap.profile} scan')
    elif verdict == 'unseen' and issue['evidence'] != 'fixed':
        if issue['evidence'] == 'open':
            _log(issue, snap.at, 'unseen', f'{why} in the {snap.profile} scan')
        issue.update(evidence='unseen', judged_at=snap.at)


def _expire(issues, today):
    """End acceptances whose last day is before `today`."""
    for issue in issues.values():
        until = issue['accepted_until']
        if until and until < today:
            _end_acceptance(issue)
            ended = f'{dt.date.fromisoformat(until) + dt.timedelta(days=1)}T00:00:00Z'
            if issue['evidence'] != 'fixed':
                _log(issue, ended, 'reopened', f'Acceptance ended on {until}')
            _settle(issue, ended)


# Telling the story


def fold(target, runs, decisions, checks, today, rule_versions, *, full_history=None, current_intel=None, proof=None):
    """{target, issues: {id: issue}, scans: [row], unreadable: [], states} from everything that is known, in any order.

    runs: [Run]. decisions: [{id, issue_id, action, fields, actor, at}]. checks: [{issue_id, result, detail, scan, at}].
    today: a date; acceptances that ended before it are over. rule_versions: see rules.versions. Issues of a rule
    that is gone are left out, unless it is None: then nobody knows, and all stay.

    proof: optional callback (issue, timestamp, gone) for every conclusive follow-up, even without a status change.
    states: {id: [[since when, status]]}, oldest first. It is the status that each scan, check and decision left behind,
    with "closed" for a fix that somebody only said and nothing has proven yet.
    """
    issues, rows = {}, []
    previous_score = None
    for kind, at, item in _in_order(target, runs, decisions, checks):
        if full_history:
            start = len(issues.get(full_history, {}).get('history', []))
        _expire(issues, at.date().isoformat())
        if kind == 'run':
            _apply_run(issues, rows, item, full_history, proof)
        elif kind == 'end':
            _apply_end(issues, item, at)
        elif issue := issues.get(item['issue_id']):
            (_apply_check if kind == 'check' else _apply_decision)(issue, item, at)
            _settle(issue, _iso(at))
        if full_history and (tracked := issues.get(full_history)):
            if kind == 'run' or (kind == 'check' and item['issue_id'] == full_history):
                if current_intel is not None:
                    current = score.rate(tracked, current_intel)
                    if previous_score and current != previous_score:
                        _log(tracked, _iso(at), 'priority', _priority_change(previous_score, current))
                    previous_score = current
                for event in tracked['history'][start:]:
                    if event['at'] == _iso(at) and event['event'] != 'reopened':
                        event['scan'] = item.snapshot.name if kind == 'run' else item['scan']
    _count(issues, rows)
    _expire(issues, _day(today).isoformat())
    newest = rows[-1]['name'] if len(rows) > 1 else None  # after the first scan ever, nothing is "new"
    for issue in issues.values():
        issue.pop('_proof', None)
        issue.pop('_full_history', None)
        issue['new'] = issue['first_scan'] == newest
    asked = {key: issue for key, issue in issues.items() if not rules.gone(issue, rule_versions)}
    states = {key: issue.pop('states') for key, issue in asked.items()}
    return {'target': target, 'issues': asked, 'scans': rows, 'unreadable': [], 'states': states}


def _priority_change(before, after):
    """Explain changes in the evidence while holding the public lists and scoring rules constant."""
    old, new = ({r['label']: r['points'] for r in rating['reasons']} for rating in (before, after))
    changed = [f"{key} {old.get(key, 0)} → {new.get(key, 0)}" for key in sorted(old.keys() | new.keys())
               if old.get(key) != new.get(key)]
    return f"{before['value']} → {after['value']} with today's scoring and intelligence. " + ', '.join(changed)


def _in_order(target, runs, decisions, checks):
    """[(kind, moment, item)]. At the same moment, what a scan saw comes before what somebody made of it."""
    regular = {}
    for run in runs:
        snap = run.snapshot
        if snap.finished and snap.target == target and not snap.profile.startswith(model.VERIFY):
            regular[snap.name] = run
    found = [(_moment(run.snapshot.at), 0, name, '', '', 'run', run) for name, run in regular.items()]
    for name, run in regular.items():
        if run.ended and _moment(run.ended) > _moment(run.snapshot.at):
            found.append((_moment(run.ended), 3, name, '', '', 'end', run))
    for check in checks:
        if check['result'] in RESULTS:
            order = str(check['scan']), check['issue_id'], f"{check['result']} {check['detail']}"
            found.append((_moment(check['at']), 1, *order, 'check', check))
    for decision in decisions:
        # As text of equal length, because the names of scans are text too.
        order = f"{decision['id']:020}", decision['issue_id'], decision['action']
        found.append((_moment(decision['at']), 2, *order, 'decision', decision))
    return [(kind, at, item) for at, *_, kind, item in sorted(found, key=lambda row: row[:5])]


def _apply_run(issues, rows, run, full_history=None, proof=None):
    snap = run.snapshot
    present, places = {f['id']: f for f in snap.findings}, _places(snap)
    for key, finding in present.items():
        if key in issues:
            _sighting(issues[key], finding, snap)
        else:
            issues[key] = _new_issue(finding, snap)
            if proof:
                issues[key]['_proof'] = proof
            if key == full_history:
                issues[key]['_full_history'] = True
    for key, issue in issues.items():
        if key not in present:
            _absence(issue, run, places)
        _settle(issue, snap.at)
    rows.append({
        'name': snap.name,
        'profile': snap.profile,
        'at': snap.at,
        'health': run.health,
        'hosts': len(snap.hosts),
        'ports': len(snap.ports),
        'sites': len(snap.sites),
        'issues_open': sum(issue['status'] in UNRESOLVED for issue in issues.values()),
        'new': 0,
        'fixed': 0,
        'kit': run.complete,
        'left_out': {'count': len(run.excluded), 'hosts': [row['host'] for row in run.excluded[:20]]},
    })


def _apply_end(issues, run, moment):
    """Somebody closed an issue while a scan ran that shows it. Nobody knows which came first, so it stays open."""
    snap = run.snapshot
    for key in {finding['id'] for finding in snap.findings} & issues.keys():
        issue = issues[key]
        last = next((e for e in reversed(issue['history']) if e['event'] == 'fixed'), None)
        if issue['evidence'] == 'fixed' and last and last.get('actor') and _moment(snap.at) <= _moment(last['at']):
            issue.update(evidence='open', fixed_at=None, judged_at=_iso(moment), reason='')
            _log(issue, _iso(moment), 'reopened', f'The {snap.profile} scan that ran when it was closed shows it')
            _settle(issue, _iso(moment))


def _count(issues, rows):
    """Fill in how many issues came and went with each scan."""
    first = collections.Counter(issue['first_scan'] for issue in issues.values())
    fixes = sorted(e['at'] for issue in issues.values() for e in issue['history'] if e['event'] == 'fixed')
    for before, row in zip([None, *rows], rows):
        row['new'] = first[row['name']] if before else 0
        row['fixed'] = bisect.bisect(fixes, row['at']) - (bisect.bisect(fixes, before['at']) if before else 0)


# Decisions by people


def _line(value, limit=300):
    return ''.join(filter(str.isprintable, ' '.join(str(value or '').split())))[:limit]


def _day(value):
    """A date from a date, a datetime or an ISO 8601 text."""
    if isinstance(value, dt.datetime):
        return value.date()
    return value if isinstance(value, dt.date) else dt.date.fromisoformat(str(value)[:10])


def check_action(action, fields, today, issue=None):
    """The fields to store for a person's decision, or KitError. With the issue as it is now, a decision that
    would change nothing is refused too."""
    if action not in ACTIONS:
        raise KitError(f"no action '{action}'. Choose one of: {', '.join(ACTIONS)}")
    if action == 'accept':
        try:
            last_day = dt.date.fromisoformat(str(fields.get('until')))
        except ValueError:
            raise KitError('give the last day of the acceptance as YYYY-MM-DD') from None
        if last_day < _day(today):
            raise KitError(f'{last_day} is in the past. Choose a later day')
        if not _line(fields.get('reason')):
            raise KitError('say in a few words why this risk is acceptable')
        if issue and issue['evidence'] == 'fixed':
            raise KitError('this issue is already fixed, so there is nothing to accept')
        return {'until': last_day.isoformat(), 'reason': _line(fields['reason'])}
    if action == 'step':
        index, text, done = (fields.get(k) for k in ('index', 'text', 'done'))
        if type(index) is not int or not 0 <= index < 100 or not isinstance(text, str) or not text or type(done) is not bool:
            raise KitError('choose a checklist step')
        if issue and issue['status'] == 'fixed':
            raise KitError('this issue is already closed')
        return {'index': index, 'text': text, 'done': done}
    if action == 'assign':
        return {'owner': _line(fields.get('owner'), 100)}
    if action == 'note':
        text = _text(fields.get('text'))
        if not text:
            raise KitError('the note is empty. Write something first')
        return {'text': text}
    if action == 'close':
        if not _line(fields.get('reason')):
            raise KitError("say in a few words why this is closed, for example 'server shut down'")
        return {'reason': _line(fields['reason'])}
    return {}


def _text(value):
    """A note: lines stay, other control characters and what a database cannot store go."""
    kept = ''.join(c for c in str(value or '') if c.isprintable() or c in '\n\t')
    return kept.strip()[:4000]


def _accept(issue, at, actor, *, until, reason):
    # Even if a scan has proven the fix since: that scan may have been read only after the decision.
    issue.update(accepted_until=until, reason=reason)
    _log(issue, at, 'accepted', f'Until {until}: {reason}', actor)


def _reopen(issue, at, actor):
    if issue['status'] in UNRESOLVED:
        return
    if issue['evidence'] == 'fixed':
        issue.pop('steps_done', None)
    _end_acceptance(issue)
    issue.update(evidence='open', fixed_at=None, judged_at=at)
    _log(issue, at, 'reopened', 'By hand', actor)


def _assign(issue, at, actor, *, owner):
    if owner != issue['owner']:
        issue['owner'] = owner
        _log(issue, at, 'assigned', owner or 'Nobody', actor)


def _note(issue, at, actor, *, text):
    issue['notes'].append({'at': at, 'text': text} | ({'actor': actor} if actor else {}))
    _log(issue, at, 'note', text if issue.get('_full_history') else _line(text, 80), actor)


def _close(issue, at, actor, *, reason):
    if issue['evidence'] == 'fixed' and not issue['accepted_until']:
        return
    _end_acceptance(issue)
    _is_gone(issue, at, f'Closed by hand: {reason}', actor, verified=False)
    issue['reason'] = reason


def _step(issue, at, actor, *, index, text, done):
    # Store the exact instruction too. A new playbook can reuse a position for a different job.
    checked = issue.setdefault('steps_done', {})
    if done:
        checked[str(index)] = text
    elif checked.get(str(index)) == text:
        del checked[str(index)]
    _log(issue, at, 'step', ('Completed' if done else 'Unchecked') + f' step {index + 1}: {text}', actor)


ACTIONS = {'step': _step, 'accept': _accept, 'reopen': _reopen, 'assign': _assign, 'note': _note, 'close': _close}


def _apply_decision(issue, decision, at):
    try:
        fields = check_action(decision['action'], decision['fields'], at.date())
    except KitError:
        return  # it was refused when it was made, so it should not be here
    ACTIONS[decision['action']](issue, _iso(at), decision.get('actor'), **fields)


def _apply_check(issue, check, moment):
    """The outcome of a proof-of-fix scan."""
    at, result, detail = _iso(moment), check['result'], _line(model.mask(check['detail']))
    issue['last_check'] = {'at': at, 'result': result, 'detail': detail, 'scan': check['scan']}
    news = False
    if result == 'gone':
        news = issue['evidence'] != 'fixed'
        if issue['accepted_until']:
            _end_acceptance(issue)
        _is_gone(issue, at, f'Proven by a check: {detail}')
    elif result == 'still-there':
        news = _is_there(issue, at, f'Proven by a check: {detail}')
        issue['last_seen'] = at
    if not news:
        _log(issue, at, 'checked', f'{result}: {detail}')


# Numbers over time


def trend(register):
    """One point per scan, oldest first. `fixed` counts since the scan before."""
    return [{'at': r['at'], 'open': r['issues_open'], 'new': r['new'], 'fixed': r['fixed']} for r in register['scans']]


def time_to_fix(register):
    """Median days from an issue's appearance (or return) to its fix, or None."""
    days = []
    for issue in register['issues'].values():
        if issue['fixed_at']:
            returns = [e['at'] for e in issue['history'] if e['event'] == 'returned']
            start = dt.datetime.fromisoformat(returns[-1] if returns else issue['first_seen'])
            spent = dt.datetime.fromisoformat(issue['fixed_at']) - start
            days.append(max(spent.total_seconds(), 0) / 86400)
    return round(statistics.median(days), 1) if days else None
