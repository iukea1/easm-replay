"""What the executive view needs to know about one target: a few fields of the State, and what was true when.

The page rolls these up over all targets of a customer, for today and for any day of an earlier scan. That is why
each issue comes with every change of its status, as the register recorded it, and fixed ones are included.
"""
import re

from . import health, kinds

MOST_PATHS = 200  # the page shows the three worst
MOST_OTHERS = 20  # in a path of an earlier day; the page shows five
MOST_LISTED = 20  # systems of one sort; the page shows eight, and links to the rest


def title(name, description):
    """"Northwind Robotics" for "Northwind Robotics, warehouse robots". The name, if that is no title."""
    first = re.split(r'[,.;:(\n]', description, maxsplit=1)[0].strip()
    return first if 0 < len(first) <= 40 else name


def part(ws, body):
    """The part that is kept with the State. Everything in it follows from what `body` was made of."""
    assets, states = body['assets'], ws.register['states']
    domains = ws.scope.targets if ws.scope else []
    ended = {run.snapshot.name: run.ended for run in ws.runs}
    whose = {a['host']: a['mine']['state'] for a in assets}
    ours = [a for a in assets if a['last_seen'] and a['mine']['state'] != 'rejected']
    unsure = [a for a in assets if ws.kind != 'supplier' and a['mine']['state'] == 'unsure'
              and a['mine']['scope'] != 'excluded']  # as the filter "To confirm" in Assets
    idle = [row for row in body['retire'] if whose.get(row['host']) != 'rejected']
    return {
        'issues': [_issue(issue, states[issue['id']]) for issue in body['issues']],
        'scans': [_scan(row, ended.get(row['name'])) for row in reversed(body['scans'])],
        'unreadable': len(ws.register['unreadable']),
        'paths': [_path(path) for path in body['paths'][:MOST_PATHS]],
        'earlier_paths': [_path(path) for path in
                          kinds.paths(body['issues'], assets, domains, MOST_OTHERS)[:MOST_PATHS]],
        'systems': len(ours),
        'rejected': sum(state == 'rejected' for state in whose.values()),
        'fresh': _some([a['host'] for a in ours if a['new']]),
        'vendor': _some([a['host'] for a in ours if a['mine']['state'] == 'vendor']),
        'unsure': _some([a['host'] for a in unsure]),
        'retire': _some([{'host': row['host'], 'reason': row['reason']} for row in idle]),
        'cloud': body['cloud'] and {
            'no_list': body['cloud']['no_list'],
            'unseen': _some([{'name': row['name'], 'kind': row['kind']} for row in body['cloud']['unseen']])},
    }


def _some(rows):
    return {'count': len(rows), 'some': rows[:MOST_LISTED]}


def _path(path):
    return {key: path[key] for key in ('title', 'why', 'start', 'others')}


def _issue(issue, states):
    guide = issue['playbook']
    return {
        'id': issue['id'],
        'title': guide['title'],
        'host': issue['host'] or issue['place'],
        'score': issue['score']['value'],
        'exploited': issue['exploited'],
        'owner': issue['owner'],
        'hint': guide['owner_hint'],
        'effort': guide['effort'],
        'risk': guide['risk'],
        'step': next(iter(guide['steps']), ''),
        'ticket': issue['ticket'] and issue['ticket']['key'],
        'first_seen': issue['first_seen'],
        'until': issue['accepted_until'],
        'controls': [' '.join(key) for key in kinds.touched(issue)],
        'states': states,
    }


def _scan(row, ended):
    failed, skipped = row['health']['failed'], row['health']['skipped']
    return {
        'at': row['at'],
        'ended': ended,  # until then, nobody could see what it brought
        'profile': row['profile'],
        'broken': health.ALL in failed or not row['kit'],
        'failed': sorted(set(failed) - {health.ALL}),
        'no_key': sum('key' in reason.lower() for reason in skipped.values()),
        'blind': row['health']['blind'],
        'left_out': row['left_out']['count'],
    }
