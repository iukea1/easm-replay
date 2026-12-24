"""What sort of problem an issue is, which ones are worse together, and which audit controls they touch.

The knowledge is in kinds.yml. Nothing here is proof of an attack: a path says that the pieces are there.
"""
import functools
import hashlib
from pathlib import Path

import yaml

from . import rules

FILE = Path(__file__).with_name('kinds.yml')
MOST = 5  # other issues in one path


@functools.cache
def book():
    return yaml.safe_load(FILE.read_text(encoding='utf-8'))


def of(issue):
    """The kinds of an issue that has its playbook. An own rule is always a door that should be closed."""
    title, own = issue['playbook']['title'], issue['module'].startswith(rules.PREFIX)
    return [name for name, about in book()['kinds'].items()
            if (about.get('rules') if own else title in about['titles'])]


def _near(how, one, two, addresses, domains):
    if one['host'] == two['host']:
        return True
    if how == 'address':
        return bool(addresses.get(one['host'], set()) & addresses.get(two['host'], set()))
    return how == 'domain' and any(_below(one['host'], domain) and _below(two['host'], domain) for domain in domains)


def _below(host, domain):
    return host == domain or host.endswith(f'.{domain}')


def paths(issues, assets, domains, most=MOST):
    """[{id, title, why, start, others}] for unresolved issues, the most urgent first. `issues` are sorted by score."""
    addresses = {a['host']: set(a['ips']) for a in assets}
    sorts = {issue['id']: set(of(issue)) for issue in issues}
    found = []
    for rule in book()['paths']:
        for start in issues:
            if not start['host'] or not sorts[start['id']] & set(rule['from']):
                continue
            others = [i['id'] for i in issues if i['id'] != start['id'] and sorts[i['id']] & set(rule['to'])
                      and _near(rule['near'], start, i, addresses, domains)][:most]
            if others:
                key = hashlib.sha256(f"{rule['title']}\n{start['id']}".encode()).hexdigest()[:12]
                found.append({'id': key, 'title': rule['title'], 'why': rule['why'], 'start': start['id'],
                              'others': others})
    rank = {issue['id']: n for n, issue in enumerate(issues)}
    return sorted(found, key=lambda path: (rank[path['start']], path['title']))


def touched(issue):
    """[(framework, control)] an issue is evidence for, in the order of the standards."""
    kinds, wanted = book()['kinds'], {}
    for name in of(issue) or ['other']:
        for framework, controls in kinds[name]['controls'].items():
            wanted.setdefault(framework, set()).update(controls)
    return [(f, c) for f in book()['frameworks'] for c in sorted(wanted.get(f, ()), key=_order)]


def catalogue():
    """{"framework control": (name of the framework, control, what it is about)}, in the order of the standards."""
    names, about, wanted = book()['frameworks'], book()['controls'], {}
    for kind in book()['kinds'].values():
        for framework, controls in kind['controls'].items():
            wanted.setdefault(framework, set()).update(controls)
    return {f'{f} {c}': (names[f], c, about[c]) for f in names for c in sorted(wanted.get(f, ()), key=_order)}


def _order(control):
    return [int(part) if part.isdigit() else -1 for part in control.replace('CC', '').split('.')]


def controls(issues):
    """[{framework, control, about, open, accepted, fixed}] for every control that an issue touches."""
    rows = {}
    for issue in issues:
        state = issue['status'] if issue['status'] in ('fixed', 'accepted') else 'open'
        for key in touched(issue):
            rows.setdefault(key, {'open': 0, 'accepted': 0, 'fixed': 0})[state] += 1
    names, about = book()['frameworks'], book()['controls']
    order = list(names)
    return [
        {'framework': names[f], 'control': c, 'about': about[c], **rows[f, c]}
        for f, c in sorted(rows, key=lambda key: (order.index(key[0]), _order(key[1])))
    ]
