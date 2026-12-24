"""Compare what scans found with a list of hosts that somebody knows: `make coverage TENANT=acme TARGET=web KNOWN=...`.

The list is JSON Lines: {"host": "www.example.com", "answer": "yes", "source": "zone export"}. "yes" is the
customer's, "no" is known not to be. It reads the database as easm_app, bound to the tenant, and changes nothing.
See docs/first-real-scan.md.
"""
import argparse
import contextlib
import dataclasses
import ipaddress
import json
import os
import sys

import psycopg

from easm import cli, db, runs, state
from easm.recon import KitError, model, view
from easm.recon.scope import HOST

STARTS = ('SEED', 'confirmed')  # how the path of a host begins that the scan was told about


# The list


def _host(text):
    """One spelling for each host name or address, or None."""
    if not isinstance(text, str):
        return None
    text = text.strip().rstrip('.').lower()
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text if HOST.fullmatch(text) and len(text) <= 253 else None


def labels(lines):
    """{host: {answer, sources}}. KitError names the line that is wrong: a guess here would spoil every count."""
    found = {}
    for number, line in enumerate(lines, 1):
        line = line.lstrip('\ufeff').strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            row = None
        if not isinstance(row, dict):
            raise KitError(f'line {number}: expected {{"host": "...", "answer": "yes" or "no", "source": "..."}}')
        host, answer, source = _host(row.get('host')), row.get('answer'), row.get('source', '')
        if not host:
            raise KitError(f'line {number}: "host" has to be one host name or address, without *, https:// or a path')
        if answer not in ('yes', 'no'):
            raise KitError(f'line {number}: "answer" has to be "yes" or "no"')
        if not isinstance(source, str):
            raise KitError(f'line {number}: "source" has to be a text')
        known = found.setdefault(host, {'answer': answer, 'sources': []})
        if known['answer'] != answer:
            raise KitError(f'line {number}: {host} has the answer "{known["answer"]}" further up, and "{answer}" here')
        if source and source not in known['sources']:
            known['sources'].append(source)
    if not found:
        raise KitError('the list has no host in it')
    return found


# The comparison


def _choose(ws, name):
    """(the runs to compare, names of runs that say nothing)."""
    scans = [run for run in ws.runs if not run.snapshot.profile.startswith(model.VERIFY)]
    if name:
        found = next((run for run in scans if run.snapshot.name == name), None)
        if not found:
            raise LookupError(f"no scan '{name}' of '{ws.target}' in the results that people see now")
        if not found.snapshot.finished:
            raise KitError(f"the scan '{name}' did not finish, so what it missed proves nothing")
        return [found], []
    # Like the page: the newest finished scan of each profile, see view.body.
    newest = {}
    for run in sorted(scans, key=lambda run: (run.snapshot.stamp, run.snapshot.name)):
        if run.snapshot.finished:
            newest[run.snapshot.profile] = run
    if not newest:
        raise KitError(f"'{ws.target}' has no finished scan yet")
    silent = {run.snapshot.name for run in scans if not run.snapshot.finished} | set(ws.register.get('unreadable', ()))

    def newer(name):
        _, profile, at = runs.parse_name(name)
        return profile not in newest or at > runs.parse_name(newest[profile].snapshot.name)[2]

    used = sorted(newest.values(), key=lambda run: run.snapshot.stamp, reverse=True)
    return used, sorted(filter(newer, silent))


def _given(host, path):
    """Did the scan start from this host? Then it says nothing about what the scan can find."""
    return next((step['module'] for step in path if _host(step['value']) == host), '') in STARTS


def compare(ws, known, run=None):
    """The report about a state.workspace: the target as it is now, or one of its runs."""
    used, left_out = _choose(ws, run)
    # Assets that a person added are in the list too. Without `last_seen`, no scan has seen them.
    assets = view.body(dataclasses.replace(ws, runs=used))['assets']
    seen = {_host(a['host']) or a['host']: a for a in assets if a['last_seen']}
    names = {}  # address -> hosts that lead to it
    for host, asset in seen.items():
        for ip in asset['ips']:
            names.setdefault(_host(ip), []).append(host)
    border = (ws.scope or view.NO_PERMISSION).border
    lists = {part: [] for part in ('found', 'given', 'missed', 'not_allowed', 'not_theirs', 'review')}
    for host, about in sorted(known.items()):
        row = {'host': host, 'sources': about['sources']}
        if about['answer'] == 'no':
            if host in seen:
                lists['not_theirs'].append(row)
        elif host in seen:
            lists['given' if _given(host, seen[host]['path']) else 'found'].append(row)
        elif host in names:
            lists['found'].append({**row, 'address_of': sorted(names[host])})
        else:
            lists['missed' if border.in_scope(host) else 'not_allowed'].append(row)
    lists['review'] = [{'host': host, 'how': [step['label'] for step in seen[host]['path']]}
                       for host in sorted(seen.keys() - known.keys())]
    theirs = sum(about['answer'] == 'yes' for about in known.values())
    counts = {'known': theirs, **{part: len(lists[part]) for part in ('found', 'given', 'missed', 'not_allowed')},
              'known_not_theirs': len(known) - theirs, 'not_theirs': len(lists['not_theirs']),
              'review': len(lists['review'])}
    return {'tenant': ws.tenant, 'target': ws.target,
            'runs': [{'run': r.snapshot.name, 'profile': r.snapshot.profile, 'at': r.snapshot.at, 'health': r.health}
                     for r in used],
            'left_out': left_out, 'counts': counts, **lists}


# Showing it


def _plain(value):
    """Names come from strangers' servers, so control characters must not reach the terminal."""
    return ''.join(c if c.isprintable() else '?' for c in str(value))


def _blind(health):
    lines = [f'    {phrase}' for phrase in health['blind']]
    for title, modules in (('failed', health['failed']), ('did not run', health['skipped'])):
        reasons = {}
        for module, reason in sorted(modules.items()):
            reasons.setdefault(reason, []).append('every module' if module == '*' else module)
        lines += [f"    {title}: {', '.join(names)}: {reason}" for reason, names in reasons.items()]
    return lines or ['    No module reported a failure, so nothing here explains a miss']


def text(report):
    counts = report['counts']
    lines = [f"{report['target']} of {report['tenant']}, compared with a list of "
             f"{counts['known'] + counts['known_not_theirs']} hosts", '']
    for title, key, note in (
            ('Known to be theirs', 'known', ''), ('  Found', 'found', ''),
            ('  Given', 'given', 'the scan started from them, so finding them proves nothing'),
            ('  Missed', 'missed', 'see the blind spots below'),
            ('  Not allowed', 'not_allowed', 'outside the permission of today, so no scan looks for them'),
            ('Known not to be theirs', 'known_not_theirs', ''), ('  Found all the same', 'not_theirs', ''),
            ('Found, but not on the list', 'review', 'to review, not errors')):
        lines.append(f'{title:<28}{counts[key]:>6}  {note}'.rstrip())
    for title, key in (('Missed', 'missed'), ('Not allowed', 'not_allowed'), ('Given', 'given'),
                       ('Found, but known not to be theirs', 'not_theirs'), ('Found, but not on the list', 'review')):
        if report[key]:
            lines += ['', title]
            for row in report[key]:
                about = ' > '.join(row['how']) if 'how' in row else ', '.join(row['sources'])
                lines.append(f"  {row['host']}" + (f'  ({about})' if about else ''))
    lines += ['', 'What the scans could not see']
    for run in report['runs']:
        lines += [f"  {run['run']}", *_blind(run['health'])]
    lines += [f'  {name}\n    Not counted: it did not finish or could not be read' for name in report['left_out']]
    return '\n'.join('\n'.join(map(_plain, line.split('\n'))) for line in lines)


def review(report):
    """What is not on the list, as lines for it. The answer is empty, so nobody can add them unread."""
    source = 'review of ' + ', '.join(run['run'] for run in report['runs'])
    return '\n'.join(json.dumps({'host': row['host'], 'answer': '', 'source': source}) for row in report['review'])


# The command line


def connect(dsn, tenant):
    """A connection of one tenant that can't write."""
    conn = cli.connect(dsn, tenant)
    conn.execute('SET default_transaction_read_only=on')
    return conn


def _report(a):
    if a.known == '-':
        known = labels(sys.stdin)
    else:
        with open(a.known, encoding='utf-8') as file:
            known = labels(file)
    with connect(a.dsn, a.tenant) as conn:
        # No evidence store: only pictures come from it, and this has none.
        ws = state.fresh_workspace(lambda: contextlib.nullcontext(conn), None, a.tenant, a.target)
        waits = a.run and a.run not in {run.snapshot.name for run in ws.runs} and conn.execute(
            "SELECT 1 FROM scan_runs WHERE tenant=%s AND target=%s AND id=%s AND purpose='scan'",
            (a.tenant, a.target, a.run)).fetchone()
    if waits:
        raise KitError(f"the scan '{a.run}' is kept, but not in the results that people see now. An admin decides "
                       'about them under Settings > Inventory')
    return compare(ws, known, a.run)


def main(argv=None):
    p = argparse.ArgumentParser(description='Compare what scans found with a list of known hosts. Changes nothing.')
    p.add_argument('known', help='the list, as JSON Lines; - reads it from the standard input')
    p.add_argument('--tenant', default=os.getenv('TENANT'))
    p.add_argument('--target', default=os.getenv('TARGET'))
    p.add_argument('--run', default=os.getenv('RUN'),
                   help='one scan, such as web.passive.20260101-120000 (default: the newest one of each profile)')
    p.add_argument('--dsn', default=os.getenv('DATABASE_URL'), help='as for easm (default: DATABASE_URL)')
    shown = p.add_mutually_exclusive_group()
    shown.add_argument('--json', action='store_true', help='everything, for a program')
    shown.add_argument('--review', action='store_true', help='only what is not on the list, as lines to fill in')
    a = p.parse_args(argv)
    for name in ('tenant', 'target', 'dsn'):
        if not getattr(a, name):
            p.error(f'--{name} is missing')
    try:
        report = _report(a)
    except (KitError, ValueError, LookupError, OSError, db.Misconfigured, psycopg.Error) as problem:
        print('error: ' + ' '.join(_plain(' '.join(str(problem).split())).split()), file=sys.stderr)
        return 1
    if a.json:
        print(json.dumps(report, indent=2))
    elif found := review(report) if a.review else text(report):
        print(found)
    return 0


if __name__ == '__main__':
    sys.exit(main())
