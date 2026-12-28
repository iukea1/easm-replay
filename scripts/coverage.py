"""Compare what scans found with a list of hosts that somebody knows: `make coverage TENANT=acme TARGET=web KNOWN=...`.

The list is JSON Lines: {"host": "www.example.com", "answer": "yes", "source": "zone export"}. "yes" is the
customer's, "no" is known not to be. It reads the database as easm_app, bound to the tenant, and changes nothing.
See docs/first-real-scan.md.
"""
import argparse
import contextlib
import json
import os
import sys

import psycopg

from easm import cli, db, state
from easm.recon import KitError
from easm.coverage import compare, labels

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
