"""Compare an independent inventory with saved evidence, without adding hosts to the scan scope."""
import csv
import dataclasses
import io
import ipaddress
import json

from . import runs
from .recon import KitError, model, view
from .recon.scope import HOST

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


def read_inventory(text):
    """JSON Lines, a host per line, or a CSV export with a host column."""
    if text.count('\n') >= 100_001 or text.count('\r') >= 100_001:
        raise KitError('use an inventory of up to 100,000 rows')
    text = text.lstrip('\ufeff').strip()
    if text.startswith('{'):
        return labels(text.splitlines())

    def records():
        for row in rows:
            if not row:
                continue
            if len(row) != len(header):
                raise KitError(f'line {rows.line_num}: check the number of CSV fields')
            item = dict(zip(header, row))
            item.setdefault('answer', 'yes')
            yield json.dumps(item)

    try:
        rows = csv.reader(io.StringIO(text), strict=True)
        header = [v.strip().lower() for v in next(rows, [])]
        if 'host' not in header:
            return labels(json.dumps({'host': host, 'answer': 'yes'}) for host in text.splitlines() if host.strip())
        if len(header) != len(set(header)):
            raise KitError('check for repeated CSV column names')
        return labels(records())
    except csv.Error:
        raise KitError('check the inventory CSV format') from None
