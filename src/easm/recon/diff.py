"""Compare two finished scans of the same target and profile."""
import re

VERIFY = 'verify-'  # profile prefix of proof-of-fix scans, which look at one place only
KINDS = ('hosts', 'ports', 'findings')
SCAN_DIR = re.compile(r'(?P<target>[a-z0-9][a-z0-9-]*)\.(?P<profile>[A-Za-z0-9_-]+)\.(?P<stamp>\d{8}-\d{6})')


def in_scope(event):
    """Neighbours don't count, except our own public bucket, which always lives on the cloud's domain."""
    bucket = event.get('type') == 'FINDING' and str(event.get('module') or '').startswith('bucket_')
    return bucket or event.get('scope_distance', 0) == 0


def _finding(finding):
    return f"[{finding['severity']}] {finding['name']} ({finding['url'] or finding['host'] or '?'})"


def _results(snap):
    return {'hosts': set(snap.hosts), 'ports': set(snap.ports), 'findings': {_finding(f) for f in snap.findings}}


def compare(old, new):
    """{kind: {"new": [...], "gone": [...]}} for hosts, ports and findings of two Snapshots."""
    before, after = _results(old), _results(new)
    return {
        kind: {'new': sorted(after[kind] - before[kind]), 'gone': sorted(before[kind] - after[kind])} for kind in KINDS
    }


def is_empty(changes):
    return not any(side for kind in changes.values() for side in kind.values())
