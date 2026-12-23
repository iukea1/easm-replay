"""How urgent is one issue: 0 to 100, with the points that make up the number.

The bands that matter, and that tests hold in place:
  82 and up  a confirmed bug that attackers are known to use
  below 80   everything of MEDIUM severity that is not known to be used
  up to 20   INFO findings: they inform, they are not problems yet
An unconfirmed finding (confidence LOW) keeps 60% of its points.
"""
import math
import re
from urllib.parse import urlsplit

SEVERITY = {'CRITICAL': 70, 'HIGH': 52, 'MEDIUM': 34, 'LOW': 14, 'INFO': 4}
CONFIDENCE = {'CONFIRMED': 4, 'HIGH': 2}
EXPLOITED_FROM = 82  # where a confirmed, known exploited bug starts
EXPLOITED_LEAST = 25
EXPLOITED_GUESS = 15  # the bug is exploited, but it is not certain that we have it
INFO_LIMIT = 20

DATABASE_PORTS = {1433, 1521, 3306, 5432, 5984, 6379, 7474, 8086, 9042, 9200, 11211, 27017, 27018}
SECRET_MODULES = ('trufflehog', 'badsecrets')
SECRET = re.compile(
    r"\b(leaked|exposed|valid|hard-?coded|known|build|artifact)\b.*"
    r"\b(secret|credential|password|private key|api key)s?\b"
    r"|\b(secret|credential|password)s?\b.*\b(found|leaked|exposed|accepted)\b|\.env\b",
    re.I,
)
SOURCE = re.compile(r"\bgit config\b|\.git\b|\bsource code\b.*\b(exposed|disclos\w+)\b", re.I)
TAKEOVER = re.compile(r"\b(sub)?domain take-?over\b|\bdangling\b", re.I)  # not "account takeover"
DATABASE = re.compile(
    r"\b(database|redis|mongodb|elasticsearch|mysql|postgres\w*|memcached)\b.*\b(open|exposed)\b", re.I
)
ADMIN = set('admin administrator administration cpanel phpmyadmin wp-admin console manager jenkins'.split())
LOGIN = set('login signin logon sso auth oauth vpn remote owa'.split())
STAGING = set('staging stage stg dev development test testing uat qa preprod sandbox demo beta old legacy'.split())


def _tokens(text):
    """Whole words, so that "latest" is not "test". "wp-admin" counts as itself, "wp" and "admin"."""
    text = text.lower()
    return set(re.split(r'[^a-z]+', text)) | set(re.split(r'[^a-z-]+', text))


def _what(issue):
    """The one thing that makes this kind of issue worse than its severity says."""
    name = issue.get('name') or ''
    if issue.get('module') in SECRET_MODULES or SECRET.search(name):
        return 'Leaked secret', 22
    if issue.get('module') == 'baddns_direct' or TAKEOVER.search(f"{name} {issue.get('description') or ''}"):
        return 'Domain takeover possible', 16
    if issue.get('module') == 'git' or SOURCE.search(name):
        return 'Source code exposed', 22
    if issue.get('port') in DATABASE_PORTS or DATABASE.search(name):
        return 'Open database port', 14
    return None


def _where(issue):
    try:
        path = urlsplit(issue.get('url') or '').path
    except ValueError:
        path = ''
    # The company's own domain says nothing: only what stands before it counts.
    below = _tokens(' '.join((issue.get('host') or '').split('.')[:-2]))
    page = below | _tokens(path)
    if page & ADMIN:
        return 'Admin page exposed', 6
    if page & LOGIN:
        return 'Login page exposed', 5
    if below & STAGING:
        return 'Test system exposed', 4
    return None


def _exploits(issue, intel, points):
    """What attackers do with the bugs this issue names. Many bugs count as much as the worst one."""
    cves = issue.get('cves') or []
    known = [entry for entry in map(intel.exploited, cves) if entry]
    if known and issue['severity'] == 'INFO':
        return [('Names exploited bug', 18)]
    if known and issue['confidence'] == 'LOW':
        return [('Names exploited bug', EXPLOITED_GUESS)]
    if known:
        reasons = [('Known exploited', max(EXPLOITED_LEAST, EXPLOITED_FROM - points))]
        if any(entry['ransomware'] for entry in known):
            reasons.append(('Used by ransomware', 5))
        return reasons
    # The square root spreads the scale: 1% gives 1 point, 10% gives 4, 90% gives 11.
    chance = max((intel.likelihood(cve) or 0 for cve in cves), default=0)
    label = 'Attack likely' if chance >= 0.1 else 'Attack possible'
    return [(label, round(12 * math.sqrt(chance)))]


def rate(issue, intel):
    """{value, reasons: [{label, points}]}. The points add up to the value; some are negative."""
    severity = issue['severity'] if issue['severity'] in SEVERITY else 'INFO'
    issue = {**issue, 'severity': severity}
    base = SEVERITY[severity]
    reasons = [('Information only' if severity == 'INFO' else f'{severity.capitalize()} severity', base)]
    reasons += _exploits(issue, intel, base)
    reasons += filter(None, (_what(issue), _where(issue)))
    if issue.get('returned'):
        reasons.append(('Came back after fix', 5))
    if issue['confidence'] in CONFIDENCE:
        label = 'Confirmed by test' if issue['confidence'] == 'CONFIRMED' else 'Strong evidence'
        reasons.append((label, CONFIDENCE[issue['confidence']]))
    reasons = sorted((reason for reason in reasons if reason[1]), key=lambda reason: -reason[1])

    total = sum(points for _, points in reasons)
    if issue['confidence'] == 'LOW':
        reasons.append(('Not confirmed', round(total * 0.6) - total))
        total = round(total * 0.6)
    limit = INFO_LIMIT if severity == 'INFO' else 100
    if total > limit:
        reasons.append(('Limit for information' if severity == 'INFO' else 'Limit is 100', limit - total))
        total = limit
    return {'value': total, 'reasons': [{'label': label, 'points': points} for label, points in reasons if points]}
