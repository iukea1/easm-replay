"""Rules about what may be on the internet: ours (common_rules.yml) and the ones a customer wrote.

Rules look only at what a scan already found, so they contact nothing. A broken rule becomes a
finding of the module `rule-<id>`, and is remembered, scored and closed like any other.

Customers write regular expressions, and Python's can take for ever. So each one is measured before it is
accepted (`_effort`), and is only shown the first TEXT characters of a name or title.
"""
import functools
import hashlib
import json
import math
import re
import warnings
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import KitError, model

try:
    from re import _constants as code, _parser as grammar
except ImportError:  # pragma: no cover
    import sre_constants as code
    import sre_parse as grammar

FILE = Path(__file__).with_name('common_rules.yml')
PREFIX = 'rule-'
ID = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
REQUIRED = {'title', 'risk', 'severity', 'when', 'steps'}
OPTIONAL = {'effort', 'owner'}
PATTERNS = ('host', 'title', 'tech')
EFFORTS = ('minutes', 'hours', 'days')
LOCKED = (401, 403, 407)  # the server asks for a login or refuses before showing anything
SIZE, MOST, CASES, STEPS, WORDS = 65536, 100, 20, 20, 1000  # letters in all, rules, cases, steps, letters in a text
DEPTH = 10  # a rule needs 5: rules, rule, when, case, port
PATTERN, TEXT = 200, 253  # letters of a regular expression, and of what it is held against (a host name fits)
EFFORT = 4 * TEXT**2  # room for two "anything" in one expression, with a few alternatives
TOTAL = 10 * EFFORT  # for all expressions of one customer together: every website is held against each of them


class RuleSet(dict):
    """{module name: rule}. Made by `compile`."""


def _check_shape(text):
    """Refuse what would grow or take long to read, before anything is built from it."""
    depth = 0
    for event in yaml.parse(text, yaml.SafeLoader):
        if isinstance(event, yaml.AliasEvent):
            raise KitError('write each value out. References with * are not supported')
        depth += isinstance(event, yaml.CollectionStartEvent) - isinstance(event, yaml.CollectionEndEvent)
        if depth > DEPTH:
            raise KitError('not valid YAML: too many levels')


def parse(text):
    """The rules in a text that a person wrote, each with its id, or KitError for a mistake."""
    if len(str(text or '')) > SIZE:
        raise KitError(f'the rules are too long. {SIZE} letters is the limit')
    try:
        _check_shape(text or '')
        top = yaml.compose(text or '', yaml.SafeLoader)
        data = yaml.safe_load(text or '')
    except (yaml.YAMLError, ValueError, RecursionError) as e:
        raise KitError(f"not valid YAML: {' '.join(str(e).split())[:300]}") from None
    except (LookupError, AttributeError):  # PyYAML trips over tags such as `!!bool x`
        raise KitError('not valid YAML: a value does not fit its !! tag') from None
    if data is None:
        return []
    if not isinstance(data, dict):
        raise KitError('expected rules, each with an id')
    seen = set()
    for key, _ in top.value:
        if str(key.value) in seen:
            raise KitError(f"the rule '{_short(key.value)}' is there twice")
        seen.add(str(key.value))
    if len(data) > MOST:
        raise KitError(f'{MOST} rules is the limit')
    found = [_rule(rule, str(key)) for key, rule in data.items()]
    patterns = [case[name] for rule in found for case in rule['when'] for name in PATTERNS if name in case]
    if sum(_effort(grammar.parse(pattern, re.I)) for pattern in patterns) > TOTAL:
        raise KitError('the rules together would take too long. Use fewer * and + in their expressions')
    return found


def of(record):
    """The rules a customer saved for a target ({"text": ...}), or none if this version no longer accepts them."""
    try:
        return parse((record or {}).get('text'))
    except KitError:
        return []


@functools.cache
def _common():
    return tuple(parse(FILE.read_text(encoding='utf-8')))


def common():
    """The rules that count for everybody."""
    return list(_common())


def compile(rules):
    """A RuleSet from the results of `common` and `parse`, or from the same as JSON. A later rule replaces an
    earlier one with the same id, so a customer can write a better version of ours."""
    found = RuleSet()
    for rule in rules:
        checked = _rule({key: value for key, value in rule.items() if key not in ('id', 'mark')}, str(rule.get('id')))
        found[PREFIX + checked['id']] = checked
    return found


def _short(name):
    return ''.join(filter(str.isprintable, str(name)))[:60]


def _is_text(value):
    return (isinstance(value, str) and value.strip() and len(value) <= WORDS
            and all(c.isprintable() or c in '\n\t' for c in value))


def _rule(rule, key):
    where = _short(key)
    if not ID.fullmatch(key):
        raise KitError(f'{where}: an id has only lower-case letters, digits and hyphens')
    if not isinstance(rule, dict):
        raise KitError(f'{where}: expected title, risk, severity, when and steps')
    for name in sorted(map(str, set(rule) - REQUIRED - OPTIONAL)):
        raise KitError(f"{where}: unknown key '{_short(name)}'")
    for name in sorted(REQUIRED - set(rule)):
        raise KitError(f"{where}: '{name}' is missing")
    for name in ('title', 'risk', 'owner'):
        # An empty owner is what `compile` gets back for a rule without one.
        if not _is_text(rule.get(name, '-')) and not (name == 'owner' and rule[name] == ''):
            raise KitError(f"{where}: '{name}' must be text")
    if rule['severity'] not in model.SEVERITIES:
        raise KitError(f"{where}: severity must be one of {', '.join(model.SEVERITIES)}")
    if rule.get('effort', 'hours') not in EFFORTS:
        raise KitError(f"{where}: effort must be one of {', '.join(EFFORTS)}")
    steps = rule['steps']
    if not isinstance(steps, list) or not 0 < len(steps) <= STEPS or not all(map(_is_text, steps)):
        raise KitError(f"{where}: 'steps' must be a list of texts")
    cases = rule['when'] if isinstance(rule['when'], list) else [rule['when']]
    if not cases:
        raise KitError(f"{where}: 'when' is empty")
    if len(cases) > CASES:
        raise KitError(f"{where}: 'when' has more than {CASES} cases")
    cases = [_case(case, where) for case in cases]
    # Only a change of the condition makes old answers worthless; better wording does not.
    mark = hashlib.sha256(json.dumps(cases, sort_keys=True).encode()).hexdigest()[:12]
    return {'effort': 'hours', 'owner': '', **rule, 'when': cases, 'mark': mark, 'id': key}


def _case(case, where):
    if not isinstance(case, dict) or not case:
        raise KitError(f"{where}: 'when' needs at least one of port, {', '.join(PATTERNS)}")
    for name in sorted(map(str, set(case) - {'port', *PATTERNS})):
        raise KitError(f"{where}: unknown condition '{_short(name)}'")
    checked = {}
    if 'port' in case:
        ports = case['port'] if isinstance(case['port'], list) else [case['port']]
        if not ports or not all(type(p) is int and 0 < p < 65536 for p in ports):
            raise KitError(f"{where}: 'port' must be a port number or a list of them")
        checked['port'] = sorted(set(ports))
    for name in PATTERNS:
        if name in case:
            if case[name] == '':
                raise KitError(f"{where}: '{name}' is empty, which would match everything")
            _check_pattern(case[name], f"{where}: '{name}'")
            checked[name] = case[name]
    return checked


def _check_pattern(pattern, where):
    if not isinstance(pattern, str):
        raise KitError(f'{where} is not a valid regular expression')
    if len(pattern) > PATTERN:
        raise KitError(f'{where} is too long. {PATTERN} letters is the limit')
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            effort = _effort(grammar.parse(pattern, re.I))
            if effort <= EFFORT:
                _regex(pattern)
    except (re.error, ValueError, OverflowError, RecursionError):
        raise KitError(f'{where} is not a valid regular expression') from None
    if effort > EFFORT:
        raise KitError(f'{where} could take for ever. Use fewer * and +, and none inside a repeated group')


def _effort(tree):
    """At most how many ways there are to try this expression from one place in the text."""
    total = 1
    for name, value in tree:
        if name in (code.MAX_REPEAT, code.MIN_REPEAT, getattr(code, 'POSSESSIVE_REPEAT', None)):
            least, most, inner = value
            least, most, once = min(least, TEXT + 1), min(most, TEXT + 1), _effort(inner)
            if most > 1 and inner.getwidth()[0] == 0:  # something empty, again and again
                return math.inf
            if once == 1:
                total *= most - least + 1
            elif once**most > EFFORT:
                return math.inf
            else:
                total *= sum(once**n for n in range(least, most + 1))
        elif name is code.BRANCH:
            total *= sum(map(_effort, value[1]))
        elif name is code.SUBPATTERN:
            total *= _effort(value[3])
        elif name in (code.ASSERT, code.ASSERT_NOT):
            total *= _effort(value[1])
        elif name is getattr(code, 'ATOMIC_GROUP', None):
            total *= _effort(value)
        elif name is code.GROUPREF_EXISTS:
            total *= _effort(value[1]) + (_effort(value[2]) if value[2] else 0)
        if total > EFFORT:
            return math.inf
    return total


@functools.lru_cache(maxsize=1024)
def _regex(pattern):
    return re.compile(pattern, re.I)


def versions(ruleset):
    """{module: mark}, kept with each scan to know which version of a rule it was checked against."""
    return {module: rule['mark'] for module, rule in ruleset.items()}


def findings(ruleset, snap):
    """What breaks a rule in one scan, as findings."""
    found = {}
    ports, sites = _ports(snap), _sites(snap)
    for module, rule in ruleset.items():
        for case in rule['when']:
            for thing in ports if case.keys() <= {'port', 'host'} and 'port' in case else sites:
                proof = _broken(case, thing)
                if proof:
                    issue = _finding(module, rule, thing, *proof)
                    found.setdefault(issue['id'], issue)
    return list(found.values())


def _ports(snap):
    """Open ports. A website proves its port too."""
    found = {}
    for row in (*snap.ports.values(), *snap.sites.values()):
        if row['host'] and row['port']:
            found.setdefault((row['host'], row['port']), {**row, 'url': ''})
    return list(found.values())


def _sites(snap):
    tech, rows = {}, []
    for row in snap.tech:
        if row['url']:
            tech.setdefault(model.origin(row['url']), []).append(row)
    for origin, site in snap.sites.items():
        if site['status'] in LOCKED:
            continue
        parts = urlsplit(site['url'])
        url = f'{parts.scheme}://{parts.netloc}/'
        rows.append({**site, 'url': url, 'origin': origin, 'tech': tech.get(origin, []), 'snap': snap})
    return rows


def _broken(case, thing):
    """(what was seen, how it was found), or None if the case does not apply."""

    def hit(name, text):
        return name not in case or _regex(case[name]).search(text[:TEXT])

    if 'port' in case and thing['port'] not in case['port'] or not hit('host', thing['host']):
        return None
    if not thing['url']:
        return f"Port {thing['port']} is open.", thing['path']
    if not hit('title', thing['title']):
        return None
    if 'tech' in case:
        for row in thing['tech']:
            name = f"{row['name']} {row['version']}".strip()
            if hit('tech', name):
                key = (thing['origin'], row['name'], row['version'])
                return f'The website runs {name}.', thing['snap'].tech_paths.get(key) or thing['path']
        return None
    return f"The website's title is: {thing['title'] or 'empty'}", thing['path']


def _finding(module, rule, thing, seen, path):
    step = {'type': 'FINDING', 'value': rule['title'], 'module': module, 'text': seen}
    found = model.finding(
        module,  # part of the id, so that a better title keeps the history
        module=module,
        severity=rule['severity'],
        host=thing['host'],
        port=thing['port'],
        url=thing['url'],
        description=seen,
        path=[*path, step],
    )
    return {**found, 'name': rule['title'], 'rule': rule['mark']}


def gone(issue, known):
    """Is the rule behind this issue missing from `known` (a RuleSet or its versions)? None: nobody can say."""
    return issue['module'].startswith(PREFIX) and known is not None and issue['module'] not in known


def retired(issue, ruleset):
    """Was the rule behind this issue deleted? Then nobody asks for it any more."""
    return gone(issue, ruleset)


def guide(issue, ruleset):
    """The advice written in the rule itself, or None."""
    rule = (ruleset or {}).get(issue.get('module'))
    if not rule:
        return None
    return {
        'title': rule['title'],
        'risk': rule['risk'],
        'steps': list(rule['steps']),
        'effort': rule['effort'],
        'owner_hint': rule['owner'],
        'reference': '',
    }
