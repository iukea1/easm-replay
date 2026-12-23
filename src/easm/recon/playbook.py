"""How to close a finding. The texts are in playbooks.yml; this file only picks one."""
import functools
import re
from pathlib import Path

import yaml

from . import rules

FILE = Path(__file__).with_name('playbooks.yml')
TEMPLATE = re.compile(r"^template: \[([^\]]*)\]")


@functools.cache
def _book():
    return yaml.safe_load(FILE.read_text(encoding='utf-8'))


@functools.cache
def _regex(pattern):
    return re.compile(pattern, re.I)


def _matches(rule, issue):
    module, name, text = (str(issue.get(key) or '') for key in ('module', 'name', 'description'))
    wanted = rule['module']
    if module != wanted and not (wanted.endswith('*') and module.startswith(wanted[:-1])):
        return False
    if rule.get('cve') and not issue.get('cves'):
        return False
    template = TEMPLATE.match(text)  # nuclei's template ID often says more than its name
    name += f' {template[1]}' if template else ''
    return all(_regex(rule[key]).search(value) for key, value in (('name', name), ('text', text)) if key in rule)


def guide(issue, ruleset=None):
    """The Playbook for an issue or finding. There is always one. ruleset: the rules of this target."""
    if own := rules.guide(issue, ruleset):
        return own
    book = _book()
    entry = next((e for e in book['playbooks'] if any(_matches(rule, issue) for rule in e['match'])), None)
    if not entry:
        entry = book['fallback'].get(str(issue.get('severity') or '').upper(), book['fallback']['INFO'])
    return {
        'title': entry['title'],
        'risk': entry['risk'],
        'steps': list(entry['steps']),
        'effort': entry['effort'],
        'owner_hint': entry['owner'],
        'reference': entry.get('reference', ''),
    }
