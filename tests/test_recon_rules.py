"""Exposure rules: what they match, that a changed rule never proves a fix, and that nobody's rule can hang us."""
import copy
import json
import time
import unittest

from easm.recon import KitError, model, playbook, register, rules

RULE = {'title': 'Close it', 'risk': 'It is open.', 'severity': 'HIGH', 'steps': ['Block it.']}
HEALTHY = {'ok': True, 'failed': {}, 'skipped': {}, 'blind': []}


def text(**found):
    """JSON is YAML too."""
    return json.dumps({key.replace('_', '-'): {**RULE, **rule} for key, rule in found.items()})


def own(**found):
    return rules.compile(rules.parse(text(**found)))


def snapshot(ports=(), title='Home', tech=(), status=200, modules=('http', 'gowitness', 'portscan'), marks=None):
    snap = model.Snapshot('a.full.20270101-000000', 'a', 'full', '20270101-000000', finished=True)
    snap.modules = [*modules, *(marks or {})]
    snap.rules = marks or {}
    snap.hosts = {'dev.a.test': {'host': 'dev.a.test', 'ips': [], 'tags': [], 'path': []}}
    path = [{'type': 'OPEN_TCP_PORT', 'value': '', 'module': 'portscan', 'text': ''}]
    snap.ports = {f'db.a.test:{p}': {'host': 'db.a.test', 'port': p, 'path': path} for p in ports}
    url = 'https://dev.a.test/'
    site = {'url': url, 'host': 'dev.a.test', 'port': 443, 'title': title, 'status': status, 'path': []}
    snap.sites = {model.origin(url): site}
    for name, version in tech:
        snap.tech.append({'name': name, 'version': version, 'host': 'dev.a.test', 'port': 443, 'url': url})
        step = {'type': 'TECHNOLOGY', 'value': name, 'module': 'gowitness', 'text': ''}
        snap.tech_paths[(model.origin(url), name, version)] = [step]
    return snap


def places(ruleset, snap):
    return sorted(f['place'] for f in rules.findings(ruleset, snap))


def verdict(issue, snap, complete=True, **health):
    return register._verdict(issue, register.Run(snap, {**HEALTHY, **health}, complete))[0]


class Conditions(unittest.TestCase):
    def test_conditions(self):
        snap = snapshot(ports=[5432, 8443], title='Sign in', tech=[('Jenkins', '2.426')])
        for when, expected in (
            ({'port': 5432}, ['db.a.test:5432']),
            ({'port': 443}, ['dev.a.test:443']),  # a website proves its port
            ({'port': [5432, 443], 'host': '^db'}, ['db.a.test:5432']),
            ({'host': '^dev'}, ['https://dev.a.test/']),
            ({'title': '^sign in'}, ['https://dev.a.test/']),
            ({'tech': r'jenkins 2\.'}, ['https://dev.a.test/']),
            ({'tech': 'jenkins', 'title': 'welcome'}, []),
            ({'tech': 'jenkins', 'port': 8080}, []),
            ([{'port': 1}, {'port': 5432}], ['db.a.test:5432']),
        ):
            with self.subTest(when=when):
                self.assertEqual(places(own(r={'when': when}), snap), expected)

    def test_a_website_behind_a_login_does_not_break_a_rule(self):
        self.assertEqual(places(own(r={'when': {'title': 'home'}}), snapshot(status=401)), [])


class Mistakes(unittest.TestCase):
    def test_mistakes_are_explained(self):
        for change, message in (
            ({'when': {}}, 'at least one'),
            ({'when': []}, 'empty'),
            ({'when': {'prot': 1}}, "unknown condition 'prot'"),
            ({'when': {'port': '22'}}, 'port number'),
            ({'when': {'title': '('}}, 'regular expression'),
            ({'when': {'title': 5}}, 'regular expression'),
            ({'when': {'title': ''}}, 'match everything'),
            ({'when': {'port': 1}, 'severity': 'BAD'}, 'severity'),
            ({'when': {'port': 1}, 'steps': []}, 'steps'),
            ({'when': {'port': 1}, 'title': 'a\0b'}, "'title' must be text"),
            ({'when': {'port': 1}, 'oops': 1}, "unknown key 'oops'"),
            ({'when': [{'port': 1}] * 21}, 'more than 20'),
        ):
            with self.subTest(change=change), self.assertRaisesRegex(KitError, message) as caught:
                own(r=change)
            self.assertNotIn('\n', str(caught.exception))

    def test_texts_that_are_no_rules(self):
        for wrong, message in (
            ('[', 'not valid YAML'), ('- 1', 'expected rules'), ('a: 1', 'expected title'),
            ('A b: {}', 'an id has only'),
            ('a: &x {}\nb: *x', 'References'), ('a: {}\na: {}', 'there twice'), ('[' * 60000, 'too many levels'),
            ('a: ' + '{a: ' * 9999, 'too many levels'),
            ('a: !!bool x', 'not valid YAML'), ('a: !!int ""', 'not valid YAML'), ('a: !!float ""', 'not valid YAML'),
            ('a: !!timestamp x', 'not valid YAML'), ('!!bool x', 'not valid YAML'),
            ('!!python/object/apply:os.system [x]', 'not valid YAML'), ('#' * 70000, 'too long'),
        ):
            with self.subTest(wrong=wrong[:40]), self.assertRaisesRegex(KitError, message):
                rules.parse(wrong)
        for empty in (None, '', '# only a comment'):
            self.assertEqual(rules.parse(empty), [])

    def test_too_many(self):
        with self.assertRaisesRegex(KitError, '100 rules is the limit'):
            rules.parse(text(**{f'r{n}': {'when': {'port': 1}} for n in range(101)}))


class Slow(unittest.TestCase):
    """A customer writes the expression, and strangers the text it is held against."""

    def test_expressions_that_could_explode_are_refused(self):
        for pattern in ('(a+)+b', '(a*)*b', '(a|a)*b', '(ab|a)*c', '(a?){40}b', '.*.*.*!', '(a{1,9}){1,99}!',
                        'a?' * 40 + '!', '(?=(a+)+b)', '(|a)+b'):
            with self.subTest(pattern=pattern), self.assertRaisesRegex(KitError, 'could take for ever'):
                own(r={'when': {'title': pattern}})
        with self.assertRaisesRegex(KitError, 'too long'):
            own(r={'when': {'title': 'a' * 201}})

    def test_useful_ones_are_accepted_and_quick(self):
        for pattern in ('^admin', r'\b(jenkins|grafana)\b', 'welcome.*to.*nginx', '(?:ab)*c',
                        '[a-z]+-[0-9]+', '(x|a)*b', 'a*a*b'):
            with self.subTest(pattern=pattern):
                ruleset = own(r={'when': {'title': pattern}})
                start = time.perf_counter()
                rules.findings(ruleset, snapshot(title='a' * 100_000))
                self.assertLess(time.perf_counter() - start, 0.5)

    def test_many_slow_ones_together_are_refused(self):
        def slow(number):
            return text(**{f'r{n}': {'when': {'title': f'.*{n}.*x'}} for n in range(number)})

        self.assertEqual(len(rules.parse(slow(30))), 30)
        with self.assertRaisesRegex(KitError, 'together'):
            rules.parse(slow(60))
        # Plain words cost nothing, however many.
        self.assertEqual(len(rules.parse(text(**{f'r{n}': {'when': {'title': f'word{n}'}} for n in range(100)}))), 100)


class Sets(unittest.TestCase):
    def test_our_own_rules(self):
        common = rules.common()
        self.assertEqual({rule['id'] for rule in common}, {
            'public-database', 'remote-desktop', 'file-sharing', 'container-control', 'unencrypted-login',
            'admin-tool'})
        common.clear()
        self.assertTrue(rules.common())

    def test_a_customers_rule_replaces_ours_with_the_same_id(self):
        both = rules.compile(rules.common() + rules.parse(text(admin_tool={'when': {'port': 1}})))
        self.assertEqual(len(both), len(rules.common()))
        self.assertEqual(both['rule-admin-tool']['title'], 'Close it')

    def test_rules_survive_json(self):
        parsed = rules.common() + rules.parse(text(r={'when': {'port': [2, 1], 'host': 'x'}}))
        again = rules.compile(json.loads(json.dumps(parsed)))
        self.assertEqual(again, rules.compile(parsed))
        self.assertEqual(rules.versions(again), rules.versions(rules.compile(parsed)))

    def test_saved_rules(self):
        self.assertEqual([r['id'] for r in rules.of({'text': text(r={'when': {'port': 1}})})], ['r'])
        for record in (None, {}, {'text': None}, {'text': '['}):
            self.assertEqual(rules.of(record), [])

    def test_nothing_given_is_changed(self):
        ruleset, snap = own(r={'when': {'port': 5432}}), snapshot(ports=[5432])
        before = copy.deepcopy((ruleset, snap))
        playbook.guide(rules.findings(ruleset, snap)[0], ruleset)['steps'].clear()
        self.assertEqual((ruleset, snap), before)


class Proof(unittest.TestCase):
    def issue(self, ruleset):
        snap = snapshot(tech=[('Jenkins', '2')], marks=rules.versions(ruleset))
        [finding] = rules.findings(ruleset, snap)
        return register._new_issue(finding, snap)

    def test_advice_comes_from_the_rule_and_a_better_title_keeps_the_history(self):
        ruleset = own(r={'when': {'port': 5432}})
        [before] = rules.findings(ruleset, snapshot(ports=[5432]))
        self.assertEqual(playbook.guide(before, ruleset)['steps'], RULE['steps'])
        better = own(r={'when': {'port': 5432}, 'title': 'Much better title'})
        [after] = rules.findings(better, snapshot(ports=[5432]))
        self.assertEqual((after['id'], after['rule']), (before['id'], before['rule']))
        self.assertNotEqual(after['name'], before['name'])

    def test_gone_from_a_website_is_a_fix_only_if_the_same_rule_and_its_source_worked(self):
        ruleset = own(r={'when': {'tech': 'jenkins'}})
        issue, marks = self.issue(ruleset), rules.versions(ruleset)
        self.assertEqual(issue['needs'], ['gowitness'])
        self.assertEqual(verdict(issue, snapshot(marks=marks)), 'fixed')
        self.assertEqual(verdict(issue, snapshot(marks=marks), failed={'gowitness': 'crashed'}), 'unseen')
        self.assertEqual(verdict(issue, snapshot(marks=marks), failed={'*': 'no log'}), 'unseen')
        self.assertEqual(verdict(issue, snapshot(marks=marks), complete=False), 'unseen')
        self.assertEqual(verdict(issue, snapshot(marks=marks, modules=('http',))), 'unseen')
        edited = rules.versions(own(r={'when': {'tech': 'gitlab'}}))
        self.assertEqual(verdict(issue, snapshot(marks=edited)), 'unseen')
        self.assertIsNone(verdict(issue, snapshot()))

    def test_a_port_that_is_missing_from_a_scan_is_not_proven_closed(self):
        ruleset = own(r={'when': {'port': 5432}})
        snap = snapshot(ports=[5432], marks=rules.versions(ruleset))
        issue = register._new_issue(rules.findings(ruleset, snap)[0], snap)
        self.assertEqual(verdict(issue, snapshot(marks=rules.versions(ruleset))), 'unseen')

    def test_issues_of_a_deleted_rule_are_hidden(self):
        ruleset = own(r={'when': {'tech': 'jenkins'}})
        issue = self.issue(ruleset)
        self.assertFalse(rules.retired(issue, ruleset))
        self.assertTrue(rules.retired(issue, own()))
        self.assertFalse(rules.retired({'module': 'nuclei'}, own()))
        self.assertIsNone(rules.guide(issue, own()))


if __name__ == '__main__':
    unittest.main()
