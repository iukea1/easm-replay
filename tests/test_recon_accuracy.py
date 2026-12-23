"""How good automatic answers are: labels, blindness, the numbers, and the check for regressions."""
import copy
import dataclasses
import ipaddress
import json
import re
import unittest
from pathlib import Path
from unittest import mock

import ownership_corpus as corpus
from easm.recon import KitError, accuracy, assets, view
from test_recon_view import host, scan, site, workspace

BASELINE = Path(__file__).with_name('ownership_baseline.json')


def line(name='www.example.com', answer='yes', source='sam', **more):
    return json.dumps({'host': name, 'answer': answer, 'source': source, **more}) + '\n'


def judged(name, state='verified', **mine):
    return {'host': name, 'last_seen': '2026-01-01T00:00:00Z',
            'mine': {'state': state, 'score': 80, 'why': ['Because'], 'scope': 'inside', 'seed': True, **mine}}


def given(**answers):
    return [{'host': f'{name}.example.com', 'answer': answer, 'source': 'sam'} for name, answer in answers.items()]


def measured(rows, labels, record=None):
    return accuracy.measure(rows, *accuracy.merge(record or {}, labels))


def corp(record=None, names=('www', 'api'), **records):
    """A target with a few hosts that answer."""
    found = [event for name in names for event in (host(f'{name}.corp.test', 'corp.test'), site(f'{name}.corp.test'))]
    return workspace(scan('20260109-000000', *found), records={'assets': record or {}, **records})


def scoring(state):
    """A scoring that gives every asset this state, unless a person answered. The tests must not depend on today's."""
    real = assets.judge

    def judge(*args, **more):
        rows = real(*args, **more)
        for row in rows:
            if row['mine']['state'] not in accuracy.HUMAN:
                row['mine'] |= {'state': state, 'why': ['Because']}
        return rows

    return mock.patch.object(assets, 'judge', judge)


def said(mine, tags=()):
    return {'mine': mine, 'tags': list(tags), 'at': '2026-01-09T00:00:00Z'}


class Labels(unittest.TestCase):
    def test_a_file(self):
        text = line('WWW.Example.com.', 'yes', 'cmdb') + line('192.0.2.1', 'no')
        self.assertEqual(accuracy.read_labels(text), [
            {'host': 'www.example.com', 'answer': 'yes', 'source': 'cmdb'},
            {'host': '192.0.2.1', 'answer': 'no', 'source': 'sam'}])
        self.assertEqual(accuracy.read_labels(''), [])
        self.assertEqual(len(accuracy.read_labels(text.strip().replace('\n', '\r\n'))), 2)

    def test_everything_else_is_refused_with_its_line(self):
        good = line()
        for bad in ('\n', 'nonsense\n', '[]\n', '"x"\n', line(answer='maybe'), line(answer=True), line(answer='Yes'),
                    line(source=''), line(source=' '), line(source=None), line(source='a\nb'), line(source='x' * 201),
                    line(name='https://example.com/'), line(name='*.example.com'), line(name=7), line(more='x'),
                    '{"host": "a.example.com", "answer": "yes"}\n',
                    '{"host": "a.example.com", "answer": "no", "answer": "yes", "source": "x"}\n',
                    '[' * 100_000 + '\n'):
            with self.subTest(bad[:80]), self.assertRaisesRegex(KitError, '^line 2 of the labels'):
                accuracy.read_labels(good + bad)

    def test_messages_do_not_repeat_what_the_file_says(self):
        for bad in (line(name='secret customer'), line('secret.example.com', answer='secret'), 'secret'):
            with self.assertRaises(KitError) as caught:
                accuracy.read_labels(bad)
            self.assertNotIn('secret', str(caught.exception))

    def test_the_same_host_twice(self):
        self.assertEqual(len(accuracy.read_labels(line() + line(source='cmdb'))), 1)
        with self.assertRaisesRegex(KitError, 'line 2 of the labels.*line 1'):
            accuracy.read_labels(line() + line(answer='no'))

    def test_a_file_counts_as_asserted_and_the_record_as_answered(self):
        record = {'a.example.com': said('yes'), 'b.example.com': said('no'), 'c.example.com': said('', ['Berlin']),
                  'd.example.com': said('yes')}
        labels, contradicted = accuracy.merge(record, given(a='yes', b='yes', e='no'))
        self.assertEqual({name.split('.')[0]: (row['answer'], row['group']) for name, row in labels.items()},
                         {'a': ('yes', 'asserted'), 'd': ('yes', 'answered'), 'e': ('no', 'asserted')})
        self.assertEqual(contradicted, ['b.example.com'])  # nobody knows which one is right


class Blind(unittest.TestCase):
    """The answers of people must not reach the scoring that is measured with them."""

    def state(self, ws, labels=(), name='www.corp.test'):
        (row,) = [row for row in accuracy.report(ws, labels)['assets'] if row['host'] == name]
        return row['answer'], row['state']

    def test_answers_and_tags_do_not_change_the_prediction(self):
        without = self.state(corp(), accuracy.read_labels(line('www.corp.test')))[1]
        for answer in ('yes', 'no'):
            ws = corp({'www.corp.test': said(answer, ['Vendor'])})
            shown = {a['host']: a['mine']['state'] for a in view.body(ws)['assets']}
            self.assertIn(shown['www.corp.test'], ('confirmed', 'rejected'))
            self.assertEqual(self.state(ws), (answer, without))

    def test_the_scoring_sees_neither(self):
        real, seen = assets.judge, []

        def judge(allowed, rows, issues, domains, marks, now=None):
            seen.append(copy.deepcopy(marks))
            return real(allowed, rows, issues, domains, marks, now)

        with mock.patch.object(assets, 'judge', judge):
            accuracy.report(corp({'www.corp.test': said('yes', ['Vendor'])}), [])
        self.assertEqual([(row['mine'], row['tags']) for marks in seen for row in marks.values()], [('', [])])

    def test_a_judgement_that_knows_the_answers_is_refused(self):
        for state in ('confirmed', 'rejected'):
            with self.assertRaisesRegex(KitError, 'answers'):
                measured([judged('a.example.com', state)], given(a='yes'))

    def test_a_rejected_domain_is_suggested_again(self):
        """`not_ours` is an answer of a person, too."""
        shop = {'domain': 'shop.test', 'own': True, 'shared': False}
        company = {'id': 'Q1', 'name': 'Corp', 'parent': '', 'depth': 0, 'since': '', 'until': '', 'dissolved': '',
                   'domains': [shop]}
        family = {'id': 'Q1', 'name': 'Corp', 'companies': [company], 'not_ours': ['shop.test']}
        found = accuracy.report(corp({'shop.test': said('no')}, family=family), [])
        self.assertEqual([row['host'] for row in found['assets']], ['shop.test'])  # so there is evidence about it

    def test_a_domain_that_a_person_entered_cannot_confirm_itself(self):
        family = {'entered': [{'name': 'Shop', 'domains': ['shop.test'], 'since': '', 'until': '', 'owner': ''}]}
        labels = accuracy.read_labels(line('shop.test') + line('www.shop.test', 'no'))
        found = accuracy.report(corp(family=family), labels)
        self.assertEqual([row['host'] for row in found['assets']], ['www.shop.test'])
        self.assertEqual((found['not_measured']['entered'], len(found['assets'])), (1, 1))

    def test_the_workspace_stays_as_it_was(self):
        ws = corp({'www.corp.test': said('no')})
        records, before = copy.deepcopy(ws.records), view.build(ws)
        accuracy.report(ws, [])
        self.assertEqual((ws.records, view.build(ws)), (records, before))


class Numbers(unittest.TestCase):
    def test_rates_with_their_counts(self):
        rows = [judged(f'v{n}.example.com') for n in range(40)]
        rows += [judged(f'u{n}.example.com', 'unsure') for n in range(20)]
        labels = given(**{f'v{n}': 'no' if n < 4 else 'yes' for n in range(40)}, **{f'u{n}': 'yes' for n in range(20)})
        found = measured(rows, labels)
        group = found['groups']['asserted']
        self.assertEqual((group['labels'], group['yours'], group['not_yours']), (60, 56, 4))
        for name, count, of, rate in (('precision', 36, 40, 0.9), ('found', 36, 56, 0.643), ('left', 20, 60, 0.333)):
            with self.subTest(name):
                row = group[name]
                self.assertEqual((row['count'], row['of'], row['rate']), (count, of, rate))
                self.assertTrue(0 <= row['low'] < rate < row['high'] <= 1)
        self.assertEqual([row['host'] for row in found['wrong']], [f'v{n}.example.com' for n in range(4)])
        self.assertEqual((found['wrong'][0]['why'], found['wrong'][0]['seed']), (['Because'], True))
        self.assertEqual(found['groups']['answered']['labels'], 0)

    def test_the_range_is_the_known_one(self):
        row = accuracy.rate(90, 100)  # Wilson score interval, 95%
        self.assertEqual((row['low'], row['high']), (0.826, 0.945))
        self.assertEqual(accuracy.rate(100, 100)['high'], 1)

    def test_few_labels_give_no_rate(self):
        few = accuracy.ENOUGH - 1
        self.assertEqual(accuracy.rate(few, few), {'count': few, 'of': few, 'rate': None, 'low': None, 'high': None})
        self.assertIsNotNone(accuracy.rate(0, accuracy.ENOUGH)['rate'])
        with scoring('verified'):
            text = accuracy.text(accuracy.report(corp({'www.corp.test': said('yes')}), []))
        self.assertIn('1 of 1, not enough labels', text)
        self.assertNotIn('%', text)

    def test_a_new_state_and_new_keys_are_left_for_a_person(self):
        found = measured([judged('a.example.com', 'vendor', cause={'x': 1}), judged('b.example.com')],
                         given(a='no', b='yes'))
        group = found['groups']['asserted']
        self.assertEqual((group['left']['count'], group['states']),
                         (1, {'vendor': {'yes': 0, 'no': 1}, 'verified': {'yes': 1, 'no': 0}}))
        self.assertEqual(found['wrong'], [])

    def test_hosts_without_evidence_are_counted_but_not_named(self):
        """The file may be another customer's, so what this target does not know stays out of the report."""
        found = accuracy.report(corp(), accuracy.read_labels(line('www.corp.test') + line('other.test') +
                                                             line('unseen.corp.test')))
        self.assertEqual((found['not_measured']['unseen'], len(found['assets'])), (2, 1))
        for shown in (json.dumps(found), accuracy.text(found)):
            self.assertNotIn('other.test', shown)
            self.assertNotIn('unseen.corp.test', shown)

    def test_which_scoring_and_which_evidence(self):
        found = accuracy.report(corp(), [])
        self.assertEqual((found['tenant'], found['target'], found['scoring']),
                         ('acme', 'corp', getattr(assets, 'SCORING', 'unversioned')))
        self.assertEqual(found['evidence'], {'scans': 1, 'last_scan': '2026-01-09T00:00:00Z', 'day': '2026-01-10'})
        with mock.patch.object(assets, 'SCORING', '9.9', create=True):
            self.assertEqual(accuracy.report(corp(), [])['scoring'], '9.9')

    def test_the_text_says_what_the_labels_cannot_tell(self):
        with scoring('verified'):
            found = accuracy.report(corp({'www.corp.test': said('no')}), accuracy.read_labels(line('api.corp.test')))
        text = accuracy.text(found)
        for part in ('Asserted', 'Answered in the app', 'www.corp.test', 'Because',
                     'mostly asked about assets it was unsure of', 'counts as a wrong'):
            self.assertIn(part, text)

    def test_text_cannot_control_the_terminal(self):
        rows = [judged('a.example.com', why=['x\x1b[2Jy'])]
        found = {**accuracy.report(corp(), []), **measured(rows, given(a='no'))}
        self.assertNotIn('\x1b', accuracy.text(found))


class Compare(unittest.TestCase):
    def report(self, answers, wrong=(), left=(), **changes):
        rows = [judged(f'{name}.example.com', 'unsure' if name in left else 'verified') for name in answers]
        labels = given(**{name: 'no' if name in wrong or name in left else 'yes' for name in answers})
        return {**accuracy.report(corp(), []), **measured(rows, labels), **changes}

    def test_more_wrong_ones_fail(self):
        old, new = self.report('abcd', 'a', 'b'), self.report('abcd', 'ab')
        found = accuracy.compare(old, new)
        self.assertEqual((found['worse'], found['before'], found['after']), (True, 1, 2))
        self.assertEqual([row['host'] for row in found['new']], ['b.example.com'])
        self.assertIn('b.example.com', accuracy.compared(found))

    def test_the_same_and_better_pass(self):
        old = self.report('abcd', 'ab')
        self.assertFalse(accuracy.compare(old, old)['worse'])
        better = accuracy.compare(old, self.report('abcd', '', 'ab', scoring='2'))
        self.assertEqual((better['worse'], better['before'], better['after'], better['new']), (False, 2, 0, []))

    def test_a_scoring_that_verifies_less_passes_but_is_told(self):
        old = self.report('abcd')
        new = copy.deepcopy(old)
        for row in new['assets']:
            row['state'] = 'unsure'
        found = accuracy.compare(old, new)
        self.assertFalse(found['worse'])
        self.assertIn('from 4 to 0', ' '.join(found['notes']))

    def test_only_the_same_labels_are_compared(self):
        found = accuracy.compare(self.report('abc', 'a'), self.report('bcde', 'de'))
        self.assertEqual((found['worse'], found['labels'], found['before'], found['after']), (False, 2, 0, 0))
        self.assertIn('3 labels', ' '.join(found['notes']))
        with self.assertRaisesRegex(KitError, 'no label in common'):
            accuracy.compare(self.report('a'), self.report('b'))

    def test_other_evidence_is_told(self):
        old = self.report('abc')
        later = {**old, 'evidence': {**old['evidence'], 'scans': 2}}
        self.assertIn('evidence', ' '.join(accuracy.compare(old, later)['notes']))
        self.assertEqual(accuracy.compare(old, old)['notes'], [])

    def test_reports_of_different_targets_are_never_mixed(self):
        old = self.report('abc', 'a')
        for other in ({'tenant': 'rival'}, {'target': 'rival'}):
            with self.assertRaises(KitError) as caught:
                accuracy.compare({**old, **other}, old)
            self.assertNotIn('rival', str(caught.exception))

    def test_a_saved_report(self):
        old = self.report('abc', 'a')
        self.assertEqual(accuracy.load(json.dumps(old)), old)
        row = old['assets'][0]
        for bad in ('', 'x', '[]', '{}', json.dumps({**old, 'format': 99}), json.dumps({**old, 'assets': {}}),
                    json.dumps({**old, 'assets': [{**row, 'answer': 'maybe'}]}), json.dumps({**old, 'assets': ['x']}),
                    json.dumps({**old, 'assets': [{**row, 'state': None}]}), json.dumps({**old, 'assets': [row, row]}),
                    json.dumps({k: v for k, v in old.items() if k != 'evidence'}), '[' * 100_000):
            with self.subTest(bad[:60]), self.assertRaisesRegex(KitError, 'baseline'):
                accuracy.load(bad)


class Corpus(unittest.TestCase):
    """Made-up cases with the truth. They show regressions, not how accurate the scoring is at real customers."""

    @classmethod
    def setUpClass(cls):
        cls.report, cls.baseline = corpus.report(), accuracy.load(BASELINE.read_text(encoding='utf-8'))

    def test_the_scoring_is_not_worse_than_the_baseline(self):
        found = accuracy.compare(self.baseline, self.report)
        self.assertFalse(found['worse'], accuracy.compared(found))

    def test_the_baseline_has_the_same_labels(self):
        """Otherwise the check above would skip some. The corpus says how to save the baseline again."""
        def truth(report):
            return {row['host']: row['answer'] for row in report['assets']}
        self.assertEqual(truth(self.baseline), truth(self.report))

    def test_every_case_is_measured(self):
        cases = [name for rows in corpus.CASES.values() for name, *_ in rows]
        self.assertEqual(sorted(cases), [row['host'] for row in self.report['assets']])
        self.assertEqual(self.report['not_measured'], {'unseen': 0, 'entered': 0, 'contradicted': []})

    def test_a_worse_scoring_is_caught(self):
        with scoring('verified'):
            found = accuracy.compare(self.baseline, corpus.report())
        self.assertTrue(found['worse'])

    def test_a_careful_scoring_passes(self):
        with scoring('unsure'):
            found = accuracy.compare(self.baseline, corpus.report())
        self.assertEqual((found['worse'], found['after']), (False, 0))

    def test_only_reserved_names_and_addresses(self):
        """No customer's names in a public repository."""
        nets = [ipaddress.ip_network(net) for net in ('192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24')]
        cases = [case for rows in corpus.CASES.values() for case in rows]
        hosts = {word for name, dns, _ in cases for word in [name, *(dns or '').split()]}
        hosts |= {row['host'] for row in self.baseline['assets']}
        for name in hosts:
            with self.subTest(name):
                if re.fullmatch(r'[\d.]+', name):
                    self.assertTrue(any(ipaddress.ip_address(name) in net for net in nets))
                else:
                    self.assertRegex(name, r'(^|\.)example\.com$|\.test$')
        self.assertEqual((self.baseline['tenant'], self.baseline['target']), ('synthetic', 'corpus'))


if __name__ == '__main__':
    unittest.main()
