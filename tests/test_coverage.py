"""scripts/coverage.py: a list of hosts that a person knows, against what a scan found."""
import contextlib
import importlib.util
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support
from easm import db, state, targets
from easm.recon import KitError

import test_state
from test_recon_view import host, scan, site, workspace

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'coverage.py'
_spec = importlib.util.spec_from_file_location('easm_coverage_script', SCRIPT)
coverage = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(coverage)

KIT = {'modules': ['certificate'], 'findings': [], 'failed': {}}


def known(*yes, no=()):
    return {**{name: {'answer': 'yes', 'sources': ['zone']} for name in yes},
            **{name: {'answer': 'no', 'sources': ['review']} for name in no}}


def names(rows):
    return [row['host'] for row in rows]


class Labels(unittest.TestCase):
    def read(self, *rows):
        return coverage.labels(row if isinstance(row, str) else json.dumps(row) for row in rows)

    def test_one_host_per_line(self):
        found = self.read({'host': 'WWW.Corp.test.', 'answer': 'yes', 'source': 'zone'}, '', '  ',
                          {'host': '2001:DB8::0001', 'answer': 'no', 'source': 'cloud', 'note': 'more is fine'})
        self.assertEqual(found, {'www.corp.test': {'answer': 'yes', 'sources': ['zone']},
                                 '2001:db8::1': {'answer': 'no', 'sources': ['cloud']}})

    def test_two_sources_may_agree_but_not_disagree(self):
        row = {'host': 'a.corp.test', 'answer': 'yes', 'source': 'zone'}
        self.assertEqual(self.read(row, {**row, 'source': 'cloud'}, row)['a.corp.test']['sources'], ['zone', 'cloud'])
        with self.assertRaisesRegex(KitError, 'line 2: a.corp.test .*yes.*no'):
            self.read(row, {**row, 'answer': 'no'})

    def test_a_byte_order_mark_is_no_problem(self):
        self.assertEqual(list(self.read('\ufeff{"host": "a.corp.test", "answer": "yes", "source": ""}')), ['a.corp.test'])

    def test_what_is_not_an_answer_is_refused_with_its_line(self):
        good = {'host': 'a.corp.test', 'answer': 'yes', 'source': 'zone'}
        for bad in ('{', '[]', '"a.corp.test"', {'answer': 'yes'}, {**good, 'answer': ''}, {**good, 'answer': 'maybe'},
                    {**good, 'answer': True}, {**good, 'host': '*.corp.test'}, {**good, 'host': 'https://a.corp.test/'},
                    {**good, 'host': 5}, {**good, 'host': '192.0.2.0/24'}, {**good, 'source': 7}):
            with self.subTest(bad), self.assertRaisesRegex(KitError, 'line 2'):
                self.read(good, bad)

    def test_an_empty_list_proves_nothing(self):
        with self.assertRaisesRegex(KitError, 'no host'):
            self.read('', ' ')


class Compare(unittest.TestCase):
    def test_every_host_is_counted_once(self):
        ws = workspace(scan('20260101-000000', host('www.corp.test', 'corp.test'), host('cdn.corp.test', 'corp.test'),
                            host('new.corp.test', 'corp.test'), extra=KIT))
        report = coverage.compare(ws, known('corp.test', 'www.corp.test', 'mail.corp.test', 'www.other.test',
                                            no=('cdn.corp.test', 'old.corp.test')))
        self.assertEqual(names(report['found']), ['www.corp.test'])
        self.assertEqual(names(report['given']), ['corp.test'])  # the scan was told, so finding it is no merit
        self.assertEqual(names(report['missed']), ['mail.corp.test'])
        self.assertEqual(names(report['not_allowed']), ['www.other.test'])
        self.assertEqual(names(report['not_theirs']), ['cdn.corp.test'])
        self.assertEqual(names(report['review']), ['new.corp.test'])
        self.assertEqual(report['counts'], {'known': 4, 'found': 1, 'given': 1, 'missed': 1, 'not_allowed': 1,
                                            'known_not_theirs': 2, 'not_theirs': 1, 'review': 1})
        self.assertEqual(report['missed'][0]['sources'], ['zone'])
        json.dumps(report)

    def test_blind_spots_stand_beside_the_misses(self):
        extra = {**KIT, 'failed': {'crt': 'certificate logs did not answer'}}
        report = coverage.compare(workspace(scan('20260101-000000', extra=extra)), known('mail.corp.test'))
        run, = report['runs']
        self.assertEqual(run['health']['failed'], {'crt': 'certificate logs did not answer'})
        text = coverage.text(report)
        self.assertIn('Subdomains from certificate logs may be missing', text)
        self.assertIn('crt: certificate logs did not answer', text)
        clean = coverage.compare(workspace(scan('20260101-000000', extra=KIT)), known('mail.corp.test'))
        self.assertIn('No module reported a failure', coverage.text(clean))

    def test_the_newest_scan_of_each_profile_counts(self):
        ws = workspace(scan('20260101-000000', host('gone.corp.test', 'corp.test'), profile='passive', extra=KIT),
                       scan('20260102-000000', host('a.corp.test', 'corp.test'), profile='passive', extra=KIT),
                       scan('20260103-000000', host('b.corp.test', 'corp.test'), extra=KIT))
        list_ = known('a.corp.test', 'b.corp.test', 'gone.corp.test')
        report = coverage.compare(ws, list_)
        self.assertEqual([run['run'] for run in report['runs']],
                         ['corp.standard.20260103-000000', 'corp.passive.20260102-000000'])
        self.assertEqual((names(report['found']), names(report['missed'])),
                         (['a.corp.test', 'b.corp.test'], ['gone.corp.test']))
        one = coverage.compare(ws, list_, 'corp.passive.20260101-000000')
        self.assertEqual((names(one['found']), len(one['runs'])), (['gone.corp.test'], 1))

    def test_a_host_that_only_a_person_named_is_not_found(self):
        marks = {'assets': {'vpn.corp.test': {'mine': 'yes', 'tags': [], 'at': '2026-01-01'}}}
        never = coverage.compare(workspace(scan('20260101-000000', extra=KIT), records=marks), known('vpn.corp.test'))
        self.assertEqual(names(never['missed']), ['vpn.corp.test'])
        self.assertEqual(never['counts']['review'], 1)  # corp.test itself
        seeded = scan('20260101-000000', host('vpn.corp.test', module='SEED'), extra=KIT)
        self.assertEqual(names(coverage.compare(workspace(seeded, records=marks), known('vpn.corp.test'))['given']),
                         ['vpn.corp.test'])

    def test_an_address_is_found_through_a_name(self):
        ws = workspace(scan('20260101-000000', host('www.corp.test', 'corp.test'), site('www.corp.test'), extra=KIT),
                       body={**test_state.PERMISSION, 'targets': ['corp.test', '192.0.2.0/28']})
        report = coverage.compare(ws, known('192.0.2.1', '192.0.2.9'))
        self.assertEqual(report['found'], [{'host': '192.0.2.1', 'sources': ['zone'],
                                            'address_of': ['corp.test', 'www.corp.test']}])
        self.assertEqual(names(report['missed']), ['192.0.2.9'])
        shared = coverage.compare(ws, known('www.corp.test', no=('192.0.2.1',)))
        self.assertEqual(shared['not_theirs'], [])  # a shared address in front of a name of theirs is no mistake

    def test_a_host_that_is_off_limits_was_not_missed(self):
        ws = workspace(scan('20260101-000000', extra=KIT), body={**test_state.PERMISSION, 'blacklist': ['hr.corp.test']})
        report = coverage.compare(ws, known('hr.corp.test'))
        self.assertEqual((names(report['not_allowed']), report['missed']), (['hr.corp.test'], []))

    def test_a_scan_that_cannot_be_judged(self):
        with self.assertRaisesRegex(KitError, 'no finished scan'):
            coverage.compare(workspace(), known('a.corp.test'))
        cut = scan('20260102-000000', status='ABORTED', extra=KIT)
        with self.assertRaisesRegex(KitError, 'did not finish'):
            coverage.compare(workspace(cut), known('a.corp.test'), cut.snapshot.name)
        with self.assertRaisesRegex(LookupError, 'no scan'):
            coverage.compare(workspace(cut), known('a.corp.test'), 'corp.standard.20250101-000000')
        report = coverage.compare(workspace(scan('20260101-000000', extra=KIT), cut), known('a.corp.test'))
        self.assertEqual(report['left_out'], [cut.snapshot.name])
        self.assertIn(cut.snapshot.name, coverage.text(report))

    def test_lines_to_review_are_no_answers_yet(self):
        report = coverage.compare(workspace(scan('20260101-000000', extra=KIT)), known('a.corp.test'))
        lines = coverage.review(report).splitlines()
        self.assertEqual([json.loads(line) for line in lines],
                         [{'host': 'corp.test', 'answer': '', 'source': 'review of corp.standard.20260101-000000'}])
        with self.assertRaisesRegex(KitError, 'line 1'):
            coverage.labels(lines)
        self.assertEqual(list(coverage.labels([lines[0].replace('"answer": ""', '"answer": "yes"')])), ['corp.test'])


class Stored(test_state.Case):
    """Through the evidence store, the pipeline and tenant isolation, as the command line does it."""

    def setUp(self):
        super().setUp()
        self.scan(test_state.FIRST, host('www.corp.test', 'corp.test'))
        self.scan(test_state.SECOND, host('new.corp.test', 'corp.test'))
        self.list = self.root / 'known.jsonl'
        self.list.write_text(''.join(json.dumps({'host': name, 'answer': 'yes', 'source': 'zone'}) + '\n'
                                     for name in ('www.corp.test', 'mail.corp.test')))

    def run_it(self, *args, tenant=None, dsn='app', stdin=''):
        out, err = io.StringIO(), io.StringIO()
        values = {'DATABASE_URL': support.database()[dsn], 'TENANT': tenant or self.t}
        with (mock.patch.dict(os.environ, values), mock.patch('sys.stdin', io.StringIO(stdin)),
              contextlib.redirect_stdout(out), contextlib.redirect_stderr(err)):
            code = coverage.main(['--target', 'corp', *args])
        return code, out.getvalue(), err.getvalue()

    def test_the_target_now_and_one_run(self):
        code, out, _ = self.run_it('--json', str(self.list))
        now = json.loads(out)
        self.assertEqual((code, names(now['found']), now['counts']['missed']), (0, [], 2))
        code, out, _ = self.run_it('--json', '--run', test_state.FIRST, '-', stdin=self.list.read_text())
        self.assertEqual((names(json.loads(out)['found']), names(json.loads(out)['missed'])),
                         (['www.corp.test'], ['mail.corp.test']))
        code, out, _ = self.run_it(str(self.list))
        self.assertRegex(out, r'Missed +2\b')

    def test_it_changes_nothing(self):
        tables = [row[0] for row in self.admin.execute(
            "SELECT tablename FROM pg_tables WHERE schemaname='easm' ORDER BY 1").fetchall()]
        def everything():
            return {name: self.admin.execute(f'SELECT count(*), md5(coalesce(string_agg(x::text, chr(10) ORDER BY '
                                             f'x::text), \'\')) FROM {name} x').fetchone() for name in tables}
        before = everything()
        self.assertEqual(self.run_it(str(self.list))[0], 0)
        self.assertEqual(everything(), before)
        with coverage.connect(support.database()['app'], self.t) as conn:
            with self.assertRaisesRegex(Exception, 'read-only'):
                targets.create(conn, self.t, 'more', '', 'owned', *test_state.ME)

    def test_another_tenant_sees_nothing(self):
        other, _ = self.tenant()  # with a target of the same name
        code, out, err = self.run_it(str(self.list), tenant=other)
        self.assertEqual((code, out), (1, ''))
        self.assertIn('no finished scan', err)
        code, out, err = self.run_it('--run', test_state.FIRST, str(self.list), tenant=other)
        self.assertEqual((code, out), (1, ''))
        self.assertIn('no scan', err)
        self.assertNotIn('www', err)

    def test_the_owner_of_the_database_is_refused(self):
        code, out, err = self.run_it(str(self.list), dsn='admin')
        self.assertEqual((code, out), (1, ''))
        self.assertIn('can bypass tenant isolation', err)

    def test_a_run_that_waits_for_an_admin_is_named(self):
        self.scan(test_state.THIRD, host('late.corp.test', 'corp.test'), refresh=False)
        code, _, err = self.run_it('--run', test_state.THIRD, str(self.list))
        self.assertEqual(code, 1)
        self.assertIn('Settings', err)

    def test_problems_are_one_line(self):
        for args, part in ((['/nowhere.jsonl'], 'nowhere'), (['--target', 'nope', str(self.list)], 'nope')):
            code, out, err = self.run_it(*args)
            self.assertEqual((code, out, err.count('\n')), (1, '', 1), err)
            self.assertIn(part, err)


if __name__ == '__main__':
    unittest.main()
