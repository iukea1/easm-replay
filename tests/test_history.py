"""Reconstruct evidence without using today's answers as yesterday's decisions."""
import datetime as dt
import unittest

from easm import history
from easm.recon import intel, model, register

HOST = 'portal.example.test'
FIND = model.finding('Example', module='sample', host=HOST, severity='HIGH')
NOW = dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc)


def scan(day, present=True):
    snap = model.Snapshot(day, 'test', 'standard', day + '-000000', finished=True, modules=['sample'],
                          hosts={HOST: {}}, findings=[FIND] if present else [])
    return register.Run(snap, {'skipped': [], 'failed': {}}, True)


def check(day, result):
    return dict(at=f'2026-{day}T00:00:00Z', issue_id=FIND['id'], scan=day, detail='', result=result)


def decision(day, action, **fields):
    return dict(id=1, at=f'2026-{day}T00:00:00Z', issue_id=FIND['id'], actor='Sam', action=action, fields=fields)


def parts(checks=(), decisions=(), more=()):
    return ('test', NOW, {'owners': {HOST: 'New'}}, [scan('20260101'), *more], list(decisions), list(checks), [])


class History(unittest.TestCase):
    def test_ownership_and_status_do_not_leak_backwards(self):
        events = [('2026-01-01', 'owner_changed', dict(what=HOST, owner='Old')),
                  ('2026-01-03', 'assets_marked', dict(hosts=[HOST], mine='yes'))]
        data = parts([check('01-02', 'gone')], [decision('01-03', 'assign', owner='Ops')])
        old = history.frame(data, events, intel.EMPTY, '2026-01-01')
        self.assertEqual(old['assets'][0]['owner'], ['Old', 'New'])
        self.assertEqual(old['assets'][0]['mine'][0], '')
        self.assertEqual(old['issues'][0]['owner'], ['Old', 'Ops'])
        self.assertEqual(old['issues'][0]['status'], 'open')
        self.assertEqual(history.frame(data, events, intel.EMPTY, '2026-01-02')['issues'][0]['status'], 'fixed')

    def test_denial_applies_to_past_reports_and_fix_counts(self):
        data = parts([check('01-02', 'gone')])
        data[2]['assets'] = {HOST: {'mine': 'no'}}
        events = [('2026-01-01', 'assets_marked', dict(hosts=[HOST], mine='yes'))]
        old = history.frame(data, events, intel.EMPTY, '2026-01-01')
        self.assertEqual((old['assets'], old['issues']), ([], []))
        self.assertEqual(history.durability(data, events)['rows'], [])

    def test_manual_closure_and_inconclusive_checks_are_never_proof(self):
        close = decision('01-02', 'close', reason='done')
        inconclusive = check('05-01', 'inconclusive')
        self.assertFalse(history.durability(parts([inconclusive], [close]))['rows'])
        report = history.durability(parts([inconclusive], [close], [scan('20260103', False)]))
        self.assertEqual([p['unknown'] for p in report['periods']], [1, 1, 1])

    def test_multiple_cycles_and_exact_boundaries(self):
        data = parts([check('02-01', 'gone'), check('03-01', 'still-there'), check('05-30', 'gone')],
                     [decision('01-01', 'assign', owner='Web')], [scan('20260102', False)])
        report = history.durability(data)
        self.assertEqual(report['average'], 58)
        self.assertEqual(report['rows'][0]['teams'], ['Web'])
        self.assertEqual([p['held'] for p in report['periods']], [1, 0, 0])
        self.assertEqual([p['failed'] for p in report['periods']], [0, 1, 1])
        self.assertEqual([p['pending'] for p in report['periods']], [1, 1, 1])

    def test_partial_scan_and_late_return_do_not_prove_a_clean_month(self):
        partial = scan('20260204', False)
        partial.complete = False
        data = parts([check('01-02', 'gone')], more=[partial, scan('20260205')])
        self.assertEqual(history.durability(data)['periods'][0]['unknown'], 1)

    def test_catalog_dates_and_cross_team_recurrence(self):
        data = parts([check('01-02', 'gone'), check('01-03', 'still-there'), check('01-05', 'gone'),
                      check('05-01', 'gone')])
        data[3][0].snapshot.findings = [{**FIND, 'cves': ['CVE-2026-1234']}]
        lists = intel.Intel({'exploited': {'CVE-2026-1234': {'added': '2026-01-04', 'ransomware': False}}})
        events = [('2026-01-01', 'owner_changed', dict(what=HOST, owner='Sales')),
                  ('2026-01-04', 'owner_changed', dict(what=HOST, owner='Web'))]
        old, new = history.frame(data, events, lists, '2026-01-01')['issues'][0]['priority']
        self.assertLess(old, new)
        pattern, = history.durability(data, events)['patterns']
        self.assertEqual(pattern['teams'], ['Sales', 'Web'])
        self.assertEqual((pattern['returns'], pattern['sustained']), (1, 1))
