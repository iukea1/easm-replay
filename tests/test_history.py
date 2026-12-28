"""Reconstruct evidence without using today's answers as yesterday's decisions."""
import datetime as dt
import unittest
from types import SimpleNamespace

from easm import history
from easm.recon import assets, intel, model, register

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

    def replayed(self, *details):
        """{host: tags} after these markings, by the audit log."""
        return {host: row.get('tags', []) for host, row in self.record(*details).items()}

    def record(self, *details):
        ownership = history.ownership_history([(f'2026-01-{day:02}', 'assets_marked', detail)
                                               for day, detail in enumerate(details, 1)])
        next(ownership)
        return ownership.send('2026-02-01')['assets']

    def test_added_and_dropped_tags_are_those_of_the_record(self):
        other, record, details = 'shop.example.test', {}, []
        for hosts, change in (
                ([HOST], dict(tags=['Berlin', ' two\twords '])), ([HOST, other], dict(add=['PCI', 'berlin', ''])),
                ([other.upper()], dict(mine='yes')), ([HOST], dict(add=['Shop'], drop=['BERLIN '])),
                ([HOST, other], dict(add=['pci'], drop=['PCI'])), ([HOST], dict(drop=['never there'])),
                ([other], dict(tags=[])), ([HOST, other], dict(add=['Last']))):
            record = assets.mark(record, SimpleNamespace(kind='owned'), hosts, today=NOW, **change)
            details.append({'hosts': hosts, 'mine': None, 'tags': None, 'add': None, 'drop': None, 'forget': False, **change})
            self.assertEqual(self.replayed(*details), {host: row['tags'] for host, row in record.items()}, change)
        self.assertEqual(record[HOST]['tags'], ['two words', 'Shop', 'pci', 'Last'])

    def test_old_entries_know_only_whole_lists(self):
        marks = self.replayed(dict(hosts=[HOST], mine=None, tags=['Berlin'], forget=False),
                              dict(hosts=[HOST], mine='yes', tags=None, forget=False))
        self.assertEqual(marks, {HOST: ['Berlin']})
        self.assertEqual(self.replayed(dict(hosts=[HOST], tags=['Berlin'], mine=None, forget=False),
                                       dict(hosts=[HOST], tags=[], mine=None, forget=False)), {HOST: []})

    def test_hidden_labels_are_those_of_the_record(self):
        other, record, details = 'shop.example.test', {}, []
        for hosts, change in (
                ([HOST, 'x.test', other], dict(hide=['mail', 'api'])), (['x.test'], dict(show=['mail', 'api'])),
                (['x.test'], dict(show=['mail'])), ([HOST], dict(add=['Berlin'], hide=[])), ([other], dict(show=['api'])),
                ([HOST], dict(hide=['sign-in'], show=['mail'])), ([other], dict(show=['mail'])),
                ([HOST], dict(forget=True)), ([HOST], dict(mine='yes')), ([HOST], dict(forget=True))):
            if change.get('forget'):
                record = assets.forget(record, hosts)
            else:
                record = assets.mark(record, SimpleNamespace(kind='owned'), hosts, today=NOW, **change)
            details.append({'hosts': hosts, 'mine': None, 'tags': None, 'forget': False, **change})
            self.assertEqual({host: (row.get('hidden'), row.get('tags')) for host, row in self.record(*details).items()},
                             {host: (row.get('hidden'), row.get('tags')) for host, row in record.items()}, change)
        self.assertEqual(record.keys(), {HOST})
        self.assertEqual(record[HOST], {'hidden': ['api', 'sign-in']})
        self.assertEqual(self.record(dict(hosts=[HOST], hide=['a label of an old version']))[HOST]['hidden'],
                         ['a label of an old version'])

    def test_a_host_with_nothing_but_hidden_labels_is_no_asset(self):
        events = [('2026-01-01', 'assets_marked', dict(hosts=['x.test', 'y.test'], hide=['mail'])),
                  ('2026-01-01', 'assets_marked', dict(hosts=['y.test'], add=['Shop'])),
                  ('2026-01-01', 'assets_marked', dict(domain='x.test', ours=True))]
        old = history.frame(parts([check('01-02', 'gone')]), events, intel.EMPTY, '2026-01-01')
        self.assertEqual({row['host'] for row in old['assets']}, {HOST, 'y.test'})

    def test_a_replay_never_refuses_what_was_accepted(self):
        # Two changes at the same time can be in the log the other way round, so one can pass the limit for a moment.
        ten = [f't{n}' for n in range(assets.MAX_TAGS)]
        marks = self.replayed(dict(hosts=[HOST], tags=ten), dict(hosts=[HOST], add=['new']), dict(hosts=[HOST], drop=['t0']))
        self.assertEqual(marks, {HOST: [*ten[1:], 'new']})
