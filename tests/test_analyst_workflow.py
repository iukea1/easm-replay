"""The analyst queue, shared progress and side-by-side comparisons use only synthetic data."""
import datetime as dt
import shutil
import subprocess
import unittest
from pathlib import Path

import easm
import support
from easm.recon import KitError, intel, register, view
from test_recon_register import BLIND, GONE, KEY, THERE, decide, only, scan

if support.ADMIN:
    from test_api import ApiCase
else:
    ApiCase = unittest.TestCase


class Progress(unittest.TestCase):
    def test_a_fix_needs_proof_and_a_return_starts_fresh(self):
        change = decide(2, 'step', index=0, text='Review settings', done=True)
        run = scan(1, *THERE)
        issue = only(run, decisions=[change])
        self.assertEqual(issue['status'], 'open')
        self.assertEqual(issue['steps_done'], {'0': 'Review settings'})
        self.assertEqual(only(run, scan(3, *BLIND), decisions=[change])['steps_done'], issue['steps_done'])
        back = only(run, scan(3, *GONE), scan(4, *THERE), decisions=[change])
        self.assertNotIn('steps_done', back)
        self.assertEqual(back['returned'], 1)

    def test_complete_history_on_demand_only(self):
        decisions = [decide(2, 'note', text=str(n)) for n in range(130)]
        short = only(scan(1, *THERE), decisions=decisions)
        self.assertEqual(len(short['history']), register.MAX_HISTORY)
        result = register.fold('a', [scan(1, *THERE)], decisions, [], dt.date(2026, 1, 4), None, full_history=KEY)
        self.assertEqual(len(result['issues'][KEY]['history']), 131)

    def test_reconstructed_priority_and_evidence_references(self):
        scans = [scan(1, *THERE), scan(2, *GONE), scan(3, *THERE)]
        result = register.fold('a', scans, [], [], dt.date(2026, 1, 4), None,
                               full_history=KEY, current_intel=intel.EMPTY)
        events = result['issues'][KEY]['history']
        self.assertEqual(events[1]['scan'], scans[1].snapshot.name)
        self.assertEqual(events[-1]['event'], 'priority')
        self.assertIn('Came back after fix', events[-1]['detail'])

    def test_changed_addresses_do_not_count_as_a_new_asset(self):
        first, last = scan(1, *THERE), scan(3, *THERE)
        for run, ip in [(first, '192.0.2.1'), (last, '192.0.2.2')]:
            run.snapshot.hosts['web.a.test']['ips'] = [ip]
        pair = view.compare_runs('t', 'a', [first, last], '', '', None)
        row, = pair['rows']
        self.assertEqual((row['side'], row['before'], row['after']), ('changed', '192.0.2.1', '192.0.2.2'))

    def test_proof_depends_on_the_selected_scans(self):
        first, middle = scan(1, *THERE), scan(2, *GONE)
        for last, side in [(scan(3, *GONE), 'fixed'), (scan(3, *GONE, complete=False), 'gone'),
                           (scan(3, *BLIND), 'gone'), (scan(3, *GONE, failed={'git': 'failed'}), 'gone'),
                           (scan(3, *GONE, skipped={'git': 'skipped'}), 'gone')]:
            pair = view.compare_runs('t', 'a', [first, middle, last], first.snapshot.name, last.snapshot.name, None)
            row, = [row for row in pair['rows'] if row['kind'] == 'findings']
            self.assertEqual(row['side'], side)
            self.assertEqual('why' in row, side == 'gone')

    def test_only_two_finished_regular_scans_of_the_same_profile(self):
        first = scan(1, *THERE)
        for second in [first, scan(2, profile='passive'), scan(2, target='b'), scan(2, status='FAILED'),
                       scan(2, profile='verify-git')]:
            with self.assertRaises(KitError):
                view.compare_runs('t', 'a', [first, second], first.snapshot.name, second.snapshot.name, None)

    @unittest.skipUnless(shutil.which('node'), 'needs node')
    def test_queue_filters_groups_and_deep_links(self):
        path = (Path(easm.__path__[0]) / 'ui' / 'queue.js').as_uri()
        script = """
import assert from 'node:assert/strict';
const {defaults, queue, pageOf, timing} = await import(process.argv[2]);
const state = {generated: '2026-03-01T00:00:00Z', assets: [{host: 'a.test', mine: {tags: ['shop']}}],
  issues: Array.from({length: 222}, (_, n) => ({id: String(n), status: 'open', severity: 'HIGH', host: 'a.test',
    cves: [], paths: [], first_seen: '2026-01-01T00:00:00Z', score: {value: 85}, owner: n % 2 ? 'A' : '',
    playbook: {title: 'Update', steps: [String(n % 2)]}}))};
const q = (fields) => queue(state, {...defaults(), ...fields});
assert.equal(pageOf(q({}).list, 0, '221').rows.at(-1).id, '221');
assert.equal(pageOf(q({}).list, 9, null).index, 4);
assert.equal(q({owner:'+A', tag:'shop', due:'late', severity:'HIGH', age:'30', query:'a.test'}).list.length, 111);
assert.equal(q({owner:'-', tag:'other'}).list.length, 0);
assert.equal(q({group:'fix'}).list[1].id, '2');
assert.equal(q({group:'fix'}).groups.size, 2);
state.issues[0].opened_at = '2026-02-28T00:00:00Z';
assert.equal(q({due:'soon'}).list.length, 1);
state.deadlines = {critical: 90, high: 180};
assert.equal(q({due:'late'}).list.length, 0);
assert.equal(timing(state.issues[0], Date.parse(state.generated)).age, 1);
"""
        done = subprocess.run(['node', '--input-type=module', '-', path],
                              input=script, text=True, capture_output=True)
        self.assertEqual(done.returncode, 0, done.stderr)


@support.needs_postgres
class AnalystApi(ApiCase):
    def test_progress_is_shared_but_never_applies_to_another_instruction(self):
        member = self.person(self.tenant, 'analyst')
        viewer = self.person(self.tenant, 'viewer')
        issue = next(i for i in self.get(self.real + '/state')['issues'] if i['id'] == self.ids['issue'])
        path = self.real + '/issues/' + issue['id']
        steps = issue['playbook']['steps']
        body = {'action': 'step', 'text': steps[0], 'index': 0, 'done': True}
        self.refused(path, {**body, 'text': 'Not a real instruction'})
        self.refused(path, {**body, 'index': -1})
        self.assertRefused(viewer.post(path, json=body), 403, 'forbidden')
        self.ok(member.post(path, json=body))
        other = self.ok(viewer.get(self.real + '/state'))
        saved = next(i for i in other['issues'] if i['id'] == issue['id'])
        self.assertEqual(saved['steps_done'], {'0': steps[0]})
        event = self.get(path + '/history')['events'][-1]
        self.assertEqual((event['event'], event['actor']), ('step', member.email))
        self.assertEqual(self.post(path, {**body, 'done': False})['steps_done'], {})

    def test_bulk_validation_is_atomic(self):
        path = self.real + '/triage'
        issues = [i for i in self.get(self.real + '/state')['issues'] if i['status'] == 'open'][:2]
        keys = [i['id'] for i in issues]
        body = {'action': 'assign', 'issues': keys, 'owner': 'Both teams'}
        audit = self.get(self.base + '/audit?limit=1')
        self.refused(path, {**body, 'issues': [keys[0], 'missing']})
        self.refused(path, {**body, 'issues': keys * 2})
        self.refused(path, {**body, 'action': 'close'})
        self.assertEqual(self.get(self.base + '/audit?limit=1'), audit)
        self.assertEqual(self.post(path, body), {'updated': 2})
        self.assertEqual([i['owner'] for i in self.get(self.real + '/state')['issues'] if i['id'] in keys],
                         ['Both teams'] * 2)
        self.post(path, {'action': 'accept', 'issues': keys, 'reason': 'Scheduled work', 'until': '2099-01-01'})
        self.refused(path, body)

    def test_personal_views_and_baseline_are_private_but_reviews_are_shared(self):
        other = self.person(self.tenant, 'viewer')
        pair = self.get(self.real + '/compare')
        prefs = self.real + '/preferences'
        self.post(prefs, {'name': 'Mine', 'filters': {'owner': '+Web', 'due': 'late'}})
        self.post(prefs, {'baseline': pair['before']})
        self.refused(prefs, {'baseline': 'missing'})
        self.assertEqual(self.ok(other.get(self.real + '/state'))['preferences'], {})
        self.assertEqual(self.get(self.real + '/state')['preferences']['baseline'], pair['before'])
        self.assertEqual(self.post(prefs, {'name': 'Mine'})['views'], {})
        review = {k: pair[k] for k in ('before', 'after')}
        review.update(status='expected', key=pair['rows'][0]['key'])
        self.refused(self.real + '/reviews', {**review, 'key': 'not a change'})
        self.post(self.real + '/reviews', review)
        read = self.ok(other.get(self.real + '/compare'))
        self.assertEqual(read['rows'][0]['review']['status'], 'expected')
        self.post(self.real + '/reviews', {**review, 'status': ''})
        self.assertIsNone(self.get(self.real + '/compare')['rows'][0]['review'])
