"""Shared work uses saved evidence. Delivery is exercised with a fake Slack endpoint."""
import datetime as dt
import unittest
from unittest import mock

import support
from easm import coverage, operations, watches
from easm.recon import KitError, intel

if support.ADMIN:
    from easm import db
    from test_api import REAL, ApiCase
else:
    ApiCase = unittest.TestCase

NOW = dt.datetime(2026, 6, 14, tzinfo=dt.timezone.utc)
DAYS = {'critical': 7, 'high': 30}


def issue(**values):
    return {'id': 'one', 'host': 'app.example.test', 'playbook': {'title': 'Update'}, 'status': 'open',
            'score': {'value': 80}, 'returned': 0, 'owner': 'Web', 'first_seen': '2026-06-01T00:00:00Z', **values}


class SavedResults(unittest.TestCase):
    def test_only_proven_fixes_count(self):
        campaigns = {'a': {'issues': ['one'], 'due': '2026-06-01', 'name': 'June'}}

        def progress(*items):
            return operations.progress(campaigns, items, '2026-06-02')[0]

        self.assertEqual(progress()['missing'], 1)
        self.assertTrue(progress(issue(status='fixed', manual=True))['overdue'])
        self.assertTrue(progress(issue(status='accepted'))['overdue'])
        self.assertFalse(progress(issue(status='fixed'))['overdue'])
        back = progress(issue(returned=1))
        self.assertEqual((back['returned'], back['fixed']), (1, 0))

    def test_inventory_formats_and_conflicts(self):
        host = 'one.example.test'
        self.assertEqual(coverage.read_inventory(host), coverage.read_inventory('host\n' + host))
        self.assertEqual(coverage.read_inventory('{"host":"one.example.test","answer":"no"}')[host]['answer'], 'no')
        csv = 'host,source,answer\nOne.Example.Test.,dns,yes\none.example.test,cloud,yes'
        self.assertEqual(coverage.read_inventory(csv)[host]['sources'], ['dns', 'cloud'])
        for bad in ('', 'https://a.test/', '"host', 'host,host\na.test,b.test', csv + '\na.test',
                    csv + '\none.example.test,other,no'):
            with self.assertRaises(KitError):
                coverage.read_inventory(bad)

    def setUp(self):
        self.shown = {'demo': False, 'issues': [issue()], 'assets': [], 'scans': [], 'health': {}}
        self.record = {'rules': {}}

    def watch(self, kind, value='', frequency='instant'):
        self.record['rules'][kind] = {'kind': kind, 'value': value, 'channel': 'app', 'frequency': frequency}

    def check(self, days=0, lists=intel.EMPTY, limits=DAYS):
        watches.evaluate(self.record, self.shown, NOW + dt.timedelta(days=days), lists, limits)
        return [e['watch'] for e in self.record.get('inbox', [])]

    def test_new_incidents_and_weekly_summary(self):
        self.watch('critical')
        self.watch('returned')
        self.watch('owner', 'web', 'weekly')
        self.assertEqual(self.check(), ['critical'])
        self.assertEqual(self.check(5), ['critical'])
        self.shown['issues'] = [issue(returned=1)]
        self.assertEqual(self.check(7), ['owner', 'returned', 'critical', 'critical'])
        self.assertEqual(len(self.check(8)), 4)
        self.assertEqual(self.check(14).count('owner'), 2)
        self.shown['issues'] = []
        self.assertEqual(len(self.check(21)), 5)

    def test_deadline_starts_again_after_a_fix_and_acceptance_expires(self):
        self.watch('late')
        self.watch('acceptance')
        self.assertEqual(self.check(limits={'critical': 14}), [])
        self.assertEqual(self.check(), ['late'])
        self.shown['issues'] = [issue(returned=1, opened_at=NOW.isoformat())]
        self.assertEqual(self.check(1), ['late'])
        self.shown['issues'] = [issue(status='accepted', accepted_until='2026-06-23')]
        self.assertEqual(self.check(1), ['late'])
        self.assertEqual(self.check(2), ['acceptance', 'late'])

    def test_tag_baseline_then_change_and_removal(self):
        self.watch('tag', 'production', 'daily')
        asset = {'host': 'one.test', 'mine': {'tags': ['Production']}, 'sites': [], 'ports': [], 'ips': [],
                 'tech': [], 'open_issues': 0, 'top_score': 0}
        self.shown['assets'].append(asset)
        self.assertEqual(self.check(), [])
        self.assertEqual(self.check(1), [])
        asset['open_issues'] = 1
        self.assertEqual(self.check(1), [])
        self.assertEqual(self.check(2), ['tag'])
        asset['mine']['tags'] = []
        self.assertEqual(self.check(3), ['tag', 'tag'])
        self.assertIn('no longer', self.record['inbox'][0]['lines'][0])

    def test_product_list_unavailable_preserves_seen_matches(self):
        self.watch('product', 'Example')
        lists = mock.Mock(empty=False)
        lists.products.return_value = [{'cve': 'CVE-2026-12345', 'vendor': 'Test', 'product': 'Example'}]
        self.assertEqual(self.check(lists=lists), ['product'])
        self.check()
        self.assertEqual(self.check(lists=lists), ['product'])


@support.needs_postgres
class OperationsApi(ApiCase):
    def test_time_machine_bookmarks(self):
        frame = self.get(self.real + '/timeline')
        day = frame['dates'][0]
        self.assertEqual(self.get(self.real + '/timeline', params={'day': day})['day'], day)
        path = self.real + '/preferences'
        self.post(path, {'bookmark': day, 'name': 'Launch'})
        self.assertEqual(self.get(self.real + '/state')['preferences']['bookmarks'], {day: 'Launch'})
        self.assertFalse(self.post(path, {'bookmark': day})['bookmarks'])
        self.assertEqual(len(self.get(self.real + '/durability')['periods']), 3)

    def test_review_uses_one_current_verdict_per_host(self):
        path = self.real + '/assets'
        host = 'undecided.example.test'
        self.post(path, {'hosts': [host.upper(), host], 'tags': ['Web']})
        self.addCleanup(self.post, path, {'hosts': [host], 'forget': True})

        def pending():
            return [a['host'] for a in self.get(self.real + '/state')['assets'] if a['mine']['review']]

        self.assertEqual(pending().count(host), 1)
        viewer = self.person(self.tenant, 'viewer')
        self.assertEqual(viewer.post(path, json={'hosts': [host], 'mine': 'yes'}).status_code, 403)
        analyst = self.person(self.tenant, 'analyst')
        for answer in ('yes', 'no'):
            self.assertEqual(pending().count(host), 1)
            decision = self.ok(analyst.post(path, json={'hosts': [host], 'mine': answer}))[host]
            self.assertFalse(decision['review'])
            self.assertNotIn(host, pending())
            self.post(path, {'hosts': [host], 'mine': ''})
        self.assertEqual(pending().count(host), 1)

    def test_campaign_edit_requires_latest_version(self):
        path = self.real + '/campaigns'
        body = {'name': 'Spring', 'owner': 'Web', 'due': '2099-06-01', 'issues': [self.ids['issue']],
                'milestones': [{'name': 'Review', 'due': '2099-05-01'}]}
        self.refused(path, {**body, 'issues': ['wrong']})
        self.refused(path, {**body, 'due': '2099-04-01'})
        campaign, = self.post(path, body)
        edit = {'id': campaign['id'], 'version': campaign['version'], 'action': 'milestone', 'index': 0, 'done': True}
        self.post(path, edit)
        self.refused(path, edit, 'changed')
        saved, = self.get(self.real + '/state')['campaigns']
        self.assertTrue(saved['milestones'][0]['done'])
        self.assertEqual(self.post(path, {'action': 'remove', 'id': saved['id'], 'version': saved['version']}), [])

    def test_reference_survives_bad_replacement_and_can_be_cleared(self):
        path = self.real + '/coverage'
        self.post(path, {'text': 'one.example.test\n' * 5000})
        self.post(path, {'text': 'host,source\nnew.example.test,CMDB'})
        self.refused(path, {'text': '*.example.test'})
        report = self.get(path)
        self.assertEqual(report['counts']['known'], 1)
        self.assertEqual(report['not_allowed'][0]['sources'], ['CMDB'])
        self.assertEqual(len(self.get(path, params={'run': report['runs'][0]['run']})['runs']), 1)
        answer = {'hosts': ['new.example.test'], 'mine': 'no'}
        self.post(self.real + '/assets', answer)
        self.addCleanup(self.post, self.real + '/assets', {'hosts': answer['hosts'], 'forget': True})
        self.assertNotIn('new.example.test', str(self.get(path)))
        self.post(self.real + '/assets', {**answer, 'mine': ''})
        self.assertEqual(self.get(path)['counts']['known'], 1)
        self.post(path, {'clear': True})
        self.assertFalse(self.get(path)['reference'])

    def test_deadlines_shared_with_executive(self):
        path = self.base + '/deadlines'
        self.refused(path, {'critical': 5, 'high': 2})
        limits = {'critical': 2, 'high': 12}
        self.post(path, limits)
        self.addCleanup(self.post, path, DAYS)
        for view in (self.real + '/state', self.base + '/executive'):
            self.assertEqual(self.get(view)['deadlines'], limits)

    def test_worker_claims_retries_and_deduplicates(self):
        path = self.real + '/watches'
        analyst = self.person(self.tenant, 'analyst')
        body = {'kind': 'coverage', 'channel': 'slack'}
        self.assertEqual(analyst.post(path, json=body).status_code, 400)
        send = mock.Mock(side_effect=KitError('temporarily unavailable'))
        with db.pool(self.dsn['worker']) as pool, mock.patch.object(watches.integrations, 'load',
                                                                   return_value={'webhook_url': 'fake'}):
            answer = self.post(path, body)
            self.refused(path, body)
            remove = {'remove': answer['rules'][0]['id']}
            self.assertEqual(analyst.post(path, json=remove).status_code, 400)

            def tick():
                self.admin.execute("UPDATE easm.target_records SET updated_at=now()-interval '6 minutes' "
                                   "WHERE kind='watches' AND tenant=%s AND target=%s", (self.tenant, REAL))
                with db.scope(pool) as conn:
                    self.assertIn((self.tenant, REAL), conn.execute('SELECT * FROM due_watches()').fetchall())
                watches.process(pool, self.app.state.store, self.tenant, REAL, send)

            with mock.patch.object(watches.state, 'fresh', return_value={'demo': False, 'scans': [], 'health': {}}):
                with self.assertRaises(KitError):
                    tick()
                send.side_effect = None
                watches.process(pool, self.app.state.store, self.tenant, REAL, send)
                self.assertEqual(send.call_count, 1)
                tick()
                tick()
            self.assertEqual(send.call_count, 2)
            tick()  # actual saved evidence under the worker role may show different gaps
            after_change = send.call_count
            tick()
            self.assertEqual(send.call_count, after_change)
            inbox = self.get(self.real + '/state')['watches']['inbox']
            self.assertEqual(inbox[0]['delivery'], 'sent')
            self.post(self.real + '/preferences', {'read_through': inbox[0]['id']})
            self.assertNotIn('read_through', self.ok(analyst.get(self.real + '/state'))['preferences'])
            self.assertFalse(self.post(path, remove)['rules'])
