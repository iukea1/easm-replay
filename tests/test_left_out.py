"""What a person said is not theirs: no scan goes there, no message is sent, and nothing about it looks fixed."""
import datetime as dt
import json
import time
import unittest
from unittest import mock

import support
from easm.recon import KitError, alerts, assets, scope, view
from test_recon_feeds import NOW, issue, register as record_of
from test_recon_register import GONE, PLACE, THERE, dns, events, finding, only, scan

TODAY = dt.datetime(2029, 1, 1, tzinfo=dt.timezone.utc)


def allowed(*targets, **changes):
    about = {'name': 't', 'granted_by': 'Jo', 'expires': TODAY.date(), 'targets': list(targets) or ['acme.com']}
    return scope.Scope(**{**about, **changes})


def row(host, *ips):
    return {'host': host, 'ips': list(ips), 'ports': [], 'sites': [], 'last_seen': '2028-12-30T00:00:00Z'}


def judged(permission, rows=(), no=(), yes=()):
    """(what is left out by host, `mine` by host)"""
    marks = {h: {'mine': 'no', 'tags': []} for h in no} | {h: {'mine': 'yes', 'tags': []} for h in yes}
    found = assets.judge(permission, [row(*r) for r in rows], [], [], marks, TODAY)
    left = assets.leave_out(permission, found)
    return {e['host']: e for e in left}, {a['host']: a['mine'] for a in found}, assets.seeds(found)


class Exclusions(unittest.TestCase):
    def test_a_host_and_everything_below_it(self):
        left, mine, seeds = judged(allowed(), [('shop.acme.com', '192.0.2.1'), ('x.shop.acme.com', '192.0.2.2'),
                                               ('www.acme.com', '192.0.2.3')], no=['shop.acme.com'])
        self.assertEqual(left, {'shop.acme.com': {'host': 'shop.acme.com', 'keeps': [], 'held': ''}})
        self.assertEqual(seeds, ['www.acme.com'])  # or the gate would refuse the whole scan
        self.assertIn('not yours', mine['shop.acme.com']['left_out'])
        self.assertIn('below shop.acme.com', mine['x.shop.acme.com']['left_out'])
        self.assertEqual((mine['www.acme.com']['left_out'], mine['x.shop.acme.com']['seed']), ('', False))

    def test_the_nearest_answer_counts(self):
        names = {'no': ['shop.acme.com', 'old.api.shop.acme.com'], 'yes': ['api.shop.acme.com', 'v1.api.shop.acme.com']}
        left, mine, seeds = judged(allowed(), **names)
        self.assertEqual(left['shop.acme.com']['keeps'], ['api.shop.acme.com'])
        self.assertEqual(left['old.api.shop.acme.com']['keeps'], [])
        self.assertEqual(seeds, ['api.shop.acme.com', 'v1.api.shop.acme.com'])
        by = assets.LeftOut(left.values()).by
        for host, found in (('shop.acme.com', 'shop.acme.com'), ('a.b.shop.acme.com', 'shop.acme.com'),
                            ('api.shop.acme.com', ''), ('x.api.shop.acme.com', ''), ('acme.com', ''),
                            ('notshop.acme.com', ''), ('X.Old.api.shop.acme.com', 'old.api.shop.acme.com')):
            with self.subTest(host):
                self.assertEqual(by(host), found)

    def test_even_a_target_of_the_permission_can_be_denied(self):
        permission = allowed('acme.com', 'api.dev.acme.com', '192.0.2.7')
        left, mine, _ = judged(permission, no=['acme.com', 'dev.acme.com', '192.0.2.7'])
        self.assertEqual({h: bool(e['held']) for h, e in left.items()},
                         {'acme.com': False, 'dev.acme.com': False, '192.0.2.7': False})
        self.assertEqual(left['dev.acme.com']['keeps'], ['api.dev.acme.com'])
        self.assertIn('not yours', mine['acme.com']['left_out'])
        self.assertFalse(assets.LeftOut(left.values()).by('api.dev.acme.com'))

    def test_what_a_target_or_a_confirmed_asset_points_at(self):
        """BBOT drops a name as soon as one of its addresses or aliases is on the blacklist."""
        rows = [('acme.com', '192.0.2.1'), ('vpn.acme.com', '192.0.2.2'), ('www.acme.com', '192.0.2.3'),
                ('blog.acme.com', 'x.cdn.acme.com', '192.0.2.4')]
        no = ['192.0.2.1', '192.0.2.2', '192.0.2.3', 'cdn.acme.com']
        left, mine, seeds = judged(allowed('acme.com', '192.0.2.0/24'), rows, no, ['vpn.acme.com', 'blog.acme.com'])
        self.assertEqual(set(left), set(no))
        self.assertFalse(any(e['held'] for e in left.values()))
        self.assertIn('points at 192.0.2.2', mine['vpn.acme.com']['left_out'])
        self.assertIn('points at 192.0.2.3', mine['www.acme.com']['left_out'])  # nobody confirmed it
        self.assertEqual(seeds, [])

    def test_outside_the_permission(self):
        """An alias or address outside the permission can still belong to a name in it."""
        rows = [('www.acme.com', 'shops.example.net', '203.0.113.9')]
        no = ['stranger.example', 'shops.example.net', '203.0.113.9']
        left, mine, seeds = judged(allowed(), rows, no)
        self.assertEqual({h: bool(e['held']) for h, e in left.items()},
                         {'stranger.example': False, 'shops.example.net': False, '203.0.113.9': False})
        self.assertEqual(seeds, [])

    def test_what_is_off_limits_already_needs_no_second_entry(self):
        self.assertEqual(judged(allowed(blacklist=['old.acme.com']), no=['x.old.acme.com'])[0], {})

    def test_an_answer_taken_back_leaves_nothing_behind(self):
        marks = assets.mark({}, allowed(), ['shop.acme.com'], mine='no')
        marks = assets.mark(marks, allowed(), ['shop.acme.com'], mine='')
        found = assets.judge(allowed(), [row('shop.acme.com', '192.0.2.1')], [], [], marks, TODAY)
        self.assertEqual((assets.leave_out(allowed(), found), assets.seeds(found)), ([], ['shop.acme.com']))

    def test_other_spellings_of_an_address(self):
        left, _, _ = judged(allowed('2001:db8::/48'), [('2001:db8::1',)], no=['2001:db8::1'])
        self.assertTrue(assets.LeftOut(left.values()).by('2001:0db8::0001'))


class NeverFixed(unittest.TestCase):
    def test_nothing_is_fixed_because_nobody_looked(self):
        """Even if the scan claims that it was there: one that left the host out can't tell."""
        for seen in ((), PLACE, GONE):
            with self.subTest(len(seen)):
                run = scan(2, *seen)
                run.excluded = [{'host': 'a.test', 'keeps': []}]
                found = only(scan(1, *THERE), run)
                self.assertEqual((found['status'], events(found)), ('unseen', [(1, 'found'), (2, 'unseen')]))
                self.assertIn('not yours', found['history'][-1]['detail'])

    def test_denied_lookalike_is_not_fixed_or_announced(self):
        name = 'Lookalike domain shop.test'
        before = scan(1, finding('lookalike', '', 'a.test', None, name=name), modules=('lookalike',))
        after = scan(2, dns('a.test'), modules=('lookalike',))
        after.excluded = [{'host': 'shop.test', 'keeps': []}]
        self.assertEqual(only(before, after)['status'], 'unseen')
        known = record_of(issue(name=name, host='a.test'))
        self.assertEqual(alerts.news(known, NOW, None, assets.LeftOut(after.excluded).by), [])

    def test_what_stays_can_be_fixed(self):
        run = scan(2, *GONE)
        run.excluded = [{'host': 'a.test', 'keeps': ['web.a.test']}]
        self.assertEqual(only(scan(1, *THERE), run)['status'], 'fixed')

    def test_the_change_list_does_not_call_it_gone(self):
        from test_recon_view import build, problem, scan as saw, site as page

        old = saw('20260101-000000', page('shop.corp.test'), problem('shop.corp.test'))
        new = saw('20260102-000000')
        self.assertTrue(build(old, new)['changes']['gone']['findings'])
        new = saw('20260103-000000')
        new.excluded = [{'host': 'shop.corp.test', 'keeps': []}]
        marks = {'shop.corp.test': {'mine': 'no', 'tags': [], 'at': ''}}
        state = build(*view.report_runs([old, new], marks, ['corp.test']), records={'assets': marks})
        self.assertEqual(state['changes']['gone'], {'hosts': [], 'ports': [], 'findings': []})
        self.assertEqual(state['issues'], [])
        self.assertEqual(state['target']['open'], 0)
        self.assertEqual([point['open'] for point in state['trend']], [0, 0])
        self.assertEqual(len(build(old, new)['issues']), 1)  # the original evidence survives undo
        self.assertEqual((state['target']['left_out'], state['scans'][0]['left_out']), (1, {
            'count': 1, 'hosts': ['shop.corp.test']}))
        self.assertEqual(state['excluded'], [{'host': 'shop.corp.test', 'keeps': [], 'held': ''}])


class Quiet(unittest.TestCase):
    def test_no_news_about_what_is_not_ours(self):
        marks = {'shop.a.test': {'mine': 'no'}, 'api.shop.a.test': {'mine': 'yes'}, 'a.test': {'mine': 'no'}}
        hosts = ['shop.a.test', 'x.shop.a.test', 'api.shop.a.test', 'www.a.test', 'a.test']
        found = record_of(*(issue(host=h) for h in hosts),
                          issue(host='shop.a.test', events=('returned',), first='before'))
        with mock.patch.object(alerts.score, 'rate', lambda *_: {'value': 1}):
            told = alerts.news(found, NOW, None, assets.not_ours(['a.test'], marks))
            everything = alerts.news(found, NOW, None)
        self.assertEqual({i['host'] for _, i, _ in told}, {'api.shop.a.test'})
        self.assertEqual(len(everything), 6)


if support.ADMIN:
    from easm import jobs, runs, state, targets
    from easm.scan import runner, spool
    from test_worker import EVENTS, HOST, Case, results, status
    from test_targets import record as answers
else:
    Case = unittest.TestCase


@support.needs_postgres
class InTheWorker(Case):
    HOST = 'www.acme-corp.com'

    def say(self, mine, *hosts):
        permission = targets.current(self.app, self.t, 'web')[1]
        state.change_record(self.app, self.t, 'web', 'assets',
                            lambda r: assets.mark(r, permission, hosts, mine=mine), *self.person, 'assets_marked', {})

    def now(self):
        return state.state(self.app, self.worker.store, self.t, 'web')

    def again(self, *found, **options):
        """Another scan, which sees only this."""
        time.sleep(1)  # names of runs have seconds

        def scanner(box, order):
            results(box, order['name'], [status('RUNNING'), *found, status('FINISHED')])
            runner.answer(box.parent, 'done')

        return self.work(scanner, **options)

    def kept(self, run):
        return json.loads(runs.read_file(self.app, self.worker.store, self.t, run, runs.LEFT_OUT))

    def test_the_next_scan_leaves_it_out_and_the_run_says_so(self):
        job, order = self.work()
        self.assertEqual(order['excluded'], [])
        self.assertEqual(self.kept(job['run']), {'excluded': [], 'held': []})
        self.assertIn(self.HOST, order['seeds'] or [self.HOST])
        self.say('no', self.HOST)
        job, order = self.again()
        self.assertEqual((job['status'], order['seeds']), ('done', []))
        self.assertEqual(order['excluded'], [{'host': self.HOST, 'keeps': []}])
        self.assertEqual(order['scope']['targets'], ['acme-corp.com'])  # the permission itself is as it was
        record = self.kept(job['run'])
        self.assertEqual(record['excluded'], order['excluded'])
        self.assertEqual(record['held'], [])
        shown = self.now()
        self.assertEqual(shown['issues'], [])
        self.assertEqual(shown['scans'][0]['left_out']['count'], 1)
        self.say('', self.HOST)  # taken back: the next scan looks again
        job, order = self.again(HOST, *EVENTS[2:3])
        self.assertEqual((order['excluded'], self.now()['issues'][0]['status']), ([], 'open'))

    def test_rejection_after_queue_blocks_the_last_target(self):
        job = self.queue()
        self.say('no', 'ACME-CORP.COM.')
        with mock.patch.object(spool, 'put') as put:
            self.worker.work(jobs.claim(self.pool))
        put.assert_not_called()
        self.assertIn('not yours', jobs.get(self.app, self.t, job['id'])['error'])
        self.nothing_kept()

    def test_rejection_removes_only_the_denied_target_from_the_order(self):
        self.permission['targets'].append(self.HOST)
        targets.grant(self.app, self.t, 'web', self.permission, *self.person)
        self.say('no', self.HOST)
        job, order = self.work()  # even if the scanner rediscovers that host
        self.assertEqual(job['status'], 'done')
        self.assertEqual(order['scope']['targets'], ['acme-corp.com'])
        self.assertEqual(order['excluded'], [{'host': self.HOST, 'keeps': []}])
        self.assertEqual(targets.current(self.app, self.t, 'web')[1].targets, self.permission['targets'])
        self.assertEqual(self.now()['issues'], [])
        self.assertEqual(self.again()[1]['excluded'], order['excluded'])

    def test_a_scanner_cannot_write_that_record(self):
        def lie(box, order):
            results(box, order['name'], **{runs.LEFT_OUT: '{"excluded": [{"host": "acme-corp.com", "keeps": []}]}'})
            runner.answer(box.parent, 'done')

        job, _ = self.work(lie)
        self.assertEqual(self.kept(job['run']), {'excluded': [], 'held': []})

    def test_many_exclusions_do_not_lose_the_scan(self):
        self.say('no', *(f'a-rather-long-name-{n}.of-somebody-else.acme-corp.com' for n in range(3000)))
        job, order = self.work()
        self.assertEqual((job['status'], len(order['excluded'])), ('done', 3000))
        self.assertEqual(self.now()['scans'][0]['left_out']['count'], 3000)

    def test_an_answer_during_a_scan_counts_from_the_next_one(self):
        def scanner(box, order):
            self.say('no', self.HOST)
            self.assertEqual(order['excluded'], [])
            results(box, order['name'])
            runner.answer(box.parent, 'done')

        posted = []
        with mock.patch('easm.integrations.load', lambda c, t, kind: {'webhook_url': 'https://x'} if kind == 'slack'
                        else None), mock.patch.object(alerts.after_scan, '__defaults__', (
                            lambda *r: posted.append(r), alerts.log.info)):
            job, _ = self.work(scanner)
            self.assertEqual((job['status'], posted), ('done', []))
            self.assertEqual(self.kept(job['run'])['excluded'], [])  # what was really in force
            self.assertEqual(self.now()['issues'], [])

    def test_news_reaches_slack_without_an_answer(self):
        posted = []
        with mock.patch('easm.integrations.load', lambda c, t, kind: {'webhook_url': 'https://x'} if kind == 'slack'
                        else None), mock.patch.object(alerts.after_scan, '__defaults__', (
                            lambda *r: posted.append(r), alerts.log.info)):
            self.work()
        self.assertEqual(len(posted), 1)

    def test_a_recheck_does_not_go_there(self):
        self.work()
        issue = self.now()['issues'][0]['id']
        self.say('no', self.HOST)
        self.now()
        with self.assertRaises(LookupError):
            self.queue(kind='verify', issue=issue)
        self.say('', self.HOST)
        self.now()
        job = self.queue(kind='verify', issue=issue)
        self.say('no', self.HOST)  # while it waits
        with mock.patch.object(spool, 'put') as put:
            self.worker.work(jobs.claim(self.pool))
        put.assert_not_called()
        self.assertIn('not yours', jobs.get(self.app, self.t, job['id'])['error'])
        self.assertEqual(self.now()['issues'], [])

    def test_another_tenants_answer_changes_nothing_here(self):
        from easm import db

        other = support.new_tenant('other')
        conn = db.connect(self.dsn['app'], other)
        self.addCleanup(conn.close)
        targets.create(conn, other, 'web', '', 'owned', *self.person)
        targets.grant(conn, other, 'web', self.permission, *self.person)
        permission = targets.current(conn, other, 'web')[1]
        state.change_record(conn, other, 'web', 'assets', lambda r: assets.mark(r, permission, [self.HOST], mine='no'),
                            *self.person, 'assets_marked', {})
        self.work()
        self.assertEqual(self.again()[1]['excluded'], [])
        self.assertEqual(self.now()['excluded'], [])


@support.needs_postgres
class Additions(Case):
    """From "this is ours" to a scan, with a proof and an admin in between."""

    def setUp(self):
        super().setUp()
        self.say = lambda mine, *hosts: InTheWorker.say(self, mine, *hosts)

    def proposed(self):
        return {p['host']: p for p in targets.proposed(self.app, self.t, 'web')}

    def extend(self, host):
        return targets.extend(self.app, self.t, 'web', host, *self.person)

    def covered(self):
        return targets.current(self.app, self.t, 'web')[1].targets

    def prove(self, domain):
        asked = targets.ask_proof(self.app, self.t, domain)
        targets.check_proof(self.app, self.t, domain, answers(asked))

    def test_saying_ours_grants_nothing(self):
        number = targets.current(self.app, self.t, 'web')[0]
        self.prove('fox.com')  # not even with a proof
        self.say('yes', 'fox.com')
        self.assertEqual((targets.current(self.app, self.t, 'web')[0], self.covered()), (number, ['acme-corp.com']))
        self.assertEqual(self.work()[1]['scope']['targets'], ['acme-corp.com'])
        self.assertEqual(self.proposed(), {'fox.com': {'host': 'fox.com', 'domain': 'fox.com', 'proven': True,
                                                       'problem': ''}})

    def test_the_whole_way(self):
        self.say('yes', 'shop.fox.com', 'www.acme-corp.com')
        self.assertEqual(self.proposed(), {'shop.fox.com': {'host': 'shop.fox.com', 'domain': 'fox.com',
                                                            'proven': False, 'problem': ''}})
        with self.assertRaisesRegex(KitError, 'no proof yet'):
            self.extend('shop.fox.com')
        self.assertEqual(self.covered(), ['acme-corp.com'])  # and the scans of the rest go on
        jobs.in_force(self.app, self.t, 'web')
        self.prove('fox.com')
        self.extend('shop.fox.com')
        self.assertEqual(self.covered(), ['acme-corp.com', 'shop.fox.com'])  # what was confirmed, not all of fox.com
        jobs.in_force(self.app, self.t, 'web')
        self.assertEqual(self.proposed(), {})
        old, new = [v['permission'] for v in targets.history(self.app, self.t, 'web')][::-1]
        self.assertEqual({**old, 'targets': new['targets']}, new)  # nothing else changed

    def test_only_what_a_person_confirmed(self):
        self.prove('fox.com')
        self.say('', 'fox.com')
        for host in ('fox.com', 'www.acme-corp.com', 'com', '10.0.0.0/8'):
            with self.subTest(host), self.assertRaises(KitError):
                self.extend(host)
        self.say('no', 'fox.com')
        self.assertEqual(self.proposed(), {})
        self.assertEqual(self.covered(), ['acme-corp.com'])

    def test_it_is_never_louder_than_the_operator_allows_today(self):
        self.owner.execute("UPDATE tenants SET max_intensity='passive' WHERE id=%s", (self.t,))
        self.prove('fox.com')
        self.say('yes', 'fox.com')
        self.assertEqual(self.extend('fox.com').max_intensity, 'passive')

    def test_off_limits_stays_off_limits(self):
        self.permission['blacklist'] = ['fox.com']
        targets.grant(self.app, self.t, 'web', self.permission, *self.person)
        self.prove('fox.com')
        self.say('yes', 'shop.fox.com')
        self.assertEqual(self.proposed(), {})
        with self.assertRaises(KitError):
            self.extend('shop.fox.com')

    def test_addresses_and_shared_names_say_what_is_missing(self):
        self.say('yes', '203.0.113.9', '10.0.0.1', 'github.io', 'intra.corp')
        found = self.proposed()
        self.assertEqual((found['203.0.113.9']['domain'], found['203.0.113.9']['problem']), ('', ''))
        for host in ('10.0.0.1', 'github.io', 'intra.corp'):
            self.assertTrue(found[host]['problem'], host)
        targets.approve(self.owner, self.t, '203.0.113.0/24')
        self.extend('203.0.113.9')
        self.assertEqual(self.covered(), ['acme-corp.com', '203.0.113.9'])

    def test_a_proof_or_answer_of_another_tenant_is_worth_nothing(self):
        from easm import db

        other = support.new_tenant('other')
        with db.connect(self.dsn['app'], other) as conn:
            asked = targets.ask_proof(conn, other, 'fox.com')
            targets.check_proof(conn, other, 'fox.com', answers(asked))
            self.say('yes', 'fox.com')
            self.assertFalse(self.proposed()['fox.com']['proven'])
            with self.assertRaisesRegex(KitError, 'no proof yet'):
                self.extend('fox.com')
            with self.assertRaises(LookupError):
                targets.extend(conn, other, 'web', 'fox.com', *self.person)

    def test_an_expired_permission_is_renewed_first(self):
        self.prove('fox.com')
        self.say('yes', 'fox.com')
        self.owner.execute("UPDATE scan_grants SET body=jsonb_set(body,'{authorization,expires}','\"2020-01-01\"') "
                           "WHERE tenant=%s", (self.t,))
        with self.assertRaisesRegex(KitError, 'expired'):
            self.extend('fox.com')


del Case

if __name__ == '__main__':
    unittest.main()
