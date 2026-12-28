"""The life of an issue, told with tiny scans. Days are in January 2026."""
import datetime as dt
import itertools
import json
import random
import unittest

from easm.recon import KitError, health, model, register

GIT = 'http://web.a.test:8081/.git/config'
STANDARD = ('git', 'http')
FULL = ('git', 'http', 'nuclei', 'portscan')
HEALTHY = {'ok': True, 'failed': {}, 'skipped': {}, 'blind': []}


def at(day, hour=0):
    return f'2026-01-{day:02}T{hour:02}:00:00Z'


def dns(name):
    return {'type': 'DNS_NAME', 'data': name, 'host': name}


def port(host, number):
    return {'type': 'OPEN_TCP_PORT', 'data': f'{host}:{number}', 'host': host, 'port': number}


def site(url='http://web.a.test:8081/', status=200):
    host, number = url.split('/')[2].split(':')
    return {'type': 'URL', 'data_json': {'url': url}, 'host': host, 'port': int(number), 'tags': [f'status-{status}'],
            'module': 'http'}


def finding(module='git', url=GIT, host='web.a.test', number=8081, severity='MEDIUM', text='', name='Exposed .git'):
    data = {'name': name, 'url': url, 'host': host, 'severity': severity, 'description': text}
    return {'type': 'FINDING', 'data_json': data, 'host': host, 'port': number, 'module': module}


def scan(day, *events, profile='standard', modules=STANDARD, status='FINISHED', target='a', kit=None, complete=True,
         **report):
    first = {'type': 'SCAN', 'data_json': {'status': 'RUNNING', 'preset': {'modules': list(modules)}}}
    last = {'type': 'SCAN', 'data_json': {'status': status}}
    snap = model.read(f'{target}.{profile}.202601{day:02}-000000', [first, *events, last], kit)
    return register.Run(snap, {**HEALTHY, **report}, complete)


def fold(*runs, decisions=(), checks=(), today=31, rules=None):
    return register.fold('a', runs, decisions, checks, dt.date(2026, 1, today), rules)


def only(*runs, **rest):
    [issue] = fold(*runs, **rest)['issues'].values()
    return issue


KEY = only(scan(1, finding()))['id']
numbers = itertools.count(1)


def decide(day, action, key=KEY, hour=12, actor='ann@a.test', **fields):
    return {'id': next(numbers), 'issue_id': key, 'action': action, 'fields': fields, 'actor': actor,
            'at': at(day, hour)}


def check(day, result, key=KEY, detail='', scan='v'):
    return {'issue_id': key, 'result': result, 'detail': detail, 'scan': scan, 'at': at(day, 12)}


def events(issue):
    return [(int(e['at'][8:10]), e['event']) for e in issue['history']]


def late(event, module):
    """The same event, from a tool that ran after BBOT."""
    key = f"{event['type']}:{event['host']}"
    return {**event, 'module': module, 'uuid': key, 'parent_chain': [key], 'discovery_path': [module]}


PLACE = [dns('web.a.test'), port('web.a.test', 8081), site()]
THERE, GONE, BLIND = (*PLACE, finding()), tuple(PLACE), ()
QUIET = {'profile': 'passive', 'modules': ('crt',)}


class GoneOrNot(unittest.TestCase):
    def test_a_place_that_only_a_late_tool_found_proves_nothing(self):
        """git never saw it, because httpx ran after BBOT. Then the issue is not fixed, whatever the site says."""
        tools = {'modules': (*STANDARD, 'subfinder', 'httpx', 'naabu')}
        host, open_port, page = late(dns('web.a.test'), 'subfinder'), late(port('web.a.test', 8081), 'naabu'), late(site(), 'httpx')
        self.assertEqual(only(scan(1, *THERE), scan(2, host, open_port, page, **tools))['status'], 'unseen')
        self.assertEqual(only(scan(1, *THERE), scan(2, *PLACE, page, **tools))['status'], 'fixed')
        server = finding('nuclei', '', 'web.a.test', 8081)
        known, full = scan(1, *PLACE, server, modules=FULL), {'modules': (*FULL, 'naabu', 'subfinder')}
        self.assertEqual(only(known, scan(2, host, open_port, **full))['status'], 'unseen')
        self.assertEqual(only(known, scan(2, *GONE, **full))['status'], 'fixed')

    def test_our_certificate_check_does_look_there(self):
        bad = model.finding('Expired', module='certificate', host='web.a.test', port=443)
        page = late(site('https://web.a.test:443/'), 'httpx')
        tools = {'modules': (*STANDARD, 'httpx', 'certificate')}
        first = scan(1, *PLACE, page, kit={'findings': [bad], 'modules': ['certificate']}, **tools)
        self.assertEqual(only(first, scan(2, *PLACE, page, kit={'findings': []}, **tools))['status'], 'fixed')

    CASES = [
        # the same place was probed by the same module, and it was gone
        (finding(), dict(events=PLACE), 'fixed'),
        (finding(), dict(events=PLACE, profile='full', modules=FULL), 'fixed'),
        (finding(url='', number=8081), dict(events=PLACE), 'fixed'),
        (finding(url='', number=None), dict(events=[dns('WEB.a.test')]), 'fixed'),
        (finding('email', '', 'a.test', None), dict(events=[dns('a.test')], modules=('email',)), 'fixed'),
        (finding('excavate'), dict(events=PLACE), 'fixed'),  # always runs, never listed
        # the scan looked, but could not tell
        (finding(), dict(events=[]), 'unseen'),
        (finding(), dict(events=[dns('web.a.test'), port('web.a.test', 8081)]), 'unseen'),
        (finding(), dict(events=[site('http://web.a.test:80/')]), 'unseen'),
        (finding(), dict(events=[site('https://web.a.test:8081/')]), 'unseen'),
        (finding(), dict(events=[site(status=503)]), 'unseen'),
        (finding(), dict(events=[site(status=429)]), 'unseen'),
        (finding(), dict(events=[site(status=401)]), 'unseen'),  # a firewall in front of everything
        (finding(), dict(events=[site(status=403)]), 'unseen'),
        (finding(), dict(events=[site(status=407)]), 'unseen'),
        (finding(), dict(events=[site(GIT, status=403)]), 'fixed'),  # only this page is locked now
        (finding(), dict(events=[site(), site(GIT, status=403)]), 'fixed'),
        (finding(), dict(events=[site(), site('http://web.a.test:8081/x', status=403)]), 'fixed'),
        (finding(), dict(events=[site('http://web.a.test:8081/x', status=403)]), 'unseen'),
        (finding(), dict(events=[site(status=404)]), 'fixed'),
        (finding(url='', number=8081), dict(events=[dns('web.a.test')]), 'unseen'),
        (finding(url='', number=None), dict(events=[dns('a.test')]), 'unseen'),
        (finding('certificate', ''), dict(events=PLACE, modules=('certificate',)), 'unseen'),  # was not HTTPS
        # a scan that did not work proves nothing
        (finding(), dict(events=PLACE, failed={'git': 'crashed'}), 'unseen'),
        (finding(), dict(events=PLACE, **health.report({}, {})), 'unseen'),  # no log
        (finding(), dict(events=PLACE, **health.report({'scan.log': 'x'}, {}, 'exit code 1')), 'unseen'),
        (finding('excavate'), dict(events=PLACE, **health.report({}, {})), 'unseen'),
        (finding(), dict(events=PLACE, complete=False), 'unseen'),  # the checks after BBOT never ended
        (finding(), dict(events=PLACE, status='ABORTED'), 'open'),
        # the scan does not look for it
        (finding(), dict(events=PLACE, modules=('http',)), 'open'),
        (finding(), dict(events=[], **QUIET), 'open'),
        (finding(), dict(events=PLACE, skipped={'git': 'no API key'}), 'open'),
        (finding('certificate', '', number=443), dict(events=[port('web.a.test', 443)]), 'open'),
        # still there
        (finding(), dict(events=[finding()], failed={'git': 'crashed'}), 'open'),
    ]

    def test_missing_is_not_fixed(self):
        for number, (seen, later, status) in enumerate(self.CASES):
            with self.subTest(number=number, status=status):
                later = dict(later)
                listed = (seen['module'],) if seen['module'] != 'excavate' else ()
                first = scan(1, *PLACE, seen, modules=(*STANDARD, *listed))
                issue = only(first, scan(2, *later.pop('events'), **later))
                self.assertEqual(issue['status'], status)
                self.assertEqual(issue['fixed_at'], at(2) if status == 'fixed' else None)
                self.assertEqual(events(issue), [(1, 'found')] + ([(2, status)] if status != 'open' else []))

    def test_a_place_only_a_louder_profile_finds(self):
        """The port scan led to it. A profile without one never gets there, though it runs `git` too."""
        way = {**port('web.a.test', 8081), 'uuid': 'OPEN_TCP_PORT:1', 'module': 'portscan'}
        found = {**finding(), 'parent_chain': ['OPEN_TCP_PORT:1', 'FINDING:1'], 'uuid': 'FINDING:1'}
        runs = [scan(1, way, site(), found, profile='full', modules=FULL), scan(2, dns('web.a.test'))]
        self.assertEqual(only(*runs)['status'], 'open')
        self.assertEqual(only(*runs, scan(3, dns('web.a.test'), profile='full', modules=FULL))['status'], 'unseen')

    def led(self, *steps):
        """A secret on a site, found through these steps after the front page: (type, module, value, text)."""
        chain, rows = ['DNS_NAME:1', 'URL:1'], []
        rows.append({**dns('web.a.test'), 'uuid': 'DNS_NAME:1', 'module': 'crt', 'parent_chain': ['DNS_NAME:1']})
        rows.append({**site(), 'uuid': 'URL:1', 'parent_chain': list(chain)})
        texts = ['', '']
        for number, (kind, module, value, text) in enumerate(steps, 2):
            chain.append(f'{kind}:{number}')
            texts.append(text)
            if module:  # BBOT does not write every event
                rows.append({'type': kind, 'data_json': {'url': value}, 'host': 'web.a.test', 'port': 8081,
                             'module': module, 'uuid': chain[-1], 'parent_chain': list(chain)})
        return [*rows, {**finding('trufflehog'), 'uuid': 'FINDING:9', 'parent_chain': [*chain, 'FINDING:9'],
                        'discovery_path': [*texts, '']}]

    def test_a_broken_step_on_the_way_is_no_fix(self):
        """The site answers and trufflehog works, but the module that brings it the page or the files does not."""
        repository = ('CODE_REPOSITORY', 'git', 'http://web.a.test:8081/.git/', '')
        old_page = ('URL', 'wayback', 'http://web.a.test:8081/old.php', '')
        unwritten = ('URL_UNVERIFIED', '', '', 'wayback found URL_UNVERIFIED: http://web.a.test:8081/old.php')
        modules = ('crt', 'http', 'git', 'wayback', 'trufflehog')
        for step, needed in ((repository, 'git'), (old_page, 'wayback'), (unwritten, 'wayback')):
            first = scan(1, *self.led(step), modules=modules)
            for failed, status in ((needed, 'unseen'), ('crt', 'fixed'), ('nuclei', 'fixed'), (None, 'fixed')):
                with self.subTest(step=step[0], needed=needed, failed=failed):
                    later = scan(2, *PLACE, modules=modules, failed={failed: 'crashed'} if failed else {})
                    issue = only(first, later)
                    self.assertEqual(issue['status'], status)
                    if status == 'unseen':
                        self.assertIn(f'{needed} failed', issue['history'][-1]['detail'])
                        self.assertEqual(only(first, later, scan(3, *PLACE, modules=modules))['status'], 'fixed')
            # A profile without that module can't get there, so it says nothing.
            quiet = scan(2, *PLACE, modules=tuple(m for m in modules if m != needed))
            self.assertEqual(only(first, quiet)['status'], 'open')

    def test_closed_by_hand_while_a_scan_runs_that_shows_it(self):
        first, close = scan(1, *THERE), decide(3, 'close', hour=1, reason='done')
        for ended, status in ((at(3, 4), 'open'), (None, 'fixed'), (at(3, 0), 'fixed')):
            with self.subTest(ended=ended):
                later = scan(3, *THERE)
                later.ended = ended
                issue = only(first, later, decisions=[close])
                self.assertEqual((issue['status'], issue['returned']), (status, 0))
        later.ended = at(3, 4)
        issue = only(first, later, decisions=[close])
        self.assertEqual(events(issue), [(1, 'found'), (3, 'fixed'), (3, 'reopened')])  # what the person did stays
        self.assertEqual((issue['fixed_at'], issue['reason']), (None, ''))
        gone = scan(3, *PLACE)
        gone.ended = at(3, 4)
        self.assertEqual(only(first, gone, decisions=[close])['status'], 'fixed')
        after = decide(3, 'close', hour=5, reason='done')
        self.assertEqual(only(first, later, decisions=[after])['status'], 'fixed')
        self.assertEqual(only(first, later, decisions=[close, after])['status'], 'fixed')

    def test_unseen_then_back_then_fixed_then_returned(self):
        issue = only(scan(1, *THERE), scan(2), scan(3), scan(4, *THERE), scan(5, *PLACE),
                     scan(6), scan(7, *THERE))  # 6 says nothing new: it was already proven gone
        self.assertEqual(events(issue), [(1, 'found'), (2, 'unseen'), (4, 'seen'), (5, 'fixed'), (7, 'returned')])
        self.assertEqual((issue['status'], issue['returned'], issue['fixed_at']), ('open', 1, None))
        self.assertEqual((issue['first_seen'], issue['last_seen']), (at(1), at(7)))

    def test_certificates(self):
        def found(severity, text, host='web.a.test'):
            return model.finding('Expired or expiring certificate', module='certificate', severity=severity, host=host,
                                 port=443, description=text)

        def kit(*found, **more):
            return {'modules': ['certificate'], 'findings': list(found), **more}

        web, other = port('web.a.test', 443), port('b.a.test', 443)
        issue = only(scan(1, web, kit=kit(found('LOW', 'expires'))), scan(3, web, kit=kit(found('MEDIUM', 'expired'))))
        self.assertEqual((issue['status'], issue['severity'], issue['description']), ('open', 'MEDIUM', 'expired'))
        state = fold(scan(1, web, other, kit=kit(found('LOW', 'x'), found('LOW', 'x', 'b.a.test'))),
                     scan(2, web, other, kit=kit(silent=['web.a.test:443'])))
        self.assertEqual({i['host']: i['status'] for i in state['issues'].values()},
                         {'web.a.test': 'unseen', 'b.a.test': 'fixed'})


class Numbers(unittest.TestCase):
    def test_new_means_the_newest_scan_but_never_the_first(self):
        runs = [scan(1, *THERE)]
        self.assertFalse(only(*runs)['new'])
        runs.append(scan(2, *THERE, finding(name='Open panel')))
        self.assertEqual({i['name']: i['new'] for i in fold(*runs)['issues'].values()},
                         {'Exposed .git': False, 'Open panel': True})
        runs.append(scan(3, *THERE, finding(name='Open panel')))
        self.assertFalse(any(i['new'] for i in fold(*runs)['issues'].values()))

    def test_trend_and_time_to_fix(self):
        self.assertIsNone(register.time_to_fix(fold()))
        state = fold(scan(1, *THERE, finding(name='Panel')), scan(3, *THERE, finding(name='Late')),
                     scan(5, finding()), scan(8, *PLACE))
        self.assertEqual(register.trend(state), [
            {'at': at(1), 'open': 2, 'new': 0, 'fixed': 0},
            {'at': at(3), 'open': 2, 'new': 1, 'fixed': 1},
            {'at': at(5), 'open': 2, 'new': 0, 'fixed': 0},  # one is only unseen, which is not progress
            {'at': at(8), 'open': 0, 'new': 0, 'fixed': 2},
        ])
        self.assertEqual(register.time_to_fix(state), 5.0)  # 2, 5 and 7 days
        row = state['scans'][0]
        self.assertEqual([row[k] for k in ('name', 'profile', 'hosts', 'ports', 'sites', 'kit')],
                         ['a.standard.20260101-000000', 'standard', 1, 1, 1, True])
        self.assertTrue(row['health']['ok'])

    def test_a_fix_proven_by_hand_counts_in_the_next_scan(self):
        state = fold(scan(1, *THERE), scan(3, *PLACE), checks=[check(2, 'gone')])
        self.assertEqual([p['fixed'] for p in register.trend(state)], [0, 1])


class WhatCounts(unittest.TestCase):
    def test_other_scans_are_ignored(self):
        first = scan(1, *THERE)
        others = [scan(2, status='ABORTED'), scan(3, *PLACE, profile='verify-standard'), scan(4, *PLACE, target='ab')]
        self.assertEqual(fold(first, *others), fold(first))
        self.assertEqual(fold(first, first), fold(first))

    def test_any_order_gives_the_same_answer(self):
        runs = [scan(n, *found, **more) for n, (found, more) in enumerate(
            [(THERE, {}), (BLIND, {}), (THERE, {}), (GONE, {}), (GONE, QUIET), (THERE, {}), (GONE, {'complete': False}),
             ((*THERE, finding(name='Two'), finding(name='Three')), {}), (GONE, {})], 1)]
        decisions = [decide(1, 'assign', owner='x'), decide(1, 'assign', owner='y'), decide(3, 'note', text='n'),
                     decide(6, 'accept', until='2026-01-07', reason='r'), decide(9, 'reopen'),
                     decide(9, 'close', reason='r')]
        checks = [check(2, 'still-there'), check(4, 'gone'), check(4, 'unreachable'),
                  check(4, 'unreachable', detail='b')]
        want = json.dumps(fold(*runs, decisions=decisions, checks=checks))
        self.assertIn('"owner": "y"', want)
        for seed in range(50):
            for rows in (runs, decisions, checks):
                random.Random(seed).shuffle(rows)
            self.assertEqual(json.dumps(fold(*runs, decisions=decisions, checks=checks)), want)

    def test_many_decisions_in_one_second_keep_their_order(self):
        """2 comes before 10, also as text."""
        rows = [{**decide(1, 'assign', owner=str(n)), 'id': n} for n in (10, 2, 9)]
        self.assertEqual(only(scan(1, *THERE), decisions=rows)['owner'], '10')

    def test_times_from_the_database(self):
        moment = dt.datetime(2026, 1, 1, 14, 0, 0, 5, tzinfo=dt.timezone(dt.timedelta(hours=2)))
        issue = only(scan(1, *THERE), decisions=[{**decide(1, 'note', text='x'), 'at': moment}])
        self.assertEqual(issue['notes'], [{'at': at(1, 12), 'text': 'x', 'actor': 'ann@a.test'}])

    def test_a_scan_does_not_undo_a_later_decision(self):
        """A check at noon knows more than a scan that began at midnight and ended in the evening."""
        runs, checks = [scan(1, *THERE), scan(2, *THERE)], [check(2, 'gone')]
        self.assertEqual(only(*runs, checks=checks)['status'], 'fixed')
        issue = only(*runs, scan(3, *THERE), checks=checks)
        self.assertEqual((issue['status'], issue['returned']), ('open', 1))

    def test_unknown_issues_are_skipped(self):
        state = fold(scan(1, *THERE), decisions=[decide(2, 'reopen', 'nope')], checks=[check(2, 'gone', 'nope')])
        self.assertEqual(state, fold(scan(1, *THERE)))
        early = fold(scan(3, *THERE), decisions=[decide(2, 'assign', owner='x')])
        self.assertEqual(early, fold(scan(3, *THERE)))

    def test_nothing_given_is_changed(self):
        run, decision = scan(1, *THERE), decide(1, 'note', text='x')
        before = json.dumps([run.snapshot.to_json(), run.health, decision])
        fold(run, scan(2, *THERE), decisions=[decision])
        self.assertEqual(json.dumps([run.snapshot.to_json(), run.health, decision]), before)


class Accepted(unittest.TestCase):
    ACCEPT = dict(until='2026-01-10', reason='Moves in\nspring')

    def test_acceptance_hides_nothing_and_ends(self):
        for later, status in ((THERE, 'open'), (BLIND, 'unseen'), (GONE, 'fixed')):
            with self.subTest(status=status):
                runs, decisions = [scan(1, *THERE), scan(5, *later)], [decide(1, 'accept', **self.ACCEPT)]
                issue = only(*runs, decisions=decisions, today=10)
                self.assertEqual((issue['status'], issue['evidence'], issue['accepted_until'], issue['reason']),
                                 ('accepted', status, '2026-01-10', 'Moves in spring'))
                self.assertEqual(register.trend(fold(*runs, decisions=decisions, today=10))[-1]['open'], 0)
                issue = only(*runs, decisions=decisions, today=11)
                self.assertEqual((issue['status'], issue['accepted_until'], issue['reason']), (status, None, ''))
                self.assertEqual((11, 'reopened') in events(issue), status != 'fixed')

    def test_today_can_be_a_moment(self):
        runs, decisions = [scan(1, *THERE)], [decide(1, 'accept', **self.ACCEPT)]
        for today in (dt.date(2026, 1, 10), dt.datetime(2026, 1, 10, 23), '2026-01-10', '2026-01-10T23:00:00Z'):
            [issue] = register.fold('a', runs, decisions, [], today, None)['issues'].values()
            self.assertEqual(issue['status'], 'accepted')
            self.assertTrue(register.check_action('accept', self.ACCEPT, today))

    def test_expired_acceptance_opens_even_if_nobody_looked_for_weeks(self):
        state = fold(scan(1, *THERE), scan(9, *THERE), scan(12, *THERE), decisions=[decide(1, 'accept', **self.ACCEPT)])
        self.assertEqual([p['open'] for p in register.trend(state)], [1, 0, 1])

    def test_an_accepted_risk_that_grows_is_open_again(self):
        def seen(day, severity):
            return scan(day, *PLACE, finding(severity=severity))

        runs = [seen(1, 'LOW'), seen(3, 'LOW')]
        decisions = [decide(2, 'accept', until='2026-03-01', reason='Small')]
        self.assertEqual(only(*runs, decisions=decisions)['status'], 'accepted')
        runs.append(seen(4, 'HIGH'))
        issue = only(*runs, decisions=decisions)
        self.assertEqual((issue['status'], issue['accepted_until']), ('open', None))
        self.assertIn((4, 'reopened'), events(issue))
        decisions.append(decide(5, 'accept', until='2026-03-01', reason='Still fine'))
        self.assertEqual(only(*runs, seen(6, 'MEDIUM'), decisions=decisions)['status'], 'accepted')


class People(unittest.TestCase):
    def test_actions(self):
        steps = [
            (decide(2, 'assign', owner=' Web team '), {'owner': 'Web team'}),
            (decide(3, 'assign', owner='Web team'), {'owner': 'Web team'}),
            (decide(4, 'note', text='Asked them.\nWaiting.'),
             {'notes': [{'at': at(4, 12), 'text': 'Asked them.\nWaiting.', 'actor': 'ann@a.test'}]}),
            (decide(5, 'close', reason='Server shut down'),
             {'status': 'fixed', 'reason': 'Server shut down', 'fixed_at': at(5, 12)}),
            (decide(6, 'reopen'), {'status': 'open', 'fixed_at': None, 'reason': '', 'returned': 0}),
            (decide(7, 'reopen'), {'status': 'open'}),
        ]
        done = []
        for decision, expected in steps:
            done.append(decision)
            issue = only(scan(1, *THERE), decisions=done)
            self.assertEqual({key: issue[key] for key in expected}, expected)
        self.assertEqual([e for _, e in events(issue)], ['found', 'assigned', 'note', 'fixed', 'reopened'])
        self.assertEqual(issue['history'][3]['detail'], 'Closed by hand: Server shut down')
        self.assertEqual([e.get('actor') for e in issue['history']], [None] + ['ann@a.test'] * 4)

    def test_refused_actions(self):
        today = dt.date(2026, 1, 31)
        for action, fields, message in (
            ('accept', {'until': 'soon', 'reason': 'x'}, 'YYYY-MM-DD'),
            ('accept', {'reason': 'x'}, 'YYYY-MM-DD'),
            ('accept', {'until': '2026-01-30', 'reason': 'x'}, 'in the past'),
            ('accept', {'until': '2026-02-01'}, 'why this risk'),
            ('close', {'reason': ' '}, 'why this is closed'),
            ('note', {}, 'empty'),
            ('note', {'text': '\0 '}, 'empty'),
            ('delete', {}, "no action 'delete'"),
        ):
            with self.subTest(action=action, fields=fields):
                with self.assertRaisesRegex(KitError, message):
                    register.check_action(action, fields, today)
                # If one were stored anyway, it changes nothing.
                self.assertEqual(only(scan(1, *THERE), decisions=[decide(31, action, **fields)]), only(scan(1, *THERE)))
        fixed = only(scan(1, *THERE), scan(2, *GONE))
        with self.assertRaisesRegex(KitError, 'already fixed'):
            register.check_action('accept', {'until': '2026-02-01', 'reason': 'x'}, today, fixed)

    def test_checked_fields_are_all_that_is_kept(self):
        fields = {'until': '2026-02-01', 'reason': ' a\n b\0', 'actor': 'x'}
        got = register.check_action('accept', fields, dt.date(2026, 2, 1))
        self.assertEqual(got, {'until': '2026-02-01', 'reason': 'a b'})
        self.assertEqual(register.check_action('assign', {}, '2026-02-01'), {'owner': ''})
        self.assertEqual(register.check_action('reopen', {'x': 1}, '2026-02-01'), {})
        self.assertEqual(len(register.check_action('note', {'text': 'x' * 9999}, '2026-02-01')['text']), 4000)


class Checks(unittest.TestCase):
    def test_every_result(self):
        for days, result, status, last_event in (
            ([THERE], 'gone', 'fixed', 'fixed'),
            ([THERE], 'still-there', 'open', 'checked'),
            ([THERE], 'unreachable', 'open', 'checked'),
            ([THERE, BLIND], 'gone', 'fixed', 'fixed'),
            ([THERE, BLIND], 'still-there', 'open', 'seen'),
            ([THERE, BLIND], 'inconclusive', 'unseen', 'checked'),
            ([THERE, GONE], 'still-there', 'open', 'returned'),
            ([THERE, GONE], 'unreachable', 'fixed', 'checked'),
            ([THERE, GONE], 'gone', 'fixed', 'checked'),
        ):
            with self.subTest(days=len(days), result=result):
                issue = only(*(scan(n, *found) for n, found in enumerate(days, 1)),
                             checks=[check(30, result, detail='Secret: [abcdefghijklmnop]', scan='run')])
                self.assertEqual((issue['status'], issue['history'][-1]['event']), (status, last_event))
                self.assertEqual(issue['last_check'],
                                 {'at': at(30, 12), 'result': result, 'detail': 'Secret: [abc…op]', 'scan': 'run'})
        self.assertIsNone(only(scan(1, *THERE), checks=[check(2, 'whatever')])['last_check'])

    def test_on_an_accepted_issue(self):
        accept = [decide(2, 'accept', until='2026-03-01', reason='Later')]
        issue = only(scan(1, *THERE), decisions=accept, checks=[check(3, 'still-there')])
        self.assertEqual(issue['status'], 'accepted')
        issue = only(scan(1, *THERE), decisions=accept, checks=[check(3, 'gone')])
        self.assertEqual((issue['status'], issue['accepted_until']), ('fixed', None))


class Details(unittest.TestCase):
    def test_details_follow_the_newest_scan(self):
        runs = [scan(1, *PLACE, finding(severity='LOW', text='one')),
                scan(2, *PLACE, finding(severity='LOW', text='two CVE-2026-12345'))]
        issue = only(*runs)
        self.assertEqual((issue['description'], issue['cves'], len(issue['history'])),
                         ('two CVE-2026-12345', ['CVE-2026-12345'], 1))
        issue = only(*runs, scan(3, *PLACE, finding(severity='HIGH', text='three'), profile='full', modules=FULL))
        self.assertEqual((issue['severity'], issue['profile']), ('HIGH', 'full'))
        self.assertEqual(issue['history'][-1],
                         {'at': at(3), 'event': 'seen', 'detail': 'Severity changed from LOW to HIGH'})

    def test_history_stays_short_and_keeps_decisions(self):
        checks = [{**check(3, 'unreachable'), 'detail': str(n)} for n in range(1000)]
        issue = only(scan(1, *THERE), decisions=[decide(2, 'accept', until='2026-02-20', reason='x')], checks=checks)
        self.assertEqual(len(issue['history']), register.MAX_HISTORY)
        self.assertEqual(events(issue)[:2], [(1, 'found'), (2, 'accepted')])

    def test_notes_do_not_push_out_what_proves_something(self):
        made = [decide(2, 'accept', until='2026-02-20', reason='x')]
        for n in range(150):
            made += [decide(3, 'note', text=str(n)), decide(4, 'assign', owner=str(n))]
        issue = only(scan(1, *THERE), decisions=made)
        self.assertEqual(len(issue['history']), register.MAX_HISTORY)
        self.assertEqual(events(issue)[:2], [(1, 'found'), (2, 'accepted')])
        self.assertEqual(len(issue['notes']), 150)

    def test_issues_of_a_deleted_rule_are_hidden(self):
        own = {**model.finding('rule-r', module='rule-r', host='web.a.test', port=8081), 'rule': '1'}
        run = scan(1, *PLACE, kit={'modules': ['rule-r'], 'findings': [own], 'rules': {'rule-r': '1'}})
        self.assertEqual(len(fold(run, rules={'rule-r': '2'})['issues']), 1)
        self.assertEqual(fold(run, rules={})['issues'], {})
        self.assertEqual(len(fold(run, rules=None)['issues']), 1)


if __name__ == '__main__':
    unittest.main()
