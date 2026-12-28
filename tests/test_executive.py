"""The executive view: exact history from the register, one roll-up per customer, the last visit, and the counting.

The page counts in the browser (ui/figures.js). Its numbers are compared here with those of the register, so the page
can't tell another story than the Report tab. Those tests need node.
"""
import json
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest import mock

import easm
import support
from easm.recon import executive, kinds, register
from test_recon_register import BLIND, GONE, KEY, THERE, check, decide, fold, scan

if support.ADMIN:
    import seed
    from easm import executive as whole
    from easm import db, state
    from test_api import REAL, SMALL, SUPPLIER, ApiCase
else:
    ApiCase = unittest.TestCase

UI = Path(easm.__path__[0]) / 'ui'
FIGURES = (UI / 'figures.js').read_text()
needs_node = unittest.skipUnless(shutil.which('node'), 'needs node')


def count(answer, code):
    """What `code`, the body of a function of `answer`, returns with everything of figures.js at hand."""
    script = f"{FIGURES}\nconst answer = {json.dumps(answer)};\nconsole.log(JSON.stringify((() => {{ {code} }})()));"
    done = subprocess.run(['node', '--input-type=module', '-'], input=script, capture_output=True, text=True,
                          env={'TZ': 'UTC', 'PATH': str(Path(shutil.which('node')).parent)})
    if done.returncode:
        raise AssertionError(done.stderr)
    return json.loads(done.stdout)


def states(*runs, **rest):
    """[(day, status)] of the only issue."""
    return [(int(at[8:10]), status) for at, status in fold(*runs, **rest)['states'][KEY]]


class History(unittest.TestCase):
    def test_every_change_of_the_status_is_kept(self):
        runs = scan(1, *THERE), scan(3, *BLIND), scan(5, *GONE), scan(7, *THERE), scan(9, *THERE)
        self.assertEqual(states(*runs), [(1, 'open'), (3, 'unseen'), (5, 'fixed'), (7, 'open')])

    def test_an_accepted_risk_was_open_before_and_is_open_after(self):
        accepted = [decide(2, 'accept', until='2026-01-10', reason='x')]
        self.assertEqual(states(scan(1, *THERE), decisions=accepted), [(1, 'open'), (2, 'accepted'), (11, 'open')])

    def test_closed_by_hand_is_no_proof_until_a_scan_looks(self):
        closed = [decide(2, 'close', reason='shut down')]
        self.assertEqual(states(scan(1, *THERE), decisions=closed), [(1, 'open'), (2, 'closed')])
        self.assertEqual(states(scan(1, *THERE), scan(5, *GONE), decisions=closed)[1:], [(2, 'closed'), (5, 'fixed')])
        self.assertEqual(states(scan(1, *THERE), checks=[check(3, 'gone')]), [(1, 'open'), (3, 'fixed')])

    def test_it_agrees_with_the_trend_after_every_scan(self):
        runs = scan(1, *THERE), scan(3, *GONE), scan(5, *THERE), scan(12, *THERE), scan(20, *GONE)
        found = fold(*runs, decisions=[decide(6, 'accept', until='2026-01-10', reason='x')])
        for point in register.trend(found):
            now = [s for at, s in found['states'][KEY] if at <= point['at']][-1]
            self.assertEqual(now in register.UNRESOLVED, point['open'] == 1, point)

    def test_the_issues_themselves_stay_as_they_were(self):
        self.assertNotIn('states', fold(scan(1, *THERE))['issues'][KEY])


class Words(unittest.TestCase):
    def test_a_title_for_the_board(self):
        for description, title in (('Northwind Robotics, warehouse robots', 'Northwind Robotics'), ('Shop', 'Shop'),
                                   ('', 'corp'), ('x' * 41, 'corp'), (', what', 'corp'), ('One\nTwo', 'One')):
            self.assertEqual(executive.title('corp', description), title)

    def test_every_control_is_in_the_catalogue(self):
        known = kinds.catalogue()
        book = kinds.book()
        for about in book['kinds'].values():
            for framework, controls in about['controls'].items():
                for control in controls:
                    self.assertEqual(known[f'{framework} {control}'][1:], (control, book['controls'][control]))


def issue(key='a', score=90, first='2026-01-01T00:00:00Z', changes=(), **more):
    return {'id': key, 'title': key, 'host': f'{key}.test', 'score': score, 'exploited': False, 'owner': '',
            'hint': 'x', 'effort': 'days', 'controls': [], 'first_seen': first, 'until': None,
            'states': [[first, 'open'], *changes], **more}


def target(*issues, scans=('2026-01-01T00:00:00Z',), name='corp', **more):
    ran = {'ended': None, 'profile': 'standard', 'broken': False, 'failed': [], 'no_key': 0, 'blind': []}
    scans = [{**ran, **(s if isinstance(s, dict) else {'at': s})} for s in scans]
    return {'name': name, 'title': name, 'supplier': False, 'expires': None, 'expired': False, 'failed_scan': None,
            'unreadable': 0, 'issues': list(issues), 'scans': scans, 'paths': [], 'earlier_paths': [], **more}


def answer(*targets, now='2026-01-20T00:00:00Z'):
    return {'generated': now, 'controls': {}, 'targets': list(targets)}


@needs_node
class Counting(unittest.TestCase):
    def verdict(self, *targets, **options):
        return count(answer(*targets, **options), 'const m = read(answer); return verdict(moment(m, m.now), '
                                                  'trust(m, m.now, true));')

    def test_a_good_verdict_never_hides_a_gap(self):
        fresh = '2026-01-19T00:00:00Z'
        small = issue(score=20)
        self.assertEqual(self.verdict(target(small, scans=[fresh])), 'steady')
        for gap in (target(small, scans=[{'at': fresh, 'failed': ['crt']}]),
                    target(small, scans=[{'at': fresh, 'broken': True}]),
                    target(small, scans=['2025-12-01T00:00:00Z']), target(scans=[]),
                    target(small, scans=[fresh], failed_scan='2026-01-19T12:00:00Z'),
                    target(small, scans=[fresh], unreadable=1),
                    {**target(name='lost'), 'issues': None, 'scans': None, 'error': 'damaged'}):
            self.assertEqual(self.verdict(target(small, scans=[fresh], name='good'), gap), 'unsure')
        self.assertEqual(self.verdict(), 'unsure')
        # An earlier scan that failed is made good by a later one that ended well.
        self.assertEqual(self.verdict(target(scans=[fresh], failed_scan='2026-01-18T00:00:00Z')), 'steady')

    def test_urgent_and_late(self):
        fresh = ['2026-01-19T00:00:00Z']
        self.assertEqual(self.verdict(target(issue(score=80), scans=fresh)), 'act')
        self.assertEqual(self.verdict(target(issue(score=60), scans=fresh)), 'steady')  # 19 of 30 days
        self.assertEqual(self.verdict(target(issue(score=60), scans=fresh), now='2026-02-01T00:00:00Z'), 'watch')

    def test_fix_time_starts_again_when_a_problem_comes_back(self):
        back = issue(changes=[['2026-01-05T00:00:00Z', 'fixed'], ['2026-01-15T00:00:00Z', 'open']])
        found = count(answer(target(back)), 'const m = read(answer), x = moment(m, m.now); '
                                            'return [x.open[0].age, x.late.length, x.back.length];')
        self.assertEqual(found, [5, 0, 1])

    def test_closed_by_hand_is_not_counted_as_proven(self):
        closed = issue(changes=[['2026-01-10T00:00:00Z', 'closed']])
        found = count(answer(target(closed)), 'const m = read(answer), x = moment(m, m.now), s = series(m); return '
                      '[x.open.length, x.recent.length, x.closed.length, s.at(-1).fixed, median(x.fixed)];')
        self.assertEqual(found, [0, 0, 1, 0, None])

    def test_somebody_who_looked_while_a_scan_ran_did_not_see_its_results(self):
        corp = target(issue(first='2026-01-10T00:00:00Z'),
                      scans=['2026-01-01T00:00:00Z', {'at': '2026-01-10T00:00:00Z', 'ended': '2026-01-10T06:00:00Z'}])
        for hour, seen in ((3, 0), (7, 1)):
            found = count(answer(corp), f'const m = read(answer), at = new Date("2026-01-10T0{hour}:00:00Z").getTime();'
                                        ' return moment(m, (t) => seenBy(t, at)).open.length;')
            self.assertEqual(found, seen)

    def test_what_happened_since_the_last_scan_gets_a_day_of_its_own(self):
        fixed = issue(changes=[['2026-01-12T00:00:00Z', 'fixed']])
        days = 'return series(read(answer)).map((d) => [d.open, d.added, d.fixed]);'
        self.assertEqual(count(answer(target(fixed)), days), [[1, 0, 0], [0, 0, 1]])
        self.assertEqual(count(answer(target(issue())), days), [[1, 0, 0]])
        self.assertEqual(count(answer(target(scans=[])), days), [[0, 0, 0]])

    def test_the_problems_of_a_supplier_have_somebody_responsible(self):
        found = count(answer(target(issue(), supplier=True, name='them'), target(issue(), name='us')),
                      'const m = read(answer); return moment(m, m.now).unowned.map((i) => i.target.name);')
        self.assertEqual(found, ['us'])

    def test_what_ends_soon(self):
        accepted = {'changes': [['2026-01-02T00:00:00Z', 'accepted']]}
        found = count(answer(
            target(issue('soon', until='2026-02-01', **accepted), issue('later', until='2026-09-01', **accepted),
                   expires='2026-03-01'),
            target(name='far', expires='2027-01-01'), target(name='over', expires='2026-01-01', expired=True)),
            'const m = read(answer), e = ending(m, moment(m, m.now)); '
            'return [e.accepted.map((i) => i.id), e.permissions.map((t) => t.name)];')
        self.assertEqual(found, [['soon'], ['corp', 'over']])


@support.needs_postgres
class RollUp(ApiCase):
    def setUp(self):
        self.url = self.base + '/executive'

    def test_every_target_with_what_the_page_needs(self):
        found = self.get(self.url)
        self.assertEqual(found.keys(), {'generated', 'controls', 'targets', 'deadlines'})
        self.assertEqual([t['name'] for t in found['targets']], [REAL, SMALL, SUPPLIER])  # suppliers last
        self.assertEqual([t['supplier'] for t in found['targets']], [False, False, True])
        self.assertEqual(found['targets'][0]['title'], 'Northwind Robotics')
        for row in found['targets']:
            shown = self.get(f"{self.base}/targets/{row['name']}/state")
            self.assertEqual([i['id'] for i in row['issues']], [i['id'] for i in shown['issues']])
            self.assertEqual({i['id']: i['states'][-1][1] for i in row['issues']},
                             {i['id']: i['status'] for i in shown['issues']})
            self.assertEqual(len(row['scans']), len(shown['scans']))
            self.assertEqual(row['retire']['count'], len(shown['retire']))
            touched = {key for i in row['issues'] for key in i['controls']}
            self.assertEqual(len(touched), len(shown['controls']))
            self.assertLessEqual(touched, set(found['controls']))
            self.assertEqual({p['title'] for p in row['paths']}, {p['title'] for p in shown['paths']})

    @needs_node
    def test_the_page_counts_what_the_register_recorded(self):
        found = self.get(self.url)
        for row in found['targets']:
            shown = self.get(f"{self.base}/targets/{row['name']}/state")
            alone = {**found, 'targets': [row]}
            # The page has one more stop for today when somebody decided something after the day of the last scan.
            days = count(alone, 'return series(read(answer)).filter((d) => d.who.length)'
                                '.map((d) => [d.open, d.added, d.fixed]);')
            self.assertEqual(days, [[p['open'], p['new'], p['fixed']] for p in shown['trend']], row['name'])
            typical = count(alone, 'const m = read(answer); return median(moment(m, m.now).fixed);')
            self.assertEqual(typical, None if shown['time_to_fix'] is None else round(shown['time_to_fix']))

    @needs_node
    def test_every_link_into_assets_shows_the_hosts_it_counted(self):
        led = {}
        for tenant in (self.tenant, seed.SHAPES):
            person, base = self.person(tenant, 'viewer'), f'/api/tenants/{tenant}'
            answer = person.get(f'{base}/executive').json()
            names = [t['name'] for t in answer['targets'] if t.get('scans')]
            given = {
                'answer': {**answer, 'tenant': tenant},
                'states': {name: person.get(f'{base}/targets/{name}/state').json() for name in names},
                'services': {name: person.get(f'{base}/targets/{name}/services?limit=200&gone=yes&gone=no').json()['rows']
                             for name in names}}
            # The seed writes some rows by hand, for hosts that no scan has seen. Real rows come from the same scans.
            for name, rows in given['services'].items():
                known = {asset['host'] for asset in given['states'][name]['assets']}
                given['services'][name] = [row for row in rows if row['host'] in known]
            done = subprocess.run(['node', str(Path(__file__).with_name('executive_links.js')), UI.as_uri()],
                                  input=json.dumps(given), capture_output=True, text=True, timeout=60)
            self.assertEqual(done.returncode, 0, f'{tenant}: {done.stderr}')
            led |= {label: n for label, n in json.loads(done.stdout).items() if n}
        self.assertEqual(len(led), 5, led)  # each of them led somewhere, at one customer or the other

    def test_ownership_as_in_assets(self):
        real = self.get(self.url)['targets'][0]
        assets = self.get(self.real + '/state')['assets']
        whose = {state: {a['host'] for a in assets if a['mine']['state'] == state and a['last_seen']}
                 for state in ('vendor', 'unsure', 'rejected')}
        self.assertEqual(set(real['vendor']['some']), whose['vendor'])
        self.assertEqual(real['unsure']['count'], sum(a['mine']['review'] for a in assets))
        self.assertEqual((real['systems'], real['rejected']), (sum(bool(a['last_seen']) for a in assets), 0))
        host = real['retire']['some'][0]['host']
        self.post(self.real + '/assets', {'hosts': [host], 'mine': 'no'})
        after = self.get(self.url)['targets'][0]
        self.post(self.real + '/assets', {'hosts': [host], 'mine': ''})
        self.assertEqual((after['systems'], after['rejected']), (real['systems'] - 1, 1))
        self.assertNotIn(host, [row['host'] for row in after['retire']['some']])

    def test_a_decision_shows_at_once(self):
        ours = self.get(self.url)['targets'][0]['issues']
        key = next(i['id'] for i in ours if i['states'][-1][1] == 'open')
        self.post(f'{self.real}/issues/{key}', {'action': 'close', 'reason': 'shut down'})
        self.addCleanup(self.post, f'{self.real}/issues/{key}', {'action': 'reopen'})
        after = next(i for i in self.get(self.url)['targets'][0]['issues'] if i['id'] == key)
        self.assertEqual(after['states'][-1][1], 'closed')

    def test_nothing_of_another_customer(self):
        """Another customer has targets of the same names. Each sees only their own decisions."""
        other, ids = seed.CUSTOMER, self.seed[seed.CUSTOMER]
        stranger = self.person(other, 'viewer')
        mark = 'Only for the first customer'
        self.post(f"{self.real}/issues/{ids['issue']}", {'action': 'assign', 'owner': mark})
        self.addCleanup(self.post, f"{self.real}/issues/{ids['issue']}", {'action': 'assign', 'owner': ''})
        self.assertIn(mark, self.owner.get(self.url).text)
        theirs = stranger.get(f'/api/tenants/{other}/executive')
        self.assertEqual(theirs.status_code, 200)
        self.assertNotIn(mark, theirs.text)
        for path in ('/executive', '/executive/visit'):
            ask = stranger.get if path == '/executive' else stranger.post
            self.assertRefused(ask(self.base + path, **({} if path == '/executive' else {'json': {}})), 404, 'not_found')

    def test_a_viewer_may_read_it(self):
        self.assertEqual(self.person(self.tenant, 'viewer').get(self.url).status_code, 200)

    def test_it_comes_from_what_was_kept(self):
        self.get(self.url)
        with mock.patch.object(state, '_build', side_effect=AssertionError('built again')):
            self.get(self.url)

    def test_what_takes_too_long_waits_for_the_next_look(self):
        self.admin.execute('DELETE FROM easm.target_states WHERE tenant=%s', (self.tenant,))
        store = self.app.state.store

        def look():
            return whole.shown(lambda: db.scope(self.app.state.app_pool, tenant=self.tenant), store, self.tenant,
                               seconds=0)['targets']

        for left in (2, 1, 0):  # every look gets one further
            rows = look()
            self.assertEqual(sum(row.get('waiting', False) for row in rows), left)
            self.assertEqual([row for row in rows if row.get('waiting') and 'issues' in row], [])  # no half answers

    def test_building_holds_no_connection(self):
        self.admin.execute('DELETE FROM easm.target_states WHERE tenant=%s', (self.tenant,))
        with self.idle(state.view, 'body') as build:
            self.get(self.url)
        self.assertEqual(build.call_count, 3)

    def test_one_broken_permission_hides_only_itself(self):
        real = state._scope

        def broken(name, known):
            if name == SMALL:
                raise state.KitError('the permission is damaged')
            return real(name, known)

        with mock.patch.object(state, '_scope', broken):
            rows = {t['name']: t for t in self.get(self.url)['targets']}
        self.assertEqual(rows[SMALL]['error'], 'the permission is damaged')
        self.assertIn('issues', rows[REAL])

    def test_a_scan_that_failed_is_told(self):
        for status, told in (('failed', True), ('stopped', True), ('done', False)):
            self.admin.execute(
                "INSERT INTO easm.scan_jobs(tenant, target, kind, profile, grant_id, actor, status, ended_at) "
                "SELECT tenant, target, 'scan', 'passive', max(id), 'x', %s, now() FROM easm.scan_grants "
                "WHERE tenant=%s AND target=%s GROUP BY 1, 2", (status, self.tenant, REAL))
            self.assertEqual(self.get(self.url)['targets'][0]['failed_scan'] is not None, told, status)

    def visit(self, person):
        return self.ok(person.post(self.url + '/visit', json={}))['since']

    def test_the_last_visit(self):
        one, two = self.person(self.tenant, 'viewer'), self.person(self.tenant, 'viewer')
        self.assertIsNone(self.visit(one))
        self.assertIsNone(self.visit(one))  # a reload is the same visit
        self.admin.execute("UPDATE easm.visits SET seen_at='2026-01-02T03:04:05Z' WHERE user_id=%s", (one.id,))
        self.assertEqual(self.visit(one), '2026-01-02T03:04:05Z')
        self.assertEqual(self.visit(one), '2026-01-02T03:04:05Z')
        self.assertIsNone(self.visit(two))  # each member has their own
        self.ok(self.owner.delete(f'{self.base}/members/{one.id}'))
        self.assertEqual(self.admin.execute('SELECT count(*) FROM easm.visits WHERE user_id=%s', (one.id,)).fetchone(),
                         (0,))


@support.needs_postgres
class Visits(unittest.TestCase):
    def test_a_member_sees_no_visit_of_a_colleague(self):
        import psycopg

        t = support.new_tenant()
        with psycopg.connect(support.database()['admin'], autocommit=True) as admin:
            ann, bob = (admin.execute("INSERT INTO easm.users(email, password_hash) VALUES(%s,'x') RETURNING id",
                                      (f'{name}@{t}.test',)).fetchone()[0] for name in ('ann', 'bob'))
            for user in (ann, bob):
                admin.execute("INSERT INTO easm.memberships(tenant, user_id, role) VALUES(%s,%s,'viewer')", (t, user))
                admin.execute('INSERT INTO easm.visits(tenant, user_id) VALUES(%s,%s)', (t, user))
        with db.pool(support.database()['app'], min_size=1, max_size=1) as pool:
            with db.scope(pool, tenant=t, user=ann) as conn:
                self.assertEqual(conn.execute('SELECT user_id FROM visits').fetchall(), [(ann,)])
                self.assertEqual(conn.execute('UPDATE visits SET seen_at=now() WHERE user_id=%s', (bob,)).rowcount, 0)
            with db.scope(pool, tenant=t) as conn:
                self.assertEqual(conn.execute('SELECT count(*) FROM visits').fetchone(), (0,))


if __name__ == '__main__':
    unittest.main()
