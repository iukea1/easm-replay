"""The State of a target from the database: what makes it old, who may see it, and what people change."""
import contextlib
import datetime as dt
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import support
from easm import db, integrations, replay, runs, state, targets
from easm.evidence import LocalEvidence
from easm.recon import KitError, jpeg, view
from test_recon_view import PERMISSION, host, picture, problem, site

NOW = dt.datetime(2026, 1, 20, 12, tzinfo=dt.timezone.utc)
FIRST, SECOND, THIRD = (f'corp.standard.2026011{n}-000000' for n in (1, 2, 3))
SHOTS = 'gowitness/screenshots'
ME = ('jo@corp.test', None)


class Recent(unittest.TestCase):
    def test_the_oldest_go_first(self):
        kept = state._Recent(2)
        kept.put(('a', 1), 'x')
        kept.put(('b', 1), 'y')
        self.assertEqual(kept.get(('a', 1)), 'x')  # used, so now 'y' is the oldest
        kept.put(('a', 2), 'z')
        self.assertEqual(list(kept.kept), [('a', 1), ('a', 2)])
        self.assertIsNone(kept.get(('b', 1)))

    def test_heavy_values_take_more_room(self):
        kept = state._Recent(100, room=10, weigh=len)
        for n in range(5):
            kept.put(('a', n), 'xxxx')
        self.assertEqual((list(kept.kept), kept.weight), ([('a', 3), ('a', 4)], 8))
        kept.put(('a', 4), 'x')
        self.assertEqual(kept.weight, 5)
        kept.put(('a', 5), 'x' * 11)  # more than all of the room
        self.assertEqual((list(kept.kept), kept.weight), ([('a', 3), ('a', 4)], 5))  # and the others stay
        kept.put(('a', 6), 'x', 10)  # the caller knows better
        self.assertEqual((list(kept.kept), kept.weight), ([('a', 6)], 10))

    def test_signatures_belong_to_one_tenant(self):
        with mock.patch.object(state, '_signs', state._Recent(10)):
            ours, theirs = state._Signs('ours'), state._Signs('theirs')
            ours['run', 'a.jpeg'] = (True, b'sign')
            ours['run', 'b.jpeg'] = (False, None)
            self.assertEqual(ours.get(('run', 'a.jpeg')), (True, b'sign'))
            self.assertIsNone(ours.get(('run', 'b.jpeg')))
            self.assertIsNone(theirs.get(('run', 'a.jpeg')))


@support.needs_postgres
class Case(unittest.TestCase):
    def setUp(self):
        import psycopg

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.store = LocalEvidence(self.root / 'evidence')
        self.admin = psycopg.connect(support.database()['admin'], autocommit=True)
        self.addCleanup(self.admin.close)
        self.admin.execute('SET search_path=easm,public')
        self.t, self.conn = self.tenant()

    def tenant(self):
        t = support.new_tenant('state')
        conn = db.connect(support.database()['app'], t)
        self.addCleanup(conn.close)
        targets.create(conn, t, 'corp', 'Corp', 'owned', *ME)
        targets.grant(conn, t, 'corp', PERMISSION, *ME)
        return t, conn

    def scan(self, name, *events, t=None, refresh=True, manifest=None, files=None):
        """One scan folder, all the way through the evidence store and the pipeline."""
        t = t or self.t
        folder = self.root / t / name
        folder.mkdir(parents=True)
        start = {'type': 'SCAN', 'data_json': {'status': 'STARTING', 'preset': {'modules': ['git', 'http', 'crt']}}}
        rows = [start, host('corp.test', module='SEED'), *events, {'type': 'SCAN', 'data_json': {'status': 'FINISHED'}}]
        rows = [{'timestamp': 1768435200, 'scan': 'SCAN:x', **row} for row in rows]
        (folder / 'output.json').write_text(''.join(json.dumps(row) + '\n' for row in rows))
        (folder / 'scan.log').write_text('2026-01-01 00:00:00,000 [INFO] bbot.scanner scanner.py:1 Starting\n')
        (folder / 'kit.json').write_text(json.dumps({'modules': ['certificate'], 'findings': [], 'failed': {}}))
        for path, data in (files or {}).items():
            (folder / path).parent.mkdir(parents=True, exist_ok=True)
            (folder / path).write_bytes(data)
        with db.connect(support.database()['worker'], t) as conn:
            runs.store_run(conn, self.store, t, 'corp', folder, manifest or {})
            if refresh:
                self.assertEqual(runs.refresh(conn, self.store, t)['reason'], '')

    def state(self, now=NOW, conn=None, t=None):
        return state.state(conn or self.conn, self.store, t or self.t, 'corp', now)

    @contextlib.contextmanager
    def builds(self):
        """How often a State is made anew inside of the block, as a list with an entry for each time."""
        made, real = [], view.body
        with mock.patch.object(view, 'body', lambda ws: made.append(ws.target) or real(ws)):
            yield made

    def record(self, kind, change, conn=None, t=None):
        return state.change_record(conn or self.conn, t or self.t, 'corp', kind, change, *ME, 'record_changed', {})

    def audit(self):
        return self.conn.execute('SELECT action, actor, detail FROM audit_log WHERE tenant=%s ORDER BY id DESC LIMIT 1',
                                 (self.t,)).fetchone()


class Hosts(Case):
    def test_a_host_says_whether_it_has_a_service(self):
        """The page keeps a section for those without. Only here is it known: software and issues bring ports, too."""
        def on(name, kind, data, **more):
            return {**host(name), 'type': kind, 'data_json': data, 'uuid': f'{kind}:{name}', **more}

        self.scan(FIRST, site('www.corp.test'), host('bare.corp.test'), host('git.corp.test'), problem('git.corp.test'),
                  on('soft.corp.test', 'TECHNOLOGY', {'technology': 'jetty', 'url': 'http://soft.corp.test:8080/'}),
                  on('loose.corp.test', 'TECHNOLOGY', {'technology': 'openssh'}))
        shown = {asset['host']: asset for asset in self.state()['assets']}
        rows = {name for name, in self.conn.execute('SELECT host FROM services WHERE tenant=%s', (self.t,))}
        self.assertEqual(rows, {'www.corp.test', 'git.corp.test', 'soft.corp.test'})
        self.assertEqual({name for name, asset in shown.items() if asset['listed']}, rows)
        self.assertIn('bare.corp.test', shown)
        self.assertEqual(shown['soft.corp.test']['ports'], [])

    def test_a_host_whose_services_are_gone_is_not_one_without_a_port(self):
        """A scan did see a port there. The list leaves it out, and the line about gone services opens it."""
        self.scan(FIRST, host('www.corp.test'), site('www.corp.test'), host('git.corp.test'), site('git.corp.test'))
        self.scan(SECOND, host('www.corp.test'), site('www.corp.test'), host('git.corp.test'))
        shown = {asset['host']: asset['listed'] for asset in self.state()['assets']}
        self.assertEqual((shown['www.corp.test'], shown['git.corp.test']), (True, True))
        self.assertEqual(self.conn.execute("SELECT host FROM services WHERE tenant=%s AND NOT present", (self.t,)).fetchall(),
                         [('git.corp.test',)])


class Cache(Case):
    def setUp(self):
        super().setUp()
        self.scan(FIRST, host('www.corp.test', 'corp.test'), site('www.corp.test'), problem('www.corp.test'))
        self.before = self.state()
        self.issue = self.before['issues'][0]['id']

    def changed(self, at=NOW):
        """The new State. Fails if the old one would have been shown again."""
        with self.builds() as made:
            now = self.state(at)
            self.assertEqual(self.state(at), now)
        self.assertEqual(len(made), 1)
        return now

    def test_nothing_changed(self):
        with self.builds() as made:
            again = self.state()
        self.assertEqual(made, [])
        self.assertEqual(again, self.before)  # it went through jsonb
        later = self.state(NOW + dt.timedelta(hours=1))
        self.assertEqual({**later, 'generated': ''}, {**self.before, 'generated': ''})

    def test_a_new_run(self):
        self.scan(SECOND, host('new.corp.test', 'corp.test'), site('www.corp.test'), problem('www.corp.test'))
        now = self.changed()
        self.assertEqual([row['name'] for row in now['scans']], [SECOND, FIRST])
        self.assertIn('new.corp.test', now['changes']['new']['hosts'])

    def test_a_proof_of_fix(self):
        self.scan('corp.verify-standard.20260112-000000', refresh=False,
                  manifest={'issue_id': self.issue, 'result': 'gone', 'detail': '404', 'at': '2026-01-12T00:00:00Z'})
        self.assertEqual(self.changed()['issues'][0]['status'], 'fixed')

    def test_a_decision(self):
        state.act(self.conn, self.t, 'corp', self.issue, 'assign', {'owner': 'Kim'}, *ME, NOW)
        self.assertEqual(self.changed()['issues'][0]['owner'], 'Kim')

    def test_a_decision_that_was_made_first_and_committed_last(self):
        # The ids are given out before the commit, so the highest one alone would miss this.
        with db.connect(support.database()['app'], self.t) as slow:
            with slow.transaction():
                state.act(slow, self.t, 'corp', self.issue, 'assign', {'owner': 'Slow'}, *ME, NOW)
                state.act(self.conn, self.t, 'corp', self.issue, 'note', {'text': 'fast'}, *ME, NOW)
                self.assertEqual(self.changed()['issues'][0]['owner'], '')
        self.assertEqual(self.changed()['issues'][0]['owner'], 'Slow')

    def test_every_kind_of_record(self):
        rule = 'rules:\n- id: hello\n  title: Says hello\n  severity: LOW\n  find: {title: Hello}\n'
        shown = {
            'owners': ({'*.corp.test': 'Web'}, lambda s: s['issues'][0]['owner']),
            'assets': ({'www.corp.test': {'mine': 'yes', 'tags': ['shop'], 'at': '2026-01-01'}}, lambda s: s['assets']),
            'family': ({'rejected': ['other.test'], 'companies': []}, None),
            'cloud': ({}, None), 'tickets': ({}, None), 'feed': ({'sent': 1}, None), 'rules': ({'text': rule}, None)}
        self.assertEqual(set(shown), set(state.RECORDS))
        for kind, (body, part) in shown.items():
            with self.subTest(kind):
                old = self.state()
                self.record(kind, lambda record: {})  # it appears, then it changes
                self.changed()
                self.record(kind, lambda record: body)
                now = self.changed()
                if part:
                    self.assertNotEqual(part(now), part(old))

    def test_a_new_permission(self):
        targets.grant(self.conn, self.t, 'corp', {**PERMISSION, 'targets': ['corp.test', 'other.test']}, *ME)
        self.assertEqual(self.changed()['target']['targets'], ['corp.test', 'other.test'])

    def test_the_permission_of_another_target(self):
        targets.create(self.conn, self.t, 'shop', '', 'owned', *ME)
        targets.grant(self.conn, self.t, 'shop', {**PERMISSION, 'targets': ['shop.test']}, *ME)
        self.changed()
        targets.archive(self.conn, self.t, 'shop', *ME)
        self.changed()

    def test_the_date(self):
        now = dt.datetime.now(dt.timezone.utc)  # the database says when a decision was made
        until = now + dt.timedelta(days=1)
        fields = {'until': until.date().isoformat(), 'reason': 'known'}
        state.act(self.conn, self.t, 'corp', self.issue, 'accept', fields, *ME, now)
        for day, status in ((now, 'accepted'), (until, 'accepted'), (until + dt.timedelta(days=1), 'open')):
            self.assertEqual(self.changed(day)['issues'][0]['status'], status)

    def test_companies_come_from_the_shared_list(self):
        from easm.recon import family

        self.addCleanup(self.admin.execute, "DELETE FROM public_lists")
        self.admin.execute("DELETE FROM public_lists")
        with self.assertRaisesRegex(KitError, "not been downloaded"):
            state.companies(self.conn)
        body = {"links": [[1, 2, "", ""]],
                "companies": [[1, "Acme", "acme", "https://acme.test/", ""], [2, "Fox", "fox", "https://fox.test/", ""]]}
        self.admin.execute("INSERT INTO public_lists(name, body) VALUES('companies', %s::jsonb)", (json.dumps(body),))
        found = family.look_up({}, "Acme", state.companies(self.conn))
        self.assertEqual([row["name"] for row in found["companies"]], ["Acme", "Fox"])

    def test_public_lists(self):
        self.addCleanup(self.admin.execute, 'DELETE FROM public_lists')
        for name, body in (('intel', {'kev': {'at': '2026-01-19T00:00:00Z', 'exploited': {}}}), ('ranges', {})):
            for _ in range(2):  # it appears, then it is replaced
                self.admin.execute('INSERT INTO public_lists VALUES(%s,%s::jsonb,clock_timestamp()) ON CONFLICT (name) '
                                   'DO UPDATE SET updated_at=clock_timestamp()', (name, json.dumps(body)))
                now = self.changed()
        self.assertNotEqual(now['intel_updated'], self.before['intel_updated'])

    def test_another_version_of_the_code(self):
        with mock.patch.object(state, '_code', lambda: 'newer'):
            self.changed()

    def test_a_permission_is_understood_once(self):
        state._scopes.kept.clear()
        with mock.patch.object(state.scope, 'parse', side_effect=state.scope.parse) as parse:
            for _ in range(3):
                self.state()
                state.overview(self.conn, self.store, self.t, NOW)
            self.assertEqual(parse.call_count, 1)
            self.admin.execute("UPDATE tenants SET max_intensity='passive' WHERE id=%s", (self.t,))
            self.assertEqual(self.state()['target']['max_intensity'], 'passive')
            self.admin.execute("UPDATE tenants SET max_intensity='standard' WHERE id=%s", (self.t,))
            self.assertEqual(self.state()['target']['max_intensity'], 'standard')
        self.assertEqual({key[0] for key in state._scopes.kept}, {self.t})
        self.assertLessEqual(state._scopes.weight, state._scopes.room)

    def test_a_run_weighs_as_much_as_its_text(self):
        state._snapshots.kept.clear()
        state._snapshots.weight = 0
        long = problem('www.corp.test')
        long['data_json'] = {**long['data_json'], 'description': 'x' * 2**20}
        self.scan(SECOND, site('www.corp.test'), long)
        self.state()
        self.assertGreater(state._snapshots.weight, 1024)

    def test_closed_while_a_scan_ran_that_shows_it(self):
        now = dt.datetime.now(dt.timezone.utc)
        state.act(self.conn, self.t, 'corp', self.issue, 'close', {'reason': 'done'}, *ME, now)
        begun, ended = now - dt.timedelta(hours=1), now + dt.timedelta(hours=1)
        self.assertEqual(self.changed(now)['issues'][0]['status'], 'fixed')
        self.scan(f'corp.standard.{begun:%Y%m%d-%H%M%S}', site('www.corp.test'), problem('www.corp.test'),
                  manifest={'ended': ended.isoformat(timespec='seconds')})
        self.assertEqual(self.changed(ended)['issues'][0]['status'], 'open')

    # These are read each time, so there is nothing that could be old, and no work either.

    def told(self, key):
        with self.builds() as made:
            found = self.state()['target'][key]
            self.assertEqual(state.overview(self.conn, self.store, self.t, NOW)[0][key], found)
        self.assertEqual(made, [])
        return found

    def test_a_stop_and_a_resume(self):
        self.assertFalse(self.told('stopped'))
        for target in ('corp', None):
            targets.stop(self.conn, self.t, target, *ME)
            self.assertEqual((self.told('stopped'), self.told('can_scan')), (True, False))
            targets.resume(self.conn, self.t, target, *ME)
            self.assertFalse(self.told('stopped'))
        self.addCleanup(self.admin.execute, 'DELETE FROM platform_stop')
        self.admin.execute("INSERT INTO platform_stop(actor) VALUES('operator')")
        self.assertTrue(self.told('stopped'))

    def test_a_proof(self):
        """It also decides whose the names are, so the State is built again, but not for every daily check."""
        def name():
            return next(a['mine']['name'] for a in self.state()['assets'] if a['host'] == 'www.corp.test')

        self.assertEqual((self.told('unproven'), self.told('can_scan'), name()), (['corp.test'], False, 'unsure'))
        proof = targets.ask_proof(self.conn, self.t, 'corp.test')
        self.told('unproven')
        targets.check_proof(self.conn, self.t, 'corp.test', lambda name: [proof['token']])
        with self.builds() as made:
            self.assertEqual(name(), 'yours')
        self.assertEqual(len(made), 1)
        targets.check_proof(self.conn, self.t, 'corp.test', lambda name: [proof['token']])
        self.assertEqual((self.told('unproven'), self.told('can_scan')), ([], True))

    def test_an_integration(self):
        from cryptography.fernet import Fernet

        with mock.patch.dict(os.environ, {integrations.KEY: Fernet.generate_key().decode()}):
            self.assertIsNone(self.told('tickets'))
            integrations.save(self.conn, self.t, 'github', {'repository': 'a/b', 'token': 'x' * 40}, *ME)
            self.assertEqual(self.told('tickets'), 'GitHub')
            integrations.delete(self.conn, self.t, 'github', *ME)
            self.assertIsNone(self.told('tickets'))

    def test_the_operators_limit(self):
        self.admin.execute("UPDATE tenants SET max_intensity='passive' WHERE id=%s", (self.t,))
        self.assertEqual(self.told('max_intensity'), 'passive')


class Building(Case):
    def test_a_target_without_scans_or_permission(self):
        targets.create(self.conn, self.t, 'empty', 'Nothing yet', 'supplier', *ME)
        for _ in range(2):
            found = state.state(self.conn, self.store, self.t, 'empty', NOW)
            self.assertEqual((found['issues'], found['target']['can_scan']), ([], False))
        self.assertEqual([row['name'] for row in state.overview(self.conn, self.store, self.t, NOW)], ['corp', 'empty'])

    def test_a_demo_is_the_same_in_every_process(self):
        self.admin.execute("INSERT INTO targets(tenant,id,demo,created_at) "
                           "VALUES(%s,'story',true,'2026-01-02 03:04:05Z')",
                           (self.t,))
        found = []
        for _ in range(2):
            state._story.cache_clear()  # as in a new process
            self.admin.execute('DELETE FROM target_states WHERE tenant=%s', (self.t,))
            found.append(state.state(self.conn, self.store, self.t, 'story', NOW))
        self.assertEqual(found[0]['intel_updated'], '2026-01-02T03:04:05Z')
        self.assertEqual(found[0], found[1])

    def test_unknown_and_archived_targets(self):
        with self.assertRaises(LookupError):
            state.state(self.conn, self.store, self.t, 'nobody', NOW)
        targets.archive(self.conn, self.t, 'corp', *ME)
        for work in (lambda: self.state(), lambda: state.workspace(self.conn, self.store, self.t, 'corp', NOW),
                     lambda: self.record('owners', dict),
                     lambda: state.act(self.conn, self.t, 'corp', 'x', 'reopen', {}, *ME)):
            with self.assertRaises(LookupError):
                work()

    def test_a_scan_that_cannot_be_read_is_a_blind_spot(self):
        self.scan(FIRST, problem('www.corp.test'))
        real = runs.snapshot

        def snapshot(conn, store, t, run, manifest):
            if run == SECOND:
                raise KitError('strange')
            return real(conn, store, t, run, manifest)

        with mock.patch.object(runs, 'snapshot', snapshot):
            self.scan(SECOND, refresh=False)
            with db.connect(support.database()['worker'], self.t) as conn:
                p = runs.refresh(conn, self.store, self.t)['projection']
        self.assertEqual(self.state()['health']['blind'], [])  # nobody promoted it, so people see the old inventory
        replay.promote(self.conn, self.t, p, allow_quarantine=True)
        found = self.state()
        self.assertIn('1 scan(s) could not be read', found['health']['blind'])
        self.assertEqual(found['issues'][0]['status'], 'open')

    def test_no_connection_is_held_while_computing(self):
        self.scan(FIRST, problem('www.corp.test'))
        opened, real = [], view.body

        @contextlib.contextmanager
        def connection():
            opened.append(1)
            yield self.conn
            opened.pop()

        def body(ws):
            self.assertEqual(opened, [])
            return real(ws)

        with mock.patch.object(view, 'body', body):
            self.assertEqual(state.fresh(connection, self.store, self.t, 'corp', NOW)['target']['open'], 1)
        self.assertEqual(opened, [])

    def test_many_who_ask_at_once_cause_one_build(self):
        self.scan(FIRST, problem('www.corp.test'))
        found = []
        with db.pool(support.database()['app'], max_size=4) as pool, self.builds() as made:
            def ask():
                found.append(state.fresh(lambda: db.scope(pool, tenant=self.t), self.store, self.t, 'corp', NOW))

            threads = [threading.Thread(target=ask) for _ in range(8)]
            [thread.start() for thread in threads]
            [thread.join(30) for thread in threads]
        self.assertEqual((len(found), len(made)), (8, 1))
        self.assertTrue(all(one == found[0] for one in found))

    def test_the_overview_shows_what_it_knows_when_there_is_no_time(self):
        self.scan(FIRST, problem('www.corp.test'))
        (row,) = state.overview(self.conn, self.store, self.t, NOW, seconds=0)
        self.assertEqual((row['open'], row['stale']), (0, True))
        (row,) = state.overview(self.conn, self.store, self.t, NOW)
        self.assertEqual((row['open'], row.get('stale')), (1, None))

    def test_one_broken_permission_does_not_hide_the_others(self):
        targets.create(self.conn, self.t, 'broken', '', 'owned', *ME)
        self.admin.execute("INSERT INTO scan_grants(tenant,target,body,actor) VALUES(%s,'broken','{}','a')", (self.t,))
        rows = {row['name']: row for row in state.overview(self.conn, self.store, self.t, NOW)}
        self.assertEqual(set(rows), {'corp', 'broken'})
        self.assertIn('missing', rows['broken']['error'])
        with self.assertRaises(KitError):
            state.state(self.conn, self.store, self.t, 'broken', NOW)

    def pictures(self):
        """Two scans of a page that looks different now."""
        shots = Path(jpeg.__file__).parent / 'demo_shots'
        file = f'{SHOTS}/a.jpeg'
        for name, shot in ((FIRST, 'booking.jpg'), (SECOND, 'defaced.jpg')):
            self.scan(name, site('www.corp.test'), picture('www.corp.test', file),
                      files={file: (shots / shot).read_bytes()})
        return file

    def test_each_picture_is_read_once(self):
        file, read = self.pictures(), []
        real = runs.read_file
        with mock.patch.object(runs, 'read_file', lambda *a: read.append(a[3:]) or real(*a)):
            (row,) = self.state()['visual']
            self.record('owners', lambda record: {'*.corp.test': 'Web'})
            self.assertEqual(self.state()['visual'], [row])
        self.assertEqual(sorted(read), [(FIRST, file), (SECOND, file)])
        self.assertEqual(row['after']['src'], f'/api/tenants/{self.t}/targets/corp/shots/{SECOND}/{file}')

    def test_a_picture_that_cannot_be_read_is_tried_again(self):
        self.pictures()
        with mock.patch.object(runs, 'read_file', side_effect=runs.Unreadable('no answer')) as read, \
                self.assertLogs(state.log, 'WARNING'):
            self.assertEqual(self.state()['visual'], [])
            self.assertEqual(read.call_count, 1)  # a store that is down is not asked for each one
        self.assertEqual(len(self.state()['visual']), 1)


class Isolation(Case):
    def setUp(self):
        super().setUp()
        self.other, self.theirs = self.tenant()
        self.scan(FIRST, host('ours.corp.test'), problem('ours.corp.test'))
        self.scan(FIRST, host('theirs.corp.test'), problem('theirs.corp.test'), t=self.other)

    def both(self):
        return self.state(), self.state(conn=self.theirs, t=self.other)

    def test_equal_names_share_nothing(self):
        for _ in range(2):  # built, then from the cache
            ours, theirs = self.both()
            self.assertIn('ours.corp.test', json.dumps(ours))
            self.assertNotIn('theirs.corp.test', json.dumps(ours))
            self.assertNotIn('ours.corp.test', json.dumps(theirs))
        kept = [key for key in state._snapshots.kept if key[0] in (self.t, self.other)]
        self.assertEqual({(key[0], key[2]) for key in kept}, {(self.t, FIRST), (self.other, FIRST)})
        for key in kept:
            seen = state._snapshots.get(key).snapshot.hosts
            self.assertEqual('ours.corp.test' in seen, key[0] == self.t)

    def test_records_and_decisions_stay_with_their_tenant(self):
        ours, before = self.both()
        self.record('owners', lambda record: {'*.corp.test': 'Ours'})
        state.act(self.conn, self.t, 'corp', ours['issues'][0]['id'], 'note', {'text': 'secret'}, *ME, NOW)
        with self.builds() as made:
            self.assertEqual(self.state(conn=self.theirs, t=self.other), before)
        self.assertEqual(made, [])
        made = self.record('owners', lambda record: {**record, 'x.corp.test': 'Theirs'}, self.theirs, self.other)
        self.assertEqual(made, {'x.corp.test': 'Theirs'})

    def test_the_other_targets_are_the_tenants_own(self):
        targets.create(self.theirs, self.other, 'shop', '', 'owned', *ME)
        targets.grant(self.theirs, self.other, 'shop', {**PERMISSION, 'targets': ['shop.test']}, *ME)
        self.assertEqual(state.workspace(self.conn, self.store, self.t, 'corp', NOW).others, [])
        (shop,) = state.workspace(self.theirs, self.store, self.other, 'corp', NOW).others
        self.assertEqual(shop.name, 'shop')

    def test_a_connection_of_one_tenant_cannot_ask_for_another(self):
        self.both()
        issue = self.state(conn=self.theirs, t=self.other)['issues'][0]['id']
        for work in (lambda: self.state(conn=self.conn, t=self.other),
                     lambda: state.workspace(self.conn, self.store, self.other, 'corp', NOW),
                     lambda: self.record('owners', dict, self.conn, self.other),
                     lambda: state.act(self.conn, self.other, 'corp', issue, 'note', {'text': 'x'}, *ME, NOW),
                     lambda: state.act(self.conn, self.t, 'corp', issue, 'note', {'text': 'x'}, *ME, NOW)):
            with self.assertRaises(LookupError):
                work()
        self.assertEqual(state.overview(self.conn, self.store, self.other, NOW), [])


class Changes(Case):
    def test_concurrent_changes_lose_nothing(self):
        failed = []

        def add(worker):
            try:
                with db.connect(support.database()['app'], self.t) as conn:
                    for n in range(10):
                        self.record('owners', lambda record: {**record, f'h{worker}-{n}.corp.test': 'Kim'}, conn)
            except Exception as problem:
                failed.append(problem)

        threads = [threading.Thread(target=add, args=(worker,)) for worker in range(8)]
        [thread.start() for thread in threads]
        [thread.join(60) for thread in threads]
        self.assertEqual(failed, [])
        body, version = self.conn.execute('SELECT body, version FROM target_records WHERE tenant=%s',
                                          (self.t,)).fetchone()
        self.assertEqual((len(body), version), (80, 80))
        self.assertEqual(self.conn.execute("SELECT count(*) FROM audit_log WHERE tenant=%s AND action='record_changed'",
                                           (self.t,)).fetchone()[0], 80)

    def test_a_refused_change_leaves_no_trace(self):
        def refuse(record):
            raise KitError('no')

        entries = self.audit()
        for change in (refuse, lambda record: {'a': 'b\0'}, lambda record: {'a': '\ud800'}):
            with self.assertRaises(KitError):
                self.record('owners', change)
        looks = {'a': '\\u0000'}  # six characters, not one
        self.assertEqual(self.record('owners', lambda record: looks), looks)
        with self.assertRaises(KitError):
            self.record('owners', refuse)
        kept = self.conn.execute('SELECT body, version FROM target_records WHERE tenant=%s', (self.t,)).fetchall()
        self.assertEqual(kept, [(looks, 1)])
        self.assertEqual(entries[0], 'permission_granted')
        self.assertEqual(self.audit(), ('record_changed', 'jo@corp.test', {'target': 'corp'}))
        with self.assertRaises(ValueError):
            self.record('secrets', dict)

    def test_only_known_issues_can_be_decided(self):
        def decisions():
            return self.conn.execute('SELECT count(*) FROM issue_decisions WHERE tenant=%s', (self.t,)).fetchone()[0]

        self.scan(FIRST, problem('www.corp.test'))
        for _ in range(2):  # without a State in the cache, then with one
            for issue in ('0' * 12, '', '$', '" || true', 'x' * 5000):
                with self.assertRaises(LookupError):
                    state.act(self.conn, self.t, 'corp', issue, 'note', {'text': 'x'}, *ME, NOW)
            known = self.state()['issues'][0]['id']
        for action, fields in (('delete', {}), ('accept', {}), ('note', {'text': ' '})):
            with self.assertRaises(KitError):
                state.act(self.conn, self.t, 'corp', known, action, fields, *ME, NOW)
        self.assertEqual((decisions(), self.audit()[0]), (0, 'projection_promoted'))

    def test_a_decision_and_its_trace(self):
        self.scan(FIRST, problem('www.corp.test'))
        issue = self.state()['issues'][0]
        self.assertIsNone(state.act(self.conn, self.t, 'corp', issue['id'], 'reopen', {}, *ME, NOW))  # it is open
        made = state.act(self.conn, self.t, 'corp', issue['id'], 'close', {'reason': 'off', 'more': 1}, *ME, NOW)
        self.assertEqual((made['fields'], made['actor']), ({'reason': 'off'}, 'jo@corp.test'))
        detail = {'target': 'corp', 'issue': issue['id'], 'name': issue['name'], 'action': 'close',
                  'fields': {'reason': 'off'}}
        self.assertEqual(self.audit(), ('issue_decided', 'jo@corp.test', detail))
        now = self.state(dt.datetime.now(dt.timezone.utc))['issues'][0]
        self.assertEqual((now['status'], now['history'][-1]['actor']), ('fixed', 'jo@corp.test'))
        self.assertIsNone(state.act(self.conn, self.t, 'corp', issue['id'], 'close', {'reason': 'again'}, *ME))


if __name__ == '__main__':
    unittest.main()
