"""`easm-admin accuracy`: one tenant's target, read only, inside tenant isolation."""
import io
import json
import unittest
from unittest import mock

import support
from easm import admin, db, state
from test_admin import run
from test_recon_accuracy import line, said, scoring
from test_state import FIRST, Case, host, site


@support.needs_postgres
class Command(Case):
    def setUp(self):
        super().setUp()
        self.answer(self.t, self.conn, {'www.corp.test': said('no', ['Vendor'])})

    def answer(self, t, conn, record):
        found = [event for name in ('www', 'api') for event in (host(f'{name}.corp.test', 'corp.test'),
                                                                 site(f'{name}.corp.test'))]
        self.scan(FIRST, *found, t=t)
        self.record('assets', lambda old: record, conn, t)

    def run_(self, *args, t=None, stdin=None):
        with mock.patch('sys.stdin', io.TextIOWrapper(io.BytesIO(stdin or b''), encoding='utf-8')):
            return run('accuracy', t or self.t, 'corp', *args, EASM_ADMIN_DATABASE_URL=support.database()['admin'])

    def ok(self, *args, **more):
        code, out, err = self.run_(*args, **more)
        self.assertEqual((code, err), (0, ''))
        return out

    def file(self, name, text):
        path = self.root / name
        path.write_text(text, encoding='utf-8')
        return str(path)

    def test_report(self):
        found = json.loads(self.ok('--json', '--labels', self.file('l.jsonl', line('api.corp.test', 'yes', 'cmdb'))))
        self.assertEqual([(row['host'], row['answer'], row['group']) for row in found['assets']],
                         [('api.corp.test', 'yes', 'asserted'), ('www.corp.test', 'no', 'answered')])
        self.assertEqual((found['tenant'], found['target'], found['evidence']['scans']), (self.t, 'corp', 1))
        self.assertIn('Answered in the app: 1 label,', self.ok())

    def test_labels_from_stdin(self):
        found = json.loads(self.ok('--json', '--labels', '-', stdin=line('api.corp.test').encode()))
        self.assertEqual(found['groups']['asserted']['labels'], 1)

    def test_a_worse_scoring_fails(self):
        with scoring('unsure'):
            saved = self.file('baseline.json', self.ok('--json'))
            self.assertIn('0 wrong before, 0 now', self.ok('--baseline', saved))
        with scoring('verified'):
            code, out, err = self.run_('--baseline', saved)
            as_json = self.run_('--baseline', saved, '--json')
        self.assertEqual(code, 1)
        self.assertIn('Newly wrong:\n  www.corp.test', out)
        self.assertRegex(err, r'\Aeasm-admin: .*more wrong.*\n\Z')
        self.assertEqual(as_json[0], 1)
        self.assertTrue(json.loads(as_json[1])['comparison']['worse'])

    def test_nothing_of_another_tenant(self):
        other, conn = self.tenant()
        self.answer(other, conn, {'secret.rival.test': said('yes'), 'api.corp.test': said('no')})
        mine, theirs = self.ok('--json'), self.ok('--json', t=other)
        self.assertNotIn('rival', mine)
        self.assertNotIn(other, mine)
        self.assertEqual([row['host'] for row in json.loads(mine)['assets']], ['www.corp.test'])
        self.assertEqual([row['host'] for row in json.loads(theirs)['assets']], ['api.corp.test'])
        # Their files, used here by mistake: refused, or counted without a name.
        code, out, err = self.run_('--baseline', self.file('theirs.json', theirs))
        self.assertEqual((code, out), (1, ''))
        self.assertIn('another target', err)
        self.assertNotIn(other, err)
        self.assertNotIn('rival', self.ok('--labels', self.file('theirs.jsonl', line('secret.rival.test'))))

    def test_it_runs_as_the_restricted_role_and_cannot_write(self):
        other, conn = self.tenant()
        seen, real = [], state.workspace

        def workspace(conn, store, t, target, now=None):
            db.restricted(conn)  # raises for a role that isolation does not bind
            seen.append(conn.execute('SELECT id FROM tenants').fetchall())
            seen.append(conn.execute('SHOW transaction_read_only').fetchone())
            return real(conn, store, t, target, now)

        def everything():
            return [self.admin.execute(f'SELECT * FROM {table} WHERE tenant=%s ORDER BY 1,2', (self.t,)).fetchall()
                    for table in ('audit_log', 'target_records', 'target_states')]

        before = everything()
        with mock.patch.object(state, 'workspace', workspace):
            self.ok()
        self.assertEqual(seen, [[(self.t,)], ('on',)])
        self.assertEqual(everything(), before)

    def test_refusals(self):
        def refused(*args, says, t=None):
            code, out, err = self.run_(*args, t=t)
            self.assertEqual((code, out, err.count('\n')), (1, '', 1), err)
            self.assertIn(says, err)

        refused(t='nobody', says='no tenant')
        refused('--labels', self.file('bad.jsonl', 'nonsense'), says='line 1 of the labels')
        refused('--baseline', self.file('bad.json', '{}'), says='baseline')
        refused('--labels', str(self.root / 'none'), says='No such file')
        refused('--labels', '-', '--baseline', '-', says='only one')
        code, _, err = run('accuracy', self.t, 'nothing', EASM_ADMIN_DATABASE_URL=support.database()['admin'])
        self.assertEqual((code, err), (1, "easm-admin: no target 'nothing'\n"))


if __name__ == '__main__':
    unittest.main()
