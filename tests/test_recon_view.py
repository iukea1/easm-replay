"""The State behind the UI, built from small made-up scans, and the report and the files made from it."""
import csv
import datetime as dt
import io
import json
import re
import unittest

from easm.recon import exports, health, intel, kinds, model, ranges, register, report, rules, scope, view

NOW = dt.datetime(2026, 1, 10, 12, tzinfo=dt.timezone.utc)
PERMISSION = {'authorization': {'granted_by': 'Jo', 'expires': '2099-01-01'}, 'targets': ['corp.test']}


def event(kind, data, uuid, chain=(), **more):
    row = {'type': kind, 'uuid': f'{kind}:{uuid}', 'scope_distance': 0, **more}
    row['data_json' if isinstance(data, dict) else 'data'] = data
    row['parent_chain'] = [*chain, row['uuid']]
    row['discovery_path'] = [''] * len(row['parent_chain'])
    return row


def host(name, parent=None, module='crt'):
    chain = [f'DNS_NAME:{parent}'] if parent else []
    return event('DNS_NAME', name, name, chain, host=name, module=module, resolved_hosts=['192.0.2.1'])


def site(name, title='Hello'):
    data = {'url': f'https://{name}/', 'http_title': title}
    return event('URL', data, name, [f'DNS_NAME:{name}'], host=name, port=443, module='http', tags=['status-200'])


def picture(name, path):
    return event('WEBSCREENSHOT', {'url': f'https://{name}/', 'path': path}, name, [f'DNS_NAME:{name}'], host=name)


def problem(name, text='Exposed .git config', severity='HIGH'):
    data = {'name': text, 'severity': severity, 'url': f'https://{name}/.git/config', 'description': text}
    return event('FINDING', data, f'{name}{text}', [f'DNS_NAME:{name}'], host=name, port=443, module='git')


def scan(stamp, *events, profile='standard', target='corp', status='FINISHED', modules=('git', 'http', 'crt'),
         extra=None, log=''):
    """What the pipeline makes of one scan."""
    start = {'type': 'SCAN', 'data_json': {'status': 'STARTING', 'preset': {'modules': list(modules)}}}
    rows = [start, host('corp.test', module='SEED'), *events, {'type': 'SCAN', 'data_json': {'status': status}}]
    snapshot = model.read(f'{target}.{profile}.{stamp}', rows, extra)
    failed = (extra or {}).get('failed', {})
    return register.Run(snapshot, health.report({'scan.log': f'2026-01-01 00:00:00,000 [INFO] start\n{log}'}, failed),
                        extra is not None)


def workspace(*runs, decisions=(), now=NOW, body=PERMISSION, **changes):
    ruleset = rules.compile(rules.common())
    folded = register.fold('corp', list(runs), list(decisions), [], now.date(), rules.versions(ruleset))
    values = dict(
        tenant='acme', target='corp', demo=False, kind='owned', description='Corp',
        scope=body and scope.parse('corp', body), now=now, runs=list(runs), register=folded, records={},
        ruleset=ruleset, intel=intel.EMPTY, ranges=ranges.Ranges({}), others=[], stopped=False, tickets=None,
        analyst=None, unproven=[], picture=lambda run, file: None)
    return view.Workspace(**{**values, **changes})


def build(*runs, **changes):
    state = view.build(workspace(*runs, **changes))
    json.dumps(state)
    return state


def assets(state):
    return {a['host']: a for a in state['assets']}


class ViewTest(unittest.TestCase):
    def test_a_target_without_scans_still_has_a_state(self):
        state = build()
        self.assertIsNone(state['target']['last_scan'])
        self.assertEqual(state['target']['open'], 0)
        self.assertEqual((state['issues'], state['assets'], state['scans']), ([], [], []))
        self.assertEqual([n['kind'] for n in state['map']['nodes']], ['root'])
        self.assertTrue(state['target']['can_scan'])

    def test_a_target_without_permission_still_has_a_state(self):
        for runs in ((), (scan('20260101-000000', site('www.corp.test'), problem('www.corp.test')),)):
            state = build(*runs, body=None)
            self.assertEqual(state['target']['targets'], [])
            self.assertTrue(state['target']['expired'])
            self.assertFalse(state['target']['can_scan'])
            self.assertIn('No permission yet', report.html(state))

    def test_state_combines_profiles_and_scans(self):
        www = host('www.corp.test', 'corp.test')
        state = build(
            scan('20260102-000000', host('old.corp.test', 'corp.test'), www, profile='passive'),
            scan('20260103-000000', host('new.corp.test', 'www.corp.test', 'excavate'), site('new.corp.test'), www,
                 problem('new.corp.test')),
            scan('20260101-000000', www, site('www.corp.test')))
        seen = assets(state)
        self.assertEqual(set(seen), {'corp.test', 'www.corp.test', 'old.corp.test', 'new.corp.test'})
        self.assertTrue(seen['new.corp.test']['new'] and not seen['www.corp.test']['new'])
        self.assertEqual(seen['www.corp.test']['first_seen'], '2026-01-01T00:00:00Z')
        self.assertEqual(seen['www.corp.test']['last_seen'], '2026-01-03T00:00:00Z')
        self.assertEqual((seen['new.corp.test']['ports'], seen['new.corp.test']['open_issues']), ([443], 1))
        # the same profile, not the passive scan between
        self.assertEqual(state['changes']['since'], '2026-01-01T00:00:00Z')
        self.assertEqual(state['changes']['new']['hosts'], ['new.corp.test'])
        self.assertEqual((state['target']['open'], state['target']['new']), (1, 1))
        self.assertEqual(state['target']['top_score'], state['issues'][0]['score']['value'])
        self.assertGreater(state['target']['top_score'], 0)
        self.assertEqual([s['at'][:10] for s in state['scans']], ['2026-01-03', '2026-01-02', '2026-01-01'])

    def test_whose_an_asset_is_follows_from_all_that_the_target_knows(self):
        def mine(**changes):
            certificates = [{'host': 'www.corp.test', 'org': 'Tinker Ltd', 'domains': ['corp.test']}]
            www = host('www.corp.test', 'corp.test')
            run = scan('20260109-000000', www, site('www.corp.test'), extra={'certificates': certificates})
            return assets(build(run, **changes))['www.corp.test']['mine']

        def other(target, kind):
            return scope.parse('other', {'authorization': {'granted_by': 'Jo', 'expires': '2099-01-01'},
                                         'kind': kind, 'targets': [target]})

        found = mine()
        self.assertEqual((found['state'], found['name'], found['server'], found['seed']),
                         ('unsure', 'yours', 'unsure', True))
        entered = {'family': {'entered': [{'name': 'Tinker', 'domains': [], 'since': '', 'until': '', 'owner': ''}]}}
        self.assertIn('Its certificate was issued to Tinker Ltd, a company of yours', mine(records=entered)['why'])
        edge = ranges.Ranges({'cloudflare': ranges.table([('192.0.2.0/24', '', True)])})
        self.assertEqual(mine(ranges=edge)['state'], 'vendor')
        self.assertEqual(mine(others=[other('192.0.2.0/24', 'supplier')])['state'], 'vendor')
        self.assertEqual(mine(others=[other('192.0.2.0/24', 'owned')])['state'], 'unsure')
        network = {**PERMISSION, 'targets': ['corp.test', '192.0.2.0/24']}
        self.assertEqual(mine(body=network)['state'], 'verified')
        self.assertEqual(mine(body=network, unproven=['192.0.2.0/24'])['state'], 'unsure')
        found = mine(body=network, unproven=['corp.test'])
        self.assertEqual((found['state'], found['name'], found['seed']), ('unsure', 'unsure', False))
        self.assertEqual(mine(body=network, unproven=['corp.test'], demo=True)['state'], 'verified')

    def test_changed_findings_are_compared_by_id(self):
        state = build(scan('20260101-000000', problem('a.corp.test'), problem('b.corp.test')),
                      scan('20260102-000000', problem('b.corp.test', severity='LOW'), problem('c.corp.test')))
        (new,), (gone,) = state['changes']['new']['findings'], state['changes']['gone']['findings']
        self.assertEqual((new['host'], gone['host']), ('c.corp.test', 'a.corp.test'))
        issue = next(i for i in state['issues'] if i['id'] == new['id'])
        self.assertEqual(new, {'id': issue['id'], 'title': issue['playbook']['title'], 'host': 'c.corp.test',
                               'severity': 'HIGH'})

    def test_other_checks_are_not_a_change(self):
        without = ('http', 'crt')
        runs = [scan('20260101-000000', modules=without), scan('20260102-000000', problem('a.corp.test'))]
        self.assertEqual(build(*runs)['changes']['new']['findings'], [])
        runs.append(scan('20260103-000000', modules=without))
        self.assertEqual(build(*runs)['changes']['gone']['findings'], [])
        log = '2026-01-05 00:00:00,000 [ERROR] bbot.modules.git base.py:1 Setting error state\n'
        runs += [scan('20260104-000000', problem('a.corp.test')), scan('20260105-000000', log=log)]
        self.assertIn('git', runs[-1].health['failed'])
        self.assertEqual(build(*runs)['changes']['gone']['findings'], [])

    def test_every_path_step_has_a_short_label(self):
        path = [
            ('DNS_NAME', 'corp.test', 'SEED', 'Listed in the permission'),
            ('DNS_NAME', 'www.corp.test', 'crt', 'Listed in certificate logs'),
            ('OPEN_TCP_PORT', 'www.corp.test:443', 'speculate', 'Answers on port 443'),
            ('URL', 'https://www.corp.test/', 'http', 'Website opened'),
            ('HTTP_RESPONSE', '', '', 'Page read'),
            ('DNS_NAME', 'dev.corp.test', 'excavate', 'Linked on www'),
            ('DNS_NAME', 'api.dev.corp.test', 'sslcert', 'Named in the certificate of dev'),
            ('DNS_NAME', 'mail.corp.test', 'MX', 'Named in the DNS record'),
            ('DNS_NAME', 'x.corp.test', 'newmodule', 'Found by newmodule'),
            ('MOBILE_APP', '', '', 'Mobile app found'),
        ]
        steps = [{'type': kind, 'value': value, 'module': module, 'text': 'raw'} for kind, value, module, _ in path]
        shown = view.labelled(steps, ['corp.test'])
        self.assertEqual([s['label'] for s in shown], [label for *_, label in path])
        self.assertTrue(all(s['text'] == 'raw' and len(s['label'].split()) <= 8 for s in shown))
        self.assertNotIn('label', steps[0])  # these also live in the register
        self.assertEqual(set(view.SOURCES.values()) - {'port scan'}, set(view.LISTED))
        self.assertEqual(set(view.ON_PAGE.values()), set(view.MENTIONED))
        state = build(scan('20260101-000000', host('dev.corp.test', 'corp.test'), problem('dev.corp.test')))
        self.assertEqual(state['issues'][0]['path'][-1]['label'], 'Problem found')
        self.assertTrue(all(step['label'] for asset in state['assets'] for step in asset['path']))

    def test_only_invasive_rechecks_need_a_confirmation(self):
        step = {'type': 'URL', 'value': '', 'text': ''}
        for module, path, wanted in (('git', ['http'], False), ('email', [], False), ('nuclei', [], True),
                                     ('badsecrets', ['trufflehog'], True)):
            issue = {'module': module, 'path': [{**step, 'module': name} for name in path]}
            self.assertEqual(view.needs_confirm(issue), wanted, module)

    def test_building_changes_nothing_it_was_given(self):
        ws = workspace(scan('20260101-000000', site('www.corp.test'), problem('www.corp.test')),
                       records={'owners': {'*.corp.test': 'Web'}})
        before = json.dumps([ws.register, ws.records, ws.runs[0].snapshot.to_json()], sort_keys=True)
        first, second = view.build(ws), view.build(ws)
        self.assertEqual(first, second)
        self.assertEqual(first['issues'][0]['owner'], 'Web')
        self.assertEqual(json.dumps([ws.register, ws.records, ws.runs[0].snapshot.to_json()], sort_keys=True), before)

    def test_unfinished_scans_do_not_count(self):
        self.assertEqual(build(scan('20260101-000000', host('www.corp.test'), status='ABORTED'))['assets'], [])

    def test_map_follows_the_discovery_path(self):
        state = build(scan('20260101-000000', host('www.corp.test', 'corp.test'), site('www.corp.test'),
                           host('dev.corp.test', 'www.corp.test', 'excavate'), site('dev.corp.test'),
                           problem('dev.corp.test')))
        nodes = {n['id']: n for n in state['map']['nodes']}
        self.assertEqual(nodes['host:corp.test']['parent'], 'root')
        www, dev = nodes['host:www.corp.test'], nodes['host:dev.corp.test']
        self.assertEqual((www['parent'], www['via']), ('host:corp.test', 'certificate logs'))
        self.assertEqual((dev['parent'], dev['via']), ('host:www.corp.test', 'link on www.corp.test'))
        issue = next(n for n in nodes.values() if n['kind'] == 'issue')
        self.assertEqual(issue['parent'], 'site:https://dev.corp.test:443')
        listed = list(nodes)
        self.assertTrue(all(n['parent'] is None or listed.index(n['parent']) < listed.index(i)
                            for i, n in nodes.items()))

    def test_loops_in_the_discovery_path_are_cut(self):
        step = {'type': 'DNS_NAME', 'module': 'excavate', 'text': ''}
        a, b = {**step, 'value': 'a.corp.test'}, {**step, 'value': 'b.corp.test'}
        rows = [{'host': 'a.corp.test', 'path': [b, a]}, {'host': 'b.corp.test', 'path': [a, b]}]
        parents = {name: parent for name, (parent, _) in view._parents(rows).items()}
        self.assertEqual(sorted(map(str, parents.values())), ['None', 'a.corp.test'])

    def test_large_maps_keep_the_problems_and_count_the_rest(self):
        many = [host(f'h{i:04}.corp.test', 'corp.test') for i in range(3000)]
        state = build(scan('20260101-000000', *many, problem('h2999.corp.test'), site('h2999.corp.test')))
        nodes = state['map']['nodes']
        self.assertLessEqual(len(nodes), view.MAX_NODES + view.MAX_ISSUES_PER_HOST + 2)
        self.assertIn('host:h2999.corp.test', {n['id'] for n in nodes})
        self.assertEqual(state['map']['more'] + sum(n['kind'] == 'host' for n in nodes), 3001)

    def test_screenshots_get_an_address_of_the_tenant(self):
        self.assertEqual(view.shot('acme', 'corp', 'corp.lab.1', 'gowitness/a b?.jpeg'),
                         '/api/tenants/acme/targets/corp/shots/corp.lab.1/gowitness/a%20b%3F.jpeg')
        self.assertEqual(view.shot('acme', 'corp', 'corp.lab.1', ''), '')
        state = build(scan('20260101-000000', host('www.corp.test'), site('www.corp.test'),
                           picture('www.corp.test', 'gowitness/screenshots/a.jpeg')))
        folder = '/api/tenants/acme/targets/corp/shots/corp.standard.20260101-000000/gowitness/screenshots'
        self.assertEqual(assets(state)['www.corp.test']['sites'][0]['screenshot'], f'{folder}/a.jpeg')

    def test_who_may_be_scanned(self):
        expired = {**PERMISSION, 'authorization': {'granted_by': 'Jo', 'expires': '2026-01-09'}}
        self.assertTrue(build()['target']['can_scan'])
        for changes in ({'stopped': True}, {'unproven': ['corp.test']}, {'demo': True}, {'body': expired}):
            target = build(**changes)['target']
            self.assertFalse(target['can_scan'], changes)
        self.assertEqual(build(unproven=['corp.test'])['target']['unproven'], ['corp.test'])
        last_day = {**PERMISSION, 'authorization': {'granted_by': 'Jo', 'expires': '2026-01-10'}}
        self.assertTrue(build(body=last_day)['target']['can_scan'])

    def test_demo_targets_are_marked(self):
        self.assertEqual(build()['target']['kind'], 'owned')
        state = build(demo=True)
        self.assertTrue(state['demo'])
        self.assertEqual((state['target']['kind'], state['target']['tickets'], state['target']['analyst']),
                         ('demo', 'Demo', 'Demo'))
        self.assertEqual(build(demo=True, kind='supplier', body=None)['target']['kind'], 'supplier')

    def test_a_server_that_showed_no_certificate_is_not_a_change(self):
        expired = {'name': 'Expired or expiring certificate', 'module': 'certificate', 'severity': 'MEDIUM',
                   'confidence': 'HIGH', 'id': '0123456789ab', 'place': 'a.corp.test:443', 'cves': [], 'path': [],
                   'host': 'a.corp.test', 'port': 443, 'url': '', 'description': 'Expired on 2026-01-01'}
        ran = {'modules': ['certificate', 'http'], 'findings': [], 'failed': {}}
        state = build(scan('20260101-000000', site('a.corp.test'), extra={**ran, 'findings': [expired]}),
                      scan('20260102-000000', site('a.corp.test'), extra={**ran, 'silent': ['a.corp.test:443']}))
        self.assertEqual(state['changes']['gone']['findings'], [])
        self.assertEqual(state['issues'][0]['status'], 'unseen')


ISSUE = {
    'id': '0123456789ab', 'name': 'Exposed .git config', 'module': 'git', 'severity': 'HIGH', 'confidence': 'HIGH',
    'host': 'dev.corp.test', 'port': 443, 'url': 'https://dev.corp.test/.git/config',
    'place': 'https://dev.corp.test/.git/config', 'description': 'text', 'cves': ['CVE-2024-0001'], 'path': [],
    'status': 'open', 'new': True, 'owner': '', 'reason': '', 'first_seen': '2026-12-01T00:00:00Z',
    'last_seen': '2026-12-20T00:00:00Z', 'ticket': None, 'history': [], 'fixed_at': None, 'accepted_until': None,
    'exploited': False, 'score': {'value': 85, 'reasons': []},
    'playbook': {'title': 'Public source code', 'risk': 'Anyone can download it.', 'steps': ['Block /.git'],
                 'effort': 'minutes', 'owner_hint': 'Web team', 'reference': ''},
}


def example(*issues, **changes):
    target = {'name': 'corp', 'description': 'Corp', 'targets': ['corp.test'], 'granted_by': 'Jo',
              'expires': '2027-01-01', 'expired': False, 'max_intensity': 'standard',
              'last_scan': '2026-12-20T00:00:00Z'}
    asset = {
        'host': 'dev.corp.test', 'ips': ['192.0.2.1'], 'ports': [80, 443], 'open_issues': 1, 'top_score': 85,
        'new': False, 'sites': [{'url': 'https://dev.corp.test/', 'title': '', 'status': 200, 'screenshot': ''}],
        'tech': [{'name': 'nginx', 'version': '1.2'}], 'first_seen': '2026-12-01T00:00:00Z',
        'last_seen': '2026-12-20T00:00:00Z',
        'path': [{'type': 'DNS_NAME', 'value': 'dev.corp.test', 'module': 'crt', 'text': ''}],
        'cloud': {'verdict': 'missing', 'text': 'Runs at AWS'},
        'mine': {'state': 'confirmed', 'score': 90, 'tags': ['=1', 'Berlin']},
    }
    trend = [{'at': '2026-12-01T00:00:00Z', 'open': 4, 'new': 0, 'fixed': 0},
             {'at': '2026-12-20T00:00:00Z', 'open': 1, 'new': 1, 'fixed': 4}]
    healthy = {'ok': True, 'failed': {}, 'skipped': {}, 'blind': ['Subdomains from Shodan']}
    base = {'target': target, 'generated': '2026-12-23T00:00:00Z', 'issues': list(issues), 'assets': [asset]}
    return {**base, 'trend': trend, 'time_to_fix': 6.5, 'health': healthy, 'scans': [{}, {}], 'paths': [],
            'controls': kinds.controls(issues), 'demo': False, **changes}


def rows(text):
    return list(csv.DictReader(io.StringIO(text.removeprefix('\ufeff'))))


class ExportsTest(unittest.TestCase):
    def test_issues_csv(self):
        (row,) = rows(exports.issues_csv(example(ISSUE)))
        self.assertEqual((row['score'], row['cves'], row['first_step']), ('85', 'CVE-2024-0001', 'Block /.git'))
        self.assertEqual((row['found_through'], row['exploited']), ('certificate logs', 'no'))

    def test_assets_csv(self):
        (row,) = rows(exports.assets_csv(example(ISSUE)))
        self.assertEqual((row['ports'], row['technologies'], row['sites']),
                         ('80; 443', 'nginx 1.2', 'https://dev.corp.test/'))
        self.assertEqual((row['ownership'], row['confidence'], row['tags']), ('confirmed', '90', "'=1; Berlin"))

    def test_scan_text_can_not_become_a_formula(self):
        for bad in ("=cmd|' /C calc'!A0", '+1', '-1', '@SUM(A1)', '\t=1', ' =1', '\r\n=1', '|x'):
            (row,) = rows(exports.issues_csv(example({**ISSUE, 'name': bad, 'cves': [bad]})))
            self.assertTrue(row['name'].startswith("'") and row['cves'].startswith("'"), repr(bad))

    def test_a_formula_can_not_hide_behind_a_semicolon(self):
        for bad in ('a;=1+1', 'a; @SUM(A1)', 'a";"=1', 'a;\t+1', 'a\n;-1'):
            text = exports.cell(bad)
            self.assertNotRegex(text, r'''(^|;)[\s"]*[=+@-]''')
            self.assertIn("'", text)

    def test_ordinary_text_stays_as_it_is(self):
        for text in ('80; 443', 'a = b, 100%', 'nginx 1.2-3', 'https://x.test/?a=1&b=-2'):
            self.assertEqual(exports.cell(text), text)

    def test_issues_json(self):
        data = json.loads(exports.issues_json(example(ISSUE)))
        self.assertEqual((data['target'], data['issues'][0]['id']), ('corp', ISSUE['id']))

    def test_evidence_has_a_row_per_control_with_the_proof(self):
        guide = {**ISSUE['playbook'], 'title': 'Block the exposed .git folder'}
        fixed = {**ISSUE, 'status': 'fixed', 'fixed_at': '2026-12-22T00:00:00Z', 'playbook': guide, 'history': [
            {'at': '2026-12-22T00:00:00Z', 'event': 'fixed', 'detail': 'Proven by a check: 404'}]}
        found = rows(exports.evidence_csv(example(fixed)))
        self.assertEqual([(row['framework'], row['control']) for row in found][:2],
                         [('PCI DSS 4.0.1', '2.2.6'), ('ISO/IEC 27001:2022', 'A.8.4')])
        self.assertEqual({row['proof'] for row in found}, {'Proven by a check: 404'})

    def test_sarif_keeps_what_was_not_seen_and_drops_what_is_fixed(self):
        odd = {**ISSUE, 'id': 'b' * 12, 'status': 'unseen', 'score': {'value': 20, 'reasons': []},
               'name': '[click](https://evil.test) Secret: [AKIAIOSFODNN7EXAMPLE]'}
        done = {**ISSUE, 'id': 'c' * 12, 'status': 'fixed'}
        [run] = json.loads(exports.sarif(example(ISSUE, odd, done)))['runs']
        ids = [result['partialFingerprints']['primaryLocationLineHash'] for result in run['results']]
        self.assertEqual(ids, ['0123456789ab:1', 'bbbbbbbbbbbb:1'])
        levels = {rule['id']: rule['properties']['security-severity'] for rule in run['tool']['driver']['rules']}
        self.assertEqual(levels, {'public-source-code/critical': '9.5', 'public-source-code/low': '2.0'})
        said = run['results'][1]['message']['text']
        self.assertNotIn('[', said)
        self.assertNotIn('AKIAIOSFODNN7EXAMPLE', said)

    def test_sarif_names_a_relative_file_for_each_host(self):
        def uri(name):
            [run] = json.loads(exports.sarif(example({**ISSUE, 'host': name})))['runs']
            place = run['results'][0]['locations'][0]
            self.assertEqual(place['logicalLocations'][0]['fullyQualifiedName'], ISSUE['place'])
            return place['physicalLocation']['artifactLocation']['uri']

        self.assertEqual(uri('dev.corp.test'), 'exposure/corp/dev.corp.test')
        self.assertEqual(uri('2001:db8::1'), 'exposure/corp/2001%3Adb8%3A%3A1')
        self.assertEqual(uri('../../etc'), 'exposure/corp/etc')
        self.assertEqual(uri('a/../../b?c#d'), 'exposure/corp/a%2F..%2F..%2Fb%3Fc%23d')
        self.assertEqual(uri(''), 'exposure/corp')

    def test_every_export_works_on_a_real_state(self):
        state = build(scan('20260101-000000', host('www.corp.test'), site('www.corp.test'), problem('www.corp.test')))
        for make in (exports.issues_csv, exports.assets_csv, exports.evidence_csv, exports.issues_json, exports.sarif,
                     report.html):
            self.assertIn('www.corp.test', make(state), make.__name__)


class ReportTest(unittest.TestCase):
    def test_tells_a_leader_what_matters(self):
        fixed = {**ISSUE, 'id': 'f', 'status': 'fixed', 'fixed_at': '2026-12-19T00:00:00Z', 'host': 'old.corp.test'}
        page = report.html(example(ISSUE, fixed))
        for text in ('1 problem needs attention now. 1 was fixed', 'Block /.git', 'Web team', '6 days',
                     'old.corp.test', '19 Dec 2026', 'Shodan', 'Jo', '<polyline'):
            self.assertIn(text, page)

    def test_escapes_everything_from_a_scan(self):
        bad = '<script>alert(1)</script><img src=x onerror=y>'
        issue = {**ISSUE, 'name': bad, 'host': bad, 'owner': bad,
                 'playbook': {**ISSUE['playbook'], 'title': bad, 'steps': [bad]}}
        data = example(issue, {**issue, 'status': 'fixed', 'fixed_at': '2026-12-19T00:00:00Z'})
        data['target'].update(description=bad, granted_by=bad)
        data['health']['blind'] = [bad]
        self.assertIsNone(re.search('<script|<img', report.html(data)))

    def test_works_with_nothing_to_show(self):
        page = report.html(example(trend=[], time_to_fix=None, scans=[]))
        for text in ('No open problems were found.', 'after the second scan', 'Nothing is waiting'):
            self.assertIn(text, page)

    def test_names_what_is_worse_together(self):
        other = {**ISSUE, 'id': 'b' * 12, 'host': '<b>vpn.corp.test'}
        path = {'id': '1', 'title': 'A leaked secret', 'why': '', 'start': ISSUE['id'], 'others': [other['id']]}
        page = report.html(example(ISSUE, other, paths=[path, path]))
        self.assertEqual(page.count('A leaked secret'), 1)
        self.assertIn('dev.corp.test, &lt;b&gt;vpn.corp.test', page)
        self.assertNotIn('Worse together', report.html(example(ISSUE)))


if __name__ == '__main__':
    unittest.main()
