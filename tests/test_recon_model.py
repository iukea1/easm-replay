"""What a scan says (model), how two scans differ (diff) and what a scan could not see (health)."""
import datetime as dt
import json
import random
import unittest
from pathlib import Path

from easm.recon import KitError, diff, health, model, register, view

LAB = Path(__file__).with_name('fixtures') / 'lab.lab.20261223-064637.jsonl'
NAME = 'acme.standard.20260101-000000'
SECRET = 'sk_live_51Hx]zQ 9vTT8aabbccddeeff'
FINISHED = {'type': 'SCAN', 'data_json': {'status': 'FINISHED'}}


CERTIFICATE = {'host': 'www.acme.test', 'port': 443, 'issuer': 'Test CA', 'subject': 'www.acme.test',
               'names': ['www.acme.test'], 'not_before': '2025-12-01T00:00:00Z', 'not_after': '2026-03-01T00:00:00Z',
               'self_signed': False, 'sha256': 'a' * 64}


def leads(name, *aliases, **more):
    """The answer of the DNS about one name, as BBOT writes it."""
    return {'type': 'DNS_NAME', 'data': name, 'host': name, 'dns_children': {'CNAME': list(aliases)}, **more}


def lab():
    with LAB.open(encoding='utf-8') as lines:
        return model.read('lab.lab.20261223-064637', model.events(lines))


class Reading(unittest.TestCase):
    def test_a_recorded_scan(self):
        snap = lab()
        self.assertEqual((snap.target, snap.profile, snap.finished, snap.at),
                         ('lab', 'lab', True, '2026-12-23T06:46:37Z'))
        self.assertTrue(snap.hosts and snap.ports and snap.sites and snap.findings)
        for site in snap.sites.values():
            self.assertIn(site['host'], snap.hosts)
        self.assertTrue(all(host['path'] and host['path'][0]['text'] for host in snap.hosts.values()))

    def test_json_and_back(self):
        snap = lab()
        snap.silent = frozenset({'b:443', 'a:443'})
        # jsonb sorts the keys of objects; the order of hosts must survive that.
        again = model.Snapshot.from_json(json.loads(json.dumps(snap.to_json(), sort_keys=True)))
        self.assertEqual(again, snap)
        for name in ('hosts', 'ports', 'sites', 'tech_paths'):
            self.assertEqual(list(getattr(again, name)), list(getattr(snap, name)))

    def test_a_scan_cut_off_mid_line_is_not_finished(self):
        done = json.dumps(FINISHED)
        self.assertTrue(model.read(NAME, model.events([done, '\n'])).finished)
        for damage in ('{"type": "DNS_', '[1]', '[' * 100_000):
            events = list(model.events([damage, done]))
            self.assertEqual(events, [None])
            self.assertFalse(model.read(NAME, [FINISHED, None, FINISHED]).finished)

    def test_out_of_scope_things_are_left_out(self):
        other = {'type': 'DNS_NAME', 'data': 'cdn.other.example', 'host': 'cdn.other.example', 'scope_distance': 1}
        self.assertEqual(model.read(NAME, [FINISHED, other]).hosts, {})

    def test_our_open_bucket_on_a_cloud_domain_counts(self):
        bucket = {'type': 'FINDING', 'module': 'bucket_amazon', 'scope_distance': 2, 'host': 'acme.s3.amazonaws.com',
                  'data_json': {'name': 'Open Storage Bucket'}}
        self.assertEqual([f['host'] for f in model.read(NAME, [bucket]).findings], ['acme.s3.amazonaws.com'])

    def test_what_the_checks_add(self):
        found = model.finding('Expired', module='certificate', severity='LOW', host='a.example', port=443)
        extra = {'modules': ['certificate'], 'findings': [{**found, 'rule': 'x', 'html': '<b>'}],
                 'silent': ['a.example:443'], 'rules': {'rule-a': '1'},
                 'certificates': [{'host': 'a.example', 'org': None, 'domains': ['a.example']}]}
        self.assertEqual(model.read(NAME, [FINISHED]).silent, frozenset())
        snap = model.read(NAME, [FINISHED], extra)
        self.assertEqual(snap.findings, [{**found, 'rule': 'x'}])
        self.assertEqual((snap.modules, snap.silent, snap.rules), (['certificate'], {'a.example:443'}, {'rule-a': '1'}))
        self.assertEqual(snap.certificates, [{'host': 'a.example', 'org': '', 'domains': ['a.example']}])

    def test_damaged_checks_break_the_scan_instead_of_looking_like_a_fix(self):
        for extra in ([1], {'findings': [{}]}, {'findings': ['x']}, {'findings': [{'id': '<b>', 'severity': 'LOW'}]},
                      {'rules': [1]}, {'certificates': [1]}):
            with self.subTest(extra=extra), self.assertRaisesRegex(KitError, 'damaged'):
                model.read(NAME, [FINISHED], extra)

    def test_other_names_are_refused(self):
        for name in ('x', '../a.b.20260101-000000', 'acme.standard.20261399-000000'):
            with self.subTest(name=name), self.assertRaises(KitError):
                model.read(name, [])

    def test_a_senseless_address_costs_only_itself(self):
        events = [{'type': 'URL', 'data_json': {'url': 'http://[broken'}, 'host': 'a', 'port': 80},
                  {'type': 'TECHNOLOGY', 'data_json': {'technology': 'x:1', 'url': 'http://[broken'}, 'host': 'a'},
                  {'type': 'WEBSCREENSHOT', 'data_json': {'url': 'http://[broken', 'path': 'x'}, 'host': 'a'}, FINISHED]
        snap = model.read(NAME, events)
        self.assertEqual((snap.finished, snap.sites, [t['url'] for t in snap.tech]), (True, {}, ['']))

    def test_values_of_the_wrong_kind(self):
        events = [{'type': 'DNS_NAME', 'data': 5, 'host': 5},
                  {'type': 'OPEN_TCP_PORT', 'data': 'a:1', 'host': 'a', 'port': {}},
                  {'type': 'OPEN_TCP_PORT', 'data': 'a:2', 'host': 'a', 'port': 99999},
                  {'type': 'TECHNOLOGY', 'data_json': {'technology': 'x:1'}, 'host': ['a'], 'port': [1]}, FINISHED]
        snap = model.read(NAME, events)
        self.assertEqual((list(snap.hosts), snap.hosts['5']['host']), (['5'], '5'))
        self.assertEqual([p['port'] for p in snap.ports.values()], [None, None])
        self.assertEqual((snap.tech[0]['host'], snap.tech[0]['port']), ("['a']", None))

    def test_an_asset_knows_how_it_was_found_before_it_was_a_seed(self):
        seed = {'type': 'DNS_NAME', 'data': 'a.example', 'host': 'a.example', 'uuid': 'DNS_NAME:1', 'module': 'SEED',
                'parent_chain': ['DNS_NAME:1'], 'discovery_path': ['seeded']}
        before = [{'type': 'DNS_NAME', 'value': 'example', 'module': 'crt', 'text': 'crt found it', 'more': 1}]
        path = model.read(NAME, [seed], None, {'a.example': before}).hosts['a.example']['path']
        self.assertEqual(path, [{'type': 'DNS_NAME', 'value': 'example', 'module': 'crt', 'text': 'crt found it'}])

    def test_only_a_version_is_split_from_the_name_of_software(self):
        for text, name, version in (
                ('nginx:1.24.0', 'nginx', '1.24.0'), ('go:v1.2', 'go', 'v1.2'), ('re:guest', 're:guest', ''),
                ('re:view', 're:view', ''), ('re:guest:2.1', 're:guest', '2.1'), ('jquery', 'jquery', ''),
                ('cpe:/a:apache:http_server:2.4.49', 'http_server', '2.4.49'),
                ('cpe:2.3:a:f5:nginx:1.25:*:*', 'nginx', '1.25'), ('cpe:/a:f5:nginx', 'nginx', '')):
            with self.subTest(text):
                event = {'type': 'TECHNOLOGY', 'data_json': {'technology': text}, 'host': 'a.test'}
                row, = model.read(NAME, [event]).tech
                self.assertEqual((row['name'], row['version']), (name, version))


class NewFacts(unittest.TestCase):
    """What scans keep since the tools of ProjectDiscovery came: certificates, aliases, redirects, networks."""

    def tls(self, *rows):
        return model.read(NAME, [FINISHED], {'tls': list(rows)}).tls

    def test_the_facts_of_a_certificate(self):
        self.assertEqual(self.tls(CERTIFICATE), {'www.acme.test:443': CERTIFICATE})
        self.assertEqual(self.tls({**CERTIFICATE, 'more_names': 7})['www.acme.test:443']['more_names'], 7)

    def test_whether_a_scan_kept_them(self):
        for extra, kept in ((None, False), ({}, False), ({'tls': []}, True), ({'tls': [CERTIFICATE]}, True)):
            with self.subTest(extra=extra):
                self.assertIs(model.read(NAME, [FINISHED], extra).tls_read, kept)

    def test_at_most_a_thousand(self):
        found = self.tls(*({**CERTIFICATE, 'host': f'h{n}.acme.test'} for n in range(1001)))
        self.assertEqual((len(found), 'h999.acme.test:443' in found, 'h1000.acme.test:443' in found), (1000, True, False))

    def test_unknown_keys_are_dropped(self):
        self.assertEqual(self.tls({**CERTIFICATE, 'html': '<b>'}), {'www.acme.test:443': CERTIFICATE})

    def test_a_certificate_without_an_end_costs_only_itself(self):
        other = {**CERTIFICATE, 'host': 'b.acme.test'}
        for end in ('soon', '', None, 5, '2026-03-01T00:00:00', '9999-12-31T23:59:59-14:00', '0001-01-01T00:00:00+14:00'):
            with self.subTest(end=end):
                snap = model.read(NAME, [FINISHED], {'tls': [{**CERTIFICATE, 'not_after': end}, other]})
                self.assertEqual((list(snap.tls), snap.finished, snap.tls_read), (['b.acme.test:443'], True, True))
        self.assertEqual(list(self.tls({**CERTIFICATE, 'port': 0}, {**CERTIFICATE, 'host': None}, other)), ['b.acme.test:443'])

    def test_dates_are_written_in_one_way(self):
        row = {**CERTIFICATE, 'not_before': 'once', 'not_after': '2026-03-01T02:00:00+02:00'}
        found = self.tls(row)['www.acme.test:443']
        self.assertEqual((found['not_before'], found['not_after']), ('', '2026-03-01T00:00:00Z'))
        for text in ('0900-01-01T00:00:00Z', '0001-01-01T00:00:00Z'):  # strftime writes such years without the zeros
            end = self.tls({**CERTIFICATE, 'not_after': text})['www.acme.test:443']['not_after']
            self.assertEqual((end, dt.datetime.fromisoformat(end).year), (text, int(text[:4])))
        never = self.tls({**CERTIFICATE, 'not_after': '9999-12-31T23:59:59Z'})
        self.assertEqual(never['www.acme.test:443']['not_after'], '9999-12-31T23:59:59Z')

    def test_a_secret_in_a_certificate_is_masked(self):
        name = 'https://ann:hunter2hunter2@www.acme.test'
        found = self.tls({**CERTIFICATE, 'names': [name], 'subject': name})
        self.assertNotIn('hunter2', json.dumps(found))
        self.assertIn('ann', json.dumps(found))

    def test_aliases_come_in_order(self):
        # BBOT keeps the names in a set, and those of others are out of scope.
        away = {'scope_distance': 1}
        www = leads('www.acme.test', 'pop.test', 'edge.acme.test', 'x9.test')
        edge, x9, pop = leads('edge.acme.test', 'pop.test', 'x9.test'), leads('x9.test', 'pop.test', **away), leads('pop.test', **away)
        ordered = ['edge.acme.test', 'x9.test', 'pop.test']
        for events in ([www, edge, x9, pop], [pop, x9, edge, www], [www, edge, x9]):
            snap = model.read(NAME, events)
            self.assertEqual(snap.aliases, {'www.acme.test': ordered, 'edge.acme.test': ordered[1:]})
        self.assertEqual(model.read(NAME, [www, edge, pop]).aliases, {'www.acme.test': None, 'edge.acme.test': None})
        steps = [leads('www.acme.test', 'edge.acme.test'), leads('edge.acme.test', 'x9.test'), x9]  # one at a time
        self.assertEqual(model.read(NAME, steps).aliases['www.acme.test'], ordered)

    def test_aliases_that_make_no_sense(self):
        ring = [leads('a.test', 'b.test'), leads('b.test', 'a.test')]
        self.assertEqual(model.read(NAME, ring).aliases, {'a.test': None, 'b.test': None})
        ring = [leads('a.test', 'b.test'), leads('b.test', 'c.test'), leads('c.test', 'b.test')]
        self.assertIsNone(model.read(NAME, ring).aliases['a.test'])
        odd = [{'type': 'DNS_NAME', 'data': 'a.test', 'dns_children': children} for children in ([1], {'CNAME': 5}, None)]
        self.assertEqual(model.read(NAME, odd).aliases, {})

    def test_a_tool_fills_in_aliases_that_bbot_did_not_see(self):
        names = {'www.acme.test': {'a': [], 'cname': ['edge.acme.test']}, 'edge.acme.test': {'a': [], 'cname': ['x9.test']},
                 'gone.acme.test': {'a': [], 'cname': ['x9.test']}}
        events = [leads('www.acme.test'), leads('edge.acme.test', 'pop.test')]
        self.assertEqual(model.read(NAME, events, {'tools': {'names': names}}).aliases,
                         {'www.acme.test': ['edge.acme.test', 'pop.test'], 'edge.acme.test': ['pop.test']})

    def test_which_names_have_an_address(self):
        """Nothing is known of a name that nobody asked for, and older scans don't say which ones they did."""
        names = {'www.acme.test': {'a': ['2001:db8::1'], 'cname': []}, 'edge.acme.test': {'a': [], 'cname': ['x9.test']},
                 'odd.acme.test': {'cname': []}, 'x' * 300: {'a': []}}
        snap = model.read(NAME, [], {'tools': {'names': names, 'unanswered': ['old.acme.test', 5, 'x' * 300, 'www.acme.test']}})
        self.assertEqual(snap.lookups, {'www.acme.test': True, 'edge.acme.test': False, 'old.acme.test': False})
        self.assertEqual(model.Snapshot.from_json(json.loads(json.dumps(snap.to_json()))), snap)
        body = snap.to_json()
        del body['lookups']
        self.assertEqual(model.Snapshot.from_json(body).lookups, {})
        for bad in (None, 5, 'text', {'x': 1}):
            self.assertEqual(model.read(NAME, [], {'tools': {'names': bad, 'unanswered': bad}}).lookups, {})
        many = {'unanswered': [f'n{n}.test' for n in range(model.MAX_LOOKUPS + 1)]}
        self.assertEqual(len(model.read(NAME, [], {'tools': many}).lookups), model.MAX_LOOKUPS)

    def test_a_long_chain_of_aliases_has_no_order(self):
        for length, known in ((model.MAX_ALIASES, True), (model.MAX_ALIASES + 1, False), (1500, False)):
            with self.subTest(length):
                names = [f'n{n}.test' for n in range(length + 1)]
                chain = [leads(a, b, scope_distance=int(a != names[0])) for a, b in zip(names, names[1:])]
                self.assertEqual(model.read(NAME, chain).aliases, {names[0]: names[1:] if known else None})
        many = leads('a.test', *(f'n{n}.test' for n in range(200)))
        self.assertEqual(model.read(NAME, [many]).aliases, {'a.test': None})

    def test_facts_of_the_wrong_kind_cost_only_themselves(self):
        good = {'names': {'www.acme.test': {'cname': ['edge.test']}}, 'networks': {'192.0.2.1': {'kind': 'cdn', 'name': 'x'}},
                'tls': [{'host': 'a.test', 'port': 443, 'version': 'tls13', 'versions': ['tls13']}],
                'web': [{'url': 'https://a.test/', 'server': 'nginx', 'location': '/x'}],
                'pages': [{'url': 'https://a.test/', 'login': True}]}
        page = {'type': 'URL', 'data_json': {'url': 'https://a.test/'}, 'host': 'a.test', 'port': 443}
        events = [leads('www.acme.test'), leads('b.test'), page, FINISHED]

        def facts(tls, tools):
            snap = model.read(NAME, events, {'tls': tls, 'tools': tools})
            site = snap.sites['https://a.test:443']
            return (snap.tls, snap.aliases, snap.networks, snap.protocols, [site[key] for key in model.PAGE])

        whole = facts([CERTIFICATE], good)
        self.assertEqual(whole[1:], ({'www.acme.test': ['edge.test']}, good['networks'],
                                     {'a.test:443': {'version': 'tls13', 'versions': ['tls13']}}, ['/x', 'nginx', True]))
        odd = (None, 5, 'text', [1], {'x': 1}, True)
        for bad in odd:
            with self.subTest('a row', bad=bad):
                tools = {key: rows | ({'b.test': bad} if key == 'names' else {'192.0.2.9': bad}) if isinstance(rows, dict)
                         else [bad, *rows, bad] for key, rows in good.items()}
                self.assertEqual(facts([bad, CERTIFICATE, bad], tools), whole)
            with self.subTest('everything', bad=bad):
                self.assertEqual(facts(bad, bad), facts([], {}))
                self.assertEqual(facts([], dict.fromkeys(good, bad)), facts([], {}))
                self.assertIs(model.read(NAME, [FINISHED], {'tls': bad}).tls_read, bad == [1])
            if bad == [1]:
                continue
            with self.subTest('a list', bad=bad):  # and no text becomes a list of its letters
                self.assertEqual(facts([{**CERTIFICATE, 'names': bad}], good)[0]['www.acme.test:443']['names'], [])
                tools = {'names': {'www.acme.test': {'cname': bad}}, 'tls': [{**good['tls'][0], 'versions': bad}]}
                self.assertEqual(facts([], tools)[1:4], ({}, {}, {'a.test:443': {'version': 'tls13', 'versions': []}}))
        for port in (None, '<b>', '443', 0, -1, 70000, True):
            with self.subTest(port=port):
                self.assertEqual(facts([{**CERTIFICATE, 'port': port}], {'tls': [{**good['tls'][0], 'port': port}]})[::3], ({}, {}))
        for more in (-5, 0, 'x', True, None):
            self.assertNotIn('more_names', facts([{**CERTIFICATE, 'more_names': more}], {})[0]['www.acme.test:443'])
        mixed = facts([{**CERTIFICATE, 'names': ['a', 1, None, 'b'], 'issuer': {'a': 1}}], {})[0]['www.acme.test:443']
        self.assertEqual((mixed['names'], mixed['issuer']), (['a', 'b'], ''))
        self.assertEqual(facts([], {'networks': {'nowhere': {'kind': 'cdn'}, '192.0.2.1': {'kind': '<b>'}}})[2], {})

    def test_facts_have_the_limits_of_the_scanner(self):
        long, page = 'x' * 10_000, {'type': 'URL', 'data_json': {'url': 'https://a.test/'}, 'host': 'a.test', 'port': 443}
        row = {**CERTIFICATE, 'issuer': long, 'subject': long, 'sha256': long, 'names': [long] * 300, 'more_names': 7}
        tools = {'networks': {f'10.0.{n // 256}.{n % 256}': {'kind': 'cdn', 'name': long} for n in range(model.MAX_ADDRESSES + 1)},
                 'tls': [{'host': 'a.test', 'port': n + 1, 'version': long, 'versions': [long] * 300}
                         for n in range(model.MAX_PLACES + 1)],
                 'names': {'a.test': {'cname': [long]}},
                 'web': [{'url': 'https://a.test/', 'server': long, 'location': long}]}
        snap = model.read(NAME, [leads('a.test'), page], {'tls': [row, {**CERTIFICATE, 'host': long}], 'tools': tools})
        found, = snap.tls.values()
        self.assertEqual([len(found[key]) for key in ('issuer', 'subject', 'sha256', 'names')], [200, 200, 64, 100])
        self.assertEqual((len(found['names'][0]), found['more_names']), (253, 207))  # 7 that the scanner left out, 200 here
        self.assertEqual((len(snap.networks), len(snap.networks['10.0.0.0']['name'])), (model.MAX_ADDRESSES, 100))
        self.assertEqual((len(snap.protocols), snap.aliases), (model.MAX_PLACES, {}))
        self.assertEqual(snap.protocols['a.test:1'], {'version': 'x' * 20, 'versions': ['x' * 20] * model.MAX_VERSIONS})
        site = snap.sites['https://a.test:443']
        self.assertEqual((len(site['server']), len(site['redirect'])), (300, 500))
        page['data_json'] = {**page['data_json'], 'redirect_location': '/' + long}
        self.assertEqual(len(model.read(NAME, [page]).sites['https://a.test:443']['redirect']), 500)

    def test_where_a_page_sends_people(self):
        def page(url, **more):
            return {'type': 'URL', 'data_json': {'url': url, **more}, 'host': 'a.test', 'port': 443}

        plain = model.read(NAME, [page('https://a.test/')]).sites['https://a.test:443']
        self.assertEqual((plain['redirect'], plain['server'], plain['login']), ('', '', False))
        site = model.read(NAME, [page('https://a.test/', redirect_location='/login?token=abcdef')]).sites['https://a.test:443']
        self.assertEqual(site['redirect'], '/login?token=…')
        web = [{'url': 'https://a.test/', 'server': 'nginx', 'location': '/start'},
               {'url': 'http://a.test/', 'server': 'other', 'location': '/other'}, {'url': 'http://[broken'}]
        pages = [{'url': 'https://a.test/start', 'login': False}, {'url': 'https://a.test/login', 'login': True}]
        extra = {'tools': {'web': web, 'pages': pages}}
        site = model.read(NAME, [page('https://a.test/')], extra).sites['https://a.test:443']
        self.assertEqual((site['redirect'], site['server'], site['login']), ('/start', 'nginx', True))
        seen = model.read(NAME, [page('https://a.test/', redirect_location='/bbot')], extra).sites['https://a.test:443']
        self.assertEqual(seen['redirect'], '/bbot')

    def test_networks_and_versions_of_tls(self):
        tools = {'networks': {'192.0.2.1': {'kind': 'cdn', 'name': 'Made up', 'html': 1}},
                 'tls': [{'host': 'a.test', 'port': 443, 'version': 'tls13', 'cipher': 'x', 'versions': ['tls12', 'tls13']}]}
        snap = model.read(NAME, [FINISHED], {'tools': tools})
        self.assertEqual(snap.networks, {'192.0.2.1': {'kind': 'cdn', 'name': 'Made up'}})
        self.assertEqual(snap.protocols, {'a.test:443': {'version': 'tls13', 'versions': ['tls12', 'tls13']}})
        self.assertFalse(snap.tls_read)  # the versions are no certificate

    def test_json_and_back(self):
        events = [leads('www.acme.test', 'edge.test', 'x9.test'), leads('b.test', 'edge.test')]
        extra = {'tls': [CERTIFICATE], 'tools': {'networks': {'192.0.2.1': {'kind': 'cdn', 'name': 'x'}}}}
        snap = model.read(NAME, events, extra)
        self.assertEqual(model.Snapshot.from_json(json.loads(json.dumps(snap.to_json(), sort_keys=True))), snap)

    def test_a_snapshot_of_1_3_0(self):
        body = lab().to_json()
        for name in ('tls', 'tls_read', 'aliases', 'networks', 'protocols'):
            del body[name]
        for _, site in body['sites']:
            for name in ('redirect', 'server', 'login'):
                del site[name]
        self.assertEqual(model.Snapshot.from_json(json.loads(json.dumps(body))), lab())

    def test_nothing_about_a_host_that_is_not_ours(self):
        extra = {'tls': [CERTIFICATE, {**CERTIFICATE, 'host': 'no.test'}],
                 'silent': ['www.acme.test:8443', 'no.test:8443'],
                 'tools': {'networks': {f'192.0.2.{n}': {'kind': 'cdn', 'name': 'x'} for n in range(1, 6)},
                           'tls': [{'host': h, 'port': 443, 'version': 'tls13', 'versions': []} for h in ('www.acme.test', 'no.test')]}}
        events = [leads('www.acme.test', 'no.test', 'pop.test', resolved_hosts=['192.0.2.1', '192.0.2.2', '192.0.2.3']),
                  leads('no.test', 'pop.test', resolved_hosts=['192.0.2.3', '192.0.2.4']), leads('b.test', 'x.no.test'),
                  leads('c.test', 'x.test', 'y.test'),
                  {'type': 'OPEN_TCP_PORT', 'data': '192.0.2.5:80', 'host': '192.0.2.5', 'port': 80}]
        run = register.Run(model.read(NAME, events, extra), {}, True)
        marks = {name: {'mine': 'no'} for name in ('no.test', '192.0.2.2')}
        snap = view.report_runs([run], marks, ['www.acme.test'])[0].snapshot
        self.assertEqual((list(snap.tls), list(snap.protocols), list(snap.networks)),
                         (['www.acme.test:443'], ['www.acme.test:443'], ['192.0.2.1', '192.0.2.3', '192.0.2.5']))
        self.assertEqual(snap.silent, frozenset({'www.acme.test:8443'}))
        self.assertEqual(snap.aliases, {'www.acme.test': ['pop.test'], 'c.test': None})
        self.assertEqual(len(run.snapshot.tls), 2)  # the evidence stays


class Secrets(unittest.TestCase):
    def test_masked(self):
        for text in (
            f'Verified Secret. Raw result: [{SECRET}]',
            f'Verified Secret. Raw result: [{SECRET}] RawV2 result: [{SECRET}]',
            f'Known Secret Found. Secret Type: [JWT] Secret: [{SECRET}] Product Type: [x] Product: [{SECRET}]',
            f'trufflehog searched HTTP_RESPONSE and found possible secret (FINDING): {SECRET}',
            f'badsecrets module found known JWT secret (FINDING): "{SECRET}"',
            f'Raw result: [line one\n{SECRET}\nline three]',
            f'[FINDING]  Possible Secret Found. Raw result: [{SECRET}] (https://a.example/x)\ttrufflehog\t({SECRET})',
            f'template: [token], Extracted Data: [{SECRET},{SECRET}]',
        ):
            with self.subTest(text=text):
                event = {'type': 'FINDING', 'host': 'a.example', 'module': 'x', 'uuid': 'FINDING:1',
                         'parent_chain': ['FINDING:1', 'FINDING:1'], 'discovery_path': [text],
                         'data_json': {'name': text, 'url': f'https://a.example/{text}', 'description': text}}
                site = {'type': 'URL', 'data_json': {'url': 'https://a.example/', 'http_title': text}, 'host': 'a'}
                certificate = {'host': text, 'org': text, 'domains': [text]}
                snap = model.read(NAME, [event, site], {'certificates': [certificate]})
                for part in ('51Hx', '9vTT8', 'bbccdd'):
                    self.assertNotIn(part, model.mask(text))
                    self.assertNotIn(part, json.dumps(snap.to_json()))
                self.assertEqual(model.mask(model.mask(text)), model.mask(text))

    def test_secrets_without_a_label(self):
        token = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJyb290In0.c2lnbmF0dXJl'
        for text, shown in (
            (f'HTTP response (body) contains JSON Web Token (JWT) [{token}]', '(JWT) [eyJ…]'),
            (f'https://a.example/x?page=2&access_token={token}&y=1', 'x?page=2&access_token=…&y=1'),
            ('https://a.example/?api_key=c2lnbmF0dXJl#top', '?api_key=…#top'),
            ('https://a.example/f?X-Amz-Signature=c2lnbmF0dXJl', 'X-Amz-Signature=…'),
            ('https://bot:c2lnbmF0dXJl@git.example/r.git', 'https://bot:…@git.example/r.git'),
            ('https://ghp_c2lnbmF0dXJlc2lnbmF0dXJl@git.example/r.git', 'https://…@git.example/r.git'),
        ):
            with self.subTest(text=text):
                masked = model.mask(text)
                self.assertIn(shown, masked)
                self.assertEqual(model.mask(masked), masked)
                event = {'type': 'FINDING', 'host': 'a.example', 'module': 'excavate',
                         'data_json': {'name': 'JWT', 'url': text if '://' in text[:9] else '', 'description': text}}
                self.assertNotIn('c2lnbmF0dXJl', json.dumps(model.read(NAME, [event]).to_json()))

    def test_ordinary_addresses_stay_as_they_are(self):
        for text in ('https://a.example/login?next=/token&key_id=5', 'https://a.example:8443/a@b?q=x', 'a@b.example',
                     'ssh://git@git.example/r.git', 'https://a.example/?monkey=1', 'keyJar.example.test'):
            self.assertEqual(model.mask(text), text)

    def test_an_extracted_version_stays_readable(self):
        self.assertTrue(model.mask('template: [apache], Extracted Data: [2.4.49]').endswith('[2.4.49]'))

    def test_what_a_database_cannot_store_is_gone(self):
        site = {'type': 'URL', 'data_json': {'url': 'https://a.example/', 'http_title': 'a\0b\ud800'}, 'host': 'a'}
        self.assertEqual(model.read(NAME, [site]).sites['https://a.example:443']['title'], 'ab?')

    def test_a_label_with_something_invisible_in_it_hides_nothing(self):
        for odd in ('\0', '\x01', '\x08', '\x0b', '\x1f', '\x7f', '\x85', '\x9b', '\r', '\x1b[31m', '\xad',
                    '\u200b', '\u200d', '\u202e', '\u2028', '\u2060', '\ufeff', '\ufe0f', '\u3164',
                    '\U000e0041', '\0\u200b'):
            for text in (f'Sec{odd}ret: [{SECRET}]', f'Secret{odd}: [{SECRET}]', f'Secret:{odd}[{SECRET}]',
                         f'Secret: {odd}[{SECRET}]', f'My{odd}Secret: [{SECRET}]', f'Raw{odd}result: [{SECRET}]',
                         f'Extracted{odd} Data: [{SECRET}]', f'possible secret{odd} (FINDING){odd}: {SECRET}'):
                with self.subTest(text=text):
                    site = {'type': 'URL', 'data_json': {'url': 'https://a.example/', 'http_title': text}, 'host': 'a'}
                    found = {'type': 'FINDING', 'data_json': {'name': text, 'description': text}, 'host': 'a'}
                    snap = model.read(NAME, [site, found], {'certificates': [{'host': text}]})
                    for shown in (json.dumps(snap.to_json()), model.mask(text), str(health.report({}, {text: text}))):
                        self.assertNotIn('51Hx', shown)
                        self.assertNotIn('9vTT8', shown)
                    self.assertNotIn(odd, model.mask(text))

    def test_a_secret_over_several_lines(self):
        for end in ('\n', '\r\n', '\r', '\u2028', '\n\u200b\n'):
            for text in (f'Secret:{end}[{SECRET[:9]}{end}{SECRET}{end}{SECRET}]',
                         f'Raw{end}result: [{end}{SECRET}{end}]',
                         f'secret{end}(FINDING): {SECRET}{end}{SECRET}'):
                with self.subTest(text=text):
                    for part in ('51Hx', '9vTT8', 'bbccdd'):
                        self.assertNotIn(part, model.mask(text))

    def test_visible_text_stays_as_it_is(self):
        for text in ('Grüße\n\tzwei Zeilen\r\ndrei', 'שלום عربي 日本語 🔥', 'My secrets: [a, b, c]', 'NoSecret: [abc]'):
            self.assertEqual(model.mask(text), text)

    def test_only_these_characters_make_a_text_harmless(self):
        """Whoever adds a pattern that matches without one of [ ( @ = J has to change HARMLESS as well."""
        harmless = {c for c in map(chr, range(0x110000)) if model.HARMLESS.fullmatch(c)}
        self.assertEqual(harmless, set(map(chr, range(0x20, 0x7f))) - set('[(@=J'))

    def test_the_short_cuts_hide_exactly_as_much(self):
        def slowly(text):
            """What `mask` says when it holds every text against every pattern."""
            text = model._labelled(text)
            for _, pattern, hint in model.TOKENS:
                text = pattern.sub(hint, text)
            return text

        pieces = ['eyJ', 'eyJhbGciOiJI', '.', 'eyJzdWIiOiIx', '-', '://', 'https://', 'user:', 'pw', '@', 'a.example',
                  '?', '&', ';', '#', 'token=', 'Api-Key=', 'KEY=', 'X-Amz-Signature=', 'sig=', '=', 'Raw result: [',
                  'Secret: [', 'secret (FINDING): ', 'Extracted  Data:[', ']', ')', '(', '[', '…', SECRET, '1.2.3', '\n',
                  '\r', '\t', ' ', '\x0b', '\x1b[31m', '\u200b', '\x7f', '\u017fecret: [', '\u212aey=', 'J', 'é', '\ud800']
        chance, hidden = random.Random(1), 0
        for _ in range(20_000):
            text = ''.join(chance.choices(pieces, k=chance.randrange(12)))
            shown = model.mask(text)
            self.assertEqual(shown, slowly(text), ascii(text))
            hidden += '…' in shown and '…' not in text
        self.assertGreater(hidden, 1000)


class Findings(unittest.TestCase):
    def test_ids_survive_rescans_but_tell_problems_apart(self):
        def one(name='Exposed .git', url='https://a.example/.git?x=1', module='git', **extra):
            return model.finding(name, module=module, url=url, **extra)['id']

        self.assertEqual(len({one(), one(url='https://a.example/.git?x=2'), one(severity='HIGH')}), 1)
        self.assertEqual(len({one(), one(name='Other'), one(url='https://b.example/.git'), one(module='nuclei')}), 4)
        leaks = [one(module='trufflehog', description=f'Raw result: [{k}aaaaaaaaaaaaaaaaaa{k}{k}]') for k in 'xyz']
        self.assertEqual(len(set(leaks)), 3)

    def test_ids_are_the_ones_of_recon_recursion(self):
        """Written down from its own code. A changed id would lose the history and every decision."""
        def one(name, **rest):
            return model.finding(name, **rest)['id']

        self.assertEqual(one('Exposed .git', module='git', url='https://a.example/.git?x=1'), '8f68890c7432')
        self.assertEqual(one('T', module='trufflehog', host='a.example', port=443,
                             description='Raw result: [abcdefghijklmnopqrstuvwxyz]'), 'ae73a4b32fe8')

    def test_hiding_more_does_not_change_an_id(self):
        """The text is part of these ids, as it was hidden when people decided about them."""
        text = 'Details: [https://bot:c2lnbmF0dXJl@git.example/?token=abc] Raw result: [abcdefghijklmnopqrstuvwxyz]'
        found = model.finding('T', module='trufflehog', host='a.example', port=443, description=text)
        self.assertEqual(found['id'], '47c7619778fc')
        self.assertNotIn('c2lnbmF0dXJl', found['description'])

    def test_retirejs_severity_comes_from_its_text(self):
        found = model.finding('Old', module='retirejs', description='Severity: HIGH CVE(s): CVE-2020-11022')
        self.assertEqual((found['severity'], found['cves']), ('HIGH', ['CVE-2020-11022']))


class Differences(unittest.TestCase):
    def test_new_and_gone(self):
        def snap(host):
            found = {'type': 'FINDING', 'host': host, 'module': 'git',
                     'data_json': {'name': 'Open', 'severity': 'HIGH'}}
            return model.read(NAME, [{'type': 'DNS_NAME', 'data': host, 'host': host}, found, FINISHED])

        changes = diff.compare(snap('a.example'), snap('b.example'))
        self.assertEqual(changes['hosts'], {'new': ['b.example'], 'gone': ['a.example']})
        self.assertEqual(changes['findings']['new'], ['[HIGH] Open (b.example)'])
        self.assertFalse(diff.is_empty(changes))
        self.assertTrue(diff.is_empty(diff.compare(snap('a.example'), snap('a.example'))))


LOG = '2027-01-01 00:00:00,000 [{}] {} base.py:1165 {}\n'
CLEAN = {'ok': True, 'failed': {}, 'skipped': {}, 'blind': []}


class Health(unittest.TestCase):
    def test_a_clean_scan(self):
        self.assertEqual(health.report({'scan.log': LOG.format('INFO', 'bbot.scanner', 'Starting scan x')}, {}), CLEAN)

    def test_without_a_log_nothing_worked(self):
        for logs in ({}, {'console.log': ' \n'}, {'error.log': 'x'}, {'notes.txt': 'x'}, {'other.log': 'x'}):
            with self.subTest(logs=logs):
                found = health.report(logs, {}, modules=['git'])
                self.assertFalse(found['ok'])
                self.assertEqual(found['failed']['git'], health.NO_LOG)
                self.assertTrue(health.broke(found, 'anything'))
                self.assertEqual(found['blind'], [health.NO_LOG])
        for name in ('console.log', 'scan.log', 'scan.log.2027-01-01_00-00-00.gz'):
            self.assertTrue(health.report({name: 'x'}, None)['ok'])

    def test_a_scan_that_ended_with_an_error_proves_nothing(self):
        found = health.report({'console.log': '[ERRR] Setup hard-failed for git: x'}, {}, f'Secret: [{SECRET}]')
        self.assertTrue(health.broke(found, 'nuclei'))
        self.assertEqual(found['failed']['git'], 'x')
        self.assertNotIn('51Hx', json.dumps(found))

    def test_missing_keys_do_not_make_a_scan_unhealthy(self):
        found = health.report({'console.log': '[INFO] Setup soft-failed for virustotal: No API key set\n'}, {})
        self.assertEqual((found['ok'], found['skipped']), (True, {'virustotal': 'No API key set'}))
        self.assertEqual(found['blind'], ['Sources that need an API key were not asked'])

    def test_broken_modules(self):
        found = health.report({
            'console.log': '[ERRR] Setup hard-failed for nuclei: no templates\n'
            '[ERRR] nuclei: Setting error state\n'
            '\x1b[1;38;5;196m[ERRR]\x1b[0m crt: Setting error state: Setting error state due to 5 failed\r\n'
            '[ERRR] Failed to install dependencies for 2 modules: gowitness,strange (--force to run module anyway)\n'
            '[INFO] Setup soft-failed for crt: slow\n',
            'scan.log': LOG.format('ERROR', 'bbot.modules.crt', 'Setting error state: again')
            + LOG.format('ERROR', 'bbot.modules.certspotter', 'Setting error state: 5 failed HTTP requests')
            + LOG.format('ERROR', 'bbot.modules.portscan', 'Critical failure in module portscan: boom'),
        }, {})
        self.assertFalse(found['ok'] or found['skipped'])
        self.assertEqual(set(found['failed']), {'nuclei', 'crt', 'gowitness', 'strange', 'certspotter', 'portscan'})
        self.assertEqual(found['failed']['nuclei'], 'no templates')
        self.assertEqual(found['blind'], [
            'Subdomains from certificate logs may be missing',
            'Screenshots may be missing',
            'Known vulnerabilities may be missing',
            'Open ports may be missing',
            'Results from strange may be missing',
        ])

    def test_a_source_that_did_not_answer(self):
        """The module goes on, but nobody knows what the source would have said. The texts are BBOT 3.1.1's."""
        for module, text in {
            'wayback': 'Error connecting to archive.org for query "example.com": request timed out after 70s',
            'crt': 'Query "example.com" failed (no response)',
            'rapiddns': 'Error parsing results for query "example.com" (status code 502)',
            'certspotter': 'Error parsing results for "example.com": bad JSON',
            'hackertarget': 'Error retrieving results for example.com: boom',
            'github_org': 'Github is rate-limiting us (HTTP status: 403)',
        }.items():
            with self.subTest(module):
                found = health.report({'scan.log': LOG.format('INFO', f'bbot.modules.{module}', text)}, {})
                self.assertEqual((found['ok'], found['failed']), (False, {module: text}))
                self.assertTrue(health.broke(found, module))
                self.assertEqual(len(found['blind']), 1)

    def test_a_query_that_is_tried_again_has_not_failed_yet(self):
        text = 'Error connecting to archive.org for query "example.com" (timed out), retrying (1/2)'
        self.assertEqual(health.report({'scan.log': LOG.format('INFO', 'bbot.modules.wayback', text)}, {}), CLEAN)

    def test_a_source_that_refused_us_at_the_start(self):
        found = health.report({'console.log': '[INFO] Setup soft-failed for github_org: Error with API ({\n'}, {})
        self.assertEqual((found['failed'], found['skipped']), ({'github_org': 'Error with API ({'}, {}))
        self.assertEqual(found['blind'], ['Public code may be missing'])

    def test_failed_checks_of_the_kit_count(self):
        found = health.report({'console.log': 'x'}, {'email': 'no DNS answer for example.com'})
        self.assertEqual(found['failed'], {'email': 'no DNS answer for example.com'})
        self.assertEqual(found['blind'], ['Mail security problems may be missing'])

    def test_text_from_servers_cannot_hide_or_invent_much(self):
        text = ('[URL]  http://x/ - [Setup hard-failed for nuclei: x]\n'
                '[INFO] excavate: found Setup hard-failed for nuclei: x\n'
                '[INFO] title \u2028[ERRR] Setup hard-failed for nuclei: x\n')
        self.assertTrue(health.report({'console.log': text}, {})['ok'])

    def test_a_progress_line_cannot_cover_a_failure(self):
        found = health.report({'console.log': 'working\r[ERRR] Setup hard-failed for nuclei: x\n'}, {})
        self.assertEqual(found['failed'], {'nuclei': 'x'})

    def test_a_report_can_be_stored(self):
        found = health.report({'scan.log': '[ERRR] Setup hard-failed for git: a\0b'},
                              {'e\0mail': f'Sec\0ret: [{SECRET}]'})
        self.assertEqual((found['failed']['git'], set(found['failed'])), ('ab', {'git', 'email'}))
        self.assertNotIn('51Hx', json.dumps(found))
        self.assertNotIn('\\u0000', json.dumps(found))

    def test_errors_that_a_module_survived(self):
        logs = {'console.log': '[ERRR] Error in git.handle_event(URL("http://x/")): git.py:20:handle_event(): boom\n'
                '[CRIT] Error in BaseModule._worker(): base.py:1:x(): boom\n'
                "[WARN] http: http Cancelling event handler task http.handle_batch() because it's been running for 9s\n"
                '[INFO] nuclei: [FTL] Could not run nuclei: no templates provided\n'}
        self.assertTrue(health.report(logs, {})['ok'])
        self.assertEqual(set(health.errors(logs)), {'git', '', 'http', 'nuclei'})


if __name__ == '__main__':
    unittest.main()
