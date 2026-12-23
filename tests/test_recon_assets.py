"""Which assets are ours, where the next scan starts, and who closes what."""
import copy
import datetime as dt
import unittest

from easm.recon import KitError, assets, model, owners, scope

NOW = dt.datetime(2029, 1, 1, tzinfo=dt.timezone.utc)


def allowed(**changes):
    about = {'name': 't', 'granted_by': 'Jo', 'expires': NOW.date(), 'targets': ['acme.com', '192.0.2.0/24'],
             'blacklist': ['old.acme.com']}
    return scope.Scope(**{**about, **changes})


def row(host, **about):
    return {'host': host, 'ips': ['192.0.2.1'], 'ports': [], 'sites': [], 'last_seen': '2028-12-30T00:00:00Z', **about}


def judge(*rows, issues=(), domains=(), marks=None, **scope_):
    found = assets.judge(allowed(**scope_), list(rows), issues, domains, marks or {}, NOW)
    return {a['host']: a['mine'] for a in found}


class AssetsTest(unittest.TestCase):
    def test_confidence(self):
        for about, score, state in (
            ({}, 80, 'verified'),
            ({'cloud': {'verdict': 'yours'}}, 100, 'verified'),
            ({'cloud': {'verdict': 'missing'}}, 60, 'unsure'),
            ({'cloud': {'verdict': 'dangling'}}, 30, 'unsure'),
            ({'cloud': {'verdict': 'unknown'}}, 80, 'verified'),
            ({'ips': []}, 60, 'unsure'),
            ({'last_seen': '2028-06-01T00:00:00Z'}, 60, 'unsure'),
            ({'last_seen': None}, 60, 'unsure'),
        ):
            with self.subTest(about):
                mine = judge(row('www.acme.com', **about))['www.acme.com']
                self.assertEqual((mine['score'], mine['state'], mine['seed']), (score, state, state == 'verified'))
                self.assertIn('In your permission, as part of acme.com', mine['why'])

    def test_a_takeover_needs_a_person(self):
        issue = {'host': 'promo.acme.com', 'name': 'Dangling CNAME, probable subdomain takeover'}
        self.assertEqual(judge(row('promo.acme.com'), issues=[issue])['promo.acme.com']['state'], 'unsure')

    def test_people_overrule_the_score(self):
        marks = assets.mark({}, allowed(), ['www.acme.com'], mine='no')
        marks = assets.mark(marks, allowed(), ['dead.acme.com'], mine='yes', tags=['Berlin'])
        found = judge(row('www.acme.com'), row('dead.acme.com', ips=[]), marks=marks)
        self.assertEqual((found['www.acme.com']['state'], found['www.acme.com']['seed']), ('rejected', False))
        self.assertEqual((found['dead.acme.com']['state'], found['dead.acme.com']['seed']), ('confirmed', True))
        marks = assets.mark(marks, allowed(), ['www.acme.com'], mine='')
        self.assertEqual(judge(row('www.acme.com'), marks=marks)['www.acme.com']['state'], 'verified')

    def test_only_assets_the_permission_covers_become_seeds(self):
        names = ['other.com', 'x.old.acme.com', '192.0.2.9', 'vpn.acme.com', '10.0.0.1']
        marks = assets.mark({}, allowed(), names, mine='yes')
        rows = assets.judge(allowed(), [row('www.acme.com')], [], [], marks, NOW)
        self.assertEqual(assets.seeds(rows), ['192.0.2.9', 'vpn.acme.com', 'www.acme.com'])
        where = {r['host']: r['mine']['scope'] for r in rows}
        self.assertEqual((where['other.com'], where['x.old.acme.com']), ('outside', 'excluded'))
        self.assertEqual(assets.seeds(assets.judge(allowed(strict=True), [], [], [], marks, NOW)), ['192.0.2.9'])

    def test_domains_of_our_companies_are_tracked_with_their_evidence(self):
        marks = assets.mark({}, allowed(), ['shop.fox.com', 'cub.com', 'den.com'], tags=['New'])
        domains = [{'domain': 'fox.com', 'certainty': 'likely', 'why': ['Website of Fox', 'On the same certificate']},
                   {'domain': 'cub.com', 'certainty': 'possible', 'why': ['Hint', 'Hint 2']}]
        found = judge(domains=domains, marks=marks)
        self.assertEqual({h: (m['score'], m['state'], m['seed']) for h, m in found.items()}, {
            'shop.fox.com': (85, 'verified', False), 'cub.com': (40, 'unsure', False), 'den.com': (0, 'unsure', False)})

    def test_suppliers_are_never_ours(self):
        supplier = allowed(kind='supplier', max_intensity='passive')
        with self.assertRaisesRegex(KitError, 'supplier'):
            assets.mark({}, supplier, ['www.acme.com'], mine='yes')
        marks = assets.mark({}, supplier, ['www.acme.com'], tags=['Payroll'])
        mine = assets.judge(supplier, [row('www.acme.com')], [], [], marks, NOW)[0]['mine']
        self.assertEqual((mine['state'], mine['seed'], mine['tags']), ('unsure', False, ['Payroll']))

    def test_tags(self):
        marks = assets.mark({}, allowed(), ['A.acme.com.'], tags=['Berlin', ' berlin ', 'two\x07 words', ''])
        marks = assets.mark(marks, allowed(), ['a.acme.com'], add=['Payments'], drop=['BERLIN'], today=NOW)
        self.assertEqual(marks, {'a.acme.com': {'mine': '', 'tags': ['two words', 'Payments'],
                                                'at': '2029-01-01T00:00:00Z'}})
        for bad in (['x' * 41], [str(n) for n in range(11)]):
            with self.assertRaises(KitError):
                assets.mark(marks, allowed(), ['a.acme.com'], tags=bad)
        self.assertEqual(assets.forget(marks, ['a.acme.com']), {})
        with self.assertRaisesRegex(KitError, 'not tracked'):
            assets.forget({}, ['a.acme.com'])

    def test_only_plain_hosts(self):
        for host in ('', 'acme', 'https://acme.com/', 'a b.com', '10.0.0.0/8', '*.acme.com', '../x.com', 'fe80::1%<b>'):
            with self.subTest(host), self.assertRaises(KitError):
                assets.mark({}, allowed(), ['ok.acme.com', host], mine='yes')

    def test_a_day_and_too_many(self):
        self.assertEqual(assets.mark({}, allowed(), ['a.com'], today=NOW.date())['a.com']['at'], '2029-01-01T00:00:00Z')
        with self.assertRaisesRegex(KitError, 'at most 5000'):
            assets.mark({}, allowed(), [f'h{n}.acme.com' for n in range(5001)])

    def test_the_old_record_is_never_changed(self):
        old = assets.mark({}, allowed(), ['a.acme.com'], mine='yes', tags=['One'])
        kept = copy.deepcopy(old)
        assets.mark(old, allowed(), ['a.acme.com', 'b.acme.com'], mine='no', add=['Two'])
        assets.forget(old, ['a.acme.com'])
        judge(row('a.acme.com'), marks=old)
        self.assertEqual(old, kept)

    def test_origins_come_from_the_newest_scan_that_knows(self):
        def snap(day, profile='standard', **hosts):
            found = {f'{h}.acme.com': {'path': [{'type': 'DNS_NAME', 'module': m}] if m else []} for h,
                m in hosts.items()}
            return model.Snapshot(f't.{profile}.{day}-000000', 't', profile, f'{day}-000000', True, hosts=found)

        snaps = [snap('20280101', a='crt', b='dns'), snap('20280102', a='http', b=''),
                 snap('20280103', 'verify-standard', a='seed')]
        found = assets.origins(snaps, ['a.acme.com', 'b.acme.com', 'c.acme.com'])
        self.assertEqual({host: path[0]['module'] for host, path in found.items()},
                         {'a.acme.com': 'http', 'b.acme.com': 'dns', 'c.acme.com': 'confirmed'})


class OwnersTest(unittest.TestCase):
    def test_the_most_precise_rule_wins(self):
        rules = {'*.corp.test': 'IT', '*.shop.corp.test': 'Shop', 'pay.shop.corp.test': 'Payments',
            'tag:Berlin': 'Berlin'}
        for host, tags, owner in (
            ('pay.shop.corp.test', ['berlin'], 'Payments'), ('a.shop.corp.test', [], 'Shop'),
            ('shop.corp.test', [], 'IT'), ('corp.test', ['berlin'], 'Berlin'), ('evilcorp.test', [], ''),
        ):
            self.assertEqual(owners.find(rules, host, tags)[0], owner)

    def test_a_person_wins_over_every_rule(self):
        rules = owners.save({}, ' WWW.corp.test. ', '  Web\n team ')
        issues = [{'host': 'www.corp.test', 'owner': 'Jo'}, {'host': 'www.corp.test', 'owner': ''},
                  {'host': 'x.test', 'owner': ''}]
        self.assertEqual(owners.assign(rules, issues, []), [{'what': 'www.corp.test', 'owner': 'Web team'}])
        self.assertEqual([(i['owner'], i['owner_rule']) for i in issues],
                         [('Jo', ''), ('Web team', 'www.corp.test'), ('', '')])

    def test_rules_can_be_removed(self):
        rules = owners.save({}, 'tag:Berlin', 'Berlin')
        self.assertEqual(owners.save(rules, 'tag:Berlin', ''), {})
        self.assertEqual(rules, {'tag:Berlin': 'Berlin'})
        with self.assertRaisesRegex(KitError, 'no owner'):
            owners.save({}, 'tag:Berlin', '')
        with self.assertRaisesRegex(KitError, 'at most 1000'):
            owners.save({f'h{n}.test': 'IT' for n in range(1000)}, 'one.more.test', 'IT')

    def test_what_is_not_a_host_is_refused(self):
        for what in ('', '*', '*.', 'corp', 'tag:', 'a b.test', '*.*.corp.test', 'https://corp.test/'):
            with self.subTest(what), self.assertRaisesRegex(KitError, 'not a host'):
                owners.save({}, what, 'IT')


if __name__ == '__main__':
    unittest.main()
