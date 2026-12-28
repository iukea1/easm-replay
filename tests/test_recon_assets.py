"""Which assets are ours, where the next scan starts, and who closes what."""
import copy
import datetime as dt
import itertools
import unittest
from unittest.mock import patch

from easm.recon import KitError, assets, model, owners, ranges, scope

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
    def test_the_name_and_the_server_are_judged_apart(self):
        away = {'ips': ['203.0.113.9']}  # not in a network of the permission
        for about, state, name, server, seed in (
            ({}, 'verified', 'yours', 'yours', True),  # its address is in the approved network
            (away, 'unsure', 'yours', 'unsure', True),
            ({**away, 'cloud': {'verdict': 'yours'}}, 'verified', 'yours', 'yours', True),
            ({**away, 'cloud': {'verdict': 'missing'}}, 'unsure', 'yours', 'unsure', False),
            ({**away, 'cloud': {'verdict': 'dangling'}}, 'unsure', 'yours', 'unsure', False),
            ({**away, 'cloud': {'verdict': 'unknown'}}, 'unsure', 'yours', 'unsure', True),
            ({**away, 'cloud': {'verdict': 'shared'}}, 'vendor', 'yours', 'vendor', True),
            ({'cloud': {'verdict': 'missing'}}, 'unsure', 'yours', 'unsure', False),  # the evidence disagrees
            ({'ips': ['192.0.2.1', '203.0.113.9']}, 'unsure', 'yours', 'unsure', True),
            ({'ips': []}, 'unsure', 'yours', 'unsure', False),
            ({'last_seen': '2028-06-01T00:00:00Z'}, 'unsure', 'yours', 'unsure', False),
            ({'last_seen': None}, 'unsure', 'yours', 'unsure', False),
        ):
            with self.subTest(about):
                mine = judge(row('www.acme.com', **about))['www.acme.com']
                self.assertEqual((mine['state'], mine['name'], mine['server'], mine['seed']),
                                 (state, name, server, seed))
                self.assertEqual(mine['score'] >= assets.AUTO, state == 'verified')
                self.assertIn('In your permission, as part of acme.com', mine['why'])
                self.assertGreater(len(mine['why']), 1)

    def test_review_stops_at_seventy_even_when_both_name_and_network_are_ours(self):
        for score, state in ((69, 'unsure'), (70, 'verified'), (71, 'verified')):
            with self.subTest(score), patch.object(assets, 'PROVEN', score - 40):
                mine = judge(row('www.acme.com'))['www.acme.com']
                self.assertEqual((mine['score'], mine['state'], mine['review']), (score, state, score < 70))

    def test_an_address_needs_evidence_independent_of_its_network(self):
        host = '192.0.2.9'
        mine = judge(row(host, ips=[], ports=[443]))[host]
        self.assertEqual((mine['score'], mine['state'], mine['review']), (60, 'unsure', True))
        self.assertIn('Its network alone cannot show who runs this address now', mine['why'])
        cloud = judge(row(host, ips=[], ports=[443], cloud={'verdict': 'yours'}))[host]
        self.assertEqual((cloud['state'], cloud['review']), ('verified', False))

    def test_an_approved_network_cannot_identify_the_account_behind_a_shared_service(self):
        mine = judge(row('www.acme.com', cloud={'verdict': 'shared'}))['www.acme.com']
        self.assertEqual((mine['state'], mine['review']), ('unsure', True))

    def test_a_forgotten_name_at_a_strangers_server_is_not_verified(self):
        mine = judge(row('old-promo.acme.com', ips=['203.0.113.9'], ports=[443]))['old-promo.acme.com']
        self.assertEqual((mine['state'], mine['name'], mine['server']), ('unsure', 'yours', 'unsure'))
        self.assertIn('Nothing shows yet whose server it is', mine['why'])
        self.assertTrue(mine['seed'])  # the name is ours, so discovery still starts there

    def test_names_that_lead_to_vendors(self):
        for target, state, reason in (
            ('acme.myshopify.com', 'vendor', 'It points to acme.myshopify.com, a service of someone else'),
            ('d1.cloudfront.net', 'vendor', 'It points to d1.cloudfront.net, which stands in front of many customers'),
            ('acme.com.edgekey.net', 'vendor', 'in front of many customers'),
            # Somebody's own part of a cloud: whose, only an export of the account can tell.
            ('web-1.eu-west-1.elb.amazonaws.com', 'unsure', 'at AWS (load balancer), in an unknown account'),
            ('ec2-203-0-113-9.compute-1.amazonaws.com', 'unsure', 'not known as yours'),
            ('acme.duckdns.org', 'unsure', 'not known as yours'),  # anyone's machine at home
            ('promo.agency.com', 'unsure', 'It points to promo.agency.com, a domain that is not known as yours'),
            ('notmyshopify.com', 'unsure', 'not known as yours'),
            ('web.acme.com', 'unsure', 'Nothing shows yet whose server it is'),  # an alias within the domain
        ):
            with self.subTest(target):
                mine = judge(row('shop.acme.com', ips=[target, '203.0.113.9']))['shop.acme.com']
                self.assertEqual((mine['state'], mine['name'], mine['seed']), (state, 'yours', True))
                self.assertIn(reason, '. '.join(mine['why']))

    def test_a_vendor_behind_which_your_account_was_found_is_yours(self):
        found = judge(row('cdn.acme.com', ips=['d1.cloudfront.net', '203.0.113.9'], cloud={'verdict': 'yours'}),
                      row('shop.acme.com', ips=['acme.myshopify.com'], ports=[443], cloud={'verdict': 'yours'}))
        self.assertEqual(found['cdn.acme.com']['state'], 'verified')
        # The account still lists the name, but DNS leads elsewhere by now.
        self.assertEqual(found['shop.acme.com']['state'], 'unsure')

    def test_a_name_that_points_to_nothing_needs_a_person(self):
        mine = judge(row('gone.acme.com', ips=['acme.herokuapp.com']))['gone.acme.com']
        self.assertEqual((mine['state'], mine['server']), ('unsure', 'unsure'))
        self.assertIn('It points to acme.herokuapp.com, which has no address', mine['why'])
        self.assertTrue(mine['seed'])  # the next scan has to look for a takeover there

    def test_shared_addresses_are_the_providers(self):
        def at(ips, **providers):
            known = {ip: {'provider': 'cloudflare' if shared else 'aws', 'region': '', 'shared': shared}
                     for ip, shared in zip(ips, providers.values())}
            return judge(row('www.acme.com', ips=ips, evidence={'providers': known}))['www.acme.com']

        mine = at(['203.0.113.1', '203.0.113.2'], a=True, b=True)
        self.assertEqual(mine['state'], 'vendor')
        self.assertIn('Behind Cloudflare addresses that many customers share', mine['why'])
        mine = at(['203.0.113.1'], a=False)
        self.assertEqual(mine['state'], 'unsure')
        self.assertIn('Runs at AWS, in an unknown account', mine['why'])
        self.assertEqual(at(['203.0.113.1', '203.0.113.2'], a=True)['state'], 'unsure')  # one of them is not shared

    def test_discovery_reaches_as_far_as_before(self):
        """Names started a scan when 60 points for the permission, 20 for an answer and the warnings made 80."""
        cases = itertools.product(
            ([], ['192.0.2.1'], ['203.0.113.9'], ['acme.myshopify.com'], ['x.agency.com', '203.0.113.9']),
            ([], [443]), ('2028-12-30T00:00:00Z', '2028-06-01T00:00:00Z', None),
            (None, 'yours', 'missing', 'dangling', 'shared', 'unknown'), (False, True))
        for ips, ports, seen, verdict, takeover in cases:
            points = 60 + 20 * bool(seen and seen > '2028-12' and (ips or ports))
            points += {'yours': 20, 'missing': -20, 'dangling': -50}.get(verdict, 0)
            points -= 50 * (takeover and verdict != 'dangling')
            old = points >= 80 and bool(seen and seen > '2028-12' and (ips or ports))
            with self.subTest(ips=ips, ports=ports, seen=seen, verdict=verdict, takeover=takeover):
                issues = [{'host': 'a.acme.com', 'name': 'Subdomain takeover'}] if takeover else []
                about = {'ips': ips, 'ports': ports, 'last_seen': seen, 'cloud': verdict and {'verdict': verdict}}
                self.assertEqual(judge(row('a.acme.com', **about), issues=issues)['a.acme.com']['seed'], old)

    def test_an_unknown_domain_behind_a_shared_address_is_a_question(self):
        """Such a domain may have expired and belong to a stranger by now, who also gets a shared address."""
        about = {'ips': ['old.agency.com', '203.0.113.9'], 'cloud': {'verdict': 'shared'}}
        mine = judge(row('a.acme.com', **about))['a.acme.com']
        self.assertEqual((mine['state'], mine['server']), ('unsure', 'unsure'))
        about['evidence'] = {'known': ['old.agency.com']}
        self.assertEqual(judge(row('a.acme.com', **about))['a.acme.com']['state'], 'vendor')

    def test_what_belongs_to_a_supplier_is_the_suppliers(self):
        for ips, suppliers in ((['pay.fast.com', '203.0.113.9'], {'pay.fast.com': 'fastpay'}),
                               (['203.0.113.9'], {'203.0.113.9': 'fastpay'})):
            with self.subTest(ips):
                mine = judge(row('pay.acme.com', ips=ips, evidence={'suppliers': suppliers}))['pay.acme.com']
                self.assertEqual((mine['state'], mine['server'], mine['seed']), ('vendor', 'vendor', True))
                self.assertIn('It leads to your supplier fastpay', mine['why'])

    def test_a_certificate_is_a_hint_and_never_enough(self):
        def hint(*certificates, **about):
            about = {'ips': ['203.0.113.9'], **about}
            return judge(row('www.acme.com', **about, evidence={'certificates': list(certificates)}))['www.acme.com']

        none = hint()
        ours = hint({'org': 'Acme Inc.', 'ours': True, 'domains': ['acme.com']})
        other = hint({'org': 'Agency Ltd', 'ours': False, 'domains': ['agency.com']})
        self.assertEqual({m['state'] for m in (none, ours, other)}, {'unsure'})
        self.assertTrue(other['score'] < none['score'] < ours['score'] < assets.AUTO)
        self.assertIn('Its certificate was issued to Acme Inc., a company of yours', ours['why'])
        self.assertIn('Its certificate was issued to Agency Ltd', other['why'])
        self.assertIn('Its certificate names other domains only', other['why'])
        self.assertEqual(hint({'org': 'Agency Ltd', 'ours': False, 'domains': []}, ips=['192.0.2.1'])['state'],
                         'verified')  # the network outweighs it

    def test_a_domain_that_nobody_proved(self):
        evidence = {'unproven': ['acme.com']}
        found = judge(row('www.acme.com', evidence=evidence), row('192.0.2.1', evidence=evidence))
        mine = found['www.acme.com']
        self.assertEqual((mine['state'], mine['name'], mine['server'], mine['seed']),
                         ('unsure', 'unsure', 'yours', False))
        self.assertIn('Nobody has proven control of acme.com', mine['why'])
        self.assertEqual(found['192.0.2.1']['name'], 'yours')
        # Without proof of the network, an address in it says nothing.
        mine = judge(row('www.acme.com', evidence={'unproven': ['192.0.2.0/24']}))['www.acme.com']
        self.assertEqual((mine['state'], mine['name'], mine['server']), ('unsure', 'yours', 'unsure'))

    def test_an_address_off_limits_is_no_sign(self):
        mine = judge(row('www.acme.com'), blacklist=['192.0.2.1'])['www.acme.com']
        self.assertEqual((mine['state'], mine['server']), ('unsure', 'unsure'))

    def test_a_takeover_needs_a_person(self):
        issue = {'host': 'promo.acme.com', 'name': 'Dangling CNAME, probable subdomain takeover'}
        for about in ({}, {'ips': ['acme.myshopify.com', '203.0.113.9']}, {'cloud': {'verdict': 'yours'}}):
            with self.subTest(about):
                mine = judge(row('promo.acme.com', **about), issues=[issue])['promo.acme.com']
                self.assertEqual((mine['state'], mine['server'], mine['seed']), ('unsure', 'unsure', False))
                self.assertIn('Somebody else may control what it points to', mine['why'])

    def test_no_evidence_is_a_question(self):
        mine = judge(row('stranger.com', ips=[], last_seen=None))['stranger.com']
        self.assertEqual((mine['state'], mine['name'], mine['server'], mine['score'], mine['seed']),
                         ('unsure', 'unsure', 'unsure', 0, False))

    def test_evidence_alone_never_rejects(self):
        issue = {'host': 'a.acme.com', 'name': 'Subdomain takeover'}
        evidence = {'unproven': ['acme.com'], 'certificates': [{'org': 'B', 'ours': False, 'domains': ['b.com']}]}
        mine = judge(row('a.acme.com', ips=['x.b.com'], cloud={'verdict': 'missing'}, evidence=evidence),
                     issues=[issue])['a.acme.com']
        self.assertEqual((mine['state'], mine['score']), ('unsure', 0))

    def test_people_overrule_every_kind_of_evidence(self):
        vendor = {'ips': ['acme.myshopify.com', '203.0.113.9']}
        for answer, state, seed in (('yes', 'confirmed', True), ('no', 'rejected', False)):
            for about in ({}, vendor, {'cloud': {'verdict': 'missing'}}, {'evidence': {'unproven': ['acme.com']}}):
                with self.subTest(answer=answer, about=about):
                    marks = assets.mark({}, allowed(), ['a.acme.com'], mine=answer)
                    mine = judge(row('a.acme.com', **about), marks=marks)['a.acme.com']
                    self.assertEqual((mine['state'], mine['seed']), (state, seed))

    def test_the_order_of_the_evidence_does_not_matter(self):
        certificates = [{'org': 'Acme', 'ours': True, 'domains': ['acme.com']},
                        {'org': 'B', 'ours': False, 'domains': ['b.com']}]
        ips = ['x.agency.com', 'acme.myshopify.com', '203.0.113.9', '192.0.2.1']
        first, second = (
            judge(row('a.acme.com', ips=ips[::way], evidence={'certificates': certificates[::way]})) for way in (1, -1))
        self.assertEqual(first, second)

    def test_evidence_does_not_stay_in_the_row(self):
        rows = assets.judge(allowed(), [row('a.acme.com', evidence={'unproven': []})], [], [], {}, NOW)
        self.assertNotIn('evidence', rows[0])
        self.assertIsInstance(assets.SCORING, str)

    def test_gather_collects_what_the_target_knows(self):
        supplier = scope.Scope('fastpay', 'Jo', NOW.date(), ['fast.com', '203.0.113.0/28'], kind='supplier')
        sister = scope.Scope('sister', 'Jo', NOW.date(), ['sister.com'])
        lists = ranges.Ranges({'cloudflare': ranges.table([('198.51.100.0/24', '', True)])})
        companies = [{'name': 'Acme, Inc.', 'status': 'owned'}, {'name': 'Sold Ltd', 'status': 'sold'}]
        certificates = [{'host': 'a.acme.com', 'org': 'ACME', 'domains': ['acme.com']},
                        {'host': 'a.acme.com', 'org': 'Sold', 'domains': []}, {'host': 'b.acme.com', 'org': 'X'}]
        rows = [row('a.acme.com', ips=['pay.fast.com', 'x.sister.com', '203.0.113.3', '198.51.100.7', '192.0.2.1'])]
        found = assets.gather(rows, {'tracked.acme.com': {}}, certificates=certificates, companies=companies,
                              others=[supplier, sister], ranges=lists, unproven=['acme.com'])
        self.assertEqual([r['host'] for r in found], ['a.acme.com', 'tracked.acme.com'])
        self.assertEqual(found[0]['evidence'], {
            'unproven': ['acme.com'], 'suppliers': {'pay.fast.com': 'fastpay', '203.0.113.3': 'fastpay'},
            'known': ['x.sister.com'],
            'providers': {'198.51.100.7': {'provider': 'cloudflare', 'region': '', 'shared': True}},
            'certificates': [{'org': 'ACME', 'ours': True, 'domains': ['acme.com']},
                             {'org': 'Sold', 'ours': False, 'domains': []}]})
        self.assertEqual(found[1]['evidence']['unproven'], ['acme.com'])
        # Without a list of companies, the name on a certificate says nothing.
        found = assets.gather(rows, {}, certificates=certificates)
        self.assertEqual([c['ours'] for c in found[0]['evidence']['certificates']], [None, None])

    def test_another_target_of_yours_is_no_stranger(self):
        about = {'ips': ['x.sister.com', '203.0.113.9'], 'evidence': {'known': ['x.sister.com']}}
        self.assertNotIn('not known as yours', '. '.join(judge(row('a.acme.com', **about))['a.acme.com']['why']))

    def test_people_overrule_the_score(self):
        marks = assets.mark({}, allowed(), ['www.acme.com'], mine='no')
        marks = assets.mark(marks, allowed(), ['dead.acme.com'], mine='yes', tags=['Berlin'])
        found = judge(row('www.acme.com'), row('dead.acme.com', ips=[]), marks=marks)
        self.assertFalse(any(m['review'] for m in found.values()))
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
            'shop.fox.com': (55, 'unsure', False), 'cub.com': (25, 'unsure', False), 'den.com': (0, 'unsure', False)})
        said = [{'domain': 'fox.com', 'certainty': 'yours', 'why': ['You entered it for Fox']}]
        mine = judge(domains=said, marks=marks)['shop.fox.com']  # its name is ours, but no scan has seen a server
        self.assertEqual((mine['name'], mine['server'], mine['state']), ('yours', 'unsure', 'unsure'))

    def test_suppliers_are_never_ours(self):
        supplier = allowed(kind='supplier', max_intensity='passive')
        with self.assertRaisesRegex(KitError, 'supplier'):
            assets.mark({}, supplier, ['www.acme.com'], mine='yes')
        marks = assets.mark({}, supplier, ['www.acme.com'], tags=['Payroll'])
        mine = assets.judge(supplier, [row('www.acme.com')], [], [], marks, NOW)[0]['mine']
        self.assertFalse(mine['review'])
        self.assertEqual((mine['state'], mine['seed'], mine['tags']), ('unsure', False, ['Payroll']))

    def test_tags(self):
        marks = assets.mark({}, allowed(), ['A.acme.com.'], tags=['Berlin', ' berlin ', 'two\x07 words', ''])
        marks = assets.mark(marks, allowed(), ['a.acme.com'], add=['Payments'], drop=['BERLIN'], today=NOW)
        self.assertEqual(marks, {'a.acme.com': {'mine': '', 'tags': ['two words', 'Payments'],
                                                'at': '2029-01-01T00:00:00Z'}})
        marks = assets.mark(marks, allowed(), ['a.acme.com'], drop=[' Two \x07  WORDS'], today=NOW)  # spelled as `add` takes it
        self.assertEqual(marks['a.acme.com']['tags'], ['Payments'])
        for bad in (['x' * 41], [str(n) for n in range(11)]):
            with self.assertRaises(KitError):
                assets.mark(marks, allowed(), ['a.acme.com'], tags=bad)
        self.assertEqual(assets.forget(marks, ['a.acme.com']), {})
        with self.assertRaisesRegex(KitError, 'not tracked'):
            assets.forget({}, ['a.acme.com'])

    def test_hidden_labels(self):
        marks = assets.mark({}, allowed(), ['a.acme.com', 'b.acme.com'], add=['Shop'], hide=['sign-in', 'mail', 'mail'], today=NOW)
        self.assertEqual(marks['b.acme.com'], {'mine': '', 'tags': ['Shop'], 'hidden': ['mail', 'sign-in'], 'at': '2029-01-01T00:00:00Z'})
        marks = assets.mark(marks, allowed(), ['a.acme.com'], show=['mail', 'api'])
        self.assertEqual([marks[h]['hidden'] for h in ('a.acme.com', 'b.acme.com')], [['sign-in'], ['mail', 'sign-in']])
        for change in ({'mine': 'yes'}, {'mine': 'no'}, {'tags': ['Berlin']}, {'add': ['PCI']}, {'drop': ['Berlin']}):
            marks = assets.mark(marks, allowed(), ['a.acme.com'], **change)
            self.assertEqual(marks['a.acme.com']['hidden'], ['sign-in'], change)
        marks = assets.mark(marks, allowed(), ['a.acme.com'], show=['sign-in'])
        self.assertEqual((marks['a.acme.com']['tags'], 'hidden' in marks['a.acme.com']), (['PCI'], False))

    def test_labels_are_hidden_on_all_hosts_or_on_none(self):
        for bad in ({'hide': ['Sign-in']}, {'hide': ['mail', 'made-up']}, {'show': ['']}, {'hide': [['mail']]}):
            with self.assertRaisesRegex(KitError, 'no label'):
                assets.mark({}, allowed(), ['a.acme.com'], **bad)
        with self.assertRaises(KitError):
            assets.mark({}, allowed(), ['a.acme.com', 'nonsense'], hide=['mail'])

    def test_hiding_a_label_does_not_track_the_asset(self):
        marks = assets.mark({}, allowed(), ['a.acme.com', 'never-seen.acme.com'], hide=['mail', 'api'])
        self.assertEqual(marks['a.acme.com'], {'hidden': ['api', 'mail']})
        found = judge(row('a.acme.com'), marks=marks)
        self.assertEqual({host: mine['tracked'] for host, mine in found.items()}, {'a.acme.com': False})
        with self.assertRaisesRegex(KitError, 'not tracked'):
            assets.forget(marks, ['a.acme.com'])
        self.assertEqual(assets.mark(marks, allowed(), list(marks), show=['mail', 'api']), {})
        self.assertEqual(assets.mark({}, allowed(), ['a.acme.com'], show=['mail']), {})
        marks = assets.mark(marks, allowed(), ['a.acme.com'], add=['Two'], today=NOW)
        self.assertEqual(marks['a.acme.com'], {'mine': '', 'tags': ['Two'], 'hidden': ['api', 'mail'], 'at': '2029-01-01T00:00:00Z'})

    def test_a_forgotten_asset_keeps_only_its_hidden_labels(self):
        marks = assets.mark({}, allowed(), ['a.acme.com', 'b.acme.com'], mine='yes', tags=['One'], hide=['mail'])
        marks = assets.forget(marks, ['a.acme.com'])
        self.assertEqual((marks['a.acme.com'], marks['b.acme.com']['mine']), ({'hidden': ['mail']}, 'yes'))

    def test_hidden_labels_take_no_room_from_tracked_assets(self):
        many = [f'h{n}.acme.com' for n in range(assets.MAX_TRACKED)]
        full = assets.mark(assets.mark({}, allowed(), many, tags=[]), allowed(), ['a.acme.com'], hide=['mail'])
        with self.assertRaisesRegex(KitError, 'at most 5000 assets can be tracked'):
            assets.mark(full, allowed(), ['b.acme.com'], tags=[])
        hidden = assets.mark({}, allowed(), many, hide=['mail'])
        assets.mark(hidden, allowed(), ['a.acme.com'], tags=[])
        with self.assertRaisesRegex(KitError, 'hidden on at most 5000'):  # the record must not grow without end
            assets.mark(hidden, allowed(), ['a.acme.com'], hide=['mail'])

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
