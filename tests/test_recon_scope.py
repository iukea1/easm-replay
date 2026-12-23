"""What may be scanned: reading a permission, what it covers, and when and how fast.

`AgreesWithBbot` runs the same table against BBOT's own class, in its image:
  docker run --rm --platform linux/amd64 --network none -v "$PWD:/w:ro" -w /w -e PYTHONPATH=src \
    --entrypoint python3 blacklanternsecurity/bbot:3.1.1-full -B -m unittest tests/test_recon_scope.py
"""
import copy
import datetime as dt
import importlib.util
import random
import time
import unittest
from zoneinfo import ZoneInfo, available_timezones

from easm.recon import KitError, limits, scope

BERLIN = ZoneInfo('Europe/Berlin')
GOOD = {
    'authorization': {'granted_by': 'Jane', 'expires': dt.date(2030, 1, 1), 'max_intensity': 'full'},
    'targets': ['Example.com', '192.0.2.0/24', '2001:db8::/48', '198.51.100.7'],
    'blacklist': ['legacy.example.com'],
}

NAMES = ['example.com', '192.0.2.0/24', '2001:db8::/48', 'xn--bcher-kva.de']
# (targets, blacklist, strict, {host: in scope?}). BBOT gives the same answers.
TABLE = [
    (NAMES, [], False, {
        'example.com': True, 'www.example.com': True, 'a.b.example.com': True, 'WWW.Example.COM': True,
        'www.example.com.': False, '_dmarc.example.com': True, 'a_.example.com': True, 'xn--ls8h.example.com': True,
        'notexample.com': False, 'example.com.evil.org': False, 'example.com.com': False, 'com': False, '': False,
        'example.org': False, 'example.com..': False, '.example.com': False, 'www..example.com': False,
        '-a.example.com': False, 'a-.example.com': False, '*.example.com': False, 'exa mple.com': False,
        'example.com%00': False, 'example.com#x': False, 'a/b.example.com': False, 'ex\u00adample.com': False,
        'example.com\u200b': False, 'evil.com?.example.com': False, 'evil.com@example.org': False,
        # one name in several spellings
        'bücher.de': True, 'BÜCHER.de': True, 'www.bu\u0308cher.de': True, 'XN--BCHER-KVA.de': True,
        'bucher.de': False, 'bcher-kva.de': False, 'ｅｘａｍｐｌｅ.com': True, 'example\u3002com': True,
        '\u212a.example.com': True, '\u2460.example.com': False, '\u0435xample.com': False,  # a Cyrillic e
        # addresses
        '192.0.2.0': True, '192.0.2.255': True, '192.0.2.7/32': True, '192.0.2.64/26': True, '192.0.2.0/24': True,
        '192.0.3.0': False, '192.0.1.255': False, '192.0.2.0/23': False, '192.0.0.0/16': False, '0.0.0.0/0': False,
        '2001:db8::1': True, '2001:DB8:0:FFFF::': True, '2001:0db8:0000::0001': True, '2001:db8:1::': False,
        '::/0': False, '[2001:db8::1]': False,
        # other ways to write 192.0.2.7: a program that reads them as an address gets no permission from us
        '3221225991': False, '0xC0000207': False, '0300.0.2.7': False, '192.0.2.007': False, '192.0.519': False,
        '0xc0.0.2.7': False, '::ffff:192.0.2.7': False, '::ffff:c000:207': False, '::192.0.2.7': False,
        '64:ff9b::192.0.2.7': False, '2002:c000:207::': False,
    }),
    (['example.com', 'www.example.org', '192.0.2.0/24'], [], True, {  # strict: no subdomains
        'example.com': True, 'EXAMPLE.com': True, 'example.com.': False, 'www.example.com': False,
        'www.example.org': True, 'example.org': False, 'a.www.example.org': False, 'com': False,
        '192.0.2.9': True, '192.0.2.0/25': True, '192.0.3.9': False,
    }),
    (['example.com', '192.0.2.0/24', '2001:db8::/48'],  # the blacklist wins, however precise the target is
     ['old.example.com', '192.0.2.128/25', '192.0.2.5', '2001:db8:0:1::/64'], False, {
        'example.com': True, 'old.example.com': False, 'OLD.example.com': False, 'old.example.com.': False,
        'x.old.example.com': False, 'bold.example.com': True, '192.0.2.4': True, '192.0.2.5': False,
        '192.0.2.127': True, '192.0.2.128': False, '192.0.2.200/30': False, '2001:db8::1': True,
        '2001:db8:0:1::9': False,
    }),
    (['www.example.com', '192.0.2.5'], ['example.com', '192.0.2.0/24'], False, {
        'www.example.com': False, 'a.www.example.com': False, '192.0.2.5': False}),
    (['www.example.com', 'example.com', '192.0.2.5'], ['example.com', '192.0.2.0/24'], True, {
        'www.example.com': False, 'example.com': False, '192.0.2.5': False}),  # the blacklist is never strict
    (['example.com', 'a.example.com', '192.0.0.0/16', '192.0.2.0/24'], ['b.a.example.com'], False, {
        'b.example.com': True, 'c.a.example.com': True, 'c.b.a.example.com': False, '192.0.77.1': True,
        '192.0.2.1': True, '192.1.2.1': False}),
    (['example.com'], ['com'], False, {'example.com': False}),
    (['192.0.2.0/24'], ['0.0.0.0/0'], False, {'192.0.2.1': False}),
    (['192.0.2.0/24'], ['::/0'], False, {'192.0.2.1': True}),
]  # fmt: skip


def permission(**changes):
    data = copy.deepcopy(GOOD)
    data['authorization'].update(changes.pop('authorization', {}))
    return {**data, **changes}


def parse(lab=False, **changes):
    return scope.parse('x', permission(**changes), 'permission', lab)


class Refuses(unittest.TestCase):
    def refused(self, message, function, *args, **named):
        with self.assertRaises(KitError) as error:
            function(*args, **named)
        self.assertIn(message, str(error.exception))
        self.assertTrue(str(error.exception).isprintable(), 'one line, and safe to show')


class PermissionTest(Refuses):
    def test_a_good_one(self):
        found = parse()
        self.assertEqual(found.max_intensity, 'full')
        self.assertEqual(found.as_preset(), {
            'targets': ['example.com', '192.0.2.0/24', '2001:db8::/48', '198.51.100.7'],
            'blacklist': ['legacy.example.com'], 'config': {'scope': {'strict': False}}})

    def test_it_comes_from_json_too(self):
        self.assertEqual(parse(authorization={'expires': '2030-01-01'}), parse())
        for bad in ('2030-1-1', '20300101', '2030-02-30', '2030-01-01T00:00:00', '٢٠٣٠-٠١-٠١', 'soon', 1, None, '',
                    dt.datetime(2030, 1, 1)):
            with self.subTest(bad):
                self.refused('expires must be a date', parse, authorization={'expires': bad})

    def test_defaults(self):
        body = permission()
        del body['authorization']['max_intensity']
        self.assertEqual(scope.parse('x', body).max_intensity, 'standard')
        supplier = scope.parse('x', {**body, 'kind': 'supplier'})
        self.assertEqual((supplier.kind, supplier.max_intensity), ('supplier', 'passive'))

    def test_limits_reach_bbot(self):
        found = parse(limits={'max_requests_per_second': 7}, description='Main site')
        self.assertEqual((found.description, found.kind), ('Main site', 'owned'))
        config = found.as_preset()['config']
        self.assertEqual(config['scope'], {'strict': False})
        self.assertEqual(config['web'], {'http_rate_limit': 7})
        self.assertEqual(config['modules']['nuclei'], {'ratelimit': 7})

    def test_the_last_day_itself_is_allowed(self):
        self.assertFalse(parse().expired(dt.date(2030, 1, 1)))
        self.assertTrue(parse().expired(dt.date(2030, 1, 2)))

    def test_bad_ones_are_refused(self):
        self.refused("missing 'authorization'", scope.parse, 'x', {'targets': ['example.com']})
        self.refused('expected a mapping', scope.parse, 'x', [])
        for changes, message in (
            ({'authorization': {'granted_by': ' '}}, 'granted_by'),
            ({'authorization': {'granted_by': None}}, 'granted_by'),
            ({'authorization': {'granted_by': 'x' * 1001}}, 'too long'),
            ({'authorization': {'max_intensity': 'loud'}}, 'max_intensity'),
            ({'authorization': {'max_intensity': None}}, 'max_intensity'),
            ({'authorization': {'expirs': 1}}, "unknown key 'expirs'"),
            ({'blacklst': []}, "unknown key 'blacklst'"),
            ({'a\nb': []}, "unknown key 'a?b'"),
            ({'targets': []}, "'targets' is empty"),
            ({'targets': 'example.com'}, 'list of strings'),
            ({'targets': [1]}, 'list of strings'),
            ({'targets': ['example.com'] * 5001}, 'at most 5000'),
            ({'blacklist': 'legacy.example.com'}, 'list of strings'),
            ({'strict_scope': 'yes'}, 'strict_scope'),
            ({'kind': 'partner'}, 'kind must be one of'),
            ({'kind': 'supplier'}, 'only be watched passively'),
            ({'limits': {'hours': 'all'}}, 'limits.hours'),
            ({'limits': {'rate': 3}}, "unknown key 'limits.rate'"),
        ):
            with self.subTest(changes):
                self.refused(message, parse, **changes)


class TargetTest(Refuses):
    def target(self, entry, lab=False):
        return parse(lab, targets=[entry], blacklist=[]).targets

    def test_one_spelling_is_kept(self):
        for entry, kept in {
            'EXAMPLE.com.': 'example.com', ' example.com ': 'example.com', 'Bücher.DE': 'xn--bcher-kva.de',
            'bu\u0308cher.de': 'xn--bcher-kva.de', 'XN--BCHER-KVA.de': 'xn--bcher-kva.de',
            'example。com': 'example.com', 'ｅｘａｍｐｌｅ.com': 'example.com', 'пример.рф': 'xn--e1afmkfd.xn--p1ai',
            '192.0.2.77/24': '192.0.2.0/24', '192.0.2.7/32': '192.0.2.7', '2001:DB8:0:0::1': '2001:db8::1',
            '8.8.8.8': '8.8.8.8', '2606:4700::/48': '2606:4700::/48', 'shop.example.co.uk': 'shop.example.co.uk',
        }.items():
            with self.subTest(entry):
                self.assertEqual(self.target(entry), [kept])
        self.assertEqual(parse(targets=['a.com', 'A.com', 'a.com.']).targets, ['a.com'])

    def test_what_is_no_host_is_refused(self):
        for entry in ('*.example.com', 'https://example.com/', 'example.com:443', 'example.com/', 'user@example.com',
                      '-a.example.com', 'a..example.com', 'a b.com', 'ex\u00adample.com', 'example.com\u202e',
                      'example.com\0', 'exam\nple.com', 'RE:.*', 'AS1234', '①.example.com', '½.com', '💩.example.com',
                      'é' * 60_000 + '.com', 'a' * 64 + '.example.com', '.'.join(['a' * 60] * 5) + '.com',
                      # an address in disguise
                      '3221225991', '0xC0000207', '0300.0.2.7', '192.0.2.007', '192.0.519', '127.1', '0x7f.0x1',
                      '0x7f.0.0.1', '192.0.2.7.', '１２７.１', 'example.123', '[2001:db8::1]', '192.0.2.0/33', '1.2.3.4/a'):
            with self.subTest(entry[:40]):
                started = time.monotonic()
                self.refused('is not a domain name', self.target, entry)
                self.refused('is not a domain name', self.target, entry, lab=True)
                self.assertLess(time.monotonic() - started, 1)

    def test_letters_with_two_readings_are_refused(self):
        for entry in ('straße.de', 'STRAẞE.de', 'βόλος.com', 'a\u200db.com', 'a\u200cb.com'):
            with self.subTest(entry):
                self.refused('xn-- form', self.target, entry)
        self.assertEqual(self.target('xn--strae-oqa.de'), ['xn--strae-oqa.de'])

    def test_wide_networks_are_refused(self):
        for entry in ('8.0.0.0/8', '10.0.0.0/8', '0.0.0.0/0', '::/0', '2600::/32', '8.8.0.0/15'):
            with self.subTest(entry):
                self.refused('is wider than', self.target, entry, lab=True)

    def test_no_address_of_our_own_network(self):
        for entry in ('10.0.0.1', '10.1.0.0/16', '172.16.0.1', '172.31.255.255', '192.168.1.0/24', '127.0.0.1',
            '0.0.0.0',
                      '169.254.169.254', '169.254.170.2', '100.64.0.1', '100.100.100.200', '168.63.129.16', '224.0.0.1',
                      '192.0.0.192', '198.18.0.1', '255.255.255.255', '240.0.0.1',
                      # a public range that contains private space
                      '192.0.0.0/16', '168.63.0.0/16', '168.63.129.0/24',
                      # IPv6, and IPv4 inside it
                      '::1', '::', 'fe80::1', 'fc00::1', 'fd00:ec2::254', 'ff02::1', 'fec0::1', '::127.0.0.1',
                      '64:ff9b::a9fe:a9fe', '64:ff9b:1::1', '2002:a9fe:a9fe::1', '2002:7f00:1::/48', '2001::1',
                      '100::1'):
            with self.subTest(entry):
                self.refused('private or reserved address', self.target, entry)
                self.assertEqual(len(self.target(entry, lab=True)), 1)
        for entry in ('::ffff:127.0.0.1', '::ffff:7f00:1', '::FFFF:8.8.8.8', '::ffff:192.0.2.0/120'):
            self.refused('as an IPv4 address', self.target, entry, lab=True)
        for entry in ('fe80::1%eth0', '2001:db8::1%x'):
            self.refused('network card', self.target, entry, lab=True)

    def test_names_for_internal_networks_are_refused(self):
        for entry in ('printer.local', 'metadata.google.internal', 'x.localhost', '7.2.0.192.in-addr.arpa', 'nas.LAN.'):
            with self.subTest(entry):
                self.refused('internal networks', self.target, entry)
        for entry in ('localhost', 'com', 'COM.', 'xn--p1ai'):
            self.refused('is not a domain name', self.target, entry)

    def test_endings_under_which_strangers_register_are_refused(self):
        for entry in ('co.uk', 'CO.UK.', 'com.au', 'co.jp', 'com.br', 'gov.uk', 'b.kobe.jp', 'anything.ck', 'github.io',
                      'GitHub.io', 'pages.dev', 'herokuapp.com', 'azurewebsites.net', 'cloudfront.net', 'eu.org',
                      # free names and dynamic DNS
                      'mooo.com', 'us.to', 'duckdns.org', 'ddns.net', 'no-ip.org', 'hopto.org', 'dynu.net',
                      'dyndns.org',
                      'nip.io', 'SSLIP.io.', 'dedyn.io', 'synology.me', 'ngrok-free.app', 'ts.net',
                      # a service or region of a cloud provider
                      's3.amazonaws.com', 's3.eu-west-1.amazonaws.com', 's3-website-us-east-1.amazonaws.com',
                      'eu-west-1.amazonaws.com', 'us-gov-west-1.elb.amazonaws.com', 'compute-1.amazonaws.com',
                      'lambda-url.us-east-1.on.aws', 'eu-west-1.elasticbeanstalk.com', 'cloudapp.azure.com',
                      'westeurope.cloudapp.azure.com', 'blob.core.windows.net', 'z6.web.core.windows.net',
                      'westeurope-01.azurewebsites.net', 'us-central1.run.app', 'a.run.app',
                      'nyc3.digitaloceanspaces.com'):
            with self.subTest(entry):
                self.refused('anybody can register', self.target, entry)

    def test_a_name_of_your_own_below_them_is_fine(self):
        for entry in ('me.github.io', 'www.shop.mooo.com', 'shop.duckdns.org', 'bucket.s3.eu-west-1.amazonaws.com',
                      'app.westeurope.cloudapp.azure.com', 'shop.azurewebsites.net'):
            self.assertEqual(self.target(entry), [entry])


class RegistrableTest(unittest.TestCase):
    def test_registrable(self):
        for host, domain in {
            'example.com': 'example.com', 'a.b.Example.com.': 'example.com', '*.example.com': 'example.com',
            'www.example.co.uk': 'example.co.uk', 'example.co.uk': 'example.co.uk', 'shop.com.au': 'shop.com.au',
            'me.github.io': 'me.github.io', 'a.me.github.io': 'me.github.io', 'x.y.ck': 'x.y.ck', 'www.ck': 'www.ck',
            'a.www.ck': 'www.ck', 'a.city.kobe.jp': 'city.kobe.jp', 'a.b.kobe.jp': 'a.b.kobe.jp',
            'www.bücher.de': 'xn--bcher-kva.de', 'corp.test': 'corp.test', 'www.uk.com': 'www.uk.com',
            # the customer's own name is what has to be proven, never what strangers share
            'a.shop.mooo.com': 'shop.mooo.com', 'www.shop.duckdns.org': 'shop.duckdns.org', 'x.ddns.net': 'x.ddns.net',
            'a.shop.dynu.net': 'shop.dynu.net', 'www.1-2-3-4.sslip.io': '1-2-3-4.sslip.io',
            'app.1.2.3.4.nip.io': '4.nip.io', 'x.shop.no-ip.org': 'shop.no-ip.org', 'mooo.com': '', 'sslip.io': '',
            'my.bucket.s3.amazonaws.com': 'bucket.s3.amazonaws.com',
            's3-foo.s3.amazonaws.com': 's3-foo.s3.amazonaws.com',
            'bucket.s3.eu-west-1.amazonaws.com': 'bucket.s3.eu-west-1.amazonaws.com',
            'lb-1.eu-west-1.elb.amazonaws.com': 'lb-1.eu-west-1.elb.amazonaws.com',
            'x.vm.westeurope.cloudapp.azure.com': 'vm.westeurope.cloudapp.azure.com',
            'store.blob.core.windows.net': 'store.blob.core.windows.net',
            'svc-abc-uc.a.run.app': 'svc-abc-uc.a.run.app',
            # nobody can register these
            'com': '', 'co.uk': '', 'github.io': '', 'b.kobe.jp': '', '': '', None: '', 'a..com': '',
            'https://a.com': '',
            '192.0.2.1': '', '127.1': '', '0x7f.1': '', '2001:db8::1': '', '10.0.0.0/8': '', 'a b.com': '',
        }.items():
            with self.subTest(host):
                self.assertEqual(scope.registrable(host), domain)

    def test_a_platform_can_be_a_domain_of_its_own(self):
        self.assertEqual(scope.registrable('a.me.github.io', platforms=False), 'github.io')
        self.assertEqual(scope.registrable('a.b.co.uk', platforms=False), 'b.co.uk')
        self.assertEqual(scope.registrable('b.s3.eu-west-1.amazonaws.com', platforms=False), 'amazonaws.com')

    def test_the_lists_are_clean(self):
        for name in scope.PLATFORMS | scope.ENDINGS:
            self.assertRegex(name, r'^[a-z0-9-]+(\.[a-z0-9-]+)+$')
            self.assertEqual(scope.registrable(name), '', name)
            self.assertEqual(scope.registrable(f'www.my-own.{name}'), f'my-own.{name}', name)

    def test_public(self):
        for address in ('8.8.8.8', '2606:4700::1', '192.0.2.1'):
            self.assertTrue(scope.is_public(address), address)
        for address in ('10.1.2.3', '::1', '::ffff:10.1.2.3', '::ffff:8.8.8.8', '169.254.169.254', 'fd00::1',
                        '2002:a01:203::'):
            self.assertFalse(scope.is_public(address), address)


class BlacklistTest(Refuses):
    def test_every_size_is_allowed_and_the_whole_host_is_meant(self):
        found = parse(blacklist=['https://Old.example.com/path', 'pay.example.com:443', '10.0.0.0/8', 'com',
            '0.0.0.0/0',
                                 'bücher.example.com', '192.0.2.9/25', 'http://[2001:db8::5]:80/', 'intranet'])
        self.assertEqual(found.blacklist, [
            'old.example.com', 'pay.example.com', '10.0.0.0/8', 'com', '0.0.0.0/0', 'xn--bcher-kva.example.com',
            '192.0.2.0/25', '2001:db8::5', 'intranet'])

    def test_what_would_block_nothing_is_refused(self):
        for entry, message in {
            '*.old.example.com': 'subdomains are always included', 'RE:admin': 'is not a domain name',
            'http://': 'is not',
            'old.example.com/x': 'is not', 'me@example.com': 'is not', '::ffff:192.0.2.1': 'IPv4',
            'http://[x/': 'is not',
            'fe80::1%eth0': 'network card', 'straße.example.com': 'xn--',
        }.items():
            with self.subTest(entry):
                self.refused(message, parse, blacklist=[entry])

    def test_no_spelling_leads_around_it(self):
        border = parse(targets=['example.com', '192.0.2.0/24'],
                       blacklist=['Old.Example.com.', '192.0.2.7']).border
        for host in ('old.example.com', 'OLD.example.com', 'a.old.example.com..', ' old.example.com ',
            'old.example.com。',
                     'ｏｌｄ.example.com', '192.0.2.7', '192.0.2.7.', '::ffff:192.0.2.7', '::ffff:c000:207'):
            with self.subTest(host):
                self.assertTrue(border.blacklisted(host))
                self.assertFalse(border.in_scope(host))


class InScopeTest(unittest.TestCase):
    def test_the_table(self):
        for targets, blacklist, strict, hosts in TABLE:
            found = scope.Scope('x', 'Jo', dt.date(2030, 1, 1), targets, blacklist=blacklist, strict=strict)
            for host, expected in hosts.items():
                with self.subTest(host, targets=targets, blacklist=blacklist, strict=strict):
                    self.assertIs(scope.in_scope(found, host), expected)

    def test_which_target_covers_a_host(self):
        border = scope.Border(['example.com', 'a.example.com', '192.0.0.0/16', '192.0.2.0/24'])
        self.assertEqual([border.covering(h) for h in ('x.a.example.com', '192.0.2.1', 'other.com')],
                         ['example.com', '192.0.0.0/16', ''])
        strict = scope.Border(['example.com', '192.0.0.0/16', '192.0.2.0/24'], strict=True)
        self.assertEqual([strict.covering(h) for h in ('www.example.com', '192.0.2.1')], ['', '192.0.2.0/24'])

    def test_what_is_no_host_is_never_in_scope(self):
        border = scope.Border(['example.com', '192.0.2.0/24', '2001:db8::/48'])
        for host in (None, 0, 3221225991, b'example.com', ['example.com'], ' example.com', 'example.com\n',
                     'www.example.com:443', 'https://example.com/', 'user@example.com', '2001:db8::1%eth0'):
            with self.subTest(host):
                self.assertFalse(border.in_scope(host))

    def test_long_input_is_cheap(self):
        started = time.monotonic()
        border = scope.Border(['example.com'])
        for host in ('é' * 10**6 + '.example.com', 'a-' * 10**6 + '.example.com', 'a.' * 10**6 + 'example.com',
                     '1' * 10**6, ':' * 10**6):
            self.assertFalse(border.in_scope(host))
        self.assertLess(time.monotonic() - started, 2)


@unittest.skipUnless(importlib.util.find_spec('bbot'), 'needs the BBOT image, see above')
class AgreesWithBbot(unittest.TestCase):
    # Where we are stricter on purpose: BBOT also reads URLs and spaces, and misses IPv4 addresses inside IPv6.
    STRICTER = {'example.com ', ' example.com', 'www.example.com:443', 'https://www.example.com/x',
                'evil.com@example.org'}

    @staticmethod
    def bbot(targets, blacklist, strict):
        import logging

        from bbot.scanner.target import BBOTTarget

        logging.disable(logging.CRITICAL)
        return BBOTTarget(target=targets, blacklist=blacklist, strict_scope=strict)

    def test_the_table(self):
        for targets, blacklist, strict, hosts in TABLE:
            theirs = self.bbot(targets, blacklist, strict)
            for host, expected in hosts.items():
                with self.subTest(host, targets=targets, blacklist=blacklist, strict=strict):
                    self.assertIs(theirs.in_scope(host), expected)

    def test_random_permissions(self):
        chance = random.Random(3)
        hosts = sorted({host for *_, row in TABLE for host in row} | self.STRICTER)
        entries = ['example.com', 'www.example.com', 'old.example.com', 'a.b.example.com', 'Bücher.de', 'example.org',
                   '192.0.2.0/24', '192.0.2.128/25', '192.0.2.5', '192.0.0.0/20', '2001:db8::/48', '2001:db8::1',
                   'EXAMPLE.com.', 'com.com', '2001:db8:0:1::/64']  # fmt: skip
        for _ in range(300):
            found = parse(True, targets=chance.sample(entries, chance.randint(1, 5)),
                strict_scope=chance.random() < 0.4,
                          blacklist=chance.sample(entries, chance.randint(0, 3)))
            theirs = self.bbot(found.targets, found.blacklist, found.strict)
            for host in hosts:
                ours = scope.in_scope(found, host)
                if ours != theirs.in_scope(host):
                    self.assertFalse(ours, (host, found.targets, found.blacklist, found.strict))
                    self.assertIn(host, self.STRICTER)

    def test_bbot_reads_what_we_store(self):
        for entry in ('EXAMPLE.com.', 'Bücher.de', 'example。com', 'пример.рф', '192.0.2.77/24', '2001:DB8::1', '例え.jp'):
            [kept] = parse(True, targets=[entry]).targets
            [theirs] = self.bbot([entry], [], False).target.hosts
            self.assertEqual(kept, theirs.removesuffix('/32').removesuffix('/128'))

    def test_every_speed_setting_of_bbot_is_known(self):
        """A new BBOT may bring a module with its own speed. Then RATES needs it."""
        from bbot.scanner import Preset

        modules = Preset().module_loader.preloaded()
        known = {f'modules.{name}.{option}' for name, module in modules.items() for option in module.get('config', {})
                 if option in limits.RATE_OPTIONS}
        self.assertEqual(known, {path for path in limits.RATES if path.startswith('modules.')})
        self.assertLessEqual(limits.UNLIMITABLE, set(modules))


def window(**data):
    return limits.parse(data, 'permission')


def berlin(text, fold=0):
    return dt.datetime.fromisoformat(text).replace(tzinfo=BERLIN, fold=fold)


NIGHTS = {'hours': '22:00-06:00', 'days': ['tue', 'mon'], 'timezone': 'Europe/Berlin'}  # 2027-01-04 is a Monday


class LimitsTest(Refuses):
    def test_no_limits(self):
        self.assertIsNone(limits.parse(None, 'x'))
        rate_only = window(max_requests_per_second=5)
        self.assertTrue(rate_only.is_open(berlin('2027-01-04T12:00')))
        self.assertIsNone(rate_only.next_change(berlin('2027-01-04T12:00')))
        self.assertEqual(rate_only.summary, 'max 5 requests/s')

    def test_a_night_belongs_to_the_day_it_starts(self):
        nights = window(**NIGHTS)
        for now, is_open in {
            '2027-01-04T05:59': False,  # the night that began on Sunday
            '2027-01-04T21:59': False, '2027-01-04T22:00': True, '2027-01-05T00:00': True, '2027-01-05T05:59': True,
            '2027-01-05T06:00': False, '2027-01-05T23:00': True,
            '2027-01-06T05:00': True,  # Wednesday morning, but the window began on Tuesday
            '2027-01-06T22:30': False,
        }.items():
            with self.subTest(now):
                self.assertIs(nights.is_open(berlin(now)), is_open)
                self.assertIs(nights.is_open(berlin(now).astimezone(dt.timezone.utc)), is_open)

    def test_next_change(self):
        for now, change in (('2027-01-04T12:00', '2027-01-04T22:00'), ('2027-01-04T22:00', '2027-01-05T06:00'),
                            ('2027-01-06T05:00', '2027-01-06T06:00'), ('2027-01-06T06:00', '2027-01-11T22:00')):
            self.assertEqual(window(**NIGHTS).next_change(berlin(now)), berlin(change))

    def test_next_change_when_a_clock_change_skips_the_only_window(self):
        sundays = window(hours='02:00-03:00', days=['sun'], timezone='Europe/Berlin')
        now = dt.datetime(2027, 3, 23, 12, tzinfo=dt.timezone.utc)
        self.assertFalse(sundays.is_open(now))
        self.assertEqual(sundays.next_change(now), berlin('2027-04-04T02:00'))  # not on 03-28

    def test_next_change_in_every_zone(self):
        """Never an exception, and the state really is another one from then on, but not a minute earlier."""
        pick, minute = random.Random(5), dt.timedelta(minutes=1)
        start = dt.datetime(2027, 1, 1, tzinfo=dt.timezone.utc)
        for zone in sorted(available_timezones()):
            tz = ZoneInfo(zone)
            offsets = [(start + dt.timedelta(days=d)).astimezone(tz).utcoffset() for d in range(366)]
            changes = [d for d in range(1, 366) if offsets[d] != offsets[d - 1]]
            # Mostly the week before a clock change, with windows in the hours in which clocks change.
            for day in [pick.randrange(366), *(c - pick.randrange(8) for c in changes for _ in range(4))]:
                now = start + dt.timedelta(days=day, minutes=pick.randrange(1440))
                first = pick.randrange(0, 1440, 30) if pick.random() < 0.3 else pick.randrange(0, 240, 30)
                last = (first + pick.choice((30, 60, 90, 480, 1410))) % 1440
                hours = f'{first // 60:02}:{first % 60:02}-{last // 60:02}:{last % 60:02}'
                days = pick.sample(limits.DAYS, pick.choice((1, 1, 2, 7)))
                with self.subTest(zone=zone, now=now, hours=hours, days=days):
                    opened = window(hours=hours, days=days, timezone=zone)
                    change = opened.next_change(now)
                    self.assertGreater(change, now)
                    self.assertIs(opened.is_open(change), not opened.is_open(now))
                    self.assertIs(opened.is_open(max(now, change - minute)), opened.is_open(now))

    def test_whole_days_are_joined(self):
        days = window(days=['mon', 'tue'], timezone='Europe/Berlin')
        self.assertTrue(days.is_open(berlin('2027-01-05T00:00')))
        self.assertFalse(days.is_open(berlin('2027-01-06T00:00')))
        self.assertEqual(days.next_change(berlin('2027-01-04T10:00')), berlin('2027-01-06T00:00'))
        self.assertIsNone(window(hours='00:00-24:00').next_change(berlin('2027-01-04T10:00')))
        evenings = window(hours='18:00-24:00', timezone='Europe/Berlin')
        self.assertEqual(evenings.next_change(berlin('2027-01-04T19:00')), berlin('2027-01-05T00:00'))

    def test_the_clock_that_counts_is_the_local_one(self):
        nights = window(hours='22:00-06:00', timezone='Europe/Berlin')
        for moment, is_open in (((2027, 1, 4, 21), True), ((2027, 1, 4, 5), False), ((2027, 7, 5, 20), True),
                                ((2027, 7, 5, 4), False)):
            self.assertIs(nights.is_open(dt.datetime(*moment, tzinfo=dt.timezone.utc)), is_open, moment)

    def test_nights_with_a_clock_change(self):
        nights = window(hours='22:00-06:00', timezone='Europe/Berlin')
        for start, end, length in (('2027-03-27', '2027-03-28', 7), ('2027-10-30', '2027-10-31', 9)):
            opens, closes = berlin(f'{start}T22:00'), berlin(f'{end}T06:00')
            self.assertEqual(closes.astimezone(dt.timezone.utc) - opens.astimezone(dt.timezone.utc),
                             dt.timedelta(hours=length))
            self.assertEqual(nights.next_change(opens), closes)
            self.assertTrue(nights.is_open(closes - dt.timedelta(minutes=1)))
            self.assertFalse(nights.is_open(closes))

    def test_a_time_that_does_not_exist_or_exists_twice_never_adds_time(self):
        def shown(hours, day):
            start = dt.datetime.fromisoformat(f'{day}T00:00').replace(tzinfo=dt.timezone.utc)
            moments = (start + dt.timedelta(minutes=m) for m in range(0, 360, 10))
            opened = window(hours=hours, timezone='Europe/Berlin')
            return [m.astimezone(BERLIN).strftime('%H:%M') for m in moments if opened.is_open(m)]

        # On 2027-03-28 the clock jumps from 02:00 to 03:00.
        self.assertLess(shown('01:00-02:30', '2027-03-28')[-1], '02:00')
        self.assertGreaterEqual(shown('02:30-04:00', '2027-03-28')[0], '03:00')
        # On 2027-10-31 it goes back from 03:00 to 02:00.
        early = shown('01:30-02:30', '2027-10-31')
        self.assertEqual(early, sorted(set(early)))
        self.assertEqual(early[-1], '02:20')
        self.assertEqual(shown('02:30-03:30', '2027-10-31'), ['02:30', '02:40', '02:50', '03:00', '03:10', '03:20'])

    def test_summary(self):
        self.assertEqual(window(**NIGHTS, max_requests_per_second=20).summary,
                         'Mon, Tue 22:00-06:00 Europe/Berlin, max 20 requests/s')
        self.assertEqual(window(hours='18:00-24:00').summary, '18:00-24:00 UTC')

    def test_bad_limits(self):
        for data, message in (
            ({}, 'needs hours'), ([], 'needs hours'), ({'hour': '1'}, "unknown key 'limits.hour'"),
            ({'hours': '22-6'}, 'limits.hours'), ({'hours': '22:00-25:00'}, 'limits.hours'),
            ({'hours': '24:00-06:00'}, 'limits.hours'), ({'hours': 1320}, 'limits.hours'),
            ({'hours': None}, 'limits.hours'), ({'hours': '06:00-06:00'}, 'same time'),
            ({'days': 'mon'}, 'limits.days'), ({'days': []}, 'limits.days'), ({'days': ['monday']}, 'limits.days'),
            ({'days': ['mon'], 'timezone': 'Berlin'}, 'limits.timezone'),
            ({'days': ['mon'], 'timezone': '../../etc/passwd'}, 'limits.timezone'),
            ({'days': ['mon'], 'timezone': 1}, 'limits.timezone'), ({'timezone': 'Europe/Berlin'}, 'no effect'),
            *(({'max_requests_per_second': bad}, 'whole number') for bad in (0, True, 0.5, '20', None)),
        ):
            with self.subTest(data):
                self.refused(message, limits.parse, data, 'permission')


if __name__ == '__main__':
    unittest.main()
