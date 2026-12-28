"""How urgent an issue is (score), what is attacked in practice (intel), how to close it (playbook), what sort of
problem it is (kinds)."""
import base64
import copy
import gzip
import http.client
import io
import json
import re
import random
import unittest
import zlib
from itertools import product
from unittest import mock

from easm.recon import KitError, intel, kinds, model, playbook, score
from easm.recon.model import SEVERITIES, finding


class Lists:
    '''Stands in for intel.Intel.'''

    KNOWN = {'CVE-2023-22515': True, 'CVE-2021-41773': False, 'CVE-2017-9248': False}
    CHANCE = {'CVE-2023-22515': 0.94, 'CVE-2024-0001': 0.6, 'CVE-2024-0002': 0.02}

    def exploited(self, cve):
        return {'cve': cve, 'ransomware': self.KNOWN[cve]} if cve in self.KNOWN else None

    def likelihood(self, cve):
        return self.CHANCE.get(cve)


def issue(name, severity, confidence='HIGH', *, module='nuclei', host='www.example.com', returned=0, **extra):
    found = finding(name, module=module, severity=severity, confidence=confidence, host=host, **extra)
    return {**found, 'returned': returned, 'status': 'open'}


def rate(*args, **kwargs):
    return score.rate(issue(*args, **kwargs), Lists())


def points(result):
    return {reason['label']: reason['points'] for reason in result['reasons']}


MANY = [f'CVE-2020-{n}' for n in range(1000, 1200)]

# Most urgent first. The order is the test.
TABLE = [
    issue('Confluence admin creation (CVE-2023-22515)', 'CRITICAL', 'CONFIRMED', host='wiki.example.com', returned=1),
    issue('TruffleHog - AWS', 'CRITICAL', 'CONFIRMED', module='trufflehog', url='https://www.example.com/app.js'),
    issue('Apache path traversal (CVE-2021-41773)', 'HIGH', host='old.example.com'),
    issue('Telerik key (CVE-2017-9248)', 'LOW', 'MEDIUM', module='telerik'),
    issue('Remote code execution (CVE-2024-0001)', 'CRITICAL'),
    issue('BadDNS dangling CNAME', 'HIGH', module='baddns', description='Dangling CNAME, probable subdomain takeover'),
    issue('Redis without password', 'HIGH', host='db.example.com', port=6379),
    issue('Exposed .git config', 'MEDIUM', module='git', url='https://staging.example.com/.git/config', returned=1),
    issue('SQL injection', 'HIGH', url='https://www.example.com/search'),
    issue('Reflected XSS', 'MEDIUM', url='https://www.example.com/search'),
    issue('Possible SQL injection', 'HIGH', 'LOW', module='lightfuzz'),
    issue('Old jQuery (CVE-2024-0002)', 'LOW', module='retirejs'),
    issue('Shodan - Possible Vulnerabilities', 'INFO', 'LOW', module='shodan_idb', cves=['CVE-2023-22515', *MANY]),
    issue('Login page', 'INFO', url='https://www.example.com/login'),
    issue('Shodan - Possible Vulnerabilities', 'INFO', 'LOW', module='shodan_idb', cves=MANY),
]

EVERY = [
    issue(
        'Exposed password (x)', severity, confidence, module=module, host=host, port=port, returned=returned, cves=cves
    )
    for severity, confidence, module, host, port, returned, cves in product(
        model.SEVERITIES,
        ('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CONFIRMED'),
        ('nuclei', 'trufflehog'),
        ('example.com', 'admin.example.com'),
        (None, 5432),
        (0, 2),
        ([], ['CVE-2024-0001'], ['CVE-2021-41773'], ['CVE-2023-22515']),
    )
]


class Score(unittest.TestCase):
    def test_a_realistic_list_is_in_a_sensible_order(self):
        values = [score.rate(row, Lists())['value'] for row in TABLE]
        listed = '\n'.join(f"{value:3} {row['name']}" for value, row in zip(values, TABLE))
        self.assertTrue(all(a > b for a, b in zip(values, values[1:])), listed)

    def test_the_points_always_add_up(self):
        for row in EVERY:
            result = score.rate(row, Lists())
            self.assertEqual(result['value'], sum(reason['points'] for reason in result['reasons']))
            self.assertTrue(0 <= result['value'] <= 100 and isinstance(result['value'], int))
            self.assertTrue(all(1 <= len(r['label'].split()) <= 4 and r['points'] for r in result['reasons']))

    def test_bands_hold_for_every_combination(self):
        def values(keep):
            return [score.rate(row, Lists())['value'] for row in EVERY
                    if keep(row, bool(set(row['cves']) & set(Lists.KNOWN)))]

        exploited = values(lambda r, known: known and r['confidence'] != 'LOW' and r['severity'] != 'INFO')
        medium = values(lambda r, known: not known and r['severity'] == 'MEDIUM')
        self.assertTrue(min(exploited) >= score.EXPLOITED_FROM > max(medium))
        self.assertLessEqual(max(values(lambda r, known: r['severity'] == 'INFO')), score.INFO_LIMIT)
        self.assertLess(max(values(lambda r, known: r['confidence'] == 'LOW')), min(exploited))

    def test_reasons(self):
        result = rate('Confluence (CVE-2023-22515)', 'CRITICAL', 'MEDIUM')
        self.assertEqual(result['value'], 100)
        self.assertEqual(points(result), {'Critical severity': 70, 'Known exploited': 25, 'Used by ransomware': 5})
        self.assertEqual(points(rate('SQL injection', 'HIGH', 'LOW')), {'High severity': 52, 'Not confirmed': -21})
        self.assertEqual(points(rate('x', 'LOW', returned=3))['Came back after fix'], 5)

    def test_many_guesses_count_as_one(self):
        self.assertEqual(rate('Shodan', 'INFO', 'LOW', cves=MANY), rate('Shodan', 'INFO', 'LOW', cves=MANY[:1]))

    def test_where_it_is(self):
        where = {'Login page exposed', 'Admin page exposed', 'Test system exposed'}
        for host, url, label in (
            ('vpn.example.com', '', 'Login page exposed'),
            ('www.example.com', 'https://www.example.com/wp-login.php', 'Login page exposed'),
            ('www.example.com', 'https://www.example.com/wp-admin/', 'Admin page exposed'),
            ('dev2.example.com', '', 'Test system exposed'),
            ('latest.example.com', 'https://latest.example.com/contest?next=/admin', None),
            ('test.com', 'http://test.com/', None),
            ('www.example.com', 'http://[broken/admin', None),
        ):
            with self.subTest(host=host, url=url):
                found = where & points(rate('x', 'LOW', host=host, url=url)).keys()
                self.assertEqual(found, {label} if label else set())

    def test_what_it_is(self):
        what = {'Leaked secret', 'Domain takeover possible', 'Open database port'}
        for name, extra, label in (
            ('Exposed .env file', {}, 'Leaked secret'),
            ('Valid credentials found', {}, 'Leaked secret'),
            ('AWS key', {'module': 'trufflehog'}, 'Leaked secret'),
            ('x', {'module': 'baddns', 'description': 'probable subdomain takeover'}, 'Domain takeover possible'),
            ('XSS', {'description': 'can lead to account takeover'}, None),
            ('Service', {'port': 27017}, 'Open database port'),
            ('Missing CSRF token', {'port': 443}, None),
            ('No password policy', {}, None),
        ):
            with self.subTest(name=name):
                self.assertEqual(what & points(rate(name, 'HIGH', **extra)).keys(), {label} if label else set())


def kev_row(cve, vendor, product, ransomware='Unknown', added='2024-01-01'):
    return {
        'cveID': cve,
        'vendorProject': vendor,
        'product': product,
        'vulnerabilityName': f'{product} bug',
        'dateAdded': added,
        'knownRansomwareCampaignUse': ransomware,
    }


KEV = json.dumps(
    {
        'vulnerabilities': [
            kev_row('CVE-2023-22515', 'Atlassian', 'Confluence Data Center and Server', 'Known', '2023-10-05'),
            kev_row('CVE-2022-26134', 'Atlassian', 'Confluence Server/Data Center'),
            kev_row('CVE-2021-41773', 'Apache', 'HTTP Server'),
            kev_row('CVE-2025-24813', 'Apache', 'Tomcat'),
            kev_row('CVE-2024-4577', 'PHP Group', 'PHP'),
            kev_row('CVE-2016-5734', 'phpMyAdmin', 'phpMyAdmin'),
            kev_row('CVE-2018-7600', 'Drupal', 'Core'),
            kev_row('CVE-2021-22205', 'GitLab', 'Community and Enterprise Editions'),
            kev_row('CVE-2017-7269', 'Microsoft', 'Internet Information Services (IIS)'),
            kev_row('CVE-2020-3452', 'Cisco', 'Multiple Products'),
            kev_row('not a cve', 'Bad', 'Row'),
        ]
    }
).encode()
EPSS = gzip.compress(
    b"#model_version:v2026.06.15,score_date:2026-12-22T12:00:22Z\n"
    b"cve,epss,percentile\nCVE-2023-22515,0.94321,0.99999\nCVE-1999-0001,0.04753,0.92\nCVE-2024-1234567,0.5,0.9\n"
)


class Intel(unittest.TestCase):
    def setUp(self):
        """Fake downloads. Change the dict to change what the next download returns."""
        self.pages = {intel.KEV_URL: KEV, intel.EPSS_URL: EPSS}

        def download(url):
            if isinstance(self.pages[url], Exception):
                raise self.pages[url]
            return self.pages[url]

        patch = mock.patch.object(intel, '_download', download)
        patch.start()
        self.addCleanup(patch.stop)

    def test_nothing_downloaded(self):
        for lists in (intel.EMPTY, intel.parse(None), intel.parse({}), intel.parse([1])):
            self.assertIsNone(lists.exploited('CVE-2023-22515'))
            self.assertIsNone(lists.likelihood('CVE-2023-22515'))
            self.assertEqual(lists.products('confluence'), [])
            self.assertTrue(lists.updated is None and lists.empty)

    def test_download_store_and_look_up(self):
        copy_ = intel.download()
        self.assertEqual(copy_['problems'], [])
        lists = intel.parse(json.loads(json.dumps(copy_)))
        self.assertEqual(lists.exploited('cve-2023-22515'), {
            'cve': 'CVE-2023-22515',
            'vendor': 'Atlassian',
            'product': 'Confluence Data Center and Server',
            'name': 'Confluence Data Center and Server bug',
            'ransomware': True,
            'added': '2023-10-05',
        })
        self.assertIs(lists.exploited('CVE-2022-26134')['ransomware'], False)
        self.assertIsNone(lists.exploited('CVE-1999-0001'))
        for cve, chance in (('CVE-1999-0001', 0.04753), ('CVE-2024-1234567', 0.5), ('CVE-2000-9999', None),
                            ('CVE-2025-9999', None), ('nonsense', None)):
            self.assertEqual(lists.likelihood(cve), chance)
        self.assertTrue(lists.updated.endswith('Z'))

    def test_scores_can_be_written_out(self):
        lists = intel.parse({'epss': {'at': 'x', 'scores': {'CVE-2024-0002': 0.2, 'CVE-1999-0001': 0.1}}})
        self.assertEqual([lists.likelihood(c) for c in ('CVE-1999-0001', 'CVE-2024-0002')], [0.1, 0.2])

    def test_a_failed_download_keeps_the_old_copy(self):
        old = intel.download()
        for broken in (OSError('offline'), http.client.IncompleteRead(b''), b'<html>sorry</html>',
                       b'{"vulnerabilities": []}', b'[]', b'{"vulnerabilities": [1]}'):
            with self.subTest(broken=broken):
                self.pages[intel.KEV_URL] = broken
                new = intel.download(old)
                self.assertEqual(new['kev'], old['kev'])
                [problem] = new['problems']
                self.assertTrue(problem.startswith('CISA exploited list') and '\n' not in problem)

    def test_a_bad_epss_file_still_updates_the_other_list(self):
        for broken in (EPSS[:40], b'plain text', gzip.compress(b'a,b\n1,2\n'),
                       gzip.compress(b'cve,epss\nCVE-1999-0001,7\n')):
            with self.subTest(broken=broken):
                self.pages[intel.EPSS_URL] = broken
                new = intel.download()
                self.assertIn('EPSS list', new['problems'][0])
                self.assertTrue(intel.parse(new).exploited('CVE-2023-22515'))
                self.assertIsNone(intel.parse(new).likelihood('CVE-2023-22515'))

    def test_both_lists_failing_is_an_error(self):
        self.pages = dict.fromkeys(self.pages, OSError('offline'))
        with self.assertRaisesRegex(KitError, 'CISA exploited list.*EPSS list.*older copy stays'):
            intel.download()

    def test_damaged_copies_count_as_missing(self):
        good = intel.download()
        for packed in ('!', 'AAAA', 5, base64.b64encode(zlib.compress(b'123')).decode(), good['epss']['packed'][:-8]):
            with self.subTest(packed=packed):
                lists = intel.parse({**good, 'epss': {'at': 'x', 'packed': packed}})
                self.assertIsNone(lists.likelihood('CVE-2023-22515'))
                self.assertTrue(lists.exploited('CVE-2023-22515'))

    def test_products(self):
        lists = intel.parse(intel.download())
        for text, cves in (
            ('Confluence', {'CVE-2023-22515', 'CVE-2022-26134'}),
            ('Atlassian Confluence', {'CVE-2023-22515', 'CVE-2022-26134'}),
            ('Apache HTTP Server', {'CVE-2021-41773'}),
            ('apache', {'CVE-2021-41773'}),
            ('Apache Tomcat', {'CVE-2025-24813'}),
            ('PHP', {'CVE-2024-4577'}),
            ('phpMyAdmin', {'CVE-2016-5734'}),
            ('Drupal', {'CVE-2018-7600'}),
            ('GitLab', {'CVE-2021-22205'}),
            ('microsoft_iis', {'CVE-2017-7269'}),
            *((text, set()) for text in ('core', 'server', 'products', 'cisco', 'go', '', 'nginx')),
        ):
            with self.subTest(text=text):
                self.assertEqual({entry['cve'] for entry in lists.products(text)}, cves)

    def test_a_zip_bomb_is_refused(self):
        with mock.patch.object(intel, 'MAX_UNPACKED', 1000), self.assertRaisesRegex(ValueError, 'larger'):
            intel._parse_epss(gzip.compress(b'0' * 5000))


class Response(io.BytesIO):
    def __init__(self, body, url='https://lists.example/a'):
        super().__init__(body)
        self.url = url

    def geturl(self):
        return self.url


class Download(unittest.TestCase):
    def test_downloads_are_bounded_and_send_only_the_url(self):
        def get(response, **limits):
            with mock.patch.object(intel.urllib.request, 'urlopen', return_value=response) as opened, \
                    mock.patch.multiple(intel, **{'TOTAL': intel.TOTAL, **limits}):
                body = intel._download('https://lists.example/a')
                opened.assert_called_once_with('https://lists.example/a', timeout=intel.SILENCE)
                return body

        self.assertEqual(get(Response(b'x' * 100)), b'x' * 100)
        with self.assertRaisesRegex(ValueError, 'larger'):
            get(Response(b'x' * 100), MAX_DOWNLOAD=50)
        with self.assertRaisesRegex(ValueError, 'https'):
            get(Response(b'x', url='http://lists.example/a'))
        with self.assertRaisesRegex(ValueError, 'too long'):
            get(Response(b'x'), TOTAL=-1)


EXPIRY = 'Expired or expiring certificate'
BADDNS = 'Dangling. Confidence: [HIGH] Signature: [X] Indicator: [Y] Trigger: [Z] baddns Module: [{}]'
CASES = [
    # module, name, description, title. Names are the ones in the BBOT 3.1.1 sources.
    ('email', 'Multiple SPF records', '', 'Merge the SPF records'),
    ('lookalike', 'Lookalike domain examp1e.com', '', 'Respond to the lookalike domain'),
    ('certificate', EXPIRY, 'The certificate expired on 2030-01-01.', 'Replace the expired certificate'),
    ('certificate', EXPIRY, 'The certificate expires on 2030-01-01.', 'Renew the certificate now'),
    ('certificate', 'Certificate name mismatch', '', 'Fix the certificate name'),
    ('certificate', 'Self-signed certificate', '', 'Install a trusted certificate'),
    ('git', 'Exposed .git config', '', 'Block the exposed .git folder'),
    ('baddns', 'BadDNS Github Pages', BADDNS.format('CNAME'), 'Close the subdomain takeover'),
    ('baddns', 'BadDNS GENERIC', BADDNS.format('MX'), 'Remove the dangling mail record'),
    ('baddns', 'BadDNS GENERIC', BADDNS.format('TXT'), 'Remove the stale TXT entry'),
    ('baddns', 'BadDNS GENERIC', BADDNS.format('DELEGATION'), 'Remove the dangling helper record'),
    ('baddns', 'BadDNS Azure DNS', BADDNS.format('NS'), 'Remove the dangling delegation'),
    ('baddns_direct', 'BadDNS AWS Bucket Takeover Detection', BADDNS.format('CNAME'), 'Close the subdomain takeover'),
    ('baddns_zone', 'BadDNS NSEC', BADDNS.format('NSEC'), 'Limit DNSSEC zone walking'),
    ('baddns_zone', 'BadDNS Zone Transfer', BADDNS.format('zonetransfer'), 'Block public zone transfers'),
    ('bucket_amazon', 'Open Storage Bucket', '', 'Close the open storage bucket'),
    ('bucket_google', 'Open Storage Bucket', '', 'Close the open storage bucket'),
    ('bucket_microsoft', 'Open Storage Bucket', '', 'Close the open storage bucket'),
    ('bucket_firebase', 'Open Storage Bucket', '', 'Lock the open Firebase database'),
    ('badsecrets', 'BadSecrets - Known Secret', '', 'Replace the publicly known key'),
    ('badsecrets', 'BadSecrets - Cryptographic Product', '', 'Confirm the signing key'),
    ('graphql_introspection', 'GraphQL Schema', '', 'Restrict the GraphQL schema'),
    ('ntlm', 'NTLM Authentication', '', 'Turn off public NTLM login'),
    ('js_unpacker', 'Exposed source map', '', 'Stop publishing source maps'),
    ('oauth', 'OpenID Connect Endpoint', '', 'Confirm the public login service'),
    ('oauth', 'Potentially Sprayable OAUTH Endpoint', '', 'Protect the login from guessing'),
    ('wayback', 'Interesting Archived File', '', 'Check the archived file'),
    ('retirejs', 'Vulnerable JavaScript Library', '', 'Update the JavaScript library'),
    ('trufflehog', 'TruffleHog - AWS', '', 'Revoke the leaked secret'),
    ('trufflehog', 'TruffleHog - PrivateKey', '', 'Replace the leaked private key'),
    ('shodan_idb', 'Shodan - Possible Vulnerabilities', '', 'Confirm the reported CVEs'),
    ('azure_tenant', 'Azure AD Desktop SSO Enabled', '', 'Review Microsoft Entra seamless SSO'),
    ('azure_tenant', 'Certificate-Based Authentication Enabled', '', 'Review certificate-based login'),
    ('azure_tenant', 'Azure Government Cloud Tenant', '', 'Confirm the public tenant details'),
    ('azure_tenant', 'Directory Synchronization Enabled', '', 'Protect the hybrid identity servers'),
    ('azure_tenant', 'Federated Authentication Detected', '', 'Protect the hybrid identity servers'),
    ('iis_shortnames', 'IIS Shortnames', '', 'Disable IIS short names'),
    ('iis_shortnames', 'Possible backup file (zip) in web root', '', 'Remove the public backup file'),
    ('dnsresolve', 'Loopback DNS Record', '', 'Remove the loopback DNS record'),
    ('excavate', 'HTTP response (body) contains a directory listing', '', 'Turn off directory listing'),
    ('excavate', 'HTTP response (body) contains JSON Web Token (JWT)', '', 'Check the token in the page'),
    ('excavate', 'HTTP response (body) contains file upload functionality', '', 'Check the file upload'),
    ('excavate', 'HTTP response (body) contains a web service WSDL URL', '', 'Review the public API description'),
    ('excavate', 'Possible Verbose Error Message', '', 'Hide debug and error details'),
    ('excavate', 'Possible Serialized Object', '', 'Check the serialized data'),
    ('excavate', 'Non-HTTP URI', '', 'Review the exposed service address'),
    ('excavate', 'Long Redirection Response', '', 'Stop output after the redirect'),
]
NUCLEI = [
    ('CVE-2021-1 - Unauthenticated Remote Code Execution', 'Stop the remote code execution'),
    ('Backup Plugin < 1.2 - SQL Injection CVE-2024-1234', 'Fix the SQL injection'),
    ('Some Login Page Bug CVE-2024-1234', 'Patch the vulnerable software'),
    ('Grafana Default Login', 'Change the default password'),
    ('Redis - Unauthenticated Access', 'Close the unprotected service'),
    ('Codeigniter .env File Exposure', 'Remove the exposed configuration'),
    ('Git Configuration - Detect', 'Block the exposed .git folder'),
    ('PHPinfo Page - Detect', 'Hide debug and error details'),
    ('Swagger API - Detect', 'Review the public API description'),
    ('Expired SSL Certificate', 'Replace the expired certificate'),
    ('Self Signed SSL Certificate', 'Install a trusted certificate'),
    ('Mismatched SSL Certificate', 'Fix the certificate name'),
    ('Deprecated TLS Detection', 'Turn off old TLS versions'),
    ('HTTP Missing Security Headers', 'Add the missing browser protections'),
    ('Jenkins Login Panel', 'Hide the admin login'),
    ('AWS S3 Bucket Takeover Detection', 'Close the subdomain takeover'),
    ('Open Redirect in Login', 'Fix the open redirect'),
]


class Playbook(unittest.TestCase):
    def test_bbot_and_kit_findings(self):
        for module, name, description, title in CASES:
            with self.subTest(module=module, name=name):
                self.assertEqual(playbook.guide(finding(name, module=module, description=description))['title'], title)

    def test_nuclei_findings(self):
        for name, title in NUCLEI:
            with self.subTest(name=name):
                self.assertEqual(playbook.guide(finding(f'Nuclei Vuln - {name}', module='nuclei'))['title'], title)

    def test_one_mail_problem_gets_the_steps_for_its_present_state(self):
        from easm.scan import checks

        for txt, dmarc, titles in (
            (['v=spf1 mx +all'], ['v=DMARC1; p=reject'], ['Stop SPF from allowing everyone']),
            (['v=spf1 mx ~all'] * 2, ['v=DMARC1; p=reject'], ['Merge the SPF records']),
            ([], [], ['Publish an SPF record', 'Publish a DMARC record']),
            (['v=spf1 mx ~all'], ['v=DMARC1; p=none'], ['Enforce the DMARC policy']),
            (['v=spf1 mx ~all'], ['v=DMARC1; p=none'] * 2, ['Keep one DMARC record']),
            (['v=spf1 -all'], [], ['Lock the unused mail domain']),
        ):
            with self.subTest(txt=txt, dmarc=dmarc):
                mx = ['0 .'] if txt == ['v=spf1 -all'] else ['10 mx.example.com.']
                found = [finding(name, module='email', description=text)
                         for name, _, text in checks.judge_mail(txt, dmarc, mx)]
                self.assertEqual([playbook.guide(f)['title'] for f in found], titles)

    def test_the_nuclei_template_id_counts_but_extracted_data_does_not(self):
        def title(description):
            return playbook.guide(finding('Nuclei Vuln - Thing', module='nuclei', description=description))['title']

        self.assertEqual(title('template: [redis-default-logins], name: [Thing]'), 'Change the default password')
        self.assertEqual(title('template: [x], name: [Thing] Extracted Data: [default-login]'),
                         'Check that this is intended')

    def test_unknown_findings_fall_back_by_severity(self):
        for severity in SEVERITIES:
            guide = playbook.guide(finding('Something new', module='brand_new', severity=severity))
            self.assertEqual(guide['title'], playbook._book()['fallback'][severity]['title'])
        self.assertTrue(playbook.guide({})['steps'])

    def test_entries_are_complete_and_short(self):
        book = playbook._book()
        self.assertEqual(set(book['fallback']), set(SEVERITIES))
        for entry in [*book['playbooks'], *book['fallback'].values()]:
            with self.subTest(title=entry['title']):
                self.assertLessEqual(set(entry), {'match', 'title', 'risk', 'steps', 'effort', 'owner', 'reference'})
                self.assertLessEqual(len(entry['title'].split()), 6)
                self.assertTrue(2 <= len(entry['steps']) <= 5)
                for step in entry['steps']:
                    self.assertTrue(isinstance(step, str) and step[0].isupper() and step.endswith('.'), step)
                self.assertIn(entry['effort'], ('minutes', 'hours', 'days'))
                self.assertTrue(entry['risk'].endswith('.') and entry['owner'])
                self.assertNotIn('—', str(entry))
                self.assertNotIn('bbot.sh', str(entry))
                for rule in entry.get('match', ()):
                    self.assertLessEqual(set(rule), {'module', 'name', 'text', 'cve'})
                    for key in ('name', 'text'):
                        re.compile(rule.get(key, ''))

    def test_guides_do_not_share_state(self):
        found = finding('Exposed .git config', module='git')
        playbook.guide(found)['steps'].clear()
        self.assertTrue(playbook.guide(found)['steps'])


def sort_of(key, title, host='a.corp.test', module='nuclei', status='open'):
    return {'id': key, 'playbook': {'title': title}, 'host': host, 'module': module, 'status': status}


LEAK, DOOR = 'Revoke the leaked secret', 'Hide the admin login'


class Kinds(unittest.TestCase):
    def test_every_playbook_has_a_kind_and_every_name_is_used(self):
        book = playbook._book()
        titles = {entry['title'] for entry in (*book['playbooks'], *book['fallback'].values())}
        self.assertEqual(titles, {title for kind in kinds.book()['kinds'].values() for title in kind['titles']})

    def test_the_book_is_consistent(self):
        book = kinds.book()
        used = {str(c) for kind in book['kinds'].values() for f, controls in kind['controls'].items() for c in controls
                if f in book['frameworks']}
        self.assertEqual(used, set(book['controls']))
        for path in book['paths']:
            self.assertLessEqual(set(path['from']) | set(path['to']), set(book['kinds']))
            self.assertIn(path['near'], ('host', 'address', 'domain'))

    def test_a_path_stays_below_one_target(self):
        for host, found in (('b.corp.test', True), ('corp.test', True), ('b.evilcorp.test', False),
                            ('b.other.test', False)):
            with self.subTest(host=host):
                paths = kinds.paths([sort_of('1', LEAK), sort_of('2', DOOR, host)], [], ['corp.test'])
                self.assertEqual([(p['start'], p['others']) for p in paths], [('1', ['2'])] if found else [])

    def test_a_shared_address_connects_two_hosts(self):
        issues = [sort_of('1', 'Stop the remote code execution'), sort_of('2', DOOR, 'b.corp.test')]
        assets = [{'host': 'a.corp.test', 'ips': ['192.0.2.1']},
                  {'host': 'b.corp.test', 'ips': ['192.0.2.1', '192.0.2.2']}]
        self.assertEqual([p['others'] for p in kinds.paths(issues, assets, ['corp.test'])], [['2']])
        assets[1]['ips'] = ['192.0.2.2']
        self.assertEqual(kinds.paths(issues, assets, ['corp.test']), [])
        self.assertEqual(kinds.paths(issues, [], ['corp.test']), [])

    def test_paths_are_those_of_looking_at_every_pair(self):
        def near(how, one, two, addresses, domains):
            if one == two:
                return True
            if how == 'address':
                return bool(addresses.get(one, set()) & addresses.get(two, set()))
            return how == 'domain' and any(kinds._below(one, d) and kinds._below(two, d) for d in domains)

        chance, titles = random.Random(1), [t for kind in kinds.book()['kinds'].values() for t in kind['titles']]
        hosts, count = ['', 'x.test', 'a.x.test', 'b.a.x.test', 'c.x.test', 'y.test', 'a.y.test'], 0
        for _ in range(150):
            issues = [sort_of(str(n), chance.choice(titles), chance.choice(hosts)) for n in range(chance.randrange(30))]
            addresses = {host: set(chance.sample('123', chance.randrange(3))) for host in hosts[1:]}
            domains, most = chance.sample(['x.test', 'a.x.test', 'y.test'], chance.randrange(4)), chance.choice((1, 5))
            expected = set()
            for rule in kinds.book()['paths']:
                for start in issues:
                    if start['host'] and set(kinds.of(start)) & set(rule['from']):
                        others = [i['id'] for i in issues if i is not start and set(kinds.of(i)) & set(rule['to'])
                                  and near(rule['near'], start['host'], i['host'], addresses, domains)][:most]
                        expected |= {(rule['title'], start['id'], *others)} if others else set()
            assets = [{'host': host, 'ips': ips} for host, ips in addresses.items()]
            paths = kinds.paths(issues, assets, domains, most)
            self.assertEqual({(p['title'], p['start'], *p['others']) for p in paths}, expected)
            count += len(expected)
        self.assertGreater(count, 100)

    def test_an_own_rule_counts_as_a_door(self):
        self.assertEqual(kinds.of(sort_of('1', LEAK, module='rule-anything')), ['door'])

    def test_controls_are_counted_by_what_became_of_the_issues(self):
        rows = kinds.controls([sort_of('1', LEAK), sort_of('2', LEAK, status='fixed'),
                               sort_of('3', LEAK, status='unseen'), sort_of('4', LEAK, status='accepted')])
        self.assertEqual([(r['framework'], r['control'], r['open'], r['fixed'], r['accepted']) for r in rows], [
            ('PCI DSS 4.0.1', '8.6.2', 2, 1, 1), ('ISO/IEC 27001:2022', 'A.5.17', 2, 1, 1),
            ('SOC 2', 'CC6.1', 2, 1, 1)])

    def test_the_shared_book_is_never_changed(self):
        before = copy.deepcopy(kinds.book())
        issues = [sort_of('1', LEAK), sort_of('2', DOOR)]
        kinds.paths(issues, [], ['corp.test'])
        kinds.controls(issues)
        self.assertEqual(kinds.book(), before)


if __name__ == '__main__':
    unittest.main()
