"""Search in saved scans: "are we affected by this?" """
import unittest
from types import SimpleNamespace

from easm.recon import KitError, affected, intel, model

KEV = {
    'CVE-2023-22515': ('Atlassian', 'Confluence Data Center and Server'), 'CVE-2024-4577': ('PHP Group', 'PHP'),
    'CVE-2021-41773': ('Apache', 'HTTP Server'), 'CVE-2020-3452': ('Cisco', 'Multiple Products'),
}
KEV = {cve: {'cve': cve, 'vendor': v, 'product': p, 'name': '', 'ransomware': False, 'added': ''}
       for cve, (v, p) in KEV.items()}
LISTS = intel.parse({'kev': {'at': '2026-01-01T00:00:00Z', 'exploited': KEV}})


def tech(host, name, *, port=443, cpe=''):
    data = {'technology': name, 'host': host, 'url': '' if cpe else f'https://{host}/', 'cpe': cpe}
    return {'type': 'TECHNOLOGY', 'host': host, 'port': port, 'data_json': data, 'scope_distance': 0}


def host(name):
    return {'type': 'DNS_NAME', 'host': name, 'data': name, 'scope_distance': 0}


def issue(name, cve, status='open', confidence='HIGH', **extra):
    found = model.finding(name, module='nuclei', host='wiki.a.test', confidence=confidence, cves=[cve])
    dates = {'last_seen': '2026-02-01T00:00:00Z', 'last_scan': 'a.standard.20260201-000000', 'fixed_at': None}
    return {**found, 'status': status, **dates, **extra}


def found(result):
    return [(match['host'], match['name'], match['version'], match['certainty']) for match in result['matches']]


class AffectedTest(unittest.TestCase):
    def setUp(self):
        self.runs, self.issues, self.lists = [], [], LISTS

    def scan(self, name, *events, status='FINISHED'):
        snap = model.read(name, [*events, {'type': 'SCAN', 'data_json': {'status': status}}])
        self.runs.append(SimpleNamespace(snapshot=snap))

    def search(self, query):
        issues = {row['id']: row for row in self.issues}
        return affected.search(SimpleNamespace(target='a', runs=self.runs, register={'issues': issues},
                                               intel=self.lists), query)

    def test_product_with_and_without_version(self):
        self.scan('a.standard.20260101-000000', tech('one.a.test', 'Nginx:1.18.0'), tech('two.a.test', 'Nginx:1.20.1'),
                  tech('three.a.test', 'Nginx'), tech('four.a.test', 'nginx', cpe='cpe:/a:f5:nginx:1.18.3'),
                  tech('five.a.test', 'Nginx:1.180'))
        self.assertEqual(len(self.search('nginx')['matches']), 5)
        result = self.search(' NGINX  1.18 ')
        self.assertEqual(found(result), [
            ('four.a.test', 'nginx', '1.18.3', 'likely'), ('one.a.test', 'Nginx', '1.18.0', 'likely'),
            ('three.a.test', 'Nginx', '', 'possible')])
        self.assertEqual((result['kind'], result['products']), ('product', ['NGINX']))
        self.assertEqual(result['note'], '2 hosts run another version of NGINX. Data is from saved scans, the newest'
                                         ' from 2026-01-01.')
        first = result['matches'][1]
        self.assertEqual((first['scan'], first['at']), ('a.standard.20260101-000000', '2026-01-01T00:00:00Z'))
        self.assertEqual(found(self.search('nginx/1.18.0')), found(self.search('nginx v1.18.0')))
        self.assertEqual(found(self.search('nginx 1.18.x')), found(result))

    def test_a_known_other_version_beats_an_unknown_one_on_the_same_port(self):
        self.scan('a.standard.20260101-000000', tech('one.a.test', 'Nginx'), tech('one.a.test', 'nginx:1.20'))
        self.assertEqual(self.search('nginx 1.18')['matches'], [])

    def test_names_match_by_whole_words(self):
        for query, seen, certainty in (
            ('go', 'MongoDB', None), ('php', 'phpMyAdmin', None), ('java', 'JavaScript', None), ('js', 'Next.js', None),
            ('server', 'Apache HTTP Server', None), ('apache tomcat', 'Apache HTTP Server', None),
            ('jquery 3.5', 'jQuery UI:3.5', None), ('go', 'Go', 'likely'),
            ('confluence', 'Atlassian Confluence', 'likely'), ('atlassian confluence', 'Confluence', 'likely'),
            ('confluence server', 'Confluence', 'likely'), ('httpd', 'Apache HTTP Server', 'likely'),
            ('microsoft iis', 'IIS', 'likely'), ('next', 'Next.js', 'possible'),
            ('apache', 'Apache Tomcat', 'possible'), ('oracle http server', 'Apache HTTP Server', None),
        ):
            with self.subTest(query, seen=seen):
                self.runs = []
                self.scan('a.standard.20260101-000000', tech('one.a.test', seen))
                self.assertEqual([m['certainty'] for m in self.search(query)['matches']],
                    [certainty] if certainty else [])

    def test_newest_scan_wins_per_host(self):
        self.scan('a.standard.20260201-000000', tech('updated.a.test', 'Nginx:1.20'), host('removed.a.test'))
        self.scan('a.standard.20260101-000000', *[
            tech(f'{name}.a.test', 'Nginx:1.18') for name in ('updated', 'removed', 'vanished')])  # any order will do
        matches = self.search('nginx 1.18')['matches']
        self.assertEqual([match['host'] for match in matches], ['vanished.a.test'])
        self.assertTrue(matches[0]['why'].endswith('A newer scan did not see this host.'))

    def test_a_passive_scan_does_not_erase_what_a_web_scan_saw(self):
        self.scan('a.standard.20260101-000000', tech('one.a.test', 'Nginx:1.18'))
        self.scan('a.passive.20260201-000000', host('one.a.test'))
        result = self.search('nginx')
        self.assertEqual([match['at'] for match in result['matches']], ['2026-01-01T00:00:00Z'])
        self.assertIn('newest from 2026-02-01', result['note'])

    def test_verify_and_unfinished_scans_are_left_out(self):
        self.scan('a.verify-standard.20260102-000000', tech('one.a.test', 'Nginx'))
        self.scan('a.standard.20260101-000000', tech('one.a.test', 'Nginx'), status='ABORTED')
        result = self.search('nginx')
        self.assertEqual(result['matches'], [])
        self.assertEqual(result['note'], "There is no finished scan of 'a' yet, so this is unknown.")

    def test_cve_from_findings_and_from_the_product(self):
        self.scan('a.standard.20260201-000000', tech('wiki.a.test', 'Atlassian Confluence:8.5'),
                  tech('docs.a.test', 'Atlassian Confluence:8.4'), tech('www.a.test', 'phpMyAdmin'))
        self.issues.append(issue('Confluence admin creation', 'CVE-2023-22515'))
        result = self.search('cve-2023-22515')
        self.assertEqual(found(result), [('wiki.a.test', 'Confluence admin creation', '', 'likely'),
                                         ('docs.a.test', 'Atlassian Confluence', '8.4', 'possible')])
        self.assertEqual(result['matches'][0]['issue_id'], self.issues[0]['id'])
        self.assertEqual(result['products'], ['Atlassian Confluence Data Center and Server'])
        self.assertEqual(self.search('2023-22515')['matches'], result['matches'])

    def test_cve_status_and_confidence_are_told(self):
        self.scan('a.standard.20260201-000000', host('wiki.a.test'))
        cve = 'CVE-2030-0001'
        self.issues += [issue('guess', cve, confidence='LOW'), issue('away', cve, status='unseen'),
                        issue('agreed', cve, status='accepted'),
                        issue('done', cve, status='fixed', fixed_at='2026-01-20T00:00:00Z')]
        result = self.search(cve)
        self.assertEqual({(m['name'], m['certainty'], m['why']) for m in result['matches']}, {
            ('guess', 'possible', 'An unconfirmed finding names this CVE.'),
            ('away', 'likely', 'A finding names this CVE. The newest scan did not see it again.'),
            ('agreed', 'likely', 'A finding names this CVE. The risk was accepted.')})
        self.assertIn('was fixed on 2026-01-20', result['note'])

    def test_no_match_is_never_called_safe(self):
        self.scan('a.standard.20260101-000000', tech('one.a.test', 'phpMyAdmin'))
        for cve, text in (('CVE-2024-4577', 'not proof that you are safe'),
                          ('CVE-2030-9999', 'exploited list does not have this CVE'),
                          ('CVE-2020-3452', 'does not name one product')):
            with self.subTest(cve):
                result = self.search(cve)
                self.assertEqual(result['matches'], [])
                self.assertIn(text, result['note'])
                self.assertIn('not proof', result['note'])

    def test_without_the_public_lists(self):
        self.lists = intel.EMPTY
        self.scan('a.standard.20260101-000000', tech('one.a.test', 'PHP'))
        note = self.search('CVE-2024-4577')['note']
        self.assertIn('lists are not downloaded', note)
        self.assertNotIn('bbot.sh', note)

    def test_unclear_questions(self):
        for query in ('', '  ', None, 'CVE-20', 'cve log4shell', 'nginx <1.20', 'x' * 300, '!!'):
            with self.subTest(query), self.assertRaises(KitError) as error:
                self.search(query)
            self.assertNotIn('\n', str(error.exception))


if __name__ == '__main__':
    unittest.main()
