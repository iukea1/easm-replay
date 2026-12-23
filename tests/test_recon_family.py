"""Company families from a made-up copy of the public list. Nothing leaves this machine."""
import json
import copy
import datetime as dt
import gzip
import io
import unittest
from types import SimpleNamespace
from unittest import mock

from easm.recon import KitError, family, ranges

NOW = dt.datetime(2026, 12, 20, tzinfo=dt.timezone.utc)
COMPANIES = [
    (1, 'Acme Inc.', 'https://www.acme.com/'),
    (2, 'Bolt GmbH', 'https://bolt.co.uk/'),
    (3, 'Sold Ltd', 'https://sold.com/'),
    (4, 'Deep', 'https://deep.io/en/'),
    (5, 'Page Only', 'https://portal.net/companies/page-only'),
    (6, 'Stranger', 'https://bought.com/'),
    (7, 'Zag', 'https://bought.com/'),
    (8, 'ACME', 'https://acme.test/'),
]
LINKS = [(1, 2, '2020-01-01', ''), (1, 3, '2010-01-01', '2021-05-01'), (2, 4, '', ''), (4, 1, '', ''), (1, 5, '', ''),
         (1, 7, '', ''), (3, 6, '', '')]
GRAPH = family.Graph(LINKS, [(n, name, family._key(name), site, '') for n, name, site in COMPANIES])
ENTITY = 'http://www.wikidata.org/entity/'


def allowed(targets=('acme.com',), blacklist=()):
    return SimpleNamespace(name='t', targets=list(targets), blacklist=list(blacklist))


def look_up(record=None, company='Q1'):
    return family.look_up(record or {}, company, GRAPH, NOW)


def build(record, certificates=(), others=(), **options):
    return family.build(record, allowed(**options), certificates, others, now=NOW)


def domains(record, *args, **options):
    return {d['domain']: d['certainty'] for d in build(record, *args, **options)['domains']}


class FamilyTest(unittest.TestCase):
    def test_the_whole_family_is_found_once_and_sold_companies_end_it(self):
        record = look_up()
        self.assertEqual([(r['name'], r['depth']) for r in record['companies']], [
            ('Acme Inc.', 0), ('Bolt GmbH', 1), ('Deep', 2), ('Page Only', 1), ('Zag', 1), ('Sold Ltd', 1)])
        built = {c['name']: c for c in build(record)['companies']}
        self.assertEqual((built['Sold Ltd']['status'], built['Deep']['parent']), ('sold', 'Bolt GmbH'))
        self.assertEqual((record['id'], record['name'], record['at']), ('Q1', 'Acme Inc.', '2026-12-20T00:00:00Z'))

    def test_only_a_company_s_own_website_is_likely(self):
        self.assertEqual(domains(look_up()), {
            'bolt.co.uk': 'likely', 'deep.io': 'likely', 'portal.net': 'possible', 'bought.com': 'possible'})

    def test_covered_refused_and_rejected_domains_are_not_suggested(self):
        record = family.decide(look_up(), 'deep.io', False)
        self.assertEqual(set(domains(record, targets=['acme.com', 'shop.bolt.co.uk'], blacklist=['portal.net'])),
                         {'bought.com'})
        record = look_up(record, None)  # remembers the company and the decision
        self.assertNotIn('deep.io', domains(record))
        record = family.decide(record, 'deep.io', True)
        self.assertIn('deep.io', domains(record))
        self.assertNotIn('deep.io', domains(record, others=[allowed(targets=['deep.io'])]))
        for bad in ('www.deep.io', 'co.uk', '<b>', ''):
            with self.subTest(bad), self.assertRaisesRegex(KitError, 'not a domain'):
                family.decide(record, bad, False)

    def test_a_name_must_mean_one_company(self):
        with self.assertRaisesRegex(KitError, 'Q1 .*Q8|Q8 .*Q1'):
            look_up(company='Acme, Ltd.')
        self.assertEqual(look_up(company='acme inc.')['id'], 'Q1')  # exactly this spelling
        for name in ('Nobody', 'Q99'):
            with self.assertRaisesRegex(KitError, 'no company called'):
                look_up(company=name)
        with self.assertRaisesRegex(KitError, 'which company'):
            look_up(company=None)

    def test_certificates(self):
        record = look_up()
        for org, extra, expected in (
            ('Bolt', [], 'likely'), ('', [], 'possible'), ('Some Agency', [], 'possible'),
            ('Bolt', [f'customer{n}.com' for n in range(10)], None),  # a hosting provider's certificate
        ):
            with self.subTest(org=org, extra=len(extra)):
                cert = {'host': 'www.acme.com', 'org': org, 'domains': ['acme.com', 'acme-shop.net', *extra]}
                self.assertEqual(domains(record, [cert]).get('acme-shop.net'), expected)
                unrelated = {**cert, 'domains': ['other.com', 'acme-shop.net']}
                self.assertNotIn('acme-shop.net', domains(record, [unrelated]))

    def test_companies_can_be_entered_without_the_public_list(self):
        record = family.enter({}, [
            {'name': 'Fox Ltd', 'domains': 'https://www.fox.co.uk/about, fox.io', 'since': '2025'},
            {'name': 'Cub', 'domains': 'cub.com', 'owner': 'fox'},
            {'name': 'Gone', 'domains': 'gone.com', 'until': '2020-02'}])
        self.assertEqual([(c['name'], c['depth'], c['status']) for c in build(record)['companies']], [
            ('Fox Ltd', 0, 'owned'), ('Cub', 1, 'owned'), ('Gone', 0, 'sold')])
        self.assertEqual(domains(record), dict.fromkeys(['fox.co.uk', 'fox.io', 'cub.com'], 'yours'))

    def test_what_you_enter_wins_and_survives_an_update(self):
        record = family.enter(look_up(), [
            {'name': 'Sold Ltd', 'domains': 'sold.com'}, {'name': 'bolt', 'until': '2024-01-01'}, {'name': 'New'}])
        record = look_up(record, None)
        status = {c['name']: (c['status'], c['parent']) for c in build(record)['companies']}
        self.assertEqual((status['Sold Ltd'][0], status['Bolt GmbH'][0], status['New']),
                         ('owned', 'sold', ('owned', 'Acme Inc.')))
        self.assertEqual(status['Deep'][0], 'sold')  # went with its owner
        record = family.remove(record, 'Bolt')
        self.assertEqual({c['name']: c['status'] for c in build(record)['companies']}['Deep'], 'owned')
        with self.assertRaisesRegex(KitError, 'not entered'):
            family.remove(record, 'Bolt')

    def test_a_company_can_be_renamed_and_a_domain_taken_back(self):
        record = family.decide({}, 'fox.io', False)
        record = family.enter(record, [{'name': 'Fxo'}])
        record = family.enter(record, [{'name': 'Fox', 'domains': 'fox.io'}], was='Fxo')
        built = build(record)
        self.assertEqual([c['name'] for c in built['companies']], ['Fox'])
        self.assertEqual(built['domains'][0]['domain'], 'fox.io')

    def test_owners_in_a_circle_are_still_shown(self):
        record = family.enter({}, [{'name': 'A1', 'owner': 'B1'}, {'name': 'B1', 'owner': 'A1'}])
        self.assertEqual({c['name'] for c in build(record)['companies']}, {'A1', 'B1'})

    def test_a_wrong_entry_is_refused(self):
        for row, message in (
            ({'name': ' '}, 'name'), ({'name': 'X', 'domains': 'localhost'}, 'not a domain'),
            ({'name': 'X', 'domains': 'co.uk'}, 'not a domain'), ({'name': 'X', 'since': '4/1/2025'}, '2025-04-01'),
            ({'name': 'X', 'since': '2025-02-30'}, '2025-04-01'),
            ({'name': 'X', 'since': '2025', 'until': '2024'}, 'before'), ({'name': 'X', 'owner': 'X Inc.'}, 'itself'),
        ):
            with self.subTest(row), self.assertRaisesRegex(KitError, message):
                family.enter({}, [{'name': 'Fine'}, row])
        with self.assertRaisesRegex(KitError, 'at most 2000'):
            family.enter({}, [{'name': f'Company {n}'} for n in range(2001)])

    def test_a_spreadsheet_list(self):
        text = ('\ufeffCompany;Website;Acquired;Notes;Parent\r\nFox;fox.io fox.com;2025-04-01;secret;\r\n;;;;\r\n'
                'Cub;;;;Fox\r\n')
        saved = family.enter({}, family.read_list(text))['entered']
        self.assertEqual((len(saved), saved[0]['domains'], saved[1]['owner']), (2, ['fox.io', 'fox.com'], 'Fox'))
        self.assertNotIn('secret', str(saved))
        for bad in ('', 'a,b\n1,2', 'name\n' + 'x' * 200_000, 'x' * (family.MAX_LIST + 1)):
            with self.subTest(bad[:9]), self.assertRaises(KitError):
                family.read_list(bad)

    def test_the_old_record_is_never_changed(self):
        old = family.decide(family.enter(look_up(), [{'name': 'Fox', 'domains': 'fox.io'}]), 'deep.io', False)
        kept = copy.deepcopy(old)
        family.enter(old, [{'name': 'Fox', 'domains': 'deep.io'}])
        family.remove(old, 'Fox')
        family.decide(old, 'bolt.co.uk', False)
        build(old)
        look_up(old, None)
        self.assertEqual(old, kept)

    def test_secrets_and_markup_from_the_public_list_stay_text(self):
        graph = family.Graph([], [(1, 'A Secret: [hunter2hunter2hunter2]', 'a', '', '')])
        shown = str(build(family.look_up({}, 'Q1', graph, NOW)))
        self.assertNotIn('hunter2hunter2', shown)


class DownloadTest(unittest.TestCase):
    def test_the_whole_list_is_asked_for(self):
        links = (f'a,via,o,start,end\r\n{ENTITY}Q1,P355,{ENTITY}Q2,2020-01-01T00:00:00Z,\r\n'
                 f'{ENTITY}Q2,P749,{ENTITY}Q3,,http://www.wikidata.org/.well-known/genid/x\r\n')
        names = (f'c,name,mul,sites,dissolved\r\n{ENTITY}Q1,One,,https://one.com/,\r\n'
                 f'{ENTITY}Q3,,Three,,2001-01-01T00:00:00Z\r\n')
        answers = [gzip.compress(text.encode()) for text in (links, names)]
        with mock.patch.object(ranges, '_fetch', side_effect=answers) as fetch:
            graph = family.parse(json.loads(json.dumps(family.download())))  # as the database keeps it
        for call in fetch.call_args_list:
            self.assertTrue(call.args[0].full_url.startswith('https://query-next.wikidata.org/'))
        found = family.look_up({}, 'One', graph, NOW)
        self.assertEqual([r['name'] for r in found['companies']], ['One'])  # Q2 has no name
        rows = [{'a': f'{ENTITY}Q2', 'via': 'P749', 'o': f'{ENTITY}Q3', 'start': '', 'end': 'x'}]
        self.assertEqual(family._parse_links(rows), [(3, 2, '', 'unknown')])

    def test_every_failure_is_one_clear_error(self):
        good = gzip.compress(b'a,via,o,start,end\r\n' * 100)
        damaged = good[:12] + b'\xff\xff\xff' + good[15:]
        for answer in (OSError('offline'), b'<html>', b'\xff\xfe', good[:-9], damaged, b'\x1f\x8b'):
            broken = {'side_effect': answer} if isinstance(answer, Exception) else {'return_value': answer}
            with self.subTest(answer), mock.patch.object(ranges, '_fetch', **broken):
                with self.assertRaisesRegex(KitError, 'could not download the list of companies'):
                    family.download()

    def test_an_answer_that_unpacks_to_too_much(self):
        packed = io.BytesIO()
        with gzip.GzipFile(fileobj=packed, mode='wb') as out:
            out.write(bytes(10_000))
        with mock.patch.object(ranges, '_fetch', return_value=packed.getvalue()), \
                mock.patch.object(family, 'MAX_UNPACKED', 5000), self.assertRaisesRegex(KitError, 'larger'):
            family.download()


if __name__ == '__main__':
    unittest.main()
