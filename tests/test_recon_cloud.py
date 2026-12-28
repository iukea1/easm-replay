"""Cloud exports as the providers' own commands print them, with documentation addresses."""
import copy
import datetime as dt
import http.client
import ipaddress
import json
import unittest
from unittest import mock

from easm.recon import KitError, cloud, ranges

NOW = dt.datetime(2026, 12, 20, 12, tzinfo=dt.timezone.utc)
SCANNED = '2026-12-20T10:00:00Z'
ACCOUNT = '111122223333'
PUBLIC = {'aws': ranges.table([('192.0.2.0/24', 'eu-west-1', False), ('192.0.2.128/28', 'GLOBAL', True)]),
          'google': ranges.table([('198.51.100.0/24', 'europe-west3', False)])}
KNOWN = ranges.Ranges(PUBLIC)


def eni(ip, region='eu-west-1'):
    return {'NetworkInterfaceId': 'eni-1', 'OwnerId': ACCOUNT, 'AvailabilityZone': f'{region}a',
            'Association': {'PublicIp': ip}}


def enis(*ips, region='eu-west-1'):
    return {'NetworkInterfaces': [eni(ip, region) for ip in ips]}


def azure_tags():
    tags = [('AzureCloud.westeurope', 'westeurope', '', '203.0.113.0/24'),
            ('AzureFrontDoor.Frontend', '', 'AzureFrontDoor', '203.0.113.0/28')]
    return {'changeNumber': 1, 'values': [
        {'name': n, 'properties': {'region': r, 'systemService': s, 'addressPrefixes': [net]}} for n, r, s,
            net in tags]}


class CloudTest(unittest.TestCase):
    def setUp(self):
        self.record = {}

    def add(self, *docs):
        self.record, message = cloud.add(self.record, '\n'.join(map(json.dumps, docs)), NOW, KNOWN)
        json.dumps(self.record)
        return message

    def compare(self, hosts, scanned=SCANNED, known=KNOWN):
        assets = [{'host': host, 'ips': ips} for host, ips in hosts.items()]
        return cloud.compare(self.record, assets, ['example.com'], scanned, known)

    def verdict(self, *ips, host='www.example.com', **options):
        judged = self.compare({host: list(ips)}, **options)['hosts'].get(host)
        return judged and judged['verdict']

    def test_an_exposed_address_is_yours_missing_or_unknown(self):
        self.assertIsNone(self.compare({}))
        self.add(enis('192.0.2.1'))
        self.assertEqual(self.verdict('192.0.2.1'), 'yours')
        self.assertEqual(self.verdict('192.0.2.2'), 'missing')
        self.assertEqual(self.verdict('192.0.2.130'), 'shared')
        self.assertEqual(self.verdict('198.51.100.7'), 'unknown')  # no Google export
        self.assertIsNone(self.verdict('203.0.113.1'))  # no known cloud
        self.assertIsNone(cloud.compare(self.record, [], [], None, KNOWN))

    def test_bare_ip_is_matched_directly_even_without_dns_answers(self):
        self.add(enis('192.0.2.1'))
        self.assertEqual(self.verdict(host='192.0.2.1'), 'yours')
        self.assertEqual(self.verdict('192.0.2.1', host='192.0.2.2'), 'missing')

    def test_missing_is_only_said_with_a_complete_and_recent_export(self):
        self.add(enis('192.0.2.1', region='us-east-1'))
        self.assertEqual(self.verdict('192.0.2.2'), 'unknown')  # that region was not exported
        self.assertIn('incomplete', self.add({**enis('192.0.2.1'), 'NextToken': 'more'}))
        self.assertEqual(self.verdict('192.0.2.2'), 'unknown')
        self.add(enis('192.0.2.1'))
        self.assertEqual(self.verdict('192.0.2.2'), 'missing')
        self.assertEqual(self.verdict('192.0.2.2', scanned='2026-12-01T10:00:00Z'), 'unknown')
        self.assertEqual(self.verdict('192.0.2.1', scanned='2026-12-01T10:00:00Z'), 'yours')

    def test_names_beat_changing_addresses(self):
        mine, gone = 'web-1.eu-west-1.elb.amazonaws.com', 'old-2.eu-west-1.elb.amazonaws.com'
        self.add({'LoadBalancers': [{
            'LoadBalancerArn': f'arn:aws:elasticloadbalancing:eu-west-1:{ACCOUNT}:loadbalancer/app/web/1',
            'DNSName': mine, 'Scheme': 'internet-facing'}]})
        self.assertEqual(self.verdict(mine, '192.0.2.77'), 'yours')
        judged = self.compare({'old.example.com': [gone]})['hosts']['old.example.com']
        self.assertEqual(judged['verdict'], 'dangling')
        self.assertTrue(judged['text'].startswith('Check this DNS record'))
        self.assertEqual(self.verdict('d111.cloudfront.net'), 'unknown')  # no distributions were exported

    def test_a_proxied_record_is_matched_by_what_is_behind_it(self):
        known = ranges.Ranges({**PUBLIC, 'cloudflare': ranges.table([('203.0.113.0/24', '', True)])})
        record = {'id': '1', 'name': 'www.example.com', 'type': 'A', 'content': '192.0.2.1', 'proxied': True}
        self.add(enis('192.0.2.1'), {'result': [record], 'success': True, 'result_info': {'total_pages': 1}})
        self.assertEqual(self.verdict('203.0.113.9', known=known), 'yours')

    def test_what_the_scan_did_not_see(self):
        zone = {'ResourceRecordSets': [
            {'Name': name, 'Type': 'A', 'ResourceRecords': [{'Value': ip}]} for name, ip in (
                ('forgotten.example.com.', '192.0.2.9'), ('www.example.com.', '192.0.2.1'),
                ('\\052.example.com.', '192.0.2.1'))]}
        self.add(enis('192.0.2.1', '192.0.2.5'), zone)
        rows = self.compare({'www.example.com': ['192.0.2.1']})['unseen']
        self.assertEqual([(r['name'], r['in_scope']) for r in rows],
                         [('forgotten.example.com', True), ('192.0.2.5', False)])

    def test_every_documented_form_is_read(self):
        config = {'accountId': ACCOUNT, 'awsRegion': 'eu-west-1', 'resourceType': 'AWS::EC2::EIP', 'resourceId': 'e',
                  'configuration': {'publicIp': '192.0.2.10'}}
        docs = [
            {'Results': [json.dumps(config)], 'QueryInfo': {}},
            {'Addresses': [{'PublicIp': '192.0.2.11', 'AllocationId': 'a'}]},
            {'LoadBalancerDescriptions': [{'LoadBalancerName': 'c', 'DNSName': 'c-1.eu-west-1.elb.amazonaws.com'}]},
            {'DistributionList': {'Items': [{'Id': 'D', 'ARN': f'arn:aws:cloudfront::{ACCOUNT}:distribution/D',
                                             'DomainName': 'd1.cloudfront.net',
                                             'Aliases': {'Items': ['cdn.example.com']}}]}},
            {'DBInstances': [{'DBInstanceIdentifier': 'db', 'PubliclyAccessible': True,
                              'Endpoint': {'Address': 'db.x.eu-west-1.rds.amazonaws.com'}}]},
            {'count': 1, 'total_records': 1, 'skip_token': None, 'data': [
                {'id': '/subscriptions/s/ip', 'type': 'microsoft.network/publicipaddresses', 'subscriptionId': 's',
                 'ip': '203.0.113.5'}]},
            [{'type': 'Microsoft.Network/dnsZones/A', 'fqdn': 'az.example.com.',
              'ARecords': [{'ipv4Address': '203.0.113.6'}]}],
            [{'name': '//compute.googleapis.com/projects/p/i', 'assetType': 'compute.googleapis.com/Instance',
              'ancestors': ['projects/1'], 'resource': {'location': 'europe-west3-a', 'data': {
                  'networkInterfaces': [{'accessConfigs': [{'natIP': '198.51.100.5'}]}]}}}],
        ]
        self.assertEqual(len(self.add(*docs).split('; ')), len(docs))
        judged = self.compare({ip: [ip] for ip in ('192.0.2.10', '192.0.2.11', '203.0.113.5', '198.51.100.5')})['hosts']
        self.assertEqual([j['verdict'] for j in judged.values()], ['yours'] * 4)
        self.assertEqual(self.compare({'cdn.example.com': []})['hosts']['cdn.example.com']['verdict'], 'yours')

    def test_secrets_in_an_export_are_never_kept(self):
        row = {**eni('192.0.2.1'), 'Description': 'hunter2', 'TagSet': [{'Key': 'password', 'Value': 'hunter2'}]}
        txt = {'Name': 'example.com.', 'Type': 'TXT', 'ResourceRecords': [{'Value': '"token=hunter2"'}]}
        message = self.add({'NetworkInterfaces': [row]}, {'ResourceRecordSets': [txt]})
        self.assertIn('192.0.2.1', json.dumps(self.record))
        self.assertNotIn('hunter2', json.dumps(self.record) + message)

    def test_a_useless_export_says_what_to_do(self):
        for text, message in (
            ('', 'nothing came in'), ('An error occurred', 'not JSON'), ('[]', 'no public addresses'),
            ('{"Functions": []}', 'no public addresses'), ('{"NetworkInterfaces": [1]}', 'unexpected form'),
            ('[' * 200_000, 'not JSON'), ('{"changeNumber": 1, "values": [1]}', 'unexpected form'),
            ('{"changeNumber": 1, "values": []}', 'unexpected form'), (' ' * (cloud.MAX_INPUT + 1), 'too large'),
        ):
            with self.subTest(text[:40]), self.assertRaisesRegex(KitError, message) as error:
                cloud.add({}, text, NOW, KNOWN)
            self.assertNotIn('\n', str(error.exception))

    def test_the_old_record_and_other_customers_stay_as_they_are(self):
        self.add(enis('192.0.2.1'))
        old, kept = self.record, copy.deepcopy(self.record)
        self.assertEqual(self.add(azure_tags()), 'Azure address ranges are up to date')
        self.assertEqual(old, kept)
        judged = self.compare({'a.example.com': ['203.0.113.99'], 'b.example.com': ['203.0.113.1']})
        self.assertEqual([j['verdict'] for j in judged['hosts'].values()], ['unknown', 'shared'])
        self.assertEqual((judged['no_list'], len(judged['sources'])), (['Cloudflare'], 1))
        # The list one customer uploaded is only in that customer's record.
        self.assertIsNone(KNOWN.owner('203.0.113.99'))
        self.assertIn('azure', KNOWN.missing())
        other, _ = cloud.add({}, json.dumps(enis('192.0.2.1')), NOW, KNOWN)
        found = cloud.compare(other, [{'host': 'a.example.com', 'ips': ['203.0.113.99']}], [], SCANNED, KNOWN)
        self.assertEqual(found['hosts'], {})

    def test_only_azure_ranges_are_no_inventory(self):
        self.add(azure_tags())
        self.assertIsNone(self.compare({'a.example.com': ['203.0.113.99']}))

    def test_a_record_cannot_grow_without_end(self):
        with mock.patch.object(cloud, 'MAX_ROWS', 2), self.assertRaisesRegex(KitError, 'too many exports'):
            self.add(enis('192.0.2.1', '192.0.2.2', '192.0.2.3'))


class RangesTest(unittest.TestCase):
    AWS = {'prefixes': [{'ip_prefix': '192.0.2.0/25', 'region': 'eu-west-1', 'service': 'AMAZON'},
                        {'ip_prefix': '192.0.2.0/25', 'region': 'eu-west-1', 'service': 'EC2'},
                        {'ip_prefix': '192.0.2.0/28', 'region': 'GLOBAL', 'service': 'CLOUDFRONT'}],
           'ipv6_prefixes': [{'ipv6_prefix': '2001:db8::/48', 'region': 'eu-west-1', 'service': 'EC2'}]}

    def test_provider_lists(self):
        body = json.loads(json.dumps({'aws': ranges.table(ranges._aws(self.AWS)),
                                      'azure': ranges.table(ranges.azure(azure_tags()))}))
        known = ranges.Ranges(body)
        self.assertEqual([known.owner(ip) and known.owner(ip)['shared'] for ip in
                          ('192.0.2.1', '192.0.2.100', '192.0.2.200', '2001:db8::1', '2001:db8:1::')],
                         [True, False, None, False, None])
        self.assertTrue(known.owner('203.0.113.1')['shared'])
        self.assertEqual(known.owner('203.0.113.99')['region'], 'westeurope')
        self.assertEqual(known.missing(), ['google', 'cloudflare'])
        self.assertIsNone(ranges.Ranges(None).owner('192.0.2.1'))

    def test_it_finds_what_a_plain_search_finds(self):
        nets = [('192.0.2.0/24', 'a', False), ('192.0.2.64/26', 'b', False), ('192.0.2.96/28', 'c', True),
                ('198.51.100.0/25', 'a', False)]
        known = ranges.Ranges({'aws': ranges.table(nets)})
        for net in ('192.0.2.0/24', '198.51.100.0/24'):
            for ip in ipaddress.ip_network(net):
                holds = [row for row in nets if ip in ipaddress.ip_network(row[0])]
                found = known.owner(str(ip))
                self.assertEqual(bool(found), bool(holds))
                self.assertEqual(bool(found and found['shared']), any(row[2] for row in holds))

    def test_no_list_is_better_than_a_broken_one(self):
        def fetch(url):
            return json.dumps(self.AWS).encode() if url == ranges.AWS else b'<html>'

        old = {'google': PUBLIC['google'], 'aws': PUBLIC['google']}
        with mock.patch.object(ranges, '_fetch', fetch), self.assertLogs('easm.recon.ranges', 'WARNING') as log:
            body = ranges.download(old)
        self.assertIn('google', log.output[0])
        self.assertEqual((set(body), body['google']), ({'aws', 'google'}, PUBLIC['google']))
        self.assertEqual(ranges.Ranges(body).owner('192.0.2.1')['provider'], 'aws')
        with mock.patch.object(ranges, '_fetch', return_value=b'{}'), self.assertRaisesRegex(KitError,
            'try again|Try again'):
            ranges.download(old)

    def test_a_broken_connection_is_an_ordinary_error(self):
        with mock.patch.object(ranges, '_read', side_effect=http.client.IncompleteRead(b'')):
            with self.assertRaises(OSError):
                ranges._fetch(ranges.AWS)


if __name__ == '__main__':
    unittest.main()
