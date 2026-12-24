"""A made-up company whose hosts are labeled with the truth, to notice when a scoring change makes answers worse.

It shows regressions, not real-world accuracy: somebody chose these cases, and nobody knows how often each kind
happens at a real customer. Names and addresses are reserved for documentation (RFC 2606, RFC 5737), so none of
them can be a customer's.

What a label says: "yes" if the company runs what answers at this name, also on rented machines. "no" if somebody
else does, such as a vendor who runs a service under the company's name, or whoever got an address after it.
Labels say what is TRUE. Never change one because the scoring disagrees.

The cases go through the same way as a scan: BBOT's events, the Snapshot, `view.body`. So evidence that a later
version reads out of an event (dns_children, for example) reaches the scoring here, too.

After adding a case, or to lock in a better scoring, save the baseline again and review the difference:

    PYTHONPATH=src python tests/ownership_corpus.py > tests/ownership_baseline.json
"""
import datetime as dt
import json

from easm.recon import accuracy, cloud, health, intel, model, ranges, register, rules, scope, view

NOW = dt.datetime(2026, 1, 20, 12, tzinfo=dt.timezone.utc)
RECENT, OLD = '20260118-000000', '20251001-000000'
PERMISSION = {'authorization': {'granted_by': 'Jo', 'expires': '2099-01-01'},
              'targets': ['example.com', 'example-labs.test', '192.0.2.0/26'], 'blacklist': ['legacy.example.com']}
VENDOR, HOSTER, CLOUD, CDN = '203.0.113.10', '203.0.113.80', '198.51.100.{}', '198.51.100.250'

# (host, what its DNS says, is it the company's?). DNS: addresses, and names for a CNAME. None: it resolves to nothing.
CASES = {
    'own server': [
        ('example.com', '192.0.2.10', 'yes'),
        ('www.example.com', '192.0.2.10', 'yes'),
        ('api.example.com', '192.0.2.11', 'yes'),
        ('vpn.example.com', '192.0.2.12', 'yes'),
        ('mail.example.com', '192.0.2.13', 'yes'),
        ('git.example.com', '192.0.2.14', 'yes'),
        ('example-labs.test', '192.0.2.15', 'yes'),
        ('ci.example-labs.test', '192.0.2.15', 'yes'),
        ('app.example.com', 'edge.example-labs.test 192.0.2.16', 'yes'),  # a CNAME, but to a name of its own
        ('192.0.2.17', '', 'yes'),
    ],
    'quiet': [
        ('intranet.example.com', None, 'yes'),
        ('printer.example-labs.test', None, 'yes'),
        ('attic.example.com', '192.0.2.18', 'yes'),  # see LONG_AGO
    ],
    'vendor behind a CNAME': [
        ('help.example.com', f'example-corp.helpdesk-vendor.test {VENDOR}', 'no'),
        ('status.example.com', 'example-corp.status-vendor.test 203.0.113.11', 'no'),
        ('careers.example.com', 'example-corp.jobs-vendor.test 203.0.113.12', 'no'),
        ('docs.example.com', 'custom.docs-vendor.test 203.0.113.13', 'no'),
        ('news.example.com', 'sites.mail-vendor.test 203.0.113.14', 'no'),
        ('learn.example-labs.test', 'example-labs.course-vendor.test 203.0.113.15', 'no'),
    ],
    'vendor behind an address': [  # nothing in the DNS tells, so a scoring that asks a person is right, too
        ('survey.example.com', '203.0.113.20', 'no'),
        ('events.example.com', '203.0.113.21', 'no'),
    ],
    'shared hosting': [
        ('blog.example.com', HOSTER, 'yes'),  # the company's own site at a web host
        ('jubilee.example.com', HOSTER, 'yes'),
        ('summer.example.com', HOSTER, 'no'),  # the contract ended, and another customer's site answers
        ('bakery-neighbour.test', HOSTER, 'no'),  # on the web host's certificate, see CERTIFICATES
        ('garage-neighbour.test', HOSTER, 'no'),
    ],
    'reassigned address': [
        ('192.0.2.50', '', 'no'),  # still written in the permission, but the provider gave it to somebody else
    ],
    'cloud, in the account': [
        ('shop.example.com', CLOUD.format(10), 'yes'),
        ('data.example.com', CLOUD.format(11), 'yes'),
        ('img.example.com', CDN, 'yes'),  # shared addresses, so the export cannot tell
    ],
    'cloud, not in the account': [
        ('old-api.example.com', CLOUD.format(66), 'no'),  # released, and somebody else has the address now
        ('trial.example.com', CLOUD.format(67), 'no'),
        ('lab.example-labs.test', CLOUD.format(68), 'yes'),  # in an account that nobody exported
    ],
    'dangling name': [
        ('promo.example.com', 'example-promo.pages-vendor.test', 'no'),  # a scan reported it, see DANGLING
        ('beta.example.com', '203.0.113.40', 'no'),
        ('campaign.example.com', 'example-campaign.pages-vendor.test', 'no'),  # nothing reported it
    ],
    'related domain': [
        ('example-shop.test', None, 'yes'),  # a subsidiary's website, and on the company's certificate
        ('example-subsidiary.test', None, 'yes'),  # only a subsidiary's website
        ('example-brand.test', None, 'yes'),  # only on the company's certificate
        ('example-event-agency.test', None, 'no'),  # on the certificate, but an agency's
        ('example-sold.test', None, 'no'),  # the public list still names it, and so does a certificate
        ('portal-group.test', None, 'no'),  # a subsidiary only has a page there
    ],
    'off limits': [
        ('legacy.example.com', '192.0.2.19', 'yes'),
    ],
}
LONG_AGO = {'attic.example.com'}
UNSCANNED = {name for name, *_ in CASES['related domain']} | {'bakery-neighbour.test', 'garage-neighbour.test'}
DANGLING = ('promo.example.com', 'beta.example.com')
CERTIFICATES = [
    {'host': 'www.example.com', 'org': 'Example Corp', 'domains': ['example.com', 'example-shop.test']},
    {'host': 'api.example.com', 'org': '', 'domains': ['example.com', 'example-brand.test', 'example-event-agency.test',
                                                       'example-sold.test']},
    {'host': 'summer.example.com', 'org': '', 'domains': ['example.com', 'bakery-neighbour.test',
                                                          'garage-neighbour.test']},
]


def labels():
    """The truth as a file of labels, one JSON object in each line."""
    rows = [{'host': host, 'answer': answer, 'source': f'synthetic corpus, {kind}'}
            for kind, cases in CASES.items() for host, _, answer in cases]
    return ''.join(json.dumps(row) + '\n' for row in rows)


def _is_address(host):
    return host.replace('.', '').isdigit()


def _event(kind, data, host, **more):
    uuid = f'{kind}:{host}'
    return {'type': kind, 'uuid': uuid, 'host': host, 'scope_distance': 0, 'parent_chain': [uuid],
            'discovery_path': [''], 'data_json' if isinstance(data, dict) else 'data': data, **more}


def _found(host, dns):
    """What BBOT writes about one host."""
    if _is_address(host):
        return [_event('OPEN_TCP_PORT', f'{host}:443', host, port=443, module='portscan')]
    values = (dns or '').split()
    kinds = {'A': [v for v in values if _is_address(v)], 'CNAME': [v for v in values if not _is_address(v)]}
    tags = [tag for kind, tag in (('A', 'a-record'), ('CNAME', 'cname-record')) if kinds[kind]]
    rows = [_event('DNS_NAME', host, host, module='crt', resolved_hosts=values, tags=tags or ['unresolved'],
                   dns_children={kind: found for kind, found in kinds.items() if found})]
    if kinds['A']:
        rows.append(_event('URL', {'url': f'https://{host}/', 'http_title': 'Welcome'}, host, port=443, module='http',
                           tags=['status-200']))
    if host in DANGLING:
        text = 'Dangling CNAME, probable subdomain takeover'
        rows.append(_event('FINDING', {'name': text, 'description': text, 'severity': 'HIGH'}, host, module='baddns'))
    return rows


def _scan(profile, stamp, hosts):
    start = {'type': 'SCAN', 'data_json': {'status': 'STARTING', 'preset': {'modules': ['crt', 'http', 'baddns']}}}
    rows = [event for host, dns in hosts for event in _found(host, dns)]
    end = {'type': 'SCAN', 'data_json': {'status': 'FINISHED'}}
    extra = {'modules': ['certificate'], 'findings': [], 'failed': {}, 'certificates': CERTIFICATES}
    snapshot = model.read(f'corpus.{profile}.{stamp}', [start, *rows, end], extra)
    return register.Run(snapshot, health.report({'scan.log': '2026-01-01 00:00:00,000 [INFO] start\n'}, {}), True)


def _company(number, name, parent, *sites):
    return {'id': number, 'name': name, 'parent': parent, 'depth': bool(parent), 'since': '', 'until': '',
            'dissolved': '', 'domains': [{'domain': domain, 'own': own, 'shared': False} for domain, own in sites]}


def workspace():
    """All the evidence, and none of the answers."""
    hosts = [(host, dns) for cases in CASES.values() for host, dns, _ in cases if host not in UNSCANNED]
    runs = [_scan('standard', RECENT, [row for row in hosts if row[0] not in LONG_AGO]),
            _scan('passive', OLD, [row for row in hosts if row[0] in LONG_AGO])]
    known = ranges.Ranges({'aws': ranges.table([('198.51.100.0/25', 'eu-central-1', False),
                                                ('198.51.100.240/28', 'GLOBAL', True)])})
    ours = [{'PublicIp': CLOUD.format(n), 'AllocationId': f'eipalloc-{n}', 'NetworkInterfaceOwnerId': '111122223333',
             'NetworkBorderGroup': 'eu-central-1'} for n in (10, 11)]
    family = {'id': 'Q1', 'name': 'Example Corp', 'at': '2026-01-18T00:00:00Z', 'companies': [
        _company('Q1', 'Example Corp', '', ('example.com', True)),
        _company('Q2', 'Example Shop', 'Q1', ('example-shop.test', True)),
        _company('Q3', 'Example Subsidiary', 'Q1', ('example-subsidiary.test', True)),
        _company('Q4', 'Example Sold', 'Q1', ('example-sold.test', True)),
        _company('Q5', 'Example Partner Office', 'Q1', ('portal-group.test', False))]}
    ruleset = rules.compile(rules.common())
    return view.Workspace(
        tenant='synthetic', target='corpus', demo=False, kind='owned', description='', now=NOW, runs=runs,
        scope=scope.parse('corpus', PERMISSION), ruleset=ruleset, intel=intel.EMPTY, ranges=known, others=[],
        register=register.fold('corpus', runs, [], [], NOW.date(), rules.versions(ruleset)),
        records={'family': family, 'cloud': cloud.add({}, json.dumps({'Addresses': ours}), NOW, known)[0]},
        stopped=False, tickets=None, analyst=None, unproven=[], picture=lambda run, file: None)


def report():
    """How the scoring of today does on the corpus."""
    return accuracy.report(workspace(), accuracy.read_labels(labels()))


if __name__ == '__main__':
    print(json.dumps(report(), indent=1))
