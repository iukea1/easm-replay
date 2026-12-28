"""What a scan could not see, read from BBOT's own log lines.

A source that broke looks exactly like a source that found nothing, so without this an
outage would read as good news. For the same reason a scan without a log proves nothing.
"""
import re

from . import model

CONSOLE = 'console.log'  # BBOT's terminal messages, saved by the scanner: scan.log starts too late for setup errors
ANSI = re.compile(r'\x1b\[[0-9;]*m')
# "[ERRR] crt: Setting error state" on the terminal, and in the log files
# "2027-01-01 00:00:00,000 [ERROR] bbot.modules.crt base.py:1165 Setting error state"
LINE = re.compile(r'\[[A-Z]{4}\] (?:([a-z0-9_.]+): )?(.*)|\S+ \S+ \[[A-Z]+\] (\S+) \S+:\d+ (.*)')
SETUP = re.compile(r'Setup (hard|soft)-failed for ([a-z0-9_]+): (.*)')
BROKEN = re.compile(r'Setting error state(?:: (.*))?|Critical failure in module [a-z0-9_]+: (.*)')
# One question to a source went unanswered and the module went on. Not while it still tries again.
UNANSWERED = re.compile(
    r'Query ".*" failed \(no response\)|Error (?:retrieving|parsing) results for .*'
    r'|Error connecting to \S+ for query "[^"]*": .*|Github is rate-limiting us .*'
)
REFUSED = 'Error with API'  # how a soft failure starts when the source was asked, and no key is missing
ABSENT = re.compile(r'Failed to (?:install dependencies for|load) [\d,]+ (?:[a-z]+ )?modules: ([a-z0-9_,]+)')
ERROR = re.compile(r'Error in ([A-Za-z0-9_]+)\.[a-z_]+\(.*')
# A handler that ran too long, a tool that did not start, and nuclei giving up.
GAVE_UP = re.compile(
    r'.*(?:Cancelling event handler task|Error (?:running|executing) command|missing executable|FTL).*'
)

BLIND = {
    'Subdomains from certificate logs may be missing': 'crt crt_db certspotter myssl',
    'Subdomains from public sources may be missing': (
        'anubisdb bevigil bufferoverrun builtwith c99 censys_dns chaos dnsdumpster fullhunt hackertarget leakix otilabs'
        ' otx rapiddns securitytrails shodan_dns subdomaincenter subdomainradar subfinder trickest urlscan virustotal wayback'
    ),
    'Subdomains found by guessing may be missing': 'dnsbrute dnsbrute_mutations dnscommonsrv',
    'Websites may be missing': 'http httpx',
    'Open ports may be missing': 'portscan shodan_idb fingerprintx naabu',
    'Known vulnerabilities may be missing': 'nuclei',
    'Screenshots may be missing': 'gowitness',
    'Subdomain takeover risks may be missing': 'baddns baddns_direct baddns_zone',
    'Leaked secrets may be missing': 'badsecrets git trufflehog',
    'Public code may be missing': 'github_codesearch github_org postman postman_download gitlab_com gitlab_onprem',
    'Open cloud storage may be missing': (
        'bucket_amazon bucket_digitalocean bucket_firebase bucket_google bucket_hetzner bucket_microsoft'
    ),
    'Outdated JavaScript may be missing': 'retirejs',
    'Mail security problems may be missing': 'email',
    'Lookalike domains may be missing': 'lookalike',
    'Certificate problems may be missing': 'certificate',
    'Aliases of names may be missing': 'dnsx',
    'Networks of addresses may be missing': 'cdncheck',
    'Old TLS versions may be missing': 'tlsx',
    'Pages of websites may be missing': 'katana',
}
PHRASES = {module: phrase for phrase, modules in BLIND.items() for module in modules.split()}
ALL = '*'  # stands for every module, when nobody can say which ones worked
NO_LOG = 'The scan left no log, so nothing shows that it worked'


def _messages(logs):
    """(module or "", message) for each log line. error.log is a subset of scan.log, but may be all there is."""
    for name in sorted(logs):
        if _kind(name) not in ('console', 'scan', 'error'):
            continue
        for line in re.split(r'\r\n?|\n', logs[name]):  # as Python reads a text file; not at \u2028
            match = LINE.fullmatch(ANSI.sub('', line).rstrip())
            if match:
                logger = match[1] or match[3] or ''
                module = logger.split('.')[-1] if match[1] or logger.startswith('bbot.modules.') else ''
                yield module, match[2] or match[4] or ''


def _kind(name):
    """"scan" for "scan.log" and for the rotated "scan.log.2027-01-01.gz"."""
    return name.split('.log')[0] if '.log' in name else ''


def _short(reason):
    return model.clean(str(reason or ''))[:200]


def report(logs, failures, exit_error='', modules=()):
    """{ok, failed: {module: reason}, skipped: {module: reason}, blind: [phrases]}

    logs: {file name: text}. failures: `failed` of kit.json. exit_error: why BBOT did not end well.
    Without a log, or after such an error, every module counts as failed: under its own name if `modules` says
    what ran, and always under ALL. Ask `broke` instead of looking into `failed`.
    """
    failed, skipped = {}, {}
    for module, text in _messages(logs):
        if match := SETUP.fullmatch(text):
            left_out = match[1] == 'soft' and not match[3].startswith(REFUSED)
            (skipped if left_out else failed).setdefault(match[2], _short(match[3]))
        elif (match := BROKEN.fullmatch(text)) and module:
            failed.setdefault(module, _short(match[1] or match[2] or 'stopped after an error'))
        elif module and UNANSWERED.fullmatch(text):
            failed.setdefault(module, _short(text))
        elif match := ABSENT.match(text):
            failed.update({m: 'could not be loaded' for m in match[1].split(',') if m and m not in failed})
    failed.update({str(check): _short(reason) for check, reason in (failures or {}).items()})
    skipped = {m: reason for m, reason in skipped.items() if m not in failed}
    blind = [PHRASES.get(m, f'Results from {m} may be missing') for m in sorted(failed)]
    logged = any(_kind(name) in ('console', 'scan') and text.strip() for name, text in logs.items())
    if exit_error or not logged:
        why = _short(exit_error) or NO_LOG
        failed = {**dict.fromkeys([ALL, *modules], why), **failed}
        blind = ['Anything may be missing: the scan did not end well' if exit_error else NO_LOG, *blind]
    if any('key' in reason.lower() for reason in skipped.values()):
        blind.append('Sources that need an API key were not asked')
    return model.clean({'ok': not failed, 'failed': failed, 'skipped': skipped, 'blind': list(dict.fromkeys(blind))})


def broke(report, module):
    """Why this module's silence means nothing, or None if it worked."""
    failed = report['failed']
    return failed.get(module) or failed.get(ALL)


def errors(logs):
    """{module: first error} for modules that hit an error but kept going. Too common to call a scan
    unhealthy, but too much for a proof. The key is "" when BBOT does not say which module it was."""
    found = {}
    for module, text in _messages(logs):
        if match := ERROR.fullmatch(text):
            found.setdefault(match[1] if match[1].islower() else '', _short(text))
        elif GAVE_UP.fullmatch(text):
            found.setdefault(module, _short(text))
    return found
