"""The only way out to the services a customer connects: Slack, Splunk, Elastic, Jira, ServiceNow and GitHub.

A customer types these addresses, so they are hostile until checked. An address must be https with a name that
its kind of service may have. The name is resolved once, every address it has must be public, and the connection
goes to exactly the address that was checked, with the certificate checked against the name. Redirects are not
followed, answers are not unpacked, and time and size are limited as a whole and not per packet.

Everything that goes wrong before a request is sent gives the same error, so that nobody can use it to look
around in the operator's network. No error contains an address, a header or a body.
"""
import http.client
import ipaddress
import re
import socket
import ssl
import threading
import time
from contextlib import suppress
from dataclasses import dataclass
from functools import cached_property

from .recon import KitError, model

SECONDS = 30  # for one request, from the first question to DNS to the last byte
CONNECT_SECONDS = 10
DNS_SECONDS = 5
LIMIT = 5_000_000  # bytes of one answer
ADDRESSES = 3  # how many of a server's addresses are tried

LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
# The last part of a name has a letter first, so 127.1, 2130706433 and 0x7f.0.0.1 are no names.
NAME = rf'(?:{LABEL}\.)+[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])?'
# kind: (which hosts, which ports, an example for the person who typed something else)
HOSTS = {
    'slack': (r'hooks\.slack\.com', (443,), 'https://hooks.slack.com/services/...'),
    'jira': (rf'{LABEL}\.atlassian\.net', (443,), 'https://mycorp.atlassian.net'),
    'servicenow': (rf'{LABEL}\.service-now\.com', (443,), 'https://mycorp.service-now.com'),
    'github': (r'api\.github\.com', (443,), 'https://api.github.com'),
    'splunk': (NAME, (443, 8088, 9200, 9243), 'https://splunk.mycorp.com:8088/services/collector/event'),
    'elastic': (NAME, (443, 8088, 9200, 9243), 'https://elastic.mycorp.com:9200/issues/_doc'),
}
# One strict form instead of a tolerant parser: no user@, no backslash, no fragment, no blanks, only ASCII.
URL = re.compile(r"https://([a-z0-9.-]{1,253})(?::([0-9]{1,5}))?(/[a-z0-9/_.~%=&,:;+*!$()'-]*)?"
                 r"(\?[a-z0-9/_.~%=&,:;+*!$()'?-]*)?", re.I | re.A)
HEADER = re.compile(r'[\x20-\x7e]*')
# Python calls these global. They reach a cloud provider's own services, or stand for an address inside them.
NOT_PUBLIC = [ipaddress.ip_network(n) for n in (
    '168.63.129.16/32',  # Azure's own services, seen from inside a virtual machine
    '192.88.99.0/24', '2002::/16',  # 6to4
    '2001::/23',  # Teredo and other special uses
    '192.0.0.0/24', '2001:db8::/32', '3fff::/20',  # older versions of Python call some of these global
)]
UNICAST = ipaddress.ip_network('2000::/3')  # no IPv4-mapped, NAT64, local or multicast address is in here


class Failed(KitError):
    """A request that did not work. `status` is the HTTP status, if there was one. `sent`: it may have arrived."""

    def __init__(self, message, status=None, sent=False):
        super().__init__(message)
        self.status, self.sent = status, sent


@dataclass(frozen=True)
class Place:
    host: str
    port: int
    path: str

    @property
    def server(self):
        return f'https://{self.host}' + (f':{self.port}' if self.port != 443 else '')

    @property
    def url(self):
        return self.server + self.path


def flat(text):
    """Text on one line, without control characters."""
    return ' '.join(''.join(c if c.isprintable() else ' ' for c in str(text or '')).split())


def plain(text):
    """Text from a scan as it may leave: on one line, and masked last. `mask` finds a label that a control character
    splits only when that has become a space, so masking first would let the secret through."""
    return model.mask(flat(text))


def check(kind, url):
    """The Place of an address this kind of service may have. Otherwise KitError, which doesn't repeat the address."""
    hosts, ports, example = HOSTS[kind]
    match = URL.fullmatch(url) if isinstance(url, str) and len(url) <= 2000 else None
    if match:
        place = Place(match[1].lower(), int(match[2] or 443), (match[3] or '/') + (match[4] or ''))
        if re.fullmatch(hosts, place.host):
            if place.port in ports:
                return place
            raise KitError(f"the port must be {' or '.join(map(str, ports))}")
    raise KitError(f'the address must look like {example}')


def public(address):
    """Whether an IP address, as text, is on the internet and nowhere else."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if not ip.is_global or ip.is_multicast or ip.is_reserved or (ip.version == 6 and ip not in UNICAST):
        return False
    return not any(ip.version == net.version and ip in net for net in NOT_PUBLIC)


def _resolve(host, seconds):
    """All IPv4 addresses of a name, or all IPv6 ones if it has none."""
    import dns.exception
    import dns.resolver
    resolver, end = dns.resolver.Resolver(), time.monotonic() + seconds
    for kind in ('A', 'AAAA'):
        with suppress(dns.resolver.NoAnswer):
            # The dot at the end: the server's own search domains must not complete the name.
            found = resolver.resolve(host + '.', kind, lifetime=max(0.1, end - time.monotonic()), search=False)
            return [row.address for row in found]
    return []


def _connect(address, port, seconds):
    return socket.create_connection((address, port), seconds)


class _Watch:
    """Cuts a connection when its time is up. A timeout alone starts again with every byte of a slow server."""

    def __init__(self, line, seconds):
        self.line, self.over = line, False
        self.timer = threading.Timer(max(0, seconds), self._cut)
        self.timer.daemon = True

    def _cut(self):
        self.over = True
        with suppress(OSError):
            # SSLSocket's own shutdown would drop the encryption while the other thread may still be writing.
            socket.socket.shutdown(self.line, socket.SHUT_RDWR)

    def __enter__(self):
        self.timer.start()
        return self

    def __exit__(self, *_):
        self.timer.cancel()


class Client:
    """`resolve`, `connect` and `context` are for tests. No setting or environment variable leads to them."""

    def __init__(self, resolve=_resolve, connect=_connect, context=None):
        self._resolve, self._connect = resolve, connect
        if context:
            self._context = context

    @cached_property
    def _context(self):
        return ssl.create_default_context()

    def request(self, kind, method, url, headers=None, body=None, seconds=SECONDS):
        """(status, body) of an answer with a status from 200 to 299. Everything else is Failed."""
        place = check(kind, url)
        headers = {'User-Agent': 'easm-replay', **(headers or {}), 'Accept-Encoding': 'identity', 'Connection': 'close'}
        if not all(HEADER.fullmatch(text) for row in headers.items() for text in row):
            raise Failed("the login has a character that can't be sent")
        end = time.monotonic() + seconds
        line = self._line(place, end)
        if not line:
            raise Failed("can't connect")
        try:
            result = self._exchange(line, place, method, headers, body, end)
        finally:
            line.close()
        # Raised here and not while another error is handled, whose text could hold an address or a login.
        if isinstance(result, Failed):
            raise result
        return result

    def _line(self, place, end):
        """An encrypted connection to a checked address of the server, or None."""
        try:
            addresses = list(self._resolve(place.host, min(DNS_SECONDS, end - time.monotonic())))
        except Exception:  # whatever a resolver raises: the name leads nowhere
            return None
        if not addresses or not all(map(public, addresses)):
            return None
        for address in addresses[:ADDRESSES]:
            left = min(CONNECT_SECONDS, end - time.monotonic())
            if left <= 0:
                break
            raw = line = None
            try:
                raw = self._connect(address, place.port, left)
                line = self._context.wrap_socket(raw, server_hostname=place.host, do_handshake_on_connect=False)
                line.settimeout(left)
                with _Watch(line, left) as watch:
                    line.do_handshake()
                if not watch.over:
                    return line
            except (OSError, ValueError):
                pass
            for open_line in filter(None, (line, raw)):
                open_line.close()
        return None

    def _exchange(self, line, place, method, headers, body, end):
        """(status, body) or a Failed, which is returned and not raised."""
        # HTTPSConnection with a socket of ours never resolves, connects or uses a proxy itself.
        connection = http.client.HTTPSConnection(place.host, place.port, context=self._context)
        connection.sock, connection.auto_open = line, 0
        line.settimeout(max(0.1, end - time.monotonic()))
        problem = data = reply = None
        with _Watch(line, end - time.monotonic()) as watch:
            try:
                connection.request(method, place.path, body, headers)
                reply = connection.getresponse()
                if not 200 <= reply.status < 300:
                    return Failed(f'HTTP {reply.status}', reply.status, sent=True)
                data = reply.read(LIMIT + 1)
                if len(data) > LIMIT:
                    problem = 'the answer is too long'
                elif reply.length or reply.getheader('Content-Encoding', 'identity').lower() != 'identity':
                    problem = "the answer can't be read"
            except TimeoutError:
                problem = 'no answer in time'
            except (OSError, ValueError, http.client.HTTPException):
                problem = 'the answer was cut off'
            finally:
                if reply:
                    reply.close()
                connection.close()
        if watch.over:
            problem = 'no answer in time'
        return Failed(problem, sent=True) if problem else (reply.status, data)


request = Client().request
