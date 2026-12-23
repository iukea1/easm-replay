"""Attacks on the only way out. Every server here is a stand-in on 127.0.0.1; nothing real is contacted.

The resolver answers with a public address, and the connector takes that address and connects to the stand-in. So
even the tests don't switch off a check: they only change where the wires go.
"""
import contextlib
import datetime as dt
import gzip
import ipaddress
import json
import os
import socket
import ssl
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from easm import outbound
from easm.recon import KitError

SPLUNK = "https://splunk.example.com:8088/services/collector/event"
PUBLIC = "93.184.216.34"
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"


def certificate(folder, *names):
    """The path of a self-signed certificate with its key."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "stand-in")])
    now = dt.datetime.now(dt.timezone.utc)
    made = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False)
            .add_extension(x509.BasicConstraints(True, None), True).sign(key, hashes.SHA256()))
    path = Path(folder) / f"{len(os.listdir(folder))}.pem"
    path.write_bytes(made.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return path


class Server:
    """Answers each connection with `act(connection, head of the request)`. Without TLS if `context` is None."""

    def __init__(self, act, context):
        self.act, self.context, self.requests, self.names, self.connections = act, context, [], [], 0
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.closing = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while True:
            try:
                raw, _ = self.listener.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._serve, args=(raw,), daemon=True).start()

    def _serve(self, raw):
        with contextlib.suppress(OSError, ValueError), raw:
            if not self.context:
                return self.act(raw, b"")
            with self.context.wrap_socket(raw, server_side=True) as line:
                data = b""
                while b"\r\n\r\n" not in data:
                    data += line.recv(65536)
                head, _, body = data.partition(b"\r\n\r\n")
                length = next((int(row.split(b":")[1]) for row in head.lower().splitlines()
                               if row.startswith(b"content-length:")), 0)
                while len(body) < length:
                    body += line.recv(65536)
                self.requests.append((head.decode(), body))
                self.act(line, head)

    def close(self):
        self.closing.set()
        # On Linux, closing alone lets a waiting accept() take one more connection.
        with contextlib.suppress(OSError):  # macOS: not connected
            self.listener.shutdown(socket.SHUT_RDWR)
        self.listener.close()
        self.thread.join(5)


class OutboundTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.pem = certificate(folder.name, "splunk.example.com", "hooks.slack.com")
        cls.other = certificate(folder.name, "other.example.com")

    def server(self, act, pem=None, tls=True):
        context = None
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(pem or self.pem)
            context.sni_callback = lambda line, name, _: made.names.append(name)
        made = Server(act, context)
        self.addCleanup(made.close)
        return made

    def client(self, server, addresses=(PUBLIC,), trust=None):
        self.asked, self.dialled = [], []

        def resolve(host, seconds):
            self.asked.append(host)
            return addresses

        def connect(address, port, seconds):
            self.dialled.append((address, port))
            return socket.create_connection(("127.0.0.1", server.port), seconds)

        return outbound.Client(resolve, connect, ssl.create_default_context(cafile=trust or self.pem))

    def answers(self, data):
        return self.server(lambda line, head: line.sendall(data))

    def fails(self, server, seconds=5, url=SPLUNK, **options):
        with self.assertRaises(outbound.Failed) as e:
            self.client(server, **options).request("splunk", "POST", url, {"Authorization": "s3cret"}, b"s3cret",
                                                   seconds)
        for text in ("s3cret", "example.com", PUBLIC, "127.0.0.1"):
            self.assertNotIn(text, str(e.exception) + repr(e.exception))
        self.assertIsNone(e.exception.__context__)  # what a logger could print along with it
        return e.exception

    # What is let through

    def test_a_request_goes_to_the_checked_address_with_the_right_name(self):
        server = self.answers(OK)
        with mock.patch.dict(os.environ, {"https_proxy": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9"}):
            status, body = self.client(server).request("splunk", "POST", SPLUNK, {"Authorization": "Splunk x"},
                                                       b"hello")
        self.assertEqual((status, body), (200, b"{}"))
        self.assertEqual((self.asked, self.dialled), (["splunk.example.com"], [(PUBLIC, 8088)]))
        [(head, sent)] = server.requests
        self.assertEqual(head.splitlines()[0], "POST /services/collector/event HTTP/1.1")
        self.assertIn("Host: splunk.example.com:8088", head)
        self.assertEqual(head.lower().count("accept-encoding"), 1)
        self.assertIn("Accept-Encoding: identity", head)
        self.assertEqual((sent, server.names), (b"hello", ["splunk.example.com"]))

    def test_a_chunked_answer_is_read(self):
        server = self.answers(b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n")
        self.assertEqual(self.client(server).request("splunk", "POST", SPLUNK), (201, b"{}"))

    # Addresses

    def test_only_strict_addresses_of_the_right_service_pass(self):
        good = {
            "slack": ["https://hooks.slack.com/services/T0/B0/x"],
            "jira": ["https://corp.atlassian.net", "https://CORP.Atlassian.NET:443/rest"],
            "servicenow": ["https://corp.service-now.com/api"], "github": ["https://api.github.com/repos/a/b"],
            "splunk": [SPLUNK, "https://a.example.com:9200/x", "https://a.example.com:9243/x?y=1"],
            "elastic": ["https://es.example.com/x/_doc", "https://es.xn--p1ai/x"],
        }
        for kind, urls in good.items():
            for url in urls:
                with self.subTest(url):
                    outbound.check(kind, url)
        self.assertEqual(outbound.check("jira", "https://CORP.atlassian.net").host, "corp.atlassian.net")
        bad = {
            "slack": ["https://hooks.slack.com.evil.test/services/x", "https://slack.com/services",
                      "https://xhooks.slack.com/",
                      "https://hooks-slack.com/", "https://hooks.slack.com:8443/", "https://hooksXslack.com/"],
            "jira": ["https://atlassian.net", "https://.atlassian.net", "https://a.b.atlassian.net",
                     "https://evilatlassian.net",
                     "https://corp.atlassian.net.evil.test", "https://corp.atlassian.net:8088"],
            "servicenow": ["https://service-now.com", "https://corp.service-now.com.evil.test"],
            "github": ["https://github.com/a", "https://api.github.com.evil.test", "https://api.github.com:9200"],
            "splunk": [
                "http://a.example.com/", "HTTP://a.example.com", "ftp://a.example.com", "//a.example.com",
                "a.example.com", "", None, 7,
                "https://127.0.0.1/", "https://2130706433/", "https://0x7f000001/", "https://0x7f.0.0.1/",
                "https://0177.0.0.1/",
                "https://127.1/", "https://[::1]/", "https://[::ffff:127.0.0.1]/", "https://[::ffff:7f00:1]:8088/",
                "https://localhost/", "https://localhost./", "https://a.example.com./", "https://a..example.com/",
                "https://.example.com/",
                "https://-a.example.com/", "https://a-.example.com/", "https://a_b.example.com/",
                f"https://{'a' * 64}.example.com/",
                "https://user@a.example.com/", "https://user:pass@a.example.com/", "https://a.example.com@127.0.0.1/",
                "https://a.example.com#@127.0.0.1/", "https://a.example.com\\@127.0.0.1/", "https://a.example.com/#x",
                "https://a\u3002example\uff0ecom/", "https://\uff11\uff12\uff17.0.0.1/", "https://ex\u0430mple.com/",
                "https://a%2eexample.com/",
                "https://a.example.com:22/", "https://a.example.com:0/", "https://a.example.com:80/",
                "https://a.example.com:65979/",
                "https://a.example.com:/", "https://a.example.com:\u0664\u0664\u0663/",
                "https://a.example.com:8088:443/",
                " https://a.example.com/", "https://a.example.com/ ", "https://a.example.com/\n",
                "https://a.example.com/a b",
                "https://a.example.com/\r\nHost: b", "https://a.exa\tmple.com/", "https://a.example.com/\0",
                "https://a.example.com/\u00e9",
                "https://a.example.com/" + "a" * 2000,
            ],
        }
        for kind, urls in bad.items():
            for url in urls:
                with self.subTest(url):
                    with self.assertRaises(KitError) as e:
                        outbound.check(kind, url)
                    self.assertRegex(str(e.exception), "must (look like|be) ")
        with self.assertRaises(KitError) as e:
            outbound.check("splunk", "https://u:s3cret@evil.test/")
        self.assertNotIn("s3cret", str(e.exception))

    def test_only_addresses_on_the_internet_are_public(self):
        for address in ("93.184.216.34", "1.1.1.1", "2606:4700:4700::1111"):
            self.assertTrue(outbound.public(address), address)
        for address in (
            "127.0.0.1", "127.8.8.8", "0.0.0.0", "10.0.0.1", "172.16.0.1", "172.17.0.1", "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1", "100.100.100.200", "192.0.0.192", "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1",
            "224.0.0.1", "239.1.1.1", "240.0.0.1", "255.255.255.255", "168.63.129.16", "192.88.99.1",
            "::", "::1", "::127.0.0.1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:93.184.216.34",
            "::ffff:0:127.0.0.1",
            "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::1", "2002:7f00:1::", "2002:a9fe:a9fe::1",
            "2001:0:4136:e378::1",
            "2001:db8::1", "100::1", "fc00::1", "fd00:ec2::254", "fe80::1", "fe80::1%en0", "fec0::1", "ff02::1",
            "3fff::1",
            "", "example.com", "2130706433", "0x7f000001", "127.1",
        ):  # fmt: skip
            self.assertFalse(outbound.public(address), address)

    def test_older_pythons_that_call_special_addresses_global_change_nothing(self):
        with mock.patch.multiple(ipaddress.IPv4Address, is_global=True, is_reserved=False), \
                mock.patch.multiple(ipaddress.IPv6Address, is_global=True, is_reserved=False):
            for address in ("192.0.0.192", "168.63.129.16", "::ffff:127.0.0.1", "64:ff9b::a9fe:a9fe", "3fff::1",
                            "2001:db8::1", "2002:7f00:1::", "fd00:ec2::254", "fe80::1"):
                self.assertFalse(outbound.public(address), address)

    def test_a_name_that_leads_inside_is_never_dialled(self):
        server = self.answers(OK)
        for addresses in (["127.0.0.1"], ["169.254.169.254"], ["::ffff:10.0.0.1"], ["64:ff9b::a00:1"], [], [None],
                          [PUBLIC, "10.0.0.1"], ["10.0.0.1", PUBLIC]):
            with self.subTest(addresses):
                self.assertEqual(str(self.fails(server, addresses=addresses)), "can't connect")
                self.assertEqual(self.dialled, [])

    def test_a_name_that_changes_after_the_check_has_no_effect(self):
        server, answers = self.answers(OK), [[PUBLIC], ["127.0.0.1"]]
        dialled = []

        def connect(address, port, seconds):
            dialled.append(address)
            return socket.create_connection(("127.0.0.1", server.port), seconds)

        client = outbound.Client(lambda *_: answers.pop(0), connect, ssl.create_default_context(cafile=self.pem))
        with mock.patch.object(socket, "getaddrinfo", side_effect=self.numbers_only(socket.getaddrinfo)):
            client.request("splunk", "POST", SPLUNK)
            self.assertEqual((dialled, len(answers)), ([PUBLIC], 1))  # resolved once, and dialled what was checked
            with self.assertRaises(outbound.Failed):
                client.request("splunk", "POST", SPLUNK)  # the next request is checked again
        self.assertEqual(dialled, [PUBLIC])

    def numbers_only(self, real):
        def look_up(host, *rest, **more):
            self.assertEqual(host, "127.0.0.1", "a name was resolved a second time")
            return real(host, *rest, **more)
        return look_up

    def test_the_next_address_is_tried(self):
        server, tried = self.answers(OK), []

        def connect(address, port, seconds):
            tried.append(address)
            if len(tried) == 1:
                raise ConnectionRefusedError
            return socket.create_connection(("127.0.0.1", server.port), seconds)

        client = outbound.Client(lambda *_: [PUBLIC, "1.1.1.1"], connect, ssl.create_default_context(cafile=self.pem))
        self.assertEqual(client.request("splunk", "POST", SPLUNK)[0], 200)
        self.assertEqual(tried, [PUBLIC, "1.1.1.1"])

    def test_the_real_resolver_asks_for_the_whole_name_and_fails_quietly(self):
        import dns.resolver
        asked = []

        def resolve(_, name, kind, **options):
            asked.append((name, kind, options["search"]))
            if kind == "A":
                raise dns.resolver.NoAnswer
            return [mock.Mock(address="2606:4700:4700::1111")]

        with mock.patch.object(dns.resolver.Resolver, "resolve", resolve):
            self.assertEqual(outbound._resolve("a.example.com", 5), ["2606:4700:4700::1111"])
        self.assertEqual(asked, [("a.example.com.", "A", False), ("a.example.com.", "AAAA", False)])
        with mock.patch.object(dns.resolver.Resolver, "resolve", side_effect=dns.resolver.NXDOMAIN), \
                self.assertRaisesRegex(outbound.Failed, "^can't connect$"):
            outbound.Client(connect=lambda *_: self.fail("dialled")).request("splunk", "POST", SPLUNK)

    # Before anything is sent, all failures look the same

    def test_connection_failures_all_say_the_same(self):
        refused = self.server(None)
        refused.close()
        cases = {
            "refused": (refused, {}),
            "wrong name": (self.server(None, self.other), {"trust": self.other}),
            "unknown issuer": (self.server(None, self.other), {}),
            "no TLS": (self.server(lambda line, _: line.sendall(b"SSH-2.0-OpenSSH_9.0\r\n"), tls=False), {}),
            "hangs up": (self.server(lambda line, _: None, tls=False), {}),
            "private": (self.answers(OK), {"addresses": ["10.0.0.1"]}),
            "silent": (self.server(lambda line, _: silent.closing.wait(5), tls=False), {"seconds": 0.3}),
        }
        silent = cases["silent"][0]
        for name, (server, options) in cases.items():
            with self.subTest(name):
                failed = self.fails(server, **options)
                self.assertEqual((str(failed), failed.sent, server.requests), ("can't connect", False, []))

    # Hostile answers

    def test_redirects_are_not_followed(self):
        for status in (301, 302, 303, 307, 308):
            server = self.answers(f"HTTP/1.1 {status} X\r\nLocation: https://splunk.example.com:8088/s3cret\r\n"
                                  "Content-Length: 0\r\n\r\n".encode())
            failed = self.fails(server)
            self.assertEqual((str(failed), failed.status, server.connections), (f"HTTP {status}", status, 1))

    def test_an_error_page_is_not_repeated(self):
        failed = self.fails(self.answers(b"HTTP/1.1 401 s3cret\r\nContent-Length: 6\r\n\r\ns3cret"))
        self.assertEqual((str(failed), failed.status, failed.sent), ("HTTP 401", 401, True))

    def test_an_endless_body_ends(self):
        def pour(start, piece):
            def act(line, head):
                line.sendall(start)
                while not server.closing.is_set():
                    line.sendall(piece)
            return act

        chunk = b"10000\r\n" + b"x" * 65536 + b"\r\n"
        with mock.patch.object(outbound, "LIMIT", 300_000):
            for start, piece in ((b"HTTP/1.1 200 OK\r\n\r\n", b"x" * 65536),
                                 (b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n", b"x" * 65536),
                                 (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", chunk)):
                server = self.server(pour(start, piece))
                self.assertEqual(str(self.fails(server)), "the answer is too long")

    def test_endless_headers_end(self):
        def act(line, head):
            line.sendall(b"HTTP/1.1 200 OK\r\n")
            while not server.closing.is_set():
                line.sendall(b"X: y\r\n" * 100)

        server = self.server(act)
        self.assertEqual(str(self.fails(server)), "the answer was cut off")

    def test_a_compressed_body_is_never_unpacked(self):
        bomb = gzip.compress(b"0" * 50_000_000)
        head = f"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {len(bomb)}\r\n\r\n".encode()
        self.assertEqual(str(self.fails(self.answers(head + bomb))), "the answer can't be read")

    def test_a_slow_server_has_only_so_much_time_in_all(self):
        def drip(start, piece=b"x"):
            def act(line, head):
                line.sendall(start)
                while not server.closing.wait(0.05):  # always faster than any timeout for one read
                    line.sendall(piece)
            return act

        for start, piece in ((b"", b"H"), (b"HTTP/1.1 200 OK\r\nX: ", b"x"), (b"HTTP/1.1 200 OK\r\n\r\n", b"x"),
                             (b"", b"HTTP/1.1 100 Continue\r\n\r\n"),
                             (b"HTTP/1.1 200 OK\r\nContent-Length: 9999\r\n\r\n", b"x")):
            with self.subTest(start):
                server, began = self.server(drip(start, piece)), time.monotonic()
                failed = self.fails(server, seconds=0.6)
                self.assertLess(time.monotonic() - began, 2)
                self.assertEqual((str(failed), failed.sent), ("no answer in time", True))

    def test_a_slow_handshake_has_only_so_much_time_in_all(self):
        def act(line, _):
            line.sendall(b"\x16\x03\x03\x40\x00")  # a record of 16 KiB, byte by byte
            while not server.closing.wait(0.05):
                line.sendall(b"\x02")

        server, began = self.server(act, tls=False), time.monotonic()
        self.assertEqual(str(self.fails(server, seconds=0.6)), "can't connect")
        self.assertLess(time.monotonic() - began, 2)

    def test_cut_and_broken_answers_fail(self):
        for data in (b"", b"garbage\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{}",
                     b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n50\r\n{}",
                     b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n{}"):
            with self.subTest(data):
                failed = self.fails(self.answers(data))
                self.assertTrue(failed.sent)
                self.assertIn(str(failed), ("the answer was cut off", "the answer can't be read"))

    # What we send

    def test_nothing_can_be_added_to_the_headers(self):
        server = self.answers(OK)
        for value in ("s3cret\r\nX-Evil: 1", "s3cret\n", "s3cret\r", "s3cret\0", "s3cr\u00e9t", "s3cret\u2028"):
            with self.assertRaises(outbound.Failed) as e:
                self.client(server).request("splunk", "POST", SPLUNK, {"Authorization": value})
            self.assertEqual(str(e.exception), "the login has a character that can't be sent")
        with self.assertRaises(outbound.Failed):
            self.client(server).request("splunk", "POST", SPLUNK, {"X\r\nY": "1"})
        self.assertEqual(server.connections, 0)

    def test_the_address_is_checked_again_when_it_is_used(self):
        server = self.answers(OK)
        for url in ("https://127.0.0.1/", "https://splunk.example.com:22/", "http://splunk.example.com/"):
            with self.assertRaises(KitError):
                self.client(server).request("splunk", "POST", url)
            self.assertEqual((self.asked, self.dialled), ([], []))

    def test_the_ready_made_way_out_has_nothing_replaced(self):
        client = outbound.request.__self__
        self.assertIs(client._resolve, outbound._resolve)
        self.assertIs(client._connect, outbound._connect)
        self.assertTrue(client._context.check_hostname)
        self.assertEqual(client._context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(json.dumps(sorted(outbound.HOSTS)), json.dumps(
            ["elastic", "github", "jira", "servicenow", "slack", "splunk"]))


if __name__ == "__main__":
    unittest.main()
