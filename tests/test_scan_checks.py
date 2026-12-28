"""The extra checks, with made-up DNS answers and certificates. Nothing leaves this machine."""
import asyncio
import datetime as dt
import importlib.util
import socket
import ssl
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

if not importlib.util.find_spec("bbot"):
    raise unittest.SkipTest("needs BBOT: runs in the scanner image")

import blastdns
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from easm.recon.model import Snapshot
from easm.recon.scope import Scope
from easm.scan import checks

NOW = dt.datetime(2030, 1, 1, tzinfo=dt.timezone.utc)

KEY = ec.generate_private_key(ec.SECP256R1())

GOOD_MAIL = {
    ("example.com", "TXT"): ["v=spf1 include:_spf.mail.test ~all"],
    ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@example.com"],
    ("example.com", "MX"): ["10 mx.example.com."],
}


def make_scope(**changes):
    values = {"name": "x", "granted_by": "Jane", "expires": dt.date(2031, 1, 1), "targets": ["example.com"]}
    return Scope(**{**values, **changes})


def make_snapshot(hosts=(), ports=(), sites=()):
    snap = Snapshot("x.standard.20300101-000000", "x", "standard", "20300101-000000")
    # Without a word about it, a host has an address. The checks never look one up themselves.
    known = {h: ["192.0.2.1"] for h, _ in ports} | {h: ["192.0.2.1"] for _, h, _ in sites} | dict(hosts)
    snap.hosts = {h: {"host": h, "ips": ips, "tags": [], "path": [{"type": "SCAN"}]} for h, ips in known.items()}
    snap.ports = {f"{h}:{p}": {"host": h, "port": p, "path": []} for h, p in ports}
    snap.sites = {u: {"url": u, "host": h, "port": p} for u, h, p in sites}
    return snap


def dns(records, broken=()):
    """A resolver. A record type of a name in `broken` gets no answer; unknown names have no records."""
    ours = {("example.com", "NS"): ["ns1.example.com", "ns2.example.com"], ("example.com", "A"): ["192.0.2.1"]}
    known = {**ours, **records}

    async def lookup(name, kind):
        lookup.asked.append((name, kind))
        if (name, kind) in broken or broken == "all":
            raise checks.NoAnswer(name)
        return known.get((name, kind), [])

    lookup.asked = []
    return lookup


def run(records=(), broken=(), scope=None, snapshot=None, active=False, connect=None, **options):
    async def refuse(*_):
        raise AssertionError("no connection expected")

    return checks.run(
        scope or make_scope(), snapshot or make_snapshot(), active,
        lookup=dns(dict(records), broken), connect=connect or refuse, now=NOW, **options,
    )  # fmt: skip


def found(result, module):
    return {f["name"]: f["severity"] for f in result["findings"] if f["module"] == module}


def severities(records):
    return {f["id"]: f["severity"] for f in run(records)["findings"]}


def lookalike(name, **changes):
    return {**checks.finding(f"Lookalike domain {name}", module="lookalike", host="example.com"), **changes}


def certificate(names=("www.example.com",), start=-60, days=30, issuer="Test CA"):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf")])
    signer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)])
    builder = x509.CertificateBuilder().subject_name(subject).issuer_name(signer).public_key(KEY.public_key())
    builder = builder.serial_number(1)
    builder = builder.not_valid_before(NOW + dt.timedelta(days=start)).not_valid_after(NOW + dt.timedelta(days=days))
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
    return builder.sign(KEY, hashes.SHA256())


def judge(host="www.example.com", **options):
    der = certificate(**options).public_bytes(serialization.Encoding.DER)
    return [name for name, _, _ in checks.judge_certificate(der, host, NOW)]


class Checks(unittest.TestCase):
    def patch(self, patcher):
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_mail_records(self):
        for changes, expected in [
            ({}, {}),
            ({("example.com", "TXT"): ["other"]}, {checks.SPF: "LOW"}),  # DMARC still rejects forged mail
            ({("_dmarc.example.com", "TXT"): []}, {checks.DMARC: "MEDIUM"}),
            ({("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none"]}, {checks.DMARC: "MEDIUM"}),
            ({("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; pct=0"]}, {checks.DMARC: "MEDIUM"}),
            ({("_dmarc.example.com", "TXT"): ["v=DMARC1;p=reject"] * 2}, {checks.DMARC: "MEDIUM"}),
            ({("example.com", "TXT"): ["v=spf1 mx +all"]}, {checks.SPF: "HIGH"}),
            ({("example.com", "TXT"): ["v=spf1 mx all"]}, {checks.SPF: "HIGH"}),
            ({("example.com", "TXT"): ["v=spf1 mx ~all", "V=SPF1 a -all"]}, {"Multiple SPF records": "MEDIUM"}),
            ({("example.com", "TXT"): ["v=spf10 +all", "v=spf1 -all"]}, {}),
            (
                {("example.com", "TXT"): [], ("_dmarc.example.com", "TXT"): ["unrelated wildcard text"]},
                {checks.SPF: "MEDIUM", checks.DMARC: "MEDIUM"},
            ),
        ]:
            with self.subTest(changes=changes, expected=expected):
                result = run({**GOOD_MAIL, **changes})
                assert found(result, "email") == expected
                assert result["failed"] == {}

    def test_a_mail_problem_that_changes_stays_the_same_issue(self):
        states = [[], ["v=DMARC1; p=none"], ["v=DMARC1; p=none"] * 2]
        by_policy = [severities({**GOOD_MAIL, ("_dmarc.example.com", "TXT"): state}) for state in states]
        by_policy.append(severities({}))  # sends no mail
        assert len({tuple(ids) for ids in by_policy}) == 1
        missing, open_to_all = (severities({**GOOD_MAIL, ("example.com", "TXT"): t}) for t in ([], ["v=spf1 mx +all"]))
        assert list(missing) == list(open_to_all)
        assert (*missing.values(), *open_to_all.values()) == ("LOW", "HIGH")

    def test_domains_without_mail_get_at_most_one_finding(self):
        for txt, dmarc, mx, expected in [
            (["v=spf1 -all"], ["v=DMARC1; p=reject"], ["0 ."], {}),
            ([], ["v=DMARC1; p=reject"], [], {}),
            ([], [], [], {checks.DMARC: "LOW"}),
            (["v=spf1 -all"], [], ["0 ."], {checks.DMARC: "INFO"}),
            (["v=spf1 include:news.test ~all"], [], [], {checks.DMARC: "MEDIUM"}),  # sends, but does not receive
        ]:
            with self.subTest(txt=txt, dmarc=dmarc, mx=mx, expected=expected):
                records = {("example.com", "TXT"): txt, ("_dmarc.example.com", "TXT"): dmarc, ("example.com", "MX"): mx}
                assert found(run(records), "email") == expected

    def test_no_answer_is_a_failure_and_never_a_finding(self):
        for broken in [("example.com", "TXT"), ("_dmarc.example.com", "TXT"), ("example.com", "MX")]:
            with self.subTest(broken=broken):
                result = run({}, broken=[broken])
                assert found(result, "email") == {}
                assert result["failed"] == {"email": "no DNS answer for example.com"}

    def test_a_dead_resolver_fails_both_dns_checks(self):
        result = run(GOOD_MAIL, broken="all")
        assert result["findings"] == []
        assert set(result["failed"]) == {"email", "lookalike"}

    def test_only_registered_domains_in_scope_are_judged(self):
        targets = ["Example.co.uk", "app.example.com", "192.0.2.0/24", "example.org", "co.uk", "shop.test"]
        assert checks.domains(make_scope(targets=targets, blacklist=["example.org"])) == ["example.co.uk"]

    def test_a_domain_without_nameservers_is_not_judged(self):
        result = run({("example.com", "NS"): []})
        assert result["findings"] == []
        assert set(result["failed"]) == {"email", "lookalike"}

    def test_variants_are_bounded_stable_and_registrable(self):
        assert len(checks.variants("a-very-long-company-name-for-testing.com")) == checks.MAX_VARIANTS
        names = checks.variants("acme-widgets.co.uk")
        assert len(names) == len(set(names)) <= checks.MAX_VARIANTS
        assert names == checks.variants("acme-widgets.co.uk")
        assert "acme-widgets.co.uk" not in names
        assert {"acme-widgets.com", "acrne-widgets.co.uk", "acme-widgets-login.co.uk"} <= set(names)
        assert any(n.startswith("xn--") for n in names)
        assert all(n.isascii() and checks._split(n) for n in names)

    def test_short_names_get_no_typos(self):
        assert "bm.com" not in checks.variants("ibm.com")
        assert "lbm.com" in checks.variants("ibm.com")
        assert checks.variants("xn--bcher-kva.com")

    def test_registered_lookalikes_are_reported(self):
        records = {
            **GOOD_MAIL,
            ("examp1e.com", "NS"): ["ns1.other.test"],
            ("examp1e.com", "MX"): ["10 mx.other.test."],
            ("example.net", "NS"): ["ns1.other.test"],
            ("example.net", "MX"): ["0 ."],
        }
        result = run(records)
        expected = {"Lookalike domain examp1e.com": "MEDIUM", "Lookalike domain example.net": "LOW"}
        assert found(result, "lookalike") == expected
        assert {f["host"] for f in result["findings"]} == {"example.com"}  # never an asset of its own
        assert result["failed"] == {}

    def test_defensive_registrations_are_dropped(self):
        for own, other, reported in [
            ({}, {"NS": ["ns1.example.com", "ns2.example.com"]}, False),
            ({}, {"NS": ["ns1.other.test"], "A": ["192.0.2.1"]}, False),
            ({"NS": ["ns-1.awsdns-01.com", "ns-2.awsdns-02.net"]},
             {"NS": ["ns-1.awsdns-01.com", "ns-9.awsdns.net"]}, True),
            # These are the same for all customers:
            ({"NS": ["dns1.registrar-servers.com"]}, {"NS": ["dns1.registrar-servers.com"]}, True),
            ({"A": ["23.227.38.65"]}, {"NS": ["ns1.other.test"], "A": ["23.227.38.65"]}, True),
        ]:
            with self.subTest(own=own, other=other, reported=reported):
                records = {**GOOD_MAIL, **{("example.com", k): v for k, v in own.items()}}
                records |= {("example.net", k): v for k, v in other.items()}
                assert bool(found(run(records), "lookalike")) is reported

    def test_known_names_and_catch_all_registries_are_skipped(self):
        records = {**GOOD_MAIL, ("example.net", "NS"): ["ns1.o.test"], ("example.org", "NS"): ["ns1.o.test"]}
        scope = make_scope(targets=["example.com", "example.net"], blacklist=["example.org"])
        assert found(run(records, scope=scope), "lookalike") == {}

        async def everything(name, kind):
            return ["ns1.registry.test"] if kind == "NS" else []

        result = checks.run(make_scope(), make_snapshot(), False, lookup=everything, now=NOW)
        assert found(result, "lookalike") == {}

    def test_silence_about_a_known_lookalike_proves_nothing(self):
        broken = [("examp1e.com", "NS")]
        failed = run(GOOD_MAIL, broken, known=[lookalike("examp1e.com")])["failed"]
        assert failed == {"lookalike": "no clear DNS answer for examp1e.com"}
        assert run(GOOD_MAIL, broken, known=[lookalike("example.net")])["failed"] == {}
        assert run(GOOD_MAIL, broken, known=[lookalike("examp1e.com", status="fixed")])["failed"] == {}
        assert run(GOOD_MAIL, broken, known=[lookalike("examp1e.com", module="other")])["failed"] == {}
        assert run(GOOD_MAIL, known=[lookalike("examp1e.com")])["failed"] == {}  # a clear "not registered"

    def test_without_known_findings_every_silence_counts(self):
        assert "lookalike" in run(GOOD_MAIL, [("examp1e.com", "NS")])["failed"]

    def test_half_an_answer_is_silence_too(self):
        for kind in ["A", "MX"]:
            with self.subTest(kind=kind):
                records = {**GOOD_MAIL, ("examp1e.com", "NS"): ["ns1.other.test"]}
                result = run(records, [("examp1e.com", kind)], known=[lookalike("examp1e.com")])
                assert found(result, "lookalike") == {}
                assert "lookalike" in result["failed"]

    def test_known_lookalikes_are_looked_up_even_if_no_longer_a_variant(self):
        records = {**GOOD_MAIL, ("something-else.com", "NS"): ["ns1.other.test"]}
        result = run(records, known=[lookalike("something-else.com")])
        assert found(result, "lookalike") == {"Lookalike domain something-else.com": "LOW"}

    def test_a_catch_all_registry_hides_whether_a_known_lookalike_is_gone(self):
        async def everything(name, kind):
            return ["ns1.registry.test"] if kind == "NS" else []

        result = checks.run(
            make_scope(), make_snapshot(), False, known=[lookalike("example.net")], lookup=everything, now=NOW
        )
        assert "example.net" in result["failed"]["lookalike"]

    def test_silent_names_are_asked_twice(self):
        answers, asked = dns({**GOOD_MAIL, ("examp1e.com", "NS"): ["ns1.other.test"]}), []

        async def lookup(name, kind):
            asked.append((name, kind))
            if name == "examp1e.com" and asked.count((name, kind)) == 1:
                raise checks.NoAnswer(name)
            return await answers(name, kind)

        result = checks.run(make_scope(), make_snapshot(), False, lookup=lookup, now=NOW)
        assert found(result, "lookalike") == {"Lookalike domain examp1e.com": "LOW"}
        assert result["failed"] == {}

    def test_much_silence_fails_the_check_even_if_nothing_is_known(self):
        names = checks.variants("example.com")
        assert run(GOOD_MAIL, [(n, "NS") for n in names[:5]], known=[])["failed"] == {}
        assert "30 of" in run(GOOD_MAIL, [(n, "NS") for n in names[:30]], known=[])["failed"]["lookalike"]

    def test_certificate_problems(self):
        assert judge() == []
        assert judge(days=-1) == [checks.EXPIRY]
        assert judge(days=20, start=-70) == [checks.EXPIRY]
        assert judge(days=3, start=-3) == []  # a six-day certificate is meant to be replaced late
        assert judge(days=1, start=-5) == [checks.EXPIRY]
        assert judge(names=["*.example.com"]) == []
        assert judge(names=["*.example.com"], host="a.b.example.com") == ["Certificate name mismatch"]
        assert judge(names=[]) == ["Certificate name mismatch"]
        assert judge(names=["other.test"], host="192.0.2.1") == []
        everything = ["Self-signed certificate", checks.EXPIRY, "Certificate name mismatch"]
        assert judge(names=["other.test"], days=-1, issuer="leaf") == everything  # one must not hide another

    def test_a_certificate_tells_whose_it_is(self):
        made = certificate(names=["*.shop.example.co.uk", "www.example.com", "example.com"])
        der = made.public_bytes(serialization.Encoding.DER)
        assert checks.describe_certificate(der) == {"org": "", "domains": ["example.co.uk", "example.com"]}
        own = certificate(issuer="leaf").public_bytes(serialization.Encoding.DER)
        assert checks.describe_certificate(own) is None  # anyone can sign that
        assert checks.describe_certificate(b"nonsense") is None

    def test_the_facts_of_every_certificate_are_kept(self):
        """Also of the good ones: the dates of a certificate that nobody wrote down are gone for good."""
        async def connect(address, port, name):
            if name.startswith("junk"):
                return b"junk"
            good = name.startswith("www")
            return certificate(names=[name], issuer="Test CA" if good else "leaf", start=-30, days=60).public_bytes(
                serialization.Encoding.DER)

        snap = make_snapshot(ports=[("www.example.com", 443), ("own.example.com", 443), ("junk.example.com", 443)])
        result = run(GOOD_MAIL, snapshot=snap, active=True, connect=connect)
        own, www = result["tls"]
        assert www.pop("sha256") != own.pop("sha256")
        assert www == {
            "host": "www.example.com", "port": 443, "issuer": "Test CA", "subject": "leaf", "names": ["www.example.com"],
            "not_before": (NOW - dt.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "not_after": (NOW + dt.timedelta(days=60)).strftime("%Y-%m-%dT%H:%M:%SZ"), "self_signed": False}  # fmt: skip
        assert (own["host"], own["self_signed"]) == ("own.example.com", True)
        assert run(GOOD_MAIL)["tls"] == []

    def test_a_certificate_with_very_many_names(self):
        names = [f"n{i}.example.com" for i in range(300)]
        facts = checks.certificate_facts(certificate(names=names).public_bytes(serialization.Encoding.DER))
        assert len(facts["names"]) == 100 and facts["more_names"] == 200

    def test_only_open_tls_ports_in_scope_are_visited(self):
        snap = make_snapshot(
            hosts={"www.example.com": ["2001:db8::1", "192.0.2.1"], "old.example.com": ["203.0.113.9"]},
            ports=[("www.example.com", 443), ("www.example.com", 22), ("other.test", 443), ("no.example.com", 443),
                   ("old.example.com", 443)],
            sites=[("https://www.example.com:8443/", "www.example.com", 8443),
                   ("http://www.example.com/", "www.example.com", 80)],
        )  # fmt: skip
        scope = make_scope(blacklist=["no.example.com", "203.0.113.0/24"])
        assert checks.places(scope, snap) == {
            ("www.example.com", 443): "192.0.2.1", ("www.example.com", 8443): "192.0.2.1"}

    def test_certificate_findings_and_failures(self):
        snap = make_snapshot(ports=[("www.example.com", 443), ("down.example.com", 443)])
        visited = []

        async def connect(address, port, name):
            visited.append((address, port, name))
            if name.startswith("down"):
                raise checks.NoAnswer(name)
            return certificate(days=-1).public_bytes(serialization.Encoding.DER)

        result = run(GOOD_MAIL, snapshot=snap, active=True, connect=connect)
        (bad,) = result["findings"]
        assert (bad["name"], bad["place"], bad["severity"]) == (checks.EXPIRY, "www.example.com:443", "MEDIUM")
        assert bad["path"][-1]["module"] == "certificate"
        assert (result["failed"], result["silent"]) == ({}, ["down.example.com:443"])
        assert len(visited) == 2

    def test_a_service_without_a_readable_certificate_is_not_fine(self):
        for answer in [b"junk", checks.NoCertificate("x")]:
            with self.subTest(answer=answer):
                async def connect(*_):
                    if isinstance(answer, Exception):
                        raise answer
                    return answer

                snap = make_snapshot(ports=[("www.example.com", 443)])
                result = run(GOOD_MAIL, snapshot=snap, active=True, connect=connect)
                assert result["findings"] == []
                assert (result["failed"], result["silent"]) == ({}, ["www.example.com:443"])

    def test_much_silence_fails_the_certificate_check(self):
        """The network can fail for a moment. What was read before that stays."""
        def outcome(silent, refused, good, unknown=0):
            names = [f"{kind}{n}.example.com" for kind, count in (("silent", silent), ("refused", refused), ("good", good), ("unknown", unknown))
                     for n in range(count)]

            async def connect(address, port, name):
                if not name.startswith("good"):
                    raise (checks.NoAnswer if name.startswith("silent") else checks.NoCertificate)(name)
                return certificate(names=["*.example.com"]).public_bytes(serialization.Encoding.DER)

            snap = make_snapshot(hosts={n: [] for n in names if n.startswith("unknown")}, ports=[(n, 443) for n in names])
            result = run(GOOD_MAIL, snapshot=snap, active=True, connect=connect)
            assert (len(result["silent"]), len(result["tls"])) == (silent + refused + unknown, good)
            return result["failed"].get("certificate")

        assert outcome(16, 0, 8) == "16 of 24 places gave no answer"
        assert outcome(3, 0, 1) == "3 of 4 places gave no answer"
        assert outcome(2, 0, 2) is None  # half of them is not most
        assert outcome(3, 0, 0) is None  # too few to tell
        assert outcome(1, 5, 0) is None  # they answered, only without a certificate
        assert outcome(3, 0, 0, unknown=4) is None  # nobody asked those without an address

    def test_services_beyond_the_maximum_are_listed_as_silent(self):
        self.patch(mock.patch.object(checks, "MAX_PLACES", 1))

        async def connect(*_):
            return certificate(names=["*.example.com"]).public_bytes(serialization.Encoding.DER)

        snap = make_snapshot(ports=[("a.example.com", 443), ("b.example.com", 443)])
        result = run(GOOD_MAIL, snapshot=snap, active=True, connect=connect)
        assert (result["failed"], result["silent"]) == ({}, ["b.example.com:443"])

    def test_passive_scans_and_suppliers_open_no_connection(self):
        snap = make_snapshot(ports=[("www.example.com", 443)])
        assert run(GOOD_MAIL, snapshot=snap)["ran"] == ["email", "lookalike"]
        supplier = make_scope()
        supplier.kind = "supplier"
        assert run(GOOD_MAIL, snapshot=snap, active=True, scope=supplier)["ran"] == ["email"]

    def test_a_slow_or_broken_check_ends_and_is_reported(self):
        self.patch(mock.patch.object(checks, "CHECK_SECONDS", 0.05))

        async def crash(*_):
            raise RuntimeError("boom")

        async def hang(name, kind):
            await asyncio.sleep(60)

        snap = make_snapshot(ports=[("www.example.com", 443)])
        result = checks.run(make_scope(), snap, True, lookup=hang, connect=crash, now=NOW)
        assert result["findings"] == []
        assert result["failed"]["email"].startswith("stopped after")
        assert result["failed"]["certificate"] == "stopped by an error: RuntimeError"

    def test_nothing_starts_without_permission(self):
        snap = make_snapshot(ports=[("www.example.com", 443)])
        lookup = dns(GOOD_MAIL)
        result = checks.run(
            make_scope(), snap, True, may_continue=lambda: "the scan was stopped", lookup=lookup, connect=None, now=NOW
        )
        assert result["failed"] == dict.fromkeys(["email", "lookalike", "certificate"], "the scan was stopped")
        assert lookup.asked == [] and result["findings"] == []

    def test_a_stop_ends_open_connections_at_once(self):
        self.patch(mock.patch.object(checks, "TLS_AT_ONCE", 2))
        visited = []

        async def connect(address, port, name):
            visited.append(name)
            if len(visited) == 1:
                return certificate(days=-1).public_bytes(serialization.Encoding.DER)
            await asyncio.sleep(60)

        snap = make_snapshot(ports=[(f"w{i}.example.com", 443) for i in range(9)])
        start = time.monotonic()
        result = run(
            GOOD_MAIL, scope=make_scope(targets=[f"w{i}.example.com" for i in range(9)]), snapshot=snap,
            active=True, connect=connect, may_continue=lambda: "window closed" if len(visited) == 2 else None,
        )  # fmt: skip
        assert time.monotonic() - start < 5
        assert len(visited) == 2
        assert result["failed"] == {"certificate": "window closed"}  # the DNS checks had already finished
        assert checks.EXPIRY in found(result, "certificate")  # what was proven before the stop stays

    def test_a_stop_between_batches_of_lookups(self):
        asked = []

        async def lookup(name, kind):
            asked.append(name)
            return ["ns1.example.com"] if name == "example.com" and kind == "NS" else []

        result = checks.run(
            make_scope(), make_snapshot(), False, lookup=lookup, now=NOW,
            may_continue=lambda: "stopped" if len(asked) > 40 else None,
        )  # fmt: skip
        assert result["failed"]["lookalike"] == "stopped"
        assert len(asked) <= 40 + checks.DNS_AT_ONCE + 5

    def test_the_real_resolver_tells_no_record_from_no_answer(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))

        def serve():
            while True:
                try:
                    query, client = server.recvfrom(2048)
                except OSError:
                    return
                end = query.index(0, 12) + 5
                code = {b"gone": 3, b"broken": 2}.get(query[13 : 13 + query[12]], 0)
                text = b"\x09v=spf1 in\x0bclude:a.b.c"
                answer = b"" if code else b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 60, len(text)) + text
                head = struct.pack(">HHHHH", 0x8180 | code, 1, 0 if code else 1, 0, 0)
                server.sendto(query[:2] + head + query[12:end] + answer, client)

        threading.Thread(target=serve, daemon=True).start()
        self.patch(mock.patch("blastdns.get_system_resolvers", lambda: [f"127.0.0.1:{server.getsockname()[1]}"]))

        async def ask():
            lookup = checks._resolver()
            assert await lookup("ok.example.com", "TXT") == ["v=spf1 include:a.b.c"]
            assert await lookup("gone.example.com", "TXT") == []
            with self.assertRaises(checks.NoAnswer):
                await lookup("broken.example.com", "TXT")

        asyncio.run(ask())
        server.close()

    def test_no_resolver_configured(self):
        def refuse(*_):
            raise blastdns.NoResolversError("none")

        self.patch(mock.patch("blastdns.Client", refuse))
        assert set(checks.run(make_scope(), make_snapshot(), False)["failed"]) == {"email", "lookalike"}

    def test_the_real_connection_reads_a_bad_certificate(self):
        cert = certificate(days=-1)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        pem = Path(folder.name) / "server.pem"
        key = KEY.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pem)

        async def visit():
            server = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0, ssl=context)
            plain = await asyncio.start_server(lambda r, w: w.write(b"HTTP/1.1 400 Bad\r\n\r\n"), "127.0.0.1", 0)
            port = server.sockets[0].getsockname()[1]
            der = await checks._connect("127.0.0.1", port, "www.example.com")
            assert der == cert.public_bytes(serialization.Encoding.DER)
            closed = plain.sockets[0].getsockname()[1]
            with self.assertRaises(checks.NoCertificate):  # it speaks HTTP
                await checks._connect("127.0.0.1", closed, "www.example.com")
            plain.close()
            with self.assertRaises(checks.NoAnswer):
                await checks._connect("127.0.0.1", closed, "www.example.com")
            server.close()

        asyncio.run(visit())

    def test_a_name_without_a_known_address_is_not_looked_up(self):
        """Between the scan and this check, its DNS could start to point into our own network."""
        snap = make_snapshot(hosts={"www.example.com": []}, ports=[("www.example.com", 443), ("192.0.2.9", 443)])
        visited = []

        async def connect(address, port, name):
            visited.append(address)
            raise checks.NoAnswer(name)

        scope = make_scope(targets=["example.com", "192.0.2.0/24"])
        result = run(GOOD_MAIL, scope=scope, snapshot=snap, active=True, connect=connect)
        assert visited == ["192.0.2.1"]
        assert result["silent"] == ["192.0.2.9:443", "www.example.com:443"]


if __name__ == "__main__":
    unittest.main()
