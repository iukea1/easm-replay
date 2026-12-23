"""Targets, permission and proof, against a tenant admin who tries to scan someone else's systems."""
import datetime as dt
import threading
import types
import unittest
import uuid

import support
from easm import db, targets
from easm.recon import KitError

SAM = ("sam@example.test", uuid.UUID(int=1))


def permission(*entries, **more):
    auth = {"granted_by": "Sam", "expires": "2099-01-01"} | more.pop("authorization", {})
    return {"authorization": auth, "targets": list(entries) or ["acme-corp.com"], **more}


def record(proof):
    """A resolver that knows only this proof."""
    return lambda name: [proof["token"]] if name == proof["record"] else []


class Dns(unittest.TestCase):
    """`txt` with real DNS messages, but no DNS server."""

    NAME = "_easm-challenge.acme-corp.com"

    def ask(self, *lines):
        import dns.message
        import dns.resolver

        text = f"id 1\nopcode QUERY\nrcode NOERROR\nflags QR RD RA\n;QUESTION\n{self.NAME}. IN TXT\n;ANSWER\n"
        answer = dns.message.from_text(text + "\n".join(lines) + "\n")

        class Resolver:
            def resolve(self, name, kind, **options):
                assert options == {"lifetime": 5, "search": False}, options
                return dns.resolver.Answer(name, dns.rdatatype.TXT, dns.rdataclass.IN, answer)

        return targets.txt(self.NAME, Resolver())

    def test_several_records_and_pieces(self):
        self.assertCountEqual(
            self.ask(f'{self.NAME}. 60 IN TXT "easm-ver" "ify=abc"', f'{self.NAME}. 60 IN TXT "v=spf1 -all"'),
            ["easm-verify=abc", "v=spf1 -all"])

    def test_no_record(self):
        self.assertEqual(self.ask(), [])

    def test_bytes_that_are_no_text(self):
        self.assertEqual(self.ask(rf'{self.NAME}. 60 IN TXT "a\255"'), ["a\ufffd"])

    def test_alias_is_refused(self):
        """A wildcard alias to a service where strangers sign up would let them answer for the whole domain."""
        with self.assertRaisesRegex(KitError, "alias"):
            self.ask(f"{self.NAME}. 60 IN CNAME evil.service.test.", 'evil.service.test. 60 IN TXT "easm-verify=abc"')

    def test_no_answer_from_dns(self):
        import dns.resolver

        def fail(*args, **options):
            raise dns.resolver.LifetimeTimeout(timeout=5, errors=[])

        with self.assertRaisesRegex(KitError, "no DNS server"):
            targets.txt(self.NAME, types.SimpleNamespace(resolve=fail))


@support.needs_postgres
class Case(unittest.TestCase):
    def setUp(self):
        import psycopg

        self.t = support.new_tenant("tgt")
        self.owner = psycopg.connect(support.database()["admin"], autocommit=True,
                                     options="-c search_path=easm,public")
        self.addCleanup(self.owner.close)
        self.app = self.connect(self.t)

    def connect(self, tenant, role="app"):
        conn = db.connect(support.database()[role], tenant)
        self.addCleanup(conn.close)
        return conn

    def make(self, id="web", kind="owned", conn=None, t=None):
        return targets.create(conn or self.app, t or self.t, id, "", kind, *SAM)

    def grant(self, *entries, target="web", **more):
        return targets.grant(self.app, self.t, target, permission(*entries, **more), *SAM)

    def prove(self, domain, conn=None, t=None):
        conn, t = conn or self.app, t or self.t
        asked = targets.ask_proof(conn, t, domain)
        return targets.check_proof(conn, t, domain, record(asked))

    def unproven(self, *entries, kind="owned"):
        name = f"x-{uuid.uuid4().hex[:8]}"
        self.make(name, kind)
        return targets.unproven(self.app, self.t, self.grant(*entries, target=name))

    def limit(self, intensity):
        self.owner.execute("UPDATE tenants SET max_intensity=%s WHERE id=%s", (intensity, self.t))


class Targets(Case):
    def test_create_list_archive(self):
        made = self.make()
        self.assertEqual((made["id"], made["kind"], made["demo"]), ("web", "owned", False))
        self.assertEqual([x["id"] for x in targets.listing(self.app, self.t)], ["web"])
        self.grant()
        targets.archive(self.app, self.t, "web", *SAM)
        self.assertEqual(targets.listing(self.app, self.t), [])
        self.assertIsNone(targets.current(self.app, self.t, "web"))
        with self.assertRaises(LookupError):
            self.grant()

    def test_archived_name_does_not_bring_its_permission_back(self):
        self.make()
        self.grant()
        targets.archive(self.app, self.t, "web", *SAM)
        for kind in ("owned", "supplier"):
            with self.assertRaisesRegex(KitError, "used before"):
                self.make(kind=kind)

    def test_a_hundred_at_most(self):
        self.owner.execute("INSERT INTO targets(tenant,id) SELECT %s, 't' || n FROM generate_series(1,97) n", (self.t,))
        results, barrier = [], threading.Barrier(6)

        def go(name, conn):
            barrier.wait()
            try:
                results.append(self.make(name, conn=conn)["kind"])
            except KitError as exc:
                results.append(str(exc))

        threads = [threading.Thread(target=go, args=(f"new{n}", self.connect(self.t))) for n in range(6)]
        [thread.start() for thread in threads]
        [thread.join(30) for thread in threads]
        self.assertEqual(results.count("owned"), 3, results)
        self.assertEqual(sum("at most 100 targets" in r for r in results), 3, results)
        targets.archive(self.app, self.t, "t1", *SAM)
        self.make("one-more")
        self.make(conn=self.connect(other := support.new_tenant("tgt")), t=other)

    def test_bad_input(self):
        for id in ("", "A", "-a", "a/b", "a" * 64, "a\n", None, 3, "~settings"):
            with self.subTest(id), self.assertRaises(KitError):
                self.make(id)
        with self.assertRaises(KitError):
            self.make(kind="mine")
        for text in ("x" * 1001, "\0", "\ud800", 5):
            with self.subTest(text), self.assertRaises(KitError):
                targets.create(self.app, self.t, "web", text, "owned", *SAM)

    def test_other_tenants_target_does_not_exist(self):
        other = support.new_tenant("tgt")
        self.make("theirs", conn=self.connect(other), t=other)
        for call in (lambda: self.grant(target="theirs"), lambda: targets.stop(self.app, self.t, "theirs", *SAM),
                     lambda: targets.archive(self.app, self.t, "theirs", *SAM),
                     lambda: targets.history(self.app, self.t, "theirs")):
            with self.assertRaises(LookupError):
                call()
        self.make("theirs")  # the name is free here, and that says nothing about them


class Permission(Case):
    def setUp(self):
        super().setUp()
        self.make()

    def test_newest_counts_and_history_stays(self):
        self.assertIsNone(targets.current(self.app, self.t, "web"))
        self.grant("acme-corp.com")
        self.grant("Shop.ACME-corp.com")
        number, scope = targets.current(self.app, self.t, "web")
        self.assertEqual(scope.targets, ["shop.acme-corp.com"])
        history = targets.history(self.app, self.t, "web")
        self.assertEqual([h["permission"]["targets"] for h in history], [["shop.acme-corp.com"], ["acme-corp.com"]])
        self.assertEqual((history[0]["id"], history[0]["actor"]), (number, SAM[0]))
        with self.assertRaises(Exception):  # easm_app can't rewrite what was agreed
            self.app.execute("UPDATE scan_grants SET body='{}'")

    def test_refused(self):
        for body in (None, [], {}, permission("co.uk"), permission("github.io"), permission("10.0.0.1"),
                     permission("169.254.169.254"), permission("127.1"), permission("8.0.0.0/7"),
                     permission(authorization={"expires": "soon"}), permission(authorization={"granted_by": "\ud800"}),
                     permission(description="\0"), permission(extra=1), permission(kind="supplier")):
            with self.subTest(body), self.assertRaises(KitError):
                targets.grant(self.app, self.t, "web", body, *SAM)
        self.assertEqual(targets.history(self.app, self.t, "web"), [])

    def test_operator_limits_the_intensity(self):
        with self.assertRaisesRegex(KitError, "up to 'standard'"):
            self.grant(authorization={"max_intensity": "full"})
        self.limit("full")
        self.assertEqual(self.grant(authorization={"max_intensity": "full"}).max_intensity, "full")
        self.limit("passive")  # counts at once, also for what was granted before
        self.assertEqual(targets.current(self.app, self.t, "web")[1].max_intensity, "passive")
        self.assertEqual(self.grant().max_intensity, "passive")
        self.limit("full")
        self.assertEqual(targets.current(self.app, self.t, "web")[1].max_intensity, "passive")
        with self.assertRaises(Exception):
            self.app.execute("UPDATE tenants SET max_intensity='full'")

    def test_supplier_is_passive(self):
        self.make("vendor", "supplier")
        self.assertEqual(self.grant(target="vendor").max_intensity, "passive")
        for body in ({"authorization": {"max_intensity": "standard"}}, {"kind": "owned"}):
            with self.assertRaises(KitError):
                self.grant(target="vendor", **body)
        with self.assertRaises(Exception):
            self.app.execute("UPDATE targets SET kind='owned'")


class Proof(Case):
    def test_record(self):
        asked = targets.ask_proof(self.app, self.t, "WWW.Acme-Corp.com.")
        self.assertEqual((asked["value"], asked["record"]), ("acme-corp.com", "_easm-challenge.acme-corp.com"))
        self.assertRegex(asked["token"], r"^easm-verify=[\w-]{32}$")
        self.assertEqual(targets.ask_proof(self.app, self.t, "acme-corp.com")["token"], asked["token"])
        self.assertEqual(self.unproven("acme-corp.com"), ["acme-corp.com"])  # asking proves nothing
        done = targets.check_proof(self.app, self.t, "acme-corp.com", record(asked))
        self.assertTrue(done["found"] and done["verified_at"])
        self.assertEqual(self.unproven("acme-corp.com", "a.b.acme-corp.com"), [])

    def test_only_the_registrable_domain_is_asked(self):
        """Someone who controls one name below a domain, or below a public suffix, must not speak for the rest."""
        asked = []
        for value, domain in (("sub.acme-corp.com", "acme-corp.com"), ("a.victim.co.uk", "victim.co.uk"),
                              ("x.mine.github.io", "mine.github.io")):
            token = targets.ask_proof(self.app, self.t, value)["token"]
            targets.check_proof(self.app, self.t, value,
                                lambda name: asked.append(name) or ([token] if "sub." in name else []))
            self.assertEqual(asked.pop(), f"_easm-challenge.{domain}")
        self.assertEqual(self.unproven("sub.acme-corp.com"), ["sub.acme-corp.com"])

    def test_values_that_cannot_be_proven_by_dns(self):
        for value in ("co.uk", "github.io", "com", "", " ", "1.2.3.4", "8.8.8.0/24", "2606:4700::1", "127.1", "0x7f.1",
                      "a b.com", "a.com/x", "x" * 400, "\0.com", "\ud800.com", None, 5):
            with self.subTest(value), self.assertRaises(KitError):
                targets.ask_proof(self.app, self.t, value)
        self.assertEqual(targets.proofs(self.app, self.t), [])

    def test_only_the_exact_text_counts(self):
        asked = targets.ask_proof(self.app, self.t, "acme-corp.com")
        token = asked["token"]
        for answer in ([], [""], ["easm-verify="], [token[:-1]], [token + "x"], [f"v=spf1 {token} -all"],
                       [token.upper()], [token[12:]], [token[:20], token[20:]], ["ü"]):
            with self.subTest(answer):
                result = targets.check_proof(self.app, self.t, "acme-corp.com", lambda name: answer)
                self.assertEqual((result["found"], result["verified_at"]), (False, None))
                self.assertIn("_easm-challenge.acme-corp.com", result["message"])
        self.assertTrue(targets.check_proof(self.app, self.t, "acme-corp.com", lambda n: ["other", f" {token} "])["found"])

    def test_dns_that_does_not_answer(self):
        targets.ask_proof(self.app, self.t, "acme-corp.com")

        def fail(name):
            raise KitError("no DNS server gave an answer")

        for resolve in (fail, targets.look_up("acme-corp.com", fail)):
            result = targets.check_proof(self.app, self.t, "acme-corp.com", resolve)
            self.assertEqual((result["found"], result["verified_at"]), (False, None))
            self.assertIn("no DNS server", result["message"])

    def test_check_without_asking_first(self):
        with self.assertRaisesRegex(KitError, "first"):
            targets.check_proof(self.app, self.t, "acme-corp.com", lambda name: self.fail("asked DNS"))

    def test_two_tenants_have_their_own_tokens(self):
        other = support.new_tenant("tgt")
        theirs = self.connect(other)
        self.prove("acme-corp.com", theirs, other)
        their_token = targets.proofs(theirs, other)[0]["token"]
        mine = targets.ask_proof(self.app, self.t, "acme-corp.com")
        self.assertNotEqual(mine["token"], their_token)
        # Their token is public in DNS. It must not work for us, and we must not see that it exists.
        result = targets.check_proof(self.app, self.t, "acme-corp.com", lambda name: [their_token])
        fresh = targets.ask_proof(self.app, self.t, "nobody-knows.com")
        nothing = targets.check_proof(self.app, self.t, "nobody-knows.com", lambda name: [])
        self.assertFalse(result["found"])
        self.assertEqual(result["message"].replace("acme-corp", "nobody-knows"), nothing["message"])
        self.assertEqual(set(result), set(nothing))
        self.assertIsNone(fresh["verified_at"])
        self.assertEqual(self.unproven("acme-corp.com"), ["acme-corp.com"])
        self.assertTrue(targets.check_proof(self.app, self.t, "acme-corp.com", record(mine))["found"])

    def test_lapses_with_the_second_failure_a_day_later(self):
        self.prove("acme-corp.com")
        worker = self.connect(self.t, "worker")  # which does the daily check

        def fail():
            return targets.check_proof(worker, self.t, "acme-corp.com", lambda name: [])

        first = fail()
        self.assertTrue(first["failed_at"] and first["verified_at"])
        self.assertTrue(fail()["verified_at"])  # moments later: still the same problem
        self.owner.execute("UPDATE scan_proofs SET failed_at=now()-interval '1 day' WHERE tenant=%s", (self.t,))
        self.assertIsNone(fail()["verified_at"])
        self.assertEqual(self.unproven("acme-corp.com"), ["acme-corp.com"])
        again = self.prove("acme-corp.com")
        self.assertTrue(again["verified_at"] and not again["failed_at"])

    def test_success_forgets_the_first_failure(self):
        self.prove("acme-corp.com")
        targets.check_proof(self.app, self.t, "acme-corp.com", lambda name: [])
        self.assertIsNone(self.prove("acme-corp.com")["failed_at"])


class Operator(Case):
    def test_networks(self):
        self.assertEqual(targets.approve(self.owner, self.t, "8.8.8.9/24"), "8.8.8.0/24")
        self.assertEqual(self.unproven("8.8.8.8", "8.8.8.128/25", "8.8.8.0/24"), [])
        self.assertEqual(self.unproven("8.8.9.1", "8.8.8.0/23", "2606:4700::1"),
                         ["8.8.9.1", "8.8.8.0/23", "2606:4700::1"])
        targets.approve(self.owner, self.t, "2606:4700::/48")
        self.assertEqual(self.unproven("2606:4700::1", "8.8.8.8"), [])

    def test_approved_networks_of_the_tenant(self):
        self.assertEqual(targets.networks(self.app, self.t), [])
        for value in ("8.8.8.9/24", "2606:4700::/48", "1.1.1.1", "acme-corp.com"):
            targets.approve(self.owner, self.t, value)
        targets.approve(self.owner, self.t, "9.9.9.0/24", supplier=True)
        targets.approve(self.owner, support.new_tenant("tgt"), "4.4.4.0/24")
        self.app.execute("INSERT INTO scan_proofs(tenant,value,token,verified_at) VALUES(%s,'5.5.5.0/24','x',now())",
                         (self.t,))
        for conn in (self.app, self.connect(self.t, "worker")):
            self.assertEqual(targets.networks(conn, self.t), ["1.1.1.1/32", "2606:4700::/48", "8.8.8.0/24"])

    def test_a_network_proof_of_the_app_is_worth_nothing(self):
        self.app.execute("INSERT INTO scan_proofs(tenant,value,token,verified_at) VALUES(%s,'8.8.8.0/24','x',now())",
                         (self.t,))
        self.assertEqual(self.unproven("8.8.8.8"), ["8.8.8.8"])

    def test_refused(self):
        for value in ("10.0.0.0/24", "8.0.0.0/8", "0.0.0.0/0", "::/0", "co.uk", "www.acme-corp.com", "github.io", "x"):
            with self.subTest(value), self.assertRaises(KitError):
                targets.approve(self.owner, self.t, value)

    def test_supplier_needs_the_operator(self):
        self.prove("vendor-inc.com")
        self.assertEqual(self.unproven("vendor-inc.com", kind="supplier"), ["vendor-inc.com"])
        targets.approve(self.owner, self.t, "vendor-inc.com", supplier=True)
        self.assertEqual(self.unproven("shop.vendor-inc.com", kind="supplier"), [])

    def test_approved_supplier_is_not_ours(self):
        """Otherwise a second, 'owned' target with the supplier's domain could be scanned with everything."""
        targets.approve(self.owner, self.t, "vendor-inc.com", supplier=True)
        targets.approve(self.owner, self.t, "8.8.8.0/24", supplier=True)
        self.assertEqual(self.unproven("vendor-inc.com", "8.8.8.8"), ["vendor-inc.com", "8.8.8.8"])
        self.assertTrue(targets.proofs(self.app, self.t)[1]["supplier_only"])
        targets.approve(self.owner, self.t, "vendor-inc.com")
        self.assertEqual(self.unproven("vendor-inc.com"), [])

    def test_other_roles_cannot_approve(self):
        import psycopg

        for conn in (self.app, self.connect(self.t, "worker")):
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                targets.approve(conn, self.t, "8.8.8.0/24")
        targets.approve(self.owner, self.t, "8.8.8.0/24", supplier=True)
        self.assertEqual(self.app.execute("UPDATE scan_proofs SET token='operator'").rowcount, 0)

    def test_check_of_an_approval_leaves_it_alone(self):
        targets.approve(self.owner, self.t, "acme-corp.com")
        shown = targets.ask_proof(self.app, self.t, "acme-corp.com")
        self.assertEqual((shown["method"], shown["token"], shown["record"]), ("operator", None, None))
        self.assertTrue(targets.check_proof(self.app, self.t, "acme-corp.com", lambda name: self.fail("DNS"))["found"])
        self.assertEqual(self.unproven("acme-corp.com"), [])

    def test_withdraw(self):
        targets.approve(self.owner, self.t, "8.8.8.0/24")
        self.assertEqual(targets.withdraw(self.owner, self.t, "8.8.8.0/24"), "8.8.8.0/24")
        self.assertEqual(self.unproven("8.8.8.8"), ["8.8.8.8"])
        with self.assertRaises(LookupError):
            targets.withdraw(self.owner, self.t, "8.8.8.0/24")


class Stop(Case):
    def test_levels(self):
        self.make()
        self.make("shop")
        self.assertFalse(targets.stopped(self.app, self.t, "web"))
        targets.stop(self.app, self.t, "web", *SAM)
        targets.stop(self.app, self.t, "web", *SAM)
        self.assertEqual(targets.stopped_by(self.app, self.t, "web"), "target")
        self.assertFalse(targets.stopped(self.app, self.t, "shop"))
        self.assertFalse(targets.stopped(self.app, self.t))
        targets.stop(self.app, self.t, None, *SAM)
        self.assertEqual(targets.stopped_by(self.app, self.t, "shop"), "tenant")
        self.assertTrue(targets.resume(self.app, self.t, "web", *SAM))
        self.assertFalse(targets.resume(self.app, self.t, None, *SAM))
        self.assertFalse(targets.stopped(self.app, self.t, "web"))

    def test_other_tenant_goes_on(self):
        other = support.new_tenant("tgt")
        targets.stop(self.app, self.t, None, *SAM)
        self.assertFalse(targets.stopped(self.connect(other), other))


if __name__ == "__main__":
    unittest.main()
