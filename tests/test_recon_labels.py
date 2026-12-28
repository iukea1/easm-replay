"""Automatic labels: what they say about made-up services with tricky names, and why."""
import copy
import json
import unittest
from pathlib import Path

import yaml
from test_recon_services import page, port, rows, software
from test_recon_view import event, host, problem, scan, workspace

from easm import watches
from easm.recon import bundled, intel, labels, score, technology, view

CASES = json.loads((Path(__file__).parent / "fixtures" / "label_cases.json").read_text())
# Known mistakes of the rules: {host: (what they say, why we live with it)}. The rules were never tuned on `second`,
# and must not be: it is the honest measure of how they do on names that nobody had in mind.
MISSES = {
    "first": {
        "route2010.acme.example": (["Test or old"], "a number that looks like a year; expo2019 matters more"),
    },
    "second": {
        "beta-carotene.shop.example": (["Test or old"], "a whole word that means something else here"),
        "rest.acme.example": (["Error page"], "'rest' was dropped on purpose, as it is an everyday word"),
        "ad.acme.example": (["Sign-in"], "a page that asks for a login is no error, so this is fine to show"),
        "af.acme.example": (["Empty page"], "a help page whose title sounds like a parked domain"),
        "www.acme.example": (["Test or old"], "[OLD] in the title says more than www, so this is fine to show"),
    },
}


def service(name="x.corp.test", port=443, *, title="", status=200, web=True, tech=(), **more):
    """A row as recon.services.rows makes it, with what the rules read."""
    return {
        "host": name, "port": port, "ips": [], "url": f"https://{name}:{port}/" if web else "", "title": title,
        "status": status if web else None, "last_seen": "2026-06-01T00:00:00Z",
        "tech": [{**technology.about(raw), "version": "", "raw": [raw]} for raw in tech], **more}  # fmt: skip


def names(*args, findings=(), **more):
    return [label["name"] for label in labels.find(service(*args, **more), findings)]


def why(id, *args, findings=(), **more):
    return {label["id"]: label["why"] for label in labels.find(service(*args, **more), findings)}.get(id)


def case(given):
    web = given.get("web", given["status"] is not None)
    return service(given["host"], given["port"], title=given["title"], status=given["status"], web=web,
                   tech=given["tech"], ips=given.get("ips", []), login=given.get("form", False))


class Cases(unittest.TestCase):
    maxDiff = None

    def check(self, group, size, least):
        wrong = {}
        for given in CASES[group]:
            found = sorted(label["name"] for label in labels.find(case(given)))
            if found != given["expected"]:
                wrong[given["host"]] = found
        self.assertEqual(wrong, {name: found for name, (found, _) in MISSES[group].items()})
        self.assertEqual(len(CASES[group]), size)
        self.assertGreaterEqual(size - len(wrong), least)

    def test_the_first_list(self):
        self.check("first", 91, 90)

    def test_the_second_list(self):
        self.check("second", 60, 55)


class Rules(unittest.TestCase):
    def test_what_a_label_is(self):
        self.assertEqual(labels.find(service("shop-dev.corp.test", title="Sign in")), [
            {"id": "test-or-old", "name": "Test or old", "why": "The name contains “dev”"},
            {"id": "sign-in", "name": "Sign-in", "why": "The page title is “Sign in”"},
            {"id": "payments", "name": "Payments", "why": "The name contains “shop”"}])
        self.assertEqual(labels.find(service()), [])

    def test_a_port_says_what_it_is_for(self):
        for number, id, text in ((5432, "database", "Port 5432 is open, which databases use"),
                                 (22, "remote-access", "Port 22 is open: SSH"),
                                 (25, "mail", "Port 25 is open: mail delivery"), (21, "files", "Port 21 is open: FTP"),
                                 (2375, "internal-tool", "Port 2375 is open: Docker control")):
            self.assertEqual(why(id, port=number, web=False), text)
        for number in score.DATABASE_PORTS:  # an issue and a label must not disagree
            self.assertIn("Database", names(port=number, web=False))

    def test_either_spelling_of_a_technology(self):
        for id, spellings in (("mail", ("owa", "Outlook on the web", "exchange_server", "Microsoft Exchange")),
                              ("sign-in", ("active directory federation services", "ADFS")),
                              ("payments", ("adobe commerce", "Magento")), ("internal-tool", ("jenkins", "Jenkins")),
                              ("remote-access", ("citrix gateway", "NetScaler", "openvpn access server"))):
            for raw in spellings:
                self.assertEqual(why(id, tech=[raw]), f"It runs {technology.about(raw)['name']}", raw)
        self.assertEqual(names(tech=["MySQL", "Jenkinsfile viewer"]), [])
        self.assertEqual(names(port=2525, web=False, tech=["postfix"]), ["Mail"])

    def test_a_redirect_to_a_login_page(self):
        for where, text in (
                ("/login", "It sends you to /login"), ("login.php", "It sends you to login.php"),
                ("/Account/LogOn?ReturnUrl=%2f&token=abc", "It sends you to /Account/LogOn"),
                ("/login;jsessionid=5EC2E7", "It sends you to /login"),
                ("https://x.corp.test/users/sign_in", "It sends you to /users/sign_in"),
                ("https://X.corp.test:443/wp-login.php", "It sends you to /wp-login.php"),
                ("https://sso.partner.test/start", "It sends you to sso.partner.test"),
                ("https://id.partner.test/oauth2/authorize?client_id=1", "It sends you to id.partner.test/oauth2/authorize")):
            self.assertEqual(why("sign-in", status=302, redirect=where), text, where)
        for where in ("", "/blog", "/catalogin", "/design-in", "https://www.corp.test/", "https://[broken/login", "//",
                      "https://login-press.test/"):
            self.assertEqual(names(status=302, redirect=where), [], where)

    def test_a_password_field(self):
        self.assertEqual(why("sign-in", login=True), "One of its pages has a password field")
        self.assertEqual(names(login=False), [])

    def test_what_the_checks_found(self):
        def found(module):
            return {"module": module, "name": "x", "url": "https://X.corp.test/a"}

        self.assertEqual(why("sign-in", findings=[found("git"), found("ntlm")]), "It asks for a Windows login")
        self.assertEqual(names(findings=[found("oauth")]), ["Sign-in"])
        self.assertEqual(names(findings=[found("graphql_introspection")]), ["API"])
        self.assertEqual(why("files", findings=[found("bucket_amazon")]), "It is a cloud storage bucket")

    def test_a_finding_about_another_server_says_nothing(self):
        # BBOT asks Microsoft about each domain, and gives what it finds there to our host.
        for url in ("https://login.windows.net/corp.test/.well-known/openid-configuration", "", None, "https://[broken/"):
            self.assertEqual(names(findings=[{"module": "oauth", "name": "x", "url": url}]), [], url)
        self.assertEqual(why("sign-in", findings=[{"module": "oauth", "name": "x", "url":
                             "https://x.corp.test/.well-known/openid-configuration"}]), "It offers OpenID Connect sign-in")

    def test_the_company_never_counts(self):
        self.assertEqual(names("x.test.example"), [])
        self.assertEqual(names("x.shop.co.uk"), [])
        self.assertEqual(why("public-site", "shop.co.uk"), "It is the main name of the domain")

    def test_a_name_at_a_platform_was_chosen_by_people(self):
        self.assertEqual(names("acme-staging.herokuapp.com"), ["Test or old"])
        self.assertEqual(names("acme.herokuapp.com"), [])  # nobody's main name

    def test_a_past_year_is_one_before_the_last_scan(self):
        self.assertEqual(why("test-or-old", "expo2025.corp.test"), "The name contains the year 2025")
        self.assertEqual(names("expo2026.corp.test"), [])
        self.assertEqual(names("expo2026.corp.test", last_seen="2027-01-01T00:00:00Z"), ["Test or old"])
        self.assertEqual(names("n120199.corp.test"), [])

    def test_office_addresses(self):
        self.assertEqual(why("internal-tool", ips=["10.2.3.4", "fd00::1"]), "It points to 10.2.3.4, an office address")
        self.assertEqual(why("internal-tool", "10.2.3.4", 8080, ips=["10.2.3.4"]), "It has an office address")
        for ips in (["10.2.3.4", "192.0.2.1"], ["2001:db8::1"], ["fe80::1%eth0"]):
            self.assertEqual(names(ips=ips), [])

    def test_words_about_the_machine_count_on_every_port(self):
        self.assertEqual(names("admin-dev.corp.test", 8883, web=False), ["Internal tool", "Test or old"])
        self.assertEqual(names("shop.corp.test", 8883, web=False), [])

    def test_a_public_site_is_open_and_no_test_system(self):
        self.assertEqual(names("corp.test", title="Acme [OLD]"), ["Test or old"])
        self.assertEqual(names("www.corp.test", status=401), ["Sign-in"])

    def test_the_answer(self):
        self.assertEqual(why("error-page", status=502), "It answers with an error (502)")
        self.assertEqual(why("error-page", status=403), "It refuses visitors (403)")
        self.assertEqual(why("sign-in", status=401), "It asks for a login first (401)")
        self.assertEqual(why("empty-page", title="Welcome to nginx!"), "The page title is “Welcome to nginx!”")
        self.assertEqual(names(status=None), [])

    def test_hostile_texts(self):
        for title in ("a " * 50000, "welcome to nginx " * 9000, "(" * 9000, "\n\t ", "apache " * 9000):
            for label in labels.find(service(title=title, redirect="/" + "login/" * 9000)):
                self.assertLess(len(label["why"]), 300)


class TheFile(unittest.TestCase):
    """What comes with the program is right, and `labels.read` refuses what a slip of the hand makes of it."""

    book = bundled.read(labels.FILE)

    def test_it_is_read_when_the_program_starts(self):
        self.assertEqual([label.id for label in labels.RULES.labels], list(labels.IDS))
        self.assertEqual(labels.IDS, tuple(
            "database remote-access internal-tool test-or-old sign-in payments api mail files public-site error-page "
            "empty-page".split()))

    def test_no_key_is_there_twice(self):  # YAML takes the last one and says nothing
        def look(node):
            if isinstance(node, yaml.MappingNode):
                keys = [key.value for key, _ in node.value]
                self.assertEqual(len(keys), len(set(keys)), keys)
            for inner in node.value if isinstance(node.value, list) else ():
                for part in inner if isinstance(inner, tuple) else (inner,):
                    look(part)

        look(yaml.compose(labels.FILE.read_text(encoding="utf-8")))

    def test_a_misprint_is_refused(self):
        def label(change):
            return lambda book: change(book["labels"][0])

        slips = {
            "a label is gone": lambda book: book["labels"].pop(),
            "another order": lambda book: book["labels"].reverse(),
            "another id": label(lambda it: it.update(id="databases")),
            "no name": label(lambda it: it.pop("name")),
            "an unknown key": label(lambda it: it.update(wrods="db")),
            "an unknown part": lambda book: book.update(parkd="x"),
            "a part is gone": lambda book: book.pop("parked"),
            "a broken pattern": label(lambda it: it.update(title="(")),
            "a broken pattern of the page": lambda book: book.update(welcome="["),
            "a pattern that is no text": label(lambda it: it.update(title=True)),
            "a word that YAML reads as no": label(lambda it: it.update(words=False)),
            "two words in one": label(lambda it: it.update(words="db data-base")),
            "a word with a digit": label(lambda it: it.update(words="db2")),
            "a word of two labels": label(lambda it: it.update(words="db vpn")),
            "a technology that is no text": label(lambda it: it.update(tech=[1])),
            "a technology without letters": label(lambda it: it.update(tech=["-"])),
            "technologies as one text": label(lambda it: it.update(tech="adminer")),
            "no such port": label(lambda it: it.update(ports=[{"are": [70000], "why": "Port {}"}])),
            "a reason without the port": label(lambda it: it.update(ports=[{"are": [1], "why": "Open"}])),
            "a finding without a reason": label(lambda it: it.update(findings={"ntlm": None})),
            "not a book": lambda book: book.clear(),
        }
        for what, slip in slips.items():
            book = copy.deepcopy(self.book)
            slip(book)
            with self.subTest(what), self.assertRaises((ValueError, TypeError, KeyError)):
                labels.read(book)
        labels.read(copy.deepcopy(self.book))

    def test_every_technology_is_spelled_as_scans_or_people_do(self):
        for label in labels.RULES.labels:
            for words in label.tech:
                self.assertEqual(words, " ".join(intel.words(words)))


class InTheInventory(unittest.TestCase):
    """The labels of rows that were made from scans."""

    def named(self, row, key="labels"):
        return [label["name"] for label in row[key]]

    def test_a_redirect_and_a_password_field_come_from_the_scan(self):
        url = "https://a.corp.test/"
        sent = event("URL", {"url": url, "http_title": "", "redirect_location": "/login"}, url, host="a.corp.test",
                     port=443, module="http", tags=["status-302"])
        tools = {"pages": [{"url": "https://b.corp.test/x", "status": 200, "login": True}]}
        found = rows(scan("20260101-000000", sent, page("https://b.corp.test/", 443, 200, "Hello", "b.corp.test"),
                          extra={"modules": [], "findings": [], "failed": {}, "tools": tools}))
        self.assertEqual(found["a.corp.test", 443]["labels"],
                         [{"id": "sign-in", "name": "Sign-in", "why": "It sends you to /login"}])
        self.assertEqual(found["b.corp.test", 443]["labels"],
                         [{"id": "sign-in", "name": "Sign-in", "why": "One of its pages has a password field"}])

    def crawled(self, day, login, *, profile="full", failed=None):
        """A scan that did or did not find a password field. Without `login`, no crawler was in it."""
        site = page("https://b.corp.test/", 443, 200, "Hello", "b.corp.test")
        pages = [{"url": "https://b.corp.test/x", "status": 200, "login": True}] if login else []
        return scan(f"202601{day:02}-000000", site, profile=profile, extra={
            "modules": [] if login is None else ["katana"], "findings": [], "failed": failed or {}, "tools": {"pages": pages}})

    def test_a_scan_that_did_not_look_for_a_password_field_says_nothing_about_it(self):
        def found(*runs):
            return self.named(rows(*runs)["b.corp.test", 443])

        full, standard = self.crawled(1, True), self.crawled(2, None, profile="standard")
        self.assertEqual(found(full, standard), ["Sign-in"])
        self.assertEqual(found(full, standard, self.crawled(3, False)), [])
        self.assertEqual(found(full, self.crawled(3, False), standard), [])
        for gap in ("1 of 2 websites did not answer, or point somewhere else now", "ended after 900 seconds"):
            self.assertEqual(found(full, self.crawled(3, False, failed={"katana": gap})), ["Sign-in"], gap)
        self.assertEqual(found(self.crawled(1, False), self.crawled(3, True, failed={"katana": "ended"})), ["Sign-in"])

    def test_software_labels_its_own_port_only(self):
        found = rows(scan("20260101-000000", page("https://www.corp.test/", 443, 200, "Hello"),
                          page("http://www.corp.test:9090/", 9090, 200, ""),
                          software("prometheus:2.47", "http://www.corp.test:9090/")))
        self.assertEqual(self.named(found["www.corp.test", 9090]), ["Internal tool"])
        self.assertEqual(self.named(found["www.corp.test", 443]), ["Public site"])

    def test_an_issue_that_is_still_there_is_a_reason(self):
        ntlm = {**problem("x.corp.test", "NTLM login"), "module": "ntlm"}
        first = scan("20260101-000000", ntlm, page("https://x.corp.test/", 443, 200, "", "x.corp.test"), modules=("ntlm", "http", "crt"))
        fixed = scan("20260102-000000", page("https://x.corp.test/", 443, 200, "", "x.corp.test"), modules=("ntlm", "http", "crt"),
                     extra={"modules": [], "findings": [], "failed": {}})
        self.assertEqual(self.named(rows(first)["x.corp.test", 443]), ["Sign-in"])
        self.assertEqual(self.named(rows(first, fixed)["x.corp.test", 443]), [])

    def test_a_hidden_label_is_hidden_on_every_port_of_the_host(self):
        run = scan("20260101-000000", page("https://dev.corp.test/", 443, 200, "Sign in", "dev.corp.test"),
                   port("dev.corp.test", 8883), port("dev2.corp.test", 8883))
        marks = {"dev.corp.test": {"mine": "", "tags": [], "at": "", "hidden": ["mail", "test-or-old"]}}
        found = rows(run, records={"assets": marks})
        for number, left in ((443, ["Sign-in"]), (8883, [])):
            row = found["dev.corp.test", number]
            self.assertEqual((self.named(row), self.named(row, "hidden_labels")), (left, ["Test or old"]))
            self.assertEqual(row["hidden_labels"][0]["why"], "The name contains “dev”")
        self.assertEqual(self.named(found["dev2.corp.test", 8883]), ["Test or old"])

    def test_owner_rules_and_alerts_know_people_s_tags_only(self):
        run = scan("20260101-000000", host("mail.corp.test"), page("https://mail.corp.test/", 443, 200, "Webmail", "mail.corp.test"),
                   problem("mail.corp.test"))
        watch = {"kind": "tag", "value": "Mail"}
        for tags, owner, told in ([], "", []), (["mail"], "Mail team", ["mail.corp.test"]):
            records = {"owners": {"tag:Mail": "Mail team"},
                       "assets": {"mail.corp.test": {"mine": "", "tags": tags, "at": ""}}}
            self.assertIn("Mail", self.named(rows(run, records=records)["mail.corp.test", 443]))
            body = view.body(workspace(run, records=records))
            self.assertEqual({issue["owner"] for issue in body["issues"]}, {owner})
            self.assertEqual(list(watches.matches(watch, body, None, None, None).values()), told)


if __name__ == "__main__":
    unittest.main()
