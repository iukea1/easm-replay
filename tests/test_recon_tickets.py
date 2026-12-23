"""Tickets in Jira, ServiceNow and GitHub. Nothing is really sent."""
import json
import unittest

from easm.outbound import Failed
from easm.recon import KitError, tickets

ISSUE = {
    "id": "0123456789ab", "name": "Leak `@everyone` ![x](https://evil.test/x.png) Secret: [AKIAIOSFODNN7EXAMPLE]",
    "host": "dev.corp.test", "place": "https://dev.corp.test/.git/`@admin`", "cves": [],
    "first_seen": "2026-12-01T00:00:00Z", "owner": "Web", "status": "open", "history": [], "score": {"value": 85},
    "path": [{"label": "Linked on @team ![x](https://evil.test/y.png)", "value": "dev.corp.test"}],
    "playbook": {"title": "Block the exposed .git folder", "risk": "Anyone can download it.",
                 "steps": ["Block it", "Check the logs"]},
}
# What a server can put between the words of a label, which `mask` only knows once it is a space.
SPLIT_SECRETS = [text.format(gap) for gap in ("\0", "\x1b", "\u200b", "\u2028", "\xa0", "\t")
                 for text in ("Secret:{}[AKIAIOSFODNN7EXAMPLE]", "Secret{}: [AKIAIOSFODNN7EXAMPLE]",
                              "Raw{}result: [AKIAIOSFODNN7EXAMPLE]")]
PROOF = {"at": "2026-12-22T00:00:00Z", "event": "fixed", "detail": "Proven by a check: 404 [code]<b>x</b>[/code]"}
FIXED = {**ISSUE, "status": "fixed", "history": [PROOF]}
CONFIG = {
    "jira": {"url": "https://corp.atlassian.net", "email": "a@corp.example", "token": "s3cret", "project": "SEC",
             "type": "Bug"},
    "servicenow": {"url": "https://corp.service-now.com", "username": "u", "password": "s3cret", "group": "Web"},
    "github": {"repository": "corp/security", "token": "s3cret"},
}
ANSWERS = {
    "jira": {"key": "SEC-7", "self": "https://evil.test"},
    "servicenow": {"result": {"number": "INC0010001", "sys_id": "a" * 32}},
    "github": {"number": 12, "private": True, "html_url": "https://evil.test"},
}
OPENED = {
    "jira": ("SEC-7", "https://corp.atlassian.net/browse/SEC-7"),
    "servicenow": ("INC0010001", f"https://corp.service-now.com/nav_to.do?uri=incident.do?sys_id={'a' * 32}"),
    "github": ("#12", "https://github.com/corp/security/issues/12"),
}


class Server:
    """Stands in for outbound.request."""

    def __init__(self, system):
        self.system, self.settings, self.answer, self.sent = system, {**CONFIG[system],
                                                                      "system": system}, ANSWERS[system], []

    def __call__(self, kind, method, url, headers, body):
        assert kind == self.system and headers["Authorization"].split()[0] in ("Basic", "Bearer")
        self.sent.append((method, url, json.loads(body) if body else None))
        if isinstance(self.answer, Exception):
            raise self.answer
        return 200, self.answer if isinstance(self.answer, bytes) else json.dumps(self.answer).encode()

    def open(self, record=None, issue=ISSUE):
        return tickets.open_ticket(record or {}, self.settings, issue, self, "a")

    def update(self, record, *issues, emit=lambda _: None):
        return tickets.update(record, self.settings, issues, self, emit)


class TicketsTest(unittest.TestCase):
    def test_a_ticket_is_opened_once_and_told_about_the_fix_once(self):
        for system, (key, url) in OPENED.items():
            with self.subTest(system):
                server, empty = Server(system), {}
                record = server.open(empty)
                ticket = record[ISSUE["id"]]
                self.assertEqual((ticket["key"], ticket["url"]), (key, url))  # the address never comes from the answer
                self.assertEqual(empty, {})
                before = len(server.sent)
                self.assertEqual(server.open(record), record)
                self.assertEqual(server.update(record, ISSUE), (record, True))
                self.assertEqual(len(server.sent), before)
                self.assertFalse(tickets.about(ticket, ISSUE)["behind"])
                self.assertTrue(tickets.about(ticket, FIXED)["behind"])
                told, complete = server.update(record, FIXED)
                self.assertTrue(complete and len(server.sent) > before)
                self.assertEqual((record[ISSUE["id"]]["told"], told[ISSUE["id"]]["told"]), ("open", "fixed"))
                self.assertIn("Proven by a check: 404", json.dumps(server.sent[before:]))
                after = len(server.sent)
                self.assertEqual(server.update(told, FIXED), (told, True))
                self.assertEqual(len(server.sent), after)

    def test_secrets_never_leave_and_nothing_acts_as_markup(self):
        for system in CONFIG:
            with self.subTest(system):
                server = Server(system)
                record = server.open()
                sent = next(body for _, _, body in server.sent if body)
                self.assertNotIn("AKIAIOSFODNN7EXAMPLE", json.dumps(sent))
                self.assertIn("Block it", json.dumps(sent))
                if system == "github":
                    lines = [line for line in sent["body"].splitlines() if "evil.test" in line or "@" in line]
                    self.assertEqual(len(lines), 3)
                    for line in lines:
                        name, code = line.split(": ", 1)
                        self.assertNotRegex(name, r"[@!\[\]`<]")
                        self.assertEqual((code.count("`"), code[0], code[-1]), (2, "`", "`"))
                server.update(record, FIXED)
                if system == "servicenow":
                    self.assertNotIn("[code]", json.dumps(server.sent).lower())
                    self.assertNotIn("[/code]", json.dumps(server.sent).lower())

    def test_a_secret_in_any_text_is_hidden(self):
        text = "Secret: [AKIAIOSFODNN7EXAMPLE]"
        issue = {**ISSUE, "host": text, "place": text, "owner": text, "path": [{"label": text, "value": text}],
                 "playbook": {"title": text, "risk": text, "steps": [text]}}
        for system in CONFIG:
            server = Server(system)
            server.open(issue=issue)
            self.assertNotIn("IOSFODNN7", json.dumps(server.sent))

    def test_a_payload_holds_nothing_that_mask_hides(self):
        key = "AKIAIOSFODNN7EXAMPLE"
        for text in SPLIT_SECRETS:
            issue = {**ISSUE, "host": text, "place": text, "owner": text, "name": text,
                     "path": [{"label": text, "value": text}, {"label": "Secret", "value": f"[{key}]"},
                              {"label": "a secret (AWS)", "value": key}, {"label": "Raw\nresult", "value": f"[{key}]"}],
                     "playbook": {"title": text, "risk": text, "steps": [text]}}
            fixed = {**issue, "status": "fixed", "history": [{**PROOF, "detail": text}]}
            for system in CONFIG:
                with self.subTest(system=system, text=text):
                    server = Server(system)
                    server.update(server.open(issue=issue), fixed)
                    self.assertNotIn(key, json.dumps(server.sent))

    def test_github_is_told_to_close_and_reopen(self):
        server = Server("github")
        record, _ = server.update(server.open(), FIXED)
        self.assertEqual((server.sent[-1][0], server.sent[-1][2]["state"]), ("PATCH", "closed"))
        server.update(record, ISSUE)
        self.assertEqual(server.sent[-1][2], {"state": "open"})

    def test_a_public_repository_is_refused(self):
        server = Server("github")
        for private in (False, None, "true"):
            server.answer, server.sent = {"private": private, "number": 1}, []
            with self.assertRaisesRegex(KitError, "public"):
                server.open()
            self.assertEqual([method for method, *_ in server.sent], ["GET"])

    def test_failures_say_what_to_do(self):
        server = Server("jira")
        for answer, message in (
            (Failed("HTTP 401", 401, True), "HTTP 401, check the login"),
            (Failed("HTTP 302", 302, True), "HTTP 302$"),
            (Failed("can't connect"), "can't connect$"),
            (Failed("no answer in time", sent=True), "the ticket may exist"),
            (b"<html>", "the ticket may exist"), (b"[]", "the ticket may exist"), (b"[" * 100_000,
                                                                                   "the ticket may exist"),
            ({"key": "../../evil"}, "names no ticket"), ({"key": ["SEC-1"]}, "names no ticket"),
        ):
            server.answer = answer
            with self.subTest(message), self.assertRaisesRegex(KitError, message):
                server.open()
        for system, answer in (("servicenow", {"result": ["x"]}), ("servicenow", {"result": {"number": "1",
                                                                                             "sys_id": "../x"}}),
                               ("github", {"private": True, "number": "12"}), ("github", {"private": True,
                                                                                          "number": True})):
            server = Server(system)
            server.answer = answer
            with self.subTest(system), self.assertRaisesRegex(KitError, "names no ticket"):
                server.open()

    def test_one_failed_update_does_not_stop_the_others(self):
        server, said = Server("jira"), []
        other = {**ISSUE, "id": "b" * 12}
        record = server.open(server.open(), other)
        server.answer = Failed("HTTP 500", 500, True)
        again, complete = server.update(record, FIXED, {**FIXED, "id": other["id"]}, emit=said.append)
        self.assertEqual((again, complete, len(said)), (record, False, 2))
        self.assertIn("HTTP 500", said[0])

    def test_a_ticket_on_another_server_is_left_alone(self):
        record = Server("jira").open()
        moved = Server("jira")
        moved.settings["url"] = "https://new.atlassian.net"
        for server in (Server("github"), moved):
            said = []
            self.assertEqual(server.update(record, FIXED, emit=said.append), (record, False))
            self.assertEqual(server.sent, [])
            self.assertIn("another ticket system", said[0])

    def test_one_that_is_being_opened_is_not_shown(self):
        self.assertIsNone(tickets.about({"busy": {"at": "", "by": ""}}, ISSUE))
        self.assertIsNone(tickets.about(None, ISSUE))

    def test_ready(self):
        self.assertEqual([tickets.ready(s) for s in (None, {}, {"system": "jira"}, tickets.DEMO)], [None, None, "Jira",
                                                                                                    "Demo"])

    def test_the_demo_contacts_nobody(self):
        def send(*_):
            self.fail("the demo contacted something")

        record = tickets.open_ticket({}, tickets.DEMO, ISSUE, send, "a")
        self.assertEqual(record[ISSUE["id"]]["url"], "")
        self.assertTrue(tickets.update(record, tickets.DEMO, [FIXED], send, lambda _: None)[1])


if __name__ == "__main__":
    unittest.main()
