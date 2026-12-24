"""The feed to Splunk and Elastic, and the one Slack message per scan. Nothing is really sent."""
import contextlib
import json
import sys
import types
import unittest
from unittest import mock

import easm
from easm import integrations
from easm.outbound import Failed
from easm.recon import KitError, alerts, feeds, model, score
from test_recon_tickets import SPLIT_SECRETS

SPLUNK = {"url": "https://splunk.example:8088/services/collector/event", "hectoken": "s3cret", "index": "sec"}
ELASTIC = {"url": "https://es.example:9200/recon/_doc", "username": "u", "password": "s3cret"}


def a_state(*events, demo=False):
    issue = dict.fromkeys(feeds.FIELDS, "") | {"id": "abc", "name": "Exposed .git", "score": {"value": 62}}
    issue["description"] = "Raw result: [AKIAIOSFODNN7EXAMPLE]"
    issue["history"] = [{"at": f"2027-01-0{n}T00:00:00Z", "event": e, "detail": ""} for n, e in enumerate(events, 1)]
    return {"target": {"name": "a"}, "issues": [issue], "demo": demo}


@contextlib.contextmanager
def stand_in(**functions):
    """The state module without its database. tests/test_integrations.py uses the real one."""
    made = types.SimpleNamespace(**functions)
    with mock.patch.dict(sys.modules, {"easm.state": made}), mock.patch.object(easm, "state", made, create=True):
        yield


class Server:
    """Stands in for outbound.request."""

    def __init__(self, answer=b'{"text":"Success","code":0}'):
        self.sent, self.answer = [], answer

    def __call__(self, kind, method, url, headers, body):
        self.sent.append((kind, url, headers, body))
        if isinstance(self.answer, Exception):
            raise self.answer
        return 200, self.answer


class Connection:
    """Enough of a database for after_scan: one saved record."""

    def __init__(self, record=None):
        self.record, self.open = record, False

    def transaction(self):
        found = mock.MagicMock()
        found.__enter__.side_effect = lambda: setattr(self, "open", True)
        found.__exit__.side_effect = lambda *_: setattr(self, "open", False)
        return found

    def execute(self, query, values):
        if query.startswith("INSERT"):
            self.record = values[2].obj
        return mock.Mock(fetchone=lambda: (self.record,) if self.record else None)


class FeedsTest(unittest.TestCase):
    def send(self, server, now, found, record, said=None, save=lambda _: None):
        return feeds.send(now, "t", found, record, server, (said if said is not None else []).append, save)

    def test_only_changes_are_listed_and_secrets_are_hidden(self):
        rows = [json.loads(line) for line in feeds.lines(a_state("found", "seen", "fixed"), "t").splitlines()]
        self.assertEqual([row["event"] for row in rows], ["found", "fixed"])
        self.assertEqual(rows[0]["issue"]["score"], 62)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", json.dumps(rows))

    def test_a_payload_holds_nothing_that_mask_hides(self):
        for text in SPLIT_SECRETS:
            now = a_state("found")
            now["issues"][0] |= {"description": text, "host": text}
            now["issues"][0]["history"][0]["detail"] = text
            [row] = feeds.events(now, "t")
            self.assertNotIn("IOSFODNN7", json.dumps(row) + alerts._plain(text))

    def test_lines_of_a_description_stay_lines(self):
        now = a_state("found")
        now["issues"][0]["description"] = "one\ntwo\tthree"
        self.assertEqual(feeds.events(now, "t")[0]["issue"]["description"], "one\ntwo\tthree")

    def test_a_refused_address_does_not_stop_the_other_destination(self):
        def post(kind, *request):
            if kind == "splunk":
                raise KitError("the address must look like https://...")
            return 200, b"{}"

        said = []
        record, complete = self.send(post, a_state("found"), {"splunk": SPLUNK, "elastic": ELASTIC}, {}, said)
        self.assertEqual((complete, len(record)), (False, 1))
        self.assertIn("1 event sent to elastic", said[-1])

    def test_the_same_event_of_two_customers_has_two_ids(self):
        one, two = (feeds.events(a_state("found"), tenant)[0] for tenant in ("t", "u"))
        self.assertNotEqual(one["event_id"], two["event_id"])
        self.assertEqual(one, feeds.events(a_state("found"), "t")[0])

    def test_each_event_is_sent_once(self):
        server, record = Server(), {}
        for events in (("found",), ("found", "fixed"), ("found", "fixed")):
            record, complete = self.send(server, a_state(*events), {"splunk": SPLUNK}, record)
            self.assertTrue(complete)
        first, second = (json.loads(body) for *_, body in server.sent)
        self.assertEqual((first["event"]["event"], second["event"]["event"]), ("found", "fixed"))
        self.assertEqual((first["index"], first["time"]), ("sec", 1798761600))
        self.assertEqual(server.sent[0][2]["Authorization"], "Splunk s3cret")
        other = {**SPLUNK, "url": "https://new.example/services/collector/event"}
        self.send(server, a_state("found", "fixed"), {"splunk": other}, record)
        self.assertEqual(len(server.sent[-1][3].splitlines()), 2)
        self.assertNotIn("s3cret", json.dumps(record))

    def test_what_arrived_is_kept_when_the_rest_fails(self):
        now, saved, server = a_state("found", "fixed", "returned"), [], Server()

        def fail_second(*request):
            server.answer = Failed("HTTP 503", 503, True) if server.sent else server.answer
            return server(*request)

        with mock.patch.object(feeds, "BATCH", 2):
            record, complete = self.send(fail_second, now, {"splunk": SPLUNK}, {}, save=saved.append)
        self.assertEqual((complete, saved, len(*record.values())), (False, [record], 2))
        again = Server()
        self.assertTrue(self.send(again, now, {"splunk": SPLUNK}, record)[1])
        self.assertEqual(len(again.sent[0][3].splitlines()), 1)

    def test_a_failed_delivery_is_tried_again(self):
        for answer in (Failed("HTTP 503", 503, True), Failed("can't connect"), b'{"code":7}', b"<html>",
                       b"[" * 100_000):
            said, server = [], Server(answer)
            record, complete = self.send(server, a_state("found"), {"splunk": SPLUNK}, {}, said)
            self.assertEqual((record, complete), ({}, False))
            self.assertIn("Warning", said[0])
            self.assertTrue(self.send(Server(), a_state("found"), {"splunk": SPLUNK}, record, said)[1])
            self.assertIn("1 event sent", said[-1])

    def test_elastic_gets_a_bulk_request_with_stable_ids(self):
        server = Server(b'{"errors":false}')
        self.assertTrue(self.send(server, a_state("found"), {"elastic": ELASTIC}, {})[1])
        [(kind, url, headers, body)] = server.sent
        action, document = map(json.loads, body.splitlines())
        self.assertEqual((kind, url), ("elastic", "https://es.example:9200/recon/_bulk"))
        self.assertEqual(headers["Content-Type"], "application/x-ndjson")
        self.assertEqual(action["index"]["_id"], document["event_id"])
        self.assertEqual(document["@timestamp"], document["time"])
        self.assertFalse(self.send(Server(b'{"errors":true}'), a_state("found"), {"elastic": ELASTIC}, {})[1])

    def after(self, conn, server, now, load, said):
        with mock.patch.object(integrations, "load", load), stand_in(state=lambda *_: now):
            feeds.after_scan(conn, None, "t", "a", "run", server, said.append)

    def test_after_a_scan_no_transaction_waits_for_the_server(self):
        conn, said, server = Connection(), [], Server()

        def post(*request):
            self.assertFalse(conn.open)
            return server(*request)

        def load(_, t, kind):
            return {"splunk": SPLUNK}.get(kind)

        self.after(conn, post, a_state("found"), load, said)
        self.after(conn, post, a_state("found"), load, said)
        self.assertEqual((len(server.sent), len(conn.record)), (1, 1))
        self.after(Connection(), post, a_state("found", demo=True), load, said)  # a demo is made up
        self.after(Connection(), post, a_state("found"), lambda *_: None, said)
        self.assertEqual(len(server.sent), 1)

    def test_nothing_that_goes_wrong_fails_the_job_or_tells_a_secret(self):
        said = []
        self.after(Connection(), None, None, mock.Mock(side_effect=ValueError("s3cret")), said)
        with mock.patch.object(integrations, "load", side_effect=RuntimeError("s3cret")), stand_in():
            alerts.after_scan(Connection(), None, "t", "a", "run", None, said.append)
        self.assertEqual([len(said), "s3cret" in " ".join(said)], [2, False])


URL = "https://hooks.slack.com/services/T0/s3cret"
NOW, BEFORE = "a.lab.20270102-000000", "a.lab.20270101-000000"
ROWS = [{"name": BEFORE, "at": "2027-01-01T00:00:00Z"}, {"name": NOW, "at": "2027-01-02T00:00:00Z"}]


def issue(name="Exposed .git", host="web.a.test", severity="HIGH", first=NOW, status="open", events=("found",)):
    history = [{"at": ROWS[1]["at"], "event": e, "detail": ""} for e in events]
    about = {"name": name, "host": host, "severity": severity, "first_scan": first, "status": status}
    return {**about, "history": history}


def register(*issues):
    return {"target": "a", "scans": ROWS, "issues": {str(n): i for n, i in enumerate(issues)}}


class AlertsTest(unittest.TestCase):
    def setUp(self):
        self.server, self.said = Server(b"ok"), []
        rate = mock.patch.object(score, "rate", lambda i, _: {"value": model.SEVERITIES.index(i["severity"]) * 10})
        rate.start()
        self.addCleanup(rate.stop)

    def send(self, *issues):
        alerts.send(register(*issues), NOW, None, URL, self.server, self.said.append)

    def lines(self):
        [(kind, url, _, body)] = self.server.sent
        self.assertEqual((kind, url), ("slack", URL))
        return json.loads(body)["text"].splitlines()

    def test_only_news_is_sent(self):
        self.send(
            issue("Medium one", severity="MEDIUM"), issue("High one"), issue("Came back", first=BEFORE,
                                                                             events=("returned",)),
            issue("Old one", first=BEFORE), issue("Small one", severity="LOW"), issue("Accepted one",
                                                                                      status="accepted"),
        )
        first, *rest = self.lines()
        self.assertEqual(first, "*3 new or returned issues for a*")
        self.assertEqual([line.split("  ")[1] for line in rest], [
            "Came back (web.a.test), came back", "High one (web.a.test)", "Medium one (web.a.test)"])

    def test_no_news_is_no_message(self):
        self.send(issue(first=BEFORE))
        self.assertEqual(self.server.sent, [])

    def test_long_lists_are_cut(self):
        self.send(*(issue(f"n{n}") for n in range(18)))
        lines = self.lines()
        self.assertEqual((len(lines), lines[-1]), (1 + alerts.MAX_LINES + 1, "and 3 more"))

    def test_text_from_servers_is_harmless(self):
        self.send(issue("<!channel> & Secret: [abcdefghijklmnopqrstuvwxyz]\n*Fake*"))
        text = "\n".join(self.lines())
        self.assertIn("&lt;!channel&gt; &amp;", text)
        self.assertNotIn("<", text)
        self.assertNotIn("defghijkl", text)
        self.assertEqual(len(self.lines()), 2)

    def test_a_failed_delivery_is_a_warning(self):
        self.server.answer = Failed("HTTP 404", 404, True)
        self.send(issue())
        self.assertEqual(
            self.said, ["Warning: the Slack message could not be delivered (HTTP 404). The scan is complete."])

    def test_after_a_scan(self):
        conn = Connection()
        for demo, load, count in ((True, {"webhook_url": URL}, 0), (False, None, 0), (False, {"webhook_url": URL}, 1)):
            ws = mock.Mock(demo=demo, register=register(issue()), intel=None, scope=None, records={})
            with mock.patch.object(integrations, "load", return_value=load), stand_in(workspace=lambda *_: ws):
                alerts.after_scan(conn, None, "t", "a", NOW, self.server, self.said.append)
            self.assertEqual((len(self.server.sent), self.said), (count, []))


if __name__ == "__main__":
    unittest.main()
