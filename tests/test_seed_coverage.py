"""Does the seed hold every shape of data? A new status, column or limit without a row in tests/seed.py fails here.

The database says what its columns may hold, so a migration is noticed without anybody thinking of this file. What only
the program knows, such as the profiles, is in BRANCHES and comes from the program where it has a list. Conditions on
dates and odd records of the past are in RECORDS.
"""
import ast
import re
import unittest
from pathlib import Path

import seed
import support
from easm import integrations, jobs, pipeline, runs, targets
from easm.recon import assets, limits, model, register, scope, service_history, tickets

A_ROW, NULL, SET = "any row", "NULL", "a value"
# What the seed can't have, and why. An entry that is no longer needed fails too.
NOT_SEEDED = {
    ("platform_stop", "*", A_ROW): "it stops the scans of every customer, and the tests of the others start some",
    ("public_lists", "name", "companies"): "test_api.py shows what happens before it was downloaded, then adds its own",
}
# Checks without a list or a limit, so there is no value to look for.
FREE_FORM = {
    "evidence_key_belongs_to_tenant": "every key of the seed passes it; test_isolation.py tries the others",
    "platform_stop_only_row_check": "it only keeps the table at one row",
}
HELP = "Add a row to tests/seed.py that has it, and an entry to tests/SEED.md that says why."


def audited():
    """Every action that the program writes to the audit log: the names among the arguments of the calls that do."""
    found = set()
    for path in Path(pipeline.__file__).parent.glob("*.py"):
        for call in ast.walk(ast.parse(path.read_text())):
            name = isinstance(call, ast.Call) and getattr(call.func, "id", getattr(call.func, "attr", ""))
            if name in ("audit", "_audit", "change_record"):
                for part in call.args:
                    for text in (part.body, part.orelse) if isinstance(part, ast.IfExp) else (part,):
                        if isinstance(text, ast.Constant) and re.fullmatch("login|[a-z]+(_[a-z]+)+", str(text.value)):
                            found.add(text.value)
    return found


ISSUES = "target_states, jsonb_array_elements(body->'state'->'issues') i"
ASSETS = "target_states, jsonb_array_elements(body->'state'->'assets') a"
TICKETS = "target_records, jsonb_each(body) t WHERE kind='tickets'"
# Values that the program tells apart and no constraint lists: (table, what): (how to read them, all of them).
BRANCHES = {
    ("replay_runs", "status"): ("SELECT status FROM replay_runs", {"running", "failed", "complete"}),
    ("projections", "pipeline"): (f"SELECT CASE pipeline WHEN '{pipeline.VERSION}' THEN 'of today' ELSE 'older' END "
                                  "FROM projections", {"of today", "older"}),
    ("assets", "kind"): ("SELECT kind FROM assets", {"domain", "ip"}),
    ("asset_edges", "relation"): ("SELECT relation FROM asset_edges", {"resolves_to"}),
    ("scan_jobs", "profile"): ("SELECT profile FROM scan_jobs", {*jobs.PROFILES, seed.OLD_PROFILE}),
    ("scan_jobs", "progress.intensity"): ("SELECT coalesce(progress->>'intensity', 'no note') FROM scan_jobs",
                                          {*scope.INTENSITIES, "no note"}),
    ("schedules", "profile"): ("SELECT profile FROM schedules", {*jobs.PROFILES, seed.OLD_PROFILE}),
    ("scan_runs", "manifest.result"): ("SELECT coalesce(manifest->>'result', 'none') FROM scan_runs "
                                       "WHERE purpose='verify'", {*runs.RESULTS, "none"}),
    ("scan_grants", "body.authorization.max_intensity"): (
        "SELECT body->'authorization'->>'max_intensity' FROM scan_grants", set(scope.INTENSITIES)),
    ("scan_grants", "body"): ("SELECT jsonb_object_keys(body) FROM scan_grants", scope.SCOPE_KEYS - {"kind"}),
    ("scan_grants", "body.limits"): ("SELECT jsonb_object_keys(body->'limits') FROM scan_grants", limits.KEYS),
    ("scan_proofs", "token of an operator"): ("SELECT token FROM scan_proofs WHERE method='operator'",
                                              {targets.OPERATOR, targets.FOR_SUPPLIER}),
    ("public_lists", "name"): ("SELECT name FROM public_lists", {"intel", "ranges", "companies"}),
    ("integrations", "ticket system"): ("SELECT kind FROM integrations", set(integrations.TICKETS)),
    ("target_records", "assets.mine"): ("SELECT m.value->>'mine' FROM target_records, jsonb_each(body) m "
                                        "WHERE kind='assets'", {"yes", "no", ""}),
    ("target_records", "tickets.system"): (f"SELECT t.value->>'system' FROM {TICKETS}", {*tickets.SYSTEMS, "demo"}),
    ("target_records", "tickets.told"): (f"SELECT t.value->>'told' FROM {TICKETS}", {"open", "fixed", "accepted"}),
    ("target_states", "issues.status"): (f"SELECT i->>'status' FROM {ISSUES}", {*register.UNRESOLVED, "fixed", "accepted"}),
    ("target_states", "issues.severity"): (f"SELECT i->>'severity' FROM {ISSUES}", set(model.SEVERITIES)),
    ("target_states", "issues.last_check"): (f"SELECT i->'last_check'->>'result' FROM {ISSUES}", set(register.RESULTS)),
    ("target_states", "issues.history"): (
        "SELECT h->>'event' FROM target_states, jsonb_path_query(body, '$.state.issues[*].history[*]') h",
        {"found", "seen", "unseen", "fixed", "returned", "reopened", "accepted", "checked", *register.CHATTER}),
    ("target_states", "assets.mine.state"): (f"SELECT a->'mine'->>'state' FROM {ASSETS}",
                                             {"confirmed", "rejected", "verified", assets.VENDOR, assets.UNSURE}),
    ("target_states", "assets.cloud.verdict"): (f"SELECT a->'cloud'->>'verdict' FROM {ASSETS}",
                                                {"yours", "missing", "dangling", "shared", "unknown"}),
    ("audit_log", "action"): ("SELECT action FROM audit_log", audited()),
}
TLS = "EXISTS (SELECT 1 FROM jsonb_each(body->'snapshot'->'tls') t WHERE {})"
SITES = "body @? '$.snapshot.sites[*][1] ? ({})'"
# Rows that must exist: (table, what it is): the condition. Dates count from now, as the program does.
RECORDS = {
    ("users", "someone without a customer"): "NOT EXISTS (SELECT 1 FROM memberships m WHERE m.user_id=x.id)",
    ("users", "someone with two customers"): "(SELECT count(*) FROM memberships m WHERE m.user_id=x.id) > 1",
    ("users", "no name"): "name=''",
    ("memberships", "an owner who is disabled"): "role='owner' AND (SELECT disabled_at FROM users WHERE id=user_id) < now()",
    ("sessions", "in use"): "expires_at > now() AND last_seen_at > now() - interval '12 hours'",
    ("sessions", "idle for too long"): "expires_at > now() AND last_seen_at < now() - interval '12 hours'",
    ("sessions", "expired"): "expires_at < now()",
    ("login_attempts", "an email that is locked"): "(SELECT count(*) FROM login_attempts o WHERE o.email=x.email "
                                                   "AND o.at > now() - interval '15 minutes') >= 10",
    ("login_attempts", "too old to count"): "at BETWEEN now() - interval '3 days' AND now() - interval '15 minutes'",
    ("login_attempts", "old enough to delete"): "at < now() - interval '1 day'",
    ("login_attempts", "a network of IPv6"): "family(ip)=6 AND masklen(ip)=64",
    ("invitations", "open"): "accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now()",
    ("invitations", "expired"): "accepted_at IS NULL AND revoked_at IS NULL AND expires_at < now()",
    ("invitations", "accepted"): "accepted_at IS NOT NULL",
    ("invitations", "revoked"): "revoked_at IS NOT NULL",
    ("invitations", "open, of an admin who may lose the role"): "invited_by LIKE 'admin@%' AND expires_at > now()",
    ("visits", "still the same one"): "seen_at > now() - interval '8 hours'",
    ("visits", "a while ago"): "seen_at < now() - interval '8 hours'",
    ("tenants", "characters that control a terminal"): r"name ~ '[\x01-\x1f]'",
    ("targets", "without a permission"): "NOT EXISTS (SELECT 1 FROM scan_grants g WHERE (g.tenant,g.target)=(x.tenant,x.id))",
    ("targets", "a name that two customers use"): "(SELECT count(*) FROM targets o WHERE o.id=x.id) > 1 AND NOT demo",
    ("target_records", "a view of exposures"): "kind='workspace' AND body @? '$.*.views.* ? (@.severity.type() == \"string\")'",
    ("target_records", "a view of services"): "kind='workspace' AND body @? 'strict $.*.views.* ? (@.tech.type() == \"array\")'",
    ("services", "a technology with its type and the scan's name"): "body @? 'strict $.tech[*] ? (@.category == \"server\" && @.raw[*] == \"nginx\")'",
    ("scan_grants", "expired"): "(body->'authorization'->>'expires')::date < now()::date",
    ("scan_grants", "replaced by a newer one"): "id < (SELECT max(id) FROM scan_grants g WHERE (g.tenant,g.target)=(x.tenant,x.target))",
    ("scan_grants", "one that can't be read"): "body='{}'",
    ("scan_grants", "louder than the operator allows today"):
        "body->'authorization'->>'max_intensity'='standard' AND (SELECT max_intensity FROM tenants WHERE id=tenant)='passive'",
    ("scan_proofs", "never checked"): "method='dns' AND checked_at IS NULL",
    ("scan_proofs", "failed once and still good"): "verified_at IS NOT NULL AND failed_at IS NOT NULL",
    ("scan_proofs", "lapsed"): "verified_at IS NULL AND failed_at < now() - interval '20 hours'",
    ("scan_proofs", "due"): "(tenant,value) IN (SELECT tenant, value FROM due_proofs())",
    ("scan_proofs", "a network of IPv4"): "value LIKE '%.%/%'",
    ("scan_proofs", "a network of IPv6"): "value LIKE '%:%/%'",
    ("scan_proofs", "a domain that two customers prove"): "method='dns' AND EXISTS (SELECT 1 FROM scan_proofs o "
                                                          "WHERE o.value=x.value AND o.tenant<>x.tenant AND o.token<>x.token)",
    ("scan_stops", "of everything"): "target=''",
    ("scan_stops", "of one target"): "target<>''",
    ("scan_jobs", "asked to end"): "status='running' AND error IS NOT NULL AND lease_until > now()",
    ("scan_jobs", "of a worker that is gone"): "status='running' AND lease_until < now()",
    ("scan_jobs", "never started"): "status='failed' AND started_at IS NULL",
    ("scan_jobs", "loud, and nobody confirmed it"): "profile='full' AND NOT confirmed",
    ("scan_jobs", "of someone who left"): "actor_id IS NOT NULL AND NOT EXISTS "
                                          "(SELECT 1 FROM memberships m WHERE (m.tenant,m.user_id)=(x.tenant,x.actor_id))",
    ("schedules", "due"): "next_at < now()",
    ("schedules", "later"): "next_at > now()",
    ("evidence_objects", "of no run"): "run IS NULL",
    ("evidence_objects", "a scan without events"): "run IS NOT NULL AND kind='events' AND record_count=0",
    ("evidence_objects", "a packed log"): "path LIKE '%.log.%gz'",
    ("evidence_objects", "what a scan left out"): "path='excluded.json'",
    ("scan_runs", "cut off"): "manifest->'cut'='true'",
    ("scan_runs", "ended badly"): "purpose='scan' AND manifest ? 'error'",
    ("scan_runs", "without a file that was refused"): "manifest->'left_out'<>'[]'",
    ("scan_runs", "without a log that was refused"): "manifest->'left_out_logs'='true'",
    ("scan_runs", "in the second of a check"): "EXISTS (SELECT 1 FROM scan_runs c WHERE c.tenant=x.tenant "
        "AND x.purpose='scan' AND c.purpose='verify' AND (c.manifest->>'at')::timestamptz=x.at)",  # ad19ba2
    ("scan_runs", "an issue was closed while it ran"): "EXISTS (SELECT 1 FROM issue_decisions d WHERE d.tenant=x.tenant "
        "AND d.action='close' AND d.decided_at BETWEEN x.at AND (x.manifest->>'ended')::timestamptz)",
    ("scan_runs", "of a profile that is gone"): f"id LIKE '%.{seed.OLD_PROFILE}.%'",
    ("scan_runs", "not in any inventory yet"): "NOT EXISTS (SELECT 1 FROM run_snapshots s WHERE (s.tenant,s.run)=(x.tenant,x.id)) "
                                               "AND NOT EXISTS (SELECT 1 FROM quarantine q WHERE q.tenant=x.tenant)",
    ("run_snapshots", "a source that did not answer"): "body->'health'->'failed'->>'wayback' LIKE '%no response%'",  # 4d176fe
    ("run_snapshots", "software on a port that nothing else names"):
        "EXISTS (SELECT 1 FROM jsonb_array_elements(body->'snapshot'->'tech') t WHERE t->>'url' <> '' AND NOT EXISTS (SELECT 1 FROM "
        "jsonb_array_elements((body->'snapshot'->'ports') || (body->'snapshot'->'sites')) p WHERE p->1->'host' = t->'host'))",
    ("run_snapshots", "something was left out"): "jsonb_array_length(body->'excluded') > 0",  # be18469
    ("run_snapshots", "a certificate that has ended"): TLS.format("(value->>'not_after')::timestamptz < now()"),
    ("run_snapshots", "a certificate that ends soon"):
        TLS.format("(value->>'not_after')::timestamptz BETWEEN now() AND now() + interval '14 days'"),
    ("run_snapshots", "a certificate that is good for long"):
        TLS.format("(value->>'not_after')::timestamptz > now() + interval '60 days'"),
    ("run_snapshots", "a certificate that signed itself"): TLS.format("value->'self_signed'='true'"),
    ("run_snapshots", "a certificate with too many names to keep"): TLS.format("value ? 'more_names'"),
    ("run_snapshots", "a certificate of two services"):
        "(SELECT count(*) > count(DISTINCT value->>'sha256') FROM jsonb_each(body->'snapshot'->'tls'))",
    ("run_snapshots", "a certificate that nobody could read"):
        "body->'snapshot'->'tls_read'='true' AND jsonb_array_length(body->'snapshot'->'silent') > 0",
    ("run_snapshots", "a certificate of an IPv6 address"): TLS.format("value->>'host' LIKE '%:%'"),
    ("run_snapshots", "a certificate that was shown but could not be described"):
        "body->'snapshot'->'tls_read'='true' AND EXISTS (SELECT 1 FROM jsonb_array_elements(body->'snapshot'->'ports') p, "
        "LATERAL (SELECT concat(p->1->>'host', ':443') AS place) q WHERE p->1->'port'='443' "
        "AND NOT body->'snapshot'->'tls' ? place AND NOT body->'snapshot'->'silent' ? place)",
    ("run_snapshots", "a scan that kept no certificates"): "body->'snapshot'->'tls_read'='false'",
    ("run_snapshots", "a name for which dnsx found an address, and one without"):
        "body @? '$.snapshot.lookups.* ? (@ == true)' AND body @? '$.snapshot.lookups.* ? (@ == false)'",
    ("run_snapshots", "only the second site on the port has a picture"):
        SITES.format('@.url == "https://www.everything.example/" && @.screenshot == ""') + " AND " +
        SITES.format('@.url == "http://www.everything.example:443/" && @.screenshot != ""'),
    ("run_snapshots", "aliases in order"): "body @? '$.snapshot.aliases.*[1]'",
    ("run_snapshots", "aliases in an unknown order"): "body @? 'strict $.snapshot.aliases.* ? (@ == null)'",
    ("run_snapshots", "a site that sends people elsewhere"): SITES.format('@.redirect != ""'),
    ("run_snapshots", "a site that names its server and asks for a password"): SITES.format('@.server != "" && @.login == true'),
    ("run_snapshots", "each kind of network"): "body @? '$.snapshot.networks.* ? (@.kind == \"waf\")' AND "
        "body @? '$.snapshot.networks.* ? (@.kind == \"cdn\")' AND body @? '$.snapshot.networks.* ? (@.kind == \"cloud\")'",
    ("run_snapshots", "a place that accepts an old TLS"): "body @? '$.snapshot.protocols.*.versions[*] ? (@ == \"tls10\")'",
    ("quarantine", "a run that can't be read"): "seq=0",
    ("quarantine", "a line that is no JSON"): "reason LIKE 'Expecting%'",
    ("quarantine", "a name with a NUL"): "reason LIKE '%NUL%'",
    ("quarantine", "a name that is too long"): "reason LIKE '%too long%'",
    ("assets", "a name with an underscore"): r"canonical_key LIKE '\_%'",
    ("assets", "a name in punycode"): "canonical_key LIKE 'xn--%'",
    ("assets", "an address of IPv6"): "kind='ip' AND canonical_key LIKE '%:%'",
    ("ownership_decisions", "of an asset that is gone"): "NOT EXISTS (SELECT 1 FROM assets a WHERE (a.tenant,a.id)=(x.tenant,x.asset_id))",
    ("ownership_decisions", "somebody changed their mind"): "EXISTS (SELECT 1 FROM ownership_decisions o WHERE "
        "(o.tenant,o.asset_id)=(x.tenant,x.asset_id) AND o.id<x.id AND o.label<>x.label)",
    ("issue_decisions", "accepted until later"): "action='accept' AND fields->>'until' > now()::date::text AND fields->>'until' < 'a'",
    ("issue_decisions", "accepted until a day that is over"): "action='accept' AND fields->>'until' < now()::date::text",
    ("issue_decisions", "one that would be refused today"): "action='accept' AND NOT fields ? 'reason'",
    ("issue_decisions", "made first and stored last"): "EXISTS (SELECT 1 FROM issue_decisions d WHERE "
        "(d.tenant,d.target)=(x.tenant,x.target) AND d.id<x.id AND d.decided_at>x.decided_at)",
    ("target_records", "a ticket that is only being opened"): "kind='tickets' AND body @? '$.* ? (exists(@.busy) && !exists(@.key))'",
    ("target_records", "a company that was entered"): "kind='family' AND body ? 'entered'",
    ("target_records", "a domain that is not ours"): "kind='family' AND jsonb_array_length(body->'not_ours') > 0",
    ("target_records", "rules that this version refuses"): "kind='rules' AND body->>'text' LIKE '%*%'",
    ("services", "gone"): "NOT present AND body->>'seen'='gone'",
    ("services", "a scan could not see it"): "present AND body->>'seen'='unseen' AND body->>'seen_why'<>''",
    ("services", "ownership that is not judged now"): "ownership='' AND body->>'mine'='' AND body->>'seen'='unseen'",
    ("services", "a change that one scan has shown"): "body @? '$.changes[*].sure ? (@ == false)'",
    ("target_records", "a hidden label of a tracked asset"): "kind='assets' AND body @? '$.* ? (exists(@.hidden) && exists(@.tags))'",
    ("target_records", "a hidden label of an asset that nobody tracks"): "kind='assets' AND body @? '$.* ? (exists(@.hidden) && !exists(@.tags))'",
    ("services", "a label with its reason, and one that somebody hid"):
        "labels <> '{}' AND body @? '$.labels[*].why' AND body @? '$.hidden_labels[*].id'",
    ("target_states", "out of date"): "length(signature)<64",
    ("target_states", "an accepted issue that got worse"): "body @? '$.state.issues[*].history[*].detail ? (@ == \"It became more severe\")'",
    ("target_states", "a \"not ours\" that keeps a host"): "body @? '$.state.excluded[*].keeps[*]'",
    ("target_states", "a rejection of an explicit target"): "body @? '$.state.excluded[*] ? (@.host == \"listed.example\" && @.held == \"\")'",
    ("audit_log", "tags added and dropped"): "action='assets_marked' AND detail ?& '{add,drop}'",
    ("audit_log", "labels hidden and shown"): "action='assets_marked' AND detail ?& '{hide,show}'",
}  # fmt: skip


def needs(definition):
    """[(expression, the value it must have in some row)] of a CHECK constraint, as pg_get_constraintdef writes it."""
    found = []
    for column, values in re.findall(r"\((\w+) = ANY \(ARRAY\[(.*?)\]\)\)", definition):
        found += [(column, value.replace("''", "'")) for value in re.findall(r"'((?:[^']|'')*)'::text", values)]
    for column, value in re.findall(r"\((\w+|length\(\w+\)) [<>]= (\d+)\)", definition):
        found.append((column, value))
    for column, most in re.findall(r"\((\w+) ~ '\^\[[^]]+\]\[[^]]+\]\{0,(\d+)\}\$'::text\)", definition):
        found.append((f"length({column})", str(int(most) + 1)))
    return found


def gaps(conn):
    """{(table, column, value)} of all that is allowed or told apart and in no row."""
    missing, tables = set(), [name for name, in conn.execute(
        "SELECT relname FROM pg_class WHERE relnamespace='easm'::regnamespace AND relkind IN ('r','p') ORDER BY 1")]
    filled = {table for table in tables if conn.execute(f"SELECT EXISTS (SELECT 1 FROM {table})").fetchone()[0]}
    missing |= {(table, "*", A_ROW) for table in tables if table not in filled}

    def look(table, column, expression, value):
        if table in filled and not conn.execute(
                f"SELECT EXISTS (SELECT 1 FROM {table} WHERE ({expression})::text=%s)", (value,)).fetchone()[0]:
            missing.add((table, column, value))

    for table, definition in conn.execute("SELECT conrelid::regclass::text, pg_get_constraintdef(oid) FROM pg_constraint "
                                          "WHERE connamespace='easm'::regnamespace AND contype='c'").fetchall():
        for expression, value in needs(definition):
            look(table, expression, expression, value)
    for table, column, optional, kind in conn.execute(
            "SELECT c.relname, a.attname, NOT a.attnotnull, a.atttypid::regtype::text FROM pg_attribute a "
            "JOIN pg_class c ON c.oid=a.attrelid WHERE c.relnamespace='easm'::regnamespace AND c.relkind IN ('r','p') "
            "AND a.attnum>0 AND NOT a.attisdropped").fetchall():
        for value in (NULL, SET) if optional else ():
            look(table, column, f"CASE WHEN {column} IS NULL THEN '{NULL}' ELSE '{SET}' END", value)
        for value in ("true", "false") if kind == "boolean" else ():
            look(table, column, column, value)
    for (table, column), (query, wanted) in BRANCHES.items():
        there = {value for value, in conn.execute(query)}
        missing |= {(table, column, value) for value in wanted - there}
    for (table, what), condition in RECORDS.items():
        if not conn.execute(f"SELECT EXISTS (SELECT 1 FROM {table} x WHERE {condition})").fetchone()[0]:
            missing.add((table, "a record", what))
    return missing


def told(missing):
    return "".join(f"\n  {table}, {column}: no row has {value!r}" for table, column, value in sorted(missing))


class Reading(unittest.TestCase):
    def test_constraints(self):
        for definition, found in (
                ("CHECK ((kind = ANY (ARRAY['a'::text, 'it''s'::text])))", [("kind", "a"), ("kind", "it's")]),
                ("CHECK (((n >= 6) AND (n <= 2160)))", [("n", "6"), ("n", "2160")]),
                ("CHECK (((email = lower(email)) AND (length(email) <= 254)))", [("length(email)", "254")]),
                ("CHECK ((id ~ '^[a-z0-9][a-z0-9-]{0,62}$'::text))", [("length(id)", "63")]),
                ("CHECK (only_row)", [])):
            with self.subTest(definition):
                self.assertEqual(needs(definition), found)

    def test_actions_are_found_in_the_program(self):
        self.assertLessEqual({"login", "ticket_opened", "ticket_updated", "assets_marked", "projection_promoted"}, audited())


@support.needs_postgres
class Seed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg

        cls.enterClassContext(support.seeded())
        cls.conn = cls.enterClassContext(psycopg.connect(support.database()["admin"], autocommit=True,
                                                         options="-c search_path=easm,public"))

    def test_every_shape_has_a_row(self):
        missing = gaps(self.conn)
        if new := missing - NOT_SEEDED.keys():
            self.fail(f"the seed lacks data that the program can meet:{told(new)}\n{HELP}")
        if old := NOT_SEEDED.keys() - missing:
            self.fail(f"NOT_SEEDED lists what is seeded or no longer exists, so remove it there: {sorted(old)}")

    def test_every_constraint_is_understood(self):
        found = {name: definition for name, definition in self.conn.execute(
            "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE connamespace='easm'::regnamespace AND contype='c'")}
        unread = {name for name, definition in found.items() if not needs(definition)}
        self.assertEqual(unread, FREE_FORM.keys(), "teach `needs` to read the constraint, or say in FREE_FORM why not")

    def test_a_missing_shape_is_noticed(self):
        """Each change takes something away or allows something new, and must be reported under its name."""
        for change, missing in (
                ("ALTER TABLE scan_jobs DROP CONSTRAINT scan_jobs_status_check, ADD CONSTRAINT scan_jobs_status_check "
                 "CHECK (status IN ('queued','running','done','failed','stopped','paused'))", ("scan_jobs", "status", "paused")),
                ("ALTER TABLE targets ADD COLUMN paused_at timestamptz", ("targets", "paused_at", SET)),
                ("ALTER TABLE targets ADD COLUMN hidden boolean NOT NULL DEFAULT false", ("targets", "hidden", "true")),
                ("CREATE TABLE easm.later(id int)", ("later", "*", A_ROW)),
                ("ALTER TABLE schedules DROP CONSTRAINT schedules_every_hours_check, ADD CHECK (every_hours BETWEEN 1 AND 2160)",
                 ("schedules", "every_hours", "1")),
                ("DELETE FROM integrations WHERE kind='servicenow'", ("integrations", "kind", "servicenow")),
                ("DELETE FROM sessions WHERE expires_at < now()", ("sessions", "a record", "expired")),
                ("DELETE FROM replay_runs WHERE status='failed'", ("replay_runs", "status", "failed"))):
            with self.subTest(missing), self.conn.transaction(force_rollback=True):
                self.conn.execute(change)
                self.assertIn(missing, gaps(self.conn) - NOT_SEEDED.keys())
                self.assertIn(f"{missing[0]}, {missing[1]}: no row has {missing[2]!r}", told([missing]))

    def test_a_service_is_gone_and_another_not_seen(self):
        """By the rules, from the scans, and so in the table, where most rows are written by hand."""
        found = self.conn.execute("SELECT DISTINCT ON (run) body FROM run_snapshots WHERE tenant=%s AND target='everything' "
                                  "ORDER BY run, projection DESC", (seed.SHAPES,)).fetchall()
        told = service_history.history([register.Run(model.Snapshot.from_json(body["snapshot"]), body["health"], body["complete"])
                                        for body, in found])
        self.assertEqual({name: (told[f"{name}.everything.example", 443]["seen"], told[f"{name}.everything.example", 443]["seen_why"])
                          for name in ("removed", "missed")},
                         {"removed": ("gone", "The standard scan found no address for removed.everything.example"),
                          "missed": ("unseen", "The scan did not find missed.everything.example")})
        self.assertEqual(self.conn.execute("SELECT host, present, body->>'seen' FROM services WHERE tenant=%s AND host LIKE ANY(%s) "
                                           "ORDER BY host", (seed.SHAPES, ["removed.%", "missed.%"])).fetchall(),
                         [("missed.everything.example", True, "unseen"), ("removed.everything.example", False, "gone")])

    def test_the_manifest_names_every_target(self):
        text = (Path(__file__).with_name("SEED.md")).read_text()
        for target, in self.conn.execute("SELECT id FROM targets WHERE tenant=%s", (seed.SHAPES,)):
            self.assertIn(f"`{target}`", text)
