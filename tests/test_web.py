"""The web service against a real PostgreSQL: who gets in, who sees what, and how it refuses."""
import asyncio
import contextlib
import io
import json
import os
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

import fastapi.routing
import psycopg
from argon2 import PasswordHasher
from cryptography.fernet import Fernet
from psycopg_pool import PoolTimeout
from starlette.testclient import TestClient

import support
from easm import accounts, db, demo, inventory, replay, state, targets, web
from easm.evidence import LocalEvidence, digest, encode

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
URL = "http://127.0.0.1:8080"
PASSWORD = "correct horse battery"
JSON = {"Content-Type": "application/json"}
TENANT = "/api/tenants/{tenant}"
PUBLIC = {"/api/auth/login", "/api/auth/logout", "/api/auth/invitations/accept"}
TARGET, ISSUE = "/targets/{target}", "/targets/{target}/issues/{issue}"
PERMISSION = {"authorization": {"granted_by": "Jo", "expires": "2099-01-01"}, "targets": ["northwind-robotics.example"]}
# Every tenant route: the least role, a valid body, and the answer. In this order each one succeeds on fresh data.
ROUTES = {
    ("GET", "/targets"): ("viewer", None, 200),
    ("GET", "/executive"): ("viewer", None, 200),
    ("POST", "/executive/visit"): ("viewer", {}, 200),
    ("GET", TARGET): ("viewer", None, 200),
    ("GET", TARGET + "/state"): ("viewer", None, 200),
    ("GET", TARGET + "/affected"): ("viewer", None, 200),
    ("GET", TARGET + "/export/{file}"): ("viewer", None, 200),
    ("GET", TARGET + "/shots/{run}/{file:path}"): ("viewer", None, 200),
    ("GET", "/jobs"): ("viewer", None, 200),
    ("POST", ISSUE): ("analyst", {"action": "assign", "owner": "Sam"}, 200),
    ("POST", ISSUE + "/verify"): ("analyst", {}, 202),
    ("POST", ISSUE + "/ticket"): ("analyst", {}, 200),
    ("POST", TARGET + "/assets"): ("analyst", {"hosts": ["www.northwind-robotics.example"], "tags": ["x"]}, 200),
    ("POST", TARGET + "/domains"): ("analyst", {"domain": "bramblelabs.example", "ours": False}, 200),
    ("POST", TARGET + "/companies"): ("analyst", {"action": "enter", "name": "New", "domains": "new.example"}, 200),
    ("POST", TARGET + "/owners"): ("analyst", {"what": "tag:x", "owner": "Sam"}, 200),
    ("POST", TARGET + "/cloud"): ("analyst", {"export": json.dumps({"Addresses": [{"PublicIp": "192.0.2.99"}]})}, 200),
    ("POST", TARGET + "/ask"): ("analyst", {"question": "What should I fix first, and why?"}, 200),
    ("POST", "/stop"): ("analyst", {}, 200),
    ("POST", "/resume"): ("admin", {}, 200),
    ("POST", TARGET + "/scan"): ("admin", {"profile": "passive"}, 202),
    ("POST", TARGET + "/schedule"): ("admin", {"profile": "passive", "every_hours": 24}, 200),
    ("GET", TARGET + "/rules"): ("admin", None, 200),
    ("POST", TARGET + "/rules"): ("admin", {"text": ""}, 200),
    ("PUT", TARGET + "/permission"): ("admin", {"permission": PERMISSION}, 200),
    ("POST", TARGET + "/additions"): ("admin", {"host": "added.example"}, 200),
    ("DELETE", TARGET): ("admin", None, 200),
    ("POST", "/targets"): ("admin", {"id": "fresh", "permission": PERMISSION}, 201),
    ("GET", "/proofs"): ("admin", None, 200),
    ("POST", "/proofs"): ("admin", {"value": "new.example"}, 200),
    ("POST", "/proofs/check"): ("admin", {"value": "new.example"}, 200),
    ("GET", "/integrations"): ("admin", None, 200),
    ("PUT", "/integrations/{kind}"): ("admin", {"fields": {"repository": "a/b", "token": "t"}}, 200),
    ("DELETE", "/integrations/{kind}"): ("admin", None, 200),
    ("GET", ""): ("viewer", None, 200),
    ("GET", "/members"): ("viewer", None, 200),
    ("GET", "/projections"): ("viewer", None, 200),
    ("GET", "/projections/{projection}/compare"): ("viewer", None, 200),
    ("GET", "/projections/{projection}/quarantine"): ("viewer", None, 200),
    ("GET", "/assets"): ("viewer", None, 200),
    ("GET", "/assets/{asset}"): ("viewer", None, 200),
    ("POST", "/assets/{asset}/decision"): ("analyst", {"label": "owned", "reason": "ours"}, 200),
    ("GET", "/audit"): ("admin", None, 200),
    ("GET", "/invitations"): ("admin", None, 200),
    ("POST", "/invitations"): ("admin", {"email": "new@example.test", "role": "viewer"}, 201),
    ("DELETE", "/invitations/{invitation}"): ("admin", None, 200),
    ("PATCH", "/members/{user}"): ("admin", {"role": "analyst"}, 200),
    ("DELETE", "/members/{user}"): ("admin", None, 200),
    ("POST", "/projections/{projection}/promote"): ("admin", {"allow_quarantine": True}, 200),
}


CHANGES_NOTHING = {TARGET + "/ask"}
QUERY = {TARGET + "/affected": "?q=nginx"}


def address(path, ids):
    """The address of a line in ROUTES. Tickets and answers without another server need a demo target."""
    if path.endswith(("/ask", "/ticket")):
        ids = {**ids, "target": ids["demo"], "issue": ids["demo_issue"]}
    path = path.replace(":path}", "}")
    file = ids.get("shot") if "shots" in path else "issues.csv"
    return (TENANT + path).format(**ids, file=file) + QUERY.get(path, "")


def load(name):
    return [json.loads(line) for line in (EXAMPLES / name).read_text().splitlines() if line.strip()]


def routes(app):
    """Every route with its full path. `app.routes` alone hides those of included routers in newer FastAPI."""
    return list(getattr(fastapi.routing, "iter_route_contexts", iter)(app.routes))


def calls(dependant):
    """Every function that runs before the endpoint."""
    for d in dependant.dependencies:
        yield d.call
        yield from calls(d)


@support.needs_postgres
class WebCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cheap = mock.patch.object(accounts, "hasher", PasswordHasher(time_cost=1, memory_cost=8, parallelism=1))
        cheap.start()
        cls.addClassCleanup(cheap.stop)
        cls.folder = cls.enterClassContext(tempfile.TemporaryDirectory())
        cls.dsn = support.database()
        cls.enterClassContext(mock.patch.dict(os.environ, {"EASM_SECRET_KEY": Fernet.generate_key().decode()}))
        for name in ("EASM_ANALYST_URL", "EASM_ANALYST_MODEL"):
            os.environ.pop(name, None)
        # Nothing here may ask a real DNS server.
        cls.enterClassContext(mock.patch.object(targets, "look_up", lambda value: lambda name: []))
        cls.app = web.create_app(app_dsn=cls.dsn["app"], auth_dsn=cls.dsn["auth"], public_url=URL,
                                 store=LocalEvidence(cls.folder))
        cls.enterClassContext(TestClient(cls.app, base_url=URL))  # keeps the pools open
        cls.admin = cls.enterClassContext(psycopg.connect(cls.dsn["admin"], autocommit=True))

    def browser(self, **headers):
        return TestClient(self.app, base_url=URL, headers={**JSON, **headers})

    def person(self, tenant, role, email=None):
        """A signed-in browser of a new member. Its `id` and `email` say whose."""
        email = email or f"{role}-{uuid.uuid4().hex[:8]}@example.test"
        token = accounts.operator_invite(self.admin, tenant, email, role)["token"]
        browser = self.browser()
        account = {"token": token, "name": role, "password": PASSWORD}
        answer = browser.post("/api/auth/invitations/accept", json=account)
        self.assertEqual(answer.status_code, 200, answer.text)
        browser.id, browser.email = answer.json()["user"]["id"], email
        return browser

    def build(self, tenant, *files, promote=False):
        """Evidence and a projection, made the way the command line makes them."""
        with contextlib.closing(db.connect(self.dsn["app"], tenant)) as conn:
            store = LocalEvidence(self.folder)
            for file in files:
                records = load(file)
                key, data = f"tenants/{tenant}/runs/t/events/{file}.gz", encode(records)
                replay.register(conn, tenant, key, store.put(key, data), digest(data), len(records))
            projection = replay.start(conn, tenant)
            replay.run(conn, store, tenant, projection)
            if promote:
                replay.promote(conn, tenant, projection, allow_quarantine=True)
        return projection

    def companies(self, tenant):
        """The demo's targets, of which the first is made a real one with proof: what to put into the paths."""
        with contextlib.closing(psycopg.connect(self.dsn["admin"], autocommit=True)) as conn:
            conn.execute("SET search_path=easm,public")
            demo.create(conn, LocalEvidence(self.folder), tenant)
            conn.execute("UPDATE targets SET demo=false WHERE tenant=%s AND id=%s", (tenant, "northwind-robotics"))
        with db.scope(self.app.state.app_pool, tenant=tenant) as conn:
            found = {name: state.state(conn, LocalEvidence(self.folder), tenant, name)
                     for name in ("northwind-robotics", "quillfeather-freight")}
        real, made_up = found.values()
        quiet = next(i for i in real["issues"] if i["status"] == "open" and i["profile"] == "standard")
        src = next(part for part in json.dumps(real["assets"]).split('"') if "/shots/" in part)
        run, _, shot = src.partition("/shots/")[2].partition("/")
        return {"target": "northwind-robotics", "issue": quiet["id"], "run": run, "shot": shot, "kind": "github",
                "demo": "quillfeather-freight", "demo_issue": made_up["issues"][0]["id"]}

    def customer(self):
        """A tenant with data of every kind: (tenant, what to put into the paths of ROUTES)."""
        tenant = support.new_tenant()
        self.build(tenant, "events.jsonl", "late-evidence.jsonl", promote=True)
        ids = self.companies(tenant)
        with contextlib.closing(psycopg.connect(self.dsn["admin"], autocommit=True)) as conn:
            conn.execute("UPDATE easm.target_records SET body=body || %s WHERE tenant=%s AND target=%s AND kind='assets'",
                         ('{"added.example": {"mine": "yes", "tags": [], "at": ""}}', tenant, ids["target"]))
            conn.execute("INSERT INTO easm.scan_proofs(tenant, value, token, checked_at, verified_at) "
                         "VALUES(%s,'added.example','x',now(),now())", (tenant,))
        projection = self.build(tenant)
        asset, = self.admin.execute("SELECT id FROM easm.assets WHERE projection=%s LIMIT 1", (projection,)).fetchone()
        invitation = accounts.operator_invite(self.admin, tenant, "invited@example.test", "viewer")["id"]
        self.admin.execute(
            "INSERT INTO easm.ownership_decisions(tenant, asset_id, label, actor, reason) "
            "VALUES(%s,%s,'owned','x','y')", (tenant, asset))
        return tenant, {**ids, "tenant": tenant, "projection": projection, "asset": asset, "invitation": invitation,
                        "user": self.person(tenant, "viewer").id}

    def state(self, tenant):
        """A checksum of every table's rows of the tenant, but for the cache that reading fills."""
        tables = self.admin.execute(
            "SELECT table_name::text FROM information_schema.columns WHERE table_schema='easm' "
            "AND column_name='tenant' AND table_name<>'target_states' ORDER BY 1").fetchall()
        self.assertGreater(len(tables), 20)
        part = "SELECT '{0}', md5(string_agg(x::text, ' ' ORDER BY x::text)) FROM easm.{0} x WHERE {1}=%(tenant)s"
        parts = [part.format(t, "tenant") for t, in tables] + [part.format("tenants", "id")]
        return dict(self.admin.execute(" UNION ALL ".join(parts), {"tenant": tenant}).fetchall())

    def assertRefused(self, answer, status, code):
        self.assertEqual(answer.status_code, status, answer.text)
        self.assertEqual(answer.json().keys(), {"error", "message"})
        self.assertEqual(answer.json()["error"], code)
        self.assertEqual(answer.headers["cache-control"], "no-store")


class Journey(WebCase):
    def test_from_the_invitation_to_the_audit_log(self):
        tenant = support.new_tenant()
        first = self.build(tenant, "events.jsonl", promote=True)
        token = accounts.operator_invite(self.admin, tenant, "Owner@Journey.test")["token"]
        browser = self.browser()
        joined = browser.post("/api/auth/invitations/accept", json={"token": token, "name": "Jo", "password": PASSWORD})
        self.assertEqual(joined.status_code, 200, joined.text)
        self.assertEqual(joined.json()["tenants"], [{"id": tenant, "name": tenant.title(), "role": "owner"}])
        user = joined.json()["user"]
        self.assertEqual((user["email"], user["name"]), ("owner@journey.test", "Jo"))
        self.assertEqual(browser.get("/api/auth/me").json(), joined.json())

        old = browser.cookies["easm"]
        self.assertEqual(browser.post("/api/auth/logout").status_code, 200)
        self.assertNotIn("easm", browser.cookies)
        self.assertRefused(browser.get("/api/auth/me"), 401, "signed_out")
        self.assertRefused(browser.get("/api/auth/me", headers={"Cookie": f"easm={old}"}), 401, "signed_out")
        signed_in = browser.post("/api/auth/login", json={"email": "owner@journey.test", "password": PASSWORD})
        self.assertEqual(signed_in.json(), joined.json())

        base = f"/api/tenants/{tenant}"
        self.assertEqual(browser.get(base).json(), {"id": tenant, "name": tenant.title(), "role": "owner",
                                                    "active_projection": first})
        page = browser.get(base + "/assets", params={"limit": 2}).json()
        rest = browser.get(base + "/assets", params={"limit": 2, "after": page["next"]}).json()
        found = page["assets"] + rest["assets"]
        self.assertEqual((page["projection"], len(found), rest["next"]), (first, 3, None))
        self.assertEqual({a["kind"] for a in browser.get(base + "/assets?kind=ip").json()["assets"]}, {"ip"})
        asset = next(a for a in found if a["key"] == "example.test")
        self.assertEqual(asset["ownership"], "unreviewed")
        decided = browser.post(f"{base}/assets/{asset['id']}/decision", json={"label": "owned", "reason": "our zone"})
        self.assertEqual(decided.status_code, 200, decided.text)
        shown = browser.get(f"{base}/assets/{asset['id']}").json()
        self.assertEqual((shown["ownership"], shown["decisions"][0]["actor"], shown["decisions"][0]["reason"]),
                         ("owned", "owner@journey.test", "our zone"))
        self.assertEqual(shown["edges"][0]["relation"], "resolves_to")

        second = self.build(tenant, "late-evidence.jsonl")
        self.assertEqual(browser.get(base + "/projections").json()["projections"][0]["id"], second)
        self.assertEqual(browser.get(f"{base}/projections/{second}/compare").json()["candidate"]["quarantine"], 1)
        self.assertEqual(len(browser.get(f"{base}/projections/{second}/quarantine").json()["records"]), 1)
        promote = f"{base}/projections/{second}/promote"
        self.assertRefused(browser.post(promote), 409, "not_promotable")
        self.assertRefused(browser.post(promote, json={"allow_quarantine": "yes"}), 422, "invalid")
        self.assertEqual(browser.post(promote, json={"allow_quarantine": True}).json(), {"active_projection": second})
        self.assertEqual(browser.get(base).json()["active_projection"], second)

        entries = browser.get(base + "/audit").json()["entries"]
        self.assertEqual([(e["action"], e["actor"]) for e in entries], [
            ("projection_promoted", "owner@journey.test"), ("asset_decided", "owner@journey.test"),
            ("member_joined", "owner@journey.test"), ("member_invited", "operator"),
            ("projection_promoted", "operator")])
        ids = self.admin.execute("SELECT DISTINCT actor_id::text FROM easm.audit_log WHERE tenant=%s AND actor=%s",
                                 (tenant, "owner@journey.test")).fetchall()
        self.assertEqual(ids, [(user["id"],)])

    def test_inviting_and_managing_members(self):
        tenant = support.new_tenant()
        owner, base = self.person(tenant, "owner"), f"/api/tenants/{tenant}"
        made = owner.post(base + "/invitations", json={"email": "colleague@example.test", "role": "analyst"}).json()
        self.assertEqual(made["url"], f"{URL}/#/invite/{made['token']}")
        self.assertEqual([i["id"] for i in owner.get(base + "/invitations").json()["invitations"]], [made["id"]])
        self.assertNotIn(made["token"], owner.get(base + "/invitations").text + owner.get(base + "/audit").text)
        # Signed in as someone else
        accept = "/api/auth/invitations/accept"
        self.assertRefused(owner.post(accept, json={"token": made["token"]}), 403, "wrong_account")
        new = self.browser()
        for body, status, code in [({"token": "wrong"}, 404, "bad_invitation"),
                                   ({"token": made["token"]}, 422, "weak_password"),
                                   ({"token": made["token"], "password": "short"}, 422, "weak_password")]:
            self.assertRefused(new.post(accept, json=body), status, code)
        self.assertEqual(new.post(accept, json={"token": made["token"], "password": PASSWORD}).status_code, 200)
        # A second tenant: the account exists, so it needs the session
        other = support.new_tenant()
        token = accounts.operator_invite(self.admin, other, "colleague@example.test", "viewer")["token"]
        self.assertRefused(self.browser().post(accept, json={"token": token}), 409, "sign_in_first")
        joined = new.post(accept, json={"token": token})
        self.assertEqual({t["id"]: t["role"] for t in joined.json()["tenants"]}, {tenant: "analyst", other: "viewer"})
        self.assertRefused(owner.delete(f"{base}/members/{owner.id}"), 409, "last_owner")

    def test_a_removed_member_is_out_at_once(self):
        tenant = support.new_tenant()
        owner, viewer = self.person(tenant, "owner"), self.person(tenant, "viewer")
        base = f"/api/tenants/{tenant}"
        self.assertEqual(viewer.get(base).status_code, 200)
        self.assertEqual(owner.patch(f"{base}/members/{viewer.id}", json={"role": "admin"}).status_code, 200)
        self.assertEqual(viewer.get(base + "/audit").status_code, 200)
        self.assertEqual(owner.delete(f"{base}/members/{viewer.id}").status_code, 200)
        self.assertRefused(viewer.get(base), 404, "not_found")
        self.assertEqual(viewer.get("/api/auth/me").json()["tenants"], [])

    def test_a_viewer_can_leave(self):
        tenant = support.new_tenant()
        viewer = self.person(tenant, "viewer")
        self.assertEqual(viewer.delete(f"/api/tenants/{tenant}/members/{viewer.id}").status_code, 200)
        self.assertRefused(viewer.get(f"/api/tenants/{tenant}"), 404, "not_found")

    def test_a_disabled_account_is_out_at_once(self):
        viewer = self.person(support.new_tenant(), "viewer")
        accounts.operator_set_disabled(self.admin, viewer.email, True)
        self.assertRefused(viewer.get("/api/auth/me"), 401, "signed_out")

    def test_password_change_ends_other_sessions(self):
        here = self.person(support.new_tenant(), "viewer")
        there = self.browser()
        there.post("/api/auth/login", json={"email": here.email, "password": PASSWORD})
        new = PASSWORD + " staple"
        for current, wanted, status, code in [("wrong", new, 403, "bad_credentials"),
                                              (PASSWORD, "short", 422, "weak_password")]:
            answer = here.post("/api/auth/password", json={"current": current, "new": wanted})
            self.assertRefused(answer, status, code)
        self.assertEqual(here.post("/api/auth/password", json={"current": PASSWORD, "new": new}).status_code, 200)
        self.assertEqual(here.get("/api/auth/me").status_code, 200)
        self.assertRefused(there.get("/api/auth/me"), 401, "signed_out")


class Isolation(WebCase):
    @classmethod
    def victim(cls):
        """One customer for all the tests in which nobody may change it."""
        if "_victim" not in cls.__dict__:
            cls._victim = cls().customer()
        return cls._victim

    def test_every_route_is_guarded(self):
        seen = set()
        page = web.packaged(web.UI)
        for route in routes(self.app):
            before = list(calls(route.dependant))
            if route.path == "/healthz":
                continue
            if route.path in page:  # files that come with the program, the same for everyone
                self.assertLessEqual(route.methods, {"GET", "HEAD"})
                continue
            self.assertTrue(route.path.startswith("/api/"), route.path)
            if route.path not in PUBLIC:
                self.assertIn(web.signed_in, before, route.path)
            if not route.path.startswith("/api/auth/"):
                self.assertTrue(route.path.startswith(TENANT), route.path)
                self.assertIn(web.membership, before, route.path)
                role = max((c.role for c in before if hasattr(c, "role")), key=accounts.ROLES.index)
                for method in route.methods:
                    seen.add((method, route.path.removeprefix(TENANT)))
                    if (method, route.path) != ("DELETE", TENANT + "/members/{user}"):  # or yourself
                        self.assertEqual(role, ROUTES[method, route.path.removeprefix(TENANT)][0], route.path)
        self.assertEqual(seen, set(ROUTES))  # a new route needs a line there, and so gets the tests below
        self.assertEqual([d.dependency for d in web.tenant_routes.dependencies], [web.membership])

    def test_signed_out_gets_nothing(self):
        tenant, ids = self.victim()
        before = self.state(tenant)
        for route in routes(self.app):
            if route.path in PUBLIC or not route.path.startswith("/api/"):
                continue
            for method in route.methods:
                for cookie in ({}, {"Cookie": "easm=" + "x" * 43}, {"Cookie": b'easm="\xff\\000"'}):
                    with self.subTest(method=method, path=route.path):
                        path = route.path.removeprefix(TENANT) if route.path.startswith(TENANT) else None
                        url = route.path if path is None else address(path, ids)
                        answer = self.browser(**cookie).request(method, url)
                        self.assertRefused(answer, 401, "signed_out")
        self.assertEqual(self.state(tenant), before)

    def test_another_tenant_does_not_exist(self):
        """The owner of one tenant, on every address of another, with IDs that are really there."""
        tenant, ids = self.victim()
        stranger = self.person(support.new_tenant(), "owner")
        before = self.state(tenant)
        for (method, path), (_, body, _) in ROUTES.items():
            answers = set()
            for t in (tenant, "no-such-tenant", "BAD_ID", "x" * 100, "%00", "a'--"):
                with self.subTest(method=method, path=path, tenant=t):
                    answer = stranger.request(method, address(path, {**ids, "tenant": t}), json=body)
                    self.assertRefused(answer, 404, "not_found")
                    answers.add((answer.text, tuple(sorted(answer.headers.items()))))
            self.assertEqual(len(answers), 1)
        self.assertEqual(self.state(tenant), before)

    def test_ids_of_another_tenant_do_not_work_in_your_own(self):
        tenant, ids = self.victim()
        own = support.new_tenant()
        self.build(own, "events.jsonl", promote=True)
        stranger = self.person(own, "owner")
        before = self.state(tenant)
        for (method, path), (_, body, _) in ROUTES.items():
            # An asset's ID follows from its name, so both have it. Kinds of integrations are the same for all.
            if "{" not in path or "{asset}" in path or "{kind}" in path:
                continue
            with self.subTest(method=method, path=path):
                answer = stranger.request(method, address(path, {**ids, "tenant": own}), json=body)
                self.assertRefused(answer, 404, "not_found")
        for path in ("/assets", f"/assets/{ids['asset']}"):
            answer = stranger.get(f"/api/tenants/{own}{path}?projection={ids['projection']}")
            self.assertRefused(answer, 404, "not_found")
        self.assertRefused(stranger.get(f"/api/tenants/{own}/jobs?target={ids['target']}"), 404, "not_found")
        for path in ("/stop", "/resume"):
            answer = stranger.post(f"/api/tenants/{own}{path}", json={"target": ids["target"]})
            self.assertRefused(answer, 404, "not_found")
        self.assertEqual(self.state(tenant), before)

    def try_everything(self, role):
        tenant, ids = self.customer()
        person = self.person(tenant, role)
        before = self.state(tenant)
        for (method, path), (least, body, status) in ROUTES.items():
            with self.subTest(role=role, method=method, path=path):
                answer = person.request(method, address(path, ids), json=body)
                allowed, after = accounts.allows(role, least), self.state(tenant)
                if allowed:
                    self.assertEqual(answer.status_code, status, answer.text)
                else:
                    self.assertRefused(answer, 403, "forbidden")
                if method == "GET" or path in CHANGES_NOTHING or not allowed:
                    self.assertEqual(after, before)
                else:
                    self.assertNotEqual(after, before)
                before = after

    def test_what_a_viewer_may_do(self):
        self.try_everything("viewer")

    def test_what_an_analyst_may_do(self):
        self.try_everything("analyst")

    def test_what_an_admin_may_do(self):
        self.try_everything("admin")

    def test_what_an_owner_may_do(self):
        # Another customer has targets, issues and runs of the same names.
        neighbour, _ = self.victim()
        before = self.state(neighbour)
        self.try_everything("owner")
        self.assertEqual(self.state(neighbour), before)


class Requests(WebCase):
    def setUp(self):
        self.tenant = support.new_tenant()
        self.owner = self.person(self.tenant, "owner")
        self.base = f"/api/tenants/{self.tenant}"

    def test_cross_site_changes_are_refused(self):
        for headers in ({"Origin": "https://evil.test"}, {"Origin": "null"}, {"Origin": URL + ".evil.test"},
                        {"Origin": "http://127.0.0.1:9999"}, {"Origin": ""}, {"Sec-Fetch-Site": "cross-site"}):
            for method, path in (("POST", "/api/auth/logout"), ("DELETE", f"{self.base}/members/{self.owner.id}"),
                                 ("PATCH", f"{self.base}/members/{self.owner.id}"), ("POST", "/api/auth/login")):
                with self.subTest(headers=headers, path=path):
                    self.assertRefused(self.owner.request(method, path, headers=headers), 403, "cross_site")
        self.assertEqual(self.owner.get("/api/auth/me").status_code, 200)
        self.assertEqual(self.owner.post("/api/auth/logout", headers={"Origin": URL, "Sec-Fetch-Site": "same-origin"})
                         .status_code, 200)

    def test_changes_must_be_json_even_without_a_body(self):
        plain = TestClient(self.app, base_url=URL, cookies=dict(self.owner.cookies))
        for kind in (None, "text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x",
                     "text/plain; application/json"):
            headers = {"Content-Type": kind} if kind else {}
            for method, path in (("POST", "/api/auth/logout"), ("DELETE", f"{self.base}/members/{self.owner.id}"),
                                 ("POST", "/api/auth/login"), ("POST", "/nowhere")):
                with self.subTest(kind=kind, path=path):
                    self.assertRefused(plain.request(method, path, headers=headers, content=b""), 415, "not_json")
        good = {"Content-Type": "Application/JSON; charset=utf-8"}
        self.assertEqual(plain.post("/api/auth/logout", headers=good).status_code, 200)

    def test_unknown_hosts_are_refused(self):
        for host in ("evil.test", "127.0.0.1.evil.test", "", "evil.test:8080", "127.0.0.1@evil.test", "localhost:8080"):
            with self.subTest(host=host):
                self.assertRefused(self.owner.get("/api/auth/me", headers={"Host": host}), 400, "bad_host")
        self.assertEqual(self.owner.get("/healthz", headers={"Host": "localhost"}).json(), {"status": "ok"})
        self.assertRefused(self.owner.get("/healthz", headers={"Host": "evil.test"}), 400, "bad_host")

    def test_large_bodies_are_refused(self):
        body = json.dumps({"email": "a@b.test", "password": "x" * web.BODY_LIMIT}).encode()
        login = "/api/auth/login"
        self.assertRefused(self.browser().post(login, content=body), 413, "too_large")
        chunks = (body[i:i + 1000] for i in range(0, len(body), 1000))
        answer = self.browser().post(login, content=chunks)
        self.assertNotIn("content-length", answer.request.headers)
        self.assertRefused(answer, 413, "too_large")
        self.assertRefused(self.browser().post(login, content=body[:web.BODY_LIMIT - 2] + b'"}'), 422, "invalid")

    def test_input_is_never_echoed(self):
        secret = "hunter2-hunter2"
        login = "/api/auth/login"
        for body in ({"email": "a@b.test", "password": [secret]}, {"email": "a@b.test", "password": secret * 100},
                     {"email": "a@b.test", "password": secret, secret: secret}, {"password": secret}, [secret], secret,
                     {"email": {secret: 1}, "password": secret}, {"email": "a@b.test", "password": secret}):
            answer = self.browser().post(login, json=body)
            with self.subTest(body=body):
                self.assertIn(answer.status_code, (401, 422))
                self.assertNotIn(secret, answer.text)
        for content in (b'{"password": "' + secret.encode(), secret.encode(), b"\xff" + secret.encode(), b"",
                        b"[" * 60000):
            answer = self.browser().post(login, content=content)
            self.assertIn(answer.status_code, (400, 422))
            self.assertEqual(answer.json().keys(), {"error", "message"})
            self.assertNotIn(secret, answer.text)
        answer = self.browser().post(login, json={"password": 1, "extra": 2})
        self.assertRefused(answer, 422, "invalid")
        self.assertEqual(answer.json()["message"], "Check: email, password. There are unknown fields.")

    def test_malformed_values_are_never_a_crash(self):
        huge = "9" * 30
        for method, path, body in [
                ("GET", f"/projections/{huge}/compare", None), ("GET", "/projections/0/compare", None),
                ("GET", "/projections/x/quarantine", None), ("GET", f"/projections/{2**63 - 1}/compare", None),
                ("POST", f"/projections/{huge}/promote", {}), ("POST", f"/projections/{2**63 - 1}/promote", {}),
                ("DELETE", "/members/not-a-uuid", None), ("DELETE", f"/members/{uuid.uuid4()}", None),
                ("PATCH", "/members/1", {"role": "admin"}), ("DELETE", "/invitations/1", None),
                ("PATCH", f"/members/{self.owner.id}", {"role": "king"}),
                ("GET", "/assets/%00", None), ("GET", "/assets/none", None), ("GET", "/assets?q=%00", None),
                ("GET", "/assets?kind=%00", None), ("GET", "/assets?after=!!", None), ("GET", "/assets?limit=x", None),
                ("GET", f"/assets?projection={huge}", None), ("GET", "/audit?before=zzz", None),
                ("GET", "/audit?before=%00", None),
                ("POST", "/assets/none/decision", {"label": "owned", "reason": "x"}),
                ("POST", "/assets/none/decision", {"label": "mine", "reason": "x"}),
                ("POST", "/assets/none/decision", {"label": "owned", "reason": "\0"}),
                ("POST", "/invitations", {"email": "\0@b.test", "role": "viewer"}),
                ("POST", "/invitations", {"email": "a@b.test", "role": "viewer", "tenant": "x"})]:
            with self.subTest(method=method, path=path, body=body):
                answer = self.owner.request(method, self.base + path, json=body)
                self.assertIn(answer.status_code, (404, 422), answer.text)
                self.assertEqual(answer.json().keys(), {"error", "message"})
        self.assertEqual(self.owner.get(f"{self.base}/assets?limit={huge}").status_code, 200)

    def test_framework_errors_have_the_same_shape(self):
        self.assertRefused(self.owner.get("/api/nothing"), 404, "not_found")
        self.assertRefused(self.owner.get("/healthz/"), 404, "not_found")
        self.assertRefused(self.owner.put(self.base), 405, "method_not_allowed")
        self.assertRefused(self.owner.get("/api/auth/login"), 405, "method_not_allowed")
        for path in ("/docs", "/redoc", "/openapi.json"):
            self.assertRefused(self.owner.get(path), 404, "not_found")

    def test_crashes_tell_nothing(self):
        for error in (RuntimeError("secret detail"), KeyError("secret detail"),
                      psycopg.errors.UniqueViolation("secret detail")):
            with self.subTest(error=error), mock.patch.object(inventory, "tenant", side_effect=error), \
                    self.assertLogs("easm.web") as logs:
                answer = self.owner.get(self.base)
                self.assertRefused(answer, 500, "internal")
                self.assertEqual(answer.headers["x-content-type-options"], "nosniff")
                self.assertNotIn("secret detail", answer.text + "".join(logs.output))
                self.assertIn(type(error).__name__, logs.output[0])

    def test_a_missing_database_is_503(self):
        with mock.patch.object(inventory, "tenant", side_effect=PoolTimeout("secret")), self.assertLogs("easm.web"):
            answer = self.owner.get(self.base)
        self.assertRefused(answer, 503, "unavailable")
        self.assertNotIn("secret", answer.text)

    def test_a_failed_commit_is_not_a_success(self):
        real = db.scope

        @contextlib.contextmanager
        def failing(source, **settings):
            with real(source, **settings) as conn:
                yield conn
                if source is self.app.state.app_pool:
                    raise psycopg.OperationalError("connection lost")

        with mock.patch.object(db, "scope", failing), self.assertLogs("easm.web"):
            self.assertRefused(self.owner.get(self.base), 503, "unavailable")

    def test_headers(self):
        for path in ("/healthz", "/api/auth/me", "/api/nothing"):
            headers = self.browser().get(path).headers
            self.assertEqual(headers["cache-control"], "no-store")
            self.assertEqual(headers["x-content-type-options"], "nosniff")
            self.assertEqual(headers["referrer-policy"], "no-referrer")
            self.assertEqual(headers["content-security-policy"], "default-src 'none'; frame-ancestors 'none'")
            self.assertNotIn("strict-transport-security", headers)

    def test_guessing_is_throttled(self):
        body = {"email": self.owner.email, "password": "wrong"}
        for _ in range(10):
            self.assertRefused(self.browser().post("/api/auth/login", json=body), 401, "bad_credentials")
        self.assertRefused(self.browser().post("/api/auth/login", json={**body, "password": PASSWORD}),
                           429, "too_many_attempts")

    def test_the_callers_address_is_recorded(self):
        browser = TestClient(self.app, base_url=URL, headers={**JSON, "X-Forwarded-For": "198.51.100.1"},
                             client=("203.0.113.5", 1234))
        browser.post("/api/auth/login", json={"email": self.owner.email, "password": PASSWORD})
        detail, = self.admin.execute("SELECT detail FROM easm.audit_log WHERE action='login' AND actor=%s",
                                     (self.owner.email,)).fetchone()
        self.assertEqual(detail["ip"], "203.0.113.5")


class Cookies(WebCase):
    def sign_in(self, url):
        """(browser, Set-Cookie) of a fresh service at that address."""
        app = web.create_app(app_dsn=self.dsn["app"], auth_dsn=self.dsn["auth"], public_url=url)
        self.enterContext(TestClient(app, base_url=url))
        email = self.person(support.new_tenant(), "viewer").email
        browser = TestClient(app, base_url=url, headers=JSON)
        answer = browser.post("/api/auth/login", json={"email": email, "password": PASSWORD})
        self.assertEqual(answer.status_code, 200, answer.text)
        self.email = email
        return browser, answer

    def attributes(self, answer):
        name, *rest = answer.headers["set-cookie"].split("; ")
        return name.partition("="), {r.lower() for r in rest}

    def test_https(self):
        browser, answer = self.sign_in("https://easm.example.test/")
        (name, _, value), attributes = self.attributes(answer)
        self.assertEqual(name, "__Host-easm")
        self.assertGreaterEqual(len(value), 43)
        self.assertEqual(attributes, {"httponly", "samesite=lax", "path=/", "secure", "max-age=604800"})
        self.assertIn("strict-transport-security", answer.headers)
        self.assertEqual(browser.get("/api/auth/me").status_code, 200)
        self.assertRefused(browser.get("/api/auth/me", headers={"Cookie": f"easm={value}"}), 401, "signed_out")
        (name, _, value), attributes = self.attributes(browser.post("/api/auth/logout"))
        self.assertEqual((name, value.strip('"')), ("__Host-easm", ""))
        self.assertLessEqual({"httponly", "samesite=lax", "path=/", "secure", "max-age=0"}, attributes)

    def test_http(self):
        _, answer = self.sign_in("http://localhost:8080")
        (name, _, _), attributes = self.attributes(answer)
        self.assertEqual(name, "easm")
        self.assertEqual(attributes, {"httponly", "samesite=lax", "path=/", "max-age=604800"})

    def test_signing_in_again_replaces_the_session(self):
        browser, _ = self.sign_in(URL)
        old = browser.cookies["easm"]
        browser.post("/api/auth/login", json={"email": self.email, "password": PASSWORD})
        self.assertNotEqual(browser.cookies["easm"], old)
        self.assertRefused(self.browser(Cookie=f"easm={old}").get("/api/auth/me"), 401, "signed_out")

    def test_a_planted_token_is_not_adopted(self):
        browser = self.browser(Cookie="easm=planted")
        email = self.person(support.new_tenant(), "viewer").email
        answer = browser.post("/api/auth/login", json={"email": email, "password": PASSWORD})
        self.assertNotIn("planted", answer.headers["set-cookie"])


class Load(unittest.IsolatedAsyncioTestCase):
    """What one caller can take from the others. Needs no database."""

    def setUp(self):
        self.working, self.go = [], asyncio.Event()

        async def app(scope, receive, send):
            await receive()
            self.working.append(scope["path"])
            if scope["path"] != "/healthz":
                await self.go.wait()
            await web._answer(200, "ok", "")(scope, receive, send)

        self.guard = web.Guard(app, web.Site.parse(URL))
        self.guard.caller = self.caller

    async def caller(self, scope, token, tenant):
        """Instead of the database: "easm=ann.2" is another session of ann, who is a member of tenant a only."""
        user = token.partition(".")[0]
        return user, tenant == "a" and user != "stranger"

    async def ask(self, path, cookie=None, body=b"{}", length=False):
        headers = [(b"host", web.Site.parse(URL).host.encode()), (b"content-type", b"application/json")]
        headers += [(b"cookie", cookie)] if cookie else []
        headers += [(b"content-length", b"%d" % len(body))] if length else []
        status = []

        async def receive():
            if body is None:
                await asyncio.sleep(60)
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message):
            status.append(message.get("status"))

        scope = {"type": "http", "method": "POST", "path": path, "headers": headers, "query_string": b""}
        await self.guard(scope, receive, send)
        return status[0]

    async def test_a_crowd_at_one_door_leaves_the_others_open(self):
        with mock.patch.object(web, "TURN_SECONDS", 0.2):
            crowd = [asyncio.create_task(self.ask("/api/auth/login")) for _ in range(50)]
            crowd += [asyncio.create_task(self.ask("/api/x", b"easm=one")) for _ in range(50)]
            await asyncio.sleep(0.05)
            self.assertEqual(len(self.working), 2 * web.TURNS)
            self.assertEqual(await self.ask("/healthz"), 200)
            other = asyncio.create_task(self.ask("/api/x", b"easm=two"))
            await asyncio.sleep(0.05)
            self.assertEqual(len(self.working), 2 * web.TURNS + 2)
            await asyncio.sleep(0.2)
            self.go.set()
            statuses = await asyncio.gather(*crowd)
            self.assertEqual((statuses.count(200), statuses.count(503)), (2 * web.TURNS, 100 - 2 * web.TURNS))
            self.assertEqual(await other, 200)
        self.assertEqual(self.guard.turns.open, {})

    async def test_another_cookie_beside_the_session_brings_no_turns(self):
        with mock.patch.object(web, "TURN_SECONDS", 0.1):
            crowd = [asyncio.create_task(self.ask("/api/x", b"x=%d; easm=one" % n)) for n in range(20)]
            await asyncio.sleep(0.2)
            self.assertEqual(len(self.working), web.TURNS)
            self.go.set()
            await asyncio.gather(*crowd)

    async def test_signing_in_again_brings_no_turns(self):
        with mock.patch.object(web, "TURN_SECONDS", 0.1):
            crowd = [asyncio.create_task(self.ask("/api/x", b"easm=ann.%d" % n)) for n in range(20)]
            await asyncio.sleep(0.2)
            self.assertEqual(len(self.working), web.TURNS)
            self.go.set()
            await asyncio.gather(*crowd)

    async def test_people_of_one_tenant_share_turns_and_leave_some_to_others(self):
        ours, theirs = "/api/tenants/a/targets", "/api/tenants/b/targets"
        with mock.patch.object(web, "TURN_SECONDS", 0.3):
            crowd = [asyncio.create_task(self.ask(ours, b"easm=p%d" % n)) for n in range(20)]
            await asyncio.sleep(0.05)
            self.assertEqual(self.working.count(ours), web.TENANT_TURNS)
            self.assertGreater(web.TENANT_TURNS, web.TURNS)  # one person never uses up all of them
            crowd.append(asyncio.create_task(self.ask(theirs, b"easm=other")))
            await asyncio.sleep(0.05)
            self.assertEqual(self.working.count(theirs), 1)
            await asyncio.sleep(0.4)
            self.go.set()
            statuses = await asyncio.gather(*crowd)
        self.assertEqual((statuses.count(200), statuses.count(503)), (web.TENANT_TURNS + 1, 20 - web.TENANT_TURNS))
        self.assertEqual(self.guard.turns.open, {})

    async def test_a_stranger_takes_no_turns_from_a_tenant(self):
        ours = "/api/tenants/a/targets"
        crowd = [asyncio.create_task(self.ask(ours, b"easm=stranger")) for _ in range(web.TURNS)]
        await asyncio.sleep(0.05)
        crowd += [asyncio.create_task(self.ask(ours, b"easm=p%d" % n)) for n in range(web.TENANT_TURNS)]
        await asyncio.sleep(0.05)
        self.assertEqual(len(self.working), web.TURNS + web.TENANT_TURNS)
        self.go.set()
        self.assertEqual(set(await asyncio.gather(*crowd)), {200})

    async def test_the_page_and_its_pictures_do_not_wait_for_slow_answers(self):
        self.guard.page = frozenset(["/app.js"])
        shot, cookie = "/api/tenants/a/targets/b/shots/c/d.png", b"easm=one"
        with mock.patch.object(web, "TURN_SECONDS", 0.2):
            crowd = [asyncio.create_task(self.ask("/api/x", cookie)) for _ in range(10)]
            await asyncio.sleep(0.05)
            crowd += [asyncio.create_task(self.ask(shot, cookie)) for _ in range(10)]
            crowd += [asyncio.create_task(self.ask("/app.js", cookie)) for _ in range(10)]
            await asyncio.sleep(0.05)
            self.assertEqual([self.working.count(p) for p in ("/api/x", shot, "/app.js")], [web.TURNS, web.TURNS, 10])
            await asyncio.sleep(0.2)
            self.go.set()
            await asyncio.gather(*crowd)
        self.assertEqual(self.guard.turns.open, {})

    async def test_one_large_upload_at_a_time_for_each_person(self):
        path, large = "/api/tenants/a/targets/b/cloud", b"x" * (web.BODY_LIMIT + 1)

        async def uploader(scope, headers):
            return headers["cookie"] if scope["path"] == path else None

        with mock.patch.object(self.guard, "uploader", uploader):
            first = asyncio.create_task(self.ask(path, b"easm=one", large, length=True))
            await asyncio.sleep(0.05)
            self.assertEqual(await self.ask(path, b"easm=one", large, length=True), 503)
            other = asyncio.create_task(self.ask(path, b"easm=two", large, length=True))
            await asyncio.sleep(0.05)
            self.go.set()
            self.assertEqual((await first, await other), (200, 200))
            self.assertEqual(await self.ask(path, b"easm=one", large, length=True), 200)
            self.assertEqual(await self.ask("/api/x", b"easm=one", large, length=True), 413)
        self.assertEqual(self.guard.uploading, set())

    async def test_who_calls_is_asked_once_and_made_up_sessions_are_not_kept(self):
        users = mock.Mock(member=mock.Mock(return_value=True))
        users.session = lambda token: mock.Mock(id="ann") if token == "real" else None
        guard = web.Guard(None, web.Site.parse(URL))
        with mock.patch.object(web, "accounts", lambda request: users):
            for _ in range(3):
                self.assertEqual(await guard.caller({"type": "http"}, "real", "a"), ("ann", True))
            users.member.assert_called_once()
            self.assertEqual(await guard.caller({"type": "http"}, "made up", "a"), (None, False))
            self.assertEqual(len(guard.seen), 1)
            with mock.patch.object(web, "SEEN", 2):
                for n in range(5):
                    await guard.caller({"type": "http"}, "real", f"t{n}")
            self.assertEqual(len(guard.seen), 2)

    async def test_slow_senders_hold_no_place(self):
        with mock.patch.object(web, "BODY_SECONDS", 0.2):
            slow = [asyncio.create_task(self.ask("/api/auth/login", body=None)) for _ in range(20)]
            await asyncio.sleep(0.05)
            self.go.set()
            self.assertEqual(await self.ask("/api/auth/login"), 200)
            self.assertEqual(set(await asyncio.gather(*slow)), {408})


@support.needs_postgres
class Starting(unittest.TestCase):
    def run_main(self, **env):
        """(exit code, stderr, arguments of uvicorn.run) with only these settings."""
        settings = {k: v for k, v in os.environ.items() if not k.startswith("EASM_") and k != "DATABASE_URL"}
        with mock.patch.dict(os.environ, {**settings, **env}, clear=True), mock.patch("uvicorn.run") as run, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            code = web.main()
        self.assertNotIn("local-dev-only", err.getvalue())
        self.assertNotIn("my-secret-word", err.getvalue())
        return code, err.getvalue(), run.call_args

    def test_wrong_settings_are_one_clear_line(self):
        dsn = support.database()
        good = {"DATABASE_URL": dsn["app"], "EASM_AUTH_DATABASE_URL": dsn["auth"]}
        for changes, part in [
                ({"DATABASE_URL": ""}, "set DATABASE_URL"),
                ({"EASM_AUTH_DATABASE_URL": ""}, "set EASM_AUTH_DATABASE_URL"),
                ({"DATABASE_URL": dsn["admin"]}, "can bypass tenant isolation"),
                ({"EASM_AUTH_DATABASE_URL": dsn["admin"]}, "can bypass tenant isolation"),
                ({"DATABASE_URL": dsn["auth"]}, "cannot read easm.assets"),
                ({"EASM_AUTH_DATABASE_URL": dsn["app"]}, "cannot read easm.users"),
                ({"DATABASE_URL": "host=127.0.0.1 port=1 user=easm_app"}, "cannot connect with DATABASE_URL"),
                ({"DATABASE_URL": "app-local-dev-only"}, "not a valid connection string"),
                ({"EASM_SECRET_KEY": "my-secret-word"}, "EASM_SECRET_KEY is not a key"),
                ({"EASM_WEB_PORT": "eighty"}, "EASM_WEB_PORT"), ({"EASM_PUBLIC_URL": "easm.test"}, "EASM_PUBLIC_URL"),
                ({"EASM_PUBLIC_URL": "https://easm.test/app"}, "EASM_PUBLIC_URL"),
                ({"EASM_PUBLIC_URL": "https://easm.test:x"}, "EASM_PUBLIC_URL")]:
            with self.subTest(changes=list(changes), part=part):
                code, err, run = self.run_main(**{**good, **changes})
                self.assertEqual((code, run, err.count("\n")), (1, None, 1), err)
                self.assertIn(part, err)

    def test_settings_reach_the_server(self):
        dsn = support.database()
        good = {"DATABASE_URL": dsn["app"], "EASM_AUTH_DATABASE_URL": dsn["auth"]}
        code, err, run = self.run_main(**good)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual((run.kwargs["host"], run.kwargs["port"]), ("127.0.0.1", 8080))
        self.assertFalse(run.kwargs["proxy_headers"])
        code, err, run = self.run_main(**good, EASM_PUBLIC_URL="http://easm.example.test", EASM_WEB_PORT="9000",
                                       EASM_WEB_HOST="0.0.0.0", EASM_TRUSTED_PROXIES="10.0.0.1")
        self.assertIn("WARNING", err)
        self.assertEqual((run.kwargs["host"], run.kwargs["port"]), ("0.0.0.0", 9000))
        self.assertEqual((run.kwargs["proxy_headers"], run.kwargs["forwarded_allow_ips"]), (True, "10.0.0.1"))

    def test_the_app_connects_only_when_it_starts_and_refuses_a_superuser(self):
        dsn = support.database()
        app = web.create_app(app_dsn=dsn["admin"], auth_dsn=dsn["auth"])
        with self.assertRaisesRegex(db.Misconfigured, "bypass"), TestClient(app):
            pass
        web.create_app(app_dsn="host=127.0.0.1 port=1", auth_dsn="host=127.0.0.1 port=1")

    def test_public_url_becomes_the_origin(self):
        for url, origin, host in [("https://EASM.example.test:443/", "https://easm.example.test", "easm.example.test"),
                                  ("http://localhost:80", "http://localhost", "localhost"),
                                  ("https://[2001:db8::1]:8443", "https://[2001:db8::1]:8443", "[2001:db8::1]")]:
            site = web.Site.parse(url)
            self.assertEqual((site.origin, site.host), (origin, host))


if __name__ == "__main__":
    unittest.main()
