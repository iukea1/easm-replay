"""Customers with data of every kind. Building them takes seconds, so support.py keeps them in a template.

`DEMO` has the made-up companies and nothing else. `CUSTOMER` and `NEIGHBOUR` are the same as each other, to show that
one never sees or changes the other; they also have an inventory, members and an invitation.

`SHAPES` and `LONGEST` have the rows that those three lack: every status, every end of a range, and the odd records that
once broke something. Tests count what the first three have, so a new shape belongs here. SEED.md says why each group
of rows exists, and test_seed_coverage.py fails when a shape is missing.
"""
import base64
import contextlib
import datetime as dt
import gzip
import io
import json
import os
import tarfile
import tempfile
import uuid
from pathlib import Path
from unittest import mock

import psycopg
from argon2 import PasswordHasher
from psycopg.types.json import Jsonb

from easm import accounts, db, demo, integrations, replay, runs, state, targets
from easm.evidence import LocalEvidence, digest, encode
from easm.pipeline import asset_id
from easm.recon import assets, cloud, family, model, owners, ranges

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
DEMO, CUSTOMER, NEIGHBOUR = "seed-demo", "seed-customer", "seed-neighbour"
SHAPES, LONGEST = "seed-shapes", "seed-longest-".ljust(63, "x")
CHEAP = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
KEY = base64.urlsafe_b64encode(b"the key of the seed, no secret!!").decode()  # EASM_SECRET_KEY of its integrations


def today():
    return dt.datetime.now(dt.timezone.utc).date()


def noon():
    """When the made-up companies were built: noon of yesterday, so that no test depends on the time of day."""
    return dt.datetime.combine(today(), dt.time(12), dt.timezone.utc) - dt.timedelta(days=1)


def load(name):
    return [json.loads(line) for line in (EXAMPLES / name).read_text().splitlines() if line.strip()]


def build(dsns, store, tenant, *files, promote=False):
    """Evidence and a projection, made the way the command line makes them."""
    with contextlib.closing(db.connect(dsns["app"], tenant)) as conn:
        for file in files:
            records = load(file)
            key, data = f"tenants/{tenant}/runs/t/events/{file}.gz", encode(records)
            replay.register(conn, tenant, key, store.put(key, data), digest(data), len(records))
        projection = replay.start(conn, tenant)
        replay.run(conn, store, tenant, projection)
        if promote:
            replay.promote(conn, tenant, projection, allow_quarantine=True)
    return projection


def companies(dsns, store, tenant):
    """The demo's targets, of which the first is made a real one with proof: what to put into the paths."""
    with contextlib.closing(psycopg.connect(dsns["admin"], autocommit=True)) as conn:
        conn.execute("SET search_path=easm,public")
        demo.create(conn, store, tenant, noon())
        conn.execute("UPDATE targets SET demo=false WHERE tenant=%s AND id=%s", (tenant, "northwind-robotics"))
    with contextlib.closing(db.connect(dsns["app"], tenant)) as conn:
        found = {name: state.state(conn, store, tenant, name) for name in ("northwind-robotics", "quillfeather-freight")}
    real, made_up = found.values()
    quiet = next(i for i in real["issues"] if i["status"] == "open" and i["profile"] == "standard" and i["port"])
    src = next(part for part in json.dumps(real["assets"]).split('"') if "/shots/" in part)
    run, _, shot = src.partition("/shots/")[2].partition("/")
    return {"target": "northwind-robotics", "issue": quiet["id"], "run": run, "shot": shot, "kind": "github",
            "host": quiet["host"], "port": quiet["port"],
            "demo": "quillfeather-freight", "demo_issue": made_up["issues"][0]["id"]}


def customer(dsns, store, tenant):
    """Data of every kind: what to put into the paths of ROUTES in test_web.py."""
    build(dsns, store, tenant, "events.jsonl", "late-evidence.jsonl", promote=True)
    ids = companies(dsns, store, tenant)
    with contextlib.closing(psycopg.connect(dsns["admin"], autocommit=True)) as conn:
        conn.execute("UPDATE easm.target_records SET body=body || %s WHERE tenant=%s AND target=%s AND kind='assets'",
                     ('{"added.example": {"mine": "yes", "tags": [], "at": ""}}', tenant, ids["target"]))
        conn.execute("INSERT INTO easm.scan_proofs(tenant, value, token, checked_at, verified_at) "
                     "VALUES(%s,'added.example','x',now(),now())", (tenant,))
        projection = build(dsns, store, tenant)
        asset, = conn.execute("SELECT id FROM easm.assets WHERE projection=%s LIMIT 1", (projection,)).fetchone()
        invitation = accounts.operator_invite(conn, tenant, "invited@example.test", "viewer")["id"]
        conn.execute("INSERT INTO easm.ownership_decisions(tenant, asset_id, label, actor, reason) "
                     "VALUES(%s,%s,'owned','x','y')", (tenant, asset))
        token = accounts.operator_invite(conn, tenant, f"viewer@{tenant}.test", "viewer")["token"]
        with mock.patch.object(accounts, "hasher", CHEAP), db.pool(dsns["auth"], max_size=1) as pool:
            user = accounts.Accounts(pool).accept(token, name="viewer", password="correct horse battery")[0]
    return {**ids, "tenant": tenant, "projection": projection, "asset": asset, "invitation": str(invitation),
            "user": str(user.id)}


# The shapes. Everything below runs in one transaction, so all that the program dates with now() has the same time,
# and `settle` can find it. Two runs give the same rows, but for the secrets of integrations: encrypting them is random.


def at(days=0, **more):
    """A moment as far from noon of yesterday. Two days later is the future for as long as the template is used."""
    return noon() + dt.timedelta(days=days, **more)


def just_now():
    """The end of today: never more than a day ahead, and "a moment ago" for every limit that counts back from now."""
    return at(hours=36)


def fixed(name):
    """The same UUID in every run."""
    return uuid.uuid5(uuid.NAMESPACE_DNS, f"{name}.seed.example")


def insert(conn, table, *rows):
    """Rows as dicts. Dicts and lists in them become JSON."""
    for row in rows:
        values = [Jsonb(value) if isinstance(value, (dict, list)) else value for value in row.values()]
        conn.execute(f"INSERT INTO {table}({','.join(row)}) VALUES({','.join(['%s'] * len(row))})", values)


class Versioned(LocalEvidence):
    """Gives versions, as a bucket does. Reading ignores them, as every key is written once."""

    def put(self, key, data):
        super().put(key, data)
        return "v1"


class Damaged:
    """Evidence that is not what we stored."""

    def read(self, key, version=None):
        raise ValueError("checksum mismatch")


SITE = "https://www.everything.example/"
# What the scans of `everything` find. Each is named after what became of it; see `story`.
FOUND = {
    "same-second": ("HIGH", "HIGH"), "accepted": ("MEDIUM", "MEDIUM"), "lapsed": ("LOW", "LOW"),
    "assigned": ("CRITICAL", "CONFIRMED"), "closed": ("INFO", None), "raced": ("MEDIUM", "HIGH"),
    "unseen": ("MEDIUM", "HIGH"), "gone": ("HIGH", "HIGH"), "worse": ("LOW", "HIGH"),
}  # fmt: skip
OLD_PROFILE = "deep"  # one that the program no longer has


def issue(name, module="git"):
    return model.finding(name, module=module, url=SITE + name)["id"]


def event(kind, data, **more):
    key = "data" if isinstance(data, str) else "data_json"
    return {"type": kind, key: data, "timestamp": at(-60).timestamp(), "scan": "SCAN:seed", "scope_distance": 0,
            "tags": ["in-scope"], "uuid": f"{kind}:{fixed(json.dumps([data, more]))}", **more}


def host(name, *leads_to):
    return event("DNS_NAME", name, host=name, module="crt", resolved_hosts=list(leads_to))


def website(found, title):
    """The website of a host, found through it."""
    more = {"host": found["host"], "port": 443, "module": "http", "tags": ["in-scope", "status-200"]}
    one = event("URL", {"url": f"https://{found['host']}/", "http_title": title}, **more)
    return {**one, "parent_chain": [found["uuid"], one["uuid"]]}


def problem(name, module="git", severity=None):
    usual, confidence = FOUND.get(name, ("HIGH", "HIGH"))
    data = {"name": name, "description": name, "severity": severity or usual, "url": SITE + name}
    return event("FINDING", data | ({"confidence": confidence} if confidence else {}), module=module,
                 host="www.everything.example", port=443)


def certificate(name, starts, ends, sign="a", issuer="Seed CA", **more):
    """The facts of one, as the scanner keeps them. The same sign is the same certificate."""
    host = f"{name}.everything.example"
    return {"host": host, "port": 443, "issuer": issuer, "subject": host, "names": [host],
            "not_before": f"{at(starts):%Y-%m-%dT%H:%M:%SZ}", "not_after": f"{at(ends):%Y-%m-%dT%H:%M:%SZ}",
            "self_signed": False, "sha256": sign * 64, **more}


def new_facts():
    """What kit.json has since the tools of ProjectDiscovery came. `not-ours` is in it, and must not be shown."""
    www, login = "www.everything.example", {"url": SITE + "login", "status": 200, "login": True}
    names = {f"{name}.everything.example": {"a": [], "cname": aliases} for name, aliases in {
        "partner": ["eu.supplier.example"], "elsewhere": ["one.supplier.example", "two.supplier.example"],
        "lost": ["cdn.everything.example"], "cdn": ["edge.supplier.example"]}.items()}
    names[www] = {"a": ["203.0.113.10"], "cname": []}
    return {
        "modules": ["git", "http", "crt", "certificate", "dnsx"], "findings": [], "failed": {},
        "tls": [
            certificate("www", -10, 80, names=["*.everything.example", www], more_names=20),
            certificate("cdn", -10, 80, names=["*.everything.example", www], more_names=20),
            certificate("lost", -91, -1, "b"), certificate("elsewhere", -33, 12, "c"),
            certificate("partner", -400, 3250, "d", "partner.everything.example", self_signed=True),
            certificate("not-ours", -10, 80, "e"), {**certificate("www", -10, 80, "f"), "host": "2001:db8:ff::1"}],
        "silent": ["dangling.everything.example:443"],
        "tools": {
            "names": names, "unanswered": ["dangling.everything.example", "removed.everything.example"], "pages": [login],
            "networks": {"203.0.113.10": {"kind": "waf", "name": "seed-waf"}, "198.51.100.7": {"kind": "cloud", "name": "seed-cloud"},
                         "2001:db8:c::1": {"kind": "cdn", "name": "seed-cdn"}, "198.51.100.8": {"kind": "cdn", "name": "seed-cdn"}},
            "web": [{"url": SITE, "host": www, "port": 443, "status": 302, "title": "", "server": "seed/1.0",
                     "location": "/login", "tech": []}],
            "tls": [{"host": www, "port": 443, "version": "tls13", "cipher": "", "versions": ["tls10", "tls13"]}]}}  # fmt: skip


def log(module, message):
    return f"2026-01-01 00:00:01,000 [INFO] {module} base.py:1 {message}\n"


def scan(conn, store, t, target, profile, when, events=(), manifest=None, modules=("git", "http", "crt"), **files):
    """Store one scan folder the way the worker does, and return its name. `files` can replace each file of it."""
    def about(status):
        return event("SCAN", {"status": status, "preset": {"modules": list(modules)}})

    name = f"{target}.{profile}.{when:%Y%m%d-%H%M%S}"
    rows = [about("STARTING"), *events, about("FINISHED")]
    kit = {"modules": list(modules), "findings": [], "failed": {}}
    files = {"output.json": "".join(json.dumps(row) + "\n" for row in rows), "kit.json": json.dumps(kit),
             "scan.log": log("bbot.scanner", "Starting scan"), **files}
    with tempfile.TemporaryDirectory() as root:
        folder = Path(root) / name
        (folder / runs.SHOTS).mkdir(parents=True)
        for path, body in files.items():
            if body is not None:
                (folder / path).write_bytes(body if isinstance(body, bytes) else body.encode())
            else:
                (folder / path).symlink_to("kit.json")  # not taken, as it could lead anywhere
        return runs.store_run(conn, store, t, target, folder, manifest or {})


def people(conn):
    """Accounts, and what they may still do: sessions, sign-ins that failed, invitations and visits."""
    salt = b"the same for all"
    password = CHEAP.hash("correct horse battery", salt=salt)
    older = PasswordHasher(time_cost=2, memory_cost=8, parallelism=1).hash("correct horse battery", salt=salt)
    members = {"owner": "owner", "admin": "admin", "analyst": "analyst", "viewer": "viewer", "disabled": "owner"}
    for name in (*members, "gone", "longest"):
        email = f"{name}@{SHAPES}.test" if name != "longest" else "@example.test".rjust(254, "l")
        insert(conn, "users", {"id": fixed(name), "email": email, "name": "" if name == "viewer" else name.title(),
                               "password_hash": older if name == "admin" else password, "created_at": at(-90),
                               "disabled_at": at(-5) if name == "disabled" else None})
    for name, role in members.items():
        insert(conn, "memberships", {"tenant": SHAPES, "user_id": fixed(name), "role": role})
    for name, role in {"owner": "owner", "disabled": "owner", "longest": "viewer"}.items():
        insert(conn, "memberships", {"tenant": LONGEST, "user_id": fixed(name), "role": role})
    for name, seen, expires in (("live", just_now(), at(5)), ("idle", at(-2), at(4)), ("expired", at(-8), at(-1))):
        insert(conn, "sessions", {"token_hash": accounts._digest(f"{name}-session"), "user_id": fixed("owner"),
                                  "created_at": expires - dt.timedelta(days=7), "last_seen_at": seen,
                                  "expires_at": expires})
    for when, email, ip in (*[(just_now(), "locked@example.test", None)] * accounts.EMAIL_ATTEMPTS,
                            (at(-1), "viewer@seed-shapes.test", "192.0.2.7"), (at(-3), "nobody@example.test", "2001:db8::/64")):
        insert(conn, "login_attempts", {"at": when, "email": email, "ip": ip})
    for name, role, by, times in (
            ("open", "owner", "operator", {"expires_at": at(7)}),
            ("open-of-admin", "viewer", f"admin@{SHAPES}.test", {"expires_at": at(7)}),
            ("accepted", "analyst", f"owner@{SHAPES}.test", {"expires_at": at(-33), "accepted_at": at(-39)}),
            ("revoked", "admin", f"owner@{SHAPES}.test", {"expires_at": at(6), "revoked_at": at(-1)}),
            ("expired", "viewer", f"disabled@{SHAPES}.test", {"expires_at": at(-1)})):
        email = f"analyst@{SHAPES}.test" if name == "accepted" else "@example.test".rjust(254, "i") \
            if name == "open" else f"{name}@example.test"
        insert(conn, "invitations", {"id": fixed(name), "tenant": SHAPES, "email": email, "role": role,
                                     "token_hash": accounts._digest(f"{name}-invitation"), "invited_by": by,
                                     "created_at": times["expires_at"] - dt.timedelta(days=7), **times})
    insert(conn, "visits", {"tenant": SHAPES, "user_id": fixed("owner"), "seen_at": just_now(), "before_at": None},
           {"tenant": SHAPES, "user_id": fixed("admin"), "seen_at": at(-3), "before_at": at(-20)})


def permissions(conn, store):
    """A target for each answer to "may it be scanned?", with its permission and proof. {target: number of the grant}"""
    def allow(target, *entries, until=90, by="owner", t=SHAPES, **more):
        auth = {"granted_by": "Jo Seed", "expires": f"{at(until):%Y-%m-%d}", **more.pop("authorization", {})}
        targets.grant(conn, t, target, {"authorization": auth, "targets": list(entries), **more},
                      f"{by}@{SHAPES}.test", fixed(by) if by == "owner" else None)

    for name in ("everything", "supplier", "archived", "bare", "expired", "stopped", "unproven", "closed", "damaged", "x"):
        insert(conn, "targets", {"tenant": SHAPES, "id": name, "description": "" if name == "bare" else name.title(),
                                 "kind": "supplier" if name == "supplier" else "owned"})
    allow("everything", "everything.example", by="admin", authorization={"max_intensity": "standard"})
    allow("everything", "everything.example", "listed.example", "203.0.113.0/28", "2001:db8:ff::/48",
          authorization={"max_intensity": "full", "reference": "SEED-1"}, blacklist=["off-limits.everything.example"],
          limits={"max_requests_per_second": 50}, description="All of it")
    allow("supplier", "supplier.example")
    allow("archived", "archived.example")
    allow("expired", "expired.example", until=-1)
    allow("stopped", "stopped.example")
    allow("unproven", "unproven.example", "lapsed.example", "shaky.example")
    # Neither yesterday, today nor tomorrow, wherever that is.
    day = targets.scope.limits.DAYS[(today().weekday() + 3) % 7]
    allow("closed", "closed.example", strict_scope=True,
          limits={"hours": "22:00-06:00", "days": [day], "timezone": "Europe/Berlin"})
    insert(conn, "scan_grants", {"tenant": SHAPES, "target": "damaged", "body": {}, "actor": "operator"})
    targets.archive(conn, SHAPES, "archived", "operator", None)
    targets.stop(conn, SHAPES, "stopped", "Jo", None)

    for value, supplier in (("listed.example", False), ("203.0.113.0/28", False), ("2001:db8:ff::/48", False),
                            ("supplier.example", True)):
        targets.approve(conn, SHAPES, value, supplier)
    for name, checked, verified, failed in (
            ("everything", just_now(), at(-60), None), ("expired", at(-3), at(-60), None),
            ("stopped", just_now(), at(-60), None), ("closed", just_now(), at(-60), None),
            ("unproven", None, None, None), ("shaky", at(), at(-60), at()), ("lapsed", at(), None, at(-2))):
        insert(conn, "scan_proofs", {"tenant": SHAPES, "value": f"{name}.example", "token": f"token-of-{name}",
                                     "checked_at": checked, "verified_at": verified, "failed_at": failed})

    # The operator lowered the limit after the permission was given. And two customers can prove the same domain.
    longest = "y" * 63
    insert(conn, "targets", {"tenant": LONGEST, "id": longest}, {"tenant": LONGEST, "id": "everything"})
    allow(longest, "everything.example", t=LONGEST)
    conn.execute("UPDATE tenants SET max_intensity='passive' WHERE id=%s", (LONGEST,))
    insert(conn, "scan_proofs", {"tenant": LONGEST, "value": "everything.example", "token": "another-token",
                                 "checked_at": just_now(), "verified_at": at(-60)})
    targets.stop(conn, LONGEST, None, "Jo", None)
    return dict(conn.execute("SELECT target, max(id) FROM scan_grants WHERE tenant=%s GROUP BY target", (SHAPES,)))


def story(conn, store):
    """The scans of `everything`, oldest first, and what people decided in between. {what: name of the run}"""
    def run(profile, when, *events, **more):
        return scan(conn, store, SHAPES, "everything", profile, when, events, **more)

    def check(name, when, result, profile="standard", **more):
        manifest = {"issue_id": issue(name), "result": result, "detail": result, "at": when.isoformat()}
        return run(f"{runs.VERIFY}{profile}", when - dt.timedelta(minutes=2), manifest=manifest, **more)

    web = event("URL", {"url": SITE, "http_title": "Everything"}, host="www.everything.example", port=443,
                module="http", tags=["in-scope", "status-200"])
    www = host("www.everything.example", "203.0.113.10")
    alternate, shot = "http://www.everything.example:443/", f"{runs.SHOTS}/alternate.jpeg"
    second, made = at(-10), {}
    # The second scan has the name of the one without an address, and lacks the name of the other.
    removed, missed = host("removed.everything.example", "203.0.113.12"), host("missed.everything.example", "203.0.113.13")
    made["first"] = run("standard", at(-60), www, web, *map(problem, FOUND), removed, website(removed, "Removed"),
                        missed, website(missed, "Missed"))
    made["gone"] = check("gone", at(-30), "gone")
    check("assigned", at(-29), "still-there")
    check("lapsed", at(-28), "unreachable")
    check("accepted", at(-27), "inconclusive")
    run(f"{runs.VERIFY}full", at(-26), manifest={"error": "The scan was stopped."})
    check("same-second", second, "gone")  # in the second in which the next scan starts, which shows it again
    made["second"] = run(
        "standard", second, www, web, *map(problem, ("same-second", "accepted", "lapsed", "assigned", "closed", "raced")),
        problem("worse", severity="CRITICAL"), host("removed.everything.example"),
        event("URL", {"url": alternate, "http_title": "Alternate"}, host=www["host"], port=443,
              module="http", tags=["in-scope", "status-200"]),
        event("WEBSCREENSHOT", {"url": alternate, "path": shot}, host=www["host"], module="gowitness"),
        host("lost.everything.example", "2001:db8:a::1"), host("elsewhere.everything.example", "2001:db8:b::1"),
        host("cdn.everything.example", "2001:db8:c::1"), host("partner.everything.example", "eu.supplier.example", "198.51.100.7"),
        host("dangling.everything.example", "gone-1.eu-central-1.elb.amazonaws.com"),
        host("not-ours.everything.example", "198.51.100.8"),
        event("TECHNOLOGY", {"technology": "Jetty", "url": "https://lost.everything.example:8443/"},
              host="lost.everything.example", module="gowitness"),
        *(event("OPEN_TCP_PORT", f"{at}:443", host=at.strip("[]"), port=443, module="portscan")
          for at in ("[2001:db8:ff::1]", "odd.everything.example")),  # `odd` showed a certificate that nobody could describe
        manifest={"ended": (second + dt.timedelta(hours=1)).isoformat()},
        **{"kit.json": json.dumps(new_facts()), "scan.log": log("bbot.modules.wayback", 'Query "everything.example" failed (no response)'),
           runs.LEFT_OUT: json.dumps({"excluded": [{"host": "not-ours.everything.example",
                                                    "keeps": ["kept.not-ours.everything.example"]}], "held": []}),
           shot: (Path(model.__file__).parent / "demo_shots/booking.jpg").read_bytes(),
           f"{runs.SHOTS}/page.png": "not a picture"})  # fmt: skip
    made["cut"] = run("passive", at(-5), **{"output.json": json.dumps(www) + '\n{"type": "DNS_NA'})
    made["empty"] = run("full", at(-4), manifest={"error": "BBOT ended with 1"}, **{"output.json": "", "error.log": None})
    made["unreadable"] = run("standard", at(-3), www, **{"kit.json": '{"findings": [{"id": 1}]}'})
    made["old profile"] = run(OLD_PROFILE, at(-2), www, problem("old-profile", "lightfuzz"), modules=["lightfuzz"], **{
        "scan.log.1.gz": gzip.compress(log("bbot.scanner", "Starting scan").encode(), mtime=0)})

    # The last one was made first: whoever commits last gets the higher number, whatever the time.
    until = {"until": f"{at(90):%Y-%m-%d}", "reason": "Behind the VPN soon"}
    for name, action, days, fields in (
            ("closed", "reopen", -7, {}), ("closed", "close", -8, {"reason": "Server shut down"}),
            ("raced", "close", -10 + 1 / 48, {"reason": "Done"}), ("accepted", "accept", -40, until),
            ("lapsed", "accept", -40, {**until, "until": f"{at(-20):%Y-%m-%d}"}),
            ("assigned", "assign", -39, {"owner": "Web team"}), ("assigned", "note", -38, {"text": "Two\nlines"}),
            ("assigned", "step", -37, {"index": 0, "text": "A former instruction", "done": True}),
            ("worse", "accept", -37, until), ("unseen", "accept", -37, {"until": "soon"}), ("never-found", "note", -36, {"text": "Its rule is gone"})):
        insert(conn, "issue_decisions", {
            "tenant": SHAPES, "target": "everything", "issue_id": issue(name), "action": action, "fields": fields,
            "actor": f"analyst@{SHAPES}.test", "actor_id": fixed("analyst") if action != "note" else None,
            "decided_at": at(days)})  # fmt: skip
    return made


def records(conn):
    """What people entered about `everything`, in the form in which the program keeps it."""
    def ticket(system, told, on=""):
        return {"system": system, "on": on, "key": f"{system.upper()}-1", "id": "1", "url": "", "at": "2026-01-01T00:00:00Z",
                "told": told}

    allowed = targets.current(conn, SHAPES, "everything")[1]
    ours = ["www.everything.example", "kept.not-ours.everything.example", "outside.example"]
    marks = assets.mark({}, allowed, ours, mine="yes", tags=["Berlin"], today=at(-9))
    marks = assets.mark(marks, allowed, ["not-ours.everything.example", "listed.example"], mine="no", today=at(-9))
    marks = assets.mark(marks, allowed, ["never-seen.everything.example"], mine="", tags=["Old"], today=at(-9))
    marks = assets.mark(marks, allowed, ["www.everything.example", "lost.everything.example"], hide=["public-site"], today=at(-9))
    who = {}
    for what in ("www.everything.example", "*.everything.example", "tag:Berlin"):
        who = owners.save(who, what, f"Team of {what}")
    export = [{"Addresses": [{"PublicIp": ip, "AllocationId": f"eipalloc-{ip}", "NetworkInterfaceOwnerId": "111122223333",
                              "NetworkBorderGroup": "eu-central-1"} for ip in ("203.0.113.10", "203.0.113.11")]},
              {"LoadBalancers": [{"DNSName": "here-1.eu-central-1.elb.amazonaws.com", "Scheme": "internet-facing",
                                  "LoadBalancerArn": "arn:aws:elasticloadbalancing:eu-central-1:111122223333:x"}]}]
    companies = family.enter({}, [{"name": "Mine", "domains": "mine.example", "since": "2020"},
                                  {"name": "Sold", "domains": "sold.example", "until": "2021-05", "owner": "Mine"}])
    bodies = {
        "assets": marks, "owners": who, "family": family.decide(companies, "stranger.example", False),
        "cloud": cloud.add({}, "".join(map(json.dumps, export)), at(-9), None)[0],
        "rules": {"text": "seed-port:\n  title: Close it\n  risk: It is open\n  severity: LOW\n  when: {port: 8443}\n"
                          "  steps: [Close it]\n"},
        "tickets": {issue("assigned"): ticket("jira", "open", "https://seed-example.atlassian.net"),
                    issue("accepted"): ticket("github", "accepted", "example/elsewhere"),
                    issue("gone"): ticket("servicenow", "fixed", "https://seed-example.service-now.com"),
                    issue("lapsed"): ticket("demo", "accepted"),
                    issue("raced"): {"busy": {"at": at(-9).isoformat(), "by": "a worker that died"}}},
        "reference": {"www.everything.example": {"answer": "yes", "sources": ["DNS"]}},
        "campaigns": {"one": {"id": "one", "name": "Web", "owner": "Web team", "due": "2099-01-01",
                              "issues": [issue("assigned"), issue("never-found")], "milestones": [], "version": 1}},
        "watches": {"rules": {"one": {"id": "one", "kind": "coverage", "value": "", "channel": "app",
                                      "frequency": "daily"}}, "inbox": []},
        "workspace": {str(fixed("analyst")): {"views": {
            "Urgent": {"severity": "HIGH"},
            "Old servers": {"q": ["-tag:berlin"], "tech": ["nginx", "php"], "title": [""]}}}},
        "feed": {"splunk-000000000000": ["00000000000000000000"]},
    }
    for kind, body in bodies.items():
        insert(conn, "target_records", {"tenant": SHAPES, "target": "everything", "kind": kind, "body": body})
    # Accepted by an older version, refused by the parser of today.
    insert(conn, "target_records", {"tenant": SHAPES, "target": "x", "kind": "rules", "body": {"text": "a: &a [*a]"}})


def work(conn, grants, made):
    """Jobs in every state, and schedules that are due, that wait, and that can no longer start anything."""
    def job(name, target, kind="scan", profile="standard", intensity="standard", by="admin", **more):
        note = {"intensity": intensity} if intensity else {}
        insert(conn, "scan_jobs", {
            "id": fixed(f"job-{name}"), "tenant": SHAPES, "target": target, "kind": kind, "profile": profile,
            "grant_id": grants[target], "actor": f"{by}@{SHAPES}.test" if by else "operator",
            "actor_id": by and fixed(by), "progress": note | more.pop("progress", {}), "created_at": at(-1), **more})

    def ran(days, lease=None, ended=True):
        start = {"created_at": at(days), "started_at": at(days, minutes=1), "attempt": fixed(f"attempt-{days}")}
        return start | ({"ended_at": at(days, hours=1)} if ended else {"lease_until": lease})

    shown = {"found": {"hosts": 2, "ports": 0, "sites": 1, "issues": 1}, "last": SITE,
             "recent": [{"type": "URL", "value": SITE}]}
    job("done", "everything", status="done", run=made["second"], progress=shown, **ran(-10))
    job("checked", "everything", "verify", by="analyst", status="done", issue_id=issue("gone"), run=made["gone"], **ran(-30))
    job("loud-check", "everything", "verify", OLD_PROFILE, "full", "owner", confirmed=True, status="failed",
        issue_id=issue("old-profile", "lightfuzz"), error="No scanner took the job.", **ran(-1.5))
    job("cancelled", "everything", by="gone", status="stopped", error="Stopped by Jo.", created_at=at(-6), ended_at=at(-6))
    job("stopping", "everything", profile="full", intensity="full", by="owner", confirmed=True, status="running",
        error="Stopped by Jo.", progress=shown, **ran(0, just_now() + dt.timedelta(hours=1), ended=False))
    job("lost", "unproven", status="running", **ran(-0.5, at(-0.5, minutes=3), ended=False))
    job("not-started", "expired", status="failed", ended_at=at(-1), error="The scheduled scan did not start: expired.")
    job("waiting", "supplier", profile="passive", intensity="passive", by=None)
    job("without-a-note", "closed", profile="full", intensity=None, by="disabled")  # nobody confirmed it either

    for target, profile, hours, due, by in (
            ("closed", "passive", 6, at(-0.5), "admin"), ("expired", "standard", 2160, at(30), "admin"),
            ("bare", "standard", 24, at(-2), "gone"), ("stopped", "full", 24, at(-1), "owner"),
            ("x", OLD_PROFILE, 168, at(2), None)):
        insert(conn, "schedules", {"tenant": SHAPES, "target": target, "profile": profile, "every_hours": hours,
                                   "next_at": due, "actor": f"{by}@{SHAPES}.test" if by else "operator",
                                   "actor_id": by and fixed(by)})


def services(conn):
    """Settings of every service. The addresses are what the program insists on; nothing here ever opens one."""
    login = {"username": "seed", "password": "not-a-secret"}
    with mock.patch.dict(os.environ, {integrations.KEY: KEY}):
        for t, kind, fields in (
                (SHAPES, "slack", {"webhook_url": "https://hooks.slack.com/services/seed"}),
                (SHAPES, "splunk", {"url": "https://splunk.example.com:8088/services/collector/event", "hectoken": "x"}),
                (SHAPES, "elastic", {"url": "https://elastic.example.com:9200/issues/_doc", **login}),
                (SHAPES, "bbot", {"otx": {"api_key": "one"}, "chaos": {"api_key": ["one", "two"]}}),
                (SHAPES, "jira", {"url": "https://seed-example.atlassian.net", "email": "seed@example.test", "token": "x",
                                  "project": "SEED"}),
                (LONGEST, "servicenow", {"url": "https://seed-example.service-now.com", **login})):
            integrations.save(conn, t, kind, fields, "operator", None)
        # `save` allows one ticket system for each customer, but the table does not.
        fields = {"repository": "example/seed", "token": "x"}
        insert(conn, "integrations", {"tenant": LONGEST, "kind": "github", "shown": {"repository": "example/seed", "token": True},
                                      "secret": integrations._seal(integrations._box(), LONGEST, "github", fields),
                                      "actor": "operator"})


def inventory(conn, store):
    """Projections in every state, of evidence without a run and with records that nobody can read."""
    when = at(-70).isoformat()
    good = [{"type": "DNS_RESOLUTION", "data": {"name": name, "ip": ip}} for name, ip in (
        ("www.everything.example", "203.0.113.10"), ("_dmarc.everything.example", "2001:db8:ff::1"),
        ("bücher.example", "203.0.113.10"))]
    odd = [{"type": "OPEN_TCP_PORT", "data": "x.example:443"}, {"type": "IP_ADDRESS", "data": "fe80::1%\0"},
           {"type": "IP_ADDRESS", "data": "fe80::1%" + "x7" * 3000}, {"type": "DNS_NAME", "data": "\ud800.example"},
           {"type": "IP_ADDRESS", "data": "192.0.2.77", "timestamp": 1e300}]
    lines = gzip.decompress(encode([{"timestamp": when, **row} for row in (*good, *odd)])) + b"half a li\n"
    data, key = gzip.compress(lines, mtime=0), f"tenants/{SHAPES}/first.jsonl.gz"
    replay.register(conn, SHAPES, key, Versioned(store.root).put(key, data), digest(data), lines.count(b"\n"))

    def build():
        projection = replay.start(conn, SHAPES)
        replay.run(conn, store, SHAPES, projection)
        return projection

    with mock.patch.object(replay, "VERSION", "1.0.0"):
        replay.promote(conn, SHAPES, build(), allow_quarantine=True)
    made = story(conn, store)
    with mock.patch.object(replay, "VERSION", "1.2.0"):  # so the next version waits until an admin has compared it
        replay.promote(conn, SHAPES, build(), allow_quarantine=True)
    build()
    with contextlib.suppress(ValueError):
        replay.run(conn, Damaged(), SHAPES, replay.start(conn, SHAPES))
    for name, label, by in (("www", "not_owned", None), ("www", "owned", "owner"), ("_dmarc", "owned", "owner"),
                            ("_dmarc", "unreviewed", "analyst"), ("gone", "not_owned", "analyst")):
        insert(conn, "ownership_decisions", {
            "tenant": SHAPES, "asset_id": asset_id(("domain", f"{name}.everything.example")), "label": label,
            "actor": f"{by}@{SHAPES}.test" if by else "operator", "actor_id": by and fixed(by), "reason": "Seed"})
    # A first scan whose replay was killed: no inventory yet, and the next refresh goes on with this projection.
    scan(conn, store, LONGEST, "y" * 63, "passive", at(-1), [host("www.everything.example", "203.0.113.10")])
    replay.start(conn, LONGEST)
    return made


def journal(conn):
    """One entry for each thing that the audit log can tell and that the steps before did not do."""
    who = f"owner@{SHAPES}.test"
    person, target = {"user": str(fixed("viewer")), "email": f"viewer@{SHAPES}.test"}, {"target": "everything"}
    ticket = {**target, "issue": issue("assigned"), "ticket": "JIRA-1", "system": "jira"}
    planned = {**target, "profile": "standard"}
    entries = {
        "deadlines_changed": {"critical": 1, "high": 30}, "campaign_changed": target,
        "reference_changed": target, "watch_changed": target,
        "asset_decided": {"kind": "domain", "key": "www.everything.example", "label": "owned"},
        "assets_marked": {**target, "hosts": ["www.everything.example"], "add": ["Shop"], "drop": ["Berlin"],
                          "hide": ["public-site"], "show": ["mail"]},
        "cloud_export_added": target, "companies_changed": target,
        "companies_looked_up": {**target, "company": "q1"}, "demo_created": {"targets": []}, "domain_decided": target,
        "integration_deleted": {"kind": "github"}, "invitation_revoked": {"email": "revoked@example.test"},
        "issue_decided": {**target, "action": "accept"}, "member_invited": {**person, "role": "viewer"},
        "member_joined": {**person, "role": "viewer"}, "member_removed": {**person, "role": "viewer"},
        "member_role_changed": {**person, "old": "analyst", "new": "viewer"}, "owner_changed": target,
        "proof_withdrawn": {"value": "old.example"}, "rules_changed": target, "scan_cancelled": {"job": "x"},
        "scan_limit_set": {"max_intensity": "full"}, "scan_requested": {**planned, "kind": "verify"},
        "scans_resumed": {"target": None}, "schedule_failed": {**planned, "error": "x"}, "schedule_removed": target,
        "schedule_set": {**planned, "every_hours": 24}, "target_created": {**target, "kind": "owned"},
        "tenant_created": {}, "ticket_opened": ticket, "ticket_updated": ticket,
    }
    everywhere = {
        "login": {"ip": "192.0.2.7"}, "login_refused": {"during": "password_change"}, "password_changed": {},
        "password_reset": person, "account_disabled": person, "account_enabled": person, "platform_stopped": {},
        "platform_resumed": {},
    }
    for t, rows in ((SHAPES, entries), (None, everywhere)):
        for action, detail in rows.items():
            insert(conn, "audit_log", {"tenant": t, "actor": who, "actor_id": fixed("owner"), "action": action,
                                       "detail": detail})


def service_table(conn):
    """Rows of `services` for each `tls_state`, by hand in place of those that came with the State.

    What scans tell today is in the body and in the columns. What only later versions will tell (labels) is in the
    columns alone.
    """
    # Two stay: one that is gone and one that is not seen by the rules, from the scans.
    conn.execute("DELETE FROM services WHERE tenant=%s AND target='everything' AND host <> ALL(%s)",
                 (SHAPES, ["removed.everything.example", "missed.everything.example"]))

    def row(host, port, tls_state, first, last, ips=(), tech=(), issues=(), body=(), **columns):
        body = {"host": host, "port": port, "domain": "everything.example", "ips": list(ips), "network": None, "url": "",
                "title": "", "status": None, "src": "", "sites": [], "tech": list(tech), "host_tech": [],
                "issues": list(issues), "score": max((i["score"] for i in issues), default=0), "mine": "unsure",
                "tags": [], "tracked": False, "cloud": None, "first_seen": at(first).isoformat(), "last_seen": at(last).isoformat(),
                "new": False, "seen": "here", "seen_why": "", "changes": [], "changed_at": None,
                "cname": columns.get("cname", []), "redirect": "", "server": "", "protocols": None,
                "tls": {"state": tls_state, "why": "", "at": at(last).isoformat()}, **dict(body)}
        if tls_state == "read":
            body["tls"] |= {"subject": host, "names": [host], "not_before": at(-90).isoformat(),
                            **{name: columns[f"tls_{name}"] for name in ("issuer", "sha256", "self_signed")},
                            "not_after": columns["tls_not_after"].isoformat()}
        elif tls_state != "none":
            body["tls"]["why"] = {"silent": "no_certificate"}.get(tls_state, "unreadable" if port == 443 else "no_website")
        words = [host, body["url"], body["title"], *ips, *(body["cname"] or []), *(f"{t['name']} {t['version']}" for t in tech),
                 *body["tags"], columns.get("tls_issuer"), *(i["title"] for i in issues)]
        values = {
            "tenant": SHAPES, "target": "everything", "host": host, "port": port, "domain": body["domain"],
            "ips": list(ips), "title": body["title"], "status": body["status"],
            "network": body["network"] and body["network"]["provider"],
            "tls_state": tls_state, "tech": [t["name"].lower() for t in tech], "tags": body["tags"],
            "ownership": body["mine"], "cloud": body["cloud"], "score": body["score"], "issues": len(issues),
            "is_new": body["new"], "first_seen": at(first), "last_seen": at(last),
            "search": " ".join(filter(None, words)).lower(), "body": Jsonb(body), **columns,
        }  # not `insert`, which would make JSON of the lists
        marks = ",".join("%s::inet[]" if name == "ips" else "%s" for name in values)
        conn.execute(f"INSERT INTO services({','.join(values)}) VALUES({marks})", list(values.values()))

    site = {"url": SITE, "title": "Everything", "status": 302, "src": "", "redirect": "/login", "server": "seed/1.0"}
    row("www.everything.example", 443, "read", -60, -10, ips=["203.0.113.10", "2001:db8:a::1"],
        tech=[{"name": "Nginx", "category": "server", "text": "Serves websites.", "version": "1.2.3", "raw": ["nginx"]}],
        issues=[{"id": issue("assigned"), "title": "Assigned", "severity": "CRITICAL", "score": 80}],
        body={**site, "sites": [site], "network": {"provider": "aws", "region": "eu-central-1", "shared": False},
              "mine": "confirmed", "tags": ["Berlin"], "tracked": True, "cloud": "yours",
              "protocols": {"version": "tls13", "versions": ["tls10", "tls13"]},
              "labels": [{"id": "sign-in", "name": "Sign-in", "why": "It sends you to /login"}],
              "hidden_labels": [{"id": "public-site", "name": "Public site", "why": "The name contains “www”"}]},
        cname=["shop.supplier.example", "edge.supplier.example"], categories=["server"], labels=["Sign-in"], changed_at=at(-10),
        tls_not_after=at(80), tls_issuer="Seed CA", tls_sha256="a" * 64, tls_self_signed=True)
    row("cdn.everything.example", 443, "read", -10, -1, ips=["2001:db8:c::1"],
        body={"network": {"provider": "cloudflare", "region": "", "shared": True}, "cname": None},
        tls_not_after=at(-1), tls_issuer="Seed CA", tls_sha256="b" * 64, tls_self_signed=False)
    row("2001:db8:ff::1", 65535, "silent", -1, -1, ips=["2001:db8:ff::1"],
        body={"new": True, "tls": {"state": "silent", "why": "no_certificate", "at": at(-1).isoformat(),
                                   "before": {"at": at(-40).isoformat(), "not_after": at(20).isoformat()}}})
    moved = at(-10).isoformat()
    row("gone.everything.example", 1, "none", -60, -30, present=False, changed_at=at(-10), body={
        "seen": "gone", "seen_why": "The standard scan looked there and didn't find it", "changed_at": moved, "changes": [
            {"at": moved, "what": "service", "before": "here", "after": "gone", "sure": True},
            {"at": at(-30).isoformat(), "what": "software", "before": "nginx 1.2.3", "after": "nginx 1.2.4", "sure": False}]})
    row("lost.everything.example", 8443, "unknown", -10, -10, body={"seen": "unseen", "seen_why": "http failed", "mine": ""})
    row("odd.everything.example", 443, "unknown", -10, -10)


def settle(conn):
    """Everything that the program dated with now() happened at noon, so that every run gives the same rows."""
    for table, column in conn.execute(
            "SELECT c.table_name, c.column_name FROM information_schema.columns c JOIN information_schema.tables t "
            "USING(table_schema, table_name) WHERE c.table_schema='easm' AND t.table_type='BASE TABLE' "
            "AND c.data_type='timestamp with time zone'").fetchall():
        conn.execute(f"UPDATE {table} SET {column}=%s WHERE {column}=now()", (noon(),))


def shapes(dsns, store):
    """The customers SHAPES and LONGEST."""
    with contextlib.closing(psycopg.connect(dsns["admin"], autocommit=True)) as conn, conn.transaction():
        conn.execute("SET LOCAL search_path=easm,public")
        insert(conn, "tenants", {"id": SHAPES, "name": "Shapes", "max_intensity": "full"},
               {"id": LONGEST, "name": "A name\x1b[2J that\nmoves the cursor"})
        conn.execute("UPDATE tenants SET critical_days=1 WHERE id=%s", (SHAPES,))
        conn.execute("UPDATE tenants SET critical_days=3650, high_days=3650 WHERE id=%s", (LONGEST,))
        nets = {"aws": [("2001:db8:a::/48", "eu-central-1", False)], "google": [("2001:db8:b::/48", "", False)],
                "cloudflare": [("2001:db8:c::/48", "", True)]}
        epss = {"at": f"{noon():%Y-%m-%dT%H:%M:%SZ}", "scores": {"CVE-1999-0001": 0.5}}
        insert(conn, "public_lists", {"name": "intel", "body": {"kev": None, "epss": epss}, "updated_at": just_now()},
               {"name": "ranges", "body": {name: ranges.table(rows) for name, rows in nets.items()}, "updated_at": at(-3)})
        people(conn)
        grants = permissions(conn, store)
        made = inventory(conn, store)
        records(conn)
        work(conn, grants, made)
        services(conn)
        journal(conn)
        settle(conn)
        for target in ("everything", "supplier"):
            state.state(conn, store, SHAPES, target)
        conn.execute("UPDATE target_states SET signature='of an older version' WHERE tenant=%s AND target='supplier'", (SHAPES,))
        service_table(conn)  # after the State, which writes this table too
        settle(conn)


def fill(dsns):
    """Everything goes into the database, the evidence too, so that a copy of it is complete."""
    with tempfile.TemporaryDirectory() as folder, contextlib.closing(psycopg.connect(dsns["admin"], autocommit=True)) as conn:
        store = LocalEvidence(folder)
        with conn.cursor() as cur:
            cur.executemany("INSERT INTO easm.tenants(id, name) VALUES(%s,%s)",
                            [(t, t.title()) for t in (DEMO, CUSTOMER, NEIGHBOUR)])
        about = {DEMO: companies(dsns, store, DEMO), **{t: customer(dsns, store, t) for t in (CUSTOMER, NEIGHBOUR)}}
        shapes(dsns, store)
        files = io.BytesIO()
        with tarfile.open(fileobj=files, mode="w") as archive:
            archive.add(folder, ".")
        conn.execute("CREATE TABLE public.seed(about jsonb, files bytea)")
        conn.execute("INSERT INTO public.seed VALUES(%s,%s)", (Jsonb(about), files.getvalue()))
        conn.execute("VACUUM ANALYZE")
