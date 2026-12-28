"""Customers with data of every kind. Building one takes seconds, so support.py keeps three in a template.

`DEMO` has the made-up companies and nothing else. `CUSTOMER` and `NEIGHBOUR` are the same as each other, to show that
one never sees or changes the other; they also have an inventory, members and an invitation.
"""
import contextlib
import datetime as dt
import io
import json
import tarfile
import tempfile
from pathlib import Path
from unittest import mock

import psycopg
from argon2 import PasswordHasher
from psycopg.types.json import Jsonb

from easm import accounts, db, demo, replay, state
from easm.evidence import LocalEvidence, digest, encode

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
DEMO, CUSTOMER, NEIGHBOUR = "seed-demo", "seed-customer", "seed-neighbour"
CHEAP = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)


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
    quiet = next(i for i in real["issues"] if i["status"] == "open" and i["profile"] == "standard")
    src = next(part for part in json.dumps(real["assets"]).split('"') if "/shots/" in part)
    run, _, shot = src.partition("/shots/")[2].partition("/")
    return {"target": "northwind-robotics", "issue": quiet["id"], "run": run, "shot": shot, "kind": "github",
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


def fill(dsns):
    """Everything goes into the database, the evidence too, so that a copy of it is complete."""
    with tempfile.TemporaryDirectory() as folder, contextlib.closing(psycopg.connect(dsns["admin"], autocommit=True)) as conn:
        store = LocalEvidence(folder)
        with conn.cursor() as cur:
            cur.executemany("INSERT INTO easm.tenants(id, name) VALUES(%s,%s)",
                            [(t, t.title()) for t in (DEMO, CUSTOMER, NEIGHBOUR)])
        about = {DEMO: companies(dsns, store, DEMO), **{t: customer(dsns, store, t) for t in (CUSTOMER, NEIGHBOUR)}}
        files = io.BytesIO()
        with tarfile.open(fileobj=files, mode="w") as archive:
            archive.add(folder, ".")
        conn.execute("CREATE TABLE public.seed(about jsonb, files bytea)")
        conn.execute("INSERT INTO public.seed VALUES(%s,%s)", (Jsonb(about), files.getvalue()))
        conn.execute("VACUUM ANALYZE")
