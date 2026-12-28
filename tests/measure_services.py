"""How long the table of services takes with 5,000 and 50,000 made-up services. Not a test:

    uv run python tests/measure_services.py
    uv run python tests/measure_services.py scans    # only the rows of 30 scans, without a database

It uses the shared server of the tests, and its database is gone when it ends.
"""
import json
import os
import sys
import time

import server

os.environ["EASM_TEST_DATABASE_URL"] = os.getenv("EASM_TEST_DATABASE_URL") or server.ensure() or ""
import support  # noqa: E402  it reads the address when it is imported

import psycopg  # noqa: E402

from easm import db, services, state, targets  # noqa: E402
from easm.recon import exports, model, register, technology, view  # noqa: E402
from easm.recon import services as recon_services  # noqa: E402
from test_recon_view import workspace  # noqa: E402

SOFTWARE = ("nginx", "PHP", "WordPress", "jQuery", "Apache", "Bootstrap", "OpenSSH", "Grafana")
FILTERS = ({}, {"q": ["shop -tech:php"]}, {"q": ["tech:nginx title:page"]}, {"q": ["nowhere"]},
           {"q": [" ".join(f"-word{n}" for n in range(services.MOST_WORDS))]}, {"ip": ["10.0.0.0/20"]},
           {"tech": ["nginx", "php"], "status": ["2xx"], "tag": [""]}, {"cert": ["soon"], "web": ["yes"]})


def row(n):
    """A row as recon.services.rows makes it, of about the usual size."""
    host, port = f"host{n // 2}.shop{n % 90}.corp.test", (443, 80, 22, 8443)[n % 4]
    url = f"https://{host}:{port}/" if n % 4 != 2 else ""
    site = {"url": url, "title": f"Page {n % 700} of the shop", "status": (200, 301, 404, 503)[n // 4 % 4], "src": ""}
    tech = [{**technology.about(raw), "version": f"{n % 9}.{i}", "raw": [raw]}
            for i in range(n % 5) for raw in [SOFTWARE[(n + i) % 8].lower()]]
    ip = f"10.{n >> 16}.{n >> 8 & 255}.{n & 255}"
    issues = [{"id": f"{n:020}-{i}", "title": "A page asks for a password without encryption", "severity": "HIGH",
               "score": 70 - i} for i in range(n % 3)]
    return {
        "host": host, "port": port, "domain": f"shop{n % 90}.corp.test", "ips": [ip, f"2001:db8::{n % 65536:x}"],
        "network": {"provider": ("aws", "azure")[n % 2], "region": "", "shared": False} if n % 3 else None,
        **(site if url else {**site, "title": "", "status": None}),
        "sites": [site] if url else [], "tech": tech, "host_tech": [], "issues": issues, "score": 70 if issues else 0,
        "mine": "confirmed", "tags": ["Berlin"] if n % 6 == 0 else [], "cloud": "missing", "new": n % 50 == 0,
        "first_seen": "2026-01-11T00:00:00Z", "last_seen": "2026-01-12T00:00:00Z", "redirect": "", "server": "", "seen": "here",
        "tls": {"state": "read", "why": "", "at": "2026-01-12T00:00:00Z", "not_after": f"2027-{n % 12 + 1:02}-01T00:00:00Z",
                "issuer": f"CA {n % 5}", "sha256": f"{n:064}", "self_signed": n % 40 == 0}, "protocols": None, "labels": [{"id": "sign-in", "name": "Sign-in", "why": "x"}] * (n % 2),
        "cname": [f"c{n % 300}.cdn.test"] if n % 3 else [], "categories": sorted({each["category"] for each in tech}),
        "changes": [{"at": f"2026-01-{day + 1:02}T00:00:00Z", "what": "title", "before": f"Page {day}", "after": "Shop",
                     "sure": True} for day in reversed(range(n % 21))],
    }  # fmt: skip


def timed(what, work):
    started = time.perf_counter()
    result = work()
    print(f"  {time.perf_counter() - started:7.3f} s  {what}", flush=True)
    return result


def scanned(t, rows):
    """A finished scan with a snapshot of about the usual size, for `last_scan`."""
    hosts = {r["host"]: {"ips": r["ips"], "sites": r["sites"], "tech": r["tech"], "path": []} for r in rows}
    body = json.dumps({"snapshot": {"finished": True, "hosts": hosts}})
    with psycopg.connect(support.database()["admin"], autocommit=True) as admin:
        admin.execute("SET search_path=easm,public")
        admin.execute("DELETE FROM run_snapshots WHERE tenant=%s", (t,))
        if not admin.execute("SELECT active_projection FROM tenants WHERE id=%s", (t,)).fetchone()[0]:
            admin.execute("INSERT INTO pipeline_versions(id, configuration) VALUES('measure', '{}') ON CONFLICT DO NOTHING")
            projection, = admin.execute("INSERT INTO projections(tenant, pipeline, status) VALUES(%s, 'measure', 'active') "
                                        "RETURNING id", (t,)).fetchone()
            admin.execute("UPDATE tenants SET active_projection=%s WHERE id=%s", (projection, t))
            evidence, = admin.execute(
                "INSERT INTO evidence_objects(tenant, run, path, object_key, sha256, record_count) "
                "VALUES(%s, 'run', 'x', %s, 'x', 0) RETURNING id", (t, f"tenants/{t}/x")).fetchone()
            admin.execute("INSERT INTO scan_runs(tenant, id, target, purpose, at, manifest, last_evidence) "
                          "VALUES(%s, 'run', 'corp', 'scan', now(), '{}', %s)", (t, evidence))
        admin.execute("INSERT INTO run_snapshots(tenant, projection, run, target, at, body) "
                      "SELECT id, active_projection, 'run', 'corp', now(), %s FROM tenants WHERE id=%s", (body, t))


def measure(conn, t, count):
    print(f"{count:,} services")
    rows = [row(n) for n in range(count)]
    assert timed("first save", lambda: services.save(conn, t, "corp", rows)) == count
    assert timed("save without changes", lambda: services.save(conn, t, "corp", rows)) == 0
    rows[::100] = [{**r, "title": "Another title"} for r in rows[::100]]
    assert timed("save with 1% changed", lambda: services.save(conn, t, "corp", rows)) == len(rows[::100])
    for sort in services.SORTS:
        timed(f"list by {sort}", lambda: services.search(conn, t, "corp", {}, sort=sort))
    timed("total and number of hosts alone", lambda: services.search(conn, t, "corp", {}, limit=0))
    timed("what there is to filter by", lambda: services.known(conn, t, "corp"))
    scanned(t, rows)
    assert timed("when it was scanned", lambda: state.last_scan(conn, t, "corp"))
    timed("list, last page", lambda: services.search(conn, t, "corp", {}, offset=count - 50))
    for by in services.GROUPS:
        timed(f"groups by {by}", lambda: services.groups(conn, t, "corp", {}, by))
    for filters in FILTERS[1:]:
        found = timed(f"list with {str(filters)[:70]}", lambda: services.search(conn, t, "corp", filters))
        print(f"             found {found['total']:,}")
        timed("  its groups by tech", lambda: services.groups(conn, t, "corp", filters, "tech"))
    with conn.transaction():
        timed("all as CSV", lambda: exports.services_csv(services.every(conn, t, "corp", {})))
    for offset in (0, 10**9):
        found = timed("what changed, " + ("last page" if offset else "first page"),
                      lambda: services.changes(conn, t, "corp", {"gone": ["yes", "no"]}, offset))
    print(f"             of {found['total']:,}")
    timed("one service", lambda: services.one(conn, t, "corp", rows[-1]["host"], rows[-1]["port"]))


def scan(number, count, restless):
    """One finished scan of `count` services. In each, one of `restless` is different and one of 50 is missing: half of
    those with their name, and the others have a name that was removed."""
    snap = model.Snapshot(f"corp.standard.202601{number + 1:02}-000000", "corp", "standard",
                          f"202601{number + 1:02}-000000", True, ["certificate", "crt", "dnsx", "http", "portscan"], tls_read=True)
    snap.lookups = {"corp.test": True}
    start = {"type": "DNS_NAME", "value": "corp.test", "module": "SEED", "text": ""}
    snap.hosts["corp.test"] = {"host": "corp.test", "ips": ["10.0.0.1"], "tags": [], "path": [start]}
    for n in range(count):
        r, news = row(n), number if (n + number) % restless == 0 else 0
        host, port = r["host"], r["port"]
        if (n + number) % 50 == 0:
            if n % 2:
                snap.lookups[host] = False
                snap.hosts[host] = {"host": host, "ips": [], "tags": ["seed"], "path": [{**start, "value": host}]}
            continue
        snap.lookups[host] = True
        path = [start, *({"type": kind, "value": host, "module": module, "text": ""}
                         for kind, module in (("DNS_NAME", "crt"), ("OPEN_TCP_PORT", "portscan")))]
        snap.hosts[host] = {"host": host, "ips": [f"10.1.{news}.{n % 250}"] if news else r["ips"], "tags": [], "path": path[:2]}
        snap.ports[f"{host}:{port}"] = {"host": host, "port": port, "path": path}
        if url := r["url"]:
            path = [*path, {"type": "URL", "value": url, "module": "http", "text": ""}]
            snap.sites[model.origin(url)] = {"url": url, "host": host, "port": port, "title": f"{r['title']} {news}", "body_hash": "",
                                             "status": r["status"], "screenshot": "", "path": path, **model.PAGE}
            if url.startswith("https:"):
                snap.tls[f"{host}:{port}"] = {"host": host, "port": port, **{name: r["tls"][name] for name in ("not_after", "issuer")},
                                              "sha256": f"{n}.{news}", "self_signed": False, "names": [host]}
            for tech in r["tech"]:
                version = f"{tech['version']}.{news}"
                snap.tech.append({"name": tech["name"], "version": version, "cpe": "", "host": host, "port": port, "url": url})
                snap.tech_paths[model.origin(url), tech["name"], version] = path
    return register.Run(snap, {"ok": True, "failed": {}, "skipped": {}, "blind": []}, True)


def measure_scans(count=5_000, scans=30):
    for what, restless in (("one of 100 different each time", 100), ("every second one different each time", 2)):
        print(f"{scans} scans of {count:,} services, {what}")
        ws = workspace(*(scan(number, count, restless) for number in range(scans)))
        body = timed("the State without its services", lambda: view.body(ws))
        for _ in range(2):
            rows = timed("the rows of its services", lambda: recon_services.rows(ws, body))
        print(f"             {len(rows):,} rows, {sum(len(r.get('changes', ())) for r in rows):,} changes")


def main():
    measure_scans()
    if sys.argv[1:] == ["scans"]:
        return
    if not support.ADMIN:
        raise SystemExit("this needs the database server of the tests, so start Docker")
    t = support.new_tenant("measure")
    with db.connect(support.database()["app"], t) as conn:
        conn.execute("SET statement_timeout='20s'")  # as for the service
        targets.create(conn, t, "corp", "Corp", "owned", "measure", None)
        for count in (5_000, 50_000):
            measure(conn, t, count)
            services.save(conn, t, "corp", [])  # or the next first save would find some of its rows


if __name__ == "__main__":
    main()
