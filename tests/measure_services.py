"""How long the table of services takes with 5,000 and 50,000 made-up services. Not a test:

    uv run python tests/measure_services.py

It uses the shared server of the tests, and its database is gone when it ends.
"""
import os
import time

import server

os.environ["EASM_TEST_DATABASE_URL"] = os.getenv("EASM_TEST_DATABASE_URL") or server.ensure() or ""
import support  # noqa: E402  it reads the address when it is imported

from easm import db, services, targets  # noqa: E402
from easm.recon import exports  # noqa: E402

SOFTWARE = ("nginx", "PHP", "WordPress", "jQuery", "Apache", "Bootstrap", "OpenSSH", "Grafana")
FILTERS = ({}, {"q": ["shop -tech:php"]}, {"q": ["tech:nginx title:page"]}, {"q": ["nowhere"]},
           {"q": [" ".join(f"-word{n}" for n in range(services.MOST_WORDS))]}, {"ip": ["10.0.0.0/20"]},
           {"tech": ["nginx", "php"], "status": ["2xx"], "tag": [""]}, {"cert": ["soon"], "web": ["yes"]})


def row(n):
    """A row as recon.services.rows makes it, of about the usual size."""
    host, port = f"host{n // 2}.shop{n % 90}.corp.test", (443, 80, 22, 8443)[n % 4]
    url = f"https://{host}:{port}/" if n % 4 != 2 else ""
    site = {"url": url, "title": f"Page {n % 700} of the shop", "status": (200, 301, 404, 503)[n // 4 % 4], "src": ""}
    tech = [{"name": SOFTWARE[(n + i) % 8], "version": f"{n % 9}.{i}"} for i in range(n % 5)]
    ip = f"10.{n >> 16}.{n >> 8 & 255}.{n & 255}"
    issues = [{"id": f"{n:020}-{i}", "title": "A page asks for a password without encryption", "severity": "HIGH",
               "score": 70 - i} for i in range(n % 3)]
    return {
        "host": host, "port": port, "domain": f"shop{n % 90}.corp.test", "ips": [ip, f"2001:db8::{n % 65536:x}"],
        "network": (None, "aws", "azure")[n % 3], **(site if url else {**site, "title": "", "status": None}),
        "sites": [site] if url else [], "tech": tech, "host_tech": [], "issues": issues, "score": 70 if issues else 0,
        "mine": "confirmed", "tags": ["Berlin"] if n % 6 == 0 else [], "cloud": "missing", "new": n % 50 == 0,
        "first_seen": "2026-01-11T00:00:00Z", "last_seen": "2026-01-12T00:00:00Z", "tls_state": "read",
        "tls_not_after": f"2027-{n % 12 + 1:02}-01T00:00:00Z", "tls_issuer": f"CA {n % 5}", "labels": ["Login"] * (n % 2),
        "cname": [f"c{n % 300}.cdn.test"] if n % 3 else [], "categories": ["web"],
    }  # fmt: skip


def timed(what, work):
    started = time.perf_counter()
    result = work()
    print(f"  {time.perf_counter() - started:7.3f} s  {what}", flush=True)
    return result


def measure(conn, t, count):
    print(f"{count:,} services")
    rows = [row(n) for n in range(count)]
    assert timed("first save", lambda: services.save(conn, t, "corp", rows)) == count
    assert timed("save without changes", lambda: services.save(conn, t, "corp", rows)) == 0
    rows[::100] = [{**r, "title": "Another title"} for r in rows[::100]]
    assert timed("save with 1% changed", lambda: services.save(conn, t, "corp", rows)) == len(rows[::100])
    for sort in services.SORTS:
        timed(f"list by {sort}", lambda: services.search(conn, t, "corp", {}, sort=sort))
    timed("list, last page", lambda: services.search(conn, t, "corp", {}, offset=count - 50))
    for by in services.GROUPS:
        timed(f"groups by {by}", lambda: services.groups(conn, t, "corp", {}, by))
    for filters in FILTERS[1:]:
        found = timed(f"list with {str(filters)[:70]}", lambda: services.search(conn, t, "corp", filters))
        print(f"             found {found['total']:,}")
        timed("  its groups by tech", lambda: services.groups(conn, t, "corp", filters, "tech"))
    with conn.transaction():
        timed("all as CSV", lambda: exports.services_csv(services.every(conn, t, "corp", {})))
    timed("one service", lambda: services.one(conn, t, "corp", rows[-1]["host"], rows[-1]["port"]))


def main():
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
