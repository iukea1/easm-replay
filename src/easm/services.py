"""The services of a target in the table `services`, to search and page through.

A cache, made from the scans and people's answers. It may be emptied at any time together with target_states, never
alone: the signature there vouches for both, so an empty table would pass as up to date.
"""
import json

BATCH = 1000  # rows in one statement, so that each stays far below the time limit


def columns(row):
    """The table's columns for a row of recon.services.rows. The only place that says what comes from where."""
    software = [f"{tech['name']} {tech['version']}".strip() for tech in row["tech"]]
    words = [row["host"], row["url"], row["title"], *row["ips"], *software, *row["tags"],
             *(issue["title"] for issue in row["issues"])]
    return {
        **{name: row[name] for name in ("host", "port", "domain", "title", "status", "network", "tags", "cloud",
                                        "score", "first_seen", "last_seen")},
        "ips": [ip.partition("%")[0] for ip in row["ips"]],  # inet knows no zones, as in fe80::1%eth0
        "tech": sorted({tech["name"].lower() for tech in row["tech"]}),
        "ownership": row["mine"],
        "issues": len(row["issues"]),
        "is_new": row["new"],
        "present": row.get("present", True),
        **{name: row.get(name, []) for name in ("cname", "categories", "labels")},
        "tls_state": row.get("tls_state", "unknown"),
        **{name: row.get(name) for name in ("tls_not_after", "tls_issuer", "tls_sha256", "tls_self_signed",
                                            "changed_at")},
        "search": " ".join(filter(None, words)).lower(),
        "body": row,
    }  # fmt: skip


def save(conn, t, target, rows):
    """Make the table say what `rows` say. Returns how many rows were written or removed."""
    made = [columns(row) for row in rows]
    # As text before the lock is taken, because this is most of the work for a large target.
    batches = [json.dumps(made[start:start + BATCH]) for start in range(0, len(made), BATCH)]
    with conn.transaction():
        # Whoever saves the same target at the same time waits, or the rows of both would be mixed.
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"services/{t}/{target}",))
        changed = 0
        for batch in batches:
            names = list(made[0])  # from `columns`, never from outside
            values = [name for name in names if name not in ("host", "port")]
            changed += conn.execute(
                f"INSERT INTO services(tenant, target, {', '.join(names)}) "
                f"SELECT %s, %s, {', '.join(names)} FROM jsonb_populate_recordset(NULL::services, %s::jsonb) "
                "ON CONFLICT (tenant, target, host, port) DO UPDATE SET "
                f"{', '.join(f'{name}=excluded.{name}' for name in values)} "
                # Not the body alone: a new version of `columns` may read the same body differently.
                f"WHERE ({', '.join(f'services.{name}' for name in values)}) IS DISTINCT FROM "
                f"({', '.join(f'excluded.{name}' for name in values)})", (t, target, batch)).rowcount
        kept = {(row["host"], row["port"]) for row in rows}
        gone = [(t, target, *key) for key in conn.execute(
            "SELECT host, port FROM services WHERE tenant=%s AND target=%s", (t, target)).fetchall() if key not in kept]
        if gone:
            with conn.cursor() as cur:  # one by one along the primary key, however little is known about the table
                cur.executemany("DELETE FROM services WHERE tenant=%s AND target=%s AND host=%s AND port=%s", gone)
                changed += cur.rowcount
    return changed
