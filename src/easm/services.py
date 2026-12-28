"""The services of a target in the table `services`, to search and page through.

A cache, made from the scans and people's answers. It may be emptied at any time together with target_states, never
alone: the signature there vouches for both, so an empty table would pass as up to date.

What people type reaches SQL only as a parameter. Names of filters, sorts and groups only choose from the dicts below.
"""
import datetime as dt
import ipaddress
import json
import re

from .recon import KitError, technology

BATCH = 1000  # rows in one statement, so that each stays far below the time limit
MOST_ROWS = 200  # of a list at once
MOST_GROUPS = 500
MOST_VALUES = 500  # of one filter
MOST_WORDS = 50  # in the search box
LONGEST = 1000  # characters in the search box
PATIENCE = "15s"  # for others who save the same target. The first 50,000 rows take 5 seconds, and a statement may take 20


def columns(row):
    """The table's columns for a row of recon.services.rows. The only place that says what comes from where."""
    tls, cname = row["tls"], row["cname"] or []  # None: aliases in an unknown order
    # The proper spelling and those of the scan, because people search for either
    software = [f"{name} {tech['version']}".strip() for tech in row["tech"] for name in _spellings(tech)]
    labels = [label["name"] for label in row.get("labels", [])]  # without those that a person hid
    words = [row["host"], row["url"], row["title"], *row["ips"], *cname, *software, *row["tags"], *labels, tls.get("issuer"),
             *(issue["title"] for issue in row["issues"])]
    return {
        **{name: row[name] for name in ("host", "port", "domain", "title", "status", "tags", "cloud", "score",
                                        "first_seen", "last_seen")},
        "network": row["network"] and row["network"]["provider"],
        "ips": [ip.partition("%")[0] for ip in row["ips"]],  # inet knows no zones, as in fe80::1%eth0
        "tech": sorted({tech["name"].lower() for tech in row["tech"]}),
        "ownership": row["mine"],
        "issues": len(row["issues"]),
        "is_new": row["new"],
        "present": row.get("seen") != "gone",  # one that a scan could not see may well be there
        "cname": cname,
        "categories": row.get("categories", []),
        "labels": labels,
        "tls_state": tls["state"],
        **{f"tls_{name}": tls.get(name) for name in ("not_after", "issuer", "sha256", "self_signed")},
        "changed_at": row.get("changed_at"),
        "search": " ".join(filter(None, words)).lower(),
        "body": row,
    }  # fmt: skip


def _spellings(tech):
    return {name.lower(): name for name in (*tech.get("raw", ()), tech["name"])}.values()


def save(conn, t, target, rows):
    """Make the table say what `rows` say. Returns how many rows were written or removed."""
    made = [columns(row) for row in rows]
    # As text before the lock is taken, because this is most of the work for a large target.
    batches = [json.dumps(made[start:start + BATCH]) for start in range(0, len(made), BATCH)]
    with conn.transaction():
        # For this transaction alone, and only where there is a limit: 0 is none.
        conn.execute("SELECT set_config('lock_timeout', %s, true) WHERE current_setting('lock_timeout') <> '0'", (PATIENCE,))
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


def stamp(conn, t, target):
    """Another one after every change of the rows, whoever made it: how many there are, and the newest transaction."""
    return conn.execute("SELECT count(*), max(xmin::text::bigint) FROM services WHERE tenant=%s AND target=%s",
                        (t, target)).fetchone()


# Filters. Each is a function: values in, (SQL, parameters) out. The empty text finds what has none,
# because no value is ever empty, while "none" may well be somebody's tag.

# One text for each service, or NULL
TEXTS = {
    "host": "host", "port": "port::text", "domain": "nullif(domain, '')", "title": "nullif(title, '')",
    "network": "nullif(network, '')", "issuer": "nullif(tls_issuer, '')", "cloud": "nullif(cloud, '')",
    "mine": "nullif(ownership, '')",
}  # fmt: skip
# Any number of texts
LISTS = {"tech": "tech", "category": "categories", "label": "labels", "tag": "tags", "cname": "cname"}
STATUS_CLASS = "status / 100 || 'xx'"
# PostgreSQL makes both sides lower case: Python does it differently for some letters, such as a Greek s.
SAME = "= ANY(ARRAY(SELECT lower(v) FROM unnest(%s::text[]) v))"


def _exactly(text):
    """One of the values is this text."""
    return lambda values: (f"lower({text}) {SAME} OR %s AND {text} IS NULL", [values, "" in values])


def _status(values):
    """A code, a class such as 4xx, or "none"."""
    return (f"status::text = ANY(%s) OR lower({STATUS_CLASS}) {SAME} OR %s AND status IS NULL",
            [values, values, "" in values or "none" in values])


def _contains(column):
    """One of the values is in this list."""
    return lambda values: (
        f"EXISTS (SELECT FROM unnest({column}) x WHERE x <> '' AND lower(x) {SAME}) "
        f"OR %s AND NOT EXISTS (SELECT FROM unnest({column}) x WHERE x <> '')", [values, "" in values])


def spelled(name, values):
    """The values of a filter as its groups have them, whatever spelling somebody typed or saved in a view."""
    return [value and technology.about(value)["name"] for value in values] if name == "tech" else values


def _choice(**choices):
    """One of a few words, each with its condition. Another word finds nothing."""
    def sql(values):
        words = dict.fromkeys(value.lower() or "none" for value in values)
        return " OR ".join(choices[word] for word in words if word in choices) or "false", []
    return sql


def _since(column):
    def sql(values):
        return f"{column} >= %s", [min(map(_moment, values))]
    return sql


def _moment(text):
    try:
        found = dt.datetime.fromisoformat(text)
        # In UTC, because PostgreSQL refuses some time zones that Python knows
        return found.replace(tzinfo=found.tzinfo or dt.timezone.utc).astimezone(dt.timezone.utc)
    except (ValueError, OverflowError):
        raise KitError("enter a date such as 2026-01-31") from None


WITHIN = "x <<= ANY(%s::text[]::inet[])"


def _networks(values):
    networks = []
    for value in values:
        try:
            networks.append(str(ipaddress.ip_network(value.partition("%")[0], strict=False)))  # no zones, as in `columns`
        except ValueError:
            pass  # not an address, so nobody has it
    return networks


def _address(values):
    return f"EXISTS (SELECT FROM unnest(ips) x WHERE {WITHIN}) OR %s AND ips = '{{}}'", [_networks(values), "" in values]


def _search(values):
    """The search box: words, key:value, key:"two words", and a minus in front for "without"."""
    if sum(map(len, values)) > LONGEST:
        raise KitError(f"a search has at most {LONGEST} characters")
    searches = [found for value in values if (found := _words(value))]
    if sum(map(len, searches)) > MOST_WORDS:
        raise KitError(f"a search has at most {MOST_WORDS} words")
    either, params = [], []
    for words in searches:
        every = []
        for without, key, value in words:
            sql, more = KEYS[key](value) if key else ("position(%s IN search) > 0", [value.lower()])
            every.append(f"({sql}) IS NOT TRUE" if without else f"({sql})")  # not NOT, which leaves out NULL
            params += more
        either.append(f"({' AND '.join(every)})")
    return " OR ".join(either) or "true", params


def _words(text):
    """[(without, key or None, value)]. An unknown key belongs to the text, and a key without a value is ignored."""
    found = []
    for minus, key, value in re.findall(r'(-?)(?:([a-z]+):)?("[^"]*"?|\S+)', text, re.IGNORECASE):
        known, value = _key(key), value.replace('"', "")
        if key and not known:
            value = f"{key}:{value}"
        if value and (known or not (value.endswith(":") and _key(value[:-1]))):
            found.append((bool(minus), known, value))
    return found


def _key(text):
    key = text.lower()
    key = {"technology": "tech", "net": "network", "certificate": "cert"}.get(key, key)
    return key if key in KEYS else None


def _part(texts):
    """The value is a part of one of the texts, which a query gives."""
    return lambda value: (f"EXISTS (SELECT FROM ({texts}) x(v) WHERE position(lower(%s::text) IN lower(v)) > 0)", [value])


def _software(value):
    """A part of a name and version: of the scan's spelling, or of the proper one, which may be typed in any other way."""
    names = "SELECT x->>'name' UNION ALL SELECT jsonb_array_elements_text(x->'raw')"
    part = _part(f"SELECT concat_ws(' ', n, x->>'version') FROM jsonb_array_elements(body->'tech') x, LATERAL ({names}) names(n)")
    found = [part(text) for text in dict.fromkeys((value.lower(), technology.proper(value).lower()))]
    return " OR ".join(sql for sql, _ in found), [text for _, texts in found for text in texts]


def _whole(name):
    """As the filter of this name."""
    return lambda value: FILTERS[name]([value.lower()])


FILTERS = {
    "q": _search,
    **{name: _exactly(text) for name, text in TEXTS.items()},
    **{name: _contains(column) for name, column in LISTS.items()},
    "tech": lambda values: _contains("tech")(spelled("tech", values)),
    "status": _status,
    "ip": _address,
    "priority": _choice(critical="score >= 80", high="score BETWEEN 60 AND 79", medium="score BETWEEN 35 AND 59",
                        low="score BETWEEN 1 AND 34", none="score = 0"),
    # A certificate that nobody could read is "unread", never "none".
    "cert": _choice(ended="tls_state = 'read' AND tls_not_after < now()",
                    soon="tls_state = 'read' AND tls_not_after BETWEEN now() AND now() + interval '30 days'",
                    later="tls_state = 'read' AND tls_not_after > now() + interval '30 days'",
                    self="tls_self_signed", plain="tls_state = 'none'", none="tls_state = 'none'",
                    unread="tls_state IN ('silent', 'unknown')"),
    "sha256": _exactly("tls_sha256"),
    "web": _choice(yes="body->>'url' <> ''", no="coalesce(body->>'url', '') = ''"),
    "picture": _choice(yes="body->>'src' <> ''", no="coalesce(body->>'src', '') = ''"),
    "tracked": _choice(yes="body->>'tracked' = 'true'", none="body->>'tracked' IS DISTINCT FROM 'true'"),
    "new": _choice(yes="is_new", no="NOT is_new"),
    "gone": _choice(yes="NOT present", no="present"),
    "seen_since": _since("last_seen"), "first_since": _since("first_seen"), "changed_since": _since("changed_at"),
}  # fmt: skip
# What the search box knows as key:value
KEYS = {
    **{name: _whole(name) for name in ("port", "status", "ip", "network", "cert", "cloud")},
    **{name: _part(f"VALUES ({TEXTS[name]})") for name in ("host", "domain", "title", "issuer")},
    **{name: _part(f"SELECT unnest({LISTS[name]})") for name in ("tag", "cname")},
    "label": _part("SELECT unnest(labels || tags)"),  # people don't care who gave it
    "tech": _software,
}
# (what to sort by, the usual way). Empty is NULL, which goes last both ways.
SORTS = {
    "priority": (("score",), "down"), "name": (("host", "port"), "up"), "host": (("host",), "up"),
    "domain": ((TEXTS["domain"],), "up"), "ip": (("ips[1]",), "up"), "port": (("port",), "up"),
    "title": ((f"lower({TEXTS['title']})",), "up"), "status": (("status",), "up"), "cert": (("tls_not_after",), "up"),
    "first": (("first_seen",), "down"), "last": (("last_seen",), "down"),
}  # fmt: skip
WAYS = {"up": "ASC", "down": "DESC"}
# A query for the values v of one service, each of them once. Spellings that a filter doesn't tell apart are one group.
GROUPS = {
    **{name: f"SELECT {text}" for name, text in TEXTS.items()},
    **{name: f"SELECT min(x) FROM unnest({column}) x WHERE x <> '' GROUP BY lower(x)" for name, column in LISTS.items()},
    "status": f"SELECT {STATUS_CLASS}",
    "ip": "SELECT DISTINCT host(x) FROM unnest(ips) x",
    "priority": "SELECT CASE WHEN score >= 80 THEN 'critical' WHEN score >= 60 THEN 'high' WHEN score >= 35 THEN 'medium' "
                "WHEN score > 0 THEN 'low' END",
    # By the words of the filter. One that signed itself is in two groups.
    "cert": "SELECT CASE WHEN tls_state = 'none' THEN 'plain' WHEN tls_state <> 'read' THEN 'unread' "
            "WHEN tls_not_after < now() THEN 'ended' WHEN tls_not_after <= now() + interval '30 days' THEN 'soon' "
            "ELSE 'later' END UNION ALL SELECT 'self' WHERE tls_self_signed",
    "tracked": "SELECT CASE WHEN body->>'tracked' = 'true' THEN 'yes' END",
    "web": "SELECT CASE WHEN body->>'url' <> '' THEN 'yes' ELSE 'no' END",
}


def _pick(known, name, what):
    if name not in known:
        raise KitError(f"{what} must be one of {', '.join(known)}")
    return known[name]


def _plain(text):
    """Without what PostgreSQL cannot take: NUL, and halves of a character."""
    return str(text).encode("utf-8", "ignore").decode().replace("\0", "")


def where(t, target, filters):
    """(SQL, parameters) for {name: [values]}: one of the values of each name. The only place that makes SQL of them."""
    parts, params = ["tenant=%s", "target=%s"], [t, target]
    if not filters.get("gone"):
        parts.append("present")  # who wants to see those that are gone says so
    for name, values in filters.items():
        make = _pick(FILTERS, name, "a filter")
        if len(values) > MOST_VALUES:
            raise KitError(f"a filter has at most {MOST_VALUES} values")
        if values:
            # Nobody has a value of nothing but such characters. It must not pass as the empty text.
            known = [plain for value in values if (plain := _plain(value)) or value == ""]
            sql, more = make(known) if known else ("false", [])
            parts.append(f"({sql})")
            params += more
    return " AND ".join(parts), params


def _order(sort, way):
    keys, usual = _pick(SORTS, sort, "sort")
    way = _pick(WAYS, usual if way is None else way, "way")
    return ", ".join([*(f"{key} {way} NULLS LAST" for key in keys), "host", "port"])


def search(conn, t, target, filters, sort="priority", way=None, offset=0, limit=50):
    """One page of the services that fit, how many there are on all pages, and on how many hosts."""
    order = _order(sort, way)
    sql, params = where(t, target, filters)
    total, hosts = conn.execute(f"SELECT count(*), count(DISTINCT host) FROM services WHERE {sql}", params).fetchone()
    offset, limit = min(max(offset, 0), total), min(max(limit, 0), MOST_ROWS)
    rows = conn.execute(f"SELECT body FROM services WHERE {sql} ORDER BY {order} OFFSET %s LIMIT %s",
                        [*params, offset, limit]).fetchall()
    return {"rows": [body for body, in rows], "total": total, "hosts": hosts}


def every(conn, t, target, filters, sort="priority", way=None):
    """All the services that fit, one after the other. Needs a transaction.

    One query with a cursor on the server: it sees the table as it was when it began, whoever saves meanwhile, and
    only a batch at a time is in memory."""
    order = _order(sort, way)
    sql, params = where(t, target, filters)
    with conn.cursor(name="services") as cur:
        cur.itersize = BATCH
        for body, in cur.execute(f"SELECT body FROM services WHERE {sql} ORDER BY {order}", params):
            yield body


def groups(conn, t, target, filters, by):
    """How many of the services that fit have each value, and their worst score. The value None is "has none".

    With a filter by address, the groups by address are only those that it names: a network stands for many of them,
    and a service can have another address elsewhere."""
    values = _pick(GROUPS, by, "a group")
    sql, params = where(t, target, filters)
    if by == "ip" and filters.get("ip"):
        values, params = f"{values} WHERE {WITHIN}", [_networks(filters["ip"]), *params]
    rows = conn.execute(f"SELECT min(v), count(*), max(score) FROM services LEFT JOIN LATERAL ({values}) g(v) ON true "
                        f"WHERE {sql} GROUP BY lower(v) ORDER BY count(*) DESC, lower(v) LIMIT %s",
                        [*params, MOST_GROUPS]).fetchall()
    return [{"value": value, "count": count, "score": score} for value, count, score in rows]


def known(conn, t, target):
    """How many services there are, and the groups in which at least one of them has a value."""
    sql, params = where(t, target, {})
    some = ", ".join(f"EXISTS (SELECT FROM services, LATERAL ({values}) g(v) WHERE {sql} AND v IS NOT NULL)"
                     for values in GROUPS.values())
    total, *has = conn.execute(f"SELECT (SELECT count(*) FROM services WHERE {sql}), {some}",
                               params * (1 + len(GROUPS))).fetchone()
    return {"total": total, "groups": [name for name, found in zip(GROUPS, has, strict=True) if found]}


def changes(conn, t, target, filters, offset=0, limit=50):
    """One page of what changed on the services that fit, the newest first, and how many changes there are."""
    sql, params = where(t, target, filters)
    told = f"FROM services, jsonb_array_elements(body->'changes') WITH ORDINALITY c(change, nth) WHERE {sql}"
    total, = conn.execute(f"SELECT count(*) {told}", params).fetchone()
    rows = conn.execute("SELECT jsonb_build_object('host', host, 'port', port, 'title', title, 'seen', body->'seen') || change "
                        f"{told} ORDER BY (change->>'at')::timestamptz DESC, host, port, nth OFFSET %s LIMIT %s",
                        [*params, min(max(offset, 0), total), min(max(limit, 0), MOST_ROWS)]).fetchall()
    return {"rows": [row for row, in rows], "total": total}


def one(conn, t, target, host, port):
    """The row of one service, or None."""
    found = conn.execute("SELECT body FROM services WHERE tenant=%s AND target=%s AND host=%s AND port=%s",
                         (t, target, _plain(host), port)).fetchone()
    return found and found[0]
