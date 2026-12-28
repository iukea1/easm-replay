"""Databases for the integration tests: copies of a template, made in milliseconds and dropped when the run ends.

They are skipped unless EASM_TEST_DATABASE_URL names a server where the user may create databases and roles. pytest
starts one by itself, see conftest.py.

All worktrees share the server, and each run has databases of its own, named after its worktree:

    easm_tpl_schema_<hash>     all migrations applied. The hash is that of the migrations
    easm_tpl_seed_<hash>       the same, and the customers of seed.py. The hash covers the program and the day
    easm_run_<worktree>_<id>   a copy of one of them, for one process or one test class

Who uses a database holds an advisory lock named after it. The server gives the lock back when the process is gone,
however it ended, so a database whose lock is free is a leftover, and the next run drops it.
"""
import atexit
import contextlib
import datetime as dt
import functools
import hashlib
import io
import os
import re
import tarfile
import tempfile
import unittest
import uuid
from pathlib import Path

ADMIN = os.getenv("EASM_TEST_DATABASE_URL")
# Roles belong to the whole server, so these must be the passwords its other databases use.
PASSWORDS = {
    "easm_app": os.getenv("EASM_APP_PASSWORD") or "app-local-dev-only",
    "easm_auth": os.getenv("EASM_AUTH_PASSWORD") or "auth-local-dev-only",
    "easm_worker": os.getenv("EASM_WORKER_PASSWORD") or "worker-local-dev-only",
}
needs_postgres = unittest.skipUnless(ADMIN, "EASM_TEST_DATABASE_URL not set")

ROOT = Path(__file__).resolve().parents[1]
WORKTREE = f"{re.sub('[^a-z0-9]+', '_', ROOT.name.lower())[:20]}_{hashlib.sha256(str(ROOT).encode()).hexdigest()[:6]}"
LOCKS = 0x74657374  # "test": apart from the locks of the program
TEMPLATES = 6  # kept of each sort, the last used first. Other worktrees may have other migrations
_seeded = []  # the copies that `seeded` has open


# The server


@functools.cache
def _server():
    """This process's connection to the server. It holds the locks, so it stays open until the process ends."""
    import psycopg

    import server

    server.check(ADMIN)
    conn = psycopg.connect(ADMIN, autocommit=True, application_name=f"easm tests of {ROOT.name}"[:63])
    atexit.register(conn.close)
    server.check(ADMIN, conn)
    _sweep(conn)
    return conn


def _try_lock(conn, name):
    return conn.execute("SELECT pg_try_advisory_lock(%s, hashtext(%s))", (LOCKS, name)).fetchone()[0]


def _unlock(conn, name):
    conn.execute("SELECT pg_advisory_unlock(%s, hashtext(%s))", (LOCKS, name))


def _drop(conn, name):
    from psycopg import sql

    if conn.execute("SELECT 1 FROM pg_database WHERE datname=%s AND datistemplate", (name,)).fetchone():
        conn.execute(sql.SQL("ALTER DATABASE {} IS_TEMPLATE false").format(sql.Identifier(name)))
    conn.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))


def _sweep(conn):
    """Drop what runs left behind that were killed, and the templates that nobody used for longest."""
    left = [name for name, in conn.execute(r"SELECT datname FROM pg_database WHERE datname LIKE 'easm\_run\_%'")]
    for kind in ("schema", "seed"):
        left += [name for name, in conn.execute(
            "SELECT datname FROM pg_database WHERE starts_with(datname, %s) "
            "ORDER BY shobj_description(oid, 'pg_database') DESC NULLS LAST OFFSET %s", (f"easm_tpl_{kind}_", TEMPLATES))]
    for name in left:
        if _try_lock(conn, name):
            try:
                _drop(conn, name)
            finally:
                _unlock(conn, name)


# Templates


def _digest(*parts):
    """Of texts, and of files with their names."""
    found = hashlib.sha256()
    for part in parts:
        text = part.name.encode() + b"\0" + part.read_bytes() if isinstance(part, Path) else part.encode()
        found.update(b"%d:" % len(text) + text)
    return found.hexdigest()[:16]


def _template(kind, digest, fill, source="template1"):
    """The name of the template, which `fill` makes unless this or another run already did."""
    from psycopg import sql

    conn, name = _server(), f"easm_tpl_{kind}_{digest}"
    conn.execute("SELECT pg_advisory_lock(%s, hashtext(%s))", (LOCKS, name))  # the others wait for the first
    try:
        if not conn.execute("SELECT 1 FROM pg_database WHERE datname=%s AND datistemplate", (name,)).fetchone():
            _drop(conn, name)  # it is marked as a template last, so this one was never finished
            conn.execute(sql.SQL("CREATE DATABASE {} TEMPLATE {}").format(*map(sql.Identifier, (name, source))))
            fill(_dsns(name))
            conn.execute(sql.SQL("ALTER DATABASE {} IS_TEMPLATE true ALLOW_CONNECTIONS false").format(sql.Identifier(name)))
        used = dt.datetime.now(dt.timezone.utc).isoformat()
        conn.execute(sql.SQL("COMMENT ON DATABASE {} IS {}").format(sql.Identifier(name), sql.Literal(used)))
    finally:
        _unlock(conn, name)
    return name


@functools.cache
def _schema():
    import psycopg

    from easm import migrate

    def fill(dsns):
        # Roles belong to the server and advisory locks to a database, so parallel runs queue up in the shared one.
        with psycopg.connect(ADMIN) as queue, psycopg.connect(dsns["admin"], autocommit=True) as conn:
            queue.execute("SELECT pg_advisory_xact_lock(%s)", (migrate.LOCK,))
            migrate.migrate(conn)
            migrate.set_passwords(conn, PASSWORDS)

    return _template("schema", _digest(*sorted(migrate.DIRECTORY.glob("*.sql")), Path(migrate.__file__),
                                       repr(PASSWORDS)), fill)


@functools.cache
def _seed():
    import easm
    import seed

    package = Path(easm.__file__).parent
    program = [p for p in sorted(package.rglob("*")) if p.is_file() and p.suffix != ".pyc"
               and p.relative_to(package).parts[0] != "ui"]  # the pages change often and are not in it
    return _template("seed", _digest(_schema(), str(seed.today()), Path(seed.__file__), *program,
                                     *sorted(seed.EXAMPLES.iterdir())), seed.fill, _schema())


# Copies


def _dsns(name):
    from psycopg.conninfo import make_conninfo

    admin = make_conninfo(ADMIN, dbname=name)
    return {"admin": admin, **{role[5:]: make_conninfo(admin, user=role, password=word) for role, word in PASSWORDS.items()}}


@contextlib.contextmanager
def new_database(template="template1"):
    """A database for this process alone, until the end. Gives its DSNs."""
    from psycopg import sql

    conn, name = _server(), f"easm_run_{WORKTREE}_{uuid.uuid4().hex[:12]}"
    _try_lock(conn, name)  # first, so that no other run ever takes it for a leftover
    try:
        conn.execute(sql.SQL("CREATE DATABASE {} TEMPLATE {}").format(*map(sql.Identifier, (name, template))))
        yield _dsns(name)
    finally:
        _drop(conn, name)
        _unlock(conn, name)


@functools.cache
def _own():
    """The migrated database that the tests of this process share."""
    context = new_database(_schema())
    dsns = context.__enter__()
    atexit.register(context.__exit__, None, None, None)
    return dsns


def database():
    """{"admin": dsn, "app": dsn, "auth": dsn, "worker": dsn} of a migrated database."""
    return _seeded[-1] if _seeded else _own()


@contextlib.contextmanager
def seeded():
    """Until the end, `database` is a fresh copy with the customers of seed.py. Gives (folder of their evidence, about)."""
    import psycopg

    with new_database(_seed()) as dsns, tempfile.TemporaryDirectory() as folder:
        with psycopg.connect(dsns["admin"], autocommit=True) as conn:
            about, files = conn.execute("SELECT about, files FROM public.seed", binary=True).fetchone()
            conn.execute("DROP TABLE public.seed")
        with tarfile.open(fileobj=io.BytesIO(files)) as archive:
            archive.extractall(folder, filter="data")
        _seeded.append(dsns)
        try:
            yield folder, about
        finally:
            _seeded.pop()


def new_tenant(prefix="test"):
    """Create a tenant and return its ID."""
    import psycopg

    tenant = f"{prefix}-{uuid.uuid4().hex[:12]}"
    with psycopg.connect(database()["admin"], autocommit=True) as conn:
        conn.execute("INSERT INTO easm.tenants(id, name) VALUES(%s,%s)", (tenant, tenant.title()))
    return tenant
