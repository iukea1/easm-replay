"""A migrated database of its own for the integration tests, dropped when the run ends.

They are skipped unless EASM_TEST_DATABASE_URL names a server where the user may create databases and roles.
"""
import atexit
import functools
import os
import unittest
import uuid

ADMIN = os.getenv("EASM_TEST_DATABASE_URL")
# Roles belong to the whole server, so these must be the passwords its other databases use.
PASSWORDS = {
    "easm_app": os.getenv("EASM_APP_PASSWORD") or "app-local-dev-only",
    "easm_auth": os.getenv("EASM_AUTH_PASSWORD") or "auth-local-dev-only",
    "easm_worker": os.getenv("EASM_WORKER_PASSWORD") or "worker-local-dev-only",
}
needs_postgres = unittest.skipUnless(ADMIN, "EASM_TEST_DATABASE_URL not set")


@functools.cache
def database():
    """{"admin": dsn, "app": dsn, "auth": dsn, "worker": dsn} of a fresh, migrated database."""
    import psycopg
    from psycopg.conninfo import make_conninfo

    from easm import migrate

    name = f"easm_test_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(ADMIN, autocommit=True) as conn:
        conn.execute(f"CREATE DATABASE {name}")

    @atexit.register
    def drop():
        with psycopg.connect(ADMIN, autocommit=True) as conn:
            conn.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")

    admin = make_conninfo(ADMIN, dbname=name)
    # Roles belong to the server and advisory locks to a database, so parallel test runs queue up in the shared one.
    with psycopg.connect(ADMIN) as queue, psycopg.connect(admin, autocommit=True) as conn:
        queue.execute("SELECT pg_advisory_xact_lock(%s)", (migrate.LOCK,))
        migrate.migrate(conn)
        migrate.set_passwords(conn, PASSWORDS)
    dsns = {role[5:]: make_conninfo(admin, user=role, password=word) for role, word in PASSWORDS.items()}
    return {"admin": admin, **dsns}


def new_tenant(prefix="test"):
    """Create a tenant and return its ID."""
    import psycopg

    tenant = f"{prefix}-{uuid.uuid4().hex[:12]}"
    with psycopg.connect(database()["admin"], autocommit=True) as conn:
        conn.execute("INSERT INTO easm.tenants(id, name) VALUES(%s,%s)", (tenant, tenant.title()))
    return tenant
