"""Connections that are bound to one tenant.

PostgreSQL enforces the isolation (migrations/002): the restricted roles see only the rows of the tenant
named in the `easm.tenant` setting. A superuser or the owner of the tables is not bound by that, so
`restricted` refuses to work as one.
"""
import re
from contextlib import contextmanager

import psycopg
from psycopg_pool import ConnectionPool

TENANT = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
SETTINGS = ('tenant', 'user', 'invitation')
# The connections are shared, so nobody may hold one for long.
TIMEOUTS = {'lock_timeout': '5s', 'statement_timeout': '20s'}


class Misconfigured(Exception):
    """The deployment is wrong. The message says what to change."""


def tenant_id(text):
    """The text, if it has the form of a tenant ID. Otherwise ValueError."""
    if not isinstance(text, str) or not TENANT.fullmatch(text):
        raise ValueError('a tenant ID has 1 to 63 lower-case letters, digits and hyphens')
    return text


def restricted(conn):
    """Raise Misconfigured if row-level security would not bind this connection."""
    user, free = conn.execute(
        "SELECT current_user, r.rolsuper OR r.rolbypassrls OR EXISTS (SELECT 1 FROM pg_class c "
        "WHERE c.relnamespace = to_regnamespace('easm') AND c.relkind = 'r' AND pg_has_role(c.relowner, 'MEMBER')) "
        "FROM pg_roles r WHERE r.rolname = current_user").fetchone()
    if free:
        raise Misconfigured(f"database user '{user}' can bypass tenant isolation. Connect as easm_app or easm_auth; "
                            "`easm-admin migrate` creates them")


def _prepare(conn):
    conn.execute('SET search_path=easm,public')
    restricted(conn)
    conn.commit()


def pool(dsn, **options):
    """A closed pool of restricted connections. Use it with `with`, and `scope` for every piece of work."""
    options = {'min_size': 1, 'max_size': 10, 'timeout': 10, **options}
    return ConnectionPool(dsn, configure=_prepare, open=False, **options)


@contextmanager
def scope(source, *, tenant=None, user=None, invitation=None):
    """One transaction on a pool's connection that can see only what belongs to the given tenant or user.

    The settings end with the transaction, so nothing leaks to the next user of the connection.
    """
    values = {'tenant': tenant_id(tenant) if tenant is not None else '',
              'user': str(user) if user is not None else '', 'invitation': invitation.hex() if invitation else ''}
    with source.connection() as conn, conn.transaction():
        # All in one round trip, because every piece of work starts with this. Every one of them, also the empty ones.
        settings = [*((f'easm.{name}', values[name]) for name in SETTINGS), *TIMEOUTS.items()]
        conn.execute('SELECT ' + ', '.join(['set_config(%s,%s,true)'] * len(settings)),
                     [part for setting in settings for part in setting])
        yield conn


def connect(dsn, tenant):
    """A connection for one tenant and its whole life, for the command line. Autocommit, as `replay` expects."""
    tenant_id(tenant)
    conn = psycopg.connect(dsn, autocommit=True)
    try:
        conn.execute('SET search_path=easm,public')
        restricted(conn)
        conn.execute("SELECT set_config('easm.tenant',%s,false)", (tenant,))
        if not conn.execute('SELECT 1 FROM tenants WHERE id=%s', (tenant,)).fetchone():
            raise ValueError(f"no tenant '{tenant}'. Create it with: easm-admin tenant create {tenant}")
        return conn
    except BaseException:
        conn.close()
        raise
