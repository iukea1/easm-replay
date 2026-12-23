"""The operator's command line: migrations, tenants and accounts.

It connects as the owner of the tables, whom tenant isolation does not bind, so it stays with the operator:
the service, the scanner and customers never get EASM_ADMIN_DATABASE_URL.
"""
import argparse, os, sys

import psycopg
from psycopg.conninfo import conninfo_to_dict

from . import migrate as migrations
from .db import tenant_id


class Refused(Exception):
    """The command cannot be carried out. The message says why."""


def connect():
    """An autocommit connection as the owner."""
    dsn = os.getenv('EASM_ADMIN_DATABASE_URL')
    if not dsn:
        raise Refused('set EASM_ADMIN_DATABASE_URL to the connection string of the database owner')
    try:
        conninfo_to_dict(dsn)
    except psycopg.ProgrammingError:  # its message quotes the string, and with it perhaps the password
        raise Refused('EASM_ADMIN_DATABASE_URL is not a valid connection string') from None
    return psycopg.connect(dsn, autocommit=True, options='-c search_path=easm,public')


def table(header, rows):
    """Aligned columns. Names come from users, so control characters must not reach the operator's terminal."""
    rows = [[''.join(c if c.isprintable() else '?' for c in str(v)) for v in row] for row in (header, *rows)]
    widths = [max(map(len, column)) for column in zip(*rows)]
    for row in rows:
        print('  '.join(v.ljust(w) for v, w in zip(row, widths)).rstrip())


def require_tenant(conn, tenant):
    if not conn.execute('SELECT 1 FROM tenants WHERE id=%s', (tenant_id(tenant),)).fetchone():
        raise Refused(f"no tenant '{tenant}'. Create it with: easm-admin tenant create {tenant}")


def migrate(conn, a):
    passwords = {role: os.environ[name] for role, name in migrations.ROLES.items() if os.getenv(name)}
    with conn.transaction():  # keeps the migration lock, so that two runs cannot change a role at the same time
        applied = migrations.migrate(conn)
        migrations.set_passwords(conn, passwords)
    print(f"applied {', '.join(applied)}" if applied else 'already up to date')
    if passwords:
        print(f"set the password of {', '.join(passwords)}")


def tenant_create(conn, a):
    tenant = tenant_id(a.id)
    name = (tenant if a.name is None else a.name).strip()
    if not name:
        raise Refused('the name is empty')
    with conn.transaction():
        new = conn.execute('INSERT INTO tenants(id,name) VALUES(%s,%s) ON CONFLICT DO NOTHING', (tenant, name)).rowcount
        if new:
            conn.execute("INSERT INTO audit_log(tenant,actor,action) VALUES(%s,'operator','tenant_created')", (tenant,))
    if not new and not a.if_missing:
        raise Refused(f"tenant '{tenant}' already exists")
    print(f"created tenant '{tenant}'" if new else f"tenant '{tenant}' exists")


def tenant_list(conn, a):
    table(('ID', 'NAME', 'MEMBERS', 'ACTIVE PROJECTION', 'CREATED'), conn.execute(
        "SELECT id, name, (SELECT count(*) FROM memberships m WHERE m.tenant=t.id), "
        "coalesce(active_projection::text,'-'), created_at::date FROM tenants t ORDER BY id").fetchall())


def invite(conn, a):
    from .accounts import operator_invite
    require_tenant(conn, a.tenant)
    made = operator_invite(conn, a.tenant, a.email, a.role)
    # Only the link goes to stdout, so a script can pick it up.
    print(f"One-time link for {a.email} to join '{a.tenant}' as {a.role}, valid until "
          f"{made['expires_at']:%Y-%m-%d %H:%M %Z}:", file=sys.stderr)
    print(f"{(os.getenv('EASM_PUBLIC_URL') or 'http://127.0.0.1:8080').rstrip('/')}/#/invite/{made['token']}")


def user_list(conn, a):
    table(('EMAIL', 'NAME', 'STATUS', 'TENANTS'), conn.execute(
        "SELECT email, name, CASE WHEN disabled_at IS NULL THEN 'active' ELSE 'disabled' END, coalesce((SELECT "
        "string_agg(m.tenant || ' (' || m.role || ')', ', ' ORDER BY m.tenant) FROM memberships m "
        "WHERE m.user_id=u.id), '-') FROM users u ORDER BY email").fetchall())


def user_reset_password(conn, a):
    from .accounts import operator_reset_password
    password = operator_reset_password(conn, a.email)
    print(f'Temporary password for {a.email}. All their sessions have ended:', file=sys.stderr)
    print(password)


def user_set_disabled(conn, a):
    from .accounts import operator_set_disabled
    operator_set_disabled(conn, a.email, a.disabled)
    print(f"{'disabled' if a.disabled else 'enabled'} {a.email}")


def parser():
    p = argparse.ArgumentParser(prog='easm-admin', description="The operator's tools. Needs EASM_ADMIN_DATABASE_URL.")
    sub = p.add_subparsers(dest='command', required=True)
    sub.add_parser('migrate', help='bring the database up to date; also sets the passwords of easm_app and easm_auth '
                                   'from EASM_APP_PASSWORD and EASM_AUTH_PASSWORD').set_defaults(do=migrate)

    tenants = sub.add_parser('tenant', help='create or list tenants').add_subparsers(dest='what', required=True)
    s = tenants.add_parser('create')
    s.add_argument('id', help='lower-case letters, digits and hyphens; it cannot be changed later')
    s.add_argument('--name', help='shown to people (default: the ID)')
    s.add_argument('--if-missing', action='store_true', help='succeed if it already exists')
    s.set_defaults(do=tenant_create)
    tenants.add_parser('list').set_defaults(do=tenant_list)

    s = sub.add_parser('invite', help='print a one-time link that lets someone join a tenant')
    s.add_argument('tenant')
    s.add_argument('email')
    s.add_argument('--role', default='owner', help='viewer, analyst, admin or owner (default)')
    s.set_defaults(do=invite)

    users = sub.add_parser('user', help='list, disable or help people').add_subparsers(dest='what', required=True)
    users.add_parser('list').set_defaults(do=user_list)
    s = users.add_parser('reset-password', help='print a temporary password and end all sessions')
    s.add_argument('email')
    s.set_defaults(do=user_reset_password)
    for name in ('disable', 'enable'):
        s = users.add_parser(name)
        s.add_argument('email')
        s.set_defaults(do=user_set_disabled, disabled=name == 'disable')
    return p


def reason(exc):
    """One line that an operator can act on."""
    if isinstance(exc, (psycopg.errors.UndefinedTable, psycopg.errors.UndefinedColumn)):
        return 'the database is not up to date. Run: easm-admin migrate'
    text = exc.diag.message_primary if isinstance(exc, psycopg.Error) else None
    return ' '.join((text or str(exc)).split())


def main(argv=None):
    a = parser().parse_args(argv)
    expected = (Refused, ValueError, psycopg.Error)
    if a.command in ('invite', 'user'):
        try:
            from .accounts import AccountError
        except ModuleNotFoundError as exc:
            print(f"easm-admin: {exc.name} is missing. Run: pip install 'easm-replay[web]'", file=sys.stderr)
            return 1
        expected += (AccountError,)
    try:
        with connect() as conn:
            a.do(conn, a)
    except expected as exc:
        print(f'easm-admin: {reason(exc)}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
