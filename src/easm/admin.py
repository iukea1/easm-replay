"""The operator's command line: migrations, tenants, accounts, and what only an operator may allow to be scanned.

It connects as the owner of the tables, whom tenant isolation does not bind, so it stays with the operator:
the service, the scanner and customers never get EASM_ADMIN_DATABASE_URL.
"""
import argparse, base64, contextlib, json, os, sys

import psycopg
from psycopg.conninfo import conninfo_to_dict

from . import migrate as migrations
from .db import tenant_id
from .recon import KitError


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
    table(('ID', 'NAME', 'MEMBERS', 'ACTIVE PROJECTION', 'SCANS UP TO', 'CREATED'), conn.execute(
        "SELECT id, name, (SELECT count(*) FROM memberships m WHERE m.tenant=t.id), "
        "coalesce(active_projection::text,'-'), max_intensity, created_at::date FROM tenants t ORDER BY id").fetchall())


def tenant_limit(conn, a):
    require_tenant(conn, a.id)
    with conn.transaction():
        conn.execute('UPDATE tenants SET max_intensity=%s WHERE id=%s', (a.intensity, a.id))
        _audit(conn, a.id, 'scan_limit_set', max_intensity=a.intensity)
    print(f"'{a.id}' may scan up to '{a.intensity}'. Louder scans that run now end within moments")


def _audit(conn, tenant, action, **detail):
    from .inventory import audit
    audit(conn, tenant, action, detail, 'operator')


def target_approve(conn, a):
    from . import targets
    require_tenant(conn, a.tenant)
    value = targets.approve(conn, a.tenant, a.value, a.supplier)
    print(f"'{a.tenant}' may {'watch the supplier' if a.supplier else 'scan'} {value}")


def target_withdraw(conn, a):
    from . import targets
    require_tenant(conn, a.tenant)
    print(f"withdrew the proof of '{a.tenant}' for {targets.withdraw(conn, a.tenant, a.value)}")


def stop(conn, a):
    with conn.transaction():
        if conn.execute("INSERT INTO platform_stop(actor) VALUES('operator') ON CONFLICT DO NOTHING").rowcount:
            _audit(conn, None, 'platform_stopped')
    print('No scans start, for anyone, and running ones end within moments. Undo it with: easm-admin resume')


def resume(conn, a):
    with conn.transaction():
        if gone := conn.execute('DELETE FROM platform_stop').rowcount:
            _audit(conn, None, 'platform_resumed')
    print('Scans can start again. Customers\' own stops stay' if gone else 'nothing was stopped')


def demo(conn, a):
    from . import demo as made_up
    from .evidence import LocalEvidence, S3Evidence
    bucket, folder = os.getenv('EVIDENCE_BUCKET'), os.getenv('EASM_EVIDENCE')
    if not bucket and not folder:
        raise Refused('set EVIDENCE_BUCKET, or EASM_EVIDENCE to the folder of the evidence, as for the web service')
    tenant_create(conn, argparse.Namespace(id=a.tenant, name=None, if_missing=True))
    conn.execute("SELECT set_config('easm.tenant',%s,false)", (a.tenant,))
    names = made_up.create(conn, S3Evidence(bucket) if bucket else LocalEvidence(folder), a.tenant)
    print(f"made up {', '.join(names)}. Let someone in with: easm-admin invite {a.tenant} EMAIL")


@contextlib.contextmanager
def as_tenant(conn, tenant):
    """One transaction that cannot write, as the role of the service, so that PostgreSQL shows this tenant alone."""
    from . import db
    with conn.transaction():
        conn.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
        conn.execute("SELECT set_config('easm.tenant',%s,true)", (tenant_id(tenant),))
        conn.execute('SET LOCAL ROLE easm_app')
        try:
            db.restricted(conn)
        except db.Misconfigured as exc:
            raise Refused(str(exc)) from None
        yield conn


def _read(path):
    """The text of a file, or of what is piped in."""
    if path == '-':
        return sys.stdin.buffer.read().decode('utf-8')
    with open(path, encoding='utf-8') as file:
        return file.read()


def accuracy(conn, a):
    from . import state
    from .recon import accuracy as measured
    if a.labels == a.baseline == '-':
        raise Refused('only one file can be piped in')
    labels = measured.read_labels(_read(a.labels)) if a.labels else []
    baseline = measured.load(_read(a.baseline)) if a.baseline else None
    require_tenant(conn, a.tenant)
    with as_tenant(conn, a.tenant) as scoped:
        found = measured.report(state.workspace(scoped, None, a.tenant, a.target), labels)
    change = measured.compare(baseline, found) if baseline else None
    if a.json:
        print(json.dumps(found | ({'comparison': change} if change else {}), indent=1))
    else:
        print(measured.text(found) + ('\n' + measured.compared(change) if change else ''), end='')
    if change and change['worse']:
        raise Refused(f"the scoring got worse: {change['after'] - change['before']} more wrong than in the baseline")


def lists_refresh(conn, a):
    from psycopg.types.json import Jsonb

    from .recon import family, intel, ranges
    failed = []
    for name, module in (('intel', intel), ('ranges', ranges), ('companies', family)):
        old = conn.execute('SELECT body FROM public_lists WHERE name=%s', (name,)).fetchone()
        try:
            body = module.download(old and old[0])
        except KitError as exc:
            failed.append(str(exc))
            continue
        conn.execute('INSERT INTO public_lists(name,body) VALUES(%s,%s) ON CONFLICT (name) DO UPDATE '
                     'SET body=excluded.body, updated_at=now()', (name, Jsonb(body)))
        problems = body.get('problems')
        print(f'updated {name}' + (f", but not {', '.join(map(str, problems))}" if problems else ''))
    if failed:
        raise Refused('. '.join(failed))


def secret_key(conn, a):
    """32 random bytes, in the form that Fernet reads."""
    print('Keep it safe: without it, saved integrations are lost. Set it for the web service and the worker as '
          'EASM_SECRET_KEY:', file=sys.stderr)
    print(base64.urlsafe_b64encode(os.urandom(32)).decode())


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
    sub.add_parser('migrate', help='bring the database up to date; also sets the passwords of easm_app, easm_auth '
                                   'and easm_worker from EASM_APP_PASSWORD, EASM_AUTH_PASSWORD and '
                                   'EASM_WORKER_PASSWORD').set_defaults(do=migrate)

    tenants = sub.add_parser('tenant', help='create, list or limit tenants').add_subparsers(dest='what', required=True)
    s = tenants.add_parser('create')
    s.add_argument('id', help='lower-case letters, digits and hyphens; it cannot be changed later')
    s.add_argument('--name', help='shown to people (default: the ID)')
    s.add_argument('--if-missing', action='store_true', help='succeed if it already exists')
    s.set_defaults(do=tenant_create)
    tenants.add_parser('list').set_defaults(do=tenant_list)
    s = tenants.add_parser('limit', help='the loudest scans a tenant may start')
    s.add_argument('id')
    s.add_argument('intensity', choices=('passive', 'standard', 'full'))
    s.set_defaults(do=tenant_limit)

    about = sub.add_parser('target', help='vouch for what a DNS record cannot prove').add_subparsers(
        dest='what', required=True)
    s = about.add_parser('approve', help='after you checked that the tenant may scan it')
    s.add_argument('tenant')
    s.add_argument('value', help='a network such as 203.0.113.0/24, an address, or a registered domain')
    s.add_argument('--supplier', action='store_true', help='only for watching it passively, as a supplier')
    s.set_defaults(do=target_approve)
    s = about.add_parser('withdraw', help='take back an approval or a DNS proof; scans that need it end')
    s.add_argument('tenant')
    s.add_argument('value')
    s.set_defaults(do=target_withdraw)

    sub.add_parser('stop', help='emergency stop for the scans of all tenants').set_defaults(do=stop)
    sub.add_parser('resume', help='lift the emergency stop').set_defaults(do=resume)
    s = sub.add_parser('demo', help='fill a tenant with made-up companies; creates it if needed')
    s.add_argument('tenant')
    s.set_defaults(do=demo)
    s = sub.add_parser('accuracy', help='how good the automatic answers to "is this yours?" are, for one target; '
                                        'reads only')
    s.add_argument('tenant')
    s.add_argument('target')
    s.add_argument('--labels', metavar='FILE', help='what is true, one {"host", "answer", "source"} in each line; '
                                                    '- reads what is piped in')
    s.add_argument('--json', action='store_true', help='for programs, and to save it as a baseline')
    s.add_argument('--baseline', metavar='FILE', help='an earlier --json report; fails if more answers are wrong now')
    s.set_defaults(do=accuracy)
    lists = sub.add_parser('lists', help='public lists of exploited problems and cloud addresses')
    lists.add_subparsers(dest='what', required=True).add_parser(
        'refresh', help='download them now').set_defaults(do=lists_refresh)
    sub.add_parser('secret-key', help='print a new EASM_SECRET_KEY').set_defaults(do=secret_key)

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
    if a.do is secret_key:  # needs no database
        a.do(None, a)
        return 0
    expected = (Refused, KitError, LookupError, ValueError, OSError, psycopg.Error)
    if a.command in ('invite', 'user', 'accuracy'):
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
