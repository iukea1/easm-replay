"""Queue one scan and follow it to its end. For the operator: `make scan TENANT=acme TARGET=web`.

It asks in the name of a member of the tenant (EMAIL, or the only owner), whose role decides as it does in the
browser, and the audit log says that the operator did it. Everything after finding that person runs as easm_app,
bound to the tenant.
"""
import os
import sys
import time

from easm import admin, jobs
from easm.recon import KitError


def member(conn, tenant, email):
    """(id, email, role) of the person to ask as."""
    admin.require_tenant(conn, tenant)
    people = conn.execute(
        'SELECT u.id, u.email, m.role FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.tenant=%s '
        "AND u.disabled_at IS NULL AND CASE WHEN %s='' THEN m.role='owner' ELSE lower(u.email)=lower(%s) END",
        (tenant, email, email)).fetchall()
    if len(people) == 1:
        return people[0]
    if email:
        raise admin.Refused(f"{email} is not a member of '{tenant}'")
    raise admin.Refused(f"'{tenant}' has {len(people) or 'no'} owners. Say who asks with EMAIL=, or let someone in "
                        f'with: make invite TENANT={tenant} EMAIL=...')


def follow(conn, tenant, job):
    """Print what is new until the job ends. Returns the job."""
    shown, last = set(), None
    while True:
        job = jobs.get(conn, tenant, job['id'])
        for found in job['recent']:
            line = f"  {found['type']:<14} {found['value']}"
            if line not in shown:
                shown.add(line)
                print(line, flush=True)
        counts = ', '.join(f'{number} {what}' for what, number in job['found'].items())
        now = 'Waiting to start' if job['status'] == 'queued' else counts
        if now != last:
            last = now
            print(f'[{now}]', flush=True)
        if job['status'] not in ('queued', 'running'):
            return job
        time.sleep(2)


def main():
    tenant, target = os.environ['TENANT'], os.environ.get('TARGET', '')
    profile, email = os.environ.get('PROFILE') or 'passive', os.environ.get('EMAIL', '').strip()
    conn = admin.connect()
    person, email, role = member(conn, tenant, email)
    conn.execute("SELECT set_config('easm.tenant',%s,false)", (tenant,))
    conn.execute('SET ROLE easm_app')
    job = jobs.start(conn, tenant, target, 'scan', profile, None, os.environ.get('CONFIRM') or None,
                     f'operator for {email}', person, role)
    print(f"Queued a {profile} scan of '{target}' for {email}", flush=True)
    try:
        job = follow(conn, tenant, job)
    except KeyboardInterrupt:
        print('\nThe scan goes on. Stop it in the browser, or all scans with: docker compose run --rm admin stop')
        return 130
    print(' '.join(filter(None, (f"{job['status'].capitalize()}:", job['error'], job['run']))))
    return 0 if job['status'] == 'done' else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (admin.Refused, KitError, LookupError, ValueError) as problem:
        sys.exit(f'refused: {problem}')
