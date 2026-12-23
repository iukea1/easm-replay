"""The queue: which scans and rechecks may start, and whether a running one may go on.

People's requests run as easm_app and are checked by `allowed`. That is not enough, because a job can wait for hours:
the worker asks the same questions again when it takes the job (`claim`) and with every `heartbeat`: also whether the
person who asked still may. Whatever ended, the permission, a proof, the hours or that person's role, ends the scan.

A running job whose `error` is set has been asked to end, and `error` says why. It stays 'running' until the worker
has ended it, so that no second scan of the target starts beside it.
"""
import datetime as dt
import logging
import uuid

import psycopg
from psycopg.types.json import Jsonb

from . import db, targets
from .inventory import _storable, audit
from .recon import KitError, assets, model, scope
from .recon.modules import INVASIVE, LOUD

log = logging.getLogger(__name__)

# How BBOT 3.1.1 resolves scan/presets/*.yml. Rate them again with a new BBOT; the scanner's gate judges the real thing.
PROFILES = {
    'passive': {'description': 'Third-party sources and DNS lookups only. Safe to run often.',
                'intensity': 'passive', 'modules': 38, 'invasive': False},
    'standard': {'description': 'Passive plus web checks, vulnerable JavaScript libraries and screenshots. '
                                'Nothing loud or invasive.',
                 'intensity': 'standard', 'modules': 59, 'invasive': False},
    'full': {'description': 'Standard plus leaked secrets, DNS brute force, port scan and nuclei. '
                            'An owner has to confirm it.',
             'intensity': 'full', 'modules': 67, 'invasive': True},
}
ROLES = ('viewer', 'analyst', 'admin', 'owner')
LEASE = dt.timedelta(minutes=2)  # a worker that is silent for longer has lost its job
COUNTERS = ('hosts', 'ports', 'sites', 'issues')
RECENT, LONGEST = 80, 500
MOST_QUEUED = 20  # of one tenant
FULL_QUEUE = dt.timedelta(hours=1)  # how long a schedule waits when the queue is full
BROKEN = 'Something went wrong before the scan started. The operator can find the details in the log.'
LAST = {'queued': 'Waiting to start', 'done': 'Finished', 'failed': 'Failed', 'stopped': 'Stopped'}


def profiles():
    return [{'name': name, **about} for name, about in PROFILES.items()]


def _now(now):
    return now or dt.datetime.now(dt.timezone.utc)


def _at_least(role, needed, what):
    if role not in ROLES or ROLES.index(role) < ROLES.index(needed):
        raise KitError(f"{what} needs the role {needed}{'' if needed == 'owner' else ' or higher'}")


# May it run?


class Closed(KitError):
    """Everything is in order, but not at this hour. `opens` is when it is, or None if that is weeks away."""

    def __init__(self, message, opens):
        super().__init__(message)
        self.opens = opens


class Full(KitError):
    """Everything is in order, but too many jobs of the tenant wait already."""


def in_force(conn, t, target, now=None):
    """(grant_id, Scope) if this target may be scanned at this moment, whatever the profile. Otherwise KitError."""
    now = _now(now)
    if targets.get(conn, t, target)['demo']:
        raise KitError('this is a demo target. Its companies are made up, so there is nothing to scan')
    if by := targets.stopped_by(conn, t, target):
        raise KitError({'platform': 'the operator has stopped all scans for now',
                        'tenant': 'all scans are stopped. Resume them first',
                        'target': f"scans of '{target}' are stopped. Resume them first"}[by])
    found = targets.current(conn, t, target)
    if not found:
        raise KitError(f"'{target}' has no permission yet. Enter who allowed the scan, and until when")
    number, permission = found
    if permission.expired(now.astimezone(dt.timezone.utc).date()):
        raise KitError(f"the permission for '{target}' expired on {permission.expires}. Renew it before scanning")
    if missing := targets.unproven(conn, t, permission):
        more = f' and {len(missing) - 3} more' if len(missing) > 3 else ''
        raise KitError(f"there is no proof yet for {', '.join(missing[:3])}{more}")
    if permission.limits and not permission.limits.is_open(now):
        opens = permission.limits.next_change(now)
        again = f'. Try again after {opens:%Y-%m-%d %H:%M} UTC' if opens else ', which is not in the next weeks'
        raise Closed(f"'{target}' may only be scanned {permission.limits.summary}{again}", opens)
    return number, permission


def _loud_enough(target, intensity, permission):
    if scope.INTENSITIES.index(intensity) > scope.INTENSITIES.index(permission.max_intensity):
        raise KitError(f"this needs '{intensity}' intensity, but '{target}' only allows '{permission.max_intensity}'")


def _role_for(profile):
    return 'owner' if profile['invasive'] or profile['intensity'] == 'full' else 'admin'


def allowed(conn, t, target, profile, confirmed, role, now=None):
    """(grant_id, Scope) if this person may start this scan now. Otherwise KitError.

    `confirmed` is what the person typed. A loud scan needs the name of the target.
    """
    about = PROFILES.get(profile) if isinstance(profile, str) else None
    if not about:
        raise KitError(f"no such profile. Choose one of {', '.join(PROFILES)}")
    _at_least(role, _role_for(about), f"a '{profile}' scan")
    number, permission = in_force(conn, t, target, now)
    _loud_enough(target, about['intensity'], permission)
    if _role_for(about) == 'owner' and confirmed != target:
        raise KitError(f"this scan is loud. Type '{target}' to confirm it")
    return number, permission


def issue(conn, t, target, issue_id):
    """One issue of this target as its page shows it, or LookupError. It comes from the state that was built last."""
    targets.get(conn, t, target)
    if not _storable(issue_id):
        raise LookupError('no such issue')
    found = conn.execute("SELECT i FROM target_states s, jsonb_array_elements(s.body->'state'->'issues') i "
                         "WHERE s.tenant=%s AND s.target=%s AND i->>'id'=%s", (t, target, issue_id)).fetchone()
    if not found:
        raise LookupError('no such issue')
    return found[0]


def may_look(excluded, host):
    """KitError if a person said that this host is not theirs. `excluded` is the State's."""
    if by := assets.LeftOut(excluded).by(host):
        where = host if by == host else f'{by}, which {host} is a part of,'
        raise KitError(f'{where} is marked as not yours. Take that back before you check this again')


def _allowed_recheck(conn, t, target, issue_id, confirmed, role, now):
    """(grant_id, profile, intensity, was it confirmed). A loud recheck needs what a full scan needs.

    A recheck runs the module that found the issue, and those before it. How loud that is can only be estimated here,
    never as too quiet; the scanner's gate rates the modules themselves.
    """
    found = issue(conn, t, target, issue_id)
    _at_least(role, 'analyst', 'a recheck')
    may_look(conn.execute("SELECT body->'state'->'excluded' FROM target_states WHERE tenant=%s AND target=%s",
                          (t, target)).fetchone()[0], found.get('host'))
    if targets.get(conn, t, target)['kind'] == 'supplier':
        raise KitError(f"'{target}' is a supplier. Its systems may only be watched, so ask them to confirm the fix")
    profile = found.get('profile')
    if profile not in PROFILES:
        raise KitError('the profile that found this issue no longer exists. Run a normal scan instead')
    modules = {found.get('module'), *(step.get('module') for step in found.get('path') or [])}
    number, permission = in_force(conn, t, target, now)
    intensity = 'full' if modules & (INVASIVE | LOUD) else 'passive' if profile == 'passive' else 'standard'
    _loud_enough(target, intensity, permission)
    loud = bool(found.get('needs_confirm') or intensity == 'full')
    if loud:
        what = 'attack-like requests' if modules & INVASIVE else 'very many requests'
        _at_least(role, 'owner', f'a recheck with {what}')
        if confirmed != target:
            raise KitError(f"this check sends {what}. Type '{target}' to confirm it")
    return number, profile, intensity, loud


# People


def start(conn, t, target, kind, profile, issue_id, confirmed, actor, actor_id, role, now=None):
    """Queue a scan or a recheck ('verify') of one issue, and return the job.

    `confirmed`: see `allowed`. `role` is what the person is in this tenant at this moment. A recheck takes its
    profile from the issue, whatever the caller says.
    """
    with conn.transaction():
        targets.lock(conn, t)
        if kind == 'verify':
            number, profile, intensity, sure = _allowed_recheck(conn, t, target, issue_id, confirmed, role, now)
        elif kind == 'scan':
            number, _ = allowed(conn, t, target, profile, confirmed, role, now)
            # The scanner lets a confirmed scan send attack-like requests, so only an owner's counts.
            issue_id, intensity, sure = None, PROFILES[profile]['intensity'], _role_for(PROFILES[profile]) == 'owner'
        else:
            raise KitError('a job is a scan or a verify')
        if conn.execute("SELECT count(*) FROM scan_jobs WHERE tenant=%s AND status='queued'",
                        (t,)).fetchone()[0] >= MOST_QUEUED:
            raise Full(f'{MOST_QUEUED} scans are waiting already. Wait until one has started, or stop one')
        try:
            with conn.transaction():
                made = conn.execute(
                    'INSERT INTO scan_jobs(tenant,target,kind,profile,issue_id,confirmed,grant_id,actor,actor_id,'
                    'progress) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id',
                    (t, target, kind, profile, issue_id, sure, number, actor, actor_id,
                     Jsonb({'intensity': intensity}))).fetchone()[0]
        except psycopg.errors.UniqueViolation:
            raise KitError(f"'{target}' is being scanned. Wait for it or stop it first") from None
        audit(conn, t, 'scan_requested', {'target': target, 'kind': kind, 'profile': profile, 'issue': issue_id,
                                          'job': str(made), 'permission': number}, actor, actor_id)
        return get(conn, t, made)


FIELDS = 'id, target, kind, profile, issue_id, status, created_at, started_at, ended_at, error, run, progress, actor'


def _iso(moment):
    return moment and moment.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _shown(row):
    """A job as the page shows it."""
    progress = row['progress']
    return {'id': str(row['id']), 'target': row['target'], 'kind': row['kind'], 'profile': row['profile'],
            'issue_id': row['issue_id'], 'status': row['status'],
            'started': _iso(row['started_at'] or row['created_at']), 'ended': _iso(row['ended_at']),
            'error': row['error'], 'run': row['run'], 'actor': row['actor'],
            'found': {key: 0 for key in COUNTERS} | progress.get('found', {}),
            'last': LAST.get(row['status']) or ('Stopping' if row['error'] else progress.get('last') or 'Starting'),
            'recent': progress.get('recent', [])}


def _job_id(value):
    try:
        return uuid.UUID(str(value))
    except ValueError:
        raise LookupError('no such job') from None


def get(conn, t, job):
    found = targets.rows(conn, f'SELECT {FIELDS} FROM scan_jobs WHERE tenant=%s AND id=%s', (t, _job_id(job)))
    if not found:
        raise LookupError('no such job')
    return _shown(found[0])


def latest(conn, t, target=None):
    """The job that runs, else the one that waits, else the last one. None if there never was one."""
    found = targets.rows(
        conn, f"SELECT {FIELDS} FROM scan_jobs WHERE tenant=%s AND (%s::text IS NULL OR target=%s) "
              "ORDER BY status='running' DESC, status='queued' DESC, created_at DESC LIMIT 1", (t, target, target))
    return _shown(found[0]) if found else None


def cancel(conn, t, job, actor, actor_id):
    """End one job. A running one ends with the worker's next heartbeat."""
    job = _job_id(job)
    with conn.transaction():
        targets.lock(conn, t)
        get(conn, t, job)
        changed = conn.execute(
            "UPDATE scan_jobs SET error=%s, status=CASE status WHEN 'queued' THEN 'stopped' ELSE status END, "
            "ended_at=CASE status WHEN 'queued' THEN now() END "
            "WHERE tenant=%s AND id=%s AND status IN ('queued','running') AND error IS NULL",
            (f'Stopped by {actor}.', t, job)).rowcount
        if changed:
            audit(conn, t, 'scan_cancelled', {'job': str(job)}, actor, actor_id)
        return get(conn, t, job)


# Schedules


def schedule(conn, t, target, profile, every_hours, actor, actor_id, role, now=None):
    """Scan every so many hours, the first time soon. Only quiet profiles: nobody is there to confirm a loud one.

    It keeps running only while the one who set it is an admin here: `run_schedule` asks each time.
    """
    about = PROFILES.get(profile) if isinstance(profile, str) else None
    if not about or _role_for(about) == 'owner':
        raise KitError('only passive and standard scans can run on a schedule')
    _at_least(role, _role_for(about), 'a schedule')
    if type(every_hours) is not int or not 6 <= every_hours <= 2160:
        raise KitError('a schedule runs every 6 to 2160 hours')
    with conn.transaction():
        targets.lock(conn, t)
        if targets.get(conn, t, target)['demo']:
            raise KitError('a demo target has nothing to scan')
        found = targets.current(conn, t, target)
        if not found:
            raise KitError(f"'{target}' has no permission yet. Enter who allowed the scan, and until when")
        _loud_enough(target, about['intensity'], found[1])
        conn.execute(
            'INSERT INTO schedules(tenant,target,profile,every_hours,next_at,actor,actor_id) '
            'VALUES(%s,%s,%s,%s,%s,%s,%s) '
            'ON CONFLICT (tenant,target) DO UPDATE SET profile=excluded.profile, every_hours=excluded.every_hours, '
            'next_at=excluded.next_at, actor=excluded.actor, actor_id=excluded.actor_id',
            (t, target, profile, every_hours, _now(now), actor, actor_id))
        audit(conn, t, 'schedule_set', {'target': target, 'profile': profile, 'every_hours': every_hours},
              actor, actor_id)
    return next(s for s in schedules(conn, t) if s['target'] == target)


def unschedule(conn, t, target, actor, actor_id):
    with conn.transaction():
        targets.get(conn, t, target)
        if conn.execute('DELETE FROM schedules WHERE tenant=%s AND target=%s', (t, target)).rowcount:
            audit(conn, t, 'schedule_removed', {'target': target}, actor, actor_id)


def schedules(conn, t):
    return targets.rows(conn, 'SELECT target, profile, every_hours, next_at, actor FROM schedules '
                              'WHERE tenant=%s ORDER BY target', (t,))


# The worker, as easm_worker


def run_schedule(conn, t, target, now=None):
    """Queue what a due schedule asks for. For each row of due_schedules(). Returns the job or None.

    The next time is set in the same transaction, so two workers don't both start it, and whatever goes wrong: one that
    stays due would keep others waiting. A failure is kept as a failed job, because nobody is watching. Outside the
    hours it only waits for the window, and with a full queue for an hour.
    """
    now = _now(now)
    with conn.transaction():
        targets.lock(conn, t)  # before the row, as everyone who changes a schedule does
        due = conn.execute('SELECT profile, every_hours, next_at, actor, actor_id FROM schedules WHERE tenant=%s '
                           'AND target=%s AND next_at<=%s FOR UPDATE SKIP LOCKED', (t, target, now)).fetchone()
        if not due:
            return None
        profile, every_hours, next_at, actor, actor_id = due
        step = dt.timedelta(hours=every_hours)
        after = next_at + step * ((now - next_at) // step + 1)
        job = problem = None
        try:
            with conn.transaction():  # so that the rest still works after an error of the database
                if profile not in PROFILES or _role_for(PROFILES[profile]) == 'owner':
                    raise KitError('only passive and standard scans can run on a schedule')
                role = _role(conn, actor, actor_id)
                job = start(conn, t, target, 'scan', profile, None, None, actor, actor_id, role, now)
        except Closed as exc:
            after = min(after, exc.opens or after)
        except Full:
            after = min(after, now + FULL_QUEUE)
        except KitError as exc:
            problem = str(exc)
        except Exception as exc:
            if type(exc) is not LookupError:  # that one means: archived a moment ago
                log.exception('the schedule of %s in %s broke', target, t)
                problem = 'something went wrong. The operator can find the details in the log'
        if problem:
            _not_started(conn, t, target, profile, actor, actor_id, f'The scheduled scan did not start: {problem}.')
        conn.execute('UPDATE schedules SET next_at=%s WHERE tenant=%s AND target=%s', (after, t, target))
    return job


def _not_started(conn, t, target, profile, actor, actor_id, error):
    """Tell the customer: as a failed job, or in the audit log if there is no permission that a job could name."""
    grant = conn.execute('SELECT max(id) FROM scan_grants WHERE tenant=%s AND target=%s', (t, target)).fetchone()[0]
    if not grant:
        audit(conn, t, 'schedule_failed', {'target': target, 'profile': profile, 'error': error}, actor, actor_id)
        return
    conn.execute('INSERT INTO scan_jobs(tenant,target,kind,profile,grant_id,actor,actor_id,status,ended_at,error) '
                 "VALUES(%s,%s,'scan',%s,%s,%s,%s,'failed',now(),%s)",
                 (t, target, profile, grant, actor, actor_id, error))


def _role(conn, actor, actor_id):
    """What this person is in the tenant today. The one who set a schedule or queued a scan may be gone since."""
    role = conn.execute('SELECT member_role(%s)', (actor_id,)).fetchone()[0] if actor_id else None
    if not role:
        raise KitError(f'{actor} is no longer a member here, so someone else has to start it')
    return role


def _role_needed(job):
    if job['kind'] == 'verify':
        return 'owner' if job['confirmed'] else 'analyst'
    return _role_for(PROFILES[job['profile']])


def _person_may(conn, job):
    """KitError unless who started this, or made its schedule, is still a member with the role it needs."""
    _at_least(_role(conn, job['actor'], job['actor_id']), _role_needed(job), f"what {job['actor']} started")


def _still_allowed(conn, t, job, now=None):
    """The Scope, if a job may start or go on, whoever started it. Otherwise KitError."""
    number, permission = in_force(conn, t, job['target'], now)
    if number != job['grant_id']:
        raise KitError('the permission was changed since this was started')
    if job['kind'] == 'scan':
        about = PROFILES.get(job['profile'])
        if not about:
            raise KitError('its profile no longer exists')
        if _role_for(about) == 'owner' and job['confirmed'] is not True:
            raise KitError('nobody confirmed this loud scan')
    elif permission.kind == 'supplier':
        raise KitError(f"'{job['target']}' is a supplier, whose systems may only be watched")
    intensity = job['intensity'] or 'full'  # without a note, it counts as the loudest
    if job['kind'] == 'verify' and intensity == 'full' and job['confirmed'] is not True:
        raise KitError('nobody confirmed this loud recheck')
    _loud_enough(job['target'], intensity, permission)  # the operator may have lowered the limit of the account
    return permission


WORK = ("id, attempt, target, kind, profile, issue_id, confirmed, grant_id, actor, actor_id, status, error, "
        "progress->>'intensity' AS intensity")


def _work(conn, t, job, attempt):
    """The job, if this attempt still has it, locked until the transaction ends."""
    found = targets.rows(conn, f"SELECT {WORK} FROM scan_jobs WHERE tenant=%s AND id=%s AND attempt=%s "
                               "AND status='running' FOR UPDATE", (t, _job_id(job), _job_id(attempt)))
    return found[0] if found else None


def held(conn, t, job, attempt):
    """Does this attempt still have the job? The answer holds until the transaction ends."""
    return _work(conn, t, job, attempt) is not None


def claim(pool, lease=LEASE, now=None):
    """The next job of any tenant that may run now, or None. `pool` is easm_worker's, from db.pool.

    {tenant, id, attempt, target, kind, profile, issue_id, confirmed, grant_id, actor, scope}. ids are texts and
    `scope` is the Scope to scan in. Jobs that may no longer run are ended here, and so is one that can't be judged
    because something breaks: it must neither stay 'running' nor stop the worker. Only a lost database gets out.
    """
    while True:
        with db.scope(pool) as conn:
            taken = conn.execute('SELECT * FROM claim_job(%s)', (lease,)).fetchone()
        if not taken:
            return None
        t, job, attempt = taken
        try:
            with db.scope(pool, tenant=t) as conn:
                work = _judged(conn, t, job, attempt, now)
        except Exception:
            log.exception('job %s of %s broke before it started', job, t)
            with db.scope(pool, tenant=t) as conn:
                conn.execute("UPDATE scan_jobs SET status='failed', error=%s, ended_at=now(), lease_until=NULL "
                             "WHERE tenant=%s AND id=%s AND attempt=%s AND status='running'", (BROKEN, t, job, attempt))
            continue
        if work:
            return work


def _judged(conn, t, job, attempt, now):
    """What `claim` returns for this job, or None after ending it because it may no longer run."""
    work = _work(conn, t, job, attempt)
    if not work:
        return None
    if work['error']:  # stopped in the moment between
        _end(conn, t, job, 'stopped', work['error'])
        return None
    try:
        permission = _still_allowed(conn, t, work, now)
        _person_may(conn, work)
    except (KitError, LookupError) as exc:
        if not isinstance(exc, KitError) and type(exc) is not LookupError:
            raise  # a KeyError is a LookupError too, but no answer
        _end(conn, t, job, 'stopped', f'It did not start: {exc}.')
        return None
    keep = ('target', 'kind', 'profile', 'issue_id', 'confirmed', 'grant_id', 'actor')
    return {'tenant': t, 'id': str(job), 'attempt': str(attempt), 'scope': permission,
            **{key: work[key] for key in keep}}


def _end(conn, t, job, status, error, run=None):
    conn.execute('UPDATE scan_jobs SET status=%s, error=%s, run=%s, ended_at=now(), lease_until=NULL '
                 'WHERE tenant=%s AND id=%s', (status, error, run, t, job))


def heartbeat(conn, t, job, attempt, progress=None, lease=LEASE, now=None):
    """Keep the job and store its progress. 'stop' means: end the scan at once, then call finish.

    Call it right before BBOT starts, and then often: a stop, an edited or expired permission, a lapsed proof, the end
    of the hours and a person who left or lost the role reach a running scan only this way. A job of a schedule follows
    who made the schedule; one without a person (`actor_id`) is the operator's and goes on.
    """
    with conn.transaction():
        work = _work(conn, t, job, attempt)
        if not work:
            return 'stop'
        conn.execute('UPDATE scan_jobs SET lease_until=now()+%s, progress=progress || %s '
                     'WHERE tenant=%s AND id=%s',
                     (lease, Jsonb({} if progress is None else _progress(progress)), t, work['id']))
        if work['error']:
            return 'stop'
        try:
            _still_allowed(conn, t, work, now)
            if work['actor_id']:
                _person_may(conn, work)
        except (KitError, LookupError) as exc:
            conn.execute('UPDATE scan_jobs SET error=%s WHERE tenant=%s AND id=%s',
                         (f'Ended early: {exc}.', t, work['id']))
            return 'stop'
    return 'go'


def finish(conn, t, job, attempt, status, error=None, run=None):
    """Record how it ended: 'done', 'failed' or 'stopped'. False if this attempt no longer has the job."""
    if status not in ('done', 'failed', 'stopped'):
        raise ValueError(f'unknown status {status}')
    with conn.transaction():
        work = _work(conn, t, job, attempt)
        if not work:
            return False
        error = _clean(error, LONGEST) if error else None
        if status != 'done' and work['error']:  # why it was asked to end says more than how BBOT ended
            status, error = 'stopped', work['error']
        _end(conn, t, work['id'], status, None if status == 'done' else error, run)
    return True


def _clean(text, longest):
    """Text from a scan: hostile, and perhaps a secret. Masked before it is cut, so half a secret can't slip through."""
    text = ''.join(c if c.isprintable() else ' ' for c in str(text)[:100_000])
    return model.mask(text).strip()[:longest]


def _progress(given):
    """Only what the page shows, in a fixed size, whatever the scanner wrote."""
    given = given if isinstance(given, dict) else {}
    found = given.get('found') if isinstance(given.get('found'), dict) else {}
    recent = given.get('recent') if isinstance(given.get('recent'), list) else []
    return {'found': {key: found[key] if type(found.get(key)) is int and 0 <= found[key] < 2**31 else 0
                      for key in COUNTERS},
            'last': _clean(given.get('last') or '', 200),
            'recent': [{'type': _clean(r.get('type') or '', 40), 'value': _clean(r.get('value') or '', LONGEST)}
                       for r in recent[-RECENT:] if isinstance(r, dict)]}
