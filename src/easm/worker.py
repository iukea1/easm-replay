"""The worker: takes jobs from the queue, hands them to the scanner and keeps what comes back.

It is the only one that talks to both sides. The scanner has no database and no evidence, only the spool folder
(see scan/spool.py), and everything it writes there is treated as text from a stranger. One worker has one scanner
and one spool folder of its own; several pairs may share the queue.
"""
import collections
import datetime as dt
import fcntl
import json
import logging
import os
import re
import signal
import sys
import tempfile
import threading
import time
from pathlib import Path

import psycopg
from psycopg.types.json import Jsonb

from . import db, jobs, runs, targets
from .evidence import LocalEvidence, S3Evidence
from .recon import KitError
from .scan import spool

log = logging.getLogger('easm.worker')

IDLE = 0.5  # seconds between looks at an empty queue. One takes half a millisecond, and somebody waits for the scan
BEAT = 1.5  # seconds between looks at a running scan. A stop reaches the scanner within two of them
LOOK = 0.2  # seconds between looks for its answer, which cost the database nothing
MEASURE = 10  # seconds between looks at how much a scan has written
PICKUP = 180  # seconds the scanner gets to take a job; it restarts after each one
SILENT = 300  # seconds without a sign of life before a scanner counts as dead. It gives one every 5
GRACE = 75  # seconds a stopped scan gets to end. The scanner kills it after 45
LONGEST = 24 * 3600  # seconds that any scan may take
MAX_SPOOL = spool.MAX_BOX  # bytes on the disk of one scan, before it is stopped
LAB = 'lab'  # the profile that replaces every other one in the test lab. It needs no internet
CHORES = 60  # seconds between looks at schedules, proofs and lists
RETRY = 3600  # seconds between looks at the age of a public list, and between attempts to download one
READ = 256 * 1024  # bytes of progress per look

EVENT_LINE = re.compile(r'\[(DNS_NAME|URL|OPEN_TCP_PORT|FINDING)\]\s+([^\t]*)')
COUNTERS = {'DNS_NAME': 'hosts', 'OPEN_TCP_PORT': 'ports', 'URL': 'sites', 'FINDING': 'issues'}
MAX_COUNTED = 200_000  # different things that are counted per scan
MODULES_WITH_KNOWN = ('lookalike',)  # checks that ask again about what they found before


class Failed(Exception):
    """The scan brought nothing that counts. The text is for the customer."""


# What the page shows while a scan runs


def found_in(line):
    """What a line of BBOT's output reports: {type, value} or None."""
    match = EVENT_LINE.match(line)
    if not match:
        return None
    kind, value = match[1], match[2].strip()
    if kind == 'URL':  # "[200] http://lab.test/ - [Lab home]"
        address = re.search(r'https?://\S+', value)
        value = address[0] if address else value
    if kind == 'FINDING':  # "Severity: [HIGH] Confidence: [HIGH] text"
        value = re.sub(r'^((Severity|Confidence): \[\w+\]\s*)+', '', value)
    return {'type': kind, 'value': value[:500]}


class Progress:
    """Counts what progress.jsonl reports, a piece at a time."""

    def __init__(self, box):
        self.box, self.at, self.seen = box, 0, set()
        self.found, self.last = dict.fromkeys(COUNTERS.values(), 0), 'Starting'
        self.recent = collections.deque(maxlen=jobs.RECENT)

    def read(self):
        """The progress so far, for jobs.heartbeat."""
        data = spool.read(self.box, spool.PROGRESS, self.at, READ) or b''
        whole = data.rfind(b'\n') + 1
        if not whole and len(data) == READ:
            whole = READ  # one endless line: skip it
        self.at += whole
        for line in data[:whole].splitlines():
            try:
                self._count(str(json.loads(line)['line']))
            except (ValueError, KeyError, TypeError, RecursionError):
                continue
        return {'found': dict(self.found), 'last': self.last, 'recent': list(self.recent)}

    def _count(self, line):
        found = found_in(line[:2000])
        key = found and hash((found['type'], found['value']))
        if not found or key in self.seen or len(self.seen) >= MAX_COUNTED:
            return
        self.seen.add(key)
        self.found[COUNTERS[found['type']]] += 1
        self.last = found['value'][:200]
        self.recent.append(found)


# The worker


class Worker:
    def __init__(self, dsn, store, root, lab=''):
        """`dsn`: easm_worker's. `root`: the spool folder. `lab`: only tests, the private network to scan."""
        self.dsn, self.store, self.root, self.lab = dsn, store, Path(root), lab
        self.ending = threading.Event()
        self.chores_at, self.again = 0, {}  # when to look at a public list again

    # The loop

    def run(self):
        spool.prepare(self.root)
        with self._alone(), db.pool(self.dsn, min_size=1, max_size=2) as pool:
            spool.discard(self.root)  # the jobs of a worker that died: their lease ends, and a person decides
            while not self.ending.is_set():
                try:
                    self._turn(pool)
                except (psycopg.OperationalError, TimeoutError) as error:
                    log.warning('no database: %s', type(error).__name__)
                    self.ending.wait(10)
                except Exception:  # one customer's data must not end the work for all the others
                    log.exception('this turn of the worker broke')
                    self.ending.wait(4 * IDLE)

    def _turn(self, pool):
        self.chores(pool)
        if job := jobs.claim(pool):
            return self.work(job)
        spool.discard(self.root)  # what the scanner had to empty first
        self.spare_time(pool)
        self.ending.wait(IDLE)

    def _alone(self):
        """Two workers in one folder would delete each other's scans."""
        lock = (self.root / '.worker.lock').open('w')
        os.fchmod(lock.fileno(), 0o600)  # a tool in the scanner could hold it, and no worker would start again
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            lock.close()
            raise db.Misconfigured(f'another worker uses {self.root}. Give each its own folder and scanner') from None
        return lock

    # One job

    def work(self, job):
        """Run one job to its end, whatever that is."""
        t, status, error, run = job['tenant'], 'failed', None, None
        log.info('job %s of %s: %s %s', job['id'], t, job['kind'], job['target'])
        conn = None
        try:
            conn = db.connect(self.dsn, t)
            run, error = self._scan(conn, job)
            status = 'done'
        except (Failed, KitError) as problem:
            error = str(problem)
        except spool.Hostile as problem:
            log.warning('job %s: %s', job['id'], problem)
            error = "The scan's results could not be read, so they do not count."
        except psycopg.OperationalError:
            log.exception('job %s lost the database', job['id'])
            error = 'The database was not reachable. Start the scan again.'
        except Exception:
            log.exception('job %s broke', job['id'])
            error = 'Something went wrong on our side, so this does not count. The operator can find out more.'
        try:
            spool.discard(self.root)
        except OSError:
            log.exception('job %s: its folder could not be removed', job['id'])
        try:
            if conn is None or conn.closed:
                conn = db.connect(self.dsn, t)
            jobs.finish(conn, t, job['id'], job['attempt'], status, error, run)
            if status == 'done':
                self._tell(conn, job, run)
        except Exception:
            log.exception('job %s could not be finished; its lease will end', job['id'])
        finally:
            if conn is not None:
                conn.close()
        log.info('job %s: %s', job['id'], status)

    def _scan(self, conn, job):
        """(name of the run, warning or None)."""
        t, target = job['tenant'], job['target']
        order, secrets = self._order(conn, job)
        # That can take a while, in which somebody may have stopped the scan or changed the permission.
        if jobs.heartbeat(conn, t, job['id'], job['attempt']) != 'go':
            raise Failed('The scan was stopped.')
        folder = spool.put(self.root, job['attempt'], order)
        order.pop('keys')
        box, started = folder / spool.BOX, dt.datetime.now(dt.timezone.utc)
        answer = self._watch(conn, job, folder)
        verify, check = job['kind'] == 'verify', answer['check']
        if answer['status'] != 'done':
            raise Failed(answer['error'] or 'The scan failed.')
        if verify and (not check or check['result'] not in runs.RESULTS):
            raise spool.Hostile('no usable answer about the issue')
        with tempfile.TemporaryDirectory(prefix='easm-run-') as mine:
            kept = Path(mine) / order['name']
            kept.mkdir()
            try:
                spool.take(box, order['name'], kept, secrets)
            except spool.Missing:
                if not verify:
                    raise
            manifest = {
                'job': job['id'], 'profile': job['profile'], 'permission': job['grant_id'], 'actor': job['actor'],
                'started': started.isoformat(timespec='seconds'), 'scanner': os.getenv('EASM_SCANNER_IMAGE') or None,
                'ended': dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')}
            if verify:
                manifest |= {'issue_id': job['issue_id'], **check, 'at': manifest['ended']}
                # Some checks need no BBOT, and a run always has events.
                (kept / 'output.json').touch()
            elif not all((kept / name).is_file() for name in ('output.json', 'kit.json')):
                raise spool.Hostile('output.json or kit.json is missing')
            if not verify:  # as it was in force. What people answered since then counts from the next scan on
                (kept / runs.LEFT_OUT).write_text(json.dumps({'excluded': order['excluded'], 'held': []}))
            with self._alive(job):
                run = runs.store_run(conn, self.store, t, target, kept, manifest,
                                     lambda c: jobs.held(c, t, job['id'], job['attempt']))
                try:
                    ready = runs.refresh(conn, self.store, t)
                except Exception:  # the evidence is safe, and the next refresh catches up
                    log.exception('job %s: the inventory could not be refreshed', job['id'])
                    return run, None
        if not ready['promoted']:
            log.warning('tenant %s: projection %s waits for an admin: %s', t, ready['projection'], ready['reason'])
        return run, None

    def _order(self, conn, job):
        """(what the scanner is told, values that must never appear in what it writes)."""
        from . import integrations, state
        from .recon import assets, rules, scope

        t, target = job['tenant'], job['target']
        with conn.transaction():
            grant = conn.execute('SELECT g.body, x.kind FROM scan_grants g JOIN targets x ON x.tenant=g.tenant '
                                 'AND x.id=g.target WHERE g.tenant=%s AND g.id=%s AND g.target=%s',
                                 (t, job['grant_id'], target)).fetchone()
            ws = state.workspace(conn, self.store, t, target)
            own = rules.of(ws.records.get('rules'))
            # Rechecks look at one place and ask no public source, so they get no keys.
            keys = job['kind'] == 'scan' and integrations.load(conn, t, 'bbot') or {}
            networks = [self.lab] if self.lab else targets.networks(conn, t)
        found = state.state(conn, self.store, t, target)
        issues, issue = ws.register['issues'], None
        profile = job['profile']
        if job['kind'] == 'verify':
            issue = issues.get(job['issue_id'])
            if not issue:
                raise Failed('The issue no longer exists.')
            jobs.may_look(found['excluded'], issue)
            profile = f'{runs.VERIFY}{profile}'
        seeds = assets.seeds(found['assets']) if job['kind'] == 'scan' else []
        # Narrow the order, never the saved grant. The scanner still requires every
        # target in its order to be present and none of them to be denied.
        left = assets.LeftOut(found['excluded'])
        allowed = job['scope']
        listed = [entry for entry in allowed.targets if not left.by(entry)]
        if not listed:
            raise Failed('Every target is marked as not yours. No scan was started.')
        if listed != allowed.targets:
            remaining = scope.Border(listed, allowed.blacklist, allowed.strict)
            seeds = [host for host in seeds if remaining.in_scope(host)]
        listed_set = set(listed)
        # What the operator allows this customer today may be less than what the permission says.
        most = {**grant[0]['authorization'], 'max_intensity': job['scope'].max_intensity}
        snaps = [run.snapshot for run in ws.runs]
        keys = {module: dict(options) for module, options in keys.items()}
        order = {
            'name': self._name(conn, t, target, profile), 'target': target, 'kind': job['kind'],
            'profile': LAB if self.lab else job['profile'], 'lab': bool(self.lab),
            'interactive': job['confirmed'] is True,
            'scope': {**grant[0], 'targets': listed, 'authorization': most},
            'owned': grant[1], 'seeds': seeds, 'keys': keys,
            'excluded': [{'host': row['host'], 'keeps': row['keeps']} for row in found['excluded']],
            'rules': own, 'issue': issue, 'networks': networks,
            'origins': assets.origins(snaps, [host for host in seeds if host not in listed_set]),
            'known': [{key: i.get(key) for key in ('module', 'name', 'host', 'status')}
                      for i in issues.values() if i['module'] in MODULES_WITH_KNOWN]}
        values = [v for options in keys.values() for v in options.values()]
        flat = {str(v) for value in values for v in (value if isinstance(value, list) else [value])}
        return order, sorted((v.encode() for v in flat if len(v) >= 6), key=len, reverse=True)

    def _name(self, conn, t, target, profile):
        """The name of the run. It carries its time, and two runs of one name would mix their results.

        It is later than every check before it. In the same second the check would count as the later one, and an issue
        that is back would stay fixed (see register.fold)."""
        at = dt.datetime.now(dt.timezone.utc)
        if checks := runs.checks(conn, t, target):
            last = dt.datetime.fromisoformat(checks[-1]['at']).replace(microsecond=0)
            if last <= at < last + dt.timedelta(seconds=1):
                at = last + dt.timedelta(seconds=1)
        while conn.execute('SELECT 1 FROM scan_runs WHERE tenant=%s AND id=%s UNION ALL SELECT 1 FROM evidence_objects '
                           'WHERE tenant=%s AND run=%s LIMIT 1',
                           (t, (name := f'{target}.{profile}.{at:%Y%m%d-%H%M%S}')) * 2).fetchone():
            at += dt.timedelta(seconds=1)
        return name

    def _watch(self, conn, job, folder):
        """The scanner's answer. Ends the scan when it may not go on, and gives up on a scanner that does not listen."""
        box, progress = folder / spool.BOX, Progress(folder / spool.BOX)
        start = time.monotonic()
        why, give_up, measured, told = None, None, 0, None
        pulse, felt = None, start
        while True:
            now = time.monotonic()
            answer = spool.result(folder)
            if why is None:
                shown, asked = progress.read(), None
                if self.ending.is_set():
                    asked = 'The platform was restarted. Start the scan again.'
                elif now - start > LONGEST:
                    asked = f'The scan took longer than {LONGEST // 3600} hours.'
                elif now - measured > MEASURE:
                    measured = now
                    if spool.size(box, MAX_SPOOL) > MAX_SPOOL:
                        asked = 'The scan wrote more data than allowed.'
                if (beat := spool.pulse(folder)) != pulse:
                    pulse, felt = beat, now
                # The same progress again would only be a write to the database.
                news, told = (None if shown == told else shown), shown
                if jobs.heartbeat(conn, job['tenant'], job['id'], job['attempt'], news) != 'go':
                    asked = 'The scan was stopped.'  # jobs.finish knows better why
                if asked:
                    why, give_up = asked, now + GRACE
                    spool.write(folder / spool.STOP, why)
                elif answer:
                    return answer
                elif now - start > PICKUP and (folder / spool.JOB).exists():
                    raise Failed('No scanner took the job. The operator has to look after it.')
                elif now - felt > SILENT:
                    raise Failed('The scanner stopped answering. Start the scan again.')
                spool.write(folder / spool.ALIVE, '')
            elif answer or now > give_up:
                raise Failed(why)
            until = now + BEAT
            while (left := until - time.monotonic()) > 0 and not spool.result(folder):
                time.sleep(min(LOOK, left))

    def _alive(self, job):
        """Keep the lease while results are stored, on a connection of its own."""
        return _Lease(self.dsn, job)

    def _tell(self, conn, job, run):
        """Everything that may fail without anyone losing a scan."""
        from . import state
        from .recon import alerts, feeds

        for part in (feeds, alerts) if job['kind'] == 'scan' else ():
            try:
                part.after_scan(conn, self.store, job['tenant'], job['target'], run)
            except Exception:
                log.exception('job %s: %s failed', job['id'], part.__name__)
        try:  # so that the page opens at once. Last, because the feed's record is part of what makes a state fresh
            state.state(conn, self.store, job['tenant'], job['target'])
        except Exception:
            log.exception('job %s: the state could not be built', job['id'])

    # Chores

    def chores(self, pool):
        """Schedules, the daily check of proofs, and the public lists. Each may fail without the others."""
        if time.monotonic() < self.chores_at:
            return
        self.chores_at = time.monotonic() + CHORES
        for chore in (self._schedules, self._proofs, self._lists, self._watches):
            try:
                chore(pool)
            except (psycopg.OperationalError, TimeoutError):
                raise
            except Exception:
                log.exception('%s failed', chore.__name__)

    def _watches(self, pool):
        from . import watches

        with db.scope(pool) as conn:
            due = conn.execute('SELECT tenant, target FROM due_watches()').fetchall()
        for tenant, target in due:
            try:
                watches.process(pool, self.store, tenant, target)
            except Exception as exc:
                log.warning('watch delivery for %s in %s failed (%s)', target, tenant, type(exc).__name__)

    def _schedules(self, pool):
        with db.scope(pool) as conn:
            due = conn.execute('SELECT tenant, target FROM due_schedules()').fetchall()
        for t, target in due:
            try:
                with db.scope(pool, tenant=t) as conn:
                    jobs.run_schedule(conn, t, target)
            except Exception:
                log.exception('the schedule of %s in %s failed', target, t)
                self._later(pool, t, "UPDATE schedules SET next_at=now() + interval '1 hour' "
                                     'WHERE tenant=%s AND target=%s AND next_at<=now()', target)

    def _proofs(self, pool, resolve=None):
        with db.scope(pool) as conn:
            due = conn.execute('SELECT tenant, value FROM due_proofs()').fetchall()
        for t, value in due[:20]:  # DNS can be slow, and jobs are waiting
            try:
                answer = targets.look_up(value, resolve or targets.txt)  # no connection waits for DNS
                with db.scope(pool, tenant=t) as conn:
                    if not targets.check_proof(conn, t, value, answer)['found']:
                        log.warning('the proof of %s for %s was not found again', value, t)
            except Exception:
                log.exception('the proof of %s for %s could not be checked', value, t)
                self._later(pool, t, 'UPDATE scan_proofs SET checked_at=now() WHERE tenant=%s AND value=%s', value)

    def _later(self, pool, t, query, key):
        """Put off what broke, or it would stay first in line and keep the others waiting."""
        try:
            with db.scope(pool, tenant=t) as conn:
                conn.execute(query, (t, key))
        except Exception:
            log.exception('%s of %s could not be put off', key, t)

    def _lists(self, pool):
        """The lists of exploited CVEs and cloud address ranges. They are the same for everybody."""
        from .recon import intel, ranges

        self._refresh(pool, 'intel', intel, dt.timedelta(days=1))
        self._refresh(pool, 'ranges', ranges, dt.timedelta(days=1))

    def spare_time(self, pool):
        """What can wait until no job does: the list of companies has 7 MB."""
        from .recon import family

        try:
            self._refresh(pool, 'companies', family, dt.timedelta(days=7))
        except (psycopg.OperationalError, TimeoutError):
            raise
        except Exception:
            log.exception('the list of companies could not be updated')

    def _refresh(self, pool, name, module, age):
        """Download a public list that is older than `age`. After a failure the old one stays as it is."""
        if time.monotonic() < self.again.get(name, 0):
            return
        self.again[name] = time.monotonic() + RETRY  # whatever happens below
        with db.scope(pool) as conn:
            row = conn.execute('SELECT body, updated_at > now() - %s FROM public_lists WHERE name=%s',
                               (age, name)).fetchone()
        if row and row[1]:
            return
        try:
            body = module.download(row[0] if row else None)
        except KitError as error:
            log.warning('%s: %s', name, error)
            return
        with db.scope(pool) as conn:
            conn.execute('INSERT INTO public_lists(name, body) VALUES(%s,%s) ON CONFLICT (name) DO UPDATE '
                         'SET body=excluded.body, updated_at=now()', (name, Jsonb(body)))


class _Lease:
    """Heartbeats from a thread. Storing a large scan can take longer than the lease."""

    def __init__(self, dsn, job):
        self.dsn, self.job, self.done = dsn, job, threading.Event()
        self.thread = threading.Thread(target=self._beat, daemon=True)

    def __enter__(self):
        self.thread.start()

    def __exit__(self, *_):
        self.done.set()
        self.thread.join()

    def _beat(self):
        job = self.job
        while not self.done.wait(20):
            try:
                with db.connect(self.dsn, job['tenant']) as conn:
                    jobs.heartbeat(conn, job['tenant'], job['id'], job['attempt'])
            except Exception as error:
                log.warning('no heartbeat for job %s: %s', job['id'], type(error).__name__)


def main():
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s: %(message)s', stream=sys.stderr)
    dsn, bucket = os.getenv('EASM_WORKER_DATABASE_URL'), os.getenv('EVIDENCE_BUCKET')
    if not dsn:
        sys.exit('set EASM_WORKER_DATABASE_URL to the connection string of easm_worker')
    store = S3Evidence(bucket) if bucket else LocalEvidence(os.getenv('EASM_EVIDENCE') or './evidence')
    worker = Worker(dsn, store, os.getenv('EASM_SPOOL') or '/spool', lab=os.getenv('EASM_LAB') or '')
    if worker.lab:
        log.warning('EASM_LAB is set: private addresses may be scanned. Never do this outside a test')
    for sign in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sign, lambda *_: worker.ending.set())
    from . import integrations
    try:
        integrations.available()  # a damaged EASM_SECRET_KEY should show now, not in somebody's scan
        worker.run()
    except db.Misconfigured as problem:
        sys.exit(str(problem))


if __name__ == '__main__':
    main()
