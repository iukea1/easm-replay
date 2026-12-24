"""Runs: one scan folder each, kept as evidence and read again by every replay.

A run is `<target>.<profile>.<YYYYMMDD-HHMMSS>`, as recon-recursion names its scan folders. Its events become
gzip chunks like any other evidence. Logs, pictures and the results of our own checks are kept byte for byte.
The folder comes from the scanner, which talked to strangers, so nothing in it is trusted.
"""
import contextlib
import gzip
import heapq
import io
import json
import math
import os
import re
import stat
import uuid
import zlib
from datetime import datetime, timezone

from psycopg import DataError
from psycopg.errors import ProgramLimitExceeded
from psycopg.types.json import Jsonb

from . import replay
from .evidence import MAX_LINE, LocalEvidence, check_key, digest, for_tenant, records

NAME = re.compile(r'(?P<target>[a-z0-9][a-z0-9-]*)\.(?P<profile>[A-Za-z0-9_-]+)\.(?P<stamp>\d{8}-\d{6})')
VERIFY = 'verify-'  # profile prefix of proof-of-fix scans
RESULTS = ('gone', 'still-there', 'unreachable', 'inconclusive')

EVENTS, KIT, ORIGINS = 'output.json', 'kit.json', 'origins.json'
LEFT_OUT = 'excluded.json'  # what the scan was told to stay away from as not yours. Only the worker writes it
LOG = re.compile(r'(console|scan|error)\.log[A-Za-z0-9._-]{0,40}')
PLAIN = re.compile(r'kit\.json|excluded\.json|origins\.json|preset\.yml')
SHOTS = 'gowitness/screenshots'
SHOT = re.compile(r'(?!\.)[A-Za-z0-9._%=+,@~:()\[\]-]{1,200}\.(jpe?g|png)', re.I)
PICTURES = (b'\xff\xd8\xff', b'\x89PNG\r\n\x1a\n')

CHUNK_LINES, CHUNK_BYTES = 5000, 32 * 2**20
MAX_EVENTS = 2 * 2**30  # bytes of output.json
MAX_RECORDS = 500_000  # lines of it. Each one is a few writes to the database, and other customers wait meanwhile
MAX_FILE, MAX_PICTURE = 32 * 2**20, 10 * 2**20
MAX_LOGS, MAX_LOG_TEXT = 20, 64 * 2**20  # files, and bytes of all of them together, also after unpacking
MAX_PICTURES, MAX_PICTURE_BYTES = 2000, 2**30  # all of them together
MAX_MANIFEST = 64 * 2**10
MAX_SNAPSHOT = 200 * 2**20  # jsonb cannot hold much more than 255 MiB
CUT = 4096  # bytes that are kept of a line that is too long; the replay quarantines it


class Unreadable(ValueError):
    """The evidence is missing or was changed. That stops a replay, a strange scan result does not."""


def parse_name(run):
    """(target, profile, time) of a run's name, or ValueError."""
    match = NAME.fullmatch(run) if isinstance(run, str) and len(run) <= 200 else None
    if not match:
        raise ValueError(f'{str(run)[:80]!r} is not the name of a run')
    at = datetime.strptime(match['stamp'], '%Y%m%d-%H%M%S').replace(tzinfo=timezone.utc)
    return match['target'], match['profile'], at


# The scan folder

def _enter(folder, *parts):
    """A descriptor of the folder. A link in place of a folder is an error, as is anything else."""
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    for part in parts:
        try:
            deeper = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        finally:
            os.close(fd)
        fd = deeper
    return fd


def _open(fd, name):
    """The regular file of that name, open for reading, or OSError. Never follows a link and never waits for a pipe."""
    found = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    if not stat.S_ISREG(os.fstat(found).st_mode):
        os.close(found)
        raise OSError(f'{name} is not a file')
    return os.fdopen(found, 'rb')


def _read(fd, name, limit):
    """The bytes of the file, or None if it can't be taken. It may still grow, so only what we read counts."""
    try:
        with _open(fd, name) as file:
            data = file.read(limit + 1)
    except OSError:
        return None
    return data if len(data) <= limit else None


class _Events:
    """output.json as gzip chunks. The lines stay as they are; `cut` says that the scan stopped within the last one."""

    def __init__(self, fd):
        self.fd, self.cut = fd, False

    def __iter__(self):
        """(gzip bytes, number of lines). At least one chunk, so that every run has evidence."""
        lines, size, total, chunks, count = [], 0, 0, 0, 0
        try:
            file = _open(self.fd, EVENTS)
        except OSError:
            raise ValueError(f'the scan left no {EVENTS}') from None
        with file:
            while line := file.readline(MAX_LINE + 1):
                total += len(line)
                if len(line) > MAX_LINE:
                    line, rest = line[:CUT] + b'\n', line
                    while rest and not rest.endswith(b'\n'):
                        rest = file.readline(MAX_LINE + 1)
                        total += len(rest)
                elif not line.endswith(b'\n'):
                    if not _is_json(line):
                        self.cut = True
                        break
                    line += b'\n'
                if total > MAX_EVENTS:
                    raise ValueError(f'{EVENTS} is larger than {MAX_EVENTS // 2**20} MiB')
                if not line.strip():
                    continue
                count += 1
                if count > MAX_RECORDS:
                    raise ValueError(f'{EVENTS} has more than {MAX_RECORDS} lines')
                lines.append(line)
                size += len(line)
                if len(lines) == CHUNK_LINES or size >= CHUNK_BYTES:
                    yield gzip.compress(b''.join(lines), mtime=0), len(lines)
                    lines, size, chunks = [], 0, chunks + 1
        if lines or not chunks:
            yield gzip.compress(b''.join(lines), mtime=0), len(lines)


def _is_json(line):
    try:
        json.loads(line)
        return True
    except (ValueError, RecursionError):
        return False


def _files(fd, left_out):
    """(path, bytes) of every other file we keep. Names of files that were refused are added to `left_out`."""
    with os.scandir(fd) as entries:
        names = heapq.nsmallest(100, (e.name for e in entries if PLAIN.fullmatch(e.name) or LOG.fullmatch(e.name)))
    logs, room = 0, MAX_LOG_TEXT
    for name in names:
        if is_log := bool(LOG.fullmatch(name)):
            logs += 1
        data = _read(fd, name, min(MAX_FILE, room) if is_log else MAX_FILE) if logs <= MAX_LOGS else None
        if is_log and data is not None:
            room -= len(data)
        if data is None:
            left_out.append(name)
        else:
            yield name, data
    try:
        shots = os.open('.', os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
        for part in SHOTS.split('/'):
            above, shots = shots, None
            try:
                shots = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=above)
            finally:
                os.close(above)
    except OSError:
        return
    try:
        with os.scandir(shots) as entries:  # there may be millions, so never all of them at once
            names = heapq.nsmallest(MAX_PICTURES + 1, (e.name for e in entries if SHOT.fullmatch(e.name)))
        room = MAX_PICTURE_BYTES
        for name in names[:MAX_PICTURES]:
            data = _read(shots, name, min(MAX_PICTURE, room))
            if data is None or not data.startswith(PICTURES):
                left_out.append(f'{SHOTS}/{name}')
                continue
            room -= len(data)
            yield f'{SHOTS}/{name}', data
        if len(names) > MAX_PICTURES:
            left_out.append(f'{SHOTS}/{names[-1]} and all after it')
    finally:
        os.close(shots)


# Keeping it

def _put(store, key, data):
    """Store the bytes and return their version. Bytes that a run before a crash left there are accepted."""
    try:
        return store.put(key, data)
    except Exception as error:
        inner = getattr(store, 'store', store)
        if isinstance(inner, LocalEvidence) and isinstance(error, ValueError) and _complete(inner.path(key), data):
            return None
        code = (getattr(error, 'response', None) or {}).get('Error', {}).get('Code')
        if isinstance(inner, LocalEvidence) or code not in ('PreconditionFailed', '412'):
            raise
        # S3 refuses to write an existing key, whatever it holds.
        found = inner.client.get_object(Bucket=inner.bucket, Key=key)
        with found['Body'] as body:
            if body.read() != data:
                raise ValueError('immutable key collision') from None
        if found.get('VersionId') in (None, 'null'):
            raise ValueError('enable bucket versioning before ingestion') from None
        return found['VersionId']


def _complete(path, data):
    """Finish a file that a crash cut off: it has the beginning of the bytes. False if it holds something else."""
    if not path.is_file() or path.stat().st_size >= len(data) or not data.startswith(path.read_bytes()):
        return False
    whole = path.with_name(f'.{uuid.uuid4().hex}.part')
    try:
        whole.write_bytes(data)
        os.replace(whole, path)
    finally:
        whole.unlink(missing_ok=True)
    return True


class Lost(Exception):
    """Whoever brings this run may no longer do so."""


def store_run(conn, store, t, target, folder, manifest, held=None):
    """Keep one scan folder as evidence and return the run's name. Doing it again changes nothing.

    See `keep` for the manifest. The bytes are stored first. Then one transaction lists all of them, so there is
    never half a run. `held(conn)` is asked in that transaction: if the job was lost meanwhile, nothing is listed.
    """
    return catalogue(conn, t, keep(conn, store, t, target, folder, manifest), held)


def keep(conn, store, t, target, folder, manifest):
    """The first half of store_run: put the files into the store. Returns what `catalogue` needs.

    `manifest` is what the worker knows about the run: {error} if the scan ended badly, and for a proof-of-fix scan
    {issue_id, result, detail, at: when it was decided}. Anything else in it is kept as well.
    """
    run = os.path.basename(os.path.normpath(folder))
    named, profile, at = parse_name(run)
    if named != target:
        raise ValueError(f"the run '{run}' does not belong to '{target}'")
    manifest, store, prefix = _manifest(manifest, profile), for_tenant(store, t), f'tenants/{t}/runs/{run}/'
    have = {row[0]: row[1:] for row in conn.execute(
        'SELECT path, object_key, version_id, sha256, record_count, kind FROM evidence_objects '
        'WHERE tenant=%s AND run=%s', (t, run)).fetchall()}
    found, left_out = {}, []

    def add(path, key, data, count, kind):
        check_key(t, key)
        sha = digest(data)
        if path in have:
            if have[path][2:] != (sha, count, kind):
                raise ValueError(f"the run '{run}' was stored before with another {path}")
            found[path] = have[path]
        else:
            if have:
                raise ValueError(f"the run '{run}' was stored before without {path}")
            found[path] = (key, _put(store, key, data), sha, count, kind)

    try:
        fd = _enter(folder)
    except OSError:
        raise ValueError(f"the scan folder of '{run}' is missing or not a folder") from None
    try:
        for path, data in _files(fd, left_out):
            add(path, f'{prefix}files/{path}', data, 0, 'file')
        events = _Events(fd)
        for number, (data, count) in enumerate(events, 1):
            add(f'events/{number:06d}', f'{prefix}events/{number:06d}.jsonl.gz', data, count, 'events')
    finally:
        os.close(fd)
    if have.keys() - found.keys():
        raise ValueError(f"the run '{run}' was stored before with more files")
    manifest |= {'cut': events.cut, 'left_out': left_out[:50], 'left_out_logs': any(map(LOG.fullmatch, left_out))}
    return run, target, 'verify' if profile.startswith(VERIFY) else 'scan', at, manifest, found


def _manifest(given, profile):
    found = plain(dict(given or {}))
    if len(json.dumps(found)) > MAX_MANIFEST:
        raise ValueError('the manifest of the run is too large')
    if profile.startswith(VERIFY) and found.get('result') is not None and found['result'] not in RESULTS:
        raise ValueError(f"unknown result {str(found['result'])[:40]!r}")
    if found.get('at'):
        found['at'] = _iso(datetime.fromisoformat(found['at']))
    return found


def catalogue(conn, t, kept, held=None):
    """The second half: list the files and the run. Returns its name."""
    run, target, purpose, at, manifest, found = kept
    with conn.transaction():
        replay.lock(conn, t)
        replay.known(conn, t)
        if held and not held(conn):
            raise Lost('the job was lost while its results were being stored')
        if not conn.execute('SELECT 1 FROM targets WHERE tenant=%s AND id=%s', (t, target)).fetchone():
            raise LookupError(f"no target '{target}'")
        with conn.cursor() as cursor:
            cursor.executemany(
                'INSERT INTO evidence_objects(tenant, run, path, object_key, version_id, sha256, record_count, kind) '
                'VALUES(%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING',
                [(t, run, path, *row) for path, row in found.items()])
        listed = conn.execute('SELECT path, object_key, version_id, sha256, record_count, kind, id '
                              'FROM evidence_objects WHERE tenant=%s AND run=%s', (t, run)).fetchall()
        if {row[0]: row[1:6] for row in listed} != found:
            raise ValueError('catalog collision')
        conn.execute('INSERT INTO scan_runs(tenant, id, target, purpose, at, manifest, last_evidence) '
                     'VALUES(%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING',
                     (t, run, target, purpose, at, Jsonb(manifest), max(row[6] for row in listed)))
    return run


# Reading it

def _fetch(store, key, version, sha):
    try:
        data = store.read(key, version)
    except Exception as error:
        raise Unreadable(f'cannot read {key}: {type(error).__name__}') from error
    if digest(data) != sha:
        raise Unreadable('checksum mismatch')
    return data


def read_file(conn, store, t, run, path):
    """The bytes of a run's log, picture or kit.json, checked against the catalogue. None if it has no such file."""
    if not isinstance(run, str) or not isinstance(path, str) or '\0' in run + path or not (run + path).isprintable():
        return None
    row = conn.execute("SELECT object_key, version_id, sha256 FROM evidence_objects "
                       "WHERE tenant=%s AND run=%s AND path=%s AND kind='file'", (t, run, path)).fetchone()
    return _fetch(for_tenant(store, t), *row) if row else None


def checks(conn, t, target):
    """What proof-of-fix scans decided, oldest first: [{issue_id, result, detail, scan, at}]."""
    rows = conn.execute("SELECT id, at, manifest FROM scan_runs WHERE tenant=%s AND target=%s AND purpose='verify' "
                        'ORDER BY at, id', (t, target)).fetchall()
    found = [{'issue_id': m['issue_id'], 'result': m['result'], 'detail': str(m.get('detail') or ''), 'scan': run,
              'at': m.get('at') or _iso(at)} for run, at, m in rows if m.get('issue_id') and m.get('result')]
    return sorted(found, key=lambda row: row['at'])


def _iso(moment):
    if moment.tzinfo is None:
        raise ValueError('a time needs an offset')
    return moment.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def plain(value):
    """The value without what PostgreSQL's jsonb refuses: NUL, half a surrogate pair, NaN and infinity."""
    if isinstance(value, str):
        return value.replace('\0', '\ufffd').encode(errors='replace').decode()
    if isinstance(value, dict):
        return {plain(str(key)): plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(item) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value


def _logs(files, manifest):
    """{name: text}. Empty when a part of the logs is missing: then nobody knows what failed, and nothing is proven."""
    found, room = {}, MAX_LOG_TEXT
    for path, data in sorted(files.items()):
        if not LOG.fullmatch(path):
            continue
        if path.endswith('.gz'):
            try:
                with gzip.GzipFile(fileobj=io.BytesIO(data)) as packed:
                    data = packed.read(room + 1)
            except (OSError, EOFError, zlib.error):
                return {}
        room -= len(data)
        if room < 0:
            return {}
        found[path] = data.decode(errors='replace')
    return {} if manifest.get('left_out_logs') else found


def _parsed(data):
    """The JSON object in the bytes, or None."""
    with contextlib.suppress(ValueError, RecursionError):
        found = json.loads(data) if data is not None else None
        return found if isinstance(found, dict) else None


def snapshot(conn, store, t, run, manifest):
    """What a run says, as {snapshot, health, complete}. Unreadable if its evidence is not what we stored."""
    from .recon import health, model  # `easm` works without them

    store, files, chunks = for_tenant(store, t), {}, []
    for path, kind, *where, count in conn.execute(
            'SELECT path, kind, object_key, version_id, sha256, record_count FROM evidence_objects '
            'WHERE tenant=%s AND run=%s ORDER BY id', (t, run)).fetchall():
        if kind == 'events':
            chunks.append((where, count))
        elif not path.startswith(SHOTS):
            files[path] = _fetch(store, *where)

    def events():
        for where, count in chunks:
            data = _fetch(store, *where)
            reader = records(data, where[2], count)
            while True:
                try:
                    _, event, error = next(reader)
                except StopIteration:
                    break
                except Exception as problem:
                    raise Unreadable(str(problem)) from problem
                yield event  # None for a line that can't be read: then the scan does not count as finished
                if error is not None:
                    return
        if manifest.get('cut'):
            yield None

    kit = _parsed(files.get(KIT))
    snap = model.read(run, events(), extra=kit, origins=_parsed(files.get(ORIGINS)))
    failures = (kit or {}).get('failed')
    report = health.report(_logs(files, manifest), failures if isinstance(failures, dict) else {},
                           str(manifest.get('error') or ''), snap.modules)
    # Runs from before there was such a record left nothing out.
    excluded = [{'host': row['host'], 'keeps': row['keeps']}
                for row in (_parsed(files.get(LEFT_OUT)) or {}).get('excluded') or ()]
    return {'snapshot': snap.to_json(), 'health': report, 'complete': kit is not None, 'excluded': excluded}


def write_snapshot(conn, store, t, p, limit):
    """Build the snapshot of the next run that has none in the projection. False when all of them have one.

    A run that cannot be understood is quarantined as record 0 of its last evidence, so that a person looks at it.
    """
    row = conn.execute(f'SELECT id, target, at, manifest, last_evidence FROM scan_runs r '
                       f'WHERE tenant=%s AND last_evidence<=%s AND {MISSING} ORDER BY last_evidence, id LIMIT 1',
                       (t, limit, p, p)).fetchone()
    if row is None:
        return False
    from .recon import KitError

    run, target, at, manifest, last = row
    try:
        body = snapshot(conn, store, t, run, manifest)
        text = json.dumps(body)
        if len(text) > MAX_SNAPSHOT:
            raise ValueError(f'its snapshot is larger than {MAX_SNAPSHOT // 2**20} MiB')
        if any(sign in text for sign in ('\\u0000', '\\ud', 'NaN', 'Infinity')):
            text = json.dumps(plain(body), allow_nan=False)
        with conn.transaction():
            conn.execute('INSERT INTO run_snapshots VALUES(%s,%s,%s,%s,%s,%s::jsonb) ON CONFLICT DO NOTHING',
                         (t, p, run, target, at, text))
    except Unreadable:
        raise
    except (KitError, DataError, ProgramLimitExceeded, ValueError, LookupError, TypeError, AttributeError,
            ArithmeticError, RecursionError) as error:
        reason = replay.printable(f'run {run}: {str(error) or type(error).__name__}')
        conn.execute('INSERT INTO quarantine VALUES(%s,%s,%s,0,%s) ON CONFLICT DO NOTHING', (t, p, last, reason))
    return True


MISSING = ('NOT EXISTS (SELECT 1 FROM run_snapshots s WHERE s.tenant=r.tenant AND s.projection=%s AND s.run=r.id) '
           'AND NOT EXISTS (SELECT 1 FROM quarantine q WHERE q.tenant=r.tenant AND q.projection=%s '
           'AND q.evidence_id=r.last_evidence AND q.seq=0)')


def missing(conn, t, p):
    """Does the projection lack a run?"""
    return conn.execute(f'SELECT EXISTS (SELECT 1 FROM scan_runs r WHERE tenant=%s AND {MISSING})',
                        (t, p, p)).fetchone()[0]


# After new evidence

ATTEMPTS = 5


def refresh(conn, store, t):
    """Bring the inventory up to date. {projection, promoted, reason}: `promoted` says whether people see it now.

    A new version of the pipeline, and records that could not be read, are for an admin to judge. Then the candidate
    waits, and the next refresh continues it.
    """
    reason = ''
    for _ in range(ATTEMPTS):
        active, version, seen = conn.execute(
            'SELECT t.active_projection, p.pipeline, p.watermark FROM tenants t LEFT JOIN projections p '
            'ON p.tenant=t.id AND p.id=t.active_projection WHERE t.id=%s', (t,)).fetchone() or (None, None, None)
        if active and version == replay.VERSION and seen == replay.watermark(conn, t) and not missing(conn, t, active):
            return {'projection': active, 'promoted': True, 'reason': ''}
        found = conn.execute("SELECT max(id) FROM projections WHERE tenant=%s AND pipeline=%s "
                             "AND status IN ('building','ready') AND id>%s",
                             (t, replay.VERSION, active or 0)).fetchone()[0]
        p = found or replay.start(conn, t)
        try:
            replay.run(conn, store, t, p, catch_up=True)
        except ValueError:
            status = conn.execute('SELECT status FROM projections WHERE tenant=%s AND id=%s', (t, p)).fetchone()
            if status and status[0] in ('active', 'retired'):
                continue  # somebody else finished it
            raise
        if active and version != replay.VERSION:
            return {'projection': p, 'promoted': False,
                    'reason': f'pipeline {replay.VERSION} replaces {version}. Compare and promote it'}
        news = conn.execute('SELECT count(*) FROM (SELECT evidence_id, seq FROM quarantine '
                            'WHERE tenant=%s AND projection=%s EXCEPT SELECT evidence_id, seq FROM quarantine '
                            'WHERE tenant=%s AND projection=%s) x',
                            (t, p, t, active)).fetchone()[0]
        if news:
            return {'projection': p, 'promoted': False,
                    'reason': f'{news} new records could not be read. Look at them first'}
        try:
            replay.promote(conn, t, p, allow_quarantine=True, actor='scan')
            return {'projection': p, 'promoted': True, 'reason': ''}
        except ValueError as error:  # more evidence arrived, or somebody else works on it
            reason = str(error)
    return {'projection': p, 'promoted': False, 'reason': reason}
