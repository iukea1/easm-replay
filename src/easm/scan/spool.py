"""The folder that worker and scanner share, and all they share.

/spool/<attempt>/          made by the worker, one at a time. Of the scanner, only its first process may write here
    alive                  renewed by the worker. A scan whose worker went silent ends itself
    stop                   the reason why the scan has to end now
    job.json               the order, with the customer's API keys. The first process renames it to `claimed`, reads it
                           and deletes it before anything else starts
    pulse                  renewed by the first process while it works on the job
    result.json            {"status": "done"|"failed"|"stopped", "error", "check": {"result", "detail"}}. The first
                           process writes it after it has killed everything else in the container
    box/                   made by the first process. BBOT and its tools can write here, and nowhere else
        progress.jsonl     {"line": text} for each line of output
        out/<name>/        what BBOT and our own checks wrote
        result.json        what the scan says about itself, see `runner.supervise`

The scanner handles data of hostile servers, so the worker takes nothing it writes for granted: no file name,
no size, no type of file. See `read` and `take`.

A tool that was taken over must not see the next customer's job either, should it still run when that one arrives.
Both sides share a group (see compose.yaml), which the first process gives up for all that it starts. Without the
group, nobody can list the attempts, read an order, or write next to the box. Root in the scanner is no exception,
because it has no capability to be one.
"""

import errno
import json
import os
import re
import shutil
import stat
import subprocess
import time
from pathlib import Path

ALIVE, STOP, BOX = "alive", "stop", "box"
JOB, CLAIMED = "job.json", "claimed"
PULSE, PROGRESS, OUT, RESULT = "pulse", "progress.jsonl", "out", "result.json"
TRASH = "trash-"
ATTEMPT = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
SILENT = 90  # seconds without a sign of life from the worker before a scan ends itself

MIB = 1024 * 1024
MAX_SMALL = MIB  # result.json
MAX_FILE = 512 * MIB
MAX_PICTURE = 8 * MIB
MAX_TOTAL = 1024 * MIB  # everything that is taken from one scan
MAX_BOX = 8 * 1024 * MIB  # on the disk, before a scan is ended
MIN_FREE = 1024 * MIB  # that a scan has to leave on the disk. Files that were deleted but are open count only here
MAX_PICTURES = 2000
# All that is worth keeping. BBOT writes the same results in other formats too.
WANTED = re.compile(
    r"output\.json|kit\.json|origins\.json|preset\.yml|console\.log|(scan|error)\.log(\.\d{1,3})?(\.gz)?"
)
PICTURE = re.compile(r"(?!\.)[A-Za-z0-9._%=+,@~:()\[\]-]{1,200}\.(jpe?g|png)", re.I)
PICTURES = ("gowitness", "screenshots")


class Hostile(Exception):
    """The scanner left something that no honest scan writes."""


class Missing(Hostile):
    """There is no folder with results."""


def write(path, text, mode=0o644):
    """Write a file so that the other side sees all of it or nothing."""
    path = Path(path)
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.unlink(missing_ok=True)
    # "x" never follows a link that somebody put there.
    with temporary.open("x", encoding="utf-8", errors="replace") as out:
        os.fchmod(out.fileno(), mode)  # the other side is another user
        out.write(text)
    os.replace(temporary, path)


# The scanner's side


def stopped(folder, silent=SILENT):
    """Why this scan has to end now, or None."""
    folder = Path(folder)
    try:
        return (folder / STOP).read_text(encoding="utf-8")[:500] or "The scan was stopped."
    except FileNotFoundError:
        pass
    try:
        if time.time() - (folder / ALIVE).stat().st_mtime < silent:
            return None
    except FileNotFoundError:
        pass
    return "The worker stopped answering."


# The worker's side. Every path is opened relative to its folder and never through a symbolic link.


def prepare(spool):
    """Only the group of worker and scanner may see which attempts there are."""
    os.chown(spool, -1, os.getegid())
    os.chmod(spool, 0o751)


def put(spool, attempt, job):
    """Hand a job to the scanner. Returns the folder of this attempt."""
    if not ATTEMPT.fullmatch(attempt):
        raise ValueError("an attempt is named by its UUID")
    folder = Path(spool) / attempt
    folder.mkdir(mode=0o700)
    # The others may pass, to their box and to `stop`, but they can't look around.
    folder.chmod(0o771)
    write(folder / ALIVE, "")
    write(folder / JOB, json.dumps(job), 0o640)  # from here on it may be gone at any moment
    return folder


def discard(spool, folder=None):
    """Remove one attempt, or everything. What belongs to the scanner's user is left to the scanner, see `tidy`."""
    for old in [Path(folder)] if folder else sorted(Path(spool).iterdir()):
        if ATTEMPT.fullmatch(old.name):
            try:
                write(old / STOP, "This scan is over.")
            except OSError:  # the disk is full, and it stays full if this keeps us from emptying it
                pass
            trash = old.with_name(TRASH + old.name)
            os.replace(old, trash)
            old = trash
        if old.name.startswith(TRASH):
            shutil.rmtree(old, ignore_errors=True)


def tidy(spool):
    """The scanner's part of `discard`: empty the boxes that nobody needs any more."""
    for old in Path(spool).glob(f"{TRASH}*/{BOX}"):
        shutil.rmtree(old, ignore_errors=True)
        if old.is_dir() and not old.is_symlink():  # a hostile scan may have locked its folders
            subprocess.run(["chmod", "-R", "u+rwx", str(old)], stderr=subprocess.DEVNULL, check=False)
            shutil.rmtree(old, ignore_errors=True)


def _folder(parent, name):
    return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)


def _file(parent, name):
    """An open regular file. O_NONBLOCK, or a named pipe would hold the worker for ever."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise Hostile(f"{str(name)[-80:]!r} is not a file")
    return os.fdopen(fd, "rb")


def read(box, name, start=0, most=MAX_SMALL):
    """At most `most` bytes of a file the scanner wrote, or None without one."""
    try:
        with _file(None, Path(box) / name) as f:
            f.seek(start)
            return f.read(most)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise Hostile(f"{name} can't be read: {e.strerror}") from None


def pulse(folder):
    """Changes while the scanner works. None before it has taken the job."""
    try:
        return os.lstat(Path(folder) / PULSE).st_mtime_ns
    except OSError:
        return None


def result(folder):
    """The answer in this folder: {status, error, check}, reduced to what the worker understands. None without one."""
    data = read(folder, RESULT, most=MAX_SMALL + 1)
    if data is None:
        return None
    try:
        if len(data) > MAX_SMALL:
            raise ValueError
        answer = json.loads(data)
        status, check = answer["status"], answer.get("check")
        if status not in ("done", "failed", "stopped"):
            raise ValueError
        if check is not None:
            check = {"result": str(check["result"]), "detail": printable(check["detail"], 500)}
        return {"status": status, "error": printable(answer.get("error") or "", 500), "check": check}
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise Hostile("result.json is not a result") from None


def printable(text, most):
    """One line of text from a stranger, safe for logs and JSON columns."""
    text = "".join(c if c.isprintable() else " " for c in str(text)[: most * 4])
    return text.encode(errors="replace").decode()[:most].strip()


def size(folder, most):
    """Bytes on the disk below a folder, or `most` + 1 if it is more, or if somebody hides it. Links are not followed."""
    total, waiting, seen = 0, [Path(folder)], 0
    while waiting and total <= most:
        place = waiting.pop()
        try:
            with os.scandir(place) as entries:
                for entry in entries:
                    seen += 1
                    total += entry.stat(follow_symlinks=False).st_blocks * 512
                    if entry.is_dir(follow_symlinks=False):
                        waiting.append(entry.path)
                    if total > most or seen > 200_000:
                        return most + 1
        except OSError as problem:
            if problem.errno == errno.ENAMETOOLONG or problem.errno == errno.EACCES and _ours(place):
                return most + 1  # no honest scan nests folders that deep, or locks them
            continue  # gone in the meantime, or for the scanner itself to look at
    return total


def _ours(place):
    try:
        return os.lstat(place).st_uid == os.geteuid()
    except OSError:
        return False


def take(box, name, into, secrets=()):
    """Copy the wanted files of out/<name>/ to a folder of the worker, and leave everything else.

    Afterwards nothing the scanner still does can change them. `secrets`: values that are blacked out in text files.
    """
    into = Path(into)
    left = MAX_TOTAL
    try:
        out = _folder(None, Path(box) / OUT)
    except OSError:
        raise Hostile("the scan left no folder") from None
    try:
        try:
            run = _folder(out, name)
        except FileNotFoundError:
            raise Missing("the scan left no results under its name") from None
        except OSError:
            raise Hostile("the results are not a folder") from None
        try:
            for entry in sorted(e for e in os.listdir(run) if WANTED.fullmatch(e)):
                left = _copy(run, entry, into, min(MAX_FILE, left), left, secrets if not entry.endswith(".gz") else ())
            _pictures(run, into, left)
        finally:
            os.close(run)
    finally:
        os.close(out)


def _pictures(run, into, left):
    open_folders = [run]
    try:
        for part in PICTURES:
            try:
                open_folders.append(_folder(open_folders[-1], part))
            except FileNotFoundError:
                return
            except OSError:
                raise Hostile(f"{part} is not a folder") from None
        shots = into.joinpath(*PICTURES)
        shots.mkdir(parents=True)
        names = sorted(e for e in os.listdir(open_folders[-1]) if PICTURE.fullmatch(e))
        for name in names[:MAX_PICTURES]:
            left = _copy(open_folders[-1], name, shots, min(MAX_PICTURE, left), left, ())
    finally:
        for fd in open_folders[1:]:
            os.close(fd)


def _copy(parent, name, into, most, left, secrets):
    """Copy one file, and return how many bytes may still follow."""
    try:
        source = _file(parent, name)
    except OSError:
        raise Hostile(f"{name[:80]!r} is a link or can't be read") from None
    done = 0
    with source, (into / name).open("xb") as copy:
        for line in iter(lambda: source.readline(8 * MIB), b""):
            for secret in secrets:
                line = line.replace(secret, b"***")
            done += len(line)
            if done > most:
                raise Hostile(f"{name[:80]!r} is larger than {most // MIB} MiB")
            copy.write(line)
    return left - done
