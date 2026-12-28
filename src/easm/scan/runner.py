"""The scanner container's program: wait for one job, run it, exit.

Docker then starts the container again with empty temporary folders, so the next customer's scan finds
nothing of this one. The work happens in a second process: BBOT keeps settings for the life of a process,
and this one has to stay able to end a scan that no longer listens.

Of what hostile servers sent, this process reads only the scan's own short answer. It alone may write next to the box (see `spool`), and it tells
the worker that a scan is over only when nothing of it runs any more. What it starts can neither do that nor see
another job.
"""

import argparse
import contextlib
import ipaddress
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

import yaml

from ..recon import KitError, scope
from . import gate, scanner, spool

POLL = 0.5
PULSE = 5  # seconds between signs of life for the worker
PATIENCE = 30  # seconds that a scan gets to end itself after a stop, on top of BBOT's own time
UPTIME = 11  # Docker waits longer and longer before it restarts a container that ran for less than ten seconds
IMAGE_HOME = Path("/root/.bbot")  # with the tools that are built into the image
WRITTEN = {"sudo_askpass.py"}  # BBOT copies it here itself before each port scan


def main():
    parser = argparse.ArgumentParser(prog="easm.scan.runner")
    parser.add_argument("--box", help=argparse.SUPPRESS)  # the second process
    box = parser.parse_args().box
    if box:
        return work(Path(box), sys.stdin.read())
    # Docker stops a container with SIGTERM, which the first process of a container ignores by default.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    root, started = Path(os.environ.get("EASM_SPOOL", "/spool")), time.monotonic()
    prepare_home(Path.home())
    print("waiting for a job", flush=True)
    while not (box := claim(root)):
        time.sleep(POLL)
    print(f"working on {box.parent.name}", flush=True)
    supervise(box)
    print(f"finished {box.parent.name}", flush=True)
    time.sleep(max(0, UPTIME - (time.monotonic() - started)))
    return 0


def prepare_home(home, image=IMAGE_HOME):
    """BBOT writes next to its tools, and the image is read-only. So it gets a new home with links to the tools."""
    mine = home / ".bbot"
    if mine.exists() or not image.is_dir():
        return
    for name in ("tools", "lib", "temp"):
        (mine / name).mkdir(parents=True)
        for tool in (image / name).iterdir() if (image / name).is_dir() else ():
            if tool.name not in WRITTEN:
                (mine / name / tool.name).symlink_to(tool)
    if (image / "cache").is_dir():
        shutil.copytree(image / "cache", mine / "cache")


def claim(root):
    """The box of a job that is now ours, or None."""
    spool.tidy(root)
    for folder in root.glob("*"):
        begun = (folder / spool.CLAIMED).exists() or (folder / spool.BOX).exists()
        if begun and spool.ATTEMPT.fullmatch(folder.name) and not (folder / spool.RESULT).exists():
            answer(folder, "failed", "The scanner was restarted during the scan. It may have run out of memory.")
    for path in sorted(root.glob(f"*/{spool.JOB}")):
        if spool.ATTEMPT.fullmatch(path.parent.name):
            try:
                os.rename(path, path.with_name(spool.CLAIMED))
                box = path.with_name(spool.BOX)
                box.mkdir(mode=0o755)
            except OSError:
                continue  # somebody was faster, or the job is over
            return box
    return None


def unprivileged(order):
    """The start of a command line that takes away what this job does not need, and the group of the spool folder.

    Only the port scan in `full` needs a raw socket, which could get around the fence (see fence.py).
    """
    if os.geteuid() or not shutil.which("setpriv"):
        return []  # not in the container
    try:
        loud = json.loads(order)["profile"] == "full"
    except (ValueError, KeyError, TypeError):
        loud = False  # the job itself will say what is wrong
    return ["setpriv", "--regid=0", "--clear-groups", f"--bounding-set=-all{',+net_raw' if loud else ''}"]


def _take_order(folder):
    """The text of the order. The customer's API keys are gone from the disk before anything else runs."""
    claimed = folder / spool.CLAIMED
    try:
        order = claimed.read_text(encoding="utf-8")
        claimed.unlink()
        return order
    except OSError:
        return ""  # the worker took it back


def supervise(box, patience=scanner.GRACE + PATIENCE):
    """Run the job in a process of its own and make sure that it ends and leaves a result."""
    folder = box.parent
    order = _take_order(folder)
    command = [*unprivileged(order), sys.executable, "-m", "easm.scan.runner", "--box", str(box)]
    with tempfile.TemporaryFile("w+", encoding="utf-8") as text:  # in memory, and without a name
        text.write(order)
        text.seek(0)
        child = subprocess.Popen(command, stdin=text, start_new_session=True)
    deadline, why, beat = None, "The scanner was restarted during the scan.", 0
    try:
        while child.poll() is None:
            if time.monotonic() >= beat:
                beat = time.monotonic() + PULSE
                _pulse(folder)
                if reason := _too_much(box):
                    why, deadline = reason, time.monotonic()
                    break  # it could fill the disk while we ask nicely
            if deadline is None and (reason := spool.stopped(folder)):
                why, deadline = reason, time.monotonic() + patience  # the scan sees it too and ends itself
            if deadline and time.monotonic() > deadline:
                break
            with contextlib.suppress(subprocess.TimeoutExpired):
                child.wait(POLL)
        why = why if deadline else None
    finally:  # also when Docker stops this container: then the worker doesn't have to wait
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        code = child.wait()
        _end_all()
        try:
            said = spool.result(box)
        except spool.Hostile:
            said = None
        if said and not why:
            answer(folder, **said)
        else:
            error = why or f"The scanner broke off (exit code {code}). It may have run out of memory."
            answer(folder, "stopped" if why else "failed", error)


def _end_all(patience=10):
    """Kill whatever still runs in this container. Tools can leave the process group, but not the container.

    The worker brings the next customer's job as soon as it has a result, so without this there is none: the
    container ends instead, which nothing survives, and the next one reports the job.
    """
    if os.getpid() != 1:
        return  # a test: this would end everything else on the computer
    until = time.monotonic() + patience
    while time.monotonic() < until:
        try:
            os.kill(-1, signal.SIGKILL)
        except ProcessLookupError:
            return
        try:
            while os.waitpid(-1, os.WNOHANG)[0]:  # the first process inherits all orphans
                pass
        except ChildProcessError:
            continue  # nobody left, which the next signal confirms
        time.sleep(0.05)
    print("something can't be killed, so this container ends", flush=True)
    os._exit(1)


def _too_much(box):
    """Why this scan has to end for the sake of the disk, or None."""
    try:
        if spool.size(box, spool.MAX_BOX) > spool.MAX_BOX:
            return "The scan wrote more data than allowed."
        if shutil.disk_usage(box).free < spool.MIN_FREE:
            return "The scanner's disk is almost full. The operator has to look after it."
    except OSError:  # the worker took the folder away
        pass
    return None


def _pulse(folder):
    try:
        (folder / spool.PULSE).touch()
    except OSError:  # the worker took the folder away, which `spool.stopped` notices, or the disk is full
        pass


def answer(folder, status, error=None, check=None):
    """Leave an answer. In the box it is only what the scan claims, next to the box it is what the worker reads."""
    try:
        spool.write(folder / spool.RESULT, json.dumps({"status": status, "error": error, "check": check}))
    except FileNotFoundError:  # the worker gave up on this job and took the folder away
        print(f"nobody waits for the result any more: {status}", flush=True)


def work(box, order):
    """The second process: one job from beginning to end. `order` is the text of job.json."""
    os.umask(0o022)  # the worker is another user and has to read the results
    try:
        order = json.loads(order)
        job = read(order, box)
        _keys(order.get("keys") or {})
        if order["kind"] == "verify":
            result, detail = scanner.verify(job)
            reason = job.stopped()
            answer(box, "stopped" if reason else "done", reason, {"result": result, "detail": detail})
        else:
            scanner.scan(job)
            answer(box, "done")
    except KitError as e:
        answer(box, "stopped" if spool.stopped(box.parent) else "failed", str(e))
    except Exception:  # the details stay in this container's log
        traceback.print_exc()
        answer(box, "failed", "Something went wrong in the scanner. Its log has the details.")
    return 0


def read(order, box):
    """The worker's order as a Job for the scanner."""
    allowed = scope.parse(order["target"], {**order["scope"], "kind": order["owned"]}, lab=order.get("lab") is True)
    lab = order.get("lab") is True
    allowed = gate.without(allowed if lab else gate.guarded(allowed), order.get("excluded") or [])
    secrets = {v for options in (order.get("keys") or {}).values() for v in _values(options) if len(v) >= 6}
    out = box / spool.OUT
    out.mkdir(exist_ok=True)
    return scanner.Job(
        name=order["name"],
        scope=allowed,
        profile=order["profile"],
        out=out,
        interactive=order.get("interactive") is True,
        lab=lab,
        networks=[str(ipaddress.ip_network(n)) for n in order.get("networks") or []],
        seeds=list(order.get("seeds") or []),
        origins=dict(order.get("origins") or {}),
        known=list(order.get("known") or []),
        issue=order.get("issue"),
        rules=order.get("rules") or [],
        secrets=sorted(secrets, key=len, reverse=True),
        stopped=lambda: spool.stopped(box.parent),
        emit=_progress(box),
    )


def _values(options):
    for value in options.values():
        yield from (str(v) for v in (value if isinstance(value, list) else [value]))


def _progress(box):
    log = (box / spool.PROGRESS).open("a", encoding="utf-8", errors="replace")

    def emit(line):
        if line.strip():
            log.write(json.dumps({"line": line[:2000]}) + "\n")
            log.flush()

    return emit


def _keys(keys):
    """The customer's API keys, where BBOT looks for them. Only this container's memory holds the file.

    They pass the gate like every other setting, since it asks BBOT for the final configuration.
    """
    folder = Path.home() / ".config" / "bbot"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "secrets.yml"
    path.unlink(missing_ok=True)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as out:
        yaml.safe_dump({"modules": keys}, out)


if __name__ == "__main__":
    sys.exit(main())
