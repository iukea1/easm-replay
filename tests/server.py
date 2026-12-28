"""The database server of the tests, one container for all worktrees of this computer. See compose.test.yaml.

Here is what keeps the worktrees from getting into each other's way: one server, a turn for each run of many processes,
and a refusal of every server that isn't made to be thrown away.
"""
import contextlib
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

try:
    import fcntl
except ImportError:  # Windows, where nobody waits
    fcntl = None

ROOT = Path(__file__).resolve().parents[1]
FILE = ROOT / "compose.test.yaml"
CORES = os.cpu_count() or 1
OURS = {"127.0.0.1", "localhost", "::1", "db"}  # this computer, and the server's name in compose.test.yaml


class Refused(RuntimeError):
    pass


def check(dsn, conn=None):
    """Refuse a server that could hold real data: first by its address, without a connection, then by what it says."""
    from psycopg import ProgrammingError
    from psycopg.conninfo import conninfo_to_dict

    try:
        about = conninfo_to_dict(dsn)
    except ProgrammingError:
        raise Refused("EASM_TEST_DATABASE_URL is not a valid connection string") from None  # the original quotes it
    if about.get("service") or os.getenv("PGSERVICE"):
        raise Refused("the tests take no server from a service file, because nothing here shows where it is")
    for key, variable in (("host", "PGHOST"), ("hostaddr", "PGHOSTADDR")):
        host = about.get(key) or os.getenv(variable) or ""
        if host and host not in OURS and not host.startswith("/"):
            raise Refused(f"the tests only use a database server of this computer, not {host}. "
                          "Unset EASM_TEST_DATABASE_URL and they start their own")
    if conn is not None and conn.execute("SHOW fsync").fetchone()[0] != "off":
        raise Refused("this database server keeps its data (fsync is on), so it may be a real one. The tests only use "
                      "one that is made to be thrown away. Unset EASM_TEST_DATABASE_URL and they start their own")


# Turns


def workers():
    """How many processes `-n auto` means: half the cores, so that two runs fit. Few cores are used in full."""
    return max(CORES // 2, min(CORES, 4))


def runs():
    """How many runs of several processes may go at the same time on this computer. EASM_TEST_RUNS changes it."""
    return max(1, int(os.getenv("EASM_TEST_RUNS") or CORES // workers()))


def _held(path):
    """Is the run that made this ticket alive? The system frees its lock when the process is gone, however it ended."""
    try:
        with path.open() as file:
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    except FileNotFoundError:
        pass
    return False


def _folder():
    folder = Path(tempfile.gettempdir()) / f"easm-test-runs-{os.getuid()}"
    folder.mkdir(mode=0o700, exist_ok=True)
    return folder


def _tickets(folder):
    """Those of the runs that are alive, the oldest first."""
    alive = []
    with (folder / "lock").open("w") as lock:  # nobody is between making a ticket and holding it
        fcntl.flock(lock, fcntl.LOCK_EX)
        for path in sorted(folder.glob("*.run")):
            if _held(path):
                alive.append(path)
            else:
                path.unlink(missing_ok=True)
    return alive


def turn(say=lambda text: print(text, file=sys.stderr, flush=True), folder=None, limit=None, pause=0.5):
    """Wait until fewer than `limit` older runs are left. Keep what this gives: the turn ends when it is closed."""
    if not fcntl:
        return contextlib.nullcontext()
    folder, limit, told = folder or _folder(), limit or runs(), None
    with (folder / "lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = folder / f"{time.time_ns():020d}-{os.getpid()}.run"
        ticket = path.open("w")
        fcntl.flock(ticket, fcntl.LOCK_EX)
    while (ahead := sum(other.name < path.name for other in _tickets(folder))) >= limit:
        if ahead != told:
            say(f"waiting for a turn: {ahead} test runs are ahead, {limit} may run at once (EASM_TEST_RUNS)")
            told = ahead
        time.sleep(pause)
    return ticket


# The server


def url():
    return f"postgresql://easm:local-dev-only@127.0.0.1:{os.getenv('EASM_TEST_DB_PORT') or 25432}/easm"


def answers():
    import psycopg

    try:
        psycopg.connect(url(), connect_timeout=3).close()
    except psycopg.OperationalError as error:
        if "password" in str(error):
            raise RuntimeError(f"another database server uses this port, choose one with EASM_TEST_DB_PORT: {error}")
        return False
    return True


def ensure():
    """The address of the running server, or None without Docker."""
    if answers():
        return url()
    if not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode:
        return None
    # Never replace a server that is there: another worktree may be using it.
    # The name is given here too: the .env of a worktree has another one for its own containers.
    command = ["docker", "compose", "-p", "easm-test", "-f", str(FILE), "up", "-d", "--wait", "--no-recreate", "db"]
    for _ in range(3):  # two worktrees may start it at the same moment, and then one of them fails
        done = subprocess.run(command, capture_output=True, text=True,
                              env={"EASM_TEST_DB_CPUS": str(workers()), **os.environ})
        if answers():
            return url()
        time.sleep(1)
    raise RuntimeError(f"the database of the tests did not start:\n{done.stderr}")
