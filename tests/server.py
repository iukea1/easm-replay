"""Starts the database server of the tests, one container for all worktrees of this computer. See compose.test.yaml."""
import os
import shutil
import subprocess
import time
from pathlib import Path

FILE = Path(__file__).resolve().parents[1] / "compose.test.yaml"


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
    command = ["docker", "compose", "-f", str(FILE), "up", "-d", "--wait", "--no-recreate", "db"]
    for _ in range(3):  # two worktrees may start it at the same moment, and then one of them fails
        done = subprocess.run(command, capture_output=True, text=True)
        if answers():
            return url()
        time.sleep(1)
    raise RuntimeError(f"the database of the tests did not start:\n{done.stderr}")
