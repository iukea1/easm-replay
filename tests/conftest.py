"""For pytest only: starts the database before the tests import support.py. unittest works without this file."""
import os
import subprocess
import sys

import pytest

import server

_turn = None  # held until the process ends


def pytest_xdist_auto_num_workers(config):
    return int(os.getenv("PYTEST_XDIST_AUTO_NUM_WORKERS") or server.workers())


def pytest_configure(config):
    global _turn
    if hasattr(config, "workerinput"):
        return
    try:
        if not os.getenv("EASM_TEST_DATABASE_URL"):
            if "EASM_TEST_DATABASE_URL" not in os.environ:  # set it to nothing to go without
                if found := server.ensure():
                    os.environ["EASM_TEST_DATABASE_URL"] = found
                elif os.getenv("CI"):
                    raise pytest.UsageError("no Docker, so no database. Half of the tests would be skipped without a word")
        if dsn := os.getenv("EASM_TEST_DATABASE_URL"):
            server.check(dsn)
            import psycopg

            try:
                with psycopg.connect(dsn, connect_timeout=10) as conn:
                    server.check(dsn, conn)
            except psycopg.OperationalError as error:
                raise pytest.UsageError(f"the database of the tests does not answer: {error}") from None
    except RuntimeError as error:
        raise pytest.UsageError(str(error)) from None
    if (getattr(config.option, "numprocesses", None) or 0) > 1 and not config.option.collectonly:
        with config.pluginmanager.getplugin("capturemanager").global_and_fixture_disabled():
            _turn = server.turn()
    sweep = server.ROOT / "scripts" / "worktree.py"
    if (server.ROOT / ".git").exists() and sweep.is_file() and not os.getenv("CI"):
        # Development databases of worktrees that are gone. It looks at most every ten minutes, and nobody waits for it.
        subprocess.Popen([sys.executable, str(sweep), "gc", "--auto"], start_new_session=True, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def pytest_report_header():
    return "database: " + ("yes" if os.getenv("EASM_TEST_DATABASE_URL") else "NO, so its tests are skipped. Start Docker")
