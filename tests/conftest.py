"""For pytest only: starts the database before the tests import support.py. unittest works without this file."""
import os

import pytest

import server


def pytest_configure(config):
    if hasattr(config, "workerinput") or "EASM_TEST_DATABASE_URL" in os.environ:  # set it to nothing to go without
        return
    try:
        found = server.ensure()
    except RuntimeError as error:
        raise pytest.UsageError(str(error)) from None
    if found:
        os.environ["EASM_TEST_DATABASE_URL"] = found
    elif os.getenv("CI"):
        raise pytest.UsageError("no Docker, so no database. Half of the tests would be skipped without a word")


def pytest_report_header():
    return "database: " + ("yes" if os.getenv("EASM_TEST_DATABASE_URL") else "NO, so its tests are skipped. Start Docker")
