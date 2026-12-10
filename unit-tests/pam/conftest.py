"""Pytest hooks for unit-tests/pam.

`unittest.TestCase.assertNoLogs` exists only since Python 3.10, but the CI matrix also runs 3.9 and several pam tests
use it. Backport it (same behaviour: fail when the logger, or its children, emit a record at `level` or above).
"""
import contextlib
import logging
import unittest


def _assert_no_logs(self, logger=None, level=None):
    @contextlib.contextmanager
    def manager():
        target = logger if isinstance(logger, logging.Logger) else logging.getLogger(logger)
        numeric = level
        if isinstance(level, str):
            numeric = logging.getLevelName(level.upper())
        if numeric is None:
            numeric = logging.INFO
        seen = []

        class _Collect(logging.Handler):
            def emit(self, record):
                seen.append(record)

        handler = _Collect(level=numeric)
        saved = (target.handlers[:], target.level, target.propagate)
        target.handlers, target.propagate = [handler], False
        target.setLevel(numeric)
        try:
            yield
        finally:
            target.handlers, target.level, target.propagate = saved[0], saved[1], saved[2]
        if seen:
            first = seen[0]
            self.fail(f'Unexpected logs found: {first.levelname}:{first.name}:{first.getMessage()} '
                      f'({len(seen)} record(s))')

    return manager()


def install_assert_no_logs(force=False):
    if force or not hasattr(unittest.TestCase, 'assertNoLogs'):
        unittest.TestCase.assertNoLogs = _assert_no_logs


install_assert_no_logs()
