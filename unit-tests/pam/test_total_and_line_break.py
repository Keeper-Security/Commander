"""The total line at the end of a real import / extend and the warning line break inside the DAG dots."""
import io
import logging
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from keepercommander.commands.pam_import import eta as E
from keepercommander.commands.pam_import.batch_pipeline import _ProgressLineBreak, _Step2DotProgress


class TestTotalLine(unittest.TestCase):
    def run_total(self, elapsed, params=None, dry_run=False):
        buf = io.StringIO()
        with patch('sys.stderr', buf), patch('keepercommander.commands.pam_import.eta.time.monotonic', return_value=elapsed):
            E.print_total_took('Import', 0.0, params, dry_run)
        return buf.getvalue()

    def test_total_is_printed_for_a_real_run(self):
        self.assertEqual(self.run_total(3932.4), 'Import took 1h5m32s\n')
        self.assertEqual(self.run_total(78), 'Import took 1m18s\n')

    def test_nothing_for_a_dry_run_service_mode_or_an_instant_stop(self):
        self.assertEqual(self.run_total(3932, dry_run=True), '')
        self.assertEqual(self.run_total(3932, params=SimpleNamespace(service_mode=True)), '')
        self.assertEqual(self.run_total(0.4), '')


class TestWarningLineBreak(unittest.TestCase):
    def test_info_and_errors_end_the_dots_line_first(self):
        out = io.StringIO()
        handler = logging.StreamHandler(out)
        handler.setFormatter(logging.Formatter('%(message)s'))
        root = logging.getLogger()
        old_level = root.level
        root.addHandler(handler)
        root.setLevel(logging.INFO)
        err = io.StringIO()
        try:
            with patch('sys.stderr', err):
                progress = _Step2DotProgress(total=10, milestone=100)
                progress.start()
                handler.addFilter(_ProgressLineBreak(progress))
                progress.tick()
                logging.info('call to graph web service had a problem: 500')
                self.assertTrue(err.getvalue().endswith('\n'))          # the dots line was ended before the message
                self.assertEqual(err.getvalue().count('\n'), 1)
                progress.tick()
                logging.error('boom')
                self.assertEqual(err.getvalue().count('\n'), 2)
                lines_before = err.getvalue().count('\n')
                logging.error('second')                                  # nothing open any more: no extra empty line
                self.assertEqual(err.getvalue().count('\n'), lines_before)
        finally:
            root.removeHandler(handler)
            root.setLevel(old_level)


if __name__ == '__main__':
    unittest.main()
