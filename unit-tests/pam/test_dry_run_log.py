"""`[WARN]` / `[ERROR]` prefixes on the log lines of a dry run (pam project import / extend --dry-run)."""
import io
import logging
import unittest

from keepercommander.commands.pam_import.dry_run_log import dry_run_log_prefix


class TestDryRunLogPrefix(unittest.TestCase):
    def setUp(self):
        self.stream = io.StringIO()
        self.handler = logging.StreamHandler(self.stream)
        self.handler.setFormatter(logging.Formatter('%(message)s'))
        self.root = logging.getLogger()
        self.old_level = self.root.level
        self.root.addHandler(self.handler)
        self.root.setLevel(logging.INFO)

    def tearDown(self):
        self.root.removeHandler(self.handler)
        self.root.setLevel(self.old_level)

    def lines(self):
        return self.stream.getvalue().splitlines()

    def test_warnings_and_errors_get_a_prefix_in_a_dry_run(self):
        with dry_run_log_prefix(True):
            logging.warning('a warning')
            logging.error('an error %s', 42)
            logging.info('plain info')
        self.assertEqual(self.lines(), ['[WARN] a warning', '[ERROR] an error 42', 'plain info'])

    def test_nothing_changes_when_it_is_not_a_dry_run(self):
        with dry_run_log_prefix(False):
            logging.warning('a warning')
        self.assertEqual(self.lines(), ['a warning'])

    def test_the_prefix_is_removed_after_the_block(self):
        with dry_run_log_prefix(True):
            logging.warning('inside')
        logging.warning('outside')
        self.assertEqual(self.lines(), ['[WARN] inside', 'outside'])
        self.assertEqual(self.handler.filters, [])

    def test_a_message_that_already_says_warning_or_error_is_not_prefixed_twice(self):
        with dry_run_log_prefix(True):
            logging.warning('\x1b[93mWARNING: coloured\x1b[0m')
            logging.error('ERROR: already marked')
            logging.warning('Warning: mixed case')
        self.assertEqual(self.lines(), ['\x1b[93mWARNING: coloured\x1b[0m', 'ERROR: already marked', 'Warning: mixed case'])

    def test_an_error_that_stops_the_run_keeps_its_text(self):
        with dry_run_log_prefix(True):
            logging.error('records skipped, the run goes on')
            logging.error('the run stops here', extra={'bails_out': True})
            logging.warning('a warning')
        self.assertEqual(self.lines(), ['[ERROR] records skipped, the run goes on', 'the run stops here', '[WARN] a warning'])

    def test_two_handlers_do_not_add_the_prefix_twice(self):
        second_stream = io.StringIO()
        second = logging.StreamHandler(second_stream)
        second.setFormatter(logging.Formatter('%(message)s'))
        self.root.addHandler(second)
        try:
            with dry_run_log_prefix(True):
                logging.warning('once')
        finally:
            self.root.removeHandler(second)
        self.assertEqual(self.lines(), ['[WARN] once'])
        self.assertEqual(second_stream.getvalue().splitlines(), ['[WARN] once'])


if __name__ == '__main__':
    unittest.main()
