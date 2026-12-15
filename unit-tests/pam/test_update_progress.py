"""`update_progress`: the progress lines of the write run of `pam project update` (by count and by time)."""

import io
import unittest
from types import SimpleNamespace

from keepercommander.commands.pam_import.update_progress import UpdateProgress
from keepercommander.commands.pam_import.update_report import format_apply


class _Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def _progress(total, clock=None, **kwargs):
    out = io.StringIO()
    return UpdateProgress('Stage', total, clock=clock or _Clock(), out=out, **kwargs), out


class UpdateProgressTest(unittest.TestCase):

    def lines(self, out):
        return out.getvalue().splitlines()

    def test_a_small_stage_prints_nothing(self):
        progress, out = _progress(50)
        for i in range(50):
            progress.set(i)
        progress.finish()
        self.assertEqual(out.getvalue(), '')

    def test_a_big_stage_prints_by_count_with_a_start_and_a_done_line(self):
        clock = _Clock()
        progress, out = _progress(1000, clock)               # milestone = max(100, 1000 / 20) = 100
        for i in range(1000):
            clock.now += 0.1
            progress.set(i)
        progress.finish()
        lines = self.lines(out)
        self.assertEqual(lines[0], 'Stage 0/1000')
        self.assertTrue(lines[1].startswith('Stage 100/1000 ETA '), lines[1])
        self.assertEqual(len(lines), 1 + 9 + 1)               # start, 100..900, done
        self.assertEqual(lines[-1], 'Stage done: 1000/1000 in 1m40s')

    def test_the_number_of_lines_is_capped_for_a_huge_stage(self):
        progress, out = _progress(4800)
        for i in range(4800):
            progress.set(i)
        progress.finish()
        self.assertLessEqual(len(self.lines(out)), 22)

    def test_a_slow_stage_prints_by_time_between_milestones(self):
        clock = _Clock()
        progress, out = _progress(1000, clock, heartbeat=300)
        progress.set(1)
        clock.now = 301
        progress.set(2)                                       # no milestone, but 5 minutes since the start
        clock.now = 400
        progress.set(3)                                       # only 99 s since the last line
        lines = self.lines(out)
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[1].startswith('Stage 2/1000 ETA '), lines[1])

    def test_a_small_slow_stage_still_prints_a_heartbeat_and_a_done_line(self):
        clock = _Clock()
        progress, out = _progress(10, clock, heartbeat=300)
        progress.set(1)
        clock.now = 600
        progress.set(2)
        progress.finish()
        lines = self.lines(out)
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith('Stage 2/10'), lines[0])
        self.assertEqual(lines[1], 'Stage done: 10/10 in 10m')

    def test_chunks_that_jump_over_a_milestone_print_once(self):
        progress, out = _progress(4800)                       # milestone = 240
        progress.set(999)
        progress.set(1998)
        self.assertEqual(self.lines(out)[1:], ['Stage 999/4800', 'Stage 1998/4800'])     # the clock did not move: no ETA

    def test_service_mode_is_silent(self):
        out = io.StringIO()
        progress = UpdateProgress.for_params(SimpleNamespace(service_mode=True), 'Stage', 1000, out=out)
        for i in range(1000):
            progress.set(i)
        progress.finish()
        self.assertEqual(out.getvalue(), '')

    def test_an_empty_stage_is_silent(self):
        progress, out = _progress(0)
        progress.set(0)
        progress.finish()
        self.assertEqual(out.getvalue(), '')


class FormatApplyTest(unittest.TestCase):
    """The text after a write run lists every record (like import and extend); the errors and "Done:" come last."""

    def test_every_written_record_is_listed_and_errors_and_done_come_last(self):
        outcome = SimpleNamespace(applied=[f'R{i}: graph settings' for i in range(8000)], warnings=[],
                                  not_applied=[], errors=['R7: boom'])
        lines = format_apply(outcome).splitlines()
        self.assertEqual(lines[0], 'Written (8000):')
        self.assertEqual(sum(1 for line in lines if line.endswith(': graph settings')), 8000)
        self.assertEqual(lines[-3:-1], ['ERROR: R7: boom', 'Done: 8000 written, 1 error(s), 0 not written yet.'])


if __name__ == '__main__':
    unittest.main()
