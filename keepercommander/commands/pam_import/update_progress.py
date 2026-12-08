#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2026 Keeper Security Inc.
# Contact: ops@keepersecurity.com
#

"""Progress lines of the write run of ``pam project update`` (stderr, never in Service Mode).

A write run of thousands of records is silent for minutes, so each stage (graph settings, record fields, rotations)
prints a line when ANOTHER share of its items is done (about 20 lines per stage, at least every 100 items) and, if
the items are slow, at least every ``HEARTBEAT_SECONDS`` (the same 5 minutes as the rotations of Step 2)::

    Graph settings 0/3200
    Graph settings 160/3200 ETA 9m
    ...
    Graph settings done: 3200 in 5m12s

A small stage (fewer than 100 items) prints nothing unless it is slow enough for a heartbeat line.
"""

from __future__ import annotations

import sys
import time
from typing import Callable, Optional, TextIO

from .eta import HEARTBEAT_SECONDS, format_left, format_took

MIN_MILESTONE = 100          # a stage with fewer items than this prints nothing (unless it is slow)
MAX_LINES = 20               # about this many milestone lines per stage


class UpdateProgress:
    """Progress of one stage of the write run. ``set(done)`` is the number of items finished so far."""

    def __init__(self, label: str, total: int, *, enabled: bool = True, heartbeat: float = HEARTBEAT_SECONDS,
                 clock: Callable[[], float] = time.monotonic, out: Optional[TextIO] = None):
        self.label = label
        self.total = max(0, int(total))
        self.enabled = enabled and self.total > 0
        self.heartbeat = heartbeat
        self.milestone = max(MIN_MILESTONE, -(-self.total // MAX_LINES))
        self._clock = clock
        self._out = out
        self.done = 0
        self._t0 = clock()
        self._line_t = self._t0              # when the last line was printed (or the stage started)
        self._line_done = 0                  # items done at that line
        self._printed = False
        if self.total >= MIN_MILESTONE:
            self._print(f'{label} 0/{self.total}')

    @classmethod
    def for_params(cls, params, label: str, total: int, **kwargs) -> 'UpdateProgress':
        """Silent in Service Mode."""
        return cls(label, total, enabled=not bool(getattr(params, 'service_mode', False)), **kwargs)

    def _print(self, text: str) -> None:
        if self.enabled:
            print(text, file=self._out or sys.stderr, flush=True)
            self._printed = True

    def set(self, done: int) -> None:
        """*done* items are finished: print a line at a milestone or when the heartbeat time has passed."""
        if not self.enabled:
            return
        previous, self.done = self.done, min(max(0, int(done)), self.total)
        if self.done >= self.total:
            return                                   # finish() prints the last line
        now = self._clock()
        crossed = self.done // self.milestone > previous // self.milestone
        if not crossed and now - self._line_t < self.heartbeat:
            return
        step = self.done - self._line_done
        eta = ''
        if step > 0 and now > self._line_t:
            eta = ' ' + format_left((self.total - self.done) * (now - self._line_t) / step)
        self._print(f'{self.label} {self.done}/{self.total}{eta}')
        self._line_t, self._line_done = now, self.done

    def finish(self) -> None:
        """The last line, only if the stage printed anything before. The stage went through all its items (a failed item
        is an error in the report, the run goes on)."""
        self.done = self.total
        if self._printed:
            self._print(f'{self.label} done: {self.done}/{self.total} in {format_took(self._clock() - self._t0)}')
