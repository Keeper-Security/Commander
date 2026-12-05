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

"""Time-left estimate of the batch import / extend (``pam project import`` / ``extend``).

Three kinds of work run at very different speeds, so the estimate is the sum of the three, each with its own rate:

* records (Step 1a, ``records_add`` in batches of up to 999): fast;
* resources (Step 2, graph writes of one resource: links, meta, ACL, JIT ...): about 30x slower per item than a record;
* rotation calls (``set_record_rotation``): throttled by the Vault to 10 calls and then a 10 s pause, so a rotation
  costs the pause (1 s) plus the call itself on top of the resource it belongs to.

Until a kind of work has been measured its rate is a FIXED PLACEHOLDER (the dry-run uses only these); after each
batch (1000 records) or window (100 resources) the rate of that last batch replaces it. The label is "ETA"
(``ETA 1h56m``): not "left" (it sounds exact), not "est" (a time zone), not "ETL" (Extract-Transform-Load).
Nothing is printed in Service Mode.
"""

import sys
import time
from typing import Dict, List, Optional

from .rotation_throttle import ROTATION_BATCH_SIZE, ROTATION_PAUSE_SECONDS

# Starting values (seconds per unit) of the estimate, from PROD runs (2026-11): V01 records 0.054 / resource 0.25,
# S1 records 0.077, S2 records 0.044 / plain resource 0.068. A run replaces them with what it measures.
DEFAULT_RECORD_SECONDS = 0.05        # one record of a records_add batch
DEFAULT_RESOURCE_SECONDS = 0.1       # one resource in Step 2, without its rotations (richer ones: up to 0.25)
DEFAULT_FILE_SECONDS = 0.3           # one attachment / script upload (Step 1c)
RECORD_BATCH_SIZE = 999              # records_add takes up to 999 records: a run that fits in one batch prints no ETA
MIN_RATE_SAMPLE = 100                # a batch smaller than this (a small tier) is too noisy to replace the rate
ROTATION_CALL_SECONDS = ROTATION_PAUSE_SECONDS / ROTATION_BATCH_SIZE + 2.0   # throttle pause per call + the call
# (S1, PROD, 750 rotation calls: import DAG stage 35m24s = 2.8 s per call, extend 40m41s = 3.25 s per call; both with
# transient 500s of the final graph write (3 and 11 retries of 10 s) included)
HEARTBEAT_SECONDS = 300              # a long Step 2 (few resources, many rotations) prints its progress this often
MIN_HEARTBEAT_CALLS = 10             # fewer rotation calls in the window than this are too few to measure the rate


def format_duration(seconds: float, suffix: str = '') -> str:
    """Compact duration: ``2h5m``, ``32m``, ``45s`` (plus *suffix*, for example `` left``)."""
    sec = max(0, int(round(seconds)))
    if sec >= 3600:
        hours, rem = divmod(sec, 3600)
        minutes = rem // 60
        return (f'{hours}h{minutes}m' if minutes else f'{hours}h') + suffix
    if sec >= 60:
        return f'{sec // 60}m{suffix}'
    return f'{sec}s{suffix}'


ETA_LABEL = 'ETA'          # NOT 'ETL': that is Extract-Transform-Load, a data-import term


def format_left(seconds: float) -> str:
    """``ETA 2h5m`` - the time left is an estimate that changes with every batch."""
    return f'{ETA_LABEL} {format_duration(seconds)}'


def format_took(seconds: float) -> str:
    """Exact short duration of a finished stage: ``45s``, ``5m``, ``1m5s``, ``1h5m32s``."""
    sec = max(0, int(round(seconds)))
    hours, rem = divmod(sec, 3600)
    minutes, secs = divmod(rem, 60)
    parts = (f'{hours}h' if hours else '') + (f'{minutes}m' if minutes else '') + (f'{secs}s' if secs or not sec else '')
    return parts or '0s'


def print_total_took(label: str, t_start: float, params=None, dry_run: bool = False, min_seconds: float = 2.0) -> None:
    """The last line of a real import / extend run: ``Import took 1h5m32s``. Not for a dry run, in Service Mode, or when
    the command stopped at once (arguments, nothing done)."""
    elapsed = time.monotonic() - t_start
    if dry_run or getattr(params, 'service_mode', False) is True or elapsed < min_seconds:
        return
    print(f'{label} took {format_took(elapsed)}', file=sys.stderr, flush=True)


def _rotation_count(user) -> int:
    rs = getattr(user, 'rotation_settings', None)
    return 1 if rs is not None and str(getattr(rs, 'rotation', '') or '').strip() else 0


def _file_count(obj) -> int:
    attachments = getattr(getattr(obj, 'attachments', None), 'attachments', None) or []
    scripts = getattr(getattr(obj, 'scripts', None), 'scripts', None) or []
    return len(attachments) + len(scripts)


class EtaModel:
    """Remaining-time estimate of one import / extend run; ``enabled=False`` (Service Mode) makes every label empty."""

    def __init__(self, records: int = 0, resource_rotations: Optional[List[int]] = None, files: int = 0,
                 global_rotations: int = 0, enabled: bool = True):
        self.enabled = enabled
        self.records = max(0, int(records))
        self.resource_rotations = list(resource_rotations or [])      # rotation calls of each resource, Step 2 order
        self.files = max(0, int(files))
        self.global_rotations = max(0, int(global_rotations))
        self.record_rate = DEFAULT_RECORD_SECONDS
        self.resource_rate = DEFAULT_RESOURCE_SECONDS
        self.rotation_rate = ROTATION_CALL_SECONDS
        self.records_done = 0

    @classmethod
    def from_engine(cls, users, resources, record_count: int, enabled: bool = True) -> 'EtaModel':
        """From the objects of a run: Step 2 handles the new resources first, then the existing ones with new users."""
        new_res = [r for r in resources if getattr(r, '_extend_tag', 'new') != 'existing']
        old_res = [r for r in resources if getattr(r, '_extend_tag', 'new') == 'existing']
        per_resource = [sum(_rotation_count(u) for u in (getattr(r, 'users', None) or [])) for r in new_res]
        per_resource += [sum(_rotation_count(u) for u in (getattr(r, 'users', None) or [])
                             if getattr(u, '_extend_tag', 'new') == 'new') for r in old_res]
        files = sum(_file_count(o) for o in list(users) + list(resources))
        files += sum(_file_count(u) for r in resources for u in (getattr(r, 'users', None) or []))
        global_rot = sum(_rotation_count(u) for u in users if getattr(u, '_extend_tag', 'new') == 'new')
        return cls(record_count, per_resource, files, global_rot, enabled)

    # -- totals (the dry-run estimate) ---------------------------------------------------------------------------
    @property
    def rotation_calls(self) -> int:
        return sum(self.resource_rotations) + self.global_rotations

    def breakdown(self) -> Dict[str, float]:
        """Seconds per kind of work with the CURRENT rates (placeholders until something was measured)."""
        return {
            'records': self.records * self.record_rate + self.files * DEFAULT_FILE_SECONDS,
            'graph': len(self.resource_rotations) * self.resource_rate,
            'rotations': self.rotation_calls * self.rotation_rate,
        }

    def total_seconds(self) -> float:
        return sum(self.breakdown().values())

    def estimate_summary(self) -> dict:
        """What the dry-run shows (None in Service Mode)."""
        if not self.enabled:
            return {}
        parts = self.breakdown()
        return {'seconds': sum(parts.values()), 'records': self.records, 'resources': len(self.resource_rotations),
                'rotation_calls': self.rotation_calls, 'files': self.files, 'parts': parts}

    # -- during the run ------------------------------------------------------------------------------------------
    def records_batch_done(self, count: int, seconds: float) -> None:
        """A records_add batch of *count* records took *seconds*: its speed is the rate for the rest."""
        self.records_done += max(0, int(count))
        if count >= MIN_RATE_SAMPLE and seconds > 0:
            self.record_rate = seconds / count

    def resources_window_done(self, resources: int, rotations: int, seconds: float) -> None:
        """*resources* resources (with *rotations* rotation calls) took *seconds*: what is left after the rotation part
        is the rate of a resource."""
        if resources > 0 and seconds > 0:
            self.resource_rate = max(0.05, (seconds - rotations * self.rotation_rate) / resources)

    def rotations_in(self, start: int, stop: int) -> int:
        return sum(self.resource_rotations[start:stop])

    def seconds_left_records(self) -> float:
        left_records = max(0, self.records - self.records_done)
        return (left_records * self.record_rate + self.files * DEFAULT_FILE_SECONDS +
                len(self.resource_rotations) * self.resource_rate + self.rotation_calls * self.rotation_rate)

    def seconds_left_resources(self, resources_done: int) -> float:
        remaining = max(0, len(self.resource_rotations) - resources_done)
        return (remaining * self.resource_rate +
                (self.rotations_in(resources_done, len(self.resource_rotations)) + self.global_rotations) * self.rotation_rate)

    def rotations_measured(self, calls: int, seconds: float) -> None:
        """*calls* rotation calls took *seconds* (throttle pauses included): that is the rate of the rest."""
        if calls >= MIN_HEARTBEAT_CALLS and seconds > 0:
            self.rotation_rate = seconds / calls

    def seconds_left_rotations(self, calls_done: int, resources_done: int) -> float:
        """Time left in Step 2 counted by rotation calls (a run of few resources with many rotations each)."""
        remaining_resources = max(0, len(self.resource_rotations) - resources_done)
        return (max(0, self.rotation_calls - calls_done) * self.rotation_rate +
                remaining_resources * self.resource_rate)

    def label_after_records(self) -> str:
        if not self.enabled:
            return ''
        return format_left(self.seconds_left_records())

    def label_after_resources(self, resources_done: int) -> str:
        if not self.enabled:
            return ''
        return format_left(self.seconds_left_resources(resources_done))
