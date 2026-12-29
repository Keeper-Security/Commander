#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2026 Keeper Security Inc.
# Contact: commander@keepersecurity.com
#

"""Refresh role enforcements when sync_down reports enforcement change markers.

The server adds ``enforcementChangeMarkers`` to ``KeeperDriveData`` when a role
enforcement, a role assignment or the user's own role membership changes.
Rules (KC-1588, split from KA-9212):

* Incremental sync (the first request carried a continuation token): any marker
  starts a refresh.
* Full sync: a marker starts a refresh only if its newest ``changedAtMs`` is
  later than the held ``asOfMs``, or if no ``asOfMs`` is held.
* The refresh waits a short base delay plus a random delay.
* The refresh replaces the whole enforcement map. It never merges.

A refresh is not blocking. ``note_markers`` records the pending marker time and
a due time. ``refresh_if_due`` runs at the end of each sync and fetches once the
due time has passed. A failed fetch keeps the marker and retries with bounded
backoff. The marker clears only after a replace whose ``asOfMs`` is at or after
the marker time.
"""

import logging
import random
import threading
import time
from typing import Iterable, Optional

from .params import KeeperParams

# Placeholder values. The server owners have not published bounds yet.
REFRESH_BASE_DELAY_SECONDS = 0.5
REFRESH_JITTER_MAX_SECONDS = 2.0
RETRY_BACKOFF_CAP_SECONDS = 60.0
RETRY_MAX_ATTEMPTS = 5

# Guards the pending/due/attempt fields. Never held across the network call.
_lock = threading.Lock()


def _delay(attempt):    # type: (int) -> float
    """Seconds to wait before attempt number ``attempt`` (0 is the first)."""
    backoff = min(RETRY_BACKOFF_CAP_SECONDS, REFRESH_BASE_DELAY_SECONDS * (2 ** attempt))
    return backoff + random.uniform(0, REFRESH_JITTER_MAX_SECONDS)


def reset(params):    # type: (KeeperParams) -> None
    params.enforcements_as_of_ms = None
    params.enforcements_pending_ms = None
    params.enforcements_refresh_due = None
    params.enforcements_refresh_attempts = 0


def newest_marker_ms(markers):    # type: (Iterable) -> Optional[int]
    """Newest changedAtMs in ``markers``, or None if there are no markers."""
    newest = None
    for marker in markers:
        if newest is None or marker.changedAtMs > newest:
            newest = marker.changedAtMs
    return newest


def note_markers(params, newest_ms, incremental, now=None):
    # type: (KeeperParams, Optional[int], bool, Optional[float]) -> bool
    """Record markers from one sync. Returns True if a refresh is now pending."""
    with _lock:
        return _note_markers_locked(params, newest_ms, incremental, now)


def _note_markers_locked(params, newest_ms, incremental, now):
    if newest_ms is None:
        return params.enforcements_pending_ms is not None
    held = params.enforcements_as_of_ms
    if not incremental and held is not None and newest_ms <= held:
        return params.enforcements_pending_ms is not None

    pending = params.enforcements_pending_ms
    params.enforcements_pending_ms = newest_ms if pending is None else max(pending, newest_ms)
    # Keep an existing due time so repeated markers cannot postpone the fetch.
    if params.enforcements_refresh_due is None:
        now = time.monotonic() if now is None else now
        params.enforcements_refresh_due = now + _delay(0)
        params.enforcements_refresh_attempts = 0
    return True


def refresh_if_due(params, now=None):    # type: (KeeperParams, Optional[float]) -> bool
    """Fetch enforcements if a refresh is pending and due. Returns True if one was applied."""
    now = time.monotonic() if now is None else now
    with _lock:
        pending = params.enforcements_pending_ms
        if pending is None:
            return False
        if params.enforcements_refresh_due is not None and now < params.enforcements_refresh_due:
            return False
        if not params.session_token:
            # communicate_rest clears the token when the session expires. Keep the
            # marker and try again after the next login.
            return False

    from .loginv3 import LoginV3API

    as_of_ms = None
    applied = False
    error = None
    try:
        applied, as_of_ms = LoginV3API.refreshEnforcements(params)
    except Exception as e:
        error = e
        if getattr(e, 'result_code', None) == 'session_token_expired':
            logging.warning('Enforcement refresh failed: session expired (%s)', e)
        else:
            logging.debug('Enforcement refresh failed: %s', e)

    with _lock:
        # as_of_ms is None when the server did not report a time. The refresh then
        # counts as complete because the marker time cannot be compared.
        if applied and (as_of_ms is None or as_of_ms >= pending):
            if params.enforcements_pending_ms == pending:
                params.enforcements_pending_ms = None
                params.enforcements_refresh_due = None
                params.enforcements_refresh_attempts = 0
            else:
                # Another sync recorded a newer marker during the fetch. Keep it
                # and give it a fresh due time.
                params.enforcements_refresh_due = now + _delay(0)
                params.enforcements_refresh_attempts = 0
            return True

        attempt = params.enforcements_refresh_attempts + 1
        if attempt >= RETRY_MAX_ATTEMPTS:
            logging.warning('Enforcements could not be refreshed after %d attempts (%s). '
                            'They update again at the next login.',
                            attempt, error or 'no usable response')
            params.enforcements_pending_ms = None
            params.enforcements_refresh_due = None
            params.enforcements_refresh_attempts = 0
            return applied
        params.enforcements_refresh_attempts = attempt
        params.enforcements_refresh_due = now + _delay(attempt)
        return applied
