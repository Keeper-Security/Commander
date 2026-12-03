#  _  __
# | |/ /___ ___ _ __  ___ _ _ (R)
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2026 Keeper Security Inc.
# Contact: ops@keepersecurity.com
#

"""Helpers for the JIT elevation expiry ("Expire privilege after" in the Web Vault).

The value is a DURATION in milliseconds stored as ``defaultElevationTime`` on the
resource's plaintext ``meta`` DAG edge (NOT in the encrypted ``jit_settings`` blob).
"""

import re
from typing import Optional

MS_PER_MINUTE = 60 * 1000
MS_PER_HOUR = 60 * MS_PER_MINUTE
MS_PER_DAY = 24 * MS_PER_HOUR

# Same bounds as the Web Vault (MIN_ACCESS_TIME / MAX_ACCESS_TIME). The vault resets values
# outside this range to 1 day, so they are enforced here too.
MIN_ELEVATION_EXPIRY_MS = 5 * MS_PER_MINUTE
MAX_ELEVATION_EXPIRY_MS = 365 * MS_PER_DAY

ELEVATION_EXPIRY_META_KEY = 'defaultElevationTime'

ELEVATION_EXPIRY_FORMAT_HELP = (
    "Duration as <n>d<n>h<n>m (units in that order, at least one, no spaces, no seconds) "
    "or a whole number of minutes, from 5m to 365d, e.g. 30, 30m, 2h, 1d, 1d12h30m, 364d23h59m. "
    "In a combined value only the leading unit may exceed the next unit's size: "
    "minutes must be 0-59 and hours following days must be 0-23 (36h36m is valid, 36h60m and 1d25h are not)."
)

ELEVATION_EXPIRY_NOTE = (
    "Note: when a Workflow is configured, the workflow access time takes precedence for privilege elevation."
)

_DURATION_RE = re.compile(r'^(?:([0-9]+)d)?(?:([0-9]+)h)?(?:([0-9]+)m)?$')
_WHOLE_NUMBER_RE = re.compile(r'^[0-9]+$')


def parse_elevation_expiry(value) -> int:
    """Convert a duration such as ``30m``, ``2h``, ``1d12h30m`` or a whole number of minutes to milliseconds.

    Accepts a string (``"30m"``, ``"30"``, ``" 2H "``) or a JSON integer (``30`` = 30 minutes). A bare
    whole number is minutes. In the ``<n>d<n>h<n>m`` form only the leading (largest) unit is unrestricted;
    every following unit must be smaller than the next unit up (minutes <= 59, hours <= 23 when they
    follow days). The result is plain milliseconds, so ``36h36m`` is stored as 1 day 12 hours 36 minutes.
    Range: 5 minutes .. 365 days inclusive.

    :raises ValueError: with a user-presentable message when the value is not valid.
    """
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError(f'Invalid elevation expiry "{value}". {ELEVATION_EXPIRY_FORMAT_HELP}')
    text = str(value).strip().lower()

    if _WHOLE_NUMBER_RE.match(text):
        total = int(text) * MS_PER_MINUTE
    else:
        match = _DURATION_RE.match(text) if text else None
        if not match:
            raise ValueError(f'Invalid elevation expiry "{value}". {ELEVATION_EXPIRY_FORMAT_HELP}')

        days, hours, minutes = (None if g is None else int(g) for g in match.groups())
        # Non-leading units are bounded by the size of the next unit up.
        present = [(unit, amount) for unit, amount in (('d', days), ('h', hours), ('m', minutes))
                   if amount is not None]
        for unit, amount in present[1:]:
            limit = 23 if unit == 'h' else 59
            if amount > limit:
                raise ValueError(
                    f'Invalid elevation expiry "{value}": {amount}{unit} is too large in a combined value '
                    f'(maximum {limit}{unit} after a larger unit). {ELEVATION_EXPIRY_FORMAT_HELP}')

        total = (days or 0) * MS_PER_DAY + (hours or 0) * MS_PER_HOUR + (minutes or 0) * MS_PER_MINUTE
    if total < MIN_ELEVATION_EXPIRY_MS or total > MAX_ELEVATION_EXPIRY_MS:
        raise ValueError(f'Elevation expiry "{value}" is out of range: it must be between 5m and 365d.')
    return total


def format_elevation_expiry(ms) -> str:
    """Readable form of a stored ``defaultElevationTime`` (any positive number of milliseconds)."""
    if isinstance(ms, bool) or not isinstance(ms, (int, float)) or ms <= 0:
        return str(ms)
    ms = int(ms)
    days, rest = divmod(ms, MS_PER_DAY)
    hours, rest = divmod(rest, MS_PER_HOUR)
    minutes, rest = divmod(rest, MS_PER_MINUTE)
    seconds = rest // 1000
    parts = []
    for amount, unit in ((days, 'day'), (hours, 'hour'), (minutes, 'minute'), (seconds, 'second')):
        if amount:
            parts.append(f'{amount} {unit}{"" if amount == 1 else "s"}')
    return ' '.join(parts) if parts else f'{ms} ms'


def is_jit_elevation_active(settings) -> bool:
    """True when JIT elevation is on: the Elevate checkbox or IdP elevation ("Use Identity Provider Elevation").

    The elevation expiry (``defaultElevationTime``) only applies then, and it is cleared or ignored when this is False
    because KRouter cannot read the encrypted flags and would end every session when the time runs out (KC-1568).
    ``settings`` is either the stored ``jit_settings`` dict (``elevate`` / ``useIDPElevation``) or a parsed import
    object (``elevate`` / ``use_idp_elevation`` attributes). The Web Vault keeps ``elevate`` true while IdP elevation
    is on, but a stored ``useIDPElevation`` alone still counts.
    """
    if isinstance(settings, dict):
        return bool(settings.get('elevate') or settings.get('useIDPElevation'))
    return bool(getattr(settings, 'elevate', False) or getattr(settings, 'use_idp_elevation', False))


def get_elevation_expiry_ms(meta) -> Optional[int]:
    """The usable elevation expiry from a meta dict: a positive int, else ``None`` (unset).

    The router, ka-libs and the Gateway all treat missing, null and values <= 0 as "not set".
    """
    if not isinstance(meta, dict):
        return None
    value = meta.get(ELEVATION_EXPIRY_META_KEY)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        return None
    return int(value)
