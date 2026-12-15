#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2025 Keeper Security Inc.
# Contact: ops@keepersecurity.com
#

from __future__ import annotations
import re
from typing import Any, Dict, Optional, List


# Cron field symbols
CRON_ANY_VALUE = '*'
CRON_NO_SPECIFIC_VALUE = '?'
CRON_STEP_PREFIX = '*/'

# Cron weekday mapping
CRON_WEEKDAYS = {
    'SUN': 'SUNDAY', 'MON': 'MONDAY', 'TUE': 'TUESDAY', 'WED': 'WEDNESDAY',
    'THU': 'THURSDAY', 'FRI': 'FRIDAY', 'SAT': 'SATURDAY',
}
CRON_WEEKDAY_NUMBERS = {
    'SUN': '1', 'MON': '2', 'TUE': '3', 'WED': '4',
    'THU': '5', 'FRI': '6', 'SAT': '7',
}
CRON_WEEKDAY_FROM_NUMBER = {
    number: CRON_WEEKDAYS[name] for name, number in CRON_WEEKDAY_NUMBERS.items()
}

_QUARTZ_WEEKDAY_REGEX = re.compile(
    r'\b(SUNDAY|MONDAY|TUESDAY|WEDNESDAY|THURSDAY|FRIDAY|SATURDAY'
    r'|SUN|MON|TUE|WED|THU|FRI|SAT)(?=#|L\b|\b)',
    re.IGNORECASE,
)
_NTH_WEEKDAY_REGEX = re.compile(r'^([1-7])(?:#([1-4])|L)$', re.IGNORECASE)
_WEEKDAY_OCCURRENCE = {
    '1': 'FIRST',
    '2': 'SECOND',
    '3': 'THIRD',
    '4': 'FOURTH',
    'L': 'LAST',
}

_CRON_UNSPECIFIED_VALUES = (CRON_NO_SPECIFIC_VALUE, CRON_ANY_VALUE)
_CRON_STEP_PREFIXES = (CRON_STEP_PREFIX, '1/')
_BARE_WEEKDAY_LAST = {'L': '7'}
_DOM_SPECIAL_CHARACTERS = frozenset('WL-/')
_DOW_SPECIAL_CHARACTERS = frozenset('#L-W/')


class UnsupportedCronError(ValueError):
    """Raised when a Quartz cron expression uses tokens Keeper schedules cannot store."""


def _cron_step_text(field_expr: str) -> Optional[str]:
    """Return the numeric step of ``*``, ``*/N``, or ``1/N``."""
    if field_expr == CRON_ANY_VALUE:
        return '1'
    prefix = next(
        (item for item in _CRON_STEP_PREFIXES if field_expr.startswith(item)),
        None,
    )
    if prefix is None or len(field_expr) < 3:
        return None
    return field_expr[2:]


def _positive_step(step_text: Optional[str]) -> Optional[int]:
    if step_text is None:
        return None
    try:
        interval = int(step_text, 10)
    except ValueError:
        return None
    return interval if interval > 0 else None


def _parse_cron_step(field_expr: str) -> Optional[int]:
    """Parse ``*``, ``*/N``, or ``1/N`` into a positive step interval.

    Keeper's scheduler is Quartz. In a 1-based field, ``1/5`` means every 5
    units starting at 1 (``0 0 0 1 1/5 ?`` is the 1st day of every 5th month).
    ``*/N`` is the same interval. A different start such as ``3/5`` is not a
    plain interval and stays unmapped.
    """
    return _positive_step(_cron_step_text(field_expr))


def _quartz_one_based_step(field_expr: str) -> str:
    """Rewrite ``*/N`` as ``1/N`` when N is an integer."""
    if field_expr.startswith(CRON_STEP_PREFIX) and field_expr[2:].isdigit():
        return f'1/{field_expr[2:]}'
    return field_expr


def normalize_quartz_step_fields(cron: Optional[str]) -> Optional[str]:
    """Convert ``*/N`` to ``1/N`` in 1-based Quartz fields (day-of-month, month).

    Quartz treats ``*/N`` as ``0/N``, which is out of range for day-of-month
    (1-31) and month (1-12).
    """
    parts = str(cron or '').split()
    if len(parts) not in (6, 7):
        return cron
    parts[3] = _quartz_one_based_step(parts[3])
    parts[4] = _quartz_one_based_step(parts[4])
    return ' '.join(parts)


def _weekday_number_token(match: re.Match) -> str:
    return CRON_WEEKDAY_NUMBERS[match.group(1).upper()[:3]]


def _day_of_week_tokens_present(day_of_week: str) -> bool:
    if not day_of_week or day_of_week.startswith(',') or day_of_week.endswith(','):
        return False
    return all(token.strip() for token in day_of_week.split(','))


def normalize_quartz_weekday_names(cron: Optional[str]) -> Optional[str]:
    """Replace Quartz weekday names with 1-7 across tokens, lists, and #N/L.

    ``FRIL`` becomes ``6L`` and ``MON#2`` becomes ``2#2``. A bare ``L`` is left
    alone so it still means Saturday.
    """
    parts = str(cron or '').split()
    if len(parts) not in (6, 7) or not _day_of_week_tokens_present(parts[5]):     # 7 = with the optional year
        return cron
    parts[5] = _QUARTZ_WEEKDAY_REGEX.sub(_weekday_number_token, parts[5])
    return ' '.join(parts)


def _clock_rejection_reason(second: str, minute_text: str, hour_text: str) -> Optional[str]:
    if not second.isdigit() or not 0 <= int(second) <= 59:
        return f'unsupported seconds field {second!r}'
    if not minute_text.isdigit() or not hour_text.isdigit():
        return (
            f'unsupported time expression {minute_text!r} {hour_text!r} '
            '(fixed minute/hour required)'
        )
    minute = int(minute_text, 10)
    hour = int(hour_text, 10)
    if 0 <= hour <= 23 and 0 <= minute <= 59:
        return None
    return f'out-of-range hour/minute {hour}:{minute}'


def _field_contains_special(field_expr: str, specials: frozenset) -> bool:
    return any(character in specials for character in field_expr)


def _calendar_rejection_reason(day_of_month: str, month: str, day_of_week: str) -> str:
    if _parse_cron_step(month) is None:
        return f'month expression {month!r} requires raw Quartz cron'
    dom_is_special = _field_contains_special(day_of_month, _DOM_SPECIAL_CHARACTERS)
    if dom_is_special and _parse_cron_step(day_of_month) is None:
        return f'unsupported day-of-month token {day_of_month!r}'
    if _field_contains_special(day_of_week, _DOW_SPECIAL_CHARACTERS):
        return f'unsupported day-of-week token {day_of_week!r}'
    return f'unsupported Quartz cron combination ({day_of_month} {month} {day_of_week})'


def _describe_unsupported_quartz_cron(
    second: str,
    minute_text: str,
    hour_text: str,
    day_of_month: str,
    month: str,
    day_of_week: str,
) -> str:
    """Return a concise explanation naming the unsupported Quartz cron token."""
    clock_reason = _clock_rejection_reason(second, minute_text, hour_text)
    if clock_reason:
        return clock_reason
    return _calendar_rejection_reason(day_of_month, month, day_of_week)


def _reject_unsupported_quartz(raise_on_unsupported: bool, reason: str) -> List[Dict[str, Any]]:
    if raise_on_unsupported:
        raise UnsupportedCronError(reason)
    return []


def _parse_fixed_clock(
    second: str,
    minute_text: str,
    hour_text: str,
) -> Optional[tuple]:
    if not (second.isdigit() and minute_text.isdigit() and hour_text.isdigit()):
        return None
    second_value = int(second)
    minute = int(minute_text, 10)
    hour = int(hour_text, 10)
    clock_in_range = 0 <= second_value <= 59 and 0 <= hour <= 23 and 0 <= minute <= 59
    return (hour, minute) if clock_in_range else None


def _keeper_schedule(
    schedule_type: str,
    utc_time: str,
    interval_count: int,
    **extra: Any,
) -> Dict[str, Any]:
    schedule = {
        'type': schedule_type,
        'utcTime': utc_time,
        'intervalCount': interval_count,
        'tz': 'Etc/UTC',
    }
    schedule.update(extra)
    return schedule


def _daily_keeper_schedule(
    day_of_month: str,
    month: str,
    day_of_week: str,
    utc_time: str,
) -> Optional[List[Dict[str, Any]]]:
    if month != CRON_ANY_VALUE or day_of_week not in _CRON_UNSPECIFIED_VALUES:
        return None
    interval = _parse_cron_step(day_of_month)
    if interval is None:
        return None
    return [_keeper_schedule('DAILY', utc_time, interval)]


def _weekly_day_token(part: str) -> str:
    return _BARE_WEEKDAY_LAST.get(part.upper(), part)


def _weekly_keeper_schedules(
    day_of_month: str,
    month: str,
    day_of_week: str,
    utc_time: str,
) -> Optional[List[Dict[str, Any]]]:
    if day_of_month not in _CRON_UNSPECIFIED_VALUES or month != CRON_ANY_VALUE:
        return None
    raw_days = day_of_week.split(',')
    if not all(raw_days):
        return None
    days = list(dict.fromkeys(_weekly_day_token(part) for part in raw_days))
    if not days or any(day not in CRON_WEEKDAY_FROM_NUMBER for day in days):
        return None
    return [
        _keeper_schedule(
            'WEEKLY', utc_time, 1, weekday=CRON_WEEKDAY_FROM_NUMBER[day],
        )
        for day in days
    ]


def _monthly_by_day_keeper_schedule(
    day_of_month: str,
    month: str,
    day_of_week: str,
    utc_time: str,
) -> Optional[List[Dict[str, Any]]]:
    if day_of_week not in _CRON_UNSPECIFIED_VALUES or not day_of_month.isdigit():
        return None
    month_interval = _parse_cron_step(month)
    day_number = int(day_of_month, 10)
    # KRouter (Repeater.kt) takes monthDay 1-28 only: 31 would mean "last day of the month" (not the Quartz meaning) and
    # 29-30 are rejected, so days 29-31 stay a raw cron.
    if month_interval is None or not 1 <= day_number <= 28:
        return None
    return [_keeper_schedule(
        'MONTHLY_BY_DAY', utc_time, month_interval, monthDay=day_number,
    )]


def _weekday_occurrence_name(occurrence_number: Optional[str]) -> str:
    occurrence_key = 'L' if occurrence_number is None else occurrence_number
    return _WEEKDAY_OCCURRENCE[occurrence_key]


def _monthly_by_weekday_keeper_schedule(
    day_of_month: str,
    month: str,
    day_of_week: str,
    utc_time: str,
) -> Optional[List[Dict[str, Any]]]:
    if day_of_month not in _CRON_UNSPECIFIED_VALUES:
        return None
    month_interval = _parse_cron_step(month)
    nth_match = _NTH_WEEKDAY_REGEX.fullmatch(day_of_week)
    if month_interval is None or nth_match is None:
        return None
    return [_keeper_schedule(
        'MONTHLY_BY_WEEKDAY',
        utc_time,
        month_interval,
        weekday=CRON_WEEKDAY_FROM_NUMBER[nth_match.group(1)],
        occurrence=_weekday_occurrence_name(nth_match.group(2)),
    )]


_QUARTZ_SCHEDULE_BUILDERS = (
    _daily_keeper_schedule,
    _weekly_keeper_schedules,
    _monthly_by_day_keeper_schedule,
    _monthly_by_weekday_keeper_schedule,
)


def _first_keeper_schedules(
    day_of_month: str,
    month: str,
    day_of_week: str,
    utc_time: str,
) -> Optional[List[Dict[str, Any]]]:
    candidates = (
        builder(day_of_month, month, day_of_week, utc_time)
        for builder in _QUARTZ_SCHEDULE_BUILDERS
    )
    return next((schedules for schedules in candidates if schedules is not None), None)


def _schedules_for_quartz_parts(
    parts: List[str],
) -> Optional[List[Dict[str, Any]]]:
    clock = _parse_fixed_clock(parts[0], parts[1], parts[2])
    if clock is None:
        return None
    hour, minute = clock
    return _first_keeper_schedules(parts[3], parts[4], parts[5], f'{hour:02d}:{minute:02d}')


def quartz_cron_to_keeper_schedules(
    cron: Optional[str],
    *,
    raise_on_unsupported: bool = False,
) -> List[Dict[str, Any]]:
    """Convert a 6-field Quartz cron expression into Keeper schedule dicts.

    Supports ``DAILY``, ``WEEKLY``, ``MONTHLY_BY_DAY``, and
    ``MONTHLY_BY_WEEKDAY``. ``1/N`` and ``*/N`` both become ``intervalCount``.
    """
    parts = str(normalize_quartz_weekday_names(cron) or '').split()
    if len(parts) != 6:
        reason = f'expected 6 Quartz fields, got {len(parts)} ({cron!r})'
        return _reject_unsupported_quartz(raise_on_unsupported, reason)
    schedules = _schedules_for_quartz_parts(parts)
    if schedules is not None:
        return schedules
    return _reject_unsupported_quartz(
        raise_on_unsupported,
        _describe_unsupported_quartz_cron(*parts),
    )


EMPTY_CRON_ERROR = 'schedule.type is cron but schedule.cron is empty'


class CronResolution:
    """Outcome of resolving a rotation cron - exactly one of the three is set.

    * ``keeper_schedules`` - converted Keeper schedule dicts (preferred).
    * ``raw_cron`` - normalized Quartz cron to send as-is; ``unsupported_reason``
      says why conversion was not possible.
    * ``error`` - why the cron cannot be applied at all.
    """

    def __init__(
        self,
        keeper_schedules: Optional[List[Dict[str, Any]]] = None,
        raw_cron: Optional[str] = None,
        unsupported_reason: Optional[str] = None,
        error: Optional[str] = None,
    ):
        self.keeper_schedules = keeper_schedules
        self.raw_cron = raw_cron
        self.unsupported_reason = unsupported_reason
        self.error = error


def resolve_rotation_cron(cron: Optional[str]) -> CronResolution:
    """Single source of truth for how ``pam project import`` applies a cron.

    Keeper schedule conversion first, then the normalized raw Quartz cron
    validated for rotation. Validation and the import both call this.
    """
    if not isinstance(cron, str) or not cron.strip():
        return CronResolution(error=EMPTY_CRON_ERROR)
    try:
        return CronResolution(keeper_schedules=quartz_cron_to_keeper_schedules(cron, raise_on_unsupported=True))
    except UnsupportedCronError as exc:
        unsupported_reason = str(exc)
    from ..discoveryrotation import validate_cron_expression  # local: avoids circular import
    cron_expr = normalize_quartz_step_fields(normalize_quartz_weekday_names(cron))
    if not cron_expr:
        return CronResolution(error=EMPTY_CRON_ERROR)
    valid, err = validate_cron_expression(cron_expr, for_rotation=True)
    if not valid:
        return CronResolution(error=str(err), unsupported_reason=unsupported_reason)
    return CronResolution(raw_cron=cron_expr, unsupported_reason=unsupported_reason)


def cron_schedule_error(cron: Optional[str]) -> Optional[str]:
    """Return why ``cron`` can't be applied as a rotation schedule, or None."""
    return resolve_rotation_cron(cron).error