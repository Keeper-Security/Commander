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
"""Parsing helpers for Delinea Secret Server payloads and folder paths."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

_FRACTION_RE = re.compile(r'\.(\d+)')

# Keys that may accompany ``value`` on a Secret Server view-model wrapper.
# Rich ``ViewFieldValue`` payloads also carry label, sort, and help metadata.
_VIEW_META_KEYS = frozenset((
    'value', 'readonly', 'dirty', 'hidden', 'hasvalue', 'name', 'id',
    'fieldid', 'slug', 'label', 'description', 'fieldinputtype',
    'readonlyreason', 'hideonview', 'isrequired', 'hashistory', 'sortorder',
    'placeholder', 'maxlength', 'helplink', 'helplinktext', 'additionallinks',
))

# v1 ``secretPolicyItems[].name`` -> (v2 group, item key).
_POLICY_ITEM_NAMES = {
    'auto change on expiration': ('rpcItems', 'autoChangeOnExpiration'),
    'auto change schedule': ('rpcItems', 'autoChangeSchedule'),
    'privileged account secret': ('rpcItems', 'privilegedSecretId'),
    'privileged account': ('rpcItems', 'privilegedSecretId'),
    'site': ('generalItems', 'siteId'),
    'enable session recording': ('securityItems', 'isSessionRecordingEnabled'),
    'session recording enabled': ('securityItems', 'isSessionRecordingEnabled'),
    'run launcher using ssh key secret': (
        'securityItems', 'runLauncherUsingSSHKeySecretId',
    ),
    'enable ssh command restrictions': (
        'securityItems', 'enableSshCommandRestrictions',
    ),
    'enablesshcommandrestrictions': (
        'securityItems', 'enableSshCommandRestrictions',
    ),
    'ssh command restrictions': ('securityItems', 'enableSshCommandRestrictions'),
    'launcher settings': ('launcherItems', 'launcherSettings'),
}

_POLICY_GROUPS = ('generalItems', 'rpcItems', 'securityItems', 'launcherItems')


def parse_int(value: Any) -> Optional[int]:
    """Parse a base-10 integer. Booleans and blank text are not integers."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value.is_integer() else None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        sign = text[0] == '-'
        digits = text[1:] if sign else text
        if digits.isdecimal():
            return -int(digits) if sign else int(digits)
    return None


def parse_positive_int(value: Any) -> Optional[int]:
    """Parse an integer greater than zero, or return None."""
    number = parse_int(value)
    if number is None or number <= 0:
        return None
    return number


def parse_port(value: Any) -> Optional[int]:
    """Parse a TCP/UDP port in 1..65535. Sentinels such as -1 are rejected."""
    if isinstance(value, str) and not value.strip().isdecimal():
        return None
    number = parse_int(value)
    if number is None or not 1 <= number <= 65535:
        return None
    return number


def _fit_iso_fraction(text: str) -> str:
    """Trim or pad the fractional seconds so Python 3.9 fromisoformat accepts them.

    .NET writes seven digits. 3.9 and 3.10 only accept 3 or 6.
    """
    def _repl(match: re.Match) -> str:
        digits = match.group(1)[:6].ljust(6, '0')
        return '.' + digits

    return _FRACTION_RE.sub(_repl, text, count=1)


def parse_iso_utc_clock(value: Any) -> Tuple[int, int, int]:
    """Return ``(minute, hour, day_shift)`` for an ISO timestamp in UTC.

    Naive timestamps are treated as UTC. An offset that crosses midnight sets
    ``day_shift`` to +1 or -1 so weekly and monthly cron fields move with the
    clock. Unparseable values return midnight with no shift.
    """
    if not isinstance(value, str) or not value.strip():
        return 0, 0, 0
    text = value.strip()
    if text.endswith(('Z', 'z')):
        text = text[:-1] + '+00:00'
    text = _fit_iso_fraction(text)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return 0, 0, 0
    if parsed.tzinfo is None:
        return parsed.minute, parsed.hour, 0
    utc = parsed.astimezone(timezone.utc)
    day_shift = (utc.date() - parsed.date()).days
    return utc.minute, utc.hour, day_shift

def parse_yes_no_preference(value: Any) -> Optional[bool]:
    """Map a Delinea Yes/No preference or JSON boolean to True, False, or None.

    ``NotSet`` and ``Default`` stay None so policy precedence can ignore them.
    """
    if isinstance(value, bool):
        return value
    if value is None:
        return None
    text = str(value).strip().casefold()
    if text in ('yes', 'true', '1'):
        return True
    if text in ('no', 'false', '0'):
        return False
    return None


def normalize_folder_path(path: Any) -> str:
    """Fold a Delinea or Keeper folder path into one comparable key.

    Leading and trailing separators are removed and both ``/`` and ``\\``
    become ``\\``. Comparison is case-insensitive.
    """
    if not isinstance(path, str):
        return ''
    return path.replace('/', '\\').strip().strip('\\').casefold()


def _is_view_wrapper(value: Dict[str, Any]) -> bool:
    """True when *value* is a ``ViewFieldValueOf*`` envelope rather than a model."""
    if 'value' not in value:
        return False
    return all(key == 'value' or key.casefold() in _VIEW_META_KEYS for key in value)


def unwrap_view_model(data: Any) -> Any:
    """Recursively replace ``{value, readOnly}`` wrappers with their values.

    Dictionaries that carry domain keys (for example ``policyApplyType``)
    are kept and only their children are unwrapped.
    """
    if isinstance(data, list):
        return [unwrap_view_model(item) for item in data]
    if isinstance(data, dict):
        if _is_view_wrapper(data):
            return unwrap_view_model(data.get('value'))
        return {key: unwrap_view_model(value) for key, value in data.items()}
    return data


def _policy_item_value(item: Dict[str, Any]) -> Any:
    """Read one v1 secret-policy item, parsing schedule JSON when present."""
    value_type = str(item.get('valueType') or '').strip().casefold()
    _POLICY_VALUE_FIELDS = {
        'bool': 'valueBool',
        'int': 'valueInt',
        'secretid': 'valueSecretId',
    }
    if value_type in _POLICY_VALUE_FIELDS:
        return item.get(_POLICY_VALUE_FIELDS[value_type])
    if value_type in ('string', 'schedule'):
        raw = item.get('valueString')
        if value_type == 'schedule' and isinstance(raw, str):
            try:
                return json.loads(raw)
            except ValueError:
                return raw
        return raw
    if 'value' in item and 'valueType' not in item:
        return item.get('value')
    for key in ('valueBool', 'valueInt', 'valueSecretId', 'valueString', 'value'):
        if item.get(key) is not None:
            return item.get(key)
    return None


def normalize_secret_policy(policy: Any) -> Optional[Dict[str, Any]]:
    """Normalize a v1 or v2 secret policy into grouped ``*Items`` sections.

    v1 ``secretPolicyItems`` are folded into ``rpcItems``, ``generalItems``,
    ``securityItems``, and ``launcherItems``. v2 payloads are unwrapped and
    returned. ``None`` and non-dicts return None.
    """
    if not isinstance(policy, dict):
        return None
    unwrapped = unwrap_view_model(policy)
    if not isinstance(unwrapped, dict):
        return None

    items = unwrapped.get('secretPolicyItems')
    if not isinstance(items, list):
        return unwrapped

    groups: Dict[str, Dict[str, Any]] = {name: {} for name in _POLICY_GROUPS}
    for item in items:
        if not isinstance(item, dict):
            continue
        mapped = _POLICY_ITEM_NAMES.get(str(item.get('name') or '').strip().casefold())
        if mapped is None:
            continue
        group_name, item_name = mapped
        groups[group_name][item_name] = {
            'policyApplyType': item.get('policyApplyType') or 'NotSet',
            'value': _policy_item_value(item),
        }

    result = {key: value for key, value in unwrapped.items() if key != 'secretPolicyItems'}
    for group_name, converted in groups.items():
        if not converted:
            continue
        existing = result.get(group_name)
        if isinstance(existing, dict):
            merged = dict(existing)
            merged.update(converted)
            result[group_name] = merged
        else:
            result[group_name] = converted
    return result
