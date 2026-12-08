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
"""Resolves Delinea RPC policy and translates schedules to Keeper PAM format."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ...cyberark.pam.master_policy_mapper import MasterPolicyMapper
from .client import SecretServerClient
from .constants import (
    FeatureMode,
    FindingCategory,
    QUARTZ_DAY_ALIASES,
    QUARTZ_SHORT_TO_FULL_DAY,
    QUARTZ_WEEKDAYS,
    RotationState,
    ScheduleType,
    WEEK_INSTANCE_ALIASES,
    _MONTHLY_DOW_KEYS,
    _MONTHLY_NTH_KEYS
)
from .crosswalk import Crosswalk
from .models import (
    ChangerMapping,
    FindingCollector,
    PasswordComplexity,
    RotationPolicy,
)
from .parsers import (
    parse_int,
    parse_iso_utc_clock,
    parse_positive_int,
    unwrap_view_model,
)
from .policy import SecretPolicyResolver

_CHARACTER_SET_BUCKETS = (
    # "non-alphanumeric" contains "numeric"; check the symbol rule first.
    ('non-alpha', 'symbols'),
    ('symbol', 'symbols'),
    ('special', 'symbols'),
    ('upper', 'upper'),
    ('lower', 'lower'),
    ('digit', 'digits'),
    ('numeric', 'digits'),
    ('number', 'digits'),
)

_WEEKDAY_FIELD_PAIRS = tuple(
    (full.casefold(), short)
    for short, full in QUARTZ_SHORT_TO_FULL_DAY.items()
)

# Secret Server ``monthScheduleType`` "Day" is a calendar date. "WeekDay" and
# policy ``DayOfWeekMonth`` are the nth-weekday form.
_MONTHLY_DAY_OF_MONTH_KINDS = frozenset((
    'date', 'day', 'dayofmonth', 'daynumber', 'specificday',
))
_MONTHLY_NTH_WEEKDAY_KINDS = frozenset((
    'weekday',
    'nthweekday',
    'week',
    'weekofmonth',
    'dayofweek',
    'dayofweekmonth',
    'weekdayofmonth',
))


class RotationMapper:
    """Resolves a secret's effective RPC policy and Keeper rotation settings."""

    def __init__(
        self,
        client: SecretServerClient,
        resolver: SecretPolicyResolver,
        crosswalk: Crosswalk,
        findings: FindingCollector,
    ) -> None:
        self._client = client
        self._resolver = resolver
        self._crosswalk = crosswalk
        self._findings = findings

    def resolve_policy(
        self,
        secret: Dict[str, Any],
        settings: Optional[Dict[str, Any]],
        policy: Optional[Dict[str, Any]] = None,
    ) -> RotationPolicy:
        """Resolve the effective RPC policy for one Delinea secret.

        Args:
            secret: Delinea secret detail dict.
            settings: Payload from ``/v1/secrets/{id}/settings`` or None.
            policy: Pre-resolved governing secret policy dict, if already fetched.

        Returns:
            Populated ``RotationPolicy`` including the resolved
            ``ChangerMapping`` so downstream callers do not re-fetch it.
        """
        secret_id = parse_positive_int(secret.get('id')) or 0
        resolved_policy = (
            policy
            if policy is not None
            else (self._resolver.resolve_policy_for_secret(secret) or {})
        )
        rpc = self._load_rpc(secret_id)
        template = self._get_template(secret)

        changer_id, changer_name, mapping = self._resolve_changer(
            rpc, template
        )
        state, auto_source = self._resolve_rotation_state(
            secret, rpc, resolved_policy, mapping
        )
        schedule = self._resolve_schedule(
            secret_id, changer_name, rpc, resolved_policy, settings
        )
        site_id, site_name = self._resolve_site(secret, resolved_policy)
        admin_secret_id = self._resolve_admin_secret_id(
            rpc, resolved_policy, template
        )
        complexity = self._resolve_complexity(template, changer_name)

        return RotationPolicy(
            secret_id=secret_id,
            state=state,
            source=auto_source,
            changer_id=changer_id,
            changer_name=changer_name,
            mapping=mapping,
            schedule=schedule,
            complexity=complexity,
            site_id=site_id,
            site_name=site_name,
            admin_secret_id=admin_secret_id,
        )

    @staticmethod
    def build_rotation_settings(
        policy: RotationPolicy,
        mapping: Optional[ChangerMapping] = None,
    ) -> Optional[Dict[str, Any]]:
        """Convert a ``RotationPolicy`` into Keeper ``pamUser.rotation_settings``.

        Args:
            policy: Resolved secret rotation policy.
            mapping: Optional override mapping; defaults to ``policy.mapping``.

        Returns:
            Rotation settings dict, or None when rotation is unsupported.
        """
        effective_mapping = mapping or policy.mapping
        if (
            policy.state is RotationState.UNSUPPORTED
            or not effective_mapping
            or not effective_mapping.rotation
        ):
            return None

        is_enabled = policy.state is RotationState.ENABLED
        result: Dict[str, Any] = {
            'rotation': effective_mapping.rotation,
            'enabled': (
                FeatureMode.ON.value if is_enabled else FeatureMode.OFF.value
            ),
            'schedule': (
                policy.schedule
                if is_enabled
                else {'type': ScheduleType.ON_DEMAND.value}
            ),
        }
        if policy.complexity:
            result['password_complexity'] = policy.complexity.to_keeper_string()
        return result

    @classmethod
    def convert_schedule_to_cron(
        cls,
        raw_schedule: Optional[Dict[str, Any]],
    ) -> Optional[str]:
        """Convert a Delinea RPC or policy schedule dict to 6-field Quartz cron.

        Supports both ``SecretDetailScheduleViewModel`` (v3 RPC, possibly
        wrapped in ``ViewFieldValueOf*``) and ``AutoChangeScheduleModel``
        (v2 Secret Policy).

        Args:
            raw_schedule: Schedule dictionary from Secret Server.

        Returns:
            Six-field Quartz cron string in UTC, or None if unsupported.
        """
        schedule = _coerce_schedule_dict(raw_schedule)
        if not isinstance(schedule, dict) or not schedule:
            return None

        minute, hour, day_shift = parse_iso_utc_clock(
            schedule.get('startingOn')
        )
        schedule_type = (
            str(
                schedule.get('scheduleType')
                or schedule.get('changeType')
                or ''
            )
            .strip()
            .casefold()
        )
        if schedule_type in ('days', 'daily'):
            return cls._build_daily_cron(schedule, minute, hour)
        # A non-zero day shift would turn "1st Sunday 22:00 -05:00" into
        # Monday#1 UTC, which fires a week early. Keep the local day and
        # let the caller record a finding.
        calendar_shift = 0 if schedule_type in ('weekly', 'monthly') else day_shift
        if schedule_type == 'weekly':
            return cls._build_weekly_cron(schedule, minute, hour, calendar_shift)
        if schedule_type == 'monthly':
            return cls._build_monthly_cron(schedule, minute, hour, calendar_shift)
        return None

    @staticmethod
    def build_password_complexity_from_requirement(
        requirement: Optional[Dict[str, Any]],
        findings: Optional[FindingCollector] = None,
    ) -> Optional[PasswordComplexity]:
        """Convert a Delinea ``PasswordRequirementModel`` to Keeper complexity.

        Args:
            requirement: Delinea password requirement dict.
            findings: Optional collector for unsupported character sets.

        Returns:
            ``PasswordComplexity`` or None if minimum length is absent.
        """
        if not isinstance(requirement, dict):
            return None
        min_length = parse_positive_int(requirement.get('minPasswordLength'))
        if min_length is None:
            return None

        counts = {'upper': 0, 'lower': 0, 'digits': 0, 'symbols': 0}
        rules = requirement.get('passwordRequirementRules')
        if not isinstance(rules, list):
            rules = requirement.get('rules')
        for rule in rules if isinstance(rules, list) else []:
            if not isinstance(rule, dict):
                continue
            rule_type = str(rule.get('passwordRequirementType') or '').casefold()
            if rule_type != 'minimumof':
                continue
            required_count = (
                parse_positive_int(rule.get('minCharactersRequired')) or 0
            )
            if required_count <= 0:
                continue
            bucket = _resolve_character_bucket(rule.get('characterSet'))
            if bucket is None:
                if findings is not None:
                    label = (
                        _extract_character_label(rule.get('characterSet'))
                        or 'unknown'
                    )
                    findings.add(
                        FindingCategory.PASSWORD_COMPLEXITY.value,
                        label,
                        'Character set has no Keeper equivalent and was ignored',
                    )
                continue
            counts[bucket] += required_count
        return PasswordComplexity(length=min_length, **counts)

    @staticmethod
    def days_to_cron(days: Any) -> Optional[str]:
        """Convert an expiration day interval to a Quartz cron expression."""
        return MasterPolicyMapper.days_to_cron(days)

    @staticmethod
    def summarize_policies(policies: List[RotationPolicy]) -> Dict[str, int]:
        """Count rotation policies by state plus inherited count."""
        counts = Counter(policy.state.value for policy in policies)
        counts['inherited'] = sum(
            1 for policy in policies if policy.is_inherited
        )
        return dict(counts)

    def _load_rpc(self, secret_id: int) -> Dict[str, Any]:
        """Merge rpc-script and secret-detail general payloads.

        ``/v1/secrets/secret-detail/{id}/general`` is authoritative for
        ``autoChangeEnabled``, ``passwordTypeId``, and ``passwordTypeName``.
        ``rpc-script-secrets`` is authoritative for
        ``privilegedAccountSecretId``. Only a populated ``autoChangeSchedule``
        is kept so an empty ``{}`` stub does not clobber the other endpoint or
        shadow a Secret Policy ``Default`` schedule.
        """
        script = self._client.get_secret_rpc(secret_id)
        if not isinstance(script, dict):
            script = {}
        getter = getattr(self._client, 'get_secret_detail_general', None)
        general = getter(secret_id) if getter is not None else None
        if not isinstance(general, dict):
            general = {}

        merged = dict(script)
        for key in ('autoChangeEnabled', 'passwordTypeId', 'passwordTypeName'):
            val = general.get(key)
            if val is not None and (key == 'autoChangeEnabled' or val not in ('', 0)):
                merged[key] = val
        if (
            merged.get('privilegedAccountSecretId') is None
            and general.get('privilegedAccountSecretId') is not None
        ):
            merged['privilegedAccountSecretId'] = general['privilegedAccountSecretId']

        general_schedule = general.get('autoChangeSchedule')
        script_schedule = script.get('autoChangeSchedule')
        if _has_configured_schedule(general_schedule):
            merged['autoChangeSchedule'] = general_schedule
        elif _has_configured_schedule(script_schedule):
            merged['autoChangeSchedule'] = script_schedule
        else:
            merged.pop('autoChangeSchedule', None)
        return merged

    def _get_template(self, secret: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        template_id = parse_positive_int(secret.get('secretTemplateId'))
        if template_id is None:
            return None
        return self._client.get_secret_template(template_id)

    def _resolve_changer(
        self,
        rpc: Dict[str, Any],
        template: Optional[Dict[str, Any]],
    ) -> Tuple[Optional[int], str, Optional[ChangerMapping]]:
        changer_id = parse_positive_int(rpc.get('passwordTypeId'))
        if changer_id is None and isinstance(template, dict):
            changer_id = parse_positive_int(template.get('passwordTypeId'))

        detail = (
            self._client.get_password_type(changer_id)
            if changer_id is not None
            else None
        )

        candidates: List[str] = []

        def _add(value: Any) -> None:
            text = str(value or '').strip()
            if text and text not in candidates:
                candidates.append(text)

        _add(rpc.get('passwordTypeName'))
        if isinstance(template, dict):
            _add(template.get('passwordTypeName'))
        if isinstance(detail, dict):
            for key in ('friendlyName', 'displayName', 'passwordTypeName', 'name'):
                _add(detail.get(key))

        for name in candidates:
            mapping = self._crosswalk.resolve(name, detail)
            if mapping is not None:
                return changer_id, name, mapping

        if changer_id is not None:
            try:
                summary = (self._client.list_password_types() or {}).get(changer_id)
            except Exception:  # pylint: disable=broad-except
                summary = None
            if isinstance(summary, dict):
                summary_candidates: List[str] = []
                for key in ('friendlyName', 'displayName', 'passwordTypeName', 'name'):
                    text = str(summary.get(key) or '').strip()
                    if text and text not in candidates:
                        candidates.append(text)
                        summary_candidates.append(text)
                for name in summary_candidates:
                    mapping = self._crosswalk.resolve(name, detail)
                    if mapping is not None:
                        return changer_id, name, mapping

        changer_name = next(
            (name for name in candidates if not name.startswith('Thycotic.')),
            candidates[0] if candidates else '',
        )
        return changer_id, changer_name, None

    @staticmethod
    def _resolve_rotation_state(
        secret: Dict[str, Any],
        rpc: Dict[str, Any],
        policy: Dict[str, Any],
        mapping: Optional[ChangerMapping],
    ) -> Tuple[RotationState, Any]:
        auto_raw = rpc.get('autoChangeEnabled')
        if auto_raw is None:
            auto_raw = secret.get('autoChangeEnabled')
        auto_value, auto_source = (
            SecretPolicyResolver.resolve_policy_group_item(
                auto_raw, policy, 'rpcItems', 'autoChangeOnExpiration'
            )
        )
        if mapping is None or not mapping.rotation:
            return RotationState.UNSUPPORTED, auto_source
        state = RotationState.ENABLED if auto_value else RotationState.DISABLED
        return state, auto_source

    def _resolve_schedule(
        self,
        secret_id: int,
        changer_name: str,
        rpc: Dict[str, Any],
        policy: Dict[str, Any],
        settings: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        raw_secret_schedule = rpc.get('autoChangeSchedule')
        if not _has_configured_schedule(raw_secret_schedule):
            raw_secret_schedule = None
        schedule_value, _ = SecretPolicyResolver.resolve_policy_group_item(
            raw_secret_schedule,
            policy,
            'rpcItems',
            'autoChangeSchedule',
        )
        schedule_cron = self.convert_schedule_to_cron(schedule_value)
        coerced = _coerce_schedule_dict(schedule_value)
        if isinstance(coerced, dict) and schedule_cron:
            _, _, day_shift = parse_iso_utc_clock(coerced.get('startingOn'))
            schedule_type = str(
                coerced.get('scheduleType') or coerced.get('changeType') or ''
            ).strip().casefold()
            if day_shift and schedule_type in ('weekly', 'monthly'):
                self._findings.add(
                    FindingCategory.ROTATION_SCHEDULE.value,
                    changer_name or str(secret_id),
                    'UTC conversion would move this schedule onto another '
                    'calendar day; the original weekday or day-of-month was kept',
                )
        if (
            isinstance(coerced, dict)
            and not schedule_cron
            and (coerced.get('scheduleType') or coerced.get('changeType'))
        ):
            self._findings.add(
                FindingCategory.ROTATION_SCHEDULE.value,
                changer_name or str(secret_id),
                'Schedule type has no Keeper equivalent; using the expiration '
                'interval or on-demand',
            )
        cron = schedule_cron
        if not cron and isinstance(settings, dict):
            cron = self.days_to_cron(settings.get('expirationDayInterval'))
        if cron:
            mapped = {'type': ScheduleType.CRON.value, 'cron': cron}
            # Quartz has no "every N weeks" field. Keep that interval beside
            # the cron that came from the weekly schedule itself.
            if schedule_cron:
                week_interval = _weekly_repeat_interval(schedule_value)
                if week_interval is not None and week_interval > 1:
                    mapped['intervalCount'] = week_interval
            return mapped
        return {'type': ScheduleType.ON_DEMAND.value}

    def _resolve_site(
        self,
        secret: Dict[str, Any],
        policy: Dict[str, Any],
    ) -> Tuple[Optional[int], str]:
        site_raw, _ = SecretPolicyResolver.resolve_policy_group_item(
            secret.get('siteId'), policy, 'generalItems', 'siteId'
        )
        site_id = parse_positive_int(site_raw)
        if site_id is None:
            return None, ''
        try:
            sites = self._client.list_sites() or {}
        except Exception as exc:  # pylint: disable=broad-except
            self._findings.add(
                FindingCategory.SECRET_SERVER_READ.value,
                'sites',
                f'Could not be read: {exc}',
            )
            return site_id, ''
        site = sites.get(site_id)
        if not isinstance(site, dict):
            return site_id, ''
        site_name = str(site.get('siteName') or site.get('name') or '')
        return site_id, site_name

    @staticmethod
    def _resolve_admin_secret_id(
        rpc: Dict[str, Any],
        policy: Dict[str, Any],
        template: Optional[Dict[str, Any]],
    ) -> Optional[int]:
        secret_admin = parse_positive_int(rpc.get('privilegedAccountSecretId'))
        template_admin = (
            parse_positive_int(template.get('defaultPrivilegedSecretId'))
            if isinstance(template, dict)
            else None
        )
        effective_admin, _ = SecretPolicyResolver.resolve_policy_group_item(
            secret_admin,
            policy,
            'rpcItems',
            'privilegedSecretId',
            template_value=template_admin,
        )
        return parse_positive_int(effective_admin)

    def _resolve_complexity(
        self,
        template: Optional[Dict[str, Any]],
        changer_name: str,
    ) -> Optional[PasswordComplexity]:
        requirement_id = _extract_password_requirement_id(template)
        if requirement_id is None:
            return None
        requirement = self._client.get_password_requirement(requirement_id)
        if requirement is None:
            self._findings.add(
                FindingCategory.PASSWORD_COMPLEXITY.value,
                changer_name or str(requirement_id),
                'Password requirement could not be read',
            )
            return None
        return self.build_password_complexity_from_requirement(
            requirement, self._findings
        )

    @staticmethod
    def _build_daily_cron(
        schedule: Dict[str, Any],
        minute: int,
        hour: int,
    ) -> Optional[str]:
        raw_days = schedule.get('days')
        days = 1 if raw_days in (None, '') else parse_positive_int(raw_days)
        if days is None:
            return None
        dom_field = '*' if days == 1 else f'1/{days}'
        return f'0 {minute} {hour} {dom_field} * ?'

    @classmethod
    def _build_weekly_cron(
        cls,
        schedule: Dict[str, Any],
        minute: int,
        hour: int,
        day_shift: int,
    ) -> Optional[str]:
        weekdays = cls._extract_weekdays(schedule)
        if not weekdays:
            return None
        shifted = sorted(
            {_shift_weekday(day, day_shift) for day in weekdays},
            key=QUARTZ_WEEKDAYS.index,
        )
        return f'0 {minute} {hour} ? * {",".join(shifted)}'

    @classmethod
    def _build_monthly_cron(
        cls,
        schedule: Dict[str, Any],
        minute: int,
        hour: int,
        day_shift: int,
    ) -> Optional[str]:
        raw_kind = (
            schedule.get('monthScheduleType')
            or schedule.get('monthlyScheduleType')
            or ''
        )
        kind = (
            str(raw_kind)
            .strip()
            .casefold()
            .replace('_', '')
            .replace('-', '')
            .replace(' ', '')
        )
        if kind in _MONTHLY_NTH_WEEKDAY_KINDS:
            return cls._build_monthly_by_weekday_cron(
                schedule, minute, hour, day_shift
            )
        if kind in ('', 'day') and _has_weekday_occurrence(schedule):
            return cls._build_monthly_by_weekday_cron(
                schedule, minute, hour, day_shift
            )
        if not kind or kind in _MONTHLY_DAY_OF_MONTH_KINDS:
            return cls._build_monthly_by_date_cron(
                schedule, minute, hour, day_shift
            )
        return None

    @staticmethod
    def _build_monthly_by_date_cron(
        schedule: Dict[str, Any],
        minute: int,
        hour: int,
        day_shift: int,
    ) -> Optional[str]:
        months = _month_interval(
            schedule, ('monthlyDayRecurrence', 'monthlyDayOrderRecurrence')
        )
        day_of_month = _first_positive(
            schedule,
            (
                'changeEveryMonthsDayNumber',
                'monthlyDayOfMonth',
                'numberMonthlyDay',
                'dayOfMonth',
                'day',
            ),
            default=1,
        )
        if months is None or day_of_month is None or day_of_month > 31:
            return None
        shifted_day = day_of_month + day_shift
        if shifted_day < 1:
            dom_field = 'L'
        elif shifted_day > 31:
            dom_field = '1'
        else:
            dom_field = str(shifted_day)
        month_field = '*' if months == 1 else f'1/{months}'
        return f'0 {minute} {hour} {dom_field} {month_field} ?'

    @staticmethod
    def _build_monthly_by_weekday_cron(
        schedule: Dict[str, Any],
        minute: int,
        hour: int,
        day_shift: int,
    ) -> Optional[str]:
        months = _month_interval(
            schedule, ('monthlyDayOrderRecurrence', 'monthlyDayRecurrence')
        )
        if months is None:
            return None
        raw_dow = _first_present(schedule, _MONTHLY_DOW_KEYS)
        raw_nth = _first_present(schedule, _MONTHLY_NTH_KEYS)
        dow = QUARTZ_DAY_ALIASES.get(str(raw_dow or '').strip().casefold())
        nth = WEEK_INSTANCE_ALIASES.get(str(raw_nth or '').strip().casefold())
        if not dow or not nth:
            return None
        shifted_dow = _shift_weekday(dow, day_shift)
        occurrence = f'{shifted_dow}L' if nth == 'L' else f'{shifted_dow}#{nth}'
        month_field = '*' if months == 1 else f'1/{months}'
        return f'0 {minute} {hour} ? {month_field} {occurrence}'
        
    @staticmethod
    def _extract_weekdays(schedule: Dict[str, Any]) -> List[str]:
        lowered = {str(key).casefold(): value for key, value in schedule.items()}
        listed = schedule.get('weeklyDays') or schedule.get('daysOfWeek') or []
        listed_prefixes = (
            {str(day).strip().casefold()[:3] for day in listed}
            if isinstance(listed, list)
            else set()
        )
        selected: List[str] = []
        for full_lower, short in _WEEKDAY_FIELD_PAIRS:
            raw_flag = lowered.get(full_lower)
            is_flagged = (
                raw_flag.strip().casefold() == 'true'
                if isinstance(raw_flag, str)
                else bool(raw_flag)
            )
            if is_flagged or full_lower[:3] in listed_prefixes:
                selected.append(short)
        return selected


def _coerce_schedule_dict(raw_schedule: Any) -> Any:
    """Unwrap a schedule, parsing a JSON string when Secret Server left one."""
    if isinstance(raw_schedule, str):
        text = raw_schedule.strip()
        if not text.startswith('{'):
            return None
        try:
            raw_schedule = json.loads(text)
        except ValueError:
            return None
    return unwrap_view_model(raw_schedule)

def _has_configured_schedule(raw_schedule: Any) -> bool:
    """Return True when *raw_schedule* has a non-empty, non-'None' schedule type."""
    schedule = _coerce_schedule_dict(raw_schedule)
    if not isinstance(schedule, dict) or not schedule:
        return False
    schedule_type = str(
        schedule.get('scheduleType') or schedule.get('changeType') or ''
    ).strip().casefold()
    return bool(schedule_type) and schedule_type != 'none'


def _weekly_repeat_interval(raw_schedule: Any) -> Optional[int]:
    """Return Secret Server ``weeks`` when the schedule repeats every N weeks."""
    schedule = _coerce_schedule_dict(raw_schedule)
    if not isinstance(schedule, dict):
        return None
    schedule_type = (
        str(schedule.get('scheduleType') or schedule.get('changeType') or '')
        .strip()
        .casefold()
    )
    if schedule_type != 'weekly':
        return None
    return _first_positive(schedule, ('weeks',), default=1)


def _first_present(mapping: Dict[str, Any], keys: Iterable[str]) -> Any:
    for key in keys:
        value = mapping.get(key)
        if value not in (None, ''):
            return value
    return None

def _has_weekday_occurrence(schedule: Dict[str, Any]) -> bool:
    raw_dow = _first_present(schedule, _MONTHLY_DOW_KEYS)
    raw_nth = _first_present(schedule, _MONTHLY_NTH_KEYS)
    return (
        QUARTZ_DAY_ALIASES.get(str(raw_dow or '').strip().casefold()) is not None
        and WEEK_INSTANCE_ALIASES.get(str(raw_nth or '').strip().casefold()) is not None
    )


def _month_interval(
    schedule: Dict[str, Any],
    recurrence_keys: Tuple[str, ...] = (
        'monthlyDayRecurrence',
        'monthlyDayOrderRecurrence',
    ),
) -> Optional[int]:
    """Months between runs.

    ``changeEveryMonths`` of 0 is invalid. Policy schedules omit that field
    and store 0 in the monthly recurrence fields to mean every month.
    """
    raw_change = schedule.get('changeEveryMonths')
    if raw_change not in (None, ''):
        positive = parse_positive_int(raw_change)
        if positive is not None:
            return positive
    for key in recurrence_keys:
        if key not in schedule:
            continue
        value = schedule.get(key)
        if value in (None, ''):
            continue
        number = parse_positive_int(value)
        if number is not None:
            return number
    if 'changeEveryMonths' in schedule and raw_change not in (None, ''):
        return None
    return 1

def _first_positive(
    mapping: Dict[str, Any],
    keys: Iterable[str],
    default: int,
) -> Optional[int]:
    """First positive integer among *keys*.

    Blank values are skipped. ``0`` is skipped when a later key is positive,
    so an unused Secret Server placeholder does not hide ``numberMonthlyDay``.
    When every present value is non-positive, the field is rejected.
    """
    saw_present = False
    for key in keys:
        if key not in mapping:
            continue
        value = mapping.get(key)
        if value in (None, ''):
            continue
        saw_present = True
        number = parse_positive_int(value)
        if number is not None:
            return number
    if saw_present:
        return None
    return default


def _shift_weekday(day: str, shift: int) -> str:
    return QUARTZ_WEEKDAYS[(QUARTZ_WEEKDAYS.index(day) + shift) % 7]


def _extract_character_label(character_set: Any) -> str:
    if isinstance(character_set, dict):
        return str(
            character_set.get('name')
            or character_set.get('characterSetName')
            or ''
        )
    if isinstance(character_set, str):
        return character_set
    return ''


def _resolve_character_bucket(character_set: Any) -> Optional[str]:
    label = _extract_character_label(character_set).casefold()
    if not label:
        return None
    for needle, bucket in _CHARACTER_SET_BUCKETS:
        if needle in label:
            return bucket
    return None


def _extract_password_requirement_id(
    template: Optional[Dict[str, Any]],
) -> Optional[int]:
    if not isinstance(template, dict):
        return None
    fields = template.get('fields')
    if not isinstance(fields, list):
        fields = template.get('items')
    for field_item in fields if isinstance(fields, list) else []:
        if not isinstance(field_item, dict):
            continue
        slug = str(
            field_item.get('slugName') or field_item.get('slug') or ''
        ).casefold()
        if slug != 'password' and not field_item.get('isPassword'):
            continue
        requirement_id = parse_positive_int(
            field_item.get('passwordRequirement')
            or field_item.get('passwordRequirementId')
        )
        if requirement_id is not None:
            return requirement_id
    return None
