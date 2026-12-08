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
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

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
_CALENDAR_SCHEDULE_TYPES = frozenset(('weekly', 'monthly'))
_PASSWORD_TYPE_NAME_KEYS = (
    'friendlyName', 'displayName', 'passwordTypeName', 'name',
)
_GENERAL_OVERLAY_KEYS = (
    'autoChangeEnabled', 'passwordTypeId', 'passwordTypeName',
)


def _schedule_type_name(schedule: Dict[str, Any]) -> str:
    return (
        str(schedule.get('scheduleType') or schedule.get('changeType') or '')
        .strip()
        .casefold()
    )


def _kept_calendar_shift(schedule_type: str, day_shift: int) -> int:
    """Weekly and monthly keep the local day; a UTC shift would fire a week early."""
    return 0 if schedule_type in _CALENDAR_SCHEDULE_TYPES else day_shift


def _daily_schedule_cron(mapper_cls, schedule, minute, hour, _day_shift):
    return mapper_cls._build_daily_cron(schedule, minute, hour)


def _weekly_schedule_cron(mapper_cls, schedule, minute, hour, day_shift):
    return mapper_cls._build_weekly_cron(schedule, minute, hour, day_shift)


def _monthly_schedule_cron(mapper_cls, schedule, minute, hour, day_shift):
    return mapper_cls._build_monthly_cron(schedule, minute, hour, day_shift)


_SCHEDULE_CRON_BUILDERS = {
    'days': _daily_schedule_cron,
    'daily': _daily_schedule_cron,
    'weekly': _weekly_schedule_cron,
    'monthly': _monthly_schedule_cron,
}


def _cron_for_schedule_type(mapper_cls, schedule, minute, hour, day_shift, schedule_type):
    builder = _SCHEDULE_CRON_BUILDERS.get(schedule_type)
    if builder is None:
        return None
    return builder(
        mapper_cls, schedule, minute, hour,
        _kept_calendar_shift(schedule_type, day_shift),
    )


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
        minute, hour, day_shift = parse_iso_utc_clock(schedule.get('startingOn'))
        return _cron_for_schedule_type(
            cls, schedule, minute, hour, day_shift, _schedule_type_name(schedule),
        )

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
        for rule in _requirement_rules(requirement):
            _add_character_rule(counts, rule, findings)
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
        script = _dict_payload(self._client.get_secret_rpc(secret_id))
        getter = getattr(self._client, 'get_secret_detail_general', None)
        general = _dict_payload(getter(secret_id) if getter is not None else None)
        merged = dict(script)
        for key in _GENERAL_OVERLAY_KEYS:
            _overlay_general_value(merged, key, general.get(key))
        _overlay_privileged_account(merged, general)
        _apply_auto_change_schedule(
            merged,
            general.get('autoChangeSchedule'),
            script.get('autoChangeSchedule'),
        )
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
        changer_id = _changer_id_from_sources(rpc, template)
        detail = (
            self._client.get_password_type(changer_id)
            if changer_id is not None
            else None
        )
        candidates = _changer_name_candidates(rpc, template, detail)
        found = self._mapping_for_names(candidates, detail)
        if found is not None:
            name, mapping = found
            return changer_id, name, mapping
        if changer_id is not None:
            added = self._summary_name_candidates(changer_id, candidates)
            found = self._mapping_for_names(added, detail)
            if found is not None:
                name, mapping = found
                return changer_id, name, mapping
        return changer_id, _fallback_changer_name(candidates), None

    def _mapping_for_names(self, names: List[str], detail: Optional[Dict[str, Any]]):
        resolved = (self._resolved_changer_name(name, detail) for name in names)
        return next((item for item in resolved if item is not None), None)

    def _resolved_changer_name(self, name: str, detail: Optional[Dict[str, Any]]):
        mapping = self._crosswalk.resolve(name, detail)
        if mapping is None:
            return None
        return name, mapping

    def _summary_name_candidates(self, changer_id: int, candidates: List[str]) -> List[str]:
        summary = _password_type_summary(self._client, changer_id)
        if not isinstance(summary, dict):
            return []
        added: List[str] = []
        for key in _PASSWORD_TYPE_NAME_KEYS:
            _remember_candidate(candidates, added, str(summary.get(key) or '').strip())
        return added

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
            raw_secret_schedule, policy, 'rpcItems', 'autoChangeSchedule',
        )
        schedule_cron = self.convert_schedule_to_cron(schedule_value)
        self._note_schedule_findings(
            secret_id, changer_name, schedule_value, schedule_cron,
        )
        cron = schedule_cron or _expiration_interval_cron(self, settings)
        return _keeper_schedule_mapping(schedule_value, schedule_cron, cron)

    def _note_schedule_findings(
        self,
        secret_id: int,
        changer_name: str,
        schedule_value: Any,
        schedule_cron: Optional[str],
    ) -> None:
        coerced = _coerce_schedule_dict(schedule_value)
        subject = changer_name or str(secret_id)
        _note_shifted_calendar_day(self._findings, subject, coerced, schedule_cron)
        _note_unmapped_schedule(self._findings, subject, coerced, schedule_cron)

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
        builder = _monthly_cron_builder(schedule)
        if builder is None:
            return None
        return builder(schedule, minute, hour, day_shift)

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
        dom_field = _shifted_day_of_month(day_of_month, day_shift)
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
        day_of_week = QUARTZ_DAY_ALIASES.get(str(raw_dow or '').strip().casefold())
        week_instance = WEEK_INSTANCE_ALIASES.get(str(raw_nth or '').strip().casefold())
        if not day_of_week or not week_instance:
            return None
        shifted_dow = _shift_weekday(day_of_week, day_shift)
        occurrence = f'{shifted_dow}L' if week_instance == 'L' else f'{shifted_dow}#{week_instance}'
        month_field = '*' if months == 1 else f'1/{months}'
        return f'0 {minute} {hour} ? {month_field} {occurrence}'
        
    @staticmethod
    def _extract_weekdays(schedule: Dict[str, Any]) -> List[str]:
        lowered = {str(key).casefold(): value for key, value in schedule.items()}
        listed_prefixes = _listed_weekday_prefixes(schedule)
        return [
            short
            for full_lower, short in _WEEKDAY_FIELD_PAIRS
            if _weekday_selected(lowered, listed_prefixes, full_lower)
        ]


def _dict_payload(payload: Any) -> Dict[str, Any]:
    return payload if isinstance(payload, dict) else {}


def _overlay_general_value(merged: Dict[str, Any], key: str, value: Any) -> None:
    if value is None:
        return
    if key != 'autoChangeEnabled' and value in ('', 0):
        return
    merged[key] = value


def _overlay_privileged_account(merged: Dict[str, Any], general: Dict[str, Any]) -> None:
    if merged.get('privilegedAccountSecretId') is not None:
        return
    privileged = general.get('privilegedAccountSecretId')
    if privileged is None:
        return
    merged['privilegedAccountSecretId'] = privileged


def _apply_auto_change_schedule(
    merged: Dict[str, Any],
    general_schedule: Any,
    script_schedule: Any,
) -> None:
    if _has_configured_schedule(general_schedule):
        merged['autoChangeSchedule'] = general_schedule
        return
    if _has_configured_schedule(script_schedule):
        merged['autoChangeSchedule'] = script_schedule
        return
    merged.pop('autoChangeSchedule', None)


def _append_candidate(candidates: List[str], value: Any) -> None:
    text = str(value or '').strip()
    if text and text not in candidates:
        candidates.append(text)


def _changer_id_from_sources(
    rpc: Dict[str, Any],
    template: Optional[Dict[str, Any]],
) -> Optional[int]:
    changer_id = parse_positive_int(rpc.get('passwordTypeId'))
    if changer_id is not None or not isinstance(template, dict):
        return changer_id
    return parse_positive_int(template.get('passwordTypeId'))


def _changer_name_candidates(
    rpc: Dict[str, Any],
    template: Optional[Dict[str, Any]],
    detail: Optional[Dict[str, Any]],
) -> List[str]:
    candidates: List[str] = []
    _append_candidate(candidates, rpc.get('passwordTypeName'))
    if isinstance(template, dict):
        _append_candidate(candidates, template.get('passwordTypeName'))
    if isinstance(detail, dict):
        for key in _PASSWORD_TYPE_NAME_KEYS:
            _append_candidate(candidates, detail.get(key))
    return candidates


def _remember_candidate(candidates: List[str], added: List[str], text: str) -> None:
    if not text or text in candidates:
        return
    candidates.append(text)
    added.append(text)


def _password_type_summary(client: SecretServerClient, changer_id: int) -> Any:
    try:
        return (client.list_password_types() or {}).get(changer_id)
    except Exception:  # pylint: disable=broad-except
        return None


def _fallback_changer_name(candidates: List[str]) -> str:
    preferred = next(
        (name for name in candidates if not name.startswith('Thycotic.')),
        None,
    )
    if preferred is not None:
        return preferred
    return candidates[0] if candidates else ''


def _expiration_interval_cron(mapper: 'RotationMapper', settings: Optional[Dict[str, Any]]) -> Optional[str]:
    if not isinstance(settings, dict):
        return None
    return mapper.days_to_cron(settings.get('expirationDayInterval'))


def _note_shifted_calendar_day(
    findings: FindingCollector,
    subject: str,
    coerced: Any,
    schedule_cron: Optional[str],
) -> None:
    if not isinstance(coerced, dict) or not schedule_cron:
        return
    _, _, day_shift = parse_iso_utc_clock(coerced.get('startingOn'))
    if not day_shift or _schedule_type_name(coerced) not in _CALENDAR_SCHEDULE_TYPES:
        return
    findings.add(
        FindingCategory.ROTATION_SCHEDULE.value,
        subject,
        'UTC conversion would move this schedule onto another '
        'calendar day; the original weekday or day-of-month was kept',
    )


def _note_unmapped_schedule(
    findings: FindingCollector,
    subject: str,
    coerced: Any,
    schedule_cron: Optional[str],
) -> None:
    if not isinstance(coerced, dict) or schedule_cron:
        return
    if not (coerced.get('scheduleType') or coerced.get('changeType')):
        return
    findings.add(
        FindingCategory.ROTATION_SCHEDULE.value,
        subject,
        'Schedule type has no Keeper equivalent; using the expiration '
        'interval or on-demand',
    )


def _keeper_schedule_mapping(
    schedule_value: Any,
    schedule_cron: Optional[str],
    cron: Optional[str],
) -> Dict[str, Any]:
    if not cron:
        return {'type': ScheduleType.ON_DEMAND.value}
    mapped: Dict[str, Any] = {'type': ScheduleType.CRON.value, 'cron': cron}
    if not schedule_cron:
        return mapped
    week_interval = _weekly_repeat_interval(schedule_value)
    if week_interval is not None and week_interval > 1:
        mapped['intervalCount'] = week_interval
    return mapped


def _monthly_kind(schedule: Dict[str, Any]) -> str:
    raw_kind = (
        schedule.get('monthScheduleType')
        or schedule.get('monthlyScheduleType')
        or ''
    )
    return (
        str(raw_kind).strip().casefold()
        .replace('_', '').replace('-', '').replace(' ', '')
    )


def _monthly_cron_builder(schedule: Dict[str, Any]):
    kind = _monthly_kind(schedule)
    if kind in _MONTHLY_NTH_WEEKDAY_KINDS:
        return RotationMapper._build_monthly_by_weekday_cron
    blank_or_day = kind in ('', 'day')
    if blank_or_day and _has_weekday_occurrence(schedule):
        return RotationMapper._build_monthly_by_weekday_cron
    if not kind or kind in _MONTHLY_DAY_OF_MONTH_KINDS:
        return RotationMapper._build_monthly_by_date_cron
    return None


def _shifted_day_of_month(day_of_month: int, day_shift: int) -> str:
    shifted_day = day_of_month + day_shift
    if shifted_day < 1:
        return 'L'
    if shifted_day > 31:
        return '1'
    return str(shifted_day)


def _listed_weekday_prefixes(schedule: Dict[str, Any]) -> Set[str]:
    listed = schedule.get('weeklyDays') or schedule.get('daysOfWeek') or []
    if not isinstance(listed, list):
        return set()
    return {str(day).strip().casefold()[:3] for day in listed}


def _weekday_flag_selected(raw_flag: Any) -> bool:
    if isinstance(raw_flag, str):
        return raw_flag.strip().casefold() == 'true'
    return bool(raw_flag)


def _weekday_selected(
    lowered: Dict[str, Any],
    listed_prefixes: Set[str],
    full_lower: str,
) -> bool:
    flagged = _weekday_flag_selected(lowered.get(full_lower))
    return flagged or full_lower[:3] in listed_prefixes


def _requirement_rules(requirement: Dict[str, Any]) -> List[Any]:
    rules = requirement.get('passwordRequirementRules')
    if isinstance(rules, list):
        return rules
    alternate = requirement.get('rules')
    return alternate if isinstance(alternate, list) else []


def _minimum_character_count(rule: Any) -> int:
    if not isinstance(rule, dict):
        return 0
    rule_type = str(rule.get('passwordRequirementType') or '').casefold()
    if rule_type != 'minimumof':
        return 0
    return parse_positive_int(rule.get('minCharactersRequired')) or 0


def _note_unknown_character_set(findings: Optional[FindingCollector], rule: Dict[str, Any]) -> None:
    if findings is None:
        return
    label = _extract_character_label(rule.get('characterSet')) or 'unknown'
    findings.add(
        FindingCategory.PASSWORD_COMPLEXITY.value,
        label,
        'Character set has no Keeper equivalent and was ignored',
    )


def _add_character_rule(
    counts: Dict[str, int],
    rule: Any,
    findings: Optional[FindingCollector],
) -> None:
    required_count = _minimum_character_count(rule)
    if required_count <= 0 or not isinstance(rule, dict):
        return
    bucket = _resolve_character_bucket(rule.get('characterSet'))
    if bucket is None:
        _note_unknown_character_set(findings, rule)
        return
    counts[bucket] += required_count


def _template_field_list(template: Dict[str, Any]) -> List[Any]:
    fields = template.get('fields')
    if isinstance(fields, list):
        return fields
    alternate = template.get('items')
    return alternate if isinstance(alternate, list) else []


def _is_password_field(field_item: Dict[str, Any]) -> bool:
    slug = str(field_item.get('slugName') or field_item.get('slug') or '').casefold()
    return slug == 'password' or bool(field_item.get('isPassword'))


def _requirement_id_from_field(field_item: Any) -> Optional[int]:
    if not isinstance(field_item, dict) or not _is_password_field(field_item):
        return None
    return parse_positive_int(
        field_item.get('passwordRequirement')
        or field_item.get('passwordRequirementId')
    )


def _explicit_month_interval(raw_change: Any) -> Optional[int]:
    if raw_change in (None, ''):
        return None
    return parse_positive_int(raw_change)


def _recurrence_value(schedule: Dict[str, Any], key: str) -> Optional[int]:
    if key not in schedule:
        return None
    value = schedule.get(key)
    if value in (None, ''):
        return None
    return parse_positive_int(value)


def _recurrence_month_interval(
    schedule: Dict[str, Any],
    recurrence_keys: Tuple[str, ...],
) -> Optional[int]:
    found = (_recurrence_value(schedule, key) for key in recurrence_keys)
    return next((number for number in found if number is not None), None)


def _present_positive(mapping: Dict[str, Any], key: str) -> Tuple[bool, Optional[int]]:
    if key not in mapping:
        return False, None
    value = mapping.get(key)
    if value in (None, ''):
        return False, None
    return True, parse_positive_int(value)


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
    present = (mapping.get(key) for key in keys)
    return next((value for value in present if value not in (None, '')), None)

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
    explicit = _explicit_month_interval(raw_change)
    if explicit is not None:
        return explicit
    recurrence = _recurrence_month_interval(schedule, recurrence_keys)
    if recurrence is not None:
        return recurrence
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
    present = [_present_positive(mapping, key) for key in keys]
    positives = [number for seen, number in present if seen and number is not None]
    if positives:
        return positives[0]
    saw_present = any(seen for seen, _number in present)
    return None if saw_present else default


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
    return next(
        (bucket for needle, bucket in _CHARACTER_SET_BUCKETS if needle in label),
        None,
    )


def _extract_password_requirement_id(
    template: Optional[Dict[str, Any]],
) -> Optional[int]:
    if not isinstance(template, dict):
        return None
    found = (
        _requirement_id_from_field(field_item)
        for field_item in _template_field_list(template)
    )
    return next((requirement_id for requirement_id in found if requirement_id is not None), None)
