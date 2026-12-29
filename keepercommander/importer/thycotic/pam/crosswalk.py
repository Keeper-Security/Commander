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
"""Delinea password changer crosswalk lookup, CSV codec, and tenant auditor."""

from __future__ import annotations

import csv
import unicodedata
from dataclasses import replace
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .builtin_changers import DEFAULT_CROSSWALK
from .client import SecretServerClient
from .constants import (
    CROSSWALK_CSV_COLUMNS,
    CROSSWALK_MAPPING_FIELDS,
    CROSSWALK_RECORD_TYPES,
    CSV_FORMULA_PREFIXES,
    DELINEA_UNSET_PORT_SENTINEL,
    DOMAIN_SLUGS,
    HOST_SLUGS,
    LOGIN_SLUGS,
    PASSWORD_SLUGS,
    PORT_SLUGS,
    PRIVATE_KEY_SLUGS,
    RecordType,
    VALID_DATABASE_TYPES,
    VALID_DIRECTORY_TYPES,
    VALID_OPERATING_SYSTEMS,
    VALID_PROTOCOLS,
    VALID_ROTATION_MODES,
)
from .models import ChangerMapping, CrosswalkCheck, CrosswalkRow
from .parsers import parse_int, parse_port, parse_positive_int

_REQUIRED_CSV_COLUMNS = ('changer_name', 'record_type')


def _canonical_choice(value: str, allowed: frozenset) -> str:
    """Match *value* to *allowed* without requiring the CSV to match case."""
    if not value:
        return value
    folded = value.casefold()
    for item in allowed:
        if item.casefold() == folded:
            return item
    return value


def _validate_choice(
    value: str,
    allowed: frozenset[str],
    field_name: str,
    line_num: int,
) -> None:
    """Validate that a non-empty CSV cell belongs to ``allowed``."""
    if value and value not in allowed:
        choices = ', '.join(sorted(allowed))
        raise ValueError(
            f'Crosswalk line {line_num}: {field_name} "{value}" '
            f'must be one of {choices}'
        )


def _validate_port(value: str, field_name: str, line_num: int) -> None:
    """Validate that a non-empty CSV port cell is an integer in 1..65535."""
    if value and parse_port(value) is None:
        raise ValueError(
            f'Crosswalk line {line_num}: {field_name} "{value}" '
            'must be a valid TCP/UDP port (1-65535)'
        )


def _skip_ignorable(text: str, start: int = 0) -> int:
    """Return the index of the first non-whitespace, non-control char at or after ``start``.

    Control characters are Unicode category ``Cc`` (C0, DEL and C1).
    """
    if start < 0:
        raise ValueError(f'start must be non-negative, got {start}')
    i = start
    while i < len(text):
        ch = text[i]
        if not (ch.isspace() or unicodedata.category(ch) == 'Cc'):
            break
        i += 1
    return i


def _escape_csv_formula(value: Any) -> str:
    """Prefix cells that a spreadsheet would evaluate as a formula.

    Leading whitespace and control characters are skipped before checking
    CSV_FORMULA_PREFIXES, so values like "\\n=..." are also guarded.
    _unescape_csv_formula reverses this on import.
    """
    text = '' if value is None else str(value)
    if (
        text[:1] in CSV_FORMULA_PREFIXES
        or text[_skip_ignorable(text):][:1] in CSV_FORMULA_PREFIXES
    ):
        return "'" + text
    return text


def _unescape_csv_formula(value: Optional[str]) -> str:
    """Reverse ``_escape_csv_formula`` prefixing on CSV import."""
    text = value or ''
    if text.startswith("'"):
        rest = text[1:]
        if (
            rest[:1] in CSV_FORMULA_PREFIXES
            or rest[_skip_ignorable(rest):][:1] in CSV_FORMULA_PREFIXES
        ):
            return rest
    return text.strip()


def _extract_custom_port(password_type: Optional[Dict[str, Any]]) -> str:
    """Return validated custom port from a Delinea password type, or ''."""
    if not isinstance(password_type, dict):
        return ''
    port = parse_port(password_type.get('customPort'))
    return str(port) if port is not None else ''


def _extract_changer_name(password_type: Dict[str, Any]) -> str:
    for key in ('friendlyName', 'displayName', 'passwordTypeName', 'name'):
        raw = password_type.get(key)
        if raw and not str(raw).strip().startswith('Thycotic.'):
            return str(raw).strip()
    raw = password_type.get('name') or password_type.get('passwordTypeName')
    return str(raw or '').strip()


def _extract_template_password_type_ids(template: Dict[str, Any]) -> List[int]:
    """Return unique password changer IDs attached to a secret template."""
    candidates: List[Any] = [template.get('passwordTypeId')]
    for key in (
        'passwordTypeIds',
        'secretTemplatePasswordTypes',
        'passwordTypes',
    ):
        entries = template.get(key)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if isinstance(entry, dict):
                candidates.append(entry.get('passwordTypeId', entry.get('id')))
            else:
                candidates.append(entry)

    unique_ids: List[int] = []
    seen: set[int] = set()
    for candidate in candidates:
        type_id = parse_positive_int(candidate)
        if type_id is not None and type_id not in seen:
            seen.add(type_id)
            unique_ids.append(type_id)
    return unique_ids


def _has_nonempty_slug(
    secret: Dict[str, Any],
    slugs: frozenset[str],
) -> bool:
    for item in secret.get('items') or []:
        if not isinstance(item, dict):
            continue
        if (
            item.get('slug') in slugs
            and str(item.get('itemValue') or '').strip()
        ):
            return True
    return False


def _resolve_secret_port(
    secret: Dict[str, Any],
    mapping: Optional[ChangerMapping],
) -> str:
    for item in secret.get('items') or []:
        if not isinstance(item, dict) or item.get('slug') not in PORT_SLUGS:
            continue
        value = str(item.get('itemValue') or '').strip()
        if value:
            return value
    if mapping and mapping.port:
        return str(mapping.port)
    return ''


class CrosswalkCsvCodec:
    """Reads and writes admin-editable crosswalk CSV files."""

    @classmethod
    def load_overrides(cls, path: str) -> Dict[str, ChangerMapping]:
        """Parse and validate CSV rows into changer-name overrides.

        Args:
            path: Filesystem path to the crosswalk CSV file.

        Returns:
            Dictionary mapping casefolded changer names to ``ChangerMapping``.

        Raises:
            FileNotFoundError: If the CSV file does not exist.
            OSError: If the CSV file cannot be opened or read.
            ValueError: If required columns are missing or any cell is invalid.
        """
        overrides: Dict[str, ChangerMapping] = {}
        with open(path, newline='', encoding='utf-8-sig') as file_handle:
            reader = csv.DictReader(file_handle)
            cls._validate_headers(reader.fieldnames)
            for csv_row in reader:
                parsed = cls._parse_row(csv_row, reader.line_num)
                if parsed is not None:
                    overrides[parsed.changer_name.casefold()] = parsed
        return overrides

    @staticmethod
    def write_csv(rows: Sequence[CrosswalkRow], path: str) -> None:
        """Write discovered crosswalk rows to a CSV file.

        Args:
            rows: Discovered password changer rows.
            path: Destination CSV path.
        """
        with open(path, 'w', newline='', encoding='utf-8') as file_handle:
            writer = csv.DictWriter(
                file_handle,
                fieldnames=CROSSWALK_CSV_COLUMNS,
                lineterminator='\n',
            )
            writer.writeheader()
            for row in rows:
                mapping = row.mapping
                writer.writerow({
                    'changer_id': row.changer_id,
                    'changer_name': _escape_csv_formula(row.changer_name),
                    'templates': _escape_csv_formula('; '.join(row.templates)),
                    'secret_count': row.secret_count,
                    'record_type': _escape_csv_formula(
                        mapping.record_type if mapping else ''
                    ),
                    'rotation': _escape_csv_formula(
                        mapping.rotation if mapping and mapping.rotation else ''
                    ),
                    'protocol': _escape_csv_formula(
                        mapping.protocol if mapping and mapping.protocol else ''
                    ),
                    'port': _escape_csv_formula(
                        mapping.port if mapping else ''
                    ),
                    'connection_port': _escape_csv_formula(
                        mapping.connection_port if mapping else ''
                    ),
                    'database_type': _escape_csv_formula(
                        mapping.database_type if mapping else ''
                    ),
                    'directory_type': _escape_csv_formula(
                        mapping.directory_type if mapping else ''
                    ),
                    'operating_system': _escape_csv_formula(
                        mapping.operating_system if mapping else ''
                    ),
                })

    @staticmethod
    def _validate_headers(fieldnames: Optional[Sequence[str]]) -> None:
        present = set(fieldnames or ())
        missing = [col for col in _REQUIRED_CSV_COLUMNS if col not in present]
        if missing:
            raise ValueError(
                f'Crosswalk file is missing columns: {", ".join(missing)}'
            )

    @staticmethod
    def _parse_row(
        csv_row: Dict[str, Optional[str]],
        line_num: int,
    ) -> Optional[ChangerMapping]:
        record_type = _canonical_choice(
            _unescape_csv_formula(csv_row.get('record_type')), CROSSWALK_RECORD_TYPES
        )
        changer_name = _unescape_csv_formula(csv_row.get('changer_name'))
        if not record_type or not changer_name:
            return None

        _validate_choice(
            record_type, CROSSWALK_RECORD_TYPES, 'record_type', line_num
        )
        raw_fields = {
            key: _unescape_csv_formula(csv_row.get(key))
            for key in CROSSWALK_MAPPING_FIELDS
        }
        raw_fields['rotation'] = _canonical_choice(
            raw_fields['rotation'], VALID_ROTATION_MODES
        )
        raw_fields['protocol'] = _canonical_choice(
            raw_fields['protocol'], VALID_PROTOCOLS
        )
        raw_fields['database_type'] = _canonical_choice(
            raw_fields['database_type'], VALID_DATABASE_TYPES
        )
        raw_fields['directory_type'] = _canonical_choice(
            raw_fields['directory_type'], VALID_DIRECTORY_TYPES
        )
        _validate_choice(
            raw_fields['rotation'], VALID_ROTATION_MODES, 'rotation', line_num
        )
        _validate_choice(
            raw_fields['protocol'], VALID_PROTOCOLS, 'protocol', line_num
        )
        if raw_fields['port'] not in ('', DELINEA_UNSET_PORT_SENTINEL):
            _validate_port(raw_fields['port'], 'port', line_num)
        _validate_port(
            raw_fields['connection_port'], 'connection_port', line_num
        )
        _validate_choice(
            raw_fields['database_type'],
            VALID_DATABASE_TYPES,
            'database_type',
            line_num,
        )
        _validate_choice(
            raw_fields['directory_type'],
            VALID_DIRECTORY_TYPES,
            'directory_type',
            line_num,
        )
        _validate_choice(
            raw_fields['operating_system'].casefold(),
            VALID_OPERATING_SYSTEMS,
            'operating_system',
            line_num,
        )

        base = DEFAULT_CROSSWALK.get(changer_name.casefold())
        port = (
            (base.port if base else '')
            if raw_fields['port'] == DELINEA_UNSET_PORT_SENTINEL
            else raw_fields['port']
        )
        return ChangerMapping(
            changer_name=changer_name,
            record_type=record_type,
            rotation=raw_fields['rotation'] or None,
            protocol=raw_fields['protocol'] or None,
            port=port,
            connection_port=(
                raw_fields['connection_port']
                or (base.connection_port if base else '')
            ),
            database_type=raw_fields['database_type'],
            directory_type=raw_fields['directory_type'],
            operating_system=raw_fields['operating_system'].casefold(),
        )

class Crosswalk:
    """In-memory lookup of Delinea password changers to Keeper PAM types."""

    def __init__(
        self,
        overrides: Optional[Dict[str, ChangerMapping]] = None,
    ) -> None:
        self._csv_overrides = set((overrides or {}))
        self._mappings: Dict[str, ChangerMapping] = {
            **DEFAULT_CROSSWALK,
            **(overrides or {}),
        }

    @classmethod
    def load(cls, path: str) -> 'Crosswalk':
        """Load a crosswalk CSV overlaid onto ``DEFAULT_CROSSWALK``."""
        return cls(CrosswalkCsvCodec.load_overrides(path))

    @staticmethod
    def write_crosswalk_csv(rows: Sequence[CrosswalkRow], path: str) -> None:
        """Write discovered crosswalk rows to ``path``."""
        CrosswalkCsvCodec.write_csv(rows, path)

    def resolve(
        self,
        changer_name: str,
        password_type: Optional[Dict[str, Any]] = None,
    ) -> Optional[ChangerMapping]:
        """Resolve a changer name, applying any valid tenant ``customPort``.

        Args:
            changer_name: Delinea password changer name.
            password_type: Optional ``PasswordTypeModel`` dict.

        Returns:
            Matching ``ChangerMapping``, or None when unmapped.
        """
        mapping = self._mappings.get((changer_name or '').casefold())
        if mapping is None:
            return None
        custom_port = _extract_custom_port(password_type)
        # A port written in the crosswalk CSV wins. customPort still fills
        # the built-in mapping when the admin has not overridden that changer.
        if custom_port and (changer_name or '').casefold() not in self._csv_overrides:
            return replace(mapping, port=custom_port)
        return mapping


class CrosswalkAuditor:
    """Discovers tenant password changers and validates mappings on samples."""

    def __init__(self, client: SecretServerClient, crosswalk: Crosswalk) -> None:
        self._client = client
        self._crosswalk = crosswalk

    def discover_changers(self) -> List[CrosswalkRow]:
        """List every password changer on the tenant with usage statistics."""
        usage = self._collect_template_usage()
        rows: List[CrosswalkRow] = []
        for type_id, summary in (self._client.list_password_types() or {}).items():
            if not isinstance(summary, dict):
                continue
            detail = self._client.get_password_type(type_id)
            source = detail if isinstance(detail, dict) else summary
            summary_name = _extract_changer_name(summary)
            detail_name = _extract_changer_name(source)
            changer_name = summary_name or detail_name
            changer_mapping = self._crosswalk.resolve(changer_name, source)
            if changer_mapping is None and detail_name and detail_name != changer_name:
                alt_mapping = self._crosswalk.resolve(detail_name, source)
                if alt_mapping is not None:
                    changer_name = detail_name
                    changer_mapping = alt_mapping
            templates, secret_count = usage.get(type_id, ([], 0))
            rows.append(CrosswalkRow(
                changer_id=int(type_id),
                changer_name=changer_name,
                templates=list(templates),
                secret_count=secret_count,
                mapping=changer_mapping,
            ))
        rows.sort(key=lambda row: (row.changer_name.casefold(), row.changer_id))
        return rows

    def validate_samples(
        self,
        rows: Sequence[CrosswalkRow],
        sample_size: int,
    ) -> List[CrosswalkCheck]:
        """Validate crosswalk mappings against up to ``sample_size`` secrets."""
        if sample_size <= 0:
            return []
        templates_by_name = self._index_templates_by_name()
        checks: List[CrosswalkCheck] = []
        for row in rows:
            samples = self._sample_secrets(row, templates_by_name, sample_size)
            for summary in samples:
                checks.append(self._check_sample(row, summary))
        return checks

    def _collect_template_usage(self) -> Dict[int, Tuple[List[str], int]]:
        usage: Dict[int, List[Any]] = {}
        for summary in self._client.list_secret_templates() or []:
            if not isinstance(summary, dict):
                continue
            template_id = parse_positive_int(summary.get('id'))
            detail = (
                self._client.get_secret_template(template_id)
                if template_id is not None
                else None
            )
            source = detail if isinstance(detail, dict) else summary
            raw_secret_count = (
                summary.get('secretCount')
                if summary.get('secretCount') is not None
                else source.get('secretCount')
            )
            secret_count = parse_int(raw_secret_count) or 0
            template_name = str(
                source.get('name') or summary.get('name') or ''
            ).strip()
            for type_id in _extract_template_password_type_ids(source):
                entry = usage.setdefault(type_id, [[], 0])
                if template_name and template_name not in entry[0]:
                    entry[0].append(template_name)
                entry[1] += secret_count
        return {key: (val[0], val[1]) for key, val in usage.items()}

    def _index_templates_by_name(self) -> Dict[str, List[Dict[str, Any]]]:
        indexed: Dict[str, List[Dict[str, Any]]] = {}
        for summary in self._client.list_secret_templates() or []:
            if isinstance(summary, dict):
                name = str(summary.get('name') or '')
                indexed.setdefault(name, []).append(summary)
        return indexed

    def _sample_secrets(
        self,
        row: CrosswalkRow,
        templates_by_name: Dict[str, List[Dict[str, Any]]],
        sample_size: int,
    ) -> List[Dict[str, Any]]:
        samples: List[Dict[str, Any]] = []
        for template_name in row.templates:
            for template in templates_by_name.get(template_name, []):
                template_id = parse_positive_int(template.get('id'))
                if template_id is None:
                    continue
                remaining = sample_size - len(samples)
                if remaining <= 0:
                    return samples
                batch = self._client.list_secrets_by_template(
                    template_id, remaining
                )
                samples.extend(batch or [])
                if len(samples) >= sample_size:
                    return samples[:sample_size]
        return samples[:sample_size]

    def _check_sample(
        self,
        row: CrosswalkRow,
        summary: Dict[str, Any],
    ) -> CrosswalkCheck:
        secret_id = parse_positive_int(summary.get('id')) or 0
        secret_name = str(
            summary.get('name') or summary.get('secretName') or secret_id
        )
        secret = (
            summary if isinstance(summary.get('items'), list) else None
        )
        if secret is None and secret_id > 0:
            secret = self._client.get_secret(secret_id)
        problems = (
            ['secret could not be read']
            if not isinstance(secret, dict)
            else self._find_mapping_problems(row.mapping, secret)
        )
        return CrosswalkCheck(
            changer_name=row.changer_name,
            secret_id=secret_id,
            secret_name=secret_name,
            problems=tuple(problems),
        )

    @staticmethod
    def _find_mapping_problems(
        mapping: Optional[ChangerMapping],
        secret: Dict[str, Any],
    ) -> List[str]:
        problems: List[str] = []
        if mapping is None:
            problems.append('changer is not mapped')
        elif mapping.record_type != RecordType.LOGIN.value:
            has_host = _has_nonempty_slug(secret, HOST_SLUGS) or (
                mapping.record_type == RecordType.PAM_DIRECTORY.value
                and _has_nonempty_slug(secret, DOMAIN_SLUGS)
            )
            if not has_host:
                problems.append('no host')
            if parse_port(_resolve_secret_port(secret, mapping)) is None:
                problems.append('port is not a valid port (1-65535)')
            if (
                mapping.record_type == RecordType.PAM_DATABASE.value
                and not mapping.database_type
            ):
                problems.append('database_type is missing')
            if (
                mapping.record_type == RecordType.PAM_DIRECTORY.value
                and not mapping.directory_type
            ):
                problems.append('directory_type is missing')

        if not _has_nonempty_slug(secret, LOGIN_SLUGS):
            problems.append('no username')
        if not (
            _has_nonempty_slug(secret, PASSWORD_SLUGS)
            or _has_nonempty_slug(secret, PRIVATE_KEY_SLUGS)
        ):
            problems.append('no password or private key')
        return problems

__all__ = [
    'Crosswalk',
    'CrosswalkAuditor',
    'CrosswalkCsvCodec',
    'DEFAULT_CROSSWALK',
]
