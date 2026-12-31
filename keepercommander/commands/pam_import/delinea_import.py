#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander — Delinea PAM import

from __future__ import annotations

import argparse
import copy
import json
import logging
import os
import re
import tempfile
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple
from collections.abc import Sized

from ..base import Command, user_choice
from ... import api, utils
from ...error import CommandError
from ...importer.cyberark.pam.constants import MAX_SAFE_NAME_LENGTH
from ...importer.cyberark.pam.import_builder import format_unmapped_section, validate_import_data
from ...importer.cyberark.pam.user_team_matcher import UserTeamMatcher
from ...importer.thycotic.pam import (
    AccessGrant,
    Crosswalk,
    CrosswalkAuditor,
    DelineaImportPlan,
    DelineaPamClient,
    FeatureMode,
    FindingCategory,
    FindingCollector,
    LauncherMapper,
    PermissionMapper,
    Principal,
    PrincipalKind,
    RotationMapper,
    RotationPolicy,
    ScheduleType,
    MappedSecret,
    SecretGrantTarget,
    SecretMapper,
    SecretPolicyResolver,
    SecretServerClient,
)
from ...importer.thycotic.pam.constants import PRIVATE_FILE_MODE, REDACTED_SECRET_VALUE
from ...importer.thycotic.nsf_acl import (
    REVOKED_ACCESS_SKIP_REASON,
    UNREADABLE_ACL_SKIP_REASON,
    parse_secret_inherit_permissions,
    secret_rows_are_untrusted,
)
from ...importer.thycotic.pam.parsers import normalize_folder_path, parse_positive_int
from ...importer.thycotic.pam.secret_mapper import (
    build_resources_folder_path,
    build_users_folder_path,
)
from ...importer.thycotic.thycotic import ThycoticImporter
from .cyberark_import import SecureTempFileStore
from .delinea_access import COMMAND, apply_secret_grants, choose_nsf, run_with_classic_fallback
from .edit import PAMProjectImportCommand

_temp_store = SecureTempFileStore()
DEFAULT_IMPORT_JSON = 'delinea_import.json'
DEFAULT_PROJECT_NAME = 'Delinea Migration'
DEFAULT_FOLDER_NAME = 'Folder'
_FOLDER_NAME_UNSAFE_RE = re.compile(r'[^\w\s\-]')
_FOLDER_NAME_SPACE_RE = re.compile(r'\s+')
RESTRICTED_FOLDER_SUFFIX = ' - Restricted'
DEFAULT_PAM_ENVIRONMENT = 'local'
_NSF_FOLDER_DEFAULTS = {
    'manage_users': False,
    'manage_records': False,
    'can_edit': False,
    'can_share': False,
}

_EXACT_CREDENTIAL_KEYS = frozenset((
    'password',
    'private_pem_key',
    'private_key',
    'passphrase',
    'secret',
    'api_key',
    'token',
    'access_token',
    'refresh_token',
    'checkout_comment',
))
_CREDENTIAL_SUFFIXES = ('_password', '_secret', '_token', '_api_key', '_private_key')
# Notes are excluded on purpose: free-text fields often hold secrets.
_NON_SENSITIVE_ITEM_SLUGS = frozenset((
    'machine', 'server', 'host', 'ip-address---host-name',  # HOST_SLUGS
    'domain',  # DOMAIN_SLUGS
    'username',  # LOGIN_SLUGS
    'port',  # PORT_SLUGS
    'url', 'website',  # URL_SLUGS
    'distinguished-name', 'distinguishedname',  # DISTINGUISHED_NAME_SLUGS
    'database', 'database-name', 'initial-catalog',  # DATABASE_SLUGS
    'public-key',
))


def _folder_matches(folder: dict, wanted: List[str]) -> bool:
    """Return True when *folder* matches one of the normalized *wanted* prefixes.

    When ``folderPath`` is present, matches only on the normalized path (exact
    or descendant) so identically named folders under different parents are not
    over-selected. Falls back to ``folderName`` only when ``folderPath`` is
    absent or empty. Malformed (non-dict) folder entries never match.
    """
    if not isinstance(folder, dict):
        return False
    raw_path = folder.get('folderPath')
    path = normalize_folder_path(raw_path)
    if path:
        return any(path == prefix or path.startswith(prefix + '\\') for prefix in wanted)
    name = normalize_folder_path(folder.get('folderName'))
    return bool(name) and any(name == prefix for prefix in wanted)


@dataclass
class DelineaImportOptions:
    """Parsed CLI options for ``pam project delinea-import``."""

    server: str
    project_name: str = DEFAULT_PROJECT_NAME
    gateway: str = ''
    use_nsf: bool = False
    folders: List[str] = field(default_factory=list)
    dry_run: bool = False
    output_file: str = ''
    include_credentials: bool = False
    yes: bool = False
    skip_permissions: bool = False
    crosswalk_file: str = ''
    crosswalk_out: str = ''
    crosswalk_check: int = 0
    user_map_file: str = ''
    add_users: bool = False
    add_teams: bool = False
    checkout_comment: str = ''

    @classmethod
    def from_kwargs(cls, kwargs: dict) -> 'DelineaImportOptions':
        """Validate and normalize command kwargs into ``DelineaImportOptions``."""
        raw_server = kwargs.get('server')
        server = raw_server.strip() if isinstance(raw_server, str) else ''
        if not server:
            raise CommandError(COMMAND, 'Secret Server host or URL is required')

        raw_check = kwargs.get('crosswalk_check')
        if raw_check in (None, ''):
            check = 0
        elif isinstance(raw_check, bool):
            raise CommandError(COMMAND, '--crosswalk-check must be a non-negative integer')
        else:
            try:
                check = int(raw_check)
            except (TypeError, ValueError) as exc:
                raise CommandError(
                    COMMAND, f'--crosswalk-check must be an integer: {raw_check!r}'
                ) from exc
        if check < 0:
            raise CommandError(COMMAND, '--crosswalk-check must be >= 0')

        raw_folders = kwargs.get('folders')
        if raw_folders is None:
            folders: List[str] = []
        elif isinstance(raw_folders, str):
            folders = [folder_name.strip() for folder_name in raw_folders.split(',') if folder_name.strip()]
        elif isinstance(raw_folders, (list, tuple, set)):
            folders = [str(folder_name).strip() for folder_name in raw_folders if str(folder_name).strip()]
        else:
            raise CommandError(
                COMMAND,
                f'--folders must be a comma-separated string or list, got {type(raw_folders).__name__}',
            )

        project_name = (kwargs.get('project_name') or '').strip() or DEFAULT_PROJECT_NAME
        return cls(
            server=server,
            project_name=project_name,
            gateway=(kwargs.get('gateway') or '').strip(),
            use_nsf=kwargs.get('use_nsf') is True,
            folders=folders,
            dry_run=kwargs.get('dry_run') is True,
            output_file=kwargs.get('output') or '',
            include_credentials=kwargs.get('include_credentials') is True,
            yes=kwargs.get('yes') is True,
            skip_permissions=kwargs.get('skip_permissions') is True,
            crosswalk_file=kwargs.get('crosswalk') or '',
            crosswalk_out=kwargs.get('crosswalk_out') or '',
            crosswalk_check=check,
            user_map_file=kwargs.get('user_map') or '',
            add_users=kwargs.get('add_users') is True,
            add_teams=kwargs.get('add_teams') is True,
            checkout_comment=(kwargs.get('checkout_comment') or '').strip(),
        )


class DelineaFolderNameMapper:
    """Delinea folder name sanitizer and deduplicator."""

    def __init__(self) -> None:
        self._seen: Dict[Tuple[str, str], int] = {}
        self._used: Set[str] = set()

    def allocate_folder_name(self, raw_name: str, *, suffix: str = '') -> str:
        """Return a unique, sanitized Keeper shared-folder name for one Delinea folder ID.

        When *suffix* is provided (for example ``' - Restricted'``), the base
        name is truncated before appending *suffix* and any collision counter so
        the suffix stays intact within ``MAX_SAFE_NAME_LENGTH``.
        """
        if len(suffix) >= MAX_SAFE_NAME_LENGTH:
            raise ValueError(
                f'suffix length {len(suffix)} must be less than {MAX_SAFE_NAME_LENGTH}'
            )
        sanitized = _FOLDER_NAME_UNSAFE_RE.sub('', raw_name or '')
        sanitized = _FOLDER_NAME_SPACE_RE.sub(' ', sanitized).strip() or DEFAULT_FOLDER_NAME
        base_limit = max(MAX_SAFE_NAME_LENGTH - len(suffix), 1)
        base = sanitized[:base_limit].rstrip() or DEFAULT_FOLDER_NAME[:base_limit]
        key = (base.casefold(), suffix.casefold())
        count = self._seen.get(key, 0) + 1
        while True:
            if count == 1:
                candidate = f'{base}{suffix}'
            else:
                counter_suffix = f' #{count}'
                prefix_limit = max(
                    MAX_SAFE_NAME_LENGTH - len(suffix) - len(counter_suffix), 1
                )
                prefix = sanitized[:prefix_limit].rstrip() or DEFAULT_FOLDER_NAME[:prefix_limit]
                candidate = f'{prefix}{suffix}{counter_suffix}'
            if candidate.casefold() not in self._used:
                self._seen[key] = count
                self._used.add(candidate.casefold())
                return candidate
            count += 1

_USER_IDENTITY_FIELDS = (
    'type', 'login', 'password', 'private_pem_key',
    'distinguished_name', 'connect_database', 'managed',
)


def _build_user_scope_key(user: Dict[str, Any]) -> Tuple[str, str]:
    return (
        str(user.get('folder_path') or '').strip().casefold(),
        str(user.get('title') or '').strip().casefold(),
    )


def _select_preferred_user_record(
    copies: List[Tuple[str, Dict[str, Any]]],
) -> Dict[str, Any]:
    owner_title, chosen = next(
        ((owner, candidate) for owner, candidate in copies if candidate.get('rotation_settings')),
        copies[0],
    )
    promoted = copy.deepcopy(chosen)
    rotation_settings = promoted.get('rotation_settings')
    if (
        isinstance(rotation_settings, dict)
        and rotation_settings.get('rotation') == 'general'
        and not rotation_settings.get('resource')
        and owner_title
    ):
        rotation_settings['resource'] = owner_title
    return promoted


@dataclass
class _InheritedSecretRef:
    """Metadata needed to refresh inheriting secret grants after team provisioning.

    ``resource_title`` is re-pointed by ``SecretMapper.merge_resources`` so it
    names the merged resource that holds the secret.
    """

    secret_id: int
    record_title: str
    folder_name: str
    folder_id: int
    resource_title: str


@dataclass
class _MappingState:
    """Internal mutable accumulator used during ``DelineaMapper.map``."""

    plan: DelineaImportPlan = field(default_factory=DelineaImportPlan)
    folder_name_mapper: DelineaFolderNameMapper = field(default_factory=DelineaFolderNameMapper)
    folder_names: Dict[int, str] = field(default_factory=dict)
    folder_rows: Dict[int, List[dict]] = field(default_factory=dict)
    # (source folder name, ACL key) -> Restricted folder name
    isolated_folders: Dict[Tuple[str, frozenset], str] = field(default_factory=dict)
    isolated_count: int = 0
    extra_folder_rows: Dict[int, List[dict]] = field(default_factory=dict)
    references: Set[int] = field(default_factory=set)
    mapped_ids: Set[int] = field(default_factory=set)
    admin_acl_checked: Set[Tuple[int, str]] = field(default_factory=set)


class DelineaRedactor:
    """Schema-specific credential redactor for Delinea PAM import documents.

    Secret Server items (dicts carrying a ``slug``) have their ``itemValue``
    masked unless the slug is known to be non-sensitive. Items flagged
    ``isPassword`` or ``isFile`` are always masked.
    """

    @classmethod
    def redact(cls, import_data: dict) -> dict:
        """Return a deep copy of *import_data* with all credential values masked."""
        data = copy.deepcopy(import_data)
        cls._redact_value(data)
        return data

    @classmethod
    def _redact_value(cls, value: Any) -> None:
        if isinstance(value, list):
            for item in value:
                cls._redact_value(item)
            return
        if not isinstance(value, dict):
            return

        is_sensitive_item = 'slug' in value and cls._is_sensitive_item(value)

        for key, child in value.items():
            key_lower = str(key).casefold()
            if (is_sensitive_item and key_lower == 'itemvalue') or cls._is_credential_key(key_lower):
                value[key] = cls._redact_credential_value(child)
            else:
                cls._redact_value(child)

    @staticmethod
    def _redact_credential_value(value: Any) -> Any:
        if value is None or (isinstance(value, Sized) and len(value) == 0):
            return value
        return REDACTED_SECRET_VALUE

    @staticmethod
    def _is_sensitive_item(item: dict) -> bool:
        if item.get('isPassword') is True or item.get('isFile') is True:
            return True
        slug = str(item.get('slug') or '').strip().casefold()
        return slug not in _NON_SENSITIVE_ITEM_SLUGS

    @staticmethod
    def _is_credential_key(key_lower: str) -> bool:
        if key_lower in _EXACT_CREDENTIAL_KEYS:
            return True
        return any(key_lower.endswith(suffix) for suffix in _CREDENTIAL_SUFFIXES)


class DelineaMapper:
    """Reads Delinea Secret Server entities and maps them into ``DelineaImportPlan``."""

    def __init__(
        self,
        params,
        client: SecretServerClient,
        options: DelineaImportOptions,
        findings: FindingCollector,
    ) -> None:
        self.params = params
        self.client = client
        self.options = options
        self.findings = findings
        self.permissions = PermissionMapper({}, {}, findings)
        self.matcher: Optional[UserTeamMatcher] = None
        self._unreadable_folder_permission_ids: Set[int] = set()
        self._unreadable_secret_permission_ids: Set[int] = set()
        self._unreadable_secret_permission_details: Dict[int, str] = {}
        self._secret_permissions_cache: Dict[int, Tuple[List[dict], bool]] = {}
        self._last_folder_rows: Dict[int, List[dict]] = {}
        self._inherited_secrets: List[_InheritedSecretRef] = []

    def map(self, crosswalk: Crosswalk) -> DelineaImportPlan:
        """Read Secret Server and map resources, users, and permissions without vault writes."""
        self._unreadable_folder_permission_ids.clear()
        self._unreadable_secret_permission_ids.clear()
        self._unreadable_secret_permission_details.clear()
        self._secret_permissions_cache.clear()
        self._last_folder_rows = {}
        self._inherited_secrets = []
        folders = self.client.list_folders() or {}
        selected = self._selected_folders(folders)
        self.permissions = PermissionMapper(
            self.client.list_users() or {},
            self.client.list_groups() or {},
            self.findings,
        )
        if not self.options.skip_permissions:
            self.matcher = self.build_matcher()

        resolver = SecretPolicyResolver(self.client)
        rotation_mapper = RotationMapper(self.client, resolver, crosswalk, self.findings)
        secret_mapper = SecretMapper(
            self.client,
            resolver,
            crosswalk,
            rotation_mapper,
            LauncherMapper(self.findings),
            self.findings,
        )
        state = _MappingState()

        for secret_id in self._secret_ids(selected):
            if secret_id in state.mapped_ids:
                continue
            secret = self._read_secret(secret_id, selected)
            if secret is None:
                continue
            folder_id = parse_positive_int(secret.get('folderId'))
            if folder_id is None:
                continue
            folder_name = self._ensure_folder_context(folder_id, folders, state)
            self._map_single_secret(secret, folder_id, folder_name, secret_mapper, state)

        self._map_reference_secrets(state, secret_mapper)
        # Inherited refs are re-pointed too so a later refresh targets the
        # merged resource title.
        state.plan.resources = secret_mapper.merge_resources(
            state.plan.resources,
            [*state.plan.secret_grants, *self._inherited_secrets],
        )
        self._promote_shared_nested_users(state.plan)
        self._record_post_map_findings(state.plan.rotations)
        state.plan.isolated_count = state.isolated_count
        self._last_folder_rows = dict(state.folder_rows)
        return state.plan

    def _folder_grants_for_inheritance(
        self,
        folder_grants: List[AccessGrant],
        *,
        allow_unmatched_teams: bool = False,
    ) -> List[AccessGrant]:
        """Exclude unmatched team folder grants so they do not suppress member record grants."""
        if self.matcher is None or allow_unmatched_teams:
            return folder_grants
        return [
            grant
            for grant in folder_grants
            if grant.principal.kind is not PrincipalKind.TEAM
            or bool(self.keeper_name(grant.principal))
        ]

    def refresh_inherited_secret_grants(self, mapped: DelineaImportPlan) -> None:
        """Recompute inheriting secret grants using the post-provisioning matcher."""
        if not self._inherited_secrets:
            return
        inherited_ids = {ref.secret_id for ref in self._inherited_secrets}
        overrides = [
            target for target in mapped.secret_grants
            if target.secret_id not in inherited_ids
        ]
        recomputed: List[SecretGrantTarget] = []
        for ref in self._inherited_secrets:
            baseline = self._last_folder_rows.get(ref.folder_id, [])
            effective_folder_grants = self._folder_grants_for_inheritance(
                mapped.folder_grants.get(ref.folder_name, []),
                allow_unmatched_teams=False,
            )
            grants = self.permissions.map_inherited_secret_grants(
                baseline, effective_folder_grants
            )
            if grants:
                recomputed.append(SecretGrantTarget(
                    ref.secret_id,
                    ref.record_title,
                    ref.folder_name,
                    grants,
                    ref.resource_title,
                ))
        mapped.secret_grants = overrides + recomputed

    def _ensure_folder_context(
        self,
        folder_id: int,
        folders: Dict[int, dict],
        state: _MappingState,
    ) -> str:
        if folder_id in state.folder_names:
            return state.folder_names[folder_id]
        folder = folders.get(folder_id) or {}
        raw_name = str(folder.get('folderName') or folder.get('folderPath') or folder_id)
        folder_name = state.folder_name_mapper.allocate_folder_name(raw_name)
        state.folder_names[folder_id] = folder_name
        rows = self._folder_permission_rows(folder_id)
        state.folder_rows[folder_id] = rows
        state.plan.folder_grants[folder_name] = self.permissions.map_folder_grants(rows)
        return folder_name

    def _allocate_restricted_folder(
        self,
        folder_name: str,
        secret_rows: List[dict],
        state: _MappingState,
        *,
        from_folder: bool = False,
    ) -> str:
        """Return a top-level Restricted folder for this secret ACL, creating it once."""
        grants = self.permissions.map_isolated_folder_grants(
            secret_rows, from_folder=from_folder,
        )
        acl_key = frozenset(
            (grant.principal.kind.value, grant.principal.source_id, grant.role)
            for grant in grants
        )
        cache_key = (folder_name.casefold(), acl_key)
        existing = state.isolated_folders.get(cache_key)
        if existing:
            return existing
        restricted = state.folder_name_mapper.allocate_folder_name(
            folder_name, suffix=RESTRICTED_FOLDER_SUFFIX
        )
        state.isolated_folders[cache_key] = restricted
        state.plan.folder_grants[restricted] = grants
        return restricted

    def _retarget_mapped_folder(self, mapped: MappedSecret, folder_name: str) -> None:
        """Point a mapped secret at *folder_name* (used for Restricted folders)."""
        if mapped.resource:
            mapped.resource['folder_path'] = build_resources_folder_path(folder_name)
            for user in mapped.resource.get('users') or []:
                if user.get('folder_path'):
                    user['folder_path'] = build_users_folder_path(folder_name)
        if mapped.login_record:
            mapped.login_record['folder_path'] = build_users_folder_path(folder_name)

    def _map_single_secret(
        self,
        secret: dict,
        folder_id: int,
        folder_name: str,
        secret_mapper: SecretMapper,
        state: _MappingState,
    ) -> None:
        secret_id = parse_positive_int(secret.get('id')) or 0
        try:
            mapped = secret_mapper.map_secret(secret, folder_name)
        except Exception as exc:
            logging.debug('map_secret failed for %s', secret_id, exc_info=True)
            self.findings.add(
                FindingCategory.SECRET.value, str(secret_id), f'Could not be mapped: {exc}'
            )
            return
        state.mapped_ids.add(secret_id)
        if self.options.skip_permissions:
            self._keep_mapped_secret(state, mapped)
            return
        baseline = state.folder_rows.get(folder_id, [])
        secret_rows, secret_acl_unreadable = self._read_secret_permission_rows(
            secret_id, label=mapped.title, secret=secret
        )
        if (
            self._has_unreadable_folder_permissions(folder_id)
            and not parse_secret_inherit_permissions(secret, default=False)
        ):
            if self._skip_secret_with_revoked_folder_access(secret, secret_rows, baseline, mapped):
                return
        isolated = False
        isolated_from_folder = False
        target_folder = folder_name
        isolate_reason = ''
        isolate_rows = secret_rows
        if secret_acl_unreadable:
            isolated = True
            isolate_reason = (
                self._unreadable_secret_permission_details.get(secret_id)
                or 'Secret permissions could not be read'
            )
            secret_rows = []
            isolate_rows = []
        else:
            effective_rows, from_folder = PermissionMapper.select_effective_secret_permission_rows(
                secret, secret_rows, baseline
            )
            narrows = (
                self.permissions.inherited_acl_narrows_folder(effective_rows)
                if from_folder
                else self.permissions.secret_acl_narrows_folder(baseline, effective_rows)
            )
            if narrows:
                isolated = True
                isolated_from_folder = from_folder
                isolate_rows = (
                    []
                    if from_folder and secret_rows_are_untrusted(effective_rows)
                    else effective_rows
                )
        if self._skip_secret_with_restricted_references(mapped, state):
            return
        self._strip_skipped_admin_credentials(mapped, state, folder_id, baseline)
        if isolated:
            target_folder = self._allocate_restricted_folder(
                folder_name, isolate_rows or [], state, from_folder=isolated_from_folder,
            )
            self._strip_restricted_folder_admin_credentials(
                mapped, state, target_folder, secret_acl_unreadable=secret_acl_unreadable,
            )
            self._retarget_mapped_folder(mapped, target_folder)
        state.admin_acl_checked.add((secret_id, folder_name))
        self._keep_mapped_secret(state, mapped, track_admin_mapped=not isolated)
        if isolated:
            state.isolated_count += 1
            self.permissions.record_isolated_secret(
                mapped.title or str(secret_id),
                target_folder,
                reason=isolate_reason,
                replace=secret_acl_unreadable,
            )
            return
        if mapped.resource:
            secret_mapper.stamp_resource_acl(
                mapped.resource, secret, secret_rows, baseline,
            )
            self._record_kept_admin_grants(mapped, folder_id, folder_name, baseline, state)
        resource_title = str(mapped.resource.get('title') or '') if mapped.resource else ''
        if PermissionMapper.is_permission_override(secret, secret_rows, baseline):
            grants = self.permissions.map_secret_grants(secret_rows)
        else:
            effective_folder_grants = self._folder_grants_for_inheritance(
                state.plan.folder_grants.get(folder_name, []),
                allow_unmatched_teams=self.options.add_teams,
            )
            grants = self.permissions.map_inherited_secret_grants(
                baseline, effective_folder_grants
            )
            self._inherited_secrets.append(_InheritedSecretRef(
                secret_id, mapped.title, folder_name, folder_id, resource_title
            ))
        if not grants:
            return
        state.plan.secret_grants.append(SecretGrantTarget(
            secret_id, mapped.title, folder_name, grants, resource_title
        ))

    def _record_kept_admin_grants(
        self,
        mapped: MappedSecret,
        folder_id: int,
        folder_name: str,
        baseline: List[dict],
        state: _MappingState,
    ) -> None:
        if not mapped.resource:
            return
        admin_id = mapped.rotation.admin_secret_id
        users = mapped.resource.get('users') or []
        if len(users) > 1 and admin_id and admin_id != mapped.secret_id:
            admin_title = str(users[1].get('title') or '')
            self._record_admin_secret_grants(
                admin_id, admin_title, folder_id, folder_name, baseline, state,
            )

    def _keep_mapped_secret(
        self,
        state: _MappingState,
        mapped: MappedSecret,
        *,
        track_admin_mapped: bool = True,
    ) -> None:
        """Append a mapped secret to the import plan."""
        if state is None or mapped is None:
            raise ValueError('state and mapped secret are required')
        state.plan.rotations.append(mapped.rotation)
        state.references.update(mapped.reference_secret_ids)
        if mapped.resource:
            state.plan.resources.append(mapped.resource)
            admin_id = mapped.rotation.admin_secret_id
            if (
                track_admin_mapped
                and len(mapped.resource.get('users') or []) > 1
                and admin_id
                and admin_id != mapped.secret_id
            ):
                state.mapped_ids.add(admin_id)
        if mapped.login_record:
            state.plan.users.append(mapped.login_record)

    def _evaluate_secret_acl_skip(
        self,
        secret: dict,
        secret_rows: list,
        baseline: list,
    ) -> Optional[str]:
        """Return a skip-reason string if *secret* cannot be imported safely, else None."""
        if not isinstance(secret, dict):
            raise ValueError('secret must be a dict')
        secret_rows = secret_rows or []
        baseline = baseline or []
        folder_id = parse_positive_int(secret.get('folderId'))
        if (
            self._has_unreadable_folder_permissions(folder_id)
            and not parse_secret_inherit_permissions(secret, default=False)
        ):
            return f'Folder permissions could not be read. {UNREADABLE_ACL_SKIP_REASON}'
        effective_rows, from_folder = PermissionMapper.select_effective_secret_permission_rows(
            secret, secret_rows, baseline
        )
        if from_folder:
            if secret_rows_are_untrusted(effective_rows):
                return UNREADABLE_ACL_SKIP_REASON
            downgraded = self.permissions.find_downgraded_principals(
                effective_rows, effective_rows
            )
            if not downgraded:
                return None
            lowered = ', '.join(
                principal.name or str(principal.source_id) for principal in downgraded
            )
            return (
                'Secret role(s) are lower than the folder role in Delinea; '
                'Keeper shared folders cannot reduce folder access on a record, '
                f'so this secret was not nested or referenced. Lowered: {lowered}'
            )
        revoked = self.permissions.find_revoked_principals(baseline, effective_rows)
        if revoked:
            removed = ', '.join(
                principal.name or str(principal.source_id) for principal in revoked
            )
            return f'{REVOKED_ACCESS_SKIP_REASON} Removed: {removed}'
        downgraded = self.permissions.find_downgraded_principals(baseline, effective_rows)
        if downgraded:
            lowered = ', '.join(
                principal.name or str(principal.source_id) for principal in downgraded
            )
            return (
                'Secret role(s) are lower than the folder role in Delinea; '
                'Keeper shared folders cannot reduce folder access on a record, '
                f'so this secret was not nested or referenced. Lowered: {lowered}'
            )
        return None

    def _skip_secret_with_revoked_folder_access(
        self,
        secret: dict,
        secret_rows: list,
        baseline: list,
        mapped: MappedSecret,
    ) -> bool:
        """Skip a secret whose folder users would keep access Keeper cannot deny."""
        if not isinstance(secret, dict) or mapped is None:
            raise ValueError('secret and mapped secret are required')
        reason = self._evaluate_secret_acl_skip(secret, secret_rows, baseline)
        if not reason:
            return False
        self.findings.add(
            FindingCategory.SECRET_PERMISSION.value,
            mapped.title,
            reason,
        )
        return True

    def _has_unreadable_entity(self, resource_key: str, entity_id: Optional[int]) -> bool:
        """True when *client.unreadable_entities* recorded ``(resource_key, entity_id)``."""
        if not resource_key or entity_id is None:
            return False
        unreadable = getattr(self.client, 'unreadable_entities', ()) or ()
        return (resource_key, entity_id) in unreadable

    def _has_unreadable_folder_permissions(self, folder_id: Optional[int]) -> bool:
        """True when this folder's ACL could not be read."""
        if folder_id is None:
            return False
        return (
            folder_id in self._unreadable_folder_permission_ids
            or self._has_unreadable_entity('folder_permissions', folder_id)
        )

    def _cache_unreadable_secret_acl(
        self,
        secret_id: int,
        label: str,
        detail: str,
    ) -> Tuple[List[dict], bool]:
        self.findings.add(
            FindingCategory.SECRET_PERMISSION.value,
            label,
            detail,
        )
        self._unreadable_secret_permission_ids.add(secret_id)
        self._unreadable_secret_permission_details[secret_id] = detail
        result = ([], True)  # type: Tuple[List[dict], bool]
        self._secret_permissions_cache[secret_id] = result
        return result

    def _read_secret_permission_rows(
        self,
        secret_id: int,
        *,
        label: Optional[str] = None,
        secret: Optional[dict] = None,
    ) -> Tuple[List[dict], bool]:
        """Fetch and cache ``(rows, unreadable)`` for *secret_id*.

        Detects raised exceptions, non-list responses, and ``DelineaPamClient``'s
        swallowed failures recorded in ``unreadable_entities``.
        """
        if isinstance(secret_id, bool) or not isinstance(secret_id, int) or secret_id <= 0:
            raise ValueError('secret_id must be a positive integer')
        cached = self._secret_permissions_cache.get(secret_id)
        if cached is not None:
            return cached
        finding_label = label or str(secret_id)
        try:
            rows = self.client.list_secret_permissions(secret_id)
        except Exception as exc:
            return self._cache_unreadable_secret_acl(
                secret_id, finding_label, f'Could not be read: {exc}'
            )
        if (
            secret_id in self._unreadable_secret_permission_ids
            or self._has_unreadable_entity('secret_permissions', secret_id)
        ):
            return self._cache_unreadable_secret_acl(
                secret_id, finding_label, 'Could not be read'
            )
        if not isinstance(rows, list):
            return self._cache_unreadable_secret_acl(
                secret_id,
                finding_label,
                'Could not be read (unexpected response)',
            )
        result = (rows, False)
        self._secret_permissions_cache[secret_id] = result
        return result

    def _get_secret_acl_skip_reason(self, secret: dict, state: _MappingState) -> Optional[str]:
        """Return a skip-reason string if *secret* cannot be imported safely, else None."""
        if state is None:
            raise ValueError('state is required')
        if not isinstance(secret, dict) or self.options.skip_permissions:
            return None
        secret_id = parse_positive_int(secret.get('id'))
        folder_id = parse_positive_int(secret.get('folderId'))
        if secret_id is None:
            return None
        secret_rows, secret_acl_unreadable = self._read_secret_permission_rows(
            secret_id, label=str(secret.get('name') or secret_id), secret=secret
        )
        if secret_acl_unreadable:
            return UNREADABLE_ACL_SKIP_REASON
        baseline = []
        if folder_id is not None:
            if folder_id not in state.folder_rows:
                state.folder_rows[folder_id] = self._folder_permission_rows(folder_id)
            baseline = state.folder_rows.get(folder_id, [])
        return self._evaluate_secret_acl_skip(secret, secret_rows, baseline)

    def _skip_secret_with_restricted_references(
        self,
        mapped: MappedSecret,
        state: _MappingState,
    ) -> bool:
        """Skip a kept secret whose connect-as credential cannot be safely imported."""
        if mapped is None or state is None:
            raise ValueError('mapped secret and state are required')
        for ref_id in sorted(mapped.reference_secret_ids or []):
            secret = self._fetch_secret_or_record_finding(ref_id)
            if secret is None:
                self.findings.add(
                    FindingCategory.SECRET_PERMISSION.value,
                    f'{mapped.title}/connect-as {ref_id}',
                    f'{UNREADABLE_ACL_SKIP_REASON} Connect-as secret {ref_id} could not be read.',
                )
                return True
            skip_reason = self._get_secret_acl_skip_reason(secret, state)
            if not skip_reason:
                continue
            self.findings.add(
                FindingCategory.SECRET_PERMISSION.value,
                f'{mapped.title}/connect-as {ref_id}',
                f'{skip_reason} Connect-as secret {ref_id} was skipped.',
            )
            return True
        return False

    def _admin_acl_covers_folder_grants(
        self,
        admin_id: int,
        restricted_grants: List[AccessGrant],
        state: _MappingState,
    ) -> bool:
        admin_secret = self._fetch_secret_or_record_finding(admin_id)
        if not isinstance(admin_secret, dict):
            return False
        admin_rows, admin_unreadable = self._read_secret_permission_rows(
            admin_id, label=str(admin_secret.get('name') or admin_id), secret=admin_secret,
        )
        if admin_unreadable:
            return False
        admin_folder_id = parse_positive_int(admin_secret.get('folderId'))
        if admin_folder_id is None:
            admin_baseline: List[dict] = []
        else:
            if admin_folder_id not in state.folder_rows:
                state.folder_rows[admin_folder_id] = self._folder_permission_rows(admin_folder_id)
            if self._has_unreadable_folder_permissions(admin_folder_id):
                return False
            admin_baseline = state.folder_rows.get(admin_folder_id, [])
        effective_rows, from_folder = PermissionMapper.select_effective_secret_permission_rows(
            admin_secret, admin_rows, admin_baseline,
        )
        return self.permissions.acl_covers_grants(
            effective_rows, restricted_grants, from_folder=from_folder,
        )

    def _strip_restricted_folder_admin_credentials(
        self,
        mapped: MappedSecret,
        state: _MappingState,
        target_folder: str,
        *,
        secret_acl_unreadable: bool,
    ) -> None:
        """Strip a nested admin credential unless its ACL covers the Restricted folder."""
        if mapped is None or mapped.resource is None or mapped.rotation is None:
            return
        admin_id = mapped.rotation.admin_secret_id
        if not admin_id or admin_id == mapped.secret_id:
            return
        users = list(mapped.resource.get('users') or [])
        if len(users) <= 1:
            return
        restricted_grants = state.plan.folder_grants.get(target_folder) or []
        if (
            not secret_acl_unreadable
            and restricted_grants
            and self._admin_acl_covers_folder_grants(admin_id, restricted_grants, state)
        ):
            return
        mapped.resource['users'] = users[:1]
        connection = ((mapped.resource.get('pam_settings') or {}).get('connection') or {})
        if connection:
            connection.pop('administrative_credentials', None)
        self.findings.add(
            FindingCategory.SECRET_PERMISSION.value,
            f'{mapped.title}/admin {admin_id}',
            'Admin secret ACL does not cover all members of the Restricted folder; '
            f'admin secret {admin_id} was not nested.',
        )

    def _admin_folder_rows(self, admin_folder_id: Optional[int], state: _MappingState) -> List[dict]:
        """Folder ACL rows for an admin secret's folder, read at most once per run."""
        if admin_folder_id is None:
            return []
        if admin_folder_id in state.folder_rows:
            return state.folder_rows[admin_folder_id]
        if admin_folder_id not in state.extra_folder_rows:
            state.extra_folder_rows[admin_folder_id] = self._folder_permission_rows(admin_folder_id)
        return state.extra_folder_rows[admin_folder_id]

    @staticmethod
    def _admin_acl_matches_folder(
        effective_rows: List[dict],
        from_folder: bool,
        target_baseline: List[dict],
    ) -> bool:
        """True when the admin's effective ACL equals the target folder's ACL."""
        admin_key = PermissionMapper.build_secret_acl_key(
            effective_rows, include_folder_roles=from_folder,
        )
        target_key = PermissionMapper.build_secret_acl_key(
            target_baseline, include_folder_roles=True,
        )
        return bool(admin_key) and admin_key == target_key

    def _get_cross_folder_admin_skip_reason(
        self,
        admin_id: int,
        admin_secret: dict,
        target_folder_id: Optional[int],
        target_baseline: List[dict],
        state: _MappingState,
    ) -> Optional[str]:
        """Return a skip reason when an admin secret from another folder has a different ACL.

        A nested admin user lands in the target folder, where every folder member
        can read it. Record grants cannot take that access away, so fail closed.
        """
        admin_folder_id = parse_positive_int(admin_secret.get('folderId'))
        if admin_folder_id == target_folder_id:
            return None
        admin_rows, admin_acl_unreadable = self._read_secret_permission_rows(
            admin_id, label=str(admin_secret.get('name') or admin_id), secret=admin_secret
        )
        if not admin_acl_unreadable:
            effective_rows, from_folder = PermissionMapper.select_effective_secret_permission_rows(
                admin_secret, admin_rows, self._admin_folder_rows(admin_folder_id, state),
            )
            if self._admin_acl_matches_folder(effective_rows, from_folder, target_baseline):
                return None
        return (
            'Admin secret is in another Delinea folder with different permissions. '
            'Keeper shared folders grant folder access to every record in the folder.'
        )

    def _strip_skipped_admin_credentials(
        self,
        mapped: MappedSecret,
        state: _MappingState,
        target_folder_id: Optional[int],
        target_baseline: List[dict],
    ) -> None:
        """Remove a nested admin user when that admin secret cannot be safely imported."""
        if mapped is None or mapped.resource is None or mapped.rotation is None:
            return
        admin_id = mapped.rotation.admin_secret_id
        if not admin_id or admin_id == mapped.secret_id:
            return
        users = list(mapped.resource.get('users') or [])
        if len(users) <= 1:
            return
        admin_secret = self._fetch_secret_or_record_finding(admin_id)
        if admin_secret is None:
            skip_reason = f'{UNREADABLE_ACL_SKIP_REASON} Admin secret {admin_id} could not be read and was not nested.'
        else:
            acl_skip_reason = (
                self._get_secret_acl_skip_reason(admin_secret, state)
                or self._get_cross_folder_admin_skip_reason(
                    admin_id, admin_secret, target_folder_id, target_baseline, state,
                )
            )
            if not acl_skip_reason:
                return
            skip_reason = f'{acl_skip_reason} Admin secret {admin_id} was not nested.'
        mapped.resource['users'] = users[:1]
        connection = ((mapped.resource.get('pam_settings') or {}).get('connection') or {})
        if connection:
            connection.pop('administrative_credentials', None)
        self.findings.add(
            FindingCategory.SECRET_PERMISSION.value,
            f'{mapped.title}/admin {admin_id}',
            skip_reason,
        )

    def _record_admin_secret_grants(
        self,
        admin_id: int,
        admin_title: str,
        target_folder_id: int,
        target_folder_name: str,
        target_baseline: List[dict],
        state: _MappingState,
    ) -> None:
        """Read and apply the privileged account secret's own ACL when emitted."""
        scope = (admin_id, target_folder_name)
        if scope in state.admin_acl_checked:
            return
        state.admin_acl_checked.add(scope)
        admin_secret = self.client.get_secret(admin_id)
        if not isinstance(admin_secret, dict):
            return
        admin_secret_rows, admin_acl_unreadable = self._read_secret_permission_rows(
            admin_id, label=admin_title or str(admin_id), secret=admin_secret
        )
        if admin_acl_unreadable:
            return
        admin_folder_id = parse_positive_int(admin_secret.get('folderId'))
        effective_rows, from_folder = PermissionMapper.select_effective_secret_permission_rows(
            admin_secret, admin_secret_rows, self._admin_folder_rows(admin_folder_id, state),
        )
        same_folder = admin_folder_id == target_folder_id
        if same_folder and not PermissionMapper.is_permission_override(
            admin_secret, admin_secret_rows, target_baseline,
        ):
            return
        if not same_folder and self._admin_acl_matches_folder(
            effective_rows, from_folder, target_baseline,
        ):
            return
        grants = self.permissions.map_effective_secret_grants(
            effective_rows, include_folder_roles=from_folder,
        )
        if grants:
            state.plan.secret_grants.append(SecretGrantTarget(
                admin_id, admin_title, target_folder_name, grants, resource_title='',
            ))

    def _promote_shared_nested_users(self, plan: DelineaImportPlan) -> None:
        """Promote identical nested users shared across resources in one folder to ``plan.users``.

        ``pam project import`` rejects duplicate ``(folder_path, title)`` records
        even when nested under different resources (for example, split same-host
        resources sharing one privileged account).
        """
        top_level_by_key: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for user in plan.users:
            key = _build_user_scope_key(user)
            if key[1]:
                top_level_by_key[key] = user

        occurrences: Dict[Tuple[str, str], List[Tuple[str, Dict[str, Any]]]] = {}
        for resource in plan.resources:
            owner_title = str(resource.get('title') or '')
            for user in resource.get('users') or []:
                key = _build_user_scope_key(user)
                if key[1]:
                    occurrences.setdefault(key, []).append((owner_title, user))

        promoted_keys: Set[Tuple[str, str]] = set()
        for key, copies in occurrences.items():
            in_top_level = key in top_level_by_key
            if len(copies) < 2 and not in_top_level:
                continue
            reference_copies = (
                [('', top_level_by_key[key])] + copies if in_top_level else copies
            )
            identities = {
                tuple(candidate.get(field) for field in _USER_IDENTITY_FIELDS)
                for _owner, candidate in reference_copies
            }
            distinct_rotations = {
                json.dumps(candidate['rotation_settings'], sort_keys=True)
                for _owner, candidate in reference_copies
                if candidate.get('rotation_settings')
            }
            if len(identities) != 1 or len(distinct_rotations) > 1:
                self.findings.add(
                    FindingCategory.ADMIN_CREDENTIALS.value,
                    str(copies[0][1].get('title') or key[1]),
                    'Conflicting user records share this title in the same folder; review before import',
                )
                continue
            if not in_top_level:
                plan.users.append(_select_preferred_user_record(copies))
            promoted_keys.add(key)

        if not promoted_keys:
            return
        for resource in plan.resources:
            users = resource.get('users')
            if not users:
                continue
            resource['users'] = [
                user for user in users if _build_user_scope_key(user) not in promoted_keys
            ]

    def _fetch_secret_or_record_finding(self, secret_id: int) -> Optional[dict]:
        """Fetch one secret by ID, recording a Finding when unreadable."""
        try:
            secret = self.client.get_secret(secret_id)
        except Exception as exc:
            self.findings.add(
                FindingCategory.SECRET.value, str(secret_id), f'Could not be read: {exc}'
            )
            return None
        if not isinstance(secret, dict):
            self.findings.add(FindingCategory.SECRET.value, str(secret_id), 'Could not be read')
            return None
        return secret

    def _map_reference_secrets(
        self,
        state: _MappingState,
        secret_mapper: SecretMapper,
    ) -> None:
        for ref_id in sorted(state.references):
            if ref_id in state.mapped_ids:
                continue
            secret = self._fetch_secret_or_record_finding(ref_id)
            if secret is None:
                continue
            skip_reason = self._get_secret_acl_skip_reason(secret, state)
            if skip_reason:
                self.findings.add(
                    FindingCategory.SECRET_PERMISSION.value,
                    str(secret.get('name') or ref_id),
                    skip_reason,
                )
                state.mapped_ids.add(ref_id)
                continue
            state.plan.users.append(secret_mapper.map_reference_user(secret))
            state.mapped_ids.add(ref_id)

    def _record_post_map_findings(self, rotations: List[RotationPolicy]) -> None:
        sites = sorted({policy.site_name for policy in rotations if policy.site_name})
        if len(sites) > 1:
            self.findings.add(
                FindingCategory.GATEWAY.value,
                ', '.join(sites),
                'More than one Delinea site; Keeper uses one gateway per PAM configuration',
            )
        for key, entity_id in self.client.unreadable_entities:
            if key == 'secret_permissions' and entity_id in self._unreadable_secret_permission_ids:
                continue
            if key == 'folder_permissions' and entity_id in self._unreadable_folder_permission_ids:
                continue
            if key in ('folder_permissions', 'secret_permissions'):
                message = 'Could not be read; dependent secrets may have been skipped'
            elif key == 'secrets_lookup':
                message = 'Could not be read; folder secret listing may be incomplete'
            else:
                message = 'Could not be read; related settings were imported with defaults'
            self.findings.add(
                FindingCategory.SECRET_SERVER_READ.value,
                f'{key} {entity_id}',
                message,
            )

    def _secret_ids(self, selected: Set[int]) -> List[int]:
        """Secret IDs under *selected* folders; one failed folder lookup does not abort the run."""
        ids: List[int] = []
        for folder_id in sorted(selected):
            try:
                ids.extend(self.client.list_secret_ids([folder_id]))
            except Exception as exc:
                self.findings.add(
                    FindingCategory.FOLDER.value, str(folder_id), f'Could not list secrets: {exc}'
                )
        return ids

    def _read_secret(self, secret_id: int, selected: Set[int]) -> Optional[dict]:
        """Load one secret in scope, or None with a Finding when unreadable or malformed."""
        secret = self._fetch_secret_or_record_finding(secret_id)
        if secret is None:
            return None
        if parse_positive_int(secret.get('id')) is None:
            self.findings.add(
                FindingCategory.SECRET.value,
                str(secret_id),
                'Missing or invalid id; skipped',
            )
            return None
        folder_id = parse_positive_int(secret.get('folderId'))
        if folder_id is None:
            self.findings.add(
                FindingCategory.SECRET.value,
                str(secret_id),
                'Missing or invalid folderId; skipped',
            )
            return None
        if folder_id not in selected:
            return None
        return secret

    def _folder_permission_rows(self, folder_id: int) -> List[dict]:
        """Folder ACL rows, or [] with a Finding when the read fails (fail closed)."""
        if self.options.skip_permissions:
            return []
        try:
            rows = self.client.list_folder_permissions(folder_id)
        except Exception as exc:
            self.findings.add(
                FindingCategory.FOLDER_PERMISSIONS.value,
                str(folder_id),
                f'Could not be read: {exc}',
            )
            self._unreadable_folder_permission_ids.add(folder_id)
            return []
        if not isinstance(rows, list):
            self.findings.add(
                FindingCategory.FOLDER_PERMISSIONS.value,
                str(folder_id),
                'Could not be read (unexpected response)',
            )
            self._unreadable_folder_permission_ids.add(folder_id)
            return []
        return rows

    def _selected_folders(self, folders: Dict[int, dict]) -> Set[int]:
        """IDs of the folders chosen by ``--folders`` (all when the filter is empty)."""
        wanted = [normalize_folder_path(prefix) for prefix in self.options.folders if prefix.strip()]
        selected = {
            folder_id
            for folder_id, folder in folders.items()
            if not wanted or _folder_matches(folder, wanted)
        }
        if wanted and not selected:
            logging.warning(
                'No Secret Server folders matched --folders %s',
                ', '.join(self.options.folders),
            )
        return selected

    def build_matcher(self) -> UserTeamMatcher:
        """Build ``UserTeamMatcher`` over enterprise users/teams and ``--user-map`` JSON."""
        override = None
        path = self.options.user_map_file
        if path:
            try:
                with open(path, encoding='utf-8') as handle:
                    override = json.load(handle)
            except (OSError, ValueError) as exc:
                raise CommandError(COMMAND, f'Failed to load --user-map file: {exc}') from exc
            if not isinstance(override, dict):
                raise CommandError(COMMAND, '--user-map file must contain a JSON object')
        params = self.params
        if params is not None and getattr(params, 'enterprise', None) is None:
            try:
                api.query_enterprise(params)
            except Exception as exc:
                logging.warning('Enterprise users could not be loaded: %s', exc)
        keeper_users = []
        enterprise = getattr(params, 'enterprise', None) or {}
        for user in enterprise.get('users') or []:
            username = user.get('username') or ''
            keeper_users.append({'email': username, 'username': username})
        keeper_teams = []
        for team in getattr(params, 'available_team_cache', None) or []:
            keeper_teams.append({'name': team.get('team_name') or team.get('name') or ''})
        return UserTeamMatcher(keeper_users, keeper_teams, override)

    def resolve_principal(self, principal: Principal) -> Tuple[Optional[str], PrincipalKind]:
        """Resolve a Delinea ``Principal`` to ``(keeper_identifier, PrincipalKind)``."""
        if not self.matcher:
            return None, principal.kind
        if principal.kind is PrincipalKind.TEAM:
            return self.matcher.match_team(principal.name), PrincipalKind.TEAM
        return self.matcher.match_user(principal.name, principal.email), PrincipalKind.USER

    def keeper_name(self, principal: Principal) -> Optional[str]:
        """Return the matched Keeper email or team name for *principal*."""
        identifier, _ = self.resolve_principal(principal)
        return identifier


class ImportDocumentBuilder:
    """Pure builder converting ``DelineaImportPlan`` into ``pam project import`` JSON."""

    def __init__(
        self,
        options: DelineaImportOptions,
        permissions: PermissionMapper,
        findings: FindingCollector,
        resolve_name: Any,
    ) -> None:
        self._options = options
        self._permissions = permissions
        self._findings = findings
        self._resolve_name = resolve_name

    def build(self, mapped: DelineaImportPlan, use_nsf: bool) -> dict:
        """Build a fresh ``pam project import`` document from *mapped* without mutating it."""
        folders = [
            self._safe_folder(name, grants, use_nsf)
            for name, grants in mapped.folder_grants.items()
        ]
        return {
            'project': self._options.project_name,
            'pam_configuration': self._pam_configuration(),
            'pam_data': {
                'resources': copy.deepcopy(mapped.resources),
                'users': copy.deepcopy(mapped.users),
            },
            'safe_folders': folders,
        }

    def _pam_configuration(self) -> dict:
        enabled = FeatureMode.ON.value
        disabled = FeatureMode.OFF.value
        configuration = {
            'environment': DEFAULT_PAM_ENVIRONMENT,
            'title': f'{self._options.project_name} Configuration',
            'connections': enabled,
            'rotation': enabled,
            'tunneling': disabled,
            'graphical_session_recording': enabled,
            'text_session_recording': enabled,
            'remote_browser_isolation': disabled,
            'default_rotation_schedule': {'type': ScheduleType.ON_DEMAND.value},
        }
        if self._options.gateway:
            configuration['gateway_name'] = self._options.gateway
        return configuration

    def _safe_folder(self, folder_name: str, grants, use_nsf: bool) -> dict:
        defaults = (
            _NSF_FOLDER_DEFAULTS
            if use_nsf
            else self._permissions.build_classic_folder_defaults(folder_name, grants)
        )
        return {
            'name': folder_name,
            'permissions': self._folder_permission_entries(folder_name, grants, use_nsf),
            **defaults,
        }

    def _folder_permission_entries(self, folder_name: str, grants, use_nsf: bool) -> list:
        entries = (
            self._folder_permission_entry(folder_name, grant, use_nsf)
            for grant in grants
        )
        return [entry for entry in entries if entry]

    def _folder_permission_entry(self, folder_name: str, grant, use_nsf: bool):
        keeper_name = self._resolve_name(grant.principal)
        if not keeper_name:
            label = grant.principal.name or grant.principal.source_id
            self._findings.add(
                FindingCategory.FOLDER_PERMISSIONS.value,
                f'{folder_name}/{label}',
                'No Keeper user or team matched this principal; access not migrated',
            )
            return None
        return self._permissions.build_folder_permission_entry(grant, keeper_name, use_nsf)


class DelineaOutputWriter:
    """Handles atomic output file writes, dry-run previews, and summary reporting."""

    def __init__(self, options: DelineaImportOptions, findings: FindingCollector) -> None:
        self._options = options
        self._findings = findings

    def redacted_document(self, import_data: dict) -> dict:
        """Return *import_data* redacted unless ``--include-credentials`` is enabled."""
        if self._options.include_credentials:
            return copy.deepcopy(import_data)
        return DelineaRedactor.redact(import_data)

    def write_output(self, import_data: dict, path: str = '') -> None:
        """Atomically save the redacted import document with owner-only permissions."""
        target = path or self._options.output_file or DEFAULT_IMPORT_JSON
        data = self.redacted_document(import_data)
        directory = os.path.dirname(os.path.abspath(target)) or '.'
        file_descriptor, tmp_path = tempfile.mkstemp(dir=directory, prefix='.delinea-', suffix='.json')
        try:
            if hasattr(os, 'fchmod'):
                os.fchmod(file_descriptor, PRIVATE_FILE_MODE)
            with os.fdopen(file_descriptor, 'w', encoding='utf-8') as temp_file:
                file_descriptor = -1
                json.dump(data, temp_file, indent=2)
                temp_file.write('\n')
            os.replace(tmp_path, target)
            utils.set_file_permissions(target)
        finally:
            if file_descriptor >= 0:
                os.close(file_descriptor)
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        print(f'Import JSON saved to: {target}')

    def print_dry_run(self, mapped: DelineaImportPlan, import_data: dict) -> None:
        """Print the redacted import document without writing to the vault."""
        users = mapped.all_users()
        print('[DRY RUN] No changes will be made to the vault.\n')
        print(json.dumps(self.redacted_document(import_data), indent=2))
        print()
        print(
            f'[DRY RUN COMPLETE] {len(mapped.resources)} resources, '
            f'{len(users)} users would be imported.'
        )
        section = format_unmapped_section([finding.to_dict() for finding in self._findings])
        if section:
            print(section)

    def report(self, mapped: DelineaImportPlan, used_nsf: bool) -> None:
        """Print the post-import summary and any manual-action findings."""
        mode = 'Nested Share Folders' if used_nsf else 'classic shared folders'
        users = mapped.all_users()
        print(
            f'\nDelinea import ({mode}): {len(mapped.resources)} resources, {len(users)} users, '
            f'{len(mapped.folder_grants)} folders, {len(mapped.secret_grants)} secrets with record-level permissions'
            + (
                f', {mapped.isolated_count} secrets isolated'
                if mapped.isolated_count
                else ''
            )
        )
        if mapped.rotations:
            rotation = RotationMapper.summarize_policies(mapped.rotations)
            print('Rotation: ' + ', '.join(f'{rotation_state} {policy_count}' for rotation_state, policy_count in sorted(rotation.items())))
        else:
            enabled = sum(
                1 for user in users
                if (user.get('rotation_settings') or {}).get('enabled') == FeatureMode.ON.value
            )
            print(f'Rotation: enabled {enabled}, disabled {len(users) - enabled}')
        section = format_unmapped_section([finding.to_dict() for finding in self._findings])
        if section:
            print(section)


class DelineaImportOrchestrator:
    """Coordinates ``pam project delinea-import`` across mapping, import, grants, and reporting."""

    def __init__(self, params, client: DelineaPamClient, options: DelineaImportOptions):
        self.params = params
        self.client = client
        self.options = options
        self.findings = FindingCollector()
        self._mapper = DelineaMapper(params, client, options, self.findings)
        self._writer = DelineaOutputWriter(options, self.findings)

    @property
    def permissions(self) -> PermissionMapper:
        """Active ``PermissionMapper`` used by the mapper."""
        return self._mapper.permissions

    @permissions.setter
    def permissions(self, value: PermissionMapper) -> None:
        self._mapper.permissions = value

    @property
    def matcher(self) -> Optional[UserTeamMatcher]:
        """Active ``UserTeamMatcher`` used to match Keeper users and teams."""
        return self._mapper.matcher

    @matcher.setter
    def matcher(self, value: Optional[UserTeamMatcher]) -> None:
        self._mapper.matcher = value

    def run(self) -> None:
        """Execute the full Delinea PAM import workflow."""
        crosswalk = self._load_crosswalk()
        if self.options.crosswalk_out or self.options.crosswalk_check:
            self.run_crosswalk(crosswalk)
            return
        use_nsf = choose_nsf(self.params, self.options.use_nsf, self.findings)
        mapped = self.map(crosswalk)
        self._warn_import_validation(mapped)
        if self._exit_after_preview(mapped, use_nsf):
            return
        if not self._confirm_import(mapped):
            self._drop_secret_cache()
            return
        self._provision_directory()
        if self.options.add_teams and not self.options.skip_permissions:
            self._mapper.refresh_inherited_secret_grants(mapped)
        self._import_and_report(mapped, use_nsf)

    def _load_crosswalk(self) -> Crosswalk:
        try:
            if self.options.crosswalk_file:
                return Crosswalk.load(self.options.crosswalk_file)
            return Crosswalk()
        except (OSError, ValueError) as exc:
            raise CommandError(COMMAND, str(exc)) from exc

    def _warn_import_validation(self, mapped: DelineaImportPlan) -> None:
        for warning in validate_import_data(mapped.resources, mapped.users):
            logging.warning('%s', warning)

    def _drop_secret_cache(self) -> None:
        clear_secrets = getattr(self.client, 'clear_secret_cache', None)
        if callable(clear_secrets):
            clear_secrets()

    def _exit_after_preview(self, mapped: DelineaImportPlan, use_nsf: bool) -> bool:
        if not (self.options.dry_run or self.options.output_file):
            return False
        document = self.build_import_json(mapped, use_nsf)
        self.write_output(document)
        if self.options.dry_run:
            self.print_dry_run(mapped, document)
            self._preview_directory()
        self._drop_secret_cache()
        return True

    def _preview_directory(self) -> None:
        if not (self.options.add_users or self.options.add_teams):
            return
        importer = ThycoticImporter()
        if self.options.add_users:
            importer.preview_users(self.client.auth)
        if self.options.add_teams:
            importer.preview_teams(self.client.auth)

    def _provision_note(self) -> str:
        labels = [
            label
            for flag, label in (
                (self.options.add_users, 'Keeper users'),
                (self.options.add_teams, 'Keeper teams'),
            )
            if flag
        ]
        return f' and create {" and ".join(labels)}' if labels else ''

    def _confirm_import(self, mapped: DelineaImportPlan) -> bool:
        if self.options.yes:
            return True
        users = mapped.all_users()
        answer = user_choice(
            f'Import {len(mapped.resources)} resources and {len(users)} users '
            f'into "{self.options.project_name}"{self._provision_note()}?',
            'yn',
            'n',
        )
        return answer.lower() == 'y'

    def _refresh_enterprise_directory(self) -> None:
        try:
            api.query_enterprise(self.params)
        except Exception as exc:
            logging.warning('Enterprise users could not be refreshed: %s', exc)
        try:
            api.load_available_teams(self.params)
        except Exception as exc:
            logging.warning('Available teams could not be refreshed: %s', exc)

    def _provision_directory(self) -> None:
        if not (self.options.add_users or self.options.add_teams):
            return
        importer = ThycoticImporter()
        if self.options.add_users:
            importer.migrate_users(self.client.auth, self.params)
        if self.options.add_teams:
            importer.migrate_teams(self.client.auth, self.params)
        self._refresh_enterprise_directory()
        if not self.options.skip_permissions:
            self.matcher = self.build_matcher()

    def _record_rotation_failure(self, failure: Any) -> None:
        who = failure.get('user') if isinstance(failure, dict) else failure
        err = failure.get('error') if isinstance(failure, dict) else ''
        self.findings.add(
            FindingCategory.ROTATION_SCHEDULE.value,
            str(who or 'rotation'),
            str(err or 'Rotation setup failed'),
        )

    def _execute_import_attempt(
        self,
        mapped: DelineaImportPlan,
        document: dict,
        planned_nsf: bool,
        use_nsf: bool,
        last_import_result: Dict[str, Any],
    ) -> None:
        payload = document if use_nsf == planned_nsf else self.build_import_json(mapped, use_nsf)
        result = self.import_project(payload, use_nsf)
        if not isinstance(result, dict):
            raise CommandError(COMMAND, 'PAM project import did not complete')
        last_import_result.clear()
        last_import_result.update(result)
        for failure in result.get('rotation_failures') or []:
            self._record_rotation_failure(failure)

    def _import_and_report(self, mapped: DelineaImportPlan, use_nsf: bool) -> None:
        document = self.build_import_json(mapped, use_nsf)
        last_import_result: Dict[str, Any] = {}

        def _run_attempt(nsf: bool) -> None:
            self._execute_import_attempt(
                mapped, document, use_nsf, nsf, last_import_result,
            )

        used_nsf = run_with_classic_fallback(
            self.params,
            self.options.project_name,
            use_nsf,
            _run_attempt,
            self.findings,
        )
        self._populate_grant_target_uids(mapped.secret_grants, last_import_result)
        self._apply_secret_permissions(mapped, used_nsf)
        self.report(mapped, used_nsf=used_nsf)
        self._drop_secret_cache()

    def _apply_secret_permissions(self, mapped: DelineaImportPlan, used_nsf: bool) -> None:
        if not mapped.secret_grants or self.options.skip_permissions:
            return
        applied = apply_secret_grants(
            self.params,
            mapped.secret_grants,
            used_nsf,
            self.resolve_principal,
            self.findings,
        )
        print(f'Secret permissions applied: {applied}')

    @staticmethod
    def _populate_grant_target_uids(
        targets: List[SecretGrantTarget],
        import_result: Dict[str, Any],
    ) -> None:
        if not targets or not import_result:
            return
        folder_map = import_result.get('folder_map') or {}
        record_uids = import_result.get('record_uids') or {}
        for target in targets:
            users_path = build_users_folder_path(target.folder_name)
            resources_path = build_resources_folder_path(target.folder_name)
            target_folder_uid = folder_map.get(target.folder_name) or ''
            users_uid = folder_map.get(users_path) or ''
            resources_uid = folder_map.get(resources_path) or ''
            if target_folder_uid and not target.folder_uid:
                target.folder_uid = target_folder_uid
            if users_uid and target.record_title and not target.record_uid:
                target.record_uid = record_uids.get(
                    (users_uid, target.record_title.strip().casefold()), ''
                )
            if resources_uid and target.resource_title and not target.resource_uid:
                target.resource_uid = record_uids.get(
                    (resources_uid, target.resource_title.strip().casefold()), ''
                )

    def map(self, crosswalk: Crosswalk) -> DelineaImportPlan:
        """Read Secret Server and map everything without vault writes."""
        return self._mapper.map(crosswalk)

    def build_matcher(self) -> UserTeamMatcher:
        """Build ``UserTeamMatcher`` over enterprise users/teams and ``--user-map`` JSON."""
        return self._mapper.build_matcher()

    def resolve_principal(self, principal: Principal) -> Tuple[Optional[str], PrincipalKind]:
        """Resolve a Delinea ``Principal`` to ``(keeper_identifier, PrincipalKind)``."""
        return self._mapper.resolve_principal(principal)

    def keeper_name(self, principal: Principal) -> Optional[str]:
        """Return the matched Keeper email or team name for *principal*."""
        return self._mapper.keeper_name(principal)

    def run_crosswalk(self, crosswalk: Crosswalk) -> None:
        """``--crosswalk-out``: discover and write CSV. ``--crosswalk-check N``: validate."""
        opts = self.options
        auditor = CrosswalkAuditor(self.client, crosswalk)
        rows = auditor.discover_changers()
        mapped = [row for row in rows if row.mapping]
        unmapped = [row.changer_name for row in rows if not row.mapping]
        logging.info(
            'Password changers: %d (%d mapped, %d unmapped)',
            len(rows), len(mapped), len(unmapped),
        )
        for name in unmapped:
            logging.info('  unmapped: %s', name)
        if opts.crosswalk_out:
            Crosswalk.write_crosswalk_csv(rows, opts.crosswalk_out)
            utils.set_file_permissions(opts.crosswalk_out)
            logging.info('Wrote %s', opts.crosswalk_out)
        if opts.crosswalk_check:
            checks = auditor.validate_samples(rows, opts.crosswalk_check)
            failed = [check for check in checks if not check.is_valid]
            logging.info(
                'Crosswalk check: %d ok, %d with problems',
                len(checks) - len(failed), len(failed),
            )
            for item in failed:
                logging.info('  %s / %s (#%d)', item.changer_name, item.secret_name, item.secret_id)
                for problem in item.problems:
                    logging.info('    - %s', problem)

    def build_import_json(self, mapped: DelineaImportPlan, use_nsf: bool) -> dict:
        """Build a fresh ``pam project import`` document from *mapped*."""
        return ImportDocumentBuilder(
            self.options, self._mapper.permissions, self.findings, self.keeper_name
        ).build(mapped, use_nsf)

    def import_project(self, import_data: dict, use_nsf: bool) -> Optional[Dict[str, Any]]:
        """Execute ``pam project import`` with the document kept in memory."""
        return PAMProjectImportCommand().run_import(
            self.params,
            project_name=self.options.project_name,
            data=import_data,
            dry_run=False,
            use_nsf=use_nsf,
        )

    def write_output(self, import_data: dict, path: str = '') -> None:
        """Save the redacted import document (default ``delinea_import.json``)."""
        self._writer.write_output(import_data, path)

    def print_dry_run(self, mapped: DelineaImportPlan, import_data: dict) -> None:
        """Print the redacted import document without writing to the vault."""
        self._writer.print_dry_run(mapped, import_data)

    def redacted_document(self, import_data: dict) -> dict:
        """Return *import_data* redacted unless ``--include-credentials`` is enabled."""
        return self._writer.redacted_document(import_data)

    def report(self, mapped: DelineaImportPlan, used_nsf: bool) -> None:
        """Print the post-import summary and any manual-action findings."""
        self._writer.report(mapped, used_nsf)


class DelineaPAMImportCommand(Command):
    """CLI command ``pam project delinea-import``."""

    parser = argparse.ArgumentParser(
        prog=COMMAND,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description='Import Delinea PAM (Secret Server) resources and users into Keeper.',
        epilog='''
Examples:
  # Write the password changer crosswalk template, edit it, then validate it
  pam project delinea-import ss.example.com --crosswalk-out crosswalk.csv
  pam project delinea-import ss.example.com --crosswalk crosswalk.csv --crosswalk-check 3

  # Write delinea_import.json and print it. Nothing is imported.
  pam project delinea-import ss.example.com --dry-run

  # Write review.json and exit
  pam project delinea-import ss.example.com --output review.json

  # Import into Nested Share Folders (falls back to classic if NSF is unavailable)
  pam project delinea-import ss.example.com --name "PAM Migration" --gateway "GW1" --nsf

  # Pre-activate Secret Server users, then create teams from groups
  pam project delinea-import ss.example.com --add-users --add-teams
        ''')
    parser.add_argument('server', action='store',
                        help='Secret Server host or URL')
    parser.add_argument('--name', '-n', dest='project_name', action='store', default='',
                        help=f'PAM project name (default: {DEFAULT_PROJECT_NAME})')
    parser.add_argument('--gateway', '-g', dest='gateway', action='store', default='',
                        help='Keeper Gateway name for the PAM configuration')
    parser.add_argument('--nsf', dest='use_nsf', action='store_true',
                        help='Create folders as Nested Share Folders; falls back to classic when unavailable')
    parser.add_argument('--folders', dest='folders', action='store', default='',
                        help='Comma-separated Secret Server folder paths to import (default: all)')
    parser.add_argument('--dry-run', '-d', dest='dry_run', action='store_true',
                        help='Preview the import JSON without modifying the vault')
    parser.add_argument('--output', '-o', dest='output', action='store', default='',
                        help='Save the import JSON to this file and exit '
                             '(also written by --dry-run unless overridden; default: delinea_import.json)')
    parser.add_argument('--include-credentials', dest='include_credentials', action='store_true',
                        help='Include passwords in --output or --dry-run display')
    parser.add_argument('--yes', '-y', dest='yes',
                        action='store_true', help='Skip the confirmation prompt')
    parser.add_argument('--skip-permissions', dest='skip_permissions', action='store_true',
                        help='Do not migrate folder or secret permissions')
    parser.add_argument('--user-map', dest='user_map', action='store', default='',
                        help='JSON object mapping Secret Server user/group names to Keeper emails/teams')
    parser.add_argument('--crosswalk', dest='crosswalk', action='store', default='',
                        help='Password changer crosswalk CSV (overrides the built-in map)')
    parser.add_argument('--crosswalk-out', dest='crosswalk_out', action='store', default='',
                        help='Write every password changer, protocol and port to this CSV and exit')
    parser.add_argument('--crosswalk-check', dest='crosswalk_check', action='store', type=int, default=0,
                        help='Validate the crosswalk against N sample secrets per changer and exit')
    parser.add_argument('--add-users', dest='add_users', action='store_true',
                        help='Provision source users as pre-activated Keeper enterprise users')
    parser.add_argument('--add-teams', dest='add_teams', action='store_true',
                        help='Create Keeper teams from source groups and add members '
                             'who already exist as Keeper users')
    parser.add_argument('--checkout-comment', dest='checkout_comment', action='store', default='',
                        help='Comment sent with Secret Server checkout when a restricted '
                             'secret requires checkout (applies to delinea-import and import --format=thycotic)')

    def get_parser(self):
        return DelineaPAMImportCommand.parser

    def execute(self, params, **kwargs):
        options = DelineaImportOptions.from_kwargs(kwargs)
        client = DelineaPamClient.connect(
            options.server,
            proxy=params.rest_context.proxies,
            checkout_comment=options.checkout_comment or None,
        )
        if not client:
            raise CommandError(COMMAND, 'Could not connect to Secret Server')
        DelineaImportOrchestrator(params, client, options).run()
