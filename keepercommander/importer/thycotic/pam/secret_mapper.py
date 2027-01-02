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
"""Maps Delinea secrets to Keeper PAM resource, user, and login records."""

from __future__ import annotations

import copy
from collections import defaultdict
from dataclasses import replace
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .client import SecretServerClient
from .constants import (
    DATABASE_SLUGS,
    DEFAULT_LDAPS_PORT,
    DEFAULT_RDP_PORT,
    DEFAULT_WINRM_TLS_PORT,
    DISTINGUISHED_NAME_SLUGS,
    DOMAIN_SLUGS,
    FeatureMode,
    FindingCategory,
    HOST_SLUGS,
    LOGIN_SLUGS,
    PASSWORD_SLUGS,
    PORT_SLUGS,
    PRIVATE_KEY_SLUGS,
    RESOURCES_SUBFOLDER_SUFFIX,
    RecordType,
    RotationState,
    URL_SLUGS,
    USERS_SUBFOLDER_SUFFIX,
)
from .crosswalk import Crosswalk
from .launcher_mapper import LauncherMapper
from .models import (
    ChangerMapping,
    FindingCollector,
    MappedSecret,
    RotationPolicy,
)
from .parsers import parse_positive_int
from .permission_mapper import PermissionMapper
from .policy import SecretPolicyResolver
from .rotation_mapper import RotationMapper

_SOURCE_ACL = '_source_acl'
_SOURCE_SECRET_ID = '_source_secret_id'
_SOURCE_SECRET_IDS = '_source_secret_ids'

_ResourceCustomizer = Callable[
    [Dict[str, Any], ChangerMapping, str, str, str],
    ChangerMapping,
]


def build_resources_subfolder_name(folder_name: str) -> str:
    """Return the Keeper sub-folder leaf name for PAM resources."""
    return f'{folder_name}{RESOURCES_SUBFOLDER_SUFFIX}'


def build_users_subfolder_name(folder_name: str) -> str:
    """Return the Keeper sub-folder leaf name for PAM users and logins."""
    return f'{folder_name}{USERS_SUBFOLDER_SUFFIX}'


def build_resources_folder_path(folder_name: str) -> str:
    """Return the Keeper sub-folder path for PAM resources."""
    return f'{folder_name}/{build_resources_subfolder_name(folder_name)}'


def build_users_folder_path(folder_name: str) -> str:
    """Return the Keeper sub-folder path for PAM users and logins."""
    return f'{folder_name}/{build_users_subfolder_name(folder_name)}'


def _item_value_for_slugs(item: Any, slugs: frozenset) -> str:
    if not isinstance(item, dict):
        return ''
    if item.get('slug') not in slugs or not item.get('itemValue'):
        return ''
    return str(item['itemValue'])


def _split_domain_user(packed: str) -> Optional[Tuple[str, str]]:
    left, right = (part.strip() for part in packed.split('\\', 1))
    if left and right:
        return left, right
    return None


def _split_packed_domain(clean_domain: str, clean_user: str) -> Tuple[str, str]:
    if '\\' not in clean_domain:
        return clean_domain, clean_user
    parts = _split_domain_user(clean_domain)
    if parts is None:
        return clean_domain, clean_user
    left, right = parts
    aliases = (
        '',
        clean_domain.casefold(),
        right.casefold(),
        f'{left}\\{right}'.casefold(),
    )
    if clean_user.casefold() in aliases:
        clean_user = right
    return left, clean_user


def _split_packed_username(clean_domain: str, clean_user: str) -> Tuple[str, str]:
    if '\\' not in clean_user:
        return clean_domain, clean_user
    parts = _split_domain_user(clean_user)
    if parts is None:
        return clean_domain, clean_user
    left, right = parts
    domain = clean_domain or left
    return domain, right


def _username_already_qualified(clean_user: str, clean_domain: str) -> bool:
    return (
        not clean_user
        or not clean_domain
        or '@' in clean_user
        or '\\' in clean_user
    )


def _upn_login(clean_user: str, clean_domain: str) -> str:
    return f'{clean_user}@{clean_domain}'


def _windows_login(clean_user: str, clean_domain: str) -> str:
    if '.' in clean_domain:
        return _upn_login(clean_user, clean_domain)
    return f'{clean_domain}\\{clean_user}'


def _username_qualifier(mapper_cls, mapping: Optional[ChangerMapping]):
    if mapping is not None and mapping.record_type == RecordType.PAM_DIRECTORY.value:
        return _upn_login
    if mapping is None or mapper_cls.is_windows_mapping(mapping):
        return _windows_login
    return None


def _effective_host(mapping: ChangerMapping, domain: str, host: str) -> str:
    if mapping.record_type == RecordType.PAM_DIRECTORY.value:
        return domain or host
    return host


def _resource_users(
    pam_user: Dict[str, Any],
    admin_user: Optional[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    if admin_user is None or admin_user['title'] == pam_user['title']:
        return [pam_user]
    return [pam_user, admin_user]


def _normalize_acl(
    resource: Dict[str, Any],
    index: int,
) -> Tuple[Any, ...]:
    """Return a canonical ACL tuple, or a unique fail-closed sentinel."""
    preset = resource.get(_SOURCE_ACL)
    if isinstance(preset, (tuple, list)) and preset:
        try:
            return tuple(sorted(set(preset)))
        except TypeError:
            pass
    return (('unmapped', index),)


def _resource_merge_key(
    resource: Dict[str, Any],
    index: int,
) -> Tuple[Any, ...]:
    host_key = (resource.get('host') or '').strip().casefold()
    if not host_key:
        return (index,)
    pam_settings = resource.get('pam_settings')
    options = pam_settings.get('options') if isinstance(pam_settings, dict) else None
    connections = options.get('connections') if isinstance(options, dict) else None
    return (
        resource.get('type'),
        host_key,
        str(resource.get('port') or ''),
        resource.get('folder_path'),
        resource[_SOURCE_ACL],
        connections,
    )


def _resource_secret_ids(resource: Dict[str, Any]) -> List[int]:
    collected: List[int] = []
    raw_ids = resource.get(_SOURCE_SECRET_IDS)
    if isinstance(raw_ids, (list, tuple, set)):
        collected.extend(
            secret_id
            for secret_id in (parse_positive_int(value) for value in raw_ids)
            if secret_id is not None
        )
    secret_id = parse_positive_int(resource.get(_SOURCE_SECRET_ID))
    if secret_id is not None and secret_id not in collected:
        collected.append(secret_id)
    return collected


def _store_secret_ids(resource: Dict[str, Any], secret_ids: List[int]) -> None:
    unique_ids = list(dict.fromkeys(secret_ids))
    if unique_ids:
        resource[_SOURCE_SECRET_IDS] = unique_ids


def _user_title_keys(resource: Dict[str, Any]) -> Set[str]:
    return {
        str(user.get('title') or '').casefold()
        for user in resource.get('users') or []
        if user.get('title')
    }


def _append_user_if_new(
    existing_users: List[Dict[str, Any]],
    seen_titles: Set[str],
    user: Dict[str, Any],
) -> None:
    title_key = str(user.get('title') or '').casefold()
    if title_key and title_key in seen_titles:
        return
    if title_key:
        seen_titles.add(title_key)
    existing_users.append(user)


def _append_new_users(
    existing: Dict[str, Any],
    resource: Dict[str, Any],
    seen_titles: Set[str],
) -> None:
    existing_users = existing.setdefault('users', [])
    for user in resource.get('users') or []:
        _append_user_if_new(existing_users, seen_titles, user)


def _rotation_enabled(user: Dict[str, Any]) -> bool:
    rotation_settings = user.get('rotation_settings') or {}
    return rotation_settings.get('enabled') == FeatureMode.ON.value


def _apply_merged_rotation(resource: Dict[str, Any]) -> None:
    options = (resource.get('pam_settings') or {}).get('options')
    if options is None:
        return
    has_enabled_rotation = any(
        _rotation_enabled(user) for user in resource.get('users') or []
    )
    options['rotation'] = (
        FeatureMode.ON.value if has_enabled_rotation else FeatureMode.OFF.value
    )


class SecretMapper:
    """Transforms Delinea secrets into Keeper ``pam project import`` records."""

    def __init__(
        self,
        client: SecretServerClient,
        resolver: SecretPolicyResolver,
        crosswalk: Crosswalk,
        rotation_mapper: RotationMapper,
        launcher_mapper: LauncherMapper,
        findings: FindingCollector,
    ) -> None:
        self._client = client
        self._resolver = resolver
        self._rotation_mapper = rotation_mapper
        self._launcher_mapper = launcher_mapper
        self._findings = findings
        self._titles_by_id: Dict[int, str] = {}
        self._used_titles: Set[str] = set()
        self._resource_customizers: Dict[str, _ResourceCustomizer] = {
            RecordType.PAM_DIRECTORY.value: self._customize_directory_resource,
            RecordType.PAM_MACHINE.value: self._customize_machine_resource,
            RecordType.PAM_DATABASE.value: self._customize_database_resource,
        }

    def map_secret(
        self,
        secret: Dict[str, Any],
        folder_name: str,
    ) -> MappedSecret:
        """Map one Delinea secret into a PAM resource or fallback login record.

        Args:
            secret: Delinea secret detail dict.
            folder_name: Target Keeper shared folder name.

        Returns:
            ``MappedSecret`` containing either ``resource`` or ``login_record``.
        """
        secret_id = parse_positive_int(secret.get('id')) or 0
        secret_name = str(secret.get('name') or secret_id)
        settings = self._client.get_secret_settings(secret_id)
        unreadable = getattr(self._client, 'unreadable_entities', ()) or ()
        settings_unreadable = (
            settings is None and ('secret_settings', secret_id) in unreadable
        )
        policy, policy_unreadable = self._resolver.resolve_policy_with_status(secret)
        policy = policy or {}
        rotation = self._rotation_mapper.resolve_policy(
            secret, settings, policy=policy
        )
        mapping = rotation.mapping
        record_title = self.allocate_unique_title(secret_id, secret_name)

        if mapping is None or mapping.record_type == RecordType.LOGIN.value:
            return self._map_as_login(
                secret,
                record_title,
                folder_name,
                rotation=rotation,
            )

        return self._map_as_pam_resource(
            secret,
            record_title,
            folder_name,
            settings=settings,
            policy=policy,
            rotation=rotation,
            mapping=mapping,
            settings_unreadable=settings_unreadable,
            policy_unreadable=policy_unreadable,
        )

    def map_reference_user(self, secret: Dict[str, Any]) -> Dict[str, Any]:
        """Build a top-level ``pamUser`` for a connect-as reference secret."""
        secret_id = parse_positive_int(secret.get('id')) or 0
        secret_name = str(secret.get('name') or secret_id)
        title = self.allocate_unique_title(secret_id, secret_name)
        return self._build_pam_user(secret, title)

    def allocate_unique_title(self, secret_id: int, raw_name: str) -> str:
        """Allocate a stable, case-insensitively unique title for a secret."""
        if secret_id > 0 and secret_id in self._titles_by_id:
            return self._titles_by_id[secret_id]
        candidate = raw_name
        if candidate.casefold() in self._used_titles:
            base = f'{raw_name} #{secret_id}' if secret_id > 0 else raw_name
            candidate = base
            counter = 2
            while candidate.casefold() in self._used_titles:
                candidate = f'{base} ({counter})'
                counter += 1
        if secret_id > 0:
            self._titles_by_id[secret_id] = candidate
        self._used_titles.add(candidate.casefold())
        return candidate

    def stamp_resource_acl(
        self,
        resource: Dict[str, Any],
        secret: Dict[str, Any],
        secret_rows: Optional[List[Any]],
        folder_rows: Optional[List[Any]],
    ) -> None:
        """Attach the effective secret ACL used later to decide resource merges."""
        rows, from_folder = PermissionMapper.select_effective_secret_permission_rows(
            secret, secret_rows, folder_rows,
        )
        acl = PermissionMapper.build_secret_acl_key(
            rows, include_folder_roles=from_folder,
        )
        if acl:
            resource[_SOURCE_ACL] = acl
            return
        resource.pop(_SOURCE_ACL, None)

    def merge_resources(
        self,
        resources: List[Dict[str, Any]],
        secret_grants: Optional[List[Any]] = None,
    ) -> List[Dict[str, Any]]:
        """Combine resources on one host only when their effective ACLs match.

        A secret whose grants differ stays its own resource, with its own
        connection and its own users. Missing or unparseable ACLs fail closed
        and never merge. Does not mutate caller-owned resource dictionaries.
        Deduplicates nested users by casefolded title and recomputes
        ``pam_settings.options.rotation``. When ``secret_grants`` is provided,
        each grant's ``resource_title`` is updated in place by source secret ID
        (or cleared with a finding when unmatched or ambiguous).

        Args:
            resources: List of mapped resource dictionaries.
            secret_grants: Optional list of secret grants updated in place.

        Returns:
            New list of merged resource dictionaries.
        """
        merged = self._merge_by_acl(resources)
        result = self._deduplicate_titles(merged)
        self._point_secret_grants(result, secret_grants)
        for resource in result:
            for key in (_SOURCE_ACL, _SOURCE_SECRET_ID, _SOURCE_SECRET_IDS):
                resource.pop(key, None)
        return result

    def _merge_by_acl(
        self,
        resources: List[Dict[str, Any]],
    ) -> Dict[Tuple[Any, ...], Dict[str, Any]]:
        """Group resources by ACL, combining those with matching ACLs."""
        merged: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
        seen_titles: Dict[Tuple[Any, ...], Set[str]] = defaultdict(set)
        for index, resource in enumerate(resources):
            cloned = copy.deepcopy(resource)
            cloned[_SOURCE_ACL] = _normalize_acl(cloned, index)
            _store_secret_ids(cloned, _resource_secret_ids(cloned))
            self._absorb_resource(merged, seen_titles, cloned, index)
        return merged

    def _deduplicate_titles(
        self,
        merged: Dict[Tuple[Any, ...], Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """Ensure unique titles per folder while keeping source IDs for grant routing."""
        result = []
        used_titles_by_folder: Dict[str, Set[str]] = defaultdict(set)
        for resource in merged.values():
            _apply_merged_rotation(resource)
            folder_key = str(resource.get('folder_path') or '').strip().casefold()
            used_resource_titles = used_titles_by_folder[folder_key]
            title = self._get_unique_title(resource, used_resource_titles)
            used_resource_titles.add(title.strip().casefold())
            result.append(resource)
        return result

    def _get_unique_title(
        self,
        resource: Dict[str, Any],
        used_resource_titles: Set[str],
    ) -> str:
        """Generate unique title for resource within its folder scope."""
        title = str(resource.get('title') or '').strip()
        if title and title.casefold() not in used_resource_titles:
            return title
        user_title = next(
            (str(u.get('title')).strip() for u in resource.get('users') or [] if u.get('title')),
            '',
        )
        base = f'{title} - {user_title}' if title and user_title else (title or user_title or 'resource')
        candidate = base
        counter = 2
        while candidate.strip().casefold() in used_resource_titles:
            candidate = f'{base} ({counter})'
            counter += 1
        resource['title'] = candidate
        return candidate

    def _point_secret_grants(
        self,
        resources: List[Dict[str, Any]],
        secret_grants: Optional[List[Any]],
    ) -> None:
        """Point each secret grant at the unique resource that holds that secret."""
        if not secret_grants:
            return
        title_by_secret_id: Dict[int, str] = {}
        ambiguous_secret_ids: Set[int] = set()
        for resource in resources:
            resource_title = str(resource.get('title') or '')
            if not resource_title:
                continue
            for secret_id in _resource_secret_ids(resource):
                if secret_id in ambiguous_secret_ids:
                    continue
                existing_title = title_by_secret_id.get(secret_id)
                if existing_title is not None:
                    ambiguous_secret_ids.add(secret_id)
                    title_by_secret_id.pop(secret_id, None)
                    self._findings.add(
                        FindingCategory.SECRET_PERMISSION.value,
                        f'secret {secret_id}',
                        'Matched multiple resources after merge; resource grant cleared',
                    )
                    continue
                title_by_secret_id[secret_id] = resource_title
        for grant in secret_grants:
            secret_id = parse_positive_int(getattr(grant, 'secret_id', None))
            resource_title = title_by_secret_id.get(secret_id or 0)
            if resource_title:
                grant.resource_title = resource_title
            elif getattr(grant, 'resource_title', ''):
                grant.resource_title = ''
                label = str(getattr(grant, 'record_title', '') or secret_id or 'unknown')
                self._findings.add(
                    FindingCategory.SECRET_PERMISSION.value,
                    label,
                    'Could not match grant to a unique merged resource; resource grant cleared',
                )

    def _absorb_resource(
        self,
        merged: Dict[Tuple[Any, ...], Dict[str, Any]],
        seen_titles: Dict[Tuple[Any, ...], Set[str]],
        resource: Dict[str, Any],
        index: int,
    ) -> None:
        merge_key = _resource_merge_key(resource, index)
        if merge_key not in merged:
            merged[merge_key] = resource
            seen_titles[merge_key].update(_user_title_keys(resource))
            return
        existing = merged[merge_key]
        self._record_admin_conflict(existing, resource)
        _append_new_users(existing, resource, seen_titles[merge_key])
        _store_secret_ids(
            existing,
            _resource_secret_ids(existing) + _resource_secret_ids(resource),
        )

    @staticmethod
    def get_item_value(
        secret: Dict[str, Any],
        slugs: frozenset[str],
    ) -> str:
        """Return the first non-empty ``itemValue`` matching any slug."""
        values = (
            _item_value_for_slugs(item, slugs)
            for item in secret.get('items') or []
        )
        return next((value for value in values if value), '')

    @staticmethod
    def normalize_domain_username(
        domain: str,
        username: str,
    ) -> Tuple[str, str]:
        """Split ``DOMAIN\\user`` packed into either the domain or username."""
        clean_domain, clean_user = _split_packed_domain(
            (domain or '').strip(), (username or '').strip(),
        )
        return _split_packed_username(clean_domain, clean_user)

    @classmethod
    def qualify_username(
        cls,
        username: str,
        domain: str,
        mapping: Optional[ChangerMapping],
    ) -> str:
        """Domain-qualify bare usernames for AD, Windows, and reference users."""
        clean_user = (username or '').strip()
        clean_domain = (domain or '').strip()
        if _username_already_qualified(clean_user, clean_domain):
            return clean_user
        qualifier = _username_qualifier(cls, mapping)
        return qualifier(clean_user, clean_domain) if qualifier else clean_user

    @staticmethod
    def is_windows_mapping(mapping: ChangerMapping) -> bool:
        """Return True when a mapping targets a Windows / RDP endpoint."""
        return (
            (mapping.operating_system or '').casefold() == 'windows'
            or (mapping.protocol or '').casefold() == 'rdp'
        )

    def _map_as_login(
        self,
        secret: Dict[str, Any],
        record_title: str,
        folder_name: str,
        *,
        rotation: RotationPolicy,
    ) -> MappedSecret:
        secret_id = rotation.secret_id
        secret_name = str(secret.get('name') or secret_id)
        mapping = rotation.mapping
        if mapping is None:
            self._findings.add(
                FindingCategory.PASSWORD_CHANGER.value,
                rotation.changer_name or secret_name,
                'No Keeper mapping; imported as a login',
            )
        raw_user = self.get_item_value(secret, LOGIN_SLUGS)
        domain, username = self.normalize_domain_username(
            self.get_item_value(secret, DOMAIN_SLUGS), raw_user
        )
        if domain and username:
            login = f'{domain}\\{username}'
        else:
            login = username or domain
        record: Dict[str, Any] = {
            'type': RecordType.LOGIN.value,
            'title': record_title,
            'login': login,
            'password': self.get_item_value(secret, PASSWORD_SLUGS),
            'folder_path': build_users_folder_path(folder_name),
        }
        url = self.get_item_value(secret, URL_SLUGS)
        if url:
            record['url'] = url
        return MappedSecret(
            secret_id=secret_id,
            title=record_title,
            rotation=rotation,
            mapping=mapping,
            login_record=record,
        )

    def _map_as_pam_resource(
        self,
        secret: Dict[str, Any],
        record_title: str,
        folder_name: str,
        *,
        settings: Optional[Dict[str, Any]],
        policy: Optional[Dict[str, Any]],
        rotation: RotationPolicy,
        mapping: ChangerMapping,
        settings_unreadable: bool = False,
        policy_unreadable: bool = False,
    ) -> MappedSecret:
        secret_id = rotation.secret_id
        secret_name = str(secret.get('name') or secret_id)
        domain = self._secret_domain(secret)
        host = self.get_item_value(secret, HOST_SLUGS)
        secret_port = self.get_item_value(secret, PORT_SLUGS)
        effective_host = _effective_host(mapping, domain, host)
        self._note_missing_host(effective_host, secret_name)
        pam_user = self._build_pam_user(
            secret, record_title, mapping=mapping,
            folder_name=folder_name, rotation=rotation,
        )
        launch_title, reference_ids = self._resolve_launch_credentials(
            secret, secret_id, record_title, settings, policy
        )
        admin_title, admin_user = self._resolve_admin_credentials(
            secret_id, record_title, folder_name, rotation, mapping
        )
        resource = self._resource_record(
            mapping, effective_host, secret_name, secret_port,
            folder_name, _resource_users(pam_user, admin_user),
            secret_id=secret_id,
        )
        connection_mapping = self._customize_resource(
            resource, mapping, domain, secret_port, secret_name,
        )
        self._attach_pam_settings(
            resource, secret, settings, policy, connection_mapping,
            rotation, launch_title, admin_title,
            settings_unreadable=settings_unreadable,
            policy_unreadable=policy_unreadable,
        )
        return MappedSecret(
            secret_id=secret_id,
            title=record_title,
            rotation=rotation,
            mapping=mapping,
            resource=resource,
            reference_secret_ids=reference_ids,
        )

    def _secret_domain(self, secret: Dict[str, Any]) -> str:
        domain, _username = self.normalize_domain_username(
            self.get_item_value(secret, DOMAIN_SLUGS),
            self.get_item_value(secret, LOGIN_SLUGS),
        )
        return domain

    def _note_missing_host(self, effective_host: str, secret_name: str) -> None:
        if effective_host:
            return
        self._findings.add(
            FindingCategory.HOST.value,
            secret_name,
            'No host field; the resource cannot be connected',
        )

    def _resource_record(
        self,
        mapping: ChangerMapping,
        effective_host: str,
        secret_name: str,
        secret_port: str,
        folder_name: str,
        users: List[Dict[str, Any]],
        *,
        secret_id: int = 0,
    ) -> Dict[str, Any]:
        resource = {
            'type': mapping.record_type,
            'title': effective_host or secret_name,
            'host': effective_host,
            'port': secret_port or mapping.port or '',
            'folder_path': build_resources_folder_path(folder_name),
            'users': users,
        }
        if secret_id > 0:
            resource[_SOURCE_SECRET_ID] = secret_id
        return resource

    def _customize_resource(
        self,
        resource: Dict[str, Any],
        mapping: ChangerMapping,
        domain: str,
        secret_port: str,
        secret_name: str,
    ) -> ChangerMapping:
        customizer = self._resource_customizers.get(mapping.record_type)
        if customizer is None:
            return mapping
        return customizer(resource, mapping, domain, secret_port, secret_name)

    def _attach_pam_settings(
        self,
        resource: Dict[str, Any],
        secret: Dict[str, Any],
        settings: Optional[Dict[str, Any]],
        policy: Optional[Dict[str, Any]],
        connection_mapping: ChangerMapping,
        rotation: RotationPolicy,
        launch_title: str,
        admin_title: str,
        *,
        settings_unreadable: bool = False,
        policy_unreadable: bool = False,
    ) -> None:
        pam_settings = self._launcher_mapper.build_pam_settings(
            secret,
            settings,
            policy,
            connection_mapping,
            rotation.state is RotationState.ENABLED,
            launch_title,
            admin_title,
            settings_unreadable=settings_unreadable,
            policy_unreadable=policy_unreadable,
        )
        if pam_settings:
            resource['pam_settings'] = pam_settings

    def _customize_directory_resource(
        self,
        resource: Dict[str, Any],
        mapping: ChangerMapping,
        domain: str,
        secret_port: str,
        secret_name: str,
    ) -> ChangerMapping:
        resolved_host = resource['host'] or domain or secret_name
        resource['host'] = resolved_host
        resource['title'] = resolved_host
        if mapping.directory_type:
            resource['directory_type'] = mapping.directory_type
        if domain or resource['host']:
            resource['domain_name'] = domain or resource['host']
        port = secret_port or mapping.port or DEFAULT_LDAPS_PORT
        resource['port'] = port
        resource['use_ssl'] = str(port) == DEFAULT_LDAPS_PORT
        if mapping.directory_type == 'active_directory' and not mapping.protocol:
            return replace(mapping, protocol='rdp', port=DEFAULT_RDP_PORT)
        return mapping

    def _customize_machine_resource(
        self,
        resource: Dict[str, Any],
        mapping: ChangerMapping,
        domain: str,
        secret_port: str,
        _secret_name: str,
    ) -> ChangerMapping:
        if domain:
            resource['domain_name'] = domain
        if self.is_windows_mapping(mapping):
            session_port = (
                secret_port or mapping.connection_port or DEFAULT_RDP_PORT
            )
            # Respect crosswalk/tenant management port; default to WinRM TLS.
            resource['port'] = mapping.port or DEFAULT_WINRM_TLS_PORT
            resource['ssl_verification'] = True
            if mapping.operating_system:
                resource['operating_system'] = (
                    'Windows'
                    if mapping.operating_system.casefold() == 'windows'
                    else mapping.operating_system
                )
            return replace(mapping, port='', connection_port=session_port)
        if mapping.operating_system:
            resource['operating_system'] = mapping.operating_system
        if secret_port:
            return replace(mapping, port=secret_port)
        return mapping

    @staticmethod
    def _customize_database_resource(
        resource: Dict[str, Any],
        mapping: ChangerMapping,
        domain: str,
        secret_port: str,
        _secret_name: str,
    ) -> ChangerMapping:
        if mapping.database_type:
            resource['database_type'] = mapping.database_type
        if domain:
            resource['domain_name'] = domain
        if secret_port:
            return replace(mapping, port=secret_port)
        return mapping

    def _build_pam_user(
        self,
        secret: Dict[str, Any],
        title: str,
        mapping: Optional[ChangerMapping] = None,
        folder_name: Optional[str] = None,
        rotation: Optional[RotationPolicy] = None,
    ) -> Dict[str, Any]:
        raw_user = self.get_item_value(secret, LOGIN_SLUGS)
        password = self.get_item_value(secret, PASSWORD_SLUGS)
        private_key = self.get_item_value(secret, PRIVATE_KEY_SLUGS)
        domain, username = self.normalize_domain_username(
            self.get_item_value(secret, DOMAIN_SLUGS), raw_user
        )
        qualified_login = self.qualify_username(username, domain, mapping)

        user: Dict[str, Any] = {
            'type': RecordType.PAM_USER.value,
            'title': title,
            'login': qualified_login,
            'password': password,
        }
        if folder_name:
            user['folder_path'] = build_users_folder_path(folder_name)
        if private_key:
            user['private_pem_key'] = private_key
        if password or private_key:
            user['managed'] = True

        distinguished_name = self.get_item_value(
            secret, DISTINGUISHED_NAME_SLUGS
        )
        if distinguished_name:
            user['distinguished_name'] = distinguished_name
        if mapping and mapping.record_type == RecordType.PAM_DATABASE.value:
            database_name = self.get_item_value(secret, DATABASE_SLUGS)
            if database_name:
                user['connect_database'] = database_name

        if rotation is not None:
            rotation_settings = RotationMapper.build_rotation_settings(
                rotation, mapping
            )
            if rotation_settings:
                user['rotation_settings'] = rotation_settings
        return user

    def _resolve_launch_credentials(
        self,
        secret: Dict[str, Any],
        secret_id: int,
        default_title: str,
        settings: Optional[Dict[str, Any]],
        policy: Optional[Dict[str, Any]],
    ) -> Tuple[str, Set[int]]:
        connect_as_id = self._launcher_mapper.resolve_connect_as_secret_id(
            secret, settings, policy
        )
        if not connect_as_id or connect_as_id == secret_id:
            return default_title, set()
        launch_name = self._fetch_secret_name(connect_as_id)
        return self.allocate_unique_title(connect_as_id, launch_name), {
            connect_as_id
        }

    def _resolve_admin_credentials(
        self,
        secret_id: int,
        default_title: str,
        folder_name: str,
        rotation: RotationPolicy,
        mapping: ChangerMapping,
    ) -> Tuple[str, Optional[Dict[str, Any]]]:
        admin_id = rotation.admin_secret_id
        if not admin_id or admin_id == secret_id:
            return default_title, None
        admin_secret = self._client.get_secret(admin_id)
        if not isinstance(admin_secret, dict):
            self._findings.add(
                FindingCategory.ADMIN_CREDENTIALS.value,
                str(admin_id),
                'Could not be read',
            )
            return '', None

        admin_title = self.allocate_unique_title(
            admin_id, str(admin_secret.get('name') or admin_id)
        )
        admin_user = self._build_pam_user(
            admin_secret,
            admin_title,
            mapping=mapping,
            folder_name=folder_name,
        )
        return admin_title, admin_user

    def _fetch_secret_name(self, secret_id: int) -> str:
        secret = self._client.get_secret(secret_id)
        if isinstance(secret, dict) and secret.get('name'):
            return str(secret['name'])
        return f'Secret {secret_id}'

    def _record_admin_conflict(
        self,
        kept_resource: Dict[str, Any],
        discarded_resource: Dict[str, Any],
    ) -> None:
        kept_conn = (kept_resource.get('pam_settings') or {}).get(
            'connection'
        ) or {}
        new_conn = (discarded_resource.get('pam_settings') or {}).get(
            'connection'
        ) or {}
        kept_admin = kept_conn.get('administrative_credentials')
        new_admin = new_conn.get('administrative_credentials')
        if kept_admin and new_admin and kept_admin != new_admin:
            title = str(
                kept_resource.get('title') or kept_resource.get('host') or ''
            )
            self._findings.add(
                FindingCategory.ADMIN_CREDENTIALS.value,
                title,
                f'Kept "{kept_admin}"; discarded "{new_admin}" '
                'when merging resources',
            )
