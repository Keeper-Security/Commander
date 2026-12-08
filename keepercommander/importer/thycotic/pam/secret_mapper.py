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
from .policy import SecretPolicyResolver
from .rotation_mapper import RotationMapper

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
        policy = self._resolver.resolve_policy_for_secret(secret) or {}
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

    def merge_resources(
        self,
        resources: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """Combine resources sharing ``(type, host, port, folder_path)``.

        Does not mutate caller-owned resource dictionaries. Deduplicates nested
        users by casefolded title (preventing duplicate privileged accounts
        when multiple secrets share an admin secret) and recomputes
        ``pam_settings.options.rotation``.

        Args:
            resources: List of mapped resource dictionaries.

        Returns:
            New list of merged resource dictionaries.
        """
        merged: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
        seen_titles: Dict[Tuple[Any, ...], Set[str]] = {}

        for resource in resources:
            host_key = (resource.get('host') or '').casefold()
            merge_key: Tuple[Any, ...] = (
                (
                    resource.get('type'),
                    host_key,
                    str(resource.get('port') or ''),
                    resource.get('folder_path'),
                )
                if host_key
                else (id(resource),)
            )
            if merge_key not in merged:
                cloned = copy.deepcopy(resource)
                merged[merge_key] = cloned
                seen_titles[merge_key] = {
                    str(user.get('title') or '').casefold()
                    for user in cloned.get('users') or []
                    if user.get('title')
                }
                continue

            existing = merged[merge_key]
            self._record_admin_conflict(existing, resource)
            existing_users = existing.setdefault('users', [])
            for user in resource.get('users') or []:
                title_key = str(user.get('title') or '').casefold()
                if title_key and title_key in seen_titles[merge_key]:
                    continue
                if title_key:
                    seen_titles[merge_key].add(title_key)
                existing_users.append(copy.deepcopy(user))

        for resource in merged.values():
            options = (resource.get('pam_settings') or {}).get('options')
            if options is None:
                continue
            has_enabled_rotation = any(
                (user.get('rotation_settings') or {}).get('enabled')
                == FeatureMode.ON.value
                for user in resource.get('users') or []
            )
            options['rotation'] = (
                FeatureMode.ON.value
                if has_enabled_rotation
                else FeatureMode.OFF.value
            )
        return list(merged.values())

    @staticmethod
    def get_item_value(
        secret: Dict[str, Any],
        slugs: frozenset[str],
    ) -> str:
        """Return the first non-empty ``itemValue`` matching any slug."""
        for item in secret.get('items') or []:
            if not isinstance(item, dict):
                continue
            if item.get('slug') in slugs and item.get('itemValue'):
                return str(item['itemValue'])
        return ''

    @staticmethod
    def normalize_domain_username(
        domain: str,
        username: str,
    ) -> Tuple[str, str]:
        """Split ``DOMAIN\\user`` packed into either the domain or username."""
        clean_domain = (domain or '').strip()
        clean_user = (username or '').strip()
        if '\\' in clean_domain:
            left, right = (
                part.strip() for part in clean_domain.split('\\', 1)
            )
            if left and right:
                matches_right = clean_user.casefold() in (
                    '',
                    clean_domain.casefold(),
                    right.casefold(),
                    f'{left}\\{right}'.casefold(),
                )
                if matches_right:
                    clean_user = right
                clean_domain = left
        if '\\' in clean_user:
            left, right = (
                part.strip() for part in clean_user.split('\\', 1)
            )
            if left and right:
                if not clean_domain:
                    clean_domain = left
                clean_user = right
        return clean_domain, clean_user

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
        if (
            not clean_user
            or not clean_domain
            or '@' in clean_user
            or '\\' in clean_user
        ):
            return clean_user
        if mapping is not None and (
            mapping.record_type == RecordType.PAM_DIRECTORY.value
        ):
            return f'{clean_user}@{clean_domain}'
        if mapping is None or cls.is_windows_mapping(mapping):
            if '.' in clean_domain:
                return f'{clean_user}@{clean_domain}'
            return f'{clean_domain}\\{clean_user}'
        return clean_user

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
    ) -> MappedSecret:
        secret_id = rotation.secret_id
        secret_name = str(secret.get('name') or secret_id)
        domain, _ = self.normalize_domain_username(
            self.get_item_value(secret, DOMAIN_SLUGS),
            self.get_item_value(secret, LOGIN_SLUGS),
        )
        host = self.get_item_value(secret, HOST_SLUGS)
        secret_port = self.get_item_value(secret, PORT_SLUGS)
        effective_host = (
            (domain or host)
            if mapping.record_type == RecordType.PAM_DIRECTORY.value
            else host
        )
        if not effective_host:
            self._findings.add(
                FindingCategory.HOST.value,
                secret_name,
                'No host field; the resource cannot be connected',
            )

        pam_user = self._build_pam_user(
            secret,
            record_title,
            mapping=mapping,
            folder_name=folder_name,
            rotation=rotation,
        )
        launch_title, reference_ids = self._resolve_launch_credentials(
            secret, secret_id, record_title, settings, policy
        )
        admin_title, admin_user = self._resolve_admin_credentials(
            secret_id, record_title, folder_name, rotation, mapping
        )

        users = [pam_user]
        if admin_user is not None and admin_user['title'] != pam_user['title']:
            users.append(admin_user)

        resource: Dict[str, Any] = {
            'type': mapping.record_type,
            'title': effective_host or secret_name,
            'host': effective_host,
            'port': secret_port or mapping.port or '',
            'folder_path': build_resources_folder_path(folder_name),
            'users': users,
        }
        customizer = self._resource_customizers.get(mapping.record_type)
        connection_mapping = (
            customizer(resource, mapping, domain, secret_port, secret_name)
            if customizer is not None
            else mapping
        )

        pam_settings = self._launcher_mapper.build_pam_settings(
            secret,
            settings,
            policy,
            connection_mapping,
            rotation.state is RotationState.ENABLED,
            launch_title,
            admin_title,
        )
        if pam_settings:
            resource['pam_settings'] = pam_settings

        return MappedSecret(
            secret_id=secret_id,
            title=record_title,
            rotation=rotation,
            mapping=mapping,
            resource=resource,
            reference_secret_ids=reference_ids,
        )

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
