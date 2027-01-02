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
"""Maps Delinea launcher and session recording settings to Keeper pam_settings."""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from .constants import (
    CONNECT_AS_LAUNCHER_TYPES,
    FeatureMode,
    FindingCategory,
    PAM_RESOURCE_TYPES,
    PolicySource,
    SSH_COMMAND_RESTRICTIONS_ACTION,
    SSH_COMMAND_RESTRICTIONS_UNVERIFIED_ACTION,
    SSH_RESTRICTION_KEYS,
    SSH_RESTRICTION_POLICY_GROUP,
    SSH_RESTRICTION_POLICY_ITEM,
)
from .models import ChangerMapping, FindingCollector
from .parsers import parse_positive_int, parse_yes_no_preference
from .policy import SecretPolicyResolver

_UNSUPPORTED_RDP_OPTIONS = (
    ('allowDrives', 'drive redirection'),
    ('allowPrinters', 'printer redirection'),
    ('allowSmartCards', 'smart card redirection'),
)


class LauncherMapper:
    """Translates Delinea launcher and session settings into ``pam_settings``."""

    def __init__(self, findings: FindingCollector) -> None:
        self._findings = findings

    def build_pam_settings(
        self,
        secret: Dict[str, Any],
        settings: Optional[Dict[str, Any]],
        policy: Optional[Dict[str, Any]],
        mapping: ChangerMapping,
        rotation_enabled: bool,
        launch_title: str,
        admin_title: str,
        *,
        settings_unreadable: bool = False,
        policy_unreadable: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """Build the ``pam_settings`` payload for a PAM resource record.

        Args:
            secret: Delinea secret detail dict.
            settings: Payload from ``/v1/secrets/{id}/settings`` or None.
            policy: Governing normalized secret policy dict or None.
            mapping: Resolved crosswalk mapping for connection details.
            rotation_enabled: Whether password rotation is enabled.
            launch_title: Keeper ``pamUser`` title for connection launch.
            admin_title: Keeper ``pamUser`` title for administrative rotation.

        Returns:
            ``pam_settings`` dictionary, or None for non-PAM record types.
        """
        if mapping.record_type not in PAM_RESOURCE_TYPES:
            return None

        recording = self.is_session_recording_enabled(secret, policy)
        on = FeatureMode.ON.value
        off = FeatureMode.OFF.value
        connections_enabled = bool(mapping.protocol)
        if (mapping.protocol or '').strip().casefold() == 'ssh':
            restriction_source = self._resolve_ssh_command_restriction_source(
                secret, settings, policy
            )
            if restriction_source is not None:
                connections_enabled = False
                self._record_ssh_command_restrictions(secret, restriction_source)
            elif settings_unreadable or policy_unreadable:
                connections_enabled = False
                self._record_ssh_command_restrictions_unverified(
                    secret,
                    settings_unreadable=settings_unreadable,
                    policy_unreadable=policy_unreadable,
                )
        options = {
            'rotation': on if rotation_enabled else off,
            'connections': on if connections_enabled else off,
            'tunneling': off,
            'graphical_session_recording': on if recording else off,
            'text_session_recording': (
                on if recording and mapping.protocol != 'rdp' else off
            ),
        }

        connection = self._build_connection_block(
            settings, policy, mapping, launch_title, admin_title
        )
        result: Dict[str, Any] = {'options': options}
        if connection:
            result['connection'] = connection
        return result

    def _build_connection_block(
        self,
        settings: Optional[Dict[str, Any]],
        policy: Optional[Dict[str, Any]],
        mapping: ChangerMapping,
        launch_title: str,
        admin_title: str,
    ) -> Dict[str, Any]:
        if not mapping.protocol:
            return {}
        connection: Dict[str, Any] = {
            'protocol': mapping.protocol,
            'port': mapping.connection_port or mapping.port,
        }
        if mapping.protocol == 'rdp':
            connection.update(self.build_rdp_options(settings, policy))
        if launch_title:
            connection['launch_credentials'] = launch_title
        if admin_title:
            connection['administrative_credentials'] = admin_title
        return connection

    def is_session_recording_enabled(
        self,
        secret: Optional[Dict[str, Any]],
        policy: Optional[Dict[str, Any]],
    ) -> bool:
        """Determine whether session recording is effectively enabled."""
        secret_dict = secret or {}
        enabled, _ = SecretPolicyResolver.resolve_policy_group_item(
            secret_dict.get('sessionRecordingEnabled'),
            policy,
            'securityItems',
            'isSessionRecordingEnabled',
        )
        return bool(enabled)

    def _resolve_ssh_command_restriction_source(
        self,
        secret: Optional[Dict[str, Any]],
        settings: Optional[Dict[str, Any]],
        policy: Optional[Dict[str, Any]],
    ) -> Optional[PolicySource]:
        """Return where SSH command restrictions came from, or None if they are off."""
        secret_dict = secret if isinstance(secret, dict) else {}
        settings_dict = settings if isinstance(settings, dict) else {}
        parsed = [
            parse_yes_no_preference(payload.get(key))
            for payload in (secret_dict, settings_dict)
            for key in SSH_RESTRICTION_KEYS
        ]
        # Fail closed when conflicting aliases or payloads disagree.
        if True in parsed:
            secret_value: Optional[bool] = True
        else:
            secret_value = next((v for v in parsed if v is not None), None)
        restricted, source = SecretPolicyResolver.resolve_policy_group_item(
            secret_value,
            policy,
            SSH_RESTRICTION_POLICY_GROUP,
            SSH_RESTRICTION_POLICY_ITEM,
        )
        parsed_restricted = parse_yes_no_preference(restricted)
        if parsed_restricted is True or (
            parsed_restricted is None and source is PolicySource.POLICY_ENFORCED
        ):
            return source
        return None

    @staticmethod
    def _format_ssh_finding_label(secret_dict: Dict[str, Any]) -> str:
        secret_id = secret_dict.get('id')
        name = secret_dict.get('name')
        if name and secret_id is not None:
            return f'{name} (#{secret_id})'
        return str(name or secret_id)

    def _record_ssh_command_restrictions(
        self,
        secret: Optional[Dict[str, Any]],
        source: PolicySource,
    ) -> None:
        secret_dict = secret if isinstance(secret, dict) else {}
        secret_id = secret_dict.get('id')
        self._findings.add(
            FindingCategory.SESSION_RECORDING.value,
            self._format_ssh_finding_label(secret_dict),
            SSH_COMMAND_RESTRICTIONS_ACTION,
        )
        logging.debug(
            'SSH connections disabled for secret %s: command restrictions from %s',
            secret_id,
            source.value,
        )

    def _record_ssh_command_restrictions_unverified(
        self,
        secret: Optional[Dict[str, Any]],
        *,
        settings_unreadable: bool,
        policy_unreadable: bool,
    ) -> None:
        secret_dict = secret if isinstance(secret, dict) else {}
        secret_id = secret_dict.get('id')
        missing = [
            name
            for name, unreadable in (
                ('settings', settings_unreadable),
                ('policy', policy_unreadable),
            )
            if unreadable
        ]
        self._findings.add(
            FindingCategory.SESSION_RECORDING.value,
            self._format_ssh_finding_label(secret_dict),
            SSH_COMMAND_RESTRICTIONS_UNVERIFIED_ACTION,
        )
        logging.debug(
            'SSH connections disabled for secret %s: command restrictions unverified (%s unreadable)',
            secret_id,
            ', '.join(missing) or 'unknown',
        )

    def build_rdp_options(
        self,
        settings: Optional[Dict[str, Any]],
        policy: Optional[Dict[str, Any]],
    ) -> Dict[str, bool]:
        """Extract Keeper RDP connection options from launcher settings."""
        secret_rdp = (
            settings.get('rdpLauncherSettings')
            if isinstance(settings, dict)
            else None
        )
        policy_item = (
            (policy.get('launcherItems') or {}).get('launcherSettings')
            if isinstance(policy, dict)
            else None
        )
        policy_rdp = (
            policy_item.get('value') if isinstance(policy_item, dict) else None
        )

        def _effective_flag(field_name: str) -> Optional[bool]:
            secret_val = (
                parse_yes_no_preference(secret_rdp.get(field_name))
                if isinstance(secret_rdp, dict)
                else None
            )
            key_policy = (
                {
                    'policyApplyType': policy_item.get('policyApplyType'),
                    'value': parse_yes_no_preference(policy_rdp.get(field_name)),
                }
                if isinstance(policy_item, dict) and isinstance(policy_rdp, dict)
                else None
            )
            val, _ = SecretPolicyResolver.resolve_effective_value(secret_val, key_policy)
            return parse_yes_no_preference(val)

        options: Dict[str, bool] = {}
        if _effective_flag('allowClipboard') is False:
            options['disable_copy'] = True
            options['disable_paste'] = True

        for field_name, label in _UNSUPPORTED_RDP_OPTIONS:
            if _effective_flag(field_name) is True:
                self._findings.add(
                    FindingCategory.RDP_LAUNCHER.value,
                    label,
                    'No Keeper equivalent',
                )
        return options

    def resolve_connect_as_secret_id(
        self,
        secret: Optional[Dict[str, Any]],
        settings: Optional[Dict[str, Any]],
        policy: Optional[Dict[str, Any]],
    ) -> Optional[int]:
        """Resolve the secret ID used by the launcher to authenticate.

        Checks ``sshLauncherSettings`` for both ``ConnectAsSecret`` and
        ``ConnectAsDifferentSecret``, then ``secret.launcherConnectAsSecretId``,
        and applies policy precedence via ``runLauncherUsingSSHKeySecretId``.
        """
        secret_dict = secret or {}
        settings_dict = settings or {}
        ssh_settings = settings_dict.get('sshLauncherSettings')
        chosen_id: Optional[int] = None
        if isinstance(ssh_settings, dict):
            launcher_type = str(ssh_settings.get('launcherType') or '')
            if launcher_type in CONNECT_AS_LAUNCHER_TYPES:
                chosen_id = parse_positive_int(ssh_settings.get('secretId'))
        if chosen_id is None:
            chosen_id = parse_positive_int(
                secret_dict.get('launcherConnectAsSecretId')
            )
        effective_id, _ = SecretPolicyResolver.resolve_policy_group_item(
            chosen_id,
            policy,
            'securityItems',
            'runLauncherUsingSSHKeySecretId',
        )
        return parse_positive_int(effective_id)
