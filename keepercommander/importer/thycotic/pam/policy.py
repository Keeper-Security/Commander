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
"""Delinea Secret Policy lookup and precedence resolution."""

from __future__ import annotations

from typing import Any, Dict, Optional, Protocol, Tuple

from .constants import PolicyApplyType, PolicySource
from .parsers import parse_positive_int, parse_yes_no_preference


class PolicyClient(Protocol):
    """Minimal client contract required by ``SecretPolicyResolver``."""

    def get_folder(self, folder_id: int) -> Optional[Dict[str, Any]]:
        """Fetch folder metadata by ID."""

    def get_secret_policy(self, policy_id: int) -> Optional[Dict[str, Any]]:
        """Fetch a normalized secret policy detail payload by ID."""


class SecretPolicyResolver:
    """Resolves the governing Secret Policy and effective item values.

    Precedence order (highest to lowest):
      1. Policy item with ``policyApplyType == 'Enforced'``.
      2. Explicit value configured on the secret.
      3. Policy item with ``policyApplyType == 'Default'``.
      4. Caller-supplied template fallback.
    """

    def __init__(self, client: PolicyClient) -> None:
        self._client = client
        self._folder_policy_cache: Dict[int, Optional[int]] = {}

    def resolve_policy_for_secret(
        self,
        secret: Any,
    ) -> Optional[Dict[str, Any]]:
        """Return the normalized secret policy governing ``secret``.

        Args:
            secret: Delinea secret detail dictionary.

        Returns:
            Policy payload dictionary, or None if no policy applies.
        """
        policy, _unreadable = self.resolve_policy_with_status(secret)
        return policy

    def resolve_policy_with_status(
        self,
        secret: Any,
    ) -> Tuple[Optional[Dict[str, Any]], bool]:
        """Return ``(policy, unreadable)`` for the policy governing ``secret``."""
        if not isinstance(secret, dict):
            return None, False
        if parse_yes_no_preference(secret.get('enableInheritSecretPolicy')) is True:
            folder_id = parse_positive_int(secret.get('folderId'))
            if folder_id is None:
                return None, False
            policy_id, folder_unreadable = self._resolve_folder_policy_id_with_status(
                folder_id
            )
            if folder_unreadable:
                return None, True
        else:
            policy_id = parse_positive_int(secret.get('secretPolicyId'))

        if policy_id is None:
            return None, False
        policy = self._client.get_secret_policy(policy_id)
        if not isinstance(policy, dict):
            return None, True
        return policy, False

    def resolve_folder_policy_id(self, folder_id: int) -> Optional[int]:
        """Walk parent folders to find the effective policy ID for a folder.

        Results are memoized for every visited folder along the walk.

        Args:
            folder_id: Starting Delinea folder ID.

        Returns:
            Effective policy ID, or None if none is assigned.
        """
        policy_id, _unreadable = self._resolve_folder_policy_id_with_status(folder_id)
        return policy_id

    def _resolve_folder_policy_id_with_status(
        self,
        folder_id: int,
    ) -> Tuple[Optional[int], bool]:
        if folder_id in self._folder_policy_cache:
            return self._folder_policy_cache[folder_id], False

        visited: list[int] = []
        seen: set[int] = set()
        current: Optional[int] = folder_id
        resolved: Optional[int] = None

        while current is not None and current not in seen:
            if current in self._folder_policy_cache:
                resolved = self._folder_policy_cache[current]
                break
            seen.add(current)
            visited.append(current)
            folder = self._client.get_folder(current)
            if not isinstance(folder, dict):
                # A 5xx and a 404 both come back as None. Caching that as
                # "no policy" would hide the policy for the rest of the run.
                return None, True
            if parse_yes_no_preference(folder.get('inheritSecretPolicy')) is True:
                current = parse_positive_int(folder.get('parentFolderId'))
                continue
            resolved = parse_positive_int(folder.get('secretPolicyId'))
            break

        for visited_id in visited:
            self._folder_policy_cache[visited_id] = resolved
        return resolved, False

    @staticmethod
    def resolve_effective_value(
        secret_value: Any,
        policy_item: Any,
        template_value: Any = None,
    ) -> Tuple[Any, PolicySource]:
        """Apply Delinea policy precedence to a single setting.

        Args:
            secret_value: Setting value on the secret itself (or None).
            policy_item: ``SecretPolicyItemOf*`` dict from the policy payload.
            template_value: Optional fallback value from the secret template.

        Returns:
            Tuple of ``(effective_value, source)``.
        """
        apply_type = PolicyApplyType.NOT_SET.value
        policy_value = None
        if isinstance(policy_item, dict):
            apply_type = (
                policy_item.get('policyApplyType')
                or PolicyApplyType.NOT_SET.value
            )
            policy_value = policy_item.get('value')

        if apply_type == PolicyApplyType.ENFORCED.value:
            return policy_value, PolicySource.POLICY_ENFORCED
        if secret_value is not None:
            return secret_value, PolicySource.SECRET
        if apply_type == PolicyApplyType.DEFAULT.value:
            return policy_value, PolicySource.POLICY_DEFAULT
        return template_value, PolicySource.TEMPLATE

    @classmethod
    def resolve_policy_group_item(
        cls,
        secret_value: Any,
        policy: Optional[Dict[str, Any]],
        group_name: str,
        item_name: str,
        template_value: Any = None,
    ) -> Tuple[Any, PolicySource]:
        """Resolve ``policy[group_name][item_name]`` against ``secret_value``.

        Args:
            secret_value: Value from the secret itself.
            policy: Normalized secret policy detail dict or None.
            group_name: Policy section key (e.g. ``rpcItems``).
            item_name: Setting key inside the section.
            template_value: Optional template fallback.

        Returns:
            Tuple of ``(effective_value, source)``.
        """
        group = policy.get(group_name) if isinstance(policy, dict) else None
        policy_item = group.get(item_name) if isinstance(group, dict) else None
        return cls.resolve_effective_value(
            secret_value, policy_item, template_value
        )
