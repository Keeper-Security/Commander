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
"""Canonical Delinea Secret Server to Keeper NSF and classic role mappings."""

from __future__ import annotations

from typing import Dict, Optional, Tuple

from ..nsf_acl import (
    DELINEA_FOLDER_ONLY_TO_NSF,
    DELINEA_SECRET_TO_NSF,
    NSF_ROLE_WEIGHTS,
    _normalize_role,
)
from .constants import NsfRole

# Combined (folder_role, secret_role) -> Keeper NSF folder role for PAM.
# A Keeper folder role cascades to every record and cannot be reduced per
# record, so it never exceeds the Delinea folder role. Any extra secret access
# is granted on each inheriting record instead (see
# ``PermissionMapper.map_inherited_secret_grants``).
DELINEA_PAM_FOLDER_TO_NSF: Dict[Tuple[str, str], str] = {
    ('owner', 'owner'): NsfRole.FULL_MANAGER.value,
    ('owner', 'edit'): NsfRole.CONTENT_SHARE_MANAGER.value,
    ('owner', 'view'): NsfRole.SHARE_MANAGER.value,
    ('owner', 'list'): NsfRole.VIEWER.value,
    ('edit', 'owner'): NsfRole.CONTENT_MANAGER.value,
    ('edit', 'edit'): NsfRole.CONTENT_MANAGER.value,
    ('edit', 'view'): NsfRole.VIEWER.value,
    ('edit', 'list'): NsfRole.VIEWER.value,
    ('add secret', 'owner'): NsfRole.CONTENT_MANAGER.value,
    ('add secret', 'edit'): NsfRole.CONTENT_MANAGER.value,
    ('add secret', 'view'): NsfRole.VIEWER.value,
    ('add secret', 'list'): NsfRole.VIEWER.value,
    ('view', 'owner'): NsfRole.VIEWER.value,
    ('view', 'edit'): NsfRole.VIEWER.value,
    ('view', 'view'): NsfRole.VIEWER.value,
    ('view', 'list'): NsfRole.VIEWER.value,
}

# Keeper NSF role -> classic shared folder flags (manage_users, manage_records).
NSF_TO_CLASSIC_FOLDER_FLAGS: Dict[str, Optional[Tuple[bool, bool]]] = {
    NsfRole.FULL_MANAGER.value: (True, True),
    NsfRole.CONTENT_SHARE_MANAGER.value: (True, True),
    NsfRole.CONTENT_MANAGER.value: (False, True),
    NsfRole.SHARE_MANAGER.value: (True, False),
    NsfRole.VIEWER.value: (False, False),
    NsfRole.REQUESTOR.value: None,
}

# Keeper NSF role -> classic direct record share flags (can_edit, can_share).
NSF_TO_CLASSIC_RECORD_FLAGS: Dict[str, Optional[Tuple[bool, bool]]] = {
    NsfRole.FULL_MANAGER.value: (True, True),
    NsfRole.CONTENT_SHARE_MANAGER.value: (True, True),
    NsfRole.CONTENT_MANAGER.value: (True, False),
    NsfRole.SHARE_MANAGER.value: (False, True),
    NsfRole.VIEWER.value: (False, False),
    NsfRole.REQUESTOR.value: None,
}

_EMPTY_DELINEA_ROLES = frozenset(('', 'none'))


class RoleResolver:
    """Single source of truth for Delinea-to-Keeper role conversion."""

    @staticmethod
    def role_weight(nsf_role: Optional[str]) -> int:
        """Return explicit privilege weight for an NSF role (0 if unknown)."""
        normalized = _normalize_role(nsf_role)
        if not normalized:
            return 0
        return NSF_ROLE_WEIGHTS.get(normalized, 0)

    @staticmethod
    def map_folder_to_nsf(
        folder_role: Optional[str],
        secret_role: Optional[str],
    ) -> Optional[str]:
        """Map Delinea folder + secret permission roles to an NSF folder role.

        When ``secret_role`` is absent or ``None`` (valid in Delinea folder
        ACLs), falls back to the folder-only mapping instead of dropping the
        principal.

        Args:
            folder_role: Delinea ``folderAccessRoleName``.
            secret_role: Delinea ``secretAccessRoleName``.

        Returns:
            Keeper NSF role name, or None when neither role maps.
        """
        if folder_role is not None and not isinstance(folder_role, str):
            return None
        if secret_role is not None and not isinstance(secret_role, str):
            return None
        folder_norm = (folder_role or '').strip().casefold()
        secret_norm = (secret_role or '').strip().casefold()
        if secret_norm in _EMPTY_DELINEA_ROLES:
            return DELINEA_FOLDER_ONLY_TO_NSF.get(folder_norm)
        return DELINEA_PAM_FOLDER_TO_NSF.get((folder_norm, secret_norm))

    @staticmethod
    def map_secret_to_nsf(secret_role: Optional[str]) -> Optional[str]:
        """Map Delinea ``secretAccessRoleName`` to an NSF record role."""
        if not isinstance(secret_role, str):
            return None
        normalized = secret_role.strip().casefold()
        if normalized in _EMPTY_DELINEA_ROLES:
            return None
        return DELINEA_SECRET_TO_NSF.get(normalized)

    @staticmethod
    def to_classic_record_flags(
        nsf_role: Optional[str],
    ) -> Optional[Tuple[bool, bool]]:
        """Convert an NSF role name to classic ``(can_edit, can_share)``."""
        if not isinstance(nsf_role, str) or not nsf_role:
            return None
        return NSF_TO_CLASSIC_RECORD_FLAGS.get(nsf_role.strip().casefold())

    @staticmethod
    def to_classic_folder_flags(
        nsf_role: Optional[str],
    ) -> Optional[Tuple[bool, bool]]:
        """Convert an NSF role name to classic ``(manage_users, manage_records)``."""
        if not isinstance(nsf_role, str) or not nsf_role:
            return None
        return NSF_TO_CLASSIC_FOLDER_FLAGS.get(nsf_role.strip().casefold())
