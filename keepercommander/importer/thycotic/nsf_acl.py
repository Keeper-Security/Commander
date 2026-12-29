#  _  __
# | |/ /_____ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2026 Keeper Security Inc.
# Contact: ops@keepersecurity.com
#
"""Thycotic to NSF role mapping for Nested Share Folder ACL."""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from ...nested_share_folder.permissions import merge_record_access_roles
from ..importer import replace_email_domain

# Explicit privilege ranking for Keeper NSF roles (higher weight wins).
NSF_ROLE_WEIGHTS: Dict[str, int] = {
    'full-manager': 5,
    'content-share-manager': 4,
    'content-manager': 3,
    'share-manager': 2,
    'viewer': 1,
    'requestor': 0,
}

# Delinea Folder Permissions column -> Keeper NSF folder role (when secret
# role is absent/None, or for folder-dimension-only vault imports).
DELINEA_FOLDER_ONLY_TO_NSF: Dict[str, str] = {
    'owner': 'full-manager',
    'edit': 'content-manager',
    'add secret': 'content-manager',
    'view': 'viewer',
}

# Delinea Secret Permissions column -> Keeper NSF record role.
DELINEA_SECRET_TO_NSF: Dict[str, str] = {
    'owner': 'full-manager',
    'edit': 'content-manager',
    'view': 'viewer',
    'list': 'viewer',
}

REVOKED_ACCESS_SKIP_REASON = (
    'Folder user(s) were removed from this secret in Delinea. Keeper shared folders '
    'grant folder access to every record in the folder, so this secret was not migrated.'
)

UNREADABLE_ACL_SKIP_REASON = (
    'Permissions could not be read in Delinea. Keeper shared folders grant folder '
    'access to every record in the folder, so this secret was not migrated.'
)

ISOLATED_ACCESS_ACTION = (
    'Secret ACL removes or lowers folder access; Keeper NSF cannot deny access on one '
    'record, so the secret was moved to a Restricted shared folder with the secret ACL only'
)


def thycotic_folder_role_to_nsf_role(
    folder_access_role_name: Optional[str],
) -> Optional[str]:
    """Map a Delinea folder access role (folder permission only) to an NSF folder role."""
    if not isinstance(folder_access_role_name, str) or not folder_access_role_name:
        return None
    return DELINEA_FOLDER_ONLY_TO_NSF.get(folder_access_role_name.strip().casefold())


def thycotic_secret_role_to_nsf_role(
    secret_access_role_name: Optional[str],
) -> Optional[str]:
    """Map Delinea secret access role to NSF role (secret-level overrides).

    API returns Owner/Edit/View/List only; extended flags are separate fields.
    List maps to viewer. Unknown roles return None (no viewer fallback).
    """
    if not isinstance(secret_access_role_name, str) or not secret_access_role_name:
        return None
    return DELINEA_SECRET_TO_NSF.get(secret_access_role_name.strip().casefold())


def _normalize_role(role: Optional[str]) -> Optional[str]:
    """Return a lowercase hyphenated NSF role name, or None when blank."""
    if not role or not isinstance(role, str):
        return None
    normalized = role.strip().casefold().replace('_', '-')
    return normalized or None


def merge_nsf_roles(
    current: Optional[str], incoming: Optional[str],
) -> Optional[str]:
    """Return the least-privileged NSF role that covers both grants.

    Unknown role names raise ValueError instead of being treated as viewer.
    None means there is no grant on that side.
    """
    current, incoming = _normalize_role(current), _normalize_role(incoming)
    if not current or not incoming:
        return current or incoming
    return merge_record_access_roles(current, incoming)


def _keep_highest_role(
    roles: Dict[str, str], email: str, role: str,
) -> None:
    """Keep a role for *email* that covers every grant seen so far."""
    roles[email] = merge_nsf_roles(roles.get(email), role) or role


def collect_group_user_ids(
    groups_by_id: Optional[Dict[int, Dict[str, Any]]],
    group_id: Any,
    visited: Optional[Set[int]] = None,
) -> List[int]:
    """Return user ids in *group_id*, including users of nested groups."""
    from .pam.parsers import parse_positive_int

    parsed_group_id = parse_positive_int(group_id)
    if parsed_group_id is None:
        return []
    if visited is None:
        visited = set()
    if parsed_group_id in visited:
        return []
    visited.add(parsed_group_id)
    group = (groups_by_id or {}).get(parsed_group_id) or {}
    user_ids = [
        user_id
        for user_id in (parse_positive_int(raw_id) for raw_id in group.get('users') or [])
        if user_id is not None
    ]
    for child_raw in group.get('groups') or []:
        user_ids.extend(collect_group_user_ids(groups_by_id, child_raw, visited))
    return user_ids


def _normalized_member_email(
    users_by_id: Dict[int, Dict[str, Any]],
    member_id: int,
    old_domain: Optional[str],
    new_domain: Optional[str],
) -> str:
    email = (users_by_id.get(member_id) or {}).get('emailAddress')
    if not email:
        return ''
    return replace_email_domain(email, old_domain, new_domain).lower()


def _keep_user_role(
    user_roles: Dict[str, str],
    users_by_id: Dict[int, Dict[str, Any]],
    user_id: int,
    role: str,
    old_domain: Optional[str],
    new_domain: Optional[str],
) -> None:
    email = _normalized_member_email(users_by_id, user_id, old_domain, new_domain)
    if email:
        _keep_highest_role(user_roles, email, role)


def _keep_group_member_role(
    group_roles: Dict[str, str],
    users_by_id: Dict[int, Dict[str, Any]],
    member_id: int,
    role: str,
    old_domain: Optional[str],
    new_domain: Optional[str],
) -> None:
    email = _normalized_member_email(users_by_id, member_id, old_domain, new_domain)
    if email:
        _keep_highest_role(group_roles, email, role)


def _keep_group_roles(
    group_roles: Dict[str, str],
    groups_by_id: Dict[int, Dict[str, Any]],
    users_by_id: Dict[int, Dict[str, Any]],
    group_id: int,
    role: str,
    group_filter: Optional[Callable[[Dict[str, Any]], bool]],
    old_domain: Optional[str],
    new_domain: Optional[str],
) -> None:
    if group_id not in groups_by_id:
        return
    group = groups_by_id[group_id]
    if group_filter is not None and not group_filter(group):
        return
    for member_id in collect_group_user_ids(groups_by_id, group_id):
        _keep_group_member_role(
            group_roles, users_by_id, member_id, role, old_domain, new_domain,
        )


def _apply_permission_row(
    row: Dict[str, Any],
    role_of: Callable[[Dict[str, Any]], Optional[str]],
    user_roles: Dict[str, str],
    group_roles: Dict[str, str],
    users_by_id: Dict[int, Dict[str, Any]],
    groups_by_id: Dict[int, Dict[str, Any]],
    group_filter: Optional[Callable[[Dict[str, Any]], bool]],
    old_domain: Optional[str],
    new_domain: Optional[str],
) -> None:
    from .pam.parsers import parse_positive_int

    if not isinstance(row, dict):
        return
    role = role_of(row)
    if not role:
        return
    user_id = parse_positive_int(row.get('userId'))
    group_id = parse_positive_int(row.get('groupId'))
    if user_id is not None:
        _keep_user_role(user_roles, users_by_id, user_id, role, old_domain, new_domain)
        return
    if group_id is None:
        return
    _keep_group_roles(
        group_roles, groups_by_id, users_by_id, group_id, role,
        group_filter, old_domain, new_domain,
    )


def _roles_by_email(
    perm_rows: Optional[List[Dict[str, Any]]],
    role_of: Callable[[Dict[str, Any]], Optional[str]],
    users_by_id: Optional[Dict[int, Dict[str, Any]]],
    groups_by_id: Optional[Dict[int, Dict[str, Any]]],
    group_filter: Optional[Callable[[Dict[str, Any]], bool]] = None,
    old_domain: Optional[str] = None,
    new_domain: Optional[str] = None,
) -> Dict[str, str]:
    resolved_users = users_by_id or {}
    resolved_groups = groups_by_id or {}
    group_roles: Dict[str, str] = {}
    user_roles: Dict[str, str] = {}
    for row in perm_rows or []:
        _apply_permission_row(
            row, role_of, user_roles, group_roles,
            resolved_users, resolved_groups, group_filter, old_domain, new_domain,
        )
    # A direct user row and a group grant for the same email combine into one
    # role that covers both.
    for email, role in user_roles.items():
        _keep_highest_role(group_roles, email, role)
    return group_roles


def folder_roles_by_email(
    perm_rows: Optional[List[Dict[str, Any]]],
    users_by_id: Optional[Dict[int, Dict[str, Any]]],
    groups_by_id: Optional[Dict[int, Dict[str, Any]]],
    group_filter: Optional[Callable[[Dict[str, Any]], bool]] = None,
    old_domain: Optional[str] = None,
    new_domain: Optional[str] = None,
) -> Dict[str, str]:
    """{email: NSF folder role} from Delinea folder permission rows (folderAccessRoleName only)."""
    return _roles_by_email(
        perm_rows, lambda permission_row: thycotic_folder_role_to_nsf_role(permission_row.get('folderAccessRoleName')),
        users_by_id, groups_by_id, group_filter, old_domain, new_domain)


def record_roles_by_email(
    perm_rows: Optional[List[Dict[str, Any]]],
    users_by_id: Optional[Dict[int, Dict[str, Any]]],
    groups_by_id: Optional[Dict[int, Dict[str, Any]]],
    group_filter: Optional[Callable[[Dict[str, Any]], bool]] = None,
    old_domain: Optional[str] = None,
    new_domain: Optional[str] = None,
) -> Dict[str, str]:
    """{email: NSF record role} from Delinea permission rows (secretAccessRoleName only)."""
    return _roles_by_email(
        perm_rows, lambda permission_row: thycotic_secret_role_to_nsf_role(permission_row.get('secretAccessRoleName')),
        users_by_id, groups_by_id, group_filter, old_domain, new_domain)


def _permission_principal_key(perm_row: Dict[str, Any]) -> Optional[Tuple[str, int]]:
    from .pam.parsers import parse_positive_int

    if not isinstance(perm_row, dict):
        return None
    user_id = parse_positive_int(perm_row.get('userId'))
    group_id = parse_positive_int(perm_row.get('groupId'))
    if user_id is not None:
        return ('user', user_id)
    if group_id is not None:
        return ('group', group_id)
    return None


def secret_rows_are_untrusted(rows: Optional[List[Any]]) -> bool:
    """True when any secret-permission row is malformed or has an unknown secret role.

    Empty/``None``/``'none'`` ``secretAccessRoleName`` is a folder-only grant,
    not a failed ACL.
    """
    for row in rows or []:
        if not isinstance(row, dict) or _permission_principal_key(row) is None:
            return True
        raw_secret_role = row.get('secretAccessRoleName')
        if raw_secret_role is not None and not isinstance(raw_secret_role, str):
            return True
        if (
            isinstance(raw_secret_role, str)
            and raw_secret_role.strip().casefold() not in ('', 'none')
            and not thycotic_secret_role_to_nsf_role(raw_secret_role)
        ):
            return True
    return False


def permission_grant_signature(
    perm_rows: Optional[List[Dict[str, Any]]],
) -> Set[Tuple[Tuple[str, int], str]]:
    """Stable set of (principal, secretAccessRoleName) for ACL comparison."""
    signature: Set[Tuple[Tuple[str, int], str]] = set()
    for row in perm_rows or []:
        if not isinstance(row, dict):
            continue
        principal = _permission_principal_key(row)
        secret_role = row.get('secretAccessRoleName')
        if not principal or not isinstance(secret_role, str) or not secret_role:
            continue
        signature.add((principal, secret_role.strip().lower()))
    return signature


def secret_acl_differs_from_folder_rows(
    secret_perm_rows: Optional[List[Dict[str, Any]]],
    folder_perm_rows: Optional[List[Dict[str, Any]]],
) -> bool:
    """True when secret-level grants differ from folder-level grants (override)."""
    secret_sig = permission_grant_signature(secret_perm_rows)
    if not secret_sig:
        return False
    folder_sig = permission_grant_signature(folder_perm_rows)
    return secret_sig != folder_sig


def parse_secret_inherit_permissions(
    secret: Dict[str, Any],
    *,
    default: bool = True,
) -> bool:
    """Return whether the secret inherits folder permissions.

    Secret Server exposes this as ``enableInheritPermissions`` on
    ``/v1/secrets/{id}`` and ``/v2/secrets/{id}``. Older field names are
    still checked. When none of those keys are present, return *default*.

    Classic, NSF, and PAM importers pass ``default=False`` so a missing flag
    does not widen access to the folder ACL or treat an empty/unreadable secret
    ACL as inheriting.
    """
    for key in (
        'enableInheritPermissions',
        'inheritPermissions',
        'inheritSecretPermissions',
        'inheritsPermissions',
    ):
        if key not in secret:
            continue
        raw = secret.get(key)
        if raw is None:
            continue
        if isinstance(raw, bool):
            return raw
        if isinstance(raw, str):
            return raw.strip().lower() in ('true', '1', 'yes')
        return bool(raw)
    return default

def revoked_folder_emails(
    folder_roles: Optional[Dict[str, str]],
    secret_roles: Optional[Dict[str, str]],
) -> List[str]:
    """Emails on the folder ACL omitted from a non-inheriting secret ACL.

    Keeper NSF has no deny/no-access record share, so folder cascade would keep
    these principals on the record. Callers isolate those secrets.
    """
    effective_folder_roles = folder_roles or {}
    effective_secret_roles = secret_roles or {}
    return sorted(email for email in effective_folder_roles if email not in effective_secret_roles)


def narrowed_folder_emails(
    folder_roles: Optional[Dict[str, str]],
    secret_roles: Optional[Dict[str, str]],
) -> List[str]:
    """Emails with folder role removed or lowered by secret ACL.

    Union of revoked_folder_emails() (folder role missing from secret)
    and emails from downgraded_folder_roles() (folder role higher than secret role).
    """
    revoked = revoked_folder_emails(folder_roles, secret_roles)
    downgraded_tuples = downgraded_folder_roles(folder_roles, secret_roles)
    downgraded_emails = [email for email, _, _ in downgraded_tuples]
    return sorted(set(revoked) | set(downgraded_emails))


def downgraded_folder_roles(
    folder_roles: Optional[Dict[str, str]],
    secret_roles: Optional[Dict[str, str]],
) -> List[Tuple[str, str, str]]:
    """``(email, folder_role, secret_role)`` where the folder grants more than the secret.

    Keeper NSF access is additive: a lower direct record share cannot remove
    rights the user inherits from the folder. A principal is flagged when the
    folder role includes any permission the secret role lacks, which also
    covers roles that cannot be ranked (e.g. share-manager vs content-manager).
    Principals omitted from the secret are reported by ``revoked_folder_emails``.
    """
    effective_folder_roles = folder_roles or {}
    downgraded: List[Tuple[str, str, str]] = []
    for email, secret_role in sorted((secret_roles or {}).items()):
        folder_role = effective_folder_roles.get(email)
        if not folder_role or not secret_role:
            continue
        if merge_nsf_roles(secret_role, folder_role) != _normalize_role(secret_role):
            downgraded.append((email, folder_role, secret_role))
    return downgraded

def nsf_record_shares_for_secret_acl(
    secret_roles: Optional[Dict[str, str]],
    folder_roles: Optional[Dict[str, str]],
) -> List[Tuple[str, str]]:
    """Direct shares where the record role differs from the folder role (or no folder role).

    A missing folder map is an empty baseline, so every secret role is a direct
    share. Folder principals omitted from the secret are not shares; callers
    report those with ``revoked_folder_emails``.
    """
    baseline = folder_roles or {}
    return [
        (email, role)
        for email, role in (secret_roles or {}).items()
        if role != baseline.get(email)
    ]

def nsf_acl_log(message: str, *args: Any, **kwargs: Any) -> None:
    """NSF ACL trace (visible when logging level is DEBUG)."""
    logging.debug(message, *args, **kwargs)
