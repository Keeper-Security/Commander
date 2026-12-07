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

REVOKED_ACCESS_ACTION = (
    'Removed from this secret in Delinea, but Keeper NSF cannot deny access while the '
    'user still has the folder role — remediate manually (separate folder / remove folder grant)'
)


def thycotic_folder_role_to_nsf_role(
    folder_access_role_name: Optional[str],
) -> Optional[str]:
    """Map a Delinea folder access role (folder permission only) to an NSF folder role."""
    if not folder_access_role_name:
        return None
    return DELINEA_FOLDER_ONLY_TO_NSF.get(folder_access_role_name.strip().casefold())


def thycotic_secret_role_to_nsf_role(
    secret_access_role_name: Optional[str],
) -> Optional[str]:
    """Map Delinea secret access role to NSF role (secret-level overrides).

    API returns Owner/Edit/View/List only; extended flags are separate fields.
    List maps to viewer. Unknown roles return None (no viewer fallback).
    """
    if not secret_access_role_name:
        return None
    return DELINEA_SECRET_TO_NSF.get(secret_access_role_name.strip().casefold())


def merge_nsf_roles(
    current: Optional[str], incoming: Optional[str]) -> Optional[str]:
  """Return the role that covers both grants.

  A stronger ranked role is kept (full-manager covers viewer). Roles that
  are not a ranking are combined: share-manager plus content-manager
  becomes content-share-manager.

  Args:
    current: Existing role (or None).
    incoming: New role to merge in (or None).

  Returns:
    Merged role that covers both, or None if both are None.
  """
  if not incoming:
    return current
  if not current:
    return incoming
  try:
    from ...nested_share_folder.permissions import merge_record_access_roles
    return merge_record_access_roles(current, incoming)
  except ValueError:
    if NSF_ROLE_WEIGHTS.get(incoming, 0) > NSF_ROLE_WEIGHTS.get(current, 0):
      return incoming
    return current


def _keep_highest_role(
    roles: Dict[str, str], email: str, role: str) -> None:
  """Keep a role for *email* that covers every grant seen so far."""
  roles[email] = merge_nsf_roles(roles.get(email), role) or role


def _roles_by_email(
    perm_rows: Optional[List[Dict[str, Any]]],
    role_of: Callable[[Dict[str, Any]], Optional[str]],
    users_by_id: Optional[Dict[int, Dict[str, Any]]],
    groups_by_id: Optional[Dict[int, Dict[str, Any]]],
    group_filter: Optional[Callable[[Dict[str, Any]], bool]] = None,
    old_domain: Optional[str] = None,
    new_domain: Optional[str] = None,
) -> Dict[str, str]:
    users_by_id = users_by_id or {}
    groups_by_id = groups_by_id or {}
    group_roles: Dict[str, str] = {}
    user_roles: Dict[str, str] = {}
    for row in perm_rows or []:
        role = role_of(row)
        if not role:
            continue
        user_id = row.get('userId') or 0
        group_id = row.get('groupId') or 0
        if user_id > 0:
            email = (users_by_id.get(user_id) or {}).get('emailAddress')
            if email:
                email_normalized = replace_email_domain(email, old_domain, new_domain).lower()
                _keep_highest_role(user_roles, email_normalized, role)
        elif group_id > 0 and group_id in groups_by_id:
            group = groups_by_id[group_id]
            if group_filter is not None and not group_filter(group):
                continue
            for member_id in group.get('users', []) or []:
                email = (users_by_id.get(member_id) or {}).get('emailAddress')
                if email:
                    email_normalized = replace_email_domain(email, old_domain, new_domain).lower()
                    _keep_highest_role(group_roles, email_normalized, role)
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
        perm_rows, lambda r: thycotic_folder_role_to_nsf_role(r.get('folderAccessRoleName')),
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
        perm_rows, lambda r: thycotic_secret_role_to_nsf_role(r.get('secretAccessRoleName')),
        users_by_id, groups_by_id, group_filter, old_domain, new_domain)


def _permission_principal_key(perm_row: Dict[str, Any]) -> Optional[Tuple[str, int]]:
    user_id = perm_row.get('userId') or 0
    group_id = perm_row.get('groupId') or 0
    if user_id > 0:
        return ('user', user_id)
    if group_id > 0:
        return ('group', group_id)
    return None


def permission_grant_signature(
    perm_rows: Optional[List[Dict[str, Any]]],
) -> Set[Tuple[Tuple[str, int], str]]:
    """Stable set of (principal, secretAccessRoleName) for ACL comparison."""
    sig: Set[Tuple[Tuple[str, int], str]] = set()
    for row in perm_rows or []:
        principal = _permission_principal_key(row)
        secret_role = row.get('secretAccessRoleName')
        if not principal or not secret_role:
            continue
        sig.add((principal, secret_role.strip().lower()))
    return sig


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
    default: bool = True,
) -> bool:
    """Return whether the secret inherits folder permissions.

    Secret Server exposes this as ``enableInheritPermissions`` on
    ``/v1/secrets/{id}`` and ``/v2/secrets/{id}``. Older field names are
    still checked. When none of those keys are present, return *default*.

    NSF keeps the Delinea default (inherit) and then compares the ACLs.
    The classic importer passes ``default=False`` so a missing flag does
    not replace a narrower secret ACL with the folder ACL.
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


def diff_secret_acl(
    folder_roles: Dict[str, str],
    secret_roles: Dict[str, str],
) -> List[Tuple[str, str]]:
    """Return [(email, nsf_role), ...] where the secret role differs from the folder role."""
    deltas: List[Tuple[str, str]] = []
    for email, secret_role in secret_roles.items():
        if secret_role != folder_roles.get(email):
            deltas.append((email, secret_role))
    return deltas


def revoked_folder_emails(
    folder_roles: Optional[Dict[str, str]],
    secret_roles: Optional[Dict[str, str]],
) -> List[str]:
    """Emails on the folder ACL omitted from a non-inheriting secret ACL.

    Keeper NSF has no deny/no-access record share, so folder cascade would keep
    these principals on the record. Callers must warn; they cannot revoke via share.
    """
    effective_folder_roles = folder_roles or {}
    effective_secret_roles = secret_roles or {}
    return sorted(email for email in effective_folder_roles if email not in effective_secret_roles)


def secret_owner_emails_from_perm_rows(
    perm_rows: Optional[List[Dict[str, Any]]],
    users_by_id: Optional[Dict[int, Dict[str, Any]]],
    old_domain: Optional[str] = None,
    new_domain: Optional[str] = None,
) -> Set[str]:
    """Emails granted Delinea secretAccessRoleName Owner on a secret (any co-owner)."""
    owners: Set[str] = set()
    users_by_id = users_by_id or {}
    for perm in perm_rows or []:
        if (perm.get('secretAccessRoleName') or '').strip().lower() != 'owner':
            continue
        user_id = perm.get('userId') or 0
        if user_id <= 0 or user_id not in users_by_id:
            continue
        email = users_by_id[user_id].get('emailAddress')
        if email:
            owners.add(replace_email_domain(email, old_domain, new_domain).lower())
    return owners


def nsf_record_shares_for_secret_acl(
    record_roles: Optional[Dict[str, str]],
    folder_roles: Optional[Dict[str, str]],
) -> List[Tuple[str, str]]:
    """Direct shares where the record role differs from the folder role (or no folder role)."""
    return diff_secret_acl(folder_roles or {}, record_roles or {})


def nsf_acl_log(message: str, *args: Any, **kwargs: Any) -> None:
    """NSF ACL trace (visible when logging level is DEBUG)."""
    logging.debug(message, *args, **kwargs)
