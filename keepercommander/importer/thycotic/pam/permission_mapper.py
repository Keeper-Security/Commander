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
"""Maps Delinea folder and secret ACL rows to Keeper access grants."""

from __future__ import annotations

from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from ..nsf_acl import (
    ISOLATED_ACCESS_ACTION,
    _normalize_role,
    _permission_principal_key,
    collect_group_user_ids,
    merge_nsf_roles,
    parse_secret_inherit_permissions,
    secret_acl_differs_from_folder_rows,
    secret_rows_are_untrusted,
)
from .constants import FindingCategory, PrincipalKind
from .models import AccessGrant, FindingCollector, Principal
from .parsers import parse_positive_int
from .role_mapper import _EMPTY_DELINEA_ROLES, RoleResolver

_RoleExtractor = Callable[[Dict[str, Any]], Optional[str]]


class PermissionMapper:
    """Converts Delinea folder and secret ACL rows into ``AccessGrant`` lists."""

    def __init__(
        self,
        users: Optional[Dict[int, Dict[str, Any]]],
        groups: Optional[Dict[int, Dict[str, Any]]],
        findings: FindingCollector,
    ) -> None:
        self._users = users or {}
        self._groups = groups or {}
        self._findings = findings

    def parse_principal(self, row: Dict[str, Any]) -> Optional[Principal]:
        """Resolve a permission row into a user or team ``Principal``."""
        user_id = parse_positive_int(row.get('userId'))
        if user_id is not None:
            return self._build_user_principal(user_id)
        group_id = parse_positive_int(row.get('groupId'))
        if group_id is not None:
            group = self._groups.get(group_id) or {}
            name = str(group.get('name') or group_id)
            return Principal(PrincipalKind.TEAM, group_id, name)
        return None

    def map_folder_grants(
        self,
        rows: Iterable[Dict[str, Any]],
    ) -> List[AccessGrant]:
        """Map Delinea folder ACL rows to folder-level ``AccessGrant`` items."""
        return self._collect_grants(
            rows,
            lambda row: RoleResolver.map_folder_to_nsf(
                row.get('folderAccessRoleName'),
                row.get('secretAccessRoleName'),
            ),
            expand_teams=False,
        )

    def map_secret_grants(
        self,
        rows: Iterable[Dict[str, Any]],
    ) -> List[AccessGrant]:
        """Map Delinea secret ACL rows to user-level ``AccessGrant`` items."""
        return self._collect_grants(
            rows,
            lambda row: RoleResolver.map_secret_to_nsf(
                row.get('secretAccessRoleName')
            ),
            expand_teams=True,
        )

    def map_inherited_secret_grants(
        self,
        folder_rows: Iterable[Dict[str, Any]],
        folder_grants: Iterable[AccessGrant],
    ) -> List[AccessGrant]:
        """Map the folder's secret permissions to grants for an inheriting secret.

        Only grants that exceed the principal's Keeper folder role are returned;
        the folder already provides the rest.
        """
        folder_roles = self._folder_roles_by_user_id(folder_grants)
        rows_with_secret_role = [
            row
            for row in folder_rows or []
            if isinstance(row, dict) and _has_secret_role(row)
        ]
        return [
            grant
            for grant in self.map_secret_grants(rows_with_secret_role)
            if _exceeds_folder_role(
                folder_roles.get(grant.principal.source_id), grant.role
            )
        ]

    def map_effective_secret_grants(
        self,
        rows: Iterable[Dict[str, Any]],
        *,
        include_folder_roles: bool = False,
    ) -> List[AccessGrant]:
        """Map effective secret (or inherited folder) ACL rows to record grants.

        With ``include_folder_roles`` the rows are folder ACL rows inherited by
        the secret, and each principal gets its effective access (see
        ``_inherited_effective_role``).
        """
        if not include_folder_roles:
            return self.map_secret_grants(rows)
        return self._collect_grants(rows, _inherited_effective_role, expand_teams=True)

    @staticmethod
    def build_secret_acl_key(
        rows: Iterable[Any],
        *,
        include_folder_roles: bool = False,
    ) -> Tuple[Tuple[str, int, str], ...]:
        """Return a stable merge key from effective secret-access grants.

        Fails closed (returns ``()``) if ``rows`` is empty or if *any* row is
        non-dict, lacks a valid positive principal ID, or has an unmapped role.
        When ``include_folder_roles`` is True the rows are inherited folder rows
        and each role is the principal's effective access: the Keeper folder
        role merged with the extra record grant an inheriting secret receives.
        """
        entries: Set[Tuple[str, int, str]] = set()
        for row in rows or []:
            entry = PermissionMapper._parse_secret_acl_entry(
                row, include_folder_roles=include_folder_roles,
            )
            if entry is None:
                return ()
            entries.add(entry)
        return tuple(sorted(entries))

    @staticmethod
    def select_effective_secret_permission_rows(
        secret: Any,
        secret_rows: Optional[List[Any]],
        folder_rows: Optional[List[Any]],
    ) -> Tuple[List[Any], bool]:
        """Return ``(rows, from_folder)`` for the ACL governing *secret*.

        Missing ``enableInheritPermissions`` defaults to ``False`` (fail closed)
        so an absent flag never widens a secret to its folder ACL. Non-empty
        unparseable secret rows also fail closed instead of falling back to the
        folder ACL. Inherit-on folder-only rows keep the folder ACL.
        """
        secret_list = list(secret_rows or [])
        folder_list = list(folder_rows or [])
        if PermissionMapper.is_permission_override(secret, secret_list, folder_list):
            return secret_list, False
        if secret_list and PermissionMapper._secret_rows_are_untrusted(secret_list):
            return secret_list, False
        if isinstance(secret, dict) and parse_secret_inherit_permissions(
            secret, default=False,
        ):
            return folder_list, True
        return secret_list, False

    @staticmethod
    def _secret_rows_are_untrusted(rows: List[Any]) -> bool:
        """True when secret rows have a bad principal or an unknown secret role.

        Empty ``secretAccessRoleName`` is a folder-only grant, not a failed ACL.
        """
        return secret_rows_are_untrusted(rows)

    @staticmethod
    def _parse_secret_acl_entry(
        row: Any,
        *,
        include_folder_roles: bool = False,
    ) -> Optional[Tuple[str, int, str]]:
        if not isinstance(row, dict):
            return None
        principal = _permission_principal_key(row)
        if principal is None:
            return None
        kind, who = principal
        role = (
            _inherited_effective_role(row)
            if include_folder_roles
            else RoleResolver.map_secret_to_nsf(row.get('secretAccessRoleName'))
        )
        if not role:
            return None
        return (kind, who, role)

    @staticmethod
    def is_permission_override(
        secret: Any,
        secret_rows: Optional[List[Any]],
        folder_rows: Optional[List[Any]],
    ) -> bool:
        """Return True when a secret's ACL overrides its folder's ACL."""
        secret_list = secret_rows or []
        folder_list = folder_rows or []
        if isinstance(secret, dict) and not parse_secret_inherit_permissions(
            secret, default=False
        ):
            return True
        if any(not isinstance(row, dict) for row in secret_list):
            return True
        if any(not isinstance(row, dict) for row in folder_list):
            return False
        return secret_acl_differs_from_folder_rows(secret_list, folder_list)

    def find_revoked_principals(
        self,
        folder_rows: List[Dict[str, Any]],
        secret_rows: List[Dict[str, Any]],
    ) -> List[Principal]:
        """Return folder principals omitted from a non-inheriting secret ACL.

        Known folder groups are expanded to member users so a secret that
        lists every member is not treated as a revocation of the team.
        Missing or empty folder groups remain revoked (fail-closed) when
        omitted from the secret ACL, and secret rows without a mapped role
        do not count as retaining access.
        """
        secret_user_ids, secret_team_ids = self._collect_mapped_secret_principal_ids(
            secret_rows
        )
        revoked: List[Principal] = []
        seen: Set[Tuple[PrincipalKind, int]] = set()
        for principal in self._iter_principals(folder_rows):
            if principal.kind is PrincipalKind.USER:
                self._append_revoked_user(
                    principal.source_id, secret_user_ids, seen, revoked
                )
                continue
            if principal.source_id in secret_team_ids:
                continue
            member_ids = collect_group_user_ids(
                self._groups, principal.source_id
            )
            if not member_ids:
                key = (principal.kind, principal.source_id)
                if key not in seen:
                    seen.add(key)
                    revoked.append(principal)
                continue
            for member_id in sorted(member_ids):
                self._append_revoked_user(
                    member_id, secret_user_ids, seen, revoked
                )
        return revoked

    def find_downgraded_principals(
        self,
        folder_rows: List[Dict[str, Any]],
        secret_rows: List[Dict[str, Any]],
    ) -> List[Principal]:
        """Return principals whose secret role lacks rights from their folder role.

        Expands known teams into per-user effective roles on both sides so
        user-vs-team overrides are detected, while keeping empty/unknown teams
        for direct comparison. Compares roles with ``merge_nsf_roles`` so
        non-linear downgrades (e.g. ``share-manager`` -> ``content-manager``)
        are caught.
        """
        folder_roles = self._collect_effective_role_map(
            folder_rows,
            lambda row: RoleResolver.map_folder_to_nsf(
                row.get('folderAccessRoleName'),
                row.get('secretAccessRoleName'),
            ),
        )
        secret_roles = self._collect_effective_role_map(
            secret_rows,
            lambda row: RoleResolver.map_secret_to_nsf(
                row.get('secretAccessRoleName')
            ),
        )
        downgraded: List[Principal] = []
        for key, folder_grant in folder_roles.items():
            secret_grant = secret_roles.get(key)
            if secret_grant is None:
                continue
            if merge_nsf_roles(secret_grant.role, folder_grant.role) != _normalize_role(
                secret_grant.role
            ):
                downgraded.append(folder_grant.principal)
        return downgraded

    def _collect_effective_role_map(
        self,
        rows: List[Dict[str, Any]],
        role_extractor: _RoleExtractor,
    ) -> Dict[Tuple[PrincipalKind, int], AccessGrant]:
        """Return expanded user grants plus unexpanded team grants."""
        roles = {
            (grant.principal.kind, grant.principal.source_id): grant
            for grant in self._collect_grants(
                rows,
                role_extractor,
                expand_teams=True,
                record_findings=False,
            )
        }
        for grant in self._collect_grants(
            rows,
            role_extractor,
            expand_teams=False,
            record_findings=False,
        ):
            if grant.principal.kind is PrincipalKind.TEAM:
                roles[(PrincipalKind.TEAM, grant.principal.source_id)] = grant
        return roles

    def secret_acl_narrows_folder(
        self,
        folder_rows: List[Dict[str, Any]],
        secret_rows: List[Dict[str, Any]],
    ) -> bool:
        """True when the secret ACL removes or lowers any folder principal."""
        return bool(
            self.find_revoked_principals(folder_rows, secret_rows)
            or self.find_downgraded_principals(folder_rows, secret_rows)
        )

    def inherited_acl_narrows_folder(
        self,
        folder_rows: List[Dict[str, Any]],
    ) -> bool:
        """True when an inherit-on secret has a lower mapped secret role than the folder.

        Folder-only rows keep the folder role. A mapped secret role such as
        Owner/View still leaves the folder role higher than the secret, so the
        secret must be isolated.
        """
        return bool(
            secret_rows_are_untrusted(folder_rows)
            or self.find_downgraded_principals(folder_rows, folder_rows)
        )

    def acl_covers_grants(
        self,
        rows: List[Dict[str, Any]],
        required_grants: Iterable[AccessGrant],
        *,
        from_folder: bool = False,
    ) -> bool:
        """True when *rows* covers every principal in *required_grants* at >= privilege."""
        extractor = (
            _extract_inherited_isolated_role
            if from_folder
            else lambda row: RoleResolver.map_secret_to_nsf(
                row.get('secretAccessRoleName')
            )
        )
        available = self._collect_effective_role_map(rows, extractor)
        for grant in required_grants:
            existing = available.get((grant.principal.kind, grant.principal.source_id))
            if existing is None:
                return False
            if merge_nsf_roles(existing.role, grant.role) != _normalize_role(existing.role):
                return False
        return True

    def map_isolated_folder_grants(
        self,
        rows: Iterable[Dict[str, Any]],
        *,
        from_folder: bool = False,
    ) -> List[AccessGrant]:
        """Map a secret ACL to folder grants for a Restricted shared folder.

        Teams stay as teams (not expanded) so the Restricted folder membership
        matches the secret ACL as closely as Keeper NSF allows. When
        ``from_folder`` is True (an inheriting secret isolated due to another
        row such as ``Owner/View``), folder-only rows with a blank secret role
        keep their folder role grant.
        """
        extractor = (
            _extract_inherited_isolated_role
            if from_folder
            else lambda row: RoleResolver.map_secret_to_nsf(
                row.get('secretAccessRoleName')
            )
        )
        return self._collect_grants(
            rows,
            extractor,
            expand_teams=False,
        )

    def record_isolated_secret(
        self,
        secret_label: str,
        restricted_folder: str,
        *,
        reason: str = '',
        replace: bool = False,
    ) -> None:
        """Record that a secret was moved to a Restricted shared folder."""
        detail = ISOLATED_ACCESS_ACTION
        if restricted_folder:
            detail = f'{detail} ({restricted_folder})'
        if reason:
            detail = f'{detail}: {reason}'
        if replace:
            self._findings.replace(
                FindingCategory.SECRET_PERMISSION.value,
                secret_label,
                detail,
            )
            return
        self._findings.add(
            FindingCategory.SECRET_PERMISSION.value,
            secret_label,
            detail,
        )

    def _collect_mapped_secret_principal_ids(
        self,
        rows: Iterable[Dict[str, Any]],
    ) -> Tuple[Set[int], Set[int]]:
        """User and group ids from secret rows that carry a mapped NSF role."""
        user_ids: Set[int] = set()
        team_ids: Set[int] = set()
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            if not RoleResolver.map_secret_to_nsf(
                row.get('secretAccessRoleName')
            ):
                continue
            principal = self.parse_principal(row)
            if principal is None:
                continue
            if principal.kind is PrincipalKind.USER:
                user_ids.add(principal.source_id)
                continue
            team_ids.add(principal.source_id)
            user_ids.update(
                collect_group_user_ids(self._groups, principal.source_id)
            )
        return user_ids, team_ids

    def _append_revoked_user(
        self,
        user_id: int,
        secret_user_ids: Set[int],
        seen: Set[Tuple[PrincipalKind, int]],
        revoked: List[Principal],
    ) -> None:
        key = (PrincipalKind.USER, user_id)
        if user_id in secret_user_ids or key in seen:
            return
        seen.add(key)
        revoked.append(self._build_user_principal(user_id))

    @staticmethod
    def build_folder_permission_entry(
        grant: AccessGrant,
        keeper_name: str,
        use_nsf: bool,
    ) -> Optional[Dict[str, Any]]:
        """Build a ``safe_folders[].permissions[]`` entry for import JSON.

        Returns None in classic mode when the role has no classic equivalent.
        """
        if use_nsf:
            return {
                'name': keeper_name,
                'role': grant.role,
            }

        flags = RoleResolver.to_classic_folder_flags(grant.role)
        if flags is None:
            return None
        manage_users, manage_records = flags
        return {
            'name': keeper_name,
            'manage_users': manage_users,
            'manage_records': manage_records,
        }

    def build_classic_folder_defaults(
        self,
        folder_name: str,
        grants: List[AccessGrant],
    ) -> Dict[str, bool]:
        """Compute classic shared-folder default flags (fail-safe lowest).

        Records a Finding when heterogeneous member roles are downgraded.
        Must only be called in classic shared-folder mode.
        """
        edit_votes: List[bool] = []
        share_votes: List[bool] = []
        has_unmapped = False
        for grant in grants:
            flags = RoleResolver.to_classic_record_flags(grant.role)
            if flags is None:
                has_unmapped = True
                continue
            edit_votes.append(flags[0])
            share_votes.append(flags[1])

        can_edit = bool(edit_votes) and all(edit_votes)
        can_share = bool(share_votes) and all(share_votes)
        was_downgraded = (
            has_unmapped
            or any(vote and not can_edit for vote in edit_votes)
            or any(vote and not can_share for vote in share_votes)
        )
        if was_downgraded:
            self._findings.add(
                FindingCategory.FOLDER_PERMISSIONS.value,
                folder_name,
                'Classic shared folders apply one record permission to every '
                'member; some members were downgraded',
            )
        return {
            'manage_users': False,
            'manage_records': False,
            'can_edit': can_edit,
            'can_share': can_share,
        }

    def _collect_grants(
        self,
        rows: Iterable[Dict[str, Any]],
        role_extractor: _RoleExtractor,
        expand_teams: bool,
        record_findings: bool = True,
    ) -> List[AccessGrant]:
        best_by_principal: Dict[Tuple[PrincipalKind, int], AccessGrant] = {}
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            principal = self.parse_principal(row)
            if principal is None:
                continue
            role = role_extractor(row)
            if not role:
                if record_findings:
                    self._findings.add(
                        FindingCategory.PERMISSION.value,
                        str(principal.name or principal.source_id),
                        'No Keeper role for this Delinea permission',
                    )
                continue
            targets = (
                self._expand_team_members(principal)
                if expand_teams
                else [principal]
            )
            for target in targets:
                _keep_highest_grant(best_by_principal, AccessGrant(target, role))
        return list(best_by_principal.values())

    def _iter_principals(
        self,
        rows: Iterable[Dict[str, Any]],
    ) -> Iterable[Principal]:
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            principal = self.parse_principal(row)
            if principal is not None:
                yield principal

    def _build_user_principal(self, user_id: int) -> Principal:
        user = self._users.get(user_id) or {}
        email = str(user.get('emailAddress') or '')
        name = str(user.get('userName') or email or user_id)
        return Principal(PrincipalKind.USER, user_id, name, email)

    def _expand_team_members(self, principal: Principal) -> List[Principal]:
        if principal.kind is not PrincipalKind.TEAM:
            return [principal]
        user_ids = collect_group_user_ids(self._groups, principal.source_id)
        return [self._build_user_principal(uid) for uid in user_ids]

    def _folder_roles_by_user_id(
        self,
        folder_grants: Iterable[AccessGrant],
    ) -> Dict[int, str]:
        """Expand folder grants (including teams) into per-user effective roles."""
        roles_by_user: Dict[int, str] = {}
        for grant in folder_grants:
            members = self._expand_team_members(grant.principal)
            _merge_member_roles(roles_by_user, members, grant.role)
        return roles_by_user


def _merge_member_roles(
    roles_by_user: Dict[int, str],
    members: Iterable[Principal],
    role: str,
) -> None:
    """Merge *role* into *roles_by_user* for each user principal."""
    for member in members:
        existing = roles_by_user.get(member.source_id)
        roles_by_user[member.source_id] = merge_nsf_roles(existing, role) or role


def _inherited_effective_role(row: Dict[str, Any]) -> Optional[str]:
    """Return a principal's effective Keeper access on an inheriting secret.

    The Keeper folder role is capped by the Delinea folder permission, and any
    extra secret access is granted on the record (see
    ``PermissionMapper.map_inherited_secret_grants``). The effective access is
    the higher of the two, so ACL keys and record grants never understate it.
    """
    folder_role = RoleResolver.map_folder_to_nsf(
        row.get('folderAccessRoleName'),
        row.get('secretAccessRoleName'),
    )
    secret_role = RoleResolver.map_secret_to_nsf(row.get('secretAccessRoleName'))
    try:
        return merge_nsf_roles(folder_role, secret_role)
    except ValueError:
        return None


def _extract_inherited_isolated_role(row: Dict[str, Any]) -> Optional[str]:
    """Extract the role for an inherited folder row placed in a Restricted folder."""
    if _has_secret_role(row):
        return RoleResolver.map_secret_to_nsf(row.get('secretAccessRoleName'))
    raw_secret_role = row.get('secretAccessRoleName')
    if raw_secret_role is not None and not isinstance(raw_secret_role, str):
        return None
    return RoleResolver.map_folder_to_nsf(row.get('folderAccessRoleName'), None)


def _has_secret_role(row: Dict[str, Any]) -> bool:
    """Return True when *row* carries a non-empty ``secretAccessRoleName``."""
    raw = row.get('secretAccessRoleName')
    if not isinstance(raw, str):
        return False
    return raw.strip().casefold() not in _EMPTY_DELINEA_ROLES


def _exceeds_folder_role(folder_role: Optional[str], secret_role: str) -> bool:
    """Return True when *secret_role* grants access beyond *folder_role*."""
    return merge_nsf_roles(folder_role, secret_role) != _normalize_role(folder_role)


def _keep_highest_grant(
    best_by_principal: Dict[Tuple[PrincipalKind, int], AccessGrant],
    candidate: AccessGrant,
) -> None:
    key = (candidate.principal.kind, candidate.principal.source_id)
    existing = best_by_principal.get(key)
    if existing is None:
        best_by_principal[key] = candidate
        return
    merged = merge_nsf_roles(existing.role, candidate.role) or existing.role
    best_by_principal[key] = AccessGrant(existing.principal, merged)
