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
    collect_group_user_ids,
    merge_nsf_roles,
    parse_secret_inherit_permissions,
    secret_acl_differs_from_folder_rows,
)
from .constants import FindingCategory, PrincipalKind
from .models import AccessGrant, FindingCollector, Principal
from .parsers import parse_positive_int
from .role_mapper import RoleResolver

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

    @staticmethod
    def is_permission_override(
        secret: Any,
        secret_rows: List[Dict[str, Any]],
        folder_rows: List[Dict[str, Any]],
    ) -> bool:
        """Return True when a secret's ACL overrides its folder's ACL."""
        if isinstance(secret, dict) and not parse_secret_inherit_permissions(
            secret, default=False
        ):
            return True
        return secret_acl_differs_from_folder_rows(secret_rows, folder_rows)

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
