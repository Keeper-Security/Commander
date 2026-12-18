#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import unittest
from unittest.mock import MagicMock, patch

from keepercommander.importer.importer import Record
from keepercommander.importer.thycotic.nsf_acl import (
    ISOLATED_ACCESS_ACTION,
    REVOKED_ACCESS_ACTION,
    merge_nsf_roles,
    narrowed_folder_emails,
    thycotic_secret_role_to_nsf_role,
    nsf_record_shares_for_secret_acl,
    parse_secret_inherit_permissions,
    revoked_folder_emails,
    secret_acl_differs_from_folder_rows,
    thycotic_folder_role_to_nsf_role,
    folder_roles_by_email,
    record_roles_by_email,
)
from keepercommander.importer.thycotic.pam.role_mapper import RoleResolver
from keepercommander.nested_share_folder.permissions import merge_record_access_roles
from keepercommander.importer.thycotic.thycotic import ThycoticImporter


class TestThycoticSecretRoleMappings(unittest.TestCase):
    """Test secret-only role mappings."""

    def test_secret_list(self):
        """Secret List → viewer (List has no Keeper UI equivalent)."""
        role = thycotic_secret_role_to_nsf_role('List')
        self.assertEqual(role, 'viewer')

    def test_secret_view(self):
        """Secret View → viewer."""
        role = thycotic_secret_role_to_nsf_role('View')
        self.assertEqual(role, 'viewer')

    def test_secret_edit(self):
        """Secret Edit → content-manager."""
        role = thycotic_secret_role_to_nsf_role('Edit')
        self.assertEqual(role, 'content-manager')

    def test_secret_owner(self):
        """Secret Owner → full-manager."""
        role = thycotic_secret_role_to_nsf_role('Owner')
        self.assertEqual(role, 'full-manager')

    def test_secret_none(self):
        """None input → None."""
        role = thycotic_secret_role_to_nsf_role(None)
        self.assertIsNone(role)

    def test_unrecognized_folder_role_returns_none(self):
        """Unrecognized folder role should return None, not default."""
        role = thycotic_folder_role_to_nsf_role('UnknownRole')
        self.assertIsNone(role)

    def test_unrecognized_secret_role_returns_none(self):
        """Unrecognized secret role should return None, not default."""
        role = thycotic_secret_role_to_nsf_role('UnknownRole')
        self.assertIsNone(role)

    def test_folder_role_case_insensitive(self):
        """Folder role mapping is case-insensitive."""
        role1 = thycotic_folder_role_to_nsf_role('OWNER')
        role2 = thycotic_folder_role_to_nsf_role('owner')
        role3 = thycotic_folder_role_to_nsf_role('Owner')
        self.assertEqual(role1, 'full-manager')
        self.assertEqual(role2, 'full-manager')
        self.assertEqual(role3, 'full-manager')

    def test_broken_secret_role_returns_none(self):
        """Empty / unknown secret roles do not grant viewer."""
        self.assertIsNone(thycotic_secret_role_to_nsf_role(''))
        self.assertIsNone(thycotic_secret_role_to_nsf_role('   '))
        self.assertIsNone(thycotic_secret_role_to_nsf_role('NotARole'))


class TestSecretAclDiff(unittest.TestCase):
    """Test ACL diffing for secret-only overrides."""

    def test_no_deltas(self):
        """No differences → empty list."""
        folder_roles = {'user1@example.com': 'viewer'}
        secret_roles = {'user1@example.com': 'viewer'}

        deltas = nsf_record_shares_for_secret_acl(secret_roles, folder_roles)
        self.assertEqual(len(deltas), 0)

    def test_secret_more_permissive(self):
        """Secret role more permissive → delta."""
        folder_roles = {'user1@example.com': 'viewer'}
        secret_roles = {'user1@example.com': 'content-manager'}

        deltas = nsf_record_shares_for_secret_acl(secret_roles, folder_roles)
        self.assertEqual(len(deltas), 1)
        self.assertIn(('user1@example.com', 'content-manager'), deltas)

    def test_secret_less_permissive(self):
        """Secret role less permissive → delta."""
        folder_roles = {'user1@example.com': 'content-manager'}
        secret_roles = {'user1@example.com': 'viewer'}

        deltas = nsf_record_shares_for_secret_acl(secret_roles, folder_roles)
        self.assertEqual(len(deltas), 1)
        self.assertIn(('user1@example.com', 'viewer'), deltas)

    def test_secret_only_user(self):
        """User only in secret roles → delta."""
        folder_roles = {}
        secret_roles = {'user2@example.com': 'viewer'}

        deltas = nsf_record_shares_for_secret_acl(secret_roles, folder_roles)
        self.assertEqual(len(deltas), 1)
        self.assertIn(('user2@example.com', 'viewer'), deltas)

    def test_multiple_deltas(self):
        """Multiple differences → multiple deltas."""
        folder_roles = {
            'user1@example.com': 'viewer',
            'user2@example.com': 'content-manager',
        }
        secret_roles = {
            'user1@example.com': 'content-manager',
            'user2@example.com': 'content-manager',
            'user3@example.com': 'viewer',
        }

        deltas = nsf_record_shares_for_secret_acl(secret_roles, folder_roles)
        self.assertEqual(len(deltas), 2)
        self.assertIn(('user1@example.com', 'content-manager'), deltas)
        self.assertIn(('user3@example.com', 'viewer'), deltas)


class TestSecretInheritParsing(unittest.TestCase):

    def test_parse_enable_inherit_permissions_true(self):
        self.assertTrue(parse_secret_inherit_permissions({'enableInheritPermissions': True}))

    def test_parse_enable_inherit_permissions_false(self):
        self.assertFalse(parse_secret_inherit_permissions({'enableInheritPermissions': False}))

    def test_parse_enable_inherit_permissions_prefers_over_legacy(self):
        self.assertFalse(parse_secret_inherit_permissions({
            'enableInheritPermissions': False,
            'inheritPermissions': True,
        }))

    def test_parse_inherit_false(self):
        self.assertFalse(parse_secret_inherit_permissions({'inheritPermissions': False}))

    def test_parse_inherit_true_default(self):
        self.assertTrue(parse_secret_inherit_permissions({}))

    def test_parse_missing_flag_honors_caller_default(self):
        self.assertFalse(parse_secret_inherit_permissions({}, default=False))
        self.assertTrue(parse_secret_inherit_permissions({}, default=True))

    def test_secret_acl_differs_when_priya_on_secret_only(self):
        folder_rows = [
            {'userId': 1, 'secretAccessRoleName': 'Owner'},
        ]
        secret_rows = [
            {'userId': 1, 'secretAccessRoleName': 'Owner'},
            {'userId': 2, 'secretAccessRoleName': 'View'},
        ]
        self.assertTrue(secret_acl_differs_from_folder_rows(secret_rows, folder_rows))

    def test_secret_acl_same_set(self):
        rows = [{'userId': 1, 'secretAccessRoleName': 'Owner'}]
        self.assertFalse(secret_acl_differs_from_folder_rows(rows, rows))


USERS = {
    1: {'emailAddress': 'sarah@example.com'},
    2: {'emailAddress': 'priya@example.com'},
    3: {'emailAddress': 'david@example.com'},
    4: {'emailAddress': 'clint@example.com'},
}
GROUPS = {
    10: {'name': 'test_group', 'users': [3, 4]},
}


class TestEmailNormalization(unittest.TestCase):
    """Test email normalization and role weight handling."""

    def test_email_normalization_case_insensitive(self):
        """Email addresses should be normalized to lowercase."""
        perm_rows = [
            {'userId': 1, 'groupId': 0, 'folderAccessRoleName': 'Owner'},
        ]
        roles = folder_roles_by_email(perm_rows, USERS, {})
        # sarah@example.com should be stored as lowercase
        self.assertIn('sarah@example.com', roles)
        self.assertEqual(roles['sarah@example.com'], 'full-manager')

    def test_role_weight_higher_role_not_overwritten(self):
        """Higher-priority role should not be overwritten by lower-priority."""
        perm_rows = [
            {'userId': 1, 'groupId': 0, 'folderAccessRoleName': 'Owner'},  # full-manager (weight 3)
            {'userId': 1, 'groupId': 0, 'folderAccessRoleName': 'View'},   # viewer (weight 1)
        ]
        roles = folder_roles_by_email(perm_rows, USERS, {})
        # full-manager should be kept, not overwritten to viewer
        self.assertEqual(roles.get('sarah@example.com'), 'full-manager')

    def test_role_weight_lower_to_higher_upgrade(self):
        """Lower-priority role should be upgraded to higher-priority."""
        perm_rows = [
            {'userId': 1, 'groupId': 0, 'folderAccessRoleName': 'View'},   # viewer (weight 1)
            {'userId': 1, 'groupId': 0, 'folderAccessRoleName': 'Owner'},  # full-manager (weight 3)
        ]
        roles = folder_roles_by_email(perm_rows, USERS, {})
        # Should upgrade to full-manager
        self.assertEqual(roles.get('sarah@example.com'), 'full-manager')

    def test_role_weight_edit_not_overwritten_by_view(self):
        """Edit (content-manager) should not be overwritten by View (viewer)."""
        perm_rows = [
            {'userId': 1, 'groupId': 0, 'folderAccessRoleName': 'Edit'},   # content-manager
            {'userId': 1, 'groupId': 0, 'folderAccessRoleName': 'View'},   # viewer
        ]
        roles = folder_roles_by_email(perm_rows, USERS, {})
        self.assertEqual(roles.get('sarah@example.com'), 'content-manager')

    def test_role_weight_owner_not_overwritten_by_edit(self):
        """Owner (full-manager) should not be overwritten by Edit (content-manager)."""
        perm_rows = [
            {'userId': 1, 'groupId': 0, 'folderAccessRoleName': 'Owner'},  # full-manager
            {'userId': 1, 'groupId': 0, 'folderAccessRoleName': 'Edit'},   # content-manager
        ]
        roles = folder_roles_by_email(perm_rows, USERS, {})
        self.assertEqual(roles.get('sarah@example.com'), 'full-manager')

    def test_role_weight_multiple_users_correct_roles(self):
        """Different users should have their own correct roles."""
        perm_rows = [
            {'userId': 1, 'groupId': 0, 'folderAccessRoleName': 'Owner'},   # sarah: full-manager
            {'userId': 2, 'groupId': 0, 'folderAccessRoleName': 'Edit'},    # priya: content-manager
            {'userId': 3, 'groupId': 0, 'folderAccessRoleName': 'View'},    # david: viewer
        ]
        roles = folder_roles_by_email(perm_rows, USERS, {})
        self.assertEqual(roles.get('sarah@example.com'), 'full-manager')
        self.assertEqual(roles.get('priya@example.com'), 'content-manager')
        self.assertEqual(roles.get('david@example.com'), 'viewer')


class TestFolderOnlyRoleMapping(unittest.TestCase):
    """Keeper folder role comes from the Delinea folder permission only."""

    def test_folder_roles(self):
        self.assertEqual(thycotic_folder_role_to_nsf_role('Owner'), 'full-manager')
        self.assertEqual(thycotic_folder_role_to_nsf_role('Edit'), 'content-manager')
        self.assertEqual(thycotic_folder_role_to_nsf_role('Add Secret'), 'content-manager')
        self.assertEqual(thycotic_folder_role_to_nsf_role('View'), 'viewer')

    def test_folder_role_case_and_empty(self):
        self.assertEqual(thycotic_folder_role_to_nsf_role('  owner '), 'full-manager')
        self.assertIsNone(thycotic_folder_role_to_nsf_role(None))
        self.assertIsNone(thycotic_folder_role_to_nsf_role(''))

    def test_folder_roles_ignore_secret_role(self):
        rows = [
            {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'View'},
            {'userId': 3, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'Owner'},
        ]
        roles = folder_roles_by_email(rows, USERS, GROUPS)
        self.assertEqual(roles, {'priya@example.com': 'full-manager', 'david@example.com': 'viewer'})

    def test_folder_group_members_and_user_row_wins(self):
        rows = [
            {'groupId': 10, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'},
            {'userId': 4, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
        ]
        roles = folder_roles_by_email(rows, USERS, GROUPS)
        self.assertEqual(roles, {'david@example.com': 'content-manager', 'clint@example.com': 'full-manager'})

    def test_group_higher_role_not_downgraded_by_direct_user(self):
        """Direct user View must not overwrite a group Owner grant."""
        rows = [
            {'groupId': 10, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
            {'userId': 3, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'},
        ]
        roles = folder_roles_by_email(rows, USERS, GROUPS)
        self.assertEqual(roles.get('david@example.com'), 'full-manager')
        self.assertEqual(roles.get('clint@example.com'), 'full-manager')

    def test_direct_user_equal_weight_beats_group(self):
        """On a tie, the direct user row wins over the group grant."""
        rows = [
            {'groupId': 10, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'},
            {'userId': 3, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'},
        ]
        roles = folder_roles_by_email(rows, USERS, GROUPS)
        self.assertEqual(roles.get('david@example.com'), 'content-manager')

    def test_folder_group_filtered_when_team_missing(self):
        rows = [{'groupId': 10, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'}]
        roles = folder_roles_by_email(rows, USERS, GROUPS, group_filter=lambda group: False)
        self.assertEqual(roles, {})

    def test_broken_folder_permission_rows_skipped(self):
        """Missing / unknown folder roles and empty principals are ignored."""
        rows = [
            {'userId': 2, 'folderAccessRoleName': 'NotARole'},
            {'userId': 0, 'groupId': 0, 'folderAccessRoleName': 'Owner'},
            {'userId': 2, 'folderAccessRoleName': 'Edit'},
        ]
        roles = folder_roles_by_email(rows, USERS, GROUPS)
        self.assertEqual(roles, {'priya@example.com': 'content-manager'})


class TestRecordRolesAndShares(unittest.TestCase):
    """Record role comes from the Delinea secret permission; shares only on differences."""

    def test_record_roles_from_secret_role(self):
        rows = [
            {'userId': 2, 'folderAccessRoleName': 'Add Secret', 'secretAccessRoleName': 'Owner'},
            {'userId': 3, 'secretAccessRoleName': 'List'},
        ]
        roles = record_roles_by_email(rows, USERS, GROUPS)
        self.assertEqual(roles, {'priya@example.com': 'full-manager', 'david@example.com': 'viewer'})

    def test_inherit_on_folder_owner_secret_view_gets_viewer_share(self):
        rows = [{'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'View'}]
        shares = nsf_record_shares_for_secret_acl(
            record_roles_by_email(rows, USERS, GROUPS), folder_roles_by_email(rows, USERS, GROUPS))
        self.assertEqual(shares, [('priya@example.com', 'viewer')])

    def test_inherit_on_folder_view_secret_owner_gets_full_manager_share(self):
        rows = [{'userId': 2, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'Owner'}]
        shares = nsf_record_shares_for_secret_acl(
            record_roles_by_email(rows, USERS, GROUPS), folder_roles_by_email(rows, USERS, GROUPS))
        self.assertEqual(shares, [('priya@example.com', 'full-manager')])

    def test_inherit_on_matching_roles_no_share(self):
        rows = [{'userId': 2, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'}]
        shares = nsf_record_shares_for_secret_acl(
            record_roles_by_email(rows, USERS, GROUPS), folder_roles_by_email(rows, USERS, GROUPS))
        self.assertEqual(shares, [])

    def test_inherit_off_uses_secret_rows(self):
        folder_rows = [
            {'userId': 2, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'},
            {'userId': 3, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'},
        ]
        secret_rows = [
            {'userId': 2, 'secretAccessRoleName': 'Owner'},
            {'userId': 3, 'secretAccessRoleName': 'Edit'},
        ]
        shares = nsf_record_shares_for_secret_acl(
            record_roles_by_email(secret_rows, USERS, GROUPS),
            folder_roles_by_email(folder_rows, USERS, GROUPS))
        self.assertEqual(shares, [('priya@example.com', 'full-manager')])

    def test_user_not_on_folder_gets_share(self):
        folder_rows = [{'userId': 3, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'List'}]
        secret_rows = [{'userId': 2, 'secretAccessRoleName': 'Owner'}]
        shares = nsf_record_shares_for_secret_acl(
            record_roles_by_email(secret_rows, USERS, GROUPS),
            folder_roles_by_email(folder_rows, USERS, GROUPS))
        self.assertEqual(shares, [('priya@example.com', 'full-manager')])

    def test_root_secret_shares_everyone(self):
        secret_rows = [
            {'userId': 2, 'secretAccessRoleName': 'Owner'},
            {'userId': 3, 'secretAccessRoleName': 'View'},
        ]
        shares = nsf_record_shares_for_secret_acl(record_roles_by_email(secret_rows, USERS, GROUPS), {})
        self.assertEqual(sorted(shares), [('david@example.com', 'viewer'), ('priya@example.com', 'full-manager')])

    def test_group_member_covered_by_team_no_duplicate(self):
        rows = [{'groupId': 10, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'}]
        shares = nsf_record_shares_for_secret_acl(
            record_roles_by_email(rows, USERS, GROUPS), folder_roles_by_email(rows, USERS, GROUPS))
        self.assertEqual(shares, [])

    def test_effective_folder_rows_walks_to_ancestor(self):
        from keepercommander.importer.thycotic.thycotic import ThycoticImporter
        parent_rows = [{'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'}]
        sub_rows = [{'userId': 3, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'List'}]
        folders = {
            1: {'id': 1, 'inheritPermissions': True, 'parentFolderId': None},
            2: {'id': 2, 'inheritPermissions': False, 'parentFolderId': 1, 'permissions': parent_rows},
            3: {'id': 3, 'inheritPermissions': True, 'parentFolderId': 2},
            4: {'id': 4, 'inheritPermissions': False, 'parentFolderId': 3, 'permissions': sub_rows},
        }
        self.assertIs(ThycoticImporter._effective_folder_rows(folders, 3), parent_rows)
        self.assertIs(ThycoticImporter._effective_folder_rows(folders, 4), sub_rows)
        self.assertEqual(ThycoticImporter._effective_folder_rows(folders, 1), [])
        self.assertEqual(ThycoticImporter._effective_folder_rows(folders, None), [])

    def test_effective_folder_rows_stops_on_empty_custom_acl(self):
        """inherit=False with an empty permissions list must not walk to the parent."""
        from keepercommander.importer.thycotic.thycotic import ThycoticImporter
        parent_rows = [{'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'}]
        folders = {
            2: {'id': 2, 'inheritPermissions': False, 'parentFolderId': 1, 'permissions': parent_rows},
            5: {'id': 5, 'inheritPermissions': False, 'parentFolderId': 2, 'permissions': []},
        }
        self.assertEqual(ThycoticImporter._effective_folder_rows(folders, 5), [])

    def test_import_user_excluded_before_diff(self):
        record_roles = {'sarah@example.com': 'full-manager', 'priya@example.com': 'viewer'}
        filtered = {email: role for email, role in record_roles.items() if email != 'sarah@example.com'}
        shares = nsf_record_shares_for_secret_acl(filtered, {})
        self.assertEqual(shares, [('priya@example.com', 'viewer')])


class TestSecretAclOverrides(unittest.TestCase):
    """Test secret-level ACL override scenarios."""

    def test_secret_viewer_folder_content_manager(self):
        """Folder grants content-manager, secret grants viewer → delta."""
        folder_roles = {'user@example.com': 'content-manager'}
        secret_roles = {'user@example.com': 'viewer'}

        deltas = nsf_record_shares_for_secret_acl(secret_roles, folder_roles)
        self.assertEqual(len(deltas), 1)
        self.assertIn(('user@example.com', 'viewer'), deltas)

    def test_secret_content_manager_folder_viewer(self):
        """Folder grants viewer, secret grants content-manager → delta."""
        folder_roles = {'user@example.com': 'viewer'}
        secret_roles = {'user@example.com': 'content-manager'}

        deltas = nsf_record_shares_for_secret_acl(secret_roles, folder_roles)
        self.assertEqual(len(deltas), 1)
        self.assertIn(('user@example.com', 'content-manager'), deltas)

    def test_secret_full_manager_folder_viewer(self):
        """Folder grants viewer, secret grants full-manager → delta."""
        folder_roles = {'user@example.com': 'viewer'}
        secret_roles = {'user@example.com': 'full-manager'}

        deltas = nsf_record_shares_for_secret_acl(secret_roles, folder_roles)
        self.assertEqual(len(deltas), 1)
        self.assertIn(('user@example.com', 'full-manager'), deltas)

    def test_mixed_deltas_and_matches(self):
        """Some users match, some differ."""
        folder_roles = {
            'user1@example.com': 'viewer',
            'user2@example.com': 'content-manager',
            'user3@example.com': 'full-manager',
        }
        secret_roles = {
            'user1@example.com': 'viewer',  # match, no delta
            'user2@example.com': 'full-manager',  # differ, delta
            'user3@example.com': 'viewer',  # differ, delta
        }

        deltas = nsf_record_shares_for_secret_acl(secret_roles, folder_roles)
        self.assertEqual(len(deltas), 2)
        self.assertIn(('user2@example.com', 'full-manager'), deltas)
        self.assertIn(('user3@example.com', 'viewer'), deltas)


class TestRevokedFolderEmails(unittest.TestCase):
    """Folder principals omitted from a non-inheriting secret ACL."""

    def test_revoked_when_user_removed_from_secret(self):
        folder = {'alice@example.com': 'full-manager', 'bob@example.com': 'viewer'}
        secret = {'bob@example.com': 'viewer'}
        self.assertEqual(revoked_folder_emails(folder, secret), ['alice@example.com'])

    def test_no_revocation_when_all_folder_members_present(self):
        folder = {'alice@example.com': 'full-manager'}
        secret = {'alice@example.com': 'viewer', 'bob@example.com': 'viewer'}
        self.assertEqual(revoked_folder_emails(folder, secret), [])

    def test_empty_secret_revokes_everyone_on_folder(self):
        folder = {'alice@example.com': 'full-manager', 'bob@example.com': 'viewer'}
        self.assertEqual(
            revoked_folder_emails(folder, {}),
            ['alice@example.com', 'bob@example.com'])

    def test_nsf_record_shares_for_secret_acl_does_not_emit_revocations(self):
        """Positive deltas only — removals are tracked separately."""
        folder = {'alice@example.com': 'full-manager'}
        secret = {}
        self.assertEqual(nsf_record_shares_for_secret_acl(secret, folder), [])
        self.assertEqual(revoked_folder_emails(folder, secret), ['alice@example.com'])


class TestNarrowedFolderEmails(unittest.TestCase):
    """Missing or lower secret roles relative to the folder baseline."""

    def test_revocation_and_downgrade(self):
        folder = {
            'alice@example.com': 'full-manager',
            'bob@example.com': 'content-manager',
            'cara@example.com': 'viewer',
        }
        secret = {
            'bob@example.com': 'viewer',
            'cara@example.com': 'viewer',
        }
        self.assertEqual(
            narrowed_folder_emails(folder, secret),
            ['alice@example.com', 'bob@example.com'],
        )

    def test_raise_or_equal_is_not_narrowing(self):
        folder = {'alice@example.com': 'viewer'}
        secret = {'alice@example.com': 'full-manager', 'bob@example.com': 'viewer'}
        self.assertEqual(narrowed_folder_emails(folder, secret), [])


class TestApplyNsfSecretAclOrchestration(unittest.TestCase):
    """End-to-end ThycoticImporter._apply_nsf_secret_acl behavior."""

    def setUp(self):
        self.importer = ThycoticImporter()
        self.auth = MagicMock()
        self.last_shared_folders = []

    def _apply(self, secret, folder_id, folders, secret_rows, users=None, groups=None, params=None,
               secret_permissions=None, folder_baselines=None):
        record = Record()
        record.title = secret.get('name') or 'secret'
        users = users or USERS
        groups = groups or GROUPS
        secret_id = secret.get('id') or 1
        if secret_permissions is None:
            secret_permissions = {secret_id: secret_rows}
        if folder_baselines is None:
            folder_baselines = {}
        self.last_shared_folders = self.importer._apply_nsf_secret_acl(
            record, secret, secret_id, folder_id, folders,
            users, groups, secret_permissions, folder_baselines, self.auth,
            params=params) or []
        return record

    def test_revocation_isolates_secret_to_restricted_folder(self):
        """Folder owner omitted from secret → Restricted folder with secret ACL only."""
        parent_rows = [
            {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
            {'userId': 3, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'},
        ]
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': parent_rows,
            },
        }
        secret = {'id': 99, 'name': 'Executive Comp', 'enableInheritPermissions': False}
        secret_rows = [{'userId': 3, 'secretAccessRoleName': 'Edit'}]

        with self.assertLogs(level='WARNING') as logs:
            record = self._apply(secret, 10, folders, secret_rows)

        self.assertFalse(getattr(record, 'nsf_record_shares', None))
        self.assertEqual(record.folders[0].path, 'Finance - Restricted')
        self.assertEqual(len(self.importer._nsf_isolated_access), 1)
        secret_id, title, path = self.importer._nsf_isolated_access[0]
        self.assertEqual((secret_id, title, path),
                         (99, 'Executive Comp', 'Finance - Restricted'))
        self.assertEqual(len(self.last_shared_folders), 1)
        grants = {(perm.name, perm.role) for perm in self.last_shared_folders[0].permissions}
        self.assertEqual(grants, {('david@example.com', 'content-manager')})
        self.assertTrue(any('Finance - Restricted' in line for line in logs.output))
        self.assertIn(ISOLATED_ACCESS_ACTION, ' '.join(logs.output))

    def test_downgrade_isolates_secret(self):
        """Folder Edit lowered to View on the secret → Restricted folder."""
        parent_rows = [
            {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
            {'userId': 3, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'},
        ]
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': parent_rows,
            },
        }
        secret = {'id': 40, 'name': 'Downgrade', 'enableInheritPermissions': False}
        secret_rows = [
            {'userId': 2, 'secretAccessRoleName': 'Owner'},
            {'userId': 3, 'secretAccessRoleName': 'View'},
        ]
        record = self._apply(secret, 10, folders, secret_rows)
        self.assertEqual(record.folders[0].path, 'Finance - Restricted')
        grants = {(perm.name, perm.role) for perm in self.last_shared_folders[0].permissions}
        self.assertEqual(grants, {
            ('priya@example.com', 'full-manager'),
            ('david@example.com', 'viewer'),
        })

    def test_same_acl_secrets_share_one_restricted_folder(self):
        parent_rows = [
            {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
            {'userId': 3, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'},
        ]
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': parent_rows,
            },
        }
        secret_rows = [{'userId': 3, 'secretAccessRoleName': 'Edit'}]
        first = self._apply(
            {'id': 1, 'name': 'A', 'enableInheritPermissions': False},
            10, folders, secret_rows)
        first_shared = list(self.last_shared_folders)
        second = self._apply(
            {'id': 2, 'name': 'B', 'enableInheritPermissions': False},
            10, folders, secret_rows)
        self.assertEqual(first.folders[0].path, 'Finance - Restricted')
        self.assertEqual(second.folders[0].path, 'Finance - Restricted')
        self.assertEqual(len(first_shared), 1)
        self.assertEqual(self.last_shared_folders, [])

    def test_additive_override_stays_in_folder(self):
        """Secret only adds a principal → keep folder path and direct shares."""
        parent_rows = [
            {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
            {'userId': 3, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'},
        ]
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': parent_rows,
            },
        }
        secret = {'id': 55, 'name': 'Additive', 'enableInheritPermissions': False}
        secret_rows = [
            {'userId': 2, 'secretAccessRoleName': 'Owner'},
            {'userId': 3, 'secretAccessRoleName': 'Edit'},
            {'userId': 4, 'secretAccessRoleName': 'View'},
        ]
        record = self._apply(secret, 10, folders, secret_rows)
        self.assertFalse(getattr(record, 'folders', None))
        self.assertEqual(self.last_shared_folders, [])
        shares = {(share.recipient_email, share.role) for share in (record.nsf_record_shares or [])}
        self.assertIn(('clint@example.com', 'viewer'), shares)

    def test_permission_read_failure_isolates_with_no_grants(self):
        secret = {'id': 5, 'name': 'Unreadable', 'enableInheritPermissions': False}
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None,
                'permissions': [
                    {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
                ],
            },
        }
        self.auth.thycotic_search.side_effect = RuntimeError('boom')
        record = Record()
        record.title = 'Unreadable'
        shared = self.importer._apply_nsf_secret_acl(
            record, secret, 5, 10, folders, USERS, GROUPS, None, {}, self.auth)
        self.assertEqual(record.folders[0].path, 'Finance - Restricted')
        self.assertEqual(shared[0].permissions, [])

    def test_implicit_inherit_break_uses_secret_rows_and_no_group_filter(self):
        """enableInheritPermissions True/omitted but ACL differs → secret_rows, expand groups."""
        folder_rows = [
            {'userId': 2, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'},
            {'groupId': 10, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'},
        ]
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': folder_rows,
            },
        }
        # Flag says inherit ON (or omitted); secret ACL adds Owner for priya and omits group.
        secret = {'id': 50, 'name': 'Override', 'enableInheritPermissions': True}
        secret_rows = [
            {'userId': 2, 'secretAccessRoleName': 'Owner'},
            {'userId': 3, 'secretAccessRoleName': 'View'},
        ]
        params = MagicMock()
        params.user = 'importer@example.com'
        # Missing Keeper team → group excluded from folder_baseline only.
        self.importer._nsf_team_granted = lambda group, _params: False

        record = self._apply(secret, 10, folders, secret_rows, params=params)
        shares = {(share.recipient_email, share.role) for share in (record.nsf_record_shares or [])}
        # secret_rows used (Owner share for priya); group_filter=None so david from
        # secret user row is shared even though team is missing from folder baseline.
        self.assertIn(('priya@example.com', 'full-manager'), shares)
        self.assertIn(('david@example.com', 'viewer'), shares)
        # Team not on folder baseline → no revocation for group members via team.
        self.assertEqual(self.importer._nsf_revoked_access, [])

    def test_subfolder_missing_team_inherit_on_and_off(self):
        """Child inherits parent ACL; missing Keeper team filtered on inherit ON only."""
        parent_rows = [
            {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
            {'groupId': 10, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'},
        ]
        folders = {
            1: {
                'id': 1, 'folderPath': 'Parent', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': parent_rows,
            },
            2: {
                'id': 2, 'folderPath': 'Parent\\Child', 'inheritPermissions': True,
                'parentFolderId': 1,
            },
        }
        params = MagicMock()
        params.user = ''
        self.importer._nsf_team_granted = lambda group, _params: False

        # Inherit ON: record roles from folder rows with team filter → group members omitted.
        inherit_on = {'id': 1, 'name': 'Inherits', 'enableInheritPermissions': True}
        record_on = self._apply(inherit_on, 2, folders, secret_rows=[], params=params)
        # Folder Owner + secret Owner match → no share; group filtered out of both sides.
        self.assertFalse(getattr(record_on, 'nsf_record_shares', None))
        self.assertEqual(self.importer._nsf_revoked_access, [])

        # Inherit OFF: secret grants group member directly; group_filter=None.
        self.importer._nsf_revoked_access = []
        inherit_off = {'id': 2, 'name': 'Own ACL', 'enableInheritPermissions': False}
        secret_rows = [
            {'userId': 2, 'secretAccessRoleName': 'Owner'},
            {'userId': 3, 'secretAccessRoleName': 'Edit'},
        ]
        record_off = self._apply(inherit_off, 2, folders, secret_rows, params=params)
        shares = {(share.recipient_email, share.role) for share in (record_off.nsf_record_shares or [])}
        # david has folder role only via missing team → baseline lacks david → direct share.
        self.assertIn(('david@example.com', 'content-manager'), shares)
        self.assertEqual(self.importer._nsf_revoked_access, [])

    def test_root_inherit_true_with_permissions_matches_yield_grants(self):
        """Root inheritPermissions=True is skipped by yield; baseline must also be empty."""
        rows = [
            {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
        ]
        folders = {
            1: {
                'id': 1, 'folderPath': 'Rootish', 'inheritPermissions': True,
                'parentFolderId': None, 'permissions': rows,
            },
        }
        yielded = list(self.importer._yield_nsf_shared_folders(
            self.auth, folders, USERS, GROUPS))
        self.assertEqual(yielded, [])

        secret = {'id': 7, 'name': 'In root', 'enableInheritPermissions': True}
        # Secret inherits; folder_rows empty (no custom-ACL ancestor) → uses secret_rows.
        secret_rows = [{'userId': 2, 'secretAccessRoleName': 'Owner'}]
        record = self._apply(secret, 1, folders, secret_rows)
        shares = {(share.recipient_email, share.role) for share in (record.nsf_record_shares or [])}
        # No folder baseline (matches yield) → every secret principal gets a direct share.
        self.assertEqual(shares, {('priya@example.com', 'full-manager')})
        self.assertEqual(self.importer._nsf_revoked_access, [])

    def test_reuses_lookups_permissions_and_folder_baseline(self):
        """Users, groups, and secret permissions are not fetched again per secret."""
        folder_rows = [
            {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
        ]
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': folder_rows,
            },
        }
        secret_permissions = {
            1: [{'userId': 2, 'secretAccessRoleName': 'View'}],
            2: [{'userId': 3, 'secretAccessRoleName': 'Edit'}],
        }
        baselines = {}
        with patch.object(ThycoticImporter, 'get_user_lookup') as users, \
                patch.object(ThycoticImporter, 'get_group_lookup') as groups, \
                patch('keepercommander.importer.thycotic.thycotic.folder_roles_by_email',
                      wraps=folder_roles_by_email) as roles:
            for secret_id, name in ((1, 'One'), (2, 'Two')):
                secret = {'id': secret_id, 'name': name, 'enableInheritPermissions': False}
                self._apply(
                    secret, 10, folders, secret_rows=[],
                    secret_permissions=secret_permissions, folder_baselines=baselines)

        users.assert_not_called()
        groups.assert_not_called()
        self.auth.thycotic_search.assert_not_called()
        self.assertEqual(roles.call_count, 1)
        self.assertIn(10, baselines)

    def test_missing_bulk_permissions_falls_back_to_one_request(self):
        secret = {'id': 5, 'name': 'Loose', 'enableInheritPermissions': False}
        self.auth.thycotic_search.return_value = [
            {'userId': 2, 'secretAccessRoleName': 'View'},
        ]
        record = Record()
        record.title = 'Loose'
        with patch.object(ThycoticImporter, 'get_user_lookup') as users, \
                patch.object(ThycoticImporter, 'get_group_lookup') as groups:
            self.importer._apply_nsf_secret_acl(
                record, secret, 5, None, {}, USERS, GROUPS, None, {}, self.auth)

        users.assert_not_called()
        groups.assert_not_called()
        self.auth.thycotic_search.assert_called_once()
        self.assertIn('secretId=5', self.auth.thycotic_search.call_args[0][0])
        shares = {(share.recipient_email, share.role) for share in (record.nsf_record_shares or [])}
        self.assertEqual(shares, {('priya@example.com', 'viewer')})

    def test_folder_yield_keeps_group_grant_and_highest_role(self):
        """userId <= 0 is a team grant, and a later lower role must not win."""
        rows = [
            {'userId': 0, 'groupId': 10, 'folderAccessRoleName': 'Owner'},
            {'userId': 0, 'groupId': 10, 'folderAccessRoleName': 'View'},
            {'userId': 2, 'groupId': 0, 'folderAccessRoleName': 'Owner'},
            {'userId': 2, 'groupId': 0, 'folderAccessRoleName': 'View'},
        ]
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'permissions': rows,
            },
        }
        yielded = list(self.importer._yield_nsf_shared_folders(
            self.auth, folders, USERS, GROUPS))
        self.assertEqual(len(yielded), 1)
        grants = {(perm.name, perm.role) for perm in yielded[0].permissions}
        self.assertEqual(grants, {
            ('test_group', 'full-manager'),
            ('priya@example.com', 'full-manager'),
        })


class TestPamRevokedOverride(unittest.TestCase):
    def test_record_revoked_override_finding(self):
        from keepercommander.importer.thycotic.pam.models import FindingCollector
        from keepercommander.importer.thycotic.pam.permission_mapper import PermissionMapper

        findings = FindingCollector()
        mapper = PermissionMapper(USERS, GROUPS, findings)
        folder_rows = [
            {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
            {'userId': 3, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'},
        ]
        secret_rows = [{'userId': 3, 'secretAccessRoleName': 'Edit'}]
        mapper.record_revoked_overrides(folder_rows, secret_rows, 'Executive Comp')
        items = list(findings)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].category, 'Secret permission')
        self.assertIn('priya@example.com', items[0].item)
        self.assertEqual(items[0].action, REVOKED_ACCESS_ACTION)

    def test_secret_acl_narrows_folder_for_revoke_and_downgrade(self):
        from keepercommander.importer.thycotic.pam.models import FindingCollector
        from keepercommander.importer.thycotic.pam.permission_mapper import PermissionMapper

        mapper = PermissionMapper(USERS, GROUPS, FindingCollector())
        folder_rows = [
            {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
            {'userId': 3, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'},
        ]
        self.assertTrue(mapper.secret_acl_narrows_folder(
            folder_rows, [{'userId': 3, 'secretAccessRoleName': 'Edit'}]))
        self.assertTrue(mapper.secret_acl_narrows_folder(
            folder_rows,
            [
                {'userId': 2, 'secretAccessRoleName': 'Owner'},
                {'userId': 3, 'secretAccessRoleName': 'View'},
            ],
        ))
        self.assertFalse(mapper.secret_acl_narrows_folder(
            folder_rows,
            [
                {'userId': 2, 'secretAccessRoleName': 'Owner'},
                {'userId': 3, 'secretAccessRoleName': 'Edit'},
                {'userId': 4, 'secretAccessRoleName': 'View'},
            ],
        ))

    def test_record_isolated_secret_finding(self):
        from keepercommander.importer.thycotic.pam.models import FindingCollector
        from keepercommander.importer.thycotic.pam.permission_mapper import PermissionMapper

        findings = FindingCollector()
        mapper = PermissionMapper(USERS, GROUPS, findings)
        mapper.record_isolated_secret('Executive Comp', 'Finance - Restricted')
        items = list(findings)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].category, 'Secret permission')
        self.assertIn('Finance - Restricted', items[0].action)
        self.assertIn(ISOLATED_ACCESS_ACTION.split(';')[0], items[0].action)


class TestMergeNsfRoles(unittest.TestCase):
    def test_requestor_plus_viewer_does_not_escalate(self):
        self.assertEqual(merge_record_access_roles('viewer', 'requestor'), 'viewer')
        self.assertEqual(merge_nsf_roles('viewer', 'requestor'), 'viewer')

    def test_unknown_role_raises(self):
        with self.assertRaises(ValueError):
            merge_nsf_roles('owner', 'viewer')

    def test_casing_and_underscores_are_normalized(self):
        self.assertEqual(merge_nsf_roles('Viewer', None), 'viewer')
        self.assertEqual(merge_nsf_roles('full_manager', 'viewer'), 'full-manager')
        self.assertEqual(RoleResolver.role_weight('Full_Manager'), 5)
        self.assertEqual(RoleResolver.role_weight('Viewer'), 1)

    def test_string_user_id_and_nested_group(self):
        users = {
            1: {'emailAddress': 'alice@example.com'},
            2: {'emailAddress': 'bob@example.com'},
        }
        groups = {
            10: {'name': 'parent', 'users': [], 'groups': ['11']},
            11: {'name': 'child', 'users': ['2'], 'groups': []},
        }
        rows = [
            {'userId': '1', 'groupId': 0, 'secretAccessRoleName': 'View'},
            {'userId': 0, 'groupId': '10', 'secretAccessRoleName': 'Edit'},
        ]
        roles = record_roles_by_email(rows, users, groups)
        self.assertEqual(roles['alice@example.com'], 'viewer')
        self.assertEqual(roles['bob@example.com'], 'content-manager')


if __name__ == '__main__':
    unittest.main()
