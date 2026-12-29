#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import unittest
from unittest.mock import MagicMock, patch

from keepercommander.importer.importer import Record
from keepercommander.importer.thycotic.nsf_acl import (
    ISOLATED_ACCESS_ACTION,
    UNREADABLE_ACL_SKIP_REASON,
    downgraded_folder_roles,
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

    def test_effective_folder_rows_stops_when_custom_acl_key_is_missing(self):
        """NSF get_folders used to omit empty permission lists; that must not inherit the parent."""
        from keepercommander.importer.thycotic.thycotic import ThycoticImporter
        parent_rows = [{'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'}]
        folders = {
            2: {'id': 2, 'inheritPermissions': False, 'parentFolderId': 1, 'permissions': parent_rows},
            5: {'id': 5, 'inheritPermissions': False, 'parentFolderId': 2},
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


class TestDowngradedFolderRoles(unittest.TestCase):
    """Secret role lower than folder role — a record share cannot reduce folder access."""

    def test_owner_folder_view_secret_is_downgrade(self):
        folder = {'alice@example.com': 'full-manager'}
        secret = {'alice@example.com': 'viewer'}
        self.assertEqual(downgraded_folder_roles(folder, secret),
                         [('alice@example.com', 'full-manager', 'viewer')])

    def test_equal_roles_not_flagged(self):
        folder = {'alice@example.com': 'content-manager'}
        secret = {'alice@example.com': 'content-manager'}
        self.assertEqual(downgraded_folder_roles(folder, secret), [])

    def test_higher_secret_role_not_flagged(self):
        folder = {'alice@example.com': 'viewer'}
        secret = {'alice@example.com': 'content-manager'}
        self.assertEqual(downgraded_folder_roles(folder, secret), [])

    def test_incomparable_roles_flagged(self):
        """share-manager grants update-access that content-manager lacks."""
        folder = {'alice@example.com': 'share-manager'}
        secret = {'alice@example.com': 'content-manager'}
        self.assertEqual(downgraded_folder_roles(folder, secret),
                         [('alice@example.com', 'share-manager', 'content-manager')])

    def test_omitted_and_no_folder_role_not_flagged(self):
        folder = {'alice@example.com': 'full-manager'}
        secret = {'bob@example.com': 'viewer'}
        self.assertEqual(downgraded_folder_roles(folder, secret), [])
        self.assertEqual(downgraded_folder_roles({}, secret), [])
        self.assertEqual(downgraded_folder_roles(None, None), [])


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
        result = self.importer._apply_nsf_secret_acl(
            record, secret, secret_id, folder_id, folders,
            users, groups, secret_permissions, folder_baselines, self.auth,
            params=params)
        # _apply_nsf_secret_acl returns List[SharedFolder] | True (True=skip, list=isolation)
        record._nsf_skip = result is True
        self.last_shared_folders = result if result is not True else []
        return record

    def test_narrowed_acl_does_not_isolate_when_all_users_match(self):
        """When folder and secret have same users and roles, no narrowing occurs."""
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
        secret_rows = [
            {'userId': 2, 'secretAccessRoleName': 'Owner'},
            {'userId': 3, 'secretAccessRoleName': 'Edit'},
        ]

        record = self._apply(secret, 10, folders, secret_rows)

        self.assertFalse(record._nsf_skip)
        self.assertEqual(self.last_shared_folders, [])

    def test_downgrade_isolates_when_folder_owner_has_view_on_secret(self):
        """Priya Owner on folder; inherit OFF secret gives Priya View → Restricted folder."""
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
        secret_rows = [
            {'userId': 2, 'secretAccessRoleName': 'View'},
            {'userId': 3, 'secretAccessRoleName': 'Edit'},
        ]

        with self.assertLogs(level='WARNING'):
            record = self._apply(secret, 10, folders, secret_rows)

        self.assertFalse(record._nsf_skip)
        self.assertEqual(record.folders[0].path, 'Finance - Restricted')
        grants = {(perm.name, perm.role) for perm in self.last_shared_folders[0].permissions}
        self.assertEqual(grants, {
            ('priya@example.com', 'viewer'),
            ('david@example.com', 'content-manager'),
        })

    def test_downgrade_isolates_inheriting_secret(self):
        """Inherit ON with folder row Owner/View cannot leave full-manager on the record."""
        folder_rows = [
            {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'View'},
        ]
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': folder_rows,
            },
        }
        secret = {'id': 7, 'name': 'Inherited', 'enableInheritPermissions': True}

        with self.assertLogs(level='WARNING'):
            record = self._apply(secret, 10, folders, [])

        self.assertFalse(record._nsf_skip)
        self.assertEqual(record.folders[0].path, 'Finance - Restricted')
        grants = {(perm.name, perm.role) for perm in self.last_shared_folders[0].permissions}
        self.assertEqual(grants, {('priya@example.com', 'viewer')})

    def test_inherit_on_folder_only_rows_stay_in_original_folder(self):
        """Inherit ON folder-only rows keep folderAccessRoleName grants."""
        folder_rows = [
            {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': None},
        ]
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': folder_rows,
            },
        }
        secret = {'id': 7, 'name': 'Inherited', 'enableInheritPermissions': True}

        record = self._apply(secret, 10, folders, [])

        self.assertFalse(record._nsf_skip)
        self.assertEqual(self.last_shared_folders, [])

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

        self.assertFalse(record._nsf_skip)
        self.assertFalse(getattr(record, 'nsf_record_shares', None))
        self.assertEqual(record.folders[0].path, 'Finance - Restricted')
        self.assertEqual(len(self.importer._nsf_isolated_access), 1)
        secret_id, title, path = self.importer._nsf_isolated_access[0]
        self.assertEqual((secret_id, title, path),
                         (99, 'Executive Comp', 'Finance - Restricted'))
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

    def test_empty_inherit_off_acl_is_isolated(self):
        """Inherit OFF with no secret rows → Restricted folder with no grants."""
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

        with self.assertLogs(level='WARNING'):
            record = self._apply(secret, 10, folders, [])

        self.assertFalse(record._nsf_skip)
        self.assertEqual(record.folders[0].path, 'Finance - Restricted')
        self.assertEqual(self.last_shared_folders[0].permissions, [])

    def test_unreadable_inherit_off_acl_is_isolated(self):
        """A failed secret-permissions fetch isolates with no grants."""
        parent_rows = [
            {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
        ]
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': parent_rows,
            },
        }
        secret = {'id': 99, 'name': 'Executive Comp', 'enableInheritPermissions': False}
        self.auth.thycotic_search_complete.side_effect = RuntimeError('secret-permissions down')
        record = Record()
        record.title = 'Executive Comp'
        skipped_secrets = []

        with self.assertLogs(level='WARNING'):
            skipped = self.importer._skip_nsf_secret_if_folder_access_revoked(
                record, secret, 99, 10, folders, USERS, GROUPS, None, {}, self.auth,
                skipped_secrets)

        self.assertFalse(skipped)
        self.assertEqual(skipped_secrets, [])
        self.assertEqual(record.folders[0].path, 'Finance - Restricted')
        self.assertEqual(self.importer._nsf_pending_restricted[0].permissions, [])

    def test_inherit_on_absent_from_bulk_secret_permissions_stays_in_folder(self):
        folder_rows = [
            {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
        ]
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': folder_rows,
            },
        }
        secret = {'id': 7, 'name': 'Inherited', 'enableInheritPermissions': True}

        # Complete bulk map contains rows only for another secret, not secret 7.
        record = self._apply(
            secret, 10, folders, [],
            secret_permissions={99: [{'userId': 2, 'secretAccessRoleName': 'View'}]},
        )

        self.assertFalse(record._nsf_skip)
        self.assertEqual(self.last_shared_folders, [])
        self.assertFalse(getattr(record, 'folders', None))

    def test_inherit_on_isolation_keeps_folder_only_principal(self):
        folder_rows = [
            {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': None},
            {'userId': 3, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'View'},
        ]
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': folder_rows,
            },
        }
        secret = {'id': 7, 'name': 'Inherited', 'enableInheritPermissions': True}

        with self.assertLogs(level='WARNING'):
            record = self._apply(secret, 10, folders, [])

        self.assertFalse(record._nsf_skip)
        self.assertEqual(record.folders[0].path, 'Finance - Restricted')
        grants = {(perm.name, perm.role) for perm in self.last_shared_folders[0].permissions}
        self.assertEqual(grants, {
            ('priya@example.com', 'full-manager'),
            ('david@example.com', 'viewer'),
        })

    def test_restricted_folder_avoids_colliding_with_existing_delinea_and_keeper_folders(self):
        parent_rows = [
            {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
            {'userId': 3, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'},
        ]
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': parent_rows,
            },
            11: {
                'id': 11, 'folderPath': 'Finance - Restricted', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': parent_rows,
            },
        }
        params = MagicMock()
        params.user = ''
        params.nested_share_folders = {
            'uid-existing': {'name': 'Finance - Restricted #2', 'parent_uid': ''},
        }
        secret = {'id': 40, 'name': 'Narrow', 'enableInheritPermissions': False}
        secret_rows = [{'userId': 3, 'secretAccessRoleName': 'Edit'}]

        with self.assertLogs(level='WARNING'):
            record = self._apply(secret, 10, folders, secret_rows, params=params)

        self.assertEqual(record.folders[0].path, 'Finance - Restricted #3')
        self.assertEqual(self.last_shared_folders[0].path, 'Finance - Restricted #3')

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

    def test_skip_helper_isolates_revoked_secret(self):
        """Skip helper isolates a revoked secret instead of dropping it."""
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
        record = Record()
        record.title = 'Executive Comp'
        skipped_secrets = []

        skipped = self.importer._skip_nsf_secret_if_folder_access_revoked(
            record, secret, 99, 10, folders, USERS, GROUPS, {99: secret_rows},
            {}, self.auth, skipped_secrets)

        self.assertFalse(skipped)
        self.assertEqual(skipped_secrets, [])
        self.assertEqual(record.folders[0].path, 'Finance - Restricted')
        self.assertEqual(len(self.importer._nsf_pending_restricted), 1)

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

    def test_secret_override_with_all_folder_users_is_not_skipped(self):
        """Inherit OFF that keeps folder users and adds Dave still migrates."""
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
        secret = {'id': 88, 'name': 'Override', 'enableInheritPermissions': False}
        secret_rows = [
            {'userId': 2, 'secretAccessRoleName': 'Owner'},
            {'userId': 3, 'secretAccessRoleName': 'Edit'},
            {'userId': 4, 'secretAccessRoleName': 'View'},
        ]

        record = self._apply(secret, 10, folders, secret_rows)

        self.assertFalse(record._nsf_skip)
        shares = {(share.recipient_email, share.role) for share in (record.nsf_record_shares or [])}
        self.assertIn(('clint@example.com', 'viewer'), shares)

    def test_permission_read_failure_isolates_with_no_grants(self):
        """Failed permission read on narrowed ACL isolates secret with no grants."""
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
        self.auth.thycotic_search_complete.side_effect = RuntimeError('boom')
        record = Record()
        record.title = 'Unreadable'
        shared = self.importer._apply_nsf_secret_acl(
            record, secret, 5, 10, folders, USERS, GROUPS, None, {}, self.auth)
        self.assertEqual(record.folders[0].path, 'Finance - Restricted')
        self.assertEqual(shared[0].permissions, [])

    def test_revocation_of_only_the_import_user_does_not_skip(self):
        """The importing Keeper user is never granted a direct share, so omitting them is not a skip."""
        parent_rows = [
            {'userId': 1, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
            {'userId': 3, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'},
        ]
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': parent_rows,
            },
        }
        secret = {'id': 77, 'name': 'Importer omitted', 'enableInheritPermissions': False}
        secret_rows = [{'userId': 3, 'secretAccessRoleName': 'Edit'}]
        params = MagicMock()
        params.user = 'sarah@example.com'

        record = self._apply(secret, 10, folders, secret_rows, params=params)

        self.assertFalse(record._nsf_skip)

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

        # Inherit OFF: secret grants group member directly; group_filter=None.
        inherit_off = {'id': 2, 'name': 'Own ACL', 'enableInheritPermissions': False}
        secret_rows = [
            {'userId': 2, 'secretAccessRoleName': 'Owner'},
            {'userId': 3, 'secretAccessRoleName': 'Edit'},
        ]
        record_off = self._apply(inherit_off, 2, folders, secret_rows, params=params)
        shares = {(share.recipient_email, share.role) for share in (record_off.nsf_record_shares or [])}
        # david has folder role only via missing team → baseline lacks david → direct share.
        self.assertIn(('david@example.com', 'content-manager'), shares)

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
        self.auth.thycotic_search_complete.return_value = []
        secret_rows = [{'userId': 2, 'secretAccessRoleName': 'Owner'}]
        record = self._apply(secret, 1, folders, secret_rows)
        shares = {(share.recipient_email, share.role) for share in (record.nsf_record_shares or [])}
        # No folder baseline (matches yield) → every secret principal gets a direct share.
        self.assertEqual(shares, {('priya@example.com', 'full-manager')})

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
        self.auth.thycotic_search_complete.assert_not_called()
        self.assertEqual(roles.call_count, 1)
        self.assertIn(10, baselines)

    def test_missing_bulk_permissions_falls_back_to_one_request(self):
        secret = {'id': 5, 'name': 'Loose', 'enableInheritPermissions': False}
        self.auth.thycotic_search_complete.return_value = [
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
        self.auth.thycotic_search_complete.assert_called_once()
        self.assertIn('secretId=5', self.auth.thycotic_search_complete.call_args[0][0])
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

    def test_inherit_break_folder_is_yielded_without_permission_rows(self):
        """A Delinea folder that breaks inheritance must still become an NSF boundary."""
        folders = {
            11: {
                'id': 11,
                'folderPath': 'Scenario1-Parent-Empty',
                'inheritPermissions': False,
            },
        }
        yielded = list(self.importer._yield_nsf_shared_folders(
            self.auth, folders, USERS, GROUPS))
        self.assertEqual(len(yielded), 1)
        self.assertEqual(yielded[0].path, 'Scenario1-Parent-Empty')
        self.assertTrue(yielded[0].break_inheritance)
        self.assertEqual(yielded[0].permissions, [])

    def test_inherit_break_folder_is_yielded_when_all_rows_are_unmappable(self):
        folders = {
            12: {
                'id': 12,
                'folderPath': 'Unmappable-ACL',
                'inheritPermissions': False,
                'permissions': [
                    {'userId': 9999, 'folderAccessRoleName': 'Owner'},
                    {'groupId': 8888, 'folderAccessRoleName': 'View'},
                ],
            },
        }
        yielded = list(self.importer._yield_nsf_shared_folders(
            self.auth, folders, USERS, GROUPS))
        self.assertEqual(len(yielded), 1)
        self.assertEqual(yielded[0].path, 'Unmappable-ACL')
        self.assertTrue(yielded[0].break_inheritance)
        self.assertEqual(yielded[0].permissions, [])

    def test_non_string_secret_role_does_not_crash_role_helpers(self):
        self.assertIsNone(thycotic_secret_role_to_nsf_role(123))
        result = self.importer._build_nsf_secret_folder_permission(
            {'userId': 2, 'secretAccessRoleName': 123, 'folderAccessRoleName': 'Owner'},
            USERS,
            GROUPS,
            folder_path='Finance',
            params=None,
            old_domain=None,
            new_domain=None,
            inherited=True,
        )
        self.assertIsNone(result)

    def test_malformed_secret_rows_isolate_instead_of_widening_or_crashing(self):
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None,
                'permissions': [{'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'}],
            },
        }
        secret = {'id': 77, 'name': 'Malformed', 'enableInheritPermissions': True}
        for bad_rows in (
            [{'userId': 2, 'secretAccessRoleName': 123}],
            [{'secretAccessRoleName': 'View'}],
            ['corrupt'],
        ):
            with self.subTest(bad_rows=bad_rows):
                self.importer = ThycoticImporter()
                record = self._apply(secret, 10, folders, bad_rows)
                self.assertFalse(record._nsf_skip)
                self.assertTrue(record.folders[0].path.startswith('Finance - Restricted'))
                self.assertEqual(self.last_shared_folders[0].permissions, [])

        # Unmapped/non-string secret role or mixed corrupt row on inherited folder rows must isolate with no grants.
        for bad_rows in (
            [{'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'CustomNoAccess'}],
            [{'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 123}],
            [{'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'}, {'secretAccessRoleName': 'View'}],
        ):
            with self.subTest(bad_rows=bad_rows):
                self.importer = ThycoticImporter()
                bad_folders = {
                    10: {
                        'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                        'parentFolderId': None,
                        'permissions': bad_rows,
                    },
                }
                record = self._apply(
                    {'id': 78, 'name': 'InheritedBadFolderRole', 'enableInheritPermissions': True},
                    10, bad_folders, [],
                )
                self.assertFalse(record._nsf_skip)
                self.assertEqual(record.folders[0].path, 'Finance - Restricted')
                self.assertEqual(self.last_shared_folders[0].permissions, [])

    def test_empty_granted_folder_group_downgraded_is_isolated(self):
        groups = {20: {'name': 'EmptyTeam', 'users': []}}
        params = MagicMock()
        params.user = ''
        params.available_team_cache = [{'team_name': 'EmptyTeam', 'team_uid': 't20'}]
        for inherits, folder_secret_role, secret_rows in (
            (False, 'Owner', [{'groupId': 20, 'secretAccessRoleName': 'View'}]),
            (True, 'View', []),
        ):
            with self.subTest(inherits=inherits):
                self.importer = ThycoticImporter()
                folders = {
                    10: {
                        'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                        'parentFolderId': None,
                        'permissions': [{
                            'groupId': 20,
                            'folderAccessRoleName': 'Owner',
                            'secretAccessRoleName': folder_secret_role,
                        }],
                    },
                }
                secret = {'id': 88, 'name': 'TeamDowngrade', 'enableInheritPermissions': inherits}
                record = self._apply(secret, 10, folders, secret_rows, groups=groups, params=params)
                self.assertFalse(record._nsf_skip)
                self.assertEqual(record.folders[0].path, 'Finance - Restricted')
                grants = {(p.name, p.role) for p in self.last_shared_folders[0].permissions}
                self.assertEqual(grants, {('EmptyTeam', 'viewer')})

        # Team whose Delinea members have no resolvable email must also isolate.
        ghost_groups = {21: {'name': 'GhostTeam', 'users': [999]}}
        params.available_team_cache = [{'team_name': 'GhostTeam', 'team_uid': 't21'}]
        self.importer = ThycoticImporter()
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None,
                'permissions': [{'groupId': 21, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'}],
            },
        }
        record = self._apply(
            {'id': 89, 'name': 'GhostDowngrade', 'enableInheritPermissions': False},
            10, folders, [{'groupId': 21, 'secretAccessRoleName': 'View'}],
            users={}, groups=ghost_groups, params=params,
        )
        self.assertEqual(record.folders[0].path, 'Finance - Restricted')
        self.assertEqual(
            {(p.name, p.role) for p in self.last_shared_folders[0].permissions},
            {('GhostTeam', 'viewer')},
        )

        # Team downgraded even when its only emailed member is import_user or has a direct Owner grant.
        ops_groups = {20: {'name': 'Ops', 'users': [2]}}
        params.available_team_cache = [{'team_name': 'Ops', 'team_uid': 't20'}]
        for import_user, secret_rows, expected in (
            ('priya@example.com', [{'groupId': 20, 'secretAccessRoleName': 'View'}], {('Ops', 'viewer')}),
            ('', [{'groupId': 20, 'secretAccessRoleName': 'View'}, {'userId': 2, 'secretAccessRoleName': 'Owner'}],
             {('Ops', 'viewer'), ('priya@example.com', 'full-manager')}),
        ):
            with self.subTest(import_user=import_user):
                params.user = import_user
                self.importer = ThycoticImporter()
                folders = {
                    10: {
                        'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                        'parentFolderId': None,
                        'permissions': [{'groupId': 20, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'}],
                    },
                }
                record = self._apply(
                    {'id': 90, 'name': 'OpsDowngrade', 'enableInheritPermissions': False},
                    10, folders, secret_rows, groups=ops_groups, params=params,
                )
                self.assertEqual(record.folders[0].path, 'Finance - Restricted')
                self.assertEqual({(p.name, p.role) for p in self.last_shared_folders[0].permissions}, expected)

    def test_reserved_folder_paths_include_root_and_orphaned_and_base_parent(self):
        params = MagicMock()
        params.nested_share_folders = {
            'u-root': {'name': 'Finance - Restricted', 'parent_uid': 'root'},
            'u-orphan': {'name': 'Finance - Restricted #2', 'parent_uid': 'missing-parent'},
            'u-base': {'name': 'Target', 'parent_uid': ''},
            'u-child': {'name': 'Finance - Restricted', 'parent_uid': 'u-base'},
        }
        root_reserved = ThycoticImporter._collect_reserved_folder_paths({}, params)
        self.assertIn('finance - restricted', root_reserved)
        self.assertIn('finance - restricted #2', root_reserved)
        self.assertIn('target', root_reserved)

        scoped_reserved = ThycoticImporter._collect_reserved_folder_paths(
            {}, params, base_parent_uid='u-base'
        )
        self.assertEqual(scoped_reserved, {'finance - restricted'})

        self.importer._nsf_reserved_folder_paths = {'finance - restricted'}
        path = self.importer._allocate_restricted_folder_path(
            'Finance', frozenset(), folders={}, params=params
        )
        self.assertEqual(path, 'Finance - Restricted #2')

    def test_empty_custom_acl_folder_is_yielded_with_broken_inheritance(self):
        folders = {
            2: {
                'id': 2, 'folderPath': 'Parent', 'inheritPermissions': False,
                'permissions': [
                    {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
                ],
            },
            5: {
                'id': 5, 'folderPath': 'Parent\\Child', 'inheritPermissions': False,
                'parentFolderId': 2, 'permissions': [],
            },
        }
        yielded = list(self.importer._yield_nsf_shared_folders(
            self.auth, folders, USERS, GROUPS))
        by_path = {folder.path: folder for folder in yielded}
        self.assertIn('Parent\\Child', by_path)
        self.assertTrue(by_path['Parent\\Child'].break_inheritance)
        self.assertEqual(by_path['Parent\\Child'].permissions, [])

    def test_get_folders_marks_non_list_permissions_unreadable(self):
        raw_folders = [
            {'id': 2, 'folderName': 'Finance', 'inheritPermissions': False, 'parentFolderId': None},
        ]

        def search(endpoint):
            if endpoint.startswith('/v1/folders'):
                return raw_folders
            if endpoint.startswith('/v1/folder-permissions'):
                return None
            raise AssertionError(endpoint)

        self.auth.thycotic_search.side_effect = search
        folders = self.importer.get_folders(self.auth, skip_permissions=False, collapse_heuristics=False)
        self.assertEqual(folders[2]['permissions'], [])
        self.assertTrue(folders[2].get('_permissions_unreadable'))

    def test_unreadable_folder_acl_skips_secret_in_nsf_import(self):
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': [], '_permissions_unreadable': True,
            },
        }
        secret = {'id': 99, 'name': 'Executive Comp', 'enableInheritPermissions': False}
        record = Record()
        record.title = 'Executive Comp'
        skipped_secrets = []

        with self.assertLogs(level='WARNING'):
            skipped = self.importer._skip_nsf_secret_if_folder_access_revoked(
                record, secret, 99, 10, folders, USERS, GROUPS, {99: []},
                {}, self.auth, skipped_secrets)

        self.assertTrue(skipped)
        self.assertIn('Folder permissions could not be read', skipped_secrets[0]['Message'])

    def test_failed_folder_retry_skips_secret_with_empty_baseline(self):
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': [],
            },
        }
        secret = {'id': 99, 'name': 'Executive Comp', 'enableInheritPermissions': False}
        self.auth.thycotic_search.side_effect = RuntimeError('folder acl down')
        record = Record()
        record.title = 'Executive Comp'
        skipped_secrets = []

        with self.assertLogs(level='WARNING'):
            skipped = self.importer._skip_nsf_secret_if_folder_access_revoked(
                record, secret, 99, 10, folders, USERS, GROUPS, {99: []},
                {}, self.auth, skipped_secrets)

        self.assertTrue(skipped)
        self.assertIn('Folder permissions could not be read', skipped_secrets[0]['Message'])

    def test_missing_inherit_flag_with_empty_secret_acl_is_isolated(self):
        parent_rows = [
            {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
        ]
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': parent_rows,
            },
        }
        secret = {'id': 99, 'name': 'No flag'}

        with self.assertLogs(level='WARNING'):
            record = self._apply(secret, 10, folders, [])

        self.assertFalse(record._nsf_skip)
        self.assertEqual(record.folders[0].path, 'Finance - Restricted')

    def test_inheriting_child_under_unreadable_custom_folder_is_skipped(self):
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': [], '_permissions_unreadable': True,
            },
            11: {
                'id': 11, 'folderPath': 'Finance\\Sub', 'inheritPermissions': True,
                'parentFolderId': 10,
            },
        }
        secret = {'id': 99, 'name': 'In child', 'enableInheritPermissions': True}
        record = Record()
        record.title = 'In child'
        skipped_secrets = []

        with self.assertLogs(level='WARNING'):
            skipped = self.importer._skip_nsf_secret_if_folder_access_revoked(
                record, secret, 99, 11, folders, USERS, GROUPS, {99: []},
                {}, self.auth, skipped_secrets)

        self.assertTrue(skipped)
        self.auth.thycotic_search.assert_not_called()
        self.assertIn(UNREADABLE_ACL_SKIP_REASON, skipped_secrets[0]['Message'])

    def test_effective_folder_empty_returning_rows_on_retry_skips_secret(self):
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': [],
            },
            11: {
                'id': 11, 'folderPath': 'Finance\\Sub', 'inheritPermissions': True,
                'parentFolderId': 10,
            },
        }
        self.auth.thycotic_search_complete.return_value = [
            {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
        ]
        secret = {'id': 99, 'name': 'Race', 'enableInheritPermissions': True}
        record = Record()
        record.title = 'Race'
        skipped_secrets = []

        with self.assertLogs(level='WARNING'):
            skipped = self.importer._skip_nsf_secret_if_folder_access_revoked(
                record, secret, 99, 11, folders, USERS, GROUPS, {99: []},
                {}, self.auth, skipped_secrets)

        self.assertTrue(skipped)
        endpoint = self.auth.thycotic_search_complete.call_args[0][0]
        self.assertIn('filter.folderId=10', endpoint)
        self.assertIn('changed after folder load', skipped_secrets[0]['Message'])

    def test_get_folders_collapse_heuristics_true_marks_non_list_unreadable(self):
        raw_folders = [
            {'id': 2, 'folderName': 'Finance', 'inheritPermissions': False, 'parentFolderId': None},
        ]

        def search(endpoint):
            if endpoint.startswith('/v1/folders'):
                return raw_folders
            if endpoint.startswith('/v1/folder-permissions'):
                return None
            raise AssertionError(endpoint)

        self.auth.thycotic_search.side_effect = search
        folders = self.importer.get_folders(self.auth, skip_permissions=False, collapse_heuristics=True)
        self.assertFalse(folders[2]['inheritPermissions'])
        self.assertEqual(folders[2]['permissions'], [])
        self.assertTrue(folders[2].get('_permissions_unreadable'))

    def test_unreadable_inherit_on_secret_acl_is_isolated_in_nsf_import(self):
        parent_rows = [
            {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
        ]
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': parent_rows,
            },
        }
        secret = {'id': 99, 'name': 'Maybe override', 'enableInheritPermissions': True}
        self.auth.thycotic_search_complete.side_effect = RuntimeError('secret-permissions down')
        record = Record()
        record.title = 'Maybe override'
        skipped_secrets = []

        with self.assertLogs(level='WARNING'):
            skipped = self.importer._skip_nsf_secret_if_folder_access_revoked(
                record, secret, 99, 10, folders, USERS, GROUPS, None, {}, self.auth,
                skipped_secrets)

        self.assertFalse(skipped)
        self.assertEqual(record.folders[0].path, 'Finance - Restricted')
        self.assertEqual(self.importer._nsf_pending_restricted[0].permissions, [])

    def test_empty_granted_folder_group_omitted_from_secret_is_isolated(self):
        parent_rows = [
            {'groupId': 20, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'},
        ]
        folders = {
            10: {
                'id': 10, 'folderPath': 'Finance', 'inheritPermissions': False,
                'parentFolderId': None, 'permissions': parent_rows,
            },
        }
        groups = {20: {'name': 'EmptyTeam', 'users': [], 'groups': []}}
        secret = {'id': 99, 'name': 'Restricted', 'enableInheritPermissions': False}
        self.importer._nsf_team_granted = lambda group, _params: True

        with self.assertLogs(level='WARNING'):
            record = self._apply(secret, 10, folders, [], groups=groups)

        self.assertFalse(record._nsf_skip)
        self.assertEqual(record.folders[0].path, 'Finance - Restricted')
        self.assertEqual(self.last_shared_folders[0].permissions, [])

    def test_missing_empty_granted_groups_skips_unknown_group_and_parses_string_id(self):
        baseline_rows = [
            {'groupId': '999', 'folderAccessRoleName': 'View'},
            {'groupId': '20', 'folderAccessRoleName': 'View'},
        ]
        groups = {20: {'name': 'EmptyTeam', 'users': [], 'groups': []}}
        missing = self.importer._find_missing_empty_granted_groups(
            baseline_rows, [], groups, params=None
        )
        self.assertEqual(missing, [('EmptyTeam', 'viewer')])
        matched = self.importer._find_missing_empty_granted_groups(
            baseline_rows, [{'groupId': '20', 'secretAccessRoleName': 'View'}],
            groups, params=None
        )
        self.assertEqual(matched, [])


class TestKeeperFolderPathsAfterInheritBreak(unittest.TestCase):
    """Inherit-off Delinea folders are imported beside their parent in Keeper."""

    def _keeper_paths(self, folders):
        ThycoticImporter._rewrite_folder_paths_for_keeper(folders)
        return {folder_id: folder['folderPath'] for folder_id, folder in folders.items()}

    def test_inherit_off_child_becomes_sibling_of_parent(self):
        folders = {
            10: {
                'id': 10, 'folderName': 'Break Inheritance Testing',
                'parentFolderId': None, 'inheritPermissions': False,
                'folderPath': 'Break Inheritance Testing',
            },
            11: {
                'id': 11, 'folderName': 'Scenario1-Parent-Empty',
                'parentFolderId': 10, 'inheritPermissions': False,
                'folderPath': 'Break Inheritance Testing\\Scenario1-Parent-Empty',
            },
            12: {
                'id': 12, 'folderName': 'Scenario1-Child',
                'parentFolderId': 11, 'inheritPermissions': True,
                'folderPath': 'Break Inheritance Testing\\Scenario1-Parent-Empty\\Scenario1-Child',
            },
        }
        paths = self._keeper_paths(folders)
        self.assertEqual(paths[10], 'Break Inheritance Testing')
        self.assertEqual(paths[11], 'Scenario1-Parent-Empty')
        self.assertEqual(paths[12], 'Scenario1-Parent-Empty\\Scenario1-Child')
        self.assertEqual(
            folders[11]['delineaFolderPath'],
            'Break Inheritance Testing\\Scenario1-Parent-Empty')

    def test_inheriting_grandchild_stays_under_relocated_child(self):
        folders = {
            10: {
                'id': 10, 'folderName': 'Break Inheritance Testing',
                'parentFolderId': None, 'inheritPermissions': False,
            },
            11: {
                'id': 11, 'folderName': 'Child folder1',
                'parentFolderId': 10, 'inheritPermissions': False,
            },
            12: {
                'id': 12, 'folderName': 'Grandchild',
                'parentFolderId': 11, 'inheritPermissions': True,
            },
        }
        paths = self._keeper_paths(folders)
        self.assertEqual(paths[11], 'Child folder1')
        self.assertEqual(paths[12], 'Child folder1\\Grandchild')

    def test_nested_inherit_off_child_becomes_sibling_under_grandparent(self):
        folders = {
            1: {
                'id': 1, 'folderName': 'A',
                'parentFolderId': None, 'inheritPermissions': False,
                'folderPath': 'A',
            },
            2: {
                'id': 2, 'folderName': 'B',
                'parentFolderId': 1, 'inheritPermissions': True,
                'folderPath': 'A\\B',
            },
            3: {
                'id': 3, 'folderName': 'C',
                'parentFolderId': 2, 'inheritPermissions': False,
                'folderPath': 'A\\B\\C',
            },
        }
        paths = self._keeper_paths(folders)
        self.assertEqual(paths[2], 'A\\B')
        self.assertEqual(paths[3], 'A\\C')

    def test_filtered_root_keeps_original_ancestor_path(self):
        folders = {
            10: {
                'id': 10, 'folderName': 'Break Inheritance Testing',
                'parentFolderId': 9, 'inheritPermissions': False,
                'folderPath': 'Company\\Break Inheritance Testing',
            },
            11: {
                'id': 11, 'folderName': 'Scenario1-Parent-Empty',
                'parentFolderId': 10, 'inheritPermissions': False,
                'folderPath': 'Company\\Break Inheritance Testing\\Scenario1-Parent-Empty',
            },
        }
        paths = self._keeper_paths(folders)
        self.assertEqual(paths[10], 'Company\\Break Inheritance Testing')
        self.assertEqual(paths[11], 'Company\\Scenario1-Parent-Empty')

    def test_duplicate_relocated_names_are_uniquified(self):
        folders = {
            10: {
                'id': 10, 'folderName': 'Parent One',
                'parentFolderId': None, 'inheritPermissions': False,
            },
            20: {
                'id': 20, 'folderName': 'Parent Two',
                'parentFolderId': None, 'inheritPermissions': False,
            },
            11: {
                'id': 11, 'folderName': 'Child folder1',
                'parentFolderId': 10, 'inheritPermissions': False,
            },
            21: {
                'id': 21, 'folderName': 'Child folder1',
                'parentFolderId': 20, 'inheritPermissions': False,
            },
        }
        paths = self._keeper_paths(folders)
        self.assertEqual(paths[11], 'Child folder1')
        self.assertEqual(paths[21], 'Child folder1 (Parent Two)')
        self.assertNotEqual(paths[11], paths[21])

    def test_rewrite_folder_paths_handles_parent_cycle(self):
        folders = {
            1: {
                'id': 1, 'folderName': 'A',
                'parentFolderId': 2, 'inheritPermissions': False,
                'folderPath': 'A',
            },
            2: {
                'id': 2, 'folderName': 'B',
                'parentFolderId': 1, 'inheritPermissions': False,
                'folderPath': 'B',
            },
        }
        paths = self._keeper_paths(folders)
        self.assertEqual(set(paths), {1, 2})

    def test_folder_acl_narrower_handles_ancestor_cycle(self):
        folders = {
            1: {
                'id': 1, 'folderName': 'A',
                'parentFolderId': 2, 'inheritPermissions': False,
                'permissions': [{'userId': 2, 'folderAccessRoleId': 1, 'secretAccessRoleId': 1}],
            },
            2: {
                'id': 2, 'folderName': 'B',
                'parentFolderId': 3, 'inheritPermissions': True,
            },
            3: {
                'id': 3, 'folderName': 'C',
                'parentFolderId': 2, 'inheritPermissions': True,
            },
        }
        self.assertTrue(ThycoticImporter._folder_acl_is_narrower_than_parent(folders, 1))

    def test_relocated_folder_avoids_existing_keeper_root_folder(self):
        params = MagicMock()
        params.nested_share_folders = {
            'u-conf': {'name': 'Confidential', 'parent_uid': 'root'},
        }
        folders = {
            10: {
                'id': 10, 'folderName': 'Finance',
                'parentFolderId': None, 'inheritPermissions': False,
                'folderPath': 'Finance',
            },
            11: {
                'id': 11, 'folderName': 'Confidential',
                'parentFolderId': 10, 'inheritPermissions': False,
                'folderPath': 'Finance\\Confidential',
            },
        }
        ThycoticImporter._rewrite_folder_paths_for_keeper(folders, params=params)
        self.assertEqual(folders[10]['folderPath'], 'Finance')
        self.assertEqual(folders[11]['folderPath'], 'Confidential (Finance)')

    def test_folder_narrower_handles_string_ids_and_detects_role_downgrade(self):
        folders = {
            1: {
                'id': 1, 'folderName': 'Parent',
                'parentFolderId': None, 'inheritPermissions': False,
                'permissions': [
                    {'userId': '2', 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
                ],
            },
            2: {
                'id': 2, 'folderName': 'Child',
                'parentFolderId': 1, 'inheritPermissions': False,
                'permissions': [
                    {'userId': '2', 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'},
                ],
            },
        }
        self.assertTrue(ThycoticImporter._folder_acl_is_narrower_than_parent(folders, 2))


class TestPamRevokedOverride(unittest.TestCase):
    def test_find_revoked_principals_returns_omitted_user(self):
        from keepercommander.importer.thycotic.pam.models import FindingCollector
        from keepercommander.importer.thycotic.pam.permission_mapper import PermissionMapper

        mapper = PermissionMapper(USERS, GROUPS, FindingCollector())
        folder_rows = [
            {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
            {'userId': 3, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'},
        ]
        secret_rows = [{'userId': 3, 'secretAccessRoleName': 'Edit'}]
        revoked = mapper.find_revoked_principals(folder_rows, secret_rows)
        self.assertEqual([principal.email for principal in revoked], ['priya@example.com'])

    def test_secret_listing_group_members_is_not_a_revocation(self):
        from keepercommander.importer.thycotic.pam.models import FindingCollector
        from keepercommander.importer.thycotic.pam.permission_mapper import PermissionMapper

        mapper = PermissionMapper(USERS, GROUPS, FindingCollector())
        folder_rows = [
            {'groupId': 10, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'},
        ]
        secret_rows = [
            {'userId': 3, 'secretAccessRoleName': 'Edit'},
            {'userId': 4, 'secretAccessRoleName': 'Edit'},
        ]
        self.assertEqual(mapper.find_revoked_principals(folder_rows, secret_rows), [])

    def test_missing_and_empty_folder_groups_stay_revoked(self):
        from keepercommander.importer.thycotic.pam.models import FindingCollector
        from keepercommander.importer.thycotic.pam.permission_mapper import PermissionMapper

        groups = {20: {'name': 'EmptyTeam', 'users': [], 'groups': []}}
        mapper = PermissionMapper(USERS, groups, FindingCollector())
        folder_rows = [
            {'groupId': 99, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'},
            {'groupId': 20, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'},
        ]
        revoked = mapper.find_revoked_principals(folder_rows, [])
        self.assertEqual({principal.source_id for principal in revoked}, {20, 99})

    def test_unmapped_secret_role_does_not_prevent_revocation(self):
        from keepercommander.importer.thycotic.pam.models import FindingCollector
        from keepercommander.importer.thycotic.pam.permission_mapper import PermissionMapper

        mapper = PermissionMapper(USERS, GROUPS, FindingCollector())
        folder_rows = [
            {'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
        ]
        secret_rows = [
            {'userId': 2, 'secretAccessRoleName': 'CustomNoAccess'},
        ]
        revoked = mapper.find_revoked_principals(folder_rows, secret_rows)
        self.assertEqual([principal.source_id for principal in revoked], [2])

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

    def test_downgrade_detects_team_user_overlap_and_non_linear_roles(self):
        from keepercommander.importer.thycotic.pam.models import FindingCollector
        from keepercommander.importer.thycotic.pam.permission_mapper import PermissionMapper

        groups = {10: {'name': 'Ops', 'users': [2, 3]}}
        mapper = PermissionMapper(USERS, groups, FindingCollector())

        # Folder grants team Ops Owner; secret grants both members View directly.
        self.assertTrue(mapper.secret_acl_narrows_folder(
            [{'groupId': 10, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'}],
            [
                {'userId': 2, 'secretAccessRoleName': 'View'},
                {'userId': 3, 'secretAccessRoleName': 'View'},
            ],
        ))
        # Folder grants Priya Owner directly; secret grants team Ops View.
        self.assertTrue(mapper.secret_acl_narrows_folder(
            [{'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'}],
            [{'groupId': 10, 'secretAccessRoleName': 'View'}],
        ))
        # Folder grants share-manager (weight 2); secret grants content-manager (weight 3).
        self.assertTrue(mapper.secret_acl_narrows_folder(
            [{'userId': 2, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'View'}],
            [{'userId': 2, 'secretAccessRoleName': 'Edit'}],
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
