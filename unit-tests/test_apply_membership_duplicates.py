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

import json
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from keepercommander.importer import commands, imp_exp
from keepercommander.importer.importer import PathDelimiter, Permission, SharedFolder
from keepercommander.subfolder import (
    BaseFolderNode,
    NestedShareFolderNode,
    SharedFolderNode,
    UserFolderNode,
)


def _make_node(cls, uid, name, parent_uid=None):
    node = cls()
    node.uid = uid
    node.name = name
    node.parent_uid = parent_uid
    return node


def _make_params(folder_nodes, shared_uids, nsf_uids=None, batch_mode=False):
    folder_cache = {node.uid: node for node in folder_nodes}
    shared_folder_cache = {uid: {'shared_folder_uid': uid} for uid in shared_uids}
    nested_share_folders = {uid: {'name': folder_cache[uid].name} for uid in (nsf_uids or []) if uid in folder_cache}
    return SimpleNamespace(
        folder_cache=folder_cache,
        shared_folder_cache=shared_folder_cache,
        nested_share_folders=nested_share_folders,
        batch_mode=batch_mode,
    )


class TestFindClassicSharedFolderMatches(unittest.TestCase):
    def test_single_classic_match(self):
        sf = _make_node(SharedFolderNode, 'uid_1', 'Safe_1')
        params = _make_params([sf], ['uid_1'])

        matches = commands.find_classic_shared_folder_matches(params, 'Safe_1')
        self.assertEqual([uid for uid, _ in matches], ['uid_1'])

    def test_duplicate_leaf_classic_folders(self):
        sf1 = _make_node(SharedFolderNode, 'uid_a', 'Safe_1')
        sf2 = _make_node(SharedFolderNode, 'uid_b', 'Safe_2')
        sf3 = _make_node(SharedFolderNode, 'uid_c', 'Safe_1')
        params = _make_params([sf1, sf2, sf3], ['uid_a', 'uid_b', 'uid_c'])

        matches = commands.find_classic_shared_folder_matches(params, 'Safe_1')
        self.assertEqual([uid for uid, _ in matches], ['uid_a', 'uid_c'])

    def test_duplicate_ancestor_classic_folders(self):
        p1 = _make_node(UserFolderNode, 'p_1', 'Test')
        p2 = _make_node(UserFolderNode, 'p_2', 'Test')
        sf1 = _make_node(SharedFolderNode, 'sf_1', 'Safe_1', parent_uid='p_1')
        sf2 = _make_node(SharedFolderNode, 'sf_2', 'Safe_1', parent_uid='p_2')
        params = _make_params([p1, p2, sf1, sf2], ['sf_1', 'sf_2'])

        path = PathDelimiter.join(['Test', 'Safe_1'])
        matches = commands.find_classic_shared_folder_matches(params, path)
        self.assertEqual([uid for uid, _ in matches], ['sf_1', 'sf_2'])

    def test_excludes_nsf_folders_with_same_name(self):
        nsf = _make_node(NestedShareFolderNode, 'uid_nsf', 'Safe_1')
        classic = _make_node(SharedFolderNode, 'uid_classic', 'Safe_1')
        params = _make_params([nsf, classic], ['uid_classic'], nsf_uids=['uid_nsf'])

        matches = commands.find_classic_shared_folder_matches(params, 'Safe_1')
        self.assertEqual([uid for uid, _ in matches], ['uid_classic'])


class TestResolveDuplicateSharedFolders(unittest.TestCase):
    def test_single_match_pins_uid_and_does_not_prompt(self):
        sf = _make_node(SharedFolderNode, 'uid_1', 'Safe_1')
        params = _make_params([sf], ['uid_1'])
        fol = SharedFolder()
        fol.path = 'Safe_1'

        input_mock = mock.Mock()
        result = commands.resolve_duplicate_shared_folders(params, [fol], input_fn=input_mock)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].uid, 'uid_1')
        self.assertEqual(result[0].path, '')
        input_mock.assert_not_called()

    def test_direct_uid_in_cache_does_not_prompt(self):
        sf1 = _make_node(SharedFolderNode, 'uid_a', 'Safe_1')
        sf2 = _make_node(SharedFolderNode, 'uid_c', 'Safe_1')
        params = _make_params([sf1, sf2], ['uid_a', 'uid_c'])
        fol = SharedFolder()
        fol.uid = 'uid_a'
        fol.path = 'Safe_1'

        input_mock = mock.Mock()
        result = commands.resolve_duplicate_shared_folders(params, [fol], input_fn=input_mock)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].uid, 'uid_a')
        self.assertEqual(result[0].path, '')
        self.assertEqual(fol.uid, 'uid_a')
        self.assertEqual(fol.path, 'Safe_1')
        input_mock.assert_not_called()

    def test_interactive_selection_picks_uid_and_clears_path(self):
        sf1 = _make_node(SharedFolderNode, 'uid_a', 'Safe_1')
        sf2 = _make_node(SharedFolderNode, 'uid_c', 'Safe_1')
        params = _make_params([sf1, sf2], ['uid_a', 'uid_c'])
        fol = SharedFolder()
        fol.path = 'Safe_1'

        # First invalid input, then choose option 1 (uid_a)
        answers = iter(['99', '1'])
        result = commands.resolve_duplicate_shared_folders(
            params, [fol], input_fn=lambda _prompt: next(answers)
        )
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].uid, 'uid_a')
        self.assertEqual(result[0].path, '')
        # Original object not mutated
        self.assertEqual(fol.path, 'Safe_1')
        self.assertIsNone(fol.uid)

    def test_interactive_skip_excludes_ambiguous_folder(self):
        sf1 = _make_node(SharedFolderNode, 'uid_a', 'Safe_1')
        sf2 = _make_node(SharedFolderNode, 'uid_b', 'Safe_2')
        sf3 = _make_node(SharedFolderNode, 'uid_c', 'Safe_1')
        params = _make_params([sf1, sf2, sf3], ['uid_a', 'uid_b', 'uid_c'])

        f1 = SharedFolder()
        f1.path = 'Safe_1'
        f2 = SharedFolder()
        f2.path = 'Safe_2'

        result = commands.resolve_duplicate_shared_folders(
            params, [f1, f2], input_fn=lambda _prompt: 's'
        )
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].uid, 'uid_b')
        self.assertEqual(result[0].path, '')

    def test_batch_mode_skips_ambiguous_folder_with_warning(self):
        sf1 = _make_node(SharedFolderNode, 'uid_a', 'Safe_1')
        sf2 = _make_node(SharedFolderNode, 'uid_c', 'Safe_1')
        params = _make_params([sf1, sf2], ['uid_a', 'uid_c'], batch_mode=True)
        fol = SharedFolder()
        fol.path = 'Safe_1'

        with self.assertLogs(level='WARNING') as logs:
            result = commands.resolve_duplicate_shared_folders(params, [fol])

        self.assertEqual(result, [])
        self.assertTrue(any('uid_a' in msg and 'uid_c' in msg for msg in logs.output))

    def test_coexisting_nsf_and_classic_does_not_prompt(self):
        nsf = _make_node(NestedShareFolderNode, 'uid_nsf', 'Safe_1')
        classic = _make_node(SharedFolderNode, 'uid_classic', 'Safe_1')
        params = _make_params([nsf, classic], ['uid_classic'], nsf_uids=['uid_nsf'])
        fol = SharedFolder()
        fol.path = 'Safe_1'

        input_mock = mock.Mock()
        result = commands.resolve_duplicate_shared_folders(params, [fol], input_fn=input_mock)
        self.assertEqual(len(result), 1)
        input_mock.assert_not_called()

    def test_second_duplicate_entry_prompts_instead_of_auto_pin(self):
        sf1 = _make_node(SharedFolderNode, 'uid_a', 'Safe_1')
        sf2 = _make_node(SharedFolderNode, 'uid_c', 'Safe_1')
        params = _make_params([sf1, sf2], ['uid_a', 'uid_c'])

        f1 = SharedFolder()
        f1.path = 'Safe_1'
        f2 = SharedFolder()
        f2.path = 'Safe_1'

        prompts = []
        answers = iter(['1', 's'])

        def fake_input(prompt):
            prompts.append(prompt)
            return next(answers)

        result = commands.resolve_duplicate_shared_folders(params, [f1, f2], input_fn=fake_input)
        self.assertEqual(len(prompts), 2)
        self.assertEqual([(f.uid, f.path) for f in result], [('uid_a', '')])

    def test_unique_path_overrides_different_cached_uid(self):
        root = _make_node(SharedFolderNode, 'uid_root', 'Safe_1')
        archive = _make_node(UserFolderNode, 'uid_archive', 'Archive')
        nested = _make_node(SharedFolderNode, 'uid_nested', 'Safe_1', parent_uid='uid_archive')
        params = _make_params([root, archive, nested], ['uid_root', 'uid_nested'])
        fol = SharedFolder()
        fol.uid = 'uid_root'
        fol.path = PathDelimiter.join(['Archive', 'Safe_1'])

        input_mock = mock.Mock()
        result = commands.resolve_duplicate_shared_folders(params, [fol], input_fn=input_mock)
        self.assertEqual([(folder.uid, folder.path) for folder in result], [('uid_nested', '')])
        self.assertEqual(fol.uid, 'uid_root')
        self.assertEqual(fol.path, PathDelimiter.join(['Archive', 'Safe_1']))
        input_mock.assert_not_called()

    def test_cached_uid_with_unmatched_path_is_left_unchanged(self):
        root = _make_node(SharedFolderNode, 'uid_root', 'Safe_1')
        params = _make_params([root], ['uid_root'])
        fol = SharedFolder()
        fol.uid = 'uid_root'
        fol.path = 'Gone'

        result = commands.resolve_duplicate_shared_folders(params, [fol])
        self.assertEqual(result, [fol])
        self.assertEqual(fol.uid, 'uid_root')
        self.assertEqual(fol.path, 'Gone')

    def test_keyboard_interrupt_propagates(self):
        sf1 = _make_node(SharedFolderNode, 'uid_a', 'Safe_1')
        sf2 = _make_node(SharedFolderNode, 'uid_c', 'Safe_1')
        unique = _make_node(SharedFolderNode, 'uid_b', 'Safe_2')
        params = _make_params([sf1, sf2, unique], ['uid_a', 'uid_b', 'uid_c'])
        ambiguous = SharedFolder()
        ambiguous.path = 'Safe_1'
        other = SharedFolder()
        other.path = 'Safe_2'

        def raise_interrupt(_prompt):
            raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            commands.resolve_duplicate_shared_folders(
                params, [ambiguous, other], input_fn=raise_interrupt
            )

    def test_eof_skips_ambiguous_folder_and_keeps_the_rest(self):
        sf1 = _make_node(SharedFolderNode, 'uid_a', 'Safe_1')
        sf2 = _make_node(SharedFolderNode, 'uid_c', 'Safe_1')
        unique = _make_node(SharedFolderNode, 'uid_b', 'Safe_2')
        params = _make_params([sf1, sf2, unique], ['uid_a', 'uid_b', 'uid_c'])
        ambiguous = SharedFolder()
        ambiguous.path = 'Safe_1'
        other = SharedFolder()
        other.path = 'Safe_2'

        def raise_eof(_prompt):
            raise EOFError

        result = commands.resolve_duplicate_shared_folders(
            params, [ambiguous, other], input_fn=raise_eof
        )
        self.assertEqual([(folder.uid, folder.path) for folder in result], [('uid_b', '')])

    def test_coexisting_nsf_and_classic_pam_trees_pins_classic_in_both_orders(self):
        nsf_root = _make_node(NestedShareFolderNode, 'nsf_root', 'PAM Environments')
        nsf_proj = _make_node(NestedShareFolderNode, 'nsf_proj', 'Test', parent_uid='nsf_root')
        nsf_safe = _make_node(NestedShareFolderNode, 'nsf_safe', 'Safe_1', parent_uid='nsf_proj')

        cls_root = _make_node(UserFolderNode, 'cls_root', 'PAM Environments')
        cls_proj = _make_node(UserFolderNode, 'cls_proj', 'Test', parent_uid='cls_root')
        cls_safe = _make_node(SharedFolderNode, 'cls_safe', 'Safe_1', parent_uid='cls_proj')

        path = PathDelimiter.join(['PAM Environments', 'Test', 'Safe_1'])
        for nodes in (
            [nsf_root, nsf_proj, nsf_safe, cls_root, cls_proj, cls_safe],
            [cls_root, cls_proj, cls_safe, nsf_root, nsf_proj, nsf_safe],
        ):
            params = _make_params(
                nodes,
                shared_uids=['cls_safe'],
                nsf_uids=['nsf_root', 'nsf_proj', 'nsf_safe'],
            )
            fol = SharedFolder()
            fol.path = path

            input_mock = mock.Mock()
            result = commands.resolve_duplicate_shared_folders(params, [fol], input_fn=input_mock)
            self.assertEqual(len(result), 1)
            self.assertEqual(result[0].uid, 'cls_safe')
            self.assertEqual(result[0].path, '')
            input_mock.assert_not_called()


class TestPrepareFolderPermissionUsesPinnedUid(unittest.TestCase):
    def test_prepare_folder_permission_uses_pinned_uid_with_empty_path(self):
        uid_a = 'AAAAAAAAAAAAAAAAAAAAAA'
        uid_c = 'BBBBBBBBBBBBBBBBBBBBBB'
        sf1 = _make_node(SharedFolderNode, uid_a, 'Safe_1')
        sf2 = _make_node(SharedFolderNode, uid_c, 'Safe_1')
        params = SimpleNamespace(
            user='admin@example.com',
            folder_cache={uid_a: sf1, uid_c: sf2},
            shared_folder_cache={
                uid_a: {
                    'shared_folder_uid': uid_a,
                    'shared_folder_key_unencrypted': b'k' * 32,
                    'users': [{'username': 'alice@example.com', 'manage_users': False, 'manage_records': False}],
                    'teams': [],
                },
                uid_c: {
                    'shared_folder_uid': uid_c,
                    'shared_folder_key_unencrypted': b'm' * 32,
                    'users': [],
                    'teams': [],
                },
            },
            available_team_cache=[],
        )

        fol = SharedFolder()
        fol.uid = uid_a
        fol.path = ''
        perm = Permission()
        perm.name = 'alice@example.com'
        perm.manage_users = True
        perm.manage_records = True
        fol.permissions = [perm]

        with mock.patch.object(imp_exp.api, 'load_available_teams'), \
             mock.patch.object(imp_exp.api, 'load_user_public_keys'):
            rqs = imp_exp.prepare_folder_permission(params, [fol], full_sync=True)

        self.assertEqual(len(rqs), 1)
        self.assertEqual(imp_exp.utils.base64_url_encode(rqs[0].sharedFolderUid), uid_a)
        self.assertEqual(len(rqs[0].sharedFolderUpdateUser), 1)
        self.assertEqual(rqs[0].sharedFolderUpdateUser[0].manageUsers, imp_exp.folder_pb2.BOOLEAN_TRUE)

    def test_non_empty_path_uses_path_lookup_not_cached_uid(self):
        uid_a = 'AAAAAAAAAAAAAAAAAAAAAA'
        uid_c = 'BBBBBBBBBBBBBBBBBBBBBB'
        params = _permission_params(uid_a, uid_c)
        params.shared_folder_cache[uid_a]['users'] = [
            {'username': 'alice@example.com', 'manage_users': True, 'manage_records': True},
        ]
        params.shared_folder_cache[uid_c]['users'] = [
            {'username': 'alice@example.com', 'manage_users': False, 'manage_records': False},
        ]
        fol = _permission_folder(uid_a, 'Safe_1')

        with mock.patch.object(imp_exp.api, 'load_available_teams'), \
             mock.patch.object(imp_exp.api, 'load_user_public_keys'):
            rqs = imp_exp.prepare_folder_permission(params, [fol], full_sync=True)

        self.assertEqual(
            [rq.sharedFolderUid for rq in rqs],
            [imp_exp.utils.base64_url_decode(uid_c)],
        )

    def test_unmatched_path_does_not_update_cached_uid(self):
        uid_a = 'AAAAAAAAAAAAAAAAAAAAAA'
        uid_c = 'BBBBBBBBBBBBBBBBBBBBBB'
        params = _permission_params(uid_a, uid_c)
        fol = _permission_folder(uid_a, 'Gone')

        with mock.patch.object(imp_exp.api, 'load_available_teams'), \
             mock.patch.object(imp_exp.api, 'load_user_public_keys'):
            rqs = imp_exp.prepare_folder_permission(params, [fol], full_sync=True)

        self.assertEqual(rqs, [])


def _permission_params(uid_a, uid_c):
    sf1 = _make_node(SharedFolderNode, uid_a, 'Safe_1')
    sf2 = _make_node(SharedFolderNode, uid_c, 'Safe_1')
    return SimpleNamespace(
        user='admin@example.com',
        folder_cache={uid_a: sf1, uid_c: sf2},
        shared_folder_cache={
            uid_a: {
                'shared_folder_uid': uid_a,
                'shared_folder_key_unencrypted': b'k' * 32,
                'users': [{'username': 'alice@example.com', 'manage_users': False, 'manage_records': False}],
                'teams': [],
            },
            uid_c: {
                'shared_folder_uid': uid_c,
                'shared_folder_key_unencrypted': b'm' * 32,
                'users': [],
                'teams': [],
            },
        },
        available_team_cache=[],
    )


def _permission_folder(uid, path):
    fol = SharedFolder()
    fol.uid = uid
    fol.path = path
    perm = Permission()
    perm.name = 'alice@example.com'
    perm.manage_users = True
    perm.manage_records = True
    fol.permissions = [perm]
    return fol


def _membership_folder(path, uid):
    folder = SharedFolder()
    folder.path = path
    folder.uid = uid
    return folder


def _perm(name, manage_users=False, manage_records=False):
    perm = Permission()
    perm.name = name
    perm.manage_users = manage_users
    perm.manage_records = manage_records
    return perm


def _entry(path, uid=None, perms=None):
    folder = SharedFolder()
    folder.path = path
    folder.uid = uid
    folder.permissions = list(perms or [])
    return folder


class TestNestedSharedFolderDetection(unittest.TestCase):
    def _policy(self, paths, action='ignore'):
        folders = [SimpleNamespace(path=p) for p in paths]
        return [f.path for f in commands._apply_shared_subfolder_policy(folders, action)]

    def test_sibling_sorting_between_parent_and_child_does_not_hide_nesting(self):
        child = PathDelimiter.join(['Finance', 'Sub'])
        self.assertEqual(
            self._policy(['Finance', 'Finance-EU', 'Finance 2', 'Finance.old', child]),
            ['Finance', 'Finance-EU', 'Finance 2', 'Finance.old'],
        )

    def test_digit_suffix_sibling_does_not_hide_nesting(self):
        self.assertEqual(
            self._policy(['Safe', 'Safe2', PathDelimiter.join(['Safe', 'Child'])]),
            ['Safe', 'Safe2'],
        )

    def test_flatten_uses_outermost_ancestor_with_interleaved_siblings(self):
        self.assertEqual(
            self._policy(
                ['Safe', 'Safe-B', PathDelimiter.join(['Safe', 'A', 'B'])], action='flatten'
            ),
            ['Safe', 'Safe-B', 'Safe - A - B'],
        )

    def test_name_prefix_without_delimiter_is_not_nested(self):
        self.assertEqual(self._policy(['Safe', 'SafeHouse']), ['Safe', 'SafeHouse'])


class TestResolverOrderAndSameTarget(unittest.TestCase):
    def _two_safes(self):
        sf1 = _make_node(SharedFolderNode, 'uid_a', 'Safe')
        sf2 = _make_node(SharedFolderNode, 'uid_b', 'Safe')
        return _make_params([sf1, sf2], ['uid_a', 'uid_b'])

    def test_explicit_uid_is_reserved_before_prompting_path_only_entry(self):
        params = self._two_safes()
        path_only = _entry('Safe', perms=[_perm('bob@example.com')])
        explicit = _entry('Safe', uid='uid_a', perms=[_perm('alice@example.com')])

        prompts = []

        def fake_input(prompt):
            prompts.append(prompt)
            return '1'

        with mock.patch('builtins.print') as print_mock:
            result = commands.resolve_duplicate_shared_folders(
                params, [path_only, explicit], input_fn=fake_input
            )

        printed = ' '.join(str(c.args[0]) for c in print_mock.call_args_list if c.args)
        self.assertNotIn('uid_a', printed)
        self.assertEqual(len(prompts), 1)
        # Output keeps file order.
        self.assertEqual([(f.uid, f.path) for f in result], [('uid_b', ''), ('uid_a', '')])

    def test_unique_path_entry_later_in_file_is_reserved_first(self):
        archive = _make_node(UserFolderNode, 'uid_archive', 'Archive')
        root = _make_node(SharedFolderNode, 'uid_root', 'Safe')
        nested = _make_node(SharedFolderNode, 'uid_nested', 'Safe', parent_uid='uid_archive')
        root_dup = _make_node(SharedFolderNode, 'uid_root2', 'Safe')
        params = _make_params([archive, root, nested, root_dup], ['uid_root', 'uid_nested', 'uid_root2'])

        ambiguous = _entry('Safe', perms=[_perm('bob@example.com')])
        unique = _entry(PathDelimiter.join(['Archive', 'Safe']), perms=[_perm('alice@example.com')])
        with mock.patch('builtins.print'):
            result = commands.resolve_duplicate_shared_folders(
                params, [ambiguous, unique], input_fn=lambda _p: '1'
            )
        self.assertEqual([f.uid for f in result], ['uid_root', 'uid_nested'])

    def test_two_entries_for_single_target_are_merged(self):
        sf = _make_node(SharedFolderNode, 'uid_a', 'Safe')
        params = _make_params([sf], ['uid_a'])
        first = _entry('Safe', perms=[_perm('alice@example.com')])
        second = _entry('safe', perms=[_perm('bob@example.com', manage_records=True)])

        with self.assertLogs(level='WARNING'):
            result = commands.resolve_duplicate_shared_folders(
                params, [first, second], input_fn=mock.Mock()
            )

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].uid, 'uid_a')
        self.assertEqual(
            [(p.name, p.manage_records) for p in result[0].permissions],
            [('alice@example.com', False), ('bob@example.com', True)],
        )
        # Source entries are not mutated.
        self.assertEqual([p.name for p in first.permissions], ['alice@example.com'])

    def test_merge_keeps_the_stronger_grant_for_the_same_user(self):
        sf = _make_node(SharedFolderNode, 'uid_a', 'Safe')
        params = _make_params([sf], ['uid_a'])
        first = _entry('Safe', perms=[_perm('Alice@example.com', manage_users=True)])
        second = _entry('Safe', perms=[_perm('alice@example.com', manage_records=True)])

        with self.assertLogs(level='WARNING'):
            result = commands.resolve_duplicate_shared_folders(
                params, [first, second], input_fn=mock.Mock()
            )

        self.assertEqual(len(result[0].permissions), 1)
        self.assertTrue(result[0].permissions[0].manage_users)
        self.assertTrue(result[0].permissions[0].manage_records)
        self.assertFalse(first.permissions[0].manage_records)

    def test_full_sync_with_merged_entries_sends_one_request_and_removes_nobody_granted(self):
        uid_a = 'AAAAAAAAAAAAAAAAAAAAAA'
        uid_c = 'BBBBBBBBBBBBBBBBBBBBBB'
        params = _permission_params(uid_a, uid_c)
        params.folder_cache = {uid_a: _make_node(SharedFolderNode, uid_a, 'Safe_1')}
        del params.shared_folder_cache[uid_c]
        params.shared_folder_cache[uid_a]['users'] = [
            {'username': 'alice@example.com', 'manage_users': False, 'manage_records': False},
            {'username': 'bob@example.com', 'manage_users': False, 'manage_records': False},
        ]
        params.nested_share_folders = {}
        params.batch_mode = True
        first = _entry('Safe_1', perms=[_perm('alice@example.com')])
        second = _entry('Safe_1', perms=[_perm('bob@example.com')])

        with self.assertLogs(level='WARNING'):
            resolved = commands.resolve_duplicate_shared_folders(params, [first, second])
        with mock.patch.object(imp_exp.api, 'load_available_teams'), \
             mock.patch.object(imp_exp.api, 'load_user_public_keys'):
            rqs = imp_exp.prepare_folder_permission(params, resolved, full_sync=True)

        # Both users are already members with matching flags: nothing to send,
        # and in particular no request that removes alice or bob.
        removed = [u for rq in rqs for u in rq.sharedFolderRemoveUser]
        self.assertEqual(removed, [])
        self.assertLessEqual(len(rqs), 1)


class TestApplyMembershipSyncsBeforeResolving(unittest.TestCase):
    def test_sync_down_runs_before_resolver(self):
        calls = []
        with tempfile.TemporaryDirectory() as directory:
            file_name = os.path.join(directory, 'membership.json')
            with open(file_name, 'w', encoding='utf-8') as handle:
                json.dump({'shared_folders': [
                    {'path': 'Safe', 'permissions': [{'name': 'a@example.com'}]}
                ]}, handle)
            with mock.patch.object(commands.api, 'sync_down',
                                   side_effect=lambda *a, **k: calls.append('sync')), \
                 mock.patch.object(commands, 'resolve_duplicate_shared_folders',
                                   side_effect=lambda p, f: calls.append('resolve') or []), \
                 mock.patch.object(commands.imp_exp, 'import_user_permissions'):
                commands.ApplyMembershipCommand().execute(mock.Mock(), name=file_name)
        self.assertEqual(calls, ['sync', 'resolve'])


class TestDownloadMembershipSubfolders(unittest.TestCase):
    def _download(self, folders, **kwargs):
        plugin = mock.Mock()
        plugin.download_membership.return_value = iter(folders)
        module = mock.Mock()
        module.MembershipDownload.return_value = plugin
        with tempfile.TemporaryDirectory() as directory:
            file_name = os.path.join(directory, 'membership.json')
            with mock.patch.object(commands.importlib, 'import_module', return_value=module):
                commands.DownloadMembershipCommand().execute(
                    mock.Mock(), source='thycotic', name=file_name, **kwargs
                )
            with open(file_name, encoding='utf-8') as handle:
                return json.load(handle).get('shared_folders') or []

    def test_integer_uids_keep_duplicate_paths_and_ignore_nested(self):
        written = self._download([
            _membership_folder('Parent', 42),
            _membership_folder('parent', 43),
            _membership_folder('Parent\\Child', 44),
            _membership_folder('Safe', None),
            _membership_folder('Safe2', 7),
        ])
        self.assertEqual(
            [(row['path'], row.get('uid')) for row in written],
            [('Parent', 42), ('parent', 43), ('Safe', None), ('Safe2', 7)],
        )

    def test_nested_folder_dropped_when_sibling_sorts_between(self):
        written = self._download([
            _membership_folder('Finance', 1),
            _membership_folder('Finance-EU', 2),
            _membership_folder('Finance\\Sub', 3),
        ])
        self.assertEqual(
            [(row['path'], row['uid']) for row in written],
            [('Finance', 1), ('Finance-EU', 2)],
        )

    def test_flatten_rewrites_nested_paths_and_keeps_duplicates(self):
        written = self._download([
            _membership_folder('Parent', 1),
            _membership_folder('Parent', 2),
            _membership_folder('Parent\\Child', 3),
            _membership_folder('Parent\\Child\\Grand', 4),
        ], sub_folder='flatten')
        self.assertEqual(
            [(row['path'], row['uid']) for row in written],
            [
                ('Parent', 1),
                ('Parent', 2),
                ('Parent - Child', 3),
                ('Parent - Child - Grand', 4),
            ],
        )


if __name__ == '__main__':
    unittest.main()