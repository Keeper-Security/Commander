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

    def test_second_duplicate_entry_auto_pins_remaining_uid(self):
        sf1 = _make_node(SharedFolderNode, 'uid_a', 'Safe_1')
        sf2 = _make_node(SharedFolderNode, 'uid_c', 'Safe_1')
        params = _make_params([sf1, sf2], ['uid_a', 'uid_c'])

        f1 = SharedFolder()
        f1.path = 'Safe_1'
        f2 = SharedFolder()
        f2.path = 'Safe_1'

        prompts = []

        def fake_input(prompt):
            prompts.append(prompt)
            return '1'

        result = commands.resolve_duplicate_shared_folders(params, [f1, f2], input_fn=fake_input)
        self.assertEqual(len(prompts), 1)
        self.assertEqual([(f.uid, f.path) for f in result], [('uid_a', ''), ('uid_c', '')])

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

if __name__ == '__main__':
    unittest.main()