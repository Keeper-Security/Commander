import json
import os
import tempfile
from unittest import TestCase, mock

from keepercommander.importer import commands, nsf_import
from keepercommander.importer.importer import NestedSharedFolder

GRANT = 'keepercommander.nested_share_folder.folder_api.grant_folder_access_v3'
UPDATE = 'keepercommander.nested_share_folder.folder_api.update_folder_v3'
CREATE = 'keepercommander.importer.nsf_import.create_nsf_folders_batch'


def _params(folders):
    p = mock.MagicMock()
    p.nested_share_folders = folders
    p.subfolder_cache = {}
    p.folder_cache = {}
    p.shared_folder_cache = {}
    p.enforcements = None
    p.batch_mode = True
    return p


def _vault():
    """MM3_NSF_Root was renamed to MM3_NSF_Renamed. Extra_Child no longer has Priya."""
    return _params({
        'ROOT': {'name': 'MM3_NSF_Renamed', 'parent_uid': ''},
        'EXTRA': {'name': 'Extra_Child', 'parent_uid': 'ROOT'},
        'PRIVATE': {'name': 'Private_Child', 'parent_uid': 'ROOT'},
    })


def _write(payload):
    handle = tempfile.NamedTemporaryFile('w', suffix='.json', delete=False, encoding='utf-8')
    json.dump(payload, handle)
    handle.close()
    return handle.name


MEMBERSHIP = {
    'shared_folders': [
        {'path': 'MM3_Classic_SF', 'permissions': [{'name': 'david@example.com', 'manage_records': True}]},
    ],
    'nested_shared_folders': [
        {
            'path': 'MM3_NSF_Root',
            'uid': 'ROOT',
            'permissions': [
                {'name': 'david@example.com', 'role': 'content-manager'},
                {'name': 'MM3 Team', 'uid': 'TEAM-UID-123456789012', 'role': 'viewer'},
            ],
        },
        {
            'path': 'MM3_NSF_Root\\Extra_Child',
            'uid': 'EXTRA',
            'permissions': [{'name': 'priya@example.com', 'role': 'viewer'}],
        },
        {
            'path': 'MM3_NSF_Root\\Private_Child',
            'uid': 'PRIVATE',
            'break_inheritance': True,
            'permissions': [{'name': 'priya@example.com', 'role': 'full-manager'}],
        },
        {'path': 'MM3_NSF_Root\\Inherited_Child', 'uid': 'INHERITED', 'permissions': []},
        {'path': 'Gone', 'uid': 'MISSING', 'permissions': [{'name': 'priya@example.com', 'role': 'viewer'}]},
    ],
}


class TestResolveExistingNsfFolders(TestCase):
    def test_renamed_folder_is_matched_by_uid(self):
        root = NestedSharedFolder()
        root.path, root.uid, root.permissions = 'MM3_NSF_Root', 'ROOT', []
        with self.assertLogs(level='INFO') as logs:
            resolved = nsf_import.resolve_existing_nsf_folders(_vault(), [root])
        self.assertEqual(resolved, [root])
        self.assertEqual(root.uid, 'ROOT')
        self.assertTrue(any('now named "MM3_NSF_Renamed"' in line for line in logs.output))

    def test_unknown_uid_falls_back_to_path(self):
        child = NestedSharedFolder()
        child.path, child.uid, child.permissions = 'MM3_NSF_Renamed\\Extra_Child', 'OTHER-VAULT', []
        resolved = nsf_import.resolve_existing_nsf_folders(_vault(), [child])
        self.assertEqual(resolved, [child])
        self.assertEqual(child.uid, 'EXTRA')

    def test_missing_folder_is_left_out(self):
        gone = NestedSharedFolder()
        gone.path, gone.uid, gone.permissions = 'Gone', 'MISSING', []
        with self.assertLogs(level='WARNING') as logs:
            resolved = nsf_import.resolve_existing_nsf_folders(_vault(), [gone])
        self.assertEqual(resolved, [])
        self.assertTrue(any('"Gone"' in line for line in logs.output))


class TestApplyMembershipNsf(TestCase):
    def setUp(self):
        self.file_name = _write(MEMBERSHIP)

    def tearDown(self):
        os.unlink(self.file_name)

    def _apply(self, **kwargs):
        params = _vault()
        with mock.patch.object(commands.api, 'sync_down'), \
                mock.patch.object(commands, 'resolve_duplicate_shared_folders', side_effect=lambda p, f: f), \
                mock.patch.object(commands.imp_exp, 'import_user_permissions') as classic, \
                mock.patch(GRANT, return_value={'success': True}) as grant, \
                mock.patch(UPDATE, return_value={}) as update, \
                mock.patch(CREATE) as create:
            commands.ApplyMembershipCommand().execute(params, name=self.file_name, **kwargs)
        return classic, grant, update, create

    def test_nested_permissions_are_granted_and_nothing_is_created(self):
        classic, grant, update, create = self._apply()

        classic.assert_called_once()
        create.assert_not_called()
        granted = sorted((c.args[1], c.args[2], c.kwargs['role'], c.kwargs['as_team']) for c in grant.call_args_list)
        self.assertEqual(granted, [
            ('EXTRA', 'priya@example.com', 'viewer', False),
            ('PRIVATE', 'priya@example.com', 'full-manager', False),
            ('ROOT', 'TEAM-UID-123456789012', 'viewer', True),
            ('ROOT', 'david@example.com', 'content-manager', False),
        ])
        update.assert_called_once()
        self.assertEqual(update.call_args.args[1], 'PRIVATE')
        self.assertIs(update.call_args.kwargs['inherit_permissions'], False)

    def test_full_sync_warns_and_removes_nobody(self):
        with self.assertLogs(level='WARNING') as logs:
            _, grant, _, _ = self._apply(full_sync=True)
        self.assertTrue(any('does not remove Nested Share Folder access' in line for line in logs.output))
        self.assertEqual(len(grant.call_args_list), 4)

    def test_list_safes_does_not_apply_nested_permissions(self):
        with mock.patch(GRANT) as grant, mock.patch('builtins.print'):
            commands.ApplyMembershipCommand().execute(_vault(), name=self.file_name, list_safes=True)
        grant.assert_not_called()

    def test_file_without_nested_folders_does_not_touch_nsf(self):
        file_name = _write({'shared_folders': MEMBERSHIP['shared_folders']})
        try:
            with mock.patch.object(commands.api, 'sync_down') as sync, \
                    mock.patch.object(commands, 'resolve_duplicate_shared_folders', side_effect=lambda p, f: f), \
                    mock.patch.object(commands.imp_exp, 'import_user_permissions'), \
                    mock.patch(GRANT) as grant:
                commands.ApplyMembershipCommand().execute(_vault(), name=file_name)
            grant.assert_not_called()
            sync.assert_called_once()
        finally:
            os.unlink(file_name)

    def test_safes_filter_applies_to_nested_folders(self):
        _, grant, update, _ = self._apply(safes='Extra_Child')
        granted = [(c.args[1], c.args[2]) for c in grant.call_args_list]
        self.assertEqual(granted, [('EXTRA', 'priya@example.com')])
        update.assert_not_called()

    def test_pam_project_warns_and_leaves_nested_folders_unchanged(self):
        with self.assertLogs(level='WARNING') as logs:
            _, grant, _, _ = self._apply(pam_project='Proj')
        self.assertTrue(any('--pam-project applies to classic shared folders only' in line for line in logs.output))
        self.assertEqual(len(grant.call_args_list), 4)

    def test_ambiguous_path_match_is_skipped_when_uid_unknown(self):
        params = _params({
            'DUP-1': {'name': 'Shared', 'parent_uid': ''},
            'DUP-2': {'name': 'Shared', 'parent_uid': ''},
        })
        entry = NestedSharedFolder()
        entry.path, entry.uid, entry.permissions = 'Shared', 'UNKNOWN', []
        with self.assertLogs(level='WARNING') as logs:
            resolved = nsf_import.resolve_existing_nsf_folders(params, [entry])
        self.assertEqual(resolved, [])
        self.assertTrue(any('Multiple Nested Share Folders match' in line for line in logs.output))
