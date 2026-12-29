import json
import os
import tempfile
from types import SimpleNamespace
from unittest import TestCase, mock

from keepercommander.importer import commands
from keepercommander.importer.importer import NestedSharedFolder, Permission, SharedFolder
from keepercommander.importer.json.json import KeeperJsonExporter, KeeperJsonImporter, KeeperMembershipDownload
from keepercommander.importer.nsf_export import collect_nested_shared_folders
from keepercommander.proto import folder_pb2
from keepercommander.subfolder import BaseFolderNode

OWNER = 'owner@example.com'
OWNER_UID = 'OWNER-ACCOUNT'
ACCESS_API = 'keepercommander.nested_share_folder.folder_api.get_folder_access_v3'


def _node(uid, name, parent_uid=None):
    node = BaseFolderNode(BaseFolderNode.NestedShareFolderType)
    node.uid = uid
    node.name = name
    node.parent_uid = parent_uid
    return node


def _nsf(parent_uid=None, inherit=0):
    return {
        'parent_uid': parent_uid,
        'inherit_user_permissions': inherit,
        'owner_account_uid': OWNER_UID,
        'owner_username': OWNER,
    }


def _params():
    """Root -> Inherited -> Grand, Root -> Extra, Root -> Private (no inherit)."""
    folders = {
        'ROOT': ('Root', None, 0),
        'INHERITED': ('Inherited', 'ROOT', 0),
        'GRAND': ('Grand', 'INHERITED', 0),
        'EXTRA': ('Extra', 'ROOT', 0),
        'PRIVATE': ('Private', 'ROOT', folder_pb2.BOOLEAN_FALSE),
    }
    params = SimpleNamespace()
    params.folder_cache = {uid: _node(uid, name, parent) for uid, (name, parent, _) in folders.items()}
    params.nested_share_folders = {uid: _nsf(parent, inherit) for uid, (_, parent, inherit) in folders.items()}
    params.shared_folder_cache = {}
    params.enterprise = None
    params.enterprise_ec_key = None
    return params


def _row(uid, access_type, role, username=None, inherited=False, denied=False):
    return {
        'accessor_uid': uid, 'access_type': access_type, 'role': role, 'username': username,
        'inherited': inherited, 'denied_access': denied,
    }


OWNER_ROW = _row(OWNER_UID, 'AT_OWNER', 'MANAGER', OWNER)
DAVID = _row('DAVID', 'AT_USER', 'CONTENT_MANAGER', 'david@example.com')
TEAM = _row('TEAM-1', 'AT_TEAM', 'VIEWER', 'Ops Team')

ACCESS = {
    'ROOT': [OWNER_ROW, DAVID, TEAM],
    'INHERITED': [dict(OWNER_ROW, inherited=True), dict(DAVID, inherited=True), dict(TEAM, inherited=True)],
    'GRAND': [dict(OWNER_ROW, inherited=True), dict(DAVID, inherited=True), dict(TEAM, inherited=True)],
    'EXTRA': [
        dict(DAVID, inherited=True), dict(TEAM, inherited=True),
        # direct grant that repeats the parent role counts as inherited
        DAVID,
        _row('PRIYA', 'AT_USER', 'VIEWER', 'priya@example.com'),
    ],
    'PRIVATE': [
        OWNER_ROW,
        _row('PRIYA', 'AT_USER', 'MANAGER', 'priya@example.com'),
        _row('MATTEO', 'AT_USER', 'VIEWER', 'matteo@example.com', denied=True),
    ],
}


def _access_api(access):
    def get_folder_access(params, folder_uids, continuation_token=None, **kwargs):
        return {
            'results': [
                {'folder_uid': uid, 'accessors': list(access.get(uid, [])), 'success': True}
                for uid in folder_uids
            ],
            'has_more': False,
        }
    return get_folder_access


def _collect(params, access=None, folder_filter=None):
    with mock.patch(ACCESS_API, side_effect=_access_api(access or ACCESS)):
        return {f.uid: f for f in collect_nested_shared_folders(params, folder_filter)}


def _perms(folder):
    return sorted((p.name, p.uid, p.role) for p in folder.permissions)


class TestCollectNestedSharedFolders(TestCase):
    def test_every_folder_has_path_and_uid(self):
        folders = _collect(_params())
        self.assertEqual(
            {uid: f.path for uid, f in folders.items()},
            {
                'ROOT': 'Root',
                'INHERITED': 'Root\\Inherited',
                'GRAND': 'Root\\Inherited\\Grand',
                'EXTRA': 'Root\\Extra',
                'PRIVATE': 'Root\\Private',
            })
        for folder in folders.values():
            self.assertIsInstance(folder, NestedSharedFolder)
            self.assertNotIsInstance(folder, SharedFolder)

    def test_root_exports_direct_roles_without_owner(self):
        folders = _collect(_params())
        self.assertEqual(_perms(folders['ROOT']), [
            ('Ops Team', 'TEAM-1', 'viewer'),
            ('david@example.com', None, 'content-manager'),
        ])
        self.assertIsNone(folders['ROOT'].break_inheritance)

    def test_fully_inherited_subfolders_have_no_permissions(self):
        folders = _collect(_params())
        self.assertEqual(folders['INHERITED'].permissions, [])
        self.assertEqual(folders['GRAND'].permissions, [])
        self.assertIsNone(folders['INHERITED'].break_inheritance)

    def test_subfolder_keeps_only_grants_that_differ_from_parent(self):
        folders = _collect(_params())
        self.assertEqual(_perms(folders['EXTRA']), [('priya@example.com', None, 'viewer')])

    def test_no_inherit_folder_sets_break_inheritance_and_skips_denied(self):
        folders = _collect(_params())
        self.assertTrue(folders['PRIVATE'].break_inheritance)
        self.assertEqual(_perms(folders['PRIVATE']), [('priya@example.com', None, 'full-manager')])

    def test_top_level_folder_never_breaks_inheritance(self):
        params = _params()
        params.nested_share_folders['ROOT'] = _nsf('NOT-AN-NSF-FOLDER', folder_pb2.BOOLEAN_FALSE)
        folders = _collect(params)
        self.assertIsNone(folders['ROOT'].break_inheritance)

    def test_folder_filter_limits_export(self):
        folders = _collect(_params(), folder_filter={'EXTRA', 'PRIVATE'})
        self.assertEqual(set(folders), {'EXTRA', 'PRIVATE'})

    def test_subfolder_export_carries_inherited_access_on_its_top_folder(self):
        folders = _collect(_params(), folder_filter={'INHERITED', 'GRAND'})
        self.assertEqual(_perms(folders['INHERITED']), [
            ('Ops Team', 'TEAM-1', 'viewer'),
            ('david@example.com', None, 'content-manager'),
        ])
        self.assertEqual(folders['GRAND'].permissions, [])

    def test_subfolder_export_keeps_highest_role_per_accessor(self):
        access = dict(ACCESS)
        access['EXTRA'] = ACCESS['EXTRA'] + [_row('DAVID', 'AT_USER', 'MANAGER', 'david@example.com')]
        folders = _collect(_params(), access=access, folder_filter={'EXTRA'})
        self.assertEqual(_perms(folders['EXTRA']), [
            ('Ops Team', 'TEAM-1', 'viewer'),
            ('david@example.com', None, 'full-manager'),
            ('priya@example.com', None, 'viewer'),
        ])

    def test_subfolder_export_of_no_inherit_folder_keeps_only_its_own_grants(self):
        folders = _collect(_params(), folder_filter={'PRIVATE'})
        self.assertTrue(folders['PRIVATE'].break_inheritance)
        self.assertEqual(_perms(folders['PRIVATE']), [('priya@example.com', None, 'full-manager')])

    def test_user_without_email_is_skipped_with_warning(self):
        access = {'ROOT': [_row('GHOST', 'AT_USER', 'VIEWER', None)]}
        with self.assertLogs(level='WARNING') as logs:
            folders = _collect(_params(), access=access, folder_filter={'ROOT'})
        self.assertEqual(folders['ROOT'].permissions, [])
        self.assertTrue(any('GHOST' in line for line in logs.output))

    def test_access_failure_still_exports_folder_and_warns(self):
        params = _params()
        with mock.patch(ACCESS_API, side_effect=RuntimeError('boom')), \
                self.assertLogs(level='WARNING') as logs:
            folders = collect_nested_shared_folders(params, {'ROOT'})
        self.assertEqual([(f.uid, f.permissions) for f in folders], [('ROOT', [])])
        self.assertTrue(any('without permissions' in line for line in logs.output))

    def test_no_nested_share_cache_returns_nothing(self):
        self.assertEqual(collect_nested_shared_folders(mock.Mock()), [])


class TestNestedSharedFoldersJson(TestCase):
    def _write(self, items):
        handle = tempfile.NamedTemporaryFile(suffix='.json', delete=False)
        handle.close()
        self.addCleanup(os.remove, handle.name)
        KeeperJsonExporter().do_export(handle.name, items)
        return handle.name

    def test_exporter_writes_separate_list_parallel_to_shared_folders(self):
        classic = SharedFolder()
        classic.uid = 'SF-1'
        classic.path = 'Classic'
        team = Permission()
        team.uid, team.name, team.role = 'TEAM-1', 'Ops Team', 'viewer'
        user = Permission()
        user.name, user.role = 'david@example.com', 'content-manager'
        root = NestedSharedFolder()
        root.uid, root.path, root.permissions = 'ROOT', 'Root', [team, user]
        child = NestedSharedFolder()
        child.uid, child.path, child.permissions, child.break_inheritance = 'PRIVATE', 'Root\\Private', [], True

        with open(self._write([classic, root, child]), encoding='utf-8') as f:
            data = json.load(f)
        self.assertEqual([x['uid'] for x in data['shared_folders']], ['SF-1'])
        self.assertEqual(data['nested_shared_folders'], [
            {'path': 'Root', 'uid': 'ROOT', 'permissions': [
                {'name': 'Ops Team', 'uid': 'TEAM-1', 'role': 'viewer'},
                {'name': 'david@example.com', 'role': 'content-manager'},
            ]},
            {'path': 'Root\\Private', 'uid': 'PRIVATE', 'break_inheritance': True, 'permissions': []},
        ])

    def test_importer_reads_list_as_nested_shared_folders(self):
        root = NestedSharedFolder()
        perm = Permission()
        perm.name, perm.role = 'david@example.com', 'content-manager'
        root.uid, root.path, root.permissions, root.break_inheritance = 'ROOT', 'Root', [perm], True
        file_name = self._write([root])

        items = list(KeeperJsonImporter().do_import(file_name))
        self.assertEqual(len(items), 1)
        loaded = items[0]
        self.assertIsInstance(loaded, NestedSharedFolder)
        self.assertEqual((loaded.uid, loaded.path, loaded.break_inheritance), ('ROOT', 'Root', True))
        self.assertEqual(_perms(loaded), [('david@example.com', None, 'content-manager')])

    def test_record_and_empty_folder_nsf_marker_round_trips(self):
        from keepercommander.importer.importer import EmptyFolder, Folder, Record
        from keepercommander.importer import imp_exp

        params = _params()
        personal = BaseFolderNode(BaseFolderNode.UserFolderType)
        personal.uid, personal.name = 'PERS', 'Finance'
        nsf = _node('NSF_FIN', 'Finance')
        params.folder_cache['PERS'] = personal
        params.folder_cache['NSF_FIN'] = nsf
        params.nested_share_folders['NSF_FIN'] = _nsf()

        self.assertIsNone(imp_exp.get_import_folder(params, 'PERS', 'R1').is_nsf)
        self.assertIs(imp_exp.get_import_folder(params, 'NSF_FIN', 'R2').is_nsf, True)

        rec = Record()
        rec.title = 'Both'
        f_pers = Folder()
        f_pers.path = 'Finance'
        f_nsf = Folder()
        f_nsf.path, f_nsf.is_nsf = 'Finance', True
        rec.folders = [f_pers, f_nsf]

        empty = EmptyFolder()
        ef_nsf = Folder()
        ef_nsf.path, ef_nsf.is_nsf = 'Finance', True
        empty.folders = [ef_nsf]

        file_name = self._write([rec, empty])
        with open(file_name, encoding='utf-8') as f:
            raw = json.load(f)
        self.assertEqual(raw['records'][0]['folders'], [
            {'folder': 'Finance'},
            {'nested_shared_folder': 'Finance'},
        ])
        self.assertEqual(raw['empty_folders'], [{'nested_shared_folder': 'Finance'}])

        items = list(KeeperJsonImporter().do_import(file_name))
        loaded_empty = [x for x in items if isinstance(x, EmptyFolder)][0]
        loaded_rec = [x for x in items if isinstance(x, Record)][0]
        self.assertIs(loaded_empty.folders[0].is_nsf, True)
        self.assertEqual([(f.path, f.is_nsf) for f in loaded_rec.folders], [
            ('Finance', False),
            ('Finance', True),
        ])

    def test_invalid_break_inheritance_is_preserved_for_validation(self):
        from keepercommander.error import CommandError

        with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False, encoding='utf-8') as f:
            json.dump({'nested_shared_folders': [{'path': 'Root', 'break_inheritance': 'yes'}]}, f)
            file_name = f.name
        self.addCleanup(os.remove, file_name)
        items = list(KeeperJsonImporter().do_import(file_name))
        with self.assertRaises(CommandError):
            items[0].validate()

    def test_denied_accessor_is_excluded_even_when_inherited_and_warns(self):
        access = {
            'EXTRA': [
                _row('PRIYA', 'AT_USER', 'VIEWER', 'priya@example.com', inherited=True),
                _row('PRIYA', 'AT_USER', 'VIEWER', 'priya@example.com', denied=True),
                _row('DAVID', 'AT_USER', 'CONTENT_MANAGER', 'david@example.com', inherited=True),
            ],
        }
        with self.assertLogs(level='WARNING') as logs:
            folders = _collect(_params(), access=access, folder_filter={'EXTRA'})
        self.assertEqual(_perms(folders['EXTRA']), [('david@example.com', None, 'content-manager')])
        self.assertTrue(any('denied access' in line for line in logs.output))

    def test_repeated_continuation_token_breaks_pagination_loop(self):
        params = _params()
        looping_page = {
            'results': [{'folder_uid': 'ROOT', 'accessors': [DAVID], 'success': True}],
            'has_more': True,
            'continuation_token': 123,
        }
        with mock.patch(ACCESS_API, return_value=looping_page) as api_mock, \
                self.assertLogs(level='WARNING') as logs:
            folders = collect_nested_shared_folders(params, {'ROOT'})
        self.assertEqual(api_mock.call_count, 2)
        self.assertEqual([(f.uid, f.permissions) for f in folders], [('ROOT', [])])
        self.assertTrue(any('repeated continuation token' in line for line in logs.output))


class TestKeeperMembershipNestedSharedFolders(TestCase):
    def test_download_membership_yields_nested_folders_and_their_teams(self):
        params = _params()
        params.enterprise_ec_key = b'key'
        team_members = mock.Mock(enterpriseUser=[SimpleNamespace(email='emma@example.com')])
        with mock.patch(ACCESS_API, side_effect=_access_api(ACCESS)), \
                mock.patch('keepercommander.importer.json.json.api.communicate_rest', return_value=team_members):
            items = list(KeeperMembershipDownload().download_membership(params))
        nested = [x for x in items if isinstance(x, NestedSharedFolder)]
        self.assertEqual(len(nested), 5)
        teams = [x for x in items if not isinstance(x, NestedSharedFolder)]
        self.assertEqual([(t.uid, t.name, t.members) for t in teams], [('TEAM-1', 'Ops Team', ['emma@example.com'])])

    def test_command_merges_nested_folders_into_membership_file(self):
        params = _params()
        with tempfile.TemporaryDirectory() as tmpdir:
            file_name = os.path.join(tmpdir, 'membership.json')
            stale = NestedSharedFolder()
            stale.uid, stale.path, stale.permissions = 'ROOT', 'Old Name', []
            kept = NestedSharedFolder()
            kept.uid, kept.path, kept.permissions = 'OTHER', 'Other', []
            KeeperJsonExporter().do_export(file_name, [stale, kept])

            with mock.patch(ACCESS_API, side_effect=_access_api(ACCESS)):
                commands.DownloadMembershipCommand().execute(
                    params, source='keeper', name=file_name, folders_only=True,
                    old_domain='example.com', new_domain='example.org')
            with open(file_name, encoding='utf-8') as f:
                data = json.load(f)

        by_uid = {x['uid']: x for x in data['nested_shared_folders']}
        self.assertEqual(set(by_uid), {'OTHER', 'ROOT', 'INHERITED', 'GRAND', 'EXTRA', 'PRIVATE'})
        self.assertEqual(by_uid['ROOT']['path'], 'Root')
        self.assertEqual(by_uid['ROOT']['permissions'], [
            {'name': 'david@example.org', 'role': 'content-manager'},
            {'name': 'Ops Team', 'uid': 'TEAM-1', 'role': 'viewer'},
        ])
        self.assertEqual(by_uid['EXTRA']['permissions'], [{'name': 'priya@example.org', 'role': 'viewer'}])
        self.assertNotIn('shared_folders', data)
