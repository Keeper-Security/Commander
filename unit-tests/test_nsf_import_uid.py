from unittest import TestCase, mock

from keepercommander.importer import imp_exp, nsf_import
from keepercommander.importer.importer import Folder, NestedSharedFolder, Permission, Record

GRANT = 'keepercommander.nested_share_folder.folder_api.grant_folder_access_v3'
CREATE = 'keepercommander.importer.nsf_import.create_nsf_folders_batch'


def _params(folders):
    p = mock.MagicMock()
    p.nested_share_folders = folders
    p.subfolder_cache = {}
    p.folder_cache = {}
    p.enforcements = None
    return p


def _renamed_vault():
    """The vault after MM3_NSF_Root was renamed to MM3_NSF_Renamed."""
    return _params({
        'ROOT': {'name': 'MM3_NSF_Renamed', 'parent_uid': ''},
        'INHERITED': {'name': 'Inherited_Child', 'parent_uid': 'ROOT'},
        'GRAND': {'name': 'GrandChild', 'parent_uid': 'INHERITED'},
    })


def _nested(path, uid, permissions=None, break_inheritance=None):
    fol = NestedSharedFolder()
    fol.path = path
    fol.uid = uid
    fol.permissions = permissions or []
    fol.break_inheritance = break_inheritance
    return fol


def _record(path):
    rec = Record()
    rec.title = 'R'
    fol = Folder()
    fol.path = path
    rec.folders = [fol]
    return rec, fol


def _perm(name=None, uid=None, role=None):
    p = Permission()
    p.name, p.uid, p.role = name, uid, role
    return p


class TestNsfFolderUidLookup(TestCase):
    def test_only_uids_present_in_vault_are_used(self):
        params = _renamed_vault()
        lookup = nsf_import.nsf_folder_uid_lookup(params, [
            _nested('MM3_NSF_Root', 'ROOT'),
            _nested('MM3_NSF_Root\\Inherited_Child', 'INHERITED'),
            _nested('Other_Vault_Folder', 'NOT-HERE'),
            _nested('No_Uid', None),
        ])
        self.assertEqual(lookup, {
            ('mm3_nsf_root',): 'ROOT',
            ('mm3_nsf_root', 'inherited_child'): 'INHERITED',
        })


class TestPrepareNsfFoldersByUid(TestCase):
    def test_renamed_root_is_reused_and_nothing_is_created(self):
        params = _renamed_vault()
        nested = [
            _nested('MM3_NSF_Root', 'ROOT'),
            _nested('MM3_NSF_Root\\Inherited_Child', 'INHERITED'),
            _nested('MM3_NSF_Root\\Inherited_Child\\GrandChild', 'GRAND'),
        ]
        rec, rec_folder = _record('MM3_NSF_Root\\Inherited_Child\\GrandChild')
        lookup = nsf_import.nsf_folder_uid_lookup(params, nested)

        with mock.patch(CREATE) as create, self.assertLogs(level='INFO') as logs:
            created, _ = nsf_import.prepare_nsf_folders(params, nested, [rec], known_folder_uids=lookup)

        create.assert_not_called()
        self.assertEqual(created, 0)
        self.assertEqual([f.uid for f in nested], ['ROOT', 'INHERITED', 'GRAND'])
        self.assertEqual(rec_folder.uid, 'GRAND')
        self.assertTrue(any('now named "MM3_NSF_Renamed"' in line for line in logs.output))

    def test_child_without_uid_is_found_by_name_under_reused_root(self):
        params = _renamed_vault()
        lookup = nsf_import.nsf_folder_uid_lookup(params, [_nested('MM3_NSF_Root', 'ROOT')])
        rec, rec_folder = _record('MM3_NSF_Root\\Inherited_Child')

        with mock.patch(CREATE) as create:
            nsf_import.prepare_nsf_folders(params, [], [rec], known_folder_uids=lookup)

        create.assert_not_called()
        self.assertEqual(rec_folder.uid, 'INHERITED')

    def test_new_child_is_created_under_reused_root(self):
        params = _renamed_vault()
        lookup = nsf_import.nsf_folder_uid_lookup(params, [_nested('MM3_NSF_Root', 'ROOT')])
        rec, rec_folder = _record('MM3_NSF_Root\\Brand_New')

        with mock.patch(CREATE, return_value=['NEW']) as create:
            nsf_import.prepare_nsf_folders(params, [], [rec], known_folder_uids=lookup)

        create.assert_called_once_with(params, [('Brand_New', 'ROOT')])
        self.assertEqual(rec_folder.uid, 'NEW')

    def test_uid_from_another_vault_falls_back_to_path(self):
        params = _params({})
        nested = [_nested('MM3_NSF_Root', 'OTHER-VAULT-UID')]
        lookup = nsf_import.nsf_folder_uid_lookup(params, nested)

        with mock.patch(CREATE, return_value=['CREATED']) as create:
            created_folders = nsf_import.prepare_nsf_folders(params, nested, [], known_folder_uids=lookup)

        create.assert_called_once_with(params, [('MM3_NSF_Root', '')])
        self.assertEqual(nested[0].uid, 'CREATED')
        self.assertEqual(created_folders[1], [('MM3_NSF_Root', 'MM3_NSF_Root', 'CREATED')])

    def test_without_lookup_renamed_root_is_created_again(self):
        params = _renamed_vault()
        rec, _ = _record('MM3_NSF_Root')
        with mock.patch(CREATE, return_value=['DUP']) as create:
            nsf_import.prepare_nsf_folders(params, [], [rec])
        create.assert_called_once_with(params, [('MM3_NSF_Root', '')])


class TestApplyNestedFolderPermissions(TestCase):
    def test_roles_from_nested_folder_are_granted(self):
        params = _renamed_vault()
        root = _nested('MM3_NSF_Root', 'ROOT', [
            _perm('david@example.com', role='content-manager'),
            _perm('MM3 Team', uid='TEAM-UID-123456789012', role='viewer'),
        ])
        with mock.patch(GRANT, return_value={'success': True}) as grant:
            nsf_import.apply_nsf_folder_permissions(params, [root])
        self.assertEqual(
            sorted((c.args[1], c.args[2], c.kwargs['role'], c.kwargs['as_team']) for c in grant.call_args_list),
            [('ROOT', 'TEAM-UID-123456789012', 'viewer', True),
             ('ROOT', 'david@example.com', 'content-manager', False)])

    def test_unclear_recipient_is_skipped_and_later_grants_still_run(self):
        params = _renamed_vault()
        root = _nested('MM3_NSF_Root', 'ROOT', [
            _perm('Team Without Uid', role='viewer'),
            _perm('david@example.com', role='content-manager'),
        ])
        with mock.patch(GRANT, return_value={'success': True}) as grant, \
                self.assertLogs(level='WARNING') as logs:
            nsf_import.apply_nsf_folder_permissions(params, [root])
        self.assertEqual([c.args[2] for c in grant.call_args_list], ['david@example.com'])
        self.assertTrue(any('Team Without Uid' in line for line in logs.output))


class _FakeImporter:
    verbose_import_summary = False
    items = []

    def execute(self, *args, **kwargs):
        yield from self.items

    def support_folder_filter(self):
        return False

    def support_add_users(self):
        return False

    def support_add_teams(self):
        return False


class TestImportPassesNestedFolders(TestCase):
    def _run(self, **kwargs):
        rec, _ = _record('MM3_NSF_Root\\Inherited_Child')
        root = _nested('MM3_NSF_Root', 'ROOT', [_perm('david@example.com', role='content-manager')])
        child = _nested('MM3_NSF_Root\\Inherited_Child', 'INHERITED')
        _FakeImporter.items = [root, child, rec]
        with mock.patch('keepercommander.importer.imp_exp.importer_for_format', return_value=_FakeImporter), \
                mock.patch('keepercommander.importer.imp_exp.sync_down.sync_down'), \
                mock.patch('keepercommander.commands.pam_import.nsf_helpers.sync_down_preserving_nsf_keys'), \
                mock.patch('keepercommander.importer.imp_exp.prepare_record_add_or_update',
                           return_value=([], [], {})), \
                mock.patch('keepercommander.importer.nsf_import.prepare_nsf_folders',
                           return_value=(0, [])) as prepare, \
                mock.patch('keepercommander.importer.nsf_import.apply_nsf_folder_permissions') as apply_folders, \
                mock.patch('keepercommander.importer.nsf_import.apply_nsf_record_permissions'):
            imp_exp._import(_renamed_vault(), 'json', 'file.json', use_nsf=True, **kwargs)
        return root, child, prepare, apply_folders

    def test_nsf_import_reuses_uids_and_applies_nested_permissions(self):
        root, child, prepare, apply_folders = self._run()
        folders_arg = prepare.call_args.args[1]
        self.assertIn(root, folders_arg)
        self.assertIn(child, folders_arg)
        self.assertEqual(prepare.call_args.kwargs['known_folder_uids'], {
            ('mm3_nsf_root',): 'ROOT',
            ('mm3_nsf_root', 'inherited_child'): 'INHERITED',
        })
        self.assertIn(root, apply_folders.call_args.args[1])

    def test_import_into_folder_does_not_reuse_uids(self):
        _, _, prepare, _ = self._run(import_into='Target')
        self.assertIsNone(prepare.call_args.kwargs['known_folder_uids'])

    def test_duplicate_path_uids_are_not_clobbered(self):
        params = _params({
            'UID-1': {'name': 'Renamed1', 'parent_uid': ''},
            'UID-2': {'name': 'Renamed2', 'parent_uid': ''},
        })
        f1 = _nested('Shared', 'UID-1')
        f2 = _nested('Shared', 'UID-2')
        with self.assertLogs(level='WARNING'):
            lookup = nsf_import.nsf_folder_uid_lookup(params, [f1, f2])
        self.assertEqual(lookup, {})
        with mock.patch(CREATE) as create:
            nsf_import.prepare_nsf_folders(params, [f1, f2], [], known_folder_uids=lookup)
        create.assert_not_called()
        self.assertEqual((f1.uid, f2.uid), ('UID-1', 'UID-2'))

    def test_folder_depth_flattening_still_resolves_leaf_by_original_path(self):
        params = _params({
            'A': {'name': 'A', 'parent_uid': ''},
            'B': {'name': 'B', 'parent_uid': 'A'},
            'LEAF': {'name': 'Leaf_Renamed', 'parent_uid': 'OTHER'},
        })
        leaf_nsf = _nested('A\\B\\Leaf', 'LEAF')
        rec, rec_fol = _record('A\\B\\Leaf')
        lookup = nsf_import.nsf_folder_uid_lookup(params, [leaf_nsf])
        with mock.patch(CREATE) as create:
            nsf_import.prepare_nsf_folders(params, [], [rec], folder_depth=2, known_folder_uids=lookup)
        create.assert_not_called()
        self.assertEqual(rec_fol.uid, 'LEAF')

    def test_deleted_parent_is_not_recreated_when_child_matches_by_uid(self):
        params = _params({'CHILD': {'name': 'Child', 'parent_uid': 'OTHER'}})
        child = _nested('OldParent\\Child', 'CHILD')
        rec, rec_fol = _record('OldParent\\Child\\Grand')
        lookup = nsf_import.nsf_folder_uid_lookup(params, [child])
        with mock.patch(CREATE, return_value=['GRAND-UID']) as create:
            nsf_import.prepare_nsf_folders(params, [child], [rec], known_folder_uids=lookup)
        create.assert_called_once_with(params, [('Grand', 'CHILD')])
        self.assertEqual(rec_fol.uid, 'GRAND-UID')
