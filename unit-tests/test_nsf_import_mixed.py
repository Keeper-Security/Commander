from unittest import TestCase, mock

from keepercommander.error import CommandError
from keepercommander.importer import imp_exp, nsf_import
from keepercommander.importer.importer import EmptyFolder, Folder, NestedSharedFolder, Permission, Record, \
    SharedFolder


def _params(nsf_folders=None):
    p = mock.MagicMock()
    p.nested_share_folders = nsf_folders or {}
    p.nested_share_records = {}
    p.record_cache = {}
    p.subfolder_cache = {}
    p.folder_cache = {}
    p.shared_folder_cache = {}
    p.enforcements = None
    return p


def _record(title, path=None, domain=None):
    rec = Record()
    rec.title = title
    rec.type = 'login'
    rec.login = 'user'
    fol = Folder()
    fol.path = path
    fol.domain = domain
    rec.folders = [fol]
    return rec


def _nested(path, uid=None, role_for=None):
    fol = NestedSharedFolder()
    fol.path = path
    fol.uid = uid
    fol.permissions = []
    if role_for:
        perm = Permission()
        perm.name, perm.role = role_for, 'content-manager'
        fol.permissions.append(perm)
    return fol


def _classic(path):
    sf = SharedFolder()
    sf.path = path
    return sf


class TestSplitNsfRecords(TestCase):
    def setUp(self):
        self.nested = [_nested('MM3_NSF_Root'), _nested('MM3_NSF_Root\\Inherited_Child'), _nested('PAM Environments')]

    def test_records_go_by_declared_nsf_paths(self):
        personal = _record('P', path='MM3_Personal\\Sub')
        classic = _record('C', domain='MM3_Classic_SF')
        nsf_root = _record('N1', path='MM3_NSF_Root')
        nsf_deep = _record('N2', path='MM3_NSF_Root\\Inherited_Child\\GrandChild')
        lookalike = _record('L', path='MM3_NSF_Root_Old')
        root = Record()
        root.title = 'Root'

        classic_out, nsf_out = nsf_import.split_nsf_records(
            [personal, classic, nsf_root, nsf_deep, lookalike, root], self.nested, [])

        self.assertEqual([r.title for r in classic_out], ['P', 'C', 'L', 'Root'])
        self.assertEqual([r.title for r in nsf_out], ['N1', 'N2'])

    def test_path_match_ignores_case(self):
        _, nsf_out = nsf_import.split_nsf_records([_record('N', path='mm3_nsf_root\\inherited_child')], self.nested, [])
        self.assertEqual(len(nsf_out), 1)

    def test_classic_shared_folder_under_nsf_path_stays_classic(self):
        classic = _classic('PAM Environments\\Classic Team')
        inside_classic = _record('C', domain='PAM Environments\\Classic Team')
        nsf = _record('N', domain='PAM Environments\\Other')

        classic_out, nsf_out = nsf_import.split_nsf_records(
            [inside_classic, nsf], self.nested, [classic], domain_is_classic=False)

        self.assertEqual([r.title for r in classic_out], ['C'])
        self.assertEqual([r.title for r in nsf_out], ['N'])

    def test_record_in_both_kinds_keeps_first_kind(self):
        rec = _record('Both', path='MM3_NSF_Root')
        personal = Folder()
        personal.path = 'MM3_Personal'
        rec.folders.append(personal)

        with self.assertLogs(level='WARNING') as logs:
            classic_out, nsf_out = nsf_import.split_nsf_records([rec], self.nested, [])

        self.assertEqual(nsf_out, [rec])
        self.assertEqual(classic_out, [])
        self.assertEqual([f.path for f in rec.folders], ['MM3_NSF_Root'])
        self.assertTrue(any('"Both"' in line for line in logs.output))

    def test_empty_folders_are_split_too(self):
        empty = EmptyFolder()
        fol = Folder()
        fol.path = 'MM3_NSF_Root\\Empty_Child'
        empty.folders = [fol]
        _, nsf_out = nsf_import.split_nsf_records([empty], self.nested, [])
        self.assertEqual(nsf_out, [empty])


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


class TestMixedImport(TestCase):
    def _run(self, **kwargs):
        self.personal = _record('Personal', path='MM3_Personal')
        self.classic = _record('Classic', domain='MM3_Classic_SF')
        self.nsf_rec = _record('Nsf', path='MM3_NSF_Root\\Inherited_Child')
        self.root = _nested('MM3_NSF_Root', 'ROOT', role_for='david@example.com')
        self.child = _nested('MM3_NSF_Root\\Inherited_Child', 'INHERITED')
        self.classic_sf = _classic('MM3_Classic_SF')
        _FakeImporter.items = [self.classic_sf, self.root, self.child, self.personal, self.classic, self.nsf_rec]
        params = _params({'ROOT': {'name': 'MM3_NSF_Renamed', 'parent_uid': ''},
                          'INHERITED': {'name': 'Inherited_Child', 'parent_uid': 'ROOT'}})
        with mock.patch('keepercommander.importer.imp_exp.importer_for_format', return_value=_FakeImporter), \
                mock.patch('keepercommander.importer.imp_exp.sync_down.sync_down'), \
                mock.patch('keepercommander.commands.pam_import.nsf_helpers.sync_down_preserving_nsf_keys'), \
                mock.patch('keepercommander.importer.imp_exp.prepare_record_add_or_update',
                           return_value=([], [], {})) as match, \
                mock.patch('keepercommander.importer.imp_exp.prepare_folder_add', return_value=[]) as folder_add, \
                mock.patch('keepercommander.importer.nsf_import.prepare_nsf_folders',
                           return_value=(0, [])) as prepare_nsf, \
                mock.patch('keepercommander.importer.nsf_import.apply_nsf_folder_permissions') as apply_folders, \
                mock.patch('keepercommander.importer.nsf_import.apply_nsf_record_permissions') as apply_records:
            imp_exp._import(params, 'json', 'file.json', **kwargs)
        return match, folder_add, prepare_nsf, apply_folders, apply_records

    def test_plain_import_creates_nsf_and_classic_folders_from_one_file(self):
        match, folder_add, prepare_nsf, apply_folders, apply_records = self._run()

        self.assertEqual(folder_add.call_args.args[1], [self.classic_sf])
        self.assertEqual(folder_add.call_args.args[2], [self.personal, self.classic])

        nsf_folders_arg = prepare_nsf.call_args.args[1]
        self.assertIn(self.root, nsf_folders_arg)
        self.assertIn(self.child, nsf_folders_arg)
        self.assertNotIn(self.classic_sf, nsf_folders_arg)
        self.assertEqual(prepare_nsf.call_args.args[2], [self.nsf_rec])
        self.assertEqual(prepare_nsf.call_args.kwargs['known_folder_uids'], {
            ('mm3_nsf_root',): 'ROOT',
            ('mm3_nsf_root', 'inherited_child'): 'INHERITED',
        })

        self.assertEqual(match.call_args.kwargs['nsf_records'], [self.nsf_rec])
        self.assertEqual(apply_folders.call_args.args[1], [self.root, self.child])
        self.assertEqual(apply_records.call_args.args[1], [self.nsf_rec])

    def test_no_nsf_imports_everything_as_before(self):
        match, folder_add, prepare_nsf, apply_folders, apply_records = self._run(no_nsf=True)

        prepare_nsf.assert_not_called()
        apply_folders.assert_not_called()
        apply_records.assert_not_called()
        self.assertEqual(folder_add.call_args.args[2], [self.personal, self.classic, self.nsf_rec])
        self.assertIsNone(match.call_args.kwargs['nsf_records'])

    def test_nsf_and_no_nsf_together_are_rejected(self):
        with self.assertRaises(CommandError):
            imp_exp._import(_params(), 'json', 'file.json', use_nsf=True, no_nsf=True)

    def test_explicit_folder_markers_separate_colliding_personal_and_nsf_names(self):
        personal = _record('Private', path='Finance')
        personal.folders[0].is_nsf = False
        nsf_rec = _record('Shared', path='Finance')
        nsf_rec.folders[0].is_nsf = True
        fin_nsf = _nested('Finance', 'FIN-NSF')

        classic_out, nsf_out = nsf_import.split_nsf_records([personal, nsf_rec], [fin_nsf], [])
        self.assertEqual([r.title for r in classic_out], ['Private'])
        self.assertEqual([r.title for r in nsf_out], ['Shared'])

    def test_shared_flag_preserves_classic_folder_under_nsf_path(self):
        classic_sf = _classic('PAM Environments\\Classic Team')
        nsf_root = _nested('PAM Environments', 'PAM-NSF')
        classic_rec = _record('Classic', path='PAM Environments\\Classic Team')
        _FakeImporter.items = [classic_sf, nsf_root, classic_rec]
        with mock.patch('keepercommander.importer.imp_exp.importer_for_format', return_value=_FakeImporter), \
                mock.patch('keepercommander.importer.imp_exp.sync_down.sync_down'), \
                mock.patch('keepercommander.commands.pam_import.nsf_helpers.sync_down_preserving_nsf_keys'), \
                mock.patch('keepercommander.importer.imp_exp.prepare_record_add_or_update', return_value=([], [], {})), \
                mock.patch('keepercommander.importer.imp_exp.prepare_folder_add', return_value=[]) as folder_add, \
                mock.patch('keepercommander.importer.nsf_import.prepare_nsf_folders', return_value=(0, [])) as prep_nsf, \
                mock.patch('keepercommander.importer.nsf_import.apply_nsf_folder_permissions'), \
                mock.patch('keepercommander.importer.nsf_import.apply_nsf_record_permissions'):
            imp_exp._import(_params({'PAM-NSF': {'name': 'PAM Environments', 'parent_uid': ''}}),
                            'json', 'file.json', shared=True)

        self.assertEqual([r.title for r in folder_add.call_args.args[2]], ['Classic'])
        self.assertEqual(prep_nsf.call_args.args[2], [])

    def test_mixed_import_preserves_nsf_keys_across_sync_down(self):
        nsf_rec = _record('Nsf', path='MM3_NSF_Root')
        root = _nested('MM3_NSF_Root', 'ROOT')
        _FakeImporter.items = [root, nsf_rec]
        params = _params({'ROOT': {'name': 'MM3_NSF_Root', 'parent_uid': ''}})
        with mock.patch('keepercommander.importer.imp_exp.importer_for_format', return_value=_FakeImporter), \
                mock.patch('keepercommander.importer.imp_exp.sync_down.sync_down') as plain_sync, \
                mock.patch('keepercommander.commands.pam_import.nsf_helpers.sync_down_preserving_nsf_keys') as safe_sync, \
                mock.patch('keepercommander.importer.imp_exp.prepare_record_add_or_update',
                           return_value=([], [], {})), \
                mock.patch('keepercommander.importer.imp_exp.prepare_folder_add', return_value=[]), \
                mock.patch('keepercommander.importer.imp_exp.prepare_record_link',
                           return_value=[{'command': 'move'}]), \
                mock.patch('keepercommander.importer.imp_exp.api.execute_batch'), \
                mock.patch('keepercommander.importer.imp_exp.grant_imported_record_shares'), \
                mock.patch('keepercommander.importer.nsf_import.prepare_nsf_folders', return_value=(0, [])), \
                mock.patch('keepercommander.importer.nsf_import.apply_nsf_folder_permissions'), \
                mock.patch('keepercommander.importer.nsf_import.apply_nsf_record_permissions'):
            imp_exp._import(params, 'json', 'file.json')

        # Only the initial sync before folder creation should be plain sync_down.
        self.assertEqual(plain_sync.call_count, 1)
        self.assertGreaterEqual(safe_sync.call_count, 3)

    def test_users_only_without_nsf_resolves_existing_without_creating(self):
        root = _nested('MM3_NSF_Root', 'ROOT', role_for='david@example.com')
        _FakeImporter.items = [root]
        params = _params({'ROOT': {'name': 'MM3_NSF_Root', 'parent_uid': ''}})
        with mock.patch('keepercommander.importer.imp_exp.importer_for_format', return_value=_FakeImporter), \
                mock.patch('keepercommander.importer.imp_exp.sync_down.sync_down'), \
                mock.patch('keepercommander.importer.imp_exp.import_user_permissions'), \
                mock.patch('keepercommander.importer.nsf_import.prepare_nsf_folders') as prep, \
                mock.patch('keepercommander.importer.nsf_import.resolve_existing_nsf_folders',
                           return_value=[root]) as resolve, \
                mock.patch('keepercommander.importer.nsf_import.apply_nsf_folder_permissions') as apply_folders:
            imp_exp._import(params, 'json', 'file.json', users_only=True)

        prep.assert_not_called()
        resolve.assert_called_once_with(params, [root])
        apply_folders.assert_called_once()

    def test_users_only_with_nsf_folder_uid_resolves_base_parent(self):
        child = _nested('Child', 'CHILD')
        _FakeImporter.items = [child]
        params = _params({'TARGET': {'name': 'Target', 'parent_uid': ''}})
        with mock.patch('keepercommander.importer.imp_exp.importer_for_format', return_value=_FakeImporter), \
                mock.patch('keepercommander.importer.imp_exp.sync_down.sync_down'), \
                mock.patch('keepercommander.importer.nsf_import.resolve_nsf_folder', return_value='TARGET'), \
                mock.patch('keepercommander.importer.nsf_import.prepare_nsf_folders',
                           return_value=(0, [])) as prep, \
                mock.patch('keepercommander.importer.nsf_import.apply_nsf_folder_permissions'):
            imp_exp._import(params, 'json', 'file.json', use_nsf=True, users_only=True, import_into='TARGET')

        self.assertEqual(prep.call_args.args[3], 'TARGET')
        self.assertEqual(prep.call_args.args[1][0].path, 'Child')


class TestMixedRecordMatching(TestCase):
    def test_each_record_is_matched_against_its_own_kind(self):
        params = _params()
        params.record_cache = {'CLASSIC-UID': {}, 'NSF-UID': {}}
        params.nested_share_records = {'NSF-UID': {}}

        def existing(_params_arg, *_):
            return _record('Same')

        classic_rec = _record('Same', path='MM3_Personal')
        nsf_rec = _record('Same', path='MM3_NSF_Root')
        with mock.patch('keepercommander.importer.imp_exp.convert_keeper_record', side_effect=lambda _: _record('Same')), \
                mock.patch('keepercommander.importer.imp_exp.load_existing_nsf_record_for_match', side_effect=existing):
            to_import, exists, _ = imp_exp.prepare_record_add_or_update(
                False, False, params, [classic_rec, nsf_rec], 'json', nsf_records=[nsf_rec])

        self.assertEqual(to_import, [])
        self.assertEqual(exists, [classic_rec, nsf_rec])
        self.assertEqual(classic_rec.uid, 'CLASSIC-UID')
        self.assertEqual(nsf_rec.uid, 'NSF-UID')
