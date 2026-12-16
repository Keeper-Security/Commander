import json
import os
import tempfile
from types import SimpleNamespace
from unittest import TestCase, mock

from keepercommander import utils
from keepercommander.commands.base import ParseError
from keepercommander.error import CommandError
from keepercommander.importer import commands
from keepercommander.importer.importer import Record, RecordShare, SharedFolder, Team
from keepercommander.importer.json.json import KeeperJsonExporter, KeeperMembershipDownload
from keepercommander.proto import folder_pb2, record_details_pb2


def _params():
    params = mock.Mock()
    params.shared_folder_cache = {}
    params.record_cache = {
        'UID-SHARED': {
            'record_uid': 'UID-SHARED',
            'shares': {
                'user_permissions': [
                    {'username': 'owner@example.com', 'owner': True, 'editable': True, 'sharable': True},
                    {'username': 'view@example.com', 'owner': False, 'editable': False, 'sharable': False},
                    {'username': 'edit@example.com', 'owner': False, 'editable': True, 'sharable': True},
                ],
                'shared_folder_permissions': [
                    {'shared_folder_uid': 'SF-1', 'editable': True, 'resharable': True},
                ],
            },
        },
        'UID-OWNER-ONLY': {
            'record_uid': 'UID-OWNER-ONLY',
            'shares': {
                'user_permissions': [
                    {'username': 'owner@example.com', 'owner': True, 'editable': True, 'sharable': True},
                ],
            },
        },
    }
    params.enterprise = None
    params.enterprise_ec_key = None
    return params


def _empty_record_access():
    return record_details_pb2.RecordAccessResponse()


def _cache_by_raw(params):
    by_raw = {}
    for key, record in params.record_cache.items():
        try:
            by_raw[utils.base64_url_decode(key)] = record
        except Exception:
            continue
    return by_raw


def _share_api_from_cache(params, request, endpoint, rs_type=None):
    """Turn the fixture's share lists into the vault share response."""
    if endpoint == 'vault/records/v3/details/access':
        return _empty_record_access()
    by_raw = _cache_by_raw(params)
    infos = []
    for raw in request.recordUid:
        matched = by_raw.get(raw)
        info = mock.Mock()
        info.recordUid = raw
        permissions = []
        folders = []
        share_info = (matched or {}).get('shares') or {}
        for user in share_info.get('user_permissions') or []:
            permission = mock.Mock()
            permission.username = user.get('username')
            permission.owner = user.get('owner')
            permission.editable = user.get('editable')
            permission.sharable = user.get('shareable', user.get('sharable'))
            permissions.append(permission)
        if share_info.get('shared_folder_permissions'):
            folders = [mock.Mock()]
        info.userPermission = permissions
        info.sharedFolderPermission = folders
        infos.append(info)
    response = mock.Mock()
    response.recordDataWithAccessInfo = infos
    return response


class TestIncludeRecordSharesFlag(TestCase):
    parser = commands.download_membership_parser
    export_parser = commands.export_parser

    def test_exact_flag_is_off_unless_set(self):
        omitted = self.parser.parse_args(['--source', 'keeper'])
        self.assertFalse(omitted.include_record_shares)
        enabled = self.parser.parse_args(['--source', 'keeper', '--include-record-shares'])
        self.assertTrue(enabled.include_record_shares)

    def test_singular_share_is_rejected(self):
        with self.assertRaises(ParseError) as caught:
            self.parser.parse_args(['--source', 'keeper', '--include-record-share'])
        self.assertIn('--include-record-share', str(caught.exception))

    def test_other_flag_typos_are_rejected(self):
        for flag in ('--include-records-shares', '--include-record-sharess', '--includ-record-shares'):
            with self.subTest(flag):
                with self.assertRaises(ParseError) as caught:
                    self.parser.parse_args(['--source', 'keeper', flag])
                self.assertIn(flag, str(caught.exception))

    def test_unsupported_source_logs_that_the_flag_is_ignored(self):
        plugin = mock.Mock()
        plugin.download_membership.return_value = iter([])
        module = SimpleNamespace(MembershipDownload=lambda: plugin)
        with tempfile.TemporaryDirectory() as tmpdir:
            file_name = os.path.join(tmpdir, 'membership.json')
            with mock.patch.object(commands.importlib, 'import_module', return_value=module), \
                    self.assertLogs(level='WARNING') as logs:
                commands.DownloadMembershipCommand().execute(
                    mock.Mock(), source='cyberark', name=file_name, include_record_shares=True)
        self.assertTrue(any('not supported for cyberark' in line for line in logs.output))

    def test_export_accepts_the_flag_and_rejects_the_singular_typo(self):
        omitted = self.export_parser.parse_args(['--format', 'json'])
        self.assertFalse(omitted.include_record_shares)
        enabled = self.export_parser.parse_args(['--format', 'json', '--include-record-shares'])
        self.assertTrue(enabled.include_record_shares)
        with self.assertRaises(ParseError) as caught:
            self.export_parser.parse_args(['--format', 'json', '--include-record-share'])
        self.assertIn('--include-record-share', str(caught.exception))


def _folder():
    folder = mock.Mock()
    folder.shared_folder_uid = 'SF-1'
    folder.default_manage_users = False
    folder.default_manage_records = False
    folder.default_can_edit = False
    folder.default_can_share = False
    folder.teams = []
    folder.users = []
    return folder


def _export(items):
    exporter = KeeperJsonExporter()
    handle = tempfile.NamedTemporaryFile(suffix='.json', delete=False)
    handle.close()
    try:
        exporter.do_export(handle.name, items)
        with open(handle.name, encoding='utf-8') as source:
            return json.load(source)
    finally:
        os.remove(handle.name)


def _assert_records_array(test, records):
    test.assertIsInstance(records, list)
    test.assertGreater(len(records), 0)
    for record in records:
        test.assertEqual(set(record), {'uid', 'shares'})
        test.assertIsInstance(record['uid'], str)
        test.assertTrue(record['uid'])
        test.assertIsInstance(record['shares'], list)
        test.assertGreater(len(record['shares']), 0)
        for share in record['shares']:
            test.assertEqual(set(share), {'name', 'can_edit', 'can_share'})
            test.assertIsInstance(share['name'], str)
            test.assertTrue(share['name'])
            test.assertIsInstance(share['can_edit'], bool)
            test.assertIsInstance(share['can_share'], bool)


class TestKeeperRecordShares(TestCase):
    def test_flag_off_does_not_read_shares(self):
        params = _params()
        with mock.patch('keepercommander.importer.direct_shares.api.communicate_rest', side_effect=_share_api_from_cache) as get_shares:
            downloaded = list(KeeperMembershipDownload().download_membership(params))
        get_shares.assert_not_called()
        self.assertEqual(downloaded, [])

    def test_flag_on_writes_uid_and_direct_shares_only(self):
        params = _params()
        with mock.patch('keepercommander.importer.direct_shares.api.communicate_rest', side_effect=_share_api_from_cache) as get_shares:
            downloaded = list(KeeperMembershipDownload().download_membership(
                params, include_record_shares=True))
        endpoints = [call.args[2] for call in get_shares.call_args_list]
        self.assertIn('vault/get_records_details', endpoints)
        self.assertIn('vault/records/v3/details/access', endpoints)
        self.assertEqual(len(downloaded), 1)
        record = downloaded[0]
        self.assertEqual(record.uid, 'UID-SHARED')
        self.assertFalse(record.title)
        self.assertTrue(record.shares_only)
        self.assertEqual(
            [(share.name, share.can_edit, share.can_share) for share in record.shares],
            [('view@example.com', False, False), ('edit@example.com', True, True)])

    def test_cached_shares_are_read_again_from_the_vault(self):
        params = _params()
        params.record_cache['UID-SHARED']['shares'] = {
            'user_permissions': [
                {'username': 'owner@example.com', 'owner': True, 'editable': True, 'shareable': True},
            ],
        }

        def refresh(target, request, endpoint, rs_type=None):
            if endpoint == 'vault/records/v3/details/access':
                return _empty_record_access()
            shared_raw = utils.base64_url_decode('UID-SHARED')
            infos = []
            for raw in request.recordUid:
                info = mock.Mock()
                info.recordUid = raw
                info.sharedFolderPermission = []
                permission = mock.Mock()
                permission.username = 'owner@example.com'
                permission.owner = True
                permission.editable = True
                permission.sharable = True
                users = [permission]
                if raw == shared_raw:
                    direct = mock.Mock()
                    direct.username = 'view@example.com'
                    direct.owner = False
                    direct.editable = False
                    direct.sharable = True
                    users.append(direct)
                info.userPermission = users
                infos.append(info)
            response = mock.Mock()
            response.recordDataWithAccessInfo = infos
            return response

        with mock.patch('keepercommander.importer.direct_shares.api.communicate_rest', side_effect=refresh):
            downloaded = list(KeeperMembershipDownload().download_membership(
                params, include_record_shares=True))
        self.assertEqual(params.record_cache['UID-SHARED']['shares']['user_permissions'][0]['username'], 'owner@example.com')
        self.assertEqual(
            [(share.name, share.can_edit, share.can_share) for share in downloaded[0].shares],
            [('view@example.com', False, True)])

    def test_role_based_direct_shares_are_written(self):
        params = _params()
        params.record_cache = {
            'UID-SHARED': {
                'record_uid': 'UID-SHARED',
                'shares': {
                    'user_permissions': [
                        {'username': 'sarah.wilson@norvaledynamics.com', 'owner': True,
                         'editable': True, 'shareable': True},
                    ],
                    'shared_folder_permissions': [{'shared_folder_uid': 'SF-1'}],
                },
            },
        }

        def respond(target, request, endpoint, rs_type=None):
            if endpoint != 'vault/records/v3/details/access':
                return _share_api_from_cache(target, request, endpoint, rs_type)
            response = record_details_pb2.RecordAccessResponse()
            raw = request.recordUids[0]

            def add(name, can_edit, can_share, inherited=False, owner=False, access_type=folder_pb2.AT_USER):
                access = response.recordAccesses.add()
                access.data.recordUid = raw
                access.data.accessType = access_type
                access.data.accessTypeUid = raw
                access.data.owner = owner
                access.data.inherited = inherited
                access.data.can_edit = can_edit
                access.data.can_view = True
                access.data.can_update_access = can_share
                access.data.can_approve_access = can_share
                access.accessorInfo.name = name

            add('sarah.wilson@norvaledynamics.com', True, True, owner=True)
            add('david.chen@norvaledynamics.com', False, False)
            add('emma.fischer@norvaledynamics.com', True, False)
            add('folder.user@norvaledynamics.com', False, False, inherited=True)
            add('Ops Team', True, True, access_type=folder_pb2.AT_TEAM)
            return response

        with mock.patch('keepercommander.importer.direct_shares.api.communicate_rest', side_effect=respond):
            downloaded = list(KeeperMembershipDownload().download_membership(
                params, include_record_shares=True))
        self.assertEqual(len(downloaded), 1)
        self.assertEqual(
            [(share.name, share.can_edit, share.can_share) for share in downloaded[0].shares],
            [
                ('david.chen@norvaledynamics.com', False, False),
                ('emma.fischer@norvaledynamics.com', True, False),
            ])

    def test_written_shares_are_logged(self):
        params = _params()
        with mock.patch('keepercommander.importer.direct_shares.api.communicate_rest', side_effect=_share_api_from_cache), \
                self.assertLogs(level='INFO') as logs:
            list(KeeperMembershipDownload().download_membership(params, include_record_shares=True))
        output = '\n'.join(logs.output)
        self.assertIn('Loading direct record shares for 2 records', output)
        self.assertIn('Loaded direct record shares for 1 of 2 records (1 owner-only, 0 shared-folder only)', output)
        self.assertNotIn('No direct record shares written', output)

    def test_no_direct_share_omits_the_records_array(self):
        params = _params()
        params.record_cache = {
            'UID-OWNER-ONLY': params.record_cache['UID-OWNER-ONLY'],
            'UID-FOLDER-ONLY': {
                'record_uid': 'UID-FOLDER-ONLY',
                'shares': {
                    'user_permissions': [
                        {'username': 'owner@example.com', 'owner': True, 'editable': True, 'sharable': True},
                    ],
                    'shared_folder_permissions': [
                        {'shared_folder_uid': 'SF-1', 'editable': True, 'resharable': False},
                    ],
                },
            },
        }
        params.shared_folder_cache = {'SF-1': {}}
        with mock.patch('keepercommander.importer.json.json.api.get_shared_folder', return_value=_folder()), \
                mock.patch('keepercommander.importer.json.json.imp_exp.get_folder_path', return_value='Ops'), \
                mock.patch('keepercommander.importer.direct_shares.api.communicate_rest', side_effect=_share_api_from_cache) as get_shares:
            downloaded = list(KeeperMembershipDownload().download_membership(
                params, include_record_shares=True))
        endpoints = [call.args[2] for call in get_shares.call_args_list]
        self.assertIn('vault/get_records_details', endpoints)
        self.assertIn('vault/records/v3/details/access', endpoints)
        self.assertFalse(any(isinstance(item, Record) for item in downloaded))
        payload = _export(downloaded)
        self.assertIn('shared_folders', payload)
        self.assertNotIn('records', payload)

    def test_no_direct_share_is_logged(self):
        params = _params()
        params.record_cache = {
            'UID-OWNER-ONLY': params.record_cache['UID-OWNER-ONLY'],
            'UID-FOLDER-ONLY': {
                'record_uid': 'UID-FOLDER-ONLY',
                'shares': {
                    'user_permissions': [
                        {'username': 'owner@example.com', 'owner': True, 'editable': True, 'sharable': True},
                    ],
                    'shared_folder_permissions': [
                        {'shared_folder_uid': 'SF-1', 'editable': True},
                    ],
                },
            },
        }
        with mock.patch('keepercommander.importer.direct_shares.api.communicate_rest', side_effect=_share_api_from_cache), \
                self.assertLogs(level='INFO') as logs:
            list(KeeperMembershipDownload().download_membership(params, include_record_shares=True))
        output = '\n'.join(logs.output)
        self.assertIn('Loading direct record shares for 2 records', output)
        self.assertIn('Loaded direct record shares for 0 of 2 records (1 owner-only, 1 shared-folder only)', output)
        self.assertIn('No direct record shares written (2 records, 1 owner-only, 1 shared-folder only, 0 missing share data)', output)

    def test_shared_folder_user_is_not_a_record_share(self):
        params = _params()
        params.record_cache = {
            'UID-FOLDER-ONLY': {
                'record_uid': 'UID-FOLDER-ONLY',
                'shares': {
                    'user_permissions': [
                        {'username': 'owner@example.com', 'owner': True, 'editable': True, 'sharable': True},
                    ],
                    'shared_folder_permissions': [
                        {'shared_folder_uid': 'SF-1', 'editable': True, 'resharable': False},
                    ],
                },
            },
        }
        params.shared_folder_cache = {'SF-1': {}}
        folder = _folder()
        folder.users = [{
            'username': 'folder.user@example.com',
            'manage_users': False,
            'manage_records': False,
        }]
        with mock.patch('keepercommander.importer.json.json.api.get_shared_folder', return_value=folder), \
                mock.patch('keepercommander.importer.json.json.imp_exp.get_folder_path', return_value='Ops'), \
                mock.patch('keepercommander.importer.direct_shares.api.communicate_rest', side_effect=_share_api_from_cache), \
                self.assertLogs(level='INFO') as logs:
            downloaded = list(KeeperMembershipDownload().download_membership(
                params, include_record_shares=True))
        self.assertFalse(any(isinstance(item, Record) for item in downloaded))
        payload = _export(downloaded)
        self.assertEqual(list(payload), ['shared_folders'])
        self.assertEqual(
            [perm['name'] for perm in payload['shared_folders'][0]['permissions']],
            ['folder.user@example.com'])
        self.assertNotIn('records', payload)
        output = '\n'.join(logs.output)
        self.assertIn('Loaded direct record shares for 0 of 1 records (0 owner-only, 1 shared-folder only)', output)

    def test_folders_only_does_not_read_shares_or_teams(self):
        params = _params()
        params.shared_folder_cache = {'SF-1': {}}
        params.enterprise_ec_key = object()
        folder = _folder()
        folder.teams = [{'team_uid': 'TEAM-1', 'name': 'Ops', 'manage_users': True, 'manage_records': True}]
        folder.users = [{
            'username': 'folder.user@example.com',
            'manage_users': False,
            'manage_records': False,
        }]
        with mock.patch('keepercommander.importer.json.json.api.get_shared_folder', return_value=folder), \
                mock.patch('keepercommander.importer.json.json.imp_exp.get_folder_path', return_value='Ops'), \
                mock.patch('keepercommander.importer.direct_shares.api.communicate_rest', side_effect=_share_api_from_cache) as share_api:
            downloaded = list(KeeperMembershipDownload().download_membership(params, folders_only=True))
        share_api.assert_not_called()
        self.assertEqual([type(item) for item in downloaded], [SharedFolder])
        self.assertFalse(any(isinstance(item, (Team, Record)) for item in downloaded))
        self.assertEqual(
            [perm.name for perm in downloaded[0].permissions],
            ['Ops', 'folder.user@example.com'])

    def test_record_share_keeps_bool_permissions(self):
        share = RecordShare('view@example.com', False, True)
        self.assertEqual(share.to_dict(), {'name': 'view@example.com', 'can_edit': False, 'can_share': True})
        self.assertIs(share.can_edit, False)
        self.assertIs(share.can_share, True)
        with self.assertRaises(CommandError):
            RecordShare('view@example.com', 0, 1)
        with self.assertRaises(CommandError):
            RecordShare('  ', False, False)

    def test_records_array_contains_only_uid_and_shares(self):
        params = _params()
        params.shared_folder_cache = {'SF-1': {}}
        with mock.patch('keepercommander.importer.json.json.api.get_shared_folder', return_value=_folder()), \
                mock.patch('keepercommander.importer.json.json.imp_exp.get_folder_path', return_value='Ops'), \
                mock.patch('keepercommander.importer.direct_shares.api.communicate_rest', side_effect=_share_api_from_cache):
            downloaded = list(KeeperMembershipDownload().download_membership(
                params, include_record_shares=True))
        payload = _export(downloaded)
        self.assertEqual(list(payload), ['shared_folders', 'records'])
        _assert_records_array(self, payload['records'])
        self.assertEqual([record['uid'] for record in payload['records']], ['UID-SHARED'])
        self.assertNotIn('UID-OWNER-ONLY', [record['uid'] for record in payload['records']])

    def test_folders_only_skips_teams_and_still_writes_shares(self):
        params = _params()
        params.shared_folder_cache = {'SF-1': {}}
        params.enterprise_ec_key = object()
        folder = mock.Mock()
        folder.shared_folder_uid = 'SF-1'
        folder.default_manage_users = False
        folder.default_manage_records = False
        folder.default_can_edit = False
        folder.default_can_share = False
        folder.teams = [{'team_uid': 'TEAM-1', 'name': 'Ops', 'manage_users': True, 'manage_records': True}]
        folder.users = []
        with mock.patch('keepercommander.importer.json.json.api.get_shared_folder', return_value=folder), \
                mock.patch('keepercommander.importer.json.json.imp_exp.get_folder_path', return_value='Ops'), \
                mock.patch('keepercommander.importer.direct_shares.api.communicate_rest', side_effect=_share_api_from_cache) as share_api:
            downloaded = list(KeeperMembershipDownload().download_membership(
                params, folders_only=True, include_record_shares=True))
        self.assertTrue(share_api.called)
        self.assertTrue(all(
            call.args[2] in ('vault/get_records_details', 'vault/records/v3/details/access')
            for call in share_api.call_args_list))
        self.assertEqual([type(item) for item in downloaded], [SharedFolder, Record])
        self.assertFalse(any(isinstance(item, Team) for item in downloaded))
        self.assertEqual(downloaded[1].uid, 'UID-SHARED')

    def test_json_omits_title_for_uid_only_rows(self):
        record = Record()
        record.uid = 'UID-SHARED'
        record.shares_only = True
        record.shares = [RecordShare('view@example.com', False, False)]
        payload = _export([record])
        self.assertEqual(list(payload), ['records'])
        _assert_records_array(self, payload['records'])
        self.assertEqual(payload['records'], [{
            'uid': 'UID-SHARED',
            'shares': [{'name': 'view@example.com', 'can_edit': False, 'can_share': False}],
        }])

    def test_json_export_adds_shares_to_records_that_have_them(self):
        from keepercommander.importer import imp_exp
        params = mock.Mock()
        params.shared_folder_cache = {}
        params.subfolder_record_cache = {}
        params.folder_cache = {}
        params.record_cache = {
            'UID-SHARED': {
                'record_uid': 'UID-SHARED',
                'version': 2,
                'data_unencrypted': json.dumps({
                    'title': 'Shared secret',
                    'secret1': 'login',
                    'secret2': 'password',
                }),
                'shares': {
                    'user_permissions': [
                        {'username': 'owner@example.com', 'owner': True, 'editable': True, 'sharable': True},
                        {'username': 'view@example.com', 'owner': False, 'editable': False, 'sharable': False},
                    ],
                },
            },
            'UID-OWNER-ONLY': {
                'record_uid': 'UID-OWNER-ONLY',
                'version': 2,
                'data_unencrypted': json.dumps({'title': 'Mine', 'secret1': 'a', 'secret2': 'b'}),
                'shares': {
                    'user_permissions': [
                        {'username': 'owner@example.com', 'owner': True, 'editable': True, 'sharable': True},
                    ],
                },
            },
        }
        handle = tempfile.NamedTemporaryFile(suffix='.json', delete=False)
        handle.close()
        try:
            with mock.patch.object(imp_exp.sync_down, 'sync_down'), \
                    mock.patch('keepercommander.importer.direct_shares.api.communicate_rest', side_effect=_share_api_from_cache) as get_shares:
                imp_exp.export(params, 'json', handle.name, include_record_shares=True)
            endpoints = [call.args[2] for call in get_shares.call_args_list]
            self.assertIn('vault/get_records_details', endpoints)
            self.assertIn('vault/records/v3/details/access', endpoints)
            with open(handle.name, encoding='utf-8') as source:
                payload = json.load(source)
        finally:
            os.remove(handle.name)
        by_title = {record['title']: record for record in payload['records']}
        self.assertEqual(by_title['Shared secret']['login'], 'login')
        self.assertEqual(by_title['Shared secret']['shares'], [
            {'name': 'view@example.com', 'can_edit': False, 'can_share': False},
        ])
        self.assertNotIn('shares', by_title['Mine'])

    def test_non_json_export_warns_and_skips_record_share_lookup(self):
        from keepercommander.importer import imp_exp
        params = _params()
        params.subfolder_record_cache = {}
        params.folder_cache = {}
        params.record_cache = {}
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, 'out.csv')
            with mock.patch.object(imp_exp.sync_down, 'sync_down'), \
                    mock.patch('keepercommander.importer.direct_shares.api.communicate_rest') as share_api, \
                    self.assertLogs(level='WARNING') as logs:
                imp_exp.export(params, 'csv', out_path, include_record_shares=True)
        self.assertFalse(share_api.called)
        self.assertTrue(any('JSON export only' in line for line in logs.output))


class TestMembershipMergeAndApply(TestCase):
    def test_incremental_download_membership_preserves_other_uid_only_records(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            file_name = os.path.join(tmpdir, 'membership.json')
            initial = {
                'records': [
                    {'uid': 'UID-KEEP', 'shares': [{'name': 'keep@example.com', 'can_edit': False, 'can_share': False}]},
                    {'uid': 'UID-UPDATE', 'shares': [{'name': 'old@example.com', 'can_edit': False, 'can_share': False}]},
                ]
            }
            with open(file_name, 'w', encoding='utf-8') as handle:
                json.dump(initial, handle)

            updated = Record()
            updated.uid = 'UID-UPDATE'
            updated.shares_only = True
            updated.shares = [RecordShare('new@example.com', True, False)]

            plugin = mock.Mock()
            plugin.download_membership.return_value = iter([updated])
            module = SimpleNamespace(MembershipDownload=lambda: plugin)
            with mock.patch.object(commands.importlib, 'import_module', return_value=module):
                commands.DownloadMembershipCommand().execute(
                    mock.Mock(), source='keeper', name=file_name, include_record_shares=True)

            with open(file_name, encoding='utf-8') as handle:
                payload = json.load(handle)

        _assert_records_array(self, payload['records'])
        by_uid = {rec['uid']: rec['shares'] for rec in payload['records']}
        self.assertEqual(set(by_uid), {'UID-KEEP', 'UID-UPDATE'})
        self.assertEqual(by_uid['UID-KEEP'], [{'name': 'keep@example.com', 'can_edit': False, 'can_share': False}])
        self.assertEqual(by_uid['UID-UPDATE'], [{'name': 'new@example.com', 'can_edit': True, 'can_share': False}])

    def test_merging_folders_preserves_existing_uid_only_shape_without_empty_title(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            file_name = os.path.join(tmpdir, 'membership.json')
            initial = {
                'records': [
                    {'uid': 'UID-KEEP', 'shares': [{'name': 'keep@example.com', 'can_edit': False, 'can_share': False}]},
                ]
            }
            with open(file_name, 'w', encoding='utf-8') as handle:
                json.dump(initial, handle)

            folder = SharedFolder()
            folder.uid = 'SF-NEW'
            folder.path = 'Engineering'

            plugin = mock.Mock()
            plugin.download_membership.return_value = iter([folder])
            module = SimpleNamespace(MembershipDownload=lambda: plugin)
            with mock.patch.object(commands.importlib, 'import_module', return_value=module):
                commands.DownloadMembershipCommand().execute(
                    mock.Mock(), source='keeper', name=file_name, include_record_shares=False)

            with open(file_name, encoding='utf-8') as handle:
                payload = json.load(handle)

        _assert_records_array(self, payload['records'])
        self.assertEqual(payload['records'], initial['records'])

    def test_locate_secret_share_records_matches_uid_only_and_skips_untitled_root_fallback(self):
        from keepercommander.importer import imp_exp
        params = mock.Mock()
        params.record_cache = {
            'UID-EXISTING': {'data_unencrypted': json.dumps({'title': 'DB Prod'})},
            'UID-UNTITLED': {'data_unencrypted': json.dumps({'title': ''})},
        }
        params.nested_share_records = {'UID-NSF': {'record_uid': 'UID-NSF'}}
        params.subfolder_record_cache = {'': ['UID-EXISTING', 'UID-UNTITLED']}

        rec_existing = Record()
        rec_existing.uid = 'UID-EXISTING'
        rec_existing.shares_only = True
        rec_existing.shares = [RecordShare('a@example.com', True, False)]

        rec_nsf = Record()
        rec_nsf.uid = 'UID-NSF'
        rec_nsf.shares_only = True
        rec_nsf.shares = [RecordShare('b@example.com', False, True)]

        rec_missing = Record()
        rec_missing.uid = 'UID-MISSING'
        rec_missing.shares_only = True
        rec_missing.shares = [RecordShare('c@example.com', False, False)]

        with mock.patch.object(imp_exp, 'get_folder_path', return_value=''), \
                self.assertLogs(level='WARNING') as logs:
            located = imp_exp.locate_secret_share_records(params, [rec_existing, rec_nsf, rec_missing])

        self.assertEqual([rec.uid for rec in located], ['UID-EXISTING', 'UID-NSF'])
        self.assertTrue(any('UID-MISSING' in line for line in logs.output))

    def test_shares_for_existing_users_logs_uid_for_uid_only_record(self):
        from keepercommander.importer import imp_exp
        rec = Record()
        rec.uid = 'UID-ONLY'
        rec.shares_only = True
        rec.shares = [RecordShare('ghost@example.com', False, False)]
        with self.assertLogs(level='WARNING') as logs:
            kept = imp_exp.shares_for_existing_users([rec], {'real@example.com'})
        self.assertEqual(kept, [])
        self.assertTrue(any('UID-ONLY' in line and 'ghost@example.com' in line for line in logs.output))


def _build_record_access_response(entries):
    response = record_details_pb2.RecordAccessResponse()
    for uid, name, can_edit, can_share in entries:
        raw = utils.base64_url_decode(uid)
        access = response.recordAccesses.add()
        access.data.recordUid = raw
        access.data.accessType = folder_pb2.AT_USER
        access.data.accessTypeUid = raw
        access.data.owner = False
        access.data.inherited = False
        access.data.can_edit = can_edit
        access.data.can_view = True
        access.data.can_update_access = can_share
        access.data.can_approve_access = can_share
        access.accessorInfo.name = name
    return response


class TestDirectSharesEdgeCases(TestCase):
    def test_validation_rejects_none_params_and_string_record_uids(self):
        from keepercommander.importer.direct_shares import get_record_shares, iter_direct_record_shares
        with self.assertRaises(ValueError):
            get_record_shares(None, ['UID-1'])
        with self.assertRaises(ValueError):
            list(iter_direct_record_shares(None))
        with self.assertRaises(TypeError):
            get_record_shares(_params(), 'UID-1')

    def test_nsf_only_record_is_queried_without_false_missing_warning(self):
        from keepercommander.importer.direct_shares import iter_direct_record_shares
        params = _params()
        params.record_cache = {}
        params.nested_share_records = {'UID-NSF': {'record_uid': 'UID-NSF'}}

        def respond(target, request, endpoint, rs_type=None):
            if endpoint == 'vault/records/v3/details/access':
                return _build_record_access_response([('UID-NSF', 'nsf@example.com', True, False)])
            empty = mock.Mock()
            empty.recordDataWithAccessInfo = []
            return empty

        with mock.patch('keepercommander.importer.direct_shares.api.communicate_rest', side_effect=respond), \
                self.assertLogs(level='INFO') as logs:
            records = list(iter_direct_record_shares(params))

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].uid, 'UID-NSF')
        self.assertEqual([s.to_dict() for s in records[0].shares], [
            {'name': 'nsf@example.com', 'can_edit': True, 'can_share': False},
        ])
        self.assertFalse(any('returned no share data' in line for line in logs.output))

    def test_duplicate_uids_and_classic_v3_overlap_are_deduplicated(self):
        from keepercommander.importer.direct_shares import get_record_shares
        params = _params()

        def respond(target, request, endpoint, rs_type=None):
            if endpoint == 'vault/records/v3/details/access':
                return _build_record_access_response([
                    ('UID-SHARED', 'VIEW@example.com', True, False),
                    ('UID-SHARED', 'v3only@example.com', False, True),
                ])
            return _share_api_from_cache(target, request, endpoint, rs_type=rs_type)

        with mock.patch('keepercommander.importer.direct_shares.api.communicate_rest', side_effect=respond) as share_api:
            shares = get_record_shares(params, ['UID-SHARED', 'UID-SHARED'])

        classic_calls = [c for c in share_api.call_args_list if c.args[2] == 'vault/get_records_details']
        self.assertEqual(len(classic_calls), 1)
        self.assertEqual(len(classic_calls[0].args[1].recordUid), 1)
        self.assertEqual([s.name for s in shares['UID-SHARED']], [
            'view@example.com', 'edit@example.com', 'v3only@example.com',
        ])

    def test_partial_api_failure_logs_endpoint_and_keeps_other_lookup(self):
        from keepercommander.importer.direct_shares import get_record_shares
        params = _params()

        def respond(target, request, endpoint, rs_type=None):
            if endpoint == 'vault/records/v3/details/access':
                raise RuntimeError('v3 down')
            return _share_api_from_cache(target, request, endpoint, rs_type=rs_type)

        with mock.patch('keepercommander.importer.direct_shares.api.communicate_rest', side_effect=respond), \
                self.assertLogs(level='WARNING') as logs:
            shares = get_record_shares(params, ['UID-SHARED'])

        self.assertEqual([s.name for s in shares['UID-SHARED']], ['view@example.com', 'edit@example.com'])
        self.assertTrue(any('vault/records/v3/details/access' in line and 'v3 down' in line for line in logs.output))
