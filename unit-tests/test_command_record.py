import json
import os
import io
import tempfile
from typing import Union

from unittest import TestCase, mock

from data_vault import get_synced_params, VaultEnvironment
from helper import KeeperApiHelper

from keepercommander import api, utils, crypto, attachment, vault, vault_extensions, subfolder
from keepercommander.commands import record, record_edit
from keepercommander.error import CommandError
from keepercommander.proto import record_pb2


class TestRecord(TestCase):
    vault_env = VaultEnvironment()
    expected_commands = []

    def setUp(self):
        self.communicate_mock = mock.patch('keepercommander.api.communicate').start()
        self.communicate_mock.side_effect = KeeperApiHelper.communicate_command
        self.communicate_mock = mock.patch('keepercommander.api.communicate_rest').start()
        self.communicate_mock.side_effect = TestRecord.communicate_rest_success
        TestRecord.expected_commands.clear()

    def tearDown(self):
        mock.patch.stopall()

    def test_parse_field(self):
        prf = record_edit.RecordEditMixin.parse_field('text.aaa==bbb=ccc')
        self.assertEqual(prf.type, 'text')
        self.assertEqual(prf.label, 'aaa=bbb')
        self.assertEqual(prf.value, 'ccc')

        prf = record_edit.RecordEditMixin.parse_field('aaa==bbb==ccc=')
        self.assertEqual(prf.type, '')
        self.assertEqual(prf.label, 'aaa=bbb=ccc')
        self.assertEqual(prf.value, '')

        prf = record_edit.RecordEditMixin.parse_field('aaa====bbb= =ccc=')
        self.assertEqual(prf.type, '')
        self.assertEqual(prf.label, 'aaa==bbb')
        self.assertEqual(prf.value, '=ccc=')

    def test_create_record(self):
        params = get_synced_params()
        r = vault.KeeperRecord.create(params, 'login')

    def test_add_command(self):
        params = get_synced_params()
        cmd = record_edit.RecordAddCommand()

        with mock.patch('keepercommander.api.sync_down'), \
                mock.patch('keepercommander.record_management.add_record_to_folder') as ar:

            added_record = None     # type: Union[vault.PasswordRecord, vault.TypedRecord, None]
            def artf(p, r, f):
                nonlocal added_record
                added_record = r
                added_record.record_uid = utils.generate_uid()
            ar.side_effect = artf

            with self.assertRaises(CommandError):
                cmd.execute(params, force=True, title='New Record')

            added_record = None
            self.assertRaises(CommandError, cmd.execute, params, force=True, title='New Record')
            # cmd.execute(params, force=True, title='New Record', record_type='legacy',
            #             fields=['login=user@company.com', 'password=password', 'url=https://google.com/', 'AAA=BBB'])
            # self.assertIsNotNone(added_record)
            # self.assertEqual('New Record', added_record.title)
            # self.assertIsInstance(added_record, vault.PasswordRecord)
            # self.assertEqual(added_record.login, 'user@company.com')
            # self.assertEqual(added_record.password, 'password')
            # self.assertEqual(added_record.link, 'https://google.com/')
            # self.assertEqual(len(added_record.custom), 1)
            # value = added_record.get_custom_value('AAA')
            # self.assertEqual(value, 'BBB')

            added_record = None
            cmd.execute(params, force=True, title='New Record', record_type='login',
                        fields=['login=user@company.com', 'password=password', 'url=https://google.com/', 'AAA=BBB'])
            self.assertIsNotNone(added_record)
            self.assertEqual('New Record', added_record.title)
            self.assertIsInstance(added_record, vault.TypedRecord)
            field = added_record.get_typed_field('login')
            self.assertIsNotNone(field)
            self.assertEqual(field.get_default_value(str), 'user@company.com')
            field = added_record.get_typed_field('password')
            self.assertIsNotNone(field)
            self.assertEqual(field.get_default_value(str), 'password')
            field = added_record.get_typed_field('url')
            self.assertIsNotNone(field)
            self.assertEqual(field.get_default_value(str), 'https://google.com/')
            field = added_record.get_typed_field('text', 'AAA')
            self.assertIsNotNone(field)
            self.assertEqual(field.get_default_value(str), 'BBB')

    @mock.patch('keepercommander.commands.record_edit.FolderMixin.resolve_folder',
                return_value=None)
    @mock.patch('keepercommander.record_management.add_record_to_folder')
    def test_add_command_rejects_unresolvable_folder(self, mock_add, mock_resolve):
        params = get_synced_params()
        cmd = record_edit.RecordAddCommand()

        with self.assertRaises(CommandError) as ctx:
            cmd.execute(
                params,
                folder='Work',
                title='Ambiguous Folder POC',
                record_type='login',
                fields=[],
                force=True,
            )

        self.assertIn('Folder "Work" cannot be found', str(ctx.exception))
        mock_resolve.assert_called_once_with(params, 'Work')
        mock_add.assert_not_called()

    @mock.patch('keepercommander.record_management.add_record_to_folder')
    def test_add_command_preserves_ambiguous_folder_error(self, mock_add):
        params = get_synced_params()
        first = subfolder.UserFolderNode()
        first.uid = 'a' * 22
        first.name = 'Duplicate Folder'
        second = subfolder.UserFolderNode()
        second.uid = 'b' * 22
        second.name = 'Duplicate Folder'
        params.folder_cache[first.uid] = first
        params.folder_cache[second.uid] = second
        params.root_folder.subfolders.extend([first.uid, second.uid])

        with self.assertRaises(CommandError) as ctx:
            record_edit.RecordAddCommand().execute(
                params,
                folder='Duplicate Folder',
                title='Ambiguous Folder POC',
                record_type='login',
                fields=[],
                force=True,
            )

        self.assertIn('ambiguous', ctx.exception.message.casefold())
        self.assertNotIn('cannot be found', ctx.exception.message.casefold())
        mock_add.assert_not_called()

    def _run_add(self, params, **kwargs):
        """Run record-add with the API mocked; return the TypedRecord that would be saved."""
        cmd = record_edit.RecordAddCommand()
        captured = {}
        with mock.patch('keepercommander.api.sync_down'), \
                mock.patch('keepercommander.record_management.add_record_to_folder') as ar:
            def artf(p, r, f):
                captured['record'] = r
                r.record_uid = utils.generate_uid()
            ar.side_effect = artf
            cmd.execute(params, **kwargs)
        return captured.get('record')

    # RT schema with a label-less field (synthesized fallback) and one with a real definition label.
    _RT_SCHEMA = [
        {"$ref": "login"},                                  # no label in RT definition
        {"$ref": "password"},                               # no label in RT definition
        {"$ref": "script", "label": "rotationScripts"},     # real RT-definition label
    ]

    def test_format_add_result(self):
        record_uid = 'riK9X5/XcxGPWRYM2Be1Ow=='
        share_url = 'https://keepersecurity.com/vault/share#abc123'

        self.assertEqual(
            record_edit.RecordAddCommand._format_add_result(record_uid),
            record_uid,
        )
        self.assertEqual(
            record_edit.RecordAddCommand._format_add_result(record_uid, share_url),
            f'{record_uid}\n{share_url}',
        )
        parsed = json.loads(record_edit.RecordAddCommand._format_add_result(record_uid, share_url, 'json'))
        self.assertEqual(parsed['record_uid'], record_uid)
        self.assertEqual(parsed['share_url'], share_url)
        parsed = json.loads(record_edit.RecordAddCommand._format_add_result(record_uid, None, 'json'))
        self.assertEqual(parsed, {'record_uid': record_uid})

    def test_add_command_self_destruct_output(self):
        params = get_synced_params()
        cmd = record_edit.RecordAddCommand()
        record_uid = utils.generate_uid()
        share_url = 'https://keepersecurity.com/vault/share#abc123'

        with mock.patch('keepercommander.api.sync_down'), \
                mock.patch('keepercommander.record_management.add_record_to_folder') as ar, \
                mock.patch('keepercommander.api.communicate_rest'), \
                mock.patch('keepercommander.commands.record_edit.urlunparse', return_value=share_url):
            def artf(p, r, f):
                r.record_uid = record_uid
            ar.side_effect = artf

            text_result = cmd.execute(
                params, force=True, title='Test', record_type='login',
                self_destruct='2mi', fields=['login=u', 'password=p'],
            )
            self.assertEqual(text_result, f'{record_uid}\n{share_url}')

            json_result = json.loads(cmd.execute(
                params, force=True, title='Test', record_type='login',
                self_destruct='2mi', fields=['login=u', 'password=p'], format='json',
            ))
            self.assertEqual(json_result['record_uid'], record_uid)
            self.assertEqual(json_result['share_url'], share_url)

    def test_add_command_labels_default_is_legacy(self):
        # No --labels (and explicit --labels=on): fields with no label in the RT definition fall
        # back to the field type as the label; real definition labels are kept.
        params = get_synced_params()
        for labels in (None, 'on'):
            kwargs = dict(force=True, title='L', record_type='login',
                          fields=['login=user@company.com', 'password=secret'])
            if labels is not None:
                kwargs['labels'] = labels
            with mock.patch.object(record_edit.RecordAddCommand, 'get_record_type_fields',
                                   return_value=list(self._RT_SCHEMA)):
                record = self._run_add(params, **kwargs)
            self.assertIsInstance(record, vault.TypedRecord)
            self.assertEqual(record.get_typed_field('login').label, 'login')            # synthesized
            self.assertEqual(record.get_typed_field('password').label, 'password')      # synthesized
            self.assertEqual(record.get_typed_field('script').label, 'rotationScripts')  # real, kept
            data = vault_extensions.extract_typed_record_data(record)
            login_data = next(x for x in data['fields'] if x['type'] == 'login')
            self.assertEqual(login_data.get('label'), 'login')

    def test_add_command_labels_off_matches_vault(self):
        # --labels=off: omit the synthesized type-name labels (login, password) but KEEP real
        # RT-definition labels (script->rotationScripts), matching the Vault UI; an explicitly
        # provided cmdline label is always preserved.
        params = get_synced_params()
        with mock.patch.object(record_edit.RecordAddCommand, 'get_record_type_fields',
                               return_value=list(self._RT_SCHEMA)):
            record = self._run_add(params, force=True, title='L', record_type='login', labels='off',
                                   fields=['login=user@company.com', 'text.MyLabel=val'])
        self.assertIsInstance(record, vault.TypedRecord)
        self.assertFalse(record.get_typed_field('login').label)                        # synthesized -> dropped
        self.assertFalse(record.get_typed_field('password').label)                     # synthesized -> dropped
        self.assertEqual(record.get_typed_field('script').label, 'rotationScripts')    # real -> kept
        self.assertEqual(record.get_typed_field('text', 'MyLabel').label, 'MyLabel')   # explicit -> kept

        data = vault_extensions.extract_typed_record_data(record)
        login_d = next(x for x in data['fields'] if x['type'] == 'login')
        script_d = next(x for x in data['fields'] if x['type'] == 'script')
        self.assertNotIn('label', login_d)                          # synthesized label omitted
        self.assertEqual(script_d.get('label'), 'rotationScripts')  # real label serialized
        custom_d = next(x for x in data['custom'] if x.get('label') == 'MyLabel')
        self.assertEqual(custom_d['label'], 'MyLabel')

    def test_extract_typed_field_omits_empty_label(self):
        # Serializer omits the label key when falsy; keeps it when present.
        self.assertNotIn('label', vault_extensions.extract_typed_field(
            vault.TypedField.new_field('login', 'admin', '')))
        self.assertNotIn('label', vault_extensions.extract_typed_field(
            vault.TypedField.new_field('login', 'admin', None)))
        kept = vault_extensions.extract_typed_field(vault.TypedField.new_field('text', 'v', 'MyLabel'))
        self.assertEqual(kept.get('label'), 'MyLabel')

    def test_remove_command_from_root(self):
        params = get_synced_params()
        cmd = record.RecordRemoveCommand()

        record_uid = next(iter(params.subfolder_record_cache['']))
        rec = api.get_record(params, record_uid)

        def pre_delete_command(rq):
            self.assertEqual(rq['command'], 'pre_delete')
            return {
                'pre_delete_response': {
                    'would_delete': {
                        'deletion_summary': ['delete all']
                    },

                    'pre_delete_token': 'token'
                }
            }

        with mock.patch('keepercommander.commands.base.user_choice') as choice_mock:
            choice_mock.return_value = KeyboardInterrupt()
            KeeperApiHelper.communicate_expect([pre_delete_command, 'delete'])
            cmd.execute(params, force=True, records=[rec.record_uid])
            self.assertTrue(KeeperApiHelper.is_expect_empty())

            KeeperApiHelper.communicate_expect([pre_delete_command, 'delete'])
            cmd.execute(params, force=True, record=rec.title)
            self.assertTrue(KeeperApiHelper.is_expect_empty())

            with mock.patch('builtins.print'):
                choice_mock.return_value = 'y'
                KeeperApiHelper.communicate_expect([pre_delete_command, 'delete'])
                cmd.execute(params, records=[rec.record_uid])
                self.assertTrue(KeeperApiHelper.is_expect_empty())

                KeeperApiHelper.communicate_expect([pre_delete_command, 'delete'])
                cmd.execute(params, records=[rec.title])
                self.assertTrue(KeeperApiHelper.is_expect_empty())

                choice_mock.return_value = 'n'
                KeeperApiHelper.communicate_expect([pre_delete_command])
                cmd.execute(params, records=[rec.record_uid])
                self.assertTrue(KeeperApiHelper.is_expect_empty())

                KeeperApiHelper.communicate_expect([pre_delete_command])
                cmd.execute(params, records=[rec.title])
                self.assertTrue(KeeperApiHelper.is_expect_empty())

    def test_search_command(self):
        params = get_synced_params()
        cmd = record.SearchCommand()

        with mock.patch('builtins.print'):
            cmd.execute(params, pattern='.*')
            cmd.execute(params, pattern='Non-existing-name')

    def test_record_list_command(self):
        params = get_synced_params()
        cmd = record.RecordListCommand()

        with mock.patch('builtins.print') as mock_print:
            cmd.execute(params, pattern='record')
            mock_print.assert_called()

            mock_print.reset_mock()
            cmd.execute(params, pattern='INVALID')
            mock_print.assert_not_called()

    def test_shared_list_command(self):
        params = get_synced_params()
        cmd = record.RecordListSfCommand()

        with mock.patch('builtins.print') as mock_print:
            cmd.execute(params, pattern='folder')
            mock_print.assert_called()

            mock_print.reset_mock()
            cmd.execute(params, pattern='INVALID')
            mock_print.assert_not_called()

    def test_shared_list_filters_by_roe_eligible(self):
        params = get_synced_params()
        cmd = record.RecordListSfCommand()

        with mock.patch('builtins.print') as mock_print:
            cmd.execute(params, roe_eligible=True)
            mock_print.assert_not_called()

        with mock.patch(
                'keepercommander.vault_extensions.shared_folder_has_pam_user_with_rotation',
                return_value=True):
            with mock.patch('builtins.print') as mock_print:
                cmd.execute(params, roe_eligible=True)
                mock_print.assert_called()

    def test_shared_list_nsf_only_when_roe_eligible(self):
        params = get_synced_params()
        params.nested_share_folders = {'nsf_uid_1': {'name': 'Test NSF Folder'}}
        params.shared_folder_cache = {}  # Clear classic folders to isolate NSF
        cmd = record.RecordListSfCommand()

        # Without roe_eligible, NSF should not be included
        with mock.patch('keepercommander.commands.base.dump_report_data') as dump:
            cmd.execute(params, roe_eligible=False)
        self.assertEqual(dump.call_count, 0, "NSF should not be searched when roe_eligible=False (no results)")

        # With roe_eligible, NSF should be included if it has PAM rotation
        with mock.patch('keepercommander.commands.base.dump_report_data') as dump:
            with mock.patch(
                    'keepercommander.vault_extensions.nested_share_folder_has_pam_user_with_rotation',
                    return_value=True):
                cmd.execute(params, roe_eligible=True)
        rows = dump.call_args[0][0]
        self.assertEqual(len(rows), 1, "NSF should be included when roe_eligible=True and has PAM rotation")
        self.assertEqual(rows[0][2], 'Nested', "NSF rows should have folder_type='Nested'")

    def test_shared_list_folder_type_column(self):
        params = get_synced_params()
        cmd = record.RecordListSfCommand()

        with mock.patch(
                'keepercommander.vault_extensions.shared_folder_has_pam_user_with_rotation',
                return_value=True):
            with mock.patch('keepercommander.commands.base.dump_report_data') as dump:
                cmd.execute(params, roe_eligible=True, format='json')
        headers = dump.call_args[0][1]
        self.assertIn('folder_type', headers, "JSON output should include folder_type column")

    def test_team_list_command(self):
        params = get_synced_params()
        cmd = record.RecordListTeamCommand()

        TestRecord.expected_commands.extend(['get_share_objects'])
        with mock.patch('builtins.print'):
            cmd.execute(params)
        self.assertTrue(len(TestRecord.expected_commands) == 0)

    def test_get_record_uid(self):
        params = get_synced_params()
        cmd = record.RecordGetUidCommand()

        record_uid = next(iter(params.subfolder_record_cache['']))
        with mock.patch('builtins.print'), mock.patch('keepercommander.api.get_record_shares'):
            cmd.execute(params, uid=record_uid)
            cmd.execute(params, format='json', uid=record_uid)

    def test_get_typed_record_json_includes_attachment_names_and_uids(self):
        params = get_synced_params()
        record_uid = utils.generate_uid()
        file_uid = utils.generate_uid()
        record_key = utils.generate_aes_key()
        file_key = utils.generate_aes_key()
        parent_data = {
            'record_uid': record_uid,
            'version': 3,
            'revision': 11,
            'record_key_unencrypted': record_key,
            'data_unencrypted': json.dumps({
                'title': 'Record with attachment',
                'type': 'login',
                'fields': [{'type': 'fileRef', 'value': [file_uid]}],
            }).encode('utf-8'),
        }
        file_data = {
            'record_uid': file_uid,
            'version': 4,
            'record_key_unencrypted': file_key,
            'data_unencrypted': json.dumps({
                'title': 'image (20).png',
                'name': 'image (20).png',
                'size': 1234,
                'type': 'image/png',
            }).encode('utf-8'),
        }
        params.record_cache[record_uid] = parent_data
        params.record_cache[file_uid] = file_data
        captured = []

        with mock.patch('builtins.print', side_effect=captured.append), \
                mock.patch('keepercommander.api.get_record_shares'), \
                mock.patch('keepercommander.api.get_share_admins_for_record', return_value=[]):
            record.RecordGetUidCommand().execute(
                params, uid=record_uid, format='json')

        payload = json.loads(captured[-1])
        self.assertEqual(
            next(x for x in payload['fields'] if x['type'] == 'fileRef')['value'],
            [file_uid])
        self.assertEqual(payload['attachments'], [{
            'uid': file_uid,
            'name': 'image (20).png',
        }])

        captured.clear()
        with mock.patch('builtins.print', side_effect=captured.append), \
                mock.patch('keepercommander.api.get_record_shares'), \
                mock.patch('keepercommander.api.get_share_admins_for_record', return_value=[]):
            record.RecordGetUidCommand().execute(params, uid=record_uid)
        self.assertIn('image (20).png', '\n'.join(str(line) for line in captured))
        self.assertIn(file_uid, '\n'.join(str(line) for line in captured))

    def test_record_list_command_with_fields(self):
        params = get_synced_params()
        cmd = record.RecordListCommand()

        with mock.patch('builtins.print') as mock_print:
            cmd.execute(params, field=['title'], pattern='Record 3')
            printed_args = mock_print.call_args[0][0] if mock_print.call_args else ''
            self.assertIn('Record 3', printed_args)

        with mock.patch('builtins.print') as mock_print:
            cmd.execute(params, field=['title'], pattern='NonExistentRecordName')
            mock_print.assert_not_called()

    def test_get_shared_folder_uid(self):
        params = get_synced_params()
        cmd = record.RecordGetUidCommand()

        shared_folder_uid = next(iter(params.shared_folder_cache))
        with mock.patch('builtins.print'):
            cmd.execute(params, uid=shared_folder_uid)
            cmd.execute(params, format='json', uid=shared_folder_uid)

    def test_get_shared_folder_json_includes_owner_flag(self):
        params = get_synced_params()
        cmd = record.RecordGetUidCommand()
        shared_folder_uid = next(iter(params.shared_folder_cache))
        cached_sf = params.shared_folder_cache[shared_folder_uid]
        owner_account_uid = cached_sf['owner_account_uid']

        captured = []
        with mock.patch('builtins.print', side_effect=captured.append), \
                mock.patch('keepercommander.api.get_share_admins_for_shared_folder', return_value=[]):
            cmd.execute(params, format='json', uid=shared_folder_uid)

        payload = json.loads(captured[-1])
        self.assertEqual(payload['type'], 'classic_folder')
        self.assertIn('users', payload)
        self.assertTrue(payload['users'])
        owners = [u for u in payload['users'] if u.get('owner')]
        self.assertEqual(len(owners), 1)
        self.assertEqual(owners[0]['user_id'], owner_account_uid)
        self.assertTrue(all('owner' in u for u in payload['users']))

    def test_get_user_folder_json_consistent_by_name_and_uid(self):
        """get --format json returns the same folder payload by name or UID."""
        params = get_synced_params()
        cmd = record.RecordGetUidCommand()
        user_folder = next(
            x for x in params.folder_cache.values()
            if x.type == 'user_folder')
        captured = []
        with mock.patch('builtins.print', side_effect=captured.append):
            cmd.execute(params, uid=user_folder.uid, format='json')
            by_uid = json.loads(captured[-1])
            cmd.execute(params, uid=user_folder.name, format='json')
            by_name = json.loads(captured[-1])
        self.assertEqual(by_name, by_uid)
        self.assertEqual(by_uid['type'], 'classic_folder')
        self.assertIn('path', by_uid)
        self.assertIn('parent_uid', by_uid)
        self.assertIn('folder', by_uid)
        self.assertIn('records', by_uid)

    def test_get_resolves_classic_folder_and_record_paths(self):
        """get accepts classic folder and record paths."""
        params = get_synced_params()
        cmd = record.RecordGetUidCommand()
        parent = next(
            x for x in params.folder_cache.values()
            if x.type == subfolder.BaseFolderNode.UserFolderType)

        child = subfolder.UserFolderNode()
        child.uid = 'classic-child-folder'
        child.parent_uid = parent.uid
        child.name = 'Nested'
        parent.subfolders.append(child.uid)
        params.folder_cache[child.uid] = child
        params.subfolder_record_cache[child.uid] = set()
        child_path = record.get_folder_path(params, child.uid)

        captured = []
        with mock.patch('builtins.print', side_effect=captured.append):
            cmd.execute(params, uid=child_path, format='json')
        folder_payload = json.loads(captured[-1])
        self.assertEqual(folder_payload['folder_uid'], child.uid)
        self.assertEqual(folder_payload['path'], child_path)

        record_uid = next(
            uid for uid in params.subfolder_record_cache['']
            if isinstance(vault.KeeperRecord.load(params, uid), vault.TypedRecord))
        rec = vault.KeeperRecord.load(params, record_uid)
        params.subfolder_record_cache[child.uid].add(record_uid)
        with mock.patch('keepercommander.api.get_record', return_value=rec), \
                mock.patch('keepercommander.api.get_record_shares'), \
                mock.patch('keepercommander.api.get_share_admins_for_record', return_value=[]), \
                mock.patch('builtins.print', side_effect=captured.append):
            cmd.execute(params, uid=child_path + '/' + rec.title, format='json')
        record_payload = json.loads(captured[-1])
        self.assertEqual(record_payload['record_uid'], record_uid)

    def test_get_rejects_ambiguous_classic_folder_path(self):
        params = get_synced_params()
        cmd = record.RecordGetUidCommand()
        parent = next(
            x for x in params.folder_cache.values()
            if x.type == subfolder.BaseFolderNode.UserFolderType)

        for uid in ('classic-child-a', 'classic-child-b'):
            child = subfolder.UserFolderNode()
            child.uid = uid
            child.parent_uid = parent.uid
            child.name = 'Nested'
            parent.subfolders.append(uid)
            params.folder_cache[uid] = child
            params.subfolder_record_cache[uid] = set()

        parent_path = record.get_folder_path(params, parent.uid)
        with self.assertRaises(CommandError) as context:
            cmd._resolve_path_target(params, parent_path + '/Nested')
        self.assertIn(f'Cannot resolve "{parent_path}/Nested" by name',
                      context.exception.message)

    def test_get_team_uid(self):
        params = get_synced_params()
        cmd = record.RecordGetUidCommand()

        team_uid = next(iter(params.team_cache))
        with mock.patch('builtins.print'):
            cmd.execute(params, uid=team_uid)
            cmd.execute(params, format='json', uid=team_uid)

    def test_get_invalid_uid(self):
        params = get_synced_params()
        cmd = record.RecordGetUidCommand()

        with self.assertRaises(CommandError):
            cmd.execute(params, uid='invalid')

    def test_get_rejects_shell_metacharacters_in_lookup_token(self):
        params = get_synced_params()
        cmd = record.RecordGetUidCommand()

        with self.assertRaises(CommandError) as context:
            cmd.execute(params, uid='x;cd $HOME && id > pwned_keeper_rce.txt;#"unclosed')
        self.assertIn('forbidden characters', context.exception.message)

    def test_append_notes_command(self):
        params = get_synced_params()
        cmd = record_edit.RecordAppendNotesCommand()

        # Fixture mixes legacy (Record 1) and typed login (Record 2) in root; append-notes
        # uses RecordUpdateCommand, which rejects legacy PasswordRecord.
        record_uid = None
        for uid in params.subfolder_record_cache['']:
            rec = vault.KeeperRecord.load(params, uid)
            if isinstance(rec, vault.TypedRecord):
                record_uid = uid
                break
        self.assertIsNotNone(record_uid)
        with mock.patch('keepercommander.record_management.update_record'):
            cmd.execute(params, notes='notes', record=record_uid)

            with mock.patch('builtins.input', return_value='data'):
                cmd.execute(params, record=record_uid)

        with self.assertRaises(CommandError):
            cmd.execute(params, notes='notes', record='invalid')

    def test_download_attachment_command(self):
        params = get_synced_params()
        cmd = record_edit.RecordDownloadAttachmentCommand()

        records = [x for x in params.record_cache.values() if 'extra_unencrypted' in x and len(x['extra_unencrypted']) > 10]
        rec = records[0]
        record_uid = rec['record_uid']
        extra = json.loads(rec['extra_unencrypted'].decode('utf-8'))
        attachments = {}  # type: dict[any, tuple[attachment.AttachmentDownloadRequest, bytes]]
        for file in extra['files']:
            atta_id = file['id']   # type: str
            key = utils.base64_url_decode(file['key'])
            body_encoded = crypto.encrypt_aes_v1(os.urandom(file['size']), key)
            rq = attachment.AttachmentDownloadRequest()
            rq.title = 'Title'
            rq.url = f'https://keepersecurity.com/files/{atta_id}'
            rq.is_gcm_encrypted = False
            rq.encryption_key = key

            attachments[atta_id] = (rq, body_encoded)

        def prepare_download(params, record_uid):
            return (x[0] for x in attachments.values())

        def requests_get(url, **kwargs):
            body = next((x[1] for x in attachments.values() if x[0].url == url), None)
            if not body:
                raise Exception(f'URL \"{url}\" not found.')
            rs = mock.Mock()
            rs.status_code = 200
            stream = io.BytesIO(body)
            rs.raw = stream
            rs.__enter__ = mock.Mock(return_value=rs)
            rs.__exit__ = mock.Mock(return_value=None)
            return rs

        with mock.patch('keepercommander.attachment.prepare_attachment_download', side_effect=prepare_download), \
                mock.patch('requests.get', side_effect=requests_get), \
                mock.patch('builtins.open', mock.mock_open()), \
                mock.patch('os.path.abspath', return_value='/file_name'):
            cmd.execute(params, record=record_uid)

    def test_download_nsf_attachment_uses_record_link_key(self):
        params = get_synced_params()
        record_uid = utils.generate_uid()
        file_uid = utils.generate_uid()
        record_key = utils.generate_aes_key()
        file_key = utils.generate_aes_key()
        params.nested_share_records[record_uid] = {
            'record_uid': record_uid,
            'version': 3,
            'record_key_unencrypted': record_key,
        }
        params.nested_share_record_data[record_uid] = {
            'data_json': {
                'title': 'Shared record',
                'type': 'login',
                'fields': [{'type': 'fileRef', 'value': [file_uid]}],
            },
        }
        # The file record metadata is available in NSF sync, but its key is
        # supplied by the encrypted record link from the parent record.
        params.nested_share_records[file_uid] = {
            'record_uid': file_uid,
            'version': 4,
        }
        params.nested_share_record_data[file_uid] = {
            'data_json': {
                'title': 'Attachment',
                'name': 'attachment.txt',
                'type': 'text/plain',
                'size': 7,
            },
        }
        params.nested_share_record_links[file_uid] = [{
            'parent_uid': record_uid,
            'record_key': crypto.encrypt_aes_v2(file_key, record_key),
        }]

        response = record_pb2.FilesGetResponse()
        file_status = response.files.add()
        file_status.record_uid = utils.base64_url_decode(file_uid)
        file_status.status = record_pb2.FG_SUCCESS
        file_status.url = 'https://keepersecurity.com/files/attachment'
        file_status.success_status_code = 200
        file_status.fileKeyType = record_pb2.ENCRYPTED_BY_DATA_KEY_GCM

        with mock.patch('keepercommander.api.communicate_rest', return_value=response) as communicate:
            downloads = list(attachment.prepare_attachment_download(params, record_uid))

        self.assertEqual(len(downloads), 1)
        self.assertEqual(downloads[0].file_id, file_uid)
        self.assertEqual(downloads[0].title, 'attachment.txt')
        self.assertEqual(downloads[0].encryption_key, file_key)
        self.assertTrue(downloads[0].is_gcm_encrypted)
        request = communicate.call_args.args[1]
        self.assertEqual(request.record_uids, [utils.base64_url_decode(file_uid)])

    def test_download_nsf_attachment_loads_uncached_linked_file(self):
        from keepercommander.proto import record_details_pb2

        params = get_synced_params()
        record_uid = utils.generate_uid()
        file_uid = utils.generate_uid()
        record_key = utils.generate_aes_key()
        file_key = utils.generate_aes_key()
        params.nested_share_records[record_uid] = {
            'record_uid': record_uid,
            'version': 3,
            'record_key_unencrypted': record_key,
        }
        params.nested_share_record_data[record_uid] = {
            'data_json': {
                'title': 'Shared record',
                'type': 'login',
                'fields': [{'type': 'fileRef', 'value': [file_uid]}],
            },
        }
        params.nested_share_record_links[file_uid] = [{
            'parent_uid': record_uid,
            'record_key': crypto.encrypt_aes_v2(file_key, record_key),
        }]

        linked_data = record_details_pb2.RecordDataResponse()
        parent_status = linked_data.data.add()
        parent_status.recordUid = utils.base64_url_decode(record_uid)
        parent_status.version = 3
        file_status_data = parent_status.linkedRecordData.add()
        file_status_data.recordUid = utils.base64_url_decode(file_uid)
        file_status_data.version = 4
        file_data = {'title': 'Attachment', 'name': 'attachment.txt', 'size': 7}
        encrypted_file_data = crypto.encrypt_aes_v2(
            json.dumps(file_data).encode('utf-8'), file_key)
        file_status_data.encryptedRecordData = utils.base64_url_encode(encrypted_file_data)

        file_response = record_pb2.FilesGetResponse()
        status = file_response.files.add()
        status.record_uid = utils.base64_url_decode(file_uid)
        status.status = record_pb2.FG_SUCCESS
        status.url = 'https://keepersecurity.com/files/attachment'
        status.success_status_code = 200
        status.fileKeyType = record_pb2.ENCRYPTED_BY_DATA_KEY_GCM

        def communicate_rest(_params, request, endpoint, **_kwargs):
            if endpoint == 'vault/records/v3/details/data':
                return linked_data
            if endpoint == 'vault/files_download':
                return file_response
            raise AssertionError(f'Unexpected endpoint: {endpoint}')

        with mock.patch('keepercommander.api.communicate_rest', side_effect=communicate_rest):
            downloads = list(attachment.prepare_attachment_download(params, record_uid))

        self.assertEqual(len(downloads), 1)
        self.assertEqual(downloads[0].file_id, file_uid)
        self.assertEqual(downloads[0].title, 'attachment.txt')
        self.assertEqual(downloads[0].encryption_key, file_key)

    def test_linked_attachment_metadata_is_fetched_in_one_batch(self):
        from keepercommander.proto import record_details_pb2

        params = get_synced_params()
        record_uid = utils.generate_uid()
        record_key = utils.generate_aes_key()
        file_uids = [utils.generate_uid(), utils.generate_uid()]
        file_keys = {uid: utils.generate_aes_key() for uid in file_uids}
        params.nested_share_records[record_uid] = {
            'record_uid': record_uid,
            'version': 3,
            'record_key_unencrypted': record_key,
        }
        params.nested_share_record_data[record_uid] = {
            'data_json': {
                'title': 'Shared record',
                'type': 'login',
                'fields': [{'type': 'fileRef', 'value': file_uids}],
            },
        }
        params.nested_share_record_links.update({
            file_uid: [{
                'parent_uid': record_uid,
                'record_key': crypto.encrypt_aes_v2(file_keys[file_uid], record_key),
            }]
            for file_uid in file_uids
        })

        linked_data = record_details_pb2.RecordDataResponse()
        parent_status = linked_data.data.add()
        parent_status.recordUid = utils.base64_url_decode(record_uid)
        parent_status.version = 3
        for index, file_uid in enumerate(file_uids):
            file_status = parent_status.linkedRecordData.add()
            file_status.recordUid = utils.base64_url_decode(file_uid)
            file_status.version = 4
            encrypted_data = crypto.encrypt_aes_v2(
                json.dumps({
                    'title': f'Attachment {index}',
                    'name': f'attachment-{index}.txt',
                    'size': 7,
                }).encode('utf-8'),
                file_keys[file_uid])
            file_status.encryptedRecordData = utils.base64_url_encode(encrypted_data)

        with mock.patch('keepercommander.api.communicate_rest', return_value=linked_data) as communicate:
            records = attachment.load_linked_attachment_records(
                params, record_uid, file_uids)

        self.assertEqual(set(records), set(file_uids))
        self.assertEqual(
            [records[uid].name for uid in file_uids],
            ['attachment-0.txt', 'attachment-1.txt'])
        communicate.assert_called_once()
        request = communicate.call_args.args[1]
        self.assertEqual(
            request.recordUids,
            [utils.base64_url_decode(record_uid)] +
            [utils.base64_url_decode(uid) for uid in file_uids])

    def test_classic_get_attachment_metadata_does_not_fetch_linked_records(self):
        params = get_synced_params()
        params.nested_share_records = {}
        parent_uid = utils.generate_uid()
        file_uid = utils.generate_uid()

        with mock.patch(
                'keepercommander.attachment._load_attachment_record',
                return_value=None), \
                mock.patch(
                    'keepercommander.attachment.load_linked_attachment_records') as linked_records, \
                mock.patch('keepercommander.api.communicate_rest') as communicate:
            attachments = record.RecordGetUidCommand._attachment_details(
                params, parent_uid, [file_uid])

        self.assertEqual(attachments, [{'uid': file_uid}])
        linked_records.assert_not_called()
        communicate.assert_not_called()

    def test_download_attachment_command_accepts_nsf_record_uid(self):
        params = get_synced_params()
        record_uid = utils.generate_uid()
        params.nested_share_records[record_uid] = {
            'record_uid': record_uid,
            'version': 3,
        }
        params.nested_share_record_data[record_uid] = {
            'data_json': {'title': 'Shared record', 'type': 'login', 'fields': []},
        }
        cmd = record_edit.RecordDownloadAttachmentCommand()

        with mock.patch('keepercommander.attachment.prepare_attachment_download', return_value=[]) as prepare:
            cmd.execute(params, records=[record_uid])

        prepare.assert_called_once_with(params, record_uid)

    def test_download_attachment_command_accepts_nsf_attachment_uid(self):
        params = get_synced_params()
        record_uid = utils.generate_uid()
        file_uid = utils.generate_uid()
        params.nested_share_records[record_uid] = {
            'record_uid': record_uid,
            'version': 3,
        }
        params.nested_share_record_data[record_uid] = {
            'data_json': {
                'title': 'Shared record',
                'type': 'login',
                'fields': [{'type': 'fileRef', 'value': [file_uid]}],
            },
        }
        cmd = record_edit.RecordDownloadAttachmentCommand()

        with mock.patch(
                'keepercommander.attachment.prepare_attachment_download',
                return_value=[]) as prepare:
            cmd.execute(params, records=[file_uid])

        prepare.assert_called_once_with(
            params, record_uid, attachment_name=file_uid)

    def test_download_attachment_command_accepts_classic_attachment_uid(self):
        params = get_synced_params()
        record_uid = utils.generate_uid()
        file_uid = utils.generate_uid()
        params.record_cache[record_uid] = {
            'record_uid': record_uid,
            'version': 2,
            'extra_unencrypted': json.dumps({
                'files': [{'id': file_uid}],
            }).encode('utf-8'),
        }
        cmd = record_edit.RecordDownloadAttachmentCommand()

        with mock.patch(
                'keepercommander.attachment.prepare_attachment_download',
                return_value=[]) as prepare:
            cmd.execute(params, records=[file_uid])

        prepare.assert_called_once_with(
            params, record_uid, attachment_name=file_uid)

    def test_delete_attachment_command(self):
        params = get_synced_params()
        record_uid = next((x['record_uid'] for x in params.record_cache.values()
                           if 'extra_unencrypted' in x and len(x['extra_unencrypted']) > 10), None)

        rec = vault.KeeperRecord.load(params, record_uid)
        self.assertIsNotNone(rec)
        self.assertIsInstance(rec, vault.PasswordRecord)
        self.assertGreater(len(rec.attachments), 0)

        KeeperApiHelper.communicate_expect(['record_update'])
        cmd = record_edit.RecordDeleteAttachmentCommand()
        cmd.execute(params, name=[rec.attachments[0].id], record=rec.title)
        self.assertTrue(KeeperApiHelper.is_expect_empty())

    def test_record_update_removes_first_typed_attachment_by_uid(self):
        params = get_synced_params()
        first_uid = utils.generate_uid()
        second_uid = utils.generate_uid()
        rec = vault.TypedRecord()
        rec.fields.append(vault.TypedField.new_field('fileRef', [first_uid, second_uid]))

        cmd = record_edit.RecordUpdateCommand()
        cmd.delete_attachments(params, rec, [first_uid])

        self.assertEqual(rec.get_typed_field('fileRef').value, [second_uid])
        self.assertEqual(cmd.warnings, [])

    def test_record_update_removes_typed_attachment_by_name(self):
        params = get_synced_params()
        file_uid = utils.generate_uid()
        file_record_data = {
            'record_uid': file_uid,
            'version': 4,
            'record_key_unencrypted': utils.generate_aes_key(),
            'data_unencrypted': json.dumps({
                'title': 'image (20).png',
                'name': 'image (20).png',
            }).encode('utf-8'),
        }
        params.record_cache[file_uid] = file_record_data
        rec = vault.TypedRecord()
        rec.fields.append(vault.TypedField.new_field('fileRef', [file_uid]))

        cmd = record_edit.RecordUpdateCommand()
        cmd.delete_attachments(params, rec, ['image (20).png'])

        self.assertEqual(rec.get_typed_field('fileRef').value, [])
        self.assertEqual(cmd.warnings, [])

    def test_record_update_routes_nsf_uid_to_nsf_update_path(self):
        params = get_synced_params()
        record_uid = utils.generate_uid()
        params.nested_share_records[record_uid] = {'record_uid': record_uid}
        fields = ['file.old-file-uid=', 'file=@/tmp/replacement.png']

        with mock.patch(
                'keepercommander.commands.nested_share_folder.record_commands.'
                'NestedShareRecordUpdateCommand.execute') as nsf_update:
            record_edit.RecordUpdateCommand().execute(
                params, record=record_uid, fields=fields, force=True)

        nsf_update.assert_called_once()
        self.assertEqual(nsf_update.call_args.args, (params,))
        self.assertEqual(nsf_update.call_args.kwargs['record_uids'], [record_uid])
        self.assertEqual(nsf_update.call_args.kwargs['fields'], fields)
        self.assertTrue(nsf_update.call_args.kwargs['force'])

    def test_record_update_resolves_nsf_title_and_preserves_extra_kwargs(self):
        params = get_synced_params()
        record_uid = utils.generate_uid()
        params.nested_share_records[record_uid] = {'record_uid': record_uid}
        params.nested_share_record_data[record_uid] = {
            'data_json': {'title': 'Shared NSF Record'},
        }

        with mock.patch(
                'keepercommander.commands.nested_share_folder.record_commands.'
                'NestedShareRecordUpdateCommand.execute') as nsf_update:
            record_edit.RecordUpdateCommand().execute(
                params, record='Shared NSF Record', fields=['login=alice'],
                custom_option='preserve-me')

        nsf_update.assert_called_once()
        self.assertEqual(nsf_update.call_args.kwargs['record_uids'], [record_uid])
        self.assertEqual(nsf_update.call_args.kwargs['custom_option'], 'preserve-me')

    def test_record_update_resolves_nsf_folder_path(self):
        from keepercommander.subfolder import BaseFolderNode

        params = get_synced_params()
        record_uid = utils.generate_uid()
        folder_uid = utils.generate_uid()
        params.nested_share_records[record_uid] = {'record_uid': record_uid}
        params.nested_share_record_data[record_uid] = {
            'data_json': {'title': 'Shared NSF Record'},
        }
        folder = mock.Mock()
        folder.uid = folder_uid
        folder.type = BaseFolderNode.NestedShareFolderType

        with mock.patch(
                'keepercommander.enforcement.MasterPasswordReentryEnforcer.check_and_enforce',
                return_value=True), \
                mock.patch(
                    'keepercommander.commands.nested_share_folder.helpers.resolve_record_uid',
                    return_value=None), \
                mock.patch(
                    'keepercommander.commands.record_edit.try_resolve_path',
                    return_value=([folder], 'Shared NSF Record')), \
                mock.patch(
                    'keepercommander.commands.nested_share_folder.helpers.'
                    'collect_records_in_folder',
                    return_value=[record_uid]), \
                mock.patch(
                    'keepercommander.commands.nested_share_folder.record_commands.'
                    'NestedShareRecordUpdateCommand.execute') as nsf_update:
            record_edit.RecordUpdateCommand().execute(
                params, record='Shared Folder/Shared NSF Record', fields=[])

        nsf_update.assert_called_once()
        self.assertEqual(nsf_update.call_args.kwargs['record_uids'], [record_uid])

    def test_attachment_parent_path_keeps_nsf_title_lookup_in_folder(self):
        from keepercommander.subfolder import BaseFolderNode

        params = get_synced_params()
        scoped_uid, unrelated_uid = utils.generate_uid(), utils.generate_uid()
        folder = mock.Mock()
        folder.uid = utils.generate_uid()
        folder.type = BaseFolderNode.NestedShareFolderType
        titles = {
            scoped_uid: mock.Mock(title='Shared record'),
            unrelated_uid: mock.Mock(title='Shared record'),
        }
        with mock.patch(
                'keepercommander.commands.record_edit.try_resolve_path',
                return_value=(folder, 'Shared record')), \
                mock.patch(
                    'keepercommander.commands.nested_share_folder.helpers.collect_records_in_folder',
                    return_value=[scoped_uid]), \
                mock.patch(
                    'keepercommander.attachment._load_attachment_record',
                    side_effect=lambda _params, uid: titles.get(uid)):
            result = record_edit._resolve_attachment_parent_uid(
                params, 'FolderA/Shared record')

        self.assertEqual(result, scoped_uid)

    def test_get_attachment_display_does_not_print_none_name(self):
        captured = []
        with mock.patch('builtins.print', side_effect=captured.append):
            record.RecordGetUidCommand._print_attachment_details([
                {'uid': 'file-without-name'},
                {'uid': 'file-with-name', 'name': 'image.png'},
            ])
        output = '\n'.join(str(line) for line in captured)
        self.assertIn('file-without-name', output)
        self.assertIn('image.png (file-with-name)', output)
        self.assertNotIn('None', output)

    def _add_nsf_typed_record(self, params, data=None):
        record_uid = utils.generate_uid()
        params.nested_share_records[record_uid] = {
            'record_uid': record_uid,
            'revision': 17,
            'version': 3,
            'record_key_unencrypted': utils.generate_aes_key(),
        }
        params.nested_share_record_data[record_uid] = {
            'data_json': data or {
                'type': 'login', 'title': 'NSF attachment test',
                'notes': '', 'fields': [],
            },
        }
        return record_uid

    def test_upload_attachment_to_nsf_record(self):
        params = get_synced_params()
        record_uid = self._add_nsf_typed_record(params)
        file_uid = utils.generate_uid()
        file_key = utils.generate_aes_key()

        def upload(_params, record, _tasks):
            field = record.get_typed_field('fileRef')
            if not field:
                field = vault.TypedField.new_field('fileRef', [])
                record.fields.append(field)
            field.value.append(file_uid)
            record.linked_keys = {file_uid: file_key}

        with tempfile.NamedTemporaryFile() as test_file, \
                mock.patch('keepercommander.attachment.upload_attachments',
                           side_effect=upload), \
                mock.patch('keepercommander.nested_share_folder.record_api.update_record_v3',
                           return_value={'success': True, 'status': 'RS_SUCCESS'}) as update, \
                mock.patch('keepercommander.record_management.update_record') as classic_update:
            record_edit.RecordUploadAttachmentCommand().execute(
                params, record=record_uid, file=[test_file.name])

        classic_update.assert_not_called()
        update.assert_called_once()
        self.assertEqual(update.call_args.kwargs['record_links_add'], {file_uid: file_key})
        data = update.call_args.kwargs['data']
        file_ref = next(x for x in data['fields'] if x['type'] == 'fileRef')
        self.assertEqual(file_ref['value'], [file_uid])
        self.assertTrue(params.sync_data)

    def test_upload_attachment_checks_nsf_edit_permission_before_upload(self):
        params = get_synced_params()
        record_uid = self._add_nsf_typed_record(params)
        with tempfile.NamedTemporaryFile() as test_file, \
                mock.patch(
                    'keepercommander.commands.nested_share_folder.helpers.'
                    'check_record_edit_permission',
                    side_effect=CommandError('upload-attachment', 'No edit permission')), \
                mock.patch('keepercommander.attachment.upload_attachments') as upload:
            with self.assertRaises(CommandError):
                record_edit.RecordUploadAttachmentCommand().execute(
                    params, record=record_uid, file=[test_file.name])

        upload.assert_not_called()

    def test_delete_attachment_from_nsf_record(self):
        params = get_synced_params()
        file_uid = utils.generate_uid()
        record_uid = self._add_nsf_typed_record(params, {
            'type': 'login', 'title': 'NSF attachment test',
            'notes': '',
            'fields': [{'type': 'fileRef', 'value': [file_uid]}],
        })

        with mock.patch('keepercommander.nested_share_folder.record_api.update_record_v3',
                        return_value={'success': True, 'status': 'RS_SUCCESS'}) as update, \
                mock.patch('keepercommander.record_management.update_record') as classic_update:
            record_edit.RecordDeleteAttachmentCommand().execute(
                params, record=record_uid, name=[file_uid])

        classic_update.assert_not_called()
        update.assert_called_once()
        self.assertEqual(update.call_args.kwargs['record_links_remove'], [file_uid])
        data = update.call_args.kwargs['data']
        file_ref = next(x for x in data['fields'] if x['type'] == 'fileRef')
        self.assertEqual(file_ref['value'], [])
        self.assertTrue(params.sync_data)


    @staticmethod
    def communicate_rest_success(params, request, endpoint, **kwargs):
        if 'rs_type' in kwargs:
            rs = kwargs['rs_type']()
        else:
            rs = None

        _, _, command = endpoint.rpartition('/')

        cmd = TestRecord.expected_commands.pop(0)
        if cmd == command:
            return rs

        raise Exception()


class TestGetCommandMasking(TestCase):
    """Sensitive fields are masked in detail/fields output; --unmask reveals them."""

    def setUp(self):
        mock.patch('keepercommander.api.communicate').start()
        mock.patch('keepercommander.api.communicate_rest').start()

    def tearDown(self):
        mock.patch.stopall()

    def _printed(self, mock_print):
        return ' '.join(str(a) for call in mock_print.call_args_list for a in call[0])

    # ── Record.display() (v2 / v3-via-Record.load) ─────────────────────────

    def _v2_record(self, custom_fields):
        from keepercommander.record import Record
        r = Record(utils.generate_uid())
        r.title = 'Test'
        r.custom_fields = list(custom_fields)
        return r

    def test_detail_masks_secret_type(self):
        r = self._v2_record([{'type': 'secret', 'name': 'Token', 'value': 'top-secret'}])
        with mock.patch('builtins.print') as p:
            r.display(unmask=False)
        out = self._printed(p)
        self.assertNotIn('top-secret', out)
        self.assertIn('********', out)

    def test_detail_unmask_reveals_secret(self):
        r = self._v2_record([{'type': 'secret', 'name': 'Token', 'value': 'top-secret'}])
        with mock.patch('builtins.print') as p:
            r.display(unmask=True)
        self.assertIn('top-secret', self._printed(p))

    def test_detail_masks_pincode_type(self):
        r = self._v2_record([{'type': 'pinCode', 'name': 'PIN', 'value': '1234'}])
        with mock.patch('builtins.print') as p:
            r.display(unmask=False)
        out = self._printed(p)
        self.assertNotIn('1234', out)
        self.assertIn('********', out)

    def test_detail_masks_v3_secret_prefix(self):
        # v3 with label: Record.load() encodes type in name as "secret:Label"
        r = self._v2_record([{'type': 'text', 'name': 'secret:Token', 'value': 'top-secret'}])
        with mock.patch('builtins.print') as p:
            r.display(unmask=False)
        out = self._printed(p)
        self.assertNotIn('top-secret', out)
        self.assertIn('********', out)

    def test_detail_masks_v3_secret_no_label(self):
        # v3 without label: Record.load() stores just the type as the name, no colon
        r = self._v2_record([{'type': 'text', 'name': 'secret', 'value': 'top-secret'}])
        with mock.patch('builtins.print') as p:
            r.display(unmask=False)
        out = self._printed(p)
        self.assertNotIn('top-secret', out)
        self.assertIn('********', out)

    def test_detail_masks_v3_pincode_no_label(self):
        r = self._v2_record([{'type': 'text', 'name': 'pinCode', 'value': '9999'}])
        with mock.patch('builtins.print') as p:
            r.display(unmask=False)
        out = self._printed(p)
        self.assertNotIn('9999', out)
        self.assertIn('********', out)

    def test_detail_does_not_mask_text_field(self):
        r = self._v2_record([{'type': 'text', 'name': 'Note', 'value': 'public info'}])
        with mock.patch('builtins.print') as p:
            r.display(unmask=False)
        self.assertIn('public info', self._printed(p))

    def test_detail_masks_security_question_answer_only(self):
        # v3 custom field: Record.load() stores type='text', name='securityQuestion', value=dict
        r = self._v2_record([{'type': 'text', 'name': 'securityQuestion',
                               'value': {'question': 'MyQuestion', 'answer': 'MyAnswer'}}])
        with mock.patch('builtins.print') as p:
            r.display(unmask=False)
        out = self._printed(p)
        self.assertNotIn('MyAnswer', out)
        self.assertIn('MyQuestion', out)
        self.assertIn('********', out)

    def test_detail_unmask_reveals_security_question_answer(self):
        r = self._v2_record([{'type': 'text', 'name': 'securityQuestion',
                               'value': {'question': 'MyQuestion', 'answer': 'MyAnswer'}}])
        with mock.patch('builtins.print') as p:
            r.display(unmask=True)
        out = self._printed(p)
        self.assertIn('MyQuestion', out)
        self.assertIn('MyAnswer', out)
        self.assertNotIn('********', out)

    # ── RecordV3.display() ──────────────────────────────────────────────────

    def _v3_cache_entry(self, fields=None, custom=None):
        data = json.dumps({
            'type': 'login', 'title': 'Test',
            'fields': fields or [],
            'custom': custom or [],
        }).encode()
        return {'record_uid': utils.generate_uid(), 'data_unencrypted': data}

    def test_v3_detail_masks_json_field(self):
        from keepercommander.recordv3 import RecordV3
        rec = self._v3_cache_entry(
            fields=[{'type': 'json', 'label': 'Config', 'value': ['{"k":"v"}']}])
        with mock.patch('builtins.print') as p:
            RecordV3.display(rec, unmask=False, params=None)
        out = self._printed(p)
        self.assertNotIn('"k"', out)
        self.assertIn('********', out)

    def test_v3_detail_masks_security_question_answer(self):
        from keepercommander.recordv3 import RecordV3
        rec = self._v3_cache_entry(fields=[{
            'type': 'securityQuestion', 'label': 'SQ',
            'value': [{'question': 'Mothers maiden name', 'answer': 'Smith'}],
        }])
        with mock.patch('builtins.print') as p:
            RecordV3.display(rec, unmask=False, params=None)
        out = self._printed(p)
        self.assertNotIn('Smith', out)
        self.assertIn('********', out)
        self.assertIn('Mothers maiden name', out)

    def test_v3_detail_unmask_reveals_security_answer(self):
        from keepercommander.recordv3 import RecordV3
        rec = self._v3_cache_entry(fields=[{
            'type': 'securityQuestion', 'label': 'SQ',
            'value': [{'question': 'Mothers maiden name', 'answer': 'Smith'}],
        }])
        with mock.patch('builtins.print') as p:
            RecordV3.display(rec, unmask=True, params=None)
        self.assertIn('Smith', self._printed(p))

    # ── fields format ──────────────────────────────────────────────────────

    def _run_fields(self, custom_fields, unmask=False):
        from keepercommander.record import Record as LegacyRecord
        params = get_synced_params()
        r = LegacyRecord(utils.generate_uid())
        r.title = 'Test'
        r.custom_fields = list(custom_fields)
        params.record_cache[r.record_uid] = {'version': 2, 'shared': False}
        captured = []
        cmd = record.RecordGetUidCommand()
        with mock.patch('builtins.print', side_effect=captured.append), \
             mock.patch('keepercommander.api.get_record', return_value=r), \
             mock.patch('keepercommander.api.get_record_shares'), \
             mock.patch('keepercommander.api.get_share_admins_for_record', return_value=[]):
            cmd.execute(params, uid=r.record_uid, format='fields', unmask=unmask)
        return json.loads(captured[-1])

    def test_fields_includes_secret_custom_field_masked(self):
        fields = self._run_fields([{'type': 'secret', 'name': 'Token', 'value': 'top-secret'}])
        f = next((x for x in fields if x['name'] == 'Token'), None)
        self.assertIsNotNone(f)
        self.assertEqual(f['value'], '********')

    def test_fields_masks_v3_secret_no_label(self):
        # v3 custom secret without label: type='text', name='secret'
        fields = self._run_fields([{'type': 'text', 'name': 'secret', 'value': 'top-secret'}])
        f = next((x for x in fields if x['name'] == 'secret'), None)
        self.assertIsNotNone(f)
        self.assertEqual(f['value'], '********')

    def test_fields_masks_v3_pincode_no_label(self):
        fields = self._run_fields([{'type': 'text', 'name': 'pinCode', 'value': '9999'}])
        f = next((x for x in fields if x['name'] == 'pinCode'), None)
        self.assertIsNotNone(f)
        self.assertEqual(f['value'], '********')

    def test_fields_unmask_reveals_secret(self):
        fields = self._run_fields(
            [{'type': 'secret', 'name': 'Token', 'value': 'top-secret'}], unmask=True)
        f = next((x for x in fields if x['name'] == 'Token'), None)
        self.assertIsNotNone(f)
        self.assertEqual(f['value'], 'top-secret')

    def test_fields_excludes_empty_custom_fields(self):
        fields = self._run_fields([
            {'type': 'text', 'name': 'Empty', 'value': ''},
            {'type': 'text', 'name': 'Present', 'value': 'hello'},
        ])
        names = [x['name'] for x in fields]
        self.assertNotIn('Empty', names)
        self.assertIn('Present', names)

    def test_fields_security_question_masks_answer_only(self):
        fields = self._run_fields([{
            'type': 'securityQuestion', 'name': 'securityQuestion',
            'value': [{'question': 'MyQuestion', 'answer': 'MyAnswer'}],
        }])
        f = next((x for x in fields if x['name'] == 'securityQuestion'), None)
        self.assertIsNotNone(f)
        self.assertIsInstance(f['value'], dict)
        self.assertEqual(f['value']['question'], 'MyQuestion')
        self.assertEqual(f['value']['answer'], '********')

    def test_fields_security_question_unmask_reveals_answer(self):
        fields = self._run_fields([{
            'type': 'securityQuestion', 'name': 'securityQuestion',
            'value': [{'question': 'MyQuestion', 'answer': 'MyAnswer'}],
        }], unmask=True)
        f = next((x for x in fields if x['name'] == 'securityQuestion'), None)
        self.assertIsNotNone(f)
        self.assertIsInstance(f['value'], dict)
        self.assertEqual(f['value']['question'], 'MyQuestion')
        self.assertEqual(f['value']['answer'], 'MyAnswer')

