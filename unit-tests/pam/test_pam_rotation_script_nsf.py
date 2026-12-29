"""
pam rotation script add / edit / delete / list on Nested Share Folder records.

Regression: on a pamUser in a Nested Share Folder, ``pam rotation script add`` returned without error and saved
nothing (``pam rotation script list`` -> ``[]``). The commands saved with the classic ``record_management.update_record``
(``vault/records_update``), which answers "success" for an NSF record and changes nothing. They now save through
``update_pam_record`` (``vault/records/v3/update``), which also links / unlinks the script file record.
"""

import contextlib
import copy
import os
import tempfile
import types
import unittest
from unittest import mock

from keepercommander import crypto, utils, vault
from keepercommander.proto import record_pb2

skip_tests = False
skip_reason = ''
try:
    from keepercommander.commands.discoveryrotation import (
        PAMScriptAddCommand, PAMScriptDeleteCommand, PAMScriptEditCommand, PAMScriptListCommand)
    from keepercommander.commands.pam.vault_target import update_pam_record
except ImportError as e:
    skip_tests = True
    skip_reason = f'Cannot import discoveryrotation: {e}'

RECORD_UID = utils.generate_uid()
FILE_UID = utils.generate_uid()
FILE_UID_2 = utils.generate_uid()
FILE_KEY = b'\x05' * 32

DR = 'keepercommander.commands.discoveryrotation.'
V3_UPDATE = 'keepercommander.nested_share_folder.record_api.update_record_v3'
CLASSIC_UPDATE = 'keepercommander.commands.pam.vault_target.record_management.update_record'
NSF_SYNC = 'keepercommander.commands.pam_import.nsf_helpers.sync_down_preserving_nsf_keys'
REFRESH_STALE = DR + 'refresh_stale_nsf_records'
LOAD_PAM_RECORD = 'keepercommander.commands.pam_import.record_loader.load_pam_record'
FETCH_FILES = DR + 'fetch_file_record_infos'
VT_LOAD_PAM_RECORD = 'keepercommander.commands.pam.vault_target.load_pam_record'


@contextlib.contextmanager
def _load_pam_record(**kwargs):
    with mock.patch(LOAD_PAM_RECORD, **kwargs), mock.patch(VT_LOAD_PAM_RECORD, **kwargs) as patched:
        yield patched


def _params(nsf):
    return types.SimpleNamespace(
        nested_share_records={RECORD_UID: {'revision': 7}} if nsf else {},
        nested_share_record_data={},
        nested_share_folders={},
        subfolder_record_cache={},
        subfolder_cache={},
        record_cache={},
        sync_data=False,
    )


def _pam_user(scripts=None):
    record = vault.TypedRecord(version=3)
    record.record_uid = RECORD_UID
    record.type_name = 'pamUser'
    record.title = 'probe-user'
    record.record_key = b'\x01' * 32
    record.fields.append(vault.TypedField.new_field('login', 'probe'))
    if scripts is not None:
        record.fields.append(vault.TypedField.new_field('script', scripts, 'rotationScripts'))
    return record


def _fake_upload(_params, record, _tasks):
    """attachment.upload_attachments: adds the file to the fileRef field and its key to linked_keys."""
    field = next((x for x in record.fields if x.type == 'fileRef'), None)
    if field is None:
        field = vault.TypedField.new_field('fileRef', [])
        record.fields.append(field)
    field.value.append(FILE_UID)
    record.linked_keys = {FILE_UID: FILE_KEY}


@unittest.skipIf(skip_tests, skip_reason)
class TestUpdateRecordV3Links(unittest.TestCase):
    def test_links_are_sent_encrypted_with_the_record_key(self):
        from keepercommander.nested_share_folder.record_api import update_record_v3
        rk = os.urandom(32)
        params = types.SimpleNamespace(
            nested_share_records={RECORD_UID: {'record_key_unencrypted': rk, 'revision': 3}},
            nested_share_record_data={}, record_cache={})
        ok = record_pb2.RecordsModifyResponse()
        status = ok.records.add()
        status.record_uid = utils.base64_url_decode(RECORD_UID)
        status.status = record_pb2.RS_SUCCESS
        with mock.patch('keepercommander.nested_share_folder.record_api.record_update_v3',
                        return_value=ok) as send:
            result = update_record_v3(params, RECORD_UID, data={'type': 'pamUser', 'fields': []},
                                      record_links_add={FILE_UID: FILE_KEY}, record_links_remove=[FILE_UID_2])
        self.assertTrue(result['success'])
        ru = send.call_args.args[1][0]
        self.assertEqual(len(ru.record_links_add), 1)
        self.assertEqual(utils.base64_url_encode(ru.record_links_add[0].record_uid), FILE_UID)
        self.assertEqual(crypto.decrypt_aes_v2(ru.record_links_add[0].record_key, rk), FILE_KEY)
        self.assertEqual([utils.base64_url_encode(x) for x in ru.record_links_remove], [FILE_UID_2])

    def test_no_links_by_default(self):
        from keepercommander.nested_share_folder.record_api import update_record_v3
        params = types.SimpleNamespace(
            nested_share_records={RECORD_UID: {'record_key_unencrypted': os.urandom(32), 'revision': 3}},
            nested_share_record_data={}, record_cache={})
        ok = record_pb2.RecordsModifyResponse()
        ok.records.add().status = record_pb2.RS_SUCCESS
        with mock.patch('keepercommander.nested_share_folder.record_api.record_update_v3',
                        return_value=ok) as send:
            update_record_v3(params, RECORD_UID, data={'fields': []})
        ru = send.call_args.args[1][0]
        self.assertEqual(len(ru.record_links_add), 0)
        self.assertEqual(len(ru.record_links_remove), 0)


@unittest.skipIf(skip_tests, skip_reason)
class TestUpdatePamRecordLinkRefs(unittest.TestCase):
    def test_link_refs_off_keeps_previous_behaviour(self):
        record = _pam_user([{'fileRef': FILE_UID, 'recordRef': [], 'command': ''}])
        record.linked_keys = {FILE_UID: FILE_KEY}
        with mock.patch(V3_UPDATE, return_value={'success': True}) as v3, mock.patch(NSF_SYNC), \
                _load_pam_record() as load:
            update_pam_record(_params(nsf=True), record)
        load.assert_not_called()
        self.assertIsNone(v3.call_args.kwargs['record_links_add'])
        self.assertIsNone(v3.call_args.kwargs['record_links_remove'])

    def test_link_refs_on_classic_record_uses_classic_update(self):
        record = _pam_user()
        params = _params(nsf=False)
        with mock.patch(V3_UPDATE) as v3, mock.patch(CLASSIC_UPDATE) as classic:
            self.assertFalse(update_pam_record(params, record, link_refs=True))
        classic.assert_called_once_with(params, record)
        v3.assert_not_called()
        self.assertTrue(params.sync_data)


@unittest.skipIf(skip_tests, skip_reason)
class TestPamScriptCommandsNsf(unittest.TestCase):
    def setUp(self):
        fd, self.script_path = tempfile.mkstemp(suffix='.py')
        os.write(fd, b'print("probe")\n')
        os.close(fd)
        self.addCleanup(os.remove, self.script_path)
        for target, kwargs in ((NSF_SYNC, {}), (REFRESH_STALE, {'return_value': 0})):
            patcher = mock.patch(target, **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _run_add(self, nsf):
        record = _pam_user()
        pristine = copy.deepcopy(record)
        params = _params(nsf)
        with mock.patch(DR + 'find_pam_records_by_search', return_value=[record]), \
                mock.patch(DR + 'attachment.upload_attachments', side_effect=_fake_upload), \
                _load_pam_record(return_value=pristine), \
                mock.patch(V3_UPDATE, return_value={'success': True}) as v3, \
                mock.patch(CLASSIC_UPDATE) as classic:
            PAMScriptAddCommand().execute(params, record=RECORD_UID, script=self.script_path,
                                          script_command='python3')
        return record, v3, classic

    def test_add_on_nsf_record_saves_through_v3_update_and_links_the_file(self):
        record, v3, classic = self._run_add(nsf=True)
        classic.assert_not_called()
        v3.assert_called_once()
        self.assertEqual(v3.call_args.args[1], RECORD_UID)
        script = next(x for x in v3.call_args.kwargs['data']['fields'] if x['type'] == 'script')
        self.assertEqual(script['value'], [{'fileRef': FILE_UID, 'recordRef': [], 'command': 'python3'}])
        self.assertEqual(v3.call_args.kwargs['record_links_add'], {FILE_UID: FILE_KEY})
        self.assertEqual(v3.call_args.kwargs['record_links_remove'], [])

    def test_add_on_classic_record_is_unchanged(self):
        record, v3, classic = self._run_add(nsf=False)
        v3.assert_not_called()
        classic.assert_called_once()
        self.assertIs(classic.call_args.args[1], record)

    def test_add_on_nsf_record_reports_a_failed_save(self):
        from keepercommander.error import CommandError
        record = _pam_user()
        with mock.patch(DR + 'find_pam_records_by_search', return_value=[record]), \
                mock.patch(DR + 'attachment.upload_attachments', side_effect=_fake_upload), \
                _load_pam_record(return_value=copy.deepcopy(record)), \
                mock.patch(V3_UPDATE, return_value={'success': False, 'message': 'out of sync'}):
            with self.assertRaises(CommandError):
                PAMScriptAddCommand().execute(_params(nsf=True), record=RECORD_UID, script=self.script_path)

    def test_edit_on_nsf_record_saves_through_v3_update(self):
        record = _pam_user([{'fileRef': FILE_UID, 'recordRef': [], 'command': ''}])
        with mock.patch(DR + 'find_pam_records_by_search', return_value=[record]), \
                _load_pam_record(return_value=copy.deepcopy(record)), \
                mock.patch(V3_UPDATE, return_value={'success': True}) as v3, \
                mock.patch(CLASSIC_UPDATE) as classic:
            PAMScriptEditCommand().execute(_params(nsf=True), record=RECORD_UID, script=FILE_UID,
                                           script_command='python3')
        classic.assert_not_called()
        script = next(x for x in v3.call_args.kwargs['data']['fields'] if x['type'] == 'script')
        self.assertEqual(script['value'][0]['command'], 'python3')
        self.assertEqual(v3.call_args.kwargs['record_links_add'], {})
        self.assertEqual(v3.call_args.kwargs['record_links_remove'], [])

    def test_delete_on_nsf_record_by_name_unlinks_the_file(self):
        """The NSF file record is not in the local cache: the script is found by the name the server returns."""
        record = _pam_user([{'fileRef': FILE_UID, 'recordRef': [], 'command': ''}])
        with mock.patch(DR + 'find_pam_records_by_search', return_value=[record]), \
                _load_pam_record(return_value=copy.deepcopy(record)), \
                mock.patch('keepercommander.vault.KeeperRecord.load', return_value=None), \
                mock.patch(FETCH_FILES, return_value={FILE_UID: {'name': 'probe.py'}}), \
                mock.patch(V3_UPDATE, return_value={'success': True}) as v3, \
                mock.patch(CLASSIC_UPDATE) as classic:
            PAMScriptDeleteCommand().execute(_params(nsf=True), record=RECORD_UID, script='PROBE.py')
        classic.assert_not_called()
        script = next(x for x in v3.call_args.kwargs['data']['fields'] if x['type'] == 'script')
        self.assertEqual(script['value'], [])
        self.assertEqual(v3.call_args.kwargs['record_links_remove'], [FILE_UID])

    def test_stale_nsf_copy_is_refreshed_before_the_update(self):
        stale = _pam_user()
        fresh = _pam_user([{'fileRef': FILE_UID_2, 'recordRef': [], 'command': 'bash'}])
        with mock.patch(REFRESH_STALE, return_value=1), \
                mock.patch(DR + 'find_pam_records_by_search', return_value=[stale]), \
                mock.patch(DR + 'attachment.upload_attachments', side_effect=_fake_upload), \
                _load_pam_record(side_effect=lambda *_: copy.deepcopy(fresh)), \
                mock.patch(V3_UPDATE, return_value={'success': True}) as v3:
            PAMScriptAddCommand().execute(_params(nsf=True), record=RECORD_UID, script=self.script_path)
        script = next(x for x in v3.call_args.kwargs['data']['fields'] if x['type'] == 'script')
        self.assertEqual([x['fileRef'] for x in script['value']], [FILE_UID_2, FILE_UID])


@unittest.skipIf(skip_tests, skip_reason)
class TestPamScriptList(unittest.TestCase):
    def _list(self, record, nsf, loaded, fetched=None, stale=0, reloaded=None):
        def load(_params, uid):
            if uid in loaded:
                file_record = vault.FileRecord()
                file_record.record_uid = uid
                file_record.title = loaded[uid]
                return file_record
        with mock.patch(DR + 'find_pam_records_by_search', return_value=[record]), \
                mock.patch(REFRESH_STALE, return_value=stale), \
                _load_pam_record(return_value=reloaded), \
                mock.patch('keepercommander.vault.KeeperRecord.load', side_effect=load), \
                mock.patch(FETCH_FILES, return_value=fetched or {}) as fetch, \
                mock.patch(DR + 'dump_report_data', side_effect=lambda table, *a, **k: table):
            return PAMScriptListCommand().execute(_params(nsf), pattern=RECORD_UID, format='json'), fetch

    def test_every_script_of_the_field_is_listed(self):
        record = _pam_user([{'fileRef': FILE_UID, 'recordRef': [], 'command': 'python3'},
                            {'fileRef': FILE_UID_2, 'recordRef': [], 'command': 'bash'}])
        rows, fetch = self._list(record, nsf=False, loaded={FILE_UID: 'a.py', FILE_UID_2: 'b.sh'})
        self.assertEqual([(r[3], r[4], r[6]) for r in rows],
                         [(FILE_UID, 'a.py', 'python3'), (FILE_UID_2, 'b.sh', 'bash')])
        fetch.assert_not_called()

    def test_nsf_script_file_missing_from_cache_is_fetched(self):
        record = _pam_user([{'fileRef': FILE_UID, 'recordRef': [], 'command': 'python3'}])
        rows, fetch = self._list(record, nsf=True, loaded={}, fetched={FILE_UID: {'name': 'probe.py'}})
        self.assertEqual([(r[3], r[4], r[6]) for r in rows], [(FILE_UID, 'probe.py', 'python3')])
        fetch.assert_called_once()

    def test_stale_nsf_copy_is_refreshed_before_listing(self):
        """Right after a save an incremental sync can leave the old data in the cache: list must not show it."""
        stale = _pam_user()
        fresh = _pam_user([{'fileRef': FILE_UID, 'recordRef': [], 'command': 'python3'}])
        rows, _ = self._list(stale, nsf=True, loaded={FILE_UID: 'probe.py'}, stale=1, reloaded=fresh)
        self.assertEqual([(r[3], r[4], r[6]) for r in rows], [(FILE_UID, 'probe.py', 'python3')])

    def test_classic_missing_file_is_skipped_without_a_server_call(self):
        record = _pam_user([{'fileRef': FILE_UID, 'recordRef': [], 'command': 'python3'}])
        rows, fetch = self._list(record, nsf=False, loaded={})
        self.assertEqual(rows, [])
        fetch.assert_not_called()


if __name__ == '__main__':
    unittest.main()
