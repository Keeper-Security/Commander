"""Unit tests for `trash list/get/restore` with Drive (NSF) trashcan items."""

import io
import json
from contextlib import redirect_stdout
from unittest import TestCase, mock

from keepercommander import crypto, utils
from keepercommander.commands import record as record_cmd
from keepercommander.commands.record import TrashMixin, TrashGetCommand, TrashRestoreCommand
from keepercommander.error import CommandError
from keepercommander.nested_share_folder import record_api
from keepercommander.params import KeeperParams
from keepercommander.proto import record_pb2, record_details_pb2, remove_pb2, trashcan_sync_pb2


def _params(user='user@company.com', disallowed=None):
    p = KeeperParams()
    p.user = user
    p.account_uid_bytes = utils.generate_aes_key()[:16]
    p.data_key = utils.generate_aes_key()
    p.disallowed_features = list(disallowed or [])
    return p


def _sync_response(folders=(), records=(), sync_point=1, has_more=False, token=b''):
    rs = trashcan_sync_pb2.TrashcanSyncResponse()
    rs.sync_point = sync_point
    rs.has_more = has_more
    rs.continuationToken = token
    for f in folders:
        rs.trashcan_data.trashcan_folders.append(f)
    for r in records:
        rs.trashcan_data.trashcan_records.append(r)
    return rs


def _trash_folder(folder_uid, folder_key, wrapping_key, key_type, parent_uid=None):
    tf = trashcan_sync_pb2.TrashcanFolder()
    tf.folder_uid = utils.base64_url_decode(folder_uid)
    tf.folder_key = crypto.encrypt_aes_v2(folder_key, wrapping_key)
    tf.folder_key_type = key_type
    tf.date_deleted = 1700000000000
    if parent_uid:
        tf.parent_uid = utils.base64_url_decode(parent_uid)
    return tf


def _trash_record(record_uid, record_key, wrapping_key, key_type, folder_uid=None):
    tr = trashcan_sync_pb2.TrashcanRecord()
    tr.record_uid = utils.base64_url_decode(record_uid)
    tr.date_deleted = 1700000000000
    tr.folder_record_key.record_uid = tr.record_uid
    tr.folder_record_key.record_key = crypto.encrypt_aes_v2(record_key, wrapping_key)
    tr.folder_record_key.record_key_type = key_type
    if folder_uid:
        tr.folder_record_key.folder_uid = utils.base64_url_decode(folder_uid)
    return tr


class TrashDriveBase(TestCase):
    def setUp(self):
        self.rest = mock.patch('keepercommander.api.communicate_rest').start()
        mock.patch('keepercommander.api.sync_down').start()
        mock.patch.object(record_cmd.BreachWatch, 'scan_and_update_security_data').start()
        mock.patch.object(record_cmd.BreachWatch, 'save_reused_pw_count').start()
        # The package's lazy __getattr__ caches attributes, so a mock patched onto record_api
        # by another test can leak into `_nsf`. Pin the real implementation.
        mock.patch.object(record_cmd._nsf, 'get_record_details_v3', record_api.get_record_details_v3).start()

    def tearDown(self):
        mock.patch.stopall()

    def patch_classic(self, deleted=None):
        mock.patch.object(TrashMixin, 'get_deleted_records', return_value=deleted or {}).start()
        mock.patch.object(TrashMixin, 'get_orphaned_records', return_value={}).start()
        mock.patch.object(TrashMixin, 'get_shared_folders', return_value={}).start()


class TestTrashSync(TrashDriveBase):
    def test_drive_disabled_returns_empty_without_calling_endpoint(self):
        params = _params(disallowed=['keeper_drive'])
        records, folders = TrashMixin.get_nsf_trashcan(params)
        self.assertEqual(records, {})
        self.assertEqual(folders, {})
        self.rest.assert_not_called()

    def test_endpoint_error_does_not_raise(self):
        params = _params()
        self.rest.side_effect = Exception('boom')
        records, folders = TrashMixin.get_nsf_trashcan(params)
        self.assertEqual((records, folders), ({}, {}))

    def test_pagination_passes_continuation_token(self):
        params = _params()
        rec_uid = utils.generate_uid()
        page1 = _sync_response(sync_point=5, has_more=True, token=b'tok1')
        page2 = _sync_response(records=[_trash_record(rec_uid, utils.generate_aes_key(), params.data_key,
                                                      record_pb2.ENCRYPTED_BY_DATA_KEY_GCM)],
                               sync_point=9, has_more=False)
        sent = []

        def rest(p, rq, endpoint, rs_type=None):
            sent.append((rq.sync_point, rq.continuationToken))
            return page1 if len(sent) == 1 else page2
        self.rest.side_effect = rest

        records = TrashMixin.get_nsf_trashcan_records(params)
        self.assertIn(rec_uid, records)
        self.assertEqual(sent, [(0, b''), (5, b'tok1')])
        self.assertEqual(params.nsf_trashcan['sync_point'], 9)

    def test_pagination_stops_when_not_advancing(self):
        params = _params()
        self.rest.return_value = _sync_response(sync_point=3, has_more=True, token=b'same')
        TrashMixin.get_nsf_trashcan(params)
        self.assertEqual(self.rest.call_count, 2)

    def test_root_key_wrapped_keys_are_decrypted(self):
        params = _params()
        parent_uid, child_uid, rec_uid = utils.generate_uid(), utils.generate_uid(), utils.generate_uid()
        parent_key, child_key, rec_key = (utils.generate_aes_key() for _ in range(3))
        # Child folder and record arrive before the parent that wraps them.
        self.rest.return_value = _sync_response(
            folders=[_trash_folder(child_uid, child_key, parent_key, record_pb2.ENCRYPTED_BY_ROOT_KEY_GCM, parent_uid),
                     _trash_folder(parent_uid, parent_key, params.data_key, record_pb2.ENCRYPTED_BY_DATA_KEY_GCM)],
            records=[_trash_record(rec_uid, rec_key, child_key, record_pb2.ENCRYPTED_BY_ROOT_KEY_GCM, child_uid)])
        records, folders = TrashMixin.get_nsf_trashcan(params)
        self.assertEqual(folders[parent_uid]['folder_key_unencrypted'], parent_key)
        self.assertEqual(folders[child_uid]['folder_key_unencrypted'], child_key)
        self.assertEqual(records[rec_uid]['record_key_unencrypted'], rec_key)

    def test_record_key_wrapped_by_live_folder(self):
        params = _params()
        folder_uid, rec_uid = utils.generate_uid(), utils.generate_uid()
        folder_key, rec_key = utils.generate_aes_key(), utils.generate_aes_key()
        params.nested_share_folders[folder_uid] = {'folder_key_unencrypted': folder_key, 'name': 'Live'}
        self.rest.return_value = _sync_response(
            records=[_trash_record(rec_uid, rec_key, folder_key, record_pb2.ENCRYPTED_BY_ROOT_KEY_GCM, folder_uid)])
        self.assertEqual(TrashMixin.get_nsf_trashcan_records(params)[rec_uid]['record_key_unencrypted'], rec_key)

    def test_cache_is_scoped_to_user_and_cleared_on_logout(self):
        params = _params()
        rec_uid = utils.generate_uid()
        self.rest.return_value = _sync_response(records=[_trash_record(
            rec_uid, utils.generate_aes_key(), params.data_key, record_pb2.ENCRYPTED_BY_DATA_KEY_GCM)])
        self.assertIn(rec_uid, TrashMixin.get_nsf_trashcan_records(params))

        self.rest.return_value = _sync_response(sync_point=0)
        params.user = 'other@company.com'
        self.assertEqual(TrashMixin.get_nsf_trashcan_records(params), {})
        self.assertEqual(self.rest.call_args[0][1].sync_point, 0)

        params.clear_session()
        self.assertIsNone(params.nsf_trashcan)

    def test_folder_name_captured_from_local_cache(self):
        params = _params()
        folder_uid = utils.generate_uid()
        params.nested_share_folders[folder_uid] = {'name': 'Projects'}
        self.rest.return_value = _sync_response(folders=[_trash_folder(
            folder_uid, utils.generate_aes_key(), params.data_key, record_pb2.ENCRYPTED_BY_DATA_KEY_GCM)])
        folders = TrashMixin.get_nsf_trashcan_folders(params)
        del params.nested_share_folders[folder_uid]    # gone after sync_down
        self.assertEqual(TrashMixin.get_nsf_trashcan_folder_name(params, folders[folder_uid]), 'Projects')


class TestTrashRestore(TrashDriveBase):
    def test_classic_restore_without_folder(self):
        params = _params(disallowed=['keeper_drive'])
        rec_uid = utils.generate_uid()
        self.patch_classic({rec_uid: {'record_uid': rec_uid, 'revision': 7}})
        batch = mock.patch('keepercommander.api.execute_batch').start()
        with mock.patch('keepercommander.commands.base.user_choice', return_value='y'):
            TrashRestoreCommand().execute(params, records=[rec_uid])
        TrashRestoreCommand().execute(params, records=[rec_uid], force=True)
        self.assertEqual(batch.call_count, 2)
        self.assertEqual(batch.call_args[0][1],
                         [{'command': 'undelete_record', 'record_uid': rec_uid, 'revision': 7}])

    def test_folder_option_rejected_for_classic(self):
        params = _params(disallowed=['keeper_drive'])
        rec_uid, target_uid = utils.generate_uid(), utils.generate_uid()
        self.patch_classic({rec_uid: {'record_uid': rec_uid}})
        mock.patch.object(record_cmd._nsf, 'resolve_nested_share_folder_uid', return_value=target_uid).start()
        mock.patch('keepercommander.commands.nested_share_folder.helpers.ensure_nested_share_folder').start()
        with self.assertRaises(CommandError):
            TrashRestoreCommand().execute(params, records=[rec_uid], folder='Target', force=True)

    def test_target_key_never_falls_back_to_data_key(self):
        params = _params()
        self.assertEqual(TrashRestoreCommand.get_nsf_target_key(params, None, {}), params.data_key)
        with self.assertRaises(CommandError):
            TrashRestoreCommand.get_nsf_target_key(params, utils.generate_uid(), {})

    def test_restore_trashed_folder_with_children(self):
        params = _params()
        folder_uid, rec_uid = utils.generate_uid(), utils.generate_uid()
        folder_key, rec_key = utils.generate_aes_key(), utils.generate_aes_key()
        self.patch_classic()
        sync = _sync_response(
            folders=[_trash_folder(folder_uid, folder_key, params.data_key, record_pb2.ENCRYPTED_BY_DATA_KEY_GCM)],
            records=[_trash_record(rec_uid, rec_key, folder_key, record_pb2.ENCRYPTED_BY_ROOT_KEY_GCM, folder_uid)])
        restores = []

        def rest(p, rq, endpoint, rs_type=None):
            if endpoint.endswith('trashcan/sync'):
                return sync
            restores.append(rq)
            return remove_pb2.TrashcanRestoreResponse()
        self.rest.side_effect = rest

        TrashRestoreCommand().execute(params, records=[folder_uid, rec_uid], force=True)

        self.assertEqual(len(restores), 2)
        first, second = restores
        # Folder goes first, to the root, wrapped by the data key.
        self.assertEqual(first.target_folder_uid, b'')
        self.assertEqual(crypto.decrypt_aes_v2(first.folders[0].encrypted_folder_key, params.data_key), folder_key)
        # Record goes into the restored folder, wrapped by that folder's key.
        self.assertEqual(utils.base64_url_encode(second.target_folder_uid), folder_uid)
        self.assertEqual(crypto.decrypt_aes_v2(second.records[0].encrypted_record_key, folder_key), rec_key)
        self.assertIsNone(params.nsf_trashcan)

    def test_restore_skips_items_without_key(self):
        params = _params()
        rec_uid = utils.generate_uid()
        nsf_records = {rec_uid: {'record_uid': rec_uid, 'folder_uid': None, 'record_key_unencrypted': None}}
        with self.assertLogs(level='WARNING'):
            TrashRestoreCommand().restore_nsf(params, {rec_uid}, set(), nsf_records, {})
        self.rest.assert_not_called()


class TestTrashGetDrive(TrashDriveBase):
    def _setup(self, with_data=True):
        params = _params()
        rec_uid = utils.generate_uid()
        rec_key = utils.generate_aes_key()
        self.patch_classic()
        sync = _sync_response(records=[_trash_record(rec_uid, rec_key, params.data_key,
                                                     record_pb2.ENCRYPTED_BY_DATA_KEY_GCM)])
        details = record_details_pb2.RecordDataResponse()
        if with_data:
            rd = details.data.add()
            rd.recordUid = utils.base64_url_decode(rec_uid)
            rd.version = 3
            rd.revision = 2
            data = {'title': 'Drive Login', 'type': 'login',
                    'fields': [{'type': 'login', 'value': ['alice']}], 'custom': []}
            rd.encryptedRecordData = utils.base64_url_encode(
                crypto.encrypt_aes_v2(json.dumps(data).encode(), rec_key))

        def rest(p, rq, endpoint, rs_type=None):
            if endpoint.endswith('trashcan/sync'):
                return sync
            self.assertEqual(list(rq.recordUids), [utils.base64_url_decode(rec_uid)])
            return details
        self.rest.side_effect = rest
        return params, rec_uid

    def test_get_drive_json(self):
        params, rec_uid = self._setup()
        out = io.StringIO()
        with redirect_stdout(out):
            TrashGetCommand().execute(params, record=rec_uid, format='json')
        payload = json.loads(out.getvalue())
        self.assertEqual(payload['title'], 'Drive Login')
        self.assertEqual(payload['record_type'], 'login')
        self.assertEqual(payload['status'], 'Drive')
        self.assertIn('alice', json.dumps(payload['fields']))

    def test_get_drive_detail(self):
        params, rec_uid = self._setup()
        out = io.StringIO()
        with redirect_stdout(out):
            TrashGetCommand().execute(params, record=rec_uid, format='detail')
        self.assertIn('Drive Login', out.getvalue())

    def test_get_drive_not_returned_by_details(self):
        params, rec_uid = self._setup(with_data=False)
        out = io.StringIO()
        with redirect_stdout(out):
            TrashGetCommand().execute(params, record=rec_uid, format='json')
        self.assertIn('Cannot restore record', out.getvalue())
