"""Unit tests for NSF key validation: wrong-key (CBC false-positive) rejection,
folder-move parent re-wrap, team private key unwrap, and display vs. mutation
visibility of undecryptable items."""

import json
from unittest import TestCase
from unittest.mock import Mock

from keepercommander import crypto, utils
from keepercommander.commands.nested_share_folder import helpers
from keepercommander.commands.nested_share_folder.folder_commands import NestedShareFolderListCommand
from keepercommander.nested_share_folder import sync as nsf_sync
from keepercommander.proto import folder_pb2
from keepercommander.sync_down import decrypt_team_private_keys


def _make_params(**overrides):
    p = Mock()
    p.data_key = utils.generate_aes_key()
    p.rsa_key2 = None
    p.ecc_key = None
    p.team_cache = {}
    p.meta_data_cache = {}
    p.record_cache = {}
    p.nested_share_folders = {}
    p.nested_share_folder_keys = {}
    p.nested_share_folder_accesses = {}
    p.nested_share_records = {}
    p.nested_share_record_data = {}
    p.nested_share_record_keys = {}
    p.nested_share_folder_records = {}
    p.nested_share_record_links = {}
    for k, v in overrides.items():
        setattr(p, k, v)
    return p


def _folder(name, folder_key, parent_uid=None):
    uid = utils.generate_uid()
    return uid, {
        'folder_uid': uid,
        'parent_uid': parent_uid,
        'data': crypto.encrypt_aes_v2(json.dumps({'name': name}).encode('utf-8'), folder_key),
    }


def _user_key_entry(folder_uid, encrypted_key):
    return {
        'folder_uid': folder_uid,
        'parent_uid': None,
        'encrypted_key': encrypted_key,
        'key_type': folder_pb2.ENCRYPTED_BY_USER_KEY,
    }


def _add_record(params, record_key, title='Secret'):
    uid = utils.generate_uid()
    params.nested_share_records[uid] = {'record_uid': uid}
    params.nested_share_record_data[uid] = {
        'data': crypto.encrypt_aes_v2(json.dumps({'title': title, 'type': 'login'}).encode('utf-8'), record_key),
    }
    return uid


class TestFolderKeyValidation(TestCase):

    def test_wrong_cbc_folder_key_then_correct_caches_correct(self):
        """A CBC-wrapped wrong key decrypts 'successfully'; it must be rejected."""
        params = _make_params()
        folder_key = utils.generate_aes_key()
        wrong_key = utils.generate_aes_key()
        uid, fobj = _folder('Real Folder', folder_key)
        params.nested_share_folders[uid] = fobj
        params.nested_share_folder_keys[uid] = [
            _user_key_entry(uid, crypto.encrypt_aes_v1(wrong_key, params.data_key)),
            _user_key_entry(uid, crypto.encrypt_aes_v2(folder_key, params.data_key)),
        ]

        nsf_sync._decrypt_nested_share_folder_keys(params)

        self.assertEqual(fobj['folder_key_unencrypted'], folder_key)
        self.assertEqual(fobj['name'], 'Real Folder')

    def test_only_wrong_folder_key_is_not_cached(self):
        params = _make_params()
        uid, fobj = _folder('Real Folder', utils.generate_aes_key())
        params.nested_share_folders[uid] = fobj
        params.nested_share_folder_keys[uid] = [
            _user_key_entry(uid, crypto.encrypt_aes_v1(utils.generate_aes_key(), params.data_key)),
        ]

        nsf_sync._decrypt_nested_share_folder_keys(params)

        self.assertNotIn('folder_key_unencrypted', fobj)
        self.assertFalse(helpers.is_nested_share_folder_decrypted(params, uid))

    def _no_data_folder(self, params, encrypted_key):
        uid = utils.generate_uid()
        fobj = {'folder_uid': uid, 'parent_uid': None}
        params.nested_share_folders[uid] = fobj
        params.nested_share_folder_keys[uid] = [_user_key_entry(uid, encrypted_key)]
        return uid, fobj

    def test_no_data_folder_refuses_cbc_unwrapped_key(self):
        """Without data, a CBC unwrap can't be confirmed, so it isn't cached."""
        params = _make_params()
        uid, fobj = self._no_data_folder(
            params, crypto.encrypt_aes_v1(utils.generate_aes_key(), params.data_key))

        nsf_sync._decrypt_nested_share_folder_keys(params)

        self.assertNotIn('folder_key_unencrypted', fobj)
        self.assertFalse(helpers.is_nested_share_folder_decrypted(params, uid))

    def test_no_data_folder_refuses_cbc_typed_access_key(self):
        params = _make_params()
        uid, fobj = self._no_data_folder(
            params, crypto.encrypt_aes_v2(utils.generate_aes_key(), utils.generate_aes_key()))
        params.nested_share_folder_accesses[uid] = [{
            'folder_uid': uid,
            'access_type_uid': utils.generate_uid(),
            'access_type': folder_pb2.AT_USER,
            'folder_key': {
                'encrypted_key': crypto.encrypt_aes_v1(utils.generate_aes_key(), params.data_key),
                'encrypted_key_type': folder_pb2.encrypted_by_data_key,
            },
        }]

        nsf_sync._decrypt_nested_share_folder_keys(params)

        self.assertNotIn('folder_key_unencrypted', fobj)

    def test_no_data_folder_accepts_gcm_unwrapped_key(self):
        params = _make_params()
        folder_key = utils.generate_aes_key()
        uid, fobj = self._no_data_folder(params, crypto.encrypt_aes_v2(folder_key, params.data_key))

        nsf_sync._decrypt_nested_share_folder_keys(params)

        self.assertEqual(fobj['folder_key_unencrypted'], folder_key)

    def test_folder_with_data_still_accepts_cbc_unwrapped_key(self):
        """Legacy CBC wraps stay supported when data can confirm the key."""
        params = _make_params()
        folder_key = utils.generate_aes_key()
        uid, fobj = _folder('Legacy', folder_key)
        params.nested_share_folders[uid] = fobj
        params.nested_share_folder_keys[uid] = [
            _user_key_entry(uid, crypto.encrypt_aes_v1(folder_key, params.data_key)),
        ]

        nsf_sync._decrypt_nested_share_folder_keys(params)

        self.assertEqual(fobj['folder_key_unencrypted'], folder_key)
        self.assertEqual(fobj['name'], 'Legacy')

    def _moved_folder_params(self, wrap_with_new_parent):
        params = _make_params()
        old_key, new_key, child_key = (utils.generate_aes_key() for _ in range(3))
        old_uid, old_obj = _folder('Old Parent', old_key)
        new_uid, new_obj = _folder('New Parent', new_key)
        # After the move, the hierarchy points at the new parent while the key
        # entry may still name the old one.
        child_uid, child_obj = _folder('Moved Child', child_key, parent_uid=new_uid)
        for uid, obj, key in ((old_uid, old_obj, old_key), (new_uid, new_obj, new_key)):
            params.nested_share_folders[uid] = obj
            params.nested_share_folder_keys[uid] = [
                _user_key_entry(uid, crypto.encrypt_aes_v2(key, params.data_key)),
            ]
        params.nested_share_folders[child_uid] = child_obj
        params.nested_share_folder_keys[child_uid] = [{
            'folder_uid': child_uid,
            'parent_uid': old_uid,
            'encrypted_key': crypto.encrypt_aes_v2(child_key, new_key if wrap_with_new_parent else old_key),
            'key_type': folder_pb2.ENCRYPTED_BY_PARENT_KEY,
        }]
        return params, child_obj, child_key

    def test_moved_folder_key_rewrapped_by_new_parent(self):
        params, child_obj, child_key = self._moved_folder_params(wrap_with_new_parent=True)
        nsf_sync._decrypt_nested_share_folder_keys(params)
        self.assertEqual(child_obj['folder_key_unencrypted'], child_key)
        self.assertEqual(child_obj['name'], 'Moved Child')

    def test_moved_folder_key_decrypts_via_second_parent(self):
        """Hierarchy parent (tried first) fails; key-entry parent (second) works."""
        params, child_obj, child_key = self._moved_folder_params(wrap_with_new_parent=False)
        nsf_sync._decrypt_nested_share_folder_keys(params)
        self.assertEqual(child_obj['folder_key_unencrypted'], child_key)
        self.assertEqual(child_obj['name'], 'Moved Child')


class TestRecordKeyValidation(TestCase):

    def test_wrong_cbc_record_key_then_correct_caches_correct(self):
        params = _make_params()
        record_key = utils.generate_aes_key()
        uid = _add_record(params, record_key, 'Real Record')
        params.nested_share_record_keys[uid] = [
            {'record_key': crypto.encrypt_aes_v1(utils.generate_aes_key(), params.data_key),
             'encrypted_key_type': folder_pb2.encrypted_by_data_key},
            {'record_key': crypto.encrypt_aes_v2(record_key, params.data_key),
             'encrypted_key_type': folder_pb2.encrypted_by_data_key_gcm},
        ]

        nsf_sync._decrypt_nested_share_record_keys(params)

        self.assertEqual(params.nested_share_records[uid]['record_key_unencrypted'], record_key)
        self.assertEqual(params.nested_share_record_data[uid]['data_json']['title'], 'Real Record')

    def test_only_wrong_record_key_is_not_cached(self):
        params = _make_params()
        uid = _add_record(params, utils.generate_aes_key())
        params.nested_share_record_keys[uid] = [
            {'record_key': crypto.encrypt_aes_v1(utils.generate_aes_key(), params.data_key),
             'encrypted_key_type': folder_pb2.encrypted_by_data_key},
        ]

        nsf_sync._decrypt_nested_share_record_keys(params)

        self.assertNotIn('record_key_unencrypted', params.nested_share_records[uid])
        self.assertFalse(helpers.is_nested_share_record_decrypted(params, uid))

    def test_wrong_cbc_record_link_key_then_correct_caches_correct(self):
        params = _make_params()
        record_key = utils.generate_aes_key()
        uid = _add_record(params, record_key, 'Linked Record')
        params.nested_share_record_links[uid] = [
            {'record_key': crypto.encrypt_aes_v1(utils.generate_aes_key(), params.data_key)},
            {'record_key': crypto.encrypt_aes_v2(record_key, params.data_key)},
        ]

        nsf_sync._decrypt_nested_share_record_keys(params)

        self.assertEqual(params.nested_share_records[uid]['record_key_unencrypted'], record_key)
        self.assertEqual(params.nested_share_record_data[uid]['data_json']['title'], 'Linked Record')

    def test_edited_record_data_redecrypted_with_cached_key(self):
        """Incremental sync replaces the data blob but keeps the decrypted key;
        the new payload must be decrypted so the record stays visible."""
        params = _make_params()
        record_key = utils.generate_aes_key()
        uid = _add_record(params, record_key, 'v1')
        params.nested_share_records[uid]['record_key_unencrypted'] = record_key
        nsf_sync._decrypt_nested_share_record_keys(params)
        self.assertEqual(params.nested_share_record_data[uid]['data_json']['title'], 'v1')

        # What _process_record_data does on an edit: fresh rd_obj, no data_json.
        params.nested_share_record_data[uid] = {
            'record_uid': uid,
            'data': crypto.encrypt_aes_v2(json.dumps({'title': 'v2'}).encode('utf-8'), record_key),
        }
        nsf_sync._decrypt_nested_share_record_keys(params)

        self.assertEqual(params.nested_share_record_data[uid]['data_json']['title'], 'v2')
        self.assertTrue(helpers.is_nested_share_record_decrypted(params, uid))

    def test_decrypt_record_data_return_value(self):
        params = _make_params()
        record_key = utils.generate_aes_key()
        uid = _add_record(params, record_key)
        self.assertFalse(nsf_sync._decrypt_record_data(uid, utils.generate_aes_key(), params, quiet=True))
        self.assertNotIn('data_json', params.nested_share_record_data[uid])
        self.assertTrue(nsf_sync._decrypt_record_data(uid, record_key, params))
        self.assertIn('data_json', params.nested_share_record_data[uid])
        # No data to validate against: unverifiable, accepted.
        self.assertTrue(nsf_sync._decrypt_record_data('missing', record_key, params))


class TestTeamPrivateKeys(TestCase):

    def setUp(self):
        self.team_key = utils.generate_aes_key()
        rsa_private, _ = crypto.generate_rsa_key()
        self.rsa_der = crypto.unload_rsa_private_key(rsa_private)
        ec_private, _ = crypto.generate_ec_key()
        self.ec_bytes = crypto.unload_ec_private_key(ec_private)

    def _enc(self, fn, data):
        return utils.base64_url_encode(fn(data, self.team_key))

    def test_rsa_key_wrapped_with_gcm(self):
        team = {'team_uid': 'T', 'team_private_key': self._enc(crypto.encrypt_aes_v2, self.rsa_der)}
        decrypt_team_private_keys(team, self.team_key)
        self.assertEqual(team['team_private_key_unencrypted'], self.rsa_der)

    def test_rsa_key_wrapped_with_legacy_cbc(self):
        team = {'team_uid': 'T', 'team_private_key': self._enc(crypto.encrypt_aes_v1, self.rsa_der)}
        decrypt_team_private_keys(team, self.team_key)
        self.assertEqual(team['team_private_key_unencrypted'], self.rsa_der)

    def test_failed_rsa_key_does_not_block_ec_key(self):
        team = {
            'team_uid': 'T',
            'team_private_key': utils.base64_url_encode(
                crypto.encrypt_aes_v2(self.rsa_der, utils.generate_aes_key())),
            'team_ec_private_key': self._enc(crypto.encrypt_aes_v2, self.ec_bytes),
        }
        decrypt_team_private_keys(team, self.team_key)
        self.assertNotIn('team_private_key_unencrypted', team)
        self.assertEqual(team['team_ec_private_key_unencrypted'], self.ec_bytes)

    def test_cbc_garbage_rsa_key_is_not_cached(self):
        """CBC 'decrypts' to bytes that aren't an RSA key: must be discarded."""
        team = {'team_uid': 'T', 'team_private_key': self._enc(crypto.encrypt_aes_v1, b'not an rsa key' * 4)}
        decrypt_team_private_keys(team, self.team_key)
        self.assertNotIn('team_private_key_unencrypted', team)


class TestDisplayVsMutationVisibility(TestCase):

    def setUp(self):
        self.params = _make_params()
        ok_key = utils.generate_aes_key()
        self.ok_folder, ok_obj = _folder('Visible', ok_key)
        ok_obj['folder_key_unencrypted'] = ok_key
        ok_obj['name'] = 'Visible'
        self.bad_folder, bad_obj = _folder('Hidden', utils.generate_aes_key())
        self.params.nested_share_folders = {self.ok_folder: ok_obj, self.bad_folder: bad_obj}

        rec_key = utils.generate_aes_key()
        self.ok_record = _add_record(self.params, rec_key, 'Visible Record')
        self.params.nested_share_records[self.ok_record]['record_key_unencrypted'] = rec_key
        nsf_sync._decrypt_record_data(self.ok_record, rec_key, self.params)
        # Key never decrypted.
        self.no_key_record = _add_record(self.params, utils.generate_aes_key())
        # Key present but data didn't decrypt.
        self.bad_data_record = _add_record(self.params, utils.generate_aes_key())
        self.params.nested_share_records[self.bad_data_record]['record_key_unencrypted'] = utils.generate_aes_key()

    def test_display_helpers_hide_undecryptable(self):
        p = self.params
        self.assertTrue(helpers.is_nested_share_folder_decrypted(p, self.ok_folder))
        self.assertFalse(helpers.is_nested_share_folder_decrypted(p, self.bad_folder))
        self.assertTrue(helpers.is_nested_share_record_decrypted(p, self.ok_record))
        self.assertFalse(helpers.is_nested_share_record_decrypted(p, self.no_key_record))
        self.assertFalse(helpers.is_nested_share_record_decrypted(p, self.bad_data_record))

    def test_nsf_list_hides_undecryptable(self):
        folder_uids = [r[1] for r in NestedShareFolderListCommand._collect_folders(self.params)]
        record_uids = [r[1] for r in NestedShareFolderListCommand._collect_records(self.params)]
        self.assertEqual(folder_uids, [self.ok_folder])
        self.assertEqual(record_uids, [self.ok_record])

    def test_mutation_checks_still_reach_undecryptable(self):
        p = self.params
        # Must not raise: remove/move/etc. still need to target these items.
        helpers.ensure_nested_share_folder(p, self.bad_folder, 'nsf-rmdir')
        helpers.ensure_nested_share_record(p, self.no_key_record, 'nsf-rm')
        helpers.ensure_nested_share_record(p, self.bad_data_record, 'nsf-rm')
        self.assertTrue(helpers.is_nested_share_folder(p, self.bad_folder))
        self.assertTrue(helpers.is_nested_share_record(p, self.no_key_record))
