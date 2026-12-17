import os
import sqlite3

import pytest

from data_vault import get_synced_params
from keepercommander import crypto, utils, vault
from keepercommander.params import KeeperParams
from keepercommander.storage import vault_cache, vault_sqlite

CACHES = ('record_cache', 'meta_data_cache', 'shared_folder_cache', 'team_cache', 'subfolder_cache',
          'subfolder_record_cache', 'non_shared_data_cache', 'user_cache', 'record_link_cache')


@pytest.fixture
def online():
    p = get_synced_params()
    p.client_key = crypto.get_random_bytes(32)
    return p


def _connect(tmp_path):
    conn = sqlite3.connect(str(tmp_path / 'keeper_commander_db.sqlite'))
    return lambda: conn


def _restore(online, get_connection):
    p = KeeperParams(server=online.server)
    p.account_uid_bytes = online.account_uid_bytes
    p.client_key = online.client_key
    p.data_key = online.data_key
    p.rsa_key2 = online.rsa_key2
    p.ecc_key = online.ecc_key
    p.user = online.user
    vault_cache.load_vault(p, get_connection)
    return p


def test_round_trip(online, tmp_path):
    conn = _connect(tmp_path)
    assert online.record_cache and online.shared_folder_cache
    vault_cache.save_vault(online, conn)
    p = _restore(online, conn)

    assert p.record_cache.keys() == online.record_cache.keys()
    assert p.shared_folder_cache.keys() == online.shared_folder_cache.keys()
    assert p.team_cache.keys() == online.team_cache.keys()
    assert p.subfolder_cache.keys() == online.subfolder_cache.keys()
    assert p.folder_cache.keys() == online.folder_cache.keys()
    for uid, rec in online.record_cache.items():
        assert p.record_cache[uid]['record_key_unencrypted'] == rec['record_key_unencrypted']
        assert p.record_cache[uid].get('data_unencrypted') == rec.get('data_unencrypted')
        assert vault.KeeperRecord.load(p, uid).title == vault.KeeperRecord.load(online, uid).title
    for uid, sf in online.shared_folder_cache.items():
        assert p.shared_folder_cache[uid]['name_unencrypted'] == sf['name_unencrypted']
        assert p.shared_folder_cache[uid]['shared_folder_key_unencrypted'] == sf['shared_folder_key_unencrypted']
        assert len(p.shared_folder_cache[uid].get('records', [])) == len(sf.get('records', []))
        assert len(p.shared_folder_cache[uid].get('users', [])) == len(sf.get('users', []))
        assert len(p.shared_folder_cache[uid].get('teams', [])) == len(sf.get('teams', []))
    assert {k: set(v) for k, v in p.subfolder_record_cache.items()} == \
           {k: set(v) for k, v in online.subfolder_record_cache.items() if v}
    for uid, folder in online.subfolder_cache.items():
        assert p.subfolder_cache[uid].get('data_unencrypted') == folder.get('data_unencrypted')


def test_nothing_decrypted_is_stored(online, tmp_path):
    conn = _connect(tmp_path)
    vault_cache.save_vault(online, conn)
    db_bytes = open(str(tmp_path / 'keeper_commander_db.sqlite'), 'rb').read()
    for rec in online.record_cache.values():
        assert rec['record_key_unencrypted'] not in db_bytes
        assert rec['data_unencrypted'] not in db_bytes
    assert online.client_key not in db_bytes and online.data_key not in db_bytes


def test_wrong_client_key_restores_nothing(online, tmp_path):
    conn = _connect(tmp_path)
    vault_cache.save_vault(online, conn)
    online.client_key = crypto.get_random_bytes(32)
    p = _restore(online, conn)
    assert not p.record_cache


def test_other_account_is_isolated_and_resave_replaces(online, tmp_path):
    conn = _connect(tmp_path)
    vault_cache.save_vault(online, conn)
    other = KeeperParams(server=online.server)
    other.account_uid_bytes = os.urandom(16)
    assert not vault_cache.has_vault(other, conn)
    first = len(online.record_cache)
    online.record_cache.pop(next(iter(online.record_cache)))
    vault_cache.save_vault(online, conn)
    assert len(_restore(online, conn).record_cache) == first - 1


def test_failed_save_rolls_back(online, tmp_path):
    conn = _connect(tmp_path)
    vault_cache.save_vault(online, conn)
    saved = len(online.record_cache)
    online.record_cache.clear()
    online.record_cache['bad'] = {'data': object()}
    with pytest.raises(Exception):
        vault_cache.save_vault(online, conn)
    assert len(_restore(online, conn).record_cache) == saved


# --- nested share folders --------------------------------------------------------------------------------------

def _add_nsf(p):
    """Feed one NSF folder with one record (plus a record link) through the real NSF sync pipeline."""
    import json
    from keepercommander.nested_share_folder import sync as nsf_sync
    from keepercommander.proto import SyncDown_pb2, folder_pb2
    RecordSharingState = SyncDown_pb2.KeeperDriveData.DESCRIPTOR.fields_by_name['recordSharingStates'].message_type._concrete_class

    folder_uid, record_uid, child_uid = (crypto.get_random_bytes(16) for _ in range(3))
    folder_key, record_key, child_key = (crypto.get_random_bytes(32) for _ in range(3))
    acc = nsf_sync.create_accumulator()
    acc['folders'].append(folder_pb2.FolderData(
        folderUid=folder_uid, type=folder_pb2.user_folder, dateCreated=11, lastModified=12,
        data=crypto.encrypt_aes_v2(json.dumps({'name': 'NSF Folder', 'color': 'red'}).encode(), folder_key),
        folderKey=crypto.encrypt_aes_v2(folder_key, p.data_key)))
    acc['folder_keys'].append(folder_pb2.FolderKey(
        folderUid=folder_uid, folderKey=crypto.encrypt_aes_v2(folder_key, p.data_key),
        encryptedBy=folder_pb2.ENCRYPTED_BY_USER_KEY))
    acc['folder_accesses'].append(folder_pb2.FolderAccessData(
        folderUid=folder_uid, accessTypeUid=p.account_uid_bytes, accessType=1, inherited=True,
        folderKey=folder_pb2.EncryptedDataKey(encryptedKey=b'abc', encryptedKeyType=1),
        permissions=folder_pb2.FolderPermissions(canAdd=True, canListAccess=True)))
    for uid, key, title in ((record_uid, record_key, 'NSF record'), (child_uid, child_key, 'NSF child')):
        acc['records'].append(SyncDown_pb2.DriveRecord(recordUid=uid, revision=5, version=3, clientModifiedTime=99,
                                                       fileSize=7))
        record_data = folder_pb2.RecordData(
            recordUid=uid, data=crypto.encrypt_aes_v2(json.dumps({'title': title, 'type': 'login',
                                                                  'fields': [], 'custom': []}).encode(), key))
        record_data.user.accountUid = p.account_uid_bytes
        record_data.user.username = p.user
        acc['record_data'].append(record_data)
    acc['folder_records'].append(folder_pb2.FolderRecord(
        folderUid=folder_uid, folderKeyEncryptionType=folder_pb2.ENCRYPTED_BY_PARENT_KEY,
        recordMetadata=folder_pb2.RecordMetadata(
            recordUid=record_uid, encryptedRecordKey=crypto.encrypt_aes_v2(record_key, folder_key),
            encryptedRecordKeyType=folder_pb2.encrypted_by_data_key_gcm)))
    acc['folder_records'].append(folder_pb2.FolderRecord(
        folderUid=folder_uid, folderKeyEncryptionType=folder_pb2.ENCRYPTED_BY_PARENT_KEY,
        recordMetadata=folder_pb2.RecordMetadata(recordUid=child_uid)))
    acc['record_links'].append(SyncDown_pb2.RecordLink(
        parentRecordUid=record_uid, childRecordUid=child_uid, recordKey=crypto.encrypt_aes_v2(child_key, record_key)))
    acc['folder_sharing_states'].append(SyncDown_pb2.FolderSharingState(folderUid=folder_uid, shared=True, count=2))
    acc['record_sharing_states'].append(RecordSharingState(recordUid=record_uid, isShared=True))
    nsf_sync.process(p, acc)
    from keepercommander.sync_down import prepare_folder_tree
    prepare_folder_tree(p)
    return utils.base64_url_encode(folder_uid), utils.base64_url_encode(record_uid), utils.base64_url_encode(child_uid)


def test_nsf_round_trip(online, tmp_path):
    conn = _connect(tmp_path)
    folder_uid, record_uid, child_uid = _add_nsf(online)
    assert online.record_cache[record_uid]['source'] == 'nested_share_folder'
    assert online.record_cache[child_uid]['source'] == 'nested_share_folder'      # key came through the record link
    classic = len([r for r in online.record_cache.values() if r.get('source') != 'nested_share_folder'])
    vault_cache.save_vault(online, conn)

    c = conn()
    assert c.execute('select count(*) from StorageRecord').fetchone()[0] == classic     # NSF kept out of classic
    assert c.execute('select count(*) from NSFRecord').fetchone()[0] == 2
    assert c.execute('select count(*) from NSFFolder').fetchone()[0] == 1
    assert c.execute('select count(*) from NSFRecordLink').fetchone()[0] == 1
    db = open(str(tmp_path / 'keeper_commander_db.sqlite'), 'rb').read()
    assert b'NSF record' not in db and b'NSF Folder' not in db

    p = _restore(online, conn)
    for uid in (record_uid, child_uid):
        assert p.record_cache[uid]['source'] == 'nested_share_folder'
        assert p.record_cache[uid]['record_key_unencrypted'] == online.record_cache[uid]['record_key_unencrypted']
        assert vault.KeeperRecord.load(p, uid).title == vault.KeeperRecord.load(online, uid).title
        assert p.meta_data_cache[uid]['owner_account_uid'] == online.meta_data_cache[uid]['owner_account_uid']
        assert p.nested_share_records[uid] == online.nested_share_records[uid]
    assert p.nested_share_folders[folder_uid]['name'] == 'NSF Folder'
    assert p.nested_share_folders[folder_uid]['color'] == 'red'
    assert p.subfolder_cache[folder_uid]['name'] == 'NSF Folder'
    assert p.subfolder_record_cache[folder_uid] == {record_uid, child_uid}
    assert p.nested_share_folder_sharing_states == online.nested_share_folder_sharing_states
    assert p.nested_share_record_sharing_states == online.nested_share_record_sharing_states
    assert p.nested_share_folder_accesses == online.nested_share_folder_accesses
    assert p.nested_share_record_links == online.nested_share_record_links
    assert p.folder_cache.keys() == online.folder_cache.keys()
    # classic data is unaffected
    for uid, rec in online.record_cache.items():
        assert uid in p.record_cache
        assert p.record_cache[uid].get('data_unencrypted') == rec.get('data_unencrypted')


def test_nsf_only_vault_is_detected(online, tmp_path):
    conn = _connect(tmp_path)
    for cache in CACHES:
        getattr(online, cache).clear()
    _add_nsf(online)
    vault_cache.save_vault(online, conn)
    assert vault_cache.has_vault(online, conn)


def test_save_works_without_any_nsf_caches(online, tmp_path):
    # a session that never ran the NSF sync (e.g. NSF disallowed for the account) has none of the NSF attributes
    for attr in [a for a in vars(online) if a.startswith('nested_share_')]:
        delattr(online, attr)
    conn = _connect(tmp_path)
    vault_cache.save_vault(online, conn)
    assert _restore(online, conn).record_cache.keys() == online.record_cache.keys()
