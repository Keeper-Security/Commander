#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2026 Keeper Security Inc.
# Contact: ops@keepersecurity.com
#
"""Persist the vault caches of KeeperParams in the keepersdk SQLite tables, and restore them.

Rows follow the keepersdk conventions (see keepersdk/vault/sync_down.py), so the same database structure is used
whatever the authentication method:

* record, folder, team and shared folder keys that belong to the user are stored wrapped with the account
  ``client_key`` (AES-GCM), ``encrypter_uid`` being the personal scope uid;
* keys wrapped by another object keep the server's ciphertext: shared folder record keys (``encrypter_uid`` =
  shared folder uid), record link keys (``encrypter_uid`` = parent record uid), shared folder folder keys, and
  shared folder keys given through a team (wrapped with the team key, ``encrypter_uid`` = team uid);
* record, folder and shared folder payloads stay encrypted exactly as the server sent them.

Nothing decrypted is written. Restoring only needs ``client_key`` and ``data_key``; record data is decrypted again by
``sync_down.decrypt_vault_caches``.

Not stored: nested share folders, security score data, record rotations and record attachment sizes. The user
settings continuation token is left empty on purpose, so keepersdk never treats these rows as an incremental baseline.
"""

import json
import logging
import sqlite3
from typing import Any, Callable, Dict

from . import vault_types as vt
from . import vault_nsf_cache
from .vault_sqlite import SqliteVaultStorage
from .. import crypto, utils
from ..proto import breachwatch_pb2, record_pb2

_USER_TYPE_USER = vt.SharedFolderUserType.User
_USER_TYPE_TEAM = vt.SharedFolderUserType.Team
_GCM = record_pb2.ENCRYPTED_BY_DATA_KEY_GCM
_NSF_SOURCE = 'nested_share_folder'
_RECORD_TYPE_SCOPE_FACTOR = 1000000     # record_type_cache key = record type id + scope * 1000000

_b64e = utils.base64_url_encode
_b64d = utils.base64_url_decode


class _DeferredCommit:
    """sqlite3 connection that postpones commit(): a whole save becomes one transaction."""

    def __init__(self, connection):
        self._connection = connection

    def commit(self):
        pass

    def __getattr__(self, name):
        return getattr(self._connection, name)


def _wrap(key, wrapping_key):      # type: (bytes, bytes) -> bytes
    return crypto.encrypt_aes_v2(key, wrapping_key)


def _unwrap(data, wrapping_key):   # type: (bytes, bytes) -> bytes
    return crypto.decrypt_aes_v2(data, wrapping_key)


def vault_owner(params):    # type: (Any) -> bytes
    owner = params.account_uid_bytes
    if not isinstance(owner, bytes) or not owner:
        raise ValueError('The account UID is not known')
    return owner


def save_vault(params, get_connection):
    # type: (Any, Callable[[], sqlite3.Connection]) -> None
    """Replace the stored vault of the account with the current (decrypted) caches. All or nothing."""
    client_key = params.client_key
    if not client_key:
        raise ValueError('The client key is not known')
    real = get_connection()
    deferred = _DeferredCommit(real)
    try:
        storage = SqliteVaultStorage(lambda: deferred, vault_owner(params))
        _save(params, storage, client_key)
        real.commit()
    except Exception:
        real.rollback()
        raise


def _save(params, storage, client_key):
    from ..nested_share_folder import sync as nsf_sync
    nsf_sync._ensure_nested_share_folder_attrs(params)      # sessions that never synced NSF data lack the caches
    scope = storage.personal_scope_uid
    storage.clear_classic()

    # Nested share folder entries that sync_down reconstructed into the classic caches belong to the NSF tables.
    records = {uid: r for uid, r in params.record_cache.items() if r.get('source') != _NSF_SOURCE}
    nsf_folders = params.nested_share_folders
    rows = []
    for uid, r in records.items():
        s = vt.StorageRecord()
        s.record_uid = uid
        s.revision = r.get('revision', 0)
        s.version = r.get('version', 0)
        s.modified_time = r.get('client_modified_time', 0)
        s.data = _b64d(r.get('data', ''))
        s.extra = _b64d(r.get('extra', ''))
        s.udata = json.dumps(r['udata']) if r.get('udata') else ''
        s.shared = bool(r.get('shared'))
        rows.append(s)
    storage.records.put_entities(rows)

    # --- record keys
    keys = []
    for uid, md in params.meta_data_cache.items():
        record_key = md.get('record_key_unencrypted')
        if not record_key or uid not in records or 'record_key' not in md:
            continue
        k = vt.StorageRecordKey()
        k.record_uid = uid
        k.encrypter_uid = scope
        k.key_type = vt.StorageKeyType.UserClientKey_AES_GCM
        k.record_key = _wrap(record_key, client_key)
        k.can_edit = bool(md.get('can_edit'))
        k.can_share = bool(md.get('can_share'))
        k.owner = bool(md.get('owner'))
        k.owner_account_uid = md.get('owner_account_uid', '')
        k.expiration_time = md.get('expiration', 0)
        keys.append(k)
    for sf_uid, sf in params.shared_folder_cache.items():
        for sfr in sf.get('records', ()):
            if sfr['record_uid'] not in records or not sfr.get('record_key'):
                continue
            k = vt.StorageRecordKey()
            k.record_uid = sfr['record_uid']
            k.encrypter_uid = sf_uid
            k.key_type = vt.StorageKeyType.SharedFolderKey_AES_Any
            k.record_key = _b64d(sfr['record_key'])
            k.can_edit = bool(sfr.get('can_edit'))
            k.can_share = bool(sfr.get('can_share'))
            k.owner = bool(sfr.get('owner'))
            k.owner_account_uid = sfr.get('owner_account_uid', '')
            k.expiration_time = sfr.get('expiration', 0)
            keys.append(k)
    for child_uid, parents in params.record_link_cache.items():
        if child_uid not in records:
            continue
        for parent_uid, link in parents.items():
            if not link.get('record_key'):
                continue
            k = vt.StorageRecordKey()
            k.record_uid = child_uid
            k.encrypter_uid = parent_uid
            k.key_type = vt.StorageKeyType.RecordKey_AES_GCM
            k.record_key = _b64d(link['record_key'])
            keys.append(k)
    storage.record_keys.put_links(keys)

    # --- non shared data
    rows = []
    for uid, nsd in params.non_shared_data_cache.items():
        s = vt.StorageNonSharedData()
        s.record_uid = uid
        s.data = _b64d(nsd.get('data', ''))
        rows.append(s)
    storage.non_shared_data.put_entities(rows)

    # --- teams
    team_rows = []
    sf_keys = []
    for team_uid, team in params.team_cache.items():
        team_key = team.get('team_key_unencrypted')
        if not team_key:
            continue
        t = vt.StorageTeam()
        t.team_uid = team_uid
        t.name = team.get('name', '')
        t.team_key = _wrap(team_key, client_key)
        t.key_type = vt.StorageKeyType.UserClientKey_AES_GCM
        t.rsa_private_key = _b64d(team.get('team_private_key', ''))
        t.ec_private_key = _b64d(team.get('team_ec_private_key', ''))
        t.restrict_edit = bool(team.get('restrict_edit'))
        t.restrict_share = bool(team.get('restrict_share'))
        t.restrict_view = bool(team.get('restrict_view'))
        team_rows.append(t)
        for tsf in team.get('shared_folder_keys', ()):
            sf_key = tsf.get('shared_folder_key_unencrypted')
            if not sf_key or tsf['shared_folder_uid'] not in params.shared_folder_cache:
                continue
            k = vt.StorageSharedFolderKey()
            k.shared_folder_uid = tsf['shared_folder_uid']
            k.encrypter_uid = team_uid
            k.key_type = vt.StorageKeyType.TeamKey_AES_GCM
            k.shared_folder_key = _wrap(sf_key, team_key)
            sf_keys.append(k)
    storage.teams.put_entities(team_rows)

    # --- shared folders
    sf_rows = []
    permissions = []
    for sf_uid, sf in params.shared_folder_cache.items():
        s = vt.StorageSharedFolder()
        s.shared_folder_uid = sf_uid
        s.revision = sf.get('revision', 0)
        s.name = _b64d(sf.get('name', ''))
        s.data = _b64d(sf.get('data', ''))
        s.default_manage_records = bool(sf.get('default_manage_records'))
        s.default_manage_users = bool(sf.get('default_manage_users'))
        s.default_can_edit = bool(sf.get('default_can_edit'))
        s.default_can_share = bool(sf.get('default_can_share'))
        s.owner_account_uid = sf.get('owner_account_uid', '')
        sf_rows.append(s)
        if sf.get('shared_folder_key') and sf.get('shared_folder_key_unencrypted'):
            k = vt.StorageSharedFolderKey()
            k.shared_folder_uid = sf_uid
            k.encrypter_uid = scope
            k.key_type = vt.StorageKeyType.UserClientKey_AES_GCM
            k.shared_folder_key = _wrap(sf['shared_folder_key_unencrypted'], client_key)
            sf_keys.append(k)
        for u in sf.get('users', ()):
            p = vt.StorageSharedFolderPermission()
            p.shared_folder_uid = sf_uid
            p.user_uid = u['account_uid']
            p.user_type = _USER_TYPE_USER
            p.manage_records = bool(u.get('manage_records'))
            p.manage_users = bool(u.get('manage_users'))
            p.expiration_time = u.get('expiration', 0)
            permissions.append(p)
        for t in sf.get('teams', ()):
            p = vt.StorageSharedFolderPermission()
            p.shared_folder_uid = sf_uid
            p.user_uid = t['team_uid']
            p.user_type = _USER_TYPE_TEAM
            p.manage_records = bool(t.get('manage_records'))
            p.manage_users = bool(t.get('manage_users'))
            p.expiration_time = t.get('expiration', 0)
            permissions.append(p)
    storage.shared_folders.put_entities(sf_rows)
    storage.shared_folder_keys.put_links(sf_keys)
    storage.shared_folder_permissions.put_links(permissions)

    # --- folders
    folder_rows = []
    for uid, f in params.subfolder_cache.items():
        if f.get('source') == _NSF_SOURCE:
            continue
        s = vt.StorageFolder()
        s.folder_type = f.get('type', '')
        s.revision = f.get('revision', 0)
        if s.folder_type == 'user_folder':
            folder_key = f.get('folder_key_unencrypted')
            if not folder_key:
                continue
            s.folder_uid = f['folder_uid']
            s.parent_uid = f.get('parent_uid', '')
            s.folder_key = _wrap(folder_key, client_key)
            s.key_type = vt.StorageKeyType.UserClientKey_AES_GCM
            s.data = _b64d(f.get('data', ''))
        elif s.folder_type == 'shared_folder':
            s.folder_uid = f['shared_folder_uid']
            s.shared_folder_uid = f['shared_folder_uid']
            s.parent_uid = f.get('folder_uid', '')
        elif s.folder_type == 'shared_folder_folder':
            s.folder_uid = f['folder_uid']
            s.shared_folder_uid = f['shared_folder_uid']
            s.parent_uid = f.get('parent_uid') or f['shared_folder_uid']
            s.folder_key = _b64d(f.get('shared_folder_folder_key', ''))
            s.key_type = f.get('key_type', 0)
            s.data = _b64d(f.get('data', ''))
        else:
            continue
        folder_rows.append(s)
    storage.folders.put_entities(folder_rows)

    links = []
    for folder_uid, record_uids in params.subfolder_record_cache.items():
        if folder_uid in nsf_folders:
            continue
        for record_uid in record_uids:
            link = vt.StorageFolderRecord()
            link.folder_uid = folder_uid or scope
            link.record_uid = record_uid
            links.append(link)
    storage.folder_records.put_links(links)

    # --- users
    emails = []
    for account_uid, email in params.user_cache.items():
        e = vt.StorageUserEmail()
        e.account_uid = account_uid
        e.email = email
        emails.append(e)
    storage.user_emails.put_links(emails)

    # --- breach watch
    bw_rows = []
    for uid, bwr in params.breach_watch_records.items():
        s = vt.BreachWatchRecord()
        s.record_uid = uid
        s.data = _b64d(bwr.get('data', ''))
        s.type = breachwatch_pb2.RECORD if bwr.get('type') == 'RECORD' else breachwatch_pb2.ALTERNATE_PASSWORD
        s.revision = bwr.get('revision', 0)
        s.scanned_by_account_uid = bwr.get('scanned_by_account_uid', '')
        bw_rows.append(s)
    storage.breach_watch_records.put_entities(bw_rows)
    sec_rows = []
    for uid, sec in params.breach_watch_security_data.items():
        s = vt.BreachWatchSecurityData()
        s.record_uid = uid
        s.revision = sec.get('revision', 0)
        sec_rows.append(s)
    storage.breach_watch_security_data.put_entities(sec_rows)

    # --- record types
    rt_rows = []
    for type_id, content in (params.record_type_cache or {}).items():
        try:
            name = json.loads(content)['$id']
        except Exception as e:
            logging.debug('Record type %s skipped: %s', type_id, e)
            continue
        s = vt.StorageRecordType()
        s.name = name
        s.id = type_id % _RECORD_TYPE_SCOPE_FACTOR
        s.scope = type_id // _RECORD_TYPE_SCOPE_FACTOR
        s.content = content
        rt_rows.append(s)
    storage.record_types.put_entities(rt_rows)

    vault_nsf_cache.save_nsf(params, storage.nsf)


def has_vault(params, get_connection):    # type: (Any, Callable[[], sqlite3.Connection]) -> bool
    storage = SqliteVaultStorage(get_connection, vault_owner(params))
    return any(next(x.select_all(), None) is not None
               for x in (storage.records, storage.folders, storage.nsf.records, storage.nsf.folders))


def delete_vault(params, get_connection, owner=None):
    # type: (Any, Callable[[], sqlite3.Connection], Any) -> None
    """Remove every stored row of the account (all vault tables, including nested share folders)."""
    SqliteVaultStorage(get_connection, owner or vault_owner(params)).clear()


def load_vault(params, get_connection):
    # type: (Any, Callable[[], sqlite3.Connection]) -> None
    """Rebuild the vault caches of ``params`` from the database and decrypt them. ``params`` must already hold
    ``account_uid_bytes``, ``client_key``, ``data_key`` and the private keys."""
    from .. import sync_down
    from ..params import RecordOwner

    client_key = params.client_key
    data_key = params.data_key
    if not client_key or not data_key:
        raise ValueError('The vault keys are not available')
    storage = SqliteVaultStorage(get_connection, vault_owner(params))
    scope = storage.personal_scope_uid

    def rewrap(key):     # raw cache form of a key held by the user: wrapped with the data key (AES-GCM)
        return _b64e(_wrap(key, data_key))

    params.user_cache.clear()
    for e in storage.user_emails.select_all():
        params.user_cache[e.account_uid] = e.email

    # --- records
    for s in storage.records.select_all():
        r = {
            'record_uid': s.record_uid,
            'revision': s.revision,
            'version': s.version,
            'shared': s.shared,
            'client_modified_time': s.modified_time,
            'data': _b64e(s.data),
            'extra': _b64e(s.extra),
        }
        if s.udata:
            r['udata'] = json.loads(s.udata)
        params.record_cache[s.record_uid] = r
    for s in storage.non_shared_data.select_all():
        params.non_shared_data_cache[s.record_uid] = {'record_uid': s.record_uid, 'data': _b64e(s.data)}

    # --- teams
    teams = {}   # type: Dict[str, bytes]
    for t in storage.teams.select_all():
        try:
            team_key = _unwrap(t.team_key, client_key)
        except Exception as e:
            logging.debug('Team %s key cannot be decrypted: %s', t.team_uid, e)
            continue
        teams[t.team_uid] = team_key
        team = {
            'team_uid': t.team_uid,
            'name': t.name,
            'team_key': rewrap(team_key),
            'team_key_type': _GCM,
            'team_key_unencrypted': team_key,
            'restrict_edit': t.restrict_edit,
            'restrict_share': t.restrict_share,
            'restrict_view': t.restrict_view,
        }
        try:
            if t.rsa_private_key:
                team['team_private_key'] = _b64e(t.rsa_private_key)
                team['team_private_key_unencrypted'] = crypto.decrypt_aes_v1(t.rsa_private_key, team_key)
            if t.ec_private_key:
                team['team_ec_private_key'] = _b64e(t.ec_private_key)
                team['team_ec_private_key_unencrypted'] = crypto.decrypt_aes_v2(t.ec_private_key, team_key)
        except Exception as e:
            logging.debug('Team %s private key cannot be decrypted: %s', t.team_uid, e)
        params.team_cache[t.team_uid] = team

    # --- shared folders
    for s in storage.shared_folders.select_all():
        params.shared_folder_cache[s.shared_folder_uid] = {
            'shared_folder_uid': s.shared_folder_uid,
            'revision': s.revision,
            'name': _b64e(s.name),
            'data': _b64e(s.data),
            'default_manage_records': s.default_manage_records,
            'default_manage_users': s.default_manage_users,
            'default_can_edit': s.default_can_edit,
            'default_can_share': s.default_can_share,
            'owner_account_uid': s.owner_account_uid,
        }
    for k in storage.shared_folder_keys.select_all():
        sf = params.shared_folder_cache.get(k.shared_folder_uid)
        if sf is None:
            continue
        try:
            if k.encrypter_uid == scope:
                sf_key = _unwrap(k.shared_folder_key, client_key)
                sf['shared_folder_key'] = rewrap(sf_key)
                sf['key_type'] = _GCM
                sf['shared_folder_key_unencrypted'] = sf_key
            elif k.encrypter_uid in teams:
                team = params.team_cache[k.encrypter_uid]
                sf_key = _unwrap(k.shared_folder_key, teams[k.encrypter_uid])
                team.setdefault('shared_folder_keys', []).append({
                    'shared_folder_uid': k.shared_folder_uid,
                    'shared_folder_key': _b64e(k.shared_folder_key),
                    'key_type': _GCM,
                    'shared_folder_key_unencrypted': sf_key,
                })
        except Exception as e:
            logging.debug('Shared folder %s key cannot be decrypted: %s', k.shared_folder_uid, e)
    for p in storage.shared_folder_permissions.select_all():
        sf = params.shared_folder_cache.get(p.shared_folder_uid)
        if sf is None:
            continue
        if p.user_type == _USER_TYPE_TEAM:
            team_entry = {'team_uid': p.user_uid, 'name': '', 'manage_records': p.manage_records,
                          'manage_users': p.manage_users}
            team = params.team_cache.get(p.user_uid)
            if team:
                team_entry['name'] = team.get('name', '')
            if p.expiration_time > 0:
                team_entry['expiration'] = p.expiration_time
            sf.setdefault('teams', []).append(team_entry)
        else:
            user_entry = {'username': params.user_cache.get(p.user_uid, ''), 'account_uid': p.user_uid,
                          'manage_records': p.manage_records, 'manage_users': p.manage_users}
            if p.expiration_time > 0:
                user_entry['expiration'] = p.expiration_time
            sf.setdefault('users', []).append(user_entry)

    # --- record keys
    for k in storage.record_keys.select_all():
        if k.encrypter_uid == scope:
            try:
                record_key = _unwrap(k.record_key, client_key)
            except Exception as e:
                logging.debug('Record %s key cannot be decrypted: %s', k.record_uid, e)
                continue
            md = {
                'record_uid': k.record_uid,
                'owner': k.owner,
                'can_edit': k.can_edit,
                'can_share': k.can_share,
                'record_key': rewrap(record_key),
                'record_key_type': _GCM,
                'record_key_unencrypted': record_key,
                'owner_account_uid': k.owner_account_uid,
            }
            if k.expiration_time > 0:
                md['expiration'] = k.expiration_time
            params.meta_data_cache[k.record_uid] = md
            params.record_owner_cache[k.record_uid] = RecordOwner(k.owner, k.owner_account_uid)
        elif k.key_type == vt.StorageKeyType.RecordKey_AES_GCM:
            params.record_link_cache.setdefault(k.record_uid, {})[k.encrypter_uid] = {
                'child_uid': k.record_uid,
                'parent_uid': k.encrypter_uid,
                'record_key': _b64e(k.record_key),
            }
        else:
            sf = params.shared_folder_cache.get(k.encrypter_uid)
            if sf is None:
                continue
            sfr = {
                'record_uid': k.record_uid,
                'record_key': _b64e(k.record_key),
                'can_share': k.can_share,
                'can_edit': k.can_edit,
                'owner': k.owner,
                'owner_account_uid': k.owner_account_uid,
            }
            if k.expiration_time > 0:
                sfr['expiration'] = k.expiration_time
            sf.setdefault('records', []).append(sfr)
            params.record_owner_cache[k.record_uid] = RecordOwner(k.owner, k.owner_account_uid)

    # --- folders
    for f in storage.folders.select_all():
        if f.folder_type == 'user_folder':
            try:
                folder_key = _unwrap(f.folder_key, client_key)
            except Exception as e:
                logging.debug('Folder %s key cannot be decrypted: %s', f.folder_uid, e)
                continue
            o = {
                'folder_uid': f.folder_uid,
                'user_folder_key': rewrap(folder_key),
                'key_type': _GCM,
                'revision': f.revision,
                'type': 'user_folder',
                'data': _b64e(f.data),
                'folder_key_unencrypted': folder_key,
            }
            if f.parent_uid:
                o['parent_uid'] = f.parent_uid
            params.subfolder_cache[f.folder_uid] = o
        elif f.folder_type == 'shared_folder':
            o = {'shared_folder_uid': f.shared_folder_uid, 'revision': f.revision, 'type': 'shared_folder'}
            if f.parent_uid:
                o['folder_uid'] = f.parent_uid
            params.subfolder_cache[f.shared_folder_uid] = o
        elif f.folder_type == 'shared_folder_folder':
            o = {
                'shared_folder_uid': f.shared_folder_uid,
                'folder_uid': f.folder_uid,
                'revision': f.revision,
                'shared_folder_folder_key': _b64e(f.folder_key),
                'key_type': f.key_type,
                'type': 'shared_folder_folder',
                'data': _b64e(f.data),
            }
            if f.parent_uid and f.parent_uid != f.shared_folder_uid:
                o['parent_uid'] = f.parent_uid
            params.subfolder_cache[f.folder_uid] = o
    for fr in storage.folder_records.select_all():
        folder_uid = '' if fr.folder_uid == scope else fr.folder_uid
        params.subfolder_record_cache.setdefault(folder_uid, set()).add(fr.record_uid)

    # --- record types
    record_types = {}
    for rt in storage.record_types.select_all():
        record_types[rt.id + rt.scope * _RECORD_TYPE_SCOPE_FACTOR] = rt.content
    if record_types:
        params.record_type_cache = record_types

    nsf_restored = vault_nsf_cache.load_nsf(params, storage.nsf)
    sync_down.decrypt_vault_caches(params, nsf_restored=nsf_restored)

    # --- breach watch (needs the decrypted record keys)
    for s in storage.breach_watch_security_data.select_all():
        params.breach_watch_security_data[s.record_uid] = {'revision': s.revision}
    for s in storage.breach_watch_records.select_all():
        record = params.record_cache.get(s.record_uid)
        if not record or 'record_key_unencrypted' not in record:
            continue
        bwr = {
            'record_uid': s.record_uid,
            'data': _b64e(s.data),
            'type': 'RECORD' if s.type == breachwatch_pb2.RECORD else 'ALTERNATE_PASSWORD',
            'revision': s.revision,
            'scanned_by_account_uid': s.scanned_by_account_uid,
        }
        scanned_by = params.user_cache.get(s.scanned_by_account_uid)
        if scanned_by:
            bwr['scanned_by'] = scanned_by
        if s.data:
            try:
                from google.protobuf import json_format
                from ..proto import client_pb2
                data_obj = client_pb2.BreachWatchData()
                data_obj.ParseFromString(crypto.decrypt_aes_v2(s.data, record['record_key_unencrypted']))
                bwr['data_unencrypted'] = json_format.MessageToDict(data_obj)
            except Exception as e:
                logging.debug('Breach watch data of %s cannot be decrypted: %s', s.record_uid, e)
        params.breach_watch_records[s.record_uid] = bwr
