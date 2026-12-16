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
"""Nested share folder (NSF) caches of KeeperParams <-> the keepersdk NSF SQLite tables.

Like keepersdk (vault/nsf_sync.py) the rows hold what the server sent: ids and ciphertext as url-safe base64 of
the wire bytes. Nothing decrypted is stored. On load the caches are rebuilt and
``nested_share_folder.sync.decrypt_restored`` derives keys and decrypts again.

Data without a table of its own goes to ``NSFListChunk`` rows: ``rawDagData`` (same group as keepersdk) and the
``commander.*`` groups below.
"""

import json
import logging
from typing import Any, Dict, List

from . import nsf_types as nsf
from .. import utils

CHUNK_RAW_DAG = 'rawDagData'
CHUNK_RECORD_DATA_USER = 'commander.recordDataUser'
CHUNK_DENIED_FOLDER_ACCESS = 'commander.deniedFolderAccess'
CHUNK_STANDALONE_RECORD_KEYS = 'commander.standaloneRecordKeys'

_b64e = utils.base64_url_encode
_b64d = utils.base64_url_decode


def _enc(value):    # type: (Any) -> str
    return _b64e(value) if value else ''


def _chunks(group, items):    # type: (str, List[Any]) -> List[nsf.NSFListChunk]
    return [nsf.NSFListChunk(chunk_group=group, chunk_key='{0:010d}'.format(i), payload_json=json.dumps(it))
            for i, it in enumerate(items)]


def save_nsf(params, storage):
    """Replace the stored NSF rows with the current caches. ``storage`` is a SqliteNSFStorage."""
    from ..nested_share_folder import sync as nsf_sync
    nsf_sync._ensure_nested_share_folder_attrs(params)      # sessions that never synced NSF data lack the caches
    storage.clear_all()

    storage.folders.put_entities([nsf.NSFFolder(
        folder_uid=uid,
        parent_uid=f.get('parent_uid') or '',
        data=_enc(f.get('data')),
        folder_type=int(f.get('folder_type') or 0),
        inherit_user_permissions=int(f.get('inherit_user_permissions') or 0),
        folder_key=_enc(f.get('folder_key')),
        owner_account_uid=f.get('owner_account_uid', ''),
        owner_username=f.get('owner_username', ''),
        date_created=f.get('date_created', 0),
        last_modified=f.get('last_modified', 0),
    ) for uid, f in params.nested_share_folders.items()])

    storage.folder_keys.put_links([nsf.NSFFolderKey(
        folder_uid=fk['folder_uid'],
        parent_uid=fk.get('parent_uid') or '',
        folder_key=_enc(fk.get('encrypted_key')),
        encrypted_by=int(fk.get('key_type') or 0),
    ) for keys in params.nested_share_folder_keys.values() for fk in keys])

    accesses = []
    for fas in params.nested_share_folder_accesses.values():
        for fa in fas:
            key = fa.get('folder_key') or {}
            accesses.append(nsf.NSFFolderAccess(
                folder_uid=fa['folder_uid'],
                access_type_uid=fa['access_type_uid'],
                access_type=int(fa.get('access_type') or 0),
                access_role_type=int(fa.get('access_role_type') or 0),
                folder_key_encrypted=_enc(key.get('encrypted_key')),
                folder_key_type=int(key.get('encrypted_key_type') or 0),
                inherited=bool(fa.get('inherited')),
                hidden=bool(fa.get('hidden')),
                denied_access=bool(fa.get('denied_access')),
                permissions_json=json.dumps(fa['permissions']) if fa.get('permissions') else '',
                tla_properties_json=json.dumps(fa['tla_properties']) if fa.get('tla_properties') else '',
                date_created=fa.get('date_created', 0),
                last_modified=fa.get('last_modified', 0),
            ))
    storage.folder_accesses.put_links(accesses)

    storage.folder_records.put_links([nsf.NSFFolderRecord(folder_uid=folder_uid, record_uid=record_uid)
                                     for folder_uid, uids in params.nested_share_folder_records.items()
                                     for record_uid in uids])
    storage.folder_sharing_states.put_entities([nsf.NSFFolderSharingState(
        folder_uid=uid, shared=bool(s.get('shared')), count=int(s.get('count') or 0)
    ) for uid, s in params.nested_share_folder_sharing_states.items()])

    # --- records
    storage.records.put_entities([nsf.NSFRecord(
        record_uid=uid,
        revision=r.get('revision', 0),
        version=r.get('version', 0),
        shared=bool(r.get('shared')),
        client_modified_time=r.get('client_modified_time', 0),
        file_size=r.get('file_size', 0),
        thumbnail_size=r.get('thumbnail_size', 0),
        data=_enc((params.nested_share_record_data.get(uid) or {}).get('data')),
    ) for uid, r in params.nested_share_records.items()])

    record_keys = []
    standalone = []
    for uid, keys in params.nested_share_record_keys.items():
        for rk in keys:
            if rk.get('source') == 'record_link':
                continue        # derived from the record links on load
            if rk.get('folder_uid'):
                record_keys.append(nsf.NSFRecordKey(
                    record_uid=uid,
                    folder_uid=rk['folder_uid'],
                    record_key=_enc(rk.get('record_key')),
                    record_key_type=int(rk.get('encrypted_key_type') or 0),
                    folder_key_encryption_type=int(rk.get('folder_key_encryption_type') or 0),
                ))
            else:
                standalone.append({'record_uid': uid, 'user_uid': rk.get('user_uid'),
                                   'record_key': _enc(rk.get('record_key')),
                                   'encrypted_key_type': int(rk.get('encrypted_key_type') or 0)})
    storage.record_keys.put_links(record_keys)

    record_accesses = []
    for ras in params.nested_share_record_accesses.values():
        for ra in ras:
            record_accesses.append(nsf.NSFRecordAccess(
                record_uid=ra['record_uid'],
                access_type_uid=ra['access_uid'],
                access_type=int(ra.get('access_type') or 0),
                access_role_type=int(ra.get('access_role_type') or 0),
                owner=bool(ra.get('owner')),
                inherited=bool(ra.get('inherited')),
                hidden=bool(ra.get('hidden')),
                denied_access=bool(ra.get('denied_access')),
                can_view_title=bool(ra.get('can_view_title')),
                can_edit=bool(ra.get('can_edit')),
                can_view=bool(ra.get('can_view')),
                can_list_access=bool(ra.get('can_list_access')),
                can_update_access=bool(ra.get('can_update_access')),
                can_delete=bool(ra.get('can_delete')),
                can_change_ownership=bool(ra.get('can_change_ownership')),
                can_request_access=bool(ra.get('can_request_access')),
                can_approve_access=bool(ra.get('can_approve_access')),
                date_created=ra.get('date_created', 0),
                last_modified=ra.get('last_modified', 0),
                tla_properties_json=json.dumps(ra['tla_properties']) if ra.get('tla_properties') else '',
            ))
    storage.record_accesses.put_links(record_accesses)

    storage.record_sharing_states.put_entities([nsf.NSFRecordSharingState(
        record_uid=uid,
        is_directly_shared=bool(s.get('is_directly_shared')),
        is_indirectly_shared=bool(s.get('is_indirectly_shared')),
        is_shared=bool(s.get('is_shared')),
    ) for uid, s in params.nested_share_record_sharing_states.items()])

    storage.record_links.put_links([nsf.NSFRecordLink(
        parent_record_uid=link.get('parent_uid') or '',
        child_record_uid=child_uid,
        record_key=_enc(link.get('record_key')),
    ) for child_uid, links in params.nested_share_record_links.items() for link in links])

    # --- data without a table
    chunks = _chunks(CHUNK_RAW_DAG, params.nested_share_raw_dag_data)
    chunks += _chunks(CHUNK_RECORD_DATA_USER, [
        {'record_uid': uid, 'account_uid': rd['user_account_uid'], 'username': rd.get('user_username', '')}
        for uid, rd in params.nested_share_record_data.items() if rd.get('user_account_uid')])
    chunks += _chunks(CHUNK_DENIED_FOLDER_ACCESS, [
        {'folder_uid': folder_uid, 'actor_uid': actor_uid, 'access_type': d.get('access_type'),
         'folder_denied': bool((params.nested_share_folders.get(folder_uid) or {}).get('denied'))}
        for folder_uid, actors in params.nested_share_folder_denied_accesses.items()
        for actor_uid, d in actors.items()])
    chunks += _chunks(CHUNK_STANDALONE_RECORD_KEYS, standalone)
    storage.list_chunks.put_links(chunks)


def _chunk_items(storage, group):    # type: (Any, str) -> List[Any]
    items = []
    for chunk in sorted(storage.list_chunks.get_links_for_subject(group), key=lambda x: x.chunk_key):
        try:
            items.append(json.loads(chunk.payload_json))
        except Exception as e:
            logging.debug('NSF chunk %s/%s skipped: %s', group, chunk.chunk_key, e)
    return items


def load_nsf(params, storage):
    """Rebuild the NSF caches from the stored rows. Returns True when there was NSF data."""
    from ..nested_share_folder import sync as nsf_sync
    nsf_sync._ensure_nested_share_folder_attrs(params)
    found = False

    for f in storage.folders.select_all():
        found = True
        o = {
            'folder_uid': f.folder_uid,
            'folder_type': f.folder_type,
            'parent_uid': f.parent_uid or None,
            'data': _b64d(f.data),
            'inherit_user_permissions': f.inherit_user_permissions,
        }
        if f.folder_key:
            o['folder_key'] = _b64d(f.folder_key)
        if f.date_created:
            o['date_created'] = f.date_created
        if f.last_modified:
            o['last_modified'] = f.last_modified
        if f.owner_account_uid:
            o['owner_account_uid'] = f.owner_account_uid
            o['owner_username'] = f.owner_username
        params.nested_share_folders[f.folder_uid] = o

    for fk in storage.folder_keys.select_all():
        params.nested_share_folder_keys.setdefault(fk.folder_uid, []).append({
            'folder_uid': fk.folder_uid,
            'parent_uid': fk.parent_uid or None,
            'encrypted_key': _b64d(fk.folder_key),
            'key_type': fk.encrypted_by,
        })

    for fa in storage.folder_accesses.select_all():
        o = {
            'folder_uid': fa.folder_uid,
            'access_type_uid': fa.access_type_uid,
            'access_type': fa.access_type,
            'access_role_type': fa.access_role_type,
            'inherited': fa.inherited,
            'hidden': fa.hidden,
            'denied_access': fa.denied_access,
            'date_created': fa.date_created,
            'last_modified': fa.last_modified,
        }
        username = params.user_cache.get(fa.access_type_uid)
        if username:
            o['username'] = username
        if fa.folder_key_encrypted or fa.folder_key_type:
            o['folder_key'] = {'encrypted_key': _b64d(fa.folder_key_encrypted),
                               'encrypted_key_type': fa.folder_key_type}
        if fa.tla_properties_json:
            o['tla_properties'] = json.loads(fa.tla_properties_json)
        if fa.permissions_json:
            o['permissions'] = json.loads(fa.permissions_json)
        params.nested_share_folder_accesses.setdefault(fa.folder_uid, []).append(o)

    for fr in storage.folder_records.select_all():
        params.nested_share_folder_records.setdefault(fr.folder_uid, set()).add(fr.record_uid)
    for s in storage.folder_sharing_states.select_all():
        params.nested_share_folder_sharing_states[s.folder_uid] = {'shared': s.shared, 'count': s.count}

    for r in storage.records.select_all():
        found = True
        o = {
            'record_uid': r.record_uid,
            'revision': r.revision,
            'version': r.version,
            'shared': r.shared,
            'client_modified_time': r.client_modified_time,
        }
        if r.file_size:
            o['file_size'] = r.file_size
        if r.thumbnail_size:
            o['thumbnail_size'] = r.thumbnail_size
        params.nested_share_records[r.record_uid] = o
        if r.data:
            params.nested_share_record_data[r.record_uid] = {'record_uid': r.record_uid, 'data': _b64d(r.data)}
    for item in _chunk_items(storage, CHUNK_RECORD_DATA_USER):
        rd = params.nested_share_record_data.get(item['record_uid'])
        if rd is not None:
            rd['user_account_uid'] = item['account_uid']
            rd['user_username'] = item.get('username', '')

    # record keys: standalone first, then the ones carried by record links, then the folder ones (the order
    # nested_share_folder.sync used when it filled the cache)
    for item in _chunk_items(storage, CHUNK_STANDALONE_RECORD_KEYS):
        params.nested_share_record_keys.setdefault(item['record_uid'], []).append({
            'record_uid': item['record_uid'],
            'user_uid': item.get('user_uid'),
            'record_key': _b64d(item.get('record_key', '')),
            'encrypted_key_type': item.get('encrypted_key_type', 0),
        })
    from ..proto import folder_pb2
    for link in storage.record_links.select_all():
        record_key = _b64d(link.record_key)
        parent_uid = link.parent_record_uid or None
        params.nested_share_record_links.setdefault(link.child_record_uid, []).append({
            'record_uid': link.child_record_uid, 'parent_uid': parent_uid, 'record_key': record_key})
        if record_key:
            params.nested_share_record_keys.setdefault(link.child_record_uid, []).append({
                'record_uid': link.child_record_uid,
                'parent_uid': parent_uid,
                'record_key': record_key,
                'encrypted_key_type': folder_pb2.encrypted_by_data_key_gcm,
                'source': 'record_link',
            })
    for rk in storage.record_keys.select_all():
        params.nested_share_record_keys.setdefault(rk.record_uid, []).append({
            'record_uid': rk.record_uid,
            'folder_uid': rk.folder_uid,
            'record_key': _b64d(rk.record_key),
            'encrypted_key_type': rk.record_key_type,
            'folder_key_encryption_type': rk.folder_key_encryption_type,
        })

    for ra in storage.record_accesses.select_all():
        o = {
            'record_uid': ra.record_uid,
            'access_uid': ra.access_type_uid,
            'access_type': ra.access_type,
            'access_role_type': ra.access_role_type,
            'owner': ra.owner,
            'inherited': ra.inherited,
            'hidden': ra.hidden,
            'denied_access': ra.denied_access,
            'can_view_title': ra.can_view_title,
            'can_edit': ra.can_edit,
            'can_view': ra.can_view,
            'can_list_access': ra.can_list_access,
            'can_update_access': ra.can_update_access,
            'can_delete': ra.can_delete,
            'can_change_ownership': ra.can_change_ownership,
            'can_request_access': ra.can_request_access,
            'can_approve_access': ra.can_approve_access,
            'date_created': ra.date_created,
            'last_modified': ra.last_modified,
        }
        username = params.user_cache.get(ra.access_type_uid)
        if username:
            o['username'] = username
        if ra.tla_properties_json:
            o['tla_properties'] = json.loads(ra.tla_properties_json)
        params.nested_share_record_accesses.setdefault(ra.record_uid, []).append(o)

    for s in storage.record_sharing_states.select_all():
        params.nested_share_record_sharing_states[s.record_uid] = {
            'record_uid': s.record_uid,
            'is_directly_shared': s.is_directly_shared,
            'is_indirectly_shared': s.is_indirectly_shared,
            'is_shared': s.is_shared,
        }

    for item in _chunk_items(storage, CHUNK_DENIED_FOLDER_ACCESS):
        nsf_sync._remember_denied_folder_access(params, item['folder_uid'], item['actor_uid'], item.get('access_type'))
        if item.get('folder_denied') and item['folder_uid'] in params.nested_share_folders:
            params.nested_share_folders[item['folder_uid']]['denied'] = True
    params.nested_share_raw_dag_data.extend(_chunk_items(storage, CHUNK_RAW_DAG))
    return found
