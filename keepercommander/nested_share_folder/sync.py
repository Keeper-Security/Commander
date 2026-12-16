import json
import logging
from typing import List, Dict, Optional

import google

from .. import utils, crypto
from ..params import RecordOwner, KeeperParams
from ..proto import folder_pb2, record_pb2


def _ensure_nested_share_folder_attrs(params):
    """Ensure Nested Share Folder caches exist on params, even for older sessions."""
    if params is None:
        return
    if not hasattr(params, 'nested_share_folders'):
        params.nested_share_folders = {}
    if not hasattr(params, 'nested_share_folder_keys'):
        params.nested_share_folder_keys = {}
    if not hasattr(params, 'nested_share_folder_accesses'):
        params.nested_share_folder_accesses = {}
    if not hasattr(params, 'nested_share_folder_denied_accesses'):
        # {folder_uid: {actor_uid: {...}}} - accessors whose inherited access
        # was denied on this folder. Denied rows are hidden from the participant
        # list, but the share command needs to know they exist so that a re-add
        # becomes folderAccessRemoves (denial) followed by folderAccessAdds.
        params.nested_share_folder_denied_accesses = {}
    if not hasattr(params, 'nested_share_records'):
        params.nested_share_records = {}
    if not hasattr(params, 'nested_share_record_data'):
        params.nested_share_record_data = {}
    if not hasattr(params, 'nested_share_record_keys'):
        params.nested_share_record_keys = {}
    if not hasattr(params, 'nested_share_record_accesses'):
        params.nested_share_record_accesses = {}
    if not hasattr(params, 'nested_share_folder_records'):
        params.nested_share_folder_records = {}
    if not hasattr(params, 'nested_share_folder_sharing_states'):
        params.nested_share_folder_sharing_states = {}
    if not hasattr(params, 'nested_share_record_sharing_states'):
        params.nested_share_record_sharing_states = {}
    if not hasattr(params, 'nested_share_record_links'):
        params.nested_share_record_links = {}
    if not hasattr(params, 'nested_share_raw_dag_data'):
        params.nested_share_raw_dag_data = []
    if not hasattr(params, 'nested_share_folder_share_cache'):
        params.nested_share_folder_share_cache = {}
    if not hasattr(params, 'nested_share_record_share_cache'):
        params.nested_share_record_share_cache = {}


def create_accumulator():
    return {
        'folders': [],
        'folder_keys': [],
        'folder_accesses': [],
        'revoked_folder_accesses': [],
        'denied_folder_accesses': [],
        'record_data': [],
        'record_keys': [],
        'record_accesses': [],
        'revoked_record_accesses': [],
        'records': [],
        'folder_records': [],
        'removed_folders': [],
        'removed_folder_records': [],
        'users': [],
        'folder_sharing_states': [],
        'record_sharing_states': [],
        'record_links': [],
        'removed_record_links': [],
        'record_rotations': [],
        'raw_dag_data': [],
    }


def clear_caches(params):
    _ensure_nested_share_folder_attrs(params)
    params.nested_share_folders.clear()
    params.nested_share_folder_keys.clear()
    params.nested_share_folder_accesses.clear()
    params.nested_share_folder_denied_accesses.clear()
    params.nested_share_records.clear()
    params.nested_share_record_data.clear()
    params.nested_share_record_keys.clear()
    params.nested_share_record_accesses.clear()
    params.nested_share_folder_records.clear()
    params.nested_share_folder_sharing_states.clear()
    params.nested_share_record_sharing_states.clear()
    params.nested_share_record_links.clear()
    params.nested_share_raw_dag_data.clear()
    if hasattr(params, 'nested_share_folder_share_cache'):
        params.nested_share_folder_share_cache.clear()
    if hasattr(params, 'nested_share_record_share_cache'):
        params.nested_share_record_share_cache.clear()
    # nested_share_folder_trashed_folders is intentionally NOT cleared here.
    # The server keeps sending trashed folders in every sync_down response
    # (including full/CLEAR syncs), so the trashed-UID filter must survive
    # cache clears. The set is persisted to disk and reloaded on session start.


def collect_from_response(acc, response, resp_bw_recs, resp_sec_data_recs, resp_sec_scores, record_rotation_items):
    if not response.HasField('keeperDriveData'):
        return
    nsf_data = response.keeperDriveData
    if len(nsf_data.folders) > 0:
        acc['folders'].extend(nsf_data.folders)
    if len(nsf_data.folderKeys) > 0:
        acc['folder_keys'].extend(nsf_data.folderKeys)
    if len(nsf_data.folderAccesses) > 0:
        acc['folder_accesses'].extend(nsf_data.folderAccesses)
    if len(nsf_data.revokedFolderAccesses) > 0:
        acc['revoked_folder_accesses'].extend(nsf_data.revokedFolderAccesses)
    dfa_attr = getattr(nsf_data, 'deniedFolderAccesses', None)
    if dfa_attr:
        acc['denied_folder_accesses'].extend(dfa_attr)
    if len(nsf_data.recordData) > 0:
        acc['record_data'].extend(nsf_data.recordData)
    # recordKeys does not exist as a top-level field in Nested Share FolderData;
    # record keys are embedded in folderRecords[].recordMetadata.encryptedRecordKey
    # and are extracted during _process_nested_share_folder_sync. Use getattr defensively
    # so that if the field is ever added to the proto it is collected automatically.
    rk_attr = getattr(nsf_data, 'recordKeys', None)
    if rk_attr:
        acc['record_keys'].extend(rk_attr)
    if len(nsf_data.recordAccesses) > 0:
        acc['record_accesses'].extend(nsf_data.recordAccesses)
    if len(nsf_data.revokedRecordAccesses) > 0:
        acc['revoked_record_accesses'].extend(nsf_data.revokedRecordAccesses)
    if len(nsf_data.records) > 0:
        acc['records'].extend(nsf_data.records)
    if len(nsf_data.folderRecords) > 0:
        acc['folder_records'].extend(nsf_data.folderRecords)
    if len(nsf_data.removedFolders) > 0:
        acc['removed_folders'].extend(nsf_data.removedFolders)
    if len(nsf_data.removedFolderRecords) > 0:
        acc['removed_folder_records'].extend(nsf_data.removedFolderRecords)

    users_attr = getattr(nsf_data, 'users', None)
    if users_attr:
        acc['users'].extend(users_attr)
    fss_attr = getattr(nsf_data, 'folderSharingState', None)
    if fss_attr:
        acc['folder_sharing_states'].extend(fss_attr)
    rss_attr = getattr(nsf_data, 'recordSharingStates', None)
    if rss_attr:
        acc['record_sharing_states'].extend(rss_attr)
    rl_attr = getattr(nsf_data, 'recordLinks', None)
    if rl_attr:
        acc['record_links'].extend(rl_attr)
    rrl_attr = getattr(nsf_data, 'removedRecordLinks', None)
    if rrl_attr:
        acc['removed_record_links'].extend(rrl_attr)
    rrd_attr = getattr(nsf_data, 'recordRotationData', None)
    if rrd_attr:
        acc['record_rotations'].extend(rrd_attr)
    dag_attr = getattr(nsf_data, 'rawDagData', None)
    if dag_attr:
        acc['raw_dag_data'].extend(dag_attr)
    bw_attr = getattr(nsf_data, 'breachWatchRecords', None)
    if bw_attr:
        resp_bw_recs.extend(bw_attr)
    bws_attr = getattr(nsf_data, 'breachWatchSecurityData', None)
    if bws_attr:
        resp_sec_data_recs.extend(bws_attr)
    ssd_attr = getattr(nsf_data, 'securityScoreData', None)
    if ssd_attr:
        resp_sec_scores.extend(ssd_attr)
    if acc['record_rotations']:
        record_rotation_items.extend(acc['record_rotations'])


def has_data(acc):
    return any(len(v) > 0 for v in acc.values())


def process(params, acc):
    if not has_data(acc):
        return
    _ensure_nested_share_folder_attrs(params)

    _process_nested_share_folder_sync(params, acc)


def _process_nested_share_folder_sync(params, acc):
    """Process Nested Share Folder atomic sync objects and store in caches.
    """
    folders = acc.get('folders') or []
    folder_keys = acc.get('folder_keys') or []
    folder_accesses = acc.get('folder_accesses') or []
    revoked_folder_accesses = acc.get('revoked_folder_accesses') or []
    denied_folder_accesses = acc.get('denied_folder_accesses') or []
    records = acc.get('records') or []
    record_data_list = acc.get('record_data') or []
    record_keys = acc.get('record_keys') or []
    record_accesses = acc.get('record_accesses') or []
    revoked_record_accesses = acc.get('revoked_record_accesses') or []
    folder_records = acc.get('folder_records') or []
    removed_folders = acc.get('removed_folders') or []
    removed_folder_records = acc.get('removed_folder_records') or []
    users = acc.get('users') or []
    folder_sharing_states = acc.get('folder_sharing_states') or []
    record_sharing_states = acc.get('record_sharing_states') or []
    record_links = acc.get('record_links') or []
    removed_record_links = acc.get('removed_record_links') or []
    raw_dag_data = acc.get('raw_dag_data') or []
    record_rotations = acc.get('record_rotations') or []

    _process_users(params, users)
    _process_folders(params, folders)
    _process_folder_keys(params, folder_keys)
    _process_folder_accesses(params, folder_accesses)
    _process_revoked_folder_accesses(params, revoked_folder_accesses)
    _process_denied_folder_accesses(params, denied_folder_accesses)
    _process_folder_sharing_states(params, folder_sharing_states)

    _process_records(params, records)
    _process_record_data(params, record_data_list)
    _process_record_keys(params, record_keys)
    _process_record_accesses(params, record_accesses)
    _process_revoked_record_accesses(params, revoked_record_accesses)
    _process_record_sharing_states(params, record_sharing_states)
    _process_record_rotations(params, record_rotations)

    _process_record_links(params, record_links)
    _process_removed_record_links(params, removed_record_links)

    _process_folder_records(params, folder_records)
    _process_removed_folder_records(params, removed_folder_records)

    _process_removed_folders(params, removed_folders)
    _purge_orphaned_records(params)
    _process_raw_dag_data(params, raw_dag_data)

    _decrypt_nested_share_folder_keys(params)
    _reconstruct_nested_share_folder_entities(params)



def decrypt_restored(params):
    """Derive keys and decrypt NSF caches that were restored from the local database (offline vault).

    Same steps as the end of ``process``; the caches already hold the raw data, so there is nothing to accumulate.
    """
    _ensure_nested_share_folder_attrs(params)
    _purge_orphaned_records(params)
    _decrypt_nested_share_folder_keys(params)
    _reconstruct_nested_share_folder_entities(params)


def _process_users(params, users):
    """Populate ``params.user_cache`` from Nested Share Folder ``Users`` records."""
    for user in users:
        account_uid = utils.base64_url_encode(user.accountUid)
        params.user_cache[account_uid] = user.username


def _process_record_rotations(params, record_rotations):
    """Fold NSF ``recordRotationData`` into ``params.record_rotation_cache``."""
    from .. import vault_extensions
    for rr in record_rotations:
        vault_extensions.cache_record_rotation(params, rr)


def _process_folders(params, folders):
    """Store base folder objects (encrypted; keys/data decrypted later)."""
    for folder_data in folders:
        folder_uid = utils.base64_url_encode(folder_data.folderUid)
        folder_obj = {
            'folder_uid': folder_uid,
            'folder_type': folder_data.type if folder_data.type else 0,
            'parent_uid': utils.base64_url_encode(folder_data.parentUid) if folder_data.parentUid else None,
            'data': folder_data.data,
            'inherit_user_permissions': folder_data.inheritUserPermissions if folder_data.inheritUserPermissions else 0,
        }
        if folder_data.folderKey:
            folder_obj['folder_key'] = folder_data.folderKey
        if folder_data.dateCreated:
            folder_obj['date_created'] = folder_data.dateCreated
        if folder_data.lastModified:
            folder_obj['last_modified'] = folder_data.lastModified
        if folder_data.HasField('ownerInfo'):
            folder_obj['owner_account_uid'] = utils.base64_url_encode(folder_data.ownerInfo.accountUid)
            folder_obj['owner_username'] = folder_data.ownerInfo.username
        params.nested_share_folders[folder_uid] = folder_obj


def _process_folder_keys(params, folder_keys):
    """Store encrypted folder keys grouped by folder UID."""
    for fk in folder_keys:
        folder_uid = utils.base64_url_encode(fk.folderUid)
        if folder_uid not in params.nested_share_folder_keys:
            params.nested_share_folder_keys[folder_uid] = []
        params.nested_share_folder_keys[folder_uid].append({
            'folder_uid': folder_uid,
            'parent_uid': utils.base64_url_encode(fk.parentUid) if fk.parentUid else None,
            'encrypted_key': fk.folderKey,
            'key_type': fk.encryptedBy,
        })


def _process_folder_accesses(params, folder_accesses):
    """Store folder access entries grouped by folder UID."""
    for fa in folder_accesses:
        folder_uid = utils.base64_url_encode(fa.folderUid)
        if folder_uid not in params.nested_share_folder_accesses:
            params.nested_share_folder_accesses[folder_uid] = []
        access_uid = utils.base64_url_encode(fa.accessTypeUid)
        username = params.user_cache.get(access_uid) if hasattr(params, 'user_cache') else None
        fa_obj = {
            'folder_uid': folder_uid,
            'access_type_uid': access_uid,
            'access_type': fa.accessType,
            'access_role_type': fa.accessRoleType if fa.accessRoleType else 0,
            'inherited': fa.inherited if fa.inherited else False,
            'hidden': fa.hidden if fa.hidden else False,
            'denied_access': bool(getattr(fa, 'deniedAccess', False)),
            'date_created': fa.dateCreated if fa.dateCreated else 0,
            'last_modified': fa.lastModified if fa.lastModified else 0,
        }
        if username:
            fa_obj['username'] = username
        if fa.HasField('folderKey'):
            fa_obj['folder_key'] = {
                'encrypted_key': fa.folderKey.encryptedKey,
                'encrypted_key_type': fa.folderKey.encryptedKeyType,
            }
        if fa.HasField('tlaProperties'):
            fa_obj['tla_properties'] = google.protobuf.json_format.MessageToDict(
                fa.tlaProperties, preserving_proto_field_name=True
            )
        if fa.HasField('permissions'):
            p = fa.permissions
            fa_obj['permissions'] = {
                'can_add':              p.canAdd,
                'can_remove':           p.canRemove,
                'can_delete':           p.canDelete,
                'can_list_access':      p.canListAccess,
                'can_update_access':    p.canUpdateAccess,
                'can_change_ownership': p.canChangeOwnership,
                'can_edit_records':     p.canEditRecords,
                'can_view_records':     p.canViewRecords,
                'can_approve_access':   p.canApproveAccess,
                'can_request_access':   p.canRequestAccess,
                'can_update_setting':   p.canUpdateSetting,
                'can_list_records':     p.canListRecords,
                'can_list_folders':     p.canListFolders,
            }
        if fa_obj['denied_access']:
            _remember_denied_folder_access(params, folder_uid, access_uid, fa.accessType)
            continue
        # A live (non-denied) row supersedes any previously cached denial.
        _forget_denied_folder_access(params, folder_uid, access_uid)
        params.nested_share_folder_accesses[folder_uid].append(fa_obj)


def _remember_denied_folder_access(params, folder_uid, actor_uid, access_type=None):
    # Deliberately not shaped like a folder access row (no 'access_type_uid'),
    # so it can't be mistaken for a real grant.
    params.nested_share_folder_denied_accesses.setdefault(folder_uid, {})[actor_uid] = {
        'denied': True,
        'actor_uid': actor_uid,
        'access_type': access_type,
    }


def _forget_denied_folder_access(params, folder_uid, actor_uid):
    """Drop a cached denial and, if none remain, clear the folder-level flag.

    The folder key popped by _process_denied_folder_accesses() is not restored
    here: _decrypt_nested_share_folder_keys() runs at the end of every sync and
    re-derives the key for any folder missing 'folder_key_unencrypted'.
    """
    denied = params.nested_share_folder_denied_accesses.get(folder_uid)
    if denied:
        denied.pop(actor_uid, None)
        if not denied:
            params.nested_share_folder_denied_accesses.pop(folder_uid, None)
    if not params.nested_share_folder_denied_accesses.get(folder_uid):
        folder_obj = params.nested_share_folders.get(folder_uid)
        if folder_obj is not None:
            folder_obj.pop('denied', None)


def _process_folder_sharing_states(params, folder_sharing_states):
    """Store the per-folder sharing state from sync-down.

    Each ``FolderSharingState`` carries ``shared`` (bool) and ``count``
    (number of accessors aside from the current user). This is the only
    reliable signal in the sync response that tells us whether a folder
    the current user owns has been shared with someone else, because the
    ``folderAccesses`` list only contains the current user's own entry.
    """
    for fss in folder_sharing_states:
        try:
            folder_uid = utils.base64_url_encode(fss.folderUid)
        except Exception:
            continue
        params.nested_share_folder_sharing_states[folder_uid] = {
            'shared': bool(fss.shared),
            'count': int(fss.count) if fss.count else 0,
        }


def _process_revoked_folder_accesses(params, revoked_folder_accesses):
    """Drop folder access entries that the server explicitly revoked."""
    for rfa in revoked_folder_accesses:
        folder_uid = utils.base64_url_encode(rfa.folderUid)
        actor_uid = utils.base64_url_encode(rfa.actorUid)
        if folder_uid in params.nested_share_folder_accesses:
            params.nested_share_folder_accesses[folder_uid] = [
                fa for fa in params.nested_share_folder_accesses[folder_uid]
                if fa['access_type_uid'] != actor_uid
            ]
        # Revoking the access row also removes a denial row for that actor.
        _forget_denied_folder_access(params, folder_uid, actor_uid)


def _process_denied_folder_accesses(params, denied_folder_accesses):
    """Treat denied folder accesses as inaccessible: clear access + cached key."""
    for dfa in denied_folder_accesses:
        try:
            folder_uid = utils.base64_url_encode(dfa.folderUid)
            actor_uid = utils.base64_url_encode(dfa.actorUid)
            if folder_uid in params.nested_share_folder_accesses:
                params.nested_share_folder_accesses[folder_uid] = [
                    fa for fa in params.nested_share_folder_accesses[folder_uid]
                    if fa['access_type_uid'] != actor_uid
                ]
            _remember_denied_folder_access(
                params, folder_uid, actor_uid, getattr(dfa, 'accessType', None))
            if folder_uid in params.nested_share_folders:
                folder_obj = params.nested_share_folders[folder_uid]
                folder_obj.pop('folder_key_unencrypted', None)
                folder_obj['denied'] = True
                logging.debug('Folder %s access denied for actor %s', folder_uid, actor_uid)
        except Exception as e:
            logging.debug('Failed to process denied folder access: %s', e)


def _process_records(params, records):
    """Store DriveRecord metadata (no encrypted content)."""
    for record in records:
        record_uid = utils.base64_url_encode(record.recordUid)
        existing = params.nested_share_records.get(record_uid) or {}
        # Classic vault updates can bump revision before NSF drive metadata
        # catches up. Never allow a lagging DriveRecord to downgrade the cache.
        incoming_rev = record.revision or 0
        existing_rev = existing.get('revision', 0) or 0
        record_obj = {
            'record_uid': record_uid,
            'revision': max(incoming_rev, existing_rev),
            'version': record.version,
            'shared': record.shared if record.shared else False,
            'client_modified_time': record.clientModifiedTime if record.clientModifiedTime else 0,
        }
        if record.fileSize:
            record_obj['file_size'] = record.fileSize
        if record.thumbnailSize:
            record_obj['thumbnail_size'] = record.thumbnailSize
        # Preserve decrypted key material across metadata refreshes.
        if 'record_key_unencrypted' in existing:
            record_obj['record_key_unencrypted'] = existing['record_key_unencrypted']
        params.nested_share_records[record_uid] = record_obj


def _process_record_data(params, record_data_list):
    """Store record data blobs (decrypted later in ``_decrypt_*``)."""
    for rd in record_data_list:
        record_uid = utils.base64_url_encode(rd.recordUid)
        rd_obj = {
            'record_uid': record_uid,
            'data': rd.data,
        }
        if rd.HasField('user'):
            rd_obj['user_account_uid'] = utils.base64_url_encode(rd.user.accountUid)
            rd_obj['user_username'] = rd.user.username
        params.nested_share_record_data[record_uid] = rd_obj


def _process_record_keys(params, record_keys):
    """Store standalone encrypted record keys grouped by record UID."""
    for rk in record_keys:
        record_uid = utils.base64_url_encode(rk.record_uid)
        if record_uid not in params.nested_share_record_keys:
            params.nested_share_record_keys[record_uid] = []
        params.nested_share_record_keys[record_uid].append({
            'record_uid': record_uid,
            'user_uid': utils.base64_url_encode(rk.user_uid),
            'record_key': rk.record_key,
            'encrypted_key_type': rk.encrypted_key_type,
        })


def _process_record_accesses(params, record_accesses):
    """Store record access entries grouped by record UID."""
    for ra in record_accesses:
        record_uid = utils.base64_url_encode(ra.recordUid)
        if record_uid not in params.nested_share_record_accesses:
            params.nested_share_record_accesses[record_uid] = []
        access_uid = utils.base64_url_encode(ra.accessTypeUid)
        username = params.user_cache.get(access_uid) if hasattr(params, 'user_cache') else None
        ra_obj = {
            'record_uid': record_uid,
            'access_uid': access_uid,
            'access_type': ra.accessType,
            'access_role_type': ra.accessRoleType,
            'owner': ra.owner if hasattr(ra, 'owner') else False,
            'inherited': ra.inherited if hasattr(ra, 'inherited') else False,
            'hidden': ra.hidden if hasattr(ra, 'hidden') else False,
            'denied_access': ra.deniedAccess if hasattr(ra, 'deniedAccess') else False,
            'can_view_title': ra.can_view_title if hasattr(ra, 'can_view_title') and ra.can_view_title else False,
            'can_edit': ra.can_edit if hasattr(ra, 'can_edit') and ra.can_edit else False,
            'can_view': ra.can_view if hasattr(ra, 'can_view') and ra.can_view else False,
            'can_list_access': ra.can_list_access if hasattr(ra, 'can_list_access') and ra.can_list_access else False,
            'can_update_access': ra.can_update_access if hasattr(ra, 'can_update_access') and ra.can_update_access else False,
            'can_delete': ra.can_delete if hasattr(ra, 'can_delete') and ra.can_delete else False,
            'can_change_ownership': ra.can_change_ownership if hasattr(ra, 'can_change_ownership') and ra.can_change_ownership else False,
            'can_request_access': ra.can_request_access if hasattr(ra, 'can_request_access') and ra.can_request_access else False,
            'can_approve_access': ra.can_approve_access if hasattr(ra, 'can_approve_access') and ra.can_approve_access else False,
            'date_created': ra.dateCreated if hasattr(ra, 'dateCreated') else 0,
            'last_modified': ra.lastModified if hasattr(ra, 'lastModified') else 0,
        }
        if username:
            ra_obj['username'] = username
        if hasattr(ra, 'tlaProperties') and ra.HasField('tlaProperties'):
            ra_obj['tla_properties'] = google.protobuf.json_format.MessageToDict(
                ra.tlaProperties, preserving_proto_field_name=True
            )
        params.nested_share_record_accesses[record_uid].append(ra_obj)


def _process_revoked_record_accesses(params, revoked_record_accesses):
    """Drop record access entries that the server explicitly revoked."""
    for rra in revoked_record_accesses:
        record_uid = utils.base64_url_encode(rra.recordUid)
        actor_uid = utils.base64_url_encode(rra.actorUid)
        if record_uid in params.nested_share_record_accesses:
            params.nested_share_record_accesses[record_uid] = [
                ra for ra in params.nested_share_record_accesses[record_uid]
                if ra['access_uid'] != actor_uid
            ]


def _process_record_sharing_states(params, record_sharing_states):
    """Update each record's effective ``shared`` flag from sharing state."""
    for rss in record_sharing_states:
        record_uid = utils.base64_url_encode(rss.recordUid)
        state_obj = {
            'record_uid': record_uid,
            'is_directly_shared': rss.isDirectlyShared,
            'is_indirectly_shared': rss.isIndirectlyShared,
            'is_shared': rss.isShared,
        }
        params.nested_share_record_sharing_states[record_uid] = state_obj
        if record_uid in params.nested_share_records:
            record_obj = params.nested_share_records[record_uid]
            record_obj['shared'] = record_obj.get('shared', False) or state_obj['is_shared']


def _process_record_links(params, record_links):
    """Store parent/child record link relationships and surface their keys."""
    for rl in record_links:
        child_uid = utils.base64_url_encode(rl.childRecordUid) if rl.childRecordUid else None
        parent_uid = utils.base64_url_encode(rl.parentRecordUid) if rl.parentRecordUid else None
        if not child_uid:
            continue
        link_obj = {
            'record_uid': child_uid,
            'parent_uid': parent_uid,
            'record_key': rl.recordKey,
        }
        if child_uid not in params.nested_share_record_links:
            params.nested_share_record_links[child_uid] = []
        existing_keys = [lk.get('record_key') for lk in params.nested_share_record_links[child_uid]]
        if rl.recordKey not in existing_keys:
            params.nested_share_record_links[child_uid].append(link_obj)

        # Record links carry encrypted record keys — feed them into record_keys
        # so the decrypt pass can pick them up.
        if rl.recordKey:
            if child_uid not in params.nested_share_record_keys:
                params.nested_share_record_keys[child_uid] = []
            params.nested_share_record_keys[child_uid].append({
                'record_uid': child_uid,
                'parent_uid': parent_uid,
                'record_key': rl.recordKey,
                'encrypted_key_type': folder_pb2.encrypted_by_data_key_gcm,
                'source': 'record_link',
            })


def _process_removed_record_links(params, removed_record_links):
    """Remove link entries that the server marked deleted."""
    for rrl in removed_record_links:
        child_uid = utils.base64_url_encode(rrl.childRecordUid) if rrl.childRecordUid else None
        if not child_uid:
            continue
        if child_uid in params.nested_share_record_links:
            if rrl.recordKey:
                params.nested_share_record_links[child_uid] = [
                    lk for lk in params.nested_share_record_links[child_uid]
                    if lk.get('record_key') != rrl.recordKey
                ]
            else:
                del params.nested_share_record_links[child_uid]


def _process_folder_records(params, folder_records):
    """Store folder ↔ record associations and per-folder record keys."""
    for fr in folder_records:
        folder_uid = utils.base64_url_encode(fr.folderUid)
        record_uid = utils.base64_url_encode(fr.recordMetadata.recordUid)
        if folder_uid not in params.nested_share_folder_records:
            params.nested_share_folder_records[folder_uid] = set()
        params.nested_share_folder_records[folder_uid].add(record_uid)

        has_key = (hasattr(fr.recordMetadata, 'encryptedRecordKey')
                   and fr.recordMetadata.encryptedRecordKey)
        if not has_key:
            continue

        if record_uid not in params.nested_share_record_keys:
            params.nested_share_record_keys[record_uid] = []
        rk_obj = {
            'record_uid': record_uid,
            'folder_uid': folder_uid,
            'record_key': fr.recordMetadata.encryptedRecordKey,
            'encrypted_key_type': fr.recordMetadata.encryptedRecordKeyType,
            # ENCRYPTED_BY_USER_KEY (0) → record key encrypted with user data_key
            # ENCRYPTED_BY_PARENT_KEY (1) → record key encrypted with the folder key
            'folder_key_encryption_type': int(fr.folderKeyEncryptionType),
        }
        if fr.recordMetadata.HasField('tlaProperties'):
            rk_obj['tla_properties'] = google.protobuf.json_format.MessageToDict(
                fr.recordMetadata.tlaProperties, preserving_proto_field_name=True
            )
        params.nested_share_record_keys[record_uid].append(rk_obj)


def _process_removed_folder_records(params, removed_folder_records):
    """Remove folder ↔ record associations marked as deleted."""
    for rfr in removed_folder_records:
        folder_uid = utils.base64_url_encode(rfr.folder_uid)
        record_uid = utils.base64_url_encode(rfr.record_uid)
        if folder_uid in params.nested_share_folder_records:
            params.nested_share_folder_records[folder_uid].discard(record_uid)


def _process_removed_folders(params, removed_folders):
    """Drop folders flagged as removed in this sync batch.

    Applied after all folder/record additions so removals always win.
    """
    for rf in removed_folders:
        folder_uid = utils.base64_url_encode(rf.folder_uid)
        logging.debug('Removing Nested Share Folder from cache: %s', folder_uid)

        params.nested_share_folders.pop(folder_uid, None)
        params.nested_share_folder_keys.pop(folder_uid, None)
        params.nested_share_folder_accesses.pop(folder_uid, None)
        params.nested_share_folder_denied_accesses.pop(folder_uid, None)
        params.nested_share_folder_sharing_states.pop(folder_uid, None)
        params.nested_share_folder_records.pop(folder_uid, None)
        params.subfolder_cache.pop(folder_uid, None)
        params.subfolder_record_cache.pop(folder_uid, None)


def _purge_orphaned_records(params):
    """Drop records that no longer belong to any folder.

    Without this pass, records removed via folder deletion would still appear
    in ``nsf-list`` after a successful removal + sync_down.
    """
    all_folder_record_uids = {
        uid
        for rec_set in params.nested_share_folder_records.values()
        for uid in rec_set
    }
    orphaned = [uid for uid in list(params.nested_share_records)
                if uid not in all_folder_record_uids]
    for uid in orphaned:
        params.nested_share_records.pop(uid, None)
        params.nested_share_record_data.pop(uid, None)
        params.nested_share_record_keys.pop(uid, None)
        params.nested_share_record_accesses.pop(uid, None)
        params.nested_share_record_sharing_states.pop(uid, None)
        params.nested_share_record_links.pop(uid, None)
        params.record_cache.pop(uid, None)
        params.meta_data_cache.pop(uid, None)
        params.record_owner_cache.pop(uid, None)
        logging.debug('Purged orphaned Nested Share Record from cache: %s', uid)


def _process_raw_dag_data(params, raw_dag_data):
    """Convert raw DAG protobuf entries to dicts and append to the cache."""
    if not raw_dag_data:
        return
    for dag_entry in raw_dag_data:
        try:
            dag_dict = google.protobuf.json_format.MessageToDict(
                dag_entry, preserving_proto_field_name=True
            )
        except Exception as e:
            logging.debug(f"Failed to parse Nested Share Folder DAG data: {e}")
            dag_dict = {'error': str(e)}
        params.nested_share_raw_dag_data.append(dag_dict)


def _try_decrypt_symmetric(enc_key, sym_key, allow_cbc=True):
    """Try AES-256-GCM then AES-256-CBC with *sym_key*. Returns plaintext or None.

    *allow_cbc=False* skips the unauthenticated CBC fallback, for callers that
    have no other way to confirm the result (see ``_folder_allows_cbc``).
    """
    fns = (crypto.decrypt_aes_v2, crypto.decrypt_aes_v1) if allow_cbc else (crypto.decrypt_aes_v2,)
    for fn in fns:
        try:
            result = fn(enc_key, sym_key)
            if result:
                return result
        except Exception:
            pass
    return None


def _try_decrypt_with_user_keys(enc_key, params, allow_cbc=True):
    """Try every available user key (symmetric then asymmetric). Returns plaintext or None."""
    result = _try_decrypt_symmetric(enc_key, params.data_key, allow_cbc)
    if result:
        return result
    if params.rsa_key2:
        try:
            result = crypto.decrypt_rsa(enc_key, params.rsa_key2)
            if result:
                return result
        except Exception:
            pass
    if params.ecc_key:
        try:
            result = crypto.decrypt_ec(enc_key, params.ecc_key)
            if result:
                return result
        except Exception:
            pass
    return None


def _try_decrypt_with_typed_key(encrypted_key, key_type, aes_key=None, rsa_key=None, ecc_key=None,
                                allow_cbc=True):
    """Decrypt *encrypted_key* using the algorithm indicated by *key_type*.

    Returns plaintext bytes or None. Mirrors Web Vault ``decryptFolderKeyByType``.
    """
    try:
        if key_type == folder_pb2.encrypted_by_data_key_gcm:
            if aes_key is not None:
                return crypto.decrypt_aes_v2(encrypted_key, aes_key)
        elif key_type == folder_pb2.encrypted_by_data_key:
            if aes_key is not None and allow_cbc:
                return crypto.decrypt_aes_v1(encrypted_key, aes_key)
        elif key_type == folder_pb2.encrypted_by_public_key:
            if rsa_key is not None:
                return crypto.decrypt_rsa(encrypted_key, rsa_key)
        elif key_type == folder_pb2.encrypted_by_public_key_ecc:
            if ecc_key is not None:
                return crypto.decrypt_ec(encrypted_key, ecc_key)
    except Exception:
        return None
    return None


def _team_decrypt_material(params, team_uid):
    """Return (aes_key, rsa_private_key, ecc_private_key) for a decrypted team, or Nones."""
    team_cache = getattr(params, 'team_cache', None) or {}
    team = team_cache.get(team_uid)
    if not team or 'team_key_unencrypted' not in team:
        return None, None, None

    aes_key = team['team_key_unencrypted']
    rsa_key = None
    ecc_key = None
    if 'team_private_key_unencrypted' in team:
        try:
            rsa_key = crypto.load_rsa_private_key(team['team_private_key_unencrypted'])
        except Exception:
            pass
    if 'team_ec_private_key_unencrypted' in team:
        try:
            ecc_key = crypto.load_ec_private_key(team['team_ec_private_key_unencrypted'])
        except Exception:
            pass
    return aes_key, rsa_key, ecc_key


def _validate_folder_key_against_data(folder_obj, folder_key):
    """Confirm *folder_key* actually decrypts ``folder_obj['data']``.

    A candidate key can pass its 32-byte length check while still being wrong
    (e.g. an unauthenticated legacy CBC fallback decrypt against the wrong
    parent/team key). Folder data is authenticated AES-GCM, so a failure here
    proves the key is wrong. Returns True (and caches name/color) if the key is
    confirmed, or unverifiable because there's no data to check; False if the
    key is proven wrong and must be discarded rather than cached.

    Only AES-GCM is accepted: NSF folder ``data`` is always written as GCM
    (``decrypt_aes_v2``, as before this validation existed), unlike legacy
    record data which has a CBC fallback. Do NOT add a CBC fallback here: CBC is
    unauthenticated, so it would defeat the wrong-key detection this performs.
    """
    data = folder_obj.get('data')
    if not data:
        return True
    try:
        data_bytes = crypto.decrypt_aes_v2(data, folder_key)
        data_json = json.loads(data_bytes.decode('utf-8'))
        if not isinstance(data_json, dict):
            # Corrupted/garbage plaintext can still parse as valid JSON (e.g. a
            # list). Treat anything that isn't the expected object shape as a
            # failed decrypt rather than crashing downstream .get() calls.
            raise ValueError('folder data did not decrypt to a JSON object')
    except Exception:
        return False
    folder_obj['name'] = data_json.get('name', 'Unnamed Folder')
    if 'color' in data_json:
        folder_obj['color'] = data_json['color']
    return True


def _folder_allows_cbc(folder_obj):
    """Whether an unauthenticated CBC unwrap may be used for this folder's key.

    Only when the folder has data to validate the result against
    (``_validate_folder_key_against_data``). Without data, a CBC false-positive
    would be undetectable, so only authenticated unwraps (GCM/RSA/EC) are
    trusted and the folder otherwise stays undecrypted (hidden from display).
    """
    return folder_obj is None or bool(folder_obj.get('data'))


def _try_decrypt_from_folder_access(folder_uid, params, folder_obj=None):
    """Unwrap a folder key from folderAccesses (user or team), mirroring Web Vault.

    Team-shared NSF folders store the sharee's copy of the folder key in
    folderAccesses encrypted with the team AES/RSA/ECC key. Direct user shares
    use the recipient's data key or public key.
    """
    accesses = getattr(params, 'nested_share_folder_accesses', {}).get(folder_uid) or []
    team_cache = getattr(params, 'team_cache', None) or {}
    allow_cbc = _folder_allows_cbc(folder_obj)

    for fa in accesses:
        if 'folder_key' not in fa:
            continue

        encrypted_key = fa['folder_key']['encrypted_key']
        key_type = fa['folder_key']['encrypted_key_type']
        access_type = fa.get('access_type')
        access_uid = fa.get('access_type_uid')

        use_team = (
            access_type == folder_pb2.AT_TEAM
            or (access_uid and access_uid in team_cache)
        )

        try:
            folder_key = None
            if use_team and access_uid:
                team_aes, team_rsa, team_ecc = _team_decrypt_material(params, access_uid)
                folder_key = _try_decrypt_with_typed_key(
                    encrypted_key, key_type,
                    aes_key=team_aes, rsa_key=team_rsa, ecc_key=team_ecc,
                    allow_cbc=allow_cbc,
                )
                # Algorithm fallbacks (typed decrypt may disagree with wire type)
                if not folder_key and team_aes is not None:
                    folder_key = _try_decrypt_symmetric(encrypted_key, team_aes, allow_cbc)
                if not folder_key and team_ecc is not None:
                    try:
                        folder_key = crypto.decrypt_ec(encrypted_key, team_ecc)
                    except Exception:
                        pass
                if not folder_key and team_rsa is not None:
                    try:
                        folder_key = crypto.decrypt_rsa(encrypted_key, team_rsa)
                    except Exception:
                        pass

            if not folder_key:
                folder_key = _try_decrypt_with_typed_key(
                    encrypted_key, key_type,
                    aes_key=params.data_key,
                    rsa_key=params.rsa_key2,
                    ecc_key=params.ecc_key,
                    allow_cbc=allow_cbc,
                )
            if not folder_key:
                folder_key = _try_decrypt_with_user_keys(encrypted_key, params, allow_cbc)

            if folder_key and len(folder_key) == 32:
                if folder_obj is not None and not _validate_folder_key_against_data(folder_obj, folder_key):
                    # Length check passed but the key doesn't actually open this
                    # folder's data (likely an unauthenticated CBC false-positive).
                    # Keep trying other access entries instead of caching a wrong key.
                    continue
                return folder_key
        except Exception as e:
            logging.debug(
                'Failed to decrypt folder key for %s from access data: %s', folder_uid, e
            )
    return None


def _decrypt_nested_share_folder_keys(params):
    """Decrypt Nested Share Folder folder and record keys.

    Mirrors Web Vault ``process-keeper-drive-folders``:
    - ENCRYPTED_BY_USER_KEY → user keys, then folderAccesses
    - ENCRYPTED_BY_PARENT_KEY → parent folder key, then folderAccesses
    - ENCRYPTED_BY_TEAM_KEY → folderAccesses (team-wrapped keys)
    """
    newly_decrypted = True

    while newly_decrypted:
        newly_decrypted = False

        for folder_uid, folder_obj in params.nested_share_folders.items():
            if 'folder_key_unencrypted' in folder_obj:
                continue

            folder_key = None
            force_accesses = False
            allow_cbc = _folder_allows_cbc(folder_obj)

            if folder_uid in params.nested_share_folder_keys:
                for fk in params.nested_share_folder_keys[folder_uid]:
                    enc_key = fk['encrypted_key']
                    key_type = fk['key_type']
                    try:
                        if key_type == folder_pb2.ENCRYPTED_BY_TEAM_KEY:
                            # Key lives in folderAccesses encrypted with the team key.
                            force_accesses = True
                            break
                        if key_type == folder_pb2.ENCRYPTED_BY_USER_KEY:
                            # FolderKeyEncryptionType is KEY SOURCE, not algorithm.
                            candidate = _try_decrypt_with_user_keys(enc_key, params, allow_cbc)
                            if candidate and _validate_folder_key_against_data(folder_obj, candidate):
                                folder_key = candidate
                                break
                            force_accesses = True
                        elif key_type == folder_pb2.ENCRYPTED_BY_PARENT_KEY:
                            # Which parent wrapped the key depends on whether the server
                            # re-wraps on move, so try the hierarchy parent first, then the
                            # key entry's parent, keeping whichever validates against the
                            # folder data.
                            parent_candidates = []
                            for puid in (folder_obj.get('parent_uid'), fk.get('parent_uid')):
                                if puid and puid not in parent_candidates:
                                    parent_candidates.append(puid)
                            for parent_uid in parent_candidates:
                                parent_folder = params.nested_share_folders.get(parent_uid)
                                if not parent_folder or 'folder_key_unencrypted' not in parent_folder:
                                    continue
                                candidate = _try_decrypt_symmetric(
                                    enc_key, parent_folder['folder_key_unencrypted'], allow_cbc
                                )
                                if candidate and _validate_folder_key_against_data(folder_obj, candidate):
                                    folder_key = candidate
                                    break
                            if folder_key:
                                break
                            # Sharees often get PARENT_KEY metadata without the owner parent.
                            force_accesses = True
                    except Exception as e:
                        logging.debug('Failed to decrypt folder key for %s: %s', folder_uid, e)

            if not folder_key and (force_accesses or folder_uid in params.nested_share_folder_accesses):
                # _try_decrypt_from_folder_access validates each candidate against
                # folder_obj['data'] itself and skips ones that don't actually open it.
                folder_key = _try_decrypt_from_folder_access(folder_uid, params, folder_obj)

            if folder_key:
                # A key only reaches here once confirmed against folder_obj['data'],
                # or - when there's no data to confirm against - unwrapped with an
                # authenticated algorithm (CBC is refused then), so it's safe to cache.
                folder_obj['folder_key_unencrypted'] = folder_key
                newly_decrypted = True

    _decrypt_nested_share_record_keys(params)


def _try_decrypt_record_key(rk, params, record_uid=None):
    """Try all applicable methods to decrypt a single record key entry.

    Returns decrypted key bytes or None. When *record_uid* is given, each
    candidate is validated against that record's data (see
    ``_decrypt_record_data``) and only a confirmed key is returned: an
    unauthenticated CBC fallback can "succeed" with the wrong wrapping key and
    yield garbage, which must not stop the remaining candidates from being tried.
    """
    for candidate in _iter_record_key_candidates(rk, params):
        if not candidate:
            continue
        if record_uid is None or _decrypt_record_data(record_uid, candidate, params, quiet=True):
            return candidate
    return None


def _iter_record_key_candidates(rk, params):
    """Yield every plaintext obtainable from a record key entry, in preference order."""
    encrypted_key = rk['record_key']
    key_type = rk.get('encrypted_key_type', 0)
    folder_uid = rk.get('folder_uid')
    parent_uid = rk.get('parent_uid')

    # 1. Try public key decryption (works regardless of source)
    if key_type == folder_pb2.encrypted_by_public_key:
        if params.rsa_key2:
            try:
                yield crypto.decrypt_rsa(encrypted_key, params.rsa_key2)
            except Exception as e:
                logging.debug(f"RSA decrypt failed: {e}")
        return
    if key_type == folder_pb2.encrypted_by_public_key_ecc:
        if params.ecc_key:
            try:
                yield crypto.decrypt_ec(encrypted_key, params.ecc_key)
            except Exception as e:
                logging.debug(f"EC decrypt failed: {e}")
        return

    # 2. For record-link keys, try parent record key then data key
    if rk.get('source') == 'record_link' and parent_uid:
        if parent_uid in params.nested_share_records:
            parent_obj = params.nested_share_records[parent_uid]
            if 'record_key_unencrypted' in parent_obj:
                for fn in (crypto.decrypt_aes_v2, crypto.decrypt_aes_v1):
                    try:
                        yield fn(encrypted_key, parent_obj['record_key_unencrypted'])
                    except Exception:
                        pass

    # Build ordered list of keys to try.
    # Use folderKeyEncryptionType when available to prefer the correct key source:
    #   ENCRYPTED_BY_USER_KEY (0) → data_key should come first
    #   ENCRYPTED_BY_PARENT_KEY (1) → folder key should come first (default / unknown)
    fket = rk.get('folder_key_encryption_type')
    folder_key_val = None
    if folder_uid and folder_uid in params.nested_share_folders:
        folder_obj = params.nested_share_folders[folder_uid]
        if 'folder_key_unencrypted' in folder_obj:
            folder_key_val = folder_obj['folder_key_unencrypted']

    keys_to_try = []
    if fket == int(folder_pb2.ENCRYPTED_BY_USER_KEY):
        # Record key was encrypted directly with the user's data key
        keys_to_try.append(('data', params.data_key))
        if folder_key_val is not None:
            keys_to_try.append(('folder', folder_key_val))
    else:
        # Record key was encrypted with the parent folder key (or unknown — try folder first)
        if folder_key_val is not None:
            keys_to_try.append(('folder', folder_key_val))
        keys_to_try.append(('data', params.data_key))

    # 3. Symmetric decryption with candidate keys
    if key_type == folder_pb2.encrypted_by_data_key_gcm:
        decrypt_fns = (crypto.decrypt_aes_v2,)
    elif key_type == folder_pb2.encrypted_by_data_key:
        decrypt_fns = (crypto.decrypt_aes_v1,)
    else:
        decrypt_fns = (crypto.decrypt_aes_v2, crypto.decrypt_aes_v1)
    for label, dec_key in keys_to_try:
        for fn in decrypt_fns:
            try:
                yield fn(encrypted_key, dec_key)
            except Exception:
                pass


def _decrypt_record_data(record_uid, record_key, params, quiet=False):
    """Decrypt record data using *record_key* and store data_json.

    Doubles as validation of a candidate record key. Returns True if the key is
    confirmed (data decrypted to a JSON object), or unverifiable because the
    record has no data to check against; False if the key is proven wrong and
    must not be cached. *quiet* downgrades the failure log to debug for callers
    probing several candidates.
    """
    rd_obj = params.nested_share_record_data.get(record_uid)
    if not rd_obj or not rd_obj.get('data'):
        return True
    try:
        try:
            data_bytes = crypto.decrypt_aes_v2(rd_obj['data'], record_key)
        except Exception:
            data_bytes = crypto.decrypt_aes_v1(rd_obj['data'], record_key)
        data_json = json.loads(data_bytes.decode('utf-8'))
        if not isinstance(data_json, dict):
            # Corrupted/garbage plaintext can still parse as valid JSON (e.g. a
            # list). Don't cache it as data_json — every consumer expects a
            # dict and calls .get() on it. Leaving data_json unset makes
            # is_nested_share_record_decrypted() correctly treat this record
            # as undecrypted instead of crashing display commands later.
            raise ValueError('record data did not decrypt to a JSON object')
    except Exception as e:
        log = logging.debug if quiet else logging.warning
        log(f"Failed to decrypt record data for {record_uid}: {e}")
        return False
    rd_obj['data_json'] = data_json
    return True


def _decrypt_nested_share_record_keys(params):
    """Decrypt all Nested Share Folder record keys, trying multiple sources."""

    # Refresh: an incremental sync replaces a record's data blob (dropping
    # data_json) while _process_records preserves its already-decrypted key.
    # The passes below skip records that have a key, so re-decrypt the new
    # payload here or the edited record would vanish from display commands.
    for record_uid, record_obj in params.nested_share_records.items():
        if 'record_key_unencrypted' not in record_obj:
            continue
        rd_obj = params.nested_share_record_data.get(record_uid)
        if rd_obj and rd_obj.get('data') and 'data_json' not in rd_obj:
            _decrypt_record_data(record_uid, record_obj['record_key_unencrypted'], params)

    # Pass 0: check if record keys were already decrypted by the regular vault
    # sync (via recordMetaData or record_cache in SyncDownResponse). This is
    # the primary path for records shared with the current user.
    for record_uid, record_obj in params.nested_share_records.items():
        if 'record_key_unencrypted' in record_obj:
            continue
        # Check meta_data_cache (decrypted record metadata from regular sync)
        if record_uid in params.meta_data_cache:
            meta = params.meta_data_cache[record_uid]
            if 'record_key_unencrypted' in meta:
                record_obj['record_key_unencrypted'] = meta['record_key_unencrypted']
                _decrypt_record_data(record_uid, meta['record_key_unencrypted'], params)
                logging.debug(f"Record {record_uid}: key obtained from meta_data_cache")
                continue
        # Check record_cache (records already processed by regular vault sync)
        if record_uid in params.record_cache:
            cached = params.record_cache[record_uid]
            if 'record_key_unencrypted' in cached:
                record_obj['record_key_unencrypted'] = cached['record_key_unencrypted']
                _decrypt_record_data(record_uid, cached['record_key_unencrypted'], params)
                logging.debug(f"Record {record_uid}: key obtained from record_cache")

    # Pass 1: decrypt from nested_share_record_keys entries
    for record_uid, record_keys_list in params.nested_share_record_keys.items():
        if record_uid not in params.nested_share_records:
            continue
        record_obj = params.nested_share_records[record_uid]
        if 'record_key_unencrypted' in record_obj:
            continue

        for rk in record_keys_list:
            try:
                # Passing record_uid makes _try_decrypt_record_key validate each
                # candidate against the record data (storing data_json on success),
                # so a CBC false-positive never gets cached or blocks the next entry.
                record_key = _try_decrypt_record_key(rk, params, record_uid)
                if record_key:
                    record_obj['record_key_unencrypted'] = record_key
                    break
            except Exception as e:
                logging.debug(f"Failed to decrypt record key for {record_uid}: {e}")

    # Pass 2: for records still without keys, try all available decryption keys
    # against the record data directly. This catches records whose keys weren't
    # delivered through the expected folderRecords/recordKeys channels.
    undecrypted = [
        uid for uid, obj in params.nested_share_records.items()
        if 'record_key_unencrypted' not in obj
        and uid in params.nested_share_record_data
        and params.nested_share_record_data[uid].get('data')
    ]
    if undecrypted:
        logging.debug(f"Pass 2: {len(undecrypted)} record(s) still need decryption")

    for record_uid in undecrypted:
        record_obj = params.nested_share_records[record_uid]
        rd_obj = params.nested_share_record_data[record_uid]
        record_key = None

        # Try record link keys with parent record key, then data key
        if record_uid in params.nested_share_record_links:
            for link in params.nested_share_record_links[record_uid]:
                enc_key = link.get('record_key')
                if not enc_key:
                    continue
                parent = link.get('parent_uid')
                attempts = []
                parent_obj = params.nested_share_records.get(parent) if parent else None
                if parent_obj and 'record_key_unencrypted' in parent_obj:
                    attempts.append((crypto.decrypt_aes_v2, parent_obj['record_key_unencrypted']))
                    attempts.append((crypto.decrypt_aes_v1, parent_obj['record_key_unencrypted']))
                attempts.append((crypto.decrypt_aes_v2, params.data_key))
                attempts.append((crypto.decrypt_aes_v1, params.data_key))
                if params.rsa_key2:
                    attempts.append((crypto.decrypt_rsa, params.rsa_key2))
                if params.ecc_key:
                    attempts.append((crypto.decrypt_ec, params.ecc_key))
                for fn, dec_key in attempts:
                    try:
                        candidate = fn(enc_key, dec_key)
                    except Exception:
                        continue
                    # Only accept a key that actually opens the record data; a CBC
                    # false-positive must not end the search or get cached.
                    if candidate and _decrypt_record_data(record_uid, candidate, params, quiet=True):
                        record_key = candidate
                        break
                if record_key:
                    break

        # Try decrypting record data directly with folder keys as a last resort.
        # If the record data was encrypted with a folder key (instead of a per-record key),
        # this will succeed and we use the folder key as the effective record key.
        if not record_key:
            candidate_folder_keys = set()
            for folder_uid, rec_set in params.nested_share_folder_records.items():
                if record_uid in rec_set and folder_uid in params.nested_share_folders:
                    fobj = params.nested_share_folders[folder_uid]
                    if 'folder_key_unencrypted' in fobj:
                        candidate_folder_keys.add(id(fobj['folder_key_unencrypted']))
                        try:
                            data_bytes = crypto.decrypt_aes_v2(rd_obj['data'], fobj['folder_key_unencrypted'])
                            data_json = json.loads(data_bytes.decode('utf-8'))
                            if not isinstance(data_json, dict):
                                # Corrupted/garbage plaintext can still parse as
                                # valid JSON (e.g. a list) — this candidate folder
                                # key isn't the real record key, keep looking.
                                raise ValueError('record data did not decrypt to a JSON object')
                            rd_obj['data_json'] = data_json
                            record_obj['record_key_unencrypted'] = fobj['folder_key_unencrypted']
                            logging.debug(f"Record {record_uid}: decrypted data directly with folder key {folder_uid}")
                            record_key = fobj['folder_key_unencrypted']
                            break
                        except Exception:
                            pass

        if record_key and 'record_key_unencrypted' not in record_obj:
            # Already validated against the record data above (data_json stored).
            record_obj['record_key_unencrypted'] = record_key

    # Log remaining undecrypted records
    still_undecrypted = [
        uid for uid, obj in params.nested_share_records.items()
        if 'record_key_unencrypted' not in obj
    ]
    if still_undecrypted:
        logging.debug(
            f"Nested Share Folder: {len(still_undecrypted)} record(s) could not be decrypted: "
            f"{still_undecrypted[:5]}{'...' if len(still_undecrypted) > 5 else ''}"
        )


def _reconstruct_nested_share_folder_entities(params):
    """Reconstruct complete Nested Share Folder entities from atomic objects."""
    for folder_uid, folder_obj in params.nested_share_folders.items():
        if 'folder_key_unencrypted' not in folder_obj:
            continue

        user_folder = {
            'folder_uid': folder_uid,
            'type': 'user_folder',
            'name': folder_obj.get('name', 'Unnamed Folder'),
            'folder_key_unencrypted': folder_obj['folder_key_unencrypted'],
            'source': 'nested_share_folder',
        }

        if 'parent_uid' in folder_obj and folder_obj['parent_uid']:
            user_folder['parent_uid'] = folder_obj['parent_uid']

        if 'color' in folder_obj:
            user_folder['color'] = folder_obj['color']

        params.subfolder_cache[folder_uid] = user_folder

    for folder_uid, record_uids in params.nested_share_folder_records.items():
        # Replace (not additive) so that records removed from a folder are
        # evicted from the subfolder_record_cache on the very next sync.
        params.subfolder_record_cache[folder_uid] = set(record_uids)

    for record_uid, record_obj in params.nested_share_records.items():
        if 'record_key_unencrypted' not in record_obj:
            continue

        if record_uid not in params.nested_share_record_data:
            continue

        rd_obj = params.nested_share_record_data[record_uid]
        if 'data_json' not in rd_obj:
            continue

        classic = params.record_cache.get(record_uid) or {}
        classic_rev = classic.get('revision', 0) or 0
        nsf_rev = record_obj.get('revision', 0) or 0
        # Prefer the freshest revision across classic sync and NSF metadata.
        revision = max(classic_rev, nsf_rev)
        if revision != nsf_rev:
            record_obj['revision'] = revision

        # Classic response.records payloads use encrypted 'data' and are not tagged
        # source=nested_share_folder. Prefer that copy when it is at least as fresh
        # so lagging keeperDriveData cannot roll content/revision backwards after PAM.
        classic_from_vault = (
            'data' in classic and classic.get('source') != 'nested_share_folder'
        )
        if classic_from_vault and classic_rev >= nsf_rev:
            if 'record_key_unencrypted' not in classic:
                classic['record_key_unencrypted'] = record_obj['record_key_unencrypted']
            # Still backfill meta/owner caches — NSF is often the only source on
            # fresh login, and this branch is taken whenever classic sync returns
            # the record (e.g. after PAM edits).
            _backfill_nsf_record_access_caches(params, record_uid, record_obj, rd_obj)
            # Leave classic encrypted payload in place; sync_down decrypts it in a
            # later pass (after nested_share_folder_sync.process at ~L783).
            continue

        record_entry = {
            'record_uid': record_uid,
            'revision': revision,
            'version': record_obj.get('version', 0),
            'shared': record_obj.get('shared', False),
            'record_key_unencrypted': record_obj['record_key_unencrypted'],
            'data_unencrypted': json.dumps(rd_obj['data_json']).encode('utf-8'),
            'extra_unencrypted': None,
            'udata': {},
            'source': 'nested_share_folder',
        }

        params.record_cache[record_uid] = record_entry
        _backfill_nsf_record_access_caches(params, record_uid, record_obj, rd_obj)


def _backfill_nsf_record_access_caches(params, record_uid, record_obj, rd_obj):
    """Populate meta_data_cache / record_owner_cache from NSF data when missing."""
    if record_uid not in params.meta_data_cache:
        meta_data = {
            'record_uid': record_uid,
            'record_key_unencrypted': record_obj['record_key_unencrypted'],
            'can_share': True,
            'can_edit': True,
        }
        if 'user_account_uid' in rd_obj:
            meta_data['owner_account_uid'] = rd_obj['user_account_uid']
            if rd_obj['user_account_uid'] in params.user_cache:
                meta_data['owner_username'] = params.user_cache[rd_obj['user_account_uid']]
        params.meta_data_cache[record_uid] = meta_data

    if record_uid not in params.record_owner_cache:
        if 'user_account_uid' in rd_obj:
            is_owner = (rd_obj['user_account_uid'] == utils.base64_url_encode(params.account_uid_bytes))
            params.record_owner_cache[record_uid] = RecordOwner(
                is_owner,
                rd_obj['user_account_uid']
            )


# ---------------------------------------------------------------------------
# Folder access state helpers (used by the nested-share folder share command)
# ---------------------------------------------------------------------------

FOLDER_ACCESS_NONE = 'none'
FOLDER_ACCESS_INHERITED = 'inherited'
FOLDER_ACCESS_DIRECT = 'direct'
FOLDER_ACCESS_DENIED = 'denied'

# Request plan steps. Each step maps to one folder access request list.
FOLDER_ACCESS_ADD = 'folderAccessAdds'
FOLDER_ACCESS_UPDATE = 'folderAccessUpdates'
FOLDER_ACCESS_REMOVE = 'folderAccessRemoves'


def get_folder_access_state(params, folder_uid, actor_uid):
    """Classify an accessor's relationship to a nested-share folder.

    Returns one of FOLDER_ACCESS_DENIED / DIRECT / INHERITED / NONE.
    A denial wins over any inherited row for the same actor.
    """
    _ensure_nested_share_folder_attrs(params)
    if actor_uid in (params.nested_share_folder_denied_accesses.get(folder_uid) or {}):
        return FOLDER_ACCESS_DENIED
    rows = [fa for fa in (params.nested_share_folder_accesses.get(folder_uid) or [])
            if fa.get('access_type_uid') == actor_uid]
    if any(not fa.get('inherited') for fa in rows):
        return FOLDER_ACCESS_DIRECT
    if rows:
        return FOLDER_ACCESS_INHERITED
    return FOLDER_ACCESS_NONE


def folder_access_state_from_accessors(accessors):
    """Classify server accessor rows (``get_folder_access_v3`` shape) for one actor.

    ``accessors`` is every row returned for the same actor on one folder (the
    server may report an inherited row alongside a direct or denied one).
    A denial wins, then any direct (non-inherited) row, then inherited.
    """
    rows = [a for a in (accessors or []) if a]
    if not rows:
        return FOLDER_ACCESS_NONE
    if any(a.get('denied_access') for a in rows):
        return FOLDER_ACCESS_DENIED
    if any(not a.get('inherited') for a in rows):
        return FOLDER_ACCESS_DIRECT
    return FOLDER_ACCESS_INHERITED


def plan_folder_access_change(params, folder_uid, actor_uid, action, state=None):
    """Return the ordered request steps for a share change on a child folder.

    ``action`` is one of ``'grant'`` (set/change a role), ``'deny'`` or
    ``'remove'``. Each step is a dict ``{'request': <list name>,
    'include_folder_key': bool, 'denied_access': bool}``. Steps must be sent
    sequentially; a later step is sent only if the previous one succeeded.

    ``state`` should be supplied by callers that looked the accessor up on the
    server (``folder_access_state_from_accessors``). The sync cache only holds
    the caller's own access row, so for other accessors the cache-based
    ``get_folder_access_state`` is only a fallback.

    Rules:
      * inherited -> grant : folderAccessAdds + recipient-encrypted folderKey
        (an update on an inherited row cannot carry a folder key for another
        user, so the child would be orphaned when the parent is revoked).
      * denied    -> grant : folderAccessRemoves (denial), then
        folderAccessAdds + folderKey.
      * none      -> grant : folderAccessAdds + folderKey.
      * direct    -> grant : folderAccessUpdates, no folderKey.
      * inherited -> deny  : folderAccessUpdates with deniedAccess=True, no folderKey.
      * denied    -> deny / remove : nothing to send.
      * direct    -> remove: folderAccessRemoves.
      * none      -> remove: folderAccessRemoves (let the server report it).
    Raises ValueError for transitions that are not allowed.
    """
    if state is None:
        state = get_folder_access_state(params, folder_uid, actor_uid)
    add_with_key = {'request': FOLDER_ACCESS_ADD, 'include_folder_key': True, 'denied_access': False}
    remove = {'request': FOLDER_ACCESS_REMOVE, 'include_folder_key': False, 'denied_access': False}

    if action == 'grant':
        if state == FOLDER_ACCESS_DIRECT:
            return [{'request': FOLDER_ACCESS_UPDATE, 'include_folder_key': False, 'denied_access': False}]
        if state == FOLDER_ACCESS_DENIED:
            return [remove, add_with_key]
        return [add_with_key]  # inherited or none

    if action == 'deny':
        if state == FOLDER_ACCESS_INHERITED:
            return [{'request': FOLDER_ACCESS_UPDATE, 'include_folder_key': False, 'denied_access': True}]
        if state == FOLDER_ACCESS_DENIED:
            return []
        raise ValueError('Only inherited access can be denied (current state: %s)' % state)

    if action == 'remove':
        if state in (FOLDER_ACCESS_DIRECT, FOLDER_ACCESS_NONE):
            return [remove]
        if state == FOLDER_ACCESS_DENIED:
            return []
        raise ValueError('Inherited access cannot be removed directly; it comes from a parent folder')

    raise ValueError('Unknown folder access action: %s' % action)
