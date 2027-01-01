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
"""Collect Nested Share Folders for export and download-membership."""

import logging
from typing import Dict, Iterable, List, Optional

from .importer import NestedSharedFolder, Permission
from ..params import KeeperParams
from ..proto import folder_pb2

# AccessRoleType name -> NSF role name used by nsf-share-folder and import.
_ROLE_NAMES = {
    'REQUESTOR': 'requestor',
    'VIEWER': 'viewer',
    'SHARED_MANAGER': 'share-manager',
    'CONTENT_MANAGER': 'content-manager',
    'CONTENT_SHARE_MANAGER': 'content-share-manager',
    'MANAGER': 'full-manager',
}


def _breaks_inheritance(folder_obj, nsf_folders):  # type: (dict, dict) -> bool
    parent_uid = folder_obj.get('parent_uid')
    if not parent_uid or parent_uid not in nsf_folders:
        return False
    return (folder_obj.get('inherit_user_permissions') or 0) == folder_pb2.BOOLEAN_FALSE


def _is_owner(accessor, folder_obj):  # type: (dict, dict) -> bool
    if accessor.get('access_type') == 'AT_OWNER':
        return True
    owner_uid = folder_obj.get('owner_account_uid')
    if owner_uid and accessor.get('accessor_uid') == owner_uid:
        return True
    owner_name = (folder_obj.get('owner_username') or '').lower()
    return bool(owner_name) and (accessor.get('username') or '').lower() == owner_name


def _load_folder_accessors(params, folder_uids):
    # type: (KeeperParams, List[str]) -> Dict[str, List[dict]]
    """Read every accessor row for *folder_uids* from vault/folders/v3/access."""
    from ..nested_share_folder.common import NSF_FOLDER_ACCESS_BATCH_SIZE
    from ..nested_share_folder.folder_api import get_folder_access_v3
    from .nsf_import import call_with_throttle_retry

    accessors = {uid: [] for uid in folder_uids}  # type: Dict[str, List[dict]]
    for start in range(0, len(folder_uids), NSF_FOLDER_ACCESS_BATCH_SIZE):
        chunk = folder_uids[start:start + NSF_FOLDER_ACCESS_BATCH_SIZE]
        token = None
        seen_tokens = set()
        while True:
            try:
                rs = call_with_throttle_retry(
                    'NSF folder access', get_folder_access_v3, params, chunk, continuation_token=token)
            except Exception as exc:
                logging.warning('Could not read access for %d Nested Share Folder(s): %s', len(chunk), exc)
                for uid in chunk:
                    accessors.pop(uid, None)
                break
            for result in rs.get('results') or []:
                folder_uid = result.get('folder_uid')
                if not result.get('success'):
                    error = result.get('error') or {}
                    logging.warning('Could not read access for Nested Share Folder "%s": %s',
                                    folder_uid, error.get('message') or error.get('status'))
                    accessors.pop(folder_uid, None)
                    continue
                if folder_uid in accessors:
                    accessors[folder_uid].extend(result.get('accessors') or [])
            token = rs.get('continuation_token')
            if not rs.get('has_more') or token is None:
                break
            if token in seen_tokens:
                logging.warning('Stopping access pagination for %d Nested Share Folder(s): '
                                'repeated continuation token', len(chunk))
                for uid in chunk:
                    accessors.pop(uid, None)
                break
            seen_tokens.add(token)
    return accessors


def _role_rank(role_type):  # type: (str) -> int
    try:
        return folder_pb2.AccessRoleType.Value(role_type)
    except ValueError:
        return -1


def _folder_permissions(folder_uid, folder_obj, accessors, include_inherited=False):
    # type: (str, dict, List[dict], bool) -> List[Permission]
    """Return the grants to write for a folder, skipping the owner and denied access.

    By default only grants set on the folder itself are kept. With *include_inherited*
    each accessor's highest role is kept whether it is inherited or direct.
    """
    denied_uids = {a.get('accessor_uid') for a in accessors if a.get('denied_access') and a.get('accessor_uid')}
    inherited = {(a.get('accessor_uid'), a.get('role')) for a in accessors if a.get('inherited')}
    chosen = {}   # type: Dict[str, dict]
    order = []    # type: List[str]
    for accessor in accessors:
        if accessor.get('denied_access') or _is_owner(accessor, folder_obj):
            continue
        accessor_uid = accessor.get('accessor_uid')
        if accessor_uid in denied_uids:
            continue
        role_type = accessor.get('role')
        if not include_inherited:
            if accessor.get('inherited'):
                continue
            # The same grant as the parent folder is treated as inherited.
            if (accessor_uid, role_type) in inherited:
                continue
        access_type = accessor.get('access_type')
        if access_type not in ('AT_USER', 'AT_TEAM'):
            logging.debug('Nested Share Folder "%s": skipping %s accessor %s', folder_uid, access_type, accessor_uid)
            continue
        if role_type not in _ROLE_NAMES:
            logging.debug('Nested Share Folder "%s": skipping role %s for %s', folder_uid, role_type, accessor_uid)
            continue
        current = chosen.get(accessor_uid)
        if current is None:
            order.append(accessor_uid)
            chosen[accessor_uid] = accessor
        elif _role_rank(role_type) > _role_rank(current.get('role')):
            chosen[accessor_uid] = accessor

    permissions = []  # type: List[Permission]
    for accessor_uid in order:
        accessor = chosen[accessor_uid]
        perm = Permission()
        perm.role = _ROLE_NAMES[accessor.get('role')]
        if accessor.get('access_type') == 'AT_TEAM':
            perm.uid = accessor_uid
            perm.name = accessor.get('username') or accessor_uid
        else:
            perm.name = accessor.get('username')
            if not perm.name:
                logging.warning('Nested Share Folder "%s": user %s has no resolvable email and was not exported',
                                folder_uid, accessor_uid)
                continue
        permissions.append(perm)
    return permissions


def collect_nested_shared_folders(params, folder_filter=None):
    # type: (KeeperParams, Optional[Iterable[str]]) -> List[NestedSharedFolder]
    """Build one NestedSharedFolder per Nested Share Folder in the vault (or in *folder_filter*)."""
    from .imp_exp import get_folder_path

    nsf_folders = getattr(params, 'nested_share_folders', None)
    folder_cache = getattr(params, 'folder_cache', None)
    if not isinstance(nsf_folders, dict) or not isinstance(folder_cache, dict):
        return []
    allowed = set(folder_filter) if folder_filter is not None else None
    folder_uids = [
        uid for uid in nsf_folders
        if uid in folder_cache and (allowed is None or uid in allowed)
    ]
    if not folder_uids:
        return []

    accessors = _load_folder_accessors(params, folder_uids)
    folders = []  # type: List[NestedSharedFolder]
    for folder_uid in folder_uids:
        folder_obj = nsf_folders.get(folder_uid) or {}
        nsf = NestedSharedFolder()
        nsf.uid = folder_uid
        nsf.path = get_folder_path(params, folder_uid)
        breaks_inheritance = _breaks_inheritance(folder_obj, nsf_folders)
        if breaks_inheritance:
            nsf.break_inheritance = True
        # When the parent is left out of the file, its inherited access has to travel with this folder.
        parent_uid = folder_obj.get('parent_uid')
        parent_left_out = allowed is not None and parent_uid in nsf_folders and parent_uid not in allowed
        folder_accessors = accessors.get(folder_uid) or []
        if not breaks_inheritance and any(a.get('denied_access') for a in folder_accessors):
            logging.warning('Nested Share Folder "%s" has denied access entries that are not exported', nsf.path)
        nsf.permissions = _folder_permissions(
            folder_uid, folder_obj, folder_accessors,
            include_inherited=parent_left_out and not breaks_inheritance)
        if folder_uid not in accessors:
            logging.warning('Nested Share Folder "%s" exported without permissions', nsf.path)
        folders.append(nsf)
    folders.sort(key=lambda x: (x.path or '').lower())
    return folders
