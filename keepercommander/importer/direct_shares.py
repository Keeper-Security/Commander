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

from collections import defaultdict
import logging

from .importer import Record, RecordShare
from .. import api, utils
from ..nested_share_folder.record_api import filter_record_accesses, get_record_accesses_v3
from ..proto import record_pb2

_DETAILS_CHUNK = 999
_ACCESS_CHUNK = 200
_CLASSIC_SHARES_ENDPOINT = 'vault/get_records_details'
_ACCESS_SHARES_ENDPOINT = 'vault/records/v3/details/access'


def _iter_chunks(items, size):
    for offset in range(0, len(items), size):
        yield items[offset:offset + size]


def _deduplicate_record_uids(record_uids):
    """Deduplicate valid string UIDs while preserving order and non-string entries for accounting."""
    seen = set()
    unique = []
    for uid in record_uids:
        if isinstance(uid, str) and uid:
            if uid in seen:
                continue
            seen.add(uid)
        unique.append(uid)
    return unique


def _decode_uids(record_uids):
    """Return (uid, raw) pairs that can be sent to the vault. Bad uids are logged and dropped."""
    decoded = []
    for uid in record_uids:
        if not isinstance(uid, str) or not uid:
            continue
        try:
            decoded.append((uid, utils.base64_url_decode(uid)))
        except Exception:
            logging.debug('Record %s: skipped, uid cannot be sent to the share lookup', uid)
    return decoded


def _resolve_uid_for_raw(by_raw, raw_uid):
    uid = by_raw.get(raw_uid)
    if uid:
        return uid
    try:
        return utils.base64_url_encode(raw_uid)
    except Exception:
        return ''


def _load_classic_shares(params, decoded, by_raw):
    """Read vault/get_records_details. Owner stays in the user list. Returns (users_by_uid, folder_access)."""
    users_by_uid = {}
    folder_access = {}
    for chunk in _iter_chunks(decoded, _DETAILS_CHUNK):
        request = record_pb2.GetRecordDataWithAccessInfoRequest()
        request.clientTime = utils.current_milli_time()
        request.recordDetailsInclude = record_pb2.SHARE_ONLY
        request.recordUid.extend(raw for _uid, raw in chunk)
        try:
            response = api.communicate_rest(
                params, request, _CLASSIC_SHARES_ENDPOINT,
                rs_type=record_pb2.GetRecordDataWithAccessInfoResponse)
        except Exception as exc:
            logging.warning(
                'Direct record share lookup (%s) failed for %d records: %s',
                _CLASSIC_SHARES_ENDPOINT, len(chunk), exc)
            continue
        for info in getattr(response, 'recordDataWithAccessInfo', None) or []:
            uid = _resolve_uid_for_raw(by_raw, info.recordUid)
            if not uid:
                continue
            users_by_uid[uid] = [{
                'username': getattr(up, 'username', '') or '',
                'owner': getattr(up, 'owner', False) is True,
                'editable': getattr(up, 'editable', False) is True,
                'shareable': getattr(up, 'sharable', False) is True,
            } for up in (info.userPermission or [])]
            folder_access[uid] = len(getattr(info, 'sharedFolderPermission', None) or []) > 0
    return users_by_uid, folder_access


def _resolve_requested_uid(by_raw, encoded):
    if not encoded:
        return ''
    try:
        raw = utils.base64_url_decode(encoded)
    except Exception:
        return encoded
    return by_raw.get(raw, encoded)


def _build_share_from_access(access):
    """One direct user from the record-access list. Folder inheritance, teams, and the owner are skipped."""
    if access.get('owner') or access.get('access_type') != 'AT_USER':
        return None
    name = (access.get('accessor_name') or '').strip()
    if not name:
        return None
    can_edit = access.get('can_edit') is True
    can_share = access.get('can_approve_access') is True or access.get('can_update_access') is True
    return RecordShare(name, can_edit, can_share)


def _load_access_shares(params, decoded, by_raw):
    """Direct user shares from vault/records/v3/details/access, keyed by requested uid then username."""
    by_uid = defaultdict(dict)
    uids = [uid for uid, _raw in decoded]
    for chunk in _iter_chunks(uids, _ACCESS_CHUNK):
        try:
            result = get_record_accesses_v3(params, chunk)
        except Exception as exc:
            logging.warning(
                'Direct record share lookup (%s) failed for %d records: %s',
                _ACCESS_SHARES_ENDPOINT, len(chunk), exc)
            continue
        for access in filter_record_accesses(result.get('record_accesses') or []):
            share = _build_share_from_access(access)
            if share is None:
                continue
            uid = _resolve_requested_uid(by_raw, access.get('record_uid') or '')
            if not uid:
                continue
            by_uid[uid][share.name.casefold()] = share
    return by_uid


def _merge_shares(permissions, access_by_name):
    """Owner is dropped. The same user from both lookups is kept once. Returns (shares, blank_name_count)."""
    shares = []
    seen = set()
    blank_name = 0
    for permission in permissions:
        if permission.get('owner') is True:
            continue
        name = (permission.get('username') or '').strip()
        if not name:
            blank_name += 1
            continue
        key = name.casefold()
        if key in seen:
            continue
        seen.add(key)
        shares.append(RecordShare(name, permission.get('editable') is True, permission.get('shareable') is True))
    for share in access_by_name.values():
        key = share.name.casefold()
        if key in seen:
            continue
        seen.add(key)
        shares.append(share)
    return shares, blank_name


def _log_share_counts(total, written, owner_only, folder_only, missing, unreadable, blank_name):
    logging.info(
        'Loaded direct record shares for %d of %d records (%d owner-only, %d shared-folder only)',
        written, total, owner_only, folder_only)
    if written == 0:
        logging.warning(
            'No direct record shares written (%d records, %d owner-only, %d shared-folder only, %d missing share data)',
            total, owner_only, folder_only, missing)
    if missing:
        logging.warning('Direct record share lookup returned no share data for %d of %d records', missing, total)
    if unreadable:
        logging.warning('%d record(s) had unreadable share data and were skipped', unreadable)
    if blank_name:
        logging.warning('%d direct share(s) had no username and were skipped', blank_name)


def get_record_shares(params, record_uids):
    """Return direct user shares keyed by record uid.

    The owner is omitted. Shared-folder permissions are omitted. A uid with no
    remaining direct share is absent from the result.
    """
    if params is None:
        raise ValueError('params must not be None')
    if isinstance(record_uids, (str, bytes)):
        raise TypeError('record_uids must be an iterable of record UIDs, not str or bytes')
    unique_uids = _deduplicate_record_uids(record_uids or [])
    found = {}
    if not unique_uids:
        logging.info('No vault records to check for direct shares')
        return found
    logging.info('Loading direct record shares for %d records', len(unique_uids))
    decoded = _decode_uids(unique_uids)
    by_raw = {raw: uid for uid, raw in decoded}
    users_by_uid, folder_access = _load_classic_shares(params, decoded, by_raw)
    access_shares = _load_access_shares(params, decoded, by_raw)
    written = 0
    owner_only = 0
    folder_only = 0
    missing = 0
    unreadable = 0
    blank_name = 0
    try:
        for record_uid in unique_uids:
            if not isinstance(record_uid, str) or not record_uid:
                unreadable += 1
                logging.debug('Record %s: share data is not a record object', record_uid)
                continue
            permissions = users_by_uid.get(record_uid)
            access = access_shares.get(record_uid) or {}
            if permissions is None:
                if not access:
                    missing += 1
                    logging.debug('Record %s: no share data after lookup', record_uid)
                    continue
                permissions = []
            shares, blanks = _merge_shares(permissions, access)
            if blanks:
                blank_name += blanks
                logging.debug('Record %s: direct share has no username', record_uid)
            if not shares:
                if folder_access.get(record_uid):
                    folder_only += 1
                    logging.debug('Record %s: shared-folder access only', record_uid)
                else:
                    owner_only += 1
                    logging.debug('Record %s: no direct user share', record_uid)
                continue
            written += 1
            found[record_uid] = shares
            logging.debug('Record %s: %d direct share(s)', record_uid, len(shares))
    finally:
        _log_share_counts(len(unique_uids), written, owner_only, folder_only, missing, unreadable, blank_name)
    return found


def iter_direct_record_shares(params):
    """Yield one uid-only record per Keeper record that has a direct user share."""
    if params is None:
        raise ValueError('params must not be None')
    record_cache = getattr(params, 'record_cache', None)
    nested_share_records = getattr(params, 'nested_share_records', None)
    record_uids = list(record_cache.keys()) if isinstance(record_cache, dict) else []
    if isinstance(nested_share_records, dict):
        record_uids.extend(nested_share_records.keys())
    for record_uid, shares in get_record_shares(params, record_uids).items():
        record = Record()
        record.uid = record_uid
        record.shares = shares
        record.shares_only = True
        yield record
