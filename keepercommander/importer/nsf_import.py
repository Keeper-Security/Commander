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
"""Nested Share Folder helpers for the general vault import pipeline."""

from __future__ import annotations

from dataclasses import dataclass
import logging
import time
from typing import Any, Dict, List, Set, Tuple
from keepercommander.constants import EMAIL_PATTERN
import re

from .importer import (
    Folder as ImportFolder,
    PathDelimiter,
    Permission as ImportPermission,
    Record as ImportRecord,
    SharedFolder as ImportSharedFolder,
    flatten_path_components,
    path_components,
)
from .. import utils
from ..error import CommandError, KeeperApiError
from ..nested_share_folder.common import (
    MAX_NESTED_SHARE_FOLDER_DEPTH,
    NSF_FOLDER_BATCH_SIZE,
    NSF_FOLDER_RECORD_BATCH_SIZE,
    NSF_IMPORT_THROTTLE_BACKOFF_MULTIPLIER,
    NSF_IMPORT_THROTTLE_BASE_WAIT,
    NSF_IMPORT_THROTTLE_MAX_RETRIES,
    NSF_RECORD_BATCH_SIZE,
    normalize_parent_uid,
)
from ..params import KeeperParams
from ..subfolder import BaseFolderNode

_EMAIL_RE = re.compile(EMAIL_PATTERN)

def classic_perms_to_nsf_role(manage_users=False, manage_records=False,
                              can_edit=False, can_share=False):
    """Preserve the legacy NSF import role mapping."""
    if manage_users and manage_records:
        return 'full-manager'
    if manage_records and can_share:
        return 'content-share-manager'
    if manage_records or can_edit:
        return 'content-manager'
    if can_share:
        return 'share-manager'
    return 'viewer'

def _classify_team_uid(name: str, uid: str) -> tuple[str, bool]:
    """Return (recipient, as_team). Prefer explicit uid + email validation."""
    name = (name or "").strip()
    uid = (uid or "").strip()
    if name and _EMAIL_RE.fullmatch(name):
        return name, False
    if uid and not _EMAIL_RE.fullmatch(uid):
        return uid, True  # team uid / team name path
    if name:
        # Ambiguous non-email name without team uid, fail closed
        raise ValueError(f"Ambiguous NSF principal {name!r}; expected email or team uid")
    raise ValueError("NSF permission missing recipient")


def is_nsf_folder(params, folder_uid):  # type: (KeeperParams, Optional[str]) -> bool
    """Return True when *folder_uid* is a Nested Share Folder."""
    if not folder_uid:
        return False
    if folder_uid in (getattr(params, 'nested_share_folders', None) or {}):
        return True
    subfolder = (getattr(params, 'subfolder_cache', None) or {}).get(folder_uid) or {}
    if subfolder.get('source') == 'nested_share_folder':
        return True
    folder = (getattr(params, 'folder_cache', None) or {}).get(folder_uid)
    return bool(folder and getattr(folder, 'type', None) == BaseFolderNode.NestedShareFolderType)


def resolve_nsf_folder(params, identifier):  # type: (KeeperParams, Optional[str]) -> Optional[str]
    """Resolve a folder name, path, or UID to an NSF folder UID."""
    if not identifier:
        return None
    from ..nested_share_folder.folder_api import resolve_folder_identifier

    for candidate in (identifier, identifier.replace('\\', '/')):
        uid = resolve_folder_identifier(params, candidate)
        if uid and is_nsf_folder(params, uid):
            return uid
    return None


def _path_key(comps):  # type: (Iterable[str]) -> Tuple[str, ...]
    return tuple(c.casefold() for c in comps if c)


def nsf_folder_uid_lookup(params, nested_folders):
    # type: (KeeperParams, List[Any]) -> Dict[Tuple[str, ...], str]
    """Map each exported NSF path to its folder UID when that UID still exists in this vault."""
    uid_by_path = {}  # type: Dict[Tuple[str, ...], str]
    duplicate_paths = set()  # type: Set[Tuple[str, ...]]
    for folder in nested_folders or []:
        folder_uid = getattr(folder, 'uid', None)
        path_key = _path_key(path_components(folder.path or ''))
        if not folder_uid or not path_key or path_key in duplicate_paths:
            continue
        if is_nsf_folder(params, folder_uid):
            if path_key in uid_by_path and uid_by_path[path_key] != folder_uid:
                del uid_by_path[path_key]
                duplicate_paths.add(path_key)
                logging.warning('Multiple Nested Share Folders share path "%s"; skipping path-based UID lookup',
                                folder.path)
            else:
                uid_by_path[path_key] = folder_uid
        else:
            logging.debug('Nested Share Folder UID %s for "%s" is not in this vault; matching by path',
                          folder_uid, folder.path)
    return uid_by_path


def split_nsf_records(records, nested_folders, classic_folders, domain_is_classic=True):
    # type: (List[Any], List[Any], List[Any], bool) -> Tuple[List[Any], List[Any]]
    """Split records into ``(classic, nsf)`` by the folders declared in ``nested_shared_folders``.

    A record folder is NSF when its path sits under a declared NSF path. A declared classic
    shared folder wins when it is the closer match, so a classic folder under an NSF path stays
    classic. A record folder with a ``domain`` names a classic shared folder unless
    *domain_is_classic* is False (``--shared`` puts every path into ``domain``).
    A record keeps only the folders of the same kind as its first folder.
    """
    nsf_keys = {_path_key(path_components(f.path or '')) for f in nested_folders or []}
    classic_keys = {_path_key(path_components(f.path or '')) for f in classic_folders or []}
    nsf_keys.discard(())
    classic_keys.discard(())

    def _is_nsf(fol):
        is_nsf_marker = getattr(fol, 'is_nsf', None)
        if is_nsf_marker is True:
            return True
        if is_nsf_marker is False:
            return False
        if fol.domain and domain_is_classic:
            return False
        comps = []
        if fol.domain:
            comps.extend(path_components(fol.domain))
        if fol.path:
            comps.extend(path_components(fol.path))
        key = _path_key(comps)
        for n in range(len(key), 0, -1):
            if key[:n] in classic_keys:
                return False
            if key[:n] in nsf_keys:
                return True
        return False

    classic = []
    nsf = []
    for rec in records or []:
        if not rec.folders:
            classic.append(rec)
            continue
        kinds = [_is_nsf(fol) for fol in rec.folders]
        keep = [fol for fol, kind in zip(rec.folders, kinds) if kind == kinds[0]]
        if len(keep) < len(rec.folders):
            logging.warning('Record "%s" is in both Nested Share Folders and other folders; '
                            'only the %s folders are used',
                            getattr(rec, 'title', None) or getattr(rec, 'uid', None) or '',
                            'Nested Share' if kinds[0] else 'personal and shared')
            rec.folders = keep
        (nsf if kinds[0] else classic).append(rec)
    return classic, nsf


def resolve_existing_nsf_folders(params, nested_folders):
    # type: (KeeperParams, List[Any]) -> List[Any]
    """Point each nested folder at a Nested Share Folder that already exists. Nothing is created.

    The exported UID is used when it is still a Nested Share Folder in this vault, so a folder
    renamed or moved after the membership file was written still gets its permissions. Otherwise
    the folder is found by path. Folders that are not found are left out.
    """
    resolved = []
    for fol in nested_folders or []:
        uid = getattr(fol, 'uid', None)
        if uid and is_nsf_folder(params, uid):
            current_name = ((getattr(params, 'nested_share_folders', None) or {}).get(uid) or {}).get('name')
            comps = [c for c in path_components(fol.path or '') if c]
            if current_name and comps and current_name.casefold() != comps[-1].casefold():
                logging.info('Nested Share Folder "%s" matched by UID %s (now named "%s")',
                             fol.path, uid, current_name)
            resolved.append(fol)
            continue
        if uid:
            logging.debug('Nested Share Folder UID %s for "%s" is not in this vault; matching by path',
                          uid, fol.path)
            fol.uid = None
        parent = ''
        found = ''
        for comp in path_components(fol.path or ''):
            if not comp:
                continue
            matches = _find_nsf_children(params, comp, parent)
            if len(matches) > 1:
                logging.warning('Multiple Nested Share Folders match "%s"; its permissions were not applied',
                                fol.path)
                found = ''
                break
            found = matches[0] if matches else ''
            if not found:
                break
            parent = found
        if found:
            fol.uid = found
            resolved.append(fol)
        else:
            logging.warning('Nested Share Folder "%s" was not found; its permissions were not applied',
                            fol.path)
    return resolved


def flatten_record_folder_paths(records):  # type: (List[ImportRecord]) -> None
    """Collapse domain + path into a single NSF path on each record folder."""
    for record in records:
        if not record.folders:
            continue
        for folder in record.folders:
            comps = []
            if folder.domain:
                comps.extend(path_components(folder.domain))
            if folder.path:
                comps.extend(path_components(folder.path))
            folder.domain = ''
            folder.path = PathDelimiter.join(
                [c.replace(PathDelimiter, 2 * PathDelimiter) for c in comps]
            ) if comps else ''


def ensure_nsf_record_folders(records, folders, default_name=None):
    # type: (List[ImportRecord], List[ImportSharedFolder], Optional[str]) -> None
    """Ensure record folder paths also have NSF folder targets."""
    name = (default_name or '').strip()
    existing = {(fol.path or '').lower() for fol in folders or [] if fol.path}

    def _add_shared(path):
        key = (path or '').lower()
        if not path or key in existing:
            return
        sf = ImportSharedFolder()
        sf.path = path
        folders.append(sf)
        existing.add(key)

    for rec in records or []:
        if not rec.folders:
            if not name:
                continue
            rec.folders = [ImportFolder()]
        for fol in rec.folders:
            if not (fol.path or fol.domain):
                if not name:
                    continue
                fol.path = name
            _add_shared(fol.path or fol.domain)


def _find_nsf_children(params, folder_name, parent_uid):
    # type: (KeeperParams, str, Optional[str]) -> List[str]
    """Return all NSF child UIDs named *folder_name* under *parent_uid* (or vault root)."""
    nsf_folders = getattr(params, 'nested_share_folders', None) or {}
    name_lower = (folder_name or '').lower()
    looking_for_root = not parent_uid
    matches = []
    for fuid, fobj in nsf_folders.items():
        if (fobj.get('name') or '').lower() != name_lower:
            continue
        raw_parent = fobj.get('parent_uid') or ''
        normalized = normalize_parent_uid(raw_parent)
        is_root_child = (
            normalized in ('', 'root')
            or (raw_parent and raw_parent not in nsf_folders)
        )
        if looking_for_root:
            if is_root_child:
                matches.append(fuid)
        elif raw_parent == parent_uid:
            matches.append(fuid)
    return matches


def find_nsf_child(params, folder_name, parent_uid):
    # type: (KeeperParams, str, Optional[str]) -> Optional[str]
    """Find an NSF child named *folder_name* under *parent_uid* (or vault root)."""
    matches = _find_nsf_children(params, folder_name, parent_uid)
    return matches[0] if matches else None


def _nsf_folder_ancestor_depth(params, folder_uid):
    # type: (KeeperParams, str) -> int
    """Return how many levels deep *folder_uid* already sits in the NSF tree (itself included)."""
    nsf_folders = getattr(params, 'nested_share_folders', None) or {}
    depth = 0
    current = folder_uid
    seen = set()
    while current and current in nsf_folders and current not in seen:
        seen.add(current)
        depth += 1
        current = nsf_folders[current].get('parent_uid') or ''
    return depth


def _is_throttle_error(exc):  # type: (BaseException) -> bool
    if isinstance(exc, KeeperApiError) and str(getattr(exc, 'result_code', '')).lower() in (
            'throttled', '429', 'too_many_requests'):
        return True
    text = str(getattr(exc, 'message', None) or exc).lower()
    return 'throttl' in text or 'too many' in text or 'rate limit' in text


def call_with_throttle_retry(description, fn, *args, **kwargs):
    """Retry *fn* with progressive backoff when the API returns throttled."""
    wait = NSF_IMPORT_THROTTLE_BASE_WAIT
    for attempt in range(1, NSF_IMPORT_THROTTLE_MAX_RETRIES + 1):
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            if not _is_throttle_error(exc) or attempt >= NSF_IMPORT_THROTTLE_MAX_RETRIES:
                raise
            logging.warning(
                '%s throttled (attempt %d/%d); waiting %.0fs before retry',
                description, attempt, NSF_IMPORT_THROTTLE_MAX_RETRIES, wait,
            )
            time.sleep(wait)
            wait *= NSF_IMPORT_THROTTLE_BACKOFF_MULTIPLIER


def create_nsf_folder(params, name, parent_uid=''):
    # type: (KeeperParams, str, Optional[str]) -> str
    """Create one NSF folder and seed local caches. Returns folder UID."""
    results = create_nsf_folders_batch(params, [(name, parent_uid or '')])
    if not results:
        raise CommandError('import', f'Failed to create NSF folder "{name}"')
    return results[0]


def create_nsf_folders_batch(params, folders):
    # type: (KeeperParams, List[Tuple[str, str]]) -> List[str]
    """Create many NSF folders that share the same depth (parents already exist).

    *folders* is a list of ``(name, parent_uid)`` pairs. Returns UIDs in the
    same order. Uses ``vault/folders/v3/add`` batches of up to 100 with
    throttle retries.
    """
    from ..nested_share_folder.folder_api import create_folders_batch_v3
    from ..commands.pam_import.nsf_helpers import seed_nsf_folder_cache

    if not folders:
        return []

    created_uids = []  # type: List[str]
    for start in range(0, len(folders), NSF_FOLDER_BATCH_SIZE):
        chunk = folders[start:start + NSF_FOLDER_BATCH_SIZE]
        specs = [
            {
                'name': name,
                'parent_uid': parent_uid or None,
                'inherit_permissions': True,
            }
            for name, parent_uid in chunk
        ]
        results = call_with_throttle_retry(
            'NSF folder create',
            create_folders_batch_v3,
            params,
            specs,
        )
        if len(results) != len(chunk):
            raise CommandError(
                'import',
                f'NSF folder batch returned {len(results)} results for {len(chunk)} folders',
            )
        for (name, parent_uid), result in zip(chunk, results):
            if not isinstance(result, dict) or result.get('success') is False:
                message = (result or {}).get('message') if isinstance(result, dict) else None
                raise CommandError(
                    'import',
                    message or f'Failed to create NSF folder "{name}"',
                )
            folder_uid = result['folder_uid']
            seed_nsf_folder_cache(
                params, folder_uid, name, parent_uid or None,
                result.get('folder_key_unencrypted'),
            )
            created_uids.append(folder_uid)
    return created_uids


def ensure_nsf_path(params, comps, parent_uid=''):
    # type: (KeeperParams, Iterable[str], Optional[str]) -> str
    """Ensure path components exist under *parent_uid*; return leaf folder UID."""
    current = parent_uid or ''
    for comp in comps:
        if not comp:
            continue
        existing = find_nsf_child(params, comp, current)
        if existing:
            current = existing
            continue
        current = create_nsf_folder(params, comp, current)
    return current


class _PhantomFolder:
    """Placeholder for an intermediate folder level that has no import data of its own.

    When a path overflows *folder_depth*, every level between the flatten
    cutoff and the actual leaf still needs its own sibling folder created
    (matching the original names one-for-one) - it just has nothing to place
    inside it beyond a nested child folder.
    """
    __slots__ = ('uid',)

    def __init__(self):
        self.uid = None


def _folder_comp_lists(folders, records, folder_depth=None):
    # type: (List[ImportSharedFolder], List[ImportRecord], Optional[int]) -> List[Tuple[object, List[str], List[str]]]
    """Return ``(target, original_components, flattened_components)`` triples for every folder to resolve.

    A path longer than *folder_depth* contributes one real target (its own
    leaf, attached directly under the kept chain) plus one phantom target per
    skipped intermediate level, so every original folder name still gets its
    own sibling folder under that same kept chain.
    """
    targets = []  # type: List[Tuple[object, List[str], List[str]]]

    def add(target, comps):
        if not comps:
            return
        flat = flatten_path_components(comps, folder_depth)
        targets.append((target, comps, flat))
        if folder_depth and len(comps) > folder_depth:
            head_len = max(folder_depth, 1) - 1
            for i in range(head_len, len(comps) - 1):
                orig_prefix = comps[:i + 1]
                phantom_comps = comps[:head_len] + [comps[i]]
                targets.append((_PhantomFolder(), orig_prefix, phantom_comps))

    for fol in folders or []:
        add(fol, [c for c in path_components(fol.path or '') if c])
    for rec in records or []:
        if not rec.folders:
            continue
        for fol in rec.folders:
            comps = []
            if fol.domain:
                comps.extend(path_components(fol.domain))
            if fol.path:
                comps.extend(path_components(fol.path))
            add(fol, [c for c in comps if c])
    return targets


def _lookup_known_nsf_uid(known_folder_uids, path_tuple, is_leaf=False, orig_comps=None):
    # type: (Optional[Dict[Tuple[str, ...], str]], Tuple[str, ...], bool, Optional[List[str]]) -> Optional[str]
    if not known_folder_uids:
        return None
    uid = known_folder_uids.get(_path_key(path_tuple))
    if not uid and is_leaf and orig_comps and orig_comps != list(path_tuple):
        uid = known_folder_uids.get(_path_key(orig_comps))
    return uid


def prepare_nsf_folders(params, folders, records, base_parent_uid='', folder_depth=None, known_folder_uids=None):
    # type: (KeeperParams, List[ImportSharedFolder], List[ImportRecord], str, Optional[int], Optional[Dict[Tuple[str, ...], str]]) -> Tuple[int, List[Tuple[str, str, str]]]
    """Create NSF folder trees for import shared folders and record folders.

    *known_folder_uids* maps a casefolded path (from ``nested_shared_folders``) to an
    existing folder UID. Those folders are reused before any name match, so a folder
    renamed or moved after export is not created again.

    Builds the full tree first, then creates missing folders **by depth** in
    batches of up to 100 (``vault/folders/v3/add``), with throttle retries.
    Sets ``uid`` on each resolved ``ImportSharedFolder`` / ``ImportFolder``.

    Paths deeper than *folder_depth* (default ``MAX_NESTED_SHARE_FOLDER_DEPTH``,
    counting any existing depth of *base_parent_uid*) are flattened: levels
    beyond the cutoff become sibling folders directly under the deepest
    allowed folder, each keeping its own original name and data - never
    merged or renamed.

    Returns ``(created_count, folder_mapping)`` where *folder_mapping* is a
    list of ``(original_path, new_path, folder_uid)`` tuples, one per
    resolved folder target.
    """
    before = set((getattr(params, 'nested_share_folders', None) or {}).keys())

    effective_depth = (
        folder_depth if folder_depth is not None else MAX_NESTED_SHARE_FOLDER_DEPTH)
    if base_parent_uid:
        effective_depth = max(effective_depth - _nsf_folder_ancestor_depth(params, base_parent_uid), 1)

    targets = _folder_comp_lists(folders, records, effective_depth)

    orig_by_path = {}  # type: Dict[Tuple[str, ...], Optional[List[str]]]
    needed_paths = set()  # type: Set[Tuple[str, ...]]
    if known_folder_uids:
        for _, orig, comps in targets:
            if comps and orig != comps:
                pt = tuple(comps)
                if pt in orig_by_path and orig_by_path[pt] != orig:
                    orig_by_path[pt] = None
                else:
                    orig_by_path[pt] = orig
        for target, _orig, comps in targets:
            if known_folder_uids is not None and is_nsf_folder(params, getattr(target, 'uid', None)):
                continue
            for k in range(len(comps), 0, -1):
                pt = tuple(comps[:k])
                is_leaf = (k == len(comps))
                orig_match = orig_by_path.get(pt) if is_leaf else None
                if _lookup_known_nsf_uid(known_folder_uids, pt, is_leaf=is_leaf, orig_comps=orig_match):
                    break
                needed_paths.add(pt)

    # path_tuple -> folder_uid
    uid_by_path = {}  # type: Dict[Tuple[str, ...], str]
    if base_parent_uid:
        uid_by_path[()] = base_parent_uid

    # Resolve / create level by level so parent keys exist for children.
    max_depth = max((len(comps) for _, _orig, comps in targets), default=0)
    for depth in range(1, max_depth + 1):
        pending = []  # type: List[Tuple[Tuple[str, ...], str, str]]
        seen = set()  # type: set
        for target, _orig, comps in targets:
            if len(comps) < depth:
                continue
            if depth == len(comps) and known_folder_uids is not None and is_nsf_folder(params, getattr(target, 'uid', None)):
                continue
            path_tuple = tuple(comps[:depth])
            if path_tuple in uid_by_path or path_tuple in seen:
                continue
            name = path_tuple[-1]
            is_leaf = (depth == len(comps))
            orig_match = orig_by_path.get(path_tuple) if is_leaf else None
            known_uid = _lookup_known_nsf_uid(known_folder_uids, path_tuple, is_leaf=is_leaf, orig_comps=orig_match)
            if known_uid:
                current_name = ((getattr(params, 'nested_share_folders', None) or {}).get(known_uid) or {}).get('name')
                if current_name and current_name.casefold() != name.casefold():
                    logging.info('Nested Share Folder "%s" matched by UID %s (now named "%s")',
                                 PathDelimiter.join(path_tuple), known_uid, current_name)
                uid_by_path[path_tuple] = known_uid
                continue
            if known_folder_uids and path_tuple not in needed_paths:
                continue
            parent_tuple = path_tuple[:-1]
            if parent_tuple not in uid_by_path and parent_tuple != ():
                # Parent should have been resolved at previous depth.
                continue
            parent_uid = uid_by_path.get(parent_tuple, base_parent_uid or '')
            existing = find_nsf_child(params, name, parent_uid)
            if existing:
                uid_by_path[path_tuple] = existing
                continue
            if known_folder_uids and parent_uid and _nsf_folder_ancestor_depth(params, parent_uid) >= effective_depth:
                logging.warning('Creating Nested Share Folder "%s" under %s exceeds folder depth limit %d',
                                PathDelimiter.join(path_tuple), parent_uid, effective_depth)
            seen.add(path_tuple)
            pending.append((path_tuple, name, parent_uid))

        if not pending:
            continue

        batch_input = [(name, parent_uid) for _, name, parent_uid in pending]
        created_uids = create_nsf_folders_batch(params, batch_input)
        for (path_tuple, _name, _parent_uid), folder_uid in zip(pending, created_uids):
            uid_by_path[path_tuple] = folder_uid

    # Assign leaf UIDs back onto import objects and record the mapping.
    folder_mapping = []  # type: List[Tuple[str, str, str]]
    seen_mapping = set()  # type: set
    for target, orig_comps, comps in targets:
        if not comps:
            target.uid = base_parent_uid or ''
        else:
            path_tuple = tuple(comps)
            existing_uid = getattr(target, 'uid', None)
            if not (known_folder_uids is not None and existing_uid and is_nsf_folder(params, existing_uid)):
                target.uid = uid_by_path.get(path_tuple, '')
        row = (PathDelimiter.join(orig_comps), PathDelimiter.join(comps), target.uid)
        if row[:2] not in seen_mapping:
            seen_mapping.add(row[:2])
            folder_mapping.append(row)

    after = set((getattr(params, 'nested_share_folders', None) or {}).keys())
    created = len(after - before)
    if created:
        logging.info('Created %d Nested Share Folder(s)', created)
    return created, folder_mapping


def build_nsf_record_add(params, import_record, record_key, data):
    """Build a ``vault/records/v3/add`` RecordAdd."""
    from ..nested_share_folder.common import get_folder_key
    from ..nested_share_folder.record_api import create_record_data_v3

    folder_uid = ''
    if import_record.folders:
        folder_uid = import_record.folders[0].uid or ''
    folder_key = None
    if folder_uid:
        if not is_nsf_folder(params, folder_uid):
            raise CommandError('import', f'NSF folder not found for record "{import_record.title}"')
        folder_key = get_folder_key(params, folder_uid, raise_on_missing=True)
    return create_record_data_v3(
        record_uid=import_record.uid,
        record_key=record_key,
        data=data,
        folder_uid=folder_uid or None,
        folder_key=folder_key,
        data_key=params.data_key,
        client_modified_time=utils.current_milli_time(),
    )


def execute_nsf_records_add(params, record_adds):
    # type: (KeeperParams, list) -> list
    """Submit NSF record adds in batches of up to 1000 with throttle retries."""
    from ..nested_share_folder.record_api import record_add_v3

    results = []
    for start in range(0, len(record_adds), NSF_RECORD_BATCH_SIZE):
        batch = record_adds[start:start + NSF_RECORD_BATCH_SIZE]
        try:
            rs = call_with_throttle_retry(
                'NSF record add',
                record_add_v3,
                params,
                batch,
            )
            results.extend(list(rs.records))
        except Exception as exc:
            logging.warning('NSF record add batch failed: %s', exc)
            for ra in batch:
                uid = utils.base64_url_encode(ra.recordUid)
                logging.warning('Failed to create NSF record %s', uid)
    return results


def execute_nsf_record_links(params, folder_record_links):
    # type: (KeeperParams, Dict[str, List[str]]) -> None
    """Link existing records into NSF folders using the NSF folder-record API."""
    from ..nested_share_folder.folder_record_api import manage_folder_records_batch_v3

    linked = 0
    for folder_uid, record_uids in folder_record_links.items():
        for start in range(0, len(record_uids), NSF_FOLDER_RECORD_BATCH_SIZE):
            chunk = record_uids[start:start + NSF_FOLDER_RECORD_BATCH_SIZE]
            try:
                results = call_with_throttle_retry(
                    'NSF record link',
                    manage_folder_records_batch_v3,
                    params,
                    folder_uid,
                    records_to_add=chunk,
                )
                linked += sum(1 for result in results if result.get('success'))
                for result in results:
                    if not result.get('success'):
                        logging.warning(
                            'Failed to link NSF record "%s" into folder "%s": %s',
                            result.get('record_uid'), folder_uid, result.get('message'))
            except Exception as exc:
                logging.warning(
                    'Failed to link %d record(s) into NSF folder "%s": %s',
                    len(chunk), folder_uid, exc)
    if linked:
        logging.info('Linked %d existing record(s) into Nested Share Folder(s)', linked)


def apply_nsf_folder_permissions(
    params: KeeperParams,
    folders: List[ImportSharedFolder],
    manage_users: bool = False,
    manage_records: bool = False,
    can_edit: bool = False,
    can_share: bool = False,
) -> None:
    """Grant NSF folder access from ImportSharedFolder.permissions.

    Each permission may specify an NSF ``role`` (viewer, content-manager,
    full-manager, …). When ``role`` is absent, classic manage_users /
    manage_records flags are mapped via ``classic_perms_to_nsf_role``.
    """
    from ..nested_share_folder.folder_api import grant_folder_access_v3, update_folder_v3
    from ..nested_share_folder.permissions import resolve_role_name

    default_role = classic_perms_to_nsf_role(
        manage_users, manage_records, can_edit, can_share)

    nsf_folders = []
    for fol in folders or []:
        if not fol.uid or not is_nsf_folder(params, fol.uid):
            if not fol.uid and fol.path:
                comps = list(path_components(fol.path))
                parent = ''
                for comp in comps:
                    parent = find_nsf_child(params, comp, parent) or ''
                    if not parent:
                        break
                fol.uid = parent
            if not fol.uid or not is_nsf_folder(params, fol.uid):
                continue
        nsf_folders.append(fol)

    # Keeper keeps parent grants that already flowed into a subfolder when its
    # inheritance is turned off later, so every break must land before any grant.
    failed_inheritance_uids: Set[str] = set()
    inheritance_failures: List[str] = []
    for fol in nsf_folders:
        if getattr(fol, 'break_inheritance', False) is True:
            label = fol.path or fol.uid
            try:
                call_with_throttle_retry(
                    f'NSF folder break inheritance for "{label}"',
                    update_folder_v3,
                    params,
                    fol.uid,
                    inherit_permissions=False,
                )
            except Exception as exc:
                failed_inheritance_uids.add(fol.uid)
                inheritance_failures.append(label)
                logging.error(
                    'Failed to break inheritance on NSF folder "%s": %s',
                    label, exc)
    if inheritance_failures:
        logging.error(
            'These folders still inherit access from their parent and were '
            'skipped for permission grants — manual review required: %s',
            '; '.join(str(label) for label in inheritance_failures))

    granted = 0
    for fol in nsf_folders:
        if fol.uid in failed_inheritance_uids:
            continue
        def _folder_flag(attr, default):
            value = getattr(fol, attr, None)
            return value if value is not None else default

        folder_role = classic_perms_to_nsf_role(
            _folder_flag('manage_users', manage_users),
            _folder_flag('manage_records', manage_records),
            _folder_flag('can_edit', can_edit),
            _folder_flag('can_share', can_share),
        )

        for perm in fol.permissions or []:
            perm: ImportPermission = perm
            explicit_role = (getattr(perm, 'role', None) or '').strip()
            if explicit_role:
                try:
                    resolve_role_name(explicit_role)
                except ValueError as exc:
                    logging.warning(
                        'NSF permission for "%s" on "%s": %s',
                        perm.name or perm.uid, fol.path or fol.uid, exc)
                    continue
                role = explicit_role.strip().lower().replace('_', '-')
                if role == 'shared-manager':
                    role = 'share-manager'
                elif role == 'contributor':
                    role = 'requestor'
            else:
                role = classic_perms_to_nsf_role(
                    perm.manage_users if perm.manage_users is not None else False,
                    perm.manage_records if perm.manage_records is not None else False,
                )
                # Only fill in the folder default when the recipient has no flags of their own;
                # explicit manage_users/manage_records = false is a real viewer and must stay one
                has_own_flags = perm.manage_users is not None or perm.manage_records is not None
                if role == 'viewer' and not has_own_flags and (manage_users or manage_records or can_edit or can_share):
                    role = folder_role if folder_role != 'viewer' else default_role

            name = (perm.name or '').strip()
            raw_uid = perm.uid
            if raw_uid is None or raw_uid == '':
                uid_str = ''
            else:
                uid_str = str(raw_uid).strip()

            try:
                recipient, as_team = _classify_team_uid(name, uid_str)
            except ValueError as exc:
                logging.warning('NSF permission on "%s" skipped: %s', fol.path or fol.uid, exc)
                continue
            if not recipient:
                continue

            try:
                result = call_with_throttle_retry(
                    'NSF folder permission',
                    grant_folder_access_v3,
                    params, fol.uid, recipient, role=role, as_team=as_team,
                )
                if result.get('success'):
                    granted += 1
                else:
                    logging.warning(
                        'NSF permission for "%s" on "%s": %s',
                        recipient, fol.path or fol.uid, result.get('message'))
            except Exception as exc:
                logging.warning(
                    'NSF permission for "%s" on "%s" failed: %s',
                    recipient, fol.path or fol.uid, exc)

    if granted:
        logging.info('Granted %d Nested Share Folder permission(s)', granted)


@dataclass(frozen=True)
class GrantResult:
    """Outcome counts from applying direct NSF record permissions."""

    granted: int = 0
    skipped: int = 0
    failed: int = 0


def _existing_record_shares(params: KeeperParams, record_uid: str) -> Set[Tuple[str, Any]]:
    """Return already-cached direct ``(email_lower, access_role_type)`` pairs for *record_uid*."""
    share_cache = getattr(params, 'nested_share_record_share_cache', None)
    if not isinstance(share_cache, dict):
        return set()
    existing: Set[Tuple[str, Any]] = set()
    for accessor in share_cache.get(record_uid) or []:
        if not isinstance(accessor, dict):
            continue
        if accessor.get('is_inherited'):
            continue
        email = (accessor.get('email') or accessor.get('name') or '').strip().lower()
        role_val = accessor.get('access_role_type', accessor.get('role'))
        if email and role_val is not None:
            existing.add((email, role_val))
    return existing


def apply_nsf_record_permissions(
    params: KeeperParams,
    records: List[ImportRecord],
    dry_run: bool = False,
) -> GrantResult:
    """Apply NSF record-level permissions from ``nsf_record_shares``."""
    from ..nested_share_folder.record_api import batch_create_record_shares_v3
    from ..nested_share_folder.permissions import resolve_role_name

    if not records:
        return GrantResult()

    all_record_shares: List[Dict[str, Any]] = []
    records_with_shares = 0
    already_granted = 0
    failed = 0
    owner = (params.user or '').strip().lower()
    for record in records:
        if not record.nsf_record_shares:
            continue
        records_with_shares += 1

        record_uid = record.uid
        if not record_uid:
            logging.warning(
                'Record "%s" has nsf_record_shares but no uid — cannot apply NSF record shares',
                record.title)
            continue
        cache = getattr(params, 'record_cache', None)
        if not dry_run and isinstance(cache, dict) and cache and record_uid not in cache:
            logging.warning(
                'Record "%s" was not created; skipping NSF shares', record.title or record_uid)
            continue

        existing_shares = _existing_record_shares(params, record_uid)
        for record_share in record.nsf_record_shares:
            recipient = (record_share.recipient_email or '').strip()
            role = (record_share.role or '').strip()
            if not recipient or not role:
                continue
            if owner and recipient.lower() == owner:
                continue

            try:
                role_pb = resolve_role_name(role)
            except ValueError as exc:
                logging.warning(
                    'Invalid NSF role for record "%s": "%s" (%s)',
                    record_uid, role, exc,
                )
                failed += 1
                continue


            if (recipient.lower(), role_pb) in existing_shares or (
                recipient.lower(), role.lower()
            ) in existing_shares:
                already_granted += 1
                continue

            all_record_shares.append({
                'record_uid': record_uid,
                'email': recipient,
                'access_role_type': role_pb,
                'role_name': role,
                'record_title': record.title,
            })

    if not all_record_shares:
        logging.debug(
            'apply_nsf_record_permissions: %d record(s) had shares in import, 0 actionable grants (%d already present)',
            records_with_shares, already_granted)
        return GrantResult(skipped=already_granted, failed=failed)

    granted = 0
    skipped = already_granted
    if dry_run:
        granted = len(all_record_shares)
        for share in all_record_shares:
            logging.info(
                'Would grant NSF record "%s" role "%s" to "%s"',
                share.get('record_title') or share.get('record_uid'),
                share.get('role_name') or share.get('access_role_type'),
                share.get('email'))
    else:
        try:
            results = call_with_throttle_retry(
                f'NSF record permission batch ({len(all_record_shares)} items)',
                batch_create_record_shares_v3,
                params,
                all_record_shares,
            )
        except Exception as exc:
            failed += len(all_record_shares)
            logging.warning('NSF record permission batch failed: %s', exc)
        else:
            if not isinstance(results, list):
                failed += len(all_record_shares)
                logging.warning(
                    'batch_create_record_shares_v3 returned %s, expected list',
                    type(results).__name__,
                )
                results = []
            for entry in results:
                if (
                    not isinstance(entry, tuple)
                    or len(entry) != 2
                    or not isinstance(entry[0], dict)
                    or not isinstance(entry[1], dict)
                ):
                    failed += 1
                    logging.warning('Unexpected NSF record share result entry: %r', entry)
                    continue
                item, result = entry
                if result.get('success'):
                    granted += 1
                    logging.debug(
                        'Granted NSF record share: %s → %s on "%s" (%s) result=%s',
                        item.get('email'), item.get('access_role_type'),
                        item.get('record_title') or item.get('record_uid'),
                        item.get('record_uid'), result)
                elif result.get('skipped'):
                    skipped += 1
                    logging.warning(
                        'NSF record share SKIPPED for "%s" on "%s" (%s): %s',
                        item.get('email'), item.get('record_title') or item.get('record_uid'),
                        item.get('record_uid'), result.get('message') or result)
                else:
                    failed += 1
                    logging.warning(
                        'NSF record share failed for "%s" on "%s" (%s): %s',
                        item.get('email'), item.get('record_title') or item.get('record_uid'),
                        item.get('record_uid'), result.get('message') or result)

    logging.info(
        'NSF record permissions: granted=%d skipped=%d failed=%d (of %d prepared)',
        granted, skipped, failed, len(all_record_shares))
    return GrantResult(granted=granted, skipped=skipped, failed=failed)
