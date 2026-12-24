#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander — Delinea PAM import

from __future__ import annotations

import json
import logging
import re
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union

from ..register import ShareRecordCommand
from ... import api, vault
from ...constants import EMAIL_PATTERN
from ...error import CommandError, KeeperApiError
from ...importer.nsf_import import call_with_throttle_retry
from ...importer.thycotic.pam.constants import (
    FindingCategory,
    PAM_CONFIG_RECORD_VERSION,
    PrincipalKind,
    USERS_SUBFOLDER_SUFFIX,
)
from ...importer.thycotic.pam.models import FindingCollector, Principal, SecretGrantTarget
from ...importer.thycotic.pam.role_mapper import RoleResolver
from ...importer.thycotic.pam.secret_mapper import (
    build_resources_subfolder_name,
    build_users_subfolder_name,
)
from ...nested_share_folder.common import resolve_team_identifier
from ...nested_share_folder.permissions import resolve_role_name
# Looked up via globals() in _NSF_GRANT_BATCHES so tests can patch delinea_access.batch_*.
from ...nested_share_folder.record_api import (  # noqa: F401
    batch_create_record_shares_v3,
    batch_upsert_record_accesses_v3,
)
from ...proto import folder_pb2, record_pb2
from .cyberark_import import is_matching_title
from .nsf_helpers import get_folder_record_uids
from .record_loader import iter_accessible_record_uids, load_pam_record
from keepercommander.commands.pam_import.nsf_helpers import sync_down_preserving_nsf_keys

COMMAND = 'pam project delinea-import'

_EMAIL_RE = re.compile(EMAIL_PATTERN)
_AUTH_ERROR_CODES = frozenset(('session_expired', 'bad_token', 'invalid_session', 'auth_failed'))
_KEEPER_DRIVE_FEATURE = 'keeper_drive'
_PAM_CONFIG_TITLE_SUFFIX = ' Configuration'
_NSF_ACCESS_ACTION_CREATE = 'create'
_CLASSIC_SHARE_ACTION_GRANT = 'grant'
_SHARE_UPDATE_ENDPOINT = 'vault/records_share_update'
_SHARE_SUCCESS_STATUS = 'success'
_SECRET_PERMISSION_CATEGORY = FindingCategory.SECRET_PERMISSION.value

PrincipalResolution = Union[Optional[str], Tuple[Optional[str], PrincipalKind]]



def nsf_available(params) -> bool:
    """Return True when the Nested Share Folder feature is enabled for the account."""
    return not params.is_feature_disallowed(_KEEPER_DRIVE_FEATURE)


def choose_nsf(params, requested: bool, findings: FindingCollector) -> bool:
    """Preflight half of the classic failsafe."""
    if requested and not nsf_available(params):
        findings.add(
            FindingCategory.NESTED_SHARE_FOLDERS.value,
            f'{_KEEPER_DRIVE_FEATURE} is disabled for this account',
            'Imported in classic shared-folder mode',
        )
        return False
    return requested


def _cached_record_version(params, uid: str) -> Optional[int]:
    """Return cached record version if available in a real dict cache, else None."""
    for attr in ('record_cache', 'nested_share_records'):
        cache = getattr(params, attr, None)
        if isinstance(cache, dict) and uid in cache:
            entry = cache[uid]
            if isinstance(entry, dict) and 'version' in entry:
                return entry.get('version')
    return None


def _cached_record_title(params, record_uid: str) -> str:
    """Return cached record title without triggering vault decryption."""
    record_cache = getattr(params, 'record_cache', None)
    if isinstance(record_cache, dict):
        cached = record_cache.get(record_uid)
        if isinstance(cached, dict):
            raw = cached.get('data_unencrypted') or ''
            if isinstance(raw, bytes):
                raw = raw.decode('utf-8', errors='replace')
            if isinstance(raw, str) and raw:
                try:
                    return str(json.loads(raw).get('title') or '')
                except (TypeError, ValueError):
                    pass

    nsf_record_data = getattr(params, 'nested_share_record_data', None)
    if isinstance(nsf_record_data, dict):
        nsf = nsf_record_data.get(record_uid)
        data = nsf.get('data_json') if isinstance(nsf, dict) else None
        if isinstance(data, dict):
            return str(data.get('title') or '')
    return ''


def _record_title(params, record_uid: str) -> str:
    """Return the title of *record_uid* from cache or loaded vault record."""
    title = _cached_record_title(params, record_uid)
    if title:
        return title
    loaded = load_pam_record(params, record_uid)
    return str(getattr(loaded, 'title', None) or '') if loaded else ''


def project_config_uids(params, project_name: str) -> Set[str]:
    """UIDs of PAM configurations titled ``{project_name} Configuration`` or ``... #N``.

    Inspects cached version/title metadata before decrypting records so large
    vaults do not decrypt every non-PAM record during preflight checks.
    """
    base = f'{project_name}{_PAM_CONFIG_TITLE_SUFFIX}'.casefold()
    uids: Set[str] = set()
    for uid in iter_accessible_record_uids(params):
        version = _cached_record_version(params, uid)
        if version is not None and version != PAM_CONFIG_RECORD_VERSION:
            continue
        cached_title = _cached_record_title(params, uid)
        if cached_title and not is_matching_title(cached_title, base):
            continue
        record = load_pam_record(params, uid)
        if (
            isinstance(record, vault.TypedRecord)
            and record.version == PAM_CONFIG_RECORD_VERSION
            and is_matching_title(record.title or '', base)
        ):
            uids.add(uid)
    return uids


def _nsf_folder_keys(params) -> Set[str]:
    folders = getattr(params, 'nested_share_folders', None)
    if isinstance(folders, dict):
        return set(folders)
    return set()


def _is_auth_or_network_error(exc: BaseException) -> bool:
    if isinstance(exc, KeeperApiError):
        code = str(getattr(exc, 'result_code', '') or '').strip().lower()
        return code in _AUTH_ERROR_CODES
    return isinstance(exc, OSError)


def run_with_classic_fallback(
    params,
    project_name: str,
    use_nsf: bool,
    run: Callable[[bool], None],
    findings: FindingCollector,
) -> bool:
    if use_nsf:
        api.sync_down(params)
    before_configs = project_config_uids(params, project_name) if use_nsf else set()
    before_records = set(iter_accessible_record_uids(params)) if use_nsf else set()
    before_nsf = _nsf_folder_keys(params) if use_nsf else set()
    try:
        run(use_nsf)
        return use_nsf
    except (CommandError, KeeperApiError) as exc:
        if (
            not use_nsf
            or _is_auth_or_network_error(exc)
            or 'did not complete' in str(getattr(exc, 'message', exc))
        ):
            raise
        try:
            sync_down_preserving_nsf_keys(params)
        except Exception as sync_exc:
            raise CommandError(
                COMMAND,
                f'Nested Share Folder import failed ({exc}) and vault sync failed ({sync_exc}).',
            ) from exc
        new_configs = project_config_uids(params, project_name) - before_configs
        new_records = set(iter_accessible_record_uids(params)) - before_records
        new_nsf = _nsf_folder_keys(params) - before_nsf
        if new_configs or new_records or new_nsf:
            raise CommandError(
                COMMAND,
                f'Nested Share Folder import failed after partial vault writes were created: {exc}. '
                'Remove the partial project and re-run without --nsf.',
            ) from exc
        logging.warning('Nested Share Folder import failed (%s); retrying in classic mode', exc)
        findings.add(
            FindingCategory.NESTED_SHARE_FOLDERS.value,
            f'NSF import failed: {exc}',
            'Imported in classic mode; delete any empty NSF folders left from the first attempt',
        )
    run(False)
    return False

def locate_record_uid(
    params,
    folder_name: str,
    title: str,
    folder_uid: Optional[str] = None,
    subfolder: Optional[str] = None,
) -> Optional[str]:
    """Return the unique UID of the record titled *title* under *folder_name* or *folder_uid*.

    Args:
        params: Active Keeper session parameters.
        folder_name: Delinea/Keeper shared folder name.
        title: Expected record title.
        folder_uid: Optional subfolder UID (or parent folder UID) to scope lookup.
        subfolder: Optional ``users`` or ``resources`` to search only that leaf.

    Returns:
        Matching record UID when exactly one match exists, else None.
    """
    if subfolder not in (None, 'users', 'resources'):
        raise ValueError(
            f"subfolder must be 'users', 'resources', or None; got {subfolder!r}"
        )
    wanted = (title or '').strip().casefold()
    if not wanted or (not folder_name and not folder_uid):
        return None
    users_name = build_users_subfolder_name(folder_name).casefold()
    resources_name = build_resources_subfolder_name(folder_name).casefold()
    names: Tuple[str, ...] = (
        (users_name,) if subfolder == 'users'
        else (resources_name,) if subfolder == 'resources'
        else (users_name, resources_name)
    )
    candidate_folders = (
        _scoped_folder_uids(params, folder_uid, names)
        if folder_uid
        else _folder_uids_named(params, names)
    )
    matches: List[str] = []
    for candidate_uid in candidate_folders:
        for record_uid in get_folder_record_uids(params, candidate_uid):
            if _record_title(params, record_uid).strip().casefold() == wanted:
                if record_uid not in matches:
                    matches.append(record_uid)
    if len(matches) != 1:
        return None
    return matches[0]


def _iter_cached_folders(params):
    """Yield ``(uid, name, parent_uid)`` across classic and NSF folder caches."""
    for uid, folder in (getattr(params, 'folder_cache', None) or {}).items():
        name = getattr(folder, 'name', None)
        if isinstance(name, str):
            yield uid, name, getattr(folder, 'parent_uid', None)
    for uid, folder in (getattr(params, 'nested_share_folders', None) or {}).items():
        if not isinstance(folder, dict):
            continue
        name = folder.get('name')
        if isinstance(name, str):
            yield uid, name, folder.get('parent_uid')


def _scoped_folder_uids(
    params,
    folder_uid: str,
    names: Tuple[str, ...],
) -> List[str]:
    """Return matching Users/Resources child subfolders under *folder_uid*, else *folder_uid*."""
    seen: Set[str] = set()
    children: List[str] = []
    for uid, name, parent_uid in _iter_cached_folders(params):
        if parent_uid == folder_uid and name.casefold() in names and uid not in seen:
            seen.add(uid)
            children.append(uid)
    return children or [folder_uid]


def _resolve_principal_identity(
    resolve_principal: Callable[[Principal], PrincipalResolution],
    principal: Principal,
) -> Tuple[Optional[str], PrincipalKind]:
    resolved = resolve_principal(principal)
    if isinstance(resolved, tuple) and len(resolved) == 2:
        return resolved[0], resolved[1]
    return resolved, principal.kind


def _queue_team_grant(
    params,
    record_uids: List[str],
    team_name: str,
    role: str,
    *,
    use_nsf: bool,
    label: str,
    nsf_team_batch: List[Tuple[Dict[str, Any], str]],
    findings: FindingCollector,
) -> None:
    if not team_name:
        findings.add(_SECRET_PERMISSION_CATEGORY, label, 'No Keeper team for this principal')
        return
    if not use_nsf:
        findings.add(
            _SECRET_PERMISSION_CATEGORY,
            label,
            'Secret-level team grants are not supported in classic mode',
        )
        return
    resolved_team = resolve_team_identifier(params, team_name)
    if not resolved_team:
        findings.add(_SECRET_PERMISSION_CATEGORY, label, 'No Keeper team for this principal')
        return
    try:
        role_pb = resolve_role_name(role)
    except ValueError as exc:
        findings.add(_SECRET_PERMISSION_CATEGORY, label, str(exc))
        return
    team_uid_b64, _ = resolved_team
    for record_uid in record_uids:
        nsf_team_batch.append((
            {
                'record_uid': record_uid,
                'accessor_uid': team_uid_b64,
                'access_type': folder_pb2.AT_TEAM,
                'access_role_type': role_pb,
                'action': _NSF_ACCESS_ACTION_CREATE,
            },
            label,
        ))


def _queue_or_apply_user_grant(
    params,
    record_uids: List[str],
    record_title: str,
    email: str,
    role: str,
    *,
    owner: str,
    use_nsf: bool,
    label: str,
    nsf_user_batch: List[Tuple[Dict[str, Any], str]],
    findings: FindingCollector,
) -> int:
    if not _EMAIL_RE.fullmatch(email):
        findings.add(_SECRET_PERMISSION_CATEGORY, label, 'No Keeper user for this principal')
        return 0
    if owner and email.casefold() == owner:
        return 0
    if use_nsf:
        try:
            role_pb = resolve_role_name(role)
        except ValueError as exc:
            findings.add(_SECRET_PERMISSION_CATEGORY, label, str(exc))
            return 0
        for record_uid in record_uids:
            nsf_user_batch.append((
                {
                    'record_uid': record_uid,
                    'email': email,
                    'access_role_type': role_pb,
                    'record_title': record_title,
                },
                label,
            ))
        return 0

    applied = 0
    for record_uid in record_uids:
        try:
            if _grant_classic(params, record_uid, email, role, findings=findings, label=label):
                applied += 1
        except Exception as exc:
            findings.add(_SECRET_PERMISSION_CATEGORY, label, str(getattr(exc, 'message', exc)))
    return applied


def apply_secret_grants(
    params,
    targets: List[SecretGrantTarget],
    use_nsf: bool,
    resolve_principal: Callable[[Principal], PrincipalResolution],
    findings: FindingCollector,
) -> int:
    """Apply secret-level grants to imported records; returns the number applied.

    NSF mode batches user shares via ``batch_create_record_shares_v3`` and team
    shares via ``batch_upsert_record_accesses_v3`` with throttle retries.
    Classic mode applies user shares through ``ShareRecordCommand`` and surfaces
    explicit findings for unsupported team record shares.

    Args:
        params: Active Keeper session parameters.
        targets: Secret grant targets produced during mapping/import.
        use_nsf: True when imported into Nested Share Folders.
        resolve_principal: Callback returning Keeper email/team name (or
            ``(identifier, PrincipalKind)``).
        findings: Collector for unresolved principals, missing records, or errors.

    Returns:
        Total number of record grants confirmed applied.
    """
    if not targets:
        return 0
    
    if use_nsf:
        sync_down_preserving_nsf_keys(params)
    else:
        api.sync_down(params)

    owner = (getattr(params, 'user', None) or '').strip().casefold()
    nsf_user_batch: List[Tuple[Dict[str, Any], str]] = []
    nsf_team_batch: List[Tuple[Dict[str, Any], str]] = []
    applied = sum(
        _queue_target_grants(
            params, target, use_nsf, resolve_principal, findings,
            owner, nsf_user_batch, nsf_team_batch,
        )
        for target in targets
    )
    return applied + _flush_nsf_grant_batches(
        params, nsf_user_batch, nsf_team_batch, findings,
    )


def _queue_target_grants(
    params,
    target: SecretGrantTarget,
    use_nsf: bool,
    resolve_principal: Callable[[Principal], PrincipalResolution],
    findings: FindingCollector,
    owner: str,
    nsf_user_batch: List[Tuple[Dict[str, Any], str]],
    nsf_team_batch: List[Tuple[Dict[str, Any], str]],
) -> int:
    record_uids = _target_record_uids(params, target, findings=findings)
    if not record_uids:
        if not target.record_title and not target.resource_title:
            findings.add(
                _SECRET_PERMISSION_CATEGORY,
                str(target.secret_id or 'unknown'),
                'Imported record was not found or title was ambiguous',
            )
        return 0
    return sum(
        _queue_one_grant(
            params, target, grant, record_uids, use_nsf, resolve_principal,
            findings, owner, nsf_user_batch, nsf_team_batch,
        )
        for grant in target.grants
    )


def _queue_one_grant(
    params,
    target: SecretGrantTarget,
    grant,
    record_uids: List[str],
    use_nsf: bool,
    resolve_principal: Callable[[Principal], PrincipalResolution],
    findings: FindingCollector,
    owner: str,
    nsf_user_batch: List[Tuple[Dict[str, Any], str]],
    nsf_team_batch: List[Tuple[Dict[str, Any], str]],
) -> int:
    identifier, kind = _resolve_principal_identity(resolve_principal, grant.principal)
    clean_id = (identifier or '').strip()
    label = f'{target.record_title}/{grant.principal.name or clean_id or grant.role}'
    if kind is PrincipalKind.TEAM:
        _queue_team_grant(
            params, record_uids, clean_id, grant.role,
            use_nsf=use_nsf, label=label, nsf_team_batch=nsf_team_batch, findings=findings,
        )
        return 0
    return _queue_or_apply_user_grant(
        params, record_uids, target.record_title, clean_id, grant.role,
        owner=owner, use_nsf=use_nsf, label=label,
        nsf_user_batch=nsf_user_batch, findings=findings,
    )


# Attribute names (not bound callables) so tests can patch
# ``delinea_access.batch_*`` and production still picks up the live functions.
_NSF_GRANT_BATCHES = (
    ('NSF record permission batch', 'batch_create_record_shares_v3', 'user'),
    ('NSF team record permission batch', 'batch_upsert_record_accesses_v3', 'team'),
)


def _flush_single_nsf_batch(params, description, batch_fn, entries, findings) -> int:
    if not entries:
        return 0
    return _execute_nsf_share_batch(description, batch_fn, params, entries, findings)


def _flush_nsf_grant_batches(
    params,
    nsf_user_batch: List[Tuple[Dict[str, Any], str]],
    nsf_team_batch: List[Tuple[Dict[str, Any], str]],
    findings: FindingCollector,
) -> int:
    batches = {'user': nsf_user_batch, 'team': nsf_team_batch}
    return sum(
        _flush_single_nsf_batch(
            params, description, globals()[batch_attr], batches[batch_key], findings,
        )
        for description, batch_attr, batch_key in _NSF_GRANT_BATCHES
    )


def _execute_nsf_share_batch(
    description: str,
    batch_fn: Callable[..., List[Tuple[Dict[str, Any], Dict[str, Any]]]],
    params,
    entries: List[Tuple[Dict[str, Any], str]],
    findings: FindingCollector,
) -> int:
    """Execute a batched NSF share call and tally successful grants."""
    payloads = [item for item, _label in entries]
    labels = [label for _item, label in entries]
    try:
        outcomes = call_with_throttle_retry(
            f'{description} ({len(payloads)} items)',
            batch_fn,
            params,
            payloads,
        )
    except Exception as exc:
        for label in labels:
            findings.add(_SECRET_PERMISSION_CATEGORY, label, str(getattr(exc, 'message', exc)))
        return 0

    applied = 0
    # Skipped items are appended before the items that were sent, so position
    # does not match the request. Match the same dict the batch call returned.
    label_by_item = {id(item): label for item, label in entries}
    for entry in outcomes or []:
        if not isinstance(entry, tuple) or len(entry) != 2:
            findings.add(
                _SECRET_PERMISSION_CATEGORY, 'unknown', 'Unexpected share response shape')
            continue
        item, result = entry
        label = label_by_item.get(id(item), 'unknown')
        if isinstance(result, dict) and result.get('success'):
            applied += 1
        else:
            msg = (result.get('message') if isinstance(result, dict) else None) or 'Keeper did not apply the share'
            findings.add(_SECRET_PERMISSION_CATEGORY, label, str(msg))
    return applied


def _target_record_uids(
    params,
    target: SecretGrantTarget,
    findings: Optional[FindingCollector] = None,
) -> List[str]:
    """Return target user/login and resource record UIDs, resolving each independently."""
    found: List[str] = []
    folder_uid = target.folder_uid or None
    slots = (
        (target.record_uid, target.record_title, 'users', 'user'),
        (target.resource_uid, target.resource_title, 'resources', 'resource'),
    )
    for known_uid, title, subfolder, kind_label in slots:
        record_uid = known_uid
        if not record_uid and title:
            record_uid = locate_record_uid(
                params,
                target.folder_name,
                title,
                folder_uid=folder_uid,
                subfolder=subfolder,
            ) or ''
            if not record_uid and findings is not None:
                label = target.record_title if subfolder == 'users' else f'{target.record_title or title} ({kind_label}: {title})'
                findings.add(
                    _SECRET_PERMISSION_CATEGORY,
                    label,
                    f'Imported {kind_label} record was not found or title was ambiguous',
                )
        if record_uid and record_uid not in found:
            found.append(record_uid)
    return found


def _folder_uids_named(params, names: Tuple[str, ...]) -> List[str]:
    users_suffix = USERS_SUBFOLDER_SUFFIX.casefold()
    matched = [
        (0 if name.casefold().endswith(users_suffix) else 1, uid)
        for uid, name, _parent_uid in _iter_cached_folders(params)
        if name.casefold() in names
    ]
    matched.sort(key=lambda item: item[0])
    return [uid for _priority, uid in matched]


def _grant_classic(
    params,
    record_uid: str,
    email: str,
    role: str,
    findings: FindingCollector,
    label: str,
) -> bool:
    flags = RoleResolver.to_classic_record_flags(role)
    if flags is None:
        findings.add(_SECRET_PERMISSION_CATEGORY, label, 'No classic record permission for this role')
        return False
    can_edit, can_share = flags
    request = ShareRecordCommand.prep_request(params, {
        'record': record_uid,
        'email': [email],
        'action': _CLASSIC_SHARE_ACTION_GRANT,
        'can_edit': can_edit,
        'can_share': can_share,
    })
    if request is None:
        findings.add(_SECRET_PERMISSION_CATEGORY, label, 'Keeper could not prepare the share')
        return False
    response = api.communicate_rest(
        params, request, _SHARE_UPDATE_ENDPOINT, rs_type=record_pb2.RecordShareUpdateResponse
    )
    statuses: List[Any] = []
    for attr in ('addSharedRecordStatus', 'updateSharedRecordStatus'):
        entries = getattr(response, attr, None)
        if entries:
            statuses.extend(entries)
    if not statuses:
        findings.add(_SECRET_PERMISSION_CATEGORY, label, 'Keeper returned no share status')
        return False
    for status_rs in statuses:
        if getattr(status_rs, 'status', None) != _SHARE_SUCCESS_STATUS:
            msg = getattr(status_rs, 'message', None) or 'Keeper rejected the record share'
            findings.add(_SECRET_PERMISSION_CATEGORY, label, str(msg))
            return False
    return True
