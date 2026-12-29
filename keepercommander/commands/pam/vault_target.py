import logging

from ..folder import FolderMoveCommand
from ..pam_import.record_loader import load_pam_record
from ... import api, record_management, vault, vault_extensions
from ...error import CommandError
from ...nested_share_folder.folder_record_api import move_record_v3
from ...nested_share_folder.permissions import ROLE_NAME_MAP
from ...subfolder import BaseFolderNode, get_folder_path, try_resolve_path
from .config_facades import PamConfigurationRecordFacade


def is_nested_share_folder(params, folder_uid):
    if not folder_uid:
        return False

    if folder_uid in getattr(params, 'nested_share_folders', {}):
        return True

    subfolder = getattr(params, 'subfolder_cache', {}).get(folder_uid)
    if isinstance(subfolder, dict) and subfolder.get('source') == 'nested_share_folder':
        return True

    folder = getattr(params, 'folder_cache', {}).get(folder_uid)
    return bool(folder and getattr(folder, 'type', None) == BaseFolderNode.NestedShareFolderType)


def resolve_pam_folder_uid(params, folder_name, allow_legacy_user=False):
    if not folder_name:
        return None

    if folder_name in getattr(params, 'shared_folder_cache', {}):
        return folder_name

    if allow_legacy_user and folder_name in getattr(params, 'folder_cache', {}):
        return folder_name

    if is_nested_share_folder(params, folder_name):
        return folder_name

    rs = try_resolve_path(params, folder_name)
    if rs:
        folder, remainder = rs
        if folder and not remainder and folder.uid:
            if (folder.type == BaseFolderNode.SharedFolderType
                    or (allow_legacy_user and folder.uid in getattr(params, 'folder_cache', {}))
                    or is_nested_share_folder(params, folder.uid)):
                return folder.uid

    nsf_matches = [
        uid for uid, folder in getattr(params, 'nested_share_folders', {}).items()
        if str(folder.get('name', '')).casefold() == str(folder_name).casefold()
    ]
    if len(nsf_matches) == 1:
        return nsf_matches[0]

    return None


def pam_folder_exists(params, folder_uid):
    if not folder_uid:
        return False
    if folder_uid in getattr(params, 'folder_cache', {}):
        return True
    return is_nested_share_folder(params, folder_uid)


def get_pam_folder_path(params, folder_uid, delimiter='/'):
    if not folder_uid:
        return ''

    parts = []
    uid = folder_uid
    seen = set()
    while uid and uid not in seen:
        seen.add(uid)
        folder = getattr(params, 'folder_cache', {}).get(uid)
        if folder is not None:
            name = str(folder.name or '').replace(delimiter, delimiter * 2)
            parts.insert(0, name)
            uid = folder.parent_uid
            continue

        nsf = getattr(params, 'nested_share_folders', {}).get(uid)
        if nsf:
            name = str(nsf.get('name', '')).replace(delimiter, delimiter * 2)
            parts.insert(0, name)
            uid = nsf.get('parent_uid')
            continue
        break

    if parts:
        return delimiter.join(parts)
    return get_folder_path(params, folder_uid, delimiter=delimiter)


def resolve_pam_application_folder(params, pam_config_uid, command='pam'):
    pam_config_record = vault.KeeperRecord.load(params, pam_config_uid)
    if not pam_config_record:
        raise CommandError(command, f'PAM Configuration not found: {pam_config_uid}')

    facade = PamConfigurationRecordFacade()
    facade.record = pam_config_record
    facade.load_typed_fields()
    folder_uid = facade.folder_uid
    if not folder_uid:
        raise CommandError(
            command,
            f"PAM Configuration '{pam_config_record.title}' has no application folder configured.\n"
            f'Please configure the application folder in the PAM Configuration record.')

    if not pam_folder_exists(params, folder_uid):
        raise CommandError(
            command,
            f'Application folder (UID: {folder_uid}) not found in vault.\n'
            f'Ensure the folder is shared with you.')

    return folder_uid, get_pam_folder_path(params, folder_uid)


def _find_child_folder(params, parent_uid, name=None, name_suffix=None):
    if not parent_uid:
        return None

    parent_uid = parent_uid or None
    for uid, folder in getattr(params, 'folder_cache', {}).items():
        if folder.parent_uid != parent_uid:
            continue
        folder_name = str(folder.name or '')
        if name is not None and folder_name == name:
            return uid
        if name_suffix is not None and folder_name.endswith(name_suffix):
            return uid

    for uid, folder in getattr(params, 'nested_share_folders', {}).items():
        if folder.get('parent_uid') != parent_uid:
            continue
        folder_name = str(folder.get('name', ''))
        if name is not None and folder_name == name:
            return uid
        if name_suffix is not None and folder_name.endswith(name_suffix):
            return uid

    return None


def find_nsf_users_subfolder(params, parent_uid):
    return _find_child_folder(params, parent_uid, name_suffix=' - Users')


def records_in_folder(params, folder_uid):
    records = set((getattr(params, 'subfolder_record_cache', None) or {}).get(folder_uid, set()) or set())
    nsf_records = getattr(params, 'nested_share_folder_records', None) or {}
    if folder_uid in nsf_records:
        records.update(nsf_records[folder_uid] or set())
    return records


def resolve_provision_target_folder(params, pam_config_uid, folder_spec=None, department='Default',
                                      command='pam'):
    app_uid, app_path = resolve_pam_application_folder(params, pam_config_uid, command=command)

    if folder_spec:
        folder_spec = str(folder_spec).strip()
        resolved = resolve_pam_folder_uid(params, folder_spec, allow_legacy_user=True)
        if resolved:
            return resolved
        if folder_spec in getattr(params, 'shared_folder_cache', {}):
            return folder_spec
        relative = folder_spec.strip('/')
        if is_nested_share_folder(params, app_uid):
            return ensure_pam_folder_path(params, app_uid, relative, command=command)
        if app_path:
            return _ensure_legacy_folder_path(params, f'{app_path}/{relative}', command=command)
        return _ensure_legacy_folder_path(params, relative, command=command)

    if is_nested_share_folder(params, app_uid):
        users_uid = find_nsf_users_subfolder(params, app_uid)
        if users_uid:
            return users_uid
        return ensure_pam_folder_path(params, app_uid, f'PAM Users/{department}', command=command)

    target_path = f'{app_path}/PAM Users/{department}' if app_path else f'PAM Users/{department}'
    return _ensure_legacy_folder_path(params, target_path, command=command)


def resolve_access_user_save_folder(params, config_uid, folder_spec=None, command='pam-access-user-provision'):
    if folder_spec:
        folder_uid = resolve_pam_folder_uid(params, folder_spec, allow_legacy_user=True)
        if not folder_uid:
            raise CommandError(command, f'Folder not found: {folder_spec}')
        return folder_uid

    app_uid, _ = resolve_pam_application_folder(params, config_uid, command=command)
    if is_nested_share_folder(params, app_uid):
        return find_nsf_users_subfolder(params, app_uid) or app_uid
    return app_uid


def _ensure_legacy_folder_path(params, folder_path, command='pam'):
    folder_uid = None
    rs = try_resolve_path(params, folder_path)
    if rs:
        folder_node, remainder = rs
        if folder_node and not remainder:
            folder_uid = folder_node.uid

    if folder_uid:
        return folder_uid

    from ..folder import FolderMakeCommand
    components = [x.strip() for x in str(folder_path or '').replace('\\', '/').split('/') if x.strip()]
    current_path = ''
    for i, component in enumerate(components):
        current_path = f'{current_path}/{component}' if current_path else component
        rs = try_resolve_path(params, current_path)
        if rs and rs[0] and not rs[1]:
            continue
        FolderMakeCommand().execute(
            params,
            folder=current_path,
            shared_folder=(i == 0),
            user_folder=(i != 0),
        )
        api.sync_down(params)

    rs = try_resolve_path(params, folder_path)
    if rs and rs[0] and not rs[1]:
        return rs[0].uid
    raise CommandError(command, f'Folder path creation succeeded but final UID not found: {folder_path}')


def get_pam_folder_info(params, folder_uid):
    # type: (...) -> Optional[dict]
    """Return folder name, uid, and type for a PAM configuration target folder."""
    if not folder_uid:
        return None
    if folder_uid in getattr(params, 'shared_folder_cache', {}):
        sf = api.get_shared_folder(params, folder_uid)
        return {
            'uid': folder_uid,
            'name': sf.name if sf else folder_uid,
            'type': 'shared_folder',
        }
    if is_nested_share_folder(params, folder_uid):
        nsf = getattr(params, 'nested_share_folders', {}).get(folder_uid, {})
        return {
            'uid': folder_uid,
            'name': nsf.get('name', folder_uid),
            'type': 'nested_share_folder',
        }
    folder = getattr(params, 'folder_cache', {}).get(folder_uid)
    if folder:
        return {
            'uid': folder_uid,
            'name': folder.name,
            'type': 'user_folder',
        }
    return {'uid': folder_uid, 'name': folder_uid, 'type': 'unknown'}


def format_pam_folder_display(folder_info):
    # type: (Optional[dict]) -> str
    if not folder_info:
        return ''
    suffix = ' [NSF]' if folder_info.get('type') == 'nested_share_folder' else ''
    return f'{folder_info["name"]} ({folder_info["uid"]}){suffix}'


def resolve_pam_config_folder_info(params, facade, record_uid):
    # type: (...) -> Optional[dict]
    from ...subfolder import find_parent_top_folder

    folder_info = get_pam_folder_info(params, facade.folder_uid)
    if folder_info and folder_info.get('type') != 'unknown':
        return folder_info
    shared_folder_parents = find_parent_top_folder(params, record_uid)
    if shared_folder_parents:
        sf = shared_folder_parents[0]
        return {'uid': sf.uid, 'name': sf.name, 'type': 'shared_folder'}
    return folder_info


def pam_folder_json_payload(folder_info):
    # type: (Optional[dict]) -> dict
    payload = {}
    if not folder_info:
        return payload
    payload['folder'] = folder_info
    if folder_info.get('type') == 'shared_folder':
        payload['shared_folder'] = {
            'name': folder_info.get('name'),
            'uid': folder_info.get('uid'),
        }
    return payload


def record_exists_in_vault(params, record_uid):
    # type: (...) -> bool
    from ..nested_share_folder.helpers import is_nested_share_record

    if not record_uid:
        return False
    return (record_uid in getattr(params, 'record_cache', {})
            or is_nested_share_record(params, record_uid))


def _record_matches_type(record, rec_type):
    # type: (...) -> bool
    if not rec_type:
        return True
    record_type = getattr(record, 'record_type', None)
    if isinstance(rec_type, str):
        return record_type == rec_type
    try:
        return record_type in rec_type
    except TypeError:
        return record_type == rec_type


def resolve_pam_record(params, identifier, rec_type=None):
    # type: (...) -> Optional[vault.KeeperRecord]
    """Resolve a record by UID, folder path, or title including Nested Share Records.

    *rec_type* may be a single record type string or a collection of allowed types.
    """
    if not identifier:
        return None

    try:
        from ..pam_import.record_loader import load_pam_record
        rec = load_pam_record(params, identifier)
        if rec and _record_matches_type(rec, rec_type):
            return rec
    except Exception:
        pass

    if identifier in getattr(params, 'record_cache', {}):
        rec = vault.KeeperRecord.load(params, identifier)
        if rec and _record_matches_type(rec, rec_type):
            return rec

    from ...nested_share_folder import removal_api as _nsf
    resolved_uid = _nsf.resolve_nested_share_record_uid(params, identifier)
    if resolved_uid:
        rec = vault.KeeperRecord.load(params, resolved_uid)
        if rec and _record_matches_type(rec, rec_type):
            return rec

    rs = try_resolve_path(params, identifier)
    if rs is not None:
        folder, record_title = rs
        if folder is not None and record_title is not None:
            folder_uid = folder.uid or ''
            for uid in records_in_folder(params, folder_uid):
                record = vault.KeeperRecord.load(params, uid)
                if record and record.title.casefold() == record_title.casefold():
                    if _record_matches_type(record, rec_type):
                        return record

    l_name = identifier.casefold()
    matches = []
    for record_uid in getattr(params, 'record_cache', {}):
        record = vault.KeeperRecord.load(params, record_uid)
        if record and record.title.casefold() == l_name:
            if _record_matches_type(record, rec_type):
                matches.append(record)
                if len(matches) > 1:
                    break
    if len(matches) == 1:
        return matches[0]
    return None


def get_vault_record_title_type(params, record_uid):
    # type: (...) -> tuple
    rec = vault.KeeperRecord.load(params, record_uid)
    if rec:
        return rec.title or '[untitled]', rec.record_type or '[unknown]'
    nsf_data = getattr(params, 'nested_share_record_data', {}).get(record_uid, {})
    data_json = nsf_data.get('data_json', {}) if isinstance(nsf_data, dict) else {}
    if isinstance(data_json, dict) and data_json:
        return (data_json.get('title') or '[record inaccessible]',
                data_json.get('type') or '[record inaccessible]')
    return '[record inaccessible]', '[record inaccessible]'


def traverse_pam_folder_subtree(params, root_folder_uid, callback):
    # type: (...) -> None
    seen = set()
    queue = [root_folder_uid]
    while queue:
        f_uid = queue.pop(0)
        if not f_uid or f_uid in seen:
            continue
        seen.add(f_uid)
        callback(f_uid)
        folder = getattr(params, 'folder_cache', {}).get(f_uid)
        if folder and folder.subfolders:
            for child_uid in folder.subfolders:
                if child_uid not in seen:
                    queue.append(child_uid)
        for uid, nsf in getattr(params, 'nested_share_folders', {}).items():
            if nsf.get('parent_uid') == f_uid and uid not in seen:
                queue.append(uid)


def collect_pam_folder_uids(params, folder_name):
    # type: (...) -> set
    folder_uids = set()
    if not folder_name:
        return folder_uids

    resolved = resolve_pam_folder_uid(params, folder_name, allow_legacy_user=True)
    if resolved:
        traverse_pam_folder_subtree(params, resolved, folder_uids.add)
        return folder_uids

    rs = try_resolve_path(params, folder_name, find_all_matches=True)
    if rs is not None:
        folder, record_title = rs
        if not record_title:
            folders = folder if isinstance(folder, list) else [folder]
            for f in folders:
                if isinstance(f, BaseFolderNode) and f.uid:
                    traverse_pam_folder_subtree(params, f.uid, folder_uids.add)

    return folder_uids


def find_pam_records_by_search(params, search_str, record_version=3, record_types=None):
    # type: (...) -> list
    types = tuple(record_types) if record_types else None
    records = list(vault_extensions.find_records(
        params, search_str=search_str, record_version=record_version, record_type=types))
    if search_str and len(records) == 0:
        rec = resolve_pam_record(params, search_str)
        if isinstance(rec, vault.TypedRecord):
            if rec.version == record_version and (not types or rec.record_type in types):
                records = [rec]
    return [r for r in records if isinstance(r, vault.TypedRecord)]


def _find_child_folder_uid(params, parent_uid, name):
    return _find_child_folder(params, parent_uid, name=name)


def ensure_pam_folder_path(params, base_folder_uid, relative_path, command='pam'):
    if not base_folder_uid:
        raise CommandError(command, 'Base folder UID is required')

    if base_folder_uid not in getattr(params, 'folder_cache', {}) \
            and base_folder_uid not in getattr(params, 'nested_share_folders', {}):
        raise CommandError(command, f'Base folder "{base_folder_uid}" not found')

    components = [x.strip() for x in str(relative_path or '').replace('\\', '/').split('/') if x.strip()]
    current_uid = base_folder_uid
    if not components:
        return current_uid

    for component in components:
        child_uid = _find_child_folder_uid(params, current_uid, component)
        if child_uid:
            current_uid = child_uid
            continue

        if is_nested_share_folder(params, current_uid):
            from ...nested_share_folder.folder_api import create_folder_v3
            result = create_folder_v3(params, component, parent_uid=current_uid)
            if isinstance(result, dict) and result.get('success') is False:
                raise CommandError(command, result.get('message') or 'Failed to create Nested Share Folder')
            current_uid = result.get('folder_uid') if isinstance(result, dict) else None
            api.sync_down(params)
        else:
            from ..folder import FolderMakeCommand
            parent_path = get_folder_path(params, current_uid)
            folder_path = f'{parent_path}{component}' if parent_path else component
            FolderMakeCommand().execute(params, folder=folder_path, user_folder=True)
            api.sync_down(params)
            current_uid = _find_child_folder_uid(params, current_uid, component)

        if not current_uid:
            raise CommandError(command, f'Folder creation succeeded but UID not found: {component}')

    return current_uid


def place_record_in_folder(params, record_uid, folder_uid, command='pam'):
    from ..nested_share_folder.helpers import normalize_nsf_user_message

    if not folder_uid:
        raise CommandError(command, 'Target folder UID is required')

    folder_cache = getattr(params, 'folder_cache', {})
    nsf_cache = getattr(params, 'nested_share_folders', {})
    if folder_uid not in folder_cache and folder_uid not in nsf_cache:
        raise CommandError(command, f'Folder "{folder_uid}" not found')

    if is_nested_share_folder(params, folder_uid):
        result = move_record_v3(params, record_uid, to_folder_uid=folder_uid)
        if isinstance(result, dict) and result.get('success') is False:
            message = normalize_nsf_user_message(result.get('message')) or \
                'Failed to place record in Nested Share Folder'
            lowered = message.casefold()
            if any(token in lowered for token in ('denied', 'permission', 'forbidden', 'read-only')):
                message = (
                    f'{message}. Verify you have record-management permission '
                    f'on the Nested Share Folder.'
                )
            raise CommandError(command, message)
        api.sync_down(params)
    else:
        FolderMoveCommand().execute(params, src=record_uid, dst=folder_uid, force=True)


def create_record_in_folder(params, record, folder_uid=None, command='pam'):
    if folder_uid and is_nested_share_folder(params, folder_uid):
        from ... import vault_extensions
        from ...nested_share_folder.record_api import create_record_v3
        from ..nested_share_folder.helpers import normalize_nsf_user_message

        if not isinstance(record, vault.TypedRecord):
            raise CommandError(command, 'Nested Share Folder record creation requires a typed record')

        result = create_record_v3(
            params,
            folder_uid=folder_uid,
            record_data=vault_extensions.extract_typed_record_data(record),
        )
        if not result.get('success'):
            raise CommandError(command, normalize_nsf_user_message(result.get('message')) or
                               'Failed to create record in Nested Share Folder')
        record.record_uid = result['record_uid']
        from ..pam_import.nsf_helpers import sync_down_preserving_nsf_keys
        sync_down_preserving_nsf_keys(params)
    else:
        record_management.add_record_to_folder(params, record, folder_uid)


def create_pam_configuration_in_folder(params, record, folder_uid, command='pam-config-new'):
    """Create a v6 PAM configuration in *folder_uid* using NSF or classic placement."""
    from .config_helper import pam_configuration_create_record_nsf, pam_configuration_create_record_v6

    if is_nested_share_folder(params, folder_uid):
        pam_configuration_create_record_nsf(params, record, folder_uid)
        from ..pam_import.nsf_helpers import sync_down_preserving_nsf_keys
        sync_down_preserving_nsf_keys(params)
        return

    pam_configuration_create_record_v6(params, record, folder_uid)
    api.sync_down(params)
    place_record_in_folder(params, record.record_uid, folder_uid, command=command)


def is_pam_nsf_record(params, record_uid):
    """Return True when a PAM record lives in NSF caches or an NSF folder."""
    if not record_uid:
        return False
    if record_uid in (getattr(params, 'nested_share_records', None) or {}):
        return True
    if record_uid in (getattr(params, 'nested_share_record_data', None) or {}):
        return True
    try:
        from ...subfolder import find_folders
        for folder_uid in find_folders(params, record_uid):
            if is_nested_share_folder(params, folder_uid):
                return True
    except Exception as e:
        # Fail open to the classic update path when folder lookup fails.
        # NSF records missing from nested_share_* caches can then silently use
        # classic update_record and appear not to persist.
        logging.debug(
            'is_pam_nsf_record: folder lookup failed for record %s (%s); '
            'treating as classic/non-NSF',
            record_uid, e)
    return False


def reload_pam_record_if_nsf_updated(params, record, record_uid, was_nsf_updated):
    """Reload a PAM record from cache if it was updated via NSF.

    After NSF updates, the in-memory record object becomes stale. This helper
    reloads it from the refreshed cache. For classic updates, returns the record
    unchanged since classic updates use deferred sync (no immediate cache refresh).

    Raises CommandError if NSF update occurred but reload fails, rather than
    proceeding with known-stale data (which reintroduces the field-reversion bug).
    """
    if was_nsf_updated:
        from ..pam_import.record_loader import load_pam_record
        reloaded = load_pam_record(params, record_uid)
        if not reloaded:
            raise CommandError('pam', f'Failed to reload NSF-updated record {record_uid} from cache after sync. '
                             'Record data may be stale; aborting edit to prevent field reversion.')
        return reloaded
    return record


def _nsf_record_link_changes(params, record):
    """``({ref_uid: ref_key}, [ref_uid])`` to link / unlink, comparing *record* with its cached copy."""
    existing = load_pam_record(params, record.record_uid)
    existing_refs = (vault_extensions.extract_typed_record_refs(existing)
                     if isinstance(existing, vault.TypedRecord) else set())
    refs = vault_extensions.extract_typed_record_refs(record)
    links_add = {}
    for ref in refs.difference(existing_refs):
        ref_key = (record.linked_keys or {}).get(ref)
        if not ref_key:
            ref_record = vault.KeeperRecord.load(params, ref)
            if ref_record:
                ref_key = ref_record.record_key
        if ref_key:
            links_add[ref] = ref_key
    return links_add, list(existing_refs.difference(refs))


def update_pam_record(params, record, command='pam', force_nsf=False, link_refs=False) -> bool:
    """Update a PAM record via NSF v3 API or classic record_management.

    Returns True if the record was updated via NSF and the in-memory object is now stale
    and must be reloaded from cache. Returns False for classic updates using deferred sync.

    *link_refs*: on the NSF path, also link / unlink refs (files) added to / removed from the record.
    The classic path always does.
    """
    from ..nested_share_folder.helpers import normalize_nsf_user_message
    from ...nested_share_folder.record_api import update_record_v3

    use_nsf = force_nsf or is_pam_nsf_record(params, getattr(record, 'record_uid', None))
    if use_nsf:
        if not isinstance(record, vault.TypedRecord):
            raise CommandError(command, 'Nested Share Folder record update requires a typed record')

        links_add, links_remove = _nsf_record_link_changes(params, record) if link_refs else (None, None)
        result = update_record_v3(
            params,
            record.record_uid,
            data=vault_extensions.extract_typed_record_data(record),
            record_links_add=links_add,
            record_links_remove=links_remove,
        )
        if not result.get('success'):
            raise CommandError(command, normalize_nsf_user_message(result.get('message')) or
                               'Failed to update record in Nested Share Folder')
        from ..pam_import.nsf_helpers import sync_down_preserving_nsf_keys
        sync_down_preserving_nsf_keys(params)
        return True
    else:
        record_management.update_record(params, record)
        # Defer vault refresh so a second classic edit in the same session does
        # not send a stale record_cache revision (no immediate sync_down here).
        params.sync_data = True
        return False


def execute_record_add_in_folder(params, args, folder_uid, command='pam',
                                 sync_after=True):
    """Add a record in *folder_uid*, using NSF-native creation when needed.

    When *sync_after* is False, NSF callers can defer sync_down to a batch
    boundary (avoids one sync per record during large PAM imports).
    """
    from ..record_edit import RecordAddCommand
    from ..nested_share_folder.record_commands import NestedShareRecordAddCommand

    record_args = dict(args or {})
    if folder_uid and is_nested_share_folder(params, folder_uid):
        nsf_args = dict(record_args)
        nsf_args.pop('folder', None)
        nsf_args['folder_uid'] = folder_uid
        uid = NestedShareRecordAddCommand().execute(params, **nsf_args)
        if uid and sync_after:
            from ..pam_import.nsf_helpers import sync_down_preserving_nsf_keys
            sync_down_preserving_nsf_keys(params)
        return uid

    record_args['folder'] = folder_uid
    return RecordAddCommand().execute(params, **record_args)


def execute_record_v3_add_in_folder(params, args, folder_uid, command='pam',
                                    sync_after=True):
    """Add a v3 typed record in *folder_uid*, using NSF-native creation when needed.

    When *sync_after* is False, NSF callers can defer sync_down to a batch
    boundary (avoids one sync per record during large PAM imports).
    """
    import json

    from ..recordv3 import RecordAddCommand
    from ..nested_share_folder.helpers import normalize_nsf_user_message
    from ...nested_share_folder.record_api import create_record_v3

    record_args = dict(args or {})
    if folder_uid and is_nested_share_folder(params, folder_uid):
        data = record_args.get('data')
        if not data:
            raise CommandError(command, 'Record data is required for Nested Share Folder creation')
        if isinstance(data, str):
            data = json.loads(data)
        result = create_record_v3(
            params,
            folder_uid=folder_uid,
            record_data=data,
            record_uid=record_args.get('record_uid') or data.get('uid'),
        )
        if not result.get('success'):
            raise CommandError(command, normalize_nsf_user_message(result.get('message')) or
                               'Failed to create record in Nested Share Folder')
        if sync_after:
            from ..pam_import.nsf_helpers import sync_down_preserving_nsf_keys
            sync_down_preserving_nsf_keys(params)
        return result['record_uid']

    record_args['folder'] = folder_uid
    return RecordAddCommand().execute(params, **record_args)


def _role_from_flags(manage_users: bool, manage_records: bool) -> str:
    """Derive an NSF role name from legacy manage_users / manage_records flags."""
    if manage_users and manage_records:
        return 'full-manager'
    if manage_records:
        return 'content-manager'
    if manage_users:
        return 'share-manager'
    return 'viewer'


def grant_pam_folder_permissions(params, folder_uid, permissions, command='pam'):
    if not permissions:
        return
    if not is_nested_share_folder(params, folder_uid):
        return

    from ..nested_share_folder.helpers import classify_share_recipient
    from ...nested_share_folder.folder_api import grant_folder_access_v3

    for perm in permissions:
        if not any(map(lambda x: x is not None, perm.values())):
            continue
        recipient = perm.get('name') or perm.get('uid')
        if not recipient:
            continue

        classified = classify_share_recipient(params, recipient)
        if not classified:
            continue

        kind, identifier = classified
        raw_role = perm.get('role')
        requested_role = raw_role.strip().lower() if isinstance(raw_role, str) else ''
        manage_users = bool(perm.get('manage_users'))
        manage_records = bool(perm.get('manage_records'))
        derived_role = _role_from_flags(manage_users, manage_records)
        if requested_role:
            if requested_role in ROLE_NAME_MAP:
                role = requested_role
                if (manage_users or manage_records) and derived_role != role:
                    logging.warning(
                        'Explicit role %r overrides manage_users/manage_records for %s',
                        role, identifier,
                    )
            else:
                logging.warning(
                    'Unknown role %r for %s; deriving from legacy flags',
                    requested_role, identifier,
                )
                role = derived_role
        else:
            role = derived_role

        result = grant_folder_access_v3(
            params,
            folder_uid,
            identifier,
            role=role,
            as_team=kind == 'team',
        )
        if isinstance(result, dict) and result.get('success') is False:
            raise CommandError(command, result.get('message') or 'Failed to grant Nested Share Folder access')
