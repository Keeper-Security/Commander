#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2025 Keeper Security Inc.
# Contact: ops@keepersecurity.com
#

"""
Nested Share Folder — record CRUD, linking, and removal commands.

Single Responsibility: every class here deals with record lifecycle
(create, update, link/unlink, shortcut management, delete).
"""

import copy
import json
import logging
import os
from typing import Any, Dict, List, Optional

from ..base import Command, GroupCommand
from ..record_edit import RecordEditMixin, record_fields_description
from ...enforcement import PasswordComplexityEnforcer, RecordTypeEnforcer
from ...error import CommandError
from ... import attachment, nested_share_folder as _nsf, vault, vault_extensions
from ...nested_share_folder.folder_api import FolderIdentifierAmbiguousError
from .helpers import (
    resolve_folder_uid, resolve_record_uid, command_error_handler, check_result,
    check_record_edit_permission, check_record_delete_permission,
    ensure_nested_share_record, ensure_nested_share_folder,
    ROOT_FOLDER_UID,
)
from ...nested_share_folder.common import NSF_RECORD_REMOVE_BATCH_SIZE
from .parsers import (
    nested_share_record_add_parser,
    nested_share_record_update_parser,
    nested_share_record_ln_parser,
    nested_share_record_shortcut_list_parser,
    nested_share_record_shortcut_keep_parser,
    nested_share_record_rm_parser,
)


def _parse_field_specs(raw_fields, cmd_name):
    record_fields = []
    attachments = []
    for spec in [f.strip() for f in (raw_fields or []) if f.strip()]:
        try:
            parsed = RecordEditMixin.parse_field(spec)
        except ValueError as e:
            raise CommandError(cmd_name, f'Invalid field specification: {e}')
        (attachments if parsed.type == 'file' else record_fields).append(parsed)
    return record_fields, attachments


def _unsupported_attachment_warning(attachments, cmd_name):
    if not attachments:
        return
    logging.warning(
        'Attachment field specifications are not supported during %s. Create the record first, '
        'then use record-update with file=<path> to add or file.<UID>= to remove attachments.',
        cmd_name)


# ══════════════════════════════════════════════════════════════════════════
# nsf-record-add
# ══════════════════════════════════════════════════════════════════════════

class NestedShareRecordAddCommand(Command, RecordEditMixin):
    """Create a Nested Share Record, matching ``record-add`` behaviour."""

    def __init__(self):
        super().__init__()
        RecordEditMixin.__init__(self)

    def get_parser(self):
        return nested_share_record_add_parser

    def execute(self, params, **kwargs):
        if kwargs.get('syntax_help'):
            print(record_fields_description)
            return

        title = kwargs.get('title')
        if not title:
            raise CommandError('nsf-record-add', 'Title parameter is required.')
        record_type = kwargs.get('record_type')
        if not record_type:
            raise CommandError('nsf-record-add', 'Record type parameter is required.')

        RecordTypeEnforcer.enforce(params, record_type, 'nsf-record-add')

        self.warnings.clear()
        self.reset_password_policy(params)

        notes = kwargs.get('notes')
        record_fields, add_attachments = _parse_field_specs(kwargs.get('fields', []), 'nsf-record-add')
        folder_uid = self._resolve_folder(params, kwargs.get('folder_uid'))

        data = self._build_record_data(
            params, record_type, title, notes, record_fields)
        if self.abort_if_errors():
            return
        self.apply_manual_password_policy_warnings(params, data)
        if self.warnings:
            for w in self.warnings:
                logging.warning(w)
            if not kwargs.get('force'):
                return

        if add_attachments:
            _unsupported_attachment_warning(add_attachments, 'nsf-record-add')
            if not kwargs.get('force'):
                return

        with command_error_handler('nsf-record-add'):
            result = _nsf.create_record_v3(
                params=params,
                folder_uid=folder_uid,
                record_data=data,
                record_uid=kwargs.get('record_uid'),
            )
            check_result(result, 'nsf-record-add')
            params.sync_data = True
            return result['record_uid']

    @staticmethod
    def _resolve_folder(params, folder_input):
        if not folder_input:
            return None
        uid = resolve_folder_uid(params, folder_input, 'nsf-record-add')
        if uid is None:
            raise CommandError(
                'nsf-record-add',
                f'Cannot resolve "{folder_input}" by name. Use the object UID; '
                'run nsf-list to find folder UIDs. Shared-in and ambiguous '
                'folder names require UID lookup.')
        ensure_nested_share_folder(params, uid, 'nsf-record-add', identifier=folder_input)
        return uid

    def _build_record_data(self, params, record_type, title, notes, record_fields):
        if record_type in ('legacy', 'general'):
            record = vault.PasswordRecord()
            self.assign_legacy_fields(record, record_fields)
            record.title = title
            record.notes = self.validate_notes(notes or '')
            data = self._legacy_to_data(record, title)
            return data

        rt_fields = self.get_record_type_fields(params, record_type)
        if not rt_fields:
            raise CommandError('nsf-record-add', f'Record type "{record_type}" cannot be found.')
        record = vault.TypedRecord()
        record.type_name = record_type
        for rf in rt_fields:
            ref = rf.get('$ref')
            if not ref:
                continue
            default_value = rf.get('appFillerData') if ref == 'appFiller' else None
            field = vault.TypedField.new_field(ref, default_value, rf.get('label', ''))
            if rf.get('required'):
                field.required = True
            record.fields.append(field)
        self.assign_typed_fields(record, record_fields)
        record.title = title
        record.notes = self.validate_notes(notes or '')
        return self._typed_to_data(record, title)

    @staticmethod
    def _typed_to_data(record, title):
        data = {
            'type': record.type_name, 'title': title,
            'fields': [{'type': f.type, 'label': f.label or '', 'value': list(f.value)}
                        for f in record.fields],
            'custom': [{'type': f.type, 'label': f.label or '', 'value': list(f.value)}
                        for f in record.custom],
        }
        if record.notes:
            data['notes'] = record.notes
        return data

    @staticmethod
    def _legacy_to_data(record, title):
        data = {'type': record.get_record_type(), 'title': title, 'fields': []}
        for ftype, val in [('login', record.login), ('password', record.password),
                           ('url', record.link), ('oneTimeCode', record.totp)]:
            if val:
                data['fields'].append({'type': ftype, 'value': [val]})
        for cf in (record.custom or []):
            data['fields'].append({
                'type': 'text',
                'label': cf.name if hasattr(cf, 'name') else '',
                'value': [cf.value if hasattr(cf, 'value') else str(cf)],
            })
        if record.notes:
            data['notes'] = record.notes
        return data


# ══════════════════════════════════════════════════════════════════════════
# nsf-record-update
# ══════════════════════════════════════════════════════════════════════════

class NestedShareRecordUpdateCommand(Command, RecordEditMixin):
    """Update a Nested Share Record, matching ``record-update`` field handling."""

    def __init__(self):
        super().__init__()
        RecordEditMixin.__init__(self)

    def get_parser(self):
        return nested_share_record_update_parser

    def execute(self, params, **kwargs):
        if kwargs.get('syntax_help'):
            print(record_fields_description)
            return

        record_uids = kwargs.get('record_uids') or []
        if not record_uids:
            raise CommandError('nsf-record-update', 'Record UID is required (use -r or --record)')

        from ...enforcement import MasterPasswordReentryEnforcer
        if not MasterPasswordReentryEnforcer.check_and_enforce(params, 'record_level'):
            raise CommandError(
                'nsf-record-update',
                'Operation cancelled: Re-authentication failed')

        self.warnings.clear()
        self.reset_password_policy(params)

        record_type = kwargs.get('record_type')
        rt_fields = None
        if record_type:
            if record_type in ('legacy', 'general'):
                raise CommandError('nsf-record-update',
                                   'Record type not valid for NSF records; '
                                   'use login or a typed record type.')
            RecordTypeEnforcer.enforce(params, record_type, 'nsf-record-update')
            rt_fields = self.get_record_type_fields(params, record_type)
            if not rt_fields:
                raise CommandError('nsf-record-update',
                                   f'Record type "{record_type}" cannot be found.')

        record_fields, attachment_fields = _parse_field_specs(
            kwargs.get('fields', []), 'nsf-record-update')
        add_attachments = [field for field in attachment_fields if field.value]
        remove_attachments = [field for field in attachment_fields if not field.value]
        replace_attachments = kwargs.get('replace_attachments') or []
        replacement_files = kwargs.get('replacement_files') or []
        if (replace_attachments or replacement_files) and attachment_fields:
            raise CommandError(
                'nsf-record-update',
                'Use either file field specifications or --replace-attachment/--file, not both.')
        if len(replace_attachments) != len(replacement_files):
            raise CommandError(
                'nsf-record-update',
                'Provide one --file for every --replace-attachment value.')
        if replace_attachments and len(record_uids) != 1:
            raise CommandError(
                'nsf-record-update',
                'Attachment replacement must target one record per command.')
        if any(not identifier for identifier in replace_attachments):
            raise CommandError('nsf-record-update', 'Attachment UID or name cannot be empty')
        if any(not field.label for field in remove_attachments):
            raise CommandError(
                'nsf-record-update',
                'Specify an attachment UID or exact name to remove, e.g. file.<UID>=')
        attachment_files = []
        for item in add_attachments:
            path = item.value[1:] if item.value.startswith('@') else item.value
            path = os.path.abspath(os.path.expanduser(path))
            if not os.path.isfile(path):
                raise CommandError('nsf-record-update', f'Attachment file "{path}" does not exist')
            attachment_files.append((item, path))
        replacement_files = [
            os.path.abspath(os.path.expanduser(path)) for path in replacement_files
        ]
        for path in replacement_files:
            if not os.path.isfile(path):
                raise CommandError('nsf-record-update', f'Replacement file "{path}" does not exist')

        force = kwargs.get('force')
        updated = 0
        try:
            with command_error_handler('nsf-record-update'):
                for identifier in record_uids:
                    self.warnings.clear()
                    self.errors.clear()
                    self._manual_password_values = []
                    self._generated_password_values = []
                    record_uid = resolve_record_uid(
                        params, identifier, 'nsf-record-update')
                    if not record_uid:
                        raise CommandError('nsf-record-update',
                                           f"Record '{identifier}' not found")
                    ensure_nested_share_record(params, record_uid, 'nsf-record-update',
                                               identifier=identifier)
                    check_record_edit_permission(params, record_uid, 'nsf-record-update')

                    record = self._apply_update(
                        self._typed_record_from_uid(params, record_uid),
                        kwargs.get('title'), kwargs.get('notes'),
                        record_type, rt_fields, record_fields)

                    if self.abort_if_errors():
                        continue

                    self.apply_manual_password_policy_warnings(params, record)

                    if self.warnings:
                        for w in self.warnings:
                            logging.warning(w)
                        if not force:
                            continue
                        self.warnings.clear()

                    replacement_pairs = []
                    links_add = {}
                    links_remove = []
                    removed_file_uids = []
                    added_file_uids = []
                    if replace_attachments:
                        replacement_pairs, links_add, links_remove = \
                            self._upload_attachment_replacements(
                                params, record_uid, record,
                                replace_attachments, replacement_files)
                        removed_file_uids = [old_uid for old_uid, _ in replacement_pairs]
                        added_file_uids = [new_uid for _, new_uid in replacement_pairs]
                    else:
                        if remove_attachments:
                            removed_file_uids = self._remove_attachment_references(
                                params, record_uid, record,
                                [item.label for item in remove_attachments])
                            links_remove = list(removed_file_uids)
                        if attachment_files:
                            added_file_uids, links_add = self._upload_attachment_additions(
                                params, record, attachment_files)

                    try:
                        result = self._send_typed_update(
                            params, record_uid, record, links_add, links_remove)
                        # API syncs on RS_OUT_OF_SYNC but does not retry a full data
                        # payload; rebuild from refreshed cache and re-apply once.
                        if (not result.get('success')
                                and result.get('status') == 'RS_OUT_OF_SYNC'):
                            self.warnings.clear()
                            self.errors.clear()
                            record = self._apply_update(
                                self._typed_record_from_uid(params, record_uid),
                                kwargs.get('title'), kwargs.get('notes'),
                                record_type, rt_fields, record_fields)
                            if self.abort_if_errors():
                                self._cleanup_uploaded_files(params, added_file_uids)
                                continue
                            self.apply_manual_password_policy_warnings(params, record)
                            if self.warnings:
                                for w in self.warnings:
                                    logging.warning(w)
                                if not force:
                                    self._cleanup_uploaded_files(params, added_file_uids)
                                    continue
                                self.warnings.clear()
                            if replacement_pairs:
                                self._apply_attachment_replacements(record, replacement_pairs)
                            elif removed_file_uids or added_file_uids:
                                self._apply_attachment_changes(
                                    record, removed_file_uids, added_file_uids)
                            result = self._send_typed_update(
                                params, record_uid, record, links_add, links_remove)
                        check_result(result, 'nsf-record-update')
                    except Exception:
                        self._cleanup_uploaded_files(params, added_file_uids)
                        raise
                    if params.enterprise_ec_key:
                        for old_uid in removed_file_uids:
                            params.queue_audit_event(
                                'file_attachment_deleted',
                                record_uid=record_uid, attachment_id=old_uid)
                        for new_uid in added_file_uids:
                            params.queue_audit_event(
                                'file_attachment_uploaded',
                                record_uid=record_uid, attachment_id=new_uid)
                    updated += 1
        finally:
            if updated:
                params.sync_data = True

    def _apply_update(self, record, title, notes, record_type, rt_fields, record_fields):
        if title:
            record.title = title
        self._apply_notes(record, notes)
        if record_type:
            record.type_name = record_type
            self.adjust_typed_record_fields(record, rt_fields)
        self.assign_typed_fields(record, record_fields)
        return record

    @staticmethod
    def _resolve_attachment_uid(params, record_uid, record, identifier):
        """Find a linked NSF attachment by UID or filename."""
        file_ref = record.get_typed_field('fileRef')
        refs = file_ref.value if file_ref and isinstance(file_ref.value, list) else []
        if identifier in refs:
            return identifier

        matches = []
        identifier_lower = identifier.lower()
        for file_uid in refs:
            file_record = attachment._load_attachment_record(params, file_uid)
            if not isinstance(file_record, vault.FileRecord):
                file_record = attachment.load_linked_attachment_record(
                    params, record_uid, file_uid, parent_record=record)
            if isinstance(file_record, vault.FileRecord) and identifier_lower in {
                    (file_record.title or '').lower(), (file_record.name or '').lower()}:
                matches.append(file_uid)
        matches = list(dict.fromkeys(matches))
        if len(matches) > 1:
            raise CommandError(
                'nsf-record-update',
                f'Multiple attachments match "{identifier}". Use the attachment UID.')
        return matches[0] if matches else None

    @staticmethod
    def _apply_attachment_replacements(record, replacements, original_refs=None):
        file_ref = record.get_typed_field('fileRef')
        if not file_ref:
            raise CommandError('nsf-record-update', 'The record has no attachment references')
        current_refs = file_ref.value if isinstance(file_ref.value, list) else []
        refs = list(original_refs if original_refs is not None else current_refs)
        replacement_map = dict(replacements)
        missing = [old_uid for old_uid in replacement_map if old_uid not in refs]
        if missing:
            raise CommandError(
                'nsf-record-update',
                f'Attachment "{missing[0]}" is no longer linked to the record')
        file_ref.value = [replacement_map.get(file_uid, file_uid) for file_uid in refs]

    @classmethod
    def _remove_attachment_references(cls, params, record_uid, record, identifiers):
        file_ref = record.get_typed_field('fileRef')
        refs = file_ref.value if file_ref and isinstance(file_ref.value, list) else []
        if not refs:
            raise CommandError('nsf-record-update', 'The record has no attachments to remove')

        removed_uids = []
        for identifier in identifiers:
            file_uid = cls._resolve_attachment_uid(
                params, record_uid, record, identifier)
            if not file_uid:
                raise CommandError(
                    'nsf-record-update',
                    f'Attachment "{identifier}" was not found on record "{record_uid}"')
            if file_uid in removed_uids:
                raise CommandError(
                    'nsf-record-update',
                    f'Attachment "{identifier}" was selected for removal more than once')
            removed_uids.append(file_uid)
        removed = set(removed_uids)
        file_ref.value = [file_uid for file_uid in refs if file_uid not in removed]
        return removed_uids

    @staticmethod
    def _apply_attachment_changes(record, removed_uids, added_uids):
        file_ref = record.get_typed_field('fileRef')
        if not file_ref:
            if not added_uids:
                return
            file_ref = vault.TypedField.new_field('fileRef', [])
            record.fields.append(file_ref)
        refs = file_ref.value if isinstance(file_ref.value, list) else []
        removed = set(removed_uids or [])
        refs = [file_uid for file_uid in refs if file_uid not in removed]
        for file_uid in added_uids or []:
            if file_uid not in refs:
                refs.append(file_uid)
        file_ref.value = refs

    @classmethod
    def _upload_attachment_additions(cls, params, record, attachment_files):
        added_uids = []
        links_add = {}
        file_ref = record.get_typed_field('fileRef')
        if not file_ref:
            file_ref = vault.TypedField.new_field('fileRef', [])
            record.fields.append(file_ref)
        try:
            for item, path in attachment_files:
                task = attachment.FileUploadTask(path)
                task.title = item.label
                existing_refs = set(file_ref.value if isinstance(file_ref.value, list) else [])
                try:
                    uploaded_keys = attachment.upload_typed_attachments(params, record, [task])
                except Exception:
                    refs = file_ref.value if isinstance(file_ref.value, list) else []
                    added_uids.extend(uid for uid in refs if uid not in existing_refs)
                    raise
                new_refs = list(uploaded_keys)
                added_uids.extend(new_refs)
                if len(new_refs) != 1:
                    raise CommandError(
                        'nsf-record-update',
                        f'Uploading attachment "{task.name}" did not create exactly one file')
                file_uid = new_refs[0]
                links_add[file_uid] = uploaded_keys[file_uid]
        except Exception:
            cls._cleanup_uploaded_files(params, added_uids)
            raise
        return added_uids, links_add

    @classmethod
    def _upload_attachment_replacements(cls, params, record_uid, record,
                                        identifiers, file_paths):
        file_ref = record.get_typed_field('fileRef')
        if not file_ref or not isinstance(file_ref.value, list) or not file_ref.value:
            raise CommandError(
                'nsf-record-update',
                'The record has no attachments to replace')

        original_refs = list(file_ref.value)
        replacement_pairs = []
        replaced_uids = set()
        links_add = {}
        links_remove = []
        uploaded_uids = []
        try:
            for identifier, file_path in zip(identifiers, file_paths):
                old_uid = cls._resolve_attachment_uid(
                    params, record_uid, record, identifier)
                if not old_uid:
                    raise CommandError(
                        'nsf-record-update',
                        f'Attachment "{identifier}" was not found on record "{record_uid}"')
                if old_uid in replaced_uids:
                    raise CommandError(
                        'nsf-record-update',
                        f'Attachment "{identifier}" was selected for replacement more than once')

                existing_refs = set(file_ref.value)
                task = attachment.FileUploadTask(file_path)
                try:
                    uploaded_keys = attachment.upload_typed_attachments(params, record, [task])
                except Exception:
                    uploaded_uids.extend(
                        uid for uid in file_ref.value if uid not in existing_refs)
                    raise
                added_refs = list(uploaded_keys)
                uploaded_uids.extend(added_refs)
                if len(added_refs) != 1:
                    raise CommandError(
                        'nsf-record-update',
                        f'Uploading replacement for "{identifier}" did not create exactly one file')
                new_uid = added_refs[0]
                new_key = uploaded_keys[new_uid]

                replacement_pairs.append((old_uid, new_uid))
                replaced_uids.add(old_uid)
                links_add[new_uid] = new_key
                links_remove.append(old_uid)
            cls._apply_attachment_replacements(record, replacement_pairs, original_refs)
        except Exception:
            cls._cleanup_uploaded_files(params, uploaded_uids)
            raise

        return replacement_pairs, links_add, links_remove

    @staticmethod
    def _send_typed_update(params, record_uid, record,
                           record_links_add=None, record_links_remove=None):
        return _nsf.update_record_v3(
            params=params, record_uid=record_uid,
            data=vault_extensions.extract_typed_record_data(record),
            record_links_add=record_links_add,
            record_links_remove=record_links_remove,
        )

    @staticmethod
    def _cleanup_uploaded_files(params, file_uids):
        """Best-effort move newly uploaded, unlinked files to owner trash."""
        if not file_uids:
            return
        removals = [
            {'record_uid': uid, 'operation_type': 'owner-trash'}
            for uid in dict.fromkeys(file_uids) if uid
        ]
        if not removals:
            return
        params.sync_data = True
        try:
            result = _nsf.remove_record_v3(params, removals)
            statuses = [item.get('status') for item in result.get('preview_results', [])]
            if result.get('confirmed') and all(
                    status in (None, 'REMOVE_STATUS_SUCCESS') for status in statuses):
                return
            else:
                logging.warning(
                    'Could not clean up uploaded NSF attachment record(s) %s: removal was not confirmed.',
                    ', '.join(item['record_uid'] for item in removals))
        except Exception as e:
            # Preserve the original update error; surface cleanup failure so
            # an administrator can identify the possible orphaned UIDs.
            logging.warning(
                'Could not clean up uploaded NSF attachment record(s) %s: %s',
                ', '.join(uid for uid in file_uids if uid), e)

    def _apply_notes(self, record, notes):
        if not isinstance(notes, str):
            return
        notes = self.validate_notes(notes)
        if notes.startswith('+'):
            notes = notes[1:].strip()
            if record.notes:
                record.notes += '\n'
            record.notes += notes
            return
        record.notes = notes

    def _typed_record_from_uid(self, params, record_uid):
        existing = self._load_record_data(params, record_uid)
        if not existing:
            raise CommandError('nsf-record-update',
                               f"Record data for '{record_uid}' is not available in the local cache")
        record = vault.TypedRecord()
        record.load_record_data(existing)
        return record
    @staticmethod
    def _load_record_data(params, record_uid):   # type: (Any, str) -> Optional[Dict]
        rec = params.record_cache.get(record_uid) or {}
        raw = rec.get('data_unencrypted')
        if raw is None:
            nsf_data = getattr(params, 'nested_share_record_data', {}).get(record_uid) or {}
            raw = nsf_data.get('data_json')
        if raw is None:
            return None
        try:
            if isinstance(raw, bytes):
                data = json.loads(raw.decode('utf-8'))
            elif isinstance(raw, str):
                data = json.loads(raw)
            elif isinstance(raw, dict):
                data = copy.deepcopy(raw)
            else:
                return None
        except (json.JSONDecodeError, UnicodeDecodeError, TypeError, ValueError):
            raise CommandError('nsf-record-update',
                               f"Record data for '{record_uid}' could not be decoded")
        if not isinstance(data, dict):
            raise CommandError('nsf-record-update',
                               f"Record data for '{record_uid}' could not be decoded")
        return data


# ══════════════════════════════════════════════════════════════════════════
# nsf-ln
# ══════════════════════════════════════════════════════════════════════════

class NestedShareRecordLnCommand(Command):
    """Create a link between a record and a Nested Share Folder (positional: RECORD FOLDER)."""

    def get_parser(self):
        return nested_share_record_ln_parser

    def execute(self, params, **kwargs):
        src, dst = kwargs.get('src'), kwargs.get('dst')
        if not src or not dst:
            self.get_parser().print_help()
            return
        record_uid = resolve_record_uid(params, src, 'nsf-ln')
        if not record_uid:
            raise CommandError('nsf-ln', f"Record '{src}' not found")
        folder_uid = resolve_folder_uid(params, dst, 'nsf-ln')
        if not folder_uid:
            raise CommandError(
                'nsf-ln',
                f'Cannot resolve "{dst}" by name. Use the object UID; '
                'run nsf-list to find folder UIDs. Shared-in and ambiguous '
                'folder names require UID lookup.')
        ensure_nested_share_record(params, record_uid, 'nsf-ln', identifier=src)
        ensure_nested_share_folder(params, folder_uid, 'nsf-ln', identifier=dst)
        with command_error_handler('nsf-ln'):
            result = _nsf.add_record_to_folder_v3(params, folder_uid=folder_uid, record_uid=record_uid)
            check_result(result, 'nsf-ln')
            params.sync_data = True


# ══════════════════════════════════════════════════════════════════════════
# nsf-shortcut
# ══════════════════════════════════════════════════════════════════════════

class NestedShareRecordShortcutCommand(GroupCommand):
    """Manage Nested Share Record shortcuts (records linked to multiple folders)."""

    def __init__(self):
        super().__init__()
        self.register_command('list', NestedShareRecordShortcutListCommand(), 'List multi-folder records')
        self.register_command('keep', NestedShareRecordShortcutKeepCommand(),
                              'Keep record in one folder, remove from others')
        self.default_verb = 'list'

    @staticmethod
    def get_record_shortcuts(params):
        """Return ``{record_uid: set(folder_uids)}`` for records in 2+ folders.

        ``nested_share_folder_records`` can carry server-side virtual folder
        UIDs (e.g. shared-with-me containers) that have no real folder entry
        in ``nested_share_folders``. These cannot be resolved or modified, so
        they are filtered out — counting them would inflate shortcut totals
        and break ``nsf-shortcut keep`` removals downstream.
        """
        nsf_folders = getattr(params, 'nested_share_folders', {})
        records = {}
        for folder_uid, rec_set in getattr(params, 'nested_share_folder_records', {}).items():
            if folder_uid != ROOT_FOLDER_UID and folder_uid not in nsf_folders:
                continue
            for record_uid in rec_set:
                records.setdefault(record_uid, set()).add(folder_uid)
        return {k: v for k, v in records.items() if len(v) > 1}


class NestedShareRecordShortcutListCommand(Command):
    """List Nested Share Records that appear in more than one folder."""

    def get_parser(self):
        return nested_share_record_shortcut_list_parser

    def execute(self, params, **kwargs):
        records = NestedShareRecordShortcutCommand.get_record_shortcuts(params)
        target = kwargs.get('target')

        nsf_records = getattr(params, 'nested_share_records', {})
        nsf_record_data = getattr(params, 'nested_share_record_data', {})
        nsf_folders = getattr(params, 'nested_share_folders', {})

        to_show = self._resolve_target(params, target, records, nsf_records,
                                       nsf_record_data, nsf_folders) \
            if target else set(records.keys())

        if not to_show:
            logging.info('No Nested Share Folder shortcut records found')
            return

        fmt = kwargs.get('format') or 'table'
        table = []
        for record_uid in sorted(to_show):
            title = self._record_title(record_uid, nsf_record_data)
            folder_names = []
            for fuid in sorted(records[record_uid]):
                fname = self._folder_name(fuid, nsf_folders)
                folder_names.append({'folder_uid': fuid, 'name': fname} if fmt == 'json'
                                    else f'{fname} ({fuid})')
            table.append([record_uid, title, folder_names])

        headers = (['record_uid', 'record_title', 'folders'] if fmt == 'json'
                    else ['Record UID', 'Record Title', 'Folders'])
        from ..base import dump_report_data
        return dump_report_data(table, headers, fmt=fmt, filename=kwargs.get('output'))

    # Record titles live in ``nested_share_record_data[uid]['data_json']``
    # (the decrypted record payload). ``nested_share_records`` only stores
    # metadata (revision/version/shared/etc.) and has no ``title`` key, so
    # the previous lookup always fell back to the raw UID.
    @staticmethod
    def _record_title(record_uid, nsf_record_data):
        rd = nsf_record_data.get(record_uid) or {}
        dj = rd.get('data_json') or {}
        title = dj.get('title')
        return title if title else record_uid

    @staticmethod
    def _folder_name(folder_uid, nsf_folders):
        if folder_uid == ROOT_FOLDER_UID:
            return 'root'
        return nsf_folders.get(folder_uid, {}).get('name', folder_uid)

    @classmethod
    def _resolve_target(cls, params, target, records, nsf_records,
                        nsf_record_data, nsf_folders):
        if target in nsf_records:
            if target not in records:
                raise CommandError('nsf-shortcut list', f'Record UID {target} does not have shortcuts')
            return {target}

        resolved_record = resolve_record_uid(params, target, 'nsf-shortcut list')
        if resolved_record in nsf_records:
            if resolved_record not in records:
                raise CommandError('nsf-shortcut list', f'Record "{target}" does not have shortcuts')
            return {resolved_record}

        try:
            resolved_folder = _nsf.resolve_folder_identifier(
                params, target, raise_on_ambiguous=True)
        except FolderIdentifierAmbiguousError as e:
            raise CommandError('nsf-shortcut list', str(e)) from e
        if resolved_folder:
            return {r for r in records if resolved_folder in records[r]}

        raise CommandError('nsf-shortcut list',
                           f'Target "{target}" is not a known record UID, title, or folder path')


class NestedShareRecordShortcutKeepCommand(Command):
    """Keep a Nested Share Record in exactly one folder, removing it from all others."""

    def get_parser(self):
        return nested_share_record_shortcut_keep_parser

    def execute(self, params, **kwargs):
        target = kwargs.get('target')
        if not target:
            self.get_parser().print_help()
            return

        force = kwargs.get('force', False)
        nsf_records = getattr(params, 'nested_share_records', {})
        nsf_folders = getattr(params, 'nested_share_folders', {})

        record_uid = self._resolve_record(target, nsf_records, params)
        keep_folder_uid = self._resolve_keep_folder(params, kwargs.get('folder'), nsf_folders)

        records = NestedShareRecordShortcutCommand.get_record_shortcuts(params)
        if record_uid not in records:
            raise CommandError('nsf-shortcut keep',
                               f'Record "{target}" does not appear in multiple folders')
        if keep_folder_uid not in records[record_uid]:
            fname = nsf_folders.get(keep_folder_uid, {}).get('name', keep_folder_uid)
            raise CommandError('nsf-shortcut keep', f'Record "{target}" is not in folder "{fname}"')

        folders_to_remove = [f for f in records[record_uid] if f != keep_folder_uid]
        if not folders_to_remove:
            logging.info('Nothing to do — record is already in only one folder.')
            return

        if not force:
            lines = [f'  Will remove record "{target}" ({record_uid}) from:']
            for fuid in folders_to_remove:
                lines.append(f'    - {nsf_folders.get(fuid, {}).get("name", fuid)} ({fuid})')
            keep_name = nsf_folders.get(keep_folder_uid, {}).get('name', keep_folder_uid)
            lines.append(f'  Keeping in: {keep_name} ({keep_folder_uid})')
            print('\n'.join(lines))
            from ..base import user_choice
            if user_choice('Do you want to proceed with deletion?', 'yn', default='n').lower() != 'y':
                return

        errors = []
        for fuid in folders_to_remove:
            try:
                result = _nsf.remove_record_from_folder_v3(params, fuid, record_uid)
                if not result.get('success'):
                    errors.append(f'{fuid}: {result.get("message", "unknown error")}')
            except Exception as exc:
                errors.append(f'{fuid}: {exc}')

        if errors:
            raise CommandError('nsf-shortcut keep', 'Some removals failed:\n' + '\n'.join(errors))

        params.sync_data = True
        keep_name = nsf_folders.get(keep_folder_uid, {}).get('name', keep_folder_uid)
        logging.info('Record "%s" kept in "%s" and removed from %d other folder(s).',
                     target, keep_name, len(folders_to_remove))

    @staticmethod
    def _resolve_record(target, nsf_records, params):
        if target in nsf_records:
            return target

        resolved_record = resolve_record_uid(params, target, 'nsf-shortcut keep')
        if resolved_record in nsf_records:
            return resolved_record

        raise CommandError('nsf-shortcut keep', f'Record "{target}" not found in Nested Share Folder')

    @staticmethod
    def _resolve_keep_folder(params, folder_arg, nsf_folders):
        if folder_arg:
            uid = resolve_folder_uid(params, folder_arg, 'nsf-shortcut keep')
            if not uid:
                raise CommandError(
                    'nsf-shortcut keep',
                    f'Cannot resolve "{folder_arg}" by name. Use the object UID; '
                    'run nsf-list to find folder UIDs. Shared-in and ambiguous '
                    'folder names require UID lookup.')
            ensure_nested_share_folder(params, uid, 'nsf-shortcut keep',
                                       identifier=folder_arg)
            return uid
        current = getattr(params, 'current_folder', None)
        if current and current in nsf_folders:
            return current
        raise CommandError('nsf-shortcut keep',
                           'No folder specified and current folder is not a Nested Share Folder.')


# ══════════════════════════════════════════════════════════════════════════
# nsf-rm
# ══════════════════════════════════════════════════════════════════════════

class NestedShareRecordRemoveCommand(Command):
    """Remove (delete/unlink) one or more Nested Share Records."""

    def get_parser(self):
        return nested_share_record_rm_parser

    def execute(self, params, **kwargs):
        record_args = kwargs.get('records') or []
        folder_arg = kwargs.get('folder_uid')
        operation = kwargs.get('operation', 'owner-trash')
        force = kwargs.get('force', False)
        dry_run = kwargs.get('dry_run', False)

        if not record_args:
            raise CommandError('nsf-rm', 'At least one record UID or title is required')
        if operation == 'unlink' and not folder_arg:
            raise CommandError('nsf-rm', '--folder is required when --operation is "unlink"')

        folder_uid = None
        if folder_arg:
            folder_uid = resolve_folder_uid(params, folder_arg, 'nsf-rm')
            if not folder_uid:
                raise CommandError(
                    'nsf-rm',
                    f'Cannot resolve "{folder_arg}" by name. Use the object UID; '
                    'run nsf-list to find folder UIDs. Shared-in and ambiguous '
                    'folder names require UID lookup.')
            ensure_nested_share_folder(params, folder_uid, 'nsf-rm',
                                       identifier=folder_arg)

        removals = self._build_removals(params, record_args, folder_uid, operation)
        if len(removals) > NSF_RECORD_REMOVE_BATCH_SIZE:
            raise CommandError(
                'nsf-rm',
                f'Maximum {NSF_RECORD_REMOVE_BATCH_SIZE} records per invocation')

        with command_error_handler('nsf-rm'):
            self._preview_and_confirm(params, removals, operation, force, dry_run)

    def _build_removals(self, params, record_args, folder_uid, operation):
        removals = []
        for identifier in record_args:
            record_uid = resolve_record_uid(params, identifier, 'nsf-rm')
            if not record_uid:
                raise CommandError('nsf-rm', f"Record '{identifier}' not found")
            ensure_nested_share_record(params, record_uid, 'nsf-rm',
                                       identifier=identifier)
            check_record_delete_permission(params, record_uid, 'nsf-rm')
            ctx_folder = folder_uid
            if not ctx_folder:
                folders = _nsf.find_nested_share_folders_for_record(params, record_uid)
                if not folders and operation != 'owner-trash':
                    raise CommandError('nsf-rm',
                                       f"No folder context for record '{identifier}'. "
                                       f"Use --folder or --operation owner-trash.")
                ctx_folder = folders[0] if folders else None
            removals.append({
                'record_uid': record_uid,
                'folder_uid': ctx_folder,
                'operation_type': operation,
            })
        return removals

    def _preview_and_confirm(self, params, removals, operation, force, dry_run):
        result = _nsf.remove_record_v3(params, removals, dry_run=True)
        any_error = False
        error_lines = []
        info_lines = []

        for pr in result['preview_results']:
            title = self._record_title(params, pr['record_uid'])
            if pr.get('error'):
                any_error = True
                err = pr['error']
                error_lines.append(
                    f"  {title} [{pr['record_uid']}]: "
                    f"{err.get('code', '')} — {err.get('message', '')}"
                )
            else:
                info_lines.extend(
                    self._impact_summary(pr['record_uid'], title, operation, pr.get('impact'))
                )

        # Errors must always surface, even in --force mode, so the caller (or
        # Service Mode HTTP layer) can see why the operation aborted.
        if any_error:
            for line in error_lines:
                print(line)
            print('\nOne or more records could not be previewed. Aborting.')
            return

        if dry_run or not force:
            for line in info_lines:
                print(line)

        if dry_run:
            print('\n[Dry-run] No records were deleted.')
            return
        if not force:
            from ..base import user_choice
            if user_choice('Do you want to proceed with deletion?', 'yn', default='n').lower() != 'y':
                return

        confirm_result = _nsf.remove_record_v3(params, removals, dry_run=False)
        if confirm_result['confirmed']:
            params.sync_data = True
        else:
            logging.warning('Record removal was not confirmed by the server.')

    @staticmethod
    def _record_title(params, record_uid):
        return getattr(params, 'nested_share_records', {}).get(
            record_uid, {}).get('title') or record_uid

    @staticmethod
    def _impact_summary(record_uid, title, operation, impact):
        lines = [f"\nThe following record will be {operation}:"]
        lines.append(f"  {title} [{record_uid}]")
        if impact:
            folders = impact.get('folders_count', 0)
            records = impact.get('records_count', 0)
            users = impact.get('affected_users_count', 0)
            teams = impact.get('affected_teams_count', 0)
            parts = []
            if folders:
                parts.append(f"{folders} folder(s)")
            if records:
                parts.append(f"{records} record(s)")
            if users:
                parts.append(f"{users} user(s)")
            if teams:
                parts.append(f"{teams} team(s)")
            if parts:
                lines.append(f"  This will affect: {', '.join(parts)}")
            for ri in impact.get('record_info', []):
                if ri.get('locations_count', 0) > 1:
                    lines.append(
                        f"  Note: record exists in {ri['locations_count']} folder locations"
                    )
            for w in impact.get('warnings', []):
                lines.append(f"  Warning: {w}")
        return lines
