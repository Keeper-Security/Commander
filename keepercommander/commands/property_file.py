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

"""``property-file`` commands: create, read, update and delete Property File variable groups and variables.

Groups are addressed with ``--group`` by id or by a unique name; without ``--group`` the first group is
used, like the Keeper Vault import. See ``keepercommander/property_file.py`` for the data model.
"""

import argparse
import base64
import json
import logging
import os
from typing import Any, Callable, List, Optional, Tuple

from .base import Command, GroupCommand, RecordMixin, FolderMixin, dump_report_data
from .. import property_file as pf
from .. import record_management, vault
from ..error import CommandError
from ..params import LAST_RECORD_UID


class _IntermixedArgumentParser(argparse.ArgumentParser):
    """Lets options appear between RECORD and the KEY=VALUE list, e.g. ``set PF --group prod A=1``.

    Plain parse_args stops filling a nargs='*' positional at the first option.
    """

    def parse_args(self, args=None, namespace=None):
        return self.parse_intermixed_args(args, namespace)


def _parser(prog, description):   # type: (str, str) -> argparse.ArgumentParser
    return _IntermixedArgumentParser(prog=f'property-file {prog}', description=description, allow_abbrev=False)


def _add_record_argument(parser):
    parser.add_argument('record', metavar='RECORD', help='property file record UID, path or title')


def _add_group_argument(parser, help_text='variable group id or name (default: the first group)'):
    parser.add_argument('-g', '--group', dest='group', metavar='GROUP', help=help_text)


def _add_revision_argument(parser):
    parser.add_argument('--expected-revision', dest='expected_revision', type=int, metavar='REVISION',
                        help='fail without changes when the record revision differs (optimistic concurrency)')


def _add_file_arguments(parser, required=False):
    parser.add_argument('--file', dest='file', required=required, metavar='PATH',
                        help=f'local property file ({", ".join(pf.FORMATS)}); every line must parse')
    parser.add_argument('--format', dest='file_format', choices=pf.FORMATS,
                        help='file format (default: from the file name)')


list_parser = _parser('list', 'List the variable groups of a property file record.')
_add_record_argument(list_parser)
list_parser.add_argument('--format', dest='format', choices=['table', 'json'], default='table', help='output format')

get_parser = _parser('get', 'Show the variables of a property file record. Table output masks values '
                            'unless --unmask; json, env and properties output carry the values.')
_add_record_argument(get_parser)
_add_group_argument(get_parser, 'show only this variable group (id or name). env/properties output without '
                                '--group combines every group in record order, as a Keeper Desktop mount does')
get_parser.add_argument('--format', dest='format', choices=['table', 'json', 'env', 'properties'], default='table',
                        help='output format')
get_parser.add_argument('--unmask', dest='unmask', action='store_true', help='show values in table output')
get_parser.add_argument('--output', dest='output', metavar='FILE', help='write json/env/properties output to a file')

create_parser = _parser('create', 'Create a property file record with one variable group.')
create_parser.add_argument('title', metavar='TITLE', help='record title')
create_parser.add_argument('--folder', dest='folder', metavar='FOLDER',
                           help='folder path or UID (classic or Nested Share folder)')
create_parser.add_argument('--group-name', dest='group_name', default='', help='name of the variable group')
create_parser.add_argument('--notes', dest='notes', help='record notes')
_add_file_arguments(create_parser)
create_parser.add_argument('variables', nargs='*', metavar='KEY=VALUE',
                           help='variables to add; a value may be given as $BASE64:<base64>')
create_parser.add_argument('--note', dest='notes_for', action='append', metavar='KEY=NOTE',
                           help='set the note of a variable (repeatable)')
create_parser.add_argument('-f', '--force', dest='force', action='store_true', help='ignore warnings')

set_parser = _parser('set', 'Add variables or change their values or notes. Other variables are kept; '
                            'a new variable is added at the end of the group.')
_add_record_argument(set_parser)
_add_group_argument(set_parser)
set_parser.add_argument('variables', nargs='*', metavar='KEY=VALUE',
                        help='variables to set; a value may be given as $BASE64:<base64>')
set_parser.add_argument('--note', dest='notes_for', action='append', metavar='KEY=NOTE',
                        help='set the note of a variable; an empty NOTE clears it (repeatable)')
_add_revision_argument(set_parser)

unset_parser = _parser('unset', 'Delete variables from a variable group.')
_add_record_argument(unset_parser)
_add_group_argument(unset_parser)
unset_parser.add_argument('keys', nargs='+', metavar='KEY', help='variable names to delete')
_add_revision_argument(unset_parser)

rename_key_parser = _parser('rename-key', 'Rename a variable; its value, note and position are kept.')
_add_record_argument(rename_key_parser)
_add_group_argument(rename_key_parser)
rename_key_parser.add_argument('old_key', metavar='OLD', help='current variable name')
rename_key_parser.add_argument('new_key', metavar='NEW', help='new variable name')
_add_revision_argument(rename_key_parser)

group_add_parser = _parser('group-add', 'Add a variable group at the end of the record. Prints the new group id.')
_add_record_argument(group_add_parser)
group_add_parser.add_argument('--name', dest='name', default='', help='group name')
_add_file_arguments(group_add_parser)
group_add_parser.add_argument('variables', nargs='*', metavar='KEY=VALUE', help='variables of the new group')
group_add_parser.add_argument('--note', dest='notes_for', action='append', metavar='KEY=NOTE',
                              help='set the note of a variable (repeatable)')
_add_revision_argument(group_add_parser)

group_rename_parser = _parser('group-rename', 'Rename a variable group. Its id does not change.')
_add_record_argument(group_rename_parser)
_add_group_argument(group_rename_parser, 'variable group id or name')
group_rename_parser.add_argument('--name', dest='name', required=True, help='new group name (may be empty)')
_add_revision_argument(group_rename_parser)

group_remove_parser = _parser('group-remove', 'Delete a variable group and its variables. Removing the last group '
                                              'leaves one empty group, as in the Keeper Vault.')
_add_record_argument(group_remove_parser)
group_remove_parser.add_argument('-g', '--group', dest='group', metavar='GROUP', help='variable group id or name')
group_remove_parser.add_argument('--all', dest='all', action='store_true', help='delete every group')
_add_revision_argument(group_remove_parser)

import_parser = _parser(
    'import', 'Import local property files into a variable group. replace/merge follow the Keeper Vault\'s '
              'programmatic import (all-or-nothing: every line must parse and no name may repeat); append '
              'follows the Keeper Vault\'s import dialog (unusable lines are skipped, conflicts need --on-conflict).')
_add_record_argument(import_parser)
import_parser.add_argument('--file', dest='files', action='append', required=True, metavar='PATH',
                           help=f'local property file ({", ".join(pf.FORMATS)}); repeatable with --mode append')
import_parser.add_argument('--format', dest='file_format', choices=pf.FORMATS,
                           help='file format (default: from the file name)')
_add_group_argument(import_parser, 'target variable group id or name (default: the first group)')
import_parser.add_argument('--new-group', dest='new_group', metavar='NAME', nargs='?', const='',
                           help='import into a new group with this name instead')
import_parser.add_argument('--mode', dest='mode', choices=['replace', 'merge', 'append'], default='replace',
                           help='replace: the group holds exactly the file\'s variables (default); '
                                'merge: update variables by name and add new ones; '
                                'append: add the file\'s variables after the existing ones, as the Vault import dialog does')
import_parser.add_argument('--remove-key', dest='remove_keys', action='append', metavar='KEY',
                           help='merge mode only: also delete this variable (repeatable)')
import_parser.add_argument('--on-conflict', dest='on_conflict', choices=pf.CONFLICT_POLICIES, default='fail',
                           help='append mode: what to do when a name already holds, or repeats with, a different '
                                'value (the Vault asks): fail (default), keep-existing (the group\'s value, or the '
                                'first in the files), keep-imported (the last value in the files)')
_add_revision_argument(import_parser)

resolve_parser = _parser('resolve-duplicates', 'Keep one value for each variable name that repeats with different '
                                               'values in a group (the Keeper Vault will not save such a group). '
                                               'A resolved variable moves to the end of the group, as in the Vault.')
_add_record_argument(resolve_parser)
_add_group_argument(resolve_parser, 'variable group id or name (default: every group)')
resolve_parser.add_argument('--keep', dest='keep', choices=['first', 'last'], required=True,
                            help='keep the first or the last value of each repeated name')
_add_revision_argument(resolve_parser)

migrate_parser = _parser('migrate', 'Convert property file variables stored in a legacy format (which the '
                                    'Keeper Vault does not show) into variable groups.')
_add_record_argument(migrate_parser)
migrate_parser.add_argument('--dry-run', dest='dry_run', action='store_true', help='report without saving')


# ---------------------------------------------------------------------------
# Record access
# ---------------------------------------------------------------------------

class _Target:
    def __init__(self, record_uid, nested):   # type: (str, bool) -> None
        self.record_uid = record_uid
        self.nested = nested


def _is_nested(params, record_uid):   # type: (Any, str) -> bool
    return bool(record_uid) and record_uid in (getattr(params, 'nested_share_records', None) or {})


def _resolve(params, identifier, command):   # type: (Any, str, str) -> _Target
    if _is_nested(params, identifier):
        return _Target(identifier, True)
    record = RecordMixin.resolve_single_record(params, identifier)
    if record is not None:
        return _Target(record.record_uid, _is_nested(params, record.record_uid))
    if getattr(params, 'nested_share_records', None):
        from .nested_share_folder.helpers import resolve_record_uid
        record_uid = resolve_record_uid(params, identifier, command)
        if record_uid:
            return _Target(record_uid, _is_nested(params, record_uid))
    raise CommandError(command, f'Record "{identifier}" not found.')


def _load(params, target, command):   # type: (Any, _Target, str) -> vault.TypedRecord
    record = None
    if target.nested:
        from .nested_share_folder.record_commands import NestedShareRecordUpdateCommand
        data = NestedShareRecordUpdateCommand._load_record_data(params, target.record_uid)
        if data:
            record = vault.TypedRecord()
            record.load_record_data(data)
            record.record_uid = target.record_uid
    else:
        loaded = vault.KeeperRecord.load(params, target.record_uid)
        record = loaded if isinstance(loaded, vault.TypedRecord) else None
    if record is None:
        raise CommandError(command, f'Record "{target.record_uid}" cannot be loaded as a typed record.')
    if not pf.is_property_file(record):
        raise CommandError(command, f'Record "{record.title}" is a "{record.record_type}" record, not a property file '
                                    f'("{pf.PROPERTY_FILE_RECORD_TYPE}").')
    return record


def _revision(params, target, record):   # type: (Any, _Target, vault.TypedRecord) -> int
    if target.nested:
        from ..nested_share_folder.common import get_record_revision
        return get_record_revision(params, target.record_uid, 0)
    return record.revision or 0


def _save(params, target, record, revision=None):
    # type: (Any, _Target, vault.TypedRecord, Optional[int]) -> Tuple[bool, str]
    """Save the record. Returns (saved, status); status is RS_OUT_OF_SYNC when the record changed meanwhile."""
    from .. import vault_extensions
    if target.nested:
        from .. import nested_share_folder as nsf
        result = nsf.update_record_v3(params=params, record_uid=target.record_uid,
                                      data=vault_extensions.extract_typed_record_data(record), revision=revision)
        if result.get('success'):
            return True, ''
        if result.get('status') == 'RS_OUT_OF_SYNC':
            return False, 'RS_OUT_OF_SYNC'
        from .nested_share_folder.helpers import normalize_nsf_user_message
        raise CommandError('property-file', normalize_nsf_user_message(result.get('message', 'Unknown error')))
    record_management.update_record(params, record)
    return True, ''


def _edit(params, identifier, command, mutate, expected_revision=None):
    # type: (Any, str, str, Callable[[vault.TypedRecord], Any], Optional[int]) -> Any
    """Load, change and save a property file record. The change is re-applied once if the record changed
    on the server in the meantime and no revision was pinned."""
    target = _resolve(params, identifier, command)
    if target.nested:
        from .nested_share_folder.helpers import check_record_edit_permission
        check_record_edit_permission(params, target.record_uid, command)
    for attempt in range(2):
        record = _load(params, target, command)
        if expected_revision is not None and _revision(params, target, record) != expected_revision:
            raise CommandError(command, f'The record has changed: its revision is {_revision(params, target, record)}, '
                                        f'not {expected_revision}. Nothing was saved.')
        try:
            outcome = mutate(record)
        except pf.PropertyFileError as e:
            raise CommandError(command, str(e))
        saved, status = _save(params, target, record, expected_revision if target.nested else None)
        if saved:
            params.sync_data = True
            return outcome
        if expected_revision is not None or attempt:
            raise CommandError(command, 'The record was changed by someone else. Nothing was saved; run the '
                                        'command again.')
        from .. import api
        api.sync_down(params)


# ---------------------------------------------------------------------------
# Argument helpers
# ---------------------------------------------------------------------------

def _decode_value(value):   # type: (str) -> str
    if value.startswith('$BASE64:'):
        try:
            return base64.b64decode(value[8:], validate=True).decode('utf-8')
        except Exception:
            raise pf.PropertyFileError('A $BASE64: value is not valid base64-encoded UTF-8 text.')
    return value


def _parse_assignments(variables, notes_for, allow_note_only_keys=True):
    # type: (Optional[List[str]], Optional[List[str]], bool) -> List[dict]
    """KEY=VALUE arguments and --note KEY=NOTE options as upserts; values keep surrounding spaces."""
    updates = []    # type: List[dict]
    by_key = {}
    for item in variables or []:
        key, sep, value = item.partition('=')
        if not sep:
            raise pf.PropertyFileError(f'Expected KEY=VALUE, got "{key}".')
        key = pf.normalize_key(key)
        if key in by_key:
            raise pf.PropertyFileError(f'Variable "{key}" is given more than once.')
        update = {'key': key, 'value': _decode_value(value), 'notes': None}
        by_key[key] = update
        updates.append(update)
    for item in notes_for or []:
        key, sep, note = item.partition('=')
        if not sep:
            raise pf.PropertyFileError(f'Expected --note KEY=NOTE, got "{key}".')
        key = pf.normalize_key(key)
        update = by_key.get(key)
        if update is None:
            if not allow_note_only_keys:
                raise pf.PropertyFileError(f'--note "{key}": the variable is not being added.')
            update = {'key': key, 'notes': None}
            by_key[key] = update
            updates.append(update)
        # the Vault trims a note when it is edited
        update['notes'] = note.strip()
    return updates


def _new_variables(variables, notes_for, file_name=None, file_format=None):
    # type: (Optional[List[str]], Optional[List[str]], Optional[str], Optional[str]) -> List[dict]
    """Variables for a new group from a file and/or KEY=VALUE arguments (arguments win)."""
    pairs = []    # type: List[dict]
    if file_name:
        pairs, _ = pf.read_file(file_name, file_format)
    updates = _parse_assignments(variables, notes_for, allow_note_only_keys=bool(file_name))
    for update in updates:
        if 'value' not in update and not any(p['key'] == update['key'] for p in pairs):
            raise pf.PropertyFileError(f'--note "{update["key"]}": the variable is not in the file or the arguments.')
    pairs, _, _ = pf.upsert_pairs(pairs, updates)
    pf.check_pairs(pairs)
    return pairs


def _group_label(block):   # type: (dict) -> str
    return f'"{block["name"]}" [{block["id"]}]' if block['name'] else f'(unnamed) [{block["id"]}]'


def _write_output(params, text, output, command):   # type: (Any, str, Optional[str], str) -> Optional[str]
    if not output:
        return text
    path = os.path.abspath(os.path.expanduser(output))
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    try:
        fd = os.open(path, flags, 0o600)
        if hasattr(os, 'fchmod'):
            os.fchmod(fd, 0o600)    # also when the file already existed
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(text)
    except OSError as e:
        raise CommandError(command, f'Cannot write "{path}": {e.strerror}')
    logging.info('Wrote %s', path)
    return None


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

class PropertyFileCommand(GroupCommand):
    def __init__(self):
        super(PropertyFileCommand, self).__init__()
        self.register_command('list', PropertyFileListCommand(), 'List the variable groups of a property file', 'l')
        self.register_command('get', PropertyFileGetCommand(), 'Show or export property file variables', 'g')
        self.register_command('create', PropertyFileCreateCommand(), 'Create a property file record')
        self.register_command('set', PropertyFileSetCommand(), 'Add variables or change values and notes')
        self.register_command('unset', PropertyFileUnsetCommand(), 'Delete variables')
        self.register_command('rename-key', PropertyFileRenameKeyCommand(), 'Rename a variable')
        self.register_command('group-add', PropertyFileGroupAddCommand(), 'Add a variable group')
        self.register_command('group-rename', PropertyFileGroupRenameCommand(), 'Rename a variable group')
        self.register_command('group-remove', PropertyFileGroupRemoveCommand(), 'Delete a variable group')
        self.register_command('import', PropertyFileImportCommand(), 'Import a local file into a variable group')
        self.register_command('resolve-duplicates', PropertyFileResolveDuplicatesCommand(),
                              'Keep one value per repeated variable name')
        self.register_command('migrate', PropertyFileMigrateCommand(), 'Convert legacy variables into groups')
        self.default_verb = 'list'


class PropertyFileListCommand(Command):
    def get_parser(self):
        return list_parser

    def execute(self, params, **kwargs):
        command = 'property-file list'
        target = _resolve(params, kwargs.get('record') or '', command)
        record = _load(params, target, command)
        blocks = pf.get_record_blocks(record)
        legacy = pf.find_legacy_data(record)
        params.queue_audit_event('open_record', record_uid=target.record_uid)
        if kwargs.get('format') == 'json':
            return json.dumps({
                'record_uid': target.record_uid,
                'title': record.title,
                'revision': _revision(params, target, record),
                'groups': [{'id': b['id'], 'name': b['name'], 'variables': len(b['pairs'])} for b in blocks],
                'legacy_variables': len(legacy.pairs),
            }, indent=2)
        rows = [[i + 1, b['id'], b['name'] or '(unnamed)', len(b['pairs'])] for i, b in enumerate(blocks)]
        dump_report_data(rows, ['#', 'Group ID', 'Name', 'Variables'])
        if legacy:
            logging.warning('The record also holds %d variable(s) in a legacy format that the Keeper Vault does not '
                            'show. Run "property-file migrate" to convert them.', len(legacy.pairs))


class PropertyFileGetCommand(Command):
    def get_parser(self):
        return get_parser

    def execute(self, params, **kwargs):
        command = 'property-file get'
        target = _resolve(params, kwargs.get('record') or '', command)
        record = _load(params, target, command)
        blocks = pf.get_record_blocks(record)
        if kwargs.get('group'):
            try:
                blocks = [blocks[pf.find_block_index(blocks, kwargs['group'])]]
            except pf.PropertyFileError as e:
                raise CommandError(command, str(e))
        params.queue_audit_event('open_record', record_uid=target.record_uid)
        fmt = kwargs.get('format') or 'table'
        output = kwargs.get('output')
        if fmt == 'table':
            if output:
                raise CommandError(command, '--output needs --format json, env or properties.')
            print('')
            print('{0:>24s}: {1}'.format('UID', target.record_uid))
            print('{0:>24s}: {1}'.format('Title', record.title))
            print('{0:>24s}: {1}'.format('Revision', _revision(params, target, record)))
            for line in pf.display_lines(blocks, unmask=kwargs.get('unmask') is True):
                print(line)
            if pf.find_legacy_data(record):
                logging.warning('The record also holds variables in a legacy format that the Keeper Vault does not '
                                'show. Run "property-file migrate" to convert them.')
            return
        if fmt == 'json':
            text = json.dumps({
                'record_uid': target.record_uid,
                'title': record.title,
                'revision': _revision(params, target, record),
                'groups': blocks,
            }, indent=2, ensure_ascii=False) + '\n'
        else:
            # Same projection as a Keeper Desktop mount: every group in order, keys trimmed, blank keys skipped
            pairs = [dict(p, key=p['key'].strip()) for b in blocks for p in b['pairs'] if p['key'].strip()]
            text = pf.to_env(pairs) if fmt == 'env' else pf.to_properties(pairs)
        result = _write_output(params, text, output, command)
        return result.rstrip('\n') if result is not None else None


class PropertyFileCreateCommand(Command):
    def get_parser(self):
        return create_parser

    def execute(self, params, **kwargs):
        command = 'property-file create'
        title = (kwargs.get('title') or '').strip()
        if not title:
            raise CommandError(command, 'A title is required.')
        try:
            pairs = _new_variables(kwargs.get('variables'), kwargs.get('notes_for'), kwargs.get('file'),
                                   kwargs.get('file_format'))
        except pf.PropertyFileError as e:
            raise CommandError(command, str(e))
        block = pf.new_block((kwargs.get('group_name') or '').strip(), pairs)
        fields = [f'{pf.FIELD_TYPE}=$JSON:{json.dumps([block])}']
        folder = kwargs.get('folder')
        add_kwargs = {'title': title, 'record_type': pf.PROPERTY_FILE_RECORD_TYPE, 'fields': fields,
                      'notes': kwargs.get('notes'), 'force': kwargs.get('force')}
        nested_folder = None
        if folder and getattr(params, 'nested_share_folders', None):
            if folder in params.nested_share_folders:
                nested_folder = folder
            elif not FolderMixin.resolve_folder(params, folder):
                from .nested_share_folder.helpers import resolve_folder_uid
                nested_folder = resolve_folder_uid(params, folder, command)
        if nested_folder:
            from .nested_share_folder.record_commands import NestedShareRecordAddCommand
            record_uid = NestedShareRecordAddCommand().execute(params, folder_uid=nested_folder, **add_kwargs)
        else:
            from .record_edit import RecordAddCommand
            params.environment_variables.pop(LAST_RECORD_UID, None)
            RecordAddCommand().execute(params, folder=folder, labels='off', **add_kwargs)
            record_uid = params.environment_variables.get(LAST_RECORD_UID)
        if record_uid:
            logging.info('Created property file "%s" with variable group %s and %d variable(s).',
                         title, _group_label(block), len(pairs))
        return record_uid


class PropertyFileSetCommand(Command):
    def get_parser(self):
        return set_parser

    def execute(self, params, **kwargs):
        command = 'property-file set'
        try:
            updates = _parse_assignments(kwargs.get('variables'), kwargs.get('notes_for'))
        except pf.PropertyFileError as e:
            raise CommandError(command, str(e))
        if not updates:
            raise CommandError(command, 'Give at least one KEY=VALUE or --note KEY=NOTE.')

        def mutate(record):
            field, blocks = pf.require_editable_blocks(record)
            index = pf.find_block_index(blocks, kwargs.get('group'))
            pairs = blocks[index]['pairs']
            for update in updates:
                if 'value' not in update and not any(p['key'] == update['key'] for p in pairs):
                    raise pf.PropertyFileError(f'--note "{update["key"]}": the variable does not exist. '
                                               f'Give {update["key"]}=VALUE to add it.')
            pairs, updated, added = pf.upsert_pairs(pairs, updates)
            blocks[index]['pairs'] = pf.persist_pairs(pairs, f'variable group {_group_label(blocks[index])}')
            pf.set_field_blocks(field, blocks)
            return blocks[index], updated, added

        block, updated, added = _edit(params, kwargs.get('record') or '', command, mutate,
                                      kwargs.get('expected_revision'))
        logging.info('Variable group %s: %d updated, %d added.', _group_label(block), updated, added)


class PropertyFileUnsetCommand(Command):
    def get_parser(self):
        return unset_parser

    def execute(self, params, **kwargs):
        command = 'property-file unset'

        def mutate(record):
            field, blocks = pf.require_editable_blocks(record)
            index = pf.find_block_index(blocks, kwargs.get('group'))
            pairs, missing = pf.remove_pairs(blocks[index]['pairs'], kwargs.get('keys') or [])
            if len(missing) == len(kwargs.get('keys') or []):
                raise pf.PropertyFileError(f'None of the variables were found in group {_group_label(blocks[index])}: '
                                           f'{", ".join(missing)}')
            removed = len(blocks[index]['pairs']) - len(pairs)
            blocks[index]['pairs'] = pf.persist_pairs(pairs, f'variable group {_group_label(blocks[index])}')
            pf.set_field_blocks(field, blocks)
            return blocks[index], removed, missing

        block, removed, missing = _edit(params, kwargs.get('record') or '', command, mutate,
                                        kwargs.get('expected_revision'))
        if missing:
            logging.warning('Not found: %s', ', '.join(missing))
        logging.info('Variable group %s: %d deleted.', _group_label(block), removed)


class PropertyFileRenameKeyCommand(Command):
    def get_parser(self):
        return rename_key_parser

    def execute(self, params, **kwargs):
        command = 'property-file rename-key'

        def mutate(record):
            field, blocks = pf.require_editable_blocks(record)
            index = pf.find_block_index(blocks, kwargs.get('group'))
            pairs = pf.rename_pair(blocks[index]['pairs'], kwargs.get('old_key') or '', kwargs.get('new_key') or '')
            blocks[index]['pairs'] = pf.persist_pairs(pairs, f'variable group {_group_label(blocks[index])}')
            pf.set_field_blocks(field, blocks)
            return blocks[index]

        block = _edit(params, kwargs.get('record') or '', command, mutate, kwargs.get('expected_revision'))
        logging.info('Variable group %s: renamed "%s" to "%s".', _group_label(block),
                     (kwargs.get('old_key') or '').strip(), (kwargs.get('new_key') or '').strip())


class PropertyFileGroupAddCommand(Command):
    def get_parser(self):
        return group_add_parser

    def execute(self, params, **kwargs):
        command = 'property-file group-add'
        try:
            pairs = _new_variables(kwargs.get('variables'), kwargs.get('notes_for'), kwargs.get('file'),
                                   kwargs.get('file_format'))
        except pf.PropertyFileError as e:
            raise CommandError(command, str(e))

        def mutate(record):
            field, blocks = pf.require_editable_blocks(record)
            block = pf.new_block((kwargs.get('name') or '').strip(), pairs)
            blocks.append(block)
            pf.set_field_blocks(field, blocks)
            return block

        block = _edit(params, kwargs.get('record') or '', command, mutate, kwargs.get('expected_revision'))
        logging.info('Added variable group %s with %d variable(s).', _group_label(block), len(block['pairs']))
        return block['id']


class PropertyFileGroupRenameCommand(Command):
    def get_parser(self):
        return group_rename_parser

    def execute(self, params, **kwargs):
        command = 'property-file group-rename'
        if not kwargs.get('group'):
            raise CommandError(command, '--group is required.')

        def mutate(record):
            field, blocks = pf.require_editable_blocks(record)
            index = pf.find_block_index(blocks, kwargs.get('group'))
            blocks[index]['name'] = (kwargs.get('name') or '').strip()
            pf.set_field_blocks(field, blocks)
            return blocks[index]

        block = _edit(params, kwargs.get('record') or '', command, mutate, kwargs.get('expected_revision'))
        logging.info('Renamed variable group to %s.', _group_label(block))


class PropertyFileGroupRemoveCommand(Command):
    def get_parser(self):
        return group_remove_parser

    def execute(self, params, **kwargs):
        command = 'property-file group-remove'
        if bool(kwargs.get('group')) == bool(kwargs.get('all')):
            raise CommandError(command, 'Give either --group or --all.')

        def mutate(record):
            field, blocks = pf.require_editable_blocks(record)
            if kwargs.get('all'):
                removed = list(blocks)
                blocks = []
            else:
                removed = [blocks.pop(pf.find_block_index(blocks, kwargs.get('group')))]
            pf.set_field_blocks(field, blocks)
            # set_field_blocks leaves one new empty group when none remain
            default_block = pf.parse_blocks(field.value)[0] if not blocks else None
            return removed, default_block

        removed, default_block = _edit(params, kwargs.get('record') or '', command, mutate,
                                       kwargs.get('expected_revision'))
        logging.info('Deleted variable group(s): %s.', ', '.join(_group_label(b) for b in removed))
        if default_block:
            logging.info('A property file keeps at least one group: added the empty group %s.',
                         _group_label(default_block))


class PropertyFileImportCommand(Command):
    def get_parser(self):
        return import_parser

    def execute(self, params, **kwargs):
        command = 'property-file import'
        mode = kwargs.get('mode') or 'replace'
        files = [f for f in (kwargs.get('files') or []) if f]
        if not files:
            raise CommandError(command, '--file is required.')
        if len(files) > 1 and mode != 'append':
            raise CommandError(command, 'Several --file options can only be used with --mode append.')
        remove_keys = [k.strip() for k in (kwargs.get('remove_keys') or [])]
        if any(not k for k in remove_keys):
            raise CommandError(command, '--remove-key needs a non-empty name.')
        if remove_keys and mode != 'merge':
            raise CommandError(command, '--remove-key can only be used with --mode merge.')
        on_conflict = kwargs.get('on_conflict') or 'fail'
        if on_conflict != 'fail' and mode != 'append':
            raise CommandError(command, '--on-conflict can only be used with --mode append.')
        new_group = kwargs.get('new_group')
        if new_group is not None and kwargs.get('group'):
            raise CommandError(command, 'Give either --group or --new-group.')
        if new_group is not None and mode == 'merge':
            raise CommandError(command, '--new-group cannot be combined with --mode merge.')

        incoming = []    # type: List[dict]
        formats = []     # type: List[str]
        try:
            if mode == 'append':
                # Vault import dialog: each file parsed leniently, all files' variables in order
                for file_name in files:
                    pairs, warnings, fmt = pf.read_file_lenient(file_name, kwargs.get('file_format'))
                    for warning in warnings:
                        logging.warning('Skipped: %s', warning)
                    incoming.extend(pairs)
                    formats.append(fmt)
            else:
                pairs, fmt = pf.read_file(files[0], kwargs.get('file_format'))
                incoming.extend(pairs)
                formats.append(fmt)
        except pf.PropertyFileError as e:
            raise CommandError(command, str(e))
        if set(remove_keys) & {p['key'] for p in incoming}:
            raise CommandError(command, 'A name cannot be both imported and removed.')

        def mutate(record):
            field, blocks = pf.require_editable_blocks(record)
            if new_group is not None:
                blocks.append(pf.new_block(new_group.strip(), []))
                index = len(blocks) - 1
            else:
                index = pf.find_block_index(blocks, kwargs.get('group'))
            context = f'variable group {_group_label(blocks[index])}'
            if mode == 'append':
                pairs = pf.import_like_vault_ui(blocks[index]['pairs'], incoming, on_conflict)
                blocks[index]['pairs'] = pf.persist_pairs(pairs, context)
            else:
                # Vault programmatic import: saved as computed, with only the variable limit checked
                pairs = pf.imported_variables(blocks[index]['pairs'], incoming, mode, remove_keys)
                if len(pairs) > pf.MAX_VARIABLES:
                    raise pf.PropertyFileError(f'The import would exceed the limit of {pf.MAX_VARIABLES} variables '
                                               f'in {context}.')
                blocks[index]['pairs'] = pairs
            pf.set_field_blocks(field, blocks)
            return blocks[index]

        block = _edit(params, kwargs.get('record') or '', command, mutate, kwargs.get('expected_revision'))
        logging.info('Imported %d variable(s) (%s, %s) into variable group %s; it now holds %d variable(s).',
                     len(incoming), ', '.join(sorted(set(formats))), 'new group' if new_group is not None else mode,
                     _group_label(block), len(block['pairs']))
        return block['id']


class PropertyFileResolveDuplicatesCommand(Command):
    def get_parser(self):
        return resolve_parser

    def execute(self, params, **kwargs):
        command = 'property-file resolve-duplicates'
        keep = kwargs.get('keep') or 'first'

        def mutate(record):
            field, blocks = pf.require_editable_blocks(record)
            indexes = [pf.find_block_index(blocks, kwargs['group'])] if kwargs.get('group') else range(len(blocks))
            resolved = []
            for index in indexes:
                pairs, keys = pf.resolve_inline_duplicates(blocks[index]['pairs'], keep)
                blocks[index]['pairs'] = pairs
                if keys:
                    resolved.append((blocks[index], keys))
            if not resolved:
                raise pf.PropertyFileError('No variable name repeats with different values. Nothing to resolve.')
            pf.set_field_blocks(field, blocks)
            return resolved

        resolved = _edit(params, kwargs.get('record') or '', command, mutate, kwargs.get('expected_revision'))
        for block, keys in resolved:
            logging.info('Variable group %s: kept the %s value of %s.', _group_label(block), keep, ', '.join(keys))


class PropertyFileMigrateCommand(Command):
    def get_parser(self):
        return migrate_parser

    def execute(self, params, **kwargs):
        command = 'property-file migrate'
        if kwargs.get('dry_run'):
            target = _resolve(params, kwargs.get('record') or '', command)
            record = _load(params, target, command)
            legacy = pf.find_legacy_data(record)
            if not legacy:
                logging.info('Nothing to migrate.')
                return
            logging.info('Would convert %d variable(s), %d group(s) without a valid id and %d legacy text field(s); '
                         '%d element(s) cannot be read and would be dropped.', len(legacy.pairs),
                         len(legacy.idless_blocks), len(legacy.text_fields), legacy.unreadable)
            return

        def mutate(record):
            if not pf.find_legacy_data(record):
                return None
            return pf.migrate_legacy(record)

        target = _resolve(params, kwargs.get('record') or '', command)
        if not pf.find_legacy_data(_load(params, target, command)):
            logging.info('Nothing to migrate.')
            return
        stats = _edit(params, kwargs.get('record') or '', command, mutate)
        if stats:
            logging.info('Converted %d variable(s), %d group(s) and %d legacy text field(s).',
                         stats['variables'], stats['groups'], stats['text_fields'])
            if stats['dropped']:
                logging.warning('%d element(s) could not be read and were dropped.', stats['dropped'])
