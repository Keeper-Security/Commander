#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2022 Keeper Security Inc.
# Contact: ops@keepersecurity.com
#

import argparse
import logging
import re
import sys
from typing import Dict, List

from tabulate import tabulate

from . import plugin_manager
from .. import api, record_management
from .. import generator
from ..display import bcolors
from ..commands.base import raise_parse_exception, suppress_exit, Command
from ..params import KeeperParams
from ..subfolder import find_folders, get_folder_path
from ..utils import confirm
from ..vault import KeeperRecord, CustomField, TypedField, PasswordRecord, TypedRecord


def register_commands(commands):
    commands['rotate'] = RecordRotateCommand()


def register_command_info(aliases, command_info):
    aliases['r'] = 'rotate'
    for p in [rotate_parser]:
        command_info[p.prog] = p.description


rotate_parser = argparse.ArgumentParser(
    prog='rotate', description='Rotate the password for a Keeper record.'
)
rotate_parser.add_argument(
    '--print', dest='print', action='store_true', help='display the record content after rotation'
)
rotate_parser.add_argument(
    '-m', '--match', dest='match', action='store', help='regular expression to select records for password rotation'
)
rotate_parser.add_argument('--plugin', dest='plugin', action='store', help='Force rotation plugin (optional)')
rotate_parser.add_argument('--host', dest='host', action='store', help='Optional host (override record value)')
rotate_parser.add_argument('--port', dest='port', action='store', help='Optional port (override record value)')
rotate_parser.add_argument(
    '--login', dest='login', action='store',
    help='Optional login to rotate (overrides the record, applies to every --match result, and is saved back on '
         'success)'
)
rotate_parser.add_argument('-r', '--rules', dest='rules', action='store', help='Optional rules (override record value)')
rotate_parser.add_argument(
    '-l', '--length', type=int, dest='length', action='store', help='Optional password length (override record value)'
)
rotate_parser.add_argument('--password', dest='password', action='store', help='Optional new password')
rotate_parser.add_argument(
    '--force', dest='force', action='store_true',
    help='force all matches to rotate without prompt (Windows rotations require --login)'
)
rotate_parser.add_argument(
    'name', nargs='?', type=str, action='store', help='record UID or name assigned to rotate command'
)
rotate_parser.error = raise_parse_exception
rotate_parser.exit = suppress_exit

UNSAFE_DATABASE_ROTATION_PASSWORD_PATTERN = re.compile(r"""[';"\\]|--""")
_UNSAFE_DATABASE_ROTATION_PASSWORD_LABELS = {
    "'": "single quote (')",
    '"': 'double quote (")',
    ';': 'semicolon (;)',
    '\\': 'backslash (\\)',
    '--': 'double hyphen (--)',
}

UNSAFE_SHELL_ROTATION_PASSWORD_PATTERN = re.compile(r"""[';"\\&|<>^`$(){}!]|--|\n""")
_UNSAFE_SHELL_ROTATION_PASSWORD_LABELS = {
    "'": "single quote (')",
    '"': 'double quote (")',
    ';': 'semicolon (;)',
    '\\': 'backslash (\\)',
    '&': 'ampersand (&)',
    '|': 'pipe (|)',
    '<': 'less-than (<)',
    '>': 'greater-than (>)',
    '^': 'caret (^)',
    '`': 'backtick (`)',
    '$': 'dollar sign ($)',
    '(': 'opening parenthesis (()',
    ')': 'closing parenthesis ())',
    '{': 'opening brace ({)',
    '}': 'closing brace (})',
    '!': 'exclamation mark (!)',
    '--': 'double hyphen (--)',
    '\n': 'newline',
}

SHELL_ROTATION_PLUGINS = {'ssh', 'pspasswd', 'unixpasswd'}

# Shell-unsafe characters: guard against command/argument injection in shell-interpolated commands.
# Whitespace is included because unquoted values are split into separate command arguments
# (e.g. "net user {user} {password}" - a password containing a space injects extra flags).
UNSAFE_SHELL_CHARACTERS = '<>^&|$(){}!;"\'\\\n \t'


def validate_shell_command_parameter(param, param_name):
    # type: (str, str) -> bool
    if not isinstance(param, str):
        logging.error(f'{param_name} must be a string')
        return False

    for char in UNSAFE_SHELL_CHARACTERS:
        if char in param:
            logging.error(f'{param_name} contains shell metacharacter: {repr(char)}')
            return False
    return True


def validate_rotation_password(new_password, is_shell_plugin):
    # type: (str, bool) -> bool
    if not isinstance(new_password, str):
        logging.error('Password must be a string')
        return False

    if is_shell_plugin and not validate_shell_command_parameter(new_password, 'Password'):
        return False

    pattern = UNSAFE_SHELL_ROTATION_PASSWORD_PATTERN if is_shell_plugin else UNSAFE_DATABASE_ROTATION_PASSWORD_PATTERN
    labels_map = _UNSAFE_SHELL_ROTATION_PASSWORD_LABELS if is_shell_plugin else _UNSAFE_DATABASE_ROTATION_PASSWORD_LABELS
    context = 'shell' if is_shell_plugin else 'database'

    matches = pattern.findall(new_password)
    if not matches:
        return True

    labels = []
    seen = set()
    for match in matches:
        if match in seen:
            continue
        seen.add(match)
        labels.append(labels_map.get(match, repr(match)))

    if len(labels) == 1:
        logging.error(
            'Password contains character unsafe for %s rotation: %s',
            context, labels[0],
        )
    else:
        logging.error(
            'Password contains characters unsafe for %s rotation: %s',
            context, ', '.join(labels),
        )
    return False


def validate_database_rotation_password(new_password):
    # type: (str) -> bool
    return validate_rotation_password(new_password, is_shell_plugin=False)


def validate_shell_rotation_password(new_password):
    # type: (str) -> bool
    return validate_rotation_password(new_password, is_shell_plugin=True)


def adjust_password(password):   # type: (str) -> str
    if not password:
        return password
    if password[0].isalnum():
        return password
    for i in range(1, len(password)):
        if password[i].isalnum():
            return password[i] + password[1:i] + password[0] + password[i+1:]
    return 'a' + password


def update_custom_text_fields(record, new_field_dict):
    fld_attr = plugin_manager.get_custom_field_attr(record)
    for f in record.custom:
        field_name = getattr(f, fld_attr)
        if field_name in new_field_dict:
            if isinstance(record, TypedRecord):
                f.value[0] = new_field_dict.pop(field_name)
            elif isinstance(record, PasswordRecord):
                f.value = new_field_dict.pop(field_name)
    for k, v in new_field_dict.items():
        if isinstance(record, TypedRecord):
            record.custom.append(TypedField({'type': 'text', 'label': k, 'value': [v]}))
        elif isinstance(record, PasswordRecord):
            record.custom.append(CustomField({'type': 'text', 'name': k, 'value': v}))


def _get_record_login(record):
    if isinstance(record, PasswordRecord):
        return record.login
    if isinstance(record, TypedRecord):
        login_field = record.get_typed_field('login')
        if login_field:
            return login_field.get_default_value(str)
    return None


def _set_record_login(record, login):
    """Set or clear the login field on a rotation record."""
    if isinstance(record, PasswordRecord):
        record.login = login
    elif isinstance(record, TypedRecord):
        login_field = record.get_typed_field('login')
        if login_field:
            if login is None:
                record.fields.remove(login_field)
            else:
                login_field.value = [login]
        elif login is not None:
            record.fields.append(TypedField({'type': 'login', 'value': [login]}))


def _confirm_rotation(prompt):
    try:
        return confirm(prompt)
    except EOFError:
        logging.error('Password rotation requires confirmation, but no interactive input is available.')
        return False


def update_password(params, record, new_password, plugin):
    if hasattr(plugin, 'update_password'):
        plugin.update_password(record, new_password)
    elif isinstance(record, PasswordRecord):
        record.password = new_password
    elif isinstance(record, TypedRecord):
        password_field = record.get_typed_field('password')
        if password_field is None:
            logging.warning('Creating new password for record because existing password is not found.')
            record.custom.append(TypedField({'type': 'password', 'value': [new_password]}))
        else:
            password_field.value = [new_password]
    else:
        logging.error(f'Record {record.title} is an invalid type of record for rotation update')
        return False

    try:
        record_management.update_record(params, record)
    except Exception as e:
        logging.error(e)
        return False
    else:
        return True


def get_new_password(plugin, rules=None, length=None):
    if hasattr(plugin, 'disallow_special_characters'):
        pw_special_characters = generator.PW_SPECIAL_CHARACTERS.translate(
            str.maketrans('', '', plugin.disallow_special_characters)
        )
    else:
        pw_special_characters = generator.PW_SPECIAL_CHARACTERS
    if rules:
        logging.debug("Rules found for record")
        kpg = generator.KeeperPasswordGenerator.create_from_rules(
            rules, length=length, special_characters=pw_special_characters
        )
        if kpg is None:
            logging.warning('Using default password complexity rules')
            if length is None:
                length = generator.DEFAULT_PASSWORD_LENGTH
            kpg = generator.KeeperPasswordGenerator(length=length, special_characters=pw_special_characters)
    else:
        logging.debug("No rules, just generate")
        if length is None:
            length = generator.DEFAULT_PASSWORD_LENGTH
        kpg = generator.KeeperPasswordGenerator(length=length, special_characters=pw_special_characters)
    new_password = kpg.generate()

    # ensure password starts with alpha numeric character
    new_password = adjust_password(new_password)

    # Some plugins might need to change the password in the process of rotation
    # f.e. windows plugin gets rid of certain characters.
    if hasattr(plugin, "adjust"):
        new_password = plugin.adjust(new_password)

    return new_password


def rotate_password(params, record_uid, rotate_name=None, plugin_name=None, host=None, port=None, rules=None,
                    length=None, new_password=None, login=None, force=False, confirm_record=False):
    """ Rotate the password for the specified record """
    if login is not None and not login.strip():
        logging.error('The login override cannot be empty.')
        return False

    api.sync_down(params)
    record = KeeperRecord.load(params, record_uid)
    if api.resolve_record_write_path(params, record_uid) is None:
        logging.error(
            f'The rotation failed for record "{record.title}" (uid=[{record.record_uid}]):\n'
            'The target record is not editable but needs to be updated with new credentials to complete the rotation.'
        )
        return False

    rs = plugin_manager.get_plugin(record, rotate_name, plugin_name, host, port, login)
    if not isinstance(rs, tuple):
        return False
    if len(rs) != 3:
        return False

    plugin_name, plugin_kwargs, plugin = rs
    if not plugin:
        return False

    if plugin_name == 'windows':
        target_login = plugin_kwargs.get('login')
        if force and login is None:
            logging.error(
                'Windows password rotation with --force requires an explicit --login target.'
            )
            return False
        if not force and not _confirm_rotation(
            f'Rotate Windows account "{target_login}" for record "{record.title}"?'
        ):
            logging.info('Password rotation cancelled.')
            return False
    elif confirm_record and not force and not _confirm_rotation(f'Rotate password for record {record.title}?'):
        logging.info('Password rotation cancelled.')
        return False

    if new_password is None:
        if not rules:
            rules = plugin_kwargs.get('rules')
        if not length:
            length = plugin_kwargs.get('length')
        new_password = get_new_password(plugin, rules, length)

    # Validate password regardless of source (auto-generated or user-supplied)
    if not new_password or not isinstance(new_password, str):
        logging.error('Password generation or validation failed: invalid password')
        return False

    is_shell_plugin = plugin_name in SHELL_ROTATION_PLUGINS
    if not validate_rotation_password(new_password, is_shell_plugin):
        return False

    if plugin_kwargs.get('password') == new_password:
        logging.warning('Rotation aborted because the old and new passwords are the same.')
        success = False
    else:
        if hasattr(plugin, 'rotate_start_msg'):
            plugin.rotate_start_msg()
        else:
            logging.info(f'Rotating with plugin {plugin_name}')
        try:
            success = plugin.rotate(record, new_password)
        except Exception as e:
            logging.info('Error rotating with plugin %s: %s', plugin_name, e)
            success = False

    if success:
        logging.debug(f'Password rotation successful for "{plugin_name}".')
    else:
        logging.warning(
            f'Password rotation failed for record "{record.title}" (uid=[{record.record_uid}]), plugin "{plugin_name}".'
        )
        return False

    original_login = _get_record_login(record)
    if login is not None:
        # Keep the stored login aligned with the account whose password was reset.
        _set_record_login(record, plugin_kwargs.get('login'))

    if update_password(params, record, new_password, plugin):
        api.sync_down(params)
        new_record = KeeperRecord.load(params, record_uid)
        if hasattr(plugin, 'sync_password'):
            plugin.sync_password()
        logging.info(f'Password rotation successful for record "{new_record.title}".')
        return True
    elif hasattr(plugin, 'revert') and plugin.revert(record, new_password):
        if login is not None:
            _set_record_login(record, original_login)
        logging.warning(
            f'Unable to update the record "{record.title}" (uid=[{record.record_uid}]), so the rotation was reverted.'
        )
    else:
        if login is not None:
            _set_record_login(record, original_login)
        if hasattr(plugin, 'revert_failed_msg'):
            plugin.revert_failed_msg()
        else:
            logging.error(
                f'Rotated the password but could not update the record "{record.title}" '
                f'(uid=[{record.record_uid}]), and the rotation could not be reverted.'
            )
            # Printed, not logged, so the password reaches the user's terminal but not a log file
            print(f'{bcolors.FAIL}Save this new password now; it is needed to access the account '
                  f'and is not stored anywhere else:{bcolors.ENDC} {new_password}', file=sys.stderr)

    return False


class RotateEndpoint:
    def __init__(self, name, type, description, record_uid, record_title, paths):
        self.name = name
        self.type = type
        self.description = description
        self.record_uid = record_uid
        self.record_title = record_title
        self.paths = paths


rotate_pattern = re.compile(r'^cmdr:plugin(:[^:]*)?$')
rotate_desc_pattern = re.compile(r'^cmdr:plugin:([^:]+):description$')


class RecordRotateCommand(Command):
    def get_parser(self):
        return rotate_parser

    def execute(self, params, **kwargs):
        print_result = kwargs['print'] if 'print' in kwargs else None
        name = kwargs['name'] if 'name' in kwargs else None
        match = kwargs['match'] if 'match' in kwargs else None
        force = kwargs['force'] if 'force' in kwargs else None
        if name:
            record_uid = None
            rotate_name = None
            if name in params.record_cache:
                record_uid = name
            else:
                RecordRotateCommand.find_endpoints(params)
                nl = name.lower()
                endpoints = [
                    x for x in RecordRotateCommand.Endpoints if x.record_title.lower() == nl or x.name.lower() == nl
                ]
                if len(endpoints) > 0:
                    if len(endpoints) == 1:
                        record_uid = endpoints[0].record_uid
                        rotate_name = endpoints[0].name
                    else:
                        logging.error('There are more than one rotation records with name %s. Please use record UID.', name)
                        return
            if record_uid:
                rotate_password(
                    params, record_uid, rotate_name=rotate_name, plugin_name=kwargs.get('plugin'),
                    host=kwargs.get('host'), port=kwargs.get('port'), rules=kwargs.get('rules'),
                    length=kwargs.get('length'), new_password=kwargs.get('password'),
                    login=kwargs.get('login'), force=force
                )
                if print_result:
                    record = api.get_record(params, record_uid)
                    record.display()
            else:
                logging.error('Rotate {0}: not found'.format(name))
        elif match:
            results = api.search_records(params, match)
            for r in results:
                if r.version not in (2, 3):
                    continue
                rotate_password(
                    params, r.record_uid, plugin_name=kwargs.get('plugin'), new_password=kwargs.get('password'),
                    host=kwargs.get('host'), port=kwargs.get('port'), rules=kwargs.get('rules'),
                    login=kwargs.get('login'), force=force, confirm_record=True
                )
                if print_result:
                    record = api.get_record(params, r.record_uid)
                    record.display()
        else:
            RecordRotateCommand.find_endpoints(params)
            if RecordRotateCommand.Endpoints:
                logging.info("Available records for password rotation")
                logging.info('')
                headers = ["#", 'Name', 'Type', 'Record UID', 'Record Title', 'Folder(s)']
                table = []
                for i in range(len(RecordRotateCommand.Endpoints)):
                    endpoint = RecordRotateCommand.Endpoints[i]
                    title = endpoint.record_title
                    folder = endpoint.paths[0] if len(endpoint.paths) > 0 else '/'
                    if len(title) > 23:
                        title = title[:20] + '...'
                    table.append([i + 1, endpoint.name, endpoint.type, endpoint.record_uid,  title, folder])
                print(tabulate(table, headers=headers))
                print('')

    LastRevision = 0
    Endpoints = []    # type: List[RotateEndpoint]

    @staticmethod
    def find_endpoints(params):       # type: (KeeperParams) -> None
        if RecordRotateCommand.LastRevision < params.revision:
            RecordRotateCommand.LastRevision = params.revision
            RecordRotateCommand.Endpoints.clear()
            for rec in params.record_cache.values():
                if rec.get('version', 0) not in {2, 3}:
                    continue
                record = KeeperRecord.load(params, rec)
                endpoints = {}    # type: Dict[str, str]
                endpoints_desc = {}

                if isinstance(record, PasswordRecord):
                    for cf in record.custom or []:
                        m = rotate_pattern.match(cf.name)
                        if m and cf.value:
                            endpoints[cf.name] = cf.value
                        else:
                            m = rotate_desc_pattern.match(cf.name)
                            if m:
                                endpoints_desc[m[1]] = cf.value
                elif isinstance(record, TypedRecord):
                    for cf in record.custom or []:
                        if not cf.label:
                            continue
                        value = cf.get_default_value(str)
                        if not value:
                            continue
                        m = rotate_pattern.match(cf.label)
                        if m:
                            endpoints[cf.label] = value
                        else:
                            m = rotate_desc_pattern.match(cf.label)
                            if m:
                                endpoints_desc[m[1]] = value
                if endpoints:
                    paths = []
                    for folder_uid in find_folders(params, record.record_uid):
                        path = '/' + get_folder_path(params, folder_uid, '/')
                        paths.append(path)
                    for endpoint in endpoints:
                        name = endpoint
                        if name.startswith('cmdr:plugin'):
                            name = name[len('cmdr:plugin'):]
                            if name and name[0] == ':':
                                name = name[1:]
                        epoint = RotateEndpoint(name, endpoints[endpoint], endpoints_desc.get(endpoint) or '',
                                                record.record_uid, record.title, paths)
                        RecordRotateCommand.Endpoints.append(epoint)
            RecordRotateCommand.Endpoints.sort(key=lambda x: x.name)
