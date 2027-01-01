#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2023 Keeper Security Inc.
# Contact: ops@keepersecurity.com
#


import argparse
import copy
import importlib
import json
import logging
import os
import sys
from typing import Optional, List, Dict, Tuple

from . import imp_exp
from .. import api, record_types
from .importer import (SharedFolder, NestedSharedFolder, Team, Permission, Record, PathDelimiter, normalize_folder_path,
                       path_components, replace_email_domain, BaseDownloadMembership,
                       BaseDownloadRecordType, RecordType)
from .pam_membership import (membership_safe_name, apply_pam_project_prefix,
                             filter_shared_folders_by_safes, apply_pam_project_to_folders,
                             PAM_ROOT_FOLDER_NAME)
from .json.json import KeeperJsonImporter, KeeperJsonExporter
from ..commands.base import dump_report_data, raise_parse_exception, suppress_exit, user_choice, Command
from ..commands.enterprise_common import EnterpriseCommand
from ..error import CommandError
from ..nested_share_folder.common import MAX_NESTED_SHARE_FOLDER_DEPTH
from ..params import KeeperParams
from ..proto import record_pb2
from ..subfolder import BaseFolderNode


def register_commands(commands):
    commands['import'] = RecordImportCommand()
    commands['export'] = RecordExportCommand()
    commands['download-membership'] = DownloadMembershipCommand()
    commands['apply-membership'] = ApplyMembershipCommand()


def register_enterprise_commands(commands):
    commands['download-record-types'] = DownloadRecordTypeCommand()
    commands['load-record-types'] = LoadRecordTypeCommand()


def register_command_info(aliases, command_info):
    for p in [import_parser, export_parser, download_membership_parser, apply_membership_parser, download_record_type_parser, load_record_type_parser]:
        command_info[p.prog] = p.description


def _cyberark_skip_arg(value):
    skip_targets = []
    valid_targets = {"team", "role", "user"}
    aliases = {"teams": "team", "roles": "role", "users": "user"}
    for target in str(value or "").split(","):
        target = target.strip().lower()
        if not target:
            continue
        target = aliases.get(target, target)
        if target not in valid_targets:
            raise argparse.ArgumentTypeError(
                f"unsupported CyberArk skip target '{target}'. Use team, role, user"
            )
        if target not in skip_targets:
            skip_targets.append(target)
    return ",".join(skip_targets)



def _workers_arg(value):
    try:
        workers = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError('must be an integer')
    if not 1 <= workers <= 16:
        raise argparse.ArgumentTypeError('--workers must be between 1 and 16')
    return workers


def _positive_int_arg(value):
    try:
        depth = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError('must be an integer')
    if depth < 1:
        raise argparse.ArgumentTypeError('--folder-depth must be >= 1')
    return depth


import_parser = argparse.ArgumentParser(prog='import', description='Import vault data from a local file into Keeper')
import_parser.add_argument('--display-csv', '-dc', dest='display_csv', action='store_true',
                           help='display Keeper CSV import instructions')
import_parser.add_argument('--display-json', '-dj', dest='display_json', action='store_true',
                           help='display Keeper JSON import instructions')
import_parser.add_argument(
    '--format', choices=['json', 'csv', 'cyberark', 'cyberark_portal', 'keepass', 'lastpass', 'myki', 'nordpass',
                         'manageengine', '1password', 'bitwarden', 'thycotic', 'proton', 'dashlane'],
    required=True, help='file format')
import_parser.add_argument('--folder', dest='import_into', action='store',
                           help='import into a separate folder.')
import_parser.add_argument('--filter-folder', dest='filter_folder', action='store',
                           help='import data from the specific folder only.')
import_parser.add_argument('--dry-run', dest='dry_run', action='store_true',
                           help='display records to be imported without importing them')
import_parser.add_argument('-s', '--shared', dest='shared', action='store_true',
                           help='import folders as Keeper shared folders')
import_parser.add_argument('--nsf', dest='use_nsf', action='store_true',
                           help='import folders and records into Nested Share Folders '
                                '(json, csv, keepass, cyberark, cyberark_portal, …)')
import_parser.add_argument('--no-nsf', dest='no_nsf', action='store_true',
                           help='import folders listed in "nested_shared_folders" as personal folders '
                                'instead of Nested Share Folders')
import_parser.add_argument('--folder-depth', dest='folder_depth', action='store', type=_positive_int_arg,
                           help=f'NSF only: maximum resulting folder depth '
                                f'(default {MAX_NESTED_SHARE_FOLDER_DEPTH}); folders beyond this depth '
                                'are attached directly at the deepest allowed level, keeping their own name and '
                                'records - names are never merged or renamed')
import_parser.add_argument('--include-empty-folders', dest='include_empty_folders', action='store_true',
                           help='create folders that contain no records (classic and --nsf). '
                                'Requires an export made with --include-empty-folders (json, csv, keepass)')
import_parser.add_argument('--output', dest='output', action='store',
                           help='NSF only: write a report of the resulting Keeper folder structure (original path '
                                '-> new path -> folder UID) to CSV file; use --output=table to print a table. '
                                'ex.: import --format=<platform/type> --output=test.csv --nsf')
import_parser.add_argument('-p', '--permissions', dest='permissions', action='store',
                           help='default shared folder permissions: manage (U)sers, manage (R)ecords, can (E)dit, can (S)hare, or (A)ll, (N)one')
import_parser.add_argument('--update',  dest='update_flag',  action='store_true',
                           help='update records with common login, url or title')
import_parser.add_argument('--no-shortcuts',  dest='no_shortcuts',  action='store_true',
                           help='disable shortcut handling (only new records)')
import_parser.add_argument('--users',  dest='users_only',  action='store_true',
                           help='update shared folder / NSF user permissions only')
import_parser.add_argument('--record-type', dest='record_type', action='store',
                           help='Import legacy records as record type')
import_parser.add_argument('--login-type', '-l', dest='login_type', action='store_true',
                           help='import legacy records as login record type')
import_parser.add_argument('--old-domain', '-od', dest='old_domain', action='store',
                           help='old domain for changing user emails in permissions')
import_parser.add_argument('--new-domain', '-nd', dest='new_domain', action='store',
                           help='new domain for changing user emails in permissions')
import_parser.add_argument('--file-cache', dest='tmpdir', action='store',
                           help='temp directory used to cache encrypted attachment imports')
import_parser.add_argument('--show-skipped', dest='show_skipped', action='store_true',
                           help='display skipped records (always enabled for CyberArk and Thycotic imports)')
import_parser.add_argument('--secret-ids', dest='secret_ids', action='store',
                           help='Comma separated list of secret IDs to fetch (Thycotic)')
import_parser.add_argument('--add-users', dest='add_users', action='store_true',
                           help='provision source users as pre-activated Keeper enterprise users')
import_parser.add_argument('--add-teams', dest='add_teams', action='store_true',
                           help='create Keeper teams from source groups and add members '
                                'who already exist as Keeper users')
import_parser.add_argument('--target-node', '--node', dest='target_node', action='store',
                           help='node name or ID for CyberArk-provisioned users, teams, and roles (default: root node)')
import_parser.add_argument('--skip', dest='skip', action='store', type=_cyberark_skip_arg,
                           help='CyberArk only: comma-separated targets to skip: team, role, user')
import_parser.add_argument(
    'name', type=str,
    help='file name (json, csv , keepass, 1password), account name (lastpass), or URL (ManageEngine, Thycotic). '
)
import_parser.add_argument('-kp', '--keepass-password', dest='kdbx_password', action='store',
                           help='Password for the import file. Setting "none" will execute an import with no password.')
import_parser.add_argument('-kkf', '--keepass-key-file', dest='kdbx_key_file', action='store',
                           help='Keepass key file for the import file. Setting "none" will execute an import with no key file.')
import_parser.add_argument('--checkout-comment', dest='checkout_comment', action='store',
                           help='Thycotic/Delinea only: audit comment sent when reading or checking out secrets '
                                '(default: "Checking out for Keeper Import")')
import_parser.error = raise_parse_exception
import_parser.exit = suppress_exit


export_parser = argparse.ArgumentParser(
    prog='export', description='Export vault data from Keeper to a file or standard output', allow_abbrev=False)
export_parser.add_argument('--format', dest='format', choices=['json', 'csv', 'keepass'], required=True,
                           help='file format')
export_parser.add_argument('--max-size', dest='max_size',
                           help='Maximum file attachment file. Example: 100K, 50M, 2G. Default: 10M')
export_parser.add_argument('-kp', '--keepass-file-password', dest='file_password', action='store',
                           help='Password for the exported file. Setting "none" will execute an export with no password.')
export_parser.add_argument('-kkf', '--keepass-key-file', dest='kbdx_key_file', action='store',
                           help='Keepass key file for the exported file. Setting "none" will execute an export with no key file.')
export_parser.add_argument('--zip', dest='zip_archive', action='store_true',
                           help='Create ZIP archive for file attachments. JSON only')
export_parser.add_argument('--owned-only', dest='owned_only', action='store_true',
                           help='Only export owned records')
export_parser.add_argument('--include-empty-folders', dest='include_empty_folders', action='store_true',
                           help='Also export folders that contain no records (classic and Nested Share Folders). json, csv, keepass')
export_parser.add_argument('--include-record-shares', dest='include_record_shares', action='store_true',
                           help='JSON only. Add a shares object to records that have a direct user share. Off unless set.')
export_parser.add_argument('--save-in-vault', dest='save_in_vault', action='store_true',
                           help='Stores exports file as a record attachment. KeePass only')
export_parser.add_argument('--force', dest='force', action='store_true', help='Suppress user interaction. Assume "yes"')
export_parser.add_argument('--folder', dest='folder', action='store', help='Export data from the specific folder only.')
export_parser.add_argument('name', type=str, nargs='?', help='file name or console output if omitted (except keepass)')
export_parser.error = raise_parse_exception
export_parser.exit = suppress_exit


download_membership_parser = argparse.ArgumentParser(prog='download-membership', description='Unload shared folder membership to a JSON file', allow_abbrev=False)
download_membership_parser.add_argument('--source', dest='source', choices=['keeper', 'lastpass', 'thycotic', 'cyberark'], required=True, help='Shared folder membership source')
download_membership_parser.add_argument('--folder', dest='folder', action='store', help='import into a separate folder.')
download_membership_parser.add_argument('-p', '--permissions', dest='permissions', action='store', help='force shared folder permissions: manage (U)sers, manage (R)ecords')
download_membership_parser.add_argument('-r', '--restrictions', dest='restrictions', action='store', help='force shared folder restrictions: manage (U)sers, manage (R)ecords')
download_membership_parser.add_argument('--folders-only', dest='folders_only', action='store_true', help='Unload shared folders only. Skip teams')
download_membership_parser.add_argument('--include-record-shares', dest='include_record_shares', action='store_true',
                                        help='Include direct record shares. Off unless set. Keeper and Thycotic.')
download_membership_parser.add_argument('--old-domain', '-od', dest='old_domain', action='store',  help='old domain for changing user emails in permissions')
download_membership_parser.add_argument('--new-domain', '-nd', dest='new_domain', action='store',  help='new domain for changing user emails in permissions')
download_membership_parser.add_argument('--sub-folder', '-sf', dest='sub_folder', action='store', choices=['ignore', 'flatten'],
                                        help='shared sub-folder handling')
download_membership_parser.add_argument('name', type=str, nargs='?', help='Output file name. "shared_folder_membership.json" if omitted.')
download_membership_parser.add_argument('--timeout', dest='timeout', action='store', type=int, default=10, help='Timeout in seconds for network requests. Currently, supported for cyberark. Default: 10')
download_membership_parser.add_argument('--api-page-size-limit', dest='api_page_size_limit', action='store', type=int, default=200, help='Page size limit for API requests. Currently, supported for cyberark. Default: 200')
download_membership_parser.add_argument('--workers', dest='workers', action='store', type=_workers_arg, default=None,
                                        help='Parallel requests when loading secret permissions (1-16). '
                                             'Currently, supported for thycotic. Default: 4')
download_membership_parser.error = raise_parse_exception
download_membership_parser.exit = suppress_exit


apply_membership_parser = argparse.ArgumentParser(prog='apply-membership', description='Loads shared folder membership from JSON file')
apply_membership_parser.add_argument('--full-sync', dest='full_sync', action='store_true',
                                     help='Update and remove membership also. Nested Share Folder access is only added, never removed.')
apply_membership_parser.add_argument('--unsafe', dest='unsafe', action='store_true', help='Combined with --full-sync. Will remove yourself from folders where you have no permission.')
apply_membership_parser.add_argument('--pam-project', dest='pam_project', action='store',
                                    help='Map bare CyberArk safe paths under PAM Environments/{project}/ '
                                         '(for membership after pam project cyberark-import --folder-mode safe).')
apply_membership_parser.add_argument('--safes', dest='safes', action='store',
                                    help='Apply membership only to matching safes (comma-separated, supports globs).')
apply_membership_parser.add_argument('--list-safes', dest='list_safes', action='store_true',
                                    help='List membership safe names (and PAM paths when --pam-project is set), then exit.')
apply_membership_parser.add_argument('name', type=str, nargs='?', help='Input file name. "shared_folder_membership.json" if omitted.')
apply_membership_parser.error = raise_parse_exception
apply_membership_parser.exit = suppress_exit

download_record_type_parser = argparse.ArgumentParser(
    prog='download-record-types', description='Unload custom record types to a JSON file')
download_record_type_parser.add_argument(
    '--source', dest='source', choices=['keeper', 'thycotic'], required=True, help='Record type source')
download_record_type_parser.add_argument(
    '--ssh-key-as-file', dest='ssh_key_as_file', action="store_true", help='Prefer store SSH keys as file attachments rather than fields on a record')

download_record_type_parser.add_argument(
    'name', type=str, nargs='?', help='Output file name. "record_types.json" if omitted.')


load_record_type_parser = argparse.ArgumentParser(
    prog='load-record-types', description='Loads custom record types from JSON file')
load_record_type_parser.add_argument(
    'name', type=str, nargs='?', help='Input file name. "record_types.json" if omitted.')

csv_instructions = '''CSV Import Instructions

File Format:
Folder,Title,Login,Password,Website Address,Notes,Shared Folder,Custom Fields

• To specify subfolders, use backslash "\\" between folder names
• To make a shared folder specify the name or path to it in the 7th field

Example 1: Create a regular folder at the root level with 2 custom fields
My Business Stuff,Twitter,marketing@company.com,123456,https://twitter.com,These are some notes,,API Key,5555,Date Created, 2018-04-02

Example 2: Create a shared subfolder inside another folder with edit and re-share permission
Personal,Twitter,craig@gmail.com,123456,https://twitter.com,,Social Media#edit#reshare

To load the sample data:
import --format=csv sample_data/import.csv

Nested Share Folders (NSF):
import --format=csv --nsf sample_data/import_nsf.csv
import --format=cyberark --nsf https://tenant.privilegecloud.cyberark.cloud
import --format=cyberark_portal --nsf https://tenant.id.cyberark.cloud
'''

json_instructions = '''JSON Import Instructions

Example JSON import file can be found in sample_data/import.json.txt.

The JSON file supports creating records, folders and shared folders.

Within shared folders, you can also automatically assign user or team permissions.

To load the sample file into your vault, run this command:
import --format=json sample_data/import.json.txt

Nested Share Folders (NSF) — works with any --format (json, csv, keepass,
cyberark, cyberark_portal, …):
import --format=json --nsf sample_data/import_nsf.txt
import --format=cyberark --nsf https://tenant.privilegecloud.cyberark.cloud
import --format=cyberark_portal --nsf https://tenant.id.cyberark.cloud

With --nsf, shared_folders[].permissions from JSON are granted on Nested
Share Folders after folders and records are created. Prefer NSF roles:

  "permissions": [
    { "name": "user@company.com", "role": "viewer" },
    { "name": "lead@company.com", "role": "content-manager" },
    { "name": "admin@company.com", "role": "full-manager" }
  ]

Accepted roles: requestor, viewer, share-manager, content-manager,
content-share-manager, full-manager.
Sample: sample_data/import_nsf_permissions.txt
Use --users --nsf to update NSF permissions only (no record import).

Thycotic (Delinea Secret Server) NSF ACL:
import --format=thycotic --nsf user@https://<host>/ --add-users --add-teams
import --format=thycotic --nsf user@https://<host>/ --add-users --add-teams --secret-ids <id1>,<id2>
import --format=thycotic --nsf user@https://<host>/ --add-users --add-teams --old-domain delinea.com --new-domain keeper.com

• Folder role from the Delinea folder permission: Owner → full-manager, Edit/Add Secret → content-manager, View → viewer.
• Record role from the Delinea secret permission: Owner → full-manager, Edit → content-manager, View/List → viewer.
  Inheriting secrets use the folder's secret role; non-inheriting secrets use their own secret permissions.
• Direct record shares only where the record role differs from the user's folder role, the user is not on
  the folder, or the secret has no folder.
• Team-based folder ACL supported when teams exist in Keeper (--add-teams).
• Use --old-domain/--new-domain to rewrite permission email domains.
• Use --users --nsf to update NSF permissions only (no record import).
• Use --dry-run to preview without writing to Keeper.
'''


class ImporterCommand(Command):
    def execute_args(self, params, args, **kwargs):
        if args.find('--display-csv') >= 0 or args.find('-dc') >= 0:
            print(csv_instructions)
        elif args.find('--display-json') >= 0 or args.find('-dj') >= 0:
            print(json_instructions)
        else:
            Command.execute_args(self, params, args, **kwargs)


class RecordImportCommand(ImporterCommand):
    def get_parser(self):
        return import_parser

    @staticmethod
    def source_path_header(import_format):
        # type: (str) -> str
        labels = {
            '1password': '1Password',
            'bitwarden': 'Bitwarden',
            'cyberark': 'CyberArk',
            'cyberark_portal': 'CyberArk Portal',
            'dashlane': 'Dashlane',
            'json': 'JSON',
            'keepass': 'KeePass',
            'lastpass': 'LastPass',
            'manageengine': 'ManageEngine',
            'proton': 'Proton',
            'thycotic': 'Thycotic',
        }
        label = labels.get(import_format or '')
        if not label:
            label = str(import_format or 'Source').replace('_', ' ').title()
        return f'{label} Path'

    def execute(self, params, **kwargs):
        if params.enforcements and 'booleans' in params.enforcements:
            restricted = next((x['value'] for x in params.enforcements['booleans'] if x['key'] == 'restrict_import'), False)
            if restricted:
                logging.warning('"import" is restricted by Keeper Administrator')
                return
        import_format = kwargs['format'] if 'format' in kwargs else None
        import_name = kwargs['name'] if 'name' in kwargs else None
        if not import_format:
            logging.error('"--format" parameter is mandatory')
            return
        if not import_name:
            logging.error('"name" parameter is mandatory')
            return

        manage_users = False
        manage_records = False
        can_edit = False
        can_share = False
        permissions = ''
        if 'permissions' in kwargs:
            permissions = kwargs.get('permissions') or ''
            del kwargs['permissions']

        # Classic --shared prompts for default U/R/E/S permissions.
        # NSF uses roles from the import file (and optional -p); do not prompt.
        if kwargs.get('shared') is True and not kwargs.get('use_nsf') and not permissions:
            permissions = user_choice('Default shared folder permissions: manage (U)sers, manage (R)ecords, can (E)dit, can (S)hare, or (A)ll, (N)one', 'uresan', show_choice=False, multi_choice=True)
        if permissions:
            chars = set()
            chars.update([x for x in permissions.lower()])
            if 'a' in chars:
                manage_users = True
                manage_records = True
                can_edit = True
                can_share = True
            else:
                if 'u' in chars:
                    manage_users = True
                if 'r' in chars:
                    manage_records = True
                if 'e' in chars:
                    can_edit = True
                if 's' in chars:
                    can_share = True

        if 'login_type' in kwargs:
            if kwargs['login_type'] is True:
                if 'record_type' in kwargs and kwargs['record_type']:
                    logging.warning('Options login-type and record-type are mutually exclusive.')
                    return
                kwargs['record_type'] = 'login'
            del kwargs['login_type']

        record_type = kwargs.get('record_type') or ''
        if record_type:
            rti = None
            if params.record_type_cache:
                for rts in params.record_type_cache.values():
                    try:
                        rto = json.loads(rts)
                        if rto.get('$id') == record_type:
                            rti = rto
                            break
                    except:
                        pass
            if rti is None:
                logging.warning(f'Record type "{record_type}" not found.')
                return

        if kwargs.get('target_node') and import_format != 'cyberark':
            logging.warning('--target-node/--node is only used with --format=cyberark; ignoring')
            kwargs['target_node'] = None

        if kwargs.get('skip') and import_format != 'cyberark':
            logging.warning('--skip is only used with --format=cyberark; ignoring')
            kwargs['skip'] = ''

        logging.info('Processing... please wait.')
        folder_mapping = imp_exp._import(params, import_format, import_name, manage_users=manage_users,
                                         manage_records=manage_records, can_edit=can_edit, can_share=can_share,
                                         **kwargs)
        if kwargs.get('use_nsf') and folder_mapping:
            output = kwargs.get('output')
            if output:
                fmt = 'table' if str(output).lower() == 'table' else 'csv'
                dump_report_data(
                    [[orig, new, uid] for orig, new, uid in folder_mapping],
                    [self.source_path_header(import_format), 'New Path', 'Folder UID'],
                    fmt=fmt,
                    filename=None if fmt == 'table' else output,
                )


class RecordExportCommand(ImporterCommand):
    def get_parser(self):
        return export_parser

    def execute(self, params, **kwargs):

        if imp_exp.is_export_restricted(params):
            if getattr(params, 'service_mode', False):
                raise CommandError(
                    'export',
                    'Export is disabled by enterprise export restrictions.',
                )
            logging.warning('Permissions Required: `export` command is disabled. '
                            'Please contact your enterprise administrator.')
            return

        export_format = kwargs.pop('format', None)
        export_name = kwargs.pop('name', None)
        save_in_file = kwargs.pop('save_in_file', None)

        if getattr(params, 'service_mode', False):
            has_file_options = (
                kwargs.get('max_size') is not None
                or kwargs.get('file_password') is not None
                or kwargs.get('kbdx_key_file') is not None
                or kwargs.get('zip_archive') is True
                or kwargs.get('save_in_vault') is True
                or kwargs.get('force') is True
                or save_in_file is not None
            )
            if export_format != 'json' or export_name is not None or has_file_options:
                raise CommandError(
                    'export',
                    'Service Mode permits only JSON export to the API response. '
                    'Use export --format=json with optional --folder, --owned-only and --include-empty-folders; '
                    'do not specify an output filename or other options.',
                )
            kwargs['_service_mode_record_limit'] = imp_exp.SERVICE_MODE_EXPORT_MAX_RECORDS
            kwargs['_service_mode_input_limit'] = imp_exp.SERVICE_MODE_EXPORT_MAX_INPUT_BYTES

        if export_format:
            msize = kwargs.pop('max_size', None)
            if isinstance(msize, str):
                multiplier = 1
                scale = msize[-1].upper()
                if scale == 'K':
                    multiplier = 1024
                elif scale == 'M':
                    multiplier = 1024 ** 2
                elif scale == 'G':
                    multiplier = 1024 ** 3

                if multiplier != 1:
                    msize = msize[:-1]
                try:
                    max_size = int(msize) * multiplier
                    kwargs['max_size'] = max_size
                except ValueError:
                    logging.error('Invalid maximum attachment file size parameter: %s', kwargs.get('max_size'))
                    return


            imp_exp.export(params, export_format, export_name, **kwargs)
        else:
            logging.error('Missing argument')


def is_export_restricted(params):
    """Backward-compatible alias for the shared export policy check."""
    return imp_exp.is_export_restricted(params)


def set_permission(perm, user, permit, restrict, perm_name):
    p = (user[perm_name] or permit[perm_name]) and not restrict[perm_name]
    setattr(perm, perm_name, p)


def _share_record_key(record):
    """Identity of a share record in the membership file: UID for UID-only rows, otherwise folder paths plus title."""
    if record.uid and (getattr(record, 'shares_only', False) or (not record.title and not record.folders)):
        return ('uid', record.uid)
    paths = tuple(sorted({normalize_folder_path(folder.path) for folder in record.folders or []}))
    return (paths or ('',), (record.title or '').casefold())


class DownloadMembershipCommand(Command):
    def get_parser(self):  # type: () -> Optional[argparse.ArgumentParser]
        return download_membership_parser

    def execute(self, params, **kwargs):  # type: (KeeperParams, **any) -> any
        source = kwargs.get('source') or 'keeper'
        file_name = kwargs.get('name') or 'shared_folder_membership.json'
        folders_only = kwargs.get('folders_only') is True
        old_domain = kwargs.get('old_domain')
        new_domain = kwargs.get('new_domain')
        import_into = kwargs.get('folder')
        if import_into:
            import_into = import_into.strip()
            import_into = import_into.replace(PathDelimiter, 2 * PathDelimiter)

        override_users = None    # type: Optional[bool]
        override_records = None  # type: Optional[bool]
        permissions = kwargs.get('permissions')
        if permissions:
            permissions = permissions.lower()
            if 'u' in permissions:
                override_users = True
            if 'r' in permissions:
                override_records = True

        restrictions = kwargs.get('restrictions')
        if restrictions:
            restrictions = restrictions.lower()
            if 'u' in restrictions:
                override_users = False
            if 'r' in restrictions:
                override_records = False

        added_folders = []  # type: List[SharedFolder]
        added_nested_folders = []  # type: List[NestedSharedFolder]
        added_teams = []    # type: List[Team]
        added_records = []  # type: List[Record]

        try:
            full_name = f'keepercommander.importer.{"json" if source == "keeper" else source}'
            module = importlib.import_module(full_name)
            if hasattr(module, 'MembershipDownload'):
                plugin = module.MembershipDownload()   # type:   Optional[BaseDownloadMembership]
            else:
                logging.warning('Membership plugin is missing: %s', source)
                return
        except:
            logging.warning('Error loading membership plugin: %s', source)
            return

        if kwargs.get('include_record_shares') is True and source not in ('keeper', 'thycotic'):
            logging.warning('--include-record-shares is not supported for %s; record shares were not downloaded', source)
        download_membership = plugin.download_membership(
            params, folders_only=folders_only,
            include_record_shares=kwargs.get('include_record_shares') is True,
            timeout=kwargs.get('timeout'), api_page_size_limit=kwargs.get('api_page_size_limit'),
            workers=kwargs.get('workers'))

        for obj in download_membership:
            if isinstance(obj, SharedFolder):
                obj.path = obj.path.strip()
                if import_into:
                    obj.path = f'{import_into}{PathDelimiter}{obj.path}'
                if isinstance(obj.permissions, list):
                    for p in obj.permissions:   # type: Permission
                        if old_domain and new_domain:
                            p.name = replace_email_domain(p.name, old_domain, new_domain)
                        if isinstance(override_users, bool):
                            p.manage_users = override_users
                        if isinstance(override_records, bool):
                            p.manage_records = override_records
                if obj.path:
                    if obj.path[0] == PathDelimiter or obj.path[-1] == PathDelimiter:
                        path = obj.path.replace(2 * PathDelimiter, '\0')
                        path = path.strip(PathDelimiter)
                        obj.path = path.replace('\0', PathDelimiter)
                    if obj.path:
                        added_folders.append(obj)
            elif isinstance(obj, NestedSharedFolder):
                obj.path = (obj.path or '').strip()
                if import_into and obj.path:
                    obj.path = f'{import_into}{PathDelimiter}{obj.path}'
                if old_domain and new_domain:
                    for p in obj.permissions or []:
                        if not p.uid:
                            p.name = replace_email_domain(p.name, old_domain, new_domain)
                if obj.path:
                    added_nested_folders.append(obj)
            elif isinstance(obj, Team):
                if old_domain and new_domain and obj.members:
                    obj.members = [replace_email_domain(x, old_domain, new_domain) for x in obj.members]
                if obj.name:
                    added_teams.append(obj)
            elif isinstance(obj, Record) and obj.shares:
                if old_domain and new_domain:
                    for share in obj.shares:
                        share.name = replace_email_domain(share.name, old_domain, new_domain)
                if import_into:
                    for folder in obj.folders or []:
                        folder.path = PathDelimiter.join([import_into, folder.path]) if folder.path else import_into
                added_records.append(obj)

        # process shared sub folders. Identical paths are all kept; only a path
        # under another folder (ancestor + delimiter) is ignored or flattened.
        sub_folder_action = kwargs.get('sub_folder') or 'ignore'
        added_folders = _apply_shared_subfolder_policy(added_folders, sub_folder_action)

        shared_folders = {}  # type: Dict[str, SharedFolder]
        nested_folders = {}  # type: Dict[str, NestedSharedFolder]
        teams = {}           # type: Dict[str, Team]
        existing_records = []  # type: List[Record]

        json_importer = KeeperJsonImporter()
        if os.path.exists(file_name):
            try:
                for obj in json_importer.do_import(file_name, users_only=True):
                    if isinstance(obj, SharedFolder):
                        if obj.uid:
                            shared_folders[obj.uid] = obj
                    elif isinstance(obj, NestedSharedFolder):
                        if obj.uid:
                            nested_folders[obj.uid] = obj
                    elif isinstance(obj, Team):
                        if obj.uid:
                            teams[obj.uid] = obj
                    elif isinstance(obj, Record) and obj.shares:
                        existing_records.append(obj)
            except:
                pass

        if added_folders or added_nested_folders or added_teams or added_records:
            for sf in added_folders:
                if sf.uid and sf.uid in shared_folders:
                    del shared_folders[sf.uid]
            for nsf in added_nested_folders:
                if nsf.uid and nsf.uid in nested_folders:
                    del nested_folders[nsf.uid]
            for t in added_teams:
                if t.uid and t.uid in teams:
                    del teams[t.uid]
            replaced = {_share_record_key(record) for record in added_records}
            existing_records = [record for record in existing_records if _share_record_key(record) not in replaced]

            memberships = []
            memberships.extend(shared_folders.values())
            memberships.extend(nested_folders.values())
            memberships.extend(teams.values())
            memberships.extend(existing_records)
            memberships.extend(added_folders)
            memberships.extend(added_nested_folders)
            memberships.extend(added_teams)
            memberships.extend(added_records)
            json_exporter = KeeperJsonExporter()
            json_exporter.do_export(file_name, memberships)
            if len(added_folders) > 0:
                logging.info('%d shared folder memberships added.', len(added_folders))
            if len(added_nested_folders) > 0:
                logging.info('%d nested shared folder memberships added.', len(added_nested_folders))
            if len(added_teams) > 0:
                logging.info('%d team memberships added.', len(added_teams))
            if len(added_records) > 0:
                logging.info('%d secret permission lists added.', len(added_records))
        else:
            logging.info('No folder memberships downloaded.')

def _nested_shared_folder_prefix_lengths(path_keys):
    """Map each nested path to the length of its outermost shared-folder ancestor.

    Comparison is case-insensitive. A path equal to another path is not nested;
    only ``ancestor + delimiter + rest`` is.

    Each path's delimiter-bounded prefixes are checked against the set directly,
    so siblings that sort between a parent and its child (``Finance-EU`` between
    ``Finance`` and ``Finance\\Sub``) cannot hide the nesting.
    """
    path_set = set(path_keys)
    nested_prefix_lengths = {}
    for path_key in path_set:
        pos = path_key.find(PathDelimiter)
        while pos > 0:
            # Shortest prefix first, so this records the outermost ancestor.
            if path_key[:pos] in path_set:
                nested_prefix_lengths[path_key] = pos
                break
            pos = path_key.find(PathDelimiter, pos + 1)
    return nested_prefix_lengths

def _flatten_nested_shared_folder(folder, prefix_lengths):
    """Rewrite a nested shared-folder path to ``Ancestor - Child`` form."""
    prefix_len = prefix_lengths.get(folder.path.lower())
    if prefix_len is None:
        return folder
    folder.path = folder.path[:prefix_len] + folder.path[prefix_len:].replace(PathDelimiter, ' - ')
    return folder

def _apply_shared_subfolder_policy(folders, sub_folder_action):
    """Drop or flatten nested shared folders without collapsing identical paths.

    Folder UIDs are not used as keys: external importers such as Thycotic use
    integer folder ids.
    """
    if not folders:
        return []
    folders_with_path = [folder for folder in folders if getattr(folder, 'path', None)]
    prefix_lengths = _nested_shared_folder_prefix_lengths(
        folder.path.lower() for folder in folders_with_path
    )
    if sub_folder_action == 'flatten':
        return [
            _flatten_nested_shared_folder(folder, prefix_lengths)
            for folder in folders_with_path
        ]
    return [
        folder for folder in folders_with_path
        if folder.path.lower() not in prefix_lengths
    ]

def _build_classic_folder_lookup(folder_cache, nsf_folders):
    """Build (casefolded_name, parent_uid) -> [(uid, folder_type)] for non-NSF folders."""
    nsf_uids = set(nsf_folders.keys()) if isinstance(nsf_folders, dict) else set()
    lookup = {}  # type: Dict[Tuple[str, str], List[Tuple[str, str]]]

    for folder_uid, folder in folder_cache.items():
        folder_type = getattr(folder, 'type', None)
        if folder_type == BaseFolderNode.NestedShareFolderType or folder_uid in nsf_uids:
            continue

        name_cf = (getattr(folder, 'name', None) or '').casefold().strip()
        parent_uid = getattr(folder, 'parent_uid', None) or ''
        lookup.setdefault((name_cf, parent_uid), []).append((folder_uid, folder_type))

    return lookup

def _collect_matching_classic_shared_folder_uids(folder_lookup, path_parts, shared_folder_cache):
    """Walk path_parts using O(1) (name, parent_uid) lookups and return matching classic shared folder UIDs."""
    if not path_parts:
        return []

    current_parent_uids = ['']
    for folder_name in path_parts[:-1]:
        name_cf = folder_name.casefold()
        next_parent_uids = []
        seen_parents = set()
        for parent_uid in current_parent_uids:
            for child_uid, _ in folder_lookup.get((name_cf, parent_uid), ()):
                if child_uid not in seen_parents:
                    seen_parents.add(child_uid)
                    next_parent_uids.append(child_uid)
        if not next_parent_uids:
            return []
        current_parent_uids = next_parent_uids

    leaf_name_cf = path_parts[-1].casefold()
    matched_uids = []
    seen_matches = set()
    for parent_uid in current_parent_uids:
        for child_uid, folder_type in folder_lookup.get((leaf_name_cf, parent_uid), ()):
            if folder_type != BaseFolderNode.SharedFolderType:
                continue
            if child_uid not in shared_folder_cache or child_uid in seen_matches:
                continue
            seen_matches.add(child_uid)
            matched_uids.append(child_uid)

    return matched_uids

def find_classic_shared_folder_matches(params, folder_path, excluded_uids=None, folder_lookup=None):
    """Return all classic (non-NSF) shared folder (uid, display_path) matches for folder_path."""
    folder_cache = getattr(params, 'folder_cache', None)
    shared_folder_cache = getattr(params, 'shared_folder_cache', None)
    nsf_folders = getattr(params, 'nested_share_folders', None)

    if not isinstance(folder_cache, dict) or not isinstance(shared_folder_cache, dict) or not folder_path:
        return []

    path_parts = [part.strip() for part in path_components(folder_path) if part and part.strip()]
    if not path_parts:
        return []

    if folder_lookup is None:
        folder_lookup = _build_classic_folder_lookup(folder_cache, nsf_folders)

    matched_uids = _collect_matching_classic_shared_folder_uids(
        folder_lookup, path_parts, shared_folder_cache
    )
    if excluded_uids:
        matched_uids = [uid for uid in matched_uids if uid not in excluded_uids]

    return [
        (uid, imp_exp.get_folder_path(params, uid) or folder_path)
        for uid in matched_uids
    ]

def _prompt_for_target_folder(folder_path, matching_folders, input_fn=input):
    """Prompt the user to pick one classic shared folder UID or skip."""
    print(f'Multiple classic shared folders match path "{folder_path}":')
    for idx, (uid, display_path) in enumerate(matching_folders, start=1):
        print(f'  {idx}) {display_path}  [UID: {uid}]')
    print('  s) Skip this folder')

    prompt = f'Select target folder (1-{len(matching_folders)}, or s to skip): '
    while True:
        try:
            choice = (input_fn(prompt) or '').strip().lower()
        except EOFError:
            return None
        if choice in ('s', 'skip'):
            return None
        if choice.isdigit():
            idx = int(choice)
            if 1 <= idx <= len(matching_folders):
                return matching_folders[idx - 1][0]
        print(f'Invalid selection. Enter a number from 1 to {len(matching_folders)}, or "s" to skip.')

def _pin_folder_uid(folder, target_uid):
    """Return a shallow copy of folder pinned to target_uid with an empty path.

    Clearing ``path`` ensures ``imp_exp.import_user_permissions`` applies
    permissions directly to ``target_uid`` without overwriting it via
    single-value path lookup.
    """
    pinned = copy.copy(folder)
    pinned.uid = target_uid
    pinned.path = ''
    return pinned

def resolve_duplicate_shared_folders(params, shared_folders, input_fn=None):
    """Disambiguate duplicate classic shared folders before import_user_permissions."""
    folder_cache = getattr(params, 'folder_cache', None)
    shared_folder_cache = getattr(params, 'shared_folder_cache', None)
    if not shared_folders or not isinstance(folder_cache, dict) or not isinstance(shared_folder_cache, dict):
        return shared_folders

    nsf_folders = getattr(params, 'nested_share_folders', None)
    folder_lookup = _build_classic_folder_lookup(folder_cache, nsf_folders)

    is_batch = bool(getattr(params, 'batch_mode', False))
    can_prompt = (not is_batch) and (input_fn is not None or (hasattr(sys.stdin, 'isatty') and sys.stdin.isatty()))
    # UIDs pinned by a definite entry or an earlier choice. Ambiguous path-only
    # entries must not reuse one, and must not be auto-pinned to whatever is left.
    selected_uids = set()

    entries = []
    for folder in shared_folders:
        folder_path = getattr(folder, 'path', None)
        folder_uid = getattr(folder, 'uid', None)
        all_matches = find_classic_shared_folder_matches(
            params, folder_path, folder_lookup=folder_lookup
        )
        entries.append((folder, folder_path, folder_uid, all_matches))

    # Pass 1: entries whose target is certain (unmatched, single match, or a
    # stored UID among the matches), so their UIDs are reserved before any
    # prompt regardless of the order of entries in the file.
    resolved_by_index = {}
    ambiguous_indexes = []
    for index, (folder, folder_path, folder_uid, all_matches) in enumerate(entries):
        if len(all_matches) > 1 and not _matching_uid(folder_uid, all_matches):
            ambiguous_indexes.append(index)
            continue
        resolved_by_index[index] = _resolve_one_shared_folder(
            folder, folder_path, folder_uid, all_matches, selected_uids, can_prompt, input_fn
        )

    # Pass 2: ambiguous path-only entries, in file order.
    for index in ambiguous_indexes:
        folder, folder_path, folder_uid, all_matches = entries[index]
        resolved_by_index[index] = _resolve_one_shared_folder(
            folder, folder_path, folder_uid, all_matches, selected_uids, can_prompt, input_fn
        )

    resolved_folders = [resolved_by_index[index] for index in range(len(entries))
                        if resolved_by_index.get(index) is not None]
    return _merge_entries_with_same_target(resolved_folders)

def _permission_key(permission):
    uid = getattr(permission, 'uid', None)
    if uid:
        return 'uid:{0}'.format(uid)
    return 'name:{0}'.format((getattr(permission, 'name', None) or '').casefold())

def _merge_permission_lists(target_permissions, extra_permissions):
    """Union two permission lists. A grant present in either list is kept."""
    merged = [copy.copy(perm) for perm in (target_permissions or [])]
    by_key = {_permission_key(perm): perm for perm in merged}
    for perm in extra_permissions or []:
        key = _permission_key(perm)
        existing = by_key.get(key)
        if existing is None:
            perm = copy.copy(perm)
            merged.append(perm)
            by_key[key] = perm
            continue
        if perm.manage_users:
            existing.manage_users = True
        if perm.manage_records:
            existing.manage_records = True
        if not getattr(existing, 'role', None) and getattr(perm, 'role', None):
            existing.role = perm.role
    return merged

def _merge_entries_with_same_target(resolved_folders):
    """Combine pinned entries that resolved to the same shared folder UID.

    Each entry becomes its own update request, computed from the same current
    state. Two requests for one folder would send duplicate adds, and with
    --full-sync the second would remove members the first one granted.
    """
    merged = []
    pinned_by_uid = {}
    for folder in resolved_folders:
        uid = getattr(folder, 'uid', None)
        # Only pinned entries (path cleared) are known to target ``uid``.
        if getattr(folder, 'path', None) or not uid:
            merged.append(folder)
            continue
        first = pinned_by_uid.get(uid)
        if first is None:
            pinned_by_uid[uid] = folder
            merged.append(folder)
            continue
        logging.warning(
            'Several membership entries resolve to shared folder UID %s. Their permissions are merged.',
            uid,
        )
        first.permissions = _merge_permission_lists(first.permissions, folder.permissions)
    return merged

def _matching_uid(folder_uid, matches):
    """Return folder_uid when it is one of the classic path matches."""
    if not folder_uid:
        return None
    for uid, _display_path in matches:
        if uid == folder_uid:
            return uid
    return None

def _resolve_one_shared_folder(folder, folder_path, folder_uid, all_matches, selected_uids, can_prompt, input_fn):
    """Pin one classic folder, keep an unmatched entry unchanged, or skip it.

    Returns the folder to import, or None when the entry should be skipped.
    ``selected_uids`` is updated with the UID that was pinned.
    """
    if not all_matches:
        # Leave the stored UID and path alone. Path lookup then misses and the
        # entry is skipped, including when the UID still exists in the vault.
        return folder

    if len(all_matches) == 1:
        target_uid = all_matches[0][0]
        selected_uids.add(target_uid)
        return _pin_folder_uid(folder, target_uid)

    pinned_uid = _matching_uid(folder_uid, all_matches)
    if pinned_uid:
        selected_uids.add(pinned_uid)
        return _pin_folder_uid(folder, pinned_uid)

    available_matches = [match for match in all_matches if match[0] not in selected_uids]
    if not available_matches:
        logging.warning(
            'All classic shared folders matching path "%s" were already selected. Skipping.',
            folder_path,
        )
        return None

    if not can_prompt:
        uids_str = ', '.join(uid for uid, _ in available_matches)
        logging.warning(
            'Multiple classic shared folders match path "%s" (UIDs: %s). Skipping in non-interactive mode.',
            folder_path, uids_str,
        )
        return None

    selected_uid = _prompt_for_target_folder(folder_path, available_matches, input_fn=input_fn or input)
    if not selected_uid:
        logging.info('Skipped ambiguous shared folder "%s".', folder_path)
        return None
    selected_uids.add(selected_uid)
    return _pin_folder_uid(folder, selected_uid)

class ApplyMembershipCommand(Command):
    def get_parser(self):
        return apply_membership_parser

    def execute(self, params, **kwargs):
        file_name = kwargs.get('name') or 'shared_folder_membership.json'
        if not os.path.exists(file_name):
            logging.warning('Shared folder membership file "%s" not found', file_name)
            return

        shared_folders = []  # type: List[SharedFolder]
        nested_folders = []  # type: List[NestedSharedFolder]
        teams = []     # type: List[Team]
        secret_records = []  # type: List[Record]

        json_importer = KeeperJsonImporter()
        for obj in json_importer.do_import(file_name, users_only=True):
            if isinstance(obj, SharedFolder):
                shared_folders.append(obj)
            if isinstance(obj, NestedSharedFolder):
                nested_folders.append(obj)
            if isinstance(obj, Team):
                teams.append(obj)
            if isinstance(obj, Record) and obj.shares:
                secret_records.append(obj)

        safes_pattern = kwargs.get('safes') or ""
        if safes_pattern:
            before = len(shared_folders)
            shared_folders = filter_shared_folders_by_safes(shared_folders, safes_pattern)
            logging.info('Safe filter matched %d of %d shared folder(s).', len(shared_folders), before)
            if nested_folders:
                before_nsf = len(nested_folders)
                nested_folders = filter_shared_folders_by_safes(nested_folders, safes_pattern)
                logging.info('Safe filter matched %d of %d nested shared folder(s).', len(nested_folders), before_nsf)

        pam_project = (kwargs.get('pam_project') or "").strip()
        if pam_project:
            shared_folders = apply_pam_project_to_folders(shared_folders, pam_project)
            if nested_folders:
                logging.warning('--pam-project applies to classic shared folders only; '
                                '%d nested shared folder(s) left unchanged.', len(nested_folders))

        if kwargs.get('list_safes') is True:
            if not shared_folders:
                logging.info('No shared folders to list.')
                return
            for folder in shared_folders:
                name = membership_safe_name(folder.path)
                if pam_project:
                    print(f'{name}\t{folder.path}')
                else:
                    print(name)
            return

        full_sync = kwargs.get('full_sync') is True
        unsafe = kwargs.get('unsafe') is True
        if len(shared_folders) > 0:
            api.sync_down(params)
            shared_folders = resolve_duplicate_shared_folders(params, shared_folders)
        if len(shared_folders) > 0:
            imp_exp.import_user_permissions(params, shared_folders, full_sync, unsafe)

        if len(teams) > 0:
            imp_exp.import_teams(params, teams, full_sync)

        if nested_folders:
            if full_sync:
                logging.warning('--full-sync does not remove Nested Share Folder access; '
                                'only the access listed in the file is granted.')
            api.sync_down(params)
            from .nsf_import import apply_nsf_folder_permissions, resolve_existing_nsf_folders
            resolved = resolve_existing_nsf_folders(params, nested_folders)
            if resolved:
                apply_nsf_folder_permissions(params, resolved)

        if len(secret_records) > 0:
            imp_exp.apply_secret_share_records(params, secret_records)


class DownloadRecordTypeCommand(EnterpriseCommand):
    def get_parser(self):
        return download_record_type_parser

    def execute(self, params, **kwargs):
        source = kwargs.get('source') or 'keeper'
        file_name = kwargs.get('name') or 'record_types.json'
        try:
            full_name = f'keepercommander.importer.{"json" if source == "keeper" else source}'
            module = importlib.import_module(full_name)
            if hasattr(module, 'RecordTypeDownload'):
                plugin = module.RecordTypeDownload()   # type:   Optional[BaseDownloadRecordType]
            else:
                logging.warning('Record Template plugin is missing: %s', source)
                return
        except:
            logging.warning('Error loading record template plugin: %s', source)
            return

        record_types = []
        ssh_key_as_file = kwargs.get('ssh_key_as_file')
        for rt in plugin.download_record_type(params):
            if not isinstance(rt, RecordType):
                continue
            need_file_ref = False
            rto = {
                'record_type_name': rt.name,
                'fields': []
            }
            if rt.description:
                rto['description'] = rt.description

            for f in rt.fields:
                if ssh_key_as_file is True and f.type == 'keyPair':
                    need_file_ref = True
                    continue
                fo = {'$type': f.type}
                if f.label:
                    fo['label'] = f.label
                if f.required is True:
                    fo['required'] = True
                rto['fields'].append(fo)

            if need_file_ref:
                has_ref = next((True for x in rto['fields'] if x['$type'] == 'fileRef'), False)
                if not has_ref:
                    rto['fields'].append({'$type': 'fileRef'})
            record_types.append(rto)

        if len(record_types) > 0:
            o = {
                'record_types': record_types
            }
            with open(file_name, 'wt', encoding='utf-8') as f:
                json.dump(o, f, indent=2)
            logging.info('Downloaded %d record types to "%s"', len(record_types), os.path.abspath(file_name))
        else:
            logging.info('No record types are downloaded')


class LoadRecordTypeCommand(EnterpriseCommand):
    def get_parser(self):
        return load_record_type_parser
        
    

    def execute(self, params, **kwargs):
        file_name = kwargs.get('name') or 'record_types.json'
        if not os.path.exists(file_name):
            logging.warning('Custom record types file "%s" not found', file_name)
            return

        with open(file_name, 'rt', encoding='utf-8') as f:
            j_obj = json.load(f)

        if not isinstance(j_obj, dict):
            logging.warning('Invalid custom record types file "%s"', file_name)
            return
        r_types = j_obj.get('record_types')
        if not isinstance(r_types, list):
            logging.warning('Invalid custom record types file "%s"', file_name)
            return

        loaded_record_types = set()
        if params.record_type_cache:
            for rts in params.record_type_cache.values():
                try:
                    rto = json.loads(rts)
                    if '$id' in rto:
                        loaded_record_types.add(rto['$id'].lower())
                except:
                    pass

        counter = 0
        for r_type in r_types:
            record_type_name = r_type.get('record_type_name')
            if not record_type_name:
                continue
            record_type_name = record_type_name[:32]
            if record_type_name.lower() in loaded_record_types:
                logging.warning(_c('yellow',f'Custom record type "{record_type_name}" already exists. Skipping'))
                continue
            fields = r_type.get('fields')
            if not isinstance(fields, list):
                continue

            is_valid = True
            for field in fields:
                field_type = field.get('$type')
                if field_type not in record_types.RecordFields:
                    logging.warning(_c('red',f'Custom record type "{record_type_name}": Invalid field "{field_type}". Skipping'))
                    is_valid = False
                    break
            if not is_valid:
                continue

            content = {
                '$id': record_type_name,
                'description': r_type.get('description') or '',
                'fields': []
            }

            for field in fields:
                fo = {'$ref': field.get('$type')}
                field_label = field.get('label')
                if field_label:
                    fo['label'] = field_label
                if field.get('required') is True:
                    fo['required'] = True
                content['fields'].append(fo)

            rq = record_pb2.RecordType()
            rq.content = json.dumps(content)
            rq.scope = record_pb2.RT_ENTERPRISE
            try:
                rs = api.communicate_rest(params, rq, 'vault/record_type_add')
                logging.info(_c('green',f'Successfully imported record type "{record_type_name}"'))
                counter += 1
            except Exception as e:
                logging.warning(_c('red',f'Failed to add record type "{record_type_name}" with error:\n   {e}'))

        if counter > 0:
            logging.info('Added %d custom record types', counter)
            api.sync_down(params, record_types=True)

def _c(color,text):
        if color == 'green':
            return f'\033[92m{text}\033[0m'
        if color == 'yellow':
            return f'\033[1;93m{text}\033[0m'
        if color == 'red':
            return f'\033[1;91m{text}\033[0m'
        return text

def importer_for_format(input_format):
    full_name = 'keepercommander.importer.' + input_format
    try:
        module = importlib.import_module(full_name)
        if hasattr(module, 'Importer'):
            return module.Importer
        raise Exception('Cannot resolve importer for format {}'.format(input_format))
    except ModuleNotFoundError as e:
        raise CommandError('', f'The required module is not installed:\n\tpip install {e.name}')