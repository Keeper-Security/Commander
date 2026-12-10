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
import datetime
import getpass
import hashlib
import itertools
import json
import logging
import math
import re
import time
import urllib.parse
from typing import Optional, Dict, Iterable, Any, Set, List, Union, Tuple, Callable
from urllib.parse import urlunparse

from tabulate import tabulate

from . import base
from .base import dump_report_data, field_to_title, fields_to_titles, raise_parse_exception, suppress_exit, Command, \
    GroupCommand, FolderMixin, user_choice
from .helpers.record import get_record_uids
from .helpers.timeout import parse_timeout
from .record import RecordRemoveCommand
from .aram import raise_if_audit_report_failed
from .utils import SyncDownCommand
from .. import api, utils, crypto, constants, rest_api, vault, vault_extensions
from ..display import bcolors
from ..error import KeeperApiError, CommandError, Error
from ..loginv3 import LoginV3API
from ..params import KeeperParams
from ..proto import APIRequest_pb2, folder_pb2, record_pb2, enterprise_pb2
from ..shared_record import SharePermissions, get_shared_records, SharedRecord
from ..sox.sox_types import Record
from ..subfolder import BaseFolderNode, SharedFolderNode, SharedFolderFolderNode, try_resolve_path, get_folder_path, \
    get_folder_uids, get_contained_record_uids
from ..utils import is_email


def register_commands(commands):
    commands['share-record'] = ShareRecordCommand()
    commands['share-folder'] = ShareFolderCommand()
    commands['share-report'] = ShareReportCommand()
    commands['record-permission'] = RecordPermissionCommand()
    commands['find-duplicate'] = FindDuplicateCommand()
    commands['one-time-share'] = OneTimeShareCommand()
    commands['create-account'] = CreateRegularUserCommand()
    commands['find-ownerless'] = FindOwnerlessCommand()
    # commands['file-report'] = FileReportCommand()


def register_command_info(aliases, command_info):
    aliases['sr'] = 'share-record'
    aliases['sf'] = 'share-folder'
    aliases['ots'] = 'one-time-share'
    aliases['share'] = 'one-time-share'

    for p in [share_record_parser, share_folder_parser, share_report_parser, record_permission_parser,
              find_duplicate_parser, find_ownerless_parser, create_account_parser]:
        command_info[p.prog] = p.description

    command_info['one-time-share'] = 'Manage and create One-Time Shares'


share_record_parser = argparse.ArgumentParser(prog='share-record', description='Change the sharing permissions of an individual record')
share_record_parser.add_argument('-e', '--email', dest='email', action='append', required=True, help='account email')
share_record_parser.add_argument('--contacts-only', action='store_true', help="Share only to known targets; Allows routing to"
                                                                                  " alternate domains with matching usernames if needed")
share_record_parser.add_argument('-f', '--force', action='store_true', help='Skip confirmation prompts')
share_record_parser.add_argument('-a', '--action', dest='action', choices=['grant', 'revoke', 'owner', 'cancel'],
                                 default='grant', action='store', help='user share action. \'grant\' if omitted')
share_record_parser.add_argument('-s', '--share', dest='can_share', action='store_true', help='can re-share record')
share_record_parser.add_argument('-w', '--write', dest='can_edit', action='store_true', help='can modify record')
share_record_parser.add_argument('-R', '--recursive', dest='recursive', action='store_true', help='apply command to shared folder hierarchy')
share_record_parser.add_argument('--dry-run', dest='dry_run', action='store_true', help='display the permissions changes without committing them')
expiration = share_record_parser.add_mutually_exclusive_group()
expiration.add_argument('--expire-at', dest='expire_at', action='store',
                        help='share expiration: never or UTC datetime')
expiration.add_argument('--expire-in', dest='expire_in', action='store',
                        metavar='<NUMBER>[(mi)nutes|(h)ours|(d)ays|(mo)nths|(y)ears]',
                        help='share expiration: never or period')
share_record_parser.add_argument('-roe', '--rotate-on-expiration', dest='rotate_on_expiration', action='store_true',
                                 help='rotate the password when the share access expires. '
                                      'Only valid on grant; requires a positive --expire-at/--expire-in '
                                      '(not "never") and a pamUser record with rotation configured.')
share_record_parser.add_argument('record', nargs='?', type=str, action='store', help='record/shared folder path/UID')

share_folder_parser = argparse.ArgumentParser(
    prog='share-folder',
    description='Manage shared folder access for users and teams, and record permissions in the folder.')

folder_access = share_folder_parser.add_argument_group(
    'folder access', 'Who can use the folder (grant or remove with -a)')
folder_access.add_argument(
    '-a', '--action', dest='action', choices=['grant', 'remove'],
    default='grant', action='store',
    help='folder access action for -e users/teams: grant (default) or remove')
folder_access.add_argument(
    '-e', '--email', dest='user', action='append',
    help='account email, team, @existing for all users and teams in the folder, '
         'or \'*\' as default user permission')
folder_access.add_argument(
    '-p', '--manage-records', dest='manage_records', action='store',
    choices=['on', 'off'], help='account permission: can manage records. Requires -e.')
folder_access.add_argument(
    '-o', '--manage-users', dest='manage_users', action='store',
    choices=['on', 'off'],
    help='account permission: can manage users. Mutually exclusive with --expire-at/--expire-in. Requires -e.')
expiration = folder_access.add_mutually_exclusive_group()
expiration.add_argument(
    '--expire-at', dest='expire_at', action='store', metavar='TIMESTAMP',
    help='folder access expiration for -e: never or ISO datetime (yyyy-MM-dd[ hh:mm:ss]). Requires -e.')
expiration.add_argument(
    '--expire-in', dest='expire_in', action='store', metavar='PERIOD',
    help='folder access expiration for -e: never or period '
         '(<NUMBER>[(y)ears|(mo)nths|(d)ays|(h)ours|(mi)nutes]). Requires -e.')
folder_access.add_argument(
    '-roe', '--rotate-on-expiration', dest='rotate_on_expiration', action='store_true',
    help='rotate the password when folder access expires. Grant only; requires a positive '
         '--expire-at/--expire-in (not "never") and a pamUser record with rotation configured. '
         'Requires -a grant, -e, and --expire-at or --expire-in.')
folder_access.add_argument(
    '-f', '--force', dest='force', action='store_true',
    help='skip confirmation prompts')

record_access = share_folder_parser.add_argument_group(
    'record permissions', 'Can edit and can share for records in the folder')
record_access.add_argument(
    '-r', '--record', dest='record', action='append',
    help='record name or UID already in the folder, @existing for all records in the folder, '
         'or \'*\' as default record permission')
record_access.add_argument(
    '-s', '--can-share', dest='can_share', action='store',
    choices=['on', 'off'], help='record permission: can be shared. Requires -r.')
record_access.add_argument(
    '-d', '--can-edit', dest='can_edit', action='store',
    choices=['on', 'off'], help='record permission: can be modified. Requires -r.')

share_folder_parser.add_argument(
    'folder', nargs='+', type=str, action='store', help='shared folder path or UID')

share_report_parser = argparse.ArgumentParser(prog='share-report', description='Generates a report of shared records',
                                              parents=[base.report_output_parser])
share_report_parser.add_argument('-r', '--record', dest='record', action='append', help='record name or UID')
share_report_parser.add_argument('-e', '--email', dest='user', action='append', help='user email or team name')
share_report_parser.add_argument('-o', '--owner', dest='owner', action='store_true',
                                 help='record ownership information')
share_report_parser.add_argument('--share-date', dest='share_date', action='store_true',
                                 help='include date when the record was shared. This flag will only apply to the '
                                      'detailed owner report. This data is available only to those users who have '
                                      'permissions to execute reports for their company. Example of the report that '
                                      'includes shared date: `share-report -v -o --share-date --format table`')
share_report_parser.add_argument('-sf', '--shared-folders', dest='shared_folders', action='store_true',
                                 help='display shared folder detail information. If omitted then records.')
share_report_parser.add_argument('-v', '--verbose', dest='verbose', action='store_true',
                                 help='display verbose information')
share_report_parser.add_argument('-f', '--folders', dest='folders', action='store_true', default=False,
                                 help='limit report to shared folders (excludes shared records)')
tu_help = 'show shared-folder team members (to be used with "--folders"/ "-f" flag, ignored for non-admin accounts)'
share_report_parser.add_argument('-tu', '--show-team-users', action='store_true', help=tu_help)
container_filter_help = 'path(s) or UID(s) of container(s) by which to filter records'
share_report_parser.add_argument('container', nargs='*', type=str, action='store', help=container_filter_help)

record_permission_parser = argparse.ArgumentParser(prog='record-permission', description='Modify the permissions of a record')
record_permission_parser.add_argument('--dry-run', dest='dry_run', action='store_true',
                                      help='Display the permissions changes without committing them')
record_permission_parser.add_argument('-f', '--force', dest='force', action='store_true',
                                      help='Apply permission changes without any confirmation')
record_permission_parser.add_argument('-R', '--recursive', dest='recursive', action='store_true',
                                      help='Apply permission changes to all sub-folders')
record_permission_parser.add_argument('--share-record', dest='share_record', action='store_true',
                                      help='Change a records sharing permissions')
record_permission_parser.add_argument('--share-folder', dest='share_folder', action='store_true',
                                      help='Change a folders sharing permissions')
record_permission_parser.add_argument('-a', '--action', dest='action', action='store', choices=['grant', 'revoke'],
                                      required=True, help='The action being taken')
record_permission_parser.add_argument('-s', '--can-share', dest='can_share', action='store_true',
                                      help='Set record permission: can be shared')
record_permission_parser.add_argument('-d', '--can-edit', dest='can_edit', action='store_true',
                                      help='Set record permission: can be edited')
record_permission_parser.add_argument('folder', nargs='?', type=str, action='store', help='folder path or folder UID')
record_permission_parser.error = raise_parse_exception
record_permission_parser.exit = suppress_exit

find_ownerless_desc = 'List (and, optionally, claim) ownerless records in the vault'
find_ownerless_parser = argparse.ArgumentParser(prog='find-ownerless', description=find_ownerless_desc,
                                                parents=[base.report_output_parser])
find_ownerless_parser.add_argument('--claim', dest='claim', action='store_true', help='claim records found')
find_ownerless_parser.add_argument('-v', '--verbose', action='store_true', help='output details for each record found')
folder_help = 'path or UID of folder to search (optional, with multiple values allowed)'
find_ownerless_parser.add_argument('folder', nargs='*', type=str, action='store', help=folder_help)
find_ownerless_parser.error = raise_parse_exception
find_ownerless_parser.exit = suppress_exit

find_duplicate_parser = argparse.ArgumentParser(prog='find-duplicate', description='List duplicated records.',
                                                parents=[base.report_output_parser])
find_duplicate_parser.add_argument('--title', dest='title', action='store_true', help='Match duplicates by title.')
find_duplicate_parser.add_argument('--login', dest='login', action='store_true', help='Match duplicates by login.')
find_duplicate_parser.add_argument('--password', dest='password', action='store_true', help='Match duplicates by password.')
find_duplicate_parser.add_argument('--url', dest='url', action='store_true', help='Match duplicates by URL.')
find_duplicate_parser.add_argument('--shares', action='store_true', help='Match duplicates by share permissions')
find_duplicate_parser.add_argument('--full', dest='full', action='store_true', help='Match duplicates by all fields.')
merge_help = 'Consolidate duplicate records (matched by all fields, including shares)'
find_duplicate_parser.add_argument('-m', '--merge', action='store_true', help=merge_help)
ignore_shares_txt = 'ignore share permissions when grouping duplicate records to merge'
find_duplicate_parser.add_argument('--ignore-shares-on-merge', action='store_true', help=ignore_shares_txt)
force_help = 'Delete duplicates w/o being prompted for confirmation (valid only w/ --merge option)'
find_duplicate_parser.add_argument('-f', '--force', action='store_true', help=force_help)
dry_run_help = 'Simulate removing duplicates (with this flog, no records are ever removed or modified). ' \
               'Valid only w/ --merge flag'
find_duplicate_parser.add_argument('-n', '--dry-run', action='store_true', help=dry_run_help)
find_duplicate_parser.add_argument('-q', '--quiet', action='store_true',
                                   help='Suppress screen output, valid only w/ --force flag')
scope_help = 'The scope of the search (limited to current vault if not specified)'
find_duplicate_parser.add_argument('-s', '--scope', action='store', choices=['vault', 'enterprise'], default='vault',
                                   help=scope_help)
refresh_help = 'Populate local cache with latest compliance data . Valid only w/ --scope=enterprise option.'
find_duplicate_parser.add_argument('-r', '--refresh-data', action='store_true', help=refresh_help)

one_time_share_create_parser = argparse.ArgumentParser(prog='one-time-share-create', description='Creates one-time share URL for a record')
one_time_share_create_parser.add_argument('--output', dest='output', choices=['clipboard', 'stdout'],
                                          action='store', help='password output destination')
one_time_share_create_parser.add_argument('--name', dest='share_name', action='store', help='one-time share URL name')
one_time_share_create_parser.add_argument('-e', '--expire', dest='expire', action='store', metavar='<NUMBER>[(mi)nutes|(h)ours|(d)ays]',
                                          help='Time period record share URL is valid.')
one_time_share_create_parser.add_argument('--editable', dest='editable', action='store_true', help='Allow recipient to edit record fields and upload files')
one_time_share_create_parser.add_argument('record', nargs='+', type=str, action='store', help='record path or UID. Can be repeated')

one_time_share_list_parser = argparse.ArgumentParser(prog='one-time-share-list', description='Displays a list of one-time shares for a records',
                                                     parents=[base.report_output_parser])
one_time_share_list_parser.add_argument('-R', '--recursive', dest='recursive', action='store_true',
                                      help='Traverse recursively through subfolders')
one_time_share_list_parser.add_argument('-v', '--verbose', dest='verbose', action='store_true', help='verbose output.')
one_time_share_list_parser.add_argument('-a', '--all', dest='show_all', action='store_true', help='show all one-time shares including expired.')
one_time_share_list_parser.add_argument('record', nargs='+', type=str, action='store', help='record/folder path/UID')

one_time_share_remove_parser = argparse.ArgumentParser(prog='one-time-share-remove', description='Removes one-time share URL for a record')
one_time_share_remove_parser.add_argument('record', nargs='?', type=str, action='store', help='record path or UID')
one_time_share_remove_parser.add_argument('share', nargs='?', type=str, action='store', help='one-time share name or ID')

create_account_parser = argparse.ArgumentParser(prog='create-account', description='Create Keeper Account')
create_account_parser.add_argument('email', help='email')

def get_share_expiration(expire_at, expire_in, cmd_name='share-record'):     # (Optional[str], Optional[str], str) -> Optional[int]
    if not expire_at and not expire_in:
        return

    dt = None      # type: Optional[datetime.datetime]
    now_ms = None  # type: Optional[int]
    if isinstance(expire_at, str):
        if expire_at == 'never':
            return -1
        dt = datetime.datetime.fromisoformat(expire_at)
    elif isinstance(expire_in, str):
        if expire_in == 'never':
            return -1
        td = parse_timeout(expire_in)
        if td < datetime.timedelta(minutes=1):
            raise CommandError(
                cmd_name,
                'Share expiration must be at least 1 minute.',
            )
        now_utc = datetime.datetime.now(datetime.timezone.utc)
        now_ms = int(now_utc.timestamp() * 1000)
        dt = now_utc + td
    if dt is None:
        raise ValueError(f'Incorrect expiration: {expire_at or expire_in}')

    expiration_ms = int(dt.timestamp() * 1000)
    from .nested_share_folder.helpers import validate_share_expiration_timestamp
    validate_share_expiration_timestamp(expiration_ms, cmd_name, now_ms=now_ms)
    return expiration_ms // 1000


def _as_append_list(value):
    # type: (Any) -> List[Any]
    if not value:
        return []
    return value if isinstance(value, list) else [value]


def _folder_has_record_permission_target(record_uids, default_record, all_records):
    # type: (Set[str], bool, bool) -> bool
    return bool(record_uids or default_record or all_records)


def _folder_user_lookup(shared_folder, email):
    # type: (dict, str) -> Optional[dict]
    """Find a folder user entry by email (case-insensitive)."""
    email_lower = email.lower()
    for user in shared_folder.get('users', []):
        if user.get('username', '').lower() == email_lower:
            return user
    return None


def _owner_share_target_message(email, entity='record'):
    # type: (str, str) -> str
    """User-facing message when a share command targets the owner."""
    return (
        f"'{email}' is the owner of this {entity} and already has full access. "
        f"Share permissions cannot be granted, changed, or revoked for the owner."
    )


def _is_shared_folder_owner_email(shared_folder, email, params=None):
    # type: (dict, str, Optional[KeeperParams]) -> bool
    """True when *email* matches the classic shared folder owner from sync-down.

    Resolution order:
      1. ``owner_username`` from sync-down (primary; present for most folders)
      2. ``users[].owner`` flag when sync includes it on the user row
      3. ``owner_account_uid`` matched to the current session user — only used
         when username/flag are absent. If sync omits ``owner_account_uid`` or
         the session has no ``account_uid_bytes``, this path is skipped and we
         return False rather than guessing.
    """
    if not shared_folder or not email:
        return False
    email_cf = email.casefold()
    owner_username = shared_folder.get('owner_username') or ''
    if owner_username and owner_username.casefold() == email_cf:
        return True
    # Some sync payloads also put an owner flag on the user row.
    users = shared_folder.get('users', [])
    if any(
        user.get('owner') is True
        and (user.get('username') or '').casefold() == email_cf
        for user in users
    ):
        return True
    # Last resort: only when the target is the logged-in user and sync exposes
    # owner_account_uid. Skipped when either field is missing.
    owner_uid = shared_folder.get('owner_account_uid')
    account_uid_bytes = getattr(params, 'account_uid_bytes', None) if params else None
    if (params and owner_uid and account_uid_bytes
            and params.user and params.user.casefold() == email_cf):
        if owner_uid == utils.base64_url_encode(account_uid_bytes):
            return True
    return False


def _find_record_owner_username(existing_shares, params=None, record_uid=None):
    # type: (dict, Optional[KeeperParams], Optional[str]) -> Optional[str]
    """Return the record owner username from share rows or local owner cache."""
    for username, perm in (existing_shares or {}).items():
        if perm and perm.get('owner'):
            return username
    if params is not None and record_uid and params.user:
        owner_info = getattr(params, 'record_owner_cache', {}).get(record_uid)
        if owner_info and owner_info.owner:
            return params.user
    return None


def format_share_expiration_ms(expiration_ms):
    # type: (int) -> str
    """Format a share expiration timestamp (milliseconds) for log output."""
    if expiration_ms > 0:
        return str(datetime.datetime.fromtimestamp(expiration_ms / 1000))
    if expiration_ms < 0:
        return 'never'
    return ''


# Status the server returns when an "update" targets a user/team that is no longer a member of the
# shared folder (e.g. its share expired) while the local cache still lists it.
SF_STALE_MEMBER_STATUS = 'doesnt_exist'
SF_STALE_RETRY_LIMIT = 1

# Callback used by ShareFolderCommand.send_requests to rebuild a folder request after stale members
# were evicted from the cache: (shared_folder_uid, stale_usernames, stale_team_uids) -> request or None
SharedFolderRequestRebuilder = Callable[[str, List[str], List[str]],
                                        Optional[folder_pb2.SharedFolderUpdateV3Request]]


def _is_share_expired(expiration_ms, now_ms=None):
    # type: (Any, Optional[int]) -> bool
    """True if a share expiration timestamp (milliseconds) is set and in the past."""
    try:
        expiration_ms = int(expiration_ms or 0)
    except (TypeError, ValueError):
        return False
    if expiration_ms <= 0:
        return False
    return expiration_ms <= (now_ms if now_ms is not None else utils.current_milli_time())


def _folder_share_expiration_lookups(rq):
    # type: (folder_pb2.SharedFolderUpdateV3Request) -> Tuple[Dict[str, int], Dict[str, int]]
    """Map folder user/team names to expiration values from an outgoing folder update request."""
    user_exp = {}
    for folder_user in list(rq.sharedFolderAddUser) + list(rq.sharedFolderUpdateUser):
        if folder_user.expiration:
            user_exp[folder_user.username.lower()] = folder_user.expiration
    team_exp = {}
    for folder_team in list(rq.sharedFolderAddTeam) + list(rq.sharedFolderUpdateTeam):
        if folder_team.expiration:
            team_exp[utils.base64_url_encode(folder_team.teamUid)] = folder_team.expiration
    return user_exp, team_exp


def _record_share_expiration_lookup(rq):
    # type: (record_pb2.RecordShareUpdateRequest) -> Dict[Tuple[str, str], int]
    """Map (record_uid, username) pairs to expiration values from an outgoing record share request."""
    lookup = {}
    for attr in ('addSharedRecord', 'updateSharedRecord'):
        for shared_record in getattr(rq, attr):
            if shared_record.expiration:
                lookup[(utils.base64_url_encode(shared_record.recordUid),
                        shared_record.toUsername.lower())] = shared_record.expiration
    return lookup


def _record_share_log_title(params, record_uid):
    # type: (KeeperParams, str) -> str
    if record_uid in params.record_cache:
        return api.get_record(params, record_uid).title
    return record_uid


def _is_shared_folder_owner(params, shared_folder):
    # type: (KeeperParams, dict) -> bool
    owner_uid = shared_folder.get('owner_account_uid')
    if owner_uid:
        return owner_uid == utils.base64_url_encode(params.account_uid_bytes)
    owner_username = shared_folder.get('owner_username')
    if owner_username and params.user:
        return owner_username.lower() == params.user.lower()
    return False


def _folder_has_full_manager_excluding(shared_folder, exclude_usernames=()):
    # type: (dict, Iterable[str]) -> bool
    exclude = {x.lower() for x in exclude_usernames if x}
    for user in shared_folder.get('users', []):
        username = (user.get('username') or '').lower()
        if username in exclude:
            continue
        if user.get('manage_records') and user.get('manage_users'):
            return True
    for team in shared_folder.get('teams', []):
        if team.get('manage_records') and team.get('manage_users'):
            return True
    return False


class ShareFolderCommand(Command):
    def get_parser(self):
        return share_folder_parser

    def execute(self, params, **kwargs):
        from ..enforcement import MasterPasswordReentryEnforcer
        if not MasterPasswordReentryEnforcer.check_and_enforce(params, "record_level"):
            raise CommandError('share-folder', 'Operation cancelled: Re-authentication failed')

        def get_share_admin_obj_uids(obj_names, obj_type):
            # type: (List[Optional[str], int], int) -> Optional[Set[str]]
            if not obj_names:
                return None
            try:
                rq = record_pb2.AmIShareAdmin()
                for name in obj_names:
                    try:
                        uid = utils.base64_url_decode(name)
                        if isinstance(uid, bytes) and len(uid) == 16:
                            osa = record_pb2.IsObjectShareAdmin()
                            osa.uid = uid
                            osa.objectType = obj_type
                            rq.isObjectShareAdmin.append(osa)
                    except:
                        pass
                if len(rq.isObjectShareAdmin) > 0:
                    rs = api.communicate_rest(params, rq, 'vault/am_i_share_admin', rs_type=record_pb2.AmIShareAdmin)
                    sa_obj_uids = {sa_obj.uid for sa_obj in rs.isObjectShareAdmin if sa_obj.isAdmin}
                    sa_obj_uids = {utils.base64_url_encode(uid) for uid in sa_obj_uids}
                    return sa_obj_uids
            except Error as e:
                print(f'get_share_admin: msg = {e.message}')
                return None

        names = kwargs.get('folder')
        if not isinstance(names, list):
            names = [names]

        all_folders = any(True for x in names if x == '*')
        if all_folders:
            names = [x for x in names if x != '*']

        shared_folder_uids = set()    # type: Set[str]
        if all_folders:
            shared_folder_uids.update(params.shared_folder_cache.keys())
        else:
            get_folder_by_uid = lambda uid: params.folder_cache.get(uid)
            folder_uids = {uid for name in names for uid in get_folder_uids(params, name)}
            folders = {get_folder_by_uid(uid) for uid in folder_uids}
            shared_folder_uids.update([uid for uid in folder_uids if uid in params.shared_folder_cache])
            sf_subfolders = {f for f in folders if f.type == 'shared_folder_folder'}
            shared_folder_uids.update({subfolder.shared_folder_uid for subfolder in sf_subfolders})
            unresolved_names = [name for name in names if not get_folder_uids(params, name)]
            share_admin_folder_uids = get_share_admin_obj_uids(unresolved_names, record_pb2.CHECK_SA_ON_SF)
            shared_folder_uids.update(share_admin_folder_uids or [])

        if not shared_folder_uids:
            raise CommandError('share-folder', 'Enter name of at least one existing folder')

        action = kwargs.get('action') or 'grant'

        share_expiration = None
        if action == 'grant':
            share_expiration = get_share_expiration(
                kwargs.get('expire_at'), kwargs.get('expire_in'), cmd_name='share-folder')
            # No full sync here: a member whose share expired on the server but is still cached locally
            # is handled in send_requests, which re-sends the rejected update as an add (see rebuild_stale_rq).

        rotate_on_expiration = bool(kwargs.get('rotate_on_expiration'))
        if rotate_on_expiration:
            if action != 'grant':
                raise CommandError('share-folder',
                                   '--rotate-on-expiration is only valid when granting access')
            if not isinstance(share_expiration, int) or share_expiration <= 0:
                raise CommandError('share-folder',
                                   '--rotate-on-expiration requires a positive --expire-at / --expire-in '
                                   '(cannot be "never").')
            ineligible_folders = [
                uid for uid in shared_folder_uids
                if not vault_extensions.shared_folder_has_pam_user_with_rotation(params, uid)
            ]
            if ineligible_folders:
                raise CommandError(
                    'share-folder',
                    '--rotate-on-expiration requires the folder to contain at least one pamUser record '
                    'with rotation configured. Ineligible folder(s): ' + ', '.join(sorted(ineligible_folders)))

        as_users = set()
        as_teams = set()

        all_users = False
        default_account = False
        if 'user' in kwargs:
            for u in _as_append_list(kwargs.get('user')):
                if u == '*':
                    default_account = True
                elif u in ('@existing', '@current'):
                    all_users = True
                else:
                    em = re.match(constants.EMAIL_PATTERN, u)
                    if em is not None:
                        as_users.add(u.lower())
                    else:
                        teams = api.get_share_objects(params).get('teams', [])
                        teams_map = {uid: team.get('name') for uid, team in teams.items()}
                        # Retrieve all teams (using a different endpoint) if we've hit the limit on this one
                        if len(teams) >= 500:
                            api.load_available_teams(params)
                            teams = {t.get('team_uid'): t.get('team_name') for t in params.available_team_cache}
                            teams_map.update(teams)

                        matches = [uid for uid, name in teams_map.items() if u in (name, uid)]
                        if len(matches) != 1:
                            logging.warning(f'User "{u}" could not be resolved as email or team' if not matches
                                            else f'Multiple matches were found for team "{u}". Try using its UID -- which can be found via `list-team` -- instead')
                        else:
                            [team] = matches
                            as_teams.add(team)

        record_uids = set()
        all_records = False
        default_record = False
        unresolved_names = []
        if 'record' in kwargs:
            for r in _as_append_list(kwargs.get('record')):
                if r == '*':
                    default_record = True
                elif r in ('@existing', '@current'):
                    all_records = True
                else:
                    r_uids = get_record_uids(params, r)
                    record_uids.update(r_uids) if r_uids else unresolved_names.append(r)

            if unresolved_names:
                sa_record_uids = get_share_admin_obj_uids(unresolved_names, record_pb2.CHECK_SA_ON_RECORD)
                record_uids.update(sa_record_uids or {})

        ShareFolderCommand._validate_share_folder_kwargs(
            action, kwargs,
            record_uids=record_uids,
            default_record=default_record,
            all_records=all_records)

        if record_uids and not default_record and not all_records:
            ShareFolderCommand._validate_records_in_shared_folders(
                params, shared_folder_uids, record_uids)

        if len(as_users) == 0 and len(as_teams) == 0 and len(record_uids) == 0 and \
                not default_record and not default_account and \
                not all_users and not all_records:
            logging.info('Nothing to do')
            return

        if action == 'remove' and as_users:
            ShareFolderCommand._confirm_folder_user_removals(
                params, shared_folder_uids, as_users, force=kwargs.get('force') is True)

        rq_groups = []

        def prep_rq(recs, users, curr_sf):
            return self.prepare_request(params, kwargs, curr_sf, users, sf_teams, recs, default_record=default_record,
                                        default_account=default_account, share_expiration=share_expiration,
                                        rotate_on_expiration=rotate_on_expiration)

        def rebuild_stale_rq(sf_uid, stale_users, stale_teams):
            # Only a grant sends Update* entries; the stale members were evicted from the cache by
            # send_requests, so prepare_request now emits sharedFolderAddUser / sharedFolderAddTeam for them.
            if action != 'grant':
                return None
            curr_sf = params.shared_folder_cache.get(sf_uid)
            if not curr_sf:
                return None
            return self.prepare_request(params, kwargs, curr_sf.copy(), stale_users, stale_teams, [],
                                        share_expiration=share_expiration,
                                        rotate_on_expiration=rotate_on_expiration)

        for sf_uid in shared_folder_uids:
            sf_users = as_users.copy()
            sf_teams = as_teams.copy()
            sf_records = record_uids.copy()

            if sf_uid in params.shared_folder_cache:
                sh_fol = params.shared_folder_cache[sf_uid]
                if all_users or all_records:
                    if all_users:
                        if 'users' in sh_fol:
                            for x in sh_fol['users']:
                                username = x.get('username')
                                if not username or username == params.user:
                                    continue
                                if _is_shared_folder_owner_email(
                                        sh_fol, username, params=params):
                                    logging.debug(
                                        "share-folder: skipping owner '%s' in "
                                        "bulk user update for folder '%s'",
                                        username, sf_uid)
                                    continue
                                sf_users.add(username)
                        if 'teams' in sh_fol:
                            sf_teams.update((x['team_uid'] for x in sh_fol['teams']))
                    if all_records:
                        if 'records' in sh_fol:
                            sf_records.update((x['record_uid'] for x in sh_fol['records']))
            else:
                sh_fol = {
                    'shared_folder_uid': sf_uid,
                    'users': [{'username': x, 'manage_records': False, 'manage_users': False}
                              for x in as_users],
                    'teams': [{'team_uid': x, 'manage_records': False, 'manage_users': False}
                              for x in as_teams],
                }
                if record_uids:
                    sh_fol['records'] = [
                        {'record_uid': x, 'can_share': False, 'can_edit': False} for x in record_uids]
            chunk_size = 500
            rec_list = list(sf_records)
            user_list = list(sf_users)
            num_rec_chunks = math.ceil(len(sf_records) / chunk_size) if sf_records else 0
            num_user_chunks = math.ceil(len(sf_users) / chunk_size) if sf_users else 0
            num_rq_groups = (num_rec_chunks or 1) * (num_user_chunks or 1)
            while len(rq_groups) < num_rq_groups:
                rq_groups.append([])
            rec_chunks = [rec_list[i * chunk_size:(i + 1) * chunk_size] for i in range(num_rec_chunks)] or [[]]
            user_chunks = [user_list[i * chunk_size:(i + 1) * chunk_size] for i in range(num_user_chunks)] or [[]]
            group_idx = 0
            for r_chunk in rec_chunks:
                for u_chunk in user_chunks:
                    sf_info = sh_fol.copy()
                    if group_idx:
                        sf_info.pop('revision', None)
                    rq_groups[group_idx].append(prep_rq(r_chunk, u_chunk, sf_info))
                    group_idx += 1
        self.send_requests(params, rq_groups, rebuild_request=rebuild_stale_rq)

    @staticmethod
    def _validate_share_folder_kwargs(action, kwargs, *, record_uids, default_record, all_records):
        has_record_target = _folder_has_record_permission_target(record_uids, default_record, all_records)
        has_record_perms = kwargs.get('can_edit') is not None or kwargs.get('can_share') is not None

        if has_record_perms and not has_record_target:
            raise CommandError(
                'share-folder',
                '-d and -s require a record target: -r <RECORD>, -r *, or -r @existing.')

    @staticmethod
    def _validate_records_in_shared_folders(params, shared_folder_uids, record_uids):
        # type: (KeeperParams, Set[str], Set[str]) -> None
        """Reject -r targets that are not already linked to the shared folder."""
        for sf_uid in shared_folder_uids:
            sh_fol = params.shared_folder_cache.get(sf_uid)
            if not sh_fol:
                raise CommandError(
                    'share-folder',
                    f'Shared folder "{sf_uid}" is not loaded. Sync down and retry.')
            folder_record_uids = {x['record_uid'] for x in sh_fol.get('records', [])}
            missing = record_uids - folder_record_uids
            if not missing:
                continue
            labels = []
            for uid in sorted(missing):
                rec = params.record_cache.get(uid)
                title = rec.get('title_unencrypted') if rec else None
                labels.append(title or uid)
            folder_name = sh_fol.get('name_unencrypted') or sf_uid
            raise CommandError(
                'share-folder',
                f'Record(s) not in shared folder "{folder_name}": ' + ', '.join(labels))

    @staticmethod
    def _confirm_folder_user_removals(params, shared_folder_uids, users_to_remove, *, force=False):
        # type: (KeeperParams, Set[str], Set[str], bool) -> None
        current_user = (params.user or '').lower()
        if not current_user or current_user not in {u.lower() for u in users_to_remove}:
            return

        removing_self_from_shared_folder = False
        for sf_uid in shared_folder_uids:
            sh_fol = params.shared_folder_cache.get(sf_uid, {})
            if _is_shared_folder_owner(params, sh_fol):
                if not _folder_has_full_manager_excluding(sh_fol, [params.user]):
                    raise CommandError(
                        'share-folder',
                        'Cannot remove yourself from this shared folder: no other participant has '
                        'manage users and manage records permission.')
                if not force:
                    answer = user_choice(
                        'Removing yourself will relinquish folder ownership. '
                        'Another participant can manage users and records. Proceed?',
                        'yn', 'n')
                    if answer.lower() not in ('y', 'yes'):
                        raise CommandError('share-folder', 'Operation cancelled.')
            else:
                removing_self_from_shared_folder = True

        if removing_self_from_shared_folder and not force:
            answer = user_choice(
                'Are you sure that you want to delete yourself from this shared folder? '
                'You will not be able to add yourself back into the shared folder after removal.',
                'yn', 'n')
            if answer.lower() not in ('y', 'yes'):
                raise CommandError('share-folder', 'Operation cancelled.')

    @staticmethod
    def prepare_request(params, kwargs, curr_sf, users, teams, rec_uids, *,
                        default_record=False, default_account=False,
                        share_expiration=None, rotate_on_expiration=False):
        rq = folder_pb2.SharedFolderUpdateV3Request()
        rq.sharedFolderUid = utils.base64_url_decode(curr_sf['shared_folder_uid'])
        if 'revision' in curr_sf:
            rq.revision = curr_sf['revision']
        else:
            rq.forceUpdate = True
        action = kwargs.get('action') or 'grant'
        mr = kwargs.get('manage_records')
        mu = kwargs.get('manage_users')

        def apply_share_expiration(target):
            """Set expiration / timer / rotateOnExpiration on a User/Team share update proto."""
            if not isinstance(share_expiration, int):
                return
            if share_expiration > 0:
                target.expiration = share_expiration * 1000
                target.timerNotificationType = record_pb2.NOTIFY_OWNER
                if rotate_on_expiration:
                    target.rotateOnExpiration = True
            elif share_expiration < 0:
                target.expiration = -1

        if default_account and action == 'grant':
            if mr is not None:
                rq.defaultManageRecords = folder_pb2.BOOLEAN_TRUE if mr == 'on' else folder_pb2.BOOLEAN_FALSE
            else:
                rq.defaultManageRecords = folder_pb2.BOOLEAN_NO_CHANGE
            if mu is not None:
                rq.defaultManageUsers = folder_pb2.BOOLEAN_TRUE if mu == 'on' else folder_pb2.BOOLEAN_FALSE
            else:
                rq.defaultManageUsers = folder_pb2.BOOLEAN_NO_CHANGE

        if len(users) > 0:
            for email in users:
                current_user = _folder_user_lookup(curr_sf, email)
                if current_user:
                    email = current_user['username']
                email_is_self = bool(params.user) and email.casefold() == params.user.casefold()

                if _is_shared_folder_owner_email(curr_sf, email, params=params):
                    # For remmove requests, allow the existing owner self-removal / succession flow in _confirm_folder_user_removals
                    # For grant requests, block when the owner already has a direct user row, but allow self-share if user has access through team
                    if action == 'grant' and not (email_is_self and not current_user):
                        raise CommandError(
                            'share-folder',
                            _owner_share_target_message(email, entity='shared folder'))
                uo = folder_pb2.SharedFolderUpdateUser()
                uo.username = email
                apply_share_expiration(uo)
                if current_user:
                    if action == 'grant':
                        if rec_uids and mr is None and mu is None:
                            mr_unchanged = (current_user.get('manage_records') is True)
                            mu_unchanged = (current_user.get('manage_users') is True)
                            if mr_unchanged and mu_unchanged and not isinstance(share_expiration, int):
                                continue
                        uo.manageRecords = folder_pb2.BOOLEAN_NO_CHANGE if mr is None else folder_pb2.BOOLEAN_TRUE if mr == 'on' else folder_pb2.BOOLEAN_FALSE
                        uo.manageUsers = folder_pb2.BOOLEAN_NO_CHANGE if mu is None else folder_pb2.BOOLEAN_TRUE if mu == 'on' else folder_pb2.BOOLEAN_FALSE
                        rq.sharedFolderUpdateUser.append(uo)
                    elif action == 'remove':
                        rq.sharedFolderRemoveUser.append(uo.username)
                elif action == 'grant' and email_is_self:
                    # Self-share
                    current_mr = folder_pb2.BOOLEAN_TRUE if curr_sf.get('default_manage_records') is True else folder_pb2.BOOLEAN_FALSE
                    uo.manageRecords = current_mr if mr is None else folder_pb2.BOOLEAN_TRUE if mr == 'on' else folder_pb2.BOOLEAN_FALSE
                    current_mu = folder_pb2.BOOLEAN_TRUE if curr_sf.get('default_manage_users') is True else folder_pb2.BOOLEAN_FALSE
                    uo.manageUsers = current_mu if mu is None else folder_pb2.BOOLEAN_TRUE if mu == 'on' else folder_pb2.BOOLEAN_FALSE
                    sf_key = curr_sf.get('shared_folder_key_unencrypted')  # type: Optional[bytes]
                    if sf_key:
                        if params.forbid_rsa:
                            uo.typedSharedFolderKey.encryptedKey = crypto.encrypt_aes_v2(sf_key, params.data_key)
                            uo.typedSharedFolderKey.encryptedKeyType = folder_pb2.encrypted_by_data_key_gcm
                        else:
                            uo.typedSharedFolderKey.encryptedKey = crypto.encrypt_aes_v1(sf_key, params.data_key)
                            uo.typedSharedFolderKey.encryptedKeyType = folder_pb2.encrypted_by_data_key
                    else:
                        logging.info('Shared folder key is not available.')
                    rq.sharedFolderAddUser.append(uo)
                elif action == 'grant':
                    invited = api.load_user_public_keys(params, [email], send_invites=True)
                    if invited:
                        for username in invited:
                            logging.warning('Share invitation has been sent to \'%s\'', username)
                        logging.warning('Please repeat this command when invitation is accepted.')
                    keys = params.key_cache.get(email)
                    if keys and (keys.rsa or keys.ec):
                        current_mr = folder_pb2.BOOLEAN_TRUE if curr_sf.get('default_manage_records') is True else folder_pb2.BOOLEAN_FALSE
                        uo.manageRecords = current_mr if mr is None else folder_pb2.BOOLEAN_TRUE if mr == 'on' else folder_pb2.BOOLEAN_FALSE
                        current_mu = folder_pb2.BOOLEAN_TRUE if curr_sf.get('default_manage_users') is True else folder_pb2.BOOLEAN_FALSE
                        uo.manageUsers = current_mu if mu is None else folder_pb2.BOOLEAN_TRUE if mu == 'on' else folder_pb2.BOOLEAN_FALSE
                        sf_key = curr_sf.get('shared_folder_key_unencrypted')  # type: Optional[bytes]
                        if sf_key:
                            if params.forbid_rsa and keys.ec:
                                ec_key = crypto.load_ec_public_key(keys.ec)
                                uo.typedSharedFolderKey.encryptedKey = crypto.encrypt_ec(sf_key, ec_key)
                                uo.typedSharedFolderKey.encryptedKeyType = folder_pb2.encrypted_by_public_key_ecc
                            elif not params.forbid_rsa and keys.rsa:
                                rsa_key = crypto.load_rsa_public_key(keys.rsa)
                                uo.typedSharedFolderKey.encryptedKey = crypto.encrypt_rsa(sf_key, rsa_key)
                                uo.typedSharedFolderKey.encryptedKeyType = folder_pb2.encrypted_by_public_key

                        rq.sharedFolderAddUser.append(uo)
                    elif not invited:
                        # After a successful invite, keys are unavailable until accepted.
                        # Do not emit "User not found" — Service Mode treats that as failure.
                        logging.warning('User %s not found', email)

        if len(teams) > 0:
            existing_teams = {x['team_uid']: x for x in curr_sf.get('teams', [])}
            for team_uid in teams:
                to = folder_pb2.SharedFolderUpdateTeam()
                to.teamUid = utils.base64_url_decode(team_uid)
                apply_share_expiration(to)
                if team_uid in existing_teams:
                    team = existing_teams[team_uid]
                    if action == 'grant':
                        to.manageRecords = team.get('manage_records') is True if mr is None else mr == 'on'
                        to.manageUsers = team.get('manage_users') is True if mu is None else mu == 'on'
                        rq.sharedFolderUpdateTeam.append(to)
                    elif action == 'remove':
                        rq.sharedFolderRemoveTeam.append(to.teamUid)
                elif action == 'grant':
                    to.manageRecords = True if mr else curr_sf.get('default_manage_records') is True
                    to.manageUsers = True if mu else curr_sf.get('default_manage_users') is True
                    sf_key = curr_sf.get('shared_folder_key_unencrypted')  # type: Optional[bytes]
                    if sf_key:
                        api.load_team_keys(params, [team_uid])
                        keys = params.key_cache.get(team_uid)
                        if keys:
                            if keys.aes:
                                if params.forbid_rsa:
                                    to.typedSharedFolderKey.encryptedKey = crypto.encrypt_aes_v2(sf_key, keys.aes)
                                    to.typedSharedFolderKey.encryptedKeyType = folder_pb2.encrypted_by_data_key_gcm
                                else:
                                    to.typedSharedFolderKey.encryptedKey = crypto.encrypt_aes_v1(sf_key, keys.aes)
                                    to.typedSharedFolderKey.encryptedKeyType = folder_pb2.encrypted_by_data_key
                            elif params.forbid_rsa and keys.ec:
                                ec_key = crypto.load_ec_public_key(keys.ec)
                                to.typedSharedFolderKey.encryptedKey = crypto.encrypt_ec(sf_key, ec_key)
                                to.typedSharedFolderKey.encryptedKeyType = folder_pb2.encrypted_by_public_key_ecc
                            elif not params.forbid_rsa and keys.rsa:
                                rsa_key = crypto.load_rsa_public_key(keys.rsa)
                                to.typedSharedFolderKey.encryptedKey = crypto.encrypt_rsa(sf_key, rsa_key)
                                to.typedSharedFolderKey.encryptedKeyType = folder_pb2.encrypted_by_public_key
                            else:
                                continue
                        else:
                            continue
                    else:
                        logging.info('Shared folder key is not available.')
                    rq.sharedFolderAddTeam.append(to)

        ce = kwargs.get('can_edit')
        cs = kwargs.get('can_share')

        if default_record:
            rq.defaultCanEdit = folder_pb2.BOOLEAN_NO_CHANGE if ce is None else folder_pb2.BOOLEAN_TRUE if ce == 'on' else folder_pb2.BOOLEAN_FALSE
            rq.defaultCanShare = folder_pb2.BOOLEAN_NO_CHANGE if cs is None else  folder_pb2.BOOLEAN_TRUE if cs == 'on' else folder_pb2.BOOLEAN_FALSE

        if len(rec_uids) > 0:
            existing_records = {x['record_uid'] for x in curr_sf.get('records', [])}
            for record_uid in rec_uids:
                folder_record_update = folder_pb2.SharedFolderUpdateRecord()
                folder_record_update.recordUid = utils.base64_url_decode(record_uid)

                if record_uid in existing_records:
                    folder_record_update.canEdit = folder_pb2.BOOLEAN_NO_CHANGE if ce is None else  folder_pb2.BOOLEAN_TRUE if ce == 'on' else folder_pb2.BOOLEAN_FALSE
                    folder_record_update.canShare = folder_pb2.BOOLEAN_NO_CHANGE if cs is None else folder_pb2.BOOLEAN_TRUE if cs == 'on' else folder_pb2.BOOLEAN_FALSE
                    rq.sharedFolderUpdateRecord.append(folder_record_update)
                else:
                    logging.debug(
                        'Record %s is not in shared folder %s; skipping record permission update',
                        record_uid, curr_sf.get('shared_folder_uid'))
        return rq

    @staticmethod
    def _collect_stale_members(rs):
        # type: (folder_pb2.SharedFolderUpdateV3Response) -> Tuple[List[str], List[str]]
        """Return (usernames, team_uids) whose *update* was rejected with 'doesnt_exist'.

        Typical cause: the share expired (or was removed) on the server while the local cache still
        lists the member, so sharedFolderUpdateUser/Team was sent instead of sharedFolderAddUser/Team.
        """
        users = [x.username for x in rs.sharedFolderUpdateUserStatus if x.status == SF_STALE_MEMBER_STATUS]
        teams = [utils.base64_url_encode(x.teamUid) for x in rs.sharedFolderUpdateTeamStatus
                 if x.status == SF_STALE_MEMBER_STATUS]
        return users, teams

    @staticmethod
    def _cached_member_expiration(params, shared_folder_uid):
        # type: (KeeperParams, str) -> Tuple[Dict[str, bool], Dict[str, bool]]
        """Return ({username_lower: expired}, {team_uid: expired}) for the cached members of a shared folder."""
        sh_fol = params.shared_folder_cache.get(shared_folder_uid) or {}
        now_ms = utils.current_milli_time()
        users = {(x.get('username') or '').lower(): _is_share_expired(x.get('expiration'), now_ms)
                 for x in sh_fol.get('users', [])}
        teams = {x.get('team_uid'): _is_share_expired(x.get('expiration'), now_ms)
                 for x in sh_fol.get('teams', [])}
        return users, teams

    @staticmethod
    def evict_stale_members(params, shared_folder_uid, usernames=(), team_uids=()):
        # type: (KeeperParams, str, Iterable[str], Iterable[str]) -> Tuple[Dict[str, bool], Dict[str, bool]]
        """Remove members from the cached shared folder so a rebuilt request emits Add* instead of Update*.

        Returns ({username_lower: expired}, {team_uid: expired}) for the requested members, where
        ``expired`` is True when the cached share had an expiration time in the past.
        """
        names = {x.lower() for x in usernames if x}
        uids = {x for x in team_uids if x}
        cached_users, cached_teams = ShareFolderCommand._cached_member_expiration(params, shared_folder_uid)
        user_result = {x: cached_users.get(x, False) for x in names}
        team_result = {x: cached_teams.get(x, False) for x in uids}

        sh_fol = params.shared_folder_cache.get(shared_folder_uid)
        if sh_fol and (names or uids):
            if 'users' in sh_fol:
                sh_fol['users'] = [x for x in sh_fol['users'] if (x.get('username') or '').lower() not in names]
            if 'teams' in sh_fol:
                sh_fol['teams'] = [x for x in sh_fol['teams'] if x.get('team_uid') not in uids]
            logging.debug('Evicted %d stale member(s) from shared folder %s cache',
                          len(names) + len(uids), shared_folder_uid)
        return user_result, team_result

    @staticmethod
    def _rebuild_for_stale_members(params, sf_uid, rs, rebuild_request, users, teams):
        # type: (KeeperParams, str, folder_pb2.SharedFolderUpdateV3Response, SharedFolderRequestRebuilder, List[str], List[str]) -> Tuple[List[folder_pb2.SharedFolderUpdateV3Request], Dict[str, bool], Dict[str, bool]]
        """Evict stale members from the cache and rebuild the request so they are re-added.

        Returns (requests, stale_users, stale_teams); the dicts map member -> expired flag.
        """
        stale_users, stale_teams = ShareFolderCommand.evict_stale_members(params, sf_uid, users, teams)
        try:
            rebuilt = rebuild_request(sf_uid, users, teams)
        except Exception as e:
            logging.warning('Failed to rebuild shared folder request for %s: %s', sf_uid, e)
            rebuilt = None

        result = []
        if isinstance(rebuilt, folder_pb2.SharedFolderUpdateV3Request) and \
                (len(rebuilt.sharedFolderAddUser) > 0 or len(rebuilt.sharedFolderAddTeam) > 0):
            # The server has already moved the folder to a new revision; the cached one is stale.
            if rs.revision:
                rebuilt.revision = rs.revision
                rebuilt.forceUpdate = False
            result.append(rebuilt)
        return result, stale_users, stale_teams

    @staticmethod
    def _handle_stale_members(params, sf_uid, rs, rebuild_request, can_retry):
        # type: (KeeperParams, str, folder_pb2.SharedFolderUpdateV3Response, Optional[SharedFolderRequestRebuilder], bool) -> Tuple[List[folder_pb2.SharedFolderUpdateV3Request], Dict[str, bool], Dict[str, bool], Dict[str, bool], Dict[str, bool]]
        """Deal with members the server rejected an update for with 'doesnt_exist'.

        Returns (retry_requests, readded_users, readded_teams, stale_users, stale_teams):
          * retry_requests - rebuilt request(s) that re-add the stale members; empty when no retry is possible
          * readded_users / readded_teams - members re-sent as Add* (their Update* failure is not reported)
          * stale_users / stale_teams - every stale member -> expired flag, used for failure messages
        """
        users, teams = ShareFolderCommand._collect_stale_members(rs)
        if not users and not teams:
            return [], {}, {}, {}, {}

        if not can_retry:
            cached_users, cached_teams = ShareFolderCommand._cached_member_expiration(params, sf_uid)
            return [], {}, {}, \
                {x.lower(): cached_users.get(x.lower(), False) for x in users}, \
                {x: cached_teams.get(x, False) for x in teams}

        retry_requests, stale_users, stale_teams = ShareFolderCommand._rebuild_for_stale_members(
            params, sf_uid, rs, rebuild_request, users, teams)
        re_users = {u.username.lower() for rq in retry_requests for u in rq.sharedFolderAddUser}
        re_teams = {utils.base64_url_encode(t.teamUid) for rq in retry_requests for t in rq.sharedFolderAddTeam}
        readded_users = {x: expired for x, expired in stale_users.items() if x in re_users}
        readded_teams = {x: expired for x, expired in stale_teams.items() if x in re_teams}
        for name in sorted(readded_users):
            logging.debug('Share for user \'%s\' on shared folder %s no longer exists; re-adding', name, sf_uid)
        return retry_requests, readded_users, readded_teams, stale_users, stale_teams

    @staticmethod
    def _stale_member_failure(label, name, expired):
        # type: (str, str, Optional[bool]) -> str
        """Message for an Update* entry the server answered with 'doesnt_exist' and that was not re-added."""
        if expired:
            return (f'{label} \'{name}\' has expired and could not be renewed automatically; '
                    f'share the folder with it again to restore access')
        return (f'{label} \'{name}\' no longer exists on the shared folder (it has expired or was removed); '
                f'share the folder with it again to restore access')

    @staticmethod
    def _readded_member_success(label, name, expired):
        # type: (str, str, Optional[bool]) -> str
        if expired:
            return f'{label} \'{name}\' had expired and has been re-added'
        return f'{label} \'{name}\' was no longer on the shared folder (expired or removed) and has been re-added'

    @staticmethod
    def _log_team_statuses(params, rq_item, rs, ignore_teams, readded_teams, stale_teams):
        _, team_exp = _folder_share_expiration_lookups(rq_item)
        team_cache = params.available_team_cache or []
        for attr in (
                'sharedFolderAddTeamStatus', 'sharedFolderUpdateTeamStatus',
                'sharedFolderRemoveTeamStatus'):
            if hasattr(rs, attr):
                statuses = getattr(rs, attr)
                for t in statuses:
                    team_uid = utils.base64_url_encode(t.teamUid)
                    if attr == 'sharedFolderUpdateTeamStatus' and team_uid in ignore_teams:
                        continue
                    team = next((x for x in team_cache if x.get('team_uid') == team_uid), None)
                    team_name = team['team_name'] if team else team_uid
                    status = t.status
                    exp_text = format_share_expiration_ms(team_exp.get(team_uid, 0))
                    exp_suffix = f', folder access expires {exp_text}' if exp_text else ''
                    if status == 'success':
                        if attr == 'sharedFolderAddTeamStatus' and team_uid in readded_teams:
                            logging.info('%s%s', ShareFolderCommand._readded_member_success(
                                'Team share', team_name, readded_teams[team_uid]), exp_suffix)
                        else:
                            logging.info('Team share \'%s\' %s%s', team_name,
                                         'added' if attr == 'sharedFolderAddTeamStatus' else
                                         'updated' if attr == 'sharedFolderUpdateTeamStatus' else
                                         'removed', exp_suffix)
                    elif attr == 'sharedFolderUpdateTeamStatus' and status == SF_STALE_MEMBER_STATUS:
                        logging.warning(ShareFolderCommand._stale_member_failure(
                            'Team share', team_name, stale_teams.get(team_uid)))
                    elif attr == 'sharedFolderAddTeamStatus' and team_uid in readded_teams:
                        logging.warning('Team share \'%s\' had expired and could not be re-added: %s',
                                        team_name, status)
                    else:
                        logging.warning('Team share \'%s\' failed', team_name)

    @staticmethod
    def _log_user_statuses(rq_item, rs, ignore_users, readded_users, stale_users):
        user_exp, _ = _folder_share_expiration_lookups(rq_item)
        for attr in (
                'sharedFolderAddUserStatus', 'sharedFolderUpdateUserStatus',
                'sharedFolderRemoveUserStatus'):
            if hasattr(rs, attr):
                statuses = getattr(rs, attr)
                for s in statuses:
                    username = s.username
                    key = username.lower()
                    if attr == 'sharedFolderUpdateUserStatus' and key in ignore_users:
                        continue
                    status = s.status
                    exp_text = format_share_expiration_ms(user_exp.get(key, 0))
                    if status == 'success':
                        if attr == 'sharedFolderAddUserStatus' and key in readded_users:
                            exp_suffix = f', folder access expires {exp_text}' if exp_text else ''
                            logging.info('%s%s', ShareFolderCommand._readded_member_success(
                                'User share', username, readded_users[key]), exp_suffix)
                        elif exp_text and attr in (
                                'sharedFolderAddUserStatus', 'sharedFolderUpdateUserStatus'):
                            logging.info(
                                'Folder access granted to user \'%s\', expires %s',
                                username, exp_text)
                        elif attr == 'sharedFolderRemoveUserStatus':
                            logging.info(
                                'Folder access removed from user \'%s\'', username)
                        else:
                            exp_suffix = f', folder access expires {exp_text}' if exp_text else ''
                            logging.info('User share \'%s\' %s%s', username,
                                         'added' if attr == 'sharedFolderAddUserStatus' else
                                         'updated' if attr == 'sharedFolderUpdateUserStatus' else
                                         'removed', exp_suffix)
                    elif status == 'invited':
                        logging.info('User \'%s\' invited', username)
                    elif attr == 'sharedFolderUpdateUserStatus' and status == SF_STALE_MEMBER_STATUS:
                        logging.warning(ShareFolderCommand._stale_member_failure(
                            'User share', username, stale_users.get(key)))
                    elif attr == 'sharedFolderAddUserStatus' and key in readded_users:
                        logging.warning('User share \'%s\' had expired and could not be re-added: %s',
                                        username, status)
                    else:
                        logging.warning(
                            'User share \'%s\' failed: %s', username, status)

    @staticmethod
    def _log_record_statuses(params, rs):
        for attr in ('sharedFolderAddRecordStatus', 'sharedFolderUpdateRecordStatus',
                     'sharedFolderRemoveRecordStatus'):
            if hasattr(rs, attr):
                statuses = getattr(rs, attr)
                for r in statuses:
                    record_uid = utils.base64_url_encode(r.recordUid)
                    status = r.status
                    title = _record_share_log_title(params, record_uid)
                    if status == 'success':
                        logging.info('Record share \'%s\' %s', title,
                                     'added' if attr == 'sharedFolderAddRecordStatus' else
                                     'updated' if attr == 'sharedFolderUpdateRecordStatus' else
                                     'removed')
                    else:
                        logging.warning('Record share \'%s\' failed', title)

    @staticmethod
    def send_requests(params, partitioned_requests, rebuild_request=None, max_retries=SF_STALE_RETRY_LIMIT):
        # type: (KeeperParams, List[List[folder_pb2.SharedFolderUpdateV3Request]], Optional[SharedFolderRequestRebuilder], int) -> None
        """Send shared folder update requests in chunks.

        If ``rebuild_request`` is supplied and the server answers a sharedFolderUpdateUser/Team entry with
        'doesnt_exist' (e.g. the share had expired), the stale member is evicted from the cached shared folder,
        the request is rebuilt via the callback (now producing sharedFolderAddUser/Team entries) and re-sent,
        up to ``max_retries`` times. This keeps the local cache usable without a full sync-down.
        """
        for requests in partitioned_requests:
            pending = list(requests)
            # shared_folder_uid -> {member: expired} for members re-sent as Add* in the current attempt
            readded_users = {}   # type: Dict[str, Dict[str, bool]]
            readded_teams = {}   # type: Dict[str, Dict[str, bool]]
            attempt = 0
            while pending:
                can_retry = rebuild_request is not None and attempt < max_retries
                retry_requests = []     # type: List[folder_pb2.SharedFolderUpdateV3Request]
                next_readded_users = {}   # type: Dict[str, Dict[str, bool]]
                next_readded_teams = {}   # type: Dict[str, Dict[str, bool]]

                while pending:
                    params.sync_data = True
                    chunk = pending[:999]
                    pending = pending[999:]
                    rqs = folder_pb2.SharedFolderUpdateV3RequestV2()
                    rqs.sharedFoldersUpdateV3.extend(chunk)
                    try:
                        rss = api.communicate_rest(params, rqs, 'vault/shared_folder_update_v3', payload_version=1,
                                                   rs_type=folder_pb2.SharedFolderUpdateV3ResponseV2)
                    except KeeperApiError as kae:
                        if kae.result_code != 'bad_inputs_nothing_to_do':
                            raise kae
                        continue

                    for rq_item, rs in zip(chunk, rss.sharedFoldersUpdateV3Response):
                        sf_uid = utils.base64_url_encode(rs.sharedFolderUid or rq_item.sharedFolderUid)
                        rebuilt, re_users, re_teams, stale_users, stale_teams = \
                            ShareFolderCommand._handle_stale_members(params, sf_uid, rs, rebuild_request, can_retry)
                        if rebuilt:
                            retry_requests.extend(rebuilt)
                            next_readded_users.setdefault(sf_uid, {}).update(re_users)
                            next_readded_teams.setdefault(sf_uid, {}).update(re_teams)

                        ShareFolderCommand._log_team_statuses(
                            params, rq_item, rs, set(re_teams), readded_teams.get(sf_uid, {}), stale_teams)
                        ShareFolderCommand._log_user_statuses(
                            rq_item, rs, set(re_users), readded_users.get(sf_uid, {}), stale_users)
                        ShareFolderCommand._log_record_statuses(params, rs)

                pending = retry_requests
                readded_users, readded_teams = next_readded_users, next_readded_teams
                attempt += 1


class ShareRecordCommand(Command):
    def get_parser(self):
        return share_record_parser

    @staticmethod
    def prep_request(params, kwargs):   # type: (KeeperParams, Dict[str, Any]) -> Union[None, record_pb2.RecordShareUpdateRequest]
        name = kwargs.get('record')
        emails = kwargs.get('email') or []
        if not emails:
            raise CommandError('share-record', '\'email\' parameter is missing')

        action = kwargs.get('action') or 'grant'
        dry_run = kwargs.get('dry_run') is True

        share_expiration = None
        if action == 'grant':
            share_expiration = get_share_expiration(
                kwargs.get('expire_at'), kwargs.get('expire_in'), cmd_name='share-record')

        rotate_on_expiration = bool(kwargs.get('rotate_on_expiration'))
        if rotate_on_expiration:
            if action != 'grant':
                raise CommandError('share-record',
                                   '--rotate-on-expiration is only valid when granting access')
            if not isinstance(share_expiration, int) or share_expiration <= 0:
                raise CommandError('share-record',
                                   '--rotate-on-expiration requires a positive --expire-at / --expire-in '
                                   '(cannot be "never").')

        record_uid = None
        folder_uid = None
        shared_folder_uid = None
        if name in params.record_cache:
            record_uid = name
        elif name in params.folder_cache:
            folder = params.folder_cache[name]   # type: BaseFolderNode
            if isinstance(folder, (SharedFolderNode, SharedFolderFolderNode)):
                folder_uid = folder.uid
                if isinstance(folder, SharedFolderFolderNode):
                    shared_folder_uid = folder.shared_folder_uid
                else:
                    shared_folder_uid = folder.uid
        elif name in params.shared_folder_cache:
            shared_folder_uid = name
        else:
            for shared_folder in params.shared_folder_cache.values():
                shared_folder_name = shared_folder.get('name_unencrypted', '').lower()
                if name == shared_folder_name:
                    shared_folder_uid = shared_folder['shared_folder_uid']
                    break
                if 'records' in shared_folder:
                    if any((True for x in shared_folder['records'] if x['record_uid'] == name)):
                        record_uid = name
                        shared_folder_uid = shared_folder['shared_folder_uid']
                        break

            if shared_folder_uid is None and record_uid is None:
                rs = try_resolve_path(params, name)
                if rs is not None:
                    folder, name = rs
                    if name:
                        for uid in params.subfolder_record_cache.get(folder.uid or ''):
                            r = api.get_record(params, uid)
                            if r.title.lower() == name.lower():
                                record_uid = uid
                                break
                    else:
                        if isinstance(folder, (SharedFolderNode, SharedFolderFolderNode)):
                            folder_uid = folder.uid
                            shared_folder_uid = folder_uid if isinstance(folder, SharedFolderNode) \
                                else folder.shared_folder_uid

        is_share_admin = False
        if record_uid is None and folder_uid is None and shared_folder_uid is None:
            if params.enterprise:
                try:
                    uid = utils.base64_url_decode(name)
                    if isinstance(uid, bytes) and len(uid) == 16:
                        rq = record_pb2.AmIShareAdmin()
                        osa = record_pb2.IsObjectShareAdmin()
                        osa.uid = uid
                        osa.objectType = record_pb2.CHECK_SA_ON_RECORD
                        rq.isObjectShareAdmin.append(osa)
                        rs = api.communicate_rest(params, rq, 'vault/am_i_share_admin', rs_type=record_pb2.AmIShareAdmin)
                        if rs.isObjectShareAdmin:
                            if rs.isObjectShareAdmin[0].isAdmin:
                                is_share_admin = True
                                record_uid = name
                except:
                    pass

        if record_uid is None and folder_uid is None and shared_folder_uid is None:
            raise CommandError('share-record', 'Enter name or uid of existing record or shared folder')

        record_uids = set()
        if record_uid:
            record_uids.add(record_uid)
        elif folder_uid:
            folders = set()
            folders.add(folder_uid)
            if kwargs.get('recursive'):
                FolderMixin.traverse_folder_tree(params, folder_uid, lambda x: folders.add(x.uid))
            for uid in folders:
                if uid in params.subfolder_record_cache:
                    record_uids.update(params.subfolder_record_cache[uid])
        elif shared_folder_uid:
            if not kwargs.get('recursive'):
                raise CommandError('share-record', '--recursive parameter is required')
            sf = api.get_shared_folder(params, shared_folder_uid)
            record_uids.update((x['record_uid'] for x in sf.records))

        if len(record_uids) == 0:
            raise CommandError('share-record', 'There are no records to share selected')

        if rotate_on_expiration:
            ineligible_record_uids = [
                ruid for ruid in record_uids
                if getattr(vault.KeeperRecord.load(params, ruid), 'record_type', None) != 'pamUser'
                or not vault_extensions.record_has_rotation_configured(params, ruid)
            ]
            if ineligible_record_uids:
                raise CommandError(
                    'share-record',
                    '--rotate-on-expiration requires a pamUser record with rotation configured. '
                    'Ineligible record(s): ' + ', '.join(sorted(ineligible_record_uids)))

        if action == 'owner' and len(emails) > 1:
            raise CommandError('share-record', 'You can transfer ownership to a single account only')

        all_users = set((x.casefold() for x in emails))
        
        # Validate email format before attempting to share or send invitations
        invalid_emails = [email for email in all_users if not is_email(email)]
        if invalid_emails:
            raise CommandError('share-record', f'Invalid email format: {", ".join(invalid_emails)}')
        
        invitations_sent = False
        if not dry_run and action in ('grant', 'owner'):
            invited = api.load_user_public_keys(params, list(all_users), send_invites=True)
            if invited:
                invitations_sent = True
                for email in invited:
                    logging.warning('Share invitation has been sent to \'%s\'', email)
                logging.warning('Please repeat this command when invitation is accepted.')
                all_users.difference_update(invited)
            all_users.intersection_update(params.key_cache.keys())

        if len(all_users) == 0:
            if invitations_sent:
                # Invitations were sent, this is a success case - return None to indicate no further action needed
                return None
            raise CommandError('share-record', 'Nothing to do.')

        can_edit = kwargs.get('can_edit') or False
        can_share = kwargs.get('can_share') or False
        if shared_folder_uid:
            api.load_records_in_shared_folder(params, shared_folder_uid, record_uids)

        not_owned_records = {} if is_share_admin else None
        for x in api.get_record_shares(params, record_uids, False) or []:
            if not_owned_records:
                record_uid = x.get('record_uid')
                if record_uid:
                    not_owned_records[record_uid] = x

        def apply_share_expiration(ro):   # type: (record_pb2.SharedRecord) -> None
            if not isinstance(share_expiration, int):
                return
            if share_expiration > 0:
                ro.expiration = share_expiration * 1000
                ro.timerNotificationType = record_pb2.NOTIFY_OWNER
                if rotate_on_expiration:
                    ro.rotateOnExpiration = True
            elif share_expiration < 0:
                ro.expiration = -1

        rq = record_pb2.RecordShareUpdateRequest()
        existing_shares = {}
        record_titles = {}
        transfer_ruids = set()
        for record_uid in record_uids:
            if record_uid in params.record_cache:
                rec = params.record_cache[record_uid]
            elif not_owned_records and record_uid in not_owned_records:
                rec = not_owned_records[record_uid]
            elif is_share_admin:
                rec = {
                    'record_uid': record_uid,
                    'shares': {
                        'user_permissions': [{
                            'username': x,
                            'owner': False,
                            'share_admin': False,
                            'shareable': True if action == 'revoke' else False,
                            'editable': True if action == 'revoke' else False,
                        } for x in all_users]
                    }
                }
            else:
                continue

            existing_shares.clear()
            if 'shares' in rec:
                shares = rec['shares']
                if 'user_permissions' in shares:
                    for po in shares['user_permissions']:
                        existing_shares[po['username'].lower()] = po
                del rec['shares']
            if 'data_unencrypted' in rec:
                try:
                    data = json.loads(rec['data_unencrypted'].decode())
                    if isinstance(data, dict):
                        if 'title' in data:
                            record_titles[record_uid] = data['title']
                except:
                    pass

            record_path = api.resolve_record_share_path(params, record_uid)
            owner_username = _find_record_owner_username(
                existing_shares, params=params, record_uid=record_uid)
            for email in all_users:
                # Precedence: owner rejection runs before existing-share add/update
                # logic below. Granting/revoking the owner is never valid, even when
                # they also appear in existing_shares; "already shared" handling only
                # applies to non-owners.
                if owner_username and email.casefold() == owner_username.casefold():
                    # Ownership transfer (-a owner) is allowed only when the target
                    # is not already the owner. Grant/revoke must never target owner.
                    if action == 'owner':
                        raise CommandError(
                            'share-record',
                            f"'{email}' already owns this record. Ownership transfer is a no-op.")
                    raise CommandError(
                        'share-record',
                        _owner_share_target_message(email, entity='record'))

                ro = record_pb2.SharedRecord()
                ro.toUsername = email
                ro.recordUid = utils.base64_url_decode(record_uid)
                if record_path:
                    if 'shared_folder_uid' in record_path:
                        ro.sharedFolderUid = utils.base64_url_decode(record_path['shared_folder_uid'])
                    if 'team_uid' in record_path:
                        ro.teamUid = utils.base64_url_decode(record_path['team_uid'])

                if action in {'grant', 'owner'}:
                    record_key = rec.get('record_key_unencrypted')
                    if record_key and email not in existing_shares and email in params.key_cache:
                        keys = params.key_cache[email]
                        if params.forbid_rsa and keys.ec:
                            ec_key = crypto.load_ec_public_key(keys.ec)
                            ro.recordKey = crypto.encrypt_ec(record_key, ec_key)
                            ro.useEccKey = True
                        elif not params.forbid_rsa and keys.rsa:
                            rsa_key = crypto.load_rsa_public_key(keys.rsa)
                            ro.recordKey = crypto.encrypt_rsa(record_key, rsa_key)
                            ro.useEccKey = False
                        if action == 'owner':
                            ro.transfer = True
                            transfer_ruids.add(record_uid)
                        else:
                            ro.editable = can_edit
                            ro.shareable = can_share
                            apply_share_expiration(ro)
                    elif email in existing_shares:
                        current = existing_shares[email]
                        if action == 'owner':
                            ro.transfer = True
                            transfer_ruids.add(record_uid)
                        else:
                            ro.editable = True if can_edit else current.get('editable')
                            ro.shareable = True if can_share else current.get('shareable')
                            apply_share_expiration(ro)
                    rq.updateSharedRecord.append(ro) if email in existing_shares else rq.addSharedRecord.append(ro)
                else:
                    if can_share or can_edit:
                        if email in existing_shares:
                            current = existing_shares[email]
                            ro.editable = False if can_edit else current.get('editable')
                            ro.shareable = False if can_share else current.get('shareable')
                        rq.updateSharedRecord.append(ro)
                    else:
                        rq.removeSharedRecord.append(ro)
        if dry_run:
            headers = ['Username', 'Record UID', 'Title', 'Share Action', 'Expiration', 'Rotate on Expiration']
            table = []
            for attr in ['addSharedRecord', 'updateSharedRecord', 'removeSharedRecord']:
                if hasattr(rq, attr):
                    for obj in getattr(rq, attr):
                        record_uid = utils.base64_url_encode(obj.recordUid)
                        username = obj.toUsername
                        row = [username, record_uid, record_titles.get(record_uid, '')]
                        if attr in ['addSharedRecord', 'updateSharedRecord']:
                            if obj.transfer:
                                row.append('Transfer Ownership')
                            elif obj.editable or obj.shareable:
                                if obj.editable and obj.shareable:
                                    row.append('Can Edit & Share')
                                elif obj.editable:
                                    row.append('Can Edit')
                                else:
                                    row.append('Can Share')
                            else:
                                row.append('Read Only')
                        else:
                            row.append('Remove Share')
                        if obj.expiration > 0:
                            dt = datetime.datetime.fromtimestamp(obj.expiration//1000)
                            row.append(str(dt))
                        else:
                            row.append(None)
                        row.append('Yes' if obj.rotateOnExpiration else None)
                        table.append(row)
            dump_report_data(table, headers, row_number=True, group_by=0)
        return rq


    def execute(self, params, **kwargs):
        name = kwargs.get('record')
        if not name:
            self.get_parser().print_help()
            return

        emails = kwargs.get('email') or []
        if not emails:
            raise CommandError('share-record', '\'email\' parameter is missing')

        from ..enforcement import MasterPasswordReentryEnforcer
        if not MasterPasswordReentryEnforcer.check_and_enforce(params, "record_level"):
            raise CommandError('share-record', 'Operation cancelled: Re-authentication failed')

        force = kwargs.get('force') is True
        action = kwargs.get('action') or 'grant'
        use_contacts = kwargs.get('contacts_only')

        def get_contact(user, contacts):
            get_username = lambda addr: next(iter(addr.split('@')), '').casefold()
            matches = [c for c in contacts if get_username(user) == get_username(c)]
            if len(matches) > 1:
                raise CommandError('share-record', 'More than 1 matching usernames found. Aborting')
            return next(iter(matches), None)

        if use_contacts:
            known_users = api.get_share_objects(params).get('users', {})
            known_emails = [u.casefold() for u in known_users.keys()]
            is_unknown = lambda e: e.casefold() not in known_emails and is_email(e)
            unknowns = [e for e in emails if is_unknown(e)]
            if unknowns:
                username_map = {e: get_contact(e, known_users) for e in unknowns}
                table = [[k, v] for k, v in username_map.items()]
                logging.info(f'{len(unknowns)} unrecognized share recipient(s) and closest matching contact(s)')
                dump_report_data(table, ['Username', 'From Contacts'])
                confirmed = force or user_choice('\tReplace with known matching contact(s)?', 'yn', default='n') == 'y'
                if confirmed:
                    good_emails = [e for e in emails if e not in unknowns]
                    replacements = [e for e in username_map.values() if e]
                    emails = [*good_emails, *replacements]

        if action == 'cancel':
            if not force:
                answer = base.user_choice(
                    bcolors.FAIL + bcolors.BOLD + '\nALERT!\n' + bcolors.ENDC + 'This action cannot be undone.\n\n' +
                    'Do you want to cancel all shares with user(s): ' + ', '.join(emails) + ' ?', 'yn', 'n')
            else:
                answer = 'y'
            if answer.lower() in {'y', 'yes'}:
                for email in emails:
                    rq = {
                        'command': 'cancel_share',
                        'to_email': email
                    }
                    try:
                        api.communicate(params, rq)
                    except KeeperApiError as kae:
                        if kae.result_code == 'share_not_found':
                            logging.info('{0}: No shared records are found.'.format(email))
                        else:
                            logging.warning('{0}: {1}.'.format(email, kae.message))
                    except Exception as e:
                        logging.warning('{0}: {1}.'.format(email, e))
                params.sync_data = True
            return

        rq = ShareRecordCommand.prep_request(params, kwargs)
        rq and ShareRecordCommand.send_requests(params, [rq])

    @staticmethod
    def send_requests(params, requests):
        requests = iter(requests)
        rq = next(requests, None)
        while rq and (len(rq.addSharedRecord) > 0 or len(rq.updateSharedRecord) > 0 or len(rq.removeSharedRecord) > 0):
            rq1 = record_pb2.RecordShareUpdateRequest()
            left = 990
            if left > 0 and len(rq.addSharedRecord) > 0:
                rq1.addSharedRecord.extend(rq.addSharedRecord[0:left])
                added = len(rq1.addSharedRecord)
                del rq.addSharedRecord[0:added]
                left -= added
            if left > 0 and len(rq.updateSharedRecord) > 0:
                rq1.updateSharedRecord.extend(rq.updateSharedRecord[0:left])
                added = len(rq1.updateSharedRecord)
                del rq.updateSharedRecord[0:added]
                left -= added
            if left > 0 and len(rq.removeSharedRecord) > 0:
                rq1.removeSharedRecord.extend(rq.removeSharedRecord[0:left])
                added = len(rq1.removeSharedRecord)
                del rq.removeSharedRecord[0:added]
                left -= added

            rs = api.communicate_rest(params, rq1, 'vault/records_share_update', rs_type=record_pb2.RecordShareUpdateResponse)
            record_exp = _record_share_expiration_lookup(rq1)
            for attr in ['addSharedRecordStatus', 'updateSharedRecordStatus', 'removeSharedRecordStatus']:
                if hasattr(rs, attr):
                    statuses = getattr(rs, attr)
                    for status_rs in statuses:
                        record_uid = utils.base64_url_encode(status_rs.recordUid)
                        status = status_rs.status
                        email = status_rs.username
                        if status != 'success':
                            verb = ('grant' if attr == 'addSharedRecordStatus'
                                    else 'change' if attr == 'updateSharedRecordStatus'
                                    else 'revoke')
                            logging.info(
                                'Failed to %s record \"%s\" access permissions for user \'%s\': %s',
                                verb, record_uid, email, status_rs.message)
                            continue
                        verb = ('granted to' if attr == 'addSharedRecordStatus'
                                else 'changed for' if attr == 'updateSharedRecordStatus'
                                else 'revoked from')
                        exp_text = format_share_expiration_ms(
                            record_exp.get((record_uid, email.lower()), 0))
                        exp_suffix = f', record access expires {exp_text}' if exp_text else ''
                        logging.info(
                            'Record \"%s\" access permissions has been %s user \'%s\'%s',
                            record_uid, verb, email, exp_suffix)
            rq = next(requests, None)


class ShareReportCommand(Command):
    def get_parser(self):
        return share_report_parser

    @staticmethod
    def _resolve_nested_folder_name(params, folder_uid):
        folder = getattr(params, 'nested_share_folders', {}).get(folder_uid) or {}
        return folder.get('name') or folder_uid

    @staticmethod
    def _resolve_team_name(params, team_uid):
        if params.enterprise:
            teams = params.enterprise.get('teams') or []
            team_name = next((t.get('name') for t in teams if t.get('team_uid') == team_uid), None)
            if team_name:
                return team_name
        return team_uid

    @staticmethod
    def _get_team_users(params, team_uid):
        if not params.enterprise:
            return []
        users = {u.get('enterprise_user_id'): u.get('username')
                 for u in (params.enterprise.get('users') or [])}
        team_users = []
        for team_user in params.enterprise.get('team_users') or []:
            if team_user.get('team_uid') != team_uid:
                continue
            username = users.get(team_user.get('enterprise_user_id'))
            if username:
                team_users.append(username)
        return team_users

    @staticmethod
    def _is_nested_folder_owner(folder_info, accessor):
        owner_username = folder_info.get('owner_username')
        owner_account_uid = folder_info.get('owner_account_uid')
        username = accessor.get('username')
        if owner_username and username and owner_username.lower() == username.lower():
            return True
        accessor_uid = accessor.get('accessor_uid')
        return bool(owner_account_uid and accessor_uid and owner_account_uid == accessor_uid)

    @staticmethod
    def _get_nested_folder_permission_label(accessor):
        def format_permission_label(role):
            labels = {
                'viewer': 'Viewer',
                'share-manager': 'Share Manager',
                'content-manager': 'Content Manager',
                'content-share-manager': 'Content and Share Manager',
                'full-manager': 'Full Manager',
                'contributor': 'Contributor',
                'requestor': 'Requestor',
                'navigator': 'Navigator',
                'unresolved': 'Unresolved',
            }
            return labels.get(role, role.replace('-', ' ').title() if role else '')

        if not isinstance(accessor, dict):
            return ''
        role_name = accessor.get('role')
        if role_name:
            from .nested_share_folder.helpers import format_role_display
            return format_permission_label(format_role_display(role_name))
        perms = accessor.get('permissions') or {}
        if not perms:
            return ''
        from .nested_share_folder.helpers import get_access_role_label
        return format_permission_label(get_access_role_label({
            'can_change_ownership': perms.get('can_change_ownership', False),
            'can_delete':           perms.get('can_delete', False),
            'can_update_access':    perms.get('can_update_access', False),
            'can_approve_access':   perms.get('can_approve_access', False),
            'can_edit':             perms.get('can_edit_records', False),
            'can_view':             perms.get('can_view_records', False),
            'can_list_access':      perms.get('can_list_access', False),
        }))

    @staticmethod
    def _get_nested_folder_report_rows(params, show_team_users=False):
        rows = []
        nsf_folders = getattr(params, 'nested_share_folders', {}) or {}
        if not nsf_folders:
            return rows

        from .. import nested_share_folder as _nsf

        sharing_states = getattr(params, 'nested_share_folder_sharing_states', {}) or {}
        for folder_uid, folder_info in nsf_folders.items():
            sharing_state = sharing_states.get(folder_uid)
            if sharing_state and not sharing_state.get('shared') and sharing_state.get('count', 0) <= 0:
                continue
            try:
                result = _nsf.get_folder_access_v3(params, [folder_uid], resolve_usernames=True)
            except Exception as e:
                logging.debug('Could not retrieve Nested Share Folder access for %s: %s', folder_uid, e)
                continue

            folder_name = folder_info.get('name') or folder_uid
            folder_path = get_folder_path(params, folder_uid)
            for folder_result in result.get('results', []):
                if not folder_result.get('success'):
                    continue
                for accessor in folder_result.get('accessors', []):
                    if accessor.get('denied_access'):
                        continue
                    if ShareReportCommand._is_nested_folder_owner(folder_info, accessor):
                        continue
                    permissions = ShareReportCommand._get_nested_folder_permission_label(accessor)
                    access_type = accessor.get('access_type')
                    if access_type == 'AT_TEAM':
                        team_uid = accessor.get('accessor_uid')
                        team_name = ShareReportCommand._resolve_team_name(params, team_uid)
                        rows.append([folder_uid, folder_name, 'Nested Share Folder',
                                     f'(Team) {team_name}', permissions, folder_path])
                        if show_team_users:
                            for username in ShareReportCommand._get_team_users(params, team_uid):
                                rows.append([folder_uid, folder_name, 'Nested Share Folder',
                                             f'(Team User) {username}', permissions, folder_path])
                    else:
                        username = accessor.get('username') or accessor.get('accessor_uid')
                        if username:
                            rows.append([folder_uid, folder_name, 'Nested Share Folder',
                                         username, permissions, folder_path])

        return rows

    @staticmethod
    def sf_report(params, out=None, fmt=None, show_team_users=False):
        def get_share_info(share_target, name_key):  # type: (Dict[str, Any], str) -> Dict[str, str]
            manage_users = share_target.get('manage_users')
            manage_records = share_target.get('manage_records')
            if not manage_users and not manage_records:
                permissions = "No User Permissions"
            elif not manage_users and manage_records:
                permissions = "Cam Manage Records"
            elif manage_users and not manage_records:
                permissions = "Can Manage Users"
            else:
                permissions = "Can Manage Users & Records"

            share = {
                'name': share_target.get(name_key),
                'permissions': permissions
            }
            return share

        def get_username(user_uid, users):  # type: (int, Iterable[Dict[str, Any]]) -> str
            for u in users:
                if user_uid == u.get('enterprise_user_id'):
                    return u.get('username')

        def get_team_shares(share_target):
            t_shares = [share_target]
            if params.enterprise and show_team_users:
                e_team_users = params.enterprise.get('team_users') or []
                e_teams = params.enterprise.get('teams') or []
                e_users = params.enterprise.get('users') or []
                for team in e_teams:
                    if team.get('name') == share_target.get('name'):
                        share = {**share_target}
                        team_users = [u for u in e_team_users if u.get('team_uid') == team.get('team_uid')]
                        t_shares.extend(get_team_user_shares(share, e_users, team_users))
            share_target['name'] = '(Team) ' + share_target.get('name')
            return t_shares

        def get_team_user_shares(team_share, users, team_users):
            team_user_shares = []
            for tu in team_users:
                t_u_share = {**team_share, 'name': '(Team User) ' + get_username(tu.get('enterprise_user_id'), users)}
                team_user_shares.append(t_u_share)
            return team_user_shares

        title = 'Shared folders'
        headers = ['Folder UID', 'Folder Name', 'Type', 'Shared To', 'Permissions', 'Folder Path']
        shared_folders = {**params.shared_folder_cache}
        table = []
        for uid, props in shared_folders.items():
            path = get_folder_path(params, uid)
            name = props['name_unencrypted']
            row = [uid, name, 'Shared Folder']
            users = props.get('users') or []
            teams = props.get('teams') or []
            user_shares = [get_share_info(u, 'username') for u in users]
            shared_to = [*user_shares]
            team_shares = [get_share_info(t, 'name') for t in teams]
            for ts in team_shares:
                shared_to.extend(get_team_shares(ts))
            rows = [(*row, target.get('name'), target.get('permissions'), path) for target in shared_to]
            table += rows
        table += ShareReportCommand._get_nested_folder_report_rows(params, show_team_users=show_team_users)
        return dump_report_data(table, headers, title=title, fmt=fmt, filename=out)

    def execute(self, params, **kwargs):
        verbose = kwargs.get('verbose') is True
        show_team_users = kwargs.get('show_team_users') is True
        if show_team_users:
            verbose = True
        output_format = kwargs.get('format', 'table')
        user_filter = set()
        record_filter = set()

        if kwargs.get('folders'):
            report = ShareReportCommand.sf_report(
                params,
                out=kwargs.get('output'),
                fmt=kwargs.get('format'),
                show_team_users=show_team_users
            )
            return report

        containers = kwargs.get('container') or []
        containers = [get_folder_uids(params, container) for container in containers]
        containers = [uid for uids in containers for uid in uids]
        containers = [uid for uid in containers if uid]
        recs_by_containers = {k: v for c in containers for k, v in get_contained_record_uids(params, c, False).items()}
        contained_records = {r for k, recs in recs_by_containers.items() for r in recs}

        if kwargs.get('record'):
            records = kwargs.get('record') or []
            for r in records:
                if r in params.record_cache:
                    record_filter.add(r)
                else:
                    r_uid = None
                    rs = try_resolve_path(params, r)
                    if rs is not None:
                        sf, name = rs
                        if name:
                            shared_folder_uid = sf.uid or ''
                            if shared_folder_uid in params.subfolder_record_cache:
                                for uid in params.subfolder_record_cache[shared_folder_uid]:
                                    rec = api.get_record(params, uid)
                                    if name in {rec.title, rec.record_uid}:
                                        r_uid = rec.record_uid
                                        break
                    if r_uid:
                        record_filter.add(r_uid)
                    else:
                        raise CommandError('share-report', '\'{0}\' is not an existing record title or UID'.format(r))

            record_uids = {x for x in record_filter}
        elif kwargs.get('user'):
            for u in kwargs['user']:
                user_filter.add(u)

            record_uids = {x['record_uid'] for x in params.record_cache.values() if x['shared']}
        else:
            record_uids = {x['record_uid'] for x in params.record_cache.values() if x['shared']}

        record_uids = record_uids.intersection(contained_records) if contained_records else record_uids

        from ..shared_record import get_shared_records
        shared_records = get_shared_records(params, record_uids, not show_team_users)

        def get_record_shares():
            # Group shared-record uids by share target
            rec_shares = {}
            for sr in shared_records.values():
                for p in sr.permissions.values():
                    if user_filter and p.to_name in user_filter or not user_filter:
                        user_rec_shares = rec_shares.get(p.to_name, set())
                        user_rec_shares.add(sr.uid)
                        rec_shares[p.to_name] = user_rec_shares
            return rec_shares

        def get_sf_shares():
            # Group shared-folder uids by share target
            shared_folder_shares = {}
            for sr in shared_records.values():
                for sf_uid, share_targets in sr.sf_shares.items():
                    for target in share_targets:
                        if user_filter and target in user_filter or not user_filter:
                            user_sf_uids = shared_folder_shares.get(target, set())
                            user_sf_uids.add(sf_uid)
                            shared_folder_shares[target] = user_sf_uids
            return shared_folder_shares

        if not kwargs.get('owner'):
            sf_shares = get_sf_shares()
            record_shares = get_record_shares()
            if kwargs.get('record'):
                for shared_record in shared_records.values():
                    print('')
                    print('{0:>20s}   {1}'.format('Record UID:', shared_record.uid))
                    print('{0:>20s}   {1}'.format('Title:', shared_record.name))
                    for i, p in enumerate(shared_record.permissions.values()):
                        print('{0:>20s}   {1}'.format('Shared with:' if i == 0 else '', p.get_target(show_team_users)))
                    print('')
            elif kwargs.get('user'):
                if kwargs.get('shared_folders'):
                    headers = ['username', 'shared_folder_uid', 'name']
                    table = []
                    for user in sf_shares:
                        for shared_folder_uid in sf_shares[user]:
                            sf = api.get_shared_folder(params, shared_folder_uid)
                            folder_name = sf.name if sf else self._resolve_nested_folder_name(params, shared_folder_uid)
                            row = [user, shared_folder_uid, folder_name]
                            table.append(row)

                    if output_format == 'table':
                        headers = [field_to_title(x) for x in headers]
                    return dump_report_data(
                        table, headers, fmt=kwargs.get('format'), filename=kwargs.get('output'),
                        group_by=0, row_number=True)

                else:
                    headers = ['username', 'record_owner', 'record_uid', 'record_title']
                    table = []
                    for user in record_shares:
                        for record_uid in record_shares[user]:
                            shared_record = shared_records.get(record_uid)
                            table.append([user, shared_record.owner, record_uid, shared_record.name])

                    if output_format == 'table':
                        headers = [field_to_title(x) for x in headers]
                    return dump_report_data(
                        table, headers, fmt=kwargs.get('format'), filename=kwargs.get('output'),
                        group_by=0, row_number=True)
            else:
                if params.user in record_shares:
                    del record_shares[params.user]
                if params.user in sf_shares:
                    del sf_shares[params.user]

                headers = ['shared_to', 'records', 'shared_folders']
                table = []
                names = set(itertools.chain(record_shares.keys(), sf_shares.keys()))
                for name in names:
                    records = len(record_shares[name]) if name in record_shares else None
                    shared_folders = len(sf_shares[name]) if name in sf_shares else None
                    table.append([name, records, shared_folders])

                if output_format == 'table':
                    headers = [field_to_title(x) for x in headers]
                return dump_report_data(
                    table, headers, fmt=kwargs.get('format'), filename=kwargs.get('output'),
                    group_by=0, row_number=True)
        else:
            include_share_date = kwargs.get('share_date')
            aram_enabled = True
            if shared_records:
                headers = ['record_owner', 'record_uid', 'record_title', 'shared_with', 'folder_path']
                if include_share_date:
                    headers.append('share_date')
                table = []
                for uid, shared_record in shared_records.items():
                    share_events = include_share_date and aram_enabled and self.get_record_share_activities(params, uid)
                    aram_enabled = share_events is not False
                    folder_paths = '\n'.join(shared_record.folder_paths)
                    permissions = shared_record.get_ordered_permissions() if verbose \
                        else shared_record.user_permissions.values()
                    permissions = [p for p in permissions if shared_record.owner != p.to_name]
                    if not show_team_users and verbose:
                        permissions = [p for p in permissions if SharePermissions.SharePermissionsType.TEAM_USER not in p.types or len(p.types) > 1]

                    if not verbose:
                        share_info = len(permissions)
                    else:
                        share_info = []
                        if show_team_users:
                            share_info.append(f'{shared_record.owner} => Owner')
                        for p in permissions:
                            is_direct_share = SharePermissions.SharePermissionsType.USER in p.types
                            share_date = self.get_date_for_share(share_events, p.to_name) if is_direct_share \
                                else self.get_date_for_share_folder_record(share_events, next(iter(shared_record.sf_shares.keys())))
                            share_info.append(f'{p.get_target(show_team_users)} => {p.permissions_text}')
                            if share_date:
                                share_info.append(share_date)
                            if p.expiration > 0:
                                dt = datetime.datetime.fromtimestamp(p.expiration // 1000)
                                share_info.append('\t(expires on {0})'.format(str(dt)))

                        share_info = '\n'.join(share_info)

                    row = [shared_record.owner, shared_record.uid, shared_record.name, share_info, folder_paths]
                    if include_share_date:
                        row.append(self.get_record_share_date(share_events))
                    table.append(row)
                if output_format != 'json':
                    headers = [field_to_title(x) for x in headers]
                return dump_report_data(
                    table, headers, fmt=output_format, filename=kwargs.get('output'),
                    sort_by=0, row_number=True)

    @staticmethod
    def get_record_share_activities(params: KeeperParams, record_uid: str):
        rq = {
            'command': 'get_audit_event_reports',
            'report_type': 'raw',
            'scope': 'enterprise',
            'limit': 1000,
            'order': 'ascending',
            'filter': {
                'audit_event_type': [
                    'share'
                    , 'record_share_outside_user'
                    , 'remove_share'

                    , 'folder_add_team'
                    , 'folder_remove_team'

                    , 'folder_add_record'
                    , 'folder_remove_record'

                    # ,'change_share'
                    # ,'transfer_owner'
                    # ,'accept_share'
                    # ,'cancel_share'
                ],
                'record_uid': record_uid
            }
        }

        try:
            rs = api.communicate(params, rq)

        except KeeperApiError as e:

            if e.result_code == 'not_an_enterprise_user':
                # logging.warning("In order to see shared time details, user must be part of the Keeper account.")
                return False
            elif e.result_code == 'access_denied':
                logging.debug("You do not have permissions to access report for your organization. In order to "
                                "allow user to access reports, ask administrator to grant permission \"Run Reports\" "
                                "permission.")
                return False

        rs = api.communicate(params, rq)
        raise_if_audit_report_failed(rs, 'share-report')

        if rs['result'] == 'success':
            audit_events = rs.get('audit_event_overview_report_rows') or []

            # sort list by creation date
            audit_events = sorted(audit_events, key=lambda i: i['created'])

        else:
            logging.warning("Error retrieving values")

            return None

        # Remove mutually exclusive records (ex. "share -> remove_share -> share -> remove_share -> share" will
        # become just "share")
        latest_record_share_events = {}
        latest_folder_share_events = {}

        for event in audit_events:

            if 'to_username' in event:  # INDIVIDUAL record sharing

                key = str(event['record_uid']) + '-' + str(event['to_username'])

                if event['audit_event_type'] in ['share', 'record_share_outside_user', 'remove_share']:
                    if key in latest_record_share_events and event['audit_event_type'] == 'remove_share':
                        del latest_record_share_events[key]
                    elif event['audit_event_type'] in ['share', 'record_share_outside_user']:
                        latest_record_share_events[key] = event
                    else:
                        pass

            elif 'shared_folder_uid' in event:  # FOLDER sharing

                key = str(event['record_uid']) + '-' + str(event['shared_folder_uid'])

                if event['audit_event_type'] in ['folder_add_record', 'folder_remove_record']:
                    if key in latest_folder_share_events and event['audit_event_type'] == 'folder_remove_record':
                        del latest_folder_share_events[key]
                    elif event['audit_event_type'] == 'folder_add_record':
                        latest_folder_share_events[key] = event
                    else:
                        pass

        return list(latest_record_share_events.values()) + list(latest_folder_share_events.values())

    @staticmethod
    def get_date_for_share(share_activity_list: list, user_name: str):
        if not share_activity_list or len(share_activity_list) == 0:
            return ""

        activity = next((s for s in share_activity_list if 'to_username' in s and s['to_username'] == user_name), None)

        if activity is None:
            return ""

        activity_created_ms = activity['created']
        dt = datetime.datetime.fromtimestamp(int(activity_created_ms//1000))
        date_formatted = str(dt)

        if activity['audit_event_type'] == 'record_share_outside_user':
            return '\t(externally shared on {0})'.format(date_formatted)
        else:
            return '\t(shared on {0})'.format(date_formatted)

    @staticmethod
    def get_date_for_share_folder_record(share_activity_list: list, shared_folder_uid: str):
        if not share_activity_list or len(share_activity_list) == 0:
            return ""

        activity = next((s for s in share_activity_list if ('folder' in s['audit_event_type'] and s["shared_folder_uid"] == shared_folder_uid)), None)

        if activity is None:
            return ""

        activity_created_ms = activity['created']
        date_formatted = time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(activity_created_ms))

        return '\t(shared on {0})'.format(date_formatted)

    @staticmethod
    def get_record_share_date(share_events):
        if not share_events:
            return ''
        share_types = ('share', 'record_share_outside_user', 'folder_add_record')
        relevant = [e for e in share_events if e.get('audit_event_type') in share_types]
        if not relevant:
            return ''
        earliest = min(relevant, key=lambda e: e['created'])
        created = earliest['created']
        return time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(created // 1000))


class RecordPermissionCommand(Command):
    def get_parser(self):
        return record_permission_parser

    def execute(self, params, **kwargs):
        folder_name = kwargs['folder'] if 'folder' in kwargs else ''
        folder_uid = None
        if folder_name:
            if folder_name in params.folder_cache:
                folder_uid = folder_name
            else:
                rs = try_resolve_path(params, folder_name)
                if rs is not None:
                    folder, pattern = rs
                    if len(pattern) == 0:
                        folder_uid = folder.uid
                    else:
                        raise CommandError('record-permission', 'Folder {0} not found'.format(folder_name))

        if folder_uid:
            folder = params.folder_cache[folder_uid]  # type: BaseFolderNode or SharedFolderFolderNode
        else:
            folder = params.root_folder

        share_record = kwargs.get('share_record') or False
        share_folder = kwargs.get('share_folder') or False
        if not share_record and not share_folder:
            share_record = True
            share_folder = True

        flat_subfolders = [folder]
        if kwargs.get('recursive'):
            fols = set()
            fols.add(folder.uid)
            pos = 0
            while pos < len(flat_subfolders):
                subfolder = flat_subfolders[pos]
                if subfolder.subfolders:
                    for f_uid in subfolder.subfolders:
                        if f_uid not in fols:
                            f = params.folder_cache[f_uid]
                            if f:
                                flat_subfolders.append(f)
                            fols.add(f_uid)
                pos += 1
            logging.debug('Folder count: %s', len(flat_subfolders))

        should_have = True if kwargs['action'] == 'grant' else False
        change_share = kwargs['can_share'] or False
        change_edit = kwargs['can_edit'] or False

        if not change_share and not change_edit:
            raise CommandError('record-permission',
                               'Please choose at least one on the following options: can-edit, can-share')

        if not kwargs.get('force'):
            logging.info('\nRequest to {0} {1}{3}{2} permission(s) in "{4}" folder {5}'
                         .format('GRANT' if should_have else 'REVOKE',
                                 '"Can Edit"' if change_edit else '',
                                 '"Can Share"' if change_share else '',
                                 ' & ' if change_edit and change_share else '',
                                 folder.name,
                                 'recursively' if kwargs.get('recursive') else 'only'))

        uids = set()

        direct_shares_update = []
        direct_shares_skip = []

        # direct shares
        if share_record:
            uids.clear()
            for folder in flat_subfolders:
                folder_uid = folder.uid or ''
                if folder_uid in params.subfolder_record_cache:
                    uids.update(params.subfolder_record_cache[folder_uid])

            if len(uids) > 0:
                api.get_record_shares(params, uids)
                for record_uid in uids:
                    if record_uid in uids and record_uid in params.record_cache:
                        record = params.record_cache[record_uid]
                        has_record_share_permissions = False
                        if record_uid in params.meta_data_cache:
                            md = params.meta_data_cache[record_uid]
                            has_record_share_permissions = md['can_share']

                        if 'shares' in record:
                            if 'user_permissions' in record['shares']:
                                for up in record['shares']['user_permissions']:
                                    if up['owner']:  # exclude record owners
                                        continue
                                    username = up['username']
                                    if username == params.user:  # exclude self
                                        continue
                                    if (change_edit and should_have != up['editable']) or \
                                            (change_share and should_have != up['shareable']):
                                        cmd = {
                                            'to_username': up['username'],
                                            'record_uid': record_uid,
                                            'editable': up['editable'],
                                            'shareable': up['shareable']
                                        }
                                        if has_record_share_permissions:
                                            if change_edit:
                                                cmd['editable'] = should_have
                                            if change_share:
                                                cmd['shareable'] = should_have
                                            direct_shares_update.append(cmd)
                                        else:
                                            direct_shares_skip.append(cmd)

        # shared folder record permissions
        shared_folder_update = {}  # type: Dict[str, Dict[str, folder_pb2.SharedFolderUpdateRecord]]
        shared_folder_skip = {}    # type: Dict[str, Dict[str, folder_pb2.SharedFolderUpdateRecord]]

        if share_folder:
            share_admin_in_folders = set()   # type: Set[str]
            for folder in flat_subfolders:
                shared_folder_uid = None
                if folder.type == BaseFolderNode.SharedFolderType:
                    shared_folder_uid = folder.uid
                elif folder.type == BaseFolderNode.SharedFolderFolderType:
                    shared_folder_uid = folder.shared_folder_uid
                if shared_folder_uid:
                    if shared_folder_uid not in share_admin_in_folders and shared_folder_uid in params.shared_folder_cache:
                        share_admin_in_folders.add(shared_folder_uid)
            if len(share_admin_in_folders) > 0:
                rq = record_pb2.AmIShareAdmin()
                for shared_folder_uid in share_admin_in_folders:
                    osa = record_pb2.IsObjectShareAdmin()
                    osa.uid = utils.base64_url_decode(shared_folder_uid)
                    osa.objectType = record_pb2.CHECK_SA_ON_SF
                    rq.isObjectShareAdmin.append(osa)
                share_admin_in_folders.clear()
                try:
                    rs = api.communicate_rest(params, rq, 'vault/am_i_share_admin', rs_type=record_pb2.AmIShareAdmin)
                    for osa in rs.isObjectShareAdmin:
                        if osa.isAdmin:
                            share_admin_in_folders.add(utils.base64_url_encode(osa.uid))
                except:
                    pass

            for folder in flat_subfolders:
                if folder.type not in {BaseFolderNode.SharedFolderType, BaseFolderNode.SharedFolderFolderType}:
                    continue
                uids.clear()
                if folder.uid in params.subfolder_record_cache:
                    uids.update(params.subfolder_record_cache[folder.uid])

                shared_folder_uid = folder.uid
                if type(folder) == SharedFolderFolderNode:
                    shared_folder_uid = folder.shared_folder_uid

                account_uid = utils.base64_url_encode(params.account_uid_bytes)
                if shared_folder_uid in params.shared_folder_cache:
                    is_share_admin = shared_folder_uid in share_admin_in_folders
                    shared_folder = params.shared_folder_cache[shared_folder_uid]
                    team_uid = None
                    has_manage_records_permission = is_share_admin
                    if not has_manage_records_permission:
                        if 'owner_account_uid' in shared_folder:
                            has_manage_records_permission = shared_folder['owner_account_uid'] == account_uid
                    if not has_manage_records_permission:
                        if 'users' in shared_folder:
                            user = next((x for x in shared_folder['users'] if x.get('username') == params.user), None)
                            if user and 'manage_records' in user:
                                has_manage_records_permission = user['manage_records'] is True
                    if not has_manage_records_permission:
                        if 'teams' in shared_folder:
                            for sft in shared_folder['teams']:
                                uid = sft['team_uid']
                                if sft.get('manage_records') and uid in params.team_cache:
                                    team_uid = uid
                                    has_manage_records_permission = True
                                    break

                    if 'records' in shared_folder:
                        for rp in shared_folder['records']:
                            record_uid = rp['record_uid']
                            if is_share_admin or has_manage_records_permission:
                                container = shared_folder_update
                            else:
                                container = shared_folder_skip

                            if shared_folder_uid not in container:
                                container[shared_folder_uid] = {}
                            record_permissions = container[shared_folder_uid]

                            if record_uid in uids and record_uid not in record_permissions:
                                if (change_edit and should_have != rp['can_edit']) or \
                                        (change_share and should_have != rp['can_share']):
                                    cmd = folder_pb2.SharedFolderUpdateRecord()
                                    cmd.recordUid = utils.base64_url_decode(record_uid)
                                    cmd.sharedFolderUid = utils.base64_url_decode(shared_folder_uid)
                                    if team_uid:
                                        cmd.teamUid = utils.base64_url_decode(team_uid)
                                    cmd.canEdit = (folder_pb2.BOOLEAN_TRUE if should_have else folder_pb2.BOOLEAN_FALSE) if change_edit else folder_pb2.BOOLEAN_NO_CHANGE
                                    cmd.canShare = (folder_pb2.BOOLEAN_TRUE if should_have else folder_pb2.BOOLEAN_FALSE) if change_share else folder_pb2.BOOLEAN_NO_CHANGE
                                    record_permissions[record_uid] = cmd

        if len(shared_folder_update) > 0:
            uids.clear()
            uids.update(shared_folder_update.keys())
            for shared_folder_uid in uids:
                if len(shared_folder_update[shared_folder_uid]) == 0:
                    del shared_folder_update[shared_folder_uid]

        if len(shared_folder_skip) > 0:
            uids.clear()
            uids.update(shared_folder_skip.keys())
            for shared_folder_uid in uids:
                if len(shared_folder_skip[shared_folder_uid]) == 0:
                    del shared_folder_skip[shared_folder_uid]

        if len(direct_shares_skip) > 0:
            if kwargs.get('dry_run'):
                table = []
                for cmd in direct_shares_skip:
                    record_uid = cmd['record_uid']
                    record = params.record_cache[record_uid]
                    record_owners = [x['username'] for x in record['shares']['user_permissions'] if x['owner']]
                    record_owner = record_owners[0] if len(record_owners) > 0 else ''
                    rec = api.get_record(params, record_uid)
                    row = [record_uid, rec.title[:32], record_owner, cmd['to_username']]
                    table.append(row)
                headers = ['Record UID', 'Title', 'Owner', 'Email']
                title = bcolors.FAIL + ' SKIP ' + bcolors.ENDC + 'Direct Record Share permission(s). Not permitted'
                dump_report_data(table, headers, title=title, row_number=True, group_by=0)
                logging.info('')
                logging.info('')

        if len(shared_folder_skip) > 0:
            if kwargs.get('dry_run'):
                table = []
                for shared_folder_uid in shared_folder_skip:
                    shared_folder = api.get_shared_folder(params, shared_folder_uid)
                    uid = shared_folder_uid
                    name = shared_folder.name[:32]
                    for record_uid in shared_folder_skip[shared_folder_uid]:
                        record = api.get_record(params, record_uid)
                        row = [uid, name, record_uid, record.title]
                        uid = ''
                        name = ''
                        table.append(row)
                if len(table) > 0:
                    headers = ['Shared Folder UID', 'Shared Folder Name', 'Record UID', 'Record Title']
                    title = (bcolors.FAIL + ' SKIP ' + bcolors.ENDC +
                             'Shared Folder Record Share permission(s). Not permitted')
                    dump_report_data(table, headers, title=title, row_number=True)
                    logging.info('')
                    logging.info('')

        if len(direct_shares_update) > 0:
            if not kwargs.get('force'):
                table = []
                for cmd in direct_shares_update:
                    record_uid = cmd['record_uid']
                    rec = api.get_record(params, record_uid)
                    row = [record_uid, rec.title[:32], cmd['to_username']]
                    if change_edit:
                        row.append((bcolors.BOLD + '   ' + ('Y' if should_have else 'N') + bcolors.ENDC)
                                   if 'editable' in cmd else '')
                    if change_share:
                        row.append((bcolors.BOLD + '   ' + ('Y' if should_have else 'N') + bcolors.ENDC)
                                   if 'shareable' in cmd else '')
                    table.append(row)

                headers = ['Record UID', 'Title', 'Email']
                if change_edit:
                    headers.append('Can Edit')
                if change_share:
                    headers.append('Can Share')

                title = (bcolors.OKGREEN + ' {0}' + bcolors.ENDC + ' Direct Record Share permission(s)') \
                    .format('GRANT' if should_have else 'REVOKE')
                dump_report_data(table, headers, title=title, row_number=True, group_by=0)
                logging.info('')
                logging.info('')

        if len(shared_folder_update) > 0:
            if not kwargs.get('force'):
                table = []
                for shared_folder_uid in shared_folder_update:
                    commands = shared_folder_update[shared_folder_uid]
                    shared_folder = api.get_shared_folder(params, shared_folder_uid)
                    uid = shared_folder_uid
                    name = shared_folder.name[:32]
                    for record_uid in commands:
                        cmd = commands[record_uid]
                        record = api.get_record(params, record_uid)
                        row = [uid, name, record_uid, record.title[:32]]
                        if change_edit:
                            row.append((bcolors.BOLD + '   ' + ('Y' if should_have else 'N') + bcolors.ENDC)
                                       if cmd.canEdit else '')
                        if change_share:
                            row.append((bcolors.BOLD + '   ' + ('Y' if should_have else 'N') + bcolors.ENDC)
                                       if cmd.canShare else '')
                        table.append(row)
                        uid = ''
                        name = ''

                if len(table) > 0:
                    headers = ['Shared Folder UID', 'Shared Folder Name', 'Record UID', 'Record Title']
                    if change_edit:
                        headers.append('Can Edit')
                    if change_share:
                        headers.append('Can Share')
                    title = (bcolors.OKGREEN + ' {0}' + bcolors.ENDC + ' Shared Folder Record Share permission(s)') \
                        .format('GRANT' if should_have else 'REVOKE')
                    dump_report_data(table, headers, title=title, row_number=True)
                    logging.info('')
                    logging.info('')

        if not kwargs.get('dry_run') and (len(shared_folder_update) > 0 or len(direct_shares_update) > 0):
            print('\n\n' + bcolors.WARNING + bcolors.BOLD + 'ALERT!!!' + bcolors.ENDC)
            answer = base.user_choice("Do you want to proceed with these permission changes?", 'yn', 'n') \
                if not kwargs.get('force') else 'Y'
            if answer.lower() == 'y':
                table = []

                def to_share_record_proto(srd):   # type: (dict) -> record_pb2.SharedRecord
                    srp = record_pb2.SharedRecord()
                    srp.toUsername = srd['to_username']
                    srp.recordUid = utils.base64_url_decode(srd['record_uid'])
                    if 'shared_folder_uid' in srd:
                        srp.sharedFolderUid = utils.base64_url_decode(srd['shared_folder_uid'])
                    if 'team_uid' in srd:
                        srp.teamUid = utils.base64_url_decode(srd['team_uid'])
                    if 'record_key' in srd:
                        srp.recordKey = utils.base64_url_decode(srd['record_key'])
                    if 'use_ecc_key' in srd:
                        srp.useEccKey = srd['use_ecc_key']
                    if 'editable' in srd:
                        srp.editable = srd['editable']
                    if 'shareable' in srd:
                        srp.shareable = srd['shareable']
                    if 'transfer' in srd:
                        srp.shareable = srd['transfer']

                    return srp

                while len(direct_shares_update) > 0:
                    rsu_rq = record_pb2.RecordShareUpdateRequest()
                    rsu_rq.updateSharedRecord.extend((to_share_record_proto(x) for x in direct_shares_update[:900]))
                    direct_shares_update = direct_shares_update[900:]

                    rsu_rs = api.communicate_rest(params, rsu_rq, 'vault/records_share_update',
                                                  rs_type=record_pb2.RecordShareUpdateResponse)
                    for status in rsu_rs.updateSharedRecordStatus:
                        code = status.status.lower()
                        if code != 'success':
                            record_uid = utils.base64_url_encode(status.recordUid)
                            table.append([record_uid, status.username, code, status.message])

                if len(table) > 0:
                    headers = ['Record UID', 'Email', 'Error Code', 'Message']
                    title = (bcolors.WARNING + 'Failed to {0}' + bcolors.ENDC + ' Direct Record Share permission(s)') \
                        .format('GRANT' if should_have else 'REVOKE')
                    dump_report_data(table, headers, title=title, row_number=True)
                    logging.info('')
                    logging.info('')

                table = []
                requests = []
                for shared_folder_uid in shared_folder_update:
                    updates = list(shared_folder_update[shared_folder_uid].values())
                    while len(updates) > 0:
                        batch = updates[:490]
                        updates = updates[490:]
                        rq = folder_pb2.SharedFolderUpdateV3Request()
                        rq.sharedFolderUid = utils.base64_url_decode(shared_folder_uid)
                        rq.forceUpdate = True
                        rq.sharedFolderUpdateRecord.extend(batch)
                        rq.fromTeamUid = batch[0].teamUid
                        requests.append(rq)

                chunks = []         # type: List[Dict[bytes, folder_pb2.SharedFolderUpdateV3Request]]
                current_rq = {}     # type: Dict[bytes, folder_pb2.SharedFolderUpdateV3Request]
                total_elements = 0
                for rq in requests:
                    if rq.sharedFolderUid in current_rq:
                        chunks.append(current_rq)
                        current_rq = {}
                        total_elements = 0
                    if total_elements + len(rq.sharedFolderUpdateRecord) > 500:
                        chunks.append(current_rq)
                        current_rq = {}
                        total_elements = 0

                    current_rq[rq.sharedFolderUid] = rq
                    total_elements += len(rq.sharedFolderUpdateRecord)
                if len(current_rq) > 0:
                    chunks.append(current_rq)

                for chunk in chunks:
                    rqs = folder_pb2.SharedFolderUpdateV3RequestV2()
                    rqs.sharedFoldersUpdateV3.extend(chunk.values())
                    rss = api.communicate_rest(params, rqs, 'vault/shared_folder_update_v3', payload_version=1,
                                               rs_type=folder_pb2.SharedFolderUpdateV3ResponseV2)
                    for rs in rss.sharedFoldersUpdateV3Response:
                        shared_folder_uid = utils.base64_url_encode(rs.sharedFolderUid)
                        for status in rs.sharedFolderUpdateRecordStatus:
                            record_uid = utils.base64_url_encode(status.recordUid)
                            code = status.status
                            if code != 'success':
                                table.append([shared_folder_uid, record_uid, code])

                if len(table) > 0:
                    headers = ['Shared Folder UID', 'Record UID', 'Error Code']
                    title = (
                                bcolors.WARNING + 'Failed to {0}' + bcolors.ENDC +
                                ' Shared Folder Record Share permission(s)').format('GRANT' if should_have else 'REVOKE')
                    dump_report_data(table, headers, title=title)
                    logging.info('')
                    logging.info('')

                params.sync_data = True


class FindOwnerlessCommand(Command):
    def get_parser(self):
        return find_ownerless_parser

    def execute(self, params, **kwargs):
        def to_ownerless_record_rq_param(records):
            # type: (List[Dict[str, Any]]) -> List[APIRequest_pb2.OwnerlessRecord]
            rq_param = []
            for rec in records:
                rq_ownerless_record = APIRequest_pb2.OwnerlessRecord()
                rec_key = crypto.encrypt_aes_v1(rec.get('record_key_unencrypted'), params.data_key)
                rec_uid = utils.base64_url_decode(rec.get('record_uid'))
                rq_ownerless_record.recordUid = rec_uid
                rq_ownerless_record.recordKey = rec_key
                rq_param.append(rq_ownerless_record)
            return rq_param

        def claim_ownerless_records(records):
            chunk_size = 1000
            while records:
                rq = APIRequest_pb2.OwnerlessRecords()
                chunk = records[:chunk_size]
                records = records[chunk_size:]
                rq.ownerlessRecord.extend(to_ownerless_record_rq_param(chunk))
                api.communicate_rest(params, rq, 'ownerless_records/set_owner', rs_type=APIRequest_pb2.OwnerlessRecords)

        def fetch_ownerless_records():    # type: () -> List[Dict[str, Any]]
            rq = APIRequest_pb2.OwnerlessRecords()
            rs = api.communicate_rest(params, rq, 'ownerless_records/get_records',
                                      rs_type=APIRequest_pb2.OwnerlessRecords)
            rs_rec_uids = {utils.base64_url_encode(rec.recordUid) for rec in rs.ownerlessRecord if rec}
            records = [params.record_cache.get(uid) for uid in rs_rec_uids]
            return [rec for rec in records if rec and rec.get('record_key_unencrypted')]

        def dump_record_details(records, output, output_fmt):
            rec_uids = {r.get('record_uid') for r in records}
            shared_records = get_shared_records(params, rec_uids).values()
            headers = ['record_uid', 'title', 'shared_with', 'folder_path']
            table = []
            for shared_record in shared_records:
                row = [
                    shared_record.uid,
                    shared_record.name,
                    [f'{p.get_target(False)}' for p in shared_record.permissions.values()],
                    shared_record.folder_paths
                ]
                table.append(row)
            if fmt != 'json':
                headers = [field_to_title(x) for x in headers]
            return dump_report_data(table, headers, fmt=output_fmt, filename=output, row_number=True)

        ownerless_records = fetch_ownerless_records()

        # Filter records by containing folder(s)
        folders = kwargs.get('folder')
        if folders and ownerless_records:
            for f in folders:
                if not get_folder_uids(params, f):
                    logging.warning(f'Folder "{f}" not found')
            rec_uid_groups = [recs for f in folders for recs in get_contained_record_uids(params, f, False).values()]
            whitelist = set(itertools.chain.from_iterable(rec_uid_groups))
            ownerless_records = [r for r in ownerless_records if r.get('record_uid') in whitelist]

        claim_records = kwargs.get('claim')
        fmt = kwargs.get('format', 'table')
        out = kwargs.get('output')
        verbose = kwargs.get('verbose') or not claim_records or out
        records_dump = None
        if ownerless_records:
            count = len(ownerless_records)
            logging.info(f'Found {count} ownerless {"record" if count == 1 else "records"}')
            if verbose:
                records_dump = dump_record_details(ownerless_records, out, fmt)
            if claim_records:
                claim_ownerless_records(ownerless_records)
                SyncDownCommand().execute(params, force=True)
            else:
                logging.info('To claim the records found above, re-run this command with the --claim flag.')
        else:
            logging.info('No ownerless records found')
        return records_dump


class FindDuplicateCommand(Command):
    def get_parser(self):  # type: () -> Optional[argparse.ArgumentParser]
        return find_duplicate_parser

    def execute(self, params, **kwargs):  # type: (KeeperParams, any) -> any
        out_fmt = kwargs.get('format', 'table')
        out_dst = kwargs.get('output')

        def scan_enterprise_vaults():
            cmd = self.get_parser().prog
            if not params.enterprise:
                raise CommandError(cmd, 'This feature is available only to enterprise account administrators')
            from .. import sox
            sox.validate_data_access(params, cmd)

            field_keys = ['title', 'url', 'record_type']
            refresh_data = kwargs.get('refresh_data')
            node_id = sox.get_node_id(params, None)
            enterprise_id = node_id >> 32
            now = datetime.datetime.now()
            update_floor_dt = now - datetime.timedelta(days=1)
            update_floor_ts = int(update_floor_dt.timestamp())

            sox_data = sox.get_compliance_data(params, node_id, enterprise_id, rebuild=refresh_data,
                                               min_updated=update_floor_ts)
            records = [r for r in sox_data.get_records().values() if not r.in_trash]
            recs_by_hash = {}

            for sd_rec in records:
                h_gen = hashlib.sha256()
                field_vals = [sd_rec.data.get(k) for k in field_keys]
                if not field_vals or not all(field_vals):
                    continue

                token_tuples = zip(field_keys, field_vals)
                for k, v in token_tuples:
                    h_gen.update(f'{k}={v};'.encode())

                hv = h_gen.hexdigest()
                grouped_records = recs_by_hash.get(hv, [])
                grouped_records.append(sd_rec)
                recs_by_hash[hv] = grouped_records

            dupe_groups = [recs for recs in recs_by_hash.values() if len(recs) > 1]  # type: List[List[Record]]
            if not dupe_groups:
                logging.info('No duplicates found.')
                return
            else:
                report_headers = ['group', 'record_uid', 'title', 'url', 'record_type', 'owner', 'shared',
                                  'shared_folder_uid']
                report_headers = fields_to_titles(report_headers) if out_fmt != 'json' else report_headers
                report_data = []
                for i, group in enumerate(dupe_groups):
                    for j, sd_rec in enumerate(group):
                        record_owner = sox_data.get_record_owner(sd_rec.record_uid).email
                        field_vals = [sd_rec.data.get(k) for k in field_keys]
                        sf_uids = sox_data.get_record_sfs(sd_rec.record_uid)
                        sf_uids = '\n'.join(sf_uids)
                        report_row = [i + 1, sd_rec.record_uid, *field_vals, record_owner, sd_rec.shared, sf_uids]
                        report_data.append(report_row)
                report_title = 'Duplicate Search Results (Enterprise Scope):'
                return dump_report_data(report_data, report_headers, fmt=out_fmt, filename=out_dst, title=report_title, group_by=0)

        scope = kwargs.get('scope', 'vault')
        if scope == 'enterprise':
            return scan_enterprise_vaults()

        quiet = kwargs.get('quiet', False)
        dry_run = kwargs.get('dry_run', False)
        quiet = quiet and not dry_run
        logging_fn = logging.info if not quiet else logging.debug

        def partition_by_shares(duplicate_sets, shared_recs_lookup):
            # type: (List[Set[str]], Dict[str, SharedRecord]) -> List[Set[str]]
            result = []
            for duplicates in duplicate_sets:
                recs_by_hash = {}
                for rec_uid in duplicates:
                    h = hashlib.sha256()
                    shared_rec = shared_recs_lookup.get(rec_uid)
                    permissions = shared_rec.permissions
                    tu_type = SharePermissions.SharePermissionsType.TEAM_USER
                    permissions = {k: p for k, p in permissions.items() if tu_type not in p.types or len(p.types) > 1}
                    permissions = {k: p for k, p in permissions.items() if p.to_name != shared_rec.owner}
                    permissions_keys = list(permissions.keys())
                    permissions_keys.sort()

                    to_hash = ';'.join(f'{k}={permissions.get(k).permissions_text}' for k in permissions_keys)
                    to_hash = to_hash or 'non-shared'
                    h.update(to_hash.encode())
                    h_val = h.hexdigest()
                    r_uids = recs_by_hash.get(h_val, set())
                    r_uids.add(rec_uid)
                    recs_by_hash[h_val] = r_uids
                result.extend([r for r in recs_by_hash.values() if len(r) > 1])
            return result

        def remove_duplicates(dupe_info, col_headers, dupe_uids):
            # type: (List[List[str]], List[str], Set[str]) -> None
            def confirm_removal(cols):
                prompt_title = f'\nThe following duplicate {"records have" if len(dupe_uids) > 1 else "record has"}' \
                        f' been marked for removal:\n'
                indices = (idx + 1 for idx in range(len(dupe_info)))
                prompt_report = prompt_title + '\n' + tabulate(dupe_info, col_headers, showindex=indices)
                prompt_msg = prompt_report + '\n\nDo you wish to proceed?'
                return utils.confirm(prompt_msg)

            if kwargs.get('force') or confirm_removal(col_headers):
                logging_fn(f'Deleting {len(dupe_uids)} records...')
                if not dry_run:
                    rm_cmd = RecordRemoveCommand()
                    rm_cmd.execute(params, records=list(dupe_uids), force=True)
                else:
                    logging.info('In dry-run mode: no actual records removed (exclude --dry-run flag to disable)')
            else:
                print('Duplicate record removal aborted. No records removed.')

        by_title = kwargs.get('title', False)
        by_login = kwargs.get('login', False)
        by_password = kwargs.get('password', False)
        by_url = kwargs.get('url', False)
        by_custom = kwargs.get('full', False)
        by_shares = kwargs.get('shares', False)
        consolidate = kwargs.get('merge', False)

        by_custom = consolidate or by_custom

        if by_custom:
            by_title = True
            by_login = True
            by_password = True
            by_url = True
            by_shares = not kwargs.get('ignore_shares_on_merge') if consolidate else True
        elif not by_title and not by_login and not by_password and not by_url:
            by_title = True
            by_login = True
            by_password = True

        hashes = {}
        for record_uid in params.record_cache:
            rec = params.record_cache[record_uid]
            if rec.get('version', 0) not in {2, 3}:
                continue
            record = api.get_record(params, record_uid)
            tokens = []
            if by_title:
                tokens.append((record.title or '').lower())
            if by_login:
                tokens.append((record.login or '').lower())
            if by_password:
                tokens.append(record.password or '')
            if by_url:
                tokens.append(record.login_url or '')

            hasher = hashlib.sha256()
            non_empty = 0
            for token in tokens:
                if token:
                    non_empty += 1
                hasher.update(token.encode())

            if by_custom:
                customs = {}
                for x in record.custom_fields:
                    name = x.get('name')   # type: str
                    value = x.get('value')
                    if name and value:
                        if isinstance(value, list):
                            value = [str(x) for x in value]
                            value.sort()
                            value = '|'.join(value)
                        elif isinstance(value, int):
                            if value != 0:
                                value = str(value)
                            else:
                                value = None
                        elif isinstance(value, dict):
                            keys = list(value.keys())
                            keys.sort()
                            value = ';'.join((f'{x}:{value[x]}' for x in keys if value.get(x)))
                        elif not isinstance(value, str):
                            value = None
                        if value:
                            customs[name] = value
                if record.totp:
                    customs['totp'] = record.totp
                if record.record_type:
                    customs['type:'] = record.record_type
                keys = list(customs.keys())
                keys.sort()
                for key in keys:
                    non_empty += 1
                    for_hash = f'{key}={customs[key]}'
                    hasher.update(for_hash.encode('utf-8'))

            if non_empty > 0:
                hash_value = hasher.hexdigest()
                rec_uids = hashes.get(hash_value, set())
                rec_uids.add(record_uid)
                hashes[hash_value] = rec_uids

        fields = []
        if by_title:
            fields.append('Title')
        if by_login:
            fields.append('Login')
        if by_password:
            fields.append('Password')
        if by_url:
            fields.append('Website Address')
        if by_custom:
            fields.append('Custom Fields')
        if by_shares:
            fields.append('Shares')

        logging_fn('Find duplicated records by: %s', ', '.join(fields))
        partitions = [rec_uids for rec_uids in hashes.values() if len(rec_uids) > 1]

        r_uids = [rec_uid for duplicates in partitions for rec_uid in duplicates]
        shared_records_lookup = get_shared_records(params, r_uids, cache_only=True)  # type: Dict[str, SharedRecord]
        if by_shares:
            partitions = partition_by_shares(partitions, shared_records_lookup)
        if partitions:
            headers = ['group', 'title', 'login']
            if by_url:
                headers.append('url')
            headers.extend(['uid', 'record_owner', 'shared_to'])
            headers = fields_to_titles(headers) if out_fmt != 'json' else headers
            table_raw = []
            table = []
            to_remove = set()
            for i, partition in enumerate(partitions):
                for j, record_uid in enumerate(partition):
                    shared_record = shared_records_lookup.get(record_uid)
                    record = api.get_record(params, record_uid)
                    title = record.title or ''
                    login = record.login or ''
                    url = record.login_url or ''
                    url = urllib.parse.urlparse(url).hostname
                    url = url[:30] if url else ''
                    url = [url] if by_url else []
                    owner = shared_record.owner
                    if not owner:
                        owner = record_uid in params.record_owner_cache and params.record_owner_cache[record_uid].owner
                    team_user_type = SharePermissions.SharePermissionsType.TEAM_USER
                    perms = {k: p for k, p in shared_record.permissions.items()}
                    keys = list(perms.keys())
                    keys.sort()
                    perms = [perms.get(k) for k in keys]
                    perms = [p for p in perms if team_user_type not in p.types or len(p.types) > 1]
                    shares = '\n'.join([p.to_name for p in perms if owner != p.to_name])
                    row = [i + 1, title, login] + url + [record_uid, owner, shares]
                    table.append(row)

                    if j != 0:
                        to_remove.add(record_uid)
                        table_raw.append(row)
            if consolidate:
                uid_header = field_to_title('uid')
                record_uid_index = headers.index(uid_header) if uid_header in headers else None
                if not record_uid_index:
                    raise CommandError(self.get_parser().prog, 'Cannot find record UID for duplicate record')
                dup_info = [r for r in table_raw for rec_uid in to_remove if r[record_uid_index] == rec_uid]
                return remove_duplicates(dup_info, headers, to_remove)
            else:
                title = 'Duplicates Found:'
                return dump_report_data(table, headers, title=title, fmt=out_fmt, filename=out_dst, group_by=0)
        else:
            logging_fn('No duplicates found')


class OneTimeShareCommand(GroupCommand):
    def __init__(self):
        super(OneTimeShareCommand, self).__init__()
        self.register_command('list', OneTimeShareListCommand(), 'Displays a list of one-time shares for record(s)')
        self.register_command('create', OneTimeShareCreateCommand(), 'Creates one-time share URL for record(s)')
        self.register_command('remove', OneTimeShareRemoveCommand(), 'Removes one-time share URL for a record.')

    @staticmethod
    def resolve_record(params, name):
        record_uid = None
        if name in params.record_cache:
            record_uid = name
        else:
            rs = try_resolve_path(params, name)
            if rs is not None:
                folder, name = rs
                if folder is not None and name is not None:
                    folder_uid = folder.uid or ''
                    if folder_uid in params.subfolder_record_cache:
                        for uid in params.subfolder_record_cache[folder_uid]:
                            r = api.get_record(params, uid)
                            if r.title.lower() == name.lower():
                                record_uid = uid
                                break

        if record_uid is None:
            raise CommandError('one-time-share', 'Enter name or uid of existing record')
        return record_uid

    @staticmethod
    def get_external_shares(params, records):
        if isinstance(records, str):
            records = [records]
        rq = APIRequest_pb2.GetAppInfoRequest()
        for record_uid in records:
            rq.appRecordUid.append(utils.base64_url_decode(record_uid))
        rs = api.communicate_rest(params, rq, 'vault/get_app_info', rs_type=APIRequest_pb2.GetAppInfoResponse)
        return rs.appInfo


class OneTimeShareRemoveCommand(Command):
    def get_parser(self):
        return one_time_share_remove_parser

    def execute(self, params, **kwargs):
        record_name = kwargs.get('record')
        if not record_name:
            self.get_parser().print_help()
            return

        record_uid = OneTimeShareCommand.resolve_record(params, record_name)
        applications = OneTimeShareCommand.get_external_shares(params, [record_uid])
        if len(applications) == 0:
            logging.info('There are no one-time shares for record \"%s\"', record_name)
            return

        share_name = kwargs.get('share')    # type: str
        if not share_name:
            self.get_parser().print_help()
            return
        if share_name.endswith('...'):
            share_name = share_name[:-3]

        client_id = None
        client_ids = []
        for app_info in applications:
            if client_id:
                break
            if not app_info.isExternalShare:
                continue
            for client in app_info.clients:
                if client.id.lower() == share_name.lower():
                    client_id = client.clientId
                    break
                enc_client_id = utils.base64_url_encode(client.clientId)
                if enc_client_id == share_name:
                    client_id = client.clientId
                    break
                if enc_client_id.startswith(share_name):
                    client_ids.append(client.clientId)

        if not client_id:
            if len(client_ids) == 1:
                client_id = client_ids[0]
                client_ids.clear()

        if not client_id:
            if len(client_ids) > 1:
                logging.warning('There are more than one one-time shares \"%s\"', share_name)
            else:
                logging.warning('There is no one-time share \"%s\"', share_name)
            return
        rq = APIRequest_pb2.RemoveAppClientsRequest()
        rq.appRecordUid = utils.base64_url_decode(record_uid)
        rq.clients.append(client_id)

        api.communicate_rest(params, rq, 'vault/external_share_remove')
        logging.info('One-time share \"%s\" is removed from record \"%s\"', share_name, record_name)


class OneTimeShareListCommand(Command):
    def get_parser(self):
        return one_time_share_list_parser

    def execute(self, params, **kwargs):
        records = kwargs['record'] if 'record' in kwargs else None
        if not records:
            self.get_parser().print_help()
            return
        if isinstance(records, str):
            records = [records]

        record_uids = set()
        recursive = kwargs.get('recursive') is True
        for name in records:
            record_uid = None
            folder_uid = None
            if name in params.record_cache:
                record_uid = name
            elif name in params.folder_cache:
                folder_uid = name
            else:
                rs = try_resolve_path(params, name)
                if rs is not None:
                    folder, r_name = rs
                    if r_name:
                        f_uid = folder.uid or ''
                        if f_uid in params.subfolder_record_cache:
                            for uid in params.subfolder_record_cache[f_uid]:
                                rec = vault.KeeperRecord.load(params, uid)
                                if rec.version not in (2, 3):
                                    continue
                                if rec.title.lower() == r_name.lower():
                                    record_uid = uid
                                    break
                    else:
                        folder_uid = folder.uid or ''
            if record_uid is not None:
                record_uids.add(record_uid)
            elif folder_uid is not None:
                def on_folder(f):   # type: (BaseFolderNode) -> None
                    f_uid = f.uid or ''
                    if f_uid in params.subfolder_record_cache:
                        recs = params.subfolder_record_cache.get(f_uid)
                        if recs:
                            record_uids.update(recs)

                if recursive:
                    FolderMixin.traverse_folder_tree(params, folder_uid, on_folder)
                else:
                    folder = params.folder_cache[folder_uid]   # type: BaseFolderNode
                    on_folder(folder)
        if len(record_uids) == 0:
            raise CommandError('one-time-share', 'No records are found')

        r_uids = list(record_uids)
        if len(r_uids) >= 1000:
            logging.info('Trimming result to 1000 records')
            r_uids = r_uids[:999]
        applications = OneTimeShareCommand.get_external_shares(params, r_uids)

        show_all = kwargs.get('show_all', False)
        verbose = kwargs.get('verbose', False)
        now = utils.current_milli_time()
        fields = ['record_uid', 'share_link_name', 'share_link_id', 'generated', 'opened', 'expires']
        if show_all:
            fields.append('status')
        table = []
        output_format = kwargs.get('format')
        for app_info in applications:
            if not app_info.isExternalShare:
                continue
            for client in app_info.clients:
                if not show_all and now > client.accessExpireOn:
                    continue
                link = {
                    'record_uid': utils.base64_url_encode(app_info.appRecordUid),
                    'share_link_name': client.id,
                    'share_link_id': utils.base64_url_encode(client.clientId),
                    'generated': datetime.datetime.fromtimestamp(client.createdOn / 1000),
                    'expires': datetime.datetime.fromtimestamp(client.accessExpireOn / 1000),
                }
                if output_format == 'table' and not verbose:
                    link['share_link_id'] = utils.base64_url_encode(client.clientId)[:20] + '...'
                else:
                    link['share_link_id'] = utils.base64_url_encode(client.clientId)

                if client.firstAccess > 0:
                    link['opened'] = datetime.datetime.fromtimestamp(client.firstAccess / 1000)
                    link['accessed'] = datetime.datetime.fromtimestamp(client.lastAccess / 1000)

                link['status'] = 'Expired' if now > client.accessExpireOn else 'Opened' if client.firstAccess > 0 else 'Generated'

                table.append([link.get(x, '') for x in fields])
        if output_format == 'table':
            fields = [field_to_title(x) for x in fields]
        return dump_report_data(table, fields, fmt=output_format, filename=kwargs.get('output'))


class OneTimeShareCreateCommand(Command):
    def get_parser(self):
        return one_time_share_create_parser

    def execute(self, params, **kwargs):
        period_str = kwargs.get('expire')
        if not period_str:
            logging.warning('URL expiration period parameter \"--expire\" is required.')
            self.get_parser().print_help()
            return
        period = parse_timeout(period_str)
        if period.total_seconds() > 182 * 24 * 60 * 60:
            raise CommandError('one-time-share', 'URL expiration period cannot be greater than 6 months.')

        record_names = kwargs.get('record')
        if isinstance(record_names, str):
            record_names = [record_names]
        if not record_names:
            self.get_parser().print_help()
            return

        urls = {}    # type: Dict[str, str]
        for record_name in record_names:
            record_uid = OneTimeShareCommand.resolve_record(params, record_name)
            
            record = api.get_record(params, record_uid)
            if record and hasattr(record, 'record_type'):
                pam_record_types = {'pamDatabase', 'pamDirectory', 'pamMachine', 'pamUser', 'pamRemoteBrowser'}
                if record.record_type in pam_record_types:
                    raise CommandError('one-time-share', 'One-Time Shares are currently not available for PAM records.')

            record_key = params.record_cache[record_uid]['record_key_unencrypted']

            client_key = utils.generate_aes_key()
            client_id = crypto.hmac_sha512(client_key, 'KEEPER_SECRETS_MANAGER_CLIENT_ID'.encode())
            rq = APIRequest_pb2.AddExternalShareRequest()
            rq.recordUid = utils.base64_url_decode(record_uid)
            rq.encryptedRecordKey = crypto.encrypt_aes_v2(record_key, client_key)
            rq.clientId = client_id
            rq.accessExpireOn = utils.current_milli_time() + int(period.total_seconds() * 1000)
            share_name = kwargs.get('share_name')
            if share_name:
                rq.id = share_name
            query = None
            if kwargs.get('editable'):
                rq.isEditable = True
                query = 'editable=true'

            api.communicate_rest(params, rq, 'vault/external_share_add', rs_type=APIRequest_pb2.Device)
            # Extract hostname from params.server in case it contains full URL with protocol
            from urllib.parse import urlparse
            parsed = urlparse(params.server)
            server_netloc = parsed.netloc if parsed.netloc else parsed.path  # parsed.path for plain hostname
            url = urlunparse(('https', server_netloc, '/vault/share/', None, query, utils.base64_url_encode(client_key)))
            urls[record_uid] = str(url)

        if params.batch_mode:
            return '\n'.join(urls.values())
        else:
            output = kwargs.get('output') or ''
            if len(urls) > 1 and not output:
                output = 'stdout'
            if output == 'clipboard' and len(urls) == 1:
                import pyperclip
                pyperclip.copy(next(iter(urls.values())))
                logging.info('One-Time record share URL is copied to clipboard')
            elif output == 'stdout':
                table = [list(x) for x in urls.items()]
                headers = ['Record UID', 'URL']
                dump_report_data(table, headers)
            else:
                return '\n'.join(urls.values())


class CreateRegularUserCommand(Command):
    def is_authorised(self):
        return False

    def get_parser(self):
        return create_account_parser

    def execute(self, params, **kwargs):
        email = kwargs.get('email')
        email_pattern = re.compile(constants.EMAIL_PATTERN)
        match = email_pattern.match(email)
        if not match:
            logging.warning('"%s" appears not a valid email address. Skipping.', email)
            return

        rules_rq = enterprise_pb2.DomainPasswordRulesRequest()
        rules_rq.username = email
        rules_rs = api.communicate_rest(params, rules_rq, 'authentication/get_domain_password_rules',
                                        rs_type=APIRequest_pb2.NewUserMinimumParams)
        iterations = max(rules_rs.minimumIterations, constants.PBKDF2_ITERATIONS)

        while True:
            password1 = getpass.getpass(prompt='  New User Password: ', stream=None)
            if not password1:
                return
            password2 = getpass.getpass(prompt='User Password Again: ', stream=None)
            if password1 == password2:
                password_ok = True
                for i in range(len(rules_rs.passwordMatchRegex)):
                    pattern = re.compile(rules_rs.passwordMatchRegex[i])
                    if not re.match(pattern, password1):
                        password_ok = False
                        logging.info('Your Master Password must follow this rule:')
                        logging.info(f'* {rules_rs.passwordMatchDescription[i]}')
                        break
                if password_ok:
                    break
            else:
                logging.warning('Passwords do not match.')
            answer = base.user_choice('Try again?', 'yn', 'n').lower()
            if answer not in ('y', 'yes'):
                return

        user_password = password1
        user_data_key = utils.generate_aes_key()

        user_rq = APIRequest_pb2.CreateUserRequest()
        user_rq.username = email
        user_rq.authVerifier = utils.create_auth_verifier(
            user_password, crypto.get_random_bytes(16), iterations)
        user_rq.encryptionParams = utils.create_encryption_params(
            user_password, crypto.get_random_bytes(16), iterations, user_data_key)
        if not params.forbid_rsa:
            rsa_private_key, rsa_public_key = crypto.generate_rsa_key()
            rsa_private = crypto.unload_rsa_private_key(rsa_private_key)
            rsa_public = crypto.unload_rsa_public_key(rsa_public_key)
            user_rq.rsaPublicKey = rsa_public
            user_rq.rsaEncryptedPrivateKey = crypto.encrypt_aes_v1(rsa_private, user_data_key)

        ec_private_key, ec_public_key = crypto.generate_ec_key()
        ec_private = crypto.unload_ec_private_key(ec_private_key)
        ec_public = crypto.unload_ec_public_key(ec_public_key)
        user_rq.eccPublicKey = ec_public
        user_rq.eccEncryptedPrivateKey = crypto.encrypt_aes_v2(ec_private, user_data_key)

        user_rq.encryptedDeviceToken = LoginV3API.get_device_id(params)
        user_rq.encryptedClientKey = crypto.encrypt_aes_v1(utils.generate_aes_key(), user_data_key)
        user_rq.clientVersion = rest_api.CLIENT_VERSION

        api.communicate_rest(params, user_rq, 'authentication/request_create_user')
        logging.info('Please check your email and enter the verification code below')
        logging.info('Press Enter to resume without code verification step.')
        while True:
            verification_code = getpass.getpass(prompt='Verification Code: ', stream=None)
            if not verification_code:
                break
            rq = APIRequest_pb2.ValidateCreateUserVerificationCodeRequest()
            rq.username = email
            rq.clientVersion = rest_api.CLIENT_VERSION
            rq.verificationCode = verification_code
            try:
                api.communicate_rest(params, rq, 'authentication/validate_create_user_verification_code')
                logging.info('Account \"%s\" has been created.', email)
                break
            except KeeperApiError as kae:
                if kae.result_code == 'link_or_code_expired':
                    logging.warning(kae.message)
                else:
                    raise kae
