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
import copy
import csv
import datetime
import functools
import io
import getpass
import json
import logging
import os
import re
import sys
import threading
import time
import warnings
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from urllib3.exceptions import InsecureRequestWarning

import xml.etree.ElementTree as ET

import requests
from tabulate import tabulate

from urllib.parse import parse_qsl, quote, urlencode, urlparse, urlunparse
from typing import Tuple, Optional, Iterable, Union, Dict, Callable, Any, List, Set

from ..importer import (BaseImporter, BaseDownloadMembership, Record, SharedFolder, Folder, EmptyFolder, Attachment, Permission,
                        RecordField, RecordShare, BytesAttachment, Team, BaseDownloadRecordType, RecordType,
                        RecordTypeField, PathDelimiter, path_components,
                        replace_email_domain, NsfRecordShare)
from ...constants import EMAIL_PATTERN
from ...params import KeeperParams
from .constants import (
    DELINEA_API_ROUTES,
    HTTP_OK,
    V2_SECRETS_MIN_VERSION,
)
from ... import record_types, vault, api
from .nsf_acl import (
    ISOLATED_ACCESS_ACTION,
    UNREADABLE_ACL_SKIP_REASON,
    _normalize_role,
    collect_group_user_ids,
    merge_nsf_roles,
    folder_roles_by_email,
    downgraded_folder_roles,
    narrowed_folder_emails,
    nsf_acl_log,
    nsf_record_shares_for_secret_acl,
    parse_secret_inherit_permissions,
    record_roles_by_email,
    secret_acl_differs_from_folder_rows,
    secret_rows_are_untrusted,
    thycotic_folder_role_to_nsf_role,
    thycotic_secret_role_to_nsf_role,
)

# Secret Server leaves restricted secrets out of /v1/secrets/lookup unless
# filter.includeRestricted=true. The API user needs this Delinea role permission
# or the lookup still omits them.
DELINEA_RESTRICTED_SECRET_PERMISSION = 'View Restricted Secret'


# SSH key validation limits (in bytes when decoded)
SSH_KEY_MIN_LENGTH = 30
SSH_KEY_MAX_LENGTH = 5000

# Query parameter names used on secret and secret-field reads.
PARAM_AUTO_CHECKOUT = 'autoCheckout'
PARAM_AUTO_CHECKIN = 'autoCheckIn'
PARAM_AUTO_COMMENT = 'autoComment'
PARAM_NO_AUTO_CHECKOUT = 'noAutoCheckout'

# Audit comment sent with every secret and secret-field read.
# Kept outside SecretAccessMode: an Enum class body would treat a plain
# assignment as another member, and member values are fixed at definition.
DEFAULT_SECRET_ACCESS_COMMENT = 'Checking out for Keeper Import'

# Delinea error code returned (HTTP 400) when a secret must be checked out
# before it can be read.
SECRET_REQUIRES_CHECKOUT_ERROR = 'API_SecretRequiresCheckout'

# First Secret Server version with GET /api/v2/secrets and /api/v2/secret-policy.
# Older 11.x servers (e.g. 11.1.7) use the corresponding /api/v1 routes.
# Route definitions live in ``keepercommander.importer.thycotic.constants``.

# Parameters that check a secret out or in. A read URL replaces any of these
# already present so the chosen checkout mode is the only one sent.
SECRET_ACCESS_PARAM_NAMES = frozenset((
    PARAM_AUTO_CHECKOUT, PARAM_AUTO_CHECKIN, PARAM_AUTO_COMMENT, PARAM_NO_AUTO_CHECKOUT,
))

class SecretAccessMode(Enum):
    """How a secret or secret field is read, with the query parameters each mode sends."""
    # Plain read: the server must not check the secret out.
    # autoComment's value is filled from the comment passed to params().
    PLAIN = (
        (PARAM_AUTO_CHECKOUT, 'false'),
        (PARAM_AUTO_COMMENT, DEFAULT_SECRET_ACCESS_COMMENT),
        (PARAM_NO_AUTO_CHECKOUT, 'true'),
    )
    # Checkout read: the secret is checked out and checked back in after the response.
    CHECKOUT = (
        (PARAM_AUTO_CHECKOUT, 'true'),
        (PARAM_AUTO_CHECKIN, 'true'),
        (PARAM_AUTO_COMMENT, DEFAULT_SECRET_ACCESS_COMMENT),
    )

    def params(self, comment=None):  # type: (Optional[str]) -> Tuple[Tuple[str, str], ...]
        comment = normalize_checkout_comment(comment)
        return tuple(
            (key, comment if key == PARAM_AUTO_COMMENT else value)
            for key, value in self.value
        )


def normalize_checkout_comment(comment):  # type: (Optional[str]) -> str
    """Return the stripped comment. A blank or missing comment gives the default."""
    if isinstance(comment, str) and comment.strip():
        return comment.strip()
    return DEFAULT_SECRET_ACCESS_COMMENT


@dataclass(frozen=True)
class _EntityResponse:
    """Result of a JSON GET. data is set on success; otherwise status and message describe the failure."""
    data: Optional[dict] = None
    status: Optional[Union[int, str]] = None  # HTTP status code, or 'N/A' when no response was received
    message: Optional[str] = None
    error_code: Optional[str] = None  # BadRequestResponse errorCode, or '' when the body has none


@dataclass(frozen=True)
class ReadSecretError:
    status: Union[int, str]  # HTTP status code, or 'N/A' when no response was received
    message: str


@dataclass(frozen=True)
class ReadSecretResult:
    """Outcome of a secret read. Exactly one of secret or error is set."""
    secret: Optional[dict] = None
    error: Optional[ReadSecretError] = None

    def __post_init__(self):
        if (self.secret is None) == (self.error is None):
            raise ValueError('ReadSecretResult requires exactly one of secret or error')

    @classmethod
    def ok(cls, secret):  # type: (dict) -> ReadSecretResult
        return cls(secret=secret)

    @classmethod
    def failed(cls, status, message):  # type: (Union[int, str], str) -> ReadSecretResult
        return cls(error=ReadSecretError(status, message))


def _replace_query(endpoint, params):
    # type: (str, List[Tuple[str, str]]) -> str
    """Replace query string in endpoint with provided params, using proper URL encoding."""
    parts = urlparse(endpoint)
    return urlunparse(parts._replace(query=urlencode(params, quote_via=quote)))


def with_secret_access_params(endpoint, mode=SecretAccessMode.PLAIN, comment=None):
    # type: (str, SecretAccessMode, Optional[str]) -> str
    """Add checkout and comment parameters to a secret read URL.

    Existing query parameters are kept. Any existing checkout or comment
    parameter is replaced, not duplicated.
    """
    query = parse_qsl(urlparse(endpoint).query, keep_blank_values=True)
    params = [(k, v) for k, v in query if k not in SECRET_ACCESS_PARAM_NAMES]
    params.extend(mode.params(comment))
    return _replace_query(endpoint, params)


def build_secrets_lookup_query(folder_id=None, include_restricted=True):
    # type: (Optional[Union[int, str]], bool) -> str
    """Build the secrets lookup used by import.

    filter.includeRestricted is always on the endpoint and defaults to true.
    Secret Server treats it as a filter: the lookup still succeeds when the
    API user cannot see restricted secrets, and those IDs stay out of the list.
    Seeing them requires the Delinea role permission View Restricted Secret.
    """
    spec = DELINEA_API_ROUTES['secrets_lookup'][0]
    if folder_id is None:
        return spec.format(include_restricted=include_restricted)
    return spec.format(
        folder_id=folder_id,
        include_subfolders=True,
        include_restricted=include_restricted,
    )


def build_secrets_search_query(include_restricted=True):
    # type: (bool) -> str
    """Build the default Secret Server secret summary search path."""
    return DELINEA_API_ROUTES['secrets_search'][0].format(
        include_restricted=include_restricted
    )


def _ids_from_lookup_response(response):
    # type: (Any) -> List
    """Extract secret IDs from lookup response, handling non-list responses safely."""
    if not isinstance(response, list):
        return []
    return [item['id'] for item in response if isinstance(item, dict) and item.get('id') is not None]


def lookup_secret_ids(search, folder_ids=None, include_restricted=True):
    # type: (Callable[[str], Iterable[dict]], Optional[Iterable], bool) -> List
    """Return secret IDs from a tenant-wide or folder-filtered lookup."""
    if folder_ids:
        secret_ids = []
        for folder_id in dict.fromkeys(folder_ids):  # deduplicate folder IDs
            if folder_id is None:
                continue
            query = build_secrets_lookup_query(folder_id, include_restricted)
            secret_ids.extend(_ids_from_lookup_response(search(query)))
        # A secret can be returned by more than one folder lookup: a matched
        # folder may be a subfolder of another, and includeSubFolders=true
        # returns its secrets again. Keep the first occurrence of each ID.
        return list(dict.fromkeys(secret_ids))
    query = build_secrets_lookup_query(include_restricted=include_restricted)
    return _ids_from_lookup_response(search(query))


def _is_real_auth(auth):
    # type: (Any) -> bool
    """True when ``auth`` is an actual ``ThycoticAuth`` instance (and the class is unpatched)."""
    return isinstance(ThycoticAuth, type) and isinstance(auth, ThycoticAuth)


def select_api_endpoint(auth, route_key, **params):
    # type: (Any, str, Any) -> Optional[str]
    """Select an endpoint for ``route_key`` using ``auth``'s detected API version.

    Mock auth objects invent arbitrary attributes, so only a ``ThycoticAuth``
    selects versioned routes; mocks format the primary route in
    ``DELINEA_API_ROUTES``.
    """
    if _is_real_auth(auth):
        return auth.select_endpoint(route_key, **params)
    return DELINEA_API_ROUTES[route_key][0].format(**params)


def select_secret_read_endpoint(auth, secret_id):
    # type: (Any, Any) -> str
    """Secret read for this server: /v2/secrets/{id}, or /v1/secrets/{id} when absent or mocked."""
    if _is_real_auth(auth):
        return auth.select_endpoint('secret', id=secret_id)
    return DELINEA_API_ROUTES['secret'][-1].format(id=secret_id)


DEFAULT_SECRET_SHARE_WORKERS = 4
MAX_SECRET_SHARE_WORKERS = 16


class FolderPermissionCache:
    """Folder id -> folder permission rows, shared by the secret-share worker threads.

    Reads and writes take a lock. The first rows stored for a folder win.
    Failed fetches are never stored, so they are retried.
    """

    def __init__(self):
        self._rows = {}  # type: Dict[Any, list]
        self._lock = threading.Lock()

    def get(self, folder_id):  # type: (Any) -> Optional[list]
        with self._lock:
            return self._rows.get(folder_id)

    def put(self, folder_id, rows):  # type: (Any, list) -> list
        with self._lock:
            return self._rows.setdefault(folder_id, rows)

    def __contains__(self, folder_id):  # type: (Any) -> bool
        with self._lock:
            return folder_id in self._rows


_TEMPLATE_RECORD_TYPES = {
    'Pin': 'encryptedNotes',
    'Security Alarm Code': 'encryptedNotes',
    'Contact': 'address',
    'Credit Card': 'bankCard',
}
_FIELD_RECORD_TYPES = (
    ({'private-key'}, 'sshKeys'),
    ({'card-number'}, 'bankCard'),
    ({'account-number', 'routing-number'}, 'bankAccount'),
    ({'ssn'}, 'ssnCard'),
    ({'license-key'}, 'softwareLicense'),
    ({'combination'}, 'encryptedNotes'),
    ({'healthcare-provider-name'}, 'healthInsurance'),
)
_HOST_FIELDS = {'host', 'server', 'ip-address---host-name'}
_HTTPS_REQUIRED = 'Thycotic Secret Server URL must use HTTPS'


def secret_server_url_scheme(url):
    # type: (Optional[str]) -> str
    """Return http/https only when the value is an absolute URL.

    urlparse('ss.example.com:443') reports scheme 'ss.example.com'. A host
    and port with no scheme must stay scheme-less so it can become HTTPS.
    """
    url = (url or '').strip()
    if '://' not in url:
        return ''
    return (urlparse(url).scheme or '').lower()


def require_https_secret_server_url(url):
    # type: (Optional[str]) -> str
    """Return the URL only when it uses HTTPS with a hostname. Raise otherwise."""
    url = (url or '').strip()
    if secret_server_url_scheme(url) != 'https':
        raise ValueError(_HTTPS_REQUIRED)
    if not urlparse(url).hostname:
        raise ValueError(_HTTPS_REQUIRED)
    return url


def _detect_record_type(template_name, items, loaded_record_types):
    # type: (str, Dict[str, Any], Dict) -> str
    if template_name in loaded_record_types:
        return template_name
    if template_name in _TEMPLATE_RECORD_TYPES:
        return _TEMPLATE_RECORD_TYPES[template_name]
    keys = items.keys()
    for required, record_type in _FIELD_RECORD_TYPES:
        if required <= keys:
            return record_type
    if _HOST_FIELDS & keys:
        return 'databaseCredentials' if 'database' in keys else 'serverCredentials'
    return 'login'


class ThycoticMixin:
    @staticmethod
    def url_from_tenant(tenant):  # type: (Optional[str]) -> str
        """Build a Secret Server base URL from a shell variable. Nothing is printed."""
        raw = (tenant or '').strip()
        if not raw:
            return ''
        if secret_server_url_scheme(raw):
            return require_https_secret_server_url(raw).rstrip('/')
        tenant = raw.rstrip('/')
        if not tenant:
            return ''
        if '.' not in tenant:
            tenant = '{0}.secretservercloud.com'.format(tenant)
        return 'https://{0}/'.format(tenant)

    @staticmethod
    def connect_to_server(url=None, username=None, password=None, proxy=None):  # type: (Optional[str], Optional[str], Optional[str], Optional[dict]) -> ThycoticAuth
        url = url or os.getenv('KEEPER_THYCOTIC_URL')
        username = username or os.getenv('KEEPER_THYCOTIC_USER')
        password = password or os.getenv('KEEPER_THYCOTIC_PASSWORD')

        if not url:
            url = input('...' + 'Thycotic Host or URL'.rjust(30) + ': ')
            if not url:
                logging.warning('Thycotic Host or URL is required')
                return

        try:
            url = ThycoticMixin.url_from_tenant(url)
        except ValueError as e:
            logging.warning('%s', e)
            return
        if not url:
            logging.warning('Thycotic Host or URL is required')
            return

        if not username:
            username = input('...' + 'Thycotic Username'.rjust(30) + ': ')
            if not username:
                logging.warning('Thycotic username is required')
                return

        if not password:
            password = getpass.getpass(
                prompt='...' + 'Thycotic Password'.rjust(30) + ': ', stream=None)
            if not password:
                logging.warning('Thycotic password is required')
                return

        def request_totp():
            return input('...' + 'Enter TOTP Code'.rjust(30) + ': ')

        auth = ThycoticAuth(url)
        # The token request reads auth.proxy. Set it before authenticate so
        # OAuth does not bypass a caller-supplied proxy.
        auth.proxy = proxy
        auth.authenticate(username, password, on_totp=request_totp)
        return auth


    @staticmethod
    def get_user_lookup(auth):  # type: (ThycoticAuth) -> Optional[Dict[int, Dict]]
        try:
            user_rs = auth.thycotic_search(select_api_endpoint(auth, 'users'))
            return {x['id']: {
                'emailAddress': x.get('emailAddress', ''),
                'userName': x.get('userName', ''),
                'domainName': x.get('domainName', ''),
            } for x in user_rs}
        except:
            pass

    @staticmethod
    def get_group_lookup(auth, on_progress=None):
        # type: (ThycoticAuth, Optional[Callable[[int, int], None]]) -> Optional[Dict[int, Dict]]
        try:
            group_rs = auth.thycotic_search(select_api_endpoint(auth, 'groups'))
            lookup = {}
            total = len(group_rs)
            for i in range(total):
                group = group_rs[i]
                group_id = group['id']
                g = {
                    'name': group['name'],
                    'users': [],   # type: List[int]
                }
                if group.get('memberCount', 0) > 0:
                    member_rs = auth.thycotic_search(
                        select_api_endpoint(auth, 'group_users', id=group_id)
                    )
                    if on_progress:
                        on_progress(i, total)
                    g['users'].extend((x['userId'] for x in member_rs if 'userId' in x and x['userId'] > 0))
                lookup[group_id] = g
            return lookup
        except:
            logging.warning("Failed to get group lookup")
            return {}

    @staticmethod
    def _parse_choice(choice, count):
        if not isinstance(choice, str):
            return None
        choice = choice.strip()
        if not choice or any(c not in '0123456789,- ' for c in choice):
            return None
        selected = set()
        for part in choice.split(','):
            part = part.strip()
            if not part:
                return None
            if '-' in part:
                bounds = part.split('-')
                if len(bounds) != 2 or not all(b.strip().isdigit() for b in bounds):
                    return None
                start, end = int(bounds[0]), int(bounds[1])
                if start < 1 or end > count or start > end:
                    return None
                selected.update(range(start, end + 1))
            elif part.isdigit():
                number = int(part)
                if number < 1 or number > count:
                    return None
                selected.add(number)
            else:
                return None
        return selected or None

    @staticmethod
    def _compose_folder_path(folder, folders):
        # type: (Dict, Dict[int, Dict]) -> str
        folder_path = folder.get('folderName') or ''
        parent = folder
        seen = {folder.get('id')}
        while parent:
            parent_id = parent.get('parentFolderId')
            if isinstance(parent_id, int) and parent_id > 1 and parent_id in folders and parent_id not in seen:
                seen.add(parent_id)
                parent = folders[parent_id]
                folder_path = (parent.get('folderName') or '') + '\\' + folder_path
            else:
                parent = None
        return folder_path

    @staticmethod
    def _apply_folder_paths(folders):
        # type: (Dict[int, Dict]) -> None
        for folder in folders.values():
            folder['folderPath'] = ThycoticMixin._compose_folder_path(folder, folders)

    @staticmethod
    def _existing_nsf_folder_paths(params, base_parent_uid=''):
        # type: (Any, Optional[str]) -> Set[str]
        """Return casefolded relative paths of existing NSF folders under *base_parent_uid* (or root).

        Uses the same root-child predicate as ``nsf_import.find_nsf_child`` so
        folders whose ``parent_uid`` is ``''``, ``'root'``, or outside
        ``nested_share_folders`` are still treated as reserved root folders.
        """
        from ...nested_share_folder.common import normalize_parent_uid

        nsf_folders = getattr(params, 'nested_share_folders', None)
        if not isinstance(nsf_folders, dict):
            return set()
        target_parent = (base_parent_uid or '').strip()
        paths = set()  # type: Set[str]
        for uid, info in nsf_folders.items():
            if not isinstance(info, dict):
                continue
            parts = []  # type: List[str]
            current_uid = uid
            seen = set()  # type: Set[str]
            matched_root = False
            while current_uid and current_uid not in seen:
                node = nsf_folders.get(current_uid)
                if not isinstance(node, dict):
                    break
                seen.add(current_uid)
                name = (node.get('name') or '').strip().strip(PathDelimiter)
                if not name:
                    break
                parts.append(name)
                raw_parent = node.get('parent_uid') or ''
                if target_parent:
                    if raw_parent == target_parent:
                        matched_root = True
                        break
                    if not raw_parent or raw_parent not in nsf_folders:
                        break
                    current_uid = raw_parent
                else:
                    normalized = normalize_parent_uid(raw_parent)
                    if normalized in ('', 'root') or raw_parent not in nsf_folders:
                        matched_root = True
                        break
                    current_uid = raw_parent
            if matched_root and parts:
                parts.reverse()
                paths.add(PathDelimiter.join(parts).casefold())
        return paths

    @staticmethod
    def _resolve_keeper_path_for_folder(
        folder_id, folders, keeper_path_by_folder_id, assigned_keeper_paths, visiting=None,
        reserved_keeper_paths=None
    ):
        # type: (int, Dict[int, Dict], Dict[int, str], Set[str], Optional[Set[int]], Optional[Set[str]]) -> str
        """Keeper NSF path for one Delinea folder.

        A folder that inherits stays under its parent's Keeper path. A folder
        with inheritPermissions=false is placed beside that parent, so parent
        members do not receive the restricted folder. Descendants that inherit
        stay under the relocated folder. If the parent is outside this import
        set (or a parent cycle is encountered), the original Delinea path is kept.
        Relocated folders also avoid pre-existing Keeper NSF folders.
        """
        if folder_id in keeper_path_by_folder_id:
            return keeper_path_by_folder_id[folder_id]
        if visiting is None:
            visiting = set()
        reserved = reserved_keeper_paths or set()
        folder = folders.get(folder_id) or {}
        folder_name = str(folder.get('folderName') or folder_id)
        delinea_path = str(folder.get('delineaFolderPath') or folder.get('folderPath') or folder_name)
        parent_id = folder.get('parentFolderId')
        parent_in_import = (
            isinstance(parent_id, int)
            and not isinstance(parent_id, bool)
            and parent_id in folders
            and parent_id != folder_id
            and parent_id not in visiting
        )
        relocated = False
        visiting.add(folder_id)
        try:
            if not parent_in_import:
                keeper_path = delinea_path or folder_name
            else:
                parent_keeper_path = ThycoticMixin._resolve_keeper_path_for_folder(
                    parent_id, folders, keeper_path_by_folder_id, assigned_keeper_paths,
                    visiting, reserved)
                if folder.get('inheritPermissions') is False:
                    relocated = True
                    parent_keeper_parts = [part for part in parent_keeper_path.split(PathDelimiter) if part]
                    grandparent_parts = parent_keeper_parts[:-1]
                    keeper_path = PathDelimiter.join(grandparent_parts + [folder_name]) if grandparent_parts else folder_name
                else:
                    keeper_path = parent_keeper_path + PathDelimiter + folder_name if parent_keeper_path else folder_name
        finally:
            visiting.discard(folder_id)

        key = keeper_path.casefold()
        if key in assigned_keeper_paths or (relocated and key in reserved):
            parent = folders.get(parent_id) if parent_in_import else None
            parent_name = str((parent or {}).get('folderName') or '').strip()
            suffix = parent_name or str(folder_id)
            unique_path = f'{keeper_path} ({suffix})'
            unique_key = unique_path.casefold()
            if unique_key in assigned_keeper_paths or (relocated and unique_key in reserved):
                unique_path = f'{keeper_path} ({folder_id})'
                unique_key = unique_path.casefold()
            n = 2
            while unique_key in assigned_keeper_paths or (relocated and unique_key in reserved):
                unique_path = f'{keeper_path} ({folder_id}) #{n}'
                unique_key = unique_path.casefold()
                n += 1
            keeper_path = unique_path
        assigned_keeper_paths.add(keeper_path.casefold())
        keeper_path_by_folder_id[folder_id] = keeper_path
        return keeper_path

    @staticmethod
    def _rewrite_folder_paths_for_keeper(folders, params=None, base_parent_uid=''):
        # type: (Dict[int, Dict], Any, Optional[str]) -> None
        """Rewrite ``folderPath`` to the Keeper NSF location for each folder."""
        keeper_path_by_folder_id = {}  # type: Dict[int, str]
        assigned_keeper_paths = set()  # type: Set[str]
        reserved_keeper_paths = (
            ThycoticMixin._existing_nsf_folder_paths(params, base_parent_uid)
            if params is not None
            else set()
        )
        # Parents first so a relocated folder claims its sibling path before
        # inheriting descendants are attached under the rewritten parent path.
        folders_by_depth = sorted(
            folders,
            key=lambda folder_id: (
                str(folders[folder_id].get('folderPath') or '').count('\\'),
                folder_id,
            ),
        )
        for folder_id in folders_by_depth:
            folder = folders[folder_id]
            if 'delineaFolderPath' not in folder:
                folder['delineaFolderPath'] = folder.get('folderPath') or ''
            folder['folderPath'] = ThycoticMixin._resolve_keeper_path_for_folder(
                folder_id, folders, keeper_path_by_folder_id, assigned_keeper_paths,
                reserved_keeper_paths=reserved_keeper_paths)

    @staticmethod
    def interactive_folder_picker(folders):
        if not isinstance(folders, list):
            return None
        if not folders:
            return folders
        indexed = {}
        for folder in folders:
            if isinstance(folder, dict) and folder.get('id') is not None and 'folderName' in folder:
                indexed.setdefault(folder['id'], folder)
        if indexed:
            ThycoticMixin._apply_folder_paths(indexed)
        print('\nFolders Found:')
        print('─' * 50)
        for i, folder in enumerate(folders, start=1):
            if not isinstance(folder, dict):
                folder = {}
            name = folder.get('folderName') or ''
            folder_path = folder.get('folderPath')
            if isinstance(folder_path, str) and folder_path:
                path = folder_path.strip('\\').replace('\\', ' / ')
            else:
                path = name
            print(f"  [{i}] {name} - Path -> {path}")
        print()
        try:
            while True:
                print("Enter the folder numbers to import, separated by commas (e.g. 1-4,6,8-10).")
                print("Press Enter or 'A' to import all.")
                selected = ThycoticMixin._select_folders(folders, input('Enter your choice: '))
                if selected is None:
                    print('Invalid choice. Enter folder numbers, press Enter, or A to import all.')
                else:
                    return selected
        except EOFError:
            return folders
        except KeyboardInterrupt:
            raise Exception('Import canceled') from None

    @staticmethod
    def _select_folders(folders, choice):
        # type: (List[Dict], str) -> Optional[List[Dict]]
        choice = choice.strip() if isinstance(choice, str) else ''
        if choice == '' or choice.upper() == 'A':
            return folders
        selected = ThycoticMixin._parse_choice(choice, len(folders))
        if selected is None:
            return None
        return [folder for index, folder in enumerate(folders, start=1) if index in selected]

    @staticmethod
    def expand_folder_ids(folders, root_ids):
        # type: (Union[Dict[int, Dict], Iterable[Dict]], Iterable) -> set
        if not folders or not root_ids:
            return set()
        if isinstance(folders, dict):
            values = folders.values()
        else:
            values = folders
        children_by_parent = {}
        for folder in values:
            if not isinstance(folder, dict) or folder.get('id') is None:
                continue
            children_by_parent.setdefault(folder.get('parentFolderId'), []).append(folder.get('id'))
        seen = set()
        pending = []
        for root_id in root_ids:
            if root_id is not None and root_id not in seen:
                seen.add(root_id)
                pending.append(root_id)
        pos = 0
        while pos < len(pending):
            folder_id = pending[pos]
            pos += 1
            for child_id in children_by_parent.get(folder_id, ()):
                if child_id not in seen:
                    seen.add(child_id)
                    pending.append(child_id)
        return seen

    @staticmethod
    def get_secret_ids(auth, folder_ids, query=None):
        # type: (ThycoticAuth, Optional[Iterable], Optional[str]) -> List
        """Bridge function to get secret IDs for selected folders with restricted secret support.

        Args:
            auth: Thycotic authentication object
            folder_ids: Folder IDs to query
            query: Legacy parameter (ignored; use build_secrets_lookup_query instead)

        Returns:
            List of secret IDs from selected folders with includeRestricted=true
        """
        if query is not None:
            logging.warning('Legacy query parameter provided but is not used; using folder_ids instead')
        ids = [folder_id for folder_id in (folder_ids or ()) if folder_id is not None]
        if not ids:
            return []
        return lookup_secret_ids(auth.thycotic_search, ids, include_restricted=True)

    @staticmethod
    def _construct_folders(folder_rs):
        # type: (Any) -> Dict[int, Dict]
        if not isinstance(folder_rs, list):
            return {}
        folders = {}   # type: Dict[int, Dict[str, Any]]
        for x in folder_rs:
            if not isinstance(x, dict) or x.get('id') is None or x['id'] in folders:
                continue
            folders[x['id']] = {
                'id': x['id'],
                'folderName': x.get('folderName') or '',
                'inheritPermissions': x.get('inheritPermissions', True),
                'parentFolderId': x.get('parentFolderId'),
            }
        ThycoticMixin._apply_folder_paths(folders)
        return folders

    @staticmethod
    def load_folders(auth):
        # type: (ThycoticAuth) -> Dict[int, Dict]
        """Load Secret Server folders keyed by folder ID."""
        return ThycoticMixin._load_folders(auth)

    @staticmethod
    def _load_folders(auth):
        # type: (ThycoticAuth) -> Dict[int, Dict]
        folder_rs = auth.thycotic_search(select_api_endpoint(auth, 'folders'))
        folders = ThycoticMixin._construct_folders(folder_rs)
        logging.debug('Loaded %d folders', len(folders))
        logging.debug('Folder path built')
        return folders

    @staticmethod
    def get_folders(auth, skip_permissions=False, collapse_heuristics=True):
        # type: (ThycoticAuth, bool, bool) -> Optional[Dict[int, Dict]]
        """Load folders and, unless skipped, their permission rows.

        ``collapse_heuristics`` is the membership-download shortcut: a folder
        with no permission rows, or the same ACL as its parent, is treated as
        inheriting and its rows are dropped. A one-user ACL is kept when it
        differs from the parent ACL, because the parent ACL may be broader.
        NSF imports pass False so a folder with an empty ACL is not marked
        inheriting.
        """
        logging.debug('Enter get_folders')
        folders = ThycoticMixin._load_folders(auth)

        if 1 in folders:
            del folders[1]


        if not skip_permissions:        # load permissions for shared folders
            folder_ids = [x['id'] for x in folders.values() if (x.get('inheritPermissions') is False) and x['id'] != 1]
            for pos in range(len(folder_ids)):
                folder_id = folder_ids[pos]
                if pos % 10 == 0:
                    logging.debug('Permission check progress: %d of %d', pos, len(folder_ids))

                folder = folders.get(folder_id)
                if not folder:
                    continue

                permissions = auth.thycotic_search_complete(
                    select_api_endpoint(auth, 'folder_permissions', folder_id=folder_id)
                )
                if not isinstance(permissions, list):
                    folder['_permissions_unreadable'] = True
                    folder['permissions'] = []
                    continue
                if len(permissions) > 0:
                    folder['permissions'] = permissions
                elif folder.get('inheritPermissions') is False:
                    # Empty custom ACL must not be rewritten as inherit-from-parent.
                    folder['permissions'] = permissions
                elif collapse_heuristics:
                    folder['inheritPermissions'] = True

            if not collapse_heuristics:
                return folders

            # check permissions are really modified
            folder_ids = [x['id'] for x in folders.values() if (x.get('inheritPermissions') is False) and x['id'] != 1]
            folder_ids.sort(reverse=False)
            for folder_id in folder_ids:
                folder = folders.get(folder_id)
                if not folder:
                    continue
                permissions = folder.get('permissions')
                if not isinstance(permissions, list) or not permissions:
                    continue

                def _perm_role_key(row):
                    folder_role = row.get('folderAccessRoleId')
                    if folder_role is None:
                        folder_role = (row.get('folderAccessRoleName') or '').strip().casefold()
                    secret_role = row.get('secretAccessRoleId')
                    if secret_role is None:
                        secret_role = (row.get('secretAccessRoleName') or '').strip().casefold()
                    return (folder_role, secret_role)

                user_permissions = {x['userId']: _perm_role_key(x) for x in permissions if (x.get('userId') or 0) > 0}
                group_permissions = {x['groupId']: _perm_role_key(x) for x in permissions if (x.get('groupId') or 0) > 0}
                parent_folder_id = folder.get('parentFolderId') or 0
                while parent_folder_id in folders:
                    parent_folder = folders[parent_folder_id]
                    if parent_folder.get('inheritPermissions') is True:
                        parent_folder_id = parent_folder.get('parentFolderId') or 0
                    else:
                        break
                if parent_folder_id in folders:
                    parent_folder = folders[parent_folder_id]
                    parent_permissions = parent_folder.get('permissions')
                    if not isinstance(parent_permissions, list):
                        continue
                    if len(parent_permissions) != len(permissions):
                        continue
                    parent_user_permissions = {x['userId']: _perm_role_key(x)
                                               for x in parent_permissions if (x.get('userId') or 0) > 0}
                    parent_group_permissions = {x['groupId']: _perm_role_key(x)
                                                for x in parent_permissions if (x.get('groupId') or 0) > 0}
                    if len(user_permissions) != len(parent_user_permissions):
                        continue
                    if len(group_permissions) != len(parent_group_permissions):
                        continue

                    are_same = True
                    for user_id, user_permission in user_permissions.items():
                        if user_id not in parent_user_permissions:
                            are_same = False
                            break
                        if user_permission != parent_user_permissions[user_id]:
                            are_same = False
                            break
                    for group_id, group_permission in group_permissions.items():
                        if group_id not in parent_group_permissions:
                            are_same = False
                            break
                        if group_permission != parent_group_permissions[group_id]:
                            are_same = False
                            break
                    if are_same:
                        del folder['permissions']
                        folder['inheritPermissions'] = True
        return folders



    @staticmethod
    def _secret_role_flags(role):
        # type: (str) -> Optional[Tuple[bool, bool]]
        """Map a Secret Server secret role to Keeper can_edit, can_share.

        List and View are both read-only. Keeper direct shares have no
        title-only role, so List cannot be kept apart from View.
        """
        _SECRET_ROLE_FLAGS = {
            'owner': (True, True),
            'edit': (True, False),
            'view': (False, False),
            'list': (False, False),
        }
        return _SECRET_ROLE_FLAGS.get((role or '').strip().casefold())

    @staticmethod
    def _remember_email(emails, user_id, email):
        email = (email or '').strip()
        if not email or user_id in (None, ''):
            return
        emails[user_id] = email
        try:
            emails[int(user_id)] = email
        except (TypeError, ValueError):
            pass

    @staticmethod
    def provisioned_emails(auth):
        # type: (ThycoticAuth) -> Dict
        """Map a Delinea user id to an email. No users are created.

        Folder membership already resolves these ids through the user list.
        A failed detail fetch must not throw that map away.
        """
        emails = {}
        for user_id, user in (ThycoticMixin.get_user_lookup(auth) or {}).items():
            if not isinstance(user, dict):
                continue
            email = (user.get('emailAddress') or '').strip()
            if not email:
                username = (user.get('userName') or '').strip()
                if '@' in username:
                    email = username
            ThycoticMixin._remember_email(emails, user_id, email)
        try:
            users = ThycoticImporter()._prepare_thycotic_users(auth) or []
        except Exception as exc:
            logging.info('Delinea users for secret shares: %s', exc)
            users = []
        for user in users:
            ThycoticMixin._remember_email(emails, user.get('id'), user.get('email'))
        return emails

    @staticmethod
    def _email_for_user(emails, user_id):
        email = emails.get(user_id) or ''
        if email or user_id in (None, '', 0):
            return email
        try:
            return emails.get(int(user_id)) or ''
        except (TypeError, ValueError):
            return ''

    @staticmethod
    def shares_from_secret_permissions(rows, emails, groups=None):
        # type: (list, Dict, Optional[Dict]) -> List[RecordShare]
        """Map permission rows to record shares for provisioned emails.

        Group flattening: Keeper record shares are per user, so a group row
        becomes one direct share per member that has a provisioned email.
        - The group link is not kept. Users added to the Delinea group after
          the import get no access, and removing a member does not revoke it.
        - Only direct members are shared. Nested groups are not expanded.
        - A user reached through several rows (directly and via groups) gets
          one share with the highest role: Owner > Edit > View/List.

        Rows with a role outside Owner/Edit/View/List are skipped. This does
        not change the shared-folder membership.
        """
        if not isinstance(rows, list):
            return []
        groups = groups or {}
        grants = {}
        for row in rows:
            if not isinstance(row, dict):
                continue
            flags = ThycoticMixin._secret_role_flags(row.get('secretAccessRoleName') or '')
            if flags is None:
                continue
            user_ids = []
            user_id = row.get('userId') or 0
            group_id = row.get('groupId') or 0
            direct_email = ''
            for key in ('emailAddress', 'userName', 'knownAs'):
                candidate = (row.get(key) or '')
                if isinstance(candidate, str) and '@' in candidate:
                    direct_email = candidate.strip()
                    break
            if user_id:
                user_ids.append(user_id)
            elif direct_email:
                previous = grants.get(direct_email)
                if previous is None:
                    grants[direct_email] = flags
                else:
                    grants[direct_email] = (previous[0] or flags[0], previous[1] or flags[1])
                continue
            elif group_id:
                group = groups.get(group_id) or {}
                if not group:
                    try:
                        group = groups.get(int(group_id)) or {}
                    except (TypeError, ValueError):
                        group = {}
                user_ids.extend(group.get('users') or [])
            for member_id in user_ids:
                email = ThycoticMixin._email_for_user(emails, member_id)
                if not email and direct_email and member_id == user_id:
                    email = direct_email
                if not email:
                    continue
                previous = grants.get(email)
                if previous is None:
                    grants[email] = flags
                else:
                    grants[email] = (previous[0] or flags[0], previous[1] or flags[1])
        return [
            RecordShare(email, can_edit, can_share)
            for email, (can_edit, can_share) in sorted(grants.items())
        ]

    @staticmethod
    def folder_permission_rows(auth, folders, folder_id, cache=None):
        # type: (ThycoticAuth, Dict, int, Optional[FolderPermissionCache]) -> list
        """Permission rows for a secret that inherits, walking up to a folder that has them.

        cache keeps the rows each folder returned, so secrets in the same
        folder do not fetch it again. A failed fetch is not cached.
        A folder that does not inherit stops the walk even when its ACL is
        empty or unreadable, so parent grants are not applied.
        """
        seen = set()
        current = folder_id
        while current and current not in seen:
            seen.add(current)
            folder = folders.get(current) if isinstance(folders, dict) else None
            rows = cache.get(current) if cache is not None else None
            fetch_failed = False
            if rows is None:
                try:
                    rows = auth.thycotic_search_complete(
                        select_api_endpoint(auth, 'folder_permissions', folder_id=current)
                    )
                except Exception as exc:
                    logging.info('folder-permissions %s: %s', current, exc)
                    rows = []
                    fetch_failed = True
                else:
                    if isinstance(rows, list):
                        if cache is not None:
                            rows = cache.put(current, rows)
                    else:
                        logging.warning('Unexpected non-list folder-permissions for %s', current)
                        rows = []
                        fetch_failed = True
            if isinstance(rows, list) and rows:
                return rows
            custom_acl = isinstance(folder, dict) and folder.get('inheritPermissions') is False
            if custom_acl or fetch_failed:
                return []
            parent = folder.get('parentFolderId') if isinstance(folder, dict) else 0
            if not parent or parent == current:
                break
            current = parent
        return []

    @staticmethod
    def all_secret_permission_rows(auth):
        # type: (ThycoticAuth) -> Optional[Dict[Any, list]]
        """Every secret-permission row from one paged search, grouped by secretId.

        Returns None when the search fails or returns nothing, so callers fall
        back to one secret-permissions request per secret.
        """
        try:
            rows = auth.thycotic_search_complete(select_api_endpoint(auth, 'secret_permissions'))
        except Exception as exc:
            logging.warning('Bulk secret-permissions failed, loading them per secret: %s', exc)
            return None
        by_secret = {}  # type: Dict[Any, list]
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, dict) and row.get('secretId'):
                by_secret.setdefault(row['secretId'], []).append(row)
        if not by_secret:
            logging.info('Bulk secret-permissions returned no rows, loading them per secret')
            return None
        return by_secret

    @staticmethod
    def permission_rows_for_secret(auth, folders, secret, folder_cache=None, secret_permissions=None):
        # type: (ThycoticAuth, Dict, dict, Optional[Dict], Optional[Dict[Any, list]]) -> list
        """Rows that name who can open this secret.

        Secret Server reports inherit via ``enableInheritPermissions`` on the
        secret record (older fields also accepted). A missing flag means the
        secret does not inherit. A secret that inherits prefers the folder's
        secret roles. An empty or unreadable secret ACL is not replaced with
        the broader folder ACL.

        secret_permissions is the result of all_secret_permission_rows. When
        given, it replaces the per-secret secret-permissions request.
        """
        folder_id = secret.get('folderId') if isinstance(secret, dict) else None
        secret_id = secret.get('id') if isinstance(secret, dict) else None
        # Classic import: a missing flag must not widen access to the folder ACL.
        inherits = isinstance(secret, dict) and parse_secret_inherit_permissions(secret, default=False)

        if inherits:
            rows = ThycoticMixin.folder_permission_rows(auth, folders, folder_id, folder_cache)
            if rows:
                return rows
            return ThycoticMixin._secret_permission_rows(auth, secret_id, secret_permissions)
        return ThycoticMixin._secret_permission_rows(auth, secret_id, secret_permissions)

    @staticmethod
    def _secret_permission_rows(auth, secret_id, secret_permissions=None, unreadable_ids=None):
        # type: (ThycoticAuth, Any, Optional[Dict[Any, list]], Optional[Set[Any]]) -> list
        """Secret-permission rows for one secret, from the bulk result when available.

        When *unreadable_ids* is provided, failed or non-list responses record
        *secret_id* in that set instead of masquerading as an empty ACL.
        """
        rows, _failed = ThycoticMixin._secret_permission_rows_status(
            auth, secret_id, secret_permissions, unreadable_ids
        )
        return rows

    @staticmethod
    def _secret_permission_rows_status(auth, secret_id, secret_permissions=None, unreadable_ids=None):
        # type: (ThycoticAuth, Any, Optional[Dict[Any, list]], Optional[Set[Any]]) -> Tuple[list, bool]
        """Return ``(rows, read_failed)`` for one secret's permission rows."""
        if not secret_id:
            return [], False
        if secret_permissions is not None:
            if secret_id not in secret_permissions:
                # all_secret_permission_rows returns None if the bulk fetch failed
                # or was empty, so an absent key means zero direct rows.
                return [], False
            rows = secret_permissions.get(secret_id)
            if not isinstance(rows, list):
                if unreadable_ids is not None:
                    unreadable_ids.add(secret_id)
                return [], True
            return list(rows), False
        try:
            rows = auth.thycotic_search_complete(
                select_api_endpoint(auth, 'secret_permissions', secret_id=secret_id)
            )
        except Exception as exc:
            logging.warning('secret-permissions %s: %s', secret_id, exc)
            if unreadable_ids is not None:
                unreadable_ids.add(secret_id)
            return [], True
        if not isinstance(rows, list):
            logging.warning('Unexpected non-list secret-permissions for %s', secret_id)
            if unreadable_ids is not None:
                unreadable_ids.add(secret_id)
            return [], True
        return rows, False

    @staticmethod
    def _load_secret_permissions(auth, folders, folder_cache, secret_permissions, secret):
        # type: (ThycoticAuth, Dict, FolderPermissionCache, Optional[Dict[Any, list]], dict) -> Tuple[list, Optional[Exception]]
        """Worker task: (rows, None) on success, ([], error) on failure. Never raises."""
        try:
            rows = ThycoticMixin.permission_rows_for_secret(
                auth, folders, secret, folder_cache, secret_permissions)
            return rows, None
        except Exception as exc:
            return [], exc

    @staticmethod
    def secret_share_workers(value):
        # type: (Any) -> int
        """Worker count for loading secret permissions: default 4, clamped to 1..16."""
        if value is None:
            return DEFAULT_SECRET_SHARE_WORKERS
        try:
            return min(max(int(value), 1), MAX_SECRET_SHARE_WORKERS)
        except (TypeError, ValueError):
            return DEFAULT_SECRET_SHARE_WORKERS

    @staticmethod
    def _fetch_in_order(fetch, items, workers):
        # type: (Callable[[Any], Any], Iterable[Any], int) -> Iterable[Tuple[Any, Any]]
        """Yield (item, fetch(item)) in input order, with at most `workers` fetches running.

        fetch must not raise. At most workers * 2 fetches are queued, so memory
        stays bounded. With one worker everything runs on the calling thread.
        If the caller stops early, queued fetches are cancelled and only the
        running ones are waited for.
        """
        if workers <= 1:
            for item in items:
                yield item, fetch(item)
            return
        executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix='thycotic-shares')
        items = iter(items)
        pending = deque()
        try:
            for item in items:
                pending.append((item, executor.submit(fetch, item)))
                if len(pending) >= workers * 2:
                    break
            while pending:
                item, future = pending.popleft()
                result = future.result()
                for next_item in items:
                    pending.append((next_item, executor.submit(fetch, next_item)))
                    break
                yield item, result
        finally:
            for _item, future in pending:
                future.cancel()
            executor.shutdown(wait=True)

    @staticmethod
    def _warn_unmapped_roles(title, secret_id, rows):
        # type: (str, Any, list) -> bool
        """Log the roles on this secret that have no Keeper equivalent. True if any were found."""
        roles = sorted({
            (item.get('secretAccessRoleName') or '').strip() or '(unnamed)'
            for item in rows or []
            if isinstance(item, dict) and ThycoticMixin._secret_role_flags(item.get('secretAccessRoleName')) is None
        })
        if roles:
            logging.warning(
                'Secret "%s" (%s): role(s) %s cannot be mapped to Keeper permissions; '
                'those users and groups were not shared, share them manually',
                title, secret_id, ', '.join(roles))
        return bool(roles)

    @staticmethod
    def _secret_folder_path(folders, folder_id):
        # type: (Optional[Dict], Any) -> str
        """Delinea folder path for folder_id, whether the folder map is keyed by int or str."""
        if not isinstance(folders, dict):
            return ''
        folder = folders.get(folder_id)
        if not isinstance(folder, dict):
            try:
                folder = folders.get(int(folder_id))
            except (TypeError, ValueError):
                folder = None
        return (folder.get('folderPath') or '') if isinstance(folder, dict) else ''

    @staticmethod
    def _secret_share_record(title, folder_path, shares):
        # type: (str, str, List[RecordShare]) -> Record
        record = Record()
        record.title = title
        if folder_path:
            record_folder = Folder()
            record_folder.path = folder_path
            record.folders = [record_folder]
        record.shares = shares
        return record

    @staticmethod
    def iter_secret_shares(auth, folders, workers=None):
        # type: (ThycoticAuth, Optional[Dict], Optional[int]) -> Iterable[Record]
        """Yield one record per secret with the users who can open it.

        A secret that inherits uses its folder's secret roles. A missing
        inherit flag does not inherit. Any other secret uses
        GET /v1/secret-permissions. An empty or unreadable secret ACL is not
        replaced with the folder secret roles. apply-membership grants the
        resulting shares onto the Keeper record. Folder membership is not changed.

        Secret permissions come from one bulk search when the server allows
        it, otherwise one request per secret. Secret reads run on a small
        worker pool (`workers`, default 4, 1 = sequential); records are
        yielded in lookup order. Group lookup and record building stay on the
        calling thread.

        A secret whose fetch fails is logged and skipped. The rest still load.
        """
        emails = ThycoticMixin.provisioned_emails(auth)
        groups = None
        try:
            secrets = auth.thycotic_search(
                select_api_endpoint(auth, 'secrets_search', include_restricted=True)
            ) or []
        except Exception as exc:
            logging.warning('secret search for permissions: %s', exc)
            return
        if not isinstance(secrets, list):
            secrets = []
        folders = folders or {}
        valid_secrets = [row for row in secrets if isinstance(row, dict) and isinstance(row.get('id'), int)]
        written = 0
        seen = 0
        unmapped = 0
        failed = 0
        custom_role_secrets = 0
        folder_cache = FolderPermissionCache()
        secret_permissions = ThycoticMixin.all_secret_permission_rows(auth) if valid_secrets else None
        workers = min(ThycoticMixin.secret_share_workers(workers), max(len(valid_secrets), 1))
        logging.info('Loading secret permissions for %d secrets (%d worker(s))', len(valid_secrets), workers)

        fetch = functools.partial(ThycoticMixin._load_secret_permissions, auth, folders, folder_cache, secret_permissions)
        for secret, (perm_rows, error) in ThycoticMixin._fetch_in_order(fetch, valid_secrets, workers):
            secret_id = secret.get('id')
            if error is not None:
                logging.warning('Secret %s permissions skipped: %s', secret_id, error)
                failed += 1
                continue
            if secret is None:
                continue
            seen += 1
            title = secret.get('name') or ''
            if not title:
                logging.warning('Secret %s has no name in /v2/secrets response, skipping', secret_id)
                continue
            if ThycoticMixin._warn_unmapped_roles(title, secret_id, perm_rows):
                custom_role_secrets += 1
            if groups is None and any(isinstance(item, dict) and item.get('groupId') for item in perm_rows or []):
                groups = ThycoticMixin.get_group_lookup(auth) or {}
            shares = ThycoticMixin.shares_from_secret_permissions(perm_rows, emails, groups)
            if not shares:
                if perm_rows:
                    unmapped += 1
                continue
            written += 1
            yield ThycoticMixin._secret_share_record(
                title, ThycoticMixin._secret_folder_path(folders, secret.get('folderId')), shares)
        logging.info('Loaded secret permissions for %d secrets', written)
        if failed:
            logging.warning('%d secret(s) were skipped because their permissions could not be fetched.', failed)
        if custom_role_secrets:
            logging.warning('%d secret(s) have custom roles that were not shared; see the warnings above.',
                            custom_role_secrets)
        if written == 0:
            logging.warning(
                'No secret permission lists downloaded (%d secrets, %d had permission rows that matched '
                'no provisioned Keeper user).',
                seen, unmapped)


def parse_thycotic_import_target(filename):
    """Return (username, base_url) for an import --format=thycotic target.

    user@https://host/ must not be prefixed with another scheme. Doing so
    sends the token request to a host named https.
    """
    filename = (filename or '').strip()
    try:
        if secret_server_url_scheme(filename):
            return '', require_https_secret_server_url(filename)
    except ValueError as e:
        logging.warning('%s', e)
        return None
    username, sep, host = filename.partition('@')
    if not sep or not host.strip():
        return None
    try:
        host = ThycoticMixin.url_from_tenant(host.strip())
    except ValueError as e:
        logging.warning('%s', e)
        return None
    if not host:
        return None
    return username, host

# Team create and member-add requests carry encrypted keys, so each execute payload stays small.
_TEAM_BATCH_SIZE = 25

@dataclass
class TeamMemberCounts:
    """Import summary of how members were applied to one Keeper team."""
    added: int = 0
    queued: int = 0
    already: int = 0
    missing: int = 0
    failed: int = 0

class ThycoticImporter(BaseImporter, ThycoticMixin):
    # Same end-of-import terminal summary CyberArk prints (Import finished, skipped rows).
    verbose_import_summary = True

    def __init__(self):
        super().__init__()
        self._last_keep_alive = int(datetime.datetime.utcnow().timestamp())
        self._keep_alive_period = 30 * 60
        self._nsf_team_cache = {}  # type: Dict[str, Optional[str]]
        self._nsf_folder_permission_cache = {}  # type: Dict[int, list]

    def support_folder_filter(self):
        return True

    def support_add_users(self):
        return True

    def support_add_teams(self):
        return True

    @staticmethod
    def pop_field(fields, key):  # type: (Dict[str, Dict[str, str]], str) -> Tuple[str, Optional[Dict[str, str]]]
        field = fields.pop(key, None)
        value = field.get('itemValue', '') if isinstance(field, dict) else ''
        return str(value), field

    @staticmethod
    def pop_field_value(fields, key):  # type: (Dict[str, Dict[str, str]], str) -> str
        return ThycoticImporter.pop_field(fields, key)[0]

    @staticmethod
    def request_totp():
        return input('Enter TOTP code: '.rjust(25))

    def _send_keep_alive_if_needed(self, params):   # type: (KeeperParams) -> None
        if isinstance(params, KeeperParams):
            now = int(datetime.datetime.utcnow().timestamp())
            if (now - self._last_keep_alive) > self._keep_alive_period:
                self._last_keep_alive = now
                try:
                    api.send_keepalive(params)
                except:
                    pass

    @staticmethod
    def _user_field(user, key):  # type: (dict, str) -> str
        return str(user.get(key) or '').strip()

    @staticmethod
    def _extract_user_email(user):
        """Return the user's emailAddress, or an empty string.

        The list payload uses emailAddress. Other casings of the key are
        accepted too. An empty value does not hide another key.
        """
        if not isinstance(user, dict):
            return ''
        value = user.get('emailAddress')
        if isinstance(value, str) and value.strip():
            return value.strip()
        for key, value in user.items():
            if str(key).casefold() == 'emailaddress' and isinstance(value, str) and value.strip():
                return value.strip()
        return ''

    def _prepare_thycotic_users(self, auth, quiet=False):  # type: (ThycoticAuth, bool) -> List[dict]
        """Fetch Delinea users that have an email address, including inactive users.

        Application accounts are omitted.
        When the user list has no email, the user detail endpoint is tried once.
        quiet suppresses the summary line used while resolving group members.
        """
        all_users = auth.thycotic_search(
            select_api_endpoint(auth, 'users', include_inactive=True)
        )
        result = []
        skipped_application = 0
        skipped_no_email = 0
        for user in all_users or []:
            if not isinstance(user, dict):
                continue
            if user.get('isApplicationAccount') is True:
                skipped_application += 1
                continue
            email = self._extract_user_email(user)
            user_id = user.get('id')
            source = user
            if not email and user_id not in (None, ''):
                try:
                    detail = auth.thycotic_entity(
                        select_api_endpoint(auth, 'user', id=user_id)
                    )
                except Exception as exc:
                    logging.warning('Thycotic user %s: %s', user_id, exc)
                    detail = None
                if isinstance(detail, dict):
                    if detail.get('isApplicationAccount') is True:
                        skipped_application += 1
                        continue
                    email = self._extract_user_email(detail)
                    source = detail
            if not email:
                skipped_no_email += 1
                continue
            username = str(source.get('userName') or user.get('userName') or '').strip()
            display = str(source.get('displayName') or user.get('displayName') or '').strip()
            result.append({
                'id': user_id,
                'username': username,
                'name': display or username or email,
                'email': email,
            })
        if skipped_application:
            logging.info('Skipped %d Thycotic application account(s)', skipped_application)
        if skipped_no_email:
            logging.info('Skipped %d Thycotic user(s) with no email address', skipped_no_email)
        logging.info('Found %d Thycotic user(s) with an email address', len(result))
        return result

    def _load_existing_keeper_users(self, params):  # type: (KeeperParams) -> list
        try:
            if not getattr(params, 'enterprise', None):
                api.query_enterprise(params)
            enterprise_data = getattr(params, 'enterprise', None)
            if not isinstance(enterprise_data, dict):
                raise ValueError('enterprise data is unavailable')
            return [
                {
                    'email': self._user_field(user, 'email') or self._user_field(user, 'username'),
                    'status': user.get('status') or 'active',
                }
                for user in enterprise_data.get('users') or []
                if isinstance(user, dict)
            ]
        except Exception as e:
            logging.warning('Failed to load existing Keeper users: %s', e)
            return []

    def _create_keeper_user(self, params, email, name):
        # type: (KeeperParams, str, str) -> Optional[str]
        """Pre-activate one Keeper user."""
        from ...commands.enterprise_create_user import CreateEnterpriseUserCommand
        try:
            creator = CreateEnterpriseUserCommand()
            return creator.execute(params, email=email, name=name)
        except Exception as e:
            logging.warning('Could not create enterprise user "%s": %s', email, e)
            return None

    @staticmethod
    def _user_outcome(user, flag, **extra):  # type: (dict, str, ...) -> dict
        """One line of the user report."""
        item = {
            'username': str(user.get('username') or ''),
            'email': ThycoticImporter._user_field(user, 'email'),
            'flag': flag,
        }
        item.update(extra)
        return item

    def _create_enterprise_users(self, params, thycotic_users):
        # type: (KeeperParams, List[dict]) -> dict
        seen = set()
        outcomes = []
        existing_users = self._load_existing_keeper_users(params)
        existing_by_email = {}
        for existing in existing_users:
            key = (existing.get('email') or '').strip().casefold()
            if key and key not in existing_by_email:
                existing_by_email[key] = existing
        is_valid_email = re.compile(EMAIL_PATTERN).match
        for user in thycotic_users or []:
            if not isinstance(user, dict):
                continue
            email = self._user_field(user, 'email')
            email_key = email.casefold()
            if email_key in seen:
                continue
            user_exist = existing_by_email.get(email_key)
            if user_exist:
                seen.add(email_key)
                status = user_exist.get('status') or 'active'
                outcomes.append(self._user_outcome(user, 'existing', status=status))
            elif is_valid_email(email):
                seen.add(email_key)
                name = self._user_field(user, 'name') or self._user_field(user, 'username') or email
                created = self._create_keeper_user(params, email, name)
                if created:
                    outcomes.append(self._user_outcome(user, 'created'))
                else:
                    outcomes.append(self._user_outcome(user, 'failed', reason='user was not created'))
            else:
                outcomes.append(self._user_outcome(user, 'skipped', reason='invalid email'))
        return {'users': outcomes}

    def _print_thycotic_user_report(self, report):  # type: (dict) -> None
        users = report.get('users') or []
        counts = {'created': 0, 'existing': 0, 'skipped': 0, 'failed': 0}
        for user in users:
            flag = str((user or {}).get('flag') or 'skipped')
            if flag in counts:
                counts[flag] += 1
        logging.info(
            'Thycotic users: created %d, existing %d, skipped %d, failed %d',
            counts['created'], counts['existing'], counts['skipped'], counts['failed'],
        )
        for user in users:
            if not isinstance(user, dict):
                continue
            flag = str(user.get('flag') or 'skipped')
            label = user.get('email') or user.get('username') or '(no email)'
            detail = user.get('reason') or ''
            if not detail and flag == 'existing' and user.get('status'):
                detail = str(user.get('status'))
            suffix = ' ({0})'.format(detail) if detail else ''
            logging.info('[%s] %s%s', flag, label, suffix)

    def preview_users(self, auth):
        # type: (ThycoticAuth) -> None
        """Fetch Delinea users and print them. Does not create Keeper users."""
        self._preview_thycotic_users(auth)

    def _preview_thycotic_users(self, auth):
        # type: (ThycoticAuth) -> None
        """Fetch Delinea users and print them. Does not create Keeper users."""
        logging.info('Dry run: fetching Thycotic users (no Keeper users will be created)...')
        try:
            thycotic_users = self._prepare_thycotic_users(auth)
        except Exception as e:
            logging.warning('Failed to fetch Thycotic users: %s', e)
            return
        if not thycotic_users:
            logging.info('No Thycotic users are available to migrate.')
            return
        rows = [
            {
                'Username': user.get('username') or '',
                'Email': user.get('email') or '',
                'Name': user.get('name') or '',
            }
            for user in thycotic_users
        ]
        logging.info(f'Thycotic users available to migrate ({len(rows)}):')
        logging.info(tabulate(rows, headers='keys'))

    def migrate_users(self, auth, params):
        # type: (ThycoticAuth, KeeperParams) -> None
        """Provision Delinea users as pre-activated Keeper users, then continue the import."""
        self._migrate_thycotic_users(auth, params)

    def _migrate_thycotic_users(self, auth, params):
        # type: (ThycoticAuth, KeeperParams) -> None
        """Provision Delinea users as pre-activated Keeper users, then continue the import.

        A user-fetch failure does not abort secret migration.
        """
        logging.info('Migrating Thycotic users to Keeper')
        try:
            thycotic_users = self._prepare_thycotic_users(auth)
        except Exception as e:
            logging.warning('Failed to fetch Thycotic users: %s', e)
            logging.warning('Continuing import without creating Keeper users.')
            return
        self._create_enterprise_users(params, thycotic_users)

    def _load_thycotic_groups(self, auth):  # type: (ThycoticAuth) -> list
        return auth.thycotic_search(select_api_endpoint(auth, 'groups'))

    def _load_thycotic_user_email_lookup(self, auth):  # type: (ThycoticAuth) -> Dict[int, str]
        """Map Thycotic user ids to emails. A user-fetch failure continues with no emails."""
        try:
            users = self._prepare_thycotic_users(auth, quiet=True)
        except Exception as e:
            logging.warning('Failed to fetch Thycotic users for group membership: %s', e)
            users = []
        email_by_id = {}
        for user in users or []:
            if not isinstance(user, dict):
                continue
            user_id = user.get('id')
            email = str(user.get('email') or '').strip()
            if isinstance(user_id, int) and user_id > 0 and email:
                email_by_id[user_id] = email
        return email_by_id

    @staticmethod
    def _select_thycotic_groups(groups):  # type: (list) -> Tuple[List[dict], int, int]
        """Keep enabled groups with an int id and a non-blank name, and count the skips."""
        included = []
        skipped_disabled = 0
        skipped_unnamed = 0
        for group in groups or []:
            if not isinstance(group, dict):
                continue
            if group.get('enabled') is False:
                skipped_disabled += 1
                continue
            group_id = group.get('id')
            name = str(group.get('name') or '').strip()
            if not isinstance(group_id, int) or not name:
                skipped_unnamed += 1
                continue
            included.append({
                'id': group_id,
                'name': name,
                'member_count': group.get('memberCount'),
            })
        return included, skipped_disabled, skipped_unnamed

    @staticmethod
    def _fetch_thycotic_group_member_ids(auth, group_id, name, member_count):
        # type: (ThycoticAuth, int, str, Any) -> List
        """Return direct member user ids. A failed member fetch aborts preparation."""
        user_ids = []
        if (member_count or 0) > 0:
            try:
                member_rs = auth.thycotic_search(
                    select_api_endpoint(auth, 'group_users', id=group_id)
                )
            except Exception as e:
                raise Exception(
                    f'Failed to fetch members of Thycotic group "{name}": {e}'
                ) from e
            for member in member_rs or []:
                if not isinstance(member, dict):
                    continue
                user_ids.append(member.get('userId'))
        return user_ids

    @staticmethod
    def _map_thycotic_group_member_emails(name, user_ids, email_by_id):
        # type: (str, list, Dict[int, str]) -> List[str]
        member_emails = {}
        unresolved = 0
        for user_id in user_ids:
            email = email_by_id.get(user_id) or ''
            if not email:
                unresolved += 1
                continue
            member_emails.setdefault(email.casefold(), email)
        if unresolved:
            logging.info(
                'Group "%s": %d member(s) have no email address and will not be added',
                name, unresolved,
            )
        return [member_emails[key] for key in sorted(member_emails)]

    def _assemble_thycotic_group_results(self, lookup, email_by_id, skipped_disabled, skipped_unnamed):
        # type: (Dict[int, Dict], Dict[int, str], int, int) -> List[dict]
        result = []
        for group_id, entry in lookup.items():
            result.append({
                'id': group_id,
                'name': entry['name'],
                'members': self._map_thycotic_group_member_emails(
                    entry['name'], entry['users'], email_by_id,
                ),
            })
        if skipped_disabled:
            logging.info('Skipped %d disabled Thycotic group(s)', skipped_disabled)
        if skipped_unnamed:
            logging.info('Skipped %d Thycotic group(s) with no name', skipped_unnamed)
        logging.info(f'Found {len(result)} Thycotic group(s)')
        return result

    def _prepare_thycotic_groups(self, auth):  # type: (ThycoticAuth) -> List[dict]
        """Fetch enabled Delinea groups and their direct user members.
        Disabled groups are omitted. A failed member fetch aborts preparation
        so Keeper teams are not created from an incomplete member list.
        """
        groups = self._load_thycotic_groups(auth)
        email_by_id = self._load_thycotic_user_email_lookup(auth)
        included, skipped_disabled, skipped_unnamed = self._select_thycotic_groups(groups)
        lookup = {}  # type: Dict[int, Dict]
        for group in included:
            lookup[group['id']] = {
                'name': group['name'],
                'users': self._fetch_thycotic_group_member_ids(
                    auth, group['id'], group['name'], group['member_count'],
                ),
            }
        return self._assemble_thycotic_group_results(
            lookup, email_by_id, skipped_disabled, skipped_unnamed,
        )

    def _load_existing_keeper_teams(self, params):
        # type: (KeeperParams) -> Tuple[Dict[str, dict], Dict[str, set], str]
        """Return teams keyed by exact stripped name, member user ids keyed by team uid, and an error string."""
        try:
            api.query_enterprise(params)
        except Exception as e:
            if not isinstance(getattr(params, 'enterprise', None), dict):
                logging.warning('Error loading existing Keeper teams: %s', e)
                return {}, {}, 'Failed to load existing Keeper teams'
            logging.warning('Could not refresh Keeper teams: %s', e)
        enterprise_data = getattr(params, 'enterprise', None)
        if not isinstance(enterprise_data, dict):
            return {}, {}, 'Failed to load existing Keeper teams'

        teams = {}
        for source in ('queued_teams', 'teams'):
            for team in enterprise_data.get(source) or []:
                if not isinstance(team, dict) or not team.get('team_uid'):
                    continue
                name = str(team.get('name') or '').strip()
                if name:
                    teams[name] = team

        members = {}  # type: Dict[str, set]
        for team_user in enterprise_data.get('team_users') or []:
            if not isinstance(team_user, dict):
                continue
            team_uid = team_user.get('team_uid')
            user_id = team_user.get('enterprise_user_id')
            if team_uid and user_id:
                members.setdefault(team_uid, set()).add(user_id)
        for queued in enterprise_data.get('queued_team_users') or []:
            if not isinstance(queued, dict):
                continue
            team_uid = queued.get('team_uid')
            if not team_uid:
                continue
            for user_id in queued.get('users') or []:
                if user_id:
                    members.setdefault(team_uid, set()).add(user_id)
        return teams, members, ''

    def _resolve_root_node_id(self, params):  # type: (KeeperParams) -> Optional[int]
        from ...commands.enterprise_common import EnterpriseCommand
        try:
            root_nodes = list(EnterpriseCommand.get_user_root_nodes(params))
        except Exception as e:
            logging.warning('Failed to resolve the Keeper root node: %s', e)
            return None
        if not root_nodes:
            logging.warning('No Keeper root node is available for new teams')
            return None
        return root_nodes[0]

    def _build_team_add_request(self, params, name, node_id):
        # type: (KeeperParams, str, int) -> Tuple[dict, bytes]
        """Build a team_add request in the same shape as enterprise-team --add."""
        from ...commands.helpers.team import build_team_add_request
        return build_team_add_request(params, name, node_id)

    def _load_team_key(self, params, team_uid):  # type: (KeeperParams, str) -> Optional[bytes]
        try:
            api.load_team_keys(params, [team_uid])
        except Exception as e:
            logging.warning('Failed to load the key for Keeper team %s: %s', team_uid, e)
            return None
        keys = (getattr(params, 'key_cache', None) or {}).get(team_uid)
        return getattr(keys, 'aes', None) or None

    def _add_team_members(self, params, team_uid, team_name, team_key, emails, already_member_ids, is_real_team):
        # type: (KeeperParams, str, str, Optional[bytes], List[str], set, bool) -> TeamMemberCounts
        """Add Keeper users to a team. Active users of a real team are keyed; everyone else is queued."""
        from ...commands.enterprise import EnterpriseTeamCommand

        users_by_email = {}
        for user in ((getattr(params, 'enterprise', None) or {}).get('users') or []):
            if not isinstance(user, dict):
                continue
            email = str(user.get('username') or user.get('email') or '').strip()
            if email and user.get('enterprise_user_id'):
                users_by_email.setdefault(email.casefold(), user)

        already = set(already_member_ids or [])
        active_users = []
        queued_users = []
        missing = []
        already_count = 0
        for email in emails or []:
            if not isinstance(email, str) or not email.strip():
                continue
            user = users_by_email.get(email.strip().casefold())
            if not user:
                missing.append(email.strip())
                continue
            user_id = user.get('enterprise_user_id')
            if user_id in already:
                already_count += 1
                continue
            already.add(user_id)
            if is_real_team and user.get('status') == 'active':
                active_users.append(user)
            else:
                queued_users.append(user)

        if missing:
            logging.warning(
                'Team "%s": skipped %d member(s) who are not Keeper users',
                team_name, len(missing),
            )

        if active_users and not team_key:
            team_key = self._load_team_key(params, team_uid)
        failed = 0
        if active_users and not team_key:
            logging.warning('Cannot add active members to team "%s": team key is not available', team_name)
            failed += len(active_users)
            active_users = []

        all_requests = []
        for user in queued_users:
            all_requests.append({
                'command': 'team_queue_user',
                'team_uid': team_uid,
                'enterprise_user_id': user.get('enterprise_user_id'),
            })
        for user in active_users:
            request = EnterpriseTeamCommand._create_add_user_request(params, team_uid, team_key, user, '')
            if request:
                all_requests.append(request)
            else:
                failed += 1

        added = 0
        queued = 0
        for offset in range(0, len(all_requests), _TEAM_BATCH_SIZE):
            chunk = all_requests[offset:offset + _TEAM_BATCH_SIZE]
            try:
                responses = api.execute_batch(params, chunk) or []
            except Exception as e:
                logging.warning('Failed to add members to Keeper team "%s": %s', team_name, e)
                failed += len(chunk)
                continue
            for index, request in enumerate(chunk):
                response = responses[index] if index < len(responses) else None
                # result "success" with an empty result_code is a completed add or queue.
                succeeded = isinstance(response, dict) and response.get('result') == 'success'
                if succeeded:
                    if request.get('command') == 'team_queue_user':
                        queued += 1
                    else:
                        added += 1
                    continue
                failed += 1
                message = (response or {}).get('message') if isinstance(response, dict) else response
                if request.get('command') == 'team_queue_user':
                    logging.warning('Failed to queue a member on team "%s": %s', team_name, message)
                else:
                    logging.warning('Failed to add a member to team "%s": %s', team_name, message)
        return TeamMemberCounts(
            added=added,
            queued=queued,
            already=already_count,
            missing=len(missing),
            failed=failed,
        )

    def _create_enterprise_teams(self, params, groups):
        # type: (KeeperParams, List[dict]) -> None
        from ...commands.helpers.enterprise import is_valid_name_length
        from ...commands.helpers.team import MissingTeamEncryptionKey

        existing_teams, members_by_team, error = self._load_existing_keeper_teams(params)
        if error:
            logging.warning(error)
            logging.warning('Continuing import without creating Keeper teams.')
            return

        pending = []
        existing = []
        seen = set()
        for group in groups or []:
            if not isinstance(group, dict):
                continue
            name = str(group.get('name') or '').strip()
            # A case-only difference (Test123 vs test123) must still be attempted.
            if not name or name in seen:
                continue
            seen.add(name)
            members = [
                email.strip() for email in (group.get('members') or [])
                if isinstance(email, str) and email.strip()
            ]
            team = existing_teams.get(name)
            if team:
                existing.append((team, members))
                continue
            if not is_valid_name_length(name, 'Team name', 'import'):
                continue
            pending.append((name, members))

        created = []  # type: List[Tuple[str, str, bytes, List[str]]]
        if pending:
            node_id = self._resolve_root_node_id(params)
            tree_key = (getattr(params, 'enterprise', None) or {}).get('unencrypted_tree_key')
            if node_id is None or not tree_key or not getattr(params, 'data_key', None):
                logging.warning('Cannot create Keeper teams: root node or enterprise keys are not available')
            else:
                batch = []
                batch_meta = []
                for name, members in pending:
                    try:
                        request, team_key = self._build_team_add_request(params, name, node_id)
                    except MissingTeamEncryptionKey as e:
                        # The helper rejects every team when these keys are missing.
                        logging.warning('%s', e)
                        batch.clear()
                        batch_meta.clear()
                        break
                    except Exception as e:
                        logging.warning('Could not prepare Keeper team "%s": %s', name, e)
                        continue
                    batch.append(request)
                    batch_meta.append((name, request['team_uid'], team_key, members))
                for offset in range(0, len(batch), _TEAM_BATCH_SIZE):
                    chunk = batch[offset:offset + _TEAM_BATCH_SIZE]
                    chunk_meta = batch_meta[offset:offset + _TEAM_BATCH_SIZE]
                    try:
                        responses = api.execute_batch(params, chunk) or []
                    except Exception as e:
                        logging.warning('Failed to create Keeper teams: %s', e)
                        responses = []
                    for index, meta in enumerate(chunk_meta):
                        name, team_uid, team_key, members = meta
                        response = responses[index] if index < len(responses) else None
                        if isinstance(response, dict) and response.get('result') == 'success':
                            created.append(meta)
                            logging.info('\'%s\' team is created', name)
                        else:
                            message = response.get('message') if isinstance(response, dict) else response
                            logging.warning('\'%s\' team is not created: %s', name, message or 'no response')

        rows = []
        for name, team_uid, team_key, members in created:
            counts = self._add_team_members(
                params, team_uid, name, team_key, members, set(), True)
            rows.append(self._team_result_row(name, 'created', counts))
        for team, members in existing:
            team_uid = team.get('team_uid')
            team_name = team.get('name') or team_uid
            is_real_team = 'restrict_edit' in team
            counts = self._add_team_members(
                params, team_uid, team_name, None, members,
                members_by_team.get(team_uid) or set(), is_real_team)
            rows.append(self._team_result_row(team_name, 'already exists', counts))
        if rows:
            logging.info(tabulate(rows, headers='keys'))

    @staticmethod
    def _team_result_row(name, result, counts):
        # type: (str, str, TeamMemberCounts) -> dict
        return {
            'Team': name,
            'Result': result,
            'Added': counts.added,
            'Queued': counts.queued,
            'Already on team': counts.already,
            'Not in Keeper': counts.missing,
            'Failed': counts.failed,
        }

    def preview_teams(self, auth):
        # type: (ThycoticAuth) -> None
        """Fetch Delinea groups and print them. Does not create Keeper teams."""
        self._preview_thycotic_teams(auth)

    def _preview_thycotic_teams(self, auth):
        # type: (ThycoticAuth) -> None
        """Fetch Delinea groups and print them. Does not create Keeper teams."""
        logging.info('Dry run: fetching Thycotic groups (no Keeper teams will be created)...')
        try:
            groups = self._prepare_thycotic_groups(auth)
        except Exception as e:
            logging.warning('Failed to fetch Thycotic groups: %s', e)
            return
        if not groups:
            logging.info('No Thycotic groups are available to migrate.')
            return
        rows = [
            {
                'Group': group.get('name') or '',
                'Members': ', '.join(group.get('members') or []) or '-',
            }
            for group in groups
        ]
        logging.info(f'Thycotic groups available to migrate ({len(rows)}):')
        logging.info(tabulate(rows, headers='keys'))

    def migrate_teams(self, auth, params):
        # type: (ThycoticAuth, KeeperParams) -> None
        """Create Keeper teams from Delinea groups and add members who already exist in Keeper."""
        self._migrate_thycotic_teams(auth, params)

    def _migrate_thycotic_teams(self, auth, params):
        # type: (ThycoticAuth, KeeperParams) -> None
        """Create Keeper teams from Delinea groups and add members who already exist in Keeper.

        A group-fetch failure does not abort secret migration.
        Run this after user provisioning so newly created users can be added.
        """
        logging.info('Migrating Thycotic groups to Keeper teams...')
        try:
            groups = self._prepare_thycotic_groups(auth)
        except Exception as e:
            logging.warning('Failed to fetch Thycotic groups: %s', e)
            logging.warning('Continuing import without creating Keeper teams.')
            return
        if not groups:
            logging.info('No Thycotic groups are available to migrate.')
            return
        self._create_enterprise_teams(params, groups)

    def _folders_for_selected_secrets(self, auth, folders, secret_ids):
        """Keep the selected secrets' folders and their ancestors.

        ``--secret-ids`` must not create or grant every custom-ACL folder
        in the tenant. The secret payloads are kept so the later load does
        not read them twice.
        """
        wanted = set()
        prefetched = []
        for secret_id in secret_ids:
            result = auth.read_secret(secret_id)
            if result.error is not None or not isinstance(getattr(result, 'secret', None), dict):
                continue
            secret = result.secret
            prefetched.append((secret_id, secret))
            folder_id = secret.get('folderId')
            seen = set()
            while folder_id and folder_id not in seen:
                seen.add(folder_id)
                if folder_id not in folders:
                    break
                wanted.add(folder_id)
                folder_id = folders[folder_id].get('parentFolderId')
        self._prefetched_secrets = prefetched
        return {folder_id: folder for folder_id, folder in folders.items() if folder_id in wanted}

    def do_import(self, filename, **kwargs):
        # type: (ThycoticImporter, str, ...) -> Iterable[Union[Record, SharedFolder]]
        self._nsf_isolated_access = []
        self._nsf_isolated_folders = {}
        self._nsf_used_restricted_paths = set()
        self._nsf_reserved_folder_paths = None
        self._nsf_yielded_restricted = set()
        self._nsf_pending_restricted = []
        self._nsf_unreadable_folders = set()
        self._nsf_unreadable_secrets = set()
        self._nsf_changed_folder_skips = set()
        self._nsf_folder_permission_cache = {}
        try:
            yield from self._do_import_body(filename, **kwargs)
        finally:
            self.print_nsf_isolated_access()

    def _do_import_body(self, filename, **kwargs):
        # type: (ThycoticImporter, str, ...) -> Iterable[Union[Record, SharedFolder]]
        loaded_record_types = {}
        params = kwargs.get('params')
        if isinstance(params, KeeperParams):
            if params.record_type_cache:
                for rts in params.record_type_cache.values():
                    try:
                        rto = json.loads(rts)
                        if '$id' in rto and 'fields' in rto:
                            loaded_record_types[rto['$id']] = rto['fields']
                    except:
                        pass

        parsed = parse_thycotic_import_target(filename)
        if not parsed:
            logging.warning('Thycotic connection parameters:')
            logging.warning('  <Username>@<Secret server host>.')
            logging.warning('  https://<Secret server host>/<Endpoint>. Full URL')
            raise Exception('Import canceled')
        username, host = parsed

        username_prompt = 'Thycotic Username: '.rjust(25)
        if not username:
            username = input(username_prompt)
            if not username:
                raise Exception('Import canceled')
        else:
            print(username_prompt + username)

        password_prompt = 'Thycotic Password: '.rjust(25)
        password = getpass.getpass(prompt=password_prompt, stream=None)
        if not password:
            raise Exception('Import canceled')

        auth = ThycoticAuth(host, checkout_comment=kwargs.get('checkout_comment'))
        auth.proxy = params.rest_context.proxies if params else None
        auth.authenticate(username, password, ThycoticImporter.request_totp)

        # Pre-activate users before secrets are imported so later migration steps
        # can share data to accounts that already exist.
        if kwargs.get('add_users') is True:
            if kwargs.get('dry_run') is True:
                self._preview_thycotic_users(auth)
            else:
                self._migrate_thycotic_users(auth, params)

        # Teams are created after users so members provisioned above can be added.
        if kwargs.get('add_teams') is True:
            if kwargs.get('dry_run') is True:
                self._preview_thycotic_teams(auth)
            else:
                self._migrate_thycotic_teams(auth, params)

        totp_codes = {}
        csv_file = 'secrets-export.csv'
        if not os.path.isfile('secrets-export.csv'):
            home_dir = os.path.expanduser('~/')
            home_dir = os.path.join(home_dir, csv_file)
            if os.path.isfile(home_dir):
                csv_file = home_dir
        if os.path.isfile(csv_file):
            print('"secrets-export.csv" file is detected. ', flush=True, end='')

            try:
                totp_index = -1
                with open(csv_file, "r", encoding='utf-8-sig') as csvfile:
                    reader = csv.reader(csvfile)
                    for row in reader:
                        if row[0] == 'Secret Name':
                            try:
                                totp_index = row.index('TOTP Key')
                            except:
                                pass
                        elif totp_index > 0:
                            if totp_index < len(row) and row[totp_index]:
                                totp_codes[row[0]] = row[totp_index]
            except Exception:
                pass
            print(f'Loaded {len(totp_codes)} code(s)', flush=True)

        self._send_keep_alive_if_needed(params)
        filter_folder = kwargs.get('filter_folder')
        constructed_folders = ThycoticImporter._load_folders(auth)
        picked_folder_ids = None
        if not filter_folder and sys.stdin and sys.stdin.isatty():
            folder_choices = list(constructed_folders.values())
            picked_folders = ThycoticImporter.interactive_folder_picker(folder_choices)
            if picked_folders is not None and picked_folders is not folder_choices:
                picked_folder_ids = list(dict.fromkeys(folder['id'] for folder in picked_folders))

        # Delete the system folder (ID 1)
        if 1 in constructed_folders:
            del constructed_folders[1]
        folders = constructed_folders

        # Fetch folder permissions if needed for NSF
        use_nsf = kwargs.get('use_nsf') or False
        if use_nsf:
            folders_with_perms = ThycoticImporter.get_folders(
                auth, skip_permissions=False, collapse_heuristics=False)
            for folder_id, folder_data in folders_with_perms.items():
                if folder_id in folders:
                    folders[folder_id].update(folder_data)

        # Determine which folders to query
        matched_folder_ids = None
        if filter_folder:
            # Handle --filter-folder argument
            if filter_folder == 'Personal Folders':
                matched_folder_ids = [1]
            else:
                matched_folder_ids = [x['id'] for x in folders.values() if x['folderName'].lower() == filter_folder.lower()]
                if len(matched_folder_ids) == 0:
                    logging.warning('Folder \"%s\" not found', filter_folder)
                    return  # Fail closed: don't import if filter folder not found
        elif picked_folder_ids is not None:
            # Use interactively selected folders
            matched_folder_ids = picked_folder_ids

        # Query secrets with restricted secret support
        if matched_folder_ids:
            # Expand selected folder IDs to include subfolders
            folder_ids = ThycoticImporter.expand_folder_ids(folders, matched_folder_ids)
            folders = {i: x for i, x in folders.items() if i in folder_ids}
            # Use lookup_secret_ids for restricted secret support
            secrets_ids = lookup_secret_ids(auth.thycotic_search, matched_folder_ids, include_restricted=True)
        else:
            # Tenant-wide lookup with restricted secret support
            secrets_ids = lookup_secret_ids(auth.thycotic_search, include_restricted=True)
        # secret_ids arg
        debug_ids = kwargs.get('secret_ids')
        if debug_ids is not None:
          # Convert CLI string input into list
          if isinstance(debug_ids,str):
              debug_ids = debug_ids.replace(' ','').split(',')
          # Handle secret IDs list
          if isinstance(debug_ids,list):
              # Deduplicate
              debug_ids = list(set(debug_ids))
              # Check whether secrets were found in the lookup
              stringified_secrets_ids = [str(x) for x in secrets_ids]
              stringified_debug_ids = [str(x) for x in debug_ids]
              found_secrets = [x for x in stringified_debug_ids if x in stringified_secrets_ids]
              logging.info(f'From the specified {len(debug_ids)} secret IDs, {len(found_secrets)} were found in the secret server lookup.')
              logging.info(', '.join(found_secrets))

              # Replace import list with specified IDs
              secrets_ids = debug_ids
          else:
              # Quit if secret IDs != list
              logging.warning('Invalid input for secret IDs, exiting.')
              return

        self._send_keep_alive_if_needed(params)

        if use_nsf and debug_ids:
            folders = self._folders_for_selected_secrets(auth, folders, secrets_ids)

        if use_nsf:
            nsf_base_parent = ''
            import_into = kwargs.get('import_into') or ''
            if import_into and params is not None:
                from ..nsf_import import find_nsf_child, is_nsf_folder
                if is_nsf_folder(params, import_into):
                    nsf_base_parent = import_into
                else:
                    first_comp = next((c for c in path_components(import_into) if c), '')
                    if first_comp:
                        nsf_base_parent = find_nsf_child(params, first_comp, '') or ''
            ThycoticImporter._rewrite_folder_paths_for_keeper(
                folders, params=params, base_parent_uid=nsf_base_parent,
            )
            self._nsf_reserved_folder_paths = self._collect_reserved_folder_paths(
                folders, params, base_parent_uid=nsf_base_parent,
            )
            self._log_folders_moved_beside_parent(folders)

        # NSF: yield shared folders with NSF ACL before secrets
        users_by_id = {}  # type: Dict[int, Dict]
        groups_by_id = {}  # type: Dict[int, Dict]
        secret_permissions = None
        folder_baselines = {}  # folder_id -> {email: nsf_role}
        if use_nsf:
            users_by_id = ThycoticMixin.get_user_lookup(auth) or {}
            groups_by_id = ThycoticMixin.get_group_lookup(auth) or {}
            yield from self._yield_nsf_shared_folders(auth, folders, users_by_id, groups_by_id, **kwargs)

            # If users_only mode, skip record import
            users_only = kwargs.get('users_only') or False
            if users_only:
                return

            # One bulk permission load and one folder-role cache for every secret.
            secret_permissions = ThycoticMixin.all_secret_permission_rows(auth)

        print(f'Loading {len(secrets_ids)} Records ', flush=True, end='')
        secrets = []
        skipped_secrets = []
        skipped_fields = []
        prefetched = {
            str(secret_id): secret
            for secret_id, secret in getattr(self, '_prefetched_secrets', None) or []
        }
        for secret_id in secrets_ids:
            secret = prefetched.get(str(secret_id))
            if secret is None:
                result = auth.read_secret(secret_id)
                if result.error is not None:
                    skipped_secrets.append({'ID': secret_id, 'Status': result.error.status,
                                            'Message': result.error.message})
                    continue
                secret = result.secret
            secrets.append(secret)
            if len(secrets) % 10 == 9:
                print('.', flush=True, end='')
            if len(secrets) % 100 == 99:
                self._send_keep_alive_if_needed(params)

        self._send_keep_alive_if_needed(params)
        parent_ids = {x.get('parentFolderId') for x in folders.values()}
        secret_folder_ids = {s.get('folderId') for s in secrets}
        # With --secret-ids only some secrets are loaded, so a folder cannot be judged empty from them.
        for folder_id, folder in ({} if debug_ids else folders).items():
            # leaf folders only: parents are re-created from the path
            if folder_id in parent_ids:
                continue
            if folder_id in secret_folder_ids:
                continue
            if folder.get('folderPath'):
                empty = EmptyFolder()
                empty_folder = Folder()
                empty_folder.path = folder['folderPath']
                empty.folders.append(empty_folder)
                yield empty

        for secret in secrets:
            record = Record()
            record.title = secret.get('name', '')
            items = {x['slug']: x for x in secret.get('items', [])}
            folder_id = secret.get('folderId')
            if folder_id in folders:
                folder = folders[folder_id]
                path = folder.get('folderPath', '')
                if path:
                    record.folders = []
                    record_folder = Folder()
                    record_folder.path = path
                    record.folders.append(record_folder)

            template_name = secret.get('secretTemplateName', '')
            template_name = template_name[:32]
            record.type = _detect_record_type(template_name, items, loaded_record_types)

            rt = loaded_record_types.get(record.type, [])

            record.notes = ThycoticImporter.pop_field_value(items, 'notes')

            skip_ssh_key = True
            if record.type in loaded_record_types:
                if any((1 for x in loaded_record_types[record.type] if x['$ref'] == 'keyPair')):
                    skip_ssh_key = False

            secret_id = secret['id']
            if use_nsf and secret_id is not None and self._skip_nsf_secret_if_folder_access_revoked(
                    record, secret, secret_id, folder_id, folders,
                    users_by_id, groups_by_id, secret_permissions,
                    folder_baselines, auth, skipped_secrets, **kwargs):
                continue
            if 'lastPasswordChangeAttempt' in secret:
                try:
                    lm = secret['lastPasswordChangeAttempt']
                    if isinstance(lm, str) and lm.endswith('Z'):
                        lm = lm[:-1]
                        dt = datetime.datetime.fromisoformat(lm)
                        record.last_modified = int(dt.timestamp())
                except:
                    pass
            file_items = [x for x in items.values() if x.get('isFile') is True]
            for item in file_items:
                slug = item['slug']
                item['itemValue'] = ''
                attachment_id = item.get('fileAttachmentId')
                if not attachment_id:
                    continue
                file_name = item.get('filename')
                if not file_name:
                    continue

                if slug in ('private-key', 'public-key') and skip_ssh_key is not True:
                    try:
                        with auth.read_secret_field(secret_id, slug) as rs:
                            if rs.status_code == 200:
                                try:
                                    key_text = rs.content.decode()
                                except:
                                    key_text = ''
                                is_key = SSH_KEY_MIN_LENGTH < len(key_text) < SSH_KEY_MAX_LENGTH
                                if is_key:
                                    item['itemValue'] = key_text
                                else:
                                    if not isinstance(record.attachments, list):
                                        record.attachments = []
                                    attachment = BytesAttachment(file_name, key_text.encode('utf-8'))
                                    record.attachments.append(attachment)
                            else:
                                status, message = auth.response_error(rs)
                                skipped_fields.append({'ID': secret_id, 'Secret': record.title, 'Field': slug,
                                                       'Status': status, 'Message': message})
                    except requests.exceptions.RequestException as e:
                        skipped_fields.append({'ID': secret_id, 'Secret': record.title, 'Field': slug,
                                               'Status': 'N/A', 'Message': str(e)})
                else:
                    if not isinstance(record.attachments, list):
                        record.attachments = []
                    attachment = ThycoticAttachment(auth, secret_id, slug, file_name)
                    record.attachments.append(attachment)
                    del items[slug]

            if 'private-key' in items:
                key_pair_value = record_types.FieldTypes['privateKey'].value.copy()
                key_pair_value['privateKey'], pk_field = ThycoticImporter.pop_field(items, 'private-key')
                key_pair_value['publicKey'] = ThycoticImporter.pop_field_value(items, 'public-key')
                if any(True for x in key_pair_value.values() if x):
                    field_label = pk_field.get('fieldName') or ''
                    field_label = ThycoticImporter.adjust_field_label(record, 'keyPair', field_label, rt)
                    record.fields.append(RecordField('keyPair', field_label, key_pair_value))

            if 'private-key-passphrase' in items:
                passphrase, field = ThycoticImporter.pop_field(items, 'private-key-passphrase')
                if passphrase:
                    if record.type == 'sshKeys' and not record.password:
                        record.password = passphrase
                    else:
                        field_label = field.get('fieldName') or ''
                        field_label = ThycoticImporter.adjust_field_label(record, 'secret', field_label, rt)
                        record.fields.append(RecordField('secret', field_label, passphrase))

            if 'account-number' in items and 'routing-number' in items:
                bank_account = record_types.FieldTypes['bankAccount'].value.copy()
                bank_account['accountType'] = ''
                bank_account['accountNumber'] = ThycoticImporter.pop_field_value(items, 'account-number')
                bank_account['routingNumber'] = ThycoticImporter.pop_field_value(items, 'routing-number')
                field_label = ThycoticImporter.adjust_field_label(record, 'bankAccount', '', rt)
                record.fields.append(RecordField(type='bankAccount', label=field_label, value=bank_account))

            if 'card-number' in items:
                bank_card = record_types.FieldTypes['paymentCard'].value.copy()
                bank_card['cardNumber'] = ThycoticImporter.pop_field_value(items, 'card-number')
                _ = ThycoticImporter.pop_field_value(items, 'card-type')
                exp = ThycoticImporter.pop_field_value(items, 'expiration-date')
                if len(exp) >= 4:
                    month, sep, year = exp.partition('/')
                    if not sep:
                        month = exp[:2]
                        year = exp[2:]
                    if len(month) == 2:
                        pass
                    elif len(month) == 1:
                        month = '0' + month
                    else:
                        month = ''
                    if len(year) == 4:
                        pass
                    elif len(year) == 2:
                        year = '20' + year
                    else:
                        year = ''
                    if month and year:
                        bank_card['cardExpirationDate'] = f'{month}/{year}'
                field_label = ThycoticImporter.adjust_field_label(record, 'paymentCard', '', rt)
                record.fields.append(RecordField(type='paymentCard', label=field_label, value=bank_card))
                name_on_card = ThycoticImporter.pop_field_value(items, 'full-name')
                if name_on_card:
                    record.fields.append(RecordField(type='text', label='cardholderName', value=name_on_card))

            for login_field in ('username', 'client-id'):
                if login_field in items:
                    username, field = ThycoticImporter.pop_field(items, login_field)
                    if username:
                        if record.login:
                            field_label = field.get('fieldName') or ''
                            field_label = ThycoticImporter.adjust_field_label(record, 'login', field_label, rt)
                            record.fields.append(RecordField(type='login', label=field_label, value=username))
                        else:
                            record.login = username

            for password_field in ('password', 'client-secret'):
                if password_field in items:
                    password, field = ThycoticImporter.pop_field(items, password_field)
                    if password:
                        if record.password:
                            field_label = field.get('fieldName') or ''
                            field_label = ThycoticImporter.adjust_field_label(record, 'password', field_label, rt)
                            record.fields.append(RecordField(type='password', label=field_label, value=password))
                        else:
                            record.password = password

            if 'address-1' in items:
                address = record_types.FieldTypes['address'].value.copy()
                address['street1'] = ThycoticImporter.pop_field_value(items, 'address-1')
                address['street2'] = ThycoticImporter.pop_field_value(items, 'address-2')
                addr = ThycoticImporter.pop_field_value(items, 'address-3')
                if addr:
                    city, sep, addr = addr.partition(',')
                    address['city'] = city
                    if sep:
                        addr = addr.strip()
                        state, sep, zip_code = addr.rpartition(',')
                        if not sep:
                            state, sep, zip_code = addr.rpartition(' ')
                        address['state'] = state
                        address['zip'] = zip_code
                field_label = ThycoticImporter.adjust_field_label(record, 'address', '', rt)
                record.fields.append(RecordField(type='address', label=field_label, value=address))

            if 'address1' in items:
                address = record_types.FieldTypes['address'].value.copy()    # type: dict
                address['street1'] = ThycoticImporter.pop_field_value(items, 'address1')
                a2 = ThycoticImporter.pop_field_value(items, 'address2')
                a3 = ThycoticImporter.pop_field_value(items, 'address3')
                if a3:
                    a2 += ' ' + a3
                a2 = a2.strip()
                address['street2'] = a2
                address['city'] = ThycoticImporter.pop_field_value(items, 'city')
                address['state'] = ThycoticImporter.pop_field_value(items, 'state')
                address['zip'] = ThycoticImporter.pop_field_value(items, 'zip')
                address['country'] = ThycoticImporter.pop_field_value(items, 'country')
                if any(True for x in address.values() if x):
                    field_label = ThycoticImporter.adjust_field_label(record, 'address', '', rt)
                    record.fields.append(RecordField(type='address', label=field_label, value=address))

            if 'last-name' in items:
                name = record_types.FieldTypes['name'].value.copy()
                name['last'] = ThycoticImporter.pop_field_value(items, 'last-name')
                name['first'] = ThycoticImporter.pop_field_value(items, 'first-name')
                if any(True for x in name.values() if x):
                    field_label = ThycoticImporter.adjust_field_label(record, 'name', '', rt)
                    record.fields.append(RecordField(type='name', label=field_label, value=name))

            for full_name_field in ('name', 'contact-person'):
                if full_name_field in items:
                    full_name, field = ThycoticImporter.pop_field(items, full_name_field)
                    if full_name:
                        name = vault.TypedField.import_name_field(full_name)
                        if name:
                            field_label = field.get('fieldName') or ''
                            field_label = ThycoticImporter.adjust_field_label(record, 'name', field_label, rt)
                            record.fields.append(RecordField(type='name', label=field_label, value=name))

            for ssn in ('social-security-number', 'ssn'):
                number = ThycoticImporter.pop_field_value(items, ssn)
                if number:
                    record.fields.append(RecordField(type='accountNumber', label='identityNumber', value=number))

            for pin_slug in ('pin', 'pin-code'):
                if pin_slug in items:
                    pin_code, field = ThycoticImporter.pop_field(items, pin_slug)
                    if pin_code:
                        field_label = field.get('fieldName') or ''
                        field_label = ThycoticImporter.adjust_field_label(record, 'pinCode', field_label, rt)
                        record.fields.append(RecordField(type='pinCode', label=field_label, value=pin_code))

            if 'combination' in items and record.type == 'encryptedNotes':
                combination = ThycoticImporter.pop_field_value(items, 'combination')
                if combination:
                    record.fields.append(RecordField(type='note', label='', value=combination))

            for phone_slug in ('contact-number', 'contact-phone', 'work-phone', 'home-phone', 'mobile-phone', 'fax'):
                phone_number, field = ThycoticImporter.pop_field(items, phone_slug)
                if phone_number:
                    phone = vault.TypedField.import_phone_field(phone_number)
                    if phone:
                        if phone_slug.startswith('work'):
                            phone['type'] = 'Work'
                        elif phone_slug.startswith('mobile'):
                            phone['type'] = 'Mobile'
                        elif phone_slug.startswith('home'):
                            phone['type'] = 'Home'
                        field_label = field.get('fieldName') or ''
                        field_label = ThycoticImporter.adjust_field_label(record, 'phone', field_label, rt)
                        record.fields.append(RecordField(type='phone', label=field_label, value=phone))

            for url_slug in ('website', 'blog', 'resource', 'url', 'tenant'):
                url, field = ThycoticImporter.pop_field(items, url_slug)
                if url:
                    field_label = field.get('fieldName') or ''
                    field_label = ThycoticImporter.adjust_field_label(record, 'url', field_label, rt)
                    if not record.login_url and field_label == '':
                        record.login_url = url
                    else:
                        field_label = ThycoticImporter.adjust_field_label(record, 'url', field_label, rt)
                        record.fields.append(RecordField(type='url', label=field_label, value=url))
            for host_slug in ('server', 'host', 'ip-address---host-name'):
                host_address, field = ThycoticImporter.pop_field(items, host_slug)
                port = ThycoticImporter.pop_field_value(items, host_slug)
                if host_address:
                    host = vault.TypedField.import_host_field(host_address)
                    if port:
                        host['port'] = port
                    field_label = field.get('fieldName') or ''
                    field_label = ThycoticImporter.adjust_field_label(record, 'host', field_label, rt)
                    record.fields.append(RecordField(type='host', label=field_label, value=host))

            for num_slug in ('policy-number', 'group-number'):
                if num_slug in items:
                    number, field = ThycoticImporter.pop_field(items, num_slug)
                    if number:
                        field_label = field.get('fieldName') or ''
                        field_label = ThycoticImporter.adjust_field_label(record, 'accountNumber', field_label, rt)
                        record.fields.append(RecordField(type='accountNumber', label=field_label, value=number))

            for email_slug in ('email', 'email-address'):
                if email_slug in items:
                    email, field = ThycoticImporter.pop_field(items, email_slug)
                    if email:
                        field_label = field.get('fieldName') or ''
                        field_label = ThycoticImporter.adjust_field_label(record, 'email', field_label, rt)
                        record.fields.append(RecordField(type='email', label=field_label, value=email))

            for slug in list(items.keys()):
                field_value, field = ThycoticImporter.pop_field(items, slug)
                if not field_value:
                    continue
                is_password = field.get('isPassword') or False
                is_url = field.get('isUrl') or False
                is_note = field.get('isNote') or False

                field_type = 'secret' if is_password else 'url' if is_url else 'note' if is_note else 'text'
                field_label = field.get('fieldName') or ''
                field_label = ThycoticImporter.adjust_field_label(record, field_type, field_label, rt)
                record.fields.append(RecordField(type=field_type, label=field_label, value=field_value))

            if record.title in totp_codes:
                field_value = f'otpauth://totp/?secret={totp_codes[record.title]}'
                field_label = ThycoticImporter.adjust_field_label(record, 'oneTimeCode', '', rt)
                record.fields.append(RecordField(type='oneTimeCode', label=field_label, value=field_value))

            if use_nsf:
                for shared_folder in self.__dict__.pop('_nsf_pending_restricted', []) or []:
                    yield shared_folder

            yield record
        print(' Done', flush=True)
        ThycoticImporter.print_skipped(skipped_secrets, skipped_fields)


    @staticmethod
    def print_skipped(skipped_secrets, skipped_fields):  # type: (List[dict], List[dict]) -> None
        """Print the secrets and fields that could not be read, like the CyberArk import does."""
        if skipped_secrets:
            print(f'\nSkipped {len(skipped_secrets)} Secrets:')
            print(tabulate(skipped_secrets, headers='keys', maxcolwidths=[None, None, 80]), end='\n\n')
        if skipped_fields:
            print(f'\nSkipped {len(skipped_fields)} Fields:')
            print(tabulate(skipped_fields, headers='keys', maxcolwidths=[None, 40, None, None, 80]), end='\n\n')

    def print_nsf_isolated_access(self):
        """List secrets moved to Restricted shared folders for ACL narrowing."""
        rows = getattr(self, '_nsf_isolated_access', None) or []
        if not rows:
            return
        table = [
            {'Secret ID': secret_id, 'Title': title, 'Restricted folder': path}
            for secret_id, title, path in rows
        ]
        print(f'\nNSF ACL: {len(table)} secret(s) moved to Restricted folders '
              f'(folder access would have been wider than the secret ACL):')
        print(tabulate(table, headers='keys', maxcolwidths=[None, 40, 60]), end='\n\n')
        print(f'  {ISOLATED_ACCESS_ACTION}\n')

    def _build_nsf_permission_for_row(
        self,
        perm_row: Dict,
        nsf_role: Optional[str],
        users_by_id: Dict[int, Dict],
        groups_by_id: Dict[int, Dict],
        *,
        folder_path: str,
        params: Any,
        old_domain: Optional[str],
        new_domain: Optional[str],
        context_label: str,
    ) -> Optional[Tuple[Tuple[str, str], Permission]]:
        """Map one Delinea permission row with a resolved *nsf_role* to ``((kind, key), Permission)``."""
        from .pam.parsers import parse_positive_int

        if not nsf_role:
            return None

        user_id = parse_positive_int(perm_row.get('userId'))
        if user_id is not None:
            email = (users_by_id.get(user_id) or {}).get('emailAddress')
            if not email:
                return None
            mapped_email = replace_email_domain(email, old_domain, new_domain)
            perm = Permission()
            perm.name = mapped_email
            perm.role = nsf_role
            return ('user', mapped_email.strip().casefold()), perm

        group_id = parse_positive_int(perm_row.get('groupId'))
        if group_id is None:
            return None
        group = groups_by_id.get(group_id)
        if not group:
            logging.warning('Group %d not found for %s %s permissions', group_id, context_label, folder_path)
            return None
        team_name = (group.get('name') or '').strip()
        if not team_name:
            return None
        perm = Permission()
        perm.name = team_name
        perm.role = nsf_role
        if params is not None:
            team_uid = self._resolve_nsf_team_uid(team_name, params)
            if not team_uid:
                logging.warning(
                    'NSF %s "%s": Keeper team not found for Delinea group "%s" — skipped',
                    context_label, folder_path, team_name)
                return None
            perm.uid = team_uid
        return ('team', team_name.casefold()), perm

    def _build_nsf_folder_permission(
        self,
        perm_row: Dict,
        users_by_id: Dict[int, Dict],
        groups_by_id: Dict[int, Dict],
        *,
        folder_path: str,
        params: Any,
        old_domain: Optional[str],
        new_domain: Optional[str],
    ) -> Optional[Tuple[Tuple[str, str], Permission]]:
        """Map one Delinea folder permission row to ``((kind, key), Permission)``."""
        if not isinstance(perm_row, dict):
            return None
        nsf_role = thycotic_folder_role_to_nsf_role(perm_row.get('folderAccessRoleName'))
        return self._build_nsf_permission_for_row(
            perm_row,
            nsf_role,
            users_by_id,
            groups_by_id,
            folder_path=folder_path,
            params=params,
            old_domain=old_domain,
            new_domain=new_domain,
            context_label='folder',
        )

    def _yield_nsf_shared_folders(self, auth, folders, users_by_id, groups_by_id=None, **kwargs):
        # type: (ThycoticAuth, Dict[int, Dict], Dict[int, Dict], Optional[Dict[int, Dict]], ...) -> Iterable[SharedFolder]
        """Yield NSF SharedFolder objects with NSF role permissions from Delinea folders.

        Folders with inheritPermissions=false are yielded with break_inheritance
        set, so Keeper creates them without copying parent grants.
        """
        old_domain = kwargs.get('old_domain')
        new_domain = kwargs.get('new_domain')
        params = kwargs.get('params')
        groups_by_id = groups_by_id or {}

        for folder_id, folder in folders.items():
            if folder.get('inheritPermissions') is not False:
                continue
            permissions = folder.get('permissions')
            if not isinstance(permissions, list):
                permissions = []

            shared_folder = SharedFolder()
            shared_folder.uid = None
            shared_folder.path = folder['folderPath']
            shared_folder.break_inheritance = True

            if self._folder_acl_is_narrower_than_parent(folders, folder_id):
                logging.info(
                    'Folder "%s" has restricted access vs parent; importing as "%s" with inheritance off',
                    folder.get('delineaFolderPath') or folder.get('folderPath'),
                    folder.get('folderPath'),
                )

            # The same user or team can appear on more than one row. Keep a
            # role that covers every row, so a later View cannot replace Owner.
            chosen = {}  # type: Dict[Tuple[str, str], Permission]
            for row in permissions:
                built = self._build_nsf_folder_permission(
                    row,
                    users_by_id,
                    groups_by_id,
                    folder_path=shared_folder.path,
                    params=params,
                    old_domain=old_domain,
                    new_domain=new_domain,
                )
                if built is None:
                    continue
                key, perm = built
                current = chosen.get(key)
                if current is None:
                    chosen[key] = perm
                    continue
                current.role = merge_nsf_roles(
                    current.role, perm.role) or current.role

            shared_folder.permissions = list(chosen.values())
            # Inherit-break folders must still be declared so Keeper creates
            # them without parent grants, even when the Delinea ACL is empty.
            yield shared_folder

    @staticmethod
    def _map_principals_with_roles(permissions):
        # type: (Optional[list]) -> Dict[Tuple[str, int], Tuple[Optional[str], Optional[str]]]
        """Map each folder principal to its mapped NSF folder and secret role names."""
        from .pam.parsers import parse_positive_int

        principals_with_roles = {}
        if not isinstance(permissions, list):
            return principals_with_roles
        for row in permissions:
            if not isinstance(row, dict):
                continue
            user_id = parse_positive_int(row.get('userId'))
            group_id = parse_positive_int(row.get('groupId'))
            folder_nsf_role = thycotic_folder_role_to_nsf_role(row.get('folderAccessRoleName'))
            secret_nsf_role = thycotic_secret_role_to_nsf_role(row.get('secretAccessRoleName'))
            if user_id is not None:
                key = ('user', user_id)
            elif group_id is not None:
                key = ('group', group_id)
            else:
                continue
            existing = principals_with_roles.get(key)
            if existing is None:
                principals_with_roles[key] = (folder_nsf_role, secret_nsf_role)
            else:
                principals_with_roles[key] = (
                    merge_nsf_roles(existing[0], folder_nsf_role),
                    merge_nsf_roles(existing[1], secret_nsf_role),
                )
        return principals_with_roles

    @staticmethod
    def _role_is_narrower(child_role, parent_role):
        # type: (Optional[str], Optional[str]) -> bool
        """Return True when *child_role* lacks any right granted by *parent_role*."""
        if not parent_role:
            return False
        if not child_role:
            return True
        return merge_nsf_roles(child_role, parent_role) != _normalize_role(child_role)

    @staticmethod
    def _folder_acl_is_narrower_than_parent(folders, folder_id):
        # type: (Dict[int, Dict], Optional[int]) -> bool
        """Return True when this inherit-off folder grants less access than its parent.

        A folder is narrower when:
        - It breaks inheritance (inheritPermissions=False)
        - It has fewer principals or drops a principal from its nearest custom-ACL ancestor
        - A shared principal's mapped NSF folder or secret role lacks rights from the ancestor
        """
        if not isinstance(folders, dict) or not folder_id or folder_id not in folders:
            return False

        folder = folders[folder_id]
        if folder.get('inheritPermissions') is not False:
            return False

        folder_acl = ThycoticImporter._map_principals_with_roles(folder.get('permissions'))
        if not folder_acl:
            return True

        parent_id = folder.get('parentFolderId')
        seen = {folder_id}
        while parent_id and parent_id in folders and parent_id not in seen:
            seen.add(parent_id)
            parent = folders[parent_id]
            if parent.get('inheritPermissions') is False:
                parent_acl = ThycoticImporter._map_principals_with_roles(parent.get('permissions'))
                if parent_acl and len(parent_acl) > len(folder_acl):
                    return True
                for principal, parent_roles in parent_acl.items():
                    if principal not in folder_acl:
                        return True
                    child_roles = folder_acl[principal]
                    if (
                        ThycoticImporter._role_is_narrower(child_roles[0], parent_roles[0])
                        or ThycoticImporter._role_is_narrower(child_roles[1], parent_roles[1])
                    ):
                        return True
                return False
            parent_id = parent.get('parentFolderId')

        return True

    def _log_folders_moved_beside_parent(self, folders):
        # type: (Dict[int, Dict]) -> None
        """Log inherit-off folders whose Keeper path differs from the Delinea path."""
        moved_folders = self._collect_folders_moved_beside_parent(folders)

        if not moved_folders:
            return

        logging.warning(
            'Permission model difference detected: %d folder(s) in Delinea have '
            'more restrictive permissions than their parent(s). '
            'These folders will be imported beside their parent so Keeper inheritance '
            'does not grant parent members access.',
            len(moved_folders)
        )
        self._log_moved_folder_details(moved_folders)

    def _collect_folders_moved_beside_parent(self, folders):
        # type: (Dict[int, Dict]) -> List[Dict]
        """Return inherit-off folders whose Keeper path differs from the Delinea path."""
        moved_folders = []
        for folder_id, folder in folders.items():
            if not self._folder_acl_is_narrower_than_parent(folders, folder_id):
                continue
            delinea_path = folder.get('delineaFolderPath') or folder.get('folderPath')
            keeper_path = folder.get('folderPath')
            if delinea_path == keeper_path:
                continue
            moved_folders.append({
                'delinea_path': delinea_path,
                'keeper_path': keeper_path,
                'folder_id': folder_id,
            })
        return moved_folders

    @staticmethod
    def _log_moved_folder_details(moved_folders):
        # type: (List[Dict]) -> None
        """Log each inherit-off folder and the Keeper path it will use."""
        for moved_folder in moved_folders:
            logging.info(
                'Folder "%s" (ID %d) will be imported as "%s"',
                moved_folder.get('delinea_path'),
                moved_folder.get('folder_id'),
                moved_folder.get('keeper_path'),
            )

    @staticmethod
    def _find_effective_folder(folders, folder_id):
        # type: (Dict[int, Dict], Optional[int]) -> Optional[Dict]
        """Nearest folder (self or ancestor) with ``inheritPermissions is False``."""
        seen = set()
        while folder_id and folder_id in folders and folder_id not in seen:
            seen.add(folder_id)
            folder = folders[folder_id]
            if folder.get('inheritPermissions') is False:
                return folder
            folder_id = folder.get('parentFolderId')
        return None

    @staticmethod
    def _effective_folder_rows(folders, folder_id):
        # type: (Dict[int, Dict], Optional[int]) -> List[Dict]
        """Permission rows of the nearest folder (self or ancestor) that gets NSF grants.

        Folders that inherit in Delinea get no grants of their own and inherit
        the Keeper grants of that ancestor.
        """
        folder = ThycoticImporter._find_effective_folder(folders, folder_id)
        if folder is None:
            return []
        permissions = folder.get('permissions')
        return permissions if isinstance(permissions, list) else []

    def _resolve_nsf_team_uid(self, team_name, params):
        # type: (str, Any) -> Optional[str]
        """Resolve and cache a Keeper team UID for *team_name*."""
        if not team_name or params is None:
            return None
        cache = self.__dict__.setdefault('_nsf_team_cache', {})
        if team_name not in cache:
            from ...nested_share_folder.common import resolve_team_identifier
            resolved = resolve_team_identifier(params, team_name)
            cache[team_name] = resolved[0] if resolved else None
        return cache[team_name]

    def _nsf_team_granted(self, group, params):
        # type: (Dict, Any) -> bool
        """True when a Delinea group resolves to a Keeper team, so its folder grant is applied."""
        if params is None:
            return True
        name = (group.get('name') or '').strip()
        return bool(self._resolve_nsf_team_uid(name, params))

    def _allow_nsf_team(self, params, group):
        # type: (Any, Dict) -> bool
        """Group filter adapter: ``folder_roles_by_email`` calls ``filter(group)``."""
        return self._nsf_team_granted(group, params)

    def _folder_permission_rows_for_folder(self, auth, folder_id):
        # type: (ThycoticAuth, int) -> List[Dict]
        cache = self.__dict__.setdefault('_nsf_folder_permission_cache', {})
        if folder_id in cache:
            return cache[folder_id]
        unreadable = self.__dict__.setdefault('_nsf_unreadable_folders', set())
        if folder_id in unreadable:
            return []
        try:
            rows = auth.thycotic_search_complete(
                select_api_endpoint(auth, 'folder_permissions', folder_id=folder_id)
            )
        except Exception as exc:
            logging.warning('Failed to fetch folder permissions for folder %s: %s', folder_id, exc)
            unreadable.add(folder_id)
            return []
        if not isinstance(rows, list):
            logging.warning('Unexpected non-list folder permissions for folder %s', folder_id)
            unreadable.add(folder_id)
            return []
        unreadable.discard(folder_id)
        cache[folder_id] = rows
        return rows

    def _has_unreadable_folder_permissions(self, folders, folder_id):
        # type: (Dict[int, Dict], Optional[int]) -> bool
        """True when *folder_id* or its effective custom-ACL folder could not be read."""
        if not folder_id or folder_id not in folders:
            return False
        effective_folder = self._find_effective_folder(folders, folder_id)
        unreadable = self.__dict__.get('_nsf_unreadable_folders') or set()
        if effective_folder is not None and effective_folder.get('_permissions_unreadable'):
            return True
        effective_id = effective_folder.get('id') if effective_folder is not None else folder_id
        return effective_id in unreadable or folder_id in unreadable

    def _find_missing_empty_granted_groups(
        self, baseline_rows, secret_rows, groups_lookup, params
    ):
        # type: (List[Dict], List[Dict], Dict[int, Dict], Any) -> List[Tuple[str, str]]
        """Empty Delinea folder groups mapped to Keeper teams omitted from *secret_rows*."""
        from .pam.parsers import parse_positive_int

        secret_group_ids = set()
        for row in secret_rows or []:
            if not isinstance(row, dict):
                continue
            if not thycotic_secret_role_to_nsf_role(row.get('secretAccessRoleName')):
                continue
            group_id = parse_positive_int(row.get('groupId'))
            if group_id is not None:
                secret_group_ids.add(group_id)
        missing = []
        seen = set()
        for row in baseline_rows or []:
            if not isinstance(row, dict):
                continue
            folder_role = thycotic_folder_role_to_nsf_role(row.get('folderAccessRoleName'))
            if not folder_role:
                continue
            group_id = parse_positive_int(row.get('groupId'))
            if group_id is None or group_id in seen or group_id in secret_group_ids:
                continue
            group = groups_lookup.get(group_id)
            if not group:
                continue
            if collect_group_user_ids(groups_lookup, group_id):
                continue
            if not self._nsf_team_granted(group, params):
                continue
            seen.add(group_id)
            label = (group.get('name') or '').strip() or f'group:{group_id}'
            missing.append((label, folder_role))
        return missing

    def _find_downgraded_granted_groups(
        self, baseline_rows, record_rows, groups_lookup, params
    ):
        # type: (List[Dict], List[Dict], Dict[int, Dict], Any) -> List[Tuple[str, str, str]]
        """Granted Keeper teams whose Delinea secret role is lower than their folder role."""
        from .pam.parsers import parse_positive_int

        folder_roles = {}  # type: Dict[int, str]
        for row in baseline_rows or []:
            if not isinstance(row, dict):
                continue
            role = thycotic_folder_role_to_nsf_role(row.get('folderAccessRoleName'))
            group_id = parse_positive_int(row.get('groupId'))
            if role and group_id is not None:
                folder_roles[group_id] = merge_nsf_roles(folder_roles.get(group_id), role) or role
        if not folder_roles:
            return []
        secret_roles = {}  # type: Dict[int, str]
        for row in record_rows or []:
            if not isinstance(row, dict):
                continue
            role = thycotic_secret_role_to_nsf_role(row.get('secretAccessRoleName'))
            group_id = parse_positive_int(row.get('groupId'))
            if role and group_id is not None:
                secret_roles[group_id] = merge_nsf_roles(secret_roles.get(group_id), role) or role
        downgraded = []
        for group_id, folder_role in folder_roles.items():
            secret_role = secret_roles.get(group_id)
            if not secret_role:
                continue
            if merge_nsf_roles(secret_role, folder_role) == _normalize_role(secret_role):
                continue
            group = groups_lookup.get(group_id)
            if not group or not self._nsf_team_granted(group, params):
                continue
            label = (group.get('name') or '').strip() or f'group:{group_id}'
            downgraded.append((label, folder_role, secret_role))
        return downgraded

    def _skip_nsf_secret_if_folder_access_revoked(
        self, record, secret, secret_id, folder_id, folders,
        users_by_id, groups_by_id, secret_permissions,
        folder_baselines, auth, skipped_secrets, **kwargs):
        # type: (Record, Dict, int, Optional[int], Dict[int, Dict], Dict[int, Dict], Dict[int, Dict], Optional[Dict], Dict, ThycoticAuth, List[dict], ...) -> bool
        """Apply NSF ACL, isolate narrowed secrets, and skip when the folder ACL cannot be trusted.

        Returns True when the caller must not migrate this secret.
        """
        applied = self._apply_nsf_secret_acl(
                record, secret, secret_id, folder_id, folders,
                users_by_id, groups_by_id, secret_permissions,
                folder_baselines, auth, **kwargs)
        if applied is not True:
            if applied:
                self.__dict__.setdefault('_nsf_pending_restricted', []).extend(applied)
            return False
        changed_folder_skips = self.__dict__.get('_nsf_changed_folder_skips') or set()
        if secret_id in changed_folder_skips:
            reason = (
                'Folder permissions changed after folder load; secret was not migrated '
                'to avoid granting mismatched folder access.'
            )
        elif self._has_unreadable_folder_permissions(folders, folder_id):
            reason = f'Folder permissions could not be read. {UNREADABLE_ACL_SKIP_REASON}'
        else:
            reason = UNREADABLE_ACL_SKIP_REASON
        logging.warning(
            'Skipping secret id=%s title=%r: %s',
            secret_id, record.title, reason)
        skipped_secrets.append({
            'ID': secret_id,
            'Status': 'Skipped',
            'Message': reason,
        })
        return True

    def _apply_nsf_secret_acl(self, record, secret, secret_id, folder_id, folders,
                              users_by_id, groups_by_id, secret_permissions,
                              folder_baselines, auth, **kwargs):
        # type: (...) -> Union[List[SharedFolder], bool]
        """Apply NSF ACL for one secret; yield Restricted SharedFolders when isolating.

        Folder role comes from folderAccessRoleName of the effective folder ACL.
        Record role comes from secretAccessRoleName: the folder ACL when the
        secret inherits, otherwise the secret-permissions rows. A secret with
        no folder has no folder role, so every principal gets a record share.

        When a secret removes or lowers folder access, including an inherit-on
        folder row such as Owner/View, or its permissions cannot be read, the
        record is moved to a top-level Restricted shared folder with the
        effective secret ACL only.

        Returns True when the secret must be skipped, or a list of Restricted SharedFolders.
        """
        old_domain = kwargs.get('old_domain')
        new_domain = kwargs.get('new_domain')
        params = kwargs.get('params')
        users_lookup = users_by_id or {}
        groups_lookup = groups_by_id or {}

        title = record.title or ''
        inherit_raw = (
            secret.get('enableInheritPermissions')
            if 'enableInheritPermissions' in secret
            else secret.get('inheritPermissions')
        )
        secret_inherits = parse_secret_inherit_permissions(secret, default=False)
        unreadable_secrets = self.__dict__.setdefault('_nsf_unreadable_secrets', set())
        secret_rows, read_failed = ThycoticMixin._secret_permission_rows_status(
            auth, secret_id, secret_permissions, unreadable_ids=unreadable_secrets
        )
        nsf_acl_log(
            'secret id=%s title=%r enableInheritPermissions/raw=%r parsed_inherit=%s '
            'secret_rows=%d read_failed=%s',
            secret_id, title, inherit_raw, secret_inherits, len(secret_rows), read_failed)

        in_folder = bool(folder_id) and folder_id in folders
        effective_folder = self._find_effective_folder(folders, folder_id) if in_folder else None
        target_folder_id = effective_folder.get('id') if effective_folder is not None else folder_id
        baseline_rows = (
            effective_folder['permissions']
            if effective_folder is not None and isinstance(effective_folder.get('permissions'), list)
            else []
        )
        folder_rows = baseline_rows
        if in_folder and self._has_unreadable_folder_permissions(folders, folder_id):
            logging.warning(
                'Skipping secret id=%s title=%r: folder %s permissions could not be read',
                secret_id, title, target_folder_id)
            return True
        if in_folder and secret_id in unreadable_secrets:
            # MM-64: unreadable secret ACLs are isolated with no grants rather
            # than left in the original folder.
            read_failed = True
            secret_rows = []
        if in_folder and not folder_rows:
            folder_rows = self._folder_permission_rows_for_folder(auth, target_folder_id)
            if self._has_unreadable_folder_permissions(folders, folder_id):
                logging.warning(
                    'Skipping secret id=%s title=%r: folder %s permissions could not be read',
                    secret_id, title, target_folder_id)
                return True
            if effective_folder is not None and not baseline_rows and folder_rows:
                self.__dict__.setdefault('_nsf_changed_folder_skips', set()).add(secret_id)
                logging.warning(
                    'Skipping secret id=%s title=%r: folder %s permissions changed after folder load',
                    secret_id, title, target_folder_id)
                return True

        if secret_inherits and secret_rows and (
                secret_rows_are_untrusted(secret_rows)
                or (folder_rows and secret_acl_differs_from_folder_rows(secret_rows, folder_rows))):
            secret_inherits = False
            nsf_acl_log(
                'secret id=%s: secret-permissions override or are untrusted — treating as inherit OFF',
                secret_id)

        team_allowed = functools.partial(self._allow_nsf_team, params)

        check_revocations = False
        if secret_inherits and folder_rows:
            record_rows = folder_rows
            # Same team filter as folder grants: unresolved Keeper teams must not
            # expand into per-user record shares when the secret only inherits.
            record_group_filter = team_allowed
            source = 'folder secret roles (inherit ON)'
        else:
            record_rows = secret_rows
            record_group_filter = None
            check_revocations = bool(in_folder)
            source = 'secret-permissions (inherit OFF)' if in_folder else 'secret-permissions (no folder)'
        nsf_acl_log('secret id=%s: record roles from %s', secret_id, source)

        if check_revocations:
            missing_groups = self._find_missing_empty_granted_groups(
                baseline_rows, record_rows, groups_lookup, params
            )
            if missing_groups:
                # Empty granted folder groups have no member emails, so email
                # narrowing cannot see the omission. Isolate onto the secret ACL.
                return self._isolate_nsf_secret_record(
                    record,
                    secret_id,
                    folder_id,
                    folders,
                    secret_rows if not read_failed else [],
                    users_lookup,
                    groups_lookup,
                    old_domain=old_domain,
                    new_domain=new_domain,
                    params=params,
                )

        folder_baseline = folder_baselines.get(folder_id)
        if folder_baseline is None:
            folder_baseline = folder_baselines[folder_id] = folder_roles_by_email(
                baseline_rows, users_lookup, groups_lookup,
                group_filter=team_allowed,
                old_domain=old_domain, new_domain=new_domain)

        precomputed_record_roles = None
        if in_folder and (check_revocations or secret_inherits or read_failed):
            record_roles = record_roles_by_email(
                record_rows,
                users_lookup,
                groups_lookup,
                group_filter=record_group_filter if secret_inherits and not read_failed else None,
                old_domain=old_domain,
                new_domain=new_domain,
            ) if record_rows else {}
            import_user = (getattr(params, 'user', None) or '').strip().lower()
            folder_for_narrow = folder_baseline
            if import_user:
                record_roles = {
                    email: role for email, role in record_roles.items()
                    if email.strip().lower() != import_user
                }
                folder_for_narrow = {
                    email: role for email, role in folder_baseline.items()
                    if email.strip().lower() != import_user
                }
            precomputed_record_roles = record_roles
            untrusted_inherited = False
            if secret_inherits and not read_failed:
                # Inherit-on uses the folder ACL. Isolate only when a mapped
                # secret role is lower than the folder role, such as Owner/View.
                # Folder-only rows keep the folder grant.
                untrusted_inherited = secret_rows_are_untrusted(record_rows)
                needs_isolation = bool(
                    untrusted_inherited
                    or downgraded_folder_roles(folder_for_narrow, record_roles)
                    or self._find_downgraded_granted_groups(
                        baseline_rows, record_rows, groups_lookup, params
                    )
                )
            else:
                narrowed = narrowed_folder_emails(folder_for_narrow, record_roles)
                needs_isolation = (
                    read_failed
                    or bool(narrowed)
                    or (not record_rows and bool(folder_for_narrow))
                    or (bool(record_rows) and not record_roles and bool(folder_for_narrow))
                    or bool(self._find_downgraded_granted_groups(
                        baseline_rows, record_rows, groups_lookup, params
                    ))
                )
            if needs_isolation:
                from_folder_rows = bool(secret_inherits and not read_failed)
                isolate_rows = [] if (read_failed or untrusted_inherited) else (
                    record_rows if from_folder_rows else secret_rows
                )
                return self._isolate_nsf_secret_record(
                    record,
                    secret_id,
                    folder_id,
                    folders,
                    isolate_rows,
                    users_lookup,
                    groups_lookup,
                    inherited=from_folder_rows,
                    old_domain=old_domain,
                    new_domain=new_domain,
                    params=params,
                )

        self._attach_secret_nsf_permissions(
            record,
            secret_id,
            record_rows,
            folder_baseline,
            users_lookup,
            groups_by_id=groups_lookup,
            group_filter=record_group_filter,
            old_domain=old_domain,
            new_domain=new_domain,
            params=params,
            precomputed_record_roles=precomputed_record_roles,
        )
        return []

    @staticmethod
    def _collect_reserved_folder_paths(folders, params, base_parent_uid=''):
        # type: (Optional[Dict[int, Dict]], Any, Optional[str]) -> Set[str]
        """Return casefolded existing Delinea and Keeper NSF folder paths."""
        reserved = set()  # type: Set[str]
        for folder in (folders or {}).values():
            if not isinstance(folder, dict):
                continue
            path = (folder.get('folderPath') or folder.get('folderName') or '').strip().strip('\\')
            if path:
                reserved.add(path.casefold())
        reserved.update(ThycoticMixin._existing_nsf_folder_paths(params, base_parent_uid))
        return reserved

    @staticmethod
    def _build_restricted_folder_base_path(folder_path):
        # type: (str) -> str
        """Top-level Restricted folder base from a Delinea folder path."""
        clean = (folder_path or '').strip('\\')
        if not clean:
            clean = 'Folder'
        return f'{clean.replace(chr(92), " - ")} - Restricted'

    def _allocate_restricted_folder_path(self, folder_path, acl_key, folders=None, params=None):
        # type: (str, frozenset, Optional[Dict[int, Dict]], Any) -> str
        """Return a unique Restricted path for this ACL, avoiding existing folders."""
        cache = self.__dict__.setdefault('_nsf_isolated_folders', {})
        cache_key = ((folder_path or '').casefold(), acl_key)
        existing = cache.get(cache_key)
        if existing:
            return existing
        base = self._build_restricted_folder_base_path(folder_path)
        cached_reserved = self.__dict__.get('_nsf_reserved_folder_paths')
        if cached_reserved is None:
            reserved = self._collect_reserved_folder_paths(folders, params)
        else:
            reserved = cached_reserved
        used = self.__dict__.setdefault('_nsf_used_restricted_paths', set())
        if not used and cache:
            used.update(path.casefold() for path in cache.values())
        candidate = base
        candidate_key = candidate.casefold()
        n = 2
        while candidate_key in used or candidate_key in reserved:
            candidate = f'{base} #{n}'
            candidate_key = candidate.casefold()
            n += 1
        cache[cache_key] = candidate
        used.add(candidate_key)
        return candidate

    def _build_nsf_secret_folder_permission(
        self,
        perm_row,
        users_by_id,
        groups_by_id,
        *,
        folder_path,
        params,
        old_domain,
        new_domain,
        inherited=False,
    ):
        # type: (...) -> Optional[Tuple[Tuple[str, str], Permission]]
        """Map one secret-permission row to a Restricted-folder NSF permission."""
        if not isinstance(perm_row, dict):
            return None
        raw_secret_role = perm_row.get('secretAccessRoleName')
        secret_role_blank = (
            raw_secret_role is None
            or (
                isinstance(raw_secret_role, str)
                and raw_secret_role.strip().casefold() in ('', 'none')
            )
        )
        if inherited and secret_role_blank:
            nsf_role = thycotic_folder_role_to_nsf_role(perm_row.get('folderAccessRoleName'))
        else:
            nsf_role = thycotic_secret_role_to_nsf_role(raw_secret_role)
        return self._build_nsf_permission_for_row(
            perm_row,
            nsf_role,
            users_by_id,
            groups_by_id,
            folder_path=folder_path,
            params=params,
            old_domain=old_domain,
            new_domain=new_domain,
            context_label='Restricted folder',
        )

    def _isolate_nsf_secret_record(
        self,
        record,
        secret_id,
        folder_id,
        folders,
        secret_rows,
        users_by_id,
        groups_by_id,
        *,
        old_domain,
        new_domain,
        params,
        inherited=False,
    ):
        # type: (...) -> List[SharedFolder]
        """Move *record* into a Restricted top-level folder with the secret ACL only."""
        source_path = ''
        if folder_id and folder_id in folders:
            source_path = folders[folder_id].get('folderPath') or folders[folder_id].get('folderName') or ''

        chosen = {}  # type: Dict[Tuple[str, str], Permission]
        for row in secret_rows or []:
            if not isinstance(row, dict):
                continue
            built = self._build_nsf_secret_folder_permission(
                row,
                users_by_id,
                groups_by_id,
                folder_path=source_path or 'Restricted',
                params=params,
                old_domain=old_domain,
                new_domain=new_domain,
                inherited=inherited,
            )
            if built is None:
                continue
            key, perm = built
            current = chosen.get(key)
            if current is None:
                chosen[key] = perm
                continue
            current.role = merge_nsf_roles(current.role, perm.role) or current.role

        acl_key = frozenset(
            (kind, name, perm.role)
            for (kind, name), perm in chosen.items()
        )
        restricted_path = self._allocate_restricted_folder_path(
            source_path, acl_key, folders=folders, params=params,
        )

        record_folder = Folder()
        record_folder.path = restricted_path
        record.folders = [record_folder]
        if hasattr(record, 'nsf_record_shares'):
            record.nsf_record_shares = []

        title = record.title or ''
        tracked = self.__dict__.setdefault('_nsf_isolated_access', [])
        tracked.append((secret_id, title, restricted_path))
        logging.warning(
            'NSF ACL: secret id=%s title=%r moved to %r — %s',
            secret_id, title, restricted_path, ISOLATED_ACCESS_ACTION,
        )

        yielded = self.__dict__.setdefault('_nsf_yielded_restricted', set())
        if restricted_path.casefold() in yielded:
            return []
        yielded.add(restricted_path.casefold())

        shared_folder = SharedFolder()
        shared_folder.uid = None
        shared_folder.path = restricted_path
        shared_folder.break_inheritance = True
        shared_folder.permissions = list(chosen.values())
        return [shared_folder]

    def _attach_secret_nsf_permissions(
        self,
        record,
        secret_id,
        record_rows,
        folder_baseline,
        users_by_id,
        *,
        groups_by_id,
        group_filter=None,
        old_domain=None,
        new_domain=None,
        params=None,
        precomputed_record_roles=None,
    ):
        # type: (Record, int, List[Dict], Dict[str, str], Dict[int, Dict], ...) -> None
        """Attach NSF record shares for users whose record role differs from their folder role."""
        import_user = (getattr(params, 'user', None) or '').strip().lower()

        if precomputed_record_roles is not None:
            record_roles = precomputed_record_roles
            if not record_roles:
                nsf_acl_log('secret id=%s: no mappable record roles — no record shares', secret_id)
                return
        else:
            if not record_rows:
                nsf_acl_log('secret id=%s: no permission rows — no record shares', secret_id)
                return

            record_roles = record_roles_by_email(
                record_rows,
                users_by_id,
                groups_by_id,
                group_filter=group_filter,
                old_domain=old_domain,
                new_domain=new_domain,
            )
            if not record_roles:
                nsf_acl_log(
                    'secret id=%s: %d permission row(s) but no mappable user/group emails',
                    secret_id, len(record_rows))
                return

            if import_user:
                record_roles = {
                    email: role for email, role in record_roles.items()
                    if email.strip().lower() != import_user
                }

        shares = nsf_record_shares_for_secret_acl(record_roles, folder_baseline)
        shared_emails = {email for email, _ in shares}
        for email, role in record_roles.items():
            folder_role = folder_baseline.get(email)
            if email not in shared_emails:
                action = 'skip (roles match)'
            elif not folder_role:
                action = 'share (no folder role → direct share)'
            else:
                action = 'share (record role differs from folder)'
            nsf_acl_log(
                'secret id=%s: %s folder=%s record=%s -> %s',
                secret_id, email, folder_role or '-', role, action)
        if not shares:
            nsf_acl_log(
                'secret id=%s title=%r: no record shares (record roles match folder roles)',
                secret_id, record.title)
            return

        record.nsf_record_shares = [
            NsfRecordShare(recipient_email=email, role=nsf_role)
            for email, nsf_role in shares
        ]
        for record_share in record.nsf_record_shares:
            nsf_acl_log(
                'secret id=%s title=%r: ATTACH direct share email=%s role=%s',
                secret_id, record.title, record_share.recipient_email, record_share.role)

        nsf_acl_log(
            'secret id=%s title=%r: queued %d record share(s) on record.nsf_record_shares: %s',
            secret_id, record.title, len(shares),
            ', '.join(f'{share_email}={share_role}' for share_email, share_role in shares))

class ThycoticAuth:
    max_throttle_retries = 3
    throttle_backoff_seconds = 5
    max_throttle_wait_seconds = 300
    page_size = 1000

    def __init__(self, base_url, checkout_comment=None):
        # type: (str, Optional[str]) -> None
        base_url = require_https_secret_server_url(base_url)
        if not base_url.endswith('/'):
            base_url += '/'
        self.base_url = base_url
        self.checkout_comment = normalize_checkout_comment(checkout_comment)
        self.access_token = ''
        self.expires_in = 0
        self.refresh_token = ''
        self.last_login = 0
        self.proxy = None
        self._token_lock = threading.Lock()
        self._supports_v2_secrets = None  # type: Optional[bool]
        self._server_version = None  # type: Optional[Tuple[int, int]]
        self._version_lock = threading.Lock()
        self._version_probe_failed_at = None  # type: Optional[float]
        self.verify_tls = True
        self._allow_redirects = False
        if not self.verify_tls:
            warnings.simplefilter('ignore', InsecureRequestWarning)

    def _require_https_connection(self, url=None):
        # type: (Optional[str]) -> None
        target = url if url is not None else self.base_url
        require_https_secret_server_url(target)

    def authenticate(self, username, password, on_totp=None):  # type: (str, str, Optional[Callable[[], str]]) -> None
        self._require_https_connection()
        if isinstance(username, str):
            username = username.strip()
        request_data = {
            'grant_type': 'password',
            'username': username,
            'password': password
        }
        headers = {
            'Accept': 'application/json',
            'Content-Type': 'application/x-www-form-urlencoded'
        }
        logging.debug(
            'Secret Server token request password_length=%d proxy=%s',
            len(password or ''), 'yes' if self.proxy else 'no')
        rs = requests.post(self.base_url + 'oauth2/token', data=request_data, headers=headers,
                           verify=self.verify_tls, proxies=self.proxy, allow_redirects=self._allow_redirects)
        if rs.status_code != 200:
            if rs.status_code == 400:
                error = self._json_message(rs, 'error')
                if 'totp' in error.lower() and callable(on_totp):
                    code = on_totp()
                    if code:
                        self._require_https_connection()
                        request_data['OTP'] = code
                        rs = requests.post(self.base_url + 'oauth2/token', data=request_data, headers=headers,
                                           verify=self.verify_tls, proxies=self.proxy, allow_redirects=self._allow_redirects)
        if rs.status_code == 200:
            auth_rs = rs.json()
            self.access_token = auth_rs['access_token']
            self.expires_in = auth_rs.get('expires_in')
            self.refresh_token = auth_rs.get('refresh_token')
            self.last_login = int(datetime.datetime.now().timestamp())
        else:
            raise Exception(self._error_message(rs, 'error'))

    def refresh_auth_token(self):
        self._require_https_connection()
        if not self.refresh_token:
            raise Exception('Not logged in')
        request_data = {
            'grant_type': 'refresh_token',
            'refresh_token': self.refresh_token
        }
        headers = {
            'Accept': 'application/json',
            'Content-Type': 'application/x-www-form-urlencoded'
        }
        rs = requests.post(self.base_url + 'oauth2/token', data=request_data, headers=headers,
                           verify=self.verify_tls, proxies=self.proxy, allow_redirects=self._allow_redirects)
        if rs.status_code == 200:
            auth_rs = rs.json()
            self.access_token = auth_rs['access_token']
            self.expires_in = auth_rs.get('expires_in')
            self.refresh_token = auth_rs.get('refresh_token')
            self.last_login = int(datetime.datetime.now().timestamp())
        else:
            raise Exception(self._error_message(rs, 'error'))

    def ensure_auth_token(self):
        # Locked so parallel workers refresh once; a second refresh would reuse a rotated refresh token.
        with self._token_lock:
            if self.access_token:
                now = int(datetime.datetime.now().timestamp())
                now -= 10
                if self.last_login + self.expires_in < now:
                    self.refresh_auth_token()

    def _throttle_wait(self, rs, attempt):  # type: (requests.Response, int) -> int
        """Seconds to wait before retry `attempt`: the larger of Retry-After (capped) and exponential backoff."""
        try:
            hint = min(max(int(rs.headers.get('Retry-After')), 0), self.max_throttle_wait_seconds)
        except (TypeError, ValueError):
            hint = 0
        return max(hint, self.throttle_backoff_seconds * (2 ** (attempt - 1)))

    def _get(self, url, **kwargs):  # type: (str, ...) -> requests.Response
        """GET that waits and retries when Secret Server answers 429 Too Many Requests."""
        self._require_https_connection(url)
        attempt = 0
        while True:
            rs = requests.get(url, verify=self.verify_tls, proxies=self.proxy,
                              allow_redirects=self._allow_redirects, **kwargs)
            if rs.status_code != 429 or attempt >= self.max_throttle_retries:
                return rs
            attempt += 1
            wait = self._throttle_wait(rs, attempt)
            rs.close()
            logging.warning('Secret Server rate limit (attempt %d/%d), retrying in %d seconds',
                            attempt, self.max_throttle_retries, wait)
            time.sleep(wait)

    def thycotic_search(self, endpoint):  # type: (str) -> list
        """Return paginated rows, stopping with a warning if pagination truncates."""
        return self._paginate_search(endpoint)[0]

    def thycotic_search_complete(self, endpoint):  # type: (str) -> list
        """Return all paginated rows, raising ``RuntimeError`` if pagination truncates."""
        result, status = self._paginate_search(endpoint)
        if status == 'truncated':
            raise RuntimeError(f'Secret Server {endpoint} pagination truncated')
        return result

    def _paginate_search(self, endpoint):  # type: (str) -> tuple
        self.ensure_auth_token()
        headers = {
            'Accept': 'application/json',
            'Authorization': f'Bearer {self.access_token}'
        }

        urlp = urlparse(self.base_url + 'api' + endpoint)
        base_params = tuple(x for x in urlp.query.split(sep='&') if x)
        page_params = [x for x in base_params if not x.partition('=')[0].lower() in ('take', 'skip')]
        result = []
        skip = 0
        page_num = 0
        status = 'finished'
        while True:
            page_num += 1
            q = list(page_params)
            q.append(f'take={self.page_size}')
            if skip > 0:
                q.append(f'skip={skip}')
            url = urlunparse((urlp.scheme or 'https', urlp.netloc, urlp.path, None, '&'.join(q), None))
            try:
                rs = self._get(url, headers=headers)
            except requests.exceptions.ConnectionError:
                time.sleep(10)
                rs = self._get(url, headers=headers)
            if rs.status_code != 200:
                raise Exception(self._error_message(rs))
            try:
                payload = rs.json()
            except (ValueError, UnicodeDecodeError) as e:
                logging.warning('Secret Server page %d %s JSON decode error: %s, stopping pagination', page_num, endpoint, str(e))
                status = 'truncated'
                break
            if not isinstance(payload, dict):
                logging.warning('Secret Server page %d %s response is not an object, stopping pagination', page_num, endpoint)
                status = 'truncated'
                break
            records = payload.get('records')
            is_records_list = isinstance(records, list)
            has_next = payload.get('hasNext') is True
            next_skip = payload.get('nextSkip')
            record_count = len(records) if is_records_list else None
            logging.debug(
                'Secret Server page %d %s skip=%s take=%s records=%s total=%s hasNext=%s nextSkip=%s accumulated=%s',
                page_num, endpoint, skip, self.page_size, record_count, payload.get('total'), has_next, next_skip, len(result) + (record_count or 0))
            if not is_records_list:
                logging.warning('Secret Server page %d %s has no records list, stopping pagination', page_num, endpoint)
                status = 'truncated'
                break
            result.extend(records)
            if record_count < self.page_size:
                logging.debug(
                    'Secret Server page %d %s short page records=%d take=%d hasNext=%s',
                    page_num, endpoint, record_count, self.page_size, has_next)
            if not has_next:
                break
            if isinstance(next_skip, bool) or not isinstance(next_skip, int) or next_skip <= skip:
                logging.warning(
                    'Secret Server page %d %s hasNext but nextSkip=%s does not advance from skip=%s, stopping pagination',
                    page_num, endpoint, next_skip, skip)
                status = 'truncated'
                break
            skip = next_skip
        logging.info('Secret Server %s pagination %s, %d record(s) in %d page(s)', endpoint, status, len(result), page_num)
        return result, status

    @staticmethod
    def _json_message(rs, key='message'):  # type: (Optional[requests.Response], str) -> str
        """Return the given field of a JSON error body, or '' if there is none."""
        if rs is None or not (getattr(rs, 'text', None) or '').strip():
            return ''
        try:
            payload = rs.json()
        except ValueError:
            return ''
        if isinstance(payload, dict):
            return str(payload.get(key) or '')
        return ''

    @classmethod
    def _error_message(cls, rs, key='message'):  # type: (requests.Response, str) -> str
        """Describe an error response, whether or not its body is JSON."""
        message = cls._json_message(rs, key)
        if message:
            return message
        body = (rs.text or '').strip().replace('\n', ' ')[:300]
        return f'HTTP {rs.status_code} {rs.reason or ""}: {body or "<empty>"}'

    def _log_thycotic_response(self, endpoint, rs, error):
        if rs is None:
            logging.info('"%s" error: %s (no response)', endpoint, error)
            return
        logging.info(
            '"%s" error: %s (HTTP %s %s)',
            endpoint,
            error,
            getattr(rs, 'status_code', ''),
            getattr(rs, 'reason', '') or '')

    @classmethod
    def response_error(cls, rs):  # type: (requests.Response) -> Tuple[Any, str]
        """Return (HTTP status, message) describing a failed response."""
        message = cls._json_message(rs)
        if not message:
            message = (rs.text or '').strip().replace('\n', ' ')[:300] or rs.reason or ''
        return rs.status_code, message

    @staticmethod
    def _is_checkout_required(status, error_code, message):
        # type: (Any, Optional[str], Optional[str]) -> bool
        """True when the server refused a read because the secret must be checked out."""
        return status == 400 and SECRET_REQUIRES_CHECKOUT_ERROR in (error_code, message)

    def _read_with_checkout_retry(self, endpoint, fetch, needs_checkout, discard=None):
        # type: (ThycoticAuth, str, Callable[[str], Any], Callable[[Any], bool], Optional[Callable[[Any], None]]) -> Any
        """Shared plain-then-checkout read policy.

        Calls fetch with the plain-read URL. Only when needs_checkout says the
        server refused because the secret must be checked out is fetch called
        again with autoCheckout and autoCheckIn. discard, if given, releases the
        first response before the retry.
        """
        result = fetch(with_secret_access_params(endpoint, SecretAccessMode.PLAIN, self.checkout_comment))
        if needs_checkout(result):
            if discard is not None:
                discard(result)
            result = fetch(with_secret_access_params(endpoint, SecretAccessMode.CHECKOUT, self.checkout_comment))
        return result

    @staticmethod
    def parse_secret_server_version(raw_version):  # type: (Any) -> Optional[Tuple[int, int]]
        """Return (major, minor) from a version such as '11.10.000000', or None.

        The build is not read. Comparison with (11, 3) only needs these two numbers.
        """
        if not isinstance(raw_version, str):
            return None
        major, dot, rest = raw_version.strip().partition('.')
        if not dot or not major or not all('0' <= ch <= '9' for ch in major):
            return None
        idx = 0
        while idx < len(rest) and '0' <= rest[idx] <= '9':
            idx += 1
        if idx == 0 or (idx < len(rest) and rest[idx].isalnum()):
            return None
        return int(major), int(rest[:idx])

    def get_secret_server_version(self):  # type: () -> Optional[Tuple[int, int]]
        """Ask GET /api/v1/version which Secret Server version is running.

        The answer looks like {"success": true, "model": {"version": "11.10.000000"}}.
        Returns the parsed version, or None when the body cannot be read or the
        account lacks access (e.g. 403/404). A request error, 401, 408, 429, or
        5xx propagates so the caller can ask again.
        """
        self.ensure_auth_token()
        headers = {
            'Accept': 'application/json',
            'Authorization': 'Bearer {0}'.format(self.access_token),
        }
        response = self._get(self.api_url(DELINEA_API_ROUTES['version'][0].format()), headers=headers)
        # Transient failures are retried on later reads. 403, 404, and unreadable 200 fall back and cache.
        if response.status_code in (401, 408, 429) or response.status_code >= 500:
            raise requests.exceptions.HTTPError('HTTP {0} from /v1/version'.format(response.status_code))
        if response.status_code != 200:
            logging.info('"/v1/version" error: %s', self._error_message(response))
            return None
        try:
            payload = response.json()
        except ValueError:
            payload = None
        raw_version = None
        if isinstance(payload, dict):
            model = payload.get('model')
            if isinstance(model, dict):
                raw_version = model.get('version')
            if raw_version is None:
                raw_version = payload.get('version')
        version = self.parse_secret_server_version(raw_version)
        if version is None:
            logging.info('Could not read the Secret Server version from /v1/version: %s',
                         (response.text or '').strip()[:300])
        return version

    def _resolve_server_version(self):  # type: () -> Optional[Tuple[int, int]]
        """Resolve and cache the Secret Server ``(major, minor)`` version once."""
        if self._supports_v2_secrets is not None:
            return self._server_version
        # Workers share this auth object. Own lock, not the token lock: the version
        # request refreshes the token, and one lock would deadlock.
        with self._version_lock:
            if self._supports_v2_secrets is not None:
                return self._server_version
            failed_at = self._version_probe_failed_at
            if failed_at is not None and time.time() - failed_at < 60:
                return self._server_version
            try:
                version = self.get_secret_server_version()
            except requests.exceptions.RequestException as exc:
                # Remember the failure for a minute only. A blip must not lock
                # an 11.0 server onto /v2/secrets for the rest of the run.
                self._version_probe_failed_at = time.time()
                logging.info('Could not read the Secret Server version, will try again: %s', exc)
                return None
            self._version_probe_failed_at = None
            if version is None:
                logging.info('Secret Server version unknown; using /v2/secrets')
                self._supports_v2_secrets = True
            else:
                self._server_version = version
                self._supports_v2_secrets = version >= V2_SECRETS_MIN_VERSION
                logging.info('Secret Server version %s; using %s', '.'.join(str(v) for v in version),
                             '/v2/secrets' if self._supports_v2_secrets else '/v1/secrets')
            return self._server_version

    def _v2_secrets_supported(self):  # type: () -> bool
        """True when the server is Secret Server 11.3 or later, so GET /api/v2/secrets exists."""
        return self.supports_api_version(V2_SECRETS_MIN_VERSION)

    def supports_api_version(self, min_version):  # type: (Tuple[int, int]) -> bool
        """True when this server meets ``min_version`` (or version is unknown)."""
        if self._supports_v2_secrets is None:
            self._resolve_server_version()
        if self._server_version is not None:
            return self._server_version >= min_version
        if min_version <= V2_SECRETS_MIN_VERSION:
            return True if self._supports_v2_secrets is None else self._supports_v2_secrets
        return self._supports_v2_secrets is not False

    def candidate_endpoints(self, route_key, **params):
        # type: (str, Any) -> List[str]
        """Return supported endpoint URLs for ``route_key`` in newest-first preference order."""
        specs = DELINEA_API_ROUTES[route_key]
        supported = [
            spec.format(**params)
            for spec in specs
            if spec.min_version is None or self.supports_api_version(spec.min_version)
        ]
        if self._server_version is not None or self._supports_v2_secrets is False:
            return supported[:1]
        return supported

    def select_endpoint(self, route_key, **params):
        # type: (str, Any) -> str
        """Select the preferred supported endpoint URL for ``route_key``."""
        candidates = self.candidate_endpoints(route_key, **params)
        if not candidates:
            raise ValueError(f'No supported Secret Server endpoint for {route_key}')
        return candidates[0]

    def build_secret_read_endpoint(self, secret_id):  # type: (Any) -> str
        """GET /v2/secrets/{id} when that route exists, else GET /v1/secrets/{id}."""
        return self.select_endpoint('secret', id=secret_id)

    def read_secret(self, secret_id):  # type: (Union[int, str]) -> ReadSecretResult
        """Read a secret with GET /v2/secrets/{id}, or GET /v1/secrets/{id} on 11.0-11.2.

        The first read is sent without checkout. Only when the server answers
        400 with API_SecretRequiresCheckout is it sent again with autoCheckout
        and autoCheckIn.
        """
        endpoint = self.build_secret_read_endpoint(secret_id)
        try:
            entity = self._read_with_checkout_retry(
                endpoint, self._read_entity,
                lambda e: self._is_checkout_required(e.status, e.error_code, e.message))
        except Exception as e:
            logging.info('"%s" error: %s', endpoint, str(e))
            return ReadSecretResult.failed('N/A', str(e))
        if entity.data is not None:
            return ReadSecretResult.ok(entity.data)
        return ReadSecretResult.failed(entity.status, entity.message)

    def read_secret_field(self, secret_id, slug):  # type: (Union[int, str], str) -> requests.Response
        """Read one secret field with GET /v1/secrets/{id}/fields/{slug}.

        The first read is sent without checkout. Only when the server answers
        400 with API_SecretRequiresCheckout is it sent again with autoCheckout
        and autoCheckIn. Request errors propagate to the caller.
        """
        endpoint = self.select_endpoint('secret_field', id=secret_id, slug=slug)

        def needs_checkout(rs):  # type: (requests.Response) -> bool
            # Only a 400 can mean checkout is required; skip body parsing otherwise so
            # 200 OK streamed responses (attachments, SSH keys) are not read eagerly.
            return rs.status_code == 400 and self._is_checkout_required(
                rs.status_code, self._json_message(rs, 'errorCode'), self._json_message(rs, 'message'))

        return self._read_with_checkout_retry(endpoint, self.thycotic_get, needs_checkout,
                                              discard=lambda rs: rs.close())

    def api_url(self, endpoint):  # type: (str) -> str
        return self.base_url + 'api' + endpoint

    def thycotic_entity(self, endpoint):  # type: (str) -> Optional[dict]
        return self._read_entity(endpoint).data

    def read_entity(self, endpoint):
        # type: (str) -> _EntityResponse
        """GET an API endpoint and return the parsed response."""
        return self._read_entity(endpoint)

    def _read_entity(self, endpoint):
        # type: (str) -> _EntityResponse
        """GET an API endpoint and parse the JSON body.

        On success only data is set. On failure status, message and error_code
        describe it (see _EntityResponse).
        """
        self._require_https_connection()
        self.ensure_auth_token()
        headers = {
            'Accept': 'application/json',
            'Authorization': f'Bearer {self.access_token}'
        }
        try:
            rs = self._get(self.api_url(endpoint), headers=headers)
        except Exception as e:
            logging.warning('"%s" error: %s', endpoint, str(e))
            time.sleep(10)
            try:
                rs = self._get(self.api_url(endpoint), headers=headers)
            except Exception as e:
                logging.warning('Another "%s" error: %s', endpoint, str(e))
                time.sleep(10)
                return _EntityResponse(status='N/A', message=str(e), error_code='')
        if rs.status_code != 200:
            self._log_thycotic_response(endpoint, rs, f'returned {rs.status_code}')
            status, message = self.response_error(rs)
            return _EntityResponse(status=status, message=message,
                                   error_code=self._json_message(rs, 'errorCode'))
        try:
            return _EntityResponse(data=rs.json())
        except ValueError as e:
            self._log_thycotic_response(endpoint, rs, f'invalid JSON: {e}')
            return _EntityResponse(status=rs.status_code, message='Response is not valid JSON', error_code='')

    def thycotic_get(self, endpoint):    # type: (str) -> requests.Response
        self.ensure_auth_token()
        headers = {
            'Authorization': f'Bearer {self.access_token}'
        }

        try:
            rs = self._get(self.base_url + 'api' + endpoint, headers=headers, stream=True)
        except requests.exceptions.ConnectionError:
            time.sleep(10)
            rs = self._get(self.base_url + 'api' + endpoint, headers=headers, stream=True)
        return rs


class ThycoticAttachment(Attachment):
    def __init__(self, auth, secret_id, slug, name):  # type: (ThycoticAuth, Any, str, str) -> None
        super().__init__()
        self.auth = auth
        self.secret_id = secret_id
        self.slug = slug
        self.name = name
        self._file_content = b''

    @contextmanager
    def open(self):
        yield io.BytesIO(self._file_content)
        self._file_content = b''

    def prepare(self):
        # Runs during upload, after the import summary is printed, so failures
        # are reported here as warnings instead of in the skipped fields table.
        try:
            with self.auth.read_secret_field(self.secret_id, self.slug) as rs:
                if rs.status_code == 200:
                    length = rs.headers.get('Content-Length', 0)
                    try:
                        self.size = int(length)
                    except:
                        pass
                    self._file_content = rs.content
                else:
                    status, message = self.auth.response_error(rs)
                    logging.error('Attachment "%s" (secret %s, field %s) was not imported: HTTP %s %s',
                                  self.name, self.secret_id, self.slug, status, message)
        except requests.exceptions.RequestException as e:
            logging.error('Attachment "%s" (secret %s, field %s) was not imported: %s',
                          self.name, self.secret_id, self.slug, str(e))


class ThycoticMembershipDownload(BaseDownloadMembership, ThycoticMixin):
    def download_membership(self, params, **kwargs):
        auth = ThycoticMixin.connect_to_server()
        if not auth:
            return

        users = ThycoticMembershipDownload.get_user_lookup(auth)

        sf_groups = set()
        folders = ThycoticMembershipDownload.get_folders(auth, skip_permissions=False)
        for folder in folders.values():
            if folder.get('inheritPermissions', True):
                continue
            if 'permissions' not in folder or not isinstance(folder['permissions'], list):
                continue

            shared_folder = SharedFolder()
            shared_folder.uid = folder['id']
            shared_folder.path = folder['folderPath']
            shared_folder.permissions = []
            for p in folder.get('permissions', []):
                folder_permission = p.get('folderAccessRoleName')
                manage_users = folder_permission in ('Owner', 'Edit')
                secret_permission = p.get('secretAccessRoleName')
                manage_records = secret_permission in ('Owner', 'Edit') or folder_permission == 'Add Secret'

                user_id = p.get('userId', -1)
                if user_id in users:
                    user = users[user_id]
                    email = user.get('emailAddress')
                    if email:
                        perm = Permission()
                        perm.name = email
                        perm.manage_users = manage_users
                        perm.manage_records = manage_records
                        shared_folder.permissions.append(perm)
                else:
                    team_name = p.get('groupName') or ''
                    if team_name:
                        perm = Permission()
                        perm.name = team_name
                        perm.manage_users = manage_users
                        perm.manage_records = manage_records
                        shared_folder.permissions.append(perm)
                        group_id = p.get('groupId', -1)
                        if group_id > 0:
                            sf_groups.add(group_id)
            yield shared_folder

        if kwargs.get('folders_only') is not True and len(sf_groups) > 0:
            shown = False

            def progress(position, total):
                nonlocal shown
                if not shown:
                    shown = True
                    print(f'Loading {total} groups ', end='', flush=True)
                if position % 10 == 9:
                    print('.', end='', flush=True)
            groups = ThycoticMembershipDownload.get_group_lookup(auth, on_progress=progress)
            print(' Done', flush=True)

            for group_id in list(sf_groups):
                if group_id in groups:
                    group = groups[group_id]
                    team = Team()
                    team.uid = group_id
                    team.name = group['name']
                    user_ids = set(group['users'])
                    for sub_group_id in group.get('groups', []):
                        if sub_group_id in groups:
                            sub_group = groups[sub_group_id]
                            user_ids.update(sub_group['users'])
                    emails = set((users[x]['emailAddress'] for x in user_ids if x in users and 'emailAddress' in users[x] and users[x]['emailAddress']))
                    team.members = list(emails)

                    yield team

        if kwargs.get('include_record_shares') is True:
            logging.info('Including Delinea secret shares')
            yield from ThycoticMembershipDownload.iter_secret_shares(auth, folders, kwargs.get('workers'))
        else:
            logging.debug('Delinea secret shares omitted; pass --include-record-shares to include them')


class ThycoticRecordTypeDownload(BaseDownloadRecordType, ThycoticMixin):
    def download_record_type(self, params, **kwargs):
        auth = ThycoticMixin.connect_to_server()
        if not auth:
            return
        templates = auth.thycotic_search(
            select_api_endpoint(
                auth,
                'secret_templates',
                include_inactive=False,
                include_secret_count=True,
            )
        )
        logging.debug('Loaded %d secret templates', len(templates))
        for template in templates:
            secret_count = template['secretCount']
            if isinstance(secret_count, int) and secret_count == 0:
                continue

            template_id = template['id']
            if not isinstance(template_id, int):
                continue

            xml = auth.thycotic_entity(
                select_api_endpoint(auth, 'secret_template_export', id=template_id)
            )
            tree = ET.ElementTree(ET.fromstring(xml['exportFileText']))
            root = tree.getroot()
            e_fields = next(root.iter('fields'))
            template['fields'] = {}
            for e_field in e_fields.iter('field'):
                tf = {}
                slug_name = ''
                for el in e_field.iter():
                    if el.tag == 'displayname':
                        tf['name'] = el.text
                    elif el.tag == 'fieldslugname':
                        slug_name = el.text
                        tf['slugName'] = slug_name
                    elif el.tag == 'description':
                        tf['description'] = el.text
                    elif el.tag == 'isurl' and el.text == 'true':
                        tf['type'] = 'URL'
                    elif el.tag == 'ispassword' and el.text == 'true':
                        tf['type'] = 'Password'
                    elif el.tag == 'isnotes' and el.text == 'true':
                        tf['type'] = 'Notes'
                    elif el.tag == 'isfile' and el.text == 'true':
                        tf['type'] = 'File'
                    elif el.tag == 'required' and el.text == 'true':
                        tf['required'] = True
                if 'type' not in tf:
                    tf['type'] = 'Text'

                template['fields'][slug_name] = tf

        for template in templates:
            template_fields = template.get('fields')    # type: Dict[str, Dict[str, Any]]
            if not isinstance(template_fields, dict):
                continue

            fields = copy.copy(template_fields)
            rt = RecordType()
            rt.name = template['name']
            fields.pop('notes', None)

            for login_field in ('username', 'client-id'):
                if login_field in fields:
                    field = fields.pop(login_field)
                    field_name = field['name']
                    rf = RecordTypeField.create('login', field_name)
                    if field.get('required') is True:
                        rf.required = True
                    rt.fields.append(rf)

            for password_field in ('password', 'client-secret'):
                if password_field in fields:
                    field = fields.pop(password_field)
                    field_name = field['name']
                    rf = RecordTypeField.create('password', field_name)
                    if field.get('required') is True:
                        rf.required = True
                    rt.fields.append(rf)

            for host_slug in ('server', 'host', 'ip-address---host-name'):
                if host_slug in fields:
                    field = fields.pop(host_slug)
                    _ = fields.pop('port', None)
                    field_name = field['name']
                    rf = RecordTypeField.create('host', field_name)
                    if field.get('required') is True:
                        rf.required = True
                    rt.fields.append(rf)

            if 'account-number' in fields and 'routing-number' in fields:
                field = fields.pop('account-number', None)
                f2 = fields.pop('routing-number', None)
                rf = RecordTypeField.create('bankAccount', '')
                if field.get('required') is True and f2.get('required') is True:
                    rf.required = True
                rt.fields.append(rf)

            if 'card-number' in fields:
                field = fields.pop('card-number', None)
                _ = fields.pop('card-type', None)
                _ = fields.pop('expiration-date', None)
                rf = RecordTypeField.create('paymentCard', '')
                if field.get('required') is True:
                    rf.required = True
                rt.fields.append(rf)

            if 'address-1' in fields:
                _ = fields.pop('address-1')
                _ = fields.pop('address-2')
                _ = fields.pop('address-3')
                rf = RecordTypeField.create('address', '')
                rt.fields.append(rf)

            if 'address1' in fields:
                _ = fields.pop('address1')
                _ = fields.pop('address2')
                _ = fields.pop('address3')
                _ = fields.pop('city')
                _ = fields.pop('state')
                _ = fields.pop('zip')
                _ = fields.pop('country')
                rf = RecordTypeField.create('address', '')
                rt.fields.append(rf)

            if 'last-name' in fields:
                _ = fields.pop('first-name')
                _ = fields.pop('last-name')
                rf = RecordTypeField.create('name', '')
                rt.fields.append(rf)

            for full_name_field in ('name', 'contact-person'):
                if full_name_field in fields:
                    field = fields.pop(full_name_field)
                    field_name = field['name']
                    rf = RecordTypeField.create('name', field_name)
                    if field.get('required') is True:
                        rf.required = True
                    rt.fields.append(rf)

            for ssn in ('social-security-number', 'ssn'):
                if ssn in fields:
                    _ = fields.pop(ssn)
                    rf = RecordTypeField.create('accountNumber', 'identityNumber')
                    rt.fields.append(rf)

            for pin_slug in ('pin', 'pin-code'):
                if pin_slug in fields:
                    field = fields.pop(pin_slug)
                    field_name = field['name']
                    rf = RecordTypeField.create('pinCode', field_name)
                    if field.get('required') is True:
                        rf.required = True
                    rt.fields.append(rf)

            if 'private-key' in fields or 'public-key' in fields:
                private_field = fields.pop('private-key', None)
                public_field = fields.pop('public-key', None)
                field_name = private_field['name'] if private_field else public_field['name'] if public_field else ''
                rt.fields.append(RecordTypeField.create('keyPair', field_name))

            if 'private-key-passphrase' in fields:
                field = fields.pop('private-key-passphrase')
                field_name = field['name']
                rf = RecordTypeField.create('secret', field_name)
                if field.get('required') is True:
                    rf.required = True
                rt.fields.append(rf)

            if 'combination' in fields:
                field = fields.pop('combination')
                field_name = field['name']
                rf = RecordTypeField.create('secret', field_name)
                if field.get('required') is True:
                    rf.required = True
                rt.fields.append(rf)

            for num_slug in ('policy-number', 'group-number'):
                if num_slug in fields:
                    field = fields.pop(num_slug)
                    field_name = field['name']
                    rf = RecordTypeField.create('accountNumber', field_name)
                    if field.get('required') is True:
                        rf.required = True
                    rt.fields.append(rf)

            if 'license-key' in fields:
                field = fields.pop('license-key')
                field_name = field['name']
                rf = RecordTypeField.create('licenseNumber', field_name)
                if field.get('required') is True:
                    rf.required = True
                rt.fields.append(rf)

            for email_slug in ('email', 'email-address'):
                if email_slug in fields:
                    field = fields.pop(email_slug)
                    field_name = field['name']
                    rf = RecordTypeField.create('email', field_name)
                    if field.get('required') is True:
                        rf.required = True
                    rt.fields.append(rf)

            for url_slug in ('website', 'blog', 'resource', 'url', 'tenant'):
                if url_slug in fields:
                    field = fields.pop(url_slug)
                    field_name = field['name']
                    rf = RecordTypeField.create('url', field_name)
                    if field.get('required') is True:
                        rf.required = True
                    rt.fields.append(rf)

            for phone_slug in ('contact-number', 'contact-phone', 'work-phone', 'home-phone', 'mobile-phone', 'fax'):
                if phone_slug in fields:
                    field = fields.pop(phone_slug)
                    field_name = field['name']
                    rf = RecordTypeField.create('phone', field_name)
                    if field.get('required') is True:
                        rf.required = True
                    rt.fields.append(rf)

            has_files = False
            for field in fields.values():
                field_name = field.get('name')
                field_type = field.get('type')
                if field_type == 'File':
                    has_files = True
                else:
                    ft = 'text'
                    if field_type == 'Notes':
                        ft = 'multiline'
                    elif field_type == 'Password':
                        ft = 'secret'
                    elif field_type == 'URL':
                        ft = 'url'
                    elif field_type in ('List', 'URL List'):
                        continue
                    rf = RecordTypeField.create(ft, field_name)
                    if field.get('required') is True:
                        rf.required = True
                    rt.fields.append(rf)
            if has_files:
                rf = RecordTypeField.create('fileRef', '')
                rt.fields.append(rf)

            yield rt
