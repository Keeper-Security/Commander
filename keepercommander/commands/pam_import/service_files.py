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

"""Attachment and script files of the import JSON in Service Mode.

A Service Mode request must not make Commander read the host disk, so ``pam project import``, ``extend`` and ``update``
all treat attachment and script files the same way: they are disabled. The API layer already refuses a request whose
FILEDATA names such a file (``RequestValidator.validate_pam_filedata_paths``, HTTP 403); the commands drop the entries
themselves too, with one warning, for any request that reaches them another way.

The API layer uses the rule below too (``has_file_entries``): under a key ``attachments`` or ``scripts`` (at any depth,
any case) an entry is a file when it is a non-empty string or a dict whose ``file`` is a non-empty string. A string
holding a JSON object or list is searched as well, since the importer decodes such strings into users and resources.

The import JSON itself (``--filename``) is host input too: in Service Mode it must be the FILEDATA file the API layer
wrote into this request's own temp directory (``params.service_request_temp_dir``, set by ``CommandExecutor``). Anything
else - another path, inline JSON text, or no request directory at all - is refused with one constant message, before the
disk is touched, so the command is neither a file reader nor a path-existence oracle.
"""

from __future__ import annotations

import copy
import json
import logging
import os
from typing import Any, Tuple

from ...display import bcolors
from ...error import CommandError

FILE_KEYS = ('attachments', 'scripts')


def service_mode_files_warning(count: int) -> str:
    return f'attachments and script files are disabled in Service Mode - skipped {count} file(s)'


def _is_file_entry(entry: Any) -> bool:
    if isinstance(entry, str):
        return bool(entry.strip())
    if isinstance(entry, dict):
        path = entry.get('file')
        return isinstance(path, str) and bool(path.strip())
    return False


def _decode_json_text(value: str) -> Any:
    """The object or list a JSON string holds, or None. The importer's loaders decode such strings
    (``json.loads(data) if isinstance(data, str)``), so a user written as a JSON string still carries its files."""
    text = value.strip()
    if not text.startswith(('{', '[', '"')):
        return None
    try:
        decoded = json.loads(text)
    except (ValueError, RecursionError):     # the importer cannot decode it either
        return None
    return decoded if isinstance(decoded, (dict, list, str)) else None


def _strip(value: Any) -> Tuple[Any, int]:
    """*value* without its file entries, and how many were removed; dicts and lists are changed in place."""
    removed = 0
    if isinstance(value, dict):
        for key in list(value):
            item = value[key]
            if str(key).lower() in FILE_KEYS:
                entries = item if isinstance(item, list) else [item]
                kept = [e for e in entries if not _is_file_entry(e)]
                removed += len(entries) - len(kept)
                for i, entry in enumerate(kept):
                    kept[i], count = _strip(entry)
                    removed += count
                if isinstance(item, list):
                    value[key] = kept
                elif len(kept) != len(entries):
                    value[key] = []
            else:
                value[key], count = _strip(item)
                removed += count
    elif isinstance(value, list):
        for i, item in enumerate(value):
            value[i], count = _strip(item)
            removed += count
    elif isinstance(value, str):
        decoded = _decode_json_text(value)
        if decoded is not None:
            stripped, count = _strip(decoded)
            if count:
                return stripped, count
    return value, removed


def strip_files(data: Any) -> int:
    """Remove every attachment / script file entry from *data* (in place); return how many were removed.

    JSON strings are searched too: one that holds file entries is replaced by its decoded, stripped value."""
    return _strip(data)[1]


def has_file_entries(data: Any) -> bool:
    """True when *data* holds an attachment / script file entry anywhere (strip_files' rule; *data* is not changed)."""
    return strip_files(copy.deepcopy(data)) > 0


def skip_files_in_service_mode(params: Any, data: Any) -> int:
    """In Service Mode: drop the file entries of *data* and warn once. Returns the number dropped (0 outside it)."""
    if not getattr(params, 'service_mode', False):
        return 0
    removed = strip_files(data)
    if removed:
        logging.warning(f'{bcolors.WARNING}WARNING: {service_mode_files_warning(removed)}{bcolors.ENDC}')
    return removed


SAMPLE_DATA_SERVICE_MODE_MSG = (
    'sample data (--sample-data / -s, JSON "options.generate_sample_data") is not available in Service Mode: '
    'it writes docker-compose.yaml and docker-seccomp.json to the host disk'
)


def refuse_sample_data_in_service_mode(params: Any) -> bool:
    """In Service Mode: log the refusal and return True (the caller must stop before any vault write)."""
    if not getattr(params, 'service_mode', False):
        return False
    logging.error(f'{bcolors.FAIL}{SAMPLE_DATA_SERVICE_MODE_MSG}{bcolors.ENDC}')
    return True


HOST_INPUT_SERVICE_MODE_MSG = 'Local filesystem access is not permitted through Service Mode'


def _is_inside(path: str, root: str) -> bool:
    try:
        resolved = os.path.normcase(os.path.realpath(os.path.expanduser(path)))
        base = os.path.normcase(os.path.realpath(root))
        return resolved != base and os.path.commonpath([resolved, base]) == base
    except (OSError, ValueError):       # other drive, NUL byte, unresolvable path
        return False


def require_service_input_file(params: Any, file_name: str, prog: str) -> None:
    """In Service Mode: raise unless *file_name* is a file inside this request's FILEDATA directory.

    The message is the same for every refusal and never names the path; nothing about the caller's value is read
    from the disk before the decision, so the outcome says nothing about which host paths exist. No-op outside it.
    """
    if not getattr(params, 'service_mode', False):
        return
    request_dir = getattr(params, 'service_request_temp_dir', None)
    if not (isinstance(file_name, str) and file_name and isinstance(request_dir, str) and request_dir
            and _is_inside(file_name, request_dir)):
        raise CommandError(prog, HOST_INPUT_SERVICE_MODE_MSG)
