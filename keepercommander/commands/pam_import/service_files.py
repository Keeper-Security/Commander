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

The rule below is the one of the API layer: under a key ``attachments`` or ``scripts`` (at any depth, any case) an
entry is a file when it is a non-empty string or a dict whose ``file`` is a non-empty string.

The import JSON itself (``--filename``) is host input too: in Service Mode it must be the FILEDATA file the API layer
wrote into this request's own temp directory (``params.service_request_temp_dir``, set by ``CommandExecutor``). Anything
else - another path, inline JSON text, or no request directory at all - is refused with one constant message, before the
disk is touched, so the command is neither a file reader nor a path-existence oracle.
"""

from __future__ import annotations

import logging
import os
from typing import Any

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


def strip_files(data: Any) -> int:
    """Remove every attachment / script file entry from *data* (in place); return how many were removed."""
    removed = 0
    if isinstance(data, dict):
        for key in list(data):
            value = data[key]
            if str(key).lower() in FILE_KEYS:
                entries = value if isinstance(value, list) else [value]
                kept = [e for e in entries if not _is_file_entry(e)]
                removed += len(entries) - len(kept)
                for entry in kept:
                    removed += strip_files(entry)
                if isinstance(value, list):
                    data[key] = kept
                elif len(kept) != len(entries):
                    data[key] = []
            else:
                removed += strip_files(value)
    elif isinstance(data, list):
        for item in data:
            removed += strip_files(item)
    return removed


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
