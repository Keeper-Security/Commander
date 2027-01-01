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

import abc
import importlib
import io
import json
import logging
import os.path
import zipfile
from contextlib import contextmanager
from dataclasses import dataclass
from typing import List, Optional, Union, Dict, Iterable, Type, Any

from .. import vault, record_types
from ..error import CommandError
from ..params import KeeperParams

PathDelimiter = '\\'


def normalize_folder_path(path):
    # type: (Optional[str]) -> str
    """Fold a Delinea or Keeper folder path into one comparable key.

    Secret Server paths use a leading backslash. Keeper paths built from
    folder names do not. Both separators are treated as backslash.
    """
    text = (path or '').replace('/', '\\').strip()
    return text.strip('\\').casefold()
TWO_FACTOR_CODE = 'TFC:Keeper'
FIELD_TYPE_ONE_TIME_CODE = 'oneTimeCode'


def replace_email_domain(email, old_domain, new_domain):
    # type: (str, Optional[str], Optional[str]) -> str
    if old_domain and new_domain and email.endswith(f'@{old_domain}'):
        email_user, domain = email.split('@')
        return f'{email_user}@{new_domain}'
    else:
        return email


def importer_for_format(input_format):
    full_name = 'keepercommander.importer.' + input_format
    try:
        module = importlib.import_module(full_name)
        if hasattr(module, 'Importer'):
            return module.Importer
        raise Exception('Cannot resolve importer for format {}'.format(input_format))
    except ModuleNotFoundError as e:
        raise CommandError('', f'The required module is not installed:\n\tpip install {e.name}')


def exporter_for_format(output_format):
    full_name = 'keepercommander.importer.' + output_format
    try:
        module = importlib.import_module(full_name)
        if hasattr(module, 'Exporter'):
            return module.Exporter
        raise Exception('Cannot resolve exporter for format {}'.format(output_format))
    except ModuleNotFoundError as e:
        raise CommandError('', f'The required module is not installed:\n\tpip install {e.name}')


def strip_path_delimiter(name, delimiter=PathDelimiter):
    folder = name.strip()
    if folder == delimiter:
        return ''
    if len(folder) > 1:
        if folder[:1] == delimiter and folder[:2] != delimiter*2:
            folder = folder[1:].strip()
    if len(folder) > 1:
        if folder[-1:] == delimiter and folder[-2:] != delimiter*2:
            folder = folder[:-1].strip()
    return folder


def path_components(path, delimiter=PathDelimiter):    # type: (str, str) -> Iterable[str]
    p = path.strip()
    pos = 0
    while pos < len(p):
        idx = p.find(delimiter, pos)
        if idx >= 0:
            if idx+1 < len(p):
                if p[idx+1] == delimiter:
                    pos = idx + 2
                    continue
            comp = p[:idx].strip()
            p = p[idx+1:].strip()
            pos = 0
            if len(comp) > 0:
                yield comp.replace(2*delimiter, delimiter)
        else:
            p = strip_path_delimiter(p, delimiter=delimiter)
            if len(p) > 0:
                yield p.replace(2*delimiter, delimiter)
                p = ''


def flatten_path_components(comps, max_len):
    # type: (List[str], Optional[int]) -> List[str]
    """Collapse *comps* to at most *max_len* entries.

    Levels 1..(max_len-1) are kept as a normal chain; the path's own final
    component is then attached directly under that chain, skipping any
    intermediate levels in between. Folder names are never merged or
    renamed - distinct branches that overflow under the same kept ancestor
    simply become separate sibling folders under it.
    """
    if not max_len or len(comps) <= max_len:
        return comps
    max_len = max(max_len, 1)
    return comps[:max_len - 1] + comps[-1:]


def check_if_bool(value):
    return value is None or type(value) == bool


class Permission:
    def __init__(self):
        self.uid = None
        self.name = None
        self.manage_users = None
        self.manage_records = None
        self.role = None  # NSF role name: viewer, content-manager, full-manager, …


class RecordShare:
    """Direct record share. name is the user. can_edit and can_share are bool."""

    def __init__(self, name, can_edit, can_share):
        if not isinstance(name, str) or not name.strip():
            raise CommandError('import', 'record share. property \'name\' cannot be empty')
        if type(can_edit) is not bool or type(can_share) is not bool:
            raise CommandError('import', 'record share. properties \'can_edit\' and \'can_share\' should be boolean')
        self.name = name.strip()
        self.can_edit = can_edit
        self.can_share = can_share

    def to_dict(self):
        return {
            'name': self.name,
            'can_edit': self.can_edit,
            'can_share': self.can_share,
        }


class SharedFolder:
    def __init__(self):
        self.uid = None
        self.path = None
        self.manage_users = None
        self.manage_records = None
        self.can_edit = None
        self.can_share = None
        self.permissions = None  # type: Optional[List[Permission]]
        self.break_inheritance = None  # type: Optional[bool]

    def validate(self):
        if not self.path:
            raise CommandError('import', 'shared folder. path cannot be empty')
        for attr in ['manage_users', 'manage_records', 'can_edit', 'can_share']:
            if hasattr(self, attr):
                if not check_if_bool(getattr(self, attr)):
                    raise CommandError('import', 'shared folder. property \'{0}\' should be a boolean'.format(attr))
        if self.permissions:
            for p in self.permissions:
                if not p.name and not p.uid:
                    raise CommandError('import', 'shared folder permission. property \'name\' cannot be empty'.format(attr))
                for attr in ['manage_users', 'manage_records']:
                    if hasattr(p, attr):
                        if not check_if_bool(getattr(p, attr)):
                            raise CommandError('import', 'shared folder permission. property \'{0}\' should be a boolean'.format(attr))


class NestedSharedFolder:
    """A Nested Share Folder. Kept apart from SharedFolder so classic shared folder code never picks it up.

    permissions holds only direct grants; each Permission carries an NSF role.
    An empty permissions list means the folder only inherits access from its parent.
    """
    def __init__(self):
        self.uid = None                # type: Optional[str]
        self.path = None               # type: Optional[str]
        self.permissions = None        # type: Optional[List[Permission]]
        self.break_inheritance = None  # type: Optional[bool]

    def validate(self):
        if not self.path:
            raise CommandError('import', 'nested shared folder. path cannot be empty')
        if not check_if_bool(self.break_inheritance):
            raise CommandError('import', 'nested shared folder. property \'break_inheritance\' should be a boolean')
        for p in self.permissions or []:
            if not p.name and not p.uid:
                raise CommandError('import', 'nested shared folder permission. property \'name\' cannot be empty')


class Team:
    def __init__(self):
        self.uid = None
        self.name = None
        self.members = None   # type: Optional[List[str]]

    def validate(self):
        if not self.name:
            raise CommandError('', 'Team name cannot be empty')


class Attachment(abc.ABC):
    def __init__(self):
        self.file_uid = None
        self.name = None
        self.size = None
        self.mime = None

    @abc.abstractmethod
    def open(self):  # type: () -> io.BufferedIOBase
        pass

    def prepare(self):   # type: () -> None
        """ populate size if empty """
        pass


class Folder:
    def __init__(self):
        self.uid = None        # type: Optional[str]
        self.domain = None     # type: Optional[str]
        self.path = None       # type: Optional[str]
        self.can_edit = None   # type: Optional[str]
        self.can_share = None  # type: Optional[str]
        self.is_nsf = None     # type: Optional[bool]

    def get_folder_path(self):
        path = self.domain or ''
        if self.path:
            if path:
                path = path + PathDelimiter
            path = path + self.path
        return path


class EmptyFolder:
    """A folder that holds no records. Carried so that an export/import round trip keeps the folder structure."""
    def __init__(self):
        self.folders = []   # type: List[Folder]


class RecordField:
    def __init__(self, type=None, label=None, value=None):
        self.type = type    # type: Optional[str]
        self.label = label   # type: Optional[str]
        self.value = value   # type: any

    def name_key(self):
        if self.type and self.label:
            return f'${self.type.lower()}.{self.label.lower()}'
        elif self.type:
            return f'${self.type.lower()}'
        else:
            return (self.label or '').lower()

    @staticmethod
    def hash_value(value):  # type: (any) -> str
        if not value:
            return ''
        if isinstance(value, str):
            value = value.strip()
        elif isinstance(value, list):
            value = [RecordField.hash_value(x) for x in value]
            value = '|'.join((x for x in value if x))
        elif isinstance(value, dict):
            value = json.dumps(value, sort_keys=True, separators=(',', ':'))
        else:
            value = str(value)
        return value

    def hash_key(self):  # type: () -> Optional[str]
        value = RecordField.hash_value(self.value)
        if value:
            name = self.name_key()
            return f'{name}:{value}'


class RecordReferences:
    def __init__(self, type='', label=None):
        self.type = type
        self.label = label  # type: Optional[str]
        self.uids = []      # type: List[Any]


@dataclass(frozen=True)
class NsfRecordShare:
    """Direct NSF record-level share entry queued during import."""

    recipient_email: Optional[str] = None
    role: Optional[str] = None


class Record:
    def __init__(self):
        self.uid = None          # type: Optional[Any]
        self.type = None         # type: Optional[str]
        self.title = None        # type: Optional[str]
        self.login = None        # type: Optional[str]
        self.password = None     # type: Optional[str]
        self.login_url = None    # type: Optional[str]
        self.notes = None        # type: Optional[str]
        self.last_modified = 0
        self.fields = []         # type: List[RecordField]
        self.folders = None      # type: Optional[List[Folder]]
        self.shares = None       # type: Optional[List[RecordShare]]
        # Membership download: write uid and shares only. No record fields.
        self.shares_only = False
        self.attachments = None  # type: Optional[List[Attachment]]
        self.references = None   # type: Optional[List[RecordReferences]]
        self.schema = None       # type: Optional[List[RecordSchemaField]]
        self.nsf_record_shares = None  # type: Optional[List[NsfRecordShare]]

    def validate(self):
        if not self.title:
            raise CommandError('import', 'Record: title cannot be empty')
        if self.folders:
            for f in self.folders:
                for attr in ['can_edit', 'can_share']:
                    if hasattr(f, attr):
                        if not check_if_bool(getattr(f, attr)):
                            raise CommandError('import', f'Record \'{self.title}\': folder property \'{attr}\' should be boolean')
        if self.nsf_record_shares:
            for share in self.nsf_record_shares:
                if not isinstance(share, NsfRecordShare) or not share.recipient_email or not share.role:
                    raise CommandError(
                        'import',
                        f"Record '{self.title}': nsf_record_shares entries must specify recipient_email and role",
                    )


class RecordSchemaField:
    def __init__(self):
        self.ref = ''
        self.label = ''
        self.required = None   # type: Optional[bool]


class File:
    def __init__(self):
        self.file_id = None
        self.title = None
        self.name = None
        self.size = None
        self.key = None
        self.mime = None

    def open(self):
        raise NotImplementedError()

    def validate(self):
        pass


class RecordTypeField:
    def __init__(self):
        self.type = ''
        self.label = ''
        self.required = None   # type Optional[bool]

    @classmethod
    def create(cls, field_type, field_label):  # type: (str, str) -> 'RecordTypeField'
        f = cls()
        f.type = field_type
        f.label = field_label
        return f


class RecordType:
    def __init__(self):
        self.name = ''
        self.description = ''
        self.fields = []  # type: List[RecordTypeField]


class BaseImporter(abc.ABC):
    verbose_import_summary = False

    def execute(self, name, **kwargs):
        # type: (BaseImporter, str, ...) -> Iterable[Union[Record, SharedFolder, File]]
        yield from self.do_import(name, **kwargs)

    @abc.abstractmethod
    def do_import(self, filename, **kwargs):
        # type: (BaseImporter, str, ...) -> Iterable[Union[Record, SharedFolder, File]]
        pass

    def extension(self):
        return ''

    def support_folder_filter(self):
        return False

    def support_add_users(self):
        """
        Indicates if this importer can provision source users as Keeper Enterprise users
        """
        return False

    def support_add_teams(self):
        """
        Indicates if this importer can create Keeper teams from source groups
        """
        return False

    @staticmethod
    def import_field(field_type, field_value):  # type: (str, str) -> any
        if not field_value:
            return None
        if not field_type:
            return field_value
        if field_type in {'text', 'multiline', 'secret', 'note'}:
            return field_value
        if field_type == 'date':
            try:
                return int(field_value)
            except:
                return None
        if field_type == 'privateKey':
            return vault.TypedField.import_ssh_key_field(field_value)
        if field_type == 'checkbox':
            return field_value.lower() in ('1', 't', 'true')

        str_values = field_value.split('\n')
        values = []
        value_type = None     # type: Optional[Type]
        if field_type in record_types.RecordFields:
            rf = record_types.RecordFields[field_type]
            if rf.type in record_types.FieldTypes:
                ft = record_types.FieldTypes[rf.type]
                value_type = type(ft.value)
        for str_value in str_values:
            v = None
            if value_type == dict:
                if len(str_value) >= 2:
                    if str_value[0] == '{' and str_value[-1] == '}':
                        try:
                            v = json.loads(str_value)
                        except:
                            pass
            if not v:
                if field_type == 'host':
                    v = vault.TypedField.import_host_field(str_value)
                elif field_type == 'phone':
                    v = vault.TypedField.import_phone_field(str_value)
                elif field_type == 'name':
                    v = vault.TypedField.import_name_field(str_value)
                elif field_type == 'address':
                    v = vault.TypedField.import_address_field(str_value)
                elif field_type == 'securityQuestion':
                    v = vault.TypedField.import_q_and_a_field(str_value)
                elif field_type == 'paymentCard':
                    v = vault.TypedField.import_card_field(str_value)
                elif field_type == 'bankAccount':
                    v = vault.TypedField.import_account_field(str_value)
                elif field_type == 'schedule':
                    v = vault.TypedField.import_schedule_field(str_value)
                else:
                    if value_type == int:
                        try:
                            v = int(str_value)
                        except:
                            pass
                    elif value_type == bool:
                        v = str_value.lower() in ('1', 't', 'true')
                    else:
                        v = str_value
            if v:
                values.append(v)
        if values:
            if len(values) == 1:
                return values[0]
            return values

    @staticmethod
    def adjust_field_label(record, field_type, field_label, fields):
        # type: (Record, str, str, List[Dict]) -> str
        if not isinstance(fields, list):
            return field_label
        if field_type == 'text':
            return field_label
        field = next((x for x in fields if x['$ref'] == field_type), None)
        if not field:
            return field_label
        fl = field.get('label', '')
        if fl == field_label:
            return field_label
        for f in record.fields:
            if f.type == field_type and f.label == fl:
                return field_label
        return fl


def detect_file_format(path):   # type: (str) -> Optional[str]
    """Best-effort guess of an import file's real format: 'json', 'csv', 'zip', or None when unsure."""
    try:
        if zipfile.is_zipfile(path):
            return 'zip'
        with open(path, 'rb') as f:
            head = f.read(65536)
    except OSError:
        return None
    text = head.decode('utf-8-sig', errors='ignore').lstrip()
    if not text:
        return None
    if text[0] in '{[':
        try:
            with open(path, 'r', encoding='utf-8-sig') as f:
                json.load(f)
            return 'json'
        except (ValueError, OSError):
            pass
    first_line = text.partition('\n')[0]
    if path.lower().endswith('.csv') or ',' in first_line:
        return 'csv'
    return None


def ensure_file_format(path, expected):     # type: (str, str) -> None
    """Raise a clear error when *path* is recognizably a different format than the one requested with --format."""
    actual = detect_file_format(path)
    if actual == 'zip':     # Commander's zip export is a JSON export with attachments
        actual = 'json'
    if actual and actual != expected:
        raise CommandError('', f'Error: Invalid file format.\n'
                               f'The specified format is {expected.upper()}, but the provided file is {actual.upper()}.\n'
                               f'Please use --format {actual} for this file.')


class BaseFileImporter(BaseImporter, abc.ABC):
    def __init__(self):
        super(BaseFileImporter, self).__init__()

    def _path_candidates(self, name):
        # type: (str) -> List[str]
        """Yield existing-path candidates for *name* (exact, +ext, sample .ext.txt)."""
        path = os.path.expanduser(name)
        candidates = [path]
        ext = (self.extension() or '').lstrip('.')
        if ext:
            lower = path.lower()
            ext_suffix = '.' + ext.lower()
            ext_txt_suffix = ext_suffix + '.txt'
            if lower.endswith(ext_txt_suffix):
                pass
            elif lower.endswith(ext_suffix):
                # foo.json → also try foo.json.txt (sample_data convention)
                candidates.append(path + '.txt')
            else:
                # foo → foo.json, foo.json.txt, foo.txt
                candidates.append(path + '.' + ext)
                candidates.append(path + '.' + ext + '.txt')
                candidates.append(path + '.txt')
        # Deduplicate while preserving order
        seen = set()
        for candidate in candidates:
            if candidate in seen:
                continue
            seen.add(candidate)
            yield candidate

    def resolve_file_path(self, name):
        # type: (str) -> str
        """Resolve an import file path, trying common extensions and sample suffixes."""
        try:
            json.loads(name)
            return name
        except ValueError:
            pass

        tried = []
        for candidate in self._path_candidates(name):
            tried.append(candidate)
            if os.path.isfile(candidate):
                return candidate
        hint = ''
        ext = (self.extension() or '').lstrip('.')
        if ext:
            hint = f' (tried: {", ".join(tried[:4])}{"…" if len(tried) > 4 else ""})'
        raise CommandError('import', f'File \'{name}\' does not exist{hint}')

    def execute(self, name, **kwargs):
        # type: (str, ...) -> Iterable[Union[Record, SharedFolder, File]]
        path = self.resolve_file_path(name)
        yield from self.do_import(path, **kwargs)


class BaseExporter(abc.ABC):
    def __init__(self):
        self.max_size = 10 * 1024 * 1024

    def execute(self, filename, items, **kwargs):
        # type: (str, List[Union[Record, SharedFolder, File, Team]], ...) -> None
        if filename:
            filename = os.path.expanduser(filename)
            if filename.find('.') < 0:
                ext = self.extension()
                if ext:
                    filename = filename + '.' + ext
        elif not self.supports_stdout():
            raise CommandError('export', 'File name parameter is required.')

        self.do_export(filename, items, **kwargs)

    @abc.abstractmethod
    def do_export(self, filename, records, **kwargs):
        # type: (str, List[Union[Record, SharedFolder, File, Team]], ...) -> None
        pass

    def has_shared_folders(self):
        return False

    def has_nested_shared_folders(self):
        return False

    def has_empty_folders(self):
        return False

    def has_attachments(self):
        return False

    def extension(self):
        return ''

    def supports_stdout(self):
        return False

    def supports_v3_record(self):
        return True

    @staticmethod
    def export_field(field_type, field_value):  # type: (str, any) -> str
        if not field_value:
            return ''

        if isinstance(field_value, str):
            return field_value
        if isinstance(field_value, list):
            values = []
            for value in field_value:
                v = BaseExporter.export_field(field_type, value)
                if v:
                    values.append(v)
            return '\n'.join((x.replace('\n', ' ') for x in values))
        if isinstance(field_value, dict):
            if field_type == 'host':
                return vault.TypedField.export_host_field(field_value)
            if field_type == 'phone':
                return vault.TypedField.export_phone_field(field_value)
            if field_type == 'name':
                return vault.TypedField.export_name_field(field_value)
            if field_type == 'address':
                return vault.TypedField.export_address_field(field_value)
            if field_type == 'securityQuestion':
                return vault.TypedField.export_q_and_a_field(field_value)
            if field_type == 'paymentCard':
                return vault.TypedField.export_card_field(field_value)
            if field_type == 'bankAccount':
                return vault.TypedField.export_account_field(field_value)
            if field_type in ('keyPair', 'privateKey'):
                return vault.TypedField.export_ssh_key_field(field_value)
            if field_type == 'schedule':
                return vault.TypedField.export_schedule_field(field_value)
            return json.dumps(field_value)

        return str(field_value)


class BytesAttachment(Attachment):
    def __init__(self, name, buffer):  # type: (str, bytes) -> None
        Attachment.__init__(self)
        self.name = name
        self.data = buffer
        self.size = len(buffer)

    @contextmanager
    def open(self):
        yield io.BytesIO(self.data)


class BaseDownloadMembership(abc.ABC):
    @abc.abstractmethod
    def download_membership(self, params, **kwargs):    # type: (KeeperParams, ...) -> Iterable[Union[SharedFolder, Team]]
        pass


class BaseDownloadRecordType(abc.ABC):
    @abc.abstractmethod
    def download_record_type(self, params, **kwargs):   # type: (KeeperParams, ...) -> Iterable[RecordType]
        pass
