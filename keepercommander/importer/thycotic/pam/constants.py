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
"""Shared enumerations and lookup tables for Delinea PAM import."""

from __future__ import annotations

from enum import Enum

import re

# Secret Server's built-in personal-folder root. It is not a shared folder.
PERSONAL_FOLDERS_ROOT_ID = 1

# File fields the secret payload refuses to inline. Compared casefolded.
DELINEA_UNVIEWABLE_FILE_PLACEHOLDER = 'the file contents are not viewable'

# Delinea reports an unset changer port as -1. Keep the built-in default.
DELINEA_UNSET_PORT_SENTINEL = '-1'

# Owner-only mode for import JSON written to disk.
PRIVATE_FILE_MODE = 0o600

# Mask written in place of passwords, keys, and tokens.
REDACTED_SECRET_VALUE = '***'

# Keeper pamConfiguration records are version 6.
PAM_CONFIG_RECORD_VERSION = 6

# Sub-folder leaves created under each imported Delinea folder.
RESOURCES_SUBFOLDER_SUFFIX = ' - Resources'
USERS_SUBFOLDER_SUFFIX = ' - Users'

# Management and session ports used when a changer does not set one.
DEFAULT_LDAPS_PORT = '636'
DEFAULT_RDP_PORT = '3389'
DEFAULT_WINRM_TLS_PORT = '5986'

# Spreadsheet formula triggers. A leading apostrophe is added on CSV export.
CSV_FORMULA_PREFIXES = frozenset(('=', '+', '-', '@', '\t', '\r'))

# SSH command restriction keys, checked in order on the secret, then on its settings payload.
SSH_RESTRICTION_KEYS = ('restrictSshCommands', 'enableSshCommandRestrictions')
SSH_RESTRICTION_POLICY_GROUP = 'securityItems'
SSH_RESTRICTION_POLICY_ITEM = 'enableSshCommandRestrictions'
SSH_COMMAND_RESTRICTIONS_ACTION = (
    'SSH command restrictions are not imported; enforce equivalent '
    'restrictions before enabling the connection'
)
SSH_COMMAND_RESTRICTIONS_UNVERIFIED_ACTION = (
    'SSH command restrictions could not be verified because settings or policy '
    'could not be read; verify equivalent restrictions before enabling the connection'
)

_FRACTIONAL_SECONDS_RE = re.compile(r'(\.\d{6})\d+')

class FeatureMode(Enum):
    """Keeper three-state feature flag written into pam_settings."""

    ON = 'on'
    OFF = 'off'
    DEFAULT = 'default'


class RotationMode(Enum):
    """Keeper pamUser rotation engine."""

    GENERAL = 'general'
    IAM_USER = 'iam_user'
    SCRIPTS_ONLY = 'scripts_only'


class ScheduleType(Enum):
    """Keeper rotation schedule discriminator."""

    ON_DEMAND = 'on-demand'
    CRON = 'cron'


class RotationState(Enum):
    """Whether Delinea auto-change is on, off, or cannot be represented."""

    ENABLED = 'enabled'
    DISABLED = 'disabled'
    UNSUPPORTED = 'unsupported'


class RecordType(Enum):
    """Keeper record types produced by the Delinea mapper."""

    LOGIN = 'login'
    PAM_USER = 'pamUser'
    PAM_MACHINE = 'pamMachine'
    PAM_DATABASE = 'pamDatabase'
    PAM_DIRECTORY = 'pamDirectory'
    PAM_REMOTE_BROWSER = 'pamRemoteBrowser'


class PrincipalKind(Enum):
    """Delinea principal translated into a Keeper user or team."""

    USER = 'user'
    TEAM = 'team'


class NsfRole(str, Enum):
    """Keeper Nested Share Folder role names.

    ``(str, Enum)`` instead of ``StrEnum`` (Python 3.11+); Commander supports 3.9+.
    """

    def __str__(self) -> str:  # match StrEnum: str(member) is the value
        return self.value

    FULL_MANAGER = 'full-manager'
    CONTENT_SHARE_MANAGER = 'content-share-manager'
    CONTENT_MANAGER = 'content-manager'
    SHARE_MANAGER = 'share-manager'
    VIEWER = 'viewer'
    REQUESTOR = 'requestor'


class PolicyApplyType(Enum):
    """Delinea ``policyApplyType`` values that drive precedence."""

    ENFORCED = 'Enforced'
    DEFAULT = 'Default'
    NOT_SET = 'NotSet'


class PolicySource(Enum):
    """Where an effective setting value came from."""

    POLICY_ENFORCED = 'policy_enforced'
    SECRET = 'secret'
    POLICY_DEFAULT = 'policy_default'
    TEMPLATE = 'template'

    @property
    def is_inherited(self) -> bool:
        """True when a Secret Policy, not the secret itself, supplied the value."""
        return self in (PolicySource.POLICY_ENFORCED, PolicySource.POLICY_DEFAULT)


class FindingCategory(Enum):
    """Manual-action categories printed in the import report."""

    SECRET = 'Secret'
    SECRET_PERMISSION = 'Secret permission'
    FOLDER = 'Folder'
    FOLDER_PERMISSIONS = 'Folder permissions'
    PERMISSION = 'Permission'
    HOST = 'Host'
    PASSWORD_CHANGER = 'Password changer'
    PASSWORD_COMPLEXITY = 'Password complexity'
    ROTATION_SCHEDULE = 'Rotation schedule'
    ADMIN_CREDENTIALS = 'Administrative credentials'
    SESSION_RECORDING = 'Session recording'
    RDP_LAUNCHER = 'RDP launcher'
    SECRET_SERVER_READ = 'Secret Server read'
    GATEWAY = 'Gateway'
    NESTED_SHARE_FOLDERS = 'Nested Share Folders'


# Record types that receive pam_settings. Login records do not.
PAM_RESOURCE_TYPES = frozenset((
    RecordType.PAM_MACHINE.value,
    RecordType.PAM_DATABASE.value,
    RecordType.PAM_DIRECTORY.value,
    RecordType.PAM_REMOTE_BROWSER.value,
))

# Launcher types that authenticate as a different secret.
CONNECT_AS_LAUNCHER_TYPES = frozenset((
    'ConnectAsSecret',
    'ConnectAsDifferentSecret',
))

# Secret item slugs from Delinea Platform
HOST_SLUGS = frozenset(('machine', 'server', 'host', 'ip-address---host-name'))
DOMAIN_SLUGS = frozenset(('domain',))
LOGIN_SLUGS = frozenset(('username',))
PASSWORD_SLUGS = frozenset(('password',))
PORT_SLUGS = frozenset(('port',))
URL_SLUGS = frozenset(('url', 'website'))
PRIVATE_KEY_SLUGS = frozenset(('private-key',))
KEY_FILE_SLUGS = frozenset(('private-key', 'public-key'))
DISTINGUISHED_NAME_SLUGS = frozenset(('distinguished-name', 'distinguishedname'))
DATABASE_SLUGS = frozenset(('database', 'database-name', 'initial-catalog'))

CROSSWALK_CSV_COLUMNS = (
    'changer_id',
    'changer_name',
    'templates',
    'secret_count',
    'record_type',
    'rotation',
    'protocol',
    'port',
    'connection_port',
    'database_type',
    'directory_type',
    'operating_system',
)

CROSSWALK_MAPPING_FIELDS = (
    'rotation',
    'protocol',
    'port',
    'connection_port',
    'database_type',
    'directory_type',
    'operating_system',
)

# Record types a crosswalk row may name.
CROSSWALK_RECORD_TYPES = frozenset((
    RecordType.PAM_MACHINE.value,
    RecordType.PAM_DATABASE.value,
    RecordType.PAM_DIRECTORY.value,
    RecordType.LOGIN.value,
))

VALID_ROTATION_MODES = frozenset(member.value for member in RotationMode)

VALID_PROTOCOLS = frozenset((
    'rdp', 'vnc', 'telnet', 'ssh', 'kubernetes', 'http',
    'sql-server', 'postgresql', 'mysql', 'mariadb', 'oracle',
    'mongodb', 'redis', 'elasticsearch', 'clickhouse', 'dynamodb',
))

VALID_DATABASE_TYPES = frozenset(('mssql', 'mysql', 'postgresql', 'oracle'))

VALID_DIRECTORY_TYPES = frozenset(('active_directory', 'openldap'))

VALID_OPERATING_SYSTEMS = frozenset(('windows', 'linux', 'macos', 'unix'))

# Quartz day-of-week, Sunday first, matching Keeper's cron weekday numbers.
QUARTZ_WEEKDAYS = ('SUN', 'MON', 'TUE', 'WED', 'THU', 'FRI', 'SAT')

QUARTZ_SHORT_TO_FULL_DAY = {
    'SUN': 'sunday',
    'MON': 'monday',
    'TUE': 'tuesday',
    'WED': 'wednesday',
    'THU': 'thursday',
    'FRI': 'friday',
    'SAT': 'saturday',
}

QUARTZ_DAY_ALIASES = {
    'sun': 'SUN', 'sunday': 'SUN',
    'mon': 'MON', 'monday': 'MON',
    'tue': 'TUE', 'tues': 'TUE', 'tuesday': 'TUE',
    'wed': 'WED', 'wednesday': 'WED',
    'thu': 'THU', 'thur': 'THU', 'thurs': 'THU', 'thursday': 'THU',
    'fri': 'FRI', 'friday': 'FRI',
    'sat': 'SAT', 'saturday': 'SAT',
}

# Delinea week-of-month labels. "Fifth" is not a Quartz occurrence Keeper accepts.
WEEK_INSTANCE_ALIASES = {
    'first': '1', '1': '1',
    'second': '2', '2': '2',
    'third': '3', '3': '3',
    'fourth': '4', '4': '4',
    'last': 'L', 'l': 'L',
}

_MONTHLY_DOW_KEYS = (
    'changeEveryMonthsInstanceTarget',
    'monthlyDay',
    'monthlyDayOfWeek',
    'weekDay',
    'dayOfWeek',
)
_MONTHLY_NTH_KEYS = (
    'changeEveryMonthsInstance',
    'monthlyDayOrder',
    'monthlyWeekOrder',
    'weekNumber',
    'weekOfMonth',
)
