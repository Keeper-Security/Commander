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

from __future__ import annotations
import argparse
import json
import logging
import os.path
import re

from enum import Enum
from itertools import chain
from pathlib import Path
from typing import Any, Dict, Optional, List, Union

from ..pam.jit_utils import is_jit_elevation_active, parse_elevation_expiry
from ..pam.vault_target import execute_record_add_in_folder
from ..workflow.helpers import RecordResolver, WorkflowFormatter
from ... import api, attachment, utils, vault, vault_extensions, \
    record_facades, record_management
from ...display import bcolors
from ...error import CommandError
from ...recordv3 import RecordV3


PAM_RECORD_TYPES = ("pamDatabase", "pamDirectory", "pamMachine", "pamUser", "pamRemoteBrowser")
PAM_RESOURCES_RECORD_TYPES = ("pamDatabase", "pamDirectory", "pamMachine", "pamRemoteBrowser")
PAM_ROTATION_TYPES = ("pamDatabase", "pamDirectory", "pamMachine", "pamUser")
PAM_CONFIG_TYPES = ("pamNetworkConfiguration", "pamAwsConfiguration", "pamAzureConfiguration", "pamDomainConfiguration", "pamGcpConfiguration", "pamOciConfiguration")
PAM_ENVIRONMENT_TYPES = ("local", "aws", "azure", "domain", "gcp", "oci")

# Cron field symbols
CRON_ANY_VALUE = '*'
CRON_NO_SPECIFIC_VALUE = '?'
CRON_STEP_PREFIX = '*/'

# Cron weekday mapping
CRON_WEEKDAYS = {
    'SUN': 'SUNDAY', 'MON': 'MONDAY', 'TUE': 'TUESDAY', 'WED': 'WEDNESDAY',
    'THU': 'THURSDAY', 'FRI': 'FRIDAY', 'SAT': 'SATURDAY',
}
CRON_WEEKDAY_NUMBERS = {
    'SUN': '1', 'MON': '2', 'TUE': '3', 'WED': '4',
    'THU': '5', 'FRI': '6', 'SAT': '7',
}
CRON_WEEKDAY_FROM_NUMBER = {
    number: CRON_WEEKDAYS[name] for name, number in CRON_WEEKDAY_NUMBERS.items()
}

_QUARTZ_WEEKDAY_REGEX = re.compile(
    r'\b(SUNDAY|MONDAY|TUESDAY|WEDNESDAY|THURSDAY|FRIDAY|SATURDAY'
    r'|SUN|MON|TUE|WED|THU|FRI|SAT)(?=#|L\b|\b)',
    re.IGNORECASE,
)
_NTH_WEEKDAY_REGEX = re.compile(r'^([1-7])(?:#([1-4])|L)$', re.IGNORECASE)
_WEEKDAY_OCCURRENCE = {
    '1': 'FIRST',
    '2': 'SECOND',
    '3': 'THIRD',
    '4': 'FOURTH',
    'L': 'LAST',
}

_CRON_UNSPECIFIED_VALUES = (CRON_NO_SPECIFIC_VALUE, CRON_ANY_VALUE)
_CRON_STEP_PREFIXES = (CRON_STEP_PREFIX, '1/')
_BARE_WEEKDAY_LAST = {'L': '7'}
_DOM_SPECIAL_CHARACTERS = frozenset('WL-/')
_DOW_SPECIAL_CHARACTERS = frozenset('#L-W/')

# str-mixin enums (StrEnum needs Python 3.11; Commander supports 3.9+).
class RotationScheduleType(str, Enum):
    """Rotation schedule discriminator (``rotation_settings.schedule.type``)."""
    ON_DEMAND = "on-demand"
    CRON = "cron"


class RotationMode(str, Enum):
    """pamUser rotation engine (``rotation_settings.rotation``)."""
    GENERAL = "general"
    IAM_USER = "iam_user"
    SCRIPTS_ONLY = "scripts_only"


class FeatureMode(str, Enum):
    """PAM three-state configuration mode (on / off / default)."""
    ON = "on"
    OFF = "off"
    DEFAULT = "default"


def _enum_values(enum_cls) -> tuple:
    return tuple(member.value for member in enum_cls)


# Tuple views kept for existing callers and error messages.
ROTATION_SCHEDULE_TYPES = _enum_values(RotationScheduleType)
ROTATION_MODES = _enum_values(RotationMode)
FEATURE_MODE_CHOICES = _enum_values(FeatureMode)

# Three-state fields read from "pam_configuration" and "pam_settings.options".
PAM_CONFIG_MODE_FIELDS = (
    "connections", "rotation", "tunneling", "remote_browser_isolation",
    "graphical_session_recording", "text_session_recording",
    "ai_threat_detection", "ai_terminate_session_on_detection",
)


def _check_enum_value(errors: list, path: str, value: Any, allowed: tuple, normalize) -> None:
    if value is None or value == "":
        return  # unset - loaders apply defaults
    if isinstance(value, str) and normalize(value) in allowed:
        return
    errors.append(f'{path}: invalid value {str(value)[:80]!r} - must be one of {allowed}')


def _check_rotation_settings(errors: list, path: str, settings: Any) -> None:
    if not isinstance(settings, dict):
        return  # profile name (str) is validated via rotation_profiles
    _check_enum_value(errors, f'{path}.rotation', settings.get("rotation"),
                      ROTATION_MODES, lambda mode_value: mode_value.strip().lower())
    _check_enum_value(errors, f'{path}.enabled', settings.get("enabled"),
                      FEATURE_MODE_CHOICES, lambda mode_value: mode_value.strip().lower())
    schedule = settings.get("schedule")
    if isinstance(schedule, dict):
        _check_enum_value(errors, f'{path}.schedule.type', schedule.get("type"),
                          ROTATION_SCHEDULE_TYPES, lambda mode_value: mode_value.strip().lower().replace("_", "-"))
        schedule_type = schedule.get("type")
        if isinstance(schedule_type, str) and schedule_type.strip().lower() == RotationScheduleType.CRON.value:
            cron = schedule.get("cron")
            cron_error = cron_schedule_error(cron.strip() if isinstance(cron, str) else None)
            if cron_error:
                errors.append(f'{path}.schedule.cron: {str(cron)[:80]!r} - {cron_error}')


def _check_pam_settings_options(errors: list, path: str, resource: dict) -> None:
    pam_settings = resource.get("pam_settings")
    options = pam_settings.get("options") if isinstance(pam_settings, dict) else None
    if not isinstance(options, dict):
        return
    for field in PAM_CONFIG_MODE_FIELDS:
        _check_enum_value(errors, f'{path}.pam_settings.options.{field}', options.get(field),
                          FEATURE_MODE_CHOICES, lambda value: value.lower())


def _dict_items(container: Any, key: str) -> list:
    value = container.get(key) if isinstance(container, dict) else None
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def find_invalid_import_values(data: Any) -> List[str]:
    """Return every invalid enum-like value or cron schedule in ``pam project import`` JSON.

    Matches the normalization each loader applies, so a value reported here is
    exactly one the loader would otherwise log and silently replace with a default.
    """
    errors: List[str] = []
    if not isinstance(data, dict):
        return errors
    pam_cfg = data.get("pam_configuration")
    if isinstance(pam_cfg, dict):
        for field in PAM_CONFIG_MODE_FIELDS:
            _check_enum_value(errors, f'pam_configuration.{field}', pam_cfg.get(field),
                              FEATURE_MODE_CHOICES, lambda value: value)
    pam_data = data.get("pam_data")
    if not isinstance(pam_data, dict):
        return errors
    profiles = pam_data.get("rotation_profiles")
    if isinstance(profiles, dict):
        for name, profile in profiles.items():
            _check_rotation_settings(errors, f'pam_data.rotation_profiles.{name}', profile)
    for item_index, user in enumerate(_dict_items(pam_data, "users")):
        _check_rotation_settings(errors, f'pam_data.users[{item_index}].rotation_settings', user.get("rotation_settings"))
    for item_index, resource in enumerate(_dict_items(pam_data, "resources")):
        path = f'pam_data.resources[{item_index}]'
        _check_pam_settings_options(errors, path, resource)
        for user_index, user in enumerate(_dict_items(resource, "users")):
            _check_rotation_settings(errors, f'{path}.users[{user_index}].rotation_settings', user.get("rotation_settings"))
    return errors

PROJECT_IMPORT_MIN_JSON_TEMPLATE = """{ "project": "Project 1" }"""
PROJECT_IMPORT_JSON_TEMPLATE = """
{
    "project": "Project 1",
    "shared_folder_users": {
        "manage_users": true,
        "manage_records": true,
        "can_edit": true,
        "can_share": true,
        "permissions": [
            {"name": "Team1", "manage_users": false, "manage_records": false},
            {"name": "user1@example.com", "manage_users": true, "manage_records": true}
        ]
    },
    "shared_folder_resources": {
        "permissions": [{"name": "Team1", "manage_users": false, "manage_records": false}]
    },
    "pam_configuration": {
        "environment": "local",
        "title": "Project 1 PAM Configuration",
        "connections": "on",
        "rotation": "on",
        "tunneling": "on",
        "remote_browser_isolation": "on",
        "graphical_session_recording": "off",
		"text_session_recording": "off",
		"ai_threat_detection": "off",
		"ai_terminate_session_on_detection": "off"
    },
    "pam_data": {
        "resources": [
            { "type": "pamMachine", "title": "RDP Machine",
                "pam_settings": {
                    "options" : {
                        "jit_settings": {},
                        "ai_settings": {},
                        "workflow": {}
                    },
                    "connection" : {}
                },
                "users": [
                    {"type": "pamUser", "login": "admin1", "password": "xyz"},
                    {"type": "pamUser", "login": "user1", "password": "abc"}
                ]
            },
            { "type": "pamDatabase", "title": "PAM DB1", "pam_settings": {}, "users": [] },
            { "type": "pamDirectory", "title": "PAM AD1", "pam_settings": {}, "users": [] },
            { "type": "pamRemoteBrowser", "title": "PAM RBI/HTTP", "pam_settings": {}, "users": [] }
        ],
        "users": [
            { "type": "pamUser", "title": "PAM User1", "login": "pamuser1", "password": "qwer1234", "rotation_settings":{} },
            { "type": "login", "title": "RBI user1", "login": "user1@hotmail.com", "password": "qwer5678", "otpauth://totp/TestService:user1?secret=JBSWY3DPEHPK3PXP&issuer=TestService&algorithm=SHA1&digits=6&period=30" }
        ]
    }
}
"""

# PAMConfigurationNewCommand moves pamConfig v6 record to shared_folder_users
# Records will be split: pamUser types into users folder, the rest in resources
# Autogenerated options based on project name:
# "gateway": {
#     "name": "Project 1 Gateway",
#     "pam_config_name": "Project 1 PAM Config"
#     "ksm_app_name": "Project 1 KSM App"
# }


class PamConfigEnvironment():
    def _initialize(self):
        self.uid: str = ""  # known after creation
        self.environment: str = ""  # local|aws|azure|domain|gcp|oci
        self.title: str = ""
        # self.gateway_name: str = "" # used externally, use controllerUid here
        # self.ksm_app_name: str = "" # used externally, use controllerUid here
        # self.application_folder_uid: str = "" # auto (Users folder) in pam_resources

        # default settings
        self.connections: str = "on"
        self.rotation: str = "on"
        self.tunneling: str = "on"
        self.remote_browser_isolation: str = "on"
        self.graphical_session_recording: str = "on"
        self.text_session_recording: str = "on"
        self.ai_threat_detection: str = "off"
        self.ai_terminate_session_on_detection: str = "off"

        self.port_mapping: List[str] = []  # ex. ["2222=ssh", "33306=mysql"] for discovery, rotation etc.
        self.default_rotation_schedule: dict = {}  # "type": "On-Demand|CRON"
        self.scripts = None # PamScriptsObject - PAM Config scripts run on gateway after every rotation
        self.attachments = None # PamAttachmentsObject

        # common settings (shared across all config types)
        self.identity_provider_uid: str = ""  # optional, text:identityProviderUid
        self.pam_resources = {} # {"folderUid": "", "controllerUid": ""} - "resourceRef": unused/legacy

        # Local environment: pamNetworkConfiguration
        self.network_id: str = ""   # required, text:networkId prefix for naming resources during discovery
        self.network_cidr: str = "" # required, text:networkCIDR network CIDR used for discovery

        # AWS environment: pamAwsConfiguration
        self.aws_id: str = ""                   # required, text:awsId
        self.aws_access_key_id: str = ""        # required, secret:accessKeyId
        self.aws_secret_access_key: str = ""    # required, secret:accessSecretKey
        self.aws_region_names: List[str] = []   # optional, multiline:regionNames

        # Azure environment: pamAzureConfiguration
        self.az_entra_id: str = ""              # required, text:azureId
        self.az_client_id: str = ""             # optional, secret:clientId
        self.az_client_secret: str = ""         # optional, secret:clientSecret
        self.az_subscription_id: str = ""       # required, secret:subscriptionId
        self.az_tenant_id: str = ""             # required, secret:tenantId
        self.az_resource_groups: List[str] = [] # optional, multiline:resourceGroups

        # Domain environment: pamDomainConfiguration
        self.dom_domain_id: str = ""            # required, text:pamDomainId
        self.dom_hostname: str = ""             # required, pamHostname:
        self.dom_port: str = ""                 # required, pamHostname:
        self.dom_use_ssl: bool = False          # required, checkbox:useSSL
        self.dom_scan_dc_cidr: bool = False     # optional, checkbox:scanDCCIDR
        self.dom_network_cidr: str = ""         # optional, text:networkCIDR
        self.dom_user_match: str = ""           # optional, text:userMatch
        self.dom_administrative_credential: str = ""  # required, existing pamUser: pamResources.value[0][adminCredentialRef]
        self.admin_credential_ref: str = ""     # UID resolved from dom_administrative_credential by record title
        # Domain Administrator User: pamUser record should have an ACL edge to the pamDomainConfiguration record with is_admin = True
        # Domain users are the equivalent to cloud users, IAM/Azure users. The parent of the pamUser is the configuration record.
        # The user does not belong to a machine, database or directory resource.

        # Google Cloud Platform (GCP) environment: pamGcpConfiguration
        self.gcp_id: str = ""                   # required, text:pamGcpId
        self.gcp_service_account_key: str = ""  # required, json:pamServiceAccountKey
        self.gcp_google_admin_email: str = ""   # required, email:pamGoogleAdminEmail
        self.gcp_region_names: List[str] = []   # required, multiline:pamGcpRegionName

        # Oracle Cloud Infrastructure (OCI) environment: pamOciConfiguration
        # NB! OCI settings subject to change:
        self.oci_id: str = ""                   # required, text:pamOciId
        self.oci_admin_id: str = ""             # required, secret:adminOcid
        self.oci_admin_public_key: str = ""     # required, secret:adminPublicKey
        self.oci_admin_private_key: str = ""    # required, secret:adminPrivateKey
        self.oci_tenancy: str = ""              # required, text:tenancyOci
        self.oci_region: str = ""               # required, text:regionOci

    def __init__(self, environment_type:str, settings:dict, controller_uid:str, folder_uid:str) -> None:
        self._initialize()
        settings = settings if isinstance(settings, dict) else {}
        environment_type = str(environment_type).strip()
        if environment_type not in PAM_ENVIRONMENT_TYPES:
            environment_type = str(settings.get("environment", "")).strip()
        if environment_type not in PAM_ENVIRONMENT_TYPES:
            logging.warning("Unrecognized environment type "
                            f"""{bcolors.WARNING}"{environment_type}"{bcolors.ENDC} """
                            f"""must be one of {PAM_ENVIRONMENT_TYPES} - switching to "local" """)
            environment_type = "local"
        self.environment = environment_type

        # common properties shared across all PAM config types:
        self.pam_resources = {
            "controllerUid": controller_uid,
            "folderUid": folder_uid
            # "resourceRef": "" - unused/legacy
        }
        val = settings.get("title", None)
        if isinstance(val, str): self.title = val

        # gateway_name, ksm_app_name used externally during gw creation, use controllerUid here

        for field_name in PAM_CONFIG_MODE_FIELDS:
            mode_val = settings.get(field_name)
            if isinstance(mode_val, str) and mode_val in FEATURE_MODE_CHOICES:
                setattr(self, field_name, mode_val)
            elif mode_val not in (None, ""):
                logging.error(
                    'pam_configuration.%s "%.80s" is unknown - must be one of %s (ignored)',
                    field_name, mode_val, FEATURE_MODE_CHOICES,
                )

        val = settings.get("port_mapping", None) # multiline
        if isinstance(val, str): val = [val]
        if (isinstance(val, list) and all(isinstance(x, str) and x != "" for x in val)):
            self.port_mapping = val
        elif val is not None:
            logging.warning("Unrecognized port_mapping values (skipped) - expecting list of strings,"\
                            """ ex. ["2222=ssh", "33060=mysql"]""")

        # {"type": "on-demand"} or {"type": "CRON", "cron": "30 18 * * *", "tz": "America/Chicago" }
        val = settings.get("default_rotation_schedule", None)
        if isinstance(val, dict):
            # Normalize ON_DEMAND/on_demand/on-demand and CRON/cron (case + underscore).
            schedule_type = str(val.get("type", "")).lower().replace("_", "-")
            schedule_type = {"on-demand": "ON_DEMAND", "cron": "CRON"}.get(schedule_type, "")
            if schedule_type != "":
                if schedule_type == "ON_DEMAND":
                    self.default_rotation_schedule = { "type": "ON_DEMAND" }
                elif schedule_type == "CRON":
                    cron = str(val.get("cron", "")).strip()
                    if cron:
                        self.default_rotation_schedule = { "type": "CRON", "cron": cron }
                        tz = str(val.get("tz", "")).strip()
                        if tz: self.default_rotation_schedule["tz"] = tz
                    else:
                        logging.warning("Skipped unrecognized CRON settings in default_rotation_schedule")
            else:
                logging.warning("Skipped unrecognized default_rotation_schedule type")

        self.scripts = PamScriptsObject.load(settings.get("scripts", None))
        self.attachments = PamAttachmentsObject.load(settings.get("attachments", None))

        val = settings.get("identity_provider_uid", None)
        if isinstance(val, str): self.identity_provider_uid = val

        # Local Network
        if environment_type == "local":
            val = settings.get("network_id", None)
            if isinstance(val, str): self.network_id = val
            val = settings.get("network_cidr", None)
            if isinstance(val, str): self.network_cidr = val
        elif environment_type == "aws":
            val = settings.get("aws_id", None) # required
            if isinstance(val, str): self.aws_id = val
            val = settings.get("aws_access_key_id", None)
            if isinstance(val, str): self.aws_access_key_id = val
            val = settings.get("aws_secret_access_key", None)
            if isinstance(val, str): self.aws_secret_access_key = val

            val = settings.get("aws_region_names", None) # multiline
            if isinstance(val, str): val = [val]
            if (isinstance(val, list) and all(isinstance(x, str) and x != "" for x in val)):
                self.aws_region_names = val
            elif val is not None:
                logging.warning("Unrecognized aws_region_names values (skipped) - expecting list of strings")
        elif environment_type == "azure":
            val = settings.get("az_entra_id", None) # required
            if isinstance(val, str): self.az_entra_id = val
            val = settings.get("az_client_id", None) # optional
            if isinstance(val, str): self.az_client_id = val
            val = settings.get("az_client_secret", None) # optional
            if isinstance(val, str): self.az_client_secret = val
            val = settings.get("az_subscription_id", None) # required
            if isinstance(val, str): self.az_subscription_id = val
            val = settings.get("az_tenant_id", None) # required
            if isinstance(val, str): self.az_tenant_id = val
            val = settings.get("az_resource_groups", None) # multiline
            if isinstance(val, str): val = [val]
            if (isinstance(val, list) and all(isinstance(x, str) and x != "" for x in val)):
                self.az_resource_groups = val
            elif val is not None:
                logging.warning("Unrecognized az_resource_groups values (skipped) - expecting list of strings")
        elif environment_type == "domain":
            val = settings.get("dom_domain_id", None) # required
            if isinstance(val, str): self.dom_domain_id = val
            val = settings.get("dom_hostname", None) # required
            if isinstance(val, str): self.dom_hostname = val
            val = settings.get("dom_port", None) # required
            if isinstance(val, int) and 0 <= val <= 65535: val = str(val)
            if isinstance(val, str): self.dom_port = val
            val = utils.value_to_boolean(settings.get("dom_use_ssl")) # required, bool
            if isinstance(val, bool): self.dom_use_ssl = val
            val = utils.value_to_boolean(settings.get("dom_scan_dc_cidr")) # optional, bool
            if isinstance(val, bool): self.dom_scan_dc_cidr = val
            val = settings.get("dom_network_cidr", None) # optional
            if isinstance(val, str): self.dom_network_cidr = val
            val = settings.get("dom_user_match", None) # optional
            if isinstance(val, str): self.dom_user_match = val
            val = settings.get("dom_administrative_credential", None) # required, existing pamUser
            if isinstance(val, str): self.dom_administrative_credential = val
            # self.admin_credential_ref - will be resolved from dom_administrative_credential (later)
        elif environment_type == "gcp":
            val = settings.get("gcp_id", None) # required
            if isinstance(val, str): self.gcp_id = val
            # --service-account-key accepts only JSON.stringify(value) anyways
            val = settings.get("gcp_service_account_key", None) # required
            if isinstance(val, str): self.gcp_service_account_key = val
            val = settings.get("gcp_google_admin_email", None) # required
            if isinstance(val, str): self.gcp_google_admin_email = val
            val = settings.get("gcp_region_names", None) # required, multiline
            if isinstance(val, str): val = [val]
            if (isinstance(val, list) and all(isinstance(x, str) and x != "" for x in val)):
                self.gcp_region_names = val
            elif val is not None:
                logging.warning("Unrecognized gcp_region_names values (skipped) - expecting list of strings")
        elif environment_type == "oci":
            val = settings.get("oci_id", None) # required
            if isinstance(val, str): self.oci_id = val
            val = settings.get("oci_admin_id", None) # required
            if isinstance(val, str): self.oci_admin_id = val
            val = settings.get("oci_admin_public_key", None) # required
            if isinstance(val, str): self.oci_admin_public_key = val
            val = settings.get("oci_admin_private_key", None) # required
            if isinstance(val, str): self.oci_admin_private_key = val
            val = settings.get("oci_tenancy", None) # required
            if isinstance(val, str): self.oci_tenancy = val
            val = settings.get("oci_region", None) # required
            if isinstance(val, str): self.oci_region = val


class PamScriptsObject():
    def __init__(self):
        self.scripts: List[PamScriptObject] = []

    @classmethod
    def load(cls, data: Optional[Union[str, list]]) -> PamScriptsObject:
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Pam Scripts failed to load from: {str(data)[:80]}...")
        if not(data and isinstance(data, list)): return obj

        for s in data:
            so = PamScriptObject.load(s)
            if so.validate():
                obj.scripts.append(so)
            else:
                logging.warning(f"""Script file not found (skipped): "{str(so.file)}" """)
        if not obj.scripts: logging.warning("Skipped empty scripts section")
        return obj

    # def to_json(self): pass  # File upload will create the JSON format


class PamScriptObject():
    def __init__(self):
        self.file: str = ""
        self.script_command: str = ""
        self.additional_credentials: List[str] = []
        self.file_ref: str = ""  # fileRef generated by file upload
        self.record_refs: List[str] = []  # "recordRef":["uid1","uid2"] from additional_credentials

    def validate(self):
        valid = isinstance(self.file, str)
        valid = valid and Path(self.file).resolve().exists()
        return valid

    @classmethod
    def load(cls, data: Union[str, dict]) -> PamScriptObject:
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"PAM script failed to load from: {str(data)[:80]}")
        if not isinstance(data, dict): return obj

        # TUI:  "script": { "script_command": "pwsh.exe", "file": "path/file.ext", "additional_credentials": ["admin1", "user2"] },
        # JSON: "script": [{"command":"", "fileRef":"path/file.ext", "recordRef": ["uid1", "uid2"]}]
        # use file upload to attach to existing record and get UIDs
        cmd = data.get("script_command", None)
        if isinstance(cmd, str) and cmd.strip() != "": obj.script_command = cmd.strip()
        file = data.get("file", None)
        if isinstance(file, str) and file.strip() != "": obj.file = file.strip()
        # before use call validate() which also checks if file exists

        # NB! If script has additional_credentials these must be added later,
        # after pamUser creation
        acs = data.get("additional_credentials", None)
        if isinstance(acs, str): acs = [acs]
        if isinstance(acs, list) and acs: obj.additional_credentials = acs

        return obj

    # def to_json(self): pass  # File upload will create the JSON format


class PamAttachmentsObject():
    def __init__(self):
        self.attachments: List[PamAttachmentObject] = []
        # self.file_ref: List[str]  # fileRef: [] populated by file upload

    @classmethod
    def load(cls, data: Optional[Union[str, list]]) -> PamAttachmentsObject:
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"PAM Attachments failed to load from: {str(data)[:80]}...")
        if not(data and isinstance(data, list)): return obj

        for a in data:
            if isinstance(a, str): a = { "file": a }
            ao = PamAttachmentObject.load(a)
            if ao.validate():
                obj.attachments.append(ao)
            else:
                logging.warning(f"""File attachment not found (skipped): "{str(ao.file)}" """)
        if not obj.attachments: logging.warning("Skipped empty file attachments section")
        return obj

    # def to_json(self): pass  # File upload will create the JSON format


class PamAttachmentObject():
    def __init__(self):
        self.file: str = ""
        self.title: str = ""
        self.file_ref: str = ""  # fileRef generated by file upload

    def validate(self):
        valid = isinstance(self.file, str)
        valid = valid and Path(self.file).resolve().exists()
        return valid

    @classmethod
    def load(cls, data: Union[str, dict]) -> PamAttachmentObject:
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Failed to load file attachment from: {str(data)[:80]}")
        if isinstance(data, str): data = {"file": data}
        if not isinstance(data, dict): return obj

        # TUI: "attachments": [{ "file": "path/file.ext", "title": "File1" }]
        # TUI: "attachments": ["path/file1", "file2"] - currently / title=filename
        # JSON: "fileRef": ["uid1", "uid2"] # file upload generated
        # use file upload to attach to existing record and get UIDs
        title = data.get("title", None)
        if isinstance(title, str) and title.strip() != "": obj.title = title.strip()
        file = data.get("file", None)
        if isinstance(file, str) and file.strip() != "": obj.file = file.strip()
        # before use call validate() which also checks if file exists

        return obj

    # def to_json(self): pass  # File upload will create the JSON format




class UnsupportedCronError(ValueError):
    """Raised when a Quartz cron expression uses tokens Keeper schedules cannot store."""


def _cron_step_text(field_expr: str) -> Optional[str]:
    """Return the numeric step of ``*``, ``*/N``, or ``1/N``."""
    if field_expr == CRON_ANY_VALUE:
        return '1'
    prefix = next(
        (item for item in _CRON_STEP_PREFIXES if field_expr.startswith(item)),
        None,
    )
    if prefix is None or len(field_expr) < 3:
        return None
    return field_expr[2:]


def _positive_step(step_text: Optional[str]) -> Optional[int]:
    if step_text is None:
        return None
    try:
        interval = int(step_text, 10)
    except ValueError:
        return None
    return interval if interval > 0 else None


def _parse_cron_step(field_expr: str) -> Optional[int]:
    """Parse ``*``, ``*/N``, or ``1/N`` into a positive step interval.

    Keeper's scheduler is Quartz. In a 1-based field, ``1/5`` means every 5
    units starting at 1 (``0 0 0 1 1/5 ?`` is the 1st day of every 5th month).
    ``*/N`` is the same interval. A different start such as ``3/5`` is not a
    plain interval and stays unmapped.
    """
    return _positive_step(_cron_step_text(field_expr))


def _quartz_one_based_step(field_expr: str) -> str:
    """Rewrite ``*/N`` as ``1/N`` when N is an integer."""
    if field_expr.startswith(CRON_STEP_PREFIX) and field_expr[2:].isdigit():
        return f'1/{field_expr[2:]}'
    return field_expr


def normalize_quartz_step_fields(cron: Optional[str]) -> Optional[str]:
    """Convert ``*/N`` to ``1/N`` in 1-based Quartz fields (day-of-month, month).

    Quartz treats ``*/N`` as ``0/N``, which is out of range for day-of-month
    (1-31) and month (1-12).
    """
    parts = str(cron or '').split()
    if len(parts) not in (6, 7):
        return cron
    parts[3] = _quartz_one_based_step(parts[3])
    parts[4] = _quartz_one_based_step(parts[4])
    return ' '.join(parts)


def _weekday_number_token(match: re.Match) -> str:
    return CRON_WEEKDAY_NUMBERS[match.group(1).upper()[:3]]


def _day_of_week_tokens_present(day_of_week: str) -> bool:
    if not day_of_week or day_of_week.startswith(',') or day_of_week.endswith(','):
        return False
    return all(token.strip() for token in day_of_week.split(','))


def normalize_quartz_weekday_names(cron: Optional[str]) -> Optional[str]:
    """Replace Quartz weekday names with 1-7 across tokens, lists, and #N/L.

    ``FRIL`` becomes ``6L`` and ``MON#2`` becomes ``2#2``. A bare ``L`` is left
    alone so it still means Saturday.
    """
    parts = str(cron or '').split()
    if len(parts) != 6 or not _day_of_week_tokens_present(parts[5]):
        return cron
    parts[5] = _QUARTZ_WEEKDAY_REGEX.sub(_weekday_number_token, parts[5])
    return ' '.join(parts)


def _clock_rejection_reason(second: str, minute_text: str, hour_text: str) -> Optional[str]:
    if not second.isdigit() or not 0 <= int(second) <= 59:
        return f'unsupported seconds field {second!r}'
    if not minute_text.isdigit() or not hour_text.isdigit():
        return (
            f'unsupported time expression {minute_text!r} {hour_text!r} '
            '(fixed minute/hour required)'
        )
    minute = int(minute_text, 10)
    hour = int(hour_text, 10)
    if 0 <= hour <= 23 and 0 <= minute <= 59:
        return None
    return f'out-of-range hour/minute {hour}:{minute}'


def _field_contains_special(field_expr: str, specials: frozenset) -> bool:
    return any(character in specials for character in field_expr)


def _calendar_rejection_reason(day_of_month: str, month: str, day_of_week: str) -> str:
    if _parse_cron_step(month) is None:
        return f'month expression {month!r} requires raw Quartz cron'
    dom_is_special = _field_contains_special(day_of_month, _DOM_SPECIAL_CHARACTERS)
    if dom_is_special and _parse_cron_step(day_of_month) is None:
        return f'unsupported day-of-month token {day_of_month!r}'
    if _field_contains_special(day_of_week, _DOW_SPECIAL_CHARACTERS):
        return f'unsupported day-of-week token {day_of_week!r}'
    return f'unsupported Quartz cron combination ({day_of_month} {month} {day_of_week})'


def _describe_unsupported_quartz_cron(
    second: str,
    minute_text: str,
    hour_text: str,
    day_of_month: str,
    month: str,
    day_of_week: str,
) -> str:
    """Return a concise explanation naming the unsupported Quartz cron token."""
    clock_reason = _clock_rejection_reason(second, minute_text, hour_text)
    if clock_reason:
        return clock_reason
    return _calendar_rejection_reason(day_of_month, month, day_of_week)


def _reject_unsupported_quartz(raise_on_unsupported: bool, reason: str) -> List[Dict[str, Any]]:
    if raise_on_unsupported:
        raise UnsupportedCronError(reason)
    return []


def _parse_fixed_clock(
    second: str,
    minute_text: str,
    hour_text: str,
) -> Optional[tuple]:
    if not (second.isdigit() and minute_text.isdigit() and hour_text.isdigit()):
        return None
    second_value = int(second)
    minute = int(minute_text, 10)
    hour = int(hour_text, 10)
    clock_in_range = 0 <= second_value <= 59 and 0 <= hour <= 23 and 0 <= minute <= 59
    return (hour, minute) if clock_in_range else None


def _keeper_schedule(
    schedule_type: str,
    utc_time: str,
    interval_count: int,
    **extra: Any,
) -> Dict[str, Any]:
    schedule = {
        'type': schedule_type,
        'utcTime': utc_time,
        'intervalCount': interval_count,
        'tz': 'Etc/UTC',
    }
    schedule.update(extra)
    return schedule


def _daily_keeper_schedule(
    day_of_month: str,
    month: str,
    day_of_week: str,
    utc_time: str,
) -> Optional[List[Dict[str, Any]]]:
    if month != CRON_ANY_VALUE or day_of_week not in _CRON_UNSPECIFIED_VALUES:
        return None
    interval = _parse_cron_step(day_of_month)
    if interval is None:
        return None
    return [_keeper_schedule('DAILY', utc_time, interval)]


def _weekly_day_token(part: str) -> str:
    return _BARE_WEEKDAY_LAST.get(part.upper(), part)


def _weekly_keeper_schedules(
    day_of_month: str,
    month: str,
    day_of_week: str,
    utc_time: str,
) -> Optional[List[Dict[str, Any]]]:
    if day_of_month not in _CRON_UNSPECIFIED_VALUES or month != CRON_ANY_VALUE:
        return None
    raw_days = day_of_week.split(',')
    if not all(raw_days):
        return None
    days = list(dict.fromkeys(_weekly_day_token(part) for part in raw_days))
    if not days or any(day not in CRON_WEEKDAY_FROM_NUMBER for day in days):
        return None
    return [
        _keeper_schedule(
            'WEEKLY', utc_time, 1, weekday=CRON_WEEKDAY_FROM_NUMBER[day],
        )
        for day in days
    ]


def _monthly_by_day_keeper_schedule(
    day_of_month: str,
    month: str,
    day_of_week: str,
    utc_time: str,
) -> Optional[List[Dict[str, Any]]]:
    if day_of_week not in _CRON_UNSPECIFIED_VALUES or not day_of_month.isdigit():
        return None
    month_interval = _parse_cron_step(month)
    day_number = int(day_of_month, 10)
    if month_interval is None or not 1 <= day_number <= 31:
        return None
    return [_keeper_schedule(
        'MONTHLY_BY_DAY', utc_time, month_interval, monthDay=day_number,
    )]


def _weekday_occurrence_name(occurrence_number: Optional[str]) -> str:
    occurrence_key = 'L' if occurrence_number is None else occurrence_number
    return _WEEKDAY_OCCURRENCE[occurrence_key]


def _monthly_by_weekday_keeper_schedule(
    day_of_month: str,
    month: str,
    day_of_week: str,
    utc_time: str,
) -> Optional[List[Dict[str, Any]]]:
    if day_of_month not in _CRON_UNSPECIFIED_VALUES:
        return None
    month_interval = _parse_cron_step(month)
    nth_match = _NTH_WEEKDAY_REGEX.fullmatch(day_of_week)
    if month_interval is None or nth_match is None:
        return None
    return [_keeper_schedule(
        'MONTHLY_BY_WEEKDAY',
        utc_time,
        month_interval,
        weekday=CRON_WEEKDAY_FROM_NUMBER[nth_match.group(1)],
        occurrence=_weekday_occurrence_name(nth_match.group(2)),
    )]


_QUARTZ_SCHEDULE_BUILDERS = (
    _daily_keeper_schedule,
    _weekly_keeper_schedules,
    _monthly_by_day_keeper_schedule,
    _monthly_by_weekday_keeper_schedule,
)


def _first_keeper_schedules(
    day_of_month: str,
    month: str,
    day_of_week: str,
    utc_time: str,
) -> Optional[List[Dict[str, Any]]]:
    candidates = (
        builder(day_of_month, month, day_of_week, utc_time)
        for builder in _QUARTZ_SCHEDULE_BUILDERS
    )
    return next((schedules for schedules in candidates if schedules is not None), None)


def _schedules_for_quartz_parts(
    parts: List[str],
) -> Optional[List[Dict[str, Any]]]:
    clock = _parse_fixed_clock(parts[0], parts[1], parts[2])
    if clock is None:
        return None
    hour, minute = clock
    return _first_keeper_schedules(parts[3], parts[4], parts[5], f'{hour:02d}:{minute:02d}')


def quartz_cron_to_keeper_schedules(
    cron: Optional[str],
    *,
    raise_on_unsupported: bool = False,
) -> List[Dict[str, Any]]:
    """Convert a 6-field Quartz cron expression into Keeper schedule dicts.

    Supports ``DAILY``, ``WEEKLY``, ``MONTHLY_BY_DAY``, and
    ``MONTHLY_BY_WEEKDAY``. ``1/N`` and ``*/N`` both become ``intervalCount``.
    """
    parts = str(normalize_quartz_weekday_names(cron) or '').split()
    if len(parts) != 6:
        reason = f'expected 6 Quartz fields, got {len(parts)} ({cron!r})'
        return _reject_unsupported_quartz(raise_on_unsupported, reason)
    schedules = _schedules_for_quartz_parts(parts)
    if schedules is not None:
        return schedules
    return _reject_unsupported_quartz(
        raise_on_unsupported,
        _describe_unsupported_quartz_cron(*parts),
    )


EMPTY_CRON_ERROR = 'schedule.type is cron but schedule.cron is empty'


class CronResolution:
    """Outcome of resolving a rotation cron - exactly one of the three is set.

    * ``keeper_schedules`` - converted Keeper schedule dicts (preferred).
    * ``raw_cron`` - normalized Quartz cron to send as-is; ``unsupported_reason``
      says why conversion was not possible.
    * ``error`` - why the cron cannot be applied at all.
    """

    def __init__(
        self,
        keeper_schedules: Optional[List[Dict[str, Any]]] = None,
        raw_cron: Optional[str] = None,
        unsupported_reason: Optional[str] = None,
        error: Optional[str] = None,
    ):
        self.keeper_schedules = keeper_schedules
        self.raw_cron = raw_cron
        self.unsupported_reason = unsupported_reason
        self.error = error


def resolve_rotation_cron(cron: Optional[str]) -> CronResolution:
    """Single source of truth for how ``pam project import`` applies a cron.

    Keeper schedule conversion first, then the normalized raw Quartz cron
    validated for rotation. Validation and the import both call this.
    """
    if not isinstance(cron, str) or not cron.strip():
        return CronResolution(error=EMPTY_CRON_ERROR)
    try:
        return CronResolution(keeper_schedules=quartz_cron_to_keeper_schedules(cron, raise_on_unsupported=True))
    except UnsupportedCronError as exc:
        unsupported_reason = str(exc)
    from ..discoveryrotation import validate_cron_expression  # local: avoids circular import
    cron_expr = normalize_quartz_step_fields(normalize_quartz_weekday_names(cron))
    if not cron_expr:
        return CronResolution(error=EMPTY_CRON_ERROR)
    valid, err = validate_cron_expression(cron_expr, for_rotation=True)
    if not valid:
        return CronResolution(error=str(err), unsupported_reason=unsupported_reason)
    return CronResolution(raw_cron=cron_expr, unsupported_reason=unsupported_reason)


def cron_schedule_error(cron: Optional[str]) -> Optional[str]:
    """Return why ``cron`` can't be applied as a rotation schedule, or None."""
    return resolve_rotation_cron(cron).error


class PamRotationScheduleObject():
    def __init__(self):
        self.type: str = ""  # on-demand|CRON
        self.cron: str = ""  # ex. "cron": "30 18 * * *"
        self.tz: str = ""    # timezone - default = "Etc/UTC"
        # Secret Server "every N weeks" has no Quartz field. Kept beside cron.
        self.interval_count: Optional[int] = None
        # Why a cron schedule cannot be applied (None when valid or not cron).
        self.error: Optional[str] = None
        # {"type": "on-demand"}|{"type": "CRON", "cron": "30 18 * * *"}
        # http://www.quartz-scheduler.org/documentation/quartz-2.3.0/tutorials/crontrigger.html#examples

    @classmethod
    def load(cls, data: Union[str, dict]) -> PamRotationScheduleObject:
        obj = cls()
        try:
            data = json.loads(data) if isinstance(data, str) else data
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            logging.error('Failed to load rotation schedule from %.80s: %s', data, exc)
        if not isinstance(data, dict):
            return obj

        schedule_type = data.get("type", None)
        type_norm = schedule_type.strip().lower().replace("_", "-") if isinstance(schedule_type, str) else ""
        if type_norm in ROTATION_SCHEDULE_TYPES:
            obj.type = type_norm
        elif schedule_type:
            logging.error(
                'Schedule type "%.80s" is unknown - must be one of %s',
                schedule_type, ROTATION_SCHEDULE_TYPES,
            )

        if obj.type.lower().replace("_", "-") == "cron":
            cron = data.get("cron", None)
            if isinstance(cron, str) and cron.strip() != "":
                obj.cron = cron.strip()
            obj.error = cron_schedule_error(obj.cron)
            if obj.error:
                logging.error('Failed to load CRON from %r: %s', obj.cron, obj.error)
            tz = data.get("tz", None)
            if isinstance(tz, str) and tz.strip() != "":
                obj.tz = tz.strip()
            raw_interval = data.get("intervalCount")
            if isinstance(raw_interval, str) and raw_interval.strip().isdigit():
                raw_interval = int(raw_interval.strip())
            if isinstance(raw_interval, int) and not isinstance(raw_interval, bool) and raw_interval > 1:
                obj.interval_count = raw_interval

        return obj

class PamRotationParams():
    def __init__(self, configUid: str, profiles: dict):
        self.configUid: str = configUid  # iam_user|scripts_only=NOOP
        self.ownerUid: str = ""  # general - pamMachine rec UID
        self.ownerTitle: str = ""  # general - pamMachine rec title
        self.rotation_profiles: dict = profiles or {}

class PamRotationSettingsObject():
    def __init__(self):
        self.rotation: str = ""  # general|iam_user|scripts_only=NOOP
        self.resource: str = ""  # general:MachineTitle, IAM/Scripts:skip - auto/PamConfig
        self.enabled: str = ""   # on|off|default
        self.schedule = None  # {"type": "on-demand"}|{"type": "CRON", "cron": "30 18 * * *"}
        self.password_complexity: str = ""  # "32,5,5,5,5<length,upper,lower,digits,symbols>"
        self.resourceUid: str = "" # general:machineUID, iam_user,scripts_only:PamConfigUID

    @classmethod
    def load(cls, data: Optional[Union[str, dict]], rotation_params: Optional[PamRotationParams] = None) -> PamRotationSettingsObject:
        rx_complexity = r"^(\d+,\d+,\d+,\d+,\d+)$"
        obj = cls()

        # autodetect profile name (and load from rotation_profiles section)
        if isinstance(data, str) and rotation_params and isinstance(rotation_params.rotation_profiles, dict):
            profile = rotation_params.rotation_profiles.get(data, None)
            if profile and isinstance(profile, dict):
                data = profile

        try:
            data = json.loads(data) if isinstance(data, str) else data
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            logging.error('Failed to load rotation settings from %.80s: %s', data, exc)
        if not isinstance(data, dict):
            return obj

        rotation = data.get("rotation", None)
        if rotation and isinstance(rotation, str) and rotation.strip().lower() in ROTATION_MODES:
            obj.rotation = rotation.strip().lower()
        elif rotation:
            logging.error(
                'Rotation type "%.80s" is unknown - must be one of %s',
                rotation, ROTATION_MODES,
            )

        # type: iam_user|scripts_only=NOOP - automatically pick up current PAM Config
        # type: general - automatically picks owner record (uid by title)
        if obj.rotation == "general":
            resource = data.get("resource", None)
            if isinstance(resource, str) and resource.strip() != "":
                obj.resource = resource.strip()
            if rotation_params and rotation_params.ownerTitle:
                if obj.resource and obj.resource.lower() != rotation_params.ownerTitle.lower():
                    logging.warning(
                        'Rotation record owner must be its parent - replacing '
                        'configured owner "resource":"%s" with actual parent "%s"',
                        obj.resource, rotation_params.ownerTitle,
                    )
                obj.resource = rotation_params.ownerTitle
        elif obj.rotation in ("iam_user", "scripts_only"):
            if rotation_params and rotation_params.configUid:
                obj.resource = rotation_params.configUid

        enabled = data.get("enabled", None)
        if enabled and isinstance(enabled, str) and enabled.strip().lower() in FEATURE_MODE_CHOICES:
            obj.enabled = enabled.strip().lower()
        elif enabled:
            logging.error(
                'Unknown rotation enablement type "%.80s" - must be one of %s',
                enabled, FEATURE_MODE_CHOICES,
            )

        obj.schedule = PamRotationScheduleObject.load(data.get("schedule", None) or "")
        complexity = data.get("password_complexity", None)
        if complexity and isinstance(complexity, str):
            if re.fullmatch(rx_complexity, complexity):
                obj.password_complexity = complexity.strip()
        if complexity and not obj.password_complexity:
            logging.error(
                'Invalid password complexity "%.20s" - must be in csv format, ex. "32,5,5,5,5"',
                complexity,
            )
        # pwd_complexity_rule_list = {} populated by password_complexity

        return obj


class DagOptionValue(Enum):
    ON = "on"
    OFF = "off"
    DEFAULT = "default"

    @classmethod
    def map(cls, dag_option: str):
        try: return cls(str(dag_option).lower())
        except ValueError: return None

class DagSettingsObject():
    def __init__(self):
        self.pam_resource: Optional[str] = None
        self.rotation: Optional[DagOptionValue] = None
        self.connections: Optional[DagOptionValue] = None
        self.tunneling: Optional[DagOptionValue] = None
        self.remote_browser_isolation: Optional[DagOptionValue] = None
        self.graphical_session_recording: Optional[DagOptionValue] = None
        self.text_session_recording: Optional[DagOptionValue] = None
        self.ai_threat_detection: Optional[DagOptionValue] = None
        self.ai_terminate_session_on_detection: Optional[DagOptionValue] = None
        # NB! PAM User has its own rotation_settings: {}, cannot enable con/tun on user anyways
        # remote_browser_isolation uses rbi, pam_resource, graphical_session_recording
        # rotation uses only pam_resource, rotation
        # machine/db/dir uses all

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"DAG settings failed to load from: {str(data)[:80]}")
        if not isinstance(data, dict): return obj

        val = data.get("resource", None)
        if isinstance(val, str): obj.pam_resource = val
        obj.rotation = DagOptionValue.map(data.get("rotation", None) or "")
        obj.connections = DagOptionValue.map(data.get("connections", None) or "")
        obj.tunneling = DagOptionValue.map(data.get("tunneling", None) or "")
        obj.remote_browser_isolation = DagOptionValue.map(data.get("remote_browser_isolation", None) or "")
        obj.graphical_session_recording = DagOptionValue.map(data.get("graphical_session_recording", None) or "")
        obj.text_session_recording = DagOptionValue.map(data.get("text_session_recording", None) or "")
        obj.ai_threat_detection = DagOptionValue.map(data.get("ai_threat_detection", None) or "")
        obj.ai_terminate_session_on_detection = DagOptionValue.map(data.get("ai_terminate_session_on_detection", None) or "")

        return obj


class PamWorkflowOptions:
    """Parsed workflow settings from pam_settings.options.workflow.
    Not stored on record fields nor in DAG; applied via Krouter after record/DAG creation.
    """

    _DEFAULT_DURATION_MS = 86_400_000  # "1d"

    def __init__(self):
        self.approvals_needed: int = 0
        self.checkout_needed: bool = False
        self.start_access_on_approval: bool = False
        self.require_reason: bool = False
        self.require_ticket: bool = False
        self.require_mfa: bool = False
        self.access_duration_ms: int = self._DEFAULT_DURATION_MS
        self.allowed_days: List[str] = []    # canonical 3-letter tokens: "mon".."sun"
        self.time_ranges: List[dict] = []    # each: {"start": "HH:MM", "end": "HH:MM"}
        self.timezone: str = ""
        self.approvers: List[dict] = []      # each: {principal_type, email, team_uid_b64, escalation, escalation_after_ms}

    @staticmethod
    def _parse_duration(value) -> int:
        """Return milliseconds. Raises CommandError on invalid/non-positive value.
        Delegates to WorkflowFormatter.parse_duration; adds a None -> default-1d shim
        (the CLI command always supplies a string, but the JSON import may omit the key).
        """
        if value is None:
            return PamWorkflowOptions._DEFAULT_DURATION_MS
        return WorkflowFormatter.parse_duration(str(value))

    @classmethod
    def load(cls, data) -> Optional['PamWorkflowOptions']:
        """Parse workflow JSON dict. Returns None when absent / null / trivial (V2 guard)."""
        if not data or not isinstance(data, dict):
            return None

        obj = cls()
        obj.approvals_needed = max(0, int(data.get('approvals_needed', 0) or 0))
        obj.checkout_needed = bool(data.get('checkout_needed', False))
        obj.start_access_on_approval = bool(data.get('start_access_on_approval', False))
        obj.require_reason = bool(data.get('require_reason', False))
        obj.require_ticket = bool(data.get('require_ticket', False))
        obj.require_mfa = bool(data.get('require_mfa', False))

        # V9: access_duration — default "1d"
        obj.access_duration_ms = cls._parse_duration(data.get('access_duration'))

        # allowed_times
        at = data.get('allowed_times') or {}
        if isinstance(at, dict):
            days_raw = at.get('allowed_days') or []
            if isinstance(days_raw, list):
                for day in days_raw:
                    d = str(day).lower().strip()
                    if d not in WorkflowFormatter.DAY_PARSE_MAP:
                        raise CommandError('', f'workflow: invalid allowed_times.allowed_days token "{day}"')
                    obj.allowed_days.append(d[:3])  # store as "mon".."sun"

            ranges_raw = at.get('time_ranges') or []
            if isinstance(ranges_raw, list):
                for r in ranges_raw:
                    if isinstance(r, dict):
                        start = str(r.get('start', '') or '').strip()
                        end = str(r.get('end', '') or '').strip()
                        if start and end:
                            obj.time_ranges.append({'start': start, 'end': end})

            obj.timezone = str(at.get('timezone', '') or '').strip()

        # V8: time_ranges non-empty => timezone required
        if obj.time_ranges and not obj.timezone:
            raise CommandError('', 'workflow: allowed_times.time_ranges requires timezone')

        # approvers
        for idx, a in enumerate(data.get('approvers') or []):
            if not isinstance(a, dict):
                continue
            principal = a.get('principal') or {}
            if not isinstance(principal, dict):
                continue
            ptype = str(principal.get('type', '') or '').lower()
            escalation = bool(a.get('escalation', False))
            esc_after_raw = a.get('escalation_after')
            esc_after_ms = cls._parse_duration(esc_after_raw) if esc_after_raw else 0
            # V7: escalation_after requires escalation: true
            if esc_after_ms and not escalation:
                raise CommandError('', f'workflow: approvers[{idx}] escalation_after requires escalation: true')
            if ptype == 'user':
                email = str(principal.get('email', '') or '').strip()
                if not email:
                    raise CommandError('', f'workflow: approvers[{idx}] user principal requires non-empty email')
                obj.approvers.append({
                    'principal_type': 'user', 'email': email, 'team_uid_b64': None,
                    'escalation': escalation, 'escalation_after_ms': esc_after_ms,
                })
            elif ptype == 'team':
                uid_b64 = str(principal.get('team_uid_base64url', '') or '').strip()
                if not uid_b64:
                    raise CommandError('', f'workflow: approvers[{idx}] team principal requires non-empty team_uid_base64url')
                obj.approvers.append({
                    'principal_type': 'team', 'email': None, 'team_uid_b64': uid_b64,
                    'escalation': escalation, 'escalation_after_ms': esc_after_ms,
                })
            else:
                raise CommandError('', f'workflow: approvers[{idx}] principal.type must be "user" or "team", got "{ptype}"')

        # V2: non-trivial guard — at least one meaningful flag must be set
        is_trivial = (
            obj.approvals_needed == 0
            and not obj.start_access_on_approval
            and not obj.checkout_needed
            and not obj.require_mfa
            and not obj.allowed_days
            and not obj.time_ranges
        )
        if is_trivial:
            return None  # nothing to persist; caller treats as delete/no-op

        # V4 warning: approvals_needed > 0 with no approvers
        if obj.approvals_needed > 0 and not obj.approvers:
            logging.warning('workflow: approvals_needed > 0 but no approvers specified')

        return obj

    def validate_principals(self, params, resource_title: str = '') -> None:
        """Validate team UIDs via RecordResolver.validate_team (which checks both
        team_cache and enterprise.teams). Raises CommandError on first unknown UID.
        """
        for idx, a in enumerate(self.approvers):
            if a['principal_type'] != 'team':
                continue
            try:
                RecordResolver.validate_team(params, a['team_uid_b64'])
            except CommandError as e:
                prefix = f'Resource "{resource_title}": ' if resource_title else ''
                raise CommandError('', f'{prefix}workflow approvers[{idx}]: {e.message or str(e)}')


class DagJitSettingsObject():
    def __init__(self):
        self.create_ephemeral: bool = False
        self.elevate: bool = False
        self.elevation_method: str = "group"
        self.elevation_string: str = ""
        self.base_distinguished_name: str = ""
        self.ephemeral_account_type: Optional[str] = None  # Omit if missing
        self.pam_directory_record: Optional[str] = None  # Title of pamDirectory from pam_data.resources[], resolved to UID
        self.pam_directory_uid: Optional[str] = None  # Resolved pamDirectory record UID (set in process_data)
        # "Expire privilege after" in ms (JSON: default_elevation_time, e.g. "1d12h30m"). Stored on the resource meta
        # (defaultElevationTime), NOT in the encrypted jit_settings blob, so it is not part of to_dag_dict().
        self.default_elevation_time_ms: Optional[int] = None

    @classmethod
    def validate_enum_value(cls, value: str, allowed_values: List[str], field_name: str) -> Optional[str]:
        """Validate value against predefined list. Returns validated value or None if invalid."""
        if not value or value == "":
            return None  # Empty string not allowed for enum fields
        value_lower = value.lower()
        allowed_lower = [v.lower() for v in allowed_values]
        if value_lower in allowed_lower:
            # Return original case from allowed_values
            idx = allowed_lower.index(value_lower)
            return allowed_values[idx]
        logging.warning(f"Invalid {field_name} value '{value}'. Allowed: {allowed_values}. Skipping.")
        return None

    @classmethod
    def load(cls, data: Union[str, dict]) -> Optional['DagJitSettingsObject']:
        """Load JIT settings from JSON. Returns None if data is missing/empty."""
        obj = cls()
        try:
            data = json.loads(data) if isinstance(data, str) else data
        except:
            logging.error(f"JIT settings failed to load from: {str(data)[:80]}")
            return None

        if not isinstance(data, dict):
            return None

        # Check if object is empty (no valid fields)
        has_valid_fields = False

        # Parse boolean fields with defaults
        create_ephemeral = utils.value_to_boolean(data.get("create_ephemeral", None))
        if create_ephemeral is not None:
            obj.create_ephemeral = create_ephemeral
            has_valid_fields = True

        elevate = utils.value_to_boolean(data.get("elevate", None))
        if elevate is not None:
            obj.elevate = elevate
            has_valid_fields = True

        # Parse elevation_method with validation (defaults to "group" if missing or invalid)
        elevation_method = data.get("elevation_method", None)
        if elevation_method is not None:
            validated = cls.validate_enum_value(str(elevation_method), ["group", "role"], "elevation_method")
            if validated:
                obj.elevation_method = validated
                has_valid_fields = True
            # If validation fails, keep the default "group" - still include in DAG JSON
        # If missing, keep the default "group" - still include in DAG JSON

        # Parse string fields
        elevation_string = data.get("elevation_string", None)
        if elevation_string is not None and str(elevation_string).strip():
            obj.elevation_string = str(elevation_string).strip()
            has_valid_fields = True

        base_distinguished_name = data.get("base_distinguished_name", None)
        if base_distinguished_name is not None and str(base_distinguished_name).strip():
            obj.base_distinguished_name = str(base_distinguished_name).strip()
            has_valid_fields = True

        # Parse ephemeral_account_type with validation (omit if missing)
        ephemeral_account_type = data.get("ephemeral_account_type", None)
        if ephemeral_account_type is not None:
            validated = cls.validate_enum_value(
                str(ephemeral_account_type),
                ["linux", "mac", "windows", "domain"],
                "ephemeral_account_type"
            )
            if validated:
                obj.ephemeral_account_type = validated
                has_valid_fields = True

        # Parse pam_directory_record (title of pamDirectory from pam_data.resources[]; resolved to pam_directory_uid later)
        pam_directory_record = data.get("pam_directory_record", None)
        if pam_directory_record is not None and str(pam_directory_record).strip():
            obj.pam_directory_record = str(pam_directory_record).strip()
            has_valid_fields = True

        # Parse default_elevation_time ("Expire privilege after": "30m", "2h", "1d12h30m" or a whole number of minutes).
        # An invalid or out-of-range value is skipped with a warning so the import itself still succeeds. A valid value
        # is parsed even without elevate=true but warned about and not saved on the resource (apply_jit_elevation_expiry):
        # KRouter cannot see that elevation is off and would end the sessions when the time runs out (KC-1568).
        default_elevation_time = data.get("default_elevation_time", None)
        if default_elevation_time is not None and str(default_elevation_time).strip() != "":
            try:
                elevation_ms = parse_elevation_expiry(default_elevation_time)
            except ValueError as e:
                logging.warning(f"jit_settings.default_elevation_time skipped: {e}")
            else:
                obj.default_elevation_time_ms = elevation_ms
                has_valid_fields = True
                if not is_jit_elevation_active(obj):
                    logging.warning('jit_settings.default_elevation_time is set but "elevate" is not true: '
                                    'the value is ignored.')

        # Silently ignore any other unknown fields (permissive parsing)

        # Return None if no valid fields were found (empty object)
        return obj if has_valid_fields else None

    def to_dag_dict(self) -> Dict[str, Any]:
        """Convert to DAG JSON format (camelCase). The elevation expiry is NOT included: it lives on the meta edge."""
        result = {
            "createEphemeral": self.create_ephemeral,
            "elevate": self.elevate,
            "elevationMethod": self.elevation_method,  # Always included (defaults to "group" if missing/invalid)
            "elevationString": self.elevation_string,
            "baseDistinguishedName": self.base_distinguished_name
        }
        # Only include ephemeralAccountType if it was set (omit if missing/invalid)
        if self.ephemeral_account_type:
            result["ephemeralAccountType"] = self.ephemeral_account_type
        return result


class DagAiSettingsObject():
    def __init__(self):
        self.version: str = "v1.0.0"
        self.risk_levels: Dict[str, Dict[str, Any]] = {}

    @classmethod
    def _parse_tag_list(cls, items: Any) -> List[str]:
        tags: List[str] = []
        if not isinstance(items, list):
            return tags
        for item in items:
            tag = ""
            if isinstance(item, str):
                tag = item.strip()
            elif isinstance(item, dict):
                tag = str(item.get("tag", "")).strip()
            if tag:
                tags.append(tag)
        return tags

    @classmethod
    def load(cls, data: Union[str, dict]) -> Optional['DagAiSettingsObject']:
        """Load AI settings from JSON. Returns None if data is missing/empty."""
        obj = cls()
        try:
            data = json.loads(data) if isinstance(data, str) else data
        except:
            logging.error(f"AI settings failed to load from: {str(data)[:80]}")
            return None

        if not isinstance(data, dict):
            return None

        risk_levels = data.get("risk_levels", None)
        if not isinstance(risk_levels, dict):
            return None

        for level in ["critical", "high", "medium", "low"]:
            level_data = risk_levels.get(level, None)
            if not isinstance(level_data, dict):
                continue

            ai_session_terminate = utils.value_to_boolean(level_data.get("ai_session_terminate", None))
            activities = level_data.get("activities", None) or {}
            if not isinstance(activities, dict):
                activities = {}

            allow_tags = cls._parse_tag_list(activities.get("allow", []))
            deny_tags = cls._parse_tag_list(activities.get("deny", []))

            if ai_session_terminate is None and not allow_tags and not deny_tags:
                continue

            obj.risk_levels[level] = {
                "ai_session_terminate": ai_session_terminate,
                "allow": allow_tags,
                "deny": deny_tags
            }

        return obj if obj.risk_levels else None

    def _build_tag_entries(self, tags: List[str], action: str, user_id: str) -> List[Dict[str, Any]]:
        entries: List[Dict[str, Any]] = []
        for tag in tags:
            if not tag:
                continue
            entries.append({
                "tag": tag,
                "auditLog": [{
                    "date": utils.current_milli_time(),
                    "userId": user_id,
                    "action": action
                }]
            })
        return entries

    def to_dag_dict(self, user_id: str) -> Optional[Dict[str, Any]]:
        if not self.risk_levels:
            return None

        if not user_id:
            logging.warning("AI settings auditLog userId is missing; auditLog will have empty userId.")
            user_id = ""

        risk_levels: Dict[str, Any] = {}
        for level, data in self.risk_levels.items():
            level_out: Dict[str, Any] = {}

            if data.get("ai_session_terminate") is not None:
                level_out["aiSessionTerminate"] = data["ai_session_terminate"]

            tags_out: Dict[str, Any] = {}
            allow_entries = self._build_tag_entries(data.get("allow", []), "added_to_allow", user_id)
            if allow_entries:
                tags_out["allow"] = allow_entries
            deny_entries = self._build_tag_entries(data.get("deny", []), "added_to_deny", user_id)
            if deny_entries:
                tags_out["deny"] = deny_entries

            if tags_out:
                level_out["tags"] = tags_out

            if level_out:
                risk_levels[level] = level_out

        if not risk_levels:
            return None

        return {
            "version": self.version,
            "riskLevels": risk_levels
        }


def load_custom_text_fields(data) -> list:
    """Load import JSON custom text fields for record-add field syntax."""
    if not isinstance(data, list):
        return []
    fields = []
    for item in data:
        if not isinstance(item, dict):
            continue
        field_type = str(item.get("type") or "text")
        label = str(item.get("label") or "").strip()
        raw_value = item.get("value")
        if isinstance(raw_value, list):
            value = raw_value[0] if raw_value else ""
        else:
            value = raw_value
        if value in (None, ""):
            continue
        fields.append({
            "type": field_type,
            "label": label,
            "value": str(value),
        })
    return fields


def append_custom_text_fields(fields: list, custom_fields: list) -> None:
    """Append loaded custom fields using record-add's labelled custom syntax."""
    if not isinstance(custom_fields, list):
        return
    for field in custom_fields:
        if not isinstance(field, dict):
            continue
        field_type = str(field.get("type") or "text")
        label = str(field.get("label") or "").strip()
        value = str(field.get("value") or "")
        if not label or not value:
            continue
        safe_label = label.replace("=", "==")
        if value.startswith("="):
            value = f" {value}"
        fields.append(f"c.{field_type}.{safe_label}={value}")


class PamUserObject():
    def __init__(self):
        self.folder_path = None  # pam extend only
        self.uid_imported = None # pam extend only - lookup by 1) uid 2) folder_path/title
        self.uid = ""
        self.type = "pamUser"
        self.title = None
        self.notes = None
        self.login = None
        self.password = None
        self.privatePEMKey = None
        self.distinguishedName = None
        self.connectDatabase = None
        self.managed = None
        self.oneTimeCode = None
        self.custom = None
        self.attachments = None  # fileRef
        self.scripts = None  # script
        self.rotation_settings = None  # DAG: rotation settings
        self._is_pam_directory_user: bool = False  # True when loaded as a user of pamDirectory (AD); empty password is valid

    @classmethod
    def load(cls, data: Union[str, dict], rotation_params: Optional[PamRotationParams] = None):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"PAM User failed to load from: {str(data)[:80]}")
        if not isinstance(data, dict): return obj

        dtype = str(data["type"]) if "type" in data else "pamUser"
        if dtype and dtype.lower() != "pamUser".lower():
            logging.warning(f"""PAM User data using wrong type "pamUser" != "{dtype[:80]}" """)

        obj.type = "pamUser"
        obj.title = str(data["title"]) if "title" in data else None
        obj.notes = str(data["notes"]) if "notes" in data else None

        obj.login = str(data["login"]) if "login" in data else None
        obj.password = str(data["password"]) if "password" in data else None
        obj.privatePEMKey = str(data["private_pem_key"]) if "private_pem_key" in data else None
        obj.distinguishedName = str(data["distinguished_name"]) if "distinguished_name" in data else None
        obj.connectDatabase = str(data["connect_database"]) if "connect_database" in data else None
        obj.managed = utils.value_to_boolean(data["managed"]) if "managed" in data else None
        obj.oneTimeCode = str(data["otp"]) if "otp" in data else None
        obj.custom = load_custom_text_fields(data.get("custom"))

        obj.attachments = PamAttachmentsObject.load(data.get("attachments", None))
        obj.scripts = PamScriptsObject.load(data.get("scripts", None))
        rso = PamRotationSettingsObject.load(data.get("rotation_settings", None), rotation_params)
        if not is_blank_instance(rso):
            obj.rotation_settings = rso

        obj.folder_path = str(data["folder_path"]) if "folder_path" in data else None
        obj.uid_imported = str(data["uid"]) if "uid" in data else None

        if (obj.title is None or not obj.title.strip()) and obj.login and obj.login.strip():
            obj.title = f"PAM User - {str(obj.login).strip()}"

        obj.validate_record()

        return obj

    def create_record(self, params, folder_uid):
        args = {
            "force": True,
            "folder": folder_uid,
            "record_type": self.type
        }
        if self.uid: args["record_uid"] = self.uid
        if self.title: args["title"] = self.title
        if self.notes: args["notes"] = self.notes

        fields = []
        if self.login: fields.append(f"f.login={self.login}")
        if self.password: fields.append(f"f.password={self.password}")
        if self.privatePEMKey: fields.append(f"f.secret.privatePEMKey={self.privatePEMKey}")
        if self.distinguishedName: fields.append(f"f.text.distinguishedName={self.distinguishedName}")
        if self.connectDatabase: fields.append(f"f.text.connectDatabase={self.connectDatabase}")

        managed = utils.value_to_boolean(self.managed)
        if managed is not None: fields.append(f"f.checkbox.managed={str(managed).lower()}")

        if self.oneTimeCode: fields.append(f"f.oneTimeCode={self.oneTimeCode}")
        append_custom_text_fields(fields, self.custom)

        files = self.attachments.attachments if self.attachments and isinstance(self.attachments, PamAttachmentsObject) else []
        if files and isinstance(files, list):
            for x in files:
                if x and isinstance(x, PamAttachmentObject) and x.file:
                    fields.append(f"file=@{x.file}")

        if fields: args["fields"] = fields
        uid = execute_record_add_in_folder(
            params, args, folder_uid, command='pam-project-import', sync_after=False)
        if uid and isinstance(uid, str):
            self.uid = uid

        # after record creation add PAM scripts
        if uid and self.scripts and self.scripts.scripts:
            add_pam_scripts(params, uid, self.scripts.scripts)

        # DAG: after record creation - self.scripts, self.rotation_settings
        return uid

    def validate_record(self):
        # For pamDirectory (AD) users, empty password is valid; do not warn (debug only). Otherwise require password.
        password_empty = not (self.password and isinstance(self.password, str) and self.password.strip())
        if getattr(self, "_is_pam_directory_user", False):
            if password_empty:
                logging.debug("PAM User (pamDirectory/AD) has empty password (valid for AD).")
        elif password_empty:
            logging.warning("PAM User is missing required field `password`")
        if not self.rotation_settings:
            logging.debug("PAM User is missing rotation settings")
        if isinstance(self.rotation_settings, PamRotationSettingsObject):
            if (str(self.rotation_settings.rotation).lower() == "general" and
                not self.rotation_settings.resource):
                logging.warning("PAM User with rotation type=general is missing required machine `resource=xxx`")
        if self.uid_imported is not None and (not isinstance(self.uid_imported, str) or not RecordV3.is_valid_ref_uid(self.uid_imported)):
            logging.error(f"PAM User uid_imported is not a valid UID: {self.uid_imported}")


class LoginUserObject():
    def __init__(self):
        self.folder_path = None  # pam extend only
        self.uid_imported = None # pam extend only - lookup by 1) uid 2) folder_path/title
        self.uid = ""
        self.type = "login"
        self.title = None
        self.notes = None
        self.login = None
        self.password = None
        self.url = None
        self.oneTimeCode = None
        self.attachments = None

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Record type `login` failed to load from: {str(data)[:80]}")
        if not isinstance(data, dict): return obj

        dtype = str(data["type"]) if "type" in data else "login"
        if dtype.lower() != "login".lower():
            logging.warning(f"""User data using wrong type "login" != "{dtype[:80]}" """)

        obj.uid = ""
        obj.type = "login"
        obj.title = str(data["title"]) if "title" in data else None
        obj.notes = str(data["notes"]) if "notes" in data else None

        obj.login = str(data["login"]) if "login" in data else None
        obj.password = str(data["password"]) if "password" in data else None
        obj.url = str(data["url"]) if "url" in data else None
        obj.oneTimeCode = str(data["otp"]) if "otp" in data else None
        obj.attachments = PamAttachmentsObject.load(data.get("attachments", None))

        obj.folder_path = str(data["folder_path"]) if "folder_path" in data else None
        obj.uid_imported = str(data["uid"]) if "uid" in data else None

        obj.validate_record()

        return obj

    def create_record(self, params, folder_uid):
        args = {
            "force": True,
            "folder": folder_uid,
            "record_type": self.type
        }
        if self.uid: args["record_uid"] = self.uid
        if self.title: args["title"] = self.title
        if self.notes: args["notes"] = self.notes

        fields = []
        if self.login: fields.append(f"f.login={self.login}")
        if self.password: fields.append(f"f.password={self.password}")
        if self.url: fields.append(f"f.url={self.url}")
        if self.oneTimeCode: fields.append(f"f.oneTimeCode={self.oneTimeCode}")

        files = self.attachments.attachments if self.attachments and isinstance(self.attachments, PamAttachmentsObject) else []
        if files and isinstance(files, list):
            for x in files:
                if x and isinstance(x, PamAttachmentObject) and x.file:
                    fields.append(f"file=@{x.file}")

        if fields: args["fields"] = fields
        uid = execute_record_add_in_folder(
            params, args, folder_uid, command='pam-project-import', sync_after=False)
        if uid and isinstance(uid, str):
            self.uid = uid
        return uid

    def validate_record(self):
        if self.uid_imported is not None and (not isinstance(self.uid_imported, str) or not RecordV3.is_valid_ref_uid(self.uid_imported)):
            logging.error(f"Login User uid_imported is not a valid UID: {self.uid_imported}")

class PamBaseMachineParser():
    def __init__(self):
        self.folder_path = None  # pam extend only
        self.uid_imported = None # pam extend only - lookup by 1) uid 2) folder_path/title
        self.type = ""
        self.title = None
        self.notes = None
        self.host = None
        self.port = None
        self.sslVerification = None
        self.providerGroup = None
        self.providerRegion = None
        self.oneTimeCode = None
        self.attachments = None
        self.scripts = None
        self.pam_settings : Optional[PamSettingsFieldData] = None

        # pamMachine
        self.operatingSystem = None
        self.instanceName = None
        self.instanceId = None
        # Warning! Unused, split into linked pamUser record
        self.login = None
        self.password = None
        self.privatePEMKey = None

        # pamDatabase
        self.useSSL = None
        self.databaseId = None
        self.databaseType = None # postgresql|postgresql-flexible|mysql|mysql-flexible|mariadb|mariadb-flexible|mssql|oracle|mongodb

        # pamDirectory
        self.domainName = None
        self.alternativeIPs = None
        self.directoryId = None
        self.directoryType = None # active_directory|openldap
        self.userMatch = None

    @classmethod
    def load(cls, record_type: str, data: Union[str, dict]):
        pam_machine_types = ("pamMachine", "pamDatabase", "pamDirectory")
        pam_db_types = ("postgresql", "postgresql-flexible", "mysql", "mysql-flexible", "mariadb", "mariadb-flexible", "mssql", "oracle", "mongodb")
        pam_dir_types = ("active_directory", "openldap")

        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"""Record type "{record_type}" failed to load from: {str(data)[:80]}""")
        if not isinstance(data, dict): return obj

        dtype = str(data.get("type", None))
        data_type = next((s for s in pam_machine_types if s.lower() == dtype.lower()), None)
        rec_type = next((s for s in pam_machine_types if s.lower() == str(record_type).lower()), None)
        if rec_type and data_type and rec_type != data_type:
            logging.warning(f"""Expected machine record type "{rec_type}" != data record type "{data_type}" - Parsing as "{rec_type}" """)
        if rec_type is None:
            msg = f"""Unknown expected record type "{record_type}". """
            if data_type is None:
                msg = msg + f"""Unknown data record type "{dtype}" - Parsing it as generic pamMachine."""
            else:
                msg = msg + f"""Using data record type "{data_type}"."""
            logging.error(f"""{msg} Expected record types "{pam_machine_types}" """)

        obj.type = rec_type or data_type or "pamMachine"
        obj.title = str(data["title"]) if "title" in data else None
        obj.notes = str(data["notes"]) if "notes" in data else None
        obj.host = str(data["host"]) if "host" in data else None
        obj.port = str(data["port"]) if "port" in data else None
        obj.sslVerification = utils.value_to_boolean(data["ssl_verification"]) if "ssl_verification" in data else None
        obj.providerGroup = str(data["provider_group"]) if "provider_group" in data else None
        obj.providerRegion = str(data["provider_region"]) if "provider_region" in data else None
        obj.oneTimeCode = str(data["otp"]) if "otp" in data else None
        obj.attachments = PamAttachmentsObject.load(data.get("attachments", None))
        obj.scripts = PamScriptsObject.load(data.get("scripts", None))

        psd = data.get("pam_settings", None)
        if psd:
            obj.pam_settings = PamSettingsFieldData.load(psd)
            if not obj.pam_settings:
                logging.error(f"""{obj.type}: failed to load PAM Settings from "{str(data)[:80]}" """)

        # pamMachine
        obj.operatingSystem = str(data["operating_system"]) if "operating_system" in data else None
        obj.instanceName = str(data["instance_name"]) if "instance_name" in data else None
        obj.instanceId = str(data["instance_id"]) if "instance_id" in data else None
        # Warning! Unused, split into linked pamUser record
        obj.login = str(data["login"]) if "login" in data else None
        obj.password = str(data["password"]) if "password" in data else None
        obj.privatePEMKey = str(data["private_pem_key"]) if "private_pem_key" in data else None

        # pamDatabase
        obj.useSSL = utils.value_to_boolean(data["use_ssl"]) if "use_ssl" in data else None
        obj.databaseId = str(data["database_id"]) if "database_id" in data else None

        dbtype = str(data["database_type"]) if "database_type" in data else None
        pamdbt = next((s for s in pam_db_types if s.lower() == str(dbtype).lower()), None)
        if dbtype and not pamdbt:
            logging.error(f"""Unexpected DB type "{dbtype}" - should be one of the known DB types "{pam_db_types}" """)
            pamdbt = dbtype.lower()  # use provided db type "as-is"
        if not pamdbt and obj.type == "pamDatabase":
            logging.debug(f"""pamDatabase - unable to determine DB type: database_type should be one of "{pam_db_types}" """)
        obj.databaseType = pamdbt

        # pamDirectory
        obj.domainName = str(data["domain_name"]) if "domain_name" in data else None
        obj.alternativeIPs = multiline_to_str(parse_multiline(data, "alternative_ips", "Error parsing alternative_ips"))
        obj.directoryId = str(data["directory_id"]) if "directory_id" in data else None
        obj.userMatch = str(data["user_match"]) if "user_match" in data else None

        dt = str(data["directory_type"]) if "directory_type" in data else None
        pamdt = next((s for s in pam_dir_types if s.lower() == str(dt).lower()), None)
        if dt and not pamdt:
            logging.error(f"""Unexpected Directory type "{dt}" - should be one of "{pam_dir_types}" """)
            pamdt = dt.lower()  # use provided directory type "as-is"
        if not pamdt and obj.type == "pamDirectory":
            logging.debug(f"""pamDirectory - unable to determine Directory type: directory_type should be one of "{pam_dir_types}" """)
        obj.directoryType = pamdt  # active_directory|openldap

        obj.folder_path = str(data["folder_path"]) if "folder_path" in data else None
        obj.uid_imported = str(data["uid"]) if "uid" in data else None

        return obj

class PamMachineObject():
    def __init__(self):
        self.folder_path = None  # pam extend only
        self.uid_imported = None # pam extend only - lookup by 1) uid 2) folder_path/title
        self.uid = ""
        self.type = "pamMachine"
        self.title = None
        self.notes = None
        self.host = None  # pamHostname
        self.port = None  # pamHostname
        self.sslVerification = None
        self.operatingSystem = None
        self.instanceName = None
        self.instanceId = None
        self.providerGroup = None
        self.providerRegion = None
        self.oneTimeCode = None
        self.attachments = None  # fileRef
        self.scripts = None  # script

        # Warning! unused - use users[] to link users, rotation scripts etc.
        self.login = None
        self.password = None
        self.privatePEMKey = None

        self.pam_settings : Optional[PamSettingsFieldData] = None
        self.users = None # List[PamUserObject] - one is admin(istrative credential)

        self.is_admin_external: bool = False  # (True<=>found:pamDirectory#Title.pamUser#Title)
        self.administrative_credentials_uid: str = ""  # external or internal user UID

    @classmethod
    def load(cls, data: Union[str, dict], rotation_params: Optional[PamRotationParams] = None):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"""Record type "pamMachine" failed to load from: {str(data)[:80]}""")
        if not isinstance(data, dict): return obj

        bmp = PamBaseMachineParser.load("pamMachine", data)

        if bmp and bmp.type.lower() != "pamMachine".lower():
            logging.warning(f"""PAM Machine data using wrong type "pamMachine" != "{bmp.type}" """)

        obj.type = "pamMachine"
        obj.title = bmp.title
        obj.notes = bmp.notes
        obj.host = bmp.host
        obj.port = bmp.port
        obj.sslVerification = bmp.sslVerification
        obj.operatingSystem = bmp.operatingSystem
        obj.instanceName = bmp.instanceName
        obj.instanceId = bmp.instanceId
        obj.providerGroup = bmp.providerGroup
        obj.providerRegion = bmp.providerRegion
        obj.oneTimeCode = bmp.oneTimeCode
        obj.attachments = bmp.attachments
        obj.scripts = bmp.scripts
        obj.pam_settings = bmp.pam_settings
        obj.folder_path = bmp.folder_path
        obj.uid_imported = bmp.uid_imported

        # Warning! unused - use users[] to link users, rotation scripts etc.
        obj.login = bmp.login
        obj.password = bmp.password
        obj.privatePEMKey = bmp.privatePEMKey

        if (obj.title is None or not obj.title.strip()) and obj.login and obj.login.strip():
            obj.title = f"PAM Machine - {str(obj.login).strip()}"
        if rotation_params:
            rotation_params.ownerTitle = obj.title or ""

        obj.users = []
        users = data.get("users", None)
        if users:
            for user in users:
                rt = str(user.get("type", "")) if isinstance(user, dict) else ""
                if not rt: rt = "pamUser"  # pamMachine user list is pamUser recs only
                if rt.lower() != "pamUser".lower():
                    logging.error(f"""{obj.title}:{obj.type}.users[] Expected record type pamUser, got "{rt}" - skipped.""")
                    continue
                usr = PamUserObject.load(user, rotation_params)
                if usr:
                    obj.users.append(usr)
        else:
            logging.warning(f"""Warning: PAM Machine "{obj.title}" with empty users section.""")

        obj.validate_record()

        return obj

    def create_record(self, params, folder_uid):
        args = {
            "force": True,
            "folder": folder_uid,
            "record_type": self.type
        }
        if self.uid: args["record_uid"] = self.uid
        if self.title: args["title"] = self.title
        if self.notes: args["notes"] = self.notes

        fields = []
        hostname = self.host.strip() if isinstance(self.host, str) and self.host.strip() else ""
        port = self.port.strip() if isinstance(self.port, str) and self.port.strip() else ""
        if hostname or port:
            val = json.dumps({"hostName": hostname, "port": port})
            fields.append(f"f.pamHostname=$JSON:{val}")

        sslv = utils.value_to_boolean(self.sslVerification)
        if sslv is not None: fields.append(f"checkbox.sslVerification={str(sslv).lower()}")
        if self.operatingSystem: fields.append(f"f.text.operatingSystem={self.operatingSystem}")
        if self.instanceName: fields.append(f"f.text.instanceName={self.instanceName}")
        if self.instanceId: fields.append(f"f.text.instanceId={self.instanceId}")
        if self.providerGroup: fields.append(f"f.text.providerGroup={self.providerGroup}")
        if self.providerRegion: fields.append(f"f.text.providerRegion={self.providerRegion}")

        # Warning! unused - use users[] to link users, rotation scripts etc.
        # if self.login: fields.append(f"f.login={self.login}")
        # if self.password: fields.append(f"f.password={self.password}")
        # if self.privatePEMKey: fields.append(f"f.secret.privatePEMKey={self.privatePEMKey}")

        if self.oneTimeCode: fields.append(f"f.oneTimeCode={self.oneTimeCode}")

        files = self.attachments.attachments if self.attachments and isinstance(self.attachments, PamAttachmentsObject) else []
        if files and isinstance(files, list):
            for x in files:
                if x and isinstance(x, PamAttachmentObject) and x.file:
                    fields.append(f"file=@{x.file}")

        # pam_settings port_forward/connection belong to the record
        if self.pam_settings and isinstance(self.pam_settings, PamSettingsFieldData):
            allowSupplyHost = True if self.pam_settings.allowSupplyHost is True else False
            portForward = self.pam_settings.portForward.to_record_dict() if self.pam_settings.portForward else {}
            connection = self.pam_settings.connection.to_record_dict() if self.pam_settings.connection else {}
            if portForward or connection or allowSupplyHost:
                val = json.dumps({"allowSupplyHost": allowSupplyHost, "portForward": portForward or {}, "connection": connection or {}})
                fields.append(f"c.pamSettings=$JSON:{val}")
                # switch to f.* once RT definition(s) update w/ pamSettings field

        if fields: args["fields"] = fields
        uid = execute_record_add_in_folder(
            params, args, folder_uid, command='pam-project-import', sync_after=False)
        if uid and isinstance(uid, str):
            self.uid = uid

        # after record creation add PAM scripts
        if uid and self.scripts and self.scripts.scripts:
            add_pam_scripts(params, uid, self.scripts.scripts)

        # DAG: after record creation - self.scripts, self.pam_settings.options
        return uid

    def validate_record(self):
        # Warning! unused - use users[] to link users, rotation scripts etc.
        if self.login or self.password or self.privatePEMKey:
            logging.warning(f"""PAM Machine "{self.title}" detected legacy format - """
                            "please create separate pamUser record with login, password, privatePEMKey")
        if not (self.host or self.port):
            logging.warning(f"""PAM Machine "{self.title}" is missing required field `pamHostname` data (host/port)""")
        errmsg = validate_pam_connection(self.pam_settings.connection, "pamMachine") if self.pam_settings else ""
        if errmsg:
            logging.warning(f"""PAM Machine "{self.title}" has incorrect connection setup: {errmsg}""")
        if self.uid_imported is not None and (not isinstance(self.uid_imported, str) or not RecordV3.is_valid_ref_uid(self.uid_imported)):
            logging.error(f"PAM Machine uid_imported is not a valid UID: {self.uid_imported}")

def validate_pam_connection(connection, record_type):
    errmsg = ""
    if connection:
        # Apparently all machine types allow connections using ANY protocol
        # ex. pamDatabase allowing SSH/RDP or pamMachine allowing proto: mysql
        # known_mach_types = [ConnectionSettingsRDP, ConnectionSettingsVNC, ConnectionSettingsTelnet, ConnectionSettingsSSH, ConnectionSettingsKubernetes]
        # known_db_types = [ConnectionSettingsSqlServer, ConnectionSettingsPostgreSQL, ConnectionSettingsMySQL]

        known_conn_types = PamSettingsFieldData.pam_connection_classes + [ConnectionSettingsHTTP]
        known_mach_types = PamSettingsFieldData.pam_connection_classes
        known_db_types = known_mach_types
        known_rbi_types = [ConnectionSettingsHTTP]

        # known_conn_proto = [x.protocol.value.lower() for x in known_conn_types]  # pylint: disable=E1101
        known_mach_proto = [x.protocol.value.lower() for x in known_mach_types]  # pylint: disable=E1101
        known_db_proto = [x.protocol.value.lower() for x in known_db_types]  # pylint: disable=E1101
        known_rbi_proto = [x.protocol.value.lower() for x in known_rbi_types]  # pylint: disable=E1101

        rt = str(record_type).lower().strip()
        if type(connection) not in known_conn_types:
            errmsg = f"""PAM Connection of unknown type "{type(connection).__name__}" """
        elif rt == "pamMachine".lower():
            if type(connection) not in known_mach_types:
                errmsg = f"""PAM Connection of type "{type(connection).__name__}" is incompatible with "{record_type}" """
            if (isinstance(getattr(connection, "protocol", ""), ConnectionProtocol) and
                connection.protocol.value.lower() not in known_mach_proto):
                errmsg = errmsg + f""" Unexpected PAM Machine connection protocol "{connection.protocol.value}" """
        elif rt == "pamDatabase".lower():
            if type(connection) not in known_db_types:
                errmsg = f"""PAM Connection of type "{type(connection).__name__}" is incompatible with "{record_type}" """
            if (isinstance(getattr(connection, "protocol", ""), ConnectionProtocol) and
                connection.protocol.value.lower() not in known_db_proto):
                errmsg = errmsg + f""" Unexpected PAM Database connection protocol "{connection.protocol.value}" """
        elif rt == "pamDirectory".lower():
            if type(connection) not in known_mach_types:
                errmsg = f"""PAM Connection of type "{type(connection).__name__}" is incompatible with "{record_type}" """
            if (isinstance(getattr(connection, "protocol", ""), ConnectionProtocol) and
                connection.protocol.value.lower() not in known_mach_proto):
                errmsg = errmsg + f""" Unexpected PAM Directory connection protocol "{connection.protocol.value}" """
        elif rt == "pamRemoteBrowser".lower():
            if type(connection) not in known_rbi_types:
                errmsg = f"""PAM Connection of type "{type(connection).__name__}" is incompatible with "{record_type}" """
            if (isinstance(getattr(connection, "protocol", ""), ConnectionProtocol) and
                connection.protocol.value.lower() not in known_rbi_proto):
                errmsg = errmsg + f""" Unexpected PAM Remote Browser connection protocol "{connection.protocol.value}" """
    if errmsg:
        logging.debug(errmsg)
    return errmsg


class PamDatabaseObject():
    def __init__(self):
        self.folder_path = None  # pam extend only
        self.uid_imported = None # pam extend only - lookup by 1) uid 2) folder_path/title
        self.uid = ""
        self.type = "pamDatabase"
        self.title = None
        self.notes = None
        self.host = None  # pamHostname
        self.port = None  # pamHostname
        self.useSSL = None
        self.databaseId = None
        self.databaseType = None
        self.providerGroup = None
        self.providerRegion = None
        self.oneTimeCode = None
        self.attachments = None  # fileRef
        self.scripts = None  # script

        self.trafficEncryptionSeed = None
        self.pam_settings : Optional[PamSettingsFieldData] = None
        self.users = None # List[PamUserObject] - one is admin(istrative credential)

    @classmethod
    def load(cls, data: Union[str, dict], rotation_params: Optional[PamRotationParams] = None):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"""Record type "pamDatabase" failed to load from: {str(data)[:80]}""")
        if not isinstance(data, dict): return obj

        bmp = PamBaseMachineParser.load("pamDatabase", data)

        if bmp and bmp.type.lower() != "pamDatabase".lower():
            logging.warning(f"""PAM Database data using wrong type "pamDatabase" != "{bmp.type}" """)

        obj.type = "pamDatabase"
        obj.title = bmp.title
        obj.notes = bmp.notes
        obj.host = bmp.host
        obj.port = bmp.port
        obj.useSSL = bmp.useSSL
        obj.databaseId = bmp.databaseId
        obj.databaseType = bmp.databaseType
        obj.providerGroup = bmp.providerGroup
        obj.providerRegion = bmp.providerRegion
        obj.oneTimeCode = bmp.oneTimeCode
        obj.attachments = bmp.attachments
        obj.scripts = bmp.scripts
        obj.pam_settings = bmp.pam_settings
        obj.folder_path = bmp.folder_path
        obj.uid_imported = bmp.uid_imported

        if (obj.title is None or not obj.title.strip()) and obj.databaseId and obj.databaseId.strip():
            obj.title = f"PAM Database - {str(obj.databaseId).strip()}"
        if rotation_params:
            rotation_params.ownerTitle = obj.title or ""

        obj.users = []
        users = data.get("users", None)
        if users:
            for user in users:
                rt = str(user.get("type", "")) if isinstance(user, dict) else ""
                if not rt: rt = "pamUser"  # pamDatabase user list is pamUser recs only
                if rt.lower() != "pamUser".lower():
                    logging.error(f"""{obj.title}:{obj.type}.users[] Expected record type pamUser, got "{rt}" - skipped.""")
                    continue
                usr = PamUserObject.load(user, rotation_params)
                if usr:
                    obj.users.append(usr)
        else:
            logging.warning(f"""Warning: PAM Database "{obj.title}" with empty users section.""")

        obj.validate_record()

        return obj

    def create_record(self, params, folder_uid):
        args = {
            "force": True,
            "folder": folder_uid,
            "record_type": self.type
        }
        if self.uid: args["record_uid"] = self.uid
        if self.title: args["title"] = self.title
        if self.notes: args["notes"] = self.notes

        fields = []
        hostname = self.host.strip() if isinstance(self.host, str) and self.host.strip() else ""
        port = self.port.strip() if isinstance(self.port, str) and self.port.strip() else ""
        if hostname or port:
            val = json.dumps({"hostName": hostname, "port": port})
            fields.append(f"f.pamHostname=$JSON:{val}")

        ssl = utils.value_to_boolean(self.useSSL)
        if ssl is not None: fields.append(f"f.checkbox.useSSL={str(ssl).lower()}")
        if self.databaseId: fields.append(f"f.text.databaseId={self.databaseId}")
        if self.databaseType: fields.append(f"f.databaseType={self.databaseType}")
        if self.providerGroup: fields.append(f"f.text.providerGroup={self.providerGroup}")
        if self.providerRegion: fields.append(f"f.text.providerRegion={self.providerRegion}")

        if self.oneTimeCode: fields.append(f"f.oneTimeCode={self.oneTimeCode}")

        files = self.attachments.attachments if self.attachments and isinstance(self.attachments, PamAttachmentsObject) else []
        if files and isinstance(files, list):
            for x in files:
                if x and isinstance(x, PamAttachmentObject) and x.file:
                    fields.append(f"file=@{x.file}")

        # pam_settings port_forward/connection belong to the record
        if self.pam_settings and isinstance(self.pam_settings, PamSettingsFieldData):
            allowSupplyHost = True if self.pam_settings.allowSupplyHost is True else False
            portForward = self.pam_settings.portForward.to_record_dict() if self.pam_settings.portForward else {}
            connection = self.pam_settings.connection.to_record_dict() if self.pam_settings.connection else {}
            if portForward or connection or allowSupplyHost:
                val = json.dumps({"allowSupplyHost": allowSupplyHost, "portForward": portForward or {}, "connection": connection or {}})
                fields.append(f"c.pamSettings=$JSON:{val}")
                # switch to f.* once RT definition(s) update w/ pamSettings field

        if fields: args["fields"] = fields
        uid = execute_record_add_in_folder(
            params, args, folder_uid, command='pam-project-import', sync_after=False)
        if uid and isinstance(uid, str):
            self.uid = uid

        # after record creation add PAM scripts
        if uid and self.scripts and self.scripts.scripts:
            add_pam_scripts(params, uid, self.scripts.scripts)

        # DAG: after record creation - self.scripts, self.pam_settings.options
        return uid

    def validate_record(self):
        if not (self.host or self.port):
            logging.warning(f"""PAM Database "{self.title}" is missing required field "pamHostname" data (host/port)""")
        errmsg = validate_pam_connection(self.pam_settings.connection, "pamDatabase") if self.pam_settings else ""
        if errmsg:
            logging.warning(f"""PAM Database "{self.title}" has incorrect connection setup: {errmsg}""")
        if self.uid_imported is not None and (not isinstance(self.uid_imported, str) or not RecordV3.is_valid_ref_uid(self.uid_imported)):
            logging.error(f"PAM Database uid_imported is not a valid UID: {self.uid_imported}")

class PamDirectoryObject():
    def __init__(self):
        self.folder_path = None  # pam extend only
        self.uid_imported = None # pam extend only - lookup by 1) uid 2) folder_path/title
        self.uid = ""
        self.type = "pamDirectory"
        self.title = None
        self.notes = None
        self.host = None  # pamHostname
        self.port = None  # pamHostname
        self.useSSL = None
        self.domainName = None
        self.alternativeIPs = None
        self.directoryId = None
        self.directoryType = None  # <active_directory|openldap>"
        self.userMatch = None
        self.providerGroup = None
        self.providerRegion = None
        self.oneTimeCode = None
        self.attachments = None  # fileRef
        self.scripts = None  # script

        self.pam_settings : Optional[PamSettingsFieldData] = None
        self.users = None # List[PamUserObject] - one is admin(istrative credential)

    @classmethod
    def load(cls, data: Union[str, dict], rotation_params: Optional[PamRotationParams] = None):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"""Record type "pamDirectory" failed to load from: {str(data)[:80]}""")
        if not isinstance(data, dict): return obj

        bmp = PamBaseMachineParser.load("pamDirectory", data)

        if bmp and bmp.type.lower() != "pamDirectory".lower():
            logging.warning(f"""PAM Directory data using wrong type "pamDirectory" != "{bmp.type}" """)

        obj.type = "pamDirectory"
        obj.title = bmp.title
        obj.notes = bmp.notes
        obj.host = bmp.host
        obj.port = bmp.port
        obj.useSSL = bmp.useSSL
        obj.domainName = bmp.domainName
        obj.alternativeIPs = bmp.alternativeIPs
        obj.directoryId = bmp.directoryId
        obj.directoryType = bmp.directoryType
        obj.userMatch = bmp.userMatch
        obj.providerGroup = bmp.providerGroup
        obj.providerRegion = bmp.providerRegion
        obj.oneTimeCode = bmp.oneTimeCode
        obj.attachments = bmp.attachments
        obj.scripts = bmp.scripts
        obj.pam_settings = bmp.pam_settings
        obj.folder_path = bmp.folder_path
        obj.uid_imported = bmp.uid_imported

        if (obj.title is None or not obj.title.strip()) and obj.domainName and obj.domainName.strip():
            obj.title = f"PAM Directory - {str(obj.domainName).strip()}"
        if rotation_params:
            rotation_params.ownerTitle = obj.title or ""

        obj.users = []
        users = data.get("users", None)
        if users:
            for user in users:
                rt = str(user.get("type", "")) if isinstance(user, dict) else ""
                if not rt: rt = "pamUser"  # pamDirectory user list is pamUser recs only
                if rt.lower() != "pamUser".lower():
                    logging.error(f"""{obj.title}:{obj.type}.users[] Expected record type pamUser, got "{rt}" - skipped.""")
                    continue
                usr = PamUserObject.load(user, rotation_params)
                if usr:
                    usr._is_pam_directory_user = True  # AD users may have empty password
                    obj.users.append(usr)
        else:
            logging.warning(f"""Warning: PAM Directory "{obj.title}" with empty users section.""")

        obj.validate_record()

        return obj

    def create_record(self, params, folder_uid):
        args = {
            "force": True,
            "folder": folder_uid,
            "record_type": self.type
        }
        if self.uid: args["record_uid"] = self.uid
        if self.title: args["title"] = self.title
        if self.notes: args["notes"] = self.notes

        fields = []
        hostname = self.host.strip() if isinstance(self.host, str) and self.host.strip() else ""
        port = self.port.strip() if isinstance(self.port, str) and self.port.strip() else ""
        if hostname or port:
            val = json.dumps({"hostName": hostname, "port": port})
            fields.append(f"f.pamHostname=$JSON:{val}")

        ssl = utils.value_to_boolean(self.useSSL)
        if ssl is not None: fields.append(f"f.checkbox.useSSL={str(ssl).lower()}")
        if self.domainName: fields.append(f"f.text.domainName={self.domainName}")
        if self.alternativeIPs: fields.append(f"f.multiline.alternativeIPs={self.alternativeIPs}")
        if self.directoryId: fields.append(f"f.text.directoryId={self.directoryId}")
        if self.directoryType: fields.append(f"f.directoryType={self.directoryType}")
        if self.userMatch: fields.append(f"f.text.userMatch={self.userMatch}")
        if self.providerGroup: fields.append(f"f.text.providerGroup={self.providerGroup}")
        if self.providerRegion: fields.append(f"f.text.providerRegion={self.providerRegion}")

        if self.oneTimeCode: fields.append(f"f.oneTimeCode={self.oneTimeCode}")

        files = self.attachments.attachments if self.attachments and isinstance(self.attachments, PamAttachmentsObject) else []
        if files and isinstance(files, list):
            for x in files:
                if x and isinstance(x, PamAttachmentObject) and x.file:
                    fields.append(f"file=@{x.file}")

        # pam_settings port_forward/connection belong to the record
        if self.pam_settings and isinstance(self.pam_settings, PamSettingsFieldData):
            allowSupplyHost = True if self.pam_settings.allowSupplyHost is True else False
            portForward = self.pam_settings.portForward.to_record_dict() if self.pam_settings.portForward else {}
            connection = self.pam_settings.connection.to_record_dict() if self.pam_settings.connection else {}
            if portForward or connection or allowSupplyHost:
                val = json.dumps({"allowSupplyHost": allowSupplyHost, "portForward": portForward or {}, "connection": connection or {}})
                fields.append(f"c.pamSettings=$JSON:{val}")
                # switch to f.* once RT definition(s) update w/ pamSettings field

        if fields: args["fields"] = fields
        uid = execute_record_add_in_folder(
            params, args, folder_uid, command='pam-project-import', sync_after=False)
        if uid and isinstance(uid, str):
            self.uid = uid

        # after record creation add PAM scripts
        if uid and self.scripts and self.scripts.scripts:
            add_pam_scripts(params, uid, self.scripts.scripts)

        # DAG: after record creation - self.scripts, self.pam_settings.options
        return uid

    def validate_record(self):
        if not (self.host or self.port):
            logging.warning(f"""PAM Directory "{self.title}" is missing required field `pamHostname` data (host/port)""")
        errmsg = validate_pam_connection(self.pam_settings.connection, "pamDirectory") if self.pam_settings else ""
        if errmsg:
            logging.warning(f"""PAM Directory "{self.title}" has incorrect connection setup: {errmsg}""")
        if self.uid_imported is not None and (not isinstance(self.uid_imported, str) or not RecordV3.is_valid_ref_uid(self.uid_imported)):
            logging.error(f"PAM Directory uid_imported is not a valid UID: {self.uid_imported}")

class PamRemoteBrowserObject():
    def __init__(self):
        self.folder_path = None  # pam extend only
        self.uid_imported = None # pam extend only - lookup by 1) uid 2) folder_path/title
        self.uid = ""
        self.type = "pamRemoteBrowser"
        self.title = None
        self.notes = None
        self.rbiUrl = None
        self.oneTimeCode = None
        self.attachments = None  # fileRef

        self.rbi_settings : Optional[PamRemoteBrowserSettings] = None  # ft: pamRemoteBrowserSettings
        # Use httpCredentialsUid <- resolved from autofill_credentials (ref rt:Login in pam_data.users[])

    @classmethod
    def load(cls, data: Union[str, dict], rotation_params: Optional[PamRotationParams] = None):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"""Record type "pamRemoteBrowser" failed to load from: {str(data)[:80]}""")
        if not isinstance(data, dict): return obj

        dtype = data.get("type", None)
        if dtype and str(dtype).lower() != "pamRemoteBrowser".lower():
            logging.warning(f"""PAM RBI data using wrong type "pamRemoteBrowser" != "{dtype}" """)

        obj.type = "pamRemoteBrowser"
        obj.title = str(data["title"]) if "title" in data else None
        obj.notes = str(data["notes"]) if "notes" in data else None
        obj.rbiUrl = str(data["url"]) if "url" in data else None
        obj.oneTimeCode = str(data["otp"]) if "otp" in data else None
        obj.attachments = PamAttachmentsObject.load(data.get("attachments", None))

        psd = data.get("pam_settings", None)
        rbi_settings = PamRemoteBrowserSettings.load(psd)
        obj.rbi_settings = None if is_empty_instance(rbi_settings) else rbi_settings
        if psd and not obj.rbi_settings:
            logging.error(f"""{obj.type}: failed to load RBI Settings from "{str(psd)[:80]}" """)

        if (obj.title is None or not obj.title.strip()) and obj.rbiUrl and str(obj.rbiUrl).strip():
            hostname = str(obj.rbiUrl).lower()
            hostname = re.sub(r"^\s*https?://", "", hostname, flags=re.IGNORECASE)
            hostname = hostname.split("/", 1)[0]
            if hostname:
                obj.title = f"PAM RBI - {hostname}"

        obj.folder_path = str(data["folder_path"]) if "folder_path" in data else None
        obj.uid_imported = str(data["uid"]) if "uid" in data else None

        obj.validate_record()

        return obj

    def create_record(self, params, folder_uid):
        args = {
            "force": True,
            "folder": folder_uid,
            "record_type": self.type
        }
        if self.uid: args["record_uid"] = self.uid
        if self.title: args["title"] = self.title
        if self.notes: args["notes"] = self.notes

        fields = []
        if self.rbiUrl: fields.append(f"rbiUrl={self.rbiUrl}")

        if self.oneTimeCode: fields.append(f"oneTimeCode={self.oneTimeCode}")

        files = self.attachments.attachments if self.attachments and isinstance(self.attachments, PamAttachmentsObject) else []
        if files and isinstance(files, list):
            for x in files:
                if x and isinstance(x, PamAttachmentObject) and x.file:
                    fields.append(f"file=@{x.file}")

        # pam_settings connection belongs to the record
        connection = {}
        if self.rbi_settings and isinstance(self.rbi_settings, PamRemoteBrowserSettings):
            if self.rbi_settings.connection:
                connection = self.rbi_settings.connection.to_record_dict()
        if connection:
            val = json.dumps({"connection": connection or {}})
            fields.append(f"pamRemoteBrowserSettings=$JSON:{val}")
            # switch to f.* once RT definition(s) update w/ pamRemoteBrowserSettings field

        if fields: args["fields"] = fields
        uid = execute_record_add_in_folder(
            params, args, folder_uid, command='pam-project-import', sync_after=False)
        if uid and isinstance(uid, str):
            self.uid = uid

        # DAG: after record creation - self.pam_settings.options
        return uid

    def validate_record(self):
        errmsg = validate_pam_connection(self.rbi_settings.connection, "pamRemoteBrowser") if self.rbi_settings else ""
        if errmsg:
            logging.warning(f"""PAM RBI "{self.title}" has incorrect connection setup: {errmsg}""")
        if self.uid_imported is not None and (not isinstance(self.uid_imported, str) or not RecordV3.is_valid_ref_uid(self.uid_imported)):
            logging.error(f"PAM RBI uid_imported is not a valid UID: {self.uid_imported}")

# PAM Settings field data
FONT_SIZES = (8, 9, 10, 11, 12, 14, 18, 24, 30, 36, 48, 60, 72, 96)
class ConnectionProtocol(Enum):
    RDP = "rdp"
    VNC = "vnc"
    TELNET = "telnet"
    SSH = "ssh"
    KUBERNETES = "kubernetes"
    SQLSERVER = "sql-server"
    POSTGRESQL = "postgresql"
    MYSQL = "mysql"
    MARIADB = "mariadb"
    ORACLE = "oracle"
    MONGODB = "mongodb"
    REDIS = "redis"
    ELASTICSEARCH = "elasticsearch"
    CLICKHOUSE = "clickhouse"
    DYNAMODB = "dynamodb"
    HTTP = "http"

class RDPSecurity(Enum):
    ANY = "any"
    NLA = "nla"
    TLS = "tls"
    VMCONNECT = "vmconnect"
    RDP = "rdp"

    @classmethod
    def map(cls, rdp_security: str):
        try: return cls(str(rdp_security).lower())
        except ValueError: return None

class TerminalThemes(Enum):
    BLACK_WHITE = "black-white" # Black on white
    GRAY_BLACK = "gray-black"   # Gray on black
    GREEN_BLACK = "green-black" # Green on black
    WHITE_BLACK = "white-black" # White on black
    CUSTOM = "custom"  # Not a valid value to send to guac
    # example custom color scheme:
    # "colorScheme": "background: rgb:00/3D/FC;\nforeground: rgb:74/1A/1A;\ncolor0: rgb:00/00/00;\ncolor1: rgb:99/3E/3E;\ncolor2: rgb:3E/99/3E;\ncolor3: rgb:99/99/3E;\ncolor4: rgb:3E/3E/99;\ncolor5: rgb:99/3E/99;\ncolor6: rgb:3E/99/99;\ncolor7: rgb:99/99/99;\ncolor8: rgb:3E/3E/3E;\ncolor9: rgb:FF/67/67;\ncolor10: rgb:67/FF/67;\ncolor11: rgb:FF/FF/67;\ncolor12: rgb:67/67/FF;\ncolor13: rgb:FF/67/FF;\ncolor14: rgb:67/FF/FF;\ncolor15: rgb:FF/FF/FF;"

    @classmethod
    def map(cls, tty_theme: str):
        try: return cls(str(tty_theme).lower())
        except ValueError: return None

def parse_multiline(data: dict, key: str, message: str = "") -> Optional[List[str]]:
    if data and isinstance(data, dict) and key and isinstance(key, str):
        val = data.get(key, None) # "multiline": ["line1" "line2"]
        if isinstance(val, str): val = [val] # allow for "multiline": "line1"
        if val and isinstance(val, list):
            if any(not isinstance(x, str) or x == "" for x in val):
                logging.warning(f"{message} - value: {val[:24]}" if (isinstance(message, str) and message != "")
                                else "Error parsing multiline value (skipped): "\
                                f"found empty or non string values - value: {val[:24]}")
            else:
                return val
    return None

def multiline_to_str(lines: Optional[List[str]]) -> Optional[str]:
    if lines and isinstance(lines, list):
        return "\n".join(lines)
    return None

def multiline_stringify(lines: Optional[List[str]]) -> Optional[str]:
    if lines and isinstance(lines, list):
        # nb! strip() may remove more quotes esp. at end of string
        val = json.dumps("\n".join(lines))
        if val and val.startswith("\"") and val.endswith("\""):
            val = val[1:-1]
        return val
    return None

def parse_dag_option(option: Optional[str]) -> Optional[str]:
    key = str(option).lower()
    if key in ("on", "off", "default"):
        return key
    return None

class ClipboardConnectionSettings:
    def __init__(self, disableCopy: Optional[bool] = None, disablePaste: Optional[bool] = None):
        self.disableCopy = disableCopy
        self.disablePaste = disablePaste

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Clipboard Connection Settings failed to load from: {str(data)[:80]}")
        if not isinstance(data, dict): return obj

        obj.disableCopy = utils.value_to_boolean(data.get("disable_copy", None))
        obj.disablePaste = utils.value_to_boolean(data.get("disable_paste", None))
        return obj

def clipboard_connection_settings(connection_settings: Union[PamConnectionSettings, ConnectionSettingsHTTP]) -> Optional[ClipboardConnectionSettings]:
    if connection_settings and connection_settings.protocol and connection_settings.protocol in (
        ConnectionProtocol.RDP,
        ConnectionProtocol.VNC,
        ConnectionProtocol.TELNET,
        ConnectionProtocol.SSH,
        ConnectionProtocol.SQLSERVER,
        ConnectionProtocol.MYSQL,
        ConnectionProtocol.POSTGRESQL,
        ConnectionProtocol.HTTP
    ):
        disableCopy = getattr(connection_settings, "disableCopy", None)
        disablePaste = getattr(connection_settings, "disablePaste", None)
        return ClipboardConnectionSettings(disableCopy, disablePaste)

class SFTPRootDirectorySettings:
    def __init__(self, enableSftp: Optional[bool] = None, sftpRootDirectory: Optional[str] = None):
        self.enableSftp = enableSftp
        self.sftpRootDirectory = sftpRootDirectory

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"SFTP Root Directory Settings failed to load from: {str(data)[:80]}")
        if not isinstance(data, dict): return obj

        obj.enableSftp = utils.value_to_boolean(data.get("enable_sftp", None))
        val = data.get("sftp_root_directory", None)
        if isinstance(val, str): obj.sftpRootDirectory = val
        return obj

    def to_dict(self):
        dict: Dict[str, Any] = {}
        if self.enableSftp is not None and isinstance(self.enableSftp, bool):
            dict["enableSftp"] = self.enableSftp
        if self.sftpRootDirectory and isinstance(self.sftpRootDirectory, str) and self.sftpRootDirectory.strip():
            dict["sftpRootDirectory"] = self.sftpRootDirectory.strip()

        return dict

class SFTPConnectionSettings(SFTPRootDirectorySettings):
    def __init__(
        self,
        enableSftp: Optional[bool] = None,
        sftpRootDirectory: Optional[str] = None,
        sftpResource: Optional[List[str]] = None,
        sftpUser: Optional[List[str]] = None,
        sftpDirectory: Optional[str] = None,
        sftpServerAliveInterval: Optional[int] = None
    ):
        super().__init__(enableSftp, sftpRootDirectory)
        self.sftpResource = sftpResource
        self.sftpUser = sftpUser
        self.sftpDirectory = sftpDirectory
        self.sftpServerAliveInterval = sftpServerAliveInterval
        self.sftpResourceUid = None # resolve from sftpResource
        self.sftpUserUid = None # resolve from sftpUser

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"SFTP Connection Settings failed to load from: {str(data)[:80]}")
        if not isinstance(data, dict): return obj

        rds = SFTPRootDirectorySettings.load(data)
        if rds:
            obj.enableSftp = rds.enableSftp
            obj.sftpRootDirectory = rds.sftpRootDirectory

        # which is the resource record (not yet in web UI)
        obj.sftpResource = parse_multiline(data, "sftp_resource", "Error parsing sftp_resource")
        obj.sftpUser = parse_multiline(data, "sftp_user_credentials", "Error parsing sftp_user_credentials")
        val = data.get("sftp_upload_directory", None)
        if isinstance(val, str): obj.sftpDirectory = val
        val = data.get("sftp_keepalive_interval", None)
        if type(val) is int: obj.sftpServerAliveInterval = abs(val)
        elif val and str(val).isdecimal(): obj.sftpServerAliveInterval = int(val)

        return obj

    def to_dict(self):
        dict: Dict[str, Any] = {}
        if self.sftpRootDirectory and isinstance(self.sftpRootDirectory, str) and self.sftpRootDirectory.strip():
            dict["sftpRootDirectory"] = self.sftpRootDirectory.strip()
        if self.enableSftp is not None and isinstance(self.enableSftp, bool):
            dict["enableSftp"] = self.enableSftp

        # if resolved from sftpResource
        if self.sftpResourceUid and isinstance(self.sftpResourceUid, str) and self.sftpResourceUid.strip():
            dict["sftpResourceUid"] = self.sftpResourceUid.strip()
        # if resolved from sftpUser
        if self.sftpUserUid and isinstance(self.sftpUserUid, str) and self.sftpUserUid.strip():
            dict["sftpUserUid"] = self.sftpUserUid.strip()

        if self.sftpDirectory and isinstance(self.sftpDirectory, str) and self.sftpDirectory.strip():
            dict["sftpDirectory"] = self.sftpDirectory.strip()
        if self.sftpServerAliveInterval and type(self.sftpServerAliveInterval) is int and abs(self.sftpServerAliveInterval) > 0:
            dict["sftpServerAliveInterval"] = abs(self.sftpServerAliveInterval)

        return dict

def sftp_enabled(connection_settings: Union[PamConnectionSettings, ConnectionSettingsHTTP]) -> Optional[bool]:
    if connection_settings and connection_settings.protocol and connection_settings.protocol in (
        ConnectionProtocol.RDP,
        ConnectionProtocol.VNC,
        ConnectionProtocol.SSH
    ):
        sftp = getattr(connection_settings, "sftp", None)
        if sftp:
            enabled = getattr(sftp, "enableSftp", None)
            return enabled

class TerminalDisplayConnectionSettings:
    fontSizes: List[int] = [8,9,10,11,12,14,18,24,30,36,48,60,72,96]
    def __init__(self, colorScheme: Optional[str] = None, fontSize: Optional[int] = None,
                 scrollback: Optional[int] = None):
        self.colorScheme = colorScheme
        self.fontSize = fontSize
        self.scrollback = scrollback

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Terminal Display Connection Settings failed to load from: {str(data)[:80]}")
        if not isinstance(data, dict): return obj

        val = data.get("color_scheme", None)
        if isinstance(val, str): obj.colorScheme = val
        val = data.get("font_size", None)
        if type(val) is int: obj.fontSize = val
        elif val and str(val).isdecimal(): obj.fontSize = int(val)
        if obj.fontSize and type(obj.fontSize) is int:
            font_size: int = obj.fontSize
            closest_number = min(obj.fontSizes, key=lambda x: abs(x - font_size))
            if closest_number != font_size:
                logging.error(f"Terminal Display Connection Settings - adjusted invalid font_size from: {obj.fontSize} to: {closest_number}")
                obj.fontSize = closest_number

        # scrollback (Maximum Scrollback Size): must be a positive integer.
        val = data.get("scrollback", None)
        if val is not None:
            try:
                parsed = int(val)
                if parsed <= 0:
                    logging.warning(f"Terminal Display Connection Settings: scrollback must be a positive integer, got: {parsed}")
                else:
                    obj.scrollback = parsed
            except (TypeError, ValueError):
                logging.warning(f"Terminal Display Connection Settings: invalid scrollback value: {val!r}")
        return obj

class BaseConnectionSettings:
    def __init__(self, port: Optional[str] = None, allowSupplyUser: Optional[bool] = None, userRecords: Optional[List[str]] = None, recordingIncludeKeys: Optional[bool] = None, launch_credentials: Optional[str] = None):
        self.port = port  # Override port from host
        self.allowSupplyUser = allowSupplyUser
        self.recordingIncludeKeys = recordingIncludeKeys
        self.userRecords = userRecords
        self.userRecordUid = None  # resolved from userRecords
        self.launch_credentials = launch_credentials  # title or login of pamUser for launch
        self.launchRecordUid = None  # resolved from launch_credentials

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Base Connection Settings failed to load from: {str(data)[:80]}")
        if not isinstance(data, dict): return obj

        val = data.get("port", None)  # Override port from host
        if isinstance(val, str) or str(val).isdecimal(): obj.port = str(val)

        obj.allowSupplyUser = utils.value_to_boolean(data.get("allow_supply_user", None))
        obj.userRecords = parse_multiline(data, "administrative_credentials", "Error parsing administrative_credentials")
        obj.recordingIncludeKeys = utils.value_to_boolean(data.get("recording_include_keys", None))
        launch_creds = parse_multiline(data, "launch_credentials", "Error parsing launch_credentials")
        creds = next((s for s in launch_creds if s.strip()), "") if launch_creds else ""
        if creds: obj.launch_credentials = creds

        return obj

class ConnectionSettingsRDP(BaseConnectionSettings, ClipboardConnectionSettings):
    protocol = ConnectionProtocol.RDP
    def __init__(
        self,
        port: Optional[str] = None,  # Override port from host
        allowSupplyUser: Optional[bool] = None,
        userRecords: Optional[List[str]] = None,
        recordingIncludeKeys: Optional[bool] = None,
        disableCopy: Optional[bool] = None,
        disablePaste: Optional[bool] = None,
        security: Optional[RDPSecurity] = None,
        disableAuth: Optional[bool] = None,
        ignoreCert: Optional[bool] = None,
        loadBalanceInfo: Optional[str] = None,
        preconnectionId: Optional[str] = None,
        preconnectionBlob: Optional[str] = None,
        sftp: Optional[SFTPConnectionSettings] = None,
        disableAudio: Optional[bool] = None,
        resizeMethod: Optional[str] = None,
        enableWallpaper: Optional[bool] = None,
        enableFullWindowDrag: Optional[bool] = None,
        driveRedirectionPath: Optional[str] = None
    ):
        BaseConnectionSettings.__init__(self, port, allowSupplyUser, userRecords, recordingIncludeKeys)
        ClipboardConnectionSettings.__init__(self, disableCopy, disablePaste)
        self.security = security if isinstance(security, RDPSecurity) else None
        self.disableAuth = disableAuth
        self.ignoreCert = ignoreCert
        self.loadBalanceInfo = loadBalanceInfo
        self.preconnectionId = preconnectionId
        self.preconnectionBlob = preconnectionBlob
        self.sftp = sftp if isinstance(sftp, SFTPConnectionSettings) else None
        self.disableAudio = disableAudio
        self.resizeMethod = resizeMethod # disable_dynamic_resizing ? "" : "display-update"
        # resize-method: "" | "display-update" | "reconnect"
        # Performance Properties
        self.enableWallpaper = enableWallpaper
        self.enableFullWindowDrag = enableFullWindowDrag
        # Device Redirection: "none" | "user" | "resource"
        self.driveRedirectionPath = driveRedirectionPath

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Connection Settings RDP failed to load from: {str(data)[:80]}")
        if not isinstance(data, dict): return obj

        bcs = BaseConnectionSettings.load(data)
        if bcs:
            obj.port = bcs.port
            obj.allowSupplyUser = bcs.allowSupplyUser
            obj.userRecords = bcs.userRecords
            obj.recordingIncludeKeys = bcs.recordingIncludeKeys
            obj.launch_credentials = getattr(bcs, "launch_credentials", None)
            obj.launchRecordUid = getattr(bcs, "launchRecordUid", None)

        ccs = ClipboardConnectionSettings.load(data)
        if ccs:
            obj.disableCopy = ccs.disableCopy
            obj.disablePaste = ccs.disablePaste

        val = data.get("security", None)
        if isinstance(val, str): obj.security = RDPSecurity.map(val)
        obj.disableAuth = utils.value_to_boolean(data.get("disable_authentication", None))
        obj.ignoreCert = utils.value_to_boolean(data.get("ignore_server_cert", None))

        val = data.get("load_balance_info", None)
        if isinstance(val, str): obj.loadBalanceInfo = val # LoadBalance Info/Cookie
        val = data.get("preconnection_id", None)
        if isinstance(val, str): obj.preconnectionId = val
        val = data.get("preconnection_blob", None)
        if isinstance(val, str): obj.preconnectionBlob = val
        sftp = data.get("sftp", None)
        if isinstance(sftp, dict): obj.sftp = SFTPConnectionSettings.load(sftp)

        obj.disableAudio = utils.value_to_boolean(data.get("disable_audio", None))
        obj.enableWallpaper = utils.value_to_boolean(data.get("enable_wallpaper", None))
        obj.enableFullWindowDrag = utils.value_to_boolean(data.get("enable_full_window_drag", None))

        val = data.get("drive_redirection_path", None)
        if isinstance(val, str) and val.strip():
            val = val.strip().lower()
            if val in ("none", "user", "resource"): obj.driveRedirectionPath = val
            else: logging.warning(f"Invalid drive_redirection_path '{val}' (expected none, user or resource) - ignored")

        # disable_dynamic_resizing ? "" : "display-update"
        val = utils.value_to_boolean(data.get("disable_dynamic_resizing", None))
        obj.resizeMethod = "" if val is True else "display-update"

        return obj

    def to_record_dict(self):
        kvp: Dict[str, Any] = { "protocol": ConnectionProtocol.RDP.value }  # pylint: disable=E1101

        # if resolved (userRecords->userRecordUid) from administrative_credentials (usually after user create)
        recs: list = self.userRecordUid if self.userRecordUid and isinstance(self.userRecordUid, list) else []
        uids = [x.strip() for x in recs if isinstance(x, str) and x.strip() != ""]
        if uids:
            kvp["userRecords"] = uids

        if self.port and isinstance(self.port, str) and self.port.strip():
            kvp["port"] = self.port.strip()
        if self.allowSupplyUser is not None and isinstance(self.allowSupplyUser, bool):
            kvp["allowSupplyUser"] = self.allowSupplyUser
        if self.recordingIncludeKeys is not None and isinstance(self.recordingIncludeKeys, bool):
            kvp["recordingIncludeKeys"] = self.recordingIncludeKeys
        if self.disableCopy is not None and isinstance(self.disableCopy, bool):
            kvp["disableCopy"] = self.disableCopy
        if self.disablePaste is not None and isinstance(self.disablePaste, bool):
            kvp["disablePaste"] = self.disablePaste
        if isinstance(self.security, RDPSecurity):
            kvp["security"] = self.security.value.lower()

        if self.disableAuth is not None and isinstance(self.disableAuth, bool):
            kvp["disableAuth"] = self.disableAuth
        if self.ignoreCert is not None and isinstance(self.ignoreCert, bool):
            kvp["ignoreCert"] = self.ignoreCert

        if self.loadBalanceInfo and isinstance(self.loadBalanceInfo, str) and self.loadBalanceInfo.strip():
            kvp["loadBalanceInfo"] = self.loadBalanceInfo.strip()
        if self.preconnectionId and isinstance(self.preconnectionId, str) and self.preconnectionId.strip():
            kvp["preconnectionId"] = self.preconnectionId.strip()
        if self.preconnectionBlob and isinstance(self.preconnectionBlob, str) and self.preconnectionBlob.strip():
            kvp["preconnectionBlob"] = self.preconnectionBlob.strip()

        if self.disableAudio is not None and isinstance(self.disableAudio, bool):
            kvp["disableAudio"] = self.disableAudio
        if self.enableFullWindowDrag is not None and isinstance(self.enableFullWindowDrag, bool):
            kvp["enableFullWindowDrag"] = self.enableFullWindowDrag
        if self.enableWallpaper is not None and isinstance(self.enableWallpaper, bool):
            kvp["enableWallpaper"] = self.enableWallpaper
        if self.driveRedirectionPath in ("none", "user", "resource"):
            kvp["driveRedirectionPath"] = self.driveRedirectionPath

        # populated on load - "resizeMethod": disable_dynamic_resizing ? "" : "display-update"
        if isinstance(self.resizeMethod, str):
            kvp["resizeMethod"] = self.resizeMethod

        if isinstance(self.sftp, SFTPConnectionSettings):
            sftp = self.sftp.to_dict()
            if sftp:
                kvp["sftp"] = sftp

        return kvp

    def to_record_json(self):
        dict = self.to_record_dict() or {}
        rec_json = json.dumps(dict)
        return rec_json

# field type: pamRemoteBrowserSettings
class ConnectionSettingsHTTP(BaseConnectionSettings, ClipboardConnectionSettings):
    protocol = ConnectionProtocol.HTTP
    def __init__(
        self,
        port: Optional[str] = None,  # Override port from host
        allowSupplyUser: Optional[bool] = None,
        userRecords: Optional[List[str]] = None,
        recordingIncludeKeys: Optional[bool] = None,
        disableCopy: Optional[bool] = None,
        disablePaste: Optional[bool] = None,
        allowUrlManipulation: Optional[bool] = None,
        allowedUrlPatterns: Optional[str] = None,
        allowedResourceUrlPatterns: Optional[str] = None,
        httpCredentials: Optional[List[str]] = None, # autofill_credentials: login|pamUser
        autofillConfiguration: Optional[str] = None,
        ignoreInitialSslCert: Optional[bool] = None,
        sessionPersistence: Optional[str] = None,
        allowFileUploads: Optional[bool] = None,
        allowFileDownloads: Optional[bool] = None,
        disableAudio: Optional[bool] = None,
        audioChannels: Optional[int] = None,
        audioBps: Optional[int] = None,
        audioSampleRate: Optional[int] = None
    ):
        BaseConnectionSettings.__init__(self, port, allowSupplyUser, userRecords, recordingIncludeKeys)
        ClipboardConnectionSettings.__init__(self, disableCopy, disablePaste)
        self.allowUrlManipulation = allowUrlManipulation
        self.allowedUrlPatterns = allowedUrlPatterns
        self.allowedResourceUrlPatterns = allowedResourceUrlPatterns
        self.httpCredentials = httpCredentials # autofill_credentials: login|pamUser
        self.autofillConfiguration = autofillConfiguration
        self.ignoreInitialSslCert = ignoreInitialSslCert
        self.httpCredentialsUid = None # resolved from httpCredentials
        self.sessionPersistence = sessionPersistence
        self.allowFileUploads = allowFileUploads
        self.allowFileDownloads = allowFileDownloads
        self.disableAudio = disableAudio
        self.audioChannels = audioChannels
        self.audioBps = audioBps
        self.audioSampleRate = audioSampleRate

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Connection Settings HTTP failed to load from: {str(data)[:80]}")
        if not isinstance(data, dict): return obj

        bcs = BaseConnectionSettings.load(data)
        if bcs:
            # obj.port = bcs.port # not yet in web UI of RBI
            obj.allowSupplyUser = bcs.allowSupplyUser
            obj.userRecords = bcs.userRecords
            obj.recordingIncludeKeys = bcs.recordingIncludeKeys
            obj.launch_credentials = getattr(bcs, "launch_credentials", None)
            obj.launchRecordUid = getattr(bcs, "launchRecordUid", None)

        ccs = ClipboardConnectionSettings.load(data)
        if ccs:
            obj.disableCopy = ccs.disableCopy
            obj.disablePaste = ccs.disablePaste

        obj.allowUrlManipulation = utils.value_to_boolean(data.get("allow_url_manipulation", None))
        obj.allowedUrlPatterns = multiline_to_str(parse_multiline(data, "allowed_url_patterns", "Error parsing allowed_url_patterns"))
        obj.allowedResourceUrlPatterns = multiline_to_str(parse_multiline(data, "allowed_resource_url_patterns", "Error parsing allowed_resource_url_patterns"))
        obj.httpCredentials = parse_multiline(data, "autofill_credentials", "Error parsing autofill_credentials")
        obj.autofillConfiguration = multiline_to_str(parse_multiline(data, "autofill_targets", "Error parsing autofill_targets"))
        obj.ignoreInitialSslCert = utils.value_to_boolean(data.get("ignore_server_cert", None))

        val = data.get("session_persistence", None)
        if isinstance(val, str) and val.lower() in ("none", "user", "resource"):
            obj.sessionPersistence = val.lower()
        obj.allowFileUploads = utils.value_to_boolean(data.get("allow_file_uploads", None))
        obj.allowFileDownloads = utils.value_to_boolean(data.get("allow_file_downloads", None))
        obj.disableAudio = utils.value_to_boolean(data.get("disable_audio", None))
        val = data.get("audio_channels", None)
        if val is not None:
            try:
                parsed = int(val)
                if parsed not in (1, 2):
                    logging.warning(f"ConnectionSettingsHTTP: audio_channels must be 1 or 2, got: {parsed}")
                else:
                    obj.audioChannels = parsed
            except (TypeError, ValueError): logging.warning(f"ConnectionSettingsHTTP: invalid audio_channels value: {val!r}")
        val = data.get("audio_bps", None)
        if val is not None:
            try:
                parsed = int(val)
                if parsed not in (8, 16):
                    logging.warning(f"ConnectionSettingsHTTP: audio_bps must be 8 or 16, got: {parsed}")
                else:
                    obj.audioBps = parsed
            except (TypeError, ValueError): logging.warning(f"ConnectionSettingsHTTP: invalid audio_bps value: {val!r}")
        val = data.get("audio_sample_rate", None)
        if val is not None:
            try:
                parsed = int(val)
                if parsed < 0:
                    logging.warning(f"ConnectionSettingsHTTP: audio_sample_rate must be non-negative, got: {parsed}")
                else:
                    obj.audioSampleRate = parsed
            except (TypeError, ValueError): logging.warning(f"ConnectionSettingsHTTP: invalid audio_sample_rate value: {val!r}")

        return obj

    def to_record_dict(self):
        kvp: Dict[str, Any] = { "protocol": ConnectionProtocol.HTTP.value }  # pylint: disable=E1101

        # if resolved (autofill_credentials->httpCredentialsUid) login|pamUser
        recs: list = self.httpCredentialsUid if self.httpCredentialsUid and isinstance(self.httpCredentialsUid, list) else []
        uids = [x.strip() for x in recs if isinstance(x, str) and x.strip() != ""]
        if uids:
            kvp["httpCredentialsUid"] = uids[0] # single credential

        # port - unused for RBI
        # if self.port and isinstance(self.port, str) and self.port.strip():
        #     kvp["port"] = self.port.strip()
        if self.allowSupplyUser is not None and isinstance(self.allowSupplyUser, bool):
            kvp["allowSupplyUser"] = self.allowSupplyUser
        if self.recordingIncludeKeys is not None and isinstance(self.recordingIncludeKeys, bool):
            kvp["recordingIncludeKeys"] = self.recordingIncludeKeys
        if self.disableCopy is not None and isinstance(self.disableCopy, bool):
            kvp["disableCopy"] = self.disableCopy
        if self.disablePaste is not None and isinstance(self.disablePaste, bool):
            kvp["disablePaste"] = self.disablePaste

        if self.allowUrlManipulation is not None and isinstance(self.allowUrlManipulation, bool):
            kvp["allowUrlManipulation"] = self.allowUrlManipulation
        if self.allowedUrlPatterns and isinstance(self.allowedUrlPatterns, str) and self.allowedUrlPatterns.strip():
            kvp["allowedUrlPatterns"] = self.allowedUrlPatterns.strip()
        if self.allowedResourceUrlPatterns and isinstance(self.allowedResourceUrlPatterns, str) and self.allowedResourceUrlPatterns.strip():
            kvp["allowedResourceUrlPatterns"] = self.allowedResourceUrlPatterns.strip()
        if self.autofillConfiguration and isinstance(self.autofillConfiguration, str) and self.autofillConfiguration.strip():
            kvp["autofillConfiguration"] = self.autofillConfiguration.strip()
        if self.ignoreInitialSslCert is not None and isinstance(self.ignoreInitialSslCert, bool):
            kvp["ignoreInitialSslCert"] = self.ignoreInitialSslCert

        if self.sessionPersistence and isinstance(self.sessionPersistence, str) and self.sessionPersistence in ("none", "user", "resource"):
            kvp["sessionPersistence"] = self.sessionPersistence
        if self.allowFileUploads is not None and isinstance(self.allowFileUploads, bool):
            kvp["allowFileUploads"] = self.allowFileUploads
        if self.allowFileDownloads is not None and isinstance(self.allowFileDownloads, bool):
            kvp["allowFileDownloads"] = self.allowFileDownloads
        if self.disableAudio is not None and isinstance(self.disableAudio, bool):
            kvp["disableAudio"] = self.disableAudio
        if self.audioChannels is not None and type(self.audioChannels) is int:
            kvp["audioChannels"] = self.audioChannels
        if self.audioBps is not None and type(self.audioBps) is int:
            kvp["audioBps"] = self.audioBps
        if self.audioSampleRate is not None and type(self.audioSampleRate) is int:
            kvp["audioSampleRate"] = self.audioSampleRate

        return kvp

    def to_record_json(self):
        dict = self.to_record_dict() or {}
        rec_json = json.dumps(dict)
        return rec_json

class ConnectionSettingsVNC(BaseConnectionSettings, ClipboardConnectionSettings):
    protocol = ConnectionProtocol.VNC
    def __init__( # pylint: disable=R0917
        self,
        port: Optional[str] = None,  # Override port from host
        allowSupplyUser: Optional[bool] = None,
        userRecords: Optional[List[str]] = None,
        recordingIncludeKeys: Optional[bool] = None,
        disableCopy: Optional[bool] = None,
        disablePaste: Optional[bool] = None,
        destHost: Optional[str] = None,
        destPort: Optional[str] = None,
        sftp: Optional[SFTPConnectionSettings] = None
    ):
        BaseConnectionSettings.__init__(self, port, allowSupplyUser, userRecords, recordingIncludeKeys)
        ClipboardConnectionSettings.__init__(self, disableCopy, disablePaste)
        self.destHost = destHost
        self.destPort = destPort
        self.sftp = sftp if isinstance(sftp, SFTPConnectionSettings) else None

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Connection Settings VNC failed to load from: {str(data)[:80]}")
        if not isinstance(data, dict): return obj

        bcs = BaseConnectionSettings.load(data)
        if bcs:
            obj.port = bcs.port
            obj.allowSupplyUser = bcs.allowSupplyUser
            obj.userRecords = bcs.userRecords
            obj.recordingIncludeKeys = bcs.recordingIncludeKeys
            obj.launch_credentials = getattr(bcs, "launch_credentials", None)
            obj.launchRecordUid = getattr(bcs, "launchRecordUid", None)

        ccs = ClipboardConnectionSettings.load(data)
        if ccs:
            obj.disableCopy = ccs.disableCopy
            obj.disablePaste = ccs.disablePaste

        val = data.get("destination_host", None)
        if isinstance(val, str): obj.destHost = val
        val = data.get("destination_port", None)
        if isinstance(val, str): obj.destPort = val

        sftp = data.get("sftp", None)
        if isinstance(sftp, dict): obj.sftp = SFTPConnectionSettings.load(sftp)

        return obj

    def to_record_dict(self):
        kvp: Dict[str, Any] = { "protocol": ConnectionProtocol.VNC.value }  # pylint: disable=E1101

        # if resolved (userRecords->userRecordUid) from administrative_credentials (usually after user create)
        recs: list = self.userRecordUid if self.userRecordUid and isinstance(self.userRecordUid, list) else []
        uids = [x.strip() for x in recs if isinstance(x, str) and x.strip() != ""]
        if uids:
            kvp["userRecords"] = uids

        if self.port and isinstance(self.port, str) and self.port.strip():
            kvp["port"] = self.port.strip()
        if self.allowSupplyUser is not None and isinstance(self.allowSupplyUser, bool):
            kvp["allowSupplyUser"] = self.allowSupplyUser
        if self.recordingIncludeKeys is not None and isinstance(self.recordingIncludeKeys, bool):
            kvp["recordingIncludeKeys"] = self.recordingIncludeKeys
        if self.disableCopy is not None and isinstance(self.disableCopy, bool):
            kvp["disableCopy"] = self.disableCopy
        if self.disablePaste is not None and isinstance(self.disablePaste, bool):
            kvp["disablePaste"] = self.disablePaste

        if self.destHost and isinstance(self.destHost, str) and self.destHost.strip():
            kvp["destHost"] = self.destHost.strip()
        if self.destPort and isinstance(self.destPort, str) and self.destPort.strip():
            kvp["destPort"] = self.destPort.strip()

        if isinstance(self.sftp, SFTPConnectionSettings):
            sftp = self.sftp.to_dict()
            if sftp:
                kvp["sftp"] = sftp

        return kvp

    def to_record_json(self):
        dict = self.to_record_dict() or {}
        rec_json = json.dumps(dict)
        return rec_json

class ConnectionSettingsTelnet(BaseConnectionSettings, ClipboardConnectionSettings, TerminalDisplayConnectionSettings):
    protocol = ConnectionProtocol.TELNET
    def __init__( # pylint: disable=R0917
        self,
        port: Optional[str] = None,  # Override port from host
        allowSupplyUser: Optional[bool] = None,
        userRecords: Optional[List[str]] = None,
        recordingIncludeKeys: Optional[bool] = None,
        disableCopy: Optional[bool] = None,
        disablePaste: Optional[bool] = None,
        colorScheme: Optional[str] = None,
        fontSize: Optional[int] = None,
        scrollback: Optional[int] = None,
        usernameRegex: Optional[str] = None,
        passwordRegex: Optional[str] = None,
        loginSuccessRegex: Optional[str] = None,
        loginFailureRegex: Optional[str] = None
    ):
        BaseConnectionSettings.__init__(self, port, allowSupplyUser, userRecords, recordingIncludeKeys)
        ClipboardConnectionSettings.__init__(self, disableCopy, disablePaste)
        TerminalDisplayConnectionSettings.__init__(self, colorScheme, fontSize, scrollback)
        self.usernameRegex = usernameRegex
        self.passwordRegex = passwordRegex
        self.loginSuccessRegex = loginSuccessRegex
        self.loginFailureRegex = loginFailureRegex

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Connection Settings Telnet failed to load from: {str(data)[:80]}")
        if not isinstance(data, dict): return obj

        bcs = BaseConnectionSettings.load(data)
        if bcs:
            obj.port = bcs.port
            obj.allowSupplyUser = bcs.allowSupplyUser
            obj.userRecords = bcs.userRecords
            obj.recordingIncludeKeys = bcs.recordingIncludeKeys
            obj.launch_credentials = getattr(bcs, "launch_credentials", None)
            obj.launchRecordUid = getattr(bcs, "launchRecordUid", None)

        ccs = ClipboardConnectionSettings.load(data)
        if ccs:
            obj.disableCopy = ccs.disableCopy
            obj.disablePaste = ccs.disablePaste

        tcs = TerminalDisplayConnectionSettings.load(data)
        if tcs:
            obj.colorScheme = tcs.colorScheme
            obj.fontSize = tcs.fontSize
            obj.scrollback = tcs.scrollback

        val = data.get("username_regex", None)
        if isinstance(val, str): obj.usernameRegex = val
        val = data.get("password_regex", None)
        if isinstance(val, str): obj.passwordRegex = val
        val = data.get("login_success_regex", None)
        if isinstance(val, str): obj.loginSuccessRegex = val
        val = data.get("login_failure_regex", None)
        if isinstance(val, str): obj.loginFailureRegex = val

        return obj

    def to_record_dict(self):
        kvp: Dict[str, Any] = { "protocol": ConnectionProtocol.TELNET.value }  # pylint: disable=E1101

        # if resolved (userRecords->userRecordUid) from administrative_credentials (usually after user create)
        recs: list = self.userRecordUid if self.userRecordUid and isinstance(self.userRecordUid, list) else []
        uids = [x.strip() for x in recs if isinstance(x, str) and x.strip() != ""]
        if uids:
            kvp["userRecords"] = uids

        if self.port and isinstance(self.port, str) and self.port.strip():
            kvp["port"] = self.port.strip()
        if self.allowSupplyUser is not None and isinstance(self.allowSupplyUser, bool):
            kvp["allowSupplyUser"] = self.allowSupplyUser
        if self.recordingIncludeKeys is not None and isinstance(self.recordingIncludeKeys, bool):
            kvp["recordingIncludeKeys"] = self.recordingIncludeKeys
        if self.disableCopy is not None and isinstance(self.disableCopy, bool):
            kvp["disableCopy"] = self.disableCopy
        if self.disablePaste is not None and isinstance(self.disablePaste, bool):
            kvp["disablePaste"] = self.disablePaste

        if self.colorScheme and isinstance(self.colorScheme, str) and self.colorScheme.strip():
            kvp["colorScheme"] = self.colorScheme.strip()
        if self.fontSize and type(self.fontSize) is int and self.fontSize > 4:
            kvp["fontSize"] = str(self.fontSize)
        if self.scrollback is not None and type(self.scrollback) is int and self.scrollback > 0:
            kvp["scrollback"] = self.scrollback
        if self.usernameRegex and isinstance(self.usernameRegex, str) and self.usernameRegex.strip():
            kvp["usernameRegex"] = self.usernameRegex.strip()
        if self.passwordRegex and isinstance(self.passwordRegex, str) and self.passwordRegex.strip():
            kvp["passwordRegex"] = self.passwordRegex.strip()
        if self.loginSuccessRegex and isinstance(self.loginSuccessRegex, str) and self.loginSuccessRegex.strip():
            kvp["loginSuccessRegex"] = self.loginSuccessRegex.strip()
        if self.loginFailureRegex and isinstance(self.loginFailureRegex, str) and self.loginFailureRegex.strip():
            kvp["loginFailureRegex"] = self.loginFailureRegex.strip()

        return kvp

    def to_record_json(self):
        dict = self.to_record_dict() or {}
        rec_json = json.dumps(dict)
        return rec_json

class ConnectionSettingsSSH(BaseConnectionSettings, ClipboardConnectionSettings, TerminalDisplayConnectionSettings):
    protocol = ConnectionProtocol.SSH
    def __init__( # pylint: disable=R0917
        self,
        port: Optional[str] = None,  # Override port from host
        allowSupplyUser: Optional[bool] = None,
        userRecords: Optional[List[str]] = None,
        recordingIncludeKeys: Optional[bool] = None,
        disableCopy: Optional[bool] = None,
        disablePaste: Optional[bool] = None,
        colorScheme: Optional[str] = None,
        fontSize: Optional[int] = None,
        scrollback: Optional[int] = None,
        hostKey: Optional[str] = None,
        command: Optional[str] = None,
        sftp: Optional[SFTPRootDirectorySettings] = None
    ):
        BaseConnectionSettings.__init__(self, port, allowSupplyUser, userRecords, recordingIncludeKeys)
        ClipboardConnectionSettings.__init__(self, disableCopy, disablePaste)
        TerminalDisplayConnectionSettings.__init__(self, colorScheme, fontSize, scrollback)
        self.hostKey = hostKey
        self.command = command
        self.sftp = sftp if isinstance(sftp, SFTPRootDirectorySettings) else None

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Connection Settings SSH failed to load from: {str(data)[:80]}")
        if not isinstance(data, dict): return obj

        bcs = BaseConnectionSettings.load(data)
        if bcs:
            obj.port = bcs.port
            obj.allowSupplyUser = bcs.allowSupplyUser
            obj.userRecords = bcs.userRecords
            obj.recordingIncludeKeys = bcs.recordingIncludeKeys
            obj.launch_credentials = getattr(bcs, "launch_credentials", None)
            obj.launchRecordUid = getattr(bcs, "launchRecordUid", None)

        ccs = ClipboardConnectionSettings.load(data)
        if ccs:
            obj.disableCopy = ccs.disableCopy
            obj.disablePaste = ccs.disablePaste

        tcs = TerminalDisplayConnectionSettings.load(data)
        if tcs:
            obj.colorScheme = tcs.colorScheme
            obj.fontSize = tcs.fontSize
            obj.scrollback = tcs.scrollback

        val = data.get("public_host_key", None)
        if isinstance(val, str): obj.hostKey = val
        val = data.get("command", None)
        if isinstance(val, str): obj.command = val
        sftp = data.get("sftp", None)
        if isinstance(sftp, dict): obj.sftp = SFTPRootDirectorySettings.load(sftp)

        return obj

    def to_record_dict(self):
        kvp: Dict[str, Any] = { "protocol": ConnectionProtocol.SSH.value }  # pylint: disable=E1101

        # if resolved (userRecords->userRecordUid) from administrative_credentials (usually after user create)
        recs: list = self.userRecordUid if self.userRecordUid and isinstance(self.userRecordUid, list) else []
        uids = [x.strip() for x in recs if isinstance(x, str) and x.strip() != ""]
        if uids:
            kvp["userRecords"] = uids

        if self.port and isinstance(self.port, str) and self.port.strip():
            kvp["port"] = self.port.strip()
        if self.allowSupplyUser is not None and isinstance(self.allowSupplyUser, bool):
            kvp["allowSupplyUser"] = self.allowSupplyUser
        if self.recordingIncludeKeys is not None and isinstance(self.recordingIncludeKeys, bool):
            kvp["recordingIncludeKeys"] = self.recordingIncludeKeys
        if self.disableCopy is not None and isinstance(self.disableCopy, bool):
            kvp["disableCopy"] = self.disableCopy
        if self.disablePaste is not None and isinstance(self.disablePaste, bool):
            kvp["disablePaste"] = self.disablePaste

        if self.colorScheme and isinstance(self.colorScheme, str) and self.colorScheme.strip():
            kvp["colorScheme"] = self.colorScheme.strip()
        if self.fontSize and type(self.fontSize) is int and self.fontSize > 4:
            kvp["fontSize"] = str(self.fontSize)
        if self.scrollback is not None and type(self.scrollback) is int and self.scrollback > 0:
            kvp["scrollback"] = self.scrollback
        if self.hostKey and isinstance(self.hostKey, str) and self.hostKey.strip():
            kvp["hostKey"] = self.hostKey.strip()
        if self.command and isinstance(self.command, str) and self.command.strip():
            kvp["command"] = self.command.strip()

        if isinstance(self.sftp, SFTPRootDirectorySettings):
            srds = self.sftp.to_dict()
            if srds:
                kvp["sftp"] = srds

        return kvp

    def to_record_json(self):
        dict = self.to_record_dict() or {}
        rec_json = json.dumps(dict)
        return rec_json

class ConnectionSettingsKubernetes(BaseConnectionSettings, TerminalDisplayConnectionSettings):
    protocol = ConnectionProtocol.KUBERNETES
    def __init__( # pylint: disable=R0917
        self,
        port: Optional[str] = None,  # Override port from host
        allowSupplyUser: Optional[bool] = None,
        userRecords: Optional[List[str]] = None,
        recordingIncludeKeys: Optional[bool] = None,
        colorScheme: Optional[str] = None,
        fontSize: Optional[int] = None,
        scrollback: Optional[int] = None,
        ignoreCert: Optional[bool] = None,
        caCert: Optional[str] = None,
        namespace: Optional[str] = None,
        pod: Optional[str] = None,
        container: Optional[str] = None,
        clientCert: Optional[str] = None,
        clientKey: Optional[str] = None
    ):
        BaseConnectionSettings.__init__(self, port, allowSupplyUser, userRecords, recordingIncludeKeys)
        TerminalDisplayConnectionSettings.__init__(self, colorScheme, fontSize, scrollback)
        self.ignoreCert = ignoreCert
        self.caCert = caCert
        self.namespace = namespace
        self.pod = pod
        self.container = container
        self.clientCert = clientCert
        self.clientKey = clientKey

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Connection Settings K8S failed to load from: {str(data)[:80]}")
        if not isinstance(data, dict): return obj

        bcs = BaseConnectionSettings.load(data)
        if bcs:
            obj.port = bcs.port
            obj.allowSupplyUser = bcs.allowSupplyUser
            obj.userRecords = bcs.userRecords
            obj.recordingIncludeKeys = bcs.recordingIncludeKeys
            obj.launch_credentials = getattr(bcs, "launch_credentials", None)
            obj.launchRecordUid = getattr(bcs, "launchRecordUid", None)

        tcs = TerminalDisplayConnectionSettings.load(data)
        if tcs:
            obj.colorScheme = tcs.colorScheme
            obj.fontSize = tcs.fontSize
            obj.scrollback = tcs.scrollback

        val = data.get("namespace", None)
        if isinstance(val, str): obj.namespace = val
        val = data.get("pod_name", None)
        if isinstance(val, str): obj.pod = val
        val = data.get("container", None)
        if isinstance(val, str): obj.container = val
        obj.ignoreCert = utils.value_to_boolean(data.get("ignore_server_cert", None))
        obj.caCert = multiline_to_str(parse_multiline(data, "ca_certificate", "Error parsing ca_certificate"))
        obj.clientCert = multiline_to_str(parse_multiline(data, "client_certificate", "Error parsing client_certificate"))
        obj.clientKey = multiline_to_str(parse_multiline(data, "client_key", "Error parsing client_key"))

        return obj

    def to_record_dict(self):
        kvp: Dict[str, Any] = { "protocol": ConnectionProtocol.KUBERNETES.value }  # pylint: disable=E1101

        # if resolved (userRecords->userRecordUid) from administrative_credentials (usually after user create)
        recs: list = self.userRecordUid if self.userRecordUid and isinstance(self.userRecordUid, list) else []
        uids = [x.strip() for x in recs if isinstance(x, str) and x.strip() != ""]
        if uids:
            kvp["userRecords"] = uids

        if self.port and isinstance(self.port, str) and self.port.strip():
            kvp["port"] = self.port.strip()
        if self.allowSupplyUser is not None and isinstance(self.allowSupplyUser, bool):
            kvp["allowSupplyUser"] = self.allowSupplyUser
        if self.recordingIncludeKeys is not None and isinstance(self.recordingIncludeKeys, bool):
            kvp["recordingIncludeKeys"] = self.recordingIncludeKeys
        if self.colorScheme and isinstance(self.colorScheme, str) and self.colorScheme.strip():
            kvp["colorScheme"] = self.colorScheme.strip()
        if self.fontSize and type(self.fontSize) is int and self.fontSize > 4:
            kvp["fontSize"] = str(self.fontSize)
        if self.scrollback is not None and type(self.scrollback) is int and self.scrollback > 0:
            kvp["scrollback"] = self.scrollback
        if self.namespace and isinstance(self.namespace, str) and self.namespace.strip():
            kvp["namespace"] = self.namespace.strip()
        if self.pod and isinstance(self.pod, str) and self.pod.strip():
            kvp["pod"] = self.pod.strip()

        if self.container and isinstance(self.container, str) and self.container.strip():
            kvp["container"] = self.container.strip()
        if self.ignoreCert is not None and isinstance(self.ignoreCert, bool):
            kvp["ignoreCert"] = self.ignoreCert
        if self.caCert and isinstance(self.caCert, str) and self.caCert.strip():
            kvp["caCert"] = self.caCert.strip()
        if self.clientCert and isinstance(self.clientCert, str) and self.clientCert.strip():
            kvp["clientCert"] = self.clientCert.strip()
        if self.clientKey and isinstance(self.clientKey, str) and self.clientKey.strip():
            kvp["clientKey"] = self.clientKey.strip()

        return kvp

    def to_record_json(self):
        dict = self.to_record_dict() or {}
        rec_json = json.dumps(dict)
        return rec_json

class BaseDatabaseConnectionSettings(BaseConnectionSettings, ClipboardConnectionSettings):
    def __init__( # pylint: disable=R0917
        self,
        port: Optional[str] = None,  # Override port from host
        allowSupplyUser: Optional[bool] = None,
        userRecords: Optional[List[str]] = None,
        recordingIncludeKeys: Optional[bool] = None,
        disableCopy: Optional[bool] = None,
        disablePaste: Optional[bool] = None,
        database: Optional[str] = None,
        disableCsvExport: Optional[bool] = None,
        disableCsvImport: Optional[bool] = None
    ):
        BaseConnectionSettings.__init__(self, port, allowSupplyUser, userRecords, recordingIncludeKeys)
        ClipboardConnectionSettings.__init__(self, disableCopy, disablePaste)
        self.database = database
        self.disableCsvExport = disableCsvExport
        self.disableCsvImport = disableCsvImport

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Database Connection Settings failed to load from: {str(data)[:80]}")
        if not isinstance(data, dict): return obj

        bcs = BaseConnectionSettings.load(data)
        if bcs:
            obj.port = bcs.port
            obj.allowSupplyUser = bcs.allowSupplyUser
            obj.userRecords = bcs.userRecords
            obj.recordingIncludeKeys = bcs.recordingIncludeKeys
            obj.launch_credentials = getattr(bcs, "launch_credentials", None)
            obj.launchRecordUid = getattr(bcs, "launchRecordUid", None)

        ccs = ClipboardConnectionSettings.load(data)
        if ccs:
            obj.disableCopy = ccs.disableCopy
            obj.disablePaste = ccs.disablePaste

        val = data.get("default_database", None)
        if isinstance(val, str): obj.database = val
        obj.disableCsvExport = utils.value_to_boolean(data.get("disable_csv_export", None))
        obj.disableCsvImport = utils.value_to_boolean(data.get("disable_csv_import", None))

        return obj

    def to_record_dict(self):
        kvp: Dict[str, Any] = {}

        # if resolved (userRecords->userRecordUid) from administrative_credentials (usually after user create)
        recs: list = self.userRecordUid if self.userRecordUid and isinstance(self.userRecordUid, list) else []
        uids = [x.strip() for x in recs if isinstance(x, str) and x.strip() != ""]
        if uids:
            kvp["userRecords"] = uids

        if self.port and isinstance(self.port, str) and self.port.strip():
            kvp["port"] = self.port.strip()
        if self.allowSupplyUser is not None and isinstance(self.allowSupplyUser, bool):
            kvp["allowSupplyUser"] = self.allowSupplyUser
        if self.recordingIncludeKeys is not None and isinstance(self.recordingIncludeKeys, bool):
            kvp["recordingIncludeKeys"] = self.recordingIncludeKeys
        if self.disableCopy is not None and isinstance(self.disableCopy, bool):
            kvp["disableCopy"] = self.disableCopy
        if self.disablePaste is not None and isinstance(self.disablePaste, bool):
            kvp["disablePaste"] = self.disablePaste
        if self.disableCsvExport is not None and isinstance(self.disableCsvExport, bool):
            kvp["disableCsvExport"] = self.disableCsvExport
        if self.disableCsvImport is not None and isinstance(self.disableCsvImport, bool):
            kvp["disableCsvImport"] = self.disableCsvImport
        if self.database and isinstance(self.database, str) and self.database.strip():
            kvp["database"] = self.database.strip()

        return kvp

    def to_record_json(self):
        dict = self.to_record_dict() or {}
        rec_json = json.dumps(dict)
        return rec_json

class CliCapableDatabaseConnectionSettings(BaseDatabaseConnectionSettings, TerminalDisplayConnectionSettings):
    """mysql/postgresql/sql-server: CLI-capable DB protocols with terminal display (mirrors WV)."""

    def __init__( # pylint: disable=R0917
        self,
        port: Optional[str] = None,  # Override port from host
        allowSupplyUser: Optional[bool] = None,
        userRecords: Optional[List[str]] = None,
        recordingIncludeKeys: Optional[bool] = None,
        disableCopy: Optional[bool] = None,
        disablePaste: Optional[bool] = None,
        database: Optional[str] = None,
        disableCsvExport: Optional[bool] = None,
        disableCsvImport: Optional[bool] = None,
        colorScheme: Optional[str] = None,
        fontSize: Optional[int] = None,
        scrollback: Optional[int] = None,
    ):
        BaseDatabaseConnectionSettings.__init__(
            self, port, allowSupplyUser, userRecords, recordingIncludeKeys,
            disableCopy, disablePaste, database, disableCsvExport, disableCsvImport)
        TerminalDisplayConnectionSettings.__init__(self, colorScheme, fontSize, scrollback)

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"CLI-capable Database Connection Settings failed to load from: {str(data)[:80]}")
        if not isinstance(data, dict): return obj

        bdcs = BaseDatabaseConnectionSettings.load(data)
        if bdcs:
            obj.port = bdcs.port
            obj.allowSupplyUser = bdcs.allowSupplyUser
            obj.userRecords = bdcs.userRecords
            obj.recordingIncludeKeys = bdcs.recordingIncludeKeys
            obj.disableCopy = bdcs.disableCopy
            obj.disablePaste = bdcs.disablePaste
            obj.database = bdcs.database
            obj.disableCsvExport = bdcs.disableCsvExport
            obj.disableCsvImport = bdcs.disableCsvImport
            obj.launch_credentials = getattr(bdcs, "launch_credentials", None)
            obj.launchRecordUid = getattr(bdcs, "launchRecordUid", None)

        tcs = TerminalDisplayConnectionSettings.load(data)
        if tcs:
            obj.colorScheme = tcs.colorScheme
            obj.fontSize = tcs.fontSize
            obj.scrollback = tcs.scrollback

        return obj

    def _apply_terminal_display_to_record_dict(self, kvp: Dict[str, Any]):
        if self.colorScheme and isinstance(self.colorScheme, str) and self.colorScheme.strip():
            kvp["colorScheme"] = self.colorScheme.strip()
        if self.fontSize and type(self.fontSize) is int and self.fontSize > 4:
            kvp["fontSize"] = str(self.fontSize)
        if self.scrollback is not None and type(self.scrollback) is int and self.scrollback > 0:
            kvp["scrollback"] = self.scrollback

    def to_record_dict(self):
        kvp = super().to_record_dict()
        self._apply_terminal_display_to_record_dict(kvp)
        return kvp

class ConnectionSettingsSqlServer(CliCapableDatabaseConnectionSettings):
    protocol = ConnectionProtocol.SQLSERVER
    def to_record_dict(self):
        d = super().to_record_dict()
        d["protocol"] = ConnectionProtocol.SQLSERVER.value  # pylint: disable=E1101
        return d

class ConnectionSettingsPostgreSQL(CliCapableDatabaseConnectionSettings):
    protocol = ConnectionProtocol.POSTGRESQL
    def to_record_dict(self):
        d = super().to_record_dict()
        d["protocol"] = ConnectionProtocol.POSTGRESQL.value  # pylint: disable=E1101
        return d

class ConnectionSettingsMySQL(CliCapableDatabaseConnectionSettings):
    protocol = ConnectionProtocol.MYSQL
    def to_record_dict(self):
        d = super().to_record_dict()
        d["protocol"] = ConnectionProtocol.MYSQL.value  # pylint: disable=E1101
        return d

# The remaining database protocols share BaseDatabaseConnectionSettings verbatim — they
# differ only by their wire protocol value. __init__ and load() are inherited unchanged
# (BaseDatabaseConnectionSettings.load uses cls(), so it builds the right subclass);
# only to_record_dict needs to stamp the protocol.
class ConnectionSettingsMariaDB(BaseDatabaseConnectionSettings):
    protocol = ConnectionProtocol.MARIADB
    def to_record_dict(self):
        d = super().to_record_dict()
        d["protocol"] = ConnectionProtocol.MARIADB.value  # pylint: disable=E1101
        return d

class ConnectionSettingsOracle(BaseDatabaseConnectionSettings):
    protocol = ConnectionProtocol.ORACLE
    def to_record_dict(self):
        d = super().to_record_dict()
        d["protocol"] = ConnectionProtocol.ORACLE.value  # pylint: disable=E1101
        return d

class ConnectionSettingsMongoDB(BaseDatabaseConnectionSettings):
    protocol = ConnectionProtocol.MONGODB
    def to_record_dict(self):
        d = super().to_record_dict()
        d["protocol"] = ConnectionProtocol.MONGODB.value  # pylint: disable=E1101
        return d

class ConnectionSettingsRedis(BaseDatabaseConnectionSettings):
    protocol = ConnectionProtocol.REDIS
    def to_record_dict(self):
        d = super().to_record_dict()
        d["protocol"] = ConnectionProtocol.REDIS.value  # pylint: disable=E1101
        return d

class ConnectionSettingsElasticsearch(BaseDatabaseConnectionSettings):
    protocol = ConnectionProtocol.ELASTICSEARCH
    def to_record_dict(self):
        d = super().to_record_dict()
        d["protocol"] = ConnectionProtocol.ELASTICSEARCH.value  # pylint: disable=E1101
        return d

class ConnectionSettingsClickHouse(BaseDatabaseConnectionSettings):
    protocol = ConnectionProtocol.CLICKHOUSE
    def to_record_dict(self):
        d = super().to_record_dict()
        d["protocol"] = ConnectionProtocol.CLICKHOUSE.value  # pylint: disable=E1101
        return d

class ConnectionSettingsDynamoDB(BaseDatabaseConnectionSettings):
    protocol = ConnectionProtocol.DYNAMODB
    def to_record_dict(self):
        d = super().to_record_dict()
        d["protocol"] = ConnectionProtocol.DYNAMODB.value  # pylint: disable=E1101
        return d

PamConnectionSettings = Optional[
    Union[
        ConnectionSettingsRDP,
        ConnectionSettingsVNC,
        ConnectionSettingsTelnet,
        ConnectionSettingsSSH,
        ConnectionSettingsKubernetes,
        ConnectionSettingsSqlServer,
        ConnectionSettingsPostgreSQL,
        ConnectionSettingsMySQL,
        ConnectionSettingsMariaDB,
        ConnectionSettingsOracle,
        ConnectionSettingsMongoDB,
        ConnectionSettingsRedis,
        ConnectionSettingsElasticsearch,
        ConnectionSettingsClickHouse,
        ConnectionSettingsDynamoDB
    ]
]

class PamPortForwardSettings:
    def __init__(self, port: Optional[str] = None, reusePort: Optional[bool] = None):
        self.port = port  # Override Port from host
        self.reusePort = reusePort  # Attempt to use the last connected port if available

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Port Forward Settings failed to load from: {str(data)[:80]}")
        if not isinstance(data, dict): return obj

        obj.port = data.get("port", None)
        obj.reusePort = utils.value_to_boolean(data.get("reuse_port", None))
        return obj

    def to_record_dict(self):
        dict = {}
        if self.port and isinstance(self.port, str) and self.port.strip():
            dict["port"] = self.port.strip()
        if self.reusePort is not None and isinstance(self.reusePort, bool):
            dict["reusePort"] = self.reusePort
        return dict

    def to_record_json(self):
        dict = self.to_record_dict() or {}
        rec_json = json.dumps(dict)
        return rec_json

class PamRemoteBrowserSettings:
    def __init__(
        self,
        options: Optional[DagSettingsObject] = None,
        connection: Optional[ConnectionSettingsHTTP] = None,
        workflow: Optional[PamWorkflowOptions] = None,
    ):
        self.options = options
        self.connection = connection
        self.workflow = workflow  # not on record nor in DAG; applied via Krouter

    @classmethod
    def load(cls, data: Optional[Union[str, dict]]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"PAM RBI Settings field failed to load from: {str(data)[:80]}...")
        if not isinstance(data, dict): return obj

        options_dict = data.get("options", {}) or {}
        options = DagSettingsObject.load(options_dict)
        if not is_empty_instance(options):
            obj.options = options
        if isinstance(options_dict, dict):
            workflow_value = options_dict.get("workflow")
            if workflow_value is not None:
                obj.workflow = PamWorkflowOptions.load(workflow_value)

        cdata = data.get("connection", {})
        # TO DO: if isinstance(cdata, str): lookup_by_name(pam_data.connections)
        if not isinstance(cdata, dict):
            logging.warning(f"""PAM RBI Settings: Connection must be a JSON object - skipping... "{str(cdata)[:24]}" """)
        if cdata and isinstance(cdata, dict):
            proto = cdata.get("protocol", "")
            if proto and isinstance(proto, str):
                if proto.lower() == "http":
                    conn = ConnectionSettingsHTTP.load(cdata)
                    if not is_empty_instance(conn):
                        obj.connection = conn
                else:
                    logging.warning(f"""Connection skipped: unknown protocol "{str(proto)[:24]}" """)

        if not obj.connection and cdata and isinstance(cdata, dict):
            logging.error(f"PAM RBI Settings failed to load from: {str(cdata)[:80]}...")

        return obj

class PamSettingsFieldData:
    def __init__(
        self,
        allowSupplyHost: Optional[bool] = None,
        connection: PamConnectionSettings = None,  # Optional[PamConnectionSettings]
        portForward: Optional[PamPortForwardSettings] = None,
        options: Optional[DagSettingsObject] = None,
        jit_settings: Optional[DagJitSettingsObject] = None,
        ai_settings: Optional[DagAiSettingsObject] = None,
        workflow: Optional[PamWorkflowOptions] = None,
    ):
        self.allowSupplyHost = allowSupplyHost
        self.connection = connection
        self.portForward = portForward
        self.options = options
        self.jit_settings = jit_settings
        self.ai_settings = ai_settings
        self.workflow = workflow  # not on record nor in DAG; applied via Krouter

    # PamConnectionSettings excludes ConnectionSettingsHTTP
    pam_connection_classes = [
        ConnectionSettingsRDP,
        ConnectionSettingsVNC,
        ConnectionSettingsTelnet,
        ConnectionSettingsSSH,
        ConnectionSettingsKubernetes,
        ConnectionSettingsSqlServer,
        ConnectionSettingsPostgreSQL,
        ConnectionSettingsMySQL,
        ConnectionSettingsMariaDB,
        ConnectionSettingsOracle,
        ConnectionSettingsMongoDB,
        ConnectionSettingsRedis,
        ConnectionSettingsElasticsearch,
        ConnectionSettingsClickHouse,
        ConnectionSettingsDynamoDB
    ]

    @classmethod
    def get_connection_class(cls, cdata: dict):
        if cdata and isinstance(cdata, dict):
            proto = cdata.get("protocol", "")
            if proto and isinstance(proto, str):
                proto = proto.lower()
                for con in cls.pam_connection_classes:
                    pr = getattr(con, "protocol", "")
                    if isinstance(pr, ConnectionProtocol) and pr.value.lower() == proto:  # pylint: disable=E1101
                        return con.load(cdata)
            if cdata.get("administrative_credentials") or cdata.get("launch_credentials"):
                logging.error(
                    'Connection protocol %r is unknown and carries credentials; skipping connection',
                    proto,
                )
                return None
            logging.warning('Connection skipped: unknown protocol "%.24s"', proto)
        return None

    def is_empty(self):
        empty = is_empty_instance(self.options)
        empty = empty and is_empty_instance(self.portForward)
        empty = empty and is_empty_instance(self.connection, ["protocol"])
        # NB! JIT, AI, workflow are in import json but not in record json (not DAG either for workflow)
        empty = empty and self.jit_settings is None and self.ai_settings is None and self.workflow is None
        return empty

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"PAM Settings Field failed to load from: {str(data)[:80]}...")
        if not isinstance(data, dict): return obj

        obj.allowSupplyHost = utils.value_to_boolean(data.get("allow_supply_host", None))
        options_dict = data.get("options", {}) or {}
        options = DagSettingsObject.load(options_dict)
        if not is_empty_instance(options):
            obj.options = options
        if isinstance(options_dict, dict):
            jit_value = options_dict.get("jit_settings", None)
            if jit_value is not None:
                jit_settings = DagJitSettingsObject.load(jit_value)
                if jit_settings:
                    obj.jit_settings = jit_settings
            ai_value = options_dict.get("ai_settings", None)
            if ai_value is not None:
                ai_settings = DagAiSettingsObject.load(ai_value)
                if ai_settings:
                    obj.ai_settings = ai_settings
            workflow_value = options_dict.get("workflow")
            if workflow_value is not None:
                obj.workflow = PamWorkflowOptions.load(workflow_value)

        portForward = PamPortForwardSettings.load(data.get("port_forward", {}))
        if not is_empty_instance(portForward):
            obj.portForward = portForward

        cdata = data.get("connection", {})
        # TO DO: if isinstance(cdata, str): lookup_by_name(pam_data.connections)
        if not isinstance(cdata, dict):
            logging.warning(f"""PAM Settings: Connection must be a JSON object - skipping... "{str(cdata)[:24]}" """)
        obj.connection = cls.get_connection_class(cdata)
        if not obj.connection and cdata and isinstance(cdata, dict):
            logging.error(f"PAM Settings failed to load from: {str(cdata)[:80]}...")

        return obj

def is_empty_instance(obj, skiplist: Optional[List[str]] = None):
    """ Checks if all attributes (not on skiplist) are None """
    if not obj: return True
    if not isinstance(skiplist, list): skiplist= []
    for attr, value in vars(obj).items():
        if not (attr in skiplist or value is None):
            return False
    return True

def is_blank_instance(obj, skiplist: Optional[List[str]] = None):
    """ Checks if all attributes (not on skiplist) are None or empty """
    if not obj: return True
    if not isinstance(skiplist, list): skiplist= []
    for attr, value in vars(obj).items():
        if not (attr in skiplist or not value):
            return False
    return True

_CLI_CAPABLE_DB_MEMBERS = (
    ConnectionProtocol.MYSQL,
    ConnectionProtocol.POSTGRESQL,
    ConnectionProtocol.SQLSERVER,
)

def is_database_protocol(protocol):
    """
    Returns True if the protocol is one of the database protocols: MYSQL, POSTGRESQL,
    SQLSERVER, MARIADB, ORACLE, MONGODB, REDIS, ELASTICSEARCH, CLICKHOUSE, or DYNAMODB.

    Accepts ConnectionProtocol or the string wire values (e.g. 'mysql', 'oracle', 'sql-server').
    """
    db_members = (
        ConnectionProtocol.MYSQL,
        ConnectionProtocol.POSTGRESQL,
        ConnectionProtocol.SQLSERVER,
        ConnectionProtocol.MARIADB,
        ConnectionProtocol.ORACLE,
        ConnectionProtocol.MONGODB,
        ConnectionProtocol.REDIS,
        ConnectionProtocol.ELASTICSEARCH,
        ConnectionProtocol.CLICKHOUSE,
        ConnectionProtocol.DYNAMODB,
    )
    db_values = {m.value for m in db_members}
    if isinstance(protocol, ConnectionProtocol):
        return protocol in db_members
    if isinstance(protocol, str):
        return str(protocol).strip().lower() in db_values
    return False

def is_cli_capable_db_protocol(protocol):
    """
    Returns True for mysql/postgresql/sql-server — DB protocols with CLI/TTY sessions
    (mirrors WV: terminal display is shown when !isKeeperDbOnlyProtocol).
    """
    cli_values = {m.value for m in _CLI_CAPABLE_DB_MEMBERS}
    if isinstance(protocol, ConnectionProtocol):
        return protocol in _CLI_CAPABLE_DB_MEMBERS
    if isinstance(protocol, str):
        return str(protocol).strip().lower() in cli_values
    return False

def is_keeper_db_only_protocol(protocol):
    """
    Returns True for keeperDb-only DB protocols (mariadb, oracle, mongodb, redis,
    elasticsearch, clickhouse, dynamodb). Mirrors WV isKeeperDbOnlyProtocol.
    """
    return is_database_protocol(protocol) and not is_cli_capable_db_protocol(protocol)

def get_sftp_attribute(obj, name: str) -> str:
    # Get one of pam_settings.connection.sftp.{sftpResource,sftpResourceUid,sftpUser,sftpUserUid}
    value: str = ""
    if (name and obj and
        hasattr(obj, "pam_settings") and
        hasattr(obj.pam_settings, "connection") and
        hasattr(obj.pam_settings.connection, "sftp")):
        if name == "sftpResource" and hasattr(obj.pam_settings.connection.sftp, "sftpResource"):
            value = obj.pam_settings.connection.sftp.sftpResource or ""
        elif name == "sftpResourceUid" and hasattr(obj.pam_settings.connection.sftp, "sftpResourceUid"):
            value = obj.pam_settings.connection.sftp.sftpResourceUid or ""
        elif name == "sftpUser" and hasattr(obj.pam_settings.connection.sftp, "sftpUser"):
            value = obj.pam_settings.connection.sftp.sftpUser or ""
        elif name == "sftpUserUid" and hasattr(obj.pam_settings.connection.sftp, "sftpUserUid"):
            value = obj.pam_settings.connection.sftp.sftpUserUid or ""
        else:
            logging.debug(f"""Unknown sftp attribute "{name}" (skipped)""")
    value = value[0] if isinstance(value, list) else value
    value = value if isinstance(value, str) else ""
    return value

def set_sftp_uid(obj, name: str, uid: str) -> bool:
    if not(obj and name):
        return False
    if not(uid and isinstance(uid, str) and RecordV3.is_valid_ref_uid(uid)):
        logging.debug(f"""Invalid sftp UID "{uid}" (skipped)""")
        return False
    if (hasattr(obj, "pam_settings") and
        hasattr(obj.pam_settings, "connection") and
        hasattr(obj.pam_settings.connection, "sftp")):
        if name == "sftpResourceUid" and hasattr(obj.pam_settings.connection.sftp, "sftpResourceUid"):
            obj.pam_settings.connection.sftp.sftpResourceUid = uid
            return True
        elif name == "sftpUserUid" and hasattr(obj.pam_settings.connection.sftp, "sftpUserUid"):
            obj.pam_settings.connection.sftp.sftpUserUid = uid
            return True
        else:
            logging.debug(f"""Unknown sftp UID attribute "{name}" (skipped)""")
    return False

def is_admin_external(mach) -> bool:
    res = False
    if (mach and hasattr(mach, "is_admin_external") and mach.is_admin_external is True):
        res = True
    return res

def mark_local_users_allowing_empty_password_for_external_admin(resources) -> None:
    """When a pamMachine/pamDatabase/pamDirectory has is_admin_external
    (admin_credential is AD/pamDirectory user, e.g. dot-separated 'AD1.Admin'),
    The machine's local users may have empty passwords (AD admin rotates them).
    Mark those users so validation does not warn."""
    for mach in resources or []:
        if not getattr(mach, "is_admin_external", False):
            continue
        if hasattr(mach, "users") and isinstance(mach.users, list):
            for u in mach.users:
                u._is_pam_directory_user = True

def get_admin_credential(obj, uid:bool=False) -> str:
    # Get one of pam_settings.connection.{userRecords,userRecordUid}
    value: str = ""
    if (obj and hasattr(obj, "pam_settings") and
        hasattr(obj.pam_settings, "connection") and
        ((uid and hasattr(obj.pam_settings.connection, "userRecordUid")) or
        (not uid and hasattr(obj.pam_settings.connection, "userRecords")))):
            if uid and obj.pam_settings.connection.userRecordUid:
                value = obj.pam_settings.connection.userRecordUid
            elif not uid and obj.pam_settings.connection.userRecords:
                value = obj.pam_settings.connection.userRecords
            value = value[0] if isinstance(value, list) else value
            value = value if isinstance(value, str) else ""
    return value

def set_user_record_uid(obj, uid: str, is_external: bool = False) -> bool:
    if not(uid and isinstance(uid, str) and RecordV3.is_valid_ref_uid(uid)):
        logging.debug(f"""Invalid userRecordUid "{uid}" (skipped)""")
        return False

    if (uid and obj and hasattr(obj, "pam_settings") and
        hasattr(obj.pam_settings, "connection") and
        hasattr(obj.pam_settings.connection, "userRecordUid")):
            obj.pam_settings.connection.userRecordUid = uid
            if is_external is True:
                if hasattr(obj, "is_admin_external"):
                    obj.is_admin_external = True
                if hasattr(obj, "administrative_credentials_uid"):
                    obj.administrative_credentials_uid = uid
            return True
    else:
        logging.debug("""Object has no attribute "userRecordUid" (skipped)""")
    return False

def get_launch_credential(obj, uid: bool = False) -> str:
    """Get launch credential: resolved UID if uid=True, else string reference (title/login)."""
    value: str = ""
    if not (obj and hasattr(obj, "pam_settings") and hasattr(obj.pam_settings, "connection")):
        return value
    conn = obj.pam_settings.connection
    if uid and getattr(conn, "launchRecordUid", None):
        value = conn.launchRecordUid
    elif not uid and getattr(conn, "launch_credentials", None):
        value = conn.launch_credentials
    value = value[0] if isinstance(value, list) else value
    return value if isinstance(value, str) else ""

def set_launch_record_uid(obj, uid: str) -> bool:
    if not (uid and isinstance(uid, str) and RecordV3.is_valid_ref_uid(uid)):
        logging.debug(f"""Invalid launchRecordUid "{uid}" (skipped)""")
        return False
    if (obj and hasattr(obj, "pam_settings") and hasattr(obj.pam_settings, "connection")
            and hasattr(obj.pam_settings.connection, "launchRecordUid")):
        obj.pam_settings.connection.launchRecordUid = uid
        return True
    logging.debug("""Object has no attribute "launchRecordUid" (skipped)""")
    return False

def find_external_user(mach, machines, title: str) -> list:
    # pamMachine/pamDatabase/pamDirectory can reference pamDirectory AD user as admin (dot-separated e.g. "AD1.Admin")
    res = []
    mach_type = getattr(mach, "type", "") or ""
    if title and machines and mach_type in ("pamMachine", "pamDatabase", "pamDirectory"):
        mu = title.split(".", 1)  # resource/user titles (e.g. "AD1"."Admin")
        mname = mu[0] if len(mu) > 1 else ""
        uname = mu[1] if len(mu) > 1 else mu[0]
        for m in machines:
            if getattr(m, "type", "") == "pamDirectory" and (not mname or mname == getattr(m, "title", None)):
                res.extend(search_machine(m, uname) or [])
    return res

def find_user(mach, users, title: str) -> list:
    if not isinstance(mach, list):
        res = search_machine(mach, title) or search_users(users, title)
    else:
        res = search_users(users, title)
        for m in mach:
            res = res or search_machine(m, title)
            if res: break
    return res or []

def search_users(users, user: str) -> list:
    res = []
    if isinstance(users, list):
        res = [x for x in users if getattr(x, "title", None) == user]
        res = res or [x for x in users if getattr(x, "login", None) == user]
    return res

def search_machine(mach, user: str) -> list:
    if mach and hasattr(mach, "users") and isinstance(mach.users, list):
        return search_users(mach.users, user)
    return []

def parse_command_options(obj, enable:bool) -> dict:
    # Parse command options from DagSettingsObject (pam_resource - skiped/external)
    args = {}
    if not obj: return args
    choices = {"on": True, "off": False}
    record_key = "record" if enable else "resource_uid"
    args[record_key] = obj.uid
    opts = None
    if isinstance(obj, PamRemoteBrowserObject):
        opts = obj.rbi_settings.options if obj.rbi_settings and obj.rbi_settings.options else None
    elif isinstance(obj, PamUserObject):
        logging.warning("Trying to parse DAG settings from PAM User (skipped)")  # PamUserObject.rotation_settings are different
    elif not isinstance(obj, LoginUserObject):
        opts = obj.pam_settings.options if obj.pam_settings and obj.pam_settings.options else None
    if opts:
        if enable:  # PAMTunnelEditCommand.execute format enable_rotation=True/disable_rotation=True
            val = opts.rotation.value if opts.rotation else ""
            key = "enable_rotation" if val == "on" else "disable_rotation" if val == "off" else None
            if key is not None: args[key] = True
            val = opts.connections.value if opts.connections else ""
            key = "enable_connections" if val == "on" else "disable_connections" if val == "off" else None
            if key is not None: args[key] = True
            val = opts.tunneling.value if opts.tunneling else ""
            key = "enable_tunneling" if val == "on" else "disable_tunneling" if val == "off" else None
            if key is not None: args[key] = True
            val = opts.text_session_recording.value if opts.text_session_recording else ""
            key = "enable_typescript_recording" if val == "on" else "disable_typescript_recording" if val == "off" else None
            if key is not None:
                args[key] = True
                args[key.replace("_typescript_", "_typescripts_")] = True  # legacy compat.
            val = opts.graphical_session_recording.value if opts.graphical_session_recording else ""
            key = "enable_connections_recording" if val == "on" else "disable_connections_recording" if val == "off" else None
            if key is not None: args[key] = True
            val = opts.remote_browser_isolation.value if opts.remote_browser_isolation else ""
            key = "enable_remote_browser_isolation" if val == "on" else "disable_remote_browser_isolation" if val == "off" else None
            if key is not None: args[key] = True
            # AI and JIT settings don't apply to RBI records
            if not isinstance(obj, PamRemoteBrowserObject):
                val = opts.ai_threat_detection.value if opts.ai_threat_detection else ""
                key = "enable_ai_threat_detection" if val == "on" else "disable_ai_threat_detection" if val == "off" else None
                if key is not None: args[key] = True
                val = opts.ai_terminate_session_on_detection.value if opts.ai_terminate_session_on_detection else ""
                key = "enable_ai_terminate_session_on_detection" if val == "on" else "disable_ai_terminate_session_on_detection" if val == "off" else None
                if key is not None: args[key] = True
        else:  # TunnelDAG.set_resource_allowed format rotation=True/False
            if opts.rotation and opts.rotation.value in ("on", "off"):
                args["rotation"] = choices[opts.rotation.value]
            if opts.connections and opts.connections.value in ("on", "off"):
                args["connections"] = choices[opts.connections.value]
            if opts.tunneling and opts.tunneling.value in ("on", "off"):
                args["tunneling"] = choices[opts.tunneling.value]
            if opts.text_session_recording and opts.text_session_recording.value in ("on", "off"):
                # args["typescriptrecording"] = choices[opts.text_session_recording.value]
                args["typescript_recording"] = choices[opts.text_session_recording.value]
            if opts.graphical_session_recording and opts.graphical_session_recording.value in ("on", "off"):
                # args["recording"] = choices[opts.graphical_session_recording.value]
                args["session_recording"] = choices[opts.graphical_session_recording.value]
            if opts.remote_browser_isolation and opts.remote_browser_isolation.value in ("on", "off"):
                args["remote_browser_isolation"] = choices[opts.remote_browser_isolation.value]
            # AI and JIT settings don't apply to RBI records
            if not isinstance(obj, PamRemoteBrowserObject):
                if opts.ai_threat_detection and opts.ai_threat_detection.value in ("on", "off"):
                    args["ai_enabled"] = choices[opts.ai_threat_detection.value]
                if opts.ai_terminate_session_on_detection and opts.ai_terminate_session_on_detection.value in ("on", "off"):
                    args["ai_session_terminate"] = choices[opts.ai_terminate_session_on_detection.value]

    return args

def resolve_domain_admin(pce, users):
    if not(users and isinstance(users, list)):
        return
    if (pce and hasattr(pce, "dom_administrative_credential") and pce.dom_administrative_credential and
        hasattr(pce, "admin_credential_ref")):
        dac = pce.dom_administrative_credential
        res = {"titles": set(), "logins": set()}
        for obj in users:
            uid = getattr(obj, "uid", "") or ""
            title = getattr(obj, "title", "") or ""
            login = getattr(obj, "login", "") or ""
            if not uid:  # cannot resolve script credential to an empty UID
                logging.debug(f"""Unable to resolve domain admin creds from rec without UID - "{title}:{login}" (skipped)""")
                continue
            if title and title == dac:
                res["titles"].add(uid)
            elif login and login == dac:
                res["logins"].add(uid)
        num_unique_uids = len(res["titles"] | res["logins"])
        if num_unique_uids != 1:
            logging.debug(f"{num_unique_uids} matches while resolving domain admin creds for '{dac}' ")
        if res["titles"]:
            pce.admin_credential_ref = next(iter(res["titles"]))
        elif res["logins"]:
            pce.admin_credential_ref = next(iter(res["logins"]))
        if pce.admin_credential_ref:
            logging.debug(f"Domain admin credential '{dac}' resolved to '{pce.admin_credential_ref}' ")

def resolve_script_creds(rec, users, resources):
    creds = set()
    if (rec and hasattr(rec, "scripts") and rec.scripts and
        hasattr(rec.scripts, "scripts") and rec.scripts.scripts):
        creds = set(chain.from_iterable(
            (x.additional_credentials for x in rec.scripts.scripts if x.additional_credentials))
        )
    if not creds:  # nothing to resolve
        return
    res = {x: {"titles":[], "logins":[]} for x in creds}
    for obj in chain(users, resources):
        uid = getattr(obj, "uid", "") or ""
        title = getattr(obj, "title", "") or ""
        login = getattr(obj, "login", "") or ""
        if not uid:  # cannot resolve script credential to an empty UID
            logging.debug(f"""Unable to resolve script creds from rec without UID - "{title}:{login}" (skipped)""")
            continue
        if title and title in creds:
            res[title]["titles"].append(uid)
        elif login and login in creds:
            res[login]["logins"].append(login)

        # recursive search in machine users
        if hasattr(obj, "users") and obj.users and isinstance(obj.users, list):
            for usr in obj.users:
                uid = getattr(usr, "uid", "") or ""
                title = getattr(usr, "title", "") or ""
                login = getattr(usr, "login", "") or ""
                if not uid:  # cannot resolve script credential to an empty UID
                    logging.debug(f"""Unable to resolve script creds from rec without UID - "{title}:{login}" (skipped)""")
                    continue
                if title and title in creds:
                    res[title]["titles"].append(uid)
                elif login and login in creds:
                    res[login]["logins"].append(login)

    if logging.getLogger().getEffectiveLevel() <= logging.DEBUG:
        for k, v in res.items():
            tlen = len(v.get("titles", []))
            llen = len(v.get("login", []))
            if tlen+llen != 1:
                logging.debug(f"{tlen+llen} matches while resolving script creds for {k}")

    for script in (x for x in rec.scripts.scripts if x.additional_credentials):
        for cred in script.additional_credentials:
            matches = res.get(cred) or {}
            match = next(chain(matches.get("titles") or [], matches.get("logins") or []), None)
            if match:
                script.record_refs.append(match)
            else:
                title = getattr(rec, "title", "") or ""
                login = getattr(rec, "login", "") or ""
                logging.warning(f"""Unable to resolve script creds "{cred}" from "{title}:{login}" """)
        if script.record_refs:
            script.record_refs = list(set(script.record_refs))

def add_pam_scripts(params, record, scripts):
    """Add post-rotation script(s) to a rotation record"""
    if not (isinstance(record, str) and record != ""
            and isinstance(scripts, list) and len(scripts) > 0):
        return  # nothing to do - no record or no script(s)

    ruid = record if record in params.record_cache else ""
    if not ruid:
        records = list(vault_extensions.find_records(
            params, search_str=record, record_version=(3, 6),
            record_type=PAM_ROTATION_TYPES + PAM_CONFIG_TYPES))
        if len(records) == 0:
            logging.warning(f"""{bcolors.WARNING}Warning: {bcolors.ENDC} Add rotation script - Record "{record}" not found!""")
        elif len(records) > 1:
            logging.warning(f"""{bcolors.WARNING}Warning: {bcolors.ENDC} Add rotation script - Record "{record}" is not unique. Use record UID!""")
        else:
            ruid = records[0].record_uid
    rec = vault.KeeperRecord.load(params, ruid) if ruid else None
    if rec and isinstance(rec, vault.TypedRecord):
        if rec.version not in (3, 6):
            logging.warning(f"""{bcolors.WARNING}Warning: {bcolors.ENDC} Add rotation script - Record "{rec.record_uid}" is not a rotation record (skipped).""")
            return

        script_field = next((x for x in rec.fields if x.type == "script"), None)
        if not script_field:
            script_field = vault.TypedField.new_field("script", [], "rotationScripts")
            rec.fields.append(script_field)
        for script in scripts:
            file_name = script.file
            full_name = os.path.abspath(os.path.expanduser(file_name))
            if not os.path.isfile(full_name):
                logging.warning(f"""{bcolors.WARNING}Warning: {bcolors.ENDC} Add rotation script - File "{file_name}" not found (skipped).""")
                continue
            facade = record_facades.FileRefRecordFacade()
            facade.record = rec
            pre = set(facade.file_ref)
            upload_task = attachment.FileUploadTask(full_name, is_script=True)
            attachment.upload_attachments(params, rec, [upload_task])
            post = set(facade.file_ref)
            df = post.difference(pre)
            if len(df) == 1:
                file_uid = df.pop()
                facade.file_ref.remove(file_uid)
                script_value = {
                    "fileRef": file_uid,
                    "recordRef": [],
                    "command": "",
                }
                # command and recordRef are optional
                if script.script_command:
                    script_value["command"] = script.script_command
                if script.record_refs:
                    for ref in script.record_refs:
                        script_value["recordRef"].append(ref)
                        if ref not in params.record_cache:
                            logging.debug(f"{bcolors.WARNING}Warning: {bcolors.ENDC} "
                                            "Add rotation script - Additional Credentials Record "
                                            f""" "{ref}" not found (recordRef added)!""")
                script_field.value.append(script_value) # type: ignore

        record_management.update_record(params, rec)
        api.sync_down(params)
        params.sync_data = True
