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
from .rotation_schedule import cron_schedule_error


PAM_RECORD_TYPES = ("pamDatabase", "pamDirectory", "pamMachine", "pamUser", "pamRemoteBrowser")
PAM_RESOURCES_RECORD_TYPES = ("pamDatabase", "pamDirectory", "pamMachine", "pamRemoteBrowser")
# resource types accepted by pam project import/extend and written by pam project export
PAM_IMPORT_RESOURCE_TYPES = PAM_RESOURCES_RECORD_TYPES + ("pamCloudResource",)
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
    SAAS = "saas"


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
                      ROTATION_MODES, lambda v: v.strip().lower())
    _check_enum_value(errors, f'{path}.enabled', settings.get("enabled"),
                      FEATURE_MODE_CHOICES, lambda v: v.strip().lower())
    schedule = settings.get("schedule")
    if isinstance(schedule, dict):
        _check_enum_value(errors, f'{path}.schedule.type', schedule.get("type"),
                          ROTATION_SCHEDULE_TYPES, lambda v: v.strip().lower().replace("_", "-"))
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
                          FEATURE_MODE_CHOICES, lambda v: v.lower())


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
                              FEATURE_MODE_CHOICES, lambda v: v)
    pam_data = data.get("pam_data")
    if not isinstance(pam_data, dict):
        return errors
    profiles = pam_data.get("rotation_profiles")
    if isinstance(profiles, dict):
        for name, profile in profiles.items():
            _check_rotation_settings(errors, f'pam_data.rotation_profiles.{name}', profile)
    for i, user in enumerate(_dict_items(pam_data, "users")):
        _check_rotation_settings(errors, f'pam_data.users[{i}].rotation_settings', user.get("rotation_settings"))
    for i, resource in enumerate(_dict_items(pam_data, "resources")):
        path = f'pam_data.resources[{i}]'
        _check_pam_settings_options(errors, path, resource)
        for j, user in enumerate(_dict_items(resource, "users")):
            _check_rotation_settings(errors, f'{path}.users[{j}].rotation_settings', user.get("rotation_settings"))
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
        except: logging.error(f"Pam Scripts failed to load from invalid JSON")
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
        except: logging.error(f"PAM script failed to load from invalid JSON")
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
        except: logging.error(f"PAM Attachments failed to load from invalid JSON")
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
        if data is None or (isinstance(data, str) and not data.strip()):
            return obj      # a rotation without a schedule: nothing to load, nothing to report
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
        self.resourceUid: str = "" # general:machineUID, iam_user,scripts_only,saas:PamConfigUID
        # rotation: saas - reference (title or uid) of the SaaS configuration record (a REGULAR vault record of type
        # saasConfiguration, or a legacy login with the custom field "SaaS Type"; defined in the import JSON via
        # pam_data.saas_configurations[] / users[] or already in the vault). Resolved to saas_config_uid in Step 2.
        self.saas_config: str = ""
        self.saas_config_uid: str = ""
        # Service accounts (general rotation of a user nested under a machine): machines (titles or uids) whose
        # services/tasks/IIS pools run as this user. update_services mirrors the Web Vault "Update services"
        # checkbox (default on when service_resources is given). None = not given.
        self.update_services: Optional[bool] = None
        self.service_resources: Optional[List[str]] = None
        self.service_resource_uids: Optional[List[str]] = None  # resolved in Step 2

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
        elif obj.rotation in ("iam_user", "scripts_only", "saas"):
            if rotation_params and rotation_params.configUid:
                obj.resource = rotation_params.configUid

        if obj.rotation == "saas":
            saas_config = data.get("saas_config", None)
            if isinstance(saas_config, str) and saas_config.strip():
                obj.saas_config = saas_config.strip()
            else:
                logging.error('Rotation type "saas" requires "saas_config" (title or uid of the SaaS configuration record)')

        update_services = utils.value_to_boolean(data.get("update_services", None))
        service_resources = data.get("service_resources", None)
        if isinstance(service_resources, str):
            service_resources = [service_resources]
        if isinstance(service_resources, list):
            refs = [str(x).strip() for x in service_resources if isinstance(x, (str, int)) and str(x).strip()]
            obj.service_resources = refs  # [] is meaningful: clear all service links
        elif service_resources is not None:
            logging.error('"service_resources" must be a list of machine titles or uids')
        if obj.rotation == "saas" and (obj.service_resources is not None or update_services is not None):
            logging.warning("service_resources / update_services do not apply to saas rotation - ignored")
            obj.service_resources = None
            update_services = None
        if update_services is None and obj.service_resources:
            update_services = True   # Web Vault: updateServices defaults to on when service accounts are linked
        obj.update_services = update_services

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
        # Vault "Update services" (Rotation tab, machine/db/dir only): on = service/task/IIS-pool passwords are
        # updated after a rotation (default); off = DAG resource meta no_update_services=true. Not for RBI.
        self.update_services: Optional[DagOptionValue] = None
        # NB! PAM User has its own rotation_settings: {}, cannot enable con/tun on user anyways
        # remote_browser_isolation uses rbi, pam_resource, graphical_session_recording
        # rotation uses only pam_resource, rotation
        # machine/db/dir uses all
        #
        # ######################################################################################################
        # # DO NOT REMOVE THIS COMMENT BLOCK - DO NOT ENABLE THE MEMBER BELOW (known DAG property, kept for    #
        # # completeness and for future coders).                                                               #
        # #                                                                                                    #
        # # `locked` (resource meta in the PAM link DAG) is CONTROLLED BY THE BACK-END, NOT BY COMMANDER:      #
        # # the Gateway reports a KeeperAI-closed session (aiSessionTerminate), KRouter then sets locked=true  #
        # # and refuses new launches ("Connection Locked"). Only the unlock action (api/user/unlock_pam_       #
        # # connections) clears it, and KRouter itself preserves it on every configure_resource call.          #
        # # pam project import/extend must NEVER read or write it. A `locked` key in the import JSON is        #
        # # ignored like any other unknown key.                                                                #
        # ######################################################################################################
        # self.locked: Optional[bool] = None

    @staticmethod
    def _map_option(value) -> Optional[DagOptionValue]:
        """on|off|default, also accepts JSON booleans (true -> on, false -> off)."""
        if isinstance(value, bool):
            return DagOptionValue.ON if value else DagOptionValue.OFF
        return DagOptionValue.map(value or "")

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"DAG settings failed to load from invalid JSON")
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
        obj.update_services = cls._map_option(data.get("update_services", None))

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
            if obj.require_reason or obj.require_ticket:
                logging.warning('workflow: require_reason/require_ticket only apply when approvals_needed > 0; '
                                'workflow ignored')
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
        # Encrypted jit_settings.useIDPElevation (Gateway reads it when `elevate` is on). Omitted unless set.
        self.use_idp_elevation: Optional[bool] = None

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
            logging.error(f"JIT settings failed to load from invalid JSON")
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

        # use_idp_elevation: encrypted jit_settings.useIDPElevation (omitted unless given). Parsed before
        # default_elevation_time: the Web Vault keeps "Expire privilege after" visible with IdP elevation, which
        # keeps `elevate` on, so the "elevate is not true" warning below must not fire for it.
        use_idp = utils.value_to_boolean(data.get("use_idp_elevation", None))
        if use_idp is not None:
            obj.use_idp_elevation = use_idp
            has_valid_fields = True

        # Parse default_elevation_time ("Expire privilege after": "30m", "2h", "1d12h30m" or a whole number of minutes).
        # An invalid or out-of-range value is skipped with a warning so the import itself still succeeds. A valid value
        # is parsed even without elevate=true (or IdP elevation) but warned about and not saved on the resource: KRouter
        # cannot see that elevation is off and would end the sessions when the time runs out (KC-1568).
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
        # Only when given (Web Vault omits it unless the IdP elevation checkbox is used)
        if self.use_idp_elevation is not None:
            result["useIDPElevation"] = self.use_idp_elevation
        # NB! defaultElevationTime is deliberately NOT here: the Vault strips it from the encrypted blob and keeps it
        # on the plaintext resource meta edge (the Gateway/KRouter read it there) - see default_elevation_time_ms.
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
            logging.error(f"AI settings failed to load from invalid JSON")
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


# SaaS configuration records (rotation: saas): a regular vault record of type `saasConfiguration`, or a legacy `login`,
# that carries these custom text fields (see `pam action saas config --create`; the Gateway reads them by label).
SAAS_TYPE_LABEL = "SaaS Type"    # name of the SaaS plugin in the Gateway catalog, e.g. "AWS Access Key"
SAAS_ACTIVE_LABEL = "Active"     # "TRUE" / "FALSE" - the Gateway skips a plugin that is not active
SAAS_CONFIG_RECORD_TYPES = ("saasconfiguration", "login")


def _opt_str(data: dict, key: str) -> Optional[str]:
    """``str(data[key])`` when the JSON gives a value; None when the key is missing or its value is JSON ``null``.

    A bare ``str(None)`` would store the text "None" (a login, a host, the notes ...) in the vault.
    """
    value = data.get(key)
    return None if value is None else str(value)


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
        self.publicPEMKey = None  # ft: secret, label publicKey (JSON: public_pem_key)
        self.privateKeyPassphrase = None  # ft: secret, label privateKeyPassphrase (JSON: private_key_passphrase)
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
        except: logging.error(f"PAM User failed to load from invalid JSON")
        if not isinstance(data, dict): return obj

        dtype = str(data["type"]) if "type" in data else "pamUser"
        if dtype and dtype.lower() != "pamUser".lower():
            logging.warning(f"""PAM User data using wrong type "pamUser" != "{dtype[:80]}" """)

        obj.type = "pamUser"
        obj.title = _opt_str(data, "title")
        obj.notes = _opt_str(data, "notes")

        obj.login = _opt_str(data, "login")
        obj.password = _opt_str(data, "password")
        obj.privatePEMKey = _opt_str(data, "private_pem_key")
        obj.publicPEMKey = _opt_str(data, "public_pem_key")
        obj.privateKeyPassphrase = _opt_str(data, "private_key_passphrase")
        obj.distinguishedName = _opt_str(data, "distinguished_name")
        obj.connectDatabase = _opt_str(data, "connect_database")
        obj.managed = utils.value_to_boolean(data["managed"]) if "managed" in data else None
        obj.oneTimeCode = _opt_str(data, "otp")
        obj.custom = load_custom_text_fields(data.get("custom"))

        obj.attachments = PamAttachmentsObject.load(data.get("attachments", None))
        obj.scripts = PamScriptsObject.load(data.get("scripts", None))
        rso = PamRotationSettingsObject.load(data.get("rotation_settings", None), rotation_params)
        if not is_blank_instance(rso):
            obj.rotation_settings = rso

        obj.folder_path = _opt_str(data, "folder_path")
        obj.uid_imported = _opt_str(data, "uid")

        if (obj.title is None or not obj.title.strip()) and obj.login and obj.login.strip():
            obj.title = f"PAM User - {str(obj.login).strip()}"

        obj.validate_record()

        return obj

    def create_record(self, params, folder_uid):
        args = {
            "force": True,
            "folder": folder_uid,
            "record_type": self.type,
            "labels": "off"      # a template field without its own label gets none (Web Vault shows its own name)
        }
        if self.uid: args["record_uid"] = self.uid
        if self.title: args["title"] = self.title
        if self.notes: args["notes"] = self.notes

        fields = []
        if self.login: fields.append(f"f.login={self.login}")
        if self.password: fields.append(f"f.password={self.password}")
        if self.privatePEMKey: fields.append(f"f.secret.privatePEMKey={self.privatePEMKey}")
        if self.publicPEMKey: fields.append(f"f.secret.publicKey={self.publicPEMKey}")
        if self.privateKeyPassphrase: fields.append(f"f.secret.privateKeyPassphrase={self.privateKeyPassphrase}")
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
            who = self.title or self.login or self.uid or '(untitled)'
            login = f' login={self.login}' if self.login else ''
            logging.warning(
                f'PAM User is missing required field `password` '
                f'(title="{who}"{login})',
            )
        if not self.rotation_settings:
            who = self.title or self.login or self.uid or "(untitled)"
            logging.debug(f'PAM User "{who}" is missing rotation settings')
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
        # custom fields, same JSON as pamUser: [{"type": "text", "label": "SaaS Type", "value": "..."}]. A legacy `login`
        # SaaS configuration is a login record carrying the custom field "SaaS Type" (see SaasConfigurationObject).
        self.custom = None

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Record type `login` failed to load from invalid JSON")
        if not isinstance(data, dict): return obj

        dtype = str(data["type"]) if "type" in data else "login"
        if dtype.lower() != "login".lower():
            logging.warning(f"""User data using wrong type "login" != "{dtype[:80]}" """)

        obj.uid = ""
        obj.type = "login"
        obj.title = _opt_str(data, "title")
        obj.notes = _opt_str(data, "notes")

        obj.login = _opt_str(data, "login")
        obj.password = _opt_str(data, "password")
        obj.url = _opt_str(data, "url")
        obj.oneTimeCode = _opt_str(data, "otp")
        obj.attachments = PamAttachmentsObject.load(data.get("attachments", None))
        obj.custom = load_custom_text_fields(data.get("custom"))

        obj.folder_path = _opt_str(data, "folder_path")
        obj.uid_imported = _opt_str(data, "uid")

        obj.validate_record()

        return obj

    def has_saas_type(self) -> bool:
        """True when the record carries a non-empty custom field "SaaS Type" (i.e. it is usable as a SaaS config)."""
        for field in (self.custom or []):
            if (isinstance(field, dict) and str(field.get("label") or "").strip() == SAAS_TYPE_LABEL
                    and str(field.get("value") or "").strip()):
                return True
        return False

    def create_record(self, params, folder_uid):
        args = {
            "force": True,
            "folder": folder_uid,
            "record_type": self.type,
            "labels": "off"      # a template field without its own label gets none (Web Vault shows its own name)
        }
        if self.uid: args["record_uid"] = self.uid
        if self.title: args["title"] = self.title
        if self.notes: args["notes"] = self.notes

        fields = []
        if self.login: fields.append(f"f.login={self.login}")
        if self.password: fields.append(f"f.password={self.password}")
        if self.url: fields.append(f"f.url={self.url}")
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
        return uid

    def validate_record(self):
        if self.uid_imported is not None and (not isinstance(self.uid_imported, str) or not RecordV3.is_valid_ref_uid(self.uid_imported)):
            logging.error(f"Login User uid_imported is not a valid UID: {self.uid_imported}")

class SaasConfigurationObject(LoginUserObject):
    """SaaS configuration record (record type `saasConfiguration`) defined in the import JSON.

    It is a REGULAR vault record (not the PAM configuration): the Gateway loads it through its KSM application, so it
    is created in the project Users folder, which import shares with that application. A pamUser references it with
    `rotation_settings: {"rotation": "saas", "saas_config": "<title or uid>"}`.

    JSON (pam_data.saas_configurations[], or an users[] entry with "type": "saasConfiguration"):
        {"title": "AWS keys", "saas_type": "AWS Access Key", "active": true,
         "fields": {"AWS Region": "us-east-1", "AWS Access Key ID": {"value": "AKIA...", "type": "text"}}}
    Plugin field values are stored as Hidden (`secret`) fields unless an entry gives its own "type". The plugin catalog
    is NOT consulted here (it needs a live Gateway); field names / required fields are not validated.
    """

    def __init__(self):
        super().__init__()
        self.type = "saasConfiguration"
        self.saas_type = None
        self.active = True

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Record type `saasConfiguration` failed to load from invalid JSON")
        if not isinstance(data, dict): return obj

        obj.uid = ""
        obj.title = _opt_str(data, "title")
        obj.notes = _opt_str(data, "notes")
        obj.folder_path = _opt_str(data, "folder_path")
        obj.uid_imported = _opt_str(data, "uid")

        saas_type = data.get("saas_type", None)
        obj.saas_type = str(saas_type).strip() if saas_type is not None and str(saas_type).strip() else None
        active = utils.value_to_boolean(data.get("active", None))
        obj.active = True if active is None else active

        custom = []
        if obj.saas_type:
            custom.append({"type": "text", "label": SAAS_TYPE_LABEL, "value": obj.saas_type})
        custom.append({"type": "text", "label": SAAS_ACTIVE_LABEL, "value": "TRUE" if obj.active else "FALSE"})
        plugin_fields = data.get("fields", None)
        if isinstance(plugin_fields, dict):
            for label, raw in plugin_fields.items():
                label = str(label).strip()
                ftype, value = "secret", raw
                if isinstance(raw, dict):
                    ftype = str(raw.get("type") or "secret").strip() or "secret"
                    value = raw.get("value")
                if isinstance(value, (list, tuple)):
                    value = value[0] if value else ""
                if not label or value is None or str(value) == "":
                    continue
                if isinstance(value, bool):
                    value = "TRUE" if value else "FALSE"
                custom.append({"type": ftype, "label": label, "value": str(value)})
        elif plugin_fields is not None:
            logging.error('saasConfiguration "fields" must be an object {"<plugin field label>": "<value>"}')
        obj.custom = custom

        obj.validate_record()
        return obj

    def validate_record(self):
        if not self.saas_type:
            logging.error(f"""SaaS configuration "{self.title}" is missing required "saas_type" (the SaaS plugin name, """
                          """e.g. "AWS Access Key") - the Gateway cannot use it without the custom field "SaaS Type".""")
        if not self.active:
            logging.warning(f"""SaaS configuration "{self.title}" is not active - the Gateway skips its rotation.""")
        if self.uid_imported is not None and (not isinstance(self.uid_imported, str) or not RecordV3.is_valid_ref_uid(self.uid_imported)):
            logging.error(f"SaaS configuration uid_imported is not a valid UID: {self.uid_imported}")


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
        except: logging.error(f"""Record type "{record_type}" failed to load from invalid JSON""")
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
        obj.title = _opt_str(data, "title")
        obj.notes = _opt_str(data, "notes")
        obj.host = _opt_str(data, "host")
        obj.port = _opt_str(data, "port")
        obj.sslVerification = utils.value_to_boolean(data["ssl_verification"]) if "ssl_verification" in data else None
        obj.providerGroup = _opt_str(data, "provider_group")
        obj.providerRegion = _opt_str(data, "provider_region")
        obj.oneTimeCode = _opt_str(data, "otp")
        obj.attachments = PamAttachmentsObject.load(data.get("attachments", None))
        obj.scripts = PamScriptsObject.load(data.get("scripts", None))

        psd = data.get("pam_settings", None)
        if psd:
            obj.pam_settings = PamSettingsFieldData.load(psd)
            if not obj.pam_settings:
                logging.error(f"{obj.type}: failed to load PAM Settings")

        # pamMachine
        obj.operatingSystem = _opt_str(data, "operating_system")
        obj.instanceName = _opt_str(data, "instance_name")
        obj.instanceId = _opt_str(data, "instance_id")
        # Warning! Unused, split into linked pamUser record
        obj.login = _opt_str(data, "login")
        obj.password = _opt_str(data, "password")
        obj.privatePEMKey = _opt_str(data, "private_pem_key")

        # pamDatabase
        obj.useSSL = utils.value_to_boolean(data["use_ssl"]) if "use_ssl" in data else None
        obj.databaseId = _opt_str(data, "database_id")

        dbtype = _opt_str(data, "database_type")
        pamdbt = next((s for s in pam_db_types if s.lower() == str(dbtype).lower()), None)
        if dbtype and not pamdbt:
            # NB! The Web Vault "Database Type" dropdown has only pam_db_types. redis, elasticsearch, clickhouse and dynamodb
            # are connection protocols only (ConnectionProtocol); the Gateway resolves the DB type from the record's
            # databaseType field first and falls back to pam_settings.connection.protocol when it is empty.
            title = str(data.get("title", "") or "")
            known = ", ".join(pam_db_types)
            proto = KEEPERDB_ONLY_DB_PROTOCOLS.get(dbtype.lower())
            if proto:
                logging.warning(
                    f"""PAM Database "{title}": database_type '{dbtype}' is not in the Web Vault's Database Type list ({known}) """
                    "- written as given. The Gateway accepts it but the Web Vault cannot display it. "
                    f"""For {proto} leave database_type out and set the connection protocol instead: """
                    f""""pam_settings": {{ "connection": {{ "protocol": "{proto}", "db_connection_method": "keeperDB" }} }}""")
            else:
                logging.error(
                    f"""PAM Database "{title}": unknown database_type '{dbtype}' - written as given, but it is not in the """
                    f"Web Vault's Database Type list ({known}) and the Gateway may not recognize it")
            pamdbt = dbtype.lower()  # use provided db type "as-is"
        if not pamdbt and obj.type == "pamDatabase":
            logging.debug(f"""pamDatabase - unable to determine DB type: database_type should be one of "{pam_db_types}" """)
        obj.databaseType = pamdbt

        # pamDirectory
        obj.domainName = _opt_str(data, "domain_name")
        obj.alternativeIPs = multiline_to_str(parse_multiline(data, "alternative_ips", "Error parsing alternative_ips"))
        obj.directoryId = _opt_str(data, "directory_id")
        obj.userMatch = _opt_str(data, "user_match")

        dt = _opt_str(data, "directory_type")
        pamdt = next((s for s in pam_dir_types if s.lower() == str(dt).lower()), None)
        if dt and not pamdt:
            logging.error(f"""Unexpected Directory type "{dt}" - should be one of "{pam_dir_types}" """)
            pamdt = dt.lower()  # use provided directory type "as-is"
        if not pamdt and obj.type == "pamDirectory":
            logging.debug(f"""pamDirectory - unable to determine Directory type: directory_type should be one of "{pam_dir_types}" """)
        obj.directoryType = pamdt  # active_directory|openldap

        obj.folder_path = _opt_str(data, "folder_path")
        obj.uid_imported = _opt_str(data, "uid")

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
        except: logging.error(f"""Record type "pamMachine" failed to load from invalid JSON""")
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
            "record_type": self.type,
            "labels": "off"      # a template field without its own label gets none (Web Vault shows its own name)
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
        for msg in (getattr(self.pam_settings, "sftp_warnings", None) or []):
            logging.warning(f"""PAM Machine "{self.title}": {msg}""")
        for msg in (self.pam_settings.dag_flag_warnings() if self.pam_settings else []):
            logging.warning(f"""PAM Machine "{self.title}": {msg}""")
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


# pamDatabase database_type -> connection protocol of the KeeperDB-only database protocols (no guacd CLI plugin)
KEEPERDB_ONLY_DB_PROTOCOLS = {
    "mariadb": "mariadb", "mariadb-flexible": "mariadb", "oracle": "oracle", "mongodb": "mongodb",
    "redis": "redis", "elasticsearch": "elasticsearch", "clickhouse": "clickhouse", "dynamodb": "dynamodb",
}
# every database_type (Web Vault Database Type list + the Gateway-accepted extras) -> the connection protocol it implies
DB_TYPE_TO_PROTOCOL = {
    "postgresql": "postgresql", "postgresql-flexible": "postgresql", "mysql": "mysql", "mysql-flexible": "mysql",
    "mssql": "sql-server", **KEEPERDB_ONLY_DB_PROTOCOLS,
}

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
        except: logging.error(f"""Record type "pamDatabase" failed to load from invalid JSON""")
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
            "record_type": self.type,
            "labels": "off"      # a template field without its own label gets none (Web Vault shows its own name)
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
        for msg in (getattr(self.pam_settings, "sftp_warnings", None) or []):
            logging.warning(f"""PAM Database "{self.title}": {msg}""")
        for msg in (self.pam_settings.dag_flag_warnings() if self.pam_settings else []):
            logging.warning(f"""PAM Database "{self.title}": {msg}""")
        # KeeperDB-only protocols need dbConnectionMethod=keeperDB on the record (the Gateway reads only the stored value),
        # and it is only written when a connection is given - the record would be created without it.
        proto = KEEPERDB_ONLY_DB_PROTOCOLS.get(str(self.databaseType or "").lower())
        if proto and not (self.pam_settings and self.pam_settings.connection):
            logging.warning(
                f"""PAM Database "{self.title}" ({proto}) has no pam_settings.connection - {proto} is a KeeperDB-only protocol """
                "and its record needs db_connection_method=keeperDB, which is only written when a connection is given. "
                f"""Add this to the resource: "pam_settings": {{ "connection": {{ "protocol": "{proto}", "db_connection_method": "keeperDB" }} }}""")
        # The Gateway resolves the database type from the record's databaseType field FIRST and uses
        # connection.protocol only when databaseType is empty - a conflict makes the session run as databaseType.
        conn = self.pam_settings.connection if self.pam_settings else None
        conn_proto = getattr(getattr(conn, "protocol", None), "value", None)
        type_proto = DB_TYPE_TO_PROTOCOL.get(str(self.databaseType or "").lower())
        if conn_proto and type_proto and conn_proto != type_proto:
            logging.warning(
                f"""PAM Database "{self.title}": database_type '{self.databaseType}' (protocol {type_proto}) conflicts with """
                f"pam_settings.connection.protocol '{conn_proto}' - the Gateway uses database_type first, so this resource will be "
                f"handled as {type_proto}. Remove database_type or make them match.")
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
        except: logging.error(f"""Record type "pamDirectory" failed to load from invalid JSON""")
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
            "record_type": self.type,
            "labels": "off"      # a template field without its own label gets none (Web Vault shows its own name)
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
        for msg in (getattr(self.pam_settings, "sftp_warnings", None) or []):
            logging.warning(f"""PAM Directory "{self.title}": {msg}""")
        for msg in (self.pam_settings.dag_flag_warnings() if self.pam_settings else []):
            logging.warning(f"""PAM Directory "{self.title}": {msg}""")
        if self.uid_imported is not None and (not isinstance(self.uid_imported, str) or not RecordV3.is_valid_ref_uid(self.uid_imported)):
            logging.error(f"PAM Directory uid_imported is not a valid UID: {self.uid_imported}")

class PamRemoteBrowserObject():
    RECORD_TYPE = "pamRemoteBrowser"
    TITLE_PREFIX = "PAM RBI"     # default title: "<prefix> - <hostname of url>"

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
        except: logging.error(f"""Record type "pamRemoteBrowser" failed to load from invalid JSON""")
        if not isinstance(data, dict): return obj

        dtype = data.get("type", None)
        if dtype and str(dtype).lower() != cls.RECORD_TYPE.lower():
            logging.warning(f"""PAM RBI data using wrong type "{cls.RECORD_TYPE}" != "{dtype}" """)

        obj.type = cls.RECORD_TYPE
        obj.title = _opt_str(data, "title")
        obj.notes = _opt_str(data, "notes")
        obj.rbiUrl = _opt_str(data, "url")
        obj.oneTimeCode = _opt_str(data, "otp")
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
                obj.title = f"{cls.TITLE_PREFIX} - {hostname}"

        obj.folder_path = _opt_str(data, "folder_path")
        obj.uid_imported = _opt_str(data, "uid")

        obj.validate_record()

        return obj

    def create_record(self, params, folder_uid):
        args = {
            "force": True,
            "folder": folder_uid,
            "record_type": self.type,
            "labels": "off"      # a template field without its own label gets none (Web Vault shows its own name)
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
        for msg in rbi_keeperai_warnings(self.rbi_settings):
            logging.warning(f"""PAM RBI "{self.title}": {msg}""")
        if self.uid_imported is not None and (not isinstance(self.uid_imported, str) or not RecordV3.is_valid_ref_uid(self.uid_imported)):
            logging.error(f"PAM RBI uid_imported is not a valid UID: {self.uid_imported}")

class PamCloudResourceObject(PamRemoteBrowserObject):
    """pamCloudResource ("PAM Cloud"): an RBI-style resource that opens a cloud console / IdP application in an
    isolated browser, signed in through the IdP with a launch credential.

    Record template: rbiUrl (required), accountNumber labelled pamCloudResourceAccountIdentifier,
    pamRemoteBrowserSettings, trafficEncryptionSeed, fileRef. JSON (same keys as pamRemoteBrowser plus):
        "account_identifier": Okta app-instance id / Entra application (client) id (AWS: not used),
        "pam_settings": {"options": {"jit_settings": {...}, "ai_settings": {...}, "workflow": {...}, ...},
                         "connection": {"protocol": "http", "autofill_credentials": "<pamUser>", ...}}
    Requires a PAM configuration that is IdP-capable (or carries identityProviderUid). The launch credential is a
    pamUser referenced by `autofill_credentials` (stored only as httpCredentialsUid, no DAG ACL link). JIT: cloud
    resources are always IdP-provisioned, so use_idp_elevation, ephemeral_account_type, base_distinguished_name and
    pam_directory_record are not used.
    """
    RECORD_TYPE = "pamCloudResource"
    TITLE_PREFIX = "PAM Cloud"

    def __init__(self):
        super().__init__()
        self.type = self.RECORD_TYPE
        self.accountIdentifier = None   # accountNumber field, label pamCloudResourceAccountIdentifier
        self.jit_settings: Optional[DagJitSettingsObject] = None
        self.entitlements: Optional[List[dict]] = None   # entitlement definitions, in the Gateway's JSON shape

    @classmethod
    def load(cls, data: Union[str, dict], rotation_params: Optional[PamRotationParams] = None):
        obj = super().load(data, rotation_params)
        try: data = json.loads(data) if isinstance(data, str) else data
        except: data = None
        if not isinstance(data, dict):
            return obj
        aid = data.get("account_identifier", None)
        obj.accountIdentifier = str(aid).strip() if aid is not None and str(aid).strip() else None
        # inherited from pamRemoteBrowser, whose record type has a oneTimeCode field; the pamCloudResource type has none
        if obj.oneTimeCode:
            logging.warning(f"""PAM Cloud "{obj.title}": otp not used for pamCloudResource (the record type has no """
                            "one-time code field) - ignored")
            obj.oneTimeCode = None

        psd = data.get("pam_settings", None)
        options = psd.get("options", None) if isinstance(psd, dict) else None
        if isinstance(options, dict) and options.get("jit_settings", None) is not None:
            jit = DagJitSettingsObject.load(options.get("jit_settings"))
            if jit:
                ignored = []
                if jit.use_idp_elevation is not None:
                    ignored.append("use_idp_elevation")
                    jit.use_idp_elevation = None
                if jit.ephemeral_account_type:
                    ignored.append("ephemeral_account_type")
                    jit.ephemeral_account_type = None
                if jit.base_distinguished_name:
                    ignored.append("base_distinguished_name")
                    jit.base_distinguished_name = ""
                if jit.pam_directory_record:
                    ignored.append("pam_directory_record")
                    jit.pam_directory_record = None
                if ignored:
                    logging.warning(f"""PAM Cloud "{obj.title}": jit_settings {", ".join(ignored)} not used for """
                                    "pamCloudResource (always IdP-provisioned) - ignored")
                obj.jit_settings = jit
        if isinstance(options, dict) and options.get("entitlements", None) is not None:
            obj.entitlements = cls._load_entitlements(obj.title, options.get("entitlements"))
        # The Gateway copies rbiUrl into connection.url only when connection.protocol is http: always write it.
        if obj.rbi_settings is None:
            obj.rbi_settings = PamRemoteBrowserSettings(connection=ConnectionSettingsHTTP())
        elif obj.rbi_settings.connection is None:
            obj.rbi_settings.connection = ConnectionSettingsHTTP()
        obj.validate_cloud()
        return obj

    @staticmethod
    def _load_entitlements(title, value) -> Optional[List[dict]]:
        """`pam_settings.options.entitlements`: the definitions as `pam cloud entitlement add --file` takes them.
        Definitions the Gateway would refuse are not imported."""
        from ..pam_cloud.entitlement_definitions import validate_entitlement_definitions
        from ...error import CommandError
        if isinstance(value, dict) and "entitlements" in value:
            value = value["entitlements"]
        if not value:
            return None
        try:
            validate_entitlement_definitions(value)
        except CommandError as err:
            logging.error(f"""PAM Cloud "{title}": pam_settings.options.entitlements not imported - {err.message}""")
            return None
        return value

    def validate_cloud(self):
        title = self.title
        if not (self.rbiUrl and str(self.rbiUrl).strip()):
            logging.error(f"""PAM Cloud "{title}" is missing the required `url` (rbiUrl, the console / application URL)""")
        conn = self.rbi_settings.connection if self.rbi_settings else None
        has_cred = bool(conn and getattr(conn, "httpCredentials", None))
        jit = self.jit_settings
        if jit and jit.create_ephemeral:
            if has_cred:
                logging.warning(f"""PAM Cloud "{title}": autofill_credentials is ignored at launch while """
                                "jit_settings.create_ephemeral is on (an ephemeral account is created instead)")
            if not (jit.elevate and jit.elevation_string):
                logging.warning(f"""PAM Cloud "{title}": create_ephemeral without elevate + elevation_string - the """
                                "ephemeral account may have no permissions (AWS: attach a group or role)")
        elif not has_cred:
            logging.warning(f"""PAM Cloud "{title}" has no pam_settings.connection.autofill_credentials (a pamUser) - """
                            "there is no launch credential for the cloud sign-in")
        host = re.sub(r"^\s*https?://", "", str(self.rbiUrl or "").lower()).split("/", 1)[0]
        if not self.accountIdentifier and "console.aws.amazon.com" not in host and "amazonaws.com" not in host:
            logging.warning(f"""PAM Cloud "{title}": account_identifier is missing - Okta (app-instance id 0oa...) """
                            "and Entra (application / client id) launches need it; AWS does not")
        for msg in rbi_keeperai_warnings(self.rbi_settings):
            logging.warning(f"""PAM Cloud "{title}": {msg}""")

def rbi_requests_keeperai(rbi_settings) -> bool:
    """True when the RBI / cloud resource asks for KeeperAI (ai_threat_detection on, or ai_settings given)."""
    if not rbi_settings:
        return False
    opts = rbi_settings.options
    return bool((opts and opts.ai_threat_detection and opts.ai_threat_detection.value == "on")
                or rbi_settings.ai_settings)

def rbi_keeperai_warnings(rbi_settings) -> List[str]:
    """Warnings when KeeperAI is requested for a pamRemoteBrowser but its prerequisites are off.

    The Web Vault disables the KeeperAI toggle in that state (it never saves aiEnabled=true); Commander has no UI,
    so it warns and still writes what the JSON says. The PAM-configuration side (ai_threat_detection on the
    configuration) is not visible here - the dry-run pre-flight (preflight.py) reads it from the configuration.
    """
    msgs: List[str] = []
    if not rbi_requests_keeperai(rbi_settings):
        return msgs
    opts = rbi_settings.options
    ai_on = bool(opts and opts.ai_threat_detection and opts.ai_threat_detection.value == "on")
    if not (opts and opts.graphical_session_recording and opts.graphical_session_recording.value == "on"):
        msgs.append("KeeperAI needs graphical_session_recording = on (KeeperAI analyses the session recording)")
    if not (rbi_settings.connection and getattr(rbi_settings.connection, "recordingIncludeKeys", None)):
        msgs.append("KeeperAI needs connection.recording_include_keys = true")
    if rbi_settings.ai_settings and not ai_on:
        msgs.append("ai_settings is given but options.ai_threat_detection is not 'on' - KeeperAI stays off")
    return msgs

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

# Keep in sync with RBI_CLIPBOARD_BUFFER_SIZES in commands/tunnel_and_connections.py (pam rbi edit --clipboard-buffer-size).
CLIPBOARD_BUFFER_SIZES = {
    "256kb": 256 * 1024,
    "1mb": 1024 * 1024,
    "10mb": 10 * 1024 * 1024,
    "50mb": 50 * 1024 * 1024,
}

def parse_clipboard_buffer_size(value: Any) -> Optional[int]:
    """Name (256kb/1mb/10mb/50mb, case-insensitive) or the matching byte count -> bytes; None if unset/"default"/invalid."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, str):
        key = value.strip().lower()
        if key in ("", "default"):
            return None
        if key in CLIPBOARD_BUFFER_SIZES:
            return CLIPBOARD_BUFFER_SIZES[key]
        if key.isdecimal() and int(key) in CLIPBOARD_BUFFER_SIZES.values():
            return int(key)
    elif isinstance(value, int) and value in CLIPBOARD_BUFFER_SIZES.values():
        return value
    logging.warning(f"clipboard_buffer_size must be one of "
                    f"default, {', '.join(CLIPBOARD_BUFFER_SIZES)}; got: {value!r} (skipped)")
    return None

class ClipboardConnectionSettings:
    def __init__(self, disableCopy: Optional[bool] = None, disablePaste: Optional[bool] = None,
                 clipboardBufferSize: Optional[int] = None):
        self.disableCopy = disableCopy
        self.disablePaste = disablePaste
        self.clipboardBufferSize = clipboardBufferSize  # bytes (256kb/1mb/10mb/50mb)

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Clipboard Connection Settings failed to load from invalid JSON")
        if not isinstance(data, dict): return obj

        obj.disableCopy = utils.value_to_boolean(data.get("disable_copy", None))
        obj.disablePaste = utils.value_to_boolean(data.get("disable_paste", None))
        obj.clipboardBufferSize = parse_clipboard_buffer_size(data.get("clipboard_buffer_size", None))
        return obj

def clipboard_connection_settings(connection_settings: Union[PamConnectionSettings, ConnectionSettingsHTTP]) -> Optional[ClipboardConnectionSettings]:
    # Same set as the Web Vault clipboardConnectionSettings: RDP, VNC, Telnet, SSH, HTTP (RBI) and all database protocols
    # (Kubernetes has no clipboard settings in the Web Vault).
    if connection_settings and connection_settings.protocol and (
        connection_settings.protocol in (
            ConnectionProtocol.RDP,
            ConnectionProtocol.VNC,
            ConnectionProtocol.TELNET,
            ConnectionProtocol.SSH,
            ConnectionProtocol.HTTP,
        ) or is_database_protocol(connection_settings.protocol)
    ):
        disableCopy = getattr(connection_settings, "disableCopy", None)
        disablePaste = getattr(connection_settings, "disablePaste", None)
        clipboardBufferSize = getattr(connection_settings, "clipboardBufferSize", None)
        return ClipboardConnectionSettings(disableCopy, disablePaste, clipboardBufferSize)

class SFTPRootDirectorySettings:
    def __init__(
        self,
        enableSftp: Optional[bool] = None,
        sftpRootDirectory: Optional[str] = None,
        sftpDisableDownload: Optional[bool] = None,
        sftpDisableUpload: Optional[bool] = None
    ):
        self.enableSftp = enableSftp
        self.sftpRootDirectory = sftpRootDirectory
        self.sftpDisableDownload = sftpDisableDownload
        self.sftpDisableUpload = sftpDisableUpload

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"SFTP Root Directory Settings failed to load from invalid JSON")
        if not isinstance(data, dict): return obj

        obj.enableSftp = utils.value_to_boolean(data.get("enable_sftp", None))
        val = data.get("sftp_root_directory", None)
        if isinstance(val, str): obj.sftpRootDirectory = val
        obj.sftpDisableDownload = utils.value_to_boolean(data.get("sftp_disable_download", None))
        obj.sftpDisableUpload = utils.value_to_boolean(data.get("sftp_disable_upload", None))
        return obj

    def to_dict(self):
        dict: Dict[str, Any] = {}
        if self.enableSftp is not None and isinstance(self.enableSftp, bool):
            dict["enableSftp"] = self.enableSftp
        if self.sftpRootDirectory and isinstance(self.sftpRootDirectory, str) and self.sftpRootDirectory.strip():
            dict["sftpRootDirectory"] = self.sftpRootDirectory.strip()
        if self.sftpDisableDownload is not None and isinstance(self.sftpDisableDownload, bool):
            dict["sftpDisableDownload"] = self.sftpDisableDownload
        if self.sftpDisableUpload is not None and isinstance(self.sftpDisableUpload, bool):
            dict["sftpDisableUpload"] = self.sftpDisableUpload

        return dict

class SFTPConnectionSettings(SFTPRootDirectorySettings):
    def __init__(
        self,
        enableSftp: Optional[bool] = None,
        sftpRootDirectory: Optional[str] = None,
        sftpResource: Optional[List[str]] = None,
        sftpUser: Optional[List[str]] = None,
        sftpDirectory: Optional[str] = None,
        sftpServerAliveInterval: Optional[int] = None,
        sftpDisableDownload: Optional[bool] = None,
        sftpDisableUpload: Optional[bool] = None,
        sftpTimeout: Optional[int] = None
    ):
        super().__init__(enableSftp, sftpRootDirectory, sftpDisableDownload, sftpDisableUpload)
        self.sftpResource = sftpResource
        self.sftpUser = sftpUser
        self.sftpDirectory = sftpDirectory
        self.sftpServerAliveInterval = sftpServerAliveInterval
        self.sftpTimeout = sftpTimeout
        self.sftpResourceUid = None # resolve from sftpResource
        self.sftpUserUid = None # resolve from sftpUser
        # UPCOMING (not implemented - re-check when it ships): KRouter PR-8 ("SFTP user PAM configuration", branch
        # PR-8-pam-rbi-user-access-fix-FORDEV, not merged yet) adds `configure_resource.sftpUser` (a UidList) and a new
        # user->resource ACL flag `is_sftp_credential` on the PAM link DAG, with a record-access check for every newly
        # linked record. Today the SFTP user is stored ONLY as the record field `sftpUserUid` (Web Vault and Gateway
        # master read that). When the router change lands, the import should also write the `is_sftp_credential` link
        # for the resolved sftpUserUid (and require access to that record).

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"SFTP Connection Settings failed to load from invalid JSON")
        if not isinstance(data, dict): return obj

        rds = SFTPRootDirectorySettings.load(data)
        if rds:
            obj.enableSftp = rds.enableSftp
            obj.sftpRootDirectory = rds.sftpRootDirectory
            obj.sftpDisableDownload = rds.sftpDisableDownload
            obj.sftpDisableUpload = rds.sftpDisableUpload

        # which is the resource record (not yet in web UI)
        obj.sftpResource = parse_multiline(data, "sftp_resource", "Error parsing sftp_resource")
        obj.sftpUser = parse_multiline(data, "sftp_user_credentials", "Error parsing sftp_user_credentials")
        val = data.get("sftp_upload_directory", None)
        if isinstance(val, str): obj.sftpDirectory = val
        val = data.get("sftp_keepalive_interval", None)
        if type(val) is int: obj.sftpServerAliveInterval = abs(val)
        elif val and str(val).isdecimal(): obj.sftpServerAliveInterval = int(val)
        val = data.get("sftp_timeout", None)
        if type(val) is int: obj.sftpTimeout = abs(val)
        elif val and str(val).isdecimal(): obj.sftpTimeout = int(val)

        return obj

    def to_dict(self):
        dict: Dict[str, Any] = {}
        if self.sftpRootDirectory and isinstance(self.sftpRootDirectory, str) and self.sftpRootDirectory.strip():
            dict["sftpRootDirectory"] = self.sftpRootDirectory.strip()
        if self.enableSftp is not None and isinstance(self.enableSftp, bool):
            dict["enableSftp"] = self.enableSftp
        if self.sftpDisableDownload is not None and isinstance(self.sftpDisableDownload, bool):
            dict["sftpDisableDownload"] = self.sftpDisableDownload
        if self.sftpDisableUpload is not None and isinstance(self.sftpDisableUpload, bool):
            dict["sftpDisableUpload"] = self.sftpDisableUpload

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
        if self.sftpTimeout and type(self.sftpTimeout) is int and abs(self.sftpTimeout) > 0:
            dict["sftpTimeout"] = abs(self.sftpTimeout)

        return dict

_SFTP_ROOT_KEYS = ("enable_sftp", "sftp_root_directory", "sftp_disable_download", "sftp_disable_upload")
_SFTP_CONNECTION_KEYS = _SFTP_ROOT_KEYS + (
    "sftp_resource", "sftp_user_credentials", "sftp_upload_directory", "sftp_keepalive_interval", "sftp_timeout")

def sftp_import_warnings(cdata: dict) -> List[str]:
    """Warnings (never errors) for the `sftp` object of pam_settings.connection.

    SFTP exception: all sftp keys are still added when enable_sftp is not true -
    they just stay disabled until SFTP is enabled.
    """
    msgs: List[str] = []
    sftp = cdata.get("sftp", None) if isinstance(cdata, dict) else None
    if not isinstance(sftp, dict) or not sftp:
        return msgs
    proto = str(cdata.get("protocol", "") or "").strip().lower()
    if proto not in ("rdp", "ssh", "vnc"):
        msgs.append(f"""SFTP settings are not supported for protocol "{proto[:24]}" - ignored""")
        return msgs

    supported = _SFTP_ROOT_KEYS if proto == "ssh" else _SFTP_CONNECTION_KEYS
    if proto == "ssh":
        extra = sorted(k for k in sftp if k in _SFTP_CONNECTION_KEYS and k not in _SFTP_ROOT_KEYS)
        if extra:
            msgs.append(f"SFTP keys not supported for SSH (it uses its own connection) - ignored: {', '.join(extra)}")

    enabled = utils.value_to_boolean(sftp.get("enable_sftp", None))
    other = [k for k in sftp if k in supported and k != "enable_sftp"]
    if not enabled and other:
        msgs.append("SFTP settings are set but enable_sftp is not true - they stay disabled until SFTP is enabled")
    if enabled and proto in ("rdp", "vnc"):
        res = sftp.get("sftp_resource", None)
        if not (res and (res if isinstance(res, str) else str(res)).strip()):
            msgs.append("enable_sftp is true but sftp_resource (SFTP server) is missing")
    return msgs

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
                 scrollback: Optional[int] = None, fontName: Optional[str] = None,
                 readOnly: Optional[bool] = None):
        self.colorScheme = colorScheme
        self.fontSize = fontSize
        self.scrollback = scrollback
        self.fontName = fontName  # font-name: font family name (Web Vault: free text)
        self.readOnly = readOnly  # read-only: no input accepted at all

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Terminal Display Connection Settings failed to load from invalid JSON")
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

        val = data.get("font_name", None)
        if isinstance(val, str) and val.strip(): obj.fontName = val.strip()
        elif val is not None and val != "": logging.warning(f"Terminal Display Connection Settings: font_name must be a string, got: {val!r} (skipped)")
        obj.readOnly = utils.value_to_boolean(data.get("read_only", None))
        return obj

# Terminal backspace key (guacd backspace): 127 = Delete (Ctrl-?, default), 8 = Backspace (Ctrl-H)
TERMINAL_BACKSPACE_VALUES = ("127", "8")

class TerminalBehaviorConnectionSettings:
    """Terminal behavior shared by the terminal protocols (SSH, Telnet, Kubernetes) - mirrors the Web Vault
    `TerminalBehaviorConnectionSettingsFields` (backspace). terminalType is declared per protocol, like in the Web Vault."""
    def __init__(self, backspace: Optional[str] = None):
        self.backspace = backspace  # "127" (Delete, default) | "8" (Backspace)
        # [Do not remove] NOT processed on purpose (as of 2026-11-03):
        #   typescript_path / typescript_name / create_typescript_path / typescript_write_existing - the Gateway owns where
        #     typescript (text session) recordings are stored and blocks these arguments (it never forwards them to guacd),
        #     so a value here would be silently dropped. Use text_session_recording in pam_settings.options instead.
        # self.typescriptPath = None
        # self.typescriptName = None
        # self.createTypescriptPath = None
        # self.typescriptWriteExisting = None

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Terminal Behavior Connection Settings failed to load from invalid JSON")
        if not isinstance(data, dict): return obj

        val = data.get("backspace", None)
        if val is not None and val != "" and not isinstance(val, bool) and str(val).strip() in TERMINAL_BACKSPACE_VALUES:
            obj.backspace = str(val).strip()
        elif val is not None and val != "":
            logging.warning(f"Terminal Behavior Connection Settings: backspace must be one of {', '.join(TERMINAL_BACKSPACE_VALUES)} "
                            f"(127 = Delete, 8 = Backspace), got: {val!r} (skipped)")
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
        # [Do not remove] NOT processed on purpose (as of 2026-11-03):
        #   username / password / private_key / passphrase / public_key as connection settings - the Gateway reads credentials
        #     only from the linked user record and ignores them in connection settings. Define a pamUser and link it with
        #     administrative_credentials / launch_credentials instead.
        # self.username = None
        # self.password = None
        # self.privateKey = None
        # self.passphrase = None
        # self.publicKey = None

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Base Connection Settings failed to load from invalid JSON")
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

# RDP resize-method (KCM): "" = no dynamic resizing, "display-update", "reconnect".
RDP_RESIZE_METHODS = ("display-update", "reconnect")
RDP_RESIZE_METHOD_DEFAULT = "display-update"  # Web Vault default; used when resize_method is omitted

def parse_rdp_resize_method(value: Any) -> Optional[str]:
    """"" / "display-update" / "reconnect" (case-insensitive) -> canonical value; None if omitted or invalid (warns)."""
    if value is None:
        return None
    if isinstance(value, str):
        key = value.strip().lower()
        if key == "" or key in RDP_RESIZE_METHODS:
            return key
    logging.warning(f"ConnectionSettingsRDP: resize_method must be one of \"\" (no dynamic resizing), "
                    f"{', '.join(RDP_RESIZE_METHODS)}; got: {value!r} - using the default "
                    f"\"{RDP_RESIZE_METHOD_DEFAULT}\"")
    return None

# RDP option domains (see options-rdp-plan.md "Units and allowed values")
RDP_COLOR_DEPTHS = (8, 16, 24, 32)  # bits per pixel; guacd forces 32 while the RDP Graphics Pipeline (GFX) is enabled (default)
RDP_NORMALIZE_CLIPBOARD = ("preserve", "unix", "windows")  # unix = LF line endings, windows = CRLF
RDP_CLIENT_NAME_MAX_BYTES = 32  # NB! guacd limitation (RDP_CLIENT_HOSTNAME_SIZE in rdp/settings.h, a build-time constant)
RDP_DEFAULT_SERVER_LAYOUT = "en-us-qwerty"  # guacd GUAC_DEFAULT_KEYMAP, used for an unknown or missing layout
# KCM connection form (rdp.json) keyboard layouts; the Web Vault UI offers a subset of 17
RDP_SERVER_LAYOUTS = (
    "cs-cz-qwertz", "da-dk-qwerty", "de-ch-qwertz", "de-de-qwertz", "en-gb-qwerty", "en-us-qwerty", "es-es-qwerty",
    "es-latam-qwerty", "failsafe", "fr-be-azerty", "fr-ca-qwerty", "fr-ch-qwertz", "fr-fr-azerty", "hu-hu-qwertz",
    "it-it-qwerty", "ja-jp-qwerty", "nb-no-qwerty", "no-no-qwerty", "pl-pl-qwerty", "pt-br-qwerty", "pt-pt-qwerty",
    "ro-ro-qwerty", "sv-se-qwerty", "tr-tr-qwerty",
)

def parse_str_setting(data: dict, key: str, owner: str, hint: str = "a string") -> Optional[str]:
    """Non-empty stripped string or None; a non-string, non-empty value warns and is skipped."""
    val = data.get(key, None)
    if isinstance(val, str):
        return val.strip() or None
    if val is not None and val != "":
        logging.warning(f"{owner}: {key} must be {hint}, got: {val!r} (skipped)")
    return None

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
        driveRedirectionPath: Optional[str] = None,
        initialProgram: Optional[str] = None,
        clientName: Optional[str] = None,
        serverLayout: Optional[str] = None,
        timezone: Optional[str] = None,
        enableTouch: Optional[bool] = None,
        console: Optional[bool] = None,
        width: Optional[int] = None,
        height: Optional[int] = None,
        dpi: Optional[int] = None,
        colorDepth: Optional[int] = None,
        forceLossless: Optional[bool] = None,
        readOnly: Optional[bool] = None,
        normalizeClipboard: Optional[str] = None,
        consoleAudio: Optional[bool] = None,
        enableAudioInput: Optional[bool] = None,
        enablePrinting: Optional[bool] = None,
        printerName: Optional[str] = None,
        enableTheming: Optional[bool] = None,
        enableFontSmoothing: Optional[bool] = None,
        enableDesktopComposition: Optional[bool] = None,
        enableMenuAnimations: Optional[bool] = None,
        disableBitmapCaching: Optional[bool] = None,
        disableOffscreenCaching: Optional[bool] = None,
        disableGlyphCaching: Optional[bool] = None,
        remoteApp: Optional[str] = None,
        remoteAppDir: Optional[str] = None,
        remoteAppArgs: Optional[str] = None,
        driveRedirectionName: Optional[str] = None,
        disableDownload: Optional[bool] = None,
        disableUpload: Optional[bool] = None,
        timeout: Optional[int] = None,
        certTofu: Optional[bool] = None,
        certFingerprints: Optional[str] = None,
        disableGfx: Optional[bool] = None,
        staticChannels: Optional[str] = None,
        wol: Optional[WolConnectionSettings] = None,
        recordingFilter: Optional[RecordingFilterConnectionSettings] = None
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
        self.resizeMethod = resizeMethod  # resize-method: "" (none) | "display-update" | "reconnect"
        # Performance Properties
        self.enableWallpaper = enableWallpaper
        self.enableFullWindowDrag = enableFullWindowDrag
        # Device Redirection: "none" | "user" | "resource"
        self.driveRedirectionPath = driveRedirectionPath
        # In the Web Vault UI (RDP Basic / Display / Clipboard / Device redirection / Performance / Remote App sections)
        self.initialProgram = initialProgram  # initial-program: full path of the program to run after connecting
        self.clientName = clientName  # client-name: shown on Windows servers as %CLIENTNAME%; guacd truncates it to 32 bytes
        self.serverLayout = serverLayout  # server-layout: keyboard layout name (RDP_SERVER_LAYOUTS)
        self.timezone = timezone  # timezone: IANA name, e.g. America/New_York (free text)
        self.enableTouch = enableTouch  # enable-touch: multi-touch via the RDPEI channel
        self.console = console  # console: connect to the console (admin) session
        self.width = width  # width: pixels (> 0)
        self.height = height  # height: pixels (> 0)
        self.dpi = dpi  # dpi: effective resolution of the display (> 0)
        self.colorDepth = colorDepth  # color-depth: bits per pixel 8 | 16 | 24 | 32 (a number, like the Web Vault)
        self.forceLossless = forceLossless  # force-lossless: lossless compression only
        self.readOnly = readOnly  # read-only: no input accepted at all
        self.normalizeClipboard = normalizeClipboard  # normalize-clipboard: preserve | unix | windows
        self.consoleAudio = consoleAudio  # console-audio: audio explicitly enabled in the console session
        self.enableAudioInput = enableAudioInput  # enable-audio-input: microphone support
        self.enablePrinting = enablePrinting  # enable-printing: virtual printer
        self.printerName = printerName  # printer-name: name of the redirected printer (see the NB in load())
        self.enableTheming = enableTheming
        self.enableFontSmoothing = enableFontSmoothing
        self.enableDesktopComposition = enableDesktopComposition
        self.enableMenuAnimations = enableMenuAnimations
        self.disableBitmapCaching = disableBitmapCaching
        self.disableOffscreenCaching = disableOffscreenCaching
        self.disableGlyphCaching = disableGlyphCaching
        self.remoteApp = remoteApp  # remote-app: on Windows servers the published RemoteApp name needs the "||" prefix
        self.remoteAppDir = remoteAppDir  # remote-app-dir: working directory of the RemoteApp
        self.remoteAppArgs = remoteAppArgs  # remote-app-args: command-line arguments of the RemoteApp
        # NB! Not in the Web Vault UI yet (KCM / guacd / Gateway only; the Gateway forwards them) - deliberately NOT documented
        # in README.md until the Web Vault adds them and the other clients follow (officially enabled on all clients in sync).
        self.driveRedirectionName = driveRedirectionName  # Gateway: name of the shared drive (default KeeperShare)
        self.disableDownload = disableDownload  # Gateway drive redirection: block download
        self.disableUpload = disableUpload  # Gateway drive redirection: block upload
        self.timeout = timeout  # timeout: seconds to wait for the RDP server to respond (guacd default 10)
        self.certTofu = certTofu  # cert-tofu: FreeRDP Trust On First Use certificate policy
        self.certFingerprints = certFingerprints  # cert-fingerprints: comma separated fingerprint + hash combinations
        self.disableGfx = disableGfx  # disable-gfx: turn the RDP Graphics Pipeline off (needed for color depths below 32)
        self.staticChannels = staticChannels  # static-channels: comma separated static channel names
        self.wol = wol if isinstance(wol, WolConnectionSettings) else None  # wol-send-packet, wol-mac-addr, ...
        self.recordingFilter = recordingFilter if isinstance(recordingFilter, RecordingFilterConnectionSettings) else None
        # [Do not remove] NOT processed on purpose (as of 2026-11-03):
        #   drive_path / drive_name / create_drive_path / enable_drive (guacd drive-path, drive-name, create-drive-path,
        #     enable-drive) - the Gateway builds the drive storage itself (per user / per resource, under its own root) and blocks
        #     these arguments, so a value here would be silently dropped. Use drive_redirection_path (none / user / resource) instead.
        # self.drivePath = None
        # self.driveName = None
        # self.createDrivePath = None
        # self.enableDrive = None
        # [Do not remove] NOT processed on purpose (as of 2026-11-03):
        #   gateway_hostname / gateway_port / gateway_username / gateway_password / gateway_domain (the RD Gateway block) - not in
        #     the Web Vault, and the Gateway does not block gateway-username / gateway-password as user fields, so credentials would
        #     end up stored in the connection settings of the record. Revisit only together with the Vault and Gateway owners.
        # self.gatewayHostname = None
        # self.gatewayPort = None
        # self.gatewayUsername = None
        # self.gatewayPassword = None
        # self.gatewayDomain = None

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Connection Settings RDP failed to load from invalid JSON")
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
            obj.clipboardBufferSize = ccs.clipboardBufferSize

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

        # resize_method: "" (no dynamic resizing) | "display-update" | "reconnect"; omitted -> "display-update"
        if "disable_dynamic_resizing" in data:
            logging.warning("ConnectionSettingsRDP: disable_dynamic_resizing is no longer supported - "
                            "use resize_method (\"\" = no dynamic resizing, \"display-update\", \"reconnect\")")
        val = parse_rdp_resize_method(data.get("resize_method", None))
        obj.resizeMethod = RDP_RESIZE_METHOD_DEFAULT if val is None else val

        owner = "ConnectionSettingsRDP"
        obj.initialProgram = parse_str_setting(data, "initial_program", owner)
        val = parse_str_setting(data, "client_name", owner)
        if val:
            obj.clientName = val
            size = len(val.encode("utf-8"))
            if size > RDP_CLIENT_NAME_MAX_BYTES:
                # NB! guacd limitation (not an RDP or Keeper one): guacd truncates the client name to 32 bytes
                # (RDP_CLIENT_HOSTNAME_SIZE, a build-time constant), so the value is accepted unchanged.
                logging.warning(f"{owner}: client_name is {size} bytes - guacd truncates the RDP client name to "
                                f"{RDP_CLIENT_NAME_MAX_BYTES} bytes (a guacd limitation); written unchanged")
        val = parse_str_setting(data, "server_layout", owner)
        if val:
            if val.lower() in RDP_SERVER_LAYOUTS: obj.serverLayout = val.lower()
            else: logging.warning(f"{owner}: server_layout {val!r} is not a known layout - skipped; guacd will use its default "
                                  f"layout '{RDP_DEFAULT_SERVER_LAYOUT}' (known layouts: {', '.join(RDP_SERVER_LAYOUTS)})")
        obj.timezone = parse_str_setting(data, "timezone", owner, "a string (IANA name)")
        obj.enableTouch = utils.value_to_boolean(data.get("enable_touch", None))
        obj.console = utils.value_to_boolean(data.get("console", None))
        big = 2147483647
        obj.width = parse_int_in_range(data.get("width", None), "width", 1, big, owner)
        obj.height = parse_int_in_range(data.get("height", None), "height", 1, big, owner)
        obj.dpi = parse_int_in_range(data.get("dpi", None), "dpi", 1, big, owner)
        obj.disableGfx = utils.value_to_boolean(data.get("disable_gfx", None))
        depth = parse_int_in_range(data.get("color_depth", None), "color_depth", 1, big, owner)
        if depth is not None:
            if depth not in RDP_COLOR_DEPTHS:
                logging.warning(f"{owner}: color_depth must be one of {', '.join(str(x) for x in RDP_COLOR_DEPTHS)} (bits per pixel), got: {depth!r} (skipped)")
            else:
                obj.colorDepth = depth
                if depth != 32 and not obj.disableGfx:
                    logging.warning(f"{owner}: color_depth {depth} is ignored by guacd while the RDP Graphics Pipeline is enabled "
                                    "(the default) - it requires and uses 32 bits per pixel; set disable_gfx to apply it")
        obj.forceLossless = utils.value_to_boolean(data.get("force_lossless", None))
        obj.readOnly = utils.value_to_boolean(data.get("read_only", None))
        val = parse_str_setting(data, "normalize_clipboard", owner)
        if val:
            if val.lower() in RDP_NORMALIZE_CLIPBOARD: obj.normalizeClipboard = val.lower()
            else: logging.warning(f"{owner}: normalize_clipboard must be one of {', '.join(RDP_NORMALIZE_CLIPBOARD)}, got: {val!r} (skipped)")
        obj.consoleAudio = utils.value_to_boolean(data.get("console_audio", None))
        obj.enableAudioInput = utils.value_to_boolean(data.get("enable_audio_input", None))
        obj.enablePrinting = utils.value_to_boolean(data.get("enable_printing", None))
        # NB! printer_name uses the KCM name ON PURPOSE. As of 2026-11-03 the Web Vault writes this option as
        # "redirectedPrinterName". The Gateway forwards record keys unchanged and the guacd client only strips "-"/"_" and
        # lowercases them, so it ends up as "redirectedprintername", which matches no guacd argument (guacd expects
        # "printer-name" -> "printername"), and the Gateway has no alias for it. The Vault value is therefore ignored
        # (maps to nothing) until the Vault/Gateway side is aligned. Data keys are independent of UI labels.
        obj.printerName = parse_str_setting(data, "printer_name", owner)
        obj.enableTheming = utils.value_to_boolean(data.get("enable_theming", None))
        obj.enableFontSmoothing = utils.value_to_boolean(data.get("enable_font_smoothing", None))
        obj.enableDesktopComposition = utils.value_to_boolean(data.get("enable_desktop_composition", None))
        obj.enableMenuAnimations = utils.value_to_boolean(data.get("enable_menu_animations", None))
        obj.disableBitmapCaching = utils.value_to_boolean(data.get("disable_bitmap_caching", None))
        obj.disableOffscreenCaching = utils.value_to_boolean(data.get("disable_offscreen_caching", None))
        obj.disableGlyphCaching = utils.value_to_boolean(data.get("disable_glyph_caching", None))
        obj.remoteApp = parse_str_setting(data, "remote_app", owner)
        obj.remoteAppDir = parse_str_setting(data, "remote_app_dir", owner)
        obj.remoteAppArgs = parse_str_setting(data, "remote_app_args", owner)

        # NB! Not in the Web Vault UI yet (KCM / guacd / Gateway only; the Gateway forwards them) - deliberately NOT
        # documented in README.md until the Web Vault adds them and the other clients follow (officially enabled on all
        # clients in sync).
        obj.driveRedirectionName = parse_str_setting(data, "drive_redirection_name", owner)
        obj.disableDownload = utils.value_to_boolean(data.get("disable_download", None))
        obj.disableUpload = utils.value_to_boolean(data.get("disable_upload", None))
        obj.timeout = parse_int_in_range(data.get("timeout", None), "timeout", 1, big, owner)
        obj.certTofu = utils.value_to_boolean(data.get("cert_tofu", None))
        val = data.get("cert_fingerprints", None)
        obj.certFingerprints = ",".join(str(x).strip() for x in val if str(x).strip()) if isinstance(val, list) else parse_str_setting(data, "cert_fingerprints", owner)
        val = data.get("static_channels", None)
        obj.staticChannels = ",".join(str(x).strip() for x in val if str(x).strip()) if isinstance(val, list) else parse_str_setting(data, "static_channels", owner)
        wol = WolConnectionSettings.load(data, owner)
        if not wol.is_empty(): obj.wol = wol
        rfs = RecordingFilterConnectionSettings.load(data, touch=True)
        if not rfs.is_empty(): obj.recordingFilter = rfs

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
        if self.clipboardBufferSize is not None and type(self.clipboardBufferSize) is int:
            kvp["clipboardBufferSize"] = self.clipboardBufferSize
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

        # populated on load from resize_method ("" is written as is: no dynamic resizing)
        if isinstance(self.resizeMethod, str):
            kvp["resizeMethod"] = self.resizeMethod

        if isinstance(self.sftp, SFTPConnectionSettings):
            sftp = self.sftp.to_dict()
            if sftp:
                kvp["sftp"] = sftp

        for attr in ("enableTouch", "console", "forceLossless", "readOnly", "consoleAudio", "enableAudioInput", "enablePrinting",
                     "enableTheming", "enableFontSmoothing", "enableDesktopComposition", "enableMenuAnimations",
                     "disableBitmapCaching", "disableOffscreenCaching", "disableGlyphCaching"):
            val = getattr(self, attr)
            if val is not None and isinstance(val, bool):
                kvp[attr] = val
        for attr in ("initialProgram", "clientName", "timezone", "remoteApp", "remoteAppDir", "remoteAppArgs"):
            val = getattr(self, attr)
            if val and isinstance(val, str) and val.strip():
                kvp[attr] = val.strip()
        if self.serverLayout and isinstance(self.serverLayout, str) and self.serverLayout in RDP_SERVER_LAYOUTS:
            kvp["serverLayout"] = self.serverLayout
        for attr in ("width", "height", "dpi"):
            val = getattr(self, attr)
            if val is not None and type(val) is int and val > 0:
                kvp[attr] = val
        if self.colorDepth is not None and type(self.colorDepth) is int and self.colorDepth in RDP_COLOR_DEPTHS:
            kvp["colorDepth"] = self.colorDepth
        if self.normalizeClipboard and isinstance(self.normalizeClipboard, str) and self.normalizeClipboard in RDP_NORMALIZE_CLIPBOARD:
            kvp["normalizeClipboard"] = self.normalizeClipboard
        # NB! KCM key name on purpose: as of 2026-11-03 the Web Vault uses redirectedPrinterName instead; GW/guacd map that
        # to nothing (guacd expects printer-name) - see the dated comment in load().
        if self.printerName and isinstance(self.printerName, str) and self.printerName.strip():
            kvp["printerName"] = self.printerName.strip()

        # NB! Not in the Web Vault UI yet (see __init__) - KCM / guacd / Gateway only
        if self.driveRedirectionName and isinstance(self.driveRedirectionName, str) and self.driveRedirectionName.strip():
            kvp["driveRedirectionName"] = self.driveRedirectionName.strip()
        for attr in ("disableDownload", "disableUpload", "certTofu", "disableGfx"):
            val = getattr(self, attr)
            if val is not None and isinstance(val, bool):
                kvp[attr] = val
        if self.timeout is not None and type(self.timeout) is int and self.timeout > 0:
            kvp["timeout"] = self.timeout
        for attr in ("certFingerprints", "staticChannels"):
            val = getattr(self, attr)
            if val and isinstance(val, str) and val.strip():
                kvp[attr] = val.strip()
        if isinstance(self.wol, WolConnectionSettings):
            kvp.update(self.wol.to_dict())
        if isinstance(self.recordingFilter, RecordingFilterConnectionSettings):
            kvp.update(self.recordingFilter.to_dict())

        return kvp

    def to_record_json(self):
        dict = self.to_record_dict() or {}
        rec_json = json.dumps(dict)
        return rec_json

# field type: pamRemoteBrowserSettings
# RBI clipboard data size limits (name -> bytes), as offered by the Vault UI (ClipboardSettings.tsx).
# KCM libguac-client-http cef_main.c log levels
RBI_CEF_LOG_LEVELS = ("default", "verbose", "debug", "info", "warning", "error", "fatal", "disable")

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
        clipboardBufferSize: Optional[int] = None,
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
        audioSampleRate: Optional[int] = None,
        acceptLanguage: Optional[str] = None,
        suppressJsDialogs: Optional[bool] = None,
        readOnly: Optional[bool] = None,
        enableWebgl: Optional[bool] = None,
        disableWebauthn: Optional[bool] = None,
        timezone: Optional[str] = None,
        cefLogLevel: Optional[str] = None,
        recordingExcludeOutput: Optional[bool] = None,
        recordingExcludeMouse: Optional[bool] = None,
        recordingExcludeTouch: Optional[bool] = None
    ):
        BaseConnectionSettings.__init__(self, port, allowSupplyUser, userRecords, recordingIncludeKeys)
        ClipboardConnectionSettings.__init__(self, disableCopy, disablePaste, clipboardBufferSize)
        self.acceptLanguage = acceptLanguage  # in Web Vault (e.g. "en-US,en;q=0.9")
        self.suppressJsDialogs = suppressJsDialogs  # in Web Vault
        # NB! Not in the Web Vault UI yet (KCM / guacd only; the Gateway forwards them) - deliberately NOT documented
        # in README.md until the Web Vault adds them and the other clients follow.
        self.readOnly = readOnly
        self.enableWebgl = enableWebgl
        self.disableWebauthn = disableWebauthn
        self.timezone = timezone  # IANA name
        self.cefLogLevel = cefLogLevel  # one of RBI_CEF_LOG_LEVELS
        self.recordingExcludeOutput = recordingExcludeOutput
        self.recordingExcludeMouse = recordingExcludeMouse
        self.recordingExcludeTouch = recordingExcludeTouch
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
        except: logging.error(f"Connection Settings HTTP failed to load from invalid JSON")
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
            obj.clipboardBufferSize = ccs.clipboardBufferSize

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

        val = data.get("accept_language", None)
        if isinstance(val, str) and val.strip(): obj.acceptLanguage = val.strip()
        elif val is not None and val != "": logging.warning(f"ConnectionSettingsHTTP: accept_language must be a string, got: {val!r} (skipped)")
        obj.suppressJsDialogs = utils.value_to_boolean(data.get("suppress_js_dialogs", None))

        # Not in the Web Vault UI yet (see __init__) - KCM / guacd only
        obj.readOnly = utils.value_to_boolean(data.get("read_only", None))
        obj.enableWebgl = utils.value_to_boolean(data.get("enable_webgl", None))
        obj.disableWebauthn = utils.value_to_boolean(data.get("disable_webauthn", None))
        val = data.get("timezone", None)
        if isinstance(val, str) and val.strip(): obj.timezone = val.strip()
        elif val is not None and val != "": logging.warning(f"ConnectionSettingsHTTP: timezone must be a string (IANA name), got: {val!r} (skipped)")
        val = data.get("cef_log_level", None)
        if isinstance(val, str) and val.strip().lower() in RBI_CEF_LOG_LEVELS:
            obj.cefLogLevel = val.strip().lower()
        elif val is not None and val != "":
            logging.warning(f"ConnectionSettingsHTTP: cef_log_level must be one of {', '.join(RBI_CEF_LOG_LEVELS)}, got: {val!r} (skipped)")
        obj.recordingExcludeOutput = utils.value_to_boolean(data.get("recording_exclude_output", None))
        obj.recordingExcludeMouse = utils.value_to_boolean(data.get("recording_exclude_mouse", None))
        obj.recordingExcludeTouch = utils.value_to_boolean(data.get("recording_exclude_touch", None))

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
        if self.clipboardBufferSize is not None and type(self.clipboardBufferSize) is int:
            kvp["clipboardBufferSize"] = self.clipboardBufferSize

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
        if self.acceptLanguage and isinstance(self.acceptLanguage, str) and self.acceptLanguage.strip():
            kvp["acceptLanguage"] = self.acceptLanguage.strip()
        if self.suppressJsDialogs is not None and isinstance(self.suppressJsDialogs, bool):
            kvp["suppressJsDialogs"] = self.suppressJsDialogs

        # Not in the Web Vault UI yet (see __init__) - KCM / guacd only
        for attr, key in (("readOnly", "readOnly"), ("enableWebgl", "enableWebgl"), ("disableWebauthn", "disableWebauthn"),
                          ("recordingExcludeOutput", "recordingExcludeOutput"), ("recordingExcludeMouse", "recordingExcludeMouse"),
                          ("recordingExcludeTouch", "recordingExcludeTouch")):
            val = getattr(self, attr)
            if val is not None and isinstance(val, bool):
                kvp[key] = val
        if self.timezone and isinstance(self.timezone, str) and self.timezone.strip():
            kvp["timezone"] = self.timezone.strip()
        if self.cefLogLevel and isinstance(self.cefLogLevel, str) and self.cefLogLevel in RBI_CEF_LOG_LEVELS:
            kvp["cefLogLevel"] = self.cefLogLevel

        return kvp

    def to_record_json(self):
        dict = self.to_record_dict() or {}
        rec_json = json.dumps(dict)
        return rec_json

# VNC display / clipboard / audio option domains (see options-vnc-plan.md "Units and allowed values")
VNC_CURSORS = ("local", "remote")  # cursor rendered on the client (local) or the server (remote)
VNC_COLOR_DEPTHS = (8, 16, 24, 32)  # bits per pixel
VNC_CLIPBOARD_ENCODINGS = ("ISO8859-1", "UTF-8", "UTF-16", "CP1252", "MacRoman")
# Encodings: the Web Vault UI offers copyrect/hextile/raw/rre/tight/zrle; the guacd VNC plugin default list
# (zrle ultra copyrect hextile zlib corre rre raw) adds ultra, zlib and corre.
VNC_ENCODINGS = ("copyrect", "hextile", "raw", "rre", "tight", "zrle", "ultra", "zlib", "corre")

def parse_int_in_range(value: Any, key: str, low: int, high: int, owner: str = "Connection Settings") -> Optional[int]:
    """Whole number (int or decimal string) within [low, high]; None if unset, otherwise warns and returns None."""
    if value is None or value == "":
        return None
    num = None
    if isinstance(value, bool):
        num = None
    elif isinstance(value, int):
        num = value
    elif isinstance(value, str) and value.strip().isdecimal():
        num = int(value.strip())
    if num is not None and low <= num <= high:
        return num
    logging.warning(f"{owner}: {key} must be a whole number {low}-{high}, got: {value!r} (skipped)")
    return None

def parse_vnc_encodings(value: Any, owner: str = "ConnectionSettingsVNC") -> Optional[str]:
    """Space/comma separated string or a list of encoding names -> space separated lowercase string (guacd `encodings`)."""
    if value is None or value == "" or value == []:
        return None
    if isinstance(value, str):
        items = value.replace(",", " ").split()
    elif isinstance(value, list):
        items = [str(x).strip() for x in value if x is not None and str(x).strip()]
    else:
        logging.warning(f"{owner}: encodings must be a space separated string or a list, got: {value!r} (skipped)")
        return None
    good: List[str] = []
    bad: List[str] = []
    for item in items:
        name = item.lower()
        if name in VNC_ENCODINGS:
            if name not in good: good.append(name)
        else:
            bad.append(item)
    if bad:
        logging.warning(f"{owner}: unknown encodings skipped: {', '.join(bad)} (allowed: {', '.join(VNC_ENCODINGS)})")
    return " ".join(good) if good else None

_WOL_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$")

class WolConnectionSettings:
    """Wake-on-LAN (wol-*) guacd arguments - shared by the guacd protocols that declare them (RDP, SSH, VNC, Telnet, databases).
    NB! Not in the Web Vault UI yet (KCM / guacd only; the Gateway forwards them) - deliberately NOT documented in README.md
    until the Web Vault adds them and the other clients follow (to be officially enabled on all clients in sync)."""
    def __init__(self, wolSendPacket: Optional[bool] = None, wolMacAddr: Optional[str] = None,
                 wolBroadcastAddr: Optional[str] = None, wolUdpPort: Optional[int] = None,
                 wolWaitTime: Optional[int] = None):
        self.wolSendPacket = wolSendPacket
        self.wolMacAddr = wolMacAddr  # MAC address of the remote host, e.g. 00:11:22:33:44:55
        self.wolBroadcastAddr = wolBroadcastAddr  # guacd default 255.255.255.255
        self.wolUdpPort = wolUdpPort  # 1-65535, guacd default 9
        self.wolWaitTime = wolWaitTime  # seconds to wait after sending the packet before connecting

    def is_empty(self) -> bool:
        return all(v is None for v in vars(self).values())

    @classmethod
    def load(cls, data: Union[str, dict], owner: str = "Connection Settings"):
        import ipaddress
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"WoL Connection Settings failed to load from invalid JSON")
        if not isinstance(data, dict): return obj

        obj.wolSendPacket = utils.value_to_boolean(data.get("wol_send_packet", None))
        val = data.get("wol_mac_addr", None)
        if isinstance(val, str) and val.strip():
            if _WOL_MAC_RE.match(val.strip()): obj.wolMacAddr = val.strip()
            else: logging.warning(f"{owner}: wol_mac_addr must look like 00:11:22:33:44:55, got: {val!r} (skipped)")
        elif val is not None and val != "":
            logging.warning(f"{owner}: wol_mac_addr must be a string, got: {val!r} (skipped)")
        val = data.get("wol_broadcast_addr", None)
        if isinstance(val, str) and val.strip():
            try:
                ipaddress.ip_address(val.strip())
                obj.wolBroadcastAddr = val.strip()
            except ValueError:
                logging.warning(f"{owner}: wol_broadcast_addr must be an IP address, got: {val!r} (skipped)")
        elif val is not None and val != "":
            logging.warning(f"{owner}: wol_broadcast_addr must be a string, got: {val!r} (skipped)")
        obj.wolUdpPort = parse_int_in_range(data.get("wol_udp_port", None), "wol_udp_port", 1, 65535, owner)
        obj.wolWaitTime = parse_int_in_range(data.get("wol_wait_time", None), "wol_wait_time", 0, 2147483647, owner)
        if obj.wolSendPacket and not obj.wolMacAddr:
            logging.warning(f"{owner}: wol_send_packet is true but wol_mac_addr is missing or invalid - guacd will not send the WoL packet")
        return obj

    def to_dict(self):
        dict: Dict[str, Any] = {}
        if self.wolSendPacket is not None and isinstance(self.wolSendPacket, bool):
            dict["wolSendPacket"] = self.wolSendPacket
        if self.wolMacAddr and isinstance(self.wolMacAddr, str) and self.wolMacAddr.strip():
            dict["wolMacAddr"] = self.wolMacAddr.strip()
        if self.wolBroadcastAddr and isinstance(self.wolBroadcastAddr, str) and self.wolBroadcastAddr.strip():
            dict["wolBroadcastAddr"] = self.wolBroadcastAddr.strip()
        if self.wolUdpPort is not None and type(self.wolUdpPort) is int:
            dict["wolUdpPort"] = self.wolUdpPort
        if self.wolWaitTime is not None and type(self.wolWaitTime) is int:
            dict["wolWaitTime"] = self.wolWaitTime
        return dict

class RecordingFilterConnectionSettings:
    """Session recording filters (recording-exclude-output, recording-exclude-mouse, recording-include-clipboard) - shared by the
    guacd protocols that declare them.
    NB! Not in the Web Vault UI yet (KCM / guacd only; the Gateway forwards them) - deliberately NOT documented in README.md
    until the Web Vault adds them and the other clients follow (to be officially enabled on all clients in sync).
    recording-include-clipboard: server support unverified (not declared by the Rust guacd emulation)."""
    def __init__(self, recordingExcludeOutput: Optional[bool] = None, recordingExcludeMouse: Optional[bool] = None,
                 recordingIncludeClipboard: Optional[bool] = None, recordingExcludeTouch: Optional[bool] = None):
        self.recordingExcludeOutput = recordingExcludeOutput
        self.recordingExcludeMouse = recordingExcludeMouse
        self.recordingIncludeClipboard = recordingIncludeClipboard
        self.recordingExcludeTouch = recordingExcludeTouch  # recording-exclude-touch: declared by RDP (and RBI) only
        # [Do not remove] NOT processed on purpose (as of 2026-11-03):
        #   recording_path / recording_name / create_recording_path / recording_write_existing - the Gateway owns where session
        #     recordings are stored and blocks these arguments (it never forwards them to guacd), so a value here would be
        #     silently dropped. Turn session recording on/off with pam_settings.options (graphical_session_recording /
        #     text_session_recording) instead.
        # self.recordingPath = None
        # self.recordingName = None
        # self.createRecordingPath = None
        # self.recordingWriteExisting = None

    def is_empty(self) -> bool:
        return all(v is None for v in vars(self).values())

    @classmethod
    def load(cls, data: Union[str, dict], touch: bool = False, clipboard: bool = True):
        """touch=True also reads recording_exclude_touch (only the RDP plugin declares recording-exclude-touch);
        clipboard=False skips recording_include_clipboard (the database plugins do not declare it)."""
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Recording Filter Connection Settings failed to load from invalid JSON")
        if not isinstance(data, dict): return obj

        obj.recordingExcludeOutput = utils.value_to_boolean(data.get("recording_exclude_output", None))
        obj.recordingExcludeMouse = utils.value_to_boolean(data.get("recording_exclude_mouse", None))
        if clipboard:
            obj.recordingIncludeClipboard = utils.value_to_boolean(data.get("recording_include_clipboard", None))
        if touch:
            obj.recordingExcludeTouch = utils.value_to_boolean(data.get("recording_exclude_touch", None))
        return obj

    def to_dict(self):
        dict: Dict[str, Any] = {}
        for attr in ("recordingExcludeOutput", "recordingExcludeMouse", "recordingIncludeClipboard", "recordingExcludeTouch"):
            val = getattr(self, attr)
            if val is not None and isinstance(val, bool):
                dict[attr] = val
        return dict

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
        sftp: Optional[SFTPConnectionSettings] = None,
        disableDisplayResize: Optional[bool] = None,
        readOnly: Optional[bool] = None,
        swapRedBlue: Optional[bool] = None,
        forceLossless: Optional[bool] = None,
        cursor: Optional[str] = None,
        colorDepth: Optional[str] = None,
        compressLevel: Optional[int] = None,
        qualityLevel: Optional[int] = None,
        encodings: Optional[str] = None,
        clipboardEncoding: Optional[str] = None,
        enableAudio: Optional[bool] = None,
        audioServername: Optional[str] = None,
        disableServerInput: Optional[bool] = None,
        wol: Optional[WolConnectionSettings] = None,
        recordingFilter: Optional[RecordingFilterConnectionSettings] = None
    ):
        BaseConnectionSettings.__init__(self, port, allowSupplyUser, userRecords, recordingIncludeKeys)
        ClipboardConnectionSettings.__init__(self, disableCopy, disablePaste)
        self.destHost = destHost
        self.destPort = destPort
        self.disableDisplayResize = disableDisplayResize  # disable-display-resize (VNC only; RDP uses resize-method)
        self.sftp = sftp if isinstance(sftp, SFTPConnectionSettings) else None
        # In the Web Vault UI (VNC Display / Clipboard / Audio sections)
        self.readOnly = readOnly  # read-only: no input accepted at all
        self.swapRedBlue = swapRedBlue  # swap-red-blue: fixes wrong colors (blue shown as orange / red)
        self.forceLossless = forceLossless  # force-lossless: lossless compression only
        self.cursor = cursor  # cursor: "local" (client side, default) | "remote" (rendered on the server)
        self.colorDepth = colorDepth  # color-depth: bits per pixel "8" | "16" | "24" | "32" (string, like the Vault)
        # NB! compress-level / quality-level / encodings: KCM names are used on purpose, the Web Vault writes
        # compressionLevel / displayQuality / displayEncodings instead (see the dated comments in load())
        self.compressLevel = compressLevel  # compress-level: 0 (no compression) .. 9 (highest compression)
        self.qualityLevel = qualityLevel  # quality-level: 0 (lowest) .. 9 (best) JPEG quality for the "tight" encoding
        self.encodings = encodings  # encodings: space separated string (see VNC_ENCODINGS)
        self.clipboardEncoding = clipboardEncoding  # clipboard-encoding: one of VNC_CLIPBOARD_ENCODINGS
        self.enableAudio = enableAudio  # enable-audio: opens a second (PulseAudio) connection
        self.audioServername = audioServername  # audio-servername: PulseAudio server name (default device when omitted)
        # NB! Not in the Web Vault UI yet (KCM / guacd only; the Gateway forwards them) - deliberately NOT documented
        # in README.md until the Web Vault adds them and the other clients follow (to be officially enabled on all clients in sync).
        self.disableServerInput = disableServerInput  # disable-server-input: ask the VNC server to disable its local input devices
        self.wol = wol if isinstance(wol, WolConnectionSettings) else None  # wol-send-packet, wol-mac-addr, ...
        self.recordingFilter = recordingFilter if isinstance(recordingFilter, RecordingFilterConnectionSettings) else None

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Connection Settings VNC failed to load from invalid JSON")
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
            obj.clipboardBufferSize = ccs.clipboardBufferSize

        val = data.get("destination_host", None)
        if isinstance(val, str): obj.destHost = val
        val = data.get("destination_port", None)
        if isinstance(val, str): obj.destPort = val

        obj.disableDisplayResize = utils.value_to_boolean(data.get("disable_display_resize", None))

        sftp = data.get("sftp", None)
        if isinstance(sftp, dict): obj.sftp = SFTPConnectionSettings.load(sftp)

        owner = "ConnectionSettingsVNC"
        obj.readOnly = utils.value_to_boolean(data.get("read_only", None))
        obj.swapRedBlue = utils.value_to_boolean(data.get("swap_red_blue", None))
        obj.forceLossless = utils.value_to_boolean(data.get("force_lossless", None))
        val = data.get("cursor", None)
        if isinstance(val, str) and val.strip().lower() in VNC_CURSORS:
            obj.cursor = val.strip().lower()
        elif val is not None and val != "":
            logging.warning(f"{owner}: cursor must be one of {', '.join(VNC_CURSORS)}, got: {val!r} (skipped)")
        depth = parse_int_in_range(data.get("color_depth", None), "color_depth", 8, 32, owner)
        if depth is not None:
            if depth in VNC_COLOR_DEPTHS: obj.colorDepth = str(depth)
            else: logging.warning(f"{owner}: color_depth must be one of {', '.join(str(x) for x in VNC_COLOR_DEPTHS)} (bits per pixel), got: {depth!r} (skipped)")
        val = data.get("clipboard_encoding", None)
        if isinstance(val, str) and val.strip():
            canon = {x.lower(): x for x in VNC_CLIPBOARD_ENCODINGS}.get(val.strip().lower())
            if canon: obj.clipboardEncoding = canon
            else: logging.warning(f"{owner}: clipboard_encoding must be one of {', '.join(VNC_CLIPBOARD_ENCODINGS)}, got: {val!r} (skipped)")
        elif val is not None and val != "":
            logging.warning(f"{owner}: clipboard_encoding must be a string, got: {val!r} (skipped)")
        obj.enableAudio = utils.value_to_boolean(data.get("enable_audio", None))
        val = data.get("audio_servername", None)
        if isinstance(val, str) and val.strip(): obj.audioServername = val.strip()
        elif val is not None and val != "": logging.warning(f"{owner}: audio_servername must be a string, got: {val!r} (skipped)")

        # NB! compress_level / quality_level / encodings use the original KCM names ON PURPOSE.
        # As of 2026-11-03 the Web Vault writes this option as "compressionLevel" (number 0-9). The Gateway forwards
        # record keys unchanged and the guacd client only strips "-"/"_" and lowercases them, so it ends up as
        # "compressionlevel", which matches no guacd argument (guacd expects "compress-level" -> "compresslevel").
        # The Vault value is therefore ignored (maps to nothing) until the Vault/Gateway side is aligned.
        # Data keys are independent of UI labels, so this can be revisited without changing the UI.
        obj.compressLevel = parse_int_in_range(data.get("compress_level", None), "compress_level", 0, 9, owner)
        # NB! As of 2026-11-03 the Web Vault writes this option as "displayQuality" (number 0-9), which the Gateway/guacd
        # normalize to "displayquality" - no guacd argument matches it (guacd expects "quality-level" -> "qualitylevel").
        # The Vault value is ignored until the Vault/Gateway side is aligned.
        obj.qualityLevel = parse_int_in_range(data.get("quality_level", None), "quality_level", 0, 9, owner)
        # NB! As of 2026-11-03 the Web Vault writes this option as "displayEncodings" (array of lowercase names, the UI stores
        # one element), which becomes "displayencodings" in GW/guacd - no guacd argument matches it (guacd expects
        # "encodings", a space separated STRING, so the value type differs too). The Vault value is ignored until aligned.
        obj.encodings = parse_vnc_encodings(data.get("encodings", None), owner)

        # NB! Not in the Web Vault UI yet (KCM / guacd only; the Gateway forwards them) - deliberately NOT documented in
        # README.md until the Web Vault adds them and the other clients follow (to be officially enabled on all clients in sync).
        obj.disableServerInput = utils.value_to_boolean(data.get("disable_server_input", None))
        wol = WolConnectionSettings.load(data, owner)
        if not wol.is_empty(): obj.wol = wol
        rfs = RecordingFilterConnectionSettings.load(data)
        if not rfs.is_empty(): obj.recordingFilter = rfs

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
        if self.clipboardBufferSize is not None and type(self.clipboardBufferSize) is int:
            kvp["clipboardBufferSize"] = self.clipboardBufferSize

        if self.destHost and isinstance(self.destHost, str) and self.destHost.strip():
            kvp["destHost"] = self.destHost.strip()
        if self.destPort and isinstance(self.destPort, str) and self.destPort.strip():
            kvp["destPort"] = self.destPort.strip()
        if self.disableDisplayResize is not None and isinstance(self.disableDisplayResize, bool):
            kvp["disableDisplayResize"] = self.disableDisplayResize

        if isinstance(self.sftp, SFTPConnectionSettings):
            sftp = self.sftp.to_dict()
            if sftp:
                kvp["sftp"] = sftp

        for attr in ("readOnly", "swapRedBlue", "forceLossless", "enableAudio"):
            val = getattr(self, attr)
            if val is not None and isinstance(val, bool):
                kvp[attr] = val
        if self.cursor and isinstance(self.cursor, str) and self.cursor in VNC_CURSORS:
            kvp["cursor"] = self.cursor
        if self.colorDepth and isinstance(self.colorDepth, str) and self.colorDepth.isdecimal() and int(self.colorDepth) in VNC_COLOR_DEPTHS:
            kvp["colorDepth"] = self.colorDepth
        if self.clipboardEncoding and isinstance(self.clipboardEncoding, str) and self.clipboardEncoding in VNC_CLIPBOARD_ENCODINGS:
            kvp["clipboardEncoding"] = self.clipboardEncoding
        if self.audioServername and isinstance(self.audioServername, str) and self.audioServername.strip():
            kvp["audioServername"] = self.audioServername.strip()
        # NB! KCM key names on purpose: as of 2026-11-03 the Web Vault uses compressionLevel / displayQuality /
        # displayEncodings (array) instead; GW/guacd map those to nothing (guacd expects compress-level, quality-level,
        # encodings) - see the dated comments in load().
        if self.compressLevel is not None and type(self.compressLevel) is int and 0 <= self.compressLevel <= 9:
            kvp["compressLevel"] = self.compressLevel
        if self.qualityLevel is not None and type(self.qualityLevel) is int and 0 <= self.qualityLevel <= 9:
            kvp["qualityLevel"] = self.qualityLevel
        if self.encodings and isinstance(self.encodings, str) and self.encodings.strip():
            kvp["encodings"] = self.encodings.strip()

        # NB! Not in the Web Vault UI yet (see __init__) - KCM / guacd only
        if self.disableServerInput is not None and isinstance(self.disableServerInput, bool):
            kvp["disableServerInput"] = self.disableServerInput
        if isinstance(self.wol, WolConnectionSettings):
            kvp.update(self.wol.to_dict())
        if isinstance(self.recordingFilter, RecordingFilterConnectionSettings):
            kvp.update(self.recordingFilter.to_dict())

        return kvp

    def to_record_json(self):
        dict = self.to_record_dict() or {}
        rec_json = json.dumps(dict)
        return rec_json

# Terminal type (TERM) of the terminal protocols (SSH, Telnet): the KCM form offers this list; guacd accepts any string
# (sent unchanged as TERM, guacd default "linux"), the Web Vault is free text
TERMINAL_TYPES = ("xterm", "xterm-256color", "vt220", "vt100", "ansi", "linux")
TERMINAL_FUNC_KEYS_AND_KEYPAD = ("esc", "vt100")  # guacd func-keys-and-keypad

def parse_terminal_type(data: dict, owner: str) -> Optional[str]:
    """terminal_type: written as given; a value outside TERMINAL_TYPES only warns (guacd accepts any string)."""
    val = data.get("terminal_type", None)
    if isinstance(val, str) and val.strip():
        val = val.strip()
        if val not in TERMINAL_TYPES:
            # A target host without a terminfo entry for it shows "unknown terminal type" / misrenders full-screen programs.
            logging.warning(f"{owner}: terminal_type {val!r} is not one of {', '.join(TERMINAL_TYPES)} - written anyway "
                            "(Web Vault allows free text) but the target host may not know this terminal type")
        return val
    if val is not None and val != "":
        logging.warning(f"{owner}: terminal_type must be a string, got: {val!r} (skipped)")
    return None

class ConnectionSettingsTelnet(BaseConnectionSettings, ClipboardConnectionSettings, TerminalDisplayConnectionSettings,
                              TerminalBehaviorConnectionSettings):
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
        loginFailureRegex: Optional[str] = None,
        fontName: Optional[str] = None,
        readOnly: Optional[bool] = None,
        backspace: Optional[str] = None,
        terminalType: Optional[str] = None,
        funcKeysAndKeypad: Optional[str] = None,
        timeout: Optional[int] = None,
        wol: Optional[WolConnectionSettings] = None,
        recordingFilter: Optional[RecordingFilterConnectionSettings] = None
    ):
        BaseConnectionSettings.__init__(self, port, allowSupplyUser, userRecords, recordingIncludeKeys)
        ClipboardConnectionSettings.__init__(self, disableCopy, disablePaste)
        TerminalDisplayConnectionSettings.__init__(self, colorScheme, fontSize, scrollback, fontName, readOnly)
        TerminalBehaviorConnectionSettings.__init__(self, backspace)
        # Login prompts / results: POSIX extended regular expressions (case-insensitive) used by guacd; guacd requires
        # loginSuccessRegex and loginFailureRegex together (or neither) and ignores a single one
        self.usernameRegex = usernameRegex  # guacd default "[Ll]ogin:"
        self.passwordRegex = passwordRegex  # guacd default "[Pp]assword:"
        self.loginSuccessRegex = loginSuccessRegex
        self.loginFailureRegex = loginFailureRegex
        # In the Web Vault UI (Telnet Terminal Behavior section); per protocol like in the Vault
        self.terminalType = terminalType  # terminal-type: TERM sent to the server (guacd default "linux")
        # NB! Not in the Web Vault UI yet (KCM / guacd only; the Gateway forwards them) - deliberately NOT documented
        # in README.md until the Web Vault adds them and the other clients follow (officially enabled on all clients in sync).
        self.funcKeysAndKeypad = funcKeysAndKeypad  # func-keys-and-keypad: "esc" | "vt100"
        self.timeout = timeout  # timeout: seconds to wait for the telnet server to respond (guacd default 10)
        self.wol = wol if isinstance(wol, WolConnectionSettings) else None  # wol-send-packet, wol-mac-addr, ...
        self.recordingFilter = recordingFilter if isinstance(recordingFilter, RecordingFilterConnectionSettings) else None

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Connection Settings Telnet failed to load from invalid JSON")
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
            obj.clipboardBufferSize = ccs.clipboardBufferSize

        tcs = TerminalDisplayConnectionSettings.load(data)
        if tcs:
            obj.colorScheme = tcs.colorScheme
            obj.fontSize = tcs.fontSize
            obj.scrollback = tcs.scrollback
            obj.fontName = tcs.fontName
            obj.readOnly = tcs.readOnly

        tbs = TerminalBehaviorConnectionSettings.load(data)
        if tbs:
            obj.backspace = tbs.backspace

        val = data.get("username_regex", None)
        if isinstance(val, str): obj.usernameRegex = val
        val = data.get("password_regex", None)
        if isinstance(val, str): obj.passwordRegex = val
        val = data.get("login_success_regex", None)
        if isinstance(val, str): obj.loginSuccessRegex = val
        val = data.get("login_failure_regex", None)
        if isinstance(val, str): obj.loginFailureRegex = val

        owner = "ConnectionSettingsTelnet"
        has_success = bool(obj.loginSuccessRegex and obj.loginSuccessRegex.strip())
        has_failure = bool(obj.loginFailureRegex and obj.loginFailureRegex.strip())
        if has_success != has_failure:
            # guacd: "Both login success and login failure regexes must be provided if either is present at all"
            logging.warning(f"{owner}: only one of login_success_regex / login_failure_regex is set - guacd requires both "
                            "or neither and will ignore the single one (written unchanged)")
        obj.terminalType = parse_terminal_type(data, owner)

        # NB! Not in the Web Vault UI yet (KCM / guacd only; the Gateway forwards them) - deliberately NOT documented in
        # README.md until the Web Vault adds them and the other clients follow (officially enabled on all clients in sync).
        val = data.get("func_keys_and_keypad", None)
        if isinstance(val, str) and val.strip().lower() in TERMINAL_FUNC_KEYS_AND_KEYPAD:
            obj.funcKeysAndKeypad = val.strip().lower()
        elif val is not None and val != "":
            logging.warning(f"{owner}: func_keys_and_keypad must be one of {', '.join(TERMINAL_FUNC_KEYS_AND_KEYPAD)}, got: {val!r} (skipped)")
        obj.timeout = parse_int_in_range(data.get("timeout", None), "timeout", 1, 2147483647, owner)
        wol = WolConnectionSettings.load(data, owner)
        if not wol.is_empty(): obj.wol = wol
        rfs = RecordingFilterConnectionSettings.load(data)
        if not rfs.is_empty(): obj.recordingFilter = rfs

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
        if self.clipboardBufferSize is not None and type(self.clipboardBufferSize) is int:
            kvp["clipboardBufferSize"] = self.clipboardBufferSize

        if self.colorScheme and isinstance(self.colorScheme, str) and self.colorScheme.strip():
            kvp["colorScheme"] = self.colorScheme.strip()
        if self.fontSize and type(self.fontSize) is int and self.fontSize > 4:
            kvp["fontSize"] = str(self.fontSize)
        if self.scrollback is not None and type(self.scrollback) is int and self.scrollback > 0:
            kvp["scrollback"] = self.scrollback
        if self.fontName and isinstance(self.fontName, str) and self.fontName.strip():
            kvp["fontName"] = self.fontName.strip()
        if self.readOnly is not None and isinstance(self.readOnly, bool):
            kvp["readOnly"] = self.readOnly
        if self.backspace and isinstance(self.backspace, str) and self.backspace in TERMINAL_BACKSPACE_VALUES:
            kvp["backspace"] = self.backspace
        if self.terminalType and isinstance(self.terminalType, str) and self.terminalType.strip():
            kvp["terminalType"] = self.terminalType.strip()
        if self.usernameRegex and isinstance(self.usernameRegex, str) and self.usernameRegex.strip():
            kvp["usernameRegex"] = self.usernameRegex.strip()
        if self.passwordRegex and isinstance(self.passwordRegex, str) and self.passwordRegex.strip():
            kvp["passwordRegex"] = self.passwordRegex.strip()
        if self.loginSuccessRegex and isinstance(self.loginSuccessRegex, str) and self.loginSuccessRegex.strip():
            kvp["loginSuccessRegex"] = self.loginSuccessRegex.strip()
        if self.loginFailureRegex and isinstance(self.loginFailureRegex, str) and self.loginFailureRegex.strip():
            kvp["loginFailureRegex"] = self.loginFailureRegex.strip()

        # NB! Not in the Web Vault UI yet (see __init__) - KCM / guacd only
        if self.funcKeysAndKeypad and isinstance(self.funcKeysAndKeypad, str) and self.funcKeysAndKeypad in TERMINAL_FUNC_KEYS_AND_KEYPAD:
            kvp["funcKeysAndKeypad"] = self.funcKeysAndKeypad
        if self.timeout is not None and type(self.timeout) is int and self.timeout > 0:
            kvp["timeout"] = self.timeout
        if isinstance(self.wol, WolConnectionSettings):
            kvp.update(self.wol.to_dict())
        if isinstance(self.recordingFilter, RecordingFilterConnectionSettings):
            kvp.update(self.recordingFilter.to_dict())

        return kvp

    def to_record_json(self):
        dict = self.to_record_dict() or {}
        rec_json = json.dumps(dict)
        return rec_json

class ConnectionSettingsSSH(BaseConnectionSettings, ClipboardConnectionSettings, TerminalDisplayConnectionSettings,
                            TerminalBehaviorConnectionSettings):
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
        sftp: Optional[SFTPRootDirectorySettings] = None,
        fontName: Optional[str] = None,
        readOnly: Optional[bool] = None,
        backspace: Optional[str] = None,
        terminalType: Optional[str] = None,
        locale: Optional[str] = None,
        timezone: Optional[str] = None,
        serverAliveInterval: Optional[int] = None,
        funcKeysAndKeypad: Optional[str] = None,
        timeout: Optional[int] = None,
        wol: Optional[WolConnectionSettings] = None,
        recordingFilter: Optional[RecordingFilterConnectionSettings] = None
    ):
        BaseConnectionSettings.__init__(self, port, allowSupplyUser, userRecords, recordingIncludeKeys)
        ClipboardConnectionSettings.__init__(self, disableCopy, disablePaste)
        TerminalDisplayConnectionSettings.__init__(self, colorScheme, fontSize, scrollback, fontName, readOnly)
        TerminalBehaviorConnectionSettings.__init__(self, backspace)
        self.hostKey = hostKey
        self.command = command
        self.sftp = sftp if isinstance(sftp, SFTPRootDirectorySettings) else None
        # In the Web Vault UI (SSH Session / Environment and Terminal Behavior sections)
        self.terminalType = terminalType  # terminal-type: TERM sent in the PTY request (Web Vault: free text)
        self.locale = locale  # locale: $LANG, e.g. en_US.UTF-8
        self.timezone = timezone  # timezone: $TZ, IANA name e.g. America/New_York
        self.serverAliveInterval = serverAliveInterval  # server-alive-interval: seconds; 0 = disabled, minimum effective 2
        # NB! Not in the Web Vault UI yet (KCM / guacd only; the Gateway forwards them) - deliberately NOT documented
        # in README.md until the Web Vault adds them and the other clients follow (officially enabled on all clients in sync).
        self.funcKeysAndKeypad = funcKeysAndKeypad  # func-keys-and-keypad: "esc" | "vt100"
        self.timeout = timeout  # timeout: seconds to wait for the SSH server to respond before aborting (guacd default 10)
        self.wol = wol if isinstance(wol, WolConnectionSettings) else None  # wol-send-packet, wol-mac-addr, ...
        self.recordingFilter = recordingFilter if isinstance(recordingFilter, RecordingFilterConnectionSettings) else None
        # [Do not remove] enable_agent (guacd enable-agent) is NOT processed on purpose (as of 2026-11-03): it makes guacd
        #   forward the connection's own authentication key to the target host as an SSH agent, so anyone with access on the
        #   target can use that key onward during the session. It is not in the KCM connection form, the upstream manual or
        #   the Web Vault UI, so no client offers it; enabling it is a security decision, not a convenience option.
        #   Revisit only together with the Vault and Gateway owners.
        # self.enableAgent = None
        # [Do not remove] clipboard_encoding for SSH is NOT processed on purpose (as of 2026-11-03): the Web Vault SSH record
        #   type declares clipboardEncoding but the SSH UI never shows it, and the guacd SSH plugin has no clipboard-encoding
        #   argument (it exists for VNC only), so the guacd client would discard the key with a warning. Writing it would look
        #   configured but do nothing. Revisit if the SSH plugin or the Vault starts using it.
        # self.clipboardEncoding = None

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Connection Settings SSH failed to load from invalid JSON")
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
            obj.clipboardBufferSize = ccs.clipboardBufferSize

        tcs = TerminalDisplayConnectionSettings.load(data)
        if tcs:
            obj.colorScheme = tcs.colorScheme
            obj.fontSize = tcs.fontSize
            obj.scrollback = tcs.scrollback
            obj.fontName = tcs.fontName
            obj.readOnly = tcs.readOnly

        tbs = TerminalBehaviorConnectionSettings.load(data)
        if tbs:
            obj.backspace = tbs.backspace

        val = data.get("public_host_key", None)
        if isinstance(val, str): obj.hostKey = val
        val = data.get("command", None)
        if isinstance(val, str): obj.command = val
        sftp = data.get("sftp", None)
        if isinstance(sftp, dict): obj.sftp = SFTPRootDirectorySettings.load(sftp)

        owner = "ConnectionSettingsSSH"
        obj.terminalType = parse_terminal_type(data, owner)
        val = data.get("locale", None)
        if isinstance(val, str) and val.strip(): obj.locale = val.strip()
        elif val is not None and val != "": logging.warning(f"{owner}: locale must be a string (e.g. en_US.UTF-8), got: {val!r} (skipped)")
        val = data.get("timezone", None)
        if isinstance(val, str) and val.strip(): obj.timezone = val.strip()
        elif val is not None and val != "": logging.warning(f"{owner}: timezone must be a string (IANA name), got: {val!r} (skipped)")
        interval = parse_int_in_range(data.get("server_alive_interval", None), "server_alive_interval", 0, 2147483647, owner)
        if interval == 1:
            logging.warning(f"{owner}: server_alive_interval 1 is below the minimum of 2 seconds - stored as 2 (0 disables keepalive)")
            interval = 2
        obj.serverAliveInterval = interval

        # NB! Not in the Web Vault UI yet (KCM / guacd only; the Gateway forwards them) - deliberately NOT documented in
        # README.md until the Web Vault adds them and the other clients follow (officially enabled on all clients in sync).
        val = data.get("func_keys_and_keypad", None)
        if isinstance(val, str) and val.strip().lower() in TERMINAL_FUNC_KEYS_AND_KEYPAD:
            obj.funcKeysAndKeypad = val.strip().lower()
        elif val is not None and val != "":
            logging.warning(f"{owner}: func_keys_and_keypad must be one of {', '.join(TERMINAL_FUNC_KEYS_AND_KEYPAD)}, got: {val!r} (skipped)")
        obj.timeout = parse_int_in_range(data.get("timeout", None), "timeout", 1, 2147483647, owner)
        wol = WolConnectionSettings.load(data, owner)
        if not wol.is_empty(): obj.wol = wol
        rfs = RecordingFilterConnectionSettings.load(data)
        if not rfs.is_empty(): obj.recordingFilter = rfs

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
        if self.clipboardBufferSize is not None and type(self.clipboardBufferSize) is int:
            kvp["clipboardBufferSize"] = self.clipboardBufferSize

        if self.colorScheme and isinstance(self.colorScheme, str) and self.colorScheme.strip():
            kvp["colorScheme"] = self.colorScheme.strip()
        if self.fontSize and type(self.fontSize) is int and self.fontSize > 4:
            kvp["fontSize"] = str(self.fontSize)
        if self.scrollback is not None and type(self.scrollback) is int and self.scrollback > 0:
            kvp["scrollback"] = self.scrollback
        if self.fontName and isinstance(self.fontName, str) and self.fontName.strip():
            kvp["fontName"] = self.fontName.strip()
        if self.readOnly is not None and isinstance(self.readOnly, bool):
            kvp["readOnly"] = self.readOnly
        if self.backspace and isinstance(self.backspace, str) and self.backspace in TERMINAL_BACKSPACE_VALUES:
            kvp["backspace"] = self.backspace
        if self.terminalType and isinstance(self.terminalType, str) and self.terminalType.strip():
            kvp["terminalType"] = self.terminalType.strip()
        if self.locale and isinstance(self.locale, str) and self.locale.strip():
            kvp["locale"] = self.locale.strip()
        if self.timezone and isinstance(self.timezone, str) and self.timezone.strip():
            kvp["timezone"] = self.timezone.strip()
        if self.serverAliveInterval is not None and type(self.serverAliveInterval) is int and self.serverAliveInterval >= 0:
            kvp["serverAliveInterval"] = self.serverAliveInterval
        if self.hostKey and isinstance(self.hostKey, str) and self.hostKey.strip():
            kvp["hostKey"] = self.hostKey.strip()
        if self.command and isinstance(self.command, str) and self.command.strip():
            kvp["command"] = self.command.strip()

        if isinstance(self.sftp, SFTPRootDirectorySettings):
            srds = self.sftp.to_dict()
            if srds:
                kvp["sftp"] = srds

        # NB! Not in the Web Vault UI yet (see __init__) - KCM / guacd only
        if self.funcKeysAndKeypad and isinstance(self.funcKeysAndKeypad, str) and self.funcKeysAndKeypad in TERMINAL_FUNC_KEYS_AND_KEYPAD:
            kvp["funcKeysAndKeypad"] = self.funcKeysAndKeypad
        if self.timeout is not None and type(self.timeout) is int and self.timeout > 0:
            kvp["timeout"] = self.timeout
        if isinstance(self.wol, WolConnectionSettings):
            kvp.update(self.wol.to_dict())
        if isinstance(self.recordingFilter, RecordingFilterConnectionSettings):
            kvp.update(self.recordingFilter.to_dict())

        return kvp

    def to_record_json(self):
        dict = self.to_record_dict() or {}
        rec_json = json.dumps(dict)
        return rec_json

class ConnectionSettingsKubernetes(BaseConnectionSettings, ClipboardConnectionSettings, TerminalDisplayConnectionSettings,
                                 TerminalBehaviorConnectionSettings):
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
        clientKey: Optional[str] = None,
        useSSL: Optional[bool] = None,
        execCommand: Optional[str] = None,
        fontName: Optional[str] = None,
        readOnly: Optional[bool] = None,
        backspace: Optional[str] = None,
        disableCopy: Optional[bool] = None,
        disablePaste: Optional[bool] = None,
        terminalType: Optional[str] = None,
        funcKeysAndKeypad: Optional[str] = None,
        recordingFilter: Optional[RecordingFilterConnectionSettings] = None
    ):
        BaseConnectionSettings.__init__(self, port, allowSupplyUser, userRecords, recordingIncludeKeys)
        ClipboardConnectionSettings.__init__(self, disableCopy, disablePaste)
        TerminalDisplayConnectionSettings.__init__(self, colorScheme, fontSize, scrollback, fontName, readOnly)
        TerminalBehaviorConnectionSettings.__init__(self, backspace)
        self.ignoreCert = ignoreCert
        self.caCert = caCert
        self.namespace = namespace
        self.pod = pod
        self.container = container
        self.clientCert = clientCert
        self.clientKey = clientKey
        self.useSSL = useSSL  # use-ssl: use SSL/TLS for the connection to the Kubernetes API server
        # exec-command: command to run in the container (omitted = the default shell). KCM name on purpose, see load().
        self.execCommand = execCommand
        # NB! Not in the Web Vault UI yet (KCM / guacd only; the Gateway forwards them) - deliberately NOT documented
        # in README.md until the Web Vault adds them and the other clients follow (officially enabled on all clients in sync).
        self.terminalType = terminalType  # terminal-type: TERM sent to the container (guacd default "linux")
        self.funcKeysAndKeypad = funcKeysAndKeypad  # func-keys-and-keypad: "esc" | "vt100"
        self.recordingFilter = recordingFilter if isinstance(recordingFilter, RecordingFilterConnectionSettings) else None

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Connection Settings K8S failed to load from invalid JSON")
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
            obj.clipboardBufferSize = ccs.clipboardBufferSize

        tcs = TerminalDisplayConnectionSettings.load(data)
        if tcs:
            obj.colorScheme = tcs.colorScheme
            obj.fontSize = tcs.fontSize
            obj.scrollback = tcs.scrollback
            obj.fontName = tcs.fontName
            obj.readOnly = tcs.readOnly

        tbs = TerminalBehaviorConnectionSettings.load(data)
        if tbs:
            obj.backspace = tbs.backspace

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

        owner = "ConnectionSettingsKubernetes"
        obj.useSSL = utils.value_to_boolean(data.get("use_ssl", None))
        # NB! exec_command uses the KCM name ON PURPOSE. As of 2026-11-03 the Web Vault writes this option as "command".
        # The Gateway forwards record keys unchanged and the guacd client only strips "-"/"_" and lowercases them, so it
        # ends up as "command", which matches no guacd argument (guacd expects "exec-command" -> "execcommand"), and the
        # Gateway has no alias for it. The Vault value is therefore ignored (maps to nothing) until the Vault/Gateway side
        # is aligned. Data keys are independent of UI labels, so this can be revisited without changing the UI.
        obj.execCommand = parse_str_setting(data, "exec_command", owner)

        # NB! Not in the Web Vault UI yet (KCM / guacd only; the Gateway forwards them) - deliberately NOT documented in
        # README.md until the Web Vault adds them and the other clients follow (officially enabled on all clients in sync).
        obj.terminalType = parse_terminal_type(data, owner)
        val = data.get("func_keys_and_keypad", None)
        if isinstance(val, str) and val.strip().lower() in TERMINAL_FUNC_KEYS_AND_KEYPAD:
            obj.funcKeysAndKeypad = val.strip().lower()
        elif val is not None and val != "":
            logging.warning(f"{owner}: func_keys_and_keypad must be one of {', '.join(TERMINAL_FUNC_KEYS_AND_KEYPAD)}, got: {val!r} (skipped)")
        rfs = RecordingFilterConnectionSettings.load(data)
        if not rfs.is_empty(): obj.recordingFilter = rfs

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
        if self.disableCopy is not None and isinstance(self.disableCopy, bool):
            kvp["disableCopy"] = self.disableCopy
        if self.disablePaste is not None and isinstance(self.disablePaste, bool):
            kvp["disablePaste"] = self.disablePaste
        if self.clipboardBufferSize is not None and type(self.clipboardBufferSize) is int:
            kvp["clipboardBufferSize"] = self.clipboardBufferSize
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
        if self.useSSL is not None and isinstance(self.useSSL, bool):
            kvp["useSSL"] = self.useSSL
        # NB! KCM key name on purpose: as of 2026-11-03 the Web Vault uses "command" instead; GW/guacd map that to
        # nothing (guacd expects exec-command) - see the dated comment in load().
        if self.execCommand and isinstance(self.execCommand, str) and self.execCommand.strip():
            kvp["execCommand"] = self.execCommand.strip()
        if self.fontName and isinstance(self.fontName, str) and self.fontName.strip():
            kvp["fontName"] = self.fontName.strip()
        if self.readOnly is not None and isinstance(self.readOnly, bool):
            kvp["readOnly"] = self.readOnly
        if self.backspace and isinstance(self.backspace, str) and self.backspace in TERMINAL_BACKSPACE_VALUES:
            kvp["backspace"] = self.backspace

        # NB! Not in the Web Vault UI yet (see __init__) - KCM / guacd only
        if self.terminalType and isinstance(self.terminalType, str) and self.terminalType.strip():
            kvp["terminalType"] = self.terminalType.strip()
        if self.funcKeysAndKeypad and isinstance(self.funcKeysAndKeypad, str) and self.funcKeysAndKeypad in TERMINAL_FUNC_KEYS_AND_KEYPAD:
            kvp["funcKeysAndKeypad"] = self.funcKeysAndKeypad
        if isinstance(self.recordingFilter, RecordingFilterConnectionSettings):
            kvp.update(self.recordingFilter.to_dict())

        return kvp

    def to_record_json(self):
        dict = self.to_record_dict() or {}
        rec_json = json.dumps(dict)
        return rec_json

# Database launch options (Web Vault KeeperDB section): dbConnectionMethod and rbiSettings.sessionPersistence
DB_CONNECTION_METHODS = {"cli": "cli", "keeperdb": "keeperDB", "both": "both"}  # input (lowercase) -> record value
DB_SESSION_PERSISTENCE = ("none", "user", "resource")  # none = incognito, user = profile per user and resource, resource = shared
# sql-server TDS protocol versions offered by the KCM form (guacd plugin default "7.4")
SQL_SERVER_PROTOCOL_VERSIONS = ("7.0", "7.1", "7.2", "7.3", "7.4", "8.0")

class BaseDatabaseConnectionSettings(BaseConnectionSettings, ClipboardConnectionSettings):
    # Protocols without a guacd CLI plugin (everything except mysql, postgresql, sql-server) are KeeperDB-only: the Web Vault
    # shows them as keeperDB whatever is stored and writes dbConnectionMethod=keeperDB on save, while the Gateway reads only
    # the stored value - so the record must carry it (see load()).
    keeperDbOnly = True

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
        dbConnectionMethod: Optional[str] = None,
        sessionPersistence: Optional[str] = None
    ):
        BaseConnectionSettings.__init__(self, port, allowSupplyUser, userRecords, recordingIncludeKeys)
        ClipboardConnectionSettings.__init__(self, disableCopy, disablePaste)
        self.database = database
        self.disableCsvExport = disableCsvExport
        self.disableCsvImport = disableCsvImport
        self.dbConnectionMethod = dbConnectionMethod  # "cli" | "keeperDB" | "both" (always "keeperDB" for KeeperDB-only protocols)
        self.sessionPersistence = sessionPersistence  # "none" | "user" | "resource" -> rbiSettings.sessionPersistence (KeeperDB sessions)

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Database Connection Settings failed to load from invalid JSON")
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
            obj.clipboardBufferSize = ccs.clipboardBufferSize

        val = data.get("default_database", None)
        if isinstance(val, str): obj.database = val
        obj.disableCsvExport = utils.value_to_boolean(data.get("disable_csv_export", None))
        obj.disableCsvImport = utils.value_to_boolean(data.get("disable_csv_import", None))

        # Only a concrete protocol class applies the launch options: the CLI-capable classes call
        # BaseDatabaseConnectionSettings.load() for the common fields and apply them with their own class settings.
        if getattr(cls, "protocol", None) is not None:
            cls._apply_launch_options(obj, data)

        return obj

    @classmethod
    def _apply_launch_options(cls, obj, data: dict):
        """db_connection_method / session_persistence (Web Vault KeeperDB section), using cls.keeperDbOnly."""
        protocol = getattr(cls, "protocol", None)
        pname = protocol.value if isinstance(protocol, ConnectionProtocol) else "database"
        owner = f"Database Connection Settings ({pname})"
        raw = data.get("db_connection_method", None)
        method = DB_CONNECTION_METHODS.get(raw.strip().lower()) if isinstance(raw, str) else None
        given = raw is not None and raw != ""
        if cls.keeperDbOnly:
            # Replace on the record (import and extend alike): the Gateway needs the stored keeperDB value.
            if given and method != "keeperDB":
                logging.warning(f"{owner}: db_connection_method {raw!r} is not possible for {pname} (KeeperDB-only) - "
                                "replaced with the required 'keeperDB'")
            obj.dbConnectionMethod = "keeperDB"
        else:
            if given and method is None:
                logging.warning(f"{owner}: db_connection_method must be one of cli, keeperDB, both, got: {raw!r} (skipped)")
            obj.dbConnectionMethod = method
        raw = data.get("session_persistence", None)
        if isinstance(raw, str) and raw.strip().lower() in DB_SESSION_PERSISTENCE:
            obj.sessionPersistence = raw.strip().lower()
            if obj.dbConnectionMethod in (None, "cli"):
                logging.warning(f"{owner}: session_persistence only applies to KeeperDB sessions (db_connection_method keeperDB or both) "
                                "- it has no effect with cli")
        elif raw is not None and raw != "":
            logging.warning(f"{owner}: session_persistence must be one of {', '.join(DB_SESSION_PERSISTENCE)}, got: {raw!r} (skipped)")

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
        if self.clipboardBufferSize is not None and type(self.clipboardBufferSize) is int:
            kvp["clipboardBufferSize"] = self.clipboardBufferSize
        if self.disableCsvExport is not None and isinstance(self.disableCsvExport, bool):
            kvp["disableCsvExport"] = self.disableCsvExport
        if self.disableCsvImport is not None and isinstance(self.disableCsvImport, bool):
            kvp["disableCsvImport"] = self.disableCsvImport
        if self.database and isinstance(self.database, str) and self.database.strip():
            kvp["database"] = self.database.strip()
        if self.dbConnectionMethod in ("cli", "keeperDB", "both"):
            kvp["dbConnectionMethod"] = self.dbConnectionMethod
        if self.sessionPersistence in DB_SESSION_PERSISTENCE:
            kvp["rbiSettings"] = {"sessionPersistence": self.sessionPersistence}

        return kvp

    def to_record_json(self):
        dict = self.to_record_dict() or {}
        rec_json = json.dumps(dict)
        return rec_json

class CliCapableDatabaseConnectionSettings(BaseDatabaseConnectionSettings, TerminalDisplayConnectionSettings):
    """mysql/postgresql/sql-server: CLI-capable DB protocols with terminal display (mirrors WV)."""
    keeperDbOnly = False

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
        fontName: Optional[str] = None,
        readOnly: Optional[bool] = None,
        dbConnectionMethod: Optional[str] = None,
        sessionPersistence: Optional[str] = None,
        wol: Optional[WolConnectionSettings] = None,
        recordingFilter: Optional[RecordingFilterConnectionSettings] = None
    ):
        BaseDatabaseConnectionSettings.__init__(
            self, port, allowSupplyUser, userRecords, recordingIncludeKeys,
            disableCopy, disablePaste, database, disableCsvExport, disableCsvImport,
            dbConnectionMethod, sessionPersistence)
        TerminalDisplayConnectionSettings.__init__(self, colorScheme, fontSize, scrollback, fontName, readOnly)
        # NB! Not in the Web Vault UI yet (KCM / guacd only; the Gateway forwards them) - deliberately NOT documented
        # in README.md until the Web Vault adds them and the other clients follow (officially enabled on all clients in sync).
        self.wol = wol if isinstance(wol, WolConnectionSettings) else None  # wol-send-packet, wol-mac-addr, ..., wol-udp-port
        self.recordingFilter = recordingFilter if isinstance(recordingFilter, RecordingFilterConnectionSettings) else None

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"CLI-capable Database Connection Settings failed to load from invalid JSON")
        if not isinstance(data, dict): return obj

        bdcs = BaseDatabaseConnectionSettings.load(data)
        if bdcs:
            obj.port = bdcs.port
            obj.allowSupplyUser = bdcs.allowSupplyUser
            obj.userRecords = bdcs.userRecords
            obj.recordingIncludeKeys = bdcs.recordingIncludeKeys
            obj.disableCopy = bdcs.disableCopy
            obj.disablePaste = bdcs.disablePaste
            obj.clipboardBufferSize = bdcs.clipboardBufferSize
            obj.database = bdcs.database
            obj.disableCsvExport = bdcs.disableCsvExport
            obj.disableCsvImport = bdcs.disableCsvImport
            obj.launch_credentials = getattr(bdcs, "launch_credentials", None)
            obj.launchRecordUid = getattr(bdcs, "launchRecordUid", None)
        cls._apply_launch_options(obj, data)

        tcs = TerminalDisplayConnectionSettings.load(data)
        if tcs:
            obj.colorScheme = tcs.colorScheme
            obj.fontSize = tcs.fontSize
            obj.scrollback = tcs.scrollback
            obj.fontName = tcs.fontName
            obj.readOnly = tcs.readOnly

        # NB! Not in the Web Vault UI yet (see __init__) - KCM / guacd only
        pr = getattr(cls, "protocol", None)
        owner = f"Database Connection Settings ({pr.value if isinstance(pr, ConnectionProtocol) else 'database'})"
        wol = WolConnectionSettings.load(data, owner)
        if not wol.is_empty(): obj.wol = wol
        rfs = RecordingFilterConnectionSettings.load(data, clipboard=False)  # recording-include-clipboard: not a database plugin arg
        if not rfs.is_empty(): obj.recordingFilter = rfs

        return obj

    def _apply_terminal_display_to_record_dict(self, kvp: Dict[str, Any]):
        if self.colorScheme and isinstance(self.colorScheme, str) and self.colorScheme.strip():
            kvp["colorScheme"] = self.colorScheme.strip()
        if self.fontSize and type(self.fontSize) is int and self.fontSize > 4:
            kvp["fontSize"] = str(self.fontSize)
        if self.scrollback is not None and type(self.scrollback) is int and self.scrollback > 0:
            kvp["scrollback"] = self.scrollback
        if self.fontName and isinstance(self.fontName, str) and self.fontName.strip():
            kvp["fontName"] = self.fontName.strip()
        if self.readOnly is not None and isinstance(self.readOnly, bool):
            kvp["readOnly"] = self.readOnly

    def to_record_dict(self):
        kvp = super().to_record_dict()
        self._apply_terminal_display_to_record_dict(kvp)
        # NB! Not in the Web Vault UI yet (see __init__) - KCM / guacd only
        if isinstance(self.wol, WolConnectionSettings):
            kvp.update(self.wol.to_dict())
        if isinstance(self.recordingFilter, RecordingFilterConnectionSettings):
            kvp.update(self.recordingFilter.to_dict())
        return kvp

class ConnectionSettingsSqlServer(CliCapableDatabaseConnectionSettings):
    protocol = ConnectionProtocol.SQLSERVER

    def __init__(self, *args, protocolVersion: Optional[str] = None, forceEncryption: Optional[bool] = None,
                 disableCertHostnameVerification: Optional[bool] = None, caCertificate: Optional[str] = None, **kwargs):
        super().__init__(*args, **kwargs)
        # NB! Not in the Web Vault UI yet (KCM / guacd only; the Gateway forwards them) - deliberately NOT documented
        # in README.md until the Web Vault adds them and the other clients follow (officially enabled on all clients in sync).
        self.protocolVersion = protocolVersion  # protocol-version: TDS version, one of SQL_SERVER_PROTOCOL_VERSIONS (default 7.4)
        self.forceEncryption = forceEncryption  # force-encryption: require an encrypted connection
        self.disableCertHostnameVerification = disableCertHostnameVerification  # disable-cert-hostname-verification
        self.caCertificate = caCertificate  # ca-certificate: PEM CA certificate (multi-line)

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = super().load(data)
        try: data = json.loads(data) if isinstance(data, str) else data
        except: return obj
        if not isinstance(obj, cls) or not isinstance(data, dict): return obj

        owner = "Database Connection Settings (sql-server)"
        val = data.get("protocol_version", None)
        if val is not None and val != "":
            ver = str(val).strip()
            if ver.isdecimal(): ver += ".0"
            if ver in SQL_SERVER_PROTOCOL_VERSIONS: obj.protocolVersion = ver
            else: logging.warning(f"{owner}: protocol_version must be one of {', '.join(SQL_SERVER_PROTOCOL_VERSIONS)}, got: {val!r} (skipped)")
        obj.forceEncryption = utils.value_to_boolean(data.get("force_encryption", None))
        obj.disableCertHostnameVerification = utils.value_to_boolean(data.get("disable_cert_hostname_verification", None))
        obj.caCertificate = multiline_to_str(parse_multiline(data, "ca_certificate", "Error parsing ca_certificate"))
        return obj

    def to_record_dict(self):
        d = super().to_record_dict()
        d["protocol"] = ConnectionProtocol.SQLSERVER.value  # pylint: disable=E1101
        # NB! Not in the Web Vault UI yet (see __init__) - KCM / guacd only
        if self.protocolVersion and self.protocolVersion in SQL_SERVER_PROTOCOL_VERSIONS:
            d["protocolVersion"] = self.protocolVersion
        if self.forceEncryption is not None and isinstance(self.forceEncryption, bool):
            d["forceEncryption"] = self.forceEncryption
        if self.disableCertHostnameVerification is not None and isinstance(self.disableCertHostnameVerification, bool):
            d["disableCertHostnameVerification"] = self.disableCertHostnameVerification
        if self.caCertificate and isinstance(self.caCertificate, str) and self.caCertificate.strip():
            d["caCertificate"] = self.caCertificate.strip()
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
    def __init__(
        self,
        port: Optional[str] = None,
        reusePort: Optional[bool] = None,
        useSpecifiedLocalPort: Optional[bool] = None,
        localPort: Optional[str] = None,
        allowKeeperDBProxy: Optional[bool] = None,
        allowKeeperRDPProxy: Optional[bool] = None,
        allowKeeperSSHProxy: Optional[bool] = None,
    ):
        self.port = port  # Override Port from host
        self.reusePort = reusePort  # Attempt to use the last connected port if available
        self.useSpecifiedLocalPort = useSpecifiedLocalPort  # Vault only: use localPort (off = generate local port)
        self.localPort = localPort  # Vault only: local port number (string of digits)
        # Keeper proxy gates (Gateway reads them); each applies to a set of protocols only
        self.allowKeeperDBProxy = allowKeeperDBProxy  # KeeperDB Proxy: databases (see port_forward_validation.KEEPER_DB_PROXY_PROTOCOLS)
        self.allowKeeperRDPProxy = allowKeeperRDPProxy  # KeeperRDP Proxy: RDP
        self.allowKeeperSSHProxy = allowKeeperSSHProxy  # KeeperSSH Proxy: SSH

    @classmethod
    def load(cls, data: Union[str, dict]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"Port Forward Settings failed to load from invalid JSON")
        if not isinstance(data, dict): return obj

        obj.port = data.get("port", None)
        obj.reusePort = utils.value_to_boolean(data.get("reuse_port", None))
        obj.useSpecifiedLocalPort = utils.value_to_boolean(data.get("use_specified_local_port", None))
        local_port = data.get("local_port", None)
        if isinstance(local_port, int) and not isinstance(local_port, bool):
            local_port = str(local_port)
        obj.localPort = local_port if isinstance(local_port, str) and local_port.strip() else None
        obj.allowKeeperDBProxy = utils.value_to_boolean(data.get("allow_keeper_db_proxy", None))
        obj.allowKeeperRDPProxy = utils.value_to_boolean(data.get("allow_keeper_rdp_proxy", None))
        obj.allowKeeperSSHProxy = utils.value_to_boolean(data.get("allow_keeper_ssh_proxy", None))
        return obj

    def to_record_dict(self):
        dict = {}
        if self.port and isinstance(self.port, str) and self.port.strip():
            dict["port"] = self.port.strip()
        if self.reusePort is not None and isinstance(self.reusePort, bool):
            dict["reusePort"] = self.reusePort
        if self.useSpecifiedLocalPort is not None and isinstance(self.useSpecifiedLocalPort, bool):
            dict["useSpecifiedLocalPort"] = self.useSpecifiedLocalPort
        if self.localPort and isinstance(self.localPort, str) and self.localPort.strip():
            dict["localPort"] = self.localPort.strip()
        # Keeper proxy gates live in portForward only (never in the legacy connection section)
        if self.allowKeeperDBProxy is not None and isinstance(self.allowKeeperDBProxy, bool):
            dict["allowKeeperDBProxy"] = self.allowKeeperDBProxy
        if self.allowKeeperRDPProxy is not None and isinstance(self.allowKeeperRDPProxy, bool):
            dict["allowKeeperRDPProxy"] = self.allowKeeperRDPProxy
        if self.allowKeeperSSHProxy is not None and isinstance(self.allowKeeperSSHProxy, bool):
            dict["allowKeeperSSHProxy"] = self.allowKeeperSSHProxy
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
        ai_settings: Optional[DagAiSettingsObject] = None,
    ):
        self.options = options
        self.connection = connection
        self.workflow = workflow  # not on record nor in DAG; applied via Krouter
        # KeeperAI risk-level settings (ai_settings DAG edge). The Web Vault RBI modal has a KeeperAI tab and
        # `pam connection ai` already supports pamRemoteBrowser. Needs: PAM configuration ai_threat_detection on,
        # graphical session recording on and recording_include_keys on (otherwise AI does not run).
        self.ai_settings = ai_settings
        # NOT SUPPORTED (known gap, kept for future coders): `jit_settings` for pamRemoteBrowser. The Web Vault has no
        # UI for it yet (its pamRemoteBrowser modal has no JIT tab; the JIT tab exists only for pamCloudResource) and
        # the Gateway does not support JIT for pamRemoteBrowser. Do not enable until the Web Vault offers it and the
        # Gateway supports it; then it must be enabled on all clients in sync (README + examples).
        # self.jit_settings: Optional[DagJitSettingsObject] = None

    @classmethod
    def load(cls, data: Optional[Union[str, dict]]):
        obj = cls()
        try: data = json.loads(data) if isinstance(data, str) else data
        except: logging.error(f"PAM RBI Settings field failed to load from invalid JSON")
        if not isinstance(data, dict): return obj

        options_dict = data.get("options", {}) or {}
        options = DagSettingsObject.load(options_dict)
        if not is_empty_instance(options):
            obj.options = options
        if isinstance(options_dict, dict):
            workflow_value = options_dict.get("workflow")
            if workflow_value is not None:
                obj.workflow = PamWorkflowOptions.load(workflow_value)
            ai_value = options_dict.get("ai_settings", None)
            if ai_value is not None:
                ai_settings = DagAiSettingsObject.load(ai_value)
                if ai_settings:
                    obj.ai_settings = ai_settings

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
        self.sftp_warnings: List[str] = []  # import-time only, logged by validate_record
        # pam_settings.connection.rotate_creds_on_session_termination: DAG resource meta `rotateOnTermination`
        # (NOT a connection record field). Rotates the LAUNCH credentials when the session ends; machine/database/
        # directory only (never RBI). None = not given (leave as is).
        self.rotate_on_termination: Optional[bool] = None

    def effective_rotate_on_termination(self) -> Optional[bool]:
        """Value to write to the DAG, or None when it must not be written.

        Mirrors the Web Vault: the checkbox lives on the Connection tab (needs a connection protocol) and is disabled
        while "create ephemeral account" is on (the launch credential is then a temporary account).
        """
        if self.rotate_on_termination is None:
            return None
        if not self.connection or not getattr(self.connection, "protocol", None):
            return None
        if self.jit_settings and self.jit_settings.create_ephemeral:
            return None
        return self.rotate_on_termination

    def dag_flag_warnings(self) -> List[str]:
        """Import-time warnings for the DAG-only flags of a machine/database/directory (logged by validate_record)."""
        msgs: List[str] = []
        if self.rotate_on_termination is not None:
            if not self.connection or not getattr(self.connection, "protocol", None):
                msgs.append("rotate_creds_on_session_termination needs pam_settings.connection with a protocol - ignored")
            elif self.jit_settings and self.jit_settings.create_ephemeral:
                msgs.append("rotate_creds_on_session_termination is ignored while jit_settings.create_ephemeral is on "
                            "(the Web Vault disables it for ephemeral launch accounts)")
            elif not getattr(self.connection, "launch_credentials", None):
                msgs.append("rotate_creds_on_session_termination rotates the LAUNCH credentials but no "
                            "launch_credentials are configured - it will have no effect until one is set")
        return msgs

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
        except: logging.error(f"PAM Settings Field failed to load from invalid JSON")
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
        if isinstance(cdata, dict):
            obj.sftp_warnings = sftp_import_warnings(cdata)
            # DAG-only flag that the Vault shows on the Connection tab (not a connection record field)
            obj.rotate_on_termination = utils.value_to_boolean(cdata.get("rotate_creds_on_session_termination", None))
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
        elif name not in ("sftpResource", "sftpResourceUid", "sftpUser", "sftpUserUid"):
            # a known name on a record without an sftp section is not a problem (the value stays empty)
            who = getattr(obj, "title", None) or getattr(obj, "login", None) or "(untitled)"
            logging.debug(f'''"{who}": unknown sftp attribute "{name}" (skipped)''')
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
            # KeeperAI applies to RBI too (Web Vault RBI modal KeeperAI tab; `pam connection ai` supports
            # pamRemoteBrowser). JIT does NOT apply to pamRemoteBrowser (no Web Vault UI yet, see
            # PamRemoteBrowserSettings) - it is simply never read for RBI.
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
            # KeeperAI applies to RBI too; JIT never does (see above)
            if opts.ai_threat_detection and opts.ai_threat_detection.value in ("on", "off"):
                args["ai_enabled"] = choices[opts.ai_threat_detection.value]
            if opts.ai_terminate_session_on_detection and opts.ai_terminate_session_on_detection.value in ("on", "off"):
                args["ai_session_terminate"] = choices[opts.ai_terminate_session_on_detection.value]

    # DAG resource meta flags that live outside pam_settings.options (set_resource_allowed format only).
    # Machine/database/directory only: never RBI (no launch credential to rotate, no JIT/services), never users.
    if not enable and not isinstance(obj, (PamRemoteBrowserObject, PamUserObject, LoginUserObject)):
        ps = getattr(obj, "pam_settings", None)
        if ps:
            rot = ps.effective_rotate_on_termination()
            if rot is not None:
                args["rotate_on_termination"] = rot
            jit = ps.jit_settings
            if jit and jit.default_elevation_time_ms is not None and is_jit_elevation_active(jit):
                args["default_elevation_time"] = jit.default_elevation_time_ms  # ms, plaintext meta edge (KC-1568: only with elevation on)
            upd = ps.options.update_services if ps.options else None
            if upd and upd.value in ("on", "off"):
                args["update_services"] = choices[upd.value]

    return args

def _admin_uids(objs, name) -> list:
    """UIDs (in order, unique) of the records whose title is ``name``; when none has that title, of those whose login is."""
    by_title, by_login = [], []
    for obj in objs or []:
        uid = getattr(obj, "uid", "") or ""
        if not uid:  # cannot resolve to an empty UID
            logging.debug(f"""Unable to resolve domain admin creds from rec without UID - "{getattr(obj, 'title', '')}" (skipped)""")
            continue
        if getattr(obj, "title", "") == name:
            by_title.append(uid)
        elif getattr(obj, "login", "") == name:
            by_login.append(uid)
    return list(dict.fromkeys(by_title or by_login))


def resolve_domain_admin(pce, users, where="the global users[] list", resources=None):
    """Resolve ``dom_administrative_credential`` (title or login of a pamUser) to ``pce.admin_credential_ref``.

    Search order (the first step that finds anything wins):
      1. ``users`` - the global users[] list (extend: the pamUser records of the project folders)
      2. ``"Resource.User"`` - a user of the resource with that title (a dot may also be part of a title, every
         split is tried); the way to pick one of many users named ``admin`` / ``root`` on different resources
      3. users nested under a pamDirectory resource
      4. users nested under any other resource
    Steps 2-4 need ``resources`` (the import JSON objects); a missing or ambiguous match is reported as a warning."""
    if not (pce and hasattr(pce, "dom_administrative_credential") and pce.dom_administrative_credential and
            hasattr(pce, "admin_credential_ref")):
        return
    dac = pce.dom_administrative_credential
    users = users if isinstance(users, list) else []
    resources = [r for r in (resources or []) if isinstance(getattr(r, "users", None), list)]

    def dotted():
        found = []
        for i, ch in enumerate(dac):
            if ch == "." and 0 < i < len(dac) - 1:
                for res in resources:
                    if getattr(res, "title", "") == dac[:i]:
                        found += _admin_uids(res.users, dac[i + 1:])
        return list(dict.fromkeys(found))

    def nested(directory: bool):
        objs = [u for r in resources if (getattr(r, "type", "") == "pamDirectory") == directory for u in r.users]
        return _admin_uids(objs, dac)

    steps = [(where, lambda: _admin_uids(users, dac))]
    if resources:
        steps += [('a "Resource.User" reference', dotted), ("the users of a pamDirectory", lambda: nested(True)),
                  ("the users of a resource", lambda: nested(False))]
    found, source = [], ""
    for source, step in steps:
        found = step()
        if found:
            break
    logging.debug(f"{len(found)} matches while resolving domain admin creds for '{dac}' ")
    if not found:
        searched = where + (" or under its resources" if resources else "")
        logging.warning(f'PAM Configuration: dom_administrative_credential "{dac}" does not match the title or login of '
                        f'any pamUser in {searched} - the domain administrator credential will NOT be set on the PAM '
                        'Configuration' + ('; to pick one of several users with the same name use "Resource.User"'
                                           if resources else ''))
        return
    if len(found) > 1:
        logging.warning(f'PAM Configuration: dom_administrative_credential "{dac}" matches {len(found)} pamUser '
                        f'records in {source} - using the first one; use "Resource.User" or a unique title')
    pce.admin_credential_ref = found[0]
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