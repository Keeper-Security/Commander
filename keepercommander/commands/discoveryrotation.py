#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Secrets Manager
# Copyright 2023 Keeper Security Inc.
# Contact: sm@keepersecurity.com
#
import argparse
import fnmatch
import itertools
import json
import logging
import os.path
import re
import time
from datetime import datetime
from urllib.parse import urlparse, urlunparse
from typing import Any

import requests
from keeper_secrets_manager_core.utils import url_safe_str_to_bytes

from .base import (Command, GroupCommand, user_choice, dump_report_data, report_output_parser,
                   json_output_parser, field_to_title, toggle_pam_legacy_commands)
from .ksm import KSMCommand
from .pam import gateway_helper, router_helper
from .pam.recording_commands import PAMGetRecordingsForUsersCommand, PAMDownloadRecordingsCommand
from .pam.pam_profile import PAMProfileCommand
from .pam.config_facades import PamConfigurationRecordFacade
from .pam.vault_target import (
    format_pam_folder_display, resolve_pam_folder_uid, is_nested_share_folder,
    resolve_pam_record, record_exists_in_vault, collect_pam_folder_uids,
    get_vault_record_title_type, find_pam_records_by_search,
    resolve_pam_config_folder_info, pam_folder_json_payload, place_record_in_folder,
    create_pam_configuration_in_folder, update_pam_record, records_in_folder,
    reload_pam_record_if_nsf_updated,
)
from .pam.config_helper import configuration_controller_get, \
    pam_configurations_get_all, pam_configuration_remove, \
    record_rotation_get, \
    pam_decrypt_configuration_data

from .pam.pam_dto import (
    GatewayActionGatewayInfo,
    GatewayActionRotate,
    GatewayActionRotateInputs, GatewayAction, GatewayActionJobInfoInputs,
    GatewayActionJobInfo,
    GatewayActionJobCancel)

from .pam.router_helper import router_send_action_to_gateway, print_router_response, \
    router_get_connected_gateways, router_set_record_rotation_information, router_get_rotation_schedules, \
    get_router_url, RouterResponseError
from .record_edit import RecordEditMixin
from .helpers.timeout import parse_timeout
from .email_commands import find_email_config_record, load_email_config_from_record, update_oauth_tokens_in_record
from .enterprise_common import EnterpriseCommand
from ..email_service import EmailSender, build_onboarding_email
from .tunnel.port_forward.TunnelGraph import TunnelDAG, get_vertex_content
from .tunnel.port_forward.tunnel_helpers import get_config_uid, get_keeper_tokens
from .. import api, utils, vault_extensions, crypto, vault, record_management, attachment, record_facades
from ..recordv3 import RecordV3
from ..display import bcolors
from ..error import CommandError, KeeperApiError
from ..params import KeeperParams, LAST_RECORD_UID
from ..proto import pam_pb2, router_pb2, record_pb2, APIRequest_pb2
from ..subfolder import try_resolve_path, BaseFolderNode
from ..vault import TypedField
from ..discovery_common.record_link import RecordLink
from .discover.job_start import PAMGatewayActionDiscoverJobStartCommand
from .discover.job_status import PAMGatewayActionDiscoverJobStatusCommand
from .discover.job_remove import PAMGatewayActionDiscoverJobRemoveCommand
from .discover.result_process import PAMGatewayActionDiscoverResultProcessCommand
from .discover.rule_add import PAMGatewayActionDiscoverRuleAddCommand
from .discover.rule_list import PAMGatewayActionDiscoverRuleListCommand
from .discover.rule_remove import PAMGatewayActionDiscoverRuleRemoveCommand
from .discover.rule_update import PAMGatewayActionDiscoverRuleUpdateCommand
from .pam_debug.dump import PAMDebugDumpCommand
from .pam_debug.gateway import PAMDebugGatewayCommand
from .pam_debug.graph import PAMDebugGraphCommand
from .pam_debug.info import PAMDebugInfoCommand
from .pam_debug.krouter import PAMDebugKRouterCommand
from .pam_debug.rotation_setting import PAMDebugRotationSettingsCommand
from .pam_debug.vertex import PAMDebugVertexCommand
from .pam.cnapp_commands import PAMCnappCommand
from .pam_import.commands import PAMProjectCommand
from keepercommander.commands.pam_cloud.pam_privileged_access import PAMPrivilegedAccessCommand
from keepercommander.commands.pam_cloud.pam_cloud_credentials import PAMCloudCommand
from .pam_launch.launch import PAMLaunchCommand
from .workflow import PAMWorkflowCommand
from .pam_service.list import PAMActionServiceListCommand
from .pam_service.add import PAMActionServiceAddCommand
from .pam_service.remove import PAMActionServiceRemoveCommand
from .pam_service.enable import PAMActionServiceEnableCommand
from .pam_service.disable import PAMActionServiceDisableCommand
from .pam_service.map import PAMActionUserServiceMapCommand
from .pam_saas.set import PAMActionSaasSetCommand
from .pam_saas.user import PAMActionSaasUserCommand
from .pam_saas.remove import PAMActionSaasRemoveCommand
from .pam_saas.config import PAMActionSaasConfigCommand
from .pam_saas.update import PAMActionSaasUpdateCommand
from .tunnel_and_connections import PAMTunnelCommand, PAMConnectionCommand, PAMRbiCommand, PAMSplitCommand
from .universalsecretsync import (
    PAMUniversalSyncConfigCommand,
    PAMUniversalSyncRunCommand
)
from ..discovery_common.types import UserAcl, UserAclRotationSettings
from ..vault import TypedRecord

# These characters are based on the Vault
PAM_DEFAULT_SPECIAL_CHAR = '''!@#$%^?();',.=+[]<>{}-_/\\*&:"`~|'''


def validate_cron_field(field, min_val, max_val, allow_nth_weekday=None):
    if allow_nth_weekday is None:
        allow_nth_weekday = (max_val == 7)
    # Accept Quartz nth-weekday (DOW#1..5) for day-of-week fields.
    nth_weekday_match = re.fullmatch(r'(\d+)#([1-5])', field)
    if nth_weekday_match:
        if not allow_nth_weekday:
            return False
        return min_val <= int(nth_weekday_match.group(1)) <= max_val

    # Accept *, single number, range, step (*, start, or range), list, and L/LW suffix.
    pattern = r'^(\*|\d+L?|L[W]?|\d+-\d+|\*/\d+|\d+/\d+|\d+(,\d+)*|\d+-\d+/\d+)$'
    if not re.fullmatch(pattern, field):
        return False

    def is_valid_number(n):
        n_stripped = n.rstrip('LW')
        return n_stripped and n_stripped.isdigit() and min_val <= int(n_stripped) <= max_val

    if '/' in field:
        base, step = field.split('/', 1)
        if not step.isdigit() or int(step) <= 0:
            return False
        field = base

    parts = re.split(r'[,\-]', field)
    return all(part == '*' or part in ('L', 'LW') or is_valid_number(part) for part in parts if part != '*')


def validate_cron_expression(expr, for_rotation=False):
    parts = expr.strip().split()

    # All internal docs, MRD etc. specify that rotation schedule is using CRON format
    # but actually back-end don't accept all valid standard CRON and uses unspecified custom CRON format
    if for_rotation is True:
        if len(parts) not in (6, 7):
            return False, f"CRON: Rotation schedules require all 6 or 7 Quartz fields, got {len(parts)}, parts incl. seconds - ex. Daily at 04:00:00 cron: 0 0 4 * * ? got {len(parts)} parts"
        if len(parts) == 7:
            # Optional Quartz year field (the Web Vault and KeeperApp accept 1970-2099): checked here, then the
            # generic 6-field checks below
            if not validate_cron_field(parts.pop(), 1970, 2099):
                return False, "CRON: Invalid year field"
        if not (parts[3] == '?' or parts[5] == "?"):
            logging.warning(
                "CRON: Rotation schedule CRON format - must use ? character in one of these fields: day-of-week, day-of-month")
        parts[3] = '*' if parts[3] == '?' else parts[3]
        parts[5] = '*' if parts[5] == '?' else parts[5]
        logging.debug(
            "WARNING! Validating CRON expression for rotation - if you get 500 type errors make sure to validate your CRON using web vault UI")

    if len(parts) not in [5, 6]:
        return False, f"CRON: Expected 5 or 6 fields, got {len(parts)}"

    if len(parts) == 6:
        seconds, minute, hour, dom, month, dow = parts
        if not validate_cron_field(seconds, 0, 59):
            return False, "CRON: Invalid seconds field"
    else:
        minute, hour, dom, month, dow = parts

    validators = [
        (minute, 0, 59, "minute"),
        (hour, 0, 23, "hour"),
        (dom, 1, 31, "day of month"),
        (month, 1, 12, "month"),
        (dow, 0, 7, "day of week")
    ]

    for field, min_val, max_val, name in validators:
        if not validate_cron_field(field, min_val, max_val):
            return False, f"CRON: Invalid {name} field"

    return True, "Valid cron expression"


def parse_schedule_data(kwargs):
    schedule_json_data = kwargs.get('schedule_json_data')
    schedule_cron_data = kwargs.get('schedule_cron_data')
    schedule_on_demand = kwargs.get('on_demand') is True
    schedule_data = None  # type: list | None
    if isinstance(schedule_json_data, str):
        schedule_json_data = [schedule_json_data]
    if isinstance(schedule_json_data, list):
        schedule_data = [json.loads(x) for x in schedule_json_data]
    else:
        # Programmatic callers may pass a bare cron string; argparse uses a list.
        if isinstance(schedule_cron_data, str):
            schedule_cron_data = [schedule_cron_data]
        if isinstance(schedule_cron_data, list):
            # more details: http://www.quartz-scheduler.org/documentation/quartz-2.3.0/tutorials/crontrigger.html#examples
            if schedule_cron_data and isinstance(schedule_cron_data[0], str):
                valid, err = validate_cron_expression(schedule_cron_data[0], for_rotation=True)
                if valid:
                    schedule_data = [{"type": "CRON", "cron": schedule_cron_data[0], "tz": "Etc/UTC"}]
                else:
                    logging.error(f'Invalid CRON "{schedule_cron_data[0]}" Error: {err}')
        elif schedule_on_demand is True:
            schedule_data = []
    return schedule_data


def resolve_record_rotation_revision(params, record_uid):
    # type: (KeeperParams, str) -> int
    """Return server-assigned rotation revision from cache, syncing when missing (not sequential).

    NSF rotations may not yet arrive via sync_down into ``record_rotation_cache``.
    """
    cached = params.record_rotation_cache.get(record_uid)
    if cached is not None and cached.get('revision') is not None:
        return cached['revision']

    nsf_records = getattr(params, 'nested_share_records', None)
    if isinstance(nsf_records, dict):
        nsf_rec = nsf_records.get(record_uid) or {}
        if isinstance(nsf_rec, dict) and nsf_rec.get('revision') is not None:
            return nsf_rec['revision']

    api.sync_down(params)
    cached = params.record_rotation_cache.get(record_uid)
    if cached is not None and cached.get('revision') is not None:
        return cached['revision']

    if isinstance(nsf_records, dict):
        nsf_rec = nsf_records.get(record_uid) or {}
        if isinstance(nsf_rec, dict) and nsf_rec.get('revision') is not None:
            return nsf_rec['revision']
    return 0


def schedule_from_pam_config(record_pam_config):
    # type: (TypedRecord | None) -> list | None
    """Return rotation schedule list from a PAM configuration defaultRotationSchedule field."""
    if not record_pam_config:
        return None
    schedule_field = record_pam_config.get_typed_field('schedule', 'defaultRotationSchedule')
    if (schedule_field and isinstance(schedule_field.value, list) and len(schedule_field.value) > 0
            and isinstance(schedule_field.value[0], dict)):
        # Commander writes an On-Demand default as {"type": "ON_DEMAND"}; the router has no such schedule type
        # ("Serializer for subclass 'ON_DEMAND' is not found ... KRepeater"): on-demand is an EMPTY schedule, so
        # a default that is on-demand means "no schedule", like --on-demand and the Web Vault.
        schedule = [item for item in schedule_field.value
                    if not (isinstance(item, dict) and str(item.get('type') or '').upper().replace('-', '_') == 'ON_DEMAND')]
        return schedule or None
    return None


def resolve_record_schedule_data(schedule_data, current_record_rotation, schedule_config, record_pam_config):
    # type: (list | None, dict | None, bool, TypedRecord | None) -> list | None
    """Resolve rotation schedule for pam rotation edit (Web Vault use-default-schedule parity)."""
    if schedule_data is not None:
        return schedule_data
    if current_record_rotation and not schedule_config:
        try:
            current_schedule = current_record_rotation.get('schedule')
            if current_schedule:
                return json.loads(current_schedule)
        except Exception:
            pass
        return None
    return schedule_from_pam_config(record_pam_config)


def refresh_vault_for_schedule_config(params):
    # type: (KeeperParams) -> None
    """Sync vault so PAM configuration defaultRotationSchedule is current for --schedule-config."""
    api.sync_down(params)


def uses_default_rotation_schedule(params, record_uid, configuration_uid):
    # type: (KeeperParams, str, str) -> bool
    """True when stored rotation schedule matches PAM config default (Web Vault parity)."""
    config_record = vault.KeeperRecord.load(params, configuration_uid)
    if not isinstance(config_record, vault.TypedRecord):
        return False
    default_schedule = schedule_from_pam_config(config_record)
    if not default_schedule:
        return False
    cached_rotation = params.record_rotation_cache.get(record_uid)
    if not cached_rotation:
        return False
    schedule_str = cached_rotation.get('schedule')
    if not schedule_str:
        return False
    try:
        record_schedule = json.loads(schedule_str)
    except Exception:
        return False
    if not isinstance(record_schedule, list) or len(record_schedule) == 0:
        return False
    return record_schedule == default_schedule

def _valid_record_uids(uids):
    return [uid for uid in (uids or []) if RecordV3.is_valid_ref_uid(uid)]


def _get_pam_config_resource_uids(pam_config_record):
    if not pam_config_record:
        return []
    resource_field = pam_config_record.get_typed_field('pamResources')
    if resource_field and isinstance(resource_field.value, list) and len(resource_field.value) > 0:
        resources = resource_field.value[0]
        if isinstance(resources, dict):
            refs = resources.get('resourceRef')
            if isinstance(refs, list):
                return _valid_record_uids(refs)
    return []


def register_commands(commands):
    commands['pam'] = PAMControllerCommand()


def register_command_info(_, command_info):
    command_info['pam'] = 'Manage PAM Components.'


class PAMControllerCommand(GroupCommand):

    def __init__(self):
        super(PAMControllerCommand, self).__init__()
        self.register_command('gateway', PAMGatewayCommand(), 'Manage Gateways', 'g')
        self.register_command('config', PAMConfigurationsCommand(), 'Manage PAM Configurations', 'c')
        self.register_command('rotation', PAMRotationCommand(), 'Manage Rotations', 'r')
        self.register_command('action', GatewayActionCommand(), 'Execute action on the Gateway', 'a')
        self.register_command('tunnel', PAMTunnelCommand(), 'Manage Tunnels', 't')
        self.register_command('split', PAMSplitCommand(), 'Split credentials from legacy PAM Machine', 's')
        self.register_command('legacy', PAMLegacyCommand(), 'Toggle PAM Legacy commands: ON/OFF')
        self.register_command('connection', PAMConnectionCommand(), 'Manage Connections', 'n')
        self.register_command('rbi', PAMRbiCommand(), 'Manage Remote Browser Isolation', 'b')
        self.register_command('project', PAMProjectCommand(), 'PAM Project Import/Export', 'p')
        self.register_command('launch', PAMLaunchCommand(), 'Launch a connection to a PAM resource', 'l')
        self.register_command('workflow', PAMWorkflowCommand(), 'Manage PAM Workflows', 'w')
        self.register_command('access', PAMPrivilegedAccessCommand(),
                              'Manage privileged cloud access operations', 'ac')
        self.register_command('universal-sync-config', PAMUniversalSyncConfigCommand(), 'Manage Universal Sync Configurations', 'usc')
        self.register_command('universal-sync-run', PAMUniversalSyncRunCommand(), 'Run Universal Sync', 'usr')
        self.register_command('cnapp', PAMCnappCommand(), 'Manage CNAPP integrations', 'cn')
        self.register_command('recording', PAMRecordingCommand(), 'Manage PAM Session Recordings', 'rec')
        self.register_command('cloud', PAMCloudCommand(), 'Manage PAM cloud resource access', 'cl')
        self.register_command('profile', PAMProfileCommand(), 'Manage PAM profile links', 'pf')


class PAMGatewayCommand(GroupCommand):

    def __init__(self):
        super(PAMGatewayCommand, self).__init__()
        self.register_command('list', PAMGatewayListCommand(), 'List Gateways', 'l')
        self.register_command('new', PAMCreateGatewayCommand(), 'Create new Gateway', 'n')
        self.register_command('edit', PAMEditGatewayCommand(), 'Edit Gateway', 'e')
        self.register_command('remove', PAMGatewayRemoveCommand(), 'Remove Gateway', 'rm')
        self.register_command('set-max-instances', PAMSetMaxInstancesCommand(), 'Set maximum gateway instances', 'smi')
        # self.register_command('connect', PAMConnect(), 'Connect')
        # self.register_command('disconnect', PAMDisconnect(), 'Disconnect')
        self.default_verb = 'list'


class PAMConfigurationsCommand(GroupCommand):

    def __init__(self):
        super(PAMConfigurationsCommand, self).__init__()
        self.register_command('new', PAMConfigurationNewCommand(), "Create new PAM Configuration", 'n')
        self.register_command('edit', PAMConfigurationEditCommand(), "Edit PAM Configuration", 'e')
        self.register_command('list', PAMConfigurationListCommand(),
                              'List available PAM Configurations associated with the Gateway', 'l')
        self.register_command('remove', PAMConfigurationRemoveCommand(), "Remove a PAM Configuration", 'rm')
        self.default_verb = 'list'


class PAMRotationCommand(GroupCommand):

    def __init__(self):
        super(PAMRotationCommand, self).__init__()
        self.register_command('edit', PAMCreateRecordRotationCommand(), 'Edits Record Rotation configuration', 'new')
        self.register_command('list', PAMListRecordRotationCommand(), 'List Record Rotation configuration', 'l')
        self.register_command('info', PAMRouterGetRotationInfo(), 'Get Rotation Info', 'i')
        self.register_command('script', PAMRouterScriptCommand(), 'Add, delete, or edit script field')
        self.default_verb = 'list'


class PAMRecordingCommand(GroupCommand):

    def __init__(self):
        super(PAMRecordingCommand, self).__init__()
        self.register_command('list-by-user', PAMGetRecordingsForUsersCommand(),
                              'List session recordings for one or more users', 'lbu')
        self.register_command('download', PAMDownloadRecordingsCommand(),
                              'Download recording files to a local directory', 'dl')
        self.default_verb = 'list-by-user'


class PAMDiscoveryCommand(GroupCommand):

    def __init__(self):
        super(PAMDiscoveryCommand, self).__init__()
        self.register_command('start', PAMGatewayActionDiscoverJobStartCommand(), 'Start a discovery process', 's')
        self.register_command('status', PAMGatewayActionDiscoverJobStatusCommand(), 'Status of discovery jobs', 'st')
        self.register_command('remove', PAMGatewayActionDiscoverJobRemoveCommand(),
                              'Cancel or remove of discovery jobs', 'r')
        self.register_command('process', PAMGatewayActionDiscoverResultProcessCommand(), 'Process discovered items',
                              'p')
        self.register_command('rule', PAMDiscoveryRuleCommand(), 'Manage discovery rules')

        self.default_verb = 'status'


class PAMDiscoveryRuleCommand(GroupCommand):

    def __init__(self):
        super(PAMDiscoveryRuleCommand, self).__init__()
        self.register_command('add', PAMGatewayActionDiscoverRuleAddCommand(), 'Add a rule', 'a')
        self.register_command('list', PAMGatewayActionDiscoverRuleListCommand(), 'List all rules', 'l')
        self.register_command('remove', PAMGatewayActionDiscoverRuleRemoveCommand(), 'Remove a rule', 'r')
        self.register_command('update', PAMGatewayActionDiscoverRuleUpdateCommand(), 'Update a rule', 'u')
        self.default_verb = 'list'


class PAMActionServiceCommand(GroupCommand):

    def __init__(self):
        super(PAMActionServiceCommand, self).__init__()
        self.register_command('list', PAMActionServiceListCommand(),
                              'List all mappings', 'l')
        self.register_command('add', PAMActionServiceAddCommand(),
                              'Add a user and machine to the mapping', 'a')
        self.register_command('remove', PAMActionServiceRemoveCommand(),
                              'Remove a user and machine from the mapping', 'r')
        self.register_command('enable', PAMActionServiceEnableCommand(),
                              'Enable service password rotation on a machine or user', 'e')
        self.register_command('disable', PAMActionServiceDisableCommand(),
                              'Disable service password rotation on a machine or user', 'd')
        self.register_command('map', PAMActionUserServiceMapCommand(),
                              'Map users to discovered services.', 'm')
        self.default_verb = 'list'


class PAMActionSaasCommand(GroupCommand):

    def __init__(self):
        super(PAMActionSaasCommand, self).__init__()
        self.register_command('config', PAMActionSaasConfigCommand(),
                              'Create a configuration for a SaaS rotation.', 'c')
        self.register_command('set', PAMActionSaasSetCommand(),
                              'Set a SaaS rotation on a PAM User record.', 's')
        self.register_command('remove', PAMActionSaasRemoveCommand(),
                              'Remove a SaaS rotation from a PAM User record', 'r')
        self.register_command('user', PAMActionSaasUserCommand(),
                              "Get user's SaaS rotations", 'i')
        self.register_command('update', PAMActionSaasUpdateCommand(),
                              'Update existing configuration.', 'u')


class GatewayActionCommand(GroupCommand):

    def __init__(self):
        super(GatewayActionCommand, self).__init__()
        self.register_command('gateway-info', PAMGatewayActionServerInfoCommand(), 'Info command', 'i')
        self.register_command('discover', PAMDiscoveryCommand(), 'Discover command', 'd')
        self.register_command('rotate', PAMGatewayActionRotateCommand(), 'Rotate command', 'r')
        self.register_command('job-info', PAMGatewayActionJobCommand(), 'View Job details', 'ji')
        self.register_command('job-cancel', PAMGatewayActionJobCommand(), 'View Job details', 'jc')
        self.register_command('service', PAMActionServiceCommand(),
                              'Manage services and scheduled tasks user mappings.', 's')
        self.register_command('saas', PAMActionSaasCommand(),
                              'Manage user SaaS rotations.', 'sa')
        self.register_command('debug', PAMDebugCommand(), 'PAM debug information')

        # self.register_command('job-list', DRCmdListJobs(), 'List Running jobs')


class PAMDebugCommand(GroupCommand):

    def __init__(self):
        super(PAMDebugCommand, self).__init__()
        self.register_command('info', PAMDebugInfoCommand(), 'Debug a record', 'i')
        self.register_command('gateway', PAMDebugGatewayCommand(), 'Debug a gateway', 'g')
        self.register_command('krouter', PAMDebugKRouterCommand(), 'Show connected krouter version', 'k')
        self.register_command('graph', PAMDebugGraphCommand(), 'Render graphs', 'r')
        self.register_command('rs-reset', PAMDebugRotationSettingsCommand(),
                              'Create/reset rotation settings', 'rs')
        self.register_command('vertex', PAMDebugVertexCommand(),
                              'Debug a graph vertex', 'v')
        self.register_command('dump', PAMDebugDumpCommand(),
                              'Dump folder records data and GraphSync to JSON', 'd')


class PAMLegacyCommand(Command):
    parser = argparse.ArgumentParser(prog='pam legacy',
                                     description="Toggle PAM Legacy mode: ON/OFF - PAM Legacy commands are obsolete")
    parser.add_argument('--status', '-s', required=False, dest='status', action='store_true',
                        help='Show the current status - Legacy mode: ON/OFF')

    def get_parser(self):
        return PAMLegacyCommand.parser

    def execute(self, params, **kwargs):
        from .base import commands
        status = kwargs.get('status') or False
        pamc = commands.get("pam")
        # Legacy mode is missing: connection, split, rbi, project (tunnel - commented out)
        conn = pamc.subcommands.get("connection") if pamc and pamc.subcommands else None
        legacy = False if conn and isinstance(conn, PAMConnectionCommand) else True
        if status:
            if legacy:
                print("PAM Legacy mode: ON")
            else:
                print("PAM Legacy mode: OFF")
            return
        toggle_pam_legacy_commands(not legacy)


class PAMCmdListJobs(Command):
    parser = argparse.ArgumentParser(
        prog='pam action job-list',
        description='List running or recent jobs on a connected KeeperPAM Gateway.')
    parser.add_argument('--jobId', '-j', required=False, dest='job_id', action='store', help='ID of the Job running')

    def get_parser(self):
        return PAMCmdListJobs.parser

    def execute(self, params, **kwargs):
        if getattr(params, 'ws', None) is None:
            logging.warning(f'Connection doesn\'t exist. Please connect to the router before executing '
                            f'commands using following command {bcolors.OKGREEN}dr connect{bcolors.ENDC}')

            return

        destinations = kwargs.get('destinations', [])

        action = kwargs.get('action', [])

        command_payload = {
            'action': action,
            # 'args': command_arr[1:] if len(command_arr) > 1 else []
            'kwargs': kwargs
        }

        params.ws.send(command_payload, destinations)


class PAMCreateRecordRotationCommand(Command):
    parser = argparse.ArgumentParser(
        prog='pam rotation edit',
        description='Configure credential rotation settings, schedules, and gateway links on PAM records or folders.')
    record_group = parser.add_mutually_exclusive_group(required=True)
    record_group.add_argument('--record', '-r', dest='record_name', action='store',
                              help='Record UID, name, or pattern to be rotated manually or via schedule')
    record_group.add_argument('--folder', '-fd', dest='folder_name', action='store',
                              help='Used for bulk rotation setup. The folder UID or name (including Nested Share '
                                   'Folders) that holds records to be configured')
    parser.add_argument('--force', '-f', dest='force', action='store_true', help='Do not ask for confirmation')
    parser.add_argument('--pam-profile', dest='pam_profile', action='store_true',
                        help='Configure the PAM User record as a PAM user profile. Use it on the first configuration '
                             'of a record that is not configured for PAM yet; a configured record cannot become a profile')
    parser.add_argument('--config', '-c', required=False, dest='config', action='store',
                        help='UID or path of the configuration record.')
    parser.add_argument('--gateway', '-g', required=False, dest='gateway', action='store',
                        help='UID or name of the gateway')
    parser.add_argument('--iam-aad-config', '-iac', dest='iam_aad_config_uid', action='store',
                        help='UID of a PAM Configuration. Used for an IAM or Azure AD user in place of --resource.')
    parser.add_argument('--rotation-profile', '-rp', dest='rotation_profile', action='store',
                        choices=['general', 'iam_user', 'scripts_only', 'saas'],
                        help='Rotation profile type: general (resource-based), iam_user (IAM/Azure user), '
                             'scripts_only (run PAM scripts only), saas (SaaS only)')
    parser.add_argument('--saas-config-uid', dest='saas_config_uid', action='store',
                        help='For saas rotation profile, the SaaS configuration UID')
    parser.add_argument('--resource', '-rs', dest='resource', action='store',
                        help='UID or path of the resource record.')
    schedule_group = parser.add_mutually_exclusive_group()
    schedule_group.add_argument('--schedulejson', '-sj', required=False, dest='schedule_json_data',
                                action='append', help='JSON of the scheduler. Example: -sj \'{"type": "WEEKLY", '
                                                      '"utcTime": "15:44", "weekday": "SUNDAY", "intervalCount": 1}\'')
    schedule_group.add_argument('--schedulecron', '-sc', required=False, dest='schedule_cron_data',
                                action='append', help='Cron tab string of the scheduler. Example: to run job daily at '
                                                      '5:56PM UTC enter following cron -sc "56 17 * * *"')
    schedule_group.add_argument('--on-demand', '-od', required=False, dest='on_demand',
                                action='store_true', help='Schedule On Demand')
    schedule_group.add_argument('--schedule-config', '-sf', required=False, dest='schedule_config',
                                action='store_true', help='Schedule from Configuration')
    parser.add_argument('--schedule-only', '-so', dest='schedule_only', action='store_true',
                        help='Only update the rotation schedule without changing other settings')
    parser.add_argument('--complexity', '-x', required=False, dest='pwd_complexity', action='store',
                        help='Password complexity: length, upper, lower, digits, symbols. Ex. 32,5,5,5,5[,SPECIAL CHARS]')
    parser.add_argument('--admin-user', '-a', required=False, dest='admin', action='store',
                        help='UID or path for the PAMUser record to configure the admin credential on the PAM Resource as the Admin when rotating')
    state_group = parser.add_mutually_exclusive_group()
    state_group.add_argument('--enable', '-e', dest='enable', action='store_true', help='Enable rotation')
    state_group.add_argument('--disable', '-d', dest='disable', action='store_true', help='Disable rotation')

    def get_parser(self):
        return PAMCreateRecordRotationCommand.parser

    def execute_args(self, params, args, **kwargs):
        # Reached only via normal command dispatch (interactive shell, a one-shot
        # `keeper pam rotation edit ...` invocation, or a run-batch script line) -
        # never by callers that instantiate this class directly and call execute()
        # themselves (bulk PAM import/extend), who keep trusting their own
        # pre-warmed record_rotation_cache for speed.
        kwargs.setdefault('trust_cache', False)
        # Only a literal False opts into the forced-resync path; any other value
        # (True, None, or anything else a caller might pass) is treated as True.
        trust_cache = kwargs['trust_cache'] is not False
        kwargs['trust_cache'] = trust_cache
        try:
            return super().execute_args(params, args, **kwargs)
        finally:
            if not trust_cache:
                # Make sure the shell picks up the change (or the fresh sync we just
                # forced) via the standard "sync after command" mechanism in do_command().
                params.sync_data = True

    def execute(self, params, **kwargs):
        """Configure rotation settings for one or multiple PAM records.

        The command accepts either ``--record`` or ``--folder`` to target
        records. It validates schedule options, password complexity and
        resource linkage and then submits rotation requests to the Keeper
        PAM router service.
        """
        # Only a literal False opts into the forced-resync path; any other value
        # (True, missing/defaulted True, None, or anything else) is treated as True.
        trust_cache = kwargs.pop('trust_cache', True) is not False

        def config_resource(_dag, target_record, target_config_uid, silent=None):
            if not _dag.linking_dag.has_graph:
                # Add DAG for resource
                if target_config_uid:
                    _dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, target_config_uid,
                                     is_config=True, transmission_key=transmission_key)
                    _dag.edit_tunneling_config(rotation=True)
                else:
                    raise CommandError('', f'{bcolors.FAIL}Resource "{target_record.record_uid}" is not associated '
                                           f'with any configuration. '
                                           f'{bcolors.OKBLUE}pam rotation edit -rs {target_record.record_uid} '
                                           f'--config CONFIG{bcolors.ENDC}')
            resource_dag = None
            if not _dag.resource_belongs_to_config(target_record.record_uid):
                # Change DAG to this new configuration.
                resource_dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key,
                                         target_record.record_uid, transmission_key=transmission_key)
                _dag.link_resource_to_config(target_record.record_uid)

            admin = kwargs.get('admin')
            adm_rec = resolve_pam_record(params, kwargs.get('admin', None), rec_type='pamUser')
            if adm_rec and isinstance(adm_rec, vault.TypedRecord):
                admin = adm_rec.record_uid

            # Never ACL-link a record to itself (self-admin is admin→resource, not admin→admin).
            if (admin and admin != target_record.record_uid
                    and target_record.record_type != 'pamRemoteBrowser'):
                _dag.link_user_to_resource(admin, target_record.record_uid, is_admin=True)

            _rotation_enabled = True if kwargs.get('enable') else False if kwargs.get('disable') else None

            if _rotation_enabled is not None:
                _dag.set_resource_allowed(target_record.record_uid, rotation=_rotation_enabled)

            if resource_dag is not None and resource_dag.linking_dag.has_graph:
                # TODO: Make sure this doesn't remove everything from the new dag too
                resource_dag.remove_from_dag(target_record.record_uid)

            if not silent:
                _dag.print_tunneling_config(target_record.record_uid, config_uid=target_config_uid)

        def config_saas_user(_dag, target_record, saas_config_uid: str):

            saas_config_record = vault.KeeperRecord.load(params, saas_config_uid)  # type: TypedRecord | None
            if saas_config_record is None:
                raise CommandError('', 'The SaaS configuration record does not exists.')

            if saas_config_record.record_type not in ["login", "saasConfiguration"]:
                raise CommandError('',
                                   f"The SaaS configuration record is not a SaaS configuration record: "
                                   f"{saas_config_record.record_type}")

            plugin_name_field = next((x for x in saas_config_record.custom if x.label == "SaaS Type"), None)
            if plugin_name_field is None:
                raise CommandError('',
                                   f"The SaaS configuration record is missing the custom field "
                                   "label 'SaaS Type'")

            current_record_rotation = params.record_rotation_cache.get(target_record.record_uid)
            schedule_only = kwargs.get('schedule_only')

            # Handle schedule-only operations first to avoid unnecessary resource validation
            if schedule_only:
                if kwargs.get('folder_name') and (
                        not current_record_rotation or current_record_rotation.get('disabled')):
                    skipped_records.append([target_record.record_uid, target_record.title,
                                            'Rotation not enabled', 'Skipped'])
                    return
                if not current_record_rotation:
                    skipped_records.append([target_record.record_uid, target_record.title,
                                            'No rotation info', 'Skipped'])
                    return

            else:
                # This looks like it is user to remove the user from another PAM graph.
                # To prevent two graphs from using the same record.
                if _dag and not _dag.linking_dag.has_graph:
                    _dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, config_uid,
                                     transmission_key=transmission_key)
                    if not _dag or not _dag.linking_dag.has_graph:
                        _dag.edit_tunneling_config(rotation=True)
                old_dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key,
                                    target_record.record_uid, transmission_key=transmission_key)
                if old_dag.linking_dag.has_graph and old_dag.record.record_uid != config_uid:
                    old_dag.remove_from_dag(target_record.record_uid)

            # 1. PAM Configuration UID
            record_config_uid = _dag.record.record_uid
            record_pam_config = pam_config
            if not record_config_uid:
                if current_record_rotation:
                    record_config_uid = current_record_rotation.get('configuration_uid')
                    pc = vault.KeeperRecord.load(params, record_config_uid)
                    if pc is None:
                        skipped_records.append(
                            [target_record.record_uid, target_record.title, 'PAM Configuration was deleted',
                             'Specify a configuration UID parameter [--config]'])
                        return
                    if not isinstance(pc, vault.TypedRecord) or pc.version != 6:
                        skipped_records.append(
                            [target_record.record_uid, target_record.title, 'PAM Configuration is invalid',
                             'Specify a configuration UID parameter [--config]'])
                        return
                    record_pam_config = pc
                else:
                    skipped_records.append(
                        [target_record.record_uid, target_record.title, 'No current PAM Configuration',
                         'Specify a configuration UID parameter [--config]'])
                    return

            # 2. Schedule
            record_schedule_data = resolve_record_schedule_data(
                schedule_data, current_record_rotation, schedule_config, record_pam_config)

            # 3. Password complexity
            if pwd_complexity_rule_list is None:
                if current_record_rotation:
                    pwd_complexity_rule_list_encrypted = utils.base64_url_decode(
                        current_record_rotation['pwd_complexity'])
                else:
                    pwd_complexity_rule_list_encrypted = b''
            else:
                if len(pwd_complexity_rule_list) > 0:
                    pwd_complexity_rule_list_encrypted = router_helper.encrypt_pwd_complexity(pwd_complexity_rule_list,
                                                                                              target_record.record_key)
                else:
                    pwd_complexity_rule_list_encrypted = b''

            disabled = False
            # 5. Enable rotation
            if kwargs.get('enable'):
                _dag.set_resource_allowed(config_uid, rotation=True, is_config=True)
            elif kwargs.get('disable'):
                _dag.set_resource_allowed(config_uid, rotation=False, is_config=True)
                disabled = True

            schedule = 'On-Demand'
            if isinstance(record_schedule_data, list) and len(record_schedule_data) > 0:
                if isinstance(record_schedule_data[0], dict):
                    schedule = record_schedule_data[0].get('type')
            complexity = ''
            if pwd_complexity_rule_list_encrypted:
                try:
                    decrypted_complexity = crypto.decrypt_aes_v2(pwd_complexity_rule_list_encrypted,
                                                                 target_record.record_key)
                    c = json.loads(decrypted_complexity.decode())
                    complexity = f"{c.get('length', 0)}," \
                                 f"{c.get('caps', 0)}," \
                                 f"{c.get('lowercase', 0)}," \
                                 f"{c.get('digits', 0)}," \
                                 f"{c.get('special', 0)}," \
                                 f"{c.get('specialChars', PAM_DEFAULT_SPECIAL_CHAR)}"
                except:
                    pass
            valid_records.append(
                [target_record.record_uid, target_record.title, not disabled, record_config_uid, None,
                 schedule, complexity])

            # 6. Construct Request object for SaaS
            rq = router_pb2.RouterRecordRotationRequest()
            if current_record_rotation:
                logging.debug("has current record gas rotation settings")
                rq.revision = current_record_rotation.get('revision', 1)
            else:
                logging.debug("record has not rotation settings")
            rq.recordUid = utils.base64_url_decode(target_record.record_uid)
            rq.configurationUid = utils.base64_url_decode(record_config_uid)
            rq.schedule = json.dumps(record_schedule_data) if record_schedule_data else ''
            rq.pwdComplexity = pwd_complexity_rule_list_encrypted
            rq.disabled = disabled
            rq.noop = True
            rq.resourceUid = b''
            # pam project import (not a CLI argument): follow the Web Vault / router - the SaaS configuration travels
            # in the set_record_rotation request (KRouter sets saas_record_uid_list, noop, belongs_to=false and checks
            # the caller's access to the SaaS record) instead of the DAG-only link_saas_user write below.
            saas_in_request = bool(kwargs.get('saas_in_request'))
            if saas_in_request:
                rq.saasConfiguration = utils.base64_url_decode(saas_config_uid)
            r_requests.append(rq)

            if not saas_in_request and not _dag.link_saas_user(user_uid=target_record.record_uid,
                                                               saas_config_record=saas_config_record,
                                                               pam_config_record_type=pam_config.record_type):
                raise CommandError('',"Could not connect SaaS user in the graph.")

            params.sync_data = True

        def config_iam_aad_user(_dag, target_record, target_iam_aad_config_uid):
            current_record_rotation = params.record_rotation_cache.get(target_record.record_uid)
            schedule_only = kwargs.get('schedule_only')

            # Handle schedule-only operations first to avoid unnecessary resource validation
            if schedule_only:
                if kwargs.get('folder_name') and (
                        not current_record_rotation or current_record_rotation.get('disabled')):
                    skipped_records.append([target_record.record_uid, target_record.title,
                                            'Rotation not enabled', 'Skipped'])
                    return
                if not current_record_rotation:
                    skipped_records.append([target_record.record_uid, target_record.title,
                                            'No rotation info', 'Skipped'])
                    return

                record_config_uid = current_record_rotation.get('configuration_uid')
                record_pam_config = pam_configurations.get(record_config_uid, pam_config)
                record_schedule_data = resolve_record_schedule_data(
                    schedule_data, current_record_rotation, schedule_config, record_pam_config)
                pwd_complexity_rule_list_encrypted = utils.base64_url_decode(
                    current_record_rotation.get('pwd_complexity', ''))
                record_resource_uid = current_record_rotation.get('resource_uid')
                # IAM users have resource_uid == config_uid; should be empty to preserve rotation profile
                if record_resource_uid == record_config_uid:
                    record_resource_uid = None
                disabled = current_record_rotation.get('disabled', False)

                schedule = 'On-Demand'
                if isinstance(record_schedule_data, list) and len(record_schedule_data) > 0:
                    if isinstance(record_schedule_data[0], dict):
                        schedule = record_schedule_data[0].get('type')
                complexity = ''
                if pwd_complexity_rule_list_encrypted:
                    try:
                        decrypted_complexity = crypto.decrypt_aes_v2(pwd_complexity_rule_list_encrypted,
                                                                     target_record.record_key)
                        c = json.loads(decrypted_complexity.decode())
                        complexity = f"{c.get('length', 0)},{c.get('caps', 0)},{c.get('lowercase', 0)},{c.get('digits', 0)},{c.get('special', 0)},{c.get('specialChars', PAM_DEFAULT_SPECIAL_CHAR)}"
                    except Exception:
                        pass

                valid_records.append([
                    target_record.record_uid, target_record.title, not disabled, record_config_uid,
                    record_resource_uid, schedule, complexity])

                # Check if we have NOOP rotation for schedule-only operations
                noop_rotation = str(kwargs.get('noop', False) or False).upper() == 'TRUE'
                if target_record and not noop_rotation:  # check from record data
                    noop_field = target_record.get_typed_field('text', 'NOOP')
                    if (noop_field and noop_field.value and
                            isinstance(noop_field.value, list) and
                            str(noop_field.value[0]).upper() == 'TRUE'):
                        noop_rotation = True

                rotation_revision = resolve_record_rotation_revision(params, target_record.record_uid)
                current_record_rotation = params.record_rotation_cache.get(target_record.record_uid)

                rq = router_pb2.RouterRecordRotationRequest()
                rq.revision = rotation_revision
                rq.recordUid = utils.base64_url_decode(target_record.record_uid)
                rq.configurationUid = utils.base64_url_decode(record_config_uid)
                rq.resourceUid = utils.base64_url_decode(record_resource_uid) if record_resource_uid else b''
                rq.schedule = json.dumps(record_schedule_data) if record_schedule_data else ''
                rq.pwdComplexity = pwd_complexity_rule_list_encrypted
                rq.disabled = disabled
                if noop_rotation:
                    rq.noop = True
                    rq.resourceUid = b''
                r_requests.append(rq)
                return

            if _dag and not _dag.linking_dag.has_graph:
                _dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, target_iam_aad_config_uid,
                                 transmission_key=transmission_key)
                if not _dag or not _dag.linking_dag.has_graph:
                    _dag.edit_tunneling_config(rotation=True)
            old_dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, target_record.record_uid,
                                transmission_key=transmission_key)
            if old_dag.linking_dag.has_graph and old_dag.record.record_uid != target_iam_aad_config_uid:
                old_dag.remove_from_dag(target_record.record_uid)

            # with IAM users the user is at the level the resource is usually at,
            if not _dag.user_belongs_to_config(target_record.record_uid):
                old_resource_uid = _dag.get_resource_uid(target_record.record_uid)
                if old_resource_uid is not None:
                    print(
                        f'{bcolors.WARNING}User "{target_record.record_uid}" is associated with another resource: '
                        f'{old_resource_uid}. '
                        f'Now moving it to {target_iam_aad_config_uid} and it will no longer be rotated on {old_resource_uid}.'
                        f'{bcolors.ENDC}')
                    if old_resource_uid == _dag.record.record_uid:
                        _dag.unlink_user_from_resource(target_record.record_uid, old_resource_uid)
                    _dag.link_user_to_resource(target_record.record_uid, old_resource_uid, belongs_to=False)
                _dag.link_user_to_config(target_record.record_uid)

            rotation_revision = resolve_record_rotation_revision(params, target_record.record_uid)
            current_record_rotation = params.record_rotation_cache.get(target_record.record_uid)

            # 1. PAM Configuration UID
            record_config_uid = _dag.record.record_uid
            record_pam_config = pam_config
            if not record_config_uid:
                if current_record_rotation:
                    record_config_uid = current_record_rotation.get('configuration_uid')
                    pc = vault.KeeperRecord.load(params, record_config_uid)
                    if pc is None:
                        skipped_records.append(
                            [target_record.record_uid, target_record.title, 'PAM Configuration was deleted',
                             'Specify a configuration UID parameter [--config]'])
                        return
                    if not isinstance(pc, vault.TypedRecord) or pc.version != 6:
                        skipped_records.append(
                            [target_record.record_uid, target_record.title, 'PAM Configuration is invalid',
                             'Specify a configuration UID parameter [--config]'])
                        return
                    record_pam_config = pc
                else:
                    skipped_records.append(
                        [target_record.record_uid, target_record.title, 'No current PAM Configuration',
                         'Specify a configuration UID parameter [--config]'])
                    return

            # 2. Schedule
            record_schedule_data = resolve_record_schedule_data(
                schedule_data, current_record_rotation, schedule_config, record_pam_config)

            # 3. Password complexity
            if pwd_complexity_rule_list is None:
                if current_record_rotation:
                    pwd_complexity_rule_list_encrypted = utils.base64_url_decode(
                        current_record_rotation['pwd_complexity'])
                else:
                    pwd_complexity_rule_list_encrypted = b''
            else:
                if len(pwd_complexity_rule_list) > 0:
                    pwd_complexity_rule_list_encrypted = router_helper.encrypt_pwd_complexity(pwd_complexity_rule_list,
                                                                                              target_record.record_key)
                else:
                    pwd_complexity_rule_list_encrypted = b''

            # 4. Resource record
            record_resource_uid = target_iam_aad_config_uid
            if record_resource_uid is None:
                if current_record_rotation:
                    record_resource_uid = current_record_rotation.get('resource_uid')
            if record_resource_uid is None:
                resource_field = record_pam_config.get_typed_field('pamResources')
                if resource_field and isinstance(resource_field.value, list) and len(resource_field.value) > 0:
                    resources = resource_field.value[0]
                    if isinstance(resources, dict):
                        resource_uids = resources.get('resourceRef')
                        if isinstance(resource_uids, list) and len(resource_uids) > 0:
                            if len(resource_uids) == 1:
                                record_resource_uid = resource_uids[0]
                            else:
                                skipped_records.append([target_record.record_uid, target_record.title,
                                                        f'PAM Configuration: {len(resource_uids)} admin resources',
                                                        'Specify both configuration UID and resource UID  [--config, --resource]'])
                                return

            disabled = False
            # 5. Enable rotation
            if kwargs.get('enable'):
                _dag.set_resource_allowed(target_iam_aad_config_uid, rotation=True,
                                          is_config=bool(target_iam_aad_config_uid))
            elif kwargs.get('disable'):
                _dag.set_resource_allowed(target_iam_aad_config_uid, rotation=False,
                                          is_config=bool(target_iam_aad_config_uid))
                disabled = True

            schedule = 'On-Demand'
            if isinstance(record_schedule_data, list) and len(record_schedule_data) > 0:
                if isinstance(record_schedule_data[0], dict):
                    schedule = record_schedule_data[0].get('type')
            complexity = ''
            if pwd_complexity_rule_list_encrypted:
                try:
                    decrypted_complexity = crypto.decrypt_aes_v2(pwd_complexity_rule_list_encrypted,
                                                                 target_record.record_key)
                    c = json.loads(decrypted_complexity.decode())
                    complexity = f"{c.get('length', 0)}," \
                                 f"{c.get('caps', 0)}," \
                                 f"{c.get('lowercase', 0)}," \
                                 f"{c.get('digits', 0)}," \
                                 f"{c.get('special', 0)}," \
                                 f"{c.get('specialChars', PAM_DEFAULT_SPECIAL_CHAR)}"
                except:
                    pass
            valid_records.append(
                [target_record.record_uid, target_record.title, not disabled, record_config_uid, record_resource_uid,
                 schedule,
                 complexity])

            # 6. Construct Request object for IAM: empty resourceUid and noop=False
            rq = router_pb2.RouterRecordRotationRequest()
            rq.revision = rotation_revision
            rq.recordUid = utils.base64_url_decode(target_record.record_uid)
            rq.configurationUid = utils.base64_url_decode(record_config_uid)
            rq.resourceUid = b''  # non-empty resourceUid sets is as General rotation
            rq.noop = False  # True sets it as NOOP
            rq.schedule = json.dumps(record_schedule_data) if record_schedule_data else ''
            rq.pwdComplexity = pwd_complexity_rule_list_encrypted
            rq.disabled = disabled
            r_requests.append(rq)

        def config_scripts_only_user(_dag, target_record, target_config_uid):
            schedule_only = kwargs.get('schedule_only')

            if schedule_only:
                cached_rotation = params.record_rotation_cache.get(target_record.record_uid)
                if kwargs.get('folder_name') and (
                        not cached_rotation or cached_rotation.get('disabled')):
                    skipped_records.append([target_record.record_uid, target_record.title,
                                            'Rotation not enabled', 'Skipped'])
                    return
                rotation_revision = resolve_record_rotation_revision(params, target_record.record_uid)
                current_record_rotation = params.record_rotation_cache.get(target_record.record_uid)
                if not current_record_rotation:
                    skipped_records.append([target_record.record_uid, target_record.title,
                                            'No rotation info', 'Skipped'])
                    return

                record_config_uid = current_record_rotation.get('configuration_uid')
                record_pam_config = pam_configurations.get(record_config_uid, pam_config)
                record_schedule_data = resolve_record_schedule_data(
                    schedule_data, current_record_rotation, schedule_config, record_pam_config)
                pwd_complexity_rule_list_encrypted = utils.base64_url_decode(
                    current_record_rotation.get('pwd_complexity', ''))
                disabled = current_record_rotation.get('disabled', False)

                schedule = 'On-Demand'
                if isinstance(record_schedule_data, list) and len(record_schedule_data) > 0:
                    if isinstance(record_schedule_data[0], dict):
                        schedule = record_schedule_data[0].get('type')
                complexity = ''
                if pwd_complexity_rule_list_encrypted:
                    try:
                        decrypted_complexity = crypto.decrypt_aes_v2(pwd_complexity_rule_list_encrypted,
                                                                     target_record.record_key)
                        c = json.loads(decrypted_complexity.decode())
                        complexity = f"{c.get('length', 0)},{c.get('caps', 0)},{c.get('lowercase', 0)},{c.get('digits', 0)},{c.get('special', 0)},{c.get('specialChars', PAM_DEFAULT_SPECIAL_CHAR)}"
                    except Exception:
                        pass

                valid_records.append([
                    target_record.record_uid, target_record.title, not disabled, record_config_uid,
                    None, schedule, complexity])

                rq = router_pb2.RouterRecordRotationRequest()
                rq.revision = rotation_revision
                rq.recordUid = utils.base64_url_decode(target_record.record_uid)
                rq.configurationUid = utils.base64_url_decode(record_config_uid)
                rq.resourceUid = b''
                rq.schedule = json.dumps(record_schedule_data) if record_schedule_data else ''
                rq.pwdComplexity = pwd_complexity_rule_list_encrypted
                rq.disabled = disabled
                rq.noop = True
                r_requests.append(rq)
                return

            if _dag and not _dag.linking_dag.has_graph:
                _dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, target_config_uid,
                                 transmission_key=transmission_key)
                if not _dag or not _dag.linking_dag.has_graph:
                    _dag.edit_tunneling_config(rotation=True)
            old_dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, target_record.record_uid,
                                transmission_key=transmission_key)
            if old_dag.linking_dag.has_graph and old_dag.record.record_uid != target_config_uid:
                old_dag.remove_from_dag(target_record.record_uid)

            if not _dag.user_linked_to_config_for_noop(target_record.record_uid):
                old_resource_uid = _dag.get_resource_uid(target_record.record_uid)
                if old_resource_uid is not None:
                    print(
                        f'{bcolors.WARNING}User "{target_record.record_uid}" is associated with another resource: '
                        f'{old_resource_uid}. '
                        f'Now moving it to {target_config_uid} and it will no longer be rotated on {old_resource_uid}.'
                        f'{bcolors.ENDC}')
                    if old_resource_uid == _dag.record.record_uid:
                        _dag.unlink_user_from_resource(target_record.record_uid, old_resource_uid)
                    _dag.link_user_to_resource(target_record.record_uid, old_resource_uid, belongs_to=False)
                _dag.link_user_to_config_noop(target_record.record_uid)

            rotation_revision = resolve_record_rotation_revision(params, target_record.record_uid)
            current_record_rotation = params.record_rotation_cache.get(target_record.record_uid)

            record_config_uid = _dag.record.record_uid
            record_pam_config = pam_configurations.get(record_config_uid, pam_config)
            if not record_config_uid:
                if current_record_rotation:
                    record_config_uid = current_record_rotation.get('configuration_uid')
                    pc = vault.KeeperRecord.load(params, record_config_uid)
                    if pc is None:
                        skipped_records.append(
                            [target_record.record_uid, target_record.title, 'PAM Configuration was deleted',
                             'Specify a configuration UID parameter [--config]'])
                        return
                    if not isinstance(pc, vault.TypedRecord) or pc.version != 6:
                        skipped_records.append(
                            [target_record.record_uid, target_record.title, 'PAM Configuration is invalid',
                             'Specify a configuration UID parameter [--config]'])
                        return
                    record_pam_config = pc
                else:
                    skipped_records.append(
                        [target_record.record_uid, target_record.title, 'No current PAM Configuration',
                         'Specify a configuration UID parameter [--config]'])
                    return

            record_schedule_data = resolve_record_schedule_data(
                schedule_data, current_record_rotation, schedule_config, record_pam_config)

            if pwd_complexity_rule_list is None:
                if current_record_rotation:
                    pwd_complexity_rule_list_encrypted = utils.base64_url_decode(
                        current_record_rotation['pwd_complexity'])
                else:
                    pwd_complexity_rule_list_encrypted = b''
            else:
                if len(pwd_complexity_rule_list) > 0:
                    pwd_complexity_rule_list_encrypted = router_helper.encrypt_pwd_complexity(pwd_complexity_rule_list,
                                                                                              target_record.record_key)
                else:
                    pwd_complexity_rule_list_encrypted = b''

            record_resource_uid = None

            disabled = False
            if kwargs.get('enable'):
                _dag.set_resource_allowed(target_config_uid, rotation=True, is_config=True)
            elif kwargs.get('disable'):
                _dag.set_resource_allowed(target_config_uid, rotation=False, is_config=True)
                disabled = True

            schedule = 'On-Demand'
            if isinstance(record_schedule_data, list) and len(record_schedule_data) > 0:
                if isinstance(record_schedule_data[0], dict):
                    schedule = record_schedule_data[0].get('type')
            complexity = ''
            if pwd_complexity_rule_list_encrypted:
                try:
                    decrypted_complexity = crypto.decrypt_aes_v2(pwd_complexity_rule_list_encrypted,
                                                                 target_record.record_key)
                    c = json.loads(decrypted_complexity.decode())
                    complexity = f"{c.get('length', 0)}," \
                                 f"{c.get('caps', 0)}," \
                                 f"{c.get('lowercase', 0)}," \
                                 f"{c.get('digits', 0)}," \
                                 f"{c.get('special', 0)}," \
                                 f"{c.get('specialChars', PAM_DEFAULT_SPECIAL_CHAR)}"
                except:
                    pass
            valid_records.append(
                [target_record.record_uid, target_record.title, not disabled, record_config_uid, record_resource_uid,
                 schedule, complexity])

            rq = router_pb2.RouterRecordRotationRequest()
            rq.revision = rotation_revision
            rq.recordUid = utils.base64_url_decode(target_record.record_uid)
            rq.configurationUid = utils.base64_url_decode(record_config_uid)
            rq.resourceUid = b''
            rq.noop = True
            rq.schedule = json.dumps(record_schedule_data) if record_schedule_data else ''
            rq.pwdComplexity = pwd_complexity_rule_list_encrypted
            rq.disabled = disabled
            r_requests.append(rq)

        def config_user(_dag, target_record, target_resource_uid, target_config_uid=None, silent=None):
            current_record_rotation = params.record_rotation_cache.get(target_record.record_uid)
            schedule_only = kwargs.get('schedule_only')

            # Handle schedule-only operations first to avoid unnecessary resource validation
            if schedule_only:
                if kwargs.get('folder_name') and (
                        not current_record_rotation or current_record_rotation.get('disabled')):
                    skipped_records.append([target_record.record_uid, target_record.title,
                                            'Rotation not enabled', 'Skipped'])
                    return
                if not current_record_rotation:
                    skipped_records.append([target_record.record_uid, target_record.title,
                                            'No rotation info', 'Skipped'])
                    return

                record_config_uid = current_record_rotation.get('configuration_uid')
                record_pam_config = pam_configurations.get(record_config_uid, pam_config)
                record_schedule_data = resolve_record_schedule_data(
                    schedule_data, current_record_rotation, schedule_config, record_pam_config)
                pwd_complexity_rule_list_encrypted = utils.base64_url_decode(
                    current_record_rotation.get('pwd_complexity', ''))
                record_resource_uid = current_record_rotation.get('resource_uid')
                # IAM users have resource_uid == config_uid; should be empty to preserve rotation profile
                if record_resource_uid == record_config_uid:
                    record_resource_uid = None
                disabled = current_record_rotation.get('disabled', False)

                schedule = 'On-Demand'
                if isinstance(record_schedule_data, list) and len(record_schedule_data) > 0:
                    if isinstance(record_schedule_data[0], dict):
                        schedule = record_schedule_data[0].get('type')
                complexity = ''
                if pwd_complexity_rule_list_encrypted:
                    try:
                        decrypted_complexity = crypto.decrypt_aes_v2(pwd_complexity_rule_list_encrypted,
                                                                     target_record.record_key)
                        c = json.loads(decrypted_complexity.decode())
                        complexity = f"{c.get('length', 0)},{c.get('caps', 0)},{c.get('lowercase', 0)},{c.get('digits', 0)},{c.get('special', 0)},{c.get('specialChars', PAM_DEFAULT_SPECIAL_CHAR)}"
                    except Exception:
                        pass

                valid_records.append([
                    target_record.record_uid, target_record.title, not disabled, record_config_uid,
                    record_resource_uid, schedule, complexity])

                # Check if we have NOOP rotation for schedule-only operations
                noop_rotation = str(kwargs.get('noop', False) or False).upper() == 'TRUE'
                if target_record and not noop_rotation:  # check from record data
                    noop_field = target_record.get_typed_field('text', 'NOOP')
                    if (noop_field and noop_field.value and
                            isinstance(noop_field.value, list) and
                            str(noop_field.value[0]).upper() == 'TRUE'):
                        noop_rotation = True

                rq = router_pb2.RouterRecordRotationRequest()
                rq.revision = resolve_record_rotation_revision(params, target_record.record_uid)
                rq.recordUid = utils.base64_url_decode(target_record.record_uid)
                rq.configurationUid = utils.base64_url_decode(record_config_uid)
                rq.resourceUid = utils.base64_url_decode(record_resource_uid) if record_resource_uid else b''
                rq.schedule = json.dumps(record_schedule_data) if record_schedule_data else ''
                rq.pwdComplexity = pwd_complexity_rule_list_encrypted
                rq.disabled = disabled
                if noop_rotation:
                    rq.noop = True
                    rq.resourceUid = b''
                r_requests.append(rq)
                return

            # NOOP rotation (for non-schedule-only operations)
            noop_rotation = str(kwargs.get('noop', False) or False).upper() == 'TRUE'
            if target_record and not noop_rotation:  # check from record data
                noop_field = target_record.get_typed_field('text', 'NOOP')
                if (noop_field and noop_field.value and
                        isinstance(noop_field.value, list) and
                        str(noop_field.value[0]).upper() == 'TRUE'):
                    noop_rotation = True
                    # script_field = target_record.get_typed_field('script', 'rotationScripts')
                    # if script_field and isinstance(script_field.value, list) and len(script_field.value) > 0:
                    #     record_refs = [x.get('recordRef')[0] for x in script_field.value if isinstance(x, dict) and x.get('recordRef', [])]
                    #     if record_refs:
                    #         logging.warning(f'Record "{target_record.record_uid}" is set for NOOP rotation '
                    #                         f'but rotation scripts reference some recordRef: {record_refs}')

            if _dag and _dag.linking_dag:
                admin_record_uids = _dag.get_all_admins()
                if folder_name and target_record.record_uid in admin_record_uids:
                    # If iterating through a folder, skip admin records
                    skipped_records.append([target_record.record_uid, target_record.title, 'Admin Credential',
                                            'This record is used as Admin credentials on a PAM Configuration. Skipped'])
                    return

            if isinstance(target_resource_uid, str) and len(target_resource_uid) > 0:
                # Resolve via the resource first (existing link may already point at a config).
                _dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, target_resource_uid,
                                 transmission_key=transmission_key)
                if not _dag or not _dag.linking_dag.has_graph:
                    # Resource has no graph yet (common on fresh import before DAG flush).
                    # MUST open the known PAM config with is_config=True and attach the
                    # RESOURCE — never call config_resource() with the user record (that
                    # treated the pamUser as the resource and, for self-admin rotation,
                    # did link_user_to_resource(user, user) → ACL-to-self).
                    if not target_config_uid:
                        raise CommandError('', f'{bcolors.FAIL}Resource "{target_resource_uid}" is not associated '
                                               f'with any configuration. '
                                               f'{bcolors.OKBLUE}pam rotation edit -rs {target_resource_uid} '
                                               f'--config CONFIG{bcolors.ENDC}')
                    _dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key,
                                     target_config_uid, is_config=True, transmission_key=transmission_key)
                    if not _dag.linking_dag.has_graph:
                        _dag.edit_tunneling_config(rotation=True)
                    if not _dag.resource_belongs_to_config(target_resource_uid):
                        _dag.link_resource_to_config(target_resource_uid)
                    admin = kwargs.get('admin')
                    adm_rec = resolve_pam_record(params, kwargs.get('admin', None), rec_type='pamUser')
                    if adm_rec and isinstance(adm_rec, vault.TypedRecord):
                        admin = adm_rec.record_uid
                    if admin and not _dag.check_if_resource_has_admin(target_resource_uid):
                        # admin → resource ACL (correct even when admin == user / self-rotate)
                        _dag.link_user_to_resource(admin, target_resource_uid, is_admin=True)

                if not _dag.check_if_resource_has_admin(target_resource_uid):
                    raise CommandError('', f'PAM Resource "{target_resource_uid}'" does not have "
                                           "admin credentials. Please link an admin credential to this resource. "
                                           f"{bcolors.OKBLUE}pam rotation edit -rs {target_resource_uid} "
                                           f"--admin-user ADMIN{bcolors.ENDC}")
            current_record_rotation = params.record_rotation_cache.get(target_record.record_uid)

            if target_config_uid and (not _dag or not _dag.linking_dag.has_graph
                                      or _dag.record.record_uid != target_config_uid):
                _dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, target_config_uid,
                                 is_config=True, transmission_key=transmission_key)
                if not _dag.linking_dag.has_graph:
                    _dag.edit_tunneling_config(rotation=True)
            elif not _dag or not _dag.linking_dag.has_graph:
                if RecordV3.is_valid_ref_uid(target_resource_uid):
                    _dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, target_resource_uid,
                                     transmission_key=transmission_key)
                if not _dag or not _dag.linking_dag.has_graph:
                    raise CommandError('', f'{bcolors.FAIL}Record "{target_record.record_uid}" is not associated '
                                           f'with any configuration. '
                                           f'{bcolors.OKBLUE}pam rotation edit -r {target_record.record_uid} '
                                           f'--config CONFIG [--resource RESOURCE]{bcolors.ENDC}')
            # Noop and resource cannot be both assigned
            if noop_rotation:
                target_resource_uid = target_record.record_uid
                record_resource_uid = None
            else:
                if not RecordV3.is_valid_ref_uid(target_resource_uid):
                    # Get the resource configuration from DAG
                    resource_uids = _valid_record_uids(_dag.get_all_owners(target_record.record_uid))
                    if len(resource_uids) == 0 and pam_config:
                        resource_uids = _get_pam_config_resource_uids(pam_config)
                    if len(resource_uids) > 1:
                        # When processing folders, skip records with multiple resources
                        if folder_name:
                            skipped_records.append([
                                target_record.record_uid,
                                target_record.title,
                                'Multiple Resources',
                                f'Record is associated with {len(resource_uids)} resources. Use --record with --resource to configure individually.'
                            ])
                            return
                        else:
                            raise CommandError('', f'{bcolors.FAIL}Record "{target_record.record_uid}" is '
                                                   f'associated with multiple resources so you must supply '
                                                   f'{bcolors.OKBLUE}"--resource/-rs RESOURCE".{bcolors.ENDC}')
                    elif len(resource_uids) == 0:
                        raise CommandError('',
                                           f'{bcolors.FAIL}Record "{target_record.record_uid}" is not associated with'
                                           f' any resource. Please use {bcolors.OKBLUE}"pam rotation user '
                                           f'{target_record.record_uid} --resource RESOURCE" {bcolors.FAIL}to associate '
                                           f'it.{bcolors.ENDC}')
                    target_resource_uid = resource_uids[0]

                if (RecordV3.is_valid_ref_uid(target_resource_uid)
                        and not _dag.resource_belongs_to_config(target_resource_uid)):
                    # some rotations (iam_user/noop) link straight to pamConfiguration
                    if target_resource_uid != _dag.record.record_uid:
                        if target_config_uid:
                            _dag.link_resource_to_config(target_resource_uid)
                        else:
                            raise CommandError('',
                                               f'{bcolors.FAIL}Resource "{target_resource_uid}" is not associated with the '
                                               f'configuration of the user "{target_record.record_uid}". To associated the resources '
                                               f'to this config run {bcolors.OKBLUE}"pam rotation resource {target_resource_uid} '
                                               f'--config {_dag.record.record_uid}"{bcolors.ENDC}')
                if (RecordV3.is_valid_ref_uid(target_resource_uid)
                        and not _dag.user_belongs_to_resource(target_record.record_uid, target_resource_uid)):
                    old_resource_uid = _dag.get_resource_uid(target_record.record_uid)
                    if (RecordV3.is_valid_ref_uid(old_resource_uid)
                            and old_resource_uid != target_resource_uid):
                        print(
                            f'{bcolors.WARNING}User "{target_record.record_uid}" is associated with another resource: '
                            f'{old_resource_uid}. '
                            f'Now moving it to {target_resource_uid} and it will no longer be rotated on {old_resource_uid}.'
                            f'{bcolors.ENDC}')
                        _dag.link_user_to_resource(target_record.record_uid, old_resource_uid, belongs_to=False)
                    # a profile vertex must be created by set_record_rotation with pamProfile, which writes this link
                    if not kwargs.get('pam_profile'):
                        _dag.link_user_to_resource(target_record.record_uid, target_resource_uid, belongs_to=True)

            # 1. PAM Configuration UID
            record_config_uid = _dag.record.record_uid
            record_pam_config = pam_config
            if not record_config_uid:
                if current_record_rotation:
                    record_config_uid = current_record_rotation.get('configuration_uid')
                    pc = vault.KeeperRecord.load(params, record_config_uid)
                    if pc is None:
                        skipped_records.append(
                            [target_record.record_uid, target_record.title, 'PAM Configuration was deleted',
                             'Specify a configuration UID parameter [--config]'])
                        return
                    if not isinstance(pc, vault.TypedRecord) or pc.version != 6:
                        skipped_records.append(
                            [target_record.record_uid, target_record.title, 'PAM Configuration is invalid',
                             'Specify a configuration UID parameter [--config]'])
                        return
                    record_pam_config = pc
                else:
                    skipped_records.append(
                        [target_record.record_uid, target_record.title, 'No current PAM Configuration',
                         'Specify a configuration UID parameter [--config]'])
                    return

            # 2. Schedule
            record_schedule_data = resolve_record_schedule_data(
                schedule_data, current_record_rotation, schedule_config, record_pam_config)

            # 3. Password complexity
            if pwd_complexity_rule_list is None:
                if current_record_rotation:
                    pwd_complexity_rule_list_encrypted = utils.base64_url_decode(
                        current_record_rotation['pwd_complexity'])
                else:
                    pwd_complexity_rule_list_encrypted = b''
            else:
                if len(pwd_complexity_rule_list) > 0:
                    pwd_complexity_rule_list_encrypted = router_helper.encrypt_pwd_complexity(pwd_complexity_rule_list,
                                                                                              target_record.record_key)
                else:
                    pwd_complexity_rule_list_encrypted = b''

            # 4. Resource record
            # Noop and resource cannot be both assigned
            if not noop_rotation:
                record_resource_uid = target_resource_uid
                # IAM users are linked directly to config (target_resource_uid == config_uid)
                # In this case, resourceUid should be empty to preserve IAM rotation profile
                if record_resource_uid == _dag.record.record_uid:
                    record_resource_uid = None
                if record_resource_uid is None:
                    if current_record_rotation:
                        record_resource_uid = current_record_rotation.get('resource_uid')
                        # Also check if the cached resource_uid is actually the config UID
                        if record_resource_uid == record_config_uid:
                            record_resource_uid = None
                if record_resource_uid is None:
                    resource_field = record_pam_config.get_typed_field('pamResources')
                    if resource_field and isinstance(resource_field.value, list) and len(resource_field.value) > 0:
                        resources = resource_field.value[0]
                        if isinstance(resources, dict):
                            resource_uids = resources.get('resourceRef')
                            if isinstance(resource_uids, list) and len(resource_uids) > 0:
                                if len(resource_uids) == 1:
                                    record_resource_uid = resource_uids[0]
                                else:
                                    skipped_records.append([target_record.record_uid, target_record.title,
                                                            f'PAM Configuration: {len(resource_uids)} admin resources',
                                                            'Specify both configuration UID and resource UID  [--config, --resource]'])
                                    return

            disabled = False
            # 5. Enable rotation
            if kwargs.get('enable'):
                _dag.set_resource_allowed(target_resource_uid, rotation=True)
            elif kwargs.get('disable'):
                _dag.set_resource_allowed(target_resource_uid, rotation=False)
                disabled = True

            schedule = 'On-Demand'
            if isinstance(record_schedule_data, list) and len(record_schedule_data) > 0:
                if isinstance(record_schedule_data[0], dict):
                    schedule = record_schedule_data[0].get('type')
            complexity = ''
            if pwd_complexity_rule_list_encrypted:
                try:
                    decrypted_complexity = crypto.decrypt_aes_v2(pwd_complexity_rule_list_encrypted,
                                                                 target_record.record_key)
                    c = json.loads(decrypted_complexity.decode())
                    complexity = f"{c.get('length', 0)}," \
                                 f"{c.get('caps', 0)}," \
                                 f"{c.get('lowercase', 0)}," \
                                 f"{c.get('digits', 0)}," \
                                 f"{c.get('special', 0)}," \
                                 f"{c.get('specialChars', PAM_DEFAULT_SPECIAL_CHAR)}"
                except:
                    pass
            valid_records.append(
                [target_record.record_uid, target_record.title, not disabled, record_config_uid, record_resource_uid,
                 schedule,
                 complexity])

            # 6. Construct Request object
            rq = router_pb2.RouterRecordRotationRequest()
            rq.revision = resolve_record_rotation_revision(params, target_record.record_uid)
            rq.recordUid = utils.base64_url_decode(target_record.record_uid)
            rq.configurationUid = utils.base64_url_decode(record_config_uid)
            rq.resourceUid = utils.base64_url_decode(record_resource_uid) if record_resource_uid else b''
            rq.schedule = json.dumps(record_schedule_data) if record_schedule_data else ''
            rq.pwdComplexity = pwd_complexity_rule_list_encrypted
            rq.disabled = disabled
            if noop_rotation:
                rq.noop = True
                rq.resourceUid = b''  # Noop and resource cannot be both assigned
            # Service accounts (pam project import only - not CLI arguments): the Web Vault always sends both with
            # the rotation. serviceResources is the AUTHORITATIVE list of machines whose services/tasks this user
            # controls (absent = no change, empty list = clear all); updateServices maps to meta no_update_services.
            svc_uids = kwargs.get('service_resource_uids')
            if svc_uids is not None:
                rq.serviceResources.uids.extend(utils.base64_url_decode(u) for u in svc_uids)
            if kwargs.get('update_services') is not None:
                rq.updateServices = bool(kwargs.get('update_services'))
            r_requests.append(rq)

        # Main execute() logic starts here
        record_uids = set()  # type: set[str]

        folder_uids = set()
        record_pattern = ''
        record_name = kwargs.get('record_name')

        encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(params)
        if record_name:
            rec = resolve_pam_record(
                params, record_name, rec_type=PamConfigurationEditMixin.ROTATION_TARGET_RECORD_TYPES)
            if rec:
                record_uids.add(rec.record_uid)
            elif record_name in params.record_cache:
                record_uids.add(record_name)
            else:
                rs = try_resolve_path(params, record_name, find_all_matches=True)
                if rs is not None:
                    folder, record_title = rs
                    if record_title:
                        record_pattern = record_title
                        if isinstance(folder, BaseFolderNode):
                            folder_uids.add(folder.uid)
                        elif isinstance(folder, list):
                            for f in folder:
                                if isinstance(f, BaseFolderNode):
                                    folder_uids.add(f.uid)
                    else:
                        logging.warning('Record \"%s\" not found. Skipping.', record_name)

        folder_name = kwargs.get('folder_name')
        if folder_name:
            collected = collect_pam_folder_uids(params, folder_name)
            if collected:
                folder_uids.update(collected)
            else:
                logging.warning('Folder \"%s\" not found. Skipping.', folder_name)

        if record_name and folder_name:
            raise CommandError('', 'Cannot use both --record and --folder at the same time.')

        if folder_uids:
            regex = re.compile(fnmatch.translate(record_pattern), re.IGNORECASE).match if record_pattern else None
            for folder_uid in folder_uids:
                folder_records = records_in_folder(params, folder_uid)
                if not folder_records:
                    continue
                if record_pattern and record_pattern in folder_records:
                    record_uids.add(record_pattern)
                else:
                    for record_uid in folder_records:
                        if record_uid not in record_uids:
                            r = vault.KeeperRecord.load(params, record_uid)
                            if r:
                                if regex and not regex(r.title):
                                    continue
                                record_uids.add(record_uid)

        pam_records = []  # type: list[vault.TypedRecord]
        valid_record_types = ['pamDatabase', 'pamDirectory', 'pamMachine', 'pamUser', 'pamRemoteBrowser']
        for record_uid in record_uids:
            record = vault.KeeperRecord.load(params, record_uid)
            if record and isinstance(record, vault.TypedRecord) and record.record_type in valid_record_types:
                pam_records.append(record)

        if len(pam_records) == 0:
            rts = ', '.join(valid_record_types)
            raise CommandError('', f'No PAM record is found. Valid PAM record types: {rts}')
        else:
            if not kwargs.get('silent'):
                logging.info('Selected %d PAM record(s) for rotation', len(pam_records))

        if not trust_cache:
            # Refresh the local rotation cache before reading any cached revision below.
            # A stale rotation revision here would collide with a real rotation change made
            # elsewhere (another session, a scheduled rotation) since this cache was
            # last warmed, and the router rejects the update with an error like
            # mismatched_revision_blocking_update. Bulk callers that pre-warm record_rotation_cache
            # themselves (pam project import/extend) pass trust_cache=True and skip this.
            api.sync_down(params)

        schedule_config = kwargs.get('schedule_config') is True
        if schedule_config:
            refresh_vault_for_schedule_config(params)

        pam_configurations = {x.record_uid: x for x in vault_extensions.find_records(params, record_version=6) if
                              isinstance(x, vault.TypedRecord)}

        config_uid = kwargs.get('config')
        cfg_rec = resolve_pam_record(
            params, kwargs.get('config', None), rec_type=PamConfigurationEditMixin.PAM_CONFIG_RECORD_TYPES)
        if cfg_rec and cfg_rec.version == 6 and cfg_rec.record_type in PamConfigurationEditMixin.PAM_CONFIG_RECORD_TYPES:
            config_uid = cfg_rec.record_uid

        pam_config = None  # type: vault.TypedRecord | None
        if config_uid:
            if config_uid in pam_configurations:
                pam_config = pam_configurations[config_uid]
            elif cfg_rec and cfg_rec.record_uid == config_uid:
                pam_config = cfg_rec
            else:
                loaded = vault.KeeperRecord.load(params, config_uid)
                if (isinstance(loaded, vault.TypedRecord) and loaded.version == 6
                        and loaded.record_type in PamConfigurationEditMixin.PAM_CONFIG_RECORD_TYPES):
                    pam_config = loaded
                else:
                    raise CommandError('', f'Record uid {config_uid} is not a PAM Configuration record.')

        schedule_data = parse_schedule_data(kwargs)

        pwd_complexity = kwargs.get("pwd_complexity")
        pwd_complexity_rule_list = None  # type: dict | None
        if pwd_complexity is not None:
            if pwd_complexity:
                pwd_complexity_list = [s.strip() for s in pwd_complexity.split(',', maxsplit=5)]
                if len(pwd_complexity_list) < 5 or not all(n.isnumeric() for n in pwd_complexity_list[:5]):
                    raise CommandError('', 'Invalid rules to generate password. ''Format is "length, '
                                           'upper, lower, digits, symbols". Ex: 32,5,5,5,5[,SPECIAL CHARS]')

                special_chars = PAM_DEFAULT_SPECIAL_CHAR
                if len(pwd_complexity_list) == 6:

                    # Get the special characters.
                    # Only take chars in our special char list.
                    special_chars = ""
                    for char in PAM_DEFAULT_SPECIAL_CHAR:
                        if char in pwd_complexity_list[5]:
                            special_chars += char

                pwd_complexity_rule_list = {
                    'length': int(pwd_complexity_list[0]),
                    'caps': int(pwd_complexity_list[1]),
                    'lowercase': int(pwd_complexity_list[2]),
                    'digits': int(pwd_complexity_list[3]),
                    'special': int(pwd_complexity_list[4]),
                    'specialChars': special_chars
                }
            else:
                pwd_complexity_rule_list = {}

        resource_uid = kwargs.get('resource')
        res_rec = resolve_pam_record(
            params, kwargs.get('resource', None), rec_type=PamConfigurationEditMixin.PAM_RESOURCE_RECORD_TYPES)
        if res_rec and isinstance(res_rec, vault.TypedRecord):
            resource_uid = res_rec.record_uid

        skipped_header = ['record_uid', 'record_title', 'problem', 'description']
        skipped_records = []
        valid_header = ['record_uid', 'record_title', 'enabled', 'configuration_uid', 'resource_uid', 'schedule',
                        'complexity']
        valid_records = []

        r_requests = []  # type: list[router_pb2.RouterRecordRotationRequest]

        # Note: --folder, -fd FOLDER_NAME sets up General rotation
        # use --schedule-only, -so to preserve individual setups (General, IAM, NOOP)
        # use --iam-aad-config, -iac IAM_AAD_CONFIG_UID to convert to IAM User
        if kwargs.get('pam_profile'):
            if kwargs.get('iam_aad_config_uid') or kwargs.get('rotation_profile') not in (None, 'general'):
                raise CommandError('pam rotation edit',
                                   '--pam-profile supports the general rotation profile of a PAM User with --resource')
            not_users = [x.record_uid for x in pam_records if x.record_type != 'pamUser']
            if not_users:
                raise CommandError('pam rotation edit',
                                   f'--pam-profile applies to PAM User records only: {", ".join(not_users)}')
        for _record in pam_records:
            tmp_dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, _record.record_uid,
                                transmission_key=transmission_key)
            if _record.record_type in ['pamMachine', 'pamDatabase', 'pamDirectory', 'pamRemoteBrowser']:
                config_resource(tmp_dag, _record, config_uid, silent=kwargs.get('silent'))
            elif _record.record_type == 'pamUser':
                iam_aad_config_uid = kwargs.get('iam_aad_config_uid')
                rotation_profile = kwargs.get('rotation_profile')

                if iam_aad_config_uid and iam_aad_config_uid not in pam_configurations:
                    raise CommandError('', f'Record uid {iam_aad_config_uid} is not a PAM Configuration record.')

                if resource_uid and iam_aad_config_uid:
                    raise CommandError('', 'Cannot use both --resource and --iam-aad-config_uid at once.'
                                           ' --resource is used to configure users found on a resource.'
                                           ' --iam-aad-config-uid is used to configure AWS IAM or Azure AD users')

                # Handle --rotation-profile option
                if rotation_profile:
                    if rotation_profile == 'iam_user':
                        # Use iam_aad_config_uid if provided, otherwise try to get from current rotation or --config
                        effective_config_uid = iam_aad_config_uid or config_uid
                        if not effective_config_uid:
                            current_rotation = params.record_rotation_cache.get(_record.record_uid)
                            if current_rotation:
                                effective_config_uid = current_rotation.get('configuration_uid')
                        if not effective_config_uid:
                            raise CommandError('', 'IAM user rotation requires a PAM Configuration. '
                                                   'Use --config or --iam-aad-config to specify one.')
                        if effective_config_uid not in pam_configurations:
                            raise CommandError('',
                                               f'Record uid {effective_config_uid} is not a PAM Configuration record.')
                        config_iam_aad_user(tmp_dag, _record, effective_config_uid)
                    elif rotation_profile == 'scripts_only':
                        effective_config_uid = config_uid
                        if not effective_config_uid:
                            current_rotation = params.record_rotation_cache.get(_record.record_uid)
                            if current_rotation:
                                effective_config_uid = current_rotation.get('configuration_uid')
                        if not effective_config_uid:
                            raise CommandError('', 'Scripts-only rotation requires a PAM Configuration. '
                                                   'Use --config to specify one.')
                        if effective_config_uid not in pam_configurations:
                            raise CommandError('',
                                               f'Record uid {effective_config_uid} is not a PAM Configuration record.')
                        config_scripts_only_user(tmp_dag, _record, effective_config_uid)
                    elif rotation_profile == 'general':
                        # General rotation requires a resource
                        if not resource_uid:
                            raise CommandError('', 'General rotation profile requires --resource to be specified.')
                        config_user(tmp_dag, _record, resource_uid, config_uid, silent=kwargs.get('silent'))
                    elif rotation_profile == 'saas':

                        saas_config_uid = kwargs.get("saas_config_uid")  # type: str | None
                        if saas_config_uid is None:
                            raise CommandError('', 'SaaS rotation profile requires '
                                                   '--saas-config-uid to be specified.')

                        config_saas_user(_dag=tmp_dag, target_record=_record, saas_config_uid=saas_config_uid)
                        params.sync_data = True

                # NB! --folder=UID without --iam-aad-config, or --schedule-only converts to General rotation
                elif iam_aad_config_uid:
                    config_iam_aad_user(tmp_dag, _record, iam_aad_config_uid)
                else:
                    config_user(tmp_dag, _record, resource_uid, config_uid, silent=kwargs.get('silent'))

        force = kwargs.get('force') is True

        if len(skipped_records) > 0:
            skipped_header = [field_to_title(x) for x in skipped_header]
            dump_report_data(skipped_records, skipped_header, title='The following record(s) were skipped')

            if len(r_requests) > 0 and not force:
                answer = user_choice('\nDo you want to cancel password rotation?', 'Yn', 'Y')
                if answer.lower().startswith('y'):
                    return

        if len(r_requests) > 0:
            valid_header = [field_to_title(x) for x in valid_header]
            if not kwargs.get('silent'):
                dump_report_data(valid_records, valid_header, title='The following record(s) will be updated')
            if not force:
                answer = user_choice('\nDo you want to update password rotation?', 'Yn', 'Y')
                if answer.lower().startswith('n'):
                    return

            for rq in r_requests:
                record_uid = utils.base64_url_encode(rq.recordUid)
                if kwargs.get('pam_profile'):
                    rq.pamProfile = True
                try:
                    router_set_record_rotation_information(params, rq, transmission_key, encrypted_transmission_key,
                                                           encrypted_session_token)
                except KeeperApiError as kae:
                    if kwargs.get('raise_router_errors'):
                        raise       # bulk callers (pam project import / extend / update): throttles are retried, errors reported
                    logging.warning('Record "%s": Set rotation error "%s": %s',
                                    record_uid, kae.result_code, kae.message)
                except RouterResponseError as rre:
                    if kwargs.get('raise_router_errors'):
                        raise
                    logging.warning('Record "%s": Set rotation error: %s', record_uid, rre)
            params.sync_data = True


class PAMListRecordRotationCommand(Command):
    parser = argparse.ArgumentParser(
        prog='pam rotation list',
        description='List all configured PAM credential rotation schedules and their status.')
    parser.add_argument('--verbose', '-v', required=False, default=False, dest='is_verbose', action='store_true',
                        help='Verbose output')
    parser.add_argument('--format', dest='format', action='store', choices=['table', 'json'], default='table',
                        help='Output format (table, json)')

    def get_parser(self):
        return PAMListRecordRotationCommand.parser

    def execute(self, params, **kwargs):

        is_verbose = kwargs.get('is_verbose')
        format_type = kwargs.get('format') or 'table'

        rq = pam_pb2.PAMGenericUidsRequest()
        schedules_proto = router_get_rotation_schedules(params, rq)
        if schedules_proto:
            schedules = list(schedules_proto.schedules)
        else:
            schedules = []

        enterprise_all_controllers = list(gateway_helper.get_all_gateways(params))
        enterprise_controllers_connected_resp = router_get_connected_gateways(params)
        enterprise_controllers_connected_uids_bytes = []
        if enterprise_controllers_connected_resp and enterprise_controllers_connected_resp.controllers:
            enterprise_controllers_connected_uids_bytes = \
                [x.controllerUid for x in enterprise_controllers_connected_resp.controllers]

        all_pam_config_records = pam_configurations_get_all(params)
        table = []

        if format_type == 'json':
            headers = ['record_uid', 'record_title', 'record_type', 'schedule', 'gateway']
            if is_verbose:
                headers.append('gateway_uid')
            headers.append('pam_configuration')
            if is_verbose:
                headers.append('pam_configuration_uid')
        else:
            headers = []
            headers.append('Record UID')
            headers.append('Record Title')
            headers.append('Record Type')
            headers.append('Schedule')

            headers.append('Gateway')
            if is_verbose:
                headers.append('Gateway UID')

            headers.append('PAM Configuration (Type)')
            if is_verbose:
                headers.append('PAM Configuration UID')

        for s in schedules:
            row = []

            record_uid = utils.base64_url_encode(s.recordUid)
            controller_uid = s.controllerUid
            controller_details = next(
                (ctr for ctr in enterprise_all_controllers if ctr.controllerUid == controller_uid), None)
            configuration_uid = s.configurationUid
            configuration_uid_str = utils.base64_url_encode(configuration_uid)
            pam_configuration = next((pam_config for pam_config in all_pam_config_records if
                                      pam_config.get('record_uid') == configuration_uid_str), None)

            is_controller_online = any(
                (poc for poc in enterprise_controllers_connected_uids_bytes if poc == controller_uid))

            if record_exists_in_vault(params, record_uid):
                record_accessible = True
                record_title, record_type = get_vault_record_title_type(params, record_uid)
            else:
                record_accessible = False
                record_title = '[record inaccessible]'
                record_type = '[record inaccessible]'

            if record_type != "pamUser":
                # only pamUser records are supported for rotation
                continue

            if format_type == 'json':
                row.append(record_uid)
                row.append(record_title or '[untitled]')
                row.append(record_type or '[unknown]')
            else:
                row_color = bcolors.HIGHINTENSITYWHITE if record_accessible else bcolors.WHITE
                row.append(f'{row_color}{record_uid}')
                row.append(record_title or '[untitled]')
                row.append(record_type or '[unknown]')

            if s.noSchedule is True:
                # Per Sergey A:
                # > noSchedule=true means manual
                # > false is by default in proto and matches the default state for most records (would have a schedule)
                schedule_str = '[Manual Rotation]'
            else:
                if s.scheduleData:
                    schedule_arr = s.scheduleData.replace('RotateActionJob|', '').split('.')
                    if len(schedule_arr) == 4:
                        schedule_str = f'{schedule_arr[0]} on {schedule_arr[1]} at {schedule_arr[2]} UTC with interval count of {schedule_arr[3]}'
                    elif len(schedule_arr) == 3:
                        schedule_str = f'{schedule_arr[0]} at {schedule_arr[1]} UTC with interval count of {schedule_arr[2]}'
                    else:
                        schedule_str = s.scheduleData
                else:
                    schedule_str = '[empty]'

            if format_type == 'json':
                row.append(schedule_str)
            else:
                if schedule_str == '[empty]':
                    row.append(f'{bcolors.FAIL}[empty]')
                else:
                    row.append(f'{schedule_str}')

            # Controller Info
            connected_controller = None
            if enterprise_controllers_connected_resp and controller_details:
                router_controllers = {controller.controllerUid: controller for controller in
                                      list(enterprise_controllers_connected_resp.controllers)}
                connected_controller = router_controllers.get(controller_details.controllerUid)

            if format_type == 'json':
                if controller_details:
                    row.append(controller_details.controllerName)
                else:
                    row.append('[Does not exist]')
                if is_verbose:
                    row.append(utils.base64_url_encode(controller_uid))
            else:
                if connected_controller:
                    controller_stat_color = bcolors.OKGREEN
                else:
                    controller_stat_color = bcolors.WHITE

                controller_color = bcolors.WHITE
                if is_controller_online:
                    controller_color = bcolors.OKGREEN

                if controller_details:
                    row.append(f'{controller_stat_color}{controller_details.controllerName}{bcolors.ENDC}')
                else:
                    row.append(f'{controller_stat_color}[Does not exist]{bcolors.ENDC}')

                if is_verbose:
                    row.append(f'{controller_color}{utils.base64_url_encode(controller_uid)}{bcolors.ENDC}')

            if not pam_configuration:
                if format_type == 'json':
                    if not is_verbose:
                        row.append('[No config found]')
                    else:
                        row.append(
                            f'[No config found. Looks like configuration {configuration_uid_str} was removed '
                            f'but rotation schedule was not modified]')
                else:
                    if not is_verbose:
                        row.append(f"{bcolors.FAIL}[No config found]{bcolors.ENDC}")
                    else:
                        row.append(
                            f"{bcolors.FAIL}[No config found. Looks like configuration {configuration_uid_str} was removed but rotation schedule was not modified{bcolors.ENDC}")

            else:
                pam_config_name, pam_config_type = get_vault_record_title_type(params, configuration_uid_str)
                if pam_config_name == '[record inaccessible]':
                    try:
                        pam_data_decrypted = pam_decrypt_configuration_data(pam_configuration)
                        pam_config_name = pam_data_decrypted.get('title') or pam_config_name
                        pam_config_type = pam_data_decrypted.get('type') or '[unknown]'
                    except Exception as exc:
                        logging.warning(
                            'Rotation list: PAM configuration %s is not accessible in the vault '
                            'and could not be decrypted from router data: %s',
                            configuration_uid_str,
                            exc,
                        )
                    if pam_config_name == '[record inaccessible]':
                        logging.warning(
                            'Rotation list: PAM configuration %s title/type remain inaccessible',
                            configuration_uid_str,
                        )
                row.append(f"{pam_config_name or '[untitled]'} ({pam_config_type or '[unknown]'})")

            if is_verbose:
                if format_type == 'json':
                    row.append(utils.base64_url_encode(configuration_uid))
                else:
                    row.append(f'{utils.base64_url_encode(configuration_uid)}{bcolors.ENDC}')

            table.append(row)

        table.sort(key=lambda x: (x[1] or ''))

        report = dump_report_data(table, headers, fmt=format_type, filename="",
                                  row_number=False, column_width=None)
        if format_type == 'json':
            return report

        print(f"\n{bcolors.OKBLUE}----------------------------------------------------------{bcolors.ENDC}")
        print(f"{bcolors.OKBLUE}Example to rotate record to which this user has access to:{bcolors.ENDC}")
        print(f"\t{bcolors.OKBLUE}pam action rotate -r [RECORD UID]{bcolors.ENDC}")


class PAMGatewayListCommand(Command):
    parser = argparse.ArgumentParser(
        prog='dr-gateway',
        description='List deployed KeeperPAM Gateways, their online status, and version info.')
    parser.add_argument('--force', '-f', required=False, default=False, dest='is_force', action='store_true',
                        help='Force retrieval of gateways')
    parser.add_argument('--verbose', '-v', required=False, default=False, dest='is_verbose', action='store_true',
                        help='Verbose output')
    parser.add_argument('--format', dest='format', action='store', choices=['table', 'json'], default='table',
                        help='Output format (table, json)')
    parser.add_argument('--online', '-o', required=False, default=False, dest='online_only', action='store_true',
                        help='Show only online gateways')

    def get_parser(self):
        return PAMGatewayListCommand.parser

    def execute(self, params, **kwargs):

        is_force = kwargs.get('is_force')
        is_verbose = kwargs.get('is_verbose')
        format_type = kwargs.get('format', 'table')
        online_only = kwargs.get('online_only', False)

        is_router_down = False
        krouter_url = router_helper.get_router_url(params)
        enterprise_controllers_connected = None
        try:
            enterprise_controllers_connected = router_get_connected_gateways(params)

        except requests.exceptions.ConnectionError:
            is_router_down = True
            if not is_force:
                logging.warning(f"Looks like router is down. Use '{bcolors.OKGREEN}-f{bcolors.ENDC}' flag to "
                                f"retrieve list of all available routers associated with your enterprise.\n\nRouter"
                                f" URL [{krouter_url}]")
                return
            else:
                logging.info(f"{bcolors.WARNING}Looks like router is down. Router URL [{krouter_url}]{bcolors.ENDC}")

        except Exception as e:
            logging.warning("Unhandled error during retrieval of the connected gateways.")
            raise e

        enterprise_controllers_all = gateway_helper.get_all_gateways(params)

        if not enterprise_controllers_all:
            if format_type == 'json':
                return json.dumps({"gateways": [], "message": "This Enterprise does not have Gateways yet."})
            else:
                print(
                    f"{bcolors.OKBLUE}\nThis Enterprise does not have Gateways yet. To create new Gateway, use command "
                    f"`{bcolors.ENDC}{bcolors.OKGREEN}pam gateway new{bcolors.ENDC}{bcolors.OKBLUE}`\n\n"
                    f"NOTE: If you have added new Gateway, you might still need to initialize it before it is "
                    f"listed.{bcolors.ENDC}")
            return

        table = []
        gateways_data = []

        if format_type == 'json':
            headers = ['ksm_app_name_uid', 'gateway_name', 'gateway_uid', 'status', 'gateway_version']
            if is_verbose:
                headers.extend(['device_name', 'device_token', 'created_on', 'last_modified', 'node_id',
                                'os', 'os_release', 'machine_type', 'os_version'])
        else:
            headers = []
            headers.append('KSM Application Name (UID)')
            headers.append('Gateway Name')
            headers.append('Gateway UID')
            headers.append('Status')
            headers.append('Gateway Version')

            if is_verbose:
                headers.append('Device Name')
                headers.append('Device Token')
                headers.append('Created On')
                headers.append('Last Modified')
                headers.append('Node ID')
                headers.append('OS')
                headers.append('OS Release')
                headers.append('Machine Type')
                headers.append('OS Version')

        # Create a lookup dictionary for connected controllers - group by controllerUid
        # Since multiple instances can have the same controllerUid, we need to store them as a list
        connected_controllers_dict = {}
        if enterprise_controllers_connected:
            for controller in list(enterprise_controllers_connected.controllers):
                if controller.controllerUid not in connected_controllers_dict:
                    connected_controllers_dict[controller.controllerUid] = []
                connected_controllers_dict[controller.controllerUid].append(controller)

        gateway_counts = {'online': 0, 'offline': 0, 'total': len(enterprise_controllers_all)}

        # Process each gateway and handle multiple instances
        for c in enterprise_controllers_all:
            gateway_uid_bytes = c.controllerUid
            gateway_uid_str = utils.base64_url_encode(c.controllerUid)

            connected_instances = connected_controllers_dict.get(gateway_uid_bytes, [])

            is_online = not is_router_down and len(connected_instances) > 0
            if is_router_down:
                pass
            elif is_online:
                gateway_counts['online'] += 1
            else:
                gateway_counts['offline'] += 1

            if online_only and not is_online:
                continue

            ksm_app_uid_str = utils.base64_url_encode(c.applicationUid)
            ksm_app_name, ksm_app_accessible, ksm_app_info_plain = KSMCommand.get_ksm_app_display_info(
                params, ksm_app_uid_str)

            # Check if this is gateway pool
            is_pool = len(connected_instances) > 1

            # Determine overall status for the gateway
            if is_router_down:
                overall_status = 'UNKNOWN'
            elif len(connected_instances) > 0:
                overall_status = f"ONLINE ({len(connected_instances)} instances)" if is_pool else "ONLINE"
            else:
                overall_status = "OFFLINE"

            # For a single instance or offline gateways, display as before
            if not is_pool:
                connected_controller = connected_instances[0] if connected_instances else None

                # Version information
                version = ""
                version_parts = []
                if connected_controller and hasattr(connected_controller, 'version') and connected_controller.version:
                    version_parts = connected_controller.version.split(';')
                    version = version_parts[0] if version_parts else connected_controller.version

                status = overall_status

                gateway_data = {
                    "ksm_app_name": ksm_app_name,
                    "ksm_app_uid": ksm_app_uid_str,
                    "ksm_app_accessible": ksm_app_accessible,
                    "gateway_name": c.controllerName,
                    "gateway_uid": gateway_uid_str,
                    "status": status,
                    "gateway_version": version,
                    "max_instances": getattr(c, 'maxInstanceCount', 0) or 1
                }

                if is_verbose:
                    os_name = version_parts[1] if len(version_parts) > 1 else ""
                    os_release = version_parts[2] if len(version_parts) > 2 else ""
                    machine_type = version_parts[3] if len(version_parts) > 3 else ""
                    os_version = version_parts[4] if len(version_parts) > 4 else ""

                    gateway_data.update({
                        "device_name": c.deviceName,
                        "device_token": c.deviceToken,
                        "created_on": datetime.fromtimestamp(c.created / 1000).strftime('%Y-%m-%d %H:%M:%S'),
                        "last_modified": datetime.fromtimestamp(c.lastModified / 1000).strftime('%Y-%m-%d %H:%M:%S'),
                        "node_id": c.nodeId,
                        "os": os_name,
                        "os_release": os_release,
                        "machine_type": machine_type,
                        "os_version": os_version
                    })

                gateways_data.append(gateway_data)

                if format_type == 'table':
                    row_color = ''
                    if not is_router_down:
                        row_color = bcolors.FAIL
                        if connected_controller:
                            row_color = bcolors.OKGREEN

                    row = []
                    row.append(
                        f'{row_color if ksm_app_accessible else bcolors.WHITE}{ksm_app_info_plain}{bcolors.ENDC}')
                    row.append(f'{row_color}{c.controllerName}{bcolors.ENDC}')
                    row.append(f'{row_color}{gateway_uid_str}{bcolors.ENDC}')
                    row.append(f'{row_color}{status}{bcolors.ENDC}')
                    row.append(f'{row_color}{version}{bcolors.ENDC}')

                    if is_verbose:
                        row.append(f'{row_color}{c.deviceName}{bcolors.ENDC}')
                        row.append(f'{row_color}{c.deviceToken}{bcolors.ENDC}')
                        row.append(f'{row_color}{datetime.fromtimestamp(c.created / 1000)}{bcolors.ENDC}')
                        row.append(f'{row_color}{datetime.fromtimestamp(c.lastModified / 1000)}{bcolors.ENDC}')
                        row.append(f'{row_color}{c.nodeId}{bcolors.ENDC}')
                        row.append(f'{row_color}{os_name}{bcolors.ENDC}')
                        row.append(f'{row_color}{os_release}{bcolors.ENDC}')
                        row.append(f'{row_color}{machine_type}{bcolors.ENDC}')
                        row.append(f'{row_color}{os_version}{bcolors.ENDC}')

                    table.append(row)
            else:
                # Multi-instance pool - display parent gateway then instances
                if format_type == 'json':
                    # For JSON, create a gateway object with instances array
                    instances_data = []
                    for idx, instance in enumerate(connected_instances, 1):
                        version_parts = []
                        version = ""
                        if hasattr(instance, 'version') and instance.version:
                            version_parts = instance.version.split(';')
                            version = version_parts[0] if version_parts else instance.version

                        instance_data = {
                            "instance_number": idx,
                            "status": "ONLINE",
                            "gateway_version": version,
                            "ip_address": instance.ipAddress if hasattr(instance, 'ipAddress') else "",
                            "connected_on": instance.connectedOn
                        }

                        if is_verbose:
                            os_name = version_parts[1] if len(version_parts) > 1 else ""
                            os_release = version_parts[2] if len(version_parts) > 2 else ""
                            machine_type = version_parts[3] if len(version_parts) > 3 else ""
                            os_version = version_parts[4] if len(version_parts) > 4 else ""

                            instance_data.update({
                                "os": os_name,
                                "os_release": os_release,
                                "machine_type": machine_type,
                                "os_version": os_version
                            })

                        instances_data.append(instance_data)

                    gateway_data = {
                        "ksm_app_name": ksm_app_name,
                        "ksm_app_uid": ksm_app_uid_str,
                        "ksm_app_accessible": ksm_app_accessible,
                        "gateway_name": c.controllerName,
                        "gateway_uid": gateway_uid_str,
                        "status": overall_status,
                        "max_instances": getattr(c, 'maxInstanceCount', 0) or 1,
                        "instances": instances_data
                    }

                    if is_verbose:
                        gateway_data.update({
                            "device_name": c.deviceName,
                            "device_token": c.deviceToken,
                            "created_on": datetime.fromtimestamp(c.created / 1000).strftime('%Y-%m-%d %H:%M:%S'),
                            "last_modified": datetime.fromtimestamp(c.lastModified / 1000).strftime(
                                '%Y-%m-%d %H:%M:%S'),
                            "node_id": c.nodeId
                        })

                    gateways_data.append(gateway_data)
                else:
                    # For table format, show parent row then indented instance rows
                    row_color = bcolors.OKGREEN

                    # Parent gateway row
                    row = []
                    row.append(
                        f'{row_color if ksm_app_accessible else bcolors.WHITE}{ksm_app_info_plain}{bcolors.ENDC}')
                    row.append(f'{row_color}{c.controllerName}{bcolors.ENDC}')
                    row.append(f'{row_color}{gateway_uid_str}{bcolors.ENDC}')
                    row.append(f'{row_color}{overall_status}{bcolors.ENDC}')
                    row.append('')  # Empty version column for pool parent

                    if is_verbose:
                        row.append(f'{row_color}{c.deviceName}{bcolors.ENDC}')
                        row.append(f'{row_color}{c.deviceToken}{bcolors.ENDC}')
                        row.append(f'{row_color}{datetime.fromtimestamp(c.created / 1000)}{bcolors.ENDC}')
                        row.append(f'{row_color}{datetime.fromtimestamp(c.lastModified / 1000)}{bcolors.ENDC}')
                        row.append(f'{row_color}{c.nodeId}{bcolors.ENDC}')
                        row.append('')
                        row.append('')
                        row.append('')
                        row.append('')

                    table.append(row)

                    # Instance rows
                    for idx, instance in enumerate(connected_instances, 1):
                        version_parts = []
                        version = ""
                        if hasattr(instance, 'version') and instance.version:
                            version_parts = instance.version.split(';')
                            version = version_parts[0] if version_parts else instance.version

                        ip_address = instance.ipAddress if hasattr(instance, 'ipAddress') else ""
                        connected_on = datetime.fromtimestamp(instance.connectedOn / 1000).strftime(
                            '%Y-%m-%d %H:%M:%S') if hasattr(instance, 'connectedOn') else ""

                        instance_row = []
                        instance_row.append('')  # Empty KSM app column
                        instance_row.append(f'{row_color}  |- Instance {idx} (connected: {connected_on}){bcolors.ENDC}')
                        instance_row.append(f'{row_color}{ip_address}{bcolors.ENDC}')
                        instance_row.append(f'{row_color}ONLINE{bcolors.ENDC}')
                        instance_row.append(f'{row_color}{version}{bcolors.ENDC}')

                        if is_verbose:
                            os_name = version_parts[1] if len(version_parts) > 1 else ""
                            os_release = version_parts[2] if len(version_parts) > 2 else ""
                            machine_type = version_parts[3] if len(version_parts) > 3 else ""
                            os_version = version_parts[4] if len(version_parts) > 4 else ""

                            instance_row.append('')
                            instance_row.append('')
                            instance_row.append(
                                f'{row_color}{datetime.fromtimestamp(instance.connectedOn / 1000) if hasattr(instance, "connectedOn") else ""}{bcolors.ENDC}')
                            instance_row.append('')
                            instance_row.append('')
                            instance_row.append(f'{row_color}{os_name}{bcolors.ENDC}')
                            instance_row.append(f'{row_color}{os_release}{bcolors.ENDC}')
                            instance_row.append(f'{row_color}{machine_type}{bcolors.ENDC}')
                            instance_row.append(f'{row_color}{os_version}{bcolors.ENDC}')

                        table.append(instance_row)

        if format_type == 'json':
            # Sort JSON data by status and app name
            gateways_data.sort(key=lambda x: (x['status'], (x['ksm_app_name'] or '').lower()))

            if is_verbose:
                krouter_host = get_router_url(params)
                result = {
                    "router_host": krouter_host,
                    "gateways": gateways_data
                }
            else:
                result = {"gateways": gateways_data}

            if online_only:
                result["gateway_counts"] = gateway_counts

            return json.dumps(result, indent=2)
        else:
            # Separate rows into groups: each parent with its instances
            sorted_groups = []
            current_group = []

            for row in table:
                # If the first column is not empty, this is a parent row
                if row[0]:
                    if current_group:
                        sorted_groups.append(current_group)
                    current_group = [row]
                else:
                    # This is an instance row, add to the current group
                    current_group.append(row)

            if current_group:
                sorted_groups.append(current_group)

            sorted_groups.sort(key=lambda group: (group[0][3] or '', group[0][0].lower()))

            table = []
            for group in sorted_groups:
                table.extend(group)

            if is_verbose:
                krouter_host = get_router_url(params)
                print(f"\n{bcolors.BOLD}Router Host: {bcolors.OKBLUE}{krouter_host}{bcolors.ENDC}\n")

            dump_report_data(table, headers, fmt='table', filename="",
                             row_number=False, column_width=None)

            if online_only:
                print(
                    f"\n{bcolors.BOLD}Gateways: "
                    f"{bcolors.OKGREEN}Online: {gateway_counts['online']}{bcolors.ENDC}, "
                    f"{bcolors.FAIL}Offline: {gateway_counts['offline']}{bcolors.ENDC}, "
                    f"Total: {gateway_counts['total']}{bcolors.ENDC}\n"
                )


class PAMConfigurationListCommand(Command):
    parser = argparse.ArgumentParser(
        prog='pam config list',
        description='List PAM Configurations (local, AWS, Azure, GCP, Domain, Network) in the vault.')
    parser.add_argument('--config', '-c', required=False, dest='pam_configuration', action='store',
                        help='Specific PAM Configuration UID')
    parser.add_argument('--verbose', '-v', required=False, dest='verbose', action='store_true', help='Verbose')
    parser.add_argument('--format', dest='format', action='store', choices=['table', 'json'], default='table',
                        help='Output format (table, json)')

    def get_parser(self):
        return PAMConfigurationListCommand.parser

    def execute(self, params, **kwargs):
        pam_configuration_uid = kwargs.get('pam_configuration')
        is_verbose = kwargs.get('verbose')
        format_type = kwargs.get('format', 'table')

        if not pam_configuration_uid:  # Print ALL root level configs
            result = PAMConfigurationListCommand.print_root_rotation_setting(params, is_verbose, format_type)
            if format_type == 'json' and result:
                return result
        else:  # Print element configs (config that is not a root)
            result = PAMConfigurationListCommand.print_pam_configuration_details(params, pam_configuration_uid,
                                                                                 is_verbose, format_type)
            if format_type == 'json' and result:
                return result

            if format_type == 'table':  # Only print tunneling config for table format
                encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(params)
                tmp_dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, pam_configuration_uid,
                                    is_config=True, transmission_key=transmission_key)
                tmp_dag.print_tunneling_config(pam_configuration_uid, None)

    @staticmethod
    def _allowed_settings_dag_to_json(allowed):
        # type: (dict) -> dict
        """Maps PAM graph allowedSettings to JSON keys matching pam config edit/new flags."""
        if not allowed:
            allowed = {}
        return {
            'connections': allowed.get('connections'),
            'tunneling': allowed.get('portForwards'),
            'rotation': allowed.get('rotation'),
            'remote_browser_isolation': allowed.get('remoteBrowserIsolation'),
            'connections_recording': allowed.get('sessionRecording'),
            'typescript_recording': allowed.get('typescriptRecording'),
            'ai_threat_detection': allowed.get('aiEnabled'),
            'ai_terminate_session_on_detection': allowed.get('aiSessionTerminate'),
        }

    @staticmethod
    def _domain_administrative_credential_uid(configuration):
        # type: (vault.KeeperRecord) -> str | None
        if not isinstance(configuration, vault.TypedRecord) or \
                configuration.record_type != 'pamDomainConfiguration':
            return None
        prf = configuration.get_typed_field('pamResources')
        if not prf or not prf.value or not isinstance(prf.value[0], dict):
            return None
        return prf.value[0].get('adminCredentialRef') or None

    @staticmethod
    def _pam_config_allowed_settings_json(params, config_uid):
        try:
            encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(params)
            tmp_dag = TunnelDAG(
                params, encrypted_session_token, encrypted_transmission_key, config_uid,
                is_config=True, transmission_key=transmission_key,
            )
            tmp_dag.linking_dag.load()
            vertex = tmp_dag.linking_dag.get_vertex(config_uid)
            content = get_vertex_content(vertex) if vertex else None
            a = (content or {}).get('allowedSettings')
            if a is None:
                a = {}
            return PAMConfigurationListCommand._allowed_settings_dag_to_json(a)
        except Exception as e:
            logging.getLogger(__name__).debug('PAM config allowedSettings: %s', e)
            return PAMConfigurationListCommand._allowed_settings_dag_to_json({})

    @staticmethod
    def print_pam_configuration_details(params, config_uid, is_verbose=False, format_type='table'):
        configuration = vault.KeeperRecord.load(params, config_uid)
        if not configuration:
            if format_type == 'json':
                return json.dumps({"error": f'Configuration {config_uid} not found'})
            else:
                raise Exception(f'Configuration {config_uid} not found')
        if configuration.version != 6:
            if format_type == 'json':
                return json.dumps({"error": f'{config_uid} is not PAM Configuration'})
            else:
                raise Exception(f'{config_uid} is not PAM Configuration')
        if not isinstance(configuration, vault.TypedRecord):
            if format_type == 'json':
                return json.dumps({"error": f'{config_uid} is not PAM Configuration'})
            else:
                raise Exception(f'{config_uid} is not PAM Configuration')

        facade = PamConfigurationRecordFacade()
        facade.record = configuration

        folder_info = resolve_pam_config_folder_info(
            params, facade, configuration.record_uid)

        if format_type == 'json':
            config_data = {
                "uid": configuration.record_uid,
                "name": configuration.title,
                "config_type": configuration.record_type,
                "gateway_uid": facade.controller_uid,
                "gateway_name": facade.title,
                "resource_record_uids": facade.resource_ref,
                "fields": {}
            }
            config_data.update(pam_folder_json_payload(folder_info))

            for field in itertools.chain(configuration.fields, configuration.custom):
                if field.type in ('pamResources', 'fileRef'):
                    continue
                values = list(field.get_external_value())
                if not values:
                    continue
                field_name = field.label if field.label else field.type
                if field.type == 'schedule':
                    field_name = 'Default Schedule'

                config_data["fields"][field_name] = values

            if configuration.record_type == 'pamDomainConfiguration':
                config_data['domain_administrative_credential'] = (
                    PAMConfigurationListCommand._domain_administrative_credential_uid(configuration))

            if is_verbose:
                config_data['allowed_settings'] = PAMConfigurationListCommand._pam_config_allowed_settings_json(
                    params, configuration.record_uid)

            return json.dumps(config_data, indent=2)
        else:
            table = []
            header = ['name', 'value']
            table.append(['UID', configuration.record_uid])
            table.append(['Name', configuration.title])
            table.append(['Config Type', configuration.record_type])
            table.append(['Folder', format_pam_folder_display(folder_info)])
            table.append(['Gateway UID', facade.controller_uid])
            table.append(['Resource Record UIDs', facade.resource_ref])

            for field in itertools.chain(configuration.fields, configuration.custom):
                if field.type in ('pamResources', 'fileRef'):
                    continue
                values = list(field.get_external_value())
                if not values:
                    continue
                field_name = field.get_field_name()
                if field.type == 'schedule':
                    field_name = 'Default Schedule'

                table.append([field_name, values])
            dump_report_data(table, header, no_header=True, right_align=(0,))

    @staticmethod
    def print_root_rotation_setting(params, is_verbose=False, format_type='table'):
        configurations = list(vault_extensions.find_records(params, record_version=6))
        facade = PamConfigurationRecordFacade()

        configs_data = []
        table = []

        if format_type == 'json':
            headers = ['uid', 'config_name', 'config_type', 'folder', 'gateway_uid', 'resource_record_uids']
            if is_verbose:
                headers.append('fields')
        else:
            headers = ['UID', 'Config Name', 'Config Type', 'Folder', 'Gateway UID', 'Resource Record UIDs']
            if is_verbose:
                headers.append('Fields')

        for c in configurations:  # type: vault.TypedRecord
            if c.record_type in ('pamAwsConfiguration', 'pamAzureConfiguration', 'pamGcpConfiguration',
                                 'pamDomainConfiguration', 'pamNetworkConfiguration', 'pamOciConfiguration',
                                 'pamGitHubConfiguration', 'pamHashiCorpConfiguration'):
                facade.record = c
                folder_info = resolve_pam_config_folder_info(
                    params, facade, c.record_uid)
                if folder_info and folder_info.get('type') != 'unknown':
                    folder_display = format_pam_folder_display(folder_info)

                    if format_type == 'json':
                        config_data = {
                            "uid": c.record_uid,
                            "config_name": c.title,
                            "config_type": c.record_type,
                            "gateway_uid": facade.controller_uid,
                            "resource_record_uids": facade.resource_ref
                        }
                        config_data.update(pam_folder_json_payload(folder_info))

                        if is_verbose:
                            fields = {}
                            for field in itertools.chain(c.fields, c.custom):
                                if field.type in ('pamResources', 'fileRef'):
                                    continue
                                value = ', '.join(field.get_external_value())
                                if value:
                                    fields[field.get_field_name()] = value
                            config_data["fields"] = fields

                        configs_data.append(config_data)
                    else:
                        row = [c.record_uid, c.title, c.record_type, folder_display,
                               facade.controller_uid, facade.resource_ref]

                        if is_verbose:
                            fields = []
                            for field in itertools.chain(c.fields, c.custom):
                                if field.type in ('pamResources', 'fileRef'):
                                    continue
                                value = ', '.join(field.get_external_value())
                                if value:
                                    fields.append(f'{field.get_field_name()}: {value}')
                            row.append(fields)

                        table.append(row)
                else:
                    logging.warning(f'Following configuration folder was not found: UID: %s, Title: %s',
                                    c.record_uid, c.title)
            else:
                logging.warning('Following configuration has unsupported type: UID: %s, Title: %s', c.record_uid,
                                c.title)

        if format_type == 'json':
            configs_data.sort(key=lambda x: x['config_name'] or '')
            return json.dumps({"configurations": configs_data}, indent=2)
        else:
            table.sort(key=lambda x: (x[1] or ''))
            dump_report_data(table, headers, fmt='table', filename="", row_number=False, column_width=None)


common_parser = argparse.ArgumentParser(add_help=False)
common_parser.add_argument('--environment', '-env', dest='config_type', action='store',
                           choices=['local', 'aws', 'azure', 'gcp', 'domain', 'oci', 'github', 'hashicorp'], help='PAM Configuration Type')
common_parser.add_argument('--title', '-t', dest='title', action='store', help='Title of the PAM Configuration')
common_parser.add_argument('--gateway', '-g', dest='gateway_uid', action='store', help='Gateway UID or Name')
common_parser.add_argument('--shared-folder', '-sf', dest='shared_folder_uid', action='store',
                           help='Shared Folder or Nested Share Folder where this PAM Configuration is stored. '
                                'Should be one of the folders to which the gateway has access.')
common_parser.add_argument('--schedule', '-sc', dest='default_schedule', action='store',
                           help='Default Schedule: Use CRON syntax')
common_parser.add_argument('--port-mapping', '-pm', dest='port_mapping', action='append', help='Port Mapping')
common_parser.add_argument('--identity-provider', '-idp', dest='identity_provider_uid',
                           action='store', help='Identity Provider UID')
network_group = common_parser.add_argument_group('network', 'Local network configuration')
network_group.add_argument('--network-id', dest='network_id', action='store', help='Network ID')
network_group.add_argument('--network-cidr', dest='network_cidr', action='store', help='Network CIDR')
aws_group = common_parser.add_argument_group('aws', 'AWS configuration')
aws_group.add_argument('--aws-id', dest='aws_id', action='store', help='AWS ID')
aws_group.add_argument('--access-key-id', dest='access_key_id', action='store', help='Access Key Id')
aws_group.add_argument('--access-secret-key', dest='access_secret_key', action='store', help='Access Secret Key')
aws_group.add_argument('--region-name', dest='region_names', action='append', help='Region Names')
azure_group = common_parser.add_argument_group('azure', 'Azure configuration')
azure_group.add_argument('--azure-id', dest='azure_id', action='store', help='Azure Id')
azure_group.add_argument('--client-id', dest='client_id', action='store', help='Client Id')
azure_group.add_argument('--client-secret', dest='client_secret', action='store', help='Client Secret')
azure_group.add_argument('--subscription_id', dest='subscription_id', action='store',
                         help='Subscription Id')
azure_group.add_argument('--tenant-id', dest='tenant_id', action='store', help='Tenant Id')
azure_group.add_argument('--resource-group', dest='resource_groups', action='append', help='Resource Group')
domain_group = common_parser.add_argument_group('domain', 'Domain configuration')
domain_group.add_argument('--domain-id', dest='domain_id', action='store', help='Domain ID')
domain_group.add_argument('--domain-hostname', dest='domain_hostname', action='store', help='Domain hostname')
domain_group.add_argument('--domain-port', dest='domain_port', action='store', help='Domain port')
domain_group.add_argument('--domain-use-ssl', dest='domain_use_ssl', choices=['true', 'false'],
                          help='Domain use SSL flag')
domain_group.add_argument('--domain-scan-dc-cidr', dest='domain_scan_dc_cidr', choices=['true', 'false'],
                          help='Domain scan DC CIDR flag')
domain_group.add_argument('--domain-network-cidr', dest='domain_network_cidr', action='store',
                          help='Domain Network CIDR')
domain_group.add_argument('--domain-admin', dest='domain_administrative_credential', action='store',
                          help='Domain administrative credential')
domain_group.add_argument('--domain-user-match', dest='domain_user_match', action='store',
                          help='Domain user match filter')
oci_group = common_parser.add_argument_group('oci', 'OCI configuration')
oci_group.add_argument('--oci-id', dest='oci_id', action='store', help='OCI ID')
oci_group.add_argument('--oci-admin-id', dest='oci_admin_id', action='store', help='OCI Admin ID')
oci_group.add_argument('--oci-admin-public-key', dest='oci_admin_public_key', action='store',
                       help='OCI admin public key')
oci_group.add_argument('--oci-admin-private-key', dest='oci_admin_private_key', action='store',
                       help='OCI admin private key')
oci_group.add_argument('--oci-tenancy', dest='oci_tenancy', action='store', help='OCI tenancy')
oci_group.add_argument('--oci-region', dest='oci_region', action='store', help='OCI region')

gcp_group = common_parser.add_argument_group('gcp', 'GCP configuration')
gcp_group.add_argument('--gcp-id', dest='gcp_id', action='store', help='GCP Id')
gcp_group.add_argument('--service-account-key', dest='service_account_key', action='store',
                       help='Service Account Key (JSON format)')
gcp_group.add_argument('--google-admin-email', dest='google_admin_email', action='store',
                       help='Google Workspace Administrator Email Address')
gcp_group.add_argument('--gcp-region', dest='region_names', action='append', help='GCP Region Names')

github_group = common_parser.add_argument_group('github', 'GitHub configuration')
github_group.add_argument('--github-id', dest='github_id', action='store', help='GitHub Id')
github_group.add_argument('--personal-access-token', dest='personal_access_token', action='store',
                       help='Personal Access Token')
github_group.add_argument('--github-base-url', dest='github_base_url', action='store',
                       help='GitHub Base URL')

hashicorp_group = common_parser.add_argument_group('hashicorp', 'HashiCorp Vault configuration')
hashicorp_group.add_argument('--hashicorp-id', dest='hashicorp_id', action='store', help='HashiCorp Id')
hashicorp_group.add_argument('--vault-base-url', dest='vault_base_url', action='store',
                            help='Vault Base URL (e.g., https://vault.company.com:8200)')
hashicorp_group.add_argument('--vault-token', dest='vault_token', action='store',
                            help='Vault Token (optional; syncIdentity takes precedence)')
hashicorp_group.add_argument('--vault-namespace', dest='vault_namespace', action='store',
                            help='Vault Namespace (optional; leave blank for Community Edition)')
hashicorp_group.add_argument('--vault-mount-path', dest='vault_mount_path', action='store',
                            help='Vault KV Mount Path (optional; defaults to "secret")')

class PamConfigurationEditMixin(RecordEditMixin):
    pam_record_types = None
    PAM_CONFIG_RECORD_TYPES = frozenset({
        'pamAwsConfiguration', 'pamAzureConfiguration', 'pamGcpConfiguration',
        'pamDomainConfiguration', 'pamNetworkConfiguration', 'pamOciConfiguration',
        'pamGitHubConfiguration', 'pamHashiCorpConfiguration',
    })
    PAM_RESOURCE_RECORD_TYPES = frozenset({
        'pamDatabase', 'pamDirectory', 'pamMachine', 'pamRemoteBrowser',
    })
    ROTATION_TARGET_RECORD_TYPES = PAM_RESOURCE_RECORD_TYPES | frozenset({'pamUser'})

    def __init__(self):
        super().__init__()

    @staticmethod
    def get_pam_record_types(params):
        if PamConfigurationEditMixin.pam_record_types is None:
            rts = [y for x, y in params.record_type_cache.items() if x // 1000000 == record_pb2.RT_PAM]
            PamConfigurationEditMixin.pam_record_types = []
            for rt in rts:
                try:
                    rt_obj = json.loads(rt)
                    if '$id' in rt_obj:
                        PamConfigurationEditMixin.pam_record_types.append(rt_obj['$id'])
                except:
                    pass
        return PamConfigurationEditMixin.pam_record_types

    def parse_pam_configuration(self, params, record, **kwargs):
        # type: (KeeperParams, vault.TypedRecord, dict[str, Any]) -> None
        field = record.get_typed_field('pamResources')
        if not field:
            value = {}
            field = vault.TypedField.new_field('pamResources', value)
            record.fields.append(field)

        if len(field.value) == 0:
            field.value.append({})
        value = field.value[0]

        gateway_uid = None  # type: str | None
        gateway = kwargs.get('gateway_uid')  # type: str | None
        if gateway:
            gateways = gateway_helper.get_all_gateways(params)
            gateway_uid = next((utils.base64_url_encode(x.controllerUid) for x in gateways
                                if utils.base64_url_encode(x.controllerUid) == gateway
                                or x.controllerName.casefold() == gateway.casefold()), None)
        if gateway_uid:
            value['controllerUid'] = gateway_uid

        # apps = KSMCommand.get_app_info(params, utils.base64_url_encode(gateway.applicationUid))
        # if not apps:
        #     raise Exception(f'Application for gateway %s not found', gateway_name)
        # app = apps[0]
        # shares = [x for x in app.shares if x.shareType == APIRequest_pb2.SHARE_TYPE_FOLDER]
        # if len(shares) == 0:
        #     raise Exception(f'Gateway %s has no shared folders', gateway.controllerName)

        shared_folder_uid = None  # type: str | None
        folder_name = kwargs.get('shared_folder_uid')  # type: str | None
        if folder_name:
            shared_folder_uid = resolve_pam_folder_uid(params, folder_name)
            if not shared_folder_uid:
                for sf_uid in params.shared_folder_cache:
                    sf = api.get_shared_folder(params, sf_uid)
                    if sf and sf.name.casefold() == folder_name.casefold():
                        shared_folder_uid = sf_uid
                        break
        if shared_folder_uid:
            value['folderUid'] = shared_folder_uid
        else:
            for f in record.fields:
                if f.type == 'pamResources' and f.value and len(f.value) > 0 and 'folderUid' in f.value[0]:
                    shared_folder_uid = f.value[0]['folderUid']
                    break
            if not shared_folder_uid:
                raise CommandError('pam config edit', 'Shared Folder not found')

        rrr = kwargs.get('remove_records')
        if rrr:
            pam_record_lookup = {}
            rti = PamConfigurationEditMixin.get_pam_record_types(params)
            rti_set = set(rti)
            for r in vault_extensions.find_records(params, record_type=rti):
                pam_record_lookup[r.record_uid] = r.record_uid
                pam_record_lookup[r.title.lower()] = r.record_uid
            nsf_data = getattr(params, 'nested_share_record_data', {})
            for uid in getattr(params, 'nested_share_records', {}):
                rec = vault.KeeperRecord.load(params, uid)
                if not rec or rec.record_type not in rti_set:
                    continue
                pam_record_lookup[rec.record_uid] = rec.record_uid
                rd = nsf_data.get(uid, {})
                data_json = rd.get('data_json', {}) if isinstance(rd, dict) else {}
                title = data_json.get('title', '') if isinstance(data_json, dict) else ''
                if title:
                    pam_record_lookup[title.lower()] = rec.record_uid
                elif rec.title:
                    pam_record_lookup[rec.title.lower()] = rec.record_uid

            record_uids = set()
            if 'resourceRef' in value:
                record_uids.update(value['resourceRef'])
            if isinstance(rrr, list):
                for r in rrr:
                    if r in pam_record_lookup:
                        record_uids.remove(r)
                        continue
                    r_l = r.lower()
                    if r_l in pam_record_lookup:
                        record_uids.remove(r_l)
                        continue
                    logging.warning(f'Failed to find PAM record: {r}')

            value['resourceRef'] = list(record_uids)

    @staticmethod
    def resolve_single_record(params, record_name,
                              rec_type=''):  # type: (KeeperParams, str, str) -> vault.KeeperRecord | None
        return resolve_pam_record(params, record_name, rec_type=rec_type or None)

    @staticmethod
    def _domain_kwarg_supplied(kwargs, key, config_edit):
        """Return whether a domain text kwarg should be applied to the record.

        pam config new only sets non-empty values; omitted or empty strings are skipped.
        pam config edit must support unsetting: an explicit empty string clears the field,
        while a missing kwarg (None) leaves the existing value unchanged.
        """
        val = kwargs.get(key)
        if config_edit:
            return val is not None
        return bool(val)

    def parse_properties(self, params, record, **kwargs):  # type: (KeeperParams, vault.TypedRecord, ...) -> None
        extra_properties = []
        self.parse_pam_configuration(params, record, **kwargs)
        port_mapping = kwargs.get('port_mapping')
        if isinstance(port_mapping, list) and len(port_mapping) > 0:
            pm = "\n".join(port_mapping)
            extra_properties.append(f'multiline.portMapping={pm}')
        schedule = kwargs.get('default_schedule')  # Default Schedule: Use CRON syntax
        if schedule:
            valid, err = validate_cron_expression(schedule, for_rotation=True)
            if not valid:
                raise CommandError('', f'Invalid CRON "{schedule}" Error: {err}')
        if schedule:
            extra_properties.append(
                f'schedule.defaultRotationSchedule=$JSON:{{"type": "CRON", "cron": "{schedule}", "tz": "Etc/UTC"}}')
        else:
            extra_properties.append('schedule.defaultRotationSchedule=On-Demand')

        identity_provider_uid = kwargs.get('identity_provider_uid')
        if identity_provider_uid:
            extra_properties.append(f'text.identityProviderUid={identity_provider_uid}')

        if record.record_type == 'pamNetworkConfiguration':
            network_id = kwargs.get('network_id')
            if network_id:
                extra_properties.append(f'text.networkId={network_id}')
            network_cidr = kwargs.get('network_cidr')
            if network_cidr:
                extra_properties.append(f'text.networkCIDR={network_cidr}')
        elif record.record_type == 'pamAwsConfiguration':
            aws_id = kwargs.get('aws_id')
            if aws_id:
                extra_properties.append(f'text.awsId={aws_id}')
            access_key_id = kwargs.get('access_key_id')
            if access_key_id:
                extra_properties.append(f'secret.accessKeyId={access_key_id}')
            access_secret_key = kwargs.get('access_secret_key')
            if access_secret_key:
                extra_properties.append(f'secret.accessSecretKey={access_secret_key}')
            region_names = kwargs.get('region_names')
            if region_names:
                regions = '\n'.join(region_names)
                extra_properties.append(f'multiline.regionNames={regions}')
        elif record.record_type == 'pamGcpConfiguration':
            gcp_id = kwargs.get('gcp_id')
            if gcp_id:
                extra_properties.append(f'text.pamGcpId={gcp_id}')
            service_account_key = kwargs.get('service_account_key')
            if service_account_key:
                extra_properties.append(f'json.pamServiceAccountKey={service_account_key}')
            google_admin_email = kwargs.get('google_admin_email')
            if google_admin_email:
                extra_properties.append(f'email.pamGoogleAdminEmail={google_admin_email}')
            gcp_region = kwargs.get('region_names')
            if gcp_region:
                regions = '\n'.join(gcp_region)
                extra_properties.append(f'multiline.pamGcpRegionName={regions}')
        elif record.record_type == 'pamGitHubConfiguration':
            github_id = kwargs.get('github_id')
            if github_id:
                extra_properties.append(f'text.pamGitHubId={github_id}')
            personal_access_token = kwargs.get('personal_access_token')
            if personal_access_token:
                extra_properties.append(f'secret.pamGitHubPersonalAccessToken={personal_access_token}')
            github_base_url = kwargs.get('github_base_url')
            if github_base_url:
                extra_properties.append(f'text.pamGitHubBaseUrl={github_base_url}')
        elif record.record_type == 'pamAzureConfiguration':
            azure_id = kwargs.get('azure_id')
            if azure_id:
                extra_properties.append(f'text.azureId={azure_id}')
            client_id = kwargs.get('client_id')
            if client_id:
                extra_properties.append(f'secret.clientId={client_id}')
            client_secret = kwargs.get('client_secret')
            if client_secret:
                extra_properties.append(f'secret.clientSecret={client_secret}')
            subscription_id = kwargs.get('subscription_id')
            if subscription_id:
                extra_properties.append(f'secret.subscriptionId={subscription_id}')
            tenant_id = kwargs.get('tenant_id')
            if tenant_id:
                extra_properties.append(f'secret.tenantId={tenant_id}')
            resource_groups = kwargs.get('resource_groups')
            if isinstance(resource_groups, list) and len(resource_groups) > 0:
                rg = '\n'.join(resource_groups)
                extra_properties.append(f'multiline.resourceGroups={rg}')
        elif record.record_type == 'pamDomainConfiguration':
            config_edit = kwargs.get('config_edit', False) is True
            domain_id = kwargs.get('domain_id')
            if self._domain_kwarg_supplied(kwargs, 'domain_id', config_edit):
                extra_properties.append(f'text.pamDomainId={domain_id}')
            domain_hostname = kwargs.get('domain_hostname')
            domain_port = kwargs.get('domain_port')
            if config_edit:
                if domain_hostname is not None or domain_port is not None:
                    existing_host = ''
                    existing_port = ''
                    pam_host_field = record.get_typed_field('pamHostname')
                    if pam_host_field:
                        current = pam_host_field.get_default_value(dict) or {}
                        if isinstance(current, dict):
                            existing_host = str(current.get('hostName') or '').strip()
                            existing_port = str(current.get('port') or '').strip()
                    host = str(domain_hostname or '').strip() if domain_hostname is not None else existing_host
                    port = str(domain_port or '').strip() if domain_port is not None else existing_port
                    if host or port:
                        val = json.dumps({"hostName": host, "port": port})
                        extra_properties.append(f"f.pamHostname=$JSON:{val}")
                    else:
                        extra_properties.append('f.pamHostname=')
            else:
                host = str(domain_hostname or '').strip()
                port = str(domain_port or '').strip()
                if host or port:
                    val = json.dumps({"hostName": host, "port": port})
                    extra_properties.append(f"f.pamHostname=$JSON:{val}")
            domain_use_ssl = utils.value_to_boolean(kwargs.get('domain_use_ssl'))
            if domain_use_ssl is not None:
                val = 'true' if domain_use_ssl else 'false'
                extra_properties.append(f'checkbox.useSSL={val}')
            domain_scan_dc_cidr = utils.value_to_boolean(kwargs.get('domain_scan_dc_cidr'))
            if domain_scan_dc_cidr is not None:
                val = 'true' if domain_scan_dc_cidr else 'false'
                extra_properties.append(f'checkbox.scanDCCIDR={val}')
            domain_network_cidr = kwargs.get('domain_network_cidr')
            if self._domain_kwarg_supplied(kwargs, 'domain_network_cidr', config_edit):
                extra_properties.append(f'text.networkCIDR={domain_network_cidr}')
            domain_user_match = kwargs.get('domain_user_match')
            if self._domain_kwarg_supplied(kwargs, 'domain_user_match', config_edit):
                extra_properties.append(f'text.userMatch={domain_user_match}')
            domain_administrative_credential = kwargs.get('domain_administrative_credential')
            dac = str(domain_administrative_credential or '')
            if dac:
                # pam import will link it later (once admin pamUser is created)
                if kwargs.get('force_domain_admin', False) is True:
                    if bool(re.search('^[A-Za-z0-9-_]{22}$', dac)) is not True:
                        logging.warning(f'Invalid Domain Admin User UID: "{dac}" (skipped)')
                        dac = ''
                else:
                    adm_rec = PamConfigurationEditMixin.resolve_single_record(params, dac, 'pamUser')
                    if adm_rec and isinstance(adm_rec, vault.TypedRecord) and adm_rec.record_type == 'pamUser':
                        dac = adm_rec.record_uid
                    else:
                        logging.warning(f'Domain Admin User UID: "{dac}" not found (skipped).')
                        dac = ''
            if dac:
                prf = record.get_typed_field('pamResources')
                prf.value = prf.value or [{}]
                prf.value[0]["adminCredentialRef"] = dac
        elif record.record_type == 'pamOciConfiguration':
            oci_id = kwargs.get('oci_id')
            if oci_id:
                extra_properties.append(f'text.pamOciId={oci_id}')
            oci_admin_id = kwargs.get('oci_admin_id')
            if oci_admin_id:
                extra_properties.append(f'secret.adminOcid={oci_admin_id}')
            oci_admin_public_key = kwargs.get('oci_admin_public_key')
            if oci_admin_public_key:
                extra_properties.append(f'secret.adminPublicKey={oci_admin_public_key}')
            oci_admin_private_key = kwargs.get('oci_admin_private_key')
            if oci_admin_private_key:
                extra_properties.append(f'secret.adminPrivateKey={oci_admin_private_key}')
            oci_tenancy = kwargs.get('oci_tenancy')
            if oci_tenancy:
                extra_properties.append(f'text.tenancyOci={oci_tenancy}')
            oci_region = kwargs.get('oci_region')
            if oci_region:
                extra_properties.append(f'text.regionOci={oci_region}')
        elif record.record_type == 'pamHashiCorpConfiguration':
            hashicorp_id = kwargs.get('hashicorp_id')
            if hashicorp_id:
                extra_properties.append(f'text.pamHashiCorpId={hashicorp_id}')
            vault_base_url = kwargs.get('vault_base_url')
            if vault_base_url:
                extra_properties.append(f'text.pamHashiCorpVaultBaseUrl={vault_base_url}')
            vault_token = kwargs.get('vault_token')
            if vault_token:
                extra_properties.append(f'secret.pamHashiCorpVaultToken={vault_token}')
            vault_namespace = kwargs.get('vault_namespace')
            if vault_namespace:
                extra_properties.append(f'text.pamHashiCorpVaultNamespace={vault_namespace}')
            vault_mount_path = kwargs.get('vault_mount_path')
            if vault_mount_path:
                extra_properties.append(f'text.pamHashiCorpVaultMountPath={vault_mount_path}')
        if extra_properties:
            self.assign_typed_fields(record, [RecordEditMixin.parse_field(x) for x in extra_properties])

    # Fields that the backend previously required but now treats as optional for pamAzureConfiguration.
    AZURE_OPTIONAL_FIELDS = frozenset({'clientId', 'clientSecret'})

    def verify_required(self, record, command=''):  # type: (vault.TypedRecord, str) -> None
        missing_fields = []
        for field in record.fields:
            if field.required:
                if len(field.value) == 0:
                    if field.type == 'schedule':
                        # On-demand is an EMPTY schedule (the Web Vault stores [] and KRouter has no ON_DEMAND type):
                        # an {"type": "ON_DEMAND"} default made every rotation that falls back to it fail in the
                        # Web Vault and in `pam rotation edit` with "Serializer for subclass 'ON_DEMAND' is not found"
                        pass
                    elif (record.record_type == 'pamAzureConfiguration'
                          and field.label in self.AZURE_OPTIONAL_FIELDS):
                        pass
                    else:
                        missing_fields.append(field.get_field_name())
        for custom in record.custom:
            if custom.required:
                custom.required = False
        if missing_fields:
            if len(missing_fields) == 1:
                raise CommandError(command, f'Empty required field: "{missing_fields[0]}"')
            fields_text = ', '.join(f'"{x}"' for x in missing_fields)
            raise CommandError(command, f'Empty required fields: {fields_text}')


class PAMConfigurationNewCommand(Command, PamConfigurationEditMixin):
    choices = ['on', 'off', 'default']
    parser = argparse.ArgumentParser(
        prog='pam config new', parents=[common_parser],
        description='Create a new PAM Configuration record for rotation, connections, tunneling, or discovery.')
    parser.add_argument('--connections', '-c', dest='connections', choices=choices,
                        help='Set connections permissions')
    parser.add_argument('--tunneling', '-u', dest='tunneling', choices=choices,
                        help='Set tunneling permissions')
    parser.add_argument('--rotation', '-r', dest='rotation', choices=choices,
                        help='Set rotation permissions')
    parser.add_argument('--remote-browser-isolation', '-rbi', dest='remotebrowserisolation', choices=choices,
                        help='Set remote browser isolation permissions')
    parser.add_argument('--connections-recording', '-cr', dest='recording', choices=choices,
                        help='Set recording connections permissions for the resource')
    parser.add_argument('--typescript-recording', '-tr', dest='typescriptrecording', choices=choices,
                        help='Set TypeScript recording permissions for the resource')
    parser.add_argument('--ai-threat-detection', dest='ai_threat_detection', choices=choices,
                        help='Set AI threat detection permissions')
    parser.add_argument('--ai-terminate-session-on-detection', dest='ai_terminate_session_on_detection',
                        choices=choices,
                        help='Set AI session termination on threat detection permissions')

    def __init__(self):
        super().__init__()

    def get_parser(self):
        return PAMConfigurationNewCommand.parser

    def execute(self, params, **kwargs):
        self.warnings.clear()

        config_type = kwargs.get('config_type')
        if not config_type:
            raise CommandError('pam-config-new', '--environment parameter is required')
        if config_type == 'aws':
            record_type = 'pamAwsConfiguration'
        elif config_type == 'azure':
            record_type = 'pamAzureConfiguration'
        elif config_type == 'local':
            record_type = 'pamNetworkConfiguration'
        elif config_type == 'gcp':
            record_type = 'pamGcpConfiguration'
        elif config_type == 'github':
            record_type = 'pamGitHubConfiguration'
        elif config_type == 'domain':
            record_type = 'pamDomainConfiguration'
        elif config_type == 'oci':
            record_type = 'pamOciConfiguration'
        elif config_type == 'hashicorp':
            record_type = 'pamHashiCorpConfiguration'
        else:
            raise CommandError('pam-config-new', f'--environment {config_type} is not supported'
                                                 ' - supported options: local, aws, azure, gcp, domain, oci, github, hashicorp')

        title = kwargs.get('title')
        if not title:
            raise CommandError('pam-config-new', '--title parameter is required')

        record = vault.TypedRecord(version=6)
        record.type_name = record_type
        record.title = title

        rt_fields = RecordEditMixin.get_record_type_fields(params, record.record_type)
        if rt_fields:
            RecordEditMixin.adjust_typed_record_fields(record, rt_fields)

        # resolve folder path to UID
        sf_name = kwargs.get('shared_folder_uid', '')
        if sf_name:
            sfuid = resolve_pam_folder_uid(params, sf_name, allow_legacy_user=True)
            if not sfuid:
                fpath = try_resolve_path(params, sf_name)
                # [-1] == '' -> existing folder, 'path/' -> non-existing folder
                if fpath and len(fpath) >= 2 and fpath[-1] == '':
                    sfuid = fpath[-2].uid
            if sfuid:
                kwargs['shared_folder_uid'] = sfuid

        self.parse_properties(params, record, **kwargs)

        field = record.get_typed_field('pamResources')
        if not field:
            raise CommandError('pam-config-new', 'PAM configuration record does not contain resource field')

        gateway_uid = None
        shared_folder_uid = None
        admin_cred_ref = None
        value = field.get_default_value(dict)
        if value:
            gateway_uid = value.get('controllerUid')
            shared_folder_uid = value.get('folderUid')
            if record.record_type == 'pamDomainConfiguration' and not kwargs.get('force_domain_admin', False) is True:
                # pamUser must exist or "403 Insufficient PAM access to perform this operation"
                admin_cred_ref = value.get('adminCredentialRef')

        if not shared_folder_uid:
            raise CommandError('pam-config-new', '--shared-folder parameter is required to create a PAM configuration')
        gw_name = kwargs.get('gateway_uid') or ''
        if not gateway_uid:
            logging.warning(f'Gateway "{gw_name}" not found.')

        self.verify_required(record, command='pam-config-new')

        create_pam_configuration_in_folder(params, record, shared_folder_uid, command='pam-config-new')

        encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(params)
        # Add DAG for configuration
        tmp_dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, record_uid=record.record_uid,
                            is_config=True, transmission_key=transmission_key)
        tmp_dag.edit_tunneling_config(
            kwargs.get('connections'),
            kwargs.get('tunneling'),
            kwargs.get('rotation'),
            kwargs.get('recording'),
            kwargs.get('typescriptrecording'),
            kwargs.get('remotebrowserisolation'),
            kwargs.get('ai_threat_detection'),
            kwargs.get('ai_terminate_session_on_detection')
        )
        if admin_cred_ref:
            tmp_dag.link_user_to_config_with_options(admin_cred_ref, is_admin='on')
        tmp_dag.print_tunneling_config(record.record_uid, None)

        params.environment_variables[LAST_RECORD_UID] = record.record_uid
        params.sync_data = True

        if gateway_uid:
            pcc = pam_pb2.PAMConfigurationController()
            pcc.configurationUid = utils.base64_url_decode(record.record_uid)
            pcc.controllerUid = utils.base64_url_decode(gateway_uid)
            api.communicate_rest(params, pcc, 'pam/set_configuration_controller')

        for w in self.warnings:
            logging.warning(w)

        params.environment_variables[LAST_RECORD_UID] = record.record_uid
        return record.record_uid


class PAMConfigurationEditCommand(Command, PamConfigurationEditMixin):
    choices = ['on', 'off', 'default']
    parser = argparse.ArgumentParser(
        prog='pam config edit', parents=[common_parser],
        description='Update settings, gateway assignment, schedule, or environment parameters on a PAM Configuration.')
    parser.add_argument('uid', type=str, action='store', help='The Config UID to edit')
    parser.add_argument('--remove-resource-record', '-rrr', dest='remove_records', action='append',
                        help='Resource Record UID to remove')
    parser.add_argument('--connections', '-c', dest='connections', choices=choices,
                        help='Set connections permissions')
    parser.add_argument('--tunneling', '-u', dest='tunneling', choices=choices,
                        help='Set tunneling permissions')
    parser.add_argument('--rotation', '-r', dest='rotation', choices=choices,
                        help='Set rotation permissions')
    parser.add_argument('--remote-browser-isolation', '-rbi', dest='remotebrowserisolation', choices=choices,
                        help='Set remote browser isolation permissions')
    parser.add_argument('--connections-recording', '-cr', dest='recording', choices=choices,
                        help='Set recording connections permissions for the resource')
    parser.add_argument('--typescript-recording', '-tr', dest='typescriptrecording', choices=choices,
                        help='Set TypeScript recording permissions for the resource')
    parser.add_argument('--ai-threat-detection', dest='ai_threat_detection', choices=choices,
                        help='Set AI threat detection permissions')
    parser.add_argument('--ai-terminate-session-on-detection', dest='ai_terminate_session_on_detection',
                        choices=choices,
                        help='Set AI session termination on threat detection permissions')

    def __init__(self):
        super(PAMConfigurationEditCommand, self).__init__()

    def get_parser(self):
        return PAMConfigurationEditCommand.parser

    def execute(self, params, **kwargs):
        self.warnings.clear()

        configuration = None

        config_name = kwargs.get('uid')
        if not config_name:
            raise CommandError('pam config edit', 'PAM Configuration UID or Title is required')

        config_uid = PAMConfigurationRemoveCommand._resolve_pam_config_uid(params, config_name)
        if not config_uid:
            raise CommandError('pam-config-edit', f'PAM configuration "{config_name}" not found')
        configuration = vault.KeeperRecord.load(params, config_uid)
        if not configuration:
            raise CommandError('pam-config-edit', f'PAM configuration "{config_name}" not found')
        if not isinstance(configuration, vault.TypedRecord) or configuration.version != 6:
            raise CommandError('pam-config-edit', f'PAM configuration "{config_name}" not found')

        config_type = kwargs.get('config_type')
        if config_type:
            if config_type == 'aws':
                record_type = 'pamAwsConfiguration'
            elif config_type == 'azure':
                record_type = 'pamAzureConfiguration'
            elif config_type == 'local':
                record_type = 'pamNetworkConfiguration'
            elif config_type == 'gcp':
                record_type = 'pamGcpConfiguration'
            elif config_type == 'github':
                record_type = 'pamGitHubConfiguration'
            elif config_type == 'domain':
                record_type = 'pamDomainConfiguration'
            elif config_type == 'oci':
                record_type = 'pamOciConfiguration'
            else:
                record_type = configuration.record_type

            if record_type != configuration.record_type:
                configuration.type_name = record_type
                rt_fields = RecordEditMixin.get_record_type_fields(params, record_type)
                if rt_fields:
                    RecordEditMixin.adjust_typed_record_fields(configuration, rt_fields)

        rt_fields = RecordEditMixin.get_record_type_fields(params, configuration.record_type)
        if rt_fields:
            RecordEditMixin.adjust_typed_record_fields(configuration, rt_fields)

        title = kwargs.get('title')
        if title:
            configuration.title = title

        field = configuration.get_typed_field('pamResources')
        if not field:
            raise CommandError('pam-config-edit', 'PAM configuration record does not contain resource field')

        orig_gateway_uid = ''
        orig_shared_folder_uid = ''
        orig_admin_cred_ref = ''  # only if pamDomainConfiguration
        value = field.get_default_value(dict)
        if value:
            orig_gateway_uid = value.get('controllerUid') or ''
            orig_shared_folder_uid = value.get('folderUid') or ''
            orig_admin_cred_ref = value.get('adminCredentialRef') or ''

        self.parse_properties(params, configuration, config_edit=True, **kwargs)
        self.verify_required(configuration, command='pam-config-edit')

        was_nsf = update_pam_record(params, configuration, command='pam-config-edit')
        configuration = reload_pam_record_if_nsf_updated(params, configuration, configuration.record_uid, was_nsf)

        admin_cred_ref = ''
        value = field.get_default_value(dict)
        if value:
            gateway_uid = value.get('controllerUid') or ''
            if gateway_uid != orig_gateway_uid:
                pcc = pam_pb2.PAMConfigurationController()
                pcc.configurationUid = utils.base64_url_decode(configuration.record_uid)
                pcc.controllerUid = utils.base64_url_decode(gateway_uid)
                api.communicate_rest(params, pcc, 'pam/set_configuration_controller')
            shared_folder_uid = value.get('folderUid') or ''
            if shared_folder_uid != orig_shared_folder_uid:
                place_record_in_folder(params, configuration.record_uid, shared_folder_uid, command='pam-config-edit')
            if configuration.type_name == 'pamDomainConfiguration' and not kwargs.get('force_domain_admin',
                                                                                      False) is True:
                # pamUser must exist or "403 Insufficient PAM access to perform this operation"
                admin_cred_ref = value.get('adminCredentialRef') or ''

        # check if there are any permission changes
        _connections = kwargs.get('connections', None)
        _tunneling = kwargs.get('tunneling', None)
        _rotation = kwargs.get('rotation', None)
        _rbi = kwargs.get('remotebrowserisolation', None)
        _recording = kwargs.get('recording', None)
        _typescript_recording = kwargs.get('typescriptrecording', None)
        _ai_threat = kwargs.get('ai_threat_detection', None)
        _ai_terminate = kwargs.get('ai_terminate_session_on_detection', None)

        if (_connections is not None or _tunneling is not None or _rotation is not None or _rbi is not None or
                _recording is not None or _typescript_recording is not None or _ai_threat is not None or
                _ai_terminate is not None or orig_admin_cred_ref != admin_cred_ref):
            encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(params)
            tmp_dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key,
                                configuration.record_uid, is_config=True, transmission_key=transmission_key)
            tmp_dag.edit_tunneling_config(_connections, _tunneling, _rotation, _recording, _typescript_recording, _rbi,
                                          _ai_threat, _ai_terminate)
            if orig_admin_cred_ref != admin_cred_ref:
                if orig_admin_cred_ref:  # just drop is_admin from old Domain
                    tmp_dag.link_user_to_config_with_options(orig_admin_cred_ref, is_admin='default')
                if admin_cred_ref:  # set is_admin=true for new Domain Admin
                    tmp_dag.link_user_to_config_with_options(admin_cred_ref, is_admin='on')
            tmp_dag.print_tunneling_config(configuration.record_uid, None)
        for w in self.warnings:
            logging.warning(w)

        params.sync_data = True


class PAMConfigurationRemoveCommand(Command):
    parser = argparse.ArgumentParser(
        prog='pam config remove',
        description='Delete a PAM Configuration record by UID.')
    parser.add_argument('uid', type=str, action='store',
                        help='PAM Configuration UID. To view all rotation settings with their UIDs, use command '
                             '`pam config list`')

    _PAM_CONFIG_TYPES = PamConfigurationEditMixin.PAM_CONFIG_RECORD_TYPES

    def get_parser(self):
        return PAMConfigurationRemoveCommand.parser

    @classmethod
    def _resolve_pam_config_uid(cls, params, identifier):
        # type: (KeeperParams, str) -> str | None
        if identifier in params.record_cache:
            rec = vault.KeeperRecord.load(params, identifier)
            if isinstance(rec, vault.TypedRecord) and rec.version == 6:
                if rec.record_type in cls._PAM_CONFIG_TYPES:
                    return rec.record_uid
                logging.warning(
                    'Record "%s" is v6 but is not a PAM configuration type (found %s)',
                    identifier,
                    rec.record_type,
                )

        from ..nested_share_folder import removal_api as _nsf
        resolved_uid = _nsf.resolve_nested_share_record_uid(params, identifier)
        if resolved_uid:
            rec = vault.KeeperRecord.load(params, resolved_uid)
            if isinstance(rec, vault.TypedRecord) and rec.version == 6:
                if rec.record_type in cls._PAM_CONFIG_TYPES:
                    return resolved_uid
                logging.warning(
                    'Nested Share Record "%s" is v6 but is not a PAM configuration type (found %s)',
                    resolved_uid,
                    rec.record_type,
                )

        l_name = identifier.casefold()
        matches = []
        for config in vault_extensions.find_records(params, record_version=6):
            if config.record_type not in cls._PAM_CONFIG_TYPES:
                continue
            if config.record_uid == identifier:
                return config.record_uid
            if config.title.casefold() == l_name:
                matches.append(config.record_uid)
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise CommandError('pam config remove',
                               f'"{identifier}" matches multiple configurations. Use a UID.')
        return None

    def execute(self, params, **kwargs):
        pam_config_name = kwargs.get('uid')
        if not pam_config_name:
            raise CommandError('pam config remove', 'PAM Configuration UID is required')
        pam_config_uid = self._resolve_pam_config_uid(params, pam_config_name)
        if not pam_config_uid:
            raise CommandError('pam config remove', f'Configuration "{pam_config_name}" not found')
        pam_config = vault.KeeperRecord.load(params, pam_config_uid)
        if not pam_config:
            raise CommandError('pam config remove', f'Configuration "{pam_config_uid}" not found')
        encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(params)
        tmp_dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, pam_config.record_uid,
                            is_config=True, transmission_key=transmission_key)
        if tmp_dag.linking_dag.has_graph:
            tmp_dag.remove_from_dag(pam_config_uid)
        pam_configuration_remove(params, pam_config_uid)
        params.sync_data = True


class PAMRouterGetRotationInfo(Command):
    parser = argparse.ArgumentParser(
        prog='dr-router-get-rotation-info-parser',
        parents=[json_output_parser],
        description='Retrieve rotation status and schedule metadata for a PAM record from the router.')
    parser.add_argument('--record-uid', '-r', required=True, dest='record_uid', action='store',
                        help='Record UID to rotate')

    def get_parser(self):
        return PAMRouterGetRotationInfo.parser

    def execute(self, params, **kwargs):

        record_uid = kwargs.get('record_uid')
        format_type = kwargs.get('format', 'table')
        record_uid_bytes = url_safe_str_to_bytes(record_uid)

        rri = record_rotation_get(params, record_uid_bytes)
        rri_status_name = router_pb2.RouterRotationStatus.Name(rri.status)
        if rri_status_name == 'RRS_ONLINE':

            configuration_uid = utils.base64_url_encode(rri.configurationUid)
            gateway_name = rri.controllerName
            if not gateway_name and rri.controllerUid:
                def _normalize_uid(uid):
                    if uid is None:
                        return None
                    if isinstance(uid, (bytes, bytearray)):
                        return utils.base64_url_encode(uid)
                    return str(uid)

                target_uid = _normalize_uid(rri.controllerUid)
                if target_uid is None:
                    gateway_name = None
                else:
                    try:
                        all_gateways = gateway_helper.get_all_gateways(params) or []
                    except (Exception,) as ex:
                        logging.debug(f"Failed to retrieve gateway list for name resolution: {ex}")
                        all_gateways = []

                    if all_gateways:
                        matched = next((g for g in all_gateways
                                       if _normalize_uid(getattr(g, 'controllerUid', None)) == target_uid), None)
                        if matched:
                            gateway_name = getattr(matched, 'controllerName', None)
                            if gateway_name:
                                logging.debug(f"Resolved gateway name from controllerUid {target_uid} -> {gateway_name}")

            gateway_name = gateway_name if gateway_name else '-'
            gateway_uid = utils.base64_url_encode(rri.controllerUid) if rri.controllerUid else '-'

            def is_resource_ok(resource_id, params, configuration_uid):
                if not record_exists_in_vault(params, resource_id):
                    return False
                configuration = vault.KeeperRecord.load(params, configuration_uid)
                if not isinstance(configuration, vault.TypedRecord):
                    return False
                field = configuration.get_typed_field('pamResources')
                if not (field and isinstance(field.value, list) and len(field.value) == 1):
                    return False
                rv = field.value[0]
                if not isinstance(rv, dict):
                    return False
                resources = rv.get('resourceRef')
                return isinstance(resources, list) and resource_id in resources

            admin_resource_uid = None
            if rri.resourceUid:
                admin_resource_uid = utils.base64_url_encode(rri.resourceUid)

            # Password complexity
            pwd_complexity_raw = rri.pwdComplexity if rri.pwdComplexity else None
            pwd_complexity_detail = None
            if pwd_complexity_raw:
                try:
                    record = params.record_cache.get(record_uid)
                    if not record:
                        record = getattr(params, 'nested_share_records', {}).get(record_uid)
                    if record:
                        complexity = crypto.decrypt_aes_v2(utils.base64_url_decode(pwd_complexity_raw),
                                                           record['record_key_unencrypted'])
                        pwd_complexity_detail = json.loads(complexity.decode())
                except Exception:
                    pwd_complexity_detail = None

            # Schedule information
            schedule_type = None
            schedule_data = None
            rq = pam_pb2.PAMGenericUidsRequest()
            schedules_proto = router_get_rotation_schedules(params, rq)
            if schedules_proto:
                for s in schedules_proto.schedules:
                    if s.recordUid == record_uid_bytes:
                        if s.noSchedule is True:
                            schedule_type = 'manual'
                        else:
                            schedule_type = 'scheduled'
                            schedule_data = s.scheduleData if s.scheduleData else None
                        break

            if format_type == 'json':
                result = {
                    'status': rri_status_name,
                    'ready_to_rotate': True,
                    'pam_config_uid': configuration_uid,
                    'node_id': rri.nodeId,
                    'gateway_name': gateway_name,
                    'gateway_uid': gateway_uid,
                    'admin_resource_uid': admin_resource_uid,
                    'password_complexity': pwd_complexity_raw,
                    'password_complexity_detail': pwd_complexity_detail,
                    'schedule_type': schedule_type,
                    'schedule_data': schedule_data,
                    'use_default_rotation_schedule': uses_default_rotation_schedule(
                        params, record_uid, configuration_uid),
                    'disabled': rri.disabled,
                    'script_name': rri.scriptName if rri.scriptName else None,
                }
                return json.dumps(result, indent=2)

            # --- table output (original behaviour preserved) ---
            print(f'Rotation Status: {bcolors.OKBLUE}Ready to rotate ({rri_status_name}){bcolors.ENDC}')
            print(f'PAM Config UID: {bcolors.OKBLUE}{configuration_uid}{bcolors.ENDC}')
            print(f'Node ID: {bcolors.OKBLUE}{rri.nodeId}{bcolors.ENDC}')
            print(
                f"Gateway Name where the rotation will be performed: {bcolors.OKBLUE}{gateway_name}{bcolors.ENDC}")
            print(
                f"Gateway Uid: {bcolors.OKBLUE}{gateway_uid} {bcolors.ENDC}")

            if admin_resource_uid:
                resource_ok = is_resource_ok(admin_resource_uid, params, configuration_uid)
                print(f"Admin Resource Uid: {bcolors.OKBLUE if resource_ok else bcolors.FAIL}{admin_resource_uid}"
                      f"{bcolors.ENDC}")

            # print(f"Router Cookie: {bcolors.OKBLUE}{(rri.cookie if rri.cookie else '-')}{bcolors.ENDC}")
            # print(f"scriptName: {bcolors.OKGREEN}{rri.scriptName}{bcolors.ENDC}")
            if pwd_complexity_raw:
                print(f"Password Complexity: {bcolors.OKGREEN}{pwd_complexity_raw}{bcolors.ENDC}")
                if pwd_complexity_detail:
                    c = pwd_complexity_detail
                    print(f"Password Complexity Data: {bcolors.OKBLUE}"
                          f"Length: {c.get('length')}; Lowercase: {c.get('lowercase')}; "
                          f"Uppercase: {c.get('caps')}; "
                          f"Digits: {c.get('digits')}; "
                          f"Symbols: {c.get('special')}; "
                          f"Symbols Chars: {c.get('specialChars')} {bcolors.ENDC}")
            else:
                print(f"Password Complexity: {bcolors.OKGREEN}[not set]{bcolors.ENDC}")

            print(f"Is Rotation Disabled: {bcolors.OKGREEN}{rri.disabled}{bcolors.ENDC}")

            if schedules_proto:
                for s in schedules_proto.schedules:
                    if s.recordUid == record_uid_bytes:
                        if s.noSchedule is True:
                            print(f"Schedule Type: {bcolors.OKBLUE}Manual Rotation{bcolors.ENDC}")
                        else:
                            if s.scheduleData:
                                schedule_arr = s.scheduleData.replace('RotateActionJob|', '').split('.')
                                if len(schedule_arr) == 4:
                                    schedule_str = f'{schedule_arr[0]} on {schedule_arr[1]} at {schedule_arr[2]} UTC with interval count of {schedule_arr[3]}'
                                elif len(schedule_arr) == 3:
                                    schedule_str = f'{schedule_arr[0]} at {schedule_arr[1]} UTC with interval count of {schedule_arr[2]}'
                                else:
                                    schedule_str = s.scheduleData
                                print(f"Schedule: {bcolors.OKBLUE}{schedule_str}{bcolors.ENDC}")
                        break

            print(f"\nCommand to manually rotate: {bcolors.OKGREEN}pam action rotate -r {record_uid}{bcolors.ENDC}")
        else:
            if format_type == 'json':
                return json.dumps({
                    'status': rri_status_name,
                    'ready_to_rotate': False,
                    'use_default_rotation_schedule': False,
                })
            print(f'{bcolors.WARNING}Rotation Status: Not ready to rotate ({rri_status_name}){bcolors.ENDC}')


class PAMRouterScriptCommand(GroupCommand):
    def __init__(self):
        super().__init__()
        self.register_command('list', PAMScriptListCommand(), 'List script fields')
        self.register_command('add', PAMScriptAddCommand(), 'Add script to record (record owner only)')
        self.register_command('edit', PAMScriptEditCommand(), 'Edit script field')
        self.register_command('delete', PAMScriptDeleteCommand(), 'Delete script field')
        self.default_verb = 'list'


class PAMScriptListCommand(Command):
    parser = argparse.ArgumentParser(prog='pam rotate script view', parents=[report_output_parser],
                                     description='List script fields')
    parser.add_argument('pattern', nargs='?', help='Record UID, path, or search pattern')

    def get_parser(self):
        return PAMScriptListCommand.parser

    def execute(self, params, **kwargs):
        pattern = kwargs.get('pattern')

        table = []
        header = ['record_uid', 'title', 'record_type', 'script_uid', 'script_name', 'records', 'command']
        for record in find_pam_records_by_search(params, pattern, record_version=3,
                                                 record_types=('pamUser', 'pamDirectory')):
            if not isinstance(record, vault.TypedRecord):
                continue
            for field in (x for x in record.fields if x.type == 'script'):
                value = field.get_default_value(dict)
                if not value:
                    continue
                file_ref = value.get('fileRef')
                if not file_ref:
                    continue
                file_record = vault.KeeperRecord.load(params, file_ref)
                if not file_record:
                    continue
                records = value.get('recordRef')
                command = value.get('command')
                table.append([record.record_uid, record.title, record.record_type, file_record.record_uid,
                              file_record.title, records, command])
        fmt = kwargs.get('format')
        if fmt != 'json':
            header = [field_to_title(x) for x in header]
        return dump_report_data(table, header, fmt=fmt, filename=kwargs.get('output'), row_number=True)


class PAMScriptAddCommand(Command):
    parser = argparse.ArgumentParser(prog='pam rotate script add',
                                     description='Add script to record (record owner only)')
    parser.add_argument('--script', required=True, dest='script', action='store',
                        help='Script file name')
    parser.add_argument('--add-credential', dest='add_credential', action='append',
                        help='Record with rotation credential')
    parser.add_argument('--script-command', dest='script_command', action='store',
                        help='Script command')
    parser.add_argument('record', help='Record UID or Title')

    def get_parser(self):
        return PAMScriptAddCommand.parser

    def execute(self, params, **kwargs):
        record_name = kwargs.get('record')
        if not record_name:
            raise CommandError('rotate script', '"record" argument is required')
        records = find_pam_records_by_search(params, record_name, record_version=3,
                                             record_types=('pamUser', 'pamDirectory'))
        if len(records) == 0:
            raise CommandError('rotate script', f'Record "{record_name}" not found')
        if len(records) > 1:
            raise CommandError('rotate script', f'Record "{record_name}" is not unique. Use record UID.')
        record = records[0]
        if not isinstance(record, vault.TypedRecord):
            raise CommandError('rotate script', f'Record "{record.title}" is not a rotation record.')

        script_field = next((x for x in record.fields if x.type == 'script'), None)
        if not script_field:
            script_field = vault.TypedField.new_field('script', [], 'rotationScripts')
            record.fields.append(script_field)

        file_name = kwargs.get('script')
        full_name = os.path.expanduser(file_name)
        if not os.path.isfile(full_name):
            raise CommandError('rotate script', f'File "{file_name}" not found.')

        facade = record_facades.FileRefRecordFacade()
        facade.record = record
        pre = set(facade.file_ref)
        upload_task = attachment.FileUploadTask(full_name, is_script=True)
        attachment.upload_attachments(params, record, [upload_task])
        post = set(facade.file_ref)
        df = post.difference(pre)
        if len(df) == 1:
            file_uid = df.pop()
            facade.file_ref.remove(file_uid)
            script_value = {
                'fileRef': file_uid,
                'recordRef': [],
                'command': '',
            }
            script_field.value.append(script_value)
            record_refs = kwargs.get('add_credential')
            if isinstance(record_refs, list):
                for ref in record_refs:
                    resolved_ref = resolve_pam_record(params, ref, rec_type='pamUser')
                    if resolved_ref:
                        script_value['recordRef'].append(resolved_ref.record_uid)
                    elif record_exists_in_vault(params, ref):
                        script_value['recordRef'].append(ref)
            cmd = kwargs.get('script_command')
            if cmd:
                script_value['command'] = cmd

        record_management.update_record(params, record)
        params.sync_data = True


class PAMScriptEditCommand(Command):
    parser = argparse.ArgumentParser(prog='pam rotate script edit', description='Edit script field')
    parser.add_argument('--script', required=True, dest='script', action='store',
                        help='Script UID or name')
    parser.add_argument('-ac', '--add-credential', dest='add_credential', action='append',
                        help='Add a record with rotation credential')
    parser.add_argument('-rc', '--remove-credential', dest='remove_credential', action='append',
                        help='Remove a record with rotation credential')
    parser.add_argument('--script-command', dest='script_command', action='store',
                        help='Script command')
    parser.add_argument('record', help='Record UID or Title')

    def get_parser(self):
        return PAMScriptEditCommand.parser

    def execute(self, params, **kwargs):
        record_name = kwargs.get('record')
        if not record_name:
            raise CommandError('rotate script', '"record" argument is required')

        script_name = kwargs.get('script')  # type: str | None
        if not script_name:
            raise CommandError('rotate script', '"script" argument is required')

        records = find_pam_records_by_search(params, record_name, record_version=3,
                                             record_types=('pamUser', 'pamDirectory'))
        if len(records) == 0:
            raise CommandError('rotate script', f'Record "{record_name}" not found')
        if len(records) > 1:
            raise CommandError('rotate script', f'Record "{record_name}" is not unique. Use record UID.')
        record = records[0]
        if not isinstance(record, vault.TypedRecord):
            raise CommandError('rotate script', f'Record "{record.title}" is not a rotation record.')

        script_field = next((x for x in record.fields if x.type == 'script'), None)
        if script_field is None:
            raise CommandError('rotate script', f'Record "{record.title}" has no rotation scripts.')
        script_value = next((x for x in script_field.value if x.get('fileRef') == script_name), None)
        if script_value is None:
            s_name = script_name.casefold()
            for x in script_field.value:
                file_uid = x.get('fileRef')
                file_record = vault.KeeperRecord.load(params, file_uid)
                if isinstance(file_record, vault.FileRecord):
                    if file_record.title.casefold() == s_name:
                        script_value = x
                        break
                    elif file_record.name.casefold() == s_name:
                        script_value = x
                        break

        if not isinstance(script_value, dict):
            raise CommandError('rotate script', f'Record "{record.title}" does not have script "{script_name}"')

        modified = False
        refs = set()
        record_refs = script_value.get('recordRef')
        if isinstance(record_refs, list):
            refs.update(record_refs)
        remove_credential = kwargs.get('remove_credential')
        if isinstance(remove_credential, list) and remove_credential:
            for ref in remove_credential:
                resolved_ref = resolve_pam_record(params, ref, rec_type='pamUser')
                if resolved_ref:
                    refs.discard(resolved_ref.record_uid)
                else:
                    refs.discard(ref)
            modified = True
        add_credential = kwargs.get('add_credential')
        if isinstance(add_credential, list) and add_credential:
            for ref in add_credential:
                resolved_ref = resolve_pam_record(params, ref, rec_type='pamUser')
                if resolved_ref:
                    refs.add(resolved_ref.record_uid)
                elif record_exists_in_vault(params, ref):
                    refs.add(ref)
            modified = True
        if modified:
            script_value['recordRef'] = list(refs)
        command = kwargs.get('script_command')
        if command:
            script_value['command'] = command
            modified = True

        if not modified:
            raise CommandError('rotate script', 'Nothing to do')

        record_management.update_record(params, record)
        params.sync_data = True


class PAMScriptDeleteCommand(Command):
    parser = argparse.ArgumentParser(prog='pam rotate script delete', description='Delete script field')
    parser.add_argument('--script', required=True, dest='script', action='store',
                        help='Script UID or name')
    parser.add_argument('record', help='Record UID or Title')

    def get_parser(self):
        return PAMScriptDeleteCommand.parser

    def execute(self, params, **kwargs):
        record_name = kwargs.get('record')
        if not record_name:
            raise CommandError('rotate script', '"record" argument is required')

        script_name = kwargs.get('script')  # type: str | None
        if not script_name:
            raise CommandError('rotate script', '"script" argument is required')

        records = find_pam_records_by_search(params, record_name, record_version=3,
                                             record_types=('pamUser', 'pamDirectory'))
        if len(records) == 0:
            raise CommandError('rotate script', f'Record "{record_name}" not found')
        if len(records) > 1:
            raise CommandError('rotate script', f'Record "{record_name}" is not unique. Use record UID.')
        record = records[0]
        if not isinstance(record, vault.TypedRecord):
            raise CommandError('rotate script', f'Record "{record.title}" is not a rotation record.')

        script_field = next((x for x in record.fields if x.type == 'script'), None)
        if script_field is None:
            raise CommandError('rotate script', f'Record "{record.title}" has no rotation scripts.')
        script_value = next((x for x in script_field.value if x.get('fileRef') == script_name), None)
        if script_value is None:
            s_name = script_name.casefold()
            for x in script_field.value:
                file_uid = x.get('fileRef')
                file_record = vault.KeeperRecord.load(params, file_uid)
                if isinstance(file_record, vault.FileRecord):
                    if file_record.title.casefold() == s_name:
                        script_value = x
                        break
                    elif file_record.name.casefold() == s_name:
                        script_value = x
                        break

        if not isinstance(script_value, dict):
            raise CommandError('rotate script', f'Record "{record.title}" does not have script "{script_name}"')

        script_field.value.remove(script_value)
        record_management.update_record(params, record)
        params.sync_data = True


class PAMGatewayActionJobCancelCommand(Command):
    parser = argparse.ArgumentParser(
        prog='pam-action-job-cancel-command',
        description='Cancel a running gateway job by Job ID.')
    parser.add_argument('job_id')

    def get_parser(self):
        return PAMGatewayActionJobCancelCommand.parser

    def execute(self, params, **kwargs):
        job_id = kwargs.get('job_id')

        print(f"Job id to cancel [{job_id}]")

        generic_job_id_inputs = GatewayActionJobInfoInputs(job_id)

        conversation_id = GatewayAction.generate_conversation_id()
        router_response = router_send_action_to_gateway(
            params=params,
            gateway_action=GatewayActionJobCancel(inputs=generic_job_id_inputs, conversation_id=conversation_id),
            message_type=pam_pb2.CMT_GENERAL,
            is_streaming=False
        )
        print_router_response(router_response, 'job_info', conversation_id)


class PAMGatewayActionJobCommand(Command):
    parser = argparse.ArgumentParser(
        prog='pam-action-job-command',
        description='Query status and output of a gateway job by Job ID.')
    parser.add_argument('--gateway', '-g', required=False, dest='gateway_uid', action='store',
                        help='Gateway UID. Needed only if there are more than one gateway running')
    parser.add_argument('job_id')

    def get_parser(self):
        return PAMGatewayActionJobCommand.parser

    def execute(self, params, **kwargs):
        job_id = kwargs.get('job_id')
        gateway_uid = kwargs.get('gateway_uid')

        print(f"Job id to check [{job_id}]")

        action_inputs = GatewayActionJobInfoInputs(job_id)

        conversation_id = GatewayAction.generate_conversation_id()
        router_response = router_send_action_to_gateway(
            params=params,
            gateway_action=GatewayActionJobInfo(
                inputs=action_inputs,
                conversation_id=conversation_id),
            message_type=pam_pb2.CMT_GENERAL,
            is_streaming=False,
            destination_gateway_uid_str=gateway_uid
        )

        print_router_response(router_response, 'job_info', original_conversation_id=conversation_id,
                              gateway_uid=gateway_uid)


def _is_rotation_allowed_by_enforcement(params):
    # type: (KeeperParams) -> bool
    """Inspired by web vault getAllowRotation (pam-enforcement-selectors.ts:30).

    Decision matrix:
      - No enforcement context (None / empty dict / no `booleans`):
            personal / non-enterprise account — allow (True).
      - Enterprise context (non-empty `booleans` list):
            mirror web vault's `!!enforcements.allow_rotate_credentials`
            semantics — single key, must evaluate truthy. Missing key
            (Commander parser converts `:false` to None and drops the entry)
            is treated as deny. The legacy `allow_pam_rotation` umbrella
            is intentionally NOT consulted here so an admin who explicitly
            disables rotation via `allow_rotate_credentials:false` is
            honored even if the umbrella key is still on by default.

    The Commander enforcement parser converts `:false` -> None (which removes
    the key from the booleans list entirely), so an absent key in an
    enterprise account is functionally equivalent to `False` and must deny
    to match web vault. The gateway remains the authoritative gate, this is
    the client-side parity with web vault's RotateButton.

    Defensively swallows any unexpected enforcement payload shape and allows
    rotation to proceed in that case (fail-open on parse error only).
    """
    try:
        enforcements = getattr(params, 'enforcements', None)
        if not enforcements or not isinstance(enforcements, dict):
            return True
        booleans = enforcements.get('booleans') or []
        if not isinstance(booleans, list) or not booleans:
            return True
        for b in booleans:
            if isinstance(b, dict) and b.get('key') == 'allow_rotate_credentials':
                return bool(b.get('value'))
        return False
    except Exception as _e:
        logging.debug('Rotation enforcement check failed; allowing: %s', _e)
        return True


def ensure_gateway_management_allowed(params):
    # type: (KeeperParams) -> bool
    """Per-user enforcement gate on the 'allow_pam_gateway' role enforcement
    (confirmed via live account_summary payload). Prints an error and returns
    False when the user's enterprise enforcement disallows Gateway management.
    Shared by both PAMCreateGatewayCommand and PAMGatewayRemoveCommand (and
    their legacy discoveryrotation_v1 counterparts) to avoid duplicating the
    check at every call site.
    """
    try:
        from .workflow.helpers import is_pam_action_allowed_by_enforcement
    except ImportError as _e:
        logging.debug('workflow.helpers not available; skipping gateway enforcement check: %s', _e)
        return True

    if not is_pam_action_allowed_by_enforcement(params, 'allow_pam_gateway'):
        print(f"{bcolors.FAIL}Gateway management is not allowed by your enterprise "
              f"enforcement (allow_pam_gateway).{bcolors.ENDC}")
        return False
    return True


def ensure_gateway_application_access(params, gateway, command_name):
    # type: (KeeperParams, pam_pb2.PAMController, str) -> None
    """Raise CommandError unless the current user has access to the Gateway's
    KSM Application (present in the user's vault, directly or via share).
    Mirrors the web vault, which hides Gateways whose application the user
    cannot access, so such Gateways must not be modifiable from Commander."""
    app_uid = utils.base64_url_encode(gateway.applicationUid) if gateway.applicationUid else ''
    if not app_uid or not KSMCommand.get_app_record(params, app_uid):
        raise CommandError(
            command_name,
            f'{bcolors.FAIL}Access denied: you do not have access to the KSM Application '
            f'of Gateway "{gateway.controllerName}".{bcolors.ENDC}')


class PAMGatewayActionRotateCommand(Command):
    parser = argparse.ArgumentParser(
        prog='pam action rotate',
        description='Trigger an on-demand credential rotation for a PAM record or folder.')
    parser.add_argument('--record-uid', '-r', dest='record_uid', action='store',
                        help='Record UID, path, or title to rotate (includes Nested Share Records)')
    parser.add_argument('--folder', '-f', dest='folder', action='store',
                        help='Shared folder / Nested Share Folder UID or title pattern to rotate')
    # parser.add_argument('--recursive', '-a', dest='recursive', default=False, action='store', help='Enable recursion to rotate sub-folders too')
    # parser.add_argument('--record-pattern', '-p', dest='pattern', action='store', help='Record title match pattern')
    parser.add_argument('--dry-run', '-n', dest='dry_run', default=False, action='store_true',
                        help='Enable dry-run mode')
    # parser.add_argument('--config', '-c', dest='configuration_uid', action='store', help='Rotation configuration UID')

    # Email and share link arguments
    parser.add_argument('--self-destruct', dest='self_destruct', action='store',
                        metavar='<NUMBER>[(mi)inutes|(h)ours|(d)ays|(mo)nths|(y)ears]',
                        help='Create one-time share link that expires after duration')
    parser.add_argument('--email-config', dest='email_config', action='store',
                        help='Email configuration name to use for sending (required with --send-email)')
    parser.add_argument('--send-email', dest='send_email', action='store',
                        help='Email address to send credentials after rotation')
    parser.add_argument('--email-message', dest='email_message', action='store',
                        help='Custom message to include in email')

    _ROTATABLE_FOLDER_TYPES = (
        BaseFolderNode.SharedFolderType,
        BaseFolderNode.SharedFolderFolderType,
        BaseFolderNode.NestedShareFolderType,
    )

    def get_parser(self):
        return PAMGatewayActionRotateCommand.parser

    def execute(self, params, **kwargs):
        # Match web vault RotateButton (PasswordRotation.tsx:144-149): block at
        # the enforcement layer before any rotation work is done.
        if not _is_rotation_allowed_by_enforcement(params):
            print(f'{bcolors.FAIL}Rotation is not allowed for this account by enterprise '
                  f'enforcement (allow_rotate_credentials).{bcolors.ENDC}')
            return

        record_uid = kwargs.get('record_uid', '')
        folder = kwargs.get('folder', '')
        recursive = kwargs.get('recursive', False)
        dry_run = kwargs.get('dry_run', False)

        # Store email/share arguments as instance variables
        self.self_destruct = kwargs.get('self_destruct')
        self.email_config = kwargs.get('email_config')
        self.send_email = kwargs.get('send_email')
        self.email_message = kwargs.get('email_message')

        # Validate email setup early (before rotation) to avoid rotating password without being able to send email
        if self.send_email:
            if not self.email_config:
                raise CommandError('pam action rotate',
                                   '--send-email requires --email-config to specify email configuration')

            # Find and load email config to validate provider and dependencies
            try:
                config_uid = find_email_config_record(params, self.email_config)
                if not config_uid:
                    raise CommandError(
                        'pam action rotate',
                        f'Email configuration "{self.email_config}" not found')
                email_config_obj = load_email_config_from_record(params, config_uid)

                # Check if required dependencies are installed for this provider
                from ..email_service import validate_email_provider_dependencies
                is_valid, error_message = validate_email_provider_dependencies(email_config_obj.provider)

                if not is_valid:
                    raise CommandError('pam action rotate', f'\n{error_message}')

            except Exception as e:
                # Re-raise CommandError as-is, wrap other exceptions
                if isinstance(e, CommandError):
                    raise
                raise CommandError('pam action rotate', f'Failed to validate email configuration: {e}')

        # record, folder or pattern - at least one required
        if not record_uid and not folder:
            print(
                f'the following arguments are required: {bcolors.OKBLUE}--record-uid/-r{bcolors.ENDC} or {bcolors.OKBLUE}--folder/-f{bcolors.ENDC}')
            return

        # single record - ignore all folder options (NSF-aware UID/path/title resolution)
        if not folder:
            rec = resolve_pam_record(params, record_uid)
            self.record_rotate(params, rec.record_uid if rec else record_uid)
            return

        # folder UID or pattern (ignore --record-uid/-r option)
        folders = []  # root folders matching UID or title pattern
        records = []  # record UIDs of all v3/pamUser records
        rotatable_types = PAMGatewayActionRotateCommand._ROTATABLE_FOLDER_TYPES

        # 1. find shared_folder / shared_folder_folder / nested_share_folder matching --folder
        if folder in params.folder_cache:  # folder UID
            fldr = params.folder_cache.get(folder)
            # shared_folder (and NSF) can be shared to KSM App/Gateway for rotation;
            # children shared_folder_folder / NSF subfolders can contain rotation records too
            if fldr.type in rotatable_types or is_nested_share_folder(params, folder):
                folders.append(folder)
            else:
                logging.debug(f'Folder skipped (not a shared folder/subfolder/NSF) - {folder} {fldr.name}')
        elif is_nested_share_folder(params, folder):
            folders.append(folder)
        else:
            resolved = resolve_pam_folder_uid(params, folder)
            if resolved:
                folders.append(resolved)
            else:
                rx_name = self.str_to_regex(folder)
                for fuid in params.folder_cache:
                    fldr = params.folder_cache.get(fuid)
                    # shared folder / NSF only (not user_folder containing shf w/ recursion)
                    if fldr.type in rotatable_types or is_nested_share_folder(params, fuid):
                        if fldr.name and rx_name.search(fldr.name):
                            folders.append(fldr.uid)
                for fuid, nsf in getattr(params, 'nested_share_folders', {}).items():
                    if fuid in folders:
                        continue
                    name = nsf.get('name', '') if isinstance(nsf, dict) else ''
                    if name and rx_name.search(name):
                        folders.append(fuid)

        folders = list(set(folders))  # Remove duplicate UIDs
        # 2. pattern could match both parent and child - drop all children (w/ a matching parent)
        if recursive and len(folders) > 1:
            roots: dict[str, list] = {}  # group by shared_folder_uid (or NSF root)
            for fuid in folders:  # no shf inside shf yet
                fobj = params.folder_cache.get(fuid)
                root_uid = getattr(fobj, 'shared_folder_uid', None) or fuid
                roots.setdefault(root_uid, []).append(fuid)
            uniq = []
            for fuid in roots:
                fldrs = list(set(roots[fuid]))
                if len(fldrs) == 1:  # no siblings
                    uniq.append(fldrs[0])
                elif fuid in fldrs:  # parent shf is topmost
                    uniq.append(fuid)
                else:  # topmost sibling(s)
                    fldrset = set(fldrs)
                    for fldr in fldrs:
                        path = []
                        child = fldr
                        while child in params.folder_cache and params.folder_cache[child].uid != fuid:
                            path.append(child)
                            parent = params.folder_cache[child].parent_uid
                            if not parent:
                                break
                            child = parent
                        path.append(child)  # add root shf
                        path = path[1:] if path else []  # skip child uid
                        if not set(path) & fldrset:  # no intersect
                            uniq.append(fldr)
            folders = list(set(uniq))

        # 3. collect all recs pamUsers w/ rotation set-up --recursive or not
        for fldr in folders:
            if recursive:
                logging.warning('--recursive/-a option not implemented (ignored)')
                # params.folder_cache: type=shared_folder_folder, uid=shffUID, shared_folder_uid ='shfUID'
                # params.subfolder_cache/subfolder_record_cache / nested_share_folder_records

            folder_records = records_in_folder(params, fldr)
            if not folder_records:
                logging.debug(f"folder {fldr} empty - no records in folder caches (skipped)")
                continue
            for ruid in folder_records:
                if ruid in params.record_cache:
                    if params.record_cache[ruid].get('version') == 3:
                        data = params.record_cache[ruid].get('data_unencrypted', '')
                        ddict = json.loads(data) if data else {}
                        if str(ddict.get("type", '')).lower() == 'pamUser'.lower() and ruid not in records:
                            records.append(ruid)
        records = list(set(records))  # Remove duplicate UIDs

        # 4. print number of folders and records to rotate - folders: 2+0/16, records 50,000
        print(f'Selected for rotation - folders: {len(folders)}, records: {len(records)}, recursive={recursive}')

        # 5. in debug - print actual folders and records selected for rotation
        if logging.getLogger().isEnabledFor(logging.DEBUG):
            for fldr in folders:
                fobj = params.folder_cache.get(fldr, None)
                title = fobj.name if isinstance(fobj, BaseFolderNode) else ''
                if not title:
                    nsf = getattr(params, 'nested_share_folders', {}).get(fldr)
                    if isinstance(nsf, dict):
                        title = nsf.get('name', '')
                logging.debug(f'Rotation Folder UID: {fldr} {title}')
            for rec in records:
                title, _ = get_vault_record_title_type(params, rec)
                logging.debug(f'Rotation Record UID: {rec} {title}')

        # 6. exit if --dry-run
        if dry_run:
            return

        # 7. rotate and handle any throttles (to work with 50,000 records)
        for record_uid in records:
            delay = 0
            while True:
                try:
                    # Handle throttles in-loop on in-record_rotate
                    self.record_rotate(params, record_uid, True)
                    break
                except Exception as e:
                    msg = str(e)  # what is considered a throttling error...
                    if re.search(r"throttle", msg, re.IGNORECASE):
                        delay = (delay + 10) % 100  # reset every 1.5 minutes
                        logging.debug(f'Record UID: {record_uid} was throttled (retry in {delay} sec)')
                        time.sleep(1 + delay)
                    else:
                        logging.error(f'Record UID: {record_uid} skipped: non-throttling, non-recoverable error: {msg}')
                        break

    def record_rotate(self, params, record_uid, slient: bool = False):
        record = vault.KeeperRecord.load(params, record_uid)
        if not isinstance(record, vault.TypedRecord):
            print(f'{bcolors.FAIL}Record [{record_uid}] is not available.{bcolors.ENDC}')
            return

        if not hasattr(params, 'pam_controllers'):
            router_get_connected_gateways(params)

        # Find record by record uid
        ri = record_rotation_get(params, utils.base64_url_decode(record.record_uid))
        ri_pwd_complexity_encrypted = ri.pwdComplexity
        if not ri_pwd_complexity_encrypted:
            rule_list_dict = {
                'length': 20,
                'caps': 1,
                'lowercase': 1,
                'digits': 1,
                'special': 1,
            }
            ri_pwd_complexity_encrypted = utils.base64_url_encode(
                router_helper.encrypt_pwd_complexity(rule_list_dict, record.record_key))
        # else:
        #     rule_list_json = crypto.decrypt_aes_v2(utils.base64_url_decode(ri_pwd_complexity_encrypted), record.record_key)
        #     complexity = json.loads(rule_list_json.decode())

        resource_uid = None

        encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(params)
        # The rotation settings name the PAM Configuration this user rotates under; the web vault and the
        # gateway use it too. The graph lookup is only a fallback: a user linked to more than one
        # configuration (an admin on resources in several of them, or a link left behind by a move) gets
        # every one of them back, in the order the links were created.
        config_uid = utils.base64_url_encode(ri.configurationUid) if ri.configurationUid else None
        if not config_uid:
            config_uid = get_config_uid(params, encrypted_session_token, encrypted_transmission_key, record_uid)
        if not config_uid:
            # Still try it the old way
            # Configuration on the UI is "Rotation Setting"
            ri_rotation_setting_uid = utils.base64_url_encode(ri.configurationUid)
            resource_uid = utils.base64_url_encode(ri.resourceUid)
            pam_config = vault.KeeperRecord.load(params, ri_rotation_setting_uid)
            if not isinstance(pam_config, vault.TypedRecord):
                print(f'{bcolors.FAIL}PAM Configuration [{ri_rotation_setting_uid}] is not available.{bcolors.ENDC}')
                return
            # Keep the PAM Configuration UID. controller_uid identifies its
            # gateway and is not valid for configuration lookups or rotation.
            config_uid = ri_rotation_setting_uid

        # Match web vault RotateButton (PasswordRotation.tsx:144-149): respect
        # the per-config rotation switch in allowedSettings on the PAM config DAG.
        # If the config explicitly disables rotation we skip with the same
        # "disallowed by config" semantics web vault shows.
        try:
            allowed = PAMConfigurationListCommand._pam_config_allowed_settings_json(
                params, config_uid,
            )
            if allowed.get('rotation') is False:
                print(
                    f'{bcolors.FAIL}Rotation is disabled by the PAM Configuration '
                    f'[{config_uid}] for record [{record_uid}].{bcolors.ENDC}'
                )
                return
        except Exception as _e:
            logging.debug('Skipping per-config rotation gate (lookup failed): %s', _e)

        if not resource_uid:
            tmp_dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, config_uid,
                                is_config=True, transmission_key=transmission_key)
            resource_uid = tmp_dag.get_resource_uid(record_uid)
            if not resource_uid and ri.resourceUid:
                # Same fallback as the web vault: the resource named in the rotation settings
                resource_uid = utils.base64_url_encode(ri.resourceUid)
            if not resource_uid:
                # NOOP records don't need resource_uid
                is_noop = False
                pam_config = vault.KeeperRecord.load(params, config_uid)

                # Check the graph for the noop setting.
                record_link = RecordLink(record=pam_config,
                                         params=params,
                                         fail_on_corrupt=False)
                acl = record_link.get_acl(record_uid, pam_config.record_uid)
                if acl is not None and acl.rotation_settings is not None:
                    is_noop = acl.rotation_settings.noop

                # If it was false  in the graph, or did not exist, check the record.
                if is_noop is False:
                    noop_field = record.get_typed_field('text', 'NOOP')
                    is_noop = utils.value_to_boolean(noop_field.value[0]) if noop_field and noop_field.value else False

                if not is_noop:
                    print(f'{bcolors.FAIL}Resource UID not found for record [{record_uid}]. please configure it '
                          f'{bcolors.OKBLUE}"pam rotation user {record_uid} --resource RESOURCE_UID"{bcolors.ENDC}')
                    return

        controller = configuration_controller_get(params, url_safe_str_to_bytes(config_uid))
        if not controller.controllerUid:
            raise CommandError('', f'{bcolors.FAIL}Gateway UID not found for configuration '
                                   f'{config_uid}.')

        # Find connected controllers
        enterprise_controllers_connected = router_get_connected_gateways(params)

        controller_from_config_bytes = controller.controllerUid
        gateway_uid = utils.base64_url_encode(controller.controllerUid)
        if enterprise_controllers_connected:
            router_controllers = {controller.controllerUid: controller for controller in
                                  list(enterprise_controllers_connected.controllers)}
            connected_controller = router_controllers.get(controller_from_config_bytes)

            if not connected_controller:
                print(f'{bcolors.WARNING}The Gateway "{gateway_uid}" is down.{bcolors.ENDC}')
                return
        else:
            print(f'{bcolors.WARNING}There are no connected gateways.{bcolors.ENDC}')
            return

        # rrs = RouterRotationStatus.Name(ri.status)
        # if rrs == 'RRS_NO_ROTATION':
        #     print(f'{bcolors.FAIL}Record [{record_uid}] does not have rotation associated with it.{bcolors.ENDC}')
        #     return
        # elif rrs == 'RRS_CONTROLLER_DOWN':
        #     controller_details = next((ctr for ctr in all_enterprise_controllers_all if ctr.controllerUid == ri.controllerUid), None)
        #
        #     print(f'{bcolors.WARNING}The Gateway "{controller_details.controllerName}" [uid={ri_controller_uid}] '
        #           f'that is setup to perform this rotation is currently offline.{bcolors.ENDC}')
        #     return
        # elif rrs == 'RRS_NO_CONTROLLER':
        #     print(f'{bcolors.FAIL}There is no such gateway (uid: {pam_config_data.get("controllerUid")}) exists that is associated to PAM Configuration \'{pam_config_data.get("name")}\' (uid: {CommonHelperMethods.bytes_to_url_safe_str(ri.configurationUid)}).{bcolors.ENDC}')
        #     return
        # elif rrs == 'RRS_ONLINE':
        #     print(f'{bcolors.OKGREEN}Gateway is online{bcolors.ENDC}')
        # else:
        #     print(f'{bcolors.FAIL}Unknown router rotation status [{rrs}]{bcolors.ENDC}')
        #     return

        action_inputs = GatewayActionRotateInputs(
            record_uid=record_uid,
            configuration_uid=config_uid,
            pwd_complexity_encrypted=ri_pwd_complexity_encrypted,
            resource_uid=resource_uid
        )

        conversation_id = GatewayAction.generate_conversation_id()

        router_response = router_send_action_to_gateway(
            params=params, gateway_action=GatewayActionRotate(inputs=action_inputs, conversation_id=conversation_id,
                                                              gateway_destination=gateway_uid),
            message_type=pam_pb2.CMT_ROTATE, is_streaming=False,
            transmission_key=transmission_key,
            encrypted_transmission_key=encrypted_transmission_key,
            encrypted_session_token=encrypted_session_token)

        # Handle post-rotation email/share if requested
        if (self.self_destruct or self.send_email) and router_response:
            try:
                # Sync params to get updated record with rotated password
                api.sync_down(params)
                # Reload record to get latest credentials
                record = vault.KeeperRecord.load(params, record_uid)
                if isinstance(record, vault.TypedRecord):
                    self._handle_post_rotation_email(params, record)
            except Exception as e:
                logging.warning(f'{bcolors.WARNING}Post-rotation email handling failed: {e}{bcolors.ENDC}')
                # Don't fail the rotation if email fails

        if not slient:
            print_router_response(router_response, 'job_info', conversation_id, gateway_uid=gateway_uid)

    def _handle_post_rotation_email(self, params, record):
        """Handle email sending and share link creation after successful rotation."""
        try:
            # 1. Validate email arguments
            if self.send_email and not self.email_config:
                logging.warning(f'{bcolors.WARNING}--send-email requires --email-config. Skipping email.{bcolors.ENDC}')
                return

            # Track whether user explicitly requested self-destruct
            user_requested_self_destruct = bool(self.self_destruct)

            # Auto-set expiration to 24 hours if send-email is used without explicit self-destruct
            if self.send_email and not self.self_destruct:
                self.self_destruct = '24h'
                logging.info('--send-email used without --self-destruct, creating 24 hour time-based share link')

            # 2. Parse timeout and create share link
            share_url = None
            expiration_text = None
            if self.self_destruct:
                try:
                    # parse_timeout returns a timedelta object
                    expiration_period = parse_timeout(self.self_destruct)
                    expire_seconds = int(expiration_period.total_seconds())

                    if expire_seconds <= 0:
                        logging.warning(
                            f'{bcolors.WARNING}Invalid --self-destruct value. Skipping share link.{bcolors.ENDC}')
                        return

                    # Calculate human-readable expiration text
                    if expire_seconds >= 86400:  # days
                        days = expire_seconds // 86400
                        expiration_text = f"{days} day{'s' if days > 1 else ''}"
                    elif expire_seconds >= 3600:  # hours
                        hours = expire_seconds // 3600
                        expiration_text = f"{hours} hour{'s' if hours > 1 else ''}"
                    else:  # minutes
                        minutes = expire_seconds // 60
                        expiration_text = f"{minutes} minute{'s' if minutes > 1 else ''}"

                    # 3. Create one-time share link manually (same as record_edit.py)
                    logging.info(f'Creating one-time share link expiring in {self.self_destruct}...')
                    record_uid = record.record_uid
                    record_key = record.record_key
                    client_key = utils.generate_aes_key()
                    client_id = crypto.hmac_sha512(client_key, 'KEEPER_SECRETS_MANAGER_CLIENT_ID'.encode())
                    rq = APIRequest_pb2.AddExternalShareRequest()
                    rq.recordUid = utils.base64_url_decode(record_uid)
                    rq.encryptedRecordKey = crypto.encrypt_aes_v2(record_key, client_key)
                    rq.clientId = client_id
                    rq.accessExpireOn = utils.current_milli_time() + int(expiration_period.total_seconds() * 1000)
                    rq.isSelfDestruct = user_requested_self_destruct
                    api.communicate_rest(params, rq, 'vault/external_share_add', rs_type=APIRequest_pb2.Device)
                    # Extract hostname from params.server
                    parsed = urlparse(params.server)
                    server_netloc = parsed.netloc if parsed.netloc else parsed.path
                    share_url = urlunparse(
                        ('https', server_netloc, '/vault/share', None, None, utils.base64_url_encode(client_key)))
                    logging.info(f'{bcolors.OKGREEN}Share link created successfully{bcolors.ENDC}')
                except Exception as e:
                    logging.warning(f'{bcolors.WARNING}Failed to create share link: {e}{bcolors.ENDC}')
                    return

            # 4. Send email if requested
            if self.send_email and self.email_config and share_url:
                try:
                    # Find email configuration record by name
                    logging.info(f'Loading email configuration: {self.email_config}')
                    config_uid = find_email_config_record(params, self.email_config)
                    if not config_uid:
                        logging.warning(
                            f'{bcolors.WARNING}Email configuration "{self.email_config}" not found. Skipping email.{bcolors.ENDC}')
                        return

                    # Load the email configuration
                    email_config = load_email_config_from_record(params, config_uid)

                    # 5. Build email HTML content with share link
                    custom_message = self.email_message or 'Your password has been rotated. Click the link below to view your new credentials.'

                    html_content = build_onboarding_email(
                        share_url=share_url,
                        custom_message=custom_message,
                        record_title=record.title,
                        expiration=expiration_text
                    )

                    # 6. Send email
                    logging.info(f'Sending email to {self.send_email}...')
                    email_sender = EmailSender(email_config)
                    email_sender.send(
                        to=self.send_email,
                        subject=f"Password Rotated: {record.title}",
                        body=html_content,
                        html=True
                    )

                    # 7. Persist OAuth tokens if refreshed
                    if email_config.is_oauth_provider() and email_config._oauth_tokens_updated:
                        logging.info('Updating OAuth tokens in email configuration record...')
                        update_oauth_tokens_in_record(
                            params,
                            config_uid,
                            email_config.oauth_access_token,
                            email_config.oauth_refresh_token,
                            email_config.oauth_token_expiry
                        )

                    logging.info(f'{bcolors.OKGREEN}Email sent successfully to {self.send_email}{bcolors.ENDC}')

                except Exception as e:
                    logging.warning(f'{bcolors.WARNING}Failed to send email: {e}{bcolors.ENDC}')
                    # Don't fail the rotation if email fails
                    return

        except Exception as e:
            logging.warning(f'{bcolors.WARNING}Error in post-rotation email handler: {e}{bcolors.ENDC}')
            # Don't fail the rotation if email fails

    def str_to_regex(self, text):
        text = str(text)
        try:
            pattern = re.compile(text, re.IGNORECASE)
        except:  # re.error: yet maybe TypeError, MemoryError, RecursionError etc.
            pattern = re.compile(re.escape(text), re.IGNORECASE)
            logging.debug(f"regex pattern {text} failed to compile (using it as plaintext pattern)")
        return pattern


class PAMGatewayActionServerInfoCommand(Command):
    parser = argparse.ArgumentParser(
        prog='dr-info-command',
        description='Display runtime version, OS, and environment details from a connected KeeperPAM Gateway.')
    parser.add_argument('--gateway', '-g', required=False, dest='gateway_uid', action='store', help='Gateway UID')
    parser.add_argument('--verbose', '-v', required=False, dest='verbose', action='store_true', help='Verbose Output')
    parser.add_argument('--format', dest='format', action='store', choices=['text', 'json'],
                        default='text', help='Output format (text, json)')

    def get_parser(self):
        return PAMGatewayActionServerInfoCommand.parser

    def execute(self, params, **kwargs):
        from .pam.router_helper import get_response_payload

        destination_gateway_uid_str = kwargs.get('gateway_uid')
        is_verbose = kwargs.get('verbose')
        format_type = kwargs.get('format') or 'text'
        router_response = router_send_action_to_gateway(
            params=params,
            gateway_action=GatewayActionGatewayInfo(is_scheduled=False),
            message_type=pam_pb2.CMT_GENERAL,
            is_streaming=False,
            destination_gateway_uid_str=destination_gateway_uid_str
        )

        if format_type == 'json':
            if not router_response:
                print(json.dumps({"gateway_info": None, "message": "No response from gateway."}, indent=2))
                return
            payload = get_response_payload(router_response)
            if not (payload.get('is_ok') or payload.get('isOk')):
                print(json.dumps({"ok": False, "response": payload}, indent=2))
                return
            result = {
                "ok": True,
                "gateway_info": payload.get('data'),
            }
            if payload.get('warnings'):
                result['warnings'] = payload.get('warnings')
            print(json.dumps(result, indent=2))
            return

        print_router_response(router_response, 'gateway_info', is_verbose=is_verbose,
                              gateway_uid=destination_gateway_uid_str)


class PAMGatewayActionDiscoverCommandBase(Command):
    """
    The discover command base.

    Contains static methods to get the configuration record, get and update the discovery store. These are method
    used by multiple discover actions.
    """

    # If the discovery data field does not exist, or the field contains no values, use the template to init the
    # field.
    STORE_VALUE_TEMPLATE = {
        "ignore_list": [],
        "jobs": []
    }

    STORE_LABEL = "discoveryStore"

    @staticmethod
    def get_configuration(params, configuration_uid):

        configuration_record = vault.KeeperRecord.load(params, configuration_uid)
        if not isinstance(configuration_record, vault.TypedRecord):
            print(f'{bcolors.FAIL}PAM Configuration [{configuration_uid}] is not available.{bcolors.ENDC}')
            return

        configuration_facade = PamConfigurationRecordFacade()
        configuration_facade.record = configuration_record

        return configuration_record, configuration_facade

    @staticmethod
    def get_discovery_store(configuration_record):

        # Get the discovery store. It contains information about discovery job for a configuration. It is on the custom
        # fields.
        discovery_field = None
        if configuration_record.custom is not None:
            discovery_field = next((field
                                    for field in configuration_record.custom
                                    if field.label == PAMGatewayActionDiscoverCommandBase.STORE_LABEL),
                                   None)

        discovery_field_exists = True
        if discovery_field is None:
            logging.debug("discovery store field does not exists, creating")
            discovery_field = TypedField.new_field("_hidden",
                                                   [PAMGatewayActionDiscoverCommandBase.STORE_VALUE_TEMPLATE],
                                                   PAMGatewayActionDiscoverCommandBase.STORE_LABEL)
            discovery_field_exists = False
        else:
            logging.debug("discovery store record exists")

        # The value should not be [], if it is, init with the defaults.
        if len(discovery_field.value) == 0:
            logging.debug("discovery store does not have a value, set to the default value")
            discovery_field.value = [PAMGatewayActionDiscoverCommandBase.STORE_VALUE_TEMPLATE]

        # TODO - REMOVE ME, this is just so we have one job
        # discovery_field.value = [PAMGatewayActionDiscoverCommandBase.STORE_VALUE_TEMPLATE]

        return discovery_field.value[0], discovery_field, discovery_field_exists

    @staticmethod
    def update_discovery_store(params, configuration_record, discovery_store, discovery_field, discovery_field_exists):

        discovery_field.value = [discovery_store]
        if discovery_field_exists is False:
            if configuration_record.custom is None:
                configuration_record.custom = []
            configuration_record.custom.append(discovery_field)

        # Update the record here to prevent a race-condition
        record_management.update_record(params, configuration_record)
        params.sync_data = True


class PAMGatewayRemoveCommand(Command):
    dr_remove_controller_parser = argparse.ArgumentParser(
        prog='dr-remove-gateway',
        description='Remove a registered KeeperPAM Gateway by UID or name.')
    dr_remove_controller_parser.add_argument('--gateway', '-g', required=True, dest='gateway',
                                             help='UID of the Gateway', action='store')

    def get_parser(self):
        return PAMGatewayRemoveCommand.dr_remove_controller_parser

    def execute(self, params, **kwargs):
        if not ensure_gateway_management_allowed(params):
            return

        gateway_name = kwargs.get('gateway')
        gateways = gateway_helper.get_all_gateways(params)

        gateway = next((x for x in gateways
                        if utils.base64_url_encode(x.controllerUid) == gateway_name
                        or x.controllerName.lower() == gateway_name.lower()), None)
        if gateway:
            ensure_gateway_application_access(params, gateway, 'pam gateway remove')
            gateway_helper.remove_gateway(params, gateway.controllerUid)
            logging.info('Gateway %s has been removed.', gateway.controllerName)
        else:
            logging.warning('Gateway %s not found', gateway_name)


class PAMSetMaxInstancesCommand(Command):
    parser = argparse.ArgumentParser(
        prog='pam gateway set-max-instances',
        description='Set the maximum number of concurrent instances allowed for a KeeperPAM Gateway.')
    parser.add_argument('--gateway', '-g', required=True, dest='gateway',
                        help='Gateway UID or Name', action='store')
    parser.add_argument('--max-instances', '-m', required=True, dest='max_instances', type=int,
                        help='Maximum number of gateway instances (must be >= 1)', action='store')

    def get_parser(self):
        return PAMSetMaxInstancesCommand.parser

    def execute(self, params, **kwargs):
        if not ensure_gateway_management_allowed(params):
            return

        gateway_name = kwargs.get('gateway')
        max_instances = kwargs.get('max_instances')

        if max_instances < 1:
            raise CommandError('pam gateway set-max-instances', '--max-instances must be at least 1')

        gateways = gateway_helper.get_all_gateways(params)
        gateway = next((x for x in gateways
                        if utils.base64_url_encode(x.controllerUid) == gateway_name
                        or x.controllerName.lower() == gateway_name.lower()), None)

        if not gateway:
            raise CommandError('', f'{bcolors.FAIL}Gateway "{gateway_name}" not found{bcolors.ENDC}')

        ensure_gateway_application_access(params, gateway, 'pam gateway set-max-instances')

        try:
            gateway_helper.set_gateway_max_instances(params, gateway.controllerUid, max_instances)
            logging.info('%s: max instance count set to %d', gateway.controllerName, max_instances)
        except Exception as e:
            raise CommandError('', f'{bcolors.FAIL}Error setting max instances: {e}{bcolors.ENDC}')


class PAMCreateGatewayCommand(Command):
    dr_create_controller_parser = argparse.ArgumentParser(
        prog='dr-create-gateway',
        description='Create a new KeeperPAM Gateway and generate its one-time initialization token.')
    dr_create_controller_parser.add_argument('--name', '-n', required=True, dest='gateway_name',
                                             help='Name of the Gateway',
                                             action='store')
    dr_create_controller_parser.add_argument('--application', '-a', required=True, dest='ksm_app',
                                             help='KSM Application name or UID. Use '
                                                  '`secrets-manager app list` to view available applications.',
                                             action='store')
    dr_create_controller_parser.add_argument('--token-expires-in-min', '-e', type=int, dest='token_expire_in_min',
                                             action='store',
                                             help='Time for the one time token to expire. Maximum 1440 minutes (24 hrs). Default: 60',
                                             default=60)
    dr_create_controller_parser.add_argument('--return_value', '-r', dest='return_value', action='store_true',
                                             help='Return value from the command for automation purposes')
    dr_create_controller_parser.add_argument('--config-init', '-c', type=str, dest='config_init', action='store',
                                             choices=['json', 'b64'],
                                             help='Initialize client config and return configuration string.')  # json, b64, file

    def get_parser(self):
        return PAMCreateGatewayCommand.dr_create_controller_parser

    def execute(self, params, **kwargs):
        if not ensure_gateway_management_allowed(params):
            return

        gateway_name = kwargs.get('gateway_name')
        ksm_app = kwargs.get('ksm_app')
        is_return_value = kwargs.get('return_value')
        config_init = kwargs.get('config_init')
        token_expire_in_min = kwargs.get('token_expire_in_min')

        ott_expire_in_min = token_expire_in_min

        logging.debug(f'gateway_name =[{gateway_name}]')
        logging.debug(f'ksm_app =[{ksm_app}]')
        logging.debug(f'ott_expire_in_min =[{ott_expire_in_min}]')

        ksm_app_record = KSMCommand.get_app_record(params, ksm_app)
        if not ksm_app_record:
            raise CommandError(
                'pam gateway new',
                f'KSM Application "{ksm_app}" not found. Run sync-down and verify the application '
                f'exists in your vault or Nested Share Folder.')

        ksm_app_uid = ksm_app_record.get('record_uid', ksm_app)
        ksm_app_title, _, _ = KSMCommand.get_ksm_app_display_info(params, ksm_app_uid)

        one_time_token = gateway_helper.create_gateway(
            params, gateway_name, ksm_app_uid, config_init, ott_expire_in_min)

        if is_return_value:
            return one_time_token
        else:
            print(f'The one time token has been created in application '
                  f'[{bcolors.OKBLUE}{ksm_app_title or ksm_app_uid}{bcolors.ENDC}].\n\n'
                  f'The new Gateway named {bcolors.OKBLUE}{gateway_name}{bcolors.ENDC} will show up in a list '
                  f'of gateways once it is initialized.\n\n')

            if config_init:
                print('Use the following initialized config in the Gateway:')
            else:
                print(f'Following one time token will expire in {bcolors.OKBLUE}{ott_expire_in_min}{bcolors.ENDC} '
                      f'minutes):')

            print('-----------------------------------------------')
            print(bcolors.OKGREEN + one_time_token + bcolors.ENDC)
            print('-----------------------------------------------')


class PAMEditGatewayCommand(Command):
    parser = argparse.ArgumentParser(
        prog='pam gateway edit',
        description='Rename a KeeperPAM Gateway or reassign it to another enterprise node.')
    parser.add_argument('--gateway', '-g', required=False, dest='gateway',
                        help='Gateway UID or Name', action='store')
    parser.add_argument('--name', '-n', required=False, dest='gateway_name',
                        help='Name of the Gateway', action='store')
    parser.add_argument('--node-id', '-i', required=False, dest='node_id',
                        help='Node ID', action='store')

    def get_parser(self):
        return PAMEditGatewayCommand.parser

    def execute(self, params: KeeperParams, **kwargs):
        if not ensure_gateway_management_allowed(params):
            return

        gateway_uid = kwargs.get('gateway')
        new_name = kwargs.get('gateway_name')
        node_id_arg = kwargs.get('node_id')

        if not gateway_uid:
            raise CommandError('pam gateway edit', 'Argument --gateway is required')

        gateways = gateway_helper.get_all_gateways(params)

        gateway = next((x for x in gateways
                        if utils.base64_url_encode(x.controllerUid) == gateway_uid
                        or x.controllerName.lower() == gateway_uid.lower()), None)

        if not gateway:
            raise CommandError('', f'{bcolors.FAIL}Gateway "{gateway_uid}" not found{bcolors.ENDC}')

        ensure_gateway_application_access(params, gateway, 'pam gateway edit')

        if not node_id_arg and not new_name:
            raise CommandError('pam gateway edit', 'Nothing to do. At least one of --name or --node-id is required to edit the gateway')

        if node_id_arg is not None and str(node_id_arg).strip():
            if not params.enterprise or 'nodes' not in params.enterprise:
                raise CommandError('', f'{bcolors.FAIL}Enterprise node data is not loaded{bcolors.ENDC}')
            nodes = list(EnterpriseCommand.resolve_nodes(params, str(node_id_arg)))
            if len(nodes) == 0:
                raise CommandError('', f'{bcolors.FAIL}Node "{node_id_arg}" not found{bcolors.ENDC}')
            if len(nodes) > 1:
                raise CommandError(
                    '',
                    f'{bcolors.FAIL}More than one node "{node_id_arg}" found. Use Node ID.{bcolors.ENDC}')
            resolved_node_id = nodes[0]['node_id']
        else:
            resolved_node_id = gateway.nodeId

        gateway_name = new_name if new_name else gateway.controllerName

        gateway_helper.edit_gateway(params, gateway.controllerUid, gateway_name, resolved_node_id)
        logging.info('Gateway %s has been edited.', gateway_uid)
