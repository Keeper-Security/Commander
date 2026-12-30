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
import datetime
import json
import logging
import os
import platform
import requests
import shlex
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse
from keeper_secrets_manager_core.utils import bytes_to_base64, base64_to_bytes, url_safe_str_to_bytes

from .base import Command, GroupCommand, dump_report_data, RecordMixin
from .tunnel.port_forward.TunnelGraph import TunnelDAG
from .tunnel.port_forward.tunnel_helpers import find_open_port, is_port_open, get_config_uid, \
    get_config_uid_via_pam_link, get_keeper_tokens, \
    get_or_create_tube_registry, get_gateway_uid_from_record, resolve_record, resolve_pam_config, resolve_folder, \
    remove_field, start_rust_tunnel, get_tunnel_session, unregister_tunnel_session, CloseConnectionReasons, \
    wait_for_tunnel_connection, create_rust_webrtc_settings, \
    print_above_keeper_prompt
from .pam.router_helper import get_dag_leafs, get_router_url
from .pam.vault_target import update_pam_record, reload_pam_record_if_nsf_updated, records_in_folder
from .pam.jit_utils import (ELEVATION_EXPIRY_NOTE, format_elevation_expiry, is_jit_elevation_active,
                            parse_elevation_expiry)
from .pam_import.keeper_ai_settings import get_resource_jit_settings
from .pam_import.nsf_helpers import sync_down_preserving_nsf_keys
from .pam_launch.terminal_connection import _extract_user_record_credentials
from .pam_launch.launch import EXIT_CODE_AI_TERMINATED
from .tunnel_registry import (
    PARENT_GRACE_SECONDS,
    is_pid_alive,
    list_registered_tunnels,
    register_tunnel,
    stop_tunnel_process,
    unregister_tunnel,
)
from .. import api, vault
from ..display import bcolors
from ..error import CommandError
import json
from ..params import LAST_RECORD_UID
from ..subfolder import find_folders, try_resolve_path
from ..utils import value_to_boolean
from ..constants import get_relay_host, get_keeper_host_for_services

# Per-tube map (tube_id -> timer) of pending lease-expiry timers. Keyed by tube,
# not record, so a second `pam tunnel start` for the same record doesn't cancel
# the first tunnel's expiry enforcement.
_LEASE_EXPIRY_TIMERS_BY_TUBE: Dict[str, threading.Timer] = {}
# Maps record_uid -> threading.Event used by --foreground / --run modes to break
# their blocking wait when the workflow lease expires. Set by the mode block,
# read by the lease-expiry callback. Default interactive mode does NOT register
# (it has no blocking wait to interrupt; user SSH session continues naturally).
_LEASE_SHUTDOWN_EVENTS_BY_RECORD: Dict[str, threading.Event] = {}
# Maps record_uid -> exit code set by tunnel_helpers' channel_closed handler when
# the Gateway/Rust reports an AIClosed close reason. Read by the --foreground
# block below after fg_shutdown wakes, so the process exits with the same code
# `pam launch` uses for the same condition.
_AI_CLOSED_EXIT_CODE_BY_RECORD: Dict[str, int] = {}


def _schedule_lease_expiry(tube_registry, tube_id, record_uid, seconds_until_expiry):
    """Close ``tube_id`` when the workflow lease expires.

    Timers are keyed by tube so several tunnels for one record each expire on
    their own.
    """
    def _close_on_lease_expiry(_tube_id=tube_id, _record_uid=record_uid):
        try:
            print_above_keeper_prompt(
                f"\n{bcolors.WARNING}Tunnel access lease expired for "
                f"{_record_uid}. Closing the tunnel; any in-flight "
                f"forwarded connections will be terminated."
                f"{bcolors.ENDC}"
            )
            try:
                tube_registry.close_tube(
                    _tube_id, reason=CloseConnectionReasons.AdminClosed,
                )
            except Exception as e:
                logging.debug(
                    f"[lease-expiry tunnel record={_record_uid}] "
                    f"close_tube failed: {e}"
                )
            # Wake any --foreground / --run blocking wait so the
            # process self-terminates. Default interactive mode
            # does not register an event here.
            shutdown_event = _LEASE_SHUTDOWN_EVENTS_BY_RECORD.get(_record_uid)
            if shutdown_event is not None:
                shutdown_event.set()
        except Exception as e:
            logging.debug(f"Lease-expiry tunnel notice failed: {e}")
        finally:
            _LEASE_EXPIRY_TIMERS_BY_TUBE.pop(_tube_id, None)

    timer = threading.Timer(seconds_until_expiry, _close_on_lease_expiry)
    timer.daemon = True
    _LEASE_EXPIRY_TIMERS_BY_TUBE[tube_id] = timer
    timer.start()
    return timer


def _coerce_settings_subdicts(entry, *keys):
    """Coerce the named sub-fields of a pamSettings / pamRemoteBrowserSettings
    entry to dicts, in place.

    Discovery and the Web Vault may publish ``connection`` / ``portForward`` as an
    empty string (``""``) or omit them entirely (e.g. ``{"portForward": ""}`` with
    no ``connection``). Code that then indexes ``entry["connection"][...]`` /
    ``entry["portForward"][...]`` raises ``KeyError`` (missing) or ``TypeError``
    (string). Call this first so those writes always land on a real dict.

    Returns True if anything was coerced (callers may use it to flag the record dirty).
    """
    changed = False
    if not isinstance(entry, dict):
        return changed
    for key in keys:
        if not isinstance(entry.get(key), dict):
            entry[key] = {}
            changed = True
    return changed


def _resource_has_ephemeral_jit(params, record_uid):
    """True if the resource's jit_settings.createEphemeral is enabled on the DAG.

    Non-fatal on any read failure (unconfigured/unreadable jit_settings just
    means the record isn't JIT-configured, which is the normal case).
    """
    try:
        jit = get_resource_jit_settings(params, record_uid)
    except Exception as e:
        logging.debug(f"Could not read jit_settings for {record_uid}: {e}")
        return False
    return bool(jit and jit.get('createEphemeral'))


def _classify_proxy_target(record_uid, record_type, protocol, is_keeper_proxy, launch_credential):
    """Classify a `pam tunnel start` target into a proxy backend, given the
    record's type/protocol and which of --proxy / --credential were passed.

    Pure decision logic (no params/network access) so it's directly
    unit-testable. Returns (is_keeperdb_proxy, is_keeperrdp_proxy,
    is_keeperssh_proxy, error) — ``error`` is a message to print and abort
    on, or None to proceed.
    """
    if record_type == 'pamDatabase':
        is_keeperdb_proxy, is_keeperrdp_proxy, is_keeperssh_proxy = True, False, False
    elif record_type == 'pamMachine' and protocol == 'rdp':
        is_keeperdb_proxy, is_keeperrdp_proxy, is_keeperssh_proxy = False, True, False
    elif record_type == 'pamMachine' and protocol == 'ssh':
        is_keeperdb_proxy, is_keeperrdp_proxy, is_keeperssh_proxy = False, False, True
    else:
        detail = f' (protocol="{protocol}")' if record_type == 'pamMachine' else ''
        if launch_credential and not is_keeper_proxy:
            return False, False, False, "--credential requires a proxied tunnel; plain tunnels don't authenticate."
        return False, False, False, (
            f'--proxy is supported on pamDatabase or pamMachine+RDP/SSH records. '
            f'Record {record_uid} is of type "{record_type}"{detail}.'
        )

    if launch_credential and is_keeperdb_proxy:
        return False, False, False, "--credential is not yet supported for KeeperDB Proxy tunnels."

    return is_keeperdb_proxy, is_keeperrdp_proxy, is_keeperssh_proxy, None


def _linked_profile_protocol(params, record_uid):
    # A record linked to a PAM profile has no pamSettings; returns the profile protocol ('' when unset), or None when not linked
    try:
        encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(params)
        tdag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, record_uid,
                         transmission_key=transmission_key)
        if not tdag.get_profile_uid(record_uid):
            return None
        return (tdag.get_profile_protocol(record_uid) or '').strip().lower()
    except Exception as e:
        logging.debug('PAM profile lookup failed for %s: %s', record_uid, e)
        return None


def _detect_proxy_backend(record_type, protocol, pam_settings_value):
    """Auto-detect which Keeper Proxy backend (if any) actually applies to
    this record, purely from its type/protocol/allowKeeper*Proxy flags —
    independent of whether --proxy/--credential were passed on this
    invocation. The gateway auto-routes from these flags alone regardless of
    any client-side flag, so a plain (linked-credential/ephemeral-JIT)
    tunnel start is just as much a proxy tunnel as one started with
    --proxy/--credential; this drives the post-start proxy-ready banner for
    all of them, not just the --proxy/--credential case.

    Pure decision logic (no params/network access) so it's directly
    unit-testable. Returns (is_keeperdb_proxy, is_keeperrdp_proxy,
    is_keeperssh_proxy) — at most one True, since the three backends are
    mutually exclusive by record type/protocol.
    """
    if not isinstance(pam_settings_value, dict):
        return False, False, False
    if record_type == 'pamDatabase':
        allow_kdb = bool(
            (pam_settings_value.get('portForward') or {}).get('allowKeeperDBProxy')
            or (pam_settings_value.get('connection') or {}).get('allowKeeperDBProxy')
        )
        return allow_kdb, False, False
    if record_type == 'pamMachine' and protocol == 'rdp':
        allow_krdp = bool((pam_settings_value.get('portForward') or {}).get('allowKeeperRDPProxy'))
        return False, allow_krdp, False
    if record_type == 'pamMachine' and protocol == 'ssh':
        allow_kssh = bool((pam_settings_value.get('portForward') or {}).get('allowKeeperSSHProxy'))
        return False, False, allow_kssh
    return False, False, False


def _pam_allow_supply_user(pam_settings_value):
    """Read pamSettings.connection.allowSupplyUser — the checkbox that gates
    --credential's userSupplied override (and, on the connections side, the
    equivalent -cr/--credential flag)."""
    if not isinstance(pam_settings_value, dict):
        return False
    return bool((pam_settings_value.get('connection') or {}).get('allowSupplyUser'))


def _resolve_credential_record(params, token):
    """Resolve a --credential/-cr token (UID, path, or title) to a record UID.

    Lightweight resolver for `pam tunnel start --credential`: supports UID and
    path/title lookup across any record type. Unlike `pam launch`'s resolver,
    it has no substring fallback and no interactive multi-match picker —
    ambiguous or unmatched input simply returns None so the caller can print a
    single clear error.
    """
    if not token:
        return None
    token = token.strip()

    if token in params.record_cache:
        return token

    rs = try_resolve_path(params, token)
    if rs is not None:
        folder, name = rs
        if folder is not None and name:
            folder_uid = folder.uid or ''
            for uid in (records_in_folder(params, folder_uid) or []):
                record = vault.KeeperRecord.load(params, uid)
                if record and record.title and record.title.lower() == name.lower():
                    return uid

    token_lower = token.lower()
    matches = []
    for uid in params.record_cache:
        record = vault.KeeperRecord.load(params, uid)
        if record and record.title and record.title.lower() == token_lower:
            matches.append(uid)
    if len(matches) == 1:
        return matches[0]
    return None


# Group Commands
class PAMTunnelCommand(GroupCommand):

    def __init__(self):
        super(PAMTunnelCommand, self).__init__()
        self.register_command('start', PAMTunnelStartCommand(), 'Start Tunnel', 's')
        self.register_command('list', PAMTunnelListCommand(), 'List all Tunnels', 'l')
        self.register_command('stop', PAMTunnelStopCommand(), 'Stop Tunnel to the server', 'x')
        self.register_command('edit', PAMTunnelEditCommand(), 'Edit Tunnel settings', 'e')
        self.register_command('diagnose', PAMTunnelDiagnoseCommand(), 'Diagnose network connectivity to krelay server', 'd')
        self.default_verb = 'list'


class PAMConnectionCommand(GroupCommand):

    def __init__(self):
        super(PAMConnectionCommand, self).__init__()
        # self.register_command('start', PAMConnectionStartCommand(), 'Start Connection', 's')
        # self.register_command('stop', PAMConnectionStopCommand(), 'Stop Connection', 'x')
        self.register_command('edit', PAMConnectionEditCommand(), 'Edit Connection settings', 'e')
        self.register_command('jit', PAMConnectionJitCommand(), 'View/update JIT settings', 'j')
        self.register_command('ai', PAMConnectionAiCommand(), 'View/update KeeperAI settings', 'a')
        self.default_verb = 'edit'


class PAMRbiCommand(GroupCommand):

    def __init__(self):
        super(PAMRbiCommand, self).__init__()
        self.register_command('edit', PAMRbiEditCommand(), 'Edit Remote Browser Isolation settings', 'e')
        self.default_verb = 'edit'


# Individual Commands
class PAMTunnelListCommand(Command):
    pam_cmd_parser = argparse.ArgumentParser(
        prog='pam tunnel list',
        description='List active PAM port-forwarding tunnels on this machine.')
    pam_cmd_parser.add_argument('--format', dest='format', action='store', choices=['table', 'json'],
                                default='table', help='Output format (table, json)')

    def get_parser(self):
        return PAMTunnelListCommand.pam_cmd_parser

    def execute(self, params, **kwargs):
        format_type = kwargs.get('format') or 'table'
        table = []
        if format_type == 'json':
            headers = ['record', 'remote_target', 'local_address', 'tunnel_id', 'conversation_id', 'status']
        else:
            headers = ['Record', 'Remote Target', 'Local Address', 'Tunnel ID', 'Conversation ID', 'Status']

        # In-process tunnels from the Rust PyTubeRegistry
        tube_registry = get_or_create_tube_registry(params)
        in_process_tube_ids = set()
        if tube_registry and tube_registry.has_active_tubes():
            tube_ids = tube_registry.all_tube_ids()
            for tube_id in tube_ids:
                in_process_tube_ids.add(tube_id)
                conversation_ids = tube_registry.get_conversation_ids_by_tube_id(tube_id)
                tunnel_session = get_tunnel_session(tube_id)

                if tunnel_session and tunnel_session.record_title:
                    record_title = tunnel_session.record_title
                else:
                    record_title = 'unknown'

                if tunnel_session and tunnel_session.target_host and tunnel_session.target_port:
                    remote_target = f"{tunnel_session.target_host}:{tunnel_session.target_port}"
                else:
                    remote_target = 'unknown'

                if tunnel_session and tunnel_session.host and tunnel_session.port:
                    local_addr = f"{tunnel_session.host}:{tunnel_session.port}"
                else:
                    local_addr = 'unknown'

                conv_id = conversation_ids[0] if conversation_ids else (tunnel_session.conversation_id if tunnel_session else 'none')

                try:
                    state = tube_registry.get_connection_state(tube_id)
                    status = state
                except Exception:
                    status = 'unknown'

                if format_type == 'json':
                    table.append([record_title, remote_target, local_addr, tube_id, conv_id, status])
                else:
                    rec_disp = record_title if record_title != 'unknown' else f"{bcolors.WARNING}unknown{bcolors.ENDC}"
                    rem_disp = remote_target if remote_target != 'unknown' else f"{bcolors.WARNING}unknown{bcolors.ENDC}"
                    loc_disp = (f"{bcolors.OKGREEN}{local_addr}{bcolors.ENDC}"
                                if local_addr != 'unknown' else f"{bcolors.WARNING}unknown{bcolors.ENDC}")
                    status_color = f"{bcolors.OKGREEN}" if status.lower() == "connected" else f"{bcolors.WARNING}"
                    status_disp = f"{status_color}{status}{bcolors.ENDC}"
                    table.append([rec_disp, rem_disp, loc_disp, tube_id, conv_id, status_disp])

        # Cross-process tunnels from the file-based registry
        for entry in list_registered_tunnels():
            if entry.get('tube_id') in in_process_tube_ids:
                continue
            pid = entry.get('pid')
            rec = entry.get('record_title') or entry.get('record_uid', '?')
            th = entry.get('target_host')
            tp = entry.get('target_port')
            remote = f"{th}:{tp}" if th and tp else 'n/a'
            h = entry.get('host', '127.0.0.1')
            p = entry.get('port', '?')
            local = f"{h}:{p}"
            tid = entry.get('tube_id', '')
            mode = entry.get('mode', '?')
            status = f"{mode} (PID {pid})"
            if format_type == 'json':
                table.append([rec, remote, local, tid, '', status])
            else:
                rem_disp = remote if remote != 'n/a' else f"{bcolors.WARNING}n/a{bcolors.ENDC}"
                table.append([rec, rem_disp, f"{bcolors.OKGREEN}{local}{bcolors.ENDC}", tid, '',
                              f"{bcolors.OKGREEN}{status}{bcolors.ENDC}"])

        if not table:
            message = "No Tunnels running"
            if format_type == 'json':
                print(json.dumps({"tunnels": [], "message": message}, indent=2))
            else:
                logging.warning(f"{bcolors.OKBLUE}{message}{bcolors.ENDC}")
            return

        report = dump_report_data(table, headers, fmt=format_type, filename="", row_number=False, column_width=None)
        if format_type == 'json':
            return report


class PAMTunnelStopCommand(Command):
    # Note on workflow lease lifecycle: stopping a tunnel intentionally does
    # NOT call end_workflow on the workflow lease. This matches the web vault
    # (ConnectionManager.ts:268-303 stops the connection but never releases
    # the lease). The workflow lease and the tunnel are decoupled — one
    # checkout window may host many sequential or concurrent tunnels — and
    # the lease ends via either expiresOn server-side expiry or an explicit
    # `pam workflow end`. Releasing here would clobber leases the user
    # checked out manually via `pam workflow start`.
    pam_cmd_parser = argparse.ArgumentParser(
        prog='pam tunnel stop',
        description='Stop one or all active PAM port-forwarding tunnels.')
    pam_cmd_parser.add_argument('uid', type=str, action='store', nargs='?', help='The Tunnel ID, Conversation ID, or Record UID (omit with --all to stop all tunnels)')
    pam_cmd_parser.add_argument('--all', dest='stop_all', action='store_true',
                                help='Stop all tunnels (if no UID) or all tunnels matching the UID (if UID provided)')

    def get_parser(self):
        return PAMTunnelStopCommand.pam_cmd_parser

    def execute(self, params, **kwargs):
        uid = kwargs.get('uid')
        stop_all = kwargs.get('stop_all', False)
        
        # Special case: --all with no UID means stop ALL tunnels
        if stop_all and not uid:
            return self._stop_all_tunnels(params)
        
        if not uid:
            raise CommandError('tunnel stop', '"uid" argument is required (or use --all to stop all tunnels)')

        tube_registry = get_or_create_tube_registry(params)
        if not tube_registry:
            raise CommandError('tunnel stop', 'This command requires the Rust WebRTC library')

        # Find matching tubes by tunnel ID (tube_id)
        matching_tubes = tube_registry.find_tubes(uid)
        if not matching_tubes and tube_registry.tube_found(uid):
            matching_tubes = [uid]

        # If not found by tunnel ID, try looking up by conversation ID
        if not matching_tubes:
            # Try as-is first
            tube_id = tube_registry.tube_id_from_connection_id(uid)
            
            # If not found, try URL-safe base64 conversion
            if not tube_id:
                # Convert standard base64 to URL-safe (+ to -, / to _, remove =)
                url_safe_uid = uid.replace('+', '-').replace('/', '_').rstrip('=')
                tube_id = tube_registry.tube_id_from_connection_id(url_safe_uid)
                
            # If still not found, try the reverse (URL-safe to standard)
            if not tube_id:
                # Convert URL-safe to standard base64 (- to +, _ to /)
                standard_uid = uid.replace('-', '+').replace('_', '/')
                # Add padding if needed
                padding_needed = (4 - len(standard_uid) % 4) % 4
                if padding_needed:
                    standard_uid += '=' * padding_needed
                tube_id = tube_registry.tube_id_from_connection_id(standard_uid)
            
            if tube_id:
                matching_tubes = [tube_id]

        # Fall back to file-based registry (cross-process tunnels)
        if not matching_tubes:
            for entry in list_registered_tunnels():
                if uid in (entry.get('tube_id', ''), entry.get('record_uid', ''),
                           entry.get('record_title', '')):
                    pid = entry.get('pid')
                    if pid and is_pid_alive(pid):
                        if stop_tunnel_process(pid):
                            print(f"{bcolors.OKGREEN}Sent stop signal to tunnel process "
                                  f"(PID {pid}, {entry.get('mode', '?')} mode){bcolors.ENDC}")
                        else:
                            print(f"{bcolors.FAIL}Failed to signal PID {pid}{bcolors.ENDC}")
                    else:
                        unregister_tunnel(pid)
                    return

        if not matching_tubes:
            raise CommandError('tunnel stop', f"No active tunnels found matching '{uid}'")

        # Check if multiple tunnels match and --all flag is required
        if len(matching_tubes) > 1:
            if not stop_all:
                print(f"{bcolors.WARNING}Found {len(matching_tubes)} tunnels matching '{uid}':{bcolors.ENDC}")
                for tube_id in matching_tubes:
                    print(f"  - {tube_id}")
                print(f"\n{bcolors.FAIL}Multiple tunnels found. Use --all to stop all of them, or specify a Tunnel ID or Conversation ID to stop a specific tunnel.{bcolors.ENDC}")
                raise CommandError('tunnel stop', 'Multiple tunnels found - use --all flag or specify exact Tunnel/Conversation ID')
            else:
                print(f"{bcolors.WARNING}Stopping {len(matching_tubes)} tunnels matching '{uid}':{bcolors.ENDC}")
                for tube_id in matching_tubes:
                    print(f"  - {tube_id}")

        # Close all matching tubes
        stopped_count = 0
        for tube_id in matching_tubes:
            try:
                tube_registry.close_tube(tube_id, reason=CloseConnectionReasons.Normal)
                print(f"{bcolors.OKGREEN}Stopped tunnel: {tube_id}{bcolors.ENDC}")
                stopped_count += 1
            except Exception as e:
                print(f"{bcolors.FAIL}Failed to stop tunnel {tube_id}: {e}{bcolors.ENDC}")

        if stopped_count == 0:
            raise CommandError('tunnel stop', f"Failed to stop any tunnels matching '{uid}'")

    def _stop_all_tunnels(self, params):
        """Stop all active tunnels (in-process and cross-process)."""
        stopped_count = 0
        failed_count = 0

        # In-process tunnels
        tube_registry = get_or_create_tube_registry(params)
        if tube_registry:
            all_tube_ids = tube_registry.all_tube_ids()
            if all_tube_ids:
                print(f"{bcolors.WARNING}Stopping {len(all_tube_ids)} in-process tunnel(s):{bcolors.ENDC}")
                for tube_id in all_tube_ids:
                    try:
                        tube_registry.close_tube(tube_id, reason=CloseConnectionReasons.Normal)
                        print(f"  {bcolors.OKGREEN}Stopped: {tube_id}{bcolors.ENDC}")
                        stopped_count += 1
                    except Exception as e:
                        print(f"  {bcolors.FAIL}Failed: {tube_id}: {e}{bcolors.ENDC}")
                        failed_count += 1

        # Cross-process tunnels from file registry
        registered = list_registered_tunnels()
        if registered:
            print(f"{bcolors.WARNING}Stopping {len(registered)} external tunnel(s):{bcolors.ENDC}")
            for entry in registered:
                pid = entry.get('pid')
                if stop_tunnel_process(pid):
                    print(f"  {bcolors.OKGREEN}Sent stop signal to PID {pid} "
                          f"({entry.get('mode', '?')} mode, {entry.get('host')}:{entry.get('port')}){bcolors.ENDC}")
                    stopped_count += 1
                else:
                    print(f"  {bcolors.FAIL}Failed to signal PID {pid}{bcolors.ENDC}")
                    failed_count += 1
                    unregister_tunnel(pid)

        if stopped_count == 0 and failed_count == 0:
            print(f"{bcolors.WARNING}No active tunnels to stop.{bcolors.ENDC}")
            return

        if stopped_count > 0:
            print(f"\n{bcolors.OKGREEN}Successfully stopped {stopped_count} tunnel(s).{bcolors.ENDC}")
        if failed_count > 0:
            print(f"{bcolors.FAIL}Failed to stop {failed_count} tunnel(s).{bcolors.ENDC}")


class PAMTunnelEditCommand(Command):
    pam_cmd_parser = argparse.ArgumentParser(
        prog='pam tunnel edit',
        description='Configure PAM tunneling, port overrides, and database proxy settings on a PAM resource record.')
    pam_cmd_parser.add_argument('record', type=str, action='store', help='The record path or UID of the PAM '
                                                                      'resource record with network information to use '
                                                                      'for tunneling')
    pam_cmd_parser.add_argument('--configuration', '-c', required=False, dest='config', action='store',
                                help='The PAM Configuration UID or path to use for tunneling. '
                                     'Use command `pam config list` to view available PAM Configurations.')
    pam_cmd_parser.add_argument('--enable-tunneling', '-et', required=False, dest='enable_tunneling', action='store_true',
                                help='Enable tunneling on the record')
    pam_cmd_parser.add_argument('--tunneling-override-port', '-top', required=False, dest='tunneling_override_port',
                                action='store', help='Port to use for tunneling. If not provided, '
                                                     'the port from the record will be used.')
    pam_cmd_parser.add_argument('--disable-tunneling', '-dt', required=False, dest='disable_tunneling',
                                action='store_true', help='Disable tunneling on the record')
    pam_cmd_parser.add_argument('--remove-tunneling-override-port', '-rtop', required=False,
                                dest='remove_tunneling_override_port', action='store_true',
                                help='Remove tunneling override port')
    pam_cmd_parser.add_argument('--keeper-db-proxy', '-kdbp', required=False, dest='keeper_db_proxy',
                                choices=['on', 'off', 'default'],
                                help='Enable/disable Keeper Database Proxy for pamDatabase records (on/off/default)')
    pam_cmd_parser.add_argument('--keeper-proxy', '-kp', required=False, dest='keeper_proxy',
                                choices=['on', 'off', 'default'],
                                help='Enable/disable Keeper Proxy, auto-selecting the backend from the record\'s '
                                     'connection protocol: KeeperDB Proxy for database protocols '
                                     '(pamDatabase, or pamMachine set to a database protocol), KeeperRDP Proxy '
                                     'for RDP (pamMachine), KeeperSSH Proxy for SSH (pamMachine). Records/protocols '
                                     'that don\'t map to a proxy backend are ignored with a warning (on/off/default)')

    def get_parser(self):
        return PAMTunnelEditCommand.pam_cmd_parser

    def execute(self, params, **kwargs):
        # Ensure cache is fresh to avoid stale data from concurrent nsf-record-update calls
        sync_down_preserving_nsf_keys(params)

        tunneling_override_port = kwargs.get('tunneling_override_port')

        if ((kwargs.get('enable_tunneling') and kwargs.get('disable_tunneling')) or
                (kwargs.get('enable_rotation') and kwargs.get('disable_rotation')) or
                (kwargs.get('tunneling-override-port') and kwargs.get('remove_tunneling_override_port'))):
            raise CommandError('pam-config-edit', 'Cannot enable and disable the same feature at the same time')

        # First check if enabled is true, then check if disabled is true. If not, then set it to None
        _tunneling = True if kwargs.get('enable_tunneling') else False if  kwargs.get('disable_tunneling') else None
        _remove_tunneling_override_port = kwargs.get('remove_tunneling_override_port')

        if tunneling_override_port:
            try:
                tunneling_override_port = int(tunneling_override_port)
            except ValueError:
                raise CommandError('tunnel edit', 'tunneling-override-port must be an integer')

        record_name = kwargs.get('record')
        if not record_name:
            raise CommandError('pam tunnel edit', '"record" parameter is required.')

        # First resolve to get record_uid
        record = RecordMixin.resolve_single_record(params, record_name)
        if not record:
            raise CommandError('pam tunnel edit', f'{bcolors.FAIL}Record \"{record_name}\" not found.{bcolors.ENDC}')
        if not isinstance(record, vault.TypedRecord):
            raise CommandError('pam tunnel edit', f'Record \"{record_name}\" can not be edited.')

        record_uid = record.record_uid

        # config parameter is optional and maybe (auto)resolved from PAM record
        config_name = kwargs.get('config', None)
        cfg_rec = RecordMixin.resolve_single_record(params, config_name)
        if not cfg_rec and record.version == 6:
            cfg_rec = record  # trying to edit PAM Config itself
        config_uid = cfg_rec.record_uid if cfg_rec else None

        record_uid = record.record_uid
        record_type = record.record_type
        if record_type not in ("pamMachine pamDatabase pamDirectory pamNetworkConfiguration pamAwsConfiguration "
                               "pamRemoteBrowser pamAzureConfiguration").split():
            raise CommandError('', f"{bcolors.FAIL}This record's type is not supported for tunnels. "
                                   f"Tunnels are only supported on pamMachine, pamDatabase, pamDirectory, "
                                   f"pamRemoteBrowser, pamNetworkConfiguration pamAwsConfiguration, and "
                                   f"pamAzureConfiguration records{bcolors.ENDC}")

        encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(params)
        if record_type in "pamNetworkConfiguration pamAwsConfiguration pamAzureConfiguration".split():
            tmp_dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, record_uid, is_config=True,
                                transmission_key=transmission_key)
            tmp_dag.edit_tunneling_config(tunneling=_tunneling)
            tmp_dag.print_tunneling_config(record_uid, None)
        else:
            traffic_encryption_key = record.get_typed_field('trafficEncryptionSeed')
            # Generate a 256-bit (32-byte) random seed
            seed = os.urandom(32)
            dirty = False
            if not traffic_encryption_key or not traffic_encryption_key.value:
                base64_seed = bytes_to_base64(seed)
                record_seed = vault.TypedField.new_field('trafficEncryptionSeed', base64_seed, "")
                # if field is present update in-place, if in rec definition add to fields[] else custom[]
                record_types_with_seed = ("pamDatabase", "pamDirectory", "pamMachine", "pamRemoteBrowser")
                if traffic_encryption_key:
                    traffic_encryption_key.value = [base64_seed]
                elif record.get_record_type() in record_types_with_seed:
                    record.fields.append(record_seed)  # DU-469
                else:
                    record.custom.append(record_seed)
                dirty = True
            if dirty:
                was_nsf = update_pam_record(params, record, command='pam tunnel edit')
                record = reload_pam_record_if_nsf_updated(params, record, record_uid, was_nsf)

                traffic_encryption_key = record.get_typed_field('trafficEncryptionSeed')
                if not traffic_encryption_key:
                    raise CommandError('', f"{bcolors.FAIL}Unable to add Seed to record {record_uid}. "
                                       f"Please make sure you have edit rights to record {record_uid} {bcolors.ENDC}")
            dirty = False

            existing_config_uid = get_config_uid(params, encrypted_session_token, encrypted_transmission_key, record_uid)
            if not config_uid:
                config_uid = existing_config_uid

            tmp_dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, config_uid,
                                transmission_key=transmission_key)
            if config_uid and existing_config_uid != config_uid:
                if existing_config_uid:
                    old_dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key,
                                        existing_config_uid, transmission_key=transmission_key)
                    old_dag.remove_from_dag(record_uid)
                tmp_dag.link_resource_to_config(record_uid)

            if tmp_dag is None or not tmp_dag.linking_dag.has_graph:
                raise CommandError('', f"{bcolors.FAIL}No PAM Configuration UID set. "
                                   f"This must be set or supplied for tunneling to work. This can be done by adding "
                                   f"{bcolors.OKBLUE}' --config [ConfigUID] "
                                   f" {bcolors.FAIL}The ConfigUID can be found by running "
                                   f"{bcolors.OKBLUE}'pam config list'{bcolors.ENDC}")

            if not tmp_dag.check_tunneling_enabled_config(enable_tunneling=_tunneling):
                tmp_dag.print_tunneling_config(config_uid, None)
                command = f"{bcolors.OKBLUE}'pam tunnel edit {config_uid}"
                if _tunneling and not tmp_dag.check_tunneling_enabled_config(
                        enable_tunneling=_tunneling):
                    command += f" --enable-tunneling" if _tunneling else ""

                print(f"{bcolors.FAIL}The settings are denied by PAM Configuration: {config_uid}. "
                      f"Please enable settings for the configuration by running\n"
                      f"{command}'{bcolors.ENDC}")
                return

            if not tmp_dag.is_tunneling_config_set_up(record_uid):
                tmp_dag.link_resource_to_config(record_uid)

            pam_settings = record.get_typed_field('pamSettings')
            if not pam_settings:
                pre_settings = {"connection": {}, "portForward": {}}
                if _tunneling and tunneling_override_port:
                    pre_settings["portForward"]["port"] = tunneling_override_port
                if pre_settings:
                    pam_settings = vault.TypedField.new_field('pamSettings', pre_settings, "")
                    record.custom.append(pam_settings)
                    dirty = True
            else:
                if not tmp_dag.is_tunneling_config_set_up(record_uid):
                    tmp_dag.link_resource_to_config(record_uid)
                if not pam_settings.value:
                    pam_settings.value.append({"connection": {}, "portForward": {}})
                # Discovery may publish value[0] with portForward as "" (empty
                # string) or absent; coerce to a dict before indexing, else the
                # writes below raise TypeError (string) / KeyError (missing).
                if not isinstance(pam_settings.value[0], dict):
                    pam_settings.value[0] = {"connection": {}, "portForward": {}}
                _coerce_settings_subdicts(pam_settings.value[0], "connection", "portForward")
                if _tunneling and tunneling_override_port:
                    pam_settings.value[0]['portForward']['port'] = tunneling_override_port
                    dirty = True

                if _remove_tunneling_override_port and pam_settings.value[0]['portForward'].get('port'):
                    pam_settings.value[0]['portForward'].pop('port')
                    dirty = True
            # Persist the record changes (new pamSettings field or port modifications)
            if dirty:
                was_nsf = update_pam_record(params, record, command='pam tunnel edit')
                record = reload_pam_record_if_nsf_updated(params, record, record_uid, was_nsf)
                dirty = False
            if not tmp_dag.is_tunneling_config_set_up(record_uid):
                print(f"{bcolors.FAIL}No PAM Configuration UID set. This must be set for tunneling to work. "
                      f"This can be done by running "
                      f"{bcolors.OKBLUE}'pam tunnel edit {record_uid} --config [ConfigUID] --enable-tunneling' "
                      f"{bcolors.FAIL}The ConfigUID can be found by running "
                      f"{bcolors.OKBLUE}'pam config list'{bcolors.ENDC}")
                return
            allowed_settings_name = "allowedSettings"
            if record.record_type == "pamRemoteBrowser":
                allowed_settings_name = "pamRemoteBrowserSettings"

            if _tunneling is not None and tmp_dag.check_if_resource_allowed(record_uid, "portForwards") != _tunneling:
                dirty = True

            # Handle --keeper-db-proxy option for database proxy routing (pamDatabase records only)
            keeper_db_proxy = kwargs.get('keeper_db_proxy')
            if keeper_db_proxy:
                if record_type != 'pamDatabase':
                    raise CommandError('pam tunnel edit',
                        f'{bcolors.FAIL}--keeper-db-proxy is only supported for pamDatabase records. '
                        f'Record "{record_name}" is of type "{record_type}".{bcolors.ENDC}')
                if keeper_db_proxy == 'on' and not tmp_dag.check_if_resource_has_launch_credential(record_uid):
                    if not _resource_has_ephemeral_jit(params, record_uid):
                        raise CommandError('',
                            f'{bcolors.FAIL}No Launch Credentials assigned to record "{record_uid}". '
                            f'Please assign launch credentials to the record before enabling '
                            f'the database proxy.\n'
                            f'Use: {bcolors.OKBLUE}pam connection edit <record> '
                            f'--launch-user (-lu) <pamUser_record>{bcolors.ENDC}')
                    logging.debug(f"No linked launch credential found for record {record_uid}; "
                                  f"ephemeral JIT is enabled, proceeding without a static "
                                  f"launch credential")
                if not pam_settings:
                    pam_settings = vault.TypedField.new_field('pamSettings', {"connection": {}, "portForward": {}}, "")
                    record.custom.append(pam_settings)
                if not pam_settings.value:
                    pam_settings.value.append({"connection": {}, "portForward": {}})
                # The DB gate lives in portForward (as in the Web Vault); the legacy
                # connection.allowKeeperDBProxy is neither read, moved nor deleted here.
                if not isinstance(pam_settings.value[0].get("portForward"), dict):
                    pam_settings.value[0]["portForward"] = {}
                current_value = pam_settings.value[0]["portForward"].get('allowKeeperDBProxy')
                if keeper_db_proxy == 'on' and current_value is not True:
                    pam_settings.value[0]["portForward"]["allowKeeperDBProxy"] = True
                    dirty = True
                elif keeper_db_proxy == 'off' and current_value is not False:
                    pam_settings.value[0]["portForward"]["allowKeeperDBProxy"] = False
                    dirty = True
                elif keeper_db_proxy == 'default' and current_value is not None:
                    pam_settings.value[0]["portForward"].pop('allowKeeperDBProxy', None)
                    dirty = True

            # Handle --keeper-proxy: generalized on/off/default that auto-selects the
            # backend (KeeperDB/KeeperRDP/KeeperSSH) from the record's connection
            # protocol instead of requiring a protocol-specific flag. Missing
            # option -> no-op, no validation at all.
            keeper_proxy = kwargs.get('keeper_proxy')
            if keeper_proxy:
                protocol = ''
                if pam_settings and pam_settings.value and isinstance(pam_settings.value[0], dict):
                    protocol = (pam_settings.value[0].get('connection') or {}).get('protocol') or ''
                protocol = str(protocol).strip().lower()

                proxy_key = None
                proxy_bucket = None
                if record_type == 'pamDatabase' or protocol in PAMConnectionEditCommand.db_protocols:
                    proxy_key = 'allowKeeperDBProxy'
                    proxy_bucket = 'portForward'  # moved from connection (legacy, left untouched)
                elif protocol == 'rdp':
                    proxy_key = 'allowKeeperRDPProxy'
                    proxy_bucket = 'portForward'
                elif protocol == 'ssh':
                    proxy_key = 'allowKeeperSSHProxy'
                    proxy_bucket = 'portForward'
                else:
                    print(f"{bcolors.WARNING}--keeper-proxy has no effect for record {record_uid} "
                          f"(type=\"{record_type}\", protocol=\"{protocol}\"). KeeperDB Proxy applies "
                          f"only to database records/protocols, KeeperRDP Proxy only to RDP records, "
                          f"and KeeperSSH Proxy only to SSH records.{bcolors.ENDC}")

                if proxy_key:
                    if keeper_proxy == 'default':
                        # Pure deletion: never create pamSettings or its connection/portForward
                        # buckets just to immediately leave them empty. No-op (no validation,
                        # no error) if pamSettings, the bucket, or the key isn't there at all.
                        if pam_settings and pam_settings.value and isinstance(pam_settings.value[0], dict):
                            bucket = pam_settings.value[0].get(proxy_bucket)
                            if isinstance(bucket, dict) and proxy_key in bucket:
                                bucket.pop(proxy_key, None)
                                dirty = True
                    else:
                        if keeper_proxy == 'on' and not tmp_dag.check_if_resource_has_launch_credential(record_uid):
                            if not _resource_has_ephemeral_jit(params, record_uid):
                                raise CommandError('',
                                    f'{bcolors.FAIL}No Launch Credentials assigned to record "{record_uid}". '
                                    f'Please assign launch credentials to the record before enabling '
                                    f'the proxy.\n'
                                    f'Use: {bcolors.OKBLUE}pam connection edit <record> '
                                    f'--launch-user (-lu) <pamUser_record>{bcolors.ENDC}')
                            logging.debug(f"No linked launch credential found for record {record_uid}; "
                                          f"ephemeral JIT is enabled, proceeding without a static "
                                          f"launch credential")
                        if not pam_settings:
                            pam_settings = vault.TypedField.new_field('pamSettings', {"connection": {}, "portForward": {}}, "")
                            record.custom.append(pam_settings)
                        if not pam_settings.value:
                            pam_settings.value.append({"connection": {}, "portForward": {}})
                        if not isinstance(pam_settings.value[0], dict):
                            pam_settings.value[0] = {"connection": {}, "portForward": {}}
                        if not isinstance(pam_settings.value[0].get(proxy_bucket), dict):
                            pam_settings.value[0][proxy_bucket] = {}
                        current_value = pam_settings.value[0][proxy_bucket].get(proxy_key)
                        target = (keeper_proxy == 'on')
                        if current_value is not target:
                            pam_settings.value[0][proxy_bucket][proxy_key] = target
                            dirty = True

            if dirty:
                tmp_dag.set_resource_allowed(resource_uid=record_uid, tunneling=_tunneling, allowed_settings_name=allowed_settings_name)
                was_nsf = update_pam_record(params, record, command='pam tunnel edit')
                record = reload_pam_record_if_nsf_updated(params, record, record_uid, was_nsf)

            # Print out the tunnel settings
            if not kwargs.get('silent'):
                tmp_dag.print_tunneling_config(record_uid, record.get_typed_field('pamSettings'), config_uid)

        # Final sync ensures NSF record updates are fully propagated. (First sync occurs within
        # update_pam_record for NSF updates; this is a belt-and-suspenders safety flush.)
        sync_down_preserving_nsf_keys(params)


class PAMTunnelStartCommand(Command):
    pam_cmd_parser = argparse.ArgumentParser(
        prog='pam tunnel start',
        description='Start a local PAM port-forwarding tunnel to a target PAM resource record.')
    pam_cmd_parser.add_argument('uid', type=str, action='store', help='The Record UID of the PAM resource '
                                                                      'record with network information to use for '
                                                                      'tunneling')
    pam_cmd_parser.add_argument('--host', '-o', required=False, dest='host', action='store',
                                default="127.0.0.1",
                                help='The address on which the server will be accepting connections. It could be an '
                                     'IP address or a hostname. '
                                     'Ex. set to 127.0.0.1 as default so only connections from the same machine will be'
                                     ' accepted.')
    pam_cmd_parser.add_argument('--port', '-p', required=False, dest='port', action='store',
                                type=int, default=0,
                                help='The port number on which the server will be listening for incoming connections. '
                                     'If not set, random open port on the machine will be used.')
    pam_cmd_parser.add_argument('--target-host', '-th', required=False, dest='target_host', action='store',
                                help='Target hostname/IP to tunnel to (required when allowSupplyHost is enabled on the resource)')
    pam_cmd_parser.add_argument('--target-port', '-tp', required=False, dest='target_port', action='store',
                                type=int,
                                help='Target port to tunnel to (required when allowSupplyHost is enabled on the resource)')
    pam_cmd_parser.add_argument('--no-trickle-ice', '-nti', required=False, dest='no_trickle_ice', action='store_true',
                                help='Disable trickle ICE for WebRTC connections. By default, trickle ICE is enabled '
                                     'for real-time candidate exchange.')
    pam_cmd_parser.add_argument('--proxy', '-px', required=False, dest='proxy', action='store_true',
                                help='Activate Keeper Proxy (KeeperDB for pamDatabase, KeeperRDP for '
                                     'pamMachine + RDP, KeeperSSH for pamMachine + SSH): the gateway '
                                     'substitutes credentials from your Keeper vault when the local '
                                     'client connects to the tunnel.')
    pam_cmd_parser.add_argument('--credential', '-cr', required=False, dest='launch_credential', type=str,
                                help='Record (UID, path, or title) to use for KeeperRDP/KeeperSSH Proxy '
                                     'tunnel credentials, overriding the resource\'s linked launch '
                                     'credential or ephemeral-JIT setting. Requires "Allow users to select '
                                     'credentials from their vault" (allowSupplyUser) on the record. Not '
                                     'supported for plain (non-proxied) tunnels.')
    pam_cmd_parser.add_argument('--reason', '-r', required=False, dest='workflow_reason', type=str,
                                help='Justification text for workflow access request. Used when the record\'s '
                                     'workflow requires a reason; non-interactive equivalent of the inline prompt.')
    pam_cmd_parser.add_argument('--ticket', '-tk', required=False, dest='workflow_ticket', type=str,
                                help='External ticket / reference number for workflow access request. Used when '
                                     'the record\'s workflow requires a ticket; non-interactive equivalent of the inline prompt.')
    pam_cmd_parser.add_argument('--auto-checkout', '-aco', required=False, dest='workflow_auto_checkout',
                                action='store_true',
                                help='Auto-confirm workflow check-out when the record is approved but not yet '
                                     'checked out (skips the interactive Y/n prompt). The lease is released '
                                     'automatically when the tunnel ends.')
    pam_cmd_parser.add_argument('--wait', '-w', required=False, dest='workflow_wait',
                                action='store_true',
                                help='When the workflow is waiting on approval, poll until approved '
                                     '(or --wait-timeout elapses) instead of exiting immediately.')
    pam_cmd_parser.add_argument('--wait-timeout', '-wt', required=False, dest='workflow_wait_timeout',
                                type=int, default=600,
                                help='Maximum seconds to poll for approval when --wait is set (default: 600).')
    pam_cmd_parser.add_argument('--foreground', '-fg', required=False, dest='foreground', action='store_true',
                                help='Keep the tunnel running in the foreground, blocking until '
                                     'SIGTERM/SIGINT/Ctrl+C is received. Use this flag when running '
                                     'tunnels from scripts, systemd services, or any non-interactive '
                                     'context where the process would otherwise exit immediately.')
    pam_cmd_parser.add_argument('--pid-file', required=False, dest='pid_file', action='store',
                                help='Write the process PID to a file when using --foreground. '
                                     'Enables stopping the tunnel from another terminal via '
                                     'kill -SIGTERM $(cat <pid-file>). The file is removed on shutdown.')
    pam_cmd_parser.add_argument('--run', '-R', required=False, dest='run_command', action='store',
                                help='Shell command to execute while tunnel is active. '
                                     'The command runs via the system shell (supports pipes, redirects, env vars). '
                                     'The tunnel is stopped and Commander exits with the command\'s exit code. '
                                     "Example: --run 'pg_dump -h localhost -p 5432 mydb > backup.sql'")
    pam_cmd_parser.add_argument('--timeout', required=False, dest='connect_timeout', action='store',
                                type=int, default=30,
                                help='Seconds to wait for the tunnel to connect before giving up '
                                     '(used with --foreground, --background, and --run). Default: 30')
    pam_cmd_parser.add_argument('--background', '-bg', required=False, dest='background', action='store_true',
                                help='Start the tunnel in a background process, wait for '
                                     'connection readiness, then return control to the caller. '
                                     'The tunnel continues running independently. Use --pid-file '
                                     'to write the daemon PID for later shutdown. Use '
                                     "'pam tunnel list' / 'pam tunnel stop' from any session.")

    def get_parser(self):
        return PAMTunnelStartCommand.pam_cmd_parser

    @staticmethod
    def _resolve_database_type(record, pam_settings_value):
        # Mirrors the gateway/pam-launch lookup: prefer pamSettings.connection.databaseType,
        # fall back to the top-level 'databaseType' typed field. Returns canonical
        # 'mysql' | 'postgresql' | 'mssql' or None.
        raw = ''
        if isinstance(pam_settings_value, dict):
            raw = (pam_settings_value.get('connection') or {}).get('databaseType') or ''
        if not raw:
            db_field = record.get_typed_field('databaseType')
            if db_field:
                v = db_field.get_default_value()
                if isinstance(v, str):
                    raw = v
                elif isinstance(v, list) and v:
                    raw = str(v[0])
        raw = (raw or '').strip().lower()
        if 'mysql' in raw or 'mariadb' in raw:
            return 'mysql'
        if 'postgres' in raw:
            return 'postgresql'
        if 'sql server' in raw or 'sqlserver' in raw or 'mssql' in raw:
            return 'mssql'
        return None

    @staticmethod
    def _resolve_connection_protocol(pam_settings_value):
        # Lower-cased connection protocol from the record's pamSettings
        # ('rdp' | 'ssh' | 'vnc' | 'telnet' | ''). pamMachine uses this to
        # pick the right Gateway proxy backend.
        if isinstance(pam_settings_value, dict):
            return ((pam_settings_value.get('connection') or {}).get('protocol') or '').strip().lower()
        return ''

    def execute(self, params, **kwargs):
        # Python version validation (same as before)
        from_version = [3, 8, 0]   # including
        major_version = sys.version_info.major
        minor_version = sys.version_info.minor
        micro_version = sys.version_info.micro

        if (major_version, minor_version, micro_version) < (from_version[0], from_version[1], from_version[2]):
            print(f"{bcolors.FAIL}This command requires Python {from_version[0]}.{from_version[1]}.{from_version[2]} or higher. "
                  f"You are using {major_version}.{minor_version}.{micro_version}.{bcolors.ENDC}")
            return

        # Check for Rust WebRTC library availability
        # Logger initialization is handled by get_or_create_tube_registry()
        tube_registry = get_or_create_tube_registry(params)
        if not tube_registry:
            print(f"{bcolors.FAIL}This command requires the Rust WebRTC library (keeper_pam_webrtc_rs).{bcolors.ENDC}")
            print(f"{bcolors.OKBLUE}Please ensure the keeper_pam_webrtc_rs module is installed and available.{bcolors.ENDC}")
            return

        record_uid = kwargs.get('uid')
        host = kwargs.get('host')
        port = kwargs.get('port')
        no_trickle_ice = kwargs.get('no_trickle_ice', False)

        # Port selection policy (matches the keeper-pam-webrtc-rs local
        # listener's SO_EXCLUSIVEADDRUSE behavior on Windows):
        #   * user passed `--port N` (any N, including 49152) → strict:
        #     ask Rust for exactly N; if the bind fails (port already
        #     in use, permission denied, etc.) surface the error and
        #     don't silently pick a different port. The intent of
        #     `--port` is "I want exactly this port; if you can't give
        #     it to me, tell me."
        #   * no `--port` given → prefer `LEGACY_DEFAULT_TUNNEL_PORT`
        #     (49152) for backward-compatibility with docs / muscle
        #     memory that hard-code the connect string. Pre-probe with
        #     `is_port_open` (which is authoritative on Windows now
        #     that Rust uses SO_EXCLUSIVEADDRUSE) to avoid the noisy
        #     "address in use" error path in the common case where
        #     49152 is already taken. If the probe says it's free we
        #     still keep `allow_ephemeral_fallback=True` so the rare
        #     TOCTOU race (something grabs 49152 between the probe and
        #     the Rust bind) falls back silently to an ephemeral port
        #     instead of failing the whole start.
        LEGACY_DEFAULT_TUNNEL_PORT = 49152
        allow_ephemeral_fallback = False
        if port is not None and port > 0:
            try:
                port = find_open_port(tried_ports=[], preferred_port=port, host=host)
            except CommandError as e:
                print(f"{bcolors.FAIL}{e}{bcolors.ENDC}")
                return
        else:
            probe_host = host or '127.0.0.1'
            if is_port_open(probe_host, LEGACY_DEFAULT_TUNNEL_PORT):
                port = LEGACY_DEFAULT_TUNNEL_PORT
                allow_ephemeral_fallback = True
            else:
                port = 0

        # Sync and validate record
        api.sync_down(params)
        record = vault.KeeperRecord.load(params, record_uid)
        if not isinstance(record, vault.TypedRecord):
            print(f"{bcolors.FAIL}Record {record_uid} not found.{bcolors.ENDC}")
            return

        # Per-user enforcement gate (matches web vault getAllowPortForwards,
        # pam-enforcement-selectors.ts:48-49). Bail before any further work
        # when the user's enterprise enforcement disallows PAM tunnels.
        try:
            from .workflow.helpers import is_pam_action_allowed_by_enforcement
            if not is_pam_action_allowed_by_enforcement(
                    params, 'allow_launch_pam_tunnels'):
                print(f"{bcolors.FAIL}PAM tunnels are not allowed by your enterprise "
                      f"enforcement (allow_launch_pam_tunnels).{bcolors.ENDC}")
                return
        except ImportError:
            pass

        # PAM-config gate (matches web vault StartPortForwardButton.tsx:160-163):
        # bail before the workflow gate / lease auto-checkout when the PAM
        # configuration disables tunneling for this record. The JSON helper
        # renames the DAG key portForwards → tunneling.
        try:
            from .workflow.helpers import is_pam_config_action_allowed_for_record
            if not is_pam_config_action_allowed_for_record(params, record_uid, 'tunneling'):
                print(f"{bcolors.FAIL}Tunneling is disabled by the PAM configuration "
                      f"for record {record_uid}.{bcolors.ENDC}")
                return
        except ImportError:
            pass

        # Workflow access check and 2FA prompt.
        # Lease lifecycle: when the gate finds WS_READY_TO_START it may
        # auto-checkout (Phase 2.2), but stopping the tunnel does NOT
        # release the resulting lease — see PAMTunnelStopCommand. This
        # mirrors the web vault: one approval window can host many
        # sequential/concurrent tunnels until expiresOn fires server-side
        # or the user runs `pam workflow end`.
        two_factor_value = None
        workflow_expires_on_ms = 0
        try:
            from .workflow import check_workflow_for_launch
            gate = check_workflow_for_launch(
                params, record_uid,
                reason=kwargs.get('workflow_reason'),
                ticket=kwargs.get('workflow_ticket'),
                auto_checkout=bool(kwargs.get('workflow_auto_checkout')),
                wait=bool(kwargs.get('workflow_wait')),
                wait_timeout=int(kwargs.get('workflow_wait_timeout') or 600),
            )
            if not gate.allowed:
                return
            two_factor_value = gate.two_factor_value
            workflow_expires_on_ms = gate.expires_on_ms
        except ImportError:
            pass

        # Validate PAM settings
        pam_settings = record.get_typed_field('pamSettings')
        profile_protocol = _linked_profile_protocol(params, record_uid) if not pam_settings else None
        if not pam_settings and profile_protocol is None:
            print(f"{bcolors.FAIL}PAM Settings not configured for record {record_uid}'.{bcolors.ENDC}")
            print(f"{bcolors.WARNING}This is done by running {bcolors.OKBLUE}'pam tunnel edit {record_uid} "
                  f"--enable-tunneling --config [ConfigUID]'"
                  f"{bcolors.WARNING} The ConfigUID can be found by running"
                  f"{bcolors.OKBLUE} 'pam config list'{bcolors.ENDC}.")
            return

        # Check if allow_supply_host is enabled
        pam_settings_value = pam_settings.get_default_value() if pam_settings else {}
        allow_supply_host = pam_settings_value.get('allowSupplyHost', False) if isinstance(pam_settings_value, dict) else False

        # Auto-detect which Keeper Proxy backend (if any) actually applies to
        # this record — purely from its type/protocol/allowKeeper*Proxy
        # flags, independent of whether --proxy/--credential were passed on
        # this invocation. The gateway auto-routes from these flags alone
        # regardless of any client-side flag, so a plain (linked-credential/
        # ephemeral-JIT) tunnel start on a proxy-enabled record is just as
        # much a proxy tunnel as one started with --proxy/--credential, and
        # must show the same post-start proxy-ready banner.
        record_type = record.record_type
        protocol = self._resolve_connection_protocol(pam_settings_value) or profile_protocol or ''
        is_keeperdb_proxy, is_keeperrdp_proxy, is_keeperssh_proxy = _detect_proxy_backend(
            record_type, protocol, pam_settings_value)
        db_type_for_banner = self._resolve_database_type(record, pam_settings_value) if is_keeperdb_proxy else None

        # --proxy: purely a client-side declaration that drives the extra
        # validators below (record-type mismatch errors, launch-credential
        # preflight) — actual backend detection (and the banner) above
        # already happens unconditionally, since the gateway auto-routes
        # from the record's own flags regardless of this flag.
        is_keeper_proxy = bool(kwargs.get('proxy'))
        # --credential/-cr: explicit credential override for a KeeperRDP/
        # KeeperSSH Proxy tunnel. Valid only when the target actually
        # resolves to one of those proxy tunnels (allowKeeperRDPProxy /
        # allowKeeperSSHProxy on a pamMachine record) — those are the only
        # backends that authenticate against the target, so they're the only
        # ones an explicit credential can apply to. Detected independent of
        # --proxy: the gateway auto-routes from the record's own
        # allowKeeper{RDP,SSH}Proxy setting regardless of whether --proxy was
        # passed on this invocation (same as --target-host/allowSupplyHost
        # today), so --credential alone is enough to opt in.
        launch_credential = kwargs.get('launch_credential')
        credential_type_override = None
        credential_data_override = None
        if is_keeper_proxy or launch_credential:
            _cls_is_db, _cls_is_rdp, _cls_is_ssh, proxy_target_error = _classify_proxy_target(
                record_uid, record_type, protocol, is_keeper_proxy, launch_credential)
            if proxy_target_error:
                print(f"{bcolors.FAIL}{proxy_target_error}{bcolors.ENDC}")
                return

            if _cls_is_db:
                if not is_keeperdb_proxy:
                    print(f"{bcolors.FAIL}KeeperDB Proxy is not enabled for record {record_uid}.{bcolors.ENDC}")
                    print(f"{bcolors.WARNING}Enable it with "
                          f"{bcolors.OKBLUE}'pam tunnel edit {record_uid} --keeper-db-proxy on'"
                          f"{bcolors.ENDC}")
                    return
                # Mirror the launch-credential pre-flight from PAMTunnelEditCommand
                # (--keeper-db-proxy on path) so the failure message and timing are
                # identical between edit and start.
                _est, _ett, _tk = get_keeper_tokens(params)
                _existing_cfg = get_config_uid(params, _est, _ett, record_uid)
                _proxy_dag = TunnelDAG(params, _est, _ett, _existing_cfg, transmission_key=_tk)
                if not _proxy_dag.check_if_resource_has_launch_credential(record_uid):
                    if not _resource_has_ephemeral_jit(params, record_uid):
                        print(f"{bcolors.FAIL}No Launch Credentials assigned to record \"{record_uid}\". "
                              f"Please assign launch credentials before using --proxy.{bcolors.ENDC}")
                        print(f"{bcolors.WARNING}Use: "
                              f"{bcolors.OKBLUE}pam connection edit <record> --launch-user (-lu) <pamUser_record>"
                              f"{bcolors.ENDC}")
                        return
                    logging.debug(f"No linked launch credential found for record {record_uid}; "
                                  f"ephemeral JIT is enabled, proceeding without a static "
                                  f"launch credential")
            else:
                # KeeperRDP / KeeperSSH Proxy: validate the record flag set via
                #   record-update -r <UID> pamSettings=$JSON:{"portForward":{"allowKeeperRDPProxy":true}}
                #   record-update -r <UID> pamSettings=$JSON:{"portForward":{"allowKeeperSSHProxy":true}}
                # Unlike KeeperDB-Proxy's writer/reader bucket mismatch, RDP
                # and SSH only ever store this flag in `portForward` — no
                # `connection` fallback.
                proxy_flag_key = 'allowKeeperRDPProxy' if _cls_is_rdp else 'allowKeeperSSHProxy'
                proxy_label = 'KeeperRDP Proxy' if _cls_is_rdp else 'KeeperSSH Proxy'
                allow_proxy = is_keeperrdp_proxy if _cls_is_rdp else is_keeperssh_proxy
                if not allow_proxy:
                    print(f"{bcolors.FAIL}{proxy_label} is not enabled for record {record_uid}.{bcolors.ENDC}")
                    print(f"{bcolors.WARNING}Enable it on the record's pamSettings.portForward bucket: "
                          f"set {bcolors.OKBLUE}{proxy_flag_key}=true{bcolors.WARNING} (e.g. via "
                          f"{bcolors.OKBLUE}record-update -r {record_uid} --force "
                          f"pamSettings=$JSON:{{\"portForward\":{{\"{proxy_flag_key}\":true}}}}"
                          f"{bcolors.ENDC})")
                    return
                # Launch-credential pre-flight (same gate KeeperDB uses).
                # The gateway resolves the linked pamUser's login/password
                # into tunnel_params via _process_user_record, so failing
                # without one yields the cryptic
                # `gateway_webrtcaction_missing_rdp_credentials`.
                # --credential supplies its own credential and bypasses this
                # requirement entirely — independent of the ephemeral fallback
                # above (see plan Section 2.1 NB2).
                if not launch_credential:
                    _est, _ett, _tk = get_keeper_tokens(params)
                    _existing_cfg = get_config_uid(params, _est, _ett, record_uid)
                    _proxy_dag = TunnelDAG(params, _est, _ett, _existing_cfg, transmission_key=_tk)
                    if not _proxy_dag.check_if_resource_has_launch_credential(record_uid):
                        if not _resource_has_ephemeral_jit(params, record_uid):
                            print(f"{bcolors.FAIL}No Launch Credentials assigned to record \"{record_uid}\". "
                                  f"Please assign launch credentials before using --proxy.{bcolors.ENDC}")
                            print(f"{bcolors.WARNING}Use: "
                                  f"{bcolors.OKBLUE}pam connection edit <record> --launch-user (-lu) <pamUser_record>"
                                  f"{bcolors.ENDC}")
                            return
                        logging.debug(f"No linked launch credential found for record {record_uid}; "
                                      f"ephemeral JIT is enabled, proceeding without a static "
                                      f"launch credential")

                if launch_credential:
                    if not _pam_allow_supply_user(pam_settings_value):
                        print(f"{bcolors.FAIL}--credential requires the \"Allow users to select "
                              f"credentials from their vault\" option to be enabled on "
                              f"record \"{record_uid}\".{bcolors.ENDC}")
                        print(f"{bcolors.WARNING}Enable it with: {bcolors.OKBLUE}record-update "
                              f"-r {record_uid} pamSettings=$JSON:"
                              f'{{"connection":{{"allowSupplyUser":true}}}}{bcolors.ENDC}')
                        return
                    credential_record_uid = _resolve_credential_record(params, launch_credential)
                    if not credential_record_uid:
                        print(f"{bcolors.FAIL}--credential record \"{launch_credential}\" not found.{bcolors.ENDC}")
                        return
                    credential_fields = _extract_user_record_credentials(params, credential_record_uid)
                    credential_type_override = 'userSupplied'
                    # Shared dict shape for both RDP and SSH: RDP's Gateway-side
                    # get_rdp_proxy_parameters never reads private_key/passphrase,
                    # so carrying the two extra keys through for RDP is harmless.
                    credential_data_override = {
                        'username': credential_fields.get('username', ''),
                        'password': credential_fields.get('password', ''),
                        'private_key': credential_fields.get('private_key') or '',
                        'passphrase': credential_fields.get('passphrase') or '',
                    }
                    logging.debug(f"Using --credential override for tunnel start on record "
                                  f"{record_uid}: credential record={credential_record_uid}")

        # Get target host and port
        if allow_supply_host:
            # User must supply target host and port via command arguments or interactive prompt
            target_host = kwargs.get('target_host')
            target_port = kwargs.get('target_port')

            # If not provided via command line, prompt interactively (or error in batch mode)
            if not target_host:
                if params.batch_mode:
                    raise CommandError('tunnel start',
                                       'Target host is required in non-interactive mode. '
                                       'Use --target-host <HOST> --target-port <PORT>')
                print(f"{bcolors.WARNING}This resource requires you to supply the target host and port.{bcolors.ENDC}")
                try:
                    target_host = input(f"{bcolors.OKBLUE}Enter target hostname or IP address: {bcolors.ENDC}").strip()
                    if not target_host:
                        print(f"{bcolors.FAIL}Target host is required.{bcolors.ENDC}")
                        return
                except (KeyboardInterrupt, EOFError):
                    print(f"\n{bcolors.FAIL}Cancelled.{bcolors.ENDC}")
                    return

            if not target_port:
                if params.batch_mode:
                    raise CommandError('tunnel start',
                                       'Target port is required in non-interactive mode. '
                                       'Use --target-host <HOST> --target-port <PORT>')
                try:
                    target_port_str = input(f"{bcolors.OKBLUE}Enter target port number: {bcolors.ENDC}").strip()
                    if not target_port_str:
                        print(f"{bcolors.FAIL}Target port is required.{bcolors.ENDC}")
                        return
                    target_port = int(target_port_str)
                except (KeyboardInterrupt, EOFError):
                    print(f"\n{bcolors.FAIL}Cancelled.{bcolors.ENDC}")
                    return
                except ValueError:
                    print(f"{bcolors.FAIL}Invalid target port '{target_port_str}'. Port must be a number.{bcolors.ENDC}")
                    return

            # Validate target_port is an integer (if provided via kwargs)
            try:
                target_port = int(target_port)
            except (ValueError, TypeError):
                print(f"{bcolors.FAIL}Invalid target port '{target_port}'. Port must be a number.{bcolors.ENDC}")
                return

            # Validate port range
            if not (1 <= target_port <= 65535):
                print(f"{bcolors.FAIL}Invalid port number {target_port}. Port must be between 1 and 65535.{bcolors.ENDC}")
                return

            print(f"{bcolors.OKBLUE}Tunneling to user-supplied target: {target_host}:{target_port}{bcolors.ENDC}")
        else:
            # Get target from record
            target = record.get_typed_field('pamHostname')
            if not target:
                print(f"{bcolors.FAIL}Hostname not found for record {record_uid}.{bcolors.ENDC}")
                return
            target_host = target.get_default_value().get('hostName', None)
            target_port = pam_settings_value.get("portForward", {}).get("port", target.get_default_value().get('port', None))
            if not target_host:
                print(f"{bcolors.FAIL}Host not found for record {record_uid}.{bcolors.ENDC}")
                return
            if not target_port:
                print(f"{bcolors.FAIL}Port not found for record {record_uid}.{bcolors.ENDC}")
                return

        # Check for SOCKS configuration
        allowed_hosts = record.get_typed_field('multiline', 'Allowed Hosts')
        allowed_ports = record.get_typed_field('multiline', 'Allowed Ports')
        socks = bool(allowed_hosts or allowed_ports)

        # Get encryption seed
        client_private_seed = record.get_typed_field('trafficEncryptionSeed')
        if not client_private_seed:
            print(f"{bcolors.FAIL}Traffic Encryption Seed not found for record {record_uid}.{bcolors.ENDC}")
            return
        base64_seed = client_private_seed.get_default_value(str).encode('utf-8')
        seed = base64_to_bytes(base64_seed)

        # Get gateway UID
        gateway_uid = get_gateway_uid_from_record(params, vault, record_uid)
        if not gateway_uid:
            print(f"{bcolors.FAIL}Gateway not found for record {record_uid}.{bcolors.ENDC}")
            return

        # Use Rust WebRTC implementation with configurable trickle ICE
        trickle_ice = not no_trickle_ice

        # Validate mutual exclusivity of mode flags
        background = kwargs.get('background', False)
        foreground = kwargs.get('foreground', False)
        run_command = kwargs.get('run_command')
        mode_flags = sum(bool(f) for f in [background, foreground, run_command])
        if mode_flags > 1:
            raise CommandError('tunnel start',
                               '--foreground, --background, and --run are mutually exclusive. '
                               'Use only one at a time.')

        # --background: launch a separate Commander process with --foreground,
        # then poll the file-based tunnel registry for readiness.
        if background:
            if not params.batch_mode:
                print(f"\n{bcolors.OKBLUE}Note: --background is not needed inside the interactive shell.{bcolors.ENDC}")
                print(f"{bcolors.OKBLUE}The tunnel is already running and will persist until you exit the shell.{bcolors.ENDC}")
                print(f"{bcolors.OKBLUE}Use 'pam tunnel list' to see active tunnels, 'pam tunnel stop' to stop them.{bcolors.ENDC}\n")
                return

            connect_timeout = kwargs.get('connect_timeout', 30)
            pid_file = kwargs.get('pid_file')

            bg_cmd = [sys.executable, '-m', 'keepercommander']
            if params.config_filename:
                bg_cmd.extend(['--config', os.path.abspath(params.config_filename)])
            if hasattr(params, 'server') and params.server:
                bg_cmd.extend(['--server', params.server])

            tunnel_parts = ['pam', 'tunnel', 'start', record_uid,
                            '--port', str(port), '--foreground',
                            '--timeout', str(connect_timeout)]
            if host and host != '127.0.0.1':
                tunnel_parts.extend(['--host', host])
            if target_host:
                tunnel_parts.extend(['--target-host', str(target_host)])
            if target_port:
                tunnel_parts.extend(['--target-port', str(target_port)])
            if pid_file:
                tunnel_parts.extend(['--pid-file', pid_file])
            if no_trickle_ice:
                tunnel_parts.append('--no-trickle-ice')
            bg_cmd.append(' '.join(shlex.quote(p) for p in tunnel_parts))

            print(f"{bcolors.OKBLUE}Starting tunnel in background...{bcolors.ENDC}")
            try:
                bg_proc = subprocess.Popen(
                    bg_cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    start_new_session=True,
                )
            except Exception as e:
                raise CommandError('tunnel start', f'Failed to launch background process: {e}')

            # Parent waits longer than child to account for process startup time.
            # The child's --timeout controls the actual WebRTC connection timeout.
            bg_deadline = time.time() + connect_timeout + PARENT_GRACE_SECONDS
            bg_info = None
            while time.time() < bg_deadline:
                for entry in list_registered_tunnels(clean_stale=False):
                    if entry.get('pid') == bg_proc.pid and entry.get('record_uid') == record_uid:
                        bg_info = entry
                        break
                if bg_info:
                    break
                poll_code = bg_proc.poll()
                if poll_code is not None:
                    stderr_output = ''
                    try:
                        stderr_output = bg_proc.stderr.read().decode('utf-8', errors='replace').strip()
                    except Exception:
                        pass
                    print(f"{bcolors.FAIL}Background tunnel process exited before tunnel was ready "
                          f"(code {poll_code}){bcolors.ENDC}")
                    if stderr_output:
                        print(f"{bcolors.FAIL}{stderr_output}{bcolors.ENDC}")
                    elif poll_code == 0:
                        print(f"{bcolors.FAIL}Process exited before registry registration. "
                              f"Check WebRTC connectivity and gateway logs.{bcolors.ENDC}")
                    return
                time.sleep(0.5)

            if not bg_info:
                print(f"{bcolors.FAIL}Tunnel did not become ready within the timeout{bcolors.ENDC}")
                try:
                    bg_proc.terminate()
                except Exception:
                    pass
                return

            print(f"\n{bcolors.OKGREEN}Tunnel running in background{bcolors.ENDC}")
            print(f"  Record:     {bg_info.get('record_title') or record_uid}")
            if bg_info.get('tube_id'):
                print(f"  Tube ID:    {bg_info['tube_id']}")
            print(f"  Listening:  {host}:{port}")
            print(f"  Daemon PID: {bg_proc.pid}")
            if pid_file:
                print(f"  PID file:   {pid_file}")
            print(f"\n{bcolors.OKGREEN}To stop: pam tunnel stop {record_uid}  or  "
                  f"kill -SIGTERM {bg_proc.pid}{bcolors.ENDC}")
            if pid_file:
                print(f"    or:   kill -SIGTERM $(cat {pid_file})")
            print(f"{bcolors.OKBLUE}Use 'pam tunnel list' from any Commander session "
                  f"to see this tunnel.{bcolors.ENDC}")
            if platform.system() == 'Windows':
                print(f"{bcolors.WARNING}Note: On Windows, tunnel stop uses hard termination. "
                      f"WebRTC cleanup is best-effort.{bcolors.ENDC}")
            return

        # Ephemeral-JIT account creation on the gateway takes 30-90s (mirrors
        # the connection path's timeout bump in terminal_connection.py) — only
        # relevant for proxy tunnels, and only when no explicit --credential
        # override is in play (an override skips ephemeral entirely).
        is_ephemeral = (
            (is_keeperdb_proxy or is_keeperrdp_proxy or is_keeperssh_proxy)
            and not credential_type_override
            and _resource_has_ephemeral_jit(params, record_uid)
        )

        # Which proxy-ready banner (if any) to show once the tunnel actually
        # connects — see TunnelSignalHandler's 'connected' callback in
        # tunnel_helpers.py, which is where it's actually printed.
        proxy_kind = 'db' if is_keeperdb_proxy else 'rdp' if is_keeperrdp_proxy else 'ssh' if is_keeperssh_proxy else None

        # When `allow_ephemeral_fallback` is on we're about to attempt
        # the legacy default port and the pre-probe said it was free.
        # In the rare TOCTOU window the bind can still race and lose,
        # in which case Rust (via pyo3-log) and Commander both emit
        # noisy ERROR-level lines ("Failed to bind … os error 10048",
        # the pyo3 PyBind wrapper, and Commander's "Error in
        # start_rust_tunnel"). Suppress ERROR-level logging during
        # this first attempt so the user only sees those if the retry
        # also fails. Reset before the retry so any second-attempt
        # errors surface normally.
        if allow_ephemeral_fallback:
            logging.disable(logging.ERROR)
            try:
                result = start_rust_tunnel(
                    params, record_uid, gateway_uid, host, port, seed,
                    target_host, target_port, socks, trickle_ice,
                    record.title, allow_supply_host=allow_supply_host,
                    two_factor_value=two_factor_value,
                    credential_type=credential_type_override,
                    credential_data=credential_data_override,
                    is_ephemeral=is_ephemeral,
                    proxy_kind=proxy_kind,
                    proxy_db_type=db_type_for_banner,
                )
            finally:
                logging.disable(logging.NOTSET)
        else:
            result = start_rust_tunnel(
                params, record_uid, gateway_uid, host, port, seed,
                target_host, target_port, socks, trickle_ice,
                record.title, allow_supply_host=allow_supply_host,
                two_factor_value=two_factor_value,
                credential_type=credential_type_override,
                credential_data=credential_data_override,
                is_ephemeral=is_ephemeral,
                proxy_kind=proxy_kind,
                proxy_db_type=db_type_for_banner,
            )

        # No-`--port` legacy default fallback. If Rust failed to bind the
        # preferred LEGACY_DEFAULT_TUNNEL_PORT because something else
        # already owns it (concurrent `pam tunnel start`, an unrelated
        # service, etc.), retry with port=0 so the OS picks an
        # ephemeral port. We let the actual bind decide instead of
        # trusting the (now stale) pre-probe. Only triggers when the
        # user did not pass `--port`.
        if (
            allow_ephemeral_fallback
            and (not result or not result.get("success"))
        ):
            err_text = ((result or {}).get("error") or "").lower()
            # Windows reports SO_EXCLUSIVEADDRUSE collisions as
            # WSAEACCES (os error 10013, "An attempt was made to access
            # a socket in a way forbidden by its access permissions")
            # rather than the more familiar WSAEADDRINUSE (10048).
            # Unix uses EADDRINUSE / "Address already in use".
            looks_like_bind_taken = (
                "address already in use" in err_text
                or "wsaeaddrinuse" in err_text
                or "wsaeaccess" in err_text
                or "access permissions" in err_text
                or ("bind" in err_text and "10013" in err_text)
                or ("bind" in err_text and "10048" in err_text)
                or ("bind" in err_text and "in use" in err_text)
                or ("bind" in err_text and "forbidden" in err_text)
            )
            if looks_like_bind_taken:
                logging.debug(
                    f"start_rust_tunnel: legacy default port {port} unavailable "
                    f"({err_text!r}); retrying with ephemeral (port=0)"
                )
                port = 0
                result = start_rust_tunnel(
                    params, record_uid, gateway_uid, host, port, seed,
                    target_host, target_port, socks, trickle_ice,
                    record.title, allow_supply_host=allow_supply_host,
                    two_factor_value=two_factor_value,
                    credential_type=credential_type_override,
                    credential_data=credential_data_override,
                    is_ephemeral=is_ephemeral,
                    proxy_kind=proxy_kind,
                    proxy_db_type=db_type_for_banner,
                )

        if result and result.get("success"):
            # The proxy-ready banner (KeeperDB/KeeperRDP/KeeperSSH) is *not*
            # printed here. `result["success"]` only means the WebRTC offer
            # was accepted, not that the tunnel actually connected — for a
            # proxy tunnel, the gateway still has to spawn the proxy and
            # authenticate against the real target before a valid SDP answer
            # is even generated, which can fail (bad credentials, upstream
            # timeout) well after this point. Printing the banner here would
            # show "ready" for a tunnel that then immediately fails. Instead,
            # `TunnelSignalHandler`'s WebRTC 'connected' callback
            # (tunnel_helpers.py) prints it once the tunnel is actually up,
            # right alongside "Connection established successfully" — which
            # also never fires at all if the proxy setup failed.
            # Workflow lease expiry handling.
            #
            # At expiresOn we close the tube (stops new channels, sends
            # CloseConnection control frames); the connection-closed cleanup
            # path then stops the websocket and unregisters the tunnel session.
            if workflow_expires_on_ms and workflow_expires_on_ms > 0:
                seconds_until_expiry = (workflow_expires_on_ms / 1000.0) - time.time()
                tube_id = result.get('tube_id')
                if tube_id and seconds_until_expiry > 0:
                    _schedule_lease_expiry(
                        tube_registry, tube_id, record_uid, seconds_until_expiry,
                    )
            # The helper will show endpoint table when local socket is actually listening
            connect_timeout = kwargs.get('connect_timeout', 30)

            if run_command:
                run_tube_id = result.get("tube_id")
                run_tube_registry = result.get("tube_registry")

                print(f"{bcolors.OKBLUE}Waiting for tunnel to connect (timeout: {connect_timeout}s)...{bcolors.ENDC}")
                conn_status = wait_for_tunnel_connection(result, timeout=connect_timeout, show_progress=False)

                if not conn_status.get("connected"):
                    err = conn_status.get("error", "Connection failed")
                    print(f"{bcolors.FAIL}Tunnel did not connect: {err}{bcolors.ENDC}")
                    if run_tube_registry and run_tube_id:
                        try:
                            run_tube_registry.close_tube(run_tube_id, reason=CloseConnectionReasons.Normal)
                            unregister_tunnel_session(run_tube_id)
                        except Exception:
                            pass
                    return

                try:
                    register_tunnel(os.getpid(), record_uid, run_tube_id, host, port,
                                    target_host, target_port, mode='run',
                                    record_title=record.title if record else None)
                except CommandError as reg_err:
                    print(f"{bcolors.FAIL}{reg_err}{bcolors.ENDC}")
                    if run_tube_registry and run_tube_id:
                        try:
                            run_tube_registry.close_tube(run_tube_id, reason=CloseConnectionReasons.Normal)
                            unregister_tunnel_session(run_tube_id)
                        except Exception:
                            pass
                    return

                print(f"{bcolors.OKGREEN}Tunnel ready{bcolors.ENDC}  {host}:{port} -> {target_host}:{target_port}")
                if platform.system() == 'Windows':
                    print(f"{bcolors.WARNING}Note: On Windows, tunnel stop uses hard termination. "
                          f"WebRTC cleanup is best-effort.{bcolors.ENDC}")
                print(f"{bcolors.OKBLUE}Running:{bcolors.ENDC} {run_command}\n")

                cmd_exit = 1
                try:
                    # shell=True is intentional: --run commands need shell features (pipes, redirects, env vars).
                    # The user is already authenticated to Keeper and controls the command string.
                    proc = subprocess.run(run_command, shell=True)
                    cmd_exit = proc.returncode if proc.returncode is not None else 1
                except KeyboardInterrupt:
                    cmd_exit = 130
                except Exception as run_err:
                    logging.warning("Error running command: %s", run_err)
                    cmd_exit = 1
                finally:
                    unregister_tunnel()
                    print(f"\n{bcolors.OKBLUE}Stopping tunnel {run_tube_id or record_uid}...{bcolors.ENDC}")
                    try:
                        if run_tube_registry and run_tube_id:
                            run_tube_registry.close_tube(run_tube_id, reason=CloseConnectionReasons.Normal)
                            unregister_tunnel_session(run_tube_id)
                        print(f"{bcolors.OKGREEN}Tunnel stopped.{bcolors.ENDC}")
                    except Exception as stop_err:
                        logging.warning("Error stopping tunnel: %s", stop_err)

                raise SystemExit(cmd_exit)

            elif foreground:
                if not params.batch_mode:
                    print(f"\n{bcolors.OKBLUE}Note: --foreground is not needed inside the interactive shell.{bcolors.ENDC}")
                    print(f"{bcolors.OKBLUE}The tunnel is already running and will persist until you exit the shell.{bcolors.ENDC}")
                    print(f"{bcolors.OKBLUE}Use 'pam tunnel list' to see active tunnels, 'pam tunnel stop' to stop them.{bcolors.ENDC}\n")
                else:
                    fg_tube_id = result.get("tube_id")
                    fg_tube_registry = result.get("tube_registry")
                    fg_shutdown = threading.Event()
                    pid_file = kwargs.get('pid_file')
                    # Wire lease-expiry callback to break out of fg_shutdown.wait()
                    # if the workflow lease expires while we're blocking. Cleared
                    # in the finally block below.
                    _LEASE_SHUTDOWN_EVENTS_BY_RECORD[record_uid] = fg_shutdown

                    def _fg_signal_handler(signum, _frame):
                        sig_name = signal.Signals(signum).name if hasattr(signal, 'Signals') else str(signum)
                        print(f"\n{bcolors.WARNING}Received {sig_name}, stopping tunnel...{bcolors.ENDC}")
                        fg_shutdown.set()

                    prev_sigterm = signal.signal(signal.SIGTERM, _fg_signal_handler)
                    prev_sigint = signal.signal(signal.SIGINT, _fg_signal_handler)
                    prev_sighup = None
                    if hasattr(signal, 'SIGHUP'):
                        prev_sighup = signal.signal(signal.SIGHUP, _fg_signal_handler)

                    print(f"{bcolors.OKBLUE}Waiting for tunnel to connect (timeout: {connect_timeout}s)...{bcolors.ENDC}")
                    conn_status = wait_for_tunnel_connection(result, timeout=connect_timeout, show_progress=False)

                    if not conn_status.get("connected"):
                        signal.signal(signal.SIGTERM, prev_sigterm)
                        signal.signal(signal.SIGINT, prev_sigint)
                        if prev_sighup is not None:
                            signal.signal(signal.SIGHUP, prev_sighup)
                        err = conn_status.get("error", "Connection failed")
                        print(f"{bcolors.FAIL}Tunnel did not connect: {err}{bcolors.ENDC}")
                        if fg_tube_registry and fg_tube_id:
                            try:
                                fg_tube_registry.close_tube(fg_tube_id, reason=CloseConnectionReasons.Normal)
                                unregister_tunnel_session(fg_tube_id)
                            except Exception:
                                pass
                        return

                    if pid_file:
                        try:
                            with open(pid_file, 'w') as pf:
                                pf.write(str(os.getpid()))
                        except Exception as e:
                            logging.warning("Could not write PID file '%s': %s", pid_file, e)
                            pid_file = None

                    try:
                        register_tunnel(os.getpid(), record_uid, fg_tube_id, host, port,
                                        target_host, target_port, mode='foreground',
                                        record_title=record.title if record else None)
                    except CommandError as reg_err:
                        print(f"{bcolors.FAIL}{reg_err}{bcolors.ENDC}")
                        signal.signal(signal.SIGTERM, prev_sigterm)
                        signal.signal(signal.SIGINT, prev_sigint)
                        if prev_sighup is not None:
                            signal.signal(signal.SIGHUP, prev_sighup)
                        if fg_tube_registry and fg_tube_id:
                            try:
                                fg_tube_registry.close_tube(fg_tube_id, reason=CloseConnectionReasons.Normal)
                                unregister_tunnel_session(fg_tube_id)
                            except Exception:
                                pass
                        return

                    print(f"\n{bcolors.OKGREEN}Tunnel running in foreground mode{bcolors.ENDC}")
                    print(f"  Record:     {record_uid}")
                    if fg_tube_id:
                        print(f"  Tube ID:    {fg_tube_id}")
                    print(f"  Listening:  {host}:{port}")
                    print(f"  PID:        {os.getpid()}")
                    if pid_file:
                        print(f"  PID file:   {pid_file}")
                    print(f"\n{bcolors.OKGREEN}To stop: kill -SIGTERM {os.getpid()}  (or Ctrl+C)  or  pam tunnel stop {record_uid}{bcolors.ENDC}\n")
                    if platform.system() == 'Windows':
                        print(f"{bcolors.WARNING}Note: On Windows, tunnel stop uses hard termination. "
                              f"WebRTC cleanup is best-effort.{bcolors.ENDC}\n")

                    ai_exit_code = None
                    try:
                        fg_shutdown.wait()
                    except KeyboardInterrupt:
                        pass
                    finally:
                        ai_exit_code = _AI_CLOSED_EXIT_CODE_BY_RECORD.pop(record_uid, None)
                        _LEASE_SHUTDOWN_EVENTS_BY_RECORD.pop(record_uid, None)
                        unregister_tunnel()
                        signal.signal(signal.SIGTERM, prev_sigterm)
                        signal.signal(signal.SIGINT, prev_sigint)
                        if prev_sighup is not None:
                            signal.signal(signal.SIGHUP, prev_sighup)
                        print(f"\n{bcolors.OKBLUE}Stopping tunnel {fg_tube_id or record_uid}...{bcolors.ENDC}")
                        try:
                            if fg_tube_registry and fg_tube_id:
                                fg_tube_registry.close_tube(fg_tube_id, reason=CloseConnectionReasons.Normal)
                                unregister_tunnel_session(fg_tube_id)
                            else:
                                stop_cmd = PAMTunnelStopCommand()
                                stop_cmd.execute(params, uid=record_uid)
                            print(f"{bcolors.OKGREEN}Tunnel stopped.{bcolors.ENDC}")
                        except Exception as fg_err:
                            logging.warning("Error stopping tunnel during foreground shutdown: %s", fg_err)
                        finally:
                            if pid_file:
                                try:
                                    os.remove(pid_file)
                                except OSError:
                                    pass
                    # Mirror `pam launch`'s exit code for the same condition, but only
                    # in batch / scripted mode. In the interactive shell a SystemExit
                    # would tear down the whole shell (and its other sessions); the
                    # user should land back at the Keeper> prompt. The banner itself
                    # is printed from tunnel_helpers' close_reason handling as soon as
                    # the signal arrives, not here.
                    if ai_exit_code is not None and getattr(params, 'batch_mode', False):
                        raise SystemExit(ai_exit_code)
        else:
            # Print failure message
            error_msg = result.get("error", "Unknown error") if result else "Failed to start tunnel"
            fail_dynamic_length = len("| Tunnel failed to start: ") + len(error_msg)
            fail_dashed_line = '+' + '-' * fail_dynamic_length + '+'
            
            print(f'\n{bcolors.FAIL}{fail_dashed_line}{bcolors.ENDC}')
            print(f'{bcolors.FAIL}| Tunnel failed to start: {error_msg}{bcolors.ENDC}')
            print(f'{bcolors.FAIL}{fail_dashed_line}{bcolors.ENDC}\n')


class PAMTunnelDiagnoseCommand(Command):
    # ── parser ────────────────────────────────────────────────────────────────
    pam_cmd_parser = argparse.ArgumentParser(
        prog='pam tunnel diagnose',
        description='Diagnose network connectivity for KeeperPAM. '
                    'When run without a record the command tests connectivity using only the '
                    'logged-in session (krelay server, HTTPS API, WebSocket, UDP port range). '
                    'When a record is supplied the full WebRTC peer connection test is also run.')
    pam_cmd_parser.add_argument('record', type=str, nargs='?', default=None,
                                help='Optional: Record UID of a PAM resource for the full WebRTC peer connection test')
    pam_cmd_parser.add_argument('--timeout', '-t', required=False, dest='timeout', action='store',
                                type=int, default=30,
                                help='Test timeout in seconds (default: 30)')
    pam_cmd_parser.add_argument('--verbose', '-v', required=False, dest='verbose', action='store_true',
                                help='Show detailed diagnostic output including ICE server lists')
    pam_cmd_parser.add_argument('--format', '-f', required=False, dest='format', action='store',
                                choices=['table', 'json'], default='table',
                                help='Output format: table (human-readable) or json (machine-readable)')
    pam_cmd_parser.add_argument('--test', required=False, dest='test_filter', action='store',
                                help='Comma-separated list of specific WebRTC tests to run. Available: '
                                     'dns_resolution,aws_connectivity,tcp_connectivity,udp_binding,'
                                     'ice_configuration,webrtc_peer_connection')
    pam_cmd_parser.add_argument('--test-dns', required=False, dest='test_dns', action='store_true',
                                help='Run the dns_resolution WebRTC test only')
    pam_cmd_parser.add_argument('--test-aws', required=False, dest='test_aws', action='store_true',
                                help='Run the aws_connectivity WebRTC test only')
    pam_cmd_parser.add_argument('--test-tcp', required=False, dest='test_tcp', action='store_true',
                                help='Run the tcp_connectivity WebRTC test only')
    pam_cmd_parser.add_argument('--test-udp', required=False, dest='test_udp', action='store_true',
                                help='Run the udp_binding WebRTC test only')
    pam_cmd_parser.add_argument('--test-ice', required=False, dest='test_ice', action='store_true',
                                help='Run the ice_configuration WebRTC test only')
    pam_cmd_parser.add_argument('--test-webrtc', required=False, dest='test_webrtc', action='store_true',
                                help='Run the webrtc_peer_connection WebRTC test only')
    pam_cmd_parser.add_argument('--turn-test', required=False, dest='turn_test', action='store_true',
                                help='Run an end-to-end TURN relay probe through the gateway. '
                                     'Establishes a real WebRTC/TURN connection without proxying any traffic, '
                                     'reproducing the full ICE negotiation path. Requires a record argument.')
    pam_cmd_parser.add_argument('--probe-duration', required=False, dest='probe_duration', type=int, default=30,
                                help='How long (seconds) to hold the TURN probe connection open after it connects. '
                                     'Default 30s. Use 360+ to trigger a TURN permission refresh cycle (~300s TTL) '
                                     'and verify the connection survives it. Requires --turn-test.')
    pam_cmd_parser.add_argument('--probe-count', required=False, dest='probe_count', type=int, default=1,
                                help='Number of simultaneous TURN probes to run. Use >1 to reproduce the '
                                     '"35 concurrent connections" CreatePermission failure scenario. '
                                     'Requires --turn-test.')
    pam_cmd_parser.add_argument('--stress-test', required=False, dest='stress_test', action='store_true',
                                help='Full WebRTC stress test through the TURN relay: connection cycling '
                                     '(open→data→close repeated), throughput across 64B/8KB/64KB/256KB '
                                     'frame sizes, and concurrent connection load. Implies --turn-test. '
                                     'Requires a record.')
    pam_cmd_parser.add_argument('--stun-only', required=False, dest='stun_test', action='store_true',
                                help='Run an end-to-end probe restricted to STUN/reflexive candidates — '
                                     'no TURN relay. Confirms that peer-to-peer ICE works when the relay '
                                     'is bypassed. Mutually exclusive with --turn-test. Requires a record.')

    def get_parser(self):
        return PAMTunnelDiagnoseCommand.pam_cmd_parser

    # ── ANSI helpers ──────────────────────────────────────────────────────────
    @staticmethod
    def _use_color() -> bool:
        return sys.stdout.isatty() and os.environ.get('NO_COLOR') is None

    @staticmethod
    def _c(code: str, text: str) -> str:
        return f'\033[{code}m{text}\033[0m' if PAMTunnelDiagnoseCommand._use_color() else text

    @classmethod
    def _green(cls, t: str) -> str:  return cls._c('92', t)
    @classmethod
    def _bright(cls, t: str) -> str: return cls._c('1;92', t)
    @classmethod
    def _dim(cls, t: str) -> str:    return cls._c('2;32', t)
    @classmethod
    def _yellow(cls, t: str) -> str: return cls._c('1;93', t)
    @classmethod
    def _red(cls, t: str) -> str:    return cls._c('1;91', t)
    @classmethod
    def _check(cls) -> str:          return cls._bright('\u2713')
    @classmethod
    def _cross(cls) -> str:          return cls._red('\u2717')
    @classmethod
    def _bullet(cls) -> str:         return cls._bright('\u25ba')
    @classmethod
    def _sep(cls, w: int = 76) -> str:   return cls._dim('\u2500' * w)
    @classmethod
    def _dsep(cls, w: int = 78) -> str:  return cls._dim('\u2550' * w)

    # ── output helpers ────────────────────────────────────────────────────────
    _W = 80  # output width

    @classmethod
    def _print_header(cls):
        title = 'KeeperPAM  \u00b7  Gateway Network Readiness Tester'
        inner = cls._W - 2
        pad_l = (inner - len(title)) // 2
        pad_r = inner - len(title) - pad_l
        print(cls._bright('\u2554' + '\u2550' * inner + '\u2557'))
        print(cls._bright('\u2551' + ' ' * pad_l + title + ' ' * pad_r + '\u2551'))
        print(cls._bright('\u255a' + '\u2550' * inner + '\u255d'))

    @classmethod
    def _print_result(cls, name: str, passed: bool, detail: str, ms: int, indent: int = 4):
        icon = cls._check() if passed else cls._cross()
        ms_str = cls._dim(f'  {ms}ms')
        _color = cls._green if passed else cls._red
        body = f'{_color(name)}  \u00b7  {_color(detail)}' if detail else _color(name)
        print(f'{" " * indent}{icon}  {body}{ms_str}')

    # ── STUN ──────────────────────────────────────────────────────────────────
    _MAGIC_COOKIE = 0x2112A442
    _STUN_PORT = 3478
    _UDP_SAMPLE_PORTS = [49152, 50000, 52000, 55000, 58000, 61000, 63000, 65535]

    @classmethod
    def _stun_request(cls, msg_type: int = 0x0001) -> bytes:
        return struct.pack('!HHI12s', msg_type, 0, cls._MAGIC_COOKIE, os.urandom(12))

    @classmethod
    def _recv_stun(cls, sock: socket.socket, timeout: float = 5.0) -> bytes:
        buf = b''
        deadline = time.monotonic() + timeout
        try:
            if sock.type == socket.SOCK_DGRAM:
                sock.settimeout(max(0.1, deadline - time.monotonic()))
                buf, _ = sock.recvfrom(2048)
            else:
                while len(buf) < 20:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    sock.settimeout(remaining)
                    chunk = sock.recv(2048)
                    if not chunk:
                        break
                    buf += chunk
        except (socket.timeout, OSError):
            pass
        return buf

    @classmethod
    def _parse_stun(cls, data: bytes) -> dict:
        out: dict = {}
        if len(data) < 20:
            return out
        msg_type, _msg_len, magic = struct.unpack('!HHI', data[:8])
        if magic != cls._MAGIC_COOKIE:
            return out
        msg_class = ((msg_type >> 7) & 0x2) | ((msg_type >> 4) & 0x1)
        out['is_success'] = msg_class == 2
        out['is_error'] = msg_class == 3
        offset = 20
        while offset + 4 <= len(data):
            attr_type, attr_len = struct.unpack('!HH', data[offset:offset + 4])
            offset += 4
            attr = data[offset:offset + attr_len]
            if attr_type == 0x0020 and len(attr) >= 8 and attr[1] == 0x01:
                xip = struct.unpack('!I', attr[4:8])[0] ^ cls._MAGIC_COOKIE
                out['ext_ip'] = socket.inet_ntoa(struct.pack('!I', xip))
            elif attr_type == 0x0001 and len(attr) >= 8 and attr[1] == 0x01:
                out.setdefault('ext_ip', socket.inet_ntoa(attr[4:8]))
            elif attr_type == 0x0009 and len(attr) >= 4:
                out['error_code'] = (attr[2] & 0x07) * 100 + attr[3]
            offset += (attr_len + 3) & ~3
        return out

    # ── individual Python-side tests ──────────────────────────────────────────
    @classmethod
    def _test_https(cls, hostname: str, port: int = 443, proxies=None, verify=True) -> Tuple[bool, str, int]:
        """Returns (passed, detail, ms)."""
        t0 = time.monotonic()
        resp = None
        try:
            resp = requests.get(
                f'https://{hostname}:{port}/',
                headers={'User-Agent': 'keeper-pam-diagnose/1.0'},
                proxies=proxies,
                verify=verify,
                timeout=10,
                stream=True,
            )
            ms = int((time.monotonic() - t0) * 1000)
            return 100 <= resp.status_code < 400, f'HTTP {resp.status_code}  (reachable)', ms
        except Exception as exc:
            return False, str(exc)[:60], int((time.monotonic() - t0) * 1000)
        finally:
            if resp is not None:
                try:
                    resp.close()
                except Exception:
                    pass

    @classmethod
    def _test_websocket(cls, url: str, proxies=None, verify=True) -> Tuple[bool, str, int]:
        """HTTP Upgrade probe — any 4xx means the server is reachable."""
        t0 = time.monotonic()
        resp = None
        try:
            resp = requests.get(
                url.rstrip('/') + '/',
                headers={
                    'Upgrade': 'websocket',
                    'Connection': 'Upgrade',
                    'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==',
                    'Sec-WebSocket-Version': '13',
                    'User-Agent': 'keeper-pam-diagnose/1.0',
                },
                proxies=proxies,
                verify=verify,
                timeout=10,
                stream=True,
            )
            ms = int((time.monotonic() - t0) * 1000)
            return 100 <= resp.status_code < 400, f'HTTP {resp.status_code}', ms
        except Exception as exc:
            return False, str(exc)[:60], int((time.monotonic() - t0) * 1000)
        finally:
            if resp is not None:
                try:
                    resp.close()
                except Exception:
                    pass

    @classmethod
    def _test_tcp_stun(cls, hostname: str) -> Tuple[bool, str, int, Optional[str]]:
        """Returns (passed, detail, ms, ext_ip)."""
        t0 = time.monotonic()
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(10)
            sock.connect((hostname, cls._STUN_PORT))
            sock.sendall(cls._stun_request(0x0001))
            parsed = cls._parse_stun(cls._recv_stun(sock))
            ms = int((time.monotonic() - t0) * 1000)
            ext_ip = parsed.get('ext_ip')
            detail = f'external IP  {ext_ip}' if ext_ip else 'TCP connected'
            return True, detail, ms, ext_ip
        except Exception as exc:
            return False, str(exc)[:60], int((time.monotonic() - t0) * 1000), None
        finally:
            if sock:
                try: sock.close()
                except Exception: pass

    @classmethod
    def _test_udp_stun(cls, hostname: str) -> Tuple[bool, str, int, Optional[str]]:
        """Returns (passed, detail, ms, ext_ip)."""
        t0 = time.monotonic()
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(5)
            sock.sendto(cls._stun_request(0x0001), (hostname, cls._STUN_PORT))
            parsed = cls._parse_stun(cls._recv_stun(sock))
            ms = int((time.monotonic() - t0) * 1000)
            ext_ip = parsed.get('ext_ip')
            if ext_ip:
                return True, f'external IP  {ext_ip}', ms, ext_ip
            return False, 'no STUN response', ms, None
        except Exception as exc:
            return False, str(exc)[:60], int((time.monotonic() - t0) * 1000), None
        finally:
            if sock:
                try: sock.close()
                except Exception: pass

    @classmethod
    def _test_turn(cls, hostname: str) -> Tuple[bool, str, int]:
        """Send unauthenticated TURN Allocate; expect 401 = reachable."""
        t0 = time.monotonic()
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(10)
            sock.connect((hostname, cls._STUN_PORT))
            sock.sendall(cls._stun_request(0x0003))  # Allocate
            parsed = cls._parse_stun(cls._recv_stun(sock))
            ms = int((time.monotonic() - t0) * 1000)
            if parsed.get('is_error') and parsed.get('error_code') == 401:
                detail = 'reachable  \u00b7  auth required'
            elif parsed.get('is_success') or parsed.get('is_error'):
                detail = 'reachable'
            else:
                detail = 'TCP connected'
            return True, detail, ms
        except Exception as exc:
            return False, str(exc)[:60], int((time.monotonic() - t0) * 1000)
        finally:
            if sock:
                try: sock.close()
                except Exception: pass

    @classmethod
    def _test_udp_port(cls, ip: str, port: int, timeout: float = 1.5) -> Tuple[bool, int]:
        """Returns (reachable, ms). Timeout = no ICMP unreachable = assumed open."""
        import errno as _errno
        t0 = time.monotonic()
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            sock.sendto(cls._stun_request(0x0001), (ip, port))
            try:
                sock.recvfrom(512)
            except socket.timeout:
                pass  # no response = assume open
            except OSError as oserr:
                ms = int((time.monotonic() - t0) * 1000)
                if oserr.errno in (_errno.ECONNREFUSED, _errno.ENETUNREACH, _errno.EHOSTUNREACH):
                    return False, ms
            return True, int((time.monotonic() - t0) * 1000)
        except Exception:
            return False, int((time.monotonic() - t0) * 1000)
        finally:
            if sock:
                try: sock.close()
                except Exception: pass

    # ── execute ───────────────────────────────────────────────────────────────
    def execute(self, params, **kwargs):
        record_name = kwargs.get('record')
        timeout = kwargs.get('timeout', 30)
        verbose = kwargs.get('verbose', False)
        output_format = kwargs.get('format', 'table')
        turn_test = kwargs.get('turn_test', False)

        # Build unified WebRTC test filter from --test string and/or individual --test-* flags
        _test_flag_map = {
            'test_dns':    'dns_resolution',
            'test_aws':    'aws_connectivity',
            'test_tcp':    'tcp_connectivity',
            'test_udp':    'udp_binding',
            'test_ice':    'ice_configuration',
            'test_webrtc': 'webrtc_peer_connection',
        }
        _allowed_tests = set(_test_flag_map.values())
        test_filter_set: set = set()
        _test_str = kwargs.get('test_filter')
        if _test_str:
            _requested = {t.strip() for t in _test_str.split(',')}
            _invalid = _requested - _allowed_tests
            if _invalid:
                raise CommandError('pam tunnel diagnose',
                                   f'Invalid test names: {", ".join(_invalid)}. '
                                   f'Available: {", ".join(sorted(_allowed_tests))}')
            test_filter_set = _requested
        for _dest, _name in _test_flag_map.items():
            if kwargs.get(_dest, False):
                test_filter_set.add(_name)
        stress_test = kwargs.get('stress_test', False)
        stun_test = kwargs.get('stun_test', False)
        if stress_test:
            turn_test = True  # --stress-test implies --turn-test
        if stun_test and turn_test:
            raise CommandError('pam tunnel diagnose',
                               '--stun-only and --turn-test are mutually exclusive')
        if stun_test:
            turn_test = True  # reuse the probe section
        probe_duration = kwargs.get('probe_duration', 30)
        probe_count = kwargs.get('probe_count', 1)
        probe_stun_only = stun_test
        probe_turn_only = not stun_test and turn_test  # TURN-only when --turn-test but not --stun-only

        if (turn_test or stress_test) and not record_name:
            raise CommandError('pam tunnel diagnose',
                               '--turn-test / --stun-only requires a record argument: '
                               'pam tunnel diagnose <pamMachine-or-pamDirectory-UID> --turn-test')

        server_host = get_keeper_host_for_services(params.server)
        krelay_server = get_relay_host(params.server)
        connect_url = get_router_url(params)
        connect_parsed = urlparse(connect_url)
        connect_host = f'{connect_parsed.hostname}:{connect_parsed.port or (80 if connect_parsed.scheme == "http" else 443)}'

        # ── header ────────────────────────────────────────────────────────────
        self._print_header()
        print()
        now = datetime.datetime.utcnow()
        region_label = 'US' if server_host == 'keepersecurity.com' else 'GOVCLOUD' if server_host == 'keepersecurity.us' else server_host.split('.')[-1].upper()
        print(self._green(f'  Region  {region_label}  \u00b7  {server_host}'))
        print(self._green(f'  Date    {now.strftime("%Y-%m-%d  %H:%M")} UTC'))
        if record_name:
            print(self._green(f'  Record  {record_name}'))
        print()

        t_overall_start = time.monotonic()
        all_passed: List[bool] = []
        blocked_names: List[str] = []
        public_ip: Optional[str] = None

        def _record(name: str, passed: bool, detail: str, ms: int):
            all_passed.append(passed)
            if not passed:
                blocked_names.append(name)
            self._print_result(name, passed, detail, ms)

        # ── section 1: DNS & cloud connectivity ───────────────────────────────
        print(f'{self._bullet()}  {self._bright("DNS & Cloud Connectivity")}')
        print(f'  {self._sep()}')

        # DNS
        t0 = time.monotonic()
        try:
            infos = socket.getaddrinfo(server_host, None, socket.AF_INET)
            ips = list(dict.fromkeys(a[4][0] for a in infos))
            ms = int((time.monotonic() - t0) * 1000)
            extra = f'(+{len(ips) - 1} addr)' if len(ips) > 1 else ''
            _record(f'DNS  {server_host}', True, f'\u2192  {ips[0]}  {extra}'.strip(), ms)
        except Exception as exc:
            _record(f'DNS  {server_host}', False, str(exc)[:60], int((time.monotonic() - t0) * 1000))

        passed, detail, ms = self._test_https(
            server_host, proxies=params.rest_context.proxies, verify=params.ssl_verify)
        _record(f'HTTPS  {server_host}:443', passed, detail, ms)

        passed, detail, ms = self._test_websocket(
            connect_url, proxies=params.rest_context.proxies, verify=params.ssl_verify)
        _record(f'WebSocket  {connect_host}', passed, detail, ms)

        print()

        # ── section 2: STUN / TURN ────────────────────────────────────────────
        print(f'{self._bullet()}  {self._bright("STUN / TURN")}  \u00b7  {self._green(krelay_server)}')
        print(f'  {self._sep()}')

        passed, detail, ms, ext_ip = self._test_tcp_stun(krelay_server)
        _record(f'TCP STUN  {krelay_server}:{self._STUN_PORT}', passed, detail, ms)
        if ext_ip:
            public_ip = ext_ip

        passed, detail, ms, ext_ip = self._test_udp_stun(krelay_server)
        _record(f'UDP STUN  {krelay_server}:{self._STUN_PORT}', passed, detail, ms)
        if ext_ip and not public_ip:
            public_ip = ext_ip

        passed, detail, ms = self._test_turn(krelay_server)
        _record(f'TURN relay  {krelay_server}:{self._STUN_PORT}', passed, detail, ms)

        print()

        # ── section 3: WebRTC media ports ─────────────────────────────────────
        try:
            krelay_ip = socket.gethostbyname(krelay_server)
        except Exception:
            krelay_ip = krelay_server

        udp_range_label = "UDP 49152\u201365535"
        print(f'{self._bullet()}  {self._bright("WebRTC Media Ports")}  \u00b7  {self._green(udp_range_label)}')
        print(f'  {self._sep()}')

        udp_timeout = min(float(timeout), 1.5)
        port_results: List[Tuple[int, bool, int]] = []
        for port in self._UDP_SAMPLE_PORTS:
            ok, ms = self._test_udp_port(krelay_ip, port, timeout=udp_timeout)
            port_results.append((port, ok, ms))
            all_passed.append(ok)
            if not ok:
                blocked_names.append(f'UDP:{port}')

        row = '    '
        for port, ok, _ in port_results:
            row += f'{self._check() if ok else self._cross()} {self._green(str(port))}   '
        print(row.rstrip())

        passed_ports = sum(1 for _, ok, _ in port_results if ok)
        print(f'    {self._check()}'+self._green(f'  {str(passed_ports)}/{len(port_results)} sampled ports reachable'))
        print()

        # ── section 4: WebRTC connectivity (Rust library) ─────────────────────
        tube_registry = get_or_create_tube_registry(params)
        rust_results = None

        if tube_registry:
            print(f'{self._bullet()}  {self._bright("WebRTC Connectivity")}  \u00b7  {self._green("STUN/TURN/ICE/Peer")}')
            print(f'  {self._sep()}')

            # Resolve optional record for pam_config_uid
            if record_name:
                try:
                    api.sync_down(params)
                    record = RecordMixin.resolve_single_record(params, record_name)
                    if record and isinstance(record, vault.TypedRecord):
                        encrypted_session_token, encrypted_transmission_key, _ = get_keeper_tokens(params)
                        pam_config_uid = get_config_uid(params, encrypted_session_token,
                                                        encrypted_transmission_key, record.record_uid)
                        if not pam_config_uid:
                            print(f'    {self._cross()}  {self._red(f"No PAM config found for record {record_name}")}')
                except Exception as exc:
                    logging.debug(f'Record lookup failed: {exc}', exc_info=True)

            # Get TURN credentials
            turn_username = turn_password = None
            try:
                from .pam.router_helper import router_get_relay_access_creds
                creds = router_get_relay_access_creds(params, expire_sec=60000000)
                turn_username = creds.username
                turn_password = creds.password
            except Exception as exc:
                logging.debug(f'Could not get TURN credentials: {exc}', exc_info=True)

            settings = {'use_turn': True, 'turn_only': False}
            if test_filter_set:
                settings['test_filter'] = list(test_filter_set)

            try:
                rust_results = tube_registry.test_webrtc_connectivity(
                    krelay_server=krelay_server,
                    settings=settings,
                    timeout_seconds=timeout,
                    username=turn_username,
                    password=turn_password,
                )
                if output_format == 'json':
                    print(json.dumps(rust_results, indent=2))

                # Fold Rust test results into the unified pass/fail accounting
                for test in rust_results.get('test_results', []):
                    name = test.get('test_name', '?')
                    ok = test.get('success', False)
                    ms = int(test.get('duration_ms', 0))
                    msg = test.get('message', '')
                    _record(name.replace('_', ' ').title(), ok, msg, ms)

            except Exception as exc:
                print(f'    {self._cross()}  {self._red(f"WebRTC test failed: {exc}")}')
                all_passed.append(False)
                blocked_names.append('webrtc')
                logging.debug('WebRTC test error', exc_info=True)

            print()
        else:
            logging.debug('keeper_pam_webrtc_rs not available; skipping WebRTC section')

        # ── section 5: PAM configuration graph (record-specific) ────────────
        if record_name:
            print(f'{self._bullet()}  {self._bright("PAM Configuration")}  \u00b7  {self._green(record_name)}')
            print(f'  {self._sep()}')

            try:
                # Ensure vault is synced so the config record is in the local cache
                api.sync_down(params)
                record_obj = RecordMixin.resolve_single_record(params, record_name)
                record_uid = record_obj.record_uid if record_obj else record_name

                _supported_types = ('pamMachine', 'pamDatabase', 'pamDirectory', 'pamRemoteBrowser')
                rec_type_early = record_obj.record_type if record_obj and isinstance(record_obj, vault.TypedRecord) else None
                if rec_type_early and rec_type_early not in _supported_types:
                    print(f'    {self._cross()}  {self._red("Record type")}  {self._green(rec_type_early)}  '
                          f'{self._red("is not a PAM resource — skipping configuration checks")}')
                    print(f'    {self._dim("Supported types: " + ", ".join(_supported_types))}')
                    print()
                    # Skip to Technical Details
                    raise StopIteration

                # 1. Config linked — find the PAM config that owns this record
                enc_session_token, enc_transmission_key, _tx_key = get_keeper_tokens(params)
                config_uid = get_config_uid(params, enc_session_token, enc_transmission_key, record_uid)
                if config_uid:
                    _record('Config linked', True, config_uid, 0)
                else:
                    _record('Config linked', False, 'record not found in any PAM config graph', 0)

                if config_uid:
                    # 2. DAG loaded — fresh tokens required; TunnelDAG's Connection
                    #    needs its own key pair separate from the get_config_uid call,
                    #    and transmission_key must be passed so it can decrypt the response
                    enc_st2, enc_tk2, tx_key2 = get_keeper_tokens(params)
                    tdag = TunnelDAG(params, enc_st2, enc_tk2, config_uid, is_config=True,
                                     transmission_key=tx_key2)
                    dag_ok = tdag.linking_dag.has_graph
                    vertex_count = len(tdag.linking_dag._vertices) if dag_ok else 0
                    _record('DAG loaded', dag_ok,
                            '{} vertices'.format(vertex_count) if dag_ok else 'graph empty — config may be unconfigured',
                            0)

                    if dag_ok:
                        # 3. Resource linked — LINK edge from config → resource present
                        linked = tdag.resource_belongs_to_config(record_uid)
                        _record('Resource linked', linked,
                                'LINK edge present' if linked else 'resource not linked to config', 0)

                        rec_type = record_obj.record_type if record_obj else ''
                        is_rbi = rec_type == 'pamRemoteBrowser'

                        # 4. Config-level settings
                        con_config = tdag.check_tunneling_enabled_config(enable_connections=True)
                        _record('Connections at config', con_config,
                                'connections enabled' if con_config else 'connections disabled at config', 0)

                        if not is_rbi:
                            tun_config = tdag.check_tunneling_enabled_config(enable_tunneling=True)
                            _record('Tunneling at config', tun_config,
                                    'portForwards enabled' if tun_config else 'portForwards disabled at config', 0)

                        # 5. Resource-level settings
                        con_resource = tdag.check_if_resource_allowed(record_uid, 'connections')
                        _record('Connections at resource', con_resource,
                                'connections enabled' if con_resource else 'connections disabled at resource', 0)

                        if not is_rbi:
                            tun_resource = tdag.check_if_resource_allowed(record_uid, 'portForwards')
                            _record('Tunneling at resource', tun_resource,
                                    'portForwards enabled' if tun_resource else 'portForwards disabled at resource', 0)

                        # verbose: dump allowedSettings for config and resource
                        if verbose:
                            from .tunnel.port_forward.TunnelGraph import get_vertex_content
                            _setting_keys = [
                                ('connections',            'Connections'),
                                ('portForwards',           'Port Forwards'),
                                ('rotation',               'Rotation'),
                                ('sessionRecording',       'Session Recording'),
                                ('typescriptRecording',    'Typescript Recording'),
                                ('remoteBrowserIsolation', 'Remote Browser Isolation'),
                            ]
                            config_vertex   = tdag.linking_dag.get_vertex(tdag.record.record_uid)
                            resource_vertex = tdag.linking_dag.get_vertex(record_uid)
                            cfg_content     = get_vertex_content(config_vertex) or {}
                            res_content     = get_vertex_content(resource_vertex) or {}
                            cfg_settings    = cfg_content.get('allowedSettings', {})
                            res_settings    = res_content.get('allowedSettings', {})

                            _yes = self._bright('on ')
                            _no  = self._dim('off')
                            _def = self._dim('---')

                            def _fmt_bool(d, key):
                                v = d.get(key)
                                if v is True:  return _yes
                                if v is False: return _no
                                return _def

                            print()
                            print(f'      {self._dim("DAG allowedSettings"):<28}'
                                  f'{self._dim("Config"):<12}{self._dim("Resource")}')
                            print(f'      {self._dim("-" * 52)}')
                            for key, label in _setting_keys:
                                print(f'      {self._green(label):<28}'
                                      f'{_fmt_bool(cfg_settings, key):<12}'
                                      f'{_fmt_bool(res_settings, key)}')

                            # typed field on the vault record — field name differs by record type
                            def _val(v):
                                if v is None:  return self._dim('---')
                                if v is True:  return self._bright('true')
                                if v is False: return self._dim('false')
                                return self._green(str(v))

                            print()
                            if is_rbi:
                                rbs_field = record_obj.get_typed_field('pamRemoteBrowserSettings') if record_obj else None
                                rbs = {}
                                if rbs_field and rbs_field.value:
                                    rbs = rbs_field.value[0] if isinstance(rbs_field.value[0], dict) else {}
                                cn = rbs.get('connection', {}) or {}
                                print(f'      {self._dim("Record pamRemoteBrowserSettings")}')
                                print(f'      {self._dim("-" * 52)}')
                                print(f'      {self._green("connection.protocol"):<36}{_val(cn.get("protocol"))}')
                                print(f'      {self._green("connection.httpCredentialsUid"):<36}{_val(cn.get("httpCredentialsUid") or None)}')
                                print(f'      {self._green("connection.recordingIncludeKeys"):<36}{_val(cn.get("recordingIncludeKeys"))}')
                                print(f'      {self._green("connection.ignoreInitialSslCert"):<36}{_val(cn.get("ignoreInitialSslCert"))}')
                            else:
                                pam_settings_field = record_obj.get_typed_field('pamSettings') if record_obj else None
                                ps = {}
                                if pam_settings_field and pam_settings_field.value:
                                    ps = pam_settings_field.value[0] if isinstance(pam_settings_field.value[0], dict) else {}
                                pf = ps.get('portForward', {}) or {}
                                cn = ps.get('connection', {}) or {}
                                print(f'      {self._dim("Record pamSettings")}')
                                print(f'      {self._dim("-" * 52)}')
                                print(f'      {self._green("portForward.port"):<36}{_val(pf.get("port"))}')
                                print(f'      {self._green("connection.port"):<36}{_val(cn.get("port"))}')
                                print(f'      {self._green("connection.protocol"):<36}{_val(cn.get("protocol"))}')
                                print(f'      {self._green("portForward.allowKeeperDBProxy"):<36}{_val(pf.get("allowKeeperDBProxy"))}')
                                if cn.get("allowKeeperDBProxy") is not None:
                                    print(f'      {self._green("connection.allowKeeperDBProxy (legacy)"):<36}{_val(cn.get("allowKeeperDBProxy"))}')
                                print(f'      {self._green("portForward.allowKeeperRDPProxy"):<36}{_val(pf.get("allowKeeperRDPProxy"))}')
                                print(f'      {self._green("portForward.allowKeeperSSHProxy"):<36}{_val(pf.get("allowKeeperSSHProxy"))}')
                                print(f'      {self._green("connection.recordingIncludeKeys"):<36}{_val(cn.get("recordingIncludeKeys"))}')
                                print(f'      {self._green("connection.security"):<36}{_val(cn.get("security"))}')
                                print(f'      {self._green("connection.ignoreCert"):<36}{_val(cn.get("ignoreCert"))}')
                                print(f'      {self._green("allowSupplyHost"):<36}{_val(ps.get("allowSupplyHost"))}')
                                if ps.get('configUid'):
                                    print(f'      {self._green("configUid"):<36}{_val(ps.get("configUid"))}')

                # 6. Gateway registered — a controller UID is associated with this config
                gateway_uid = get_gateway_uid_from_record(params, vault, record_uid)
                if gateway_uid:
                    _record('Gateway registered', True, gateway_uid, 0)
                else:
                    _record('Gateway registered', False, 'no gateway registered for this config', 0)

                # 7. Gateway online — that gateway is currently connected to krouter
                if gateway_uid:
                    try:
                        from .pam.router_helper import router_get_connected_gateways
                        online_controllers = router_get_connected_gateways(params)
                        if online_controllers:
                            gw_bytes = url_safe_str_to_bytes(gateway_uid)
                            connected_uids = [c.controllerUid for c in online_controllers.controllers]
                            gw_online = gw_bytes in connected_uids
                            _record('Gateway online', gw_online,
                                    'connected to krouter' if gw_online else 'gateway offline or unreachable', 0)
                        else:
                            _record('Gateway online', False, 'could not retrieve connected gateways', 0)
                    except Exception as exc:
                        _record('Gateway online', False, str(exc)[:60], 0)

            except StopIteration:
                pass  # unsupported record type — already printed, skip gracefully
            except Exception as exc:
                print(f'    {self._cross()}  {self._red("PAM graph check failed: " + str(exc)[:70])}')
                all_passed.append(False)
                blocked_names.append('pam-graph')
                logging.debug('PAM graph check error', exc_info=True)

            print()

        # ── section 6: TURN / STUN-only end-to-end probe ─────────────────────
        if turn_test:
            _probe_label = 'STUN-Only End-to-End Probe' if stun_test else 'TURN End-to-End Probe'
            print(f'{self._bullet()}  {self._bright(_probe_label)}  '
                  f'({probe_count} connection{"s" if probe_count > 1 else ""}, '
                  f'hold {probe_duration}s)')
            print(f'  {self._sep()}')
            try:
                probe_registry = get_or_create_tube_registry(params)
                if not probe_registry:
                    raise RuntimeError('Rust WebRTC library not available')

                api.sync_down(params)
                probe_record_obj = RecordMixin.resolve_single_record(params, record_name)
                probe_record_uid = probe_record_obj.record_uid if probe_record_obj else record_name
                probe_record = vault.KeeperRecord.load(params, probe_record_uid)
                if probe_record is None:
                    raise RuntimeError(
                        f'Record "{record_name}" not found in vault — '
                        f'run "sync-down" first, or pass the record UID directly'
                    )
                if not isinstance(probe_record, vault.TypedRecord):
                    raise RuntimeError(
                        f'Record "{record_name}" is a legacy v2 record (type: {type(probe_record).__name__}) — '
                        f'--turn-test requires a PAM typed record (pamMachine, pamDirectory, etc.)'
                    )

                seed_field = probe_record.get_typed_field('trafficEncryptionSeed')
                if not seed_field:
                    raise RuntimeError(
                        f'Record "{record_name}" (type: {probe_record.record_type}) has no '
                        f'trafficEncryptionSeed field — '
                        f'pass a PAM resource record (pamMachine / pamDirectory / pamUser), '
                        f'not a pamConfiguration record'
                    )
                probe_seed = base64_to_bytes(seed_field.get_default_value(str).encode('utf-8'))

                probe_gateway_uid = get_gateway_uid_from_record(params, vault, probe_record.record_uid)
                if not probe_gateway_uid:
                    raise RuntimeError(
                        f'No gateway linked to record "{record_name}" — '
                        f'the record must be in a PAM config that has an active gateway'
                    )

                # --- Launch probe_count tunnels concurrently ---
                import concurrent.futures as _cf

                def _run_one_probe(probe_idx):
                    """Launch one probe tunnel and return a result dict."""
                    probe_port = find_open_port(tried_ports=[], host='127.0.0.1')
                    if not probe_port:
                        return {'idx': probe_idx, 'success': False, 'error': 'no open port'}
                    t0 = time.monotonic()
                    result = start_rust_tunnel(
                        params=params,
                        record_uid=probe_record.record_uid,
                        gateway_uid=probe_gateway_uid,
                        host='127.0.0.1',
                        port=probe_port,
                        seed=probe_seed,
                        target_host='127.0.0.1',
                        target_port=1,
                        socks=False,
                        trickle_ice=True,
                        record_title=probe_record.title,
                        kind='probe',
                        probe_duration=probe_duration,
                        probe_turn_only=probe_turn_only,
                        probe_stun_only=probe_stun_only,
                    )
                    offer_ms = int((time.monotonic() - t0) * 1000)
                    if not result or not result.get('success'):
                        return {'idx': probe_idx, 'success': False,
                                'error': (result or {}).get('error', 'offer failed'), 'offer_ms': offer_ms}
                    return {'idx': probe_idx, 'success': True, 'offer_ms': offer_ms,
                            'tube_id': result['tube_id'], 'registry': result['tube_registry'],
                            'signal_handler': result.get('signal_handler'), 't0': t0,
                            'port': result.get('local_port', probe_port)}

                t_all = time.monotonic()
                with _cf.ThreadPoolExecutor(max_workers=min(probe_count, 20)) as pool:
                    probe_futures = [pool.submit(_run_one_probe, i) for i in range(probe_count)]
                    probe_launches = [f.result() for f in _cf.as_completed(probe_futures)]
                launch_ms = int((time.monotonic() - t_all) * 1000)

                launched_ok = [p for p in probe_launches if p['success']]
                launched_fail = [p for p in probe_launches if not p['success']]

                _record(
                    f'Probe offer{"s" if probe_count > 1 else ""} sent',
                    len(launched_fail) == 0,
                    f'{len(launched_ok)}/{probe_count} sent in {launch_ms}ms'
                    + (f' — failed: {[p["error"] for p in launched_fail]}' if launched_fail else ''),
                    launch_ms,
                )

                if not launched_ok:
                    raise RuntimeError('All probes failed to launch')

                # --- Wait for each probe to reach Connected ---
                connect_deadline = time.monotonic() + timeout
                for p in launched_ok:
                    p['connected_ms'] = None
                    p['final_state'] = 'pending'

                while time.monotonic() < connect_deadline:
                    pending = [p for p in launched_ok if p['connected_ms'] is None
                               and p['final_state'] not in ('failed', 'closed', 'timeout')]
                    if not pending:
                        break
                    for p in pending:
                        try:
                            state = p['registry'].get_connection_state(p['tube_id'])
                        except Exception:
                            state = 'closed'
                        state_l = (state or '').lower()
                        if state_l == 'connected':
                            p['connected_ms'] = int((time.monotonic() - p['t0']) * 1000)
                            p['final_state'] = 'connected'
                        elif state_l in ('failed', 'closed'):
                            p['final_state'] = state_l
                    time.sleep(0.2)

                for p in launched_ok:
                    if p['connected_ms'] is None and p['final_state'] == 'pending':
                        p['final_state'] = 'timeout'

                connected_probes = [p for p in launched_ok if p['connected_ms'] is not None]
                failed_probes    = [p for p in launched_ok if p['connected_ms'] is None]
                avg_connect_ms   = int(sum(p['connected_ms'] for p in connected_probes) / len(connected_probes)) \
                                   if connected_probes else 0

                _record(
                    'STUN peer connected' if stun_test else 'TURN relay connected',
                    len(failed_probes) == 0,
                    f'{len(connected_probes)}/{len(launched_ok)} connected'
                    + (f', avg {avg_connect_ms}ms' if connected_probes else '')
                    + (f' — not connected: {[p["final_state"] for p in failed_probes]}' if failed_probes else ''),
                    avg_connect_ms,
                )

                # --- Hold phase: monitor state transitions for probe_duration seconds ---
                if connected_probes and probe_duration > 0:
                    _path_label = 'STUN' if stun_test else 'TURN'
                    print(f'    Holding {len(connected_probes)} connection{"s" if len(connected_probes) > 1 else ""} '
                          f'for {probe_duration}s to monitor {_path_label} stability...')

                    # --- Throughput test: RTT + bulk throughput via the echo tunnel ---
                    for p in connected_probes:
                        p['throughput_mbps'] = None
                        p['rtt_ms'] = None
                        local_port = p.get('port')
                        logging.debug(f'Throughput test: probe-{p["idx"]} port={local_port} keys={list(p.keys())}')
                        if not local_port:
                            logging.warning(f'Throughput test: probe-{p["idx"]} has no local port — skipping')
                            continue
                        try:
                            import socket as _socket
                            # The Rust TCP listener binds after the data channel opens,
                            # which can lag the ICE 'connected' state by a short window.
                            # Retry a few times with a brief pause before giving up.
                            sock = None
                            for _attempt in range(5):
                                try:
                                    s = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
                                    s.settimeout(5)
                                    s.connect(('127.0.0.1', local_port))
                                    sock = s
                                    break
                                except OSError:
                                    s.close()
                                    if _attempt < 4:
                                        time.sleep(0.5)
                            if sock is None:
                                logging.warning(
                                    f'Throughput test: probe-{p["idx"]} could not connect to '
                                    f'127.0.0.1:{local_port} after 5 attempts — '
                                    f'Rust listener may not be ready'
                                )
                                continue

                            sock.settimeout(15)  # 15s: 256 KB at ~17 KB/s minimum

                            # RTT: single small ping
                            t_rtt = time.monotonic()
                            sock.sendall(b'PING')
                            sock.recv(4)
                            p['rtt_ms'] = int((time.monotonic() - t_rtt) * 1000)

                            # Throughput: 256 KB in 8 KB chunks.
                            # Each sendall matches MAX_READ_SIZE so it maps to one WebRTC message.
                            # At the minimum passing threshold (50 KB/s) this completes in ~5s,
                            # leaving 10s of headroom before the 15s timeout.
                            chunk = b'X' * 8192
                            total_bytes = 256 * 1024
                            sent = 0
                            t_start = time.monotonic()
                            while sent < total_bytes:
                                sock.sendall(chunk)
                                sent += len(chunk)
                            recv = 0
                            while recv < total_bytes:
                                data = sock.recv(65536)
                                if not data:
                                    break
                                recv += len(data)
                            elapsed = time.monotonic() - t_start
                            p['throughput_mbps'] = round((recv / elapsed) / 1_000_000, 2)
                            sock.close()
                        except Exception as tput_err:
                            logging.warning(f'Throughput test error for probe-{p["idx"]} (port={local_port}): {tput_err}', exc_info=True)

                    # Report throughput results
                    tput_results = [p for p in connected_probes if p['throughput_mbps'] is not None]
                    if tput_results:
                        avg_tput = round(sum(p['throughput_mbps'] for p in tput_results) / len(tput_results), 2)
                        avg_rtt  = int(sum(p['rtt_ms'] for p in tput_results if p['rtt_ms']) / len(tput_results))
                        # Fixed floor: the probe sends 256 KB from a cold SCTP association,
                        # so measured throughput is dominated by slow-start, not RTT.
                        # An RTT-aware formula would demand higher throughput at low RTT,
                        # producing false failures on fast paths.  0.03 MB/s (30 KB/s) is
                        # achievable even during SCTP ramp-up at 400ms RTT, and any relay
                        # delivering less than that is genuinely broken.
                        _tput_threshold = 0.03
                        _record(
                            f'{_path_label} throughput',
                            avg_tput >= _tput_threshold,
                            f'{avg_tput} MB/s avg over {_path_label} path  ·  RTT {avg_rtt}ms',
                            int(avg_tput * 1000),
                        )
                    else:
                        print(f'    (throughput test skipped — no data returned from echo path)')

                    # Base hold_end on connection time, not throughput-test completion.
                    # The gateway auto-closes probe_duration seconds after the probe STARTED,
                    # so align the monitoring window to the first connected probe's t0.
                    earliest_t0 = min(p['t0'] for p in connected_probes)
                    hold_end = earliest_t0 + probe_duration + (avg_connect_ms / 1000)
                    # Per-probe tracking: count disconnects and reconnects
                    for p in connected_probes:
                        p['disconnects'] = 0
                        p['reconnects'] = 0
                        p['last_state'] = 'connected'
                        p['died'] = False

                    while time.monotonic() < hold_end:
                        for p in connected_probes:
                            if p['died']:
                                continue
                            try:
                                state = p['registry'].get_connection_state(p['tube_id'])
                            except Exception:
                                state = 'closed'
                            state_l = (state or '').lower()

                            if state_l != p['last_state']:
                                elapsed = int((time.monotonic() - p['t0']))
                                if state_l == 'disconnected':
                                    p['disconnects'] += 1
                                    print(f'      [{elapsed}s] probe-{p["idx"]}: '
                                          f'{self._yellow("DISCONNECTED")} — ICE restart should fire')
                                elif state_l == 'connected' and p['last_state'] == 'disconnected':
                                    p['reconnects'] += 1
                                    print(f'      [{elapsed}s] probe-{p["idx"]}: '
                                          f'{self._green("RECONNECTED")} via ICE restart')
                                elif state_l == 'failed':
                                    p['died'] = True
                                    print(f'      [{elapsed}s] probe-{p["idx"]}: '
                                          f'{self._red("DIED")} (state=failed) — '
                                          f'ICE failed, tube removed from registry')
                                elif state_l == 'closed':
                                    # 'closed' is the normal probe auto-close at probe_duration.
                                    # Only count as death if it fired well before the deadline.
                                    remaining = hold_end - time.monotonic()
                                    if remaining > 10:
                                        p['died'] = True
                                        print(f'      [{elapsed}s] probe-{p["idx"]}: '
                                              f'{self._red("DIED")} (state=closed, {int(remaining)}s early) — '
                                              f'tube removed unexpectedly')
                                    else:
                                        print(f'      [{elapsed}s] probe-{p["idx"]}: '
                                              f'{self._green("CLOSED")} (probe auto-close)')
                                p['last_state'] = state_l
                        time.sleep(1.0)

                    # Summarise hold phase
                    survived   = [p for p in connected_probes if not p['died']]
                    died       = [p for p in connected_probes if p['died']]
                    total_disc = sum(p['disconnects'] for p in connected_probes)
                    total_rec  = sum(p['reconnects'] for p in connected_probes)

                    _record(
                        f'{_path_label} stability ({probe_duration}s hold)',
                        len(died) == 0,
                        f'{len(survived)}/{len(connected_probes)} survived'
                        + (f', {total_disc} disconnect(s), {total_rec} ICE restart(s)' if total_disc else ', no interruptions')
                        + (f' — {len(died)} died permanently' if died else ''),
                        probe_duration * 1000,
                    )

                    if total_disc > 0 and total_rec == total_disc:
                        print(f'    {self._green("ICE restart fix working:")} all disconnects recovered automatically')
                    elif total_disc > 0 and total_rec < total_disc:
                        print(f'    {self._red("ICE restart fix incomplete:")} {total_disc - total_rec} disconnect(s) did not recover')

                # --- Clean up all probes ---
                for p in probe_launches:
                    if not p['success']:
                        continue
                    try:
                        p['registry'].close_tube(p['tube_id'])
                    except Exception:
                        pass
                    sh = p.get('signal_handler')
                    if sh:
                        try:
                            sh.cleanup()
                        except Exception:
                            pass

            except Exception as exc:
                _record('TURN probe', False, str(exc)[:70], 0)
                logging.debug('TURN probe error', exc_info=True)

            print()

        # ── section 7: stress test ────────────────────────────────────────────
        if stress_test:
            print(f'{self._bullet()}  {self._bright("WebRTC Stress Test")}  (TURN relay)')
            print(f'  {self._sep()}')
            if not record_name:
                print(f'    {self._cross()}  {self._red("--stress-test requires a record argument")}')
            else:
                import socket as _sock
                import concurrent.futures as _cf2

                def _one_stress_probe(sp=None):
                    """Single connected probe for stress use — returns (port, registry, tube_id, sh) or None.
                    Pass sp to use a pre-allocated port (for concurrent calls); omit for sequential use.
                    """
                    if sp is None:
                        sp = find_open_port(tried_ports=[], host='127.0.0.1')
                    if not sp:
                        return None
                    r = start_rust_tunnel(
                        params=params,
                        record_uid=probe_record.record_uid,
                        gateway_uid=probe_gateway_uid,
                        host='127.0.0.1', port=sp,
                        seed=probe_seed, target_host='127.0.0.1', target_port=1,
                        socks=False, trickle_ice=True,
                        record_title=probe_record.title,
                        kind='probe', probe_duration=120, probe_turn_only=probe_turn_only,
                    )
                    if not r or not r.get('success'):
                        return None
                    deadline = time.monotonic() + 20
                    reg = r['tube_registry']
                    tid = r['tube_id']
                    while time.monotonic() < deadline:
                        if (reg.get_connection_state(tid) or '').lower() == 'connected':
                            return sp, reg, tid, r.get('signal_handler')
                        time.sleep(0.2)
                    try:
                        reg.close_tube(tid)
                    except Exception: pass

                    return None

                def _tput_via_port(port):
                    """Connect to local tunnel port, measure RTT and aggregate throughput.
                    Sends 256 KB as 32 × 8 KB messages — matching the Rust channel's
                    MAX_READ_SIZE exactly so the measurement reflects real wire behaviour.
                    Returns (mbps, rtt_ms) or (None, None) on failure.
                    """
                    try:
                        s = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
                        s.settimeout(15)
                        s.connect(('127.0.0.1', port))
                        # Warmup ping — also gives us RTT for the threshold formula.
                        _t_rtt = time.monotonic()
                        s.sendall(b'\x00' * 64)
                        s.recv(64)
                        rtt_ms = int((time.monotonic() - _t_rtt) * 1000)
                        # Bulk: 256 KB in 8 KB chunks so each send maps to one WebRTC
                        # message (RECEIVE_MTU = 8 KB in webrtc-data).  More chunks =
                        # more frames in-flight = better pipelining signal.
                        total = 256 * 1024
                        chunk = b'\x01' * 8192
                        t0 = time.monotonic()
                        sent = 0
                        while sent < total:
                            s.sendall(chunk)
                            sent += len(chunk)
                        got = 0
                        while got < total:
                            d = s.recv(65536)
                            if not d:
                                break
                            got += len(d)
                        elapsed = time.monotonic() - t0
                        s.close()
                        return round(got / elapsed / 1_000_000, 3), rtt_ms
                    except Exception as e:
                        logging.debug(f'Stress tput error: {e}')
                        return None, None

                CYCLES      = 5
                CONCURRENCY = 5

                # --- 1. Cycle test: open → data → close, repeated ---
                print(f'    {self._bright("1. Connection cycling")} ({CYCLES} open/data/close cycles)')
                cycle_ok = 0
                for cycle in range(CYCLES):
                    info = _one_stress_probe()
                    if info:
                        sp, reg, tid, sh = info
                        try:
                            reg.close_tube(tid)
                            if sh: sh.tube_close_initiated = True
                        except Exception: pass
                        if sh:
                            try: sh.cleanup()
                            except Exception: pass
                        cycle_ok += 1
                _record('Cycle open/close', cycle_ok == CYCLES,
                        f'{cycle_ok}/{CYCLES} cycles completed', cycle_ok * 1000)

                # --- 2. Throughput ---
                print(f'    {self._bright("2. Throughput")} (32 × 8 KB messages over TURN relay)')
                info = _one_stress_probe()
                if info:
                    sp, reg, tid, sh = info
                    mbps, rtt_ms = _tput_via_port(sp)
                    if mbps is not None:
                        # RTT-aware threshold: same formula as TURN probe section.
                        # 32 × 8 KB in-flight; SCTP window / RTT gives the pipelining ceiling.
                        _rtt = max(rtt_ms or 1000, 1)
                        _threshold = max(0.05, round(65536 / _rtt * 0.5 / 1000, 3))
                        _record('TURN throughput',
                                mbps >= _threshold,
                                f'{mbps} MB/s  ·  RTT {rtt_ms}ms',
                                int(mbps * 1000))
                    else:
                        _record('TURN throughput', False, 'could not connect for throughput test', 0)
                    try:
                        reg.close_tube(tid)
                        if sh: sh.tube_close_initiated = True
                    except Exception: pass
                    if sh:
                        try: sh.cleanup()
                        except Exception: pass
                else:
                    _record('TURN throughput', False, 'could not connect for throughput test', 0)

                # --- 3. Concurrent connections ---
                # Pre-allocate all ports sequentially so no two workers race on find_open_port.
                print(f'    {self._bright(f"3. Concurrent connections")} ({CONCURRENCY} simultaneous)')
                conc_ports, tried = [], []
                for _ in range(CONCURRENCY):
                    p = find_open_port(tried_ports=tried, host='127.0.0.1')
                    if p:
                        conc_ports.append(p)
                        tried.append(p)
                with _cf2.ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
                    conc_futures = [pool.submit(_one_stress_probe, p) for p in conc_ports]
                    conc_results = [f.result() for f in _cf2.as_completed(conc_futures)]
                conc_ok = sum(1 for r in conc_results if r is not None)
                for r in conc_results:
                    if r:
                        sp, reg, tid, sh = r
                        try:
                            reg.close_tube(tid)
                            if sh: sh.tube_close_initiated = True
                        except Exception: pass
                        if sh:
                            try: sh.cleanup()
                            except Exception: pass

                _record(f'Concurrent {CONCURRENCY}x', conc_ok == CONCURRENCY,
                        f'{conc_ok}/{CONCURRENCY} connected simultaneously', conc_ok * 1000)

                # --- 4. Interactive latency under bulk load ---
                # Two TCP connections to the same probe port = two conn_no streams
                # on the same WebRTC data channel.  conn_no=1 sends 512 KB bulk;
                # conn_no=2 sends 64-byte pings every 200ms and measures RTT.
                # This tests whether the EventDrivenSender saw-tooth fix allows
                # interactive frames to interleave with bulk frames.
                print(f'    {self._bright("4. Interactive latency under load")}')
                import threading as _threading
                info = _one_stress_probe()
                if info:
                    sp, reg, tid, sh = info
                    rtt_under_load: list = []
                    _bulk_done = _threading.Event()

                    # Baseline: single ping before bulk starts
                    _baseline_rtt = None
                    try:
                        _bs = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
                        _bs.settimeout(5)
                        _bs.connect(('127.0.0.1', sp))
                        _t0 = time.monotonic()
                        _bs.sendall(b'B' * 64)
                        _bs.recv(64)
                        _baseline_rtt = int((time.monotonic() - _t0) * 1000)
                        _bs.close()
                    except Exception as _e:
                        logging.debug(f'Latency baseline error: {_e}')

                    def _bulk_sender():
                        try:
                            s = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
                            s.settimeout(30)
                            s.connect(('127.0.0.1', sp))
                            total = 512 * 1024
                            chunk = b'\x02' * 8192
                            sent = 0
                            while sent < total:
                                s.sendall(chunk)
                                sent += len(chunk)
                            got = 0
                            while got < total:
                                d = s.recv(65536)
                                if not d:
                                    break
                                got += len(d)
                            s.close()
                        except Exception as _e:
                            logging.debug(f'Bulk sender error: {_e}')
                        finally:
                            _bulk_done.set()

                    def _latency_sampler():
                        try:
                            s = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
                            s.settimeout(5)
                            s.connect(('127.0.0.1', sp))
                            while not _bulk_done.is_set():
                                try:
                                    _t = time.monotonic()
                                    s.sendall(b'P' * 64)
                                    s.recv(64)
                                    rtt_under_load.append(
                                        int((time.monotonic() - _t) * 1000)
                                    )
                                except OSError:
                                    break
                                time.sleep(0.2)
                            s.close()
                        except Exception as _e:
                            logging.debug(f'Latency sampler error: {_e}')

                    _bt = _threading.Thread(target=_bulk_sender, daemon=True)
                    _lt = _threading.Thread(target=_latency_sampler, daemon=True)
                    _lt.start()
                    _bt.start()
                    _bt.join(timeout=30)
                    _bulk_done.set()
                    _lt.join(timeout=2)

                    try:
                        reg.close_tube(tid)
                        if sh: sh.tube_close_initiated = True
                    except Exception: pass
                    if sh:
                        try: sh.cleanup()
                        except Exception: pass

                    if rtt_under_load and _baseline_rtt:
                        _avg = int(sum(rtt_under_load) / len(rtt_under_load))
                        _max = max(rtt_under_load)
                        # Pass if average latency under load stays within 5× baseline.
                        # With the 50-frame drain batch, interactive frames interleave
                        # between bursts; with the old 2000-frame batch the multiplier
                        # could reach 100× or more at TURN relay speeds.
                        _ok = _avg <= _baseline_rtt * 5
                        _record(
                            'Latency under load',
                            _ok,
                            f'avg {_avg}ms, max {_max}ms  ·  baseline {_baseline_rtt}ms'
                            f'  ·  {len(rtt_under_load)} samples',
                            _avg,
                        )
                    elif not rtt_under_load:
                        _record('Latency under load', False, 'no samples collected', 0)
                    else:
                        _record('Latency under load', False, 'baseline RTT unavailable', 0)
                else:
                    _record('Latency under load', False, 'could not connect probe', 0)

            print()

        # ── section 8: technical details ──────────────────────────────────────
        print(f'{self._bullet()}  {self._bright("Technical Details")}')
        print(f'  {self._sep()}')

        try:
            fqdn = socket.getfqdn()
            local_ip = socket.gethostbyname(socket.gethostname())
        except Exception:
            fqdn = socket.gethostname()
            local_ip = '?'

        passed_total = sum(1 for v in all_passed if v)
        total_checks = len(all_passed)
        duration_s = time.monotonic() - t_overall_start
        blocked_str = 'none \u2013 all paths open' if not blocked_names else ', '.join(blocked_names)

        col = 10
        print(f'  {self._dim("Machine"):<{col}}{self._green(fqdn)}  \u00b7  {self._green(local_ip)}')
        if public_ip:
            print(f'  {self._dim("Public IP"):<{col}}{self._green(public_ip)} {self._dim("via STUN")}')
        print(f'  {self._dim("Duration"):<{col}}{self._green(f"{duration_s:.1f}s")}  \u00b7  '
              f'{self._green(f"{passed_total}/{total_checks} checks")}')
        print(f'  {self._dim("Blocked"):<{col}}{self._green(blocked_str)}')

        print()
        print(f'  {self._dsep()}')
        print()

        if passed_total == total_checks:
            summary = "GATEWAY READY  \u00b7  {} / {} checks passed".format(passed_total, total_checks)
            print(f'  {self._check()}  {self._bright(summary)}')
        else:
            summary = "GATEWAY NOT READY  \u00b7  {} / {} checks passed".format(passed_total, total_checks)
            print(f'  {self._cross()}  {self._red(summary)}')
            for name in blocked_names:
                print(f'       {self._red(name)}')

        print()
        print(f'  {self._dsep()}')
        print()


class PAMConnectionEditCommand(Command):
    choices = ['on', 'off', 'default']
    # Database connection protocols (pamDatabase). Kept as its own list so it is the single
    # source of truth for DB-protocol checks (e.g. --scrollback) and so a future DB-vs-non-DB
    # split or per-record-type gate is a one-line change. No per-type gating is applied today:
    # any supported PAM resource may use any protocol (see validate_pam_connection in pam_import).
    db_protocols = ['clickhouse', 'dynamodb', 'elasticsearch', 'mariadb', 'mongodb',
                    'mysql', 'oracle', 'postgresql', 'redis', 'sql-server']
    # CLI-capable DB protocols (mysql/postgresql/sql-server): terminal display incl. scrollback.
    # Mirrors WV isKeeperDbOnlyProtocol — keeperDb-only DBs have no TTY session settings.
    cli_capable_db_protocols = ['mysql', 'postgresql', 'sql-server']
    # Non-database protocols (terminal/remote for pamMachine/pamDirectory, http for RBI).
    non_db_protocols = ['http', 'kubernetes', 'rdp', 'ssh', 'telnet', 'vnc']
    # Protocols offered by --protocol ('' clears the protocol).
    protocols = [''] + sorted(non_db_protocols + db_protocols)
    parser = argparse.ArgumentParser(
        prog='pam connection edit',
        description='Configure PAM connection protocol, credentials, recording, and gateway settings on a PAM resource.')
    parser.add_argument('record', type=str, action='store', help='The record UID or path of the PAM '
                        'resource record with network information to use for connections')
    parser.add_argument('--configuration', '-c', required=False, dest='config', action='store',
                        help='The PAM Configuration UID or path to use for connections. '
                        'Use command `pam config list` to view available PAM Configurations.')
    parser.add_argument('--admin-user', '-a', required=False, dest='admin', action='store',
					help='The record path or UID of the PAM User record to configure the admin '
                    'credential on the PAM Resource')
    parser.add_argument('--launch-user', '-lu', required=False, dest='launch_user', action='store',
					help='The record path or UID of the PAM User record to configure as the launch '
                    'credential on the PAM Resource.')
    parser.add_argument('--clear-launch-user', required=False, dest='clear_launch_user', action='store_true',
                        help='Remove the launch credential from the resource (clears is_launch_credential in the DAG)')
    parser.add_argument('--protocol', '-p', dest='protocol', choices=protocols,
                        help='Set connection protocol')
    parser.add_argument('--connections', '-cn', dest='connections', choices=choices,
                        help='Set connections permissions')
    parser.add_argument('--connections-recording', '-cr', dest='recording', choices=choices,
                        help='Set recording connections permissions for the resource')
    parser.add_argument('--typescript-recording', '-tr', dest='typescriptrecording', choices=choices,
                        help='Set TypeScript recording permissions for the resource')
    parser.add_argument('--connections-override-port', '-cop', required=False, dest='connections_override_port',
                        action='store', help='Port to use for connections. If not provided, '
                        'the port from the record will be used.')
    parser.add_argument('--key-events', '-k', dest='key_events', choices=choices,
                        help='Toggle Key Events settings')
    parser.add_argument('--scrollback', '-sb', required=False, dest='scrollback', action='store',
                        help='Maximum Scrollback Size (terminal history). Integer to set, '
                             'empty string to remove. Supported for pamDatabase (mysql/postgresql/sql-server) '
                             'and pamMachine/pamDirectory (ssh/telnet/kubernetes).')
    parser.add_argument('--ignore-server-cert', '-isc', required=False, dest='ignore_server_cert', choices=choices,
                        help='Ignore server certificate errors (on/off/default). Supported for rdp and '
                             'kubernetes protocols.')
    parser.add_argument('--security-mode', '-sm', required=False, dest='security_mode',
                        choices=['any', 'nla', 'tls', 'vmconnect', 'rdp', 'default'],
                        help='RDP Security Mode (any/nla/tls/vmconnect/rdp, or default to unset). '
                             'Supported for rdp protocol only.')
    parser.add_argument('--allow-copy', required=False, dest='allow_copy', choices=choices,
                        help='Allow copying from remote session (on/off/default). '
                             'Supported for rdp, vnc, ssh, telnet, mysql, postgresql, and sql-server.')
    parser.add_argument('--allow-paste', required=False, dest='allow_paste', choices=choices,
                        help='Allow pasting into remote session (on/off/default). '
                             'Supported for rdp, vnc, ssh, telnet, mysql, postgresql, and sql-server.')
    parser.add_argument('--sftp', required=False, dest='sftp', choices=choices,
                        help='Enable SFTP file transfer on connection (on/off/default). '
                             'Supported for ssh, rdp, and vnc protocols.')
    parser.add_argument('--rotate-on-termination', required=False, dest='rotate_on_termination',
                        choices=['on', 'off'],
                        help='Rotate launch credentials when the PAM session ends (DAG resource meta)')
    parser.add_argument('--pam-profile', required=False, dest='pam_profile', action='store_true',
                        help='Configure the record as a PAM resource profile. Use it on the first configuration of a '
                             'record that is not configured for PAM yet; a configured record cannot become a profile')
    parser.add_argument('--silent', '-s', required=False, dest='silent', action='store_true',
					help='Silent mode - don\'t print PAM User, PAM Config etc.')

    def get_parser(self):
        return PAMConnectionEditCommand.parser

    def execute(self, params, **kwargs):
        # Ensure cache is fresh to avoid stale data from concurrent nsf-record-update calls
        sync_down_preserving_nsf_keys(params)

        connection_override_port = kwargs.get('connections_override_port', None)

        # Convert on/off/default to True/False/None
        _connections = TunnelDAG._convert_allowed_setting(kwargs.get('connections', None))
        _recording = TunnelDAG._convert_allowed_setting(kwargs.get('recording', None))
        _typescript_recording = TunnelDAG._convert_allowed_setting(kwargs.get('typescriptrecording', None))

        if connection_override_port:
            try:
                connection_override_port = int(connection_override_port)
            except ValueError:
                raise CommandError('connection edit', '--connections-override-port must be an integer')

        protocol_arg = kwargs.get('protocol')
        if ((protocol_arg is not None or kwargs.get('connections_override_port') is not None)
                and kwargs.get('connections') not in ('on', True)):
            options = []
            if protocol_arg is not None:
                options.append('--protocol')
            if kwargs.get('connections_override_port') is not None:
                options.append('--connections-override-port')
            raise CommandError(
                'pam connection edit',
                f'{bcolors.FAIL}{" and ".join(options)} must be used with --connections=on in the same command.'
                f'{bcolors.ENDC}'
            )

        record_name = kwargs.get('record')
        if not record_name:
            raise CommandError('pam connection edit', 'Record parameter is required.')

        # First resolve to get record_uid
        record = RecordMixin.resolve_single_record(params, record_name)
        if not record:
            raise CommandError('pam connection edit', f'{bcolors.FAIL}Record \"{record_name}\" not found.{bcolors.ENDC}')
        if not isinstance(record, vault.TypedRecord):
            raise CommandError('pam connection edit', f'Record \"{record_name}\" can not be edited.')

        record_uid = record.record_uid

        # config parameter is optional and maybe (auto)resolved from PAM record
        config_name = kwargs.get('config', None)
        cfg_rec = RecordMixin.resolve_single_record(params, config_name)
        if (not cfg_rec and record.version == 6
                and record.record_type in ('pamNetworkConfiguration', 'pamAwsConfiguration',
                                           'pamAzureConfiguration')):
            cfg_rec = record  # trying to edit PAM Config itself
        config_uid = cfg_rec.record_uid if cfg_rec else None

        record_uid = record.record_uid
        record_type = record.record_type
        if record_type not in ("pamMachine pamDatabase pamDirectory pamNetworkConfiguration pamAwsConfiguration "
                               "pamRemoteBrowser pamAzureConfiguration pamCloudResource").split():
            raise CommandError('', f"{bcolors.FAIL}This record's type is not supported for connections. "
                                   f"Connections are only supported on pamMachine, pamDatabase, pamDirectory, "
                                   f"pamRemoteBrowser, pamNetworkConfiguration, pamAwsConfiguration, "
                                   f"pamAzureConfiguration, and pamCloudResource records{bcolors.ENDC}")

        if record_type == 'pamRemoteBrowser' and kwargs.get('typescriptrecording') is not None:
            raise CommandError(
                'pam connection edit',
                f'{bcolors.FAIL}--typescript-recording is not supported for pamRemoteBrowser records. '
                f'For browser session recording, use `pam rbi edit --record {record_uid} '
                f'--connections-recording on` instead.{bcolors.ENDC}'
            )

        # Effective protocol (existing, or the one being set by this same call via
        # --connections=on --protocol) — shared by --scrollback, --ignore-server-cert,
        # and --security-mode gating below.
        def _get_effective_protocol():
            existing_ps = record.get_typed_field('pamSettings')
            existing_protocol = ''
            if existing_ps and existing_ps.value and isinstance(existing_ps.value[0], dict):
                existing_protocol = existing_ps.value[0].get('connection', {}).get('protocol') or ''
            new_protocol_arg = kwargs.get('protocol', None)
            if kwargs.get('connections') == 'on' and new_protocol_arg is not None:
                return new_protocol_arg  # may be '' to clear
            return existing_protocol

        # --scrollback: validate record type + effective protocol before any mutation
        scrollback_arg = kwargs.get('scrollback', None)
        scrollback_clear = False
        scrollback_value = None  # parsed int, or None to skip apply
        if scrollback_arg is not None:
            db_scrollback_protocols = set(PAMConnectionEditCommand.cli_capable_db_protocols)
            terminal_scrollback_protocols = {'ssh', 'telnet', 'kubernetes'}
            if record_type == 'pamDatabase':
                allowed_protocols = db_scrollback_protocols
            elif record_type in ('pamMachine', 'pamDirectory'):
                allowed_protocols = terminal_scrollback_protocols
            else:
                raise CommandError('pam connection edit',
                    f'{bcolors.FAIL}--scrollback is only supported for pamDatabase, pamMachine, and pamDirectory '
                    f'records. Record "{record_uid}" is of type "{record_type}".{bcolors.ENDC}')

            effective_protocol = _get_effective_protocol()
            if effective_protocol not in allowed_protocols:
                raise CommandError('pam connection edit',
                    f'{bcolors.FAIL}--scrollback is not supported for protocol "{effective_protocol or "(unset)"}" '
                    f'on {record_type} records. Allowed protocols: {", ".join(sorted(allowed_protocols))}.{bcolors.ENDC}')

            if scrollback_arg == '':
                scrollback_clear = True
            else:
                try:
                    scrollback_value = int(scrollback_arg)
                except (ValueError, TypeError):
                    raise CommandError('pam connection edit',
                        f'{bcolors.FAIL}--scrollback must be a non-negative integer or empty string. '
                        f'Got: "{scrollback_arg}".{bcolors.ENDC}')
                if scrollback_value < 0:
                    raise CommandError('pam connection edit',
                        f'{bcolors.FAIL}--scrollback must be a non-negative integer or empty string. '
                        f'Got: "{scrollback_arg}".{bcolors.ENDC}')

        pam_settings_record_types = ('pamMachine', 'pamDatabase', 'pamDirectory')

        # --ignore-server-cert: validate record type + effective protocol before any mutation
        ignore_server_cert_arg = kwargs.get('ignore_server_cert', None)
        if ignore_server_cert_arg is not None:
            if record_type not in pam_settings_record_types:
                raise CommandError('pam connection edit',
                    f'{bcolors.FAIL}--ignore-server-cert is only supported for pamMachine, pamDatabase, and '
                    f'pamDirectory records. Record "{record_uid}" is of type "{record_type}". For pamRemoteBrowser '
                    f'records, use `pam rbi edit --ignore-server-cert` instead.{bcolors.ENDC}')
            effective_protocol = _get_effective_protocol()
            if effective_protocol not in ('rdp', 'kubernetes'):
                raise CommandError('pam connection edit',
                    f'{bcolors.FAIL}--ignore-server-cert is not supported for protocol '
                    f'"{effective_protocol or "(unset)"}" on {record_type} records. '
                    f'Allowed protocols: kubernetes, rdp.{bcolors.ENDC}')

        # --security-mode: validate record type + effective protocol before any mutation
        security_mode_arg = kwargs.get('security_mode', None)
        if security_mode_arg is not None:
            if record_type not in pam_settings_record_types:
                raise CommandError('pam connection edit',
                    f'{bcolors.FAIL}--security-mode is only supported for pamMachine, pamDatabase, and '
                    f'pamDirectory records. Record "{record_uid}" is of type "{record_type}".{bcolors.ENDC}')
            effective_protocol = _get_effective_protocol()
            if effective_protocol != 'rdp':
                raise CommandError('pam connection edit',
                    f'{bcolors.FAIL}--security-mode is not supported for protocol '
                    f'"{effective_protocol or "(unset)"}" on {record_type} records. '
                    f'Allowed protocols: rdp.{bcolors.ENDC}')

        # --allow-copy / --allow-paste: validate record type + effective protocol before any mutation
        allow_copy_arg = kwargs.get('allow_copy', None)
        allow_paste_arg = kwargs.get('allow_paste', None)
        clipboard_protocols = {'rdp', 'vnc', 'telnet', 'ssh', 'sql-server', 'mysql', 'postgresql'}
        for flag_name, flag_val in (('--allow-copy', allow_copy_arg), ('--allow-paste', allow_paste_arg)):
            if flag_val is not None:
                if record_type not in pam_settings_record_types:
                    raise CommandError('pam connection edit',
                        f'{bcolors.FAIL}{flag_name} is only supported for pamMachine, pamDatabase, and '
                        f'pamDirectory records. Record "{record_uid}" is of type "{record_type}".{bcolors.ENDC}')
                effective_protocol = _get_effective_protocol()
                if effective_protocol not in clipboard_protocols:
                    raise CommandError('pam connection edit',
                        f'{bcolors.FAIL}{flag_name} is not supported for protocol '
                        f'"{effective_protocol or "(unset)"}" on {record_type} records. '
                        f'Allowed protocols: {", ".join(sorted(clipboard_protocols))}.{bcolors.ENDC}')

        # --sftp: validate record type + effective protocol before any mutation
        sftp_arg = kwargs.get('sftp', None)
        sftp_protocols = {'ssh', 'rdp', 'vnc'}
        if sftp_arg is not None:
            if record_type not in pam_settings_record_types:
                raise CommandError('pam connection edit',
                    f'{bcolors.FAIL}--sftp is only supported for pamMachine, pamDatabase, and '
                    f'pamDirectory records. Record "{record_uid}" is of type "{record_type}".{bcolors.ENDC}')
            effective_protocol = _get_effective_protocol()
            if effective_protocol not in sftp_protocols:
                raise CommandError('pam connection edit',
                    f'{bcolors.FAIL}--sftp is not supported for protocol '
                    f'"{effective_protocol or "(unset)"}" on {record_type} records. '
                    f'Allowed protocols: {", ".join(sorted(sftp_protocols))}.{bcolors.ENDC}')

        encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(params)
        cloud_key_events_dirty = False
        key_events = kwargs.get('key_events')
        if record_type == 'pamCloudResource' and key_events is not None:
            # Key-Events on Cloud Resources live in pamRemoteBrowserSettings.
            # Preserve the existing connection-edit path when the caller also
            # asks to change connection or DAG settings.
            if key_events == 'default':
                settings_field = record.get_typed_field('pamRemoteBrowserSettings')
                settings_value = settings_field.value[0] if (
                    settings_field and settings_field.value) else None
                connection = settings_value.get('connection') if isinstance(settings_value, dict) else None
                changed = isinstance(connection, dict) and 'recordingIncludeKeys' in connection
                if changed:
                    connection.pop('recordingIncludeKeys')
            elif key_events in ('on', 'off'):
                settings_field = record.get_typed_field('pamRemoteBrowserSettings')
                changed = False
                if not settings_field:
                    settings_field = vault.TypedField.new_field(
                        'pamRemoteBrowserSettings', {"connection": {}}, "")
                    record.fields.append(settings_field)
                    changed = True
                if not settings_field.value:
                    settings_field.value.append({"connection": {}})
                    changed = True
                if not isinstance(settings_field.value[0], dict):
                    settings_field.value[0] = {"connection": {}}
                    changed = True
                if not isinstance(settings_field.value[0].get("connection"), dict):
                    settings_field.value[0]["connection"] = {}
                    changed = True
                connection = settings_field.value[0]["connection"]
                target_value = key_events == 'on'
                if connection.get('recordingIncludeKeys') != target_value:
                    connection['recordingIncludeKeys'] = target_value
                    changed = True
            else:
                changed = False
            cloud_key_events_dirty = changed

            other_options = (
                'config', 'admin', 'launch_user', 'clear_launch_user',
                'protocol', 'connections', 'recording', 'typescriptrecording',
                'connections_override_port', 'scrollback', 'ignore_server_cert',
                'security_mode', 'rotate_on_termination',
            )
            has_other_options = any(
                kwargs.get(name) is not None and kwargs.get(name) is not False
                for name in other_options
            )
            if not has_other_options:
                if cloud_key_events_dirty:
                    was_nsf = update_pam_record(params, record, command='pam connection edit')
                    reload_pam_record_if_nsf_updated(params, record, record_uid, was_nsf)
                return

        if record_type in "pamNetworkConfiguration pamAwsConfiguration pamAzureConfiguration".split():
            tdag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, record_uid, is_config=True,
                             transmission_key=transmission_key)
            tdag.edit_tunneling_config(connections=_connections, session_recording=_recording, typescript_recording=_typescript_recording)
            if not kwargs.get("silent", False): tdag.print_tunneling_config(record_uid, None)
        else:
            traffic_encryption_key = record.get_typed_field('trafficEncryptionSeed')
            # Generate a 256-bit (32-byte) random seed
            seed = os.urandom(32)
            dirty = cloud_key_events_dirty
            if not traffic_encryption_key or not traffic_encryption_key.value:
                base64_seed = bytes_to_base64(seed)
                record_seed = vault.TypedField.new_field('trafficEncryptionSeed', base64_seed, "")
                # if field is present update in-place, if in rec definition add to fields[] else custom[]
                record_types_with_seed = ("pamDatabase", "pamDirectory", "pamMachine", "pamRemoteBrowser")
                if traffic_encryption_key:
                    traffic_encryption_key.value = [base64_seed]
                elif record.get_record_type() in record_types_with_seed:
                    record.fields.append(record_seed)  # DU-469
                else:
                    record.custom.append(record_seed)
                dirty = True

            protocol = kwargs.get("protocol", None)
            pam_settings = record.get_typed_field('pamSettings')
            if not pam_settings:
                pre_settings = {"connection": {}, "portForward": {}}
                if _connections:
                    if connection_override_port:
                        pre_settings["connection"]["port"] = connection_override_port
                    if protocol:
                        pre_settings["connection"]["protocol"] = protocol
                if pre_settings:
                    pam_settings = vault.TypedField.new_field('pamSettings', pre_settings, "")
                    record.custom.append(pam_settings)
                    dirty = True
            else:
                if not pam_settings.value:
                    pam_settings.value.append({"connection": {}, "portForward": {}})
                if not isinstance(pam_settings.value[0], dict):
                    pam_settings.value[0] = {"connection": {}, "portForward": {}}
                # An existing pamSettings may carry only one of the two sub-dicts,
                # or publish them as "" (empty string) instead of a dict — e.g.
                # discovery publishes {"portForward": ""} with no usable "connection".
                # Coerce both to dicts before indexing, otherwise -cn on -p rdp -cop
                # raises KeyError (missing key) or TypeError (string) below.
                _coerce_settings_subdicts(pam_settings.value[0], "connection", "portForward")
                if _connections:
                    if connection_override_port:
                        pam_settings.value[0]["connection"]["port"] = connection_override_port
                    elif connection_override_port is not None:  # empty string means remove port override
                        pam_settings.value[0]["connection"].pop("port", None)
                    if protocol:
                        pam_settings.value[0]["connection"]["protocol"] = protocol
                    elif protocol is not None:  # empty string means remove protocol
                        pam_settings.value[0]["connection"].pop("protocol", None)
                    dirty = True

            # pam_settings.value is initialized above for the supported
            # resource types handled by this shared path.
            if key_events and record_type != 'pamCloudResource':
                # This command updates pamRemoteBrowser's legacy pamSettings
                # field; RBI-specific settings are handled by `pam rbi edit`.
                settings_field = pam_settings
                if not settings_field.value:
                    settings_field.value.append({"connection": {}})
                if not isinstance(settings_field.value[0], dict):
                    settings_field.value[0] = {"connection": {}}
                if not isinstance(settings_field.value[0].get("connection"), dict):
                    settings_field.value[0]["connection"] = {}
                connection = settings_field.value[0]["connection"]
                if key_events == 'default':
                    if 'recordingIncludeKeys' in connection:
                        connection.pop('recordingIncludeKeys')
                        dirty = True
                    else:
                        logging.debug(f'recordingIncludeKeys is already set to "default" on record={record_uid}')
                elif key_events in ('on', 'off'):
                    target_value = key_events == 'on'
                    if connection.get('recordingIncludeKeys') != target_value:
                        connection['recordingIncludeKeys'] = target_value
                        dirty = True
                    else:
                        logging.debug(
                            f'recordingIncludeKeys is already '
                            f'{"enabled" if target_value else "disabled"} on record={record_uid}'
                        )
                else:
                    logging.debug(f'Unexpected value for --key-events {key_events} (ignored)')

            # --scrollback: apply (validated above; record_type + effective protocol already checked)
            if scrollback_clear or scrollback_value is not None:
                psv = pam_settings.value[0] if pam_settings and pam_settings.value else {}
                vcon = psv.get('connection', {}) if isinstance(psv, dict) else {}
                current_sb = vcon.get('scrollback') if isinstance(vcon, dict) else None
                if scrollback_clear:
                    if current_sb is not None:
                        pam_settings.value[0]["connection"].pop('scrollback', None)
                        dirty = True
                    else:
                        logging.debug(f'scrollback is already unset on record={record_uid}')
                else:
                    if current_sb != scrollback_value:
                        pam_settings.value[0]["connection"]["scrollback"] = scrollback_value
                        dirty = True
                    else:
                        logging.debug(f'scrollback is already {scrollback_value} on record={record_uid}')

            # --ignore-server-cert: apply (validated above; record_type + effective protocol already checked)
            if ignore_server_cert_arg is not None:
                psv = pam_settings.value[0] if pam_settings and pam_settings.value else {}
                vcon = psv.get('connection', {}) if isinstance(psv, dict) else {}
                current_ic = vcon.get('ignoreCert') if isinstance(vcon, dict) else None
                if ignore_server_cert_arg == 'default':
                    if current_ic is not None:
                        pam_settings.value[0]["connection"].pop('ignoreCert', None)
                        dirty = True
                    else:
                        logging.debug(f'ignoreCert is already unset on record={record_uid}')
                else:
                    target_ic = value_to_boolean(ignore_server_cert_arg)
                    if current_ic != target_ic:
                        pam_settings.value[0]["connection"]["ignoreCert"] = target_ic
                        dirty = True
                    else:
                        logging.debug(f'ignoreCert is already {target_ic} on record={record_uid}')

            # --security-mode: apply (validated above; record_type + effective protocol already checked)
            if security_mode_arg is not None:
                from .pam_import.base import RDPSecurity
                psv = pam_settings.value[0] if pam_settings and pam_settings.value else {}
                vcon = psv.get('connection', {}) if isinstance(psv, dict) else {}
                current_sec = vcon.get('security') if isinstance(vcon, dict) else None
                if security_mode_arg == 'default':
                    if current_sec is not None:
                        pam_settings.value[0]["connection"].pop('security', None)
                        dirty = True
                    else:
                        logging.debug(f'security is already unset on record={record_uid}')
                else:
                    mapped_security = RDPSecurity.map(security_mode_arg)
                    target_sec = mapped_security.value if mapped_security else security_mode_arg
                    if current_sec != target_sec:
                        pam_settings.value[0]["connection"]["security"] = target_sec
                        dirty = True
                    else:
                        logging.debug(f'security is already {target_sec} on record={record_uid}')

            # --allow-copy / --allow-paste: apply inverted disableCopy / disablePaste
            for field_name, arg_val in (('disableCopy', allow_copy_arg), ('disablePaste', allow_paste_arg)):
                if arg_val is not None:
                    psv = pam_settings.value[0] if pam_settings and pam_settings.value else {}
                    vcon = psv.get('connection', {}) if isinstance(psv, dict) else {}
                    current_val = vcon.get(field_name) if isinstance(vcon, dict) else None
                    if arg_val == 'default':
                        if current_val is not None:
                            pam_settings.value[0]["connection"].pop(field_name, None)
                            dirty = True
                    else:
                        target_val = False if arg_val == 'on' else True
                        if current_val != target_val:
                            pam_settings.value[0]["connection"][field_name] = target_val
                            dirty = True

            # --sftp: apply sftp.enableSftp
            if sftp_arg is not None:
                psv = pam_settings.value[0] if pam_settings and pam_settings.value else {}
                vcon = psv.get('connection', {}) if isinstance(psv, dict) else {}
                sftp_dict = vcon.get('sftp') if isinstance(vcon, dict) and isinstance(vcon.get('sftp'), dict) else {}
                current_sftp = sftp_dict.get('enableSftp')
                if sftp_arg == 'default':
                    if 'enableSftp' in sftp_dict:
                        sftp_dict.pop('enableSftp', None)
                        if not sftp_dict:
                            pam_settings.value[0]["connection"].pop('sftp', None)
                        dirty = True
                else:
                    target_sftp = True if sftp_arg == 'on' else False
                    if current_sftp != target_sftp:
                        if not isinstance(pam_settings.value[0]["connection"].get('sftp'), dict):
                            pam_settings.value[0]["connection"]['sftp'] = {}
                        pam_settings.value[0]["connection"]['sftp']['enableSftp'] = target_sftp
                        dirty = True

            if dirty:
                was_nsf = update_pam_record(params, record, command='pam connection edit')
                record = reload_pam_record_if_nsf_updated(params, record, record_uid, was_nsf)

                traffic_encryption_key = record.get_typed_field('trafficEncryptionSeed')
                if not traffic_encryption_key:
                    raise CommandError('', f"{bcolors.FAIL}Unable to add Seed to record {record_uid}. "
                                       f"Please make sure you have edit rights to record {record_uid} {bcolors.ENDC}")
            dirty = False

            # If only record-level args were passed (e.g. --scrollback, --key-events, --protocol
            # alone), the record update above is complete — skip the DAG/config lookup, which
            # would otherwise raise a misleading "No PAM Configuration UID set" error when the
            # resource isn't linked to a config yet. Mirrors the PAMRbiEditCommand pattern.
            dag_affecting = (kwargs.get('config') or kwargs.get('admin') or kwargs.get('launch_user')
                             or kwargs.get('clear_launch_user') or kwargs.get('connections')
                             or kwargs.get('recording') or kwargs.get('typescriptrecording')
                             or kwargs.get('rotate_on_termination'))
            if not dag_affecting:
                return

            existing_config_uid = get_config_uid(params, encrypted_session_token, encrypted_transmission_key, record_uid)

            # When the user did not pass --configuration, fall back to
            # first the legacy /api/user/get_leafs if that also returned nothing,
            # then the new /api/user/graph-sync/pam/get_leafs (PAM_LINK stream) 
            # Without this, `tdag` would be built with config_uid=None, has_graph=False,
            # and the misleading "No PAM Configuration UID set" error would fire
            # even though the link is resolvable.
            if not config_uid:
                if existing_config_uid:
                    config_uid = existing_config_uid
                    logging.debug('pam connection edit: using DAG-resolved config_uid: %s', config_uid)
                else:
                    found = get_config_uid_via_pam_link(params, record_uid)
                    if found:
                        logging.debug('pam connection edit: resolved config_uid via graph-sync/pam fallback: %s', found)
                        existing_config_uid = found
                        config_uid = found

            tdag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, config_uid,
                             transmission_key=transmission_key)
            new_profile = bool(kwargs.get('pam_profile')) and not tdag.is_pam_profile(record_uid)
            if new_profile and existing_config_uid:
                raise CommandError('pam connection edit',
                    f'{bcolors.FAIL}Record "{record_uid}" is already configured for PAM. '
                    f'A configured record cannot become a PAM profile.{bcolors.ENDC}')
            if new_profile and not config_uid:
                raise CommandError('pam connection edit',
                    f'{bcolors.FAIL}--pam-profile requires --configuration on the first configuration.{bcolors.ENDC}')
            if new_profile or tdag.is_pam_profile(record_uid):
                tdag.pam_profile_uid = record_uid
                tdag.pam_profile_protocol = _get_effective_protocol() or None
            if new_profile:
                tdag.configure_pam_profile(record_uid)
                tdag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, config_uid,
                                 transmission_key=transmission_key)
                tdag.pam_profile_uid = record_uid
                tdag.pam_profile_protocol = _get_effective_protocol() or None
            elif config_uid and existing_config_uid != config_uid:
                if existing_config_uid:
                    old_dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key,
                                        existing_config_uid, transmission_key=transmission_key)
                    old_dag.remove_from_dag(record_uid)
                tdag.link_resource_to_config(record_uid)

            if tdag is None or not tdag.linking_dag.has_graph:
                raise CommandError('', f"{bcolors.FAIL}No PAM Configuration UID set. "
                                   f"This must be set or supplied for connections to work. This can be done by adding "
                                   f"{bcolors.OKBLUE}' --config [ConfigUID] "
                                   f" {bcolors.FAIL}The ConfigUID can be found by running "
                                   f"{bcolors.OKBLUE}'pam config list'{bcolors.ENDC}")

            if not tdag.check_tunneling_enabled_config(enable_connections=_connections,
                                                       enable_session_recording=_recording,
                                                       enable_typescript_recording=_typescript_recording):
                if not kwargs.get("silent", False): tdag.print_tunneling_config(config_uid, None)
                command = f"{bcolors.OKBLUE}'pam connection edit {config_uid}"
                if _connections and not tdag.check_tunneling_enabled_config(enable_connections=_connections):
                    command += f" --connections=on" if _connections else ""
                if _recording and not tdag.check_tunneling_enabled_config(enable_session_recording=_recording):
                    command += f" --connections-recording=on" if _recording else ""
                if _typescript_recording and not tdag.check_tunneling_enabled_config(enable_typescript_recording=_typescript_recording):
                    command += f" --typescript-recording=on" if _typescript_recording else ""

                print(f"{bcolors.FAIL}The settings are denied by PAM Configuration: {config_uid}. "
                      f"Please enable settings for the configuration by running\n"
                      f"{command}'{bcolors.ENDC}")
                return

            if not tdag.is_tunneling_config_set_up(record_uid):
                tdag.link_resource_to_config(record_uid)

            if not tdag.is_tunneling_config_set_up(record_uid):
                print(f"{bcolors.FAIL}No PAM Configuration UID set. This must be set for connections to work. "
                      f"This can be done by running {bcolors.OKBLUE}"
                      f"'pam connection edit {record_uid} --config [ConfigUID] --enable-connections' "
                      f"{bcolors.FAIL}The ConfigUID can be found by running {bcolors.OKBLUE}'pam config list'{bcolors.ENDC}")
                return
            allowed_settings_name = "allowedSettings"
            if record.record_type == "pamRemoteBrowser":
                allowed_settings_name = "pamRemoteBrowserSettings"

            if _connections is not None and tdag.check_if_resource_allowed(record_uid, "connections") != _connections:
                dirty = True
            if _recording is not None and tdag.check_if_resource_allowed(record_uid, "sessionRecording") != _recording:
                dirty = True
            if _typescript_recording is not None and tdag.check_if_resource_allowed(record_uid, "typescriptRecording") != _typescript_recording:
                dirty = True

            launch_credential_record_types = ("pamDatabase", "pamDirectory", "pamMachine")
            rot_kw = kwargs.get('rotate_on_termination')
            rot_bool = True if rot_kw == 'on' else False if rot_kw == 'off' else None
            if rot_bool is not None and record_type not in launch_credential_record_types:
                raise CommandError('pam connection edit',
                    f'{bcolors.FAIL}--rotate-on-termination is only supported for pamMachine, pamDatabase, and '
                    f'pamDirectory records. Record "{record_uid}" is of type "{record_type}" and does not support '
                    f'launch credentials.{bcolors.ENDC}')

            if dirty or rot_bool is not None:
                tdag.set_resource_allowed(resource_uid=record_uid,
                                          allowed_settings_name=allowed_settings_name,
                                          connections=kwargs.get('connections', None),
                                          session_recording=kwargs.get('recording', None),
                                          typescript_recording=kwargs.get('typescriptrecording', None),
                                          rotate_on_termination=rot_bool)

            # admin (-a) and launch (-lu / --clear-launch-user) credentials are
            # applied together in a SINGLE configure_resource round-trip. krouter
            # only flips is_admin on an already-existing ACL edge when adminUid is
            # sent alongside connectUsers (UserRest.kt:295-318); a standalone
            # adminUid call no-ops on an existing edge. So fold admin into the
            # launch call instead of issuing two separate requests.
            admin_name = kwargs.get('admin')
            adm_rec = RecordMixin.resolve_single_record(params, admin_name)
            admin_uid = adm_rec.record_uid if adm_rec else None
            # admin credential is only meaningful on launch-capable resources
            if admin_uid and record_type not in launch_credential_record_types:
                admin_uid = None

            # launch-user parameter sets the launch credential; --clear-launch-user removes it
            clear_launch_user = bool(kwargs.get('clear_launch_user'))
            launch_user_name = kwargs.get('launch_user')

            if clear_launch_user and launch_user_name:
                raise CommandError('pam connection edit',
                    f'{bcolors.FAIL}Use either --clear-launch-user or --launch-user, not both.{bcolors.ENDC}')

            launch_uid = None
            apply_launch = False
            if clear_launch_user:
                if record_type not in launch_credential_record_types:
                    raise CommandError('pam connection edit',
                        f'{bcolors.FAIL}--clear-launch-user is only supported for pamMachine, pamDatabase, and '
                        f'pamDirectory records. Record "{record_uid}" is of type "{record_type}" and does not '
                        f'support launch credentials.{bcolors.ENDC}')
                apply_launch = True  # launch_uid stays None -> clears the launch credential
            elif launch_user_name:
                launch_rec = RecordMixin.resolve_single_record(params, launch_user_name)
                if not launch_rec:
                    raise CommandError('',
                        f'{bcolors.FAIL}Launch user record "{launch_user_name}" not found.{bcolors.ENDC}')
                if not isinstance(launch_rec, vault.TypedRecord) or launch_rec.record_type != 'pamUser':
                    raise CommandError('',
                        f'{bcolors.FAIL}Launch user record must be a pamUser record type.{bcolors.ENDC}')
                if record_type in launch_credential_record_types:
                    apply_launch = True
                    launch_uid = launch_rec.record_uid

            if apply_launch:
                # set/clear launch credential and (optionally) the admin in one call
                tdag.set_launch_credentials(record_uid, launch_uid=launch_uid, admin_uid=admin_uid)
            elif admin_uid:
                # admin-only: preserve the current launch credential in the same
                # request so krouter sets is_admin on the (possibly pre-existing)
                # edge without clearing an existing launch credential.
                current_launch = tdag.check_if_resource_has_launch_credential(record_uid)
                tdag.set_launch_credentials(record_uid,
                                            launch_uid=(current_launch or None),
                                            admin_uid=admin_uid)

            # Print out PAM Settings
            if not kwargs.get("silent", False): tdag.print_tunneling_config(record_uid, record.get_typed_field('pamSettings'), config_uid)

        # Final sync ensures NSF record updates are fully propagated. (First sync occurs within
        # update_pam_record for NSF updates; this is a belt-and-suspenders safety flush.)
        sync_down_preserving_nsf_keys(params)


class PAMConnectionJitCommand(Command):
    parser = argparse.ArgumentParser(
        prog='pam connection jit',
        description='Configure Just-In-Time (JIT) ephemeral user creation or privilege elevation on a PAM resource.')
    parser.add_argument('record', type=str, action='store',
                        help='Record UID, path, or title (pamMachine, pamDatabase, pamDirectory, or pamCloudResource)')
    parser.add_argument('--configuration', '-c', type=str, dest='configuration', action='store', default=None,
                        help='PAM Configuration UID or title (required when record is linked to 2+ configs)')
    parser.add_argument('--create-ephemeral', type=str, dest='create_ephemeral', action='store', default=None,
                        metavar='BOOL', help='Create ephemeral account (true/false)')
    parser.add_argument('--elevate', type=str, dest='elevate', action='store', default=None,
                        metavar='BOOL', help='Elevate account (true/false)')
    parser.add_argument('--elevation-method', dest='elevation_method', choices=['group', 'role'], default=None,
                        help='Elevation method (group or role)')
    parser.add_argument('--elevation-string', dest='elevation_string', type=str, action='store', default=None,
                        help='Elevation string')
    parser.add_argument('--elevation-expiry', dest='elevation_expiry', type=str, action='store', default=None,
                        metavar='DURATION',
                        help='Expire privilege after, e.g. 30, 30m, 2h, 1d, 1d12h30m (5 minutes to 365 days). '
                             'Requires elevate to be true. It is cleared by --elevate false and by --remove '
                             '(IdP elevation keeps it). '
                             f'{ELEVATION_EXPIRY_NOTE}')
    parser.add_argument('--base-distinguished-name', dest='base_distinguished_name', type=str, action='store',
                        default=None, help='Base distinguished name')
    parser.add_argument('--ephemeral-account-type', dest='ephemeral_account_type',
                        choices=['linux', 'mac', 'windows', 'domain'], default=None,
                        help='Ephemeral account type')
    parser.add_argument('--pam-directory-record', dest='pam_directory_record', type=str, action='store',
                        default=None,
                        help='pamDirectory record UID/path/title (required when ephemeral-account-type=domain)')
    parser.add_argument('--remove', dest='remove', action='store_true', default=False,
                        help='Remove all JIT settings (jit_settings path only)')
    parser.add_argument('--show', dest='show', action='store_true', default=False,
                        help='Show current JIT settings')

    # Options stored in the encrypted jit_settings blob (--elevation-expiry is stored on the resource meta instead).
    JIT_SETTING_KEYS = ('create_ephemeral', 'elevate', 'elevation_method', 'elevation_string',
                        'base_distinguished_name', 'ephemeral_account_type', 'pam_directory_record')

    def get_parser(self):
        return PAMConnectionJitCommand.parser

    def execute(self, params, **kwargs):
        record_name = kwargs.get('record')
        configuration = kwargs.get('configuration')
        remove_flag = kwargs.get('remove', False)
        show_flag = kwargs.get('show', False)

        jit_option_keys = list(self.JIT_SETTING_KEYS) + ['elevation_expiry']
        jit_options_provided = any(kwargs.get(k) is not None for k in jit_option_keys)

        # Mutual exclusion checks
        if remove_flag and show_flag:
            raise CommandError('', f'{bcolors.FAIL}--remove cannot be used with --show.{bcolors.ENDC}')
        if remove_flag and jit_options_provided:
            raise CommandError('', f'{bcolors.FAIL}--remove cannot be used with any other option.{bcolors.ENDC}')
        if show_flag and jit_options_provided:
            raise CommandError('', f'{bcolors.FAIL}--show cannot be used with --remove or any JIT option.{bcolors.ENDC}')
        if not remove_flag and not show_flag and not jit_options_provided:
            raise CommandError('', f'{bcolors.FAIL}Provide at least one JIT option, --remove, or --show.{bcolors.ENDC}')

        # Validate --elevation-expiry up front so a bad value fails before any lookup or write.
        if kwargs.get('elevation_expiry') is not None:
            try:
                kwargs['elevation_expiry_ms'] = parse_elevation_expiry(kwargs['elevation_expiry'])
            except ValueError as e:
                raise CommandError('', f'{bcolors.FAIL}{e}{bcolors.ENDC}')

        # 1. Resolve record: try UID/path first, then title search across PAM resource types
        record = RecordMixin.resolve_single_record(params, record_name)
        if record is None:
            pam_resource_types = {'pamMachine', 'pamDatabase', 'pamDirectory', 'pamCloudResource'}
            matches = []
            for uid in params.record_cache:
                rec = vault.KeeperRecord.load(params, uid)
                if rec and rec.record_type in pam_resource_types and rec.title.casefold() == record_name.casefold():
                    matches.append(rec)
            if len(matches) == 0:
                raise CommandError('', f'{bcolors.FAIL}Record "{record_name}" not found.{bcolors.ENDC}')
            if len(matches) > 1:
                raise CommandError('',
                    f'{bcolors.FAIL}Multiple records match title "{record_name}"; use UID or path.{bcolors.ENDC}')
            record = matches[0]

        # 2. Record type check
        if not isinstance(record, vault.TypedRecord) or \
                record.record_type not in ('pamMachine', 'pamDatabase', 'pamDirectory', 'pamCloudResource'):
            raise CommandError('',
                f'{bcolors.FAIL}JIT settings are only supported on pamMachine, pamDatabase, '
                f'pamDirectory, and pamCloudResource records.{bcolors.ENDC}')

        record_uid = record.record_uid

        # 3. Resolve PAM config(s) via DAG
        encrypted_session_token, encrypted_transmission_key, _ = get_keeper_tokens(params)
        config_leafs = get_dag_leafs(params, encrypted_session_token, encrypted_transmission_key, record_uid)
        config_uids = [leaf.get('value') for leaf in (config_leafs or []) if leaf.get('value')]

        if not config_uids:
            raise CommandError('',
                f'{bcolors.FAIL}Record is not set up for connections. '
                f'Use: pam connection edit {record_uid} --config <ConfigUID> --enable-connections. '
                f'List configs: pam config list.{bcolors.ENDC}')

        if len(config_uids) == 1:
            config_uid = config_uids[0]
        else:
            if not configuration:
                raise CommandError('',
                    f'{bcolors.FAIL}Record is linked to multiple PAM Configurations; '
                    f'specify --configuration|-c.{bcolors.ENDC}')
            # Resolve --configuration: try UID/path, then title among version-6 records
            config_rec = RecordMixin.resolve_single_record(params, configuration)
            if config_rec is None:
                for uid in params.record_cache:
                    if params.record_cache[uid].get('version', 0) == 6:
                        r = vault.KeeperRecord.load(params, uid)
                        if r and r.title.casefold() == configuration.casefold():
                            config_rec = r
                            break
            if config_rec is None:
                raise CommandError('',
                    f'{bcolors.FAIL}PAM Configuration "{configuration}" not found.{bcolors.ENDC}')
            config_uid = config_rec.record_uid
            if config_uid not in config_uids:
                raise CommandError('',
                    f'{bcolors.FAIL}PAM Configuration "{configuration}" is not linked to this record.{bcolors.ENDC}')

        # 4. Branch
        if show_flag:
            self._do_show(params, record, record_uid, config_uid)
        elif remove_flag:
            self._do_remove(params, record_uid, config_uid)
        else:
            self._do_set(params, kwargs, record_uid, config_uid)

    def _do_show(self, params, record, record_uid, config_uid):
        from .pam_import.keeper_ai_settings import (get_resource_jit_settings, get_resource_domain_dir_uid,
                                                     get_resource_elevation_expiry)

        settings = get_resource_jit_settings(params, record_uid, config_uid)
        # The elevation expiry lives on the resource meta, not in the JIT settings, so it can be set
        # while JIT settings are empty (and --remove leaves it in place).
        expiry_ms = get_resource_elevation_expiry(params, record_uid, config_uid)

        elevation_active = is_jit_elevation_active(settings)

        print(f'\nJIT Settings for {bcolors.OKBLUE}{record.title}{bcolors.ENDC} ({record_uid}):')
        if not settings:
            print(f'  {bcolors.WARNING}No JIT settings configured.{bcolors.ENDC}')
            if expiry_ms is not None:
                print(f'  Elevation Expiry: {format_elevation_expiry(expiry_ms)}')
                self._print_stale_expiry_hint(record_uid)
            print()
            return

        field_labels = [
            ('createEphemeral', 'Create Ephemeral'),
            ('elevate', 'Elevate'),
            ('elevationMethod', 'Elevation Method'),
            ('elevationString', 'Elevation String'),
            ('baseDistinguishedName', 'Base Distinguished Name'),
            ('ephemeralAccountType', 'Ephemeral Account Type'),
        ]
        for key, label in field_labels:
            if key in settings:
                print(f'  {label}: {settings[key]}')
            if key == 'elevationString':
                if expiry_ms is not None:
                    print(f'  Elevation Expiry: {format_elevation_expiry(expiry_ms)}')
                elif elevation_active:
                    print('  Elevation Expiry: not set')

        if expiry_ms is not None and not elevation_active:
            self._print_stale_expiry_hint(record_uid)

        if settings.get('ephemeralAccountType') == 'domain':
            domain_dir_uid = get_resource_domain_dir_uid(params, record_uid, config_uid)
            if domain_dir_uid:
                dir_rec = vault.KeeperRecord.load(params, domain_dir_uid)
                dir_title = dir_rec.title if dir_rec else domain_dir_uid
                print(f'  PAM Directory: {dir_title} ({domain_dir_uid})')

        print()

    def _do_remove(self, params, record_uid, config_uid):
        from .pam_import.keeper_ai_settings import remove_resource_jit_settings

        ok = remove_resource_jit_settings(params, record_uid, config_uid)
        if ok:
            print(f'{bcolors.OKGREEN}JIT settings removed successfully.{bcolors.ENDC}')
        else:
            print(f'{bcolors.WARNING}No JIT settings found or removal failed.{bcolors.ENDC}')

        # The elevation expiry (resource meta) must go with the JIT settings: KRouter cannot see that elevation
        # is off and would keep ending sessions when the time runs out. Also runs when the removal above
        # reported nothing to remove, so a resource left with a stale expiry can be repaired.
        self._clear_elevation_expiry(params, record_uid, config_uid, jit_saved=ok,
                                     retry_command=f'pam connection jit {record_uid} --remove')

    @staticmethod
    def _print_stale_expiry_hint(record_uid):
        print(f'  {bcolors.WARNING}Elevation is off but an elevation expiry is still stored: connections to this '
              f'resource are ended when it runs out. Clear it with: pam connection jit {record_uid} --elevate false '
              f'(or --remove).{bcolors.ENDC}')

    def _clear_elevation_expiry(self, params, record_uid, config_uid, jit_saved, retry_command=None):
        from .pam_import.keeper_ai_settings import clear_resource_elevation_expiry, get_resource_elevation_expiry

        stored_ms = get_resource_elevation_expiry(params, record_uid, config_uid)
        if stored_ms is None:
            return
        if not clear_resource_elevation_expiry(params, record_uid, config_uid):
            raise CommandError('',
                f'{bcolors.FAIL}Failed to clear the elevation expiry ({format_elevation_expiry(stored_ms)})'
                f'{" (the JIT settings were saved)" if jit_saved else ""}. While it is set, sessions on this '
                f'resource are ended when it runs out. The KRouter must support the elevation expiry '
                f'setting; run with --debug for details.'
                f'{f" Retry: {retry_command}" if retry_command else ""}{bcolors.ENDC}')
        print(f'{bcolors.OKGREEN}Elevation expiry ({format_elevation_expiry(stored_ms)}) cleared.{bcolors.ENDC}')

    def _do_set(self, params, kwargs, record_uid, config_uid):
        from .pam_import.keeper_ai_settings import get_resource_jit_settings

        # Merge provided CLI args into existing settings
        existing = get_resource_jit_settings(params, record_uid, config_uid) or {}
        jit_dict = dict(existing)

        create_ephemeral = kwargs.get('create_ephemeral')
        if create_ephemeral is not None:
            jit_dict['createEphemeral'] = value_to_boolean(create_ephemeral)

        elevate = kwargs.get('elevate')
        if elevate is not None:
            jit_dict['elevate'] = value_to_boolean(elevate)

        elevation_method = kwargs.get('elevation_method')
        if elevation_method is not None:
            jit_dict['elevationMethod'] = elevation_method

        elevation_string = kwargs.get('elevation_string')
        if elevation_string is not None:
            jit_dict['elevationString'] = elevation_string

        base_dn = kwargs.get('base_distinguished_name')
        if base_dn is not None:
            jit_dict['baseDistinguishedName'] = base_dn

        ephemeral_type = kwargs.get('ephemeral_account_type')
        if ephemeral_type is not None:
            jit_dict['ephemeralAccountType'] = ephemeral_type

        # The elevation expiry only applies when elevation is on (existing setting or set in this same command).
        expiry_ms = kwargs.get('elevation_expiry_ms')
        if expiry_ms is not None and not is_jit_elevation_active(jit_dict):
            raise CommandError('',
                f'{bcolors.FAIL}--elevation-expiry requires elevate to be true: pass --elevate true '
                f'(with this command or an earlier one).{bcolors.ENDC}')

        jit_saved = any(kwargs.get(k) is not None for k in self.JIT_SETTING_KEYS)
        if jit_saved:
            self._save_jit_settings(params, kwargs, record_uid, config_uid, jit_dict)

        if expiry_ms is not None:
            self._save_elevation_expiry(params, record_uid, config_uid, expiry_ms, jit_saved)
        elif kwargs.get('elevate') is not None and not value_to_boolean(kwargs.get('elevate')):
            if is_jit_elevation_active(jit_dict):
                # IdP elevation (useIDPElevation) stays on, so the expiry still applies and is kept.
                print(f'IdP elevation is still on; the elevation expiry was not changed. To clear it, turn off '
                      f'"Use Identity Provider Elevation" in the Web Vault and run this command again, or run '
                      f'pam connection jit {record_uid} --remove (removes all JIT settings).')
            else:
                # Elevation switched off: clear the expiry too (stored on the resource meta, which KRouter reads
                # without knowing elevation is off), otherwise sessions are ended when it runs out.
                self._clear_elevation_expiry(params, record_uid, config_uid, jit_saved=jit_saved,
                                             retry_command=f'pam connection jit {record_uid} --elevate false')
        elif jit_saved and not is_jit_elevation_active(jit_dict):
            # Another option was changed on a resource whose elevation is off: report a stale expiry left behind
            # (e.g. by the Web Vault) instead of silently leaving sessions to be ended.
            from .pam_import.keeper_ai_settings import get_resource_elevation_expiry
            stale_ms = get_resource_elevation_expiry(params, record_uid, config_uid)
            if stale_ms is not None:
                self._print_stale_expiry_hint(record_uid)

    def _save_elevation_expiry(self, params, record_uid, config_uid, expiry_ms, jit_saved):
        from .pam_import.keeper_ai_settings import set_resource_elevation_expiry

        if not set_resource_elevation_expiry(params, record_uid, expiry_ms, config_uid):
            raise CommandError('',
                f'{bcolors.FAIL}Failed to save the elevation expiry'
                f'{" (the other JIT settings were saved)" if jit_saved else ""}. The KRouter must support the '
                f'elevation expiry setting; run with --debug for details.{bcolors.ENDC}')
        print(f'{bcolors.OKGREEN}Elevation expiry set to {format_elevation_expiry(expiry_ms)}.{bcolors.ENDC}')
        print(ELEVATION_EXPIRY_NOTE)

    def _save_jit_settings(self, params, kwargs, record_uid, config_uid, jit_dict):
        from .pam_import.keeper_ai_settings import set_resource_jit_settings, set_resource_domain_dir

        # Validate domain requires --pam-directory-record
        pam_dir_record = kwargs.get('pam_directory_record')
        if jit_dict.get('ephemeralAccountType') == 'domain' and not pam_dir_record:
            raise CommandError('',
                f'{bcolors.FAIL}ephemeral-account-type=domain requires --pam-directory-record '
                f'(pamDirectory UID/path/title with directory_type active_directory or openldap).{bcolors.ENDC}')
        if pam_dir_record and jit_dict.get('ephemeralAccountType') != 'domain':
            raise CommandError('',
                f'{bcolors.FAIL}--pam-directory-record requires --ephemeral-account-type=domain.{bcolors.ENDC}')

        # Resolve pamDirectory if provided
        pam_dir_uid = None
        if pam_dir_record:
            dir_rec = RecordMixin.resolve_single_record(params, pam_dir_record)
            if dir_rec is None:
                matches = []
                for uid in params.record_cache:
                    rec = vault.KeeperRecord.load(params, uid)
                    if (rec and rec.record_type == 'pamDirectory' and
                            rec.title.casefold() == pam_dir_record.casefold()):
                        matches.append(rec)
                if not matches:
                    raise CommandError('',
                        f'{bcolors.FAIL}PAM Directory record "{pam_dir_record}" not found.{bcolors.ENDC}')
                if len(matches) > 1:
                    raise CommandError('',
                        f'{bcolors.FAIL}Multiple records match title "{pam_dir_record}"; use UID or path.{bcolors.ENDC}')
                dir_rec = matches[0]

            if not isinstance(dir_rec, vault.TypedRecord) or dir_rec.record_type != 'pamDirectory':
                raise CommandError('',
                    f'{bcolors.FAIL}--pam-directory-record must reference a pamDirectory record.{bcolors.ENDC}')

            dir_type_field = dir_rec.get_typed_field('directoryType')
            dir_type = dir_type_field.get_default_value(str) if dir_type_field else None
            if dir_type not in ('active_directory', 'openldap'):
                raise CommandError('',
                    f'{bcolors.FAIL}PAM Directory must have directory_type "active_directory" or "openldap" '
                    f'(found: "{dir_type}").{bcolors.ENDC}')

            pam_dir_uid = dir_rec.record_uid

        # Save JIT settings
        ok = set_resource_jit_settings(params, record_uid, jit_dict, config_uid)
        if not ok:
            raise CommandError('', f'{bcolors.FAIL}Failed to save JIT settings.{bcolors.ENDC}')

        # The jit_settings write is now the newest DATA edge; re-add `meta` so it stays the newest one
        # (same as `pam connection ai`) for every reader that takes the last-written edge.
        from .pam_import.keeper_ai_settings import refresh_meta_to_latest
        refresh_meta_to_latest(params, record_uid, config_uid)

        # Add/replace domain LINK edge if pamDirectory provided
        if pam_dir_uid:
            set_resource_domain_dir(params, record_uid, pam_dir_uid, config_uid)

        print(f'{bcolors.OKGREEN}JIT settings saved successfully.{bcolors.ENDC}')


_PAM_CONNECTION_AI_RESOURCE_TYPES = frozenset({
    'pamMachine',
    'pamDatabase',
    'pamDirectory',
    'pamRemoteBrowser',
    'pamCloudResource',
})
_PAM_CONNECTION_AI_RESOURCE_TYPES_LABEL = (
    'pamMachine, pamDatabase, pamDirectory, pamRemoteBrowser, or pamCloudResource'
)
# KeeperAI can only analyze resources when both supported session recording
# streams are enabled by the linked PAM Configuration.  This mirrors the
# Web Vault's prerequisite warning; the AI setting is still written so the
# command remains consistent with the Vault behavior.
_KEEPER_AI_REQUIRED_RECORDING_SETTINGS = ('sessionRecording', 'typescriptRecording')


class PAMConnectionAiCommand(Command):
    choices = ['on', 'off', 'default']
    parser = argparse.ArgumentParser(
        prog='pam connection ai',
        description='Configure KeeperAI session threat detection and risk-level actions on a PAM resource.')
    parser.add_argument('record', type=str, action='store',
                        help=f'Record UID, path, or title ({_PAM_CONNECTION_AI_RESOURCE_TYPES_LABEL})')
    parser.add_argument('--configuration', '-c', type=str, dest='configuration', action='store', default=None,
                        help='PAM Configuration UID or title (required when record is not linked yet or is linked to 2+ configs)')
    parser.add_argument('--enabled', '-e', dest='enabled', choices=choices,
                        help='Enable/disable KeeperAI threat detection (on/off/default; default removes from DAG JSON)')
    parser.add_argument('--session-terminate', '-st', dest='session_terminate', choices=choices,
                        help='Enable/disable session termination on detection (on/off/default; default removes from DAG JSON)')
    parser.add_argument('--set', '-s', dest='set_values', action='append', default=None,
                        metavar='LEVEL.SETTING=VALUE',
                        help='Set a KeeperAI value (e.g. -s low.terminate=false -s low.allow=chmod -s "high.deny=kill -9")')
    parser.add_argument('--unset', '-u', dest='unset_values', action='append', default=None,
                        metavar='LEVEL[.SETTING[=VALUE]]',
                        help='Unset KeeperAI values (e.g. -u low removes the level; -u low.allow removes all allow tags; '
                             '-u low.allow=chmod removes one tag)')
    parser.add_argument('--remove', dest='remove', action='store_true', default=False,
                        help='Remove all KeeperAI settings (ai_settings path only)')
    parser.add_argument('--show', dest='show', action='store_true', default=False,
                        help='Show current KeeperAI settings')

    def get_parser(self):
        return PAMConnectionAiCommand.parser

    def execute(self, params, **kwargs):
        record_name = kwargs.get('record')
        configuration = kwargs.get('configuration')
        remove_flag = kwargs.get('remove', False)
        show_flag = kwargs.get('show', False)
        set_values = kwargs.get('set_values') or []
        unset_values = kwargs.get('unset_values') or []
        enabled = kwargs.get('enabled')
        session_terminate = kwargs.get('session_terminate')
        toggle_options_provided = enabled is not None or session_terminate is not None
        change_options_provided = bool(set_values or unset_values or toggle_options_provided)

        if remove_flag and show_flag:
            raise CommandError('', f'{bcolors.FAIL}--remove cannot be used with --show.{bcolors.ENDC}')
        if remove_flag and change_options_provided:
            raise CommandError('', f'{bcolors.FAIL}--remove cannot be used with any other option.{bcolors.ENDC}')
        if show_flag and change_options_provided:
            raise CommandError('', f'{bcolors.FAIL}--show cannot be used with --remove or any KeeperAI option.{bcolors.ENDC}')
        if not remove_flag and not show_flag and not change_options_provided:
            raise CommandError('', f'{bcolors.FAIL}Provide at least one --enabled/-e, --session-terminate/-st, '
                                   f'--set/-s, --unset/-u, --remove, or --show.{bcolors.ENDC}')

        record = RecordMixin.resolve_single_record(params, record_name)
        if record is None:
            matches = []
            for uid in params.record_cache:
                rec = vault.KeeperRecord.load(params, uid)
                if rec and rec.record_type in _PAM_CONNECTION_AI_RESOURCE_TYPES \
                        and rec.title.casefold() == record_name.casefold():
                    matches.append(rec)
            if len(matches) == 0:
                raise CommandError('', f'{bcolors.FAIL}Record "{record_name}" not found.{bcolors.ENDC}')
            if len(matches) > 1:
                raise CommandError('',
                    f'{bcolors.FAIL}Multiple records match title "{record_name}"; use UID or path.{bcolors.ENDC}')
            record = matches[0]

        if not isinstance(record, vault.TypedRecord) or \
                record.record_type not in _PAM_CONNECTION_AI_RESOURCE_TYPES:
            raise CommandError('',
                f'{bcolors.FAIL}KeeperAI settings are only supported on '
                f'{_PAM_CONNECTION_AI_RESOURCE_TYPES_LABEL} records.{bcolors.ENDC}')

        record_uid = record.record_uid
        config_uid = self._resolve_config_uid(
            params, record_uid, configuration, allow_unlinked_without_config=show_flag)

        if show_flag:
            self._do_show(params, record, record_uid, config_uid)
        elif remove_flag:
            self._do_remove(params, record_uid, config_uid)
        else:
            if toggle_options_provided:
                self._do_apply_allowed_settings(params, enabled, session_terminate, record_uid, config_uid)
            if set_values or unset_values:
                self._do_apply(params, set_values, unset_values, record_uid, config_uid)

    def _resolve_config_uid(self, params, record_uid, configuration, allow_unlinked_without_config=False):
        encrypted_session_token, encrypted_transmission_key, _ = get_keeper_tokens(params)
        config_leafs = get_dag_leafs(params, encrypted_session_token, encrypted_transmission_key, record_uid)
        config_uids = [leaf.get('value') for leaf in (config_leafs or []) if leaf.get('value')]

        if len(config_uids) == 0:
            if not configuration:
                if allow_unlinked_without_config:
                    return None
                raise CommandError('',
                    f'{bcolors.FAIL}Record is not linked to a PAM Configuration; '
                    f'specify --configuration|-c.{bcolors.ENDC}')
            config_uid = self._resolve_configuration_record(params, configuration, linked_config_uids=None)
            return config_uid

        if len(config_uids) == 1:
            config_uid = config_uids[0]
            if configuration:
                specified_uid = self._resolve_configuration_record(params, configuration, linked_config_uids=config_uids)
                if specified_uid != config_uid:
                    raise CommandError('',
                        f'{bcolors.FAIL}PAM Configuration "{configuration}" is not linked to this record.{bcolors.ENDC}')
            return config_uid

        if not configuration:
            raise CommandError('',
                f'{bcolors.FAIL}Record is linked to multiple PAM Configurations; '
                f'specify --configuration|-c.{bcolors.ENDC}')
        return self._resolve_configuration_record(params, configuration, linked_config_uids=config_uids)

    @staticmethod
    def _resolve_configuration_record(params, configuration, linked_config_uids):
        config_rec = RecordMixin.resolve_single_record(params, configuration)
        if config_rec is None:
            for uid in params.record_cache:
                if params.record_cache[uid].get('version', 0) == 6:
                    r = vault.KeeperRecord.load(params, uid)
                    if r and r.title.casefold() == configuration.casefold():
                        config_rec = r
                        break
        if config_rec is None:
            raise CommandError('',
                f'{bcolors.FAIL}PAM Configuration "{configuration}" not found.{bcolors.ENDC}')
        config_uid = config_rec.record_uid
        if linked_config_uids is not None and config_uid not in linked_config_uids:
            raise CommandError('',
                f'{bcolors.FAIL}PAM Configuration "{configuration}" is not linked to this record.{bcolors.ENDC}')
        return config_uid

    @staticmethod
    def _format_allowed_setting_state(value: str) -> str:
        if value == 'on':
            return f'{bcolors.OKBLUE}on{bcolors.ENDC}'
        if value == 'off':
            return f'{bcolors.WARNING}off{bcolors.ENDC}'
        if value == 'default':
            return f'{bcolors.OKGREEN}default{bcolors.ENDC}'
        return value or 'default'

    def _do_show(self, params, record, record_uid, config_uid):
        from .pam_import.keeper_ai_settings import (
            get_resource_keeper_ai_settings,
            is_default_keeper_ai_settings,
        )

        print(f'\nKeeperAI Settings for {bcolors.OKBLUE}{record.title}{bcolors.ENDC} ({record_uid}):')
        if config_uid is None:
            print(f'  {bcolors.WARNING}No KeeperAI settings configured '
                  f'(record is not linked to a PAM Configuration).{bcolors.ENDC}\n')
            return

        encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(params)
        tdag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, config_uid,
                         transmission_key=transmission_key)
        ai_enabled = tdag.get_resource_setting(record_uid, 'allowedSettings', 'aiEnabled')
        ai_session_terminate = tdag.get_resource_setting(record_uid, 'allowedSettings', 'aiSessionTerminate')
        print(f'  AI Threat Detection: {self._format_allowed_setting_state(ai_enabled)}')
        print(f'  AI Session Terminate on Detection: {self._format_allowed_setting_state(ai_session_terminate)}')

        settings = get_resource_keeper_ai_settings(params, record_uid, config_uid)
        if is_default_keeper_ai_settings(settings):
            print(f'\n  {bcolors.WARNING}No risk-level KeeperAI settings configured.{bcolors.ENDC}\n')
            return

        print(f'\n  Version: {settings.get("version", "unknown")}')
        risk_levels = settings.get('riskLevels', {})
        for level in ('critical', 'high', 'medium', 'low'):
            level_data = risk_levels.get(level)
            if not level_data:
                continue
            terminate = level_data.get('aiSessionTerminate', False)
            tags = level_data.get('tags', {}) if isinstance(level_data.get('tags'), dict) else {}
            allow_tags = tags.get('allow', [])
            deny_tags = tags.get('deny', []) if level != 'low' else []
            level_color = {
                'critical': bcolors.FAIL,
                'high': bcolors.WARNING,
                'medium': bcolors.OKBLUE,
                'low': bcolors.OKGREEN,
            }.get(level, bcolors.ENDC)
            print(f'\n  {level_color}{level.upper()}{bcolors.ENDC}:')
            print(f'    Terminate Session: {terminate}')
            if allow_tags:
                print('    Allow:')
                for tag_item in allow_tags:
                    tag_name = tag_item.get('tag', '') if isinstance(tag_item, dict) else str(tag_item)
                    print(f'      - {tag_name}')
            if deny_tags:
                print('    Deny:')
                for tag_item in deny_tags:
                    tag_name = tag_item.get('tag', '') if isinstance(tag_item, dict) else str(tag_item)
                    print(f'      - {tag_name}')
        print()

    def _do_apply_allowed_settings(self, params, enabled, session_terminate, record_uid, config_uid):
        encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(params)
        tdag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, config_uid,
                         transmission_key=transmission_key)

        if tdag is None or not tdag.linking_dag.has_graph:
            raise CommandError('',
                f'{bcolors.FAIL}No PAM Configuration UID set. '
                f'Specify --configuration|-c or link the record first.{bcolors.ENDC}')

        if not tdag.is_tunneling_config_set_up(record_uid):
            tdag.link_resource_to_config(record_uid)

        if not tdag.is_tunneling_config_set_up(record_uid):
            raise CommandError('',
                f'{bcolors.FAIL}Record is not set up for connections. '
                f'Use: pam connection edit {record_uid} --config <ConfigUID> --connections=on '
                f'(list configs: pam config list).{bcolors.ENDC}')

        if enabled == 'on':
            recording_types_enabled = all(
                tdag.get_resource_setting(config_uid, 'allowedSettings', setting) == 'on'
                for setting in _KEEPER_AI_REQUIRED_RECORDING_SETTINGS
            )
            if not recording_types_enabled:
                print(f'{bcolors.WARNING}All session recording types are required to enable KeeperAI.'
                      f'{bcolors.ENDC}')

        tdag.set_resource_allowed(
            resource_uid=record_uid,
            ai_enabled=enabled,
            ai_session_terminate=session_terminate,
        )

        labels = []
        if enabled is not None:
            labels.append(f'AI threat detection={enabled}')
        if session_terminate is not None:
            labels.append(f'AI session terminate={session_terminate}')
        print(f'{bcolors.OKGREEN}KeeperAI allowed settings saved ({", ".join(labels)}).{bcolors.ENDC}')

    def _do_remove(self, params, record_uid, config_uid):
        from .pam_import.keeper_ai_settings import remove_resource_keeper_ai_settings

        result = remove_resource_keeper_ai_settings(params, record_uid, config_uid)
        if result is True:
            print(f'{bcolors.OKGREEN}KeeperAI settings removed successfully.{bcolors.ENDC}')
        elif result is None:
            print(f'{bcolors.WARNING}No KeeperAI settings configured.{bcolors.ENDC}')
        else:
            raise CommandError('', f'{bcolors.FAIL}Failed to remove KeeperAI settings.{bcolors.ENDC}')

    def _do_apply(self, params, set_values, unset_values, record_uid, config_uid):
        from .pam_import.keeper_ai_settings import (
            apply_ai_setting_changes,
            dedupe_ai_cli_option_specs,
            get_resource_keeper_ai_settings,
            is_default_keeper_ai_settings,
            refresh_link_to_config_to_latest,
            refresh_meta_to_latest,
            remove_resource_keeper_ai_settings,
            set_resource_keeper_ai_settings,
        )

        set_values, set_dup_warnings = dedupe_ai_cli_option_specs(set_values, '--set/-s')
        unset_values, unset_dup_warnings = dedupe_ai_cli_option_specs(unset_values, '--unset/-u')
        for warning in set_dup_warnings + unset_dup_warnings:
            print(f'{bcolors.WARNING}Warning: {warning}{bcolors.ENDC}')

        existing = get_resource_keeper_ai_settings(
            params, record_uid, config_uid, quiet_if_missing_vertex=True)
        try:
            ai_dict, warnings = apply_ai_setting_changes(existing, set_values, unset_values, params)
        except ValueError as err:
            raise CommandError('', f'{bcolors.FAIL}{err}{bcolors.ENDC}') from err

        for warning in warnings:
            print(f'{bcolors.WARNING}Warning: {warning}{bcolors.ENDC}')

        if not ai_dict:
            # e.g. -s low.terminate=true|false when nothing is configured: defaults to {}.
            if is_default_keeper_ai_settings(existing):
                return
            result = remove_resource_keeper_ai_settings(params, record_uid, config_uid)
            if result is False:
                raise CommandError('', f'{bcolors.FAIL}Failed to remove KeeperAI settings.{bcolors.ENDC}')
            if result is None:
                print(f'{bcolors.WARNING}No KeeperAI settings configured.{bcolors.ENDC}')
            else:
                print(f'{bcolors.OKGREEN}KeeperAI settings removed successfully.{bcolors.ENDC}')
            return

        ok = set_resource_keeper_ai_settings(params, record_uid, ai_dict, config_uid)
        if not ok:
            raise CommandError('', f'{bcolors.FAIL}Failed to save KeeperAI settings.{bcolors.ENDC}')

        refresh_meta_to_latest(params, record_uid, config_uid)
        refresh_link_to_config_to_latest(params, record_uid, config_uid)
        print(f'{bcolors.OKGREEN}KeeperAI settings saved successfully.{bcolors.ENDC}')


# Clipboard data size limits offered by the Vault UI (ClipboardSettings.tsx), name -> bytes
RBI_CLIPBOARD_BUFFER_SIZES = {
    '256kb': 256 * 1024,
    '1mb': 1024 * 1024,
    '10mb': 10 * 1024 * 1024,
    '50mb': 50 * 1024 * 1024,
}


class PAMRbiEditCommand(Command):
    choices = ['on', 'off', 'default']
    parser = argparse.ArgumentParser(
        prog='pam rbi edit',
        description='Configure Remote Browser Isolation (RBI) URL, autofill, recording, and KeeperAI settings.')

    # Record and Configuration
    parser.add_argument('--record', '-r', type=str, required=True, dest='record', action='store',
                        help='The record UID or path of the RBI record (pamRemoteBrowser or pamCloudResource).')
    parser.add_argument('--configuration', '-c', required=False, dest='config', action='store',
                        help='The PAM Configuration UID or path to use for connections. '
                        'Use command `pam config list` to view available PAM Configurations.')

    # RBI and Recording Settings
    parser.add_argument('--remote-browser-isolation', '-rbi', dest='rbi', choices=choices,
                        help='Set RBI permissions')
    parser.add_argument('--connections-recording', '-cr', dest='recording', choices=choices,
                        help='Set recording connections permissions for the resource')
    parser.add_argument('--key-events', '-k', dest='key_events', choices=choices,
                        help='Toggle Key Events settings')

    # Browser Settings
    parser.add_argument('--allow-url-navigation', '-nav', dest='allow_url_navigation', choices=choices,
                        help='Allow navigation via direct URL manipulation (on/off/default)')
    parser.add_argument('--ignore-server-cert', '-isc', dest='ignore_server_cert', choices=choices,
                        help='Ignore server certificate errors (on/off/default)')
    parser.add_argument('--allow-file-uploads', '-fu', dest='allow_file_uploads', choices=choices,
                        help='Allow file uploads in RBI sessions (on/off/default)')
    parser.add_argument('--allow-file-downloads', '-fd', dest='allow_file_downloads', choices=choices,
                        help='Allow file downloads in RBI sessions (on/off/default)')
    parser.add_argument('--suppress-js-dialogs', dest='suppress_js_dialogs', choices=choices,
                        help='Suppress JavaScript dialogs in RBI sessions (on/off/default)')
    parser.add_argument('--accepted-language-codes', '--accept-language', dest='accepted_language_codes',
                        type=str,
                        help='Set accepted language codes (HTTP Accept-Language value); use "default" to unset')

    # URL Filtering
    parser.add_argument('--allowed-urls', '-au', dest='allowed_urls', action='append',
                        help='Allowed URL patterns (can specify multiple times)')
    parser.add_argument('--allowed-resource-urls', '-aru', dest='allowed_resource_urls', action='append',
                        help='Allowed resource URL patterns (can specify multiple times)')

    # Autofill Settings
    parser.add_argument('--autofill-credentials', '-a', type=str, required=False, dest='autofill', action='store',
                        help='The record UID or path of the RBI Autofill Credentials record.')
    parser.add_argument('--allow-supply-user', '-asu', dest='allow_supply_user', choices=choices,
                        help='Allow the user to supply credentials at launch (on/off/default)')
    parser.add_argument('--autofill-targets', '-at', dest='autofill_targets', action='append',
                        help='Autofill target selectors (can specify multiple times)')

    # Clipboard Settings
    parser.add_argument('--allow-copy', '-cpy', dest='allow_copy', choices=choices,
                        help='Allow copying to clipboard (on/off/default)')
    parser.add_argument('--allow-paste', '-p', dest='allow_paste', choices=choices,
                        help='Allow pasting from clipboard (on/off/default)')
    parser.add_argument('--clipboard-buffer-size', '-cbs', dest='clipboard_buffer_size', type=str.lower,
                        choices=['default'] + list(RBI_CLIPBOARD_BUFFER_SIZES),
                        help='Clipboard data size limit (256kb/1mb/10mb/50mb; default = unset)')

    # Audio Settings
    parser.add_argument('--disable-audio', '-da', dest='disable_audio', choices=choices,
                        help='Disable audio for RBI sessions (on/off/default)')
    parser.add_argument('--audio-channels', '-ac', dest='audio_channels', type=int,
                        help='Number of audio channels (e.g., 1 for mono, 2 for stereo)')
    parser.add_argument('--audio-bit-depth', '-bd', dest='audio_bit_depth', type=int, choices=[8, 16],
                        help='Audio bit depth (8 or 16)')
    parser.add_argument('--audio-sample-rate', '-sr', dest='audio_sample_rate', type=int,
                        help='Audio sample rate in Hz (e.g., 44100, 48000)')

    # Session Persistence
    parser.add_argument('--session-persistence', '-sp', dest='session_persistence',
                        choices=['none', 'user', 'resource', 'default'],
                        help='RBI session persistence (none/user/resource; default = unset)')
    parser.add_argument('--url', '-u', dest='url', type=str, action='store',
                        help='Set the target URL (rbiUrl) on the RBI record')

    # Utility
    parser.add_argument('--silent', '-s', required=False, dest='silent', action='store_true',
                        help='Silent mode - don\'t print PAM User, PAM Config etc.')

    def get_parser(self):
        return PAMRbiEditCommand.parser

    def execute(self, params, **kwargs):
        # Ensure cache is fresh to avoid stale data from concurrent nsf-record-update calls
        sync_down_preserving_nsf_keys(params)

        record_name = kwargs.get('record') or ''
        config_name = kwargs.get('config') or ''
        autofill = kwargs.get('autofill') or ''
        key_events = kwargs.get('key_events')  # on/off/default
        rbi = kwargs.get('rbi')  # on/off/default
        recording = kwargs.get('recording')  # on/off/default
        silent = kwargs.get('silent') or False
        url = kwargs.get('url')  # str or None

        # New RBI settings (Phase 1 - KC-1034)
        allow_url_navigation = kwargs.get('allow_url_navigation')  # on/off/default/None
        ignore_server_cert = kwargs.get('ignore_server_cert')  # on/off/default/None
        allow_file_uploads = kwargs.get('allow_file_uploads')  # on/off/default/None
        allow_file_downloads = kwargs.get('allow_file_downloads')  # on/off/default/None
        suppress_js_dialogs = kwargs.get('suppress_js_dialogs')  # on/off/default/None
        accepted_language_codes = kwargs.get('accepted_language_codes')  # string / default / None
        allowed_urls = kwargs.get('allowed_urls')  # list or None
        allowed_resource_urls = kwargs.get('allowed_resource_urls')  # list or None
        autofill_targets = kwargs.get('autofill_targets')  # list or None
        allow_copy = kwargs.get('allow_copy')  # on/off/default/None
        allow_paste = kwargs.get('allow_paste')  # on/off/default/None
        allow_supply_user = kwargs.get('allow_supply_user')  # on/off/default/None
        clipboard_buffer_size = kwargs.get('clipboard_buffer_size')  # 256kb/1mb/10mb/50mb/default/None
        if clipboard_buffer_size is not None:
            clipboard_buffer_size = str(clipboard_buffer_size).lower()
            if clipboard_buffer_size != 'default' and clipboard_buffer_size not in RBI_CLIPBOARD_BUFFER_SIZES:
                allowed = ', '.join(['default'] + list(RBI_CLIPBOARD_BUFFER_SIZES))
                raise CommandError('pam rbi edit', f'{bcolors.FAIL}Invalid --clipboard-buffer-size '
                                   f'"{clipboard_buffer_size}". Allowed values: {allowed}{bcolors.ENDC}')
        disable_audio = kwargs.get('disable_audio')  # on/off/default/None
        audio_channels = kwargs.get('audio_channels')  # int or None
        audio_bit_depth = kwargs.get('audio_bit_depth')  # int or None
        audio_sample_rate = kwargs.get('audio_sample_rate')  # int or None
        session_persistence = kwargs.get('session_persistence')  # none/user/resource/default/None

        if not record_name:
            raise CommandError('pam rbi edit', 'Record parameter is required.')

        # Check if any setting argument is provided
        has_new_settings = any([
            url is not None,
            allow_url_navigation is not None,
            ignore_server_cert is not None,
            allow_file_uploads is not None,
            allow_file_downloads is not None,
            suppress_js_dialogs is not None,
            accepted_language_codes is not None,
            allowed_urls is not None,
            allowed_resource_urls is not None,
            autofill_targets is not None,
            allow_copy is not None,
            allow_paste is not None,
            allow_supply_user is not None,
            clipboard_buffer_size is not None,
            disable_audio is not None,
            audio_channels is not None,
            audio_bit_depth is not None,
            audio_sample_rate is not None,
            session_persistence is not None
        ])

        if not (autofill or key_events or config_name or rbi or recording or has_new_settings):
            raise CommandError('pam rbi edit', 'At least one parameter is required. '
                               'If the record is not linked to PAM Config, -c option is required.')

        record = RecordMixin.resolve_single_record(params, record_name)
        if not record:
            raise CommandError('pam rbi edit', f'{bcolors.FAIL}Record \"{record_name}\" not found.{bcolors.ENDC}')
        if not isinstance(record, vault.TypedRecord):
            raise CommandError('pam rbi edit', f'Record \"{record_name}\" can not be edited.')

        record_uid = record.record_uid
        record_type = record.record_type
        if record_type not in ("pamRemoteBrowser", "pamCloudResource"):
            raise CommandError('pam rbi edit', f"{bcolors.FAIL}Record {record_uid} of type {record_type} "
                               "cannot be set up for RBI connections. "
                               f"RBI connection records must be of type: pamRemoteBrowser or pamCloudResource"
                               f"{bcolors.ENDC}")

        # record data (JSON) manipulations: autofill, key_events
        dirty = False
        traffic_encryption_key = record.get_typed_field('trafficEncryptionSeed')
        if not traffic_encryption_key or not traffic_encryption_key.value:
            seed = os.urandom(32)
            base64_seed = bytes_to_base64(seed)
            record_seed = vault.TypedField.new_field('trafficEncryptionSeed', base64_seed, "")
            if traffic_encryption_key:
                traffic_encryption_key.value = [base64_seed]
            else:
                record.fields.append(record_seed)
            dirty = True

        rbs_fld = record.get_typed_field('pamRemoteBrowserSettings')
        if not rbs_fld:
            rbsettings = {'connection': {'protocol': 'http', 'httpCredentialsUid': ''}}
            pam_rbsettings = vault.TypedField.new_field('pamRemoteBrowserSettings', rbsettings, '')
            record.fields.append(pam_rbsettings)
            dirty = True
        elif not rbs_fld.value:
            rbs_fld.value.append({'connection': {'protocol': 'http'}}) # type: ignore
            dirty = True

        # A pre-existing pamRemoteBrowserSettings may lack a usable "connection"
        # dict (absent, or published as ""); coerce it once so the writes below
        # (rbs_fld.value[0]["connection"][...]) don't KeyError/TypeError.
        if (isinstance(rbs_fld, vault.TypedField) and rbs_fld.value
                and isinstance(rbs_fld.value[0], dict)):
            if _coerce_settings_subdicts(rbs_fld.value[0], 'connection'):
                dirty = True

        if url is not None:
            rbi_url_fld = record.get_typed_field('rbiUrl')
            if not rbi_url_fld:
                rbi_url_fld = record.get_typed_field('url')
            target_url_values = [url] if url else []
            if rbi_url_fld:
                if rbi_url_fld.value != target_url_values:
                    rbi_url_fld.value = target_url_values
                    dirty = True
            elif url:
                record.fields.append(vault.TypedField.new_field('rbiUrl', url, ''))
                dirty = True

        if autofill:
            af_rec = RecordMixin.resolve_single_record(params, autofill)
            if not af_rec:
                raise CommandError('pam rbi edit', f'{bcolors.FAIL}Record \"{autofill}\" not found.{bcolors.ENDC}')
            if not isinstance(af_rec, vault.TypedRecord) or af_rec.version != 3 or af_rec.record_type not in ("login", "pamUser"):
                raise CommandError('pam rbi edit', f'Autofill credentials record \"{af_rec.record_uid}\" can not be linked. '
                                ' RBI autofill credential records must be of type "login" or "pamUser"')

            rbs_fld = record.get_typed_field('pamRemoteBrowserSettings')
            val1 = rbs_fld.value[0] if isinstance(rbs_fld, vault.TypedField) and rbs_fld.value else {}
            hcuid = val1.get('connection', {}).get('httpCredentialsUid') or '' if isinstance(val1, dict) else ''
            if af_rec.record_uid == hcuid:
                logging.debug(f'httpCredentialsUid={af_rec.record_uid} is already set up on record={record_uid}')
            elif rbs_fld and rbs_fld.value and isinstance(rbs_fld.value[0], dict):
                rbs_fld.value[0]["connection"]["httpCredentialsUid"] = af_rec.record_uid
                dirty = True
                if hcuid:
                    logging.debug(f'Updated existing httpCredentialsUid from: {hcuid} to: {af_rec.record_uid}')
            else:
                raise CommandError('pam rbi edit', f'{bcolors.FAIL}Failed to set httpCredentialsUid={af_rec.record_uid}{bcolors.ENDC}')

        if key_events:
            rbs_fld = record.get_typed_field('pamRemoteBrowserSettings')
            val1 = rbs_fld.value[0] if isinstance(rbs_fld, vault.TypedField) and rbs_fld.value else {}
            vcon = val1.get('connection', {}) if isinstance(val1, dict) else {}
            rik = vcon.get('recordingIncludeKeys') if isinstance(vcon, dict) else None
            if key_events == 'default':
                if rik is not None:
                    rbs_fld.value[0]["connection"].pop('recordingIncludeKeys', None)
                    dirty = True
                else:
                    logging.debug(f'recordingIncludeKeys is already set to "default" on record={record_uid}')
            elif key_events == 'on':
                if value_to_boolean(key_events) != value_to_boolean(rik):
                    rbs_fld.value[0]["connection"]["recordingIncludeKeys"] = True
                    dirty = True
                else:
                    logging.debug(f'recordingIncludeKeys is already enabled on record={record_uid}')
            elif key_events == 'off':
                if value_to_boolean(key_events) != value_to_boolean(rik):
                    rbs_fld.value[0]["connection"]["recordingIncludeKeys"] = False
                    dirty = True
                else:
                    logging.debug(f'recordingIncludeKeys is already disabled on record={record_uid}')
            else:
                logging.debug(f'Unexpected value for --key-events {key_events} (ignored)')

        # Handle new RBI settings (KC-1034)
        # Helper function to update connection settings with on/off/default pattern
        def update_connection_toggle(field_name, setting_value, invert=False):
            """Update a connection field using on/off/default pattern.

            Args:
                field_name: The field name in the connection dict
                setting_value: 'on', 'off', or 'default'
                invert: If True, 'on' sets False and 'off' sets True (for disableCopy/disablePaste)
            """
            nonlocal dirty
            rbs_fld = record.get_typed_field('pamRemoteBrowserSettings')
            if rbs_fld and rbs_fld.value and isinstance(rbs_fld.value[0], dict):
                connection = rbs_fld.value[0].get('connection', {})
                current_value = connection.get(field_name)

                if setting_value == 'default':
                    if current_value is not None:
                        rbs_fld.value[0]['connection'].pop(field_name, None)
                        dirty = True
                        logging.debug(f'Removed {field_name} (set to default) on record={record_uid}')
                    else:
                        logging.debug(f'{field_name} is already set to default on record={record_uid}')
                elif setting_value == 'on':
                    target_value = False if invert else True
                    if current_value != target_value:
                        rbs_fld.value[0]['connection'][field_name] = target_value
                        dirty = True
                        logging.debug(f'Set {field_name}={target_value} on record={record_uid}')
                    else:
                        logging.debug(f'{field_name} is already set to {target_value} on record={record_uid}')
                elif setting_value == 'off':
                    target_value = True if invert else False
                    if current_value != target_value:
                        rbs_fld.value[0]['connection'][field_name] = target_value
                        dirty = True
                        logging.debug(f'Set {field_name}={target_value} on record={record_uid}')
                    else:
                        logging.debug(f'{field_name} is already set to {target_value} on record={record_uid}')
                else:
                    logging.debug(f'Unexpected value for {field_name}: {setting_value} (ignored)')

        # Helper function for multi-value string fields
        def update_connection_string(field_name, values):
            nonlocal dirty
            rbs_fld = record.get_typed_field('pamRemoteBrowserSettings')
            if rbs_fld and rbs_fld.value and isinstance(rbs_fld.value[0], dict):
                connection = rbs_fld.value[0].get('connection', {})
                new_value = '\n'.join(values) if values else ''
                if connection.get(field_name) != new_value:
                    rbs_fld.value[0]['connection'][field_name] = new_value
                    dirty = True
                    logging.debug(f'Set {field_name}={new_value!r} on record={record_uid}')
                else:
                    logging.debug(f'{field_name} is already set to {new_value!r} on record={record_uid}')

        # Text inputs that may be reset to the Gateway/Vault default.
        def update_connection_text(field_name, value):
            nonlocal dirty
            rbs_fld = record.get_typed_field('pamRemoteBrowserSettings')
            if rbs_fld and rbs_fld.value and isinstance(rbs_fld.value[0], dict):
                _coerce_settings_subdicts(rbs_fld.value[0], 'connection')
                connection = rbs_fld.value[0]['connection']
                normalized = value.strip()
                if not normalized or normalized.lower() == 'default':
                    if field_name in connection:
                        connection.pop(field_name, None)
                        dirty = True
                        logging.debug(f'Removed {field_name} (set to default) on record={record_uid}')
                    else:
                        logging.debug(f'{field_name} is already unset on record={record_uid}')
                elif connection.get(field_name) != normalized:
                    connection[field_name] = normalized
                    dirty = True
                    logging.debug(f'Set {field_name}={normalized!r} on record={record_uid}')
                else:
                    logging.debug(f'{field_name} is already set to {normalized!r} on record={record_uid}')

        # Helper function for integer fields
        def update_connection_int(field_name, value):
            nonlocal dirty
            rbs_fld = record.get_typed_field('pamRemoteBrowserSettings')
            if rbs_fld and rbs_fld.value and isinstance(rbs_fld.value[0], dict):
                connection = rbs_fld.value[0].get('connection', {})
                if connection.get(field_name) != value:
                    rbs_fld.value[0]['connection'][field_name] = value
                    dirty = True
                    logging.debug(f'Set {field_name}={value} on record={record_uid}')
                else:
                    logging.debug(f'{field_name} is already set to {value} on record={record_uid}')

        # Helper for enum string fields (e.g. sessionPersistence): set a literal value,
        # or remove the key on 'default' so the gateway/vault applies its own default.
        # Coerces 'connection' to a dict locally (idempotent) so this is safe even if
        # 'connection' is missing/null/"" — no dependency on the earlier coercion. Removal
        # keys on presence, so a present-but-null value is cleared too.
        def update_connection_choice(field_name, value):
            nonlocal dirty
            rbs_fld = record.get_typed_field('pamRemoteBrowserSettings')
            if rbs_fld and rbs_fld.value and isinstance(rbs_fld.value[0], dict):
                _coerce_settings_subdicts(rbs_fld.value[0], 'connection')
                connection = rbs_fld.value[0]['connection']
                if value == 'default':
                    if field_name in connection:
                        connection.pop(field_name, None)
                        dirty = True
                        logging.debug(f'Removed {field_name} (set to default) on record={record_uid}')
                    else:
                        logging.debug(f'{field_name} is already unset on record={record_uid}')
                elif connection.get(field_name) != value:
                    connection[field_name] = value
                    dirty = True
                    logging.debug(f'Set {field_name}={value} on record={record_uid}')
                else:
                    logging.debug(f'{field_name} is already set to {value} on record={record_uid}')

        # Browser Settings - allowUrlManipulation (on/off/default)
        if allow_url_navigation:
            update_connection_toggle('allowUrlManipulation', allow_url_navigation)

        # Browser Settings - ignoreInitialSslCert (on/off/default)
        if ignore_server_cert:
            update_connection_toggle('ignoreInitialSslCert', ignore_server_cert)

        # Browser Settings - allowFileUploads (on/off/default)
        if allow_file_uploads:
            update_connection_toggle('allowFileUploads', allow_file_uploads)

        # Browser Settings - allowFileDownloads (on/off/default)
        if allow_file_downloads:
            update_connection_toggle('allowFileDownloads', allow_file_downloads)

        # Suppress JavaScript dialogs - suppressJsDialogs (on/off/default)
        if suppress_js_dialogs:
            update_connection_toggle('suppressJsDialogs', suppress_js_dialogs)

        # Accepted language codes - acceptLanguage (default/empty removes the override)
        if accepted_language_codes is not None:
            update_connection_text('acceptLanguage', accepted_language_codes)

        # URL Filtering - allowedUrlPatterns (multi-value, joined with newlines)
        if allowed_urls is not None:
            update_connection_string('allowedUrlPatterns', allowed_urls)

        # URL Filtering - allowedResourceUrlPatterns (multi-value, joined with newlines)
        if allowed_resource_urls is not None:
            update_connection_string('allowedResourceUrlPatterns', allowed_resource_urls)

        # Autofill Targets - autofillConfiguration (multi-value, joined with newlines)
        if autofill_targets is not None:
            update_connection_string('autofillConfiguration', autofill_targets)

        # Clipboard Settings - disableCopy (inverted: on -> disableCopy=False, off -> disableCopy=True)
        if allow_copy:
            update_connection_toggle('disableCopy', allow_copy, invert=True)

        # Clipboard Settings - disablePaste (inverted: on -> disablePaste=False, off -> disablePaste=True)
        if allow_paste:
            update_connection_toggle('disablePaste', allow_paste, invert=True)

        # Clipboard Settings - clipboardBufferSize (stored in bytes; default removes the key)
        if clipboard_buffer_size == 'default':
            update_connection_choice('clipboardBufferSize', 'default')
        elif clipboard_buffer_size:
            update_connection_int('clipboardBufferSize', RBI_CLIPBOARD_BUFFER_SIZES[clipboard_buffer_size])

        # Autofill Settings - allowSupplyUser (on/off/default)
        if allow_supply_user:
            update_connection_toggle('allowSupplyUser', allow_supply_user)

        # Audio Settings - disableAudio (on -> disableAudio=True, off -> disableAudio=False)
        if disable_audio:
            update_connection_toggle('disableAudio', disable_audio)

        # Audio Settings - audioChannels (integer) - same location as disableAudio (inside connection)
        if audio_channels is not None:
            update_connection_int('audioChannels', audio_channels)

        # Audio Settings - audioBps (integer)
        if audio_bit_depth is not None:
            update_connection_int('audioBps', audio_bit_depth)

        # Audio Settings - audioSampleRate (integer)
        if audio_sample_rate is not None:
            update_connection_int('audioSampleRate', audio_sample_rate)

        # Session Persistence - sessionPersistence (none/user/resource; default removes)
        if session_persistence:
            update_connection_choice('sessionPersistence', session_persistence)

        if dirty:
            was_nsf = update_pam_record(params, record, command='pam rbi edit')
            record = reload_pam_record_if_nsf_updated(params, record, record_uid, was_nsf)

            traffic_encryption_key = record.get_typed_field('trafficEncryptionSeed')
            if not traffic_encryption_key:
                raise CommandError('', f"{bcolors.FAIL}Unable to add Seed to record {record_uid}. "
                                f"Please make sure you have edit rights to record {record_uid} {bcolors.ENDC}")

        # DAG manipulation options: config, rbi/connections, recording
        dirty = False
        if not (config_name or rbi or recording):
            return

        # resolve PAM Config
        encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(params)
        existing_config_uid = get_config_uid(params, encrypted_session_token, encrypted_transmission_key, record_uid)
        existing_config_uid = str(existing_config_uid) if existing_config_uid else ''

        # config parameter is optional and may be (auto)resolved from RBI record
        cfg_rec = None
        if config_name:
            cfg_rec = RecordMixin.resolve_single_record(params, config_name)
            msg = ("not found" if cfg_rec is None else "not the right type"
                   if not isinstance(cfg_rec, vault.TypedRecord) or cfg_rec.version != 6 else "")
            if msg:
                logging.warning(f'{bcolors.FAIL}PAM Config record "{config_name}" {msg} {bcolors.ENDC}')
                cfg_rec = None
        if not cfg_rec:
            logging.debug(f"PAM Config - using config from record {record_uid}")
            cfg_rec = RecordMixin.resolve_single_record(params, existing_config_uid)
            msg = ("not found" if cfg_rec is None else "not the right type"
                   if not isinstance(cfg_rec, vault.TypedRecord) or cfg_rec.version != 6 else "")
            if msg:
                logging.warning(f'{bcolors.FAIL}PAM Config record "{existing_config_uid}" {msg} {bcolors.ENDC}')
                cfg_rec = None

        config_uid = cfg_rec.record_uid if cfg_rec else None
        if not config_uid:
            raise CommandError('pam rbi edit', f'{bcolors.FAIL}PAM Config record not found.{bcolors.ENDC}')

        tdag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, config_uid,
                         transmission_key=transmission_key)
        if tdag is None or not tdag.linking_dag.has_graph:
            raise CommandError('', f"{bcolors.FAIL}No valid PAM Configuration UID set. "
                               "This must be set or supplied for connections to work. "
                               "The ConfigUID can be found by running "
                               f"{bcolors.OKBLUE}'pam config list'{bcolors.ENDC}")

        if config_uid:
            if existing_config_uid and existing_config_uid != config_uid:
                old_dag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, existing_config_uid,
                                    transmission_key=transmission_key)
                old_dag.remove_from_dag(record_uid)
                logging.debug(f'Updated existing PAM Config UID from: {existing_config_uid} to: {config_uid}')
            tdag.link_resource_to_config(record_uid)

        # connections=on needed alongside remoteBrowserIsolation=on in PAM Config for RBI to work
        cfg_con_state = tdag.get_resource_setting(config_uid, 'allowedSettings', 'connections')
        cfg_rbi_state = tdag.get_resource_setting(config_uid, 'allowedSettings', 'remoteBrowserIsolation')
        cfg_rec_state = tdag.get_resource_setting(config_uid, 'allowedSettings', 'sessionRecording')
        if cfg_con_state != 'on' or cfg_rbi_state != 'on' or cfg_rec_state != 'on':
            if not silent:
                tdag.print_tunneling_config(config_uid, None)
            command = f"{bcolors.OKBLUE}'pam connection edit {config_uid}"
            command += ' --connections=on' if cfg_con_state != 'on' else ''
            command += ' --remote-browser-isolation=on' if cfg_rbi_state != 'on' else ''
            command += ' --connections-recording=on' if cfg_rec_state != 'on' else ''
            print(f"{bcolors.FAIL}Some settings may be denied by PAM Configuration: {config_uid} "
                  f" [ --connections={cfg_con_state} --remote-browser-isolation={cfg_rbi_state} "
                  f" --connections-recording={cfg_rec_state} ] "
                  f"To enable these settings for the configuration run\n"
                  f"{command}'{bcolors.ENDC}")

        if not tdag.is_tunneling_config_set_up(record_uid):
            tdag.link_resource_to_config(record_uid)

        if not tdag.is_tunneling_config_set_up(record_uid):
            print(f"{bcolors.FAIL}No PAM Configuration UID set. This must be set for connections to work. "
                f"This can be done by running {bcolors.OKBLUE}"
                f"'pam connection edit {record_uid} --config [ConfigUID] --enable-connections' "
                f"{bcolors.FAIL}The ConfigUID can be found by running {bcolors.OKBLUE}'pam config list'{bcolors.ENDC}")
            return

        con_val, rec_val = None, None
        rec_con_state = tdag.get_resource_setting(record_uid, 'allowedSettings', 'connections')
        rec_rec_state = tdag.get_resource_setting(record_uid, 'allowedSettings', 'sessionRecording')
        if (rbi is not None and rbi != rec_con_state) or (recording is not None and recording != rec_rec_state):
            con_val = rbi if rbi != rec_con_state else None
            rec_val = recording if recording != rec_rec_state else None
            dirty = True

        allowed_settings_name = "allowedSettings"
        # NB! Currently for remoteBrowserIsolation to work rec needs only "allowedSettings": {"connections": true}
        # allowed_settings_name = "pamRemoteBrowserSettings"
        # if rbi and rbi != tdag.get_resource_setting(record_uid, 'pamRemoteBrowserSettings', 'remoteBrowserIsolation'):
        #     dirty = True

        if dirty:
            tdag.set_resource_allowed(resource_uid=record_uid,
                                    allowed_settings_name=allowed_settings_name,
                                    connections=con_val,
                                    session_recording=rec_val)
        # if not kwargs.get("silent", False):
        #     tdag.print_tunneling_config(record_uid, record.get_typed_field('pamRemoteBrowserSettings'), config_uid)
        # Final sync ensures NSF record updates are fully propagated. (First sync occurs within
        # update_pam_record for NSF updates; this is a belt-and-suspenders safety flush.)
        sync_down_preserving_nsf_keys(params)

class PAMSplitCommand(Command):
    pam_cmd_parser = argparse.ArgumentParser(
        prog='pam split',
        description='Split embedded credentials from a legacy PAM Machine record into a separate PAM User record.')
    pam_cmd_parser.add_argument('pam_machine_record', type=str, action='store',
                                help='The record UID or title of the legacy PAM Machine '
                                'record with built-in PAM User credentials.')
    pam_cmd_parser.add_argument('--configuration', '-c', required=False, dest='pam_config', action='store',
                                help='The PAM Configuration Name or UID - If the legacy record was configured '
                                     'for rotation this command will try to autodetect PAM Configuration settings '
                                     'otherwise you\'ll be prompted to provide the PAM Config.')
    pam_cmd_parser.add_argument('--folder', '-f', required=False, dest='pam_user_folder', action='store',
                                help='The folder where to store the new PAM User record - '
                                     'folder names/paths are case sensitive!'
                                     '(if skipped - PAM User will be created into the '
                                     'same folder as PAM Machine)')

    def get_parser(self):
        return PAMSplitCommand.pam_cmd_parser

    def execute(self, params, **kwargs):
        # Parse command params
        pam_config = kwargs.get('pam_config', '')  # PAM Configuration Name or UID
        folder = kwargs.get('pam_user_folder', '')  # destination folder
        record_uid = kwargs.get('pam_machine_record', '')  # existing record UID

        record_uid = resolve_record(params, record_uid) or record_uid
        record = vault.KeeperRecord.load(params, record_uid)
        if not record:
            raise CommandError('', f"{bcolors.FAIL}Record {record_uid} not found.{bcolors.ENDC}")
        if not isinstance(record, vault.TypedRecord) or record.record_type != "pamMachine":
            raise CommandError('', f"{bcolors.FAIL}Record {record_uid} is not of the expected type 'pamMachine'.{bcolors.ENDC}")

        pam_config_uid = resolve_pam_config(params, record_uid, pam_config)
        if not pam_config_uid:
            print(f"{bcolors.FAIL}Please provide a valid PAM Configuration.{bcolors.ENDC}")
            return

        folder_uid = ''
        if folder:
            from .pam.vault_target import resolve_pam_folder_uid
            folder_uid = resolve_pam_folder_uid(params, folder, allow_legacy_user=True) or resolve_folder(params, folder)
        if folder and not folder_uid:
            print(f"{bcolors.WARNING}Unable to find destination folder '{folder}' "
                  "(Note: folder names/paths are case sensitive) "
                  "- PAM User record will be stored into same folder "
                  f"as the originating PAM Machine record.{bcolors.ENDC}")

        flogin = record.get_typed_field('login')
        vlogin = flogin.get_default_value(str) if flogin else ''
        fpass = record.get_typed_field('password')
        vpass = fpass.get_default_value(str) if fpass else ''
        fpkey = record.get_typed_field('secret')
        vpkey = fpkey.get_default_value(str) if fpkey else ''
        if not(vlogin or vpass or vpkey):
            if not(flogin or fpass or fpkey):
                print(f"{bcolors.WARNING}Record {record_uid} is already in the new format.{bcolors.ENDC}")
            else:
                # No values present - just drop the old fields and add new ones,
                # thus converting the record to the new pamMachine format
                # NB! If the record was edited - newer clients moved these to custom fields
                if flogin:
                    remove_field(record, flogin)
                if fpass:
                    remove_field(record, fpass)
                if fpkey:
                    remove_field(record, fpkey)

                if not record.get_typed_field('trafficEncryptionSeed'):
                    record_seed = vault.TypedField.new_field('trafficEncryptionSeed', "", "")
                    record.fields.append(record_seed)
                if not record.get_typed_field('pamSettings'):
                    pam_settings = vault.TypedField.new_field('pamSettings', "", "")
                    record.fields.append(pam_settings)

                was_nsf = update_pam_record(params, record, command='pam-split')
                record = reload_pam_record_if_nsf_updated(params, record, record_uid, was_nsf)

                print(f"{bcolors.WARNING}Record {record_uid} has no data to split and "
                    "was converted to the new format. Remember to manually add "
                    f"Administrative Credentials later.{bcolors.ENDC}")
            return
        elif not vlogin or not(vpass or vpkey):
            print(f"{bcolors.WARNING}Record {record_uid} has incomplete user data "
                  "but splitting anyway. Remember to manually update linked "
                  f"Administrative Credentials record later.{bcolors.ENDC}")

        # Create new pamUser record
        user_rec = vault.KeeperRecord.create(params, 'pamUser')
        user_rec.type_name = 'pamUser'
        user_rec.title = str(record.title) + ' Admin User'
        if flogin:
            field = user_rec.get_typed_field('login')
            field.value = flogin.value
        if fpass:
            field = user_rec.get_typed_field('password')
            field.value = fpass.value
        if fpkey:
            field = user_rec.get_typed_field('secret')
            field.value = fpkey.value

        if not folder_uid:  # use the folder of the PAM Machine record
            folders = list(find_folders(params, record.record_uid))
            uniq_items = len(set(folders))
            if uniq_items < 1:
                print(f"{bcolors.WARNING}The new record will be created in root folder.{bcolors.ENDC}")
            elif uniq_items > 1:
                print(f"{bcolors.FAIL}Record '{record.record_uid}' is probably "
                      "a linked record with copies/links across multiple folders "
                      f"and PAM User record will be created in folder '{folders[0]}'.{bcolors.ENDC}")
            folder_uid = folders[0] if folders else ''  # '' means root folder

        from .pam.vault_target import create_record_in_folder
        create_record_in_folder(params, user_rec, folder_uid, command='pam-split')
        pam_user_uid = params.environment_variables.get(LAST_RECORD_UID, '')
        api.sync_down(params)

        if flogin:
            remove_field(record, flogin)
        if fpass:
            remove_field(record, fpass)
        if fpkey:
            remove_field(record, fpkey)

        if not record.get_typed_field('trafficEncryptionSeed'):
            record_seed = vault.TypedField.new_field('trafficEncryptionSeed', "", "")
            record.fields.append(record_seed)
        if not record.get_typed_field('pamSettings'):
            pam_settings = vault.TypedField.new_field('pamSettings', "", "")
            record.fields.append(pam_settings)

        was_nsf = update_pam_record(params, record, command='pam-split')
        record = reload_pam_record_if_nsf_updated(params, record, record_uid, was_nsf)

        if pam_config_uid:
            encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(params)
            tdag = TunnelDAG(params, encrypted_session_token, encrypted_transmission_key, pam_config_uid, True,
                             transmission_key=transmission_key)
            tdag.link_resource_to_config(record_uid)
            tdag.link_user_to_resource(pam_user_uid, record_uid, True, True)

        print(f"PAM Machine record {record_uid} user credentials were split into "
              f"a new PAM User record {pam_user_uid}")
