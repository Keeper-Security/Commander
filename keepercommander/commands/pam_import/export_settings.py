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

"""Vault -> import JSON conversion for ``pam project export``. Pure functions, no I/O.

``pam project import`` reads snake_case keys (``allow_supply_host``, ``recording_include_keys``,
``clipboard_buffer_size: "10mb"``) and writes camelCase ones into the vault record (``allowSupplyHost``,
``recordingIncludeKeys``, ``clipboardBufferSize: 10485760``). Export has to run that translation backwards, or the
re-import silently ignores most of the settings. The naming tables of ``update_schema`` (the forward direction, used by
``pam project update``) are inverted here instead of being copied, so a new import key only needs a row there.

Where each part of ``pam_settings`` lives in the vault:

* ``pam_settings.allow_supply_host`` / ``port_forward`` / ``connection``: record field ``pamSettings``
  (``pamRemoteBrowserSettings`` for a remote browser, which only has ``connection``);
* ``pam_settings.options`` flags: the ``meta`` DATA edge of the resource in the PAM graph (``allowedSettings.*``);
* ``pam_settings.options.jit_settings``: the ``jit_settings`` DATA edge (+ ``meta.defaultElevationTime`` and the
  ``domain`` LINK edge to a pamDirectory);
* ``pam_settings.options.ai_settings``: the ``ai_settings`` DATA edge;
* ``pam_settings.options.workflow``: the Router API.
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import update_schema as us
from .base import CLIPBOARD_BUFFER_SIZES
from .update_compare import _DAY_TOKEN, _hhmm_text, _team_key, ai_projection
from .update_diff import JIT_RAW_TO_DAG

TitleOf = Callable[[str], str]

# raw keys the loaders still accept but that only alias another key (the inverse must pick the real one)
_LEGACY_RAW_KEYS = frozenset({'disable_dynamic_resizing'})

_BYTES_TO_CLIPBOARD_NAME = {size: name for name, size in CLIPBOARD_BUFFER_SIZES.items()}

# smallest / largest "Expire privilege after" the import accepts (jit_utils.parse_elevation_expiry)
_MIN_ELEVATION_MS = 5 * 60 * 1000
_MAX_ELEVATION_MS = 365 * 24 * 60 * 60 * 1000

_inverse_cache: Dict[str, Tuple[Dict[str, str], Dict[str, str]]] = {}

_PORT_FORWARD_INVERSE: Dict[str, str] = {
    us.port_forward_output_key(raw): raw for raw in us.PORT_FORWARD_KEYS
}
_SFTP_INVERSE: Dict[str, str] = {
    us.sftp_output_key(raw): raw for raw in us.SFTP_KEYS
}


# --------------------------------------------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------------------------------------------

def format_duration_ms(ms: Any) -> str:
    """Milliseconds as the shortest ``<n>d`` / ``<n>h`` / ``<n>m`` text the import accepts ('' for <= 0 / invalid)."""
    if isinstance(ms, str) and ms.strip().isdigit():
        ms = int(ms)      # protobuf JSON writes int64 (accessLength, escalationAfterMs) as a string
    if isinstance(ms, bool) or not isinstance(ms, (int, float)) or ms <= 0:
        return ''
    minutes = int(ms // 60000)
    if minutes <= 0:
        return ''
    if minutes % 1440 == 0:
        return f'{minutes // 1440}d'
    if minutes % 60 == 0:
        return f'{minutes // 60}h'
    return f'{minutes}m'


def _inverse_connection_keys(protocol: str) -> Tuple[Dict[str, str], Dict[str, str]]:
    """({canonical vault key: import key}, {Web Vault alias key: import key}) for a protocol."""
    protocol = (protocol or '').lower()
    cached = _inverse_cache.get(protocol)
    if cached is not None:
        return cached
    canonical: Dict[str, str] = {}
    for raw in sorted(us.CONNECTION_KEYS):
        if raw in _LEGACY_RAW_KEYS:
            continue
        canonical.setdefault(us.connection_output_key(raw, protocol), raw)
    # keys the Web Vault writes under another name than the import: accepted as fallback, never preferred
    aliases: Dict[str, str] = {}
    for import_key, vault_key in us.VAULT_ALIASES.items():
        if import_key in canonical and vault_key not in canonical:
            aliases.setdefault(vault_key, canonical[import_key])
    pair = (canonical, aliases)
    _inverse_cache[protocol] = pair
    return pair


def _import_value(raw_key: str, value: Any) -> Any:
    """The value the import JSON should carry for a stored one (None = leave the key out)."""
    if value is None:
        return None
    if raw_key == 'clipboard_buffer_size':
        # stored as bytes; the import takes the name (and the byte count too, but the name is what the Vault shows)
        return _BYTES_TO_CLIPBOARD_NAME.get(value) if isinstance(value, int) and not isinstance(value, bool) else None
    return value


def _put_import_value(out: Dict[str, Any], raw_key: str, value: Any) -> None:
    converted = _import_value(raw_key, value)
    if converted is not None and raw_key not in out:
        out[raw_key] = converted


# --------------------------------------------------------------------------------------------------------------
# pamSettings / pamRemoteBrowserSettings
# --------------------------------------------------------------------------------------------------------------

def sftp_to_import(sftp: Any, title_of: TitleOf) -> Dict[str, Any]:
    if not isinstance(sftp, dict):
        return {}
    out: Dict[str, Any] = {}
    for key, value in sftp.items():
        if value is None or value == '':
            continue
        if key == 'sftpResourceUid':
            title = title_of(value) if isinstance(value, str) else ''
            if title:
                out['sftp_resource'] = title
        elif key == 'sftpUserUid':
            title = title_of(value) if isinstance(value, str) else ''
            if title:
                out['sftp_user_credentials'] = title
        elif key in _SFTP_INVERSE:
            out[_SFTP_INVERSE[key]] = value
        elif key in us.SFTP_KEYS or key in us.SFTP_REFS:
            out[key] = value
        else:
            logging.debug('Export: sftp key "%s" is not an import key (skipped)', key)
    return out


def connection_to_import(conn: Any, title_of: TitleOf) -> Dict[str, Any]:
    """The vault ``connection`` object as an import ``pam_settings.connection``."""
    if not isinstance(conn, dict):
        return {}
    protocol = str(conn.get('protocol') or '').lower()
    canonical, aliases = _inverse_connection_keys(protocol)
    out: Dict[str, Any] = {}
    alias_fallbacks: List[Tuple[str, Any]] = []

    for key, value in conn.items():
        if value is None:
            continue
        if key == 'protocol':
            out['protocol'] = value
        elif key == 'userRecords':
            continue   # the credentials are resolved to titles by the caller (administrative / launch)
        elif key == 'httpCredentialsUid':
            title = title_of(value) if isinstance(value, str) else ''
            if title:
                out['autofill_credentials'] = title
        elif key == 'sftp':
            sftp = sftp_to_import(value, title_of)
            if sftp:
                out['sftp'] = sftp
        elif key == 'rbiSettings' and isinstance(value, dict):
            for sub_key, sub_value in value.items():
                raw = canonical.get(f'rbiSettings.{sub_key}')
                if raw:
                    _put_import_value(out, raw, sub_value)
        elif key in canonical:
            _put_import_value(out, canonical[key], value)
        elif key in us.CONNECTION_KEYS or key in us.CONNECTION_REFS:
            _put_import_value(out, key, value)    # already an import key (administrative_credentials, launch_credentials ...)
        elif key in aliases:
            alias_fallbacks.append((aliases[key], value))
        else:
            logging.debug('Export: connection key "%s" is not an import key (skipped)', key)

    for raw_key, value in alias_fallbacks:
        _put_import_value(out, raw_key, value)
    return out


def port_forward_to_import(port_forward: Any) -> Dict[str, Any]:
    if not isinstance(port_forward, dict):
        return {}
    out: Dict[str, Any] = {}
    for key, value in port_forward.items():
        if value is None or value == '':
            continue
        if key in _PORT_FORWARD_INVERSE:
            out[_PORT_FORWARD_INVERSE[key]] = value
        elif key in us.PORT_FORWARD_KEYS:
            out[key] = value
        else:
            logging.debug('Export: port_forward key "%s" is not an import key (skipped)', key)
    return out


def pam_settings_to_import(settings: Any, title_of: TitleOf, is_rbi: bool = False) -> Dict[str, Any]:
    """Vault ``pamSettings`` / ``pamRemoteBrowserSettings`` -> import ``pam_settings`` (without ``options``)."""
    if not isinstance(settings, dict):
        return {}
    out: Dict[str, Any] = {}
    if not is_rbi:
        supply = settings.get('allowSupplyHost', settings.get('allow_supply_host'))
        if isinstance(supply, bool):
            out['allow_supply_host'] = supply
        port_forward = port_forward_to_import(settings.get('portForward', settings.get('port_forward')))
        if port_forward:
            out['port_forward'] = port_forward
    connection = connection_to_import(settings.get('connection'), title_of)
    if connection:
        out['connection'] = connection
    return out


# --------------------------------------------------------------------------------------------------------------
# pam_settings.options (graph: meta / jit_settings / ai_settings)
# --------------------------------------------------------------------------------------------------------------

def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def option_flags_from_meta(meta: Any, is_rbi: bool = False) -> Dict[str, str]:
    """``on`` / ``off`` option flags the resource ``meta`` edge carries (a flag that was never set is left out)."""
    meta = _dict(meta)
    out: Dict[str, str] = {}
    for flag, (meta_key, _note) in us.OPTION_FLAGS.items():
        if flag == 'update_services':
            inverted = meta.get('no_update_services')
            if isinstance(inverted, bool) and not is_rbi:
                out[flag] = 'off' if inverted else 'on'    # stored inverted (no_update_services)
            continue
        node: Any = meta
        for part in meta_key.split('.'):
            node = node.get(part) if isinstance(node, dict) else None
        if isinstance(node, bool):
            out[flag] = 'on' if node else 'off'
    return out


def jit_to_import(blob: Any, meta: Any = None, directory_title: str = '') -> Dict[str, Any]:
    """``jit_settings`` of the import from the stored blob; {} when the resource has no JIT configured."""
    blob = _dict(blob)
    out: Dict[str, Any] = {}
    for dag_key, raw_key in ((v, k) for k, v in JIT_RAW_TO_DAG.items()):
        value = blob.get(dag_key)
        if isinstance(value, bool):
            out[raw_key] = value
        elif isinstance(value, str) and value.strip():
            out[raw_key] = value.strip()
    if directory_title:
        out['pam_directory_record'] = directory_title

    elevation_on = bool(blob.get('elevate') or blob.get('useIDPElevation'))
    expiry = _dict(meta).get('defaultElevationTime')
    if (elevation_on and isinstance(expiry, (int, float)) and not isinstance(expiry, bool)
            and _MIN_ELEVATION_MS <= expiry <= _MAX_ELEVATION_MS):
        out['default_elevation_time'] = format_duration_ms(expiry)

    # "elevation_method" is always stored (default "group"): on its own it is not a configured JIT
    meaningful = any(v for k, v in out.items() if k != 'elevation_method')
    return out if meaningful else {}


def ai_to_import(blob: Any) -> Dict[str, Any]:
    """``ai_settings`` of the import from the stored blob; {} without any usable risk level."""
    risk_levels: Dict[str, Any] = {}
    for level, data in ai_projection(blob if isinstance(blob, dict) else None).items():
        level_out: Dict[str, Any] = {}
        if data.get('terminate') is not None:
            level_out['ai_session_terminate'] = bool(data['terminate'])
        activities: Dict[str, Any] = {}
        for kind in ('allow', 'deny'):
            tags = [{'tag': tag} for tag in data.get(kind) or [] if tag]
            if tags:
                activities[kind] = tags
        if activities:
            level_out['activities'] = activities
        if level_out:
            risk_levels[level] = level_out
    return {'risk_levels': risk_levels} if risk_levels else {}


def options_from_graph(graph: Any, uid: str, is_rbi: bool, title_of: TitleOf) -> Dict[str, Any]:
    """The ``pam_settings.options`` of one resource, read from the PAM graph state (``vault_reader.GraphState``).

    Also returns ``rotate_creds_on_session_termination`` under the key ``'_rotate_on_termination'`` when set, because
    the import reads that flag from ``pam_settings.connection``; the caller moves it there.
    """
    if graph is None:
        return {}
    meta = graph.data(uid, 'meta')
    options: Dict[str, Any] = dict(option_flags_from_meta(meta, is_rbi))
    if not is_rbi:
        directory_title = ''
        for edge in graph.edges_of_type(uid, 'link'):
            if edge.tail == uid and edge.path == 'domain':
                directory_title = title_of(edge.head) or ''
                break
        jit = jit_to_import(graph.data(uid, 'jit_settings'), meta, directory_title)
        if jit:
            options['jit_settings'] = jit
        if isinstance(meta, dict) and meta.get('rotateOnTermination') is True:
            options['_rotate_on_termination'] = True
    ai = ai_to_import(graph.data(uid, 'ai_settings'))
    if ai:
        options['ai_settings'] = ai
    return options


# --------------------------------------------------------------------------------------------------------------
# workflow (Router API)
# --------------------------------------------------------------------------------------------------------------

def workflow_to_import(
    config: Any,
    warn: Optional[Callable[[str], None]] = None,
    user_email_of: Optional[Callable[[Any], Optional[str]]] = None,
) -> Dict[str, Any]:
    """``workflow`` of the import from ``read_workflow_config``; {} when there is none or it is trivial.

    "Trivial" is the import's own rule: with none of approvals_needed > 0, checkout_needed, require_mfa,
    start_access_on_approval, allowed days or time ranges the import ignores the section.
    """
    if not isinstance(config, dict):
        return {}
    warn = warn or (lambda message: None)
    params = _dict(config.get('parameters'))
    allowed = _dict(params.get('allowedTimes'))

    out: Dict[str, Any] = {}
    approvals = int(params.get('approvalsNeeded') or 0)
    if approvals:
        out['approvals_needed'] = approvals
    for raw_key, stored_key in (('checkout_needed', 'checkoutNeeded'),
                                ('start_access_on_approval', 'startAccessOnApproval'),
                                ('require_reason', 'requireReason'), ('require_ticket', 'requireTicket'),
                                ('require_mfa', 'requireMFA')):
        if params.get(stored_key):
            out[raw_key] = True
    duration = format_duration_ms(params.get('accessLength'))
    if duration:
        out['access_duration'] = duration

    days = [_DAY_TOKEN[d] for d in allowed.get('allowedDays') or [] if d in _DAY_TOKEN]
    ranges = [{'start': _hhmm_text(r.get('startTime') or 0), 'end': _hhmm_text(r.get('endTime') or 0)}
              for r in allowed.get('timeRanges') or [] if isinstance(r, dict)]
    times: Dict[str, Any] = {}
    if days:
        times['allowed_days'] = days
    if ranges:
        times['time_ranges'] = ranges
    if allowed.get('timeZone'):
        times['timezone'] = allowed['timeZone']
    if times:
        out['allowed_times'] = times

    trivial = not (approvals or out.get('checkout_needed') or out.get('require_mfa')
                   or out.get('start_access_on_approval') or days or ranges)
    if trivial:
        return {}

    approvers: List[Dict[str, Any]] = []
    for item in config.get('approvers') or []:
        if not isinstance(item, dict):
            continue
        if item.get('user'):
            principal = {'type': 'user', 'email': str(item['user'])}
        elif item.get('teamUid'):
            principal = {'type': 'team', 'team_uid_base64url': _team_key(item['teamUid'])}
        else:
            user_id = item.get('userId')
            email = user_email_of(user_id) if (user_id is not None and user_email_of) else None
            if email:
                principal = {'type': 'user', 'email': str(email)}
            else:
                warn(f'a workflow approver with the user id {user_id} cannot be resolved to an email '
                     '(left out)')
                continue
        approver: Dict[str, Any] = {'principal': principal, 'escalation': bool(item.get('escalation'))}
        after = format_duration_ms(item.get('escalationAfterMs'))
        if approver['escalation'] and after:
            approver['escalation_after'] = after
        approvers.append(approver)
    if approvers:
        out['approvers'] = approvers
    return out
