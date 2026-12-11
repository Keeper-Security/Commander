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

import logging
import time
from typing import Any, Dict, List, Optional, Tuple

from ..pam.router_helper import _post_request_to_router
from ..workflow.helpers import (
    ProtobufRefBuilder,
    RecordResolver,
    WorkflowFormatter,
    sanitize_router_error,
    ensure_can_configure_workflow_settings,
)
from ...error import CommandError, KeeperApiError
from ...params import KeeperParams
from ...proto import workflow_pb2
from ... import utils

from .base import PamWorkflowOptions


# 429 backoff matches keeper_dag.connection.commander.rest_call_to_router:
# 5 attempts, 10s base, 1.5x multiplier per retry (~131s worst case).
# Krouter rate-limits at 50 req / 5s per remote IP (see krouter HTTP.kt:96-103);
# bursts during a multi-resource import can cross that line and an unhandled
# 429 would fail the resource fatally.
_THROTTLE_BASE_WAIT = 10.0
_THROTTLE_MULTIPLIER = 1.5
_THROTTLE_MAX_RETRIES = 5


def _is_throttle_error(e: Exception) -> bool:
    if isinstance(e, KeeperApiError) and e.result_code == 429:
        return True
    msg = str(getattr(e, 'message', None) or e).lower()
    return 'throttle' in msg or 'too many' in msg


def _post_with_throttle_retry(params, path: str, **kwargs):
    """Wrap _post_request_to_router with progressive backoff on 429 / throttle errors.
    Non-throttle errors propagate immediately. Final retry's exception is re-raised.
    """
    wait = _THROTTLE_BASE_WAIT
    for attempt in range(1, _THROTTLE_MAX_RETRIES + 1):
        try:
            return _post_request_to_router(params, path, **kwargs)
        except Exception as e:
            if not _is_throttle_error(e) or attempt >= _THROTTLE_MAX_RETRIES:
                raise
            logging.warning(
                'Krouter rate-limited on %s (attempt %d/%d); waiting %.1fs',
                path, attempt, _THROTTLE_MAX_RETRIES, wait,
            )
            time.sleep(wait)
            wait *= _THROTTLE_MULTIPLIER


# Re-exported for tests and any downstream importers; the canonical map lives
# in WorkflowFormatter.DAY_PARSE_MAP and accepts both 3-letter and full names.
_DAY_PROTO_MAP = {
    k: v for k, v in WorkflowFormatter.DAY_PARSE_MAP.items() if len(k) == 3
}


def _build_temporal_filter(opts: PamWorkflowOptions):
    """Build TemporalAccessFilter from opts. Returns None when no temporal slice is set.

    startTime / endTime on TimeOfDayRange are HHMM integers (hours*100 + minutes);
    see WorkflowFormatter._parse_time_to_hhmm. Canonical sources:
      - keeperapp-protobuf/workflow.proto:140  (`int32 startTime = 1;  // HHMM format`)
      - ka-libs/workflow/.../handlers/WfConfigCRUD.kt::validateHHMM (server validator)
    """
    if not opts.allowed_days and not opts.time_ranges and not opts.timezone:
        return None
    temporal = workflow_pb2.TemporalAccessFilter()
    for day_token in opts.allowed_days:
        day_enum = WorkflowFormatter.DAY_PARSE_MAP.get(day_token)
        if day_enum is not None:
            temporal.allowedDays.append(day_enum)
    for r in opts.time_ranges:
        tr = workflow_pb2.TimeOfDayRange()
        tr.startTime = WorkflowFormatter._parse_time_to_hhmm(r['start'])
        tr.endTime = WorkflowFormatter._parse_time_to_hhmm(r['end'])
        temporal.timeRanges.append(tr)
    if opts.timezone:
        temporal.timeZone = opts.timezone
    return temporal


def _build_parameters(
    record_uid_bytes: bytes,
    record_title: str,
    opts: PamWorkflowOptions,
) -> workflow_pb2.WorkflowParameters:
    params_proto = workflow_pb2.WorkflowParameters()
    params_proto.resource.CopyFrom(ProtobufRefBuilder.record_ref(record_uid_bytes, record_title))
    params_proto.approvalsNeeded = opts.approvals_needed
    params_proto.checkoutNeeded = opts.checkout_needed
    params_proto.startAccessOnApproval = opts.start_access_on_approval
    params_proto.requireReason = opts.require_reason
    params_proto.requireTicket = opts.require_ticket
    params_proto.requireMFA = opts.require_mfa
    params_proto.accessLength = opts.access_duration_ms

    temporal = _build_temporal_filter(opts)
    if temporal:
        params_proto.allowedTimes.CopyFrom(temporal)

    return params_proto


def _build_approver_proto(a: dict) -> workflow_pb2.WorkflowApprover:
    approver = workflow_pb2.WorkflowApprover()
    if a['principal_type'] == 'user':
        approver.user = a['email']
    else:
        approver.teamUid = utils.base64_url_decode(a['team_uid_b64'])
    approver.escalation = a['escalation']
    if a['escalation_after_ms']:
        approver.escalationAfterMs = a['escalation_after_ms']
    return approver


def _approver_key(params: KeeperParams, approver: workflow_pb2.WorkflowApprover) -> str:
    """Return a stable identity key for an existing server approver (for reconcile diff).
    Server may return either user (email) or userId (int). When userId is set, resolve
    to email through the enterprise user list so it matches the import-side key.
    """
    if approver.HasField('user'):
        return f'user:{approver.user}'
    if approver.HasField('userId'):
        email = RecordResolver.resolve_user(params, approver.userId)
        # resolve_user returns 'User ID <n>' when not found — fall back to userId so
        # we don't accidentally key two different unknown users to the same string.
        if email and not email.startswith('User ID '):
            return f'user:{email}'
        return f'userid:{approver.userId}'
    if approver.HasField('teamUid'):
        return f'team:{utils.base64_url_encode(approver.teamUid)}'
    return ''


def _new_approver_key(a: dict) -> str:
    if a['principal_type'] == 'user':
        return f'user:{a["email"]}'
    return f'team:{a["team_uid_b64"]}'


def _same_escalation(existing: workflow_pb2.WorkflowApprover, new: dict) -> bool:
    """Escalation on / off, and its delay when it is on (the delay of a switched-off escalation does not matter)."""
    if bool(existing.escalation) != bool(new.get('escalation')):
        return False
    return not new.get('escalation') or int(existing.escalationAfterMs or 0) == int(new.get('escalation_after_ms') or 0)


def _reconcile_approvers(
    params: KeeperParams,
    record_uid_bytes: bytes,
    record_title: str,
    existing: List[workflow_pb2.WorkflowApprover],
    new_approvers: List[dict],
) -> None:
    ref = ProtobufRefBuilder.record_ref(record_uid_bytes, record_title)

    existing_keys = {_approver_key(params, a): a for a in existing}
    new_keys = {_new_approver_key(a): a for a in new_approvers}

    to_delete = [a for k, a in existing_keys.items() if k not in new_keys]
    to_add = [a for k, a in new_keys.items() if k not in existing_keys]
    # an approver that is on both sides but with another escalation is replaced (delete + add): the API has no
    # "update approver" call, and leaving it alone kept the old escalation (found by `pam project update`, QA 2026-11-19)
    replaced = []
    for key, new in new_keys.items():
        old_approver = existing_keys.get(key)
        if old_approver is not None and not _same_escalation(old_approver, new):
            to_delete.append(old_approver)
            to_add.append(new)
            replaced.append(old_approver)

    if to_delete:
        config = workflow_pb2.WorkflowConfig()
        config.parameters.resource.CopyFrom(ref)
        for a in to_delete:
            config.approvers.append(a)
        _post_with_throttle_retry(params, 'delete_workflow_approvers', rq_proto=config)

    if to_add:
        config = workflow_pb2.WorkflowConfig()
        config.parameters.resource.CopyFrom(ref)
        for a in to_add:
            config.approvers.append(_build_approver_proto(a))
        try:
            _post_with_throttle_retry(params, 'add_workflow_approvers', rq_proto=config)
        except Exception as err:   # pylint: disable=broad-except
            # The delete above already happened and the API has no in-place update, so a failed add would leave the
            # approvers whose escalation changed WITHOUT an approver until a re-run: put them back (best effort).
            if replaced:
                raise RuntimeError(f'{err} ({_restore_approvers(params, ref, replaced)})') from err
            raise


def _restore_approvers(params: KeeperParams, ref, approvers: List[workflow_pb2.WorkflowApprover]) -> str:
    """Add *approvers* (as they were read) again after a failed replace; returns a sentence for the error message."""
    try:
        config = workflow_pb2.WorkflowConfig()
        config.parameters.resource.CopyFrom(ref)
        for a in approvers:
            config.approvers.append(a)
        _post_with_throttle_retry(params, 'add_workflow_approvers', rq_proto=config)
        return f'the {len(approvers)} approver(s) whose escalation was being changed were put back unchanged'
    except Exception as err:   # pylint: disable=broad-except
        logging.error('Workflow approvers could not be put back: %s', err)
        return (f'the {len(approvers)} approver(s) whose escalation was being changed were removed and could NOT be put '
                'back: run update again to add them')


def read_workflow_config(params: KeeperParams, record_uid: str, record_title: str = '') -> Optional[dict]:
    """The workflow configuration of a resource as a plain dict, or None when it has none.

    One router call per resource, so callers read only the resources whose JSON has a ``workflow`` section.
    The dict is the protobuf message as is (``parameters``, ``approvers`` ...); mapping it to the JSON keys of
    an import is the diff's job. Raises on a router error (the caller decides if that is a plan error).
    """
    from google.protobuf.json_format import MessageToDict

    ref = ProtobufRefBuilder.record_ref(utils.base64_url_decode(record_uid), record_title)
    existing = _post_with_throttle_retry(
        params, 'read_workflow_config',
        rq_proto=ref, rs_type=workflow_pb2.WorkflowConfig,
    )
    if not existing or not existing.ByteSize():
        return None
    return MessageToDict(existing, preserving_proto_field_name=True)


_NOT_READ = object()      # apply_workflow(existing_config=...): "read the workflow yourself"


def apply_workflow(
    params: KeeperParams,
    record_uid: str,
    record_title: str,
    opts: PamWorkflowOptions,
    *,
    reconcile_approvers: bool = False,
    check_permission: bool = True,
    existing_config: Any = _NOT_READ,
) -> None:
    """Create or update workflow config via Krouter. Raises CommandError on failure.

    *reconcile_approvers* (`pam project update`): the approvers of *opts* are the list that must exist AFTER the call
    (the stored ones plus the JSON's, or exactly the JSON's in a graph overwrite - the plan shows every removal), so
    they are reconciled whatever ``approvals_needed`` says. Without it (import / extend) ``approvals_needed == 0`` on an
    existing workflow deletes ALL its approvers, which `update` must never do silently.

    *check_permission* False (`update`): the "Can manage workflow settings" enforcement was checked ONCE when the plan
    was built (a plan error), so it is not asked again for every resource (an account-summary call each).
    *existing_config* (`update`): the stored workflow the plan read, as ``read_workflow_config`` returns it (a dict, or
    None = the resource has no workflow); the options to send were built from that same snapshot, so it is used instead
    of reading it again. Left out, the workflow is read here."""
    if check_permission:
        ensure_can_configure_workflow_settings(params, refresh=True, action='apply')

    record_uid_bytes = utils.base64_url_decode(record_uid)
    ref = ProtobufRefBuilder.record_ref(record_uid_bytes, record_title)

    if existing_config is _NOT_READ:
        try:
            existing = _post_with_throttle_retry(
                params, 'read_workflow_config',
                rq_proto=ref, rs_type=workflow_pb2.WorkflowConfig,
            )
        except Exception as e:
            raise CommandError('', f'workflow read failed for "{record_title}": {sanitize_router_error(e)}')
    elif existing_config:
        from google.protobuf.json_format import ParseDict
        existing = ParseDict(existing_config, workflow_pb2.WorkflowConfig(), ignore_unknown_fields=True)
    else:
        existing = None

    parameters = _build_parameters(record_uid_bytes, record_title, opts)

    try:
        if existing:
            _post_with_throttle_retry(params, 'update_workflow_config', rq_proto=parameters)
            if opts.approvals_needed > 0 or reconcile_approvers:
                _reconcile_approvers(
                    params, record_uid_bytes, record_title,
                    list(existing.approvers), opts.approvers,
                )
            elif existing.approvers:
                # approvals_needed dropped to 0: remove all existing approvers (V5)
                config = workflow_pb2.WorkflowConfig()
                config.parameters.resource.CopyFrom(ref)
                for a in existing.approvers:
                    config.approvers.append(a)
                _post_with_throttle_retry(params, 'delete_workflow_approvers', rq_proto=config)
        else:
            _post_with_throttle_retry(params, 'create_workflow_config', rq_proto=parameters)
            if (opts.approvals_needed > 0 or reconcile_approvers) and opts.approvers:
                config = workflow_pb2.WorkflowConfig()
                config.parameters.resource.CopyFrom(ref)
                for a in opts.approvers:
                    config.approvers.append(_build_approver_proto(a))
                _post_with_throttle_retry(params, 'add_workflow_approvers', rq_proto=config)
    except CommandError:
        raise
    except Exception as e:
        raise CommandError('', f'workflow apply failed for "{record_title}": {sanitize_router_error(e)}')


NOT_REACHABLE_CODE = 'no_active_share_exist'


def enterprise_usernames(params: KeeperParams) -> set:
    """Lower-case usernames of the enterprise users (the list of `ei --users`) plus the logged-in user; an empty set
    for an account that cannot read the enterprise data (then the server lookup decides)."""
    names = set()
    user = str(getattr(params, 'user', '') or '').strip().lower()
    if user:
        names.add(user)
    try:
        enterprise = getattr(params, 'enterprise', None)
        if not (isinstance(enterprise, dict) and enterprise.get('users') is not None):
            from ... import api
            api.query_enterprise(params)
            enterprise = getattr(params, 'enterprise', None)
        for item in (enterprise or {}).get('users') or []:
            name = str(item.get('username') or '').strip().lower()
            if name:
                names.add(name)
    except Exception as err:   # pylint: disable=broad-except
        logging.debug('Enterprise users not read (not an enterprise admin?): %s', err)
    return names


def lookup_users(params: KeeperParams, emails) -> Tuple[List[str], Dict[str, str], str]:
    """Ask the server once about *emails* (``vault/get_public_keys``).

    Returns (not_found, unverified, failure):
    * ``not_found`` - answered ``no_active_share_exist`` (see ``unknown_users`` for what that means);
    * ``unverified`` - {email: error code} for every other answer that is not ``success``
      (for example ``not_allowed_to_share_to_group`` when sharing is restricted): the answer says nothing;
    * ``failure`` - '' or the code of the failed call (``result_code`` of a Keeper API error, else the exception
      class name); then nothing could be verified.
    """
    wanted = sorted({str(e).strip().lower() for e in emails if str(e or '').strip()})
    known = enterprise_usernames(params)          # the users `ei --users` lists are in the enterprise
    wanted = [e for e in wanted if e not in known]
    if not wanted:
        return [], {}, ''
    try:
        from ...proto import APIRequest_pb2
        from ... import api
        rq = APIRequest_pb2.GetPublicKeysRequest()
        rq.usernames.extend(wanted)
        rs = api.communicate_rest(params, rq, 'vault/get_public_keys', rs_type=APIRequest_pb2.GetPublicKeysResponse)
    except Exception as err:   # pylint: disable=broad-except
        logging.debug('Approver lookup failed (not checked): %s', err, exc_info=True)
        return [], {}, str(getattr(err, 'result_code', '') or err.__class__.__name__)
    not_found = sorted(pk.username for pk in rs.keyResponses if pk.errorCode == NOT_REACHABLE_CODE)
    unverified = {pk.username: pk.errorCode for pk in rs.keyResponses
                  if pk.errorCode not in ('', 'success', NOT_REACHABLE_CODE)}
    return not_found, unverified, ''


def unknown_users(params: KeeperParams, emails) -> List[str]:
    """The emails (of *emails*) that are not users of the caller's enterprise (or do not exist), asked in ONE
    ``vault/get_public_keys`` call; [] when all are known or when the question cannot be answered.

    What the server answers (keeperapp ``PublicKeyController`` / ``SharingKeyPairDAO.getPublicKeysWithASharingRelationship``,
    read 2026-11-18): a public key (``success``) only for a user of the SAME enterprise (or an MSP / managed company
    relation, the same group, or an accepted share). For every other name - a user that does not exist AND a user that
    exists elsewhere - the answer is the SAME code, ``no_active_share_exist``; the server does not say which. With
    restricted sharing the answer is ``not_allowed_to_share_to_group`` for everybody, which tells nothing. So only
    ``no_active_share_exist`` is reported, and it means "not found among the users you can reach".

    The workflow API itself is more lenient: it only checks that the username exists anywhere
    (``SELECT id FROM keeper.user WHERE username=?`` in krouter ``SqlLookupRepo.getUserId``), so an existing user of
    another enterprise is accepted there. This check can therefore warn about a name the workflow would accept; it
    is a warning, never an error."""
    return lookup_users(params, emails)[0]


def workflow_resources_options(resources):
    """(title, PamWorkflowOptions) of every resource that has a workflow section."""
    found = []
    for mach in resources or []:
        opts = None
        ps = getattr(mach, 'pam_settings', None)
        if ps:
            opts = getattr(ps, 'workflow', None)
        if opts is None:
            rbi = getattr(mach, 'rbi_settings', None)
            if rbi:
                opts = getattr(rbi, 'workflow', None)
        if opts is not None:
            found.append((getattr(mach, 'title', '') or '', opts))
    return found


def approver_warnings(params: KeeperParams, resources) -> List[str]:
    """Pre-flight warnings (dry-run too): a workflow approver who is not a user of the enterprise (or does not exist)
    may make that resource's workflow fail when it is written (see ``unknown_users`` for what is known)."""
    entries = workflow_resources_options(resources)
    emails = [a['email'] for _title, opts in entries for a in opts.approvers if a['principal_type'] == 'user']
    if not emails:
        return []
    missing, unverified, failure = lookup_users(params, emails)
    if failure:
        return [f'NOTE: workflow approvers could not be verified (lookup failed: {failure})']
    lines = []
    for title, opts in entries:
        for a in opts.approvers:
            if a['principal_type'] != 'user':
                continue
            key = str(a['email']).strip().lower()
            if key in missing:
                lines.append(f'Resource "{title}": workflow approver "{a["email"]}" was not found among the users of '
                             'your enterprise - if this user does not exist at all, the workflow of this resource will fail')
            elif key in unverified:
                lines.append(f'NOTE: Resource "{title}": workflow approver "{a["email"]}" could not be verified '
                             f'(server answered "{unverified[key]}")')
    return lines


def validate_workflow_principals(params: KeeperParams, resources) -> None:
    """Pre-flight: validate team UIDs in workflow approvers for all resources.
    Uses RecordResolver.validate_team which checks both team_cache and enterprise.teams,
    matching the lookup path used by `pam workflow add-approver`. Raises CommandError
    on the first unknown UID, with the resource title in the message for context.
    """
    for title, opts in workflow_resources_options(resources):
        for idx, a in enumerate(opts.approvers):
            if a['principal_type'] != 'team':
                continue
            try:
                RecordResolver.validate_team(params, a['team_uid_b64'])
            except CommandError as e:
                prefix = f'Resource "{title}": ' if title else ''
                raise CommandError('', f'{prefix}workflow approvers[{idx}]: {e.message or str(e)}')
    # users: a warning only (the lookup finds users that do not exist; it cannot know the enterprise rule)
    for line in approver_warnings(params, resources):
        logging.warning(line)
