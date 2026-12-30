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

"""Entitlements of a PAM Cloud record in a workflow: parsing, checks, the gateway's grant, and output."""

import json
import logging
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from ..base import dump_report_data
from ...error import CommandError
from ...proto import workflow_pb2
from ... import crypto, vault


PAM_CLOUD_RECORD_TYPE = 'pamCloudResource'
MAX_ENTITLEMENT_ID_LENGTH = 64
# The gateway refuses a grant with more entitlements.
MAX_ENTITLEMENTS_PER_REQUEST = 50

REQUEST_LEVELS = {
    'read': workflow_pb2.EAL_READ,
    'write': workflow_pb2.EAL_WRITE,
    'admin': workflow_pb2.EAL_ADMIN,
}
APPROVAL_LEVELS = {'none': workflow_pb2.EAL_NONE, **REQUEST_LEVELS}
_LEVEL_NAMES = {level: name for name, level in APPROVAL_LEVELS.items()}

_GRANT_STATUS_LABELS = {
    'granted': 'Granted',
    'no_resources': 'No matching resources',
    'denied': 'Denied',
}
_DENIAL_REASON_LABELS = {
    'not_configured': 'not on the record',
    'above_record_level': 'above the record level',
}

EntitlementLevels = List[Tuple[str, int]]


def level_name(level: int) -> str:
    return _LEVEL_NAMES.get(level, f'unknown ({level})')


def is_pam_cloud_record(record) -> bool:
    return isinstance(record, vault.TypedRecord) and record.record_type == PAM_CLOUD_RECORD_TYPE


def load_definitions(params, record_uid: str) -> Optional[List[dict]]:
    """The record's entitlement definitions, or None when they can't be read."""
    try:
        from ..pam_cloud.entitlement_definitions import load_entitlement_definitions
        definitions = load_entitlement_definitions(params, record_uid)
    except Exception as e:
        logging.debug('Could not read the entitlement definitions of record %s: %s', record_uid, e)
        return None
    return [d for d in definitions or []
            if isinstance(d, dict) and isinstance(d.get('id'), str) and d['id']]


def definitions_for(params, record_uid: str, cache: Dict[str, Optional[List[dict]]]) -> Optional[List[dict]]:
    if record_uid not in cache:
        cache[record_uid] = load_definitions(params, record_uid)
    return cache[record_uid]


def definition_level(definition: Optional[dict]) -> Optional[int]:
    value = definition.get('accessLevel') if definition else None
    return REQUEST_LEVELS.get(value.strip().lower()) if isinstance(value, str) else None


def _check_id(entitlement_id: str) -> None:
    if not entitlement_id or len(entitlement_id) > MAX_ENTITLEMENT_ID_LENGTH:
        raise CommandError(
            '', f'An entitlement id must have 1 to {MAX_ENTITLEMENT_ID_LENGTH} characters: "{entitlement_id}"',
        )


def parse_request_spec(spec: str, known_ids: Iterable[str] = ()) -> Tuple[str, Optional[int]]:
    """Parse ID[:LEVEL]. The level is the text after the last colon; an ID the record defines may contain colons."""
    text = (spec or '').strip()
    entitlement_id, sep, level = text.rpartition(':')
    if sep and level.strip().lower() in REQUEST_LEVELS:
        return entitlement_id.strip(), REQUEST_LEVELS[level.strip().lower()]
    if not sep or text in set(known_ids):
        return text, None
    raise CommandError(
        '', f'Access level "{level.strip()}" in --entitlement "{text}" is not valid for a request. '
            'Use read, write or admin.',
    )


def build_request_entitlements(record_title: str, specs: Sequence[str], all_entitlements: bool,
                               definitions: Optional[List[dict]]) -> EntitlementLevels:
    """The (id, level) pairs to request. `definitions` is None when the record's definitions can't be read."""
    by_id = {d['id']: d for d in definitions or []}
    if all_entitlements and not by_id:
        if definitions is None:
            raise CommandError(
                '', f'Could not read the entitlement definitions of record "{record_title}". '
                    'List each entitlement with --entitlement ID:LEVEL.',
            )
        raise CommandError('', f'Record "{record_title}" has no entitlement definitions to request.')

    requested = {}  # type: Dict[str, Optional[int]]
    if all_entitlements:
        for entitlement_id, definition in by_id.items():
            requested[entitlement_id] = definition_level(definition)

    listed = set()
    for spec in specs or ():
        entitlement_id, level = parse_request_spec(spec, by_id.keys())
        _check_id(entitlement_id)
        if entitlement_id in listed:
            raise CommandError('', f'Entitlement "{entitlement_id}" is listed more than once.')
        listed.add(entitlement_id)
        if by_id and entitlement_id not in by_id:
            raise CommandError(
                '', f'Entitlement "{entitlement_id}" is not defined on record "{record_title}". '
                    f'Defined entitlements: {", ".join(by_id)}.',
            )
        requested[entitlement_id] = level if level is not None else definition_level(by_id.get(entitlement_id))

    for entitlement_id, level in requested.items():
        definition = by_id.get(entitlement_id)
        if level is None:
            if definition:
                raise CommandError(
                    '', f'Entitlement "{entitlement_id}" on record "{record_title}" has no valid access level '
                        f'("{definition.get("accessLevel")}"). Give one with --entitlement {entitlement_id}:LEVEL.',
                )
            source = ('Could not read the entitlement definitions of record' if definitions is None
                      else 'There is no definition to take it from on record')
            raise CommandError(
                '', f'Give the access level of entitlement "{entitlement_id}" with '
                    f'--entitlement {entitlement_id}:LEVEL (read, write or admin). {source} "{record_title}".',
            )
        record_level = definition_level(definition)
        if record_level is not None and level > record_level:
            raise CommandError(
                '', f'Record "{record_title}" allows entitlement "{entitlement_id}" at most '
                    f'{level_name(record_level)} access, not {level_name(level)}.',
            )

    if len(requested) > MAX_ENTITLEMENTS_PER_REQUEST:
        raise CommandError(
            '', f'A request can have at most {MAX_ENTITLEMENTS_PER_REQUEST} entitlements; '
                f'{len(requested)} were given.',
        )
    return list(requested.items())


def parse_approval_specs(specs: Sequence[str]) -> EntitlementLevels:
    """Parse the approver's ID:LEVEL changes, LEVEL being none, read, write or admin."""
    changes = []
    listed = set()
    for spec in specs or ():
        text = (spec or '').strip()
        entitlement_id, sep, level = text.rpartition(':')
        entitlement_id = entitlement_id.strip()
        key = level.strip().lower()
        if not sep or key not in APPROVAL_LEVELS:
            raise CommandError(
                '', f'Invalid --entitlement "{text}". Use ID:LEVEL, where LEVEL is none, read, write or admin.',
            )
        _check_id(entitlement_id)
        if entitlement_id in listed:
            raise CommandError('', f'Entitlement "{entitlement_id}" is listed more than once.')
        listed.add(entitlement_id)
        changes.append((entitlement_id, APPROVAL_LEVELS[key]))
    return changes


def check_approval_changes(entitlements, changes: EntitlementLevels) -> None:
    """Check an approver's changes against the request's current levels; the server checks them again."""
    current = {e.id: e.accessLevel for e in entitlements}
    if not current:
        raise CommandError('', 'This request has no entitlements to change. Approve it without --entitlement.')
    for entitlement_id, level in changes:
        if entitlement_id not in current:
            raise CommandError(
                '', f'Entitlement "{entitlement_id}" is not in the request. '
                    f'Requested entitlements: {", ".join(current)}.',
            )
        if level > current[entitlement_id]:
            raise CommandError(
                '', f'Entitlement "{entitlement_id}" is at {level_name(current[entitlement_id])}. '
                    f'An approval can only lower it, not raise it to {level_name(level)}.',
            )
    after = dict(current)
    after.update(changes)
    if all(level == workflow_pb2.EAL_NONE for level in after.values()):
        raise CommandError('', 'An approval must keep at least one entitlement; deny the request instead.')


def decrypt_grant(params, record_uid: str, encrypted_grant: bytes) -> Tuple[Optional[dict], Optional[str]]:
    """The gateway's grant, AES-GCM encrypted with the PAM Cloud record key; returns (grant, error)."""
    if not encrypted_grant:
        return None, None
    from ...nested_share_folder.common import get_record_key
    record_key = get_record_key(params, record_uid, raise_on_missing=False)
    if not record_key:
        return None, 'Record key not available'
    try:
        grant = json.loads(crypto.decrypt_aes_v2(bytes(encrypted_grant), record_key).decode('utf-8'))
    except Exception:
        logging.debug('Failed to decrypt the entitlement grant for record %s', record_uid, exc_info=True)
        return None, 'Unable to decrypt'
    if not isinstance(grant, dict):
        return None, 'Unable to decrypt'
    return grant, None


def _text(value) -> Optional[str]:
    return value if isinstance(value, str) and value else None


def _texts(values) -> List[str]:
    return [v for v in values if isinstance(v, str)] if isinstance(values, list) else []


def _grant_access(grant: dict) -> dict:
    access = grant.get('access') if isinstance(grant.get('access'), dict) else {}
    return {
        'user_arn': _text(access.get('userArn')),
        'account_id': _text(access.get('accountId')),
        'policy_arns': _texts(access.get('policyArns')),
    }


def describe_entitlements(entitlements, definitions: Optional[List[dict]] = None) -> List[dict]:
    """Id, name and levels of each entitlement; the name comes from the record's definitions."""
    names = {d['id']: _text(d.get('name')) for d in definitions or []}
    return [
        {
            'id': e.id,
            'name': names.get(e.id),
            'requested_access_level': level_name(e.requestedAccessLevel),
            'access_level': level_name(e.accessLevel),
        }
        for e in entitlements
    ]


def describe_workflow_entitlements(params, record_uid: str, state, definitions: Optional[List[dict]] = None) -> dict:
    """The JSON for a WorkflowState's entitlements, with what the gateway granted once it has granted them."""
    details = describe_entitlements(state.entitlements, definitions)
    grant, grant_error = decrypt_grant(params, record_uid, state.encryptedGrant)
    entries = {}
    if grant:
        for entry in grant.get('entitlements') or []:
            if isinstance(entry, dict) and isinstance(entry.get('id'), str):
                entries.setdefault(entry['id'], entry)
    for detail in details:
        entry = entries.get(detail['id'], {})
        detail['name'] = detail['name'] or _text(entry.get('name'))
        detail['status'] = _text(entry.get('status'))
        detail['resources'] = _texts(entry.get('resources'))
        detail['denial_reason'] = _text(entry.get('reason'))
    result = {'entitlements': details}
    if grant is not None:
        result['grant'] = _grant_access(grant)
    if grant_error:
        result['grant_error'] = grant_error
    return result


def format_entitlement_line(detail: dict) -> str:
    """One line per entitlement, for example "Build bucket (s3-builds): read, requested write"."""
    label = f"{detail['name']} ({detail['id']})" if detail.get('name') else detail['id']
    level = detail['access_level']
    if detail.get('requested_access_level') not in (None, level):
        level = f"{level}, requested {detail['requested_access_level']}"
    return f'{label}: {level}'


def _status_label(detail: dict) -> str:
    status = detail.get('status')
    if not status:
        return ''
    label = _GRANT_STATUS_LABELS.get(status, status)
    reason = detail.get('denial_reason')
    if reason:
        label = f'{label} ({_DENIAL_REASON_LABELS.get(reason, reason)})'
    return label


def print_workflow_entitlements(described: dict) -> None:
    """Print the entitlements of describe_workflow_entitlements as a table, then the granted access."""
    details = described['entitlements']
    grant = described.get('grant')
    headers = ['Entitlement ID', 'Name', 'Requested', 'Approved']
    if grant is not None:
        headers += ['Status', 'Resources']
    rows = []
    for d in details:
        row = [d['id'], d['name'] or '', d['requested_access_level'], d['access_level']]
        if grant is not None:
            row += [_status_label(d), '\n'.join(d['resources'])]
        rows.append(row)
    dump_report_data(rows, headers=headers)

    if described.get('grant_error'):
        print(f"Granted access: {described['grant_error']}")
    elif grant is not None and any(grant.values()):
        print('Granted access:')
        if grant['user_arn']:
            print(f"  User ARN: {grant['user_arn']}")
        if grant['account_id']:
            print(f"  Account: {grant['account_id']}")
        if grant['policy_arns']:
            print('  Policies:')
            for arn in grant['policy_arns']:
                print(f'    {arn}')
