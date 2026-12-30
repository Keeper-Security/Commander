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

"""Entitlement definitions on a PAM Cloud record (``pamCloudResource``).

The Gateway reads them from the PAM graph (``RmUtils.get_graph_entitlements``): encrypted content on the record's
vertex, in a DATA edge at path ``entitlements``, encrypted with the record key the same way as ``jit_settings``.
The content is a list of definitions, or ``{"entitlements": [...]}``. Commander writes the list.

KRouter's ``configure_resource`` has no field for this edge, so it is written to the graph directly, and only that
edge (plus the ``meta`` edge re-added unchanged, see ``_write_definitions``) is sent.
"""

import json
import logging
import re
from typing import Any, Callable, Dict, List, Optional

from ... import api, vault
from ...error import CommandError
from ...keeper_dag import DAG, EdgeType
from ...keeper_dag.connection.commander import Connection
from ...keeper_dag.crypto import decrypt_aes, encrypt_aes
from ...keeper_dag.exceptions import DAGPathException
from ...keeper_dag.types import PamGraphId
from ...vault import PasswordRecord
from ..pam_import.keeper_ai_settings import (
    _find_highest_path_edge, _resolve_resource_settings_inputs, _write_resource_data_edge)
from ..pam_import.record_loader import load_pam_record
from ..tunnel.port_forward.tunnel_helpers import get_config_uid, get_keeper_tokens

COMMAND = 'pam cloud entitlement'

PAM_CLOUD_RECORD_TYPE = 'pamCloudResource'
ENTITLEMENTS_GRAPH_PATH = 'entitlements'
META_GRAPH_PATH = 'meta'

ACCESS_LEVELS = ('read', 'write', 'admin')
AI_AGENT_ACCESS_VALUES = ('allowed', 'blocked')

DEFINITION_FIELDS = ('id', 'name', 'service', 'accessLevel', 'resourceSelector', 'aiAgentAccess', 'aiContext')
SELECTOR_FIELDS = ('allResources', 'tags', 'names', 'exclude')
TAG_FIELDS = ('key', 'values')

# cloud-permission-map refuses these services at every level (BLOCKED_SERVICES in its aws.rs).
BLOCKED_SERVICES = frozenset((
    'iam', 'sts', 'organizations', 'account', 'sso', 'sso-directory', 'identitystore', 'rolesanywhere',
))
# User directories take only read (USER_DIRECTORIES in cloud-permission-map's aws/refused.rs).
USER_DIRECTORY_SERVICES = frozenset((
    'cognito-identity', 'cognito-idp', 'cognito-sync', 'ds', 'ds-data', 'identitystore-auth',
    'license-manager-user-subscriptions', 'signin', 'sso-oauth', 'workmail',
))

# The workflow stores an entitlement id in a 64-character column.
MAX_ENTITLEMENT_ID_LENGTH = 64
MAX_SERVICE_LENGTH = 64
MAX_TAGS = 50
MAX_TAG_KEY_LENGTH = 128
MAX_TAG_VALUES = 20
MAX_TAG_VALUE_LENGTH = 256
MAX_SELECTOR_NAMES = 200
MAX_SELECTOR_NAME_LENGTH = 1024
# A DATA edge holds at most 65,535 bytes; AES-GCM adds a 12-byte nonce and a 16-byte tag.
MAX_CONTENT_BYTES = 65_535 - 12 - 16

_SERVICE_PATTERN = re.compile(r'^[A-Za-z0-9-]+$')


def _error(message):  # type: (str) -> CommandError
    return CommandError(COMMAND, message)


# ---------------------------------------------------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------------------------------------------------

def _label(definition, index):  # type: (Any, int) -> str
    entitlement_id = definition.get('id') if isinstance(definition, dict) else None
    if isinstance(entitlement_id, str) and entitlement_id:
        return f'Entitlement "{entitlement_id}"'
    return f'Entitlement #{index + 1}'


def _check_string_list(label, field, value, max_count, max_length):
    if not isinstance(value, list):
        raise _error(f'{label}: resourceSelector.{field} must be a list of strings.')
    if len(value) > max_count:
        raise _error(f'{label}: resourceSelector.{field} has {len(value)} entries; at most {max_count} are allowed.')
    for item in value:
        if not isinstance(item, str) or not item:
            raise _error(f'{label}: resourceSelector.{field} must contain non-empty strings.')
        if len(item) > max_length:
            raise _error(f'{label}: an entry of resourceSelector.{field} has {len(item)} characters; '
                         f'at most {max_length} are allowed.')


def _check_tags(label, tags):
    if not isinstance(tags, list):
        raise _error(f'{label}: resourceSelector.tags must be a list of {{"key", "values"}} objects.')
    if len(tags) > MAX_TAGS:
        raise _error(f'{label}: resourceSelector.tags has {len(tags)} tags; at most {MAX_TAGS} are allowed.')
    for tag in tags:
        if not isinstance(tag, dict):
            raise _error(f'{label}: each tag in resourceSelector.tags must be a {{"key", "values"}} object.')
        unknown = sorted(k for k in tag if k not in TAG_FIELDS)
        if unknown:
            raise _error(f'{label}: unknown tag field(s) {", ".join(unknown)}. A tag has only "key" and "values".')
        key = tag.get('key')
        if not isinstance(key, str) or not key:
            raise _error(f'{label}: each tag needs a non-empty "key".')
        if len(key) > MAX_TAG_KEY_LENGTH:
            raise _error(f'{label}: tag key "{key[:32]}..." has {len(key)} characters; '
                         f'at most {MAX_TAG_KEY_LENGTH} are allowed.')
        values = tag.get('values', [])
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise _error(f'{label}: the values of tag "{key}" must be a list of strings.')
        if len(values) > MAX_TAG_VALUES:
            raise _error(f'{label}: tag "{key}" has {len(values)} values; at most {MAX_TAG_VALUES} are allowed.')
        for value in values:
            if len(value) > MAX_TAG_VALUE_LENGTH:
                raise _error(f'{label}: a value of tag "{key}" has {len(value)} characters; '
                             f'at most {MAX_TAG_VALUE_LENGTH} are allowed.')


def _check_selector(label, selector):
    if selector is None:
        raise _error(f'{label}: resourceSelector is required. Use allResources, tags or names.')
    if not isinstance(selector, dict):
        raise _error(f'{label}: resourceSelector must be an object.')
    unknown = sorted(k for k in selector if k not in SELECTOR_FIELDS)
    if unknown:
        raise _error(f'{label}: unknown resourceSelector field(s) {", ".join(unknown)}. '
                     f'Allowed fields: {", ".join(SELECTOR_FIELDS)}.')

    all_resources = selector.get('allResources', False)
    if not isinstance(all_resources, bool):
        raise _error(f'{label}: resourceSelector.allResources must be true or false.')
    tags = selector.get('tags', [])
    names = selector.get('names', [])
    exclude = selector.get('exclude', [])
    _check_tags(label, tags)
    _check_string_list(label, 'names', names, MAX_SELECTOR_NAMES, MAX_SELECTOR_NAME_LENGTH)
    _check_string_list(label, 'exclude', exclude, MAX_SELECTOR_NAMES, MAX_SELECTOR_NAME_LENGTH)

    if all_resources and (tags or names):
        raise _error(f'{label}: allResources cannot be combined with tags or names.')
    if not all_resources and not tags and not names:
        if exclude:
            raise _error(f'{label}: exclude alone selects nothing. Add tags or names, or set allResources.')
        raise _error(f'{label}: the resource selector must choose resources: allResources, tags or names.')


def validate_entitlement_definition(definition, index=0):  # type: (Any, int) -> None
    """Raise CommandError when *definition* breaks a rule the Gateway applies when it grants the entitlement."""
    label = _label(definition, index)
    if not isinstance(definition, dict):
        raise _error(f'{label}: a definition must be an object.')

    unknown = sorted(k for k in definition if k not in DEFINITION_FIELDS)
    if unknown:
        raise _error(f'{label}: unknown field(s) {", ".join(unknown)}. Allowed fields: {", ".join(DEFINITION_FIELDS)}.')

    entitlement_id = definition.get('id')
    if not isinstance(entitlement_id, str) or not entitlement_id.strip():
        raise _error(f'{label}: "id" is required.')
    if entitlement_id != entitlement_id.strip():
        raise _error(f'{label}: the id cannot start or end with a space.')
    if len(entitlement_id) > MAX_ENTITLEMENT_ID_LENGTH:
        raise _error(f'{label}: the id has {len(entitlement_id)} characters; '
                     f'at most {MAX_ENTITLEMENT_ID_LENGTH} are allowed.')

    name = definition.get('name')
    if name is not None and not isinstance(name, str):
        raise _error(f'{label}: "name" must be a string.')
    ai_context = definition.get('aiContext')
    if ai_context is not None and not isinstance(ai_context, str):
        raise _error(f'{label}: "aiContext" must be a string.')

    service = definition.get('service')
    if not isinstance(service, str) or not service:
        raise _error(f'{label}: "service" is required (an AWS service prefix such as s3, ec2 or dynamodb).')
    if len(service) > MAX_SERVICE_LENGTH or not _SERVICE_PATTERN.match(service):
        raise _error(f'{label}: service "{service}" is not an AWS service prefix (letters, digits and "-").')
    service = service.lower()
    if service in BLOCKED_SERVICES:
        raise _error(f'{label}: the "{service}" service cannot be granted as an entitlement.')

    access_level = definition.get('accessLevel')
    if not isinstance(access_level, str) or access_level.lower() not in ACCESS_LEVELS:
        raise _error(f'{label}: "accessLevel" must be one of {", ".join(ACCESS_LEVELS)}.')
    if service in USER_DIRECTORY_SERVICES and access_level.lower() != 'read':
        raise _error(f'{label}: "{service}" is a user directory and takes only the read access level.')

    ai_agent_access = definition.get('aiAgentAccess')
    if ai_agent_access is not None and (not isinstance(ai_agent_access, str)
                                        or ai_agent_access.lower() not in AI_AGENT_ACCESS_VALUES):
        raise _error(f'{label}: "aiAgentAccess" must be one of {", ".join(AI_AGENT_ACCESS_VALUES)}.')

    _check_selector(label, definition.get('resourceSelector'))


def validate_entitlement_definitions(definitions):  # type: (Any) -> None
    """Raise CommandError when a definition is not valid, ids repeat, or the list is too large to store."""
    if not isinstance(definitions, list):
        raise _error('Entitlement definitions must be a list.')
    seen = set()
    for index, definition in enumerate(definitions):
        validate_entitlement_definition(definition, index)
        entitlement_id = definition['id']
        if entitlement_id in seen:
            raise _error(f'Entitlement id "{entitlement_id}" is used more than once. Ids must be unique.')
        seen.add(entitlement_id)
    size = len(serialize_entitlement_definitions(definitions))
    if size > MAX_CONTENT_BYTES:
        raise _error(f'The entitlement definitions take {size:,} bytes; a record holds at most '
                     f'{MAX_CONTENT_BYTES:,}. Use fewer names or fewer entitlements.')


def default_ai_agent_access(definition):  # type: (Dict[str, Any]) -> str
    """``allowed`` or ``blocked``: the definition's aiAgentAccess, or the Gateway's default for its access level."""
    value = definition.get('aiAgentAccess')
    if isinstance(value, str) and value:
        return value.lower()
    return 'allowed' if str(definition.get('accessLevel') or '').lower() == 'read' else 'blocked'


def find_entitlement_definition(definitions, entitlement_id):
    # type: (List[Dict[str, Any]], str) -> Optional[Dict[str, Any]]
    for definition in definitions or []:
        if isinstance(definition, dict) and definition.get('id') == entitlement_id:
            return definition
    return None


def serialize_entitlement_definitions(definitions):  # type: (List[Dict[str, Any]]) -> bytes
    return json.dumps(definitions, ensure_ascii=False, separators=(',', ':')).encode('utf-8')


def parse_entitlements_content(content):  # type: (Any) -> List[Dict[str, Any]]
    """The definitions in decrypted edge content, read the way the Gateway reads them: the list itself or
    ``{"entitlements": [...]}``; items that are not objects are left out, and any other shape means none."""
    if isinstance(content, dict):
        content = content.get('entitlements')
    if not isinstance(content, list):
        if content is not None:
            logging.warning('Entitlement definitions on the record are not a list; they are ignored.')
        return []
    definitions = [item for item in content if isinstance(item, dict)]
    if len(definitions) != len(content):
        logging.warning('%d entitlement definition(s) on the record are not objects; they are ignored.',
                        len(content) - len(definitions))
    return definitions


# ---------------------------------------------------------------------------------------------------------------------
# Records
# ---------------------------------------------------------------------------------------------------------------------

def is_pam_cloud_record(record):  # type: (Any) -> bool
    return isinstance(record, vault.TypedRecord) and record.record_type == PAM_CLOUD_RECORD_TYPE


def require_pam_cloud_record(record, identifier=None):  # type: (Any, Optional[str]) -> vault.TypedRecord
    if record is None:
        raise _error(f'Record "{identifier}" not found.')
    if not is_pam_cloud_record(record):
        record_type = record.record_type if isinstance(record, vault.TypedRecord) else 'legacy'
        raise _error(f'Record "{record.title}" is a {record_type} record. '
                     f'Entitlements are defined only on PAM Cloud ({PAM_CLOUD_RECORD_TYPE}) records.')
    return record


def resolve_pam_cloud_record(params, identifier):  # type: (Any, str) -> vault.TypedRecord
    """The PAM Cloud record named by UID, title or folder path; CommandError for any other record."""
    from ..pam.vault_target import resolve_pam_record
    record = resolve_pam_record(params, identifier, rec_type=PAM_CLOUD_RECORD_TYPE)
    if record is None:
        record = resolve_pam_record(params, identifier)
    return require_pam_cloud_record(record, identifier)


def _record_key(params, record):  # type: (Any, vault.KeeperRecord) -> bytes
    key = getattr(record, 'record_key', None)
    if not key:
        from ...nested_share_folder.common import get_record_key
        key = get_record_key(params, record.record_uid, raise_on_missing=False)
    if not key:
        raise _error(f'The record key of "{record.title}" is not available. Run "sync-down" and try again.')
    return key


def _can_edit(params, record_uid):  # type: (Any, str) -> Optional[bool]
    """False when the vault says the user cannot edit the record; None when it does not know."""
    from ..pam_import.nsf_helpers import nsf_record_can_edit
    nsf = nsf_record_can_edit(params, record_uid)
    if nsf is not None:
        return nsf
    if record_uid not in (getattr(params, 'record_cache', None) or {}):
        return None
    return api.resolve_record_write_path(params, record_uid) is not None


# ---------------------------------------------------------------------------------------------------------------------
# Graph
# ---------------------------------------------------------------------------------------------------------------------

class _ResourceGraph:
    def __init__(self, params, record, record_key, config_uid, dag):
        self.params = params
        self.record = record
        self.record_key = record_key
        self.config_uid = config_uid
        self.dag = dag

    @property
    def record_uid(self):
        return self.record.record_uid

    @property
    def vertex(self):
        return self.dag.get_vertex_by_uid(self.record_uid) if self.dag else None


def _load_graph(params, config_uid, record_key):  # type: (Any, str, bytes) -> DAG
    """The PAM graph of *config_uid*, not decrypted: the edges read and written here are encrypted with the record
    key (or not at all), so the graph's own keys are never needed, and a KEY edge they cannot open is no error."""
    encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(params)
    dag_record = PasswordRecord()
    dag_record.record_uid = config_uid
    dag_record.record_key = record_key
    conn = Connection(
        params=params,
        encrypted_transmission_key=encrypted_transmission_key,
        encrypted_session_token=encrypted_session_token,
        transmission_key=transmission_key,
        use_read_protobuf=False,
        use_write_protobuf=False,
    )
    dag = DAG(conn=conn, record=dag_record, graph_id=PamGraphId.PAM.value, decrypt=False)
    dag.load()
    return dag


def _open_graph(params, record_uid):  # type: (Any, str) -> _ResourceGraph
    record = require_pam_cloud_record(load_pam_record(params, record_uid), record_uid)
    record_key = _record_key(params, record)
    encrypted_session_token, encrypted_transmission_key, _ = get_keeper_tokens(params)
    config_uid = get_config_uid(params, encrypted_session_token, encrypted_transmission_key, record_uid)
    if not config_uid:
        return _ResourceGraph(params, record, record_key, None, None)
    try:
        dag = _load_graph(params, config_uid, record_key)
    except DAGPathException as e:
        raise _error(f'The PAM graph of "{record.title}" could not be read: {e}') from None
    except CommandError:
        raise
    except Exception as e:
        logging.debug('Loading the PAM graph of %s failed', record_uid, exc_info=True)
        raise _error(f'The PAM graph of "{record.title}" could not be read: {e}') from None
    return _ResourceGraph(params, record, record_key, config_uid, dag)


def _decode_content(content, record_key):  # type: (Any, bytes) -> Any
    """Decrypted JSON of an edge's stored content (decrypted with the record key; plain JSON is accepted too)."""
    if isinstance(content, (dict, list)):
        return content
    if isinstance(content, str):
        content = content.encode('utf-8')
    if not isinstance(content, (bytes, bytearray)):
        raise ValueError(f'unexpected content type {type(content).__name__}')
    try:
        plain = decrypt_aes(bytes(content), record_key)
    except Exception:
        plain = bytes(content)
    return json.loads(plain.decode('utf-8'))


def _read_definitions(graph):  # type: (_ResourceGraph) -> List[Dict[str, Any]]
    vertex = graph.vertex
    if vertex is None:
        return []
    edge = _find_highest_path_edge(vertex, graph.record_uid, ENTITLEMENTS_GRAPH_PATH)
    if edge is None or edge.edge_type != EdgeType.DATA or not edge.content:
        return []
    try:
        content = _decode_content(edge.content, graph.record_key)
    except Exception as e:
        logging.debug('Decrypting the entitlements of %s failed', graph.record_uid, exc_info=True)
        raise _error(f'The entitlement definitions of "{graph.record.title}" could not be decrypted: {e}') from None
    return parse_entitlements_content(content)


def _current_meta(vertex):  # type: (Any) -> Optional[bytes]
    """The stored content of the record's ``meta`` edge, when it is the plain JSON object meta always is."""
    edge = _find_highest_path_edge(vertex, vertex.uid, META_GRAPH_PATH)
    if edge is None or edge.edge_type != EdgeType.DATA or not edge.content:
        return None
    content = edge.content.encode('utf-8') if isinstance(edge.content, str) else edge.content
    try:
        meta = json.loads(content)
    except Exception:
        return None
    return bytes(content) if isinstance(meta, dict) else None


def _write_definitions(graph, definitions):  # type: (_ResourceGraph, List[Dict[str, Any]]) -> None
    if graph.dag is None:
        raise _error(f'"{graph.record.title}" is not linked to a PAM Configuration. Link it first with '
                     f'"pam rbi edit --record {graph.record_uid} --configuration <PAM Configuration>".')
    vertex = graph.vertex
    if vertex is None or not vertex.active or not vertex.belongs_to_a_vertex:
        raise _error(f'"{graph.record.title}" is not in the PAM graph of its PAM Configuration. Link it with '
                     f'"pam rbi edit --record {graph.record_uid} --configuration {graph.config_uid}".')
    if _can_edit(graph.params, graph.record_uid) is False:
        raise _error(f'You do not have permission to edit "{graph.record.title}".')

    encrypted = encrypt_aes(serialize_entitlement_definitions(definitions), graph.record_key)
    if not _write_resource_data_edge(graph.dag, graph.record_uid, ENTITLEMENTS_GRAPH_PATH, encrypted):
        raise _error(f'The entitlement definitions of "{graph.record.title}" could not be written.')
    # Like KRouter's configure_resource, keep meta the newest DATA edge: some readers take the newest one as meta.
    # path_aware: the graph's default would treat the entitlements edge just added as meta's prior version.
    meta = _current_meta(vertex)
    if meta is not None:
        vertex.add_data(content=meta, path=META_GRAPH_PATH, needs_encryption=False, path_aware=True)
    try:
        graph.dag.save()
    except Exception as e:
        logging.debug('Saving the entitlements of %s failed', graph.record_uid, exc_info=True)
        raise _error(f'The entitlement definitions of "{graph.record.title}" could not be saved: {e}') from None


# ---------------------------------------------------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------------------------------------------------

def load_entitlement_definitions(params, record_uid):  # type: (Any, str) -> List[Dict[str, Any]]
    """The entitlement definitions of a PAM Cloud record, as dicts in the Gateway's JSON shape.

    ``[]`` when the record has none, including when it is not linked to a PAM Configuration. Raises CommandError
    when the record is not a PAM Cloud record, or when its graph or definitions cannot be read.
    """
    return _read_definitions(_open_graph(params, record_uid))


def save_entitlement_definitions(params, record_uid, definitions):  # type: (Any, str, List[Dict[str, Any]]) -> None
    """Validate *definitions* and store them as the record's whole list. Other edges of the record are not changed."""
    validate_entitlement_definitions(definitions)
    _write_definitions(_open_graph(params, record_uid), definitions)


def update_entitlement_definitions(params, record_uid, change):
    # type: (Any, str, Callable[[List[Dict[str, Any]]], List[Dict[str, Any]]]) -> List[Dict[str, Any]]
    """Read the record's definitions, apply *change* to a copy, validate and store the result in the same graph
    session. Returns the stored list."""
    graph = _open_graph(params, record_uid)
    current = _read_definitions(graph)
    updated = change(json.loads(json.dumps(current)))
    validate_entitlement_definitions(updated)
    _write_definitions(graph, updated)
    return updated


def write_entitlement_definitions_to_graph(params, record_uid, definitions, graph, config_uid=None):
    # type: (Any, str, List[Dict[str, Any]], DAG, Optional[str]) -> bool
    """``pam project import/extend``: add the definitions of a record the import creates to the caller's deferred
    graph, which the caller saves. Write them before the record's ``meta`` edge so meta stays the newest DATA edge."""
    try:
        validate_entitlement_definitions(definitions)
    except CommandError as err:
        logging.error('Entitlement definitions of %s not written: %s', record_uid, err.message)
        return False
    resolved = _resolve_resource_settings_inputs(params, record_uid, {}, config_uid)
    if resolved is None:
        return False
    record_key, _ = resolved
    encrypted = encrypt_aes(serialize_entitlement_definitions(definitions), record_key)
    return _write_resource_data_edge(graph, record_uid, ENTITLEMENTS_GRAPH_PATH, encrypted)
