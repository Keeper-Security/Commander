import json
import logging
from .tunnel_helpers import generate_random_bytes, get_config_uid
from ....keeper_dag import DAG, EdgeType
from ....keeper_dag.connection.commander import Connection
from ....keeper_dag.types import RefType, PamGraphId
from ....keeper_dag.vertex import DAGVertex
from ....discovery_common.types import UserAclRotationSettings, UserAcl
from ....display import bcolors
from ....vault import PasswordRecord, TypedRecord
from ....proto import pam_pb2, router_pb2
from ...pam._layer_b import should_fallback_on_layer_b_error
from keeper_secrets_manager_core.utils import url_safe_str_to_bytes


META_PATH = 'meta'
PROFILE_LINK_PATH = 'profile'


def get_vertex_content(vertex, path=META_PATH):
    """Content of the vertex's DATA edge for ``path`` (default: the ``meta`` edge).

    ``vertex.content_as_dict`` returns the newest DATA edge of ANY path, and the TunnelDAG
    graph is not path-aware. A resource can carry several DATA edges (``meta``,
    ``jit_settings``, ``ai_settings``, ...), so once ``jit_settings`` or ``ai_settings`` is
    written the old read returned that edge instead of ``meta``. ``set_resource_allowed``
    then sent it back as the resource's meta, without a ``version``.
    For ``meta``, a legacy edge written without a path tag is still honoured, but never an
    edge belonging to a different path.
    """
    if vertex is None:
        return None
    try:
        edge = vertex.get_data(path=path, path_aware=True)
        if edge is None and path == META_PATH:
            edge = vertex.get_data(path=None, path_aware=True)
        content = edge.content_as_dict if edge is not None else None
        if content is not None and not isinstance(content, dict):
            logging.warning("Ignoring non-object DAG %s content (%s)", path, type(content).__name__)
            return None
        return content
    except Exception as e:
        import logging
        logging.debug(f"Error getting vertex content: {e}")
        return None


def _get_allowed_settings(content, settings_name='allowedSettings'):
    """Return an allowed-settings object, ignoring malformed non-object values."""
    if not isinstance(content, dict):
        return {}
    settings = content.get(settings_name)
    return settings if isinstance(settings, dict) else {}


# Resource meta version (int). Vault uses version >= 1 to read launch credentials from ACL.
# In set_resource_allowed: meta_version=None or 0 -> legacy (no version in meta); 1 -> v1.
# Future: add RESOURCE_META_VERSION_V2, etc. and handle them in build_resource_meta().
RESOURCE_META_VERSION_V1 = 1


def build_resource_meta_v1(allowed_settings, rotate_on_termination=False):
    """
    Build DAG resource meta payload in v1 format so vault uses ACL is_launch_credential for launch.
    Returns dict: {"version": <int>, "allowedSettings": allowed_settings, "rotateOnTermination": bool}.
    """
    if not isinstance(allowed_settings, dict):
        allowed_settings = {}
    return {
        "version": int(RESOURCE_META_VERSION_V1),
        "allowedSettings": dict(allowed_settings),
        "rotateOnTermination": bool(rotate_on_termination),
    }


def build_resource_meta(version, allowed_settings, rotate_on_termination=False):
    """
    Build DAG resource meta payload for the given version (int).
    version=1 -> v1 format; other values can be added for v2, v3, etc.
    """
    if version == RESOURCE_META_VERSION_V1:
        return build_resource_meta_v1(allowed_settings, rotate_on_termination)
    # Future: elif version == RESOURCE_META_VERSION_V2: return build_resource_meta_v2(...)
    raise ValueError(f"Unsupported resource meta version: {version}")


def ensure_resource_meta_v1(content):
    """
    Ensure existing meta content has version 1 and rotateOnTermination (for re-writes).
    Returns a copy with version=<int> and rotateOnTermination default False if missing.
    """
    if content is None:
        return build_resource_meta_v1({}, False)
    out = dict(content)
    out["version"] = int(RESOURCE_META_VERSION_V1)
    if "rotateOnTermination" not in out:
        out["rotateOnTermination"] = False
    # Normalize allowedSettings key if content used a different key (e.g. allowedSettings)
    if "allowedSettings" not in out and "allowed_settings" in out:
        out["allowedSettings"] = out.pop("allowed_settings", {})
    if not isinstance(out.get("allowedSettings"), dict):
        out["allowedSettings"] = {}
    else:
        out["allowedSettings"] = dict(out["allowedSettings"])
    return out


def build_configure_resource_meta(content=None):
    """Inclusive meta payload for ``configure_resource`` (Web Vault parity).

    krouter DEEP-MERGES the ``meta`` edge (``mergeJsonEdges`` / ``mergeJson``,
    checked in krouter ``UserRest.kt`` on master and release/1.11.3): keys in the
    request overwrite, keys left out keep their stored value, so
    ``allowedSettings: {}`` changes nothing and a flag can only be set to
    true / false, never removed. (Older routers replaced ``allowedSettings``
    as a whole; Commander still sends the full snapshot, like the Web Vault's
    ``updatePamResourceGraph``, which is harmless with both behaviours.) The
    legacy direct DAG write, used as a fallback, DOES replace the whole edge.
    """
    return ensure_resource_meta_v1(content)


def build_meta_version_upgrade(content=None):
    """Build v1 meta for configure_resource; prefer :func:`build_configure_resource_meta`.

    ``content`` should be the resource's current meta (local vertex and/or
    Layer-B overlay). Passing ``None`` yields empty allowedSettings: with the
    current router (deep merge) that leaves the stored flags as they are, but
    the legacy direct DAG fallback would replace the edge and lose them.
    """
    return build_configure_resource_meta(content)


class TunnelDAG:
    # set by commands that configure a PAM profile; configure_resource then marks the record as a profile
    pam_profile_uid = None
    pam_profile_protocol = None

    def __init__(self, params, encrypted_session_token, encrypted_transmission_key, record_uid: str,
                 is_config=False, transmission_key=None):
        config_uid = None
        if not is_config:
            config_uid = get_config_uid(params, encrypted_session_token, encrypted_transmission_key, record_uid)
        if not config_uid:
            config_uid = record_uid
        self.params = params  # retained for Layer-B router_configure_resource calls
        self.record = PasswordRecord()
        self.record.record_uid = config_uid
        self.record.record_key = generate_random_bytes(32)
        self.encrypted_session_token = encrypted_session_token
        self.encrypted_transmission_key = encrypted_transmission_key
        self.transmission_key = transmission_key
        self.conn = Connection(params=params,
                               encrypted_transmission_key=self.encrypted_transmission_key,
                               encrypted_session_token=self.encrypted_session_token,
                               transmission_key=self.transmission_key,
                               use_read_protobuf=False,
                               use_write_protobuf=False
                               )
        self.linking_dag = DAG(conn=self.conn, record=self.record,
                               graph_id=PamGraphId.PAM.value)
        try:
            self.linking_dag.load()
        except Exception as e:
            import logging
            logging.debug(f"Error loading config: {e}")
        self._defer_saves = False

    def get_profile_uid(self, record_uid):
        # a record linked to a PAM profile has a LINK edge with path "profile" to the profile vertex
        vertex = self.linking_dag.get_vertex(record_uid) if self.linking_dag.has_graph else None
        if vertex is None:
            return None
        for edge in vertex.edges:
            if edge and edge.edge_type == EdgeType.LINK and edge.path == PROFILE_LINK_PATH and edge.active:
                return edge.head_uid
        return None

    def settings_owner_uid(self, record_uid):
        # a linked record has no PAM settings of its own and reads the meta of its profile
        return self.get_profile_uid(record_uid) or record_uid

    def get_profile_protocol(self, record_uid):
        profile_uid = self.get_profile_uid(record_uid)
        if not profile_uid:
            return None
        content = self._local_resource_meta(profile_uid)
        return content.get('protocol') if isinstance(content, dict) else None

    def is_pam_profile(self, record_uid):
        vertex = self.linking_dag.get_vertex(record_uid) if self.linking_dag.has_graph else None
        return vertex is not None and vertex.vertex_type == RefType.PAM_PROFILE

    def _profile_meta(self, resource_uid, meta):
        # a profile keeps its protocol in the plaintext meta, so users of linked records can launch without profile access
        if resource_uid == self.pam_profile_uid and self.pam_profile_protocol:
            return {**meta, 'protocol': self.pam_profile_protocol}
        return meta

    def _mark_pam_profile(self, rq, resource_uid):
        if resource_uid == self.pam_profile_uid:
            rq.pamProfile = True
        return rq

    def configure_pam_profile(self, resource_uid):
        # KRouter fixes the vertex type on the first write, so the profile is created by configure_resource
        # with pamProfile, which also links it to the PAM configuration; a legacy DAG write here would create a plain record
        from ...pam.router_helper import router_configure_resource
        meta = self._profile_meta(resource_uid, build_configure_resource_meta(None))
        rq = pam_pb2.PAMResourceConfig(
            recordUid=url_safe_str_to_bytes(resource_uid),
            networkUid=url_safe_str_to_bytes(self.record.record_uid),
            meta=json.dumps(meta).encode(),
            pamProfile=True,
        )
        router_configure_resource(self.params, rq)
        self._sync_local_resource_meta(resource_uid, meta)

    def _persist_graph(self):
        if not getattr(self, '_defer_saves', False):
            self.linking_dag.save()

    def defer_saves(self, enabled: bool = True):
        """When True, suppress intermediate graph saves until final flush."""
        self._defer_saves = enabled

    def _sync_local_resource_meta(self, resource_uid, meta_payload):
        """Remember meta applied via Layer-B so later inclusive writes keep flags."""
        if not hasattr(self, '_resource_meta_overlay'):
            self._resource_meta_overlay = {}
        if isinstance(meta_payload, dict):
            self._resource_meta_overlay[resource_uid] = dict(meta_payload)

    def _local_resource_meta(self, resource_uid, resource_vertex=None):
        """Current resource meta: Layer-B overlay wins over in-memory vertex."""
        overlay = getattr(self, '_resource_meta_overlay', {}).get(resource_uid)
        if overlay is not None:
            return dict(overlay)
        if resource_vertex is None:
            resource_vertex = self.linking_dag.get_vertex(resource_uid)
        return get_vertex_content(resource_vertex)

    def resource_belongs_to_config(self, resource_uid):
        if not self.linking_dag.has_graph:
            return False
        resource_vertex = self.linking_dag.get_vertex_by_uid(resource_uid)
        config_vertex = self.linking_dag.get_vertex_by_uid(self.record.record_uid)
        return resource_vertex and config_vertex.has(resource_vertex, EdgeType.LINK)

    def user_belongs_to_config(self, user_uid):
        if not self.linking_dag.has_graph:
            return False
        user_vertex = self.linking_dag.get_vertex_by_uid(user_uid)
        config_vertex = self.linking_dag.get_vertex_by_uid(self.record.record_uid)
        res_content = False
        if user_vertex and config_vertex and config_vertex.has(user_vertex, EdgeType.ACL):
            acl_edge = user_vertex.get_edge(config_vertex, EdgeType.ACL)
            _content = acl_edge.content_as_dict
            res_content = _content.get('belongs_to', False) if _content else False
        return res_content

    def check_tunneling_enabled_config(self, enable_connections=None, enable_tunneling=None,
                                       enable_rotation=None, enable_session_recording=None,
                                       enable_typescript_recording=None, remote_browser_isolation=None):
        if not self.linking_dag.has_graph:
            return False
        config_vertex = self.linking_dag.get_vertex(self.record.record_uid)
        content = get_vertex_content(config_vertex)
        allowed_settings = _get_allowed_settings(content)
        if not allowed_settings:
            return False

        if enable_connections and not allowed_settings.get("connections"):
            return False
        if enable_tunneling and not allowed_settings.get("portForwards"):
            return False
        if enable_rotation and not allowed_settings.get("rotation"):
            return False
        if allowed_settings.get("connections") and allowed_settings["connections"]:
            if enable_session_recording and not allowed_settings.get("sessionRecording"):
                return False
            if enable_typescript_recording and not allowed_settings.get("typescriptRecording"):
                return False
        if remote_browser_isolation and not allowed_settings.get("remoteBrowserIsolation"):
            return False
        return True

    @staticmethod
    def _convert_allowed_setting(value):
        """Converts on/off/default|any to True/False/None"""
        if value is None or isinstance(value, bool):
            return value
        return {"on": True, "off": False}.get(str(value).lower(), None)

    @classmethod
    def _is_allowed_setting_default_reset(cls, value):
        """True when input is on/off/default and resolves to default (remove key)."""
        return value is not None and cls._convert_allowed_setting(value) is None

    def edit_tunneling_config(self, connections=None, tunneling=None,
                              rotation=None, session_recording=None,
                              typescript_recording=None,
                              remote_browser_isolation=None,
                              ai_enabled=None, ai_session_terminate=None):
        resetting_allowed_settings = any(
            self._is_allowed_setting_default_reset(v)
            for v in (
                connections, tunneling, rotation, session_recording,
                typescript_recording, remote_browser_isolation,
                ai_enabled, ai_session_terminate,
            )
        )
        config_vertex = self.linking_dag.get_vertex(self.record.record_uid)
        if config_vertex is None:
            config_vertex = self.linking_dag.add_vertex(uid=self.record.record_uid, vertex_type=RefType.PAM_NETWORK)

        if config_vertex.vertex_type != RefType.PAM_NETWORK:
            config_vertex.vertex_type = RefType.PAM_NETWORK
        content = get_vertex_content(config_vertex)
        if content and _get_allowed_settings(content):
            content = {'allowedSettings': dict(_get_allowed_settings(content))}

        if not isinstance(content, dict):
            content = {'allowedSettings': {}}
        if 'allowedSettings' not in content:
            content['allowedSettings'] = {}
        elif not isinstance(content['allowedSettings'], dict):
            logging.warning("Ignoring malformed allowedSettings on PAM Configuration %s",
                            self.record.record_uid)
            content['allowedSettings'] = {}

        allowed_settings = content['allowedSettings']
        dirty = False

        # When no value in allowedSettings: client will substitute with default
        # rotation defaults to True, everything else defaults to False

        # switching to 3-state on/off/default: on/true, off/false,
        # None = Keep existing, 'default' = Reset to default (remove from dict)
        if connections is not None:
            connections = self._convert_allowed_setting(connections)
            if connections != allowed_settings.get("connections", None):
                dirty = True
                if connections is None:
                    allowed_settings.pop("connections", None)
                else:
                    allowed_settings["connections"] = connections

        if tunneling is not None:
            tunneling = self._convert_allowed_setting(tunneling)
            if tunneling != allowed_settings.get("portForwards", None):
                dirty = True
                if tunneling is None:
                    allowed_settings.pop("portForwards", None)
                else:
                    allowed_settings["portForwards"] = tunneling

        if rotation is not None:
            rotation = self._convert_allowed_setting(rotation)
            if rotation != allowed_settings.get("rotation", None):
                dirty = True
                if rotation is None:
                    allowed_settings.pop("rotation", None)
                else:
                    allowed_settings["rotation"] = rotation

        if session_recording is not None:
            session_recording = self._convert_allowed_setting(session_recording)
            if session_recording != allowed_settings.get("sessionRecording", None):
                dirty = True
                if session_recording is None:
                    allowed_settings.pop("sessionRecording", None)
                else:
                    allowed_settings["sessionRecording"] = session_recording

        if typescript_recording is not None:
            typescript_recording = self._convert_allowed_setting(typescript_recording)
            if typescript_recording != allowed_settings.get("typescriptRecording", None):
                dirty = True
                if typescript_recording is None:
                    allowed_settings.pop("typescriptRecording", None)
                else:
                    allowed_settings["typescriptRecording"] = typescript_recording

        if remote_browser_isolation is not None:
            remote_browser_isolation = self._convert_allowed_setting(remote_browser_isolation)
            if remote_browser_isolation != allowed_settings.get("remoteBrowserIsolation", None):
                dirty = True
                if remote_browser_isolation is None:
                    allowed_settings.pop("remoteBrowserIsolation", None)
                else:
                    allowed_settings["remoteBrowserIsolation"] = remote_browser_isolation

        if ai_enabled is not None:
            ai_enabled = self._convert_allowed_setting(ai_enabled)
            if ai_enabled != allowed_settings.get("aiEnabled", None):
                dirty = True
                if ai_enabled is None:
                    allowed_settings.pop("aiEnabled", None)
                else:
                    allowed_settings["aiEnabled"] = ai_enabled

        if ai_session_terminate is not None:
            ai_session_terminate = self._convert_allowed_setting(ai_session_terminate)
            if ai_session_terminate != allowed_settings.get("aiSessionTerminate", None):
                dirty = True
                if ai_session_terminate is None:
                    allowed_settings.pop("aiSessionTerminate", None)
                else:
                    allowed_settings["aiSessionTerminate"] = ai_session_terminate

        if dirty:
            # Primary: Layer-B configure_network_graph (permission-checked).
            # The configuration record's allowedSettings belong on the network
            # endpoint, not configure_resource — the latter bypasses per-feature
            # enforcement checks for remoteBrowserIsolation / rotation /
            # connections that the network endpoint enforces server-side.
            #
            # Fallback policy matches the other Layer-B endpoints: strict by
            # default; 404 / RRC denials fall back to legacy DAG-write only
            # when KEEPER_DAG_LB_FALLBACK=1 (per `should_fallback_on_layer_b_error`).
            # Transient errors (5xx, connection, timeout) always propagate.
            from ...pam.router_helper import router_configure_network_graph, get_router_url
            from ...pam._layer_b import is_layer_b_feature_disabled
            host = get_router_url(self.params)
            endpoint = 'configure_network_graph'
            if not resetting_allowed_settings and not is_layer_b_feature_disabled(host, endpoint):
                try:
                    config_uid_bytes = url_safe_str_to_bytes(self.record.record_uid)
                    rq = router_pb2.PAMNetworkConfigurationRequest(
                        recordUid=config_uid_bytes,
                        networkSettings=router_pb2.PAMNetworkSettings(
                            allowedSettings=json.dumps(allowed_settings).encode()
                        ),
                    )
                    router_configure_network_graph(self.params, rq)
                    logging.debug(
                        f"edit_tunneling_config: applied via configure_network_graph for {self.record.record_uid}"
                    )
                    return
                except Exception as err:
                    if not should_fallback_on_layer_b_error(err, host=host, endpoint=endpoint):
                        logging.error(f"configure_network_graph failed (no fallback): {err}", exc_info=True)
                        raise
                    logging.warning(
                        f"configure_network_graph denied/unavailable for {self.record.record_uid}; "
                        f"falling back to legacy DAG-write: {err}"
                    )

            # Fallback: legacy direct DAG-write.
            config_vertex.add_data(content=content, path='meta', needs_encryption=False, path_aware=True)
            self._persist_graph()

    def get_all_owners(self, uid):
        owners = []
        if self.linking_dag.has_graph:
            vertex = self.linking_dag.get_vertex(uid)
            if vertex:
                owners = [owner.uid for owner in vertex.belongs_to_vertices()]
        return owners

    def user_belongs_to_resource(self, user_uid, resource_uid):
        user_vertex = self.linking_dag.get_vertex(user_uid)
        resource_vertex = self.linking_dag.get_vertex(resource_uid)
        res_content = False
        if user_vertex and resource_vertex and resource_vertex.has(user_vertex, EdgeType.ACL):
            acl_edge = user_vertex.get_edge(resource_vertex, EdgeType.ACL)
            _content = acl_edge.content_as_dict
            res_content = _content.get('belongs_to', False) if _content else False
        return res_content

    def get_resource_uid(self, user_uid):
        if not self.linking_dag.has_graph:
            return None
        resources = self.get_all_owners(user_uid)
        if len(resources) > 0:
            for resource in resources:
                if self.user_belongs_to_resource(user_uid, resource):
                    return resource
        return None

    def link_resource_to_config(self, resource_uid):
        config_vertex = self.linking_dag.get_vertex(self.record.record_uid)
        if config_vertex is None:
            config_vertex = self.linking_dag.add_vertex(uid=self.record.record_uid)

        resource_vertex = self.linking_dag.get_vertex(resource_uid)
        if resource_vertex is None:
            resource_vertex = self.linking_dag.add_vertex(uid=resource_uid)

        if not config_vertex.has(resource_vertex, EdgeType.LINK):
            resource_vertex.belongs_to(config_vertex, EdgeType.LINK)
            self._persist_graph()

    def user_linked_to_config_for_noop(self, user_uid):
        if not self.linking_dag.has_graph:
            return False
        user_vertex = self.linking_dag.get_vertex_by_uid(user_uid)
        config_vertex = self.linking_dag.get_vertex_by_uid(self.record.record_uid)
        if not (user_vertex and config_vertex and config_vertex.has(user_vertex, EdgeType.ACL)):
            return False
        acl_edge = user_vertex.get_edge(config_vertex, EdgeType.ACL)
        content = acl_edge.content_as_dict or {}
        rotation_settings = content.get('rotation_settings') or {}
        return bool(rotation_settings.get('noop'))

    def link_user_to_config(self, user_uid):
        config_vertex = self.linking_dag.get_vertex(self.record.record_uid)
        if config_vertex is None:
            config_vertex = self.linking_dag.add_vertex(uid=self.record.record_uid)
        # IAM-user link. Permission-check via set_record_rotation BEFORE the legacy
        # DAG write (server-side set_record_rotation with no
        # resource/saasConfiguration and noop=False permission-checks edit-access
        # on the pamUser record and sets is_iam_user atomically). No legacy fallback
        # - if the call fails, propagate so the unauthorized link is never written.
        self._permission_check_iam_user_link(user_uid)
        self.link_user(user_uid, config_vertex, belongs_to=True, is_iam_user=True)

    def link_user_to_config_noop(self, user_uid):
        """Link a pamUser to a PAM configuration for scripts-only (noop) rotation."""
        if not self.linking_dag.has_graph:
            logging.error("linking graph is empty")
            return False

        config_vertex = self.linking_dag.get_vertex(self.record.record_uid)
        if config_vertex is None:
            config_vertex = self.linking_dag.add_vertex(uid=self.record.record_uid)

        user_vertex = self.linking_dag.get_vertex(user_uid)
        if user_vertex is None:
            user_vertex = self.linking_dag.add_vertex(uid=user_uid, vertex_type=RefType.PAM_USER)

        acl_edge = user_vertex.get_edge(vertex=config_vertex, edge_type=EdgeType.ACL)
        if acl_edge is not None:
            acl = acl_edge.content_as_object(UserAcl)
        else:
            acl = UserAcl.default()

        if acl is not None and acl.rotation_settings is None:
            acl.rotation_settings = UserAclRotationSettings()

        acl.belongs_to = False
        acl.rotation_settings.noop = True
        acl.is_iam_user = False
        acl.is_admin = False

        user_vertex.belongs_to(vertex=config_vertex,
                               edge_type=EdgeType.ACL,
                               content=acl,
                               is_encrypted=False)
        self._persist_graph()
        return True

    def _permission_check_iam_user_link(self, user_uid):
        """Call set_record_rotation(recordUid=user_uid, noop=False) to permission-check
        an is_iam_user link write. Raises on permission denial; no fallback. The
        server enforces edit-access on the pamUser record at the call boundary, so 
        the per-flag check that other Layer-B endpoints do is not needed here."""
        from ...pam.router_helper import router_set_record_rotation_information
        current_record_rotation = self.params.record_rotation_cache.get(user_uid)
        revision = (
            current_record_rotation.get('revision', 0)
            if current_record_rotation else 0
        )
        # IAM link: resourceUid must stay empty so krouter sets isIAM=true
        # (resourceUid.isEmpty && noop=False). Never copy resource_uid from cache.
        rq = router_pb2.RouterRecordRotationRequest(
            recordUid=url_safe_str_to_bytes(user_uid),
            configurationUid=url_safe_str_to_bytes(self.record.record_uid),
            revision=revision,
            resourceUid=b'',
            noop=False,
        )
        router_set_record_rotation_information(self.params, rq)
        logging.debug(
            f"is_iam_user link permission-checked via set_record_rotation for {user_uid}"
        )

    def link_user_to_config_with_options(self, user_uid, is_admin=None, belongs_to=None, is_iam_user=None):
        config_vertex = self.linking_dag.get_vertex(self.record.record_uid)
        if config_vertex is None:
            config_vertex = self.linking_dag.add_vertex(uid=self.record.record_uid)

        # is_iam_user: route through set_record_rotation for the permission check.
        # No legacy fallback for this flag — if the server rejects,
        # propagate rather than write an unauthorized ACL edge locally.
        # is_admin (domain-controller admin on the config vertex): in development
        # server-side but has no new krouter API yet — legacy DAG-write only. When
        # the new API ships, gate the local write below behind it.
        # belongs_to: bare membership, no security-sensitive permission decision;
        # legacy write only.
        if is_iam_user is True:
            self._permission_check_iam_user_link(user_uid)

        source_vertex = config_vertex
        user_vertex = self.linking_dag.get_vertex(user_uid)
        if user_vertex is None:
            user_vertex = self.linking_dag.add_vertex(uid=user_uid, vertex_type=RefType.PAM_USER)

        # switching to 3-state on/off/default: on/true, off/false,
        # None = Keep existing, 'default' = Reset to default (remove from dict)
        states = {'on': True, 'off': False, 'default': '', 'none': None}

        content = {
            "belongs_to": states.get(str(belongs_to).lower()),
            "is_admin": states.get(str(is_admin).lower()),
            "is_iam_user": states.get(str(is_iam_user).lower())
        }
        if user_vertex.vertex_type != RefType.PAM_USER:
            user_vertex.vertex_type = RefType.PAM_USER

        dirty = False
        if source_vertex.has(user_vertex, EdgeType.ACL):
            acl_edge = user_vertex.get_edge(source_vertex, EdgeType.ACL)
            existing_content = acl_edge.content_as_dict or {}
            old_content = existing_content.copy()
            for key in list(existing_content.keys()):
                if content.get(key) is not None:
                    if content[key] == '':
                        existing_content.pop(key)
                    elif content[key] in (True, False):
                        existing_content[key] = content[key]
            content = {k: v for k, v in content.items() if v not in (None, '')}
            for k, v in content.items():
                existing_content.setdefault(k, v)
            if existing_content != old_content:
                dirty = True

            if dirty:
                user_vertex.belongs_to(source_vertex, EdgeType.ACL, content=existing_content)
                # user_vertex.add_data(content=existing_content, needs_encryption=False)
                self._persist_graph()
        else:
            content = {k: v for k, v in content.items() if v not in (None, '')}
            user_vertex.belongs_to(source_vertex, EdgeType.ACL, content=content)
            self._persist_graph()

    def unlink_user_from_resource(self, user_uid, resource_uid) -> bool:
        resource_vertex = self.linking_dag.get_vertex(resource_uid)
        if resource_vertex is None or not self.resource_belongs_to_config(resource_uid):
            print(f"{bcolors.FAIL}Resource {resource_uid} does not belong to the configuration{bcolors.ENDC}")
            return False

        user_vertex = self.linking_dag.get_vertex(user_uid)
        if user_vertex is None or user_vertex.vertex_type != RefType.PAM_USER:
            return False

        if resource_vertex.has(user_vertex, EdgeType.ACL):
            acl_edge = user_vertex.get_edge(resource_vertex, EdgeType.ACL)
            edge_content = acl_edge.content_as_dict or {}
            link_keys = ('belongs_to', 'is_admin')  # "is_iam_user"
            dirty = any(key in link_keys for key in edge_content)
            if dirty:
                for link_key in link_keys:
                    edge_content.pop(link_key, None)
                user_vertex.belongs_to(resource_vertex, EdgeType.ACL, content=edge_content)
                self._persist_graph()
                return True

        return False

    def link_user_to_resource(self, user_uid, resource_uid, is_admin=None, belongs_to=None, is_launch_credential=None):
        if user_uid and resource_uid and user_uid == resource_uid:
            logging.warning(
                f"Skipping ACL link: user_uid and resource_uid are the same ({user_uid})"
            )
            return False
        resource_vertex = self.linking_dag.get_vertex(resource_uid)
        if resource_vertex is None or not self.resource_belongs_to_config(resource_uid):
            print(f"{bcolors.FAIL}Resource {resource_uid} does not belong to the configuration{bcolors.ENDC}")
            return False

        # Layer-B: when setting an admin credential, route through configure_resource
        # for the permission check (addresses the "link unauthorized record as credentials"
        # security finding). On RRC_NOT_ALLOWED* with `KEEPER_DAG_LB_FALLBACK` enabled,
        # fall through to the legacy in-memory + save path.
        # Other flag-only paths (belongs_to / is_launch_credential without is_admin) stay
        # legacy because PAMResourceConfig doesn't model those flags independently.
        # Deferred batch import accumulates local graph edges and flushes later —
        # skip Layer-B so a KRouter 5xx does not abort the run mid-Step-2.
        if is_admin is True and not getattr(self, '_defer_saves', False):
            from ...pam.router_helper import router_configure_resource, get_router_url
            from ...pam._layer_b import is_layer_b_feature_disabled
            host = get_router_url(self.params)
            endpoint = 'configure_resource'
            if not is_layer_b_feature_disabled(host, endpoint):
                try:
                    # adminUid must ride ALONGSIDE connectUsers: krouter only flips
                    # is_admin on an already-existing ACL edge when connectUsers is
                    # present (UserRest.kt:295-318); a standalone adminUid no-ops on
                    # an existing edge (UserRest.kt:331-341). Send the resource's
                    # CURRENT launch credentials as connectUsers so the reconciliation
                    # sets is_admin without clearing any existing launch credential.
                    launch_uids = self.get_launch_credentials(resource_uid)
                    rq = pam_pb2.PAMResourceConfig(
                        recordUid=url_safe_str_to_bytes(resource_uid),
                        networkUid=url_safe_str_to_bytes(self.record.record_uid),
                        adminUid=url_safe_str_to_bytes(user_uid),
                        connectUsers=pam_pb2.UidList(
                            uids=[url_safe_str_to_bytes(u) for u in launch_uids]),
                    )
                    router_configure_resource(self.params, rq)
                    logging.debug(
                        f"link_user_to_resource: admin {user_uid} set on {resource_uid} via configure_resource"
                    )
                    return None
                except Exception as err:
                    if not should_fallback_on_layer_b_error(err, host=host, endpoint=endpoint):
                        logging.error(f"configure_resource failed (no fallback): {err}", exc_info=True)
                        raise
                    logging.warning(
                        f"configure_resource denied/unavailable for {resource_uid}; falling back to legacy "
                        f"DAG-write (KEEPER_DAG_LB_FALLBACK enabled): {err}"
                    )

        self.link_user(user_uid, resource_vertex, is_admin, belongs_to, is_launch_credential=is_launch_credential)
        return None

    def link_user(self, user_uid, source_vertex: DAGVertex, is_admin=None, belongs_to=None, is_iam_user=None,
                  is_launch_credential=None):

        user_vertex = self.linking_dag.get_vertex(user_uid)
        if user_vertex is None:
            user_vertex = self.linking_dag.add_vertex(uid=user_uid, vertex_type=RefType.PAM_USER)

        content = {}
        dirty = False
        if belongs_to is not None:
            content["belongs_to"] = bool(belongs_to)
        if is_admin is not None:
            content["is_admin"] = bool(is_admin)
        if is_iam_user is not None:
            content["is_iam_user"] = bool(is_iam_user)
        if is_launch_credential is not None:
            content["is_launch_credential"] = bool(is_launch_credential)

        if user_vertex.vertex_type != RefType.PAM_USER:
            user_vertex.vertex_type = RefType.PAM_USER

        if source_vertex.has(user_vertex, EdgeType.ACL):
            acl_edge = user_vertex.get_edge(source_vertex, EdgeType.ACL)
            existing_content = acl_edge.content_as_dict or {}
            for key in existing_content:
                if key not in content:
                    content[key] = existing_content[key]
            if content != existing_content:
                dirty = True

            if dirty:
                user_vertex.belongs_to(source_vertex, EdgeType.ACL, content=content)
                # user_vertex.add_data(content=content, needs_encryption=False)
                self._persist_graph()
        else:
            user_vertex.belongs_to(source_vertex, EdgeType.ACL, content=content)
            self._persist_graph()

    def link_saas_user(self, user_uid: str, saas_config_record: TypedRecord, pam_config_record_type: str) -> bool:

        logging.debug("linking saas user")

        if not self.linking_dag.has_graph:
            logging.error("linking graph is empty")
            return False

        configuration_vertex = self.linking_dag.get_root
        if configuration_vertex is None:
            logging.error("cannot find configuration vertex,")
            return False

        user_vertex = self.linking_dag.get_vertex(user_uid)
        if user_vertex is None:
            logging.debug("creating vertex for user")
            user_vertex = self.linking_dag.add_vertex(uid=user_uid, vertex_type=RefType.PAM_USER)

        acl_edge = user_vertex.get_edge(vertex=configuration_vertex, edge_type=EdgeType.ACL)
        if acl_edge is not None:
            logging.debug("have an existing ACL edge between the user and configuration")
            acl = acl_edge.content_as_object(UserAcl)
        else:
            logging.debug("do NOT have an ACL edge between the user and configuration")
            acl = UserAcl.default()

        plugin_field = saas_config_record.get_typed_field('text', 'SaaS Type')
        if plugin_field is None:
            logging.error("cannot get the plugin name from the SaaS configuration")
            return False

        plugin_name = plugin_field.value[0]

        if acl is not None and acl.rotation_settings is None:
            acl.rotation_settings = UserAclRotationSettings()

        logging.debug(f"plugin name is {plugin_name}")
        logging.debug(f"pam configuration record type is {pam_config_record_type}")

        if plugin_name == "AWS Access Key" and pam_config_record_type == "pamAwsConfiguration":
            logging.debug("pam configuration is AWS, the user belongs to the configuration")
            acl.belongs_to = True
        else:
            acl.belongs_to = False

        acl.rotation_settings.noop = True
        acl.is_iam_user = False
        acl.is_admin = False
        acl.rotation_settings.saas_record_uid_list = [saas_config_record.record_uid]

        user_vertex.belongs_to(vertex=configuration_vertex,
                               edge_type=EdgeType.ACL,
                               content=acl,
                               is_encrypted=False)

        self._persist_graph()

        return True

    def get_all_admins(self):
        if not self.linking_dag.has_graph:
            return []
        config_vertex = self.linking_dag.get_vertex(self.record.record_uid)
        if config_vertex is None:
            return []
        admins = []
        for user_vertex in config_vertex.has_vertices(EdgeType.ACL):
            acl_edge = user_vertex.get_edge(config_vertex, EdgeType.ACL)
            if acl_edge:
                content = acl_edge.content_as_dict
                if content.get('is_admin'):
                    admins.append(user_vertex.uid)
        return admins

    def check_if_resource_has_admin(self, resource_uid):
        resource_vertex = self.linking_dag.get_vertex(resource_uid)
        if resource_vertex is None:
            return False
        for user_vertex in resource_vertex.has_vertices(EdgeType.ACL):
            acl_edge = user_vertex.get_edge(resource_vertex, EdgeType.ACL)
            if acl_edge:
                content = acl_edge.content_as_dict
                if content.get('is_admin'):
                    return user_vertex.uid
        return False

    def check_if_resource_has_launch_credential(self, resource_uid):
        resource_vertex = self.linking_dag.get_vertex(resource_uid)
        if resource_vertex is None:
            return False
        for user_vertex in resource_vertex.has_vertices(EdgeType.ACL):
            acl_edge = user_vertex.get_edge(resource_vertex, EdgeType.ACL)
            if acl_edge:
                content = acl_edge.content_as_dict
                if content.get('is_launch_credential'):
                    return user_vertex.uid
        return False

    def get_launch_credentials(self, resource_uid):
        """Return the list of user UIDs currently flagged is_launch_credential on the resource."""
        result = []
        resource_vertex = self.linking_dag.get_vertex(resource_uid)
        if resource_vertex is None:
            return result
        for user_vertex in resource_vertex.has_vertices(EdgeType.ACL):
            acl_edge = user_vertex.get_edge(resource_vertex, EdgeType.ACL)
            if acl_edge:
                content = acl_edge.content_as_dict
                if content and content.get('is_launch_credential'):
                    result.append(user_vertex.uid)
        return result

    def clear_launch_credential_for_resource(self, resource_uid, exclude_user_uid=None):
        """Remove is_launch_credential from all users on a resource except exclude_user_uid."""
        resource_vertex = self.linking_dag.get_vertex(resource_uid)
        if resource_vertex is None:
            return
        dirty = False
        for user_vertex in resource_vertex.has_vertices(EdgeType.ACL):
            if exclude_user_uid and user_vertex.uid == exclude_user_uid:
                continue
            acl_edge = user_vertex.get_edge(resource_vertex, EdgeType.ACL)
            if not acl_edge:
                continue
            edge_content = acl_edge.content_as_dict
            if edge_content and edge_content.get('is_launch_credential'):
                edge_content = dict(edge_content)
                edge_content.pop('is_launch_credential')
                user_vertex.belongs_to(resource_vertex, EdgeType.ACL, content=edge_content)
                dirty = True
        if dirty:
            self._persist_graph()

    def set_launch_credentials(self, resource_uid, launch_uid=None, admin_uid=None):
        """
        Set or clear the launch credential (and optionally the admin) for a resource
        via a single Layer-B configure_resource round-trip.

        krouter's connectUsers field has replacement semantics
        (UserRest.kt:generateResourceConnectionEdges): sending [launch_uid] sets
        is_launch_credential=true on that user AND clears it from every other user on
        the resource; sending [] clears it from every user. The meta field carries
        the v1 upgrade in the same call. This replaces the legacy 2-3 op sequence
        (clear + link + meta-upgrade) with one permission-checked round-trip.

        admin_uid (optional): when given, adminUid is sent in the SAME request as
        connectUsers. This is required for the admin to actually take effect on an
        ALREADY-EXISTING ACL edge: a standalone configure_resource(adminUid) with no
        connectUsers no-ops on an existing edge (UserRest.kt:331-341 only touches
        is_launch_credential), whereas adminUid alongside connectUsers flips is_admin
        on that edge (UserRest.kt:295-318). When admin and launch are different
        users, adminUid must not appear in connectUsers. When they are the same
        pamUser, krouter sets both is_admin and is_launch_credential on one edge
        (UserRest.kt:258-273).

        For a fresh launch_uid (no existing edge), krouter may create the edge with
        belongs_to=null. The local follow-up sets is_launch_credential (and is_admin
        when admin_uid == launch_uid) but does **not** force belongs_to=True —
        Web Vault admin/launch ACLs omit belongs_to; belongs_to is reserved for
        rotation targets (Rotate Now). Prior Step 2 links that already set
        belongs_to (e.g. self-rotating SSH admin) are preserved via edge merge.

        Fallback on RRC_NOT_ALLOWED* (or feature-disabled) with KEEPER_DAG_LB_FALLBACK
        enabled: legacy clear + link (if set) + admin link (if set) + meta-upgrade.
        """
        resource_vertex = self.linking_dag.get_vertex(resource_uid)
        if resource_vertex is None:
            return

        # Inclusive meta (WV parity): send full current allowedSettings snapshot.
        # (krouter deep-merges meta, so omitted flags are kept; the full snapshot
        # is still needed for the legacy DAG-write fallback, which replaces the edge.)
        # Prefer Layer-B overlay from a prior set_resource_allowed in this session.
        content = self._local_resource_meta(resource_uid, resource_vertex)
        upgraded_meta = build_configure_resource_meta(content)
        uids = [url_safe_str_to_bytes(launch_uid)] if launch_uid is not None else []

        from ...pam.router_helper import router_configure_resource, get_router_url
        from ...pam._layer_b import is_layer_b_feature_disabled
        host = get_router_url(self.params)
        endpoint = 'configure_resource'
        if not is_layer_b_feature_disabled(host, endpoint):
            try:
                rq = pam_pb2.PAMResourceConfig(
                    recordUid=url_safe_str_to_bytes(resource_uid),
                    networkUid=url_safe_str_to_bytes(self.record.record_uid),
                    connectUsers=pam_pb2.UidList(uids=uids),
                    meta=json.dumps(self._profile_meta(resource_uid, upgraded_meta)).encode(),
                )
                self._mark_pam_profile(rq, resource_uid)
                if admin_uid is not None:
                    rq.adminUid = url_safe_str_to_bytes(admin_uid)
                router_configure_resource(self.params, rq)
                logging.debug(
                    f"set_launch_credentials: resource={resource_uid} "
                    f"launch_uid={launch_uid} admin_uid={admin_uid} via configure_resource"
                )
                self._sync_local_resource_meta(resource_uid, upgraded_meta)
                if launch_uid is not None:
                    # Web Vault parity: admin/launch ACL is is_admin +
                    # is_launch_credential without belongs_to. belongs_to is for
                    # rotation targets and makes the vault show Rotate Now. Do not
                    # force belongs_to=True here — preserve whatever Step 2 already
                    # set (SSH self-rotating admin keeps belongs_to; MySQL/RDP/VNC
                    # admin stays without it).
                    link_kwargs = dict(is_launch_credential=True)
                    if admin_uid is not None and admin_uid == launch_uid:
                        link_kwargs['is_admin'] = True
                    self.link_user(launch_uid, resource_vertex, **link_kwargs)
                return
            except Exception as err:
                if not should_fallback_on_layer_b_error(err, host=host, endpoint=endpoint):
                    logging.error(f"configure_resource failed (no fallback): {err}", exc_info=True)
                    raise
                logging.warning(
                    f"configure_resource denied/unavailable for {resource_uid}; "
                    f"falling back to legacy DAG-write: {err}"
                )

        self.clear_launch_credential_for_resource(resource_uid, exclude_user_uid=launch_uid)
        if admin_uid is not None:
            # Legacy fallback: admin credential without forcing belongs_to (WV parity).
            # Do not pass belongs_to=False: link_user lets explicit keys win, which would
            # strip belongs_to from a rotation-target admin linked earlier in Step 2.
            self.link_user(admin_uid, resource_vertex, is_admin=True)
        if launch_uid is not None:
            link_kwargs = dict(is_launch_credential=True)
            if admin_uid is not None and admin_uid == launch_uid:
                link_kwargs['is_admin'] = True
            self.link_user_to_resource(launch_uid, resource_uid, **link_kwargs)
        self.upgrade_resource_meta_to_v1(resource_uid)

    def upgrade_resource_meta_to_v1(self, resource_uid):
        """Ensure resource vertex meta has version >= 1 so vault reads ACL launch credentials."""
        resource_vertex = self.linking_dag.get_vertex(resource_uid)
        if resource_vertex is None:
            return
        content = self._local_resource_meta(resource_uid, resource_vertex)
        if content and content.get('version', 0) >= RESOURCE_META_VERSION_V1:
            return
        upgraded = build_configure_resource_meta(content)

        # Primary: Layer-B configure_resource (permission-checked). Send the full
        # inclusive meta snapshot (WV parity); krouter merges it into the stored
        # meta, the legacy fallback replaces the edge with it.
        from ...pam.router_helper import router_configure_resource, get_router_url
        from ...pam._layer_b import is_layer_b_feature_disabled
        host = get_router_url(self.params)
        endpoint = 'configure_resource'
        if not is_layer_b_feature_disabled(host, endpoint):
            try:
                rq = pam_pb2.PAMResourceConfig(
                    recordUid=url_safe_str_to_bytes(resource_uid),
                    networkUid=url_safe_str_to_bytes(self.record.record_uid),
                    meta=json.dumps(self._profile_meta(resource_uid, upgraded)).encode(),
                )
                self._mark_pam_profile(rq, resource_uid)
                router_configure_resource(self.params, rq)
                logging.debug(
                    f"upgrade_resource_meta_to_v1: applied to {resource_uid} via configure_resource"
                )
                self._sync_local_resource_meta(resource_uid, upgraded)
                return
            except Exception as err:
                if not should_fallback_on_layer_b_error(err, host=host, endpoint=endpoint):
                    logging.error(f"configure_resource failed (no fallback): {err}", exc_info=True)
                    raise
                logging.warning(
                    f"configure_resource denied/unavailable for {resource_uid}; "
                    f"falling back to legacy DAG-write: {err}"
                )

        # Fallback: legacy direct DAG-write.
        resource_vertex.add_data(content=upgraded, path='meta', needs_encryption=False)
        self._sync_local_resource_meta(resource_uid, upgraded)
        self._persist_graph()

    def check_if_resource_allowed(self, resource_uid, setting):
        content = self._local_resource_meta(self.settings_owner_uid(resource_uid))
        return _get_allowed_settings(content).get(setting, False)

    def get_resource_setting(self, resource_uid: str, settings_name: str, setting: str) -> str:
        # Settings are tri-state (on|off|default) mapped to true|false|missing in JSON
        # When set to "default" (missing from JSON) that means look higher up the hierarchy
        # ex. rotation: user -> machine -> pam_config -> Gobal Default settings
        # Note: Different clients (even different client versions)
        # may have different view on these defaults (Commander, Web Vault, etc.)
        content = self._local_resource_meta(self.settings_owner_uid(resource_uid))
        res = ''
        if content and isinstance(content, dict):
            if settings_name in content and isinstance(content[settings_name], dict):
                if setting in content[settings_name]:
                    value = content[settings_name][setting]
                    if isinstance(value, bool):
                        res = {True: 'on', False: 'off'}[value]
                    else:
                        res = str(value)
                else:
                    res = 'default'

        return res

    @staticmethod
    def _router_resource_meta(meta_payload, allowed_settings_name):
        """Shape meta for configure_resource: the router only accepts allowedSettings
        (plus version/rotateOnTermination/...) at top level, so fold a custom
        settings key (e.g. pamRemoteBrowserSettings) into allowedSettings."""
        if allowed_settings_name == 'allowedSettings' or allowed_settings_name not in meta_payload:
            return meta_payload
        meta = {k: v for k, v in meta_payload.items() if k != allowed_settings_name}
        meta['allowedSettings'] = {**meta.get('allowedSettings', {}), **meta_payload[allowed_settings_name]}
        return meta

    def set_resource_allowed(self, resource_uid, tunneling=None, connections=None, rotation=None,
                             session_recording=None, typescript_recording=None, remote_browser_isolation=None,
                             ai_enabled=None, ai_session_terminate=None,
                             allowed_settings_name='allowedSettings', is_config=False,
                             v_type: RefType=str(RefType.PAM_MACHINE), meta_version=None,
                             rotate_on_termination=None, default_elevation_time=None,
                             update_services=None):
        # default_elevation_time: JIT "Expire privilege after" in MILLISECONDS (int), stored on the
        #   plaintext meta edge (`defaultElevationTime`), NOT in the encrypted jit_settings blob.
        # update_services: bool, Vault "Update services" (default on); stored as meta
        #   `no_update_services = not update_services`.
        # NB: meta `locked` is back-end controlled and is deliberately never a parameter here.
        resetting_allowed_settings = any(
            self._is_allowed_setting_default_reset(v)
            for v in (
                connections, tunneling, rotation, session_recording,
                typescript_recording, remote_browser_isolation,
                ai_enabled, ai_session_terminate,
            )
        )
        v_type = RefType(v_type)
        allowed_ref_types = [RefType.PAM_MACHINE, RefType.PAM_DATABASE, RefType.PAM_DIRECTORY, RefType.PAM_BROWSER]
        if v_type not in allowed_ref_types:
            # default to machine
            v_type = RefType.PAM_MACHINE

        resource_vertex = self.linking_dag.get_vertex(resource_uid)
        if resource_vertex is None:
            resource_vertex = self.linking_dag.add_vertex(uid=resource_uid, vertex_type=v_type)

        if resource_vertex.vertex_type not in allowed_ref_types:
            resource_vertex.vertex_type = v_type
        if is_config:
            resource_vertex.vertex_type = RefType.PAM_NETWORK
        dirty = False
        content = self._local_resource_meta(resource_uid, resource_vertex)
        if not isinstance(content, dict):
            content = {allowed_settings_name: {}}
            dirty = True
        else:
            # Mutate a copy so overlay / vertex originals stay intact until sync.
            content = dict(content)
            if isinstance(content.get(allowed_settings_name), dict):
                content[allowed_settings_name] = dict(content[allowed_settings_name])
        if allowed_settings_name not in content:
            content[allowed_settings_name] = {}
            dirty = True
        elif not isinstance(content[allowed_settings_name], dict):
            logging.warning("Ignoring malformed %s on PAM resource %s",
                            allowed_settings_name, resource_uid)
            content[allowed_settings_name] = {}
            dirty = True

        settings = content[allowed_settings_name]

        # When no value in allowedSettings: client will substitute with default
        # rotation defaults to True, everything else defaults to False

        # switching to 3-state on/off/default: on/true, off/false,
        # None = Keep existing, 'default' = Reset to default (remove from dict)
        if connections is not None:
            connections = self._convert_allowed_setting(connections)
            if connections != settings.get("connections", None):
                dirty = True
                if connections is None:
                    settings.pop("connections", None)
                else:
                    settings["connections"] = connections

        if tunneling is not None:
            tunneling = self._convert_allowed_setting(tunneling)
            if tunneling != settings.get("portForwards", None):
                dirty = True
                if tunneling is None:
                    settings.pop("portForwards", None)
                else:
                    settings["portForwards"] = tunneling

        if rotation is not None:
            rotation = self._convert_allowed_setting(rotation)
            if rotation != settings.get("rotation", None):
                dirty = True
                if rotation is None:
                    settings.pop("rotation", None)
                else:
                    settings["rotation"] = rotation

        if session_recording is not None:
            session_recording = self._convert_allowed_setting(session_recording)
            if session_recording != settings.get("sessionRecording", None):
                dirty = True
                if session_recording is None:
                    settings.pop("sessionRecording", None)
                else:
                    settings["sessionRecording"] = session_recording

        if typescript_recording is not None:
            typescript_recording = self._convert_allowed_setting(typescript_recording)
            if typescript_recording != settings.get("typescriptRecording", None):
                dirty = True
                if typescript_recording is None:
                    settings.pop("typescriptRecording", None)
                else:
                    settings["typescriptRecording"] = typescript_recording

        if remote_browser_isolation is not None:
            remote_browser_isolation = self._convert_allowed_setting(remote_browser_isolation)
            if remote_browser_isolation != settings.get("remoteBrowserIsolation", None):
                dirty = True
                if remote_browser_isolation is None:
                    settings.pop("remoteBrowserIsolation", None)
                else:
                    settings["remoteBrowserIsolation"] = remote_browser_isolation

        if ai_enabled is not None:
            ai_enabled = self._convert_allowed_setting(ai_enabled)
            if ai_enabled != settings.get("aiEnabled", None):
                dirty = True
                if ai_enabled is None:
                    settings.pop("aiEnabled", None)
                else:
                    settings["aiEnabled"] = ai_enabled

        if ai_session_terminate is not None:
            ai_session_terminate = self._convert_allowed_setting(ai_session_terminate)
            if ai_session_terminate != settings.get("aiSessionTerminate", None):
                dirty = True
                if ai_session_terminate is None:
                    settings.pop("aiSessionTerminate", None)
                else:
                    settings["aiSessionTerminate"] = ai_session_terminate

        if rotate_on_termination is not None:
            if content is None:
                content = {allowed_settings_name: {}}
                dirty = True
            current_rot = bool(content.get("rotateOnTermination", False))
            if rotate_on_termination != current_rot:
                dirty = True
                content = ensure_resource_meta_v1(dict(content))
                content["rotateOnTermination"] = bool(rotate_on_termination)

        explicit_meta = {}  # meta keys set by this call; the v1 rebuild below would otherwise drop them
        if default_elevation_time is not None:
            if content is None:
                content = {allowed_settings_name: {}}
                dirty = True
            dur = int(default_elevation_time)
            if content.get("defaultElevationTime") != dur:
                dirty = True
                content = dict(content)
                content["defaultElevationTime"] = dur
            explicit_meta["defaultElevationTime"] = dur

        if update_services is not None:
            if content is None:
                content = {allowed_settings_name: {}}
                dirty = True
            no_update = not bool(update_services)
            if bool(content.get("no_update_services", False)) != no_update or "no_update_services" not in content:
                dirty = True
                content = dict(content)
                content["no_update_services"] = no_update
            explicit_meta["no_update_services"] = no_update

        if dirty:
            # Compute the meta payload (same shape legacy would write).
            # krouter rejects decreasing meta.version (null/0 after a prior v1).
            # Always emit version=1 when writing resource meta — Web Vault parity.
            if meta_version is not None and meta_version != 0:
                meta_payload = build_resource_meta(
                    meta_version,
                    content.get(allowed_settings_name, {}),
                    rotate_on_termination=bool(content.get("rotateOnTermination", False)),
                )
            else:
                meta_payload = dict(content) if isinstance(content, dict) else {}
                meta_payload["version"] = int(RESOURCE_META_VERSION_V1)
                if "rotateOnTermination" not in meta_payload:
                    meta_payload["rotateOnTermination"] = False
                # Standard resources use allowedSettings; RBI may use a custom key.
                if allowed_settings_name == "allowedSettings":
                    if not isinstance(meta_payload.get("allowedSettings"), dict):
                        meta_payload["allowedSettings"] = {}
                    else:
                        meta_payload["allowedSettings"] = dict(meta_payload["allowedSettings"])
                elif allowed_settings_name not in meta_payload or not isinstance(
                    meta_payload.get(allowed_settings_name), dict
                ):
                    meta_payload[allowed_settings_name] = {}
            meta_payload.update(explicit_meta)

            # Primary: Layer-B (permission-checked). is_config=True writes the
            # config record's network-level allowedSettings via configure_network_graph
            # (the same endpoint edit_tunneling_config uses). is_config=False writes
            # a resource's meta via configure_resource(meta=...); the router decodes
            # meta into a fixed schema BEFORE merging and rejects unknown top-level
            # keys, so custom settings names are folded into allowedSettings (see
            # _router_resource_meta). Same fallback policy as edit_tunneling_config and
            # link_user_to_resource: strict by default, opt INTO legacy fallback
            # via KEEPER_DAG_LB_FALLBACK=1.
            # Deferred batch import writes meta into the local graph and flushes
            # later — skip Layer-B so a KRouter 5xx does not abort mid-Step-2.
            from ...pam.router_helper import (
                router_configure_resource, router_configure_network_graph, get_router_url
            )
            from ...pam._layer_b import is_layer_b_feature_disabled
            host = get_router_url(self.params)
            defer = getattr(self, '_defer_saves', False)

            if not defer and not resetting_allowed_settings and is_config:
                endpoint = 'configure_network_graph'
                if not is_layer_b_feature_disabled(host, endpoint):
                    try:
                        inner_settings = meta_payload.get(allowed_settings_name, {})
                        rq = router_pb2.PAMNetworkConfigurationRequest(
                            recordUid=url_safe_str_to_bytes(resource_uid),
                            networkSettings=router_pb2.PAMNetworkSettings(
                                allowedSettings=json.dumps(inner_settings).encode()
                            ),
                        )
                        router_configure_network_graph(self.params, rq)
                        logging.debug(
                            f"set_resource_allowed: applied to config {resource_uid} via configure_network_graph"
                        )
                        self._sync_local_resource_meta(resource_uid, meta_payload)
                        return
                    except Exception as err:
                        if not should_fallback_on_layer_b_error(err, host=host, endpoint=endpoint):
                            logging.error(f"configure_network_graph failed (no fallback): {err}", exc_info=True)
                            raise
                        logging.warning(
                            f"configure_network_graph denied/unavailable for config {resource_uid}; "
                            f"falling back to legacy DAG-write: {err}"
                        )
            elif not defer and not resetting_allowed_settings:
                endpoint = 'configure_resource'
                if not is_layer_b_feature_disabled(host, endpoint):
                    try:
                        # no_update_services travels in the dedicated updateServices field
                        # (Vault parity; KRouter gates it with the rotation enforcement).
                        lb_meta = {k: v for k, v in meta_payload.items() if k != 'no_update_services'}
                        rq = pam_pb2.PAMResourceConfig(
                            recordUid=url_safe_str_to_bytes(resource_uid),
                            networkUid=url_safe_str_to_bytes(self.record.record_uid),
                            meta=json.dumps(self._profile_meta(
                                resource_uid, self._router_resource_meta(lb_meta, allowed_settings_name))).encode(),
                        )
                        self._mark_pam_profile(rq, resource_uid)
                        if 'no_update_services' in explicit_meta:
                            rq.updateServices = not explicit_meta['no_update_services']
                        router_configure_resource(self.params, rq)
                        logging.debug(
                            f"set_resource_allowed: applied to resource {resource_uid} via configure_resource"
                        )
                        self._sync_local_resource_meta(resource_uid, meta_payload)
                        return
                    except Exception as err:
                        if not should_fallback_on_layer_b_error(err, host=host, endpoint=endpoint):
                            logging.error(f"configure_resource failed (no fallback): {err}", exc_info=True)
                            raise
                        logging.warning(
                            f"configure_resource denied/unavailable for resource {resource_uid}; "
                            f"falling back to legacy DAG-write: {err}"
                        )

            # Fallback: legacy direct DAG-write (also used when resetting any
            # allowedSettings key to default — krouter mergeJson never deletes
            # keys absent from a Layer-B payload).
            # The legacy write replaces the WHOLE meta edge (Layer-B is merged
            # server-side), and the v1 payload above is rebuilt from only
            # version / allowedSettings / rotateOnTermination: carry over every
            # other key already on the edge (locked, defaultElevationTime,
            # no_update_services, idpConfigUid, ...) so they are never erased.
            legacy_payload = self._preserve_unmanaged_meta_keys(meta_payload, content)
            resource_vertex.add_data(content=legacy_payload, path='meta', needs_encryption=False)
            self._sync_local_resource_meta(resource_uid, legacy_payload)
            self._persist_graph()

    @staticmethod
    def _preserve_unmanaged_meta_keys(payload, existing):
        """Return ``payload`` plus every key of ``existing`` that ``payload`` lacks.

        Used before a legacy whole-edge ``meta`` write. ``payload`` always wins
        for the keys it carries (version, allowedSettings, rotateOnTermination).
        NB: ``locked`` is controlled by the back-end; this only keeps whatever
        value is already on the edge, it never sets one.
        """
        out = dict(payload) if isinstance(payload, dict) else {}
        if isinstance(existing, dict):
            for key, value in existing.items():
                if key not in out:
                    out[key] = value
        return out

    def is_tunneling_config_set_up(self, resource_uid):
        if not self.linking_dag.has_graph:
            return False
        resource_vertex = self.linking_dag.get_vertex(resource_uid)
        config_vertex = self.linking_dag.get_vertex(self.record.record_uid)
        return resource_vertex and config_vertex and config_vertex in resource_vertex.belongs_to_vertices()

    def remove_from_dag(self, uid):
        if not self.linking_dag.has_graph:
            return True

        vertex = self.linking_dag.get_vertex(uid)
        if vertex is None:
            return True

        vertex.delete()
        self.linking_dag.save(confirm=True)
        return None

    def print_tunneling_config(self, record_uid, pam_settings=None, config_uid=None):
        if not pam_settings and not config_uid:
            return
        self.linking_dag.load()
        vertex = self.linking_dag.get_vertex(record_uid)
        content = get_vertex_content(vertex)
        config_id = config_uid if config_uid else pam_settings.value[0].get('configUid') if pam_settings else None
        allowed_settings = _get_allowed_settings(content)
        if allowed_settings:
            print(f"{bcolors.OKGREEN}Settings configured for {record_uid}{bcolors.ENDC}")
            port_forwarding = f"{bcolors.OKBLUE}Enabled" if allowed_settings.get('portForwards') else \
                f"{bcolors.WARNING}Disabled"
            rotation = f"{bcolors.WARNING}Disabled" if (allowed_settings.get('rotation') and not allowed_settings['rotation']) else f"{bcolors.OKBLUE}Enabled"
            print(f"{bcolors.OKGREEN}\tRotation: {rotation}{bcolors.ENDC}")
            print(f"{bcolors.OKGREEN}\tTunneling: {port_forwarding}{bcolors.ENDC}")
            ai_enabled = f"{bcolors.OKBLUE}Enabled" if allowed_settings.get('aiEnabled') else \
                f"{bcolors.WARNING}Disabled"
            ai_terminate = f"{bcolors.OKBLUE}Enabled" if allowed_settings.get('aiSessionTerminate') else \
                f"{bcolors.WARNING}Disabled"
            print(f"{bcolors.OKGREEN}\tAI threat detection: {ai_enabled}{bcolors.ENDC}")
            print(f"{bcolors.OKGREEN}\tAI terminate session on detection: {ai_terminate}{bcolors.ENDC}")

            print(f"{bcolors.OKGREEN}Configuration: {config_id} {bcolors.ENDC}")
            if config_id is not None:
                config_vertex = self.linking_dag.get_vertex(self.record.record_uid)
                config_content = get_vertex_content(config_vertex)
                config_allowed_settings = _get_allowed_settings(config_content)
                if config_allowed_settings:
                    config_port_forwarding = f"{bcolors.OKBLUE}Enabled" if (
                        config_allowed_settings.get('portForwards')) else \
                        f"{bcolors.WARNING}Disabled"
                    config_rotation = f"{bcolors.WARNING}Disabled" if (config_allowed_settings.get('rotation') and
                                                                       not config_allowed_settings['rotation']) else \
                        f"{bcolors.OKBLUE}Enabled"
                    print(f"{bcolors.OKGREEN}\tRotation: {config_rotation}{bcolors.ENDC}")
                    print(f"{bcolors.OKGREEN}\tTunneling: {config_port_forwarding}{bcolors.ENDC}")
                    config_ai_enabled = f"{bcolors.OKBLUE}Enabled" if config_allowed_settings.get('aiEnabled') else \
                        f"{bcolors.WARNING}Disabled"
                    config_ai_terminate = f"{bcolors.OKBLUE}Enabled" if config_allowed_settings.get('aiSessionTerminate') else \
                        f"{bcolors.WARNING}Disabled"
                    print(f"{bcolors.OKGREEN}\tAI threat detection: {config_ai_enabled}{bcolors.ENDC}")
                    print(f"{bcolors.OKGREEN}\tAI terminate session on detection: {config_ai_terminate}{bcolors.ENDC}")
