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
import copy
import dataclasses
import itertools
import json
import logging
import os
from enum import Enum
from functools import partial
from typing import Callable, Dict, List, Optional, Set, Tuple

from .base import PAM_CONFIG_TYPES, PAM_IMPORT_RESOURCE_TYPES
from ..base import Command
from ..pam.config_facades import PamConfigurationRecordFacade
from .nsf_helpers import get_folder_record_uids
from .record_loader import iter_accessible_record_uids, load_pam_record
from ... import utils, vault
from ...display import bcolors
from ...recordv3 import RecordV3
from ...subfolder import find_folders as find_record_folders
from ...keeper_dag import EdgeType
from .export_settings import options_from_graph, pam_settings_to_import, workflow_to_import
from .update_schema import SECRET_CONNECTION_KEYS
from ..tunnel.port_forward.TunnelGraph import get_vertex_content
from ...keeper_dag.types import PamGraphId
from .vault_reader import build_graph_state, make_dag_loader
from ..pam import gateway_helper
from .nsf_helpers import get_ksm_app_folders

_RECORD_TYPE_TO_ENV = {
    "pamNetworkConfiguration": "local",
    "pamAwsConfiguration": "aws",
    "pamAzureConfiguration": "azure",
    "pamDomainConfiguration": "domain",
    "pamGcpConfiguration": "gcp",
    "pamOciConfiguration": "oci",
}

_DAG_KEY_TO_JSON = {
    "connections": "connections",
    "portForwards": "tunneling",
    "rotation": "rotation",
    "remoteBrowserIsolation": "remote_browser_isolation",
    "sessionRecording": "graphical_session_recording",
    "typescriptRecording": "text_session_recording",
    "aiEnabled": "ai_threat_detection",
    "aiSessionTerminate": "ai_terminate_session_on_detection",
}

_RESOURCE_FIELD_MAP = {
    "operatingsystem": "operating_system",
    "instancename": "instance_name",
    "instanceid": "instance_id",
    "providergroup": "provider_group",
    "providerregion": "provider_region",
    "databaseid": "database_id",
    "databasetype": "database_type",
    "domainname": "domain_name",
    "directoryid": "directory_id",
    "directorytype": "directory_type",
    "usermatch": "user_match",
    "sslverification": "ssl_verification",
    "usessl": "use_ssl",
    "pamcloudresourceaccountidentifier": "account_identifier",
}

_RBI_RECORD_TYPES = frozenset({"pamRemoteBrowser"})
# Record types whose `rbiUrl` field is exported as `url` (required by import for both).
_URL_RECORD_TYPES = frozenset({"pamRemoteBrowser", "pamCloudResource"})

_USER_RECORD_TYPES = ("pamUser", "login")

# (field type, label, import JSON key) of the user fields exported besides login / password.
# private_pem_key / public_pem_key / private_key_passphrase are secrets: the export file must be treated as sensitive.
_USER_EXTRA_FIELDS = (
    ("secret", "privatePEMKey", "private_pem_key"),
    ("secret", "publicKey", "public_pem_key"),
    ("secret", "privateKeyPassphrase", "private_key_passphrase"),
    ("text", "distinguishedName", "distinguished_name"),
    ("text", "connectDatabase", "connect_database"),
    ("checkbox", "managed", "managed"),
    ("oneTimeCode", None, "otp"),
    ("url", None, "url"),
)
_USER_SECRET_KEYS = frozenset({
    "password", "private_pem_key", "public_pem_key", "private_key_passphrase", "otp",
})
_PAM_ROOT_FOLDER_NAME = "pam environments"
# PAM project JSON folder_path delimiter. A delimiter inside a folder name is doubled.
PAM_FOLDER_PATH_DELIMITER = "/"
_BOOL_EXPORT_KEYS = ("ssl_verification", "use_ssl")

_DEFAULT_ALLOWED_SETTINGS = {
    "connections": "on",
    "rotation": "on",
    "tunneling": "on",
    "remote_browser_isolation": "on",
    "graphical_session_recording": "off",
    "text_session_recording": "off",
    "ai_threat_detection": "off",
    "ai_terminate_session_on_detection": "off",
}


class AclCredentialRole(Enum):
    """Admin and launch roles stored on a PAM graph ACL edge.

    Launch is a single import slot (first_only); admin can list several users.
    """

    ADMIN = ("admin", "is_admin", "administrative", False)
    LAUNCH = ("launch", "is_launch_credential", "launch", True)

    def __init__(self, role_key: str, edge_flag: str, label: str, first_only: bool):
        self.role_key = role_key
        self.edge_flag = edge_flag
        self.label = label
        self.first_only = first_only


@dataclasses.dataclass
class _ExportUserBook:
    """Tracks user records already emitted for an export, plus their loaded objects."""

    user_cache: Dict[str, Optional[dict]] = dataclasses.field(default_factory=dict)
    exported_uids: Set[str] = dataclasses.field(default_factory=set)
    top_level_users: List[dict] = dataclasses.field(default_factory=list)


class _LazyUserTitleIndex:
    """Build the vault title→UID map only when a non-UID credential ref is resolved."""

    def __init__(self, build_fn):
        self._build_fn = build_fn
        self._index = None

    def get(self, key, default=None):
        if self._index is None:
            self._index = self._build_fn() or {}
        return self._index.get(key, default)


class PAMProjectExportCommand(Command):
    """Export a PAM project to JSON for re-import via pam project import."""

    parser = argparse.ArgumentParser(
        prog="pam project export",
        description="Export a PAM project configuration and linked records to JSON.")
    parser.add_argument(
        "--project-uid", "-p",
        required=True, dest="project_uid", action="store",
        help="PAM configuration record UID to export.",
    )
    parser.add_argument(
        "--output", "-o",
        required=False, dest="output", action="store",
        help="File path to write JSON output (default: print to stdout).",
    )

    def get_parser(self):
        return PAMProjectExportCommand.parser

    def execute(self, params, **kwargs):
        project_uid = (kwargs.get("project_uid") or "").strip()
        output_file = (kwargs.get("output") or "").strip()
        self._nsf_perm_noted = False
      
        # PAM graph edges (vault_reader.GraphState): option flags, JIT and KeeperAI settings live there
        self._graph_state = None
        self._workflow_read_failed = False
        # folder_path is written only when the PAM application has more than one folder
        self._should_export_folder_path = False
        self._folder_path_by_record_uid: Dict[str, str] = {}
        self._pam_app_shared_folder_uids: Set[str] = set()
        self._folder_path_export_params = None

        if not project_uid:
            logging.warning(f"{bcolors.FAIL}--project-uid is required{bcolors.ENDC}")
            return

        config_record = load_pam_record(params, project_uid)
        if not config_record:
            logging.warning(
                f"{bcolors.FAIL}PAM configuration '{project_uid}' not found in vault{bcolors.ENDC}"
            )
            return
        if not isinstance(config_record, vault.TypedRecord):
            logging.warning(
                f"{bcolors.FAIL}Record '{project_uid}' is not a TypedRecord{bcolors.ENDC}"
            )
            return
        if config_record.version != 6 or config_record.record_type not in PAM_CONFIG_TYPES:
            logging.warning(
                f"{bcolors.FAIL}Record '{project_uid}' is not a PAM configuration "
                f"(version 6 / known PAM config type required){bcolors.ENDC}"
            )
            return

        facade = PamConfigurationRecordFacade()
        facade.record = config_record

        allowed_settings, dag_resource_uids, acl_credentials = self._load_dag_context(params, project_uid)
        resource_uids, folder_user_uids, resources_folder_uid, users_folder_uid = (
            self._discover_project_record_uids(
                params, facade, project_uid, dag_resource_uids
            )
        )
        self._map_record_uids_to_folder_paths(
            params, facade, project_uid, resource_uids, folder_user_uids
        )
        resources_list, top_level_users = self._build_resources_and_users(
            params, resource_uids, extra_user_uids=folder_user_uids,
            acl_credentials=acl_credentials,
        )

        result = {
            "tool_version": "commander-export-1.0",
            "project": config_record.title,
            "shared_folder_users": self._export_folder_permissions(params, users_folder_uid),
            "shared_folder_resources": self._export_folder_permissions(params, resources_folder_uid),
            "pam_configuration": {
                "environment": _RECORD_TYPE_TO_ENV.get(config_record.record_type, "local"),
                "title": config_record.title,
                **{k: allowed_settings.get(k, v) for k, v in _DEFAULT_ALLOWED_SETTINGS.items()},
            },
            "pam_data": {
                "resources": resources_list,
                "users": top_level_users,
            },
        }

        output_json = json.dumps(result, indent=2, sort_keys=True)
        if self._export_contains_password(resources_list, top_level_users):
            logging.warning(
                f"{bcolors.WARNING}Export includes secrets/passwords; treat output as sensitive.{bcolors.ENDC}"
            )
        if not output_file:
            return output_json

        path = os.path.expanduser(output_file)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            # O_CREAT mode applies only on create; force private perms on overwrite too.
            os.chmod(path, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(output_json)
        except OSError as exc:
            logging.warning(
                f"{bcolors.FAIL}Failed to write export file '{path}': {exc}{bcolors.ENDC}"
            )
            return
        print(f"{bcolors.OKGREEN}PAM project exported to: {path}{bcolors.ENDC}")

    @staticmethod
    def _user_has_secret(user: dict) -> bool:
        return any(user.get(key) for key in _USER_SECRET_KEYS)

    @staticmethod
    def _resource_has_secret(resource: dict) -> bool:
        conn = (resource.get("pam_settings") or {}).get("connection")
        if not isinstance(conn, dict):
            return False
        return any(conn.get(key) for key in SECRET_CONNECTION_KEYS)

    @classmethod
    def _export_contains_password(cls, resources_list, top_level_users) -> bool:
        if any(cls._user_has_secret(u) for u in top_level_users):
            return True
        return any(
            cls._resource_has_secret(res) or any(cls._user_has_secret(user) for user in res.get("users") or [])
            for res in resources_list
        )

    def _discover_project_record_uids(self, params, facade, config_uid, dag_resource_uids):
        """Merge resourceRef + DAG + folder-tree UIDs under the project wrapper."""
        resource_uids: List[str] = []
        seen_resources: Set[str] = set()

        def add_resource(uid: str) -> None:
            if not uid or uid == config_uid or uid in seen_resources:
                return
            seen_resources.add(uid)
            resource_uids.append(uid)

        for uid in facade.resource_ref or []:
            add_resource(uid)
        for uid in dag_resource_uids or []:
            add_resource(uid)

        resources_folder_uid, users_folder_uid, scan_roots = self._resolve_project_folders(
            params, facade.folder_uid, config_uid
        )

        folder_user_uids: List[str] = []
        seen_users: Set[str] = set()
        skipped_loads = 0
        seen_folders: Set[str] = set()
        for root_uid in scan_roots:
            rows, skipped = self._collect_folder_record_types(params, root_uid, seen_folders)
            skipped_loads += skipped
            for rec_uid, rtype in rows:
                if not rec_uid or rec_uid == config_uid:
                    continue
                if rtype in PAM_IMPORT_RESOURCE_TYPES:
                    add_resource(rec_uid)
                elif rtype in _USER_RECORD_TYPES and rec_uid not in seen_users:
                    seen_users.add(rec_uid)
                    folder_user_uids.append(rec_uid)

        if skipped_loads:
            logging.warning(
                f"{bcolors.WARNING}Export: skipped {skipped_loads} unloadable record(s) during folder scan{bcolors.ENDC}"
            )

        return resource_uids, folder_user_uids, resources_folder_uid, users_folder_uid

    @staticmethod
    def _is_pam_content_folder_name(name: str) -> bool:
        n = (name or "").casefold()
        return n.endswith(" - resources") or n.endswith(" - users")

    @staticmethod
    def _is_resources_folder_name(name: str) -> bool:
        return (name or "").casefold().endswith(" - resources")

    @staticmethod
    def _is_users_folder_name(name: str) -> bool:
        return (name or "").casefold().endswith(" - users")

    def _project_wrapper_uid(self, params, folder_uid):
        """Project folder for folder_uid; never returns the PAM Environments root."""
        if not folder_uid:
            return ""
        parent_uid = self._folder_parent_uid(params, folder_uid)
        if not parent_uid:
            return folder_uid
        parent_name = (self._folder_name(params, parent_uid) or "").casefold()
        if parent_name == _PAM_ROOT_FOLDER_NAME:
            return folder_uid
        return parent_uid

    def _resolve_project_folders(self, params, folder_uid, config_uid):
        """Return (resources_folder_uid, users_folder_uid, scan_roots)."""
        folder_uid = (folder_uid or "").strip()
        anchors: List[str] = []
        if folder_uid:
            anchors.append(folder_uid)
        else:
            anchors.extend(uid for uid in (find_record_folders(params, config_uid) or []) if uid)

        resources_candidates: List[str] = []
        users_candidates: List[str] = []
        scan_roots: List[str] = []
        seen_roots: Set[str] = set()

        def add_scan_root(uid: str) -> None:
            if uid and uid not in seen_roots:
                seen_roots.add(uid)
                scan_roots.append(uid)

        for anchor in anchors:
            add_scan_root(anchor)
            project_uid = self._project_wrapper_uid(params, anchor)
            if not project_uid:
                continue

            for fuid in self._iter_descendant_folders(params, project_uid):
                name = self._folder_name(params, fuid) or ""
                if not self._is_pam_content_folder_name(name):
                    continue
                add_scan_root(fuid)
                if self._is_resources_folder_name(name):
                    if fuid not in resources_candidates:
                        resources_candidates.append(fuid)
                elif self._is_users_folder_name(name):
                    if fuid not in users_candidates:
                        users_candidates.append(fuid)

        if len(resources_candidates) > 1:
            logging.warning(
                f"{bcolors.WARNING}Export: multiple Resources folders found; "
                f"using first for shared_folder_resources ACL{bcolors.ENDC}"
            )
        if len(users_candidates) > 1:
            logging.warning(
                f"{bcolors.WARNING}Export: multiple Users folders found; "
                f"using first for shared_folder_users ACL{bcolors.ENDC}"
            )

        # Prefer real matches; never invent resources ACL from the users folder.
        resources_folder_uid = resources_candidates[0] if resources_candidates else ""
        users_folder_uid = users_candidates[0] if users_candidates else (folder_uid or "")
        return resources_folder_uid, users_folder_uid, scan_roots

    def _iter_descendant_folders(self, params, folder_uid):
        """Yield every folder UID under folder_uid (not including folder_uid)."""
        if not folder_uid:
            return
        seen: Set[str] = set()
        stack = list(self._child_folder_uids(params, folder_uid))
        while stack:
            fuid = stack.pop()
            if not fuid or fuid in seen:
                continue
            seen.add(fuid)
            yield fuid
            stack.extend(self._child_folder_uids(params, fuid))

    def _load_dag_context(self, params, config_uid):
        """Load the PAM graph once and extract allowed settings, linked resources, ACL credentials, and GraphState.

        Returns (allowed_settings, resource_uids, acl_credentials) and populates ``self._graph_state``.
        acl_credentials maps resource UID -> {"admin": [user UID], "launch": [user UID]} from active ACL edges.
        """
        allowed = dict(_DEFAULT_ALLOWED_SETTINGS)
        resource_uids: List[str] = []
        acl_credentials: Dict[str, Dict[str, List[str]]] = {}
        try:
            record = load_pam_record(params, config_uid)
            if record is None:
                logging.debug("PAMProjectExportCommand: config record %s unavailable for DAG load", config_uid)
                return allowed, resource_uids, acl_credentials

            graph_id = PamGraphId.PAM.value
            dag, raw_items = make_dag_loader(params, record)(graph_id)
            self._graph_state = build_graph_state(graph_id, raw_items, dag, params)

            acl_credentials = self._extract_acl_credentials_from_graph(dag)
            vertex = dag.get_vertex(config_uid)
            if not vertex:
                logging.debug("PAMProjectExportCommand: no DAG vertex for config %s", config_uid)
                return allowed, resource_uids, acl_credentials

            content = get_vertex_content(vertex) or {}
            dag_allowed = content.get("allowedSettings") or {}
            for dag_key, json_key in _DAG_KEY_TO_JSON.items():
                if dag_key in dag_allowed:
                    allowed[json_key] = "on" if dag_allowed[dag_key] else "off"

            for child in vertex.has_vertices(EdgeType.LINK):
                uid = getattr(child, "uid", None)
                if uid:
                    resource_uids.append(uid)
        except ImportError as exc:
            logging.warning(
                f"{bcolors.WARNING}Export: DAG dependencies unavailable; "
                f"using default pam_configuration flags ({exc}){bcolors.ENDC}"
            )
        except Exception as exc:
            logging.warning(
                f"{bcolors.WARNING}Export: could not load DAG context; "
                f"using default pam_configuration flags and skipping pam_settings.options ({exc}){bcolors.ENDC}"
            )
        return allowed, resource_uids, acl_credentials

    @staticmethod
    def _extract_acl_credentials_from_graph(linking_dag) -> Dict[str, Dict[str, List[str]]]:
        """Map each resource UID to admin and launch user UIDs from active ACL edges.

        The tail of an ACL edge is the user; the head is the resource. Flags live on
        the edge content (``is_admin``, ``is_launch_credential``), not on the record.
        """
        found: Dict[str, Dict[str, List[str]]] = {}
        for vertex in getattr(linking_dag, "vertices", None) or []:
            PAMProjectExportCommand._collect_vertex_acl_edges(vertex, found)
        return PAMProjectExportCommand._filter_populated_acl_credentials(found)

    @staticmethod
    def _collect_vertex_acl_edges(vertex, found: Dict[str, Dict[str, List[str]]]) -> None:
        """Record credential roles from each ACL edge on one user vertex."""
        tail_uid = getattr(vertex, "uid", None)
        if not tail_uid:
            return
        for edge in getattr(vertex, "edges", None) or []:
            head_uid = PAMProjectExportCommand._get_acl_edge_resource_uid(edge, tail_uid)
            if not head_uid:
                continue
            content = PAMProjectExportCommand._get_acl_edge_content(edge, tail_uid, head_uid)
            if content is None:
                continue
            PAMProjectExportCommand._record_acl_roles(found, head_uid, tail_uid, content)

    @staticmethod
    def _is_active_acl_edge(edge) -> bool:
        if getattr(edge, "edge_type", None) != EdgeType.ACL:
            return False
        return getattr(edge, "active", True) is not False

    @staticmethod
    def _get_acl_edge_resource_uid(edge, tail_uid: str) -> str:
        """Resource UID for an active ACL edge, or '' when the edge does not apply."""
        if not PAMProjectExportCommand._is_active_acl_edge(edge):
            return ""
        head_uid = getattr(edge, "head_uid", None)
        if not head_uid or head_uid == tail_uid:
            return ""
        return head_uid

    @staticmethod
    def _get_acl_edge_content(edge, tail_uid: str, head_uid: str) -> Optional[dict]:
        try:
            content = edge.content_as_dict or {}
        except Exception as exc:
            logging.debug(
                "Export: skip ACL edge %s -> %s (%s)", tail_uid, head_uid, exc
            )
            return None
        if not isinstance(content, dict):
            return None
        return content

    @staticmethod
    def _record_acl_roles(found: Dict[str, Dict[str, List[str]]], head_uid: str, tail_uid: str, content: dict) -> None:
        resource_acl = found.setdefault(head_uid, {role.role_key: [] for role in AclCredentialRole})
        for role in AclCredentialRole:
            if not content.get(role.edge_flag):
                continue
            uids = resource_acl[role.role_key]
            if tail_uid not in uids:
                uids.append(tail_uid)

    @staticmethod
    def _filter_populated_acl_credentials(found: Dict[str, Dict[str, List[str]]]) -> Dict[str, Dict[str, List[str]]]:
        return {
            uid: flags for uid, flags in found.items()
            if any(flags[role.role_key] for role in AclCredentialRole)
        }

    @staticmethod
    def _get_acl_role_uids(acl_map: Dict[str, Dict[str, List[str]]], record_uid: str, role: AclCredentialRole) -> List[str]:
        """User UIDs holding one ACL role on a resource, in edge order."""
        acl = (acl_map or {}).get(record_uid) or {}
        return [uid for uid in (acl.get(role.role_key) or []) if uid]

    @staticmethod
    def _merge_missing_uids(linked_uids: List[str], extra_uids: List[str]) -> List[str]:
        """Return a new list: linked_uids followed by extra_uids not already present."""
        merged = list(linked_uids)
        for uid in extra_uids:
            if uid not in merged:
                merged.append(uid)
        return merged

    def _collect_folder_record_types(self, params, folder_uid, seen_folders: Optional[Set[str]] = None):
        """Return ([(uid, record_type), ...], skipped_unloadable_count)."""
        rows: List[Tuple[str, str]] = []
        skipped = 0
        if not folder_uid:
            return rows, skipped
        if seen_folders is None:
            seen_folders = set()
        stack = [folder_uid]
        while stack:
            fuid = stack.pop()
            if not fuid or fuid in seen_folders:
                continue
            seen_folders.add(fuid)
            for rec_uid in get_folder_record_uids(params, fuid):
                rec = load_pam_record(params, rec_uid)
                if not rec:
                    skipped += 1
                    continue
                rows.append((rec_uid, getattr(rec, "record_type", None) or ""))
            stack.extend(self._child_folder_uids(params, fuid))
        return rows, skipped

    @staticmethod
    def _folder_parent_uid(params, folder_uid):
        folder = (getattr(params, "folder_cache", None) or {}).get(folder_uid)
        if folder and getattr(folder, "parent_uid", None):
            return folder.parent_uid
        nsf = getattr(params, "nested_share_folders", None) or {}
        info = nsf.get(folder_uid)
        if isinstance(info, dict):
            return info.get("parent_uid") or ""
        return ""

    @staticmethod
    def _folder_name(params, folder_uid):
        folder = (getattr(params, "folder_cache", None) or {}).get(folder_uid)
        if folder and getattr(folder, "name", None):
            return folder.name
        nsf = getattr(params, "nested_share_folders", None) or {}
        info = nsf.get(folder_uid)
        if isinstance(info, dict) and info.get("name"):
            return info["name"]
        sf = (getattr(params, "shared_folder_cache", None) or {}).get(folder_uid) or {}
        return sf.get("name_unencrypted") or ""

    @staticmethod
    def _child_folder_uids(params, folder_uid):
        children: List[str] = []
        folder = (getattr(params, "folder_cache", None) or {}).get(folder_uid)
        if folder:
            children.extend(getattr(folder, "subfolders", None) or [])
        for fuid, info in (getattr(params, "nested_share_folders", None) or {}).items():
            if not isinstance(info, dict):
                continue
            if (info.get("parent_uid") or "") == folder_uid:
                children.append(fuid)
        seen: Set[str] = set()
        out: List[str] = []
        for uid in children:
            if uid and uid not in seen:
                seen.add(uid)
                out.append(uid)
        return out

    def _export_folder_permissions(self, params, folder_uid):
        """Import-compatible shared_folder_* dict, or {} when permissions are unknown."""
        if not folder_uid:
            return {}
        sf = (getattr(params, "shared_folder_cache", None) or {}).get(folder_uid)
        if isinstance(sf, dict):
            return self._permissions_from_classic_sf(sf)

        nsf = getattr(params, "nested_share_folders", None) or {}
        if folder_uid in nsf:
            if not getattr(self, "_nsf_perm_noted", False):
                logging.info(
                    f"{bcolors.OKBLUE}Export: NSF folder permissions are not exported "
                    f"(shared_folder_* left empty){bcolors.ENDC}"
                )
                self._nsf_perm_noted = True
            return {}
        return {}

    @staticmethod
    def _get_dict_cache(params, attr: str) -> dict:
        """Return params.<attr> when it is a dict, otherwise an empty dict."""
        cache = getattr(params, attr, None)
        return cache if isinstance(cache, dict) else {}

    @staticmethod
    def _escape_delimiter_in_folder_name(folder_name: str) -> str:
        """Double PAM_FOLDER_PATH_DELIMITER in a folder name so import/extend can split the path."""
        return (folder_name or "").replace(PAM_FOLDER_PATH_DELIMITER, PAM_FOLDER_PATH_DELIMITER * 2)

    @staticmethod
    def _folder_record_uids_contain(folder_record_uids, record_uid: str) -> bool:
        """Return True when *folder_record_uids* is a collection that contains *record_uid*."""
        return isinstance(folder_record_uids, (set, frozenset, list, tuple)) and record_uid in folder_record_uids

    @staticmethod
    def _collect_folder_uids_containing_record(
        folder_record_cache: dict, record_uid: str, folder_uids: List[str], seen_folder_uids: Set[str]
    ) -> None:
        """Append folder UIDs from *folder_record_cache* that contain *record_uid*."""
        for folder_uid, folder_record_uids in folder_record_cache.items():
            if not folder_uid or folder_uid in seen_folder_uids:
                continue
            if not PAMProjectExportCommand._folder_record_uids_contain(folder_record_uids, record_uid):
                continue
            seen_folder_uids.add(folder_uid)
            folder_uids.append(folder_uid)

    @staticmethod
    def _find_folder_uids_for_record(params, record_uid: str) -> List[str]:
        """Find classic shared-folder and NSF UIDs that contain *record_uid*."""
        folder_uids: List[str] = []
        if not record_uid:
            return folder_uids
        seen_folder_uids: Set[str] = set()
        for cache_attr in ("subfolder_record_cache", "nested_share_folder_records"):
            folder_record_cache = PAMProjectExportCommand._get_dict_cache(params, cache_attr)
            PAMProjectExportCommand._collect_folder_uids_containing_record(
                folder_record_cache, record_uid, folder_uids, seen_folder_uids
            )
        return folder_uids

    def _build_folder_uid_chain_from_root(self, params, folder_uid: str) -> List[str]:
        """Build folder UIDs from the top of the tree down to *folder_uid*."""
        folder_uid_chain: List[str] = []
        seen_folder_uids: Set[str] = set()
        current_folder_uid = folder_uid
        while isinstance(current_folder_uid, str) and current_folder_uid and current_folder_uid not in seen_folder_uids:
            seen_folder_uids.add(current_folder_uid)
            folder_uid_chain.append(current_folder_uid)
            current_folder_uid = self._folder_parent_uid(params, current_folder_uid)
        folder_uid_chain.reverse()
        return folder_uid_chain

    def _build_folder_path_from_shared_folder(
        self, params, folder_uid: str, shared_folder_uids: Set[str]
    ) -> str:
        """Build the path of *folder_uid* starting at the shared folder attached to the PAM app."""
        if not folder_uid or not shared_folder_uids:
            return ""
        folder_uid_chain = self._build_folder_uid_chain_from_root(params, folder_uid)
        shared_folder_index = next(
            (index for index, uid in enumerate(folder_uid_chain) if uid in shared_folder_uids), -1
        )
        if shared_folder_index < 0:
            return ""
        path_parts = [
            self._escape_delimiter_in_folder_name(self._folder_name(params, uid) or uid)
            for uid in folder_uid_chain[shared_folder_index:]
        ]
        return PAM_FOLDER_PATH_DELIMITER.join(part for part in path_parts if part)

    def _resolve_record_folder_path(self, params, record_uid: str, shared_folder_uids: Set[str]) -> str:
        """Resolve folder_path for one record from the first folder under an app shared folder."""
        for folder_uid in self._find_folder_uids_for_record(params, record_uid):
            folder_path = self._build_folder_path_from_shared_folder(params, folder_uid, shared_folder_uids)
            if folder_path:
                return folder_path
        return ""

    @staticmethod
    def _encode_uid_to_string(uid) -> str:
        """Encode a bytes UID as base64url, otherwise return it as a string."""
        if isinstance(uid, (bytes, bytearray)):
            return utils.base64_url_encode(uid)
        return str(uid)

    @staticmethod
    def _uid_equals_expected(uid, expected_uid: str) -> bool:
        """Return True when *uid* matches *expected_uid* as encoded or raw text."""
        if uid is None or not expected_uid:
            return False
        return (
            PAMProjectExportCommand._encode_uid_to_string(uid) == expected_uid
            or str(uid) == expected_uid
        )

    @staticmethod
    def _gateway_has_controller_uid(gateway, controller_uid: str) -> bool:
        """Return True when *gateway* belongs to *controller_uid*."""
        return PAMProjectExportCommand._uid_equals_expected(
            getattr(gateway, "controllerUid", None), controller_uid
        )

    @staticmethod
    def _read_ksm_app_uid_from_gateway(gateway) -> str:
        """Read and encode the KSM application UID stored on *gateway*."""
        app_uid = getattr(gateway, "applicationUid", None)
        return PAMProjectExportCommand._encode_uid_to_string(app_uid) if app_uid else ""

    @staticmethod
    def _find_ksm_app_uid_for_controller(gateways, controller_uid: str) -> str:
        """Find the KSM application UID of the gateway that matches *controller_uid*."""
        for gateway in gateways:
            if not PAMProjectExportCommand._gateway_has_controller_uid(gateway, controller_uid):
                continue
            ksm_app_uid = PAMProjectExportCommand._read_ksm_app_uid_from_gateway(gateway)
            if ksm_app_uid:
                return ksm_app_uid
        return ""

    def _load_ksm_app_shared_folders(self, params, facade) -> Optional[List[dict]]:
        """Load folders shared to the PAM application's KSM app, or None when the lookup cannot run."""
        controller_uid = (getattr(facade, "controller_uid", None) or "").strip()
        if not controller_uid:
            return None
        try:

            gateways = gateway_helper.get_all_gateways(params) or []
            if not isinstance(gateways, (list, tuple)):
                gateways = list(gateways)
            ksm_app_uid = self._find_ksm_app_uid_for_controller(gateways, controller_uid)
            if not ksm_app_uid:
                return None
            shared_folders = get_ksm_app_folders(params, ksm_app_uid)
            return shared_folders if isinstance(shared_folders, list) else []
        except Exception as exc:
            logging.debug("Export: could not read KSM application folders (%s)", exc)
            return None

    def _collect_shared_roots_for_record(
        self,
        params,
        record_uid: str,
        shared_folder_cache: dict,
        nested_share_folders: dict,
        shared_roots: List[dict],
        seen_root_uids: Set[str],
    ) -> None:
        """Collect unique shared-folder / NSF roots that contain *record_uid*."""
        for folder_uid in self._find_folder_uids_for_record(params, record_uid):
            root_uid = self._find_shared_root_uid_for_folder(
                params, folder_uid, shared_folder_cache, nested_share_folders
            )
            if not root_uid or root_uid in seen_root_uids:
                continue
            seen_root_uids.add(root_uid)
            shared_roots.append({
                "uid": root_uid,
                "name": self._folder_name(params, root_uid) or root_uid,
            })

    def _infer_shared_folders_from_exported_records(self, params, record_uids: List[str]) -> List[dict]:
        """Infer shared-folder / NSF roots from exported records when the app lookup fails."""
        shared_folder_cache = self._get_dict_cache(params, "shared_folder_cache")
        nested_share_folders = self._get_dict_cache(params, "nested_share_folders")
        shared_roots: List[dict] = []
        seen_root_uids: Set[str] = set()
        for record_uid in record_uids:
            self._collect_shared_roots_for_record(
                params, record_uid, shared_folder_cache, nested_share_folders, shared_roots, seen_root_uids
            )
        return shared_roots

    def _find_shared_root_uid_for_folder(
        self, params, folder_uid: str, shared_folder_cache: dict, nested_share_folders: dict
    ) -> str:
        """Find the nearest classic shared folder, or the NSF root, that contains *folder_uid*."""
        folder_uid_chain = self._build_folder_uid_chain_from_root(params, folder_uid)
        for uid in reversed(folder_uid_chain):
            if uid in shared_folder_cache:
                return uid
        if folder_uid in nested_share_folders or any(uid in nested_share_folders for uid in folder_uid_chain):
            return folder_uid_chain[0] if folder_uid_chain else folder_uid
        return ""

    def _load_or_infer_pam_app_folders(self, params, facade, record_uids: List[str]) -> List[dict]:
        """Load PAM application folders, or infer them from the exported records."""
        shared_folders = self._load_ksm_app_shared_folders(params, facade)
        if shared_folders:
            return shared_folders
        return self._infer_shared_folders_from_exported_records(params, record_uids)

    def _map_record_uids_to_folder_paths(
        self, params, facade, config_uid, resource_uids, folder_user_uids
    ) -> None:
        """Map each exported record UID to folder_path when the PAM app has more than one folder."""
        self._should_export_folder_path = False
        self._folder_path_by_record_uid = {}
        self._pam_app_shared_folder_uids = set()
        self._folder_path_export_params = params
        record_uids = list(resource_uids or []) + list(folder_user_uids or [])
        if config_uid and config_uid not in record_uids:
            record_uids.append(config_uid)
        app_folders = self._load_or_infer_pam_app_folders(params, facade, record_uids)
        if len(app_folders) <= 1:
            return
        shared_folder_uids = {folder.get("uid") for folder in app_folders if folder.get("uid")}
        if len(shared_folder_uids) <= 1:
            return
        self._should_export_folder_path = True
        self._pam_app_shared_folder_uids = shared_folder_uids
        for record_uid in record_uids:
            if not record_uid or record_uid == config_uid:
                continue
            folder_path = self._resolve_record_folder_path(params, record_uid, shared_folder_uids)
            if folder_path:
                self._folder_path_by_record_uid[record_uid] = folder_path

    def _get_or_resolve_folder_path(self, record_uid: str) -> str:
        """Return the cached folder_path for *record_uid*, resolving it on first use."""
        folder_path = (getattr(self, "_folder_path_by_record_uid", None) or {}).get(record_uid) or ""
        if folder_path:
            return folder_path
        params = getattr(self, "_folder_path_export_params", None)
        shared_folder_uids = getattr(self, "_pam_app_shared_folder_uids", None) or set()
        if params is None or not shared_folder_uids:
            return ""
        folder_path = self._resolve_record_folder_path(params, record_uid, shared_folder_uids)
        if folder_path:
            self._folder_path_by_record_uid[record_uid] = folder_path
        return folder_path

    def _write_folder_path_on_export_object(self, export_obj: dict, record_uid: str) -> dict:
        """Write folder_path onto an exported resource or user when folder_path export is enabled."""
        if not getattr(self, "_should_export_folder_path", False) or not record_uid:
            return export_obj
        folder_path = self._get_or_resolve_folder_path(record_uid)
        if folder_path:
            export_obj["folder_path"] = folder_path
        return export_obj

    @staticmethod
    def _permissions_from_classic_sf(sf):
        result = {
            "manage_users": bool(sf.get("default_manage_users")),
            "manage_records": bool(sf.get("default_manage_records")),
            "can_edit": bool(sf.get("default_can_edit")),
            "can_share": bool(sf.get("default_can_share")),
            "permissions": [],
        }
        for user in sf.get("users") or []:
            if not isinstance(user, dict):
                continue
            name = (user.get("username") or "").strip()
            if not name:
                continue
            result["permissions"].append({
                "name": name,
                "manage_users": bool(user.get("manage_users")),
                "manage_records": bool(user.get("manage_records")),
            })
        for team in sf.get("teams") or []:
            if not isinstance(team, dict):
                continue
            name = (team.get("name") or "").strip()
            uid = (team.get("team_uid") or "").strip()
            if not name and not uid:
                continue
            entry = {
                "manage_users": bool(team.get("manage_users")),
                "manage_records": bool(team.get("manage_records")),
            }
            if name:
                entry["name"] = name
            if uid:
                entry["uid"] = uid
            result["permissions"].append(entry)
        return result

    def _build_resources_and_users(self, params, resource_uids, extra_user_uids=None, acl_credentials=None):
        """Build pam_data for re-import: users once in pam_data.users, credential titles on each resource.

        Each user record is listed once in pam_data.users. The resource connection keeps
        administrative_credentials and launch_credentials as title references so import can
        link them. The one exception: a user linked to a single resource whose title is shared
        with another exported user is nested under that resource, because import resolves
        titles per resource first and would otherwise link the wrong record.
        """
        title_index = _LazyUserTitleIndex(lambda: self._build_user_title_index(params))

        # Pass 1: load resources and linked user UIDs
        resource_rows = []  # (res_record, pam_settings, linked_uids, admin_acl, launch_acl)
        link_counts: Dict[str, int] = {}
        acl_map = acl_credentials or {}
        for res_uid in resource_uids:
            res_record = load_pam_record(params, res_uid)
            if not res_record or not isinstance(res_record, vault.TypedRecord):
                logging.debug("Export: skipping resource UID %s (not found or not TypedRecord)", res_uid)
                continue
            if res_record.record_type not in PAM_IMPORT_RESOURCE_TYPES:
                logging.debug(
                    "Export: skipping record %s with type '%s' (not a PAM resource type)",
                    res_uid, res_record.record_type,
                )
                continue
            pam_settings_dict = self._extract_pam_settings(res_record)
            admin_acl = self._get_acl_role_uids(acl_map, res_record.record_uid, AclCredentialRole.ADMIN)
            launch_acl = self._get_acl_role_uids(acl_map, res_record.record_uid, AclCredentialRole.LAUNCH)
            linked_uids = self._merge_missing_uids(
                self._extract_user_uids(pam_settings_dict, title_index), admin_acl + launch_acl
            )
            for uid in linked_uids:
                link_counts[uid] = link_counts.get(uid, 0) + 1
            resource_rows.append((res_record, pam_settings_dict, linked_uids, admin_acl, launch_acl))

        user_book = _ExportUserBook()
        extra_uids = list(extra_user_uids or [])
        nested_uids = self._find_nested_user_uids(
            params, [uid for row in resource_rows for uid in row[2]] + extra_uids, link_counts, user_book
        )
        resources_list = self._process_resource_rows(params, resource_rows, user_book, nested_uids)
        self._process_extra_users(params, extra_uids, user_book)

        return resources_list, user_book.top_level_users

    def _find_nested_user_uids(self, params, candidate_uids: List[str], link_counts: Dict[str, int], user_book: _ExportUserBook) -> Set[str]:
        """UIDs linked to exactly one resource whose title is shared by another exported user."""
        uids_by_title: Dict[str, Set[str]] = {}
        for uid in candidate_uids:
            user_obj = self._get_cached_user(params, uid, user_book)
            title = (user_obj or {}).get("title") or ""
            if title:
                uids_by_title.setdefault(title, set()).add(uid)
        ambiguous = {uid for uids in uids_by_title.values() if len(uids) > 1 for uid in uids}
        return {uid for uid in ambiguous if link_counts.get(uid) == 1}

    @staticmethod
    def _get_user_ref_name(user_obj: dict) -> str:
        return (user_obj.get("title") or user_obj.get("login") or user_obj.get("uid") or "").strip()

    def _resolve_credential_name(self, uid: str, uid_to_user: Dict[str, dict], role: AclCredentialRole, warn_unresolved: Callable[[str, str], None]) -> Optional[str]:
        """Resolve a single credential UID to a name, or None if invalid."""
        if not isinstance(uid, str) or not uid:
            return None
        user_obj = uid_to_user.get(uid)
        if not user_obj:
            warn_unresolved(role.label, uid)
            return None
        name = self._get_user_ref_name(user_obj)
        return name if name else None

    def _resolve_acl_credential_names(
        self,
        uids: Optional[List[str]],
        uid_to_user: Dict[str, dict],
        role: AclCredentialRole,
        warn_unresolved: Callable[[str, str], None],
        resource_title: str = "",
    ) -> List[str]:
        """Resolve ACL user UIDs to export titles for one credential role."""
        names: List[str] = []
        for uid in uids or []:
            name = self._resolve_credential_name(uid, uid_to_user, role, warn_unresolved)
            if not name or name in names:
                continue
            names.append(name)
            if role.first_only:
                break
        if role.first_only and names and len(uids or []) > 1:
            logging.debug(
                "Export: resource '%s' has %d launch ACL edges; exporting the first",
                resource_title or "(unknown resource)", len(uids or []),
            )
        return names

    
    @staticmethod
    def _record_title(params, uid: str) -> str:
        """Title of a vault record, '' when it cannot be loaded."""
        if not uid:
            return ""
        try:
            rec = load_pam_record(params, uid)
        except Exception as exc:
            logging.debug("Export: cannot load record %s for a reference: %s", uid, exc)
            return ""
        return (getattr(rec, "title", None) or "").strip() if rec else ""

    def _finalize_pam_settings(self, params, res_record, import_settings):
        """Vault-shaped settings (credentials already titles) -> the import `pam_settings` object.

        Converts the key names and values to what `pam project import` reads, then adds `options`: the option flags,
        JIT and KeeperAI settings from the PAM graph and the workflow from the Router.
        """
        is_rbi = res_record.record_type in _RBI_RECORD_TYPES
        title_of = partial(self._record_title, params)
        settings = pam_settings_to_import(import_settings, title_of, is_rbi)
        options = options_from_graph(
            getattr(self, "_graph_state", None), res_record.record_uid, is_rbi, title_of
        )
        if options.pop("_rotate_on_termination", False):
            conn = settings.get("connection")
            if isinstance(conn, dict) and conn.get("protocol"):
                conn["rotate_creds_on_session_termination"] = True
        workflow = self._workflow_for(params, res_record)
        if workflow:
            options["workflow"] = workflow
        if options:
            settings["options"] = options
        return settings

    @staticmethod
    def _workflow_warn(resource_title: str, message: str) -> None:
        logging.warning(
            f"{bcolors.WARNING}Export: resource '{resource_title}': {message}{bcolors.ENDC}"
        )

    @staticmethod
    def _resolve_user_email(params, user_id) -> Optional[str]:
        if user_id is None:
            return None
        from ..workflow.helpers import RecordResolver
        email = RecordResolver.resolve_user(params, user_id)
        if not email or email.startswith("User ID "):
            return None
        return email

    def _workflow_for(self, params, res_record) -> dict:
        """Workflow of one resource from the Router ({} when none). A read failure is warned about once."""
        # No graph = the Router is not reachable either (the graph read already warned about it)
        if getattr(self, "_workflow_read_failed", False) or getattr(self, "_graph_state", None) is None:
            return {}
        try:
            from .workflow_apply import read_workflow_config
            config = read_workflow_config(params, res_record.record_uid, res_record.title or "")
        except Exception as exc:
            self._workflow_read_failed = True
            logging.warning(
                f"{bcolors.WARNING}Export: could not read workflow settings; workflow is not exported "
                f"({exc}){bcolors.ENDC}"
            )
            return {}
        return workflow_to_import(
            config,
            partial(self._workflow_warn, res_record.title),
            user_email_of=partial(self._resolve_user_email, params),
        )

    def _rewrite_pam_settings_for_import(
        self, pam_settings_dict, uid_to_user: Dict[str, dict], resource_title: str = "",
        acl_admin_uids: Optional[List[str]] = None,
        acl_launch_uids: Optional[List[str]] = None,
    ):
        """Convert vault wire keys and ACL credential UIDs to import JSON titles."""
        settings = copy.deepcopy(pam_settings_dict) if pam_settings_dict else {}
        had_conn = isinstance(settings.get("connection"), dict)
        conn = settings.get("connection") if had_conn else {}
        if not had_conn and not acl_admin_uids and not acl_launch_uids:
            return settings
        res_label = resource_title or "(unknown resource)"

        def warn_unresolved(kind: str, ref: str) -> None:
            logging.warning(
                f"{bcolors.WARNING}Export: could not resolve {kind} credential "
                f"'{ref}' for resource '{res_label}'; omitting from export{bcolors.ENDC}"
            )

        def resolve_ref(ref, kind: str = "credential") -> str:
            if not isinstance(ref, str) or not ref.strip():
                return ""
            ref = ref.strip()
            if RecordV3.is_valid_ref_uid(ref):
                user_obj = uid_to_user.get(ref)
                if user_obj:
                    return self._get_user_ref_name(user_obj)
                warn_unresolved(kind, ref)
                return ""
            return ref

        admin_names: List[str] = []
        for uid in conn.get("userRecords") or []:
            if not isinstance(uid, str) or not uid:
                continue
            user_obj = uid_to_user.get(uid)
            if not user_obj:
                warn_unresolved("administrative", uid)
                continue
            name = self._get_user_ref_name(user_obj)
            if name and name not in admin_names:
                admin_names.append(name)

        existing_admin = conn.get("administrative_credentials")
        if isinstance(existing_admin, str) and existing_admin.strip():
            name = resolve_ref(existing_admin, "administrative")
            if name and name not in admin_names:
                admin_names.append(name)
        elif isinstance(existing_admin, list):
            for item in existing_admin:
                name = resolve_ref(item, "administrative") if isinstance(item, str) else ""
                if name and name not in admin_names:
                    admin_names.append(name)

        for key in ("adminRef", "adminCredentialRef"):
            uid = settings.pop(key, None)
            if not isinstance(uid, str) or not uid:
                continue
            if uid in uid_to_user:
                name = self._get_user_ref_name(uid_to_user[uid])
                if name and name not in admin_names:
                    admin_names.append(name)
            else:
                warn_unresolved("administrative", uid)

        for name in self._resolve_acl_credential_names(
            acl_admin_uids, uid_to_user, AclCredentialRole.ADMIN, warn_unresolved, res_label
        ):
            if name not in admin_names:
                admin_names.append(name)

        # DAG ACL edge is the vault's source of truth for launch; pamSettings is a fallback.
        launch_name = ""
        resolved_launch = self._resolve_acl_credential_names(
            acl_launch_uids, uid_to_user, AclCredentialRole.LAUNCH, warn_unresolved, res_label
        )
        if resolved_launch:
            launch_name = resolved_launch[0]
        else:
            launch_ref = conn.get("launch_credentials")
            if isinstance(launch_ref, list):
                # Import's get_launch_credential uses the first non-empty entry only.
                launch_ref = next(
                    (item for item in launch_ref if isinstance(item, str) and item.strip()),
                    "",
                )
            if isinstance(launch_ref, str) and launch_ref.strip():
                launch_name = resolve_ref(launch_ref, "launch")

        conn.pop("userRecords", None)
        if admin_names:
            conn["administrative_credentials"] = admin_names if len(admin_names) > 1 else admin_names[0]
        else:
            conn.pop("administrative_credentials", None)
        if launch_name:
            conn["launch_credentials"] = launch_name
        else:
            conn.pop("launch_credentials", None)

        # Do not invent an empty connection block for a resource that had none.
        if had_conn or conn:
            settings["connection"] = conn
        return settings

    @staticmethod
    def _extract_pam_settings(res_record):
        # machines / databases / directories: `pamSettings`; remote browsers: `pamRemoteBrowserSettings`
        field = res_record.get_typed_field("pamSettings") or res_record.get_typed_field("pamRemoteBrowserSettings")
        if not field or not isinstance(field.value, list) or not field.value:
            return {}
        first = field.value[0]
        return dict(first) if isinstance(first, dict) else {}

    def _load_resource_obj(self, res_record, pam_settings_dict, resource_user_entries):
        obj = {
            "uid": res_record.record_uid,
            "type": res_record.record_type,
            "title": res_record.title,
            "pam_settings": pam_settings_dict,
            "users": resource_user_entries,
        }
        obj = self._write_folder_path_on_export_object(obj, res_record.record_uid)
        if res_record.notes:
            obj["notes"] = res_record.notes

        if res_record.record_type in _URL_RECORD_TYPES:
            url_field = res_record.get_typed_field("rbiUrl")
            url = url_field.get_default_value() if url_field else None
            if url is not None and str(url).strip():
                obj["url"] = str(url).strip()

        host_field = res_record.get_typed_field("pamHostname")
        if host_field:
            raw = host_field.get_default_value()
            if isinstance(raw, dict):
                host = raw.get("hostName")
                port = raw.get("port")
                if host:
                    obj["host"] = str(host)
                if port is not None and str(port) != "":
                    obj["port"] = str(port)

        for field in itertools.chain(
            getattr(res_record, "fields", None) or [],
            getattr(res_record, "custom", None) or [],
        ):
            label = (getattr(field, "label", None) or "").strip()
            ftype = (getattr(field, "type", None) or "").strip()
            key = (
                _RESOURCE_FIELD_MAP.get(label.casefold())
                or _RESOURCE_FIELD_MAP.get(ftype.casefold())
            )
            if not key or key in obj:
                continue
            raw = field.get_default_value() if hasattr(field, "get_default_value") else None
            if raw is None or raw == "":
                continue
            if ftype == "checkbox" or key in _BOOL_EXPORT_KEYS:
                coerced = utils.value_to_boolean(raw)
                if coerced is not None:
                    obj[key] = coerced
            else:
                obj[key] = str(raw)

        return obj

    def _build_user_title_index(self, params):
        index = {}
        for uid in iter_accessible_record_uids(params):
            try:
                rec = load_pam_record(params, uid)
            except Exception as exc:
                logging.debug("Export: title index skip UID %s: %s", uid, exc)
                continue
            if not rec or not isinstance(rec, vault.TypedRecord):
                continue
            if rec.record_type not in _USER_RECORD_TYPES or not rec.title:
                continue
            index.setdefault(rec.title.strip().lower(), uid)
        return index

    def _extract_user_uids(self, pam_settings_dict, title_to_uid=None):
        user_uids: List[str] = []
        title_to_uid = title_to_uid or {}
        conn = pam_settings_dict.get("connection") or {}
        if isinstance(conn, dict):
            for uid in conn.get("userRecords") or []:
                if uid and uid not in user_uids:
                    user_uids.append(uid)
            http_creds = conn.get("httpCredentialsUid")
            http_refs = http_creds if isinstance(http_creds, list) else ([http_creds] if isinstance(http_creds, str) else [])
            for uid in http_refs:
                if isinstance(uid, str) and uid and uid not in user_uids:
                    user_uids.append(uid)
            sftp = conn.get("sftp")
            if isinstance(sftp, dict):
                sftp_user_uid = sftp.get("sftpUserUid")
                if isinstance(sftp_user_uid, str) and sftp_user_uid and sftp_user_uid not in user_uids:
                    user_uids.append(sftp_user_uid)
            for key in ("launch_credentials", "administrative_credentials"):
                ref = conn.get(key)
                refs = ref if isinstance(ref, list) else ([ref] if isinstance(ref, str) else [])
                for item in refs:
                    if not isinstance(item, str) or not item:
                        continue
                    if RecordV3.is_valid_ref_uid(item):
                        if item not in user_uids:
                            user_uids.append(item)
                        continue
                    resolved = title_to_uid.get(item.strip().lower())
                    if resolved and resolved not in user_uids:
                        user_uids.append(resolved)
        for key in ("adminRef", "adminCredentialRef"):
            uid = pam_settings_dict.get(key)
            if uid and uid not in user_uids:
                user_uids.append(uid)
        return user_uids

    def _process_resource_rows(self, params, resource_rows, user_book: _ExportUserBook, nested_uids: Set[str]) -> List[dict]:
        resources_list = []
        for res_record, pam_settings_dict, linked_uids, admin_acl, launch_acl in resource_rows:
            uid_to_user, nested_users = self._process_linked_users(params, linked_uids, user_book, nested_uids)

            import_settings = self._rewrite_pam_settings_for_import(
                pam_settings_dict, uid_to_user,
                resource_title=res_record.title or res_record.record_uid,
                acl_admin_uids=admin_acl,
                acl_launch_uids=launch_acl,
            )
            import_settings = self._finalize_pam_settings(params, res_record, import_settings)
            resources_list.append(
                self._load_resource_obj(res_record, import_settings, nested_users)
            )
        return resources_list

    def _process_extra_users(self, params, extra_user_uids: Optional[List[str]], user_book: _ExportUserBook) -> None:
        for usr_uid in extra_user_uids or []:
            self._add_top_level_user(params, usr_uid, user_book)

    def _process_linked_users(self, params, linked_uids: List[str], user_book: _ExportUserBook, nested_uids: Set[str]) -> Tuple[Dict[str, dict], List[dict]]:
        """Return (uid -> user object, user objects nested under this resource)."""
        uid_to_user: Dict[str, dict] = {}
        nested_users: List[dict] = []
        for usr_uid in linked_uids:
            user_obj = self._get_cached_user(params, usr_uid, user_book)
            if user_obj is None:
                continue
            uid_to_user[usr_uid] = user_obj
            if usr_uid in nested_uids:
                if usr_uid not in user_book.exported_uids:
                    user_book.exported_uids.add(usr_uid)
                    nested_users.append(dict(user_obj))
            else:
                self._add_top_level_user(params, usr_uid, user_book)
        return uid_to_user, nested_users

    def _get_cached_user(self, params, uid: str, user_book: _ExportUserBook) -> Optional[dict]:
        if uid not in user_book.user_cache:
            user_book.user_cache[uid] = self._load_user_obj(params, uid)
        return user_book.user_cache[uid]

    def _add_top_level_user(self, params, usr_uid: str, user_book: _ExportUserBook) -> Optional[dict]:
        if not usr_uid or usr_uid in user_book.exported_uids:
            return None
        user_obj = self._get_cached_user(params, usr_uid, user_book)
        if user_obj is None:
            return None
        user_book.exported_uids.add(usr_uid)
        user_book.top_level_users.append(dict(user_obj))
        return user_obj

    def _load_user_obj(self, params, usr_uid):
        usr_record = load_pam_record(params, usr_uid)
        if not usr_record or not isinstance(usr_record, vault.TypedRecord):
            logging.debug("Export: user UID %s not found or not TypedRecord", usr_uid)
            return None
        if usr_record.record_type not in _USER_RECORD_TYPES:
            logging.debug(
                "Export: skipping UID %s with type '%s' (not a PAM user type)",
                usr_uid, usr_record.record_type,
            )
            return None

        login = ""
        login_field = usr_record.get_typed_field("login")
        if login_field:
            raw = login_field.get_default_value()
            login = str(raw) if raw is not None else ""

        obj = {
            "uid": usr_uid,
            "type": usr_record.record_type,
            "title": usr_record.title,
            "login": login,
        }
        obj = self._write_folder_path_on_export_object(obj, usr_uid)
        if usr_record.notes:
            obj["notes"] = usr_record.notes
        pwd_field = usr_record.get_typed_field("password")
        if pwd_field:
            raw = pwd_field.get_default_value()
            if raw is not None and str(raw) != "":
                obj["password"] = str(raw)

        # pamUser extras the import reads: SSH key pair + passphrase, AD / DB fields, managed flag, OTP.
        # (type, label) in the vault -> key of the import JSON
        for ftype, label, key in _USER_EXTRA_FIELDS:
            if key in ("url",) and usr_record.record_type != "login":
                continue
            if key not in ("url", "otp") and usr_record.record_type != "pamUser":
                continue
            field = usr_record.get_typed_field(ftype, label)
            if not field:
                continue
            raw = field.get_default_value()
            if raw is None or raw == "":
                continue
            if ftype == "checkbox":
                coerced = utils.value_to_boolean(raw)
                if coerced is not None:
                    obj[key] = coerced
            else:
                obj[key] = str(raw)
        return obj
