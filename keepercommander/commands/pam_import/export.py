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
import errno
import itertools
import json
import logging
import os
import re
import stat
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
_BOOL_EXPORT_KEYS = ("ssl_verification", "use_ssl")
_AUTO_TITLE_FIELDS = {
    "pamuser": ("login", "PAM User"),
    "pamdatabase": ("database_id", "PAM Database"),
    "pamdirectory": ("domain_name", "PAM Directory"),
}
_URL_TITLE_PREFIXES = {
    "pamremotebrowser": "PAM RBI",
    "pamcloudresource": "PAM Cloud",
}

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
    parser.add_argument(
        "--include-uids",
        required=False, dest="include_uids", action="store_true", default=False,
        help="Write source-vault record UIDs into the JSON. Omit this for a portable "
             "export that can be imported into another vault or tenant (records match by title).",
    )

    def get_parser(self):
        return PAMProjectExportCommand.parser

    def execute(self, params, **kwargs):
        project_uid = (kwargs.get("project_uid") or "").strip()
        output_file = (kwargs.get("output") or "").strip()
        include_uids = kwargs.get("include_uids", False) is True
        self._include_uids = include_uids
        self._nsf_perm_noted = False
      
        # PAM graph edges (vault_reader.GraphState): option flags, JIT and KeeperAI settings live there
        self._graph_state = None
        self._workflow_read_failed = False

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
        # Record UIDs belong to the source vault. A default export is meant to be
        # imported into another vault or tenant, where those UIDs do not exist and
        # extend/update would fail with "uid not found". Keep UIDs internally while
        # building the file (credential linking, nested-user disambiguation).
        if not include_uids:
            self._omit_record_uids(resources_list, top_level_users)
            self._warn_portable_export_issues(resources_list, top_level_users)

        output_json = json.dumps(result, indent=2, sort_keys=True)
        if self._export_contains_password(resources_list, top_level_users):
            logging.warning(
                f"{bcolors.WARNING}Export includes secrets/passwords; treat output as sensitive.{bcolors.ENDC}"
            )
        if not output_file:
            return output_json

        path = os.path.expanduser(output_file)
        try:
            self._write_export_file(path, output_json)
        except OSError as exc:
            logging.warning(
                f"{bcolors.FAIL}Failed to write export file '{path}': {exc}{bcolors.ENDC}"
            )
            return
        print(f"{bcolors.OKGREEN}PAM project exported to: {path}{bcolors.ENDC}")

    @classmethod
    def _warn_portable_export_issues(cls, resources_list, top_level_users) -> None:
        dup_titles = cls._find_duplicate_titles(resources_list, top_level_users)
        if dup_titles:
            joined = ", ".join(ascii(t) for t in dup_titles)
            logging.warning(
                f"{bcolors.WARNING}Export: duplicate title(s) {joined} found without UIDs; "
                f"`pam project import`, `extend`, and `update` reject duplicate titles in the same scope. "
                f"Give them distinct titles (or folder_path) before importing, or re-export with "
                f"--include-uids for same-vault import/update.{bcolors.ENDC}"
            )
        team_wf_resources = cls._find_workflow_team_approver_resources(resources_list)
        if team_wf_resources:
            joined = ", ".join(ascii(t) for t in team_wf_resources)
            logging.warning(
                f"{bcolors.WARNING}Export: workflow team approver UIDs in resource(s) {joined} belong to the "
                f"source tenant; replace or remove those `team_uid_base64url` entries before importing into "
                f"another tenant.{bcolors.ENDC}"
            )

    @staticmethod
    def _prepare_export_fd(fd: int, path: str) -> None:
        mode = os.fstat(fd).st_mode
        if stat.S_ISFIFO(mode):
            raise OSError(errno.EINVAL, "Refusing to write export to a FIFO", path)
        if not stat.S_ISREG(mode):
            return
        # O_CREAT mode applies only on create; force private perms on overwrite too.
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        else:
            utils.set_file_permissions(path)
        os.ftruncate(fd, 0)

    @classmethod
    def _write_export_file(cls, path: str, output_json: str) -> None:
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        fd = os.open(path, flags, 0o600)
        try:
            cls._prepare_export_fd(fd, path)
        except BaseException:
            os.close(fd)
            raise
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(output_json)

    @staticmethod
    def _stripped_str(value) -> str:
        return value.strip() if isinstance(value, str) else ""

    @staticmethod
    def _iter_exported_records(resources_list, top_level_users):
        for resource in resources_list or []:
            if not isinstance(resource, dict):
                continue
            yield resource
            yield from (user for user in resource.get("users") or [] if isinstance(user, dict))
        yield from (user for user in top_level_users or [] if isinstance(user, dict))

    @staticmethod
    def _omit_record_uids(resources_list, top_level_users) -> None:
        """Drop source-vault record UIDs from the import JSON (resources, users, nested users)."""
        for item in PAMProjectExportCommand._iter_exported_records(resources_list, top_level_users):
            item.pop("uid", None)

    @classmethod
    def _effective_export_title(cls, item: dict) -> str:
        """Title after import-time autogeneration fallbacks for blank-title records."""
        title = cls._stripped_str(item.get("title"))
        if title:
            return title
        rtype = cls._stripped_str(item.get("type")).lower()
        field_spec = _AUTO_TITLE_FIELDS.get(rtype)
        if field_spec:
            key, prefix = field_spec
            val = cls._stripped_str(item.get(key))
            return f"{prefix} - {val}" if val else ""
        url_prefix = _URL_TITLE_PREFIXES.get(rtype)
        url = cls._stripped_str(item.get("url")) if url_prefix else ""
        if not url:
            return ""
        hostname = re.sub(r"^https?://", "", url.lower()).split("/", 1)[0]
        return f"{url_prefix} - {hostname}" if hostname else ""

    @staticmethod
    def _find_duplicate_titles(resources_list, top_level_users) -> List[str]:
        """Return first-seen titles shared (trimmed, case-insensitive) by multiple exported records."""
        counts: Dict[str, int] = {}
        first_seen: Dict[str, str] = {}
        for item in PAMProjectExportCommand._iter_exported_records(resources_list, top_level_users):
            title = PAMProjectExportCommand._effective_export_title(item)
            if not title:
                continue
            key = title.casefold()
            first_seen.setdefault(key, title)
            counts[key] = counts.get(key, 0) + 1
        return [first_seen[key] for key, count in counts.items() if count > 1]

    @staticmethod
    def _is_team_approver(approver) -> bool:
        if not isinstance(approver, dict):
            return False
        principal = approver.get("principal")
        if not isinstance(principal, dict):
            return False
        return principal.get("type") == "team" and bool(principal.get("team_uid_base64url"))

    @classmethod
    def _resource_has_team_approver(cls, resource) -> bool:
        if not isinstance(resource, dict):
            return False
        workflow = ((resource.get("pam_settings") or {}).get("options") or {}).get("workflow")
        approvers = workflow.get("approvers") if isinstance(workflow, dict) else None
        if not isinstance(approvers, list):
            return False
        return any(cls._is_team_approver(a) for a in approvers)

    @classmethod
    def _find_workflow_team_approver_resources(cls, resources_list) -> List[str]:
        """Return titles of resources whose exported workflow references a team UID approver."""
        return [
            cls._stripped_str(resource.get("title")) or "(untitled resource)"
            for resource in resources_list or []
            if cls._resource_has_team_approver(resource)
        ]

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

    @classmethod
    def _get_user_ref_name(cls, user_obj: dict, include_uids: bool = True) -> str:
        keys = ("title", "login", "uid") if include_uids else ("title", "login")
        for key in keys:
            value = cls._stripped_str(user_obj.get(key))
            if value:
                return value
        return ""

    def _resolve_user_ref_name(self, user_obj: dict, kind: str, uid: str, warn_unresolved: Callable[[str, str], None]) -> str:
        include_uids = getattr(self, "_include_uids", True)
        name = self._get_user_ref_name(user_obj, include_uids=include_uids)
        if not name and not include_uids:
            warn_unresolved(kind, uid)
        return name

    def _resolve_credential_name(self, uid: str, uid_to_user: Dict[str, dict], role: AclCredentialRole, warn_unresolved: Callable[[str, str], None]) -> Optional[str]:
        """Resolve a single credential UID to a name, or None if invalid."""
        if not isinstance(uid, str) or not uid:
            return None
        user_obj = uid_to_user.get(uid)
        if not user_obj:
            warn_unresolved(role.label, uid)
            return None
        return self._resolve_user_ref_name(user_obj, role.label, uid, warn_unresolved) or None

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
                    return self._resolve_user_ref_name(user_obj, kind, ref, warn_unresolved)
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
            name = self._resolve_user_ref_name(user_obj, "administrative", uid, warn_unresolved)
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
                name = self._resolve_user_ref_name(uid_to_user[uid], "administrative", uid, warn_unresolved)
                if name and name not in admin_names:
                    admin_names.append(name)
            else:
                warn_unresolved("administrative", uid)

        for name in self._resolve_acl_credential_names(
            acl_admin_uids, uid_to_user, AclCredentialRole.ADMIN, warn_unresolved, res_label
        ):
            if name not in admin_names:
                admin_names.append(name)

        launch_name = self._resolve_launch_credential_name(
            conn, acl_launch_uids, uid_to_user, resolve_ref, warn_unresolved, res_label
        )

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
    def _first_non_empty_str(value) -> str:
        if isinstance(value, str):
            return value.strip()
        if not isinstance(value, list):
            return ""
        return next(
            (item.strip() for item in value if isinstance(item, str) and item.strip()),
            "",
        )

    def _resolve_launch_credential_name(
        self,
        conn: dict,
        acl_launch_uids: Optional[List[str]],
        uid_to_user: Dict[str, dict],
        resolve_ref: Callable[[str, str], str],
        warn_unresolved: Callable[[str, str], None],
        res_label: str,
    ) -> str:
        # DAG ACL edge is the vault's source of truth for launch; pamSettings is a fallback
        # only when no active launch ACL edge exists.
        resolved_launch = self._resolve_acl_credential_names(
            acl_launch_uids, uid_to_user, AclCredentialRole.LAUNCH, warn_unresolved, res_label
        )
        if resolved_launch:
            return resolved_launch[0]
        if acl_launch_uids:
            return ""
        launch_ref = self._first_non_empty_str(conn.get("launch_credentials"))
        return resolve_ref(launch_ref, "launch") if launch_ref else ""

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
