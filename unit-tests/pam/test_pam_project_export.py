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

"""
Unit tests for PAMProjectExportCommand.

Uses real vault.TypedRecord / vault.TypedField objects (no network access)
so isinstance() checks in the production code pass correctly.
"""

import json
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import keepercommander.commands.record  # noqa: F401

from keepercommander import vault

# ── record builders ────────────────────────────────────────────────────────

def _make_typed_field(field_type, value, label=None):
    """Create a real vault.TypedField."""
    tf = vault.TypedField.new_field(field_type, value, field_label=label)
    return tf


def _make_config_record(uid, title="Test Project", record_type="pamNetworkConfiguration",
                        resource_uids=None):
    """Real vault.TypedRecord v6 for a PAM configuration."""
    resource_uids = resource_uids or ["res-machine-1", "res-db-1"]

    rec = vault.TypedRecord(version=6)
    rec.type_name = record_type
    rec.title = title
    rec.record_uid = uid

    pam_res_value = [{
        "controllerUid": "gw-uid-abc",
        "folderUid": "sf-uid-abc",
        "resourceRef": list(resource_uids),
    }]
    rec.fields.append(_make_typed_field("pamResources", pam_res_value))
    return rec


def _make_resource_record(uid, title, record_type, user_uids=None):
    """Real vault.TypedRecord v3 for a PAM resource."""
    user_uids = user_uids or []
    rec = vault.TypedRecord(version=3)
    rec.type_name = record_type
    rec.title = title
    rec.record_uid = uid

    pam_settings_value = [{
        "connection": {"userRecords": list(user_uids), "protocol": "ssh"},
    }]
    rec.fields.append(_make_typed_field("pamSettings", pam_settings_value))
    return rec


def _make_user_record(uid, title, login):
    """Real vault.TypedRecord v3 for a pamUser."""
    rec = vault.TypedRecord(version=3)
    rec.type_name = "pamUser"
    rec.title = title
    rec.record_uid = uid
    rec.fields.append(_make_typed_field("login", [login]))
    return rec


# ── fixtures ───────────────────────────────────────────────────────────────

CONFIG_UID = "cfg-uid-001"
MACHINE_UID = "res-machine-1"
DB_UID = "res-db-1"
USER1_UID = "usr-uid-001"
USER2_UID = "usr-uid-002"

_RECORDS = {
    CONFIG_UID: _make_config_record(CONFIG_UID, "Test Project",
                                    resource_uids=[MACHINE_UID, DB_UID]),
    MACHINE_UID: _make_resource_record(MACHINE_UID, "Linux Server", "pamMachine",
                                       user_uids=[USER1_UID]),
    DB_UID: _make_resource_record(DB_UID, "Postgres DB", "pamDatabase",
                                  user_uids=[USER1_UID, USER2_UID]),
    USER1_UID: _make_user_record(USER1_UID, "Admin User", "root"),
    USER2_UID: _make_user_record(USER2_UID, "DB User", "dbuser"),
}


def _fake_load(_params, uid):
    """Replacement for vault.KeeperRecord.load in tests."""
    return _RECORDS.get(uid)


_DEFAULT_ALLOWED = {
    "connections": "on", "rotation": "on", "tunneling": "on",
    "remote_browser_isolation": "on", "graphical_session_recording": "off",
    "text_session_recording": "off", "ai_threat_detection": "off",
    "ai_terminate_session_on_detection": "off",
}

# ── tests ──────────────────────────────────────────────────────────────────


class TestPAMProjectExportCommand(unittest.TestCase):

    def setUp(self):
        from keepercommander.commands.pam_import.export import PAMProjectExportCommand
        self.cmd = PAMProjectExportCommand()
        self.params = MagicMock()
        self.params.record_cache = {uid: {} for uid in _RECORDS}

    def _execute(self, project_uid=CONFIG_UID, output=None, include_uids=True):
        """Run execute() with load_pam_record mocked.

        Existing tests look records up by UID, so they request ``--include-uids``.
        The portable default (no record UIDs) is covered separately.
        """
        with patch("keepercommander.commands.pam_import.export.load_pam_record",
                   side_effect=_fake_load):
            with patch.object(self.cmd, "_load_dag_context",
                              return_value=(dict(_DEFAULT_ALLOWED), [], {})):
                kwargs = {"project_uid": project_uid, "include_uids": include_uids}
                if output:
                    kwargs["output"] = output
                return self.cmd.execute(self.params, **kwargs)

    # ── basic output ──────────────────────────────────────────────

    def test_returns_string(self):
        result = self._execute()
        self.assertIsInstance(result, str,
                              "execute() should return a JSON string when --output is not set")

    def test_valid_json(self):
        parsed = json.loads(self._execute())
        self.assertIsInstance(parsed, dict)

    # ── required top-level keys ───────────────────────────────────

    def test_has_project_key(self):
        parsed = json.loads(self._execute())
        self.assertIn("project", parsed)
        self.assertEqual(parsed["project"], "Test Project")

    def test_has_pam_configuration_key(self):
        parsed = json.loads(self._execute())
        self.assertIn("pam_configuration", parsed)

    def test_has_pam_data_key(self):
        parsed = json.loads(self._execute())
        self.assertIn("pam_data", parsed)
        self.assertIn("resources", parsed["pam_data"])
        self.assertIn("users", parsed["pam_data"])

    def test_has_tool_version(self):
        parsed = json.loads(self._execute())
        self.assertIn("tool_version", parsed)
        self.assertEqual(parsed["tool_version"], "commander-export-1.0")

    # ── pam_configuration fields ──────────────────────────────────

    def test_pam_configuration_environment(self):
        parsed = json.loads(self._execute())
        self.assertEqual(parsed["pam_configuration"]["environment"], "local")

    def test_pam_configuration_on_off_values(self):
        parsed = json.loads(self._execute())
        cfg = parsed["pam_configuration"]
        for key in ("connections", "rotation", "tunneling", "remote_browser_isolation"):
            self.assertIn(cfg[key], ("on", "off"), f"{key} must be 'on' or 'off'")

    # ── resources ────────────────────────────────────────────────

    def test_resources_count(self):
        parsed = json.loads(self._execute())
        self.assertEqual(len(parsed["pam_data"]["resources"]), 2)

    def test_resource_has_required_keys(self):
        parsed = json.loads(self._execute())
        for res in parsed["pam_data"]["resources"]:
            for key in ("uid", "type", "title", "users"):
                self.assertIn(key, res, f"resource missing key: {key}")

    def test_resource_uids_are_unique(self):
        parsed = json.loads(self._execute())
        uids = [r["uid"] for r in parsed["pam_data"]["resources"]]
        self.assertEqual(len(uids), len(set(uids)), "resource UIDs must be unique")

    def test_resource_types(self):
        parsed = json.loads(self._execute())
        types = {r["type"] for r in parsed["pam_data"]["resources"]}
        self.assertIn("pamMachine", types)
        self.assertIn("pamDatabase", types)

    # ── users ────────────────────────────────────────────────────

    def test_top_level_users_deduplication(self):
        # USER1 appears in both machine and database resources;
        # must only appear once in pam_data.users
        parsed = json.loads(self._execute())
        top_uids = [u["uid"] for u in parsed["pam_data"]["users"]]
        self.assertEqual(len(top_uids), len(set(top_uids)),
                         "top-level user UIDs must be unique (de-duplicated)")

    def test_top_level_users_count(self):
        # Linked users are listed once in pam_data.users (USER1 is shared by both resources)
        parsed = json.loads(self._execute())
        self.assertEqual(len(parsed["pam_data"]["users"]), 2)

    def test_linked_users_exported_once_at_top_level(self):
        parsed = json.loads(self._execute())
        by_uid = {r["uid"]: r for r in parsed["pam_data"]["resources"]}
        self.assertEqual(by_uid[MACHINE_UID]["users"], [])
        self.assertEqual(by_uid[DB_UID]["users"], [])
        top_uids = [u["uid"] for u in parsed["pam_data"]["users"]]
        self.assertEqual(top_uids, [USER1_UID, USER2_UID])
        for user in parsed["pam_data"]["users"]:
            for key in ("uid", "type", "title", "login"):
                self.assertIn(key, user)
        machine_conn = by_uid[MACHINE_UID]["pam_settings"]["connection"]
        db_conn = by_uid[DB_UID]["pam_settings"]["connection"]
        self.assertEqual(machine_conn["administrative_credentials"], "Admin User")
        self.assertEqual(db_conn["administrative_credentials"], ["Admin User", "DB User"])

    def test_user_records_rewritten_to_administrative_credentials(self):
        parsed = json.loads(self._execute())
        by_uid = {r["uid"]: r for r in parsed["pam_data"]["resources"]}
        machine_conn = by_uid[MACHINE_UID]["pam_settings"]["connection"]
        db_conn = by_uid[DB_UID]["pam_settings"]["connection"]
        self.assertNotIn("userRecords", machine_conn)
        self.assertNotIn("userRecords", db_conn)
        self.assertEqual(machine_conn["administrative_credentials"], "Admin User")
        self.assertEqual(
            db_conn["administrative_credentials"],
            ["Admin User", "DB User"],
        )

    def test_user_has_required_keys(self):
        parsed = json.loads(self._execute())
        for usr in parsed["pam_data"]["users"]:
            for key in ("uid", "type", "title", "login"):
                self.assertIn(key, usr, f"user missing key: {key}")

    @unittest.skipIf(os.name == 'nt', 'NTFS has no POSIX permission bits; chmod is a no-op on Windows')
    def test_output_file_mode_is_private(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as tmp:
            tmp_path = tmp.name
        try:
            os.unlink(tmp_path)
            self._execute(output=tmp_path)
            mode = os.stat(tmp_path).st_mode & 0o777
            self.assertEqual(mode, 0o600)
        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)

    @unittest.skipIf(os.name == 'nt', 'NTFS has no POSIX permission bits; chmod is a no-op on Windows')
    def test_output_file_mode_overwrites_existing_world_readable(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as tmp:
            tmp.write("{}")
            tmp_path = tmp.name
        try:
            os.chmod(tmp_path, 0o644)
            self._execute(output=tmp_path)
            mode = os.stat(tmp_path).st_mode & 0o777
            self.assertEqual(mode, 0o600)
        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)

    def test_title_index_not_built_when_all_refs_are_uids(self):
        with patch("keepercommander.commands.pam_import.export.load_pam_record",
                   side_effect=_fake_load):
            with patch.object(self.cmd, "_load_dag_context",
                              return_value=(dict(_DEFAULT_ALLOWED), [], {})):
                with patch.object(
                    self.cmd, "_build_user_title_index", wraps=self.cmd._build_user_title_index
                ) as mock_index:
                    self.cmd.execute(self.params, project_uid=CONFIG_UID, include_uids=True)
                    mock_index.assert_not_called()

    # ── --output flag ────────────────────────────────────────────

    def test_output_flag_writes_file(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as tmp:
            tmp_path = tmp.name
        try:
            result = self._execute(output=tmp_path)
            # When --output is set, execute() should return None
            self.assertIsNone(result)
            self.assertTrue(os.path.exists(tmp_path))
            with open(tmp_path, encoding="utf-8") as fh:
                content = fh.read()
            parsed = json.loads(content)
            self.assertIn("project", parsed)
            self.assertIn("tool_version", parsed)
        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)

    # ── error handling ───────────────────────────────────────────

    def test_missing_project_uid_returns_none(self):
        with patch("keepercommander.commands.pam_import.export.load_pam_record",
                   side_effect=_fake_load):
            result = self.cmd.execute(self.params, project_uid="", output=None)
        self.assertIsNone(result)

    def test_unknown_uid_returns_none(self):
        with patch("keepercommander.commands.pam_import.export.load_pam_record",
                   return_value=None):
            result = self.cmd.execute(self.params, project_uid="unknown-uid", output=None)
        self.assertIsNone(result)

    def test_non_v6_record_returns_none(self):
        v3_rec = vault.TypedRecord(version=3)
        v3_rec.type_name = "pamMachine"
        v3_rec.title = "some"
        v3_rec.record_uid = "some-uid"
        with patch("keepercommander.commands.pam_import.export.load_pam_record",
                   return_value=v3_rec):
            result = self.cmd.execute(self.params, project_uid="some-uid", output=None)
        self.assertIsNone(result)

    # ── round-trip / determinism ─────────────────────────────────

    def test_sort_keys_determinism(self):
        result1 = self._execute()
        result2 = self._execute()
        self.assertEqual(result1, result2, "Output must be deterministic across calls")

    def test_output_is_sorted(self):
        result = self._execute()
        parsed = json.loads(result)
        keys = list(parsed.keys())
        self.assertEqual(keys, sorted(keys),
                         "Top-level keys should be sorted (sort_keys=True)")


# ────────────────────────────────────────────────────────────────────
# KCM-import compatibility (PR #1942)
# ────────────────────────────────────────────────────────────────────

class TestKCMImportRoundTrip(unittest.TestCase):
    """KCM-imported records (PR #1942) reference users by *title* in
    ``pam_settings.connection.launch_credentials`` rather than by UID
    in ``userRecords[]``. Export must resolve these title references
    so the exported JSON re-imports with the user link intact.
    """

    KCM_CFG = "kcm-cfg-1"
    KCM_RES = "kcm-res-prod-db"
    KCM_USR = "kcm-usr-prod-db"

    def _make_kcm_records(self):
        """Build the KCM-shaped vault state (PR #1942 import output)."""
        cfg = vault.TypedRecord(version=6)
        cfg.type_name = "pamNetworkConfiguration"
        cfg.title = "KCM Migration"
        cfg.record_uid = self.KCM_CFG
        cfg.fields.append(_make_typed_field("pamResources", [{
            "controllerUid": "gw-uid",
            "folderUid": "sf-uid",
            "resourceRef": [self.KCM_RES],
        }]))

        res = vault.TypedRecord(version=3)
        res.type_name = "pamMachine"
        res.title = "KCM Resource - prod-db"
        res.record_uid = self.KCM_RES
        res.fields.append(_make_typed_field("pamSettings", [{
            "connection": {
                "protocol": "ssh",
                "port": "22",
                "launch_credentials": "KCM User - prod-db",
            },
            "options": {"connections": "on", "rotation": "off"},
        }]))

        usr = vault.TypedRecord(version=3)
        usr.type_name = "pamUser"
        usr.title = "KCM User - prod-db"
        usr.record_uid = self.KCM_USR
        usr.fields.append(_make_typed_field("login", ["root"]))

        return {self.KCM_CFG: cfg, self.KCM_RES: res, self.KCM_USR: usr}

    def setUp(self):
        from keepercommander.commands.pam_import.export import PAMProjectExportCommand
        self.cmd = PAMProjectExportCommand()
        self.records = self._make_kcm_records()
        self.params = MagicMock()
        self.params.record_cache = {uid: {} for uid in self.records}

    def _execute(self):
        def _load(_p, uid):
            return self.records.get(uid)
        with patch("keepercommander.commands.pam_import.export.load_pam_record",
                   side_effect=_load):
            with patch.object(self.cmd, "_load_dag_context",
                              return_value=(dict(_DEFAULT_ALLOWED), [], {})):
                return self.cmd.execute(self.params, project_uid=self.KCM_CFG, include_uids=True)

    def test_title_based_user_link_resolved(self):
        """KCM resource → export must include the user via title resolution."""
        parsed = json.loads(self._execute())
        resources = parsed["pam_data"]["resources"]
        self.assertEqual(len(resources), 1, "expected one KCM resource")
        res = resources[0]
        self.assertEqual(res["users"], [])
        self.assertEqual(len(parsed["pam_data"]["users"]), 1,
                         "KCM user must export once in pam_data.users (resolved by title)")
        self.assertEqual(parsed["pam_data"]["users"][0]["uid"], self.KCM_USR)
        self.assertEqual(parsed["pam_data"]["users"][0]["title"], "KCM User - prod-db")
        self.assertEqual(
            res["pam_settings"]["connection"]["launch_credentials"],
            "KCM User - prod-db",
        )

    def test_title_index_built_for_non_uid_credential_ref(self):
        with patch("keepercommander.commands.pam_import.export.load_pam_record",
                   side_effect=lambda _p, uid: self.records.get(uid)):
            with patch.object(self.cmd, "_load_dag_context",
                              return_value=(dict(_DEFAULT_ALLOWED), [], {})):
                with patch.object(
                    self.cmd, "_build_user_title_index", wraps=self.cmd._build_user_title_index
                ) as mock_index:
                    self.cmd.execute(self.params, project_uid=self.KCM_CFG, include_uids=True)
                    mock_index.assert_called_once()

    def test_list_launch_credentials_exports_first_entry(self):
        res = self.records[self.KCM_RES]
        ps = res.get_typed_field("pamSettings").value[0]
        ps["connection"]["launch_credentials"] = ["KCM User - prod-db", "ignored"]
        parsed = json.loads(self._execute())
        conn = parsed["pam_data"]["resources"][0]["pam_settings"]["connection"]
        self.assertEqual(conn["launch_credentials"], "KCM User - prod-db")

    def test_single_resource_user_exported_once_at_top_level(self):
        parsed = json.loads(self._execute())
        self.assertEqual(parsed["pam_data"]["resources"][0]["users"], [])
        self.assertEqual(
            [u["uid"] for u in parsed["pam_data"]["users"]], [self.KCM_USR]
        )

    def test_pam_settings_preserved_for_round_trip(self):
        """Round-trip safety: KCM launch_credentials title preserved for import."""
        parsed = json.loads(self._execute())
        res = parsed["pam_data"]["resources"][0]
        conn = res["pam_settings"]["connection"]
        self.assertEqual(conn["protocol"], "ssh")
        self.assertEqual(conn["port"], "22")
        self.assertEqual(conn["launch_credentials"], "KCM User - prod-db")
        self.assertNotIn("userRecords", conn)

    def test_uid_in_launch_credentials_rewritten_to_title(self):
        """Vault UID in launch_credentials must export as title for re-import."""
        uid_22 = "AAAAAAAAAAAAAAAAAAAAAA"  # 22 chars, no slash, no space
        usr = vault.TypedRecord(version=3)
        usr.type_name = "pamUser"
        usr.title = "Direct UID User"
        usr.record_uid = uid_22
        usr.fields.append(_make_typed_field("login", ["alice"]))
        self.records[uid_22] = usr
        self.params.record_cache[uid_22] = {}

        res = self.records[self.KCM_RES]
        ps = res.get_typed_field("pamSettings").value[0]
        ps["connection"]["launch_credentials"] = uid_22
        parsed = json.loads(self._execute())
        resource = parsed["pam_data"]["resources"][0]
        self.assertEqual(resource["users"], [])
        users = parsed["pam_data"]["users"]
        self.assertEqual(len(users), 1)
        self.assertEqual(users[0]["uid"], uid_22)
        self.assertEqual(
            resource["pam_settings"]["connection"]["launch_credentials"],
            "Direct UID User",
        )


class TestPAMProjectExportNSF(unittest.TestCase):
    """Export must resolve records stored only in NSF caches (not record_cache)."""

    NSF_CFG = "nsf-cfg-001"
    NSF_MACHINE = "nsf-res-machine"
    NSF_USER = "nsf-usr-admin"

    def setUp(self):
        from keepercommander.commands.pam_import.export import PAMProjectExportCommand
        self.cmd = PAMProjectExportCommand()
        self.params = MagicMock()
        self.params.record_cache = {}
        self.params.nested_share_records = {
            self.NSF_CFG: {"record_uid": self.NSF_CFG, "version": 6, "revision": 1},
            self.NSF_MACHINE: {"record_uid": self.NSF_MACHINE, "version": 3, "revision": 1},
            self.NSF_USER: {"record_uid": self.NSF_USER, "version": 3, "revision": 1},
        }
        self.params.nested_share_record_data = {
            self.NSF_CFG: {
                "record_uid": self.NSF_CFG,
                "data_json": {
                    "title": "NSF PAM Project",
                    "type": "pamNetworkConfiguration",
                    "fields": [{
                        "type": "pamResources",
                        "value": [{
                            "controllerUid": "gw-nsf",
                            "folderUid": "sf-nsf",
                            "resourceRef": [self.NSF_MACHINE],
                        }],
                    }],
                },
            },
            self.NSF_MACHINE: {
                "record_uid": self.NSF_MACHINE,
                "data_json": {
                    "title": "NSF Linux Server",
                    "type": "pamMachine",
                    "fields": [{
                        "type": "pamSettings",
                        "value": [{
                            "connection": {
                                "userRecords": [self.NSF_USER],
                                "protocol": "ssh",
                            },
                        }],
                    }],
                },
            },
            self.NSF_USER: {
                "record_uid": self.NSF_USER,
                "data_json": {
                    "title": "NSF Admin",
                    "type": "pamUser",
                    "fields": [{"type": "login", "value": ["root"]}],
                },
            },
        }

    def _execute(self):
        with patch.object(self.cmd, "_load_dag_context",
                          return_value=(dict(_DEFAULT_ALLOWED), [], {})):
            return self.cmd.execute(self.params, project_uid=self.NSF_CFG, include_uids=True)

    def test_nsf_config_export_succeeds(self):
        parsed = json.loads(self._execute())
        self.assertEqual(parsed["project"], "NSF PAM Project")
        self.assertEqual(parsed["pam_configuration"]["environment"], "local")

    def test_nsf_resources_and_users_exported(self):
        parsed = json.loads(self._execute())
        self.assertEqual(len(parsed["pam_data"]["resources"]), 1)
        res = parsed["pam_data"]["resources"][0]
        self.assertEqual(res["uid"], self.NSF_MACHINE)
        self.assertEqual(res["type"], "pamMachine")
        self.assertEqual(res["users"], [])
        self.assertEqual(len(parsed["pam_data"]["users"]), 1)
        self.assertEqual(parsed["pam_data"]["users"][0]["uid"], self.NSF_USER)
        self.assertEqual(parsed["pam_data"]["users"][0]["login"], "root")
        conn = res["pam_settings"]["connection"]
        self.assertNotIn("userRecords", conn)
        self.assertEqual(conn["administrative_credentials"], "NSF Admin")


class TestPAMProjectExportFolderDiscovery(unittest.TestCase):
    """Modern projects leave resourceRef empty; export must walk folderUid."""

    CFG = "fold-cfg-001"
    MACHINE = "fold-res-machine"
    USER = "fold-usr-admin"
    ORPHAN_USER = "fold-usr-orphan"
    PROJECT_FOLDER = "fold-project"
    RES_FOLDER = "fold-resources"
    USR_FOLDER = "fold-users"

    def setUp(self):
        from keepercommander.commands.pam_import.export import PAMProjectExportCommand
        from types import SimpleNamespace

        self.cmd = PAMProjectExportCommand()
        self.params = MagicMock()

        # Config with empty resourceRef (modern import layout)
        cfg = vault.TypedRecord(version=6)
        cfg.type_name = "pamNetworkConfiguration"
        cfg.title = "Folder Project"
        cfg.record_uid = self.CFG
        cfg.fields.append(_make_typed_field("pamResources", [{
            "controllerUid": "gw-1",
            "folderUid": self.USR_FOLDER,
            "resourceRef": [],
        }]))

        machine = vault.TypedRecord(version=3)
        machine.type_name = "pamMachine"
        machine.title = "App Server"
        machine.record_uid = self.MACHINE
        machine.fields.append(_make_typed_field("pamHostname", [{
            "hostName": "10.0.0.5",
            "port": "22",
        }]))
        machine.fields.append(_make_typed_field("pamSettings", [{
            "connection": {
                "userRecords": [self.USER],
                "protocol": "ssh",
                "port": "22",
            },
        }]))
        machine.fields.append(_make_typed_field("text", ["Linux"], label="operatingSystem"))

        user = _make_user_record(self.USER, "Admin", "root")
        user.fields.append(_make_typed_field("password", ["s3cret"]))

        orphan = _make_user_record(self.ORPHAN_USER, "Orphan User", "orphan")

        self.records = {
            self.CFG: cfg,
            self.MACHINE: machine,
            self.USER: user,
            self.ORPHAN_USER: orphan,
        }
        self.params.record_cache = {uid: {} for uid in self.records}
        self.params.nested_share_records = {}
        self.params.nested_share_record_data = {}
        self.params.nested_share_folders = {}
        self.params.shared_folder_cache = {
            self.RES_FOLDER: {
                "default_manage_users": True,
                "default_manage_records": True,
                "default_can_edit": True,
                "default_can_share": False,
                "users": [{
                    "username": "admin@example.com",
                    "manage_users": True,
                    "manage_records": True,
                }],
                "teams": [{
                    "name": "Ops Team",
                    "team_uid": "team-uid-1",
                    "manage_users": False,
                    "manage_records": True,
                }],
            },
            self.USR_FOLDER: {
                "default_manage_users": False,
                "default_manage_records": True,
                "default_can_edit": True,
                "default_can_share": True,
                "users": [],
                "teams": [],
            },
        }
        self.params.subfolder_record_cache = {
            self.RES_FOLDER: {self.MACHINE},
            self.USR_FOLDER: {self.USER, self.ORPHAN_USER, self.CFG},
        }
        self.params.nested_share_folder_records = {}
        self.params.folder_cache = {
            self.PROJECT_FOLDER: SimpleNamespace(
                uid=self.PROJECT_FOLDER, name="Folder Project",
                parent_uid="", subfolders=[self.RES_FOLDER, self.USR_FOLDER],
            ),
            self.RES_FOLDER: SimpleNamespace(
                uid=self.RES_FOLDER, name="Folder Project - Resources",
                parent_uid=self.PROJECT_FOLDER, subfolders=[],
            ),
            self.USR_FOLDER: SimpleNamespace(
                uid=self.USR_FOLDER, name="Folder Project - Users",
                parent_uid=self.PROJECT_FOLDER, subfolders=[],
            ),
        }

    def _execute(self):
        def _load(_p, uid):
            return self.records.get(uid)
        with patch("keepercommander.commands.pam_import.export.load_pam_record",
                   side_effect=_load):
            with patch.object(self.cmd, "_load_dag_context",
                              return_value=(dict(_DEFAULT_ALLOWED), [], {})):
                return self.cmd.execute(self.params, project_uid=self.CFG, include_uids=True)

    def test_empty_resource_ref_discovers_folder_resources(self):
        parsed = json.loads(self._execute())
        self.assertEqual(len(parsed["pam_data"]["resources"]), 1)
        res = parsed["pam_data"]["resources"][0]
        self.assertEqual(res["uid"], self.MACHINE)
        self.assertEqual(res["host"], "10.0.0.5")
        self.assertEqual(res["port"], "22")
        self.assertEqual(res["operating_system"], "Linux")

    def test_folder_users_exported_including_orphan(self):
        parsed = json.loads(self._execute())
        # Linked admin and the unlinked folder user both live in pam_data.users.
        self.assertEqual(
            [u["login"] for u in parsed["pam_data"]["users"]],
            ["root", "orphan"],
        )
        res = parsed["pam_data"]["resources"][0]
        self.assertEqual(res["users"], [])
        root = parsed["pam_data"]["users"][0]
        self.assertEqual(root["login"], "root")
        self.assertEqual(root.get("password"), "s3cret")
        conn = res["pam_settings"]["connection"]
        self.assertNotIn("userRecords", conn)
        self.assertEqual(conn["administrative_credentials"], "Admin")

    def test_shared_folder_permissions_exported(self):
        parsed = json.loads(self._execute())
        sfr = parsed["shared_folder_resources"]
        self.assertTrue(sfr.get("manage_users"))
        self.assertTrue(sfr.get("manage_records"))
        self.assertFalse(sfr.get("can_share"))
        names = {p.get("name") for p in sfr.get("permissions") or []}
        self.assertIn("admin@example.com", names)
        self.assertIn("Ops Team", names)

        sfu = parsed["shared_folder_users"]
        self.assertFalse(sfu.get("manage_users"))
        self.assertTrue(sfu.get("can_share"))

    def test_does_not_scan_sibling_projects_under_pam_root(self):
        """Sibling projects under PAM Environments must not be exported."""
        from types import SimpleNamespace

        pam_root = "fold-pam-root"
        sibling_project = "fold-sibling-project"
        sibling_res = "fold-sibling-resources"
        sibling_machine = "fold-sibling-machine"

        other = vault.TypedRecord(version=3)
        other.type_name = "pamMachine"
        other.title = "Other Project Machine"
        other.record_uid = sibling_machine
        other.fields.append(_make_typed_field("pamSettings", [{"connection": {}}]))
        self.records[sibling_machine] = other
        self.params.record_cache[sibling_machine] = {}
        self.params.subfolder_record_cache[sibling_res] = {sibling_machine}

        self.params.folder_cache[self.PROJECT_FOLDER].parent_uid = pam_root
        self.params.folder_cache[pam_root] = SimpleNamespace(
            uid=pam_root, name="PAM Environments",
            parent_uid="", subfolders=[self.PROJECT_FOLDER, sibling_project],
        )
        self.params.folder_cache[sibling_project] = SimpleNamespace(
            uid=sibling_project, name="Other Project",
            parent_uid=pam_root, subfolders=[sibling_res],
        )
        self.params.folder_cache[sibling_res] = SimpleNamespace(
            uid=sibling_res, name="Other Project - Resources",
            parent_uid=sibling_project, subfolders=[],
        )

        parsed = json.loads(self._execute())
        uids = {r["uid"] for r in parsed["pam_data"]["resources"]}
        self.assertEqual(uids, {self.MACHINE})
        self.assertNotIn(sibling_machine, uids)

    def test_nested_safe_mode_resources_discovered(self):
        """Safe-mode: Resources/Users nested under per-safe folders."""
        from types import SimpleNamespace

        config_folder = "fold-config"
        safe_folder = "fold-safe-a"
        safe_res = "fold-safe-a-resources"
        safe_usr = "fold-safe-a-users"
        safe_machine = "fold-safe-machine"
        safe_user = "fold-safe-user"

        cfg = self.records[self.CFG]
        pam = cfg.get_typed_field("pamResources").value[0]
        pam["folderUid"] = config_folder

        machine = vault.TypedRecord(version=3)
        machine.type_name = "pamMachine"
        machine.title = "Safe Machine"
        machine.record_uid = safe_machine
        machine.fields.append(_make_typed_field("pamHostname", [{"hostName": "1.2.3.4", "port": "22"}]))
        machine.fields.append(_make_typed_field("pamSettings", [{
            "connection": {"userRecords": [safe_user], "protocol": "ssh"},
        }]))
        user = _make_user_record(safe_user, "Safe Admin", "safeadmin")

        self.records[safe_machine] = machine
        self.records[safe_user] = user
        self.params.record_cache[safe_machine] = {}
        self.params.record_cache[safe_user] = {}
        self.params.subfolder_record_cache = {
            config_folder: {self.CFG},
            safe_res: {safe_machine},
            safe_usr: {safe_user},
        }
        self.params.folder_cache = {
            self.PROJECT_FOLDER: SimpleNamespace(
                uid=self.PROJECT_FOLDER, name="Folder Project",
                parent_uid="", subfolders=[config_folder, safe_folder],
            ),
            config_folder: SimpleNamespace(
                uid=config_folder, name="Folder Project - Config",
                parent_uid=self.PROJECT_FOLDER, subfolders=[],
            ),
            safe_folder: SimpleNamespace(
                uid=safe_folder, name="SafeA",
                parent_uid=self.PROJECT_FOLDER, subfolders=[safe_res, safe_usr],
            ),
            safe_res: SimpleNamespace(
                uid=safe_res, name="SafeA - Resources",
                parent_uid=safe_folder, subfolders=[],
            ),
            safe_usr: SimpleNamespace(
                uid=safe_usr, name="SafeA - Users",
                parent_uid=safe_folder, subfolders=[],
            ),
        }

        parsed = json.loads(self._execute())
        uids = {r["uid"] for r in parsed["pam_data"]["resources"]}
        self.assertEqual(uids, {safe_machine})
        res = next(r for r in parsed["pam_data"]["resources"] if r["uid"] == safe_machine)
        self.assertEqual(res["users"], [])
        self.assertEqual(parsed["pam_data"]["users"][0]["login"], "safeadmin")
        self.assertEqual(
            res["pam_settings"]["connection"]["administrative_credentials"],
            "Safe Admin",
        )

    def test_unloadable_folder_records_warn_once(self):
        missing_uid = "fold-missing-rec"
        self.params.subfolder_record_cache[self.RES_FOLDER].add(missing_uid)
        with self.assertLogs(level="WARNING") as logs:
            self._execute()
        self.assertTrue(any("skipped 1 unloadable" in m for m in logs.output))

    def test_password_warning_on_file_output(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as tmp:
            path = tmp.name
        try:
            with patch("keepercommander.commands.pam_import.export.load_pam_record",
                       side_effect=lambda _p, uid: self.records.get(uid)):
                with patch.object(self.cmd, "_load_dag_context",
                                  return_value=(dict(_DEFAULT_ALLOWED), [], {})):
                    with self.assertLogs(level="WARNING") as logs:
                        self.cmd.execute(self.params, project_uid=self.CFG, output=path)
            self.assertTrue(any("passwords" in m.lower() for m in logs.output))
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def test_unresolvable_admin_uid_warns_with_resource_name(self):
        missing = "AAAAAAAAAAAAAAAAAAAAAA"
        machine = self.records[self.MACHINE]
        ps = machine.get_typed_field("pamSettings").value[0]
        ps["connection"]["userRecords"] = [missing]
        with self.assertLogs(level="WARNING") as logs:
            parsed = json.loads(self._execute())
        self.assertTrue(
            any("could not resolve administrative" in m and "App Server" in m
                for m in logs.output)
        )
        conn = parsed["pam_data"]["resources"][0]["pam_settings"]["connection"]
        self.assertNotIn("administrative_credentials", conn)
        self.assertNotIn("userRecords", conn)


class TestExportImportParseContract(unittest.TestCase):
    """Parse exported JSON through import loaders (no vault dry-run)."""

    def setUp(self):
        from keepercommander.commands.pam_import.export import PAMProjectExportCommand

        self.cmd = PAMProjectExportCommand()
        self.params = MagicMock()
        # Clone fixture records and attach passwords so import sees them.
        self.records = {
            CONFIG_UID: _make_config_record(CONFIG_UID, "Test Project",
                                            resource_uids=[MACHINE_UID, DB_UID]),
            MACHINE_UID: _make_resource_record(MACHINE_UID, "Linux Server", "pamMachine",
                                               user_uids=[USER1_UID]),
            DB_UID: _make_resource_record(DB_UID, "Postgres DB", "pamDatabase",
                                          user_uids=[USER1_UID, USER2_UID]),
            USER1_UID: _make_user_record(USER1_UID, "Admin User", "root"),
            USER2_UID: _make_user_record(USER2_UID, "DB User", "dbuser"),
        }
        for uid in (USER1_UID, USER2_UID):
            self.records[uid].fields.append(_make_typed_field("password", [f"pw-{uid}"]))
        self.params.record_cache = {uid: {} for uid in self.records}

    def _export(self):
        with patch("keepercommander.commands.pam_import.export.load_pam_record",
                   side_effect=lambda _p, uid: self.records.get(uid)):
            with patch.object(self.cmd, "_load_dag_context",
                              return_value=(dict(_DEFAULT_ALLOWED), [], {})):
                return json.loads(self.cmd.execute(self.params, project_uid=CONFIG_UID, include_uids=True))

    def test_exported_json_loads_via_import_object_loaders(self):
        from keepercommander.commands.pam_import.base import (
            PamDatabaseObject,
            PamMachineObject,
            PamUserObject,
            find_user,
            get_admin_credential,
        )

        parsed = self._export()
        loaders = {
            "pamMachine": PamMachineObject.load,
            "pamDatabase": PamDatabaseObject.load,
        }

        loaded_users = []
        for user in parsed["pam_data"]["users"]:
            payload = dict(user)
            payload.pop("uid", None)
            loaded = PamUserObject.load(payload)
            self.assertEqual(loaded.title, user["title"])
            self.assertTrue(loaded.password, f"top-level user {loaded.title} missing password")
            loaded_users.append(loaded)

        for res in parsed["pam_data"]["resources"]:
            # Import regenerates UIDs; drop export UIDs so validators don't fire on fixtures.
            payload = dict(res)
            payload.pop("uid", None)
            self.assertEqual(payload.get("users") or [], [])

            obj = loaders[res["type"]](payload)
            admin = get_admin_credential(obj)
            self.assertTrue(
                admin,
                f"{res['title']}: administrative_credentials must populate import userRecords",
            )
            self.assertNotIn(
                "userRecords",
                (res.get("pam_settings") or {}).get("connection") or {},
            )
            conn = (res.get("pam_settings") or {}).get("connection") or {}
            self.assertIn("administrative_credentials", conn)
            self.assertEqual(len(find_user(obj, loaded_users, admin)), 1)

        self.assertEqual({u["uid"] for u in parsed["pam_data"]["users"]}, {USER1_UID, USER2_UID})
        for res in parsed["pam_data"]["resources"]:
            self.assertEqual(res["users"], [])


class TestAclCredentialExport(unittest.TestCase):
    """Admin and launch credentials live on DAG ACL edges, not pamSettings.connection."""

    DIR_UID = "dir-corp-lab"
    ADMIN_UID = "usr-domain-admin"
    LAUNCH_UID = "usr-rdp-launch"
    ORPHAN_UID = "usr-sched-only"

    def setUp(self):
        from keepercommander.commands.pam_import.export import PAMProjectExportCommand

        self.cmd = PAMProjectExportCommand()
        directory = vault.TypedRecord(version=3)
        directory.type_name = "pamDirectory"
        directory.title = "CORP.LAB"
        directory.record_uid = self.DIR_UID
        directory.fields.append(_make_typed_field("pamSettings", [{
            "connection": {"port": "3389", "protocol": "rdp"},
        }]))

        self.records = {
            CONFIG_UID: _make_config_record(
                CONFIG_UID, "windows-RDP-VM Configuration", resource_uids=[self.DIR_UID]
            ),
            self.DIR_UID: directory,
            self.ADMIN_UID: _make_user_record(self.ADMIN_UID, "Domain Admin", "admin@CORP.LAB"),
            self.LAUNCH_UID: _make_user_record(self.LAUNCH_UID, "RDP Launch", "launch@CORP.LAB"),
            self.ORPHAN_UID: _make_user_record(self.ORPHAN_UID, "sched-weekly-self-rotate", "sched@CORP.LAB"),
        }
        self.params = MagicMock()
        self.params.record_cache = {uid: {} for uid in self.records}

    def _execute(self, acl=None, extra_folder_users=None, resource_uids=None):
        def _load_dag(_params, _uid):
            return dict(_DEFAULT_ALLOWED), [], acl or {}

        def _discover(params, facade, config_uid, dag_resource_uids):
            return list(resource_uids or [self.DIR_UID]), list(extra_folder_users or []), "", ""

        with patch("keepercommander.commands.pam_import.export.load_pam_record",
                   side_effect=lambda _p, uid: self.records.get(uid)):
            with patch.object(self.cmd, "_load_dag_context", side_effect=_load_dag):
                with patch.object(self.cmd, "_discover_project_record_uids", side_effect=_discover):
                    return json.loads(self.cmd.execute(self.params, project_uid=CONFIG_UID, include_uids=True))

    def test_acl_flags_become_admin_and_launch_titles(self):
        parsed = self._execute(acl={
            self.DIR_UID: {"admin": [self.ADMIN_UID], "launch": [self.LAUNCH_UID]},
        })
        conn = parsed["pam_data"]["resources"][0]["pam_settings"]["connection"]
        self.assertEqual(conn["protocol"], "rdp")
        self.assertEqual(conn["port"], "3389")
        self.assertEqual(conn["administrative_credentials"], "Domain Admin")
        self.assertEqual(conn["launch_credentials"], "RDP Launch")
        self.assertNotIn("userRecords", conn)
        self.assertEqual(parsed["pam_data"]["resources"][0]["users"], [])
        self.assertEqual(
            {u["uid"] for u in parsed["pam_data"]["users"]},
            {self.ADMIN_UID, self.LAUNCH_UID},
        )

    def test_same_user_is_both_admin_and_launch(self):
        parsed = self._execute(acl={
            self.DIR_UID: {"admin": [self.ADMIN_UID], "launch": [self.ADMIN_UID]},
        })
        conn = parsed["pam_data"]["resources"][0]["pam_settings"]["connection"]
        self.assertEqual(conn["administrative_credentials"], "Domain Admin")
        self.assertEqual(conn["launch_credentials"], "Domain Admin")
        self.assertEqual(parsed["pam_data"]["resources"][0]["users"], [])
        self.assertEqual(
            [u["uid"] for u in parsed["pam_data"]["users"]],
            [self.ADMIN_UID],
        )

    def test_folder_user_without_acl_stays_unlinked(self):
        parsed = self._execute(
            acl={self.DIR_UID: {"admin": [self.ADMIN_UID], "launch": []}},
            extra_folder_users=[self.ORPHAN_UID, self.ADMIN_UID],
        )
        conn = parsed["pam_data"]["resources"][0]["pam_settings"]["connection"]
        self.assertEqual(conn["administrative_credentials"], "Domain Admin")
        self.assertNotIn("launch_credentials", conn)
        self.assertEqual(parsed["pam_data"]["resources"][0]["users"], [])
        self.assertEqual(
            [u["uid"] for u in parsed["pam_data"]["users"]],
            [self.ADMIN_UID, self.ORPHAN_UID],
        )

    def test_acl_admin_not_duplicated_when_userrecords_already_names_them(self):
        machine = self.records[self.DIR_UID]
        machine.get_typed_field("pamSettings").value[0]["connection"]["userRecords"] = [self.ADMIN_UID]
        parsed = self._execute(acl={
            self.DIR_UID: {"admin": [self.ADMIN_UID], "launch": [self.LAUNCH_UID]},
        })
        conn = parsed["pam_data"]["resources"][0]["pam_settings"]["connection"]
        self.assertEqual(conn["administrative_credentials"], "Domain Admin")
        self.assertEqual(conn["launch_credentials"], "RDP Launch")

    def test_graph_reader_keeps_active_admin_and_launch_edges_only(self):
        from keepercommander.keeper_dag import EdgeType

        class _Edge:
            def __init__(self, edge_type, head_uid, content, active=True):
                self.edge_type = edge_type
                self.head_uid = head_uid
                self.active = active
                self._content = content

            @property
            def content_as_dict(self):
                if isinstance(self._content, Exception):
                    raise self._content
                return self._content

        class _Vertex:
            def __init__(self, uid, edges):
                self.uid = uid
                self.edges = edges

        graph = type("Graph", (), {})()
        graph.vertices = [
            _Vertex(self.ADMIN_UID, [
                _Edge(EdgeType.ACL, self.DIR_UID, {"is_admin": True}),
                _Edge(EdgeType.ACL, "other-res", {"is_admin": True}, active=False),
                _Edge(EdgeType.LINK, self.DIR_UID, {"is_admin": True}),
            ]),
            _Vertex(self.LAUNCH_UID, [
                _Edge(EdgeType.ACL, self.DIR_UID, {"is_launch_credential": True, "is_admin": True}),
            ]),
            _Vertex("broken-user", [
                _Edge(EdgeType.ACL, self.DIR_UID, RuntimeError("encrypted")),
            ]),
        ]
        found = self.cmd._extract_acl_credentials_from_graph(graph)
        self.assertEqual(found[self.DIR_UID]["admin"], [self.ADMIN_UID, self.LAUNCH_UID])
        self.assertEqual(found[self.DIR_UID]["launch"], [self.LAUNCH_UID])
        self.assertNotIn("other-res", found)

    def test_title_collision_nests_single_resource_user_under_that_resource(self):
        """Two machines each with a 'Domain Admin' must keep their own admin resolvable on import."""
        from keepercommander.commands.pam_import.base import (
            PamDirectoryObject,
            PamMachineObject,
            PamUserObject,
            find_user,
            get_admin_credential,
        )
        loaders = {"pamDirectory": PamDirectoryObject.load, "pamMachine": PamMachineObject.load}
        second_res_uid = "res-machine-2"
        second_admin_uid = "usr-second-admin"
        machine = vault.TypedRecord(version=3)
        machine.type_name = "pamMachine"
        machine.title = "Linux Box"
        machine.record_uid = second_res_uid
        machine.fields.append(_make_typed_field("pamSettings", [{"connection": {"protocol": "ssh"}}]))
        self.records[second_res_uid] = machine
        self.records[second_admin_uid] = _make_user_record(second_admin_uid, "Domain Admin", "admin2@CORP.LAB")

        parsed = self._execute(
            acl={
                self.DIR_UID: {"admin": [self.ADMIN_UID], "launch": []},
                second_res_uid: {"admin": [second_admin_uid], "launch": []},
            },
            resource_uids=[self.DIR_UID, second_res_uid],
        )

        self.assertEqual(parsed["pam_data"]["users"], [])
        by_uid = {r["uid"]: r for r in parsed["pam_data"]["resources"]}
        self.assertEqual([u["uid"] for u in by_uid[self.DIR_UID]["users"]], [self.ADMIN_UID])
        self.assertEqual([u["uid"] for u in by_uid[second_res_uid]["users"]], [second_admin_uid])

        for res in by_uid.values():
            payload = dict(res)
            payload.pop("uid", None)
            obj = loaders[res["type"]](payload)
            nested_users = [
                PamUserObject.load({k: v for k, v in user.items() if k != "uid"})
                for user in res["users"]
            ]
            admin = get_admin_credential(obj)
            self.assertEqual(admin, "Domain Admin")
            self.assertEqual(len(find_user(obj, nested_users, admin)), 1)

    def test_acl_launch_edge_wins_over_stale_pam_settings_launch_string(self):
        self.records[self.DIR_UID].get_typed_field("pamSettings").value[0]["connection"]["launch_credentials"] = "Stale Launch"
        parsed = self._execute(acl={self.DIR_UID: {"admin": [], "launch": [self.LAUNCH_UID]}})
        conn = parsed["pam_data"]["resources"][0]["pam_settings"]["connection"]
        self.assertEqual(conn["launch_credentials"], "RDP Launch")

    def test_no_connection_block_is_added_when_acl_users_cannot_be_resolved(self):
        self.records[self.DIR_UID].get_typed_field("pamSettings").value[0] = {}
        parsed = self._execute(acl={self.DIR_UID: {"admin": ["usr-missing"], "launch": []}})
        self.assertNotIn("connection", parsed["pam_data"]["resources"][0]["pam_settings"])


class TestExtractedMethods(unittest.TestCase):
    """Test helper methods for user and resource processing."""

    def setUp(self):
        from keepercommander.commands.pam_import.export import PAMProjectExportCommand
        self.cmd = PAMProjectExportCommand()
        self.params = MagicMock()
        self.params.record_cache = {uid: {} for uid in _RECORDS}

    def test_get_cached_user_caches_and_deduplicates(self):
        """_get_cached_user should cache loaded user objects."""
        from keepercommander.commands.pam_import.export import _ExportUserBook
        user_book = _ExportUserBook()
        with patch("keepercommander.commands.pam_import.export.load_pam_record",
                   side_effect=_fake_load):
            user1 = self.cmd._get_cached_user(self.params, USER1_UID, user_book)
            user1_again = self.cmd._get_cached_user(self.params, USER1_UID, user_book)
            self.assertIs(user1, user1_again)

    def test_add_top_level_user_tracks_and_skips_duplicates(self):
        """_add_top_level_user should track users and avoid duplicates."""
        from keepercommander.commands.pam_import.export import _ExportUserBook
        user_book = _ExportUserBook()
        with patch("keepercommander.commands.pam_import.export.load_pam_record",
                   side_effect=_fake_load):
            self.cmd._add_top_level_user(self.params, USER1_UID, user_book)
            self.assertIn(USER1_UID, user_book.exported_uids)
            self.assertEqual(len(user_book.top_level_users), 1)
            # Duplicate should be skipped
            result = self.cmd._add_top_level_user(self.params, USER1_UID, user_book)
            self.assertIsNone(result)
            self.assertEqual(len(user_book.top_level_users), 1)

    def test_process_linked_users_builds_mapping(self):
        """_process_linked_users should build uid->user mapping and top-level users."""
        from keepercommander.commands.pam_import.export import _ExportUserBook
        user_book = _ExportUserBook()
        with patch("keepercommander.commands.pam_import.export.load_pam_record",
                   side_effect=_fake_load):
            uid_to_user, nested = self.cmd._process_linked_users(
                self.params, [USER1_UID, USER2_UID], user_book, set()
            )
            self.assertEqual(len(uid_to_user), 2)
            self.assertEqual(nested, [])
            self.assertEqual(len(user_book.top_level_users), 2)

    def test_process_linked_users_nests_only_flagged_uids(self):
        """Users in nested_uids go under the resource; others stay top-level."""
        from keepercommander.commands.pam_import.export import _ExportUserBook
        user_book = _ExportUserBook()
        with patch("keepercommander.commands.pam_import.export.load_pam_record",
                   side_effect=_fake_load):
            uid_to_user, nested = self.cmd._process_linked_users(
                self.params, [USER1_UID, USER2_UID], user_book, {USER1_UID}
            )
            self.assertEqual(len(uid_to_user), 2)
            self.assertEqual([u["uid"] for u in nested], [USER1_UID])
            self.assertEqual([u["uid"] for u in user_book.top_level_users], [USER2_UID])

    def test_resolve_credential_name(self):
        """_resolve_credential_name should resolve UIDs and warn on missing."""
        from keepercommander.commands.pam_import.export import AclCredentialRole
        warn_fn = MagicMock()
        uid_to_user = {USER1_UID: {"title": "Admin User", "uid": USER1_UID}}
        name = self.cmd._resolve_credential_name(USER1_UID, uid_to_user, AclCredentialRole.ADMIN, warn_fn)
        self.assertEqual(name, "Admin User")
        # Test missing user warning
        warn_fn.reset_mock()
        name = self.cmd._resolve_credential_name(USER2_UID, uid_to_user, AclCredentialRole.ADMIN, warn_fn)
        self.assertIsNone(name)
        warn_fn.assert_called_once()

    def test_process_extra_users_deduplication(self):
        """_process_extra_users should add and deduplicate folder users."""
        from keepercommander.commands.pam_import.export import _ExportUserBook
        user_book = _ExportUserBook(exported_uids={USER1_UID})
        with patch("keepercommander.commands.pam_import.export.load_pam_record",
                   side_effect=_fake_load):
            self.cmd._process_extra_users(self.params, [USER1_UID, USER2_UID], user_book)
            self.assertEqual(len(user_book.top_level_users), 1)
            self.assertEqual(user_book.top_level_users[0]["uid"], USER2_UID)


class TestExportPortableUids(unittest.TestCase):
    """Default export omits source-vault record UIDs so another tenant can import the file."""

    def setUp(self):
        from keepercommander.commands.pam_import.export import PAMProjectExportCommand
        self.cmd = PAMProjectExportCommand()
        self.params = MagicMock()
        self.params.record_cache = {uid: {} for uid in _RECORDS}

    def _execute(self, include_uids=None):
        with patch("keepercommander.commands.pam_import.export.load_pam_record",
                   side_effect=_fake_load):
            with patch.object(self.cmd, "_load_dag_context",
                              return_value=(dict(_DEFAULT_ALLOWED), [], {})):
                kwargs = {"project_uid": CONFIG_UID}
                if include_uids is not None:
                    kwargs["include_uids"] = include_uids
                return json.loads(self.cmd.execute(self.params, **kwargs))

    def test_default_export_omits_record_uids(self):
        parsed = self._execute()
        for res in parsed["pam_data"]["resources"]:
            self.assertNotIn("uid", res)
            for user in res.get("users") or []:
                self.assertNotIn("uid", user)
        for user in parsed["pam_data"]["users"]:
            self.assertNotIn("uid", user)
        self.assertEqual({r["title"] for r in parsed["pam_data"]["resources"]},
                         {"Linux Server", "Postgres DB"})
        self.assertEqual({u["title"] for u in parsed["pam_data"]["users"]},
                         {"Admin User", "DB User"})

    def test_include_uids_writes_source_record_uids(self):
        parsed = self._execute(include_uids=True)
        self.assertEqual({r["uid"] for r in parsed["pam_data"]["resources"]},
                         {MACHINE_UID, DB_UID})
        self.assertEqual({u["uid"] for u in parsed["pam_data"]["users"]},
                         {USER1_UID, USER2_UID})

    def test_default_export_loads_through_import_without_uid_errors(self):
        from keepercommander.commands.pam_import.base import PamMachineObject, PamUserObject
        parsed = self._execute()
        for user in parsed["pam_data"]["users"]:
            loaded = PamUserObject.load(user)
            self.assertIsNone(loaded.uid_imported)
            self.assertEqual(loaded.title, user["title"])
        machine = next(r for r in parsed["pam_data"]["resources"] if r["type"] == "pamMachine")
        loaded = PamMachineObject.load(machine)
        self.assertIsNone(loaded.uid_imported)
        self.assertEqual(loaded.title, "Linux Server")

    def test_omit_record_uids_also_strips_nested_users(self):
        from keepercommander.commands.pam_import.export import PAMProjectExportCommand
        resources = [{"uid": "r1", "title": "box", "users": [{"uid": "u1", "title": "admin"}]}]
        users = [{"uid": "u2", "title": "shared"}]
        PAMProjectExportCommand._omit_record_uids(resources, users)
        self.assertNotIn("uid", resources[0])
        self.assertNotIn("uid", resources[0]["users"][0])
        self.assertNotIn("uid", users[0])

    def test_untitled_user_does_not_leak_uid_in_credential_refs_without_include_uids(self):
        from keepercommander.commands.pam_import.export import AclCredentialRole
        user_blank = _make_user_record(USER1_UID, "   ", "   ")
        user_login_only = _make_user_record(USER2_UID, "   ", "fallback-login")
        machine = _make_resource_record(MACHINE_UID, "Server", "pamMachine", user_uids=[USER1_UID, USER2_UID])
        records = {CONFIG_UID: _make_config_record(CONFIG_UID, resource_uids=[MACHINE_UID]),
                   MACHINE_UID: machine, USER1_UID: user_blank, USER2_UID: user_login_only}
        acl = {MACHINE_UID: {"admin": [USER1_UID], "launch": [USER1_UID]}}

        with patch("keepercommander.commands.pam_import.export.load_pam_record",
                   side_effect=lambda _p, uid: records.get(uid)), \
                patch.object(self.cmd, "_load_dag_context",
                             return_value=(dict(_DEFAULT_ALLOWED), [], acl)), \
                patch("keepercommander.commands.pam_import.export.logging.warning") as mock_warn:
            parsed = json.loads(self.cmd.execute(self.params, project_uid=CONFIG_UID))

        conn = parsed["pam_data"]["resources"][0]["pam_settings"]["connection"]
        self.assertEqual(conn.get("administrative_credentials"), "fallback-login")
        self.assertNotIn("launch_credentials", conn)
        self.assertNotIn(USER1_UID, json.dumps(parsed))
        self.assertTrue(any("could not resolve" in str(c) for c in mock_warn.call_args_list))

        # With include_uids=True the legacy UID fallback is preserved.
        self.cmd._include_uids = True
        self.assertEqual(self.cmd._get_user_ref_name({"uid": USER1_UID, "title": "  ", "login": ""}), USER1_UID)
        self.assertEqual(
            self.cmd._resolve_credential_name(USER1_UID, {USER1_UID: {"uid": USER1_UID, "title": "", "login": ""}},
                                              AclCredentialRole.ADMIN, lambda *_: None),
            USER1_UID,
        )

    def test_default_export_warns_on_duplicate_nested_titles(self):
        m1_uid, m2_uid = "M" * 22, "N" * 22
        u1_uid, u2_uid = "A" * 22, "B" * 22
        records = {
            CONFIG_UID: _make_config_record(CONFIG_UID, resource_uids=[m1_uid, m2_uid]),
            m1_uid: _make_resource_record(m1_uid, "Box 1", "pamMachine", user_uids=[u1_uid]),
            m2_uid: _make_resource_record(m2_uid, "Box 2", "pamMachine", user_uids=[u2_uid]),
            u1_uid: _make_user_record(u1_uid, "admin", "root1"),
            u2_uid: _make_user_record(u2_uid, " Admin ", "root2"),
        }
        with patch("keepercommander.commands.pam_import.export.load_pam_record",
                   side_effect=lambda _p, uid: records.get(uid)), \
                patch.object(self.cmd, "_load_dag_context",
                             return_value=(dict(_DEFAULT_ALLOWED), [], {})), \
                patch("keepercommander.commands.pam_import.export.logging.warning") as mock_warn:
            self.cmd.execute(self.params, project_uid=CONFIG_UID)
            self.assertTrue(any("duplicate title" in str(c) for c in mock_warn.call_args_list))

            mock_warn.reset_mock()
            self.cmd.execute(self.params, project_uid=CONFIG_UID, include_uids=True)
            self.assertFalse(any("duplicate title" in str(c) for c in mock_warn.call_args_list))

    def test_default_export_warns_on_workflow_team_approvers_without_stripping(self):
        wf = {"approvers": [{"principal": {"type": "team", "team_uid_base64url": "T" * 22}, "escalation": False}]}
        with patch("keepercommander.commands.pam_import.export.load_pam_record", side_effect=_fake_load), \
                patch.object(self.cmd, "_load_dag_context", return_value=(dict(_DEFAULT_ALLOWED), [], {})), \
                patch.object(self.cmd, "_workflow_for", return_value=wf), \
                patch("keepercommander.commands.pam_import.export.logging.warning") as mock_warn:
            parsed = json.loads(self.cmd.execute(self.params, project_uid=CONFIG_UID))
            self.assertTrue(any("team_uid_base64url" in str(c) for c in mock_warn.call_args_list))
            for res in parsed["pam_data"]["resources"]:
                self.assertEqual(res["pam_settings"]["options"]["workflow"], wf)

            mock_warn.reset_mock()
            self.cmd.execute(self.params, project_uid=CONFIG_UID, include_uids=True)
            self.assertFalse(any("team_uid_base64url" in str(c) for c in mock_warn.call_args_list))

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW") and hasattr(os, "symlink"), "requires POSIX symlinks")
    def test_output_refuses_symlink_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            victim = os.path.join(tmp, "victim.txt")
            link = os.path.join(tmp, "export.json")
            with open(victim, "w", encoding="utf-8") as fh:
                fh.write("keep-me")
            os.symlink(victim, link)
            with patch("keepercommander.commands.pam_import.export.load_pam_record", side_effect=_fake_load), \
                    patch.object(self.cmd, "_load_dag_context", return_value=(dict(_DEFAULT_ALLOWED), [], {})), \
                    patch("keepercommander.commands.pam_import.export.logging.warning") as mock_warn:
                self.cmd.execute(self.params, project_uid=CONFIG_UID, output=link)
            self.assertTrue(any("Failed to write export file" in str(c) for c in mock_warn.call_args_list))
            with open(victim, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "keep-me")

    @unittest.skipUnless(os.path.exists("/dev/null") and hasattr(os, "fchmod"), "requires POSIX /dev/null")
    def test_output_skips_fchmod_and_ftruncate_on_non_regular_file(self):
        with patch("keepercommander.commands.pam_import.export.load_pam_record", side_effect=_fake_load), \
                patch.object(self.cmd, "_load_dag_context", return_value=(dict(_DEFAULT_ALLOWED), [], {})), \
                patch("keepercommander.commands.pam_import.export.os.fchmod") as mock_fchmod, \
                patch("keepercommander.commands.pam_import.export.os.ftruncate") as mock_ftruncate:
            self.cmd.execute(self.params, project_uid=CONFIG_UID, output="/dev/null")
        mock_fchmod.assert_not_called()
        mock_ftruncate.assert_not_called()

    def test_unresolved_launch_acl_does_not_fall_back_to_stale_pam_settings(self):
        user_blank = _make_user_record(USER1_UID, "   ", "   ")
        machine = _make_resource_record(MACHINE_UID, "Server", "pamMachine")
        machine.get_typed_field("pamSettings").value[0]["connection"]["launch_credentials"] = "Stale Launch"
        records = {CONFIG_UID: _make_config_record(CONFIG_UID, resource_uids=[MACHINE_UID]),
                   MACHINE_UID: machine, USER1_UID: user_blank}
        acl = {MACHINE_UID: {"admin": [], "launch": [USER1_UID]}}

        with patch("keepercommander.commands.pam_import.export.load_pam_record",
                   side_effect=lambda _p, uid: records.get(uid)), \
                patch.object(self.cmd, "_load_dag_context",
                             return_value=(dict(_DEFAULT_ALLOWED), [], acl)), \
                patch("keepercommander.commands.pam_import.export.logging.warning") as mock_warn:
            parsed = json.loads(self.cmd.execute(self.params, project_uid=CONFIG_UID))

        conn = parsed["pam_data"]["resources"][0]["pam_settings"]["connection"]
        self.assertNotIn("launch_credentials", conn)
        self.assertTrue(any("could not resolve launch credential" in str(c) for c in mock_warn.call_args_list))

    def test_duplicate_title_warning_covers_autogenerated_titles_and_escapes_control_chars(self):
        u1_uid, u2_uid = "A" * 22, "B" * 22
        m1_uid = "M" * 22
        records = {
            CONFIG_UID: _make_config_record(CONFIG_UID, resource_uids=[m1_uid]),
            m1_uid: _make_resource_record(m1_uid, "Box\nFAKE\x1b[31m", "pamMachine", user_uids=[u1_uid, u2_uid]),
            u1_uid: _make_user_record(u1_uid, "", "admin"),
            u2_uid: _make_user_record(u2_uid, "PAM User - admin", "other"),
        }
        wf = {"approvers": [{"principal": {"type": "team", "team_uid_base64url": "T" * 22}, "escalation": False}]}
        with patch("keepercommander.commands.pam_import.export.load_pam_record",
                   side_effect=lambda _p, uid: records.get(uid)), \
                patch.object(self.cmd, "_load_dag_context", return_value=(dict(_DEFAULT_ALLOWED), [], {})), \
                patch.object(self.cmd, "_workflow_for", return_value=wf), \
                patch("keepercommander.commands.pam_import.export.logging.warning") as mock_warn:
            self.cmd.execute(self.params, project_uid=CONFIG_UID)
        warnings = [c.args[0] for c in mock_warn.call_args_list]
        self.assertTrue(any("PAM User - admin" in w for w in warnings))
        self.assertTrue(any("Box\\nFAKE\\x1b[31m" in w for w in warnings))

        dups = self.cmd._find_duplicate_titles(
            [
                {"type": "pamRemoteBrowser", "title": "", "url": "https://App.Example.com/login"},
                {"type": "pamRemoteBrowser", "title": "PAM RBI - app.example.com"},
                {"type": "pamCloudResource", "title": "", "url": "https://console.example.com/path"},
                {"type": "pamCloudResource", "title": "PAM Cloud - console.example.com"},
            ],
            [],
        )
        self.assertEqual(dups, ["PAM RBI - app.example.com", "PAM Cloud - console.example.com"])

    @unittest.skipUnless(hasattr(os, "mkfifo") and hasattr(os, "O_NONBLOCK"), "requires POSIX FIFO")
    def test_output_refuses_fifo_without_blocking(self):
        with tempfile.TemporaryDirectory() as tmp:
            fifo = os.path.join(tmp, "pipe.json")
            os.mkfifo(fifo, 0o600)
            with patch("keepercommander.commands.pam_import.export.load_pam_record", side_effect=_fake_load), \
                    patch.object(self.cmd, "_load_dag_context", return_value=(dict(_DEFAULT_ALLOWED), [], {})), \
                    patch("keepercommander.commands.pam_import.export.logging.warning") as mock_warn:
                self.cmd.execute(self.params, project_uid=CONFIG_UID, output=fifo)
            self.assertTrue(any("Failed to write export file" in str(c) for c in mock_warn.call_args_list))


if __name__ == "__main__":
    unittest.main()
