"""KC-1571 review item 12: `pam project extend` creates folders only after the whole input validated.

Before: `process_folders` created the new folders (and shared Nested Share Folders to the KSM app) before `map_records`
and `autodetect_folders` could fail, and the abort path then printed "No changes made to vault".
"""
import copy
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(__file__))

from keepercommander import vault
from keepercommander.commands.pam_import import extend
from keepercommander.commands.pam_import.extend import PAMProjectExtendCommand
from keepercommander.proto import pam_pb2

PAM_DATA = {'pam_data': {'users': [{'type': 'pamUser', 'title': 'Admin', 'login': 'admin',
                                    'folder_path': 'Proj - Users/Admins'}]}}
SHARED = [{'uid': 'users_sf', 'name': 'Proj - Users', 'folder_tree': {}},
          {'uid': 'res_sf', 'name': 'Proj - Resources', 'folder_tree': {}}]


def run_extend(dry_run=False, map_errors=0, new_records=1, autodetect_errors=0, workflow_error=None):
    """Run `_execute` with the vault collaborators replaced; returns the mocks of the steps that write."""
    cmd = PAMProjectExtendCommand()
    cfg = vault.TypedRecord(version=6)
    cfg.record_uid = 'cfguid'
    controller = pam_pb2.PAMController()
    controller.controllerUid = b'c' * 16
    controller.controllerName = 'gw'
    gateway = MagicMock(controllerUid=b'c' * 16, applicationUid=b'a' * 16)
    app = MagicMock(spec=vault.ApplicationRecord)
    app.version = 5
    app.title = 'app'

    def process_folders(_params, project):
        project['folders'] = {
            'path_to_folder_uid': {'Proj - Users/Admins': 'NEWUID'}, 'new_nodes': [('Proj - Users/Admins', 'Proj - Users', 'Admins', {'uid': 'NEWUID'})],
            'folder_stats_x': 0, 'folder_stats_y': 1}
        return project['folders']

    def map_records(_params, project):
        project['error_count'] = project.get('error_count', 0) + map_errors
        project['new_record_count'] = new_records
        project['mapped_resources'], project['mapped_users'] = [], []

    def autodetect(_params, project):
        project['error_count'] = project.get('error_count', 0) + autodetect_errors

    scope = MagicMock()
    scope.nsf_warnings.return_value = []
    scope.readonly_warnings.return_value = []
    cmd.create_subfolder = MagicMock(return_value='NEWUID')
    cmd.create_new_folders = MagicMock()
    cmd.process_data = MagicMock()
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, 'data.json')
        with open(path, 'w', encoding='utf-8') as fh:
            json.dump(PAM_DATA, fh)
        with patch.object(extend.api, 'sync_down'), patch.object(extend, 'find_pam_configuration', return_value=cfg), \
                patch.object(extend, 'configuration_controller_get', return_value=controller), \
                patch.object(extend.gateway_helper, 'get_all_gateways', return_value=[gateway]), \
                patch.object(extend.vault.KeeperRecord, 'load', return_value=app), \
                patch.object(cmd, 'get_app_shared_folders', return_value=copy.deepcopy(SHARED)), \
                patch.object(extend, 'build_tree_recursive', return_value={}), \
                patch.object(cmd, '_get_ksm_scope', return_value=scope), \
                patch.object(cmd, 'process_folders', side_effect=process_folders), \
                patch.object(cmd, 'map_records', side_effect=map_records), \
                patch.object(cmd, 'autodetect_folders', side_effect=autodetect), \
                patch.object(extend, 'validate_workflow_principals',
                             side_effect=workflow_error) as workflow, \
                patch.object(extend, 'BatchPamImportEngine'), patch.object(extend, 'print_dry_run_plan'), \
                patch('builtins.print') as printed:
            try:
                cmd.execute(MagicMock(service_mode=False), file_name=path, config='cfg', dry_run=dry_run)
            except Exception as err:   # pylint: disable=broad-except
                cmd.raised = err
    cmd.printed = ' '.join(str(c.args[0]) for c in printed.call_args_list if c.args)
    cmd.workflow = workflow
    return cmd


class TestFoldersAreCreatedLast(unittest.TestCase):
    def test_a_run_that_validates_creates_the_folders_before_the_records(self):
        cmd = run_extend()
        cmd.create_new_folders.assert_called_once()
        cmd.process_data.assert_called_once()

    def test_a_mapping_error_creates_nothing(self):
        cmd = run_extend(map_errors=2)
        cmd.create_new_folders.assert_not_called()
        cmd.process_data.assert_not_called()
        self.assertIn('2 errors; aborting. No changes made to vault.', cmd.printed)

    def test_an_autodetect_error_creates_nothing(self):
        # autodetect runs only when mapping was clean; its failure must not leave created folders behind either
        cmd = run_extend(autodetect_errors=1)
        cmd.create_new_folders.assert_not_called()
        self.assertIn('1 errors; aborting', cmd.printed)

    def test_nothing_new_to_add_creates_no_folders(self):
        cmd = run_extend(new_records=0)
        cmd.create_new_folders.assert_not_called()
        self.assertIn('Nothing to update', cmd.printed)

    def test_a_bad_workflow_team_creates_no_folders(self):
        from keepercommander.error import CommandError
        cmd = run_extend(workflow_error=CommandError('', 'unknown team'))
        cmd.create_new_folders.assert_not_called()
        self.assertIsInstance(getattr(cmd, 'raised', None), CommandError)

    def test_a_dry_run_creates_nothing(self):
        cmd = run_extend(dry_run=True)
        cmd.create_new_folders.assert_not_called()
        cmd.process_data.assert_not_called()


class TestProcessFoldersOnlyPlans(unittest.TestCase):
    def test_process_folders_creates_nothing_but_plans_the_uids(self):
        cmd = PAMProjectExtendCommand()
        cmd.create_subfolder = MagicMock()
        project = {'data': {'pam_data': PAM_DATA['pam_data']}, 'options': {'dry_run': False}, 'ksm_app_uid': 'app',
                   'ksm_shared_folders': copy.deepcopy(SHARED), 'folders': {}, 'error_count': 0}
        with patch.object(extend.api, 'sync_down') as sync, patch('builtins.print') as printed:
            folders = cmd.process_folders(MagicMock(), project)
        cmd.create_subfolder.assert_not_called()
        sync.assert_not_called()
        planned = folders['path_to_folder_uid']['Proj - Users/Admins']
        self.assertTrue(planned)                                         # known before the folder exists
        self.assertEqual([n[0] for n in folders['new_nodes']], ['Proj - Users/Admins'])
        self.assertFalse(any('new folders created' in str(c.args[0]) for c in printed.call_args_list if c.args))

    def test_create_new_folders_creates_with_the_planned_uid(self):
        cmd = PAMProjectExtendCommand()
        cmd.create_subfolder = MagicMock(side_effect=lambda _p, _n, _parent, folder_uid=None: folder_uid)
        project = {'data': {'pam_data': PAM_DATA['pam_data']}, 'options': {'dry_run': False}, 'ksm_app_uid': 'app',
                   'ksm_shared_folders': copy.deepcopy(SHARED), 'folders': {}, 'error_count': 0}
        with patch.object(extend.api, 'sync_down'), patch.object(extend, 'is_nested_share_folder', return_value=False), \
                patch('builtins.print') as printed:
            folders = cmd.process_folders(MagicMock(), project)
            planned = folders['path_to_folder_uid']['Proj - Users/Admins']
            cmd.create_new_folders(MagicMock(), project)
        cmd.create_subfolder.assert_called_once()
        self.assertEqual(cmd.create_subfolder.call_args.kwargs['folder_uid'], planned)
        self.assertEqual(folders['path_to_folder_uid']['Proj - Users/Admins'], planned)
        self.assertTrue(any('1 new folders created' in str(c.args[0]) for c in printed.call_args_list if c.args))


if __name__ == '__main__':
    unittest.main()
