"""KC-1571 review item 6: `import --nsf` shares the NSF subfolders made for `folder_path` to the KSM application.

NSF shares are not recursive: process_ksm_app grants only the folders that exist when it runs, so a subfolder created
afterwards (Resources/Linux) was invisible to the Gateway and KSM until it was granted too.
"""
import logging
import unittest
from unittest.mock import MagicMock, patch

from keepercommander.commands.pam_import.edit import PAMProjectImportCommand

EDIT = 'keepercommander.commands.pam_import.edit.'
GRANT = 'keepercommander.commands.pam_import.nsf_helpers.grant_nsf_folders_to_ksm_app'
APP = 'APPAPPAPPAPPAPPAPPAPPA'

PAM_DATA = {
    'resources': [{'title': 'm1', 'folder_path': 'Proj - Resources/Linux',
                   'users': [{'title': 'u1', 'folder_path': 'Proj - Users/Admins'}]},
                  {'title': 'm2', 'folder_path': 'Proj - Resources/Linux'}],     # same path twice: one folder
    'users': [],
}


def project(dry_run=False, use_nsf=True, app_uid=APP):
    return {
        'options': {'dry_run': dry_run, 'use_nsf': use_nsf},
        'ksm_app': {'app_uid': app_uid},
        'folders': {'resources_folder': 'Proj - Resources', 'resources_folder_uid': 'RES',
                    'users_folder': 'Proj - Users', 'users_folder_uid': 'USR', 'safe_folder_map': {}},
    }


class Run:
    """_materialize_folder_paths with every server call replaced."""

    def __init__(self, proj, nsf=True, child=None, granted=None):
        self.cmd = PAMProjectImportCommand()
        self.cmd.create_subfolder = MagicMock(side_effect=['NEW_LINUX', 'NEW_ADMINS'])
        self.cmd._find_child_folder = MagicMock(return_value=child)
        self.order = []
        self.sync = MagicMock(side_effect=lambda *a, **k: self.order.append('sync'))
        self.grant = MagicMock(side_effect=lambda params, app, uids, editable=True: (
            self.order.append('grant') or (list(uids) if granted is None else granted)))
        with patch(EDIT + 'sync_down_after_batch', self.sync), \
                patch(EDIT + 'is_nested_share_folder', return_value=nsf), \
                patch(GRANT, self.grant):
            self.path_map = self.cmd._materialize_folder_paths(MagicMock(), proj, PAM_DATA)


class TestNewNsfSubfoldersAreGranted(unittest.TestCase):
    def test_every_new_nsf_subfolder_is_granted_once_after_the_sync(self):
        run = Run(project())
        self.assertEqual(run.cmd.create_subfolder.call_count, 2)
        run.grant.assert_called_once()
        args = run.grant.call_args
        self.assertEqual(args.args[1], APP)
        self.assertEqual(args.args[2], ['NEW_LINUX', 'NEW_ADMINS'])
        self.assertTrue(args.kwargs.get('editable', True))
        self.assertEqual(run.order, ['sync', 'grant'])       # the keys must be in the cache before the grant
        self.assertEqual(run.path_map['Proj - Resources/Linux'], 'NEW_LINUX')

    def test_a_classic_import_grants_nothing(self):
        run = Run(project(use_nsf=False), nsf=False)
        run.grant.assert_not_called()

    def test_a_dry_run_grants_nothing(self):
        with patch(EDIT + 'api.generate_record_uid', side_effect=['D1', 'D2']):
            run = Run(project(dry_run=True))
        run.grant.assert_not_called()
        run.cmd.create_subfolder.assert_not_called()

    def test_a_folder_that_already_exists_is_not_granted(self):
        child = MagicMock()
        child.uid = 'OLD_FOLDER'
        run = Run(project(), child=child)
        run.cmd.create_subfolder.assert_not_called()
        run.grant.assert_not_called()
        self.assertEqual(run.path_map['Proj - Resources/Linux'], 'OLD_FOLDER')

    def test_no_new_folder_means_no_grant(self):
        proj = project()
        proj['folders']['safe_folder_map'] = {'Proj - Resources/Linux': 'S1', 'Proj - Users/Admins': 'S2'}
        run = Run(proj)
        run.grant.assert_not_called()

    def test_a_missing_application_is_a_warning_not_a_crash(self):
        with self.assertLogs(level=logging.WARNING) as logs:
            run = Run(project(app_uid=''))
        run.grant.assert_not_called()
        self.assertTrue(any('KSM Application UID unavailable' in line for line in logs.output))

    def test_a_partial_grant_is_reported_with_the_fix_command(self):
        with self.assertLogs(level=logging.WARNING) as logs:
            Run(project(), granted=['NEW_LINUX'])
        text = '\n'.join(logs.output)
        self.assertIn('1 of 2 new Nested Share Folder(s) could not be registered', text)
        self.assertIn('secrets-manager share add --app ' + APP, text)

    def test_a_full_grant_is_silent(self):
        with self.assertNoLogs(level=logging.WARNING):
            Run(project())


if __name__ == '__main__':
    unittest.main()
