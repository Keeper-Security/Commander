"""A folder_path under a planned project folder is not reported as unknown in a dry run (the folder is created later)."""
import logging
import unittest
from unittest.mock import MagicMock

from keepercommander.commands.pam_import.edit import PAMProjectImportCommand


def project(dry_run, users_uid=''):
    return {'options': {'dry_run': dry_run},
            'folders': {'users_folder': 'FinalV01 - Users', 'users_folder_uid': users_uid,
                        'resources_folder': 'FinalV01 - Resources', 'resources_folder_uid': ''}}


PAM_DATA = {'resources': [], 'users': [{'title': 'usr a', 'folder_path': 'FinalV01 - Users/Team A'}]}


class TestDryRunFolderPaths(unittest.TestCase):
    def run_it(self, proj):
        params = MagicMock()
        params.folder_cache = {}
        params.nested_share_folders = {}
        with self.assertLogs(level='DEBUG') as logs:
            logging.getLogger().debug('keep assertLogs happy')
            path_map = PAMProjectImportCommand()._materialize_folder_paths(params, proj, PAM_DATA)
        return path_map, [line for line in logs.output if 'not found among project folders' in line]

    def test_the_planned_root_is_known_in_a_dry_run(self):
        path_map, warnings = self.run_it(project(True))
        self.assertEqual(warnings, [])
        self.assertIn('FinalV01 - Users/Team A', path_map)

    def test_a_real_run_without_the_folder_still_warns(self):
        _, warnings = self.run_it(project(False))
        self.assertEqual(len(warnings), 1)
        self.assertIn('"usr a"', warnings[0])


if __name__ == '__main__':
    unittest.main()
