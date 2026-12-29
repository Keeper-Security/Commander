"""KC-1571 review item 13: an aborted `pam project import` does not print the success output.

`process_data` returns False when the import was aborted (engine failure, duplicate uids); `_execute` then prints no
`access_token` / "Follow the official documentation" and says how to add the missing records.
"""
import json
import sys
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(__file__))

from keepercommander.commands.pam_import import edit
from keepercommander.commands.pam_import.edit import PAMProjectImportCommand

DATA = {'project': 'P1', 'pam_data': {'resources': [{'type': 'pamMachine', 'title': 'M1', 'host': 'h'}]}}


def run_import(process_data_result, dry_run=False):
    cmd = PAMProjectImportCommand()
    params = MagicMock(service_mode=False)
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, 'p.json')
        with open(path, 'w', encoding='utf-8') as fh:
            json.dump(DATA, fh)
        with patch.object(edit.api, 'sync_down'), \
                patch.object(cmd, 'process_folders', return_value={'resources_folder_uid': 'R', 'users_folder_uid': 'U'}), \
                patch.object(cmd, 'process_ksm_app', return_value={}), \
                patch.object(cmd, 'process_gateway', return_value={'gateway_token': 'SECRET-TOKEN', 'gateway_uid': 'G'}), \
                patch.object(cmd, 'process_pam_config', return_value={'pam_config_uid': 'CFGUID'}), \
                patch.object(cmd, 'process_data', return_value=process_data_result), \
                patch('builtins.print') as printed:
            cmd.execute(params, file_name=path, project_name='', dry_run=dry_run)
    return ' '.join(str(c.args[0]) for c in printed.call_args_list if c.args)


class TestAbortedImportOutput(unittest.TestCase):
    def test_success_prints_the_access_token(self):
        out = run_import(True)
        self.assertIn('SECRET-TOKEN', out)
        self.assertIn('Follow the official Keeper documentation', out)

    def test_an_abort_prints_no_token_and_says_how_to_continue(self):
        out = run_import(False)
        self.assertNotIn('SECRET-TOKEN', out)
        self.assertNotIn('Follow the official Keeper documentation', out)
        self.assertIn('Import aborted', out)
        self.assertIn('pam project extend --config=CFGUID', out)

    def test_a_dry_run_is_not_an_abort(self):
        out = run_import(True, dry_run=True)
        self.assertIn('[DRY RUN COMPLETE]', out)
        self.assertNotIn('Import aborted', out)


class TestProcessDataReturnsStatus(unittest.TestCase):
    def test_a_failing_engine_returns_false(self):
        from test_pam_import_dedup import _minimal_project
        project = _minimal_project([{'type': 'pamMachine', 'title': 'M', 'host': 'h'}])
        project['options'] = {'dry_run': False}
        params = MagicMock()
        params.record_cache, params.shared_folder_cache, params.folder_cache = {}, {}, {}
        engine = MagicMock()
        engine.run.return_value = False
        with patch.object(edit, 'BatchPamImportEngine', return_value=engine), \
                patch.object(edit, 'validate_workflow_principals'), patch('builtins.print'):
            self.assertIs(PAMProjectImportCommand().process_data(params, project), False)

    def test_a_dry_run_returns_true(self):
        from test_pam_import_dedup import _minimal_project
        project = _minimal_project([{'type': 'pamMachine', 'title': 'M', 'host': 'h'}])
        project['options'] = {'dry_run': True}
        params = MagicMock()
        params.record_cache, params.shared_folder_cache, params.folder_cache = {}, {}, {}
        engine = MagicMock()
        engine.simulate.return_value = {}
        with patch.object(edit, 'BatchPamImportEngine', return_value=engine), \
                patch.object(edit, 'validate_workflow_principals'), \
                patch.object(PAMProjectImportCommand, '_print_dry_run_records'), \
                patch.object(edit, 'print_dry_run_plan'), patch('builtins.print'):
            self.assertIs(PAMProjectImportCommand().process_data(params, project), True)


if __name__ == '__main__':
    unittest.main()
