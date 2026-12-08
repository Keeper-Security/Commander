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

import copy
import json
import logging
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from keepercommander.commands.pam_import import service_files as sf
from keepercommander.commands.pam_import import update_plan as up
from keepercommander.commands.pam_import.import_items import ImportItem
from keepercommander.service.util.request_validation import RequestValidator


def _json():
    return {
        'pam_configuration': {'title': 'C', 'scripts': [{'file': '/etc/cfg.sh'}]},
        'pam_data': {
            'resources': [
                {'title': 'M1', 'attachments': [{'file': '/etc/passwd', 'title': 'p'}, {'title': 'no file'}],
                 'users': [{'title': 'U1', 'rotation_settings': {}, 'scripts': [{'file': 'a.ps1'}]}]},
                {'title': 'M2', 'attachments': ['/etc/shadow', '  ']},
                {'title': 'M3'},
            ],
            'users': [{'title': 'U2', 'Attachments': ['x.txt']}],
        },
    }


class TestStripFiles(unittest.TestCase):

    def test_removes_every_file_entry_at_any_depth_and_counts_them(self):
        data = _json()
        self.assertEqual(sf.strip_files(data), 5)       # cfg.sh, passwd, a.ps1, shadow, x.txt
        text = repr(data)
        for gone in ('/etc/cfg.sh', '/etc/passwd', 'a.ps1', '/etc/shadow', 'x.txt'):
            self.assertNotIn(gone, text)

    def test_keeps_everything_that_is_not_a_file(self):
        data = _json()
        sf.strip_files(data)
        res = data['pam_data']['resources']
        self.assertEqual([r['title'] for r in res], ['M1', 'M2', 'M3'])
        self.assertEqual(res[0]['attachments'], [{'title': 'no file'}])      # an entry without a file stays
        self.assertEqual(res[0]['users'][0]['scripts'], [])
        self.assertEqual(res[1]['attachments'], ['  '])                      # blank string is not a file
        self.assertNotIn('attachments', res[2])
        self.assertEqual(data['pam_data']['users'][0]['Attachments'], [])    # the key is matched without case

    def test_nothing_to_remove(self):
        data = {'pam_data': {'resources': [{'title': 'M', 'attachments': [], 'scripts': []}]}}
        before = copy.deepcopy(data)
        self.assertEqual(sf.strip_files(data), 0)
        self.assertEqual(data, before)

    def test_handles_non_dict_input(self):
        self.assertEqual(sf.strip_files(None), 0)
        self.assertEqual(sf.strip_files('text'), 0)
        self.assertEqual(sf.strip_files([{'attachments': ['f']}]), 1)


class TestSameRuleAsTheApiLayer(unittest.TestCase):
    """The API layer refuses a FILEDATA request that names a file; the commands drop the same entries. Both must
    agree on what a file entry is, or a request could pass the one and still reach a file read."""

    CASES = [
        {'resources': [{'attachments': [{'file': '/x'}]}]},
        {'resources': [{'attachments': ['/x']}]},
        {'resources': [{'scripts': [{'file': 'a.sh'}]}]},
        {'resources': [{'users': [{'scripts': [{'file': 'a.sh'}]}]}]},
        {'users': [{'ATTACHMENTS': ['/x']}]},
        {'resources': [{'attachments': [{'title': 'no file'}]}]},
        {'resources': [{'attachments': [{'file': '   '}]}]},
        {'resources': [{'attachments': ['']}]},
        {'resources': [{'attachments': []}]},
        {'resources': [{'attachments': '/x'}]},
        {'resources': [{'title': 'plain'}]},
    ]

    def test_api_rejects_exactly_what_the_commands_strip(self):
        for pam_data in self.CASES:
            with self.subTest(pam_data=pam_data):
                request = {'filedata': {'pam_data': copy.deepcopy(pam_data)}}
                api_refuses = RequestValidator.validate_pam_filedata_paths(
                    request, 'pam project update -c CFG -f FILEDATA') is not None
                stripped = sf.strip_files(copy.deepcopy(pam_data))
                self.assertEqual(api_refuses, stripped > 0)


class TestSkipInServiceMode(unittest.TestCase):

    def test_outside_service_mode_nothing_is_touched(self):
        data = _json()
        before = copy.deepcopy(data)
        self.assertEqual(sf.skip_files_in_service_mode(SimpleNamespace(service_mode=False), data), 0)
        self.assertEqual(sf.skip_files_in_service_mode(SimpleNamespace(), data), 0)
        self.assertEqual(data, before)

    def test_in_service_mode_files_are_dropped_with_one_warning(self):
        data = _json()
        with self.assertLogs(level=logging.WARNING) as logs:
            removed = sf.skip_files_in_service_mode(SimpleNamespace(service_mode=True), data)
        self.assertEqual(removed, 5)
        self.assertEqual(len(logs.output), 1)
        self.assertIn('attachments and script files are disabled in Service Mode - skipped 5 file(s)', logs.output[0])
        self.assertEqual(sf.strip_files(data), 0)

    def test_no_warning_when_the_json_names_no_file(self):
        data = {'pam_data': {'resources': [{'title': 'M'}]}}
        with self.assertNoLogs(level=logging.WARNING):
            self.assertEqual(sf.skip_files_in_service_mode(SimpleNamespace(service_mode=True), data), 0)


class TestImportAndExtendDropTheFiles(unittest.TestCase):
    """KC-1571 review item (tests): `skip_files_in_service_mode` is really called by `import` and `extend`, before the
    JSON is used (a spy on the first pre-flight, which receives the pam_data the command works with)."""
    DATA = {'project': 'P1', 'pam_data': {'resources': [
        {'type': 'pamMachine', 'title': 'M1', 'host': 'h', 'attachments': [{'file': '/etc/passwd', 'title': 'p'}],
         'scripts': ['/etc/shadow']}]}}

    @staticmethod
    def _spy(seen):
        def preflight(pam_data, *_args, **_kwargs):
            seen.append(json.dumps(pam_data))
            return False                                          # stop the command right after the pre-flight
        return preflight

    def _write(self, tmp):
        path = os.path.join(tmp, 'in.json')
        with open(path, 'w', encoding='utf-8') as fh:
            json.dump(self.DATA, fh)
        return path

    def _run_import(self, service_mode):
        from keepercommander.commands.pam_import import edit
        seen = []
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(edit, 'preflight_port_forward', side_effect=self._spy(seen)), \
                mock.patch('builtins.print'), self.assertLogs(level='WARNING') as logs:
            logging.warning('placeholder')                       # assertLogs needs at least one record
            edit.PAMProjectImportCommand().run_import(SimpleNamespace(service_mode=service_mode),
                                                    file_name=self._write(tmp), project_name='P1')
        return seen, logs.output

    def _run_extend(self, service_mode):
        from keepercommander import vault
        from keepercommander.commands.pam_import import extend
        seen = []
        cfg = vault.TypedRecord(version=6)
        cfg.record_uid = 'cfguid'
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(extend.api, 'sync_down'), \
                mock.patch.object(extend, 'find_pam_configuration', return_value=cfg), \
                mock.patch.object(extend, 'preflight_port_forward', side_effect=self._spy(seen)), \
                mock.patch('builtins.print'), self.assertLogs(level='WARNING') as logs:
            logging.warning('placeholder')
            extend.PAMProjectExtendCommand()._execute(SimpleNamespace(service_mode=service_mode),
                                                      file_name=self._write(tmp), config='cfg')
        return seen, logs.output

    def test_import_drops_the_files_in_service_mode_and_warns_once(self):
        seen, logs = self._run_import(True)
        self.assertEqual(len(seen), 1)
        self.assertNotIn('/etc/passwd', seen[0])
        self.assertNotIn('/etc/shadow', seen[0])
        self.assertEqual(len([m for m in logs if 'disabled in Service Mode' in m]), 1)

    def test_import_keeps_the_files_outside_service_mode(self):
        seen, logs = self._run_import(False)
        self.assertIn('/etc/passwd', seen[0])
        self.assertFalse([m for m in logs if 'Service Mode' in m])

    def test_extend_drops_the_files_in_service_mode_and_warns_once(self):
        seen, logs = self._run_extend(True)
        self.assertEqual(len(seen), 1)
        self.assertNotIn('/etc/passwd', seen[0])
        self.assertNotIn('/etc/shadow', seen[0])
        self.assertEqual(len([m for m in logs if 'disabled in Service Mode' in m]), 1)

    def test_extend_keeps_the_files_outside_service_mode(self):
        seen, logs = self._run_extend(False)
        self.assertIn('/etc/passwd', seen[0])
        self.assertFalse([m for m in logs if 'Service Mode' in m])


class TestSampleDataInServiceMode(unittest.TestCase):
    """KC-1571 review item 2: sample data writes docker-compose.yaml / docker-seccomp.json to the host."""

    class _Reached(Exception):
        pass

    def _run(self, params, **kwargs):
        from keepercommander.commands.pam_import import edit
        cmd = edit.PAMProjectImportCommand()
        with mock.patch.object(edit.api, 'sync_down', side_effect=self._Reached) as sync,                 mock.patch.object(edit.PAMProjectImportCommand, 'generate_sample_data') as gen:
            try:
                cmd.run_import(params, **kwargs)
                reached = False
            except self._Reached:
                reached = True
        return reached, sync, gen

    def test_sample_data_flag_is_refused_before_anything_is_created(self):
        with self.assertLogs(level=logging.ERROR) as logs:
            reached, sync, gen = self._run(SimpleNamespace(service_mode=True), sample_data=True)
        self.assertFalse(reached)
        sync.assert_not_called()
        gen.assert_not_called()
        self.assertIn('not available in Service Mode', logs.output[0])

    def test_sample_data_flag_with_dry_run_is_refused_too(self):
        with self.assertLogs(level=logging.ERROR):
            reached, _sync, gen = self._run(SimpleNamespace(service_mode=True), sample_data=True, dry_run=True)
        self.assertFalse(reached)
        gen.assert_not_called()

    def test_json_option_generate_sample_data_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'p.json')
            with open(path, 'w', encoding='utf-8') as fh:
                json.dump({'project': 'P', 'options': {'generate_sample_data': True}, 'pam_data': {}}, fh)
            with self.assertLogs(level=logging.ERROR) as logs:
                reached, sync, gen = self._run(SimpleNamespace(service_mode=True), file_name=path)
        self.assertFalse(reached)
        sync.assert_not_called()
        gen.assert_not_called()
        self.assertIn('generate_sample_data', logs.output[0])

    def test_generate_sample_data_itself_refuses(self):
        from keepercommander.commands.pam_import import edit
        project = {'options': {'dry_run': False}}
        with mock.patch('keepercommander.commands.pam_import.playground.PlaygroundSession') as session,                 self.assertLogs(level=logging.ERROR):
            edit.PAMProjectImportCommand().generate_sample_data(SimpleNamespace(service_mode=True), project)
        session.assert_not_called()

    def test_outside_service_mode_the_flag_is_honored(self):
        reached, _sync, _gen = self._run(SimpleNamespace(service_mode=False), sample_data=True)
        self.assertTrue(reached)


class TestUpdateUsesTheSameText(unittest.TestCase):

    def test_update_warning_is_the_shared_text(self):
        item = ImportItem.__new__(ImportItem)
        item.raw = {'attachments': ['/etc/passwd'], 'scripts': [{'file': 'a.sh'}]}
        errors, warnings = up.file_problems([item], skip_files=False, service_mode=True)
        self.assertEqual(errors, [])
        self.assertEqual(warnings, [sf.service_mode_files_warning(2)])


if __name__ == '__main__':
    unittest.main()
