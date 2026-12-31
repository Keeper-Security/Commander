"""
Service Mode: a file path from an API caller is never read from the host (or written), at the point of the read.

The request checks (service/util/verified_command.py, request_validation.py) refuse such paths first; these guards hold
when a spelling or data shape gets past them. They key on ``params.service_api_request`` (set only while an API
request's command runs), not on ``service_mode``: the service's own config backup sets ``service_mode`` too and must
still attach service_config.json and its TLS files (service/config/record_handler.py).
"""

import os
import shutil
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from keepercommander import attachment, vault
from keepercommander.error import CommandError

UPLOAD = 'keepercommander.attachment.upload_attachments'


def _params(api_request, service_mode=True):
    return SimpleNamespace(service_mode=service_mode, service_api_request=api_request, record_cache={},
                           enterprise={'nodes': []})


class _HostFile(unittest.TestCase):
    def setUp(self):
        self.host_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.host_dir, True)
        self.path = os.path.join(self.host_dir, 'config.json')
        with open(self.path, 'w') as f:
            f.write('{"private_key": "secret"}')


class TestIsServiceApiRequest(unittest.TestCase):
    def test_only_the_request_flag_counts(self):
        self.assertTrue(attachment.is_service_api_request(_params(True)))
        self.assertFalse(attachment.is_service_api_request(_params(False, service_mode=True)))
        self.assertFalse(attachment.is_service_api_request(SimpleNamespace()))


class TestRecordEditUpload(_HostFile):
    def _upload(self, params):
        from keepercommander.commands.record_edit import RecordEditMixin, ParsedFieldValue
        mixin = RecordEditMixin()
        warnings = []
        mixin.on_warning = warnings.append
        mixin.on_info = lambda *_: None
        record = vault.TypedRecord()
        with mock.patch(UPLOAD) as upload:
            mixin.upload_attachments(params, record, [ParsedFieldValue('', 'file', '', '@' + self.path)], True)
        return upload, warnings

    def test_api_request_never_reads_the_file(self):
        upload, warnings = self._upload(_params(True))
        upload.assert_not_called()
        self.assertTrue(any('not permitted through Service Mode' in w for w in warnings))

    def test_service_config_backup_still_attaches_its_file(self):
        """service-create / service-config-add: cli_handler runs record-add f.file=<service_config.json>."""
        upload, _ = self._upload(_params(False, service_mode=True))
        upload.assert_called_once()

    def test_upload_attachment_command_refuses(self):
        from keepercommander.commands.record_edit import RecordUploadAttachmentCommand
        params = _params(True)
        params.record_cache = {'UID': {}}
        with mock.patch(UPLOAD) as upload, mock.patch('os.path.isfile') as isfile:
            with self.assertRaises(CommandError):
                RecordUploadAttachmentCommand().execute(params, record='UID', file=[self.path])
        upload.assert_not_called()
        isfile.assert_not_called()


class TestRotationScriptAdd(_HostFile):
    def _command(self, module):
        from importlib import import_module
        return import_module(f'keepercommander.commands.{module}').PAMScriptAddCommand()

    def test_refused_before_the_file_is_looked_at(self):
        record = vault.TypedRecord()
        record.record_uid, record.title, record.type_name = 'UID', 'u', 'pamUser'
        for module, search in (('discoveryrotation', 'find_pam_records_by_search'),
                               ('discoveryrotation_v1', 'vault_extensions.find_records')):
            with self.subTest(module=module):
                with mock.patch(f'keepercommander.commands.{module}.{search}', return_value=[record]), \
                        mock.patch('os.path.isfile') as isfile, mock.patch(UPLOAD) as upload:
                    with self.assertRaises(CommandError):
                        self._command(module).execute(_params(True), record='UID', script=self.path)
                isfile.assert_not_called()
                upload.assert_not_called()


class TestEnterpriseNodeFiles(_HostFile):
    def _execute(self, **kwargs):
        from keepercommander.commands.enterprise import EnterpriseNodeCommand
        params = _params(True)
        node = {'node_id': 1, 'data': {'displayname': 'N'}}
        params.enterprise = {'nodes': [node], 'enterprise_name': 'E'}
        command = EnterpriseNodeCommand()
        with mock.patch.object(EnterpriseNodeCommand, 'get_node_path', return_value='N', create=True), \
                mock.patch('keepercommander.commands.enterprise.EnterpriseCommand.resolve_nodes',
                           return_value=[node], create=True), \
                mock.patch('builtins.open') as opened, mock.patch('os.path.isfile') as isfile, \
                mock.patch.object(EnterpriseNodeCommand, 'set_logo') as set_logo:
            with self.assertRaises(CommandError):
                command.execute(params, node=['N'], **kwargs)
        return opened, isfile, set_logo

    def test_invite_email_file_is_neither_read_nor_written(self):
        for target in (self.path, os.path.join(self.host_dir, 'new_file.txt')):
            with self.subTest(target=target):
                opened, isfile, _ = self._execute(invite_email=target)
                opened.assert_not_called()
                isfile.assert_not_called()

    def test_logo_file_is_not_read(self):
        _, _, set_logo = self._execute(logo_file=self.path)
        set_logo.assert_not_called()


class TestPamProjectFiles(_HostFile):
    def test_batch_upload_reads_no_file(self):
        from keepercommander.commands.pam_import import batch_attachments as ba
        pending = [ba.PendingUpload('PARENT', self.path, 'config.json', 10, 'attachment')]
        params = _params(True)
        params.record_cache = {'PARENT': {}}
        with mock.patch.object(ba, '_files_add_chunk') as files_add, mock.patch('builtins.open') as opened:
            summary = ba.execute_batch_attachments(params, pending)
        files_add.assert_not_called()
        opened.assert_not_called()
        self.assertEqual(summary.patched_parents, [])

    def test_sequential_script_add_reads_no_file(self):
        from keepercommander.commands.pam_import import base
        script = SimpleNamespace(file=self.path, script_command='bash', record_refs=[])
        with mock.patch.object(base.vault_extensions, 'find_records') as find, mock.patch(UPLOAD) as upload:
            base.add_pam_scripts(_params(True), 'UID', [script])
        find.assert_not_called()
        upload.assert_not_called()


class TestHostFileWritesAndOtherReads(_HostFile):
    """Found while auditing every Service Mode command: options that WRITE a new host file (the existence-based request
    check cannot see a path that does not exist yet) or read one through a value the request check does not split."""

    def test_enterprise_role_file_enforcement(self):
        from keepercommander.commands.enterprise import EnterpriseRoleCommand
        params = _params(True)
        params.enterprise = {'roles': [{'role_id': 5, 'node_id': 1, 'data': {'displayname': 'R'}}], 'nodes': []}
        new_path = os.path.join(self.host_dir, 'new.json')
        cases = [(key, value) for key in ('generated_password_complexity', 'restrict_domain_access')
                 for value in (self.path, new_path)]
        for key, value in cases:
            with self.subTest(key=key, value=value), mock.patch('builtins.open') as opened, \
                    mock.patch('os.path.isfile') as isfile:
                with self.assertRaises(CommandError):
                    EnterpriseRoleCommand().execute(params, role=['R'], enforcements=[f'{key}:$FILE={value}'])
                opened.assert_not_called()
                isfile.assert_not_called()

    def test_pam_debug_graph_render(self):
        from keepercommander.commands.pam_debug.graph import PAMDebugGraphCommand
        with mock.patch('keepercommander.commands.pam_debug.graph.GatewayContext') as context:
            with self.assertRaises(CommandError):
                PAMDebugGraphCommand().execute(_params(True), gateway='G', do_render=True, filepath='new_graph')
        context.assert_not_called()

    def test_pam_project_import_output_files(self):
        from keepercommander.commands.pam_import.cyberark_import import CyberArkPAMImportCommand
        from keepercommander.commands.pam_import.delinea_import import DelineaPAMImportCommand
        from keepercommander.commands.pam_import.kcm_import import PAMProjectKCMImportCommand
        cases = (
            (CyberArkPAMImportCommand, {'server': 'pvwa', 'output': '/new/out.json'}),
            (PAMProjectKCMImportCommand, {'db_host': 'db', 'output': 'out'}),
            (DelineaPAMImportCommand, {'server': 'ss', 'output': 'out'}),
            (DelineaPAMImportCommand, {'server': 'ss', 'crosswalk_out': 'cw.csv'}),
            (DelineaPAMImportCommand, {'server': 'ss', 'dry_run': True}),   # writes delinea_import.json
        )
        for command, kwargs in cases:
            with self.subTest(command=command.__name__, kwargs=kwargs), mock.patch('os.open') as os_open:
                with self.assertRaises(CommandError):
                    command().execute(_params(True), **kwargs)
                os_open.assert_not_called()

    def test_pedm_deployment_token_file(self):
        from keepercommander.commands.pedm.pedm_admin import PedmDeploymentDownloadCommand
        with mock.patch('keepercommander.commands.pedm.pedm_admin.admin_plugin.get_pedm_plugin') as plugin:
            with self.assertRaises(CommandError):
                PedmDeploymentDownloadCommand().execute(_params(True), deployment='D', file='token')
        plugin.assert_not_called()

    def test_generate_word_list_must_be_bundled(self):
        from keepercommander.commands.utils import GenerateCommand
        for word_list in (self.path, '../../../../../../../../' + self.path.lstrip('/'), '~/words.txt'):
            with self.subTest(word_list=word_list):
                with self.assertRaises(CommandError):
                    GenerateCommand().execute(_params(True), dice_rolls=3, word_list=word_list,
                                              return_result=True, no_breachwatch=True)

    def test_generate_bundled_word_list_still_works(self):
        from keepercommander.generator import is_bundled_wordlist
        self.assertTrue(is_bundled_wordlist('diceware.wordlist.asc.txt'))
        self.assertFalse(is_bundled_wordlist('../generator.py'))
        self.assertFalse(is_bundled_wordlist(self.path))


class TestOutsideAnApiRequestNothingChanges(_HostFile):
    """Interactive CLI, batch mode and the service's own config backup (service_mode only) keep every file option."""

    def test_pedm_token_file_and_debug_graph_render_proceed(self):
        from keepercommander.commands.pedm.pedm_admin import PedmDeploymentDownloadCommand
        from keepercommander.commands.pam_debug.graph import PAMDebugGraphCommand
        for params in (_params(False, service_mode=True), _params(False, service_mode=False)):
            with self.subTest(service_mode=params.service_mode):
                with mock.patch('keepercommander.commands.pedm.pedm_admin.admin_plugin.get_pedm_plugin',
                                side_effect=RuntimeError('reached')):
                    with self.assertRaisesRegex(RuntimeError, 'reached'):
                        PedmDeploymentDownloadCommand().execute(params, deployment='D', file='token')
                with mock.patch('keepercommander.commands.pam_debug.graph.GatewayContext.from_gateway',
                                side_effect=RuntimeError('reached')):
                    with self.assertRaisesRegex(RuntimeError, 'reached'):
                        PAMDebugGraphCommand().execute(params, gateway='G', do_render=True)

    def test_cyberark_output_file_proceeds(self):
        from keepercommander.commands.pam_import.cyberark_import import CyberArkPAMImportCommand
        try:
            CyberArkPAMImportCommand().execute(_params(False), server='', output='/new/out.json')
        except CommandError as e:
            self.assertNotIn('Service Mode', str(e))


class TestExecutorSetsTheFlagOnlyForTheRequest(unittest.TestCase):
    def test_flag_is_set_while_the_command_runs_and_cleared_after(self):
        from keepercommander.service.util.command_util import CommandExecutor
        params = SimpleNamespace(service_mode=False, service_api_request=False, environment_variables={},
                                 service_request_temp_dir=None)
        seen = {}

        def capture(p, _command):
            seen['during'] = p.service_api_request
            return 'ok', '', ''

        with mock.patch.object(CommandExecutor, 'validate_command', return_value=None), \
                mock.patch('keepercommander.service.core.globals.ensure_params_loaded', return_value=params), \
                mock.patch('keepercommander.service.util.command_util.get_protected_record_uids', return_value={}), \
                mock.patch('keepercommander.service.util.command_util.get_protected_folder_uids', return_value=set()), \
                mock.patch.object(CommandExecutor, 'capture_output_and_logs', side_effect=capture), \
                mock.patch('keepercommander.service.util.command_util.parse_keeper_response',
                           return_value={'status': 'success'}), \
                mock.patch.object(CommandExecutor, 'encrypt_response', side_effect=lambda r: r):
            CommandExecutor.execute('tree')
        self.assertTrue(seen['during'])
        self.assertFalse(params.service_api_request)


if __name__ == '__main__':
    unittest.main()
