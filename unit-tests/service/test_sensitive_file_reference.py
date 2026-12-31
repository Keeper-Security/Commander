import os
import shutil
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase, mock

from keepercommander.service.util.verified_command import Verifycommand


def _tokens(command):
    return Verifycommand.tokenize_service_command(command)


class TestServiceModeSensitiveFileReference(TestCase):
    """Any argument pointing at a Service Mode secret file is rejected, whatever the command/flag."""

    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.keeper_dir = os.path.join(self.home, '.keeper')
        os.makedirs(self.keeper_dir)
        self.config_json = os.path.join(self.keeper_dir, 'config.json')
        self.service_json = os.path.join(self.keeper_dir, 'service_config.json')
        self.service_yaml = os.path.join(self.keeper_dir, 'service_config.yaml')
        self.federated = os.path.join(self.home, 'federated-config.json')
        self.token_file = os.path.join(self.home, 'oidc-token')
        self.session_config = os.path.join(self.home, 'custom-session.json')
        for path in (self.config_json, self.service_json, self.federated,
                     self.token_file, self.session_config):
            with open(path, 'w') as f:
                f.write('{}')

        self.patches = [
            mock.patch('keepercommander.utils.get_default_path', return_value=Path(self.keeper_dir)),
            mock.patch('keepercommander.service.util.verified_command.get_current_params',
                       return_value=SimpleNamespace(config_filename=self.session_config)),
            mock.patch.dict(os.environ, {
                'KEEPER_FEDERATED_CONFIG': self.federated,
                'KEEPER_OIDC_TOKEN_FILE': self.token_file,
            }),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        shutil.rmtree(self.home, ignore_errors=True)

    def _check(self, command):
        return Verifycommand.validate_service_mode_restrictions(_tokens(command))

    def _check_sensitive(self, command):
        return Verifycommand.validate_service_mode_sensitive_file_reference(_tokens(command))

    def _check_host(self, command, request_temp_dir=None):
        return Verifycommand.validate_service_mode_host_file_reference(_tokens(command), request_temp_dir)

    def test_blocks_protected_files_in_any_argument_form(self):
        cfg = self.config_json
        commands = [
            f'add -t f01 -a {cfg}',
            f'add --attach={cfg} -t x',
            "add -t x --custom '{\"k\":\"${file:%s}\"}'" % cfg,
            f'pam rotation script add --script {cfg} rec',
            f'audit-alert edit --http-body @{cfg} 1',
            f'enterprise-node --invite-email {cfg} node',
            f'enterprise-node --logo-file {cfg} node',
            f"enterprise-role r --enforcement 'X:$FILE={cfg}'",
            f'slack-app-setup --config-path {cfg}',
            f'service-docker-setup --config-path={cfg}',
            f'service-create -p 9000 -c tree -crtf {cfg} -crtp x',
            f'generate --word-list {cfg} -dr 5',
            f'gen --word-list={cfg}',
            f'pam project cyberark-import --user-map {cfg}',
            f'gcp-secrets-import --service-account-file {cfg}',
            f'secrets-manager client add --app A --federated --oidc-issuer i --oidc-subject s --config-file {cfg} -f',
            f'record-add -t f01 -rt login --self-destruct=1d file\\={cfg}',
            f'scim push --ad-ca-cert {cfg}',
        ]
        for command in commands:
            with self.subTest(command=command):
                self.assertIsNotNone(self._check(command))
                self.assertEqual(self._check_sensitive(command), Verifycommand._SENSITIVE_FILE_MSG)

    def test_blocks_every_protected_file(self):
        for path in (self.config_json, self.service_json, self.service_yaml,
                     self.federated, self.token_file, self.session_config):
            with self.subTest(path=path):
                self.assertIsNotNone(self._check(f'generate --word-list {path}'))

    def test_blocks_path_aliases(self):
        traversal = os.path.join(self.keeper_dir, '..', '.keeper', 'config.json')
        link = os.path.join(self.home, 'link.json')
        os.symlink(self.config_json, link)
        hard = os.path.join(self.home, 'hard.json')
        os.link(self.config_json, hard)
        for path in (traversal, link, hard):
            with self.subTest(path=path):
                self.assertIsNotNone(self._check(f'generate --word-list {path}'))

    def test_blocks_relative_path(self):
        cwd = os.getcwd()
        os.chdir(self.keeper_dir)
        try:
            self.assertIsNotNone(self._check('generate --word-list config.json'))
            self.assertIsNotNone(self._check('generate --word-list ./service_config.json'))
        finally:
            os.chdir(cwd)

    def test_allows_unrelated_arguments(self):
        other = os.path.join(self.home, 'other.json')
        with open(other, 'w') as f:
            f.write('{}')
        for command in (
            'tree',
            'ls -l',
            'record-add -t f01 -rt login login=user password=secret',
            'search config.json',
            f'generate --word-list {other}',
            'record-add -t "PF-Inline" -rt propertyFile keyValuePairs=\'$JSON:[{"a": "on"}]\'',
        ):
            with self.subTest(command=command):
                self.assertIsNone(self._check_sensitive(command))

    def test_blocks_all_four_files_inside_keeper_folder(self):
        federated = os.path.join(self.keeper_dir, 'federated-config.json')
        token = os.path.join(self.keeper_dir, 'oidc-token')
        for path in (federated, token):
            with open(path, 'w') as f:
                f.write('{}')
        with mock.patch.dict(os.environ, {'KEEPER_FEDERATED_CONFIG': federated,
                                          'KEEPER_OIDC_TOKEN_FILE': token}):
            for path in (self.config_json, self.service_json, federated, token):
                with self.subTest(path=path):
                    err = self._check(f'generate --word-list {path}')
                    self.assertEqual(err, Verifycommand._SENSITIVE_FILE_MSG)

    def test_default_federated_names_inside_keeper_blocked_without_env(self):
        del os.environ['KEEPER_FEDERATED_CONFIG']
        del os.environ['KEEPER_OIDC_TOKEN_FILE']
        for name in ('federated-config.json', 'federated-ksm-config.json'):
            with self.subTest(name=name):
                path = os.path.join(self.keeper_dir, name)
                self.assertIsNotNone(self._check(f'generate --word-list {path}'))

    def test_same_names_outside_keeper_folder_allowed(self):
        other_dir = os.path.join(self.home, 'other')
        os.makedirs(other_dir)
        for name in ('config.json', 'service_config.json', 'federated-config.json'):
            path = os.path.join(other_dir, name)
            with open(path, 'w') as f:
                f.write('{}')
            with self.subTest(name=name):
                self.assertIsNone(self._check_sensitive(f'generate --word-list {path}'))

    def test_inline_federated_config_is_not_treated_as_path(self):
        with mock.patch.dict(os.environ, {'KEEPER_FEDERATED_CONFIG': '{"authType": "oauth"}'}):
            paths = Verifycommand._sensitive_file_paths()
        self.assertFalse(any('authType' in p for p in paths))

    def test_file_expansion_forms(self):
        cfg = self.config_json
        for value in (f'${{FILE:{cfg}}}', f'${{base64:{cfg}}}', f'${{file: {cfg} }}',
                      f'prefix ${{file:{cfg}}} suffix', f'${{env:X}}${{file:{cfg}}}'):
            with self.subTest(value=value):
                self.assertIn(cfg, Verifycommand._path_candidates(value))
                self.assertIsNotNone(self._check_sensitive(f"add -t x --custom 'k:{value}'"))

    def test_file_expansion_values(self):
        values = Verifycommand._file_expansion_values
        self.assertEqual(values('${file:a}${base64:b}'), ['a', 'b'])
        self.assertEqual(values('${file:a'), [])
        self.assertEqual(values('${env:a}'), [])
        self.assertEqual(values('${file:a${file:b}'), ['a${file:b'])

    def test_file_expansion_scan_is_linear(self):
        # Many openings with no closing brace is the worst case for a backtracking regex.
        token = '${file:' * 100000
        start = time.perf_counter()
        self.assertEqual(Verifycommand._file_expansion_values(token), [])
        self.assertIsNone(Verifycommand.validate_service_mode_sensitive_file_reference(
            ['add', '-t', 'x', '--custom', f'k:{token}']))
        self.assertLess(time.perf_counter() - start, 1.0)

    def test_unresolvable_argument_is_ignored(self):
        self.assertIsNone(self._check_sensitive('generate --word-list bad\0path'))

    def test_leading_whitespace_does_not_hide_record_file_field(self):
        host_file = os.path.join(self.home, 'host.txt')
        with open(host_file, 'w') as f:
            f.write('x')
        for prefix in (' ', '  ', '\t', '\x0b', '\x0c', ' f.', ' F.'):
            for suffix in ('', ' '):
                token = f'{prefix}file=@{host_file}{suffix}'
                with self.subTest(token=repr(token)):
                    self.assertTrue(Verifycommand._is_record_file_attachment_arg(token))
                    self.assertIsNotNone(Verifycommand.validate_service_mode_restrictions(
                        ['record-add', '-rt', 'login', '-t', 'T', token]))

    def test_blocks_any_existing_host_file_or_folder(self):
        secret = os.path.join(self.home, 'id_rsa')
        with open(secret, 'w') as f:
            f.write('key')
        nested = os.path.join(self.home, 'other', 'dir')
        os.makedirs(nested)
        traversal = os.path.join(nested, '..', '..', 'id_rsa')
        with mock.patch.dict(os.environ, {'HOME': self.home}):
            for command in (
                f'generate --word-list {secret}',
                f'generate --word-list {secret.replace(os.sep, os.sep * 2)}',
                f'generate --word-list {os.path.dirname(secret)}/./id_rsa',
                f'generate --word-list {traversal}',
                f'add -a {secret}',
                f'add --attach={secret} -t x',
                f"add -t x --custom 'k:${{file:{secret}}}'",
                f'audit-alert edit --http-body @{secret} 1',
                f"enterprise-role r --enforcement 'X:$FILE={secret}'",
                f'pam rotation script add --script {secret} rec',
                f'pam recording download --download-dir {nested}',
                f"generate --word-list ' {secret} '",
                'generate --word-list ~/id_rsa',
                'add -a ~/other',
                'add -a ~',
            ):
                with self.subTest(command=command):
                    self.assertEqual(self._check_host(command), Verifycommand._HOST_FS_MSG)
                    self.assertIsNotNone(self._check(command))

    def test_blocks_bare_file_name_in_working_folder(self):
        with open(os.path.join(self.home, 'notes.txt'), 'w') as f:
            f.write('x')
        cwd = os.getcwd()
        os.chdir(self.home)
        try:
            self.assertEqual(self._check_host('generate --word-list notes.txt'), Verifycommand._HOST_FS_MSG)
            self.assertIsNone(self._check_host('cd ..'))
            self.assertIsNone(self._check_host('ls .'))
            self.assertIsNone(self._check_host('cd other'))
        finally:
            os.chdir(cwd)

    def test_secret_file_keeps_specific_message(self):
        self.assertEqual(self._check(f'generate --word-list {self.config_json}'),
                         Verifycommand._SENSITIVE_FILE_MSG)

    def test_request_temp_folder_is_allowed_only_for_this_request(self):
        own = os.path.join(self.home, 'keeper_svc_own')
        other = os.path.join(self.home, 'keeper_svc_other')
        os.makedirs(own)
        os.makedirs(other)
        upload = os.path.join(own, 'data.json')
        foreign = os.path.join(other, 'data.json')
        for path in (upload, foreign):
            with open(path, 'w') as f:
                f.write('{}')
        self.assertIsNone(self._check_host(f'pam project import --filename {upload}', own))
        self.assertIsNotNone(self._check_host(f'pam project import --filename {foreign}', own))
        self.assertIsNotNone(self._check_host(f'pam project import --filename {upload}'))

    def test_vault_paths_and_values_are_allowed(self):
        for command in (
            'cd ..',
            'cd /',
            'ls .',
            'ls Shared/Team',
            'ls /NoSuchHostFolder/Team',
            'mkdir /Projects/New',
            'record-add -t x -rt login login=a password=a/b url=https://example.com/login',
            'record-add -t x -rt login "c.date=12/31/2026"',
        ):
            with self.subTest(command=command):
                self.assertIsNone(self._check_host(command))

    def test_ksm_config_is_protected(self):
        in_keeper = os.path.join(self.keeper_dir, 'ksm-config.json')
        self.assertEqual(self._check_sensitive(f'generate --word-list {in_keeper}'),
                         Verifycommand._SENSITIVE_FILE_MSG)

        mounted = os.path.join(self.home, 'commander', 'ksm-config.json')
        os.makedirs(os.path.dirname(mounted))
        with open(mounted, 'w') as f:
            f.write('{}')
        with mock.patch.dict(os.environ, {'KSM_CONFIG': mounted}):
            self.assertEqual(self._check_sensitive(f'generate --word-list {mounted}'),
                             Verifycommand._SENSITIVE_FILE_MSG)
            self.assertIsNotNone(self._check(f'record-add -rt login -t T " file=@{mounted}"'))
        with mock.patch.dict(os.environ, {'KSM_CONFIG': 'eyJob3N0bmFtZSI6ICJ4In0='}):
            self.assertFalse(any('eyJ' in p for p in Verifycommand._sensitive_file_paths()))

    def test_config_in_every_keeper_data_folder_is_protected(self):
        legacy_home = os.path.join(self.home, 'user')
        platform_dir = os.path.join(self.home, 'platform')
        data_home = os.path.join(self.home, 'data-home')
        with mock.patch.dict(os.environ, {'HOME': legacy_home, 'KEEPER_DATA_HOME': data_home}), \
                mock.patch('platformdirs.user_data_dir', return_value=platform_dir):
            for folder in (os.path.join(legacy_home, '.keeper'), os.path.join(platform_dir, '.keeper'),
                           os.path.join(data_home, '.keeper')):
                for name in ('config.json', 'ksm-config.json', 'service_config.json'):
                    with self.subTest(path=os.path.join(folder, name)):
                        self.assertEqual(
                            self._check_sensitive(f'generate --word-list {os.path.join(folder, name)}'),
                            Verifycommand._SENSITIVE_FILE_MSG)

    def test_filedata_guard_checks_unescaped_command(self):
        from html import escape
        from keepercommander.service.util.request_validation import RequestValidator
        body = {'filedata': {'project': 'V', 'pam_data': {'users': [{'attachments': [{'file': '/etc/passwd'}]}]}}}
        for command in ('pam project import --name=T --filename=FILEDATA',
                        'pam "project" import --name=T --filename=FILEDATA',
                        "pam 'project' 'import' --name=T --filename=FILEDATA"):
            with self.subTest(command=command):
                self.assertIsNotNone(RequestValidator.validate_pam_filedata_paths(body, str(escape(command))))

    def test_upload_sink_refuses_local_paths_in_service_mode(self):
        from keepercommander.commands.record_edit import RecordEditMixin
        host_file = os.path.join(self.home, 'host.txt')
        with open(host_file, 'w') as f:
            f.write('x')
        files = [SimpleNamespace(value=f'@{host_file}', label='')]
        command = mock.Mock()
        with mock.patch('keepercommander.commands.record_edit.attachment.upload_attachments') as upload:
            RecordEditMixin.upload_attachments(
                command, SimpleNamespace(service_mode=True, service_api_request=True), None, files, True)
            upload.assert_not_called()
            command.on_warning.assert_called_once()
            # service_mode alone is the service's own config backup (cli_handler), not an API caller
            RecordEditMixin.upload_attachments(
                command, SimpleNamespace(service_mode=True, service_api_request=False), None, files, True)
            upload.assert_called_once()
            RecordEditMixin.upload_attachments(command, SimpleNamespace(service_mode=False), None, files, True)
            self.assertEqual(upload.call_count, 2)
