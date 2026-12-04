import os
import shutil
import tempfile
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
            mock.patch('keepercommander.service.core.globals.get_current_params',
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
                # Blocked by the full Service Mode chain...
                self.assertIsNotNone(self._check(command))
                # ...and by the global check on its own, regardless of command/flag.
                err = Verifycommand.validate_service_mode_sensitive_file_reference(_tokens(command))
                self.assertIsNotNone(err)
                self.assertIn('configuration and credential files', err)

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
                err = Verifycommand.validate_service_mode_sensitive_file_reference(_tokens(command))
                self.assertIsNone(err)

    def test_blocks_all_four_files_inside_keeper_folder(self):
        """config.json, service_config.json, federated config and OIDC token inside .keeper are blocked."""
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
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop('KEEPER_FEDERATED_CONFIG', None)
            os.environ.pop('KEEPER_OIDC_TOKEN_FILE', None)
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
                self.assertIsNone(
                    Verifycommand.validate_service_mode_sensitive_file_reference(
                        _tokens(f'generate --word-list {path}')))

    def test_inline_federated_config_is_not_treated_as_path(self):
        with mock.patch.dict(os.environ, {'KEEPER_FEDERATED_CONFIG': '{"authType": "oauth"}'}):
            paths = Verifycommand._sensitive_file_paths()
        self.assertFalse(any('authType' in p for p in paths))
