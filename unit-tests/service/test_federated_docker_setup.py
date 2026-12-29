import base64
import json
import os
import shlex
import stat
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import docker_ksm_utility
from keepercommander import vault
from keepercommander.error import CommandError, KeeperApiError
from keepercommander.display import bcolors
from keepercommander.proto import APIRequest_pb2, enterprise_pb2
from keepercommander.service.core.globals import FEDERATED_LOGIN_COMMANDS
from keepercommander.service.docker.compose_builder import DockerComposeBuilder
from keepercommander.service.docker.compose_builder import KSM_CONFIG_PLACEHOLDER
from keepercommander.service.docker.federated_setup import (
    FederatedSetupOptions,
    create_federated_config,
    keeper_token_audience,
    remove_managed_federated_client,
    remove_managed_federated_clients,
    read_jwt_claims,
    upload_federated_artifacts,
)
from keepercommander.service.docker.models import (
    DockerLoginMode,
    DockerSetupConstants,
    OidcTokenSource,
    ServiceConfig,
    SetupResult,
)
from keepercommander.service.docker.printer import DockerSetupPrinter
from keepercommander.service.docker.setup_base import DockerSetupBase


def _jwt(claims):
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip('=')
    return f'header.{payload}.signature'


class TestFederatedSetup(unittest.TestCase):
    def setUp(self):
        interactive_patch = mock.patch.object(
            DockerSetupBase, '_is_interactive', return_value=True
        )
        interactive_patch.start()
        self.addCleanup(interactive_patch.stop)

    def test_keeper_token_audience_matches_registered_client_audience(self):
        self.assertEqual(
            keeper_token_audience('keepersecurity.com'),
            'https://keepersecurity.com',
        )
        self.assertEqual(
            keeper_token_audience('https://vault.example.test:8443'),
            'https://vault.example.test:8443',
        )

    @mock.patch('keepercommander.service.core.globals.init_globals')
    @mock.patch('keepercommander.service.core.globals.get_current_params', return_value=None)
    @mock.patch('keepercommander.__main__.get_params_from_config')
    def test_service_params_load_respects_config_env_and_initializes_federated_login(
        self, mock_get_params, _get_current_params, _init_globals
    ):
        from keepercommander.service.core.globals import ensure_params_loaded

        params = mock.Mock()
        params.federated_login = None
        mock_get_params.return_value = params
        with mock.patch.dict(os.environ, {
            'KEEPER_CONFIG_FILE': '/tmp/oidc-runtime-config.json',
            'KEEPER_FEDERATED_CONFIG': '/home/commander/.keeper/federated-config.json',
            'KEEPER_OIDC_TOKEN_FILE': '/home/commander/.keeper/oidc-token/token.jwt',
        }):
            loaded_params = ensure_params_loaded()

        self.assertIs(loaded_params, params)
        mock_get_params.assert_called_once_with('/tmp/oidc-runtime-config.json')
        self.assertIsNotNone(params.federated_login)
        self.assertEqual(
            params.federated_login.federated_config,
            '/home/commander/.keeper/federated-config.json',
        )

    def test_setup_command_parsers_expose_shared_oidc_options(self):
        from keepercommander.service.commands.integrations.gchat_app_setup import GChatAppSetupCommand
        from keepercommander.service.commands.integrations.sailpoint_app_setup import SailPointAppSetupCommand
        from keepercommander.service.commands.integrations.slack_app_setup import SlackAppSetupCommand
        from keepercommander.service.commands.integrations.teams_app_setup import TeamsAppSetupCommand
        from keepercommander.service.commands.service_docker_setup import ServiceDockerSetupCommand
        from keepercommander.service.commands.service_now_app_setup import ServiceNowAppSetupCommand
        from keepercommander.service.commands.terraform_app_setup import TerraformAppSetupCommand

        for command in (
            ServiceDockerSetupCommand(),
            SlackAppSetupCommand(),
            TeamsAppSetupCommand(),
            GChatAppSetupCommand(),
            SailPointAppSetupCommand(),
            TerraformAppSetupCommand(),
            ServiceNowAppSetupCommand(),
        ):
            with self.subTest(command=command.get_parser().prog):
                args = command.get_parser().parse_args([
                    '--login-flow', 'oidc',
                    '--oidc-token-file', '/tmp/provider.jwt',
                    '--oidc-issuer', 'https://id.example.test/',
                    '--oidc-subject', 'client-123@clients',
                    '--oidc-token-source', 'mounted',
                    '--generate-kubernetes-manifest',
                    '--kubernetes-namespace', 'keeper-oidc',
                    '--kubernetes-service-account', 'commander',
                ])
                self.assertEqual(args.login_flow, 'oidc')
                self.assertEqual(args.oidc_token_file, '/tmp/provider.jwt')
                self.assertEqual(args.oidc_issuer, 'https://id.example.test/')
                self.assertEqual(args.oidc_subject, 'client-123@clients')
                self.assertEqual(args.oidc_token_source, 'mounted')
                self.assertTrue(args.generate_kubernetes_manifest)
                self.assertEqual(args.kubernetes_namespace, 'keeper-oidc')
                self.assertEqual(args.kubernetes_service_account, 'commander')

                mounted_args = command.get_parser().parse_args([
                    '--login-flow', 'oidc',
                    '--oidc-token-source', 'mounted',
                    '--oidc-issuer', 'https://id.example.test/',
                    '--oidc-subject', 'system:serviceaccount:demo:commander',
                ])
                self.assertEqual(mounted_args.oidc_token_source, 'mounted')

    def test_sailpoint_oidc_admin_preflight_runs_before_jwt_prompt(self):
        stdout = StringIO()
        stderr = StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            with self.assertRaisesRegex(
                CommandError, 'dedicated non-admin Keeper user.*master password'
            ):
                DockerSetupBase.collect_login_options(
                    login_flow='oidc',
                    oidc_token_file='/does/not/exist.jwt',
                    command_name='sailpoint-app-setup',
                    params=SimpleNamespace(is_enterprise_admin=True),
                )

        self.assertNotIn('OIDC JWT', stdout.getvalue())
        self.assertEqual(stderr.getvalue(), '')

    def test_oidc_without_account_context_fails_closed(self):
        with self.assertRaisesRegex(
            CommandError, 'Unable to verify the Keeper account'
        ):
            DockerSetupBase.collect_login_options(
                login_flow='oidc',
                oidc_token_file='/does/not/exist.jwt',
                command_name='sailpoint-app-setup',
            )

    def test_oidc_setup_warns_that_admin_commands_may_fail(self):
        token = _jwt({
            'iss': 'https://id.example.test/',
            'sub': 'client-123@clients',
        })
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as token_file:
            token_file.write(token)
            token_path = token_file.name
        try:
            output = StringIO()
            with redirect_stdout(output):
                mode, _ = DockerSetupBase.collect_login_options(
                    login_flow='oidc',
                    oidc_token_file=token_path,
                    oidc_token_source='mounted',
                    oidc_jwks_uri='',
                    generate_kubernetes_manifest=False,
                    command_name='sailpoint-app-setup',
                    params=SimpleNamespace(is_enterprise_admin=False),
                )
        finally:
            os.unlink(token_path)

        self.assertEqual(mode, DockerLoginMode.OIDC)
        warning = output.getvalue()
        self.assertIn('federated vault session uses the permissions', warning)
        self.assertIn('enterprise-user --invite', warning)
        self.assertIn('--add-role', warning)
        self.assertIn('--add-team', warning)
        self.assertIn('device-approve', warning)
        self.assertIn('epm', warning)

    def test_service_docker_setup_defaults_jwt_path_and_skips_ksm_checks_for_oidc(self):
        from keepercommander.service.commands.service_docker_setup import (
            ServiceDockerSetupCommand,
        )

        command = ServiceDockerSetupCommand()
        config_path = os.path.join('/tmp', '.keeper', 'config.json')
        options = FederatedSetupOptions(
            token_path='/tmp/provider.jwt',
            issuer='https://cluster.example.test/',
            subject='system:serviceaccount:keeper-oidc:commander',
        )
        with (
            mock.patch.object(
                command, 'resolve_commander_config_path', return_value=config_path
            ),
            mock.patch.object(command, '_require_file_based_config') as require_file_config,
            mock.patch.object(command, '_require_commander_config_file') as require_config_file,
            mock.patch.object(
                command, 'collect_login_options',
                return_value=(DockerLoginMode.OIDC, options),
            ) as collect_options,
            mock.patch.object(
                command, 'run_setup_steps', side_effect=RuntimeError('stop')
            ),
        ):
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                command.execute(SimpleNamespace(server='keepersecurity.com'))

        self.assertEqual(
            collect_options.call_args.kwargs['default_oidc_token_file'],
            os.path.join('/tmp', '.keeper', 'oidc-token', 'token.jwt'),
        )
        require_file_config.assert_not_called()
        require_config_file.assert_not_called()

    def test_service_docker_setup_checks_config_after_ksm_selection(self):
        from keepercommander.service.commands.service_docker_setup import (
            ServiceDockerSetupCommand,
        )

        command = ServiceDockerSetupCommand()
        config_path = os.path.join('/tmp', '.keeper', 'config.json')
        with (
            mock.patch.object(
                command, 'resolve_commander_config_path', return_value=config_path
            ),
            mock.patch.object(command, '_require_file_based_config') as require_file_config,
            mock.patch.object(
                command, '_require_commander_config_file',
                side_effect=RuntimeError('stop'),
            ) as require_config_file,
            mock.patch.object(
                command, 'collect_login_options',
                return_value=(DockerLoginMode.KSM, None),
            ),
        ):
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                command.execute(SimpleNamespace(server='keepersecurity.com'))

        require_file_config.assert_called_once_with(
            mock.ANY, 'service-docker-setup'
        )
        require_config_file.assert_called_once_with(
            'service-docker-setup', config_path, mock.ANY
        )

    def test_keychain_config_error_is_separated_from_prior_output(self):
        from keepercommander.config_storage.loader import CONFIG_STORAGE_URL

        params = SimpleNamespace(config={CONFIG_STORAGE_URL: 'keychain://test'})
        stderr = StringIO()
        with (
            mock.patch(
                'keepercommander.config_storage.loader._is_os_keychain_url',
                return_value=True,
            ),
            redirect_stderr(stderr),
        ):
            with self.assertRaises(CommandError):
                DockerSetupBase._require_file_based_config(params, 'slack-app-setup')

        self.assertEqual(stderr.getvalue(), '')

    def test_integration_setup_skips_ksm_checks_for_oidc(self):
        from keepercommander.service.commands.integrations.slack_app_setup import (
            SlackAppSetupCommand,
        )

        command = SlackAppSetupCommand()
        config_path = os.path.join('/tmp', '.keeper', 'config.json')
        options = FederatedSetupOptions(
            token_path='/tmp/provider.jwt',
            issuer='https://cluster.example.test/',
            subject='system:serviceaccount:keeper-oidc:commander',
        )
        with (
            mock.patch.object(
                command, 'resolve_commander_config_path', return_value=config_path
            ),
            mock.patch.object(command, '_require_file_based_config') as require_file_config,
            mock.patch.object(command, '_require_commander_config_file') as require_config_file,
            mock.patch.object(
                command, 'collect_login_options',
                return_value=(DockerLoginMode.OIDC, options),
            ),
            mock.patch.object(
                command, '_run_base_docker_setup', side_effect=RuntimeError('stop')
            ),
            redirect_stdout(StringIO()),
        ):
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                command.execute(SimpleNamespace(server='keepersecurity.com'))

        require_file_config.assert_not_called()
        require_config_file.assert_not_called()

    def test_integration_setup_checks_config_after_ksm_selection(self):
        from keepercommander.service.commands.integrations.slack_app_setup import (
            SlackAppSetupCommand,
        )

        command = SlackAppSetupCommand()
        config_path = os.path.join('/tmp', '.keeper', 'config.json')
        with (
            mock.patch.object(
                command, 'resolve_commander_config_path', return_value=config_path
            ),
            mock.patch.object(command, '_require_file_based_config') as require_file_config,
            mock.patch.object(
                command, '_require_commander_config_file',
                side_effect=RuntimeError('stop'),
            ) as require_config_file,
            mock.patch.object(
                command, 'collect_login_options',
                return_value=(DockerLoginMode.KSM, None),
            ),
        ):
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                command.execute(SimpleNamespace(server='keepersecurity.com'))

        require_file_config.assert_called_once_with(mock.ANY, 'slack-app-setup')
        require_config_file.assert_called_once_with(
            'slack-app-setup', config_path, mock.ANY
        )

    def test_standalone_setup_moves_mounted_jwt_after_deployment_files(self):
        from keepercommander.service.commands.service_docker_setup import (
            ServiceDockerSetupCommand,
        )

        command = ServiceDockerSetupCommand()
        options = FederatedSetupOptions(
            token_path='/tmp/provider.jwt',
            issuer='https://cluster.example.test/',
            subject='system:serviceaccount:keeper-oidc:commander',
            token_source=OidcTokenSource.RUNTIME_MOUNT,
        )
        setup_result = mock.Mock(
            login_mode=DockerLoginMode.OIDC,
            oidc_token_source=OidcTokenSource.RUNTIME_MOUNT,
        )
        events = []
        with (
            mock.patch.object(command, '_require_file_based_config'),
            mock.patch.object(
                command, '_require_commander_config_file', return_value='/tmp/config.json'
            ),
            mock.patch.object(
                command, 'collect_login_options',
                return_value=(DockerLoginMode.OIDC, options),
            ),
            mock.patch.object(command, 'run_setup_steps', return_value=setup_result),
            mock.patch.object(command, 'get_service_configuration', return_value=mock.Mock()),
            mock.patch.object(
                command, 'generate_and_save_docker_compose',
                side_effect=lambda *_: events.append('compose'),
            ),
            mock.patch.object(
                command, '_generate_kubernetes_manifest_if_requested',
                side_effect=lambda *_args, **_kwargs: events.append('manifest'),
            ),
            mock.patch.object(
                command, '_move_mounted_oidc_token',
                side_effect=lambda *_: events.append('move'),
            ),
            mock.patch.object(
                command, 'print_standalone_success_message',
                side_effect=lambda *_: events.append('instructions'),
            ),
        ):
            command.execute(SimpleNamespace(server='keepersecurity.com'))

        self.assertEqual(events, ['compose', 'manifest', 'move', 'instructions'])

    def test_integration_setup_moves_mounted_jwt_after_deployment_files(self):
        from keepercommander.service.commands.integrations.slack_app_setup import (
            SlackAppSetupCommand,
        )

        command = SlackAppSetupCommand()
        options = FederatedSetupOptions(
            token_path='/tmp/provider.jwt',
            issuer='https://cluster.example.test/',
            subject='system:serviceaccount:keeper-oidc:commander',
            token_source=OidcTokenSource.RUNTIME_MOUNT,
        )
        setup_result = mock.Mock(
            login_mode=DockerLoginMode.OIDC,
            oidc_token_source=OidcTokenSource.RUNTIME_MOUNT,
        )
        events = []
        compose_builder = mock.Mock()
        compose_builder.build_dict.return_value = {'services': {}}
        with (
            mock.patch.object(command, '_require_file_based_config'),
            mock.patch.object(
                command, '_require_commander_config_file', return_value='/tmp/config.json'
            ),
            mock.patch.object(
                command, 'collect_login_options',
                return_value=(DockerLoginMode.OIDC, options),
            ),
            mock.patch.object(
                command, '_run_base_docker_setup',
                return_value=(setup_result, mock.Mock(), '/tmp/config.json'),
            ),
            mock.patch.object(
                command, '_run_integration_setup',
                side_effect=lambda *_: (events.append('compose') or 'record-uid', mock.Mock()),
            ),
            mock.patch.object(
                command, '_build_docker_compose_builder',
                return_value=compose_builder,
            ),
            mock.patch.object(
                command, '_generate_kubernetes_manifest_if_requested',
                side_effect=lambda *_args, **_kwargs: events.append('manifest'),
            ),
            mock.patch.object(
                command, '_move_mounted_oidc_token',
                side_effect=lambda *_: events.append('move'),
            ),
            mock.patch.object(
                command, '_print_success_message',
                side_effect=lambda *_: events.append('instructions'),
            ),
            redirect_stdout(StringIO()),
        ):
            command.execute(SimpleNamespace(server='keepersecurity.com'))

        self.assertEqual(events, ['compose', 'manifest', 'move', 'instructions'])

    def test_read_jwt_claims_extracts_issuer_and_subject_without_echoing_token(self):
        token = _jwt({
            'iss': 'https://id.example.test/',
            'sub': 'client-123@clients',
            'exp': int(time.time()) + 3600,
        })
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as token_file:
            token_file.write(token)
            token_path = token_file.name
        try:
            with redirect_stdout(StringIO()):
                claims = read_jwt_claims(token_path, 'test-setup')
        finally:
            os.unlink(token_path)

        self.assertEqual(claims['iss'], 'https://id.example.test/')
        self.assertEqual(claims['sub'], 'client-123@clients')

    def test_read_jwt_claims_rejects_expired_token(self):
        token = _jwt({
            'iss': 'https://id.example.test/',
            'sub': 'client-123@clients',
            'exp': int(time.time()) - 1,
        })
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as token_file:
            token_file.write(token)
            token_path = token_file.name
        try:
            with self.assertRaisesRegex(CommandError, 'already expired'):
                read_jwt_claims(token_path, 'test-setup')
        finally:
            os.unlink(token_path)

    def test_read_jwt_claims_rejects_non_numeric_expiration(self):
        for exp in ('123', True, float('nan')):
            with self.subTest(exp=exp), tempfile.NamedTemporaryFile(
                mode='w', delete=False
            ) as token_file:
                token_file.write(_jwt({
                    'iss': 'https://id.example.test/',
                    'sub': 'client-123@clients',
                    'exp': exp,
                }))
                token_path = token_file.name
            try:
                with self.assertRaisesRegex(CommandError, 'invalid exp claim'):
                    read_jwt_claims(token_path, 'test-setup')
            finally:
                os.unlink(token_path)

    def test_read_jwt_claims_checks_expected_audience(self):
        token = _jwt({
            'iss': 'https://id.example.test/',
            'sub': 'client-123@clients',
            'aud': ['https://other.example.test', 'https://keepersecurity.com'],
        })
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as token_file:
            token_file.write(token)
            token_path = token_file.name
        try:
            output = StringIO()
            with redirect_stdout(output):
                claims = read_jwt_claims(
                    token_path, 'test-setup', 'https://keepersecurity.com'
                )
            self.assertEqual(claims['aud'][-1], 'https://keepersecurity.com')
            self.assertIn('Required JWT audience: https://keepersecurity.com', output.getvalue())

            with self.assertRaisesRegex(CommandError, 'does not include the required Keeper audience'):
                read_jwt_claims(token_path, 'test-setup', 'https://wrong.example.test')
        finally:
            os.unlink(token_path)

    def test_oidc_setup_checks_keeper_audience_before_provisioning(self):
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as token_file:
            token_file.write(_jwt({
                'iss': 'https://id.example.test/',
                'sub': 'client-123@clients',
                'aud': 'https://wrong.example.test',
            }))
            token_path = token_file.name
        try:
            with self.assertRaisesRegex(CommandError, 'required Keeper audience'):
                DockerSetupBase.collect_login_options(
                    login_flow='oidc',
                    oidc_token_file=token_path,
                    keeper_server='keepersecurity.com',
                    command_name='test-setup',
                    params=SimpleNamespace(is_enterprise_admin=False),
                )
        finally:
            os.unlink(token_path)

    def test_missing_jwt_path_prompts_again_and_continues(self):
        token = _jwt({
            'iss': 'https://id.example.test/',
            'sub': 'client-123@clients',
        })
        with tempfile.TemporaryDirectory() as temp_dir:
            token_path = os.path.join(temp_dir, 'valid.jwt')
            missing_path = os.path.join(temp_dir, 'missing.jwt')
            with open(token_path, 'w', encoding='utf-8') as token_file:
                token_file.write(token)
            os.chmod(token_path, 0o600)
            output = StringIO()
            with mock.patch('builtins.input', return_value=token_path) as mock_input:
                with redirect_stdout(output):
                    mode, options = DockerSetupBase.collect_login_options(
                        login_flow='oidc',
                        oidc_token_file=missing_path,
                        oidc_token_source='record',
                        oidc_jwks_uri='',
                        command_name='test-setup',
                        params=SimpleNamespace(is_enterprise_admin=False),
                    )

        self.assertEqual(mode, DockerLoginMode.OIDC)
        self.assertEqual(options.token_path, token_path)
        self.assertEqual(mock_input.call_count, 1)
        self.assertIn('OIDC token file not found', output.getvalue())
        self.assertIn('JWT file path?', mock_input.call_args.args[0])

    def test_expired_jwt_path_prompts_again_and_continues(self):
        expired_token = _jwt({
            'iss': 'https://id.example.test/',
            'sub': 'client-123@clients',
            'exp': int(time.time()) - 60,
        })
        valid_token = _jwt({
            'iss': 'https://id.example.test/',
            'sub': 'client-123@clients',
        })
        with tempfile.TemporaryDirectory() as temp_dir:
            expired_path = os.path.join(temp_dir, 'expired.jwt')
            valid_path = os.path.join(temp_dir, 'valid.jwt')
            for path, token in ((expired_path, expired_token), (valid_path, valid_token)):
                with open(path, 'w', encoding='utf-8') as token_file:
                    token_file.write(token)
                os.chmod(path, 0o600)
            output = StringIO()
            with mock.patch('builtins.input', return_value=valid_path) as mock_input:
                with redirect_stdout(output):
                    mode, options = DockerSetupBase.collect_login_options(
                        login_flow='oidc',
                        oidc_token_file=expired_path,
                        oidc_token_source='record',
                        oidc_jwks_uri='',
                        command_name='test-setup',
                        params=SimpleNamespace(is_enterprise_admin=False),
                    )

        self.assertEqual(mode, DockerLoginMode.OIDC)
        self.assertEqual(options.token_path, valid_path)
        self.assertEqual(mock_input.call_count, 1)
        self.assertIn('already expired', output.getvalue())

    def test_noninteractive_oidc_uses_supplied_options_without_prompting(self):
        token = _jwt({
            'iss': 'https://cluster.example.test/',
            'sub': 'system:serviceaccount:keeper-oidc:commander',
            'aud': 'https://keepersecurity.com',
        })
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as token_file:
            token_file.write(token)
            token_path = token_file.name
        try:
            os.chmod(token_path, 0o600)
            with (
                mock.patch.object(DockerSetupBase, '_is_interactive', return_value=False),
                mock.patch('builtins.input') as mock_input,
            ):
                mode, options = DockerSetupBase.collect_login_options(
                    login_flow='oidc',
                    oidc_token_file=token_path,
                    oidc_token_source='mounted',
                    oidc_jwks_uri='',
                    generate_kubernetes_manifest=True,
                    kubernetes_namespace='keeper-oidc',
                    kubernetes_service_account='commander',
                    command_name='test-setup',
                    params=SimpleNamespace(is_enterprise_admin=False),
                    keeper_server='keepersecurity.com',
                )
        finally:
            os.unlink(token_path)

        self.assertEqual(mode, DockerLoginMode.OIDC)
        self.assertTrue(options.generate_kubernetes_manifest)
        self.assertEqual(options.kubernetes_namespace, 'keeper-oidc')
        self.assertEqual(options.kubernetes_service_account, 'commander')
        mock_input.assert_not_called()

    def test_noninteractive_oidc_reports_missing_or_expired_jwt_without_prompting(self):
        expired_token = _jwt({
            'iss': 'https://id.example.test/',
            'sub': 'client-123@clients',
            'exp': int(time.time()) - 60,
        })
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as token_file:
            token_file.write(expired_token)
            token_path = token_file.name
        try:
            os.chmod(token_path, 0o600)
            with (
                mock.patch.object(DockerSetupBase, '_is_interactive', return_value=False),
                mock.patch('builtins.input') as mock_input,
                self.assertRaisesRegex(CommandError, 'already expired'),
            ):
                DockerSetupBase.collect_login_options(
                    login_flow='oidc',
                    oidc_token_file=token_path,
                    command_name='test-setup',
                    params=SimpleNamespace(is_enterprise_admin=False),
                )
            mock_input.assert_not_called()

            with (
                mock.patch.object(DockerSetupBase, '_is_interactive', return_value=False),
                mock.patch('builtins.input') as mock_input,
                self.assertRaisesRegex(CommandError, '--oidc-token-file'),
            ):
                DockerSetupBase.collect_login_options(
                    login_flow='oidc',
                    command_name='test-setup',
                    params=SimpleNamespace(is_enterprise_admin=False),
                )
            mock_input.assert_not_called()
        finally:
            os.unlink(token_path)

    def test_read_jwt_claims_rejects_missing_or_invalid_audience(self):
        for audience in (None, 42, ['https://keepersecurity.com', 42]):
            claims = {
                'iss': 'https://id.example.test/',
                'sub': 'client-123@clients',
            }
            if audience is not None:
                claims['aud'] = audience
            with self.subTest(audience=audience), tempfile.NamedTemporaryFile(
                mode='w', delete=False
            ) as token_file:
                token_file.write(_jwt(claims))
                token_path = token_file.name
            try:
                with self.assertRaisesRegex(CommandError, 'missing or invalid aud claim'):
                    read_jwt_claims(
                        token_path, 'test-setup', 'https://keepersecurity.com'
                    )
            finally:
                os.unlink(token_path)

    def test_read_jwt_claims_rejects_future_or_invalid_not_before(self):
        for nbf in (time.time() + 60, '123', True, float('nan')):
            with self.subTest(nbf=nbf), tempfile.NamedTemporaryFile(
                mode='w', delete=False
            ) as token_file:
                token_file.write(_jwt({
                    'iss': 'https://id.example.test/',
                    'sub': 'client-123@clients',
                    'nbf': nbf,
                }))
                token_path = token_file.name
            try:
                expected_error = 'not valid yet' if isinstance(nbf, float) and nbf > time.time() else 'invalid nbf'
                with self.assertRaisesRegex(CommandError, expected_error):
                    read_jwt_claims(token_path, 'test-setup')
            finally:
                os.unlink(token_path)

    def test_read_jwt_claims_warns_with_chmod_command_for_insecure_permissions(self):
        token = _jwt({'iss': 'https://id.example.test/', 'sub': 'client-123@clients'})
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as token_file:
            token_file.write(token)
            token_path = token_file.name
        try:
            os.chmod(token_path, 0o644)
            output = StringIO()
            with redirect_stdout(output):
                read_jwt_claims(token_path, 'test-setup')
        finally:
            os.unlink(token_path)

        self.assertIn(f'chmod 600 {token_path}', output.getvalue())
        self.assertNotIn('before continuing', output.getvalue())

    @mock.patch('keepercommander.service.docker.federated_setup.api.sync_down')
    @mock.patch('keepercommander.service.docker.federated_setup.record_management.update_record')
    @mock.patch('keepercommander.service.docker.federated_setup.attachment.upload_attachments')
    @mock.patch('keepercommander.service.docker.federated_setup.attachment.FileUploadTask')
    @mock.patch('keepercommander.service.docker.federated_setup.remove_managed_login_artifacts')
    @mock.patch('keepercommander.service.docker.federated_setup.vault.KeeperRecord.load')
    def test_mounted_token_uploads_only_federated_config(
        self,
        mock_load_record,
        _remove_artifacts,
        mock_file_upload_task,
        mock_upload_attachments,
        _update_record,
        _sync_down,
    ):
        record = mock.Mock(spec=vault.TypedRecord)
        mock_load_record.return_value = record
        mock_file_upload_task.side_effect = lambda path: SimpleNamespace(path=path)
        with redirect_stdout(StringIO()):
            upload_federated_artifacts(
                mock.Mock(),
                'record-uid',
                '/tmp/federated-config.json',
                None,
                'test-setup',
            )

        tasks = mock_upload_attachments.call_args.args[2]
        self.assertEqual(len(tasks), 1)
        self.assertEqual(tasks[0].path, '/tmp/federated-config.json')
        self.assertEqual(tasks[0].name, DockerSetupConstants.FEDERATED_CONFIG_FILENAME)
        self.assertEqual(tasks[0].title, DockerSetupConstants.FEDERATED_CONFIG_FILENAME)

    @mock.patch('keepercommander.service.docker.federated_setup.KSMCommand.add_federated_client')
    @mock.patch('keepercommander.service.docker.federated_setup.KSMCommand.get_app_info',
                return_value=[mock.Mock(clients=[])])
    def test_federated_client_is_registered_for_vault_session_with_data_key(
        self, _get_app_info, mock_add_client
    ):
        def write_config(**kwargs):
            with open(kwargs['config_file'], 'w', encoding='utf-8') as config_file:
                config_file.write('{"authType":"oauth","dataKey":"secret"}')

        mock_add_client.side_effect = write_config
        with tempfile.TemporaryDirectory() as config_dir:
            with mock.patch(
                'keepercommander.service.docker.federated_setup.utils.get_default_path',
                return_value=config_dir,
            ):
                config_path, client_name = create_federated_config(
                    mock.Mock(),
                    'app-uid',
                    FederatedSetupOptions(
                        token_path='/tmp/provider.jwt',
                        issuer='https://id.example.test/',
                        subject='client-123@clients',
                        jwks_uri='https://id.example.test/.well-known/jwks.json',
                    ),
                    'test-setup',
                )
            try:
                call_kwargs = mock_add_client.call_args.kwargs
                self.assertEqual(call_kwargs['access_type'], 'vault-session')
                self.assertTrue(call_kwargs['include_data_key'])
                self.assertEqual(call_kwargs['issuer'], 'https://id.example.test/')
                self.assertEqual(call_kwargs['subject'], 'client-123@clients')
                self.assertEqual(
                    call_kwargs['jwks_uri'],
                    'https://id.example.test/.well-known/jwks.json',
                )
                self.assertEqual(os.path.dirname(config_path), config_dir)
                self.assertTrue(os.path.basename(config_path).startswith('federated-config-'))
                self.assertEqual(client_name, 'Commander Service Mode - Federated Client')
                self.assertEqual(stat.S_IMODE(os.stat(config_path).st_mode), 0o600)
            finally:
                os.unlink(config_path)

    @mock.patch(
        'keepercommander.service.docker.federated_setup.remove_managed_federated_client'
    )
    @mock.patch(
        'keepercommander.service.docker.federated_setup._prepare_federated_client_name',
        return_value=DockerSetupConstants.DEFAULT_FEDERATED_CLIENT_NAME,
    )
    @mock.patch('keepercommander.service.docker.federated_setup.KSMCommand.add_federated_client')
    def test_access_denial_has_actionable_federated_login_error(
        self, mock_add_client, _prepare_name, _remove_client
    ):
        error = KeeperApiError(
            'access_denied',
            'You do not have the required privilege to perform this operation.',
        )
        error.additional_info = 'The request is not permitted.'
        mock_add_client.side_effect = error

        with tempfile.TemporaryDirectory() as config_dir:
            with mock.patch(
                'keepercommander.service.docker.federated_setup.utils.get_default_path',
                return_value=config_dir,
            ):
                with self.assertRaisesRegex(
                    CommandError, 'If this account is an enterprise administrator'
                ):
                    create_federated_config(
                        mock.Mock(),
                        'app-uid',
                        FederatedSetupOptions(
                            token_path='/tmp/provider.jwt',
                            issuer='https://id.example.test/',
                            subject='client-123@clients',
                        ),
                        'slack-app-setup',
                    )

            self.assertEqual(os.listdir(config_dir), [])

    @mock.patch('keepercommander.service.docker.federated_setup.KSMCommand.remove_client')
    @mock.patch('keepercommander.service.docker.federated_setup.KSMCommand.add_federated_client')
    @mock.patch('keepercommander.service.docker.federated_setup.KSMCommand.get_app_info')
    def test_rerun_replaces_only_matching_federated_client_before_create(
        self, mock_get_app_info, mock_add_client, mock_remove_client
    ):
        client_name = DockerSetupConstants.DEFAULT_FEDERATED_CLIENT_NAME
        matching_client = SimpleNamespace(
            id=client_name,
            authType=APIRequest_pb2.APP_CLIENT_AUTH_OAUTH,
            allowedAccessType=APIRequest_pb2.APP_CLIENT_ACCESS_VAULT_SESSION,
            appClientType=enterprise_pb2.GENERAL,
            oauthBinding=SimpleNamespace(
                issuer='https://id.example.test/',
                subject='client-123@clients',
            ),
        )
        mock_get_app_info.side_effect = [
            [SimpleNamespace(clients=[matching_client])],
            [SimpleNamespace(clients=[])],
        ]
        mock_add_client.side_effect = lambda **kwargs: Path(kwargs['config_file']).write_text(
            '{"authType":"oauth"}',
            encoding='utf-8',
        )
        with tempfile.TemporaryDirectory() as config_dir:
            with mock.patch(
                'keepercommander.service.docker.federated_setup.utils.get_default_path',
                return_value=config_dir,
            ):
                config_path, generated_name = create_federated_config(
                    mock.Mock(),
                    'app-uid',
                    FederatedSetupOptions(
                        token_path='/tmp/provider.jwt',
                        issuer='https://id.example.test/',
                        subject='client-123@clients',
                    ),
                    'test-setup',
                )
            os.unlink(config_path)

        self.assertEqual(generated_name, client_name)
        mock_remove_client.assert_called_once_with(
            mock.ANY, 'app-uid', [client_name], force=True
        )
        mock_add_client.assert_called_once()

    @mock.patch('keepercommander.service.docker.federated_setup.KSMCommand.remove_client')
    @mock.patch('keepercommander.service.docker.federated_setup.KSMCommand.get_app_info')
    def test_does_not_revoke_same_named_federated_client_with_other_binding(
        self, mock_get_app_info, mock_remove_client
    ):
        client_name = DockerSetupConstants.DEFAULT_FEDERATED_CLIENT_NAME
        mock_get_app_info.return_value = [SimpleNamespace(clients=[SimpleNamespace(
            id=client_name,
            authType=APIRequest_pb2.APP_CLIENT_AUTH_OAUTH,
            allowedAccessType=APIRequest_pb2.APP_CLIENT_ACCESS_VAULT_SESSION,
            appClientType=enterprise_pb2.GENERAL,
            oauthBinding=SimpleNamespace(
                issuer='https://other.example.test/',
                subject='other-client@clients',
            ),
        )])]

        from keepercommander.service.docker.federated_setup import _prepare_federated_client_name

        with self.assertRaisesRegex(CommandError, 'different OIDC binding'):
            _prepare_federated_client_name(
                mock.Mock(),
                'app-uid',
                'https://id.example.test/',
                'client-123@clients',
                'test-setup',
            )

        mock_remove_client.assert_not_called()

    @mock.patch('keepercommander.service.docker.federated_setup.KSMCommand.remove_client')
    @mock.patch('keepercommander.service.docker.federated_setup.KSMCommand.get_app_info')
    @mock.patch(
        'keepercommander.service.docker.federated_setup.KSMCommand.add_federated_client',
        side_effect=RuntimeError('config write failed'),
    )
    def test_federated_client_is_revoked_if_config_write_fails(
        self, _add_client, mock_get_app_info, mock_remove_client
    ):
        client_name = DockerSetupConstants.DEFAULT_FEDERATED_CLIENT_NAME
        managed_client = SimpleNamespace(
            id=client_name,
            authType=APIRequest_pb2.APP_CLIENT_AUTH_OAUTH,
            allowedAccessType=APIRequest_pb2.APP_CLIENT_ACCESS_VAULT_SESSION,
            appClientType=enterprise_pb2.GENERAL,
            oauthBinding=SimpleNamespace(
                issuer='https://id.example.test/',
                subject='client-123@clients',
            ),
        )
        mock_get_app_info.side_effect = [
            [SimpleNamespace(clients=[])],
            [SimpleNamespace(clients=[])],
            [SimpleNamespace(clients=[managed_client])],
        ]
        with tempfile.TemporaryDirectory() as config_dir:
            with mock.patch(
                'keepercommander.service.docker.federated_setup.utils.get_default_path',
                return_value=config_dir,
            ):
                with self.assertRaisesRegex(CommandError, 'config write failed'):
                    create_federated_config(
                        mock.Mock(),
                        'app-uid',
                        FederatedSetupOptions(
                            token_path='/tmp/provider.jwt',
                            issuer='https://id.example.test/',
                            subject='client-123@clients',
                        ),
                        'test-setup',
                    )

            self.assertEqual(os.listdir(config_dir), [])
        mock_remove_client.assert_called_once_with(
            mock.ANY, 'app-uid', [client_name], force=True
        )

    @mock.patch('keepercommander.service.docker.federated_setup.KSMCommand.remove_client')
    @mock.patch('keepercommander.service.docker.federated_setup.KSMCommand.get_app_info')
    def test_removes_only_setup_managed_vault_session_clients(
        self, mock_get_app_info, mock_remove_client
    ):
        def client(name, auth_type=APIRequest_pb2.APP_CLIENT_AUTH_OAUTH,
                   access_type=APIRequest_pb2.APP_CLIENT_ACCESS_VAULT_SESSION,
                   client_type=enterprise_pb2.GENERAL,
                   issuer='https://id.example.test/',
                   subject='client-123@clients'):
            return SimpleNamespace(
                id=name,
                authType=auth_type,
                allowedAccessType=access_type,
                appClientType=client_type,
                oauthBinding=SimpleNamespace(issuer=issuer, subject=subject),
            )

        managed_name = DockerSetupConstants.DEFAULT_FEDERATED_CLIENT_NAME
        suffixed_name = f'{managed_name} a1b2c3d4'
        mock_get_app_info.return_value = [SimpleNamespace(clients=[
            client(managed_name),
            client(suffixed_name),
            client('User-created client'),
            client(f'{managed_name} cafebabe', issuer='https://other.example.test/'),
            client(f'{managed_name} not-a-hex-suffix'),
            client(f'{managed_name} deadbeef', access_type=APIRequest_pb2.APP_CLIENT_ACCESS_SECRETS_MANAGER),
        ])]

        remove_managed_federated_clients(
            mock.Mock(),
            'app-uid',
            keep_client_name=suffixed_name,
            issuer='https://id.example.test/',
            subject='client-123@clients',
        )

        mock_remove_client.assert_called_once_with(mock.ANY, 'app-uid', [managed_name], force=True)

    @mock.patch('keepercommander.service.docker.federated_setup.KSMCommand.remove_client')
    @mock.patch('keepercommander.service.docker.federated_setup.KSMCommand.get_app_info')
    def test_failed_setup_can_revoke_only_its_new_managed_client(
        self, mock_get_app_info, mock_remove_client
    ):
        name = f'{DockerSetupConstants.DEFAULT_FEDERATED_CLIENT_NAME} a1b2c3d4'
        mock_get_app_info.return_value = [SimpleNamespace(clients=[SimpleNamespace(
            id=name,
            authType=APIRequest_pb2.APP_CLIENT_AUTH_OAUTH,
            allowedAccessType=APIRequest_pb2.APP_CLIENT_ACCESS_VAULT_SESSION,
            appClientType=enterprise_pb2.GENERAL,
            oauthBinding=SimpleNamespace(
                issuer='https://id.example.test/',
                subject='client-123@clients',
            ),
        )])]

        remove_managed_federated_client(
            mock.Mock(),
            'app-uid',
            name,
            'https://id.example.test/',
            'client-123@clients',
        )

        mock_remove_client.assert_called_once_with(mock.ANY, 'app-uid', [name], force=True)

    @mock.patch('builtins.input', return_value='1')
    def test_config_setup_prompt_explains_both_login_paths(self, mock_input):
        output = StringIO()
        stdin = mock.Mock()
        stdin.isatty.return_value = True
        with mock.patch('sys.stdin', stdin), redirect_stdout(output):
            mode = DockerSetupBase._select_login_mode(None, 'test-setup')

        rendered = output.getvalue()
        self.assertEqual(mode, DockerLoginMode.KSM)
        self.assertIn('Config Setup', rendered)
        self.assertIn('1. Commander config.json', rendered)
        self.assertIn('2. Federated OIDC', rendered)
        prompt = mock_input.call_args.args[0]
        self.assertIn('[Press Enter for 1] (1/2):', prompt)
        self.assertIn(bcolors.OKBLUE, prompt)
        self.assertNotIn('(y/n)', prompt)
        self.assertNotIn('KSM config.json (existing flow)', rendered)
        self.assertNotIn('existing flow', rendered)

    @mock.patch('builtins.input', return_value='2')
    def test_config_setup_prompt_selects_federated_oidc(self, _input):
        stdin = mock.Mock()
        stdin.isatty.return_value = True
        with mock.patch('sys.stdin', stdin), redirect_stdout(StringIO()):
            self.assertEqual(
                DockerSetupBase._select_login_mode(None, 'test-setup'),
                DockerLoginMode.OIDC,
            )

    def test_config_setup_defaults_to_ksm_without_interactive_stdin(self):
        with (
            mock.patch.object(DockerSetupBase, '_is_interactive', return_value=False),
            mock.patch('builtins.input') as mock_input,
        ):
            self.assertEqual(
                DockerSetupBase._select_login_mode(None, 'test-setup'),
                DockerLoginMode.KSM,
            )
        mock_input.assert_not_called()

    def test_oidc_jwt_prompt_explains_provider_token_and_expiry(self):
        token = _jwt({
            'iss': 'https://id.example.test/',
            'sub': 'client-123@clients',
            'exp': int(time.time()) + 3600,
        })
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as token_file:
            token_file.write(token)
            token_path = token_file.name
        try:
            output = StringIO()
            with mock.patch('builtins.input', side_effect=['1', '']) as mock_input, redirect_stdout(output):
                mode, options = DockerSetupBase.collect_login_options(
                    login_flow='oidc',
                    oidc_token_file=token_path,
                    command_name='test-setup',
                    params=SimpleNamespace(is_enterprise_admin=False),
                    default_oidc_token_file='/tmp/.keeper/oidc-token/token.jwt',
                )
            rendered = output.getvalue()
        finally:
            os.unlink(token_path)

        self.assertEqual(mode, DockerLoginMode.OIDC)
        self.assertEqual(options.token_path, os.path.abspath(token_path))
        self.assertIn('provider-issued JWT', rendered)
        self.assertIn('expires within 24 hours', rendered)
        self.assertNotIn('not refreshed automatically', rendered)
        self.assertEqual(mock_input.call_count, 2)  # Token source and optional JWKS URI.
        jwks_prompt = mock_input.call_args_list[1].args[0]
        self.assertIn('JWKS URI?', jwks_prompt)
        self.assertIn(bcolors.OKBLUE, jwks_prompt)
        self.assertIn('OIDC JWKS URI (optional)', rendered)

    def test_oidc_jwt_path_defaults_to_mounted_token_location(self):
        token = _jwt({
            'iss': 'https://id.example.test/',
            'sub': 'client-123@clients',
        })
        with tempfile.TemporaryDirectory() as config_dir:
            token_directory = os.path.join(config_dir, 'oidc-token')
            os.makedirs(token_directory)
            default_token_path = os.path.join(token_directory, 'token.jwt')
            with open(default_token_path, 'w', encoding='utf-8') as token_file:
                token_file.write(token)
            os.chmod(default_token_path, 0o600)
            output = StringIO()
            with mock.patch(
                'builtins.input', side_effect=['', '1', '']
            ) as mock_input:
                with mock.patch(
                    'keepercommander.service.docker.setup_base.runtime_mounted_token_directory',
                    return_value=token_directory,
                ), redirect_stdout(output):
                    mode, options = DockerSetupBase.collect_login_options(
                        login_flow='oidc',
                        command_name='test-setup',
                    params=SimpleNamespace(is_enterprise_admin=False),
                    )

        self.assertEqual(mode, DockerLoginMode.OIDC)
        self.assertEqual(options.token_path, default_token_path)
        self.assertIn(default_token_path, mock_input.call_args_list[0].args[0])
        self.assertIn(bcolors.OKBLUE, mock_input.call_args_list[0].args[0])
        self.assertEqual(mock_input.call_count, 3)  # JWT path, source, and JWKS URI.

    def test_mounted_oidc_jwt_is_moved_only_when_setup_is_finalized(self):
        token = _jwt({
            'iss': 'https://cluster.example.test/',
            'sub': 'system:serviceaccount:keeper-oidc:commander',
            'aud': 'https://keepersecurity.com',
        })
        with tempfile.TemporaryDirectory() as temp_dir:
            source = os.path.join(temp_dir, 'provider.jwt')
            keeper_dir = os.path.join(temp_dir, '.keeper')
            with open(source, 'w', encoding='utf-8') as token_file:
                token_file.write(token)
            os.chmod(source, 0o600)
            output = StringIO()
            with (
                mock.patch('builtins.input', side_effect=['2', '', '', '']) as mock_input,
                mock.patch(
                    'keepercommander.service.docker.federated_setup.utils.get_default_path',
                    return_value=keeper_dir,
                ),
                redirect_stdout(output),
            ):
                mode, options = DockerSetupBase.collect_login_options(
                    login_flow='oidc',
                    oidc_token_file=source,
                    command_name='test-setup',
                    params=SimpleNamespace(is_enterprise_admin=False),
                    keeper_server='keepersecurity.com',
                )

            expected_path = os.path.join(keeper_dir, 'oidc-token', 'token.jwt')
            self.assertEqual(mode, DockerLoginMode.OIDC)
            self.assertEqual(options.token_source, OidcTokenSource.RUNTIME_MOUNT)
            self.assertTrue(options.generate_kubernetes_manifest)
            self.assertEqual(options.token_path, source)
            self.assertTrue(os.path.exists(source))
            self.assertFalse(os.path.exists(expected_path))
            self.assertNotIn('JWT moved to', output.getvalue())

            with mock.patch(
                'keepercommander.service.docker.federated_setup.utils.get_default_path',
                return_value=keeper_dir,
            ):
                DockerSetupBase._move_mounted_oidc_token(options, 'test-setup')

            self.assertEqual(options.token_path, source)
            self.assertFalse(os.path.exists(source))
            with open(expected_path, encoding='utf-8') as mounted_file:
                self.assertEqual(mounted_file.read(), token)
            self.assertEqual(stat.S_IMODE(os.stat(expected_path).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(expected_path)).st_mode), 0o700)
            self.assertEqual(mock_input.call_count, 4)
            self.assertIn(
                '[Press Enter for Yes]',
                mock_input.call_args_list[2].args[0],
            )

    def test_declining_inferred_kubernetes_identity_prompts_for_namespace_and_account(self):
        token = _jwt({
            'iss': 'https://cluster.example.test/',
            'sub': 'system:serviceaccount:keeper-oidc:commander',
            'aud': 'https://keepersecurity.com',
        })
        with tempfile.TemporaryDirectory() as temp_dir:
            source = os.path.join(temp_dir, 'provider.jwt')
            with open(source, 'w', encoding='utf-8') as token_file:
                token_file.write(token)
            os.chmod(source, 0o600)
            answers = [
                'https://cluster.example.test/openid/v1/jwks',
                'y',
                'n',
                'keeper-oidc',
                'commander',
            ]
            output = StringIO()
            with (
                mock.patch('builtins.input', side_effect=answers) as mock_input,
                mock.patch(
                    'keepercommander.service.docker.federated_setup.utils.get_default_path',
                    return_value=os.path.join(temp_dir, '.keeper'),
                ),
                redirect_stdout(output),
            ):
                mode, options = DockerSetupBase.collect_login_options(
                    login_flow='oidc',
                    oidc_token_file=source,
                    oidc_token_source='mounted',
                    command_name='test-setup',
                    params=SimpleNamespace(is_enterprise_admin=False),
                    keeper_server='keepersecurity.com',
                )

        self.assertEqual(mode, DockerLoginMode.OIDC)
        self.assertTrue(options.generate_kubernetes_manifest)
        self.assertEqual(options.kubernetes_namespace, 'keeper-oidc')
        self.assertEqual(options.kubernetes_service_account, 'commander')
        self.assertEqual(mock_input.call_count, 5)
        prompts = [call.args[0] for call in mock_input.call_args_list]
        self.assertIn('JWKS URI?', prompts[0])
        self.assertIn('Generate a Kubernetes manifest?', prompts[1])
        self.assertIn('Use this Kubernetes identity?', prompts[2])
        self.assertIn('Kubernetes namespace?', prompts[3])
        self.assertIn('Kubernetes ServiceAccount?', prompts[4])

    def test_kubernetes_yes_no_prompts_retry_on_invalid_input(self):
        token = _jwt({
            'iss': 'https://cluster.example.test/',
            'sub': 'system:serviceaccount:keeper-oidc:commander',
        })
        with tempfile.TemporaryDirectory() as temp_dir:
            source = os.path.join(temp_dir, 'provider.jwt')
            with open(source, 'w', encoding='utf-8') as token_file:
                token_file.write(token)
            os.chmod(source, 0o600)
            output = StringIO()
            with (
                mock.patch(
                    'builtins.input',
                    side_effect=['maybe', 'y', 'maybe', ''],
                ) as mock_input,
                mock.patch(
                    'keepercommander.service.docker.federated_setup.utils.get_default_path',
                    return_value=os.path.join(temp_dir, '.keeper'),
                ),
                redirect_stdout(output),
            ):
                mode, options = DockerSetupBase.collect_login_options(
                    login_flow='oidc',
                    oidc_token_file=source,
                    oidc_token_source='mounted',
                    oidc_jwks_uri='',
                    command_name='test-setup',
                    params=SimpleNamespace(is_enterprise_admin=False),
                )

        self.assertEqual(mode, DockerLoginMode.OIDC)
        self.assertTrue(options.generate_kubernetes_manifest)
        self.assertEqual(options.kubernetes_namespace, 'keeper-oidc')
        self.assertEqual(options.kubernetes_service_account, 'commander')
        self.assertEqual(mock_input.call_count, 4)
        self.assertEqual(output.getvalue().count('Error: Enter y, n'), 2)

    def test_manual_kubernetes_identity_must_match_jwt_subject(self):
        token = _jwt({
            'iss': 'https://cluster.example.test/',
            'sub': 'system:serviceaccount:keeper-oidc:commander',
        })
        with tempfile.TemporaryDirectory() as temp_dir:
            source = os.path.join(temp_dir, 'provider.jwt')
            with open(source, 'w', encoding='utf-8') as token_file:
                token_file.write(token)
            os.chmod(source, 0o600)
            with (
                mock.patch(
                    'builtins.input',
                    side_effect=['', 'y', 'n', 'other-namespace', 'commander'],
                ),
                mock.patch(
                    'keepercommander.service.docker.federated_setup.utils.get_default_path',
                    return_value=os.path.join(temp_dir, '.keeper'),
                ),
                self.assertRaisesRegex(
                    CommandError, 'must match the OIDC subject in the JWT'
                ),
            ):
                DockerSetupBase.collect_login_options(
                    login_flow='oidc',
                    oidc_token_file=source,
                    oidc_token_source='mounted',
                    command_name='test-setup',
                    params=SimpleNamespace(is_enterprise_admin=False),
                )

    def test_mounted_oidc_cli_options_need_no_local_jwt_prompt(self):
        token = _jwt({
            'iss': 'https://cluster.example.test/',
            'sub': 'system:serviceaccount:keeper-oidc:commander',
        })
        with tempfile.TemporaryDirectory() as temp_dir:
            source = os.path.join(temp_dir, 'provider.jwt')
            with open(source, 'w', encoding='utf-8') as token_file:
                token_file.write(token)
            os.chmod(source, 0o600)
            with (
                mock.patch('builtins.input', return_value='n') as mock_input,
                mock.patch(
                    'keepercommander.service.docker.federated_setup.utils.get_default_path',
                    return_value=os.path.join(temp_dir, '.keeper'),
                ),
            ):
                mode, options = DockerSetupBase.collect_login_options(
                    login_flow='oidc',
                    oidc_token_file=source,
                    oidc_token_source='mounted',
                    oidc_issuer='https://cluster.example.test/',
                    oidc_subject='system:serviceaccount:keeper-oidc:commander',
                    oidc_jwks_uri='',
                    command_name='test-setup',
                    params=SimpleNamespace(is_enterprise_admin=False),
                )

        self.assertEqual(mode, DockerLoginMode.OIDC)
        self.assertEqual(options.token_source, OidcTokenSource.RUNTIME_MOUNT)
        self.assertEqual(options.token_path, source)
        self.assertIsNone(options.jwks_uri)
        self.assertEqual(mock_input.call_count, 1)
        self.assertIn(
            'Generate a Kubernetes manifest?',
            mock_input.call_args.args[0],
        )

    def test_oidc_prompts_for_issuer_and_subject_only_when_claims_are_missing(self):
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as token_file:
            token_file.write(_jwt({'aud': 'https://keepersecurity.com'}))
            token_path = token_file.name
        try:
            os.chmod(token_path, 0o600)
            with mock.patch(
                'builtins.input',
                side_effect=[
                    'https://id.example.test/',
                    'client-123@clients',
                    '1',
                    '',
                ],
            ) as mock_input, redirect_stdout(StringIO()):
                mode, options = DockerSetupBase.collect_login_options(
                    login_flow='oidc',
                    oidc_token_file=token_path,
                    command_name='test-setup',
                    params=SimpleNamespace(is_enterprise_admin=False),
                )
        finally:
            os.unlink(token_path)

        self.assertEqual(mode, DockerLoginMode.OIDC)
        self.assertEqual(options.issuer, 'https://id.example.test/')
        self.assertEqual(options.subject, 'client-123@clients')
        self.assertEqual(mock_input.call_count, 4)
        self.assertTrue(all(bcolors.OKBLUE in call.args[0] for call in mock_input.call_args_list))

    @mock.patch('keepercommander.service.docker.setup_base.DockerSetupPrinter')
    @mock.patch('keepercommander.service.docker.setup_base.upload_federated_artifacts')
    @mock.patch('keepercommander.service.docker.setup_base.remove_managed_federated_clients')
    @mock.patch('keepercommander.service.docker.setup_base.create_federated_config')
    @mock.patch('keepercommander.service.docker.setup_base.RecordHandler.has_file_storage',
                return_value=True)
    def test_setup_steps_provision_oidc_files_instead_of_config_json(
        self, _has_storage, _create_config, mock_remove_clients, mock_upload, _printer
    ):
        setup = DockerSetupBase()
        options = FederatedSetupOptions(
            token_path='/tmp/provider.jwt',
            issuer='https://id.example.test/',
            subject='client-123@clients',
        )
        with tempfile.TemporaryDirectory() as config_dir:
            federated_config_path = os.path.join(config_dir, 'federated-config.json')
            with open(federated_config_path, 'w', encoding='utf-8') as config_file:
                config_file.write('{"dataKey":"secret"}')
            _create_config.return_value = (
                federated_config_path,
                'Commander Service Mode - Federated Client',
            )
            with (
                mock.patch.object(setup, '_setup_device') as mock_setup_device,
                mock.patch.object(setup, '_create_shared_folder', return_value='folder-uid'),
                mock.patch.object(setup, '_create_config_record', return_value='record-uid'),
                mock.patch.object(setup, '_create_ksm_app', return_value='app-uid'),
                mock.patch.object(setup, '_share_folder_with_app'),
                mock.patch.object(setup, '_create_client_device', return_value='ksm-b64'),
                mock.patch.object(setup, '_upload_config_file') as mock_upload_config,
            ):
                result = setup.run_setup_steps(
                    params=mock.Mock(),
                    folder_name='folder',
                    app_name='app',
                    record_name='record',
                    config_path=os.path.join(config_dir, 'config.json'),
                    timeout='30d',
                    skip_device_setup=True,
                    login_mode=DockerLoginMode.OIDC,
                    federated_options=options,
                    command_name='test-setup',
                )

        mock_setup_device.assert_not_called()
        mock_upload_config.assert_not_called()
        self.assertEqual(
            _create_config.call_args.kwargs['output_dir'],
            config_dir,
        )
        mock_upload.assert_called_once_with(
            mock.ANY, 'record-uid', federated_config_path, '/tmp/provider.jwt', 'test-setup'
        )
        mock_remove_clients.assert_called_once_with(
            mock.ANY, 'app-uid',
            keep_client_name='Commander Service Mode - Federated Client',
            issuer='https://id.example.test/',
            subject='client-123@clients',
        )
        self.assertEqual(result.login_mode, DockerLoginMode.OIDC)
        self.assertEqual(result.cleanup_paths, ['/tmp/provider.jwt'])
        self.assertFalse(os.path.exists(federated_config_path))
        self.assertEqual(result.b64_config, 'ksm-b64')

    @mock.patch('keepercommander.service.docker.setup_base.DockerSetupPrinter')
    @mock.patch('keepercommander.service.docker.setup_base.upload_federated_artifacts')
    @mock.patch('keepercommander.service.docker.setup_base.remove_managed_federated_clients')
    @mock.patch('keepercommander.service.docker.setup_base.create_federated_config')
    @mock.patch('keepercommander.service.docker.setup_base.RecordHandler.has_file_storage',
                return_value=True)
    def test_setup_steps_store_only_federated_config_for_mounted_token(
        self, _has_storage, _create_config, mock_remove_clients, mock_upload, _printer
    ):
        setup = DockerSetupBase()
        options = FederatedSetupOptions(
            token_path='/tmp/oidc-token/token.jwt',
            issuer='https://cluster.example.test/',
            subject='system:serviceaccount:keeper-oidc:commander',
            token_source=OidcTokenSource.RUNTIME_MOUNT,
        )
        with tempfile.TemporaryDirectory() as config_dir:
            federated_config_path = os.path.join(config_dir, 'federated-config.json')
            with open(federated_config_path, 'w', encoding='utf-8') as config_file:
                config_file.write('{"dataKey":"secret"}')
            _create_config.return_value = (
                federated_config_path,
                'Commander Service Mode - Federated Client',
            )
            with (
                mock.patch.object(setup, '_setup_device'),
                mock.patch.object(setup, '_create_shared_folder', return_value='folder-uid'),
                mock.patch.object(setup, '_create_config_record', return_value='record-uid'),
                mock.patch.object(setup, '_create_ksm_app', return_value='app-uid'),
                mock.patch.object(setup, '_share_folder_with_app'),
                mock.patch.object(setup, '_create_client_device', return_value='ksm-b64'),
                mock.patch.object(setup, '_upload_config_file') as mock_upload_config,
                mock.patch(
                    'keepercommander.service.docker.setup_base.runtime_mounted_token_directory',
                    return_value='/home/commander/.keeper/oidc-token',
                ),
            ):
                result = setup.run_setup_steps(
                    params=mock.Mock(),
                    folder_name='folder',
                    app_name='app',
                    record_name='record',
                    config_path=os.path.join(config_dir, 'config.json'),
                    timeout='30d',
                    skip_device_setup=True,
                    login_mode=DockerLoginMode.OIDC,
                    federated_options=options,
                    command_name='test-setup',
                )

        mock_upload_config.assert_not_called()
        mock_upload.assert_called_once_with(
            mock.ANY, 'record-uid', federated_config_path, None, 'test-setup'
        )
        self.assertEqual(result.oidc_token_source, OidcTokenSource.RUNTIME_MOUNT)
        self.assertEqual(
            result.oidc_token_mount_source,
            '/home/commander/.keeper/oidc-token',
        )
        self.assertEqual(result.cleanup_paths, [])
        self.assertFalse(os.path.exists(federated_config_path))

    @mock.patch('keepercommander.service.docker.setup_base.upload_federated_artifacts',
                side_effect=CommandError('test-setup', 'upload failed'))
    @mock.patch('keepercommander.service.docker.setup_base.remove_managed_federated_client')
    @mock.patch('keepercommander.service.docker.setup_base.create_federated_config')
    @mock.patch('keepercommander.service.docker.setup_base.RecordHandler.has_file_storage',
                return_value=True)
    def test_failed_oidc_upload_removes_local_federated_config(
        self, _has_storage, mock_create_config, mock_remove_client, _upload
    ):
        setup = DockerSetupBase()
        options = FederatedSetupOptions(
            token_path='/tmp/provider.jwt',
            issuer='https://id.example.test/',
            subject='client-123@clients',
        )
        with tempfile.TemporaryDirectory() as config_dir:
            federated_config_path = os.path.join(config_dir, 'federated-config.json')
            with open(federated_config_path, 'w', encoding='utf-8') as config_file:
                config_file.write('{"dataKey":"sensitive"}')
            mock_create_config.return_value = (
                federated_config_path,
                'Commander Service Mode - Federated Client',
            )

            with (
                mock.patch.object(setup, '_setup_device'),
                mock.patch.object(setup, '_create_shared_folder', return_value='folder-uid'),
                mock.patch.object(setup, '_create_config_record', return_value='record-uid'),
                mock.patch.object(setup, '_create_ksm_app', return_value='app-uid'),
                mock.patch.object(setup, '_share_folder_with_app'),
                mock.patch.object(setup, '_create_client_device', return_value='ksm-b64'),
            ):
                with redirect_stdout(StringIO()), self.assertRaisesRegex(
                    CommandError, 'upload failed'
                ):
                    setup.run_setup_steps(
                        params=mock.Mock(),
                        folder_name='folder',
                        app_name='app',
                        record_name='record',
                        config_path=os.path.join(config_dir, 'config.json'),
                        timeout='30d',
                        login_mode=DockerLoginMode.OIDC,
                        federated_options=options,
                        command_name='test-setup',
                    )

            self.assertFalse(os.path.exists(federated_config_path))
            mock_remove_client.assert_called_once_with(
                mock.ANY,
                'app-uid',
                'Commander Service Mode - Federated Client',
                'https://id.example.test/',
                'client-123@clients',
            )

    @mock.patch('keepercommander.service.docker.setup_base.RecordHandler.has_file_storage',
                return_value=True)
    def test_config_flow_removes_old_managed_federated_clients_after_upload(
        self, _has_storage
    ):
        setup = DockerSetupBase()
        events = []
        with (
            mock.patch.object(setup, '_create_shared_folder', return_value='folder-uid'),
            mock.patch.object(setup, '_create_config_record', return_value='record-uid'),
            mock.patch.object(setup, '_create_ksm_app', return_value='app-uid'),
            mock.patch.object(setup, '_share_folder_with_app'),
            mock.patch.object(setup, '_create_client_device', return_value='ksm-b64'),
            mock.patch.object(setup, '_upload_config_file', side_effect=lambda *args: events.append('upload')),
            mock.patch(
                'keepercommander.service.docker.setup_base.remove_managed_federated_clients',
                side_effect=lambda *args, **kwargs: events.append('revoke'),
            ),
        ):
            setup.run_setup_steps(
                params=mock.Mock(),
                folder_name='folder',
                app_name='app',
                record_name='record',
                config_path='/tmp/config.json',
                timeout='30d',
                skip_device_setup=True,
                login_mode=DockerLoginMode.KSM,
                command_name='test-setup',
            )

        self.assertEqual(events, ['upload'])


class TestFederatedDockerCompose(unittest.TestCase):
    def _config(self):
        return {
            'port': 8900,
            'commands': 'tree,ls',
            'queue_enabled': True,
            'ngrok_enabled': False,
            'ngrok_auth_token': '',
            'ngrok_custom_domain': '',
            'cloudflare_enabled': False,
            'cloudflare_tunnel_token': '',
            'cloudflare_custom_domain': '',
        }

    def _setup_result(
        self,
        login_mode,
        token_source=OidcTokenSource.KEEPER_RECORD,
        token_mount_source=None,
    ):
        return SetupResult(
            folder_uid='folder-uid',
            folder_name='folder',
            app_uid='app-uid',
            app_name='app',
            record_uid='docker-record',
            b64_config=base64.b64encode(b'{"clientId":"demo"}').decode('ascii'),
            login_mode=login_mode,
            oidc_token_source=token_source,
            oidc_token_mount_source=token_mount_source,
        )

    def test_oidc_environment_is_only_added_to_commander_service(self):
        setup_result = self._setup_result(DockerLoginMode.OIDC)
        builder = DockerComposeBuilder(
            setup_result,
            self._config(),
            commander_environment={'SLACK_RECORD': 'slack-record'},
        )
        result = builder.add_integration_service(
            service_name='slack-app',
            container_name='keeper-slack-app',
            image='keeper/slack-app:latest',
            record_uid='slack-record',
            record_env_key='SLACK_RECORD',
        ).build_dict()

        commander_env = result['services']['commander']['environment']
        sidecar_env = result['services']['slack-app']['environment']
        self.assertEqual(
            commander_env[DockerSetupConstants.FEDERATED_CONFIG_ENV],
            DockerSetupConstants.FEDERATED_CONFIG_CONTAINER_PATH,
        )
        self.assertEqual(
            commander_env[DockerSetupConstants.OIDC_TOKEN_ENV],
            DockerSetupConstants.OIDC_TOKEN_CONTAINER_PATH,
        )
        self.assertEqual(
            commander_env[DockerSetupConstants.OIDC_TOKEN_SOURCE_ENV],
            OidcTokenSource.KEEPER_RECORD.value,
        )
        self.assertEqual(
            commander_env[DockerSetupConstants.LOGIN_MODE_ENV],
            DockerLoginMode.OIDC.value,
        )
        self.assertEqual(sidecar_env['KSM_CONFIG'], KSM_CONFIG_PLACEHOLDER)
        self.assertEqual(sidecar_env['COMMANDER_RECORD'], 'docker-record')
        self.assertNotIn(DockerSetupConstants.FEDERATED_CONFIG_ENV, sidecar_env)
        self.assertNotIn(DockerSetupConstants.OIDC_TOKEN_ENV, sidecar_env)
        self.assertNotIn(DockerSetupConstants.OIDC_TOKEN_SOURCE_ENV, sidecar_env)

    def test_ksm_environment_remains_unchanged_for_existing_flow(self):
        setup_result = self._setup_result(DockerLoginMode.KSM)
        result = DockerComposeBuilder(setup_result, self._config()).build_dict()
        environment = result['services']['commander'].get('environment', {})
        self.assertNotIn(DockerSetupConstants.FEDERATED_CONFIG_ENV, environment)
        self.assertNotIn(DockerSetupConstants.OIDC_TOKEN_ENV, environment)
        self.assertNotIn(DockerSetupConstants.OIDC_TOKEN_SOURCE_ENV, environment)
        self.assertEqual(
            environment[DockerSetupConstants.LOGIN_MODE_ENV],
            DockerLoginMode.KSM.value,
        )
        self.assertIn(
            f'--ksm-config {KSM_CONFIG_PLACEHOLDER}',
            result['services']['commander']['command'],
        )
        self.assertNotIn('ksm-b64', result['services']['commander']['command'])

    def test_generated_compose_file_is_private(self):
        from keepercommander.service.commands.service_docker_setup import (
            ServiceDockerSetupCommand,
        )

        command = ServiceDockerSetupCommand()
        setup_result = self._setup_result(DockerLoginMode.KSM)
        original_directory = os.getcwd()
        with tempfile.TemporaryDirectory() as directory:
            try:
                os.chdir(directory)
                with mock.patch(
                    'keepercommander.service.docker.setup_base.utils.get_default_path',
                    return_value=os.path.join(directory, '.keeper'),
                ):
                    path = command.generate_and_save_docker_compose(
                        setup_result,
                        ServiceConfig(**self._config()),
                    )
            finally:
                os.chdir(original_directory)

            if os.name == 'posix':
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            with open(path, encoding='utf-8') as compose_file:
                compose = compose_file.read()
            self.assertNotIn(setup_result.b64_config, compose)
            self.assertIn('${KSM_CONFIG:?KSM_CONFIG_required}', compose)
            self.assertTrue(os.path.isfile(setup_result.ksm_config_base64_path))

    def test_mounted_oidc_compose_binds_keeper_token_directory_to_commander(self):
        with tempfile.TemporaryDirectory() as mount_source:
            setup_result = self._setup_result(
                DockerLoginMode.OIDC,
                OidcTokenSource.RUNTIME_MOUNT,
                mount_source,
            )
            result = DockerComposeBuilder(setup_result, self._config()).build_dict()

        environment = result['services']['commander']['environment']

        self.assertEqual(
            environment[DockerSetupConstants.OIDC_TOKEN_ENV],
            DockerSetupConstants.OIDC_TOKEN_CONTAINER_PATH,
        )
        self.assertEqual(
            environment[DockerSetupConstants.OIDC_TOKEN_SOURCE_ENV],
            OidcTokenSource.RUNTIME_MOUNT.value,
        )
        self.assertEqual(
            environment[DockerSetupConstants.LOGIN_MODE_ENV],
            DockerLoginMode.OIDC.value,
        )
        self.assertEqual(
            result['services']['commander']['volumes'],
            [{
                'type': 'bind',
                'source': mount_source,
                'target': DockerSetupConstants.OIDC_MOUNTED_TOKEN_CONTAINER_DIRECTORY,
                'read_only': True,
            }],
        )

    def test_specialized_compose_builders_keep_oidc_on_commander(self):
        from keepercommander.service.commands.service_now_app_setup import ServiceNowAppSetupCommand
        from keepercommander.service.commands.terraform_app_setup import TerraformAppSetupCommand

        setup_result = self._setup_result(DockerLoginMode.OIDC)
        config = ServiceConfig(
            port=8900,
            commands='tree,ls',
            queue_enabled=True,
            ngrok_enabled=False,
            ngrok_auth_token='',
            ngrok_custom_domain='',
            cloudflare_enabled=False,
            cloudflare_tunnel_token='',
            cloudflare_custom_domain='',
        )

        for command in (ServiceNowAppSetupCommand(), TerraformAppSetupCommand()):
            with self.subTest(command=type(command).__name__):
                compose = command.generate_docker_compose_yaml(setup_result, config)
                self.assertIn(
                    f'{DockerSetupConstants.FEDERATED_CONFIG_ENV}: '
                    f'{DockerSetupConstants.FEDERATED_CONFIG_CONTAINER_PATH}',
                    compose,
                )
                self.assertIn(
                    f'{DockerSetupConstants.OIDC_TOKEN_ENV}: '
                    f'{DockerSetupConstants.OIDC_TOKEN_CONTAINER_PATH}',
                    compose,
                )

    def test_oidc_cleanup_keeps_local_commander_config(self):
        output = StringIO()
        with redirect_stdout(output):
            DockerSetupPrinter.print_common_deployment_steps(
                '8900',
                '/home/user/.keeper/config.json',
                login_mode=DockerLoginMode.OIDC,
                cleanup_paths=['/tmp/provider.jwt'],
            )

        rendered = output.getvalue()
        compose_path = shlex.quote(os.path.abspath('docker-compose.yml'))
        self.assertIn('Step 2: Remove the local JWT file', rendered)
        self.assertIn('rm /tmp/provider.jwt', rendered)
        self.assertNotIn('JWT moved to', rendered)
        self.assertNotIn('federated-config.json', rendered)
        self.assertNotIn('config.json', rendered)
        self.assertIn(f'docker compose -f {compose_path} up -d', rendered)
        self.assertNotIn('rm /home/user/.keeper/config.json', rendered)

    def test_mounted_oidc_outputs_runtime_mount_instructions_without_jwt_cleanup(self):
        output = StringIO()
        with redirect_stdout(output):
            DockerSetupPrinter.print_common_deployment_steps(
                '8900',
                '/home/user/.keeper/config.json',
                login_mode=DockerLoginMode.OIDC,
                oidc_token_source=OidcTokenSource.RUNTIME_MOUNT,
                oidc_token_mount_source='/home/user/.keeper/oidc-token',
            )

        rendered = output.getvalue()
        compose_path = shlex.quote(os.path.abspath('docker-compose.yml'))
        self.assertIn('Step 2: Use the mounted JWT', rendered)
        self.assertIn('JWT moved to ', rendered)
        self.assertIn('/home/user/.keeper/oidc-token/token.jwt', rendered)
        self.assertIn('mounted read-only in Commander', rendered)
        self.assertNotIn('configure your token manager', rendered)
        self.assertNotIn('provider refresh token', rendered)
        self.assertNotIn('config.json', rendered)
        self.assertIn(f'docker compose -f {compose_path} up -d', rendered)
        self.assertNotIn('rm /', rendered)

    def test_ksm_cleanup_instruction_is_unchanged(self):
        output = StringIO()
        with redirect_stdout(output):
            DockerSetupPrinter.print_common_deployment_steps(
                '8900',
                '/home/user/.keeper/config.json',
                login_mode=DockerLoginMode.KSM,
            )
        rendered = output.getvalue()
        self.assertIn('rm /home/user/.keeper/config.json', rendered)
        self.assertNotIn('federated login files', rendered)

    def test_service_status_is_in_federated_login_command_allowlist(self):
        self.assertIn('service-status', FEDERATED_LOGIN_COMMANDS)


class TestDockerKsmPathValidation(unittest.TestCase):
    def test_accepts_kubernetes_projected_secret_symlink_path(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            volume = os.path.join(temp_dir, 'ksm-bootstrap')
            timestamped_dir = os.path.join(
                volume, '..2026_12_03_16_00_00.000000000'
            )
            os.makedirs(timestamped_dir)
            with open(os.path.join(timestamped_dir, 'ksm-config'), 'w', encoding='utf-8') as f:
                f.write('{"clientId":"example"}')

            os.symlink(
                os.path.basename(timestamped_dir),
                os.path.join(volume, '..data'),
            )
            os.symlink(
                os.path.join('..data', 'ksm-config'),
                os.path.join(volume, 'ksm-config'),
            )

            is_valid, resolved_path = docker_ksm_utility.validate_file_path(
                os.path.join(volume, 'ksm-config')
            )

            self.assertTrue(is_valid)
            self.assertEqual(
                resolved_path,
                os.path.realpath(os.path.join(timestamped_dir, 'ksm-config')),
            )

    def test_rejects_parent_directory_traversal(self):
        is_valid, resolved_path = docker_ksm_utility.validate_file_path(
            '/home/commander/.keeper/../config.json'
        )

        self.assertFalse(is_valid)
        self.assertIsNone(resolved_path)

    def test_rejects_paths_resolving_into_protected_system_directories(self):
        is_valid, resolved_path = docker_ksm_utility.validate_file_path('/etc/passwd')

        self.assertFalse(is_valid)
        self.assertIsNone(resolved_path)


class TestDockerKsmOidcAttachmentDownload(unittest.TestCase):
    @mock.patch('docker_ksm_utility.validate_file_path')
    @mock.patch('docker_ksm_utility._get_secret_by_uid_or_title')
    @mock.patch('docker_ksm_utility._initialize_secrets_manager')
    @mock.patch('docker_ksm_utility.check_ksm_dependency', return_value=True)
    def test_downloads_exact_attachment_with_private_permissions(
        self, _dependency, mock_initialize, mock_get_secret, mock_validate
    ):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = os.path.join(temp_dir, 'oidc-token.jwt')
            permissions_during_save = []

            class FakeFile:
                name = 'oidc-token.jwt'

                @staticmethod
                def save_file(path, _force):
                    with open(path, 'w', encoding='utf-8') as token_file:
                        token_file.write('header.payload.signature')
                    permissions_during_save.append(
                        stat.S_IMODE(os.stat(path).st_mode)
                    )

            mock_validate.side_effect = [(True, 'ksm-config.json'), (True, output_path)]
            mock_initialize.return_value = object()
            mock_get_secret.return_value = mock.Mock(files=[FakeFile()])

            self.assertTrue(docker_ksm_utility.download_attachment(
                'ksm-config.json',
                None,
                'record-uid',
                'oidc-token.jwt',
                output_path,
            ))
            self.assertEqual(
                stat.S_IMODE(os.stat(output_path).st_mode),
                0o600,
            )
            self.assertEqual(permissions_during_save, [0o600])
            mock_initialize.assert_called_once_with('ksm-config.json', None)
            self.assertEqual(mock_validate.call_count, 2)

    @mock.patch('docker_ksm_utility.validate_file_path', return_value=(True, '/tmp/token.jwt'))
    @mock.patch('docker_ksm_utility._initialize_secrets_manager')
    @mock.patch('docker_ksm_utility.check_ksm_dependency', return_value=True)
    def test_rejects_ambiguous_duplicate_attachment_names(
        self, _dependency, mock_initialize, _validate
    ):
        mock_initialize.return_value = object()
        fake_file = mock.Mock(name='oidc-token.jwt')
        fake_file.name = 'oidc-token.jwt'
        mock_secret = mock.Mock(files=[fake_file, fake_file])
        with mock.patch(
            'docker_ksm_utility._get_secret_by_uid_or_title',
            return_value=mock_secret,
        ):
            with redirect_stdout(StringIO()):
                self.assertFalse(docker_ksm_utility.download_attachment(
                    'ksm-config.json',
                    None,
                    'record-uid',
                    'oidc-token.jwt',
                    '/tmp/token.jwt',
                ))

    @mock.patch('docker_ksm_utility.validate_file_path')
    @mock.patch('docker_ksm_utility._initialize_secrets_manager')
    @mock.patch('docker_ksm_utility.check_ksm_dependency', return_value=True)
    def test_rejects_and_removes_empty_oidc_attachment(
        self, _dependency, mock_initialize, mock_validate
    ):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = os.path.join(temp_dir, 'oidc-token.jwt')

            class EmptyFile:
                name = 'oidc-token.jwt'

                @staticmethod
                def save_file(path, _force):
                    with open(path, 'wb'):
                        pass

            mock_validate.side_effect = [
                (True, 'ksm-config.json'),
                (True, output_path),
            ]
            mock_initialize.return_value = object()
            with mock.patch(
                'docker_ksm_utility._get_secret_by_uid_or_title',
                return_value=mock.Mock(files=[EmptyFile()]),
            ), redirect_stdout(StringIO()):
                self.assertFalse(docker_ksm_utility.download_attachment(
                    'ksm-config.json',
                    None,
                    'record-uid',
                    'oidc-token.jwt',
                    output_path,
                ))

            self.assertFalse(os.path.exists(output_path))


if __name__ == '__main__':
    unittest.main()
