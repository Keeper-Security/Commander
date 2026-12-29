import base64
import os
import shlex
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest import mock

import yaml

from keepercommander.service.commands.service_docker_setup import (
    ServiceDockerSetupCommand,
)
from keepercommander.service.commands.create_service import CreateService
from keepercommander.service.commands.integrations.sailpoint_app_setup import (
    SailPointAppSetupCommand,
)
from keepercommander.service.docker.federated_setup import FederatedSetupOptions
from keepercommander.service.docker.compose_builder import DockerComposeBuilder
from keepercommander.service.docker.kubernetes_builder import (
    KubernetesManifestBuilder,
    parse_service_account_subject,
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


class TestKubernetesManifestBuilder(unittest.TestCase):
    @staticmethod
    def _setup_result():
        return SetupResult(
            folder_uid='folder-uid',
            folder_name='folder',
            app_uid='app-uid',
            app_name='app',
            record_uid='record-uid',
            b64_config=base64.b64encode(b'{"clientId":"demo"}').decode('ascii'),
            login_mode=DockerLoginMode.OIDC,
            oidc_token_source=OidcTokenSource.RUNTIME_MOUNT,
            oidc_token_mount_source='/tmp/oidc-token',
        )

    @staticmethod
    def _config(**overrides):
        config = {
            'port': 8900,
            'commands': 'tree,ls',
            'queue_enabled': True,
            'ngrok_enabled': False,
            'ngrok_auth_token': '',
            'ngrok_custom_domain': '',
            'cloudflare_enabled': False,
            'cloudflare_tunnel_token': '',
            'cloudflare_custom_domain': '',
            'allowed_ip': '0.0.0.0/0,::/0',
            'denied_ip': '',
            'rate_limit': '',
            'encryption_key': '',
            'token_expiration': '',
            'tailscale_enabled': False,
            'tailscale_auth_key': '',
            'tailscale_advertise_tags': '',
        }
        config.update(overrides)
        return config

    def test_parses_kubernetes_service_account_subject(self):
        self.assertEqual(
            parse_service_account_subject(
                'system:serviceaccount:keeper-oidc:oidc-rotation-test'
            ),
            ('keeper-oidc', 'oidc-rotation-test'),
        )

    def test_rejects_non_service_account_and_invalid_names(self):
        for subject in (
            'client@example.test',
            'system:serviceaccount:Keeper:account',
            'system:serviceaccount:namespace:bad/name',
            'system:serviceaccount:namespace',
        ):
            with self.subTest(subject=subject):
                self.assertIsNone(parse_service_account_subject(subject))

    def test_builds_projected_service_account_manifest_without_inline_credentials(self):
        builder = KubernetesManifestBuilder(
            self._setup_result(),
            self._config(),
            namespace='keeper-oidc',
            service_account='oidc-rotation-test',
            audience='https://keepersecurity.com',
        )

        manifest = builder.build()
        resources = list(yaml.safe_load_all(manifest))
        self.assertFalse(any(resource['kind'] == 'Secret' for resource in resources))
        deployment = next(
            resource for resource in resources if resource['kind'] == 'Deployment'
        )
        service = next(resource for resource in resources if resource['kind'] == 'Service')
        container = deployment['spec']['template']['spec']['containers'][0]
        pod_spec = deployment['spec']['template']['spec']
        expected_security_context = {
            'runAsNonRoot': True,
            'allowPrivilegeEscalation': False,
            'capabilities': {'drop': ['ALL']},
            'seccompProfile': {'type': 'RuntimeDefault'},
            'runAsUser': 1000,
            'runAsGroup': 1000,
        }

        self.assertEqual(deployment['metadata']['namespace'], 'keeper-oidc')
        self.assertEqual(pod_spec['serviceAccountName'], 'oidc-rotation-test')
        self.assertFalse(pod_spec['automountServiceAccountToken'])
        self.assertEqual(
            pod_spec['volumes'][0]['projected']['sources'][0]['serviceAccountToken'],
            {
                'audience': 'https://keepersecurity.com',
                'expirationSeconds': 3600,
                'path': 'token.jwt',
            },
        )
        self.assertEqual(container['imagePullPolicy'], 'IfNotPresent')
        self.assertEqual(container['securityContext'], expected_security_context)
        self.assertEqual(container['resources'], {
            'requests': {'cpu': '100m', 'memory': '256Mi'},
            'limits': {'cpu': '1', 'memory': '1Gi'},
        })
        self.assertIn('-q=y', container['args'])
        self.assertTrue(all(isinstance(argument, str) for argument in container['args']))
        self.assertEqual(
            CreateService().get_parser().parse_args(['-q=y']).queue_enabled,
            'y',
        )
        self.assertNotIn('--ksm-config', container['args'])
        ksm_config_env = next(
            item for item in container['env'] if item['name'] == 'KSM_CONFIG'
        )
        self.assertEqual(
            ksm_config_env['valueFrom']['secretKeyRef']['key'],
            'ksm-config',
        )
        login_mode_env = next(
            item for item in container['env']
            if item['name'] == DockerSetupConstants.LOGIN_MODE_ENV
        )
        self.assertEqual(login_mode_env['value'], DockerLoginMode.OIDC.value)
        token_source_env = next(
            item for item in container['env']
            if item['name'] == DockerSetupConstants.OIDC_TOKEN_SOURCE_ENV
        )
        self.assertEqual(
            token_source_env['value'],
            OidcTokenSource.RUNTIME_MOUNT.value,
        )
        self.assertEqual(
            builder.secret_values,
            {'ksm-config': self._setup_result().b64_config},
        )
        self.assertNotIn('{"clientId":"demo"}', manifest)
        self.assertNotIn(builder.setup_result.b64_config, manifest)
        self.assertEqual(service['kind'], 'Service')
        self.assertEqual(service['spec']['type'], 'ClusterIP')

    def test_sensitive_service_options_are_referenced_from_the_secret(self):
        builder = KubernetesManifestBuilder(
            self._setup_result(),
            self._config(
                ngrok_enabled=True,
                ngrok_auth_token='ngrok-secret-value',
                encryption_key='encryption-secret-value',
            ),
            namespace='keeper-oidc',
            service_account='oidc-rotation-test',
            audience='https://keepersecurity.com',
        )

        manifest = builder.build()
        self.assertEqual(builder.secret_values, {
            'ksm-config': self._setup_result().b64_config,
            'ngrok-auth-token': 'ngrok-secret-value',
            'encryption-key': 'encryption-secret-value',
        })
        resources = list(yaml.safe_load_all(manifest))
        self.assertFalse(any(resource['kind'] == 'Secret' for resource in resources))
        self.assertNotIn('ngrok-secret-value', manifest)
        self.assertNotIn('encryption-secret-value', manifest)
        self.assertNotIn(builder.setup_result.b64_config, manifest)
        self.assertEqual(builder.secret_values['ngrok-auth-token'], 'ngrok-secret-value')
        self.assertEqual(builder.secret_values['encryption-key'], 'encryption-secret-value')
        self.assertIn('$(NGROK_AUTH_TOKEN)', manifest)
        self.assertIn('$(ENCRYPTION_KEY)', manifest)

    def test_rejects_invalid_bootstrap_config(self):
        setup_result = self._setup_result()
        setup_result.b64_config = 'not-base64'
        builder = KubernetesManifestBuilder(
            setup_result,
            self._config(),
            namespace='keeper-oidc',
            service_account='oidc-rotation-test',
            audience='https://keepersecurity.com',
        )

        with self.assertRaisesRegex(ValueError, 'not valid base64-encoded JSON'):
            builder.build()

    def test_setup_secret_files_reuse_one_private_keeper_directory(self):
        setup_result = self._setup_result()
        setup = DockerSetupBase()
        with tempfile.TemporaryDirectory() as keeper_data:
            with mock.patch(
                'keepercommander.service.docker.setup_base.utils.get_default_path',
                return_value=keeper_data,
            ):
                first_paths = setup._write_ksm_secret_files(
                    setup_result,
                    {'ngrok-auth-token': 'first-value'},
                )
                first_directory = setup_result.ksm_secret_directory
                setup_result.b64_config = 'updated-config'
                second_paths = setup._write_ksm_secret_files(
                    setup_result,
                    {
                        'encryption-key': 'second-value',
                        'ksm-config': 'updated-config',
                    },
                )

            self.assertEqual(first_directory, second_paths['encryption-key'].rsplit(os.sep, 1)[0])
            self.assertEqual(
                first_directory,
                os.path.join(keeper_data, DockerSetupConstants.SETUP_SECRET_DIRECTORY),
            )
            self.assertEqual(set(os.listdir(first_directory)), {
                'ksm-config-base64', 'encryption-key',
            })
            self.assertFalse(os.path.exists(os.path.join(first_directory, 'ksm-config')))
            with open(
                second_paths['ksm-config-base64'], encoding='utf-8'
            ) as config_file:
                self.assertEqual(config_file.read(), 'updated-config')
            self.assertEqual(
                stat.S_IMODE(os.stat(first_directory).st_mode),
                0o700,
            )
            self.assertNotIn('ksm-config', first_paths)

    def test_integration_manifest_includes_commander_and_sidecar_resources(self):
        setup_result = self._setup_result()
        compose_services = DockerComposeBuilder(
            setup_result,
            self._config(),
            commander_service_name='commander-slack',
            commander_container_name='keeper-service-slack',
            commander_environment={'SLACK_RECORD': 'slack-record-uid'},
        ).add_integration_service(
            service_name='slack-app',
            container_name='keeper-slack-app',
            image='keeper/slack-app:latest',
            record_uid='slack-record-uid',
            record_env_key='SLACK_RECORD',
        ).build_dict()['services']
        builder = KubernetesManifestBuilder(
            setup_result,
            self._config(),
            namespace='keeper-oidc',
            service_account='oidc-rotation-test',
            audience='https://keepersecurity.com',
            compose_services=compose_services,
            commander_service_name='commander-slack',
            integration_service_name='slack-app',
        )

        resources = list(yaml.safe_load_all(builder.build()))
        kinds_and_names = {
            (resource['kind'], resource['metadata']['name'])
            for resource in resources
        }
        self.assertIn(('Deployment', 'commander-slack'), kinds_and_names)
        self.assertIn(('Service', 'commander-slack'), kinds_and_names)
        self.assertIn(('Deployment', 'slack-app'), kinds_and_names)
        self.assertEqual(builder.secret_name, 'slack-app-ksm-bootstrap')
        self.assertFalse(any(resource['kind'] == 'Secret' for resource in resources))

        slack_deployment = next(
            resource for resource in resources
            if resource['kind'] == 'Deployment'
            and resource['metadata']['name'] == 'slack-app'
        )
        slack_pod = slack_deployment['spec']['template']['spec']
        slack_container = slack_pod['containers'][0]
        expected_security_context = {
            'runAsNonRoot': True,
            'allowPrivilegeEscalation': False,
            'capabilities': {'drop': ['ALL']},
            'seccompProfile': {'type': 'RuntimeDefault'},
        }
        self.assertEqual(
            slack_container['securityContext'], expected_security_context
        )
        self.assertEqual(
            slack_pod['initContainers'][0]['securityContext'],
            {
                **expected_security_context,
                'runAsUser': 1000,
                'runAsGroup': 1000,
            },
        )
        self.assertEqual(slack_container['resources'], {
            'requests': {'cpu': '100m', 'memory': '256Mi'},
            'limits': {'cpu': '1', 'memory': '1Gi'},
        })
        self.assertEqual(slack_pod['initContainers'][0]['resources'], {
            'requests': {'cpu': '25m', 'memory': '32Mi'},
            'limits': {'cpu': '100m', 'memory': '128Mi'},
        })
        self.assertEqual(
            slack_pod['initContainers'][0]['name'],
            'wait-for-commander',
        )
        ksm_env = next(
            env for env in slack_container['env'] if env['name'] == 'KSM_CONFIG'
        )
        self.assertEqual(ksm_env['valueFrom']['secretKeyRef']['key'], 'ksm-config')
        self.assertEqual(builder.secret_values['ksm-config'], setup_result.b64_config)

    def test_opt_in_generates_complete_owner_only_manifest(self):
        command = ServiceDockerSetupCommand()
        setup_result = self._setup_result()
        config = ServiceConfig(**self._config())
        federated_options = FederatedSetupOptions(
            token_path='/tmp/token.jwt',
            issuer='https://issuer.example.test',
            subject='system:serviceaccount:keeper-oidc:oidc-rotation-test',
            generate_kubernetes_manifest=True,
            kubernetes_namespace='keeper-oidc',
            kubernetes_service_account='oidc-rotation-test',
        )

        with tempfile.TemporaryDirectory(prefix='keeper setup ') as work_directory:
            previous_directory = os.getcwd()
            output = StringIO()
            try:
                os.chdir(work_directory)
                with open('commander-k8s.yaml', 'w', encoding='utf-8') as file:
                    file.write('stale manifest')
                with (
                    mock.patch(
                        'keepercommander.service.docker.setup_base.utils.get_default_path',
                        return_value=os.path.join(work_directory, '.keeper'),
                    ),
                    redirect_stdout(output),
                ):
                    result = command._generate_kubernetes_manifest_if_requested(
                        setup_result,
                        config,
                        federated_options,
                        'keepersecurity.com',
                    )
                    DockerSetupPrinter.print_common_deployment_steps(
                        str(config.port),
                        login_mode=DockerLoginMode.OIDC,
                        oidc_token_source=OidcTokenSource.RUNTIME_MOUNT,
                        oidc_token_mount_source='/tmp/oidc-token',
                        kubernetes_setup=result,
                        ksm_config_base64_path=setup_result.ksm_config_base64_path,
                        ksm_secret_directory=setup_result.ksm_secret_directory,
                    )
            finally:
                os.chdir(previous_directory)

            self.assertEqual(result['namespace'], 'keeper-oidc')
            self.assertEqual(result['service_account'], 'oidc-rotation-test')
            self.assertTrue(os.path.isfile(result['manifest_path']))
            if os.name == 'posix':
                self.assertEqual(
                    stat.S_IMODE(os.stat(result['manifest_path']).st_mode),
                    0o600,
                )
            with open(result['manifest_path'], encoding='utf-8') as file:
                manifest = file.read()
            compose_path = shlex.quote(
                os.path.realpath(os.path.join(work_directory, 'docker-compose.yml'))
            )
            self.assertNotIn('stale manifest', manifest)
            self.assertEqual(output.getvalue().count('kubectl apply -f '), 1)
            self.assertIn('kubectl apply -f ', output.getvalue())
            self.assertIn('kubectl create secret generic commander-ksm-bootstrap', output.getvalue())
            secret_command = next(
                line for line in output.getvalue().splitlines()
                if 'kubectl create secret generic' in line
            )
            self.assertIn(
                shlex.quote(
                    f'--from-file=ksm-config={setup_result.ksm_config_base64_path}'
                ),
                secret_command,
            )
            self.assertNotIn('KSM_CONFIG', secret_command)
            self.assertNotIn(setup_result.b64_config, secret_command)
            self.assertLess(
                output.getvalue().index('kubectl create secret generic'),
                output.getvalue().index('kubectl apply -f '),
            )
            self.assertIn(f'cat {compose_path}', output.getvalue())
            self.assertIn(
                f"cat {shlex.quote(result['manifest_path'])}",
                output.getvalue(),
            )
            self.assertIn(f'docker compose -f {compose_path} up -d', output.getvalue())
            self.assertIn('kubectl get pods -n keeper-oidc', output.getvalue())
            self.assertIn('kubectl logs deployment/commander', output.getvalue())
            self.assertIn(
                "Prerequisites: namespace 'keeper-oidc' and ServiceAccount",
                output.getvalue(),
            )
            self.assertIn('Choose one deployment method below.', output.getvalue())
            self.assertIn('Docker Compose', output.getvalue())
            self.assertIn('Kubernetes', output.getvalue())
            self.assertLess(
                output.getvalue().index('Step 3: Review the Compose file'),
                output.getvalue().index('Step 3: Review the Kubernetes manifest'),
            )
            self.assertIn('Step 6: Check Kubernetes status', output.getvalue())
            self.assertIn(
                'kubectl port-forward service/commander 8900:8900',
                output.getvalue(),
            )
            self.assertIn(
                'Optional: Access Service Mode locally at http://localhost:8900 '
                '(on the machine running kubectl)',
                output.getvalue(),
            )
            self.assertNotIn('kind: Secret', manifest)
            self.assertIn('export KSM_CONFIG="$(cat ', output.getvalue())
            self.assertIn('rm -r ', output.getvalue())
            self.assertIn(
                'Keep the private KSM bootstrap file for future Docker Compose',
                output.getvalue(),
            )
            self.assertIn(
                'the Kubernetes Secret remains available to the pods',
                output.getvalue(),
            )
            self.assertIn(
                'delete the cluster Secret only when no existing workload depends on it',
                output.getvalue(),
            )
            self.assertIn(
                'kubectl delete secret commander-ksm-bootstrap -n keeper-oidc',
                output.getvalue(),
            )
            self.assertNotIn('unset KSM_CONFIG && rm -r', output.getvalue())
            self.assertEqual(
                set(result['secret_file_paths']),
                set(),
            )
            for path in result['secret_file_paths'].values():
                self.assertTrue(os.path.isfile(path))
                if os.name == 'posix':
                    self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            if os.name == 'posix':
                self.assertEqual(
                    stat.S_IMODE(os.stat(setup_result.ksm_secret_directory).st_mode),
                    0o700,
                )

    def test_integration_setup_overwrites_shared_manifest_filename(self):
        command = ServiceDockerSetupCommand()
        setup_result = self._setup_result()
        config = ServiceConfig(**self._config())
        federated_options = FederatedSetupOptions(
            token_path='/tmp/token.jwt',
            issuer='https://issuer.example.test',
            subject='system:serviceaccount:keeper-oidc:oidc-rotation-test',
            generate_kubernetes_manifest=True,
            kubernetes_namespace='keeper-oidc',
            kubernetes_service_account='oidc-rotation-test',
        )
        compose_services = DockerComposeBuilder(
            setup_result,
            self._config(),
            commander_service_name='commander-slack',
            commander_container_name='keeper-service-slack',
            commander_environment={'SLACK_RECORD': 'slack-record-uid'},
        ).add_integration_service(
            service_name='slack-app',
            container_name='keeper-slack-app',
            image='keeper/slack-app:latest',
            record_uid='slack-record-uid',
            record_env_key='SLACK_RECORD',
        ).build_dict()['services']

        with tempfile.TemporaryDirectory() as work_directory:
            previous_directory = os.getcwd()
            try:
                os.chdir(work_directory)
                with open('commander-k8s.yaml', 'w', encoding='utf-8') as file:
                    file.write('stale manifest')
                with mock.patch(
                    'keepercommander.service.docker.setup_base.utils.get_default_path',
                    return_value=os.path.join(work_directory, '.keeper'),
                ):
                    result = command._generate_kubernetes_manifest_if_requested(
                        setup_result,
                        config,
                        federated_options,
                        'keepersecurity.com',
                        compose_services=compose_services,
                        commander_service_name='commander-slack',
                        integration_service_name='slack-app',
                    )
            finally:
                os.chdir(previous_directory)

            self.assertEqual(
                os.path.realpath(result['manifest_path']),
                os.path.realpath(os.path.join(work_directory, 'commander-k8s.yaml')),
            )
            with open(result['manifest_path'], encoding='utf-8') as file:
                manifest = file.read()
            self.assertNotIn('stale manifest', manifest)
            self.assertIn('name: commander-slack', manifest)
            self.assertIn('name: slack-app', manifest)
            self.assertEqual(result['secret_file_paths'], {})

    def test_sailpoint_manifest_contains_only_commander_service(self):
        command = SailPointAppSetupCommand()
        setup_result = self._setup_result()
        service_config = ServiceConfig(**self._config())
        compose_services = command._build_docker_compose_builder(
            setup_result, service_config, 'sailpoint-record-uid'
        ).build_dict()['services']

        self.assertEqual(set(compose_services), {'commander-sailpoint'})
        commander_environment = compose_services['commander-sailpoint']['environment']
        self.assertEqual(commander_environment['COMMANDER_RECORD'], 'record-uid')
        self.assertEqual(commander_environment['SAILPOINT_RECORD'], 'sailpoint-record-uid')

        builder = KubernetesManifestBuilder(
            setup_result,
            self._config(),
            namespace='keeper-oidc',
            service_account='oidc-rotation-test',
            audience='https://keepersecurity.com',
            compose_services=compose_services,
            commander_service_name=command.get_commander_service_name(),
            integration_service_name=command.get_integration_service_name(),
        )
        resources = list(yaml.safe_load_all(builder.build()))
        deployments = [
            resource['metadata']['name']
            for resource in resources if resource['kind'] == 'Deployment'
        ]
        self.assertEqual(deployments, ['commander-sailpoint'])
        self.assertFalse(any(
            resource['metadata']['name'] == 'sailpoint-app'
            for resource in resources
        ))

    def test_deployment_steps_include_integration_status_commands(self):
        output = StringIO()
        with redirect_stdout(output):
            DockerSetupPrinter.print_common_deployment_steps(
                '8900',
                login_mode=DockerLoginMode.OIDC,
                oidc_token_source=OidcTokenSource.RUNTIME_MOUNT,
                oidc_token_mount_source='/home/commander/.keeper/oidc-token',
                container_name='commander-slack',
                integration_container_name='keeper-slack-app',
                kubernetes_setup={
                    'namespace': 'keeper-oidc',
                    'service_account': 'slack-bot',
                    'manifest_path': '/tmp/commander-k8s.yaml',
                    'secret_name': 'slack-app-ksm-bootstrap',
                    'secret_file_paths': {},
                    'ksm_config_base64_path': '/tmp/ksm-config-base64',
                    'commander_service_name': 'commander-slack',
                    'integration_service_name': 'slack-app',
                },
            )

        rendered = output.getvalue()
        self.assertIn('docker logs commander-slack', rendered)
        self.assertIn('docker logs keeper-slack-app', rendered)
        self.assertIn('kubectl logs deployment/commander-slack', rendered)
        self.assertIn('kubectl logs deployment/slack-app', rendered)


if __name__ == '__main__':
    unittest.main()
