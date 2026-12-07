#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2026 Keeper Security Inc.
# Contact: commander@keepersecurity.com
#

"""Kubernetes manifest generation for Docker Service Mode."""

import base64
import json
import re
import shlex
from typing import Dict, Optional, Tuple

import yaml

from .compose_builder import DockerComposeBuilder
from .models import DockerLoginMode, DockerSetupConstants, OidcTokenSource


KUBERNETES_MANIFEST_FILENAME = 'commander-k8s.yaml'
KUBERNETES_SECRET_NAME = 'commander-ksm-bootstrap'
KUBERNETES_TOKEN_EXPIRATION_SECONDS = 3600
COMMANDER_GROUP_ID = 1000
COMMANDER_USER_ID = 1000
KUBERNETES_SECRET_FILE_MODE = 0o440
APPLICATION_RESOURCE_REQUESTS = {'cpu': '100m', 'memory': '256Mi'}
APPLICATION_RESOURCE_LIMITS = {'cpu': '1', 'memory': '1Gi'}
INIT_CONTAINER_RESOURCE_REQUESTS = {'cpu': '25m', 'memory': '32Mi'}
INIT_CONTAINER_RESOURCE_LIMITS = {'cpu': '100m', 'memory': '128Mi'}

_DNS_LABEL = re.compile(r'^[a-z0-9](?:[-a-z0-9]*[a-z0-9])?$')


def _container_security_context():
    return {
        'runAsNonRoot': True,
        'allowPrivilegeEscalation': False,
        'capabilities': {'drop': ['ALL']},
        'seccompProfile': {'type': 'RuntimeDefault'},
    }


def _commander_security_context():
    return {
        **_container_security_context(),
        'runAsUser': COMMANDER_USER_ID,
        'runAsGroup': COMMANDER_GROUP_ID,
    }


def _container_resources(requests, limits):
    return {
        'requests': dict(requests),
        'limits': dict(limits),
    }


def parse_service_account_subject(subject: str) -> Optional[Tuple[str, str]]:
    """Return namespace and ServiceAccount from a Kubernetes JWT subject."""
    parts = (subject or '').split(':')
    if len(parts) != 4 or parts[:2] != ['system', 'serviceaccount']:
        return None

    namespace, service_account = parts[2:]
    if not namespace or len(namespace) > 63 or not _DNS_LABEL.fullmatch(namespace):
        return None
    if not service_account or len(service_account) > 253:
        return None
    if any(
        not label or len(label) > 63 or not _DNS_LABEL.fullmatch(label)
        for label in service_account.split('.')
    ):
        return None

    return namespace, service_account


class KubernetesManifestBuilder:
    """Build a Kubernetes Deployment and Service using a projected SA token."""

    _SECRET_ARGUMENTS = {
        '--ksm-config': ('KSM_CONFIG', 'ksm-config'),
        '-ng': ('NGROK_AUTH_TOKEN', 'ngrok-auth-token'),
        '-cf': ('CLOUDFLARE_TUNNEL_TOKEN', 'cloudflare-tunnel-token'),
        '-ek': ('ENCRYPTION_KEY', 'encryption-key'),
    }

    def __init__(
        self,
        setup_result,
        config: Dict,
        namespace: str,
        service_account: str,
        audience: str,
        compose_services: Optional[Dict] = None,
        commander_service_name: str = 'commander',
        integration_service_name: Optional[str] = None,
    ):
        self.setup_result = setup_result
        self.config = config
        self.namespace = namespace
        self.service_account = service_account
        self.audience = audience
        self.compose_services = compose_services
        self.commander_service_name = commander_service_name
        self.integration_service_name = integration_service_name
        self.secret_name = (
            f'{integration_service_name}-ksm-bootstrap'
            if integration_service_name
            else KUBERNETES_SECRET_NAME
        )
        self.secret_values: Dict[str, str] = {}

    def build(self) -> str:
        if self.setup_result.login_mode is not DockerLoginMode.OIDC:
            raise ValueError('Kubernetes projected-token manifests require OIDC login')

        compose_services = self.compose_services
        if compose_services is None:
            compose_services = DockerComposeBuilder(
                self.setup_result,
                self.config,
                commander_service_name=self.commander_service_name,
            ).build_dict()['services']

        commander_service = compose_services[self.commander_service_name]
        command = commander_service['command']
        args = self._command_args(command)
        port = self.config['port']
        name = self.commander_service_name
        labels = {'app': name}
        self.secret_values['ksm-config'] = self._decode_ksm_config(
            self.setup_result.b64_config
        )
        token_volume = 'oidc-token'
        secret_volume = 'ksm-bootstrap'
        token_directory = DockerSetupConstants.OIDC_MOUNTED_TOKEN_CONTAINER_DIRECTORY
        secret_directory = '/home/commander/.keeper/ksm-bootstrap'

        resources = [
            {
                'apiVersion': 'apps/v1',
                'kind': 'Deployment',
                'metadata': {'name': name, 'namespace': self.namespace},
                'spec': {
                    'replicas': 1,
                    'selector': {'matchLabels': labels},
                    'template': {
                        'metadata': {'labels': labels},
                        'spec': {
                            'serviceAccountName': self.service_account,
                            'automountServiceAccountToken': False,
                            'securityContext': {'fsGroup': COMMANDER_GROUP_ID},
                            'containers': [{
                                'name': 'commander',
                                'image': commander_service['image'],
                                'imagePullPolicy': 'IfNotPresent',
                                'securityContext': _commander_security_context(),
                                'resources': _container_resources(
                                    APPLICATION_RESOURCE_REQUESTS,
                                    APPLICATION_RESOURCE_LIMITS,
                                ),
                                'args': args,
                                'env': self._environment(commander_service),
                                'ports': [{
                                    'name': 'http',
                                    'containerPort': port,
                                    'protocol': 'TCP',
                                }],
                                'readinessProbe': {
                                    'httpGet': {'path': '/health', 'port': 'http'},
                                    'timeoutSeconds': 3,
                                },
                                'startupProbe': {
                                    'httpGet': {'path': '/health', 'port': 'http'},
                                    'periodSeconds': 10,
                                    'failureThreshold': 60,
                                    'timeoutSeconds': 3,
                                },
                                'livenessProbe': {
                                    'httpGet': {'path': '/health', 'port': 'http'},
                                    'timeoutSeconds': 3,
                                },
                                'volumeMounts': [
                                    {
                                        'name': secret_volume,
                                        'mountPath': secret_directory,
                                        'readOnly': True,
                                    },
                                    {
                                        'name': token_volume,
                                        'mountPath': token_directory,
                                        'readOnly': True,
                                    },
                                ],
                            }],
                            'volumes': [
                                {
                                    'name': secret_volume,
                                    'secret': {
                                        'secretName': self.secret_name,
                                        'defaultMode': KUBERNETES_SECRET_FILE_MODE,
                                        'items': [{
                                            'key': 'ksm-config',
                                            'path': 'ksm-config',
                                        }],
                                    },
                                },
                                {
                                    'name': token_volume,
                                    'projected': {
                                        'defaultMode': KUBERNETES_SECRET_FILE_MODE,
                                        'sources': [{
                                            'serviceAccountToken': {
                                                'audience': self.audience,
                                                'expirationSeconds':
                                                    KUBERNETES_TOKEN_EXPIRATION_SECONDS,
                                                'path':
                                                    DockerSetupConstants.OIDC_MOUNTED_TOKEN_FILENAME,
                                            },
                                        }],
                                    },
                                },
                            ],
                        },
                    },
                },
            },
            {
                'apiVersion': 'v1',
                'kind': 'Service',
                'metadata': {'name': name, 'namespace': self.namespace},
                'spec': {
                    'type': 'ClusterIP',
                    'selector': labels,
                    'ports': [{
                        'name': 'http',
                        'port': port,
                        'targetPort': 'http',
                        'protocol': 'TCP',
                    }],
                },
            },
        ]
        if self.integration_service_name:
            integration_service = compose_services.get(self.integration_service_name)
            if not integration_service:
                raise ValueError(
                    f'Compose service {self.integration_service_name!r} is missing'
                )
            integration_environment = integration_service.get('environment') or {}
            if 'KSM_CONFIG' in integration_environment:
                self.secret_values['ksm-config-base64'] = self.setup_result.b64_config
            resources.extend(self._build_integration_resources(
                integration_service, port, commander_service['image']
            ))

        return yaml.safe_dump_all(resources, sort_keys=False, explicit_start=True)

    def _command_args(self, command: str):
        args = shlex.split(command)
        index = 0
        while index < len(args):
            argument = args[index]
            if argument == '-q' and index + 1 < len(args):
                args[index:index + 2] = [f'-q={args[index + 1]}']
                continue
            secret_argument = self._SECRET_ARGUMENTS.get(argument)
            if not secret_argument:
                index += 1
                continue
            if index + 1 >= len(args):
                raise ValueError(f'Missing value for service option {argument}')
            environment_name, secret_key = secret_argument
            secret_value = args[index + 1]
            if secret_key == 'ksm-config':
                del args[index:index + 2]
                continue
            self.secret_values[secret_key] = secret_value
            args[index + 1] = f'$({environment_name})'
            index += 2
        return args

    @staticmethod
    def _decode_ksm_config(value: str) -> str:
        try:
            config_bytes = base64.b64decode(value, validate=True)
            config = json.loads(config_bytes)
            if not isinstance(config, dict):
                raise ValueError('KSM config must be a JSON object')
            return config_bytes.decode('utf-8')
        except ValueError as error:
            raise ValueError('KSM bootstrap config is not valid base64-encoded JSON') from error

    def _environment(self, commander_service):
        environment = [
            {
                'name': 'KSM_CONFIG',
                'value': '/home/commander/.keeper/ksm-bootstrap/ksm-config',
            },
            {
                'name': DockerSetupConstants.FEDERATED_CONFIG_ENV,
                'value': DockerSetupConstants.FEDERATED_CONFIG_CONTAINER_PATH,
            },
            {
                'name': DockerSetupConstants.OIDC_TOKEN_ENV,
                'value': DockerSetupConstants.OIDC_MOUNTED_TOKEN_CONTAINER_PATH,
            },
            {
                'name': DockerSetupConstants.OIDC_TOKEN_SOURCE_ENV,
                'value': OidcTokenSource.RUNTIME_MOUNT.value,
            },
        ]
        managed_names = {
            'KSM_CONFIG',
            DockerSetupConstants.FEDERATED_CONFIG_ENV,
            DockerSetupConstants.OIDC_TOKEN_ENV,
            DockerSetupConstants.OIDC_TOKEN_SOURCE_ENV,
        }
        for name, value in (commander_service.get('environment') or {}).items():
            if name not in managed_names:
                environment.append({'name': name, 'value': str(value)})

        for environment_name, secret_key in self._SECRET_ARGUMENTS.values():
            if secret_key == 'ksm-config':
                continue
            if secret_key not in self.secret_values:
                continue
            environment.append({
                'name': environment_name,
                'valueFrom': {
                    'secretKeyRef': {
                        'name': self.secret_name,
                        'key': secret_key,
                    },
                },
            })
        return environment

    def _build_integration_resources(
        self, integration_service, commander_port, commander_image
    ):
        name = self.integration_service_name
        labels = {'app': name}
        container_ports, service_ports = self._integration_ports(
            integration_service.get('ports') or []
        )
        environment = []
        for env_name, value in (integration_service.get('environment') or {}).items():
            if env_name == 'KSM_CONFIG':
                environment.append({
                    'name': env_name,
                    'valueFrom': {
                        'secretKeyRef': {
                            'name': self.secret_name,
                            'key': 'ksm-config-base64',
                        },
                    },
                })
            else:
                environment.append({'name': env_name, 'value': str(value)})

        commander_url = 'http://{}:{}/health'.format(
            self.commander_service_name, commander_port
        )
        wait_for_commander = (
            'import time, urllib.request\n'
            f'url = {json.dumps(commander_url)}\n'
            'while True:\n'
            '    try:\n'
            '        urllib.request.urlopen(url, timeout=2).close()\n'
            '        break\n'
            '    except Exception:\n'
            '        time.sleep(2)\n'
        )
        integration_container = {
            'name': name,
            'image': integration_service['image'],
            'imagePullPolicy': 'IfNotPresent',
            'securityContext': _container_security_context(),
            'resources': _container_resources(
                APPLICATION_RESOURCE_REQUESTS,
                APPLICATION_RESOURCE_LIMITS,
            ),
            'env': environment,
        }
        if container_ports:
            integration_container['ports'] = container_ports
            integration_container['readinessProbe'] = {
                'tcpSocket': {'port': container_ports[0]['containerPort']},
                'timeoutSeconds': 3,
            }

        deployment = {
            'apiVersion': 'apps/v1',
            'kind': 'Deployment',
            'metadata': {'name': name, 'namespace': self.namespace},
            'spec': {
                'replicas': 1,
                'selector': {'matchLabels': labels},
                'template': {
                    'metadata': {'labels': labels},
                    'spec': {
                        'automountServiceAccountToken': False,
                        'initContainers': [{
                            'name': 'wait-for-commander',
                            'image': commander_image,
                            'imagePullPolicy': 'IfNotPresent',
                            'securityContext': _commander_security_context(),
                            'resources': _container_resources(
                                INIT_CONTAINER_RESOURCE_REQUESTS,
                                INIT_CONTAINER_RESOURCE_LIMITS,
                            ),
                            'command': ['python3', '-c', wait_for_commander],
                        }],
                        'containers': [integration_container],
                    },
                },
            },
        }
        resources = [deployment]
        if service_ports:
            resources.append({
                'apiVersion': 'v1',
                'kind': 'Service',
                'metadata': {'name': name, 'namespace': self.namespace},
                'spec': {
                    'type': 'ClusterIP',
                    'selector': labels,
                    'ports': service_ports,
                },
            })
        return resources

    @staticmethod
    def _integration_ports(port_mappings):
        container_ports = []
        service_ports = []
        for index, mapping in enumerate(port_mappings):
            port_spec, _, protocol = str(mapping).partition('/')
            parts = port_spec.split(':')
            container_port = int(parts[-1])
            service_port = int(parts[-2]) if len(parts) > 1 and parts[-2] else container_port
            protocol = (protocol or 'TCP').upper()
            container_ports.append({
                'containerPort': container_port,
                'protocol': protocol,
            })
            service_ports.append({
                'name': f'port-{index + 1}',
                'port': service_port,
                'targetPort': container_port,
                'protocol': protocol,
            })
        return container_ports, service_ports
