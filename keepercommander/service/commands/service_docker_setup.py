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

"""
Standalone Docker service mode setup command.
"""

import argparse
import os
from dataclasses import asdict

from ...commands.base import Command, raise_parse_exception, suppress_exit
from ...display import bcolors
from ..config.config_validation import ConfigValidator, ValidationError
from ..docker import (
    DockerLoginMode, DockerSetupBase, DockerSetupConstants, DockerSetupPrinter,
    OidcTokenSource,
    SetupResult, ServiceConfig, DockerComposeBuilder
)
from ..docker.federated_setup import FederatedSetupOptions, keeper_token_audience
from ..docker.kubernetes_builder import (
    KUBERNETES_MANIFEST_FILENAME,
    KubernetesManifestBuilder,
    parse_service_account_subject,
)


service_docker_setup_parser = argparse.ArgumentParser(
    prog='service-docker-setup',
    description='Automate Docker service mode setup with KSM or federated OIDC login',
    formatter_class=argparse.RawDescriptionHelpFormatter
)
service_docker_setup_parser.add_argument(
    '--folder-name', dest='folder_name', type=str, default=DockerSetupConstants.DEFAULT_FOLDER_NAME,
    help=f'Name for the shared folder (default: "{DockerSetupConstants.DEFAULT_FOLDER_NAME}")'
)
service_docker_setup_parser.add_argument(
    '--app-name', dest='app_name', type=str, default=DockerSetupConstants.DEFAULT_APP_NAME,
    help=f'Name for the secrets manager app (default: "{DockerSetupConstants.DEFAULT_APP_NAME}")'
)
service_docker_setup_parser.add_argument(
    '--record-name', dest='record_name', type=str, default=DockerSetupConstants.DEFAULT_RECORD_NAME,
    help=f'Name for the config record (default: "{DockerSetupConstants.DEFAULT_RECORD_NAME}")'
)
service_docker_setup_parser.add_argument(
    '--config-path', dest='config_path', type=str,
    help='Path to config.json file (default: active session config file)'
)
service_docker_setup_parser.add_argument(
    '--timeout', dest='timeout', type=str, default=DockerSetupConstants.DEFAULT_TIMEOUT,
    help=f'Device timeout setting (default: {DockerSetupConstants.DEFAULT_TIMEOUT})'
)
service_docker_setup_parser.add_argument(
    '--skip-device-setup', dest='skip_device_setup', action='store_true',
    help='Skip device registration and setup if already configured'
)
DockerSetupBase.add_login_flow_arguments(service_docker_setup_parser)
service_docker_setup_parser.error = raise_parse_exception
service_docker_setup_parser.exit = suppress_exit


class ServiceDockerSetupCommand(Command, DockerSetupBase):
    """Automated Docker service mode setup command"""

    def get_parser(self):
        return service_docker_setup_parser

    def execute(self, params, **kwargs):
        """Main execution flow for standalone command"""
        command_name = self.get_parser().prog
        self._require_file_based_config(params, command_name)
        config_path = self._require_commander_config_file(
            command_name,
            kwargs.get('config_path'),
            params,
        )
        login_mode, federated_options = self.collect_login_options(
            login_flow=kwargs.get('login_flow'),
            oidc_token_file=kwargs.get('oidc_token_file'),
            oidc_token_source=kwargs.get('oidc_token_source'),
            oidc_issuer=kwargs.get('oidc_issuer'),
            oidc_subject=kwargs.get('oidc_subject'),
            oidc_jwks_uri=kwargs.get('oidc_jwks_uri'),
            command_name=command_name,
            default_oidc_token_file=os.path.join(
                os.path.dirname(config_path),
                DockerSetupConstants.OIDC_MOUNTED_TOKEN_DIRECTORY,
                DockerSetupConstants.OIDC_MOUNTED_TOKEN_FILENAME,
            ),
            keeper_server=params.server,
        )

        DockerSetupPrinter.print_header("Docker Setup")

        setup_result = self.run_setup_steps(
            params=params,
            folder_name=kwargs.get('folder_name', DockerSetupConstants.DEFAULT_FOLDER_NAME),
            app_name=kwargs.get('app_name', DockerSetupConstants.DEFAULT_APP_NAME),
            record_name=kwargs.get('record_name', DockerSetupConstants.DEFAULT_RECORD_NAME),
            config_path=config_path,
            timeout=kwargs.get('timeout', DockerSetupConstants.DEFAULT_TIMEOUT),
            skip_device_setup=kwargs.get('skip_device_setup', False),
            login_mode=login_mode,
            federated_options=federated_options,
            command_name=command_name,
        )

        DockerSetupPrinter.print_completion("Docker Setup Complete!")
        service_config = self.get_service_configuration(params)

        self.generate_and_save_docker_compose(setup_result, service_config)
        kubernetes_setup = self._generate_kubernetes_manifest_if_requested(
            setup_result,
            service_config,
            federated_options,
            params.server,
            commander_service_name=self.get_commander_service_name(),
        )
        self._move_mounted_oidc_token(federated_options, command_name)
        DockerSetupPrinter.print_completion("Service Mode Configuration Complete!")
        self.print_standalone_success_message(
            setup_result, service_config, config_path, kubernetes_setup
        )

    def get_service_configuration(self, params) -> ServiceConfig:
        """Interactively get service configuration from user"""
        DockerSetupPrinter.print_header("Service Mode Configuration")
        
        # Port
        port = self._get_port_config()
        
        # Commands
        commands = self._get_commands_config(params)
        
        # Queue mode
        queue_enabled = self._get_queue_config()
        
        # Tunneling options (ngrok/cloudflare/tailscale are mutually exclusive)
        ngrok_config = self._get_ngrok_config()

        if ngrok_config['ngrok_enabled']:
            cloudflare_config = {
                'cloudflare_enabled': False, 'cloudflare_tunnel_token': '',
                'cloudflare_custom_domain': '', 'cloudflare_public_url': ''
            }
            tailscale_config = self._disabled_tailscale_config()
        else:
            cloudflare_config = self._get_cloudflare_config()
            if cloudflare_config['cloudflare_enabled']:
                tailscale_config = self._disabled_tailscale_config()
            else:
                tailscale_config = self._get_tailscale_config()

        # Advanced security options
        security_config = self._get_advanced_security_config()

        return ServiceConfig(
            port=port,
            commands=commands,
            queue_enabled=queue_enabled,
            ngrok_enabled=ngrok_config['ngrok_enabled'],
            ngrok_auth_token=ngrok_config['ngrok_auth_token'],
            ngrok_custom_domain=ngrok_config['ngrok_custom_domain'],
            ngrok_public_url=ngrok_config.get('ngrok_public_url', ''),
            cloudflare_enabled=cloudflare_config['cloudflare_enabled'],
            cloudflare_tunnel_token=cloudflare_config['cloudflare_tunnel_token'],
            cloudflare_custom_domain=cloudflare_config['cloudflare_custom_domain'],
            cloudflare_public_url=cloudflare_config.get('cloudflare_public_url', ''),
            tailscale_enabled=tailscale_config['tailscale_enabled'],
            tailscale_auth_key=tailscale_config['tailscale_auth_key'],
            tailscale_advertise_tags=tailscale_config['tailscale_advertise_tags'],
            tailscale_public_url=tailscale_config.get('tailscale_public_url', ''),
            allowed_ip=security_config['allowed_ip'],
            denied_ip=security_config['denied_ip'],
            rate_limit=security_config['rate_limit'],
            encryption_enabled=security_config['encryption_enabled'],
            encryption_key=security_config['encryption_key'],
            token_expiration=security_config['token_expiration']
        )

    def get_commander_service_name(self) -> str:
        """Return the Compose/Kubernetes service name for Commander."""
        return 'commander'

    def get_commander_container_name(self) -> str:
        """Return the Compose container name for Commander."""
        return 'keeper-service'

    def generate_docker_compose_yaml(self, setup_result: SetupResult, config: ServiceConfig) -> str:
        """Generate docker-compose.yml content for Commander service"""
        builder = DockerComposeBuilder(setup_result, asdict(config))
        return builder.build()

    def generate_and_save_docker_compose(self, setup_result: SetupResult, config: ServiceConfig) -> str:
        """Generate and save docker-compose.yml file"""
        print(f"\n{bcolors.BOLD}Generating docker-compose.yml...{bcolors.ENDC}")
        self._write_ksm_secret_files(setup_result)
        yaml_content = self.generate_docker_compose_yaml(setup_result, config)
        compose_file = os.path.join(os.getcwd(), 'docker-compose.yml')
        self._write_private_file(compose_file, yaml_content)
        
        DockerSetupPrinter.print_success(f"docker-compose.yml created at {compose_file}", indent=True)
        
        return compose_file

    def _generate_kubernetes_manifest_if_requested(
        self,
        setup_result: SetupResult,
        config: ServiceConfig,
        federated_options: FederatedSetupOptions,
        keeper_server: str,
        compose_services=None,
        commander_service_name: str = 'commander',
        integration_service_name=None,
    ):
        if (
            setup_result.login_mode is not DockerLoginMode.OIDC
            or setup_result.oidc_token_source is not OidcTokenSource.RUNTIME_MOUNT
            or not federated_options
            or not federated_options.generate_kubernetes_manifest
        ):
            return None

        namespace = federated_options.kubernetes_namespace
        service_account = federated_options.kubernetes_service_account
        identity_subject = f'system:serviceaccount:{namespace}:{service_account}'
        identity = parse_service_account_subject(identity_subject)
        if not identity:
            print(
                f"\n{bcolors.WARNING}Kubernetes manifest skipped: the Kubernetes "
                f"identity is invalid.{bcolors.ENDC}"
            )
            return None
        if identity_subject != federated_options.subject:
            print(
                f"\n{bcolors.WARNING}Kubernetes manifest skipped: the Kubernetes "
                f"identity does not match the OIDC subject.{bcolors.ENDC}"
            )
            return None

        if config.tailscale_enabled:
            print(
                f"\n{bcolors.WARNING}Kubernetes manifest generation does not yet "
                f"support the Tailscale sidecar; docker-compose.yml is available.{bcolors.ENDC}"
            )
            return None

        audience = keeper_token_audience(keeper_server)
        builder = KubernetesManifestBuilder(
            setup_result,
            asdict(config),
            namespace,
            service_account,
            audience,
            compose_services=compose_services,
            commander_service_name=commander_service_name,
            integration_service_name=integration_service_name,
        )
        manifest = builder.build()
        local_secret_file_paths = self._write_ksm_secret_files(
            setup_result,
            builder.secret_values,
        )
        secret_file_paths = {
            key: local_secret_file_paths[key]
            for key in builder.secret_values
        }
        manifest_filename = KUBERNETES_MANIFEST_FILENAME
        manifest_path = os.path.join(os.getcwd(), manifest_filename)
        self._write_private_file(manifest_path, manifest)

        DockerSetupPrinter.print_success(
            f"Kubernetes manifest created at {manifest_path}", indent=True
        )
        return {
            'manifest_path': manifest_path,
            'namespace': namespace,
            'service_account': service_account,
            'commander_service_name': commander_service_name,
            'integration_service_name': integration_service_name,
            'secret_name': builder.secret_name,
            'secret_file_paths': secret_file_paths,
        }

    def print_standalone_success_message(
        self,
        setup_result: SetupResult,
        config: ServiceConfig,
        config_path: str,
        kubernetes_setup=None,
    ) -> None:
        """Print success message for standalone service-docker-setup command"""
        print(f"\n{bcolors.BOLD}Resources Created:{bcolors.ENDC}")
        DockerSetupPrinter.print_phase1_resources(setup_result)
        
        self._print_next_steps(
            config,
            config_path,
            setup_result,
            kubernetes_setup,
            self.get_commander_container_name(),
        )

    def _print_next_steps(self, config: ServiceConfig, config_path: str,
                          setup_result: SetupResult = None,
                          kubernetes_setup=None,
                          container_name: str = 'keeper-service') -> None:
        """Print next steps for deployment"""
        DockerSetupPrinter.print_common_deployment_steps(
            str(config.port),
            config_path,
            container_name=container_name,
            login_mode=setup_result.login_mode if setup_result else DockerLoginMode.KSM,
            oidc_token_source=(
                setup_result.oidc_token_source if setup_result else None
            ),
            oidc_token_mount_source=(
                setup_result.oidc_token_mount_source if setup_result else None
            ),
            cleanup_paths=setup_result.cleanup_paths if setup_result else None,
            kubernetes_setup=kubernetes_setup,
            ksm_config_base64_path=(
                setup_result.ksm_config_base64_path if setup_result else None
            ),
            ksm_secret_directory=(
                setup_result.ksm_secret_directory if setup_result else None
            ),
        )
        print()  # Add trailing newline

    # ========================
    # Configuration Input Methods
    # ========================

    def _get_port_config(self) -> int:
        """Get and validate port configuration"""
        print(f"{bcolors.BOLD}\nPort:{bcolors.ENDC}")
        print(f"  The port on which Commander Service will listen")
        while True:
            port_input = input(f"{bcolors.OKBLUE}Port [Press Enter for {DockerSetupConstants.DEFAULT_PORT}]:{bcolors.ENDC} ").strip() or str(DockerSetupConstants.DEFAULT_PORT)
            try:
                return ConfigValidator.validate_port(port_input)
            except ValidationError as e:
                print(f"{bcolors.FAIL}Error: {str(e)}{bcolors.ENDC}")

    def _get_commands_config(self, params) -> str:
        """Get and validate commands configuration"""
        from ..config.service_config import ServiceConfig
        
        service_config = ServiceConfig()
        
        print(f"\n{bcolors.BOLD}Allowed Commands:{bcolors.ENDC}")
        print(f"  Enter comma-separated commands (e.g., search,share-record,record-add)")
        
        while True:
            commands = input(f"{bcolors.OKBLUE}Commands [Press Enter for '{DockerSetupConstants.DEFAULT_COMMANDS}']:{bcolors.ENDC} ").strip() or DockerSetupConstants.DEFAULT_COMMANDS
            
            try:
                return service_config.validate_command_list(commands, params)
            except ValidationError as e:
                print(f"{bcolors.FAIL}Error: {str(e)}{bcolors.ENDC}")
                print(f"{bcolors.WARNING}Please try again with valid commands.{bcolors.ENDC}")

    def _get_queue_config(self) -> bool:
        """Get queue mode configuration"""
        print(f"\n{bcolors.BOLD}Queue Mode:{bcolors.ENDC}")
        print(f"  Queue mode enables async API (v2) for better performance")
        queue_input = input(f"{bcolors.OKBLUE}Enable queue mode? [Press Enter for Yes] (y/n):{bcolors.ENDC} ").strip().lower()
        return queue_input != 'n'
