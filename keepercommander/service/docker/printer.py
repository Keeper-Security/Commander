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
Output formatting utilities for Docker setup commands.
"""

import os
import shlex

from ...display import bcolors
from .models import DockerLoginMode, DockerSetupConstants, OidcTokenSource, SetupResult


class DockerSetupPrinter:
    """Utility class for consistent formatting across docker setup commands"""
    
    @staticmethod
    def print_header(title: str) -> None:
        """Print a formatted header"""
        separator = "═" * 59
        print(f"\n{bcolors.BOLD}{separator}{bcolors.ENDC}")
        print(f"{bcolors.BOLD}    {title}{bcolors.ENDC}")
        print(f"{bcolors.BOLD}{separator}{bcolors.ENDC}")
    
    @staticmethod
    def print_step(step_num: int, total_steps: int, message: str) -> None:
        """Print a step indicator"""
        print(f"\n{bcolors.OKBLUE}[{step_num}/{total_steps}]{bcolors.ENDC} {message}")
    
    @staticmethod
    def print_success(message: str, indent: bool = True) -> None:
        """Print a success message"""
        prefix = "  " if indent else ""
        print(f"{prefix}{bcolors.OKGREEN}✓{bcolors.ENDC}  {message}")
    
    @staticmethod
    def print_warning(message: str, indent: bool = True) -> None:
        """Print a warning message"""
        prefix = "  " if indent else ""
        print(f"{prefix}{bcolors.WARNING}⚠{bcolors.ENDC}  {message}")
    
    @staticmethod
    def print_completion(message: str) -> None:
        """Print a completion message"""
        print(f"\n{bcolors.OKGREEN}{bcolors.BOLD}✓ {message}{bcolors.ENDC}")

    @staticmethod
    def _print_deployment_section(title: str) -> None:
        """Print a section heading for deployment instructions."""
        print(f"\n{bcolors.BOLD}{title}{bcolors.ENDC}")
        print(f"{bcolors.OKBLUE}{'─' * len(title)}{bcolors.ENDC}")

    @staticmethod
    def _print_deployment_step(step_num: int, title: str) -> None:
        """Print a numbered deployment instruction."""
        print(f"\n{bcolors.BOLD}Step {step_num}: {title}{bcolors.ENDC}")
    
    @staticmethod
    def print_phase1_resources(setup_result: SetupResult, indent: str = "  ") -> None:
        """Print Phase 1 resources created (folder, app, record, config)"""
        print(f"{indent}• Shared Folder: {bcolors.OKBLUE}{setup_result.folder_name}{bcolors.ENDC}")
        print(f"{indent}• KSM App: {bcolors.OKBLUE}{setup_result.app_name}{bcolors.ENDC} (with edit permissions)")
        print(f"{indent}• Config Record: {bcolors.OKBLUE}{setup_result.record_uid}{bcolors.ENDC}")
        print(
            f"{indent}• KSM Bootstrap Config: {bcolors.OKGREEN}✓ Generated{bcolors.ENDC} "
            f"(used to fetch the Docker record)"
        )
    
    @staticmethod
    def print_common_deployment_steps(
        port: str,
        config_path: str = None,
        container_name: str = 'keeper-service',
        login_mode: DockerLoginMode = DockerLoginMode.KSM,
        cleanup_paths=None,
        oidc_token_source: OidcTokenSource = OidcTokenSource.KEEPER_RECORD,
        oidc_token_mount_source: str = None,
        kubernetes_setup=None,
        integration_container_name: str = None,
        ksm_config_base64_path: str = None,
        ksm_secret_directory: str = None,
    ) -> None:
        """Print shared setup guidance and separate deployment instructions."""
        DockerSetupPrinter.print_header("Next Steps to Deploy")

        DockerSetupPrinter._print_deployment_section("Before deployment")
        DockerSetupPrinter._print_deployment_step(1, "Exit Commander")
        print(f"  {bcolors.OKGREEN}quit{bcolors.ENDC}")

        if login_mode == DockerLoginMode.OIDC:
            if oidc_token_source is OidcTokenSource.RUNTIME_MOUNT:
                DockerSetupPrinter._print_deployment_step(2, "Use the mounted JWT")
                mounted_jwt = os.path.join(
                    oidc_token_mount_source or '',
                    DockerSetupConstants.OIDC_MOUNTED_TOKEN_FILENAME,
                )
                print(
                    f"  JWT moved to {bcolors.OKBLUE}{mounted_jwt}{bcolors.ENDC} "
                    "and mounted read-only in Commander."
                )
            else:
                paths = cleanup_paths or []
                DockerSetupPrinter._print_deployment_step(2, "Remove the local JWT file")
                if paths:
                    quoted_paths = ' '.join(shlex.quote(path) for path in paths)
                    print(f"  {bcolors.OKGREEN}rm {quoted_paths}{bcolors.ENDC}")
                else:
                    print("  Remove the local JWT after confirming its upload.")
        else:
            from ... import utils
            config_file = config_path if config_path else str(utils.get_default_path() / 'config.json')
            DockerSetupPrinter._print_deployment_step(2, "Delete the local config.json file")
            print(f"  {bcolors.OKGREEN}rm {shlex.quote(config_file)}{bcolors.ENDC}")
            print(f"  Why? Prevents device token conflicts - Docker will download its own config.")

        compose_path = shlex.quote(os.path.abspath('docker-compose.yml'))
        if kubernetes_setup:
            print(f"\n{bcolors.BOLD}Choose one deployment method below.{bcolors.ENDC}")

        DockerSetupPrinter._print_deployment_section("Docker Compose")
        DockerSetupPrinter._print_deployment_step(3, "Review the Compose file")
        print(f"  {bcolors.OKGREEN}cat {compose_path}{bcolors.ENDC}")
        DockerSetupPrinter._print_deployment_step(4, "Start the services")
        compose_up = f"docker compose -f {compose_path} up -d"
        if ksm_config_base64_path:
            config_path = shlex.quote(ksm_config_base64_path)
            compose_up = (
                f'export KSM_CONFIG="$(cat {config_path})" && {compose_up}'
            )
        print(f"  {bcolors.OKGREEN}{compose_up}{bcolors.ENDC}")
        DockerSetupPrinter._print_deployment_step(5, "Check Docker services")
        print(f"  {bcolors.OKGREEN}docker ps{bcolors.ENDC} - View container status")
        print(f"  {bcolors.OKGREEN}docker logs {container_name}{bcolors.ENDC} - View Commander logs")
        if integration_container_name:
            print(
                f"  {bcolors.OKGREEN}docker logs {integration_container_name}{bcolors.ENDC} "
                "- View integration logs"
            )
        print(f"  {bcolors.OKGREEN}curl http://localhost:{port}/health{bcolors.ENDC} - Test health endpoint")
        if ksm_secret_directory:
            print(
                "  Keep the private KSM bootstrap file for future Docker Compose "
                "recreation; remove it only when retiring this Compose deployment."
            )
            print(
                f"  {bcolors.OKGREEN}rm -r {shlex.quote(ksm_secret_directory)}"
                f"{bcolors.ENDC} - Run only when the Compose deployment is retired"
            )

        if kubernetes_setup:
            DockerSetupPrinter._print_deployment_section("Kubernetes")
            namespace_value = kubernetes_setup['namespace']
            service_account = kubernetes_setup['service_account']
            print(
                f"  Prerequisites: namespace '{namespace_value}' and ServiceAccount "
                f"'{service_account}' must exist."
            )

            DockerSetupPrinter._print_deployment_step(3, "Review the Kubernetes manifest")
            manifest_path = shlex.quote(kubernetes_setup['manifest_path'])
            print(f"  {bcolors.OKGREEN}cat {manifest_path}{bcolors.ENDC}")

            DockerSetupPrinter._print_deployment_step(
                4, "Create or update the bootstrap Secret"
            )
            secret_files = kubernetes_setup.get('secret_file_paths') or {}
            namespace = shlex.quote(namespace_value)
            secret_name = shlex.quote(kubernetes_setup['secret_name'])
            secret_config_path = (
                ksm_config_base64_path
                or kubernetes_setup.get('ksm_config_base64_path')
            )
            if not secret_config_path:
                raise ValueError(
                    'Kubernetes setup requires the private KSM config file path'
                )
            secret_args = [
                shlex.quote(
                    f'--from-file=ksm-config={secret_config_path}'
                )
            ]
            if secret_files:
                secret_args.extend(
                    shlex.quote(f'--from-file={key}={path}')
                    for key, path in secret_files.items()
                )
            secret_create = (
                f"kubectl create secret generic {secret_name} --namespace {namespace} "
                f"{' '.join(secret_args)} --dry-run=client -o yaml | "
                f"kubectl apply --namespace {namespace} -f -"
            )
            print(f"  {bcolors.OKGREEN}{secret_create}{bcolors.ENDC}")

            DockerSetupPrinter._print_deployment_step(5, "Apply the Kubernetes manifest")
            print(f"  {bcolors.OKGREEN}kubectl apply -f {manifest_path}{bcolors.ENDC}")

            DockerSetupPrinter._print_deployment_step(6, "Check Kubernetes status")
            namespace = shlex.quote(kubernetes_setup['namespace'])
            commander_deployment = shlex.quote(
                kubernetes_setup.get('commander_service_name', 'commander')
            )
            print(f"  {bcolors.OKGREEN}kubectl get pods -n {namespace}{bcolors.ENDC}")
            print(f"  {bcolors.OKGREEN}kubectl get services -n {namespace}{bcolors.ENDC}")
            print(
                f"  {bcolors.OKGREEN}kubectl logs deployment/{commander_deployment} "
                f"-n {namespace}{bcolors.ENDC} - Commander logs"
            )
            integration_deployment = kubernetes_setup.get('integration_service_name')
            if integration_deployment:
                integration_deployment = shlex.quote(integration_deployment)
                print(
                    f"  {bcolors.OKGREEN}kubectl logs deployment/{integration_deployment} "
                    f"-n {namespace}{bcolors.ENDC} - Integration logs"
                )

            print(
                f"  Optional: Access Service Mode locally at "
                f"http://localhost:{port} (on the machine running kubectl):"
            )
            print(
                f"  {bcolors.OKGREEN}kubectl port-forward service/{commander_deployment} "
                f"{port}:{port} -n {namespace}{bcolors.ENDC}"
            )
            print(
                f"  In another terminal, test health: "
                f"{bcolors.OKGREEN}curl http://localhost:{port}/health{bcolors.ENDC}"
            )

            if ksm_secret_directory:
                DockerSetupPrinter._print_deployment_section("Kubernetes cleanup")
                print(
                    "  After the deployment is healthy, remove the local staging "
                    "files; the Kubernetes Secret remains available to the pods:"
                )
                print(
                    f"  {bcolors.OKGREEN}rm -r {shlex.quote(ksm_secret_directory)}"
                    f"{bcolors.ENDC}"
                )
                print(
                    "  If abandoning this deployment, delete the cluster Secret only "
                    "when no existing workload depends on it:"
                )
                print(
                    f"  {bcolors.OKGREEN}kubectl delete secret "
                    f"{shlex.quote(kubernetes_setup['secret_name'])} "
                    f"-n {shlex.quote(namespace_value)}{bcolors.ENDC}"
                )

