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
        """Print common deployment steps (header + steps 1-5)"""
        DockerSetupPrinter.print_header("Next Steps to Deploy")
        
        print(f"\n{bcolors.BOLD}Step 1: Quit from this session{bcolors.ENDC}")
        print(f"  {bcolors.OKGREEN}quit{bcolors.ENDC}")
        
        if login_mode == DockerLoginMode.OIDC:
            if oidc_token_source is OidcTokenSource.RUNTIME_MOUNT:
                print(f"\n{bcolors.BOLD}Step 2: Use the mounted JWT{bcolors.ENDC}")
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
                print(f"\n{bcolors.BOLD}Step 2: Remove the local JWT file{bcolors.ENDC}")
                if paths:
                    quoted_paths = ' '.join(shlex.quote(path) for path in paths)
                    print(f"  {bcolors.OKGREEN}rm {quoted_paths}{bcolors.ENDC}")
                else:
                    print("  Remove the local JWT after confirming its upload.")
        else:
            from ... import utils
            config_file = config_path if config_path else str(utils.get_default_path() / 'config.json')
            print(f"\n{bcolors.BOLD}Step 2: Delete the local config.json file{bcolors.ENDC}")
            print(f"  {bcolors.OKGREEN}rm {shlex.quote(config_file)}{bcolors.ENDC}")
            print(f"  Why? Prevents device token conflicts - Docker will download its own config.")
        
        step_3_title = (
            "Step 3: Review deployment files"
            if kubernetes_setup
            else "Step 3: Review docker-compose.yml"
        )
        compose_path = shlex.quote(os.path.abspath('docker-compose.yml'))
        print(f"\n{bcolors.BOLD}{step_3_title}{bcolors.ENDC}")
        print(f"  {bcolors.OKGREEN}cat {compose_path}{bcolors.ENDC}")
        if kubernetes_setup:
            print(
                f"  {bcolors.OKGREEN}cat "
                f"{shlex.quote(kubernetes_setup['manifest_path'])}{bcolors.ENDC}"
            )
        
        step_4_title = (
            "Step 4: Start the services (choose one)"
            if kubernetes_setup
            else "Step 4: Start the services"
        )
        print(f"\n{bcolors.BOLD}{step_4_title}{bcolors.ENDC}")
        compose_up = f"docker compose -f {compose_path} up -d"
        if ksm_config_base64_path:
            config_path = shlex.quote(ksm_config_base64_path)
            compose_up = (
                f'export KSM_CONFIG="$(cat {config_path})" && {compose_up}'
            )
        print(f"  {bcolors.OKGREEN}{compose_up}{bcolors.ENDC}")
        if kubernetes_setup:
            print(
                f"  Namespace '{kubernetes_setup['namespace']}' and ServiceAccount "
                f"'{kubernetes_setup['service_account']}' must exist."
            )
            secret_files = kubernetes_setup.get('secret_file_paths') or {}
            if secret_files:
                namespace = shlex.quote(kubernetes_setup['namespace'])
                secret_name = shlex.quote(kubernetes_setup['secret_name'])
                secret_files_args = ' '.join(
                    shlex.quote(f'--from-file={key}={path}')
                    for key, path in secret_files.items()
                )
                print(
                    f"  {bcolors.OKGREEN}kubectl create secret generic {secret_name} "
                    f"--namespace {namespace} {secret_files_args} "
                    f"--dry-run=client -o yaml | kubectl apply "
                    f"--namespace {namespace} -f -{bcolors.ENDC}"
                )
            manifest_path = shlex.quote(kubernetes_setup['manifest_path'])
            print(f"  {bcolors.OKGREEN}kubectl apply -f {manifest_path}{bcolors.ENDC}")
        
        step_5_title = (
            "Step 5: Check deployment status"
            if kubernetes_setup
            else "Step 5: Check services health"
        )
        print(f"\n{bcolors.BOLD}{step_5_title}{bcolors.ENDC}")
        print(f"  {bcolors.OKGREEN}docker ps{bcolors.ENDC} - View container status")
        print(f"  {bcolors.OKGREEN}docker logs {container_name}{bcolors.ENDC} - View Commander logs")
        if integration_container_name:
            print(
                f"  {bcolors.OKGREEN}docker logs {integration_container_name}{bcolors.ENDC} "
                "- View integration logs"
            )
        print(f"  {bcolors.OKGREEN}curl http://localhost:{port}/health{bcolors.ENDC} - Test health endpoint")
        if kubernetes_setup:
            namespace = shlex.quote(kubernetes_setup['namespace'])
            commander_deployment = shlex.quote(
                kubernetes_setup.get('commander_service_name', 'commander')
            )
            print(f"  {bcolors.OKGREEN}kubectl get pods -n {namespace}{bcolors.ENDC}")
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
        if ksm_secret_directory:
            print(
                f"  Keep the sensitive local bootstrap files out of source control. "
                f"After the selected deployment starts, clear the shell variable "
                f"and remove them: "
                f"{bcolors.OKGREEN}unset KSM_CONFIG && rm -r "
                f"{shlex.quote(ksm_secret_directory)}{bcolors.ENDC}"
            )

