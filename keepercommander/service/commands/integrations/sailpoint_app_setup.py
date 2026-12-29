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

"""SailPoint App integration setup command."""

import json
import os
from dataclasses import asdict

from .... import vault
from ....display import bcolors
from ....error import CommandError
from ....utils import is_email
from ...docker import (
    DockerComposeBuilder, DockerSetupPrinter, SailPointConfig, SetupResult, ServiceConfig,
)
from .integration_setup_base import IntegrationSetupCommand
from .sailpoint.command_policy import SailPointCommandPolicy
from .sailpoint.config_fields import read_capabilities
from .sailpoint.constants import (
    ALLOW_FOLDERS_FIELD,
    ALLOW_RECORDS_FIELD,
    ALLOW_ROLES_FIELD,
    ALLOW_TEAMS_FIELD,
    DEFAULT_POLL_INTERVAL_SECONDS,
    DOCKER_RECORD_ENV,
    MIN_POLL_INTERVAL_SECONDS,
    PENDING_ENTITLEMENTS_FIELD,
    POLL_INTERVAL_FIELD,
    SAILPOINT_BANNED_COMMANDS,
    SAILPOINT_MARKER_FIELD,
    SAILPOINT_RECORD_ENV,
    TRANSFER_TARGET_EMAIL_FIELD,
)
from .sailpoint.pending_store import SailPointPendingStore


class SailPointAppSetupCommand(IntegrationSetupCommand):

    def get_integration_name(self):
        return 'SailPoint'

    def get_integration_config_marker_field(self):
        return SAILPOINT_MARKER_FIELD

    def get_default_folder_name(self):
        return 'Commander Service Mode - SailPoint'

    def get_default_record_name(self):
        return 'Commander Service Mode SailPoint Config'

    def get_record_env_key(self) -> str:
        return SAILPOINT_RECORD_ENV

    def get_service_commands(self) -> str:
        return SailPointCommandPolicy.default_allowlist()

    def get_banned_commands(self) -> tuple:
        return tuple(SAILPOINT_BANNED_COMMANDS)

    def get_integration_service_name(self) -> None:
        """SailPoint runs in Commander Service Mode; there is no SailPoint container."""
        return None

    def _build_docker_compose_builder(
        self, setup_result: SetupResult, service_config: ServiceConfig,
        record_uid: str, config=None,
    ) -> DockerComposeBuilder:
        """Build the Commander-only service used by Compose and Kubernetes."""
        cfg = asdict(service_config)
        cfg['commands'] = self.sanitize_service_commands(cfg.get('commands') or '')
        return DockerComposeBuilder(
            setup_result,
            cfg,
            commander_service_name=self.get_commander_service_name(),
            commander_container_name=self.get_commander_container_name(),
            commander_environment={
                DOCKER_RECORD_ENV: setup_result.record_uid,
                self.get_record_env_key(): record_uid,
            },
        )

    def collect_integration_config(self, params, transfer_target_default: str = ''):
        print(f"\n{bcolors.BOLD}SHARE ENTITLEMENTS:{bcolors.ENDC}")
        print(f"  Control which share entitlements SailPoint may manage via Service Mode")
        allow_folders = self._prompt_yes_no('Allow folder shares?', default=True)
        allow_records = self._prompt_yes_no('Allow record shares?', default=True)

        print(f"\n{bcolors.BOLD}IDENTITY ENTITLEMENTS:{bcolors.ENDC}")
        print(f"  Control whether SailPoint may assign roles/teams via enterprise-user")
        allow_roles = self._prompt_yes_no('Allow role assignment?', default=True)
        allow_teams = self._prompt_yes_no('Allow team assignment?', default=True)

        print(f"\n{bcolors.BOLD}VAULT TRANSFER TARGET:{bcolors.ENDC}")
        print(f"  Active user that receives vault data when SailPoint offboards via transfer-user")
        transfer_target_email = self._prompt_transfer_target_email(transfer_target_default)

        print(f"\n{bcolors.BOLD}POLL INTERVAL:{bcolors.ENDC}")
        print(f"  How often (seconds) to check whether invited users have become Active")
        while True:
            raw = input(
                f"{bcolors.OKBLUE}Interval seconds "
                f"[Press Enter for {DEFAULT_POLL_INTERVAL_SECONDS}]:{bcolors.ENDC} "
            ).strip()
            if not raw:
                interval = DEFAULT_POLL_INTERVAL_SECONDS
                break
            try:
                interval = max(MIN_POLL_INTERVAL_SECONDS, int(raw))
                break
            except ValueError:
                print(
                    f"{bcolors.FAIL}Error: Enter a whole number of seconds "
                    f"(>= {MIN_POLL_INTERVAL_SECONDS}){bcolors.ENDC}"
                )

        print(f"\n{bcolors.OKGREEN}{bcolors.BOLD}✓ SailPoint Configuration Complete!{bcolors.ENDC}")
        return SailPointConfig(
            allow_folders=allow_folders,
            allow_records=allow_records,
            allow_roles=allow_roles,
            allow_teams=allow_teams,
            transfer_target_email=transfer_target_email,
            poll_interval_seconds=interval,
        )

    def _prompt_transfer_target_email(self, default: str = '') -> str:
        default = (default or '').strip()
        while True:
            if default:
                prompt = (
                    f"{bcolors.OKBLUE}Transfer target email "
                    f"[Press Enter for {default}]:{bcolors.ENDC} "
                )
            else:
                prompt = f"{bcolors.OKBLUE}Transfer target email (required):{bcolors.ENDC} "
            value = input(prompt).strip() or default
            if value and is_email(value):
                return value
            print(
                f"{bcolors.FAIL}Error: Enter a valid email address"
                f"{' or press Enter to keep the current value' if default else ''}{bcolors.ENDC}"
            )

    def build_record_custom_fields(self, config):
        return [
            vault.TypedField.new_field('text', 'true', SAILPOINT_MARKER_FIELD),
            vault.TypedField.new_field(
                'text', 'true' if config.allow_folders else 'false', ALLOW_FOLDERS_FIELD
            ),
            vault.TypedField.new_field(
                'text', 'true' if config.allow_records else 'false', ALLOW_RECORDS_FIELD
            ),
            vault.TypedField.new_field(
                'text', 'true' if config.allow_roles else 'false', ALLOW_ROLES_FIELD
            ),
            vault.TypedField.new_field(
                'text', 'true' if config.allow_teams else 'false', ALLOW_TEAMS_FIELD
            ),
            vault.TypedField.new_field(
                'text', config.transfer_target_email, TRANSFER_TARGET_EMAIL_FIELD
            ),
            vault.TypedField.new_field('text', str(config.poll_interval_seconds), POLL_INTERVAL_FIELD),
            vault.TypedField.new_field('text', json.dumps({}), PENDING_ENTITLEMENTS_FIELD),
        ]

    def _run_integration_setup(self, params, setup_result: SetupResult,
                               service_config: ServiceConfig,
                               record_name: str):
        """Create/update dedicated SailPoint config record (not the Docker config record)."""
        DockerSetupPrinter.print_header('SailPoint Configuration')
        existing_uid = self._find_record_in_folder(params, setup_result.folder_uid, record_name)
        transfer_default = ''
        if existing_uid:
            transfer_default = read_capabilities(params, existing_uid).transfer_target_email
        config = self.collect_integration_config(params, transfer_target_default=transfer_default)

        DockerSetupPrinter.print_step(1, 2, f"Creating SailPoint config record '{record_name}'...")
        custom_fields = self.build_record_custom_fields(config)
        record_uid = self._create_integration_record(
            params, record_name, setup_result.folder_uid, custom_fields
        )

        DockerSetupPrinter.print_step(2, 2, 'Updating docker-compose.yml (Commander service only)...')
        self._update_docker_compose(setup_result, service_config, record_uid, config)
        return record_uid, config

    def _update_record_custom_fields(self, params, record_uid: str, custom_fields) -> None:
        """Preserve existing pending_entitlements JSON when re-running setup."""
        existing_pending = SailPointPendingStore.load(params, record_uid)
        if existing_pending:
            payload = json.dumps(existing_pending, indent=2, sort_keys=True)
            custom_fields = [
                f for f in custom_fields if getattr(f, 'label', None) != PENDING_ENTITLEMENTS_FIELD
            ] + [vault.TypedField.new_field('text', payload, PENDING_ENTITLEMENTS_FIELD)]
        super()._update_record_custom_fields(params, record_uid, custom_fields)

    def _update_docker_compose(self, setup_result, service_config, record_uid, config=None):
        """Commander-only compose: COMMANDER_RECORD + SAILPOINT_RECORD (no SailPoint app container)."""
        compose_file = os.path.join(os.getcwd(), 'docker-compose.yml')
        compose_exists = os.path.exists(compose_file)
        if compose_exists:
            DockerSetupPrinter.print_warning(
                'Rewriting docker-compose.yml for SailPoint Commander service. Hand edits will be lost.'
            )

        try:
            self._write_ksm_secret_files(setup_result)
            builder = self._build_docker_compose_builder(
                setup_result, service_config, record_uid, config
            )
            self._write_private_file(compose_file, builder.build())
            DockerSetupPrinter.print_success(
                'docker-compose.yml regenerated successfully'
                if compose_exists else 'docker-compose.yml created successfully'
            )
        except Exception as e:
            raise CommandError(self.get_command_name(), f'Failed to update docker-compose.yml: {str(e)}')

    def print_integration_specific_resources(self, config):
        print(f"    • Allow Folders: {bcolors.OKBLUE}{config.allow_folders}{bcolors.ENDC}")
        print(f"    • Allow Records: {bcolors.OKBLUE}{config.allow_records}{bcolors.ENDC}")
        print(f"    • Allow Roles: {bcolors.OKBLUE}{config.allow_roles}{bcolors.ENDC}")
        print(f"    • Allow Teams: {bcolors.OKBLUE}{config.allow_teams}{bcolors.ENDC}")
        print(
            f"    • Transfer Target: {bcolors.OKBLUE}{config.transfer_target_email}{bcolors.ENDC}"
        )
        print(f"    • Poll Interval: {bcolors.OKBLUE}{config.poll_interval_seconds}s{bcolors.ENDC}")
        print(f"    • Pending JSON field: {bcolors.OKBLUE}{PENDING_ENTITLEMENTS_FIELD}{bcolors.ENDC}")
        print(f"    • Env key: {bcolors.OKBLUE}{self.get_record_env_key()}{bcolors.ENDC}")

    def print_integration_commands(self):
        print(f"\n{bcolors.BOLD}SailPoint / Service Mode usage:{bcolors.ENDC}")
        print(f"  {bcolors.OKGREEN}• enterprise-user user@co.com --invite --add-role Role --add-team Team{bcolors.ENDC}")
        print(f"    Invite now; role/team queued until the user is Active")
        print(f"  {bcolors.OKGREEN}• share-record -e user@co.com RECORD_UID{bcolors.ENDC}")
        print(f"  {bcolors.OKGREEN}• share-folder -e user@co.com FOLDER_UID{bcolors.ENDC}")
        print(f"    Queued while invited; applied after activation")
        print(f"  {bcolors.OKGREEN}• transfer-user 'leaving@co.com' -f{bcolors.ENDC}")
        print(f"    Transfers vault to the configured target, then removes the leaving user\n")
