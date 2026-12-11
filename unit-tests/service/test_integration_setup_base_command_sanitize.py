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

import os
import re
import stat
import tempfile
import unittest
from unittest import mock

from keepercommander.service.commands.integrations.gchat_app_setup import GChatAppSetupCommand
from keepercommander.service.commands.integrations.sailpoint_app_setup import SailPointAppSetupCommand
from keepercommander.service.commands.integrations.slack_app_setup import SlackAppSetupCommand
from keepercommander.service.commands.integrations.teams_app_setup import TeamsAppSetupCommand
from keepercommander.service.commands.integrations.zoom_app_setup import ZoomAppSetupCommand
from keepercommander.service.commands.service_now_app_setup import (
    ServiceNowAppSetupCommand,
    ServiceNowSetupConstants,
)
from keepercommander.service.commands.terraform_app_setup import (
    TerraformAppSetupCommand,
    TerraformSetupConstants,
)
from keepercommander.service.docker.models import ServiceConfig, SetupResult

_COMMAND_LIST_RE = re.compile(r"-c '([^']*)'")


class TestIntegrationSetupBaseCommandSanitize(unittest.TestCase):
    """A tampered/injected commands string must be confined to the integration's own get_service_commands() list."""

    def test_app_setup_commands_have_integration_specific_default_apps(self):
        commands_and_expected_names = (
            (SlackAppSetupCommand(), 'Commander Service Mode - Slack KSM App'),
            (TeamsAppSetupCommand(), 'Commander Service Mode - Teams KSM App'),
            (GChatAppSetupCommand(), 'Commander Service Mode - Google Chat KSM App'),
            (ZoomAppSetupCommand(), 'Commander Service Mode - Zoom Chat KSM App'),
            (SailPointAppSetupCommand(), 'Commander Service Mode - SailPoint KSM App'),
            (ServiceNowAppSetupCommand(), ServiceNowSetupConstants.DEFAULT_APP_NAME),
            (TerraformAppSetupCommand(), TerraformSetupConstants.DEFAULT_APP_NAME),
        )

        actual_names = []
        for command, expected_name in commands_and_expected_names:
            app_name = command.get_parser().parse_args([]).app_name
            self.assertEqual(app_name, expected_name)
            actual_names.append(app_name)

        self.assertEqual(len(actual_names), len(set(actual_names)))

    def _make_service_config(self, commands):
        return ServiceConfig(
            port=8900,
            commands=commands,
            queue_enabled=True,
            ngrok_enabled=False,
            ngrok_auth_token='',
            ngrok_custom_domain='',
            cloudflare_enabled=False,
            cloudflare_tunnel_token='',
            cloudflare_custom_domain='',
        )

    def test_update_docker_compose_strips_commands_outside_allowlist(self):
        cmd = GChatAppSetupCommand()
        allowed = set(cmd.get_service_commands().split(','))

        setup_result = SetupResult(
            folder_uid='folder-uid', folder_name='folder', app_uid='app-uid',
            app_name='app', record_uid='setup-record-uid', b64_config='cfg',
        )
        tampered_commands = cmd.get_service_commands() + ',malicious-command,rm'
        service_config = self._make_service_config(tampered_commands)

        cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmp_dir:
            os.chdir(tmp_dir)
            try:
                compose_path = os.path.join(
                    os.path.realpath(tmp_dir), 'docker-compose.yml'
                )
                with open(compose_path, 'w', encoding='utf-8') as f:
                    f.write('gchat-app: stale\n')
                if os.name == 'posix':
                    os.chmod(compose_path, 0o644)
                with mock.patch(
                    'keepercommander.service.docker.setup_base.utils.get_default_path',
                    return_value=os.path.join(tmp_dir, '.keeper'),
                ):
                    cmd._update_docker_compose(
                        setup_result, service_config, 'integration-record-uid'
                    )
                with open(compose_path) as f:
                    yaml_content = f.read()
                if os.name == 'posix':
                    self.assertEqual(
                        stat.S_IMODE(os.stat(compose_path).st_mode), 0o600
                    )
            finally:
                os.chdir(cwd)

        match = _COMMAND_LIST_RE.search(yaml_content)
        self.assertIsNotNone(match)
        written_commands = set(match.group(1).split(','))

        self.assertNotIn('malicious-command', written_commands)
        self.assertNotIn('rm', written_commands)
        self.assertEqual(written_commands, allowed)


if __name__ == '__main__':
    unittest.main()
