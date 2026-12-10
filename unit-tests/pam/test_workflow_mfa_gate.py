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

"""Tests for the MFA-only workflow gate (check_workflow_mfa)."""

import unittest
from unittest.mock import MagicMock, patch

from keepercommander.commands.workflow import WorkflowGate, check_workflow_mfa
from keepercommander.proto import workflow_pb2

MFA = 'keepercommander.commands.workflow.mfa'
RECORD_UID = 'AAAAAAAAAAAAAAAAAAAAAA'


def _config(require_mfa):
    config = workflow_pb2.WorkflowConfig()
    config.parameters.requireMFA = require_mfa
    return config


class TestCheckWorkflowMfa(unittest.TestCase):

    def _start(self, target, **kwargs):
        patcher = patch(f'{MFA}.{target}', **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def setUp(self):
        self.params = MagicMock()
        self.params.user = 'alice@example.com'
        mock_vault = self._start('vault')
        mock_vault.KeeperRecord.load.return_value.title = 'Cloud resource'
        self.mock_is_record_owner = self._start('is_record_owner', return_value=False)
        self.mock_is_on_approver_list = self._start('is_on_approver_list', return_value=False)
        self.mock_post_request_to_router = self._start('_post_request_to_router', return_value=_config(True))
        self.mock_WorkflowMfaPrompt = self._start('WorkflowMfaPrompt')
        self.mock_WorkflowMfaPrompt.return_value.prompt.return_value = '123456'

    def test_prompts_and_returns_code_when_workflow_requires_mfa(self):
        gate = check_workflow_mfa(self.params, RECORD_UID)

        self.assertEqual(WorkflowGate(allowed=True, two_factor_value='123456'), gate)
        self.mock_WorkflowMfaPrompt.return_value.prompt.assert_called_once()

    def test_cancelled_prompt_blocks(self):
        self.mock_WorkflowMfaPrompt.return_value.prompt.return_value = None

        self.assertEqual(WorkflowGate(allowed=False), check_workflow_mfa(self.params, RECORD_UID))

    def test_no_prompt_when_workflow_does_not_require_mfa(self):
        self.mock_post_request_to_router.return_value = _config(False)

        self.assertEqual(WorkflowGate(allowed=True), check_workflow_mfa(self.params, RECORD_UID))
        self.mock_WorkflowMfaPrompt.assert_not_called()

    def test_no_prompt_without_workflow_config(self):
        self.mock_post_request_to_router.return_value = None

        self.assertEqual(WorkflowGate(allowed=True), check_workflow_mfa(self.params, RECORD_UID))
        self.mock_WorkflowMfaPrompt.assert_not_called()

    def test_no_prompt_when_config_read_fails(self):
        self.mock_post_request_to_router.side_effect = Exception('router unavailable')

        self.assertEqual(WorkflowGate(allowed=True), check_workflow_mfa(self.params, RECORD_UID))
        self.mock_WorkflowMfaPrompt.assert_not_called()

    def test_owner_is_exempt(self):
        self.mock_is_record_owner.return_value = True

        self.assertEqual(WorkflowGate(allowed=True), check_workflow_mfa(self.params, RECORD_UID))
        self.mock_post_request_to_router.assert_not_called()
        self.mock_WorkflowMfaPrompt.assert_not_called()

    def test_approver_is_exempt(self):
        self.mock_is_on_approver_list.return_value = True

        self.assertEqual(WorkflowGate(allowed=True), check_workflow_mfa(self.params, RECORD_UID))
        self.mock_WorkflowMfaPrompt.assert_not_called()


if __name__ == '__main__':
    unittest.main()
