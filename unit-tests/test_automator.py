from types import SimpleNamespace
from unittest import TestCase, mock

from keepercommander.commands import enterprise  # noqa: F401  (load before automator to avoid a circular import)
from keepercommander.commands.automator import AutomatorMixin
from keepercommander.error import CommandError


def _automator(automator_id, name):
    return SimpleNamespace(automatorId=automator_id, name=name)


class TestFindAutomator(TestCase):

    def setUp(self):
        self.params = SimpleNamespace(automators=[
            _automator(101, 'My Automator'),
            _automator(202, 'my automator'),
            _automator(303, 'Other'),
        ])
        patcher = mock.patch.object(AutomatorMixin, 'ensure_loaded')
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_find_by_id(self):
        self.assertEqual(AutomatorMixin.find_automator(self.params, '202').automatorId, 202)

    def test_find_by_unique_name_case_insensitive(self):
        self.assertEqual(AutomatorMixin.find_automator(self.params, 'OTHER').automatorId, 303)

    def test_duplicate_name_message(self):
        with self.assertRaises(CommandError) as ctx:
            AutomatorMixin.find_automator(self.params, 'My Automator')
        message = str(ctx.exception)
        self.assertIn('There are 2 automators with name "My Automator".', message)
        self.assertIn('101, 202', message)
        self.assertNotIn('%d', message)
        self.assertNotIn(')"', message)

    def test_not_found(self):
        with self.assertRaises(CommandError) as ctx:
            AutomatorMixin.find_automator(self.params, 'Missing')
        self.assertIn('Automator with name "Missing" not found', str(ctx.exception))

    def test_empty_target(self):
        with self.assertRaises(CommandError):
            AutomatorMixin.find_automator(self.params, '')

    def test_automators_not_loaded(self):
        self.params.automators = None
        with self.assertRaises(CommandError) as ctx:
            AutomatorMixin.find_automator(self.params, 'My Automator')
        self.assertIn('not found', str(ctx.exception))


class TestAutomatorSetup(TestCase):
    """automator setup: normal two-step setup, and the already-running case."""

    def setUp(self):
        from keepercommander import crypto, utils
        from keepercommander.commands.automator import AutomatorSetupCommand
        from keepercommander.proto import automator_pb2

        self.pb = automator_pb2
        self.cmd = AutomatorSetupCommand()
        self.automator = automator_pb2.AutomatorInfo(automatorId=101, name='My Automator')

        tree_key = utils.generate_aes_key()
        ec_private, _ = crypto.generate_ec_key()
        self.params = SimpleNamespace(
            automators=[self.automator],
            forbid_rsa=True,
            enterprise={
                'unencrypted_tree_key': tree_key,
                'keys': {'ecc_encrypted_private_key': utils.base64_url_encode(
                    crypto.encrypt_aes_v2(crypto.unload_ec_private_key(ec_private), tree_key))},
            })
        _, automator_public = crypto.generate_ec_key()
        self.automator_public_key = crypto.unload_ec_public_key(automator_public)

        patcher = mock.patch.object(AutomatorMixin, 'ensure_loaded')
        patcher.start()
        self.addCleanup(patcher.stop)

    def _rest(self, setup_responses, get_response=None):
        calls = []
        setup_iter = iter(setup_responses)

        def communicate_rest(params, rq, endpoint, rs_type=None, **kwargs):
            calls.append((endpoint, rq))
            if endpoint == 'automator/automator_setup':
                return next(setup_iter)
            if endpoint == 'automator/automator_get':
                return get_response
            raise AssertionError('unexpected endpoint ' + endpoint)

        return calls, mock.patch('keepercommander.commands.automator.api.communicate_rest',
                                 side_effect=communicate_rest)

    def _step1_failed(self):
        # What Keeper returns when the Automator rejects setup_crypto with 409
        return self.pb.AdminSetupAutomatorResponse(
            success=False, automatorId=101, automatorState=self.pb.ERROR,
            message='No response from Automator')

    def _get(self, success, initialized):
        info = self.pb.AutomatorInfo(automatorId=101, name='My Automator')
        info.status.initialized = initialized
        return self.pb.AdminResponse(success=success, automatorInfo=[info])

    def test_normal_setup_runs_both_steps(self):
        step1 = self.pb.AdminSetupAutomatorResponse(
            success=True, automatorId=101, automatorState=self.pb.NEEDS_CRYPTO_STEP_2,
            automatorEccPublicKey=self.automator_public_key)
        step2 = self.pb.AdminSetupAutomatorResponse(
            success=True, automatorId=101, automatorState=self.pb.NEEDS_INITIALIZATION)
        calls, patch = self._rest([step1, step2])
        with patch, self.assertLogs(level='INFO') as logs:
            self.cmd.execute(self.params, target='My Automator')
        self.assertEqual([c[0] for c in calls], ['automator/automator_setup'] * 2)
        self.assertEqual(calls[0][1].automatorState, self.pb.NEEDS_CRYPTO_STEP_1)
        self.assertEqual(calls[1][1].automatorState, self.pb.NEEDS_CRYPTO_STEP_2)
        self.assertTrue(calls[1][1].encryptedTreeKey)
        self.assertTrue(any('is setup' in m for m in logs.output))

    def test_running_automator_fails_clearly(self):
        calls, patch = self._rest([self._step1_failed()], self._get(success=True, initialized=True))
        with patch, self.assertRaises(CommandError) as ctx:
            self.cmd.execute(self.params, target='My Automator')
        message = str(ctx.exception)
        self.assertIn('Automator "My Automator" is already set up and running', message)
        self.assertIn("\"automator reset 'My Automator'\"", message)
        self.assertIn("\"automator init 'My Automator'\"", message)
        self.assertIn('stops device approvals', message)
        # One setup call only: no retry, no step #2
        self.assertEqual([c[0] for c in calls], ['automator/automator_setup', 'automator/automator_get'])

    def test_step1_failure_not_running_keeps_old_behavior(self):
        for get_response in (self._get(success=True, initialized=False),
                             self._get(success=False, initialized=False)):
            with self.subTest(get_success=get_response.success):
                calls, patch = self._rest([self._step1_failed()], get_response)
                with patch, self.assertLogs(level='WARNING') as logs:
                    result = self.cmd.execute(self.params, target='My Automator')
                self.assertIsNone(result)
                self.assertTrue(any('setup step #1 error: No response from Automator' in m for m in logs.output))
                self.assertEqual([c[0] for c in calls], ['automator/automator_setup', 'automator/automator_get'])

    def test_step1_failure_status_check_error_keeps_old_behavior(self):
        def communicate_rest(params, rq, endpoint, rs_type=None, **kwargs):
            if endpoint == 'automator/automator_setup':
                return self._step1_failed()
            raise Exception('network error')

        with mock.patch('keepercommander.commands.automator.api.communicate_rest', side_effect=communicate_rest), \
                self.assertLogs(level='WARNING') as logs:
            self.cmd.execute(self.params, target='My Automator')
        self.assertTrue(any('setup step #1 error' in m for m in logs.output))
