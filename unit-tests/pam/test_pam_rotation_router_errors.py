"""KC-1571 review item 5: a router error of `set_record_rotation` reaches the bulk callers (import / extend / update).

`pam rotation edit` keeps logging such an error as a warning; with `raise_router_errors=True` (the batch callers) it is
raised, so a throttle is retried and any other failure is reported instead of being dropped.
"""
import logging
import os
import sys
import unittest
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, os.path.dirname(__file__))

from keepercommander import vault
from keepercommander.commands.discoveryrotation import PAMCreateRecordRotationCommand
from keepercommander.commands.pam_import import batch_step2
from keepercommander.commands.pam_import.base import PamMachineObject, PamUserObject
from keepercommander.commands.pam_import.throttle_retry import call_with_throttle_retry
from keepercommander.error import KeeperApiError

from test_pam_rotation import TEST_CONFIG_UID, TEST_RECORD_UID, TEST_RESOURCE_UID, create_mock_params_and_record

DR = 'keepercommander.commands.discoveryrotation.'
STEP2 = 'keepercommander.commands.pam_import.batch_step2.'
THROTTLE = KeeperApiError(403, 'Throttled: too many requests, try again in 1 second')


def run_rotation_command(router_error, **extra):
    """PAMCreateRecordRotationCommand.execute for a user with a config and no resource; the router call raises."""
    params, record = create_mock_params_and_record()
    params.record_rotation_cache = {}
    params.nested_share_records = {}
    record.record_uid = TEST_RECORD_UID
    config = MagicMock(spec=vault.TypedRecord)
    config.record_uid = TEST_CONFIG_UID
    config.record_type = 'pamAwsConfiguration'
    config.version = 6
    resource_field = MagicMock()
    resource_field.value = [{'resourceRef': [TEST_RESOURCE_UID]}]
    config.get_typed_field.return_value = resource_field
    user_dag, config_dag = MagicMock(), MagicMock()
    user_dag.linking_dag.has_graph = False
    config_dag.linking_dag.has_graph = True
    config_dag.get_all_owners.return_value = []
    config_dag.resource_belongs_to_config.return_value = False
    config_dag.user_belongs_to_resource.return_value = False
    config_dag.get_resource_uid.return_value = None
    config_dag.record.record_uid = TEST_CONFIG_UID
    with ExitStack() as stack:
        stack.enter_context(patch(DR + 'api.sync_down'))
        router = stack.enter_context(patch(DR + 'router_set_record_rotation_information', side_effect=router_error))
        stack.enter_context(patch('keepercommander.vault_extensions.find_records', return_value=[config]))
        stack.enter_context(patch(DR + 'resolve_pam_record', side_effect=lambda p, ident, rec_type=None: (
            record if ident == TEST_RECORD_UID else config if ident == TEST_CONFIG_UID else None)))
        stack.enter_context(patch('keepercommander.vault.KeeperRecord.load', return_value=record))
        stack.enter_context(patch(DR + 'get_keeper_tokens', return_value=(b'token', b'encrypted_key', b'transmission_key')))
        stack.enter_context(patch(DR + 'TunnelDAG', side_effect=[user_dag, config_dag]))
        stack.enter_context(patch('keepercommander.rest_api.SERVER_PUBLIC_KEYS',
                                  {8: ec.generate_private_key(ec.SECP256R1()).public_key()}))
        PAMCreateRecordRotationCommand().execute(params, record_name=TEST_RECORD_UID, config=TEST_CONFIG_UID,
                                                 force=True, silent=True, **extra)
    return router


class TestRotationCommandRouterErrors(unittest.TestCase):
    def test_default_keeps_logging_a_warning(self):
        with self.assertLogs(level=logging.WARNING) as logs:
            router = run_rotation_command(THROTTLE)
        router.assert_called_once()
        self.assertTrue(any('Set rotation error' in line for line in logs.output))

    def test_bulk_callers_get_the_error(self):
        with self.assertRaises(KeeperApiError) as ctx:
            run_rotation_command(THROTTLE, raise_router_errors=True)
        self.assertEqual(ctx.exception.result_code, 403)

    def test_the_raised_throttle_is_what_the_retry_wrapper_recognises(self):
        calls = []

        def execute():
            calls.append(1)
            if len(calls) < 3:
                run_rotation_command(THROTTLE, raise_router_errors=True)
            return 'ok'

        with patch('keepercommander.commands.pam_import.throttle_retry.time.sleep') as sleep:
            result = call_with_throttle_retry(execute, max_retries=5, label='t')
        self.assertEqual((result, len(calls)), ('ok', 3))
        self.assertEqual(sleep.call_count, 2)


def user(uid, title, **rotation):
    obj = PamUserObject.load({'type': 'pamUser', 'title': title, 'login': title, 'password': 'p',
                              'rotation_settings': {'rotation': 'general', 'enabled': 'on', **rotation}})
    obj.uid = uid
    obj._extend_tag = 'new'
    return obj


def machine(*users):
    mach = PamMachineObject.load({'type': 'pamMachine', 'title': 'M1', 'host': 'h'})
    mach.uid = 'MMMMMMMMMMMMMMMMMMMMMA'
    mach._extend_tag = 'new'
    mach.users = list(users)
    return mach


class FakePrc:
    """prc.execute: raises the error given for a user uid; records the kwargs."""

    def __init__(self, errors=None):
        self.errors = errors or {}
        self.calls = []

    def execute(self, params, **kwargs):
        self.calls.append(kwargs)
        err = self.errors.get(kwargs.get('record_name'))
        if err is not None:
            raise err


class TestBatchStep2ReportsRotationFailures(unittest.TestCase):
    U1, U2 = 'U1' * 11, 'U2' * 11

    def run_full(self, prc, mach, errors_out, queue=None):
        tdag = MagicMock()
        tdag.resource_belongs_to_config.return_value = True
        with patch(STEP2 + 'get_admin_credential', return_value='A' * 22), \
                patch(STEP2 + 'get_launch_credential', return_value='A' * 22), \
                patch(STEP2 + 'is_admin_external', return_value=False), \
                patch(STEP2 + '_rotation_exists', return_value=False), \
                patch(STEP2 + '_link_nested_user'), \
                patch(STEP2 + '_run_step2_machine'), \
                patch(STEP2 + '_apply_machine_allowed_settings'):
            batch_step2.run_step2_full(SimpleNamespace(), tdag, mach, 'cfg', prc, 'sfu', 'sfr',
                                       service_queue=queue, errors_out=errors_out)
        return tdag

    def test_the_command_is_asked_to_raise_router_errors(self):
        prc = FakePrc()
        self.run_full(prc, machine(user(self.U1, 'u1')), [])
        self.assertTrue(prc.calls and all(c.get('raise_router_errors') is True and c.get('silent') is True
                                          for c in prc.calls))

    def test_a_failed_rotation_is_recorded_and_the_next_user_still_runs(self):
        prc = FakePrc({self.U1: KeeperApiError(403, 'Not allowed: you have no right')})
        errors, queue = [], []
        u1 = user(self.U1, 'u1', service_resources=['svc'])
        u2 = user(self.U2, 'u2')
        with self.assertLogs(level='ERROR') as logs:
            tdag = self.run_full(prc, machine(u1, u2), errors, queue)
        self.assertEqual([c['record_name'] for c in prc.calls], [self.U1, self.U2])
        self.assertEqual(len(errors), 1)
        self.assertIn('rotation of u1:', errors[0])
        self.assertIn('Not allowed', errors[0])
        self.assertIn('DAG setup: rotation of "u1" was not applied', logs.output[0])
        self.assertEqual(queue, [])                      # no service re-send after a rotation that was never set
        tdag.set_launch_credentials.assert_called_once()  # the part AFTER the users still ran

    def test_a_successful_rotation_queues_its_service_accounts(self):
        queue = []
        self.run_full(FakePrc(), machine(user(self.U1, 'u1', service_resources=['svc'])), [], queue)
        self.assertEqual(len(queue), 1)

    def test_a_throttle_is_retried_not_reported(self):
        class ThrottleOnce(FakePrc):
            def execute(self, params, **kwargs):
                self.calls.append(kwargs)
                if len(self.calls) == 1:
                    raise THROTTLE

        prc, errors = ThrottleOnce(), []
        with patch('keepercommander.commands.pam_import.throttle_retry.time.sleep'), \
                patch(STEP2 + 'rest_fail_on_throttle', return_value=False):
            self.run_full(prc, machine(user(self.U1, 'u1')), errors)
        self.assertEqual(len(prc.calls), 2)
        self.assertEqual(errors, [])

    def test_without_an_error_list_the_failure_is_raised(self):
        prc = FakePrc({self.U1: KeeperApiError(403, 'Not allowed')})
        with self.assertRaises(KeeperApiError):
            self.run_full(prc, machine(user(self.U1, 'u1')), None)

    def test_service_accounts_failure_does_not_stop_the_next_one(self):
        prc = FakePrc({self.U1: KeeperApiError(403, 'Not allowed')})
        u1, u2 = user(self.U1, 'u1', service_resources=['s']), user(self.U2, 'u2', service_resources=['s'])
        mach = machine(u1, u2)
        errors = []
        with patch(STEP2 + 'resolve_service_resource_uids', return_value=['S' * 22]), \
                patch(STEP2 + 'get_admin_credential', return_value='A' * 22), \
                self.assertLogs(level='ERROR'):
            batch_step2.apply_service_rotations(SimpleNamespace(), prc, [(u1, mach), (u2, mach)], [mach], 'cfg',
                                                errors_out=errors)
        self.assertEqual([c['record_name'] for c in prc.calls], [self.U1, self.U2])
        self.assertEqual(len(errors), 1)


class TestUpdateAddsRotationWithTheSameRule(unittest.TestCase):
    def test_update_asks_the_command_to_raise_router_errors(self):
        from keepercommander.commands.pam_import import update_rotation
        with patch('keepercommander.commands.discoveryrotation.PAMCreateRecordRotationCommand') as command_class,                 patch('keepercommander.commands.pam_import.throttle_retry.rest_fail_on_throttle', return_value=False),                 patch('keepercommander.commands.pam_import.rotation_throttle.RotationThrottle'):
            add = update_rotation._default_add(SimpleNamespace())
            add({'record_name': TEST_RECORD_UID}, 'u1')
        command_class.return_value.execute.assert_called_once()
        kwargs = command_class.return_value.execute.call_args.kwargs
        self.assertTrue(kwargs['raise_router_errors'] and kwargs['silent'])


if __name__ == '__main__':
    unittest.main()
