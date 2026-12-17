import json
import unittest
from datetime import datetime
from unittest.mock import patch, MagicMock

from keepercommander.error import CommandError
import keepercommander.vault as vault

TEST_RECORD_UID = 'OYNvVgpPPJBrVfYOIRtdag'
TEST_CONFIG_UID = 'bU2LVM6LjX_hmCoSMDA7vg'
TEST_RESOURCE_UID = 'dU2LVM6LjX_hmCoSMDA7vx'
TEST_FOLDER_UID = 'M_SR5x7Q4cu9O0-RiLDN4A'
TEST_ADMIN_UID = 'aU2LVM6LjX_hmCoSMDA7va'


def create_mock_params_and_record(record_type='pamUser'):
    mock_params = MagicMock()
    mock_params.rest_context.server_key_id = 8
    mock_params.session_token = 'base64_encoded_session_token'  # Mock a base64 encoded session token
    mock_params.record_cache = {TEST_RECORD_UID: MagicMock(record_type='pamUser')}
    mock_params.subfolder_record_cache = {TEST_FOLDER_UID: [TEST_RECORD_UID]}
    mock_params.folder_cache = {TEST_FOLDER_UID: MagicMock()}
    mock_params.record_rotation_cache = {
        TEST_RECORD_UID: {
            'pwd_complexity': 'eyJ0eXBlIjogInBhc3N3b3JkX2NvbXBsZXhpdHkiLCAidmFsdWUiOiAiY29tcGxleGl0eV92YWx1ZSJ9',
            'configuration_uid': TEST_CONFIG_UID,
            'schedule': '[]',
            'resourceUid': TEST_RESOURCE_UID,
            'revision': 1  # Ensure revision is set
        }
    }
    mock_params.rest_context.server_base = 'https://fake.keepersecurity.com'  # Mock URL as string

    mock_typed_record = MagicMock(spec=vault.TypedRecord)
    mock_typed_record.record_type = record_type
    mock_typed_record.record_uid = TEST_RECORD_UID
    mock_typed_record.title = 'Mock Title'  # Add the title attribute
    mock_typed_record.record_key = b'\x00' * 16  # Add the record_key attribute

    return mock_params, mock_typed_record


def create_mock_params():
    mock_params = MagicMock()
    mock_params.rest_context.server_key_id = 8
    mock_params.session_token = 'base64_encoded_session_token'
    mock_params.record_cache = {
        TEST_RECORD_UID: {
            'data_unencrypted': json.dumps({'title': 'Mock Title', 'type': 'pamMachine'})
        }
    }
    mock_params.subfolder_record_cache = {TEST_FOLDER_UID: [TEST_RECORD_UID]}
    mock_params.folder_cache = {TEST_FOLDER_UID: MagicMock()}
    mock_params.rest_context.server_base = 'https://fake.keepersecurity.com'

    return mock_params



import requests
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from keepercommander import crypto, utils
from keepercommander.commands.discoveryrotation import (PAMCreateRecordRotationCommand, PAMListRecordRotationCommand,
                                                        PAMGatewayListCommand, PAMRouterGetRotationInfo,
                                                        resolve_record_schedule_data, schedule_from_pam_config,
                                                        resolve_record_rotation_revision,
                                                        refresh_vault_for_schedule_config,
                                                        uses_default_rotation_schedule)

class TestPAMCreateRecordRotationCommand(unittest.TestCase):

    def setUp(self):
        self.command = PAMCreateRecordRotationCommand()
        self.parser = self.command.get_parser()
        self.transmission_key = b'transmission_key'
        self.session_token = b'encrypted_session_token'
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        self.public_key = self.private_key.public_key()

        # Serialize and deserialize the public key to ensure compatibility
        public_key_bytes = self.public_key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        loaded_public_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_key_bytes)

        self.encrypted_transmission_key = crypto.encrypt_ec(self.transmission_key, loaded_public_key)
        self.encrypted_session_token = crypto.encrypt_aes_v2(self.session_token, self.transmission_key)

    def test_parser(self):
        args = self.parser.parse_args(['--record', 'record_uid', '--force'])
        self.assertEqual(args.record_name, 'record_uid')
        self.assertTrue(args.force)

    @patch('keepercommander.vault.KeeperRecord.load')
    @patch('keepercommander.commands.discoveryrotation.TunnelDAG')
    @patch('keepercommander.rest_api.SERVER_PUBLIC_KEYS', {8: ec.generate_private_key(ec.SECP256R1()).public_key()})
    def test_execute_with_folder(self, mock_TunnelDAG, mock_load):
        mock_params, mock_typed_record = create_mock_params_and_record()

        mock_load.return_value = mock_typed_record

        mock_dag_instance = mock_TunnelDAG.return_value
        mock_dag_instance.linking_dag.has_graph = True
        mock_dag_instance.check_if_resource_has_admin.return_value = True
        mock_dag_instance.get_all_owners.return_value = [TEST_RESOURCE_UID]
        mock_dag_instance.resource_belongs_to_config.return_value = True
        mock_dag_instance.user_belongs_to_resource.return_value = True
        mock_dag_instance.record.record_uid = TEST_CONFIG_UID  # Ensure it returns a string

        kwargs = {
            'folder_name': TEST_FOLDER_UID,
            'force': True  # Add force to the kwargs
        }

        self.command.execute(mock_params, **kwargs)
        self.assertTrue(mock_load.called)
        self.assertTrue(mock_TunnelDAG.called)

    @patch('keepercommander.vault.KeeperRecord.load', return_value=None)
    @patch('keepercommander.commands.discoveryrotation.TunnelDAG')
    @patch('keepercommander.rest_api.SERVER_PUBLIC_KEYS', {8: ec.generate_private_key(ec.SECP256R1()).public_key()})
    def test_execute_with_no_record(self, mock_TunnelDAG, mock_load):
        mock_params, _ = create_mock_params_and_record()
        mock_params.record_cache = {}

        kwargs = {
            'record_name': 'non_existent_record',
            'force': True  # Add force to the kwargs
        }

        with self.assertRaises(CommandError):
            self.command.execute(mock_params, **kwargs)

    @patch('keepercommander.vault.KeeperRecord.load', return_value=None)
    @patch('keepercommander.commands.discoveryrotation.TunnelDAG')
    @patch('keepercommander.rest_api.SERVER_PUBLIC_KEYS', {8: ec.generate_private_key(ec.SECP256R1()).public_key()})
    def test_execute_with_invalid_password_complexity(self, mock_TunnelDAG, mock_load):
        mock_params, _ = create_mock_params_and_record()

        kwargs = {
            'record_name': TEST_RECORD_UID,
            'pwd_complexity': 'invalid_complexity',
            'force': True  # Add force to the kwargs
        }

        with self.assertRaises(CommandError):
            self.command.execute(mock_params, **kwargs)

    @patch('keepercommander.vault.KeeperRecord.load')
    @patch('keepercommander.commands.discoveryrotation.TunnelDAG')
    @patch('keepercommander.rest_api.SERVER_PUBLIC_KEYS', {8: ec.generate_private_key(ec.SECP256R1()).public_key()})
    def test_execute_with_valid_password_complexity(self, mock_TunnelDAG, mock_load):
        mock_params, mock_typed_record = create_mock_params_and_record()

        mock_load.return_value = mock_typed_record

        mock_dag_instance = mock_TunnelDAG.return_value
        mock_dag_instance.linking_dag.has_graph = True
        mock_dag_instance.check_if_resource_has_admin.return_value = True
        mock_dag_instance.get_all_owners.return_value = [TEST_RESOURCE_UID]
        mock_dag_instance.resource_belongs_to_config.return_value = True
        mock_dag_instance.user_belongs_to_resource.return_value = True
        mock_dag_instance.record.record_uid = TEST_CONFIG_UID  # Ensure it returns a string

        kwargs = {
            'record_name': TEST_RECORD_UID,
            'pwd_complexity': '32,5,5,5,5',
            'force': True  # Add force to the kwargs
        }

        self.command.execute(mock_params, **kwargs)
        self.assertTrue(mock_load.called)
        self.assertEqual(mock_typed_record.record_key, b'\x00' * 16)

    @patch('keepercommander.vault.KeeperRecord.load')
    @patch('keepercommander.commands.discoveryrotation.TunnelDAG')
    @patch('keepercommander.rest_api.SERVER_PUBLIC_KEYS', {8: ec.generate_private_key(ec.SECP256R1()).public_key()})
    def test_execute_with_valid_record(self, mock_TunnelDAG, mock_load):
        mock_params, mock_typed_record = create_mock_params_and_record()

        mock_load.return_value = mock_typed_record

        mock_dag_instance = mock_TunnelDAG.return_value
        mock_dag_instance.linking_dag.has_graph = True
        mock_dag_instance.check_if_resource_has_admin.return_value = True
        mock_dag_instance.get_all_owners.return_value = [TEST_RESOURCE_UID]
        mock_dag_instance.resource_belongs_to_config.return_value = True
        mock_dag_instance.user_belongs_to_resource.return_value = True
        mock_dag_instance.record.record_uid = TEST_CONFIG_UID  # Ensure it returns a string

        kwargs = {
            'record_name': TEST_RECORD_UID,
            'force': True  # Add force to the kwargs
        }

        self.command.execute(mock_params, **kwargs)
        self.assertTrue(mock_load.called)
        self.assertTrue(mock_TunnelDAG.called)
        self.assertEqual(mock_typed_record.record_key, b'\x00' * 16)

    @patch('keepercommander.commands.discoveryrotation.api.sync_down')
    @patch('keepercommander.vault.KeeperRecord.load')
    @patch('keepercommander.commands.discoveryrotation.TunnelDAG')
    @patch('keepercommander.rest_api.SERVER_PUBLIC_KEYS', {8: ec.generate_private_key(ec.SECP256R1()).public_key()})
    def test_execute_default_trust_cache_skips_forced_sync(self, mock_TunnelDAG, mock_load, mock_sync_down):
        # Direct .execute() calls (bulk PAM import/extend) default to trust_cache=True
        # and must not pay for an extra sync_down per record.
        mock_params, mock_typed_record = create_mock_params_and_record()
        mock_load.return_value = mock_typed_record

        mock_dag_instance = mock_TunnelDAG.return_value
        mock_dag_instance.linking_dag.has_graph = True
        mock_dag_instance.check_if_resource_has_admin.return_value = True
        mock_dag_instance.get_all_owners.return_value = [TEST_RESOURCE_UID]
        mock_dag_instance.resource_belongs_to_config.return_value = True
        mock_dag_instance.user_belongs_to_resource.return_value = True
        mock_dag_instance.record.record_uid = TEST_CONFIG_UID

        self.command.execute(mock_params, record_name=TEST_RECORD_UID, force=True)
        mock_sync_down.assert_not_called()

    @patch('keepercommander.commands.discoveryrotation.api.sync_down')
    @patch('keepercommander.vault.KeeperRecord.load')
    @patch('keepercommander.commands.discoveryrotation.TunnelDAG')
    @patch('keepercommander.rest_api.SERVER_PUBLIC_KEYS', {8: ec.generate_private_key(ec.SECP256R1()).public_key()})
    def test_execute_trust_cache_false_forces_sync_down(self, mock_TunnelDAG, mock_load, mock_sync_down):
        # trust_cache=False (the mode used by CLI dispatch) must refresh the local
        # rotation cache before any cached revision is read, to avoid submitting a
        # stale revision that collides with a real change made elsewhere.
        mock_params, mock_typed_record = create_mock_params_and_record()
        mock_load.return_value = mock_typed_record

        mock_dag_instance = mock_TunnelDAG.return_value
        mock_dag_instance.linking_dag.has_graph = True
        mock_dag_instance.check_if_resource_has_admin.return_value = True
        mock_dag_instance.get_all_owners.return_value = [TEST_RESOURCE_UID]
        mock_dag_instance.resource_belongs_to_config.return_value = True
        mock_dag_instance.user_belongs_to_resource.return_value = True
        mock_dag_instance.record.record_uid = TEST_CONFIG_UID

        self.command.execute(mock_params, record_name=TEST_RECORD_UID, force=True, trust_cache=False)
        mock_sync_down.assert_called_once_with(mock_params)

    @patch('keepercommander.commands.discoveryrotation.api.sync_down')
    @patch('keepercommander.vault.KeeperRecord.load')
    @patch('keepercommander.commands.discoveryrotation.TunnelDAG')
    @patch('keepercommander.rest_api.SERVER_PUBLIC_KEYS', {8: ec.generate_private_key(ec.SECP256R1()).public_key()})
    def test_execute_trust_cache_non_false_values_skip_forced_sync(self, mock_TunnelDAG, mock_load, mock_sync_down):
        # Only a literal False must opt into the forced-resync path; any other
        # value (None, 0, garbage) falls back to the safe/performant True default.
        mock_params, mock_typed_record = create_mock_params_and_record()
        mock_load.return_value = mock_typed_record

        mock_dag_instance = mock_TunnelDAG.return_value
        mock_dag_instance.linking_dag.has_graph = True
        mock_dag_instance.check_if_resource_has_admin.return_value = True
        mock_dag_instance.get_all_owners.return_value = [TEST_RESOURCE_UID]
        mock_dag_instance.resource_belongs_to_config.return_value = True
        mock_dag_instance.user_belongs_to_resource.return_value = True
        mock_dag_instance.record.record_uid = TEST_CONFIG_UID

        for ambiguous_value in (None, 0, ''):
            mock_sync_down.reset_mock()
            self.command.execute(mock_params, record_name=TEST_RECORD_UID, force=True,
                                  trust_cache=ambiguous_value)
            mock_sync_down.assert_not_called()

    def test_execute_args_defaults_trust_cache_false_and_sets_sync_data(self):
        mock_params = MagicMock()
        mock_params.sync_data = False
        with patch.object(self.command, 'execute') as mock_execute:
            self.command.execute_args(mock_params, f'--record {TEST_RECORD_UID} --force')
        self.assertTrue(mock_execute.called)
        called_kwargs = mock_execute.call_args.kwargs
        self.assertEqual(called_kwargs.get('trust_cache'), False)
        self.assertTrue(mock_params.sync_data)

    def test_execute_args_trust_cache_true_override_skips_sync_data(self):
        # A caller could still opt a dispatched invocation into cache-trusting mode
        # explicitly; when it does, execute_args must not force a post-sync.
        mock_params = MagicMock()
        mock_params.sync_data = False
        with patch.object(self.command, 'execute') as mock_execute:
            self.command.execute_args(mock_params, f'--record {TEST_RECORD_UID} --force', trust_cache=True)
        called_kwargs = mock_execute.call_args.kwargs
        self.assertEqual(called_kwargs.get('trust_cache'), True)
        self.assertFalse(mock_params.sync_data)

    def test_execute_args_ambiguous_trust_cache_values_normalize_to_true(self):
        # Same identity rule at the execute_args() layer: only a literal False
        # forces the post-sync; None/0/'' normalize to True (no forced post-sync).
        for ambiguous_value in (None, 0, ''):
            mock_params = MagicMock()
            mock_params.sync_data = False
            with patch.object(self.command, 'execute') as mock_execute:
                self.command.execute_args(mock_params, f'--record {TEST_RECORD_UID} --force',
                                          trust_cache=ambiguous_value)
            called_kwargs = mock_execute.call_args.kwargs
            self.assertEqual(called_kwargs.get('trust_cache'), True)
            self.assertFalse(mock_params.sync_data)

    def test_execute_args_sets_sync_data_even_when_execute_raises(self):
        # The post-sync guarantee must hold even if the command fails validation
        # partway through (e.g. "No PAM record is found").
        mock_params = MagicMock()
        mock_params.sync_data = False
        with patch.object(self.command, 'execute', side_effect=CommandError('', 'boom')):
            with self.assertRaises(CommandError):
                self.command.execute_args(mock_params, f'--record {TEST_RECORD_UID} --force')
        self.assertTrue(mock_params.sync_data)

    @patch('keepercommander.commands.discoveryrotation.api.sync_down')
    @patch('keepercommander.commands.discoveryrotation.router_set_record_rotation_information')
    @patch('keepercommander.vault_extensions.find_records')
    @patch('keepercommander.commands.discoveryrotation.resolve_pam_record')
    @patch('keepercommander.vault.KeeperRecord.load')
    @patch('keepercommander.commands.discoveryrotation.get_keeper_tokens')
    @patch('keepercommander.commands.discoveryrotation.TunnelDAG')
    @patch('keepercommander.rest_api.SERVER_PUBLIC_KEYS', {8: ec.generate_private_key(ec.SECP256R1()).public_key()})
    def test_execute_pam_user_with_config_no_resource(self, mock_TunnelDAG, mock_get_keeper_tokens, mock_load,
                                                      mock_resolve_pam_record, mock_find_records,
                                                      mock_router_set_rotation, mock_sync_down):
        record_uid = 'OYNvVgpPPJBrVfYOIRtdag'
        config_uid = 'bU2LVM6LjX_hmCoSMDA7vg'
        resource_uid = 'dU2LVM6LjX_hmCoSMDA7vx'

        mock_params, mock_typed_record = create_mock_params_and_record()
        mock_params.record_rotation_cache = {}
        mock_params.nested_share_records = {}
        mock_typed_record.record_uid = record_uid
        mock_load.return_value = mock_typed_record

        mock_pam_config_record = MagicMock(spec=vault.TypedRecord)
        mock_pam_config_record.record_uid = config_uid
        mock_pam_config_record.record_type = 'pamAwsConfiguration'
        mock_pam_config_record.version = 6
        resource_field = MagicMock()
        resource_field.value = [{'resourceRef': [resource_uid]}]
        mock_pam_config_record.get_typed_field.return_value = resource_field
        mock_find_records.return_value = [mock_pam_config_record]
        mock_resolve_pam_record.side_effect = lambda params, identifier, rec_type=None: (
            mock_typed_record if identifier == record_uid
            else mock_pam_config_record if identifier == config_uid
            else None
        )

        mock_user_dag = MagicMock()
        mock_user_dag.linking_dag.has_graph = False
        mock_config_dag = MagicMock()
        mock_config_dag.linking_dag.has_graph = True
        mock_config_dag.get_all_owners.return_value = []
        mock_config_dag.resource_belongs_to_config.return_value = False
        mock_config_dag.user_belongs_to_resource.return_value = False
        mock_config_dag.get_resource_uid.return_value = None
        mock_config_dag.record.record_uid = config_uid
        mock_TunnelDAG.side_effect = [mock_user_dag, mock_config_dag]
        mock_get_keeper_tokens.return_value = (b'token', b'encrypted_key', b'transmission_key')

        kwargs = {
            'record_name': record_uid,
            'config': config_uid,
            'force': True,
        }

        self.command.execute(mock_params, **kwargs)
        mock_config_dag.edit_tunneling_config.assert_not_called()
        mock_config_dag.link_resource_to_config.assert_called_once_with(resource_uid)
        mock_config_dag.link_user_to_resource.assert_called_once_with(record_uid, resource_uid, belongs_to=True)
        self.assertTrue(mock_router_set_rotation.called)
        mock_sync_down.assert_called()
        config_call = mock_TunnelDAG.call_args_list[1]
        self.assertTrue(config_call.kwargs.get('is_config'))

    @patch('keepercommander.commands.discoveryrotation.api.sync_down')
    @patch('keepercommander.commands.discoveryrotation.router_set_record_rotation_information')
    @patch('keepercommander.vault_extensions.find_records')
    @patch('keepercommander.commands.discoveryrotation.resolve_pam_record')
    @patch('keepercommander.vault.KeeperRecord.load')
    @patch('keepercommander.commands.discoveryrotation.get_keeper_tokens')
    @patch('keepercommander.commands.discoveryrotation.TunnelDAG')
    @patch('keepercommander.rest_api.SERVER_PUBLIC_KEYS', {8: ec.generate_private_key(ec.SECP256R1()).public_key()})
    def test_execute_pam_user_self_admin_resource_has_no_graph(
            self, mock_TunnelDAG, mock_get_keeper_tokens, mock_load,
            mock_resolve_pam_record, mock_find_records,
            mock_router_set_rotation, mock_sync_down):
        """Fresh import: resource stream empty, --config known, admin == user (self-rotate).

        Must open config DAG (is_config=True), link admin→resource — never ACL user→user.
        """
        user_uid = TEST_RECORD_UID
        config_uid = TEST_CONFIG_UID
        resource_uid = TEST_RESOURCE_UID

        mock_params, mock_typed_record = create_mock_params_and_record()
        mock_params.record_rotation_cache = {}
        mock_params.nested_share_records = {}
        mock_typed_record.record_uid = user_uid
        mock_typed_record.record_type = 'pamUser'
        mock_load.return_value = mock_typed_record

        mock_pam_config_record = MagicMock(spec=vault.TypedRecord)
        mock_pam_config_record.record_uid = config_uid
        mock_pam_config_record.record_type = 'pamNetworkConfiguration'
        mock_pam_config_record.version = 6
        mock_pam_config_record.get_typed_field.return_value = None
        mock_find_records.return_value = [mock_pam_config_record]

        mock_resource_record = MagicMock(spec=vault.TypedRecord)
        mock_resource_record.record_uid = resource_uid
        mock_resource_record.record_type = 'pamMachine'
        mock_resource_record.version = 3

        def _resolve(params, identifier, rec_type=None):
            if identifier == user_uid:
                return mock_typed_record
            if identifier == config_uid:
                return mock_pam_config_record
            if identifier == resource_uid:
                return mock_resource_record
            return None

        mock_resolve_pam_record.side_effect = _resolve

        mock_resource_dag = MagicMock()
        mock_resource_dag.linking_dag.has_graph = False
        mock_resource_dag.record.record_uid = resource_uid

        linked = {'resource': False, 'admin': False}
        mock_config_dag = MagicMock()
        mock_config_dag.linking_dag.has_graph = True
        mock_config_dag.record.record_uid = config_uid
        mock_config_dag.resource_belongs_to_config.side_effect = lambda uid: linked['resource']
        mock_config_dag.link_resource_to_config.side_effect = lambda uid: linked.__setitem__('resource', True)
        mock_config_dag.check_if_resource_has_admin.side_effect = lambda uid: linked['admin']

        def _link_user(u, r, **kw):
            if kw.get('is_admin'):
                linked['admin'] = True

        mock_config_dag.link_user_to_resource.side_effect = _link_user
        mock_config_dag.user_belongs_to_resource.return_value = False
        mock_config_dag.get_resource_uid.return_value = None
        mock_config_dag.get_all_admins.return_value = []

        # Resource probe (empty graph) vs config DAG (is_config=True / config uid).
        mock_TunnelDAG.side_effect = lambda *a, **k: (
            mock_config_dag if k.get('is_config') or (len(a) > 3 and a[3] == config_uid)
            else mock_resource_dag
        )
        mock_get_keeper_tokens.return_value = (b'token', b'encrypted_key', b'transmission_key')

        kwargs = {
            'record_name': user_uid,
            'config': config_uid,
            'resource': resource_uid,
            'admin': user_uid,  # self-admin
            'enable': True,
            'force': True,
            'silent': True,
        }

        self.command.execute(mock_params, **kwargs)

        mock_config_dag.link_resource_to_config.assert_any_call(resource_uid)
        # Admin ACL must target the resource, never the user itself
        admin_links = [
            c for c in mock_config_dag.link_user_to_resource.call_args_list
            if c.kwargs.get('is_admin') is True
        ]
        self.assertTrue(admin_links, 'expected is_admin link onto the resource')
        for call in admin_links:
            self.assertEqual(call.args[0], user_uid)
            self.assertEqual(call.args[1], resource_uid)
        # No ACL-to-self
        for call in mock_config_dag.link_user_to_resource.call_args_list:
            if len(call.args) >= 2:
                self.assertNotEqual(call.args[0], call.args[1],
                                    f'ACL-to-self must not occur: {call}')
        self.assertTrue(mock_router_set_rotation.called)

    @patch('keepercommander.vault_extensions.find_records')
    @patch('keepercommander.commands.discoveryrotation.resolve_pam_record')
    @patch('keepercommander.vault.KeeperRecord.load')
    @patch('keepercommander.commands.discoveryrotation.get_keeper_tokens')
    @patch('keepercommander.commands.discoveryrotation.TunnelDAG')
    @patch('keepercommander.rest_api.SERVER_PUBLIC_KEYS', {8: ec.generate_private_key(ec.SECP256R1()).public_key()})
    def test_execute_pam_user_with_config_empty_resource_ref(self, mock_TunnelDAG, mock_get_keeper_tokens, mock_load,
                                                             mock_resolve_pam_record, mock_find_records):
        record_uid = 'OYNvVgpPPJBrVfYOIRtdag'
        config_uid = 'bU2LVM6LjX_hmCoSMDA7vg'

        mock_params, mock_typed_record = create_mock_params_and_record()
        mock_params.record_rotation_cache = {}
        mock_typed_record.record_uid = record_uid
        mock_load.return_value = mock_typed_record

        mock_pam_config_record = MagicMock(spec=vault.TypedRecord)
        mock_pam_config_record.record_uid = config_uid
        mock_pam_config_record.record_type = 'pamAwsConfiguration'
        mock_pam_config_record.version = 6
        resource_field = MagicMock()
        resource_field.value = [{'resourceRef': ['']}]
        mock_pam_config_record.get_typed_field.return_value = resource_field
        mock_find_records.return_value = [mock_pam_config_record]
        mock_resolve_pam_record.side_effect = lambda params, identifier, rec_type=None: (
            mock_typed_record if identifier == record_uid
            else mock_pam_config_record if identifier == config_uid
            else None
        )

        mock_user_dag = MagicMock()
        mock_user_dag.linking_dag.has_graph = False
        mock_config_dag = MagicMock()
        mock_config_dag.linking_dag.has_graph = True
        mock_config_dag.get_all_owners.return_value = []
        mock_config_dag.record.record_uid = config_uid
        mock_TunnelDAG.side_effect = [mock_user_dag, mock_config_dag]
        mock_get_keeper_tokens.return_value = (b'token', b'encrypted_key', b'transmission_key')

        kwargs = {
            'record_name': record_uid,
            'config': config_uid,
            'force': True,
        }

        with self.assertRaises(CommandError):
            self.command.execute(mock_params, **kwargs)


class TestPAMResourceRotateCommand(unittest.TestCase):

    def setUp(self):
        self.command = PAMCreateRecordRotationCommand()
        self.parser = self.command.get_parser()

    def test_parser(self):
        args = self.parser.parse_args(['--record', "abcdefg", '--enable'])
        self.assertEqual(args.record_name, 'abcdefg')
        self.assertTrue(args.enable)

    @patch('keepercommander.vault_extensions.find_records')
    @patch('keepercommander.vault.KeeperRecord.load')
    @patch('keepercommander.commands.discoveryrotation.get_keeper_tokens')
    @patch('keepercommander.commands.discoveryrotation.TunnelDAG')
    def test_execute_with_enable(self, mock_tunneldag, mock_get_keeper_tokens, mock_load, mock_find_records):
        mock_dag_instance = mock_tunneldag.return_value
        mock_dag_instance.linking_dag.has_graph = True
        mock_dag_instance.resource_belongs_to_config.return_value = True

        mock_get_keeper_tokens.return_value = (b'token', b'encrypted_key', b'transmission_key')

        mock_params, mock_typed_record = create_mock_params_and_record('pamMachine')
        mock_load.return_value = mock_typed_record

        mock_pam_config_record = MagicMock(spec=vault.TypedRecord)
        mock_pam_config_record.record_uid = TEST_CONFIG_UID
        mock_pam_config_record.record_type = 'pamConfiguration'  # Use a valid PAM configuration record type
        mock_find_records.return_value = [mock_pam_config_record]

        kwargs = {
            'record_name': TEST_RECORD_UID,
            'enable': True,
            'config_uid': TEST_CONFIG_UID
        }

        self.command.execute(mock_params, **kwargs)
        self.assertTrue(mock_load.called)
        self.assertTrue(mock_tunneldag.called)
        self.assertTrue(mock_get_keeper_tokens.called)

    @patch('keepercommander.vault.KeeperRecord.load', return_value=None)
    def test_execute_with_invalid_uid(self, mock_load):
        mock_params, _ = create_mock_params_and_record('pamMachine')

        kwargs = {
            'record_name': 'invalid_uid',
            'enable': True
        }

        with self.assertRaises(CommandError):
            self.command.execute(mock_params, **kwargs)

    @patch('keepercommander.vault.KeeperRecord.load')
    def test_execute_with_invalid_record_type(self, mock_load):
        mock_params, mock_typed_record = create_mock_params_and_record(record_type='invalid_type')
        mock_load.return_value = mock_typed_record

        kwargs = {
            'record_name': TEST_RECORD_UID,
            'enable': True
        }

        with self.assertRaises(CommandError):
            self.command.execute(mock_params, **kwargs)

    @patch('keepercommander.vault_extensions.find_records')
    @patch('keepercommander.vault.KeeperRecord.load')
    @patch('keepercommander.commands.discoveryrotation.get_keeper_tokens')
    @patch('keepercommander.commands.discoveryrotation.TunnelDAG')
    def test_execute_with_disable(self, mock_tunneldag, mock_get_keeper_tokens, mock_load, mock_find_records):
        mock_dag_instance = mock_tunneldag.return_value
        mock_dag_instance.linking_dag.has_graph = True
        mock_dag_instance.resource_belongs_to_config.return_value = True

        mock_get_keeper_tokens.return_value = (b'token', b'encrypted_key', b'transmission_key')

        mock_params, mock_typed_record = create_mock_params_and_record('pamMachine')
        mock_load.return_value = mock_typed_record

        mock_pam_config_record = MagicMock(spec=vault.TypedRecord)
        mock_pam_config_record.record_uid = TEST_CONFIG_UID
        mock_pam_config_record.record_type = 'pamConfiguration'  # Use a valid PAM configuration record type
        mock_find_records.return_value = [mock_pam_config_record]

        kwargs = {
                'record_name': TEST_RECORD_UID,
                'disable': True,
                'config_uid': TEST_CONFIG_UID
            }

        self.command.execute(mock_params, **kwargs)
        self.assertTrue(mock_load.called)
        self.assertTrue(mock_tunneldag.called)
        self.assertTrue(mock_get_keeper_tokens.called)

    @patch('keepercommander.vault_extensions.find_records')
    @patch('keepercommander.vault.KeeperRecord.load')
    @patch('keepercommander.commands.discoveryrotation.get_keeper_tokens')
    @patch('keepercommander.commands.discoveryrotation.TunnelDAG')
    def test_execute_with_enable_and_admin(self, mock_tunneldag, mock_get_keeper_tokens, mock_load, mock_find_records):
        mock_dag_instance = mock_tunneldag.return_value
        mock_dag_instance.linking_dag.has_graph = True
        mock_dag_instance.resource_belongs_to_config.return_value = True

        mock_get_keeper_tokens.return_value = (b'token', b'encrypted_key', b'transmission_key')

        mock_params, mock_typed_record = create_mock_params_and_record('pamMachine')
        mock_load.return_value = mock_typed_record

        mock_pam_config_record = MagicMock(spec=vault.TypedRecord)
        mock_pam_config_record.record_uid = TEST_CONFIG_UID
        mock_pam_config_record.record_type = 'pamConfiguration'  # Use a valid PAM configuration record type
        mock_find_records.return_value = [mock_pam_config_record]

        kwargs = {
            'record_name': TEST_RECORD_UID,
            'enable': True,
            'config_uid': TEST_CONFIG_UID,
            'admin': TEST_ADMIN_UID
        }

        self.command.execute(mock_params, **kwargs)
        self.assertTrue(mock_load.called)
        self.assertTrue(mock_tunneldag.called)
        self.assertTrue(mock_get_keeper_tokens.called)
        mock_dag_instance.link_user_to_resource.assert_called_with(TEST_ADMIN_UID, TEST_RECORD_UID, is_admin=True)


class TestPAMListRecordRotationCommand(unittest.TestCase):

    def setUp(self):
        self.command = PAMListRecordRotationCommand()
        self.parser = self.command.get_parser()

    def test_parser(self):
        args = self.parser.parse_args(['--verbose'])
        self.assertTrue(args.is_verbose)

    @patch('keepercommander.commands.discoveryrotation.router_get_rotation_schedules')
    @patch('keepercommander.commands.discoveryrotation.router_get_connected_gateways')
    @patch('keepercommander.commands.discoveryrotation.pam_configurations_get_all')
    @patch('keepercommander.commands.discoveryrotation.gateway_helper.get_all_gateways')
    @patch('keepercommander.commands.discoveryrotation.pam_decrypt_configuration_data')
    @patch('keepercommander.commands.discoveryrotation.dump_report_data')
    def test_execute(self, mock_dump_report_data, mock_pam_decrypt_configuration_data, mock_get_all_gateways,
                     mock_pam_configurations_get_all, mock_router_get_connected_gateways, mock_router_get_rotation_schedules):
        mock_params = create_mock_params()

        # Mock the return values
        mock_router_get_rotation_schedules.return_value.schedules = [
            MagicMock(
                recordUid=utils.base64_url_decode('record_uid'),
                controllerUid=utils.base64_url_decode('controller_uid'),
                configurationUid=utils.base64_url_decode('config_uid'),
                noSchedule=False,
                scheduleData='RotateActionJob|daily.0.12.1'
            )
        ]

        mock_get_all_gateways.return_value = [
            MagicMock(controllerUid=utils.base64_url_decode('controller_uid'), controllerName='Controller Name')
        ]

        mock_router_get_connected_gateways.return_value.controllers = [
            MagicMock(controllerUid=utils.base64_url_decode('controller_uid'))
        ]

        mock_pam_configurations_get_all.return_value = [
            {'record_uid': 'config_uid', 'data_unencrypted': json.dumps({'title': 'Config Title', 'type': 'pamConfig'})}
        ]

        mock_pam_decrypt_configuration_data.return_value = {
            'title': 'Config Title',
            'type': 'pamConfig'
        }

        kwargs = {'is_verbose': True}
        self.command.execute(mock_params, **kwargs)

        self.assertTrue(mock_dump_report_data.called)
        self.assertTrue(mock_router_get_rotation_schedules.called)
        self.assertTrue(mock_get_all_gateways.called)
        self.assertTrue(mock_router_get_connected_gateways.called)
        self.assertTrue(mock_pam_configurations_get_all.called)

    @patch('keepercommander.commands.discoveryrotation.router_get_rotation_schedules')
    @patch('keepercommander.commands.discoveryrotation.router_get_connected_gateways')
    @patch('keepercommander.commands.discoveryrotation.pam_configurations_get_all')
    @patch('keepercommander.commands.discoveryrotation.gateway_helper.get_all_gateways')
    @patch('keepercommander.commands.discoveryrotation.pam_decrypt_configuration_data')
    @patch('keepercommander.commands.discoveryrotation.dump_report_data')
    def test_execute_with_no_schedules(self, mock_dump_report_data, mock_pam_decrypt_configuration_data, mock_get_all_gateways,
                                       mock_pam_configurations_get_all, mock_router_get_connected_gateways, mock_router_get_rotation_schedules):
        mock_params = create_mock_params()

        # Mock the return values
        mock_router_get_rotation_schedules.return_value.schedules = []

        mock_get_all_gateways.return_value = []

        mock_router_get_connected_gateways.return_value.controllers = []

        mock_pam_configurations_get_all.return_value = []

        mock_pam_decrypt_configuration_data.return_value = {}

        kwargs = {'is_verbose': True}
        self.command.execute(mock_params, **kwargs)

        self.assertTrue(mock_dump_report_data.called)
        self.assertTrue(mock_router_get_rotation_schedules.called)
        self.assertTrue(mock_get_all_gateways.called)
        self.assertTrue(mock_router_get_connected_gateways.called)
        self.assertTrue(mock_pam_configurations_get_all.called)

    @patch('keepercommander.commands.discoveryrotation.router_get_rotation_schedules')
    @patch('keepercommander.commands.discoveryrotation.router_get_connected_gateways')
    @patch('keepercommander.commands.discoveryrotation.pam_configurations_get_all')
    @patch('keepercommander.commands.discoveryrotation.gateway_helper.get_all_gateways')
    @patch('keepercommander.commands.discoveryrotation.dump_report_data')
    def test_execute_reads_nsf_config_without_encrypted_data_field(
            self, mock_dump_report_data, mock_get_all_gateways, mock_pam_configurations_get_all,
            mock_router_get_connected_gateways, mock_router_get_rotation_schedules):
        rec_uid = 'rec123456789012345678901'
        cfg_uid = 'cfg123456789012345678901'
        mock_params = create_mock_params()
        mock_params.record_cache = {
            rec_uid: {
                'record_uid': rec_uid,
                'version': 6,
                'record_key_unencrypted': b'0' * 32,
                'data_unencrypted': json.dumps({'title': 'PAM User', 'type': 'pamUser'}),
            },
            cfg_uid: {
                'record_uid': cfg_uid,
                'version': 6,
                'data': None,
                'record_key_unencrypted': b'1' * 32,
                'data_unencrypted': json.dumps({
                    'title': 'PAM NSF Test Configuration',
                    'type': 'pamNetworkConfiguration',
                }),
            },
        }

        mock_router_get_rotation_schedules.return_value.schedules = [
            MagicMock(
                recordUid=utils.base64_url_decode(rec_uid),
                controllerUid=utils.base64_url_decode('controller_uid'),
                configurationUid=utils.base64_url_decode(cfg_uid),
                noSchedule=False,
                scheduleData='RotateActionJob|daily.0.12.1',
            )
        ]
        mock_get_all_gateways.return_value = [
            MagicMock(controllerUid=utils.base64_url_decode('controller_uid'), controllerName='Gateway')
        ]
        mock_router_get_connected_gateways.return_value.controllers = []
        mock_pam_configurations_get_all.return_value = [mock_params.record_cache[cfg_uid]]

        self.command.execute(mock_params, is_verbose=False)

        self.assertTrue(mock_dump_report_data.called)
        table = mock_dump_report_data.call_args[0][0]
        self.assertEqual(
            table[0][5],
            'PAM NSF Test Configuration (pamNetworkConfiguration)',
        )


class TestPAMGatewayListCommand(unittest.TestCase):

    def setUp(self):
        self.command = PAMGatewayListCommand()
        self.parser = self.command.get_parser()

    def test_parser(self):
        args = self.parser.parse_args(['--verbose', '--force'])
        self.assertTrue(args.is_verbose)
        self.assertTrue(args.is_force)

    def test_parser_online(self):
        args = self.parser.parse_args(['--online'])
        self.assertTrue(args.online_only)

        args = self.parser.parse_args(['-o'])
        self.assertTrue(args.online_only)

    @patch('keepercommander.commands.discoveryrotation.router_get_connected_gateways')
    @patch('keepercommander.commands.discoveryrotation.router_helper.get_router_url')
    @patch('keepercommander.commands.discoveryrotation.gateway_helper.get_all_gateways')
    @patch('keepercommander.commands.discoveryrotation.KSMCommand.get_ksm_app_display_info')
    @patch('keepercommander.commands.discoveryrotation.dump_report_data')
    def test_execute(self, mock_dump_report_data, mock_get_ksm_app_display_info, mock_get_all_gateways,
                     mock_get_router_url, mock_router_get_connected_gateways):
        mock_params = create_mock_params()

        # Mock the return values
        mock_router_get_connected_gateways.return_value.controllers = [
            MagicMock(controllerUid=utils.base64_url_decode('controller_uid'))
        ]

        mock_get_all_gateways.return_value = [
            MagicMock(
                applicationUid=utils.base64_url_decode('app_uid'),
                controllerUid=utils.base64_url_decode('controller_uid'),
                controllerName='Controller Name',
                deviceName='Device Name',
                deviceToken='Device Token',
                created=int(datetime.now().timestamp() * 1000),
                lastModified=int(datetime.now().timestamp() * 1000),
                nodeId='Node ID'
            )
        ]

        mock_get_ksm_app_display_info.return_value = ('App Title', True, 'App Title (app_uid)')

        kwargs = {'is_force': True, 'is_verbose': True}
        self.command.execute(mock_params, **kwargs)

        self.assertTrue(mock_dump_report_data.called)
        self.assertTrue(mock_router_get_connected_gateways.called)
        self.assertTrue(mock_get_all_gateways.called)
        self.assertTrue(mock_get_router_url.called)
        self.assertTrue(mock_get_ksm_app_display_info.called)

    @patch('keepercommander.commands.discoveryrotation.router_get_connected_gateways')
    @patch('keepercommander.commands.discoveryrotation.router_helper.get_router_url')
    @patch('keepercommander.commands.discoveryrotation.gateway_helper.get_all_gateways')
    @patch('keepercommander.commands.discoveryrotation.dump_report_data')
    def test_execute_router_down(self, mock_dump_report_data, mock_get_all_gateways,
                                 mock_get_router_url, mock_router_get_connected_gateways):
        mock_params = create_mock_params()

        # Simulate a connection error
        mock_router_get_connected_gateways.side_effect = requests.exceptions.ConnectionError

        mock_get_all_gateways.return_value = [
            MagicMock(
                applicationUid=utils.base64_url_decode('app_uid'),
                controllerUid=utils.base64_url_decode('controller_uid'),
                controllerName='Controller Name',
                deviceName='Device Name',
                deviceToken='Device Token',
                created=int(datetime.now().timestamp() * 1000),
                lastModified=int(datetime.now().timestamp() * 1000),
                nodeId='Node ID'
            )
        ]

        kwargs = {'is_force': True, 'is_verbose': True}
        self.command.execute(mock_params, **kwargs)

        self.assertTrue(mock_dump_report_data.called)
        self.assertTrue(mock_router_get_connected_gateways.called)
        self.assertTrue(mock_get_all_gateways.called)
        self.assertTrue(mock_get_router_url.called)

    @patch('keepercommander.commands.discoveryrotation.print')
    @patch('keepercommander.commands.discoveryrotation.router_get_connected_gateways')
    @patch('keepercommander.commands.discoveryrotation.router_helper.get_router_url')
    @patch('keepercommander.commands.discoveryrotation.gateway_helper.get_all_gateways')
    @patch('keepercommander.commands.discoveryrotation.KSMCommand.get_app_record')
    @patch('keepercommander.commands.discoveryrotation.dump_report_data')
    def test_execute_online_only(self, mock_dump_report_data, mock_get_app_record, mock_get_all_gateways,
                                 mock_get_router_url, mock_router_get_connected_gateways, mock_print):
        mock_params = create_mock_params()

        online_uid = utils.base64_url_decode('controller_uid')
        offline_uid = utils.base64_url_decode('offline_uid')

        mock_router_get_connected_gateways.return_value.controllers = [
            MagicMock(controllerUid=online_uid, version='1.0.0')
        ]

        mock_get_all_gateways.return_value = [
            MagicMock(
                applicationUid=utils.base64_url_decode('app_uid'),
                controllerUid=online_uid,
                controllerName='Online Gateway',
                deviceName='Device 1',
                deviceToken='Token 1',
                created=int(datetime.now().timestamp() * 1000),
                lastModified=int(datetime.now().timestamp() * 1000),
                nodeId='Node 1'
            ),
            MagicMock(
                applicationUid=utils.base64_url_decode('app_uid2'),
                controllerUid=offline_uid,
                controllerName='Offline Gateway',
                deviceName='Device 2',
                deviceToken='Token 2',
                created=int(datetime.now().timestamp() * 1000),
                lastModified=int(datetime.now().timestamp() * 1000),
                nodeId='Node 2'
            )
        ]

        mock_get_app_record.return_value = {
            'data_unencrypted': json.dumps({'title': 'App Title'})
        }

        kwargs = {'is_force': True, 'online_only': True}
        self.command.execute(mock_params, **kwargs)

        self.assertTrue(mock_dump_report_data.called)
        table = mock_dump_report_data.call_args[0][0]
        self.assertEqual(len(table), 1)
        self.assertIn('Online Gateway', table[0][1])

        totals_printed = any('Online: 1' in str(call.args[0]) for call in mock_print.call_args_list)
        self.assertTrue(totals_printed)

    @patch('keepercommander.commands.discoveryrotation.router_get_connected_gateways')
    @patch('keepercommander.commands.discoveryrotation.router_helper.get_router_url')
    @patch('keepercommander.commands.discoveryrotation.gateway_helper.get_all_gateways')
    def test_execute_no_gateways(self, mock_get_all_gateways,
                                 mock_get_router_url, mock_router_get_connected_gateways):
        mock_params = create_mock_params()

        mock_router_get_connected_gateways.return_value.controllers = []

        mock_get_all_gateways.return_value = []

        kwargs = {'is_force': True, 'is_verbose': True}
        self.command.execute(mock_params, **kwargs)

        self.assertTrue(mock_router_get_connected_gateways.called)
        self.assertTrue(mock_get_all_gateways.called)
        self.assertTrue(mock_get_router_url.called)

class TestPAMRouterGetRotationInfo(unittest.TestCase):

    def _make_rri(self, status_name='RRS_ONLINE'):
        """Build a minimal RouterRotationInfo mock."""
        from keepercommander.proto import router_pb2
        rri = MagicMock()
        rri.status = router_pb2.RouterRotationStatus.Value(status_name)
        rri.configurationUid = utils.base64_url_decode('config_uid_____')
        rri.nodeId = 42
        rri.controllerName = 'gw-test'
        rri.controllerUid = utils.base64_url_decode('gw_uid_________')
        rri.resourceUid = b''
        rri.pwdComplexity = ''
        rri.disabled = False
        rri.scriptName = ''
        return rri

    def _make_schedule(self, record_uid_bytes, no_schedule=False, schedule_data='daily.0.12.1'):
        s = MagicMock()
        s.recordUid = record_uid_bytes
        s.noSchedule = no_schedule
        s.scheduleData = schedule_data
        return s

    @patch('keepercommander.commands.discoveryrotation.router_get_rotation_schedules')
    @patch('keepercommander.commands.discoveryrotation.record_rotation_get')
    def test_json_online_status(self, mock_rrg, mock_schedules):
        """Online status + --format json returns valid JSON with expected keys."""
        from keeper_secrets_manager_core.utils import url_safe_str_to_bytes
        record_uid = 'test_record_uid_'
        record_uid_bytes = url_safe_str_to_bytes(record_uid)

        mock_rrg.return_value = self._make_rri('RRS_ONLINE')

        sched_mock = MagicMock()
        sched_mock.schedules = [self._make_schedule(record_uid_bytes, no_schedule=False,
                                                    schedule_data='daily.0.12.1')]
        mock_schedules.return_value = sched_mock

        mock_params = create_mock_params()
        mock_params.record_cache = {}

        cmd = PAMRouterGetRotationInfo()
        result = cmd.execute(mock_params, record_uid=record_uid, format='json')

        self.assertIsNotNone(result, "Expected JSON string, got None")
        data = json.loads(result)
        self.assertIn('status', data)
        self.assertTrue(data['ready_to_rotate'])
        self.assertIn('pam_config_uid', data)
        self.assertIn('gateway_name', data)
        self.assertEqual(data['gateway_name'], 'gw-test')
        self.assertIn('schedule_type', data)
        self.assertEqual(data['schedule_type'], 'scheduled')
        self.assertIn('use_default_rotation_schedule', data)
        self.assertFalse(data['use_default_rotation_schedule'])

    @patch('keepercommander.commands.discoveryrotation.uses_default_rotation_schedule', return_value=True)
    @patch('keepercommander.commands.discoveryrotation.router_get_rotation_schedules')
    @patch('keepercommander.commands.discoveryrotation.record_rotation_get')
    def test_json_includes_use_default_rotation_schedule(self, mock_rrg, mock_schedules, _mock_default):
        from keeper_secrets_manager_core.utils import url_safe_str_to_bytes
        record_uid = 'test_record_uid_'
        record_uid_bytes = url_safe_str_to_bytes(record_uid)

        mock_rrg.return_value = self._make_rri('RRS_ONLINE')
        sched_mock = MagicMock()
        sched_mock.schedules = [self._make_schedule(record_uid_bytes)]
        mock_schedules.return_value = sched_mock

        mock_params = create_mock_params()
        mock_params.record_cache = {}

        cmd = PAMRouterGetRotationInfo()
        result = cmd.execute(mock_params, record_uid=record_uid, format='json')
        data = json.loads(result)
        self.assertTrue(data['use_default_rotation_schedule'])

    @patch('keepercommander.commands.discoveryrotation.router_get_rotation_schedules')
    @patch('keepercommander.commands.discoveryrotation.record_rotation_get')
    def test_json_non_online_status(self, mock_rrg, mock_schedules):
        """Non-online status + --format json returns minimal JSON with ready_to_rotate=false."""
        record_uid = 'test_record_uid_'

        mock_rrg.return_value = self._make_rri('RRS_NO_ROTATION')

        mock_params = create_mock_params()

        cmd = PAMRouterGetRotationInfo()
        result = cmd.execute(mock_params, record_uid=record_uid, format='json')

        self.assertIsNotNone(result, "Expected JSON string, got None")
        data = json.loads(result)
        self.assertIn('status', data)
        self.assertFalse(data['ready_to_rotate'])
        self.assertIn('use_default_rotation_schedule', data)
        self.assertFalse(data['use_default_rotation_schedule'])

    @patch('keepercommander.commands.discoveryrotation.router_get_rotation_schedules')
    @patch('keepercommander.commands.discoveryrotation.record_rotation_get')
    def test_table_mode_returns_none(self, mock_rrg, mock_schedules):
        """Table mode (default) prints to stdout and returns None."""
        from keeper_secrets_manager_core.utils import url_safe_str_to_bytes
        record_uid = 'test_record_uid_'
        record_uid_bytes = url_safe_str_to_bytes(record_uid)

        mock_rrg.return_value = self._make_rri('RRS_ONLINE')

        sched_mock = MagicMock()
        sched_mock.schedules = [self._make_schedule(record_uid_bytes)]
        mock_schedules.return_value = sched_mock

        mock_params = create_mock_params()
        mock_params.record_cache = {}

        cmd = PAMRouterGetRotationInfo()
        result = cmd.execute(mock_params, record_uid=record_uid, format='table')
        self.assertIsNone(result)

    @patch('keepercommander.commands.discoveryrotation.gateway_helper.get_all_gateways')
    @patch('keepercommander.commands.discoveryrotation.router_get_rotation_schedules')
    @patch('keepercommander.commands.discoveryrotation.record_rotation_get')
    def test_gateway_name_resolved_from_uid_when_empty(self, mock_rrg, mock_schedules, mock_get_gateways):
        """When controllerName is empty, it should be resolved from gateway list using controllerUid."""
        from keeper_secrets_manager_core.utils import url_safe_str_to_bytes
        record_uid = 'test_record_uid_'
        record_uid_bytes = url_safe_str_to_bytes(record_uid)

        rri = self._make_rri('RRS_ONLINE')
        rri.controllerName = ''

        mock_rrg.return_value = rri

        sched_mock = MagicMock()
        sched_mock.schedules = [self._make_schedule(record_uid_bytes)]
        mock_schedules.return_value = sched_mock

        mock_gateway = MagicMock()
        mock_gateway.controllerUid = rri.controllerUid
        mock_gateway.controllerName = 'gw-test-resolved'
        mock_get_gateways.return_value = [mock_gateway]

        mock_params = create_mock_params()
        mock_params.record_cache = {}

        cmd = PAMRouterGetRotationInfo()
        result = cmd.execute(mock_params, record_uid=record_uid, format='json')

        self.assertIsNotNone(result, "Expected JSON string, got None")
        data = json.loads(result)
        self.assertEqual(data['gateway_name'], 'gw-test-resolved')

    @patch('keepercommander.commands.discoveryrotation.gateway_helper.get_all_gateways')
    @patch('keepercommander.commands.discoveryrotation.router_get_rotation_schedules')
    @patch('keepercommander.commands.discoveryrotation.record_rotation_get')
    def test_gateway_name_present_unchanged(self, mock_rrg, mock_schedules, mock_get_gateways):
        """When controllerName is present, it should be used without looking up gateways."""
        from keeper_secrets_manager_core.utils import url_safe_str_to_bytes
        record_uid = 'test_record_uid_'
        record_uid_bytes = url_safe_str_to_bytes(record_uid)

        rri = self._make_rri('RRS_ONLINE')
        rri.controllerName = 'gw-original'

        mock_rrg.return_value = rri

        sched_mock = MagicMock()
        sched_mock.schedules = [self._make_schedule(record_uid_bytes)]
        mock_schedules.return_value = sched_mock

        mock_params = create_mock_params()
        mock_params.record_cache = {}

        cmd = PAMRouterGetRotationInfo()
        result = cmd.execute(mock_params, record_uid=record_uid, format='json')

        self.assertIsNotNone(result)
        data = json.loads(result)
        self.assertEqual(data['gateway_name'], 'gw-original')
        mock_get_gateways.assert_not_called()

    @patch('keepercommander.commands.discoveryrotation.gateway_helper.get_all_gateways')
    @patch('keepercommander.commands.discoveryrotation.router_get_rotation_schedules')
    @patch('keepercommander.commands.discoveryrotation.record_rotation_get')
    def test_gateway_name_empty_no_match_falls_back_to_dash(self, mock_rrg, mock_schedules, mock_get_gateways):
        """When controllerName is empty and no gateway matches, should fall back to '-'."""
        from keeper_secrets_manager_core.utils import url_safe_str_to_bytes
        record_uid = 'test_record_uid_'
        record_uid_bytes = url_safe_str_to_bytes(record_uid)

        rri = self._make_rri('RRS_ONLINE')
        rri.controllerName = ''

        mock_rrg.return_value = rri

        sched_mock = MagicMock()
        sched_mock.schedules = [self._make_schedule(record_uid_bytes)]
        mock_schedules.return_value = sched_mock

        mock_gateway = MagicMock()
        mock_gateway.controllerUid = b'different_uid_'
        mock_gateway.controllerName = 'gw-other'
        mock_get_gateways.return_value = [mock_gateway]

        mock_params = create_mock_params()
        mock_params.record_cache = {}

        cmd = PAMRouterGetRotationInfo()
        result = cmd.execute(mock_params, record_uid=record_uid, format='json')

        self.assertIsNotNone(result)
        data = json.loads(result)
        self.assertEqual(data['gateway_name'], '-')

    @patch('keepercommander.commands.discoveryrotation.gateway_helper.get_all_gateways')
    @patch('keepercommander.commands.discoveryrotation.router_get_rotation_schedules')
    @patch('keepercommander.commands.discoveryrotation.record_rotation_get')
    def test_gateway_name_resolved_with_different_uid_types(self, mock_rrg, mock_schedules, mock_get_gateways):
        """When controllerUid types differ (bytes vs string), should still resolve correctly."""
        from keeper_secrets_manager_core.utils import url_safe_str_to_bytes
        from keepercommander import utils
        record_uid = 'test_record_uid_'
        record_uid_bytes = url_safe_str_to_bytes(record_uid)

        rri = self._make_rri('RRS_ONLINE')
        rri.controllerName = ''

        mock_rrg.return_value = rri

        sched_mock = MagicMock()
        sched_mock.schedules = [self._make_schedule(record_uid_bytes)]
        mock_schedules.return_value = sched_mock

        mock_gateway = MagicMock()
        mock_gateway.controllerUid = utils.base64_url_encode(rri.controllerUid)
        mock_gateway.controllerName = 'gw-test-resolved'
        mock_get_gateways.return_value = [mock_gateway]

        mock_params = create_mock_params()
        mock_params.record_cache = {}

        cmd = PAMRouterGetRotationInfo()
        result = cmd.execute(mock_params, record_uid=record_uid, format='json')

        self.assertIsNotNone(result)
        data = json.loads(result)
        self.assertEqual(data['gateway_name'], 'gw-test-resolved')

    @patch('keepercommander.commands.discoveryrotation.gateway_helper.get_all_gateways')
    @patch('keepercommander.commands.discoveryrotation.router_get_rotation_schedules')
    @patch('keepercommander.commands.discoveryrotation.record_rotation_get')
    def test_gateway_list_returns_none_falls_back_gracefully(self, mock_rrg, mock_schedules, mock_get_gateways):
        """When get_all_gateways returns None, should fall back to '-' gracefully."""
        from keeper_secrets_manager_core.utils import url_safe_str_to_bytes
        record_uid = 'test_record_uid_'
        record_uid_bytes = url_safe_str_to_bytes(record_uid)

        rri = self._make_rri('RRS_ONLINE')
        rri.controllerName = ''

        mock_rrg.return_value = rri

        sched_mock = MagicMock()
        sched_mock.schedules = [self._make_schedule(record_uid_bytes)]
        mock_schedules.return_value = sched_mock

        mock_get_gateways.return_value = None

        mock_params = create_mock_params()
        mock_params.record_cache = {}

        cmd = PAMRouterGetRotationInfo()
        result = cmd.execute(mock_params, record_uid=record_uid, format='json')

        self.assertIsNotNone(result)
        data = json.loads(result)
        self.assertEqual(data['gateway_name'], '-')

    @patch('keepercommander.commands.discoveryrotation.gateway_helper.get_all_gateways')
    @patch('keepercommander.commands.discoveryrotation.router_get_rotation_schedules')
    @patch('keepercommander.commands.discoveryrotation.record_rotation_get')
    def test_gateway_list_raises_exception_falls_back_gracefully(self, mock_rrg, mock_schedules, mock_get_gateways):
        """When get_all_gateways raises an exception, should fall back to '-' without crashing."""
        from keeper_secrets_manager_core.utils import url_safe_str_to_bytes
        record_uid = 'test_record_uid_'
        record_uid_bytes = url_safe_str_to_bytes(record_uid)

        rri = self._make_rri('RRS_ONLINE')
        rri.controllerName = ''

        mock_rrg.return_value = rri

        sched_mock = MagicMock()
        sched_mock.schedules = [self._make_schedule(record_uid_bytes)]
        mock_schedules.return_value = sched_mock

        mock_get_gateways.side_effect = RuntimeError("Gateway service unavailable")

        mock_params = create_mock_params()
        mock_params.record_cache = {}

        cmd = PAMRouterGetRotationInfo()
        result = cmd.execute(mock_params, record_uid=record_uid, format='json')

        self.assertIsNotNone(result)
        data = json.loads(result)
        self.assertEqual(data['gateway_name'], '-')


class TestUsesDefaultRotationSchedule(unittest.TestCase):

    DEFAULT_SCHEDULE = [{"type": "CRON", "cron": "0 0 3 ? * 2", "tz": "Etc/UTC"}]
    CUSTOM_SCHEDULE = [{"type": "CRON", "cron": "0 0 4 ? * 3", "tz": "Etc/UTC"}]
    CONFIG_UID = 'config_uid_____'
    RECORD_UID = 'test_record_uid_'

    def _params_with_rotation(self, schedule_json):
        params = create_mock_params()
        params.record_rotation_cache = {
            self.RECORD_UID: {
                'schedule': schedule_json,
                'configuration_uid': self.CONFIG_UID,
            }
        }
        config = MagicMock(spec=vault.TypedRecord)
        field = MagicMock()
        field.value = self.DEFAULT_SCHEDULE
        config.get_typed_field.return_value = field
        params.record_cache = {
            self.CONFIG_UID: {
                'record_uid': self.CONFIG_UID,
                'version': 6,
                'data_unencrypted': json.dumps({'type': 'pamMachineConfiguration', 'title': 'cfg'}),
                'record_key_unencrypted': b'key',
            }
        }
        return params, config

    @patch('keepercommander.commands.discoveryrotation.vault.KeeperRecord.load')
    def test_true_when_schedule_matches_config_default(self, mock_load):
        params, config = self._params_with_rotation(json.dumps(self.DEFAULT_SCHEDULE))
        mock_load.return_value = config
        self.assertTrue(uses_default_rotation_schedule(params, self.RECORD_UID, self.CONFIG_UID))

    @patch('keepercommander.commands.discoveryrotation.vault.KeeperRecord.load')
    def test_false_when_schedule_differs(self, mock_load):
        params, config = self._params_with_rotation(json.dumps(self.CUSTOM_SCHEDULE))
        mock_load.return_value = config
        self.assertFalse(uses_default_rotation_schedule(params, self.RECORD_UID, self.CONFIG_UID))

    @patch('keepercommander.commands.discoveryrotation.vault.KeeperRecord.load')
    def test_false_when_on_demand_empty_schedule(self, mock_load):
        params, config = self._params_with_rotation('')
        mock_load.return_value = config
        self.assertFalse(uses_default_rotation_schedule(params, self.RECORD_UID, self.CONFIG_UID))

    @patch('keepercommander.commands.discoveryrotation.vault.KeeperRecord.load')
    def test_false_when_config_has_no_default_schedule(self, mock_load):
        params = create_mock_params()
        params.record_rotation_cache = {
            self.RECORD_UID: {'schedule': json.dumps(self.DEFAULT_SCHEDULE)},
        }
        config = MagicMock(spec=vault.TypedRecord)
        config.get_typed_field.return_value = None
        mock_load.return_value = config
        self.assertFalse(uses_default_rotation_schedule(params, self.RECORD_UID, self.CONFIG_UID))


class TestResolveRecordScheduleData(unittest.TestCase):

    DEFAULT_SCHEDULE = [{"type": "DAILY", "utcTime": "03:00", "intervalCount": 1, "tz": "Etc/UTC"}]
    EXISTING_SCHEDULE = [{"type": "WEEKLY", "utcTime": "12:00", "weekday": "MONDAY", "intervalCount": 1, "tz": "Etc/UTC"}]

    def _pam_config_with_schedule(self, schedule=None):
        config = MagicMock(spec=vault.TypedRecord)
        field = MagicMock()
        field.value = schedule if schedule is not None else self.DEFAULT_SCHEDULE
        config.get_typed_field.return_value = field
        return config

    def test_explicit_schedule_data_takes_precedence(self):
        explicit = self.EXISTING_SCHEDULE
        current = {'schedule': json.dumps(self.DEFAULT_SCHEDULE)}
        result = resolve_record_schedule_data(explicit, current, True, self._pam_config_with_schedule())
        self.assertEqual(result, explicit)

    def test_schedule_config_overrides_existing_on_demand(self):
        current = {'schedule': ''}
        config = self._pam_config_with_schedule()
        result = resolve_record_schedule_data(None, current, True, config)
        self.assertEqual(result, self.DEFAULT_SCHEDULE)

    def test_preserves_existing_schedule_without_schedule_config(self):
        current = {'schedule': json.dumps(self.EXISTING_SCHEDULE)}
        config = self._pam_config_with_schedule()
        result = resolve_record_schedule_data(None, current, False, config)
        self.assertEqual(result, self.EXISTING_SCHEDULE)

    def test_new_record_without_schedule_config_uses_pam_config_default(self):
        config = self._pam_config_with_schedule()
        result = resolve_record_schedule_data(None, None, False, config)
        self.assertEqual(result, self.DEFAULT_SCHEDULE)

    def test_schedule_from_pam_config_ignores_on_demand_string(self):
        config = self._pam_config_with_schedule(schedule=['On-Demand'])
        self.assertIsNone(schedule_from_pam_config(config))

    def test_schedule_from_pam_config_treats_an_on_demand_default_as_no_schedule(self):
        """Commander stores the default of a config without a schedule as ON_DEMAND (with empty time / month); the router
        rejects that type, so the rotation gets the empty (on-demand) schedule instead of the default."""
        for value in ([{'type': 'ON_DEMAND'}], [{'type': 'ON_DEMAND', 'time': '', 'month': ''}], [{'type': 'on-demand'}]):
            with self.subTest(value=value):
                config = self._pam_config_with_schedule(schedule=value)
                self.assertIsNone(schedule_from_pam_config(config))
                self.assertIsNone(resolve_record_schedule_data(None, None, False, config))
                self.assertIsNone(resolve_record_schedule_data(None, {'schedule': ''}, True, config))
        mixed = self._pam_config_with_schedule(schedule=[{'type': 'ON_DEMAND'}] + self.DEFAULT_SCHEDULE)
        self.assertEqual(schedule_from_pam_config(mixed), self.DEFAULT_SCHEDULE)

    def test_a_new_configuration_keeps_an_empty_default_schedule(self):
        """verify_required used to fill a required empty schedule with {"type": "ON_DEMAND"}: the Web Vault then offered it
        as "Use default rotation schedule" and the router rejected it. On-demand is the empty list."""
        from keepercommander.commands.discoveryrotation import PAMConfigurationNewCommand
        schedule = MagicMock(type='schedule', required=True, value=[])
        record = MagicMock(fields=[schedule], custom=[], record_type='pamLocalConfiguration')
        PAMConfigurationNewCommand().verify_required(record, command='pam-config-new')
        self.assertEqual(schedule.value, [])
        other = MagicMock(type='text', required=True, value=[])
        other.get_field_name.return_value = 'Network ID'
        with self.assertRaises(CommandError):
            PAMConfigurationNewCommand().verify_required(
                MagicMock(fields=[other], custom=[], record_type='pamLocalConfiguration'), command='pam-config-new')

    def test_schedule_from_pam_config_returns_full_schedule_array(self):
        multi = self.DEFAULT_SCHEDULE + [{"type": "CRON", "cron": "0 0 * * *", "tz": "Etc/UTC"}]
        config = self._pam_config_with_schedule(schedule=multi)
        self.assertEqual(schedule_from_pam_config(config), multi)


class TestRefreshVaultForScheduleConfig(unittest.TestCase):

    def test_syncs_vault(self):
        params = MagicMock()
        with patch('keepercommander.commands.discoveryrotation.api.sync_down') as sync_down:
            refresh_vault_for_schedule_config(params)
        sync_down.assert_called_once_with(params)


class TestResolveRecordRotationRevision(unittest.TestCase):

    def test_returns_cached_revision_without_sync(self):
        params = MagicMock()
        params.record_rotation_cache = {'record_uid': {'revision': 42}}
        params.nested_share_records = {}
        with patch('keepercommander.commands.discoveryrotation.api.sync_down') as sync_down:
            revision = resolve_record_rotation_revision(params, 'record_uid')
        self.assertEqual(revision, 42)
        sync_down.assert_not_called()

    def test_syncs_when_revision_missing_from_cache(self):
        params = MagicMock()
        params.record_rotation_cache = {}
        params.nested_share_records = {}

        def _sync(p):
            params.record_rotation_cache['record_uid'] = {'revision': 17}

        with patch('keepercommander.commands.discoveryrotation.api.sync_down', side_effect=_sync):
            revision = resolve_record_rotation_revision(params, 'record_uid')
        self.assertEqual(revision, 17)

    def test_returns_zero_when_no_rotation_after_sync(self):
        params = MagicMock()
        params.record_rotation_cache = {}
        params.nested_share_records = {}
        with patch('keepercommander.commands.discoveryrotation.api.sync_down'):
            revision = resolve_record_rotation_revision(params, 'record_uid')
        self.assertEqual(revision, 0)

    def test_uses_nsf_record_revision_when_rotation_cache_empty(self):
        params = MagicMock()
        params.record_rotation_cache = {}
        params.nested_share_records = {'nsf_uid': {'revision': 9, 'record_uid': 'nsf_uid'}}
        with patch('keepercommander.commands.discoveryrotation.api.sync_down') as sync_down:
            revision = resolve_record_rotation_revision(params, 'nsf_uid')
        self.assertEqual(revision, 9)
        sync_down.assert_not_called()


USER_UID = 'AAAAAAAAAAAAAAAAAAAAAA'
CONFIG_UID = 'BBBBBBBBBBBBBBBBBBBBBB'
CRON_SCHEDULE_JSON = '{"type":"CRON","cron":"0 0 3 ? * 2","tz":"Etc/UTC"}'


class TestResolveRecordRotationRevisionIam(unittest.TestCase):

    def test_returns_cached_revision_without_sync(self):
        params = MagicMock()
        params.record_rotation_cache = {USER_UID: {'revision': 42}}
        params.nested_share_records = {}
        with patch('keepercommander.commands.discoveryrotation.api.sync_down') as sync_down:
            revision = resolve_record_rotation_revision(params, USER_UID)
        self.assertEqual(revision, 42)
        sync_down.assert_not_called()

    def test_syncs_when_revision_missing_from_cache(self):
        params = MagicMock()
        params.record_rotation_cache = {}
        params.nested_share_records = {}

        def _sync(p):
            params.record_rotation_cache[USER_UID] = {'revision': 17}

        with patch('keepercommander.commands.discoveryrotation.api.sync_down', side_effect=_sync):
            revision = resolve_record_rotation_revision(params, USER_UID)
        self.assertEqual(revision, 17)

    def test_returns_zero_when_no_rotation_after_sync(self):
        params = MagicMock()
        params.record_rotation_cache = {}
        params.nested_share_records = {}
        with patch('keepercommander.commands.discoveryrotation.api.sync_down'):
            revision = resolve_record_rotation_revision(params, USER_UID)
        self.assertEqual(revision, 0)


class TestIamUserRotationScheduleOnCreate(unittest.TestCase):

    def setUp(self):
        self.command = PAMCreateRecordRotationCommand()

    @patch('keepercommander.commands.discoveryrotation.router_set_record_rotation_information')
    @patch('keepercommander.commands.discoveryrotation.dump_report_data')
    @patch('keepercommander.commands.discoveryrotation.api.sync_down')
    @patch('keepercommander.vault_extensions.find_records')
    @patch('keepercommander.vault.KeeperRecord.load')
    @patch('keepercommander.commands.discoveryrotation.get_keeper_tokens')
    @patch('keepercommander.commands.discoveryrotation.TunnelDAG')
    @patch('keepercommander.rest_api.SERVER_PUBLIC_KEYS', {8: ec.generate_private_key(ec.SECP256R1()).public_key()})
    def test_iam_user_initial_create_applies_schedule_with_synced_revision(
            self, mock_tunnel_dag, mock_get_keeper_tokens, mock_load, mock_find_records,
            mock_sync_down, mock_dump_report, mock_set_rotation):
        mock_params = MagicMock()
        mock_params.rest_context.server_key_id = 8
        mock_params.session_token = 'base64_encoded_session_token'
        mock_params.record_cache = {USER_UID: MagicMock()}
        mock_params.record_rotation_cache = {}
        mock_params.rest_context.server_base = 'https://fake.keepersecurity.com'

        mock_user = MagicMock(spec=vault.TypedRecord)
        mock_user.record_type = 'pamUser'
        mock_user.record_uid = USER_UID
        mock_user.title = 'IAM User'
        mock_user.record_key = b'\x00' * 16
        mock_user.get_typed_field.return_value = None

        mock_config = MagicMock(spec=vault.TypedRecord)
        mock_config.record_uid = CONFIG_UID
        mock_config.version = 6
        mock_config.get_typed_field.return_value = None

        mock_load.return_value = mock_user
        mock_find_records.return_value = [mock_config]
        mock_get_keeper_tokens.return_value = (b'token', b'encrypted_key', b'transmission_key')

        mock_dag = mock_tunnel_dag.return_value
        mock_dag.linking_dag.has_graph = True
        mock_dag.user_belongs_to_config.return_value = False
        mock_dag.get_resource_uid.return_value = None
        mock_dag.record.record_uid = CONFIG_UID

        def _sync_down(params):
            params.record_rotation_cache[USER_UID] = {
                'revision': 1,
                'configuration_uid': CONFIG_UID,
                'schedule': '',
                'pwd_complexity': '',
            }

        mock_sync_down.side_effect = _sync_down

        kwargs = {
            'record_name': USER_UID,
            'rotation_profile': 'iam_user',
            'config': CONFIG_UID,
            'enable': True,
            'force': True,
            'schedule_json_data': [CRON_SCHEDULE_JSON],
        }

        self.command.execute(mock_params, **kwargs)

        mock_dag.link_user_to_config.assert_called_once_with(USER_UID)
        mock_sync_down.assert_called_once_with(mock_params)
        mock_set_rotation.assert_called_once()
        rq = mock_set_rotation.call_args[0][1]
        self.assertEqual(rq.revision, 1)
        self.assertIn('CRON', rq.schedule)
        self.assertEqual(json.loads(rq.schedule)[0]['cron'], '0 0 3 ? * 2')
        self.assertEqual(rq.resourceUid, b'')
        self.assertFalse(rq.noop)

    @patch('keepercommander.commands.discoveryrotation.router_set_record_rotation_information')
    @patch('keepercommander.commands.discoveryrotation.dump_report_data')
    @patch('keepercommander.commands.discoveryrotation.api.sync_down')
    @patch('keepercommander.vault_extensions.find_records')
    @patch('keepercommander.vault.KeeperRecord.load')
    @patch('keepercommander.commands.discoveryrotation.get_keeper_tokens')
    @patch('keepercommander.commands.discoveryrotation.TunnelDAG')
    @patch('keepercommander.rest_api.SERVER_PUBLIC_KEYS', {8: ec.generate_private_key(ec.SECP256R1()).public_key()})
    def test_iam_user_already_linked_skips_link_but_still_applies_schedule(
            self, mock_tunnel_dag, mock_get_keeper_tokens, mock_load, mock_find_records,
            mock_sync_down, mock_dump_report, mock_set_rotation):
        mock_params = MagicMock()
        mock_params.rest_context.server_key_id = 8
        mock_params.session_token = 'base64_encoded_session_token'
        mock_params.record_cache = {USER_UID: MagicMock()}
        mock_params.record_rotation_cache = {
            USER_UID: {
                'revision': 3,
                'configuration_uid': CONFIG_UID,
                'schedule': '',
                'pwd_complexity': '',
            }
        }
        mock_params.rest_context.server_base = 'https://fake.keepersecurity.com'

        mock_user = MagicMock(spec=vault.TypedRecord)
        mock_user.record_type = 'pamUser'
        mock_user.record_uid = USER_UID
        mock_user.title = 'IAM User'
        mock_user.record_key = b'\x00' * 16
        mock_user.get_typed_field.return_value = None

        mock_config = MagicMock(spec=vault.TypedRecord)
        mock_config.record_uid = CONFIG_UID
        mock_config.version = 6
        mock_config.get_typed_field.return_value = None

        mock_load.return_value = mock_user
        mock_find_records.return_value = [mock_config]
        mock_get_keeper_tokens.return_value = (b'token', b'encrypted_key', b'transmission_key')

        mock_dag = mock_tunnel_dag.return_value
        mock_dag.linking_dag.has_graph = True
        mock_dag.user_belongs_to_config.return_value = True
        mock_dag.record.record_uid = CONFIG_UID

        kwargs = {
            'record_name': USER_UID,
            'rotation_profile': 'iam_user',
            'config': CONFIG_UID,
            'enable': True,
            'force': True,
            'schedule_json_data': [CRON_SCHEDULE_JSON],
        }

        self.command.execute(mock_params, **kwargs)

        mock_dag.link_user_to_config.assert_not_called()
        mock_sync_down.assert_not_called()
        mock_set_rotation.assert_called_once()
        rq = mock_set_rotation.call_args[0][1]
        self.assertEqual(rq.revision, 3)
        self.assertIn('CRON', rq.schedule)

