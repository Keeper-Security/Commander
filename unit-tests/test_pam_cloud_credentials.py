import json
from unittest import TestCase, mock

from keepercommander import crypto, vault
from keepercommander.commands.pam_cloud import pam_cloud_credentials as mod
from keepercommander.commands.workflow import WorkflowGate
from keepercommander.error import CommandError
from keepercommander.proto import pam_pb2

TENANT = '72f988bf-86f1-41af-91ab-2d7cd011db47'
CLIENT = '04b07795-8ddb-461a-bbee-02f9e1bf7b46'


class SignInLocallyTest(TestCase):

    def test_builds_record_from_token_with_tenant_wide_default_scope(self):
        with mock.patch.object(mod.entra_sign_in, 'sign_in',
                               return_value={'access_token': 'at', 'expires_in': 3599}) as sign_in:
            record, expiration = mod._sign_in_locally(TENANT, CLIENT, 'alice@contoso.com')

        args, kwargs = sign_in.call_args
        self.assertEqual((TENANT, CLIENT, 'https://graph.microsoft.com/.default'), args)
        self.assertEqual('alice@contoso.com', kwargs['login_hint'])
        fields = {f.get('label') or f['type']: f['value'] for f in record['fields']}
        self.assertEqual('alice@contoso.com', fields['login'])
        self.assertEqual({'accessToken': 'at'}, json.loads(fields['privatePEMKey']))
        self.assertEqual('azure', fields['Provider'])
        self.assertTrue(expiration)

    def test_scope_override_narrows_the_token(self):
        with mock.patch.object(mod.entra_sign_in, 'sign_in', return_value={'access_token': 'at'}) as sign_in:
            mod._sign_in_locally(TENANT, CLIENT, 'alice@contoso.com', 'https://management.azure.com/.default')

        self.assertEqual('https://management.azure.com/.default', sign_in.call_args.args[2])


class EntraIdOAuthParamsTest(TestCase):
    """The client ID and tenant ID come from the Gateway, not from the user's copy of the config."""

    def _get(self, frame, gateway=None):
        sent = {}

        def dispatch(_params, action, message_type, frame_parser=None, **_kw):
            sent['action'] = action
            sent['message_type'] = message_type
            sent['frame_parser'] = frame_parser
            return frame

        with mock.patch.object(mod, 'dispatch_streamed_gateway_action', side_effect=dispatch):
            result = mod._get_entra_id_oauth_params(mock.Mock(), 'RES', gateway)
        return result, sent

    def test_sends_entra_id_info_like_the_vault(self):
        result, sent = self._get({'success': True, 'data': {'clientId': CLIENT, 'tenantId': TENANT}}, gateway='GW')

        self.assertEqual((TENANT, CLIENT), result)
        action = sent['action']
        payload = json.loads(action.toJSON())
        self.assertEqual('entra-id-info', payload['action'])
        self.assertEqual({'recordUid': 'RES'}, payload['inputs'])
        self.assertTrue(payload['messageId'])
        self.assertEqual(payload['conversationId'], payload['messageId'])
        self.assertEqual('GW', action.gateway_destination)
        self.assertEqual(pam_pb2.CMT_INFO, sent['message_type'])
        self.assertIsNotNone(sent['frame_parser'])

    def test_frame_parser_skips_queued_ack_and_reads_the_result(self):
        _, sent = self._get({'success': True, 'data': {'clientId': CLIENT, 'tenantId': TENANT}})
        conversation_id = sent['action'].conversationId
        parse = sent['frame_parser']

        def frame(progress_flag, data):
            payload = {'conversation_id': conversation_id, 'is_ok': True, 'data': data}
            return json.dumps({'type': 'gw_response', 'conversationId': conversation_id,
                               'progressFlag': progress_flag, 'payload': json.dumps(payload)})

        self.assertIsNone(parse(frame(2, {'Response': "Action 'entra-id-info' has been queued in the Gateway.",
                                          'jobId': conversation_id})))
        result = {'recordUid': 'RES', 'success': True, 'data': {'clientId': CLIENT, 'tenantId': TENANT}}
        self.assertEqual(result, parse(frame(0, result)))

    def test_values_are_trimmed(self):
        result, _ = self._get({'success': True, 'data': {'clientId': f' {CLIENT} ', 'tenantId': 'contoso.onmicrosoft.com\n'}})
        self.assertEqual(('contoso.onmicrosoft.com', CLIENT), result)

    def test_missing_or_unsafe_values_are_refused(self):
        for info in ({'clientId': CLIENT}, {'tenantId': TENANT}, {'clientId': '', 'tenantId': ''},
                     {'clientId': 'not-a-guid', 'tenantId': TENANT},
                     {'clientId': CLIENT, 'tenantId': 'evil.com/x?'}, {'clientId': CLIENT, 'tenantId': 'a@b.com'}):
            with self.subTest(info=info), self.assertRaises(CommandError) as ctx:
                self._get({'success': True, 'data': info})
            self.assertIn('missing Client ID or Tenant ID', str(ctx.exception))

    def test_gateway_error_is_raised(self):
        with self.assertRaises(CommandError) as ctx:
            self._get({'success': False, 'error': 'not an Azure PAM Configuration'})
        self.assertIn('not an Azure PAM Configuration', str(ctx.exception))

    def test_timeout_is_raised(self):
        with self.assertRaises(CommandError) as ctx:
            self._get(None)
        self.assertIn('Timed out', str(ctx.exception))


class ExecuteTest(TestCase):
    """The requester is always the user who gets the token."""

    def _run(self, config_type, gateway_data=None, sent=None, client_id=None, entra=None):
        params = mock.Mock()
        params.user = 'dev-admin@chan-demo.com'
        params.record_cache = {'CFG': {'record_key_unencrypted': crypto.get_random_bytes(32)}}
        resource = vault.TypedRecord()
        resource.record_uid = 'RES'
        resource.type_name = 'pamCloudResource'
        # No tenantId/clientId fields: the Gateway supplies them.
        config = vault.TypedRecord()
        config.type_name = config_type
        sent = {} if sent is None else sent
        entra = entra or mock.Mock(return_value=(TENANT, CLIENT))

        def dispatch(_params, action, **_kw):
            sent.update(action.inputs)
            return gateway_data or {'success': True, 'clientSideAuth': True}

        args = {'record': 'RES', 'configuration': None, 'client_id': client_id, 'scope': None,
                'duration_seconds': None, 'gateway': 'GW', 'save_record': False}
        with mock.patch.object(mod, 'resolve_pam_record', return_value=resource), \
                mock.patch.object(mod, '_resolve_config_uid', return_value='CFG'), \
                mock.patch.object(mod.vault.KeeperRecord, 'load', return_value=config), \
                mock.patch.object(mod, 'check_workflow_mfa', return_value=WorkflowGate(allowed=True)), \
                mock.patch.object(mod, '_get_entra_id_oauth_params', entra), \
                mock.patch.object(mod, 'dispatch_streamed_access_elevation_action', side_effect=dispatch), \
                mock.patch.object(mod.entra_sign_in, 'sign_in',
                                  return_value={'access_token': 'at', 'expires_in': 3599}) as sign_in, \
                mock.patch('builtins.print'):
            mod.PAMCloudGenerateCredentialsCommand().execute(params, **args)
        return sent, sign_in, entra

    def test_azure_signs_the_requester_in_and_sends_no_password(self):
        sent, sign_in, _ = self._run('pamAzureConfiguration')

        self.assertTrue(sent['clientSideAuth'])
        self.assertEqual('dev-admin@chan-demo.com', sent['username'])
        self.assertNotIn('password', sent)
        self.assertEqual('dev-admin@chan-demo.com', sign_in.call_args.kwargs['login_hint'])

    def test_azure_signs_in_with_the_gateway_supplied_ids(self):
        _, sign_in, entra = self._run('pamAzureConfiguration')

        entra.assert_called_once_with(mock.ANY, 'RES', 'GW')
        self.assertEqual((TENANT, CLIENT), sign_in.call_args.args[:2])

    def test_client_id_override_keeps_the_gateway_tenant(self):
        other_client = '11111111-2222-3333-4444-555555555555'
        _, sign_in, _ = self._run('pamAzureConfiguration', client_id=other_client)

        self.assertEqual((TENANT, other_client), sign_in.call_args.args[:2])

    def test_azure_lookup_failure_stops_before_the_grant(self):
        sent = {}
        entra = mock.Mock(side_effect=CommandError('pam-cloud-generate-credentials', 'missing'))
        with self.assertRaises(CommandError):
            self._run('pamAzureConfiguration', sent=sent, entra=entra)

        self.assertEqual({}, sent)

    def test_non_azure_is_left_to_the_gateway(self):
        sent = {}
        entra = mock.Mock()
        with self.assertRaises(CommandError):
            self._run('pamAwsConfiguration', gateway_data={'success': False, 'error': 'stop'}, sent=sent, entra=entra)

        self.assertNotIn('clientSideAuth', sent)
        self.assertEqual('dev-admin@chan-demo.com', sent['username'])
        entra.assert_not_called()

    def test_gateway_error_is_raised(self):
        with self.assertRaises(CommandError) as ctx:
            self._run('pamAzureConfiguration', gateway_data={'success': False, 'error': 'nope'})
        self.assertIn('nope', str(ctx.exception))
