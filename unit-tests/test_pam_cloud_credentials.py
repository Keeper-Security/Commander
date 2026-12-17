import base64
import json
from unittest import TestCase, mock

from keepercommander import crypto, vault
from keepercommander.commands.pam_cloud import pam_cloud_credentials as mod
from keepercommander.commands.workflow import WorkflowGate
from keepercommander.error import CommandError
from keepercommander.proto import pam_pb2

TENANT = '72f988bf-86f1-41af-91ab-2d7cd011db47'
CLIENT = '04b07795-8ddb-461a-bbee-02f9e1bf7b46'
SCOPE = 'https://management.azure.com/.default'
HANDOFF = {'code': 'auth-code', 'codeVerifier': 'verifier', 'redirectUri': 'http://localhost:5555/vault/entra-callback/'}


def _entra_info(**overrides):
    info = {'clientId': CLIENT, 'tenantId': TENANT, 'configType': 'pamAzureConfiguration',
            'idpConfigType': 'pamAzureConfiguration', 'programmaticAccessScope': SCOPE}
    info.update(overrides)
    return {'recordUid': 'RES', 'success': True, 'data': info}


def _config(record_type, **fields):
    record = vault.TypedRecord()
    record.type_name = record_type
    for label, value in fields.items():
        record.custom.append(vault.TypedField.new_field('text', value, label))
    return record


class MayUseEntraTest(TestCase):

    def test_unreadable_config_is_left_to_the_gateway(self):
        self.assertTrue(mod._may_use_entra(None))

    def test_azure_config(self):
        self.assertTrue(mod._may_use_entra(_config('pamAzureConfiguration')))

    def test_config_with_a_linked_identity_provider(self):
        self.assertTrue(mod._may_use_entra(_config('pamAwsConfiguration', identityProviderUid='IDP')))

    def test_other_config_without_identity_provider(self):
        self.assertFalse(mod._may_use_entra(_config('pamAwsConfiguration')))
        self.assertFalse(mod._may_use_entra(_config('pamAwsConfiguration', identityProviderUid='')))


class EntraSignInParamsTest(TestCase):
    """The client ID, tenant ID and scope come from the Gateway, not from the user's copy of the config."""

    def _get(self, frame, gateway=None, required=True):
        sent = {}

        def dispatch(_params, action, message_type, frame_parser=None, **_kw):
            sent['action'] = action
            sent['message_type'] = message_type
            sent['frame_parser'] = frame_parser
            return frame

        with mock.patch.object(mod, 'dispatch_streamed_gateway_action', side_effect=dispatch):
            result = mod._get_entra_sign_in_params(mock.Mock(), 'RES', gateway, required=required)
        return result, sent

    def test_sends_entra_id_info_like_the_vault(self):
        result, sent = self._get(_entra_info(), gateway='GW')

        self.assertEqual((TENANT, CLIENT, SCOPE), result)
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
        _, sent = self._get(_entra_info())
        conversation_id = sent['action'].conversationId
        parse = sent['frame_parser']

        def frame(progress_flag, data):
            payload = {'conversation_id': conversation_id, 'is_ok': True, 'data': data}
            return json.dumps({'type': 'gw_response', 'conversationId': conversation_id,
                               'progressFlag': progress_flag, 'payload': json.dumps(payload)})

        self.assertIsNone(parse(frame(2, {'Response': "Action 'entra-id-info' has been queued in the Gateway.",
                                          'jobId': conversation_id})))
        self.assertEqual(_entra_info(), parse(frame(0, _entra_info())))

    def test_values_are_trimmed(self):
        result, _ = self._get(_entra_info(clientId=f' {CLIENT} ', tenantId='contoso.onmicrosoft.com\n',
                                          programmaticAccessScope=f' {SCOPE}'))
        self.assertEqual(('contoso.onmicrosoft.com', CLIENT, SCOPE), result)

    def test_missing_or_unsafe_ids_are_refused(self):
        for info in ({'clientId': None}, {'tenantId': None}, {'clientId': '', 'tenantId': ''},
                     {'clientId': 'not-a-guid'}, {'tenantId': 'evil.com/x?'}, {'tenantId': 'a@b.com'}):
            with self.subTest(info=info), self.assertRaises(CommandError) as ctx:
                self._get(_entra_info(**info))
            self.assertIn('missing Client ID or Tenant ID', str(ctx.exception))

    def test_missing_or_unsafe_scope_is_refused(self):
        for scope in (None, '', f'{SCOPE} openid', 'https://management.azure.com'):
            with self.subTest(scope=scope), self.assertRaises(CommandError) as ctx:
                self._get(_entra_info(programmaticAccessScope=scope))
            self.assertIn('sign-in scope', str(ctx.exception))

    def test_gateway_error_is_raised_when_required(self):
        with self.assertRaises(CommandError) as ctx:
            self._get({'success': False, 'error': 'missing a client id or tenant id'})
        self.assertIn('missing a client id or tenant id', str(ctx.exception))

    def test_gateway_error_means_no_entra_when_not_required(self):
        result, _ = self._get({'success': False, 'error': 'not an Azure PAM Configuration'}, required=False)
        self.assertIsNone(result)

    def test_azure_found_when_not_required(self):
        result, _ = self._get(_entra_info(configType='pamAwsConfiguration'), required=False)
        self.assertEqual((TENANT, CLIENT, SCOPE), result)

    def test_timeout_is_raised(self):
        for required in (True, False):
            with self.subTest(required=required), self.assertRaises(CommandError) as ctx:
                self._get(None, required=required)
            self.assertIn('Timed out', str(ctx.exception))


def _encrypt_for_sender(sender_public_key_b64, payload_dict):
    pub_key = crypto.load_ec_public_key(base64.urlsafe_b64decode(sender_public_key_b64 + '=='))
    return base64.b64encode(crypto.encrypt_ec(json.dumps(payload_dict).encode('utf-8'), pub_key)).decode('ascii')


def _grant_response(inputs, provider='azure', secret=None):
    record = {
        'record_type': 'pamUser',
        'title': f'Temporary {provider.upper()} access token - dev-admin@chan-demo.com',
        'fields': [
            {'type': 'login', 'value': 'dev-admin@chan-demo.com'},
            {'type': 'password', 'value': ''},
            {'type': 'secret', 'label': 'privatePEMKey', 'value': json.dumps(secret or {'accessToken': 'at'})},
            {'type': 'text', 'label': 'Provider', 'value': provider},
        ],
        'notes': f'Short-lived {provider.upper()} credentials.',
    }
    return {'success': True, 'provider': provider, 'expiration': '2026-12-10T12:00:00+00:00',
            'encrypted_record': _encrypt_for_sender(inputs['senderPublicKey'], record)}


class ExecuteTest(TestCase):
    """The requester is always the user who gets the token."""

    def _run(self, config, gateway_data=None, entra=None, sign_in=None, calls=None, provider='azure', **extra_args):
        params = mock.Mock()
        params.user = 'dev-admin@chan-demo.com'
        params.record_cache = {'CFG': {'record_key_unencrypted': crypto.get_random_bytes(32)}}
        resource = vault.TypedRecord()
        resource.record_uid = 'RES'
        resource.type_name = 'pamCloudResource'
        calls = [] if calls is None else calls
        sent = {}
        entra = entra or mock.Mock(return_value=(TENANT, CLIENT, SCOPE))
        sign_in = sign_in or mock.Mock(side_effect=lambda *a, **k: calls.append('sign_in') or dict(HANDOFF))

        def mfa(*_args):
            calls.append('mfa')
            return WorkflowGate(allowed=True)

        def dispatch(_params, action, **_kw):
            calls.append('grant')
            sent.update(action.inputs)
            return gateway_data or _grant_response(action.inputs, provider)

        args = {'record': 'RES', 'configuration': None, 'duration_seconds': None, 'gateway': 'GW', 'save_record': False,
                **extra_args}
        with mock.patch.object(mod, 'resolve_pam_record', return_value=resource), \
                mock.patch.object(mod, '_resolve_config_uid', return_value='CFG'), \
                mock.patch.object(mod.vault.KeeperRecord, 'load', return_value=config), \
                mock.patch.object(mod, 'check_workflow_mfa', side_effect=mfa), \
                mock.patch.object(mod, '_get_entra_sign_in_params', entra), \
                mock.patch.object(mod, 'dispatch_streamed_access_elevation_action', side_effect=dispatch), \
                mock.patch.object(mod.entra_sign_in, 'sign_in', sign_in), \
                mock.patch('builtins.print') as printed:
            mod.PAMCloudGenerateCredentialsCommand().execute(params, **args)
        return sent, sign_in, entra, printed

    def test_azure_hands_the_sign_in_to_the_gateway(self):
        sent, sign_in, entra, printed = self._run(_config('pamAzureConfiguration'))

        entra.assert_called_once_with(mock.ANY, 'RES', 'GW', required=True)
        self.assertEqual((TENANT, CLIENT, SCOPE), sign_in.call_args.args)
        self.assertEqual('dev-admin@chan-demo.com', sign_in.call_args.kwargs['login_hint'])
        self.assertEqual(HANDOFF, sent['entraAuthCode'])
        self.assertEqual('dev-admin@chan-demo.com', sent['username'])
        self.assertNotIn('clientSideAuth', sent)
        self.assertNotIn('password', sent)
        output = ' '.join(str(c.args[0]) for c in printed.call_args_list if c.args)
        self.assertIn('azure', output)
        self.assertNotIn("'at'", output)

    def test_sign_in_comes_before_the_workflow_2fa_prompt(self):
        calls = []
        self._run(_config('pamAzureConfiguration'), calls=calls)
        self.assertEqual(['sign_in', 'mfa', 'grant'], calls)

    def test_unreadable_config_asks_the_gateway(self):
        sent, sign_in, entra, _ = self._run(None)

        entra.assert_called_once_with(mock.ANY, 'RES', 'GW', required=False)
        self.assertEqual(HANDOFF, sent['entraAuthCode'])

    def test_unreadable_non_azure_config_gets_the_regular_grant(self):
        sign_in = mock.Mock()
        sent, _, entra, _ = self._run(None, entra=mock.Mock(return_value=None), sign_in=sign_in, provider='aws')

        entra.assert_called_once_with(mock.ANY, 'RES', 'GW', required=False)
        sign_in.assert_not_called()
        self.assertNotIn('entraAuthCode', sent)

    def test_non_azure_config_is_left_to_the_gateway(self):
        entra = mock.Mock()
        sign_in = mock.Mock()
        with self.assertRaises(CommandError):
            self._run(_config('pamAwsConfiguration'), gateway_data={'success': False, 'error': 'stop'},
                      entra=entra, sign_in=sign_in)

        entra.assert_not_called()
        sign_in.assert_not_called()

    def test_entra_lookup_failure_stops_before_sign_in_and_grant(self):
        calls = []
        entra = mock.Mock(side_effect=CommandError('pam-cloud-generate-credentials', 'missing'))
        with self.assertRaises(CommandError):
            self._run(_config('pamAzureConfiguration'), entra=entra, calls=calls)

        self.assertEqual([], calls)

    def test_cancelled_sign_in_stops_before_the_grant(self):
        calls = []
        sign_in = mock.Mock(side_effect=CommandError('pam-cloud-generate-credentials', 'cancelled'))
        with self.assertRaises(CommandError):
            self._run(_config('pamAzureConfiguration'), sign_in=sign_in, calls=calls)

        self.assertEqual([], calls)

    def test_gateway_error_is_raised(self):
        with self.assertRaises(CommandError) as ctx:
            self._run(_config('pamAzureConfiguration'), gateway_data={'success': False, 'error': 'different user'})
        self.assertIn('different user', str(ctx.exception))

    def test_missing_save_folder_is_fixed_before_anything_is_generated(self):
        calls = []

        def resolve(_params, folder_spec, allow_legacy_user=False):
            calls.append(f'resolve {folder_spec}')
            return 'GOOD' if folder_spec == 'PAM Users' else None

        def create(_params, record, folder_uid, command=None):
            calls.append(f'save {folder_uid}')
            record.record_uid = 'NEW'

        not_found = CommandError('pam-cloud-generate-credentials', 'Folder not found: BAD')
        with mock.patch.object(mod, 'resolve_access_user_save_folder', side_effect=not_found), \
                mock.patch.object(mod, 'resolve_pam_folder_uid', side_effect=resolve), \
                mock.patch.object(mod, 'create_record_in_folder', side_effect=create), \
                mock.patch.object(mod.sys.stdin, 'isatty', return_value=True), \
                mock.patch('builtins.input', side_effect=['typo', 'PAM Users']):
            self._run(_config('pamAzureConfiguration'), calls=calls, save_record=True, folder_uid='BAD')

        self.assertEqual(['resolve typo', 'resolve PAM Users', 'sign_in', 'mfa', 'grant', 'save GOOD'], calls)

    def test_cancelling_the_folder_prompt_generates_nothing(self):
        calls = []
        not_found = CommandError('pam-cloud-generate-credentials', 'Folder not found: BAD')
        with mock.patch.object(mod, 'resolve_access_user_save_folder', side_effect=not_found), \
                mock.patch.object(mod.sys.stdin, 'isatty', return_value=True), \
                mock.patch('builtins.input', return_value=''), \
                self.assertRaises(CommandError) as ctx:
            self._run(_config('pamAzureConfiguration'), calls=calls, save_record=True, folder_uid='BAD')

        self.assertEqual([], calls)
        self.assertIn('Folder not found: BAD', str(ctx.exception))
        self.assertIn('No credential was generated', str(ctx.exception))


class SaveFolderTest(TestCase):

    def setUp(self):
        self.params = mock.Mock()
        tty = mock.patch.object(mod.sys.stdin, 'isatty', return_value=True)
        self.isatty = tty.start()
        self.addCleanup(tty.stop)
        quiet = mock.patch('builtins.print')
        quiet.start()
        self.addCleanup(quiet.stop)

    def test_found_folder_is_used_without_asking(self):
        with mock.patch.object(mod, 'resolve_access_user_save_folder', return_value='FOLDER') as resolve, \
                mock.patch('builtins.input') as ask:
            self.assertEqual('FOLDER', mod._resolve_save_folder(self.params, 'CFG', 'FOLDER'))

        resolve.assert_called_once_with(self.params, 'CFG', folder_spec='FOLDER', command='pam-cloud-generate-credentials')
        ask.assert_not_called()

    def test_missing_default_folder_also_asks(self):
        no_default = CommandError('pam-cloud-generate-credentials', 'PAM Configuration not found: CFG')
        with mock.patch.object(mod, 'resolve_access_user_save_folder', side_effect=no_default), \
                mock.patch.object(mod, 'resolve_pam_folder_uid', return_value='CHOSEN'), \
                mock.patch('builtins.input', return_value='My Folder'):
            self.assertEqual('CHOSEN', mod._resolve_save_folder(self.params, 'CFG', None))

    def test_no_terminal_raises_without_asking(self):
        self.isatty.return_value = False
        not_found = CommandError('pam-cloud-generate-credentials', 'Folder not found: BAD')
        with mock.patch.object(mod, 'resolve_access_user_save_folder', side_effect=not_found), \
                mock.patch('builtins.input') as ask, self.assertRaises(CommandError) as ctx:
            mod._resolve_save_folder(self.params, 'CFG', 'BAD')

        ask.assert_not_called()
        self.assertIn('No credential was generated', str(ctx.exception))

    def test_ctrl_c_or_eof_cancels_the_prompt(self):
        for interrupt in (KeyboardInterrupt, EOFError):
            with self.subTest(interrupt=interrupt), mock.patch('builtins.input', side_effect=interrupt):
                self.assertIsNone(mod._ask_for_folder(self.params, 'Folder not found: BAD'))

    def test_failed_save_asks_for_another_folder(self):
        record = vault.TypedRecord()
        create = mock.Mock(side_effect=[CommandError('pam-cloud-generate-credentials', 'permission denied'), None])
        with mock.patch.object(mod, 'create_record_in_folder', create), \
                mock.patch.object(mod, 'resolve_pam_folder_uid', return_value='OTHER'), \
                mock.patch('builtins.input', return_value='Other Folder'):
            self.assertTrue(mod._save_credential_record(self.params, record, 'FIRST'))

        self.assertEqual(['FIRST', 'OTHER'], [c.args[2] for c in create.call_args_list])

    def test_declining_after_a_failed_save_returns_false(self):
        with mock.patch.object(mod, 'create_record_in_folder', side_effect=Exception('network down')), \
                mock.patch('builtins.input', return_value=''):
            self.assertFalse(mod._save_credential_record(self.params, vault.TypedRecord(), 'FIRST'))

    def test_failed_save_without_a_terminal_raises(self):
        self.isatty.return_value = False
        with mock.patch.object(mod, 'create_record_in_folder', side_effect=Exception('network down')), \
                self.assertRaises(Exception) as ctx:
            mod._save_credential_record(self.params, vault.TypedRecord(), 'FIRST')
        self.assertIn('network down', str(ctx.exception))
