import argparse
import base64
import json
import logging
import sys

from keepercommander.commands.base import Command, GroupCommand, RecordMixin
from keepercommander.commands.pam_cloud import entra_sign_in
from keepercommander.commands.pam_cloud.pam_cloud_entitlements import PAMCloudEntitlementCommand
from keepercommander.commands.pam.pam_dto import GatewayAction
from keepercommander.commands.pam.router_helper import (
    dispatch_streamed_access_elevation_action, dispatch_streamed_gateway_action, get_dag_leafs, make_uss_frame_parser)
from keepercommander.commands.pam.vault_target import (
    create_record_in_folder, resolve_access_user_save_folder, resolve_pam_folder_uid, resolve_pam_record)
from keepercommander.commands.tunnel.port_forward.tunnel_helpers import get_keeper_tokens
from keepercommander.commands.workflow import check_workflow_mfa
from keepercommander.display import bcolors
from keepercommander.error import CommandError
from keepercommander.proto import pam_pb2
from keepercommander import crypto, vault


logger = logging.getLogger(__name__)

AZURE_CONFIG_TYPE = 'pamAzureConfiguration'

class _GrantTemporaryAccessToken(GatewayAction):
    def __init__(self, inputs, conversation_id):
        super().__init__(action='rm-grant-temporary-access-token', is_scheduled=False,
                         inputs=inputs, conversation_id=conversation_id)


class _EntraIdInfo(GatewayAction):
    def __init__(self, record_uid, conversation_id):
        # Same payload as the vault's: { action, inputs: { recordUid }, messageId: conversationUid }.
        super().__init__(action='entra-id-info', is_scheduled=False, inputs={'recordUid': record_uid},
                         conversation_id=conversation_id, message_id=conversation_id)


class PAMCloudCommand(GroupCommand):
    def __init__(self):
        super().__init__()
        self.register_command('generate-credentials', PAMCloudGenerateCredentialsCommand(),
                              'Generate a temporary cloud access token for a PAM cloud resource', 'gc')
        self.register_command('entitlement', PAMCloudEntitlementCommand(),
                              'Manage the entitlement definitions of a PAM cloud resource', 'e')


def _resolve_configuration_record(params, configuration, linked_config_uids):
    config_rec = RecordMixin.resolve_single_record(params, configuration)
    if config_rec is None:
        for uid in params.record_cache:
            if params.record_cache[uid].get('version', 0) == 6:
                r = vault.KeeperRecord.load(params, uid)
                if r and r.title.casefold() == configuration.casefold():
                    config_rec = r
                    break
    if config_rec is None:
        raise CommandError('pam-cloud-generate-credentials', f'PAM Configuration "{configuration}" not found.')
    config_uid = config_rec.record_uid
    if linked_config_uids is not None and config_uid not in linked_config_uids:
        raise CommandError('pam-cloud-generate-credentials',
                           f'PAM Configuration "{configuration}" is not linked to this record.')
    return config_uid


def _resolve_config_uid(params, record_uid, configuration):
    encrypted_session_token, encrypted_transmission_key, _ = get_keeper_tokens(params)
    config_leafs = get_dag_leafs(params, encrypted_session_token, encrypted_transmission_key, record_uid)
    config_uids = [leaf.get('value') for leaf in (config_leafs or []) if leaf.get('value')]

    if len(config_uids) == 0:
        if not configuration:
            raise CommandError('pam-cloud-generate-credentials',
                               'Record is not linked to a PAM Configuration; specify --configuration|-c.')
        return _resolve_configuration_record(params, configuration, linked_config_uids=None)

    if len(config_uids) == 1:
        config_uid = config_uids[0]
        if configuration:
            specified_uid = _resolve_configuration_record(params, configuration, linked_config_uids=config_uids)
            if specified_uid != config_uid:
                raise CommandError('pam-cloud-generate-credentials',
                                   f'PAM Configuration "{configuration}" is not linked to this record.')
        return config_uid

    if not configuration:
        raise CommandError('pam-cloud-generate-credentials',
                           'Record is linked to multiple PAM Configurations; specify --configuration|-c.')
    return _resolve_configuration_record(params, configuration, linked_config_uids=config_uids)


def _may_use_entra(config_record):
    """False only when the user can see a PAM configuration that is neither Azure nor linked to an
    identity provider. Anything else, including a configuration the user cannot read, is left to the
    Gateway's entra-id-info."""
    if not isinstance(config_record, vault.TypedRecord):
        return True
    if config_record.record_type == AZURE_CONFIG_TYPE:
        return True
    idp_field = config_record.get_typed_field(None, 'identityProviderUid')
    return bool(idp_field and idp_field.get_default_value(str))


def _get_entra_sign_in_params(params, record_uid, gateway, required):
    """Return (tenant_id, client_id, scope) for the requester's Entra sign-in on `record_uid`, as
    resolved by the Gateway over KSM, so the requester does not need access to the Azure
    configuration. Returns None when the Gateway finds no Azure configuration for the record and
    `required` is False."""
    conversation_id = GatewayAction.generate_conversation_id()
    action = _EntraIdInfo(record_uid, conversation_id)
    if gateway:
        action.gateway_destination = gateway

    # The Gateway queues this action, so the result arrives on the router WebSocket, not in the HTTP reply.
    data = dispatch_streamed_gateway_action(params, action, pam_pb2.CMT_INFO,
                                            frame_parser=make_uss_frame_parser(conversation_id))
    if data is None:
        raise CommandError('pam-cloud-generate-credentials',
                           'Timed out waiting for the Gateway to return the Azure client ID and tenant ID.')
    if data.get('success') is not True:
        if not required:
            logger.debug('No Entra sign-in for record %s: %s', record_uid, data.get('error'))
            return None
        raise CommandError('pam-cloud-generate-credentials',
                           f'The Gateway could not read the Azure configuration: {data.get("error") or "unknown error"}')

    info = data.get('data') if isinstance(data.get('data'), dict) else {}
    client_id = str(info.get('clientId') or '').strip()
    tenant_id = str(info.get('tenantId') or '').strip()
    # Both go into the authorize URL, so only a client GUID and a tenant GUID or domain are accepted.
    if not entra_sign_in.is_entra_client_id(client_id) or not entra_sign_in.is_entra_tenant_id(tenant_id):
        raise CommandError('pam-cloud-generate-credentials', 'Azure configuration is missing Client ID or Tenant ID.')

    # The Gateway redeems the sign-in for this scope, so the sign-in must request exactly it.
    scope = str(info.get('programmaticAccessScope') or '').strip()
    if not entra_sign_in.is_resource_scope(scope):
        raise CommandError('pam-cloud-generate-credentials',
                           'The Gateway did not return the Azure sign-in scope for this resource. '
                           'Check that the Gateway is up to date and can read the resource.')
    return tenant_id, client_id, scope


def _ask_for_folder(params, reason):
    """Tell the user `reason` and prompt until they name a folder that exists. Returns its UID, or None
    when they cancel or there is no terminal to ask on."""
    if not sys.stdin.isatty():
        return None
    print(f'{bcolors.WARNING}{reason}{bcolors.ENDC}')
    while True:
        try:
            answer = input('Enter a folder UID, name, or path to save the credential in (blank to cancel): ').strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return None
        if not answer:
            return None
        folder_uid = resolve_pam_folder_uid(params, answer, allow_legacy_user=True)
        if folder_uid:
            return folder_uid
        print(f'{bcolors.WARNING}Folder not found: {answer}{bcolors.ENDC}')


def _resolve_save_folder(params, config_uid, folder_spec):
    """Find the folder for --save-record before anything is generated, asking for another one when it
    can't be found."""
    try:
        return resolve_access_user_save_folder(
            params, config_uid, folder_spec=folder_spec, command='pam-cloud-generate-credentials')
    except CommandError as e:
        folder_uid = _ask_for_folder(params, e.message)
        if folder_uid:
            return folder_uid
        raise CommandError('pam-cloud-generate-credentials', f'{e.message}. No credential was generated.') from None


def _save_credential_record(params, record, folder_uid):
    """Save the generated credential, asking for another folder when saving fails. Returns False when
    the user chooses not to save."""
    while True:
        try:
            create_record_in_folder(params, record, folder_uid, command='pam-cloud-generate-credentials')
            return True
        except Exception as e:
            reason = e.message if isinstance(e, CommandError) else str(e)
            folder_uid = _ask_for_folder(params, f'Could not save the credential: {reason}')
            if not folder_uid:
                if not sys.stdin.isatty():
                    raise
                return False


class PAMCloudGenerateCredentialsCommand(Command):
    parser = argparse.ArgumentParser(prog='pam cloud generate-credentials',
                                     description='Generate a temporary cloud access token for a PAM cloud resource, '
                                                 'scoped to the logged-in user; the gateway never creates a new account. '
                                                 'Azure: you first sign in to Microsoft in your browser (MFA works), '
                                                 'then the Gateway grants the access and redeems the sign-in for the '
                                                 'token.')
    parser.add_argument('record', help='PAM cloud resource (pamCloudResource) UID, title, or folder path')
    parser.add_argument('--configuration', '-c', dest='configuration',
                        help='PAM configuration UID or title, if the resource is linked to more than one')
    parser.add_argument('--duration-seconds', '-d', dest='duration_seconds', type=int,
                        help='Credential lifetime in seconds (provider-clamped). Leave unset to use the '
                             'resource\'s own configured elevation time, which also matches how long the '
                             'router keeps the grant active before auto-revoking it.')
    parser.add_argument('--save-record', '-s', dest='save_record', action='store_true',
                        help='Save the credential as a pamUser record. Without this flag the credential is '
                             'masked on screen and not retrievable again.')
    parser.add_argument('--folder', '-f', dest='folder_uid',
                        help='Folder UID, name, or path to save the record in (used with --save-record)')
    parser.add_argument('--gateway', '-g', dest='gateway',
                        help='Gateway UID or name (only needed if more than one Gateway is connected)')

    def get_parser(self):
        return PAMCloudGenerateCredentialsCommand.parser

    def execute(self, params, **kwargs):
        record_identifier = kwargs['record']

        record = resolve_pam_record(params, record_identifier, rec_type='pamCloudResource')
        if record is None:
            raise CommandError('pam-cloud-generate-credentials',
                               f'PAM cloud resource "{record_identifier}" not found.')
        if not isinstance(record, vault.TypedRecord) or record.record_type != 'pamCloudResource':
            record_type = record.record_type if isinstance(record, vault.TypedRecord) else 'unknown'
            raise CommandError('pam-cloud-generate-credentials',
                               f'Record "{record.title}" is of type "{record_type}", not "pamCloudResource".')

        config_uid = _resolve_config_uid(params, record.record_uid, kwargs.get('configuration'))

        save_folder_uid = None
        if kwargs.get('save_record'):
            # Resolved before anything is generated, so a missing folder never costs a credential.
            save_folder_uid = _resolve_save_folder(params, config_uid, kwargs.get('folder_uid'))

        private_key, public_key = crypto.generate_ec_key()
        sender_public_key = base64.urlsafe_b64encode(crypto.unload_ec_public_key(public_key)).rstrip(b'=').decode('ascii')

        inputs = {
            'configurationUid': config_uid,
            'resourceUid': record.record_uid,
            'username': params.user,
            'senderPublicKey': sender_public_key,
        }

        config_record = vault.KeeperRecord.load(params, config_uid)
        if _may_use_entra(config_record):
            is_azure_config = getattr(config_record, 'record_type', None) == AZURE_CONFIG_TYPE
            entra = _get_entra_sign_in_params(params, record.record_uid, kwargs.get('gateway'), required=is_azure_config)
            if entra:
                # Entra cannot mint a token without the user signing in (MFA included); the Gateway redeems
                # this sign-in after attaching the access. Done before the workflow 2FA prompt below so that
                # code is still valid when the router checks it.
                tenant_id, client_id, scope = entra
                inputs['entraAuthCode'] = entra_sign_in.sign_in(tenant_id, client_id, scope, login_hint=params.user)

        duration_seconds = kwargs.get('duration_seconds')
        if duration_seconds:
            inputs['durationSeconds'] = duration_seconds

        # The router validates the code against the record's workflow MFA requirement.
        mfa_gate = check_workflow_mfa(params, record.record_uid)
        if not mfa_gate.allowed:
            raise CommandError('pam-cloud-generate-credentials',
                               'This record\'s workflow requires 2FA verification, which was not completed.')
        if mfa_gate.two_factor_value:
            inputs['twoFactorValue'] = mfa_gate.two_factor_value

        action = _GrantTemporaryAccessToken(inputs=inputs, conversation_id=GatewayAction.generate_conversation_id())

        gateway = kwargs.get('gateway')
        if gateway:
            action.gateway_destination = gateway

        data = dispatch_streamed_access_elevation_action(params, action)

        if not data.get('success', False):
            raise CommandError('pam-cloud-generate-credentials', data.get('error') or 'Unknown error')

        encrypted_record = data.get('encrypted_record')
        if not encrypted_record:
            raise CommandError('pam-cloud-generate-credentials',
                               'The Gateway did not return any credential material.')

        decrypted = crypto.decrypt_ec(base64.b64decode(encrypted_record), private_key)
        credential_record = json.loads(decrypted)
        expiration = data.get('expiration', '')

        fields = credential_record.get('fields', [])
        login = next((f.get('value') for f in fields if f.get('type') == 'login'), '')
        provider = next((f.get('value') for f in fields if f.get('label') == 'Provider'), data.get('provider', ''))
        has_secret = any(f.get('type') == 'secret' and f.get('value') for f in fields)

        print(f'{bcolors.OKGREEN}Temporary access token generated.{bcolors.ENDC}')
        print(f'  Provider:     {provider}')
        print(f'  Login:        {login}')
        print(f'  Credential:   {"**********" if has_secret else "(none)"}')
        print(f'  Expiration:   {expiration}')

        if kwargs.get('save_record'):
            typed_record = vault.TypedRecord()
            typed_record.type_name = credential_record.get('record_type', 'pamUser')
            typed_record.title = credential_record.get('title') or f'Temporary access token - {login}'
            for field in fields:
                if field.get('label'):
                    typed_record.custom.append(
                        vault.TypedField.new_field(field['type'], field.get('value', ''), field['label']))
                else:
                    typed_record.fields.append(
                        vault.TypedField.new_field(field['type'], field.get('value', '')))
            notes = credential_record.get('notes')
            if notes:
                typed_record.notes = notes

            if _save_credential_record(params, typed_record, save_folder_uid):
                params.sync_data = True
                print(f'  Record UID:   {typed_record.record_uid}')
            else:
                print(f'{bcolors.WARNING}  Not saved -- the credential cannot be retrieved again.{bcolors.ENDC}')
        else:
            print(f'{bcolors.WARNING}  Not saved -- the credential cannot be retrieved again. '
                  f'Re-run with --save-record to persist it as a pamUser record.{bcolors.ENDC}')
