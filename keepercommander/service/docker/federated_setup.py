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

"""Federated-login provisioning helpers for Docker Service Mode setup."""

import base64
import contextlib
import io
import json
import logging
import math
import os
import re
import shlex
import shutil
import stat
import tempfile
import time
import urllib.parse
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from ... import api, attachment, record_management, utils, vault
from ...commands.ksm import KSMCommand
from ...error import CommandError, KeeperApiError
from ...proto import APIRequest_pb2, enterprise_pb2
from .models import DockerSetupConstants, OidcTokenSource
from .printer import DockerSetupPrinter


class RetryableOidcTokenError(CommandError):
    """An OIDC token file can be replaced and checked again during setup."""


@dataclass(frozen=True)
class FederatedSetupOptions:
    """User-provided information needed to register a federated client."""

    token_path: str
    issuer: str
    subject: str
    jwks_uri: Optional[str] = None
    token_source: OidcTokenSource = OidcTokenSource.KEEPER_RECORD
    generate_kubernetes_manifest: bool = False
    kubernetes_namespace: Optional[str] = None
    kubernetes_service_account: Optional[str] = None


FEDERATED_ADMIN_ACCOUNT_ERROR = (
    'Federated OIDC setup cannot create a vault-session client for an administrator account. '
    'Use a dedicated non-admin Keeper user that signs in with a master password only.'
)


def require_federated_client_account(params, command_name: str) -> None:
    """Reject known administrator accounts before starting OIDC provisioning."""
    if params is None:
        raise CommandError(
            command_name,
            'Unable to verify the Keeper account for federated OIDC setup.',
        )
    if getattr(params, 'is_enterprise_admin', False) is True:
        raise CommandError(command_name, FEDERATED_ADMIN_ACCOUNT_ERROR)


def runtime_mounted_token_directory() -> str:
    """Return the local directory bind-mounted for a runtime-provided JWT."""
    return os.path.join(
        str(utils.get_default_path()),
        DockerSetupConstants.OIDC_MOUNTED_TOKEN_DIRECTORY,
    )


def move_jwt_to_runtime_mount(token_path: str, command_name: str) -> str:
    """Move the validated JWT into Commander's private, mounted token directory."""
    source = os.path.abspath(os.path.expanduser(token_path))
    token_directory = runtime_mounted_token_directory()
    destination = os.path.join(
        token_directory,
        DockerSetupConstants.OIDC_MOUNTED_TOKEN_FILENAME,
    )
    temporary_path = None
    try:
        os.makedirs(token_directory, mode=0o700, exist_ok=True)
        os.chmod(token_directory, 0o700)
        try:
            same_file = os.path.samefile(source, destination)
        except OSError:
            same_file = source == destination
        if same_file:
            os.chmod(destination, 0o600)
            if source != destination:
                os.unlink(source)
            return destination

        descriptor, temporary_path = tempfile.mkstemp(
            prefix='.oidc-token-', dir=token_directory
        )
        with open(source, 'rb') as source_file, os.fdopen(descriptor, 'wb') as target_file:
            shutil.copyfileobj(source_file, target_file)
        os.chmod(temporary_path, 0o600)
        os.replace(temporary_path, destination)
        temporary_path = None
        os.unlink(source)
        return destination
    except OSError as e:
        if temporary_path and os.path.exists(temporary_path):
            try:
                os.unlink(temporary_path)
            except OSError:
                pass
        raise CommandError(command_name, f'Unable to move OIDC JWT into the Keeper data directory: {e}')


def keeper_token_audience(server: str) -> str:
    """Return the audience Commander registers for this Keeper server."""
    if not isinstance(server, str) or not server:
        raise ValueError('Keeper server URL is empty')
    server_url = server if server.startswith('http') else f'https://{server}'
    hostname = urllib.parse.urlparse(server_url).netloc.lower()
    if not hostname:
        raise ValueError('Keeper server URL is invalid')
    return f'https://{hostname}'


def read_jwt_claims(
    token_path: str,
    command_name: str,
    expected_audience: Optional[str] = None,
) -> Dict:
    """Read unverified JWT claims for setup-time confirmation only.

    Keeper remains responsible for signature and claim validation during token
    exchange. This helper only decodes the payload to prefill issuer/subject and
    catch obviously invalid claims before creating vault objects.
    """
    path = os.path.abspath(os.path.expanduser(token_path or ''))
    if not os.path.isfile(path):
        raise RetryableOidcTokenError(command_name, f'OIDC token file not found: {path}')
    if os.name == 'posix':
        try:
            token_permissions = stat.S_IMODE(os.stat(path).st_mode)
        except OSError as e:
            raise CommandError(command_name, f'Unable to inspect OIDC token file permissions: {e}')
        if token_permissions & 0o077:
            DockerSetupPrinter.print_warning(
                'The OIDC JWT file is readable by group/other users. To restrict access, run: '
                f'chmod 600 {shlex.quote(path)}'
            )

    try:
        with open(path, 'r', encoding='utf-8') as token_file:
            token = token_file.read().strip()
        parts = token.split('.')
        if len(parts) != 3 or not all(parts):
            raise ValueError('expected a three-part JWT')
        payload = parts[1]
        payload += '=' * (-len(payload) % 4)
        claims = json.loads(base64.b64decode(
            payload.encode('ascii'), altchars=b'-_', validate=True
        ))
        if not isinstance(claims, dict):
            raise ValueError('JWT payload must be an object')
    except (OSError, ValueError) as e:
        raise CommandError(command_name, f'Unable to read OIDC JWT claims: {e}')

    for claim_name in ('iss', 'sub'):
        claim_value = claims.get(claim_name)
        if claim_value is not None and (
            not isinstance(claim_value, str) or not claim_value
        ):
            raise CommandError(
                command_name,
                f'OIDC JWT has an invalid "{claim_name}" claim',
            )

    exp = claims.get('exp')
    if exp is not None:
        if isinstance(exp, bool) or not isinstance(exp, (int, float)):
            raise CommandError(command_name, 'OIDC JWT has an invalid exp claim')
        try:
            finite_exp = math.isfinite(exp)
        except OverflowError:
            finite_exp = False
        if not finite_exp:
            raise CommandError(command_name, 'OIDC JWT has an invalid exp claim')
        if exp <= time.time():
            raise RetryableOidcTokenError(
                command_name, 'The supplied OIDC JWT is already expired'
            )
        if exp <= time.time() + 24 * 60 * 60:
            DockerSetupPrinter.print_warning(
                'The OIDC JWT expires within 24 hours. Ensure the selected token source is '
                'updated before expiry.'
            )

    if expected_audience:
        print(f'  Required JWT audience: {expected_audience}')
        audience = claims.get('aud')
        if isinstance(audience, str):
            audiences = [audience]
        elif isinstance(audience, list) and all(isinstance(value, str) for value in audience):
            audiences = audience
        else:
            raise CommandError(command_name, 'OIDC JWT has a missing or invalid aud claim')
        if expected_audience not in audiences:
            raise CommandError(
                command_name,
                f'OIDC JWT audience does not include the required Keeper audience: {expected_audience}',
            )

    not_before = claims.get('nbf')
    if not_before is not None:
        if isinstance(not_before, bool) or not isinstance(not_before, (int, float)):
            raise CommandError(command_name, 'OIDC JWT has an invalid nbf claim')
        try:
            finite_nbf = math.isfinite(not_before)
        except OverflowError:
            finite_nbf = False
        if not finite_nbf:
            raise CommandError(command_name, 'OIDC JWT has an invalid nbf claim')
        if not_before > time.time():
            raise CommandError(command_name, 'The supplied OIDC JWT is not valid yet (nbf is in the future)')

    return claims


def create_federated_config(params, app_uid: str, options: FederatedSetupOptions,
                            command_name: str, output_dir: Optional[str] = None) -> Tuple[str, str]:
    """Register a vault-session federated client and write its config privately."""
    config_path = None
    client_name = None
    try:
        config_dir = output_dir or utils.get_default_path()
        os.makedirs(config_dir, mode=0o700, exist_ok=True)
        fd, config_path = tempfile.mkstemp(
            prefix='federated-config-', suffix='.json', dir=config_dir
        )
        os.close(fd)
        os.chmod(config_path, 0o600)

        client_name = _prepare_federated_client_name(
            params, app_uid, options.issuer, options.subject, command_name
        )
        with contextlib.redirect_stdout(io.StringIO()):
            KSMCommand.add_federated_client(
                params=params,
                app_name_or_uid=app_uid,
                issuer=options.issuer,
                subject=options.subject,
                jwks_uri=options.jwks_uri or None,
                access_type='vault-session',
                client_name=client_name,
                config_init='json',
                include_data_key=True,
                config_file=config_path,
                force=True,
            )

        if not os.path.isfile(config_path) or os.path.getsize(config_path) == 0:
            raise CommandError(command_name, 'Federated client config was not generated')
        os.chmod(config_path, 0o600)
        DockerSetupPrinter.print_success('Federated vault-session client created')
        DockerSetupPrinter.print_warning(
            'The federated config contains the vault data key and grants full-vault access. '
            'Protect the Keeper record and KSM bootstrap credentials.'
        )
        return config_path, client_name
    except Exception as e:
        if client_name:
            try:
                remove_managed_federated_client(
                    params, app_uid, client_name, options.issuer, options.subject
                )
            except Exception as cleanup_error:
                logging.warning(
                    'Could not revoke federated client %s after config creation failed: %s',
                    client_name,
                    cleanup_error,
                )
        if config_path and os.path.exists(config_path):
            try:
                os.unlink(config_path)
            except OSError as cleanup_error:
                logging.warning('Could not remove generated federated config %s: %s',
                                config_path, cleanup_error)
        if (
            isinstance(e, KeeperApiError)
            and str(getattr(e, 'result_code', '')).casefold() == 'access_denied'
        ):
            details = getattr(e, 'additional_info', None) or str(e)
            raise CommandError(
                command_name,
                'Keeper denied federated-client creation. If this account is an '
                'enterprise administrator, use a dedicated non-admin account that '
                f'signs in with a master password. Keeper details: {details}',
            ) from e
        if isinstance(e, CommandError):
            raise
        raise CommandError(command_name, f'Failed to create federated client: {e}')


def upload_federated_artifacts(params, record_uid: str, config_path: str,
                               token_path: Optional[str], command_name: str) -> None:
    """Replace managed login attachments on the Docker config record."""
    try:
        record = vault.KeeperRecord.load(params, record_uid)
        if not isinstance(record, vault.TypedRecord):
            raise CommandError(command_name, 'Invalid record type for OIDC attachments')

        remove_managed_login_artifacts(record, params)

        upload_tasks = []
        files = [(config_path, DockerSetupConstants.FEDERATED_CONFIG_FILENAME)]
        if token_path:
            files.append((token_path, DockerSetupConstants.OIDC_TOKEN_FILENAME))
        for path, name in files:
            task = attachment.FileUploadTask(path)
            task.name = name
            task.title = name
            upload_tasks.append(task)

        attachment.upload_attachments(params, record, upload_tasks)
        record_management.update_record(params, record)
        params.sync_data = True
        try:
            api.sync_down(params)
        except Exception as e:
            logging.warning('OIDC artifacts were uploaded, but vault refresh failed: %s', e)
        if token_path:
            DockerSetupPrinter.print_success('Federated config and OIDC token uploaded')
        else:
            DockerSetupPrinter.print_success('Federated config uploaded; JWT will be runtime-mounted')
    except CommandError:
        raise
    except Exception as e:
        raise CommandError(command_name, f'Failed to upload OIDC attachments: {e}')


def remove_managed_federated_clients(
    params,
    app_uid: str,
    keep_client_name: Optional[str] = None,
    issuer: Optional[str] = None,
    subject: Optional[str] = None,
) -> None:
    """Remove matching generated clients from this app, never by name alone."""
    client_names = _managed_federated_client_names(
        params, app_uid, issuer, subject
    )
    client_names = [name for name in client_names if name != keep_client_name]
    if client_names:
        KSMCommand.remove_client(params, app_uid, client_names, force=True)


def remove_managed_federated_client(
    params,
    app_uid: str,
    client_name: str,
    issuer: Optional[str] = None,
    subject: Optional[str] = None,
) -> None:
    """Revoke a generated client only when its app and OIDC binding match."""
    if client_name in _managed_federated_client_names(
        params, app_uid, issuer, subject
    ):
        KSMCommand.remove_client(params, app_uid, [client_name], force=True)


def _managed_federated_client_names(
    params,
    app_uid: str,
    issuer: Optional[str],
    subject: Optional[str],
):
    """Find generated vault-session clients with the expected OIDC binding."""
    if not issuer or not subject:
        return []

    base_name = re.escape(DockerSetupConstants.DEFAULT_FEDERATED_CLIENT_NAME)
    managed_name = re.compile(rf'{base_name}(?: [0-9a-f]{{8}})?\Z')
    app_info = KSMCommand.get_app_info(params, app_uid)
    client_names = []
    for info in app_info or []:
        for client in getattr(info, 'clients', []):
            name = getattr(client, 'id', '')
            binding = getattr(client, 'oauthBinding', None)
            if isinstance(binding, dict):
                binding_issuer = binding.get('issuer')
                binding_subject = binding.get('subject')
            else:
                binding_issuer = getattr(binding, 'issuer', None)
                binding_subject = getattr(binding, 'subject', None)
            if (
                name
                and managed_name.fullmatch(name)
                and client.authType == APIRequest_pb2.APP_CLIENT_AUTH_OAUTH
                and client.allowedAccessType == APIRequest_pb2.APP_CLIENT_ACCESS_VAULT_SESSION
                and client.appClientType == enterprise_pb2.GENERAL
                and binding_issuer == issuer
                and binding_subject == subject
            ):
                client_names.append(name)
    return client_names


def remove_managed_login_artifacts(record, params) -> None:
    """Remove setup-managed login files and fields before writing a new flow."""
    _remove_managed_attachments(record, params)
    if record.custom:
        record.custom = [
            field for field in record.custom
            if getattr(field, 'label', None) != 'config_json'
        ]


def _prepare_federated_client_name(
    params, app_uid: str, issuer: str, subject: str, command_name: str
) -> str:
    """Replace a matching client using the stable setup-owned name."""
    base_name = DockerSetupConstants.DEFAULT_FEDERATED_CLIENT_NAME
    if base_name in _managed_federated_client_names(params, app_uid, issuer, subject):
        KSMCommand.remove_client(params, app_uid, [base_name], force=True)

    app_info = KSMCommand.get_app_info(params, app_uid)
    existing_names = {
        getattr(client, 'id', '')
        for info in (app_info or [])
        for client in getattr(info, 'clients', [])
        if getattr(client, 'id', '')
    }
    if base_name in existing_names:
        raise CommandError(
            command_name,
            f'The reserved federated client name "{base_name}" is already used by a '
            'client with a different OIDC binding. Rename it or use a different KSM app.',
        )
    return base_name


def _remove_managed_attachments(record, params) -> None:
    """Unlink only attachments managed by the Docker setup commands."""
    from ...record_facades import FileRefRecordFacade

    facade = FileRefRecordFacade()
    facade.record = record
    managed_names = {
        'config.json',
        DockerSetupConstants.FEDERATED_CONFIG_FILENAME.lower(),
        DockerSetupConstants.OIDC_TOKEN_FILENAME.lower(),
    }
    remove_uids = []
    for file_uid in list(facade.file_ref):
        if file_uid not in params.record_cache:
            continue
        file_record = vault.KeeperRecord.load(params, file_uid)
        if not isinstance(file_record, vault.FileRecord):
            continue
        names = {
            str(getattr(file_record, 'name', '') or '').lower(),
            str(getattr(file_record, 'title', '') or '').lower(),
        }
        if names & managed_names:
            remove_uids.append(file_uid)

    for file_uid in remove_uids:
        facade.file_ref.remove(file_uid)
    if remove_uids:
        DockerSetupPrinter.print_success(
            f'Removed {len(remove_uids)} previous managed login attachment(s)'
        )
