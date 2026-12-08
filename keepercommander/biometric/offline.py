#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2026 Keeper Security Inc.
# Contact: ops@keepersecurity.com
#

"""`login --offline`: unlock the vault with the biometric passkey stored in the local Keychain.

No setup step and no extra secret: when an account has biometric login and its passkey is
in this Mac's Keychain, every online sync also writes an encrypted copy of the vault next
to the Commander config. The encryption key is derived (HKDF-SHA256) from that passkey's
private key. ``login --offline`` then:

1. requires Touch ID,
2. loads the passkey private key from the Keychain,
3. derives the key and decrypts the copy. Decryption only succeeds with the same passkey
   that created the copy, so it doubles as the passkey validation.

The session is read-only: every request to the Keeper server is refused.

Windows: Windows Hello passkeys keep their private key in the TPM, so there is nothing to derive
a key from. Instead a random secret is sealed with DPAPI (bound to the Windows user) and stored in
the file, and ``login --offline`` requires a Windows Hello prompt first. The prompt is a gate
in Commander, not part of the encryption.

Limits: on macOS only Touch ID passkeys created by Commander can be used; USB security-key
passkeys cannot. The copy holds decrypted vault key material, so the OS user account is the
trust boundary.
"""

import base64
import ctypes
import getpass
import hashlib
import json
import logging
import os
import platform
import tempfile
import time
from typing import Any, Dict, Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .. import crypto, utils

SNAPSHOT_VERSION = 2
AUTH_TIMEOUT_SECONDS = 60
_KDF_INFO = b'keeper-commander-offline-vault-v1'
_SUPPORTED_PLATFORMS = ('Darwin', 'Windows')
_KDF_INFO_PASSWORD = b'keeper-commander-offline-vault-password-v1'
_KEYRING_SERVICE = 'keeper-commander-offline-vault'
PASSWORD_MAX_AGE_SECONDS = 30 * 24 * 3600     # refuse to unlock an older copy with the master password
PASSWORD_MAX_ATTEMPTS = 3
_RESTRICTED_MESSAGE = 'Offline access is restricted by your administrator (RESTRICT_OFFLINE_ACCESS enforcement).'

# KeeperParams attributes that make up the vault.
_CACHE_ATTRS = (
    'revision', 'sync_down_token', 'account_uid_bytes',
    'record_cache', 'meta_data_cache', 'non_shared_data_cache', 'shared_folder_cache',
    'team_cache', 'share_object_cache', 'record_link_cache', 'record_rotation_cache',
    'subfolder_cache', 'subfolder_record_cache', 'user_cache', 'record_type_cache',
    'settings', 'enforcements', 'license', 'disallowed_features', 'is_enterprise_admin',
    'data_key', 'client_key',
)


# Private keys are stored as "<kind>:<base64>". Older sessions may hold a Cryptodome RSA key.
def _dump_rsa(key):
    if hasattr(key, 'export_key'):
        return 'pycrypto:' + base64.b64encode(key.export_key('DER')).decode('ascii')
    return 'rsa:' + base64.b64encode(crypto.unload_rsa_private_key(key)).decode('ascii')


def _load_rsa(value):
    kind, _, data = value.partition(':')
    der = base64.b64decode(data)
    if kind == 'pycrypto':
        from Cryptodome.PublicKey import RSA
        return RSA.import_key(der)
    return crypto.load_rsa_private_key(der)


def _dump_ec(key):
    return 'ec:' + base64.b64encode(crypto.unload_ec_private_key(key)).decode('ascii')


def _load_ec(value):
    return crypto.load_ec_private_key(base64.b64decode(value.partition(':')[2]))


_KEY_ATTRS = {
    'rsa_key': (_load_rsa, _dump_rsa),
    'rsa_key2': (_load_rsa, _dump_rsa),
    'ecc_key': (_load_ec, _dump_ec),
}


class OfflineError(Exception):
    """User-facing offline mode failure."""


# --------------------------------------------------------------------------- #
# Serialization
# --------------------------------------------------------------------------- #

def _encode(value):   # type: (Any) -> Any
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (bytes, bytearray)):
        return {'__b': base64.b64encode(bytes(value)).decode('ascii')}
    if isinstance(value, (set, frozenset)):
        return {'__s': [_encode(v) for v in value]}
    if isinstance(value, tuple):
        return {'__t': [_encode(v) for v in value]}
    if isinstance(value, list):
        return [_encode(v) for v in value]
    if isinstance(value, dict):
        if all(isinstance(k, str) and not k.startswith('__') for k in value):
            return {k: _encode(v) for k, v in value.items()}
        return {'__d': [[_encode(k), _encode(v)] for k, v in value.items()]}
    raise TypeError('Cannot serialize {0}'.format(type(value).__name__))


def _decode(value):   # type: (Any) -> Any
    if isinstance(value, list):
        return [_decode(v) for v in value]
    if isinstance(value, dict):
        if len(value) == 1:
            if '__b' in value:
                return base64.b64decode(value['__b'])
            if '__s' in value:
                return set(_hashable(_decode(v)) for v in value['__s'])
            if '__t' in value:
                return tuple(_decode(v) for v in value['__t'])
            if '__d' in value:
                return {_hashable(_decode(k)): _decode(v) for k, v in value['__d']}
        return {k: _decode(v) for k, v in value.items()}
    return value


def _hashable(value):
    return tuple(_hashable(v) for v in value) if isinstance(value, list) else value


# --------------------------------------------------------------------------- #
# Passkey in the local Keychain
# --------------------------------------------------------------------------- #

def snapshot_path(params, user=None):   # type: (Any, Optional[str]) -> str
    user = (user or params.user or '').lower()
    if params.config_filename:
        folder = os.path.dirname(os.path.abspath(params.config_filename))
    else:
        folder = os.path.join(os.path.expanduser('~'), '.keeper')
    digest = hashlib.sha256(user.encode('utf-8')).hexdigest()[:16]
    return os.path.join(folder, 'offline_vault_{0}.json'.format(digest))


def _keychain_manager():
    if platform.system() != 'Darwin':
        raise OfflineError('The macOS Keychain passkey is only available on macOS.')
    from .platforms.macos.keychain import MacOSKeychainManager
    return MacOSKeychainManager()


def _load_passkey_key(credential_id, rp_id):   # type: (str, str) -> bytes
    """Derive the vault-copy key from the Keychain passkey's private key."""
    private_key = _keychain_manager().load_credential(credential_id, rp_id, AUTH_TIMEOUT_SECONDS)
    if private_key is None:
        raise OfflineError('The biometric passkey was not found in the local Keychain. '
                           'Offline login needs the passkey registered on this Mac.')
    return _derive_vault_key(crypto.unload_ec_private_key(private_key))


class _DataBlob(ctypes.Structure):
    _fields_ = [('cbData', ctypes.c_uint32), ('pbData', ctypes.POINTER(ctypes.c_char))]


def _dpapi(function, data):   # type: (str, bytes) -> bytes
    """Windows DPAPI (CryptProtectData / CryptUnprotectData), bound to the current Windows user."""
    buffer = ctypes.create_string_buffer(data, len(data))
    source = _DataBlob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    entropy_buffer = ctypes.create_string_buffer(_KDF_INFO, len(_KDF_INFO))
    entropy = _DataBlob(len(_KDF_INFO), ctypes.cast(entropy_buffer, ctypes.POINTER(ctypes.c_char)))
    result = _DataBlob()
    crypt_ui_forbidden = 0x1
    ok = getattr(ctypes.windll.crypt32, function)(ctypes.byref(source), None, ctypes.byref(entropy), None, None,
                                                  crypt_ui_forbidden, ctypes.byref(result))
    if not ok:
        raise OfflineError('Windows DPAPI failed (error {0}).'.format(ctypes.GetLastError()))
    try:
        return ctypes.string_at(result.pbData, result.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        ctypes.windll.kernel32.LocalFree(ctypes.cast(result.pbData, ctypes.c_void_p))


def _derive_vault_key(secret):   # type: (bytes) -> bytes
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_KDF_INFO).derive(secret)


def _windows_key(wrapped):   # type: (Optional[str]) -> Any
    """Return (key, wrapped_key_b64). Reuses the DPAPI-sealed secret when it still unseals, else makes a new one."""
    if wrapped:
        try:
            return _derive_vault_key(_dpapi('CryptUnprotectData', base64.b64decode(wrapped))), wrapped
        except Exception as e:
            logging.debug('Offline vault: cannot unseal the stored key, creating a new one: %s', e)
    secret = os.urandom(32)
    sealed = base64.b64encode(_dpapi('CryptProtectData', secret)).decode('ascii')
    return _derive_vault_key(secret), sealed


def _windows_key_for_load(doc):   # type: (Dict[str, Any]) -> Any
    secret = _dpapi('CryptUnprotectData', base64.b64decode(doc['wrapped_key']))
    return _derive_vault_key(secret), doc['wrapped_key']


def _find_local_passkey(params):   # type: (Any) -> Optional[Dict[str, str]]
    """Ask Keeper which passkeys the account allows and pick the one held in this Keychain."""
    from .client import BiometricClient
    options = BiometricClient().generate_authentication_options(params, 'login')
    request_options = options['request_options']
    pk_options = request_options.get('publicKeyCredentialRequestOptions', request_options)
    rp_id = pk_options.get('rpId')
    if not rp_id:
        return None
    manager = _keychain_manager()
    for credential in pk_options.get('allowCredentials') or []:
        credential_id = credential.get('id')
        if isinstance(credential_id, (bytes, bytearray)):
            credential_id = utils.base64_url_encode(bytes(credential_id))
        if credential_id and manager.credential_exists(credential_id, rp_id):
            return {'rp_id': rp_id, 'credential_id': credential_id}
    return None


def _verify_windows_hello(reason):   # type: (str) -> None
    import asyncio
    try:
        from winrt.windows.security.credentials.ui import (
            UserConsentVerifier, UserConsentVerifierAvailability, UserConsentVerificationResult)

        async def _ask():
            if await UserConsentVerifier.check_availability_async() != UserConsentVerifierAvailability.AVAILABLE:
                raise OfflineError('Windows Hello is not available or not set up on this PC.')
            print('Windows Hello: {0}'.format(reason))
            return await UserConsentVerifier.request_verification_async(reason)

        result = asyncio.run(_ask())
    except OfflineError:
        raise
    except Exception as e:
        raise OfflineError('Windows Hello authentication failed: {0}'.format(e))
    if result != UserConsentVerificationResult.VERIFIED:
        raise OfflineError('Windows Hello authentication failed.')


def verify_touch_id(reason):   # type: (str) -> None
    """Biometric prompt for the current platform (Touch ID on macOS, Windows Hello on Windows)."""
    if platform.system() == 'Windows':
        return _verify_windows_hello(reason)
    try:
        from .platforms.macos.webauthn import MacOSTouchIDWebAuthnClient
        client = MacOSTouchIDWebAuthnClient(None, None)
        client._validate_dependencies(['LocalAuthentication'])
        context = client._create_auth_context()
        client._check_biometric_availability(context)
        print('Touch ID: {0}'.format(reason))
        ok = client._authenticate_with_touchid(context, reason, AUTH_TIMEOUT_SECONDS)
    except Exception as e:
        raise OfflineError('Touch ID authentication failed: {0}'.format(e))
    if not ok:
        raise OfflineError('Touch ID authentication failed.')


def _biometric_is_set(user):   # type: (str) -> bool
    from . import check_biometric_previously_used
    return bool(check_biometric_previously_used(user))


# --------------------------------------------------------------------------- #
# Snapshot file
# --------------------------------------------------------------------------- #

def _write_private_file(path, data):   # type: (str, bytes) -> None
    folder = os.path.dirname(path)
    os.makedirs(folder, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=folder, prefix='.offline_vault_')
    try:
        with os.fdopen(fd, 'wb') as f:      # mkstemp creates the file with mode 0600
            f.write(data)
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise


def _read_snapshot_file(path):   # type: (str) -> Dict[str, Any]
    try:
        with open(path, 'r', encoding='utf-8') as f:
            doc = json.load(f)
        if doc.get('version') != SNAPSHOT_VERSION:
            raise ValueError('version')
        return doc
    except Exception:
        raise OfflineError('The offline vault is unreadable or from an incompatible version. '
                           'Log in online once to recreate it.')


def _build_payload(params):   # type: (Any) -> bytes
    state = {}    # type: Dict[str, Any]
    for attr in _CACHE_ATTRS:
        try:
            state[attr] = _encode(getattr(params, attr, None))
        except TypeError as e:
            logging.debug('Offline snapshot: skipping %s: %s', attr, e)
    keys = {}
    for attr, (_, dump) in _KEY_ATTRS.items():
        key = getattr(params, attr, None)
        if key is not None:
            keys[attr] = dump(key)
    payload = {
        'user': params.user.lower(),
        'server': params.server,
        'saved_at': int(time.time()),
        'state': state,
        'keys': keys,
    }
    return json.dumps(payload, separators=(',', ':')).encode('utf-8')


def _restricted_by_enforcement(enforcements):   # type: (Any) -> bool
    """True when the RESTRICT_OFFLINE_ACCESS role enforcement is set."""
    if not isinstance(enforcements, dict):
        return False
    return any(x.get('key') == 'restrict_offline_access' and x.get('value')
               for x in enforcements.get('booleans') or [])


def snapshot_age(params):   # type: (Any) -> Optional[int]
    path = snapshot_path(params)
    return int(os.path.getmtime(path)) if os.path.isfile(path) else None


def password_snapshot_path(params, user=None):   # type: (Any, Optional[str]) -> str
    return snapshot_path(params, user)[:-len('.json')] + '.pw.json'


def _device_secret(user, create):   # type: (str, bool) -> Optional[bytes]
    """Random per-device secret in the OS credential store. It never leaves this device, so a copied
    vault file cannot be attacked with password guesses."""
    import keyring
    name = hashlib.sha256(user.lower().encode('utf-8')).hexdigest()[:16]
    value = keyring.get_password(_KEYRING_SERVICE, name)
    if value:
        return base64.b64decode(value)
    if not create:
        return None
    secret = os.urandom(32)
    keyring.set_password(_KEYRING_SERVICE, name, base64.b64encode(secret).decode('ascii'))
    return secret


def _password_file_key(data_key, device_secret):   # type: (bytes, bytes) -> bytes
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=device_secret, info=_KDF_INFO_PASSWORD).derive(data_key)


def _is_marker(path):   # type: (str) -> bool
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return bool(json.load(f).get('restricted'))
    except Exception:
        return False


def _refresh_biometric_snapshot(params):   # type: (Any) -> None
    if platform.system() not in _SUPPORTED_PLATFORMS or not _biometric_is_set(params.user):
        return
    path = snapshot_path(params)
    existing = {}   # type: Dict[str, Any]
    if os.path.isfile(path):
        try:
            existing = _read_snapshot_file(path)
        except Exception:
            existing = {}
    doc = {'version': SNAPSHOT_VERSION, 'user': params.user.lower()}
    if platform.system() == 'Windows':
        key, wrapped = _windows_key(existing.get('wrapped_key'))
        doc['platform'] = 'windows'
        doc['wrapped_key'] = wrapped
    else:
        location = None
        if 'rp_id' in existing and 'credential_id' in existing:
            location = {'rp_id': existing['rp_id'], 'credential_id': existing['credential_id']}
        if location is None:
            location = _find_local_passkey(params)
        if location is None:
            logging.debug('Offline vault: no biometric passkey for this account in the local Keychain')
            return
        key = _load_passkey_key(location['credential_id'], location['rp_id'])
        doc['rp_id'] = location['rp_id']
        doc['credential_id'] = location['credential_id']
    doc['data'] = base64.b64encode(crypto.encrypt_aes_v2(_build_payload(params), key)).decode('ascii')
    _write_private_file(path, json.dumps(doc).encode('utf-8'))
    logging.debug('Offline vault updated')


def _refresh_password_snapshot(params):   # type: (Any) -> None
    """Master-password copy. The data key is wrapped by the master password exactly as Keeper does
    (``params._offline_password_blob``, captured at password login), so no password is stored."""
    path = password_snapshot_path(params)
    blob = getattr(params, '_offline_password_blob', None)
    if not blob and os.path.isfile(path):
        try:
            blob = base64.b64decode(_read_snapshot_file(path)['params'])
        except Exception:
            blob = None
    if not blob:
        return
    secret = _device_secret(params.user, True)
    key = _password_file_key(params.data_key, secret)
    doc = {
        'version': SNAPSHOT_VERSION,
        'user': params.user.lower(),
        'method': 'password',
        'params': base64.b64encode(blob).decode('ascii'),
        'data': base64.b64encode(crypto.encrypt_aes_v2(_build_payload(params), key)).decode('ascii'),
    }
    _write_private_file(path, json.dumps(doc).encode('utf-8'))
    logging.debug('Offline vault (master password) updated')


def refresh_snapshot(params):   # type: (Any) -> None
    """After an online sync, update the offline copies: one unlocked by the biometric passkey (when the
    account has biometric login on this device) and one unlocked by the master password (when the user
    logged in with it). Silent otherwise. Never raises."""
    try:
        if getattr(params, 'offline', False) or not params.user or not params.data_key:
            return
        paths = (snapshot_path(params), password_snapshot_path(params))
        if _restricted_by_enforcement(params.enforcements):
            # Checked online, where the enforcement is authoritative: never keep vault data. Leave a
            # data-less marker so `login --offline` can explain why there is no offline vault.
            marker = {'version': SNAPSHOT_VERSION, 'user': params.user.lower(), 'restricted': True}
            for path in paths:
                _write_private_file(path, json.dumps(marker).encode('utf-8'))
            logging.debug('Offline vault removed: RESTRICT_OFFLINE_ACCESS enforcement is set')
            return
        for path in paths:      # the policy was lifted: drop stale markers
            if _is_marker(path):
                os.remove(path)
    except Exception as e:
        logging.debug('Could not update the offline vault: %s', e)
        return
    for refresh in (_refresh_biometric_snapshot, _refresh_password_snapshot):
        try:
            refresh(params)
        except Exception as e:
            logging.debug('Could not update the offline vault: %s', e)


def delete_snapshot(params, user=None, include_password=False):   # type: (Any, Optional[str], bool) -> None
    paths = [snapshot_path(params, user)]
    if include_password:
        paths.append(password_snapshot_path(params, user))
    for path in paths:
        if os.path.isfile(path):
            os.remove(path)


def _open_biometric_payload(user, path):   # type: (str, str) -> Dict[str, Any]
    if not os.path.isfile(path):
        raise OfflineError('No offline vault found for {0}. Log in online once (with biometric login set up) '
                           'to create it.'.format(user))
    doc = _read_snapshot_file(path)
    if not _biometric_is_set(user):
        raise OfflineError('Biometric login is not set for {0}.'.format(user))
    if doc.get('user') != user:
        raise OfflineError('The offline vault belongs to a different account.')

    if doc.get('platform') == 'windows':
        if platform.system() != 'Windows':
            raise OfflineError('This offline vault was created on Windows and cannot be opened on this system.')
        verify_touch_id('unlock the Keeper vault offline')
        try:
            key, _ = _windows_key_for_load(doc)
        except Exception:
            raise OfflineError('Could not unseal the offline vault key. It belongs to a different Windows user '
                               'or PC. Log in online to recreate it.')
    else:
        _keychain_manager()      # fail early on unsupported platforms
        verify_touch_id('unlock the Keeper vault offline')
        key = _load_passkey_key(doc['credential_id'], doc['rp_id'])
    try:
        return json.loads(crypto.decrypt_aes_v2(base64.b64decode(doc['data']), key).decode('utf-8'))
    except Exception:
        raise OfflineError('Passkey validation failed: the Keychain passkey does not match the one that '
                           'protects the offline vault, or the vault is corrupted.')


def _open_password_payload(user, path):   # type: (str, str) -> Dict[str, Any]
    doc = _read_snapshot_file(path)
    if doc.get('user') != user:
        raise OfflineError('The offline vault belongs to a different account.')
    try:
        secret = _device_secret(user, False)
    except Exception as e:
        raise OfflineError('The OS credential store is not available: {0}'.format(e))
    if secret is None:
        raise OfflineError('The device key for this offline vault is missing, so it cannot be opened on this '
                           'device. Log in online with your master password to recreate it.')
    blob = base64.b64decode(doc['params'])
    data_key = None
    for _ in range(PASSWORD_MAX_ATTEMPTS):
        password = getpass.getpass('Master Password: ')
        try:
            data_key = utils.decrypt_encryption_params(blob, password)
            break
        except Exception:
            print('Invalid master password.')
    if data_key is None:
        raise OfflineError('Too many invalid master password attempts.')
    try:
        payload = json.loads(crypto.decrypt_aes_v2(base64.b64decode(doc['data']),
                                                   _password_file_key(data_key, secret)).decode('utf-8'))
    except Exception:
        raise OfflineError('The offline vault could not be decrypted. It may be corrupted, or your master password '
                           'changed since the last sync. Log in online to recreate it.')
    if time.time() - payload.get('saved_at', 0) > PASSWORD_MAX_AGE_SECONDS:
        raise OfflineError('The offline vault is older than {0} days. Log in online to refresh it.'
                           .format(PASSWORD_MAX_AGE_SECONDS // 86400))
    return payload


def load_offline_session(params, user):   # type: (Any, str) -> None
    """Unlock a vault copy and load it into ``params``. No network access. Biometric login registered for the
    account -> Touch ID / Windows Hello copy; otherwise -> master-password copy."""
    from ..sync_down import prepare_folder_tree

    user = user.lower()
    bio_path = snapshot_path(params, user)
    pw_path = password_snapshot_path(params, user)
    if _is_marker(bio_path) or _is_marker(pw_path):
        raise OfflineError(_RESTRICTED_MESSAGE)
    biometric_set = _biometric_is_set(user)
    if biometric_set and os.path.isfile(bio_path):
        payload = _open_biometric_payload(user, bio_path)
    elif os.path.isfile(pw_path):
        # Biometric not registered, or registered but without a copy on this device (for example the passkey
        # lives on another device): fall back to the master password.
        payload = _open_password_payload(user, pw_path)
    elif biometric_set:
        payload = _open_biometric_payload(user, bio_path)      # raises the 'log in online once' error
    else:
        raise OfflineError('No master-password offline vault found for {0}. Log in online once with your '
                           'master password to create it.'.format(user))
    if payload.get('user') != user:
        raise OfflineError('The offline vault belongs to a different account.')
    # Offline we cannot ask the server, so honour the enforcement as of the last online sync.
    if _restricted_by_enforcement(_decode(payload.get('state', {}).get('enforcements'))):
        raise OfflineError(_RESTRICTED_MESSAGE)

    commands = list(params.commands)
    params.clear_session()
    params.commands.extend(commands)
    for attr, value in payload['state'].items():
        decoded = _decode(value)
        target = getattr(params, attr, None)
        if isinstance(target, dict) and isinstance(decoded, dict):
            target.clear()
            target.update(decoded)
        else:
            setattr(params, attr, decoded)
    for attr, value in payload['keys'].items():
        if attr in _KEY_ATTRS:
            setattr(params, attr, _KEY_ATTRS[attr][0](value))

    params.user = user
    prepare_folder_tree(params)
    params.current_folder = None
    params.offline = True
    params.rest_context.offline = True
    params.session_token = 'offline'     # lets commands that require a session run; the network is blocked
    params.sync_data = False
    params._sync_record_count = sum(1 for r in params.record_cache.values() if r.get('version', 0) in (2, 3))
    params._sync_breachwatch_count = 0
    params._offline_saved_at = payload.get('saved_at')
