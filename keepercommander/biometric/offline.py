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

Opt-in per device: ``this-device offline enable`` stores the vault in the SQLite tables next to the Commander
config and records how to unlock it; every online sync then refreshes it until
``this-device offline disable``. Everything lives in the local SQLite database (``keeper_commander_db.sqlite``): the vault
tables and the OfflineVaultKey table that says how to unlock them. No other file is created. With biometric
login and its passkey in this Mac's Keychain the key payload is protected like this: its encryption key is
derived (HKDF-SHA256) from that passkey's private key. ``login --offline`` then:

1. requires Touch ID,
2. loads the passkey private key from the Keychain,
3. derives the key and decrypts the copy. Decryption only succeeds with the same passkey
   that created the copy, so it doubles as the passkey validation.

The session is read-only: every request to the Keeper server is refused.

Windows: Windows Hello passkeys keep their private key in the TPM, so there is nothing to derive
a key from. Instead a random secret is sealed with DPAPI (bound to the Windows user) and stored in
the OfflineVaultKey row, and ``login --offline`` requires a Windows Hello prompt first. The prompt is a gate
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
import sys
import platform
import sqlite3
import time
from typing import Any, Dict, List, Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .. import crypto, utils

SNAPSHOT_VERSION = 3
AUTH_TIMEOUT_SECONDS = 60
_KDF_INFO = b'keeper-commander-offline-vault-v1'
_SUPPORTED_PLATFORMS = ('Darwin', 'Windows')
_KDF_INFO_PASSWORD = b'keeper-commander-offline-vault-password-v1'
_KEYRING_SERVICE = 'keeper-commander-offline-vault'
PASSWORD_MAX_AGE_SECONDS = 30 * 24 * 3600     # refuse to unlock an older copy with the master password
PASSWORD_MAX_ATTEMPTS = 3
_RESTRICTED_MESSAGE = 'Offline access is restricted by your administrator (RESTRICT_OFFLINE_ACCESS enforcement).'

# KeeperParams attributes kept in the encrypted key payload: vault keys and account state. The vault itself (records,
# folders, shared folders, teams, ...) lives in the SQLite tables, see storage/vault_cache.py.
_CACHE_ATTRS = (
    'revision', 'sync_down_token', 'account_uid_bytes', 'record_rotation_cache',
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

def _vault_connection(params):    # type: (Any) -> Any
    """Connection getter for the SQLite vault: ``keeper_commander_db.sqlite`` next to the config file."""
    if params.config_filename:
        return params.get_connection
    path = os.path.join(os.path.expanduser('~'), '.keeper', 'keeper_commander_db.sqlite')
    cache = {}

    def get_connection():
        if 'c' not in cache:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            cache['c'] = sqlite3.connect(path)
        return cache['c']
    return get_connection


def _save_vault(params):    # type: (Any) -> None
    from ..storage import vault_cache
    get_connection = _vault_connection(params)
    vault_cache.save_vault(params, get_connection)
    _secure_db(params)


def _delete_vault(params, account_uid=None):    # type: (Any, Optional[bytes]) -> None
    from ..storage import vault_cache
    if not os.path.isfile(_vault_db_path(params)):
        return
    try:
        vault_cache.delete_vault(params, _vault_connection(params), account_uid)
    except Exception as e:
        logging.debug('Could not delete the offline vault rows: %s', e)


def _vault_db_path(params):    # type: (Any) -> str
    if params.config_filename:
        return os.path.join(os.path.dirname(os.path.abspath(params.config_filename)), 'keeper_commander_db.sqlite')
    return os.path.join(os.path.expanduser('~'), '.keeper', 'keeper_commander_db.sqlite')


class _Slot:
    """One unlock method ('biometric' or 'password') of a user's offline vault, stored in the OfflineVaultKey table
    of the local SQLite database. Reading never creates the database."""

    def __init__(self, params, user, method):    # type: (Any, Optional[str], str) -> None
        self.params = params
        self.user = (user or params.user or '').lower()
        self.method = method

    def _store(self, create):
        from ..storage import offline_keys
        if not create and not os.path.isfile(_vault_db_path(self.params)):
            return None
        return offline_keys.OfflineKeyStore(_vault_connection(self.params))

    def raw(self):    # type: () -> Optional[Dict[str, Any]]
        try:
            store = self._store(False)
            return store.get(self.user, self.method) if store else None
        except Exception as e:
            logging.debug('Offline vault key table: %s', e)
            return None

    def exists(self):    # type: () -> bool
        return self.raw() is not None

    def is_marker(self):    # type: () -> bool
        doc = self.raw()
        return bool(doc and doc.get('restricted'))

    def is_usable(self):    # type: () -> bool
        doc = self.raw()
        return doc is not None and not doc.get('restricted')

    def read(self):    # type: () -> Dict[str, Any]
        doc = self.raw()
        if doc is None or doc.get('version') != SNAPSHOT_VERSION:
            raise OfflineError('The offline vault is unreadable or from an incompatible version. '
                               'Run "this-device offline enable" while online to recreate it.')
        return doc

    def write(self, doc):    # type: (Dict[str, Any]) -> None
        self._store(True).put(self.user, self.method, doc)
        _secure_db(self.params)

    def remove(self):    # type: () -> None
        store = self._store(False)
        if store:
            store.delete(self.user, self.method)


def _bio_slot(params, user=None):    # type: (Any, Optional[str]) -> _Slot
    return _Slot(params, user, 'biometric')


def _pw_slot(params, user=None):    # type: (Any, Optional[str]) -> _Slot
    return _Slot(params, user, 'password')


def _enabled_slot(params, user=None):    # type: (Any, Optional[str]) -> _Slot
    """Marks that the user turned the offline vault on for this device, whatever unlock methods exist right now."""
    return _Slot(params, user, 'enabled')


def _mark_enabled(params):    # type: (Any) -> None
    _enabled_slot(params).write({'version': SNAPSHOT_VERSION})


def _secure_db(params):    # type: (Any) -> None
    path = _vault_db_path(params)
    try:
        if os.name != 'nt' and os.path.isfile(path):
            os.chmod(path, 0o600)
    except OSError:
        pass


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


def _refresh_biometric_snapshot(params):   # type: (Any) -> bool
    if platform.system() not in _SUPPORTED_PLATFORMS or not _biometric_is_set(params.user):
        return False
    slot = _bio_slot(params)
    existing = {}   # type: Dict[str, Any]
    if slot.exists():
        try:
            existing = slot.read()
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
            return False
        key = _load_passkey_key(location['credential_id'], location['rp_id'])
        doc['rp_id'] = location['rp_id']
        doc['credential_id'] = location['credential_id']
    doc['data'] = base64.b64encode(crypto.encrypt_aes_v2(_build_payload(params), key)).decode('ascii')
    slot.write(doc)
    logging.debug('Offline vault updated')
    return True


def _refresh_password_snapshot(params):   # type: (Any) -> bool
    """Master-password copy. The data key is wrapped by the master password exactly as Keeper does
    (``params._offline_password_blob``, captured at password login), so no password is stored."""
    slot = _pw_slot(params)
    blob = getattr(params, '_offline_password_blob', None)
    if blob:
        kdf = getattr(params, '_offline_password_kdf', None)
        if kdf:     # SSO user's master password: key derived with PBKDF2 'data_key' hash, AES-GCM wrapped
            wrapped = 'alt:{0}:{1}:{2}'.format(kdf[1], base64.b64encode(kdf[0]).decode('ascii'),
                                               base64.b64encode(blob).decode('ascii'))
        else:
            wrapped = base64.b64encode(blob).decode('ascii')
    else:
        wrapped = None
        if slot.exists():
            try:
                wrapped = slot.read()['params']
            except Exception:
                wrapped = None
    if not wrapped:
        return False
    secret = _device_secret(params.user, True)
    key = _password_file_key(params.data_key, secret)
    doc = {
        'version': SNAPSHOT_VERSION,
        'user': params.user.lower(),
        'method': 'password',
        'params': wrapped,
        'data': base64.b64encode(crypto.encrypt_aes_v2(_build_payload(params), key)).decode('ascii'),
    }
    slot.write(doc)
    logging.debug('Offline vault (master password) updated')
    return True


def is_enabled(params, user=None):   # type: (Any, Optional[str]) -> bool
    """True when the user turned the offline vault on for this device (``this-device offline enable``): a key
    record that can unlock it exists."""
    return any(slot.is_usable() for slot in (_enabled_slot(params, user), _bio_slot(params, user),
                                             _pw_slot(params, user)))


def _remove_stale_markers(params):    # type: (Any) -> None
    for slot in (_bio_slot(params), _pw_slot(params)):
        if slot.is_marker():
            slot.remove()


def _purge_offline_vault(params, user=None, account_uid=None):   # type: (Any, Optional[str], Optional[bytes]) -> None
    """Delete the offline vault of the user: key records, stored rows and, when nothing else uses it, the SQLite
    database file. Used when the administrator restricts offline access (RESTRICT_OFFLINE_ACCESS): vault data is
    never kept, and nothing is left behind to explain why."""
    for slot in (_bio_slot(params, user), _pw_slot(params, user), _enabled_slot(params, user)):
        slot.remove()
    _delete_vault(params, account_uid)
    _remove_database_if_unused(params)
    logging.debug('Offline vault removed: RESTRICT_OFFLINE_ACCESS enforcement is set')


def enable(params):   # type: (Any) -> List[str]
    """Turn the offline vault on for this device: record how it can be unlocked and store the vault in
    the SQLite tables. Returns the names of the unlock methods. Raises OfflineError."""
    if getattr(params, 'offline', False) or not params.user or not params.data_key:
        raise OfflineError('Log in online to enable the offline vault.')
    if not params.client_key:
        raise OfflineError('The account client key is not available, so the offline vault cannot be created.')
    if _restricted_by_enforcement(params.enforcements):
        _purge_offline_vault(params)
        raise OfflineError(_RESTRICTED_MESSAGE)
    _remove_stale_markers(params)
    methods = []    # type: List[str]
    errors = []     # type: List[str]
    for name, refresh in (('biometric', _refresh_biometric_snapshot), ('master password', _refresh_password_snapshot)):
        try:
            if refresh(params):
                methods.append(name)
        except Exception as e:
            logging.debug('Offline vault (%s): %s', name, e)
            errors.append('{0}: {1}'.format(name, e))
    if not methods and getattr(params, 'sso_login_info', None):
        raise OfflineError('Offline mode needs a master password, and your account signs in with SSO. Please set up '
                           'an alternate (master) password in Web Vault > Settings, log in again choosing "SSO User '
                           'with a Master Password", and run this command again. That master password is then used '
                           'to unlock the vault in offline mode.')
    if not methods:
        raise OfflineError('There is no way to unlock an offline vault on this device. Set up biometric login '
                           '(Touch ID / Windows Hello passkey on this device), or log in with your master password '
                           'and run this command again.' + (' ({0})'.format('; '.join(errors)) if errors else ''))
    try:
        _save_vault(params)
    except Exception as e:
        delete_snapshot(params, include_password=True)
        raise OfflineError('Could not store the offline vault: {0}'.format(e))
    _mark_enabled(params)
    return methods


def disable(params):   # type: (Any) -> None
    """Turn the offline vault off for this device: delete the key records, the stored rows and the device secret."""
    delete_snapshot(params, include_password=True)
    try:
        import keyring
        keyring.delete_password(_KEYRING_SERVICE, hashlib.sha256(params.user.lower().encode('utf-8')).hexdigest()[:16])
    except Exception as e:
        logging.debug('Device secret not removed: %s', e)


def refresh_snapshot(params, create=False):   # type: (Any, bool) -> None
    """After an online sync, update the offline vault the user enabled on this device (``this-device offline
    enable``) so that it can be unlocked the way the user logs in: with the biometric passkey when biometric login is
    set up (a record whose biometric login was removed is dropped), and with the master password after a
    master-password login. ``create=True`` also enables it (what ``enable`` does). Silent. Never raises."""
    try:
        if getattr(params, 'offline', False) or not params.user or not params.data_key:
            return
        slots = {_refresh_biometric_snapshot: _bio_slot(params),
                 _refresh_password_snapshot: _pw_slot(params)}
        if _restricted_by_enforcement(params.enforcements):
            if create or _enabled_slot(params).exists() or any(x.exists() for x in slots.values()):
                _purge_offline_vault(params)
            return
        _remove_stale_markers(params)       # the policy was lifted
        enabled = create or is_enabled(params)
        if not enabled:
            return
        bio_slot = slots[_refresh_biometric_snapshot]
        if bio_slot.exists() and not _biometric_is_set(params.user):
            bio_slot.remove()               # biometric login was removed: the vault follows the master password
    except Exception as e:
        logging.debug('Could not update the offline vault: %s', e)
        return
    written = False
    for refresh in slots:
        try:
            written = bool(refresh(params)) or written
        except Exception as e:
            logging.debug('Could not update the offline vault: %s', e)
    if written:
        try:
            _save_vault(params)
            _mark_enabled(params)
        except Exception as e:
            logging.debug('Could not store the offline vault: %s', e)


def _remove_database_if_unused(params):    # type: (Any) -> bool
    """Drop the offline vault tables that hold no row (of any account) and delete ``keeper_commander_db.sqlite`` when nothing
    else is left in it. The file is shared with other local caches (PEDM, ...): it is kept while they use it."""
    path = _vault_db_path(params)
    if not os.path.isfile(path):
        return False
    try:
        from ..storage import vault_sqlite
        get_connection = _vault_connection(params)
        conn = get_connection()
        names = [x.table_name for x in vault_sqlite.all_table_schemas()] + ['OfflineVaultKey']
        existing = {x[0] for x in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for name in names:
            if name in existing and conn.execute('SELECT 1 FROM {0} LIMIT 1'.format(name)).fetchone() is None:
                conn.execute('DROP TABLE {0}'.format(name))
        conn.commit()
        remaining = conn.execute("SELECT count(*) FROM sqlite_master "
                                 "WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchone()[0]
        if remaining:
            return False
        conn.close()
        if params.config_filename and hasattr(params.thread_local, 'sqlite_connection'):
            del params.thread_local.sqlite_connection
        for suffix in ('', '-journal', '-wal', '-shm'):
            if os.path.isfile(path + suffix):
                os.remove(path + suffix)
        logging.debug('Offline vault database deleted')
        return True
    except Exception as e:
        logging.debug('Could not clean up the offline vault database: %s', e)
        return False


def delete_snapshot(params, user=None, include_password=False):   # type: (Any, Optional[str], bool) -> None
    slots = [_bio_slot(params, user)]
    if include_password:
        slots += [_pw_slot(params, user), _enabled_slot(params, user)]
    for slot in slots:
        slot.remove()
    _cleanup_if_unused(params, user)


def _cleanup_if_unused(params, user=None):   # type: (Any, Optional[str]) -> None
    # The vault rows are only useful while the vault is enabled or a key record can unlock it.
    if not any(x.exists() for x in (_bio_slot(params, user), _pw_slot(params, user), _enabled_slot(params, user))):
        _delete_vault(params)
        _remove_database_if_unused(params)


def on_biometric_removed(params):   # type: (Any) -> bool
    """Biometric login was removed. The offline vault stays enabled and follows the master password: only the
    biometric unlock is dropped; the master-password unlock is added by the next master-password login. Returns True
    when the vault is still enabled."""
    enabled = is_enabled(params)
    if enabled:
        _mark_enabled(params)
    _bio_slot(params).remove()
    if enabled:
        try:
            _ensure_password_slot(params)
        except Exception as e:
            logging.debug('Offline vault: master-password unlock not created: %s', e)
    return enabled


def _ensure_password_slot(params):   # type: (Any) -> bool
    """Make the master password unlock the offline vault right away. A biometric session has no
    password-wrapped data key, so ask for the master password once and wrap the data key with it the same way Keeper
    does. The password itself is never stored. Returns True when the master-password unlock exists."""
    if _pw_slot(params).is_usable() or getattr(params, '_offline_password_blob', None):
        return _refresh_password_snapshot(params)
    if not params.data_key or not params.client_key or not sys.stdin.isatty():
        return False
    password = getpass.getpass('Master Password (to unlock the offline vault): ').strip()
    if not password or password != getpass.getpass('Re-enter Master Password: ').strip():
        print('Master password not set for the offline vault: entries did not match.')
        return False
    iterations = int(getattr(params, 'iterations', 0) or 0) or 1000000
    params._offline_password_kdf = None
    params._offline_password_blob = utils.create_encryption_params(password, os.urandom(16), iterations,
                                                                   params.data_key)
    return _refresh_password_snapshot(params)


def _open_biometric_payload(user, slot):   # type: (str, _Slot) -> Dict[str, Any]
    if not slot.exists():
        raise OfflineError('No offline vault found for {0}. Log in online and run "this-device offline enable" '
                           'to create it.'.format(user))
    doc = slot.read()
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


def _unwrap_data_key(wrapped, password):   # type: (str, str) -> bytes
    if wrapped.startswith('alt:'):
        _, iterations, salt, blob = wrapped.split(':', 3)
        key = crypto.derive_keyhash_v2('data_key', password, base64.b64decode(salt), int(iterations))
        return crypto.decrypt_aes_v2(base64.b64decode(blob), key)
    return utils.decrypt_encryption_params(base64.b64decode(wrapped), password)


def _open_password_payload(user, slot):   # type: (str, _Slot) -> Dict[str, Any]
    doc = slot.read()
    if doc.get('user') != user:
        raise OfflineError('The offline vault belongs to a different account.')
    try:
        secret = _device_secret(user, False)
    except Exception as e:
        raise OfflineError('The OS credential store is not available: {0}'.format(e))
    if secret is None:
        raise OfflineError('The device key for this offline vault is missing, so it cannot be opened on this '
                           'device. Log in online with your master password to recreate it.')
    wrapped = doc['params']
    data_key = None
    for _ in range(PASSWORD_MAX_ATTEMPTS):
        password = getpass.getpass('Master Password: ')
        try:
            data_key = _unwrap_data_key(wrapped, password)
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
    bio_slot = _bio_slot(params, user)
    pw_slot = _pw_slot(params, user)
    if bio_slot.is_marker() or pw_slot.is_marker():        # left by an earlier version
        _purge_offline_vault(params, user)
        raise OfflineError(_RESTRICTED_MESSAGE)
    biometric_set = _biometric_is_set(user)
    if biometric_set and bio_slot.exists():
        payload = _open_biometric_payload(user, bio_slot)
    elif pw_slot.exists():
        # Biometric not registered, or registered but without a copy on this device (for example the passkey
        # lives on another device): fall back to the master password.
        payload = _open_password_payload(user, pw_slot)
    elif _enabled_slot(params, user).exists():
        raise OfflineError('The offline vault is enabled but has no unlock method for your current login. Log in '
                           'online once, with your master password or biometric, to refresh it.')
    elif biometric_set:
        payload = _open_biometric_payload(user, bio_slot)      # raises the 'not enabled' error
    else:
        raise OfflineError('No master-password offline vault found for {0}. Log in online with your master password '
                           'and run "this-device offline enable" to create it.'.format(user))
    if payload.get('user') != user:
        raise OfflineError('The offline vault belongs to a different account.')
    # Offline we cannot ask the server, so honour the enforcement as of the last online sync.
    if _restricted_by_enforcement(_decode(payload.get('state', {}).get('enforcements'))):
        _purge_offline_vault(params, user, _decode(payload.get('state', {}).get('account_uid_bytes')))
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
    from ..storage import vault_cache
    try:
        get_connection = _vault_connection(params)
        if not vault_cache.has_vault(params, get_connection):
            raise OfflineError('The offline vault database is empty. Log in online once to recreate it.')
        vault_cache.load_vault(params, get_connection)
    except OfflineError:
        raise
    except Exception as e:
        logging.debug('Offline vault load error: %s', e)
        raise OfflineError('The offline vault database is unreadable. Log in online once to recreate it.')
    prepare_folder_tree(params)
    params.current_folder = None
    params.offline = True
    params.rest_context.offline = True
    params.session_token = 'offline'     # lets commands that require a session run; the network is blocked
    params.sync_data = False
    params._sync_record_count = sum(1 for r in params.record_cache.values() if r.get('version', 0) in (2, 3))
    params._sync_breachwatch_count = 0
    params._offline_saved_at = payload.get('saved_at')
