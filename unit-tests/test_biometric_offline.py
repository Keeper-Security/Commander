import json
import os
from unittest import mock

import pytest

pytest.importorskip('fido2')

from data_vault import get_synced_params
from keepercommander import api, crypto, vault
from keepercommander.biometric import offline
from keepercommander.commands.utils import LoginCommand, login_parser
from keepercommander.error import CommandError, KeeperApiError
from keepercommander.params import KeeperParams

LOCATION = {'rp_id': 'keepersecurity.com', 'credential_id': 'cred-1'}


class FakeKeychain:
    """Stands in for MacOSKeychainManager: holds passkey private keys by credential id."""

    def __init__(self):
        self.keys = {'cred-1': crypto.generate_ec_key()[0]}

    def load_credential(self, credential_id, rp_id=None, timeout_seconds=None):
        return self.keys.get(credential_id)

    def credential_exists(self, credential_id, rp_id=None, timeout_seconds=None):
        return credential_id in self.keys


@pytest.fixture
def env(tmp_path):
    keychain = FakeKeychain()
    touch_id = []
    with mock.patch.object(offline.platform, 'system', return_value='Darwin'), \
            mock.patch.object(offline, '_keychain_manager', return_value=keychain), \
            mock.patch.object(offline, '_biometric_is_set', return_value=True), \
            mock.patch.object(offline, '_find_local_passkey', return_value=dict(LOCATION)), \
            mock.patch.object(offline, 'verify_touch_id', side_effect=lambda reason: touch_id.append(reason)):
        params = get_synced_params()
        params.client_key = crypto.get_random_bytes(32)
        params.config_filename = str(tmp_path / 'config.json')
        yield params, keychain, touch_id


def _offline_params(online):
    p = KeeperParams(server=online.server)
    p.config_filename = online.config_filename
    return p


def _records(params):
    # the SQLite vault tables (same as keepersdk) have no column for attachment sizes
    return {uid: {k: v for k, v in r.items() if k not in ('file_size', 'thumbnail_size')}
            for uid, r in params.record_cache.items()}


def _create(online):
    offline.refresh_snapshot(online, create=True)
    assert offline._bio_slot(online).exists()


def test_codec_round_trip():
    value = {'a': b'\x00\x01', 'b': {1, 2}, 'c': (1, b'x'), 3: [None, True, 1.5, 'x'], '__b': 'user data'}
    assert offline._decode(json.loads(json.dumps(offline._encode(value)))) == value


def test_codec_rejects_unknown_types():
    with pytest.raises(TypeError):
        offline._encode({'x': object()})


def test_sync_creates_snapshot_without_any_setup(env):
    online, _, touch_id = env
    assert not offline._bio_slot(online).exists()
    _create(online)
    assert not touch_id          # online refresh needs no extra prompt


def test_snapshot_is_encrypted_private_and_names_the_passkey(env):
    online, _, _ = env
    _create(online)
    path = os.path.join(os.path.dirname(online.config_filename), 'keeper_commander_db.sqlite')
    assert os.name == 'nt' or os.stat(path).st_mode & 0o077 == 0
    raw = open(path, 'rb').read()
    for uid in online.record_cache:
        assert online.record_cache[uid]['record_key_unencrypted'] not in raw
    assert online.data_key not in raw and online.client_key not in raw
    doc = offline._bio_slot(online).raw()
    assert doc['credential_id'] == 'cred-1' and doc['rp_id'] == 'keepersecurity.com'


def test_no_file_other_than_the_sqlite_database_is_created(env):
    online, _, _ = env
    offline.enable(online)
    assert sorted(os.listdir(os.path.dirname(online.config_filename))) == ['keeper_commander_db.sqlite']


def test_no_snapshot_without_biometric(env):
    online, _, _ = env
    with mock.patch.object(offline, '_biometric_is_set', return_value=False):
        offline.refresh_snapshot(online, create=True)
    assert not offline._bio_slot(online).exists()


def test_no_snapshot_without_local_passkey(env):
    online, _, _ = env
    with mock.patch.object(offline, '_find_local_passkey', return_value=None):
        offline.refresh_snapshot(online, create=True)
    assert not offline._bio_slot(online).exists()


def test_no_snapshot_on_non_mac(env):
    online, _, _ = env
    with mock.patch.object(offline.platform, 'system', return_value='Windows'):
        offline.refresh_snapshot(online, create=True)
    assert not offline._bio_slot(online).exists()


def test_refresh_reuses_known_passkey_location(env):
    online, _, _ = env
    _create(online)
    with mock.patch.object(offline, '_find_local_passkey', side_effect=AssertionError('no server lookup')):
        offline.refresh_snapshot(online, create=True)
    assert offline._bio_slot(online).exists()


def test_refresh_never_raises(env):
    online, keychain, _ = env
    _create(online)
    keychain.keys.clear()
    offline.refresh_snapshot(online, create=True)


def test_offline_login_restores_vault(env):
    online, _, touch_id = env
    _create(online)
    p = _offline_params(online)
    offline.load_offline_session(p, online.user)

    assert touch_id, 'offline login must require Touch ID'
    assert p.offline and p.rest_context.offline
    assert p.data_key == online.data_key
    assert p.record_cache.keys() == online.record_cache.keys()
    assert p.folder_cache.keys() == online.folder_cache.keys()
    for uid in online.record_cache:
        assert vault.KeeperRecord.load(p, uid).title == vault.KeeperRecord.load(online, uid).title
    assert crypto.unload_rsa_private_key(p.rsa_key2) == crypto.unload_rsa_private_key(online.rsa_key2)


def test_different_passkey_cannot_open_vault(env):
    online, keychain, _ = env
    _create(online)
    keychain.keys['cred-1'] = crypto.generate_ec_key()[0]       # another key under the same id
    p = _offline_params(online)
    with pytest.raises(offline.OfflineError, match='Passkey validation failed'):
        offline.load_offline_session(p, online.user)
    assert not p.offline and not p.record_cache


def test_missing_passkey_in_keychain(env):
    online, keychain, _ = env
    _create(online)
    keychain.keys.clear()
    with pytest.raises(offline.OfflineError, match='not found in the local Keychain'):
        offline.load_offline_session(_offline_params(online), online.user)


def test_touch_id_failure_stops_login(env):
    online, _, _ = env
    _create(online)
    p = _offline_params(online)
    with mock.patch.object(offline, 'verify_touch_id', side_effect=offline.OfflineError('denied')):
        with pytest.raises(offline.OfflineError, match='denied'):
            offline.load_offline_session(p, online.user)
    assert not p.offline and not p.record_cache


def test_requires_biometric_flag(env):
    online, _, _ = env
    _create(online)
    with mock.patch.object(offline, '_biometric_is_set', return_value=False):
        with pytest.raises(offline.OfflineError, match='no unlock method'):
            offline.load_offline_session(_offline_params(online), online.user)


def test_no_snapshot_message(env):
    online, _, _ = env
    with pytest.raises(offline.OfflineError, match='No offline vault'):
        offline.load_offline_session(_offline_params(online), online.user)


def test_tampered_snapshot_is_rejected(env):
    online, _, _ = env
    _create(online)
    slot = offline._bio_slot(online)
    doc = slot.raw()
    raw = bytearray(__import__('base64').b64decode(doc['data']))
    raw[20] ^= 0xFF
    doc['data'] = __import__('base64').b64encode(bytes(raw)).decode()
    slot.write(doc)
    with pytest.raises(offline.OfflineError, match='Passkey validation failed'):
        offline.load_offline_session(_offline_params(online), online.user)


def test_other_users_snapshot_is_rejected(env):
    online, _, _ = env
    _create(online)
    with pytest.raises(offline.OfflineError):
        offline.load_offline_session(_offline_params(online), 'someone.else@example.com')


def test_macos_only(env):
    online, _, _ = env
    _create(online)
    with mock.patch.object(offline, '_keychain_manager', side_effect=offline.OfflineError('macOS')):
        with pytest.raises(offline.OfflineError, match='macOS'):
            offline.load_offline_session(_offline_params(online), online.user)


def test_offline_session_blocks_network(env):
    online, _, _ = env
    _create(online)
    p = _offline_params(online)
    offline.load_offline_session(p, online.user)
    with mock.patch('keepercommander.rest_api.requests.post') as post:
        with pytest.raises(KeeperApiError):
            api.communicate_rest(p, None, 'vault/sync_down')
        post.assert_not_called()


def test_clear_session_leaves_offline_mode(env):
    online, _, _ = env
    _create(online)
    p = _offline_params(online)
    offline.load_offline_session(p, online.user)
    p.clear_session()
    assert not p.offline and not p.rest_context.offline


def test_delete_snapshot(env):
    online, _, _ = env
    _create(online)
    offline.delete_snapshot(online)
    assert not offline._bio_slot(online).exists()


def test_login_offline_flag_and_command(env):
    online, _, _ = env
    assert login_parser.parse_args(['--offline', 'a@b.com']).offline is True
    _create(online)
    p = _offline_params(online)
    p.batch_mode = True
    LoginCommand().execute(p, email=online.user, offline=True)
    assert p.offline and p.session_token

    q = _offline_params(online)
    q.session_token = 'real'
    with pytest.raises(CommandError, match='Already logged in'):
        LoginCommand().execute(q, email=online.user, offline=True)


class TestRestrictOfflineAccess:
    def test_enforcement_detection(self):
        from keepercommander.biometric import offline
        on = {'booleans': [{'key': 'restrict_offline_access', 'value': True}]}
        off = {'booleans': [{'key': 'restrict_offline_access', 'value': False}]}
        assert offline._restricted_by_enforcement(on)
        assert not offline._restricted_by_enforcement(off)
        assert not offline._restricted_by_enforcement({})
        assert not offline._restricted_by_enforcement(None)


def test_restricted_enforcement_deletes_the_offline_vault_and_database(env):
    online, _, touch_id = env
    offline.refresh_snapshot(online, create=True)
    assert 'data' in offline._bio_slot(online).raw() and os.path.isfile(_db_path(online))

    online.enforcements = {'booleans': [{'key': 'restrict_offline_access', 'value': True}]}
    offline.refresh_snapshot(online)                      # an ordinary sync is enough
    assert not os.path.exists(_db_path(online))           # nothing is kept, not even a marker
    assert not offline.is_enabled(online)

    with pytest.raises(offline.OfflineError, match='No offline vault'):
        offline.load_offline_session(_offline_params(online), online.user)
    assert touch_id == []
    with pytest.raises(offline.OfflineError, match='restricted'):      # and enabling it says why
        offline.enable(online)
    assert not os.path.exists(_db_path(online))

    online.enforcements = {'booleans': []}      # policy lifted: the user can enable it again
    offline.refresh_snapshot(online, create=True)
    assert 'data' in offline._bio_slot(online).raw()


def test_restriction_seen_while_unlocking_offline_deletes_the_vault(env):
    online, _, _ = env
    online.enforcements = {'booleans': [{'key': 'restrict_offline_access', 'value': True}]}
    with mock.patch.object(offline, '_restricted_by_enforcement', return_value=False):
        offline.enable(online)                            # vault saved before the policy reached this device
    assert os.path.isfile(_db_path(online))
    with pytest.raises(offline.OfflineError, match='restricted'):
        offline.load_offline_session(_offline_params(online), online.user)
    assert not os.path.exists(_db_path(online))


def test_restriction_keeps_database_used_by_other_features(env):
    import sqlite3
    online, _, _ = env
    offline.enable(online)
    conn = online.get_connection()
    conn.execute('CREATE TABLE PedmCache (id INTEGER)')
    conn.execute('INSERT INTO PedmCache VALUES (1)')
    conn.commit()
    online.enforcements = {'booleans': [{'key': 'restrict_offline_access', 'value': True}]}
    offline.refresh_snapshot(online)
    tables = {x[0] for x in sqlite3.connect(_db_path(online)).execute("select name from sqlite_master where type='table'")}
    assert tables == {'PedmCache'}


def test_windows_roundtrip_uses_dpapi_and_hello(env, tmp_path):
    online, _, touch_id = env
    fake_dpapi = lambda fn, data: data[::-1]      # stands in for CryptProtectData / CryptUnprotectData
    with mock.patch.object(offline.platform, 'system', return_value='Windows'), \
            mock.patch.object(offline, '_dpapi', side_effect=fake_dpapi):
        offline.refresh_snapshot(online, create=True)
        doc = offline._bio_slot(online).raw()
        assert doc['platform'] == 'windows' and 'wrapped_key' in doc and 'credential_id' not in doc

        offline.refresh_snapshot(online, create=True)          # second sync reuses the sealed secret
        assert offline._bio_slot(online).raw()['wrapped_key'] == doc['wrapped_key']

        restored = _offline_params(online)
        offline.load_offline_session(restored, online.user)
        assert restored.offline and _records(restored) == _records(online)
        assert touch_id == ['unlock the Keeper vault offline']


@pytest.fixture
def password_env(env):
    from keepercommander import utils
    online, _, touch_id = env
    store = {}
    fake_keyring = mock.Mock(get_password=lambda s, n: store.get((s, n)),
                             set_password=lambda s, n, v: store.__setitem__((s, n), v))
    online._offline_password_blob = utils.create_encryption_params('correct horse', os.urandom(16), 100000,
                                                                   online.data_key)
    with mock.patch.dict('sys.modules', {'keyring': fake_keyring}), \
            mock.patch.object(offline, '_biometric_is_set', return_value=False):
        yield online, store, touch_id


def test_password_offline_roundtrip(password_env):
    online, store, touch_id = password_env
    offline.refresh_snapshot(online, create=True)
    doc = offline._pw_slot(online).raw()
    assert doc['method'] == 'password' and 'params' in doc and 'data' in doc
    assert 'correct horse' not in json.dumps(doc) and len(store) == 1

    online._offline_password_blob = None            # a later biometric-login sync keeps the stored wrap
    offline.refresh_snapshot(online, create=True)
    assert offline._pw_slot(online).raw()['params'] == doc['params']

    restored = _offline_params(online)
    with mock.patch.object(offline.getpass, 'getpass', side_effect=['wrong', 'correct horse']):
        offline.load_offline_session(restored, online.user)
    assert restored.offline and _records(restored) == _records(online)
    assert touch_id == []


def test_password_offline_rejects_bad_password_and_missing_device_secret(password_env):
    online, store, _ = password_env
    offline.refresh_snapshot(online, create=True)
    with mock.patch.object(offline.getpass, 'getpass', return_value='nope'):
        with pytest.raises(offline.OfflineError, match='Too many'):
            offline.load_offline_session(_offline_params(online), online.user)
    store.clear()                                   # file copied to another device
    with mock.patch.object(offline.getpass, 'getpass', return_value='correct horse'):
        with pytest.raises(offline.OfflineError, match='device key'):
            offline.load_offline_session(_offline_params(online), online.user)


def test_password_offline_expires_and_respects_restriction(password_env):
    online, _, _ = password_env
    offline.refresh_snapshot(online, create=True)
    with mock.patch.object(offline.time, 'time', return_value=offline.time.time() + 31 * 24 * 3600), \
            mock.patch.object(offline.getpass, 'getpass', return_value='correct horse'):
        with pytest.raises(offline.OfflineError, match='older than'):
            offline.load_offline_session(_offline_params(online), online.user)
    online.enforcements = {'booleans': [{'key': 'restrict_offline_access', 'value': True}]}
    offline.refresh_snapshot(online, create=True)
    assert not os.path.exists(_db_path(online))
    with pytest.raises(offline.OfflineError, match='No master-password offline vault'):
        offline.load_offline_session(_offline_params(online), online.user)
    online.enforcements = {'booleans': []}
    offline.refresh_snapshot(online, create=True)                # lifted: can be enabled again
    assert 'data' in offline._pw_slot(online).raw()


def test_biometric_registered_without_local_copy_falls_back_to_password(password_env):
    online, _, touch_id = password_env
    offline.refresh_snapshot(online, create=True)                # only the master-password copy exists
    restored = _offline_params(online)
    with mock.patch.object(offline, '_biometric_is_set', return_value=True), \
            mock.patch.object(offline.getpass, 'getpass', return_value='correct horse'):
        offline.load_offline_session(restored, online.user)
    assert restored.offline and touch_id == []


# --- SQLite vault tables ---------------------------------------------------------------------------------------

def _db_path(params):
    return os.path.join(os.path.dirname(params.config_filename), 'keeper_commander_db.sqlite')


def _db_rows(params, table):
    """Row count; 0 when the database or the table is gone."""
    import sqlite3
    if not os.path.isfile(_db_path(params)):
        return 0
    try:
        return sqlite3.connect(_db_path(params)).execute('select count(*) from {0}'.format(table)).fetchone()[0]
    except sqlite3.OperationalError:
        return 0


def test_sync_stores_vault_in_sqlite_tables(env):
    online, _, _ = env
    _create(online)
    assert _db_rows(online, 'StorageRecord') == len(online.record_cache)
    assert _db_rows(online, 'StorageSharedFolder') == len(online.shared_folder_cache)
    db = open(os.path.join(os.path.dirname(online.config_filename), 'keeper_commander_db.sqlite'), 'rb').read()
    for rec in online.record_cache.values():
        assert rec['record_key_unencrypted'] not in db and rec['data_unencrypted'] not in db


def test_key_file_holds_no_vault_data(env):
    online, _, _ = env
    _create(online)
    doc = offline._bio_slot(online).raw()
    key = offline._load_passkey_key(doc['credential_id'], doc['rp_id'])
    payload = json.loads(crypto.decrypt_aes_v2(offline.base64.b64decode(doc['data']), key))
    assert 'record_cache' not in payload['state'] and 'shared_folder_cache' not in payload['state']
    assert 'data_key' in payload['state'] and 'client_key' in payload['state']


def test_offline_login_without_database_rows_fails_clearly(env):
    online, _, _ = env
    _create(online)
    offline._delete_vault(online)
    with pytest.raises(offline.OfflineError, match='database'):
        offline.load_offline_session(_offline_params(online), online.user)


def test_restriction_and_delete_remove_database_rows(env):
    online, _, _ = env
    _create(online)
    assert _db_rows(online, 'StorageRecord')
    offline.delete_snapshot(online, include_password=True)
    assert _db_rows(online, 'StorageRecord') == 0
    _create(online)
    online.enforcements = {'booleans': [{'key': 'restrict_offline_access', 'value': True}]}
    offline.refresh_snapshot(online, create=True)
    assert _db_rows(online, 'StorageRecord') == 0


# --- opt-in: this-device offline enable / disable ---------------------------------------------------------------

def test_sync_alone_does_not_create_offline_vault(env):
    online, _, _ = env
    offline.refresh_snapshot(online)
    assert not offline.is_enabled(online)
    assert not offline._bio_slot(online).exists()
    assert not os.path.exists(os.path.join(os.path.dirname(online.config_filename), 'keeper_commander_db.sqlite'))


def test_enable_creates_and_sync_then_refreshes(env):
    online, _, _ = env
    assert offline.enable(online) == ['biometric']
    assert offline.is_enabled(online) and _db_rows(online, 'StorageRecord') == len(online.record_cache)
    online.record_cache.pop(next(iter(online.record_cache)))
    offline.refresh_snapshot(online)                    # a normal sync keeps the enabled copy current
    assert _db_rows(online, 'StorageRecord') == len(online.record_cache)


def test_disable_removes_everything(env):
    online, _, _ = env
    offline.enable(online)
    assert os.path.isfile(_db_path(online))
    offline.disable(online)
    assert not offline.is_enabled(online) and not offline._bio_slot(online).exists()
    assert not os.path.exists(_db_path(online))         # the SQLite database goes with it
    assert os.listdir(os.path.dirname(online.config_filename)) == []
    offline.refresh_snapshot(online)                    # and a later sync does not bring it back
    assert not offline.is_enabled(online) and not os.path.exists(_db_path(online))
    offline.enable(online)                              # can be enabled again afterwards
    assert offline.is_enabled(online) and _db_rows(online, 'StorageRecord') == len(online.record_cache)


def test_disable_keeps_database_used_by_other_features(env):
    import sqlite3
    online, _, _ = env
    offline.enable(online)
    conn = online.get_connection()
    conn.execute('CREATE TABLE PedmCache (id INTEGER)')
    conn.execute('INSERT INTO PedmCache VALUES (1)')
    conn.commit()
    offline.disable(online)
    assert os.path.exists(_db_path(online))
    tables = {x[0] for x in sqlite3.connect(_db_path(online)).execute("select name from sqlite_master where type='table'")}
    assert tables == {'PedmCache'}                      # only the offline vault tables were removed


def test_disable_keeps_other_accounts_offline_vault(env):
    online, _, _ = env
    offline.enable(online)
    other = get_synced_params()                         # another account's offline vault in the same database
    other.config_filename = online.config_filename
    other.account_uid_bytes = os.urandom(16)
    other.client_key = os.urandom(32)
    from keepercommander.storage import vault_cache
    vault_cache.save_vault(other, other.get_connection)
    offline.disable(online)
    assert os.path.exists(_db_path(online))
    assert not offline.is_enabled(online) and _db_rows(online, 'StorageRecord') == len(other.record_cache)


def test_biometric_registered_after_password_enable_is_used_instead(password_env):
    online, _, touch_id = password_env
    assert offline.enable(online) == ['master password']
    assert not offline._bio_slot(online).exists()
    with mock.patch.object(offline, '_biometric_is_set', return_value=True):
        offline.refresh_snapshot(online)                # next sync after the biometric registration
        assert offline._bio_slot(online).exists() and offline._pw_slot(online).exists()
        restored = _offline_params(online)
        with mock.patch.object(offline.getpass, 'getpass', side_effect=AssertionError('no password prompt')):
            offline.load_offline_session(restored, online.user)
    assert restored.offline and touch_id, 'unlocked with Touch ID, not the master password'
    assert restored.record_cache.keys() == online.record_cache.keys()


def test_biometric_is_not_added_while_offline_vault_is_disabled(env):
    online, _, _ = env
    offline.refresh_snapshot(online)
    assert not offline.is_enabled(online) and not os.path.exists(_db_path(online))


def test_register_command_upgrades_enabled_offline_vault(password_env, capsys):
    from keepercommander.biometric.commands.register import BiometricRegisterCommand
    online, _, _ = password_env
    offline.enable(online)
    with mock.patch.object(offline, '_biometric_is_set', return_value=True):
        BiometricRegisterCommand._upgrade_offline_vault(online)
    assert offline._bio_slot(online).exists()
    assert 'unlocks with biometric' in capsys.readouterr().out


def test_register_command_leaves_disabled_offline_vault_alone(env):
    from keepercommander.biometric.commands.register import BiometricRegisterCommand
    online, _, _ = env
    BiometricRegisterCommand._upgrade_offline_vault(online)
    assert not os.path.exists(_db_path(online))


def test_enable_without_unlock_method_explains(env):
    online, _, _ = env
    with mock.patch.object(offline, '_biometric_is_set', return_value=False):
        with pytest.raises(offline.OfflineError, match='no way to unlock'):
            offline.enable(online)
    assert not offline.is_enabled(online)
    assert not os.path.exists(os.path.join(os.path.dirname(online.config_filename), 'keeper_commander_db.sqlite'))


def test_enable_requires_online_session_and_policy(env):
    online, _, _ = env
    online.offline = True
    with pytest.raises(offline.OfflineError, match='online'):
        offline.enable(online)
    online.offline = False
    online.enforcements = {'booleans': [{'key': 'restrict_offline_access', 'value': True}]}
    with pytest.raises(offline.OfflineError, match='restricted'):
        offline.enable(online)
    assert not offline.is_enabled(online)


def test_this_device_offline_command(env):
    from keepercommander.commands.utils import ThisDeviceCommand
    online, _, _ = env
    cmd = ThisDeviceCommand()
    with pytest.raises(CommandError, match='Usage'):
        cmd.execute(online, ops=['offline', 'bogus'])
    cmd.execute(online, ops=['offline', 'enable'])
    assert offline.is_enabled(online) and ThisDeviceCommand.offline_vault_enabled(online)
    cmd.execute(online, ops=['offline', 'status'])
    cmd.execute(online, ops=['offline', 'disable'])
    assert not ThisDeviceCommand.offline_vault_enabled(online)


# --- one-shot commands: keeper ls --offline ----------------------------------------------------------------------

def _run_one_shot(online, command, capsys, logs=None):
    from keepercommander import cli
    p = _offline_params(online)
    p.user = online.user
    p.batch_mode = True
    p._offline_requested = True
    cli.do_command(p, command)
    return p, capsys.readouterr()


def test_one_shot_command_runs_on_offline_vault_and_prints_only_its_output(env, capsys, caplog):
    online, _, touch_id = env
    offline.enable(online)
    capsys.readouterr()
    expected = [online.folder_cache[x].name for x in online.folder_cache if x]
    p, out = _run_one_shot(online, 'ls', capsys)
    assert p.offline and touch_id, 'unlocked the offline vault with Touch ID'
    for name in expected:
        assert name in out.out
    assert 'Offline mode' not in out.out + out.err + caplog.text      # the notice stays off the console
    assert out.err == ''


def test_one_shot_without_offline_vault_fails_with_hint(env, capsys):
    online, _, _ = env
    with pytest.raises(CommandError, match='this-device offline enable'):
        _run_one_shot(online, 'ls', capsys)


def test_one_shot_network_command_is_refused(env, capsys):
    online, _, _ = env
    offline.enable(online)
    with pytest.raises(KeeperApiError, match='Offline mode'):
        _run_one_shot(online, 'sync-down', capsys)


# --- the offline vault follows the login method (biometric <-> master password) ---------------------------------

@pytest.fixture
def keyring_store():
    store = {}
    fake_keyring = mock.Mock(get_password=lambda s, n: store.get((s, n)),
                             set_password=lambda s, n, v: store.__setitem__((s, n), v),
                             delete_password=lambda s, n: store.pop((s, n), None))
    with mock.patch.dict('sys.modules', {'keyring': fake_keyring}):
        yield store


def _password_login(online):
    from keepercommander import utils
    online._offline_password_blob = utils.create_encryption_params('correct horse', os.urandom(16), 100000,
                                                                   online.data_key)


def test_unregister_biometric_then_master_password_login_keeps_offline_vault(env, keyring_store):
    online, _, touch_id = env
    assert offline.enable(online) == ['biometric']              # enabled while logged in with biometric
    rows = _db_rows(online, 'StorageRecord')

    with mock.patch.object(offline, '_biometric_is_set', return_value=False):
        assert offline.on_biometric_removed(online) is True    # `biometric unregister`
        assert offline.is_enabled(online) and not offline._bio_slot(online).exists()
        assert _db_rows(online, 'StorageRecord') == rows and os.path.exists(_db_path(online))   # nothing deleted
        with pytest.raises(offline.OfflineError, match='no unlock method'):
            offline.load_offline_session(_offline_params(online), online.user)

        _password_login(online)                                 # next shell login: master password
        offline.refresh_snapshot(online)                        # ... and its sync
        assert offline._pw_slot(online).exists()
        restored = _offline_params(online)
        with mock.patch.object(offline.getpass, 'getpass', return_value='correct horse'):
            offline.load_offline_session(restored, online.user)
    assert restored.offline and touch_id == []                  # unlocked with the master password
    assert restored.record_cache.keys() == online.record_cache.keys()


def test_sync_drops_biometric_record_once_biometric_is_removed(env):
    online, _, _ = env
    offline.enable(online)
    with mock.patch.object(offline, '_biometric_is_set', return_value=False):
        offline.refresh_snapshot(online)
    assert not offline._bio_slot(online).exists() and offline.is_enabled(online)


def test_master_password_login_adds_unlock_for_enabled_vault_automatically(env, keyring_store):
    online, _, _ = env
    offline.enable(online)                                       # biometric only
    _password_login(online)
    offline.refresh_snapshot(online)
    assert offline._bio_slot(online).exists() and offline._pw_slot(online).exists()


def test_vault_enabled_before_the_marker_existed_keeps_working(env):
    online, _, _ = env
    offline.enable(online)
    offline._enabled_slot(online).remove()                       # as created by the previous version
    assert offline.is_enabled(online)
    offline.refresh_snapshot(online)
    assert offline._enabled_slot(online).exists()


def test_disable_removes_the_enabled_marker_and_database(env, keyring_store):
    online, _, _ = env
    offline.enable(online)
    with mock.patch.object(offline, '_biometric_is_set', return_value=False):
        offline.on_biometric_removed(online)                     # enabled, no unlock record
    offline.disable(online)
    assert not offline.is_enabled(online) and not os.path.exists(_db_path(online))


def test_restriction_clears_the_enabled_marker(env):
    online, _, _ = env
    offline.enable(online)
    online.enforcements = {'booleans': [{'key': 'restrict_offline_access', 'value': True}]}
    offline.refresh_snapshot(online)
    assert not offline.is_enabled(online) and not offline._enabled_slot(online).exists()


def test_unregister_in_biometric_session_makes_master_password_unlock_immediately(env, keyring_store):
    online, _, touch_id = env
    offline.enable(online)                                       # logged in with biometric: no password blob
    assert not hasattr(online, '_offline_password_blob') or not online._offline_password_blob
    with mock.patch.object(offline, '_biometric_is_set', return_value=False), \
            mock.patch.object(offline.sys.stdin, 'isatty', return_value=True), \
            mock.patch.object(offline.getpass, 'getpass', return_value='correct horse'):
        assert offline.on_biometric_removed(online) is True      # `biometric unregister` asks for the password
        assert offline._pw_slot(online).is_usable() and not offline._bio_slot(online).exists()
        restored = _offline_params(online)
        offline.load_offline_session(restored, online.user)      # `keeper shell --offline`, no password login
    assert restored.offline and touch_id == []
    assert restored.record_cache.keys() == online.record_cache.keys()


def test_unregister_with_mismatching_passwords_keeps_vault_without_password_unlock(env, keyring_store):
    online, _, _ = env
    offline.enable(online)
    answers = iter(['one', 'two'])
    with mock.patch.object(offline, '_biometric_is_set', return_value=False), \
            mock.patch.object(offline.sys.stdin, 'isatty', return_value=True), \
            mock.patch.object(offline.getpass, 'getpass', side_effect=lambda *_: next(answers)):
        assert offline.on_biometric_removed(online) is True
    assert offline.is_enabled(online) and not offline._pw_slot(online).is_usable()


def test_sso_master_password_login_can_enable_and_unlock_offline_vault(env, keyring_store):
    from keepercommander import crypto
    online, _, touch_id = env
    salt, iterations = os.urandom(16), 100000
    key = crypto.derive_keyhash_v2('data_key', 'sso master', salt, iterations)
    online._offline_password_blob = crypto.encrypt_aes_v2(online.data_key, key)   # BY_ALTERNATE data key
    online._offline_password_kdf = (salt, iterations)
    with mock.patch.object(offline, '_biometric_is_set', return_value=False):
        assert offline.enable(online) == ['master password']
        restored = _offline_params(online)
        with mock.patch.object(offline.getpass, 'getpass', side_effect=['wrong', 'sso master']):
            offline.load_offline_session(restored, online.user)
    assert restored.offline and touch_id == []
    assert restored.record_cache.keys() == online.record_cache.keys()


def test_enable_for_sso_login_asks_for_alternate_master_password(env):
    online, _, _ = env
    online.sso_login_info = {'is_cloud': False}
    with mock.patch.object(offline, '_biometric_is_set', return_value=False):
        with pytest.raises(offline.OfflineError, match='alternate'):
            offline.enable(online)
