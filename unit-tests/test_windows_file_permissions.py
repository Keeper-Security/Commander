import json
import os
import stat
import tempfile
from unittest import TestCase, mock, skipIf

from keepercommander import utils
from keepercommander.config_storage import loader
from keepercommander.params import KeeperParams


class TestWindowsIcaclsPrincipal(TestCase):
    def test_userdomain_and_username(self):
        with mock.patch.dict(os.environ, {'USERNAME': 'ivan', 'USERDOMAIN': 'IVAN'}, clear=False):
            self.assertEqual(utils._windows_icacls_principal(), 'IVAN\\ivan')

    def test_domain_user(self):
        with mock.patch.dict(os.environ, {'USERNAME': 'jdoe', 'USERDOMAIN': 'CORP'}, clear=False):
            self.assertEqual(utils._windows_icacls_principal(), 'CORP\\jdoe')

    def test_falls_back_to_computername(self):
        env = os.environ.copy()
        env.pop('USERDOMAIN', None)
        with mock.patch.dict(os.environ, env, clear=True):
            os.environ['USERNAME'] = 'bob'
            os.environ['COMPUTERNAME'] = 'MYPC'
            self.assertEqual(utils._windows_icacls_principal(), 'MYPC\\bob')

    def test_already_qualified_username(self):
        with mock.patch.dict(os.environ, {'USERNAME': 'CORP\\jdoe', 'USERDOMAIN': 'CORP'}, clear=False):
            self.assertEqual(utils._windows_icacls_principal(), 'CORP\\jdoe')

    def test_falls_back_to_getlogin(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with mock.patch('os.getlogin', return_value='localuser'):
                with mock.patch.dict(os.environ, {'COMPUTERNAME': 'MYPC'}, clear=False):
                    self.assertEqual(utils._windows_icacls_principal(), 'MYPC\\localuser')


class TestSetFilePermissionsWindows(TestCase):
    def _grant_principal(self, mock_run):
        for call in mock_run.call_args_list:
            args = call.args[0]
            if '/grant' in args:
                return args[args.index('/grant') + 1]
        self.fail('icacls /grant was not called')

    @mock.patch('subprocess.run')
    @mock.patch('platform.system', return_value='Windows')
    @mock.patch('os.path.islink', return_value=False)
    def test_grant_uses_qualified_principal_when_names_collide(self, _islink, _system, mock_run):
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            path = os.path.realpath(tmp.name)
        try:
            with mock.patch.dict(os.environ, {'USERNAME': 'ivan', 'USERDOMAIN': 'IVAN'}, clear=False):
                utils.set_file_permissions(path)
            self.assertEqual(self._grant_principal(mock_run), 'IVAN\\ivan:RW')
        finally:
            os.unlink(path)

    @mock.patch('subprocess.run')
    @mock.patch('platform.system', return_value='Windows')
    @mock.patch('os.path.islink', return_value=False)
    def test_grant_uses_domain_principal(self, _islink, _system, mock_run):
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            path = os.path.realpath(tmp.name)
        try:
            with mock.patch.dict(os.environ, {'USERNAME': 'jdoe', 'USERDOMAIN': 'CORP'}, clear=False):
                utils.set_file_permissions(path)
            self.assertEqual(self._grant_principal(mock_run), 'CORP\\jdoe:RW')
        finally:
            os.unlink(path)


@skipIf(os.name == 'nt', 'POSIX mode bits are not applicable on Windows')
class TestConfigStorageWritePermissions(TestCase):
    """Credentials must only reach disk after the config file has secure permissions."""

    def _params(self, filename):
        params = KeeperParams(
            config_filename=filename,
            config={loader.CONFIG_STORAGE_URL: 'file'},
        )
        params.device_token = 'secret-device-token'
        params.device_private_key = 'secret-private-key'
        return params

    def _assert_permissions_restricted_when_dump_starts(self, params):
        real_dump = json.dump
        observed_modes = []

        def check_mode_then_dump(data, stream, **kwargs):
            observed_modes.append(stat.S_IMODE(os.fstat(stream.fileno()).st_mode))
            real_dump(data, stream, **kwargs)

        with mock.patch.object(loader.json, 'dump', side_effect=check_mode_then_dump):
            loader.store_config_properties(params)

        self.assertEqual(observed_modes, [0o600])
        self.assertEqual(stat.S_IMODE(os.stat(params.config_filename).st_mode), 0o600)

    def test_new_file_is_private_before_credentials_are_serialized(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            filename = os.path.join(temp_dir, 'config.json')
            params = self._params(filename)
            old_umask = os.umask(0)
            try:
                self._assert_permissions_restricted_when_dump_starts(params)
            finally:
                os.umask(old_umask)

            with open(filename, encoding='utf-8') as config_file:
                saved = json.load(config_file)
            self.assertEqual(saved['device_token'], 'secret-device-token')
            self.assertEqual(saved['private_key'], 'secret-private-key')

    def test_existing_permissive_file_is_restricted_before_rewrite(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            filename = os.path.join(temp_dir, 'config.json')
            with open(filename, 'w', encoding='utf-8') as config_file:
                config_file.write('{"old": "value"}')
            os.chmod(filename, 0o644)

            self._assert_permissions_restricted_when_dump_starts(self._params(filename))

    def test_permission_failure_does_not_truncate_or_write_secrets(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            filename = os.path.join(temp_dir, 'config.json')
            old_contents = '{"old": "value"}'
            with open(filename, 'w', encoding='utf-8') as config_file:
                config_file.write(old_contents)
            os.chmod(filename, 0o644)

            with mock.patch.object(loader.os, 'fchmod', side_effect=OSError('chmod failed')), \
                    mock.patch.object(loader.json, 'dump') as dump:
                loader.store_config_properties(self._params(filename))

            dump.assert_not_called()
            with open(filename, encoding='utf-8') as config_file:
                self.assertEqual(config_file.read(), old_contents)
            self.assertEqual(stat.S_IMODE(os.stat(filename).st_mode), 0o644)

    def test_symlink_config_is_not_written_in_plaintext_mode(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            target = os.path.join(temp_dir, 'target.json')
            filename = os.path.join(temp_dir, 'config.json')
            original = '{"old": "value"}'
            with open(target, 'w', encoding='utf-8') as config_file:
                config_file.write(original)
            os.symlink(target, filename)

            with mock.patch.object(loader.json, 'dump') as dump:
                loader.store_config_properties(self._params(filename))

            dump.assert_not_called()
            with open(target, encoding='utf-8') as config_file:
                self.assertEqual(config_file.read(), original)
