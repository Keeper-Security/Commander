"""Tests for `ssh <pamMachine>` via an active local PAM tunnel endpoint."""

import unittest
from unittest import mock

from keepercommander.commands import connect
from keepercommander.commands.connect import ConnectSshCommand
from keepercommander.vault import TypedRecord, TypedField

MACHINE_UID = 'ecmeETUyUaOjKwddy_jzEw'


def _machine(proxy_ssh=False):
    rec = TypedRecord()
    rec.record_uid = MACHINE_UID
    rec.type_name = 'pamMachine'
    rec.title = 'SSH Machine'
    settings = {'connection': {'protocol': 'ssh'}, 'portForward': {'allowKeeperSSHProxy': proxy_ssh}}
    rec.fields.append(TypedField.new_field('pamSettings', settings))
    return rec


def _run(record, tunnels, users, **kwargs):
    cmd = ConnectSshCommand()
    with mock.patch.object(ConnectSshCommand, 'find_active_pam_tunnels', return_value=tunnels), \
            mock.patch.object(ConnectSshCommand, 'resolve_pam_launch_users', return_value=users), \
            mock.patch.object(ConnectSshCommand, 'get_extra_options', return_value=''), \
            mock.patch.object(connect.BaseConnectCommand, 'execute_shell') as shell, \
            mock.patch.object(connect.logging, 'warning') as warn:
        cmd.execute_pam_machine(mock.Mock(), record, **kwargs)
    return cmd, shell, warn


class TestSshPamMachine(unittest.TestCase):
    def test_active_tunnel_and_single_launch_user(self):
        cmd, shell, warn = _run(_machine(), [('127.0.0.1', 49152)], ['root'])
        shell.assert_called_once()
        self.assertEqual(cmd.command, 'ssh root@127.0.0.1 -p 49152')
        warn.assert_not_called()

    def test_explicit_user_wins(self):
        cmd, shell, _ = _run(_machine(), [('127.0.0.1', 49152)], ['root', 'admin'], user='bob')
        shell.assert_called_once()
        self.assertEqual(cmd.command, 'ssh bob@127.0.0.1 -p 49152')

    def test_remote_command_is_appended(self):
        cmd, _, _ = _run(_machine(), [('127.0.0.1', 49152)], ['root'], command=['uname', '-a'])
        self.assertEqual(cmd.command, 'ssh root@127.0.0.1 -p 49152 -- uname -a')

    def test_no_active_tunnel(self):
        _, shell, warn = _run(_machine(), [], ['root'])
        shell.assert_not_called()
        self.assertIn('pam tunnel start', warn.call_args[0][0])

    def test_no_tunnel_offers_direct_only_when_record_supports_it(self):
        _, _, warn = _run(_machine(), [], ['root'])
        self.assertNotIn('--direct', warn.call_args[0][0])
        rec = _machine()
        rec.fields.append(TypedField.new_field('login', 'root'))
        rec.fields.append(TypedField.new_field('pamHostname', {'hostName': 'srv.example.com', 'port': '22'}))
        _, shell, warn = _run(rec, [], [])
        shell.assert_not_called()
        self.assertIn('pam tunnel start', warn.call_args[0][0])
        self.assertIn('ssh --direct', warn.call_args[0][0])

    def test_record_login_is_fallback_username(self):
        rec = _machine()
        rec.fields.append(TypedField.new_field('login', 'recuser'))
        cmd, shell, _ = _run(rec, [('127.0.0.1', 49152)], [])
        shell.assert_called_once()
        self.assertEqual(cmd.command, 'ssh recuser@127.0.0.1 -p 49152')

    def test_multiple_tunnels_are_ambiguous(self):
        _, shell, warn = _run(_machine(), [('127.0.0.1', 49152), ('127.0.0.1', 49153)], ['root'])
        shell.assert_not_called()
        warn.assert_called_once()

    def test_missing_username(self):
        _, shell, warn = _run(_machine(), [('127.0.0.1', 49152)], [])
        shell.assert_not_called()
        self.assertIn('--user', warn.call_args[0][0])

    def test_ambiguous_username(self):
        _, shell, warn = _run(_machine(), [('127.0.0.1', 49152)], ['root', 'admin'])
        shell.assert_not_called()
        self.assertIn('--user', warn.call_args[0][0])

    def test_keeper_ssh_proxy_needs_no_username(self):
        cmd, shell, _ = _run(_machine(proxy_ssh=True), [('127.0.0.1', 49152)], [])
        shell.assert_called_once()
        self.assertEqual(cmd.command, 'ssh 127.0.0.1 -p 49152')

    def test_no_secret_material_is_loaded(self):
        with mock.patch.object(connect, 'try_extract_private_key') as extract, \
                mock.patch.object(connect, 'add_ssh_key') as add_key:
            _run(_machine(), [('127.0.0.1', 49152)], ['root'])
        extract.assert_not_called()
        add_key.assert_not_called()


class TestFindActivePamTunnels(unittest.TestCase):
    def test_registry_entries_are_matched_by_record(self):
        entries = [
            {'record_uid': MACHINE_UID, 'host': '0.0.0.0', 'port': 49152},
            {'record_uid': MACHINE_UID, 'host': '127.0.0.1', 'port': '49152'},
            {'record_uid': 'other', 'host': '127.0.0.1', 'port': 50000},
        ]
        with mock.patch('keepercommander.commands.tunnel_registry.list_registered_tunnels', return_value=entries), \
                mock.patch('keepercommander.commands.tunnel.port_forward.tunnel_helpers.get_all_tunnel_sessions',
                           return_value={}), \
                mock.patch('keepercommander.commands.tunnel.port_forward.tunnel_helpers.get_or_create_tube_registry',
                           return_value=None):
            result = ConnectSshCommand.find_active_pam_tunnels(mock.Mock(), MACHINE_UID)
        self.assertEqual(result, [('127.0.0.1', 49152)])

    def test_stale_in_process_session_is_ignored(self):
        session = mock.Mock(record_uid=MACHINE_UID, host='127.0.0.1', port=49152)
        registry = mock.Mock()
        registry.has_active_tubes.return_value = False
        with mock.patch('keepercommander.commands.tunnel_registry.list_registered_tunnels', return_value=[]), \
                mock.patch('keepercommander.commands.tunnel.port_forward.tunnel_helpers.get_all_tunnel_sessions',
                           return_value={'tube1': session}), \
                mock.patch('keepercommander.commands.tunnel.port_forward.tunnel_helpers.get_or_create_tube_registry',
                           return_value=registry):
            result = ConnectSshCommand.find_active_pam_tunnels(mock.Mock(), MACHINE_UID)
        self.assertEqual(result, [])


class TestSshExecuteRouting(unittest.TestCase):
    def _execute(self, record, **kwargs):
        cmd = self.cmd = ConnectSshCommand()
        params = mock.Mock()
        params.record_cache = {record.record_uid: {}}
        with mock.patch.object(connect.KeeperRecord, 'load', return_value=record), \
                mock.patch.object(ConnectSshCommand, 'execute_pam_machine') as pam, \
                mock.patch.object(connect.BaseConnectCommand, 'execute_shell') as shell, \
                mock.patch.object(connect, 'try_extract_private_key', return_value=None):
            cmd.execute(params, record=record.record_uid, **kwargs)
        return pam, shell

    def test_pam_machine_is_routed(self):
        pam, shell = self._execute(_machine())
        pam.assert_called_once()
        shell.assert_not_called()

    def _legacy_machine(self):
        rec = _machine()
        rec.fields.append(TypedField.new_field('login', 'root'))
        rec.fields.append(TypedField.new_field('pamHostname', {'hostName': 'srv.example.com', 'port': '22'}))
        return rec

    def test_pam_machine_with_login_and_host_still_uses_tunnel_path(self):
        pam, shell = self._execute(self._legacy_machine())
        pam.assert_called_once()
        shell.assert_not_called()

    def test_direct_flag_forces_generic_path(self):
        pam, shell = self._execute(self._legacy_machine(), direct=True)
        pam.assert_not_called()
        shell.assert_called_once()

    def test_destination_keeps_generic_path(self):
        pam, shell = self._execute(_machine(), destination='root@10.0.0.1:22')
        pam.assert_not_called()
        shell.assert_called_once()

    def _assert_generic(self, type_name, uid):
        rec = TypedRecord()
        rec.record_uid = uid
        rec.type_name = type_name
        rec.title = type_name
        rec.fields.append(TypedField.new_field('login', 'root'))
        rec.fields.append(TypedField.new_field('host', {'hostName': 'example.com', 'port': '22'}))
        pam, shell = self._execute(rec)
        pam.assert_not_called()
        shell.assert_called_once()
        self.assertEqual(self.cmd.command, 'ssh root@example.com -p 22')

    def test_server_credentials_unchanged(self):
        self._assert_generic('serverCredentials', 'srv1')

    def test_ssh_keys_unchanged(self):
        self._assert_generic('sshKeys', 'key1')

    def test_pam_user_unchanged(self):
        self._assert_generic('pamUser', 'usr1')


if __name__ == '__main__':
    unittest.main()
