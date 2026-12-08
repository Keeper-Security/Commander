"""
Unit tests for the legacy KRouter `/api/user/get_leafs` lookup when there is no
record UID to look up.

`pam tunnel edit` and `pam connection edit` on a resource that is not linked to a
PAM Configuration yet used to build a TunnelDAG for the (missing) existing
configuration. Its constructor resolved the configuration of a `None` record and
POSTed `{"vertex": null, "graphId": 0}`, which KRouter rejects with HTTP 400.
"""

import unittest
from unittest import mock

skip_tests = False
skip_reason = ""
try:
    from keepercommander.commands.pam import router_helper
    from keepercommander.commands.tunnel.port_forward import tunnel_helpers
    from keepercommander.commands.tunnel_and_connections import PAMConnectionEditCommand, PAMTunnelEditCommand
    from keepercommander import vault
except ImportError as e:
    skip_tests = True
    skip_reason = f"Cannot import PAM command modules: {e}"

RECORD_UID = 'AAAAAAAAAAAAAAAAAAAAAA'
CONFIG_UID = 'AQEBAQEBAQEBAQEBAQEBAQ'
OTHER_CONFIG_UID = 'AgICAgICAgICAgICAgICAg'
TCM = 'keepercommander.commands.tunnel_and_connections'


@unittest.skipIf(skip_tests, skip_reason)
class TestGetDagLeafsEmptyRecordUid(unittest.TestCase):
    def setUp(self):
        self.params = mock.MagicMock()

    def test_no_request_for_empty_record_uid(self):
        for record_uid in (None, ''):
            with self.subTest(record_uid=record_uid), \
                    mock.patch.object(router_helper.requests, 'request') as rq:
                self.assertIsNone(router_helper.get_dag_leafs(self.params, b'st', b'tk', record_uid))
                rq.assert_not_called()

    def test_request_body_carries_record_uid(self):
        with mock.patch.object(router_helper, 'get_router_url', return_value='https://connect.example'), \
                mock.patch.object(router_helper.requests, 'request') as rq:
            rq.return_value = mock.Mock(status_code=200, json=mock.Mock(return_value=[]))
            router_helper.get_dag_leafs(self.params, b'st', b'tk', RECORD_UID)
        args, kwargs = rq.call_args
        self.assertEqual(args[1], 'https://connect.example/api/user/get_leafs')
        self.assertEqual(kwargs['data'], b'{"vertex": "AAAAAAAAAAAAAAAAAAAAAA", "graphId": 0}')


@unittest.skipIf(skip_tests, skip_reason)
class TestGetConfigUidEmptyRecordUid(unittest.TestCase):
    def test_returns_none_without_any_lookup(self):
        for record_uid in (None, ''):
            with self.subTest(record_uid=record_uid), \
                    mock.patch.object(tunnel_helpers, 'get_config_uid_from_local_vault') as local, \
                    mock.patch.object(tunnel_helpers, 'get_config_uid_via_pam_link') as pam_link, \
                    mock.patch.object(tunnel_helpers, 'get_dag_leafs') as leafs:
                self.assertIsNone(tunnel_helpers.get_config_uid(mock.MagicMock(), b'st', b'tk', record_uid))
                local.assert_not_called()
                pam_link.assert_not_called()
                leafs.assert_not_called()


def _pam_machine():
    record = vault.TypedRecord()
    record.record_uid = RECORD_UID
    record.type_name = 'pamMachine'
    record.title = 'host'
    record.fields.append(vault.TypedField.new_field('pamHostname', {'hostName': '10.0.0.1', 'port': '22'}))
    record.fields.append(vault.TypedField.new_field('trafficEncryptionSeed', 'c2VlZA==', ''))
    record.fields.append(vault.TypedField.new_field('pamSettings', {'connection': {'protocol': 'ssh'},
                                                                    'portForward': {}}))
    return record


def _config_record(uid):
    cfg = mock.MagicMock()
    cfg.record_uid = uid
    return cfg


@unittest.skipIf(skip_tests, skip_reason)
class TestEditCommandsBuildDagOnlyForRealConfigs(unittest.TestCase):
    """Drives execute() up to the configuration's allowed-settings check (made to
    fail so the command stops right after the DAG setup) and records every
    TunnelDAG the command constructs."""

    def _run(self, command, existing_config_uid, **kwargs):
        record = _pam_machine()
        dags = {}

        def make_dag(params, est, ett, record_uid, *args, **kw):
            dag = mock.MagicMock(name=f'TunnelDAG({record_uid})')
            dag.linking_dag.has_graph = True
            dag.check_tunneling_enabled_config.return_value = False
            dags[record_uid] = dag
            return dag

        def resolve(params, name):
            return {RECORD_UID: record, CONFIG_UID: _config_record(CONFIG_UID)}.get(name)

        with mock.patch(f'{TCM}.RecordMixin.resolve_single_record', side_effect=resolve), \
                mock.patch(f'{TCM}.get_keeper_tokens', return_value=(b'st', b'ett', b'tk')), \
                mock.patch(f'{TCM}.get_config_uid', return_value=existing_config_uid), \
                mock.patch(f'{TCM}.get_config_uid_via_pam_link', return_value=''), \
                mock.patch(f'{TCM}.update_pam_record', return_value=False), \
                mock.patch(f'{TCM}.reload_pam_record_if_nsf_updated', side_effect=lambda p, r, *a, **k: r), \
                mock.patch(f'{TCM}.sync_down_preserving_nsf_keys'), \
                mock.patch('keepercommander.commands.pam_import.record_loader.load_pam_record'), \
                mock.patch(f'{TCM}.TunnelDAG', side_effect=make_dag) as tunnel_dag, \
                mock.patch('builtins.print'):
            tunnel_dag._convert_allowed_setting.side_effect = lambda v: v
            command().execute(mock.MagicMock(), record=RECORD_UID, config=CONFIG_UID, **kwargs)
        return dags

    def _check_unlinked(self, command, **kwargs):
        dags = self._run(command, existing_config_uid=None, **kwargs)
        self.assertNotIn(None, dags, 'a TunnelDAG was built for the missing existing config')
        self.assertEqual(list(dags), [CONFIG_UID])
        dags[CONFIG_UID].link_resource_to_config.assert_called_with(RECORD_UID)

    def _check_move(self, command, **kwargs):
        dags = self._run(command, existing_config_uid=OTHER_CONFIG_UID, **kwargs)
        self.assertEqual(set(dags), {CONFIG_UID, OTHER_CONFIG_UID})
        dags[OTHER_CONFIG_UID].remove_from_dag.assert_called_once_with(RECORD_UID)
        dags[CONFIG_UID].link_resource_to_config.assert_called_with(RECORD_UID)

    def test_tunnel_edit_unlinked_record(self):
        self._check_unlinked(PAMTunnelEditCommand, enable_tunneling=True)

    def test_tunnel_edit_moves_record_between_configs(self):
        self._check_move(PAMTunnelEditCommand, enable_tunneling=True)

    def test_connection_edit_unlinked_record(self):
        self._check_unlinked(PAMConnectionEditCommand, connections='on')

    def test_connection_edit_moves_record_between_configs(self):
        self._check_move(PAMConnectionEditCommand, connections='on')


if __name__ == '__main__':
    unittest.main()
