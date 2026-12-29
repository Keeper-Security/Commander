"""PAM profile link/unlink commands (KC-1593) and the profile reads used by configure and launch."""
import importlib
import os
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(__file__))

# Pre-warm the import chain to avoid the circular import in commands.record/ksm.utils (see test_dag_layer_b_configure_resource.py)
importlib.import_module('keepercommander.commands.pam_import.keeper_ai_settings')  # side-effect: pre-warm

from keepercommander import crypto, utils, vault  # noqa: E402
from keepercommander.commands.pam import pam_profile  # noqa: E402
from keepercommander.commands.tunnel.port_forward.TunnelGraph import TunnelDAG  # noqa: E402
from keepercommander.keeper_dag import EdgeType  # noqa: E402
from keepercommander.keeper_dag.struct.protobuf import DataStruct  # noqa: E402
from keepercommander.keeper_dag.types import RefType  # noqa: E402
from keepercommander.proto import GraphSync_pb2, pam_pb2, router_pb2  # noqa: E402

REQUESTS_TARGET = 'keepercommander.commands.pam.router_helper.requests.request'
RECORD_UID = utils.base64_url_encode(b'\x01' * 16)
PROFILE_UID = utils.base64_url_encode(b'\x09' * 16)
CONFIG_UID = utils.base64_url_encode(b'\x07' * 16)


def _mock_params():
    p = MagicMock()
    p.config = {'server': 'krouter.test'}
    p.session_token = 'BBBBBBBB'
    p.rest_context.server_key_id = 7
    os.environ['KROUTER_URL'] = 'https://krouter.test'
    os.environ['VERIFY_SSL'] = 'false'
    return p


def _router_response(payload, transmission_key):
    rs = router_pb2.RouterResponse()
    rs.responseCode = router_pb2.RRC_OK
    rs.encryptedPayload = crypto.encrypt_aes_v2(payload, transmission_key)
    rsp = MagicMock()
    rsp.status_code = 200
    rsp.headers = {}
    rsp.content = rs.SerializeToString()
    return rsp


def _bare_tdag(vertices=None):
    tdag = TunnelDAG.__new__(TunnelDAG)
    tdag.pam_profile_uid = None
    tdag.pam_profile_protocol = None
    tdag.record = SimpleNamespace(record_uid=CONFIG_UID)
    vertices = vertices or {}
    tdag.linking_dag = SimpleNamespace(has_graph=True, get_vertex=lambda uid: vertices.get(uid))
    return tdag


def test_link_pam_profile_posts_request_and_parses_results():
    from keepercommander.commands.pam.router_helper import router_link_pam_profile
    rq = pam_profile.build_link_requests([RECORD_UID], PROFILE_UID)[0]
    expected = pam_pb2.PAMProfileLinksResponse()
    expected.results.add(recordUid=utils.base64_url_decode(RECORD_UID), status=pam_pb2.PLS_OK)
    transmission_key = utils.generate_aes_key()
    with patch('keepercommander.commands.pam.router_helper.utils.generate_aes_key', return_value=transmission_key), \
            patch(REQUESTS_TARGET, return_value=_router_response(expected.SerializeToString(), transmission_key)) as mock_req:
        rs = router_link_pam_profile(_mock_params(), rq)
    url = mock_req.call_args.kwargs.get('url') or mock_req.call_args.args[1]
    assert url.endswith('/api/user/link_pam_profile')
    sent = pam_pb2.PAMProfileLinksRequest()
    sent.ParseFromString(crypto.decrypt_aes_v2(mock_req.call_args.kwargs.get('data'), transmission_key))
    assert sent.items[0].profileUid == utils.base64_url_decode(PROFILE_UID)
    assert rs.results[0].status == pam_pb2.PLS_OK


def test_link_requests_are_split_into_batches_of_100():
    uids = [utils.base64_url_encode(bytes([i % 256]) * 16) for i in range(250)]
    requests = pam_profile.build_link_requests(uids, PROFILE_UID)
    assert [len(x.items) for x in requests] == [100, 100, 50]


def test_unlink_items_have_no_profile_uid():
    rq = pam_profile.build_link_requests([RECORD_UID], None)[0]
    assert not rq.items[0].HasField('profileUid')


def test_link_clears_the_pam_settings_field_of_the_record():
    record = vault.TypedRecord()
    record.record_uid = RECORD_UID
    record.type_name = 'pamMachine'
    field = vault.TypedField.new_field('pamSettings', {'connection': {'protocol': 'ssh'}}, '')
    record.custom.append(field)
    with patch.object(pam_profile.vault.KeeperRecord, 'load', return_value=record), \
            patch.object(pam_profile, 'update_pam_record') as update:
        assert pam_profile.clear_pam_settings(MagicMock(), RECORD_UID, 'pam profile link')
    assert record.get_typed_field('pamSettings') is None
    update.assert_called_once()


def test_run_link_clears_pam_settings_only_for_linked_records():
    rs = pam_pb2.PAMProfileLinksResponse()
    rs.results.add(recordUid=utils.base64_url_decode(RECORD_UID), status=pam_pb2.PLS_OK)
    rs.results.add(recordUid=utils.base64_url_decode(PROFILE_UID), status=pam_pb2.PLS_RECORD_IS_PROFILE, message='x')
    with patch.object(pam_profile, 'router_link_pam_profile', return_value=rs), \
            patch.object(pam_profile, 'clear_pam_settings', return_value=True) as clear, \
            patch.object(pam_profile, 'record_title', return_value='t'):
        out = pam_profile.run_link(MagicMock(), [RECORD_UID, PROFILE_UID], PROFILE_UID, 'pam profile link', 'json')
    clear.assert_called_once()
    assert 'PLS_RECORD_IS_PROFILE' in out


def test_unlink_keeps_the_pam_settings_field():
    rs = pam_pb2.PAMProfileLinksResponse()
    rs.results.add(recordUid=utils.base64_url_decode(RECORD_UID), status=pam_pb2.PLS_OK)
    with patch.object(pam_profile, 'router_link_pam_profile', return_value=rs), \
            patch.object(pam_profile, 'clear_pam_settings') as clear, \
            patch.object(pam_profile, 'record_title', return_value='t'):
        pam_profile.run_link(MagicMock(), [RECORD_UID], None, 'pam profile unlink', 'json')
    clear.assert_not_called()


def test_pam_profile_ref_type_maps_to_graph_sync_value_22():
    assert RefType.find_enum('pam_profile') == RefType.PAM_PROFILE
    assert RefType.find_enum('PAM_PROFILE') == RefType.PAM_PROFILE
    assert DataStruct.REF_TO_PB_MAP[RefType.PAM_PROFILE] == GraphSync_pb2.RefType.RFT_PAM_PROFILE == 22


def test_profile_configure_request_is_marked_and_carries_the_protocol():
    tdag = _bare_tdag()
    tdag.pam_profile_uid = PROFILE_UID
    tdag.pam_profile_protocol = 'rdp'
    rq = tdag._mark_pam_profile(pam_pb2.PAMResourceConfig(), PROFILE_UID)
    assert rq.pamProfile
    assert tdag._profile_meta(PROFILE_UID, {'version': 1})['protocol'] == 'rdp'
    assert not tdag._mark_pam_profile(pam_pb2.PAMResourceConfig(), RECORD_UID).HasField('pamProfile')
    assert 'protocol' not in tdag._profile_meta(RECORD_UID, {'version': 1})


def test_first_profile_configuration_is_one_configure_resource_call():
    tdag = _bare_tdag()
    tdag.params = MagicMock()
    tdag.pam_profile_uid = PROFILE_UID
    tdag.pam_profile_protocol = 'ssh'
    tdag._sync_local_resource_meta = MagicMock()
    with patch('keepercommander.commands.pam.router_helper.router_configure_resource') as configure:
        tdag.configure_pam_profile(PROFILE_UID)
    rq = configure.call_args.args[1]
    assert rq.pamProfile
    assert rq.networkUid == utils.base64_url_decode(CONFIG_UID)
    assert b'"protocol": "ssh"' in rq.meta


def test_linked_record_reads_settings_and_protocol_from_its_profile():
    link = SimpleNamespace(edge_type=EdgeType.LINK, path='profile', active=True, head_uid=PROFILE_UID)
    record_vertex = SimpleNamespace(edges=[link], vertex_type=RefType.REC)
    profile_vertex = SimpleNamespace(edges=[], vertex_type=RefType.PAM_PROFILE)
    tdag = _bare_tdag({RECORD_UID: record_vertex, PROFILE_UID: profile_vertex})
    metas = {PROFILE_UID: {'protocol': 'ssh', 'allowedSettings': {'connections': True}}}
    tdag._local_resource_meta = lambda uid, vertex=None: metas.get(uid)
    assert tdag.get_profile_uid(RECORD_UID) == PROFILE_UID
    assert tdag.get_profile_protocol(RECORD_UID) == 'ssh'
    assert tdag.check_if_resource_allowed(RECORD_UID, 'connections')
    assert tdag.is_pam_profile(PROFILE_UID)
    assert not tdag.is_pam_profile(RECORD_UID)


def test_launch_takes_the_protocol_of_the_profile_for_a_linked_record():
    from keepercommander.commands.pam_launch import terminal_connection
    record = vault.TypedRecord()
    record.record_uid = RECORD_UID
    record.type_name = 'pamMachine'
    with patch.object(terminal_connection.vault.KeeperRecord, 'load', return_value=record), \
            patch.object(terminal_connection, '_profile_protocol', return_value='ssh'):
        assert terminal_connection.detect_protocol(MagicMock(), RECORD_UID) == 'ssh'


def test_tunnel_start_uses_the_profile_protocol_of_a_linked_record():
    from keepercommander.commands import tunnel_and_connections as tc
    linked = MagicMock()
    linked.get_profile_uid.return_value = PROFILE_UID
    linked.get_profile_protocol.return_value = 'RDP'
    with patch.object(tc, 'get_keeper_tokens', return_value=(b'', b'', b'')), \
            patch.object(tc, 'TunnelDAG', return_value=linked):
        assert tc._linked_profile_protocol(MagicMock(), RECORD_UID) == 'rdp'


def test_tunnel_start_keeps_the_not_configured_error_for_a_record_without_profile():
    from keepercommander.commands import tunnel_and_connections as tc
    plain = MagicMock()
    plain.get_profile_uid.return_value = None
    with patch.object(tc, 'get_keeper_tokens', return_value=(b'', b'', b'')), \
            patch.object(tc, 'TunnelDAG', return_value=plain):
        assert tc._linked_profile_protocol(MagicMock(), RECORD_UID) is None


def test_launch_skips_the_profile_lookup_for_a_record_with_its_own_pam_settings():
    from keepercommander.commands.pam_launch import terminal_connection
    record = vault.TypedRecord()
    record.record_uid = RECORD_UID
    record.type_name = 'pamMachine'
    record.custom.append(vault.TypedField.new_field('pamSettings', {'connection': {'protocol': 'rdp'}}, ''))
    with patch.object(terminal_connection.vault.KeeperRecord, 'load', return_value=record), \
            patch.object(terminal_connection, '_profile_protocol') as lookup:
        assert terminal_connection.detect_protocol(MagicMock(), RECORD_UID) == 'rdp'
    lookup.assert_not_called()
