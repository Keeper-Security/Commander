from types import SimpleNamespace
from unittest.mock import patch

from keepercommander import enforcement_refresh as er
from keepercommander.loginv3 import LoginV3API
from keepercommander.params import KeeperParams
from keepercommander.proto import AccountSummary_pb2, SyncDown_pb2


def marker(ms, role_id=1, deleted=False):
    return SimpleNamespace(roleId=role_id, changedAtMs=ms, deleted=deleted)


def make_params():
    params = KeeperParams()
    er.reset(params)
    return params


@patch('keepercommander.enforcement_refresh.random.uniform', return_value=1.0)
def test_incremental_marker_sets_pending_and_delay(_):
    params = make_params()
    params.enforcements_as_of_ms = 5000
    assert er.note_markers(params, 100, incremental=True, now=10.0)
    assert params.enforcements_pending_ms == 100
    assert params.enforcements_refresh_due == 10.0 + er.REFRESH_BASE_DELAY_SECONDS + 1.0


def test_no_markers_does_nothing():
    params = make_params()
    assert not er.note_markers(params, er.newest_marker_ms([]), incremental=True)
    assert params.enforcements_pending_ms is None


def test_role_zero_and_deleted_markers_count():
    assert er.newest_marker_ms([marker(5, role_id=0), marker(9, deleted=True)]) == 9


def test_full_sync_skips_when_not_newer():
    params = make_params()
    params.enforcements_as_of_ms = 500
    assert not er.note_markers(params, 500, incremental=False)
    assert not er.note_markers(params, 400, incremental=False)
    assert params.enforcements_pending_ms is None


def test_full_sync_fetches_when_newer_or_no_as_of():
    params = make_params()
    params.enforcements_as_of_ms = 500
    assert er.note_markers(params, 501, incremental=False, now=0)
    params = make_params()
    assert er.note_markers(params, 1, incremental=False, now=0)


def test_repeated_markers_do_not_postpone_due():
    params = make_params()
    er.note_markers(params, 10, incremental=True, now=0.0)
    due = params.enforcements_refresh_due
    er.note_markers(params, 20, incremental=True, now=1.0)
    assert params.enforcements_refresh_due == due
    assert params.enforcements_pending_ms == 20


def test_refresh_waits_until_due():
    params = make_params()
    er.note_markers(params, 10, incremental=True, now=0.0)
    with patch.object(LoginV3API, 'refreshEnforcements') as fetch:
        assert not er.refresh_if_due(params, now=0.1)
        fetch.assert_not_called()


def test_success_clears_pending_only_when_as_of_covers_marker():
    params = make_params()
    er.note_markers(params, 100, incremental=True, now=0.0)
    with patch.object(LoginV3API, 'refreshEnforcements', return_value=(True, 90)):
        er.refresh_if_due(params, now=100.0)
    assert params.enforcements_pending_ms == 100
    assert params.enforcements_refresh_attempts == 1
    with patch.object(LoginV3API, 'refreshEnforcements', return_value=(True, 100)):
        assert er.refresh_if_due(params, now=1000.0)
    assert params.enforcements_pending_ms is None
    assert params.enforcements_refresh_due is None


def test_failure_keeps_marker_and_gives_up_after_bounded_attempts():
    params = make_params()
    er.note_markers(params, 100, incremental=True, now=0.0)
    now = 0.0
    with patch.object(LoginV3API, 'refreshEnforcements', side_effect=RuntimeError('x')) as fetch:
        for _ in range(er.RETRY_MAX_ATTEMPTS):
            now += 1000.0
            er.refresh_if_due(params, now=now)
        assert fetch.call_count == er.RETRY_MAX_ATTEMPTS
    assert params.enforcements_pending_ms is None


def test_clear_session_resets_state():
    params = make_params()
    params.enforcements_as_of_ms = 7
    params.enforcements_pending_ms = 9
    params.clear_session()
    assert params.enforcements_as_of_ms is None
    assert params.enforcements_pending_ms is None


def _summary(strings, as_of):
    rs = AccountSummary_pb2.AccountSummaryElements()
    for k, v in strings.items():
        rs.Enforcements.strings.add(key=k, value=v)
    rs.Enforcements.asOfMs = as_of
    return rs


def test_refresh_replaces_map_and_does_not_merge():
    params = make_params()
    params.enforcements = {'strings': [{'key': 'old', 'value': 'x'}]}
    params.enforcements_as_of_ms = 10
    with patch.object(LoginV3API, 'accountSummary', return_value=_summary({'new': 'y'}, 20)) as rq:
        assert LoginV3API.refreshEnforcements(params) == (True, 20)
        assert rq.call_args.kwargs == {'enforcements_only': True}
    assert params.enforcements == {'strings': [{'key': 'new', 'value': 'y'}]}
    assert params.enforcements_as_of_ms == 20


def test_refresh_without_enforcements_message_is_failure():
    params = make_params()
    params.enforcements = {'strings': [{'key': 'old', 'value': 'x'}]}
    empty = AccountSummary_pb2.AccountSummaryElements()
    with patch.object(LoginV3API, 'accountSummary', return_value=empty):
        assert LoginV3API.refreshEnforcements(params) == (False, None)
    assert params.enforcements['strings'][0]['key'] == 'old'


def test_stale_response_is_not_applied():
    params = make_params()
    params.enforcements = {'strings': []}
    params.enforcements_as_of_ms = 50
    with patch.object(LoginV3API, 'accountSummary', return_value=_summary({'a': 'b'}, 40)):
        assert LoginV3API.refreshEnforcements(params) == (False, 40)
    assert params.enforcements == {'strings': []}


def test_marker_field_round_trip():
    drive = SyncDown_pb2.KeeperDriveData()
    drive.enforcementChangeMarkers.add(roleId=0, changedAtMs=5, deleted=True)
    parsed = SyncDown_pb2.KeeperDriveData.FromString(drive.SerializeToString())
    assert er.newest_marker_ms(parsed.enforcementChangeMarkers) == 5
