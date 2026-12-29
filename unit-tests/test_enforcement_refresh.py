from types import SimpleNamespace
from unittest.mock import patch

from keepercommander import enforcement_refresh as er
from keepercommander.loginv3 import LoginV3API, LoginV3Flow
from keepercommander.params import KeeperParams
from keepercommander.proto import AccountSummary_pb2, SyncDown_pb2


def marker(ms, role_id=1, deleted=False):
    return SimpleNamespace(roleId=role_id, changedAtMs=ms, deleted=deleted)


def make_params():
    params = KeeperParams()
    er.reset(params)
    params.session_token = 'token'
    params.account_uid_bytes = b'0123456789abcdef'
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


def test_new_params_start_with_empty_state_without_reset():
    params = KeeperParams()
    assert params.enforcements_as_of_ms is None
    assert params.enforcements_pending_ms is None
    assert params.enforcements_refresh_due is None
    assert params.enforcements_refresh_attempts == 0


def test_clear_session_resets_all_fields():
    params = KeeperParams()
    params.enforcements_as_of_ms = 7
    params.enforcements_pending_ms = 9
    params.enforcements_refresh_due = 3.0
    params.enforcements_refresh_attempts = 2
    params.clear_session()
    assert params.enforcements_as_of_ms is None
    assert params.enforcements_pending_ms is None
    assert params.enforcements_refresh_due is None
    assert params.enforcements_refresh_attempts == 0


def test_failed_attempt_sets_later_due_time():
    params = make_params()
    params.session_token = 'token'
    er.note_markers(params, 100, incremental=True, now=0.0)
    with patch.object(LoginV3API, 'refreshEnforcements', side_effect=RuntimeError('x')) as fetch:
        er.refresh_if_due(params, now=1000.0)
        assert params.enforcements_refresh_due > 1000.0
        er.refresh_if_due(params, now=1000.0)
        assert fetch.call_count == 1


def test_no_fetch_without_session_token_and_marker_kept():
    params = make_params()
    params.session_token = None
    er.note_markers(params, 100, incremental=True, now=0.0)
    with patch.object(LoginV3API, 'refreshEnforcements') as fetch:
        assert not er.refresh_if_due(params, now=1000.0)
        fetch.assert_not_called()
    assert params.enforcements_pending_ms == 100


def test_unknown_as_of_counts_as_complete():
    params = make_params()
    params.session_token = 'token'
    er.note_markers(params, 100, incremental=True, now=0.0)
    with patch.object(LoginV3API, 'refreshEnforcements', return_value=(True, None)):
        assert er.refresh_if_due(params, now=1000.0)
    assert params.enforcements_pending_ms is None


def test_stale_response_keeps_marker_pending():
    params = make_params()
    params.session_token = 'token'
    er.note_markers(params, 100, incremental=True, now=0.0)
    with patch.object(LoginV3API, 'refreshEnforcements', return_value=(False, 40)):
        assert not er.refresh_if_due(params, now=1000.0)
    assert params.enforcements_pending_ms == 100
    assert params.enforcements_refresh_attempts == 1


def test_apply_enforcements_drops_zero_as_of_and_strips_key():
    params = make_params()
    LoginV3API.applyEnforcements(params, {'strings': [], 'as_of_ms': '5'}, None)
    assert params.enforcements == {'strings': []}
    assert params.enforcements_as_of_ms is None


def _sync_response(markers, has_more=False):
    rs = SyncDown_pb2.SyncDownResponse()
    rs.continuationToken = b'next'
    rs.hasMore = has_more
    for ms in markers:
        rs.keeperDriveData.enforcementChangeMarkers.add(roleId=1, changedAtMs=ms)
    return rs


def _run_sync(params, responses):
    from keepercommander import sync_down
    with patch('keepercommander.sync_down.api.communicate_rest', side_effect=responses), \
            patch('keepercommander.sync_down._sync_record_types'), \
            patch('keepercommander.sync_down.convert_keys.change_key_types'), \
            patch('keepercommander.sync_down.enforcement_refresh.refresh_if_due'):
        sync_down._sync_down_impl(params)


def test_sync_down_incremental_records_marker():
    params = make_params()
    params.sync_down_token = b'old'
    _run_sync(params, [_sync_response([42])])
    assert params.enforcements_pending_ms == 42


def test_sync_down_full_sync_skips_marker_not_newer_than_held():
    params = make_params()
    params.enforcements_as_of_ms = 100
    _run_sync(params, [_sync_response([100])])
    assert params.enforcements_pending_ms is None


def test_sync_down_full_sync_records_newer_marker():
    params = make_params()
    params.enforcements_as_of_ms = 100
    _run_sync(params, [_sync_response([101])])
    assert params.enforcements_pending_ms == 101


def test_sync_down_keeps_first_page_marker_when_later_page_fails():
    params = make_params()
    params.sync_down_token = b'old'
    try:
        _run_sync(params, [_sync_response([42], has_more=True), RuntimeError('page 2')])
    except RuntimeError:
        pass
    assert params.enforcements_pending_ms == 42


def test_give_up_warning_names_the_cause(caplog):
    params = make_params()
    er.note_markers(params, 100, incremental=True, now=0.0)
    now = 0.0
    with patch.object(LoginV3API, 'refreshEnforcements', side_effect=RuntimeError('boom')):
        for _ in range(er.RETRY_MAX_ATTEMPTS):
            now += 1000.0
            er.refresh_if_due(params, now=now)
    assert 'boom' in caplog.text


def test_sync_down_wrapper_calls_refresh_if_due():
    from keepercommander import sync_down
    params = make_params()
    params.sync_down_token = b'old'
    with patch('keepercommander.sync_down._sync_down_impl'), \
            patch('keepercommander.sync_down.enforcement_refresh.refresh_if_due') as due:
        sync_down.sync_down(params)
    due.assert_called_once_with(params)


def test_sync_down_clear_page_does_not_make_incremental_sync_full():
    params = make_params()
    params.sync_down_token = b'old'
    params.enforcements_as_of_ms = 100
    first = _sync_response([50], has_more=True)
    first.cacheStatus = SyncDown_pb2.CLEAR
    _run_sync(params, [first, _sync_response([])])
    assert params.enforcements_pending_ms == 50


def test_sync_down_full_sync_newer_marker_on_later_page():
    params = make_params()
    params.enforcements_as_of_ms = 100
    _run_sync(params, [_sync_response([90], has_more=True), _sync_response([150])])
    assert params.enforcements_pending_ms == 150


def test_marker_noted_during_fetch_survives_successful_refresh():
    params = make_params()
    er.note_markers(params, 100, incremental=True, now=0.0)

    def fetch(p):
        er.note_markers(p, 200, incremental=True, now=500.0)
        return True, 150

    with patch.object(LoginV3API, 'refreshEnforcements', side_effect=fetch):
        assert er.refresh_if_due(params, now=1000.0)
    assert params.enforcements_pending_ms == 200
    assert params.enforcements_refresh_due is not None
    assert params.enforcements_refresh_due > 1000.0


def test_session_expired_failure_logs_warning(caplog):
    from keepercommander.error import KeeperApiError
    params = make_params()
    er.note_markers(params, 100, incremental=True, now=0.0)
    exc = KeeperApiError('session_token_expired', 'expired')
    with patch.object(LoginV3API, 'refreshEnforcements', side_effect=exc), \
            caplog.at_level('WARNING'):
        er.refresh_if_due(params, now=1000.0)
    assert any(r.levelname == 'WARNING' and 'session expired' in r.getMessage()
               for r in caplog.records)
    assert params.enforcements_pending_ms == 100


def test_account_summary_sets_enforcements_only_flag():
    params = make_params()
    with patch('keepercommander.loginv3.api.communicate_rest') as comm:
        LoginV3API.accountSummary(params, enforcements_only=True)
        rq = comm.call_args.args[1]
        assert rq.enforcementsOnly is True
        assert rq.summaryVersion == 3
        comm.reset_mock()
        LoginV3API.accountSummary(params)
        rq = comm.call_args.args[1]
        assert rq.enforcementsOnly is False
        assert rq.summaryVersion == 3


def test_login_summary_sets_as_of_ms_and_strips_key():
    params = make_params()
    params.data_key = b'k' * 32
    rs = _summary({'a': 'b'}, 0)
    rs.Enforcements.asOfMs = 123
    rs.settings.SetInParent()
    rs.license.SetInParent()
    with patch.object(LoginV3API, 'accountSummary', return_value=rs):
        LoginV3Flow.populateAccountSummary(params)
    assert params.enforcements_as_of_ms == 123
    assert 'as_of_ms' not in params.enforcements


def test_apply_enforcements_clears_covered_pending_marker():
    params = make_params()
    er.note_markers(params, 100, incremental=True, now=0.0)
    LoginV3API.applyEnforcements(params, {'strings': []}, 100)
    assert params.enforcements_pending_ms is None
    assert params.enforcements_refresh_due is None


def test_apply_enforcements_keeps_newer_pending_marker():
    params = make_params()
    er.note_markers(params, 100, incremental=True, now=0.0)
    LoginV3API.applyEnforcements(params, {'strings': []}, 99)
    assert params.enforcements_pending_ms == 100
    assert params.enforcements_refresh_due is not None


def test_sync_down_records_marker_when_keeper_drive_disallowed():
    params = make_params()
    params.sync_down_token = b'old'
    params.disallowed_features = ['keeper_drive']
    _run_sync(params, [_sync_response([42])])
    assert params.enforcements_pending_ms == 42
