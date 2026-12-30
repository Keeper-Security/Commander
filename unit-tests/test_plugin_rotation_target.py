"""Security regressions for operator-selected rotation targets."""

from unittest.mock import MagicMock, patch

from keepercommander.plugins import commands, plugin_manager
from keepercommander.vault import CustomField, KeeperRecord, PasswordRecord, TypedField, TypedRecord


def _windows_rotation_record(login='record-login'):
    record = PasswordRecord()
    record.record_uid = 'AAAAAAAAAAAAAAAAAAAAAA'
    record.title = 'Shared Windows account'
    record.login = login
    record.password = 'old-password'
    record.custom = [CustomField({'type': 'text', 'name': 'cmdr:plugin', 'value': 'windows'})]
    return record


def _rotate_with_mocks(record, plugin, **kwargs):
    params = MagicMock()
    patches = [
        patch.object(commands.api, 'sync_down'),
        patch.object(KeeperRecord, 'load', return_value=record),
        patch.object(commands.api, 'resolve_record_write_path', return_value='/'),
        patch.object(commands.plugin_manager, 'get_plugin', return_value=(
            'windows', {'login': kwargs.pop('_resolved_login', record.login), 'password': 'old-password'}, plugin
        )),
        patch.object(commands, 'update_password', return_value=True),
    ]
    return params, patches


def test_get_plugin_login_override_takes_precedence_over_shared_record():
    record = _windows_rotation_record('co-editor-selected-account')

    result = plugin_manager.get_plugin(record, None, login='operator-pinned-account')

    assert result[0] == 'windows'
    assert result[1]['login'] == 'operator-pinned-account'
    assert result[2].login == 'operator-pinned-account'


def test_windows_rotation_confirms_resolved_login_before_invoking_plugin():
    record = _windows_rotation_record('co-editor-selected-account')
    events = []

    class FakeWindowsRotator:
        def rotate_start_msg(self):
            pass

        def rotate(self, record, new_password):
            events.append('rotate')
            return True

    params, patches = _rotate_with_mocks(
        record, FakeWindowsRotator(), _resolved_login='operator-pinned-account'
    )
    with patches[0], patches[1], patches[2], patches[3], patches[4], \
            patch.object(commands, 'confirm', side_effect=lambda prompt: (
                events.append(prompt) or 'operator-pinned-account' in prompt
            )):
        result = commands.rotate_password(
            params, record.record_uid, new_password='SafePassword2026',
            login='operator-pinned-account'
        )

    assert result is True
    assert len(events) == 2
    assert 'operator-pinned-account' in events[0]
    assert events[1] == 'rotate'
    assert record.login == 'operator-pinned-account'


def test_cancelled_windows_target_confirmation_does_not_rotate():
    record = _windows_rotation_record()
    plugin = MagicMock()
    params, patches = _rotate_with_mocks(record, plugin)
    with patches[0], patches[1], patches[2], patches[3], patches[4], \
            patch.object(commands, 'confirm', return_value=False) as confirm:
        result = commands.rotate_password(
            params, record.record_uid, new_password='SafePassword2026'
        )

    assert result is False
    assert 'record-login' in confirm.call_args.args[0]
    plugin.rotate.assert_not_called()


def test_windows_rotation_without_interactive_input_aborts_safely():
    record = _windows_rotation_record()
    plugin = MagicMock()
    params, patches = _rotate_with_mocks(record, plugin)
    with patches[0], patches[1], patches[2], patches[3], patches[4], \
            patch.object(commands, 'confirm', side_effect=EOFError):
        result = commands.rotate_password(
            params, record.record_uid, new_password='SafePassword2026'
        )

    assert result is False
    plugin.rotate.assert_not_called()


def test_force_windows_rotation_requires_explicit_login_override():
    record = _windows_rotation_record()
    plugin = MagicMock()
    params, patches = _rotate_with_mocks(record, plugin)
    with patches[0], patches[1], patches[2], patches[3], patches[4], \
            patch.object(commands, 'confirm') as confirm:
        result = commands.rotate_password(
            params, record.record_uid, new_password='SafePassword2026', force=True
        )

    assert result is False
    confirm.assert_not_called()
    plugin.rotate.assert_not_called()


def test_force_windows_rotation_uses_explicit_login_without_prompt():
    record = _windows_rotation_record('co-editor-selected-account')
    plugin = MagicMock()
    plugin.rotate.return_value = True
    params, patches = _rotate_with_mocks(
        record, plugin, _resolved_login='operator-pinned-account'
    )
    with patches[0], patches[1], patches[2], patches[3] as get_plugin, patches[4], \
            patch.object(commands, 'confirm') as confirm:
        result = commands.rotate_password(
            params, record.record_uid, new_password='SafePassword2026',
            login='operator-pinned-account', force=True
        )

    assert result is True
    assert get_plugin.call_args.args[-1] == 'operator-pinned-account'
    confirm.assert_not_called()
    assert record.login == 'operator-pinned-account'


def test_failed_record_update_restores_original_login_after_override():
    record = _windows_rotation_record('co-editor-selected-account')
    plugin = MagicMock()
    plugin.rotate.return_value = True
    plugin.revert.return_value = True
    params, patches = _rotate_with_mocks(
        record, plugin, _resolved_login='operator-pinned-account'
    )
    patches[4] = patch.object(commands, 'update_password', return_value=False)
    with patches[0], patches[1], patches[2], patches[3], patches[4], \
            patch.object(commands, 'confirm', return_value=True):
        result = commands.rotate_password(
            params, record.record_uid, new_password='SafePassword2026',
            login='operator-pinned-account'
        )

    assert result is False
    assert record.login == 'co-editor-selected-account'


def test_rotate_parser_accepts_login_override():
    args = commands.rotate_parser.parse_args(['--login', 'operator-account', 'record-uid'])

    assert args.login == 'operator-account'


def test_login_override_updates_typed_record_login_field():
    record = TypedRecord()
    record.fields = [TypedField({'type': 'login', 'value': ['old-login']})]

    commands._set_record_login(record, 'new-login')

    assert record.get_typed_field('login').get_default_value(str) == 'new-login'
