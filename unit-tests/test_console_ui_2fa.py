import io
import unittest
from unittest.mock import MagicMock, patch

from keepercommander.auth import console_ui, login_steps


def _make_two_factor_step(
    duration=login_steps.TwoFactorDuration.EveryLogin,
    max_expiration=login_steps.TwoFactorDuration.Forever,
    config_max=login_steps.TwoFactorDuration.Forever,
):
    channel = login_steps.TwoFactorChannelInfo()
    channel.channel_type = login_steps.TwoFactorChannel.Authenticator
    channel.channel_name = 'TOTP'
    channel.channel_uid = b'chan-1'
    channel.max_expiration = max_expiration

    step = MagicMock(spec=login_steps.LoginStepTwoFactor)
    step.duration = duration
    step.get_channels.return_value = [channel]
    step.get_channel_push_actions.return_value = []
    step.get_max_duration.return_value = config_max
    return step


class TestConsoleLoginUiTwoFactorDuration(unittest.TestCase):
    @patch('keepercommander.auth.console_ui._is_interactive', return_value=True)
    @patch('builtins.input', side_effect=['1', '', '123456'])
    def test_keep_current_duration_on_enter(self, mock_input, _mock_interactive):
        step = _make_two_factor_step(
            duration=login_steps.TwoFactorDuration.EveryLogin,
            max_expiration=login_steps.TwoFactorDuration.Forever,
        )
        ui = console_ui.ConsoleLoginUi()
        stderr = io.StringIO()
        with patch('sys.stderr', stderr):
            ui.on_two_factor(step)

        self.assertEqual(step.duration, login_steps.TwoFactorDuration.EveryLogin)
        step.send_code.assert_called_once_with(b'chan-1', '123456')
        self.assertIn(
            '2FA duration for this device is currently set to: Require Every Login',
            stderr.getvalue(),
        )

    @patch('keepercommander.auth.console_ui._is_interactive', return_value=True)
    @patch('builtins.input', side_effect=['1', '30d', '654321'])
    def test_change_duration_short_alias(self, mock_input, _mock_interactive):
        step = _make_two_factor_step(
            duration=login_steps.TwoFactorDuration.EveryLogin,
            max_expiration=login_steps.TwoFactorDuration.Forever,
        )
        ui = console_ui.ConsoleLoginUi()
        stderr = io.StringIO()
        with patch('sys.stderr', stderr):
            ui.on_two_factor(step)

        self.assertEqual(step.duration, login_steps.TwoFactorDuration.Every30Days)
        step.send_code.assert_called_once_with(b'chan-1', '654321')
        self.assertIn('2FA duration for this device set to: Ask Every 30 days', stderr.getvalue())

    @patch('keepercommander.auth.console_ui._is_interactive', return_value=True)
    @patch('builtins.input', side_effect=['1', 'everylogin', '123123'])
    def test_change_duration_everylogin(self, mock_input, _mock_interactive):
        step = _make_two_factor_step(
            duration=login_steps.TwoFactorDuration.Every30Days,
            max_expiration=login_steps.TwoFactorDuration.Forever,
        )
        ui = console_ui.ConsoleLoginUi()
        stderr = io.StringIO()
        with patch('sys.stderr', stderr):
            ui.on_two_factor(step)

        self.assertEqual(step.duration, login_steps.TwoFactorDuration.EveryLogin)
        step.send_code.assert_called_once_with(b'chan-1', '123123')
        self.assertIn('2FA duration for this device set to: Require Every Login', stderr.getvalue())

    @patch('keepercommander.auth.console_ui._is_interactive', return_value=True)
    @patch('builtins.input', side_effect=['1', 'forever', '24_hours', '999999'])
    def test_rejects_disallowed_duration_then_accepts_valid(self, mock_input, _mock_interactive):
        step = _make_two_factor_step(
            duration=login_steps.TwoFactorDuration.EveryLogin,
            max_expiration=login_steps.TwoFactorDuration.Every24Hours,
        )
        ui = console_ui.ConsoleLoginUi()
        with patch('sys.stderr', io.StringIO()), self.assertLogs(level='WARNING') as logs:
            ui.on_two_factor(step)

        self.assertTrue(any('Invalid 2FA duration: forever' in m for m in logs.output))
        self.assertEqual(step.duration, login_steps.TwoFactorDuration.Every24Hours)
        step.send_code.assert_called_once_with(b'chan-1', '999999')

    @patch('keepercommander.auth.console_ui._is_interactive', return_value=True)
    @patch('builtins.input', side_effect=['1', '111222'])
    def test_skips_change_prompt_when_only_login_allowed(self, mock_input, _mock_interactive):
        step = _make_two_factor_step(
            duration=login_steps.TwoFactorDuration.EveryLogin,
            max_expiration=login_steps.TwoFactorDuration.EveryLogin,
        )
        ui = console_ui.ConsoleLoginUi()
        with patch('sys.stderr', io.StringIO()):
            ui.on_two_factor(step)

        self.assertEqual(mock_input.call_count, 2)
        self.assertEqual(step.duration, login_steps.TwoFactorDuration.EveryLogin)
        step.send_code.assert_called_once_with(b'chan-1', '111222')

    @patch('keepercommander.auth.console_ui._is_interactive', return_value=True)
    @patch('builtins.input', side_effect=['1', '', '2fa_duration=30_days', '777888'])
    def test_backwards_compat_2fa_duration_at_code_prompt(self, mock_input, _mock_interactive):
        step = _make_two_factor_step(
            duration=login_steps.TwoFactorDuration.EveryLogin,
            max_expiration=login_steps.TwoFactorDuration.Forever,
        )
        ui = console_ui.ConsoleLoginUi()
        with patch('sys.stderr', io.StringIO()):
            ui.on_two_factor(step)

        self.assertEqual(step.duration, login_steps.TwoFactorDuration.Every30Days)
        step.send_code.assert_called_once_with(b'chan-1', '777888')

    @patch('keepercommander.auth.console_ui._is_interactive', return_value=True)
    @patch('builtins.input', side_effect=KeyboardInterrupt)
    def test_keyboard_interrupt_cancels_step(self, mock_input, _mock_interactive):
        step = _make_two_factor_step()
        ui = console_ui.ConsoleLoginUi()
        with patch('sys.stderr', io.StringIO()):
            ui.on_two_factor(step)

        step.cancel.assert_called_once()
        step.send_code.assert_not_called()

    @patch('keepercommander.auth.console_ui._is_interactive', return_value=True)
    @patch('getpass.getpass', return_value='secret-pass')
    def test_password_prompt_shows_hidden_input_notice(self, _mock_getpass, _mock_interactive):
        step = MagicMock(spec=login_steps.LoginStepPassword)
        step.username = 'user@example.com'
        ui = console_ui.ConsoleLoginUi()
        stderr = io.StringIO()
        with patch('sys.stderr', stderr):
            ui.on_password(step)

        step.verify_password.assert_called_once_with('secret-pass')
        self.assertIn('typed or pasted characters will not be displayed', stderr.getvalue())

    @patch('keepercommander.auth.console_ui._is_interactive', return_value=True)
    @patch('builtins.input', side_effect=['Q'])
    def test_two_factor_menu_hides_none_and_cancels_on_q(self, _mock_input, _mock_interactive):
        step = _make_two_factor_step()
        ui = console_ui.ConsoleLoginUi()
        stderr = io.StringIO()
        with patch('sys.stderr', stderr):
            ui.on_two_factor(step)

        self.assertNotIn('None', stderr.getvalue())
        self.assertFalse(ui._show_two_factor_help)
        step.cancel.assert_called_once()
        step.send_code.assert_not_called()

    @patch('keepercommander.auth.console_ui._is_interactive', return_value=True)
    @patch('builtins.input', side_effect=['q'])
    def test_two_factor_menu_masks_phone_to_last_two(self, _mock_input, _mock_interactive):
        sms_channel = login_steps.TwoFactorChannelInfo()
        sms_channel.channel_type = login_steps.TwoFactorChannel.TextMessage
        sms_channel.channel_name = 'Mobile'
        sms_channel.channel_uid = b'sms-1'
        sms_channel.phone = '+15551234567'

        step = MagicMock(spec=login_steps.LoginStepTwoFactor)
        step.get_channels.return_value = [sms_channel]
        ui = console_ui.ConsoleLoginUi()
        stderr = io.StringIO()
        with patch('sys.stderr', stderr):
            ui.on_two_factor(step)

        out = stderr.getvalue()
        self.assertIn('****67', out)
        self.assertNotIn('4567', out)
        self.assertNotIn('555123', out)

    @patch('keepercommander.auth.console_ui._is_interactive', return_value=True)
    @patch('builtins.input', side_effect=['  my-sso-login-token-12345  '])
    def test_sso_redirect_accepts_direct_pasted_token(self, _mock_input, _mock_interactive):
        step = MagicMock(spec=login_steps.LoginStepSsoToken)
        step.sso_login_url = 'https://sso.example.com/login'
        ui = console_ui.ConsoleLoginUi()
        with patch('sys.stderr', io.StringIO()):
            ui.on_sso_redirect(step)

        step.set_sso_token.assert_called_once_with('my-sso-login-token-12345')

    @patch('keepercommander.auth.console_ui._is_interactive', return_value=True)
    @patch('builtins.input', side_effect=['1', ''])
    def test_sso_data_key_confirms_push_and_resumes_on_enter(self, _mock_input, _mock_interactive):
        step = MagicMock(spec=login_steps.LoginStepSsoDataKey)
        ui = console_ui.ConsoleLoginUi()
        stderr = io.StringIO()
        with patch('sys.stderr', stderr):
            ui.on_sso_data_key(step)

        step.request_data_key.assert_called_once_with(login_steps.DataKeyShareChannel.KeeperPush)
        step.resume.assert_called_once()
        self.assertIn('Push notification sent.', stderr.getvalue())

    @patch('keepercommander.auth.console_ui._is_interactive', return_value=True)
    @patch('builtins.input', side_effect=['', '', '333444'])
    def test_two_factor_menu_enter_selects_first_method(self, _mock_input, _mock_interactive):
        step = _make_two_factor_step(
            duration=login_steps.TwoFactorDuration.EveryLogin,
            max_expiration=login_steps.TwoFactorDuration.Forever,
        )
        ui = console_ui.ConsoleLoginUi()
        with patch('sys.stderr', io.StringIO()):
            ui.on_two_factor(step)

        step.send_code.assert_called_once_with(b'chan-1', '333444')

    def test_this_device_2fa_expiration_aliases(self):
        from keepercommander.commands import utils as cmd_utils

        for key in ('login', 'everylogin', 'every_login'):
            self.assertEqual(cmd_utils.TFA_EXPIRATION_VALUES[key], cmd_utils.TFA_EXPIRATION_VALUES['login'])
        self.assertEqual(cmd_utils.TFA_EXPIRATION_VALUES['12h'], cmd_utils.TFA_EXPIRATION_VALUES['12_hours'])
        self.assertEqual(cmd_utils.TFA_EXPIRATION_VALUES['24h'], cmd_utils.TFA_EXPIRATION_VALUES['24_hours'])
        self.assertEqual(cmd_utils.TFA_EXPIRATION_VALUES['30d'], cmd_utils.TFA_EXPIRATION_VALUES['30_days'])


if __name__ == '__main__':
    unittest.main()
