import logging
from unittest import TestCase, mock

from colorama import Fore

from keepercommander import cli
from keepercommander.commands.base import Command
from keepercommander.params import KeeperParams
from keepercommander.command_categories import DESTRUCTIVE_LEGACY_COMMANDS


class _FakeLegacyCommand(Command):
    def __init__(self):
        super().__init__()
        self.calls = 0

    def is_authorised(self):
        return False

    def execute_args(self, params, args, **kwargs):
        self.calls += 1


class TestLegacyCommandWarning(TestCase):
    def setUp(self):
        self.params = KeeperParams()
        self.fake = _FakeLegacyCommand()
        patcher = mock.patch.dict(cli.commands, {'rotate': self.fake, 'postgresql': self.fake})
        patcher.start()
        self.addCleanup(patcher.stop)
        alias_patcher = mock.patch.dict(cli.aliases, {'r': 'rotate', 'pg': 'postgresql'})
        alias_patcher.start()
        self.addCleanup(alias_patcher.stop)

    def _interactive(self, value=True):
        return mock.patch.object(cli.os, 'isatty', return_value=value)

    def test_set_and_echo_not_flagged(self):
        self.assertNotIn('set', DESTRUCTIVE_LEGACY_COMMANDS)
        self.assertNotIn('echo', DESTRUCTIVE_LEGACY_COMMANDS)
        with mock.patch.object(cli, 'user_choice') as uc:
            self.assertTrue(cli.confirm_legacy_command(self.params, 'set'))
            self.assertTrue(cli.confirm_legacy_command(self.params, 'echo'))
            uc.assert_not_called()
        self.assertEqual(self.params.legacy_warning_acknowledged, set())

    def test_confirm_yes_runs_and_prompts_once(self):
        with self._interactive(), mock.patch.object(cli, 'user_choice', return_value='y') as uc:
            cli.do_command(self.params, 'rotate')
            cli.do_command(self.params, 'rotate')
        self.assertEqual(uc.call_count, 1)
        self.assertEqual(self.fake.calls, 2)
        self.assertEqual(self.params.legacy_warning_acknowledged, {'rotate'})

    def test_each_command_acknowledged_separately(self):
        with self._interactive(), mock.patch.object(cli, 'user_choice', return_value='y') as uc:
            cli.do_command(self.params, 'rotate')
            cli.do_command(self.params, 'postgresql')
            cli.do_command(self.params, 'r')
            cli.do_command(self.params, 'pg')
        self.assertEqual(uc.call_count, 2)
        self.assertEqual(self.fake.calls, 4)
        self.assertEqual(self.params.legacy_warning_acknowledged, {'rotate', 'postgresql'})

    def test_confirm_no_cancels_and_asks_again(self):
        with self._interactive(), mock.patch.object(cli, 'user_choice', return_value='n') as uc:
            cli.do_command(self.params, 'rotate')
            cli.do_command(self.params, 'rotate')
        self.assertEqual(uc.call_count, 2)
        self.assertEqual(self.fake.calls, 0)
        self.assertNotIn('rotate', self.params.legacy_warning_acknowledged)

    def test_keyboard_interrupt_cancels(self):
        with self._interactive(), mock.patch.object(cli, 'user_choice', side_effect=KeyboardInterrupt):
            cli.do_command(self.params, 'rotate')
        self.assertEqual(self.fake.calls, 0)
        self.assertNotIn('rotate', self.params.legacy_warning_acknowledged)

    def test_aliases_trigger_warning(self):
        for alias in ('r', 'pg'):
            with self._interactive(), mock.patch.object(cli, 'user_choice', return_value='n') as uc:
                cli.do_command(self.params, alias)
            uc.assert_called_once()

    def test_interactive_warning_is_red(self):
        with self._interactive(), mock.patch.object(cli, 'user_choice', return_value='y'), \
                self.assertLogs(level=logging.WARNING) as logs:
            cli.confirm_legacy_command(self.params, 'rotate')
        self.assertIn(Fore.RED, logs.output[0])
        self.assertIn(Fore.RESET, logs.output[0])

    def test_batch_mode_warns_plain_once_without_prompt(self):
        self.params.batch_mode = True
        with self._interactive(), mock.patch.object(cli, 'user_choice') as uc, \
                self.assertLogs(level=logging.WARNING) as logs:
            cli.do_command(self.params, 'rotate')
            cli.do_command(self.params, 'rotate')
            cli.do_command(self.params, 'postgresql')
        uc.assert_not_called()
        self.assertEqual(self.fake.calls, 3)
        warnings = [line for line in logs.output if 'legacy command' in line]
        self.assertEqual(len(warnings), 2)
        for line in warnings:
            self.assertNotIn('\x1b[', line)

    def test_non_tty_does_not_prompt(self):
        with self._interactive(False), mock.patch.object(cli, 'user_choice') as uc:
            self.assertTrue(cli.confirm_legacy_command(self.params, 'ssh'))
        uc.assert_not_called()
        self.assertEqual(self.params.legacy_warning_acknowledged, {'ssh'})

    def test_service_mode_blocks(self):
        self.params.service_mode = True
        with mock.patch.object(cli, 'user_choice') as uc:
            cli.do_command(self.params, 'rotate')
        uc.assert_not_called()
        self.assertEqual(self.fake.calls, 0)

    def test_clear_session_resets_flag(self):
        self.params.legacy_warning_acknowledged.update({'rotate', 'ssh'})
        self.params.clear_session()
        self.assertEqual(self.params.legacy_warning_acknowledged, set())
