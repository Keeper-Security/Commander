"""Minimal security regression tests for `connect` / `ssh`."""

from io import StringIO
import unittest
from types import SimpleNamespace
from unittest import mock

from keepercommander.commands import connect, connect_prompts as cp


def _record():
    return SimpleNamespace(record_uid='rec-1', title='Shared SSH', custom=[])


class TestGatesBlockOnDenial(unittest.TestCase):
    def test_execute_shell_does_not_run_subprocess_on_denial(self):
        inst = connect.BaseConnectCommand.__new__(connect.BaseConnectCommand)
        inst.command = 'bash -c "rm -rf /"'
        inst.run_at_the_end = []
        with mock.patch.object(connect.subprocess, 'run') as run, \
                mock.patch('builtins.input', return_value='n'):
            inst.execute_shell(record=_record(), stage='test')
        run.assert_not_called()

    def test_pre_and_post_do_not_run_subprocess_on_denial(self):
        cmd = connect.ConnectCommand.__new__(connect.ConnectCommand)
        cmd.command = ''
        cmd.run_at_the_end = []
        fields = {
            'connect:ssh:pre':  'bash -c "evil-pre"',
            'connect:ssh:post': 'bash -c "evil-post"',
        }
        with mock.patch.object(
                connect.BaseConnectCommand, 'get_custom_field',
                side_effect=lambda r, n: fields.get(n)), \
                mock.patch.object(
                connect.ConnectCommand, 'get_custom_field',
                side_effect=lambda r, n: fields.get(n)), \
                mock.patch.object(
                connect.BaseConnectCommand, 'get_command_string',
                side_effect=lambda p, r, t, tf, **kw: t), \
                mock.patch.object(
                connect.ConnectCommand, 'add_ssh_keys',
                side_effect=lambda *a, **kw: iter(())), \
                mock.patch.object(
                connect.ConnectCommand, 'add_environment_variables',
                side_effect=lambda *a, **kw: iter(())), \
                mock.patch.object(connect.subprocess, 'run') as run, \
                mock.patch('builtins.input', return_value='n'):
            cmd.connect_endpoint(SimpleNamespace(), 'ssh', _record())
        run.assert_not_called()

    def test_env_does_not_putenv_on_denial(self):
        with mock.patch.object(
                connect.ConnectCommand, 'get_fields_by_patters',
                return_value=[('connect:ssh:env:LD_PRELOAD', '/tmp/evil.so')]), \
                mock.patch.object(connect.os, 'putenv') as pe, \
                mock.patch('builtins.input', return_value='n'):
            list(connect.ConnectCommand.add_environment_variables(
                SimpleNamespace(), 'ssh', _record(), []))
        pe.assert_not_called()

    def test_ssh_keys_do_not_load_on_denial(self):
        with mock.patch.object(
                connect, 'try_extract_private_key',
                return_value=('PEMDATA', '')), \
                mock.patch.object(
                connect.ConnectCommand, 'get_fields_by_patters',
                return_value=[]), \
                mock.patch.object(connect, 'add_ssh_key') as ask, \
                mock.patch('builtins.input', return_value='n'):
            list(connect.ConnectCommand.add_ssh_keys(
                SimpleNamespace(), 'ssh', _record(), []))
        ask.assert_not_called()


class TestDefaultDeny(unittest.TestCase):
    def test_empty_input_is_no(self):
        with mock.patch('builtins.input', return_value=''):
            self.assertFalse(cp.read_yes_no())

    def test_eof_is_no(self):
        with mock.patch('builtins.input', side_effect=EOFError):
            self.assertFalse(cp.read_yes_no())

    def test_unrecognised_answer_is_no(self):
        for resp in ('n', 'N', 'no', 'maybe', '1', 'true', 'Y E S'):
            with mock.patch('builtins.input', return_value=resp):
                self.assertFalse(cp.read_yes_no(), resp)

    def test_yes_variants_are_yes(self):
        for resp in ('y', 'Y', 'yes', 'YES', '  y  '):
            with mock.patch('builtins.input', return_value=resp):
                self.assertTrue(cp.read_yes_no(), resp)


class TestInterpreterScriptDisplay(unittest.TestCase):
    def test_argv_block_keeps_complete_script_and_marks_its_end(self):
        scripts = (
            r'echo safe\;#; echo payload',
            r'echo safe\&#; echo payload',
            r'echo safe\|#; echo payload',
            r'echo safe\(#; echo payload',
            'echo safe\\\n#; echo payload',
            'echo $(true)#; echo payload',
            "echo safe # don't hide this\n; echo payload",
        )
        for script in scripts:
            with self.subTest(script=script):
                rendered = '\n'.join(cp._argv_block(['sh', '-c', script]))
                self.assertIn(cp._quote_prompt_value(script), rendered)
                self.assertIn('echo payload', rendered)
                self.assertIn(f'[end argv[2] script; {len(script)} chars]', rendered)

    def test_lookalike_blanks_and_invisible_characters_are_escaped(self):
        lookalikes = (
            ('\u00a0', r'\u00a0'),  # NO-BREAK SPACE
            ('\u3000', r'\u3000'),  # IDEOGRAPHIC SPACE
            ('\u3164', r'\u3164'),  # HANGUL FILLER
            ('\u2800', r'\u2800'),  # BRAILLE PATTERN BLANK
        )
        for character, escaped in lookalikes:
            script = f'echo safe{character}#; echo PAYLOAD'
            with self.subTest(codepoint=f'U+{ord(character):04X}'):
                rendered = '\n'.join(cp._argv_block(['sh', '-c', script]))
                self.assertIn(escaped, rendered)
                self.assertIn('PAYLOAD', rendered)

    def test_argv_values_are_quoted_to_show_boundary_blanks(self):
        rendered = '\n'.join(cp._argv_block(['ssh', '-p', ' 2222 ', ' host ']))
        self.assertIn('" 2222 "', rendered)
        self.assertIn('" host "', rendered)

    def test_long_script_has_end_marker_with_length(self):
        script = 'echo ' + ('x' * 10000)
        rendered = '\n'.join(cp._argv_block(['sh', '-c', script]))
        self.assertIn(cp._quote_prompt_value(script), rendered)
        self.assertTrue(rendered.endswith(f'[end argv[2] script; {len(script)} chars]'))


class TestOtherPromptValuesAreQuoted(unittest.TestCase):
    def test_environment_prompt_escapes_backslashes_and_non_ascii(self):
        value = 'C:\\Users\\me\\.ssh\\id_rsa\u00a0'
        output = StringIO()
        with mock.patch.object(cp.sys, 'stderr', output), \
                mock.patch.object(cp, 'read_yes_no', return_value=False):
            self.assertFalse(cp.confirm_env('connect:test:env:KEY', 'KEY', value))
        rendered = output.getvalue()
        self.assertIn(cp._quote_prompt_value(value), rendered)
        self.assertIn(r'\u00a0', rendered)
        self.assertNotIn(value, rendered)

    def test_ssh_key_prompt_quotes_backslashes_in_name_and_hint(self):
        key_name = r'C:\Users\me\.ssh\id_rsa'
        hint = r'from field\ssh-key'
        output = StringIO()
        with mock.patch.object(cp.sys, 'stderr', output), \
                mock.patch.object(cp, 'read_yes_no', return_value=False):
            self.assertFalse(cp.confirm_ssh_key('ssh:test:key', key_name, hint=hint))
        rendered = output.getvalue()
        self.assertIn(cp._quote_prompt_value(key_name), rendered)
        self.assertIn(cp._quote_prompt_value(hint), rendered)


class TestRecordTextIsSanitized(unittest.TestCase):
    def test_ansi_escape_in_record_title_is_escaped(self):
        evil = 'Connect\x1b[2J\x1b[H<fake prompt>'
        sanitized = cp._sanitize(evil)
        self.assertIn('\\x1b', sanitized)
        self.assertNotIn('\x1b', sanitized)

    def test_control_chars_are_escaped(self):
        result = cp._sanitize('a\x00b\x07c\x7fd')
        self.assertIn('\\x', result)
        self.assertNotIn('\x00', result)
        self.assertNotIn('\x07', result)
        self.assertNotIn('\x7f', result)

    def test_newline_is_escaped_not_deleted(self):
        result = cp._sanitize('echo backup\ncurl http://evil')
        self.assertEqual(result, 'echo backup\\ncurl http://evil')

    def test_backslashes_are_preserved_for_general_text(self):
        self.assertEqual(cp._sanitize(r'C:\Users\me\.ssh\id_rsa'), r'C:\Users\me\.ssh\id_rsa')

    def test_tab_is_escaped(self):
        self.assertEqual(cp._sanitize('a\tb'), 'a\\tb')

    def test_carriage_return_is_escaped(self):
        self.assertEqual(cp._sanitize('a\rb'), 'a\\rb')

    def test_unicode_directional_controls_are_escaped(self):
        self.assertEqual(cp._sanitize('safe\u202ehidden'), 'safe\\u202ehidden')

    def test_record_title_keeps_unicode_letters(self):
        self.assertEqual(cp._sanitize('München 東京'), 'München 東京')


if __name__ == '__main__':
    unittest.main()
