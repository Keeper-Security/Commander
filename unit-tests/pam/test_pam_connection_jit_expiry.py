"""KC-1559: ``pam connection jit --elevation-expiry`` (JIT "Expire privilege after")."""
import importlib
import os
import sys
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(__file__))
importlib.import_module('keepercommander.commands.pam_import.keeper_ai_settings')  # pre-warm circular imports

from keepercommander import vault  # noqa: E402
from keepercommander.commands import tunnel_and_connections as tc  # noqa: E402
from keepercommander.commands.pam import jit_utils as ju  # noqa: E402
from keepercommander.commands.pam_import import keeper_ai_settings as ai_mod  # noqa: E402
from keepercommander.error import CommandError  # noqa: E402

RECORD_UID = 'AAAAAAAAAAAAAAAAAAAAAA'
CONFIG_UID = 'BBBBBBBBBBBBBBBBBBBBBB'
HOUR = 3600 * 1000


def _record():
    rec = vault.TypedRecord()
    rec.record_uid = RECORD_UID
    rec.title = 'JIT Test Machine'
    rec.type_name = 'pamMachine'
    return rec


class Env:
    """Patches everything outside the command so only its own logic runs."""

    def __init__(self, jit=None, expiry=None, set_jit=True, set_expiry=True):
        self.jit = jit
        self.expiry = expiry
        self.patches = {
            'resolve': mock.patch.object(tc.RecordMixin, 'resolve_single_record', return_value=_record()),
            'tokens': mock.patch.object(tc, 'get_keeper_tokens', return_value=(b'a', b'b', b'c')),
            'leafs': mock.patch.object(tc, 'get_dag_leafs', return_value=[{'value': CONFIG_UID}]),
            'get_jit': mock.patch.object(ai_mod, 'get_resource_jit_settings', side_effect=lambda *a, **k: self.jit),
            'get_expiry': mock.patch.object(ai_mod, 'get_resource_elevation_expiry', side_effect=lambda *a, **k: self.expiry),
            'set_jit': mock.patch.object(ai_mod, 'set_resource_jit_settings', return_value=set_jit),
            'set_expiry': mock.patch.object(ai_mod, 'set_resource_elevation_expiry', return_value=set_expiry),
            'remove': mock.patch.object(ai_mod, 'remove_resource_jit_settings', return_value=True),
            'set_dir': mock.patch.object(ai_mod, 'set_resource_domain_dir', return_value=True),
        }
        self.mocks = {}

    def __enter__(self):
        for name, p in self.patches.items():
            self.mocks[name] = p.start()
        # Both TypedRecord checks in the command rely on record_type -> make it a pamMachine.
        self.record_type = mock.patch.object(vault.TypedRecord, 'record_type', new_callable=mock.PropertyMock,
                                             return_value='pamMachine')
        self.record_type.start()
        return self

    def __exit__(self, *exc):
        self.record_type.stop()
        for p in self.patches.values():
            p.stop()

    def run(self, *args):
        cmd = tc.PAMConnectionJitCommand()
        parsed = vars(cmd.get_parser().parse_args(list(args)))
        return cmd.execute(mock.MagicMock(), **parsed)


# --------------------------------------------------------------------------- #
# set                                                                          #
# --------------------------------------------------------------------------- #

def test_expiry_only_with_elevate_already_on_writes_only_the_expiry(capsys):
    with Env(jit={'elevate': True, 'elevationMethod': 'group', 'elevationString': 'sudo:admins'}) as env:
        env.run(RECORD_UID, '--elevation-expiry', '1d')
    env.mocks['set_expiry'].assert_called_once()
    args = env.mocks['set_expiry'].call_args[0]
    assert args[1:] == (RECORD_UID, 24 * HOUR, CONFIG_UID)
    # JIT settings were not touched (no rewrite, no domain re-validation).
    env.mocks['set_jit'].assert_not_called()
    out = capsys.readouterr().out
    assert 'Elevation expiry set to 1 day' in out
    assert ju.ELEVATION_EXPIRY_NOTE in out


def test_expiry_compound_value_is_stored_as_plain_ms(capsys):
    with Env(jit={'elevate': True}) as env:
        env.run(RECORD_UID, '--elevation-expiry', '36h36m')
    assert env.mocks['set_expiry'].call_args[0][2] == 36 * HOUR + 36 * 60 * 1000
    assert 'Elevation expiry set to 1 day 12 hours 36 minutes' in capsys.readouterr().out


def test_expiry_with_elevate_in_same_command_saves_jit_then_expiry():
    order = []
    with Env(jit={}) as env:
        env.mocks['set_jit'].side_effect = lambda *a, **k: order.append('jit') or True
        env.mocks['set_expiry'].side_effect = lambda *a, **k: order.append('expiry') or True
        env.run(RECORD_UID, '--elevate', 'true', '--elevation-method', 'group', '--elevation-string', 'sudo:admins',
                '--elevation-expiry', '2h')
    assert order == ['jit', 'expiry']  # meta must be written last so it stays the newest edge
    saved = env.mocks['set_jit'].call_args[0][2]
    assert saved['elevate'] is True and saved['elevationString'] == 'sudo:admins'
    assert 'defaultElevationTime' not in saved  # never goes into the encrypted jit blob
    assert env.mocks['set_expiry'].call_args[0][2] == 2 * HOUR


@pytest.mark.parametrize('jit', [None, {}, {'elevate': False, 'elevationString': 'x'}])
def test_expiry_rejected_when_elevate_is_off(jit):
    with Env(jit=jit) as env, pytest.raises(CommandError) as exc:
        env.run(RECORD_UID, '--elevation-expiry', '1h')
    assert 'requires elevate' in str(exc.value)
    env.mocks['set_expiry'].assert_not_called()
    env.mocks['set_jit'].assert_not_called()


def test_expiry_rejected_when_elevate_turned_off_in_same_command():
    with Env(jit={'elevate': True}) as env, pytest.raises(CommandError):
        env.run(RECORD_UID, '--elevate', 'false', '--elevation-expiry', '1h')
    env.mocks['set_expiry'].assert_not_called()
    env.mocks['set_jit'].assert_not_called()


@pytest.mark.parametrize('value, minutes', [('30', 30), ('90', 90), ('5', 5), ('525600', 525600), (' 30 ', 30)])
def test_whole_number_is_minutes(value, minutes):
    with Env(jit={'elevate': True}) as env:
        env.run(RECORD_UID, '--elevation-expiry', value)
    assert env.mocks['set_expiry'].call_args[0][2] == minutes * 60 * 1000


@pytest.mark.parametrize('bad', ['36h60m', '36h69m', '1d25h', '4m', '366d', 'abc', '90s', '1h 30m',
                                 '4', '0', '525601', '-30', '1.5'])
def test_invalid_expiry_fails_before_any_lookup_or_write(bad):
    with Env(jit={'elevate': True}) as env, pytest.raises(CommandError) as exc:
        env.run(RECORD_UID, '--elevation-expiry', bad)
    assert 'elevation expiry' in str(exc.value).lower()
    env.mocks['resolve'].assert_not_called()
    env.mocks['set_expiry'].assert_not_called()
    env.mocks['set_jit'].assert_not_called()


def test_expiry_write_failure_is_an_error_and_mentions_saved_jit_settings():
    with Env(jit={}, set_expiry=False) as env, pytest.raises(CommandError) as exc:
        env.run(RECORD_UID, '--elevate', 'true', '--elevation-expiry', '1h')
    assert 'Failed to save the elevation expiry' in str(exc.value)
    assert 'other JIT settings were saved' in str(exc.value)
    env.mocks['set_jit'].assert_called_once()


def test_expiry_write_failure_alone_does_not_claim_jit_was_saved():
    with Env(jit={'elevate': True}, set_expiry=False) as env, pytest.raises(CommandError) as exc:
        env.run(RECORD_UID, '--elevation-expiry', '1h')
    assert 'other JIT settings were saved' not in str(exc.value)


def test_command_without_expiry_is_unchanged(capsys):
    with Env(jit={'elevate': False}) as env:
        env.run(RECORD_UID, '--elevate', 'true', '--elevation-method', 'role')
    env.mocks['set_expiry'].assert_not_called()
    saved = env.mocks['set_jit'].call_args[0][2]
    assert saved == {'elevate': True, 'elevationMethod': 'role'}
    out = capsys.readouterr().out
    assert 'JIT settings saved successfully' in out
    assert ju.ELEVATION_EXPIRY_NOTE not in out


def test_elevate_false_keeps_stored_expiry_and_says_so(capsys):
    with Env(jit={'elevate': True}, expiry=2 * HOUR) as env:
        env.run(RECORD_UID, '--elevate', 'false')
    env.mocks['set_expiry'].assert_not_called()
    assert env.mocks['set_jit'].call_args[0][2]['elevate'] is False
    out = capsys.readouterr().out
    assert 'was not cleared' in out and '2 hours' in out
    assert 'session' not in out.lower()


def test_elevate_false_without_stored_expiry_prints_no_notice(capsys):
    with Env(jit={'elevate': True}, expiry=None) as env:
        env.run(RECORD_UID, '--elevate', 'false')
    assert 'was not cleared' not in capsys.readouterr().out


# --------------------------------------------------------------------------- #
# show / remove                                                                #
# --------------------------------------------------------------------------- #

def test_show_lists_the_expiry_next_to_the_elevation_fields(capsys):
    jit = {'createEphemeral': False, 'elevate': True, 'elevationMethod': 'group', 'elevationString': 'sudo:admins'}
    with Env(jit=jit, expiry=36 * HOUR + 36 * 60 * 1000) as env:
        env.run(RECORD_UID, '--show')
    out = capsys.readouterr().out
    assert 'Elevation Expiry: 1 day 12 hours 36 minutes' in out
    assert out.index('Elevation String') < out.index('Elevation Expiry')


def test_show_without_expiry_is_unchanged(capsys):
    with Env(jit={'elevate': True}, expiry=None) as env:
        env.run(RECORD_UID, '--show')
    assert 'Elevation Expiry' not in capsys.readouterr().out


def test_show_with_expiry_but_no_jit_settings(capsys):
    with Env(jit=None, expiry=HOUR) as env:
        env.run(RECORD_UID, '--show')
    out = capsys.readouterr().out
    assert 'No JIT settings configured.' in out
    assert 'Elevation Expiry: 1 hour' in out


def test_show_with_nothing_set_is_unchanged(capsys):
    with Env(jit=None, expiry=None) as env:
        env.run(RECORD_UID, '--show')
    out = capsys.readouterr().out
    assert 'No JIT settings configured.' in out
    assert 'Elevation Expiry' not in out


def test_remove_says_only_jit_settings_were_cleared_and_names_the_expiry(capsys):
    with Env(jit={'elevate': True}, expiry=2 * HOUR) as env:
        env.run(RECORD_UID, '--remove')
    env.mocks['remove'].assert_called_once()
    env.mocks['set_expiry'].assert_not_called()
    out = capsys.readouterr().out
    assert 'Only the JIT settings were cleared; no other settings were changed.' in out
    assert 'elevation expiry (2 hours) is still set' in out
    assert 'session' not in out.lower()


def test_remove_without_expiry_still_prints_the_note(capsys):
    with Env(jit={'elevate': True}, expiry=None) as env:
        env.run(RECORD_UID, '--remove')
    out = capsys.readouterr().out
    assert 'Only the JIT settings were cleared; no other settings were changed.' in out
    assert 'is still set' not in out


# --------------------------------------------------------------------------- #
# parser                                                                       #
# --------------------------------------------------------------------------- #

def test_option_is_counted_as_a_jit_option_and_cannot_combine_with_show_or_remove():
    for extra in ('--show', '--remove'):
        with Env(jit={'elevate': True}) as env, pytest.raises(CommandError):
            env.run(RECORD_UID, '--elevation-expiry', '1h', extra)
        env.mocks['set_expiry'].assert_not_called()


def test_help_documents_format_note_and_limits():
    text = tc.PAMConnectionJitCommand.parser.format_help()
    flat = ' '.join(text.split())
    assert '--elevation-expiry DURATION' in flat
    assert 'e.g. 30, 30m, 2h, 1d, 1d12h30m (5 minutes to 365 days)' in flat
    assert 'Requires elevate to be true' in flat
    assert 'workflow access time takes precedence' in flat
    assert 'session' not in flat.lower()  # the expiry is about privilege elevation only
    assert 'cannot be cleared' in flat
