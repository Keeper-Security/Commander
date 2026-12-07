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

    def __init__(self, jit=None, expiry=None, set_jit=True, set_expiry=True, clear_expiry=True, remove=True,
                 real_clear=False):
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
            'clear_expiry': mock.patch.object(ai_mod, 'clear_resource_elevation_expiry', return_value=clear_expiry),
            'remove': mock.patch.object(ai_mod, 'remove_resource_jit_settings', return_value=remove),
            'set_dir': mock.patch.object(ai_mod, 'set_resource_domain_dir', return_value=True),
        }
        if real_clear:  # run the real clear function; its inputs and the router are mocked by the test
            del self.patches['clear_expiry']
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


def test_elevate_false_clears_stored_expiry_and_says_so(capsys):
    with Env(jit={'elevate': True}, expiry=2 * HOUR) as env:
        env.run(RECORD_UID, '--elevate', 'false')
    env.mocks['set_expiry'].assert_not_called()
    assert env.mocks['set_jit'].call_args[0][2]['elevate'] is False
    env.mocks['clear_expiry'].assert_called_once_with(mock.ANY, RECORD_UID, CONFIG_UID)
    out = capsys.readouterr().out
    assert 'Elevation expiry (2 hours) cleared.' in out
    assert 'was not cleared' not in out


def test_elevate_false_clears_after_the_jit_settings_are_saved():
    order = []
    with Env(jit={'elevate': True}, expiry=HOUR) as env:
        env.mocks['set_jit'].side_effect = lambda *a, **k: order.append('jit') or True
        env.mocks['clear_expiry'].side_effect = lambda *a, **k: order.append('clear') or True
        env.run(RECORD_UID, '--elevate', 'false')
    assert order == ['jit', 'clear']


def test_elevate_false_without_stored_expiry_writes_nothing_and_prints_no_notice(capsys):
    with Env(jit={'elevate': True}, expiry=None) as env:
        env.run(RECORD_UID, '--elevate', 'false')
    env.mocks['clear_expiry'].assert_not_called()
    out = capsys.readouterr().out
    assert 'JIT settings saved successfully' in out
    assert 'Elevation expiry' not in out


@pytest.mark.parametrize('args', [('--elevate', 'true'), ('--elevation-method', 'role'), ('--create-ephemeral', 'false')])
def test_other_changes_never_clear_the_expiry(args):
    with Env(jit={'elevate': True}, expiry=HOUR) as env:
        env.run(RECORD_UID, *args)
    env.mocks['clear_expiry'].assert_not_called()


def test_elevate_false_clear_failure_is_an_error_and_mentions_saved_jit_settings():
    with Env(jit={'elevate': True}, expiry=HOUR, clear_expiry=False) as env:
        with pytest.raises(CommandError) as exc:
            env.run(RECORD_UID, '--elevate', 'false')
    assert 'Failed to clear the elevation expiry (1 hour)' in str(exc.value)
    assert 'the JIT settings were saved' in str(exc.value)
    env.mocks['set_jit'].assert_called_once()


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


def test_show_says_not_set_when_elevation_is_on_without_an_expiry(capsys):
    # also what a stored 0 looks like: get_resource_elevation_expiry maps missing/null/<=0 to None
    with Env(jit={'elevate': True}, expiry=None) as env:
        env.run(RECORD_UID, '--show')
    out = capsys.readouterr().out
    assert 'Elevation Expiry: not set' in out
    assert 'still stored' not in out


def test_show_without_elevation_and_expiry_prints_no_expiry_line(capsys):
    with Env(jit={'elevate': False}, expiry=None) as env:
        env.run(RECORD_UID, '--show')
    out = capsys.readouterr().out
    assert 'Elevation Expiry' not in out and 'still stored' not in out


def test_show_flags_a_stale_expiry_when_elevation_is_off(capsys):
    with Env(jit={'elevate': False}, expiry=HOUR) as env:
        env.run(RECORD_UID, '--show')
    out = capsys.readouterr().out
    assert 'Elevation Expiry: 1 hour' in out
    assert f'pam connection jit {RECORD_UID} --elevate false' in out and '--remove' in out


def test_show_flags_a_stale_expiry_without_jit_settings(capsys):
    with Env(jit=None, expiry=HOUR) as env:
        env.run(RECORD_UID, '--show')
    assert f'pam connection jit {RECORD_UID} --elevate false' in capsys.readouterr().out


def test_show_does_not_flag_the_expiry_while_elevation_is_on(capsys):
    with Env(jit={'elevate': True}, expiry=HOUR) as env:
        env.run(RECORD_UID, '--show')
    assert 'still stored' not in capsys.readouterr().out


def test_show_does_not_flag_the_expiry_with_idp_elevation(capsys):
    with Env(jit={'elevate': False, 'useIDPElevation': True}, expiry=HOUR) as env:
        env.run(RECORD_UID, '--show')
    assert 'still stored' not in capsys.readouterr().out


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


def test_remove_clears_the_stored_expiry_too(capsys):
    with Env(jit={'elevate': True}, expiry=2 * HOUR) as env:
        env.run(RECORD_UID, '--remove')
    env.mocks['remove'].assert_called_once()
    env.mocks['clear_expiry'].assert_called_once_with(mock.ANY, RECORD_UID, CONFIG_UID)
    env.mocks['set_expiry'].assert_not_called()
    out = capsys.readouterr().out
    assert 'JIT settings removed successfully.' in out
    assert 'Elevation expiry (2 hours) cleared.' in out
    assert 'is still set' not in out


def test_remove_without_expiry_writes_nothing_extra(capsys):
    with Env(jit={'elevate': True}, expiry=None) as env:
        env.run(RECORD_UID, '--remove')
    env.mocks['clear_expiry'].assert_not_called()
    out = capsys.readouterr().out
    assert 'JIT settings removed successfully.' in out
    assert 'Elevation expiry' not in out


def test_remove_repairs_a_stale_expiry_even_when_no_jit_settings_were_removed(capsys):
    with Env(jit=None, expiry=HOUR, remove=False) as env:
        env.run(RECORD_UID, '--remove')
    env.mocks['clear_expiry'].assert_called_once()
    out = capsys.readouterr().out
    assert 'No JIT settings found or removal failed.' in out
    assert 'Elevation expiry (1 hour) cleared.' in out


def test_remove_clear_failure_is_an_error():
    with Env(jit={'elevate': True}, expiry=HOUR, clear_expiry=False) as env:
        with pytest.raises(CommandError) as exc:
            env.run(RECORD_UID, '--remove')
    assert 'Failed to clear the elevation expiry (1 hour)' in str(exc.value)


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
    assert 'cleared by --elevate false and by --remove (IdP elevation keeps it)' in flat


# --------------------------------------------------------------------------- #
# IdP elevation, stale-value hints, retry commands                             #
# --------------------------------------------------------------------------- #

def test_elevate_false_keeps_the_expiry_while_idp_elevation_is_on(capsys):
    with Env(jit={'elevate': True, 'useIDPElevation': True}, expiry=HOUR) as env:
        env.run(RECORD_UID, '--elevate', 'false')
    env.mocks['clear_expiry'].assert_not_called()
    out = capsys.readouterr().out
    assert 'IdP elevation is still on' in out
    assert 'Use Identity Provider Elevation' in out and f'pam connection jit {RECORD_UID} --remove' in out


def test_expiry_is_accepted_with_idp_elevation_even_if_elevate_is_off():
    with Env(jit={'elevate': False, 'useIDPElevation': True}) as env:
        env.run(RECORD_UID, '--elevation-expiry', '2h')
    env.mocks['set_expiry'].assert_called_once()


def test_other_change_on_a_resource_with_a_stale_expiry_points_at_the_fix(capsys):
    with Env(jit={'elevate': False}, expiry=HOUR) as env:
        env.run(RECORD_UID, '--elevation-method', 'role')
    env.mocks['clear_expiry'].assert_not_called()  # only reported: --elevate false / --remove do the clearing
    out = capsys.readouterr().out
    assert 'still stored' in out and f'pam connection jit {RECORD_UID} --elevate false' in out


def test_other_change_without_a_stored_expiry_prints_no_hint(capsys):
    with Env(jit={'elevate': False}, expiry=None) as env:
        env.run(RECORD_UID, '--elevation-method', 'role')
    assert 'still stored' not in capsys.readouterr().out


def test_other_change_while_elevation_is_on_prints_no_hint_and_reads_no_expiry(capsys):
    with Env(jit={'elevate': True}, expiry=HOUR) as env:
        env.run(RECORD_UID, '--elevation-method', 'role')
    env.mocks['get_expiry'].assert_not_called()
    assert 'still stored' not in capsys.readouterr().out


def test_elevate_false_failure_names_the_retry_command():
    with Env(jit={'elevate': True}, expiry=HOUR, clear_expiry=False) as env:
        with pytest.raises(CommandError) as exc:
            env.run(RECORD_UID, '--elevate', 'false')
    assert f'Retry: pam connection jit {RECORD_UID} --elevate false' in str(exc.value)


def test_remove_failure_names_the_retry_command():
    with Env(jit={'elevate': True}, expiry=HOUR, clear_expiry=False) as env:
        with pytest.raises(CommandError) as exc:
            env.run(RECORD_UID, '--remove')
    assert f'Retry: pam connection jit {RECORD_UID} --remove' in str(exc.value)


# --------------------------------------------------------------------------- #
# Router traffic of the real clear function (KC-1568)                         #
# --------------------------------------------------------------------------- #

class _RouterEnv:
    """Real ``clear_resource_elevation_expiry`` with only the DAG read and the router call mocked."""

    def __init__(self, meta):
        self.patches = [
            mock.patch.object(ai_mod, '_resolve_resource_settings_inputs', return_value=(b'k' * 32, CONFIG_UID)),
            mock.patch.object(ai_mod, 'get_resource_meta', return_value=meta),
            mock.patch('keepercommander.commands.pam.router_helper.get_router_url', return_value='http://test-krouter'),
        ]
        self.configure = mock.patch('keepercommander.commands.pam.router_helper.router_configure_resource')

    def __enter__(self):
        from keepercommander.commands.pam._layer_b import clear_layer_b_feature_cache
        clear_layer_b_feature_cache()
        for p in self.patches:
            p.start()
        return self.configure.start()

    def __exit__(self, *exc):
        self.configure.stop()
        for p in self.patches:
            p.stop()


def test_idp_elevation_with_elevate_false_makes_no_router_call(capsys):
    meta = {'version': 1, 'allowedSettings': {}, 'defaultElevationTime': HOUR}
    with _RouterEnv(meta) as configure:
        with Env(jit={'elevate': True, 'useIDPElevation': True}, expiry=HOUR, real_clear=True) as env:
            env.run(RECORD_UID, '--elevate', 'false')
    configure.assert_not_called()
    assert 'IdP elevation is still on' in capsys.readouterr().out


def test_elevate_false_sends_zero_to_the_router_when_an_expiry_is_stored():
    import json
    meta = {'version': 1, 'allowedSettings': {}, 'defaultElevationTime': HOUR}
    with _RouterEnv(meta) as configure:
        with Env(jit={'elevate': True}, expiry=HOUR, real_clear=True) as env:
            env.run(RECORD_UID, '--elevate', 'false')
    configure.assert_called_once()
    sent = json.loads(configure.call_args[0][1].meta.decode())
    assert sent == {'allowedSettings': {}, 'version': 1, 'defaultElevationTime': 0}


def test_elevate_false_makes_no_router_call_when_no_expiry_is_stored():
    with _RouterEnv({'version': 1, 'allowedSettings': {}}) as configure:
        with Env(jit={'elevate': True}, expiry=None, real_clear=True) as env:
            env.run(RECORD_UID, '--elevate', 'false')
    configure.assert_not_called()
