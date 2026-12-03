"""KC-1559: ``jit_settings.default_elevation_time`` in ``pam project import/extend`` JSON."""
import importlib
import logging
import os
import sys
from types import SimpleNamespace
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(__file__))
importlib.import_module('keepercommander.commands.pam_import.keeper_ai_settings')  # pre-warm circular imports

from keepercommander.commands.pam_import import keeper_ai_settings as ai_mod  # noqa: E402
from keepercommander.commands.pam_import.base import DagJitSettingsObject  # noqa: E402

MINUTE = 60 * 1000
HOUR = 60 * MINUTE
DAY = 24 * HOUR
BASE = {'elevate': True, 'elevation_method': 'group', 'elevation_string': 'sudo:admins'}

# User-facing warning text of DagJitSettingsObject.load - keep in sync with base.py.
NOT_ELEVATE_WARNING = 'jit_settings.default_elevation_time is set but "elevate" is not true: the value is ignored.'


def _load(**extra):
    return DagJitSettingsObject.load({**BASE, **extra})


@pytest.mark.parametrize('value, expected', [
    ('30m', 30 * MINUTE), ('2h', 2 * HOUR), ('1d', DAY), ('1d12h30m', DAY + 12 * HOUR + 30 * MINUTE),
    ('36h36m', 36 * HOUR + 36 * MINUTE), ('365d', 365 * DAY), ('364d23h59m', 364 * DAY + 23 * HOUR + 59 * MINUTE),
    (' 2H ', 2 * HOUR),
    # a whole number is minutes (JSON string or JSON integer)
    ('30', 30 * MINUTE), (' 30 ', 30 * MINUTE), (30, 30 * MINUTE), ('90', 90 * MINUTE), (5, 5 * MINUTE),
    ('525600', 365 * DAY), (525600, 365 * DAY),
])
def test_valid_values_are_parsed_to_ms(value, expected):
    assert _load(default_elevation_time=value).default_elevation_time_ms == expected


def test_expiry_is_never_part_of_the_encrypted_jit_dict():
    jit = _load(default_elevation_time='1d')
    dag = jit.to_dag_dict()
    assert jit.default_elevation_time_ms == DAY
    assert not any('xpir' in key or 'levationTime' in key for key in dag)
    assert dag == {'createEphemeral': False, 'elevate': True, 'elevationMethod': 'group',
                   'elevationString': 'sudo:admins', 'baseDistinguishedName': ''}


def test_omitted_leaves_it_unset():
    assert _load().default_elevation_time_ms is None


@pytest.mark.parametrize('empty', ['', '   ', None])
def test_empty_values_are_ignored_silently(empty, caplog):
    with caplog.at_level(logging.WARNING):
        assert _load(default_elevation_time=empty).default_elevation_time_ms is None
    assert not caplog.records


@pytest.mark.parametrize('bad', ['4m', '366d', '36h60m', '36h69m', '1d25h', '1h60m', 'abc', '90s', '1h 30m',
                                 '4', 4, '0', 0, '525601', 525601, -30, '-30', 1.5, True, False, ['1d'], {'a': 1}])
def test_invalid_values_are_skipped_with_a_warning_but_the_rest_is_kept(bad, caplog):
    with caplog.at_level(logging.WARNING):
        jit = _load(default_elevation_time=bad)
    assert jit is not None and jit.elevate is True and jit.elevation_string == 'sudo:admins'
    assert jit.default_elevation_time_ms is None
    warnings = [r.getMessage() for r in caplog.records]
    assert any(w.startswith('jit_settings.default_elevation_time skipped: ') for w in warnings), warnings


def test_valid_value_with_elevate_true_logs_no_warning(caplog):
    with caplog.at_level(logging.WARNING):
        assert _load(default_elevation_time='1d').default_elevation_time_ms == DAY
    assert not caplog.records


@pytest.mark.parametrize('settings', [{}, {'elevate': False}, {'elevate': 'false'}, {'create_ephemeral': True}])
def test_value_without_elevate_is_parsed_with_the_expected_warning(settings, caplog):
    with caplog.at_level(logging.WARNING):
        jit = DagJitSettingsObject.load({**settings, 'default_elevation_time': '1h'})
    assert jit is not None
    assert jit.default_elevation_time_ms == HOUR
    assert [r.getMessage() for r in caplog.records] == [NOT_ELEVATE_WARNING]


def test_value_alone_creates_a_jit_object():
    jit = DagJitSettingsObject.load({'default_elevation_time': '1d'})
    assert jit is not None
    assert jit.default_elevation_time_ms == DAY
    assert jit.elevate is False
    # nothing but the defaults reaches the encrypted blob
    assert jit.to_dag_dict() == {'createEphemeral': False, 'elevate': False, 'elevationMethod': 'group',
                                 'elevationString': '', 'baseDistinguishedName': ''}


def test_invalid_value_alone_does_not_create_a_jit_object(caplog):
    with caplog.at_level(logging.WARNING):
        assert DagJitSettingsObject.load({'default_elevation_time': '4m'}) is None
    assert any('jit_settings.default_elevation_time skipped' in r.getMessage() for r in caplog.records)


def test_string_json_input_is_supported():
    jit = DagJitSettingsObject.load('{"elevate": true, "default_elevation_time": "2h"}')
    assert jit.default_elevation_time_ms == 2 * HOUR
    jit = DagJitSettingsObject.load('{"elevate": true, "default_elevation_time": 30}')
    assert jit.default_elevation_time_ms == 30 * MINUTE


def test_old_json_key_is_not_honored():
    # The key never shipped under its first name (elevation_expiry); no alias is kept.
    assert _load(elevation_expiry='1d').default_elevation_time_ms is None


# --------------------------------------------------------------------------- #
# apply_jit_elevation_expiry (called by pam project import and extend)         #
# --------------------------------------------------------------------------- #

def test_apply_saves_the_value_on_the_resource_meta():
    jit = SimpleNamespace(default_elevation_time_ms=2 * HOUR, elevate=True)
    with mock.patch.object(ai_mod, 'set_resource_elevation_expiry', return_value=True) as setter:
        assert ai_mod.apply_jit_elevation_expiry('params', 'RES', jit, 'CFG', 'My Machine') is True
    setter.assert_called_once_with('params', 'RES', 2 * HOUR, 'CFG')


@pytest.mark.parametrize('jit', [SimpleNamespace(default_elevation_time_ms=None), SimpleNamespace(), None])
def test_apply_does_nothing_when_unset(jit):
    with mock.patch.object(ai_mod, 'set_resource_elevation_expiry') as setter:
        assert ai_mod.apply_jit_elevation_expiry('params', 'RES', jit, 'CFG') is True
    setter.assert_not_called()


def test_apply_failure_only_warns(caplog):
    jit = SimpleNamespace(default_elevation_time_ms=HOUR, elevate=True)
    with mock.patch.object(ai_mod, 'set_resource_elevation_expiry', return_value=False), \
            caplog.at_level(logging.WARNING):
        assert ai_mod.apply_jit_elevation_expiry('params', 'RES', jit, 'CFG', 'My Machine') is False
    assert any('My Machine' in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize('jit', [
    SimpleNamespace(default_elevation_time_ms=HOUR, elevate=False),
    SimpleNamespace(default_elevation_time_ms=HOUR),
    DagJitSettingsObject.load({'default_elevation_time': '1h'}),
    DagJitSettingsObject.load({'elevate': 'false', 'default_elevation_time': '1h'}),
])
def test_apply_does_not_save_the_value_without_elevate(jit):
    # KC-1568: KRouter cannot see that elevation is off, so a stored expiry would end every session on the resource.
    with mock.patch.object(ai_mod, 'set_resource_elevation_expiry') as setter:
        assert ai_mod.apply_jit_elevation_expiry('params', 'RES', jit, 'CFG', 'My Machine') is True
    setter.assert_not_called()


def test_apply_saves_the_value_with_idp_elevation_even_if_elevate_is_off():
    # The same elevate-or-IdP rule as pam connection jit (jit_utils.is_jit_elevation_active).
    jit = SimpleNamespace(default_elevation_time_ms=HOUR, elevate=False, use_idp_elevation=True)
    with mock.patch.object(ai_mod, 'set_resource_elevation_expiry', return_value=True) as setter:
        assert ai_mod.apply_jit_elevation_expiry('params', 'RES', jit, 'CFG', 'My Machine') is True
    setter.assert_called_once_with('params', 'RES', HOUR, 'CFG')


def test_load_warning_uses_the_shared_rule(caplog):
    with mock.patch('keepercommander.commands.pam_import.base.is_jit_elevation_active', return_value=True) as rule, \
            caplog.at_level(logging.WARNING):
        jit = DagJitSettingsObject.load({'default_elevation_time': '1h'})
    rule.assert_called_once()
    assert jit.default_elevation_time_ms == HOUR
    assert not caplog.records
