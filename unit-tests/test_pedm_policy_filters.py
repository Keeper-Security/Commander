from types import SimpleNamespace

import pytest

from keepercommander.commands.pedm import pedm_admin


def test_new_policy_uses_empty_arrays_for_unspecified_filters(monkeypatch, capsys):
    submitted = {}

    class Plugin:
        def modify_policies(self, add_policies=None, **kwargs):
            submitted['policy'] = add_policies[0]
            return SimpleNamespace(remove=[])

    monkeypatch.setattr(pedm_admin.admin_plugin, 'get_pedm_plugin', lambda context: Plugin())

    command = pedm_admin.PedmPolicyAddCommand()
    command.execute(None, policy_type='elevation', policy_name='No filters')

    policy_data = submitted['policy'].data
    for field in ('UserCheck', 'MachineCheck', 'ApplicationCheck',
                  'DateCheck', 'TimeCheck', 'DayCheck'):
        assert policy_data[field] == []

    assert 'Successfully created policy' in capsys.readouterr().out


def test_clear_filter_options_set_values_to_empty_arrays():
    command = pedm_admin.PedmPolicyEditCommand()
    args = command.get_parser().parse_args([
        'policy-id',
        '--clear-user-filter',
        '--clear-machine-filter',
        '--clear-app-filter',
        '--clear-date-filter',
        '--clear-time-filter',
        '--clear-day-filter',
    ])

    filters = pedm_admin.PedmPolicyMixin.get_policy_filter(None, **vars(args))

    assert filters == {
        'UserCheck': [],
        'MachineCheck': [],
        'ApplicationCheck': [],
        'DateCheck': [],
        'TimeCheck': [],
        'DayCheck': [],
    }


def test_explicit_wildcard_filter_is_preserved():
    filters = pedm_admin.PedmPolicyMixin.get_policy_filter(
        None, user_filter=['*'])

    assert filters == {'UserCheck': ['*']}


def test_clear_filter_cannot_be_combined_with_filter_values():
    with pytest.raises(pedm_admin.base.CommandError) as exc:
        pedm_admin.PedmPolicyMixin.get_policy_filter(
            None, user_filter=['*'], clear_user_filter=True)
    assert '--user-filter cannot be used with --clear-user-filter' in str(exc.value)
