from types import SimpleNamespace

import pytest

from keepercommander.commands.pedm import pedm_admin


@pytest.mark.parametrize(('policy_type', 'collection_filters'), [
    ('elevation', {'UserCheck': ['*'], 'MachineCheck': ['*'], 'ApplicationCheck': ['*']}),
    ('file_access', {'UserCheck': ['*'], 'MachineCheck': ['*'], 'ApplicationCheck': ['*']}),
    ('command', {'UserCheck': ['*'], 'MachineCheck': ['*'], 'ApplicationCheck': []}),
    ('least_privilege', {'UserCheck': [], 'MachineCheck': ['*'], 'ApplicationCheck': []}),
])
def test_new_policy_keeps_policy_type_collection_defaults(monkeypatch, capsys, policy_type, collection_filters):
    submitted = {}

    class Plugin:
        def modify_policies(self, add_policies=None, **kwargs):
            submitted['policy'] = add_policies[0]
            return SimpleNamespace(remove=[])

    monkeypatch.setattr(pedm_admin.admin_plugin, 'get_pedm_plugin', lambda context: Plugin())

    command = pedm_admin.PedmPolicyAddCommand()
    command.execute(None, policy_type=policy_type, policy_name='No filters')

    policy_data = submitted['policy'].data
    assert {field: policy_data[field] for field in collection_filters} == collection_filters
    assert policy_data['Status'] == 'enforce'
    for field in ('DateCheck', 'TimeCheck', 'DayCheck'):
        assert policy_data[field] == []

    assert 'Successfully created policy' in capsys.readouterr().out


def test_add_policy_does_not_expose_clear_options():
    command = pedm_admin.PedmPolicyAddCommand()
    with pytest.raises(SystemExit):
        command.get_parser().parse_args([
            '--policy-name', 'No clear flags here', '--clear-user-filter'])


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


def test_policy_edit_passes_cleared_filter_to_modify_policies(monkeypatch, capsys):
    policy = pedm_admin.admin_types.PedmPolicy(
        policy_uid='policy-id',
        policy_key=b'key',
        data={
            'PolicyName': 'Filter test',
            'PolicyType': 'PrivilegeElevation',
            'Status': 'monitor',
            'UserCheck': ['*'],
            'MachineCheck': ['*'],
        },
    )
    submitted = {}

    class Plugin:
        policies = SimpleNamespace(get_entity=lambda uid: policy, get_all_entities=lambda: [policy])

        @staticmethod
        def modify_policies(update_policies=None, **kwargs):
            submitted['policy'] = update_policies[0]
            return SimpleNamespace(update=[])

    monkeypatch.setattr(pedm_admin.admin_plugin, 'get_pedm_plugin', lambda context: Plugin())
    command = pedm_admin.PedmPolicyEditCommand()
    command.execute(None, policy='policy-id', clear_user_filter=True)

    assert submitted['policy'].data['UserCheck'] == []
    assert submitted['policy'].data['MachineCheck'] == ['*']
    assert 'Successfully updated policy' in capsys.readouterr().out
