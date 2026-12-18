from unittest import TestCase
from unittest.mock import MagicMock, patch

import pytest
from keepercommander.commands import scim
from keepercommander.scim.data_sources import AdCrmDataSource


def _make_scim_params():
    params = MagicMock()
    params.rest_context.server_base = 'https://keepersecurity.com/api/rest/'
    params.enterprise = {
        'nodes': [{'node_id': 100, 'data': {'displayname': 'Engineering'}}],
        'scims': [{
            'scim_id': 42,
            'node_id': 100,
            'status': 'active',
            'role_prefix': 'role_',
            'unique_groups': False,
        }],
    }
    return params


def test_scim_edit_preserves_token_by_default():
    params = _make_scim_params()
    cmd = scim.ScimEditCommand()
    with patch.object(scim.api, 'communicate') as mock_comm, \
         patch.object(scim.api, 'query_enterprise') as mock_qe:
        res = cmd.execute(params, target='42', unique_groups='on')

    mock_comm.assert_called_once_with(params, {
        'command': 'scim_update',
        'scim_id': 42,
        'prefix': 'role_',
        'unique_groups': True,
    })
    mock_qe.assert_called_once_with(params)
    assert 'provisioning_token' not in res


def test_scim_edit_preserves_unspecified_settings():
    params = _make_scim_params()
    params.enterprise['scims'][0]['unique_groups'] = True
    cmd = scim.ScimEditCommand()
    with patch.object(scim.api, 'communicate') as mock_comm, \
         patch.object(scim.api, 'query_enterprise'):
        cmd.execute(params, target='42', regenerate_token=True)

    sent_rq = mock_comm.call_args[0][1]
    assert sent_rq['prefix'] == 'role_'
    assert sent_rq['unique_groups'] is True


def test_scim_edit_omits_prefix_when_none_stored():
    params = _make_scim_params()
    del params.enterprise['scims'][0]['role_prefix']
    cmd = scim.ScimEditCommand()
    with patch.object(scim.api, 'communicate') as mock_comm, \
         patch.object(scim.api, 'query_enterprise'):
        cmd.execute(params, target='42', unique_groups='off')

    sent_rq = mock_comm.call_args[0][1]
    assert 'prefix' not in sent_rq
    assert sent_rq['unique_groups'] is False


def test_scim_edit_empty_prefix_clears_it():
    params = _make_scim_params()
    cmd = scim.ScimEditCommand()
    with patch.object(scim.api, 'communicate') as mock_comm, \
         patch.object(scim.api, 'query_enterprise'):
        cmd.execute(params, target='42', prefix='')

    mock_comm.assert_called_once_with(params, {
        'command': 'scim_update',
        'scim_id': 42,
        'unique_groups': False,
    })


def test_scim_edit_regenerates_token_only_when_requested():
    params = _make_scim_params()
    cmd = scim.ScimEditCommand()
    with patch.object(scim.api, 'communicate') as mock_comm, \
         patch.object(scim.api, 'query_enterprise'):
        res = cmd.execute(params, target='42', prefix='new_', regenerate_token=True)

    sent_rq = mock_comm.call_args[0][1]
    assert sent_rq['command'] == 'scim_update'
    assert sent_rq['scim_id'] == 42
    assert sent_rq['prefix'] == 'new_'
    assert sent_rq['unique_groups'] is False
    assert isinstance(sent_rq.get('token'), str) and len(sent_rq['token']) == 43
    assert res['provisioning_token'] == sent_rq['token']


def test_scim_edit_noop_without_flags():
    params = _make_scim_params()
    cmd = scim.ScimEditCommand()
    with patch.object(scim.api, 'communicate') as mock_comm, \
         patch.object(scim.api, 'query_enterprise') as mock_qe:
        res = cmd.execute(params, target='42')

    mock_comm.assert_not_called()
    mock_qe.assert_not_called()
    assert res is None


def test_ad_group_selector_keeps_direct_membership_by_default():
    group, expand_subgroups = AdCrmDataSource._parse_group_selector('Engineering')

    assert group == 'Engineering'
    assert expand_subgroups is False


def test_ad_group_selector_expands_direct_subgroups_when_prefixed_with_plus():
    group, expand_subgroups = AdCrmDataSource._parse_group_selector('+CN=Engineering,DC=example,DC=com')

    assert group == 'CN=Engineering,DC=example,DC=com'
    assert expand_subgroups is True
    assert AdCrmDataSource._direct_subgroups_filter(group) == (
        '(&(objectClass=group)(memberOf=CN=Engineering,DC=example,DC=com))')

@pytest.mark.skip
class TestScimCommands(TestCase):
    @staticmethod
    def add_scim_team():
        scim_url = 'SCIM URL'
        token = 'SCIM TOKEN'
        payload = {
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "externalId":"e9e306a331660a",
            "displayName": "Queued Team",
        }
        scim.ScimPushCommand.post_scim_resource(f'{scim_url}/Groups', token, payload)
