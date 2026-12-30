"""Unit tests for PAM Cloud entitlements in the PAM workflow commands (request, approve, pending, state, my-access)."""

import base64
import io
import json
import sys
import types
import unittest
from unittest.mock import MagicMock, patch

from keeper_secrets_manager_core.crypto import CryptoUtils

from keepercommander import crypto, utils, vault
from keepercommander.error import CommandError
from keepercommander.commands.workflow import entitlements as ent
from keepercommander.commands.workflow.approver_commands import (
    WorkflowApproveCommand,
    WorkflowGetApprovalRequestsCommand,
)
from keepercommander.commands.workflow.requester_commands import WorkflowRequestAccessCommand
from keepercommander.commands.workflow.state_commands import (
    WorkflowGetStateCommand,
    WorkflowGetUserAccessStateCommand,
)
from keepercommander.proto import GraphSync_pb2, workflow_pb2

DEFINITIONS_MODULE = 'keepercommander.commands.pam_cloud.entitlement_definitions'
REQUESTER = 'keepercommander.commands.workflow.requester_commands'
STATE = 'keepercommander.commands.workflow.state_commands'
APPROVER = 'keepercommander.commands.workflow.approver_commands'
# Command modules import _post_request_to_router by name; helpers.py imports it from router_helper on each call.
ROUTER_NAMES = ('keepercommander.commands.pam.router_helper._post_request_to_router',
                f'{REQUESTER}._post_request_to_router',
                f'{STATE}._post_request_to_router',
                f'{APPROVER}._post_request_to_router')

RECORD_KEY = bytes(range(32))
RECORD_UID_BYTES = b'\x01' * 16
RECORD_UID = utils.base64_url_encode(RECORD_UID_BYTES)
FLOW_UID_BYTES = b'\x02' * 16
FLOW_UID = utils.base64_url_encode(FLOW_UID_BYTES)

DEFINITIONS = [
    {'id': 's3-builds', 'name': 'Build bucket', 'service': 's3', 'accessLevel': 'write',
     'resourceSelector': {'names': ['builds']}},
    {'id': 'ec2-read', 'name': 'EC2 read', 'service': 'ec2', 'accessLevel': 'read',
     'resourceSelector': {'allResources': True}},
]

GRANT = {
    'entitlements': [
        {'id': 's3-builds', 'name': 'Build bucket', 'accessLevel': 'read', 'status': 'granted',
         'resources': ['arn:aws:s3:::builds', 'arn:aws:s3:::builds/*']},
        {'id': 'ec2-read', 'name': 'EC2 read', 'accessLevel': 'read', 'status': 'no_resources', 'resources': []},
    ],
    'access': {
        'userArn': 'arn:aws:iam::123456789012:user/alice',
        'accountId': '123456789012',
        'policyArns': ['arn:aws:iam::123456789012:policy/alice_ephemeral_role_0202_s3-builds_0'],
    },
}


def _gateway_encrypted_grant(grant=GRANT, key=RECORD_KEY):
    """The bytes WorkflowState.encryptedGrant carries: the gateway's RemoteManagement.encrypt_content
    (KSM AES-GCM, then base64), base64-decoded by KRouter."""
    gateway_value = base64.b64encode(CryptoUtils.encrypt_aes(json.dumps(grant).encode(), key)).decode()
    return base64.b64decode(gateway_value)


def _patch_definitions(definitions=None, side_effect=None):
    """Patch load_entitlement_definitions, whether or not its module is importable."""
    module = types.ModuleType(DEFINITIONS_MODULE)
    module.load_entitlement_definitions = MagicMock(return_value=definitions, side_effect=side_effect)
    return patch.dict(sys.modules, {DEFINITIONS_MODULE: module}), module.load_entitlement_definitions


def _params():
    params = MagicMock()
    params.user = 'alice@example.com'
    params.nested_share_records = {}
    params.record_cache = {RECORD_UID: {'record_key_unencrypted': RECORD_KEY}}
    return params


def _record(record_type='pamCloudResource', title='AWS prod'):
    record = vault.TypedRecord()
    record.record_uid = RECORD_UID
    record.title = title
    record.type_name = record_type
    return record


def _entitlement(entitlement_id, level, requested=None):
    return workflow_pb2.WorkflowEntitlement(
        id=entitlement_id, accessLevel=level,
        requestedAccessLevel=level if requested is None else requested,
    )


def _state(entitlements=(), encrypted_grant=b'', started=True):
    state = workflow_pb2.WorkflowState()
    state.flowUid = FLOW_UID_BYTES
    state.resource.type = GraphSync_pb2.RFT_REC
    state.resource.value = RECORD_UID_BYTES
    state.resource.name = 'AWS prod'
    state.status.stage = workflow_pb2.WS_STARTED if started else workflow_pb2.WS_WAITING
    if started:
        state.status.startedOn = 1_767_000_000_000
        state.status.expiresOn = 1_767_003_600_000
    state.entitlements.extend(entitlements)
    if encrypted_grant:
        state.encryptedGrant = encrypted_grant
    return state


def _granted_state():
    return _state(
        [_entitlement('s3-builds', workflow_pb2.EAL_READ, workflow_pb2.EAL_WRITE),
         _entitlement('ec2-read', workflow_pb2.EAL_READ)],
        _gateway_encrypted_grant(),
    )


class _CommandTest(unittest.TestCase):

    def setUp(self):
        self.params = _params()
        self.stdout = io.StringIO()
        for p in (patch('sys.stdout', self.stdout),
                  patch('keepercommander.vault.KeeperRecord.load', return_value=None)):
            p.start()
            self.addCleanup(p.stop)

    def patch_definitions(self, definitions=None, side_effect=None):
        patcher, loader = _patch_definitions(definitions, side_effect)
        patcher.start()
        self.addCleanup(patcher.stop)
        return loader

    def patch_router(self, **kwargs):
        router = MagicMock(**kwargs)
        for name in ROUTER_NAMES:
            patcher = patch(name, router)
            patcher.start()
            self.addCleanup(patcher.stop)
        return router

    def json_output(self):
        return json.loads(self.stdout.getvalue())


# ---------------------------------------------------------------------------
# pam workflow request
# ---------------------------------------------------------------------------

class TestRequestEntitlements(_CommandTest):

    def setUp(self):
        super().setUp()
        self.record = _record()
        for p in (patch(f'{REQUESTER}.RecordResolver.resolve', return_value=(RECORD_UID, self.record)),
                  patch(f'{REQUESTER}.is_workflow_exempt', return_value=False)):
            p.start()
            self.addCleanup(p.stop)
        self.router = self.patch_router()

    def request(self, **kwargs):
        WorkflowRequestAccessCommand().execute(self.params, record='AWS prod', **kwargs)
        [call] = self.router.call_args_list
        self.assertEqual('request_workflow_access', call.args[1])
        return call.kwargs['rq_proto']

    def test_ids_with_levels_are_sent(self):
        self.patch_definitions(DEFINITIONS)

        rq = self.request(entitlement=['s3-builds:read', 'ec2-read:READ'])

        self.assertEqual([('s3-builds', workflow_pb2.EAL_READ), ('ec2-read', workflow_pb2.EAL_READ)],
                         [(e.id, e.accessLevel) for e in rq.entitlements])
        self.assertEqual(RECORD_UID_BYTES, rq.resource.value)
        self.assertEqual(GraphSync_pb2.RFT_REC, rq.resource.type)

    def test_an_id_without_level_takes_the_records_level(self):
        self.patch_definitions(DEFINITIONS)

        rq = self.request(entitlement=['s3-builds'])

        self.assertEqual([('s3-builds', workflow_pb2.EAL_WRITE)], [(e.id, e.accessLevel) for e in rq.entitlements])

    def test_all_entitlements_requests_every_definition_at_its_level(self):
        self.patch_definitions(DEFINITIONS)

        rq = self.request(all_entitlements=True)

        self.assertEqual([('s3-builds', workflow_pb2.EAL_WRITE), ('ec2-read', workflow_pb2.EAL_READ)],
                         [(e.id, e.accessLevel) for e in rq.entitlements])

    def test_entitlement_overrides_a_level_of_all_entitlements(self):
        self.patch_definitions(DEFINITIONS)

        rq = self.request(all_entitlements=True, entitlement=['s3-builds:read'])

        self.assertEqual([('s3-builds', workflow_pb2.EAL_READ), ('ec2-read', workflow_pb2.EAL_READ)],
                         [(e.id, e.accessLevel) for e in rq.entitlements])

    def test_an_owner_or_approver_is_not_exempt_from_an_entitlement_request(self):
        self.patch_definitions(DEFINITIONS)
        with patch(f'{REQUESTER}.is_workflow_exempt', return_value=True) as exempt:
            rq = self.request(entitlement=['ec2-read'])

        exempt.assert_not_called()
        self.assertEqual(['ec2-read'], [e.id for e in rq.entitlements])
        self.assertNotIn('exempt', self.stdout.getvalue())

    def test_reason_and_ticket_are_sent_with_entitlements(self):
        self.patch_definitions(DEFINITIONS)

        rq = self.request(entitlement=['ec2-read'], reason='deploy', ticket='change 42')

        self.assertEqual(b'deploy', crypto.decrypt_aes_v2(rq.reason, RECORD_KEY))
        self.assertEqual(b'change 42', crypto.decrypt_aes_v2(rq.ticket, RECORD_KEY))
        self.assertEqual(1, len(rq.entitlements))

    def test_json_output_lists_the_requested_entitlements(self):
        self.patch_definitions(DEFINITIONS)

        self.request(entitlement=['s3-builds:read'], format='json')

        result = self.json_output()
        self.assertEqual('success', result['status'])
        self.assertEqual([{'id': 's3-builds', 'name': 'Build bucket', 'access_level': 'read'}],
                         result['entitlements'])

    def test_table_output_lists_the_requested_entitlements(self):
        self.patch_definitions(DEFINITIONS)

        self.request(entitlement=['s3-builds:read', 'ec2-read'])

        out = self.stdout.getvalue()
        self.assertIn('Entitlements:', out)
        self.assertIn('Build bucket (s3-builds): read', out)
        self.assertIn('EC2 read (ec2-read): read', out)

    def test_without_definitions_levels_are_required_and_sent_unchecked(self):
        self.patch_definitions([])

        rq = self.request(entitlement=['custom:admin'])

        self.assertEqual([('custom', workflow_pb2.EAL_ADMIN)], [(e.id, e.accessLevel) for e in rq.entitlements])

    def test_definitions_that_cannot_be_read_are_not_checked(self):
        self.patch_definitions(side_effect=RuntimeError('graph unavailable'))

        rq = self.request(entitlement=['s3-builds:admin'])

        self.assertEqual([('s3-builds', workflow_pb2.EAL_ADMIN)], [(e.id, e.accessLevel) for e in rq.entitlements])

    def assert_refused(self, message, **kwargs):
        with self.assertRaises(CommandError) as cm:
            WorkflowRequestAccessCommand().execute(self.params, record='AWS prod', **kwargs)
        self.assertIn(message, str(cm.exception))
        self.router.assert_not_called()

    def test_an_id_the_record_does_not_define_is_refused(self):
        self.patch_definitions(DEFINITIONS)
        self.assert_refused('Entitlement "kms" is not defined on record "AWS prod". '
                            'Defined entitlements: s3-builds, ec2-read.', entitlement=['kms:read'])

    def test_a_level_above_the_records_is_refused(self):
        self.patch_definitions(DEFINITIONS)
        self.assert_refused('allows entitlement "ec2-read" at most read access, not write',
                            entitlement=['ec2-read:write'])

    def test_an_unknown_level_is_refused(self):
        self.patch_definitions(DEFINITIONS)
        self.assert_refused('Access level "raed" in --entitlement "s3-builds:raed" is not valid',
                            entitlement=['s3-builds:raed'])

    def test_none_is_not_a_request_level(self):
        self.patch_definitions(DEFINITIONS)
        self.assert_refused('Access level "none"', entitlement=['s3-builds:none'])

    def test_a_repeated_id_is_refused(self):
        self.patch_definitions(DEFINITIONS)
        self.assert_refused('Entitlement "ec2-read" is listed more than once',
                            entitlement=['ec2-read', 'ec2-read:read'])

    def test_a_missing_level_without_a_definition_is_refused(self):
        self.patch_definitions([])
        self.assert_refused('Give the access level of entitlement "custom" with --entitlement custom:LEVEL '
                            '(read, write or admin). There is no definition to take it from on record "AWS prod".',
                            entitlement=['custom'])

    def test_a_missing_level_with_unreadable_definitions_is_refused(self):
        self.patch_definitions(side_effect=CommandError('pam cloud', 'graph unavailable'))
        self.assert_refused('Could not read the entitlement definitions of record "AWS prod".',
                            entitlement=['custom'])

    def test_the_definitions_are_read_for_the_requested_record(self):
        loader = self.patch_definitions(DEFINITIONS)
        self.request(entitlement=['ec2-read'])
        loader.assert_called_once_with(self.params, RECORD_UID)

    def test_all_entitlements_without_definitions_is_refused(self):
        self.patch_definitions([])
        self.assert_refused('Record "AWS prod" has no entitlement definitions to request.', all_entitlements=True)

    def test_all_entitlements_with_unreadable_definitions_is_refused(self):
        self.patch_definitions(side_effect=RuntimeError('graph unavailable'))
        self.assert_refused('Could not read the entitlement definitions', all_entitlements=True)

    def test_a_record_that_is_not_pam_cloud_is_refused(self):
        self.record.type_name = 'pamMachine'
        loader = self.patch_definitions(DEFINITIONS)
        self.assert_refused('Entitlements can only be requested on a pamCloudResource record. '
                            'Record "AWS prod" is of type "pamMachine".', entitlement=['s3-builds'])
        loader.assert_not_called()

    def test_entitlements_cannot_be_used_with_cancel_or_escalate(self):
        self.assert_refused('cannot be used with --cancel or --escalate', cancel=True, entitlement=['a:read'])
        self.assert_refused('cannot be used with --cancel or --escalate', escalate=True, all_entitlements=True)

    def test_an_id_longer_than_64_characters_is_refused(self):
        self.patch_definitions([])
        self.assert_refused('An entitlement id must have 1 to 64 characters', entitlement=['x' * 65 + ':read'])

    def test_more_than_50_entitlements_are_refused(self):
        self.patch_definitions([])
        self.assert_refused('A request can have at most 50 entitlements; 51 were given',
                            entitlement=[f'e{i}:read' for i in range(51)])


class TestPlainRequestUnchanged(_CommandTest):

    def setUp(self):
        super().setUp()
        self.record = _record('pamMachine', 'Linux host')
        resolve = patch(f'{REQUESTER}.RecordResolver.resolve', return_value=(RECORD_UID, self.record))
        resolve.start()
        self.addCleanup(resolve.stop)
        self.router = self.patch_router()

    def test_request_has_no_entitlements_and_never_reads_definitions(self):
        loader = self.patch_definitions(DEFINITIONS)
        with patch(f'{REQUESTER}.is_workflow_exempt', return_value=False):
            WorkflowRequestAccessCommand().execute(self.params, record='Linux host', format='json')

        [call] = self.router.call_args_list
        expected = workflow_pb2.WorkflowAccessRequest()
        expected.resource.CopyFrom(GraphSync_pb2.GraphSyncRef(
            type=GraphSync_pb2.RFT_REC, value=RECORD_UID_BYTES, name=RECORD_UID))
        self.assertEqual(expected.SerializeToString(), call.kwargs['rq_proto'].SerializeToString())
        loader.assert_not_called()
        self.assertEqual({'status': 'success', 'record_uid': RECORD_UID, 'record_name': 'Linux host',
                          'message': 'Access request sent to approvers'}, self.json_output())

    def test_owner_or_approver_is_still_exempt_without_entitlements(self):
        with patch(f'{REQUESTER}.is_workflow_exempt', return_value=True):
            WorkflowRequestAccessCommand().execute(self.params, record='Linux host', format='json')

        self.router.assert_not_called()
        self.assertEqual('exempt', self.json_output()['status'])

    def test_plain_request_on_a_pam_cloud_record_is_unchanged(self):
        self.record.type_name = 'pamCloudResource'
        loader = self.patch_definitions(DEFINITIONS)
        with patch(f'{REQUESTER}.is_workflow_exempt', return_value=False):
            WorkflowRequestAccessCommand().execute(self.params, record='Linux host')

        self.assertEqual(0, len(self.router.call_args.kwargs['rq_proto'].entitlements))
        loader.assert_not_called()
        self.assertNotIn('Entitlements', self.stdout.getvalue())


class TestEscalateEntitlementWorkflow(_CommandTest):

    def setUp(self):
        super().setUp()
        self.record = _record()
        for p in (patch(f'{REQUESTER}.RecordResolver.resolve', return_value=(RECORD_UID, self.record)),
                  patch(f'{REQUESTER}.is_workflow_exempt', return_value=True)):
            p.start()
            self.addCleanup(p.stop)

    def test_an_owner_escalates_their_entitlement_request(self):
        router = self.patch_router(side_effect=[_state([_entitlement('ec2-read', 1)], started=False), None])

        WorkflowRequestAccessCommand().execute(self.params, record='AWS prod', escalate=True, format='json')

        self.assertEqual(['get_workflow_state', 'request_escalation'], [c.args[1] for c in router.call_args_list])
        self.assertEqual('escalated', self.json_output()['action'])

    def test_an_owner_without_an_entitlement_workflow_is_exempt(self):
        router = self.patch_router(return_value=_state(started=False))

        WorkflowRequestAccessCommand().execute(self.params, record='AWS prod', escalate=True, format='json')

        self.assertEqual(['get_workflow_state'], [c.args[1] for c in router.call_args_list])
        self.assertEqual('exempt', self.json_output()['status'])


# ---------------------------------------------------------------------------
# pam workflow approve
# ---------------------------------------------------------------------------

class TestApproveEntitlements(_CommandTest):

    def requested_state(self):
        return _state([_entitlement('s3-builds', workflow_pb2.EAL_WRITE),
                       _entitlement('ec2-read', workflow_pb2.EAL_READ),
                       _entitlement('kms', workflow_pb2.EAL_READ, workflow_pb2.EAL_ADMIN)], started=False)

    def approve(self, **kwargs):
        router = self.patch_router(side_effect=[self.requested_state(), None])
        WorkflowApproveCommand().execute(self.params, flow_uid=FLOW_UID, **kwargs)
        self.assertEqual(['get_workflow_state', 'approve_or_deny_workflow_access'],
                         [c.args[1] for c in router.call_args_list])
        self.assertEqual(FLOW_UID_BYTES, router.call_args_list[0].kwargs['rq_proto'].flowUid)
        return router.call_args_list[1].kwargs['rq_proto']

    def test_lowered_and_removed_levels_are_sent(self):
        rq = self.approve(entitlement=['s3-builds:read', 'ec2-read:none'])

        self.assertEqual(FLOW_UID_BYTES, rq.flowUid)
        self.assertFalse(rq.deny)
        self.assertEqual([('s3-builds', workflow_pb2.EAL_READ), ('ec2-read', workflow_pb2.EAL_NONE)],
                         [(e.id, e.accessLevel) for e in rq.entitlements])

    def test_output_lists_the_changes(self):
        self.approve(entitlement=['s3-builds:read', 'ec2-read:none'], format='json')

        self.assertEqual({'status': 'success', 'flow_uid': FLOW_UID, 'action': 'approved',
                          'entitlements': [{'id': 's3-builds', 'access_level': 'read'},
                                           {'id': 'ec2-read', 'access_level': 'none'}]},
                         self.json_output())

    def test_the_current_level_counts_not_the_requested_one(self):
        self.assert_refused('Entitlement "kms" is at read. An approval can only lower it, not raise it to admin.',
                            entitlement=['kms:admin'])

    def assert_refused(self, message, state=None, **kwargs):
        router = self.patch_router(return_value=state or self.requested_state())
        with self.assertRaises(CommandError) as cm:
            WorkflowApproveCommand().execute(self.params, flow_uid=FLOW_UID, **kwargs)
        self.assertIn(message, str(cm.exception))
        self.assertNotIn('approve_or_deny_workflow_access', [c.args[1] for c in router.call_args_list])

    def test_raising_a_level_is_refused(self):
        self.assert_refused('not raise it to write', entitlement=['ec2-read:write'])

    def test_an_id_not_in_the_request_is_refused(self):
        self.assert_refused('Entitlement "lambda" is not in the request. '
                            'Requested entitlements: s3-builds, ec2-read, kms.', entitlement=['lambda:none'])

    def test_removing_every_entitlement_is_refused(self):
        self.assert_refused('An approval must keep at least one entitlement; deny the request instead.',
                            entitlement=['s3-builds:none', 'ec2-read:none', 'kms:none'])

    def test_changes_on_a_request_without_entitlements_are_refused(self):
        self.assert_refused('This request has no entitlements to change', state=_state(started=False),
                            entitlement=['s3-builds:read'])

    def test_a_change_without_level_is_refused_before_any_call(self):
        router = self.patch_router()
        with self.assertRaises(CommandError) as cm:
            WorkflowApproveCommand().execute(self.params, flow_uid=FLOW_UID, entitlement=['s3-builds'])
        self.assertIn('Use ID:LEVEL, where LEVEL is none, read, write or admin', str(cm.exception))
        router.assert_not_called()

    def test_a_repeated_id_is_refused_before_any_call(self):
        router = self.patch_router()
        with self.assertRaises(CommandError) as cm:
            WorkflowApproveCommand().execute(self.params, flow_uid=FLOW_UID,
                                             entitlement=['ec2-read:none', 'ec2-read:read'])
        self.assertIn('listed more than once', str(cm.exception))
        router.assert_not_called()

    def test_the_server_checks_alone_when_the_state_cannot_be_read(self):
        router = self.patch_router(side_effect=[RuntimeError('not reachable'), None])

        WorkflowApproveCommand().execute(self.params, flow_uid=FLOW_UID, entitlement=['s3-builds:read'])

        rq = router.call_args_list[1].kwargs['rq_proto']
        self.assertEqual([('s3-builds', workflow_pb2.EAL_READ)], [(e.id, e.accessLevel) for e in rq.entitlements])

    def test_the_servers_refusal_is_reported(self):
        self.patch_router(side_effect=[self.requested_state(),
                                       Exception("The user can't approve their own entitlement request")])
        with self.assertRaises(CommandError) as cm:
            WorkflowApproveCommand().execute(self.params, flow_uid=FLOW_UID, entitlement=['s3-builds:read'])
        self.assertIn("The user can't approve their own entitlement request", str(cm.exception))

    def test_plain_approve_is_unchanged(self):
        router = self.patch_router()

        WorkflowApproveCommand().execute(self.params, flow_uid=FLOW_UID, format='json')

        [call] = router.call_args_list
        self.assertEqual('approve_or_deny_workflow_access', call.args[1])
        expected = workflow_pb2.WorkflowApprovalOrDenial(flowUid=FLOW_UID_BYTES, deny=False)
        self.assertEqual(expected.SerializeToString(), call.kwargs['rq_proto'].SerializeToString())
        self.assertEqual({'status': 'success', 'flow_uid': FLOW_UID, 'action': 'approved'}, self.json_output())

    def test_entitlement_option_before_a_flow_uid_starting_with_a_dash(self):
        from keepercommander.commands.workflow.helpers import fix_dash_uid_args
        parser = WorkflowApproveCommand().get_parser()
        fixed = fix_dash_uid_args(parser, '--entitlement s3:read -abc')
        args = parser.parse_args(fixed.split())
        self.assertEqual(('-abc', ['s3:read']), (args.flow_uid, args.entitlement))


# ---------------------------------------------------------------------------
# pam workflow pending
# ---------------------------------------------------------------------------

class TestPendingEntitlements(_CommandTest):

    def requests(self, with_entitlements=True):
        response = workflow_pb2.ApprovalRequests()
        wf = response.workflows.add()
        wf.flowUid = FLOW_UID_BYTES
        wf.user = 'bob@example.com'
        wf.resource.value = RECORD_UID_BYTES
        wf.resource.name = 'AWS prod'
        if with_entitlements:
            wf.kind = workflow_pb2.WK_ENTITLEMENT
            wf.entitlements.extend([_entitlement('s3-builds', workflow_pb2.EAL_READ, workflow_pb2.EAL_WRITE)])
        return response

    def run_pending(self, response, **kwargs):
        self.patch_router(side_effect=[response, _state(started=False)])
        WorkflowGetApprovalRequestsCommand().execute(self.params, **kwargs)

    def test_json_carries_the_requested_entitlements(self):
        self.patch_definitions(DEFINITIONS)
        self.run_pending(self.requests(), format='json')

        [request] = self.json_output()['requests']
        self.assertEqual([{'id': 's3-builds', 'name': 'Build bucket',
                           'requested_access_level': 'write', 'access_level': 'read'}], request['entitlements'])

    def test_table_has_an_entitlements_column(self):
        self.patch_definitions(DEFINITIONS)
        self.run_pending(self.requests())

        out = self.stdout.getvalue()
        self.assertIn('Entitlements', out)
        self.assertIn('Build bucket (s3-builds): read, requested write', out)

    def test_requests_without_entitlements_are_unchanged(self):
        loader = self.patch_definitions(DEFINITIONS)
        self.run_pending(self.requests(with_entitlements=False), format='json')

        [request] = self.json_output()['requests']
        self.assertNotIn('entitlements', request)
        loader.assert_not_called()

        self.stdout.truncate(0)
        self.stdout.seek(0)
        self.run_pending(self.requests(with_entitlements=False))
        self.assertNotIn('Entitlements', self.stdout.getvalue())


# ---------------------------------------------------------------------------
# pam workflow state / my-access
# ---------------------------------------------------------------------------

class TestGrantDecryption(unittest.TestCase):

    def test_the_gateways_grant_decrypts_with_the_record_key(self):
        grant, error = ent.decrypt_grant(_params(), RECORD_UID, _gateway_encrypted_grant())
        self.assertIsNone(error)
        self.assertEqual(GRANT, grant)

    def test_a_known_ciphertext_decrypts(self):
        iv = bytes(range(100, 112))
        encrypted = CryptoUtils.encrypt_aes(b'{"entitlements": [], "access": {"accountId": "1"}}', RECORD_KEY, iv)
        self.assertEqual(iv, encrypted[:12])

        grant, error = ent.decrypt_grant(_params(), RECORD_UID, encrypted)

        self.assertEqual(({'entitlements': [], 'access': {'accountId': '1'}}, None), (grant, error))

    def test_another_key_does_not_decrypt(self):
        grant, error = ent.decrypt_grant(_params(), RECORD_UID, _gateway_encrypted_grant(key=b'\x09' * 32))
        self.assertEqual((None, 'Unable to decrypt'), (grant, error))

    def test_without_the_record_key(self):
        params = _params()
        params.record_cache = {}
        self.assertEqual((None, 'Record key not available'),
                         ent.decrypt_grant(params, RECORD_UID, _gateway_encrypted_grant()))

    def test_no_grant(self):
        self.assertEqual((None, None), ent.decrypt_grant(_params(), RECORD_UID, b''))


class TestStateEntitlements(_CommandTest):

    def setUp(self):
        super().setUp()
        self.record = _record()
        self.exempt = patch(f'{STATE}.is_workflow_exempt', return_value=False)
        for p in (patch(f'{STATE}.RecordResolver.resolve', return_value=(RECORD_UID, self.record)), self.exempt):
            p.start()
            self.addCleanup(p.stop)

    def run_state(self, response, **kwargs):
        self.patch_router(return_value=response)
        WorkflowGetStateCommand().execute(self.params, record='AWS prod', **kwargs)

    def test_json_with_a_grant(self):
        self.patch_definitions(DEFINITIONS)
        self.run_state(_granted_state(), format='json')

        result = self.json_output()
        self.assertEqual([
            {'id': 's3-builds', 'name': 'Build bucket', 'requested_access_level': 'write', 'access_level': 'read',
             'status': 'granted', 'resources': ['arn:aws:s3:::builds', 'arn:aws:s3:::builds/*'],
             'denial_reason': None},
            {'id': 'ec2-read', 'name': 'EC2 read', 'requested_access_level': 'read', 'access_level': 'read',
             'status': 'no_resources', 'resources': [], 'denial_reason': None},
        ], result['entitlements'])
        self.assertEqual({'user_arn': 'arn:aws:iam::123456789012:user/alice', 'account_id': '123456789012',
                          'policy_arns': GRANT['access']['policyArns']}, result['grant'])
        self.assertNotIn('grant_error', result)
        self.assertEqual('Started', result['stage'])

    def test_json_before_the_grant(self):
        self.patch_definitions(DEFINITIONS)
        self.run_state(_state([_entitlement('s3-builds', workflow_pb2.EAL_NONE, workflow_pb2.EAL_WRITE)],
                              started=False), format='json')

        result = self.json_output()
        self.assertEqual([{'id': 's3-builds', 'name': 'Build bucket', 'requested_access_level': 'write',
                           'access_level': 'none', 'status': None, 'resources': [], 'denial_reason': None}],
                         result['entitlements'])
        self.assertNotIn('grant', result)

    def test_names_come_from_the_grant_without_definitions(self):
        self.patch_definitions(side_effect=RuntimeError('graph unavailable'))
        self.run_state(_granted_state(), format='json')

        self.assertEqual(['Build bucket', 'EC2 read'], [e['name'] for e in self.json_output()['entitlements']])

    def test_denied_entitlements_and_their_reason(self):
        self.patch_definitions([])
        grant = {'entitlements': [{'id': 'gone', 'name': None, 'accessLevel': 'read', 'status': 'denied',
                                   'resources': [], 'reason': 'not_configured'}],
                 'access': {}}
        self.run_state(_state([_entitlement('gone', workflow_pb2.EAL_READ)], _gateway_encrypted_grant(grant)))

        out = self.stdout.getvalue()
        self.assertIn('Denied (not on the record)', out)
        result_line = [line for line in out.splitlines() if line.startswith('gone')]
        self.assertEqual(1, len(result_line))
        self.assertNotIn('Granted access', out, 'a grant without access details prints none')

    def test_a_grant_that_does_not_decrypt(self):
        self.patch_definitions(DEFINITIONS)
        self.run_state(_state([_entitlement('s3-builds', workflow_pb2.EAL_READ)],
                              _gateway_encrypted_grant(key=b'\x09' * 32)), format='json')

        result = self.json_output()
        self.assertEqual('Unable to decrypt', result['grant_error'])
        self.assertNotIn('grant', result)
        self.assertIsNone(result['entitlements'][0]['status'])

    def test_table_with_a_grant(self):
        self.patch_definitions(DEFINITIONS)
        self.run_state(_granted_state())

        out = self.stdout.getvalue()
        for text in ('Entitlements:', 'Entitlement ID', 'Requested', 'Approved', 'Status', 'Resources',
                     's3-builds', 'Build bucket', 'Granted', 'No matching resources', 'arn:aws:s3:::builds/*',
                     'Granted access:', 'User ARN: arn:aws:iam::123456789012:user/alice',
                     'Account: 123456789012', GRANT['access']['policyArns'][0]):
            self.assertIn(text, out)

    def test_table_before_the_grant(self):
        self.patch_definitions(DEFINITIONS)
        self.run_state(_state([_entitlement('s3-builds', workflow_pb2.EAL_READ, workflow_pb2.EAL_WRITE)],
                              started=False))

        out = self.stdout.getvalue()
        self.assertIn('Entitlements:', out)
        self.assertIn('Build bucket', out)
        self.assertNotIn('Status', out)
        self.assertNotIn('Granted access', out)

    def test_an_owner_sees_their_entitlement_workflow(self):
        self.patch_definitions(DEFINITIONS)
        with patch(f'{STATE}.is_workflow_exempt', return_value=True):
            self.run_state(_granted_state(), format='json')

        self.assertEqual(['s3-builds', 'ec2-read'], [e['id'] for e in self.json_output()['entitlements']])

    def test_an_owner_without_an_entitlement_workflow_is_exempt(self):
        with patch(f'{STATE}.is_workflow_exempt', return_value=True):
            self.run_state(_state(), format='json')

        self.assertEqual('exempt', self.json_output()['status'])

    def test_an_owner_of_another_record_type_is_exempt_without_a_call(self):
        self.record.type_name = 'pamMachine'
        router = self.patch_router()
        with patch(f'{STATE}.is_workflow_exempt', return_value=True):
            WorkflowGetStateCommand().execute(self.params, record='AWS prod', format='json')

        router.assert_not_called()
        self.assertEqual('exempt', self.json_output()['status'])

    def test_state_without_entitlements_is_unchanged(self):
        loader = self.patch_definitions(DEFINITIONS)
        self.run_state(_state(), format='json')

        result = self.json_output()
        self.assertEqual({'flow_uid', 'record_uid', 'record_name', 'stage', 'conditions', 'escalated',
                          'checked_out_by', 'can_force_checkin', 'started_on', 'expires_on', 'approved_by'},
                         set(result))
        loader.assert_not_called()

        self.stdout.truncate(0)
        self.stdout.seek(0)
        self.run_state(_state())
        self.assertNotIn('Entitlements', self.stdout.getvalue())


class TestMyAccessEntitlements(_CommandTest):

    def access_state(self, *states):
        response = workflow_pb2.UserAccessState()
        for state in states:
            state.status.checkedOutBy = 'alice@example.com'
            response.workflows.add().CopyFrom(state)
        return response

    def run_my_access(self, response, **kwargs):
        router = self.patch_router(return_value=response)
        WorkflowGetUserAccessStateCommand().execute(self.params, **kwargs)
        return router

    def test_json_with_a_grant(self):
        loader = self.patch_definitions(DEFINITIONS)
        plain = _state()
        plain.flowUid = b'\x03' * 16
        router = self.run_my_access(self.access_state(_granted_state(), plain), format='json')

        entitlement_wf, plain_wf = self.json_output()['workflows']
        self.assertEqual(['granted', 'no_resources'], [e['status'] for e in entitlement_wf['entitlements']])
        self.assertEqual('Build bucket', entitlement_wf['entitlements'][0]['name'])
        self.assertEqual('123456789012', entitlement_wf['grant']['account_id'])
        self.assertNotIn('entitlements', plain_wf)
        self.assertNotIn('grant', plain_wf)
        self.assertEqual(1, router.call_count, 'the grant is decrypted locally')
        loader.assert_called_once_with(self.params, RECORD_UID)

    def test_table_shows_each_entitlement_workflow_after_the_table(self):
        self.patch_definitions(DEFINITIONS)
        self.run_my_access(self.access_state(_granted_state()))

        out = self.stdout.getvalue()
        self.assertIn(f'Entitlements: AWS prod ({RECORD_UID}), flow {FLOW_UID}', out)
        self.assertIn('arn:aws:s3:::builds', out)
        self.assertIn('User ARN: arn:aws:iam::123456789012:user/alice', out)

    def test_table_without_a_grant(self):
        self.patch_definitions(DEFINITIONS)
        self.run_my_access(self.access_state(
            _state([_entitlement('s3-builds', workflow_pb2.EAL_WRITE)], started=False)))

        out = self.stdout.getvalue()
        self.assertIn('Entitlements: AWS prod', out)
        self.assertNotIn('Granted access', out)

    def test_workflows_without_entitlements_are_unchanged(self):
        loader = self.patch_definitions(DEFINITIONS)
        self.run_my_access(self.access_state(_state()))

        self.assertNotIn('Entitlements', self.stdout.getvalue())
        loader.assert_not_called()


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

class TestParsing(unittest.TestCase):

    def test_request_spec(self):
        self.assertEqual(('s3-builds', None), ent.parse_request_spec('s3-builds'))
        self.assertEqual(('s3-builds', workflow_pb2.EAL_ADMIN), ent.parse_request_spec(' s3-builds:Admin '))
        self.assertEqual(('a:b', workflow_pb2.EAL_READ), ent.parse_request_spec('a:b:read'))
        self.assertEqual(('a:b', None), ent.parse_request_spec('a:b', known_ids=['a:b']))

    def test_approval_spec(self):
        self.assertEqual([('a:b', workflow_pb2.EAL_NONE), ('c', workflow_pb2.EAL_WRITE)],
                         ent.parse_approval_specs(['a:b:none', 'c:WRITE']))

    def test_definition_level_in_any_case(self):
        self.assertEqual(workflow_pb2.EAL_WRITE, ent.definition_level({'accessLevel': 'Write'}))
        self.assertIsNone(ent.definition_level({'accessLevel': 'owner'}))
        self.assertIsNone(ent.definition_level(None))

    def test_level_names_match_the_proto(self):
        self.assertEqual({'none': 0, 'read': 1, 'write': 2, 'admin': 3}, ent.APPROVAL_LEVELS)
        self.assertEqual('unknown (7)', ent.level_name(7))


if __name__ == '__main__':
    unittest.main()
