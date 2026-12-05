"""``workflow_apply._reconcile_approvers``: an approver whose escalation changed is replaced (QA 2026-11-19)."""
import unittest
from unittest.mock import MagicMock, patch

from keepercommander import utils
from keepercommander.commands.pam_import import workflow_apply as wa
from keepercommander.proto import workflow_pb2

RECORD = utils.base64_url_decode(utils.generate_uid())


def existing(email, escalation=False, after_ms=0):
    approver = workflow_pb2.WorkflowApprover()
    approver.user = email
    approver.escalation = escalation
    if after_ms:
        approver.escalationAfterMs = after_ms
    return approver


def wanted(email, escalation=False, after_ms=0):
    return {'principal_type': 'user', 'email': email, 'team_uid_b64': None, 'escalation': escalation,
            'escalation_after_ms': after_ms}


class TestReconcileApprovers(unittest.TestCase):
    def run_reconcile(self, have, want):
        calls = []

        def post(_params, endpoint, rq_proto=None, **_kw):
            calls.append((endpoint, [(a.user, a.escalation, a.escalationAfterMs) for a in rq_proto.approvers]))

        with patch.object(wa, '_post_with_throttle_retry', side_effect=post):
            wa._reconcile_approvers(MagicMock(), RECORD, 'M1', have, want)
        return calls

    def test_an_unchanged_approver_makes_no_call(self):
        self.assertEqual(self.run_reconcile([existing('a@x.com', True, 7200000)], [wanted('a@x.com', True, 7200000)]), [])

    def test_a_changed_escalation_is_replaced(self):
        calls = self.run_reconcile([existing('a@x.com')], [wanted('a@x.com', True, 7200000)])
        self.assertEqual(calls, [('delete_workflow_approvers', [('a@x.com', False, 0)]),
                                 ('add_workflow_approvers', [('a@x.com', True, 7200000)])])

    def test_a_changed_delay_is_replaced_and_the_delay_of_an_off_escalation_is_ignored(self):
        calls = self.run_reconcile([existing('a@x.com', True, 3600000)], [wanted('a@x.com', True, 7200000)])
        self.assertEqual([c[0] for c in calls], ['delete_workflow_approvers', 'add_workflow_approvers'])
        self.assertEqual(self.run_reconcile([existing('a@x.com', False, 5)], [wanted('a@x.com', False, 0)]), [])

    def test_new_and_removed_approvers_still_work(self):
        calls = self.run_reconcile([existing('old@x.com')], [wanted('new@x.com')])
        self.assertEqual(calls, [('delete_workflow_approvers', [('old@x.com', False, 0)]),
                                 ('add_workflow_approvers', [('new@x.com', False, 0)])])



class TestFailedReplaceIsRolledBack(unittest.TestCase):
    """KC-1571 review item 15: delete + add is two calls; a failed add must not leave the approver deleted."""

    def run_reconcile(self, have, want, fail_add_times):
        calls = []
        adds = []

        def post(_params, endpoint, rq_proto=None, **_kw):
            calls.append((endpoint, [(a.user, a.escalation, a.escalationAfterMs) for a in rq_proto.approvers]))
            if endpoint == 'add_workflow_approvers':
                adds.append(1)
                if len(adds) <= fail_add_times:
                    raise RuntimeError('router said no')

        with patch.object(wa, '_post_with_throttle_retry', side_effect=post):
            try:
                wa._reconcile_approvers(MagicMock(), RECORD, 'M1', have, want)
                error = None
            except RuntimeError as err:
                error = str(err)
        return calls, error

    def test_a_failed_add_puts_the_replaced_approver_back(self):
        calls, error = self.run_reconcile([existing('a@x.com')], [wanted('a@x.com', True, 7200000)], 1)
        self.assertEqual(calls, [('delete_workflow_approvers', [('a@x.com', False, 0)]),
                                 ('add_workflow_approvers', [('a@x.com', True, 7200000)]),
                                 ('add_workflow_approvers', [('a@x.com', False, 0)])])      # the old one, unchanged
        self.assertIn('router said no', error)
        self.assertIn('were put back unchanged', error)

    def test_when_the_restore_fails_too_the_error_says_so(self):
        with self.assertLogs(level='ERROR'):
            _, error = self.run_reconcile([existing('a@x.com')], [wanted('a@x.com', True, 7200000)], 2)
        self.assertIn('could NOT be put back', error)

    def test_only_replaced_approvers_are_restored_not_the_removed_ones(self):
        calls, _ = self.run_reconcile([existing('a@x.com'), existing('gone@x.com')],
                                      [wanted('a@x.com', True, 7200000)], 1)
        self.assertEqual(calls[-1], ('add_workflow_approvers', [('a@x.com', False, 0)]))

    def test_a_failed_add_without_a_replacement_is_the_plain_error(self):
        _, error = self.run_reconcile([], [wanted('new@x.com')], 1)
        self.assertEqual(error, 'router said no')


class TestApplyWorkflowApprovers(unittest.TestCase):
    """KC-1571 review item 15: with approvals_needed 0 import deletes every approver, update never does."""

    def opts(self, approvals, approvers):
        from keepercommander.commands.pam_import.base import PamWorkflowOptions
        o = PamWorkflowOptions()
        o.approvals_needed = approvals
        o.approvers = approvers
        return o

    def run_apply(self, opts, stored, **kwargs):
        calls = []
        config = workflow_pb2.WorkflowConfig()
        for a in stored:
            config.approvers.append(a)
        config.parameters.approvalsNeeded = 0

        def post(_params, endpoint, rq_proto=None, rs_type=None, **_kw):
            calls.append((endpoint, [(a.user, a.escalation) for a in getattr(rq_proto, 'approvers', [])]))
            return config if endpoint == 'read_workflow_config' else None

        with patch.object(wa, '_post_with_throttle_retry', side_effect=post), \
                patch.object(wa, 'ensure_can_configure_workflow_settings'):
            wa.apply_workflow(MagicMock(), utils.generate_uid(), 'M1', opts, **kwargs)
        return [c for c in calls if c[0] not in ('read_workflow_config', 'update_workflow_config')]

    def test_import_keeps_deleting_all_approvers_when_no_approval_is_needed(self):
        calls = self.run_apply(self.opts(0, []), [existing('a@x.com'), existing('b@x.com')])
        self.assertEqual(calls, [('delete_workflow_approvers', [('a@x.com', False), ('b@x.com', False)])])

    def test_update_does_not_delete_the_stored_approvers(self):
        # merged options: the stored approvers are in opts.approvers, approvals_needed is 0
        calls = self.run_apply(self.opts(0, [wanted('a@x.com'), wanted('b@x.com')]),
                               [existing('a@x.com'), existing('b@x.com')], reconcile_approvers=True)
        self.assertEqual(calls, [])

    def test_update_adds_a_json_approver_even_with_no_approval_needed(self):
        calls = self.run_apply(self.opts(0, [wanted('a@x.com'), wanted('new@x.com')]), [existing('a@x.com')],
                               reconcile_approvers=True)
        self.assertEqual(calls, [('add_workflow_approvers', [('new@x.com', False)])])

    def test_update_removes_only_what_the_plan_listed(self):
        # graph overwrite: opts.approvers is exactly the JSON's: b is removed (the plan showed that REMOVE)
        calls = self.run_apply(self.opts(0, [wanted('a@x.com')]), [existing('a@x.com'), existing('b@x.com')],
                               reconcile_approvers=True)
        self.assertEqual(calls, [('delete_workflow_approvers', [('b@x.com', False)])])

    def test_the_update_apply_step_asks_for_it(self):
        from keepercommander.commands.pam_import import update_apply as ua
        with patch('keepercommander.commands.pam_import.workflow_apply.apply_workflow') as apply:
            ua._default_workflow(MagicMock())('UID', 'M1', 'OPTS')
        self.assertTrue(apply.call_args.kwargs.get('reconcile_approvers'))


if __name__ == '__main__':
    unittest.main()
