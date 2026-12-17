"""KC-1571 review item 11: the vault update is retried per chunk, and Step 1b sends what it can.

* `execute_records_update_with_retry` / `execute_nsf_records_update_with_retry`: a throttle on chunk N re-sends only chunk
  N (the records of chunk 1 have a new revision: sending them again fails with "out of sync").
* Step 1b (`apply_deferred_ref_updates`): a record that cannot be prepared, or a failed classic call, does not stop the
  other records; the records of the chunks the server accepted are kept.
"""
import unittest
from unittest.mock import MagicMock, patch

from keepercommander import utils, vault
from keepercommander.commands.pam_import import throttle_retry
from keepercommander.commands.pam_import.batch_nsf import execute_nsf_records_update_with_retry
from keepercommander.commands.pam_import.deferred_refs import DeferredRefUpdate, apply_deferred_ref_updates
from keepercommander.commands.pam_import.throttle_retry import ChunkedAddError, execute_records_update_with_retry
from keepercommander.error import KeeperApiError
from keepercommander.proto import record_pb2

THROTTLE = KeeperApiError(403, 'Throttled: too many requests, try again in 1 second')
BN = 'keepercommander.commands.pam_import.batch_nsf.'
DR = 'keepercommander.commands.pam_import.deferred_refs.'


def status(uid, st=record_pb2.RS_SUCCESS):
    rs = record_pb2.RecordModifyStatus()
    rs.record_uid = utils.base64_url_decode(uid)
    rs.status = st
    return rs


def pbs(count):
    out = []
    for _ in range(count):
        pb = record_pb2.RecordUpdate()
        pb.record_uid = utils.base64_url_decode(utils.generate_uid())
        out.append(pb)
    return out


class _Params:
    rest_context = None


class TestPerChunkRetry(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(throttle_retry.time, 'sleep')
        self.sleep = patcher.start()
        self.addCleanup(patcher.stop)

    def test_classic_update_resends_only_the_throttled_chunk(self):
        records = pbs(1500)
        sent = []

        def update(params, chunk, status_type='record'):
            sent.append([bytes(r.record_uid) for r in chunk])
            if len(sent) == 2:
                raise THROTTLE                                   # chunk 2, first attempt
            return [status(utils.base64_url_encode(r.record_uid)) for r in chunk]

        with patch('keepercommander.importer.imp_exp.execute_records_update', side_effect=update):
            out = execute_records_update_with_retry(_Params(), records)
        self.assertEqual([len(s) for s in sent], [999, 501, 501])        # chunk 1 is NOT sent again
        self.assertEqual(sent[1], sent[2])
        self.assertEqual(len(out), 1500)
        self.sleep.assert_called()

    def test_nsf_update_resends_only_the_throttled_chunk(self):
        records = pbs(1500)
        sent = []

        def update(params, chunk, security_data_key_type=None):
            sent.append(len(chunk))
            if len(sent) == 2:
                raise THROTTLE
            return MagicMock(records=[status(utils.base64_url_encode(r.record_uid)) for r in chunk])

        with patch(BN + 'record_update_v3', side_effect=update), patch(BN + 'get_security_data_key_type', return_value=1):
            out = execute_nsf_records_update_with_retry(_Params(), records, status_type=None)
        self.assertEqual(sent, [999, 501, 501])
        self.assertEqual(len(out), 1500)

    def test_a_non_throttle_error_carries_the_results_of_the_accepted_chunks(self):
        records = pbs(1500)
        calls = []

        def update(params, chunk, status_type='record'):
            calls.append(len(chunk))
            if len(calls) == 2:
                raise RuntimeError('server said no')
            return [status(utils.base64_url_encode(r.record_uid)) for r in chunk]

        with patch('keepercommander.importer.imp_exp.execute_records_update', side_effect=update):
            with self.assertRaises(ChunkedAddError) as ctx:
                execute_records_update_with_retry(_Params(), records)
        self.assertEqual(len(ctx.exception.results), 999)
        self.assertEqual(str(ctx.exception.cause), 'server said no')
        self.assertEqual(str(ctx.exception), 'server said no')
        self.assertEqual(calls, [999, 501])

    def test_a_small_update_is_one_call(self):
        records = pbs(3)
        with patch('keepercommander.importer.imp_exp.execute_records_update',
                   return_value=[status(utils.base64_url_encode(r.record_uid)) for r in records]) as upd:
            out = execute_records_update_with_retry(_Params(), records, status_type='x')
        self.assertEqual((upd.call_count, len(out)), (1, 3))
        self.assertEqual(upd.call_args.kwargs['status_type'], 'x')


class TestStep1bSendsWhatItCan(unittest.TestCase):
    def setUp(self):
        self.uids = [utils.generate_uid() for _ in range(4)]
        self.deferred = [DeferredRefUpdate(record_uid=uid, settings_field='pamSettings',
                                           json_path=('connection', 'userRecords'), value=['U' * 22])
                         for uid in self.uids]
        self.params = MagicMock()
        self.params.enterprise_ec_key = None
        self.missing = set()
        self.nsf = set()

    def record(self, _params, uid):
        if uid in self.missing:
            return None
        rec = vault.TypedRecord()
        rec.record_uid = uid
        rec.revision = 1
        rec.record_key = b'0' * 32
        rec.type_name = 'pamMachine'
        rec.custom.append(vault.TypedField.new_field(
            'pamSettings', [{'allowSupplyHost': False, 'portForward': {}, 'connection': {}}], ''))
        return rec

    def run_it(self, classic=None, nsf=None):
        """classic / nsf: the side_effect of the send; returns (summary, classic mock, nsf mock, sync mock)."""
        def all_ok(_params, sent, label=''):
            return [status(utils.base64_url_encode(r.record_uid)) for r in sent]

        with patch(DR + 'load_pam_record', side_effect=self.record), \
                patch(DR + 'is_pam_nsf_record', side_effect=lambda _p, uid: uid in self.nsf), \
                patch(DR + '_filter_applicable_deferrals', side_effect=lambda _p, items: (items, [])), \
                patch(DR + 'execute_records_update_with_retry', side_effect=classic or all_ok) as classic_mock, \
                patch(DR + 'execute_nsf_records_update_with_retry', side_effect=nsf or all_ok) as nsf_mock, \
                patch(DR + 'sync_down_after_batch') as sync:
            with self.assertLogs(level='ERROR') if (classic or nsf) else _Null():
                summary = apply_deferred_ref_updates(self.params, self.deferred)
        return summary, classic_mock, nsf_mock, sync

    def test_all_good(self):
        summary, classic, nsf, sync = self.run_it()
        self.assertEqual(summary.failures, [])
        self.assertEqual(len(classic.call_args.args[1]), 4)
        nsf.assert_not_called()
        sync.assert_called_once()

    def test_a_record_that_cannot_be_prepared_does_not_stop_the_others(self):
        self.missing = {self.uids[1]}
        summary, classic, _nsf, sync = self.run_it()
        self.assertEqual(summary.failures, [(self.uids[1], 'record not found in vault')])
        self.assertEqual(len(classic.call_args.args[1]), 3)              # the other three are sent
        sync.assert_called_once()                                        # and read back

    def test_nothing_to_send_and_a_failure_does_not_sync(self):
        self.missing = set(self.uids)
        summary, classic, nsf, sync = self.run_it()
        self.assertEqual(len(summary.failures), 4)
        classic.assert_not_called()
        nsf.assert_not_called()
        sync.assert_not_called()

    def test_a_failed_classic_call_does_not_stop_the_nsf_records(self):
        self.nsf = {self.uids[2], self.uids[3]}

        def classic(_params, sent, label=''):
            raise RuntimeError('classic is down')

        summary, _classic, nsf, sync = self.run_it(classic=classic)
        self.assertEqual(len(nsf.call_args.args[1]), 2)                  # still sent
        self.assertEqual(sorted(uid for uid, _ in summary.failures), sorted(self.uids[:2]))
        self.assertTrue(all(why == 'update was not sent: classic is down' for _, why in summary.failures))
        sync.assert_called_once()

    def test_the_records_of_the_accepted_chunks_are_kept(self):
        accepted = []

        def classic(_params, sent, label=''):
            accepted.append(utils.base64_url_encode(sent[0].record_uid))
            raise ChunkedAddError([status(accepted[0])], RuntimeError('chunk 2 failed'))

        summary, _classic, _nsf, sync = self.run_it(classic=classic)
        self.assertEqual(sorted(uid for uid, _ in summary.failures), sorted(set(self.uids) - set(accepted)))
        self.assertEqual(len(summary.failures), 3)
        self.assertTrue(all('update was not sent: chunk 2 failed' == why for _, why in summary.failures))
        sync.assert_called_once()

    def test_a_failed_nsf_call_is_reported_too(self):
        self.nsf = {self.uids[0]}

        def nsf(_params, sent, label=''):
            raise RuntimeError('nsf is down')

        summary, classic, _nsf, _sync = self.run_it(nsf=nsf)
        self.assertEqual(summary.failures, [(self.uids[0], 'update was not sent: nsf is down')])
        self.assertEqual(len(classic.call_args.args[1]), 3)


class _Null:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


if __name__ == '__main__':
    unittest.main()
