import base64
import json
import os
import tempfile
from types import SimpleNamespace
from unittest import TestCase, mock

from Cryptodome.Cipher import AES
from Cryptodome.Util.Padding import pad

from keepercommander import utils
from keepercommander.importer import imp_exp
from keepercommander.importer.importer import BytesAttachment, Record
from keepercommander.importer.lastpass import vault as lastpass_vault
from keepercommander.importer.lastpass.attachment import LastpassAttachment
from keepercommander.importer.lastpass.attachment_reader import LastpassAttachmentReader
from keepercommander.proto import record_pb2


def v3_record(uid, file_uids=None):
    fields = [{'type': 'login', 'value': ['user']}]
    if file_uids is not None:
        fields.append({'type': 'fileRef', 'value': list(file_uids)})
    return {'record_uid': uid, 'version': 3,
            'data_unencrypted': json.dumps({'type': 'login', 'title': 'Existing', 'fields': fields, 'custom': []})}


def file_record(uid, name, size):
    return {'record_uid': uid, 'version': 4,
            'data_unencrypted': json.dumps({'name': name, 'title': name, 'size': size})}


def import_record(uid, *attachments):
    r = Record()
    r.uid = uid
    r.type = 'login'
    r.title = f'Record {uid}'
    r.attachments = list(attachments)
    return r


class TestCollectAttachmentsToUpload(TestCase):
    def setUp(self):
        self.existing_uid = utils.generate_uid()
        self.file_uid = utils.generate_uid()
        self.params = SimpleNamespace(record_cache={
            self.existing_uid: v3_record(self.existing_uid, [self.file_uid]),
            self.file_uid: file_record(self.file_uid, 'present.txt', 3),
        })

    def test_added_record_uploads_all_attachments(self):
        new_uid = utils.generate_uid()
        r = import_record(new_uid, BytesAttachment('a.txt', b'a'), BytesAttachment('b.txt', b'b'))
        v2, v3 = imp_exp.collect_attachments_to_upload(
            self.params, [r], {new_uid: {'ver': 'v3', 'op': 'add'}}, {})
        self.assertEqual(v2, [])
        self.assertEqual(v3, [r])
        self.assertEqual(len(r.attachments), 2)

    def test_exact_duplicate_uploads_missing_attachments(self):
        # exact duplicate: prepare_record_add_or_update replaced the source uid with the Keeper uid
        present = BytesAttachment('present.txt', b'abc')
        missing = BytesAttachment('missing.png', b'image')
        r = import_record(self.existing_uid, present, missing)
        v2, v3 = imp_exp.collect_attachments_to_upload(
            self.params, [r], {}, {'lastpass-id': self.existing_uid})
        self.assertEqual(v2, [])
        self.assertEqual(v3, [r])
        self.assertEqual(r.uid, self.existing_uid)
        self.assertEqual(r.attachments, [missing])

    def test_exact_duplicate_without_attachments_in_keeper(self):
        bare_uid = utils.generate_uid()
        self.params.record_cache[bare_uid] = v3_record(bare_uid)
        atta = BytesAttachment('cert.pfx', b'pfx')
        r = import_record(bare_uid, atta)
        _, v3 = imp_exp.collect_attachments_to_upload(self.params, [r], {}, {'lastpass-id': bare_uid})
        self.assertEqual(v3, [r])
        self.assertEqual(r.attachments, [atta])

    def test_does_not_modify_shared_attachment_list(self):
        source_list = [BytesAttachment('present.txt', b'abc'), BytesAttachment('missing.png', b'image')]
        r = import_record(self.existing_uid)
        r.attachments = source_list
        imp_exp.collect_attachments_to_upload(self.params, [r], {}, {})
        self.assertEqual(len(source_list), 2)

    def test_all_attachments_present_uploads_nothing(self):
        r = import_record(self.existing_uid, BytesAttachment('present.txt', b'abc'))
        v2, v3 = imp_exp.collect_attachments_to_upload(self.params, [r], {}, {})
        self.assertEqual((v2, v3), ([], []))

    def test_same_name_different_size_is_uploaded(self):
        changed = BytesAttachment('present.txt', b'abcdef')
        r = import_record(self.existing_uid, changed)
        _, v3 = imp_exp.collect_attachments_to_upload(self.params, [r], {}, {})
        self.assertEqual(v3, [r])
        self.assertEqual(r.attachments, [changed])

    def test_unknown_size_matches_by_name(self):
        atta = BytesAttachment('present.txt', b'')
        atta.size = None
        r = import_record(self.existing_uid, atta)
        v2, v3 = imp_exp.collect_attachments_to_upload(self.params, [r], {}, {})
        self.assertEqual((v2, v3), ([], []))

    def test_update_does_not_upload_present_attachments(self):
        missing = BytesAttachment('missing.png', b'image')
        r = import_record(self.existing_uid, BytesAttachment('present.txt', b'abc'), missing)
        _, v3 = imp_exp.collect_attachments_to_upload(
            self.params, [r], {self.existing_uid: {'ver': 'v3', 'op': 'update'}}, {})
        self.assertEqual(v3, [r])
        self.assertEqual(r.attachments, [missing])

    def test_merged_record_uploads_to_matched_record(self):
        # --update matched a Keeper record already claimed by another import record: uid is not replaced
        missing = BytesAttachment('missing.png', b'image')
        r = import_record('lastpass-id', missing)
        _, v3 = imp_exp.collect_attachments_to_upload(self.params, [r], {}, {'lastpass-id': self.existing_uid})
        self.assertEqual(v3, [r])
        self.assertEqual(r.uid, self.existing_uid)

    def test_same_attachment_from_two_records_is_queued_once(self):
        r1 = import_record(self.existing_uid, BytesAttachment('missing.png', b'image'))
        r2 = import_record('lastpass-id', BytesAttachment('missing.png', b'image'))
        _, v3 = imp_exp.collect_attachments_to_upload(
            self.params, [r1, r2], {}, {'lastpass-id': self.existing_uid})
        self.assertEqual(v3, [r1])

    def test_existing_v2_record(self):
        v2_uid = utils.generate_uid()
        self.params.record_cache[v2_uid] = {
            'record_uid': v2_uid, 'version': 2, 'data_unencrypted': '{}',
            'extra_unencrypted': json.dumps({'files': [{'id': 'f1', 'name': 'present.txt', 'size': 3}]}),
        }
        missing = BytesAttachment('missing.png', b'image')
        r = import_record(v2_uid, BytesAttachment('present.txt', b'abc'), missing)
        v2, v3 = imp_exp.collect_attachments_to_upload(self.params, [r], {}, {})
        self.assertEqual(v3, [])
        self.assertEqual(v2, [(v2_uid, missing)])

    def test_unmatched_record_logs_warning(self):
        r = import_record('lastpass-id', BytesAttachment('lost.png', b'image'))
        with self.assertLogs(level='WARNING') as logs:
            v2, v3 = imp_exp.collect_attachments_to_upload(self.params, [r], {}, {})
        self.assertEqual((v2, v3), ([], []))
        self.assertIn('lost.png', logs.output[0])


class TestUploadV3Attachments(TestCase):
    def test_continues_after_chunk_without_files(self):
        uid1 = utils.generate_uid()
        uid2 = utils.generate_uid()
        params = SimpleNamespace(
            record_cache={uid1: v3_record(uid1), uid2: v3_record(uid2)},
            data_key=utils.generate_aes_key(),
        )
        empty_files = [BytesAttachment(f'empty{i}.txt', b'') for i in range(imp_exp.FILE_ATTACHMENT_CHUNK + 1)]
        records = [import_record(uid1, *empty_files), import_record(uid2, BytesAttachment('data.bin', b'data'))]

        with mock.patch.object(imp_exp.api, 'communicate_rest',
                               return_value=record_pb2.FilesAddResponse()) as communicate_rest, \
                mock.patch.object(imp_exp.api, 'update_records_v3'), \
                self.assertLogs(level='WARNING') as logs:
            imp_exp.upload_v3_attachments(params, records)

        communicate_rest.assert_called_once()
        rq = communicate_rest.call_args[0][1]
        self.assertEqual(len(rq.files), 1)
        self.assertTrue(any('empty0.txt' in x and 'empty' in x for x in logs.output))

    def test_unknown_size_logs_warning(self):
        uid = utils.generate_uid()
        params = SimpleNamespace(record_cache={uid: v3_record(uid)}, data_key=utils.generate_aes_key())
        atta = BytesAttachment('unknown.bin', b'')
        atta.size = None
        with mock.patch.object(imp_exp.api, 'communicate_rest') as communicate_rest, \
                self.assertLogs(level='WARNING') as logs:
            imp_exp.upload_v3_attachments(params, [import_record(uid, atta)])
        communicate_rest.assert_not_called()
        self.assertIn('unknown.bin', logs.output[0])


def lastpass_encrypt(data, key):
    iv = os.urandom(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    encrypted = cipher.encrypt(pad(base64.b64encode(data), AES.block_size))
    return b'!' + base64.b64encode(iv) + b'|' + base64.b64encode(encrypted)


class TestLastpassAttachments(TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.key = os.urandom(32)
        self.parent = SimpleNamespace(attachments=[], attach_key=self.key, shared_folder=None, name=b'Record')

    def tearDown(self):
        self.tmpdir.cleanup()

    def make_attachment(self, file_id='1001', content=None):
        encrypted = lastpass_encrypt(content, self.key) if content is not None else b''
        atta = LastpassAttachment(file_id, self.parent, 'image/png', 'storage', len(encrypted), 'mfa.png')
        self.parent.attachments.append(atta)
        if content is not None:
            atta.tmpfile = os.path.join(self.tmpdir.name, file_id)
            with open(atta.tmpfile, 'wb') as f:
                f.write(encrypted)
        return atta

    def test_reader_close_sets_size_once(self):
        content = os.urandom(20000)
        atta = self.make_attachment(content=content)
        with atta.open() as src:
            self.assertEqual(src.read(), content)
        self.assertEqual(atta.size, len(content))

        reader = LastpassAttachmentReader(atta)
        reader.read(10)
        reader.close()
        self.assertTrue(reader.closed)
        self.assertEqual(atta.size, 10)
        atta.size = len(content)
        reader.close()
        self.assertEqual(atta.size, len(content))

    def test_http_failure_skips_attachment_with_cached_size(self):
        atta = self.make_attachment()
        with open(os.path.join(self.tmpdir.name, lastpass_vault.DECRYPTED_SIZE_FILENAME), 'w') as f:
            json.dump({atta.file_id: 123}, f)

        vault = object.__new__(lastpass_vault.Vault)
        vault.attachments = [atta]
        with mock.patch.object(lastpass_vault.fetcher, 'stream_attachment', return_value=None):
            vault.process_attachments(session=None, tmpdir=self.tmpdir.name)

        self.assertEqual(vault.attachments, [])
        self.assertEqual(self.parent.attachments, [])
