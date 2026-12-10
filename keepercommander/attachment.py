#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Contact: ops@keepersecurity.com
#
import abc
import contextlib
import io
import json
import logging
import mimetypes
import os
import shutil
from typing import BinaryIO, Iterator, Optional, List, Union, Dict

import requests

from . import crypto, api, utils
from .params import KeeperParams
from .proto import record_pb2, record_details_pb2
from .record_facades import FileRefRecordFacade
from .vault import KeeperRecord, PasswordRecord, TypedRecord, FileRecord, AttachmentFile, AttachmentFileThumb


def prepare_attachment_download(params, record_uid, attachment_name=None):
    # type: (KeeperParams, str, Optional[str]) -> Iterator[AttachmentDownloadRequest]
    record = _load_attachment_record(params, record_uid)
    if not record:
        logging.warning('Record UID \"%s\" not found.', record_uid)
        return

    if record.version in {3, 4}:
        rq = record_pb2.FilesGetRequest()
        rq.for_thumbnails = False
        file_records = {}
        if isinstance(record, FileRecord):
            file_records[record.record_uid] = (record.record_key, record.name)
            rq.record_uids.append(utils.base64_url_decode(record.record_uid))
        elif isinstance(record, TypedRecord):
            typed_field = record.get_typed_field('fileRef')
            if typed_field and isinstance(typed_field.value, list):
                for file_uid in typed_field.value:
                    if not isinstance(file_uid, str) or not file_uid:
                        continue
                    file_record = _load_attachment_record(params, file_uid)
                    # Safe short-circuit: non-file records (including None)
                    # do not have ``record_key`` and are handled by the
                    # linked-record fallback below.
                    if not isinstance(file_record, FileRecord) or not file_record.record_key:
                        if isinstance(file_record, FileRecord):
                            logging.debug(
                                'Attachment record %s is cached without a usable key; '
                                'trying linked record data from parent %s',
                                file_uid, record_uid)
                        else:
                            logging.debug(
                                'No usable attachment record %s is available; '
                                'trying linked record data from parent %s',
                                file_uid, record_uid)
                        linked_file_record = load_linked_attachment_record(
                            params, record_uid, file_uid, parent_record=record)
                        if isinstance(linked_file_record, FileRecord):
                            file_record = linked_file_record
                            if not file_record.record_key:
                                logging.debug(
                                    'Linked attachment record %s did not contain a usable key; '
                                    'trying cached record-link keys',
                                    file_uid)
                        else:
                            logging.debug(
                                'Linked attachment record %s could not be loaded; '
                                'trying cached record-link keys',
                                file_uid)
                    file_key = file_record.record_key if isinstance(file_record, FileRecord) else None
                    if not file_key:
                        logging.debug(
                            'No key available from attachment record %s; checking cached '
                            'parent-to-file record-link keys',
                            file_uid)
                        file_key = _get_linked_record_key(params, record_uid, file_uid, record.record_key)
                    if not file_key:
                        logging.warning(
                            'Unable to access attachment \"%s\" on record \"%s\": no usable '
                            'parent-to-file record-link key is available. The attachment '
                            'must be shared with this user, or sync must provide the link key.',
                            file_uid, record_uid)
                        continue
                    title = file_record.name if isinstance(file_record, FileRecord) else file_uid
                    display_title = file_record.title if isinstance(file_record, FileRecord) else ''
                    if attachment_name and attachment_name not in (file_uid, title, display_title) and \
                            attachment_name.lower() not in (title.lower(), display_title.lower()):
                        continue
                    file_records[file_uid] = (file_key, title)
                    rq.record_uids.append(utils.base64_url_decode(file_uid))

        if len(rq.record_uids) > 0:
            rs = api.communicate_rest(params, rq, 'vault/files_download', rs_type=record_pb2.FilesGetResponse)
            for file_status in rs.files:
                file_uid = utils.base64_url_encode(file_status.record_uid)
                if file_status.status == record_pb2.FG_SUCCESS:
                    file_info = file_records.get(file_uid)
                    if file_info:
                        file_key, title = file_info
                        adr = AttachmentDownloadRequest()
                        adr.file_id = file_uid
                        adr.url = file_status.url
                        adr.success_status_code = file_status.success_status_code
                        adr.encryption_key = file_key
                        adr.title = title
                        adr.is_gcm_encrypted = file_status.fileKeyType == record_pb2.ENCRYPTED_BY_DATA_KEY_GCM
                        yield adr
                else:
                    logging.warning('Error requesting download URL for file \"%s\"', file_uid)
    elif record.version == 2:
        attachments = []   # type: List[AttachmentFile]
        if isinstance(record, PasswordRecord):
            for atta in (record.attachments or []):
                if attachment_name:
                    if attachment_name != atta.id and attachment_name.lower() != atta.title.lower() and \
                            attachment_name.lower() != atta.name.lower():
                        continue
                attachments.append(atta)
        if len(attachments) > 0:
            rq = {
                'command': 'request_download',
                'file_ids': [x.id for x in attachments],
            }
            api.resolve_record_access_path(params, record_uid, path=rq)
            rs = api.communicate(params, rq)

            if rs['result'] == 'success':
                for attachment, dl in zip(attachments, rs['downloads']):
                    if 'url' in dl:
                        adr = AttachmentDownloadRequest()
                        adr.file_id = attachment.id
                        adr.title = attachment.name
                        adr.url = dl['url']
                        adr.encryption_key = utils.base64_url_decode(attachment.key)
                        adr.is_gcm_encrypted = False
                        yield adr


def _load_attachment_record(params, record_uid):
    """Load a record from the classic cache or the decrypted NSF cache."""
    try:
        record = KeeperRecord.load(params, record_uid)
    except (KeyError, TypeError, ValueError):
        # A partial cache entry should not prevent trying NSF's decrypted data.
        record = None
    if record:
        return record

    nsf_records = getattr(params, 'nested_share_records', None) or {}
    nsf_data = getattr(params, 'nested_share_record_data', None) or {}
    record_meta = nsf_records.get(record_uid) or {}
    data = (nsf_data.get(record_uid) or {}).get('data_json')
    if not isinstance(data, dict):
        return None

    # NSF records are synced as metadata and decrypted data separately. Build
    # the same shape KeeperRecord.load expects without mutating either cache.
    record_data = {
        'record_uid': record_uid,
        'version': record_meta.get('version', 3),
        'record_key_unencrypted': record_meta.get('record_key_unencrypted', b''),
        'data_unencrypted': json.dumps(data).encode('utf-8'),
    }
    return KeeperRecord.load(params, record_data)


def load_linked_attachment_record(params, parent_uid, file_uid, parent_record=None):
    """Load an attachment from its accessible NSF parent when it is not cached.

    NSF sync may return the parent record and its ``fileRef`` values without
    caching the linked file record or its encrypted record-link key. The
    record-details response includes linked record data, which can be decrypted
    with the accessible parent record key.
    """
    parent_record = parent_record or _load_attachment_record(params, parent_uid)
    if not isinstance(parent_record, TypedRecord) or not parent_record.record_key:
        return None

    rq = record_details_pb2.RecordDataRequest()
    rq.clientTime = utils.current_milli_time()
    rq.recordUids.extend((
        utils.base64_url_decode(parent_uid),
        utils.base64_url_decode(file_uid),
    ))
    try:
        rs = api.communicate_rest(
            params, rq, 'vault/records/v3/details/data',
            rs_type=record_details_pb2.RecordDataResponse)
    except Exception as e:
        logging.debug('Could not retrieve linked attachment data for %s: %s', file_uid, e)
        return None

    pending = list(getattr(rs, 'data', []) or [])
    visited = set()
    while pending:
        file_data = pending.pop()
        data_uid = utils.base64_url_encode(getattr(file_data, 'recordUid', b''))
        if data_uid in visited:
            continue
        visited.add(data_uid)
        pending.extend(getattr(file_data, 'linkedRecordData', []) or [])
        if data_uid != file_uid or getattr(file_data, 'version', 0) != 4:
            continue

        file_key = _decrypt_linked_file_key(params, file_data, parent_record.record_key) or \
                   _get_linked_record_key(params, parent_uid, file_uid, parent_record.record_key)
        if not file_key:
            continue
        file_content = _decrypt_linked_file_data(file_data, file_key)
        if not isinstance(file_content, dict):
            continue

        file_record = FileRecord()
        file_record.record_uid = file_uid
        file_record.record_key = file_key
        file_record.revision = getattr(file_data, 'revision', 0)
        file_record.shared = getattr(file_data, 'shared', False)
        file_record.storage_size = getattr(file_data, 'fileSize', None)
        file_record.load_record_data(file_content)
        return file_record
    return None


def _decrypt_linked_file_key(params, file_data, parent_key):
    encrypted_key = getattr(file_data, 'recordKey', b'')
    if not encrypted_key:
        return None

    for decrypt in (crypto.decrypt_aes_v2, crypto.decrypt_aes_v1):
        try:
            return decrypt(encrypted_key, parent_key)
        except Exception:
            pass

    if len(encrypted_key) == 32:
        return encrypted_key

    key_type = getattr(file_data, 'recordKeyType', None)
    if key_type == record_pb2.ENCRYPTED_BY_DATA_KEY:
        try:
            return crypto.decrypt_aes_v1(encrypted_key, params.data_key)
        except Exception:
            pass
    elif key_type == record_pb2.ENCRYPTED_BY_DATA_KEY_GCM:
        try:
            return crypto.decrypt_aes_v2(encrypted_key, params.data_key)
        except Exception:
            pass
    elif key_type == record_pb2.ENCRYPTED_BY_PUBLIC_KEY and params.rsa_key2:
        try:
            return crypto.decrypt_rsa(encrypted_key, params.rsa_key2)
        except Exception:
            pass
    elif key_type == record_pb2.ENCRYPTED_BY_PUBLIC_KEY_ECC and params.ecc_key:
        try:
            return crypto.decrypt_ec(encrypted_key, params.ecc_key)
        except Exception:
            pass
    return None


def _decrypt_linked_file_data(file_data, file_key):
    encrypted_data = getattr(file_data, 'encryptedRecordData', b'')
    if not encrypted_data:
        return None
    if isinstance(encrypted_data, str):
        try:
            encrypted_data = utils.base64_url_decode(encrypted_data)
        except Exception:
            return None

    decryptors = (crypto.decrypt_aes_v1, crypto.decrypt_aes_v2) \
        if getattr(file_data, 'version', 0) <= 2 \
        else (crypto.decrypt_aes_v2, crypto.decrypt_aes_v1)
    for decrypt in decryptors:
        try:
            content = json.loads(decrypt(encrypted_data, file_key).decode('utf-8').rstrip(' \x00'))
            if isinstance(content, dict):
                return content
        except Exception:
            pass
    return None


def _get_linked_record_key(params, parent_uid, file_uid, parent_key):
    """Resolve a fileRef's key from the record-link key shared with its parent."""
    if not parent_key:
        return None

    encrypted_keys = []
    # A completed sync may already have resolved and cached the linked key.
    for cache_name in ('nested_share_records', 'record_cache', 'meta_data_cache'):
        cached = (getattr(params, cache_name, None) or {}).get(file_uid) or {}
        key = cached.get('record_key_unencrypted')
        if key:
            logging.debug('Attachment key for %s loaded from %s', file_uid, cache_name)
            return key

    nested_links = (getattr(params, 'nested_share_record_links', None) or {}).get(file_uid, [])
    for link in nested_links:
        if link.get('record_key') and link.get('parent_uid') in (None, parent_uid):
            encrypted_keys.append(link['record_key'])
    # Some server responses include a parent UID alias or omit it for a link.
    # The caller has already verified that this file UID is in this parent's
    # fileRef field, so attempting the other link wrappers with this key is safe.
    encrypted_keys.extend(link['record_key'] for link in nested_links
                          if link.get('record_key') and link.get('parent_uid') != parent_uid)

    # Classic sync stores record links in the opposite index: child -> parent.
    parent_links = (getattr(params, 'record_link_cache', None) or {}).get(file_uid) or {}
    if isinstance(parent_links, dict):
        exact_link = parent_links.get(parent_uid) or {}
        if exact_link.get('record_key'):
            encrypted_keys.append(exact_link['record_key'])
        encrypted_keys.extend(link.get('record_key') for uid, link in parent_links.items()
                              if uid != parent_uid and link.get('record_key'))

    for link in (getattr(params, 'nested_share_record_keys', None) or {}).get(file_uid, []):
        if link.get('record_key'):
            encrypted_keys.append(link['record_key'])

    # Retain order while avoiding duplicate decrypt attempts.
    encrypted_keys = list(dict.fromkeys(encrypted_keys))
    decrypt_keys = [parent_key]
    data_key = getattr(params, 'data_key', None)
    if data_key and data_key != parent_key:
        decrypt_keys.append(data_key)

    logging.debug(
        'Attachment key lookup for %s on %s: cached=%d, NSF links=%d, classic links=%d, candidates=%d',
        file_uid, parent_uid,
        sum(1 for cache_name in ('nested_share_records', 'record_cache', 'meta_data_cache')
            if ((getattr(params, cache_name, None) or {}).get(file_uid) or {}).get('record_key_unencrypted')),
        len(nested_links), len(parent_links) if isinstance(parent_links, dict) else 0,
        len(encrypted_keys))

    for encrypted_key in encrypted_keys:
        if isinstance(encrypted_key, str):
            try:
                encrypted_key = utils.base64_url_decode(encrypted_key)
            except Exception:
                continue
        if not isinstance(encrypted_key, bytes):
            continue
        if len(encrypted_key) == 32:
            logging.debug('Attachment key for %s loaded as an unwrapped linked key', file_uid)
            return encrypted_key
        for encryption_key in decrypt_keys:
            for decrypt in (crypto.decrypt_aes_v2, crypto.decrypt_aes_v1):
                try:
                    key = decrypt(encrypted_key, encryption_key)
                    logging.debug('Attachment key for %s decrypted from a record-link wrapper', file_uid)
                    return key
                except Exception:
                    pass
    logging.debug('No cached record-link key could be decrypted for attachment %s', file_uid)
    return None


class AttachmentDownloadRequest:
    def __init__(self):
        self.file_id = ''
        self.url = ''
        self.encryption_key = b''
        self.title = ''
        self.is_gcm_encrypted = False
        self.success_status_code = 200

    def download_to_file(self, params, file_name):  # type: (KeeperParams, str) -> None
        logging.info('Downloading \'%s\'', os.path.abspath(file_name))
        with open(file_name, 'wb') as file_stream:
            self.download_to_stream(params, file_stream)

    def download_to_stream(self, params, output_stream):  # type: (KeeperParams, BinaryIO) -> int
        with requests.get(self.url, proxies=params.rest_context.proxies, stream=True) as rq_http:
            if self.success_status_code != rq_http.status_code:
                logging.warning('HTTP status code: %d', rq_http.status_code)
            crypter = crypto.StreamCrypter()
            crypter.is_gcm = self.is_gcm_encrypted
            crypter.key = self.encryption_key
            with crypter.set_stream(rq_http.raw, for_encrypt=False) as attachment:
                shutil.copyfileobj(attachment, output_stream, 10240)
            output_stream.flush()
            return crypter.bytes_read


class UploadTask(abc.ABC):
    def __init__(self):
        self.mime_type = ''
        self.size = 0
        self.name = ''
        self.title = ''
        self.thumbnail = None   # type: Optional[bytes]
        self.is_script = False

    def prepare(self):
        pass

    @abc.abstractmethod
    def open(self):  # type: () -> BinaryIO
        pass


class BytesUploadTask(UploadTask):
    def __init__(self, data):
        super().__init__()
        self.data = data if isinstance(data, bytes) else b''
        self.size = len(self.data)

    @contextlib.contextmanager
    def open(self):
        yield io.BytesIO(self.data)


class FileUploadTask(UploadTask):
    def __init__(self, file_path, is_script=False):
        super().__init__()
        self.file_path = file_path
        self.name = os.path.basename(self.file_path)
        self.is_script = is_script

    def prepare(self):
        self.file_path = os.path.expanduser(self.file_path)
        if not os.path.isfile(self.file_path):
            raise ValueError(f'File {self.file_path} does not exist')
        self.size = os.path.getsize(self.file_path)
        if not self.mime_type:
            mt = mimetypes.guess_type(self.file_path)
            if isinstance(mt, tuple) and mt[0]:
                self.mime_type = mt[0]

    @contextlib.contextmanager
    def open(self):
        yield open(self.file_path, 'rb')


def upload_attachments(params, record, attachments):
    # type: (KeeperParams, Union[PasswordRecord, TypedRecord], List[UploadTask]) -> None
    cryptor = crypto.StreamCrypter()
    if isinstance(record, PasswordRecord):
        cryptor.is_gcm = False
        if not isinstance(record.attachments, list):
            record.attachments = []
        thumbs = [x for x in attachments if x.thumbnail is not None]
        rq = {
            'command': 'request_upload',
            'file_count': len(attachments),
            'thumbnail_count': len(thumbs),
        }
        rs = api.communicate(params, rq)
        file_uploads = rs['file_uploads']
        thumb_uploads = rs['thumbnail_uploads']
        thumb_pos = 0
        for i, task in enumerate(attachments):
            uo = file_uploads[i]
            attachment_id = uo['file_id']
            attachment_key = utils.generate_aes_key()
            cryptor.key = attachment_key
            atta = AttachmentFile()
            task.prepare()
            with task.open() as task_stream, cryptor.set_stream(task_stream, True) as crypto_stream:
                files = {
                    uo['file_parameter']: (attachment_id, crypto_stream, 'application/octet-stream')
                }
                response = requests.post(uo['url'], files=files, data=uo['parameters'])
                if response.status_code == uo['success_status_code']:
                    atta.id = attachment_id
                    atta.name = task.name or ''
                    atta.title = task.title or ''
                    atta.mime_type = task.mime_type or ''
                    atta.last_modified = utils.current_milli_time()
                    atta.key = utils.base64_url_encode(attachment_key)
                    atta.size = task.size
                    record.attachments.append(atta)
                else:
                    raise Exception(f'Uploading file {task.name}: HTTP status code {response.status_code}')
            if isinstance(task.thumbnail, bytes) and thumb_pos < len(thumbs) and thumb_pos < len(thumb_uploads):
                thumb_task = thumbs[thumb_pos]
                tuo = thumb_uploads[thumb_pos]
                thumb_pos += 1
                atta.thumbnails = []
                with io.BytesIO(task.thumbnail) as thumb_stream, \
                        cryptor.set_stream(thumb_stream, True) as crypto_stream:
                    files = {
                        tuo['file_parameter']: (tuo['file_id'], crypto_stream, 'application/octet-stream')
                    }
                    response = requests.post(tuo['url'], files=files, data=tuo['parameters'])
                    if response.status_code == uo['success_status_code']:
                        thumb = AttachmentFileThumb()
                        thumb.id = tuo['file_id']
                        thumb.type = thumb_task.mime_type
                        thumb.size = len(task.thumbnail)
                        atta.thumbnails.append(thumb)
                    else:
                        logging.warning(
                            'Uploading thumbnail %s: HTTP status code %d', task.name, response.status_code)

    elif isinstance(record, TypedRecord):
        cryptor.is_gcm = True
        rq = record_pb2.FilesAddRequest()
        rq.client_time = utils.current_milli_time()
        file_keys = {}   # type: Dict[bytes, bytes]
        file_tasks = {}   # type: Dict[bytes, UploadTask]
        for task in attachments:
            task.prepare()
            file_uid = utils.base64_url_decode(utils.generate_uid())
            file_key = utils.generate_aes_key()
            file_keys[file_uid] = file_key
            file_tasks[file_uid] = task
            file = record_pb2.File()
            file.record_uid = file_uid
            file.record_key = crypto.encrypt_aes_v2(file_key, params.data_key)
            file.fileSize = task.size + 100
            file.is_script = task.is_script
            file_data = {
                'title': task.title or task.name,
                'name': task.name or '',
                'type': task.mime_type or '',
                'size': task.size
            }
            if isinstance(task.thumbnail, bytes):
                file_data['thumbnail_size'] = len(task.thumbnail)
                file.thumbSize = len(task.thumbnail) + 100
            file.data = crypto.encrypt_aes_v2(json.dumps(file_data).encode(), file_key)
            rq.files.append(file)

        facade = FileRefRecordFacade()
        facade.record = record

        rs = api.communicate_rest(params, rq, 'vault/files_add', rs_type=record_pb2.FilesAddResponse)
        for uo in rs.files:
            file_uid = uo.record_uid
            task = file_tasks[file_uid]
            if uo.status != record_pb2.FA_SUCCESS:
                if task.is_script:
                    raise Exception(
                        f'Uploading rotation script {task.name}: only the record owner can attach post-rotation scripts.')
                raise Exception(f'Uploading file {task.name}: Get upload URL error.')

            file_key = file_keys[file_uid]
            cryptor.key = file_key
            with task.open() as task_stream, cryptor.set_stream(task_stream, True) as crypto_stream:
                file_ref = utils.base64_url_encode(file_uid)
                files = {
                    'file': (file_ref, crypto_stream, 'application/octet-stream')
                }
                response = requests.post(uo.url, files=files, data=json.loads(uo.parameters),
                                         proxies=params.rest_context.proxies,
                                         verify=params.ssl_verify)
                if response.status_code == uo.success_status_code:
                    facade.file_ref.append(file_ref)
                    if record.linked_keys is None:
                        record.linked_keys = {}
                    record.linked_keys[file_ref] = file_key
                else:
                    raise Exception(f'Uploading file {task.name}: HTTP status code {response.status_code}')
            if isinstance(task.thumbnail, bytes):
                try:
                    with io.BytesIO(task.thumbnail) as thumb_stream, \
                            cryptor.set_stream(thumb_stream, True) as crypto_stream:
                        files = {
                            'thumb': crypto_stream
                        }
                        requests.post(uo.url, files=files, data=json.loads(uo.thumbnail_parameters),
                                      proxies=params.rest_context.proxies,
                                      verify=params.ssl_verify)
                except Exception as e:
                    logging.warning('Error uploading thumbnail: %s', e)
    else:
        raise Exception(f'Unsupported record type: {type(record)}')
