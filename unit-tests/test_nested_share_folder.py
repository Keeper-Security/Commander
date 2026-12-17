"""
Unit tests for Nested Share Folder commands and key helpers.

Follows the same patterns as test_command_folder.py and test_command_record.py:
  - Command execute() happy paths and error cases
  - Key utility/parsing functions
"""

import json
import os
import tempfile
import time
from unittest import TestCase, mock
from unittest.mock import Mock, MagicMock, patch

from keepercommander import utils, crypto
from keepercommander.commands.nested_share_folder import (
    NestedShareFolderMkdirCommand,
    NestedShareFolderShareCommand,
)
from keepercommander.commands.nested_share_folder.helpers import classify_share_recipient
from keepercommander.error import CommandError
from keepercommander.nested_share_folder.common import parse_folder_access_result
from keepercommander.nested_share_folder.folder_api import revoke_folder_access_v3
from keepercommander.proto import folder_pb2


_DATA_KEY = utils.generate_aes_key()
_ACCOUNT_UID = utils.generate_uid()


def _make_params(**overrides):
    p = Mock()
    p.data_key = _DATA_KEY
    p.account_uid_bytes = utils.base64_url_decode(_ACCOUNT_UID)
    p.rsa_key2 = None
    p.ecc_key = None
    p.user_cache = {}
    p.record_cache = {}
    p.meta_data_cache = {}
    p.folder_cache = {}
    p.subfolder_cache = {}
    p.subfolder_record_cache = {}
    p.record_owner_cache = {}
    p.nested_share_folders = {}
    p.nested_share_folder_keys = {}
    p.nested_share_folder_accesses = {}
    p.nested_share_folder_denied_accesses = {}
    p.nested_share_records = {}
    p.nested_share_record_data = {}
    p.nested_share_record_keys = {}
    p.nested_share_record_accesses = {}
    p.nested_share_folder_records = {}
    p.nested_share_record_sharing_states = {}
    p.nested_share_record_links = {}
    p.nested_share_raw_dag_data = []
    p.sync_data = False
    p.enterprise = None
    p.team_cache = {}
    p.available_team_cache = []
    p.key_cache = {}
    for k, v in overrides.items():
        setattr(p, k, v)
    return p


def _direct_viewer_row(uid_bytes, inherited=False, denied=False, role='VIEWER',
                       access_type='AT_USER'):
    return {'accessor_uid': utils.base64_url_encode(uid_bytes),
            'access_type': access_type, 'role': role,
            'inherited': inherited, 'denied_access': denied}


def _make_folder(folder_uid=None, name='Test Folder', parent_uid=None,
                 inherit_user_permissions=None):
    fuid = folder_uid or utils.generate_uid()
    key = utils.generate_aes_key()
    obj = {
        'folder_uid': fuid, 'name': name,
        'parent_uid': parent_uid, 'folder_key_unencrypted': key,
    }
    if inherit_user_permissions is not None:
        obj['inherit_user_permissions'] = inherit_user_permissions
    elif parent_uid:
        obj['inherit_user_permissions'] = folder_pb2.BOOLEAN_TRUE
    return fuid, obj


def _make_record(record_uid=None, title='Test Record'):
    ruid = record_uid or utils.generate_uid()
    key = utils.generate_aes_key()
    return ruid, {
        'record_uid': ruid, 'revision': 1, 'version': 3,
        'shared': False, 'record_key_unencrypted': key, 'title': title,
    }


def _make_sharing_status(record_uid, recipient_uid_bytes=None):
    from keepercommander.proto import record_sharing_pb2
    status = record_sharing_pb2.Status()
    status.recordUid = utils.base64_url_decode(record_uid)
    status.recipientUid = recipient_uid_bytes or utils.base64_url_decode(utils.generate_uid())
    status.status = record_sharing_pb2.SUCCESS
    return status


class TestCommandHelpers(TestCase):

    def test_nsf_move_unresolved_destination_explains_uid_lookup(self):
        from keepercommander.commands.nested_share_folder.helpers import (
            resolve_move_destination_folder,
        )

        with self.assertRaises(CommandError) as ctx:
            resolve_move_destination_folder(
                _make_params(), 'Clients/Acme-Test1', 'nsf-move')
        self.assertIn(
            'Cannot resolve "Clients/Acme-Test1" by name', str(ctx.exception))
        self.assertIn('Use the object UID', str(ctx.exception))

    def test_folder_path_prefers_owned_nsf_hierarchy(self):
        from keepercommander.nested_share_folder.folder_api import resolve_folder_identifier

        parent_uid, parent = _make_folder(name='Clients')
        child_uid, child = _make_folder(name='Acme', parent_uid=parent_uid)
        attacker_uid, attacker = _make_folder(name='Clients/Acme')
        parent['owner_username'] = 'victim@example.com'
        child['owner_username'] = 'victim@example.com'
        attacker['owner_username'] = 'attacker@example.com'
        params = _make_params(
            user='victim@example.com',
            nested_share_folders={
                parent_uid: parent, child_uid: child, attacker_uid: attacker,
            },
        )

        self.assertEqual(
            resolve_folder_identifier(params, 'Clients/Acme'), child_uid)

    def test_folder_path_does_not_flat_match_shared_in_folder(self):
        from keepercommander.nested_share_folder.folder_api import resolve_folder_identifier

        attacker_uid, attacker = _make_folder(name='Clients/Acme')
        attacker['owner_username'] = 'attacker@example.com'
        params = _make_params(
            user='victim@example.com',
            nested_share_folders={attacker_uid: attacker},
        )

        self.assertIsNone(resolve_folder_identifier(params, 'Clients/Acme'))

    def test_folder_path_allows_unique_shared_in_nsf_folder_cache(self):
        from keepercommander.nested_share_folder.folder_api import resolve_folder_identifier
        from keepercommander.subfolder import (
            NestedShareFolderNode, RootFolderNode,
        )

        parent_uid, parent_obj = _make_folder(name='Clients')
        child_uid, child_obj = _make_folder(name='Acme', parent_uid=parent_uid)
        parent_obj['owner_username'] = 'attacker@example.com'
        child_obj['owner_username'] = 'attacker@example.com'

        root = RootFolderNode()
        parent = NestedShareFolderNode()
        parent.uid = parent_uid
        parent.parent_uid = None
        parent.name = 'Clients'
        parent.subfolders = [child_uid]
        child = NestedShareFolderNode()
        child.uid = child_uid
        child.parent_uid = parent_uid
        child.name = 'Acme'
        root.subfolders = [parent_uid]

        params = _make_params(
            user='victim@example.com',
            root_folder=root,
            current_folder='',
            nested_share_folders={
                parent_uid: parent_obj,
                child_uid: child_obj,
            },
            folder_cache={
                parent_uid: parent,
                child_uid: child,
            },
        )

        self.assertEqual(
            resolve_folder_identifier(params, 'Clients/Acme'),
            child_uid)

    def test_flat_folder_name_requires_current_account_ownership(self):
        from keepercommander.nested_share_folder.folder_api import resolve_folder_identifier

        owned_uid, owned = _make_folder(name='Owned')
        shared_uid, shared = _make_folder(name='Shared')
        owned['owner_username'] = 'victim@example.com'
        shared['owner_username'] = 'attacker@example.com'
        params = _make_params(
            user='victim@example.com',
            nested_share_folders={owned_uid: owned, shared_uid: shared},
        )

        self.assertEqual(resolve_folder_identifier(params, 'Owned'), owned_uid)
        self.assertEqual(resolve_folder_identifier(params, 'Shared'), shared_uid)
        self.assertEqual(resolve_folder_identifier(params, shared_uid), shared_uid)

    def test_flat_folder_name_allows_unique_shared_in_nsf_cache(self):
        from keepercommander.nested_share_folder.folder_api import resolve_folder_identifier
        from keepercommander.subfolder import NestedShareFolderNode, RootFolderNode

        shared_uid, shared_obj = _make_folder(name='Shared')
        shared_obj['owner_username'] = 'attacker@example.com'

        root = RootFolderNode()
        shared_node = NestedShareFolderNode()
        shared_node.uid = shared_uid
        shared_node.parent_uid = None
        shared_node.name = 'Shared'
        root.subfolders = [shared_uid]

        params = _make_params(
            user='victim@example.com',
            root_folder=root,
            current_folder='',
            nested_share_folders={shared_uid: shared_obj},
            folder_cache={shared_uid: shared_node},
        )

        self.assertEqual(resolve_folder_identifier(params, 'Shared'), shared_uid)

    def test_classic_folder_name_precedes_same_named_nsf_folder(self):
        from keepercommander.nested_share_folder.folder_api import resolve_folder_identifier
        from keepercommander.subfolder import (
            NestedShareFolderNode, RootFolderNode, UserFolderNode,
        )

        classic_uid, classic_obj = _make_folder(name='Work')
        nsf_uid, nsf_obj = _make_folder(name='Work')
        classic_obj['owner_username'] = 'victim@example.com'
        nsf_obj['owner_username'] = 'attacker@example.com'

        root = RootFolderNode()
        classic = UserFolderNode()
        classic.uid = classic_uid
        classic.name = 'Work'
        nsf = NestedShareFolderNode()
        nsf.uid = nsf_uid
        nsf.name = 'Work'
        root.subfolders = [classic_uid, nsf_uid]

        params = _make_params(
            user='victim@example.com',
            root_folder=root,
            current_folder='',
            nested_share_folders={nsf_uid: nsf_obj},
            folder_cache={classic_uid: classic, nsf_uid: nsf},
        )

        self.assertEqual(resolve_folder_identifier(params, 'Work'), classic_uid)

    def test_duplicate_owned_nsf_folder_name_is_ambiguous(self):
        from keepercommander.nested_share_folder.folder_api import resolve_folder_identifier

        first_uid, first = _make_folder(name='Work')
        second_uid, second = _make_folder(name='Work')
        first['owner_username'] = 'victim@example.com'
        second['owner_username'] = 'victim@example.com'
        params = _make_params(
            user='victim@example.com',
            nested_share_folders={first_uid: first, second_uid: second},
        )

        self.assertIsNone(resolve_folder_identifier(params, 'Work'))

    def test_duplicate_folder_resolution_returns_actionable_command_error(self):
        from keepercommander.commands.nested_share_folder.helpers import (
            resolve_folder_uid,
        )

        first_uid, first = _make_folder(name='Work')
        second_uid, second = _make_folder(name='Work')
        first['owner_username'] = 'victim@example.com'
        second['owner_username'] = 'victim@example.com'
        params = _make_params(
            user='victim@example.com',
            nested_share_folders={first_uid: first, second_uid: second},
        )

        with self.assertRaises(CommandError) as ctx:
            resolve_folder_uid(params, 'Work', 'nsf-record-add')
        self.assertIn('Cannot resolve "Work" by name', str(ctx.exception))
        self.assertIn('Use the object UID', str(ctx.exception))

    def test_nsf_mkdir_child_resolution_ignores_shared_in_folder(self):
        from keepercommander.commands.nested_share_folder.folder_commands import (
            NestedShareFolderMkdirCommand,
        )

        owned_uid, owned = _make_folder(name='Work')
        owned['owner_username'] = 'victim@example.com'
        shared_uid, shared = _make_folder(name='Work')
        shared['owner_username'] = 'attacker@example.com'
        params = _make_params(
            user='victim@example.com',
            nested_share_folders={owned_uid: owned, shared_uid: shared},
        )

        self.assertEqual(
            NestedShareFolderMkdirCommand._find_existing_child(
                params, 'Work', None),
            owned_uid)

    def test_nsf_mkdir_resolves_unique_shared_in_parent(self):
        from keepercommander.commands.nested_share_folder.folder_commands import (
            NestedShareFolderMkdirCommand,
        )

        shared_uid, shared = _make_folder(name='Team Work')
        shared['owner_username'] = 'attacker@example.com'
        params = _make_params(
            user='victim@example.com',
            nested_share_folders={shared_uid: shared},
        )

        self.assertEqual(
            NestedShareFolderMkdirCommand._find_existing_child(
                params, 'Team Work', None),
            shared_uid)

    def test_nsf_mkdir_child_resolution_rejects_duplicate_owned_folders(self):
        from keepercommander.commands.nested_share_folder.folder_commands import (
            NestedShareFolderMkdirCommand,
        )

        first_uid, first = _make_folder(name='Work')
        second_uid, second = _make_folder(name='Work')
        first['owner_username'] = 'victim@example.com'
        second['owner_username'] = 'victim@example.com'
        params = _make_params(
            user='victim@example.com',
            nested_share_folders={first_uid: first, second_uid: second},
        )

        with self.assertRaises(CommandError):
            NestedShareFolderMkdirCommand._find_existing_child(
                params, 'Work', None)

    def test_record_permission_resolves_unique_shared_in_folder(self):
        from keepercommander.commands.nested_share_folder.sharing_commands import (
            NestedShareRecordPermissionCommand,
        )

        shared_uid, shared = _make_folder(name='Shared')
        shared['owner_username'] = 'attacker@example.com'
        params = _make_params(
            user='victim@example.com',
            nested_share_folders={shared_uid: shared},
        )

        self.assertEqual(
            NestedShareRecordPermissionCommand._resolve_folder(
                params.nested_share_folders, 'Shared', params),
            (shared_uid, 'Shared'))

    def test_shortcut_record_resolution_rejects_duplicate_titles(self):
        from keepercommander.commands.nested_share_folder.record_commands import (
            NestedShareRecordShortcutListCommand,
            NestedShareRecordShortcutKeepCommand,
        )

        first_uid, first = _make_record(title='Duplicate Shortcut')
        second_uid, second = _make_record(title='Duplicate Shortcut')
        params = _make_params(
            nested_share_records={first_uid: first, second_uid: second},
            nested_share_record_data={
                first_uid: {'data_json': {'title': 'Duplicate Shortcut'}},
                second_uid: {'data_json': {'title': 'Duplicate Shortcut'}},
            },
        )
        records = {
            first_uid: {'folder-a', 'folder-b'},
            second_uid: {'folder-a', 'folder-b'},
        }

        with self.assertRaises(CommandError):
            NestedShareRecordShortcutListCommand._resolve_target(
                params, 'Duplicate Shortcut', records,
                params.nested_share_records,
                params.nested_share_record_data,
                params.nested_share_folders)
        with self.assertRaises(CommandError):
            NestedShareRecordShortcutKeepCommand._resolve_record(
                'Duplicate Shortcut',
                params.nested_share_records,
                params)

    def test_shortcut_record_resolution_resolves_unique_title(self):
        from keepercommander.commands.nested_share_folder.record_commands import (
            NestedShareRecordShortcutKeepCommand,
        )

        record_uid, record = _make_record(title='Unique Shortcut')
        records = {record_uid: record}
        record_data = {
            record_uid: {'data_json': {'title': 'Unique Shortcut'}},
        }

        params = _make_params(
            nested_share_records=records,
            nested_share_record_data=record_data,
        )
        self.assertEqual(
            NestedShareRecordShortcutKeepCommand._resolve_record(
                'Unique Shortcut', records, params),
            record_uid,
        )

    def test_record_title_prefers_owned_record(self):
        from keepercommander.nested_share_folder.removal_api import (
            resolve_nested_share_record_uid)
        from keepercommander.params import RecordOwner

        shared_uid, shared = _make_record(title='Prod DB')
        owned_uid, owned = _make_record(title='Prod DB')
        params = _make_params(
            user='victim@example.com',
            nested_share_records={shared_uid: shared},
            nested_share_record_data={
                shared_uid: {
                    'data_json': {'title': 'Prod DB'},
                    'user_username': 'attacker@example.com',
                },
            },
            record_cache={
                owned_uid: {
                    'data_unencrypted': json.dumps({'title': 'Prod DB'}).encode(),
                },
            },
            record_owner_cache={
                owned_uid: RecordOwner(True, _ACCOUNT_UID),
            },
        )

        self.assertEqual(
            resolve_nested_share_record_uid(params, 'Prod DB'), owned_uid)

    def test_record_title_fails_on_ambiguous_shared_records(self):
        from keepercommander.nested_share_folder.removal_api import (
            resolve_nested_share_record_uid)

        first_uid, first = _make_record(title='Duplicate')
        second_uid, second = _make_record(title='Duplicate')
        params = _make_params(
            nested_share_records={first_uid: first, second_uid: second},
            nested_share_record_data={
                first_uid: {'data_json': {'title': 'Duplicate'}},
                second_uid: {'data_json': {'title': 'Duplicate'}},
            },
        )

        self.assertIsNone(
            resolve_nested_share_record_uid(params, 'Duplicate'))

    def test_record_title_fails_on_duplicate_classic_records(self):
        from keepercommander.nested_share_folder.removal_api import (
            resolve_nested_share_record_uid)

        first_uid, first = _make_record(title='Duplicate Classic')
        second_uid, second = _make_record(title='Duplicate Classic')
        first['owner_account_uid'] = 'other-account'
        second['owner_account_uid'] = 'other-account'
        params = _make_params(
            user='victim@example.com',
            nested_share_records={},
            record_cache={
                first_uid: {
                    'data_unencrypted': json.dumps(
                        {'title': 'Duplicate Classic'}).encode(),
                },
                second_uid: {
                    'data_unencrypted': json.dumps(
                        {'title': 'Duplicate Classic'}).encode(),
                },
            },
            meta_data_cache={
                first_uid: {'owner_account_uid': 'other-account'},
                second_uid: {'owner_account_uid': 'other-account'},
            },
        )

        self.assertIsNone(
            resolve_nested_share_record_uid(params, 'Duplicate Classic'))

    def test_duplicate_record_resolution_returns_actionable_command_error(self):
        from keepercommander.commands.nested_share_folder.helpers import (
            resolve_record_uid,
        )

        first_uid, first = _make_record(title='Duplicate Record')
        second_uid, second = _make_record(title='Duplicate Record')
        params = _make_params(
            nested_share_records={first_uid: first, second_uid: second},
            nested_share_record_data={
                first_uid: {'data_json': {'title': 'Duplicate Record'}},
                second_uid: {'data_json': {'title': 'Duplicate Record'}},
            },
        )

        with self.assertRaises(CommandError) as ctx:
            resolve_record_uid(params, 'Duplicate Record', 'nsf-record-update')
        self.assertIn('Cannot resolve "Duplicate Record" by name', str(ctx.exception))
        self.assertIn('Use the object UID', str(ctx.exception))

    def test_duplicate_record_message_is_standard_across_commands(self):
        from keepercommander.commands.nested_share_folder.helpers import (
            resolve_record_uid,
        )

        first_uid, first = _make_record(title='Standard Duplicate')
        second_uid, second = _make_record(title='Standard Duplicate')
        params = _make_params(
            nested_share_records={first_uid: first, second_uid: second},
            nested_share_record_data={
                first_uid: {'data_json': {'title': 'Standard Duplicate'}},
                second_uid: {'data_json': {'title': 'Standard Duplicate'}},
            },
        )

        messages = []
        for command in ('nsf-record-details', 'nsf-record-update', 'nsf-ln'):
            with self.assertRaises(CommandError) as ctx:
                resolve_record_uid(params, 'Standard Duplicate', command)
            messages.append(str(ctx.exception).split(': ', 1)[1])

        self.assertEqual(len(set(messages)), 1)
        self.assertEqual(
            messages[0],
            'Cannot resolve "Standard Duplicate" by name. Use the object UID; '
            'run nsf-list to find object UIDs. Shared-in and ambiguous names '
            'require UID lookup.')

    def test_record_title_allows_single_shared_record(self):
        from keepercommander.nested_share_folder.removal_api import (
            resolve_nested_share_record_uid)

        shared_uid, shared = _make_record(title='Shared Record')
        params = _make_params(
            nested_share_records={shared_uid: shared},
            nested_share_record_data={
                shared_uid: {
                    'data_json': {'title': 'Shared Record'},
                    'user_username': 'owner@example.com',
                },
            },
            user='victim@example.com',
        )

        self.assertEqual(
            resolve_nested_share_record_uid(params, 'Shared Record'), shared_uid)

    def test_record_owner_check_handles_collection_metadata(self):
        from keepercommander.nested_share_folder.removal_api import (
            _is_current_account_record_owner)

        params = _make_params(user='victim@example.com')
        self.assertTrue(_is_current_account_record_owner(
            params, 'record-uid',
            [{'owner_username': 'victim@example.com'}],
            {'data_unencrypted': b''}))
        self.assertFalse(_is_current_account_record_owner(
            params, 'record-uid',
            ['invalid metadata'],
            {'data_unencrypted': b''}))

    def test_parse_expiration_none(self):
        from keepercommander.commands.nested_share_folder.helpers import parse_expiration
        self.assertIsNone(parse_expiration(None, None, 'test'))

    def test_parse_expiration_never(self):
        from keepercommander.commands.nested_share_folder.helpers import parse_expiration
        self.assertEqual(parse_expiration('never', None, 'test'), -1)

    def test_parse_expiration_iso_date(self):
        from keepercommander.commands.nested_share_folder.helpers import parse_expiration
        result = parse_expiration('2027-01-01T00:00:00Z', None, 'test')
        self.assertIsInstance(result, int)
        self.assertGreater(result, 0)

    def test_parse_expiration_relative(self):
        from keepercommander.commands.nested_share_folder.helpers import parse_expiration
        for unit in ('30d', '24h', '30mi', '6mo', '1y', '1mi'):
            result = parse_expiration(None, unit, 'test')
            self.assertIsInstance(result, int)
            self.assertGreater(result, int(time.time() * 1000))

    def test_parse_expiration_one_minute_uses_frozen_now(self):
        """``1mi`` must not race against a second clock read (classic share fix)."""
        from keepercommander.commands.nested_share_folder.helpers import parse_expiration
        result = parse_expiration(None, '1mi', 'test')
        self.assertIsInstance(result, int)
        self.assertGreater(result, int(time.time() * 1000) + 55_000)

    def test_validate_rotate_on_expiration(self):
        from keepercommander.commands.nested_share_folder.helpers import (
            validate_rotate_on_expiration)

        validate_rotate_on_expiration('nsf-share-record', 'grant', 1_900_000_000_000)
        with self.assertRaises(CommandError) as ctx:
            validate_rotate_on_expiration('nsf-share-record', 'revoke', 1_900_000_000_000)
        self.assertIn('only valid when granting', str(ctx.exception))
        with self.assertRaises(CommandError) as ctx:
            validate_rotate_on_expiration('nsf-share-folder', 'grant', -1)
        self.assertIn('positive', str(ctx.exception))
        with self.assertRaises(CommandError):
            validate_rotate_on_expiration('nsf-share-folder', 'grant', None)

    def test_parse_expiration_invalid(self):
        from keepercommander.commands.nested_share_folder.helpers import parse_expiration
        with self.assertRaises(CommandError):
            parse_expiration('not-a-date', None, 'test')
        with self.assertRaises(CommandError):
            parse_expiration(None, 'invalid', 'test')

    def test_parse_expiration_rejects_sub_minute(self):
        from keepercommander.commands.nested_share_folder.helpers import parse_expiration
        with self.assertRaises(CommandError) as ctx:
            parse_expiration(None, '0mi', 'test')
        self.assertIn('at least 1 minute', str(ctx.exception))
        with self.assertRaises(CommandError):
            parse_expiration('2020-01-01T00:00:00Z', None, 'test')

    def test_infer_role(self):
        from keepercommander.commands.nested_share_folder.helpers import infer_role
        self.assertEqual(infer_role({'can_change_ownership': True}), 'full-manager')
        # ``can_update_access`` + ``can_approve_access`` alone (no edit) is
        # ``share-manager``; promotion to ``content-share-manager`` requires
        # ``can_edit`` per the v3 permission matrix.
        self.assertEqual(
            infer_role({'can_update_access': True, 'can_approve_access': True,
                        'can_edit': True}),
            'content-share-manager',
        )
        self.assertEqual(
            infer_role({'can_update_access': True, 'can_approve_access': True}),
            'share-manager',
        )
        self.assertEqual(infer_role({'can_update_access': True}), 'share-manager')
        self.assertEqual(infer_role({'can_edit': True}), 'content-manager')
        self.assertEqual(infer_role({'can_view': True, 'can_list_access': True}), 'viewer')
        self.assertEqual(infer_role({'can_view_title': True}), 'requestor')
        self.assertEqual(infer_role({}), 'navigator')

    def test_normalize_parent_uid(self):
        from keepercommander.commands.nested_share_folder.helpers import normalize_parent_uid, ROOT_FOLDER_UID
        self.assertEqual(normalize_parent_uid(ROOT_FOLDER_UID), 'root')
        self.assertEqual(normalize_parent_uid('root'), 'root')
        self.assertEqual(normalize_parent_uid(None), '')
        self.assertEqual(normalize_parent_uid('abc123'), 'abc123')

    def test_format_timestamp(self):
        from keepercommander.commands.nested_share_folder.helpers import format_timestamp
        self.assertEqual(format_timestamp(0), '')
        self.assertEqual(format_timestamp(None), '')

    def test_command_error_handler(self):
        from keepercommander.commands.nested_share_folder.helpers import command_error_handler
        with command_error_handler('nsf-test'):
            pass
        with self.assertRaises(CommandError):
            with command_error_handler('nsf-test'):
                raise CommandError('nsf-test', 'specific')
        with self.assertRaises(CommandError):
            with command_error_handler('nsf-test'):
                raise RuntimeError('generic')

    def test_check_result(self):
        from keepercommander.commands.nested_share_folder.helpers import check_result
        check_result({'success': True}, 'nsf-test')
        with self.assertRaises(CommandError):
            check_result({'success': False, 'message': 'failed'}, 'nsf-test')

    def test_find_folder_location(self):
        from keepercommander.commands.nested_share_folder.helpers import find_folder_location, ROOT_FOLDER_UID
        ruid = utils.generate_uid()
        fuid, fobj = _make_folder(name='Docs')
        params = _make_params(
            nested_share_folder_records={fuid: {ruid}},
            nested_share_folders={fuid: fobj},
        )
        result = find_folder_location(params, ruid)
        self.assertIsInstance(result, dict)
        self.assertEqual(result['uid'], fuid)
        self.assertEqual(result['path'], 'Docs')
        params2 = _make_params(nested_share_folder_records={ROOT_FOLDER_UID: {ruid}})
        result2 = find_folder_location(params2, ruid)
        self.assertIsInstance(result2, dict)
        self.assertIsNone(result2['uid'])
        self.assertEqual(result2['path'], '/')
        self.assertIsNone(find_folder_location(_make_params(), 'missing'))

    def test_load_record_metadata_from_cache(self):
        from keepercommander.commands.nested_share_folder.helpers import load_record_metadata
        ruid = utils.generate_uid()
        params = _make_params(
            nested_share_record_data={ruid: {
                'data_json': {'title': 'Cached', 'type': 'login', 'fields': [], 'notes': 'n'}
            }},
            nested_share_records={ruid: {'revision': 5, 'version': 3}},
        )
        result = load_record_metadata(params, ruid)
        self.assertEqual(result['title'], 'Cached')
        self.assertEqual(result['revision'], 5)
        self.assertEqual(result['custom'], [])

    def test_load_record_metadata_includes_custom(self):
        from keepercommander.commands.nested_share_folder.helpers import load_record_metadata
        ruid = utils.generate_uid()
        custom = [{'type': 'text', 'label': 'AppName', 'value': ['Example']}]
        params = _make_params(
            nested_share_record_data={ruid: {
                'data_json': {
                    'title': 'SaaS', 'type': 'saasConfiguration',
                    'fields': [{'type': 'fileRef', 'value': []}],
                    'custom': custom,
                }
            }},
            nested_share_records={ruid: {'revision': 1, 'version': 3}},
        )
        result = load_record_metadata(params, ruid)
        self.assertEqual(result['custom'], custom)


class TestSync(TestCase):

    def test_accumulator_and_has_data(self):
        from keepercommander.nested_share_folder.sync import create_accumulator, has_data
        acc = create_accumulator()
        self.assertFalse(has_data(acc))
        acc['folders'].append('x')
        self.assertTrue(has_data(acc))

    def test_clear_caches(self):
        from keepercommander.nested_share_folder.sync import clear_caches
        params = _make_params()
        params.nested_share_folders['f1'] = {'name': 'x'}
        params.nested_share_records['r1'] = {'title': 'y'}
        clear_caches(params)
        self.assertEqual(len(params.nested_share_folders), 0)
        self.assertEqual(len(params.nested_share_records), 0)

    def test_purge_preserves_file_record_linked_to_accessible_record(self):
        from keepercommander.nested_share_folder.sync import _purge_orphaned_records

        parent_uid = utils.generate_uid()
        child_uid = utils.generate_uid()
        orphan_uid = utils.generate_uid()
        orphan_parent_uid = utils.generate_uid()
        orphan_child_uid = utils.generate_uid()
        params = _make_params(
            nested_share_records={
                parent_uid: {'record_uid': parent_uid},
                child_uid: {'record_uid': child_uid, 'version': 4},
                orphan_uid: {'record_uid': orphan_uid, 'version': 4},
                orphan_parent_uid: {'record_uid': orphan_parent_uid},
                orphan_child_uid: {'record_uid': orphan_child_uid, 'version': 4},
            },
            nested_share_record_data={
                child_uid: {'record_uid': child_uid, 'data': b'encrypted'},
                orphan_uid: {'record_uid': orphan_uid, 'data': b'encrypted'},
                orphan_parent_uid: {'record_uid': orphan_parent_uid, 'data': b'encrypted'},
                orphan_child_uid: {'record_uid': orphan_child_uid, 'data': b'encrypted'},
            },
            nested_share_record_keys={
                child_uid: [{
                    'record_uid': child_uid, 'parent_uid': parent_uid,
                    'record_key': b'wrapped', 'source': 'record_link',
                }],
                orphan_uid: [{
                    'record_uid': orphan_uid, 'parent_uid': utils.generate_uid(),
                    'record_key': b'wrapped', 'source': 'record_link',
                }],
                orphan_child_uid: [{
                    'record_uid': orphan_child_uid, 'parent_uid': orphan_parent_uid,
                    'record_key': b'wrapped', 'source': 'record_link',
                }],
            },
            nested_share_record_links={
                child_uid: [{
                    'record_uid': child_uid, 'parent_uid': parent_uid,
                    'record_key': b'wrapped',
                }],
                orphan_uid: [{
                    'record_uid': orphan_uid, 'parent_uid': utils.generate_uid(),
                    'record_key': b'wrapped',
                }],
                orphan_child_uid: [{
                    'record_uid': orphan_child_uid, 'parent_uid': orphan_parent_uid,
                    'record_key': b'wrapped',
                }],
            },
            nested_share_folder_records={'folder': {parent_uid}},
            record_link_cache={},
        )

        _purge_orphaned_records(params)

        self.assertIn(child_uid, params.nested_share_records)
        self.assertIn(child_uid, params.nested_share_record_data)
        self.assertIn(child_uid, params.nested_share_record_keys)
        self.assertNotIn(orphan_uid, params.nested_share_records)
        self.assertNotIn(orphan_uid, params.nested_share_record_data)
        self.assertNotIn(orphan_uid, params.nested_share_record_keys)
        self.assertNotIn(orphan_parent_uid, params.nested_share_records)
        self.assertNotIn(orphan_child_uid, params.nested_share_records)

    def test_record_link_key_must_match_the_expected_parent(self):
        from keepercommander.attachment import _get_linked_record_key

        parent_uid, other_parent_uid, file_uid = (
            utils.generate_uid(), utils.generate_uid(), utils.generate_uid())
        parent_key, other_parent_key, file_key = (
            utils.generate_aes_key(), utils.generate_aes_key(), utils.generate_aes_key())
        params = _make_params(
            data_key=utils.generate_aes_key(),
            nested_share_records={
                parent_uid: {'record_key_unencrypted': parent_key},
                other_parent_uid: {'record_key_unencrypted': other_parent_key},
            },
            nested_share_record_links={
                file_uid: [{
                    'parent_uid': other_parent_uid,
                    'record_key': crypto.encrypt_aes_v2(file_key, other_parent_key),
                }],
            },
        )

        self.assertIsNone(
            _get_linked_record_key(params, parent_uid, file_uid, parent_key))
        params.nested_share_record_links[file_uid].append({
            'parent_uid': parent_uid,
            'record_key': crypto.encrypt_aes_v2(file_key, parent_key),
        })
        self.assertEqual(
            _get_linked_record_key(params, parent_uid, file_uid, parent_key), file_key)

        params.nested_share_record_links[file_uid] = [{
            'parent_uid': parent_uid, 'record_key': file_key,
        }]
        self.assertIsNone(
            _get_linked_record_key(params, parent_uid, file_uid, parent_key))

    def test_record_link_key_does_not_fall_back_to_data_key(self):
        from keepercommander.nested_share_folder.sync import _try_decrypt_record_key

        record_uid, parent_uid = utils.generate_uid(), utils.generate_uid()
        data_key, parent_key, record_key = (
            utils.generate_aes_key(), utils.generate_aes_key(), utils.generate_aes_key())
        params = _make_params(
            data_key=data_key,
            nested_share_records={
                parent_uid: {'record_key_unencrypted': parent_key},
            },
        )
        entry = {
            'record_uid': record_uid,
            'parent_uid': utils.generate_uid(),
            'record_key': crypto.encrypt_aes_v2(record_key, data_key),
            'encrypted_key_type': folder_pb2.encrypted_by_data_key_gcm,
            'source': 'record_link',
        }

        self.assertIsNone(_try_decrypt_record_key(entry, params))

    def test_gcm_record_link_never_falls_back_to_cbc(self):
        from keepercommander.nested_share_folder.sync import _try_decrypt_record_key

        record_uid, parent_uid = utils.generate_uid(), utils.generate_uid()
        parent_key = utils.generate_aes_key()
        params = _make_params(nested_share_records={
            parent_uid: {'record_key_unencrypted': parent_key},
        })
        legacy_child_key = utils.generate_aes_key()
        legacy_entry = {
            'record_uid': record_uid,
            'parent_uid': parent_uid,
            'record_key': crypto.encrypt_aes_v1(legacy_child_key, parent_key),
            'source': 'record_link',
        }
        self.assertEqual(_try_decrypt_record_key(legacy_entry, params), legacy_child_key)

        entry = {
            'record_uid': record_uid,
            'parent_uid': parent_uid,
            'record_key': crypto.encrypt_aes_v2(utils.generate_aes_key(), parent_key),
            'source': 'record_link',
        }
        with mock.patch('keepercommander.crypto.decrypt_aes_v2', side_effect=ValueError), \
                mock.patch('keepercommander.crypto.decrypt_aes_v1',
                           return_value=utils.generate_aes_key()) as cbc_decrypt:
            self.assertIsNone(_try_decrypt_record_key(entry, params))
        cbc_decrypt.assert_not_called()

    def test_unwrapped_32_byte_server_record_key_is_rejected(self):
        from keepercommander.attachment import _decrypt_linked_file_key
        from keepercommander.proto import record_pb2

        params = _make_params(data_key=utils.generate_aes_key())
        file_data = record_pb2.RecordData()
        file_data.version = 4
        file_data.recordKey = utils.generate_aes_key()
        file_data.recordKeyType = record_pb2.ENCRYPTED_BY_DATA_KEY_GCM

        self.assertIsNone(_decrypt_linked_file_key(params, file_data))

    def test_sync_reconstructs_linked_attachment_key_and_data(self):
        from keepercommander.nested_share_folder.sync import create_accumulator, process
        from keepercommander.proto import SyncDown_pb2, folder_pb2

        parent_uid, parent_obj = _make_record()
        parent_key = parent_obj['record_key_unencrypted']
        child_uid = utils.generate_uid()
        child_key = utils.generate_aes_key()
        parent_data = {
            'type': 'login', 'title': 'Shared parent',
            'fields': [{'type': 'fileRef', 'value': [child_uid]}],
        }
        child_data = {
            'title': 'Shared attachment', 'name': 'shared.txt',
            'type': 'text/plain', 'size': 23,
        }
        params = _make_params(
            nested_share_records={parent_uid: parent_obj},
            nested_share_folder_records={'folder': {parent_uid}},
            record_link_cache={},
        )
        acc = create_accumulator()

        parent_meta = SyncDown_pb2.DriveRecord()
        parent_meta.recordUid = utils.base64_url_decode(parent_uid)
        parent_meta.revision = 1
        parent_meta.version = 3
        child_meta = SyncDown_pb2.DriveRecord()
        child_meta.recordUid = utils.base64_url_decode(child_uid)
        child_meta.revision = 1
        child_meta.version = 4
        acc['records'].extend((parent_meta, child_meta))

        parent_record_data = folder_pb2.RecordData()
        parent_record_data.recordUid = utils.base64_url_decode(parent_uid)
        parent_record_data.data = crypto.encrypt_aes_v2(
            json.dumps(parent_data).encode('utf-8'), parent_key)
        child_record_data = folder_pb2.RecordData()
        child_record_data.recordUid = utils.base64_url_decode(child_uid)
        child_record_data.data = crypto.encrypt_aes_v2(
            json.dumps(child_data).encode('utf-8'), child_key)
        acc['record_data'].extend((parent_record_data, child_record_data))

        link = SyncDown_pb2.RecordLink()
        link.parentRecordUid = utils.base64_url_decode(parent_uid)
        link.childRecordUid = utils.base64_url_decode(child_uid)
        link.recordKey = crypto.encrypt_aes_v2(child_key, parent_key)
        acc['record_links'].append(link)

        process(params, acc)

        self.assertEqual(
            params.nested_share_records[child_uid]['record_key_unencrypted'], child_key)
        self.assertEqual(
            params.nested_share_record_data[child_uid]['data_json']['name'], 'shared.txt')
        link_key = params.nested_share_record_keys[child_uid][0]
        self.assertEqual(link_key['parent_uid'], parent_uid)
        self.assertNotIn('encrypted_key_type', link_key)

    def test_removed_record_link_clears_only_matching_key_candidate(self):
        from keepercommander.nested_share_folder.sync import (
            _process_record_links, _process_removed_record_links)
        from keepercommander.proto import SyncDown_pb2

        parent_uid = utils.generate_uid()
        other_parent_uid = utils.generate_uid()
        child_uid = utils.generate_uid()
        key = b'wrapped-key-one'
        other_key = b'wrapped-key-two'
        params = _make_params()
        links = []
        for parent, wrapped in ((parent_uid, key), (other_parent_uid, other_key)):
            link = SyncDown_pb2.RecordLink()
            link.parentRecordUid = utils.base64_url_decode(parent)
            link.childRecordUid = utils.base64_url_decode(child_uid)
            link.recordKey = wrapped
            links.append(link)
        _process_record_links(params, links)

        removed = SyncDown_pb2.RecordLink()
        removed.parentRecordUid = utils.base64_url_decode(parent_uid)
        removed.childRecordUid = utils.base64_url_decode(child_uid)
        removed.recordKey = key
        _process_removed_record_links(params, [removed])

        self.assertEqual(
            [x['parent_uid'] for x in params.nested_share_record_links[child_uid]],
            [other_parent_uid])
        self.assertEqual(
            [x['parent_uid'] for x in params.nested_share_record_keys[child_uid]],
            [other_parent_uid])

    def test_process_empty(self):
        from keepercommander.nested_share_folder.sync import process, create_accumulator
        process(_make_params(), create_accumulator())


class TestNestedShareFolderFolderCommands(TestCase):

    def setUp(self):
        mock.patch('keepercommander.api.communicate_rest').start()
        mock.patch('keepercommander.api.communicate').start()

    def tearDown(self):
        mock.patch.stopall()

    @patch('keepercommander.commands.nested_share_folder.folder_commands._nsf.create_folder_v3')
    def test_mkdir(self, mock_create):
        from keepercommander.commands.nested_share_folder import NestedShareFolderMkdirCommand
        mock_create.return_value = {
            'folder_uid': utils.generate_uid(), 'status': 'SUCCESS',
            'message': '', 'success': True,
        }
        cmd = NestedShareFolderMkdirCommand()
        with mock.patch('builtins.print'):
            cmd.execute(_make_params(), folder='NewFolder')
        mock_create.assert_called_once()

    @patch('keepercommander.commands.nested_share_folder.folder_commands._nsf.create_folder_v3')
    def test_mkdir_allows_duplicate_root_name(self, mock_create):
        from keepercommander.commands.nested_share_folder import NestedShareFolderMkdirCommand

        existing_uid, existing = _make_folder(name='Duplicate Root')
        second_uid, second = _make_folder(name='Duplicate Root')
        mock_create.return_value = {
            'folder_uid': utils.generate_uid(), 'status': 'SUCCESS',
            'message': '', 'success': True,
        }
        params = _make_params(
            nested_share_folders={
                existing_uid: existing,
                second_uid: second,
            })

        NestedShareFolderMkdirCommand().execute(params, folder='Duplicate Root')

        mock_create.assert_called_once()
        self.assertIsNone(mock_create.call_args.kwargs['parent_uid'])

    @patch('keepercommander.commands.nested_share_folder.folder_commands._nsf.create_folder_v3')
    def test_mkdir_allows_duplicate_owned_root_name(self, mock_create):
        from keepercommander.commands.nested_share_folder import NestedShareFolderMkdirCommand

        existing_uid, existing = _make_folder(name='Owned Root')
        existing['owner_username'] = 'victim@example.com'
        created_uid = utils.generate_uid()
        mock_create.return_value = {
            'folder_uid': created_uid, 'status': 'SUCCESS',
            'message': '', 'success': True,
        }
        params = _make_params(
            user='victim@example.com',
            nested_share_folders={existing_uid: existing})

        result = NestedShareFolderMkdirCommand().execute(
            params, folder='Owned Root')

        self.assertEqual(result, created_uid)
        mock_create.assert_called_once()
        self.assertIsNone(mock_create.call_args.kwargs['parent_uid'])

    @patch('keepercommander.commands.nested_share_folder.folder_commands._nsf.create_folder_v3')
    def test_mkdir_rejects_duplicate_parent_name(self, mock_create):
        from keepercommander.commands.nested_share_folder import NestedShareFolderMkdirCommand

        first_uid, first = _make_folder(name='Duplicate Parent')
        second_uid, second = _make_folder(name='Duplicate Parent')
        params = _make_params(
            user='victim@example.com',
            nested_share_folders={
                first_uid: dict(first, owner_username='victim@example.com'),
                second_uid: dict(second, owner_username='victim@example.com'),
            },
        )

        with self.assertRaises(CommandError):
            NestedShareFolderMkdirCommand().execute(
                params, folder='Duplicate Parent/Child')
        mock_create.assert_not_called()

    @patch('keepercommander.commands.nested_share_folder.folder_commands._nsf.create_folder_v3')
    def test_mkdir_resolves_parent_uid_in_path(self, mock_create):
        """Parent path segments that are NSF UIDs resolve to the folder, not a name."""
        parent_uid = 'tY6D-RanxY252zzBY_xU4A'
        child_uid = utils.generate_uid()
        mock_create.return_value = {
            'folder_uid': child_uid, 'status': 'SUCCESS',
            'message': '', 'success': True,
        }
        parent_fuid, parent_fobj = _make_folder(
            folder_uid=parent_uid, name='Real Parent')
        cmd = NestedShareFolderMkdirCommand()
        with mock.patch('builtins.print'):
            cmd.execute(
                _make_params(nested_share_folders={parent_uid: parent_fobj}),
                folder=f'{parent_uid}/My Child Folder',
            )
        mock_create.assert_called_once_with(
            params=mock.ANY,
            folder_name='My Child Folder',
            parent_uid=parent_uid,
            color=None,
            inherit_permissions=True,
        )

    @patch('keepercommander.commands.nested_share_folder.folder_commands._nsf.create_folder_v3')
    def test_mkdir_resolves_parent_name_in_path(self, mock_create):
        """Parent path segments that match an existing folder name resolve by name."""
        parent_fuid, parent_fobj = _make_folder(name='Engineering')
        child_uid = utils.generate_uid()
        mock_create.return_value = {
            'folder_uid': child_uid, 'status': 'SUCCESS',
            'message': '', 'success': True,
        }
        cmd = NestedShareFolderMkdirCommand()
        with mock.patch('builtins.print'):
            cmd.execute(
                _make_params(nested_share_folders={parent_fuid: parent_fobj}),
                folder='Engineering/New Folder KD 1 June',
            )
        mock_create.assert_called_once_with(
            params=mock.ANY,
            folder_name='New Folder KD 1 June',
            parent_uid=parent_fuid,
            color=None,
            inherit_permissions=True,
        )

    @patch('keepercommander.commands.nested_share_folder.folder_commands._nsf.create_folder_v3')
    def test_mkdir_creates_intermediate_name_segments(self, mock_create):
        """Multi-segment name paths create missing intermediate folders."""
        eng_uid = utils.generate_uid()
        child_uid = utils.generate_uid()
        mock_create.side_effect = [
            {
                'folder_uid': eng_uid, 'status': 'SUCCESS',
                'message': '', 'success': True,
            },
            {
                'folder_uid': child_uid, 'status': 'SUCCESS',
                'message': '', 'success': True,
            },
        ]
        cmd = NestedShareFolderMkdirCommand()
        with mock.patch('builtins.print'):
            cmd.execute(_make_params(), folder='Engineering/New Folder KD 1 June')
        self.assertEqual(mock_create.call_count, 2)
        mock_create.assert_any_call(
            params=mock.ANY,
            folder_name='Engineering',
            parent_uid=None,
            color=None,
            inherit_permissions=True,
        )
        mock_create.assert_any_call(
            params=mock.ANY,
            folder_name='New Folder KD 1 June',
            parent_uid=eng_uid,
            color=None,
            inherit_permissions=True,
        )

    @patch('keepercommander.nested_share_folder.folder_api.update_folder_v3')
    def test_update_folder(self, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareFolderUpdateCommand
        mock_update.return_value = {
            'folder_uid': 'fuid', 'status': 'SUCCESS',
            'message': '', 'success': True,
        }
        fuid, fobj = _make_folder(name='OldName')
        cmd = NestedShareFolderUpdateCommand()
        with mock.patch('builtins.print'):
            cmd.execute(_make_params(nested_share_folders={fuid: fobj}),
                        folder=fuid, folder_name='NewName')
        mock_update.assert_called_once()

    def test_list_empty(self):
        from keepercommander.commands.nested_share_folder import NestedShareFolderListCommand
        cmd = NestedShareFolderListCommand()
        with mock.patch('builtins.print'):
            cmd.execute(_make_params())

    def test_list_with_data(self):
        from keepercommander.commands.nested_share_folder import NestedShareFolderListCommand
        fuid, fobj = _make_folder(name='Documents')
        ruid, robj = _make_record(title='Note')
        params = _make_params(
            nested_share_folders={fuid: fobj},
            nested_share_records={ruid: robj},
            nested_share_record_data={ruid: {'data_json': {'title': 'Note', 'type': 'general'}}},
        )
        cmd = NestedShareFolderListCommand()
        with mock.patch('builtins.print'):
            cmd.execute(params, folders=True)
            cmd.execute(params, records=True)

    def test_list_roe_eligible_filters_folders(self):
        from keepercommander.commands.nested_share_folder import NestedShareFolderListCommand
        eligible_uid, eligible_obj = _make_folder(name='Eligible')
        plain_uid, plain_obj = _make_folder(name='Plain')
        pam_uid, pam_obj = _make_record(title='PAM User')
        params = _make_params(
            nested_share_folders={
                eligible_uid: eligible_obj,
                plain_uid: plain_obj,
            },
            nested_share_folder_records={
                eligible_uid: {pam_uid},
                plain_uid: set(),
            },
            nested_share_records={pam_uid: pam_obj},
            nested_share_record_data={
                pam_uid: {'data_json': {'title': 'PAM User', 'type': 'pamUser'}},
            },
            record_rotation_cache={pam_uid: {'record_uid': pam_uid}},
        )
        cmd = NestedShareFolderListCommand()
        with mock.patch('keepercommander.commands.base.dump_report_data') as dump:
            cmd.execute(params, roe_eligible=True)
        rows = dump.call_args[0][0]
        uids = {row[1] for row in rows}
        self.assertEqual(uids, {eligible_uid})


class TestNestedShareFolderRecordCommands(TestCase):

    def setUp(self):
        mock.patch('keepercommander.api.communicate_rest').start()
        mock.patch('keepercommander.api.communicate').start()

    def tearDown(self):
        mock.patch.stopall()

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.create_record_v3')
    def test_add_record(self, mock_create):
        from keepercommander.commands.nested_share_folder import NestedShareRecordAddCommand
        mock_create.return_value = {
            'record_uid': utils.generate_uid(), 'status': 'SUCCESS',
            'message': '', 'success': True, 'revision': 1,
        }
        fuid, fobj = _make_folder()
        cmd = NestedShareRecordAddCommand()
        with mock.patch('builtins.print'):
            cmd.execute(_make_params(nested_share_folders={fuid: fobj}, record_type_cache={}),
                        title='New Record', folder_uid=fuid, force=True,
                        record_type='general', fields=[])

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.create_record_v3')
    def test_add_record_rejects_restricted_record_type(self, mock_create):
        from keepercommander.commands.nested_share_folder import NestedShareRecordAddCommand
        fuid, fobj = _make_folder()
        params = _make_params(
            nested_share_folders={fuid: fobj},
            record_type_cache={1: json.dumps({'$id': 'login'})},
            enforcements={
                'jsons': [{'key': 'restrict_record_types', 'value': '{"std": [1], "ent": []}'}],
            },
        )
        cmd = NestedShareRecordAddCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(params, title='Blocked', record_type='login', fields=[], force=True)
        self.assertIn('restricted', str(ctx.exception).lower())
        mock_create.assert_not_called()

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.create_record_v3')
    def test_add_record_rejects_shared_in_path_shadow(self, mock_create):
        from keepercommander.commands.nested_share_folder import NestedShareRecordAddCommand

        attacker_uid, attacker = _make_folder(name='Clients/Acme')
        attacker['owner_username'] = 'attacker@example.com'
        params = _make_params(
            user='victim@example.com',
            nested_share_folders={attacker_uid: attacker},
            record_type_cache={},
        )

        with self.assertRaises(CommandError) as ctx:
            NestedShareRecordAddCommand().execute(
                params, title='Blocked', record_type='general',
                folder_uid='Clients/Acme', fields=[], force=True)
        self.assertIn('Cannot resolve "Clients/Acme" by name', str(ctx.exception))
        self.assertIn('Use the object UID', str(ctx.exception))
        mock_create.assert_not_called()

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.create_record_v3')
    def test_add_record_allows_manual_weak_password(self, mock_create):
        from keepercommander.commands.nested_share_folder import NestedShareRecordAddCommand
        mock_create.return_value = {
            'record_uid': utils.generate_uid(), 'status': 'SUCCESS',
            'message': '', 'success': True, 'revision': 1,
        }
        fuid, fobj = _make_folder()
        params = _make_params(
            nested_share_folders={fuid: fobj},
            enforcements={
                'jsons': [{
                    'key': 'generated_password_complexity',
                    'value': json.dumps([{
                        'length': 12, 'lower-use': True, 'lower-min': 1,
                        'upper-use': True, 'upper-min': 1,
                        'digit-use': True, 'digit-min': 1,
                    }]),
                }],
            },
        )
        cmd = NestedShareRecordAddCommand()
        cmd.execute(params, title='Weak', record_type='general',
                    fields=['password=abc'], force=False)
        mock_create.assert_called_once()

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.create_record_v3')
    def test_add_record_allows_weak_password_with_force(self, mock_create):
        from keepercommander.commands.nested_share_folder import NestedShareRecordAddCommand
        mock_create.return_value = {
            'record_uid': utils.generate_uid(), 'status': 'SUCCESS',
            'message': '', 'success': True, 'revision': 1,
        }
        fuid, fobj = _make_folder()
        params = _make_params(
            nested_share_folders={fuid: fobj},
            enforcements={
                'jsons': [{
                    'key': 'generated_password_complexity',
                    'value': json.dumps([{
                        'length': 12,
                        'lower-use': True, 'lower-min': 1,
                        'upper-use': True, 'upper-min': 1,
                        'digit-use': True, 'digit-min': 1,
                    }]),
                }],
            },
        )
        cmd = NestedShareRecordAddCommand()
        cmd.execute(params, title='Weak', record_type='general',
                    fields=['password=abc'], force=True)
        mock_create.assert_called_once()

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.create_record_v3')
    def test_add_record_gen_uses_password_policy(self, mock_create):
        from keepercommander.commands.nested_share_folder import NestedShareRecordAddCommand
        mock_create.return_value = {
            'record_uid': utils.generate_uid(), 'status': 'SUCCESS',
            'message': '', 'success': True, 'revision': 1,
        }
        fuid, fobj = _make_folder()
        params = _make_params(
            nested_share_folders={fuid: fobj},
            enforcements={
                'jsons': [{
                    'key': 'generated_password_complexity',
                    'value': json.dumps([{
                        'length': 16,
                        'lower-use': True, 'lower-min': 2,
                        'upper-use': True, 'upper-min': 2,
                        'digit-use': True, 'digit-min': 2,
                        'special-use': True, 'special-min': 1,
                        'special': '!@#$',
                    }]),
                }],
            },
        )
        cmd = NestedShareRecordAddCommand()
        cmd.execute(params, title='Generated', record_type='general',
                    fields=['password=$GEN'], force=False)
        mock_create.assert_called_once()
        record_data = mock_create.call_args.kwargs['record_data']
        password = next(
            v[0] for f in record_data['fields']
            if f.get('type') == 'password' for v in [f.get('value', [])] if v
        )
        self.assertGreaterEqual(len(password), 16)
        self.assertGreaterEqual(sum(1 for c in password if c.islower()), 2)
        self.assertGreaterEqual(sum(1 for c in password if c.isupper()), 2)
        self.assertGreaterEqual(sum(1 for c in password if c.isdigit()), 2)
        self.assertGreaterEqual(sum(1 for c in password if c in '!@#$'), 1)

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_record_rejects_restricted_record_type(self, mock_perm, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        ruid, robj = _make_record()
        params = _make_params(
            nested_share_records={ruid: robj},
            record_cache={ruid: {'revision': 1, 'data_unencrypted': json.dumps({
                'type': 'login', 'title': 'Old', 'fields': [],
            })}},
            record_type_cache={1: json.dumps({'$id': 'login'})},
            enforcements={
                'jsons': [{'key': 'restrict_record_types', 'value': '{"std": [1], "ent": []}'}],
            },
        )
        cmd = NestedShareRecordUpdateCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(params, record_uids=[ruid], record_type='login', fields=[])
        self.assertIn('restricted', str(ctx.exception).lower())
        mock_update.assert_not_called()

    @patch('keepercommander.enforcement.MasterPasswordReentryEnforcer.check_and_enforce',
           return_value=False)
    def test_nsf_record_update_enforces_master_password_reentry(self, mock_reauth):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        ruid, params = self._nsf_update_params({
            'type': 'login', 'title': 'Protected', 'fields': [], 'custom': [],
        })

        with self.assertRaises(CommandError) as ctx:
            NestedShareRecordUpdateCommand().execute(
                params, record_uids=[ruid], fields=['login=alice'])

        self.assertIn('re-authentication failed', str(ctx.exception).lower())
        mock_reauth.assert_called_once_with(params, 'record_level')

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.enforcement.MasterPasswordReentryEnforcer.check_and_enforce',
           return_value=False)
    def test_routed_record_update_enforces_master_password_reentry(
            self, mock_reauth, mock_update):
        from keepercommander.commands.record_edit import RecordUpdateCommand

        ruid, params = self._nsf_update_params({
            'type': 'login', 'title': 'Protected', 'fields': [], 'custom': [],
        })
        with self.assertRaises(CommandError) as ctx:
            RecordUpdateCommand().execute(params, record=ruid, fields=['login=alice'])

        self.assertIn('re-authentication failed', str(ctx.exception).lower())
        mock_reauth.assert_called_once_with(params, 'record_level')
        mock_update.assert_not_called()

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_record_allows_manual_weak_password(self, mock_perm, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        mock_update.return_value = {
            'record_uid': 'x', 'status': 'SUCCESS',
            'message': '', 'success': True, 'revision': 2,
        }
        ruid, robj = _make_record()
        params = _make_params(
            nested_share_records={ruid: robj},
            record_cache={ruid: {'revision': 1, 'data_unencrypted': json.dumps({
                'type': 'login', 'title': 'Old',
                'fields': [{'type': 'password', 'value': ['ExistingPass123']}],
            })}},
            enforcements={
                'jsons': [{
                    'key': 'generated_password_complexity',
                    'value': json.dumps([{
                        'length': 12,
                        'lower-use': True, 'lower-min': 1,
                        'upper-use': True, 'upper-min': 1,
                        'digit-use': True, 'digit-min': 1,
                    }]),
                }],
            },
        )
        cmd = NestedShareRecordUpdateCommand()
        cmd.execute(params, record_uids=[ruid], fields=['password=abc'], force=False)
        mock_update.assert_called_once()

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_record_enforces_matching_domain_policy_for_manual_password(
            self, mock_perm, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        ruid, robj = _make_record()
        params = _make_params(
            nested_share_records={ruid: robj},
            record_cache={ruid: {'revision': 1, 'data_unencrypted': json.dumps({
                'type': 'login', 'title': 'Old',
                'fields': [{'type': 'password', 'value': ['ExistingPass123']}],
            })}},
            enforcements={
                'jsons': [{
                    'key': 'generated_password_complexity',
                    'value': json.dumps([{
                        'domains': ['example.com'],
                        'length': 12,
                        'passphrase-allow': False,
                    }]),
                }],
            },
        )

        NestedShareRecordUpdateCommand().execute(
            params, record_uids=[ruid],
            fields=['password=weak', 'url=https://example.com/login'],
            force=False)

        mock_update.assert_not_called()

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_record_gen_password_uses_password_policy(self, mock_perm, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        ruid, robj = _make_record()
        params = _make_params(
            nested_share_records={ruid: robj},
            record_cache={ruid: {'revision': 1, 'data_unencrypted': json.dumps({
                'type': 'login', 'title': 'Old',
                'fields': [{'type': 'password', 'value': ['ExistingPass123']}],
            })}},
            enforcements={
                'jsons': [{
                    'key': 'generated_password_complexity',
                    'value': json.dumps([{
                        'length': 16,
                        'lower-use': True, 'lower-min': 2,
                        'upper-use': True, 'upper-min': 2,
                        'digit-use': True, 'digit-min': 2,
                        'special-use': True, 'special-min': 1,
                        'special': '!@#$',
                    }]),
                }],
            },
        )
        self._stub_update(mock_update, ruid)
        cmd = NestedShareRecordUpdateCommand()
        cmd.execute(params, record_uids=[ruid], fields=['password=$GEN'], force=True)
        data = self._updated_data(mock_update)
        password = next(
            v[0] for f in data['fields']
            if f.get('type') == 'password' for v in [f.get('value', [])] if v
        )
        self.assertGreaterEqual(len(password), 16)
        self.assertGreaterEqual(sum(1 for c in password if c.islower()), 2)
        self.assertGreaterEqual(sum(1 for c in password if c.isupper()), 2)
        self.assertGreaterEqual(sum(1 for c in password if c.isdigit()), 2)
        self.assertGreaterEqual(sum(1 for c in password if c in '!@#$'), 1)

    def _nsf_update_params(self, data):
        ruid, robj = _make_record()
        payload = json.dumps(data)
        params = _make_params(
            nested_share_records={ruid: robj},
            record_cache={ruid: {
                'revision': 1,
                'data_unencrypted': payload,
            }},
            nested_share_record_data={ruid: {'data_json': data}},
        )
        return ruid, params

    @staticmethod
    def _stub_update(mock_update, ruid):
        mock_update.return_value = {
            'record_uid': ruid, 'status': 'SUCCESS', 'message': '', 'success': True,
        }

    @staticmethod
    def _updated_data(mock_update):
        return mock_update.call_args.kwargs['data']

    @staticmethod
    def _by_label(fields):
        return {(f.get('type'), f.get('label') or ''): f for f in fields}

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_matches_labeled_fields_without_merging(self, mock_perm, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        ruid, params = self._nsf_update_params({
            'type': 'pamDatabase',
            'title': 'DB',
            'fields': [
                {'type': 'checkbox', 'label': 'useSSL', 'value': [True]},
                {'type': 'text', 'label': 'databaseId', 'value': []},
                {'type': 'text', 'label': 'providerGroup', 'value': []},
                {'type': 'text', 'label': 'providerRegion', 'value': []},
            ],
            'custom': [],
        })
        self._stub_update(mock_update, ruid)
        cmd = NestedShareRecordUpdateCommand()
        cmd.execute(params, record_uids=[ruid], force=True, fields=[
            'f.checkbox.useSSL=false',
            'f.text.databaseId=abc',
            'f.text.providerGroup=AWS',
            'f.text.providerRegion=us-east-1',
        ])
        data = self._updated_data(mock_update)
        by_label = self._by_label(data['fields'])
        self.assertEqual(by_label[('checkbox', 'useSSL')]['value'], [False])
        self.assertEqual(by_label[('text', 'databaseId')]['value'], ['abc'])
        self.assertEqual(by_label[('text', 'providerGroup')]['value'], ['AWS'])
        self.assertEqual(by_label[('text', 'providerRegion')]['value'], ['us-east-1'])

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_writes_custom_fields_in_place(self, mock_perm, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        ruid, params = self._nsf_update_params({
            'type': 'saasConfiguration',
            'title': 'SaaS',
            'fields': [{'type': 'fileRef', 'value': []}],
            'custom': [
                {'type': 'text', 'label': 'SaaS Type', 'value': ['Okta']},
                {'type': 'text', 'label': 'AppName', 'value': ['Example']},
            ],
        })
        self._stub_update(mock_update, ruid)
        cmd = NestedShareRecordUpdateCommand()
        cmd.execute(params, record_uids=[ruid], force=True, fields=[
            'c.text.SaaS Type=Okta updated',
            'c.text.AppName=Example SaaS App updated',
        ])
        data = self._updated_data(mock_update)
        custom = self._by_label(data.get('custom') or [])
        self.assertEqual(custom[('text', 'SaaS Type')]['value'], ['Okta updated'])
        self.assertEqual(custom[('text', 'AppName')]['value'], ['Example SaaS App updated'])
        field_types = [f.get('type') for f in data['fields']]
        self.assertNotIn('text', field_types)

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_converts_pam_hostname(self, mock_perm, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        ruid, params = self._nsf_update_params({
            'type': 'pamMachine',
            'title': 'Host',
            'fields': [{
                'type': 'pamHostname',
                'value': [{'hostName': 'db.example.com', 'port': '5432'}],
            }],
            'custom': [],
        })
        self._stub_update(mock_update, ruid)
        cmd = NestedShareRecordUpdateCommand()
        cmd.execute(params, record_uids=[ruid], force=True,
                    fields=['f.pamHostname=other.example.com:22'])
        data = self._updated_data(mock_update)
        host = next(f for f in data['fields'] if f.get('type') == 'pamHostname')
        self.assertEqual(host['value'], [{'hostName': 'other.example.com', 'port': '22'}])

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_clears_login_and_removes_custom(self, mock_perm, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        ruid, params = self._nsf_update_params({
            'type': 'login',
            'title': 'Clear',
            'fields': [
                {'type': 'login', 'value': ['alice']},
                {'type': 'password', 'value': ['Secret123']},
            ],
            'custom': [{'type': 'text', 'label': 'AppName', 'value': ['KeepMe']}],
        })
        self._stub_update(mock_update, ruid)
        cmd = NestedShareRecordUpdateCommand()
        cmd.execute(params, record_uids=[ruid], force=True,
                    fields=['login=', 'c.text.AppName='])
        data = self._updated_data(mock_update)
        login = next(f for f in data['fields'] if f.get('type') == 'login')
        self.assertEqual(login['value'], [])
        self.assertFalse(data.get('custom'))

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_appends_and_unescapes_notes(self, mock_perm, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        ruid, params = self._nsf_update_params({
            'type': 'login',
            'title': 'Notes',
            'notes': 'Original notes',
            'fields': [{'type': 'login', 'value': ['user']}],
            'custom': [],
        })
        self._stub_update(mock_update, ruid)
        cmd = NestedShareRecordUpdateCommand()
        cmd.execute(params, record_uids=[ruid], force=True, fields=[],
                    notes='+Rotated 2026-08-18')
        data = self._updated_data(mock_update)
        self.assertEqual(data['notes'], 'Original notes\nRotated 2026-08-18')

        mock_update.reset_mock()
        self._stub_update(mock_update, ruid)
        cmd.execute(params, record_uids=[ruid], force=True, fields=[],
                    notes='line1\\nline2')
        data = self._updated_data(mock_update)
        self.assertEqual(data['notes'], 'line1\nline2')

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_rejects_missing_record_data(self, mock_perm, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        ruid, robj = _make_record()
        params = _make_params(nested_share_records={ruid: robj})
        cmd = NestedShareRecordUpdateCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(params, record_uids=[ruid], title='X', fields=[])
        self.assertIn('not available', str(ctx.exception).lower())
        mock_update.assert_not_called()
    def test_update_rejects_invalid_field_spec(self):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        cmd = NestedShareRecordUpdateCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(_make_params(), record_uids=['x'], fields=['nocolon'])
        self.assertIn('invalid field specification', str(ctx.exception).lower())

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_title_only_preserves_custom(self, mock_perm, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        ruid, params = self._nsf_update_params({
            'type': 'login',
            'title': 'Old',
            'fields': [{'type': 'login', 'value': ['alice']}],
            'custom': [{'type': 'text', 'label': 'AppName', 'value': ['KeepMe']}],
        })
        self._stub_update(mock_update, ruid)
        NestedShareRecordUpdateCommand().execute(
            params, record_uids=[ruid], title='New', fields=[], force=True)
        data = self._updated_data(mock_update)
        self.assertEqual(data['title'], 'New')
        custom = self._by_label(data.get('custom') or [])
        self.assertEqual(custom[('text', 'AppName')]['value'], ['KeepMe'])

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_rejects_legacy_and_general_record_type(self, mock_perm, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        ruid, params = self._nsf_update_params({
            'type': 'login', 'title': 'Typed', 'fields': [], 'custom': [],
        })
        cmd = NestedShareRecordUpdateCommand()
        for record_type in ('legacy', 'general'):
            with self.assertRaises(CommandError) as ctx:
                cmd.execute(params, record_uids=[ruid], record_type=record_type, fields=[])
            self.assertIn('not valid for nsf', str(ctx.exception).lower())
        mock_update.assert_not_called()

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_failed_request_does_not_mutate_cache(self, mock_perm, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        ruid, robj = _make_record()
        cache_data = {
            'type': 'login',
            'title': 'Old',
            'fields': [{'type': 'login', 'value': ['alice']}],
            'custom': [],
        }
        params = _make_params(
            nested_share_records={ruid: robj},
            record_cache={ruid: {'revision': 1}},
            nested_share_record_data={ruid: {'data_json': cache_data}},
        )
        mock_update.return_value = {
            'success': False, 'status': 'RS_ACCESS_DENIED', 'message': 'denied',
        }
        with self.assertRaises(CommandError):
            NestedShareRecordUpdateCommand().execute(
                params, record_uids=[ruid], fields=['login=bob'], force=True)
        self.assertEqual(cache_data['fields'][0]['value'], ['alice'])

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_retries_out_of_sync_with_typed_fields(self, mock_perm, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        ruid, params = self._nsf_update_params({
            'type': 'pamDatabase',
            'title': 'DB',
            'fields': [
                {'type': 'checkbox', 'label': 'useSSL', 'value': [True]},
                {'type': 'text', 'label': 'databaseId', 'value': []},
            ],
            'custom': [],
        })

        def _side_effect(**kwargs):
            if mock_update.call_count == 1:
                params.record_cache[ruid]['data_unencrypted'] = json.dumps({
                    'type': 'pamDatabase',
                    'title': 'DB',
                    'fields': [
                        {'type': 'checkbox', 'label': 'useSSL', 'value': [True]},
                        {'type': 'text', 'label': 'databaseId', 'value': ['from-sync']},
                    ],
                    'custom': [],
                })
                return {
                    'success': False, 'status': 'RS_OUT_OF_SYNC',
                    'message': 'This object no longer exists.',
                }
            return {
                'record_uid': ruid, 'status': 'SUCCESS', 'message': '', 'success': True,
            }

        mock_update.side_effect = _side_effect
        NestedShareRecordUpdateCommand().execute(
            params, record_uids=[ruid], force=True,
            fields=['f.checkbox.useSSL=false'])
        self.assertEqual(mock_update.call_count, 2)
        data = self._updated_data(mock_update)
        by_label = self._by_label(data['fields'])
        self.assertEqual(by_label[('checkbox', 'useSSL')]['value'], [False])
        self.assertEqual(by_label[('text', 'databaseId')]['value'], ['from-sync'])

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_retry_rechecks_manual_password_against_refreshed_url(
            self, mock_perm, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        ruid, params = self._nsf_update_params({
            'type': 'login',
            'title': 'Login',
            'fields': [
                {'type': 'url', 'value': ['https://other.example']},
                {'type': 'password', 'value': ['ExistingPass123']},
            ],
            'custom': [],
        })
        params.enforcements = {
            'jsons': [{
                'key': 'generated_password_complexity',
                'value': json.dumps([{
                    'domains': ['example.com'],
                    'length': 12,
                    'passphrase-allow': False,
                }]),
            }],
        }

        def _side_effect(**kwargs):
            if mock_update.call_count == 1:
                params.record_cache[ruid]['data_unencrypted'] = json.dumps({
                    'type': 'login',
                    'title': 'Login',
                    'fields': [
                        {'type': 'url', 'value': ['https://example.com']},
                        {'type': 'password', 'value': ['ExistingPass123']},
                    ],
                    'custom': [],
                })
                return {
                    'success': False, 'status': 'RS_OUT_OF_SYNC',
                    'message': 'Record changed on another client.',
                }
            return {
                'record_uid': ruid, 'status': 'SUCCESS',
                'message': '', 'success': True,
            }

        mock_update.side_effect = _side_effect
        NestedShareRecordUpdateCommand().execute(
            params, record_uids=[ruid], fields=['password=weak'], force=False)

        mock_update.assert_called_once()

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_sets_sync_data_after_partial_batch_failure(self, mock_perm, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        ruid1, params = self._nsf_update_params({
            'type': 'login', 'title': 'One',
            'fields': [{'type': 'login', 'value': ['alice']}], 'custom': [],
        })
        ruid2, robj2 = _make_record()
        params.nested_share_records[ruid2] = robj2
        params.record_cache[ruid2] = {
            'revision': 1,
            'data_unencrypted': json.dumps({
                'type': 'login', 'title': 'Two',
                'fields': [{'type': 'login', 'value': ['bob']}], 'custom': [],
            }),
        }
        mock_update.side_effect = [
            {'record_uid': ruid1, 'status': 'SUCCESS', 'message': '', 'success': True},
            {'success': False, 'status': 'RS_ACCESS_DENIED', 'message': 'denied'},
        ]
        with self.assertRaises(CommandError):
            NestedShareRecordUpdateCommand().execute(
                params, record_uids=[ruid1, ruid2], title='Updated', fields=[], force=True)
        self.assertEqual(mock_update.call_count, 2)
        self.assertTrue(params.sync_data)

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_allows_weak_manual_passwords_in_batch(self, mock_perm, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        policy = json.dumps([{
            'length': 12,
            'lower-use': True, 'lower-min': 1,
            'upper-use': True, 'upper-min': 1,
            'digit-use': True, 'digit-min': 1,
        }])
        ruid1, params = self._nsf_update_params({
            'type': 'login', 'title': 'Weak',
            'fields': [{'type': 'password', 'value': ['abc']}], 'custom': [],
        })
        ruid2, robj2 = _make_record()
        params.nested_share_records[ruid2] = robj2
        params.record_cache[ruid2] = {
            'revision': 1,
            'data_unencrypted': json.dumps({
                'type': 'login', 'title': 'Strong',
                'fields': [{'type': 'password', 'value': ['ExistingPass123']}],
                'custom': [],
            }),
        }
        params.enforcements = {'jsons': [{'key': 'generated_password_complexity', 'value': policy}]}
        self._stub_update(mock_update, ruid1)
        self._stub_update(mock_update, ruid2)
        NestedShareRecordUpdateCommand().execute(
            params, record_uids=[ruid1, ruid2], title='Updated', fields=[], force=False)
        self.assertEqual(mock_update.call_count, 2)
        self.assertTrue(params.sync_data)

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_empty_title_does_not_clear_existing(self, mock_perm, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        ruid, params = self._nsf_update_params({
            'type': 'login', 'title': 'Keep Me',
            'fields': [{'type': 'login', 'value': ['alice']}], 'custom': [],
        })
        self._stub_update(mock_update, ruid)
        NestedShareRecordUpdateCommand().execute(
            params, record_uids=[ruid], title='', fields=['login=bob'], force=True)
        data = self._updated_data(mock_update)
        self.assertEqual(data['title'], 'Keep Me')
        login = next(f for f in data['fields'] if f.get('type') == 'login')
        self.assertEqual(login['value'], ['bob'])

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_rejects_empty_attachment_selector(self, mock_perm, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        ruid, params = self._nsf_update_params({
            'type': 'login', 'title': 'Files', 'fields': [], 'custom': [],
        })
        with self.assertRaises(CommandError) as ctx:
            NestedShareRecordUpdateCommand().execute(
                params, record_uids=[ruid], fields=['file='], force=False)
        self.assertIn('specify an attachment uid or exact name', str(ctx.exception).lower())
        mock_update.assert_not_called()

    @patch('keepercommander.commands.nested_share_folder.record_commands.attachment.upload_attachments')
    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_replaces_attachment_with_classic_file_field_syntax(
            self, _mock_perm, mock_update, mock_upload):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand

        old_uid = utils.generate_uid()
        new_uid = utils.generate_uid()
        new_key = utils.generate_aes_key()
        ruid, params = self._nsf_update_params({
            'type': 'login', 'title': 'Replace with classic syntax',
            'fields': [{'type': 'fileRef', 'value': [old_uid]}],
            'custom': [],
        })
        params.enterprise_ec_key = None

        def upload(_params, record, tasks):
            record.get_typed_field('fileRef').value.append(new_uid)
            record.linked_keys = {new_uid: new_key}

        mock_upload.side_effect = upload
        self._stub_update(mock_update, ruid)
        with tempfile.NamedTemporaryFile() as replacement_file:
            NestedShareRecordUpdateCommand().execute(
                params, record_uids=[ruid],
                fields=[f'file.{old_uid}=', f'file=@{replacement_file.name}'],
                force=True)

        mock_upload.assert_called_once()
        call = mock_update.call_args.kwargs
        self.assertEqual(call['record_links_add'], {new_uid: new_key})
        self.assertEqual(call['record_links_remove'], [old_uid])
        file_ref = next(f for f in call['data']['fields'] if f.get('type') == 'fileRef')
        self.assertEqual(file_ref['value'], [new_uid])

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.remove_record_v3')
    @patch('keepercommander.commands.nested_share_folder.record_commands.attachment.upload_attachments')
    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_failed_nsf_update_trashes_newly_uploaded_file(
            self, _mock_perm, mock_update, mock_upload, mock_remove):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand

        new_uid = utils.generate_uid()
        ruid, params = self._nsf_update_params({
            'type': 'login', 'title': 'Upload failure cleanup',
            'fields': [{'type': 'fileRef', 'value': []}],
            'custom': [],
        })
        params.enterprise_ec_key = None

        def upload(_params, record, _tasks):
            record.get_typed_field('fileRef').value.append(new_uid)
            record.linked_keys = {new_uid: utils.generate_aes_key()}

        mock_upload.side_effect = upload
        mock_update.return_value = {
            'success': False, 'status': 'RS_ACCESS_DENIED', 'message': 'denied',
        }
        mock_remove.return_value = {'confirmed': True}
        with tempfile.NamedTemporaryFile() as attachment_file:
            with self.assertRaises(CommandError):
                NestedShareRecordUpdateCommand().execute(
                    params, record_uids=[ruid],
                    fields=[f'file=@{attachment_file.name}'], force=True)

        mock_remove.assert_called_once_with(params, [{
            'record_uid': new_uid, 'operation_type': 'owner-trash',
        }])
        self.assertTrue(params.sync_data)

    @patch('keepercommander.commands.nested_share_folder.record_commands.attachment.upload_attachments')
    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_replaces_nsf_attachment_with_link_keys(self, mock_perm, mock_update, mock_upload):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand

        old_uid = utils.generate_uid()
        other_uid = utils.generate_uid()
        new_uid = utils.generate_uid()
        new_key = utils.generate_aes_key()
        ruid, params = self._nsf_update_params({
            'type': 'login', 'title': 'Replace an attachment',
            'fields': [{'type': 'fileRef', 'value': [old_uid, other_uid]}],
            'custom': [],
        })
        params.enterprise_ec_key = None

        def upload(_params, record, _tasks):
            record.get_typed_field('fileRef').value.append(new_uid)
            record.linked_keys = {new_uid: new_key}

        mock_upload.side_effect = upload
        self._stub_update(mock_update, ruid)

        with tempfile.NamedTemporaryFile() as replacement_file:
            NestedShareRecordUpdateCommand().execute(
                params,
                record_uids=[ruid],
                replace_attachments=[old_uid],
                replacement_files=[replacement_file.name],
                fields=[],
                force=True,
            )

        mock_upload.assert_called_once()
        mock_update.assert_called_once()
        call = mock_update.call_args.kwargs
        self.assertEqual(call['record_links_add'], {new_uid: new_key})
        self.assertEqual(call['record_links_remove'], [old_uid])
        file_ref = next(f for f in call['data']['fields'] if f.get('type') == 'fileRef')
        self.assertEqual(file_ref['value'], [new_uid, other_uid])
        self.assertTrue(params.sync_data)

    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_requires_file_for_each_attachment_replacement(self, _mock_perm):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        ruid, params = self._nsf_update_params({
            'type': 'login', 'title': 'Replace an attachment',
            'fields': [], 'custom': [],
        })
        with self.assertRaises(CommandError) as ctx:
            NestedShareRecordUpdateCommand().execute(
                params, record_uids=[ruid], replace_attachments=['old-file'], replacement_files=[])
        self.assertIn('one --file for every --replace-attachment', str(ctx.exception))

    @patch('keepercommander.commands.nested_share_folder.record_commands.attachment.upload_attachments')
    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.update_record_v3')
    @patch('keepercommander.commands.nested_share_folder.helpers.check_record_edit_permission')
    def test_update_attachment_out_of_sync_retry_reuses_uploaded_file(
            self, _mock_perm, mock_update, mock_upload):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand

        old_uid = utils.generate_uid()
        new_uid = utils.generate_uid()
        new_key = utils.generate_aes_key()
        ruid, params = self._nsf_update_params({
            'type': 'login', 'title': 'Replace an attachment',
            'fields': [{'type': 'fileRef', 'value': [old_uid]}],
            'custom': [],
        })
        params.enterprise_ec_key = None

        def upload(_params, record, _tasks):
            record.get_typed_field('fileRef').value.append(new_uid)
            record.linked_keys = {new_uid: new_key}

        mock_upload.side_effect = upload
        mock_update.side_effect = [
            {'success': False, 'status': 'RS_OUT_OF_SYNC', 'message': 'retry'},
            {'record_uid': ruid, 'status': 'SUCCESS', 'message': '', 'success': True},
        ]
        with tempfile.NamedTemporaryFile() as replacement_file:
            NestedShareRecordUpdateCommand().execute(
                params, record_uids=[ruid], replace_attachments=[old_uid],
                replacement_files=[replacement_file.name], fields=[], force=True)

        mock_upload.assert_called_once()
        self.assertEqual(mock_update.call_count, 2)
        for call in mock_update.call_args_list:
            file_ref = next(f for f in call.kwargs['data']['fields'] if f.get('type') == 'fileRef')
            self.assertEqual(file_ref['value'], [new_uid])
            self.assertEqual(call.kwargs['record_links_add'], {new_uid: new_key})
            self.assertEqual(call.kwargs['record_links_remove'], [old_uid])

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.create_record_v3')
    def test_add_allows_weak_custom_password_without_force(self, mock_create):
        from keepercommander.commands.nested_share_folder import NestedShareRecordAddCommand
        mock_create.return_value = {
            'record_uid': utils.generate_uid(), 'status': 'SUCCESS',
            'message': '', 'success': True, 'revision': 1,
        }
        fuid, fobj = _make_folder()
        params = _make_params(
            nested_share_folders={fuid: fobj},
            enforcements={
                'jsons': [{
                    'key': 'generated_password_complexity',
                    'value': json.dumps([{
                        'length': 12,
                        'lower-use': True, 'lower-min': 1,
                        'upper-use': True, 'upper-min': 1,
                        'digit-use': True, 'digit-min': 1,
                    }]),
                }],
            },
        )
        cmd = NestedShareRecordAddCommand()
        with mock.patch.object(cmd, 'get_record_type_fields',
                               return_value=[{'$ref': 'login'}, {'$ref': 'password'}]):
            cmd.execute(params, title='Weak custom', record_type='login',
                        fields=['c.password.AppSecret=abc'], force=False)
        mock_create.assert_called_once()

    @patch('keepercommander.commands.nested_share_folder.record_commands._nsf.create_record_v3')
    def test_add_unescapes_notes(self, mock_create):
        from keepercommander.commands.nested_share_folder import NestedShareRecordAddCommand
        mock_create.return_value = {
            'record_uid': utils.generate_uid(), 'status': 'SUCCESS',
            'message': '', 'success': True, 'revision': 1,
        }
        fuid, fobj = _make_folder()
        cmd = NestedShareRecordAddCommand()
        cmd.execute(_make_params(nested_share_folders={fuid: fobj}),
                    title='Notes', record_type='general', fields=[], force=True,
                    notes='line1\\nline2')
        record_data = mock_create.call_args.kwargs['record_data']
        self.assertEqual(record_data['notes'], 'line1\nline2')

    @patch('keepercommander.nested_share_folder.folder_record_api.add_record_to_folder_v3')
    def test_add_record_to_folder(self, mock_add):
        pass

    @patch('keepercommander.nested_share_folder.folder_record_api.remove_record_from_folder_v3')
    def test_remove_record_from_folder(self, mock_remove):
        pass


class TestCrossTypeGuards(TestCase):
    """Legacy and Nested Share Folders/Records use different permission
    structures. Commands must refuse cross-type operations."""

    def setUp(self):
        mock.patch('keepercommander.api.communicate_rest').start()
        mock.patch('keepercommander.api.communicate').start()

    def tearDown(self):
        mock.patch.stopall()

    def test_is_nested_share_record(self):
        from keepercommander.commands.nested_share_folder.helpers import is_nested_share_record
        nsf_uid, _ = _make_record()
        legacy_uid = utils.generate_uid()
        params = _make_params(
            nested_share_records={nsf_uid: {'revision': 1}},
            record_cache={legacy_uid: {'revision': 1}, nsf_uid: {'revision': 1}},
        )
        self.assertTrue(is_nested_share_record(params, nsf_uid))
        self.assertFalse(is_nested_share_record(params, legacy_uid))
        self.assertFalse(is_nested_share_record(params, None))

    def test_is_nested_share_folder(self):
        from keepercommander.commands.nested_share_folder.helpers import (
            is_nested_share_folder, ROOT_FOLDER_UID,
        )
        nsf_fuid, nsf_fobj = _make_folder()
        legacy_fuid = utils.generate_uid()
        params = _make_params(
            nested_share_folders={nsf_fuid: nsf_fobj},
            folder_cache={legacy_fuid: object()},
        )
        self.assertTrue(is_nested_share_folder(params, nsf_fuid))
        self.assertTrue(is_nested_share_folder(params, ROOT_FOLDER_UID))
        self.assertFalse(is_nested_share_folder(params, legacy_fuid))
        self.assertFalse(is_nested_share_folder(params, None))

    @patch('keepercommander.nested_share_folder.folder_record_api.add_record_to_folder_v3')
    def test_kd_ln_rejects_legacy_record(self, mock_link):
        """nsf-ln must refuse a legacy record even when the dest folder is a Nested Share Folder."""
        from keepercommander.commands.nested_share_folder import NestedShareRecordLnCommand
        nsf_fuid, nsf_fobj = _make_folder()
        legacy_ruid = utils.generate_uid()
        params = _make_params(
            nested_share_folders={nsf_fuid: nsf_fobj},
            record_cache={legacy_ruid: {'revision': 1}},
        )
        cmd = NestedShareRecordLnCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(params, src=legacy_ruid, dst=nsf_fuid)
        self.assertIn('legacy', str(ctx.exception).lower())
        mock_link.assert_not_called()

    @patch('keepercommander.nested_share_folder.folder_record_api.add_record_to_folder_v3')
    def test_kd_ln_rejects_legacy_folder(self, mock_link):
        """nsf-ln must refuse a legacy folder even when the source is a Nested Share Folder record."""
        from keepercommander.commands.nested_share_folder import NestedShareRecordLnCommand
        nsf_ruid, nsf_robj = _make_record()
        legacy_fuid = utils.generate_uid()

        class _Folder:
            uid = legacy_fuid
            name = 'Legacy'
            type = 'user_folder'
            subfolders = []

        params = _make_params(
            nested_share_records={nsf_ruid: nsf_robj},
            folder_cache={legacy_fuid: _Folder()},
        )
        cmd = NestedShareRecordLnCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(params, src=nsf_ruid, dst=legacy_fuid)
        self.assertIn('legacy', str(ctx.exception).lower())
        mock_link.assert_not_called()

    @patch('keepercommander.nested_share_folder.record_api.create_record_v3')
    def test_kd_record_add_rejects_legacy_folder(self, mock_create):
        from keepercommander.commands.nested_share_folder import NestedShareRecordAddCommand
        legacy_fuid = utils.generate_uid()

        class _Folder:
            uid = legacy_fuid
            name = 'LegacyFolder'
            type = 'user_folder'
            subfolders = []

        params = _make_params(folder_cache={legacy_fuid: _Folder()})
        cmd = NestedShareRecordAddCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(params, title='New', record_type='general',
                        folder_uid=legacy_fuid, fields=[], force=True)
        self.assertIn('legacy', str(ctx.exception).lower())
        mock_create.assert_not_called()

    @patch('keepercommander.nested_share_folder.record_api.update_record_v3')
    def test_kd_record_update_rejects_legacy_record(self, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareRecordUpdateCommand
        legacy_ruid = utils.generate_uid()
        params = _make_params(record_cache={legacy_ruid: {'revision': 1}})
        cmd = NestedShareRecordUpdateCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(params, record_uids=[legacy_ruid], title='X', fields=[])
        self.assertIn('legacy', str(ctx.exception).lower())
        mock_update.assert_not_called()

    @patch('keepercommander.nested_share_folder.removal_api.remove_record_v3')
    def test_kd_rm_rejects_legacy_record(self, mock_rm):
        from keepercommander.commands.nested_share_folder import NestedShareRecordRemoveCommand
        legacy_ruid = utils.generate_uid()
        params = _make_params(record_cache={legacy_ruid: {'revision': 1}})
        cmd = NestedShareRecordRemoveCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(params, records=[legacy_ruid], operation='owner-trash')
        self.assertIn('legacy', str(ctx.exception).lower())
        mock_rm.assert_not_called()

    @patch('keepercommander.nested_share_folder.folder_api.update_folder_v3')
    def test_kd_rndir_rejects_legacy_folder(self, mock_update):
        from keepercommander.commands.nested_share_folder import NestedShareFolderUpdateCommand
        legacy_fuid = utils.generate_uid()
        params = _make_params(folder_cache={legacy_fuid: object()})
        cmd = NestedShareFolderUpdateCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(params, folder=legacy_fuid, folder_name='New')
        self.assertIn('legacy', str(ctx.exception).lower())
        mock_update.assert_not_called()

    @patch('keepercommander.nested_share_folder.folder_api.grant_folder_access_v3')
    def test_kd_share_folder_rejects_legacy_folder(self, mock_grant):
        from keepercommander.commands.nested_share_folder import NestedShareFolderShareCommand
        legacy_fuid = utils.generate_uid()
        params = _make_params(folder_cache={legacy_fuid: object()})
        cmd = NestedShareFolderShareCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(params, folder=[legacy_fuid], user=['user@x.com'],
                        action='grant', role='viewer')
        self.assertIn('legacy', str(ctx.exception).lower())
        mock_grant.assert_not_called()

    @patch('keepercommander.nested_share_folder.removal_api.remove_folder_v3')
    def test_kd_rmdir_rejects_legacy_folder(self, mock_rmdir):
        from keepercommander.commands.nested_share_folder import NestedShareFolderRemoveCommand
        legacy_fuid = utils.generate_uid()
        params = _make_params(folder_cache={legacy_fuid: object()})
        cmd = NestedShareFolderRemoveCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(params, folders=[legacy_fuid], operation='folder-trash')
        self.assertIn('legacy', str(ctx.exception).lower())
        mock_rmdir.assert_not_called()

    @patch('keepercommander.nested_share_folder.record_api.share_record_v3')
    def test_kd_share_record_rejects_legacy_record(self, mock_share):
        from keepercommander.commands.nested_share_folder import NestedShareRecordShareCommand
        legacy_ruid = utils.generate_uid()
        params = _make_params(record_cache={legacy_ruid: {'revision': 1}})
        cmd = NestedShareRecordShareCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(params, record=legacy_ruid, email=['x@y.com'],
                        action='grant', role='viewer')
        self.assertIn('legacy', str(ctx.exception).lower())
        mock_share.assert_not_called()

    @patch('keepercommander.nested_share_folder.record_api.transfer_record_ownership_v3')
    def test_kd_transfer_record_rejects_legacy_record(self, mock_transfer):
        from keepercommander.commands.nested_share_folder import NestedShareRecordTransferCommand
        legacy_ruid = utils.generate_uid()
        params = _make_params(record_cache={legacy_ruid: {'revision': 1}})
        cmd = NestedShareRecordTransferCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(params, record_uids=[legacy_ruid],
                        new_owner_email='owner@example.com')
        self.assertIn('legacy', str(ctx.exception).lower())
        mock_transfer.assert_not_called()

    @patch('keepercommander.nested_share_folder.record_api.get_record_details_v3')
    def test_kd_record_details_rejects_legacy_record(self, mock_details):
        from keepercommander.commands.nested_share_folder import NestedShareRecordGetDetailsCommand
        legacy_ruid = utils.generate_uid()
        params = _make_params(record_cache={legacy_ruid: {'revision': 1}})
        cmd = NestedShareRecordGetDetailsCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(params, record_uids=[legacy_ruid])
        self.assertIn('legacy', str(ctx.exception).lower())
        mock_details.assert_not_called()


class TestLegacyToNestedShareFolderGuards(TestCase):
    """Legacy mv/ln must refuse to bridge legacy records into Nested Share Folders
    (and vice-versa) because their permission structures differ."""

    def setUp(self):
        mock.patch('keepercommander.api.communicate_rest').start()

    def tearDown(self):
        mock.patch.stopall()

    def _make_legacy_params(self, nsf_folder_uid, legacy_record_uid):
        from keepercommander.subfolder import (
            UserFolderNode, NestedShareFolderNode, RootFolderNode,
        )
        params = _make_params()
        legacy_folder_uid = utils.generate_uid()
        params.root_folder = RootFolderNode()
        params.current_folder = ''

        legacy_folder = UserFolderNode()
        legacy_folder.uid = legacy_folder_uid
        legacy_folder.name = 'Legacy'

        nsf_folder = NestedShareFolderNode()
        nsf_folder.uid = nsf_folder_uid
        nsf_folder.name = 'Drive'

        params.folder_cache = {
            legacy_folder_uid: legacy_folder,
            nsf_folder_uid: nsf_folder,
        }
        params.record_cache = {legacy_record_uid: {'data_unencrypted': b'{"title":"x"}'}}
        params.subfolder_record_cache = {legacy_folder_uid: {legacy_record_uid}}
        params.nested_share_folders = {nsf_folder_uid: {'name': 'Drive'}}
        params.nested_share_records = {}
        return params, legacy_folder_uid

    @patch('keepercommander.api.communicate')
    def test_legacy_ln_rejects_record_into_nsf_folder(self, mock_communicate):
        from keepercommander.commands.folder import FolderLinkCommand
        nsf_fuid, _ = _make_folder()
        legacy_ruid = utils.generate_uid()
        params, _ = self._make_legacy_params(nsf_fuid, legacy_ruid)
        cmd = FolderLinkCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(params, src=legacy_ruid, dst=nsf_fuid)
        self.assertTrue(str(ctx.exception).startswith('ln:'))
        self.assertIn('nested share folder', str(ctx.exception).lower())
        mock_communicate.assert_not_called()

    @patch('keepercommander.api.communicate')
    def test_legacy_mv_rejects_kd_record_into_legacy_folder(self, mock_communicate):
        """Symmetric guard: Nested Share Folder record cannot be moved into a legacy folder."""
        from keepercommander.commands.folder import FolderMoveCommand
        nsf_fuid, _ = _make_folder()
        nsf_ruid = utils.generate_uid()
        params, legacy_fuid = self._make_legacy_params(nsf_fuid, nsf_ruid)
        params.nested_share_records[nsf_ruid] = {'revision': 1}
        # Place the Nested Share Folder record only in the Nested Share Folder (not in the legacy folder).
        params.subfolder_record_cache = {nsf_fuid: {nsf_ruid}}
        cmd = FolderMoveCommand()
        with self.assertRaises(CommandError):
            cmd.execute(params, src=nsf_ruid, dst=legacy_fuid)
        mock_communicate.assert_not_called()


class TestNestedShareFolderSharingCommands(TestCase):

    def setUp(self):
        mock.patch('keepercommander.api.communicate_rest').start()
        mock.patch('keepercommander.api.communicate').start()

    def tearDown(self):
        mock.patch.stopall()

    @patch('keepercommander.nested_share_folder.record_api.share_record_v3')
    def test_share_record(self, mock_share):
        from keepercommander.commands.nested_share_folder import NestedShareRecordShareCommand
        ruid, robj = _make_record()
        mock_share.return_value = {
            'success': True, 'message': '',
            'results': [{'record_uid': ruid, 'success': True, 'message': '', 'pending': False}],
        }
        cmd = NestedShareRecordShareCommand()
        with mock.patch('builtins.print'):
            cmd.execute(_make_params(nested_share_records={ruid: robj}),
                        record=ruid, email=['user@example.com'],
                        action='grant', role='viewer')

    @patch('keepercommander.nested_share_folder.record_api.unshare_record_v3')
    def test_share_record_revoke(self, mock_unshare):
        from keepercommander.commands.nested_share_folder import NestedShareRecordShareCommand
        ruid, robj = _make_record()
        mock_unshare.return_value = {
            'success': True, 'message': '', 'direct_share_revoked': True,
            'results': [{'record_uid': ruid, 'success': True, 'message': ''}],
        }
        cmd = NestedShareRecordShareCommand()
        with mock.patch('builtins.print'), self.assertLogs(level='INFO') as logs:
            cmd.execute(_make_params(nested_share_records={ruid: robj}),
                        record=ruid, email=['user@example.com'],
                        action='revoke')
        self.assertTrue(any('inherited from a parent shared folder' in m for m in logs.output))

    @patch('keepercommander.nested_share_folder.record_api.get_record_accesses_v3')
    @patch('keepercommander.nested_share_folder.record_api.share_record_v3')
    def test_share_record_grant_after_denial_creates_share(self, mock_share, mock_accesses):
        """A denial left by revoke is not a share: grant must create, not report a no-op."""
        from keepercommander.commands.nested_share_folder import NestedShareRecordShareCommand
        from keepercommander import nested_share_folder as nsf
        from keepercommander.proto import folder_pb2
        nsf.__dict__.pop('share_record_v3', None)
        ruid, robj = _make_record()
        mock_accesses.return_value = {'record_accesses': [{
            'record_uid': ruid, 'accessor_name': 'user@example.com', 'access_type': 'AT_USER',
            'owner': False, 'inherited': False, 'denied_access': True,
            'access_role_type': folder_pb2.VIEWER,
        }]}
        mock_share.return_value = {
            'success': True, 'results': [{'record_uid': ruid, 'success': True, 'message': ''}]}
        NestedShareRecordShareCommand().execute(
            _make_params(nested_share_records={ruid: robj}),
            record=ruid, email=['user@example.com'], action='grant', role='viewer')
        mock_share.assert_called_once()

    @patch('keepercommander.nested_share_folder.record_api.get_record_accesses_v3')
    def test_share_record_owner_transfer_skips_already_owned_in_multi_record_run(self, mock_accesses):
        """A record already owned by the target must not abort the rest of a folder run."""
        from keepercommander.commands.nested_share_folder import NestedShareRecordShareCommand
        target = 'purchases@example.com'
        owned, other = 'ownedUid', 'otherUid'
        owners = {owned: target, other: 'someone@example.com'}
        mock_accesses.side_effect = lambda params, uids: {'record_accesses': [{
            'record_uid': uids[0], 'accessor_name': owners[uids[0]],
            'access_type': 'AT_USER', 'owner': True}]}
        ok = ({'results': [{'record_uid': other, 'success': True, 'message': ''}]}, 'owner')
        cmd = NestedShareRecordShareCommand()
        with mock.patch.object(NestedShareRecordShareCommand, '_resolve_record_uids',
                               return_value=[owned, other]), \
                mock.patch('keepercommander.commands.nested_share_folder.sharing_commands.'
                           'check_record_share_permission'), \
                mock.patch.object(NestedShareRecordShareCommand, '_dispatch',
                                  return_value=ok) as mock_dispatch, \
                self.assertLogs(level='WARNING') as logs:
            cmd.execute(_make_params(), record='folderUid', email=[target],
                        action='owner', recursive=True)
        mock_dispatch.assert_called_once()
        self.assertEqual(mock_dispatch.call_args[0][2], other)
        self.assertTrue(any('Skipping record' in m and 'already owns' in m for m in logs.output))

        # Single-record run keeps raising.
        with mock.patch.object(NestedShareRecordShareCommand, '_resolve_record_uids',
                               return_value=[owned]), \
                mock.patch('keepercommander.commands.nested_share_folder.sharing_commands.'
                           'check_record_share_permission'):
            with self.assertRaises(CommandError):
                cmd.execute(_make_params(), record=owned, email=[target], action='owner')

    @patch('keepercommander.nested_share_folder.record_api.get_record_accesses_v3')
    @patch('keepercommander.nested_share_folder.record_api.share_record_v3')
    def test_share_record_rejects_grant_to_owner(self, mock_share, mock_accesses):
        from keepercommander.commands.nested_share_folder import NestedShareRecordShareCommand
        ruid, robj = _make_record()
        owner = 'owner@example.com'
        mock_accesses.return_value = {
            'record_accesses': [{
                'record_uid': ruid,
                'accessor_name': owner,
                'owner': True,
                'access_type': 'AT_USER',
            }],
            'forbidden_records': [],
        }
        cmd = NestedShareRecordShareCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(_make_params(nested_share_records={ruid: robj}),
                        record=ruid, email=[owner],
                        action='grant', role='viewer')
        self.assertIn('is the owner', str(ctx.exception))
        mock_share.assert_not_called()

    @patch('keepercommander.nested_share_folder.folder_api.grant_folder_access_v3')
    def test_share_folder_rejects_grant_to_owner(self, mock_grant):
        from keepercommander.commands.nested_share_folder import NestedShareFolderShareCommand
        fuid, fobj = _make_folder()
        owner = 'owner@example.com'
        fobj['owner_username'] = owner
        cmd = NestedShareFolderShareCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(_make_params(nested_share_folders={fuid: fobj}),
                        folder=[fuid], user=[owner], action='grant', role='viewer')
        self.assertIn('is the owner', str(ctx.exception))
        mock_grant.assert_not_called()

    @patch('keepercommander.nested_share_folder.folder_api.grant_folder_access_v3')
    def test_share_folder_invite_message_uses_command_prefix(self, mock_grant):
        import keepercommander.nested_share_folder as nsf
        from keepercommander.commands.nested_share_folder import NestedShareFolderShareCommand
        from keepercommander.nested_share_folder.common import ShareInviteSentError

        nsf.__dict__.pop('grant_folder_access_v3', None)
        fuid, fobj = _make_folder()
        email = 'user@example.com'
        mock_grant.side_effect = ShareInviteSentError(
            f"Share invitation has been sent to '{email}'. "
            "Please repeat this command once the invitation is accepted.")

        cmd = NestedShareFolderShareCommand()
        with self.assertLogs(level='WARNING') as logs:
            cmd.execute(_make_params(nested_share_folders={fuid: fobj}),
                        folder=[fuid], user=[email], action='grant', role='viewer')

        output = '\n'.join(logs.output)
        self.assertIn('nsf-share-folder: Share invitation has been sent', output)
        self.assertNotIn("User '", output)

    @patch('keepercommander.nested_share_folder.folder_api.grant_folder_access_v3')
    def test_share_folder_no_relationship_still_fails(self, mock_grant):
        import keepercommander.nested_share_folder as nsf
        from keepercommander.commands.nested_share_folder import NestedShareFolderShareCommand

        nsf.__dict__.pop('grant_folder_access_v3', None)
        fuid, fobj = _make_folder()
        mock_grant.side_effect = ValueError(
            "No sharing relationship with 'user@example.com'. "
            "Please invite them to share first, then repeat this command.")

        cmd = NestedShareFolderShareCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(_make_params(nested_share_folders={fuid: fobj}),
                        folder=[fuid], user=['user@example.com'], action='grant', role='viewer')
        self.assertIn('No sharing relationship', str(ctx.exception))

    @patch('keepercommander.nested_share_folder.record_api.share_record_v3')
    def test_share_record_invite_message_logged_as_warning(self, mock_share):
        import keepercommander.nested_share_folder as nsf
        from keepercommander.commands.nested_share_folder import NestedShareRecordShareCommand
        from keepercommander.nested_share_folder.common import ShareInviteSentError

        nsf.__dict__.pop('share_record_v3', None)
        ruid, robj = _make_record()
        email = 'user@example.com'
        mock_share.side_effect = ShareInviteSentError(
            f"Share invitation has been sent to '{email}'. "
            "Please repeat this command once the invitation is accepted.")

        cmd = NestedShareRecordShareCommand()
        with self.assertLogs(level='WARNING') as logs, \
                mock.patch.object(NestedShareRecordShareCommand, '_get_direct_user_share',
                                  return_value=None):
            cmd.execute(_make_params(nested_share_records={ruid: robj}),
                        record=ruid, email=[email], action='grant', role='viewer')

        output = '\n'.join(logs.output)
        self.assertIn('nsf-share-record: Share invitation has been sent', output)

    @patch('keepercommander.nested_share_folder.record_api.share_record_v3')
    def test_share_record_no_relationship_still_fails(self, mock_share):
        import keepercommander.nested_share_folder as nsf
        from keepercommander.commands.nested_share_folder import NestedShareRecordShareCommand

        nsf.__dict__.pop('share_record_v3', None)
        ruid, robj = _make_record()
        mock_share.side_effect = ValueError(
            "No sharing relationship with 'user@example.com'. "
            "Please invite them to share first, then repeat this command.")

        cmd = NestedShareRecordShareCommand()
        with mock.patch.object(NestedShareRecordShareCommand, '_get_direct_user_share',
                               return_value=None):
            with self.assertRaises(CommandError) as ctx:
                cmd.execute(_make_params(nested_share_records={ruid: robj}),
                            record=ruid, email=['user@example.com'], action='grant', role='viewer')
        self.assertIn('No sharing relationship', str(ctx.exception))

    def test_share_record_roe_rejects_non_grant(self):
        from keepercommander.commands.nested_share_folder import NestedShareRecordShareCommand
        ruid, robj = _make_record()
        cmd = NestedShareRecordShareCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(_make_params(nested_share_records={ruid: robj}),
                        record=ruid, email=['user@example.com'],
                        action='revoke', expire_in='1mi', rotate_on_expiration=True)
        self.assertIn('only valid when granting', str(ctx.exception))

    def test_share_record_roe_rejects_ineligible_record(self):
        from keepercommander.commands.nested_share_folder import NestedShareRecordShareCommand
        ruid, robj = _make_record()
        params = _make_params(
            nested_share_records={ruid: robj},
            nested_share_record_data={ruid: {'data_json': {'type': 'login'}}},
            record_rotation_cache={},
        )
        cmd = NestedShareRecordShareCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(params, record=ruid, email=['user@example.com'],
                        action='grant', role='viewer', expire_in='1d',
                        rotate_on_expiration=True)
        self.assertIn('pamUser', str(ctx.exception))

    @patch('keepercommander.nested_share_folder.record_api.share_record_v3')
    def test_share_record_roe_passes_flag(self, mock_share):
        import keepercommander.nested_share_folder as nsf
        from keepercommander.commands.nested_share_folder import NestedShareRecordShareCommand

        nsf.__dict__.pop('share_record_v3', None)
        ruid, robj = _make_record()
        mock_share.return_value = {
            'success': True, 'message': '',
            'results': [{'record_uid': ruid, 'success': True, 'message': '', 'pending': False}],
        }
        params = _make_params(
            nested_share_records={ruid: robj},
            nested_share_record_data={ruid: {'data_json': {'type': 'pamUser'}}},
            record_rotation_cache={ruid: {'record_uid': ruid}},
        )
        cmd = NestedShareRecordShareCommand()
        with mock.patch('builtins.print'), \
                mock.patch.object(NestedShareRecordShareCommand, '_get_direct_user_share',
                                  return_value=None):
            cmd.execute(params, record=ruid, email=['user@example.com'],
                        action='grant', role='viewer', expire_in='1d',
                        rotate_on_expiration=True)
        self.assertTrue(mock_share.call_args.kwargs.get('rotate_on_expiration'))

    def test_share_folder_roe_rejects_folder_without_pam_user(self):
        from keepercommander.commands.nested_share_folder import NestedShareFolderShareCommand
        fuid, fobj = _make_folder()
        params = _make_params(
            nested_share_folders={fuid: fobj},
            nested_share_folder_records={fuid: set()},
        )
        cmd = NestedShareFolderShareCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(params, folder=[fuid], user=['user@example.com'],
                        action='grant', role='viewer', expire_in='1d',
                        rotate_on_expiration=True)
        self.assertIn('pamUser', str(ctx.exception))

    @patch('keepercommander.nested_share_folder.folder_api.grant_folder_access_v3')
    def test_share_folder_roe_passes_flag(self, mock_grant):
        import keepercommander.nested_share_folder as nsf
        from keepercommander.commands.nested_share_folder import NestedShareFolderShareCommand

        nsf.__dict__.pop('grant_folder_access_v3', None)
        fuid, fobj = _make_folder()
        ruid, robj = _make_record()
        mock_grant.return_value = {
            'success': True, 'message': 'ok', 'folder_uid': fuid,
            'user_uid': 'user@example.com', 'access_type': 'AT_USER',
        }
        params = _make_params(
            nested_share_folders={fuid: fobj},
            nested_share_folder_records={fuid: {ruid}},
            nested_share_records={ruid: robj},
            nested_share_record_data={ruid: {'data_json': {'type': 'pamUser'}}},
            record_rotation_cache={ruid: {'record_uid': ruid}},
        )
        cmd = NestedShareFolderShareCommand()
        cmd.execute(params, folder=[fuid], user=['user@example.com'],
                    action='grant', role='viewer', expire_in='1d',
                    rotate_on_expiration=True)
        self.assertTrue(mock_grant.call_args.kwargs.get('rotate_on_expiration'))


class TestNestedShareFolderFolderApi(TestCase):

    def test_encrypt_for_team_uses_rsa_public_key(self):
        """Team grants use the RSA public key when available (server requires key type 2)."""
        from keepercommander.nested_share_folder.common import encrypt_for_team
        from keepercommander.params import PublicKeys

        rsa_priv, rsa_pub = crypto.generate_rsa_key()
        rsa_pub_bytes = crypto.unload_rsa_public_key(rsa_pub)
        folder_key = utils.generate_aes_key()
        team_keys = PublicKeys(aes=utils.generate_aes_key(), rsa=rsa_pub_bytes, ec=b'')
        encrypted, key_type = encrypt_for_team(folder_key, team_keys)
        self.assertEqual(key_type, folder_pb2.encrypted_by_public_key)
        self.assertEqual(crypto.decrypt_rsa(encrypted, rsa_priv), folder_key)

    @patch('keepercommander.nested_share_folder.folder_api.folder_access_update_v3')
    @patch('keepercommander.nested_share_folder.folder_api.handle_share_invite')
    @patch('keepercommander.nested_share_folder.folder_api.get_user_public_key')
    def test_grant_folder_access_sends_invite_when_no_active_share(
            self, mock_get_public_key, mock_handle_invite, mock_access_update):
        from keepercommander.nested_share_folder.folder_api import grant_folder_access_v3

        fuid, fobj = _make_folder()
        params = _make_params(nested_share_folders={fuid: fobj})
        email = 'user@example.com'

        mock_get_public_key.return_value = (None, False, None, True)
        mock_handle_invite.side_effect = ValueError(
            f"Share invitation has been sent to '{email}'. "
            "Please repeat this command once the invitation is accepted.")

        with self.assertRaises(ValueError) as ctx:
            grant_folder_access_v3(params, fuid, email, role='viewer')

        self.assertIn('Share invitation has been sent', str(ctx.exception))
        mock_get_public_key.assert_called_once_with(params, email)
        mock_handle_invite.assert_called_once_with(params, email, True)
        mock_access_update.assert_not_called()

    @patch('keepercommander.nested_share_folder.folder_api.parse_folder_access_result')
    @patch('keepercommander.nested_share_folder.folder_api.folder_access_update_v3')
    @patch('keepercommander.nested_share_folder.folder_api._resolve_accessor')
    @patch('keepercommander.nested_share_folder.folder_api.resolve_folder_identifier')
    def test_update_folder_access_v3_sets_expiration(
            self, mock_resolve_folder, mock_resolve_accessor,
            mock_access_update, mock_parse_result):
        from keepercommander.nested_share_folder.folder_api import update_folder_access_v3

        fuid, _ = _make_folder()
        email = 'user@example.com'
        uid_bytes = utils.base64_url_decode(utils.generate_uid())
        mock_resolve_folder.return_value = fuid
        mock_resolve_accessor.return_value = (uid_bytes, email, 1)
        mock_parse_result.return_value = {'success': True}
        mock_access_update.return_value = Mock()

        expiration = 1_700_000_000_000
        update_folder_access_v3(
            _make_params(), fuid, email, expiration_timestamp=expiration)

        update_call = mock_access_update.call_args
        ad = update_call.kwargs['folder_access_updates'][0]
        self.assertEqual(ad.tlaProperties.expiration, expiration)

    @patch('keepercommander.nested_share_folder.folder_api.update_folder_access_v3')
    @patch('keepercommander.nested_share_folder.folder_api._lookup_folder_accessors')
    @patch('keepercommander.nested_share_folder.folder_api.get_user_public_key')
    @patch('keepercommander.nested_share_folder.folder_api.resolve_folder_identifier')
    def test_grant_folder_access_update_passes_expiration(
            self, mock_resolve_folder, mock_get_public_key,
            mock_existing, mock_update):
        from keepercommander.nested_share_folder.folder_api import grant_folder_access_v3

        fuid, fobj = _make_folder()
        email = 'user@example.com'
        uid_bytes = utils.base64_url_decode(utils.generate_uid())
        mock_resolve_folder.return_value = fuid
        mock_get_public_key.return_value = (Mock(), False, uid_bytes, False)
        mock_existing.return_value = [_direct_viewer_row(uid_bytes)]
        mock_update.return_value = {'success': True}

        expiration = 1_800_000_000_000
        grant_folder_access_v3(
            _make_params(nested_share_folders={fuid: fobj}),
            fuid, email, role='content-manager', expiration_timestamp=expiration)

        mock_update.assert_called_once_with(
            mock.ANY, fuid, email, role='content-manager', as_team=False,
            expiration_timestamp=expiration, rotate_on_expiration=False,
            known_state='direct')

    @patch('keepercommander.nested_share_folder.folder_api.update_folder_access_v3')
    @patch('keepercommander.nested_share_folder.folder_api._lookup_folder_accessors')
    @patch('keepercommander.nested_share_folder.folder_api.get_user_public_key')
    @patch('keepercommander.nested_share_folder.folder_api.resolve_folder_identifier')
    def test_grant_folder_access_same_role_updates_expiration(
            self, mock_resolve_folder, mock_get_public_key,
            mock_existing, mock_update):
        from keepercommander.nested_share_folder.folder_api import grant_folder_access_v3

        fuid, fobj = _make_folder()
        email = 'user@example.com'
        uid_bytes = utils.base64_url_decode(utils.generate_uid())
        mock_resolve_folder.return_value = fuid
        mock_get_public_key.return_value = (Mock(), False, uid_bytes, False)
        mock_existing.return_value = [_direct_viewer_row(uid_bytes)]
        mock_update.return_value = {'success': True}

        expiration = 1_900_000_000_000
        grant_folder_access_v3(
            _make_params(nested_share_folders={fuid: fobj}),
            fuid, email, role='viewer', expiration_timestamp=expiration)

        mock_update.assert_called_once_with(
            mock.ANY, fuid, email, role='viewer', as_team=False,
            expiration_timestamp=expiration, rotate_on_expiration=False,
            known_state='direct')


    @patch('keepercommander.nested_share_folder.folder_api.folder_access_update_v3')
    @patch('keepercommander.nested_share_folder.folder_api.update_folder_v3')
    @patch('keepercommander.nested_share_folder.folder_api.get_folder_access_v3')
    @patch('keepercommander.nested_share_folder.folder_api.resolve_folder_identifier')
    @patch('keepercommander.nested_share_folder.folder_api._resolve_accessor')
    def test_revoke_folder_access_subfolder_team(
            self, mock_resolve_accessor, mock_resolve_folder,
            mock_get_access, mock_update_folder, mock_access_update):
        """Revoking team access on an NSF subfolder uses server accessor UIDs."""
        parent_uid, parent_obj = _make_folder(name='Parent')
        child_uid, child_obj = _make_folder(
            name='Child', parent_uid=parent_uid)
        team_uid = utils.generate_uid()
        team_uid_bytes = utils.base64_url_decode(team_uid)
        params = _make_params(nested_share_folders={
            parent_uid: parent_obj,
            child_uid: child_obj,
        })
        mock_resolve_folder.return_value = child_uid
        mock_resolve_accessor.return_value = (
            team_uid_bytes, team_uid, folder_pb2.AT_TEAM)
        mock_update_folder.return_value = {'success': True}
        mock_get_access.return_value = {
            'results': [{
                'folder_uid': child_uid,
                'success': True,
                'accessors': [{
                    'accessor_uid': team_uid,
                    'access_type': 'AT_TEAM',
                    'role': 'VIEWER',
                    'inherited': False,
                }],
            }],
        }
        mock_response = Mock()
        mock_result = Mock()
        mock_result.status = folder_pb2.SUCCESS
        mock_result.message = ''
        mock_response.folderAccessResults = [mock_result]
        mock_access_update.return_value = mock_response

        result = revoke_folder_access_v3(
            params, child_uid, team_uid, as_team=True)

        self.assertTrue(result['success'])
        self.assertTrue(params.sync_data)
        mock_update_folder.assert_not_called()
        mock_access_update.assert_called_once()
        remove_call = mock_access_update.call_args
        ad = remove_call.kwargs['folder_access_removes'][0]
        self.assertEqual(ad.accessType, folder_pb2.AT_TEAM)
        self.assertEqual(
            utils.base64_url_encode(ad.accessTypeUid), team_uid)
        self.assertEqual(
            utils.base64_url_encode(ad.folderUid), child_uid)

    @patch('keepercommander.nested_share_folder.folder_api.folder_access_update_v3')
    @patch('keepercommander.nested_share_folder.folder_api.update_folder_v3')
    @patch('keepercommander.nested_share_folder.folder_api.get_folder_access_v3')
    @patch('keepercommander.nested_share_folder.folder_api.resolve_folder_identifier')
    @patch('keepercommander.nested_share_folder.folder_api._resolve_accessor')
    def test_revoke_folder_access_subfolder_team_inherited(
            self, mock_resolve_accessor, mock_resolve_folder,
            mock_get_access, mock_update_folder, mock_access_update):
        """Inherited access on a subfolder breaks inheritance then revokes."""
        parent_uid, parent_obj = _make_folder(name='Parent')
        child_uid, child_obj = _make_folder(
            name='Child', parent_uid=parent_uid)
        team_uid = utils.generate_uid()
        team_uid_bytes = utils.base64_url_decode(team_uid)
        params = _make_params(nested_share_folders={
            parent_uid: parent_obj,
            child_uid: child_obj,
        })
        mock_resolve_folder.return_value = child_uid
        mock_resolve_accessor.return_value = (
            team_uid_bytes, team_uid, folder_pb2.AT_TEAM)
        mock_update_folder.return_value = {'success': True}
        mock_get_access.return_value = {
            'results': [{
                'folder_uid': child_uid,
                'success': True,
                'accessors': [{
                    'accessor_uid': team_uid,
                    'access_type': 'AT_TEAM',
                    'role': 'VIEWER',
                    'inherited': True,
                }],
            }],
        }
        mock_response = Mock()
        mock_result = Mock()
        mock_result.status = folder_pb2.SUCCESS
        mock_result.message = ''
        mock_response.folderAccessResults = [mock_result]
        mock_access_update.return_value = mock_response

        result = revoke_folder_access_v3(
            params, child_uid, team_uid, as_team=True)

        self.assertTrue(result['success'])
        mock_update_folder.assert_not_called()
        mock_access_update.assert_called_once()
        self.assertEqual(
            params.nested_share_folders[child_uid]['inherit_user_permissions'],
            folder_pb2.BOOLEAN_TRUE)

    @patch('keepercommander.nested_share_folder.folder_api.revoke_folder_access_v3')
    @patch('keepercommander.api.get_share_objects')
    def test_share_folder_remove_subfolder_team(self, mock_share_objects, mock_revoke):
        """nsf-share-folder -a remove resolves team names on NSF subfolders."""
        mock_share_objects.return_value = {'teams': {}}
        parent_uid, parent_obj = _make_folder(name='Parent')
        child_uid, child_obj = _make_folder(
            name='Child', parent_uid=parent_uid)
        team_uid = utils.generate_uid()
        mock_revoke.return_value = {
            'success': True, 'action_taken': 'removed',
            'status': 'SUCCESS', 'message': '',
        }
        params = _make_params(
            nested_share_folders={parent_uid: parent_obj, child_uid: child_obj},
            team_cache={team_uid: {'name': 'Ops Team', 'team_uid': team_uid}},
        )
        cmd = NestedShareFolderShareCommand()
        with mock.patch('builtins.print'):
            cmd.execute(
                params,
                folder=[child_uid],
                user=['Ops Team'],
                action='remove',
            )
        mock_revoke.assert_called_once_with(
            params=params,
            folder_uid=child_uid,
            user_uid=team_uid,
            as_team=True,
        )

    def test_classify_share_recipient_resolves_team_from_cache(self):
        """Team names fall back to team_cache when share-objects is empty."""
        team_uid = utils.generate_uid()
        params = _make_params(team_cache={
            team_uid: {'name': 'Ops Team', 'team_uid': team_uid},
        })
        with mock.patch('keepercommander.api.get_share_objects', return_value={'teams': {}}):
            result = classify_share_recipient(params, 'Ops Team')
        self.assertEqual(result, ('team', team_uid))

    def test_classify_share_recipient_rejects_unknown_team_name(self):
        """Unknown display names must not be treated as users or fake team UIDs."""
        params = _make_params(team_cache={})
        with mock.patch('keepercommander.api.get_share_objects', return_value={'teams': {}}):
            with mock.patch('keepercommander.api.load_available_teams'):
                self.assertIsNone(
                    classify_share_recipient(params, 'Random Non existent team'))
                # Base64-decodable short names previously became garbage team UIDs.
                self.assertIsNone(classify_share_recipient(params, 'MyTeam'))
                self.assertIsNone(classify_share_recipient(params, 'Ops'))

    def test_resolve_team_uid_bytes_does_not_decode_display_names(self):
        from keepercommander.nested_share_folder.common import (
            resolve_team_uid_bytes, is_keeper_uid, get_team_keys)

        params = _make_params(team_cache={})
        with mock.patch('keepercommander.api.get_share_objects', return_value={'teams': {}}):
            with mock.patch('keepercommander.api.load_available_teams'):
                self.assertIsNone(resolve_team_uid_bytes(params, 'MyTeam'))
                self.assertIsNone(resolve_team_uid_bytes(params, 'Random Non existent team'))

        team_uid = utils.generate_uid()
        self.assertTrue(is_keeper_uid(team_uid))
        self.assertFalse(is_keeper_uid('MyTeam'))
        self.assertFalse(is_keeper_uid('Random Non existent team'))

        params = _make_params(team_cache={
            team_uid: {'name': 'Ops Team', 'team_uid': team_uid},
        })
        with mock.patch('keepercommander.api.get_share_objects', return_value={'teams': {}}):
            self.assertEqual(
                resolve_team_uid_bytes(params, 'Ops Team'),
                utils.base64_url_decode(team_uid))

        with self.assertRaises(ValueError):
            get_team_keys(params, 'MyTeam')

    def test_parse_folder_access_result_treats_success_message_as_success(self):
        """SUCCESS status with a non-empty message is still treated as success."""
        response = Mock()
        result = Mock()
        result.status = folder_pb2.SUCCESS
        result.message = 'Access revoked successfully'
        response.folderAccessResults = [result]

        parsed = parse_folder_access_result(
            response, 'folder', 'team', 'Access revoked successfully')
        self.assertTrue(parsed['success'])
        self.assertEqual(parsed['status'], 'SUCCESS')

    def test_resolve_uid_to_team_name_uses_team_cache(self):
        from keepercommander.nested_share_folder.folder_api import _resolve_uid_to_team_name

        team_uid = utils.generate_uid()
        params = _make_params(team_cache={
            team_uid: {'name': 'Engineering Team', 'team_uid': team_uid},
        })
        self.assertEqual(
            _resolve_uid_to_team_name(params, team_uid), 'Engineering Team')

    @patch('keepercommander.nested_share_folder.folder_api.api.get_share_objects')
    def test_resolve_uid_to_team_name_falls_back_to_share_objects(self, mock_share_objects):
        from keepercommander.nested_share_folder.folder_api import _resolve_uid_to_team_name

        team_uid = utils.generate_uid()
        mock_share_objects.return_value = {
            'teams': {team_uid: {'name': 'Ops Team'}},
        }
        params = _make_params()
        self.assertEqual(_resolve_uid_to_team_name(params, team_uid), 'Ops Team')

    @patch('keepercommander.nested_share_folder.folder_api.api.communicate_rest')
    @patch('keepercommander.nested_share_folder.folder_api.resolve_folder_identifier')
    def test_get_folder_access_v3_resolves_team_accessor_name(
            self, mock_resolve_folder, mock_communicate):
        from keepercommander.nested_share_folder.folder_api import get_folder_access_v3
        from keepercommander.proto import folder_access_pb2

        folder_uid = utils.generate_uid()
        team_uid = utils.generate_uid()
        mock_resolve_folder.return_value = folder_uid

        access_result = folder_access_pb2.GetFolderAccessResult()
        access_result.folderUid = utils.base64_url_decode(folder_uid)
        accessor = access_result.accessors.add()
        accessor.accessTypeUid = utils.base64_url_decode(team_uid)
        accessor.accessType = folder_pb2.AT_TEAM
        accessor.accessRoleType = folder_pb2.VIEWER
        accessor.tlaProperties.expiration = 1_900_000_000_000

        response = folder_access_pb2.GetFolderAccessResponse()
        response.folderAccessResults.append(access_result)
        mock_communicate.return_value = response

        params = _make_params(team_cache={
            team_uid: {'name': 'Engineering Team', 'team_uid': team_uid},
        })
        result = get_folder_access_v3(params, [folder_uid])
        team_accessor = result['results'][0]['accessors'][0]

        self.assertEqual(team_accessor['username'], 'Engineering Team')
        self.assertEqual(team_accessor['accessor_uid'], team_uid)
        self.assertEqual(team_accessor['access_type'], 'AT_TEAM')
        self.assertEqual(team_accessor['tla_expiration'], 1_900_000_000_000)


class TestNestedShareFolderRecordApi(TestCase):

    def setUp(self):
        from keepercommander.nested_share_folder import record_api  # noqa: F401
        mock.patch('keepercommander.sync_down.sync_down').start()

    def tearDown(self):
        mock.patch.stopall()

    @patch('keepercommander.nested_share_folder.record_api.record_update_v3')
    def test_update_record_v3_preserves_login_fields_from_record_cache(self, mock_update):
        """nested_share_records has no data_unencrypted; login fields must come from record_cache."""
        from keepercommander.nested_share_folder.record_api import update_record_v3
        from keepercommander.proto import record_pb2

        ruid, robj = _make_record()
        existing = {
            'type': 'login',
            'title': 'Prod Login',
            'fields': [
                {'type': 'login', 'value': ['alice']},
                {'type': 'password', 'value': ['OldPass123']},
                {'type': 'url', 'value': ['https://example.com']},
            ],
        }
        params = _make_params(
            nested_share_records={ruid: robj},
            record_cache={ruid: {
                'revision': 1,
                'record_key_unencrypted': robj['record_key_unencrypted'],
                'data_unencrypted': json.dumps(existing).encode('utf-8'),
            }},
        )
        mock_rs = Mock()
        mock_rec = Mock()
        mock_rec.status = record_pb2.RS_SUCCESS
        mock_rec.message = ''
        mock_rs.records = [mock_rec]
        mock_rs.revision = 2
        mock_update.return_value = mock_rs

        result = update_record_v3(params, ruid, fields={'password': 'NewPass456'})
        self.assertTrue(result['success'])

        ru = mock_update.call_args[0][1][0]
        decrypted = json.loads(
            crypto.decrypt_aes_v2(ru.data, robj['record_key_unencrypted']).decode('utf-8').rstrip('\x00')
        )
        by_type = {f['type']: f['value'] for f in decrypted['fields']}
        self.assertEqual(decrypted['type'], 'login')
        self.assertEqual(decrypted['title'], 'Prod Login')
        self.assertEqual(by_type['login'], ['alice'])
        self.assertEqual(by_type['password'], ['NewPass456'])
        self.assertEqual(by_type['url'], ['https://example.com'])

    @patch('keepercommander.nested_share_folder.record_api.record_update_v3')
    def test_update_record_v3_preserves_login_fields_from_nsf_record_data(self, mock_update):
        """Fallback to nested_share_record_data when record_cache has no decrypted JSON."""
        from keepercommander.nested_share_folder.record_api import update_record_v3
        from keepercommander.proto import record_pb2

        ruid, robj = _make_record()
        existing = {
            'type': 'login',
            'title': 'NSF Login',
            'fields': [
                {'type': 'login', 'value': ['bob']},
                {'type': 'password', 'value': ['KeepMe']},
            ],
        }
        params = _make_params(
            nested_share_records={ruid: robj},
            nested_share_record_data={ruid: {'data_json': existing}},
        )
        mock_rs = Mock()
        mock_rec = Mock()
        mock_rec.status = record_pb2.RS_SUCCESS
        mock_rec.message = ''
        mock_rs.records = [mock_rec]
        mock_rs.revision = 2
        mock_update.return_value = mock_rs

        result = update_record_v3(params, ruid, fields={'login': 'bob2'})
        self.assertTrue(result['success'])

        ru = mock_update.call_args[0][1][0]
        decrypted = json.loads(
            crypto.decrypt_aes_v2(ru.data, robj['record_key_unencrypted']).decode('utf-8').rstrip('\x00')
        )
        by_type = {f['type']: f['value'] for f in decrypted['fields']}
        self.assertEqual(decrypted['title'], 'NSF Login')
        self.assertEqual(by_type['login'], ['bob2'])
        self.assertEqual(by_type['password'], ['KeepMe'])

    @patch('keepercommander.nested_share_folder.record_api.record_update_v3')
    def test_update_record_v3_patches_revision_in_both_caches(self, mock_update):
        """Successful NSF update must refresh nested_share_records and record_cache revision."""
        from keepercommander.nested_share_folder.record_api import update_record_v3
        from keepercommander.proto import record_pb2

        ruid, robj = _make_record()
        robj['revision'] = 3
        params = _make_params(
            nested_share_records={ruid: robj},
            record_cache={ruid: {
                'revision': 3,
                'record_key_unencrypted': robj['record_key_unencrypted'],
                'data_unencrypted': json.dumps({
                    'type': 'login', 'title': 'T', 'fields': [],
                }).encode('utf-8'),
            }},
        )
        mock_rs = Mock()
        mock_rec = Mock()
        mock_rec.status = record_pb2.RS_SUCCESS
        mock_rec.message = ''
        mock_rs.records = [mock_rec]
        mock_rs.revision = 7
        mock_update.return_value = mock_rs

        result = update_record_v3(params, ruid, title='Updated')
        self.assertTrue(result['success'])
        self.assertEqual(result['revision'], 7)
        self.assertEqual(params.nested_share_records[ruid]['revision'], 7)
        self.assertEqual(params.record_cache[ruid]['revision'], 7)

    @patch('keepercommander.nested_share_folder.record_api.record_update_v3')
    def test_update_record_v3_adds_and_removes_record_links(self, mock_update):
        from keepercommander.nested_share_folder.record_api import update_record_v3
        from keepercommander.proto import record_pb2

        ruid, robj = _make_record()
        child_uid = utils.generate_uid()
        removed_uid = utils.generate_uid()
        child_key = utils.generate_aes_key()
        removed_key = crypto.encrypt_aes_v2(utils.generate_aes_key(),
                                            robj['record_key_unencrypted'])
        params = _make_params(
            nested_share_records={ruid: robj},
            nested_share_record_data={ruid: {'data_json': {
                'type': 'login', 'title': 'Parent', 'fields': [],
            }}},
            nested_share_record_links={removed_uid: [{
                'record_uid': removed_uid, 'parent_uid': ruid, 'record_key': removed_key,
            }]},
            nested_share_record_keys={removed_uid: [{
                'record_uid': removed_uid, 'parent_uid': ruid, 'record_key': removed_key,
                'source': 'record_link',
            }]},
            record_link_cache={removed_uid: {ruid: {'parent_uid': ruid}}},
        )
        response = Mock()
        result_record = Mock()
        result_record.status = record_pb2.RS_SUCCESS
        result_record.message = ''
        response.records = [result_record]
        response.revision = 2
        mock_update.return_value = response

        result = update_record_v3(
            params, ruid, data={'type': 'login', 'title': 'Parent', 'fields': []},
            record_links_add={child_uid: child_key}, record_links_remove=[removed_uid])

        self.assertTrue(result['success'])
        request = mock_update.call_args[0][1][0]
        self.assertEqual(len(request.record_links_add), 1)
        self.assertEqual(
            utils.base64_url_encode(request.record_links_add[0].record_uid), child_uid)
        sent_link_key = request.record_links_add[0].record_key
        self.assertEqual(
            crypto.decrypt_aes_v2(sent_link_key,
                                  robj['record_key_unencrypted']),
            child_key)
        self.assertEqual(
            [utils.base64_url_encode(uid) for uid in request.record_links_remove],
            [removed_uid])
        self.assertEqual(params.nested_share_record_links[child_uid][0]['parent_uid'], ruid)
        self.assertEqual(params.nested_share_record_keys[child_uid][0]['parent_uid'], ruid)
        self.assertIsInstance(
            params.nested_share_record_links[child_uid][0]['record_key'], bytes)
        self.assertNotIn(
            'encrypted_key_type', params.nested_share_record_keys[child_uid][0])
        self.assertIn(child_uid, params.record_link_cache)
        classic_link = params.record_link_cache[child_uid][ruid]
        self.assertEqual(
            utils.base64_url_decode(classic_link['record_key']),
            sent_link_key)
        self.assertEqual(
            params.nested_share_record_links[child_uid][0]['record_key'], sent_link_key)
        self.assertEqual(classic_link['record_key_unencrypted'], child_key)
        self.assertNotIn(removed_uid, params.nested_share_record_links)
        self.assertNotIn(removed_uid, params.nested_share_record_keys)
        self.assertNotIn(removed_uid, params.record_link_cache)

        from keepercommander.nested_share_folder.sync import _process_removed_record_links
        from keepercommander.proto import SyncDown_pb2
        removed_link = SyncDown_pb2.RecordLink()
        removed_link.parentRecordUid = utils.base64_url_decode(ruid)
        removed_link.childRecordUid = utils.base64_url_decode(child_uid)
        removed_link.recordKey = sent_link_key
        _process_removed_record_links(params, [removed_link])
        self.assertNotIn(child_uid, params.nested_share_record_links)
        self.assertNotIn(child_uid, params.nested_share_record_keys)

    @patch('keepercommander.nested_share_folder.record_api.record_update_v3')
    def test_update_record_v3_uses_max_revision_across_caches(self, mock_update):
        """Stale NSF metadata must not win over a newer classic record_cache revision."""
        from keepercommander.nested_share_folder.record_api import update_record_v3
        from keepercommander.proto import record_pb2

        ruid, robj = _make_record()
        robj['revision'] = 4  # stale NSF cache (preferred by get_record_from_cache)
        params = _make_params(
            nested_share_records={ruid: robj},
            record_cache={ruid: {
                'revision': 9,  # fresher after classic PAM edit / sync_down
                'record_key_unencrypted': robj['record_key_unencrypted'],
                'data_unencrypted': json.dumps({
                    'type': 'login', 'title': 'T', 'fields': [],
                }).encode('utf-8'),
            }},
        )
        mock_rs = Mock()
        mock_rec = Mock()
        mock_rec.status = record_pb2.RS_SUCCESS
        mock_rec.message = ''
        mock_rs.records = [mock_rec]
        mock_rs.revision = 10
        mock_update.return_value = mock_rs

        result = update_record_v3(params, ruid, title='Updated')
        self.assertTrue(result['success'])

        ru = mock_update.call_args[0][1][0]
        self.assertEqual(ru.revision, 9)

    def test_get_record_revision_prefers_max(self):
        from keepercommander.nested_share_folder.common import get_record_revision

        ruid = utils.generate_uid()
        params = _make_params(
            nested_share_records={ruid: {'revision': 2}},
            record_cache={ruid: {'revision': 5}},
        )
        self.assertEqual(get_record_revision(params, ruid), 5)
        self.assertEqual(get_record_revision(params, 'missing', default=1), 1)

    @patch('keepercommander.nested_share_folder.record_api.record_update_v3')
    @patch('keepercommander.nested_share_folder.record_api._sync_down_for_nsf_update')
    def test_update_record_v3_retries_on_out_of_sync(self, mock_sync, mock_update):
        """RS_OUT_OF_SYNC should sync once and retry with refreshed revision."""
        from keepercommander.nested_share_folder.record_api import update_record_v3
        from keepercommander.proto import record_pb2

        ruid, robj = _make_record()
        robj['revision'] = 4
        params = _make_params(
            nested_share_records={ruid: robj},
            record_cache={ruid: {
                'revision': 4,
                'record_key_unencrypted': robj['record_key_unencrypted'],
                'data_unencrypted': json.dumps({
                    'type': 'login', 'title': 'T', 'fields': [],
                }).encode('utf-8'),
            }},
        )

        def _sync_side_effect(_params):
            _params.nested_share_records[ruid]['revision'] = 9
            _params.record_cache[ruid]['revision'] = 9
            _params.record_cache[ruid]['data_unencrypted'] = json.dumps({
                'type': 'login', 'title': 'FromSync', 'fields': [],
            }).encode('utf-8')

        mock_sync.side_effect = _sync_side_effect

        stale = Mock()
        stale.status = record_pb2.RS_OUT_OF_SYNC
        stale.message = 'This object no longer exists.'
        stale_rs = Mock()
        stale_rs.records = [stale]
        stale_rs.revision = 0

        ok = Mock()
        ok.status = record_pb2.RS_SUCCESS
        ok.message = ''
        ok_rs = Mock()
        ok_rs.records = [ok]
        ok_rs.revision = 10
        sent = []

        def _update_side_effect(params_arg, records):
            ru = records[0]
            decrypted = json.loads(
                crypto.decrypt_aes_v2(ru.data, robj['record_key_unencrypted'])
                .decode('utf-8').rstrip('\x00')
            )
            sent.append({'revision': ru.revision, 'title': decrypted.get('title')})
            if len(sent) == 1:
                return stale_rs
            return ok_rs

        mock_update.side_effect = _update_side_effect

        result = update_record_v3(params, ruid, title='Updated')
        self.assertTrue(result['success'])
        self.assertEqual(sent[0]['revision'], 4)
        self.assertEqual(sent[0]['title'], 'Updated')
        # Retry rebuilds from refreshed cache then re-applies title override.
        self.assertEqual(sent[1]['revision'], 9)
        self.assertEqual(sent[1]['title'], 'Updated')
        mock_sync.assert_called_once()
        self.assertEqual(params.nested_share_records[ruid]['revision'], 10)

    @patch('keepercommander.nested_share_folder.record_api.record_update_v3')
    @patch('keepercommander.nested_share_folder.record_api._sync_down_for_nsf_update')
    def test_update_record_v3_no_retry_when_revision_explicit(self, mock_sync, mock_update):
        """Explicit revision means caller owns concurrency — do not auto-retry."""
        from keepercommander.nested_share_folder.record_api import update_record_v3
        from keepercommander.proto import record_pb2

        ruid, robj = _make_record()
        params = _make_params(
            nested_share_records={ruid: robj},
            record_cache={ruid: {
                'revision': 4,
                'record_key_unencrypted': robj['record_key_unencrypted'],
                'data_unencrypted': json.dumps({
                    'type': 'login', 'title': 'T', 'fields': [],
                }).encode('utf-8'),
            }},
        )
        stale = Mock()
        stale.status = record_pb2.RS_OUT_OF_SYNC
        stale.message = 'This object no longer exists.'
        stale_rs = Mock()
        stale_rs.records = [stale]
        stale_rs.revision = 0
        mock_update.return_value = stale_rs

        result = update_record_v3(params, ruid, title='Updated', revision=4)
        self.assertFalse(result['success'])
        mock_sync.assert_not_called()
        self.assertEqual(mock_update.call_count, 1)

    @patch('keepercommander.nested_share_folder.record_api.record_update_v3')
    @patch('keepercommander.nested_share_folder.record_api._sync_down_for_nsf_update')
    def test_update_record_v3_caller_data_only_no_retry_on_out_of_sync(
            self, mock_sync, mock_update):
        """Full data payload without overrides must not retry (avoid clobbering)."""
        from keepercommander.nested_share_folder.record_api import update_record_v3
        from keepercommander.proto import record_pb2

        ruid, robj = _make_record()
        params = _make_params(
            nested_share_records={ruid: robj},
            record_cache={ruid: {
                'revision': 4,
                'record_key_unencrypted': robj['record_key_unencrypted'],
            }},
        )
        payload = {'type': 'login', 'title': 'WholeRecord', 'fields': []}
        stale = Mock()
        stale.status = record_pb2.RS_OUT_OF_SYNC
        stale.message = 'This object no longer exists.'
        stale_rs = Mock()
        stale_rs.records = [stale]
        stale_rs.revision = 0
        mock_update.return_value = stale_rs

        result = update_record_v3(params, ruid, data=payload)
        self.assertFalse(result['success'])
        mock_sync.assert_called_once()
        self.assertEqual(mock_update.call_count, 1)

    @patch('keepercommander.nested_share_folder.record_api.record_update_v3')
    @patch('keepercommander.nested_share_folder.record_api._sync_down_for_nsf_update')
    def test_update_record_v3_retry_still_out_of_sync_returns_failure(
            self, mock_sync, mock_update):
        """A second RS_OUT_OF_SYNC after retry must not loop."""
        from keepercommander.nested_share_folder.record_api import update_record_v3
        from keepercommander.proto import record_pb2

        ruid, robj = _make_record()
        params = _make_params(
            nested_share_records={ruid: robj},
            record_cache={ruid: {
                'revision': 4,
                'record_key_unencrypted': robj['record_key_unencrypted'],
                'data_unencrypted': json.dumps({
                    'type': 'login', 'title': 'T', 'fields': [],
                }).encode('utf-8'),
            }},
        )
        stale = Mock()
        stale.status = record_pb2.RS_OUT_OF_SYNC
        stale.message = 'still stale'
        stale_rs = Mock()
        stale_rs.records = [stale]
        stale_rs.revision = 0
        mock_update.return_value = stale_rs

        result = update_record_v3(params, ruid, title='Updated')
        self.assertFalse(result['success'])
        mock_sync.assert_called_once()
        self.assertEqual(mock_update.call_count, 2)

    def test_process_records_does_not_downgrade_revision(self):
        from keepercommander.nested_share_folder.sync import _process_records
        from types import SimpleNamespace

        ruid, robj = _make_record()
        robj['revision'] = 9
        params = _make_params(nested_share_records={ruid: robj})
        drive_rec = SimpleNamespace(
            recordUid=utils.base64_url_decode(ruid),
            revision=4,
            version=3,
            shared=False,
            clientModifiedTime=0,
            fileSize=0,
            thumbnailSize=0,
        )
        _process_records(params, [drive_rec])
        self.assertEqual(params.nested_share_records[ruid]['revision'], 9)
        self.assertIn('record_key_unencrypted', params.nested_share_records[ruid])

    def test_reconstruct_classic_preferred_still_backfills_meta_owner(self):
        """Classic-preferred continue must still populate meta/owner caches."""
        from keepercommander.nested_share_folder.sync import (
            _reconstruct_nested_share_folder_entities,
        )
        from keepercommander.params import RecordOwner

        ruid, robj = _make_record()
        owner_uid = _ACCOUNT_UID
        robj['revision'] = 5
        params = _make_params(
            nested_share_records={ruid: robj},
            nested_share_record_data={ruid: {
                'data_json': {'type': 'login', 'title': 'NSF', 'fields': []},
                'user_account_uid': owner_uid,
            }},
            record_cache={ruid: {
                'record_uid': ruid,
                'revision': 9,
                'data': 'encrypted-classic-payload',
                'version': 3,
            }},
            meta_data_cache={},
            record_owner_cache={},
            user_cache={owner_uid: 'owner@example.com'},
        )
        params.account_uid_bytes = utils.base64_url_decode(_ACCOUNT_UID)

        _reconstruct_nested_share_folder_entities(params)

        # Keep classic vault payload; do not overwrite with NSF data_json.
        self.assertEqual(params.record_cache[ruid].get('data'), 'encrypted-classic-payload')
        self.assertNotIn('source', params.record_cache[ruid])
        self.assertIn(ruid, params.meta_data_cache)
        self.assertEqual(params.meta_data_cache[ruid]['can_edit'], True)
        self.assertEqual(params.meta_data_cache[ruid]['owner_account_uid'], owner_uid)
        self.assertIn(ruid, params.record_owner_cache)
        self.assertIsInstance(params.record_owner_cache[ruid], RecordOwner)
        self.assertEqual(params.nested_share_records[ruid]['revision'], 9)

    @patch('keepercommander.nested_share_folder.record_api.api.communicate_rest')
    @patch('keepercommander.nested_share_folder.record_api.encrypt_for_recipient')
    @patch('keepercommander.nested_share_folder.record_api.get_user_public_key')
    @patch('keepercommander.nested_share_folder.record_api.get_record_from_cache')
    def test_update_record_share_v3_sets_expiration_and_notification(
            self, mock_get_record, mock_get_public_key,
            mock_encrypt, mock_communicate):
        from keepercommander.nested_share_folder.record_api import update_record_share_v3
        from keepercommander.proto import tla_pb2

        ruid, robj = _make_record()
        email = 'user@example.com'
        uid_bytes = utils.base64_url_decode(utils.generate_uid())
        mock_get_record.return_value = robj
        mock_get_public_key.return_value = (Mock(), False, uid_bytes, False)
        mock_encrypt.return_value = b'enc-key'
        mock_response = Mock()
        mock_response.updatedSharingStatus = []
        mock_communicate.return_value = mock_response

        update_record_share_v3(
            _make_params(nested_share_records={ruid: robj}),
            ruid, email, access_role_type=1, expiration_timestamp=-1)

        rq = mock_communicate.call_args[0][1]
        perm = rq.updateSharingPermissions[0]
        self.assertEqual(perm.rules.tlaProperties.expiration, -1)

    @patch('keepercommander.nested_share_folder.record_api.api.communicate_rest')
    @patch('keepercommander.nested_share_folder.record_api.encrypt_for_recipient')
    @patch('keepercommander.nested_share_folder.record_api.get_user_public_key')
    @patch('keepercommander.nested_share_folder.record_api.get_record_from_cache')
    def test_update_record_share_v3_recreate_when_setting_expiration(
            self, mock_get_record, mock_get_public_key,
            mock_encrypt, mock_communicate):
        from keepercommander.nested_share_folder.record_api import update_record_share_v3
        from keepercommander.proto import tla_pb2

        ruid, robj = _make_record()
        email = 'user@example.com'
        uid_bytes = utils.base64_url_decode(utils.generate_uid())
        mock_get_record.return_value = robj
        mock_get_public_key.return_value = (Mock(), False, uid_bytes, False)
        mock_encrypt.return_value = b'enc-key'
        mock_response = Mock()
        mock_response.revokedSharingStatus = [_make_sharing_status(ruid, uid_bytes)]
        mock_response.createdSharingStatus = [_make_sharing_status(ruid, uid_bytes)]
        mock_communicate.side_effect = [mock_response, mock_response]

        expiration = 1_900_000_000_000
        update_record_share_v3(
            _make_params(nested_share_records={ruid: robj}),
            ruid, email, access_role_type=1, expiration_timestamp=expiration)

        self.assertEqual(mock_communicate.call_count, 2)
        revoke_rq = mock_communicate.call_args_list[0][0][1]
        create_rq = mock_communicate.call_args_list[1][0][1]
        self.assertEqual(len(revoke_rq.revokeSharingPermissions), 1)
        self.assertEqual(len(revoke_rq.createSharingPermissions), 0)
        self.assertEqual(len(create_rq.createSharingPermissions), 1)
        self.assertEqual(len(create_rq.updateSharingPermissions), 0)
        perm = create_rq.createSharingPermissions[0]
        self.assertEqual(perm.rules.tlaProperties.expiration, expiration)
        self.assertEqual(perm.rules.tlaProperties.timerNotificationType, tla_pb2.NOTIFY_OWNER)

    @patch('keepercommander.sync_down.sync_down')
    @patch('keepercommander.nested_share_folder.record_api.api.communicate_rest')
    @patch('keepercommander.nested_share_folder.record_api.encrypt_for_recipient')
    @patch('keepercommander.nested_share_folder.record_api.get_user_public_key')
    @patch('keepercommander.nested_share_folder.record_api.get_record_from_cache')
    def test_update_record_share_v3_recreate_sets_roe(
            self, mock_get_record, mock_get_public_key,
            mock_encrypt, mock_communicate, mock_sync_down):
        from keepercommander.nested_share_folder.record_api import update_record_share_v3
        from keepercommander.proto import tla_pb2

        ruid, robj = _make_record()
        email = 'user@example.com'
        uid_bytes = utils.base64_url_decode(utils.generate_uid())
        mock_get_record.return_value = robj
        mock_get_public_key.return_value = (Mock(), False, uid_bytes, False)
        mock_encrypt.return_value = b'enc-key'
        mock_response = Mock()
        mock_response.revokedSharingStatus = [_make_sharing_status(ruid, uid_bytes)]
        mock_response.createdSharingStatus = [_make_sharing_status(ruid, uid_bytes)]
        mock_communicate.side_effect = [mock_response, mock_response]

        expiration = 1_900_000_000_000
        update_record_share_v3(
            _make_params(nested_share_records={ruid: robj}),
            ruid, email, access_role_type=1, expiration_timestamp=expiration,
            rotate_on_expiration=True)

        create_rq = mock_communicate.call_args_list[1][0][1]
        perm = create_rq.createSharingPermissions[0]
        self.assertTrue(perm.rules.tlaProperties.rotateOnExpiration)
        self.assertEqual(perm.rules.tlaProperties.timerNotificationType, tla_pb2.NOTIFY_OWNER)

    @patch('keepercommander.sync_down.sync_down')
    @patch('keepercommander.nested_share_folder.record_api.api.communicate_rest')
    @patch('keepercommander.nested_share_folder.record_api.encrypt_for_recipient')
    @patch('keepercommander.nested_share_folder.record_api.get_user_public_key')
    @patch('keepercommander.nested_share_folder.record_api.get_record_from_cache')
    def test_update_record_share_v3_recreate_syncs_once(
            self, mock_get_record, mock_get_public_key,
            mock_encrypt, mock_communicate, mock_sync_down):
        from keepercommander.nested_share_folder import record_api as ra

        ruid, robj = _make_record()
        email = 'user@example.com'
        uid_bytes = utils.base64_url_decode(utils.generate_uid())
        mock_get_record.return_value = robj
        mock_get_public_key.return_value = (Mock(), False, uid_bytes, False)
        mock_encrypt.return_value = b'enc-key'
        mock_response = Mock()
        mock_response.revokedSharingStatus = [_make_sharing_status(ruid, uid_bytes)]
        mock_response.createdSharingStatus = [_make_sharing_status(ruid, uid_bytes)]
        mock_communicate.side_effect = [mock_response, mock_response]

        ra.update_record_share_v3(
            _make_params(nested_share_records={ruid: robj}),
            ruid, email, access_role_type=1, expiration_timestamp=1_900_000_000_000)

        self.assertEqual(mock_sync_down.call_count, 1)

    def _run_unshare(self, accesses=None, revoke_rejected=False, lookup_error=None):
        """Run unshare_record_v3 with mocked server calls; return (result, requests, lookup)."""
        from keepercommander.error import KeeperApiError
        from keepercommander.nested_share_folder.record_api import unshare_record_v3

        ruid, robj = _make_record()
        uid_bytes = utils.base64_url_decode(utils.generate_uid())
        rows = [dict({'record_uid': ruid, 'accessor_name': 'user@example.com',
                      'access_type': 'AT_USER', 'access_type_uid': utils.base64_url_encode(uid_bytes),
                      'access_role_type': folder_pb2.CONTENT_MANAGER}, **a) for a in accesses or []]
        requests = []

        def communicate(params, rq, endpoint, rs_type=None):
            requests.append(rq)
            if rq.revokeSharingPermissions and revoke_rejected:
                raise KeeperApiError('bad_request', 'trying to update or revoke non existing permissions')
            return Mock(revokedSharingStatus=[_make_sharing_status(ruid, uid_bytes)],
                        createdSharingStatus=[_make_sharing_status(ruid, uid_bytes)])

        api_mod = 'keepercommander.nested_share_folder.record_api'
        with patch(f'{api_mod}.get_record_from_cache', return_value=robj), \
                patch(f'{api_mod}.get_user_public_key', return_value=(Mock(), False, uid_bytes, False)), \
                patch(f'{api_mod}.encrypt_for_recipient', return_value=b'enc-key'), \
                patch(f'{api_mod}.get_record_accesses_v3', side_effect=lookup_error,
                      return_value={'record_accesses': rows}) as lookup, \
                patch(f'{api_mod}.api.communicate_rest', side_effect=communicate):
            result = unshare_record_v3(_make_params(), ruid, 'user@example.com')
        return result, requests, lookup

    def _assert_denial(self, rq, role):
        perm = rq.createSharingPermissions[0]
        self.assertEqual(len(rq.revokeSharingPermissions), 0)
        self.assertEqual(perm.recordKey, b'enc-key')
        self.assertEqual(perm.rules.accessRoleType, role)
        self.assertTrue(perm.rules.deniedAccess)

    def test_unshare_record_v3_direct_share_revokes_without_lookup(self):
        """Direct and direct+inherited: one revoke call, no access lookup."""
        result, requests, lookup = self._run_unshare(accesses=[{}, {'inherited': True}])
        self.assertTrue(result['direct_share_revoked'])
        self.assertEqual(len(requests), 1)
        self.assertEqual(len(requests[0].revokeSharingPermissions), 1)
        lookup.assert_not_called()

    def test_unshare_record_v3_inherited_access_sends_denial(self):
        for name in ('user@example.com', ''):  # matched by email, or by UID when name is missing
            with self.subTest(accessor_name=name):
                _, requests, _ = self._run_unshare(
                    accesses=[{'inherited': True, 'accessor_name': name}], revoke_rejected=True)
                self.assertEqual(len(requests), 2)
                self._assert_denial(requests[1], folder_pb2.CONTENT_MANAGER)

    def test_unshare_record_v3_already_denied_sends_no_denial(self):
        result, requests, _ = self._run_unshare(
            accesses=[{'inherited': True, 'denied_access': True}], revoke_rejected=True)
        self.assertTrue(result['success'])
        self.assertEqual(set(result['results'][0]),
                         {'record_uid', 'recipient_uid', 'status', 'message', 'success', 'pending'})
        self.assertEqual(len(requests), 1)

    def test_unshare_record_v3_no_access_or_failed_lookup_raises(self):
        """Never deny (which sends a record key) unless inherited access is confirmed."""
        from keepercommander.error import KeeperApiError
        for kwargs in ({'accesses': []}, {'lookup_error': Exception('lookup failed')}):
            with self.subTest(**{k: str(v) for k, v in kwargs.items()}):
                with self.assertRaises(KeeperApiError):
                    self._run_unshare(revoke_rejected=True, **kwargs)

    def test_unshare_record_v3_team_inherited_access_explains(self):
        from keepercommander.error import KeeperApiError
        team = {'access_type': 'AT_TEAM', 'accessor_name': 'Ops', 'inherited': True,
                'access_type_uid': utils.generate_uid()}
        with self.assertRaises(KeeperApiError) as ctx:
            self._run_unshare(accesses=[team], revoke_rejected=True)
        self.assertIn("team 'Ops'", str(ctx.exception))

    def test_is_record_share_update_noop(self):
        from keepercommander.nested_share_folder.record_api import is_record_share_update_noop

        existing = {'access_role_type': 2, 'tla_expiration': 1_900_000_000_000}
        self.assertTrue(is_record_share_update_noop(existing, 2, None))
        self.assertTrue(is_record_share_update_noop(
            existing, 2, 1_900_000_000_500))
        self.assertFalse(is_record_share_update_noop(existing, 4, None))
        self.assertFalse(is_record_share_update_noop(
            existing, 2, 1_900_001_000_000))
        self.assertTrue(is_record_share_update_noop(
            {'access_role_type': 2}, 2, -1))
        # Applying ROE to a share that does not already have it is not a no-op.
        self.assertFalse(is_record_share_update_noop(
            existing, 2, 1_900_000_000_500, rotate_on_expiration=True))
        self.assertTrue(is_record_share_update_noop(
            {**existing, 'tla_rotate_on_expiration': True},
            2, 1_900_000_000_500, rotate_on_expiration=True))

    @patch('keepercommander.nested_share_folder.record_api.api.communicate_rest')
    def test_get_record_accesses_v3_reads_tla_expiration(self, mock_communicate):
        from keepercommander.nested_share_folder.record_api import get_record_accesses_v3
        from keepercommander.proto import record_details_pb2, folder_pb2, tla_pb2

        ruid = utils.generate_uid()
        rs = record_details_pb2.RecordAccessResponse()
        ra = rs.recordAccesses.add()
        ra.data.recordUid = utils.base64_url_decode(ruid)
        ra.data.accessTypeUid = b'\x01' * 16
        ra.data.accessType = folder_pb2.AT_USER
        ra.data.accessRoleType = folder_pb2.VIEWER
        ra.data.tlaProperties.expiration = 1_783_667_017_211
        ra.data.tlaProperties.timerNotificationType = tla_pb2.NOTIFY_OWNER
        ra.accessorInfo.name = 'user@example.com'
        mock_communicate.return_value = rs

        result = get_record_accesses_v3(_make_params(), [ruid])
        self.assertEqual(result['record_accesses'][0]['tla_expiration'], 1_783_667_017_211)


class TestNestedShareFolderDisplayCommands(TestCase):

    def setUp(self):
        mock.patch('keepercommander.api.communicate_rest').start()
        mock.patch('keepercommander.api.communicate').start()

    def tearDown(self):
        mock.patch.stopall()

    @patch('keepercommander.nested_share_folder.record_api.get_record_details_v3')
    def test_get_record_details(self, mock_details):
        from keepercommander.commands.nested_share_folder import NestedShareRecordGetDetailsCommand
        mock_details.return_value = {'data': [], 'errors': []}
        ruid, robj = _make_record()
        cmd = NestedShareRecordGetDetailsCommand()
        with mock.patch('builtins.print'):
            cmd.execute(_make_params(nested_share_records={ruid: robj}),
                        record_uids=[ruid])

    @patch('keepercommander.nested_share_folder.record_api.get_record_accesses_v3')
    def test_get_record_access(self, mock_accesses):
        pass

    def test_get_does_not_treat_legacy_folder_as_nsf(self):
        from keepercommander.commands.nested_share_folder.display_commands import NestedShareGetCommand

        legacy_uid = utils.generate_uid()
        params = _make_params(folder_cache={legacy_uid: {'name': 'Legacy'}})
        cmd = NestedShareGetCommand()

        with self.assertRaises(CommandError):
            cmd.execute(params, uid=legacy_uid)

    def test_get_unresolved_name_explains_uid_lookup(self):
        from keepercommander.commands.nested_share_folder.display_commands import NestedShareGetCommand

        params = _make_params(user='victim@example.com')
        cmd = NestedShareGetCommand()

        with self.assertRaises(CommandError) as ctx:
            cmd.execute(params, uid='Clients//Acme1')
        self.assertIn('Shared-in and ambiguous folder names require UID lookup',
                      str(ctx.exception))

    @patch('keepercommander.commands.nested_share_folder.display_commands._nsf.get_record_accesses_v3')
    def test_get_shows_accessible_nsf_attachment_details(self, mock_access):
        from keepercommander.commands.nested_share_folder.display_commands import NestedShareGetCommand
        from keepercommander.proto import record_details_pb2, record_pb2

        parent_uid = utils.generate_uid()
        file_uid = utils.generate_uid()
        parent_key = utils.generate_aes_key()
        file_key = utils.generate_aes_key()
        file_data = {
            'title': 'Shared Attachment',
            'name': 'shared.pdf',
            'type': 'application/pdf',
            'size': 4096,
            'lastModified': 1_700_000_000_000,
        }
        params = _make_params(
            nested_share_records={parent_uid: {
                'record_uid': parent_uid,
                'version': 3,
                'record_key_unencrypted': parent_key,
            }},
            nested_share_record_data={parent_uid: {'data_json': {
                'title': 'Parent record',
                'type': 'login',
                'fields': [{'type': 'fileRef', 'value': [file_uid]}],
            }}},
            nested_share_record_links={file_uid: [{
                'parent_uid': parent_uid,
                'record_key': crypto.encrypt_aes_v2(file_key, parent_key),
            }]},
        )
        details = record_details_pb2.RecordDataResponse()
        parent_details = details.data.add()
        parent_details.recordUid = utils.base64_url_decode(parent_uid)
        parent_details.version = 3
        linked_file = parent_details.linkedRecordData.add()
        linked_file.recordUid = utils.base64_url_decode(file_uid)
        linked_file.version = 4
        linked_file.revision = 2
        linked_file.recordKeyType = record_pb2.ENCRYPTED_BY_DATA_KEY_GCM
        encrypted_data = crypto.encrypt_aes_v2(json.dumps(file_data).encode('utf-8'), file_key)
        linked_file.encryptedRecordData = utils.base64_url_encode(encrypted_data)

        mock_access.return_value = {'record_accesses': []}
        cmd = NestedShareGetCommand()
        captured = []

        with mock.patch.object(cmd, '_resolve_as_folder', return_value=None), \
                mock.patch('keepercommander.api.communicate_rest', return_value=details), \
                mock.patch('builtins.print', side_effect=lambda *a, **k: captured.append(a[0] if a else '')):
            cmd.execute(params, uid=file_uid)

        text = '\n'.join(str(line) for line in captured)
        self.assertIn('Type: file', text)
        self.assertIn('Name: shared.pdf', text)
        self.assertIn('Size: 4 Kb', text)
        self.assertIn('MIME Type: application/pdf', text)

    @patch('keepercommander.commands.nested_share_folder.display_commands._nsf.get_record_accesses_v3',
           return_value={'record_accesses': []})
    @patch('keepercommander.api.get_share_admins_for_record', return_value=[])
    def test_get_attachment_json_includes_file_metadata(self, _mock_admins, _mock_access):
        from keepercommander.commands.nested_share_folder.display_commands import NestedShareGetCommand

        parent_uid = utils.generate_uid()
        file_uid = utils.generate_uid()
        file_data = {
            'title': 'Shared Attachment',
            'name': 'shared.pdf',
            'type': 'application/pdf',
            'size': 4096,
        }
        params = _make_params(
            nested_share_records={parent_uid: {'record_uid': parent_uid, 'version': 3}},
            nested_share_record_data={parent_uid: {'data_json': {
                'title': 'Parent record',
                'type': 'login',
                'fields': [{'type': 'fileRef', 'value': [file_uid]}],
            }}},
            record_cache={file_uid: {
                'record_uid': file_uid,
                'version': 4,
                'revision': 2,
                'record_key_unencrypted': utils.generate_aes_key(),
                'data_unencrypted': json.dumps(file_data).encode('utf-8'),
            }},
        )
        cmd = NestedShareGetCommand()
        captured = []
        with mock.patch.object(cmd, '_resolve_as_folder', return_value=None), \
                mock.patch('builtins.print', side_effect=lambda *a, **k: captured.append(a[0] if a else '')):
            cmd.execute(params, uid=file_uid, format='json')

        payload = json.loads(captured[-1])
        self.assertEqual(payload['record_uid'], file_uid)
        self.assertEqual(payload['type'], 'file')
        self.assertEqual(payload['name'], 'shared.pdf')
        self.assertEqual(payload['size'], 4096)
        self.assertEqual(payload['mime_type'], 'application/pdf')

    def test_get_resolves_nsf_attachment_from_classic_parent_cache(self):
        from keepercommander.commands.nested_share_folder.display_commands import NestedShareGetCommand

        parent_uid = utils.generate_uid()
        file_uid = utils.generate_uid()
        params = _make_params(
            nested_share_records={parent_uid: {'record_uid': parent_uid, 'version': 3}},
            # An empty NSF data entry must not shadow the classic cache's
            # decrypted parent data, which can contain the fileRef.
            nested_share_record_data={parent_uid: {'data_json': {}}},
            record_cache={parent_uid: {
                'record_uid': parent_uid,
                'version': 3,
                'data_unencrypted': json.dumps({
                    'title': 'Parent record',
                    'type': 'login',
                    'fields': [{'type': 'fileRef', 'value': [file_uid]}],
                }).encode('utf-8'),
            }, file_uid: {'record_uid': file_uid, 'version': 3}},
        )

        self.assertEqual(NestedShareGetCommand._resolve_as_record(params, file_uid), file_uid)

    def test_get_reports_missing_nsf_attachment_link_key(self):
        from keepercommander.commands.nested_share_folder.display_commands import NestedShareGetCommand

        parent_uid = utils.generate_uid()
        file_uid = utils.generate_uid()
        params = _make_params(
            nested_share_records={parent_uid: {
                'record_uid': parent_uid,
                'version': 3,
                'record_key_unencrypted': utils.generate_aes_key(),
            }},
            nested_share_record_data={parent_uid: {'data_json': {
                'title': 'Parent record',
                'type': 'login',
                'fields': [{'type': 'fileRef', 'value': [file_uid]}],
            }}},
        )
        cmd = NestedShareGetCommand()

        with mock.patch.object(cmd, '_resolve_as_folder', return_value=None), \
                mock.patch(
                    'keepercommander.commands.nested_share_folder.display_commands.attachment.'
                    'load_linked_attachment_records', return_value={}):
            with self.assertRaises(CommandError) as ctx:
                cmd.execute(params, uid=file_uid, format='json')

        self.assertIn('file metadata was not available', str(ctx.exception))

    @patch('keepercommander.nested_share_folder.get_folder_access_v3')
    def test_folder_json_uses_team_name_in_team_permissions(self, mock_access):
        """nsf-get JSON should show team names, not team UIDs, in team_permissions."""
        from keepercommander.commands.nested_share_folder.display_commands import NestedShareGetCommand

        folder_uid, folder_obj = _make_folder(name='Shared Folder')
        team_uid = utils.generate_uid()
        mock_access.return_value = {
            'results': [{
                'success': True,
                'accessors': [{
                    'accessor_uid': team_uid,
                    'username': 'Engineering Team',
                    'access_type': 'AT_TEAM',
                    'role': 'VIEWER',
                    'inherited': False,
                    'permissions': {},
                }],
            }],
        }

        captured = []
        with mock.patch('builtins.print', side_effect=captured.append):
            NestedShareGetCommand._folder_json(
                _make_params(nested_share_folders={folder_uid: folder_obj}),
                folder_uid,
                verbose=False,
            )

        payload = json.loads(captured[-1])
        self.assertEqual(payload['team_permissions'][0]['accessor'], 'Engineering Team')

    @patch('keepercommander.commands.nested_share_folder.display_commands._nsf.get_record_accesses_v3')
    def test_record_json_includes_custom_fields(self, mock_access):
        from keepercommander.commands.nested_share_folder.display_commands import NestedShareGetCommand
        mock_access.return_value = {'record_accesses': []}
        ruid, robj = _make_record()
        custom = [
            {'type': 'text', 'label': 'SaaS Type', 'value': ['Okta']},
            {'type': 'text', 'label': 'AppName', 'value': ['Example SaaS App']},
        ]
        params = _make_params(
            nested_share_records={ruid: robj},
            nested_share_record_data={ruid: {
                'data_json': {
                    'title': 'SaaS',
                    'type': 'saasConfiguration',
                    'fields': [{'type': 'fileRef', 'label': '', 'value': []}],
                    'custom': custom,
                }
            }},
        )
        captured = []
        with mock.patch('builtins.print', side_effect=lambda *a, **k: captured.append(a[0] if a else '')):
            NestedShareGetCommand()._record_json(params, ruid, verbose=False)
        payload = json.loads(captured[-1])
        self.assertEqual(payload['custom'], custom)

    @patch('keepercommander.api.get_share_admins_for_record', return_value=[])
    @patch('keepercommander.commands.nested_share_folder.display_commands._nsf.get_record_accesses_v3')
    def test_record_json_includes_attachment_names_with_uids(self, mock_access, _mock_admins):
        from keepercommander.commands.nested_share_folder.display_commands import NestedShareGetCommand
        from keepercommander import vault

        mock_access.return_value = {'record_accesses': []}
        ruid, robj = _make_record()
        file_uid = utils.generate_uid()
        params = _make_params(
            nested_share_records={ruid: robj},
            nested_share_record_data={ruid: {
                'data_json': {
                    'title': 'Record with file',
                    'type': 'login',
                    'fields': [{'type': 'fileRef', 'value': [file_uid]}],
                    'custom': [],
                }
            }},
        )
        file_record = vault.FileRecord()
        file_record.name = 'attachment.pdf'
        file_record.title = 'attachment.pdf'

        with mock.patch(
                'keepercommander.commands.nested_share_folder.display_commands.attachment.'
                '_load_attachment_record',
                side_effect=lambda _params, uid: Mock() if uid == ruid else None), \
                mock.patch(
                    'keepercommander.commands.nested_share_folder.display_commands.attachment.'
                    'load_linked_attachment_records',
                    return_value={file_uid: file_record}), \
                mock.patch('builtins.print', side_effect=lambda *a, **k: captured.append(a[0] if a else '')):
            captured = []
            NestedShareGetCommand()._record_json(params, ruid, verbose=False)

        payload = json.loads(captured[-1])
        self.assertEqual(payload['fields'][0]['value'], [file_uid])
        self.assertEqual(payload['attachments'], [{'uid': file_uid, 'name': 'attachment.pdf'}])

    @patch('keepercommander.commands.nested_share_folder.display_commands._nsf.get_record_accesses_v3')
    def test_record_detail_displays_attachment_name_and_uid(self, mock_access):
        from keepercommander.commands.nested_share_folder.display_commands import NestedShareGetCommand
        from keepercommander import vault

        mock_access.return_value = {'record_accesses': []}
        ruid, robj = _make_record()
        file_uid = utils.generate_uid()
        params = _make_params(
            nested_share_records={ruid: robj},
            nested_share_record_data={ruid: {
                'data_json': {
                    'title': 'Record with file',
                    'type': 'login',
                    'fields': [{'type': 'fileRef', 'value': [file_uid]}],
                    'custom': [],
                }
            }},
        )
        file_record = vault.FileRecord()
        file_record.name = 'attachment.pdf'
        file_record.title = 'attachment.pdf'
        captured = []

        with mock.patch(
                'keepercommander.commands.nested_share_folder.display_commands.attachment.'
                '_load_attachment_record',
                side_effect=lambda _params, uid: Mock() if uid == ruid else None), \
                mock.patch(
                    'keepercommander.commands.nested_share_folder.display_commands.attachment.'
                    'load_linked_attachment_records',
                    return_value={file_uid: file_record}), \
                mock.patch('builtins.print', side_effect=lambda *a, **k: captured.append(a[0] if a else '')):
            NestedShareGetCommand()._record_detail(params, ruid, verbose=False, unmask=False)

        text = '\n'.join(str(x) for x in captured)
        self.assertIn(f'Fileref: attachment.pdf ({file_uid})', text)

    @patch('keepercommander.commands.nested_share_folder.display_commands._nsf.get_record_accesses_v3')
    def test_record_detail_prints_custom_and_masks_totp(self, mock_access):
        from keepercommander.commands.nested_share_folder.display_commands import NestedShareGetCommand
        mock_access.return_value = {'record_accesses': []}
        ruid, robj = _make_record()
        params = _make_params(
            nested_share_records={ruid: robj},
            nested_share_record_data={ruid: {
                'data_json': {
                    'title': 'TOTP',
                    'type': 'login',
                    'fields': [{'type': 'oneTimeCode', 'value': ['otpauth://totp/secret']}],
                    'custom': [{'type': 'text', 'label': 'AppName', 'value': ['Example']}],
                }
            }},
        )
        captured = []
        with mock.patch('builtins.print', side_effect=lambda *a, **k: captured.append(a[0] if a else '')):
            NestedShareGetCommand()._record_detail(params, ruid, verbose=False, unmask=False)
        text = '\n'.join(str(x) for x in captured)
        self.assertIn('AppName', text)
        self.assertIn('Example', text)
        self.assertIn('********', text)
        self.assertNotIn('otpauth://', text)


class TestCommandRegistration(TestCase):

    def test_all_commands_registered(self):
        from keepercommander.commands.nested_share_folder import register_commands
        commands = {}
        register_commands(commands)
        expected = [
            'nsf-mkdir', 'nsf-record-add', 'nsf-record-update', 'nsf-rndir',
            'nsf-list', 'nsf-share-folder', 'nsf-record-details',
            'nsf-share-record', 'nsf-record-permission', 'nsf-transfer-record',
            'nsf-ln', 'nsf-rm', 'nsf-rmdir', 'nsf-shortcut', 'nsf-get',
            'nsf-convert-record', 'nsf-convert-folder',
        ]
        for name in expected:
            self.assertIn(name, commands)
        removed = ['kd-grant-access', 'kd-update-access', 'kd-revoke-access',
                    'kd-update-record-share', 'kd-unshare-record',
                    'kd-add-record-to-folder', 'kd-remove-record-from-folder',
                    'kd-record-access', 'kd-folder-access']
        for name in removed:
            self.assertNotIn(name, commands)


# ══════════════════════════════════════════════════════════════════════════
# Child-folder access transitions (inherited / denied / direct)
# ══════════════════════════════════════════════════════════════════════════

def _access_response(*statuses):
    rs = Mock()
    results = []
    for st in statuses:
        r = Mock()
        r.status = st
        r.message = ''
        r.folderUid = b''
        r.accessUid = b''
        results.append(r)
    rs.folderAccessResults = results
    return rs


_FA = 'keepercommander.nested_share_folder.folder_api.'


class TestNestedShareFolderAccessTransitions(TestCase):

    def setUp(self):
        self.parent_uid, parent = _make_folder(name='Parent')
        self.child_uid, child = _make_folder(name='Child', parent_uid=self.parent_uid)
        self.params = _make_params(nested_share_folders={
            self.parent_uid: parent, self.child_uid: child})
        self.uid_bytes = utils.base64_url_decode(utils.generate_uid())
        self.email = 'user@example.com'
        self.fake_key = folder_pb2.EncryptedDataKey(
            encryptedKey=b'enc', encryptedKeyType=folder_pb2.encrypted_by_public_key)

    def _grant(self, rows, access_side_effect):
        from keepercommander.nested_share_folder.folder_api import grant_folder_access_v3
        with patch(_FA + 'resolve_folder_identifier', return_value=self.child_uid), \
                patch(_FA + 'get_user_public_key',
                      return_value=(Mock(), False, self.uid_bytes, False)), \
                patch(_FA + '_lookup_folder_accessors', return_value=rows), \
                patch(_FA + '_encrypted_folder_key_for', return_value=self.fake_key) as enc, \
                patch(_FA + 'folder_access_update_v3', side_effect=access_side_effect) as upd:
            result = grant_folder_access_v3(self.params, self.child_uid, self.email,
                                            role='content-manager')
        return result, upd, enc

    def test_grant_inherited_becomes_add_with_folder_key(self):
        rows = [_direct_viewer_row(self.uid_bytes, inherited=True)]
        result, upd, enc = self._grant(rows, [_access_response(folder_pb2.SUCCESS)])
        self.assertTrue(result['success'])
        self.assertEqual(result['previous_access_state'], 'inherited')
        upd.assert_called_once()
        ad = upd.call_args.kwargs['folder_access_adds'][0]
        self.assertTrue(ad.HasField('folderKey'))
        self.assertEqual(ad.folderKey.encryptedKeyType, folder_pb2.encrypted_by_public_key)
        self.assertNotIn('folder_access_updates', upd.call_args.kwargs)
        enc.assert_called_once()

    def test_grant_inherited_same_role_still_creates_direct_grant(self):
        rows = [_direct_viewer_row(self.uid_bytes, inherited=True, role='CONTENT_MANAGER')]
        result, upd, _ = self._grant(rows, [_access_response(folder_pb2.SUCCESS)])
        self.assertNotEqual(result.get('action_taken'), 'already_had_access')
        self.assertIn('folder_access_adds', upd.call_args.kwargs)

    def test_grant_denied_removes_denial_then_adds(self):
        rows = [_direct_viewer_row(self.uid_bytes, inherited=True, denied=True)]
        result, upd, _ = self._grant(rows, [_access_response(folder_pb2.SUCCESS),
                                            _access_response(folder_pb2.SUCCESS)])
        self.assertTrue(result['success'])
        self.assertEqual(upd.call_count, 2)
        first, second = upd.call_args_list
        self.assertIn('folder_access_removes', first.kwargs)
        self.assertFalse(first.kwargs['folder_access_removes'][0].HasField('folderKey'))
        add = second.kwargs['folder_access_adds'][0]
        self.assertTrue(add.HasField('folderKey'))
        self.assertFalse(add.deniedAccess)

    def test_grant_denied_skips_add_when_removal_fails(self):
        rows = [_direct_viewer_row(self.uid_bytes, denied=True)]
        failure = next(v for k, v in folder_pb2.FolderModifyStatus.items() if v != folder_pb2.SUCCESS)
        result, upd, _ = self._grant(rows, [_access_response(failure)])
        self.assertFalse(result['success'])
        upd.assert_called_once()
        self.assertIn('folder_access_removes', upd.call_args.kwargs)

    def test_grant_direct_uses_update_without_key(self):
        from keepercommander.nested_share_folder.folder_api import grant_folder_access_v3
        rows = [_direct_viewer_row(self.uid_bytes)]
        with patch(_FA + 'resolve_folder_identifier', return_value=self.child_uid), \
                patch(_FA + 'get_user_public_key',
                      return_value=(Mock(), False, self.uid_bytes, False)), \
                patch(_FA + '_lookup_folder_accessors', return_value=rows), \
                patch(_FA + '_resolve_accessor',
                      return_value=(self.uid_bytes, self.email, folder_pb2.AT_USER)), \
                patch(_FA + '_encrypted_folder_key_for') as enc, \
                patch(_FA + 'folder_access_update_v3',
                      return_value=_access_response(folder_pb2.SUCCESS)) as upd:
            result = grant_folder_access_v3(self.params, self.child_uid, self.email,
                                            role='content-manager')
        self.assertEqual(result['action_taken'], 'updated')
        ad = upd.call_args.kwargs['folder_access_updates'][0]
        self.assertFalse(ad.HasField('folderKey'))
        enc.assert_not_called()

    def test_update_inherited_keeps_current_role_and_adds_key(self):
        from keepercommander.nested_share_folder.folder_api import update_folder_access_v3
        rows = [_direct_viewer_row(self.uid_bytes, inherited=True)]
        with patch(_FA + 'resolve_folder_identifier', return_value=self.child_uid), \
                patch(_FA + '_resolve_accessor',
                      return_value=(self.uid_bytes, self.email, folder_pb2.AT_USER)), \
                patch(_FA + '_lookup_folder_accessors', return_value=rows), \
                patch(_FA + '_encrypted_folder_key_for', return_value=self.fake_key), \
                patch(_FA + 'folder_access_update_v3',
                      return_value=_access_response(folder_pb2.SUCCESS)) as upd:
            update_folder_access_v3(self.params, self.child_uid, self.email,
                                    expiration_timestamp=1_900_000_000_000)
        ad = upd.call_args.kwargs['folder_access_adds'][0]
        self.assertEqual(ad.accessRoleType, folder_pb2.VIEWER)
        self.assertTrue(ad.HasField('folderKey'))
        self.assertEqual(ad.tlaProperties.expiration, 1_900_000_000_000)

    def _revoke(self, rows, response=None):
        with patch(_FA + 'resolve_folder_identifier', return_value=self.child_uid), \
                patch(_FA + '_resolve_accessor',
                      return_value=(self.uid_bytes, self.email, folder_pb2.AT_USER)), \
                patch(_FA + '_lookup_folder_accessors', return_value=rows), \
                patch(_FA + 'folder_access_update_v3',
                      return_value=response or _access_response(folder_pb2.SUCCESS)) as upd:
            result = revoke_folder_access_v3(self.params, self.child_uid, self.email)
        return result, upd

    def test_revoke_inherited_sends_denial_without_key(self):
        result, upd = self._revoke([_direct_viewer_row(self.uid_bytes, inherited=True)])
        self.assertEqual(result['action_taken'], 'denied')
        ad = upd.call_args.kwargs['folder_access_updates'][0]
        self.assertTrue(ad.deniedAccess)
        self.assertFalse(ad.HasField('folderKey'))

    def test_revoke_direct_sends_remove(self):
        _, upd = self._revoke([_direct_viewer_row(self.uid_bytes)])
        self.assertIn('folder_access_removes', upd.call_args.kwargs)

    def test_revoke_already_denied_sends_nothing(self):
        result, upd = self._revoke([_direct_viewer_row(self.uid_bytes, denied=True)])
        self.assertTrue(result['success'])
        self.assertEqual(result['action_taken'], 'already_denied')
        upd.assert_not_called()

    def test_batch_mixed_states(self):
        from keepercommander.nested_share_folder.folder_api import manage_folder_access_batch_v3
        inh, den, direct = (utils.generate_uid() for _ in range(3))
        index = {
            (self.child_uid, inh): [{'accessor_uid': inh, 'access_type': 'AT_USER',
                                     'role': 'VIEWER', 'inherited': True}],
            (self.child_uid, den): [{'accessor_uid': den, 'access_type': 'AT_USER',
                                     'role': 'VIEWER', 'inherited': True,
                                     'denied_access': True}],
            (self.child_uid, direct): [{'accessor_uid': direct, 'access_type': 'AT_USER',
                                        'role': 'VIEWER', 'inherited': False}],
        }
        with patch(_FA + 'resolve_folder_identifier', return_value=self.child_uid), \
                patch(_FA + 'resolve_user_uid_bytes',
                      side_effect=lambda p, u: utils.base64_url_decode(u)), \
                patch(_FA + '_batch_accessor_index', return_value=index), \
                patch(_FA + '_encrypted_folder_key_for', return_value=self.fake_key), \
                patch(_FA + 'folder_access_update_v3',
                      return_value=_access_response()) as upd:
            results = manage_folder_access_batch_v3(
                self.params,
                access_grants=[{'folder_uid': self.child_uid, 'user_uid': den,
                                'role': 'viewer'}],
                access_updates=[{'folder_uid': self.child_uid, 'user_uid': inh,
                                 'role': 'content-manager'},
                                {'folder_uid': self.child_uid, 'user_uid': direct,
                                 'role': 'content-manager'}])
        self.assertTrue(all(r['success'] for r in results))
        self.assertEqual(upd.call_count, 2)
        pre, main = upd.call_args_list
        self.assertEqual(len(pre.kwargs['folder_access_removes']), 1)
        adds = main.kwargs['folder_access_adds']
        self.assertEqual({utils.base64_url_encode(a.accessTypeUid) for a in adds}, {inh, den})
        self.assertTrue(all(a.HasField('folderKey') for a in adds))
        upd_rows = main.kwargs['folder_access_updates']
        self.assertEqual([utils.base64_url_encode(a.accessTypeUid) for a in upd_rows], [direct])
        self.assertFalse(upd_rows[0].HasField('folderKey'))


class TestPlanFolderAccessChange(TestCase):

    def test_state_from_accessors(self):
        from keepercommander.nested_share_folder.sync import folder_access_state_from_accessors as f
        self.assertEqual(f([]), 'none')
        self.assertEqual(f([{'inherited': True}]), 'inherited')
        self.assertEqual(f([{'inherited': True}, {'inherited': False}]), 'direct')
        self.assertEqual(f([{'inherited': False}, {'denied_access': True}]), 'denied')

    def test_transitions(self):
        from keepercommander.nested_share_folder.sync import plan_folder_access_change as plan
        p = _make_params()
        reqs = lambda st, act: [s['request'] for s in plan(p, 'f', 'a', act, state=st)]
        self.assertEqual(reqs('inherited', 'grant'), ['folderAccessAdds'])
        self.assertEqual(reqs('none', 'grant'), ['folderAccessAdds'])
        self.assertEqual(reqs('denied', 'grant'), ['folderAccessRemoves', 'folderAccessAdds'])
        self.assertEqual(reqs('direct', 'grant'), ['folderAccessUpdates'])
        self.assertEqual(reqs('inherited', 'deny'), ['folderAccessUpdates'])
        self.assertEqual(reqs('denied', 'remove'), [])
        self.assertEqual(reqs('direct', 'remove'), ['folderAccessRemoves'])
        self.assertTrue(plan(p, 'f', 'a', 'grant', state='inherited')[0]['include_folder_key'])
        self.assertFalse(plan(p, 'f', 'a', 'grant', state='direct')[0]['include_folder_key'])
        deny = plan(p, 'f', 'a', 'deny', state='inherited')[0]
        self.assertTrue(deny['denied_access'])
        self.assertFalse(deny['include_folder_key'])
        with self.assertRaises(ValueError):
            plan(p, 'f', 'a', 'remove', state='inherited')
        with self.assertRaises(ValueError):
            plan(p, 'f', 'a', 'deny', state='direct')
