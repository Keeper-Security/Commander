import csv
import datetime
import io
import json
from contextlib import contextmanager
from unittest import TestCase, mock

from data_vault import get_synced_params, VaultEnvironment
from keepercommander.commands import register
from keepercommander.error import CommandError
from keepercommander.params import PublicKeys
from keepercommander.proto import APIRequest_pb2, folder_pb2, record_pb2
from keepercommander import utils
from keepercommander.subfolder import NestedShareFolderNode

vault_env = VaultEnvironment()


class TestRegister(TestCase):
    expected_commands = []

    def setUp(self):
        self.communicate_mock = mock.patch('keepercommander.api.run_command').start()
        self.communicate_mock.side_effect = TestRegister.communicate_success
        self.communicate_mock = mock.patch('keepercommander.api.communicate_rest').start()
        self.communicate_mock.side_effect = TestRegister.communicate_rest_success
        TestRegister.expected_commands.clear()

    def tearDown(self):
        mock.patch.stopall()

    def test_share_record(self):
        params = get_synced_params()

        record_uid = next(iter([x['record_uid'] for x in params.meta_data_cache.values() if x['can_share']]))
        cmd = register.ShareRecordCommand()

        def not_shared(params, record_uids, is_share_admin):
            pass
        self.record_share_mock = mock.patch('keepercommander.api.get_record_shares').start()
        self.record_share_mock.side_effect = not_shared

        TestRegister.expected_commands.extend(['records_share_update'])
        cmd.execute(params, email=['user2@keepersecurity.com'], action='grant', can_share=False, can_edit=True, record=record_uid)
        self.assertEqual(len(TestRegister.expected_commands), 0)

        TestRegister.expected_commands.extend(['records_share_update'])
        cmd.execute(params, email=['user2@keepersecurity.com'], action='owner', can_share=False, can_edit=True, record=record_uid)
        self.assertEqual(len(TestRegister.expected_commands), 0)

        def shared(params, record_uids, is_share_admin):
            return [{
                'shares': {
                    'user_permissions': [
                        {
                            'username': params.user,
                            'owner': True,
                        },
                        {
                            'username': 'user2@keepersecurity.com',
                            'owner': False,
                            'shareable': False,
                            'editable': False
                        }
                    ]
                }
            }]
        self.record_share_mock.side_effect = shared

        TestRegister.expected_commands.extend(['records_share_update'])
        cmd.execute(params, email=['user2@keepersecurity.com'], action='revoke', record=record_uid)
        self.assertEqual(len(TestRegister.expected_commands), 0)

    def _shared_with_owner_side_effect(self, owner_username=None, extra_users=None):
        """Build a get_record_shares side_effect that marks *owner_username* as owner.

        Defaults to the session user. *extra_users* is an optional list of
        non-owner emails included in user_permissions.
        """
        extras = list(extra_users or [])

        def shared_with_owner(params_, record_uids, is_share_admin):
            owner = owner_username if owner_username is not None else params_.user
            for uid in record_uids:
                if uid not in params_.record_cache:
                    continue
                perms = [{'username': owner, 'owner': True}]
                for email in extras:
                    perms.append({
                        'username': email, 'owner': False,
                        'shareable': False, 'editable': False,
                    })
                params_.record_cache[uid]['shares'] = {'user_permissions': perms}

        return shared_with_owner

    def test_share_record_rejects_grant_to_owner(self):
        """Granting share permissions to the record owner must fail client-side."""
        params = get_synced_params()
        record_uid = next(iter([x['record_uid'] for x in params.meta_data_cache.values() if x['can_share']]))
        cmd = register.ShareRecordCommand()

        self.record_share_mock = mock.patch('keepercommander.api.get_record_shares').start()
        self.record_share_mock.side_effect = self._shared_with_owner_side_effect(
            extra_users=['user2@keepersecurity.com'])

        with self.assertRaises(CommandError) as ctx:
            cmd.prep_request(params, dict(
                email=[params.user],
                action='grant',
                record=record_uid,
            ))
        self.assertIn('is the owner', str(ctx.exception))
        self.assertIn('already has full access', str(ctx.exception))

    def test_share_record_rejects_owner_transfer_to_self(self):
        """Ownership transfer to the current owner is a no-op and must be rejected."""
        params = get_synced_params()
        record_uid = next(iter([x['record_uid'] for x in params.meta_data_cache.values() if x['can_share']]))
        cmd = register.ShareRecordCommand()

        self.record_share_mock = mock.patch('keepercommander.api.get_record_shares').start()
        self.record_share_mock.side_effect = self._shared_with_owner_side_effect()

        with self.assertRaises(CommandError) as ctx:
            cmd.prep_request(params, dict(
                email=[params.user],
                action='owner',
                record=record_uid,
            ))
        self.assertIn('already owns', str(ctx.exception))

    @contextmanager
    def _make_record_rotation_eligible(self, params, target_uid):
        """Present the record as a pamUser with rotation configured (ROE-eligible)."""
        from keepercommander import vault
        params.record_rotation_cache[target_uid] = {'record_uid': target_uid, 'revision': 1}
        real_load = vault.KeeperRecord.load

        def fake_load(p, uid, *args, **kwargs):
            loaded = real_load(p, uid, *args, **kwargs)
            if uid == target_uid and loaded is not None:
                loaded.get_record_type = lambda: 'pamUser'
            return loaded

        with mock.patch.object(vault.KeeperRecord, 'load', side_effect=fake_load):
            yield

    def _capture_shared_record_requests(self):
        """Patch the response-builder so we can assert on outbound SharedRecord protos."""
        captured = []

        def capture(rq):
            status = record_pb2.SharedRecordStatus()
            status.recordUid = rq.recordUid
            status.status = 'success'
            status.username = rq.toUsername
            captured.append(rq)
            return status

        original = TestRegister.record_share_rq_rs
        TestRegister.record_share_rq_rs = staticmethod(capture)
        return captured, original

    @staticmethod
    def _existing_share_response(target_email, *, editable=False, shareable=False):
        def _impl(params, record_uids, *_args, **_kw):
            return [{
                'record_uid': next(iter(record_uids)),
                'shares': {
                    'user_permissions': [
                        {'username': params.user, 'owner': True},
                        {'username': target_email, 'owner': False,
                         'shareable': shareable, 'editable': editable},
                    ]
                }
            }]
        return _impl

    def test_share_record_rotate_on_expiration_sets_flag(self):
        params = get_synced_params()
        record_uid = next(iter([x['record_uid'] for x in params.meta_data_cache.values() if x['can_share']]))

        captured, original = self._capture_shared_record_requests()
        try:
            mock.patch('keepercommander.api.get_record_shares',
                       side_effect=lambda *_args, **_kw: None).start()

            cmd = register.ShareRecordCommand()
            TestRegister.expected_commands.extend(['records_share_update'])
            with self._make_record_rotation_eligible(params, record_uid):
                cmd.execute(params,
                            email=['user2@keepersecurity.com'],
                            action='grant',
                            can_share=False,
                            can_edit=True,
                            record=record_uid,
                            expire_in='1d',
                            rotate_on_expiration=True)
            self.assertEqual(len(TestRegister.expected_commands), 0)
            target = next((r for r in captured if r.toUsername == 'user2@keepersecurity.com'), None)
            self.assertIsNotNone(target)
            self.assertTrue(target.rotateOnExpiration)
            self.assertGreater(target.expiration, 0)
            self.assertEqual(target.timerNotificationType, record_pb2.NOTIFY_OWNER)
        finally:
            TestRegister.record_share_rq_rs = original

    def test_share_record_rotate_on_expiration_sets_flag_on_existing_share(self):
        params = get_synced_params()
        record_uid = next(iter([x['record_uid'] for x in params.meta_data_cache.values() if x['can_share']]))

        captured, original = self._capture_shared_record_requests()
        try:
            mock.patch('keepercommander.api.get_record_shares',
                       side_effect=self._existing_share_response('user2@keepersecurity.com')).start()

            cmd = register.ShareRecordCommand()
            TestRegister.expected_commands.extend(['records_share_update'])
            with self._make_record_rotation_eligible(params, record_uid):
                cmd.execute(params,
                            email=['user2@keepersecurity.com'],
                            action='grant',
                            can_share=False,
                            can_edit=False,
                            record=record_uid,
                            expire_in='1d',
                            rotate_on_expiration=True)
            self.assertEqual(len(TestRegister.expected_commands), 0)
            target = next((r for r in captured if r.toUsername == 'user2@keepersecurity.com'), None)
            self.assertIsNotNone(target)
            self.assertTrue(target.rotateOnExpiration,
                            'rotateOnExpiration must travel on update path, not just add path')
            self.assertGreater(target.expiration, 0)
            self.assertEqual(target.timerNotificationType, record_pb2.NOTIFY_OWNER)
        finally:
            TestRegister.record_share_rq_rs = original

    def test_share_record_update_expiration_without_roe(self):
        """Existing share must accept --expire-in updates, matching Vault UX."""
        params = get_synced_params()
        record_uid = next(iter([x['record_uid'] for x in params.meta_data_cache.values() if x['can_share']]))

        captured, original = self._capture_shared_record_requests()
        try:
            mock.patch('keepercommander.api.get_record_shares',
                       side_effect=self._existing_share_response('user2@keepersecurity.com', editable=True)).start()

            cmd = register.ShareRecordCommand()
            TestRegister.expected_commands.extend(['records_share_update'])
            cmd.execute(params,
                        email=['user2@keepersecurity.com'],
                        action='grant',
                        can_share=False,
                        can_edit=False,
                        record=record_uid,
                        expire_in='1d')
            target = next((r for r in captured if r.toUsername == 'user2@keepersecurity.com'), None)
            self.assertIsNotNone(target)
            self.assertGreater(target.expiration, 0)
            self.assertEqual(target.timerNotificationType, record_pb2.NOTIFY_OWNER)
            self.assertFalse(target.rotateOnExpiration)
        finally:
            TestRegister.record_share_rq_rs = original

    def test_get_share_expiration_rejects_sub_minute(self):
        with self.assertRaises(CommandError) as ctx:
            register.get_share_expiration(None, '0mi', cmd_name='share-record')
        self.assertIn('at least 1 minute', str(ctx.exception))
        with self.assertRaises(CommandError):
            register.get_share_expiration('2020-01-01T00:00:00', None, cmd_name='share-record')

    def test_share_record_update_clears_expiration_with_never(self):
        """--expire-at never on an existing share must clear the timer (expiration = -1)."""
        params = get_synced_params()
        record_uid = next(iter([x['record_uid'] for x in params.meta_data_cache.values() if x['can_share']]))

        captured, original = self._capture_shared_record_requests()
        try:
            mock.patch('keepercommander.api.get_record_shares',
                       side_effect=self._existing_share_response('user2@keepersecurity.com', editable=True)).start()

            cmd = register.ShareRecordCommand()
            TestRegister.expected_commands.extend(['records_share_update'])
            cmd.execute(params,
                        email=['user2@keepersecurity.com'],
                        action='grant',
                        can_share=False,
                        can_edit=False,
                        record=record_uid,
                        expire_at='never')
            target = next((r for r in captured if r.toUsername == 'user2@keepersecurity.com'), None)
            self.assertIsNotNone(target)
            self.assertEqual(target.expiration, -1)
            self.assertFalse(target.rotateOnExpiration)
        finally:
            TestRegister.record_share_rq_rs = original

    def test_share_record_rotate_on_expiration_requires_expiration(self):
        params = get_synced_params()
        record_uid = next(iter([x['record_uid'] for x in params.meta_data_cache.values() if x['can_share']]))

        cmd = register.ShareRecordCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.prep_request(params, dict(
                email=['user2@keepersecurity.com'],
                action='grant',
                can_share=False,
                can_edit=False,
                record=record_uid,
                rotate_on_expiration=True,
            ))
        self.assertIn('--rotate-on-expiration', str(ctx.exception))

    def test_share_record_rotate_on_expiration_rejects_never(self):
        params = get_synced_params()
        record_uid = next(iter([x['record_uid'] for x in params.meta_data_cache.values() if x['can_share']]))

        cmd = register.ShareRecordCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.prep_request(params, dict(
                email=['user2@keepersecurity.com'],
                action='grant',
                record=record_uid,
                expire_at='never',
                rotate_on_expiration=True,
            ))
        self.assertIn('--rotate-on-expiration', str(ctx.exception))

    def test_share_record_rotate_on_expiration_rejects_non_pam_user(self):
        params = get_synced_params()
        record_uid = next(iter([x['record_uid'] for x in params.meta_data_cache.values() if x['can_share']]))
        # Intentionally do NOT mark as pamUser; keep the fixture's default type.
        cmd = register.ShareRecordCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.prep_request(params, dict(
                email=['user2@keepersecurity.com'],
                action='grant',
                record=record_uid,
                expire_in='1d',
                rotate_on_expiration=True,
            ))
        self.assertIn('pamUser', str(ctx.exception))

    def test_share_record_rotate_on_expiration_rejects_non_grant_action(self):
        params = get_synced_params()
        record_uid = next(iter([x['record_uid'] for x in params.meta_data_cache.values() if x['can_share']]))

        cmd = register.ShareRecordCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.prep_request(params, dict(
                email=['user2@keepersecurity.com'],
                action='revoke',
                record=record_uid,
                expire_in='1d',
                rotate_on_expiration=True,
            ))
        self.assertIn('--rotate-on-expiration', str(ctx.exception))

    def test_share_folder(self):
        params = get_synced_params()
        shared_folder_uid = next(iter([x['shared_folder_uid'] for x in params.shared_folder_cache.values()]))
        cmd = register.ShareFolderCommand()

        TestRegister.expected_commands.extend(['shared_folder_update_v3'])
        cmd.execute(params, action='grant', user=['user2@keepersecurity.com'], manage_records=True, manage_users=False, folder=shared_folder_uid)
        self.assertEqual(len(TestRegister.expected_commands), 0)

        TestRegister.expected_commands.extend(['shared_folder_update_v3'])
        cmd.execute(params, action='remove', user=['user2@keepersecurity.com'], folder=shared_folder_uid)
        self.assertEqual(len(TestRegister.expected_commands), 0)

    def test_share_folder_rejects_grant_to_owner(self):
        """Granting folder permissions to the folder owner must fail client-side."""
        params = get_synced_params()
        shared_folder_uid = next(iter(params.shared_folder_cache.keys()))
        owner = params.user
        curr_sf = dict(params.shared_folder_cache[shared_folder_uid])
        curr_sf['owner_username'] = owner
        curr_sf['users'] = [
            {'username': owner, 'manage_records': True, 'manage_users': True},
            {'username': 'user2@keepersecurity.com', 'manage_records': True, 'manage_users': True},
        ]

        with self.assertRaises(CommandError) as ctx:
            register.ShareFolderCommand.prepare_request(
                params,
                kwargs={'action': 'grant', 'manage_records': 'on', 'manage_users': 'off'},
                curr_sf=curr_sf,
                users=[owner],
                teams=[],
                rec_uids=[],
            )
        self.assertIn('is the owner', str(ctx.exception))
        self.assertIn('shared folder', str(ctx.exception))

    def test_share_folder_prepare_request_sets_rotate_on_expiration(self):
        """Folder-wide expiration/ROE applies to user/team protos, not record protos."""
        params = get_synced_params()
        shared_folder_uid = next(iter(params.shared_folder_cache.keys()))
        team_uid = utils.base64_url_encode(b'a' * 16)

        curr_sf = dict(params.shared_folder_cache[shared_folder_uid])
        curr_sf.setdefault('users', [])
        curr_sf['teams'] = [{'team_uid': team_uid, 'manage_records': True, 'manage_users': True}]
        curr_sf.setdefault('records', [])

        future_ts = int(datetime.datetime.now().timestamp()) + 86_400

        params.key_cache['user2@keepersecurity.com'] = mock.MagicMock(
            rsa=utils.base64_url_decode(vault_env.encoded_public_key), ec=None)

        rq = register.ShareFolderCommand.prepare_request(
            params,
            kwargs={'action': 'grant'},
            curr_sf=curr_sf,
            users=['user2@keepersecurity.com'],
            teams=[team_uid],
            rec_uids=[],
            share_expiration=future_ts,
            rotate_on_expiration=True,
        )

        user_msgs = list(rq.sharedFolderAddUser) + list(rq.sharedFolderUpdateUser)
        team_msgs = list(rq.sharedFolderAddTeam) + list(rq.sharedFolderUpdateTeam)
        record_msgs = list(rq.sharedFolderAddRecord) + list(rq.sharedFolderUpdateRecord)

        for msgs, label in [(user_msgs, 'user'), (team_msgs, 'team')]:
            self.assertTrue(msgs, f'expected at least one {label} proto on the wire')
            for m in msgs:
                self.assertTrue(m.rotateOnExpiration,
                                f'rotateOnExpiration must be set on every {label} proto')
                self.assertGreater(m.expiration, 0)
                self.assertEqual(m.timerNotificationType, record_pb2.NOTIFY_OWNER)

        self.assertFalse(record_msgs, 'record protos must not carry folder-wide expiration')

    def test_share_folder_prepare_request_expire_in_applies_to_folder_user_only(self):
        """With -r and --expire-in, only folder user gets a timer; record protos are permissions-only."""
        params = get_synced_params()
        shared_folder_uid = next(iter(params.shared_folder_cache.keys()))
        record_uid = next(iter(params.shared_folder_cache[shared_folder_uid]['records']))['record_uid']

        curr_sf = dict(params.shared_folder_cache[shared_folder_uid])
        curr_sf.setdefault('users', [])
        future_ts = int(datetime.datetime.now().timestamp()) + 86_400

        params.key_cache['user2@keepersecurity.com'] = mock.MagicMock(
            rsa=utils.base64_url_decode(vault_env.encoded_public_key), ec=None)

        rq = register.ShareFolderCommand.prepare_request(
            params,
            kwargs={'action': 'grant', 'can_edit': 'on', 'can_share': 'on'},
            curr_sf=curr_sf,
            users=['user2@keepersecurity.com'],
            teams=[],
            rec_uids=[record_uid],
            share_expiration=future_ts,
            rotate_on_expiration=True,
        )

        user_msgs = list(rq.sharedFolderAddUser) + list(rq.sharedFolderUpdateUser)
        record_msgs = list(rq.sharedFolderAddRecord) + list(rq.sharedFolderUpdateRecord)

        self.assertTrue(user_msgs, 'expected folder user share with expiration')
        for m in user_msgs:
            self.assertGreater(m.expiration, 0)
            self.assertTrue(m.rotateOnExpiration)
            self.assertEqual(m.timerNotificationType, record_pb2.NOTIFY_OWNER)

        self.assertTrue(record_msgs, 'expected record permission update')
        for m in record_msgs:
            self.assertEqual(m.expiration, 0)
            self.assertFalse(m.rotateOnExpiration)

    def test_share_folder_remove_with_record_permissions_combined(self):
        """-a remove affects -e only; -r/-d/-s update record permissions in the same request."""
        params = get_synced_params()
        shared_folder_uid = next(iter(params.shared_folder_cache.keys()))
        record_uid = next(iter(params.shared_folder_cache[shared_folder_uid]['records']))['record_uid']

        curr_sf = dict(params.shared_folder_cache[shared_folder_uid])
        curr_sf['users'] = [{
            'username': 'user2@keepersecurity.com',
            'manage_records': True,
            'manage_users': True,
        }]
        curr_sf['records'] = [{'record_uid': record_uid, 'can_edit': True, 'can_share': True}]

        rq = register.ShareFolderCommand.prepare_request(
            params,
            kwargs={'action': 'remove', 'can_edit': 'off'},
            curr_sf=curr_sf,
            users=['user2@keepersecurity.com'],
            teams=[],
            rec_uids=[record_uid],
        )

        self.assertEqual(list(rq.sharedFolderRemoveUser), ['user2@keepersecurity.com'])
        self.assertTrue(list(rq.sharedFolderUpdateRecord))
        self.assertFalse(list(rq.sharedFolderRemoveRecord))
        self.assertFalse(list(rq.sharedFolderAddRecord))

    def test_share_folder_remove_rejects_record_permissions_without_record_target(self):
        params = get_synced_params()
        shared_folder_uid = next(iter(params.shared_folder_cache.keys()))
        cmd = register.ShareFolderCommand()

        with self.assertRaises(CommandError) as ctx:
            cmd.execute(
                params,
                action='remove',
                user=['user2@keepersecurity.com'],
                folder=shared_folder_uid,
                can_edit='on',
                force=True,
            )
        self.assertIn('-d and -s require a record target', str(ctx.exception))

    def test_share_folder_grant_rejects_record_permissions_without_record_target(self):
        params = get_synced_params()
        shared_folder_uid = next(iter(params.shared_folder_cache.keys()))
        cmd = register.ShareFolderCommand()

        with self.assertRaises(CommandError) as ctx:
            cmd.execute(
                params,
                action='grant',
                folder=shared_folder_uid,
                can_edit='on',
                force=True,
            )
        self.assertIn('-d and -s require a record target', str(ctx.exception))

    def test_share_folder_rejects_record_not_in_folder(self):
        params = get_synced_params()
        shared_folder_uid = next(iter(params.shared_folder_cache.keys()))
        folder_record_uids = {x['record_uid'] for x in params.shared_folder_cache[shared_folder_uid]['records']}
        foreign_record_uid = next(
            uid for uid in params.record_cache if uid not in folder_record_uids)
        cmd = register.ShareFolderCommand()

        with self.assertRaises(CommandError) as ctx:
            cmd.execute(
                params,
                action='grant',
                folder=shared_folder_uid,
                record=[foreign_record_uid],
                can_edit='on',
                force=True,
            )
        self.assertIn('not in shared folder', str(ctx.exception))

    def test_share_folder_prepare_request_remove_user_only(self):
        """Remove with -e revokes folder access only; no record protos are sent."""
        params = get_synced_params()
        shared_folder_uid = next(iter(params.shared_folder_cache.keys()))
        record_uid = next(iter(params.shared_folder_cache[shared_folder_uid]['records']))['record_uid']

        curr_sf = dict(params.shared_folder_cache[shared_folder_uid])
        curr_sf['users'] = [{
            'username': 'user2@keepersecurity.com',
            'manage_records': True,
            'manage_users': True,
        }]

        rq = register.ShareFolderCommand.prepare_request(
            params,
            kwargs={'action': 'remove'},
            curr_sf=curr_sf,
            users=['user2@keepersecurity.com'],
            teams=[],
            rec_uids=[],
        )

        self.assertTrue(list(rq.sharedFolderRemoveUser))
        self.assertFalse(list(rq.sharedFolderRemoveRecord))
        self.assertFalse(list(rq.sharedFolderUpdateRecord))
        self.assertFalse(list(rq.sharedFolderAddRecord))

    def test_share_folder_owner_self_remove_blocked_without_backup_manager(self):
        params = get_synced_params()
        shared_folder_uid = next(iter(params.shared_folder_cache.keys()))
        params.shared_folder_cache[shared_folder_uid]['owner_account_uid'] = utils.base64_url_encode(
            params.account_uid_bytes)
        params.shared_folder_cache[shared_folder_uid]['users'] = [{
            'username': params.user,
            'manage_records': True,
            'manage_users': True,
        }]
        params.shared_folder_cache[shared_folder_uid]['teams'] = []
        cmd = register.ShareFolderCommand()

        with self.assertRaises(CommandError) as ctx:
            cmd.execute(
                params,
                action='remove',
                user=[params.user],
                folder=shared_folder_uid,
                force=True,
            )
        self.assertIn('no other participant has', str(ctx.exception))

    def test_share_folder_participant_self_remove_prompt_declined(self):
        params = get_synced_params()
        shared_folder_uid = next(iter(params.shared_folder_cache.keys()))
        params.shared_folder_cache[shared_folder_uid]['owner_account_uid'] = utils.generate_uid()
        params.shared_folder_cache[shared_folder_uid]['users'] = [
            {'username': params.user, 'manage_records': False, 'manage_users': False},
            {'username': 'user2@keepersecurity.com', 'manage_records': True, 'manage_users': True},
        ]
        params.shared_folder_cache[shared_folder_uid]['teams'] = []
        cmd = register.ShareFolderCommand()

        with mock.patch('keepercommander.commands.register.user_choice', return_value='n'):
            with self.assertRaises(CommandError) as ctx:
                cmd.execute(
                    params,
                    action='remove',
                    user=[params.user],
                    folder=shared_folder_uid,
                )
        self.assertIn('Operation cancelled', str(ctx.exception))

    def test_share_folder_participant_self_remove_prompt_accepted(self):
        params = get_synced_params()
        shared_folder_uid = next(iter(params.shared_folder_cache.keys()))
        params.shared_folder_cache[shared_folder_uid]['owner_account_uid'] = utils.generate_uid()
        params.shared_folder_cache[shared_folder_uid]['users'] = [
            {'username': params.user, 'manage_records': False, 'manage_users': False},
            {'username': 'user2@keepersecurity.com', 'manage_records': True, 'manage_users': True},
        ]
        params.shared_folder_cache[shared_folder_uid]['teams'] = []
        cmd = register.ShareFolderCommand()
        TestRegister.expected_commands.extend(['shared_folder_update_v3'])

        with mock.patch('keepercommander.commands.register.user_choice', return_value='y'):
            cmd.execute(
                params,
                action='remove',
                user=[params.user],
                folder=shared_folder_uid,
            )
        self.assertEqual(len(TestRegister.expected_commands), 0)

    def test_share_folder_prepare_request_skips_redundant_user_update_for_record_only(self):
        """When sharing another record without expiration, skip redundant folder user update."""
        params = get_synced_params()
        shared_folder_uid = next(iter(params.shared_folder_cache.keys()))
        record_uid = next(iter(params.shared_folder_cache[shared_folder_uid]['records']))['record_uid']

        curr_sf = dict(params.shared_folder_cache[shared_folder_uid])
        curr_sf['users'] = [{
            'username': 'user2@keepersecurity.com',
            'manage_records': True,
            'manage_users': True,
        }]

        rq = register.ShareFolderCommand.prepare_request(
            params,
            kwargs={'action': 'grant', 'can_edit': 'on', 'can_share': 'on'},
            curr_sf=curr_sf,
            users=['user2@keepersecurity.com'],
            teams=[],
            rec_uids=[record_uid],
            share_expiration=None,
        )

        self.assertFalse(list(rq.sharedFolderUpdateUser))
        self.assertTrue(list(rq.sharedFolderUpdateRecord))
        self.assertFalse(list(rq.sharedFolderAddRecord))

    def test_share_folder_prepare_request_updates_user_when_explicit_perms_with_record(self):
        """-p/-o with -r must always update folder user permissions."""
        params = get_synced_params()
        shared_folder_uid = next(iter(params.shared_folder_cache.keys()))
        record_uid = next(iter(params.shared_folder_cache[shared_folder_uid]['records']))['record_uid']

        curr_sf = dict(params.shared_folder_cache[shared_folder_uid])
        curr_sf['users'] = [{
            'username': 'user2@keepersecurity.com',
            'manage_records': True,
            'manage_users': True,
        }]

        rq = register.ShareFolderCommand.prepare_request(
            params,
            kwargs={'action': 'grant', 'manage_records': 'on', 'manage_users': 'on',
                    'can_edit': 'on', 'can_share': 'on'},
            curr_sf=curr_sf,
            users=['user2@keepersecurity.com'],
            teams=[],
            rec_uids=[record_uid],
            share_expiration=None,
        )

        user_msgs = list(rq.sharedFolderUpdateUser)
        self.assertTrue(user_msgs, 'explicit -p/-o must update folder user even with -r')
        self.assertEqual(user_msgs[0].manageRecords, folder_pb2.BOOLEAN_TRUE)
        self.assertEqual(user_msgs[0].manageUsers, folder_pb2.BOOLEAN_TRUE)

    def test_share_folder_prepare_request_case_insensitive_user_lookup(self):
        params = get_synced_params()
        shared_folder_uid = next(iter(params.shared_folder_cache.keys()))
        curr_sf = dict(params.shared_folder_cache[shared_folder_uid])
        curr_sf['users'] = [{
            'username': 'User2@KeeperSecurity.com',
            'manage_records': False,
            'manage_users': False,
        }]

        rq = register.ShareFolderCommand.prepare_request(
            params,
            kwargs={'action': 'grant', 'manage_records': 'on', 'manage_users': 'on'},
            curr_sf=curr_sf,
            users=['user2@keepersecurity.com'],
            teams=[],
            rec_uids=[],
        )

        user_msgs = list(rq.sharedFolderUpdateUser)
        self.assertEqual(len(user_msgs), 1)
        self.assertEqual(user_msgs[0].username, 'User2@KeeperSecurity.com')

    def test_share_folder_prepare_request_updates_user_when_folder_wide_expiration(self):
        """Folder-wide --expire-in (no -r) sets expiration on the folder user share."""
        params = get_synced_params()
        shared_folder_uid = next(iter(params.shared_folder_cache.keys()))
        future_ts = int(datetime.datetime.now().timestamp()) + 86_400

        curr_sf = dict(params.shared_folder_cache[shared_folder_uid])
        curr_sf['users'] = [{
            'username': 'user2@keepersecurity.com',
            'manage_records': True,
            'manage_users': True,
        }]

        rq = register.ShareFolderCommand.prepare_request(
            params,
            kwargs={'action': 'grant', 'manage_records': 'on', 'manage_users': 'on'},
            curr_sf=curr_sf,
            users=['user2@keepersecurity.com'],
            teams=[],
            rec_uids=[],
            share_expiration=future_ts,
        )

        user_msgs = list(rq.sharedFolderUpdateUser)
        self.assertTrue(user_msgs)
        self.assertGreater(user_msgs[0].expiration, 0)

    def test_share_folder_rotate_on_expiration_rejects_folder_without_pam_user(self):
        params = get_synced_params()
        shared_folder_uid = next(iter(params.shared_folder_cache.keys()))
        cmd = register.ShareFolderCommand()
        with self.assertRaises(CommandError) as ctx:
            cmd.execute(params, action='grant', user=['user2@keepersecurity.com'],
                        folder=shared_folder_uid, expire_in='1d', rotate_on_expiration=True)
        self.assertIn('pamUser', str(ctx.exception))

    def test_share_folder_expiration_does_not_force_sync_down(self):
        """--expire-in/--expire-at must not trigger a full sync-down before granting."""
        params = get_synced_params()
        shared_folder_uid = next(iter(params.shared_folder_cache.keys()))
        cmd = register.ShareFolderCommand()

        TestRegister.expected_commands.extend(['shared_folder_update_v3'])
        with mock.patch('keepercommander.commands.register.SyncDownCommand.execute') as sync_mock:
            cmd.execute(params, action='grant', user=['user2@keepersecurity.com'],
                        folder=shared_folder_uid, expire_in='1d')
        sync_mock.assert_not_called()
        self.assertEqual(len(TestRegister.expected_commands), 0)

    # --- stale member ("doesnt_exist") retry as add ---------------------------------------------

    STALE_USER = 'user2@keepersecurity.com'

    def _stale_folder_params(self, expiration_ms=0):
        """Params whose cached shared folder still lists STALE_USER (as if its share expired on the server)."""
        params = get_synced_params()
        shared_folder_uid = next(iter(params.shared_folder_cache.keys()))
        shared_folder = params.shared_folder_cache[shared_folder_uid]
        shared_folder['users'] = list(shared_folder['users']) + [
            {'username': self.STALE_USER, 'manage_records': False, 'manage_users': False,
             'expiration': expiration_ms}]
        return params, shared_folder_uid

    def _mock_folder_update(self, add_status='success', echo_folder_uid=True):
        """communicate_rest mock: every update of a user/team is answered 'doesnt_exist'; adds get add_status."""
        sent = []

        def communicate(params, request, endpoint, **kwargs):
            _, _, command = endpoint.rpartition('/')
            if command != 'shared_folder_update_v3':
                return TestRegister.communicate_rest_success(params, request, endpoint, **kwargs)
            rs = kwargs['rs_type']()
            for rq in request.sharedFoldersUpdateV3:
                sent.append(rq)
                item = rs.sharedFoldersUpdateV3Response.add()
                if echo_folder_uid:
                    item.sharedFolderUid = rq.sharedFolderUid
                item.revision = 100 + len(sent)
                for u in rq.sharedFolderUpdateUser:
                    st = item.sharedFolderUpdateUserStatus.add()
                    st.username = u.username
                    st.status = 'doesnt_exist'
                for t in rq.sharedFolderUpdateTeam:
                    st = item.sharedFolderUpdateTeamStatus.add()
                    st.teamUid = t.teamUid
                    st.status = 'doesnt_exist'
                for u in rq.sharedFolderAddUser:
                    st = item.sharedFolderAddUserStatus.add()
                    st.username = u.username
                    st.status = add_status
                for t in rq.sharedFolderAddTeam:
                    st = item.sharedFolderAddTeamStatus.add()
                    st.teamUid = t.teamUid
                    st.status = add_status
            return rs

        self.communicate_mock.side_effect = communicate
        return sent

    def test_share_folder_stale_user_is_retried_as_add_without_sync_down(self):
        """An update answered with 'doesnt_exist' is re-sent once as sharedFolderAddUser, with no sync-down."""
        for expiration_ms, expected_msg in (
                (1, 'had expired and has been re-added'),
                (0, 'was no longer on the shared folder (expired or removed) and has been re-added')):
            with self.subTest(expiration_ms=expiration_ms):
                params, shared_folder_uid = self._stale_folder_params(expiration_ms)
                sent = self._mock_folder_update()

                with mock.patch('keepercommander.commands.register.SyncDownCommand.execute') as sync_mock, \
                        mock.patch('keepercommander.api.sync_down') as api_sync_mock, \
                        self.assertLogs(level='INFO') as logs:
                    register.ShareFolderCommand().execute(
                        params, action='grant', user=[self.STALE_USER], folder=shared_folder_uid, expire_in='1d')
                sync_mock.assert_not_called()
                api_sync_mock.assert_not_called()

                self.assertEqual(len(sent), 2)
                first, retry = sent
                self.assertEqual([x.username for x in first.sharedFolderUpdateUser], [self.STALE_USER])
                self.assertEqual(len(first.sharedFolderAddUser), 0)

                self.assertEqual(len(retry.sharedFolderUpdateUser), 0)
                self.assertEqual([x.username for x in retry.sharedFolderAddUser], [self.STALE_USER])
                added = retry.sharedFolderAddUser[0]
                self.assertTrue(added.typedSharedFolderKey.encryptedKey)
                self.assertGreater(added.expiration, 0)
                # server-side revision from the first response replaces the stale cached one
                self.assertEqual(retry.revision, 101)
                self.assertFalse(retry.forceUpdate)

                # evicted from the local cache; the doesnt_exist update is not reported as a failure
                cached_users = [x['username'] for x in params.shared_folder_cache[shared_folder_uid]['users']]
                self.assertNotIn(self.STALE_USER, cached_users)
                output = '\n'.join(logs.output)
                self.assertIn(expected_msg, output)
                self.assertNotIn('failed', output)
                self.assertNotIn('no longer exists', output)

    def test_share_folder_stale_user_retried_when_response_omits_folder_uid(self):
        """The folder is taken from the request when the response carries no sharedFolderUid."""
        params, shared_folder_uid = self._stale_folder_params(1)
        sent = self._mock_folder_update(echo_folder_uid=False)

        register.ShareFolderCommand().execute(
            params, action='grant', user=[self.STALE_USER], folder=shared_folder_uid)

        self.assertEqual(len(sent), 2)
        self.assertEqual([x.username for x in sent[1].sharedFolderAddUser], [self.STALE_USER])

    def test_share_folder_stale_retry_failure_is_reported_and_not_retried_again(self):
        params, shared_folder_uid = self._stale_folder_params(1)
        sent = self._mock_folder_update(add_status='access_denied')

        with self.assertLogs(level='WARNING') as logs:
            register.ShareFolderCommand().execute(
                params, action='grant', user=[self.STALE_USER], folder=shared_folder_uid)

        self.assertEqual(len(sent), 2)    # original + a single retry
        self.assertIn('had expired and could not be re-added: access_denied', '\n'.join(logs.output))

    def test_share_folder_stale_member_without_rebuilder_is_reported_not_retried(self):
        params, shared_folder_uid = self._stale_folder_params(1)
        sent = self._mock_folder_update()
        curr_sf = params.shared_folder_cache[shared_folder_uid]
        rq = register.ShareFolderCommand.prepare_request(
            params, {'action': 'grant'}, curr_sf.copy(), {self.STALE_USER}, set(), [])

        with self.assertLogs(level='WARNING') as logs:
            register.ShareFolderCommand.send_requests(params, [[rq]])

        self.assertEqual(len(sent), 1)
        self.assertIn('has expired and could not be renewed automatically', '\n'.join(logs.output))
        # nothing was rebuilt, so the cache is left untouched
        self.assertIn(self.STALE_USER, [x['username'] for x in curr_sf['users']])

    def test_share_folder_stale_team_is_retried_as_add(self):
        params = get_synced_params()
        shared_folder_uid = next(iter(params.shared_folder_cache.keys()))
        curr_sf = params.shared_folder_cache[shared_folder_uid]
        team_uid = curr_sf['teams'][0]['team_uid']
        params.key_cache[team_uid] = PublicKeys(aes=utils.generate_aes_key(), rsa=b'', ec=b'')
        sent = self._mock_folder_update()

        cmd = register.ShareFolderCommand()
        kwargs = {'action': 'grant'}
        rq = cmd.prepare_request(params, kwargs, curr_sf.copy(), set(), {team_uid}, [])
        self.assertEqual(len(rq.sharedFolderUpdateTeam), 1)

        def rebuild(sf_uid, users, teams):
            return cmd.prepare_request(params, kwargs, params.shared_folder_cache[sf_uid].copy(), users, teams, [])

        with self.assertLogs(level='INFO') as logs:
            cmd.send_requests(params, [[rq]], rebuild_request=rebuild)

        self.assertEqual(len(sent), 2)
        retry = sent[1]
        self.assertEqual([utils.base64_url_encode(x.teamUid) for x in retry.sharedFolderAddTeam], [team_uid])
        self.assertEqual(len(retry.sharedFolderUpdateTeam), 0)
        self.assertNotIn(team_uid, [x['team_uid'] for x in params.shared_folder_cache[shared_folder_uid]['teams']])
        self.assertIn('has been re-added', '\n'.join(logs.output))

    @staticmethod
    def _attach_nested_share_folder(params, record_uid, folder_name='Drive'):
        folder_uid = utils.generate_uid()
        folder_node = NestedShareFolderNode()
        folder_node.uid = folder_uid
        folder_node.name = folder_name
        folder_node.parent_uid = None
        params.folder_cache[folder_uid] = folder_node
        params.root_folder.subfolders.append(folder_uid)

        params.nested_share_folders[folder_uid] = {
            'folder_uid': folder_uid,
            'name': folder_name,
            'owner_username': params.user,
        }
        params.nested_share_folder_records[folder_uid] = {record_uid}
        params.nested_share_records[record_uid] = {
            'record_uid': record_uid,
            'shared': True,
        }
        params.subfolder_cache[folder_uid] = {
            'folder_uid': folder_uid,
            'type': 'user_folder',
            'name': folder_name,
            'source': 'nested_share_folder',
        }
        for record_uids in params.subfolder_record_cache.values():
            record_uids.discard(record_uid)
        params.subfolder_record_cache[folder_uid] = {record_uid}
        params.record_cache[record_uid]['shared'] = True
        params.record_cache[record_uid].pop('shares', None)
        return folder_uid

    def test_share_report_owner_supports_nested_share_records(self):
        params = get_synced_params()
        record_uid = next(uid for uid, rec in params.record_cache.items() if not rec.get('shared'))
        folder_uid = self._attach_nested_share_folder(params, record_uid)

        access_result = {
            'record_accesses': [
                {
                    'record_uid': record_uid,
                    'accessor_name': params.user,
                    'access_type': 'AT_USER',
                    'access_type_uid': utils.generate_uid(),
                    'owner': True,
                    'inherited': False,
                    'can_view': True,
                    'can_edit': True,
                    'can_update_access': True,
                    'can_approve_access': True,
                },
                {
                    'record_uid': record_uid,
                    'accessor_name': 'user2@keepersecurity.com',
                    'access_type': 'AT_USER',
                    'access_type_uid': utils.generate_uid(),
                    'owner': False,
                    'inherited': True,
                    'can_view': True,
                    'can_edit': True,
                    'can_update_access': True,
                    'can_approve_access': True,
                }
            ]
        }

        with mock.patch('keepercommander.api.get_record_shares', return_value=None), \
                mock.patch('keepercommander.nested_share_folder.get_record_accesses_v3',
                           return_value=access_result):
            cmd = register.ShareReportCommand()
            report = cmd.execute(params, format='json', owner=True, verbose=True, container=[folder_uid])

        data = json.loads(report)
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]['record_uid'], record_uid)
        self.assertEqual(data[0]['record_owner'], params.user)
        self.assertEqual(data[0]['folder_path'], 'Drive')
        self.assertIn('user2@keepersecurity.com', data[0]['shared_with'])

    def test_share_report_folders_supports_nested_share_folders(self):
        params = get_synced_params()
        record_uid = next(uid for uid in params.record_cache)
        folder_uid = self._attach_nested_share_folder(params, record_uid)
        params.nested_share_folder_sharing_states[folder_uid] = {
            'shared': True,
            'count': 1,
        }
        access_result = {
            'results': [{
                'folder_uid': folder_uid,
                'success': True,
                'accessors': [{
                    'username': 'user2@keepersecurity.com',
                    'accessor_uid': utils.generate_uid(),
                    'access_type': 'AT_USER',
                    'role': 'CONTENT_SHARE_MANAGER',
                }]
            }]
        }

        with mock.patch('keepercommander.nested_share_folder.folder_api.get_folder_access_v3',
                        return_value=access_result):
            cmd = register.ShareReportCommand()
            report = cmd.execute(params, format='json', folders=True)

        data = json.loads(report)
        row = next((x for x in data if x['Folder UID'] == folder_uid), None)
        self.assertIsNotNone(row)
        self.assertEqual(row['Folder Name'], 'Drive')
        self.assertEqual(row['Type'], 'Nested Share Folder')
        self.assertEqual(row['Shared To'], 'user2@keepersecurity.com')
        self.assertEqual(row['Folder Path'], 'Drive')
        self.assertEqual(row['Permissions'], 'Content and Share Manager')

    def _mock_one_time_shares(self, record_uid, share_names):
        """Make vault/get_app_info return one external share per name for the record."""
        client_ids = [utils.generate_aes_key() for _ in share_names]
        now = utils.current_milli_time()

        def get_app_info(params, request, endpoint, **kwargs):
            self.assertEqual(endpoint, 'vault/get_app_info')
            rs = APIRequest_pb2.GetAppInfoResponse()
            app_info = rs.appInfo.add()
            app_info.appRecordUid = utils.base64_url_decode(record_uid)
            app_info.isExternalShare = True
            for share_name, client_id in zip(share_names, client_ids):
                client = app_info.clients.add()
                client.id = share_name
                client.clientId = client_id
                client.createdOn = now
                client.accessExpireOn = now + 7 * 24 * 60 * 60 * 1000
            return rs

        self.communicate_mock.side_effect = get_app_info
        return [utils.base64_url_encode(x) for x in client_ids]

    def test_one_time_share_list_json_includes_share_link_name(self):
        params = get_synced_params()
        record_uid = next(iter(params.record_cache))
        share_link_ids = self._mock_one_time_shares(record_uid, ['TEST-SHARE-NAME'])

        cmd = register.OneTimeShareListCommand()
        report = cmd.execute(params, record=[record_uid], format='json')

        data = json.loads(report)
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]['record_uid'], record_uid)
        self.assertEqual(data[0]['share_link_name'], 'TEST-SHARE-NAME')
        self.assertEqual(data[0]['share_link_id'], share_link_ids[0])

    def test_one_time_share_list_csv_includes_share_link_name(self):
        params = get_synced_params()
        record_uid = next(iter(params.record_cache))
        self._mock_one_time_shares(record_uid, ['TEST-SHARE-NAME'])

        cmd = register.OneTimeShareListCommand()
        report = cmd.execute(params, record=[record_uid], format='csv')

        rows = list(csv.DictReader(io.StringIO(report)))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['share_link_name'], 'TEST-SHARE-NAME')

    def test_one_time_share_list_table_includes_share_link_name(self):
        params = get_synced_params()
        record_uid = next(iter(params.record_cache))
        self._mock_one_time_shares(record_uid, ['TEST-SHARE-NAME', 'SECOND-SHARE'])

        cmd = register.OneTimeShareListCommand()
        with mock.patch('keepercommander.commands.register.dump_report_data') as dump_mock:
            cmd.execute(params, record=[record_uid], format='table')

        dump_mock.assert_called_once()
        table, headers = dump_mock.call_args[0][:2]
        self.assertIn('Share Link Name', headers)
        name_column = headers.index('Share Link Name')
        self.assertEqual([row[name_column] for row in table], ['TEST-SHARE-NAME', 'SECOND-SHARE'])

    @staticmethod
    def record_share_rq_rs(rq):
        status = record_pb2.SharedRecordStatus()
        status.recordUid = rq.recordUid
        status.status = 'success'
        status.username = rq.toUsername
        return status

    @staticmethod
    def communicate_rest_success(params, request, endpoint, **kwargs):
        if 'rs_type' in kwargs:
            rs = kwargs['rs_type']()
        else:
            rs = None

        _, _, command = endpoint.rpartition('/')

        if command == 'get_public_keys':
            for x in request.usernames:
                key_response = APIRequest_pb2.PublicKeyResponse()
                key_response.username = x
                key_response.publicKey = utils.base64_url_decode(vault_env.encoded_public_key)
                rs.keyResponses.append(key_response)
            return rs
        if command == 'records_share_update':
            rs.addSharedRecordStatus.extend((TestRegister.record_share_rq_rs(x) for x in request.addSharedRecord))
            rs.addSharedRecordStatus.extend((TestRegister.record_share_rq_rs(x) for x in request.updateSharedRecord))
            rs.removeSharedRecordStatus.extend((TestRegister.record_share_rq_rs(x) for x in request.removeSharedRecord))

        cmd = TestRegister.expected_commands.pop(0)
        if cmd == command:
            return rs

        raise Exception()

    @staticmethod
    def communicate_success(params, request):
        rs = {
            'result': 'success',
            'result_code': '',
            'message': ''
        }
        raise Exception()
