"""Dry-run output of `pam project import / extend`: -v prints the plan, messages name their record, enterprise users
need no lookup."""
import io
import logging
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from keepercommander.commands.pam_import import base as B
from keepercommander.commands.pam_import import workflow_apply as wa
from keepercommander.commands.pam_import.dry_run_log import plan_lines, print_dry_run_plan
from keepercommander.commands.pam_import.edit import PAMProjectImportCommand
from keepercommander.commands.pam_import.extend import PAMProjectExtendCommand

PLAN = {
    'tiers': [{'name': 'machines', 'count': 3, 'uids': []}, {'name': 'users', 'count': 6, 'uids': []}],
    'step2_dispatch': [{'resource': 'a', 'step2': 'run_step2_full'}, {'resource': 'b', 'step2': 'run_step2_full'},
                       {'resource': 'c', 'step2': 'run_step2_extend_existing', 'new_users': ['u1', 'u2']},
                       {'resource': 'd', 'step2': 'skip'}],
    'deferred_ref_count': 3,
    'deferred_refs': [{'settings_field': 'userRecords'}, {'settings_field': 'userRecords'}, {'settings_field': 'sftpUid'}],
    'deferred_link_count': 1, 'deferred_links': [{'field_type': 'fileRef'}],
    'link_count_warnings': [], 'preflight_warnings': ['x', 'y'],
    'import_tail': {'applies': True, 'pam_config_scripts': True, 'domain_admin_link': False},
}


class TestPlanOutput(unittest.TestCase):
    def test_plan_lines_summarise_counts(self):
        text = '\n'.join(plan_lines(PLAN))
        self.assertIn('creation tiers (2): machines 3, users 6', text)
        self.assertIn('2 resource(s) in full, 1 existing resource(s) with 2 new user(s), 1 skipped', text)
        self.assertIn('deferred references patched after the records exist: 3 (sftpUid 1, userRecords 2)', text)
        self.assertIn('deferred record links: 1 (fileRef 1)', text)
        self.assertIn('import tail: PAM configuration scripts yes, domain admin link no', text)
        self.assertIn('pre-flight: 2 warning(s), 0 error(s)', text)
        self.assertTrue(all(line.startswith('[DRY RUN]') for line in plan_lines(PLAN)))

    def test_dry_run_alone_prints_the_reminder_and_dry_run_verbose_the_plan(self):
        out = io.StringIO()
        with redirect_stdout(out):
            print_dry_run_plan(PLAN, verbose=False)
        self.assertIn('Run with -d -v to see the full dry-run plan', out.getvalue())
        self.assertNotIn('Plan - creation tiers', out.getvalue())
        out = io.StringIO()
        with redirect_stdout(out):
            print_dry_run_plan(PLAN, verbose=True)
        self.assertIn('Plan - creation tiers (2)', out.getvalue())
        self.assertNotIn('Run with -d -v', out.getvalue())

    def test_import_and_extend_take_dash_v_with_dry_run(self):
        for parser, extra in ((PAMProjectImportCommand.parser, ['-f', 'x.json']),
                              (PAMProjectExtendCommand.parser, ['-c', 'cfg', '-f', 'x.json'])):
            args = parser.parse_args(extra + ['-d', '-v'])
            self.assertTrue(args.dry_run and args.verbose)
            args = parser.parse_args(extra + ['-d'])
            self.assertTrue(args.dry_run and not args.verbose)


class TestMessagesNameTheirRecord(unittest.TestCase):
    def test_a_known_sftp_name_on_a_record_without_sftp_is_silent(self):
        obj = SimpleNamespace(title='plain machine', pam_settings=SimpleNamespace(connection=SimpleNamespace(sftp=None)))
        with self.assertNoLogs(level='DEBUG'):
            self.assertEqual(B.get_sftp_attribute(obj, 'sftpResource'), '')

    def test_an_unknown_sftp_name_names_the_record(self):
        obj = SimpleNamespace(title='odd machine', pam_settings=SimpleNamespace(connection=SimpleNamespace(sftp=SimpleNamespace())))
        with self.assertLogs(level='DEBUG') as logs:
            B.get_sftp_attribute(obj, 'bogus')
        self.assertIn('"odd machine": unknown sftp attribute "bogus"', logs.output[0])

    def test_a_user_without_rotation_settings_is_named(self):
        with self.assertLogs(level='DEBUG') as logs:
            B.PamUserObject.load({'type': 'pamUser', 'title': 'my user', 'login': 'u', 'password': 'p'})
        self.assertTrue(any('PAM User "my user" is missing rotation settings' in line for line in logs.output))

    def test_folder_path_owners_lists_the_titles(self):
        pam_data = {'resources': [{'title': 'm1', 'folder_path': 'A/B', 'users': [{'title': 'u1', 'folder_path': 'A/B'}]}],
                    'users': [{'title': 'g1', 'folder_path': 'A/C'}, {'login': 'nologin', 'folder_path': 'A/C'}]}
        self.assertEqual(PAMProjectImportCommand._folder_path_owners(pam_data),
                         {'A/B': ['m1', 'u1'], 'A/C': ['g1', 'nologin']})


class TestEnterpriseUsersNeedNoLookup(unittest.TestCase):
    def params(self, users):
        return SimpleNamespace(user='me@x.com', enterprise={'users': [{'username': u} for u in users]})

    def test_enterprise_usernames_has_the_listed_users_and_the_caller(self):
        self.assertEqual(wa.enterprise_usernames(self.params(['B1@x.com'])), {'me@x.com', 'b1@x.com'})

    def test_listed_users_are_not_asked_about_and_never_warned(self):
        with patch('keepercommander.api.communicate_rest') as ask:
            result = wa.lookup_users(self.params(['b1@x.com', 'b2@x.com']), ['B1@x.com', 'b2@x.com'])
        ask.assert_not_called()
        self.assertEqual(result, ([], {}, ''))

    def test_an_unlisted_user_is_still_looked_up(self):
        reply = SimpleNamespace(keyResponses=[SimpleNamespace(username='other@y.com', errorCode=wa.NOT_REACHABLE_CODE)])
        with patch('keepercommander.api.communicate_rest', return_value=reply) as ask:
            not_found, _, failure = wa.lookup_users(self.params(['b1@x.com']), ['b1@x.com', 'other@y.com'])
        ask.assert_called_once()
        self.assertEqual((not_found, failure), (['other@y.com'], ''))

    def test_an_account_that_cannot_read_the_enterprise_falls_back_to_the_lookup(self):
        params = SimpleNamespace(user='me@x.com', enterprise=None)
        with patch('keepercommander.api.query_enterprise', side_effect=RuntimeError('no admin')):
            self.assertEqual(wa.enterprise_usernames(params), {'me@x.com'})


if __name__ == '__main__':
    unittest.main()
