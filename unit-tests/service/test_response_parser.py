from unittest import TestCase
import json
from keepercommander.service.util.parse_keeper_response import KeeperResponseParser, ensure_record_add_json_format

class TestKeeperResponseParser(TestCase):
    def test_ensure_record_add_json_format(self):
        self.assertEqual(
            ensure_record_add_json_format('record-add -t test -rt login'),
            'record-add -t test -rt login --format=json',
        )
        self.assertEqual(
            ensure_record_add_json_format('record-add -t test --format=json'),
            'record-add -t test --format=json',
        )
        self.assertEqual(
            ensure_record_add_json_format('ls'),
            'ls',
        )

    def test_parse_ls_command(self):
        """Test parsing of 'ls' command output"""
        sample_output = """# Folder UID                           Title                                                   Flags
  1   b4pBzT1WowoUXHk_US0SCg   Root                                                    RS
# Record UID                           Type           Title                                      Description   
  1   dGJ3xbH8CXhNF00FBX0wMA            login          My Login                                   Important"""
          
        result = KeeperResponseParser._parse_ls_command(sample_output)
          
        self.assertEqual(result['status'], 'success')
        self.assertEqual(result['command'], 'ls')
        self.assertEqual(len(result['data']['folders']), 1)
        self.assertEqual(len(result['data']['records']), 1)
          
        folder = result['data']['folders'][0]
        self.assertEqual(folder['number'], 1)
        self.assertEqual(folder['name'], 'Root')
          
        record = result['data']['records'][0]
        self.assertEqual(record['number'], 1)
        self.assertEqual(record['title'], 'My Login')
        self.assertEqual(record['description'], 'Important')

    def test_parse_tree_command(self):
        """Test parsing of 'tree' command output"""
        sample_output = """Root
Folder1
  SubFolder1
Folder2"""
          
        result = KeeperResponseParser._parse_tree_command(sample_output)
          
        self.assertEqual(result['status'], 'success')
        self.assertEqual(result['command'], 'tree')
        self.assertEqual(len(result['data']['tree']), 4)  # Updated: now returns dict with 'tree' key
          
        self.assertEqual(result['data']['tree'][0]['level'], 0)
        self.assertEqual(result['data']['tree'][0]['name'], 'Root')
        self.assertEqual(result['data']['tree'][0]['path'], 'Root')
          
        self.assertEqual(result['data']['tree'][1]['level'], 0)
        self.assertEqual(result['data']['tree'][1]['name'], 'Folder1')
        self.assertEqual(result['data']['tree'][1]['path'], 'Folder1')

    def test_parse_tree_command_share_permissions_structured(self):
        """tree -s -v: share_permissions uses default only (all abbrevs), plus users list"""
        sample_output = """Share Permissions Key:
======================
RO = Read-Only
MU = Can Manage Users
======================
My Vault
 └── Shared Folder (abc123) [SHARED] (default:CE; users:[a@x.com:RO],[b@y.com:MU,MR])
"""
        result = KeeperResponseParser._parse_tree_command(sample_output)
        self.assertEqual(result['data']['share_permissions_key'][:2], ['RO = Read-Only', 'MU = Can Manage Users'])
        entry = result['data']['tree'][0]
        self.assertTrue(entry['shared'])
        sp = entry['share_permissions']
        self.assertEqual(sp['default'], 'CE')
        self.assertNotIn('user', sp)
        self.assertEqual(len(sp['users']), 2)
        self.assertEqual(sp['users'][0]['username'], 'a@x.com')
        self.assertEqual(sp['users'][0]['permissions'], 'RO')
        self.assertEqual(sp['users'][1]['username'], 'b@y.com')
        self.assertEqual(sp['users'][1]['permissions'], 'MU,MR')

    def test_parse_tree_share_permissions_ignores_legacy_user_segment(self):
        """Legacy user: segment is ignored; only default is kept."""
        line = 'Shared Folder [SHARED] (default:MU,CE; user:MU,CE; users:[a@x.com:RO])'
        sp = KeeperResponseParser._parse_tree_share_permissions(line)
        self.assertEqual(sp['default'], 'MU,CE')
        self.assertNotIn('user', sp)
        self.assertEqual(sp['users'][0]['username'], 'a@x.com')

    def test_parse_tree_does_not_treat_share_suffix_as_uid(self):
        sample = (
            'My Vault\n'
            ' └── Folder (abcUID12345678901234) [SHARED] '
            '(default:RO; users:[a@x.com:RO])\n'
            ' └── Rec [login] [Nested Record] (users:[me@x.com:OW])\n'
        )
        result = KeeperResponseParser._parse_tree_command(sample)
        folder = result['data']['tree'][0]
        self.assertEqual(folder['name'], 'Folder')
        self.assertEqual(folder['uid'], 'abcUID12345678901234')
        self.assertEqual(folder['share_permissions']['default'], 'RO')
        rec = result['data']['tree'][1]
        self.assertEqual(rec['name'], 'Rec')
        self.assertEqual(rec['type'], 'record')
        self.assertNotIn('uid', rec)

    def test_tree_format_json_uses_native_json_parser(self):
        """tree --format=json must not use the ASCII tree parser."""
        self.assertEqual(
            KeeperResponseParser._find_parser_method('tree --format=json'),
            '_parse_json_format_command',
        )
        self.assertEqual(
            KeeperResponseParser._find_parser_method('tree'),
            '_parse_tree_command',
        )
        native = '{"tree": {"name": "My Vault", "kind": "folder", "children": []}}'
        result = KeeperResponseParser._parse_json_format_command(
            'tree --format=json', native
        )
        self.assertEqual(result['status'], 'success')
        self.assertEqual(result['data']['tree']['kind'], 'folder')
        self.assertNotIn('level', result['data']['tree'])

    def test_parse_mkdir_command(self):
        """Test parsing of 'mkdir' command output"""

        result = KeeperResponseParser._parse_mkdir_command('b4pBzT1WowoUXHk_US0SCg')
        self.assertEqual(result['data']['folder_uid'], 'b4pBzT1WowoUXHk_US0SCg')
          
        result = KeeperResponseParser._parse_mkdir_command('Created folder with folder_uid=b4pBzT1WowoUXHk_US0SCg')
        self.assertEqual(result['data']['folder_uid'], 'b4pBzT1WowoUXHk_US0SCg')

    def test_parse_record_add_command_two_line_output(self):
        """record-add --self-destruct returns record_uid on line 1 and share_url on line 2"""
        record_uid = 'riK9X5/XcxGPWRYM2Be1Ow=='
        share_url = 'https://keepersecurity.com/vault/share#abc123'
        response = f'{record_uid}\n{share_url}'

        result = KeeperResponseParser._parse_record_add_command(response)
        self.assertEqual(result['data']['record_uid'], record_uid)
        self.assertEqual(result['data']['share_url'], share_url)

    def test_parse_record_add_command_json_format(self):
        """record-add --format=json is parsed as structured JSON"""
        record_uid = 'riK9X5/XcxGPWRYM2Be1Ow=='
        share_url = 'https://keepersecurity.com/vault/share#abc123'
        response = json.dumps({'record_uid': record_uid, 'share_url': share_url})

        result = KeeperResponseParser.parse_response(
            'record-add --self-destruct 2mi --format=json',
            response,
        )
        self.assertEqual(result['status'], 'success')
        self.assertEqual(result['data']['record_uid'], record_uid)
        self.assertEqual(result['data']['share_url'], share_url)

    def test_parse_record_add_command_uid_only(self):
        """Normal record-add returns bare record_uid"""
        record_uid = 'riK9X5/XcxGPWRYM2Be1Ow=='
        result = KeeperResponseParser._parse_record_add_command(record_uid)
        self.assertEqual(result['data']['record_uid'], record_uid)

    def test_parse_get_command(self):
        """Test parsing of 'get' command output"""
        sample_output = """Title: Test Record
Username: testuser
Password: testpass
URL: https://example.com"""
          
        result = KeeperResponseParser._parse_get_command(sample_output)
          
        self.assertEqual(result['status'], 'success')
        self.assertEqual(result['command'], 'get')
        self.assertEqual(result['data']['title'], 'Test Record')
        self.assertEqual(result['data']['username'], 'testuser')
        self.assertEqual(result['data']['password'], 'testpass')
        self.assertEqual(result['data']['url'], 'https://example.com')

    def test_parse_pam_project_export_returns_json_data(self):
        """'pam project export' output is parsed into structured data, including aliases"""
        payload = {"pam_configuration": {"title": "cfg"}, "pam_data": {"resources": [{"host": "db"}]}}
        for command in ('pam project export -p UID', 'pam p export --project-uid UID'):
            result = KeeperResponseParser.parse_response(command, json.dumps(payload, indent=2))
            self.assertEqual(result['status'], 'success')
            self.assertEqual(result['command'], 'pam project export')
            self.assertEqual(result['data'], payload)

    def test_parse_pam_project_export_non_json(self):
        result = KeeperResponseParser.parse_response('pam project export -p UID', 'not json')
        self.assertEqual(result['status'], 'error')

    def test_pam_project_extend_folder_names_in_log_output_do_not_affect_status(self):
        output = (
            '0 existing folders, 0 new folders created\n'
            '0 existing records, 2 new records to be created\n'
            'Started importing data...\n'
            '0/1\n'
            '1/1\n'
            '0/1\n'
            '1/1'
        )

        for folder_name in (
            'Reserved Hosts',
            'Prod - Errors Team',
            'Empty Bucket',
            'DB Duplicates',
        ):
            with self.subTest(folder_name=folder_name):
                log_output = (
                    f'Note: Using the same folder "{folder_name}" for both resources and users '
                    '(best practice: separate).'
                )
                result = KeeperResponseParser.parse_response(
                    'pam project extend --config=CONFIG --filename=FILEDATA',
                    output,
                    log_output=log_output,
                )

                self.assertEqual(result['status'], 'success')
                self.assertNotIn('status_code', result)


class TestPamProjectUpdateStatus(TestCase):
    """`pam project update --format json`: plan errors are a failed request (HTTP 400); a failure while writing is a
    partial result that stays "success" and is reported in the data."""

    PLAN_ERRORS = {'summary': {'errors': 2, 'failed': 0}, 'errors': ['record "A" not found', 'record "B" not found'],
                   'warnings': [], 'changes': []}
    WRITE_FAILURE = {'summary': {'errors': 0, 'failed': 1, 'applied': 3},
                     'errors': [], 'warnings': [], 'changes': [],
                     'apply': {'applied': ['a', 'b', 'c'], 'errors': ['record "D": write failed'], 'warnings': [],
                               'not_applied': []}}
    CLEAN = {'summary': {'errors': 0, 'failed': 0}, 'errors': [], 'warnings': [], 'changes': []}

    COMMANDS = (
        'pam project update -c CFG -f /tmp/keeper_svc_x/f.json -d --format json',
        'pam project update -c CFG -f /tmp/keeper_svc_x/f.json -y --format=json',
        'pam project u -c CFG -f /tmp/keeper_svc_x/f.json --estimate --format json',
        'pam p u -c CFG -f /tmp/keeper_svc_x/f.json -d --format json',
    )

    def _finalize(self, command, body):
        from keepercommander.service.util.command_util import CommandExecutor
        parsed = KeeperResponseParser.parse_response(command, json.dumps(body))
        return CommandExecutor._finalize_parsed_response(parsed)

    def test_plan_errors_make_the_request_fail_and_keep_the_full_list(self):
        for command in self.COMMANDS:
            with self.subTest(command=command):
                response, status_code = self._finalize(command, self.PLAN_ERRORS)
                self.assertEqual(response['status'], 'error')
                self.assertEqual(status_code, 400)
                self.assertIn('2 error(s); nothing was written', response['error'])
                self.assertEqual(response['data']['errors'], self.PLAN_ERRORS['errors'])

    def test_a_clean_result_is_a_success(self):
        for command in self.COMMANDS:
            with self.subTest(command=command):
                response, status_code = self._finalize(command, self.CLEAN)
                self.assertEqual((response['status'], status_code), ('success', 200))
                self.assertEqual(response['data'], self.CLEAN)

    def test_a_write_failure_is_a_partial_success_reported_in_the_data(self):
        response, status_code = self._finalize(self.COMMANDS[1], self.WRITE_FAILURE)
        self.assertEqual((response['status'], status_code), ('success', 200))
        self.assertEqual(response['data']['summary']['failed'], 1)
        self.assertEqual(response['data']['apply']['errors'], ['record "D": write failed'])

    def test_other_json_commands_with_an_errors_key_are_not_affected(self):
        for command in ('audit-report --format json', 'pam project export -p UID --format json',
                        'pam project extend -c CFG -f /tmp/f.json --format json'):
            with self.subTest(command=command):
                response, status_code = self._finalize(command, self.PLAN_ERRORS)
                self.assertEqual((response['status'], status_code), ('success', 200))


class TestJsonFormatDetectionByTokens(TestCase):
    """KC-1571 review item 9: `--format json` is found by tokens, not by exact text."""

    PLAN_ERRORS = {'summary': {'errors': 1, 'failed': 0}, 'errors': ['record "A" not found'],
                   'warnings': [], 'changes': []}
    TMP = '/tmp/keeper_svc_abc/tmp1.json'
    SPELLINGS = ('--format json', '--format=json', '--format  json', '--format "json"', "--format='json'",
                 '--format JSON', '--form json', '--fo=json', '--for json', '--forma json')

    def test_every_spelling_selects_the_json_parser(self):
        for spelling in self.SPELLINGS:
            with self.subTest(spelling=spelling):
                self.assertEqual(KeeperResponseParser._find_parser_method(f'audit-report {spelling}'),
                                 '_parse_json_format_command')
                self.assertEqual(KeeperResponseParser._find_parser_method(f'tree {spelling} -v'),
                                 '_parse_json_format_command')

    def test_other_formats_and_look_alikes_do_not(self):
        for command in ('tree', 'tree --format table', 'tree --format=table', 'tree --format',
                        'tree --format json --format table',      # the last format option wins, as in argparse
                        'tree --f json', 'tree -f json', 'tree --folder json', 'tree --formats json',
                        'tree --title "--format json"'):
            with self.subTest(command=command):
                self.assertNotEqual(KeeperResponseParser._find_parser_method(command), '_parse_json_format_command')

    def test_last_format_option_wins(self):
        self.assertEqual(KeeperResponseParser._find_parser_method('tree --format table --format json'),
                         '_parse_json_format_command')

    def test_plan_errors_are_a_400_in_every_spelling(self):
        from keepercommander.service.util.command_util import CommandExecutor
        for spelling in self.SPELLINGS:
            for prefix in ('pam project update -c CFG -d -f', 'pam p u -c CFG -y -f'):
                command = f'{prefix} {self.TMP} {spelling}'
                with self.subTest(command=command):
                    parsed = KeeperResponseParser.parse_response(command, json.dumps(self.PLAN_ERRORS))
                    response, status_code = CommandExecutor._finalize_parsed_response(parsed)
                    self.assertEqual((response['status'], status_code), ('error', 400))
                    self.assertEqual(response['data']['errors'], self.PLAN_ERRORS['errors'])
                    self.assertIn('1 error(s); nothing was written', response['error'])

    def test_a_clean_result_is_a_200_in_every_spelling(self):
        from keepercommander.service.util.command_util import CommandExecutor
        clean = {'summary': {'errors': 0}, 'errors': [], 'warnings': [], 'changes': []}
        for spelling in self.SPELLINGS:
            command = f'pam project update -c CFG -y -f {self.TMP} {spelling}'
            with self.subTest(command=command):
                parsed = KeeperResponseParser.parse_response(command, json.dumps(clean))
                response, status_code = CommandExecutor._finalize_parsed_response(parsed)
                self.assertEqual((response['status'], status_code, response['data']), ('success', 200, clean))

    def test_the_response_never_echoes_the_temp_path(self):
        for verb in ('import', 'extend', 'update', 'i', 'e', 'u'):
            for spelling in ('--format json', '--format=json', '--form json'):
                command = f'pam project {verb} -c CFG -f {self.TMP} {spelling}'
                with self.subTest(command=command):
                    parsed = KeeperResponseParser.parse_response(command, json.dumps(self.PLAN_ERRORS))
                    self.assertNotIn('keeper_svc', json.dumps(parsed))
                    self.assertTrue(parsed['command'].startswith('pam project '), parsed['command'])

    def test_other_commands_keep_their_name_and_options_before_the_format(self):
        parsed = KeeperResponseParser._parse_json_format_command('audit-report --format=json', '{"a": 1}')
        self.assertEqual(parsed['command'], 'audit-report')
        parsed = KeeperResponseParser._parse_json_format_command('tree --form json', '{"a": 1}')
        self.assertEqual(parsed['command'], 'tree')
        parsed = KeeperResponseParser._parse_json_format_command('ls  -l  --format  "json"', '{"a": 1}')
        self.assertEqual(parsed['command'], 'ls -l')

    def test_pam_project_import_alias_uses_the_import_parser(self):
        for command in ('pam project import -f X', 'pam p i -f X', 'pam project i -f X'):
            with self.subTest(command=command):
                self.assertEqual(KeeperResponseParser._find_parser_method(command),
                                 '_parse_pam_project_import_command')

    def test_untokenizable_command_falls_back_to_the_text_match(self):
        self.assertEqual(KeeperResponseParser._find_parser_method('tree --format json "unclosed'),
                         '_parse_json_format_command')

    def test_record_add_gets_json_appended_only_when_missing(self):
        for spelling in ('--format json', '--format=json', '--form json', '--format  "json"'):
            command = f'record-add -t T {spelling}'
            self.assertEqual(ensure_record_add_json_format(command), command)
        self.assertEqual(ensure_record_add_json_format('record-add -t T'), 'record-add -t T --format=json')
        self.assertEqual(ensure_record_add_json_format('record-add -t T --format table'),
                         'record-add -t T --format table --format=json')
