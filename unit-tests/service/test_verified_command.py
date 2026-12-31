from unittest import TestCase, mock
from html import unescape
import os
import shutil
import tempfile

import shlex

from keepercommander.commands.base import normalize_output_param
from keepercommander.service.util.verified_command import Verifycommand


def _tokens(command: str):
    """Same normalization CommandExecutor uses before policy checks."""
    command = unescape(command)
    return Verifycommand.tokenize_service_command(command)


class TestServiceModeCommandPolicy(TestCase):
    """Service Mode bans must use the same tokenize path as CommandExecutor."""

    def test_interactive_shell_and_session_commands_are_blocked_but_server_is_allowed(self):
        check = Verifycommand.validate_service_mode_restrictions
        for command in ('clear', 'c', 'history', 'h', 'quit', 'q'):
            with self.subTest(command=command):
                error = check(_tokens(command))
                self.assertIsNotNone(error)
                self.assertIn('Interactive shell/session commands', error)
        self.assertIsNone(check(_tokens('server')))

    def test_pam_tunnel_blocked_except_edit(self):
        for cmd in (
            'pam tunnel start uid --run id',
            'pam tunnel list',
            'pam tunnel stop uid',
            'pam tunnel diagnose',
            'pam tunnel',  # defaults to list
            'pam t s uid',
            'pam t l',
            'pam t x uid',
            'pam t d',
        ):
            with self.subTest(cmd=cmd):
                err = Verifycommand.validate_service_mode_restrictions(_tokens(cmd))
                self.assertIsNotNone(err)
                self.assertIn('pam tunnel', err)

        self.assertIsNone(
            Verifycommand.validate_service_mode_restrictions(
                _tokens('pam tunnel edit SOME_UID --enable-tunneling')
            )
        )
        self.assertIsNone(
            Verifycommand.validate_service_mode_restrictions(_tokens('pam t e SOME_UID'))
        )

    def test_pam_tunnel_bypass_vectors_normalized(self):
        """Double space / case / HTML entities must still block after executor-style parse."""
        for raw in (
            'pam  tunnel start uid --run id',
            'pam TUNNEL start uid --run id',
            'pam tunne&#108; start uid --run id',
            'pam t START uid --run id',
        ):
            with self.subTest(raw=raw):
                err = Verifycommand.validate_service_mode_restrictions(_tokens(raw))
                self.assertIsNotNone(err, msg=f'should block: {raw!r} -> {_tokens(raw)}')

    def test_nsf_convert_is_blocked_in_service_mode(self):
        check = Verifycommand.validate_service_mode_restrictions
        for command in (
            'nsf-convert RECORD_UID',
            'nsf-convert RECORD_UID --force',
            'nsf-convert-record RECORD_UID',
            'nsf-convert-record RECORD_UID --force',
            'nsf-convert-record RECORD_UID -f',
            'nsf-convert-record -- RECORD_UID -f',
        ):
            with self.subTest(command=command):
                self.assertIn(
                    'not permitted through Service Mode',
                    check(_tokens(command)),
                )
        self.assertIn(
            'not permitted through Service Mode',
            Verifycommand.validate_nsf_convert_command(
                _tokens('nsf-convert-record -- RECORD_UID -f')),
        )
        self.assertIn(
            'not permitted through Service Mode',
            Verifycommand.validate_nsf_convert_command(
                _tokens('nsf-convert RECORD_UID')),
        )

    def test_nsf_convert_folder_is_blocked_in_service_mode(self):
        check = Verifycommand.validate_service_mode_restrictions
        for command in (
            'nsf-convert-folder "My Folder"',
            'nsf-convert-folder "My Folder" --force',
            'nsf-convert-folder "My Folder" -f',
        ):
            with self.subTest(command=command):
                self.assertIn(
                    'not permitted through Service Mode',
                    check(_tokens(command)),
                )

    def test_attachment_commands_blocked_for_remote_api(self):
        check = Verifycommand.validate_service_mode_restrictions
        self.assertIsNotNone(check(_tokens('download-attachment SOME_UID')))
        self.assertIsNotNone(check(_tokens('da SOME_UID')))
        self.assertIsNotNone(check(_tokens('upload-attachment /tmp/x --record SOME_UID')))
        self.assertIsNotNone(check(_tokens('ua /tmp/x --record SOME_UID')))
        self.assertIsNotNone(
            check(_tokens('record-add --title t -rt login "file=@/tmp/x"'))
        )
        self.assertIsNotNone(
            check(_tokens(
                "record-update --force --record UID --title t "
                "--record-type=login f.file='/tmp/service_config.json'"
            ))
        )
        self.assertIsNotNone(
            check(_tokens('record-add --title t -rt login file.Label=/etc/passwd'))
        )
        # Aliases checked before cli expansion
        self.assertIsNotNone(
            check(_tokens('ra --title t -rt login file=@/etc/passwd'))
        )
        self.assertIsNotNone(
            check(_tokens('ru --force --record UID f.file=/etc/shadow'))
        )
        # Labeled f./c. file fields (parse_field type == file)
        self.assertIsNotNone(
            check(_tokens('record-add --title t -rt login f.file.doc=@/etc/passwd'))
        )
        self.assertIsNotNone(
            check(_tokens('record-add --title t -rt login c.file.doc=@/etc/passwd'))
        )
        self.assertIsNone(check(_tokens('record-add --title t -rt login login=user')))

    def test_backslash_escaped_record_file_field_is_blocked(self):
        """Escaped field names are checked after the same parsing as execution."""
        check = Verifycommand.validate_service_mode_restrictions

        # The HTTP JSON representation of this argument contains ``file\\=``;
        # after JSON decoding there is one backslash, which shlex consumes and
        # turns into the actual ``file=`` field name seen by record-add.
        for field in (
            r'file\=/etc/passwd',
            r'f.file\=/etc/passwd',
            r'fi\le=/etc/passwd',
            r'f.fi\le.doc\=/etc/passwd',
        ):
            command = f'record-add -t f01 -rt login --self-destruct=1d {field}'
            with self.subTest(field=field):
                self.assertEqual(_tokens(command), shlex.split(command))
                self.assertIsNotNone(check(_tokens(command)))

        # The ordinary spelling remains blocked as before.
        self.assertIsNotNone(check(_tokens(
            'record-add -t f01 -rt login --self-destruct=1d file=/etc/passwd'
        )))
        self.assertIsNone(check(_tokens(
            r'record-add -t f01 -rt login lo\gin=user'
        )))

    def test_escaped_host_path_options_are_blocked(self):
        """Filesystem flags and parser-driven file inputs use execution tokens."""
        check = Verifycommand.validate_service_mode_restrictions
        ban = 'Local filesystem access'
        for cmd in (
            r'generate --out\put=/tmp/sm-write-canary.txt',
            r'generate --out\put /tmp/sm-write-canary.txt',
            r'import --for\mat=json /etc/passwd',
            r'import --file\-cache=/tmp/sm-cache',
            r'pam project import --filen\ame=/etc/passwd',
            r'audit-report --form\at=pdf',
        ):
            with self.subTest(cmd=cmd):
                self.assertIn(ban, check(_tokens(cmd)))

    def test_automator_local_file_access_is_blocked(self):
        check = Verifycommand.validate_service_mode_restrictions
        host_fs_msg = 'Local filesystem access'
        for cmd in (
            'automator-certificate /etc/passwd',
            'automator certificate /etc/passwd',
        ):
            with self.subTest(cmd=cmd):
                self.assertIn(host_fs_msg, check(_tokens(cmd)))

    def test_automator_local_data_expansions_are_blocked(self):
        check = Verifycommand.validate_service_mode_restrictions
        expansion_msg = 'Automator file and environment expansions'
        for cmd in (
            'automator edit TestAutomator --set debugUrl=${file:/etc/passwd}',
            'automator edit TestAutomator --set key=${base64:/etc/shadow}',
            'automator edit TestAutomator --set key=${env:AWS_SECRET_ACCESS_KEY}',
            'automator edit TestAutomator --set key=${FiLe:/etc/passwd}',
            'automator edit TestAutomator --set "debugUrl = ${file:/etc/passwd}"',
            'automator edit TestAutomator --set "debugUrl= ${file:/etc/passwd}"',
            'automator edit TestAutomator --set "debugUrl=${file:/etc/passwd} "',
            'automator edit TestAutomator --set="debugUrl = ${base64:/etc/shadow}"',
            'automator edit TestAutomator --se "debugUrl = ${file:/etc/passwd}"',
        ):
            with self.subTest(cmd=cmd):
                self.assertIn(expansion_msg, check(_tokens(cmd)))

        # Ordinary Automator edits remain usable through Service Mode.
        self.assertIsNone(check(_tokens(
            'automator edit TestAutomator --set debugUrl=https://example.invalid'
        )))
        # The expansion syntax is only interpreted for --set values, not URL.
        self.assertIsNone(check(_tokens(
            'automator edit TestAutomator --url=${file:/tmp/canary.txt}'
        )))

    def test_quoted_backslash_path_tokens_match_executor(self):
        # The CLI normalizes --output before shlex on Windows; Service Mode
        # must apply the same sequence and keep the path as one argument.
        path = r'C:\service\files\payload.txt'
        command = f'generate --output "{path}"'
        with mock.patch('sys.platform', 'win32'):
            expected_tokens = shlex.split(normalize_output_param(command))
            actual_tokens = Verifycommand.tokenize_service_command(command)

        self.assertEqual(actual_tokens, expected_tokens)
        self.assertEqual(actual_tokens[-1], r'C:/service/files/payload.txt')
        self.assertEqual(len(actual_tokens), 3)

    def test_host_filesystem_commands_blocked(self):
        check = Verifycommand.validate_service_mode_restrictions
        ban = 'Local filesystem access'
        for cmd in (
            'run-batch --dry-run /etc/passwd',
            'run --dry-run ~/.keeper/config.json',
            'download-membership --source=keeper /tmp/m.json',
            'download-record-types --source=keeper /tmp/rt.json',
            'apply-membership /tmp/m.json',
            'load-record-types /tmp/rt.json',
        ):
            with self.subTest(cmd=cmd):
                err = check(_tokens(cmd))
                self.assertIsNotNone(err)
                self.assertIn(ban, err)

    def test_service_mode_export_only_allows_json_to_response(self):
        check = Verifycommand.validate_service_mode_restrictions
        for cmd in (
            'export --format=json',
            'export --format json',
            'export --format=json --folder "Team Vault"',
            'export --format=json --folder=FOLDER_UID --owned-only',
            'export --owned-only --format=json --folder=FOLDER_UID',
            'export --format=json --include-empty-folders',
        ):
            with self.subTest(cmd=cmd):
                self.assertIsNone(check(_tokens(cmd)))

    def test_service_mode_export_rejects_file_output_and_unapproved_options(self):
        check = Verifycommand.validate_service_mode_restrictions
        ban = 'Local filesystem access'
        for cmd in (
            'export',
            'export --format=csv',
            'export --format=keepass',
            'export --format=json /tmp/out.json',
            'export --format=json --zip',
            'export --format=json --max-size=1M',
            'export --format=json --save-in-vault',
            'export --format=json --keepass-key-file=/tmp/key',
            'export --format=json --folder FOLDER_UID --force',
            'export --format=json --unexpected',
            'export --format=json --form=json',
            'export --format=json --format=json',
            'export --format=json --folder=FOLDER_UID --folder=OTHER_UID',
            'export --format=json --folder=',
            'export --format=json --include-dag',
        ):
            with self.subTest(cmd=cmd):
                err = check(_tokens(cmd))
                self.assertIsNotNone(err)
                self.assertIn(ban, err)
                self.assertIn('export --format=json', err)

    def test_service_mode_pam_debug_dump_allows_only_json_response(self):
        check = Verifycommand.validate_service_mode_restrictions
        for cmd in (
            'pam action debug dump FOLDER_UID --format=json',
            'pam action debug dump FOLDER_UID --recursive --format json',
            'pam a debug d FOLDER_UID -r --format=json',
        ):
            with self.subTest(cmd=cmd):
                self.assertIsNone(check(_tokens(cmd)))

        for cmd in (
            'pam action debug dump FOLDER_UID --recursive -s textdump.json',
            'pam action debug dump FOLDER_UID --save-as=/tmp/textdump.json --format=json',
            'pam action debug dump FOLDER_UID --recursive',
            'pam action debug dump FOLDER_UID --format=csv',
            'pam action debug dump FOLDER_UID --format=json --unexpected',
            'pam a debug d FOLDER_UID -s /tmp/out.json --format=json',
        ):
            with self.subTest(cmd=cmd):
                err = check(_tokens(cmd))
                self.assertIsNotNone(err)
                self.assertIn('API response', err)

    def test_host_path_output_args_blocked(self):
        check = Verifycommand.validate_service_mode_restrictions
        ban = 'Local filesystem access'
        for cmd in (
            'audit-report --format=json --output=/tmp/report.json',
            'share-report --format=csv --output=out.csv',
            'generate --output /tmp/passwords.txt',
            'generate -o /tmp/passwords.txt',
            'pam project export --project-uid UID -o /tmp/proj.json',
            'ls --format=pdf --output=/tmp/x.pdf',
            'audit-report --format=pdf --output=report.pdf',
        ):
            with self.subTest(cmd=cmd):
                err = check(_tokens(cmd))
                self.assertIsNotNone(err)
                self.assertIn(ban, err)

        # Non-path --output modes remain allowed
        self.assertIsNone(check(_tokens('clipboard-copy UID --output=stdout')))
        self.assertIsNone(check(_tokens('credential-provision --config-base64 dGVzdA== --output json')))
        self.assertIsNone(check(_tokens('audit-report --format=json')))

    def test_filename_allows_temp_filedata_paths_only(self):
        check = Verifycommand.validate_service_mode_restrictions
        ban = 'Local filesystem access'
        self.assertIsNotNone(check(_tokens('pam project import --filename=/etc/passwd')))
        self.assertIsNotNone(check(_tokens('pam project import -f /etc/passwd')))
        # Use a path outside any OS temp dir -- on Linux, tempfile.gettempdir()
        # often *is* /tmp, so a literal /tmp path would be misclassified as safe.
        self.assertIn(ban, check(_tokens('import --format=json /etc/vault.json')))

        request_temp_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, request_temp_dir, ignore_errors=True)
        temp_path = os.path.join(request_temp_dir, 'service_filedata_test.json')

        self.assertIsNone(
            check(
                _tokens(f'pam project import --filename={shlex.quote(temp_path)}'),
                request_temp_dir,
            )
        )
        self.assertIsNone(
            check(_tokens(f'pam project import -f {shlex.quote(temp_path)}'), request_temp_dir)
        )
        self.assertIsNone(
            check(_tokens(f'import --format=json {shlex.quote(temp_path)}'), request_temp_dir)
        )
        self.assertIsNone(
            check(
                _tokens(f'enterprise-push {shlex.quote(temp_path)} --email user@example.com'),
                request_temp_dir,
            )
        )
        # PAM --config is a vault UID, not a host path
        self.assertIsNone(
            check(
                _tokens(f'pam project extend --config=SOME_UID -f {shlex.quote(temp_path)}'),
                request_temp_dir,
            )
        )

    def test_pam_project_update_filename_follows_the_import_and_extend_rules(self):
        check = Verifycommand.validate_service_mode_restrictions
        ban = 'Local filesystem access'
        for cmd in (
            'pam project update -c CFG -f /etc/passwd',
            'pam project update -c CFG --filename /etc/passwd',
            'pam project update -c CFG -f \'{"pam_data": {}}\'',     # inline JSON text is not a FILEDATA path either
            'pam project u -c CFG -f /etc/passwd',
            'pam p u -c CFG -f /etc/passwd',
        ):
            with self.subTest(cmd=cmd):
                self.assertIn(ban, check(_tokens(cmd)))

        request_temp_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, request_temp_dir, ignore_errors=True)
        temp_path = os.path.join(request_temp_dir, 'service_filedata_test.json')
        for cmd in (f'pam project update -c CFG -f {shlex.quote(temp_path)}',
                    f'pam p u --config CFG --filename {shlex.quote(temp_path)}'):
            with self.subTest(cmd=cmd):
                self.assertIsNone(check(_tokens(cmd), request_temp_dir))

    def test_attached_clustered_and_abbreviated_file_options_are_blocked(self):
        """KC-1571 review item 1: spellings the parser accepts but a token scan misses."""
        check = Verifycommand.validate_service_mode_restrictions
        ban = 'Local filesystem access'
        for cmd in (
            'pam project update -c cfg -f/etc/passwd',
            'pam project update -c cfg -yf /etc/passwd',
            'pam project update -c cfg -df /etc/passwd',
            'pam project update -c cfg --file passwd',
            'pam project update -c cfg --fil passwd',
            'pam project extend -c cfg -f/etc/passwd',
            'pam project extend -c cfg -df /etc/passwd',
            'pam project extend -c cfg --file passwd',
            'pam project import -f/etc/passwd',
            'pam project import -df /etc/passwd',
            'pam project import -vf /etc/passwd',
            'pam project import --file passwd',
            'pam p u -c cfg -yf /etc/passwd',
            'pam p i -f/etc/passwd',
            'pam p e -c cfg -f/etc/passwd',
            'pam project update -c cfg -f',            # unresolvable: fail closed
        ):
            with self.subTest(cmd=cmd):
                err = check(_tokens(cmd))
                self.assertIsNotNone(err)
                self.assertIn(ban, err)

    def test_attached_and_clustered_file_options_allow_request_temp_path(self):
        check = Verifycommand.validate_service_mode_restrictions
        request_temp_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, request_temp_dir, ignore_errors=True)
        q = shlex.quote(os.path.join(request_temp_dir, 'svc.json'))
        for cmd in (
            f'pam project update -c cfg -yf {q}',
            f'pam project update -c cfg -df {q}',
            f'pam project update -c cfg -f{q}',
            f'pam project update -c cfg --file {q}',
            f'pam project extend -c cfg --file {q}',
            f'pam project import -df {q}',
            'pam project import --show-template',      # no file at all
            'pam project update -c cfg --estimate',
        ):
            with self.subTest(cmd=cmd):
                self.assertIsNone(check(_tokens(cmd), request_temp_dir))

    def test_import_sample_data_is_blocked_in_every_spelling(self):
        """KC-1571 review item 2: --sample-data writes docker-compose.yaml / docker-seccomp.json to the host."""
        check = Verifycommand.validate_service_mode_restrictions
        for cmd in (
            'pam project import -s',
            'pam project import --sample-data',
            'pam project import --sample',
            'pam project import --sam',
            'pam project import -ds',
            'pam project import -sd',
            'pam project import -s -d',
            'pam project import -s --name X',
            'pam p i -s',
        ):
            with self.subTest(cmd=cmd):
                err = check(_tokens(cmd))
                self.assertIsNotNone(err)
                self.assertIn('sample-data', err)

        # Everything else about import without a file stays allowed.
        for cmd in ('pam project import --show-template', 'pam project import -t', 'pam project extend -c cfg -d'):
            with self.subTest(cmd=cmd):
                self.assertIsNone(check(_tokens(cmd)))

    def test_export_and_generate_output_is_never_a_mode(self):
        """For export / generate -o is a file path, so 'json' / 'stdout' would create such a file."""
        check = Verifycommand.validate_service_mode_restrictions
        ban = 'Local filesystem access'
        for cmd in (
            'pam project export -p UID -o json',
            'pam project export -p UID -ojson',
            'pam project export -p UID -o/tmp/x.json',
            'pam project export -p UID --output json',
            'pam project export -p UID --out json',
            'pam project export -p UID --output=text',
            'pam p x -p UID -o stdout',
            'generate -o json',
            'generate --output stdout',
            'generate -ofile.txt',
            'gen --out stdout',
        ):
            with self.subTest(cmd=cmd):
                err = check(_tokens(cmd))
                self.assertIsNotNone(err)
                self.assertIn(ban, err)

        # Without an output option both run and return their result in the API response.
        self.assertIsNone(check(_tokens('pam project export -p UID')))
        self.assertIsNone(check(_tokens('pam p x --project-uid UID')))
        self.assertIsNone(check(_tokens('generate --format json')))

    def test_pam_project_subcommand_aliases_match_the_command_group(self):
        """KC-1571 review item (tests): an alias the group registers but the verifier does not know is a way round the
        host-path checks; a verifier alias the group does not have means the two drifted."""
        from keepercommander.commands.pam_import.commands import PAMProjectCommand
        group = PAMProjectCommand()
        checked = {'import', 'export', 'extend', 'update'}          # the subcommands with host-path rules
        registered = {alias: verb for alias, verb in group._aliases.items() if verb in checked}
        self.assertEqual(Verifycommand._PAM_PROJECT_SUBCOMMAND_ALIASES, registered)
        for verb in checked:                                       # every checked verb is really registered
            self.assertIn(verb, group.subcommands)

    def test_command_aliases_do_not_bypass_host_path_checks(self):
        check = Verifycommand.validate_service_mode_restrictions
        ban = 'Local filesystem access'
        for cmd in (
            'gen -o /tmp/passwords.txt',
            'gen --output /tmp/passwords.txt',
            'pam p x --project-uid UID -o /tmp/proj.json',
            'pam p i -f /etc/passwd',
            'pam p i --filename=/etc/passwd',
            'pam p e -f /etc/passwd',
        ):
            with self.subTest(cmd=cmd):
                err = check(_tokens(cmd))
                self.assertIsNotNone(err)
                self.assertIn(ban, err)

        # Aliased forms of the safe cases (non-path --output, temp-path filename) stay allowed.
        request_temp_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, request_temp_dir, ignore_errors=True)
        temp_path = os.path.join(request_temp_dir, 'service_filedata_alias_test.json')
        self.assertIsNone(check(_tokens('gen --format json')))
        self.assertIsNone(
            check(_tokens(f'pam p i -f {shlex.quote(temp_path)}'), request_temp_dir)
        )
        self.assertIsNone(
            check(
                _tokens(f'pam p e --filename={shlex.quote(temp_path)}'),
                request_temp_dir,
            )
        )

    def test_non_request_temp_path_still_rejected(self):
        """A path under a DIFFERENT request's temp dir is not automatically safe,
        even though it's still somewhere under the shared OS temp root."""
        check = Verifycommand.validate_service_mode_restrictions
        ban = 'Local filesystem access'

        request_temp_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, request_temp_dir, ignore_errors=True)
        other_request_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, other_request_dir, ignore_errors=True)
        other_path = os.path.join(other_request_dir, 'someone_elses_file.json')

        self.assertIn(
            ban,
            check(
                _tokens(f'pam project import -f {shlex.quote(other_path)}'),
                request_temp_dir,
            ),
        )
        # No request_temp_dir at all (e.g. a request with no FILEDATA) trusts nothing.
        self.assertIn(
            ban, check(_tokens(f'pam project import -f {shlex.quote(other_path)}'))
        )

    def test_flag_abbreviations_do_not_bypass_host_path_checks(self):
        """argparse's default allow_abbrev means '--out' really does mean
        '--output' to the real command -- our checker has to agree."""
        check = Verifycommand.validate_service_mode_restrictions
        ban = 'Local filesystem access'
        for cmd in (
            'generate --out /etc/evil',
            'audit-report --form pdf --out /etc/evil.pdf',
            'pam project import --filenam=/etc/passwd',
            'pam project import --fil /etc/passwd',
        ):
            with self.subTest(cmd=cmd):
                err = check(_tokens(cmd))
                self.assertIsNotNone(err)
                self.assertIn(ban, err)

        # A complete, distinct flag must not be misread as an abbreviation of
        # a different one just because it's a literal prefix of it.
        self.assertIsNone(check(_tokens('clipboard-copy UID --output=stdout')))

    def test_import_bare_name_positional_requires_format_awareness(self):
        """A plain filename with no slash/extension must still be checked --
        unless the format means `name` isn't a file at all (account/URL)."""
        check = Verifycommand.validate_service_mode_restrictions
        ban = 'Local filesystem access'

        # 'data' has no slash and no known extension, but json/csv always
        # read it as a local file -- must not slip through on shape alone.
        self.assertIn(ban, check(_tokens('import --format=json data')))
        self.assertIn(ban, check(_tokens('import --format=csv data')))

        # lastpass/manageengine/thycotic/cyberark/cyberark_portal treat `name`
        # as an account/URL, not a file -- must stay allowed even though it's
        # a bare, non-path-looking value.
        self.assertIsNone(check(_tokens('import --format=lastpass my-lastpass-account')))
        self.assertIsNone(check(_tokens('import --format=manageengine https://me.example.com')))
        self.assertIsNone(check(_tokens('import --format=thycotic https://thycotic.example.com')))
        self.assertIsNone(check(_tokens('import --format=cyberark pvwa.example.com')))
        self.assertIsNone(check(_tokens('import --format=cyberark_portal example-tenant')))

        # A real per-request temp path still works normally for file-based formats.
        request_temp_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, request_temp_dir, ignore_errors=True)
        temp_path = os.path.join(request_temp_dir, 'import_data.json')
        self.assertIsNone(
            check(_tokens(f'import --format=json {shlex.quote(temp_path)}'), request_temp_dir)
        )

    def test_windows_output_normalization_is_checked_as_a_file_path(self):
        check = Verifycommand.validate_service_mode_restrictions
        normalized_cases = []
        with mock.patch('sys.platform', 'win32'):
            for output_value in Verifycommand._NON_PATH_OUTPUT_VALUES:
                command = rf'public-api-key list --format json --output \{output_value}'
                normalized_cases.append((output_value, _tokens(command)))

        for output_value, tokens in normalized_cases:
            with self.subTest(output_value=output_value):
                self.assertEqual(tokens[-1], f'/{output_value}')
                self.assertIn('Local filesystem access', check(tokens))

    def test_filedata_substitution_happens_before_validation(self):
        """process_file_data must run before validate_service_mode_restrictions,
        so --filename=FILEDATA resolves to a real per-request temp path by the
        time the host-path checks run (see CommandExecutor.execute ordering)."""
        from keepercommander.service.util.request_validation import RequestValidator

        request_data = {'filedata': {'some': 'data'}}
        command = 'pam project import --filename=FILEDATA'
        processed_command, temp_files = RequestValidator.process_file_data(request_data, command)
        self.addCleanup(RequestValidator.cleanup_temp_files, temp_files)

        self.assertTrue(temp_files, 'expected a temp file to be created')
        self.assertNotIn('FILEDATA', processed_command)
        self.assertTrue(any(token.endswith(temp_files[0]) for token in _tokens(processed_command)))

        request_temp_dir = os.path.dirname(temp_files[0])
        tokens = _tokens(processed_command)
        self.assertIsNone(
            Verifycommand.validate_service_mode_restrictions(tokens, request_temp_dir)
        )

    def test_filedata_positional_placeholder_is_shell_quoted(self):
        """A generated path remains one executor token, including with spaces."""
        from keepercommander.service.util.request_validation import RequestValidator
        from unittest.mock import patch

        request_data = {'filedata': {'some': 'data'}}
        command = 'import --format=json FILEDATA'
        request_temp_dir = tempfile.mkdtemp(prefix='service mode ')
        self.addCleanup(shutil.rmtree, request_temp_dir, ignore_errors=True)
        with patch(
                'keepercommander.service.util.request_validation.tempfile.mkdtemp',
                return_value=request_temp_dir):
            processed_command, temp_files = RequestValidator.process_file_data(
                request_data, command
            )
        self.addCleanup(RequestValidator.cleanup_temp_files, temp_files)

        self.assertEqual(
            shlex.split(processed_command),
            ['import', '--format=json', temp_files[0]],
        )

    def test_filedata_filename_placeholder_is_shell_quoted(self):
        from keepercommander.service.util.request_validation import RequestValidator
        from unittest.mock import patch

        request_data = {'filedata': {'some': 'data'}}
        command = 'pam project import --filename=FILEDATA'
        request_temp_dir = tempfile.mkdtemp(prefix='service mode ')
        self.addCleanup(shutil.rmtree, request_temp_dir, ignore_errors=True)
        with patch(
                'keepercommander.service.util.request_validation.tempfile.mkdtemp',
                return_value=request_temp_dir):
            processed_command, temp_files = RequestValidator.process_file_data(
                request_data, command
            )
        self.addCleanup(RequestValidator.cleanup_temp_files, temp_files)

        tokens = shlex.split(processed_command)
        self.assertEqual(tokens[-1], f'--filename={temp_files[0]}')
        self.assertIsNone(
            Verifycommand.validate_service_mode_restrictions(
                tokens, request_temp_dir
            )
        )

    def test_filedata_windows_path_survives_executor_tokenization(self):
        from keepercommander.service.util.request_validation import RequestValidator
        from unittest.mock import MagicMock, patch

        request_data = {'filedata': {'some': 'data'}}
        command = 'import --format=json FILEDATA'
        temp_file_path = r'C:\service mode\payload.json'
        temp_file = MagicMock()
        temp_file.name = temp_file_path
        with patch(
                'keepercommander.service.util.request_validation.tempfile.mkdtemp',
                return_value=r'C:\service mode'), patch(
                'keepercommander.service.util.request_validation.tempfile.NamedTemporaryFile') as make_temp_file:
            make_temp_file.return_value.__enter__.return_value = temp_file
            processed_command, temp_files = RequestValidator.process_file_data(
                request_data, command
            )

        self.assertEqual(temp_files, [temp_file_path])
        self.assertEqual(
            shlex.split(processed_command),
            ['import', '--format=json', temp_file_path],
        )

    def test_filedata_quoted_positional_placeholder_is_replaced(self):
        from keepercommander.service.util.request_validation import RequestValidator

        request_data = {'filedata': {'some': 'data'}}
        command = 'import --format=json "FILEDATA"'
        processed_command, temp_files = RequestValidator.process_file_data(
            request_data, command
        )
        self.addCleanup(RequestValidator.cleanup_temp_files, temp_files)

        self.assertEqual(
            shlex.split(processed_command),
            ['import', '--format=json', temp_files[0]],
        )

    def test_quoted_filedata_placeholders_support_apostrophes_in_path(self):
        from keepercommander.service.util.request_validation import RequestValidator
        request_data = {'filedata': {'some': 'data'}}
        commands = (
            "import --format=json 'FILEDATA'",
            "pam project import --filename='FILEDATA'",
        )

        for command in commands:
            with self.subTest(command=command), tempfile.TemporaryDirectory() as parent_dir:
                request_temp_dir = os.path.join(parent_dir, "service user's files")
                os.mkdir(request_temp_dir)
                with mock.patch(
                        'keepercommander.service.util.request_validation.tempfile.mkdtemp',
                        return_value=request_temp_dir):
                    processed_command, temp_files = RequestValidator.process_file_data(
                        request_data, command
                    )
                self.addCleanup(RequestValidator.cleanup_temp_files, temp_files)

                expected_last_token = (
                    f'--filename={temp_files[0]}'
                    if '--filename' in command else temp_files[0]
                )
                self.assertEqual(_tokens(processed_command)[-1], expected_last_token)

    def test_mismatched_filedata_quotes_remain_invalid_command_syntax(self):
        """Malformed placeholder quoting must fail closed, not be repaired."""
        from keepercommander.service.util.request_validation import RequestValidator

        request_data = {'filedata': {'some': 'data'}}
        command = 'pam project import --filename="FILEDATA\''
        processed_command, temp_files = RequestValidator.process_file_data(
            request_data, command
        )
        self.addCleanup(RequestValidator.cleanup_temp_files, temp_files)

        with self.assertRaises(ValueError):
            Verifycommand.tokenize_service_command(processed_command)

    def test_option_values_yields_dash_leading_values(self):
        is_file = Verifycommand._option_values
        self.assertEqual(list(is_file(['generate', '--output', '-'], '--output')), ['-'])
        self.assertEqual(
            list(is_file(['pam', 'project', 'import', '-f', '-etc/passwd'], '-f')),
            ['-etc/passwd'],
        )

        check = Verifycommand.validate_service_mode_restrictions
        ban = 'Local filesystem access'
        self.assertIn(ban, check(_tokens('pam project import -f -etc/passwd')))
        self.assertIn(ban, check(_tokens('pam project import --filename -etc/passwd')))

    def test_config_file_blocked_config_base64_allowed(self):
        check = Verifycommand.validate_service_mode_restrictions
        self.assertIsNotNone(
            check(_tokens('credential-provision --config=/tmp/cfg.yaml -c PAMUID'))
        )
        self.assertIsNone(
            check(_tokens('credential-provision --config-base64 dGVzdA== -c PAMUID'))
        )

    def test_legacy_commands_blocked_regardless_of_command_list(self):
        """rotate/connect/ssh/etc. must be denied unconditionally -- this is not
        an allow-list check, so it isn't affected by what an API key's
        command_list permits."""
        check = Verifycommand.validate_service_mode_restrictions
        ban = 'Legacy commands'
        for cmd in (
            'rotate --match ".*" --force --plugin ssh --host 1.2.3.4 --port 22',
            'rotate RECORD_UID',
            'connect RECORD_UID',
            'ssh RECORD_UID',
            'ssh-agent list',
            'rdp RECORD_UID',
            'rsync',
            'set var value',
            'echo hello',
            'mysql RECORD_UID',
            'postgresql RECORD_UID',
            'run-as -r RECORD_UID --application cmd.exe',
            'supershell',
            'ss',
        ):
            with self.subTest(cmd=cmd):
                err = check(_tokens(cmd))
                self.assertIsNotNone(err)
                self.assertIn(ban, err)

        # Aliases checked before cli expansion (r -> rotate, pg -> postgresql).
        self.assertIn(ban, check(_tokens('r --match ".*" --force --host 1.2.3.4 --port 22')))
        self.assertIn(ban, check(_tokens('pg RECORD_UID')))

        # Unrelated commands remain unaffected.
        self.assertIsNone(check(_tokens('get RECORD_UID')))
        self.assertIsNone(check(_tokens('record-add --title t -rt login login=user')))

    def test_double_dash_blocked_everywhere(self):
        """'--' used to desync position-based checks (pam tunnel verb, pam project path)."""
        check = Verifycommand.validate_service_mode_restrictions
        ban = "'--'"
        for cmd in (
            'pam -- tunnel start uid --run id',
            'pam -- tunnel stop uid',
            'pam -- tunnel list',
            'pam -- t s uid',
            'pam -- project export -o /etc/passwd',
            'pam -- project import -f -etc/passwd',
            'get -- RECORD_UID',
        ):
            with self.subTest(cmd=cmd):
                err = check(_tokens(cmd))
                self.assertIsNotNone(err)
                self.assertIn(ban, err)

        # Unrelated commands without a bare '--' token remain unaffected.
        self.assertIsNone(check(_tokens('pam tunnel edit uid')))
        self.assertIsNone(check(_tokens('get RECORD_UID')))

    def test_env_var_expansion_blocked_everywhere(self):
        """expand_cmd_args substitutes ${VARNAME} after this check runs, so it must be banned outright."""
        check = Verifycommand.validate_service_mode_restrictions
        ban = "'${VARNAME}'"
        for cmd in (
            "record-add --folder FOLDER_UID '${PAYLOAD}'",
            "record-add --field=${PAYLOAD}",
            "get ${last_record_uid}",
            "share-folder ${LAST_FOLDER_UID} -e a@b.com",
        ):
            with self.subTest(cmd=cmd):
                err = check(_tokens(cmd))
                self.assertIsNotNone(err)
                self.assertIn(ban, err)

        # Unrelated commands without ${...} syntax remain unaffected.
        self.assertIsNone(check(_tokens('get RECORD_UID')))
        self.assertIsNone(check(_tokens('record-add --title=x login=user')))
        # A single literal '$' or unmatched braces are not the ${VARNAME} pattern.
        self.assertIsNone(check(_tokens('record-add --field=$5.00')))

    def test_temp_path_leaf_symlink_is_not_containment(self):
        """A symlink planted at the temp-dir leaf must not escape containment."""
        request_temp_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, request_temp_dir, ignore_errors=True)
        outside_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, outside_dir, ignore_errors=True)

        link_path = os.path.join(request_temp_dir, 'escape.json')
        try:
            os.symlink(outside_dir, link_path)
        except OSError:
            self.skipTest('symlinks not supported in this environment')

        self.assertFalse(Verifycommand._is_service_temp_path(link_path, request_temp_dir))

    def test_is_record_file_attachment_arg(self):
        is_file = Verifycommand._is_record_file_attachment_arg
        self.assertTrue(is_file('file=@/tmp/x'))
        self.assertTrue(is_file("f.file='/path/service_config.json'"))
        self.assertTrue(is_file('file.MyDoc=/tmp/x'))
        self.assertTrue(is_file('f.file.doc=@/etc/passwd'))
        self.assertTrue(is_file('c.file.doc=@/etc/passwd'))
        self.assertFalse(is_file('login=user'))
        self.assertFalse(is_file('--title'))
        self.assertFalse(is_file('profile=x'))
        self.assertFalse(is_file('my.file=x'))  # not a file-type field after parse_field
        # record-add strips each field before parse_field: surrounding whitespace must not hide 'file='
        self.assertTrue(is_file(' file=@/tmp/x'))
        self.assertTrue(is_file('\tfile=@/tmp/x'))
        self.assertTrue(is_file('\n f.file=@/tmp/x '))
        self.assertTrue(is_file('F.FILE=@/tmp/x'))


class TestProtectedServiceConfigRecords(TestCase):
    """No Service Mode command may touch Service Mode's own config records by literal title or UID -- checked
    unconditionally for every command (not a curated list) so no current or future command can slip through."""

    PROTECTED_TITLE = 'Commander Service Mode Config'
    PROTECTED_UID = 'PROTECTED_UID_1234'

    def _check(self, cmd, protected_uids=None):
        return Verifycommand.validate_service_mode_protected_record_command(
            _tokens(cmd), protected_uids or {self.PROTECTED_UID}
        )

    def test_blocks_by_title_across_classic_commands(self):
        for cmd in (
            f'get "{self.PROTECTED_TITLE}"',
            f'g "{self.PROTECTED_TITLE}"',
            f'list "{self.PROTECTED_TITLE}"',
            f'l "{self.PROTECTED_TITLE}"',
            f'search "{self.PROTECTED_TITLE}"',
            f's "{self.PROTECTED_TITLE}"',
            f'record-update --record "{self.PROTECTED_TITLE}" title=x',
            f'ru --record "{self.PROTECTED_TITLE}" title=x',
            f'share-record "{self.PROTECTED_TITLE}" --email a@b.com',
            f'sr "{self.PROTECTED_TITLE}" --email a@b.com',
            f'rm "{self.PROTECTED_TITLE}"',
            f'share-folder --record "{self.PROTECTED_TITLE}" -e a@b.com',
            f'record-history "{self.PROTECTED_TITLE}"',
            f'clipboard-copy "{self.PROTECTED_TITLE}"',
            f'totp "{self.PROTECTED_TITLE}"',
            f'one-time-share "{self.PROTECTED_TITLE}"',
            f'ls "{self.PROTECTED_TITLE}"',
            f'tree "{self.PROTECTED_TITLE}"',
        ):
            with self.subTest(cmd=cmd):
                self.assertIsNotNone(self._check(cmd))

    def test_blocks_by_title_across_nsf_commands(self):
        for cmd in (
            f'nsf-get "{self.PROTECTED_TITLE}"',
            f'nsf-share-record "{self.PROTECTED_TITLE}" --email a@b.com',
            f'nsf-record-update --record "{self.PROTECTED_TITLE}" title=x',
            f'nsf-transfer-record "{self.PROTECTED_TITLE}" a@b.com',
            f'nsf-record-details "{self.PROTECTED_TITLE}"',
            f'nsf-rm "{self.PROTECTED_TITLE}"',
            f'nsf-move "{self.PROTECTED_TITLE}" root',
            f'nsf-ln "{self.PROTECTED_TITLE}" SomeFolder',
            f'nsf-shortcut keep "{self.PROTECTED_TITLE}"',
        ):
            with self.subTest(cmd=cmd):
                self.assertIsNotNone(self._check(cmd))

    def test_blocks_by_title_case_insensitive(self):
        self.assertIsNotNone(self._check('get "COMMANDER service MODE config"'))

    def test_blocks_by_uid_regardless_of_command(self):
        for cmd in (
            f'get {self.PROTECTED_UID}',
            f'list {self.PROTECTED_UID}',
            f'search {self.PROTECTED_UID}',
            f'record-update --record {self.PROTECTED_UID} title=x',
            f'share-record {self.PROTECTED_UID} --email a@b.com',
            f'share-folder --record {self.PROTECTED_UID} -e a@b.com',
            f'rm {self.PROTECTED_UID}',
            f'nsf-get {self.PROTECTED_UID}',
            f'nsf-transfer-record {self.PROTECTED_UID} a@b.com',
            # A command with no known relationship to records at all -- still
            # caught, since the check is unconditional, not command-specific.
            f'keep-alive {self.PROTECTED_UID}',
        ):
            with self.subTest(cmd=cmd):
                self.assertIsNotNone(self._check(cmd))

    def test_uid_match_is_case_sensitive(self):
        self.assertIsNone(self._check(f'get {self.PROTECTED_UID.lower()}'))

    def test_unrelated_title_and_uid_are_allowed(self):
        self.assertIsNone(self._check('get "My Normal Record"'))
        self.assertIsNone(self._check('rm SOME_OTHER_UID'))
        self.assertIsNone(self._check('record-add --title "My Normal Record"'))

    def test_no_protected_uids_still_blocks_by_title(self):
        err = Verifycommand.validate_service_mode_protected_record_command(
            _tokens(f'get "{self.PROTECTED_TITLE}"'), None
        )
        self.assertIsNotNone(err)

    def test_empty_tokens_returns_none(self):
        self.assertIsNone(Verifycommand.validate_service_mode_protected_record_command([]))

    def test_blocks_equals_form_uid(self):
        for cmd in (
            f'record-update --record={self.PROTECTED_UID} title=x',
            f'get --record-uid={self.PROTECTED_UID}',
            f'share-folder --record={self.PROTECTED_UID} -e a@b.com',
            f'share-folder -r={self.PROTECTED_UID} -e a@b.com',
        ):
            with self.subTest(cmd=cmd):
                self.assertIsNotNone(self._check(cmd))

    def test_blocks_equals_form_title(self):
        self.assertIsNotNone(
            self._check(f'record-update --record="{self.PROTECTED_TITLE}" title=x')
        )

    def test_equals_form_unrelated_value_is_allowed(self):
        self.assertIsNone(self._check('record-update --record=SOME_OTHER_UID title=x'))
        self.assertIsNone(self._check('record-update --title="My Normal Record" x=y'))

    def test_equals_form_with_no_value_does_not_crash(self):
        self.assertIsNone(self._check('get --record-uid='))


class TestServiceModeHostFileVariants(TestCase):
    """A host file outside the request's own temp dir is refused whatever the spelling of its path."""

    def setUp(self):
        self.host_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.host_dir, True)
        self.secret = os.path.join(self.host_dir, 'standin.txt')
        with open(self.secret, 'w') as f:
            f.write('Hello World\n')
        self.request_dir = tempfile.mkdtemp(prefix='keeper_svc_')
        self.addCleanup(shutil.rmtree, self.request_dir, True)

    def _error(self, command):
        tokens = Verifycommand.tokenize_service_command(command)
        return Verifycommand.validate_service_mode_restrictions(tokens, self.request_dir)

    def _assert_refused(self, command):
        self.assertIsNotNone(self._error(command), command)

    def test_record_add_file_field_spellings(self):
        for field in ('file=@{p}', ' file=@{p}', '\tfile=@{p}', 'F.FILE=@{p}', 'c.file.doc=@{p}'):
            with self.subTest(field=field):
                self._assert_refused(
                    f"record-add -t t -rt login --self-destruct 1h '{field.format(p=self.secret)}'")

    def test_record_update_file_field_with_leading_space(self):
        self._assert_refused(f"record-update -r UID ' file=@{self.secret}'")

    def test_symlink_to_a_host_file(self):
        link = os.path.join(tempfile.mkdtemp(), 'innocent')
        self.addCleanup(shutil.rmtree, os.path.dirname(link), True)
        try:
            os.symlink(self.secret, link)
        except OSError:
            self.skipTest('symlinks not supported in this environment')
        self._assert_refused(f'pam rotation script add UID --script {link}')

    def test_symlink_inside_the_request_dir_pointing_out(self):
        link = os.path.join(self.request_dir, 'link.json')
        try:
            os.symlink(self.secret, link)
        except OSError:
            self.skipTest('symlinks not supported in this environment')
        self._assert_refused(f'pam rotation script add UID --script {link}')

    def test_relative_paths(self):
        cwd = os.getcwd()
        os.chdir(self.host_dir)
        self.addCleanup(os.chdir, cwd)
        for value in ('standin.txt', './standin.txt', f'../{os.path.basename(self.host_dir)}/standin.txt'):
            with self.subTest(value=value):
                self._assert_refused(f'pam rotation script add UID --script {value}')

    def test_home_relative_path(self):
        with mock.patch.dict(os.environ, {'HOME': self.host_dir, 'USERPROFILE': self.host_dir}):
            self._assert_refused('pam rotation script add UID --script ~/standin.txt')
            self._assert_refused("record-add -t t -rt login ' file=@~/standin.txt'")

    def test_traversal_out_of_the_request_dir(self):
        escape = os.path.join(self.request_dir, '..', os.path.basename(self.host_dir), 'standin.txt')
        self._assert_refused(f'pam rotation script add UID --script {escape}')
