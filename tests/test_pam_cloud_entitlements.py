"""Entitlement definitions on PAM Cloud records: validation (the Gateway's rules) and `pam cloud entitlement`."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import MagicMock, patch

from keepercommander import vault
from keepercommander.commands.pam_cloud import entitlement_definitions as ed
from keepercommander.commands.pam_cloud.pam_cloud_credentials import PAMCloudCommand
from keepercommander.commands.pam_cloud.pam_cloud_entitlements import (
    PAMCloudEntitlementAddCommand,
    PAMCloudEntitlementCommand,
    PAMCloudEntitlementEditCommand,
    PAMCloudEntitlementListCommand,
    PAMCloudEntitlementRemoveCommand,
)
from keepercommander.commands.pam_import.base import PamCloudResourceObject
from keepercommander.error import CommandError

CMD_MODULE = 'keepercommander.commands.pam_cloud.pam_cloud_entitlements'
ED_MODULE = 'keepercommander.commands.pam_cloud.entitlement_definitions'


def definition(**over):
    base = {'id': 's3-builds', 'name': 'Build bucket', 'service': 's3', 'accessLevel': 'write',
            'resourceSelector': {'tags': [{'key': 'env', 'values': ['dev']}],
                                 'names': ['builds', 'arn:aws:s3:::logs-*'], 'exclude': ['builds-secret']}}
    base.update(over)
    return base


def selector(**sel):
    return definition(resourceSelector=sel)


def _record(record_type='pamCloudResource', uid='res-uid-1', title='AWS Prod'):
    record = vault.TypedRecord()
    record.record_uid = uid
    record.type_name = record_type
    record.title = title
    return record


class TestValidation(unittest.TestCase):

    def assertRefused(self, definitions, pattern=None):
        with self.assertRaises(CommandError) as ctx:
            ed.validate_entitlement_definitions(definitions)
        if pattern:
            self.assertRegex(ctx.exception.message, pattern)
        return ctx.exception

    def test_the_gateway_docs_example_is_valid(self):
        ed.validate_entitlement_definitions([definition()])
        ed.validate_entitlement_definitions([definition(aiAgentAccess='allowed', aiContext='use for CI artifacts')])
        ed.validate_entitlement_definitions([])

    def test_case_is_free_like_the_gateway(self):
        ed.validate_entitlement_definitions([definition(service='S3', accessLevel='Write', aiAgentAccess='BLOCKED')])

    def test_every_resource_must_be_asked_for(self):
        ed.validate_entitlement_definitions([selector(allResources=True, exclude=['arn:aws:ec2:::instance/i-1'])])
        ed.validate_entitlement_definitions([selector(tags=[{'key': 'env'}])])
        ed.validate_entitlement_definitions([selector(names=['builds'])])

    def test_a_missing_empty_or_ambiguous_selector_is_refused(self):
        base = {'id': 'e1', 'service': 'ec2', 'accessLevel': 'read'}
        self.assertRefused([base], 'resourceSelector is required')
        for sel, pattern in [({}, 'must choose'), ({'exclude': ['web-1']}, 'exclude alone'),
                             ({'allResources': False}, 'must choose'), ({'allResources': 'true'}, 'true or false'),
                             ({'allResources': 1}, 'true or false'),
                             ({'allResources': True, 'names': ['web-1']}, 'cannot be combined'),
                             ({'allResources': True, 'tags': [{'key': 'env'}]}, 'cannot be combined'),
                             ({'names': []}, 'must choose'), ({'names': None}, 'list of strings'),
                             ({'names': 'builds'}, 'list of strings'), ({'names': ['']}, 'non-empty')]:
            with self.subTest(sel=sel):
                self.assertRefused([dict(base, resourceSelector=sel)], pattern)
        self.assertRefused([dict(base, resourceSelector=['builds'])], 'must be an object')

    def test_a_misspelt_selector_or_tag_field_is_refused(self):
        for sel in [{'tags': [{'key': 'env', 'value': ['dev']}]},
                    {'tags': [{'key': 'env', 'values': ['dev'], 'operator': 'not'}]},
                    {'names': ['builds'], 'excludes': ['builds-secret']},
                    {'allResources': True, 'exclusions': ['builds-secret']},
                    {'all_resources': True}]:
            with self.subTest(sel=sel):
                self.assertRefused([selector(**sel)], 'unknown')

    def test_a_misspelt_top_level_field_is_refused(self):
        self.assertRefused([definition(aiAgentAcess='blocked')], 'unknown field.*aiAgentAcess')

    def test_tags(self):
        self.assertRefused([selector(tags=[{'values': ['dev']}])], 'non-empty "key"')
        self.assertRefused([selector(tags=[{'key': 'env', 'values': 'dev'}])], 'list of strings')
        self.assertRefused([selector(tags=[{'key': 'env', 'values': [1]}])], 'list of strings')
        self.assertRefused([selector(tags=['env'])], 'object')
        self.assertRefused([selector(tags={'env': 'dev'})], 'list')

    def test_always_refused_services(self):
        for service in sorted(ed.BLOCKED_SERVICES) + ['IAM', 'Sts']:
            with self.subTest(service=service):
                self.assertRefused([definition(service=service)], 'cannot be granted')

    def test_user_directories_take_only_read(self):
        for service in ('cognito-idp', 'cognito-identity', 'ds', 'ds-data', 'workmail', 'sso-oauth'):
            with self.subTest(service=service):
                ed.validate_entitlement_definitions([definition(service=service, accessLevel='read')])
                self.assertRefused([definition(service=service, accessLevel='write')], 'only the read')
                self.assertRefused([definition(service=service, accessLevel='Admin')], 'only the read')

    def test_services_are_prefixes(self):
        for service in ('s3:GetObject', '', 'a b', 'x' * 65, None, 3):
            with self.subTest(service=service):
                self.assertRefused([definition(service=service)])

    def test_access_levels(self):
        for level in ('owner', '', None, 1):
            with self.subTest(level=level):
                self.assertRefused([definition(accessLevel=level)], 'accessLevel')

    def test_ai_agent_access(self):
        ed.validate_entitlement_definitions([definition(aiAgentAccess=None)])
        for value in ('deny', '', True, False, 1, ['allowed']):
            with self.subTest(value=value):
                self.assertRefused([definition(aiAgentAccess=value)], 'aiAgentAccess')

    def test_ids(self):
        self.assertRefused([{k: v for k, v in definition().items() if k != 'id'}], '"id" is required')
        self.assertRefused([definition(id='')], '"id" is required')
        self.assertRefused([definition(id=' s3')], 'space')
        self.assertRefused([definition(id='x' * 65)], 'at most 64')
        ed.validate_entitlement_definitions([definition(id='x' * 64)])
        self.assertRefused([definition(), definition(name='other')], 'more than once')
        ed.validate_entitlement_definitions([definition(), definition(id='S3-BUILDS')])

    def test_names_and_context_are_strings(self):
        self.assertRefused([definition(name=5)], '"name"')
        self.assertRefused([definition(aiContext={'x': 1})], '"aiContext"')
        ed.validate_entitlement_definitions([definition(name=None, aiContext=None)])

    def test_the_list_and_its_items(self):
        self.assertRefused({'entitlements': []}, 'must be a list')
        self.assertRefused(['s3'], 'must be an object')

    def test_selector_limits(self):
        over_names = [f'b{i}' for i in range(ed.MAX_SELECTOR_NAMES + 1)]
        long_name = 'b' * (ed.MAX_SELECTOR_NAME_LENGTH + 1)
        cases = {
            'tags': {'tags': [{'key': f'k{i}'} for i in range(ed.MAX_TAGS + 1)]},
            'tag values': {'tags': [{'key': 'env', 'values': [f'v{i}' for i in range(ed.MAX_TAG_VALUES + 1)]}]},
            'tag value length': {'tags': [{'key': 'env', 'values': ['v' * (ed.MAX_TAG_VALUE_LENGTH + 1)]}]},
            'tag key length': {'tags': [{'key': 'k' * (ed.MAX_TAG_KEY_LENGTH + 1)}]},
            'names': {'names': over_names},
            'exclude': {'names': ['b'], 'exclude': over_names},
            'name length': {'names': [long_name]},
            'exclude length': {'names': ['b'], 'exclude': [long_name]},
        }
        for label, sel in cases.items():
            with self.subTest(label):
                self.assertRefused([selector(**sel)], 'at most')

    def test_selector_at_the_limits(self):
        names = [f'b{i}' for i in range(ed.MAX_SELECTOR_NAMES - 1)] + ['b' * ed.MAX_SELECTOR_NAME_LENGTH]
        ed.validate_entitlement_definitions([selector(names=names, exclude=names)])
        ed.validate_entitlement_definitions([selector(
            tags=[{'key': f'k{i}', 'values': [f'v{j}' for j in range(ed.MAX_TAG_VALUES)]} for i in range(ed.MAX_TAGS)])])
        ed.validate_entitlement_definitions([selector(
            tags=[{'key': 'k' * ed.MAX_TAG_KEY_LENGTH, 'values': ['v' * ed.MAX_TAG_VALUE_LENGTH]}])])

    def test_what_does_not_fit_in_a_graph_edge_is_refused(self):
        names = ['n' * ed.MAX_SELECTOR_NAME_LENGTH] * 70
        self.assertRefused([selector(names=names)], 'a record holds at most')

    def test_the_error_names_the_entitlement(self):
        error = self.assertRefused([definition(id='ok'), definition(id='bad', accessLevel='owner')])
        self.assertIn('Entitlement "bad"', error.message)
        error = self.assertRefused([definition(id=None)])
        self.assertIn('Entitlement #1', error.message)


class TestHelpers(unittest.TestCase):

    def test_ai_agent_default_follows_the_access_level(self):
        self.assertEqual('allowed', ed.default_ai_agent_access(definition(accessLevel='read')))
        self.assertEqual('blocked', ed.default_ai_agent_access(definition(accessLevel='write')))
        self.assertEqual('blocked', ed.default_ai_agent_access(definition(accessLevel='admin')))
        self.assertEqual('allowed', ed.default_ai_agent_access(definition(accessLevel='admin', aiAgentAccess='Allowed')))
        self.assertEqual('blocked', ed.default_ai_agent_access(definition(accessLevel='read', aiAgentAccess='blocked')))

    def test_parse_content_like_the_gateway(self):
        self.assertEqual([definition()], ed.parse_entitlements_content([definition()]))
        self.assertEqual([definition()], ed.parse_entitlements_content({'entitlements': [definition(), 'x']}))
        self.assertEqual([], ed.parse_entitlements_content({'other': []}))
        self.assertEqual([], ed.parse_entitlements_content('text'))
        self.assertEqual([], ed.parse_entitlements_content(None))

    def test_find(self):
        definitions = [definition(id='a'), definition(id='b')]
        self.assertIs(definitions[1], ed.find_entitlement_definition(definitions, 'b'))
        self.assertIsNone(ed.find_entitlement_definition(definitions, 'B'))
        self.assertIsNone(ed.find_entitlement_definition(None, 'a'))

    def test_edit_permission(self):
        params = MagicMock(record_cache={'uid-a': {}}, nested_share_records={})
        with patch(f'{ED_MODULE}.api.resolve_record_write_path', return_value=None):
            self.assertIs(False, ed._can_edit(params, 'uid-a'))
        with patch(f'{ED_MODULE}.api.resolve_record_write_path', return_value={'record_uid': 'uid-a'}):
            self.assertIs(True, ed._can_edit(params, 'uid-a'))
        self.assertIsNone(ed._can_edit(params, 'uid-unknown'))
        with patch('keepercommander.commands.pam_import.nsf_helpers.nsf_record_can_edit', return_value=False):
            self.assertIs(False, ed._can_edit(params, 'uid-a'))

    def test_record_key_of_a_nested_share_folder_record(self):
        record = _record()
        record.record_key = None
        params = MagicMock(nested_share_records={record.record_uid: {'record_key_unencrypted': b'k' * 32}},
                           record_cache={})
        self.assertEqual(b'k' * 32, ed._record_key(params, record))
        params.nested_share_records = {}
        with self.assertRaisesRegex(CommandError, 'record key'):
            ed._record_key(params, record)

    def test_resolve_refuses_records_that_are_not_pam_cloud(self):
        with patch('keepercommander.commands.pam.vault_target.resolve_pam_record',
                   side_effect=[None, _record('pamMachine', title='Web 1')]):
            with self.assertRaisesRegex(CommandError, '"Web 1" is a pamMachine record.*only on PAM Cloud'):
                ed.resolve_pam_cloud_record(MagicMock(), 'Web 1')
        with patch('keepercommander.commands.pam.vault_target.resolve_pam_record', return_value=None):
            with self.assertRaisesRegex(CommandError, 'not found'):
                ed.resolve_pam_cloud_record(MagicMock(), 'nope')
        record = _record()
        with patch('keepercommander.commands.pam.vault_target.resolve_pam_record', return_value=record):
            self.assertIs(record, ed.resolve_pam_cloud_record(MagicMock(), 'AWS Prod'))


class CommandTestCase(unittest.TestCase):
    """The command modules with the graph replaced by an in-memory list."""

    def setUp(self):
        self.record = _record()
        self.stored = [definition(), definition(id='ec2-read', name=None, service='ec2', accessLevel='read',
                                                resourceSelector={'allResources': True})]
        self.writes = []

        def update(_params, record_uid, change):
            self.assertEqual(self.record.record_uid, record_uid)
            updated = change(json.loads(json.dumps(self.stored)))
            ed.validate_entitlement_definitions(updated)
            self.writes.append(updated)
            self.stored = updated
            return updated

        for target, kwargs in (('resolve_pam_cloud_record', {'return_value': self.record}),
                               ('load_entitlement_definitions', {'side_effect': lambda *_: self.stored}),
                               ('update_entitlement_definitions', {'side_effect': update})):
            patcher = patch(f'{CMD_MODULE}.{target}', **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.params = MagicMock()

    def run_command(self, command, argv):
        kwargs = vars(command.get_parser().parse_args(argv))
        out = io.StringIO()
        with redirect_stdout(out):
            result = command.execute(self.params, **kwargs)
        return result, out.getvalue()

    def json_file(self, content):
        fd, path = tempfile.mkstemp(suffix='.json')
        with os.fdopen(fd, 'w') as f:
            json.dump(content, f)
        self.addCleanup(os.remove, path)
        return path


class TestRegistration(unittest.TestCase):

    def test_registered_under_pam_cloud(self):
        cloud = PAMCloudCommand()
        self.assertIsInstance(cloud._commands['entitlement'], PAMCloudEntitlementCommand)
        self.assertEqual('entitlement', cloud._aliases['e'])
        group = PAMCloudEntitlementCommand()
        self.assertEqual(['list', 'add', 'edit', 'remove'], list(group._commands))

    def test_parsers_have_full_names_and_descriptions(self):
        for command, prog in ((PAMCloudEntitlementListCommand(), 'pam cloud entitlement list'),
                              (PAMCloudEntitlementAddCommand(), 'pam cloud entitlement add'),
                              (PAMCloudEntitlementEditCommand(), 'pam cloud entitlement edit'),
                              (PAMCloudEntitlementRemoveCommand(), 'pam cloud entitlement remove')):
            self.assertEqual(prog, command.get_parser().prog)
            self.assertTrue(command.get_parser().description)


class TestList(CommandTestCase):

    def test_json_prints_the_definitions_as_stored(self):
        result, _ = self.run_command(PAMCloudEntitlementListCommand(), ['AWS Prod', '--format', 'json'])
        self.assertEqual(self.stored, json.loads(result))

    def test_table(self):
        _, out = self.run_command(PAMCloudEntitlementListCommand(), ['AWS Prod'])
        self.assertIn('Entitlements of "AWS Prod"', out)
        for text in ('s3-builds', 'Build bucket', 'write', 'tag env=dev', 'builds-secret', 'blocked (default)',
                     'ec2-read', 'All resources', 'allowed (default)'):
            self.assertIn(text, out)

    def test_none(self):
        self.stored = []
        _, out = self.run_command(PAMCloudEntitlementListCommand(), ['AWS Prod'])
        self.assertIn('No entitlements are defined on "AWS Prod"', out)
        result, _ = self.run_command(PAMCloudEntitlementListCommand(), ['AWS Prod', '--format', 'json'])
        self.assertEqual([], json.loads(result))


class TestAdd(CommandTestCase):

    def test_builds_the_gateway_shape_from_the_options(self):
        self.stored = []
        _, out = self.run_command(PAMCloudEntitlementAddCommand(), [
            'AWS Prod', '--id', 'logs', '--name', 'Logs', '--service', 'Logs', '--access-level', 'READ',
            '--tag', 'env=dev', '--tag', 'env=test', '--tag', 'team', '--resource', 'app-*', '--resource', 'app-*',
            '--exclude', 'app-secret', '--ai-agent-access', 'blocked', '--ai-context', 'Application logs'])
        self.assertEqual([{
            'id': 'logs', 'name': 'Logs', 'service': 'logs', 'accessLevel': 'read',
            'resourceSelector': {'tags': [{'key': 'env', 'values': ['dev', 'test']}, {'key': 'team', 'values': []}],
                                 'names': ['app-*'], 'exclude': ['app-secret']},
            'aiAgentAccess': 'blocked', 'aiContext': 'Application logs'}], self.stored)
        self.assertIn('Entitlement "logs" added to "AWS Prod"', out)

    def test_all_resources(self):
        self.run_command(PAMCloudEntitlementAddCommand(), [
            'AWS Prod', '-i', 'dynamo', '-s', 'dynamodb', '-l', 'admin', '-a', '-x', 'arn:aws:dynamodb:::table/x'])
        self.assertEqual({'id': 'dynamo', 'service': 'dynamodb', 'accessLevel': 'admin',
                          'resourceSelector': {'allResources': True, 'exclude': ['arn:aws:dynamodb:::table/x']}},
                         self.stored[-1])

    def test_default_ai_agent_access_leaves_the_field_out(self):
        self.run_command(PAMCloudEntitlementAddCommand(), [
            'AWS Prod', '-i', 'x', '-s', 's3', '-l', 'read', '-a', '--ai-agent-access', 'default'])
        self.assertNotIn('aiAgentAccess', self.stored[-1])

    def test_missing_options(self):
        with self.assertRaisesRegex(CommandError, 'Missing --id, --service, --access-level, --all-resources'):
            self.run_command(PAMCloudEntitlementAddCommand(), ['AWS Prod'])
        with self.assertRaisesRegex(CommandError, 'Missing --all-resources, --tag or --resource'):
            self.run_command(PAMCloudEntitlementAddCommand(), ['AWS Prod', '-i', 'x', '-s', 's3', '-l', 'read'])
        self.assertEqual([], self.writes)

    def test_conflicting_selector_options(self):
        with self.assertRaisesRegex(CommandError, '--all-resources cannot be combined'):
            self.run_command(PAMCloudEntitlementAddCommand(),
                             ['AWS Prod', '-i', 'x', '-s', 's3', '-l', 'read', '-a', '-r', 'builds'])
        with self.assertRaisesRegex(CommandError, 'both with and without a value'):
            self.run_command(PAMCloudEntitlementAddCommand(),
                             ['AWS Prod', '-i', 'x', '-s', 's3', '-l', 'read', '-t', 'env', '-t', 'env=dev'])
        with self.assertRaisesRegex(CommandError, 'has no key'):
            self.run_command(PAMCloudEntitlementAddCommand(), ['AWS Prod', '-i', 'x', '-s', 's3', '-l', 'read',
                                                               '-t', '=dev'])

    def test_an_id_already_on_the_record_is_refused(self):
        with self.assertRaisesRegex(CommandError, '"s3-builds" is already defined'):
            self.run_command(PAMCloudEntitlementAddCommand(), ['AWS Prod', '-i', 's3-builds', '-s', 's3', '-l',
                                                               'read', '-a'])
        self.assertEqual([], self.writes)

    def test_the_gateway_rules_apply(self):
        with self.assertRaisesRegex(CommandError, 'cannot be granted'):
            self.run_command(PAMCloudEntitlementAddCommand(), ['AWS Prod', '-i', 'x', '-s', 'iam', '-l', 'read', '-a'])
        with self.assertRaisesRegex(CommandError, 'only the read'):
            self.run_command(PAMCloudEntitlementAddCommand(),
                             ['AWS Prod', '-i', 'x', '-s', 'cognito-idp', '-l', 'write', '-a'])
        self.assertEqual([], self.writes)

    def test_access_level_choices(self):
        with redirect_stdout(io.StringIO()), patch('sys.stderr', io.StringIO()):
            with self.assertRaises(SystemExit):
                PAMCloudEntitlementAddCommand().get_parser().parse_args(['AWS Prod', '-l', 'owner'])

    def test_file(self):
        path = self.json_file({'entitlements': [definition(id='a'), definition(id='b')]})
        _, out = self.run_command(PAMCloudEntitlementAddCommand(), ['AWS Prod', '--file', path])
        self.assertEqual(['s3-builds', 'ec2-read', 'a', 'b'], [d['id'] for d in self.stored])
        self.assertIn('Entitlements "a", "b" added', out)
        self.run_command(PAMCloudEntitlementAddCommand(), ['AWS Prod', '--file', self.json_file(definition(id='c'))])
        self.assertEqual('c', self.stored[-1]['id'])

    def test_file_errors(self):
        with self.assertRaisesRegex(CommandError, 'cannot be combined'):
            self.run_command(PAMCloudEntitlementAddCommand(), ['AWS Prod', '--file', 'x.json', '-s', 's3'])
        with self.assertRaisesRegex(CommandError, 'not found'):
            self.run_command(PAMCloudEntitlementAddCommand(), ['AWS Prod', '--file', '/no/such/file.json'])
        fd, bad = tempfile.mkstemp(suffix='.json')
        with os.fdopen(fd, 'w') as f:
            f.write('{not json')
        self.addCleanup(os.remove, bad)
        with self.assertRaisesRegex(CommandError, 'not valid JSON'):
            self.run_command(PAMCloudEntitlementAddCommand(), ['AWS Prod', '--file', bad])
        with self.assertRaisesRegex(CommandError, 'has no entitlement definitions'):
            self.run_command(PAMCloudEntitlementAddCommand(), ['AWS Prod', '--file', self.json_file([])])
        with self.assertRaisesRegex(CommandError, 'more than once'):
            self.run_command(PAMCloudEntitlementAddCommand(),
                             ['AWS Prod', '--file', self.json_file([definition(id='z'), definition(id='z')])])
        self.assertEqual([], self.writes)


class TestEdit(CommandTestCase):

    def test_changes_only_the_given_fields(self):
        _, out = self.run_command(PAMCloudEntitlementEditCommand(), ['AWS Prod', 's3-builds', '-l', 'read',
                                                                     '--ai-agent-access', 'allowed'])
        self.assertEqual(definition(accessLevel='read', aiAgentAccess='allowed'), self.stored[0])
        self.assertEqual('ec2-read', self.stored[1]['id'])
        self.assertIn('Entitlement "s3-builds" on "AWS Prod" updated', out)

    def test_selector_options_replace_their_part(self):
        self.run_command(PAMCloudEntitlementEditCommand(), ['AWS Prod', 's3-builds', '-r', 'other'])
        self.assertEqual({'tags': [{'key': 'env', 'values': ['dev']}], 'names': ['other'],
                          'exclude': ['builds-secret']}, self.stored[0]['resourceSelector'])
        self.run_command(PAMCloudEntitlementEditCommand(), ['AWS Prod', 's3-builds', '--clear-tags', '--clear-exclude'])
        self.assertEqual({'names': ['other']}, self.stored[0]['resourceSelector'])
        self.run_command(PAMCloudEntitlementEditCommand(), ['AWS Prod', 's3-builds', '--all-resources'])
        self.assertEqual({'allResources': True}, self.stored[0]['resourceSelector'])
        self.run_command(PAMCloudEntitlementEditCommand(), ['AWS Prod', 's3-builds', '-t', 'env=prod'])
        self.assertEqual({'tags': [{'key': 'env', 'values': ['prod']}]}, self.stored[0]['resourceSelector'])

    def test_empty_text_removes_name_and_context_and_default_removes_ai_access(self):
        self.stored[0].update(aiAgentAccess='allowed', aiContext='ctx')
        self.run_command(PAMCloudEntitlementEditCommand(), ['AWS Prod', 's3-builds', '-n', '', '--ai-context', '',
                                                            '--ai-agent-access', 'default'])
        for key in ('name', 'aiContext', 'aiAgentAccess'):
            self.assertNotIn(key, self.stored[0])

    def test_an_edit_that_breaks_a_rule_is_refused(self):
        with self.assertRaisesRegex(CommandError, 'exclude alone'):
            self.run_command(PAMCloudEntitlementEditCommand(), ['AWS Prod', 's3-builds', '--clear-tags',
                                                                '--clear-resources'])
        with self.assertRaisesRegex(CommandError, 'only the read'):
            self.run_command(PAMCloudEntitlementEditCommand(), ['AWS Prod', 's3-builds', '-s', 'workmail'])
        self.assertEqual([], self.writes)

    def test_unknown_id_and_nothing_to_change(self):
        with self.assertRaisesRegex(CommandError, '"nope" is not defined on "AWS Prod". Defined: s3-builds, ec2-read'):
            self.run_command(PAMCloudEntitlementEditCommand(), ['AWS Prod', 'nope', '-l', 'read'])
        with self.assertRaisesRegex(CommandError, 'Nothing to change'):
            self.run_command(PAMCloudEntitlementEditCommand(), ['AWS Prod', 's3-builds'])
        with self.assertRaisesRegex(CommandError, 'Give the id'):
            self.run_command(PAMCloudEntitlementEditCommand(), ['AWS Prod', '-l', 'read'])
        _, out = self.run_command(PAMCloudEntitlementEditCommand(), ['AWS Prod', 's3-builds', '-l', 'write'])
        self.assertIn('Nothing was saved', out)
        self.assertEqual([], self.writes)

    def test_file_replaces_every_definition(self):
        replacement = [definition(accessLevel='read'), definition(id='other-one')]
        _, out = self.run_command(PAMCloudEntitlementEditCommand(), ['AWS Prod', '--file', self.json_file(replacement)])
        self.assertEqual(replacement, self.stored)
        self.assertIn('Saved 2 entitlement definition(s) on "AWS Prod": 1 added, 1 changed, 1 removed', out)

    def test_file_with_other_options_is_refused(self):
        with self.assertRaisesRegex(CommandError, 'cannot be combined'):
            self.run_command(PAMCloudEntitlementEditCommand(), ['AWS Prod', 's3-builds', '--file', 'x.json'])
        with self.assertRaisesRegex(CommandError, 'cannot be combined'):
            self.run_command(PAMCloudEntitlementEditCommand(), ['AWS Prod', '--file', 'x.json', '--clear-tags'])


class TestRemove(CommandTestCase):

    def test_removes_the_ids(self):
        _, out = self.run_command(PAMCloudEntitlementRemoveCommand(), ['AWS Prod', 's3-builds'])
        self.assertEqual(['ec2-read'], [d['id'] for d in self.stored])
        self.assertIn('Entitlement "s3-builds" removed from "AWS Prod"', out)
        self.run_command(PAMCloudEntitlementRemoveCommand(), ['AWS Prod', 'ec2-read'])
        self.assertEqual([], self.stored)

    def test_an_unknown_id_removes_nothing(self):
        with self.assertRaisesRegex(CommandError, '"nope" is not defined.*Nothing was removed'):
            self.run_command(PAMCloudEntitlementRemoveCommand(), ['AWS Prod', 's3-builds', 'nope'])
        self.assertEqual([], self.writes)

    def test_needs_an_id(self):
        with redirect_stdout(io.StringIO()), patch('sys.stderr', io.StringIO()):
            with self.assertRaises(SystemExit):
                PAMCloudEntitlementRemoveCommand().get_parser().parse_args(['AWS Prod'])


class TestNotPamCloud(unittest.TestCase):

    def test_every_sub_command_refuses_other_records(self):
        machine = _record('pamMachine', title='Web 1')
        with patch('keepercommander.commands.pam.vault_target.resolve_pam_record', side_effect=lambda *a, **k: (
                None if k.get('rec_type') else machine)), \
                patch(f'{CMD_MODULE}.update_entitlement_definitions') as update, \
                patch(f'{CMD_MODULE}.load_entitlement_definitions') as load:
            for command, argv in ((PAMCloudEntitlementListCommand(), ['Web 1']),
                                  (PAMCloudEntitlementAddCommand(), ['Web 1', '-i', 'x', '-s', 's3', '-l', 'read',
                                                                     '-a']),
                                  (PAMCloudEntitlementEditCommand(), ['Web 1', 'x', '-l', 'read']),
                                  (PAMCloudEntitlementRemoveCommand(), ['Web 1', 'x'])):
                with self.subTest(command.get_parser().prog):
                    kwargs = vars(command.get_parser().parse_args(argv))
                    with self.assertRaisesRegex(CommandError, 'pamMachine record.*only on PAM Cloud'):
                        command.execute(MagicMock(), **kwargs)
            update.assert_not_called()
            load.assert_not_called()


class TestImport(unittest.TestCase):
    """`pam_settings.options.entitlements` of a pamCloudResource in `pam project import/extend`."""

    @staticmethod
    def _load(entitlements):
        return PamCloudResourceObject.load({
            'type': 'pamCloudResource', 'title': 'AWS Console', 'url': 'https://console.aws.amazon.com/',
            'pam_settings': {'options': {'entitlements': entitlements},
                             'connection': {'protocol': 'http', 'autofill_credentials': 'svc'}}})

    def test_valid_definitions_are_kept(self):
        self.assertEqual([definition()], self._load([definition()]).entitlements)
        self.assertEqual([definition()], self._load({'entitlements': [definition()]}).entitlements)
        self.assertIsNone(self._load([]).entitlements)

    def test_invalid_definitions_are_not_imported(self):
        with self.assertLogs(level='ERROR') as logs:
            obj = self._load([definition(), definition(id='bad', service='iam')])
        self.assertIsNone(obj.entitlements)
        self.assertIn('entitlements not imported', '\n'.join(logs.output))
        self.assertIn('Entitlement "bad"', '\n'.join(logs.output))

    def test_step2_writes_them_before_meta(self):
        from keepercommander.commands.pam_import import batch_step2
        obj = self._load([definition()])
        obj.uid = 'res-uid-1'
        calls = []
        tdag = MagicMock()
        tdag.set_resource_allowed.side_effect = lambda **_: calls.append('meta')
        with patch.object(batch_step2, 'write_entitlement_definitions_to_graph',
                          side_effect=lambda *a, **k: calls.append(('entitlements', a[2])) or True) as write, \
                patch('keepercommander.commands.pam_import.tunnel_setup.apply_tunnel_setup_batch'):
            batch_step2._run_step2_rbi(MagicMock(), tdag, obj, 'cfg-uid')
        write.assert_called_once()
        self.assertIs(tdag.linking_dag, write.call_args.args[3])
        self.assertEqual([('entitlements', [definition()]), 'meta'], calls)


if __name__ == '__main__':
    unittest.main()
