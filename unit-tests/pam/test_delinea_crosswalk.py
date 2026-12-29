"""Crosswalk CSV round-trip, discovery and checks; NSF config lookup; secret grants."""

import csv
import json
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

from keepercommander import vault
from keepercommander.commands.pam_import import delinea_access
from keepercommander.error import CommandError, KeeperApiError
from keepercommander.importer.thycotic.pam import (
    AccessGrant,
    Crosswalk,
    CrosswalkAuditor,
    CrosswalkRow,
    DelineaPamClient,
    FindingCollector,
    Principal,
    PrincipalKind,
    RotationMapper,
    SecretGrantTarget,
    SecretPolicyResolver,
)
from keepercommander.importer.thycotic.pam.crosswalk import (
    DEFAULT_CROSSWALK,
    _escape_csv_formula,
    _skip_ignorable,

    _unescape_csv_formula,
)

sys.path.insert(0, os.path.dirname(__file__))
from _delinea_fixtures import items, secret  # noqa: E402


class _Client:
    """Tenant with one SSH changer (id 9) used by template 6007, plus one changer nobody maps."""

    def __init__(self):
        self.secrets = {
            1: secret(1, 'ok', 6007, items=items(machine='h', username='u', password='p')),
            2: secret(2, 'bad', 6007, items=items(username='u', port='ssh')),
        }
        self.sample_calls = []

    def list_secret_templates(self):
        return [{'id': 6007, 'name': 'Unix Account (SSH)', 'secretCount': 2}]

    def get_secret_template(self, template_id):
        return {'id': template_id, 'name': 'Unix Account (SSH)', 'passwordTypeId': 9}

    def list_password_types(self):
        return {
            9: {'passwordTypeId': 9, 'name': 'Unix Account (SSH)'},
            12: {'passwordTypeId': 12, 'name': '=Custom Changer'},
        }

    def get_password_type(self, type_id):
        return {'name': self.list_password_types()[type_id]['name'], 'customPort': 2222 if type_id == 9 else 0}

    def list_secrets_by_template(self, template_id, limit):
        self.sample_calls.append((template_id, limit))
        return [{'id': secret_id, 'name': row['name']} for secret_id, row in self.secrets.items()][:limit]

    def get_secret(self, secret_id):
        return self.secrets.get(secret_id)


class TestCrosswalk(unittest.TestCase):
    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.path = os.path.join(temp_dir.name, 'cw.csv')

    def write(self, text):
        with open(self.path, 'w', encoding='utf-8') as csv_file:
            csv_file.write(text)

    def test_discover_uses_custom_port_and_template_usage(self):
        rows = CrosswalkAuditor(_Client(), Crosswalk()).discover_changers()
        self.assertEqual([row.changer_name for row in rows], ['=Custom Changer', 'Unix Account (SSH)'])
        ssh = rows[1]
        self.assertEqual((ssh.templates, ssh.secret_count, ssh.mapping.port), (['Unix Account (SSH)'], 2, '2222'))
        self.assertIsNone(rows[0].mapping)

    def test_template_round_trip_escapes_formulas(self):
        rows = CrosswalkAuditor(_Client(), Crosswalk()).discover_changers()
        Crosswalk.write_crosswalk_csv(rows, self.path)
        with open(self.path, encoding='utf-8') as csv_file:
            text = csv_file.read()
        self.assertIn("'=Custom Changer", text)
        loaded = Crosswalk.load(self.path)
        self.assertNotIn('=custom changer', loaded._mappings)
        self.assertEqual(loaded.resolve('Unix Account (SSH)').port, '2222')

        self.write("changer_name,record_type,protocol\n'=Custom Changer,login,\n")
        self.assertEqual(Crosswalk.load(self.path).resolve('=Custom Changer').record_type, 'login')

    def test_load_rejects_bad_files(self):
        self.write('changer_name,protocol\nX,ssh\n')
        with self.assertRaisesRegex(ValueError, 'record_type'):
            Crosswalk.load(self.path)
        self.write('changer_name,record_type\nX,pamMachin\n')
        with self.assertRaisesRegex(ValueError, 'line 2.*pamMachin'):
            Crosswalk.load(self.path)
        with self.assertRaises(OSError):
            Crosswalk.load(self.path + '.missing')

    def test_load_rejects_invalid_rotation_protocol_and_port(self):
        self.write('changer_name,record_type,rotation\nUnix Account (SSH),pamMachine,genral\n')
        with self.assertRaisesRegex(ValueError, 'rotation.*"genral"'):
            Crosswalk.load(self.path)
        self.write('changer_name,record_type,protocol\nUnix Account (SSH),pamMachine,ssl\n')
        with self.assertRaisesRegex(ValueError, 'protocol.*"ssl"'):
            Crosswalk.load(self.path)
        self.write('changer_name,record_type,port\nUnix Account (SSH),pamMachine,ssh\n')
        with self.assertRaisesRegex(ValueError, 'port.*"ssh"'):
            Crosswalk.load(self.path)

    def test_builtin_aliases_for_former_empty_csv_rows(self):
        crosswalk = Crosswalk()
        entra = crosswalk.resolve('Entra ID Password')
        self.assertEqual((entra.record_type, entra.port), ('login', '443'))
        win_ps = crosswalk.resolve('Windows Account (Powershell)')
        self.assertEqual(
            (win_ps.record_type, win_ps.protocol, win_ps.port, win_ps.operating_system),
            ('pamMachine', 'rdp', '5986', 'windows'))
        self.assertEqual(crosswalk.resolve('TeraDataDB account').port, '1025')
        self.assertEqual(crosswalk.resolve('Okta Account').record_type, 'login')
        self.assertEqual(crosswalk.resolve('Nutanix Prism Central Account').port, '9440')
        self.assertEqual(crosswalk.resolve('Splunk account').port, '8089')

    def test_load_keeps_builtin_defaults_for_sentinel_port(self):
        self.write(
            'changer_name,record_type,rotation,protocol,port,operating_system\n'
            "Windows Account,pamMachine,general,rdp,'-1,windows\n"
            "Entra ID Password,login,,,'-1,\n"
        )
        loaded = Crosswalk.load(self.path)
        windows = loaded.resolve('Windows Account')
        self.assertEqual((windows.port, windows.connection_port), ('5986', '3389'))
        self.assertEqual(loaded.resolve('Entra ID Password').port, '443')

    def test_repo_crosswalk_csv_fills_former_gaps(self):
        root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
        path = os.path.join(root, 'crosswalk.csv')
        if not os.path.isfile(path):
            self.skipTest('crosswalk.csv not at repo root')
        loaded = Crosswalk.load(path)
        self.assertEqual(loaded.resolve('Entra ID Password').port, '443')
        windows = loaded.resolve('Windows Account')
        self.assertEqual((windows.port, windows.connection_port), ('5986', '3389'))
        self.assertEqual(loaded.resolve('Active Directory Account').port, '636')
        self.assertEqual(loaded.resolve('Windows Account (Powershell)').protocol, 'rdp')
        self.assertNotEqual(loaded.resolve('Unix Account Custom (SSH)').port, '-1')

    def test_check_samples_secrets_and_reports_problems(self):
        client = _Client()
        auditor = CrosswalkAuditor(client, Crosswalk())
        rows = auditor.discover_changers()
        checks = auditor.validate_samples(rows, 5)
        self.assertEqual(client.sample_calls, [(6007, 5)])
        by_name = {check.secret_name: check for check in checks}
        self.assertTrue(by_name['ok'].is_valid)
        self.assertEqual(
            set(by_name['bad'].problems),
            {'no host', 'port is not a valid port (1-65535)', 'no password or private key'},
        )
        self.assertEqual(auditor.validate_samples(rows, 0), [])
        self.assertEqual(auditor.validate_samples([CrosswalkRow(1, 'unused')], 3), [])

    def test_windows_port_is_management_and_connection(self):
        windows = DEFAULT_CROSSWALK['windows account']
        self.assertEqual((windows.port, windows.connection_port, windows.protocol), ('5986', '3389', 'rdp'))
        overridden = Crosswalk().resolve('Windows Account', {'customPort': 5985})
        self.assertEqual((overridden.port, overridden.connection_port), ('5985', '3389'))

    def test_connection_port_round_trip(self):
        row = CrosswalkRow(3, 'Windows Account', templates=['Windows Account'], secret_count=1,
                           mapping=DEFAULT_CROSSWALK['windows account'])
        Crosswalk.write_crosswalk_csv([row], self.path)
        with open(self.path, encoding='utf-8') as csv_file:
            header = csv_file.readline()
        self.assertIn('connection_port', header)
        loaded = Crosswalk.load(self.path).resolve('Windows Account')
        self.assertEqual((loaded.port, loaded.connection_port), ('5986', '3389'))

    def test_directory_domain_counts_as_host(self):
        mapping = DEFAULT_CROSSWALK['active directory account']
        present = secret(1, 'ad', items=items(domain='corp.local', username='u', password='p'))
        missing = secret(2, 'ad', items=items(username='u', password='p'))
        self.assertNotIn('no host', CrosswalkAuditor._find_mapping_problems(mapping, present))
        self.assertIn('no host', CrosswalkAuditor._find_mapping_problems(mapping, missing))


class TestCsvFormulaEscaping(unittest.TestCase):
    UNSAFE = (
        '=1+1', '+1', '-1', '@SUM(A1)', ' =x',
        '\n=1+1', '\r\n=1+1', '\x0b@SUM(A1)', '\x0c+1', '\u00a0=x',
        '\x00=cmd', '\x01=cmd', '\x1b-1', '\x7f=x', '\x81=x', '\x9f@x',
        '\tfoo', '\rfoo',
    )
    SAFE = ('', 'plain', 'Unix Account (SSH)', 'a=b', "it's", '\x01plain')

    def test_skip_ignorable_returns_first_significant_index(self):
        self.assertEqual(_skip_ignorable(''), 0)
        self.assertEqual(_skip_ignorable('abc'), 0)
        self.assertEqual(_skip_ignorable(' \n\x01\x7f\x85=x'), 5)
        self.assertEqual(_skip_ignorable('\n\t '), 3)
        self.assertEqual(_skip_ignorable('ab  c', 2), 4)
        self.assertEqual(_skip_ignorable('abc', 10), 10)

    def test_skip_ignorable_rejects_negative_start(self):
        with self.assertRaises(ValueError):
            _skip_ignorable('abc', -1)

    def test_escape_prefixes_unsafe_values(self):
        for value in self.UNSAFE:
            with self.subTest(value=value):
                self.assertEqual(_escape_csv_formula(value), "'" + value)

    def test_escape_leaves_safe_values(self):
        for value in self.SAFE:
            with self.subTest(value=value):
                self.assertEqual(_escape_csv_formula(value), value)
        self.assertEqual(_escape_csv_formula(None), '')
        self.assertEqual(_escape_csv_formula(42), '42')

    def test_unescape_reverses_escape(self):
        for value in self.UNSAFE:
            with self.subTest(value=value):
                self.assertEqual(_unescape_csv_formula(_escape_csv_formula(value)), value)

    def test_unescape_keeps_quote_on_non_formula(self):
        self.assertEqual(_unescape_csv_formula("'plain"), "'plain")
        self.assertEqual(_unescape_csv_formula('  plain  '), 'plain')
        self.assertEqual(_unescape_csv_formula(None), '')

    def test_csv_file_round_trip_guards_control_prefixed_names(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        path = os.path.join(temp_dir.name, 'cw.csv')
        names = ('\n=HYPERLINK("x")', '\x01=cmd', '\x0b@SUM(A1)')
        rows = [CrosswalkRow(i, name, templates=[name], secret_count=1, mapping=None)
                for i, name in enumerate(names, 1)]
        Crosswalk.write_crosswalk_csv(rows, path)
        with open(path, encoding='utf-8', newline='') as csv_file:
            exported = list(csv.DictReader(csv_file))
        for name, row in zip(names, exported):
            with self.subTest(name=name):
                self.assertEqual(row['changer_name'], "'" + name)
                self.assertEqual(row['templates'], "'" + name)


class TestSecretsForTemplate(unittest.TestCase):
    def test_reads_one_page(self):
        auth = mock.Mock()
        auth.thycotic_entity.return_value = {'records': [{'id': 1}, 'junk', {'id': 2}, {'id': 3}]}
        client = DelineaPamClient(auth)
        self.assertEqual(client.list_secrets_by_template(6007, 2), [{'id': 1}, {'id': 2}])
        self.assertIn('filter.secretTemplateIds=6007', auth.thycotic_entity.call_args[0][0])
        self.assertIn('take=2', auth.thycotic_entity.call_args[0][0])
        self.assertEqual(client.list_secrets_by_template(6007, 0), [])
        auth.thycotic_entity.return_value = None
        self.assertEqual(client.list_secrets_by_template(6007, 2), [])


class TestProjectConfigUids(unittest.TestCase):
    @staticmethod
    def typed(version, title):
        record = vault.TypedRecord(version=version)
        record.title = title
        return record

    def test_matches_title_and_suffix_on_pam_configurations_only(self):
        records = {
            'a': self.typed(6, 'Proj Configuration'),
            'b': self.typed(6, 'proj configuration #2'),
            'c': self.typed(6, 'Proj Configuration Old'),
            'd': self.typed(3, 'Proj Configuration'),
            'e': None,
            'f': mock.Mock(version=6, title='Proj Configuration'),
        }
        with mock.patch.object(delinea_access, 'iter_accessible_record_uids', return_value=iter(records)), \
                mock.patch.object(delinea_access, 'load_pam_record', side_effect=lambda _params, uid: records[uid]):
            self.assertEqual(delinea_access.project_config_uids(mock.Mock(), 'Proj'), {'a', 'b'})

    def test_skips_non_v6_cached_records_without_decrypting(self):
        params = mock.Mock(
            record_cache={
                'non_pam': {'version': 3, 'data_unencrypted': json.dumps({'title': 'Proj Configuration'})},
                'pam_cfg': {'version': 6, 'data_unencrypted': json.dumps({'title': 'Proj Configuration'})},
            },
            nested_share_records={},
            nested_share_record_data={},
        )
        config_record = self.typed(6, 'Proj Configuration')
        with mock.patch.object(delinea_access, 'load_pam_record', return_value=config_record) as loader:
            found = delinea_access.project_config_uids(params, 'Proj')
        self.assertEqual(found, {'pam_cfg'})
        loader.assert_called_once_with(params, 'pam_cfg')


class TestDelineaAccessGrantsAndFallback(unittest.TestCase):
    def test_locate_record_uid_rejects_ambiguous_titles(self):
        params = mock.Mock(
            folder_cache={'f1': types.SimpleNamespace(name='Servers - Users', parent_uid='p1')},
            nested_share_folders={},
            record_cache={
                'r1': {'data_unencrypted': json.dumps({'title': 'root'})},
                'r2': {'data_unencrypted': json.dumps({'title': 'root'})},
            },
        )
        with mock.patch.object(delinea_access, 'get_folder_record_uids', return_value=['r1', 'r2']):
            self.assertIsNone(delinea_access.locate_record_uid(params, 'Servers', 'root'))
        with mock.patch.object(delinea_access, 'get_folder_record_uids', return_value=['r1']):
            self.assertEqual(delinea_access.locate_record_uid(params, 'Servers', 'root'), 'r1')

    def test_secret_grants_resolve_matching_user_and_resource_titles(self):
        params = mock.Mock(
            folder_cache={
                'users': types.SimpleNamespace(name='Servers - Users', parent_uid='p1'),
                'resources': types.SimpleNamespace(name='Servers - Resources', parent_uid='p1'),
            },
            nested_share_folders={},
            record_cache={
                'user-root': {'data_unencrypted': json.dumps({'title': 'root'})},
                'resource-root': {'data_unencrypted': json.dumps({'title': 'root'})},
                'parent-root': {'data_unencrypted': json.dumps({'title': 'root'})},
            },
        )
        target = SecretGrantTarget(
            secret_id=1,
            record_title='root',
            folder_name='Servers',
            resource_title='root',
            folder_uid='p1',
        )

        def records_for_folder(_params, folder_uid):
            return {
                'p1': ['parent-root'],
                'users': ['user-root'],
                'resources': ['resource-root'],
            }.get(folder_uid, [])

        with mock.patch.object(
            delinea_access, 'get_folder_record_uids', side_effect=records_for_folder,
        ):
            found = delinea_access._target_record_uids(params, target)
            self.assertEqual(found, ['user-root', 'resource-root'])

            # Pre-populated record_uid still resolves missing resource_uid.
            partial_target = SecretGrantTarget(
                secret_id=1,
                record_title='root',
                folder_name='Servers',
                resource_title='root',
                folder_uid='p1',
                record_uid='user-root',
            )
            self.assertEqual(
                delinea_access._target_record_uids(params, partial_target),
                ['user-root', 'resource-root'],
            )

            # Missing resource emits a finding even when record_uid is already set.
            findings = FindingCollector()
            missing_resource = SecretGrantTarget(
                secret_id=1,
                record_title='root',
                folder_name='Servers',
                resource_title='missing-res',
                folder_uid='p1',
                record_uid='user-root',
            )
            self.assertEqual(
                delinea_access._target_record_uids(params, missing_resource, findings=findings),
                ['user-root'],
            )
            self.assertEqual(len(findings), 1)
            self.assertIn('missing-res', list(findings)[0].item)

    def test_locate_record_uid_rejects_invalid_subfolder(self):
        with self.assertRaises(ValueError):
            delinea_access.locate_record_uid(mock.Mock(), 'Servers', 'root', subfolder='resouces')

    def test_grant_classic_checks_share_response_status(self):
        findings = FindingCollector()
        rejected_rs = types.SimpleNamespace(
            addSharedRecordStatus=[types.SimpleNamespace(status='error', message='denied')],
            updateSharedRecordStatus=[],
        )
        with mock.patch('keepercommander.commands.register.ShareRecordCommand.prep_request', return_value=object()), \
                mock.patch.object(delinea_access.api, 'communicate_rest', return_value=rejected_rs):
            ok = delinea_access._grant_classic(mock.Mock(), 'rec1', 'alice@example.com', 'viewer', findings, 'root/alice')
        self.assertFalse(ok)
        self.assertEqual(len(findings), 1)

        findings_empty = FindingCollector()
        empty_rs = types.SimpleNamespace(addSharedRecordStatus=[], updateSharedRecordStatus=[])
        with mock.patch('keepercommander.commands.register.ShareRecordCommand.prep_request', return_value=object()), \
                mock.patch.object(delinea_access.api, 'communicate_rest', return_value=empty_rs):
            ok = delinea_access._grant_classic(
                mock.Mock(), 'rec1', 'alice@example.com', 'viewer', findings_empty, 'root/alice'
            )
        self.assertFalse(ok)
        self.assertEqual(len(findings_empty), 1)

        findings_ok = FindingCollector()
        ok_rs = types.SimpleNamespace(
            addSharedRecordStatus=[types.SimpleNamespace(status='success', message='')],
            updateSharedRecordStatus=[],
        )
        with mock.patch('keepercommander.commands.register.ShareRecordCommand.prep_request', return_value=object()), \
                mock.patch.object(delinea_access.api, 'communicate_rest', return_value=ok_rs):
            ok = delinea_access._grant_classic(
                mock.Mock(), 'rec1', 'alice@example.com', 'viewer', findings_ok, 'root/alice'
            )
        self.assertTrue(ok)
        self.assertEqual(len(findings_ok), 0)

    def test_apply_secret_grants_batches_nsf_and_reports_classic_teams(self):
        findings = FindingCollector()
        target = SecretGrantTarget(
            secret_id=1,
            record_title='root',
            folder_name='Servers',
            record_uid='rec1',
            grants=[
                AccessGrant(Principal(PrincipalKind.USER, 10, 'alice', 'alice@example.com'), 'viewer'),
                AccessGrant(Principal(PrincipalKind.TEAM, 20, 'Ops'), 'content-manager'),
            ],
        )
        params = mock.Mock(user='owner@example.com')

        with mock.patch.object(delinea_access.api, 'sync_down'), \
                mock.patch.object(delinea_access, 'batch_create_record_shares_v3',
                                  side_effect=lambda _params, items: [(item, {'success': True}) for item in items]) as batch, \
                mock.patch.object(delinea_access, 'resolve_team_identifier', return_value=('team_uid', b'team')), \
                mock.patch.object(delinea_access, 'batch_upsert_record_accesses_v3',
                                  side_effect=lambda _params, items: [(item, {'success': True}) for item in items]) as team_batch:
            applied = delinea_access.apply_secret_grants(
                params, [target], True,
                lambda principal: ('alice@example.com' if principal.kind is PrincipalKind.USER else 'Ops'),
                findings,
            )
        self.assertEqual(applied, 2)
        batch.assert_called_once()
        team_batch.assert_called_once()

        classic_findings = FindingCollector()
        with mock.patch.object(delinea_access.api, 'sync_down'):
            applied_classic = delinea_access.apply_secret_grants(
                params,
                [SecretGrantTarget(
                    secret_id=1, record_title='root', folder_name='Servers', record_uid='rec1',
                    grants=[AccessGrant(Principal(PrincipalKind.TEAM, 20, 'Ops'), 'viewer')],
                )],
                False,
                lambda _params: 'Ops',
                classic_findings,
            )
        self.assertEqual(applied_classic, 0)
        self.assertTrue(any('classic mode' in finding.action for finding in classic_findings))

    def test_run_with_classic_fallback_narrows_exceptions(self):
        params = mock.Mock(record_cache={}, nested_share_records={}, nested_share_record_data={})
        findings = FindingCollector()
        with mock.patch.object(delinea_access.api, 'sync_down'):
            with self.assertRaises(RuntimeError):
                delinea_access.run_with_classic_fallback(
                    params, 'Proj', True,
                    mock.Mock(side_effect=RuntimeError('bug')),
                    findings,
                )
            with self.assertRaises(KeeperApiError):
                delinea_access.run_with_classic_fallback(
                    params, 'Proj', True,
                    mock.Mock(side_effect=KeeperApiError('session_expired', 'expired')),
                    findings,
                )
            used_nsf = delinea_access.run_with_classic_fallback(
                params, 'Proj', True,
                mock.Mock(side_effect=[CommandError('nsf', 'disabled'), None]),
                findings,
            )
        self.assertFalse(used_nsf)


class TestPrivilegedAccount(unittest.TestCase):
    def resolve(self, rpc, policy=None):
        client = mock.Mock()
        client.get_secret_rpc.return_value = rpc
        client.get_secret_template.return_value = None
        client.get_password_type.return_value = None
        client.list_sites.return_value = {}
        resolver = mock.Mock(spec=SecretPolicyResolver)
        resolver.resolve_policy_for_secret.return_value = policy
        found = RotationMapper(client, resolver, Crosswalk(), FindingCollector()).resolve_policy(
            secret(4, 'acct', folderId=5), None)
        return found, client

    def test_admin_id_is_read_from_rpc_when_a_policy_does_not_set_one(self):
        rpc = {
            'passwordTypeId': 9,
            'passwordTypeName': 'Unix Account (SSH)',
            'autoChangeEnabled': True,
            'privilegedAccountSecretId': '20',
        }
        policy = {'rpcItems': {'privilegedSecretId': {'policyApplyType': 'NotSet', 'value': None}}}
        found, _client = self.resolve(rpc, policy)
        self.assertEqual(found.admin_secret_id, 20)

    def test_enforced_policy_privileged_id_wins(self):
        rpc = {
            'passwordTypeId': 9,
            'passwordTypeName': 'Unix Account (SSH)',
            'privilegedAccountSecretId': 20,
        }
        policy = {'rpcItems': {'privilegedSecretId': {'policyApplyType': 'Enforced', 'value': 30}}}
        found, _client = self.resolve(rpc, policy)
        self.assertEqual(found.admin_secret_id, 30)

    def test_default_policy_schedule_is_unwrapped(self):
        weekly = {'scheduleType': 'Weekly', 'friday': True}
        rpc = {'passwordTypeId': 9, 'passwordTypeName': 'Unix Account (SSH)', 'autoChangeEnabled': True}
        policy = {'rpcItems': {'autoChangeSchedule': {'policyApplyType': 'Default', 'value': weekly}}}
        found, _client = self.resolve(rpc, policy=policy)
        self.assertEqual(found.schedule['cron'], RotationMapper.convert_schedule_to_cron(weekly))

    def test_enforced_policy_schedule_overrides_the_secret(self):
        weekly = {'scheduleType': 'Weekly', 'friday': True}
        daily = {'scheduleType': 'Days', 'days': 1}
        rpc = {
            'passwordTypeId': 9,
            'passwordTypeName': 'Unix Account (SSH)',
            'autoChangeEnabled': True,
            'autoChangeSchedule': daily,
        }
        policy = {'rpcItems': {'autoChangeSchedule': {'policyApplyType': 'Enforced', 'value': weekly}}}
        found, _client = self.resolve(rpc, policy=policy)
        self.assertEqual(found.schedule['cron'], RotationMapper.convert_schedule_to_cron(weekly))
        self.assertNotEqual(found.schedule['cron'], RotationMapper.convert_schedule_to_cron(daily))


class TestReadFailures(unittest.TestCase):
    def test_unreadable_sites_is_a_finding(self):
        client = mock.Mock()
        client.get_secret_rpc.return_value = {}
        client.get_secret_template.return_value = None
        client.get_password_type.return_value = None
        client.list_sites.side_effect = OSError('reset')
        findings = FindingCollector()
        resolver = mock.Mock(spec=SecretPolicyResolver)
        resolver.resolve_policy_for_secret.return_value = None
        RotationMapper(client, resolver, Crosswalk(), findings).resolve_policy(
            secret(4, 'acct', 6007, folderId=5, siteId=2), None)
        self.assertEqual([finding.item for finding in findings], ['sites'])


class TestUnmappedSchedule(unittest.TestCase):
    def test_schedule_type_without_cron_is_a_finding(self):
        client = mock.Mock()
        client.get_secret_rpc.return_value = {
            'passwordTypeId': 9,
            'passwordTypeName': 'Unix Account (SSH)',
            'autoChangeEnabled': True,
            'autoChangeSchedule': {'scheduleType': 'Hourly'},
        }
        client.get_secret_template.return_value = None
        client.get_password_type.return_value = None
        client.list_sites.return_value = {}
        findings = FindingCollector()
        resolver = mock.Mock(spec=SecretPolicyResolver)
        resolver.resolve_policy_for_secret.return_value = None
        policy = RotationMapper(client, resolver, Crosswalk(), findings).resolve_policy(
            secret(4, 'acct', folderId=5), {'expirationDayInterval': 0})
        self.assertEqual(policy.schedule, {'type': 'on-demand'})
        self.assertEqual([finding.category for finding in findings], ['Rotation schedule'])


if __name__ == '__main__':
    unittest.main()
