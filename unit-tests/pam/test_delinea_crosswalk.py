"""Crosswalk CSV round-trip, discovery and checks; NSF config lookup; unmapped rotation schedules."""

import os
import sys
import tempfile
import unittest
from unittest import mock

from keepercommander import vault
from keepercommander.commands.pam_import import delinea_access
from keepercommander.importer.thycotic.pam import (
    Crosswalk, CrosswalkRow, DelineaPamClient, FindingLog, RotationMapper, SecretPolicyResolver,
)
from keepercommander.importer.thycotic.pam.crosswalk import DEFAULT_CROSSWALK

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

    def secret_templates(self):
        return [{'id': 6007, 'name': 'Unix Account (SSH)', 'secretCount': 2}]

    def secret_template(self, template_id):
        return {'id': template_id, 'name': 'Unix Account (SSH)', 'passwordTypeId': 9}

    def password_types(self):
        return {9: {'passwordTypeId': 9, 'name': 'Unix Account (SSH)'},
                12: {'passwordTypeId': 12, 'name': '=Custom Changer'}}

    def password_type(self, type_id):
        return {'name': self.password_types()[type_id]['name'], 'customPort': 2222 if type_id == 9 else 0}

    def secrets_for_template(self, template_id, limit):
        self.sample_calls.append((template_id, limit))
        return [{'id': sid, 'name': row['name']} for sid, row in self.secrets.items()][:limit]

    def secret(self, secret_id):
        return self.secrets.get(secret_id)


class TestCrosswalk(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, 'cw.csv')

    def write(self, text):
        with open(self.path, 'w', encoding='utf-8') as fh:
            fh.write(text)

    def test_discover_uses_custom_port_and_template_usage(self):
        rows = Crosswalk().discover(_Client())
        self.assertEqual([r.changer_name for r in rows], ['=Custom Changer', 'Unix Account (SSH)'])
        ssh = rows[1]
        self.assertEqual((ssh.templates, ssh.secret_count, ssh.mapping.port), (['Unix Account (SSH)'], 2, '2222'))
        self.assertIsNone(rows[0].mapping)

    def test_template_round_trip_escapes_formulas(self):
        rows = Crosswalk().discover(_Client())
        Crosswalk.write_template(rows, self.path)
        with open(self.path, encoding='utf-8') as fh:
            text = fh.read()
        self.assertIn("'=Custom Changer", text)
        loaded = Crosswalk.load(self.path)
        self.assertNotIn('=custom changer', loaded.mappings)          # unmapped row has no record_type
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
        # Discover CSVs use Delinea's -1 "no custom port" sentinel and often omit
        # connection_port; loading must not wipe built-in management/RDP ports.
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
        crosswalk = Crosswalk()
        rows = crosswalk.discover(client)
        checks = crosswalk.check(client, rows, 5)
        self.assertEqual(client.sample_calls, [(6007, 5)])
        by_name = {c.secret_name: c for c in checks}
        self.assertTrue(by_name['ok'].ok)
        self.assertEqual(set(by_name['bad'].problems), {'no host', 'port is not numeric', 'no password'})
        self.assertEqual(crosswalk.check(client, rows, 0), [])
        self.assertEqual(crosswalk.check(client, [CrosswalkRow(1, 'unused')], 3), [])

    def test_windows_port_is_management_and_connection(self):
        windows = DEFAULT_CROSSWALK['windows account']
        self.assertEqual((windows.port, windows.connection_port, windows.protocol), ('5986', '3389', 'rdp'))
        overridden = Crosswalk().resolve('Windows Account', {'customPort': 5985})
        self.assertEqual((overridden.port, overridden.connection_port), ('5985', '3389'))

    def test_connection_port_round_trip(self):
        row = CrosswalkRow(3, 'Windows Account', templates=['Windows Account'], secret_count=1,
                           mapping=DEFAULT_CROSSWALK['windows account'])
        Crosswalk.write_template([row], self.path)
        with open(self.path, encoding='utf-8') as fh:
            header = fh.readline()
        self.assertIn('connection_port', header)
        loaded = Crosswalk.load(self.path).resolve('Windows Account')
        self.assertEqual((loaded.port, loaded.connection_port), ('5986', '3389'))

    def test_directory_domain_counts_as_host(self):
        mapping = DEFAULT_CROSSWALK['active directory account']
        present = secret(1, 'ad', items=items(domain='corp.local', username='u', password='p'))
        missing = secret(2, 'ad', items=items(username='u', password='p'))
        self.assertNotIn('no host', Crosswalk._problems(mapping, present))
        self.assertIn('no host', Crosswalk._problems(mapping, missing))


class TestSecretsForTemplate(unittest.TestCase):
    def test_reads_one_page(self):
        auth = mock.Mock()
        auth.thycotic_entity.return_value = {'records': [{'id': 1}, 'junk', {'id': 2}, {'id': 3}]}
        client = DelineaPamClient(auth)
        self.assertEqual(client.secrets_for_template(6007, 2), [{'id': 1}, {'id': 2}])
        self.assertIn('filter.secretTemplateId=6007', auth.thycotic_entity.call_args[0][0])
        self.assertIn('take=2', auth.thycotic_entity.call_args[0][0])
        self.assertEqual(client.secrets_for_template(6007, 0), [])
        auth.thycotic_entity.return_value = None
        self.assertEqual(client.secrets_for_template(6007, 2), [])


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
            'f': mock.Mock(version=6, title='Proj Configuration'),  # not a TypedRecord
        }
        with mock.patch.object(delinea_access, 'iter_accessible_record_uids', return_value=iter(records)), \
                mock.patch.object(delinea_access, 'load_pam_record', side_effect=lambda _p, uid: records[uid]):
            self.assertEqual(delinea_access.project_config_uids(mock.Mock(), 'Proj'), {'a', 'b'})


class TestPrivilegedAccount(unittest.TestCase):
    def resolve(self, rpc, script=None, policy=None):
        client = mock.Mock()
        client.secret_rpc.return_value = rpc
        client.rpc_script_secrets.return_value = script
        client.secret_template.return_value = None
        client.password_type.return_value = None
        client.sites.return_value = {}
        resolver = mock.Mock(spec=SecretPolicyResolver)
        resolver.policy_for.return_value = policy
        found = RotationMapper(client, resolver, Crosswalk(), FindingLog()).resolve(
            secret(4, 'acct', folderId=5), None)
        return found, client

    def test_admin_id_comes_from_rpc_script_secrets(self):
        rpc = {'passwordTypeId': 9, 'passwordTypeName': 'Unix Account (SSH)', 'autoChangeEnabled': True}
        found, client = self.resolve(rpc, {'privilegedAccountSecretId': 20})
        self.assertEqual(found.admin_secret_id, 20)
        client.rpc_script_secrets.assert_called_once_with(4)

    def test_admin_id_is_read_from_rpc_when_a_policy_does_not_set_one(self):
        rpc = {'passwordTypeId': 9, 'passwordTypeName': 'Unix Account (SSH)', 'autoChangeEnabled': True,
               'privilegedAccountSecretId': '20'}
        policy = {'rpcItems': {'privilegedSecretId': {'policyApplyType': 'NotSet', 'value': None}}}
        # rpc-script-secrets is always fetched; secret_rpc wins when script has no
        # privileged id / NotSet policy leaves the secret value.
        found, client = self.resolve(rpc, {}, policy)
        self.assertEqual(found.admin_secret_id, 20)
        client.rpc_script_secrets.assert_called_once_with(4)

    def test_enforced_policy_privileged_id_wins(self):
        rpc = {'passwordTypeId': 9, 'passwordTypeName': 'Unix Account (SSH)'}
        policy = {'rpcItems': {'privilegedSecretId': {'policyApplyType': 'Enforced', 'value': 30}}}
        found, _client = self.resolve(rpc, {'privilegedAccountSecretId': 20}, policy)
        self.assertEqual(found.admin_secret_id, 30)

    def test_default_policy_schedule_is_unwrapped(self):
        weekly = {'scheduleType': 'Weekly', 'friday': True}
        rpc = {'passwordTypeId': 9, 'passwordTypeName': 'Unix Account (SSH)', 'autoChangeEnabled': True}
        policy = {'rpcItems': {'autoChangeSchedule': {'policyApplyType': 'Default', 'value': weekly}}}
        found, _client = self.resolve(rpc, policy=policy)
        self.assertEqual(found.schedule['cron'], RotationMapper.schedule_to_cron(weekly))

    def test_enforced_policy_schedule_overrides_the_secret(self):
        weekly = {'scheduleType': 'Weekly', 'friday': True}
        daily = {'scheduleType': 'Days', 'days': 1}
        rpc = {'passwordTypeId': 9, 'passwordTypeName': 'Unix Account (SSH)', 'autoChangeEnabled': True,
               'autoChangeSchedule': daily}
        policy = {'rpcItems': {'autoChangeSchedule': {'policyApplyType': 'Enforced', 'value': weekly}}}
        found, _client = self.resolve(rpc, policy=policy)
        self.assertEqual(found.schedule['cron'], RotationMapper.schedule_to_cron(weekly))
        self.assertNotEqual(found.schedule['cron'], RotationMapper.schedule_to_cron(daily))


class TestReadFailures(unittest.TestCase):
    def test_unreadable_template_and_sites_are_findings(self):
        client = mock.Mock()
        client.secret_rpc.return_value = {}
        client.rpc_script_secrets.return_value = None
        client.secret_template.side_effect = OSError('reset')
        client.password_type.return_value = None
        client.sites.side_effect = OSError('reset')
        findings = FindingLog()
        resolver = mock.Mock(spec=SecretPolicyResolver)
        resolver.policy_for.return_value = None
        RotationMapper(client, resolver, Crosswalk(), findings).resolve(
            secret(4, 'acct', 6007, folderId=5, siteId=2), None)
        self.assertEqual(
            [finding.item for finding in findings],
            ['secret_template 6007', 'sites'])


class TestUnmappedSchedule(unittest.TestCase):
    def test_schedule_type_without_cron_is_a_finding(self):
        client = mock.Mock()
        client.secret_rpc.return_value = {'passwordTypeId': 9, 'passwordTypeName': 'Unix Account (SSH)',
                                          'autoChangeEnabled': True,
                                          'autoChangeSchedule': {'scheduleType': 'Hourly'}}
        client.secret_template.return_value = None
        client.password_type.return_value = None
        client.sites.return_value = {}
        findings = FindingLog()
        resolver = mock.Mock(spec=SecretPolicyResolver)
        resolver.policy_for.return_value = None
        policy = RotationMapper(client, resolver, Crosswalk(), findings).resolve(
            secret(4, 'acct', folderId=5), {'expirationDayInterval': 0})
        self.assertEqual(policy.schedule, {'type': 'on-demand'})
        self.assertEqual([f.category for f in findings], ['Rotation schedule'])


if __name__ == '__main__':
    unittest.main()