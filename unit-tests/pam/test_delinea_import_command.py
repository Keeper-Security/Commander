"""``pam project delinea-import``: folder selection, dry run / --output, redaction, and import flow."""

import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from unittest import mock

from keepercommander.error import CommandError
from keepercommander.importer.thycotic.pam import (
    Crosswalk,
    DelineaImportPlan,
    FindingCollector,
)
from keepercommander.importer.thycotic.pam.models import AccessGrant, Principal, PrincipalKind
from keepercommander.importer.thycotic.pam.parsers import normalize_folder_path
from keepercommander.importer.thycotic.nsf_acl import (
    REVOKED_ACCESS_SKIP_REASON,
    UNREADABLE_ACL_SKIP_REASON,
)
from keepercommander.importer.thycotic.pam.permission_mapper import (
    PermissionMapper,
    _exceeds_folder_role,
)
from keepercommander.importer.thycotic.pam.role_mapper import (
    DELINEA_PAM_FOLDER_TO_NSF,
    RoleResolver,
)
from keepercommander.commands.pam_import.delinea_import import (
    DEFAULT_IMPORT_JSON,
    DelineaImportOptions,
    DelineaImportOrchestrator,
    DelineaPAMImportCommand,
    DelineaRedactor,
    _folder_matches,
)

sys.path.insert(0, os.path.dirname(__file__))
from _delinea_fixtures import by_title, items, resources, secret  # noqa: E402

DELINEA_IMPORT = 'keepercommander.commands.pam_import.delinea_import'

SSH = {'passwordTypeId': 9, 'passwordTypeName': 'Unix Account (SSH)'}


class FakeClient:
    """``SecretServerClient`` double: two top-level folders, one SSH secret in each."""

    def __init__(self):
        self.folders_by_id = {
            5: {'id': 5, 'folderName': 'Servers', 'folderPath': '\\Servers'},
            6: {'id': 6, 'folderName': 'Other', 'folderPath': '\\Other'},
        }
        self.secrets = {
            1: secret(1, 'root', 6007, folderId=5, autoChangeEnabled=False,
                      items=items(machine='web01', username='root', password='secret-pw', private_key='PEM')),
            2: secret(2, 'svc', 6007, folderId=6, autoChangeEnabled=False,
                      items=items(machine='web02', username='svc', password='pw2')),
        }
        self.folder_permission_rows = {}
        self.secret_permission_rows = {}
        self.unreadable_entities = []
        self.list_folder_permissions = mock.Mock(
            side_effect=lambda folder_id: self.folder_permission_rows.get(folder_id, [])
        )

    def list_folders(self):
        return self.folders_by_id

    def list_users(self):
        return {10: {'userName': 'alice', 'emailAddress': 'alice@example.com'}}

    def list_groups(self):
        return {}

    def list_secret_ids(self, folder_ids):
        return [secret_id for secret_id, row in self.secrets.items() if row['folderId'] in folder_ids]

    def get_secret(self, secret_id):
        return self.secrets.get(secret_id)

    def list_secret_permissions(self, secret_id):
        return self.secret_permission_rows.get(secret_id, [])

    def get_secret_rpc(self, secret_id):
        return dict(SSH)

    def list_sites(self):
        return {}

    def get_secret_settings(self, _secret_id):
        return None

    def get_secret_policy(self, _policy_id):
        return None

    def get_folder(self, _folder_id):
        return None

    def get_secret_template(self, _template_id):
        return None

    def get_password_type(self, _type_id):
        return None

    def get_password_requirement(self, _req_id):
        return None

    def list_secret_templates(self):
        return []

    def list_secrets_by_template(self, _template_id, _limit):
        return []

    def list_password_types(self):
        return {}

class TestFolderMatches(unittest.TestCase):
    FOLDERS = [
        {'folderName': 'Servers', 'folderPath': '\\Servers'},
        {'folderName': 'Linux', 'folderPath': '\\Servers\\Linux'},
        {'folderName': 'ServersOld', 'folderPath': '\\ServersOld'},
        {'folderName': 'Databases', 'folderPath': ''},
        {'folderName': '', 'folderPath': ''},
    ]

    def _names(self, prefixes):
        wanted = [normalize_folder_path(prefix) for prefix in prefixes if prefix.strip()]
        return [folder['folderName'] for folder in self.FOLDERS if _folder_matches(folder, wanted)]

    def test_prefixes(self):
        cases = [
            (['Servers'], ['Servers', 'Linux']),
            (['Servers\\Linux'], ['Linux']),
            (['/servers/linux/'], ['Linux']),
            (['\\SERVERS'], ['Servers', 'Linux']),
            (['linux'], []),                              # does not over-match by bare name when folderPath exists
            (['Databases'], ['Databases']),               # path missing, name used
            (['Databases', 'ServersOld'], ['ServersOld', 'Databases']),
            (['Nope'], []),
        ]
        for prefixes, expected in cases:
            with self.subTest(prefixes=prefixes):
                self.assertEqual(self._names(prefixes), expected)

    def test_same_named_folders_under_different_parents_not_overselected(self):
        tree = [
            {'folderName': 'Prod', 'folderPath': '\\TeamA\\Prod'},
            {'folderName': 'Prod', 'folderPath': '\\TeamB\\Prod'},
        ]
        self.assertEqual(
            [folder['folderPath'] for folder in tree if _folder_matches(folder, [normalize_folder_path('TeamA\\Prod')])],
            ['\\TeamA\\Prod'],
        )
        self.assertEqual(
            [folder['folderPath'] for folder in tree if _folder_matches(folder, [normalize_folder_path('Prod')])],
            [],
        )

    def test_malformed_folder_entries_are_skipped(self):
        wanted = [normalize_folder_path('Servers')]
        self.assertFalse(_folder_matches(None, wanted))
        self.assertFalse(_folder_matches('Servers', wanted))
        self.assertTrue(_folder_matches(self.FOLDERS[0], wanted))


class TestOptionsParsing(unittest.TestCase):
    def test_rejects_invalid_crosswalk_check_and_supports_list_folders(self):
        with self.assertRaises(CommandError):
            DelineaImportOptions.from_kwargs({'server': '   '})
        with self.assertRaises(CommandError):
            DelineaImportOptions.from_kwargs({'server': 'ss', 'crosswalk_check': 'abc'})
        with self.assertRaises(CommandError):
            DelineaImportOptions.from_kwargs({'server': 'ss', 'crosswalk_check': True})
        with self.assertRaises(CommandError):
            DelineaImportOptions.from_kwargs({'server': 'ss', 'folders': 123})
        opts = DelineaImportOptions.from_kwargs({'server': 'ss', 'folders': ['Servers', '  ']})
        self.assertEqual(opts.folders, ['Servers'])


class TestDelineaImportOrchestrator(unittest.TestCase):
    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(temp_dir.name)
        self.client = FakeClient()
        self.params = mock.Mock(enterprise={'users': [{'username': 'alice@example.com'}]}, available_team_cache=[])

    def orchestrator(self, **options):
        return DelineaImportOrchestrator(self.params, self.client, DelineaImportOptions(server='ss', **options))

    @staticmethod
    def run_quiet(orchestrator):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            orchestrator.run()
        return out.getvalue()

    @staticmethod
    def read(path):
        with open(path, encoding='utf-8') as json_file:
            return json.load(json_file)

    def test_privileged_account_is_added_to_the_resource_users(self):
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.secrets[3] = secret(
            3, 'monthly', 6007, folderId=5, autoChangeEnabled=True,
            enableInheritPermissions=True,
            items=items(machine='monthlyRPC', username='svc', password='pw'))
        self.client.secrets[20] = secret(
            20, 'AdminUserRPC', 6007, folderId=99, enableInheritPermissions=True,
            items=items(machine='admin-host', username='domadm', password='admin-pw'))
        matching_acl = [
            {'userId': 10, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'},
        ]
        self.client.folder_permission_rows = {5: matching_acl, 99: matching_acl}
        original = self.client.get_secret_rpc

        def get_secret_rpc(secret_id):
            rpc = dict(original(secret_id))
            if secret_id in (1, 3):
                rpc['privilegedAccountSecretId'] = 20
            return rpc

        self.client.get_secret_rpc = get_secret_rpc
        orchestrator = self.orchestrator(folders=['Servers'])
        mapped = orchestrator.map(Crosswalk())
        by_host = {resource['title']: resource for resource in mapped.resources}
        self.assertEqual(set(by_host), {'web01', 'monthlyRPC'})
        self.assertEqual([user['title'] for user in mapped.users], ['AdminUserRPC'])
        admin = mapped.users[0]
        self.assertEqual((admin['login'], admin['password'], admin['folder_path']),
                         ('domadm', 'admin-pw', 'Servers/Servers - Users'))
        for host, account in (('web01', 'root'), ('monthlyRPC', 'monthly')):
            users = by_host[host]['users']
            self.assertEqual([user['title'] for user in users], [account])
            connection = by_host[host]['pam_settings']['connection']
            self.assertEqual(connection['launch_credentials'], account)
            self.assertEqual(connection['administrative_credentials'], 'AdminUserRPC')
        from keepercommander.commands.pam_import.edit import PAMProjectImportCommand
        doc = orchestrator.build_import_json(mapped, True)
        self.assertTrue(PAMProjectImportCommand._check_unique_titles(doc['pam_data']))

    def test_map(self):
        orchestrator = self.orchestrator(project_name='Proj', gateway='GW1', folders=['Servers'])
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web01'])
        self.assertEqual(list(mapped.folder_grants), ['Servers'])
        self.assertEqual(mapped.resources[0]['type'], 'pamMachine')
        document = orchestrator.build_import_json(mapped, False)
        self.assertEqual(document['project'], 'Proj')
        self.assertEqual(document['pam_configuration']['gateway_name'], 'GW1')
        self.assertEqual(document['pam_data']['resources'], mapped.resources)
        self.assertIsNot(document['pam_data']['resources'], mapped.resources)
        document['pam_data']['resources'][0]['users'][0]['password'] = 'changed'
        self.assertEqual(mapped.resources[0]['users'][0]['password'], 'secret-pw')

        orchestrator = self.orchestrator()
        document = orchestrator.build_import_json(orchestrator.map(Crosswalk()), False)
        self.assertNotIn('gateway_name', document['pam_configuration'])
        self.assertEqual(len(resources(document)), 2)

    def _map_changer(self, changer_name, secrets):
        self.client.secrets = secrets
        self.client.get_secret_rpc = lambda secret_id: {
            'passwordTypeId': 1, 'passwordTypeName': changer_name}
        orchestrator = self.orchestrator(folders=['Servers'])
        return orchestrator, orchestrator.map(Crosswalk())

    def test_windows_machine_keeps_winrm_port_and_rdp_connection(self):
        cases = [
            (items(machine='ws01', username='jane', password='pw', port='13389'), '13389'),
            (items(machine='ws01', username='jane', password='pw'), '3389'),
        ]
        for values, connection_port in cases:
            with self.subTest(connection_port=connection_port):
                _orchestrator, mapped = self._map_changer('Windows Account', {
                    1: secret(1, 'jane', folderId=5, autoChangeEnabled=False, items=values),
                })
                resource = mapped.resources[0]
                self.assertEqual((resource['type'], resource['host'], resource['port'],
                                  resource['operating_system']),
                                 ('pamMachine', 'ws01', '5986', 'Windows'))
                self.assertTrue(resource['ssl_verification'])
                connection = resource['pam_settings']['connection']
                self.assertEqual((connection['protocol'], connection['port']), ('rdp', connection_port))

    def test_directory_uses_domain_when_there_is_no_host(self):
        orchestrator, mapped = self._map_changer('Active Directory Account', {
            1: secret(1, 'corp admin', folderId=5, autoChangeEnabled=False,
                      items=items(domain='corp.local', username='jdoe', password='pw')),
            2: secret(2, 'ldap', folderId=5, autoChangeEnabled=False,
                      items=items(domain='corp.local', username='svc', password='pw', port='389')),
        })
        by_login = {resource['users'][0]['login']: resource for resource in mapped.resources}
        directory = by_login['jdoe@corp.local']
        self.assertEqual((directory['type'], directory['title'], directory['host'],
                          directory['domain_name'], directory['directory_type'], directory['port']),
                         ('pamDirectory', 'corp.local', 'corp.local', 'corp.local',
                          'active_directory', '636'))
        self.assertTrue(directory['use_ssl'])
        self.assertFalse(by_login['svc@corp.local']['use_ssl'])
        self.assertEqual(by_login['svc@corp.local']['port'], '389')
        self.assertFalse(any(finding.category == 'Host' for finding in orchestrator.findings))

    def test_same_host_merges_users(self):
        self.client.folder_permission_rows = {
            5: [{'userId': 10, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'}],
        }
        _orchestrator, mapped = self._map_changer('Unix Account (SSH)', {
            1: secret(1, 'root', folderId=5, autoChangeEnabled=False,
                      enableInheritPermissions=True,
                      items=items(machine='web01', username='root', password='a')),
            2: secret(2, 'svc', folderId=5, autoChangeEnabled=False,
                      enableInheritPermissions=True,
                      items=items(machine='WEB01', username='svc', password='b')),
        })
        self.assertEqual(len(mapped.resources), 1)
        self.assertEqual([user['title'] for user in mapped.resources[0]['users']], ['root', 'svc'])

    def test_different_port_stays_separate(self):
        _orchestrator, mapped = self._map_changer('Unix Account (SSH)', {
            1: secret(1, 'root', folderId=5, autoChangeEnabled=False,
                      items=items(machine='web01', username='root', password='a')),
            2: secret(2, 'svc', folderId=5, autoChangeEnabled=False,
                      items=items(machine='web01', username='svc', password='b', port='2222')),
        })
        self.assertEqual(sorted(resource['port'] for resource in mapped.resources), ['22', '2222'])

    def test_enabled_rotation_schedule_is_cron(self):
        weekly = {'scheduleType': 'Weekly', 'monday': True, 'startingOn': '2024-01-01T03:15:00'}
        self.client.secrets = {
            1: secret(1, 'root', folderId=5, autoChangeEnabled=True,
                      items=items(machine='web01', username='root', password='pw')),
        }
        self.client.get_secret_rpc = lambda secret_id: {
            'passwordTypeId': 9,
            'passwordTypeName': 'Unix Account (SSH)',
            'autoChangeEnabled': True,
            'autoChangeSchedule': weekly,
        }
        mapped = self.orchestrator(folders=['Servers']).map(Crosswalk())
        settings = mapped.resources[0]['users'][0]['rotation_settings']
        self.assertEqual(settings['enabled'], 'on')
        self.assertEqual(settings['schedule'], {'type': 'cron', 'cron': '0 15 3 ? * MON'})
        self.assertEqual(mapped.resources[0]['pam_settings']['options']['rotation'], 'on')

        self.client.get_secret_rpc = lambda secret_id: {
            'passwordTypeId': 9,
            'passwordTypeName': 'Unix Account (SSH)',
            'autoChangeEnabled': False,
            'autoChangeSchedule': weekly,
        }
        mapped = self.orchestrator(folders=['Servers']).map(Crosswalk())
        settings = mapped.resources[0]['users'][0]['rotation_settings']
        self.assertEqual(settings['enabled'], 'off')
        self.assertEqual(settings['schedule'], {'type': 'on-demand'})

    def test_map_warns_when_no_folder_matches(self):
        orchestrator = self.orchestrator(folders=['Nope', 'Nada'])
        with self.assertLogs(level='WARNING') as logs:
            self.assertEqual(orchestrator.map(Crosswalk()).resources, [])
        self.assertIn('Nope, Nada', logs.output[0])

    def test_map_records_finding_when_secret_cannot_be_read(self):
        """None/403-style secret reads must not be silent (M-5)."""
        self.client.get_secret = lambda secret_id: None if secret_id == 1 else self.client.secrets.get(secret_id)
        orchestrator = self.orchestrator(folders=['Servers'])
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual(mapped.resources, [])
        findings = {(finding.category, finding.item, finding.action) for finding in orchestrator.findings}
        self.assertIn(('Secret', '1', 'Could not be read'), findings)

    def test_map_records_finding_when_folder_id_is_invalid(self):
        self.client.secrets[1]['folderId'] = 'bad-id'
        self.client.list_secret_ids = lambda _fids: [1]
        orchestrator = self.orchestrator(folders=['Servers'])
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual(mapped.resources, [])
        self.assertTrue(any(
            finding.category == 'Secret' and finding.item == '1' and 'folderId' in finding.action
            for finding in orchestrator.findings
        ))

    def test_map_continues_when_folder_permissions_fail(self):
        """One folder ACL failure must not abort mapping; grants fail closed (M-5)."""
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.list_folder_permissions = mock.Mock(side_effect=RuntimeError('denied'))
        orchestrator = self.orchestrator(folders=['Servers'])
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web01'])
        self.assertEqual(mapped.folder_grants.get('Servers'), [])
        self.assertTrue(any(
            finding.category == 'Folder permissions' and finding.item == '5'
            for finding in orchestrator.findings))

    def test_map_continues_when_map_secret_raises(self):
        """A single map_secret failure skips that secret and keeps going (M-5)."""
        from keepercommander.importer.thycotic.pam import secret_mapper as sm

        self.client.secrets[3] = secret(
            3, 'ok', 6007, folderId=5, autoChangeEnabled=False,
            items=items(machine='web03', username='u', password='p'))
        orchestrator = self.orchestrator(folders=['Servers'])
        real = sm.SecretMapper.map_secret

        def map_secret(self, secret_obj, folder_name):
            if secret_obj.get('id') == 1:
                raise RuntimeError('boom')
            return real(self, secret_obj, folder_name)

        with mock.patch.object(sm.SecretMapper, 'map_secret', map_secret):
            mapped = orchestrator.map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web03'])
        self.assertTrue(any(
            finding.category == 'Secret' and finding.item == '1' and 'Could not be mapped' in finding.action
            for finding in orchestrator.findings))

    def test_nested_inheriting_folder_keeps_its_own_shared_folder(self):
        """A secret stays in its own folder even when that folder inherits permissions."""
        self.client.folders_by_id = {
            1: {'id': 1, 'folderName': 'Level1', 'folderPath': '\\Level1'},
            2: {'id': 2, 'folderName': 'Level2', 'folderPath': '\\Level1\\Level2',
                'parentFolderId': 1, 'inheritPermissions': True},
            3: {'id': 3, 'folderName': 'Level3', 'folderPath': '\\Level1\\Level2\\Level3',
                'parentFolderId': 2, 'inheritPermissions': False},
            4: {'id': 4, 'folderName': 'Level4', 'folderPath': '\\Level1\\Level2\\Level3\\Level4',
                'parentFolderId': 3, 'inheritPermissions': True},
            5: {'id': 5, 'folderName': 'Level5', 'folderPath': '\\Level1\\Level2\\Level3\\Level4\\Level5',
                'parentFolderId': 4, 'inheritPermissions': True},
        }
        self.client.secrets = {
            1: secret(1, 'Account1', 6007, folderId=3, autoChangeEnabled=False,
                      items=items(machine='res1', username='user1', password='p1')),
            2: secret(2, 'Account2', 6007, folderId=3, autoChangeEnabled=False,
                      items=items(machine='res2', username='user2', password='p2')),
            3: secret(3, 'Account3', 6007, folderId=5, autoChangeEnabled=False,
                      items=items(machine='res3', username='user3', password='p3')),
        }
        mapped = self.orchestrator().map(Crosswalk())
        self.assertEqual(sorted(mapped_resource['folder_path'] for mapped_resource in mapped.resources), [
            'Level3/Level3 - Resources',
            'Level3/Level3 - Resources',
            'Level5/Level5 - Resources',
        ])
        self.assertEqual(sorted(user['folder_path'] for resource in mapped.resources for user in resource['users']), [
            'Level3/Level3 - Users',
            'Level3/Level3 - Users',
            'Level5/Level5 - Users',
        ])
        self.assertEqual(sorted(mapped.folder_grants), ['Level3', 'Level5'])
        self.assertEqual(sorted(call.args[0] for call in self.client.list_folder_permissions.call_args_list), [3, 5])

    def test_same_name_folders_with_different_ids_stay_separate(self):
        """Two folders named alike under different parents get distinct shared folders and grants."""
        self.client.folders_by_id = {
            1: {'id': 1, 'folderName': 'Prod', 'folderPath': '\\TeamA\\Prod'},
            2: {'id': 2, 'folderName': 'Prod', 'folderPath': '\\TeamB\\Prod'},
        }
        self.client.secrets = {
            1: secret(1, 'Account1', 6007, folderId=1, autoChangeEnabled=False,
                      items=items(machine='res1', username='user1', password='p1')),
            2: secret(2, 'Account2', 6007, folderId=2, autoChangeEnabled=False,
                      items=items(machine='res2', username='user2', password='p2')),
            3: secret(3, 'Account3', 6007, folderId=1, autoChangeEnabled=False,
                      items=items(machine='res3', username='user3', password='p3')),
        }
        mapped = self.orchestrator().map(Crosswalk())
        paths = {resource['title']: resource['folder_path'] for resource in mapped.resources}
        self.assertEqual(paths['res1'], 'Prod/Prod - Resources')
        self.assertEqual(paths['res3'], 'Prod/Prod - Resources')
        self.assertEqual(paths['res2'], 'Prod #2/Prod #2 - Resources')
        self.assertEqual(sorted(mapped.folder_grants), ['Prod', 'Prod #2'])
        self.assertEqual(sorted(call.args[0] for call in self.client.list_folder_permissions.call_args_list), [1, 2])

    def test_folder_permissions_read_once_per_folder(self):
        self.client.secrets[3] = secret(3, 'root2', 6007, folderId=5, autoChangeEnabled=False,
                                        enableInheritPermissions=True,
                                        items=items(machine='web03', username='r', password='p'))
        row = {'userId': 10, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'}
        self.client.folder_permission_rows = {5: [row]}
        self.client.secret_permission_rows = {1: [dict(row, secretAccessRoleName='Owner')], 3: [row]}
        mapped = self.orchestrator().map(Crosswalk())
        self.assertEqual(sorted(call.args[0] for call in self.client.list_folder_permissions.call_args_list), [5, 6])
        self.assertEqual([grant.secret_id for grant in mapped.secret_grants], [1])
        self.assertEqual(len(mapped.folder_grants['Servers']), 1)

    def test_same_host_different_secret_acls_stay_separate_on_import(self):
        self.client.list_users = lambda: {
            10: {'userName': 'alice', 'emailAddress': 'alice@example.com'},
            11: {'userName': 'bob', 'emailAddress': 'bob@example.com'},
        }
        self.client.secrets = {
            1: secret(1, 'alice-login', 6007, folderId=5, autoChangeEnabled=False,
                      enableInheritPermissions=False,
                      items=items(machine='web01', username='alice', password='alice-secret')),
            2: secret(2, 'bob-login', 6007, folderId=5, autoChangeEnabled=False,
                      enableInheritPermissions=False,
                      items=items(machine='web01', username='bob', password='bob-secret')),
        }
        self.client.folder_permission_rows = {
            5: [{'userId': 10, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'}],
        }
        self.client.secret_permission_rows = {
            1: [{'userId': 10, 'secretAccessRoleName': 'View'}],
            2: [
                {'userId': 10, 'secretAccessRoleName': 'View'},
                {'userId': 11, 'secretAccessRoleName': 'View'},
            ],
        }
        mapped = self.orchestrator(folders=['Servers']).map(Crosswalk())
        self.assertEqual(len(mapped.resources), 2)
        by_user = {resource['users'][0]['title']: resource for resource in mapped.resources}
        self.assertEqual(by_user['alice-login']['users'][0]['password'], 'alice-secret')
        self.assertEqual(by_user['bob-login']['users'][0]['password'], 'bob-secret')
        self.assertNotEqual(by_user['alice-login']['title'], by_user['bob-login']['title'])
        grants = {grant.record_title: grant.resource_title for grant in mapped.secret_grants}
        self.assertEqual(grants['alice-login'], by_user['alice-login']['title'])
        self.assertEqual(grants['bob-login'], by_user['bob-login']['title'])
        self.assertTrue(all('_source_acl' not in resource for resource in mapped.resources))
        self.assertTrue(all('_source_secret_id' not in resource for resource in mapped.resources))

    def test_same_host_matching_inherited_acls_merge_on_import(self):
        self.client.secrets = {
            1: secret(1, 'alice-login', 6007, folderId=5, autoChangeEnabled=False,
                      enableInheritPermissions=True,
                      items=items(machine='web01', username='alice', password='alice-secret')),
            2: secret(2, 'bob-login', 6007, folderId=5, autoChangeEnabled=False,
                      enableInheritPermissions=True,
                      items=items(machine='web01', username='bob', password='bob-secret')),
        }
        row = {'userId': 10, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'}
        self.client.folder_permission_rows = {5: [row]}
        mapped = self.orchestrator(folders=['Servers']).map(Crosswalk())
        self.assertEqual(len(mapped.resources), 1)
        self.assertEqual(
            sorted(user['title'] for user in mapped.resources[0]['users']),
            ['alice-login', 'bob-login'],
        )

    def test_missing_inherit_flag_and_permission_error_stay_separate(self):
        row = {'userId': 10, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'}
        self.client.folder_permission_rows = {5: [row]}
        self.client.secrets = {
            1: secret(1, 'alice-login', 6007, folderId=5, autoChangeEnabled=False,
                      items=items(machine='web01', username='alice', password='alice-secret')),
            2: secret(2, 'bob-restricted', 6007, folderId=5, autoChangeEnabled=False,
                      items=items(machine='web01', username='bob', password='bob-secret')),
        }
        mapped = self.orchestrator(folders=['Servers']).map(Crosswalk())
        self.assertEqual(len(mapped.resources), 2)
        self.assertTrue(all('Restricted' in resource['folder_path'] for resource in mapped.resources))

        self.client.secrets = {
            1: secret(1, 'alice-login', 6007, folderId=5, autoChangeEnabled=False,
                      enableInheritPermissions=True,
                      items=items(machine='web01', username='alice', password='alice-secret')),
            2: secret(2, 'bob-restricted', 6007, folderId=5, autoChangeEnabled=False,
                      enableInheritPermissions=True,
                      items=items(machine='web01', username='bob', password='bob-secret')),
        }
        self.client.list_secret_permissions = mock.Mock(
            side_effect=lambda sid: [] if sid == 1 else (_ for _ in ()).throw(RuntimeError('HTTP 403'))
        )
        orchestrator = self.orchestrator(folders=['Servers'])
        mapped_err = orchestrator.map(Crosswalk())
        self.assertEqual(len(mapped_err.resources), 2)
        self.assertTrue(any(
            f.category == 'Secret permission' and f.item == 'bob-restricted'
            for f in orchestrator.findings
        ))

    def test_split_resources_sharing_admin_account_pass_unique_titles_and_check_admin_acl(self):
        self.client.list_users = lambda: {
            10: {'userName': 'alice', 'emailAddress': 'alice@example.com'},
            11: {'userName': 'bob', 'emailAddress': 'bob@example.com'},
            12: {'userName': 'secadmin', 'emailAddress': 'secadmin@example.com'},
        }
        self.client.secrets = {
            1: secret(1, 'alice-login', 6007, folderId=5, autoChangeEnabled=False,
                      enableInheritPermissions=False,
                      items=items(machine='web01', username='alice', password='alice-secret')),
            2: secret(2, 'bob-login', 6007, folderId=5, autoChangeEnabled=False,
                      enableInheritPermissions=False,
                      items=items(machine='web01', username='bob', password='bob-secret')),
            20: secret(20, 'SharedAdmin', 6007, folderId=5, autoChangeEnabled=False,
                       enableInheritPermissions=False,
                       items=items(machine='adm-host', username='domadm', password='adm-secret')),
        }
        self.client.secret_permission_rows = {
            1: [{'userId': 10, 'secretAccessRoleName': 'View'}],
            2: [{'userId': 11, 'secretAccessRoleName': 'View'}],
            20: [{'userId': 12, 'secretAccessRoleName': 'Owner'}],
        }
        self.client.get_secret_rpc = lambda secret_id: (
            {'passwordTypeId': 9, 'passwordTypeName': 'Unix Account (SSH)',
             'privilegedAccountSecretId': 20}
            if secret_id in (1, 2)
            else dict(SSH)
        )
        orchestrator = self.orchestrator(folders=['Servers'])
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual(len(mapped.resources), 2)
        self.assertEqual([u['title'] for u in mapped.users], ['SharedAdmin'])
        for resource in mapped.resources:
            self.assertEqual(
                resource['pam_settings']['connection']['administrative_credentials'],
                'SharedAdmin',
            )
            self.assertNotIn('SharedAdmin', [u['title'] for u in resource['users']])
        grant_by_id = {g.secret_id: g for g in mapped.secret_grants}
        self.assertIn(20, grant_by_id)
        self.assertEqual(grant_by_id[20].record_title, 'SharedAdmin')
        self.assertEqual(grant_by_id[20].resource_title, '')
        self.assertEqual([g.principal.email for g in grant_by_id[20].grants], ['secadmin@example.com'])
        from keepercommander.commands.pam_import.edit import PAMProjectImportCommand
        doc = orchestrator.build_import_json(mapped, True)
        self.assertTrue(PAMProjectImportCommand._check_unique_titles(doc['pam_data']))

    def test_cross_folder_shared_admin_checks_acl_in_every_folder(self):
        self.client.list_users = lambda: {
            10: {'userName': 'alice', 'emailAddress': 'alice@example.com'},
            12: {'userName': 'secadmin', 'emailAddress': 'secadmin@example.com'},
        }
        self.client.secrets = {
            1: secret(1, 's1', 6007, folderId=5, autoChangeEnabled=False,
                      enableInheritPermissions=False,
                      items=items(machine='web01', username='alice', password='pw1')),
            2: secret(2, 's2', 6007, folderId=6, autoChangeEnabled=False,
                      enableInheritPermissions=False,
                      items=items(machine='web02', username='alice', password='pw2')),
            20: secret(20, 'SharedAdmin', 6007, folderId=99, autoChangeEnabled=False,
                       enableInheritPermissions=False,
                       items=items(machine='adm-host', username='domadm', password='adm-secret')),
        }
        self.client.secret_permission_rows = {
            1: [{'userId': 10, 'secretAccessRoleName': 'View'}],
            2: [{'userId': 10, 'secretAccessRoleName': 'View'}],
            20: [{'userId': 12, 'secretAccessRoleName': 'Owner'}],
        }
        self.client.get_secret_rpc = lambda secret_id: (
            {'passwordTypeId': 9, 'passwordTypeName': 'Unix Account (SSH)',
             'privilegedAccountSecretId': 20}
            if secret_id in (1, 2)
            else dict(SSH)
        )
        orchestrator = self.orchestrator()
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual(
            [resource['title'] for resource in mapped.resources],
            ['web01', 'web02'],
        )
        for resource, account in zip(mapped.resources, ('s1', 's2')):
            self.assertEqual([user['title'] for user in resource['users']], [account])
            connection = resource['pam_settings']['connection']
            self.assertNotIn('administrative_credentials', connection)
        self.assertFalse(any(user.get('title') == 'SharedAdmin' for user in mapped.users))
        self.assertFalse(any(g.secret_id == 20 for g in mapped.secret_grants))
        self.assertTrue(any(
            finding.category == 'Secret permission'
            and 'Admin secret 20 was not nested.' in finding.action
            for finding in orchestrator.findings
        ))

    def test_promoted_rotating_admin_preserves_general_resource_and_flags_conflict(self):
        self.client.secrets = {
            1: secret(1, 'SharedAdmin', 6007, folderId=5, autoChangeEnabled=True,
                      enableInheritPermissions=False,
                      items=items(machine='adm-host', username='domadm', password='adm-secret')),
            2: secret(2, 'app-user', 6007, folderId=5, autoChangeEnabled=False,
                      enableInheritPermissions=False,
                      items=items(machine='web01', username='app', password='pw2')),
        }
        self.client.secret_permission_rows = {
            1: [{'userId': 10, 'secretAccessRoleName': 'Owner'}],
            2: [{'userId': 10, 'secretAccessRoleName': 'View'}],
        }
        self.client.get_secret_rpc = lambda secret_id: (
            {'passwordTypeId': 9, 'passwordTypeName': 'Unix Account (SSH)',
             'privilegedAccountSecretId': 1}
            if secret_id == 2
            else {'passwordTypeId': 9, 'passwordTypeName': 'Unix Account (SSH)',
                  'autoChangeEnabled': True}
        )
        mapped = self.orchestrator(folders=['Servers']).map(Crosswalk())
        self.assertEqual([u['title'] for u in mapped.users], ['SharedAdmin'])
        self.assertEqual(
            mapped.users[0]['rotation_settings']['resource'],
            'adm-host',
        )

        # Distinct non-empty rotation_settings must emit a conflict finding instead of silently picking one.
        orchestrator = self.orchestrator(folders=['Servers'])
        plan = DelineaImportPlan(
            resources=[
                {'title': 'r1', 'users': [{
                    'title': 'dup', 'type': 'pamUser', 'login': 'u', 'password': 'p',
                    'folder_path': 'Servers/Servers - Users',
                    'rotation_settings': {'rotation': 'general', 'enabled': 'on',
                                          'schedule': {'type': 'on-demand'}},
                }]},
                {'title': 'r2', 'users': [{
                    'title': 'dup', 'type': 'pamUser', 'login': 'u', 'password': 'p',
                    'folder_path': 'Servers/Servers - Users',
                    'rotation_settings': {'rotation': 'general', 'enabled': 'off',
                                          'schedule': {'type': 'on-demand'}},
                }]},
            ],
        )
        orchestrator._mapper._promote_shared_nested_users(plan)
        self.assertEqual(plan.users, [])
        self.assertTrue(any(
            f.category == 'Administrative credentials' and f.item == 'dup'
            for f in orchestrator.findings
        ))

    def test_end_to_end_split_grants_land_on_distinct_user_and_resource_uids(self):
        from keepercommander.commands.pam_import import delinea_access
        self.client.list_users = lambda: {
            10: {'userName': 'alice', 'emailAddress': 'alice@example.com'},
            11: {'userName': 'bob', 'emailAddress': 'bob@example.com'},
        }
        self.client.secrets = {
            1: secret(1, 'web01', 6007, folderId=5, autoChangeEnabled=False,
                      enableInheritPermissions=False,
                      items=items(machine='web01', username='alice', password='alice-secret')),
            2: secret(2, 'web01', 6007, folderId=5, autoChangeEnabled=False,
                      enableInheritPermissions=False,
                      items=items(machine='web01', username='bob', password='bob-secret')),
        }
        self.client.secret_permission_rows = {
            1: [{'userId': 10, 'secretAccessRoleName': 'View'}],
            2: [{'userId': 11, 'secretAccessRoleName': 'Edit'}],
        }
        orchestrator = self.orchestrator(folders=['Servers'])
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual(len(mapped.resources), 2)
        grants_by_id = {g.secret_id: g for g in mapped.secret_grants}
        res_1_title = grants_by_id[1].resource_title
        res_2_title = grants_by_id[2].resource_title
        self.assertNotEqual(res_1_title, res_2_title)
        import_result = {
            'folder_map': {
                'Servers': 'f-servers',
                'Servers/Servers - Users': 'f-users',
                'Servers/Servers - Resources': 'f-resources',
            },
            'record_uids': {
                ('f-users', grants_by_id[1].record_title.casefold()): 'uid-u1',
                ('f-users', grants_by_id[2].record_title.casefold()): 'uid-u2',
                ('f-resources', res_1_title.casefold()): 'uid-r1',
                ('f-resources', res_2_title.casefold()): 'uid-r2',
            },
        }
        orchestrator._populate_grant_target_uids(mapped.secret_grants, import_result)
        delivered = []
        with mock.patch.object(delinea_access, 'sync_down_preserving_nsf_keys'), \
                mock.patch.object(
                    delinea_access,
                    'batch_create_record_shares_v3',
                    side_effect=lambda _p, payloads: [
                        (item, {'success': True}) for item in (delivered.extend(payloads) or payloads)
                    ],
                ):
            applied = delinea_access.apply_secret_grants(
                mock.Mock(user='owner@example.com'),
                mapped.secret_grants,
                True,
                lambda p: p.email,
                FindingCollector(),
            )
        self.assertEqual(applied, 4)
        pairs = {(item['email'], item['record_uid']) for item in delivered}
        self.assertEqual(pairs, {
            ('alice@example.com', 'uid-u1'),
            ('alice@example.com', 'uid-r1'),
            ('bob@example.com', 'uid-u2'),
            ('bob@example.com', 'uid-r2'),
        })

    def test_same_host_group_acls_with_zero_user_id_stay_separate(self):
        self.client.list_users = lambda: {
            10: {'userName': 'alice', 'emailAddress': 'alice@example.com'},
            11: {'userName': 'bob', 'emailAddress': 'bob@example.com'},
        }
        self.client.list_groups = lambda: {
            50: {'name': 'Ops', 'users': [10]},
            51: {'name': 'Dba', 'users': [11]},
        }
        self.client.secrets = {
            1: secret(1, 'alice-login', 6007, folderId=5, autoChangeEnabled=False,
                      enableInheritPermissions=False,
                      items=items(machine='web01', username='alice', password='alice-secret')),
            2: secret(2, 'bob-login', 6007, folderId=5, autoChangeEnabled=False,
                      enableInheritPermissions=False,
                      items=items(machine='web01', username='bob', password='bob-secret')),
        }
        self.client.secret_permission_rows = {
            1: [{'userId': 0, 'groupId': 50, 'secretAccessRoleName': 'View'}],
            2: [{'userId': 0, 'groupId': 51, 'secretAccessRoleName': 'View'}],
        }
        mapped = self.orchestrator(folders=['Servers']).map(Crosswalk())
        self.assertEqual(len(mapped.resources), 2)
        by_user = {resource['users'][0]['title']: resource for resource in mapped.resources}
        self.assertEqual(
            {resource['users'][0]['password'] for resource in mapped.resources},
            {'alice-secret', 'bob-secret'},
        )
        grant_by_title = {g.record_title: g for g in mapped.secret_grants}
        self.assertEqual(grant_by_title['alice-login'].resource_title, by_user['alice-login']['title'])
        self.assertEqual(grant_by_title['bob-login'].resource_title, by_user['bob-login']['title'])
        self.assertNotEqual(
            grant_by_title['alice-login'].resource_title,
            grant_by_title['bob-login'].resource_title,
        )
    def _map_folder_level_access(self, secret_rows, inherit, folder_rows=None, groups=None):
        """Map one secret in a folder where Emma is View/Edit and Matteo is View/Owner."""
        self.client.list_users = lambda: {
            10: {'userName': 'sarah', 'emailAddress': 'sarah@example.com'},
            11: {'userName': 'emma', 'emailAddress': 'emma@example.com'},
            12: {'userName': 'matteo', 'emailAddress': 'matteo@example.com'},
        }
        self.client.list_groups = lambda: groups or {}
        if folder_rows is None:
            folder_rows = [
                {'userId': 10, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
                {'userId': 11, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'Edit'},
                {'userId': 12, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'Owner'},
            ]
        self.client.folder_permission_rows = {5: folder_rows}
        self.client.secret_permission_rows = {1: folder_rows if secret_rows is None else secret_rows}
        self.client.secrets[1]['enableInheritPermissions'] = inherit
        mapped = self.orchestrator(folders=['Servers']).map(Crosswalk())
        folder_roles = {g.principal.name: g.role for g in mapped.folder_grants['Servers']}
        secret_roles = {
            g.principal.name: g.role for target in mapped.secret_grants for g in target.grants
        }
        return folder_roles, secret_roles

    def test_inheriting_secret_gets_folder_secret_permissions_as_record_grants(self):
        folder_roles, secret_roles = self._map_folder_level_access(None, inherit=True)
        self.assertEqual(
            folder_roles, {'sarah': 'full-manager', 'emma': 'viewer', 'matteo': 'viewer'})
        # Sarah is already covered by her folder role.
        self.assertEqual(secret_roles, {'emma': 'content-manager', 'matteo': 'full-manager'})

    def test_non_inheriting_secret_uses_only_its_own_permissions(self):
        folder_roles, secret_roles = self._map_folder_level_access(
            [
                {'userId': 10, 'secretAccessRoleName': 'View'},
                {'userId': 11, 'secretAccessRoleName': 'View'},
                {'userId': 12, 'secretAccessRoleName': 'View'},
            ],
            inherit=False,
        )
        self.assertEqual(folder_roles['sarah'], 'full-manager')
        self.assertEqual(folder_roles['emma'], 'viewer')
        self.assertEqual(folder_roles['matteo'], 'viewer')
        self.assertEqual(secret_roles, {})

    def test_inheriting_secret_expands_group_secret_permissions(self):
        folder_roles, secret_roles = self._map_folder_level_access(
            None, inherit=True,
            folder_rows=[{'groupId': 7, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'Edit'}],
            groups={7: {'name': 'ops', 'users': [11, 12]}})
        self.assertEqual(folder_roles, {'ops': 'viewer'})
        self.assertEqual(secret_roles, {'emma': 'content-manager', 'matteo': 'content-manager'})

    def test_inheriting_secret_caps_edit_and_add_secret_folder_roles(self):
        folder_roles, secret_roles = self._map_folder_level_access(
            None, inherit=True,
            folder_rows=[
                {'userId': 10, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Edit'},
                {'userId': 11, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Owner'},
                {'userId': 12, 'folderAccessRoleName': 'Add Secret', 'secretAccessRoleName': 'Owner'},
            ])
        self.assertEqual(
            folder_roles,
            {'sarah': 'content-share-manager', 'emma': 'content-manager', 'matteo': 'content-manager'},
        )
        # Owner/Edit leaves sarah with a higher folder role than secret Edit.
        mapped = self.orchestrator(folders=['Servers']).map(Crosswalk())
        self.assertIn('Restricted', mapped.resources[0]['folder_path'])
        restricted = next(name for name in mapped.folder_grants if 'Restricted' in name)
        self.assertEqual(
            {grant.principal.name: grant.role for grant in mapped.folder_grants[restricted]},
            {'sarah': 'content-manager', 'emma': 'full-manager', 'matteo': 'full-manager'},
        )
        self.assertEqual(secret_roles, {})

    def test_folder_only_rows_emit_no_spurious_permission_findings(self):
        folder_rows = [
            {'userId': 10, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': None},
            {'userId': 11, 'folderAccessRoleName': 'View', 'secretAccessRoleName': ''},
            {'userId': 12, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'None'},
        ]
        self.client.list_users = lambda: {
            10: {'userName': 'sarah', 'emailAddress': 'sarah@example.com'},
            11: {'userName': 'emma', 'emailAddress': 'emma@example.com'},
            12: {'userName': 'matteo', 'emailAddress': 'matteo@example.com'},
        }
        self.client.folder_permission_rows = {5: folder_rows}
        self.client.secret_permission_rows = {1: folder_rows}
        self.client.secrets[1]['enableInheritPermissions'] = True
        orchestrator = self.orchestrator(folders=['Servers'])
        mapped = orchestrator.map(Crosswalk())
        folder_roles = {g.principal.name: g.role for g in mapped.folder_grants['Servers']}
        self.assertEqual(folder_roles, {'sarah': 'full-manager', 'emma': 'viewer', 'matteo': 'viewer'})
        self.assertEqual(mapped.secret_grants, [])
        self.assertFalse(any(f.category == 'Permission' for f in orchestrator.findings))
        self.assertFalse(any('Restricted' in (resource.get('folder_path') or '')
                             for resource in mapped.resources))

        # A bogus non-empty secret role must still surface a Permission finding.
        bad_rows = [{'userId': 11, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'Bogus'}]
        self.client.folder_permission_rows = {5: bad_rows}
        self.client.secret_permission_rows = {1: bad_rows}
        orchestrator = self.orchestrator(folders=['Servers'])
        orchestrator.map(Crosswalk())
        self.assertTrue(any(f.category == 'Permission' and f.item == 'emma' for f in orchestrator.findings))

    def test_unmatched_folder_team_does_not_suppress_member_secret_grant(self):
        folder_rows = [
            {'groupId': 7, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
            {'userId': 11, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'Edit'},
        ]
        groups = {7: {'name': 'ops', 'users': [11]}}
        # Without a matching Keeper team and without --add-teams, Emma must keep her record grant.
        self.params.available_team_cache = []
        folder_roles, secret_roles = self._map_folder_level_access(
            None, inherit=True, folder_rows=folder_rows, groups=groups)
        self.assertEqual(folder_roles, {'ops': 'full-manager', 'emma': 'viewer'})
        self.assertEqual(secret_roles, {'emma': 'full-manager'})

        # When the Keeper team matches, it covers Emma on the folder.
        self.params.available_team_cache = [{'name': 'ops'}]
        folder_roles, secret_roles = self._map_folder_level_access(
            None, inherit=True, folder_rows=folder_rows, groups=groups)
        self.assertEqual(folder_roles, {'ops': 'full-manager', 'emma': 'viewer'})
        self.assertEqual(secret_roles, {})

    def test_add_teams_refreshes_inherited_grants_after_provisioning(self):
        self.client.auth = mock.Mock()
        self.client.list_users = lambda: {
            11: {'userName': 'emma', 'emailAddress': 'emma@example.com'},
        }
        self.client.list_groups = lambda: {7: {'name': 'ops', 'users': [11]}}
        folder_rows = [
            {'groupId': 7, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
            {'userId': 11, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'Edit'},
        ]
        self.client.folder_permission_rows = {5: folder_rows}
        self.client.secret_permission_rows = {1: folder_rows}
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.params.available_team_cache = []

        # Case 1: team still missing after provisioning -> Emma gets direct record grant.
        orchestrator = self.orchestrator(folders=['Servers'], add_teams=True, yes=True, use_nsf=True)
        with mock.patch(f'{DELINEA_IMPORT}.ThycoticImporter'), \
                mock.patch(f'{DELINEA_IMPORT}.api.load_available_teams'), \
                mock.patch(f'{DELINEA_IMPORT}.api.query_enterprise'), \
                mock.patch(f'{DELINEA_IMPORT}.choose_nsf', return_value=True), \
                mock.patch(f'{DELINEA_IMPORT}.run_with_classic_fallback', return_value=True), \
                mock.patch(f'{DELINEA_IMPORT}.apply_secret_grants', return_value=1) as apply_grants:
            self.run_quiet(orchestrator)
        targets = apply_grants.call_args[0][1]
        self.assertEqual(
            {g.principal.name: g.role for t in targets for g in t.grants},
            {'emma': 'full-manager'},
        )

        # Case 2: team exists after provisioning -> no redundant direct record grant.
        def add_team(params):
            params.available_team_cache = [{'name': 'ops'}]

        orchestrator = self.orchestrator(folders=['Servers'], add_teams=True, yes=True, use_nsf=True)
        with mock.patch(f'{DELINEA_IMPORT}.ThycoticImporter'), \
                mock.patch(f'{DELINEA_IMPORT}.api.load_available_teams', side_effect=add_team), \
                mock.patch(f'{DELINEA_IMPORT}.api.query_enterprise'), \
                mock.patch(f'{DELINEA_IMPORT}.choose_nsf', return_value=True), \
                mock.patch(f'{DELINEA_IMPORT}.run_with_classic_fallback', return_value=True), \
                mock.patch(f'{DELINEA_IMPORT}.apply_secret_grants', return_value=0) as apply_grants:
            self.run_quiet(orchestrator)
        apply_grants.assert_not_called()

    def test_same_host_secrets_with_conflicting_acls_stay_separate_resources(self):
        self.client.list_users = lambda: {
            10: {'userName': 'sarah', 'emailAddress': 'sarah@example.com'},
            12: {'userName': 'matteo', 'emailAddress': 'matteo@example.com'},
        }
        folder_rows = [
            {'userId': 10, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
            {'userId': 12, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'Owner'},
        ]
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.secrets[3] = secret(
            3, 'svc', 6007, folderId=5, autoChangeEnabled=False,
            items=items(machine='WEB01', username='svc', password='pw3'))
        self.client.secrets[3]['enableInheritPermissions'] = False
        self.client.folder_permission_rows = {5: folder_rows}
        self.client.secret_permission_rows = {
            1: folder_rows,
            3: [
                {'userId': 10, 'secretAccessRoleName': 'Owner'},
                {'userId': 12, 'secretAccessRoleName': 'View'},
            ],
        }
        orchestrator = self.orchestrator(folders=['Servers'])
        mapped = orchestrator.map(Crosswalk())
        # Differing ACLs never share a resource, so each grant stays on its own connection.
        users_by_resource = {r['title']: [u['title'] for u in r['users']] for r in mapped.resources}
        self.assertEqual(users_by_resource, {'web01': ['root'], 'WEB01 - svc': ['svc']})
        by_id = {t.secret_id: t for t in mapped.secret_grants}
        self.assertEqual(by_id[1].resource_title, 'web01')
        self.assertEqual({g.principal.name: g.role for g in by_id[1].grants}, {'matteo': 'full-manager'})
        self.assertEqual(by_id[3].resource_title, 'WEB01 - svc')
        self.assertEqual(
            {g.principal.name: g.role for g in by_id[3].grants},
            {'sarah': 'full-manager', 'matteo': 'viewer'},
        )

    def test_merged_resource_with_identical_acls_keeps_resource_grant(self):
        self.client.list_users = lambda: {
            12: {'userName': 'matteo', 'emailAddress': 'matteo@example.com'},
        }
        folder_rows = [
            {'userId': 12, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'Owner'},
        ]
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.secrets[3] = secret(
            3, 'svc', 6007, folderId=5, autoChangeEnabled=False,
            items=items(machine='WEB01', username='svc', password='pw3'))
        self.client.secrets[3]['enableInheritPermissions'] = True
        self.client.folder_permission_rows = {5: folder_rows}
        self.client.secret_permission_rows = {1: folder_rows, 3: folder_rows}
        orchestrator = self.orchestrator(folders=['Servers'])
        mapped = orchestrator.map(Crosswalk())
        by_id = {t.secret_id: t for t in mapped.secret_grants}
        self.assertEqual(by_id[1].resource_title, 'web01')
        self.assertEqual(by_id[3].resource_title.casefold(), 'web01')

    def test_unreadable_sibling_acl_fails_closed_and_never_merges(self):
        self.client.list_users = lambda: {
            12: {'userName': 'matteo', 'emailAddress': 'matteo@example.com'},
        }
        folder_rows = [
            {'userId': 12, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'Owner'},
        ]
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.secrets[3] = secret(
            3, 'svc', 6007, folderId=5, autoChangeEnabled=False,
            items=items(machine='web01', username='svc', password='pw3'))
        self.client.folder_permission_rows = {5: folder_rows}

        def list_secret_perms(secret_id):
            if secret_id == 3:
                raise RuntimeError('denied')
            return folder_rows

        self.client.list_secret_permissions = list_secret_perms
        orchestrator = self.orchestrator(folders=['Servers'])
        mapped = orchestrator.map(Crosswalk())
        by_user = {r['users'][0]['title']: r for r in mapped.resources}
        self.assertEqual(set(by_user), {'root', 'svc'})
        self.assertNotIn('Restricted', by_user['root']['folder_path'])
        self.assertIn('Restricted', by_user['svc']['folder_path'])
        self.assertEqual([t.secret_id for t in mapped.secret_grants], [1])
        self.assertEqual(mapped.secret_grants[0].resource_title, 'web01')
        self.assertTrue(any(
            f.category == 'Secret permission' and f.item == 'svc'
            and 'Could not be read' in f.action
            and 'Restricted' in f.action
            for f in orchestrator.findings
        ))

        self.client.secrets[3]['enableInheritPermissions'] = True
        orchestrator = self.orchestrator(folders=['Servers'])
        mapped = orchestrator.map(Crosswalk())
        by_user = {r['users'][0]['title']: r for r in mapped.resources}
        self.assertEqual(set(by_user), {'root', 'svc'})
        self.assertNotIn('Restricted', by_user['root']['folder_path'])
        self.assertIn('Restricted', by_user['svc']['folder_path'])
        self.assertEqual([t.secret_id for t in mapped.secret_grants], [1])
        self.assertEqual(mapped.secret_grants[0].resource_title, 'web01')
        self.assertTrue(any(
            f.category == 'Secret permission' and f.item == 'svc'
            and 'Could not be read: denied' in f.action
            and 'Restricted' in f.action
            for f in orchestrator.findings
        ))

    def test_classic_mode_caps_view_rows_without_folder_edit_or_share(self):
        self.client.list_users = lambda: {
            11: {'userName': 'emma', 'emailAddress': 'emma@example.com'},
            12: {'userName': 'matteo', 'emailAddress': 'matteo@example.com'},
        }
        self.params.enterprise = {'users': [
            {'username': 'emma@example.com'},
            {'username': 'matteo@example.com'},
        ]}
        folder_rows = [
            {'userId': 11, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'Edit'},
            {'userId': 12, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'Owner'},
        ]
        self.client.folder_permission_rows = {5: folder_rows}
        self.client.secret_permission_rows = {1: folder_rows}
        self.client.secrets[1]['enableInheritPermissions'] = True
        orchestrator = self.orchestrator(folders=['Servers'])
        mapped = orchestrator.map(Crosswalk())
        document = orchestrator.build_import_json(mapped, use_nsf=False)
        folder = document['safe_folders'][0]
        self.assertFalse(folder['can_edit'])
        self.assertFalse(folder['can_share'])
        self.assertEqual(folder['permissions'], [
            {'name': 'emma@example.com', 'manage_users': False, 'manage_records': False},
            {'name': 'matteo@example.com', 'manage_users': False, 'manage_records': False},
        ])

    def test_skip_permissions_reads_no_permissions(self):
        mapped = self.orchestrator(skip_permissions=True).map(Crosswalk())
        self.client.list_folder_permissions.assert_not_called()
        self.assertEqual(mapped.folder_grants, {'Servers': [], 'Other': []})

    def test_unreadable_entities_are_reported(self):
        self.client.unreadable_entities.append(('secret_policy', 12))
        orchestrator = self.orchestrator(folders=['Servers'])
        orchestrator.map(Crosswalk())
        found = [finding for finding in orchestrator.findings if finding.category == 'Secret Server read']
        self.assertEqual(found[0].item, 'secret_policy 12')
        self.assertIn('imported with defaults', found[0].action)

    def test_dry_run_writes_redacted_file_prints_and_never_imports(self):
        with mock.patch(f'{DELINEA_IMPORT}.run_with_classic_fallback') as fallback:
            output = self.run_quiet(self.orchestrator(dry_run=True, yes=True))
        fallback.assert_not_called()
        self.assertIn('[DRY RUN COMPLETE] 2 resources, 2 users would be imported.', output)
        self.assertNotIn('secret-pw', output)
        self.assertNotIn('PEM', output)
        resource = by_title(self.read(DEFAULT_IMPORT_JSON), 'web01')
        user = resource['users'][0]
        self.assertEqual((user['password'], user['private_pem_key']), ('***', '***'))
        self.assertNotIn('_source_acl', resource)
        self.assertNotIn('_source_secret_id', resource)

    def test_dry_run_with_output_writes_only_that_file(self):
        self.run_quiet(self.orchestrator(dry_run=True, output_file='review.json'))
        self.assertTrue(os.path.exists('review.json'))
        self.assertFalse(os.path.exists(DEFAULT_IMPORT_JSON))

    def test_output_writes_owner_only_file_and_exits(self):
        with open('review.json', 'w', encoding='utf-8') as review_file:
            review_file.write('x' * 10000)
        with mock.patch(f'{DELINEA_IMPORT}.user_choice') as prompt, \
                mock.patch(f'{DELINEA_IMPORT}.run_with_classic_fallback') as fallback:
            output = self.run_quiet(self.orchestrator(output_file='review.json'))
        prompt.assert_not_called()
        fallback.assert_not_called()
        self.assertIn('Import JSON saved to: review.json', output)
        self.assertEqual(len(resources(self.read('review.json'))), 2)
        if os.name == 'posix':
            self.assertEqual(stat.S_IMODE(os.stat('review.json').st_mode), 0o600)

    def test_include_credentials_keeps_secrets(self):
        self.run_quiet(self.orchestrator(output_file='review.json', include_credentials=True))
        user = by_title(self.read('review.json'), 'web01')['users'][0]
        self.assertEqual((user['password'], user['private_pem_key']), ('secret-pw', 'PEM'))

    def test_redacted_document(self):
        orchestrator = self.orchestrator()
        document = orchestrator.build_import_json(orchestrator.map(Crosswalk()), False)
        redacted = orchestrator.redacted_document(document)
        self.assertEqual(by_title(redacted, 'web01')['users'][0]['password'], '***')
        self.assertEqual(by_title(document, 'web01')['users'][0]['password'], 'secret-pw')
        self.assertEqual(orchestrator.redacted_document({}), {})
        sparse = {
            'pam_data': {
                'users': [{'private_pem_key': 'k', 'password': 'p', 'api_token': 'tok'}],
                'resources': [{'items': [{'slug': 'password', 'itemValue': 'raw-pw'}]}],
            },
        }
        redacted_sparse = DelineaRedactor.redact(sparse)
        self.assertEqual(
            redacted_sparse['pam_data']['users'][0],
            {'private_pem_key': '***', 'password': '***', 'api_token': '***'},
        )
        self.assertEqual(
            redacted_sparse['pam_data']['resources'][0]['items'][0]['itemValue'],
            '***',
        )

    def test_redactor_masks_unknown_item_slugs(self):
        items = [
            {'slug': 'totp-secret', 'itemValue': 'otpauth://totp/x?secret=ABCD'},
            {'slug': 'custom-field', 'itemValue': 'api-key-123'},
            {'slug': 'notes', 'itemValue': 'root pw is hunter2'},
            {'slug': 'backup-code', 'itemValue': 'bc-1', 'isPassword': True},
            {'slug': 'username', 'itemValue': 'svc', 'isPassword': True},
            {'slug': 'machine', 'itemValue': 'key-blob', 'isFile': True},
            {'slug': 'machine', 'itemValue': 'web01'},
            {'slug': 'port', 'itemValue': '22'},
            {'slug': 'username', 'itemValue': 'admin'},
            {'slug': 'domain', 'itemValue': 'corp.local'},
            {'slug': 'URL', 'itemValue': 'https://web01'},
            {'slug': 'totp-secret', 'itemValue': ''},
        ]
        document = {'pam_data': {'resources': [{'items': items}]}}
        redacted = DelineaRedactor.redact(document)
        values = [item['itemValue'] for item in redacted['pam_data']['resources'][0]['items']]
        self.assertEqual(values, [
            '***', '***', '***', '***', '***', '***',
            'web01', '22', 'admin', 'corp.local', 'https://web01', '',
        ])
        self.assertEqual(items[0]['itemValue'], 'otpauth://totp/x?secret=ABCD')

    def test_declined_prompt_does_not_import(self):
        with mock.patch(f'{DELINEA_IMPORT}.user_choice', return_value='n') as prompt, \
                mock.patch(f'{DELINEA_IMPORT}.run_with_classic_fallback') as fallback:
            self.run_quiet(self.orchestrator())
        self.assertIn('2 resources and 2 users', prompt.call_args[0][0])
        fallback.assert_not_called()
        self.assertFalse(os.path.exists(DEFAULT_IMPORT_JSON))

    def test_declined_prompt_does_not_create_users_or_teams(self):
        self.client.auth = mock.Mock()
        with mock.patch(f'{DELINEA_IMPORT}.ThycoticImporter') as importer_cls, \
                mock.patch(f'{DELINEA_IMPORT}.user_choice', return_value='n') as prompt, \
                mock.patch(f'{DELINEA_IMPORT}.run_with_classic_fallback') as fallback:
            self.run_quiet(self.orchestrator(add_users=True, add_teams=True))
        self.assertIn('create Keeper users and Keeper teams', prompt.call_args[0][0])
        fallback.assert_not_called()
        importer_cls.return_value.migrate_users.assert_not_called()
        importer_cls.return_value.migrate_teams.assert_not_called()

    def test_import_uses_unredacted_document(self):
        orchestrator = self.orchestrator(yes=True, use_nsf=True)
        with mock.patch(f'{DELINEA_IMPORT}.choose_nsf', return_value=True), \
                mock.patch(f'{DELINEA_IMPORT}.run_with_classic_fallback',
                           side_effect=lambda params, project, nsf, run, findings: run(nsf) or nsf), \
                mock.patch.object(orchestrator, 'import_project', return_value={}) as import_project:
            output = self.run_quiet(orchestrator)
        document, nsf = import_project.call_args[0]
        self.assertTrue(nsf)
        self.assertEqual(by_title(document, 'web01')['users'][0]['password'], 'secret-pw')
        self.assertIn('Delinea import (Nested Share Folders): 2 resources, 2 users', output)
        self.assertIn('Rotation: disabled 2, inherited 0', output)

    def test_failed_import_raises_and_skips_secret_grants(self):
        row = {'userId': 10, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'Owner'}
        self.client.secret_permission_rows = {1: [row]}
        with mock.patch(f'{DELINEA_IMPORT}.run_with_classic_fallback', side_effect=RuntimeError('boom')), \
                mock.patch(f'{DELINEA_IMPORT}.apply_secret_grants') as grants:
            with self.assertRaises(RuntimeError):
                self.run_quiet(self.orchestrator(yes=True))
        grants.assert_not_called()

    def test_crosswalk_options_and_run_crosswalk(self):
        with open('cw.csv', 'w', encoding='utf-8') as csv_file:
            csv_file.write('changer_name,record_type,protocol,port\nUnix Account (SSH),login,,\n')
        mapped = []
        orchestrator = self.orchestrator(dry_run=True, crosswalk_file='cw.csv')
        with mock.patch.object(orchestrator, 'map', side_effect=lambda crosswalk: mapped.append(crosswalk) or DelineaImportPlan()):
            self.run_quiet(orchestrator)
        self.assertEqual(mapped[0].resolve('unix account (ssh)').record_type, 'login')

        with self.assertRaises(CommandError):
            self.orchestrator(crosswalk_file='missing.csv').run()

        os.remove(DEFAULT_IMPORT_JSON)
        self.client.list_password_types = lambda: {9: {'passwordTypeId': 9, 'name': 'Unix Account (SSH)'}}
        self.client.list_secret_templates = lambda: [{'id': 6007, 'name': 'Unix Account (SSH)', 'secretCount': 1}]
        self.client.get_secret_template = lambda template_id: {'id': template_id, 'name': 'Unix Account (SSH)', 'passwordTypeId': 9}
        self.client.get_password_type = lambda _tid: {'name': 'Unix Account (SSH)', 'customPort': 22}
        self.client.list_secrets_by_template = lambda _tid, _lim: [{'id': 1, 'name': 'root'}]
        orchestrator = self.orchestrator(crosswalk_out='out.csv', crosswalk_check=1)
        orchestrator.run()
        self.assertTrue(os.path.exists('out.csv'))
        self.assertFalse(os.path.exists(DEFAULT_IMPORT_JSON))

    def test_add_users_and_teams_use_thycotic_importer(self):
        auth = mock.Mock()
        self.client.auth = auth
        cases = (
            ({'add_users': True, 'dry_run': True}, 'preview_users', (auth,)),
            ({'add_users': True, 'yes': True}, 'migrate_users', (auth, self.params)),
            ({'add_teams': True, 'dry_run': True}, 'preview_teams', (auth,)),
            ({'add_teams': True, 'yes': True}, 'migrate_teams', (auth, self.params)),
        )
        for options, called, args in cases:
            with self.subTest(options=options):
                with mock.patch(f'{DELINEA_IMPORT}.ThycoticImporter') as importer_cls, \
                        mock.patch(f'{DELINEA_IMPORT}.run_with_classic_fallback', return_value=False):
                    self.run_quiet(self.orchestrator(**options))
                getattr(importer_cls.return_value, called).assert_called_once_with(*args)
                for name in ('preview_users', 'migrate_users', 'preview_teams', 'migrate_teams'):
                    if name != called:
                        getattr(importer_cls.return_value, name).assert_not_called()

    def test_user_and_team_flags_default_off(self):
        options = DelineaImportOptions.from_kwargs({'server': 'ss.example.com'})
        self.assertFalse(options.add_users)
        self.assertFalse(options.add_teams)
        enabled = DelineaImportOptions.from_kwargs({
            'server': 'ss.example.com', 'add_users': True, 'add_teams': True,
        })
        self.assertTrue(enabled.add_users)
        self.assertTrue(enabled.add_teams)
        parsed = DelineaPAMImportCommand.parser.parse_args([
            'ss.example.com', '--add-users', '--add-teams', '--dry-run',
        ])
        self.assertTrue(parsed.add_users)
        self.assertTrue(parsed.add_teams)

    def test_report_counts_rotation_from_users(self):
        mapped = DelineaImportPlan(
            resources=[{'users': [
                {'rotation_settings': {'enabled': 'on'}},
                {'rotation_settings': {'enabled': 'off'}},
                {},
            ]}],
            users=[{'title': 'standalone'}],
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.orchestrator().report(mapped, used_nsf=False)
        self.assertIn('(classic shared folders): 1 resources, 4 users', out.getvalue())
        self.assertIn('0 secrets with record-level permissions', out.getvalue())
        self.assertIn('Rotation: enabled 1, disabled 3', out.getvalue())


class TestDelineaRedactor(unittest.TestCase):
    SENSITIVE_SLUGS = (
        'password',
        'private-key',
        'private-key-passphrase',
        'passphrase',
        'secret',
        'client-secret',
        'token',
        'api-key',
    )

    def test_redacts_every_sensitive_item_slug(self):
        document = {
            'items': [
                {'slug': slug, 'itemValue': f'{slug}-value', 'fieldName': slug}
                for slug in self.SENSITIVE_SLUGS
            ],
        }
        redacted = DelineaRedactor.redact(document)
        self.assertEqual(
            [(item['slug'], item['itemValue'], item['fieldName']) for item in redacted['items']],
            [(slug, '***', slug) for slug in self.SENSITIVE_SLUGS],
        )
        self.assertEqual(
            [item['itemValue'] for item in document['items']],
            [f'{slug}-value' for slug in self.SENSITIVE_SLUGS],
        )

    def test_sensitive_slug_matching_is_case_and_whitespace_insensitive(self):
        document = {
            'items': [
                {'slug': ' Client-Secret ', 'itemValue': 'oauth-secret'},
                {'slug': 'PRIVATE-KEY-PASSPHRASE', 'itemValue': 'key-pass'},
            ],
        }
        redacted = DelineaRedactor.redact(document)
        self.assertEqual(redacted['items'][0]['itemValue'], '***')
        self.assertEqual(redacted['items'][1]['itemValue'], '***')

    def test_non_sensitive_item_values_are_kept(self):
        document = {
            'items': [
                {'slug': 'username', 'itemValue': 'root'},
                {'slug': 'machine', 'itemValue': 'web01'},
                {'slug': 'public-key', 'itemValue': 'ssh-rsa AAAA'},
            ],
        }
        self.assertEqual(DelineaRedactor.redact(document), document)

    def test_non_string_slug_redacts_unknown_item_value(self):
        document = {'items': [{'slug': 1, 'itemValue': 'raw-value'}]}
        self.assertEqual(DelineaRedactor.redact(document)['items'][0]['itemValue'], '***')

    def test_item_value_key_is_case_insensitive(self):
        document = {'items': [{'slug': 'client-secret', 'ItemValue': 'oauth-secret'}]}
        self.assertEqual(DelineaRedactor.redact(document)['items'][0]['ItemValue'], '***')

    def test_empty_and_none_credential_values_are_preserved(self):
        document = {
            'password': '',
            'token': None,
            'secret': [],
            'api_key': {},
            'items': [
                {'slug': 'password', 'itemValue': ''},
                {'slug': 'client-secret', 'itemValue': None},
                {'slug': 'private-key-passphrase', 'itemValue': []},
            ],
        }
        self.assertEqual(DelineaRedactor.redact(document), document)

    def test_nested_credential_values_are_masked_entirely(self):
        document = {
            'password': {'value': 'secret-pw', 'label': 'Password'},
            'token': [{'value': 'nested-list-secret'}],
            'items': [{'slug': 'client-secret', 'itemValue': {'value': 'oauth-secret'}}],
        }
        redacted = DelineaRedactor.redact(document)
        self.assertEqual(redacted['password'], '***')
        self.assertEqual(redacted['token'], '***')
        self.assertEqual(redacted['items'][0]['itemValue'], '***')
        self.assertNotIn('secret-pw', str(redacted))
        self.assertNotIn('nested-list-secret', str(redacted))
        self.assertNotIn('oauth-secret', str(redacted))

    def test_nonempty_falsy_credential_values_are_masked(self):
        document = {'password': 0, 'token': False, 'secret': '0'}
        self.assertEqual(
            DelineaRedactor.redact(document),
            {'password': '***', 'token': '***', 'secret': '***'},
        )

    def test_nested_non_credential_dicts_still_redact_inner_keys(self):
        document = {
            'users': [{'login': 'root', 'password': 'secret-pw', 'private_pem_key': 'PEM'}],
            'pam_settings': {'connection': {'launch_credentials': 'root'}},
        }
        redacted = DelineaRedactor.redact(document)
        self.assertEqual(redacted['users'][0], {
            'login': 'root',
            'password': '***',
            'private_pem_key': '***',
        })
        self.assertEqual(redacted['pam_settings']['connection']['launch_credentials'], 'root')
        self.assertEqual(document['users'][0]['password'], 'secret-pw')


class TestPermissionMapperPrincipals(unittest.TestCase):
    def test_none_user_and_group_maps_fall_back_to_ids(self):
        mapper = PermissionMapper(None, None, FindingCollector())
        user = mapper.parse_principal({'userId': 7})
        team = mapper.parse_principal({'groupId': 9})
        self.assertEqual((user.kind, user.name), (PrincipalKind.USER, '7'))
        self.assertEqual((team.kind, team.name), (PrincipalKind.TEAM, '9'))


class TestFolderGrantFindings(unittest.TestCase):
    def test_unmatched_folder_principal_is_a_finding(self):
        """M-9: folder grants that cannot match Keeper must not vanish silently."""
        params = mock.Mock(enterprise={'users': []}, available_team_cache=[])
        client = FakeClient()
        orchestrator = DelineaImportOrchestrator(params, client, DelineaImportOptions(server='ss'))
        orchestrator.matcher = orchestrator.build_matcher()
        grant = AccessGrant(
            Principal(PrincipalKind.USER, 99, 'nobody', 'nobody@example.com'),
            'viewer')
        mapped = DelineaImportPlan(resources=[], users=[], folder_grants={'Servers': [grant]})
        document = orchestrator.build_import_json(mapped, use_nsf=True)
        self.assertEqual(document['safe_folders'][0]['permissions'], [])
        self.assertTrue(any(
            finding.category == 'Folder permissions'
            and finding.item == 'Servers/nobody'
            and 'access not migrated' in finding.action
            for finding in orchestrator.findings))


class TestRoleMapperOwnerEdit(unittest.TestCase):
    def test_folder_owner_plus_secret_edit_is_not_full_manager(self):
        """M-10: Folder Owner + secret Edit must not over-grant full-manager."""
        self.assertEqual(
            RoleResolver.map_folder_to_nsf('Owner', 'Edit'),
            'content-share-manager')
        self.assertEqual(
            RoleResolver.to_classic_folder_flags('content-share-manager'),
            (True, True))

    def test_all_pam_folder_role_mappings_and_unknown_folder_role(self):
        expected = {
            ('owner', 'owner'): 'full-manager',
            ('owner', 'edit'): 'content-share-manager',
            ('owner', 'view'): 'share-manager',
            ('owner', 'list'): 'viewer',
            ('edit', 'owner'): 'content-manager',
            ('edit', 'edit'): 'content-manager',
            ('edit', 'view'): 'viewer',
            ('edit', 'list'): 'viewer',
            ('add secret', 'owner'): 'content-manager',
            ('add secret', 'edit'): 'content-manager',
            ('add secret', 'view'): 'viewer',
            ('add secret', 'list'): 'viewer',
            ('view', 'owner'): 'viewer',
            ('view', 'edit'): 'viewer',
            ('view', 'view'): 'viewer',
            ('view', 'list'): 'viewer',
        }
        self.assertEqual(DELINEA_PAM_FOLDER_TO_NSF, expected)
        for (folder_role, secret_role), nsf_role in expected.items():
            with self.subTest(folder_role=folder_role, secret_role=secret_role):
                self.assertEqual(
                    RoleResolver.map_folder_to_nsf(folder_role.title(), secret_role.upper()),
                    nsf_role,
                )
        self.assertIsNone(RoleResolver.map_folder_to_nsf('CustomRole', 'Owner'))
        self.assertIsNone(RoleResolver.map_folder_to_nsf('', 'Edit'))
        self.assertIsNone(RoleResolver.map_folder_to_nsf(None, 'Owner'))

    def test_exceeds_folder_role_handles_incomparable_and_unnormalized_roles(self):
        self.assertTrue(_exceeds_folder_role('share-manager', 'content-manager'))
        self.assertFalse(_exceeds_folder_role('share-manager', 'viewer'))
        self.assertFalse(_exceeds_folder_role('Full_Manager', 'viewer'))
        self.assertFalse(_exceeds_folder_role(' Viewer ', 'viewer'))
        self.assertTrue(_exceeds_folder_role(None, 'viewer'))


class TestNsfVsClassicFindings(unittest.TestCase):
    def test_build_import_json_in_nsf_mode_does_not_emit_classic_downgrade_finding(self):
        params = mock.Mock(enterprise={'users': [
            {'username': 'a@example.com'},
            {'username': 'b@example.com'},
        ]}, available_team_cache=[])
        orchestrator = DelineaImportOrchestrator(params, FakeClient(), DelineaImportOptions(server='ss'))
        orchestrator.matcher = orchestrator.build_matcher()
        grants = [
            AccessGrant(Principal(PrincipalKind.USER, 1, 'a', 'a@example.com'), 'full-manager'),
            AccessGrant(Principal(PrincipalKind.USER, 2, 'b', 'b@example.com'), 'viewer'),
        ]
        plan = DelineaImportPlan(resources=[], users=[], folder_grants={'Servers': grants})
        orchestrator.build_import_json(plan, use_nsf=True)
        self.assertFalse(any(finding.category == 'Folder permissions' for finding in orchestrator.findings))

        orchestrator.build_import_json(plan, use_nsf=False)
        self.assertTrue(any(finding.category == 'Folder permissions' for finding in orchestrator.findings))

    def test_inheriting_secret_with_empty_secret_rows_is_not_override(self):
        inheriting = {'id': 1, 'enableInheritPermissions': True}
        folder_rows = [{'userId': 10, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'}]
        self.assertFalse(PermissionMapper.is_permission_override(inheriting, [], folder_rows))


class TestRevokedSecretAclSkip(unittest.TestCase):
    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(temp_dir.name)
        self.client = FakeClient()
        self.params = mock.Mock(
            enterprise={'users': [{'username': 'alice@example.com'}]},
            available_team_cache=[],
        )
        self.client.folder_permission_rows = {
            5: [{'userId': 10, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'}],
        }

    def orchestrator(self, **options):
        return DelineaImportOrchestrator(
            self.params, self.client, DelineaImportOptions(server='ss', folders=['Servers'], **options))

    def test_inherit_off_empty_acl_is_isolated(self):
        self.client.secrets[1]['enableInheritPermissions'] = False
        self.client.secret_permission_rows = {1: []}
        orchestrator = self.orchestrator()
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web01'])
        self.assertIn('Restricted', mapped.resources[0]['folder_path'])
        restricted = next(name for name in mapped.folder_grants if 'Restricted' in name)
        self.assertEqual(mapped.folder_grants[restricted], [])

    def test_inherit_off_omitted_folder_user_is_isolated(self):
        self.client.secrets[1]['enableInheritPermissions'] = False
        self.client.folder_permission_rows[5].append(
            {'userId': 11, 'folderAccessRoleName': 'Edit', 'secretAccessRoleName': 'Edit'})
        self.client.list_users = lambda: {
            10: {'userName': 'alice', 'emailAddress': 'alice@example.com'},
            11: {'userName': 'bob', 'emailAddress': 'bob@example.com'},
        }
        self.client.secret_permission_rows = {
            1: [{'userId': 11, 'secretAccessRoleName': 'Edit'}],
        }
        mapped = self.orchestrator().map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web01'])
        self.assertIn('Restricted', mapped.resources[0]['folder_path'])
        restricted = next(name for name in mapped.folder_grants if 'Restricted' in name)
        self.assertEqual(
            {grant.principal.name: grant.role for grant in mapped.folder_grants[restricted]},
            {'bob': 'content-manager'},
        )

    def test_inherit_on_isolation_keeps_folder_only_owner_without_spurious_finding(self):
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.list_users = lambda: {
            10: {'userName': 'alice', 'emailAddress': 'alice@example.com'},
            11: {'userName': 'bob', 'emailAddress': 'bob@example.com'},
        }
        self.client.folder_permission_rows = {
            5: [
                {'userId': 10, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': None},
                {'userId': 11, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'View'},
            ],
        }
        self.client.secret_permission_rows = {1: []}
        orchestrator = self.orchestrator()
        mapped = orchestrator.map(Crosswalk())
        restricted = next(name for name in mapped.folder_grants if 'Restricted' in name)
        self.assertEqual(
            {grant.principal.name: grant.role for grant in mapped.folder_grants[restricted]},
            {'alice': 'full-manager', 'bob': 'viewer'},
        )
        self.assertFalse(any(f.category == 'Permission' for f in orchestrator.findings))

    def test_unreadable_inherit_on_reference_secret_is_skipped(self):
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.secrets[1]['launcherConnectAsSecretId'] = 2
        self.client.folders_by_id[9] = {'id': 9, 'folderName': 'Keys', 'folderPath': 'Keys'}
        self.client.secrets[2] = secret(
            2, 'jump-key', 6007, folderId=9, enableInheritPermissions=True,
            items=items(username='jump', password='pw2'))
        self.client.secret_permission_rows = {
            1: self.client.folder_permission_rows[5],
        }

        def list_secret_perms(secret_id):
            if secret_id == 2:
                raise RuntimeError('acl down')
            return self.client.folder_permission_rows[5]

        self.client.list_secret_permissions = list_secret_perms
        orchestrator = self.orchestrator()
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual(mapped.resources, [])
        self.assertFalse(any('Restricted' in name for name in mapped.folder_grants))
        self.assertTrue(any(
            f.category == 'Secret permission' and 'connect-as 2' in f.item
            and UNREADABLE_ACL_SKIP_REASON in f.action
            for f in orchestrator.findings
        ))

    def test_unreadable_inherit_on_admin_secret_is_stripped(self):
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.secrets[1]['autoChangeEnabled'] = True
        self.client.folders_by_id[9] = {'id': 9, 'folderName': 'Admins', 'folderPath': 'Admins'}
        self.client.secrets[2] = secret(
            2, 'admin-pw', 6007, folderId=9, enableInheritPermissions=True,
            items=items(username='admin', password='pw2'))
        self.client.secret_permission_rows = {
            1: self.client.folder_permission_rows[5],
        }
        original_rpc = self.client.get_secret_rpc

        def get_secret_rpc(secret_id):
            rpc = dict(original_rpc(secret_id))
            if secret_id == 1:
                rpc['privilegedAccountSecretId'] = 2
            return rpc

        def list_secret_perms(secret_id):
            if secret_id == 2:
                raise RuntimeError('acl down')
            return self.client.folder_permission_rows[5]

        self.client.get_secret_rpc = get_secret_rpc
        self.client.list_secret_permissions = list_secret_perms
        orchestrator = self.orchestrator()
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web01'])
        self.assertEqual([user['title'] for user in mapped.resources[0]['users']], ['root'])
        self.assertNotIn('pw2', str(mapped.resources[0]['users']))
        self.assertTrue(any(
            f.category == 'Secret permission' and 'admin 2' in f.item
            and UNREADABLE_ACL_SKIP_REASON in f.action
            for f in orchestrator.findings
        ))

    def test_skipped_restricted_reference_does_not_leave_orphaned_restricted_folder(self):
        self.client.secrets[1]['enableInheritPermissions'] = False
        self.client.secrets[1]['launcherConnectAsSecretId'] = 2
        self.client.folders_by_id[9] = {'id': 9, 'folderName': 'Keys', 'folderPath': 'Keys'}
        self.client.secrets[2] = secret(
            2, 'jump-key', 6007, folderId=9, enableInheritPermissions=False,
            items=items(username='jump', password='pw2'))
        self.client.folder_permission_rows[9] = [
            {'userId': 10, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
        ]
        self.client.secret_permission_rows = {1: [], 2: []}
        orchestrator = self.orchestrator()
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual(mapped.resources, [])
        self.assertEqual(mapped.isolated_count, 0)
        self.assertFalse(any('Restricted' in name for name in mapped.folder_grants))

    def test_inherit_on_empty_secret_acl_is_imported(self):
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.secret_permission_rows = {1: []}
        mapped = self.orchestrator().map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web01'])
        self.assertNotIn('Restricted', mapped.resources[0]['folder_path'])

    def test_inherit_on_owner_view_folder_row_is_isolated(self):
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.folder_permission_rows = {
            5: [{'userId': 10, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'View'}],
        }
        self.client.secret_permission_rows = {1: []}
        mapped = self.orchestrator().map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web01'])
        self.assertIn('Restricted', mapped.resources[0]['folder_path'])
        restricted = next(name for name in mapped.folder_grants if 'Restricted' in name)
        self.assertEqual(
            {grant.principal.name: grant.role for grant in mapped.folder_grants[restricted]},
            {'alice': 'viewer'},
        )

    def test_unreadable_inherit_off_acl_is_isolated(self):
        self.client.secrets[1]['enableInheritPermissions'] = False
        self.client.list_secret_permissions = mock.Mock(side_effect=RuntimeError('acl down'))
        mapped = self.orchestrator().map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web01'])
        self.assertIn('Restricted', mapped.resources[0]['folder_path'])

    def test_folder_group_members_on_secret_are_imported(self):
        self.client.secrets[1]['enableInheritPermissions'] = False
        self.client.folder_permission_rows = {
            5: [{'groupId': 20, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'}],
        }
        self.client.list_groups = lambda: {
            20: {'name': 'ops', 'users': [10], 'groups': []},
        }
        self.client.secret_permission_rows = {
            1: [{'userId': 10, 'secretAccessRoleName': 'View'}],
        }
        mapped = self.orchestrator().map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web01'])

    def test_skipped_admin_secret_is_not_nested_on_kept_resource(self):
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.secrets[20] = secret(
            20, 'AdminUserRPC', 6007, folderId=99, enableInheritPermissions=False,
            items=items(machine='admin-host', username='domadm', password='admin-pw'))
        self.client.folder_permission_rows[99] = [
            {'userId': 10, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'},
        ]
        self.client.secret_permission_rows = {20: []}
        original = self.client.get_secret_rpc

        def get_secret_rpc(secret_id):
            rpc = dict(original(secret_id))
            if secret_id == 1:
                rpc['privilegedAccountSecretId'] = 20
            return rpc

        self.client.get_secret_rpc = get_secret_rpc
        mapped = self.orchestrator().map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web01'])
        users = mapped.resources[0]['users']
        self.assertEqual([user['title'] for user in users], ['root'])
        self.assertNotIn('admin-pw', str(users))

    def test_same_folder_admin_with_own_acl_stays_nested(self):
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.secrets[20] = secret(
            20, 'AdminUserRPC', 6007, folderId=5, enableInheritPermissions=False,
            items=items(machine='admin-host', username='domadm', password='admin-pw'))
        self.client.secret_permission_rows = {
            20: [{'userId': 10, 'secretAccessRoleName': 'Owner'}],
        }
        original = self.client.get_secret_rpc

        def get_secret_rpc(secret_id):
            rpc = dict(original(secret_id))
            if secret_id == 1:
                rpc['privilegedAccountSecretId'] = 20
            return rpc

        self.client.get_secret_rpc = get_secret_rpc
        orchestrator = self.orchestrator()
        mapped = orchestrator.map(Crosswalk())
        web01 = next(resource for resource in mapped.resources if resource['title'] == 'web01')
        self.assertEqual(
            web01['pam_settings']['connection'].get('administrative_credentials'),
            'AdminUserRPC',
        )
        self.assertFalse(any('admin 20' in f.item for f in orchestrator.findings))

    def test_connect_as_secret_with_revoked_acl_skips_parent(self):
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.secrets[1]['launcherConnectAsSecretId'] = 30
        self.client.secrets[30] = secret(
            30, 'jump', 6007, folderId=99, enableInheritPermissions=False,
            items=items(username='jump', password='jump-pw'))
        self.client.folder_permission_rows[99] = [
            {'userId': 10, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'},
        ]
        self.client.secret_permission_rows = {30: []}
        mapped = self.orchestrator().map(Crosswalk())
        self.assertEqual(mapped.resources, [])
        self.assertFalse(any(user.get('password') == 'jump-pw' for user in mapped.users))

    def test_out_of_folder_inheriting_connect_as_is_imported_as_user(self):
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.secrets[1]['launcherConnectAsSecretId'] = 30
        self.client.secrets[30] = secret(
            30, 'jump', 6007, folderId=99, enableInheritPermissions=True,
            items=items(username='jump', password='jump-pw'))
        mapped = self.orchestrator().map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web01'])
        self.assertTrue(any(user.get('password') == 'jump-pw' for user in mapped.users))

    def test_unreadable_folder_acl_skips_inherit_off_secret(self):
        self.client.secrets[1]['enableInheritPermissions'] = False
        self.client.secret_permission_rows = {
            1: [{'userId': 10, 'secretAccessRoleName': 'View'}],
        }
        self.client.list_folder_permissions.side_effect = RuntimeError('folder acl down')
        mapped = self.orchestrator().map(Crosswalk())
        self.assertEqual(mapped.resources, [])

    def test_swallowed_folder_acl_failure_skips_inherit_off_secret(self):
        self.client.secrets[1]['enableInheritPermissions'] = False
        self.client.secret_permission_rows = {
            1: [{'userId': 10, 'secretAccessRoleName': 'View'}],
        }
        self.client.list_folder_permissions.side_effect = lambda folder_id: []
        self.client.unreadable_entities.append(('folder_permissions', 5))
        mapped = self.orchestrator().map(Crosswalk())
        self.assertEqual(mapped.resources, [])

    def test_swallowed_secret_acl_failure_skips_even_with_empty_folder_baseline(self):
        self.client.secrets[1]['enableInheritPermissions'] = False
        self.client.folder_permission_rows = {5: []}
        self.client.secret_permission_rows = {1: []}
        self.client.unreadable_entities.append(('secret_permissions', 1))
        orchestrator = self.orchestrator()
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web01'])
        self.assertIn('Restricted', mapped.resources[0]['folder_path'])
        self.assertTrue(any(
            finding.category == 'Secret permission' and 'Could not be read' in finding.action
            for finding in orchestrator.findings))

    def test_missing_inherit_flag_with_empty_acl_is_isolated(self):
        self.client.secrets[1].pop('enableInheritPermissions', None)
        self.client.secret_permission_rows = {1: []}
        mapped = self.orchestrator().map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web01'])
        self.assertIn('Restricted', mapped.resources[0]['folder_path'])

    def test_missing_inherit_flag_is_permission_override(self):
        folder_rows = [{'userId': 10, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'}]
        self.assertTrue(PermissionMapper.is_permission_override({'id': 1}, [], folder_rows))

    def test_missing_folder_group_skips_non_inheriting_secret_with_empty_acl(self):
        self.client.secrets[1]['enableInheritPermissions'] = False
        self.client.folder_permission_rows = {
            5: [{'groupId': 99, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'}],
        }
        self.client.list_groups = lambda: {}
        self.client.secret_permission_rows = {1: []}
        mapped = self.orchestrator().map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web01'])
        self.assertIn('Restricted', mapped.resources[0]['folder_path'])

    def test_unmapped_secret_role_isolates_non_inheriting_secret(self):
        self.client.secrets[1]['enableInheritPermissions'] = False
        self.client.secret_permission_rows = {
            1: [{'userId': 10, 'secretAccessRoleName': 'CustomNoAccess'}],
        }
        mapped = self.orchestrator().map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web01'])
        self.assertIn('Restricted', mapped.resources[0]['folder_path'])

    def test_shared_reference_permissions_are_fetched_once(self):
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.secrets[1]['launcherConnectAsSecretId'] = 30
        self.client.secrets[3] = secret(
            3, 'root2', 6007, folderId=5, autoChangeEnabled=False,
            enableInheritPermissions=True, launcherConnectAsSecretId=30,
            items=items(machine='web03', username='root2', password='pw3'))
        self.client.secrets[30] = secret(
            30, 'jump', 6007, folderId=99, enableInheritPermissions=False,
            items=items(username='jump', password='jump-pw'))
        calls = []

        def list_secret_permissions(secret_id):
            calls.append(secret_id)
            if secret_id == 30:
                raise RuntimeError('acl down')
            return []

        self.client.list_secret_permissions = list_secret_permissions
        orchestrator = self.orchestrator()
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual(mapped.resources, [])
        self.assertEqual(calls.count(30), 1)
        read_errors = [
            finding for finding in orchestrator.findings
            if finding.category == 'Secret permission' and finding.item == 'jump'
            and 'Could not be read' in finding.action
        ]
        self.assertEqual(len(read_errors), 1)

    def test_revoked_access_skip_emits_single_summary_finding(self):
        self.client.secrets[1]['enableInheritPermissions'] = False
        self.client.secret_permission_rows = {1: []}
        orchestrator = self.orchestrator()
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web01'])
        isolated = [
            finding for finding in orchestrator.findings
            if finding.category == 'Secret permission' and 'Restricted' in finding.action
        ]
        self.assertEqual(len(isolated), 1)

    def test_self_referencing_admin_secret_does_not_strip_or_warn(self):
        self.client.secrets[1]['enableInheritPermissions'] = True
        original = self.client.get_secret_rpc

        def get_secret_rpc(secret_id):
            rpc = dict(original(secret_id))
            if secret_id == 1:
                rpc['privilegedAccountSecretId'] = 1
            return rpc

        self.client.get_secret_rpc = get_secret_rpc
        orchestrator = self.orchestrator()
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web01'])
        self.assertFalse(any(
            'Admin secret' in finding.action for finding in orchestrator.findings
        ))

    def test_post_map_findings_use_accurate_messages_for_unreadable_acls_and_lookups(self):
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.unreadable_entities.extend([
            ('folder_permissions', 9),
            ('secret_permissions', 9),
            ('secrets_lookup', 9),
            ('secret_settings', 9),
        ])
        orchestrator = self.orchestrator()
        orchestrator.map(Crosswalk())
        by_item = {
            finding.item: finding.action
            for finding in orchestrator.findings
            if finding.category == 'Secret Server read'
        }
        self.assertIn('skipped', by_item['folder_permissions 9'])
        self.assertIn('skipped', by_item['secret_permissions 9'])
        self.assertIn('incomplete', by_item['secrets_lookup 9'])
        self.assertIn('defaults', by_item['secret_settings 9'])

    def test_read_secret_permission_rows_rejects_non_positive_id(self):
        from keepercommander.commands.pam_import.delinea_import import DelineaMapper
        from keepercommander.importer.thycotic.pam.models import FindingCollector

        mapper = DelineaMapper(
            self.params, self.client, DelineaImportOptions(server='ss'), FindingCollector()
        )
        with self.assertRaises(ValueError):
            mapper._read_secret_permission_rows(0)
        with self.assertRaises(ValueError):
            mapper._read_secret_permission_rows(True)
        with self.assertRaises(ValueError):
            mapper._read_secret_permission_rows('1')

    def test_inheriting_secret_with_unreadable_acl_still_strips_skipped_admin(self):
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.secrets[20] = secret(
            20, 'AdminUserRPC', 6007, folderId=99, enableInheritPermissions=False,
            items=items(machine='admin-host', username='domadm', password='admin-pw'))
        self.client.folder_permission_rows[99] = [
            {'userId': 10, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'},
        ]
        self.client.secret_permission_rows = {20: []}

        def list_secret_permissions(secret_id):
            if secret_id == 1:
                raise RuntimeError('acl down')
            return self.client.secret_permission_rows.get(secret_id, [])

        original = self.client.get_secret_rpc

        def get_secret_rpc(secret_id):
            rpc = dict(original(secret_id))
            if secret_id == 1:
                rpc['privilegedAccountSecretId'] = 20
            return rpc

        self.client.list_secret_permissions = list_secret_permissions
        self.client.get_secret_rpc = get_secret_rpc
        orchestrator = self.orchestrator()
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web01'])
        self.assertIn('Restricted', mapped.resources[0]['folder_path'])
        users = mapped.resources[0]['users']
        self.assertEqual([user['title'] for user in users], ['root'])
        self.assertNotIn('admin-pw', str(users))
        self.assertTrue(any(
            finding.category == 'Secret permission'
            and finding.item == 'root/admin 20'
            and 'Admin secret 20 was not nested.' in finding.action
            for finding in orchestrator.findings
        ))

    def test_inheriting_secret_with_unreadable_acl_still_skips_restricted_reference(self):
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.secrets[1]['launcherConnectAsSecretId'] = 30
        self.client.secrets[30] = secret(
            30, 'jump', 6007, folderId=99, enableInheritPermissions=False,
            items=items(username='jump', password='jump-pw'))
        self.client.folder_permission_rows[99] = [
            {'userId': 10, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'},
        ]
        self.client.secret_permission_rows = {30: []}

        def list_secret_permissions(secret_id):
            if secret_id == 1:
                raise RuntimeError('acl down')
            return self.client.secret_permission_rows.get(secret_id, [])

        self.client.list_secret_permissions = list_secret_permissions
        orchestrator = self.orchestrator()
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual(mapped.resources, [])
        self.assertFalse(any(user.get('password') == 'jump-pw' for user in mapped.users))
        self.assertTrue(any(
            finding.category == 'Secret permission'
            and finding.item == 'root/connect-as 30'
            and 'Connect-as secret 30 was skipped.' in finding.action
            for finding in orchestrator.findings
        ))

    def test_non_list_secret_permissions_is_treated_as_unreadable(self):
        self.client.secrets[1]['enableInheritPermissions'] = False
        self.client.folder_permission_rows = {5: []}
        self.client.list_secret_permissions = lambda secret_id: None
        orchestrator = self.orchestrator()
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web01'])
        self.assertIn('Restricted', mapped.resources[0]['folder_path'])
        self.assertTrue(any(
            'Could not be read' in finding.action
            for finding in orchestrator.findings
        ))

    def test_unreadable_connect_as_secret_skips_parent(self):
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.secrets[1]['launcherConnectAsSecretId'] = 30
        self.client.secrets.pop(30, None)
        orchestrator = self.orchestrator()
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual(mapped.resources, [])
        self.assertTrue(any(
            UNREADABLE_ACL_SKIP_REASON in finding.action
            and 'Connect-as secret 30' in finding.action
            for finding in orchestrator.findings
        ))

    def test_stripped_admin_does_not_overwrite_with_launch_credentials(self):
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.secrets[1]['launcherConnectAsSecretId'] = 30
        self.client.secrets[30] = secret(
            30, 'jump', 6007, folderId=99, enableInheritPermissions=True,
            items=items(username='jump', password='jump-pw'))
        self.client.secrets[20] = secret(
            20, 'AdminUserRPC', 6007, folderId=99, enableInheritPermissions=False,
            items=items(machine='admin-host', username='domadm', password='admin-pw'))
        self.client.folder_permission_rows[99] = [
            {'userId': 10, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'},
        ]
        self.client.secret_permission_rows = {20: []}
        original = self.client.get_secret_rpc

        def get_secret_rpc(secret_id):
            rpc = dict(original(secret_id))
            if secret_id == 1:
                rpc['privilegedAccountSecretId'] = 20
            return rpc

        self.client.get_secret_rpc = get_secret_rpc
        mapped = self.orchestrator().map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web01'])
        connection = mapped.resources[0]['pam_settings']['connection']
        self.assertEqual(connection['launch_credentials'], 'jump')
        self.assertNotIn('administrative_credentials', connection)

    def test_unreadable_secret_acl_emits_single_unreadable_finding(self):
        self.client.secrets[1]['enableInheritPermissions'] = False
        self.client.secret_permission_rows = {1: []}
        self.client.unreadable_entities.append(('secret_permissions', 1))
        orchestrator = self.orchestrator()
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web01'])
        self.assertIn('Restricted', mapped.resources[0]['folder_path'])
        acl_findings = [
            finding for finding in orchestrator.findings
            if finding.category in ('Secret permission', 'Secret Server read')
        ]
        self.assertEqual(len(acl_findings), 1)
        self.assertIn('Could not be read', acl_findings[0].action)
        self.assertNotIn(REVOKED_ACCESS_SKIP_REASON, acl_findings[0].action)

    def test_malformed_secret_without_id_is_skipped_without_aborting(self):
        self.client.secrets[1]['id'] = None
        self.client.secrets[3] = secret(
            3, 'ok', 6007, folderId=5, autoChangeEnabled=False,
            enableInheritPermissions=True,
            items=items(machine='web03', username='u', password='p'))
        orchestrator = self.orchestrator()
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual([resource['title'] for resource in mapped.resources], ['web03'])
        self.assertTrue(any(
            finding.category == 'Secret' and finding.item == '1' and 'id' in finding.action
            for finding in orchestrator.findings
        ))

    def test_get_secret_acl_skip_reason_rejects_none_state(self):
        from keepercommander.commands.pam_import.delinea_import import DelineaMapper
        from keepercommander.importer.thycotic.pam.models import FindingCollector

        mapper = DelineaMapper(
            self.params, self.client, DelineaImportOptions(server='ss'), FindingCollector()
        )
        with self.assertRaises(ValueError):
            mapper._get_secret_acl_skip_reason({'id': 1}, None)

    def test_reference_skip_with_unreadable_acl_uses_unreadable_reason(self):
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.secrets[1]['launcherConnectAsSecretId'] = 30
        self.client.secrets[30] = secret(
            30, 'jump', 6007, folderId=99, enableInheritPermissions=False,
            items=items(username='jump', password='jump-pw'))

        def list_secret_permissions(secret_id):
            if secret_id == 30:
                raise RuntimeError('acl down')
            return []

        self.client.list_secret_permissions = list_secret_permissions
        orchestrator = self.orchestrator()
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual(mapped.resources, [])
        skip_findings = [
            finding for finding in orchestrator.findings
            if finding.category == 'Secret permission'
            and finding.item == 'root/connect-as 30'
        ]
        self.assertEqual(len(skip_findings), 1)
        self.assertIn(UNREADABLE_ACL_SKIP_REASON, skip_findings[0].action)
        self.assertNotIn(REVOKED_ACCESS_SKIP_REASON, skip_findings[0].action)

    def test_non_list_folder_permissions_marks_folder_unreadable(self):
        self.client.secrets[1]['enableInheritPermissions'] = False
        self.client.list_folder_permissions.side_effect = lambda folder_id: {'error': 'denied'}
        self.client.secret_permission_rows = {
            1: [{'userId': 10, 'secretAccessRoleName': 'View'}],
        }
        orchestrator = self.orchestrator()
        mapped = orchestrator.map(Crosswalk())
        self.assertEqual(mapped.resources, [])
        self.assertTrue(any(
            finding.category == 'Folder permissions'
            and 'unexpected response' in finding.action
            for finding in orchestrator.findings
        ))

    def test_map_clears_cached_permissions_between_runs(self):
        from keepercommander.commands.pam_import.delinea_import import DelineaMapper
        from keepercommander.importer.thycotic.pam.models import FindingCollector

        self.client.secrets[1]['enableInheritPermissions'] = False
        self.client.secret_permission_rows = {1: []}
        mapper = DelineaMapper(
            self.params, self.client, DelineaImportOptions(server='ss', folders=['Servers']),
            FindingCollector(),
        )
        first = mapper.map(Crosswalk())
        self.assertEqual([resource['title'] for resource in first.resources], ['web01'])
        self.assertIn('Restricted', first.resources[0]['folder_path'])
        self.client.secret_permission_rows = {
            1: [{'userId': 10, 'secretAccessRoleName': 'View'}],
        }
        second = mapper.map(Crosswalk())
        self.assertEqual([resource['title'] for resource in second.resources], ['web01'])
        self.assertNotIn('Restricted', second.resources[0]['folder_path'])

    def test_downgraded_admin_secret_is_not_nested_on_kept_resource(self):
        self.client.secrets = {
            1: secret(1, 'root', 6007, folderId=5, autoChangeEnabled=True,
                      enableInheritPermissions=False,
                      items=items(machine='web01', username='root', password='pw1')),
            20: secret(20, 'admin-cred', 6007, folderId=5, autoChangeEnabled=False,
                       enableInheritPermissions=False,
                       items=items(machine='web01', username='admin', password='admin-pw')),
        }
        self.client.folder_permission_rows = {
            5: [{'userId': 10, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'}],
        }
        self.client.secret_permission_rows = {
            1: [{'userId': 10, 'secretAccessRoleName': 'Owner'}],
            20: [{'userId': 10, 'secretAccessRoleName': 'View'}],
        }
        original_rpc = self.client.get_secret_rpc

        def get_secret_rpc(secret_id):
            rpc = dict(original_rpc(secret_id))
            if secret_id == 1:
                rpc['privilegedAccountSecretId'] = 20
            return rpc

        self.client.get_secret_rpc = get_secret_rpc
        orchestrator = self.orchestrator()
        mapped = orchestrator.map(Crosswalk())
        by_user = {resource['users'][0]['title']: resource for resource in mapped.resources}
        self.assertIn('web01', [r['title'] for r in mapped.resources])
        web = by_user['root']
        self.assertNotIn('Restricted', web['folder_path'])
        self.assertEqual([u['title'] for u in web['users']], ['root'])
        self.assertNotIn('admin-pw', str(web['users']))
        self.assertNotIn('administrative_credentials', (web.get('pam_settings') or {}).get('connection') or {})
        self.assertTrue(any(
            finding.category == 'Secret permission' and finding.item == 'root/admin 20'
            and 'lower' in finding.action.casefold()
            for finding in orchestrator.findings
        ))

        # Inherit-on folder row Owner/View on the admin secret must also prevent nesting.
        self.client.folder_permission_rows = {
            5: [
                {'userId': 10, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'View'},
            ],
        }
        self.client.secrets[20]['enableInheritPermissions'] = True
        self.client.secret_permission_rows = {
            1: [{'userId': 10, 'secretAccessRoleName': 'Owner'}],
            20: [],
        }
        orchestrator = self.orchestrator()
        mapped = orchestrator.map(Crosswalk())
        web = next(r for r in mapped.resources if r['users'][0]['title'] == 'root')
        self.assertEqual([u['title'] for u in web['users']], ['root'])
        self.assertNotIn('admin-pw', str(web['users']))
        self.assertTrue(any(
            finding.category == 'Secret permission' and finding.item == 'root/admin 20'
            for finding in orchestrator.findings
        ))

    def test_restricted_folder_name_preserves_suffix_for_long_folder_names(self):
        from keepercommander.commands.pam_import.delinea_import import DelineaFolderNameMapper
        from keepercommander.importer.cyberark.pam.constants import MAX_SAFE_NAME_LENGTH

        mapper = DelineaFolderNameMapper()
        original = mapper.allocate_folder_name('Production Database Servers')
        first = mapper.allocate_folder_name('Production Database Servers', suffix=' - Restricted')
        second = mapper.allocate_folder_name('Production Database Servers', suffix=' - Restricted')
        self.assertNotEqual(original, first)
        self.assertNotEqual(first, second)
        self.assertLessEqual(len(first), MAX_SAFE_NAME_LENGTH)
        self.assertLessEqual(len(second), MAX_SAFE_NAME_LENGTH)
        self.assertTrue(first.endswith(' - Restricted'))
        self.assertTrue(second.endswith(' - Restricted #2'))

    def test_non_string_secret_role_in_mapper_isolates_without_crashing(self):
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.folder_permission_rows = {
            5: [{'userId': 10, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'}],
        }
        self.client.secret_permission_rows = {
            1: [{'userId': 10, 'secretAccessRoleName': 123}],
        }
        mapped = self.orchestrator().map(Crosswalk())
        self.assertEqual(len(mapped.resources), 1)
        self.assertIn('Restricted', mapped.resources[0]['folder_path'])
        restricted = next(name for name in mapped.folder_grants if 'Restricted' in name)
        self.assertEqual(mapped.folder_grants[restricted], [])

    def test_isolated_secret_strips_admin_not_covering_new_restricted_member(self):
        self.client.list_users = lambda: {
            10: {'userName': 'alice', 'emailAddress': 'alice@example.com'},
            11: {'userName': 'bob', 'emailAddress': 'bob@example.com'},
            12: {'userName': 'carol', 'emailAddress': 'carol@example.com'},
        }
        self.client.folders_by_id[9] = {'id': 9, 'folderName': 'Admins', 'folderPath': 'Admins'}
        self.client.folder_permission_rows = {
            5: [
                {'userId': 10, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
                {'userId': 11, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
            ],
            9: [
                {'userId': 10, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
                {'userId': 11, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
            ],
        }
        self.client.secrets = {
            1: secret(1, 'web01', 6007, folderId=5, autoChangeEnabled=True,
                      enableInheritPermissions=False,
                      items=items(machine='web01', username='web01', password='pw1')),
            2: secret(2, 'admin-pw', 6007, folderId=9, autoChangeEnabled=False,
                      enableInheritPermissions=True,
                      items=items(machine='admin01', username='admin', password='secret-admin-pw')),
        }
        self.client.secret_permission_rows = {
            1: [
                {'userId': 10, 'secretAccessRoleName': 'Owner'},
                {'userId': 12, 'secretAccessRoleName': 'Owner'},
            ],
            2: [],
        }
        original_rpc = self.client.get_secret_rpc
        self.client.get_secret_rpc = lambda sid: (
            {**original_rpc(sid), 'privilegedAccountSecretId': 2} if sid == 1 else original_rpc(sid)
        )
        orchestrator = DelineaImportOrchestrator(
            self.params, self.client, DelineaImportOptions(server='ss', folders=['Servers', 'Admins'])
        )
        mapped = orchestrator.map(Crosswalk())
        web = next(r for r in mapped.resources if r['host'] == 'web01')
        self.assertIn('Restricted', web['folder_path'])
        self.assertEqual([u['title'] for u in web['users']], ['web01'])
        self.assertNotIn('secret-admin-pw', str(web['users']))
        # Admin secret is still emitted in its own folder for Alice and Bob.
        admin_res = next(r for r in mapped.resources if r['host'] == 'admin01')
        self.assertTrue(admin_res['folder_path'].startswith('Admins/'))
        self.assertTrue(any(
            f.category == 'Secret permission' and f.item == 'web01/admin 2'
            for f in orchestrator.findings
        ))

    def test_isolated_secret_strips_inherit_on_admin_with_unreadable_folder(self):
        self.client.folders_by_id[9] = {'id': 9, 'folderName': 'Admins', 'folderPath': 'Admins'}
        self.client.folder_permission_rows = {
            5: [
                {'userId': 10, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
                {'userId': 11, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
            ],
        }
        orig_folder_perms = self.client.list_folder_permissions

        def list_folder_perms(folder_id):
            if folder_id == 9:
                raise RuntimeError('folder acl down')
            return orig_folder_perms(folder_id)

        self.client.list_folder_permissions = list_folder_perms
        self.client.secrets = {
            1: secret(1, 'web01', 6007, folderId=5, autoChangeEnabled=True,
                      enableInheritPermissions=False,
                      items=items(machine='web01', username='web01', password='pw1')),
            2: secret(2, 'admin-pw', 6007, folderId=9, autoChangeEnabled=False,
                      enableInheritPermissions=True,
                      items=items(machine='admin01', username='admin', password='secret-admin-pw')),
        }
        self.client.secret_permission_rows = {
            1: [{'userId': 10, 'secretAccessRoleName': 'Owner'}],
            # Stale mirrored row must not pass coverage when folder 9 cannot be read.
            2: [{'userId': 10, 'secretAccessRoleName': 'Owner'}],
        }
        original_rpc = self.client.get_secret_rpc
        self.client.get_secret_rpc = lambda sid: (
            {**original_rpc(sid), 'privilegedAccountSecretId': 2} if sid == 1 else original_rpc(sid)
        )
        orchestrator = DelineaImportOrchestrator(
            self.params, self.client, DelineaImportOptions(server='ss', folders=['Servers'])
        )
        mapped = orchestrator.map(Crosswalk())
        web = next(r for r in mapped.resources if r['host'] == 'web01')
        self.assertIn('Restricted', web['folder_path'])
        self.assertEqual([u['title'] for u in web['users']], ['web01'])
        self.assertNotIn('secret-admin-pw', str(web['users']))
        self.assertTrue(any(
            f.category == 'Secret permission' and f.item == 'web01/admin 2'
            for f in orchestrator.findings
        ))

    def test_inherit_on_secret_with_mixed_untrusted_folder_acl_isolates_empty(self):
        self.client.secrets[1]['enableInheritPermissions'] = True
        self.client.folder_permission_rows = {
            5: [
                {'userId': 10, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'},
                {'secretAccessRoleName': 'View'},
            ],
        }
        self.client.secret_permission_rows = {1: []}
        mapped = self.orchestrator().map(Crosswalk())
        self.assertEqual(len(mapped.resources), 1)
        self.assertIn('Restricted', mapped.resources[0]['folder_path'])
        restricted = next(name for name in mapped.folder_grants if 'Restricted' in name)
        self.assertEqual(mapped.folder_grants[restricted], [])


if __name__ == '__main__':
    unittest.main()
