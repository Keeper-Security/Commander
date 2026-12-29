"""Live SecretMapper CyberArk-parity fields (connect_database, DN, managed, domain login, ports)."""

import os
import sys
import unittest

from keepercommander.importer.thycotic.pam import (
    Crosswalk,
    FindingCollector,
    LauncherMapper,
    RotationMapper,
)
from keepercommander.importer.thycotic.pam.policy import SecretPolicyResolver
from keepercommander.importer.thycotic.pam.models import SecretGrantTarget
from keepercommander.importer.thycotic.pam.permission_mapper import PermissionMapper
from keepercommander.importer.thycotic.pam.secret_mapper import SecretMapper

sys.path.insert(0, os.path.dirname(__file__))
from _delinea_fixtures import (  # noqa: E402
    items,
    secret,
    ssh_restriction_findings,
    ssh_restriction_policy,
    ssh_unverified_findings,
)


class _Client:
    """Minimal SecretServerClient double keyed by secret id -> password type name."""

    def __init__(self, secrets, password_types=None, policies=None, folders=None, unreadable_entities=()):
        self.secrets = secrets
        self.password_types = password_types or {}
        self.policies = policies or {}
        self.folders = folders or {}
        self.unreadable_entities = list(unreadable_entities)

    def get_secret(self, secret_id):
        return self.secrets.get(secret_id)

    def get_secret_settings(self, _secret_id):
        return None

    def get_secret_rpc(self, secret_id):
        name = self.password_types.get(secret_id)
        if not name:
            return None
        return {'passwordTypeId': secret_id, 'passwordTypeName': name}

    def get_password_type(self, type_id):
        name = self.password_types.get(type_id)
        return {'passwordTypeId': type_id, 'name': name} if name else None

    def get_secret_template(self, _template_id):
        return None

    def list_sites(self):
        return {}

    def get_secret_policy(self, policy_id):
        return self.policies.get(policy_id)

    def get_folder(self, folder_id):
        return self.folders.get(folder_id)


def _mapper(secrets, password_types, policies=None, folders=None, unreadable_entities=()):
    client = _Client(secrets, password_types, policies, folders, unreadable_entities)
    findings = FindingCollector()
    resolver = SecretPolicyResolver(client)
    crosswalk = Crosswalk()
    rotation = RotationMapper(client, resolver, crosswalk, findings)
    return SecretMapper(client, resolver, crosswalk, rotation, LauncherMapper(findings), findings), findings


class TestNormalizeDomainUsername(unittest.TestCase):
    def test_splits_domain_backslash_user(self):
        domain, login = SecretMapper.normalize_domain_username(
            r'DELINEALAB\connect.user', r'DELINEALAB\connect.user')
        self.assertEqual((domain, login), ('DELINEALAB', 'connect.user'))

    def test_splits_username_only_domain_user(self):
        domain, login = SecretMapper.normalize_domain_username('', r'CORP\jdoe')
        self.assertEqual((domain, login), ('CORP', 'jdoe'))


class TestSecretMapperParity(unittest.TestCase):
    def test_windows_winrm_resource_port_and_rdp_connection(self):
        row = secret(3, 'win', items=items(
            machine='ws01', username='lab.admin', password='pw', domain='DELINEALAB'))
        mapper, _ = _mapper({3: row}, {3: 'Windows Account'})
        mapped = mapper.map_secret(row, 'F')
        resource = mapped.resource
        self.assertEqual(resource['port'], '5986')
        self.assertTrue(resource['ssl_verification'])
        self.assertEqual(resource['domain_name'], 'DELINEALAB')
        self.assertEqual(resource['pam_settings']['connection']['port'], '3389')
        self.assertEqual(resource['pam_settings']['connection']['protocol'], 'rdp')
        user = resource['users'][0]
        self.assertEqual(user['login'], r'DELINEALAB\lab.admin')
        self.assertTrue(user['managed'])

    def test_windows_fqdn_domain_uses_upn_login(self):
        row = secret(3, 'win', items=items(
            machine='ws01', username='lab.admin', password='pw', domain='delinealab.local'))
        mapper, _ = _mapper({3: row}, {3: 'Windows Account'})
        user = mapper.map_secret(row, 'F').resource['users'][0]
        self.assertEqual(user['login'], 'lab.admin@delinealab.local')

    def test_directory_use_ssl_and_qualified_login(self):
        row = secret(1, 'ad', items=items(
            domain='corp.local', username='jdoe', password='pw',
            distinguished_name='CN=Jane,DC=corp,DC=local'))
        mapper, _ = _mapper({1: row}, {1: 'Active Directory Account'})
        resource = mapper.map_secret(row, 'F').resource
        self.assertEqual(resource['type'], 'pamDirectory')
        self.assertEqual(resource['host'], 'corp.local')
        self.assertEqual(resource['domain_name'], 'corp.local')
        self.assertEqual(resource['port'], '636')
        self.assertTrue(resource['use_ssl'])
        user = resource['users'][0]
        self.assertEqual(user['login'], 'jdoe@corp.local')
        self.assertEqual(user['distinguished_name'], 'CN=Jane,DC=corp,DC=local')
        self.assertTrue(user['managed'])

    def test_directory_port_389_not_ssl(self):
        row = secret(1, 'ad', items=items(domain='corp.local', username='jdoe', port='389'))
        mapper, _ = _mapper({1: row}, {1: 'Active Directory Account'})
        self.assertFalse(mapper.map_secret(row, 'F').resource['use_ssl'])

    def test_database_connect_database(self):
        row = secret(2, 'db', items=items(
            server='db01', username='sa', password='pw', database='AppDb', port='1433'))
        mapper, _ = _mapper({2: row}, {2: 'SQL Server Account'})
        mapped = mapper.map_secret(row, 'F')
        user = mapped.resource['users'][0]
        self.assertEqual(user['connect_database'], 'AppDb')
        self.assertTrue(user['managed'])
        self.assertEqual(mapped.resource['database_type'], 'mssql')

    def test_ssh_secret_policy_disables_connections(self):
        row = secret(
            197, 'unix_ssh_test',
            items=items(machine='10.0.0.8', username='ubuntu', password='pw'),
            secretPolicyId=4,
            enableInheritSecretPolicy=False,
            restrictSshCommands=False,
        )
        mapper, findings = _mapper(
            {197: row},
            {197: 'Unix Account (SSH)'},
            policies={4: ssh_restriction_policy()},
        )
        resource = mapper.map_secret(row, 'F').resource
        self.assertEqual(resource['pam_settings']['connection']['protocol'], 'ssh')
        self.assertEqual(resource['pam_settings']['options']['connections'], 'off')
        self.assertEqual(
            [f.item for f in ssh_restriction_findings(findings)], ['unix_ssh_test (#197)']
        )

    def test_ssh_folder_policy_disables_connections(self):
        row = secret(
            197, 'unix_ssh_test',
            items=items(machine='10.0.0.8', username='ubuntu', password='pw'),
            folderId=96,
            secretPolicyId=-1,
            enableInheritSecretPolicy=True,
            restrictSshCommands=False,
        )
        mapper, findings = _mapper(
            {197: row},
            {197: 'Unix Account (SSH)'},
            policies={4: ssh_restriction_policy()},
            folders={96: {
                'id': 96,
                'secretPolicyId': 4,
                'inheritSecretPolicy': False,
            }},
        )
        resource = mapper.map_secret(row, 'F').resource
        self.assertEqual(resource['pam_settings']['options']['connections'], 'off')
        self.assertEqual(
            [f.item for f in ssh_restriction_findings(findings)], ['unix_ssh_test (#197)']
        )

    def test_ssh_unreadable_settings_disables_connections(self):
        row = secret(
            197, 'unix_ssh_test',
            items=items(machine='10.0.0.8', username='ubuntu', password='pw'),
            restrictSshCommands=False,
        )
        mapper, findings = _mapper(
            {197: row},
            {197: 'Unix Account (SSH)'},
            unreadable_entities=[('secret_settings', 197)],
        )
        resource = mapper.map_secret(row, 'F').resource
        self.assertEqual(resource['pam_settings']['options']['connections'], 'off')
        self.assertEqual(
            [f.item for f in ssh_unverified_findings(findings)], ['unix_ssh_test (#197)']
        )

    def test_ssh_unreadable_policy_disables_connections(self):
        row = secret(
            197, 'unix_ssh_test',
            items=items(machine='10.0.0.8', username='ubuntu', password='pw'),
            secretPolicyId=4,
            enableInheritSecretPolicy=False,
            restrictSshCommands=False,
        )
        mapper, findings = _mapper(
            {197: row},
            {197: 'Unix Account (SSH)'},
            policies={},
        )
        resource = mapper.map_secret(row, 'F').resource
        self.assertEqual(resource['pam_settings']['options']['connections'], 'off')
        self.assertEqual(
            [f.item for f in ssh_unverified_findings(findings)], ['unix_ssh_test (#197)']
        )

    def test_ssh_unreadable_folder_policy_disables_connections(self):
        row = secret(
            197, 'unix_ssh_test',
            items=items(machine='10.0.0.8', username='ubuntu', password='pw'),
            folderId=96,
            enableInheritSecretPolicy=True,
            restrictSshCommands=False,
        )
        mapper, findings = _mapper(
            {197: row},
            {197: 'Unix Account (SSH)'},
            folders={},
        )
        resource = mapper.map_secret(row, 'F').resource
        self.assertEqual(resource['pam_settings']['options']['connections'], 'off')
        self.assertEqual(
            [f.item for f in ssh_unverified_findings(findings)], ['unix_ssh_test (#197)']
        )

    def test_rdp_secret_policy_leaves_connections_on(self):
        row = secret(
            170, 'VM_CONNECTOR_01',
            items=items(machine='win01', username='admin', password='pw'),
            secretPolicyId=4,
            enableInheritSecretPolicy=False,
            restrictSshCommands=False,
        )
        mapper, findings = _mapper(
            {170: row},
            {170: 'Windows Account'},
            policies={4: ssh_restriction_policy()},
        )
        resource = mapper.map_secret(row, 'F').resource
        self.assertEqual(resource['pam_settings']['connection']['protocol'], 'rdp')
        self.assertEqual(resource['pam_settings']['options']['connections'], 'on')
        self.assertEqual(ssh_restriction_findings(findings), [])

    def test_login_path_includes_url(self):
        row = secret(39, 'web', items=items(
            username='u', password='p', url='https://example.com'))
        mapper, _ = _mapper({39: row}, {39: 'Azure AD'})
        mapped = mapper.map_secret(row, 'F')
        self.assertIsNone(mapped.resource)
        self.assertEqual(mapped.login_record['url'], 'https://example.com')
        self.assertEqual(mapped.login_record['type'], 'login')

    def test_map_reference_user_enriches_managed_and_dn(self):
        row = secret(9, 'admin', items=items(
            username='admin', password='secret',
            distinguished_name='CN=Admin,DC=corp,DC=local'))
        mapper, _ = _mapper({9: row}, {})
        record = mapper.map_reference_user(row)
        self.assertTrue(record['managed'])
        self.assertEqual(record['distinguished_name'], 'CN=Admin,DC=corp,DC=local')

    def test_packed_domain_field_normalized(self):
        row = secret(3, 'win', items=items(
            machine='ws01',
            username=r'DELINEALAB\connect.user',
            domain=r'DELINEALAB\connect.user',
            password='pw'))
        mapper, _ = _mapper({3: row}, {3: 'Windows Account'})
        user = mapper.map_secret(row, 'F').resource['users'][0]
        self.assertEqual(user['login'], r'DELINEALAB\connect.user')

    def test_merge_resources_recomputes_rotation_flag(self):
        """M-12: merged users with rotation on must flip resource options.rotation."""
        mapper, findings = _mapper({}, {})
        shared_acl = (('user', 1, 'viewer'),)
        off = {
            'type': 'pamMachine', 'host': 'web01', 'port': '22',
            'folder_path': 'F/F - Resources', 'title': 'web01',
            '_source_acl': shared_acl,
            'users': [{'title': 'a', 'rotation_settings': {'enabled': 'off'}}],
            'pam_settings': {
                'options': {'rotation': 'off'},
                'connection': {'administrative_credentials': 'AdminA'},
            },
        }
        on = {
            'type': 'pamMachine', 'host': 'web01', 'port': '22',
            'folder_path': 'F/F - Resources', 'title': 'web01',
            '_source_acl': shared_acl,
            'users': [{'title': 'b', 'rotation_settings': {'enabled': 'on'}}],
            'pam_settings': {
                'options': {'rotation': 'on'},
                'connection': {'administrative_credentials': 'AdminB'},
            },
        }
        merged = mapper.merge_resources([off, on])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]['pam_settings']['options']['rotation'], 'on')
        self.assertEqual([user['title'] for user in merged[0]['users']], ['a', 'b'])
        self.assertEqual(
            merged[0]['pam_settings']['connection']['administrative_credentials'],
            'AdminA')
        self.assertTrue(any(
            finding.category == 'Administrative credentials' and 'AdminB' in finding.action
            for finding in findings))

    def test_merge_keeps_restricted_and_unrestricted_ssh_resources_apart(self):
        mapper, _ = _mapper({}, {})
        shared_acl = (('user', 1, 'viewer'),)
        unrestricted = {
            'type': 'pamMachine', 'host': 'ssh01', 'port': '22',
            'folder_path': 'F/F - Resources', 'title': 'ssh01',
            '_source_acl': shared_acl,
            '_source_secret_id': 1,
            'users': [{'title': 'ops'}],
            'pam_settings': {
                'options': {'rotation': 'off', 'connections': 'on'},
                'connection': {'protocol': 'ssh', 'port': '22'},
            },
        }
        restricted = {
            'type': 'pamMachine', 'host': 'ssh01', 'port': '22',
            'folder_path': 'F/F - Resources', 'title': 'ssh01',
            '_source_acl': shared_acl,
            '_source_secret_id': 2,
            'users': [{'title': 'deploy'}],
            'pam_settings': {
                'options': {'rotation': 'off', 'connections': 'off'},
                'connection': {'protocol': 'ssh', 'port': '22'},
            },
        }
        for order in ([unrestricted, restricted], [restricted, unrestricted]):
            with self.subTest(first=order[0]['users'][0]['title']):
                merged = mapper.merge_resources(order)
                self.assertEqual(len(merged), 2)
                by_user = {r['users'][0]['title']: r for r in merged}
                self.assertEqual(by_user['ops']['pam_settings']['options']['connections'], 'on')
                self.assertEqual(by_user['deploy']['pam_settings']['options']['connections'], 'off')
                self.assertNotEqual(by_user['ops']['title'], by_user['deploy']['title'])

    def test_merge_keeps_resources_with_different_acls_apart(self):
        mapper, _ = _mapper({}, {})
        alice = {
            'type': 'pamMachine', 'host': 'web01', 'port': '3389',
            'folder_path': 'F/F - Resources', 'title': 'web01',
            '_source_acl': (('user', 1, 'viewer'),),
            'users': [{'title': 'alice', 'password': 'alice-secret'}],
            'pam_settings': {'connection': {'administrative_credentials': 'AliceAdmin'}},
        }
        bob = {
            'type': 'pamMachine', 'host': 'web01', 'port': '3389',
            'folder_path': 'F/F - Resources', 'title': 'web01',
            '_source_acl': (('user', 2, 'viewer'),),
            'users': [{'title': 'bob', 'password': 'bob-secret'}],
            'pam_settings': {'connection': {'administrative_credentials': 'BobAdmin'}},
        }
        merged = mapper.merge_resources([alice, bob])
        self.assertEqual(len(merged), 2)
        by_user = {
            resource['users'][0]['title']: resource for resource in merged
        }
        self.assertEqual(
            by_user['alice']['pam_settings']['connection']['administrative_credentials'],
            'AliceAdmin')
        self.assertEqual(by_user['bob']['users'][0]['password'], 'bob-secret')
        self.assertNotIn('bob', [user['title'] for user in by_user['alice']['users']])
        self.assertNotEqual(by_user['alice']['title'], by_user['bob']['title'])
        self.assertTrue(all('_source_acl' not in resource for resource in merged))

    def test_unmapped_resources_on_same_host_do_not_merge(self):
        mapper, _ = _mapper({}, {})
        first = {
            'type': 'pamMachine', 'host': 'web01', 'port': '3389',
            'folder_path': 'F/F - Resources', 'title': 'web01',
            'users': [{'title': 'alice', 'password': 'alice-secret'}],
        }
        second = {
            'type': 'pamMachine', 'host': 'web01', 'port': '3389',
            'folder_path': 'F/F - Resources', 'title': 'web01',
            'users': [{'title': 'bob', 'password': 'bob-secret'}],
        }
        merged = mapper.merge_resources([first, second])
        self.assertEqual(len(merged), 2)
        self.assertEqual(
            {resource['users'][0]['password'] for resource in merged},
            {'alice-secret', 'bob-secret'},
        )

    def test_grants_follow_secret_id_after_title_split(self):
        mapper, _ = _mapper({}, {})
        alice = {
            'type': 'pamMachine', 'host': 'db-prod', 'port': '1433',
            'folder_path': 'F/F - Resources', 'title': 'db-prod',
            '_source_acl': (('user', 1, 'viewer'),),
            '_source_secret_id': 11,
            'users': [{'title': 'alice', 'password': 'alice-secret'}],
        }
        bob = {
            'type': 'pamMachine', 'host': 'db-prod', 'port': '1433',
            'folder_path': 'F/F - Resources', 'title': 'db-prod',
            '_source_acl': (('user', 2, 'viewer'),),
            '_source_secret_id': 22,
            'users': [],
        }
        grants = [
            SecretGrantTarget(11, 'alice', 'F', resource_title='db-prod'),
            SecretGrantTarget(22, 'orphan', 'F', resource_title='db-prod'),
        ]
        merged = mapper.merge_resources([alice, bob], grants)
        alice_resource = next(
            resource for resource in merged
            if any(
                user.get('password') == 'alice-secret'
                for user in resource.get('users') or []
            )
        )
        userless = next(resource for resource in merged if not resource.get('users'))
        self.assertEqual(grants[0].resource_title, alice_resource['title'])
        self.assertEqual(grants[1].resource_title, userless['title'])
        self.assertNotEqual(grants[0].resource_title, grants[1].resource_title)
        self.assertTrue(all('_source_secret_id' not in resource for resource in merged))

    def test_shared_user_title_does_not_steal_grants(self):
        mapper, _ = _mapper({}, {})
        first = {
            'type': 'pamMachine', 'host': 'web01', 'port': '22',
            'folder_path': 'F/F - Resources', 'title': 'web01',
            '_source_acl': (('user', 1, 'viewer'),),
            '_source_secret_id': 1,
            'users': [
                {'title': 'app', 'password': 'app-secret'},
                {'title': 'shared-admin', 'password': 'admin-secret'},
            ],
        }
        second = {
            'type': 'pamMachine', 'host': 'web01', 'port': '22',
            'folder_path': 'F/F - Resources', 'title': 'web01',
            '_source_acl': (('user', 2, 'viewer'),),
            '_source_secret_id': 2,
            'users': [
                {'title': 'db', 'password': 'db-secret'},
                {'title': 'shared-admin', 'password': 'admin-secret'},
            ],
        }
        grants = [
            SecretGrantTarget(1, 'app', 'F'),
            SecretGrantTarget(2, 'db', 'F'),
        ]
        merged = mapper.merge_resources([first, second], grants)
        by_user = {
            next(user['title'] for user in resource['users'] if user['title'] != 'shared-admin'):
            resource
            for resource in merged
        }
        self.assertEqual(grants[0].resource_title, by_user['app']['title'])
        self.assertEqual(grants[1].resource_title, by_user['db']['title'])

    def test_matching_resource_and_record_titles_route_split_grants(self):
        mapper, _ = _mapper({}, {})
        first = {
            'type': 'pamMachine', 'host': 'web01', 'port': '22',
            'folder_path': 'F/F - Resources', 'title': 'web01',
            '_source_acl': (('user', 1, 'viewer'),),
            '_source_secret_id': 7,
            'users': [{'title': 'web01', 'password': 'secret-1'}],
        }
        second = {
            'type': 'pamMachine', 'host': 'web01', 'port': '22',
            'folder_path': 'F/F - Resources', 'title': 'web01',
            '_source_acl': (('user', 2, 'viewer'),),
            '_source_secret_id': 8,
            'users': [{'title': 'web01 #8', 'password': 'secret-2'}],
        }
        grants = [
            SecretGrantTarget(7, 'web01', 'F'),
            SecretGrantTarget(8, 'web01 #8', 'F'),
        ]
        merged = mapper.merge_resources([first, second], grants)
        by_secret = {
            resource['users'][0]['title']: resource['title'] for resource in merged
        }
        self.assertEqual(grants[0].resource_title, by_secret['web01'])
        self.assertEqual(grants[1].resource_title, by_secret['web01 #8'])
        self.assertNotEqual(grants[0].resource_title, grants[1].resource_title)

    def test_unsorted_list_acl_merges_with_sorted_tuple_acl(self):
        mapper, _ = _mapper({}, {})
        first = {
            'type': 'pamMachine', 'host': 'web01', 'port': '22',
            'folder_path': 'F/F - Resources', 'title': 'web01',
            '_source_acl': [('user', 2, 'viewer'), ('user', 1, 'viewer'), ('user', 2, 'viewer')],
            '_source_secret_id': 1,
            'users': [{'title': 'alice', 'password': 'p1'}],
        }
        second = {
            'type': 'pamMachine', 'host': 'web01', 'port': '22',
            'folder_path': 'F/F - Resources', 'title': 'web01',
            '_source_acl': (('user', 1, 'viewer'), ('user', 2, 'viewer')),
            '_source_secret_id': 2,
            'users': [{'title': 'bob', 'password': 'p2'}],
        }
        merged = mapper.merge_resources([first, second])
        self.assertEqual(len(merged), 1)
        self.assertEqual([user['title'] for user in merged[0]['users']], ['alice', 'bob'])

    def test_unmatched_and_duplicate_secret_ids_clear_stale_resource_grants(self):
        mapper, findings = _mapper({}, {})
        alice = {
            'type': 'pamMachine', 'host': 'web01', 'port': '22',
            'folder_path': 'F/F - Resources', 'title': 'web01',
            '_source_acl': (('user', 1, 'viewer'),),
            'users': [{'title': 'alice', 'password': 'p1'}],
        }
        bob = {
            'type': 'pamMachine', 'host': 'web01', 'port': '22',
            'folder_path': 'F/F - Resources', 'title': 'web01',
            '_source_acl': (('user', 2, 'viewer'),),
            'users': [{'title': 'bob', 'password': 'p2'}],
        }
        stale = SecretGrantTarget(11, 'bob', 'F', resource_title='web01')
        zero_id = SecretGrantTarget(0, 'anon', 'F', resource_title='web01')
        mapper.merge_resources([alice, bob], [stale, zero_id])
        self.assertEqual(stale.resource_title, '')
        self.assertEqual(zero_id.resource_title, '')
        self.assertTrue(any(f.item == 'bob' for f in findings))

        dup_mapper, dup_findings = _mapper({}, {})
        dup_a = dict(alice, _source_secret_id=99)
        dup_b = dict(bob, _source_secret_id=99)
        dup_grant = SecretGrantTarget(99, 'dup', 'F', resource_title='web01')
        dup_mapper.merge_resources([dup_a, dup_b], [dup_grant])
        self.assertEqual(dup_grant.resource_title, '')
        self.assertTrue(any('secret 99' == f.item for f in dup_findings))

        cross_mapper, cross_findings = _mapper({}, {})
        cross_a = dict(alice, _source_secret_id=100, folder_path='A/A - Resources')
        cross_b = dict(bob, _source_secret_id=100, folder_path='B/B - Resources')
        cross_grant = SecretGrantTarget(100, 'cross', 'A', resource_title='web01')
        cross_mapper.merge_resources([cross_a, cross_b], [cross_grant])
        self.assertEqual(cross_grant.resource_title, '')
        self.assertTrue(any('secret 100' == f.item for f in cross_findings))

    def test_title_deduplication_is_scoped_by_folder_and_trimmed(self):
        mapper, _ = _mapper({}, {})
        folder_a = {
            'type': 'pamMachine', 'host': 'web01', 'port': '22',
            'folder_path': 'FolderA/FolderA - Resources', 'title': 'web01',
            '_source_acl': (('user', 1, 'viewer'),),
            'users': [{'title': 'alice', 'password': 'p1'}],
        }
        folder_b = {
            'type': 'pamMachine', 'host': 'web01', 'port': '22',
            'folder_path': 'FolderB/FolderB - Resources', 'title': 'web01',
            '_source_acl': (('user', 2, 'viewer'),),
            'users': [{'title': 'bob', 'password': 'p2'}],
        }
        same_folder_spaced = {
            'type': 'pamMachine', 'host': 'web01', 'port': '22',
            'folder_path': 'FolderA/FolderA - Resources', 'title': '  web01  ',
            '_source_acl': (('user', 3, 'viewer'),),
            'users': [{'title': 'carol', 'password': 'p3'}],
        }
        merged = mapper.merge_resources([folder_a, folder_b, same_folder_spaced])
        result = [(r['folder_path'], r['title']) for r in merged]
        self.assertEqual(result, [
            ('FolderA/FolderA - Resources', 'web01'),
            ('FolderB/FolderB - Resources', 'web01'),
            ('FolderA/FolderA - Resources', 'web01 - carol'),
        ])


class TestSecretAclKey(unittest.TestCase):
    def test_group_rows_with_zero_user_id_stay_distinct(self):
        first = PermissionMapper.build_secret_acl_key([
            {'userId': 0, 'groupId': 50, 'secretAccessRoleName': 'View'},
        ])
        second = PermissionMapper.build_secret_acl_key([
            {'userId': 0, 'groupId': 51, 'secretAccessRoleName': 'View'},
        ])
        self.assertEqual(first, (('group', 50, 'viewer'),))
        self.assertEqual(second, (('group', 51, 'viewer'),))
        self.assertNotEqual(first, second)

    def test_folder_role_is_not_used_as_secret_access(self):
        acl = PermissionMapper.build_secret_acl_key([
            {'userId': 10, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': None},
        ])
        self.assertEqual(acl, ())

    def test_folder_only_grant_included_when_folder_roles_enabled(self):
        folder_rows = [
            {'userId': 10, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'},
            {'userId': 20, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': None},
        ]
        override_rows = [{'userId': 10, 'secretAccessRoleName': 'View'}]
        folder_key = PermissionMapper.build_secret_acl_key(
            folder_rows, include_folder_roles=True,
        )
        override_key = PermissionMapper.build_secret_acl_key(override_rows)
        self.assertEqual(
            folder_key,
            (('user', 10, 'viewer'), ('user', 20, 'full-manager')),
        )
        self.assertNotEqual(folder_key, override_key)

    def test_partial_invalid_or_unknown_rows_fail_closed(self):
        cases = [
            [
                {'userId': 10, 'secretAccessRoleName': 'View'},
                {'userId': 11, 'secretAccessRoleName': 'CustomView'},
            ],
            [
                {'userId': 10, 'secretAccessRoleName': 'View'},
                {'groupId': -5, 'secretAccessRoleName': 'Owner'},
            ],
            [
                {'userId': 10, 'secretAccessRoleName': 'View'},
                'bad-row',
            ],
        ]
        for rows in cases:
            with self.subTest(rows=rows):
                self.assertEqual(PermissionMapper.build_secret_acl_key(rows), ())

    def test_unparseable_rows_yield_empty_acl(self):
        acl = PermissionMapper.build_secret_acl_key([
            {'userId': -1, 'groupId': 0, 'secretAccessRoleName': 'View'},
            {'secretAccessRoleName': 'View'},
            'bad-row',
        ])
        self.assertEqual(acl, ())

    def test_effective_rows_fail_closed_on_missing_flag_or_unparseable_secret_rows(self):
        folder_rows = [
            {'userId': 10, 'folderAccessRoleName': 'View', 'secretAccessRoleName': 'View'},
            {'userId': 20, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': None},
        ]
        self.assertEqual(
            PermissionMapper.select_effective_secret_permission_rows(
                {'id': 1}, [], folder_rows,
            ),
            ([], False),
        )
        bad_secret_rows = [{'userId': 0, 'groupId': 0, 'secretAccessRoleName': 'View'}]
        self.assertEqual(
            PermissionMapper.select_effective_secret_permission_rows(
                {'id': 2, 'enableInheritPermissions': True}, bad_secret_rows, folder_rows,
            ),
            (bad_secret_rows, False),
        )
        matching_secret_rows = [{'userId': 10, 'secretAccessRoleName': 'View'}]
        self.assertEqual(
            PermissionMapper.select_effective_secret_permission_rows(
                {'id': 3, 'enableInheritPermissions': True}, matching_secret_rows, folder_rows,
            ),
            (folder_rows, True),
        )
        folder_only_rows = [
            {'userId': 20, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': None},
        ]
        self.assertEqual(
            PermissionMapper.select_effective_secret_permission_rows(
                {'id': 7, 'enableInheritPermissions': True}, folder_only_rows, folder_only_rows,
            ),
            (folder_only_rows, True),
        )
        self.assertEqual(
            PermissionMapper.select_effective_secret_permission_rows(
                {'id': 4, 'enableInheritPermissions': True}, [], folder_rows,
            ),
            (folder_rows, True),
        )
        self.assertFalse(
            PermissionMapper.is_permission_override(
                {'id': 5, 'enableInheritPermissions': True}, None, [],
            )
        )
        self.assertFalse(
            PermissionMapper.is_permission_override(
                {'id': 6, 'enableInheritPermissions': True}, [], ['bad-row'],
            )
        )
        self.assertEqual(
            PermissionMapper.build_secret_acl_key(
                ['bad-row'], include_folder_roles=True,
            ),
            (),
        )
        non_string_role_rows = [{'userId': 10, 'secretAccessRoleName': 123}]
        self.assertEqual(
            PermissionMapper.select_effective_secret_permission_rows(
                {'id': 8, 'enableInheritPermissions': True}, non_string_role_rows, folder_rows,
            ),
            (non_string_role_rows, False),
        )
        from keepercommander.importer.thycotic.pam.role_mapper import RoleResolver
        self.assertIsNone(RoleResolver.map_secret_to_nsf(123))
        self.assertIsNone(RoleResolver.map_folder_to_nsf('Owner', 123))
        self.assertIsNone(RoleResolver.to_classic_record_flags(123))
        self.assertIsNone(RoleResolver.to_classic_folder_flags(123))
        pm = PermissionMapper({}, {}, FindingCollector())
        self.assertTrue(pm.secret_acl_narrows_folder(folder_rows, non_string_role_rows))

        # Downgraded team masked by member's higher direct grant must still narrow,
        # and user-only ACL must not cover a required team grant.
        from keepercommander.importer.thycotic.pam.constants import PrincipalKind
        from keepercommander.importer.thycotic.pam.models import AccessGrant, Principal
        team_groups = {20: {'name': 'Ops', 'users': [10]}}
        team_pm = PermissionMapper({10: {'userName': 'alice', 'emailAddress': 'alice@example.com'}}, team_groups, FindingCollector())
        self.assertTrue(team_pm.secret_acl_narrows_folder(
            [{'groupId': 20, 'folderAccessRoleName': 'Owner', 'secretAccessRoleName': 'Owner'}],
            [{'groupId': 20, 'secretAccessRoleName': 'View'}, {'userId': 10, 'secretAccessRoleName': 'Owner'}],
        ))
        self.assertFalse(team_pm.acl_covers_grants(
            [{'userId': 10, 'secretAccessRoleName': 'Owner'}],
            [AccessGrant(Principal(PrincipalKind.TEAM, 20, 'Ops'), 'viewer')],
        ))

    def test_string_false_enable_inherit_secret_policy_uses_secret_policy_id(self):
        row = secret(
            197, 'unix_ssh_test',
            items=items(machine='10.0.0.8', username='ubuntu', password='pw'),
            secretPolicyId=4,
            enableInheritSecretPolicy='false',
            restrictSshCommands=False,
        )
        mapper, findings = _mapper(
            {197: row},
            {197: 'Unix Account (SSH)'},
            policies={4: ssh_restriction_policy()},
        )
        resource = mapper.map_secret(row, 'F').resource
        self.assertEqual(resource['pam_settings']['options']['connections'], 'off')
        self.assertEqual(
            [f.item for f in ssh_restriction_findings(findings)], ['unix_ssh_test (#197)']
        )


if __name__ == '__main__':
    unittest.main()
