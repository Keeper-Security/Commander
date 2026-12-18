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
from keepercommander.importer.thycotic.pam.secret_mapper import SecretMapper

sys.path.insert(0, os.path.dirname(__file__))
from _delinea_fixtures import items, secret  # noqa: E402


class _Client:
    """Minimal SecretServerClient double keyed by secret id -> password type name."""

    def __init__(self, secrets, password_types=None):
        self.secrets = secrets
        self.password_types = password_types or {}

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

    def get_secret_policy(self, _policy_id):
        return None


def _mapper(secrets, password_types):
    client = _Client(secrets, password_types)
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
        off = {
            'type': 'pamMachine', 'host': 'web01', 'port': '22',
            'folder_path': 'F/F - Resources', 'title': 'web01',
            'users': [{'title': 'a', 'rotation_settings': {'enabled': 'off'}}],
            'pam_settings': {
                'options': {'rotation': 'off'},
                'connection': {'administrative_credentials': 'AdminA'},
            },
        }
        on = {
            'type': 'pamMachine', 'host': 'web01', 'port': '22',
            'folder_path': 'F/F - Resources', 'title': 'web01',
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


if __name__ == '__main__':
    unittest.main()
