"""DelineaPamClient: folder loading and secret lookup."""

import os
import unittest
from unittest import mock

from keepercommander.importer.thycotic.pam import DelineaPamClient
from keepercommander.importer.thycotic.thycotic import ThycoticMixin

FOLDERS = {
    1: {'id': 1, 'folderName': 'Personal Folders', 'folderPath': '\\Personal Folders'},
    5: {'id': 5, 'folderName': 'Servers', 'folderPath': '\\Servers'},
    3: {'id': 3, 'folderName': 'Databases', 'folderPath': ''},
}


class _ReadSecretError:
    def __init__(self, status='N/A', message='unreadable'):
        self.status = status
        self.message = message


class _ReadSecretResult:
    def __init__(self, secret=None, error=None):
        self.secret = secret
        self.error = error


class _ReadSecretError:
    def __init__(self, status='N/A', message='unreadable'):
        self.status = status
        self.message = message


class _ReadSecretResult:
    def __init__(self, secret=None, error=None):
        self.secret = secret
        self.error = error


class _Auth:
    """Fake ``ThycoticAuth``: entity payloads by path, lookup rows by folder id."""

    def __init__(self, entities=None, lookups=None):
        self.entities = entities or {}
        self.lookups = lookups or {}
        self.entity_calls = []
        self.search_calls = []
        self.checkout_comment = ''

    def thycotic_entity(self, path):
        self.entity_calls.append(path)
        return self.entities.get(path)

    def read_secret(self, secret_id):
        """Mirrors checkout-aware secret read used by DelineaPamClient.secret()."""
        path = f'/v1/secrets/{secret_id}'
        self.entity_calls.append(path)
        payload = self.entities.get(path)
        if isinstance(payload, dict):
            return _ReadSecretResult(secret=payload)
        return _ReadSecretResult(error=_ReadSecretError())

    def thycotic_search(self, path):
        self.search_calls.append(path)
        params = set(path.split('?', 1)[-1].split('&'))
        for folder_id, rows in self.lookups.items():
            if f'filter.folderId={folder_id}' in params:
                return rows
        return []


class _ClientCase(unittest.TestCase):
    def client(self, entities=None, lookups=None):
        self.auth = _Auth(entities, lookups)
        patcher = mock.patch.object(ThycoticMixin, '_load_folders',
                                    return_value={k: dict(v) for k, v in FOLDERS.items()})
        self.load_folders = patcher.start()
        self.addCleanup(patcher.stop)
        return DelineaPamClient(self.auth)


class TestConnectProxy(unittest.TestCase):
    def test_proxy_is_set_before_the_token_request(self):
        from keepercommander.importer.thycotic.thycotic import ThycoticAuth

        proxies = {'https': 'http://proxy.example:8080'}
        seen = {}

        def authenticate(auth, username, password, on_totp=None):
            seen['proxy'] = auth.proxy

        with mock.patch.dict(os.environ, {
            'KEEPER_THYCOTIC_USER': 'importer',
            'KEEPER_THYCOTIC_PASSWORD': 'secret',
        }), mock.patch.object(ThycoticAuth, 'authenticate', authenticate):
            client = DelineaPamClient.connect('https://ss.example.com/', proxy=proxies)

        self.assertIsNotNone(client)
        self.assertEqual(seen.get('proxy'), proxies)
        self.assertEqual(client.auth.proxy, proxies)


class TestValueHelpers(unittest.TestCase):
    def test_secret_name_key_precedence(self):
        for row, expected in [({'value': 'a', 'name': 'b'}, 'a'), ({'value': '', 'name': 'b'}, 'b'),
                              ({'secretName': 'c'}, 'c'), ({'value': 42}, '42'), ({}, '')]:
            with self.subTest(row=row):
                self.assertEqual(DelineaPamClient._secret_name(row), expected)


class TestFolders(_ClientCase):
    def test_folders_omit_personal_root_and_load_once(self):
        client = self.client()
        self.assertEqual(sorted(client.folders()), [3, 5])
        self.assertIn(1, client._folder_index())
        client.folders()
        self.load_folders.assert_called_once_with(self.auth)

    def test_load_failure_gives_empty_results(self):
        client = self.client()
        self.load_folders.return_value = None
        self.assertEqual(client.folders(), {})

    def test_secrets_lookup_dedupes_and_skips_bad_rows(self):
        client = self.client(lookups={5: [
            {'id': 1, 'value': 'a'}, {'id': 1, 'value': 'dup'}, {'value': 'no id'}, {'id': None},
            'not a dict', {'id': 2, 'name': 'b'},
        ]})
        self.assertEqual(client.secrets_lookup(5), [{'id': 1, 'name': 'a'}, {'id': 2, 'name': 'b'}])
        self.assertEqual(client.secret_ids([5, 5]), [1, 2, 1, 2])

    def test_secrets_lookup_includes_restricted(self):
        client = self.client(lookups={5: [{'id': 1, 'value': 'a'}]})
        self.assertEqual(client.secrets_lookup(5), [{'id': 1, 'name': 'a'}])
        self.assertEqual(self.auth.search_calls, [
            '/v1/secrets/lookup?filter.folderId=5&filter.includeRestricted=true',
        ])


class _EntityResponse:
    def __init__(self, data=None, status=None):
        self.data = data
        self.status = status


class TestCachedEntityReads(_ClientCase):
    def test_missing_is_cached_and_throttle_is_retried(self):
        client = self.client()
        self.auth._read_entity = mock.Mock(side_effect=[
            _EntityResponse(status=404),
            _EntityResponse(status=429),
            _EntityResponse(data={'name': 'Unix'}),
        ])
        self.assertIsNone(client.secret_policy(12))
        self.assertIsNone(client.secret_policy(12))
        self.assertIsNone(client.password_type(9))
        self.assertEqual(client.password_type(9)['name'], 'Unix')
        self.assertEqual(self.auth._read_entity.call_count, 3)
        self.assertEqual(
            client.unreadable, [('secret_policy', 12), ('password_type', 9)])

    def test_old_rpc_endpoint_is_quiet_and_other_misses_are_recorded(self):
        client = self.client()
        self.auth._read_entity = mock.Mock(side_effect=[
            _EntityResponse(status=404),
            _EntityResponse(status=429),
            _EntityResponse(status=500),
        ])
        self.assertIsNone(client.secret_rpc(4))
        self.assertIsNone(client.secret_rpc(4))
        self.assertIsNone(client.rpc_script_secrets(4))
        self.assertEqual(client.unreadable, [
            ('secret_rpc', 4), ('rpc_script_secrets', 4)])


class TestSecretRead(_ClientCase):
    def test_secret_uses_checkout_aware_read_secret(self):
        client = self.client(entities={'/v1/secrets/7': {'id': 7, 'items': []}})
        with mock.patch.object(self.auth, 'read_secret', wraps=self.auth.read_secret) as read_secret, \
                mock.patch.object(self.auth, 'thycotic_entity', wraps=self.auth.thycotic_entity) as entity:
            secret = client.secret(7)
        self.assertEqual(secret['id'], 7)
        read_secret.assert_called_once_with(7)
        entity.assert_not_called()

    def test_connect_sets_checkout_comment(self):
        auth = _Auth()
        with mock.patch.object(ThycoticMixin, 'connect_to_server', return_value=auth):
            client = DelineaPamClient.connect('https://ss.example.com',
                                             checkout_comment='Keeper PAM import')
        self.assertIsNotNone(client)
        self.assertEqual(auth.checkout_comment, 'Keeper PAM import')


if __name__ == '__main__':
    unittest.main()
