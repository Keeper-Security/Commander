"""DelineaPamClient: folder loading, entity unwrapping, caching, and secret lookup."""

import json
import os
import re
import unittest
from unittest import mock
from urllib.parse import parse_qsl, urlparse

from keepercommander.importer.thycotic.constants import DELINEA_API_ROUTES
from keepercommander.importer.thycotic.pam import DelineaPamClient
from keepercommander.importer.thycotic.thycotic import (
    ThycoticAuth,
    ThycoticMixin,
    lookup_secret_ids,
    select_api_endpoint,
    with_secret_access_params,
)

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


class _EntityResponse:
    def __init__(self, data=None, status=None):
        self.data = data
        self.status = status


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

    def read_entity(self, path):
        self.entity_calls.append(path)
        payload = self.entities.get(path)
        if isinstance(payload, dict):
            return _EntityResponse(data=payload, status=200)
        return _EntityResponse(status=404)

    def read_secret(self, secret_id):
        """Mirrors checkout-aware secret read used by DelineaPamClient.get_secret()."""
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
        patcher = mock.patch.object(
            ThycoticMixin, 'load_folders',
            return_value={folder_id: dict(folder) for folder_id, folder in FOLDERS.items()},
        )
        self.load_folders = patcher.start()
        self.addCleanup(patcher.stop)
        return DelineaPamClient(self.auth)


class TestConnectProxy(unittest.TestCase):
    def test_proxy_is_set_before_the_token_request(self):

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
    def test_extract_lookup_name_precedence(self):
        for row, expected in [
            ({'value': 'a', 'name': 'b'}, 'a'),
            ({'value': '', 'name': 'b'}, 'b'),
            ({'secretName': 'c'}, 'c'),
            ({'value': 42}, '42'),
            ({}, ''),
        ]:
            with self.subTest(row=row):
                self.assertEqual(DelineaPamClient._extract_lookup_name(row), expected)


class TestFolders(_ClientCase):
    def test_folders_omit_personal_root_and_load_once(self):
        client = self.client()
        self.assertEqual(sorted(client.list_folders()), [3, 5])
        client.list_folders()
        self.load_folders.assert_called_once_with(self.auth)

    def test_load_failure_gives_empty_results(self):
        client = self.client()
        self.load_folders.return_value = None
        self.assertEqual(client.list_folders(), {})

    def test_failed_folder_permission_search_is_recorded_unreadable(self):
        client = self.client()
        self.auth.thycotic_search = mock.Mock(side_effect=RuntimeError('folder acl down'))
        with self.assertRaisesRegex(RuntimeError, 'folder acl down'):
            client.list_folder_permissions(5)
        self.assertIn(('folder_permissions', 5), client.unreadable_entities)

    def test_failed_secret_permission_search_is_recorded_unreadable(self):
        client = self.client()
        self.auth.thycotic_search = mock.Mock(side_effect=RuntimeError('secret acl down'))
        with self.assertRaisesRegex(RuntimeError, 'secret acl down'):
            client.list_secret_permissions(7)
        self.assertIn(('secret_permissions', 7), client.unreadable_entities)

    def test_non_list_and_none_permission_search_recorded_unreadable(self):
        client = self.client()
        self.auth.thycotic_search = mock.Mock(return_value={'error': 'denied'})
        with self.assertRaisesRegex(RuntimeError, 'expected list'):
            client.list_secret_permissions(8)
        self.assertIn(('secret_permissions', 8), client.unreadable_entities)

        self.auth.thycotic_search = mock.Mock(return_value=None)
        with self.assertRaisesRegex(RuntimeError, 'no response'):
            client.list_folder_permissions(9)
        self.assertIn(('folder_permissions', 9), client.unreadable_entities)

    def test_list_folder_secrets_dedupes_and_skips_bad_rows(self):
        client = self.client(lookups={5: [
            {'id': 1, 'value': 'a'},
            {'id': 1, 'value': 'dup'},
            {'value': 'no id'},
            {'id': None},
            'not a dict',
            {'id': 2, 'name': 'b'},
        ]})
        self.assertEqual(
            client.list_folder_secrets(5),
            [{'id': 1, 'name': 'a'}, {'id': 2, 'name': 'b'}],
        )
        self.assertEqual(client.list_secret_ids([5, 5]), [1, 2, 1, 2])

    def test_list_folder_secrets_includes_restricted(self):
        client = self.client(lookups={5: [{'id': 1, 'value': 'a'}]})
        self.assertEqual(client.list_folder_secrets(5), [{'id': 1, 'name': 'a'}])
        self.assertEqual(self.auth.search_calls, [
            '/v1/secrets/lookup?filter.folderId=5&filter.includeRestricted=true',
        ])

    def test_permission_list_methods_propagate_errors_and_preserve_raw_rows(self):
        client = self.client()
        self.auth.thycotic_search = mock.Mock(side_effect=RuntimeError('HTTP 403'))
        with self.assertRaisesRegex(RuntimeError, 'HTTP 403'):
            client.list_secret_permissions(2)
        with self.assertRaisesRegex(RuntimeError, 'HTTP 403'):
            client.list_folder_permissions(5)

        self.auth.thycotic_search = mock.Mock(return_value=None)
        with self.assertRaisesRegex(RuntimeError, 'no response'):
            client.list_secret_permissions(2)

        raw_rows = [{'userId': 1, 'secretAccessRoleName': 'View'}, 'bad-row']
        self.auth.thycotic_search = mock.Mock(return_value=raw_rows)
        self.assertEqual(client.list_secret_permissions(2), raw_rows)

        self.auth.thycotic_search = mock.Mock(return_value='unexpected-str')
        with self.assertRaisesRegex(RuntimeError, 'expected list'):
            client.list_secret_permissions(2)

    def test_thycotic_search_complete_fails_on_truncated_response(self):
        auth = ThycoticAuth('https://ss.example.com/')
        auth.access_token = 'tok'
        auth.expires_in = 3600
        auth.last_login = 9999999999
        auth.page_size = 10
        bad_resp = mock.Mock(status_code=200)
        bad_resp.json.return_value = {'records': 'not-a-list'}
        with mock.patch.object(auth, '_get', return_value=bad_resp):
            self.assertEqual(auth.thycotic_search('/v1/secret-permissions?filter.secretId=1'), [])
            with self.assertRaisesRegex(RuntimeError, 'truncated'):
                auth.thycotic_search_complete('/v1/secret-permissions?filter.secretId=1')


class TestCachedEntityReads(_ClientCase):
    def test_missing_is_cached_and_throttle_is_retried(self):
        client = self.client()
        self.auth.read_entity = mock.Mock(side_effect=[
            _EntityResponse(status=404),
            _EntityResponse(status=429),
            _EntityResponse(data={'name': 'Unix'}),
        ])
        self.assertIsNone(client.get_secret_policy(12))
        self.assertIsNone(client.get_secret_policy(12))
        self.assertIsNone(client.get_password_type(9))
        self.assertEqual(client.get_password_type(9)['name'], 'Unix')
        self.assertEqual(self.auth.read_entity.call_count, 3)
        self.assertEqual(
            client.unreadable_entities,
            (('secret_policy', 12), ('password_type', 9)),
        )

    def test_404_rpc_is_quiet_and_other_misses_are_recorded(self):
        client = self.client()
        self.auth.read_entity = mock.Mock(side_effect=[
            _EntityResponse(status=404),
            _EntityResponse(status=404),
            _EntityResponse(status=404),
            _EntityResponse(status=500),
        ])
        self.assertIsNone(client.get_secret_rpc(4))
        self.assertIsNone(client.get_secret_rpc(4))
        self.assertIsNone(client.get_secret_rpc(5))
        self.assertEqual(client.unreadable_entities, (('rpc_script_secrets', 5),))
        self.assertEqual(
            [call.args[0] for call in self.auth.read_entity.call_args_list],
            [
                '/v3/secrets/4/rpc-script-secrets',
                '/v2/secrets/4/rpc-script-secrets',
                '/v1/secrets/4/rpc-script-secrets',
                '/v3/secrets/5/rpc-script-secrets',
            ],
        )

    def test_rpc_schedule_falls_back_to_v1_when_newer_routes_are_missing(self):
        client = self.client()
        schedule = {
            'autoChangeEnabled': {'value': True, 'readOnly': False},
            'autoChangeSchedule': {
                'value': {
                    'scheduleType': {'value': 'Days', 'readOnly': False},
                    'days': {'value': 7, 'readOnly': False},
                },
                'readOnly': False,
            },
        }
        self.auth.read_entity = mock.Mock(side_effect=[
            _EntityResponse(status=404),
            _EntityResponse(status=405),
            _EntityResponse(data=schedule, status=200),
        ])
        rpc = client.get_secret_rpc(8)
        self.assertEqual(rpc, {
            'autoChangeEnabled': True,
            'autoChangeSchedule': {'scheduleType': 'Days', 'days': 7},
        })
        self.assertEqual(client.unreadable_entities, ())
        self.assertEqual(client.get_secret_rpc(8)['autoChangeSchedule']['days'], 7)
        self.assertEqual(self.auth.read_entity.call_count, 3)
        self.assertEqual(
            [call.args[0] for call in self.auth.read_entity.call_args_list],
            [
                '/v3/secrets/8/rpc-script-secrets',
                '/v2/secrets/8/rpc-script-secrets',
                '/v1/secrets/8/rpc-script-secrets',
            ],
        )

    def test_403_is_not_negative_cached_and_view_models_unwrap_recursively(self):
        client = self.client()
        self.auth.read_entity = mock.Mock(side_effect=[
            _EntityResponse(status=403),
            _EntityResponse(data={
                'rpcItems': {
                    'autoChangeSchedule': {
                        'policyApplyType': 'Enforced',
                        'value': {
                            'scheduleType': {'value': 'Weekly', 'readOnly': False},
                            'friday': {'value': True, 'readOnly': False},
                        },
                    },
                },
            }),
            _EntityResponse(data={'minPasswordLength': {'value': 16, 'readOnly': True}}),
        ])
        self.assertIsNone(client.get_secret_policy(7))
        policy = client.get_secret_policy(7)
        self.assertEqual(policy['rpcItems']['autoChangeSchedule']['policyApplyType'], 'Enforced')
        self.assertEqual(
            policy['rpcItems']['autoChangeSchedule']['value'],
            {'scheduleType': 'Weekly', 'friday': True},
        )
        requirement = client.get_password_requirement(3)
        self.assertEqual(requirement, {'minPasswordLength': 16})


class TestSecretRead(_ClientCase):
    def test_secret_uses_checkout_aware_read_secret(self):
        client = self.client(entities={'/v1/secrets/7': {'id': 7, 'items': []}})
        with mock.patch.object(self.auth, 'read_secret', wraps=self.auth.read_secret) as read_secret, \
                mock.patch.object(self.auth, 'thycotic_entity', wraps=self.auth.thycotic_entity) as entity:
            secret = client.get_secret(7)
        self.assertEqual(secret['id'], 7)
        read_secret.assert_called_once_with(7)
        entity.assert_not_called()

    def test_403_secret_is_not_negative_cached_unlike_404(self):
        client = self.client()
        self.auth.read_secret = mock.Mock(side_effect=[
            _ReadSecretResult(error=_ReadSecretError(status=403, message='checkout required')),
            _ReadSecretResult(secret={'id': 7, 'items': []}),
            _ReadSecretResult(error=_ReadSecretError(status=404, message='not found')),
        ])
        self.assertIsNone(client.get_secret(7))
        self.assertEqual(client.get_secret(7)['id'], 7)
        self.assertIsNone(client.get_secret(8))
        self.assertIsNone(client.get_secret(8))
        self.assertEqual(self.auth.read_secret.call_count, 3)
        self.assertIn(('secret:forbidden', 7), client.unreadable_entities)
        self.assertIn(('secret', 8), client.unreadable_entities)

    def test_connect_sets_checkout_comment(self):
        auth = _Auth()
        with mock.patch.object(ThycoticMixin, 'connect_to_server', return_value=auth):
            client = DelineaPamClient.connect(
                'https://ss.example.com', checkout_comment='Keeper PAM import'
            )
        self.assertIsNotNone(client)
        self.assertEqual(auth.checkout_comment, 'Keeper PAM import')


class TestApiVersionCompatibility(_ClientCase):
    @staticmethod
    def _auth_for_version(version_str):
        auth = ThycoticAuth('https://ss.example.com/')
        auth.access_token = 'tok'
        auth.expires_in = 3600
        auth.last_login = 9999999999
        auth.get_secret_server_version = mock.Mock(
            return_value=ThycoticAuth.parse_secret_server_version(version_str)
        )
        return auth

    def test_11_1_7_uses_v1_secrets_search_v1_policy_and_tries_rpc(self):
        auth = self._auth_for_version('11.1.7')
        policy_body = {
                'secretPolicyId': 5,
                'secretPolicyName': 'Legacy Policy',
                'active': True,
                'secretPolicyItems': [
                    {
                        'secretPolicyItemId': 1,
                        'parentSecretPolicyItemId': None,
                        'name': 'Auto Change on Expiration',
                        'policyApplyType': 'Enforced',
                        'valueType': 'Bool',
                        'valueBool': True,
                    },
                    {
                        'secretPolicyItemId': 2,
                        'parentSecretPolicyItemId': 1,
                        'name': 'Auto Change Schedule',
                        'policyApplyType': 'Default',
                        'valueType': 'Schedule',
                        'valueString': '{"changeType":"Daily","days":7,"startingOn":"2026-01-01T02:00:00Z"}',
                    },
                    {
                        'secretPolicyItemId': 3,
                        'name': 'Privileged Account Secret',
                        'policyApplyType': 'Enforced',
                        'valueType': 'SecretId',
                        'valueSecretId': 88,
                    },
                    {
                        'secretPolicyItemId': 4,
                        'name': 'Site',
                        'policyApplyType': 'Default',
                        'valueType': 'Int',
                        'valueInt': 12,
                    },
                    {
                        'secretPolicyItemId': 5,
                        'name': 'Enable Session Recording',
                        'policyApplyType': 'Enforced',
                        'valueType': 'Bool',
                        'valueBool': True,
                    },
                    {
                        'secretPolicyItemId': 6,
                        'name': 'EnableSshCommandRestrictions',
                        'policyApplyType': 'Enforced',
                        'valueType': 'Bool',
                        'valueBool': True,
                    },
                ],
            }
        def _read(path):
            if 'rpc-script-secrets' in path:
                return _EntityResponse(status=404)
            return _EntityResponse(data=policy_body, status=200)
        auth.read_entity = mock.Mock(side_effect=_read)
        auth.thycotic_entity = mock.Mock(
            return_value={'records': [{'id': 99, 'name': 'web01'}]})

        client = DelineaPamClient(auth)
        self.assertEqual(
            select_api_endpoint(auth, 'secrets_search', include_restricted=True),
            '/v1/secrets?filter.includeRestricted=true',
        )
        self.assertEqual(auth.build_secret_read_endpoint(99), '/v1/secrets/99')
        self.assertIsNone(client.get_secret_rpc(99))
        self.assertEqual(client.unreadable_entities, ())
        self.assertEqual(
            [call.args[0] for call in auth.read_entity.call_args_list],
            [
                '/v2/secrets/99/rpc-script-secrets',
                '/v1/secrets/99/rpc-script-secrets',
                '/v3/secrets/99/rpc-script-secrets',
            ],
        )

        policy = client.get_secret_policy(5)
        auth.read_entity.assert_called_with('/v1/secret-policy/5')
        self.assertEqual(policy['generalItems']['siteId']['value'], 12)
        self.assertEqual(policy['rpcItems']
                         ['autoChangeOnExpiration']['value'], True)
        self.assertEqual(policy['rpcItems']
                         ['autoChangeSchedule']['value']['days'], 7)
        self.assertEqual(policy['rpcItems']['privilegedSecretId']['value'], 88)
        self.assertEqual(policy['securityItems']
                         ['isSessionRecordingEnabled']['value'], True)
        self.assertEqual(policy['securityItems']
                         ['enableSshCommandRestrictions']['value'], True)
        self.assertEqual(policy['securityItems']
                         ['enableSshCommandRestrictions']['policyApplyType'],
                         'Enforced')

        rows = client.list_secrets_by_template(6007, 5)
        self.assertEqual(rows, [{'id': 99, 'name': 'web01'}])
        auth.thycotic_entity.assert_called_once_with(
            '/v1/secrets?filter.secretTemplateId=6007&filter.includeRestricted=true&take=5'
        )

    def test_11_1_7_template_password_type_falls_back_to_template_summary(self):
        auth = self._auth_for_version('11.1.7')
        auth.read_entity = mock.Mock(side_effect=[
            _EntityResponse(data={'id': 6007, 'name': 'Unix'}, status=200),
            _EntityResponse(data={}, status=200),
        ])
        auth.thycotic_search = mock.Mock(side_effect=[
            [{'id': 6007, 'name': 'Unix', 'passwordTypeId': 9}],
            [],
        ])
        client = DelineaPamClient(auth)
        tmpl = client.get_secret_template(6007)
        self.assertEqual(tmpl['passwordTypeId'], 9)

    def test_11_7_2_uses_v2_secrets_v2_policy_and_tries_rpc(self):
        auth = self._auth_for_version('11.7.2')
        def _read(path):
            if 'rpc-script-secrets' in path:
                return _EntityResponse(status=404)
            return _EntityResponse(data={'secretPolicyId': 5}, status=200)
        auth.read_entity = mock.Mock(side_effect=_read)
        auth.thycotic_entity = mock.Mock(
            return_value={'records': [{'id': 1, 'name': 'db01'}]})

        client = DelineaPamClient(auth)
        self.assertEqual(
            select_api_endpoint(auth, 'secrets_search', include_restricted=True),
            '/v2/secrets?filter.includeRestricted=true',
        )
        self.assertEqual(auth.build_secret_read_endpoint(1), '/v2/secrets/1')
        self.assertIsNone(client.get_secret_rpc(1))
        self.assertEqual(
            [call.args[0] for call in auth.read_entity.call_args_list],
            [
                '/v2/secrets/1/rpc-script-secrets',
                '/v1/secrets/1/rpc-script-secrets',
                '/v3/secrets/1/rpc-script-secrets',
            ],
        )
        client.get_secret_policy(5)
        self.assertEqual(
            auth.read_entity.call_args_list[-1].args[0],
            '/v2/secret-policy/5',
        )
        client.list_secrets_by_template(6007, 5)
        auth.thycotic_entity.assert_called_once_with(
            '/v2/secrets?filter.secretTemplateIds=6007&filter.includeRestricted=true&take=5'
        )

    def test_11_10_reads_schedule_from_v3_after_v1_and_v2_reject_get(self):
        auth = self._auth_for_version('11.10.0')
        schedule = {
            'autoChangeEnabled': True,
            'autoChangeSchedule': {'scheduleType': 'Daily', 'days': 1},
        }

        def _read(path):
            if path == '/v3/secrets/106/rpc-script-secrets':
                return _EntityResponse(data=schedule, status=200)
            if 'rpc-script-secrets' in path:
                return _EntityResponse(status=405)
            return _EntityResponse(status=404)

        auth.read_entity = mock.Mock(side_effect=_read)
        client = DelineaPamClient(auth)
        rpc = client.get_secret_rpc(106)
        self.assertEqual(rpc['autoChangeSchedule'], {'scheduleType': 'Daily', 'days': 1})
        self.assertEqual(
            [call.args[0] for call in auth.read_entity.call_args_list],
            [
                '/v2/secrets/106/rpc-script-secrets',
                '/v1/secrets/106/rpc-script-secrets',
                '/v3/secrets/106/rpc-script-secrets',
            ],
        )

    def test_12_1_2_uses_v3_rpc_and_v2_routes(self):
        auth = self._auth_for_version('12.1.2')
        auth.read_entity = mock.Mock(return_value=_EntityResponse(
            data={'passwordTypeId': {'value': 9, 'readOnly': True}},
            status=200,
        ))
        client = DelineaPamClient(auth)
        rpc = client.get_secret_rpc(42)
        self.assertEqual(rpc, {'passwordTypeId': 9})
        auth.read_entity.assert_called_once_with(
            '/v3/secrets/42/rpc-script-secrets')

    def test_thycotic_auth_policy_falls_back_to_v1_when_version_unknown(self):
        auth = ThycoticAuth('https://ss.example.com/')
        auth.get_secret_server_version = mock.Mock(return_value=None)
        auth.read_entity = mock.Mock(side_effect=[
            _EntityResponse(status=404),
            _EntityResponse(data={
                'secretPolicyId': 5,
                'secretPolicyItems': [{
                    'name': 'Site',
                    'policyApplyType': 'Enforced',
                    'valueType': 'Int',
                    'valueInt': 4,
                }],
            }, status=200),
        ])
        client = DelineaPamClient(auth)
        policy = client.get_secret_policy(5)
        self.assertEqual(policy['generalItems']['siteId']['value'], 4)
        self.assertEqual(
            [call.args[0] for call in auth.read_entity.call_args_list],
            ['/v2/secret-policy/5', '/v1/secret-policy/5'],
        )
        self.assertEqual(client.unreadable_entities, ())

    def test_openapi_specs_validate_routes_and_query_params(self):
        repo_root = os.path.abspath(os.path.join(
            os.path.dirname(__file__), '..', '..'))
        spec_files = {
            '11.1.7': os.path.join(repo_root, 'specs', 'delinea_openapi_11_1_7.json'),
            '11.7.2': os.path.join(repo_root, 'specs', 'delinea_openapi_11_7_2.json'),
            '12.1.2': os.path.join(repo_root, 'specs', 'delinea_openapi_12_1_2.json'),
        }
        if not all(os.path.isfile(parameter) for parameter in spec_files.values()):
            self.skipTest('OpenAPI spec files not present under specs/')

        def _assert_matches_spec(spec, endpoint_url):
            parsed = urlparse(endpoint_url)
            path = parsed.path
            paths = spec['paths']
            operation = (paths.get(path) or {}).get('get')
            if operation is None:
                # Match parameter name variants like {secretTemplateId} or {secretFieldId}
                segments = path.split('/')
                for spec_path, methods in paths.items():
                    if 'get' not in methods:
                        continue
                    spec_segs = spec_path.split('/')
                    if len(spec_segs) != len(segments):
                        continue
                    if all(
                        spec_segment == path_segment or (re.fullmatch(r'\{[^}]+\}', spec_segment) and path_segment)
                        for spec_segment, path_segment in zip(spec_segs, segments)
                    ):
                        operation = methods['get']
                        path_params = methods.get('parameters', [])
                        break
                else:
                    path_params = []
            else:
                path_params = paths[path].get('parameters', [])
            self.assertIsNotNone(
                operation, f'GET {path} missing from OpenAPI {spec["info"]["version"]}')
            allowed_q = {parameter['name'] for parameter in (
                path_params + operation.get('parameters', [])) if parameter.get('in') == 'query'}
            for qname, _ in parse_qsl(parsed.query, keep_blank_values=True):
                self.assertIn(
                    qname, allowed_q, f'Query param {qname!r} invalid for {path} in {spec["info"]["version"]}')

        sample_params = {
            'id': 1,
            'slug': 'password',
            'folder_id': 1,
            'secret_id': 1,
            'template_id': 1,
            'include_restricted': True,
            'include_inactive': False,
            'include_secret_count': True,
            'include_subfolders': True,
            'take': 5,
        }
        lookup_calls = []
        for version, path in spec_files.items():
            lookup_calls.clear()
            with open(path, encoding='utf-8') as spec_file:
                spec = json.load(spec_file)
            auth = self._auth_for_version(version)
            for route_key in DELINEA_API_ROUTES:
                endpoint = auth.select_endpoint(route_key, **sample_params)
                if endpoint is None:
                    self.assertEqual(route_key, 'rpc_script_secrets')
                    self.assertNotEqual(version, '12.1.2')
                    continue
                _assert_matches_spec(spec, endpoint)

            lookup_secret_ids(lambda lookup_query: lookup_calls.append(
                lookup_query) or [], [10], include_restricted=True)
            for endpoint in lookup_calls:
                _assert_matches_spec(spec, endpoint)
            _assert_matches_spec(spec, select_api_endpoint(
                auth, 'secrets_search', include_restricted=True))
            _assert_matches_spec(spec, with_secret_access_params(
                auth.build_secret_read_endpoint(1)))
            _assert_matches_spec(spec, with_secret_access_params(
                auth.select_endpoint('secret_field', id=1, slug='password')))


if __name__ == '__main__':
    unittest.main()
