import contextlib
import io
import unittest
from unittest import mock

import requests
from keepercommander.importer import commands
from keepercommander.importer.thycotic.thycotic import (
    ReadSecretResult,
    SecretAccessMode,
    _EntityResponse,
    ThycoticAttachment,
    ThycoticAuth,
    ThycoticImporter,
    build_secrets_lookup_query,
    lookup_secret_ids,
    with_secret_access_params,
)

CHECKOUT_ERROR = 'API_SecretRequiresCheckout'

VISIBLE_ID = 7
RESTRICTED_ID = 4242
SHARED_ID = 99
PLAIN_QUERY = ('autoCheckout=false&autoComment=Checking%20out%20for%20Keeper%20Import'
               '&noAutoCheckout=true')
CHECKOUT_QUERY = ('autoCheckout=true&autoCheckIn=true'
                  '&autoComment=Checking%20out%20for%20Keeper%20Import')
REQUESTS_GET = 'keepercommander.importer.thycotic.thycotic.requests.get'
SLEEP = 'keepercommander.importer.thycotic.thycotic.time.sleep'


def _search(query):
    rows = [{'id': VISIBLE_ID, 'name': 'visible'}]
    if 'filter.includeRestricted=true' in query:
        rows.append({'id': RESTRICTED_ID, 'name': 'restricted'})
    return rows


def _response(status_code, text='', json_value=None, reason=''):
    rs = mock.Mock(spec=requests.Response)
    rs.status_code = status_code
    rs.text = text
    rs.reason = reason
    if json_value is None:
        rs.json.side_effect = ValueError('Expecting value')
    else:
        rs.json.return_value = json_value
    return rs


def _checkout_required():
    body = {'message': CHECKOUT_ERROR}
    return _response(400, '{"message": "API_SecretRequiresCheckout"}', body)


def _auth():
    auth = ThycoticAuth('https://ss.example.com/SecretServer')
    auth.access_token = 'token'
    auth.expires_in = 3600
    auth.last_login = 2 ** 40
    # Existing reads stay on the 11.0-11.2 path. Version tests clear this.
    auth._supports_v2_secrets = False
    return auth


def _version_response(version_str, status_code=200):
    body = {'success': True, 'model': {'version': version_str}}
    return _response(status_code, '{}', body)


def _is_version_url(url):
    return url.split('?', 1)[0].endswith('/api/v1/version')


class TestRestrictedLookup(unittest.TestCase):
    def test_parameter_is_on_every_lookup(self):
        tenant = build_secrets_lookup_query()
        folder = build_secrets_lookup_query(15)
        self.assertEqual(tenant, '/v1/secrets/lookup?filter.includeRestricted=true')
        self.assertEqual(
            folder,
            '/v1/secrets/lookup?filter.folderId=15&filter.includeSubFolders=true&filter.includeRestricted=true',
        )

    def test_restricted_ids_appear_only_when_enabled(self):
        self.assertEqual(lookup_secret_ids(_search), [VISIBLE_ID, RESTRICTED_ID])
        self.assertEqual(lookup_secret_ids(_search, include_restricted=False), [VISIBLE_ID])
        self.assertIn(RESTRICTED_ID, lookup_secret_ids(_search, folder_ids=[15]))
        self.assertNotIn(RESTRICTED_ID, lookup_secret_ids(_search, folder_ids=[15], include_restricted=False))

    def test_include_restricted_flag_is_not_on_the_command(self):
        flags = [
            option
            for action in commands.import_parser._actions
            for option in action.option_strings
        ]
        self.assertNotIn('--include-restricted', flags)
        self.assertNotIn('--report', flags)


class TestLookupDeduplication(unittest.TestCase):
    def test_secret_in_overlapping_folders_is_returned_once(self):
        # Folder 20 is a subfolder of 10; both match the folder filter, and
        # includeSubFolders=true makes folder 10 return folder 20's secrets too.
        by_folder = {
            '10': [{'id': VISIBLE_ID}, {'id': SHARED_ID}],
            '20': [{'id': SHARED_ID}, {'id': RESTRICTED_ID}],
        }

        def search(query):
            folder_id = query.split('filter.folderId=')[1].split('&')[0]
            return by_folder[folder_id]

        ids = lookup_secret_ids(search, folder_ids=[10, 20])
        self.assertEqual(ids, [VISIBLE_ID, SHARED_ID, RESTRICTED_ID])

    def test_same_folder_listed_twice_is_returned_once(self):
        ids = lookup_secret_ids(_search, folder_ids=[15, 15])
        self.assertEqual(ids, [VISIBLE_ID, RESTRICTED_ID])


class TestSecretAccessParams(unittest.TestCase):
    def test_plain_read_does_not_check_out(self):
        self.assertEqual(with_secret_access_params('/v1/secrets/42', SecretAccessMode.PLAIN),
                         f'/v1/secrets/42?{PLAIN_QUERY}')

    def test_checkout_read_checks_back_in(self):
        endpoint = with_secret_access_params('/v1/secrets/42', SecretAccessMode.CHECKOUT)
        self.assertEqual(endpoint, f'/v1/secrets/42?{CHECKOUT_QUERY}')
        self.assertNotIn('forceCheckIn', endpoint)
        self.assertNotIn('noAutoCheckout', endpoint)

    def test_default_mode_is_plain(self):
        self.assertEqual(with_secret_access_params('/v1/secrets/42'), f'/v1/secrets/42?{PLAIN_QUERY}')

    def test_other_query_params_are_kept(self):
        endpoint = with_secret_access_params('/v1/secrets/42?includeInactive=true', mode=SecretAccessMode.PLAIN)
        self.assertEqual(endpoint, f'/v1/secrets/42?includeInactive=true&{PLAIN_QUERY}')

    def test_space_is_percent_encoded(self):
        endpoint = with_secret_access_params('/v1/secrets/42', mode=SecretAccessMode.PLAIN)
        self.assertIn('autoComment=Checking%20out%20for%20Keeper%20Import', endpoint)
        self.assertNotIn('+', endpoint)

    def test_plain_read_strips_a_checkout_left_on_the_url(self):
        endpoint = with_secret_access_params(
            '/v1/secrets/42?autoCheckout=true&autoCheckIn=true',
            mode=SecretAccessMode.PLAIN,
        )
        self.assertEqual(endpoint, f'/v1/secrets/42?{PLAIN_QUERY}')

    def test_checkout_comment_replaces_the_default_on_both_modes(self):
        comment = '  Approved migration  '
        plain = with_secret_access_params('/v1/secrets/42', SecretAccessMode.PLAIN, comment)
        checkout = with_secret_access_params('/v1/secrets/42', SecretAccessMode.CHECKOUT, comment)
        self.assertIn('autoComment=Approved%20migration', plain)
        self.assertIn('autoComment=Approved%20migration', checkout)
        self.assertNotIn('Checking', plain)
        self.assertTrue(plain.endswith('&noAutoCheckout=true'))
        blank = with_secret_access_params('/v1/secrets/42', SecretAccessMode.PLAIN, '   ')
        self.assertEqual(blank, f'/v1/secrets/42?{PLAIN_QUERY}')


class TestSecretServerVersion(unittest.TestCase):
    def setUp(self):
        sleep = mock.patch(SLEEP)
        sleep.start()
        self.addCleanup(sleep.stop)

    def _auth_with_unknown_version(self):
        auth = _auth()
        auth._supports_v2_secrets = None
        return auth

    def test_version_parsing(self):
        parse = ThycoticAuth.parse_secret_server_version
        self.assertEqual(parse('11.10.000000'), (11, 10))
        self.assertEqual(parse('11.3.000001'), (11, 3))
        self.assertEqual(parse('12.0.000000'), (12, 0))
        self.assertEqual(parse('11.3'), (11, 3))
        self.assertEqual(parse(' 11.3.0 '), (11, 3))
        self.assertEqual(parse('11.3-rc1'), (11, 3))
        self.assertIsNone(parse(''))
        self.assertIsNone(parse(None))
        self.assertIsNone(parse('unknown'))
        self.assertIsNone(parse('11.'))
        self.assertIsNone(parse('11.x'))
        self.assertIsNone(parse('11.3x'))
        self.assertIsNone(parse('11.\u00b2'))
        self.assertIsNone(parse('\u00b21.3'))

    def _read_with_version(self, version_response):
        secret_body = _response(200, '{"id": 42}', {'id': 42})
        auth = self._auth_with_unknown_version()

        def get(url, **kwargs):
            if _is_version_url(url):
                if isinstance(version_response, Exception):
                    raise version_response
                return version_response
            return secret_body

        with mock.patch(REQUESTS_GET, side_effect=get) as requests_get:
            self.assertEqual(auth.read_secret(42), ReadSecretResult.ok({'id': 42}))
            first_urls = [call[0][0] for call in requests_get.call_args_list]
            self.assertEqual(auth.read_secret(43), ReadSecretResult.ok({'id': 42}))
            all_urls = [call[0][0] for call in requests_get.call_args_list]
        first_version_calls = sum(_is_version_url(url) for url in first_urls)
        second_version_calls = sum(_is_version_url(url) for url in all_urls[len(first_urls):])
        secret_urls = [url for url in all_urls if '/secrets/4' in url]
        return auth, first_version_calls, second_version_calls, secret_urls

    def test_secret_read_follows_the_server_version(self):
        # 11.3 and later use /v2/secrets. Earlier servers stay on /v1/secrets.
        # The lookup is cached, so the second secret does not ask for the version again.
        cases = (
            ('11.3.000001', True),
            ('11.4.000000', True),
            ('11.10.000000', True),
            ('12.0.000000', True),
            ('11.0.000000', False),
            ('11.2.000002', False),
            ('10.9.000000', False),
        )
        for version_str, use_v2 in cases:
            with self.subTest(version=version_str):
                auth, first_calls, second_calls, secret_urls = self._read_with_version(
                    _version_response(version_str)
                )
                api = 'v2' if use_v2 else 'v1'
                self.assertIs(auth._supports_v2_secrets, use_v2)
                self.assertEqual(first_calls, 1)
                self.assertEqual(second_calls, 0)
                self.assertTrue(secret_urls[0].endswith(f'/api/{api}/secrets/42?{PLAIN_QUERY}'))
                self.assertTrue(secret_urls[1].endswith(f'/api/{api}/secrets/43?{PLAIN_QUERY}'))

    def test_top_level_version_payload_is_supported(self):
        top_level = _response(200, '{}', {'version': '11.2.000000'})
        auth, first_calls, second_calls, secret_urls = self._read_with_version(top_level)
        self.assertIs(auth._supports_v2_secrets, False)
        self.assertEqual(first_calls, 1)
        self.assertEqual(second_calls, 0)
        self.assertTrue(secret_urls[0].endswith(f'/api/v1/secrets/42?{PLAIN_QUERY}'))

    def test_v1_version_is_hit_only_once(self):
        # 11.3 and later read secrets from /v2/secrets. The only /v1/ request
        # is GET /api/v1/version, and the cached answer covers the next read.
        auth = self._auth_with_unknown_version()
        secret_body = _response(200, '{"id": 42}', {'id': 42})

        def get(url, **kwargs):
            if _is_version_url(url):
                return _version_response('11.10.000000')
            return secret_body

        with mock.patch(REQUESTS_GET, side_effect=get) as requests_get:
            self.assertEqual(auth.read_secret(42), ReadSecretResult.ok({'id': 42}))
            self.assertEqual(auth.read_secret(43), ReadSecretResult.ok({'id': 42}))
        urls = [call[0][0] for call in requests_get.call_args_list]
        v1_urls = [url for url in urls if '/v1/' in url]
        self.assertEqual(v1_urls, [
            'https://ss.example.com/SecretServer/api/v1/version',
        ])
        self.assertTrue(urls[1].endswith(f'/api/v2/secrets/42?{PLAIN_QUERY}'))
        self.assertTrue(urls[2].endswith(f'/api/v2/secrets/43?{PLAIN_QUERY}'))

    def test_version_lookup_is_cached_only_when_it_completes(self):
        # An unreadable answer (unknown text, 403, 404, non-JSON) is remembered as v2.
        # A request error, 401, 408, 429, or 5xx is not a version. The next read
        # skips the probe for about a minute so a down server is not hit on every secret.
        rate_limited = _response(429, 'slow down')
        rate_limited.headers = {}
        cases = (
            ('unknown', _version_response('unknown'), True),
            ('forbidden', _response(403, 'forbidden'), True),
            ('not found', _response(404, 'Not Found'), True),
            ('not json', _response(200, 'not json'), True),
            ('connection error', requests.exceptions.ConnectionError('blip'), None),
            ('unauthorized', _response(401, 'unauthorized'), None),
            ('timeout', _response(408, 'timeout'), None),
            ('rate limit', rate_limited, None),
            ('server error', _response(503, 'busy'), None),
        )
        for label, response, cached in cases:
            with self.subTest(case=label):
                with self.assertLogs(level='INFO'):
                    auth, first_calls, second_calls, secret_urls = self._read_with_version(response)
                self.assertIs(auth._supports_v2_secrets, cached)
                if cached is None:
                    self.assertGreaterEqual(first_calls, 1)
                    self.assertEqual(second_calls, 0)
                    self.assertIsNotNone(auth._version_probe_failed_at)
                else:
                    self.assertEqual(first_calls, 1)
                    self.assertEqual(second_calls, 0)
                self.assertTrue(secret_urls[0].split('?', 1)[0].endswith('/api/v2/secrets/42'))

    def test_failed_version_probe_is_retried_after_a_minute(self):
        auth = self._auth_with_unknown_version()
        secret_body = _response(200, '{"id": 42}', {'id': 42})
        version_calls = []

        def get(url, **kwargs):
            if _is_version_url(url):
                version_calls.append(url)
                if len(version_calls) == 1:
                    raise requests.exceptions.ConnectionError('blip')
                return _version_response('11.0.000000')
            return secret_body

        # Patch the module's own `time` reference, not the global time.time:
        # logging also calls time.time() for each record and would use up the
        # side_effect values when INFO logs are captured (e.g. under pytest).
        with mock.patch(REQUESTS_GET, side_effect=get), mock.patch(
            'keepercommander.importer.thycotic.thycotic.time',
        ) as fake_time:
            fake_time.time.side_effect = [0, 30, 91]
            self.assertEqual(auth.read_secret(42), ReadSecretResult.ok({'id': 42}))
            self.assertEqual(auth.read_secret(43), ReadSecretResult.ok({'id': 42}))
            self.assertEqual(len(version_calls), 1)
            self.assertIsNone(auth._supports_v2_secrets)
            self.assertEqual(auth.read_secret(44), ReadSecretResult.ok({'id': 42}))
        self.assertEqual(len(version_calls), 2)
        self.assertIs(auth._supports_v2_secrets, False)

    def test_select_secret_read_endpoint_dispatch_and_mock_fallback(self):
        from keepercommander.importer.thycotic.thycotic import select_secret_read_endpoint
        v2_auth = _auth()
        v2_auth._supports_v2_secrets = True
        v1_auth = _auth()
        v1_auth._supports_v2_secrets = False
        self.assertEqual(select_secret_read_endpoint(v2_auth, 42), '/v2/secrets/42')
        self.assertEqual(select_secret_read_endpoint(v1_auth, 42), '/v1/secrets/42')
        self.assertEqual(select_secret_read_endpoint(mock.MagicMock(), 42), '/v1/secrets/42')

    def test_non_request_errors_are_not_treated_as_a_missing_version(self):
        auth = self._auth_with_unknown_version()
        auth.get_secret_server_version = mock.Mock(side_effect=RuntimeError('bug'))
        with self.assertRaises(RuntimeError):
            auth._v2_secrets_supported()
        self.assertIsNone(auth._supports_v2_secrets)

    def test_parallel_workers_read_the_version_once(self):
        import threading
        import time
        auth = self._auth_with_unknown_version()
        entered = threading.Event()
        release = threading.Event()
        calls = []

        def get_version():
            calls.append(1)
            entered.set()
            release.wait(2)
            return (11, 3)

        auth.get_secret_server_version = get_version
        threads = [threading.Thread(target=auth._v2_secrets_supported) for _ in range(8)]
        for thread in threads:
            thread.start()
        self.assertTrue(entered.wait(1))
        time.sleep(0.05)
        release.set()
        for thread in threads:
            thread.join(2)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(calls, [1])
        self.assertIs(auth._supports_v2_secrets, True)

    def test_version_lookup_lock_is_not_the_token_lock(self):
        auth = self._auth_with_unknown_version()
        lock_states = []

        def get_version():
            # Acquire _token_lock directly so this does not depend on whether
            # ensure_auth_token() skips locking for an unexpired token.
            token_lock_free = auth._token_lock.acquire(blocking=False)
            if token_lock_free:
                auth._token_lock.release()
            version_lock_free = auth._version_lock.acquire(blocking=False)
            if version_lock_free:
                auth._version_lock.release()
            lock_states.append((token_lock_free, version_lock_free))
            return (11, 4)

        auth.get_secret_server_version = get_version
        self.assertTrue(auth._v2_secrets_supported())
        self.assertEqual(lock_states, [(True, False)])
        self.assertIs(auth._supports_v2_secrets, True)

    def test_checkout_retry_uses_the_same_versioned_url(self):
        auth = self._auth_with_unknown_version()
        auth._supports_v2_secrets = True
        with mock.patch(REQUESTS_GET, side_effect=[_checkout_required(), _response(200, '{"id": 42}', {'id': 42})]) as get:
            result = auth.read_secret(42)
        self.assertEqual(result, ReadSecretResult.ok({'id': 42}))
        self.assertTrue(get.call_args_list[0][0][0].endswith(f'/api/v2/secrets/42?{PLAIN_QUERY}'))
        self.assertTrue(get.call_args_list[1][0][0].endswith(f'/api/v2/secrets/42?{CHECKOUT_QUERY}'))


class TestReadSecret(unittest.TestCase):
    def setUp(self):
        sleep = mock.patch(SLEEP)
        sleep.start()
        self.addCleanup(sleep.stop)

    def test_plain_read_does_not_check_out(self):
        secret_body = _response(200, '{"id": 42}', {'id': 42})
        with mock.patch(REQUESTS_GET, return_value=secret_body) as get:
            result = _auth().read_secret(42)
        self.assertEqual(result, ReadSecretResult.ok({'id': 42}))
        self.assertEqual(get.call_count, 1)
        self.assertTrue(get.call_args[0][0].endswith(f'/api/v1/secrets/42?{PLAIN_QUERY}'))
        self.assertEqual(get.call_args[1]['headers']['Accept'], 'application/json')

    def test_checkout_required_retries_with_checkout(self):
        secret_body = _response(200, '{"id": 42}', {'id': 42})
        with mock.patch(REQUESTS_GET, side_effect=[_checkout_required(), secret_body]) as get:
            result = _auth().read_secret(42)
        self.assertEqual(result, ReadSecretResult.ok({'id': 42}))
        self.assertEqual(get.call_count, 2)
        self.assertTrue(get.call_args_list[0][0][0].endswith(f'/api/v1/secrets/42?{PLAIN_QUERY}'))
        self.assertTrue(get.call_args_list[1][0][0].endswith(f'/api/v1/secrets/42?{CHECKOUT_QUERY}'))

    def test_other_400_is_not_retried_with_checkout(self):
        body = {'message': 'Comment is required.', 'errorCode': 'API_CommentRequired'}
        denied = _response(400, '{"message": "Comment is required."}', body)
        with mock.patch(REQUESTS_GET, return_value=denied) as get:
            result = _auth().read_secret(42)
        self.assertEqual(result, ReadSecretResult.failed(400, 'Comment is required.'))
        self.assertEqual(get.call_count, 1)
        self.assertNotIn('autoCheckout=true', get.call_args[0][0])

    def test_checkout_required_error_code_retries_with_checkout(self):
        body = {'message': 'The requested secret requires checkout.', 'errorCode': CHECKOUT_ERROR}
        denied = _response(400, '{"errorCode": "API_SecretRequiresCheckout"}', body)
        ok = _response(200, '{"id": 42}', {'id': 42})
        with mock.patch(REQUESTS_GET, side_effect=[denied, ok]) as get:
            result = _auth().read_secret(42)
        self.assertEqual(result, ReadSecretResult.ok({'id': 42}))
        self.assertEqual(get.call_count, 2)

    def test_failed_checkout_read_returns_the_retry_error(self):
        failed = _response(500, '{"message": "boom"}', {'message': 'boom'})
        with mock.patch(REQUESTS_GET, side_effect=[_checkout_required(), failed]) as get:
            result = _auth().read_secret(42)
        self.assertEqual(result, ReadSecretResult.failed(500, 'boom'))
        self.assertEqual(get.call_count, 2)
        self.assertTrue(get.call_args_list[1][0][0].endswith(f'/api/v1/secrets/42?{CHECKOUT_QUERY}'))

    def test_other_error_is_not_retried_as_checkout(self):
        denied = _response(403, '{"message": "Access denied"}', {'message': 'Access denied'})
        with mock.patch(REQUESTS_GET, return_value=denied) as get:
            result = _auth().read_secret(42)
        self.assertEqual(result, ReadSecretResult.failed(403, 'Access denied'))
        self.assertEqual(get.call_count, 1)
        self.assertNotIn('autoCheckout=true', get.call_args[0][0])

    def test_non_json_secret_error_is_returned(self):
        html = _response(502, '<html>Bad Gateway</html>', reason='Bad Gateway')
        with mock.patch(REQUESTS_GET, return_value=html):
            result = _auth().read_secret(42)
        self.assertEqual(result, ReadSecretResult.failed(502, '<html>Bad Gateway</html>'))

    def test_invalid_json_on_200_is_returned_as_error(self):
        garbled = _response(200, '<html>login</html>')
        with mock.patch(REQUESTS_GET, return_value=garbled):
            result = _auth().read_secret(42)
        self.assertEqual(result, ReadSecretResult.failed(200, 'Response is not valid JSON'))

    def test_network_failure_returns_the_error(self):
        with mock.patch(REQUESTS_GET, side_effect=requests.exceptions.ConnectionError('refused')) as get:
            result = _auth().read_secret(42)
        self.assertEqual(result, ReadSecretResult.failed('N/A', 'refused'))
        self.assertEqual(get.call_count, 2)

    def test_error_reports_exception_from_token_refresh(self):
        auth = _auth()
        with mock.patch.object(auth, 'ensure_auth_token', side_effect=Exception('refresh failed')), \
                mock.patch(REQUESTS_GET) as get:
            result = auth.read_secret(42)
        self.assertEqual(result, ReadSecretResult.failed('N/A', 'refresh failed'))
        get.assert_not_called()


class TestReadSecretField(unittest.TestCase):
    def test_ok_field_response_body_is_not_parsed(self):
        # Regression: a 200 OK streamed field (attachment, SSH key) must be handed
        # back unread; only a 400 body is inspected for the checkout error.
        ok = _response(200, 'key')
        with mock.patch(REQUESTS_GET, return_value=ok) as get:
            rs = _auth().read_secret_field(42, 'private-key')
        self.assertIs(rs, ok)
        self.assertEqual(get.call_count, 1)
        ok.json.assert_not_called()

    def test_plain_field_read_does_not_check_out(self):
        ok = _response(200, 'key')
        with mock.patch(REQUESTS_GET, return_value=ok) as get:
            rs = _auth().read_secret_field(42, 'private-key')
        self.assertIs(rs, ok)
        self.assertEqual(get.call_count, 1)
        self.assertTrue(get.call_args[0][0].endswith(
            f'/api/v1/secrets/42/fields/private-key?{PLAIN_QUERY}'))

    def test_field_read_retries_when_checkout_is_required(self):
        ok = _response(200, 'key')
        denied = _checkout_required()
        with mock.patch(REQUESTS_GET, side_effect=[denied, ok]) as get:
            rs = _auth().read_secret_field(42, 'private-key')
        self.assertIs(rs, ok)
        self.assertEqual(get.call_count, 2)
        self.assertTrue(get.call_args_list[0][0][0].endswith(
            f'/api/v1/secrets/42/fields/private-key?{PLAIN_QUERY}'))
        self.assertTrue(get.call_args_list[1][0][0].endswith(
            f'/api/v1/secrets/42/fields/private-key?{CHECKOUT_QUERY}'))
        denied.close.assert_called_once()

    def test_field_read_retries_when_error_code_requires_checkout(self):
        body = {
            'message': 'The requested secret requires checkout.',
            'errorCode': CHECKOUT_ERROR,
        }
        denied = _response(400, '{"errorCode": "API_SecretRequiresCheckout"}', body)
        ok = _response(200, 'key')
        with mock.patch(REQUESTS_GET, side_effect=[denied, ok]) as get:
            rs = _auth().read_secret_field(42, 'private-key')
        self.assertIs(rs, ok)
        self.assertEqual(get.call_count, 2)
        self.assertIn('autoCheckout=true', get.call_args_list[1][0][0])

    def test_field_other_400_is_not_retried_with_checkout(self):
        denied = _response(400, '{"message": "Bad request"}', {'message': 'Bad request'})
        with mock.patch(REQUESTS_GET, return_value=denied) as get:
            rs = _auth().read_secret_field(42, 'private-key')
        self.assertIs(rs, denied)
        self.assertEqual(get.call_count, 1)

    def test_field_error_is_returned_without_a_checkout_retry(self):
        denied = _response(403, '{"message": "Access denied"}', {'message': 'Access denied'})
        with mock.patch(REQUESTS_GET, return_value=denied) as get:
            rs = _auth().read_secret_field(42, 'private-key')
        self.assertIs(rs, denied)
        self.assertEqual(get.call_count, 1)
        self.assertNotIn('autoCheckout=true', get.call_args[0][0])

    def test_field_read_recovers_after_connection_error(self):
        ok = _response(200, 'key')
        with mock.patch(SLEEP), mock.patch(REQUESTS_GET, side_effect=[
                requests.exceptions.ConnectionError('reset'), ok]) as get:
            rs = _auth().read_secret_field(42, 'private-key')
        self.assertIs(rs, ok)
        self.assertEqual(get.call_count, 2)
        self.assertIn(PLAIN_QUERY, get.call_args_list[1][0][0])
        self.assertNotIn('autoCheckout=true', get.call_args_list[1][0][0])

    def test_field_checkout_retry_failure_raises(self):
        denied = _checkout_required()
        calls = []

        def get(url, **kwargs):
            calls.append(url)
            if len(calls) == 1:
                return denied
            raise requests.exceptions.ConnectionError('reset')

        with mock.patch(REQUESTS_GET, side_effect=get), mock.patch(SLEEP), \
                self.assertRaises(requests.exceptions.ConnectionError):
            _auth().read_secret_field(42, 'private-key')
        self.assertGreaterEqual(len(calls), 2)
        self.assertIn(PLAIN_QUERY, calls[0])
        self.assertIn('autoCheckout=true', calls[1])


class TestThycoticEntity(unittest.TestCase):
    def setUp(self):
        sleep = mock.patch(SLEEP)
        sleep.start()
        self.addCleanup(sleep.stop)

    def test_api_url_joins_base_url_and_endpoint(self):
        self.assertEqual(_auth().api_url('/v1/secrets/42'),
                         'https://ss.example.com/SecretServer/api/v1/secrets/42')

    def test_read_entity_success_returns_entity_only(self):
        ok = _response(200, '{"id": 42}', {'id': 42})
        with mock.patch(REQUESTS_GET, return_value=ok) as get:
            result = _auth()._read_entity('/v1/secrets/42')
        self.assertEqual(result, _EntityResponse(data={'id': 42}))
        self.assertEqual(get.call_args[1]['headers']['Accept'], 'application/json')

    def test_read_entity_error_returns_status_message_and_error_code(self):
        body = {'message': 'The requested secret requires checkout.', 'errorCode': CHECKOUT_ERROR}
        denied = _response(400, '{"errorCode": "API_SecretRequiresCheckout"}', body)
        with mock.patch(REQUESTS_GET, return_value=denied):
            result = _auth()._read_entity('/v1/secrets/42')
        self.assertEqual(result, _EntityResponse(
            status=400, message='The requested secret requires checkout.', error_code=CHECKOUT_ERROR))

    def test_read_entity_error_without_error_code(self):
        denied = _response(403, '{"message": "Access denied"}', {'message': 'Access denied'})
        with mock.patch(REQUESTS_GET, return_value=denied):
            result = _auth()._read_entity('/v1/secrets/42')
        self.assertEqual(result, _EntityResponse(status=403, message='Access denied', error_code=''))

    def test_read_entity_invalid_json(self):
        garbled = _response(200, '<html>login</html>')
        with mock.patch(REQUESTS_GET, return_value=garbled):
            result = _auth()._read_entity('/v1/secrets/42')
        self.assertEqual(result, _EntityResponse(status=200, message='Response is not valid JSON', error_code=''))

    def test_read_entity_network_failure(self):
        error = requests.exceptions.ConnectionError('refused')
        with mock.patch(REQUESTS_GET, side_effect=error) as get:
            result = _auth()._read_entity('/v1/secrets/42')
        self.assertEqual(result, _EntityResponse(status='N/A', message='refused', error_code=''))
        self.assertEqual(get.call_count, 2)

    def test_entity_never_adds_checkout_params(self):
        denied = _response(400, '{"message": "Bad request"}', {'message': 'Bad request'})
        with mock.patch(REQUESTS_GET, return_value=denied) as get:
            self.assertIsNone(_auth().thycotic_entity('/v1/secret-templates/5/export'))
        self.assertEqual(get.call_count, 1)

    def test_network_error_returns_none(self):
        error = requests.exceptions.ConnectionError('connection refused')
        with mock.patch(REQUESTS_GET, side_effect=error) as get:
            secret = _auth().thycotic_entity('/v1/secrets/42')
        self.assertIsNone(secret)
        self.assertEqual(get.call_count, 2)

    def test_network_error_recovers_on_retry(self):
        error = requests.exceptions.ConnectionError('connection reset')
        ok = _response(200, '{"id": 42}', {'id': 42})
        with mock.patch(REQUESTS_GET, side_effect=[error, ok]):
            secret = _auth().thycotic_entity('/v1/secrets/42')
        self.assertEqual(secret, {'id': 42})

    def test_non_json_error_response_does_not_crash(self):
        html = _response(502, '<html>Bad Gateway</html>', reason='Bad Gateway')
        with mock.patch(REQUESTS_GET, return_value=html):
            self.assertIsNone(_auth().thycotic_entity('/v1/secrets/42'))

    def test_non_json_success_response_does_not_crash(self):
        with mock.patch(REQUESTS_GET, return_value=_response(200, '<html>login</html>')):
            self.assertIsNone(_auth().thycotic_entity('/v1/secrets/42'))

    def test_json_error_that_is_not_an_object_does_not_crash(self):
        with mock.patch(REQUESTS_GET, return_value=_response(500, '["boom"]', ['boom'])):
            self.assertIsNone(_auth().thycotic_entity('/v1/secrets/42'))


class TestThycoticAttachment(unittest.TestCase):
    def test_successful_download_sets_content(self):
        ok = _response(200, 'data')
        ok.headers = {'Content-Length': '4'}
        ok.content = b'data'
        ok.__enter__ = mock.Mock(return_value=ok)
        ok.__exit__ = mock.Mock(return_value=False)
        auth = _auth()
        with mock.patch.object(auth, 'read_secret_field', return_value=ok) as get_field:
            attachment = ThycoticAttachment(auth, 42, 'cert', 'cert.pem')
            attachment.prepare()
        get_field.assert_called_once_with(42, 'cert')
        self.assertEqual(attachment.size, 4)

    def test_failed_download_warns_and_leaves_size_unset(self):
        denied = _response(403, '{"message": "Access denied"}', {'message': 'Access denied'})
        denied.__enter__ = mock.Mock(return_value=denied)
        denied.__exit__ = mock.Mock(return_value=False)
        auth = _auth()
        with mock.patch.object(auth, 'read_secret_field', return_value=denied), \
                self.assertLogs(level='WARNING') as logs:
            attachment = ThycoticAttachment(auth, 42, 'cert', 'cert.pem')
            attachment.prepare()
        self.assertIsNone(attachment.size)
        self.assertIn('cert.pem', logs.output[0])
        self.assertIn('403', logs.output[0])
        self.assertIn('Access denied', logs.output[0])

    def test_network_error_warns_instead_of_raising(self):
        auth = _auth()
        with mock.patch.object(auth, 'read_secret_field',
                               side_effect=requests.exceptions.ConnectionError('reset')), \
                self.assertLogs(level='WARNING') as logs:
            ThycoticAttachment(auth, 42, 'cert', 'cert.pem').prepare()
        self.assertIn('reset', logs.output[0])


class TestPrintSkipped(unittest.TestCase):
    def _output(self, secrets, fields):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            ThycoticImporter.print_skipped(secrets, fields)
        return out.getvalue()

    def test_nothing_printed_when_nothing_skipped(self):
        self.assertEqual(self._output([], []), '')

    def test_skipped_secrets_table(self):
        output = self._output([
            {'ID': 42, 'Status': 403, 'Message': 'Access denied'},
            {'ID': 108, 'Status': 'N/A', 'Message': 'Read timed out'},
        ], [])
        self.assertIn('Skipped 2 Secrets:', output)
        for text in ('ID', 'Status', 'Message', '42', '403', 'Access denied', '108', 'Read timed out'):
            self.assertIn(text, output)
        self.assertNotIn('Fields', output)

    def test_skipped_fields_table(self):
        output = self._output([], [
            {'ID': 77, 'Secret': 'DB Server', 'Field': 'private-key', 'Status': 400, 'Message': 'Checkout required'},
        ])
        self.assertIn('Skipped 1 Fields:', output)
        for text in ('Secret', 'Field', 'DB Server', 'private-key', 'Checkout required'):
            self.assertIn(text, output)
        self.assertNotIn('Secrets:', output)


class TestErrorResponses(unittest.TestCase):
    def test_log_response_handles_none(self):
        with self.assertLogs(level='INFO') as logs:
            _auth()._log_thycotic_response('/v1/secrets/42', None, 'boom')
        self.assertIn('no response', logs.output[0])

    def test_search_non_json_error_raises_readable_message(self):
        html = _response(503, '<html>Service Unavailable</html>', reason='Service Unavailable')
        with mock.patch(REQUESTS_GET, return_value=html):
            with self.assertRaises(Exception) as ctx:
                _auth().thycotic_search('/v1/secrets/lookup')
        self.assertIn('HTTP 503', str(ctx.exception))
        self.assertNotIsInstance(ctx.exception, ValueError)

    def test_search_pages_until_has_next_is_false(self):
        pages = [
            _response(200, json_value={
                'records': [{'id': 1}, {'id': 2}], 'hasNext': True, 'nextSkip': 2,
            }),
            _response(200, json_value={
                'records': [{'id': 3}], 'hasNext': False,
            }),
        ]
        with mock.patch(REQUESTS_GET, side_effect=pages) as get:
            result = _auth().thycotic_search('/v1/secrets?filter.includeRestricted=true')
        self.assertEqual([row['id'] for row in result], [1, 2, 3])
        first, second = (call[0][0] for call in get.call_args_list)
        self.assertIn('/api/v1/secrets?', first)
        self.assertIn('filter.includeRestricted=true', first)
        self.assertIn('take=1000', first)
        self.assertNotIn('skip=', first)
        self.assertIn('skip=2', second)
        self.assertIn('take=1000', second)

    def test_search_stops_when_has_next_is_false(self):
        full = [{'id': i} for i in range(1000)]
        page = _response(200, json_value={'records': full, 'hasNext': False})
        with mock.patch(REQUESTS_GET, return_value=page) as get:
            result = _auth().thycotic_search('/v1/users')
        self.assertEqual(len(result), 1000)
        get.assert_called_once()
        url = get.call_args[0][0]
        self.assertIn('take=1000', url)
        self.assertNotIn('skip=', url)

    def test_search_json_error_uses_message(self):
        denied = _response(403, '{"message": "Access denied"}', {'message': 'Access denied'})
        with mock.patch(REQUESTS_GET, return_value=denied):
            with self.assertRaises(Exception) as ctx:
                _auth().thycotic_search('/v1/secrets/lookup')
        self.assertEqual(str(ctx.exception), 'Access denied')

    def test_refresh_non_json_error_raises_readable_message(self):
        auth = _auth()
        auth.refresh_token = 'refresh'
        html = _response(500, '<html>Server Error</html>', reason='Internal Server Error')
        with mock.patch('keepercommander.importer.thycotic.thycotic.requests.post', return_value=html):
            with self.assertRaises(Exception) as ctx:
                auth.refresh_auth_token()
        self.assertIn('HTTP 500', str(ctx.exception))


class TestThycoticTerminalSummary(unittest.TestCase):
    def test_uses_cyberark_finish_summary(self):
        self.assertTrue(ThycoticImporter.verbose_import_summary)


if __name__ == '__main__':
    unittest.main()
