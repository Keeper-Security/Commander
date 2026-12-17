import base64
import hashlib
import threading
import urllib.parse
import urllib.request
from unittest import TestCase, mock

from keepercommander.commands.pam_cloud import entra_sign_in
from keepercommander.error import CommandError

SCOPE = 'https://management.azure.com/.default'


class FakeBrowser:
    """Follows the authorize URL by calling the loopback redirect, like a signed-in browser."""

    def __init__(self, path=None, before=(), **redirect_params):
        self.redirect_params = redirect_params
        self.path = path
        self.before = before
        self.authorize_url = None

    def __call__(self, url):
        self.authorize_url = urllib.parse.urlparse(url)
        query = {k: v[0] for k, v in urllib.parse.parse_qs(self.authorize_url.query).items()}
        redirect_uri = urllib.parse.urlparse(query['redirect_uri'])
        origin = f'{redirect_uri.scheme}://{redirect_uri.netloc}'
        params = {'state': query['state'], **self.redirect_params}
        requests = [f'{origin}{path}' for path in self.before]
        requests.append(f'{origin}{self.path or redirect_uri.path}?{urllib.parse.urlencode(params)}')

        def follow():
            for request in requests:
                urllib.request.urlopen(request, timeout=10).read()

        # The listener is single-threaded and not yet serving, so hit it from another thread.
        threading.Thread(target=follow, daemon=True).start()


class PkceTest(TestCase):

    def test_client_id_must_be_a_guid(self):
        self.assertTrue(entra_sign_in.is_entra_client_id('04b07795-8ddb-461a-bbee-02f9e1bf7b46'))
        self.assertTrue(entra_sign_in.is_entra_client_id('04B07795-8DDB-461A-BBEE-02F9E1BF7B46'))
        for value in ('', 'client-1', '04b07795-8ddb-461a-bbee-02f9e1bf7b46\n', '04b07795-8ddb-461a-bbee-02f9e1bf7b46/x'):
            self.assertFalse(entra_sign_in.is_entra_client_id(value), value)

    def test_tenant_id_must_be_a_guid_or_domain(self):
        for value in ('72f988bf-86f1-41af-91ab-2d7cd011db47', 'contoso.onmicrosoft.com', 'contoso.com'):
            self.assertTrue(entra_sign_in.is_entra_tenant_id(value), value)
        for value in ('', 'contoso', 'contoso.com/x', 'contoso.com?a', 'contoso.com#a', 'a..com', 'a@contoso.com',
                      '-a.com', 'contoso.com\n', 'a.' * 127 + 'com'):
            self.assertFalse(entra_sign_in.is_entra_tenant_id(value), value)

    def test_scope_must_be_one_resource_default_scope(self):
        for value in (SCOPE, 'https://management.usgovcloudapi.net/.default'):
            self.assertTrue(entra_sign_in.is_resource_scope(value), value)
        for value in ('', 'https://management.azure.com', f'{SCOPE} openid', 'http://management.azure.com/.default',
                      'https://management.azure.com/x/.default', f'{SCOPE}\n', 'https://a@b.com/.default'):
            self.assertFalse(entra_sign_in.is_resource_scope(value), value)

    def test_challenge_is_s256_of_verifier(self):
        verifier, challenge = entra_sign_in.pkce_pair()
        expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
        self.assertEqual(expected, challenge)
        self.assertGreaterEqual(len(verifier), 43)

    def test_authorize_url_carries_pkce_state_and_hint(self):
        url = entra_sign_in.build_authorize_url(
            'https://login.microsoftonline.com', 'tenant-1', 'client-1', 'http://localhost:1234/vault/entra-callback/',
            SCOPE, 'st', 'chal', 'alice@contoso.com')
        parsed = urllib.parse.urlparse(url)
        query = urllib.parse.parse_qs(parsed.query)
        self.assertEqual('/tenant-1/oauth2/v2.0/authorize', parsed.path)
        self.assertEqual(['S256'], query['code_challenge_method'])
        self.assertEqual(['chal'], query['code_challenge'])
        self.assertEqual(['st'], query['state'])
        self.assertEqual(['alice@contoso.com'], query['login_hint'])


class SignInTest(TestCase):

    def _sign_in(self, browser, login='alice@contoso.com'):
        with mock.patch('builtins.print'):
            return entra_sign_in.sign_in('tenant-1', 'client-1', SCOPE, login_hint=login, timeout=10,
                                         open_browser=browser)

    def test_returns_the_code_handoff_for_the_gateway(self):
        browser = FakeBrowser(code='auth-code')

        handoff = self._sign_in(browser)

        self.assertEqual({'code', 'codeVerifier', 'redirectUri'}, set(handoff))
        self.assertEqual('auth-code', handoff['code'])
        query = urllib.parse.parse_qs(browser.authorize_url.query)
        self.assertEqual([handoff['redirectUri']], query['redirect_uri'])
        challenge = query['code_challenge'][0]
        expected = base64.urlsafe_b64encode(hashlib.sha256(handoff['codeVerifier'].encode()).digest()).rstrip(b'=').decode()
        self.assertEqual(expected, challenge)

    def test_redirect_uri_is_the_vault_callback_on_localhost(self):
        handoff = self._sign_in(FakeBrowser(code='c'))

        redirect = urllib.parse.urlparse(handoff['redirectUri'])
        self.assertEqual(('http', 'localhost', '/vault/entra-callback/'), (redirect.scheme, redirect.hostname, redirect.path))
        self.assertTrue(redirect.port)

    def test_requests_exactly_the_given_scope(self):
        browser = FakeBrowser(code='c')
        self._sign_in(browser)

        self.assertEqual([SCOPE], urllib.parse.parse_qs(browser.authorize_url.query)['scope'])

    def test_requests_to_other_paths_are_ignored(self):
        browser = FakeBrowser(before=['/favicon.ico', '/?code=wrong-path'], code='right')
        self.assertEqual('right', self._sign_in(browser)['code'])

    def test_user_cancelling_raises(self):
        with self.assertRaises(CommandError) as ctx:
            self._sign_in(FakeBrowser(error='access_denied', error_description='cancelled'))
        self.assertIn('cancelled', str(ctx.exception))

    def test_state_mismatch_is_refused(self):
        with self.assertRaises(CommandError) as ctx:
            self._sign_in(FakeBrowser(code='c', state='forged'))
        self.assertIn('did not match', str(ctx.exception))

    def test_timeout_raises(self):
        with mock.patch('builtins.print'):
            with self.assertRaises(CommandError) as ctx:
                entra_sign_in.sign_in('t', 'c', 's', 'a@b.com', timeout=0, open_browser=lambda url: None)
        self.assertIn('not completed in time', str(ctx.exception))
