"""Interactive Microsoft Entra sign-in for a CLI: OAuth 2.0 authorization code flow with PKCE.

The user signs in (including any MFA prompt) in their own browser and Entra redirects back to a
short-lived loopback listener on this machine. Commander never redeems the code: it hands
{code, codeVerifier, redirectUri} to the Gateway, which redeems it. No password or MFA code ever
passes through Commander. The app registration needs ``http://localhost/vault/entra-callback/``
as a "Single-page application" redirect URI (the same one the Keeper desktop vault uses), because
the Gateway redeems the code with Microsoft's SPA cross-origin check.
"""
import base64
import hashlib
import http.server
import logging
import re
import secrets
import time
import urllib.parse
import webbrowser

from keepercommander.error import CommandError


logger = logging.getLogger(__name__)

COMMAND = 'pam-cloud-generate-credentials'
DEFAULT_AUTHORITY = 'https://login.microsoftonline.com'
SIGN_IN_TIMEOUT_SECONDS = 300
# Entra ignores the port of a localhost redirect URI, so the listener's random port still matches.
CALLBACK_PATH = '/vault/entra-callback/'

_GUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', re.IGNORECASE)
_DOMAIN_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', re.IGNORECASE)
_MAX_DOMAIN_LENGTH = 253
_RESOURCE_SCOPE = re.compile(r'https://[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?/\.default', re.IGNORECASE)


def is_entra_client_id(value):
    return bool(_GUID.fullmatch(value))


def is_entra_tenant_id(value):
    """True for a tenant GUID or domain. It names the authority path segment, so it must not be able
    to carry '/', '?', '#', '..' or '@'."""
    if _GUID.fullmatch(value):
        return True
    if len(value) > _MAX_DOMAIN_LENGTH:
        return False
    labels = value.split('.')
    return len(labels) >= 2 and all(_DOMAIN_LABEL.fullmatch(label) for label in labels)


def is_resource_scope(value):
    """True for a single resource's ``https://<host>/.default`` scope, with nothing else requested."""
    return bool(_RESOURCE_SCOPE.fullmatch(value))


def _b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')


def pkce_pair():
    """Return (code_verifier, code_challenge) for the S256 method."""
    verifier = _b64url(secrets.token_bytes(32))
    return verifier, _b64url(hashlib.sha256(verifier.encode('ascii')).digest())


def build_authorize_url(authority, tenant_id, client_id, redirect_uri, scope, state, code_challenge, login_hint=None):
    query = {
        'client_id': client_id,
        'response_type': 'code',
        'redirect_uri': redirect_uri,
        'response_mode': 'query',
        'scope': scope,
        'state': state,
        'code_challenge': code_challenge,
        'code_challenge_method': 'S256',
    }
    if login_hint:
        query['login_hint'] = login_hint
    return f'{authority}/{urllib.parse.quote(tenant_id, safe="")}/oauth2/v2.0/authorize?' \
           + urllib.parse.urlencode(query)


class _CallbackHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        params = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
        if url.path == CALLBACK_PATH and ('code' in params or 'error' in params):
            self.server.result = params
            body = 'Sign-in complete. You can close this window and return to Keeper Commander.'
        else:
            body = 'Waiting for sign-in.'
        payload = body.encode('utf-8')
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


def _wait_for_redirect(server, timeout):
    server.result = None
    server.timeout = 1
    deadline = time.monotonic() + timeout
    while server.result is None and time.monotonic() < deadline:
        server.handle_request()
    return server.result


def sign_in(tenant_id, client_id, scope, login_hint, authority=DEFAULT_AUTHORITY,
            timeout=SIGN_IN_TIMEOUT_SECONDS, open_browser=webbrowser.open):
    """Sign `login_hint` in through the system browser for `scope` and return the Gateway's
    ``entraAuthCode`` handoff, {code, codeVerifier, redirectUri}. The Gateway redeems the code and
    checks who signed in.

    Raises CommandError if the sign-in is cancelled, times out, or fails.
    """
    server = http.server.HTTPServer(('127.0.0.1', 0), _CallbackHandler)
    try:
        redirect_uri = f'http://localhost:{server.server_port}{CALLBACK_PATH}'
        verifier, challenge = pkce_pair()
        state = secrets.token_urlsafe(16)
        url = build_authorize_url(authority, tenant_id, client_id, redirect_uri, scope, state, challenge, login_hint)

        print('Opening your browser to sign in to Microsoft. If it does not open, visit:')
        print(f'  {url}')
        try:
            open_browser(url)
        except Exception as e:
            logger.debug('Could not open a browser: %r', e)

        result = _wait_for_redirect(server, timeout)
    finally:
        server.server_close()

    if result is None:
        raise CommandError(COMMAND, 'The Microsoft sign-in was not completed in time.')
    if result.get('state') != state:
        raise CommandError(COMMAND, 'The Microsoft sign-in response did not match the request.')
    if 'error' in result:
        raise CommandError(COMMAND, f'Microsoft sign-in failed: {result.get("error_description") or result["error"]}')
    if not result.get('code'):
        raise CommandError(COMMAND, 'The Microsoft sign-in did not return an authorization code.')

    return {'code': result['code'], 'codeVerifier': verifier, 'redirectUri': redirect_uri}
