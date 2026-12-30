#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2021 Keeper Security Inc.
# Contact: ops@keepersecurity.com
#

import base64
import datetime
import json
import logging
import math
import os
import platform
import re
import ssl
import stat
import subprocess
import time
from typing import Dict, Union, Optional
from urllib.parse import urlparse, parse_qs, unquote
from pathlib import Path
import sys

import platformdirs

from . import crypto
from .constants import EMAIL_PATTERN
import zxcvbn as _zxcvbn


VALID_URL_SCHEME_CHARS = '+-.:'

def get_logger():
    return logging.getLogger('keeper')

def get_default_path(override_path=None):
    """
    Get the default path for Commander's data directory.

    Precedence order (highest to lowest):
    1. override_path parameter (e.g., from CLI --data-dir) - auto-appends .keeper if needed
    2. KEEPER_DATA_HOME environment variable - auto-appends .keeper if needed
    3. Legacy ~/.keeper directory if it already exists (backward compatibility)
    4. platformdirs.user_data_dir() + .keeper - platform-appropriate location for new installs

    The legacy check uses directory existence rather than an XDG environment
    variable so the resolved path is the same whether Commander is launched
    from an interactive shell or a context like `systemctl --user` that does
    not inherit the user's environment.

    Args:
        override_path (str, optional): Override path, typically from CLI argument

    Returns:
        Path: The path to use for Commander's data directory
    """
    def ensure_keeper_suffix(path_str):
        expanded = Path(os.path.expanduser(path_str))
        return expanded if expanded.name == '.keeper' else expanded.joinpath('.keeper')

    if override_path:
        default_path = ensure_keeper_suffix(override_path)
    else:
        keeper_data_home = os.getenv('KEEPER_DATA_HOME')
        if keeper_data_home:
            default_path = ensure_keeper_suffix(keeper_data_home)
        else:
            legacy_path = Path.home().joinpath('.keeper')
            if legacy_path.is_dir():
                default_path = legacy_path
            else:
                default_path = Path(platformdirs.user_data_dir()).joinpath('.keeper')

    default_path.mkdir(parents=True, exist_ok=True)
    return default_path


def generate_uid():             # type: () -> str
    b = crypto.get_random_bytes(16)
    if (b[0] & 0xf8) == 0xf8:
        b = bytes([b[0] & 0x7f]) + b[1:]
    return base64_url_encode(b)


def generate_aes_key():         # type: () -> bytes
    return crypto.get_random_bytes(32)


def _windows_icacls_principal():     # type: () -> str
    """Return a DOMAIN\\username principal suitable for icacls /grant on Windows."""
    username = os.environ.get('USERNAME', '')
    if not username:
        username = os.getlogin()
    if '\\' in username:
        return username
    domain = os.environ.get('USERDOMAIN') or os.environ.get('COMPUTERNAME', '')
    if domain:
        return f'{domain}\\{username}'
    return username


def set_file_permissions(file_path):     # type: (str) -> bool
    """
    Set secure file permissions (600) for configuration files containing sensitive data.
    This ensures only the owner can read and write the file.
    """
    try:
        file_path = os.path.abspath(file_path)

        if os.path.islink(file_path):
            logging.warning(f'Skipping permission setting on symbolic link: {file_path}')
            return False
        
        if platform.system() != 'Windows':
            file_stat = os.stat(file_path)
            if file_stat.st_uid != os.getuid():
                logging.warning(f'Skipping permission setting on file not owned by current user: {file_path}')
                return False
            
            os.chmod(file_path, stat.S_IRUSR | stat.S_IWUSR)
            logging.debug(f'Set secure permissions (600) for file: {file_path}')
        else:
            real_path = os.path.realpath(file_path)
            if os.path.normcase(file_path) != os.path.normcase(real_path):
                # Microsoft Store Python redirects AppData writes: allow only redirects within AppData
                app_dirs = [os.path.normcase(d) + os.sep for d in
                            (platformdirs.user_data_dir(), platformdirs.user_data_dir(roaming=True))]
                if not all(any(os.path.normcase(p).startswith(d) for d in app_dirs) for p in (file_path, real_path)):
                    logging.warning(f'Skipping permission setting: {file_path} resolves to {real_path}')
                    return False

            principal = _windows_icacls_principal()
            # One icacls launch: strip inherited ACEs, drop explicit SYSTEM (S-1-5-18) and
            # Administrators (S-1-5-32-544) ACEs, grant the current user RW. Well-known SIDs
            # are used instead of account names, which are localized on non-English Windows.
            subprocess.run(["icacls", real_path,
                            "/inheritance:r",
                            "/remove", "*S-1-5-18", "*S-1-5-32-544",
                            "/grant", f"{principal}:RW"],
                           check=True, capture_output=True)
            logging.debug(f'Set secure permissions (owner RW only) for Windows file: {real_path}')
        return True
    except Exception:
        logging.warning(f'Failed to set file permissions for {file_path}')
        return False


def ensure_config_permissions(file_path):     # type: (str) -> None
    """
    Check and fix file permissions for existing configuration files.
    If the file has overly permissive permissions, log a warning and fix them.
    """
    file_path = os.path.abspath(file_path)
    
    if not os.path.exists(file_path):
        return
    
    try:
        if os.path.islink(file_path):
            logging.warning(f'Skipping permission check on symbolic link: {file_path}')
            return
        
        if platform.system() != 'Windows':
            file_stat = os.stat(file_path)
            if file_stat.st_uid != os.getuid():
                logging.warning(f'Skipping permission check on file not owned by current user: {file_path} (owner: {file_stat.st_uid}, current: {os.getuid()})')
                return
            
            current_permissions = file_stat.st_mode & 0o777
            if current_permissions != 0o600:
                logging.warning(f'Configuration file {file_path} has insecure permissions '
                              f'{oct(current_permissions)}. Setting to secure permissions (600).')
                set_file_permissions(file_path)
        else:
            logging.debug(f'Checking Windows file permissions for: {file_path}')
            set_file_permissions(file_path)
            
    except OSError:
        logging.warning(f'Failed to check file permissions for {file_path}')


def current_milli_time():       # type: () -> int
    return int(round(time.time() * 1000))


def millis_to_datetime(millis, tz=None):       # type: (Union[int, float], datetime.timezone) -> Optional[datetime.datetime]
    if isinstance(millis, (int, float)):
        # epoch = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
        epoch = datetime.datetime.fromtimestamp(0, tz=datetime.timezone.utc)
        seconds = int(millis // 1000)
        if seconds != 0:
            return epoch + datetime.timedelta(seconds=seconds)
    return None


def datetime_to_millis(dt):   # type: (datetime.datetime) -> int
    epoch = datetime.datetime.fromtimestamp(0, tz=datetime.timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return int((dt - epoch).total_seconds()) * 1000


def base64_url_decode(s):       # type: (str) -> bytes
    # Accept standard-alphabet input ('+', '/') by mapping it to the URL-safe alphabet; Python 3.15+
    # emits a FutureWarning for those characters and will discard them in a future version.
    return base64.urlsafe_b64decode(s.replace('+', '-').replace('/', '_') + '==')


def base64_url_encode(b):       # type: (bytes) -> str
    bs = base64.urlsafe_b64encode(b)
    return bs.rstrip(b'=').decode('ascii')


def string_to_bytes(string):
    return string.encode('utf-8')


def json_to_base64(json_str):
    json_bytes = string_to_bytes(json_str)
    json_b64 = base64.b64encode(json_bytes).decode()
    return json_b64


def decrypt_encryption_params(encryption_params, password):     # type: (bytes, str) -> bytes

    if len(encryption_params) != 100:
        raise Exception('Invalid encryption params: bad params length')

    _ = int.from_bytes(encryption_params[0:1], byteorder='big', signed=False)
    iterations = int.from_bytes(encryption_params[1:4], byteorder='big', signed=False)
    salt = encryption_params[4:20]
    encrypted_data_key = encryption_params[20:]

    key = crypto.derive_key_v1(password, salt, iterations)
    decrypted_data_key = crypto.decrypt_aes_v1(encrypted_data_key, key, use_padding=False)

    # validate the key is formatted correctly
    if len(decrypted_data_key) != 64:
        raise Exception('Invalid data key length')

    if decrypted_data_key[:32] != decrypted_data_key[32:]:
        raise Exception('Invalid data key: failed mirror verification')

    return decrypted_data_key[:32]


def create_encryption_params(password, salt, iterations, data_key):  # type: (str, bytes, int, bytes) -> bytes

    key = crypto.derive_key_v1(password, salt, iterations)
    enc_iter = int.to_bytes(iterations, length=3, byteorder='big', signed=False)
    enc_iv = crypto.get_random_bytes(16)
    enc_data_key = crypto.encrypt_aes_v1(data_key * 2, key, iv=enc_iv, use_padding=False)
    return b'\x01' + enc_iter + salt + enc_data_key


def create_auth_verifier(password, salt, iterations):   # type: (str, bytes, int) -> bytes

    derived_key = crypto.derive_key_v1(password, salt, iterations)
    enc_iter = int.to_bytes(iterations, length=3, byteorder='big', signed=False)
    return b'\x01' + enc_iter + salt + derived_key


def is_url(test_str):   # type: (str) -> bool
    if not isinstance(test_str, str):
        return False
    url_parts = test_str.split('://')
    url_scheme = url_parts[0]
    valid_scheme = all(c.isalnum or c in VALID_URL_SCHEME_CHARS for c in url_scheme)
    if len(test_str.split()) == 1 and len(url_parts) > 1 and valid_scheme:
        return True
    else:
        return False


email_pattern = re.compile(EMAIL_PATTERN)


def is_email(test_str):
    return email_pattern.match(test_str) is not None


def is_json(txt):
    try:
        json.loads(txt)
    except ValueError as e:
        return False
    return True

def url_strip(url):   # type: (str) -> str
    if not url:
        return ''
    try:
        result = urlparse(url)
        return result.netloc + result.path
    except Exception:
        return ''


_breach_watch_key = base64_url_decode('phl9kdMA_gkJkSfeOYWpX-FOyvfh-APhdSFecIDMyfI')


def breach_watch_hash(password):  # type: (str) -> bytes
    return crypto.hmac_sha512(_breach_watch_key, f'password:{password}'.encode('utf-8'))


def chunk_text(text, func):  # type (str, Callable[[str], bool]) -> Iterable[str]
    acc = ''
    for x in text:
        if func(x):
            acc += x
        else:
            if acc:
                yield acc
                acc = ''
    if acc:
        yield acc


def offset_char(text, func):  # type (str, Callable[[str, str], int]) -> Iterable[int]
    if not text:
        return
    prev = text[0]
    for ch in text[1:]:
        yield func(prev, ch)
        prev = ch


def password_score(password):  # type: (str) -> int
    score = 0
    if not password:
        return score
    if not isinstance(password, str):
        return score

    total = len(password)
    if total > 50:
        # this password score implementation hangs if password is too long
        password = password[:50]
        total = 50
    uppers = 0
    lowers = 0
    digits = 0
    symbols = 0
    for x in password:
        if x.isupper():
            uppers += 1
        elif x.islower():
            lowers += 1
        elif x.isdecimal():
            digits += 1
        else:
            symbols += 1

    ds = digits + symbols
    if not password[0].isalpha():
        ds -= 1
    if not password[-1].isalpha():
        ds -= 1
    if ds < 0:
        ds = 0

    score += total * 4
    if uppers > 0:
        score += (total-uppers) * 2
    if lowers > 0:
        score += (total-lowers) * 2
    if digits > 0:
        score += digits * 4
    score += symbols * 6
    score += ds * 2

    variance = 0
    if uppers > 0:
        variance += 1
    if lowers > 0:
        variance += 1
    if digits > 0:
        variance += 1
    if symbols > 0:
        variance += 1
    if total >= 8 and variance >= 3:
        score += (variance + 1) * 2

    if digits + symbols == 0:
        score -= total

    if uppers + lowers + symbols == 0:
        score -= total

    rep_inc = 0
    pwd_len = len(password)
    rep_count = 0
    for i in range(pwd_len):
        char_exists = False
        for j in range(pwd_len):
            if i != j and password[i] == password[j]:
                char_exists = True
                rep_inc += pwd_len / abs(i - j)
        if char_exists:
            rep_count += 1
            unq_count = pwd_len - rep_count
            rep_inc = math.ceil(rep_inc if unq_count == 0 else rep_inc / unq_count)

    if rep_count > 0:
        score -= rep_inc

    count = 0
    for consec in [str.isupper, str.islower, str.isdecimal]:
        for chunk in chunk_text(password, consec):
            length = len(chunk)
            if length >= 2:
                count += length - 1
    if count > 0:
        score -= 2 * count

    count = 0
    for cnt, seq in [(26, str.isalpha), (10, str.isdecimal)]:
        cnt = 0
        for chunk in chunk_text(password.lower(), seq):
            if len(chunk) >= 3:
                offsets = [x if x >= 0 else x + cnt for x in offset_char(chunk, lambda x, y: ord(x) - ord(y))]
                op = offsets[0]
                for oc in offsets[1:]:
                    if oc == op:
                        if op != 0:
                            count += 1
                    else:
                        op = oc

    symbols = {x[1]: x[0] for x in enumerate('!@#$%^&*()_+[]\\{}|;\':\",./<>?')}
    cnt = 0
    for chunk in chunk_text(password, symbols.__contains__):
        if len(chunk) >= 3:
            offsets = [x if x >= 0 else x + cnt for x in offset_char(chunk, lambda x, y: symbols[x] - symbols[y])]
            op = offsets[0]
            for oc in offsets[1:]:
                if oc == op:
                    if op != 0:
                        count += 1
                else:
                    op = oc

    if count > 0:
        score -= 3 * count

    return score if 0 <= score <= 100 else 0 if score < 0 else 100


def is_pw_weak(pw_score):           # type: (int) -> bool
    return pw_score < 40


def is_pw_fair(pw_score):           # type: (int) -> bool
    return 40 <= pw_score < 60


def is_pw_strong(pw_score):         # type: (int) -> bool
    return pw_score >= 80


_MASTER_PASSWORD_SCORE_MAP = {0: 25, 1: 25, 2: 50, 3: 75, 4: 100}


def master_password_score(password):  # type: (str) -> int
    if not password or not isinstance(password, str):
        return 0
    try:
        result = _zxcvbn.zxcvbn(password)
        return _MASTER_PASSWORD_SCORE_MAP.get(result.get('score'), 25)
    except Exception as e:
        logging.debug('zxcvbn scoring failed: %s', e)
        return 25


def is_rec_at_risk(bw_result):      # type (int) -> bool
    return bw_result in (2, 3)


def passed_bw_check(bw_result):     # type (int) -> bool
    return bw_result in (0, 1)


def confirm(msg):
    """Simple confirmation through user input

    msg(str): Message expecting a yes or no answer
    Returns True if answer is "yes" and False otherwise.
    """
    question = f'{msg} (y/n) '
    answer = ''
    while answer not in ('y', 'n'):
        answer = input(question).lower()
    return answer == 'y'


def size_to_str(size):  # type: (int) -> str
    if not isinstance(size, int):
        return ''
    if size < 2000:
        return f'{size} b'
    size = size / 1024
    if size < 1000:
        return f'{size:.2f} Kb'
    size = size / 1024
    if size < 1000:
        return f'{size:.2f} Mb'
    size = size / 1024
    return f'{size:,.2f} Gb'

def parse_totp_uri(uri):    # type: (str) -> Dict[str, Union[str, int, None]]
    def parse_int(val):
        return val and int(val)

    def decode_uri_component(component):  # type: (str) -> str
        return unquote(component or '').strip()

    result = dict()

    if not uri:
        return result

    parsed = urlparse(uri)
    if parsed.scheme == 'otpauth':
        label = re.sub(r'^/+', '', parsed.path or '')
        parts = re.split(r':|%3A', label)
        parts = [part for part in parts if part]
        account_name = len(parts) and parts.pop()
        issuer = len(parts) and parts.pop()

        parsed = parse_qs(parsed.query)

        issuers = parsed.get('issuer')
        secrets = parsed.get('secret')
        algorithms = parsed.get('algorithm')
        digits_vals = parsed.get('digits')
        periods = parsed.get('period')
        result = {
            'issuer': decode_uri_component(issuers and next(iter(issuers)) or issuer),
            'account': decode_uri_component(account_name),
            'secret': secrets and next(iter(secrets)),
            'algorithm': algorithms and next(iter(algorithms)) or 'SHA1',
            'digits': parse_int(digits_vals and next(iter(digits_vals))) or 6,
            'period': parse_int(periods and next(iter(periods))) or 30
        }

    return result

def value_to_boolean(value):
    """
    Replacement for distutils.util.strtobool
    """
    value = str(value)
    if value.lower() in ['true', 'yes', 'on', '1']:
        return True
    elif value.lower() in ['false', 'no', 'off', '0']:
        return False
    else:
        return None

_SSL_CERT_UNSET = object()
_cached_ssl_cert_file = _SSL_CERT_UNSET


def _legacy_ssl_verify_disabled():
    return os.environ.get('VERIFY_SSL', 'TRUE').upper() == 'FALSE'


def _find_system_ca_bundle():   # type: () -> Optional[str]
    system = platform.system()
    if system == 'Darwin':
        candidates = (
            '/opt/homebrew/etc/ca-certificates/cert.pem',
            '/usr/local/etc/ssl/cert.pem',
            '/etc/ssl/cert.pem',
        )
    elif system == 'Linux':
        candidates = (
            '/etc/ssl/certs/ca-certificates.crt',
            '/etc/pki/tls/certs/ca-bundle.crt',
            '/etc/ssl/ca-bundle.pem',
            '/etc/ssl/cert.pem',
        )
    else:
        candidates = ()
    return next((x for x in candidates if os.path.exists(x)), None)


def get_ssl_cert_file():   # type: () -> Optional[str]
    """Resolve KEEPER_SSL_CERT_FILE to a CA bundle path.

    "certifi" is the bundled certifi store, "system" the operating system bundle file, anything else a file path.
    Returns None when KEEPER_SSL_CERT_FILE is not set or cannot be used: the library's default trust store applies.
    Never disables verification: that is VERIFY_SSL, "certificate_check" and "server --insecure"."""
    global _cached_ssl_cert_file
    if _cached_ssl_cert_file is not _SSL_CERT_UNSET:
        return _cached_ssl_cert_file

    cert_file = None
    user_cert_file = os.getenv('KEEPER_SSL_CERT_FILE')
    if user_cert_file:
        choice = user_cert_file.lower()
        if choice == 'certifi':
            import certifi
            cert_file = certifi.where()
        elif choice == 'system':
            cert_file = _find_system_ca_bundle()
            if not cert_file:
                print('Warning: KEEPER_SSL_CERT_FILE=system: no system CA bundle file found; '
                      'using the default trust store.', file=sys.stderr)
        elif choice in ('none', 'false'):
            print(f'Warning: KEEPER_SSL_CERT_FILE={user_cert_file} does not disable TLS certificate verification; '
                  f'set it to a CA bundle file.', file=sys.stderr)
        elif os.path.exists(user_cert_file):
            cert_file = user_cert_file
        else:
            print(f'Warning: KEEPER_SSL_CERT_FILE points to a non-existent file: {user_cert_file}; '
                  f'using the default trust store.', file=sys.stderr)

    _cached_ssl_cert_file = cert_file
    return cert_file


def resolve_ssl_verify(*, certificate_check_enabled=True):   # type: (bool) -> Union[bool, str, None]
    """Return the ``requests`` ``verify`` value: False (verification disabled), a CA bundle path, or None
    (verification on with the default trust store)."""
    if _legacy_ssl_verify_disabled():
        return False
    if not certificate_check_enabled:
        return False
    return get_ssl_cert_file()


def resolve_external_ssl_verify():   # type: () -> Optional[str]
    """``requests`` ``verify`` value for servers that are not Keeper's (LastPass, GitHub).

    Verification is always on: "server --insecure", "certificate_check": false and VERIFY_SSL=false
    apply to Keeper servers only. Use KEEPER_SSL_CERT_FILE to supply a CA bundle (e.g. one that
    includes a TLS-inspecting proxy's root)."""
    return get_ssl_cert_file()


def create_ssl_context(verify=None):   # type: (Union[bool, str, None]) -> ssl.SSLContext
    """Verifying SSL context for TLS connections not made with ``requests`` (WebSockets).

    ``verify`` is a ``requests`` ``verify`` value: a CA bundle path is loaded; otherwise the OpenSSL default
    trust store is used, plus certifi when that store has no CA certificates (e.g. python.org macOS builds).
    The context always verifies; the caller turns verification off if it needs to."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if not context.cert_store_stats().get('x509_ca'):
        import certifi
        context.load_verify_locations(cafile=certifi.where())
    return context


def is_windows_11():
    if sys.platform != "win32":
        return False
    version = sys.getwindowsversion()
    return version.major >= 10 and version.build >= 22000
