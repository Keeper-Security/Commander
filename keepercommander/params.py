#  _  __  
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|            
#
# Keeper Commander 
# Contact: ops@keepersecurity.com
#
from __future__ import annotations
import os
import sqlite3
import threading
import warnings
from datetime import datetime
from typing import Dict, NamedTuple, Optional, Set, Union
from urllib.parse import urlparse, urlunparse

from urllib3.exceptions import InsecureRequestWarning

LAST_RECORD_UID = 'last_record_uid'
LAST_SHARED_FOLDER_UID = 'last_shared_folder_uid'
LAST_FOLDER_UID = 'last_folder_uid'
LAST_TEAM_UID = 'last_team_uid'


class PublicKeys(NamedTuple):
    rsa: bytes = b''
    ec: bytes = b''
    aes: bytes = b''


class RecordOwner(NamedTuple):
    owner: bool
    account_uid: str


# Self-managed server hosts (host[:port], lower case) whose TLS certificate is not
# checked: `server <host> --insecure`, saved as "insecure" under "server_keys" in config.json.
INSECURE_SERVER_HOSTS = set()   # type: Set[str]

_VERIFY_UNRESOLVED = object()


class RestApiContext:
    def __init__(self, server='https://keepersecurity.com/api/v2/', locale='en_US'):
        self.server_base = server
        self.transmission_key = None
        self.__server_key_id = 7
        self.__qrc_key_id = -1  # -1 = not determined, None = not available
        self.locale = locale
        self.__store_server_key = False
        self.proxies = None
        self._certificate_check = True
        self._resolved_verify = _VERIFY_UNRESOLVED
        self.fail_on_throttle = False
        self.client_ec_private_key = None  # EC private key for QRC ECDH exchange
    
    def reset_qrc_key(self):
        """Reset QRC key ID to re-determine on next access (called on server change or logout)"""
        self.__qrc_key_id = -1
        self.client_ec_private_key = None
    
    def disable_qrc(self):
        """Disable QRC and fall back to EC-only encryption"""
        self.__qrc_key_id = None
        self.client_ec_private_key = None

    def __get_server_base(self):
        return self.__server_base

    def __set_server_base(self, value):    # type: (str) -> None
        if not value.startswith('http'):
            value = 'https://' + value
        p = urlparse(value)
        new_server_base = urlunparse((p.scheme or 'https', p.netloc, '/api/rest/', None, None, None))
        
        if hasattr(self, '_RestApiContext__server_base') and self.__server_base != new_server_base:
            self.__qrc_key_id = -1
        
        self.__server_base = new_server_base

    def __get_server_key_id(self):
        return self.__server_key_id

    def __set_server_key_id(self, key_id):
        self.__server_key_id = key_id
        self.__store_server_key = True

    def __get_qrc_key_id(self):
        if self.__qrc_key_id == -1:
            self._determine_qrc_key()
        return self.__qrc_key_id

    def __get_store_server_key(self):
        return self.__store_server_key
    
    def _determine_qrc_key(self):
        if not self.__server_base:
            self.__qrc_key_id = None
            return
            
        try:
            hostname = urlparse(self.__server_base).netloc.lower().split(':')[0]
            
            qrc_key_map = {
                'qa.keepersecurity.com': 107,
                'staging.keepersecurity.com': 124,
                'keepersecurity.com': 136,
                'keepersecurity.eu': 136,
                'keepersecurity.com.au': 136,
                'keepersecurity.ca': 136,
                'keepersecurity.jp': 136,
            }
            # EC key the server pairs with each ML-KEM key
            qrc_ec_key_map = {
                136: 10,
            }
            
            qrc_key_id = qrc_key_map.get(hostname)
            if qrc_key_id is None and 'govcloud.keepersecurity.us' in hostname:
                qrc_key_id = 148 if hostname.startswith('dev.') else 160
            if qrc_key_id is None and 'il5.keepersecurity.us' in hostname:
                qrc_key_id = 172 if hostname.startswith('dev.') else 186
            if qrc_key_id is None:
                self.__qrc_key_id = None
                return
            from .rest_api import SERVER_PUBLIC_KEYS
            if qrc_key_id in SERVER_PUBLIC_KEYS:
                self.__qrc_key_id = qrc_key_id
                qrc_ec_key_id = qrc_ec_key_map.get(qrc_key_id)
                # 7 is the default EC server key; keep any other key the server has already set
                if qrc_ec_key_id and self.__server_key_id == 7:
                    self.__server_key_id = qrc_ec_key_id
            else:
                import logging
                logging.debug(f"QRC key {qrc_key_id} not available, will use EC key 7")
                self.__qrc_key_id = None
                
        except Exception:
            self.__qrc_key_id = None

    def set_proxy(self, proxy_server):
        if proxy_server:
            self.proxies = {
                'http': proxy_server,
                'https': proxy_server
            }
        else:
            self.proxies = None

    @property
    def certificate_check(self) -> Union[bool, str, None]:
        """SSL verification value for ``requests``' ``verify=`` parameter.

        Despite the name and the plain-bool ``_certificate_check`` backing field,
        this getter never returns ``True``. It resolves ``_certificate_check``,
        ``VERIFY_SSL``, ``server --insecure`` and the ``KEEPER_SSL_CERT_FILE``
        env var (via ``utils.resolve_ssl_verify``/``utils.get_ssl_cert_file``)
        into one of:

          - ``False`` - certificate verification disabled.
          - ``str``   - path to the CA bundle to verify against (KEEPER_SSL_CERT_FILE).
          - ``None``  - verification on with the default trust store.

        Use ``certificate_check is False`` to test whether verification is
        disabled; ``None`` is falsy but means enabled. The old plain-bool value
        is still available as the private ``_certificate_check`` attribute for
        code that only cares about the user's on/off intent.
        """
        if INSECURE_SERVER_HOSTS and urlparse(self.server_base).netloc.lower() in INSECURE_SERVER_HOSTS:
            return False
        if self._resolved_verify is _VERIFY_UNRESOLVED:
            from . import utils
            self._resolved_verify = utils.resolve_ssl_verify(
                certificate_check_enabled=self._certificate_check)
        return self._resolved_verify

    @certificate_check.setter
    def certificate_check(self, value):
        if isinstance(value, bool):
            self._certificate_check = value
            self._resolved_verify = _VERIFY_UNRESOLVED
            if value:
                warnings.simplefilter('default', InsecureRequestWarning)
            else:
                warnings.simplefilter('ignore', InsecureRequestWarning)

    server_base = property(__get_server_base, __set_server_base)
    server_key_id = property(__get_server_key_id, __set_server_key_id)
    qrc_key_id = property(__get_qrc_key_id)
    store_server_key = property(__get_store_server_key)


class KeeperParams:
    """ Global storage of data during the session """

    def __init__(self, config_filename='', config=None, server='keepersecurity.com'):
        self.config_filename = config_filename
        self.config = config or {}
        self.auth_verifier = None
        self.__server = server
        self.user = ''
        self.password = ''
        self.commands = []
        self.plugins = []
        self.session_token = None
        self.data_key = None
        self.client_key = None
        self.rsa_key = None
        self.rsa_key2 = None
        self.ecc_key = None
        self.enterprise_ec_key = None
        self.enterprise_rsa_key = None
        self.revision = 0
        self.sync_down_token = None    # type: Optional[bytes]
        self.record_cache = {}
        self.meta_data_cache = {}
        self.non_shared_data_cache = {}
        self.shared_folder_cache = {}
        self.team_cache = {}
        self.share_object_cache = {}
        self.record_link_cache = {}
        self.ksm_app_users = {}         # type: Dict[str, Dict[str, dict]]  # app_record_uid -> username -> membership
        self.ksm_app_teams = {}         # type: Dict[str, Dict[str, dict]]  # app_record_uid -> team_uid -> membership
        self.record_rotation_cache = {}
        self.record_owner_cache = {}   # type: Dict[str, RecordOwner]
        self.key_cache = {}            # type: Dict[str, PublicKeys]
        self.available_team_cache = None
        self.user_cache = {}
        self.subfolder_cache = {}
        self.subfolder_record_cache = {}   # type: Dict[str, Set[str]]
        self.root_folder = None
        self.current_folder = None
        self.folder_cache = {}
        self.debug = False
        self.timedelay = 0
        self.sync_data = True
        self.license = None
        self.settings = None
        self.enforcements = None
        self.enforcements_as_of_ms = None         # type: Optional[int]
        self.enforcements_pending_ms = None       # type: Optional[int]
        self.enforcements_refresh_due = None      # type: Optional[float]
        self.enforcements_refresh_attempts = 0
        self.enterprise = None
        self.automators = None
        self.is_enterprise_admin = False
        self.disallowed_features = []    # type: list[str]
        self.enterprise_loader = None
        self.enterprise_id = 0
        self.msp_tree_key = None
        self.batch_mode = False
        self.legacy_warning_acknowledged = set()   # type: set[str]
        self.__rest_context = RestApiContext(server=server)
        self.pending_share_requests = set()
        self.notification_cache = {}   # type: dict
        self.environment_variables = {}
        self.record_history = {}        # type: dict[str, (list[dict], int)]
        self.event_queue = []
        self.logout_timer = 0
        self.clone_code = None
        self.device_token = None
        self.device_private_key = None
        self.skip_scan = False          # Skip login-time BreachWatch/security scans and device registration only.
        self.account_uid_bytes = None
        self.session_token_bytes = None
        self.record_type_cache = {}  # RT definitions only
        self.breach_watch = None
        self.breach_watch_records = {}
        self.breach_watch_security_data = {}
        self.security_score_data = {}
        self.sso_login_info = None
        self.federated_login = None    # Service Mode only; survives clear_session, cleared by logout
        # Nested Share Folder caches for atomic sync objects
        self.nested_share_folders = {}                  # folder_uid -> FolderData
        self.nested_share_folder_keys = {}              # folder_uid -> list of FolderKey
        self.nested_share_folder_accesses = {}          # folder_uid -> list of FolderAccessData
        self.nested_share_records = {}                  # record_uid -> DriveRecord
        self.nested_share_record_data = {}              # record_uid -> RecordData
        self.nested_share_record_keys = {}              # record_uid -> list of RecordKey
        self.nested_share_record_accesses = {}          # record_uid -> list of RecordAccessData
        self.nested_share_folder_records = {}           # folder_uid -> set of record_uids
        self.nested_share_folder_sharing_states = {}    # folder_uid -> {shared, count}
        self.nested_share_record_sharing_states = {}    # record_uid -> sharing state dict
        self.nested_share_record_links = {}             # record_uid -> list of record link dicts
        self.nested_share_raw_dag_data = []             # list of raw DAG entry dicts
        # Full NSF ACL lists after warm (separate from sync self-rows above)
        self.nested_share_folder_share_cache = {}       # folder_uid -> list of accessors
        self.nested_share_record_share_cache = {}       # record_uid -> list of accessors
        self.__proxy = None
        self.ssh_agent = None
        self.unmask_all = False
        self.ws = None
        self.tube_registry = None  # Rust WebRTC tube registry instance
        self.forbid_rsa = False
        # TODO check if it can be deleted
        self.salt = None
        self.iterations = 0
        self.biometric = None
        self.service_mode = False  # Flag to indicate if running in service mode
        self.service_request_temp_dir = None  # Service Mode: this request's FILEDATA directory (the only input path allowed)
        self.thread_local = threading.local()
        self._pedm_plugin = None    # type:

    def clear_session(self):
        self.auth_verifier = None
        self.user = ''
        self.password = ''
        self.commands.clear()
        self.session_token = None
        self.salt = None
        self.iterations = 0
        self.__rest_context.reset_qrc_key()
        self.data_key = None
        self.client_key = None
        self.rsa_key = None
        self.rsa_key2 = None
        self.ecc_key = None
        self.enterprise_ec_key = None
        self.enterprise_rsa_key = None
        self.revision = 0
        self.sync_down_token = None
        self.record_cache.clear()
        self.meta_data_cache.clear()
        self.non_shared_data_cache.clear()
        self.shared_folder_cache.clear()
        self.team_cache.clear()
        self.share_object_cache.clear()
        self.record_link_cache.clear()
        self.ksm_app_users.clear()
        self.ksm_app_teams.clear()
        self.record_rotation_cache.clear()
        self.record_owner_cache.clear()
        self.available_team_cache = None
        self.key_cache.clear()
        self.subfolder_cache .clear()
        self.subfolder_record_cache.clear()
        if self.folder_cache:
            self.folder_cache.clear()
        self.user_cache.clear()
        self.root_folder = None
        self.current_folder = None
        self.sync_data = True
        self.license = None
        self.settings = None
        self.enforcements = None
        self.enforcements_as_of_ms = None
        self.enforcements_pending_ms = None
        self.enforcements_refresh_due = None
        self.enforcements_refresh_attempts = 0
        self.is_enterprise_admin = False
        self.disallowed_features = []
        self.enterprise = None
        self.automators = None
        self.enterprise_loader = None
        self.enterprise_id = 0
        self.msp_tree_key = None
        self.pending_share_requests.clear()
        self.notification_cache.clear()
        self.environment_variables.clear()
        self.record_history.clear()
        self.event_queue.clear()
        self.account_uid_bytes = None
        self.session_token_bytes = None
        self.record_type_cache = {}
        self.breach_watch = None
        self.breach_watch_records = {}
        self.legacy_warning_acknowledged.clear()
        self.breach_watch_security_data = {}
        self.security_score_data.clear()
        self.sso_login_info = None
        # Clear Nested Share Folder caches
        self.nested_share_folders = {}
        self.nested_share_folder_keys = {}
        self.nested_share_folder_accesses = {}
        self.nested_share_records = {}
        self.nested_share_record_data = {}
        self.nested_share_record_keys = {}
        self.nested_share_record_accesses = {}
        self.nested_share_folder_records = {}
        self.nested_share_folder_sharing_states = {}
        self.nested_share_record_sharing_states = {}
        self.nested_share_record_links = {}
        self.nested_share_raw_dag_data = []
        self.nested_share_folder_share_cache = {}
        self.nested_share_record_share_cache = {}
        from .commands.record import TrashMixin
        TrashMixin.clear_cache()
        from .commands.record_totp import TotpCommand
        TotpCommand.LastRevision = 0
        TotpCommand.Endpoints.clear()
        self.ws = None
        if self.ssh_agent:
            self.ssh_agent.close()
            self.ssh_agent = None
        if self.tube_registry:
            try:
                self.tube_registry.cleanup_all()
            except Exception:
                pass  # Ignore cleanup errors during session clear
            self.tube_registry = None
        self.forbid_rsa = False
        self.biometric = None
        self._pedm_plugin = None

    def __get_rest_context(self):   # type: () -> RestApiContext
        return self.__rest_context

    def __get_server(self):
        return self.__server

    def __set_server(self, value):
        self.__server = value
        self.__rest_context.server_base = value

    def __get_proxy(self):
        return self.__proxy

    def __set_proxy(self, value):
        self.__proxy = value
        self.__rest_context.set_proxy(self.__proxy)

    def queue_audit_event(self, name, **kwargs):
        # type: (str, ...) -> None
        if self.license and 'account_type' in self.license:
            if self.license['account_type'] == 2:
                self.event_queue.append({
                    'audit_event_type': name,
                    'inputs': {x: kwargs[x] for x in kwargs if x in {'record_uid', 'file_format', 'attachment_id', 'to_username'}}
                })

    proxy = property(__get_proxy, __set_proxy)
    server = property(__get_server, __set_server)
    rest_context = property(__get_rest_context)

    @property
    def ssl_verify(self):
        return self.rest_context.certificate_check

    def is_feature_disallowed(self, feature_name):    # type: (str) -> bool
        return isinstance(self.disallowed_features, list) and feature_name in self.disallowed_features

    def get_share_account_timestamp(self):
        if isinstance(self.settings, dict):
            share_account_to = self.settings.get('share_account_to')
            must_perform_account_share_by = self.settings.get('must_perform_account_share_by')
            if isinstance(share_account_to, list) and len(share_account_to) > 0 and must_perform_account_share_by:
                if isinstance(must_perform_account_share_by, str):
                    if must_perform_account_share_by.isnumeric():
                        must_perform_account_share_by = int(must_perform_account_share_by)
                if isinstance(must_perform_account_share_by, int) and must_perform_account_share_by > 0:
                    return datetime.fromtimestamp(must_perform_account_share_by // 1000)
        return None

    def get_connection(self) -> sqlite3.Connection:
        if not hasattr(self.thread_local, 'sqlite_connection'):
            if self.config_filename:
                file_path = os.path.abspath(self.config_filename)
                file_path = os.path.dirname(file_path)
                file_path = os.path.join(file_path, 'keeper_db.sqlite')
            else:
                file_path = ':memory:'
            self.thread_local.sqlite_connection = sqlite3.Connection(file_path)
        return self.thread_local.sqlite_connection
