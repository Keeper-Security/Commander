#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander — Delinea PAM import

import logging
from typing import Dict, Iterable, List, Optional, Set, Tuple

from ..thycotic import ThycoticAuth, ThycoticMixin, normalize_checkout_comment


ENDPOINTS = {
    'folder': '/v1/folders/{id}',
    'folder_permissions': '/v1/folder-permissions?filter.folderId={id}',
    # includeRestricted so checkout/comment/approval-restricted secrets appear
    # (same as vault import --format=thycotic). No includeSubFolders: callers
    # walk each folder themselves. The API user still needs View Restricted Secret.
    'secrets_lookup': '/v1/secrets/lookup?filter.folderId={id}&filter.includeRestricted=true',
    'secret': '/v1/secrets/{id}',
    'secret_settings': '/v1/secrets/{id}/settings',
    'secret_rpc': '/v1/secrets/secret-detail/{id}/general',
    'rpc_script_secrets': '/v3/secrets/{id}/rpc-script-secrets',
    'secret_permissions': '/v1/secret-permissions?filter.secretId={id}',
    'secret_policy': '/v2/secret-policy/{id}',
    'secret_templates': '/v1/secret-templates?filter.includeSecretCount=true',
    'secret_template': '/v1/secret-templates/{id}',
    'secrets_for_template': '/v1/secrets?filter.secretTemplateId={id}&filter.includeRestricted=true&take={take}',
    'password_types': '/v1/remote-password-changing/password-types',
    'password_type': '/v1/remote-password-changing/password-types/{id}',
    'password_requirement': '/v1/password-requirements/{id}',
    'sites': '/v1/distributed-engine/sites',
}

# Cache only inaccessible replies. Retry network errors, throttling, and 5xx.
_CACHED_MISS = (403, 404)


class DelineaPamClient:
    """Read-only Secret Server REST access for the PAM import.

    Composes ``ThycoticAuth`` (OAuth2, paging, retries) and ``ThycoticMixin``
    (folders, users, groups). Lookups that are shared across secrets are cached.
    """

    def __init__(self, auth: ThycoticAuth):
        self.auth = auth
        self._cache: Dict[str, Dict[int, Optional[dict]]] = {}
        self._all_folders: Optional[Dict[int, dict]] = None
        self._folders: Optional[Dict[int, dict]] = None
        self._users: Optional[Dict[int, dict]] = None
        self._groups: Optional[Dict[int, dict]] = None
        self._password_types: Optional[Dict[int, dict]] = None
        self._sites: Optional[Dict[int, dict]] = None
        self._secrets: Dict[int, Optional[dict]] = {}
        self.unreadable: List[Tuple[str, int]] = []
        self._unreadable_seen: Set[Tuple[str, int]] = set()

    @classmethod
    def connect(cls, server: str, proxy: Optional[dict] = None,
                checkout_comment: Optional[str] = None) -> Optional['DelineaPamClient']:
        auth = ThycoticMixin.connect_to_server(server, proxy=proxy)
        if not auth:
            return None
        if checkout_comment is not None:
            auth.checkout_comment = normalize_checkout_comment(checkout_comment)
        return cls(auth)

    def _get_cached_entity(self, key: str, entity_id: int) -> Optional[dict]:
        """Cache 403 and 404. Retry other misses. Record every miss."""
        bucket = self._cache.setdefault(key, {})
        if entity_id in bucket:
            return bucket[entity_id]
        data, status = self._read_entity_or_record_miss(key, entity_id)
        if data is not None or status in _CACHED_MISS:
            bucket[entity_id] = data
        return data

    def _read_entity_or_record_miss(
            self, key: str, entity_id: int, ignored: tuple = ()):
        """Read one entity. A miss is recorded unless its status is ignored."""
        response = self.auth._read_entity(ENDPOINTS[key].format(id=entity_id))
        if response.data is not None:
            return response.data, response.status
        if response.status not in ignored:
            self._record_unreadable_entity(key, entity_id)
        return None, response.status

    def _record_unreadable_entity(self, key: str, entity_id: int) -> None:
        entry = (key, entity_id)
        if entry in self._unreadable_seen:
            return
        self._unreadable_seen.add(entry)
        self.unreadable.append(entry)

    def _list(self, key: str, entity_id: Optional[int] = None) -> List[dict]:
        return self.auth.thycotic_search(ENDPOINTS[key].format(id=entity_id))

    def _folder_index(self) -> Dict[int, dict]:
        """Every folder from ``GET /v1/folders``, including the personal root (id 1)."""
        if self._all_folders is None:
            self._all_folders = ThycoticMixin._load_folders(self.auth) or {}
        return self._all_folders

    def folders(self) -> Dict[int, dict]:
        """Folder id to ``{id, folderName, folderPath, inheritPermissions, parentFolderId}``, without id 1."""
        if self._folders is None:
            shared = dict(self._folder_index())
            shared.pop(1, None)
            self._folders = shared
        return self._folders

    def folder(self, folder_id: int) -> Optional[dict]:
        """FolderModel: ``inheritSecretPolicy``, ``secretPolicyId``, ``secretTemplates[]``."""
        return self._get_cached_entity('folder', folder_id)

    def users(self) -> Dict[int, dict]:
        if self._users is None:
            self._users = ThycoticMixin.get_user_lookup(self.auth) or {}
        return self._users

    def groups(self) -> Dict[int, dict]:
        if self._groups is None:
            self._groups = ThycoticMixin.get_group_lookup(self.auth) or {}
        return self._groups

    def folder_permissions(self, folder_id: int) -> List[dict]:
        """Rows with ``userId``/``groupId``, ``folderAccessRoleName``, ``secretAccessRoleName``."""
        return self._list('folder_permissions', folder_id)

    @staticmethod
    def _secret_name(row: dict) -> str:
        """Lookup rows name the secret in ``value``; some tenants send ``name``."""
        for key in ('value', 'name', 'secretName'):
            name = row.get(key)
            if name:
                return str(name)
        return ''

    def secrets_lookup(self, folder_id: int) -> List[dict]:
        """``{'id', 'name'}`` for each secret directly in ``folder_id`` (no subfolders)."""
        found: List[dict] = []
        seen = set()
        for row in self._list('secrets_lookup', folder_id):
            if not isinstance(row, dict) or row.get('id') is None or row['id'] in seen:
                continue
            seen.add(row['id'])
            found.append({'id': row['id'], 'name': self._secret_name(row)})
        return found

    def secret_ids(self, folder_ids: Iterable[int]) -> List[int]:
        ids: List[int] = []
        for folder_id in folder_ids:
            ids.extend(secret['id'] for secret in self.secrets_lookup(folder_id))
        return ids

    def secret(self, secret_id: int) -> Optional[dict]:
        """SecretModel including ``items`` (field values) and RPC / launcher flags.

        Uses checkout-aware ``ThycoticAuth.read_secret`` (same as vault
        ``import --format=thycotic``): plain read first, then
        ``autoCheckout=true&autoCheckIn=true`` when Secret Server requires checkout.
        """
        if secret_id not in self._secrets:
            result = self.auth.read_secret(secret_id)
            if result.error is not None:
                logging.warning('Secret %s: %s %s', secret_id,
                                result.error.status, result.error.message)
                self._secrets[secret_id] = None
            else:
                secret = result.secret
                if isinstance(secret, dict):
                    self._hydrate_file_fields(secret_id, secret)
                self._secrets[secret_id] = secret
        return self._secrets[secret_id]

    def _hydrate_file_fields(self, secret_id: int, secret: dict) -> None:
        """Fill file-backed itemValue (e.g. SSH private-key) via field download."""
        placeholder = '*** not valid for display ***'
        for item in secret.get('items') or []:
            if not isinstance(item, dict):
                continue
            slug = item.get('slug')
            if slug not in ('private-key', 'public-key'):
                continue
            raw = item.get('itemValue')
            needs_download = (
                item.get('isFile') is True
                or item.get('fileAttachmentId')
                or not raw
                or (isinstance(raw, str) and raw.strip().lower() == placeholder)
            )
            if not needs_download:
                continue
            try:
                with self.auth.read_secret_field(secret_id, slug) as rs:
                    if rs.status_code == 200:
                        try:
                            item['itemValue'] = rs.content.decode()
                        except Exception:
                            item['itemValue'] = rs.content.decode('utf-8', errors='replace')
                    else:
                        logging.warning('Secret %s field %s: HTTP %s',
                                        secret_id, slug, rs.status_code)
            except Exception as exc:
                logging.warning('Secret %s field %s: %s', secret_id, slug, exc)

    def rpc_script_secrets(self, secret_id: int) -> Optional[dict]:
        """Privileged-account and script schedule for one secret."""
        data, _status = self._read_entity_or_record_miss(
            'rpc_script_secrets', secret_id)
        return data if isinstance(data, dict) else None

    def secret_settings(self, secret_id: int) -> Optional[dict]:
        """``expirationDayInterval``, ``rdpLauncherSettings``, ``sshLauncherSettings``."""
        data, _status = self._read_entity_or_record_miss(
            'secret_settings', secret_id)
        return data

    def secret_rpc(self, secret_id: int) -> Optional[dict]:
        """Remote password-change settings. HTTP 404 is pre-11.7, not a miss."""
        data, _status = self._read_entity_or_record_miss(
            'secret_rpc', secret_id, ignored=(404,))
        return data if isinstance(data, dict) else None

    def secret_permissions(self, secret_id: int) -> List[dict]:
        return self._list('secret_permissions', secret_id)

    def secret_policy(self, policy_id: int) -> Optional[dict]:
        """SecretPolicyDetailModelV2: ``rpcItems``, ``launcherItems``, ``securityItems``, ``generalItems``."""
        return self._get_cached_entity('secret_policy', policy_id)

    def secret_templates(self) -> List[dict]:
        return self._list('secret_templates')

    def secret_template(self, template_id: int) -> Optional[dict]:
        return self._get_cached_entity('secret_template', template_id)

    def secrets_for_template(self, template_id: int, limit: int) -> List[dict]:
        """Up to *limit* SecretSummary rows (``id``, ``name``) using *template_id*; one page, no items."""
        if limit <= 0:
            return []
        page = self.auth.thycotic_entity(ENDPOINTS['secrets_for_template'].format(id=template_id, take=limit))
        records = page.get('records') if isinstance(page, dict) else None
        return [row for row in records or [] if isinstance(row, dict)][:limit]

    def password_types(self) -> Dict[int, dict]:
        if self._password_types is None:
            self._password_types = {x['passwordTypeId']: x for x in self._list('password_types')
                                    if 'passwordTypeId' in x}
        return self._password_types

    def password_type(self, password_type_id: int) -> Optional[dict]:
        """Changer detail: ``customPort``, ``windowsCustomPorts``, ``isWeb``, ``runnerType``."""
        return self._get_cached_entity('password_type', password_type_id)

    def password_requirement(self, requirement_id: int) -> Optional[dict]:
        return self._get_cached_entity('password_requirement', requirement_id)

    def sites(self) -> Dict[int, dict]:
        if self._sites is None:
            self._sites = {x['siteId']: x for x in self._list(
                'sites') if 'siteId' in x}
        return self._sites
