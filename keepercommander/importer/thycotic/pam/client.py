#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2026 Keeper Security Inc.
# Contact: ops@keepersecurity.com
#
"""Read-only Delinea Secret Server REST client for PAM migration."""

from __future__ import annotations

import logging
from typing import Any, Dict, Iterable, List, Optional, Protocol, Set, Tuple

from ..constants import (
    DELINEA_API_ROUTES,
    HTTP_FORBIDDEN,
    HTTP_METHOD_NOT_ALLOWED,
    HTTP_NOT_FOUND,
    HTTP_OK,
    PERMANENT_MISS_HTTP_STATUSES,
)
from ..thycotic import (
    ThycoticAuth,
    ThycoticMixin,
    normalize_checkout_comment,
)
from .constants import (
    DELINEA_UNVIEWABLE_FILE_PLACEHOLDER,
    KEY_FILE_SLUGS,
    PERSONAL_FOLDERS_ROOT_ID,
)

_MAX_KEY_FIELD_BYTES = 1024 * 1024 # 1 MB
from .parsers import normalize_secret_policy, parse_positive_int, unwrap_view_model


def _rpc_script_endpoints(auth: Any, secret_id: int) -> Tuple[str, ...]:
    """RPC routes to try, version-supported ones first.

    GET ``/v1`` and ``/v2`` ``rpc-script-secrets`` are PUT-only on Secret
    Server 11.x, so they answer 405. The auto-change schedule is on GET
    ``/v3/secrets/{id}/rpc-script-secrets``. Some 11.10 servers expose that
    GET while still reporting a version below 12, so a miss on the supported
    routes still tries the version-gated one.
    """
    specs = DELINEA_API_ROUTES['rpc_script_secrets']
    formatted = [spec.format(id=secret_id) for spec in specs]
    if not isinstance(auth, ThycoticAuth):
        return tuple(formatted)
    supported = []
    deferred = []
    for spec, endpoint in zip(specs, formatted):
        version_ok = (
            spec.min_version is None or auth.supports_api_version(spec.min_version)
        )
        (supported if version_ok else deferred).append(endpoint)
    return tuple(supported + deferred)


class SecretServerClient(Protocol):
    """Protocol defining the Secret Server read operations needed by mappers."""

    @property
    def unreadable_entities(self) -> Tuple[Tuple[str, int], ...]:
        """Entity (resource_key, entity_id) pairs that failed to load."""

    def list_folders(self) -> Dict[int, Dict[str, Any]]:
        """Return shared folders keyed by folder ID (excluding personal)."""

    def get_folder(self, folder_id: int) -> Optional[Dict[str, Any]]:
        """Fetch a single folder's metadata by ID."""

    def list_users(self) -> Dict[int, Dict[str, Any]]:
        """Return Secret Server users keyed by user ID."""

    def list_groups(self) -> Dict[int, Dict[str, Any]]:
        """Return Secret Server groups keyed by group ID."""

    def list_folder_permissions(self, folder_id: int) -> List[Dict[str, Any]]:
        """Return permission rows attached to a folder."""

    def list_folder_secrets(self, folder_id: int) -> List[Dict[str, Any]]:
        """Return ``{'id', 'name'}`` entries for secrets directly in folder."""

    def list_secret_ids(self, folder_ids: Iterable[int]) -> List[int]:
        """Collect secret IDs directly under each folder in ``folder_ids``."""

    def get_secret(self, secret_id: int) -> Optional[Dict[str, Any]]:
        """Fetch a secret payload (checkout-aware), hydrating key files."""

    def get_secret_settings(self, secret_id: int) -> Optional[Dict[str, Any]]:
        """Fetch launcher and expiration settings for a secret."""

    def get_secret_rpc(self, secret_id: int) -> Optional[Dict[str, Any]]:
        """Fetch unwrapped RPC settings and schedule for a secret."""

    def get_secret_detail_general(self, secret_id: int) -> Optional[Dict[str, Any]]:
        """Fetch the secret-detail general tab, which can carry the auto-change schedule."""

    def list_secret_permissions(self, secret_id: int) -> List[Dict[str, Any]]:
        """Return permission rows attached directly to a secret."""

    def get_secret_policy(self, policy_id: int) -> Optional[Dict[str, Any]]:
        """Fetch a normalized secret policy detail payload by ID."""

    def list_secret_templates(self) -> List[Dict[str, Any]]:
        """Return secret template summaries including secret counts."""

    def get_secret_template(self, template_id: int) -> Optional[Dict[str, Any]]:
        """Fetch template metadata, password type IDs, and fields."""

    def list_secrets_by_template(
        self,
        template_id: int,
        limit: int,
    ) -> List[Dict[str, Any]]:
        """Return up to ``limit`` secret summaries for a template."""

    def list_password_types(self) -> Dict[int, Dict[str, Any]]:
        """Return password changers keyed by ``passwordTypeId``."""

    def get_password_type(
        self,
        password_type_id: int,
    ) -> Optional[Dict[str, Any]]:
        """Fetch detailed configuration for one password changer."""

    def get_password_requirement(
        self,
        requirement_id: int,
    ) -> Optional[Dict[str, Any]]:
        """Fetch password complexity requirement rules by ID."""

    def list_sites(self) -> Dict[int, Dict[str, Any]]:
        """Return distributed engine sites keyed by ``siteId``."""


def _response_entity(response: Any, unwrap: bool) -> Optional[Dict[str, Any]]:
    if not isinstance(response.data, dict):
        return None
    if not unwrap:
        return response.data
    unwrapped = unwrap_view_model(response.data)
    return unwrapped if unwrapped is not None else response.data


def _decode_key_field(secret_id: int, slug: str, response: Any) -> Optional[str]:
    if response.status_code != HTTP_OK:
        logging.warning(
            'Secret %s field %s returned HTTP %s',
            secret_id, slug, response.status_code,
        )
        return None
    content = response.content
    if len(content) > _MAX_KEY_FIELD_BYTES:
        logging.warning(
            'Secret %s field %s is %s bytes; skipped',
            secret_id, slug, len(content),
        )
        return None
    return content.decode('utf-8')


def _copy_present(target: Dict[str, Any], source: Dict[str, Any], key: str) -> None:
    if source.get(key) is not None:
        target[key] = source[key]


def _copy_password_type_fields(assembled: Dict[str, Any], password_type: Any) -> None:
    if not isinstance(password_type, dict):
        return
    _copy_present(assembled, password_type, 'passwordTypeId')
    password_type_name = (
        password_type.get('passwordTypeName')
        or password_type.get('friendlyName')
        or password_type.get('displayName')
    )
    if password_type_name:
        assembled['passwordTypeName'] = str(password_type_name).strip()
    legacy_ids = password_type.get('legacyPasswordTypeIds')
    if isinstance(legacy_ids, list):
        assembled['passwordTypeIds'] = legacy_ids
    _copy_present(assembled, password_type, 'defaultPrivilegedSecretId')


def _fill_password_type_from_summary(
    assembled: Dict[str, Any],
    summary: Optional[Dict[str, Any]],
) -> None:
    if summary is None:
        return
    if assembled.get('passwordTypeId') is None:
        summary_id = parse_positive_int(summary.get('passwordTypeId'))
        if summary_id is not None:
            assembled['passwordTypeId'] = summary_id
    if not assembled.get('passwordTypeName') and summary.get('passwordTypeName'):
        assembled['passwordTypeName'] = str(summary['passwordTypeName']).strip()


_SECRET_MISS_KEYS = {HTTP_FORBIDDEN: 'secret:forbidden'}


def _summary_is_password_field(summary: Dict[str, Any]) -> bool:
    slug = str(summary.get('slugName') or summary.get('slug') or '')
    field_type = str(summary.get('type') or '').casefold()
    return slug.casefold() == 'password' or field_type == 'password'


class DelineaPamClient:
    """Read-only Secret Server REST client with memoization and miss tracking.

    Error contract:
      * Single-entity getters return ``None`` on HTTP/network failure and
        record ``(resource_key, entity_id)`` in ``unreadable_entities``.
      * Only permanent 404 responses are cached as ``None``; 403 (which may
        indicate checkout-restricted or transient permissions) and transient
        errors (5xx, throttling, network failures) are not negative-cached.
      * Collection endpoints return lists/dicts and raise on transport error
        only when invoked directly (list helpers normalize non-list payloads).
    """

    def __init__(self, auth: ThycoticAuth) -> None:
        self._auth = auth
        self._entity_cache: Dict[str, Dict[int, Optional[Dict[str, Any]]]] = {}
        self._template_cache: Dict[int, Optional[Dict[str, Any]]] = {}
        self._template_summaries_cache: Optional[List[Dict[str, Any]]] = None
        self._secret_cache: Dict[int, Optional[Dict[str, Any]]] = {}
        self._folders_cache: Optional[Dict[int, Dict[str, Any]]] = None
        self._users_cache: Optional[Dict[int, Dict[str, Any]]] = None
        self._groups_cache: Optional[Dict[int, Dict[str, Any]]] = None
        self._password_types_cache: Optional[Dict[int, Dict[str, Any]]] = None
        self._sites_cache: Optional[Dict[int, Dict[str, Any]]] = None
        self._unreadable: List[Tuple[str, int]] = []
        self._unreadable_seen: Set[Tuple[str, int]] = set()

    def clear_secret_cache(self) -> None:
        """Drop decrypted secret payloads kept for the rest of the run."""
        self._secret_cache.clear()

    @property
    def auth(self) -> ThycoticAuth:
        """Underlying authenticated Thycotic session."""
        return self._auth

    @property
    def unreadable_entities(self) -> Tuple[Tuple[str, int], ...]:
        """Ordered tuple of ``(resource_key, entity_id)`` misses."""
        return tuple(self._unreadable)

    @classmethod
    def connect(
        cls,
        server: str,
        proxy: Optional[Dict[str, str]] = None,
        checkout_comment: Optional[str] = None,
    ) -> Optional['DelineaPamClient']:
        """Authenticate against Secret Server and return a configured client.

        Args:
            server: Secret Server hostname or base URL.
            proxy: Optional requests proxy dictionary.
            checkout_comment: Optional comment for checkout-restricted secrets.

        Returns:
            Connected ``DelineaPamClient`` or None if authentication failed.
        """
        auth = ThycoticMixin.connect_to_server(server, proxy=proxy)
        if not auth:
            return None
        if checkout_comment is not None:
            auth.checkout_comment = normalize_checkout_comment(checkout_comment)
        return cls(auth)

    def _record_unreadable(self, resource_key: str, entity_id: int) -> None:
        entry = (resource_key, entity_id)
        if entry not in self._unreadable_seen:
            self._unreadable_seen.add(entry)
            self._unreadable.append(entry)

    def _candidate_endpoints(self, route_key: str, **params: Any) -> List[str]:
        if isinstance(self._auth, ThycoticAuth):
            return self._auth.candidate_endpoints(route_key, **params)
        return [DELINEA_API_ROUTES[route_key][0].format(**params)]

    def _fetch_entity(
        self,
        resource_key: str,
        entity_id: int,
        ignored_statuses: Tuple[int, ...] = (),
        unwrap: bool = True,
    ) -> Tuple[Optional[Dict[str, Any]], int]:
        candidates = self._candidate_endpoints(resource_key, id=entity_id)
        if not candidates:
            return None, HTTP_NOT_FOUND
        data, last_status = self._first_entity_payload(candidates, unwrap)
        if data is None and last_status not in ignored_statuses:
            self._record_unreadable(resource_key, entity_id)
        return data, last_status

    def _entity_attempt(self, endpoint: str, unwrap: bool):
        response = self._auth.read_entity(endpoint)
        status = response.status
        payload = _response_entity(response, unwrap)
        stop = payload is None and status not in PERMANENT_MISS_HTTP_STATUSES
        return payload, status, stop

    def _first_entity_payload(self, candidates: List[str], unwrap: bool):
        last_status = HTTP_NOT_FOUND
        for endpoint in candidates:
            payload, last_status, stop = self._entity_attempt(endpoint, unwrap)
            if payload is not None or stop:
                return payload, last_status
        return None, last_status

    def _get_cached_entity(
        self,
        resource_key: str,
        entity_id: int,
        ignored_statuses: Tuple[int, ...] = (),
        unwrap: bool = True,
    ) -> Optional[Dict[str, Any]]:
        bucket = self._entity_cache.setdefault(resource_key, {})
        if entity_id in bucket:
            return bucket[entity_id]
        data, status = self._fetch_entity(
            resource_key,
            entity_id,
            ignored_statuses=ignored_statuses,
            unwrap=unwrap,
        )
        if data is not None or status in PERMANENT_MISS_HTTP_STATUSES:
            bucket[entity_id] = data
        return data

    def _search_records(
        self,
        resource_key: str,
        **params: Any,
    ) -> List[Dict[str, Any]]:
        last_error: Optional[Exception] = None
        for endpoint in self._candidate_endpoints(resource_key, **params):
            try:
                rows = self._auth.thycotic_search(endpoint)
            except Exception as exc:
                # A 404 on the newest route must not skip the older candidates.
                last_error = exc
                logging.debug('Secret Server search %s failed: %s', endpoint, exc)
                continue
            if rows is not None:
                if isinstance(rows, list):
                    return [row for row in rows if isinstance(row, dict)]
                last_error = TypeError(
                    f'Secret Server search {resource_key} returned non-list payload: '
                    f'{type(rows).__name__}'
                )
                logging.debug('%s', last_error)
                continue
        if last_error is None:
            last_error = ValueError(
                f'Secret Server search {resource_key} returned no payload'
            )
        logging.debug('Secret Server search %s exhausted candidates: %s', resource_key, last_error)
        entity_id = parse_positive_int(params.get('folder_id') or params.get('secret_id'))
        if entity_id is not None:
            self._record_unreadable(resource_key, entity_id)
        return []

    def _search_records_strict(
        self,
        resource_key: str,
        **params: Any,
    ) -> List[Dict[str, Any]]:
        """Fetch every row for *resource_key*, raising on errors, truncation, or bad payloads."""
        last_error: Optional[Exception] = None
        entity_id = parse_positive_int(params.get('folder_id') or params.get('secret_id'))
        search = (
            self._auth.thycotic_search_complete
            if isinstance(self._auth, ThycoticAuth)
            else self._auth.thycotic_search
        )
        for endpoint in self._candidate_endpoints(resource_key, **params):
            try:
                rows = search(endpoint)
            except Exception as exc:
                last_error = exc
                logging.debug('Secret Server search %s failed: %s', endpoint, exc)
                continue
            if rows is not None:
                if not isinstance(rows, list):
                    if entity_id is not None:
                        self._record_unreadable(resource_key, entity_id)
                    raise RuntimeError(
                        f'Secret Server search {resource_key} returned '
                        f'{type(rows).__name__}, expected list'
                    )
                return list(rows)
        if entity_id is not None:
            self._record_unreadable(resource_key, entity_id)
        if last_error is not None:
            raise last_error
        raise RuntimeError(f'Secret Server search {resource_key} returned no response')

    def list_folders(self) -> Dict[int, Dict[str, Any]]:
        """Return all non-personal folders keyed by folder ID."""
        if self._folders_cache is None:
            all_folders = ThycoticMixin.load_folders(self._auth) or {}
            shared = dict(all_folders)
            shared.pop(PERSONAL_FOLDERS_ROOT_ID, None)
            self._folders_cache = shared
        return self._folders_cache

    def get_folder(self, folder_id: int) -> Optional[Dict[str, Any]]:
        """Fetch ``FolderModel`` detail for a single folder."""
        return self._get_cached_entity('folder', folder_id)

    def list_users(self) -> Dict[int, Dict[str, Any]]:
        """Return Secret Server users keyed by user ID."""
        if self._users_cache is None:
            self._users_cache = ThycoticMixin.get_user_lookup(self._auth) or {}
        return self._users_cache

    def list_groups(self) -> Dict[int, Dict[str, Any]]:
        """Return Secret Server groups keyed by group ID."""
        if self._groups_cache is None:
            self._groups_cache = (
                ThycoticMixin.get_group_lookup(self._auth) or {}
            )
        return self._groups_cache

    def list_folder_permissions(self, folder_id: int) -> List[Dict[str, Any]]:
        """Return folder ACL rows from ``/v1/folder-permissions``."""
        return self._search_records_strict(
            'folder_permissions', folder_id=folder_id,
        )

    @staticmethod
    def _extract_lookup_name(row: Dict[str, Any]) -> str:
        for key in ('value', 'name', 'secretName'):
            name = row.get(key)
            if name:
                return str(name)
        return ''

    def list_folder_secrets(self, folder_id: int) -> List[Dict[str, Any]]:
        """Return deduplicated ``{'id', 'name'}`` entries in ``folder_id``."""
        found: List[Dict[str, Any]] = []
        seen_ids: Set[int] = set()
        for row in self._search_records(
            'secrets_lookup', folder_id=folder_id, include_restricted=True
        ):
            secret_id = parse_positive_int(row.get('id'))
            if secret_id is None or secret_id in seen_ids:
                continue
            seen_ids.add(secret_id)
            found.append({
                'id': secret_id,
                'name': self._extract_lookup_name(row),
            })
        return found

    def list_secret_ids(self, folder_ids: Iterable[int]) -> List[int]:
        """Collect secret IDs directly under each folder in ``folder_ids``."""
        secret_ids: List[int] = []
        for folder_id in folder_ids:
            secret_ids.extend(
                entry['id'] for entry in self.list_folder_secrets(folder_id)
            )
        return secret_ids

    def get_secret(self, secret_id: int) -> Optional[Dict[str, Any]]:
        """Fetch a checkout-aware secret payload and hydrate file key fields.

        Only caches permanent 404 errors as ``None``; 403 and transient
        failures remain retryable.
        """
        if secret_id in self._secret_cache:
            return self._secret_cache[secret_id]
        result = self._auth.read_secret(secret_id)
        if result.error is not None:
            logging.warning(
                'Secret %s: HTTP %s %s',
                secret_id,
                result.error.status,
                result.error.message,
            )
            self._remember_secret_miss(secret_id, result.error.status)
            return None

        secret = result.secret if isinstance(result.secret, dict) else None
        if secret is not None:
            self._hydrate_key_file_fields(secret_id, secret)
            self._secret_cache[secret_id] = secret
        return secret

    def _remember_secret_miss(self, secret_id: int, status: int) -> None:
        resource_key = _SECRET_MISS_KEYS.get(status, 'secret')
        self._record_unreadable(resource_key, secret_id)
        if status in PERMANENT_MISS_HTTP_STATUSES:
            self._secret_cache[secret_id] = None

    def _hydrate_key_file_fields(
        self,
        secret_id: int,
        secret: Dict[str, Any],
    ) -> None:
        """Download file-backed SSH key items that are omitted inline."""
        for item in secret.get('items') or []:
            self._hydrate_key_item(secret_id, item)

    def _hydrate_key_item(self, secret_id: int, item: Any) -> None:
        if not isinstance(item, dict):
            return
        slug = item.get('slug')
        if slug not in KEY_FILE_SLUGS or not self._needs_file_download(item):
            return
        downloaded = self._download_text_field(secret_id, str(slug))
        if downloaded is not None:
            item['itemValue'] = downloaded

    @staticmethod
    def _needs_file_download(item: Dict[str, Any]) -> bool:
        raw_value = item.get('itemValue')
        if item.get('isFile') is True or item.get('fileAttachmentId'):
            return True
        return (
            isinstance(raw_value, str)
            and raw_value.strip().casefold()
            == DELINEA_UNVIEWABLE_FILE_PLACEHOLDER
        )

    def _download_text_field(
        self,
        secret_id: int,
        slug: str,
    ) -> Optional[str]:
        """Download a UTF-8 key attachment without silently corrupting bytes."""
        try:
            with self._auth.read_secret_field(secret_id, slug) as response:
                return _decode_key_field(secret_id, slug, response)
        except UnicodeDecodeError:
            logging.warning(
                'Secret %s field %s contains non-UTF-8 binary data; skipped',
                secret_id,
                slug,
            )
            self._record_unreadable(f'secret_field:{slug}', secret_id)
            return None
        except OSError as exc:
            logging.warning(
                'Secret %s field %s download failed: %s',
                secret_id,
                slug,
                exc,
            )
            return None

    def get_secret_settings(self, secret_id: int) -> Optional[Dict[str, Any]]:
        """Fetch launcher and expiration settings from ``/v1/secrets/{id}/settings``."""
        return self._get_cached_entity('secret_settings', secret_id)

    def get_secret_rpc(self, secret_id: int) -> Optional[Dict[str, Any]]:
        """Fetch and unwrap the secret's RPC payload, including ``autoChangeSchedule``."""
        return self._get_cached_first_dict(
            'rpc_script_secrets',
            secret_id,
            _rpc_script_endpoints(self._auth, secret_id),
        )
        
    
    def get_secret_detail_general(self, secret_id: int) -> Optional[Dict[str, Any]]:
        """Fetch ``/v1/secrets/secret-detail/{id}/general``."""
        return self._get_cached_first_dict(
            'secret_detail_general',
            secret_id,
            (f'/v1/secrets/secret-detail/{secret_id}/general',),
        )
        
    def _get_cached_first_dict(
        self,
        cache_key: str,
        secret_id: int,
        endpoints: Tuple[str, ...],
    ) -> Optional[Dict[str, Any]]:
        bucket = self._entity_cache.setdefault(cache_key, {})
        if secret_id in bucket:
            return bucket[secret_id]
        data, status, hard_error = self._read_first_dict(endpoints)
        if hard_error and data is None:
            self._record_unreadable(cache_key, secret_id)
            return None
        if data is not None or status in PERMANENT_MISS_HTTP_STATUSES:
            bucket[secret_id] = data
        return data
    
    def _read_first_dict(
        self,
        endpoints: Tuple[str, ...],
    ) -> Tuple[Optional[Dict[str, Any]], int, bool]:
        """GET *endpoints* in order until one returns a JSON object.

        404 and 405 try the next path. Any other miss stops the chain so a
        500 is not hidden behind a later, unrelated route.
        """
        last_status = HTTP_NOT_FOUND
        for endpoint in endpoints:
            response = self._auth.read_entity(endpoint)
            # A missing status is a transport failure, not a 404.
            last_status = response.status if isinstance(response.status, int) else 0
            if isinstance(response.data, dict):
                unwrapped = unwrap_view_model(response.data)
                return (unwrapped if unwrapped is not None else response.data), last_status, False
            if last_status not in (HTTP_NOT_FOUND, HTTP_METHOD_NOT_ALLOWED):
                return None, last_status, True
        return None, last_status, False

    def list_secret_permissions(self, secret_id: int) -> List[Dict[str, Any]]:
        """Return direct ACL rows from ``/v1/secret-permissions``."""
        return self._search_records_strict(
            'secret_permissions', secret_id=secret_id,
        )

    def get_secret_policy(self, policy_id: int) -> Optional[Dict[str, Any]]:
        """Fetch and normalize a Secret Policy detail payload by ID."""
        return normalize_secret_policy(
            self._get_cached_entity('secret_policy', policy_id, unwrap=False)
        )

    def list_secret_templates(self) -> List[Dict[str, Any]]:
        """Return secret template summaries with ``secretCount`` populated."""
        if self._template_summaries_cache is None:
            self._template_summaries_cache = self._search_records(
                'secret_templates', include_secret_count=True
            )
        return self._template_summaries_cache

    def get_secret_template(self, template_id: int) -> Optional[Dict[str, Any]]:
        """Assemble full template detail across Secret Server 11.x and 12.x routes."""
        if template_id in self._template_cache:
            return self._template_cache[template_id]

        detail = self._get_cached_entity('secret_template', template_id)
        if detail is None:
            # 404 is already remembered by the entity cache. A 5xx must stay
            # retryable, so do not pin None here for the rest of the run.
            return None

        assembled = dict(detail)
        _copy_password_type_fields(
            assembled,
            self._get_cached_entity(
                'secret_template_password_type',
                template_id,
                ignored_statuses=(HTTP_NOT_FOUND,),
            ),
        )
        if assembled.get('passwordTypeId') is None or not assembled.get('passwordTypeName'):
            _fill_password_type_from_summary(
                assembled, self._summary_for_template(template_id),
            )
        assembled['fields'] = self._load_template_fields(template_id)
        self._template_cache[template_id] = assembled
        return assembled

    def _summary_for_template(self, template_id: int) -> Optional[Dict[str, Any]]:
        summaries = self.list_secret_templates() or []
        return next(
            (
                summary for summary in summaries
                if parse_positive_int(summary.get('id')) == template_id
            ),
            None,
        )

    def _load_template_fields(self, template_id: int) -> List[Dict[str, Any]]:
        """Load template field summaries and hydrate password field details."""
        summaries = self._search_records(
            'secret_template_fields_search', template_id=template_id
        )
        return [self._hydrated_template_field(summary) for summary in summaries]

    def _hydrated_template_field(self, summary: Dict[str, Any]) -> Dict[str, Any]:
        if not _summary_is_password_field(summary):
            return summary
        field_id = parse_positive_int(summary.get('id'))
        if field_id is None:
            return summary
        full_field = self._get_cached_entity(
            'secret_template_field',
            field_id,
            ignored_statuses=(HTTP_NOT_FOUND,),
        )
        if not isinstance(full_field, dict):
            return summary
        merged = dict(summary)
        merged.update(full_field)
        merged['isPassword'] = True
        return merged

    def list_secrets_by_template(
        self,
        template_id: int,
        limit: int,
    ) -> List[Dict[str, Any]]:
        """Return up to ``limit`` secret summaries for ``template_id``."""
        if limit <= 0:
            return []
        for endpoint in self._candidate_endpoints(
            'secrets_search',
            template_id=template_id,
            include_restricted=True,
            take=limit,
        ):
            page = self._auth.thycotic_entity(endpoint)
            if isinstance(page, dict):
                records = page.get('records')
                return [row for row in records or [] if isinstance(row, dict)][:limit]
        return []

    def list_password_types(self) -> Dict[int, Dict[str, Any]]:
        """Return all password types keyed by ``passwordTypeId``."""
        if self._password_types_cache is None:
            self._password_types_cache = {
                type_id: entry
                for entry in self._search_records('password_types')
                if (type_id := parse_positive_int(entry.get('passwordTypeId'))) is not None
            }
        return self._password_types_cache

    def get_password_type(
        self,
        password_type_id: int,
    ) -> Optional[Dict[str, Any]]:
        """Fetch ``PasswordTypeModel`` detail by ID."""
        return self._get_cached_entity('password_type', password_type_id)

    def get_password_requirement(
        self,
        requirement_id: int,
    ) -> Optional[Dict[str, Any]]:
        """Fetch ``PasswordRequirementModel`` by ID."""
        return self._get_cached_entity('password_requirement', requirement_id)

    def list_sites(self) -> Dict[int, Dict[str, Any]]:
        """Return distributed engine sites keyed by ``siteId``."""
        if self._sites_cache is None:
            self._sites_cache = {
                site_id: entry
                for entry in self._search_records('sites')
                if (site_id := parse_positive_int(entry.get('siteId'))) is not None
            }
        return self._sites_cache
