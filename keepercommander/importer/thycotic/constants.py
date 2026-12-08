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
"""Secret Server REST routes and the versions that expose them.

Each route is a newest-first tuple of ``ApiRoute`` templates. ``ThycoticAuth``
picks the first template its detected version supports. Callers that do not
have a real auth object format the first template, except secret reads, which
fall back to the last (oldest) template.
"""

from __future__ import annotations

from typing import Callable, Dict, Optional, Sequence, Tuple
from urllib.parse import quote

# First Secret Server release with GET /api/v2/secrets and /api/v2/secret-policy.
# 11.0–11.2 stay on the matching /api/v1 routes.
V2_SECRETS_MIN_VERSION: Tuple[int, int] = (11, 3)

# First release with GET /api/v3/secrets/{id}/rpc-script-secrets.
V3_RPC_MIN_VERSION: Tuple[int, int] = (12, 0)

HTTP_OK = 200
HTTP_FORBIDDEN = 403
HTTP_NOT_FOUND = 404
HTTP_METHOD_NOT_ALLOWED = 405

# Only a confirmed missing entity is remembered. 403 can mean the secret must
# be checked out, and 429/5xx are transient.
PERMANENT_MISS_HTTP_STATUSES = (HTTP_NOT_FOUND,)


def _render_bool_query(value: object) -> str:
    return 'true' if value else 'false'


def _render_text_query(value: object) -> str:
    return str(value)


# Exact types only. ``bool`` is a subclass of ``int``, so isinstance would
# accept a bool as a number and stringify it as ``True``/``False``.
_QUERY_VALUE_RENDERERS: Dict[type, Callable[[object], str]] = {
    bool: _render_bool_query,
    int: _render_text_query,
    str: _render_text_query,
}


def _render_query_value(key: str, value: object) -> str:
    """Render one query value. Only str, int, and bool are accepted."""
    renderer = _QUERY_VALUE_RENDERERS.get(type(value))
    if renderer is None:
        raise ValueError(f'Invalid query value {key}={value!r}')
    return renderer(value)


class ApiRoute:
    """One Secret Server path template plus the query arguments it accepts.

    ``format`` ignores keyword arguments the template does not declare, so a
    caller can pass a shared parameter dict to every route. Query values must
    be ``str``, ``int``, or ``bool``.
    """

    def __init__(
        self,
        path: str,
        query: Sequence[Tuple[str, str]] = (),
        min_version: Optional[Tuple[int, int]] = None,
    ) -> None:
        self.path = path
        self.query = tuple(query)
        self.min_version = min_version

    def format(self, **params: object) -> str:
        """Fill path placeholders and append only the query keys this route owns."""
        path_params = dict(params)
        for key, value in list(path_params.items()):
            placeholder = '{' + key + '}'
            if placeholder not in self.path or value is None:
                continue
            text = str(value)
            if key == 'id' or key.endswith('_id'):
                if not text.isdecimal():
                    raise ValueError(f'Invalid path id {key}={text!r}')
            path_params[key] = quote(text, safe='')
        rendered = self.path.format(**path_params)
        parts = []
        for key, query_name in self.query:
            if key not in params or params[key] is None:
                continue
            text = _render_query_value(key, params[key])
            parts.append(f'{query_name}={quote(text, safe="")}')
        if not parts:
            return rendered
        return rendered + '?' + '&'.join(parts)


def _route(
    path: str,
    *query: Tuple[str, str],
    min_version: Optional[Tuple[int, int]] = None,
) -> ApiRoute:
    return ApiRoute(path, query, min_version)


# Newest template first. A ``min_version`` of None means every supported server.
DELINEA_API_ROUTES: Dict[str, Tuple[ApiRoute, ...]] = {
    'version': (
        _route('/v1/version'),
    ),
    'folders': (
        _route('/v1/folders'),
    ),
    'folder': (
        _route('/v1/folders/{id}'),
    ),
    'folder_permissions': (
        _route(
            '/v1/folder-permissions',
            ('folder_id', 'filter.folderId'),
        ),
    ),
    'users': (
        _route(
            '/v1/users',
            ('include_inactive', 'filter.includeInactive'),
        ),
    ),
    'user': (
        _route('/v1/users/{id}'),
    ),
    'groups': (
        _route('/v1/groups'),
    ),
    'group_users': (
        _route('/v1/groups/{id}/users'),
    ),
    'secrets_lookup': (
        _route(
            '/v1/secrets/lookup',
            ('folder_id', 'filter.folderId'),
            ('include_subfolders', 'filter.includeSubFolders'),
            ('include_restricted', 'filter.includeRestricted'),
        ),
    ),
    'secrets_search': (
        _route(
            '/v2/secrets',
            ('template_id', 'filter.secretTemplateIds'),
            ('include_restricted', 'filter.includeRestricted'),
            ('take', 'take'),
            min_version=V2_SECRETS_MIN_VERSION,
        ),
        _route(
            '/v1/secrets',
            ('template_id', 'filter.secretTemplateId'),
            ('include_restricted', 'filter.includeRestricted'),
            ('take', 'take'),
        ),
    ),
    'secret': (
        _route('/v2/secrets/{id}', min_version=V2_SECRETS_MIN_VERSION),
        _route('/v1/secrets/{id}'),
    ),
    'secret_field': (
        _route('/v1/secrets/{id}/fields/{slug}'),
    ),
    'secret_settings': (
        _route('/v1/secrets/{id}/settings'),
    ),
    'secret_permissions': (
        _route(
            '/v1/secret-permissions',
            ('secret_id', 'filter.secretId'),
        ),
    ),
    'secret_policy': (
        _route('/v2/secret-policy/{id}', min_version=V2_SECRETS_MIN_VERSION),
        _route('/v1/secret-policy/{id}'),
    ),
    'rpc_script_secrets': (
        _route(
            '/v3/secrets/{id}/rpc-script-secrets',
            min_version=V3_RPC_MIN_VERSION,
        ),
        _route('/v2/secrets/{id}/rpc-script-secrets'),
        _route('/v1/secrets/{id}/rpc-script-secrets'),
    ),
    'secret_templates': (
        _route(
            '/v1/secret-templates',
            ('include_inactive', 'filter.includeInactive'),
            ('include_secret_count', 'filter.includeSecretCount'),
        ),
    ),
    'secret_template': (
        _route('/v2/secret-templates/{id}', min_version=V2_SECRETS_MIN_VERSION),
        _route('/v1/secret-templates/{id}'),
    ),
    'secret_template_export': (
        _route('/v1/secret-templates/{id}/export'),
    ),
    'secret_template_password_type': (
        _route('/v1/secret-templates/{id}/password-type'),
    ),
    'secret_template_fields_search': (
        _route(
            '/v1/secret-templates/fields/search',
            ('template_id', 'filter.secretTemplateId'),
        ),
    ),
    'secret_template_field': (
        _route('/v1/secret-templates/fields/{id}'),
    ),
    'password_types': (
        _route('/v1/remote-password-changing/password-types'),
    ),
    'password_type': (
        _route('/v1/remote-password-changing/password-types/{id}'),
    ),
    'password_requirement': (
        _route('/v1/password-requirements/{id}'),
    ),
    # Paged Distributed Engine site list (siteId, siteName). GET /v1/sites
    # returns a bare array, which the search pager cannot read.
    'sites': (
        _route('/v1/distributed-engine/sites'),
    ),
}
