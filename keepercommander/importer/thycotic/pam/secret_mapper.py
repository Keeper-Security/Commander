#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander — Delinea PAM import

from dataclasses import dataclass, field, replace
from typing import Dict, List, Optional, Set, Tuple

from .client import DelineaPamClient
from .crosswalk import Crosswalk
from .launcher_mapper import LauncherMapper
from .models import ChangerMapping, FindingLog, RotationPolicy, RotationState, _positive
from .policy import SecretPolicyResolver
from .rotation_mapper import RotationMapper

HOST_SLUGS = ('machine', 'server', 'host', 'ip-address---host-name')
LOGIN_SLUGS = ('username',)
PASSWORD_SLUGS = ('password',)
PORT_SLUGS = ('port',)
DOMAIN_SLUGS = ('domain',)
PRIVATE_KEY_SLUGS = ('private-key',)
DATABASE_SLUGS = ('database', 'database-name', 'initial-catalog')
DISTINGUISHED_NAME_SLUGS = ('distinguished-name', 'distinguishedname')
URL_SLUGS = ('url', 'website')


def resources_path(folder_name: str) -> str:
    return f'{folder_name}/{folder_name} - Resources'


def users_path(folder_name: str) -> str:
    return f'{folder_name}/{folder_name} - Users'


@dataclass
class MappedSecret:
    secret_id: int
    title: str
    rotation: RotationPolicy
    mapping: Optional[ChangerMapping]
    resource: Optional[dict] = None
    login: Optional[dict] = None
    references: Set[int] = field(default_factory=set)


class SecretMapper:
    """Builds ``pam project import`` records from Delinea secrets.

    A mapped secret becomes a resource with one nested ``pamUser``, or a
    top-level ``login`` when the changer is unmapped. A privileged account is
    fetched and nested on every resource that uses it for rotation. Connect-as
    secrets that are not themselves imported are referenced by title and emitted
    once by ``map_reference`` as top-level ``pamUser`` records.
    """

    def __init__(self, client: DelineaPamClient, resolver: SecretPolicyResolver, crosswalk: Crosswalk,
                 rotation: RotationMapper, launcher: LauncherMapper, findings: FindingLog):
        self.client = client
        self.resolver = resolver
        self.crosswalk = crosswalk
        self.rotation = rotation
        self.launcher = launcher
        self.findings = findings
        self._titles: Dict[int, str] = {}
        self._used_titles: Set[str] = set()

    def map_secret(self, secret: dict, folder_name: str) -> MappedSecret:
        """Map one secret routed to the shared folder *folder_name*.

        Steps: ``client.secret_settings``; ``resolver.policy_for``;
        ``rotation.resolve``; ``crosswalk.resolve`` (unmapped yields a Finding
        and a ``login`` in ``users_path``).         Otherwise the resource is titled by its host. A directory uses the
        domain, then the host. ``port`` is the management port (the mapping
        port, unless the secret has a port item). Windows keeps WinRM 5986
        as ``port`` and puts the secret port, or 3389, on the RDP connection.
        ``database_type`` / ``directory_type`` /
        ``operating_system`` from the mapping, ``folder_path`` =
        ``resources_path``, ``pam_settings`` from ``launcher.pam_settings``
        and ``users`` = [the ``pamUser`` with ``login`` / ``password`` /
        ``private_pem_key``, ``rotation_settings`` from
        ``RotationMapper.to_rotation_settings`` and ``folder_path`` = ``users_path``].
        ``launch_credentials`` / ``administrative_credentials`` default to the
        user's own title and are replaced by ``title_for`` of the connect-as /
        privileged secret. The privileged account is appended to this resource's
        ``users``. Connect-as ids go to ``references``; a privileged secret that
        could not be read is reported once in ``findings`` and is not referenced.
        """
        secret_id = _positive(secret.get('id')) or 0
        name = str(secret.get('name') or secret_id)
        settings = _dict(self._read_entity_or_record_failure(
            self.client.secret_settings, secret_id))
        policy = self.resolver.policy_for(secret)
        rotation = self.rotation.resolve(secret, settings)
        mapping = self._mapping(rotation)
        user_title = self.title_for(secret_id, name)
        login = self.item_value(secret, LOGIN_SLUGS)
        password = self.item_value(secret, PASSWORD_SLUGS)
        private_key = self.item_value(secret, PRIVATE_KEY_SLUGS)
        domain, login = self.normalize_domain_login(self.item_value(secret, DOMAIN_SLUGS), login)

        if mapping is None or mapping.record_type == 'login':
            if mapping is None:
                self.findings.add(
                    'Password changer', rotation.changer_name or name,
                    'No Keeper mapping; imported as a login')
            record = {
                'type': 'login',
                'title': user_title,
                'login': login,
                'password': password,
                'folder_path': users_path(folder_name),
            }
            url = self.item_value(secret, URL_SLUGS)
            if url:
                record['url'] = url
            return MappedSecret(secret_id=secret_id, title=user_title, rotation=rotation,
                                mapping=mapping, login=record)

        host = self.item_value(secret, HOST_SLUGS)
        secret_port = self.item_value(secret, PORT_SLUGS)
        port = secret_port or mapping.port or ''
        if port != mapping.port:
            mapping = replace(mapping, port=port)
        if mapping.record_type == 'pamDirectory':
            host = domain or host
            if not host:
                self.findings.add('Host', name, 'No host field; the resource cannot be connected')
        elif not host:
            self.findings.add('Host', name, 'No host field; the resource cannot be connected')

        login = self.qualify_login(login, domain, mapping)

        launch_title = user_title
        admin_title = user_title
        admin_user = None
        references: Set[int] = set()
        connect_as = self.launcher.connect_as_secret_id(secret, settings, policy)
        if connect_as and connect_as != secret_id:
            references.add(connect_as)
            launch_title = self.title_for(connect_as, self._secret_name(connect_as))
        if rotation.admin_secret_id and rotation.admin_secret_id != secret_id:
            admin_title, admin_user = self._admin_user(rotation.admin_secret_id, folder_name)

        pam_user = self._pam_user(
            secret, user_title, login, password, private_key, folder_name, mapping, rotation)

        resource = {
            'type': mapping.record_type,
            'title': host or name,
            'host': host,
            'port': port,
            'folder_path': resources_path(folder_name),
            'users': [pam_user],
        }
        if mapping.database_type:
            resource['database_type'] = mapping.database_type
        if mapping.directory_type:
            resource['directory_type'] = mapping.directory_type
        if mapping.operating_system:
            resource['operating_system'] = mapping.operating_system

        connection_mapping = mapping
        if mapping.record_type == 'pamDirectory':
            resource['host'] = host or domain or name
            resource['title'] = resource['host']
            if domain or host:
                resource['domain_name'] = domain or host
            resource['port'] = port or mapping.port or '636'
            resource['use_ssl'] = str(resource['port']) == '636'
            if mapping.directory_type == 'active_directory' and not mapping.protocol:
                # Directory secrets often launch via RDP against a DC/host; keep LDAP port on resource.
                connection_mapping = replace(mapping, protocol='rdp', port='3389')
        elif self._is_windows(mapping):
            session_port = secret_port or mapping.connection_port or '3389'
            resource['port'] = '5986'
            resource['ssl_verification'] = True
            if mapping.operating_system:
                resource['operating_system'] = 'Windows' if mapping.operating_system.casefold() == 'windows' \
                    else mapping.operating_system
            if domain:
                resource['domain_name'] = domain
            connection_mapping = replace(mapping, port='', connection_port=session_port)
        elif domain:
            resource['domain_name'] = domain

        if admin_user is not None and all(user.get('title') != admin_user['title'] for user in resource['users']):
            resource['users'].append(admin_user)
        pam_settings = self.launcher.pam_settings(
            secret, settings, policy, connection_mapping,
            rotation.state is RotationState.ENABLED, launch_title, admin_title)
        if pam_settings:
            resource['pam_settings'] = pam_settings
        return MappedSecret(secret_id=secret_id, title=user_title, rotation=rotation,
                            mapping=mapping, resource=resource, references=references)

    def _pam_user(self, secret: dict, title: str, login: str, password: str, private_key: str,
                  folder_name: str, mapping: ChangerMapping, rotation: RotationPolicy) -> dict:
        user = {
            'type': 'pamUser',
            'title': title,
            'login': login,
            'password': password,
            'folder_path': users_path(folder_name),
        }
        if private_key:
            user['private_pem_key'] = private_key
        self._enrich_pam_user(user, secret, mapping)
        rotation_settings = RotationMapper.to_rotation_settings(rotation, mapping)
        if rotation_settings:
            user['rotation_settings'] = rotation_settings
        return user

    def _enrich_pam_user(self, user: dict, secret: dict, mapping: Optional[ChangerMapping] = None) -> None:
        """Add CyberArk-parity fields: managed, DN, connect_database."""
        password = str(user.get('password') or '')
        private_key = str(user.get('private_pem_key') or '')
        if password or private_key:
            user['managed'] = True
        dn = self.item_value(secret, DISTINGUISHED_NAME_SLUGS)
        if dn:
            user['distinguished_name'] = dn
        if mapping and mapping.record_type == 'pamDatabase':
            database = self.item_value(secret, DATABASE_SLUGS)
            if database:
                user['connect_database'] = database

    def _admin_user(self, secret_id: int, folder_name: str):
        """Fetch the privileged secret and return ``(title, pamUser)`` for this resource.

        ``pamUser`` is ``None`` when the secret cannot be read. The title still
        names that secret so ``administrative_credentials`` stays stable.
        """
        secret = self._read_entity_or_record_failure(
            self.client.secret, secret_id)
        if not isinstance(secret, dict):
            self.findings.add('Administrative credentials', str(secret_id), 'Could not be read')
            return self.title_for(secret_id, f'Secret {secret_id}'), None
        title = self.title_for(secret_id, str(secret.get('name') or secret_id))
        login = self.item_value(secret, LOGIN_SLUGS)
        password = self.item_value(secret, PASSWORD_SLUGS)
        domain, login = self.normalize_domain_login(self.item_value(secret, DOMAIN_SLUGS), login)
        user = {
            'type': 'pamUser',
            'title': title,
            'login': login,
            'password': password,
            'folder_path': users_path(folder_name),
        }
        private_key = self.item_value(secret, PRIVATE_KEY_SLUGS)
        if private_key:
            user['private_pem_key'] = private_key
        self._enrich_pam_user(user, secret)
        return title, user

    def map_reference(self, secret: dict) -> dict:
        """Top-level ``pamUser`` for a privileged or connect-as secret (no rotation, no ``folder_path``)."""
        secret_id = _positive(secret.get('id')) or 0
        name = str(secret.get('name') or secret_id)
        login = self.item_value(secret, LOGIN_SLUGS)
        password = self.item_value(secret, PASSWORD_SLUGS)
        domain, login = self.normalize_domain_login(self.item_value(secret, DOMAIN_SLUGS), login)
        record = {
            'type': 'pamUser',
            'title': self.title_for(secret_id, name),
            'login': login,
            'password': password,
        }
        private_key = self.item_value(secret, PRIVATE_KEY_SLUGS)
        if private_key:
            record['private_pem_key'] = private_key
        self._enrich_pam_user(record, secret)
        return record

    def _mapping(self, rotation: RotationPolicy) -> Optional[ChangerMapping]:
        detail = None
        if rotation.changer_id:
            detail = self._read_entity_or_record_failure(
                self.client.password_type, rotation.changer_id)
        name = rotation.changer_name
        if isinstance(detail, dict) and not name:
            name = str(detail.get('name') or detail.get('passwordTypeName') or '')
        return self.crosswalk.resolve(name, detail if isinstance(detail, dict) else None)

    def _secret_name(self, secret_id: int) -> str:
        secret = self._read_entity_or_record_failure(
            self.client.secret, secret_id)
        if isinstance(secret, dict) and secret.get('name'):
            return str(secret['name'])
        return f'Secret {secret_id}'

    def _read_entity_or_record_failure(self, method, entity_id: int):
        """Record a finding when the read raises. Skip ids below 1."""
        if entity_id <= 0:
            return None
        try:
            return method(entity_id)
        except Exception as exc:
            self.findings.add(
                'Secret Server read', f'{method.__name__} {entity_id}',
                f'Could not be read: {exc}')
            return None

    def title_for(self, secret_id: int, name: str) -> str:
        """Stable, unique record title; repeated names get `` #<secret id>``."""
        title = self._titles.get(secret_id)
        if title is None:
            title = name if name.casefold(
            ) not in self._used_titles else f'{name} #{secret_id}'
            self._titles[secret_id] = title
            self._used_titles.add(title.casefold())
        return title

    @staticmethod
    def item_value(secret: dict, slugs: tuple) -> str:
        for item in secret.get('items') or []:
            if item.get('slug') in slugs and item.get('itemValue'):
                return str(item['itemValue'])
        return ''

    @staticmethod
    def normalize_domain_login(domain: str, login: str) -> Tuple[str, str]:
        """Split ``DOMAIN\\user`` packed into Domain/Username fields."""
        domain = (domain or '').strip()
        login = (login or '').strip()
        if '\\' in domain:
            left, right = domain.split('\\', 1)
            left, right = left.strip(), right.strip()
            if left and right:
                if not login or login.casefold() in (domain.casefold(), right.casefold(),
                                                     f'{left}\\{right}'.casefold()):
                    login = right
                domain = left
        if '\\' in login:
            left, right = login.split('\\', 1)
            left, right = left.strip(), right.strip()
            if left and right:
                if not domain:
                    domain = left
                login = right
        return domain, login

    @staticmethod
    def qualify_login(login: str, domain: str, mapping: ChangerMapping) -> str:
        """Domain-qualify bare usernames for directory and Windows machines."""
        login = (login or '').strip()
        domain = (domain or '').strip()
        if not login or not domain or '@' in login or '\\' in login:
            return login
        if mapping.record_type == 'pamDirectory':
            return f'{login}@{domain}'
        if SecretMapper._is_windows(mapping):
            if '.' in domain:
                return f'{login}@{domain}'
            return f'{domain}\\{login}'
        return login

    @staticmethod
    def _is_windows(mapping: ChangerMapping) -> bool:
        if (mapping.operating_system or '').casefold() == 'windows':
            return True
        return (mapping.protocol or '').casefold() == 'rdp'

    def merge_resources(self, resources: List[dict]) -> List[dict]:
        """Combine resources sharing (type, host, port, folder_path).

        Merges resources with identical key into one resource with combined
        users. After merge, ``pam_settings.options.rotation`` is recomputed from
        the combined users so a later rotation-enabled account is not dropped.
        Conflicting administrative credentials keep the first and add a Finding.

        Args:
            resources: List of resource dicts to merge.

        Returns:
            List of merged resources.
        """
        merged: Dict[tuple, dict] = {}
        for res in resources:
            key = (
                res.get('type'),
                (res.get('host') or '').casefold(),
                str(res.get('port') or ''),
                res.get('folder_path')
            )
            if key[1] and key in merged:
                existing = merged[key]
                self._note_admin_credential_conflict(existing, res)
                existing.setdefault('users', []).extend(res.get('users') or [])
            else:
                merged[key if key[1] else (id(res),)] = res
        for res in merged.values():
            options = (res.get('pam_settings') or {}).get('options')
            if options is not None:
                enabled = any(
                    (user.get('rotation_settings') or {}).get('enabled') == 'on'
                    for user in res.get('users') or [])
                options['rotation'] = 'on' if enabled else 'off'
        return list(merged.values())

    def _note_admin_credential_conflict(
        self, kept: dict, discarded: dict) -> None:
        """Log when merging resources discards conflicting admin credentials."""
        kept_conn = (kept.get('pam_settings') or {}).get('connection') or {}
        new_conn = (discarded.get('pam_settings') or {}).get('connection') or {}
        kept_admin = kept_conn.get('administrative_credentials')
        new_admin = new_conn.get('administrative_credentials')
        if kept_admin and new_admin and kept_admin != new_admin:
            title = str(kept.get('title') or kept.get('host') or '')
            self.findings.add(
                'Administrative credentials',
                title,
                f'Kept "{kept_admin}"; discarded "{new_admin}" '
                'when merging resources')


def _dict(value) -> Optional[dict]:
    return value if isinstance(value, dict) else None
