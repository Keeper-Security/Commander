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
"""``OfflineVaultKey`` table: how an offline vault is unlocked on this device.

One row per user and unlock method ('biometric' or 'password'). The row holds the passkey location (or the sealed
device secret on Windows, or the password-wrapped data key) and the encrypted key payload. It is not scoped by
account UID because the UID is only known after the payload has been decrypted; rows are found by e-mail.
A row with ``restricted`` set carries no key material: it records that the administrator disabled offline access.
"""

import sqlite3
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional

from . import sqlite, sqlite_dao
from .types import IUidLink

_FIELDS = ('version', 'platform', 'rp_id', 'credential_id', 'wrapped_key', 'params', 'data')


@dataclass
class OfflineVaultKey(IUidLink):
    user: str = ''
    method: str = ''
    version: int = 0
    restricted: bool = False
    platform: str = ''
    rp_id: str = ''
    credential_id: str = ''
    wrapped_key: str = ''
    params: str = ''
    data: str = ''

    def subject_uid(self):
        return self.user

    def object_uid(self):
        return self.method


class OfflineKeyStore:
    def __init__(self, get_connection):    # type: (Callable[[], sqlite3.Connection]) -> None
        schema = sqlite_dao.TableSchema.load_schema(OfflineVaultKey, ['user', 'method'],
                                                    indexes={'Method': ['method']})
        sqlite_dao.verify_database(get_connection(), (schema,))
        self._links = sqlite.SqliteLinkStorage(get_connection, schema)

    def get(self, user, method):    # type: (str, str) -> Optional[Dict[str, Any]]
        row = self._links.get_link(user, method)
        if row is None:
            return None
        doc = {'user': row.user, 'method': row.method}    # type: Dict[str, Any]
        if row.restricted:
            doc['restricted'] = True
        for field in _FIELDS:
            value = getattr(row, field)
            if value or field == 'version':
                doc[field] = value
        return doc

    def put(self, user, method, doc):    # type: (str, str, Dict[str, Any]) -> None
        row = OfflineVaultKey(user=user, method=method, restricted=bool(doc.get('restricted')))
        for field in _FIELDS:
            if field in doc:
                setattr(row, field, doc[field])
        self._links.put_links([row])

    def delete(self, user, method):    # type: (str, str) -> None
        self._links.delete_links([(user, method)])
