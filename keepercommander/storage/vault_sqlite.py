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
"""SQLite storage for the offline vault.

Table names, columns, primary keys and indexes mirror keepersdk
(keepersdk/vault/sqlite_storage.py and sqlite_nsf_storage.py) so that both
tools describe the same on-disk structure regardless of how the user
authenticated. Every row is scoped by an ``owner_uid`` BLOB column holding the
raw bytes of the account UID, which lets several users share one database file.
"""

import sqlite3
from typing import Callable, Tuple

from . import sqlite, sqlite_dao, vault_types as vt, nsf_types as nsf
from .. import utils

OWNER_COLUMN = 'owner_uid'


def _entity(cls, pk):
    return sqlite_dao.TableSchema.load_schema(cls, pk, owner_column=OWNER_COLUMN, owner_type=bytes)


def _link(cls, pk, index_name, index_column):
    return sqlite_dao.TableSchema.load_schema(
        cls, pk, indexes={index_name: [index_column]}, owner_column=OWNER_COLUMN, owner_type=bytes)


def vault_table_schemas() -> Tuple[sqlite_dao.TableSchema, ...]:
    """Classic (non-NSF) vault tables."""
    return (
        _entity(vt.UserSettings, []),
        _entity(vt.StorageTeam, 'team_uid'),
        _entity(vt.StorageRecord, 'record_uid'),
        _entity(vt.StorageSharedFolder, 'shared_folder_uid'),
        _entity(vt.StorageNonSharedData, 'record_uid'),
        _link(vt.StorageRecordKey, ['record_uid', 'encrypter_uid'], 'EncrypterUID', 'encrypter_uid'),
        _link(vt.StorageSharedFolderKey, ['shared_folder_uid', 'encrypter_uid'], 'EncrypterUID', 'encrypter_uid'),
        _link(vt.StorageSharedFolderPermission, ['shared_folder_uid', 'user_uid'], 'UserUID', 'user_uid'),
        _link(vt.StorageUserEmail, ['account_uid', 'email'], 'Email', 'email'),
        _entity(vt.StorageFolder, 'folder_uid'),
        _link(vt.StorageFolderRecord, ['folder_uid', 'record_uid'], 'RecordUID', 'record_uid'),
        _entity(vt.BreachWatchRecord, 'record_uid'),
        _entity(vt.BreachWatchSecurityData, 'record_uid'),
        _entity(vt.StorageRecordType, 'id'),
        _entity(vt.StorageNotification, 'notification_uid'),
    )


def nsf_table_schemas() -> Tuple[sqlite_dao.TableSchema, ...]:
    """Nested shared folder (NSF) tables."""
    return (
        _entity(nsf.NSFSettings, []),
        _entity(nsf.NSFFolder, 'folder_uid'),
        _link(nsf.NSFFolderKey, ['folder_uid', 'parent_uid'], 'ParentUid', 'parent_uid'),
        _entity(nsf.NSFRecord, 'record_uid'),
        _link(nsf.NSFRecordKey, ['record_uid', 'folder_uid'], 'FolderUid', 'folder_uid'),
        _link(nsf.NSFFolderAccess, ['folder_uid', 'access_type_uid'], 'AccessTypeUid', 'access_type_uid'),
        _link(nsf.NSFRecordAccess, ['record_uid', 'access_type_uid'], 'AccessTypeUid', 'access_type_uid'),
        _link(nsf.NSFRecordLink, ['parent_record_uid', 'child_record_uid'], 'ChildRecordUid', 'child_record_uid'),
        _link(nsf.NSFFolderRecord, ['folder_uid', 'record_uid'], 'RecordUid', 'record_uid'),
        _entity(nsf.NSFFolderSharingState, 'folder_uid'),
        _entity(nsf.NSFRecordSharingState, 'record_uid'),
        _entity(nsf.NSFNonSharedData, 'record_uid'),
        _entity(nsf.NSFBreachWatchRecord, 'record_uid'),
        _entity(nsf.NSFSecurityScoreData, 'record_uid'),
        _entity(nsf.NSFBreachWatchSecurityData, 'record_uid'),
        _link(nsf.NSFListChunk, ['chunk_group', 'chunk_key'], 'ChunkKey', 'chunk_key'),
    )


def all_table_schemas() -> Tuple[sqlite_dao.TableSchema, ...]:
    return vault_table_schemas() + nsf_table_schemas()


class SqliteVaultStorage:
    """Offline vault storage backed by SQLite, scoped to one account.

    :param get_connection: callable returning a sqlite3 connection (e.g. ``params.get_connection``)
    :param vault_owner: raw account UID bytes (``utils.base64_url_decode(params.account_uid_bytes...)``)
    """

    def __init__(self, get_connection: Callable[[], sqlite3.Connection], vault_owner: bytes) -> None:
        if not isinstance(vault_owner, bytes) or not vault_owner:
            raise ValueError('SqliteVaultStorage: "vault_owner" must be non-empty bytes')
        self.get_connection = get_connection
        self.vault_owner = vault_owner
        self.personal_scope_uid = utils.base64_url_encode(vault_owner)

        schemas = {s.class_type: s for s in all_table_schemas()}
        sqlite_dao.verify_database(self.get_connection(), tuple(schemas.values()))

        def entity(cls):
            return sqlite.SqliteEntityStorage(self.get_connection, schemas[cls], owner=vault_owner)

        def link(cls):
            return sqlite.SqliteLinkStorage(self.get_connection, schemas[cls], owner=vault_owner)

        def record(cls):
            return sqlite.SqliteRecordStorage(self.get_connection, schemas[cls], owner=vault_owner)

        self.user_settings = record(vt.UserSettings)
        self.records = entity(vt.StorageRecord)
        self.record_types = entity(vt.StorageRecordType)
        self.shared_folders = entity(vt.StorageSharedFolder)
        self.teams = entity(vt.StorageTeam)
        self.non_shared_data = entity(vt.StorageNonSharedData)
        self.folders = entity(vt.StorageFolder)
        self.breach_watch_records = entity(vt.BreachWatchRecord)
        self.breach_watch_security_data = entity(vt.BreachWatchSecurityData)
        self.notifications = entity(vt.StorageNotification)
        self.record_keys = link(vt.StorageRecordKey)
        self.shared_folder_keys = link(vt.StorageSharedFolderKey)
        self.shared_folder_permissions = link(vt.StorageSharedFolderPermission)
        self.user_emails = link(vt.StorageUserEmail)
        self.folder_records = link(vt.StorageFolderRecord)

        self.nsf = SqliteNSFStorage(self.get_connection, vault_owner, schemas)

    def clear_classic(self) -> None:
        """Delete the classic vault rows of this account. User settings and nested share folders are kept."""
        for store in (self.records, self.record_types, self.shared_folders, self.teams,
                      self.non_shared_data, self.record_keys, self.shared_folder_keys,
                      self.shared_folder_permissions, self.folders, self.folder_records,
                      self.breach_watch_records, self.breach_watch_security_data, self.user_emails,
                      self.notifications):
            store.delete_all()

    def clear(self) -> None:
        self.user_settings.delete_all()
        self.clear_classic()
        self.nsf.clear_all()

    def close(self) -> None:
        pass


class SqliteNSFStorage:
    def __init__(self, get_connection: Callable[[], sqlite3.Connection], vault_owner: bytes,
                 schemas=None) -> None:
        self.get_connection = get_connection
        self.vault_owner = vault_owner
        if schemas is None:
            nsf_schemas = nsf_table_schemas()
            sqlite_dao.verify_database(self.get_connection(), nsf_schemas)
            schemas = {s.class_type: s for s in nsf_schemas}

        def entity(cls):
            return sqlite.SqliteEntityStorage(self.get_connection, schemas[cls], owner=vault_owner)

        def link(cls):
            return sqlite.SqliteLinkStorage(self.get_connection, schemas[cls], owner=vault_owner)

        self.settings = sqlite.SqliteRecordStorage(self.get_connection, schemas[nsf.NSFSettings], owner=vault_owner)
        self.folders = entity(nsf.NSFFolder)
        self.records = entity(nsf.NSFRecord)
        self.folder_sharing_states = entity(nsf.NSFFolderSharingState)
        self.record_sharing_states = entity(nsf.NSFRecordSharingState)
        self.non_shared_data = entity(nsf.NSFNonSharedData)
        self.breach_watch_records = entity(nsf.NSFBreachWatchRecord)
        self.security_score_data = entity(nsf.NSFSecurityScoreData)
        self.breach_watch_security_data = entity(nsf.NSFBreachWatchSecurityData)
        self.folder_keys = link(nsf.NSFFolderKey)
        self.record_keys = link(nsf.NSFRecordKey)
        self.folder_accesses = link(nsf.NSFFolderAccess)
        self.record_accesses = link(nsf.NSFRecordAccess)
        self.record_links = link(nsf.NSFRecordLink)
        self.folder_records = link(nsf.NSFFolderRecord)
        self.list_chunks = link(nsf.NSFListChunk)

    def clear_all(self) -> None:
        for store in (self.settings, self.folders, self.folder_keys, self.records, self.record_keys,
                      self.folder_accesses, self.record_accesses, self.record_links, self.folder_records,
                      self.folder_sharing_states, self.record_sharing_states, self.non_shared_data,
                      self.breach_watch_records, self.security_score_data, self.breach_watch_security_data,
                      self.list_chunks):
            store.delete_all()
