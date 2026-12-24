# -*- coding: utf-8 -*-
#  _  __  
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|            
#
# Keeper Commander 
# Copyright 2022 Keeper Security Inc.
# Contact: ops@keepersecurity.com
#

import logging
import os
import ssl

import psycopg2
import psycopg2.sql

"""Commander Plugin for Postgres Database Server
   Dependencies:
       pip3 install psycopg2-binary

   Optional record fields:
       cmdr:tls_verify   required (default) | none. The connection is always encrypted.
                         "required" verifies the server certificate and hostname (sslmode=verify-full).
                         "none" skips verification, e.g. for self-signed certificates (sslmode=require).
                         Private CA certificates can be provided with PGSSLROOTCERT or ~/.postgresql/root.crt
"""


def _get_ca_file():
    """Returns CA file if libpq has no root certificate configured"""
    if os.environ.get('PGSSLROOTCERT'):
        return None
    if os.name == 'nt':
        root_cert = os.path.join(os.environ.get('APPDATA') or '', 'postgresql', 'root.crt')
    else:
        root_cert = os.path.expanduser(os.path.join('~', '.postgresql', 'root.crt'))
    if os.path.isfile(root_cert):
        return None
    ca_file = ssl.get_default_verify_paths().cafile
    if ca_file and os.path.isfile(ca_file):
        return ca_file
    try:
        import certifi
        return certifi.where()
    except ImportError:
        return None


class Rotator:
    def __init__(self, host, login, password, port=5432, db='postgres', tls_verify=None, **kwargs):
        self.host = host
        self.login = login
        self.password = password
        self.port = port
        self.db = db
        self.tls_verify = (tls_verify or 'required').strip().lower()

    def rotate_start_msg(self):
        """Display msg before starting rotation"""
        logging.info(
            f'Rotating with PostgreSQL plugin on host "{self.host}" and port "{self.port}" using login "{self.login}"'
            f' to connect to db "{self.db}"...'
        )

    def revert(self, record, new_password):
        """Revert rotation of a PostgreSQL password"""
        self.rotate(record, new_password, revert=True)

    def rotate(self, record, new_password, revert=False):
        """Rotate a PostgreSQL password"""
        if revert:
            old_password = new_password
            new_password = self.password
        else:
            old_password = self.password

        connect_kwargs = dict(host=self.host, port=self.port, user=self.login, password=old_password,
                              database=self.db)
        if self.tls_verify == 'none':
            connect_kwargs['sslmode'] = 'require'
        else:
            connect_kwargs['sslmode'] = 'verify-full'
            ca_file = _get_ca_file()
            if ca_file:
                connect_kwargs['sslrootcert'] = ca_file

        try:
            with psycopg2.connect(**connect_kwargs) as connection:
                logging.debug(f'Connected to {self.host}')
                with connection.cursor() as cursor:
                    sql = psycopg2.sql.SQL('ALTER USER {} WITH PASSWORD %s').format(
                        psycopg2.sql.Identifier(self.login)
                    )
                    cursor.execute(sql, (new_password,))
                    return True
        except Exception as e:
            if revert:
                logging.error('Error reverting password rotation of Postgres server: %s', e)
            else:
                logging.error('Error rotating password of Postgres server: %s', e)

        return False
