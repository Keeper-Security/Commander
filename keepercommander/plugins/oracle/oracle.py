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
import ssl

import oracledb

"""Commander Plugin for Oracle Database Server
   Dependencies:
       pip3 install oracledb

   The connection always uses TLS (protocol "tcps"). A custom "dsn" must not specify protocol "tcp".

   Optional record fields:
       cmdr:tls_verify   required (default) | none.
                         "required" verifies the server certificate and hostname (DN).
                         "none" skips verification, e.g. for self-signed or private-CA certificates.
"""


ORACLE_MAX_PASSWORD_LENGTH = 30


class Rotator:
    def __init__(self, login, password, host='localhost', port=None, db='', dsn=None, tls_verify=None, **kwargs):
        self.host = host
        self.port = port
        self.login = login
        self.password = password
        self.db = db
        self.dsn = dsn
        self.tls_verify = (tls_verify or 'required').strip().lower()

    def rotate_start_msg(self):
        """Display msg before starting rotation"""
        port_msg = f' and on port "{self.port}"' if self.port else ''
        if self.dsn:
            host_msg = f'on dsn "{self.dsn}"'
            db_msg = ''
        else:
            host_msg = f'on host "{self.host}"'
            db_msg = f' to connect to db "{self.db}"' if self.db else ''
        logging.info(
            f'Rotating with Oracle plugin {host_msg}{port_msg} using login "{self.login}"{db_msg}...'
        )

    @staticmethod
    def adjust(new_password):
        # Oracle password has a maximum length
        return new_password[:ORACLE_MAX_PASSWORD_LENGTH]

    def revert(self, record, new_password):
        """Revert rotation of an Oracle database password"""
        self.rotate(record, new_password, revert=True)

    def rotate(self, record, new_password, revert=False):
        """Rotate an Oracle database password"""
        if revert:
            old_password = new_password
            new_password = self.password
        else:
            old_password = self.password

        user = self.login
        dsn = self.dsn if self.dsn else f'{self.host}/{self.db}'
        kwargs = {'user': user, 'password': old_password, 'protocol': 'tcps'}
        if self.tls_verify == 'none':
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            kwargs['ssl_context'] = ctx
            kwargs['ssl_server_dn_match'] = False

        connection = ''
        result = False
        try:
            if self.port:
                kwargs['port'] = int(self.port)
            params = oracledb.ConnectParams(**kwargs)
            # values in the connect string override keyword parameters
            params.parse_connect_string(dsn)
            protocols = params.protocol
            if isinstance(protocols, str):
                protocols = [protocols]
            if any((x or '').lower() != 'tcps' for x in protocols):
                logging.error('Oracle connection "%s" is not encrypted. Use protocol "tcps" in dsn.', dsn)
                return False
            connection = oracledb.connect(params=params)
            with connection.cursor() as cursor:
                logging.debug(f'Connected to {dsn}')
                quoted_user = '"' + user.replace('"', '""') + '"'
                escaped_password = new_password.replace('"', '""')
                sql = f'ALTER USER {quoted_user} IDENTIFIED BY "{escaped_password}" ACCOUNT UNLOCK'
                cursor.execute(sql)
            result = True
        except Exception as e:
            logging.error(f'Error during connection to Oracle server: {e}')
        finally:
            if connection:
                connection.close()
        return result
