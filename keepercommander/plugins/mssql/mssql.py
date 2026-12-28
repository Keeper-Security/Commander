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
import re
import ssl
import tempfile

import pymssql

"""Commander Plugin for Microsoft SQL Server
   Dependencies:
       pip3 install pymssql>=2.2.8

   Optional record fields:
       cmdr:tls_verify   required (default) | none. The connection is always encrypted.
                         "required" verifies the server certificate and hostname.
                         "none" skips verification, e.g. for self-signed or private-CA certificates.
"""

_LOGIN_NAME_PATTERN = re.compile(r'^[a-zA-Z_@#.][a-zA-Z0-9_@#.$\\-]*$')

def _quoted_login_name(login):
    if not login or not _LOGIN_NAME_PATTERN.match(login):
        return None
    return f'[{login.replace("]", "]]")}]'


def _get_ca_file():
    ca_file = ssl.get_default_verify_paths().cafile
    if ca_file and os.path.isfile(ca_file):
        return ca_file
    try:
        import certifi
        return certifi.where()
    except ImportError:
        return None


class Rotator:
    def __init__(self, login, password, host=None, port=1433, db=None, tls_verify=None, **kwargs):
        self.host = host
        self.port = port
        self.login = login
        self.password = password
        self.db = db
        self.tls_verify = (tls_verify or 'required').strip().lower()

    def rotate_start_msg(self):
        """Display msg before starting rotation"""
        host_msg = 'on default host' if self.host is None else f'on host "{self.host}"'
        db_msg = '...' if self.db is None else f' to connect to db "{self.db}"...'
        logging.info(
            f'Rotating with Microsoft SQL plugin {host_msg} and port "{self.port}" using login "{self.login}"{db_msg}'
        )

    def revert(self, record, new_password):
        """Revert rotation of a Microsoft SQL password"""
        self.rotate(record, new_password, revert=True)

    def rotate(self, record, new_password, revert=False):
        """Rotate a Microsoft SQL password"""
        if revert:
            old_password = new_password
            new_password = self.password
        else:
            old_password = self.password

        user = self.login
        quoted_user = _quoted_login_name(user)
        if not quoted_user:
            logging.error('Invalid SQL Server login name for rotation: %s', user)
            return False

        kwargs = {'user': user, 'password': old_password, 'encryption': 'require'}
        if self.host:
            kwargs['server'] = self.host
        if self.db:
            kwargs['database'] = self.db

        connection = ''
        result = False
        conf_file = None
        original_conf = os.environ.get('FREETDSCONF')
        try:
            if self.tls_verify != 'none':
                # FreeTDS verifies the server certificate only when "ca file" is configured
                ca_file = _get_ca_file()
                if not ca_file:
                    logging.error('Cannot find CA certificates to verify Microsoft SQL server certificate. '
                                  'Set record field "cmdr:tls_verify" to "none" to skip verification.')
                    return False
                fd, conf_file = tempfile.mkstemp(suffix='.conf', prefix='freetds-')
                with os.fdopen(fd, 'w') as f:
                    f.write(f'[global]\n\tca file = {ca_file}\n\tcheck certificate hostname = yes\n')
                os.environ['FREETDSCONF'] = conf_file
            connection = pymssql.connect(**kwargs)
            with connection.cursor() as cursor:
                host = 'default host' if self.host is None else f'"{self.host}"'
                logging.debug(f'Connected to {host}')
                sql = f"ALTER LOGIN {quoted_user} WITH PASSWORD = %s"
                cursor.execute(sql, (new_password,))
            # connection is not autocommit by default. So you must commit to save your changes.
            connection.commit()
            result = True
        except Exception as e:
            logging.error(f'Error during connection to Microsoft SQL server: {e}')
        finally:
            if connection:
                connection.close()
            if conf_file:
                if original_conf is None:
                    os.environ.pop('FREETDSCONF', None)
                else:
                    os.environ['FREETDSCONF'] = original_conf
                os.remove(conf_file)
        return result
