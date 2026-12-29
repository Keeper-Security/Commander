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

import pymysql
import logging
import ssl

"""Commander Plugin for MySQL Database Server
   Dependencies:
       pip3 install pymysql

   Optional record fields:
       cmdr:tls_verify   required (default) | none | disabled.
                         "required" requires TLS and verifies the server certificate and hostname.
                         "none" requires TLS but skips verification, e.g. for self-signed or
                         private-CA certificates.
                         "disabled" does not require TLS: the new password may be sent in plaintext.
                         With "required" or "none", the password is not rotated if the server
                         does not use TLS.
"""


class Rotator:
    def __init__(self, host, login, password, port=3306, user_host='%', tls_verify=None, **kwargs):
        self.host = host
        self.login = login
        self.password = password
        self.port = port
        self.user_host = user_host
        self.tls_verify = (tls_verify or 'required').strip().lower()

    def rotate_start_msg(self):
        """Display msg before starting rotation"""
        logging.info(
            f'Rotating with MySQL plugin on host "{self.host}" and port "{self.port}"'
            f' for user "{self.login}"@"{self.user_host}"...'
        )

    def revert(self, record, new_password):
        """Revert rotation of a MySQL password"""
        self.rotate(record, new_password, revert=True)

    def rotate(self, record, new_password, revert=False):
        """Rotate a MySQL password"""
        if revert:
            old_password = new_password
            new_password = self.password
        else:
            old_password = self.password

        connect_kwargs = dict(host=self.host, port=self.port, user=self.login, password=old_password)
        tls_required = self.tls_verify != 'disabled'
        if tls_required:
            ctx = ssl.create_default_context()
            if self.tls_verify == 'none':
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            connect_kwargs['ssl'] = ctx

        try:
            connection = pymysql.connect(**connect_kwargs)
            # Older PyMySQL falls back to plaintext when the server does not advertise TLS
            if tls_required and not getattr(connection, '_secure', False):
                connection.close()
                logging.error('MySQL Plugin Error: the server did not negotiate TLS; the password was not rotated. '
                              'Set cmdr:tls_verify to "disabled" to allow a plaintext connection.')
                return False
            with connection.cursor() as cursor:
                is_old_version = True
                affected = cursor.execute('select @@version')
                if affected == 1:
                    rs = cursor.fetchone()
                    version = rs[0]     # type: str
                    version, _, _ = version.partition('-')
                    vc = version.split('.')
                    vn = 0
                    if len(vc) == 3:
                        try:
                            for n in vc:
                                vn *= 1000
                                vn += int(n)
                            is_old_version = vn < 5007006
                        except ValueError:
                            pass
                escape_login = pymysql.converters.escape_string(self.login)
                escape_user_host = pymysql.converters.escape_string(self.user_host)
                escape_new_password = pymysql.converters.escape_string(new_password)
                if is_old_version:
                    sql = f"set password for '{escape_login}'@'{escape_user_host}' = password('{escape_new_password}')"
                else:
                    sql = f"alter user '{escape_login}'@'{escape_user_host}' identified by '{escape_new_password}'"
                cursor.execute(sql)
                return True
        except pymysql.err.OperationalError as e:
            logging.error("MySQL Plugin Error: Unable to establish connection: %s", e)
        except pymysql.err.ProgrammingError as e:
            logging.error("MySQL Plugin Syntax Error: %s", e)
        except Exception as e:
            logging.error("MySQL password rotation error: %s", e)

        return False
