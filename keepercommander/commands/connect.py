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

import argparse
import io
import json
import logging
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from typing import Optional, Callable, List, Iterable, Tuple, Union

from .base import Command, RecordMixin, dump_report_data, field_to_title, report_output_parser, user_choice
from .connect_prompts import confirm_argv, confirm_env, confirm_ssh_key
from .record import find_record, RecordListCommand
from .ssh_agent import add_ssh_key, try_extract_private_key, SshAgentCommand
from ..attachment import prepare_attachment_download
from ..error import CommandError
from ..params import KeeperParams
from ..subfolder import find_folders, get_folder_path, try_resolve_path
from ..vault import TypedRecord, KeeperRecord, PasswordRecord

ssh_parser = argparse.ArgumentParser(prog='ssh', description='Establishes connection to external server using SSH.',
                                     parents=[report_output_parser])
ssh_parser.add_argument('-d', '--destination', action='store', metavar='LOGIN@HOST[:PORT]',
                        help='SSH endpoint')
ssh_parser.add_argument('-u', '--user', dest='user', action='store', metavar='USER',
                        help='SSH user name (PAM machine records connecting via an active PAM tunnel)')
ssh_parser.add_argument('--direct', dest='direct', action='store_true',
                        help='PAM machine records: connect using the login/host stored on the record, '
                             'ignoring any active PAM tunnel')
ssh_parser.add_argument('record', nargs='?', type=str, action='store',
                        help='record path, UID or hostname. Record types: "SSH Key", "Server", "PAM Machine"')
ssh_parser.add_argument('command', nargs='*', type=str, action='store',
                        help='Remote command')

mysql_parser = argparse.ArgumentParser(prog='mysql', description='Establishes connection to MySQL server.',
                                       parents=[report_output_parser])
mysql_parser.add_argument('record', nargs='?', type=str, action='store',
                          help='record path or UID. Record types: "Database"')
mysql_parser.add_argument('--tls-verify', dest='tls_verify', action='store', choices=['none', 'required'],
                          help='TLS certificate verification. Overrides the record "tls_verify" field. '
                               '"required" passes --ssl-mode=VERIFY_IDENTITY. Default: mysql client default')
mysql_parser.add_argument('query', nargs='*', type=str, action='store',
                          help='SQL query')

postgres_parser = argparse.ArgumentParser(prog='postgresql', description='Establishes connection to Postgres/Redshift servers.',
                                          parents=[report_output_parser])
postgres_parser.add_argument('record', nargs='?', type=str, action='store',
                             help='record path or UID. Record types: "Database"')
postgres_parser.add_argument('--tls-verify', dest='tls_verify', action='store', choices=['none', 'required'],
                             help='TLS certificate verification. Overrides the record "tls_verify" field. '
                                  '"required" sets PGSSLMODE=verify-full. Default: libpq default')
postgres_parser.add_argument('database', nargs='?', type=str, action='store',
                             help='Postgres database name.')

rdp_parser = argparse.ArgumentParser(prog='rdp',
                                     description='Establishes RDP connection to remote Windows servers.')
rdp_parser.add_argument('record', nargs='?', type=str, action='store',
                        help='record path or UID. Record types: "Server"')


connect_parser = argparse.ArgumentParser(prog='connect', description='Establishes connection to external server.',
                                         parents=[report_output_parser])
connect_parser.add_argument('--syntax-help', dest='syntax_help', action='store_true',
                            help='display help on command format and template parameters')
connect_parser.add_argument('-s', '--sort', dest='sort_by', action='store', choices=['endpoint', 'title', 'folder'],
                            help='sort output')
connect_parser.add_argument('-n', '--new', dest='new_data', action='store_true', help='request per-user data')
connect_parser.add_argument('-f', '--filter', dest='filter_by', action='store', help='filter output')
connect_parser.add_argument('endpoint', nargs='?', action='store', type=str,
                            help='endpoint name or full record path to endpoint')
connect_parser.add_argument('parameters', nargs='*', type=str, action='store',
                            help='Command parameters')

mysql = ''
postgresql = ''

endpoint_parameter_pattern = re.compile(r'\${(.+?)}')


def detect_clients():
    global mysql, postgresql
    if shutil.which('mysql'):
        mysql = 'mysql'
    if shutil.which('pgcli'):
        postgresql = 'pgcli'
    elif shutil.which('psql'):
        postgresql = 'psql'


detect_clients()


def connect_commands(commands):
    commands['ssh-agent'] = SshAgentCommand()
    commands['connect'] = ConnectCommand()
    commands['ssh'] = ConnectSshCommand()
    if mysql:
        commands['mysql'] = ConnectMysqlCommand()
    if postgresql:
        commands['postgresql'] = ConnectPostgresCommand()
    if sys.platform == 'win32':
        commands['rdp'] = ConnectRdpCommand()


def connect_command_info(aliases, command_info):
    command_info['ssh-agent'] = 'Manage SSH Agent'
    command_info[connect_parser.prog] = connect_parser.description
    command_info[ssh_parser.prog] = ssh_parser.description
    if mysql:
        command_info['mysql'] = mysql_parser.description
    if postgresql:
        command_info['postgresql'] = postgres_parser.description
        aliases['pg'] = 'postgresql'
    if sys.platform == 'win32':
        command_info['rdp'] = rdp_parser.description


class BaseConnectCommand(Command, RecordMixin):
    def __init__(self):
        super(BaseConnectCommand, self).__init__()
        self.command = ''
        self.run_at_the_end = []

    def support_extra_parameters(self):
        return True

    def execute_shell(self, record=None, stage='connect'):
        # type: (Optional[KeeperRecord], str) -> None
        try:
            argv = shlex.split(self.command)
            logging.debug('Executing "%s" with %d argument(s)', argv[0] if argv else '', max(len(argv) - 1, 0))
            if not confirm_argv(stage, argv, record):
                logging.info('Skipped %s (user declined).', stage)
                return
            subprocess.run(argv)
        finally:
            self.command = ''
            for cb in self.run_at_the_end:
                try:
                    cb()
                except Exception as e:
                    logging.debug(e)
            self.run_at_the_end.clear()

    @staticmethod
    def get_tls_verify(record, cli_value):    # type: (KeeperRecord, Optional[str]) -> Optional[str]
        """Returns 'none', 'required', or None when not configured (keep the client default)"""
        value = cli_value or BaseConnectCommand.get_custom_field(record, 'tls_verify')
        if not value:
            return None
        value = value.strip().lower()
        if value not in ('none', 'required'):
            logging.warning('Record "%s": unsupported tls_verify value "%s". Using "required".', record.title, value)
            value = 'required'
        return value

    def get_extra_options(self, params, record, application):
        # type: (KeeperParams, KeeperRecord, str) -> str
        record_options = BaseConnectCommand.get_custom_field(record, f'{application}:option')
        if record_options:
            temp_files = []
            record_options = BaseConnectCommand.get_command_string(params, record, record_options, temp_files)
            if temp_files:
                def remove_files():
                    for file in temp_files:
                        os.remove(file)
                self.run_at_the_end.append(remove_files)

        options = ''
        if record_options:
            options += f' {record_options}'
        if self.extra_parameters:
            options += f' {self.extra_parameters}'
        return options

    @staticmethod
    def get_parameter_value(params, record, parameter, temp_files, **kwargs):
        # type: (KeeperParams, KeeperRecord, str, list, ...) -> Optional[str]
        if parameter.startswith('file:') or parameter.startswith('body:'):
            file_name = parameter[5:]
            attachments = list(prepare_attachment_download(params, record.record_uid, file_name))
            if len(attachments) == 0:
                logging.warning('Attachment file \"%s\" not found', file_name)
                return None
            if len(attachments) > 1:
                logging.warning('More than one attachment file \"%s\" found', file_name)
                return None

            if parameter.startswith('file:'):
                prefix = (kwargs.get('endpoint') or file_name) + '.'
                with tempfile.NamedTemporaryFile(delete=False, prefix=prefix) as tf:
                    attachments[0].download_to_stream(params, tf)
                    temp_files.append(tf.name)
                    return tf.name
            else:
                with io.BytesIO() as mem:
                    attachments[0].download_to_stream(params, mem)
                    return mem.getvalue().decode('utf-8')
        else:
            return BaseConnectCommand.get_record_field(record, parameter)

    @staticmethod
    def get_command_string(params, record, template, temp_files, **kwargs):
        # type: (KeeperParams, KeeperRecord, str, list, ...) -> str or None
        # Single-pass substitution: re.sub never re-scans replacement text, so
        # a field value containing ${…} cannot trigger a second expansion round.
        def _replace(m):
            pv = BaseConnectCommand.get_parameter_value(params, record, m.group(1), temp_files, **kwargs)
            return pv or ''
        return endpoint_parameter_pattern.sub(_replace, template)


class ConnectSshCommand(BaseConnectCommand):
    def get_parser(self):
        return ssh_parser

    @staticmethod
    def extract_hostname_from_host_field(host_field):
        # type: (Union[dict, str]) -> str
        hostname = ''
        if isinstance(host_field, dict):
            hostname = host_field.get('hostName', '')
        elif isinstance(host_field, str):
            hostname, _, _ = host_field.partition(':')
        
        return hostname.strip() if hostname else ''

    @staticmethod
    def find_records_by_hostname_from_json(json_records, hostname):
        # type: (list, str) -> List[dict]
        if not json_records or not hostname:
            return []
        
        hostname_lower = hostname.strip().lower()
        if not hostname_lower:
            return []
            
        matching_records = []
        
        for rec in json_records:
            if not isinstance(rec, dict):
                continue
                
            host_field = rec.get('host')
            if host_field:
                extracted_hostname = ConnectSshCommand.extract_hostname_from_host_field(host_field)
                if extracted_hostname.lower() == hostname_lower:
                    matching_records.append(rec)
        
        return matching_records

    def execute(self, params, **kwargs):
        ssh_record_types = ['serverCredentials', 'sshKeys', 'pamMachine', 'pamUser']
        record_name = kwargs['record'] if 'record' in kwargs else None
        if not record_name:
            ls = RecordListCommand()
            return ls.execute(params, record_type=ssh_record_types, verbose=True, **kwargs)

        record = None     # type: Optional[KeeperRecord]
        if record_name in params.record_cache:
            record = KeeperRecord.load(params, record_name)
        else:
            rs = try_resolve_path(params, record_name)
            if rs is not None:
                folder, record_name = rs
                if folder is not None and record_name is not None:
                    folder_uid = folder.uid or ''
                    if folder_uid in params.subfolder_record_cache:
                        for uid in params.subfolder_record_cache[folder_uid]:
                            r = KeeperRecord.load(params, uid)
                            if r:
                                if r.title.lower() == record_name.lower():
                                    record = r
                                    break

        if record is None:
            ls = RecordListCommand()
            result = ls.execute(params, record_type=ssh_record_types, format='json', verbose=True)
            if result:
                try:
                    recs = json.loads(result)
                    records = []
                    if isinstance(recs, list):
                        for rec in recs:
                            if isinstance(rec, dict):
                                if 'title' in rec:
                                    title = rec.get('title', '').strip().lower()
                                    if title == record_name.lower():
                                        records.append(rec)
                                        continue
                                if 'description' in rec:
                                    description = rec.get('description', '').lower()
                                    if description:
                                        user, sep, host = description.partition("@")
                                        if sep == '@':
                                            description = host
                                        hostname, _, _ = description.strip().partition(':')
                                        if hostname == record_name.lower():
                                            records.append(rec)
                                            continue
                        
                        # If not found by title/description, try hostname matching
                        if not records:
                            records = self.find_records_by_hostname_from_json(recs, record_name)
                        
                    if len(records) == 1:
                        logging.info('Found record UID %s with hostname %s', records[0].get('record_uid'), record_name)
                        record = KeeperRecord.load(params, records[0].get('record_uid'))
                    elif len(records) > 1:
                        # Multiple matches - let user select
                        logging.info('Found %d records with hostname %s:\n', len(records), record_name)
                        for idx, rec in enumerate(records, 1):
                            logging.info('%d. %s: %s', idx, rec.get('record_uid'), rec.get('title'))
                        
                        answer = user_choice('\nSelect the record', list(map(str, range(1, len(records) + 1))), '1')
                        try:
                            selection = int(answer) - 1
                            if 0 <= selection < len(records):
                                selected = records[selection]
                                record = KeeperRecord.load(params, selected.get('record_uid'))
                                logging.info('Using record: %s', selected.get('title'))
                            else:
                                raise CommandError('ssh', 'Invalid selection')
                        except ValueError:
                            raise CommandError('ssh', 'Invalid selection')
                except Exception as e:
                    logging.debug('Error processing SSH records: %s', e)

        if record is None:
            raise CommandError('ssh', 'Enter name of existing record')

        if not isinstance(record, (PasswordRecord, TypedRecord)):
            raise CommandError('ssh', f'Record \"{record.title}\" type is not supported.')

        dst = kwargs.get('destination', '')
        if not dst and not kwargs.get('direct') and \
                isinstance(record, TypedRecord) and record.record_type == 'pamMachine':
            # PAM machines go through their active PAM tunnel; -d or --direct select the generic path.
            return self.execute_pam_machine(params, record, **kwargs)

        if dst:
            login, at, host = dst.partition('@')
            if at != '@':
                logging.warning('Destination parameter should be LOGIN@HOST[:PORT]')
                return
        else:
            login = BaseConnectCommand.get_record_field(record, 'login')
            host = BaseConnectCommand.get_record_field(record, 'host')

        if not login:
            logging.warning('Record "%s" does not have login.', record.title)
            return
        if not host:
            logging.warning('Record "%s" does not have host.', record.title)
            return

        host_name, _, port = host.partition(':')

        self.run_at_the_end.clear()

        command = ['ssh']
        options = self.get_extra_options(params, record, 'ssh')
        if options:
            command.extend(shlex.split(options.strip(), posix=False))
        command.append(f'{login}@{host_name}')
        if port:
            command.extend(['-p', port])

        pk = try_extract_private_key(params, record)
        if pk:
            private_key, passphrase = pk
            if confirm_ssh_key('ssh:record-key', record.title, record,
                               hint='intrinsic key from record fields'):
                to_remove = add_ssh_key(private_key, passphrase, record.title)
                if to_remove:
                    self.run_at_the_end.append(to_remove)
            else:
                logging.info('Skipped ssh:record-key (user declined).')
        else:
            password = BaseConnectCommand.get_record_field(record, 'password')
            if password:
                if shutil.which('sshpass'):
                    command = ['sshpass', '-e'] + command
                    os.putenv('SSHPASS', password)

                    def clear_env():
                        os.putenv('SSHPASS', '')
                    self.run_at_the_end.append(clear_env)
                else:
                    command.extend(['-o', 'PubkeyAuthentication=no'])
                    try:
                        import pyperclip
                        pyperclip.copy(password)
                        logging.info('\nPassword is copied to clipboard\n')

                        def clear_clipboard():
                            txt = pyperclip.paste()
                            if txt == password:
                                pyperclip.copy('')
                        self.run_at_the_end.append(clear_clipboard)
                    except Exception as e:
                        logging.debug(e)
                        logging.info('Failed to copy password to clipboard')

        cmd = kwargs.get('command')
        if isinstance(cmd, list) and len(cmd) > 0:
            command.append('--')
            command.extend(cmd)

        self.command = shlex.join(command)
        logging.info('Connecting to "%s" ...', record.title)
        self.execute_shell(record=record, stage='ssh')

    @staticmethod
    def find_active_pam_tunnels(params, record_uid):
        # type: (KeeperParams, str) -> List[Tuple[str, int]]
        """Return distinct (host, port) local endpoints of active PAM tunnels for the record."""
        endpoints = []    # type: List[Tuple[str, int]]

        def add(host, port):
            try:
                port = int(port)
            except (TypeError, ValueError):
                return
            if port <= 0:
                return
            host = (host or '').strip()
            if host in ('', '0.0.0.0', '::', 'localhost'):
                host = '127.0.0.1'
            if (host, port) not in endpoints:
                endpoints.append((host, port))

        try:
            from .tunnel.port_forward.tunnel_helpers import get_all_tunnel_sessions, get_or_create_tube_registry
            live_tubes = None
            try:
                tube_registry = get_or_create_tube_registry(params)
                if tube_registry:
                    live_tubes = set(tube_registry.all_tube_ids()) if tube_registry.has_active_tubes() else set()
            except Exception as e:
                logging.debug('Cannot query tube registry: %s', e)
            for tube_id, session in get_all_tunnel_sessions().items():
                if getattr(session, 'record_uid', None) != record_uid:
                    continue
                if live_tubes is not None and tube_id not in live_tubes:
                    continue
                add(session.host, session.port)
        except Exception as e:
            logging.debug('Cannot read in-process PAM tunnel sessions: %s', e)

        try:
            from .tunnel_registry import list_registered_tunnels
            for entry in list_registered_tunnels():
                if entry.get('record_uid') == record_uid:
                    add(entry.get('host'), entry.get('port'))
        except Exception as e:
            logging.debug('Cannot read PAM tunnel registry: %s', e)

        return endpoints

    @staticmethod
    def resolve_pam_launch_users(params, record_uid):
        # type: (KeeperParams, str) -> List[str]
        """Return distinct logins of pamUser records linked to the machine as launch credentials.

        Only the login name is read - passwords and private keys are never touched.
        """
        users = []    # type: List[str]
        try:
            from .tunnel.port_forward.TunnelGraph import TunnelDAG
            from .tunnel.port_forward.tunnel_helpers import get_keeper_tokens
            session_token, transmission_key_enc, transmission_key = get_keeper_tokens(params)
            dag = TunnelDAG(params, session_token, transmission_key_enc, record_uid,
                            transmission_key=transmission_key)
            for user_uid in dag.get_launch_credentials(record_uid):
                user_record = KeeperRecord.load(params, user_uid)
                if not isinstance(user_record, TypedRecord):
                    continue
                login = BaseConnectCommand.get_record_field(user_record, 'login')
                if login and login not in users:
                    users.append(login)
        except Exception as e:
            logging.debug('Cannot resolve PAM launch credential for %s: %s', record_uid, e)
        return users

    @staticmethod
    def is_keeper_ssh_proxy(record):
        # type: (TypedRecord) -> bool
        """True when KeeperSSH Proxy is enabled: the gateway supplies credentials, any SSH user is accepted."""
        field = record.get_typed_field('pamSettings')
        value = field.get_default_value() if field else None
        if not isinstance(value, dict):
            return False
        protocol = ((value.get('connection') or {}).get('protocol') or '').strip().lower()
        return protocol == 'ssh' and bool((value.get('portForward') or {}).get('allowKeeperSSHProxy'))

    def execute_pam_machine(self, params, record, **kwargs):
        # type: (KeeperParams, TypedRecord, ...) -> None
        """Connect to a PAM machine through its active local PAM tunnel endpoint."""
        uid = record.record_uid
        endpoints = self.find_active_pam_tunnels(params, uid)
        if not endpoints:
            msg = ('Record "%s" is a PAM machine and has no active PAM tunnel.\n'
                   'Option 1 - start a tunnel, then retry:\n'
                   '  pam tunnel start %s --background\n'
                   '  ssh %s' % (record.title, uid, uid))
            if BaseConnectCommand.get_record_field(record, 'login') and \
                    BaseConnectCommand.get_record_field(record, 'host'):
                msg += '\nOption 2 - connect directly using the login/host stored on the record:\n' \
                       '  ssh --direct %s' % uid
            logging.warning(msg)
            return
        if len(endpoints) > 1:
            listing = ', '.join(f'{h}:{p}' for h, p in endpoints)
            logging.warning('Record "%s" has several active PAM tunnels (%s).\n'
                            'Select one explicitly: ssh -d USER@HOST:PORT %s', record.title, listing, uid)
            return
        host, port = endpoints[0]

        login = kwargs.get('user')
        if not login:
            users = self.resolve_pam_launch_users(params, uid)
            if len(users) == 1:
                login = users[0]
            elif len(users) > 1:
                logging.warning('Record "%s" has several launch credentials (%s).\n'
                                'Specify one: ssh --user USER %s', record.title, ', '.join(users), uid)
                return
            else:
                login = BaseConnectCommand.get_record_field(record, 'login')
            if not login and not self.is_keeper_ssh_proxy(record):
                logging.warning('Cannot determine SSH user name for record "%s".\n'
                                'Specify it: ssh --user USER %s', record.title, uid)
                return

        self.run_at_the_end.clear()
        command = ['ssh']
        options = self.get_extra_options(params, record, 'ssh')
        if options:
            command.extend(shlex.split(options.strip(), posix=False))
        command.append(f'{login}@{host}' if login else host)
        command.extend(['-p', str(port)])

        cmd = kwargs.get('command')
        if isinstance(cmd, list) and len(cmd) > 0:
            command.append('--')
            command.extend(cmd)

        # Credentials stay with the PAM tunnel / gateway: no keys, passwords or agent changes here.
        self.command = shlex.join(command)
        logging.info('Connecting to "%s" via PAM tunnel %s:%d ...', record.title, host, port)
        self.execute_shell(record=record, stage='ssh')


class ConnectMysqlCommand(BaseConnectCommand):
    def get_parser(self):
        return mysql_parser

    def execute(self, params, **kwargs):
        record_name = kwargs.pop('record', None)
        if not record_name:
            ls = RecordListCommand()
            return ls.execute(params, record_type=['databaseCredentials', 'serverCredentials'], verbose=True, **kwargs)

        record = find_record(params, record_name, types=['databaseCredentials', 'serverCredentials'])

        login = BaseConnectCommand.get_record_field(record, 'login')
        if not login:
            logging.warning('Record "%s" does not have login.', record.title)
            return

        host = BaseConnectCommand.get_record_field(record, 'host')
        if not host:
            logging.warning('Record "%s" does not have host.', record.title)
            return
        host_name, _, port = host.partition(':')

        self.run_at_the_end.clear()

        command = ['mysql']
        tls_verify = BaseConnectCommand.get_tls_verify(record, kwargs.get('tls_verify'))
        if tls_verify == 'required':
            command.append('--ssl-mode=VERIFY_IDENTITY')
        elif tls_verify == 'none':
            command.append('--ssl-mode=PREFERRED')
        options = self.get_extra_options(params, record, 'mysql')
        if options:
            command.extend(shlex.split(options.strip(), posix=False))
        command.extend(['--host', host_name, '--user', login])
        if port:
            command.extend(['--port', port])

        password = BaseConnectCommand.get_record_field(record, 'password')
        if password:
            os.putenv('MYSQL_PWD', password)

            def clear_env():
                os.putenv('MYSQL_PWD', '')
            self.run_at_the_end.append(clear_env)

        query = kwargs.get('query')
        if isinstance(query, list) and len(query) > 0:
            command.extend(['--execute', shlex.join(query)])

        self.command = shlex.join(command)
        logging.info('Connecting to "%s" ...', record.title)
        self.execute_shell(record=record, stage='mysql')


class ConnectPostgresCommand(BaseConnectCommand):
    def get_parser(self):
        return postgres_parser

    def execute(self, params, **kwargs):
        record_name = kwargs.pop('record', None)
        if not record_name:
            ls = RecordListCommand()
            return ls.execute(params, record_type=['databaseCredentials', 'serverCredentials'], verbose=True, **kwargs)

        record = find_record(params, record_name, types=['databaseCredentials', 'serverCredentials'])

        login = BaseConnectCommand.get_record_field(record, 'login')
        if not login:
            logging.warning('Record "%s" does not have user name.', record.title)
            return
        host = BaseConnectCommand.get_record_field(record, 'host')
        if not host:
            logging.warning('Record "%s" does not have host.', record.title)
            return
        host_name, _, port = host.partition(':')

        database = kwargs.get('database')
        if not database:
            database = BaseConnectCommand.get_custom_field(record, 'database')
        if not database:
            database = 'template1'
            logging.info(f'\nConnecting to the default database: {database}\n')

        command = [postgresql]    # type: List[str]
        if self.extra_parameters:
            command.extend(shlex.split(self.extra_parameters, posix=False))
        command.extend(['-h', host_name])
        if port:
            command.extend(['-p', port])
        command.extend(['-U', login, '-w', database])
        self.run_at_the_end.clear()

        password = BaseConnectCommand.get_record_field(record, 'password')
        if password:
            os.putenv('PGPASSWORD', password)

            def clear_env():
                os.putenv('PGPASSWORD', '')
            self.run_at_the_end.append(clear_env)

        tls_verify = BaseConnectCommand.get_tls_verify(record, kwargs.get('tls_verify'))
        if tls_verify:
            original_ssl_mode = os.environ.get('PGSSLMODE')
            os.putenv('PGSSLMODE', 'verify-full' if tls_verify == 'required' else 'prefer')

            def restore_ssl_mode():
                if original_ssl_mode is None:
                    os.unsetenv('PGSSLMODE')
                else:
                    os.putenv('PGSSLMODE', original_ssl_mode)
            self.run_at_the_end.append(restore_ssl_mode)

        self.command = shlex.join(command)
        logging.info('Connecting to "%s" ...', record.title)
        self.execute_shell(record=record, stage='postgresql')


class ConnectRdpCommand(BaseConnectCommand):
    def get_parser(self):
        return rdp_parser

    def execute(self, params, **kwargs):
        record_name = kwargs.pop('record', None)
        if not record_name:
            ls = RecordListCommand()
            return ls.execute(params, record_type=['serverCredentials'], verbose=True, **kwargs)

        record = find_record(params, record_name, types=['serverCredentials'])

        login = BaseConnectCommand.get_record_field(record, 'login')
        if not login:
            logging.warning('Record "%s" does not have user name.', record.title)
            return

        host = BaseConnectCommand.get_record_field(record, 'host')
        if not host:
            logging.warning('Record "%s" does not have host.', record.title)
            return
        host_name, _, port = host.partition(':')

        password = BaseConnectCommand.get_record_field(record, 'password')
        if password:
            command = ['cmdkey', f'/generic:{host_name}', f'/user:{login}', f'/pass:{password}']
            subprocess.run(command, stdout=subprocess.DEVNULL)
            # os.system(f'cmdkey /generic:{host_name} /user:{login} /pass:{password} > NUL')

            def clear_password():
                subprocess.run(['cmdkey', f'/delete:{host_name}'], stdout=subprocess.DEVNULL)
                # os.system(f'cmdkey /delete:{host_name} > NUL')
            self.run_at_the_end.append(clear_password)

        options = f'/v:{host_name}'
        if port:
            options += ':' + port
        command = ['mstsc', options]
        self.command = shlex.join(command)

        logging.info('Connecting to "%s" ...', record.title)
        self.execute_shell(record=record, stage='rdp')


connect_command_description = '''
Connect Command Syntax Description:
This command reads the custom fields for names starting with "connect:"
  connect:<name>                                    command 
  connect:<name>:description                        command description
  connect:<name>:ssh-key:<key-comment>              ssh private key to add to ssh-agent
  connect:<name>:env:<Environment Variable To Set>  sets environment variable
Connection command may contain template parameters.
Parameter syntax is ${<parameter_name>}
Supported parameters:
    ${user_email}                   Keeper user email address
    ${login}                        Record login
    ${password}                     Record password
    ${file:<attachment_name>}       stores attachment into temporary file. parameter is replaced with temp file name
    ${body:<attachment_name>}       content of the attachment file.
    ${<custom_field_name>}          custom field value
SSH Example:
Title: SSH to my Server via Gateway
Custom Field 1 Name: connect:my_server:description
Custom Field 1 Value: Production Server Inside Gateway
Custom Field 2 Name: connect:my_server
Custom Field 2 Value: ssh -o "ProxyCommand ssh -i ${file:gateway.pem} ec2-user@gateway.mycompany.com -W %h:%p" -i ${file:server.pem} ec2-user@server.company.com
File Attachments:
gateway.pem
server.pem
To initiate connection: "connect my_server"
Connect to Postgres Example:
Title:    Postgres
Login:    PGuser
Password: **************
Custom Field 1 Name:  connect:postgres
Custom Field 1 Value: psql --host=11.22.33.44 --port=3306 --username=${login} --dbname=postgres --no-password
Custom Field 2 Name:  connect:postgres:env:PGPASSWORD
Custom Field 2 Value: ${password}
To initiate connection: "connect postgres"
'''


endpoint_pattern = re.compile(r'^connect:([^:]+)$')
endpoint_desc_pattern = re.compile(r'^connect:([^:]+):description$')


class ConnectEndpoint:
    def __init__(self, name, description, record_uid, record_title, paths):
        self.name = name                    # type: str
        self.description = description      # type: str
        self.record_uid = record_uid        # type: str
        self.record_title = record_title    # type: str
        self.paths = paths                  # type: list


class ConnectCommand(BaseConnectCommand):
    LastRevision = 0        # int
    Endpoints = []          # type: [ConnectEndpoint]

    def get_parser(self):
        return connect_parser

    def execute(self, params, **kwargs):
        if kwargs.pop('syntax_help', None):
            logging.info(connect_command_description)
            return

        ConnectCommand.find_endpoints(params)

        endpoint = kwargs.pop('endpoint', None)
        if endpoint:
            endpoints = [x for x in ConnectCommand.Endpoints if x.name == endpoint]
            if not endpoints:
                rpos = endpoint.rfind(':')
                if rpos > 0:
                    try_path = endpoint[:rpos]
                    endpoint_name = endpoint[rpos+1:]
                else:
                    try_path = endpoint
                    endpoint_name = ''
                record_uid = ''
                if try_path in params.record_cache:
                    record_uid = try_path
                else:
                    rs = try_resolve_path(params, try_path)
                    if rs is not None:
                        folder, title = rs
                        if folder is not None and title is not None:
                            folder_uid = folder.uid or ''
                            if folder_uid in params.subfolder_record_cache:
                                for uid in params.subfolder_record_cache[folder_uid]:
                                    r = KeeperRecord.load(params, uid)
                                    if r:
                                        if r.title.lower() == title.lower():
                                            record_uid = uid
                                            break
                if record_uid:
                    endpoints = [x for x in ConnectCommand.Endpoints
                                 if x.record_uid == record_uid and endpoint_name in {'', x.name}]

            if len(endpoints) > 0:
                if len(endpoints) == 1:
                    record = KeeperRecord.load(params, endpoints[0].record_uid)
                    if record:
                        self.connect_endpoint(params, endpoints[0].name, record, **kwargs)
                else:
                    logging.warning("Connect endpoint '%s' is not unique", endpoint)
                    ConnectCommand.dump_endpoints(endpoints)
                    logging.info("Use full endpoint path: /<Folder>/<Title>[:<Endpoint>]")
                    folder = endpoints[0].paths[0] if len(endpoints[0].paths) > 0 else '/'
                    logging.info('Example: connect "%s/%s:%s"', folder, endpoints[0].record_title, endpoints[0].name)
            else:
                logging.info("Connect endpoint '%s' not found", endpoint)
        else:
            if ConnectCommand.Endpoints:
                return ConnectCommand.dump_endpoints(ConnectCommand.Endpoints, **kwargs)
            else:
                logging.info("No connect endpoints found")

    @staticmethod
    def dump_endpoints(endpoints, **kwargs):   # type: (List[ConnectEndpoint], ...) -> Optional[str]
        sort_by = kwargs.get('sort_by') or ''
        filter_by = kwargs.get('filter_by') or ''
        logging.info("Available connect endpoints")
        if filter_by:
            logging.info('Filtered by "%s"', filter_by)
            filter_by = filter_by.lower()
        fmt = kwargs.get('format', '')
        verbose = fmt != 'table'

        headers = ['endpoint', 'description', 'record_title', 'record_uid', 'folders']
        if fmt != 'json':
            headers = [field_to_title(x) for x in headers]

        table = []
        for endpoint in endpoints:
            title = endpoint.record_title
            folder = endpoint.paths[0] if len(endpoint.paths) > 0 else ''
            if filter_by:
                if not any([x for x in [endpoint.name.lower(), title.lower(), endpoint.record_uid, folder.lower()] if x.find(filter_by) >= 0]):
                    continue
            if not verbose and len(title) > 23:
                title = title[:20] + '...'
            table.append([endpoint.name, endpoint.description or '', title, endpoint.record_uid, folder])

        sorted_by = 4 if sort_by == 'folder' else 2 if sort_by == 'title' else 0
        return dump_report_data(table, headers, fmt=fmt, output=kwargs.get('output'), row_number=True, sort_by=sorted_by)

    @staticmethod
    def find_endpoints(params):   # type: (KeeperParams) -> None
        if ConnectCommand.LastRevision < params.revision:
            ConnectCommand.LastRevision = params.revision
            ConnectCommand.Endpoints.clear()
            for record_uid in params.record_cache:
                record = KeeperRecord.load(params, record_uid)
                if not record:
                    continue
                endpoints = []
                endpoints_desc = {}
                if isinstance(record, PasswordRecord):
                    for field in record.custom:
                        m = endpoint_pattern.match(field.name)
                        if m:
                            endpoints.append(m[1])
                        else:
                            m = endpoint_desc_pattern.match(field.name)
                            if m:
                                endpoints_desc[m[1]] = field.value or ''
                elif isinstance(record, TypedRecord):
                    for field in record.custom:
                        if field.type and field.type != 'text':
                            continue
                        m = endpoint_pattern.match(field.label)
                        if m:
                            endpoints.append(m[1])
                        else:
                            m = endpoint_desc_pattern.match(field.label)
                            if m:
                                endpoints_desc[m[1]] = field.get_default_value(str) or ''
                if endpoints:
                    paths = []
                    for folder_uid in find_folders(params, record_uid):
                        path = '/' + get_folder_path(params, folder_uid, '/')
                        paths.append(path)
                    for endpoint in endpoints:
                        epoint = ConnectEndpoint(endpoint, endpoints_desc.get(endpoint) or '', record_uid, record.title, paths)
                        ConnectCommand.Endpoints.append(epoint)
            ConnectCommand.Endpoints.sort(key=lambda x: x.name)

    @staticmethod
    def get_fields_by_patters(record, pattern):   # type: (KeeperRecord, str) -> Iterable[Tuple[str, str]]
        if isinstance(record, PasswordRecord):
            return ((x.name, x.value) for x in record.custom if x.name.lower().startswith(pattern))

        if isinstance(record, TypedRecord):
            return ((x.label, x.get_default_value()) for x in record.custom
                    if (x.type or 'text') == 'text' and (x.label or '').lower().startswith(pattern))

    @staticmethod
    def add_ssh_keys(params, endpoint, record, temp_files):
        # type: (KeeperParams, str, KeeperRecord, List[str]) -> Iterable[Callable]
        pk = try_extract_private_key(params, record)
        if pk:
            private_key, passphrase = pk
            stage = f'connect:{endpoint}:record-key'
            if confirm_ssh_key(stage, record.title, record,
                               hint='intrinsic key from record fields'):
                to_delete = add_ssh_key(
                    private_key, passphrase if passphrase else None, record.title)
                if to_delete:
                    yield to_delete
            else:
                logging.info('Skipped %s (user declined).', stage)

        key_prefix = f'connect:{endpoint}:ssh-key'
        for cf_name, cf_value in ConnectCommand.get_fields_by_patters(record, key_prefix):
            key_name = cf_name[len(key_prefix)+1:] or 'Commander'
            parsed_values = []
            while True:
                m = endpoint_parameter_pattern.search(cf_value)
                if not m:
                    break
                p = m.group(1)
                val = ConnectCommand.get_parameter_value(params, record, p, temp_files)
                if not val:
                    raise Exception(f'Add ssh-key. Failed to resolve key parameter: {p}')
                parsed_values.append(val)
                cf_value = cf_value[m.end():]
            if not parsed_values:
                continue
            cf_value = cf_value.strip()
            if cf_value:
                parsed_values.append(cf_value)
            stage = f'connect:{endpoint}:ssh-key:{key_name}'
            if not confirm_ssh_key(stage, key_name, record,
                                   hint=f'from custom field "{cf_name}"'):
                logging.info('Skipped %s (user declined).', stage)
                continue
            to_delete = add_ssh_key(
                parsed_values[0],
                parsed_values[1] if len(parsed_values) > 1 else None,
                key_name)
            if to_delete:
                yield to_delete

    @staticmethod
    def add_environment_variables(params, endpoint, record, temp_files):
        # type: (KeeperParams, str, KeeperRecord, List[str]) -> Iterable[Callable]
        key_prefix = f'connect:{endpoint}:env:'
        for cf_name, cf_value in ConnectCommand.get_fields_by_patters(record, key_prefix):
            key_name = cf_name[len(key_prefix):]
            if not key_name:
                continue
            template = cf_value
            while True:
                m = endpoint_parameter_pattern.search(cf_value)
                if not m:
                    break
                p = m.group(1)
                val = ConnectCommand.get_parameter_value(params, record, p, temp_files)
                if not val:
                    raise Exception(f'Add environment variable. Failed to resolve key parameter: {p}')
                cf_value = cf_value[:m.start()] + val + cf_value[m.end():]
            if not cf_value:
                continue
            stage = f'connect:{endpoint}:env:{key_name}'
            if not confirm_env(stage, key_name, template, record):
                logging.info('Skipped %s (user declined).', stage)
                continue
            os.putenv(key_name, cf_value)

            def clear_env(name=key_name):
                os.putenv(name, '')
            yield clear_env

    def connect_endpoint(self, params, endpoint, record, **kwargs):
        # type: (KeeperParams, str, KeeperRecord, ...) -> None
        temp_files = []
        try:
            self._run_record_hook(params, endpoint, record, temp_files, 'pre')

            command = ConnectCommand.get_custom_field(record, f'connect:{endpoint}')
            if command:
                cmd = ConnectCommand.get_command_string(
                    params, record, command, temp_files, endpoint=endpoint)
                if cmd:
                    self.run_at_the_end.extend(
                        ConnectCommand.add_ssh_keys(params, endpoint, record, temp_files))
                    self.run_at_the_end.extend(
                        ConnectCommand.add_environment_variables(params, endpoint, record, temp_files))

                    command = shlex.split(cmd, posix=False)
                    parameters = kwargs.get('parameters')
                    if isinstance(parameters, list) and parameters:
                        command.extend(parameters)

                    self.command = shlex.join(command)
                    logging.info('Connecting to "%s" ...', record.title)
                    self.execute_shell(record=record, stage=f'connect:{endpoint}')

            self._run_record_hook(params, endpoint, record, temp_files, 'post')
        finally:
            for file in temp_files:
                os.remove(file)

    @staticmethod
    def _run_record_hook(params, endpoint, record, temp_files, kind):
        # type: (KeeperParams, str, KeeperRecord, List[str], str) -> None
        template = BaseConnectCommand.get_custom_field(record, f'connect:{endpoint}:{kind}')
        if not template:
            return
        command = BaseConnectCommand.get_command_string(
            params, record, template, temp_files, endpoint=endpoint)
        if not command:
            return
        args = shlex.split(command)
        stage = f'connect:{endpoint}:{kind}'
        if confirm_argv(stage, args, record):
            subprocess.run(args)
        else:
            logging.info('Skipped %s (user declined).', stage)
