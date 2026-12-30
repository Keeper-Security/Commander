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

"""`pam project export`: SSH keys, RBI, pam_settings (key names / values), options, JIT, KeeperAI and workflow.

No network: records are real ``vault.TypedRecord`` objects and the PAM graph is a hand-built ``GraphState``.
The round-trip tests feed the exported JSON back into the import loaders and compare what they would write.
"""

import json
import unittest
from unittest.mock import MagicMock, patch

import keepercommander.commands.record  # noqa: F401

from keepercommander import vault
from keepercommander.commands.pam_import import export_settings as es
from keepercommander.commands.pam_import import update_schema as us
from keepercommander.commands.pam_import.base import (
    PamRemoteBrowserSettings, PamSettingsFieldData, PamUserObject,
)
from keepercommander.commands.pam_import.export import PAMProjectExportCommand
from keepercommander.commands.pam_import.vault_reader import CurrentEdge, GraphState

CONFIG_UID = 'cfg-uid-001'
MACHINE_UID = 'res-machine-1'
RBI_UID = 'res-rbi-1'
DIR_UID = 'res-dir-1'
ADMIN_UID = 'usr-admin'
KEY_USER_UID = 'usr-key'
LOGIN_UID = 'usr-login'

_ALLOWED = {
    'connections': 'on', 'rotation': 'on', 'tunneling': 'on', 'remote_browser_isolation': 'on',
    'graphical_session_recording': 'off', 'text_session_recording': 'off', 'ai_threat_detection': 'off',
    'ai_terminate_session_on_detection': 'off',
}


def _field(field_type, value, label=None):
    return vault.TypedField.new_field(field_type, value, field_label=label)


def _record(uid, title, record_type, version=3):
    rec = vault.TypedRecord(version=version)
    rec.type_name = record_type
    rec.title = title
    rec.record_uid = uid
    return rec


def _data_edge(uid, path, contents):
    return CurrentEdge(tail=uid, head=uid, edge_type='data', path=path, contents=contents)


# --------------------------------------------------------------------------------------------------------------
# key / value conversion
# --------------------------------------------------------------------------------------------------------------

class TestConnectionKeys(unittest.TestCase):

    def test_vault_camel_case_becomes_import_snake_case(self):
        out = es.connection_to_import({
            'protocol': 'rdp', 'port': '3389', 'allowSupplyUser': False, 'recordingIncludeKeys': True,
            'disableCopy': True, 'ignoreCert': True, 'disableAuth': True, 'resizeMethod': 'display-update',
            'clipboardBufferSize': 10485760, 'security': 'any', 'userRecords': ['u1'],
        }, lambda uid: '')
        self.assertEqual(out, {
            'protocol': 'rdp', 'port': '3389', 'allow_supply_user': False, 'recording_include_keys': True,
            'disable_copy': True, 'ignore_server_cert': True, 'disable_authentication': True,
            'resize_method': 'display-update', 'clipboard_buffer_size': '10mb', 'security': 'any',
        })

    def test_clipboard_sizes(self):
        for size, name in ((262144, '256kb'), (1048576, '1mb'), (10485760, '10mb'), (52428800, '50mb')):
            self.assertEqual(es.connection_to_import({'protocol': 'ssh', 'clipboardBufferSize': size},
                                                     lambda uid: '')['clipboard_buffer_size'], name)
        # a size the import would reject is left out instead of exported as a value that only warns
        self.assertNotIn('clipboard_buffer_size',
                         es.connection_to_import({'protocol': 'ssh', 'clipboardBufferSize': 12345}, lambda uid: ''))

    def test_protocol_specific_names(self):
        self.assertEqual(es.connection_to_import({'protocol': 'http', 'ignoreInitialSslCert': True},
                                                 lambda uid: '')['ignore_server_cert'], True)
        self.assertEqual(es.connection_to_import({'protocol': 'kubernetes', 'caCert': 'x', 'pod': 'p'},
                                                 lambda uid: ''),
                         {'protocol': 'kubernetes', 'ca_certificate': 'x', 'pod_name': 'p'})
        self.assertEqual(es.connection_to_import({'protocol': 'mysql', 'database': 'db', 'useSSL': True},
                                                 lambda uid: ''),
                         {'protocol': 'mysql', 'default_database': 'db', 'use_ssl': True})
        # KeeperDB session persistence is nested under rbiSettings for the database protocols
        self.assertEqual(es.connection_to_import({'protocol': 'mysql', 'rbiSettings': {'sessionPersistence': 'user'}},
                                                 lambda uid: ''),
                         {'protocol': 'mysql', 'session_persistence': 'user'})

    def test_web_vault_alias_is_read_back(self):
        out = es.connection_to_import({'protocol': 'vnc', 'compressionLevel': 5}, lambda uid: '')
        self.assertEqual(out['compress_level'], 5)

    def test_canonical_key_beats_web_vault_alias_regardless_of_order(self):
        out = es.connection_to_import(
            {'protocol': 'vnc', 'compressionLevel': 9, 'compressLevel': 4}, lambda uid: ''
        )
        self.assertEqual(out['compress_level'], 4)
        out_rev = es.connection_to_import(
            {'protocol': 'vnc', 'compressLevel': 4, 'compressionLevel': 9}, lambda uid: ''
        )
        self.assertEqual(out_rev['compress_level'], 4)
        out_none = es.connection_to_import(
            {'protocol': 'vnc', 'compressLevel': None, 'compressionLevel': 7}, lambda uid: ''
        )
        self.assertEqual(out_none['compress_level'], 7)

    def test_unknown_keys_are_dropped(self):
        out = es.connection_to_import({'protocol': 'ssh', 'someFutureKey': 1, 'locked': True}, lambda uid: '')
        self.assertEqual(out, {'protocol': 'ssh'})

    def test_autofill_and_sftp_refs_become_titles(self):
        titles = {'login-uid': 'rbi_login_user', 'sftp-user': 'SFTP User', 'sftp-host': 'SFTP Box'}
        out = es.connection_to_import({
            'protocol': 'rdp', 'httpCredentialsUid': 'login-uid',
            'sftp': {'enableSftp': True, 'sftpRootDirectory': '/x', 'sftpDirectory': '/up',
                     'sftpServerAliveInterval': 5, 'sftpUserUid': 'sftp-user', 'sftpResourceUid': 'sftp-host'},
        }, lambda uid: titles.get(uid, ''))
        self.assertEqual(out['autofill_credentials'], 'rbi_login_user')
        self.assertEqual(out['sftp'], {
            'enable_sftp': True, 'sftp_root_directory': '/x', 'sftp_upload_directory': '/up',
            'sftp_keepalive_interval': 5, 'sftp_user_credentials': 'SFTP User', 'sftp_resource': 'SFTP Box',
        })

    def test_already_import_keys_pass_through(self):
        out = es.connection_to_import({'protocol': 'rdp', 'administrative_credentials': 'A',
                                       'launch_credentials': 'L'}, lambda uid: '')
        self.assertEqual(out['administrative_credentials'], 'A')
        self.assertEqual(out['launch_credentials'], 'L')

    def test_every_import_connection_key_is_reachable(self):
        """Drift test: forward (update_schema) then reverse (export) gives the import key back, per protocol."""
        # raw keys that share their vault key with another raw key (the reverse picks one of them)
        shared = {'disable_dynamic_resizing'}
        for protocol in ('', 'http', 'rdp', 'ssh', 'vnc', 'telnet', 'kubernetes', 'mysql', 'postgresql',
                         'sql-server', 'mariadb', 'oracle', 'mongodb', 'redis', 'elasticsearch', 'clickhouse',
                         'dynamodb'):
            for raw in sorted(us.CONNECTION_KEYS - shared):
                if raw == 'protocol':
                    continue
                vault_key = us.connection_output_key(raw, protocol)
                if '.' in vault_key:
                    head, tail = vault_key.split('.', 1)
                    conn = {'protocol': protocol, head: {tail: True}}
                else:
                    conn = {'protocol': protocol, vault_key: True}
                out = es.connection_to_import(conn, lambda uid: '')
                if raw == 'clipboard_buffer_size':
                    conn[vault_key] = 1048576
                    out = es.connection_to_import(conn, lambda uid: '')
                with self.subTest(protocol=protocol, key=raw):
                    self.assertIn(raw, out)

    def test_port_forward(self):
        out = es.port_forward_to_import({'port': '2222', 'reusePort': True, 'allowKeeperRDPProxy': True,
                                         'allowKeeperDBProxy': False, 'junk': 1})
        self.assertEqual(out, {'port': '2222', 'reuse_port': True, 'allow_keeper_rdp_proxy': True,
                               'allow_keeper_db_proxy': False})


# --------------------------------------------------------------------------------------------------------------
# round trip through the import loaders
# --------------------------------------------------------------------------------------------------------------

def _wire_of(ps):
    """What the import writes into the record field `pamSettings` for a loaded PamSettingsFieldData."""
    return {
        'allowSupplyHost': True if ps.allowSupplyHost is True else False,
        'portForward': ps.portForward.to_record_dict() if ps.portForward else {},
        'connection': ps.connection.to_record_dict() if ps.connection else {},
    }


class TestImportRoundTrip(unittest.TestCase):
    """import JSON -> vault wire -> export JSON -> import loaders -> vault wire: both wires must be equal."""

    CASES = {
        'rdp': {'protocol': 'rdp', 'port': '3389', 'allow_supply_user': True, 'recording_include_keys': True,
                'disable_copy': True, 'disable_paste': False, 'clipboard_buffer_size': '10mb',
                'security': 'nla', 'ignore_server_cert': True, 'disable_authentication': False,
                'load_balance_info': 'lb', 'resize_method': 'reconnect', 'initial_program': 'C:\\x.exe',
                'client_name': 'cn', 'server_layout': 'de-de-qwertz', 'timezone': 'Europe/Berlin', 'width': 1920,
                'height': 1080, 'dpi': 96, 'color_depth': 32, 'enable_touch': True, 'printer_name': 'P',
                'remote_app': '||notepad', 'sftp': {'enable_sftp': True, 'sftp_root_directory': '/r',
                                                    'sftp_upload_directory': '/u', 'sftp_keepalive_interval': 9,
                                                    'sftp_timeout': 30, 'sftp_disable_download': True}},
        'ssh': {'protocol': 'ssh', 'port': '22', 'terminal_type': 'xterm-256color', 'locale': 'en_US.UTF-8',
                'server_alive_interval': 30, 'font_size': '18', 'color_scheme': 'gray-black', 'scrollback': 5000,
                'public_host_key': 'AAAA', 'command': '/bin/bash', 'backspace': '8', 'read_only': True,
                'sftp': {'enable_sftp': True, 'sftp_root_directory': '/tmp'}},
        'vnc': {'protocol': 'vnc', 'port': '5900', 'color_depth': 16, 'cursor': 'remote', 'swap_red_blue': True,
                'compress_level': 4, 'quality_level': 6, 'clipboard_encoding': 'UTF-8', 'enable_audio': True,
                'audio_servername': 'pa'},
        'telnet': {'protocol': 'telnet', 'port': '23', 'username_regex': 'user:', 'password_regex': 'pass:',
                   'font_size': '14', 'terminal_type': 'xterm'},
        'kubernetes': {'protocol': 'kubernetes', 'pod_name': 'web', 'namespace': 'prod', 'container': 'c',
                       'use_ssl': True, 'ignore_server_cert': True, 'ca_certificate': 'CA'},
        'mysql': {'protocol': 'mysql', 'port': '3306', 'default_database': 'app', 'disable_csv_export': True,
                  'db_connection_method': 'both', 'session_persistence': 'user', 'font_size': '12'},
        'oracle': {'protocol': 'oracle', 'port': '1521', 'default_database': 'x', 'session_persistence': 'resource'},
    }

    def test_connection_round_trip(self):
        for name, conn in self.CASES.items():
            with self.subTest(protocol=name):
                first = PamSettingsFieldData.load({'allow_supply_host': True, 'connection': conn,
                                                   'port_forward': {'port': '2222', 'reuse_port': True,
                                                                    'allow_keeper_ssh_proxy': True}})
                self.assertIsNotNone(first.connection)
                wire = _wire_of(first)
                exported = es.pam_settings_to_import(wire, lambda uid: '')
                second = PamSettingsFieldData.load(exported)
                self.assertEqual(_wire_of(second), wire)
                # and the exported JSON is import format, not vault format
                self.assertNotIn('allowSupplyHost', exported)
                self.assertNotIn('portForward', exported)

    def test_rbi_round_trip(self):
        conn = {'protocol': 'http', 'recording_include_keys': True, 'disable_copy': True,
                'clipboard_buffer_size': '1mb', 'allow_url_manipulation': True,
                'allowed_url_patterns': '*.example.com', 'allowed_resource_url_patterns': '*.org',
                'autofill_targets': 'a\nb', 'ignore_server_cert': True, 'session_persistence': 'user',
                'allow_file_uploads': True, 'disable_audio': False, 'audio_channels': 2, 'audio_bps': 16,
                'audio_sample_rate': 44100, 'accept_language': 'en-US,en;q=0.9', 'suppress_js_dialogs': True}
        first = PamRemoteBrowserSettings.load({'connection': conn})
        wire = {'connection': first.connection.to_record_dict()}
        exported = es.pam_settings_to_import(wire, lambda uid: '', is_rbi=True)
        self.assertEqual(set(exported), {'connection'})
        second = PamRemoteBrowserSettings.load(exported)
        self.assertEqual({'connection': second.connection.to_record_dict()}, wire)

    def test_user_round_trip_keeps_ssh_keys(self):
        data = {'type': 'pamUser', 'title': 'K', 'login': 'deploy', 'password': 'pw',
                'private_pem_key': 'PRIV', 'public_pem_key': 'PUB', 'private_key_passphrase': 'phrase',
                'distinguished_name': 'cn=x', 'connect_database': 'db', 'managed': True}
        user = PamUserObject.load(data)
        self.assertEqual((user.privatePEMKey, user.publicPEMKey, user.privateKeyPassphrase), ('PRIV', 'PUB', 'phrase'))


class TestOptions(unittest.TestCase):

    def test_meta_flags(self):
        meta = {'allowedSettings': {'rotation': True, 'connections': True, 'portForwards': False,
                                    'remoteBrowserIsolation': False, 'sessionRecording': True,
                                    'typescriptRecording': False, 'aiEnabled': True, 'aiSessionTerminate': False},
                'no_update_services': True, 'version': 1}
        self.assertEqual(es.option_flags_from_meta(meta), {
            'rotation': 'on', 'connections': 'on', 'tunneling': 'off', 'remote_browser_isolation': 'off',
            'graphical_session_recording': 'on', 'text_session_recording': 'off', 'ai_threat_detection': 'on',
            'ai_terminate_session_on_detection': 'off', 'update_services': 'off',
        })
        self.assertNotIn('update_services', es.option_flags_from_meta(meta, is_rbi=True))
        self.assertEqual(es.option_flags_from_meta({}), {})
        self.assertEqual(es.option_flags_from_meta(None), {})

    def test_jit(self):
        blob = {'createEphemeral': False, 'elevate': True, 'elevationMethod': 'group',
                'elevationString': 'CN=Admins', 'baseDistinguishedName': 'OU=U,DC=x',
                'ephemeralAccountType': 'domain', 'useIDPElevation': False}
        out = es.jit_to_import(blob, {'defaultElevationTime': 86400000}, directory_title='AD')
        self.assertEqual(out['elevate'], True)
        self.assertEqual(out['elevation_string'], 'CN=Admins')
        self.assertEqual(out['default_elevation_time'], '1d')
        self.assertEqual(out['pam_directory_record'], 'AD')
        self.assertEqual(es.jit_to_import({'elevate': False, 'elevationMethod': 'group'}, {}), {})

    def test_ai(self):
        blob = {'version': 'v1.0.0', 'riskLevels': {
            'critical': {'aiSessionTerminate': True, 'tags': {
                'allow': [{'tag': 'mount'}], 'deny': [{'tag': 'iptables'}]}}}}
        out = es.ai_to_import(blob)
        self.assertEqual(out['risk_levels']['critical']['ai_session_terminate'], True)
        self.assertEqual(out['risk_levels']['critical']['activities']['deny'][0]['tag'], 'iptables')

    def test_options_from_graph_machine_and_rbi(self):
        edges = [
            _data_edge(MACHINE_UID, 'meta', {
                'allowedSettings': {'connections': True, 'aiEnabled': True},
                'no_update_services': False,
                'defaultElevationTime': 3600000,
                'rotateOnTermination': True,
            }),
            _data_edge(MACHINE_UID, 'jit_settings', {
                'elevate': True, 'elevationMethod': 'group', 'elevationString': 'Admins',
            }),
            _data_edge(MACHINE_UID, 'ai_settings', {
                'riskLevels': {'high': {'aiSessionTerminate': True}},
            }),
            CurrentEdge(tail=MACHINE_UID, head=DIR_UID, edge_type='link', path='domain'),
            _data_edge(RBI_UID, 'meta', {
                'allowedSettings': {'remoteBrowserIsolation': True},
                'no_update_services': True,
                'rotateOnTermination': True,
            }),
            _data_edge(RBI_UID, 'jit_settings', {'elevate': True}),
        ]
        graph = GraphState(0, edges)
        titles = {DIR_UID: 'Corp AD'}

        machine_opts = es.options_from_graph(graph, MACHINE_UID, is_rbi=False, title_of=lambda u: titles.get(u, ''))
        self.assertEqual(machine_opts['connections'], 'on')
        self.assertEqual(machine_opts['update_services'], 'on')
        self.assertEqual(machine_opts['jit_settings']['pam_directory_record'], 'Corp AD')
        self.assertEqual(machine_opts['jit_settings']['default_elevation_time'], '1h')
        self.assertTrue(machine_opts['ai_settings']['risk_levels']['high']['ai_session_terminate'])
        self.assertTrue(machine_opts['_rotate_on_termination'])

        rbi_opts = es.options_from_graph(graph, RBI_UID, is_rbi=True, title_of=lambda u: titles.get(u, ''))
        self.assertEqual(rbi_opts, {'remote_browser_isolation': 'on'})
        self.assertEqual(es.options_from_graph(None, MACHINE_UID, False, lambda u: ''), {})


class TestWorkflow(unittest.TestCase):

    def test_workflow_basic(self):
        config = {
            'parameters': {
                'approvalsNeeded': 2, 'checkoutNeeded': True, 'requireMFA': True,
                'accessLength': 28800000,
                'allowedTimes': {'allowedDays': ['MONDAY', 'FRIDAY'], 'timeZone': 'America/New_York',
                                 'timeRanges': [{'startTime': 540, 'endTime': 1050}]},
            },
            'approvers': [{'user': 'a@example.com', 'escalation': False}],
        }
        out = es.workflow_to_import(config)
        self.assertEqual(out['approvals_needed'], 2)
        self.assertEqual(out['access_duration'], '8h')
        self.assertEqual(out['allowed_times']['allowed_days'], ['mon', 'fri'])
        self.assertEqual(out['approvers'][0]['principal']['email'], 'a@example.com')

    def test_workflow_resolves_user_id_approvers(self):
        warnings = []
        config = {
            'parameters': {'approvalsNeeded': 1},
            'approvers': [
                {'userId': 42, 'escalation': False},
                {'userId': 99, 'escalation': True, 'escalationAfterMs': 600000},
            ],
        }
        lookup = {42: 'alice@example.com'}
        out = es.workflow_to_import(config, warn=warnings.append, user_email_of=lookup.get)
        self.assertEqual(out['approvers'], [
            {'principal': {'type': 'user', 'email': 'alice@example.com'}, 'escalation': False},
        ])
        self.assertEqual(len(warnings), 1)
        self.assertIn('99', warnings[0])

    def test_real_protobuf_dict_int64_as_string(self):
        """Router MessageToDict writes int64 accessLength as a string; export must still emit access_duration."""
        from google.protobuf.json_format import MessageToDict
        from keepercommander.proto import workflow_pb2
        msg = workflow_pb2.WorkflowConfig()
        msg.parameters.checkoutNeeded = True
        msg.parameters.accessLength = 28800000
        config = MessageToDict(msg, preserving_proto_field_name=True)
        self.assertIsInstance(config['parameters']['accessLength'], str)
        self.assertEqual(es.workflow_to_import(config).get('access_duration'), '8h')
        self.assertEqual(es.format_duration_ms('3600000'), '1h')


class TestExportIntegration(unittest.TestCase):
    """End-to-end PAMProjectExportCommand wiring for RBI, pamUser extras, graph options, workflows, and secrets."""

    def _build_records(self):
        cfg = _record(CONFIG_UID, 'Demo PAM', 'pamNetworkConfiguration', version=6)
        cfg.fields = [
            _field('pamResources', [{'resourceRef': [MACHINE_UID, RBI_UID, DIR_UID], 'folderUid': ''}]),
        ]

        machine = _record(MACHINE_UID, 'App Server', 'pamMachine')
        machine.fields = [
            _field('pamHostname', {'hostName': '10.0.0.10', 'port': '22'}),
            _field('pamSettings', [{
                'allowSupplyHost': True,
                'portForward': {'port': '2222', 'reusePort': True},
                'connection': {
                    'protocol': 'ssh',
                    'port': '22',
                    'userRecords': [ADMIN_UID],
                    'sftp': {'enableSftp': True, 'sftpUserUid': KEY_USER_UID},
                },
            }]),
        ]

        rbi = _record(RBI_UID, 'Admin Portal', 'pamRemoteBrowser')
        rbi.fields = [
            _field('rbiUrl', 'https://portal.example.com'),
            _field('pamRemoteBrowserSettings', [{
                'connection': {
                    'protocol': 'http',
                    'httpCredentialsUid': LOGIN_UID,
                    'allowUrlManipulation': True,
                },
            }]),
        ]

        directory = _record(DIR_UID, 'Corp AD', 'pamDirectory')
        directory.fields = [_field('pamHostname', {'hostName': 'ad.example.com', 'port': '636'})]

        admin = _record(ADMIN_UID, 'Admin User', 'pamUser')
        admin.fields = [
            _field('login', 'admin'),
            _field('password', 'top-secret'),
        ]

        key_user = _record(KEY_USER_UID, 'Deploy Key', 'pamUser')
        key_user.fields = [
            _field('login', 'deploy'),
            _field('secret', 'PRIV-KEY', label='privatePEMKey'),
            _field('secret', 'PUB-KEY', label='publicKey'),
            _field('secret', 'KEY-PASS', label='privateKeyPassphrase'),
            _field('text', 'CN=deploy,DC=example', label='distinguishedName'),
            _field('text', 'appdb', label='connectDatabase'),
            _field('checkbox', True, label='managed'),
            _field('oneTimeCode', 'otpauth://totp/x?secret=ABC'),
        ]

        login_user = _record(LOGIN_UID, 'Portal Login', 'login')
        login_user.fields = [
            _field('login', 'portal_user'),
            _field('url', 'https://portal.example.com/login'),
        ]

        return {
            CONFIG_UID: cfg,
            MACHINE_UID: machine,
            RBI_UID: rbi,
            DIR_UID: directory,
            ADMIN_UID: admin,
            KEY_USER_UID: key_user,
            LOGIN_UID: login_user,
        }

    def test_execute_exports_rbi_extras_graph_options_and_workflow(self):
        records = self._build_records()
        graph = GraphState(0, [
            _data_edge(MACHINE_UID, 'meta', {
                'allowedSettings': {'connections': True, 'sessionRecording': True},
                'rotateOnTermination': True,
            }),
            _data_edge(MACHINE_UID, 'jit_settings', {'elevate': True, 'elevationMethod': 'group'}),
            CurrentEdge(tail=MACHINE_UID, head=DIR_UID, edge_type='link', path='domain'),
        ])
        params = MagicMock()
        params.record_cache = {uid: {} for uid in records}
        params.enterprise = {'users': [{'enterprise_user_id': 7, 'username': 'approver@example.com'}]}
        cmd = PAMProjectExportCommand()

        def fake_dag_context(_params, _config_uid):
            cmd._graph_state = graph
            return dict(_ALLOWED), [], {}

        def fake_workflow(_params, uid, _title):
            if uid != MACHINE_UID:
                return None
            return {
                'parameters': {'approvalsNeeded': 1, 'checkoutNeeded': True},
                'approvers': [{'userId': 7, 'escalation': False}],
            }

        with patch('keepercommander.commands.pam_import.export.load_pam_record', side_effect=lambda _p, u: records.get(u)), \
                patch.object(cmd, '_load_dag_context', side_effect=fake_dag_context), \
                patch('keepercommander.commands.pam_import.workflow_apply.read_workflow_config', side_effect=fake_workflow):
            raw = cmd.execute(params, project_uid=CONFIG_UID, include_uids=True)

        exported = json.loads(raw)
        resources = {r['uid']: r for r in exported['pam_data']['resources']}
        users = {u['uid']: u for u in exported['pam_data']['users']}

        # Machine: converted pam_settings, rotate_creds_on_session_termination, graph options, and workflow
        m_ps = resources[MACHINE_UID]['pam_settings']
        self.assertTrue(m_ps['allow_supply_host'])
        self.assertEqual(m_ps['port_forward'], {'port': '2222', 'reuse_port': True})
        self.assertTrue(m_ps['connection']['rotate_creds_on_session_termination'])
        self.assertEqual(m_ps['connection']['sftp']['sftp_user_credentials'], 'Deploy Key')
        self.assertEqual(m_ps['options']['connections'], 'on')
        self.assertEqual(m_ps['options']['jit_settings']['pam_directory_record'], 'Corp AD')
        self.assertEqual(m_ps['options']['workflow']['approvers'][0]['principal']['email'], 'approver@example.com')

        # RBI: rbiUrl + pamRemoteBrowserSettings + autofill_credentials
        rbi = resources[RBI_UID]
        self.assertEqual(rbi['url'], 'https://portal.example.com')
        self.assertEqual(rbi['pam_settings']['connection']['autofill_credentials'], 'Portal Login')
        self.assertTrue(rbi['pam_settings']['connection']['allow_url_manipulation'])

        # Users collected via sftpUserUid and httpCredentialsUid even outside Users folder
        self.assertIn(KEY_USER_UID, users)
        self.assertIn(LOGIN_UID, users)
        self.assertEqual(users[KEY_USER_UID]['private_pem_key'], 'PRIV-KEY')
        self.assertEqual(users[KEY_USER_UID]['public_pem_key'], 'PUB-KEY')
        self.assertEqual(users[KEY_USER_UID]['private_key_passphrase'], 'KEY-PASS')
        self.assertEqual(users[KEY_USER_UID]['distinguished_name'], 'CN=deploy,DC=example')
        self.assertEqual(users[KEY_USER_UID]['connect_database'], 'appdb')
        self.assertTrue(users[KEY_USER_UID]['managed'])
        self.assertEqual(users[KEY_USER_UID]['otp'], 'otpauth://totp/x?secret=ABC')
        self.assertEqual(users[LOGIN_UID]['url'], 'https://portal.example.com/login')

    def test_workflow_read_failure_circuit_breaks_after_first_error(self):
        cmd = PAMProjectExportCommand()
        cmd._graph_state = GraphState(0, [])
        cmd._workflow_read_failed = False
        res = _record(MACHINE_UID, 'App Server', 'pamMachine')

        with patch('keepercommander.commands.pam_import.workflow_apply.read_workflow_config',
                   side_effect=RuntimeError('router down')) as mock_read:
            self.assertEqual(cmd._workflow_for(MagicMock(), res), {})
            self.assertEqual(cmd._workflow_for(MagicMock(), res), {})
            self.assertEqual(mock_read.call_count, 1)

    def test_load_dag_context_fetches_graph_once_and_populates_graph_state(self):
        cmd = PAMProjectExportCommand()
        cfg = _record(CONFIG_UID, 'Demo PAM', 'pamNetworkConfiguration', version=6)
        mock_dag = MagicMock()
        mock_dag.vertices = []
        mock_vertex = MagicMock()
        mock_vertex.has_vertices.return_value = [MagicMock(uid=MACHINE_UID)]
        mock_dag.get_vertex.return_value = mock_vertex
        fake_state = GraphState(0, [])

        loader_fn = MagicMock(return_value=(mock_dag, []))
        with patch('keepercommander.commands.pam_import.export.load_pam_record',
                   return_value=cfg), \
                patch('keepercommander.commands.pam_import.export.make_dag_loader',
                      return_value=loader_fn) as mock_make, \
                patch('keepercommander.commands.pam_import.export.build_graph_state',
                      return_value=fake_state), \
                patch('keepercommander.commands.pam_import.export.get_vertex_content',
                      return_value={'allowedSettings': {'connections': False}}):
            allowed, res_uids, acl = cmd._load_dag_context(MagicMock(), CONFIG_UID)

        self.assertEqual(mock_make.call_count, 1)
        self.assertEqual(loader_fn.call_count, 1)
        self.assertIs(cmd._graph_state, fake_state)
        self.assertEqual(allowed['connections'], 'off')
        self.assertEqual(res_uids, [MACHINE_UID])
        self.assertEqual(acl, {})

    def test_url_exported_for_rbi_and_pam_cloud_but_not_machines(self):
        cmd = PAMProjectExportCommand()
        for record_type in ('pamRemoteBrowser', 'pamCloudResource'):
            res = _record(RBI_UID, 'Console', record_type)
            res.fields = [_field('rbiUrl', ' https://console.example.com ')]
            obj = cmd._load_resource_obj(res, {}, [])
            self.assertEqual(obj['url'], 'https://console.example.com', record_type)

        machine = _record(MACHINE_UID, 'App Server', 'pamMachine')
        machine.fields = [_field('rbiUrl', 'https://ignored.example.com')]
        self.assertNotIn('url', cmd._load_resource_obj(machine, {}, []))

    def test_pam_cloud_is_not_treated_as_rbi_for_options(self):
        cmd = PAMProjectExportCommand()
        cmd._graph_state = GraphState(0, [
            _data_edge(RBI_UID, 'jit_settings', {'elevate': True, 'elevationMethod': 'group'}),
        ])
        cmd._workflow_read_failed = True
        cloud = _record(RBI_UID, 'Console', 'pamCloudResource')
        settings = cmd._finalize_pam_settings(MagicMock(), cloud, {})
        self.assertTrue(settings['options']['jit_settings']['elevate'])

    def test_execute_exports_pam_cloud_resource(self):
        cloud_uid, cloud_user_uid = 'res-cloud-1', 'usr-cloud'
        cfg = _record(CONFIG_UID, 'Demo PAM', 'pamNetworkConfiguration', version=6)
        cfg.fields = [_field('pamResources', [{'resourceRef': [cloud_uid], 'folderUid': ''}])]
        cloud = _record(cloud_uid, 'Okta Admin', 'pamCloudResource')
        cloud.fields = [
            _field('rbiUrl', 'https://example.okta.com/'),
            _field('accountNumber', '0oa1b2c3', label='pamCloudResourceAccountIdentifier'),
            _field('pamRemoteBrowserSettings', [{
                'connection': {'protocol': 'http', 'httpCredentialsUid': cloud_user_uid},
            }]),
        ]
        cloud_user = _record(cloud_user_uid, 'Okta Login', 'pamUser')
        cloud_user.fields = [_field('login', 'okta@example.com')]
        records = {CONFIG_UID: cfg, cloud_uid: cloud, cloud_user_uid: cloud_user}

        graph = GraphState(0, [
            _data_edge(cloud_uid, 'jit_settings', {'elevate': True, 'elevationMethod': 'role',
                                                   'elevationString': 'okta-admins'}),
        ])
        params = MagicMock()
        params.record_cache = {uid: {} for uid in records}
        cmd = PAMProjectExportCommand()

        def fake_dag_context(_params, _config_uid):
            cmd._graph_state = graph
            return dict(_ALLOWED), [], {}

        with patch('keepercommander.commands.pam_import.export.load_pam_record', side_effect=lambda _p, u: records.get(u)), \
                patch.object(cmd, '_load_dag_context', side_effect=fake_dag_context), \
                patch('keepercommander.commands.pam_import.workflow_apply.read_workflow_config', return_value=None):
            exported = json.loads(cmd.execute(params, project_uid=CONFIG_UID, include_uids=True))

        resources = {r['uid']: r for r in exported['pam_data']['resources']}
        self.assertIn(cloud_uid, resources)
        res = resources[cloud_uid]
        self.assertEqual(res['type'], 'pamCloudResource')
        self.assertEqual(res['url'], 'https://example.okta.com/')
        self.assertEqual(res['account_identifier'], '0oa1b2c3')
        self.assertEqual(res['pam_settings']['connection']['autofill_credentials'], 'Okta Login')
        self.assertEqual(res['pam_settings']['options']['jit_settings']['elevation_string'], 'okta-admins')
        self.assertIn(cloud_user_uid, {u['uid'] for u in exported['pam_data']['users']})

    def test_secret_detection_covers_user_keys_and_connection_secrets(self):
        self.assertFalse(PAMProjectExportCommand._export_contains_password(
            [{'pam_settings': {'connection': {'protocol': 'ssh'}}, 'users': []}],
            [{'title': 'u', 'login': 'a'}],
        ))
        self.assertTrue(PAMProjectExportCommand._export_contains_password(
            [], [{'title': 'u', 'private_pem_key': 'PEM'}],
        ))
        self.assertTrue(PAMProjectExportCommand._export_contains_password(
            [], [{'title': 'u', 'otp': 'otpauth://totp/x'}],
        ))
        self.assertTrue(PAMProjectExportCommand._export_contains_password(
            [{'pam_settings': {'connection': {'protocol': 'mysql', 'client_key': 'TLS-KEY'}}}],
            [],
        ))
        self.assertTrue(PAMProjectExportCommand._export_contains_password(
            [{'pam_settings': {'connection': {'protocol': 'rdp', 'preconnection_blob': 'BLOB'}}}],
            [],
        ))


if __name__ == '__main__':
    unittest.main()
