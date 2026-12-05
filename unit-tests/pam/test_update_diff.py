"""`update_diff`: what `pam project update` would change (pure functions, no server)."""
import json
import logging
import unittest
import unittest.mock

from keepercommander.commands.pam_import import update_diff as ud
from keepercommander.commands.pam_import import update_schema as us
from keepercommander.commands.pam_import.base import (
    DagJitSettingsObject,
    PamMachineObject,
    PamRemoteBrowserObject,
    PamUserObject,
)
from keepercommander.commands.pam_import.pam_record_build import _apply_pam_settings_fields, build_record_add_kwargs


def _field(type_, value, label=None):
    item = {'type': type_, 'value': [value] if value is not None else []}
    if label is not None:
        item['label'] = label
    return item


def vault_machine(**over):
    """A vault record JSON of a pamMachine as `get --format=json` shows it."""
    data = {
        'title': 'M1', 'notes': '', 'type': 'pamMachine',
        'fields': [
            _field('pamHostname', {'hostName': 'h1', 'port': '22'}),
            _field('text', 'linux', 'operatingSystem'),
            _field('checkbox', True, 'sslVerification'),
            {'type': 'text', 'label': 'instanceName', 'value': []},      # every field of the type is listed, empty too
            _field('pamSettings', {'allowSupplyHost': False,             # a TYPED field, as in a real vault record
                                   'portForward': {},
                                   'connection': {'protocol': 'ssh', 'port': '2222', 'recordingIncludeKeys': True}}),
        ],
        'custom': [],
    }
    data.update(over)
    return data


def load_machine(raw):
    return PamMachineObject.load(raw)


def diff(raw, current, **kw):
    obj = load_machine(raw)
    return ud.diff_record(raw, 'pamMachine', obj, current, **kw)


def paths(result, kind=None):
    return sorted(c.path for c in result.changes if kind in (None, c.kind))


class TestValues(unittest.TestCase):
    def test_same_ignores_whitespace_and_number_text_forms(self):
        self.assertTrue(ud.same(' a ', 'a'))
        self.assertTrue(ud.same('22', 22))
        self.assertTrue(ud.same({'a': ' x '}, {'a': 'x'}))
        self.assertFalse(ud.same('22', 23))

    def test_a_checkbox_is_not_a_number(self):
        self.assertFalse(ud.same(True, 1))
        self.assertFalse(ud.same(1, True))
        self.assertFalse(ud.same(False, 0))
        self.assertTrue(ud.same(True, True))

    def test_blank(self):
        for value in (None, '', [], {}):
            self.assertTrue(ud.is_blank(value))
        for value in (0, False, 'x', [0]):
            self.assertFalse(ud.is_blank(value))


class TestMerge(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)

    def test_identical_record_has_no_changes(self):
        raw = {'type': 'pamMachine', 'title': 'M1', 'host': 'h1', 'port': '22', 'operating_system': 'linux',
               'ssl_verification': True,
               'pam_settings': {'connection': {'protocol': 'ssh', 'port': '2222'}}}
        result = diff(raw, vault_machine())
        self.assertEqual(result.changes, [])
        self.assertFalse(result.differs)

    def test_a_written_key_wins_and_shows_old_and_new(self):
        raw = {'type': 'pamMachine', 'pam_settings': {'connection': {'protocol': 'ssh', 'port': '22'}}}
        result = diff(raw, vault_machine())
        change, = result.changes
        self.assertEqual((change.kind, change.op, change.path, change.old, change.new),
                         (ud.KIND_RECORD, ud.OP_CHANGE, 'pamSettings.connection.port', '2222', '22'))

    def test_a_key_the_json_does_not_write_is_left_alone(self):
        # the loader would fill a default port; the vault keeps 2222 and recordingIncludeKeys
        raw = {'type': 'pamMachine', 'pam_settings': {'connection': {'protocol': 'ssh'}}}
        self.assertEqual(diff(raw, vault_machine()).changes, [])

    def test_a_missing_value_is_added(self):
        raw = {'type': 'pamMachine', 'instance_name': 'i-1'}
        result = diff(raw, vault_machine())
        change, = result.changes
        self.assertEqual((change.op, change.path, change.new), (ud.OP_ADD, 'text "instanceName"', 'i-1'))

    def test_host_and_port_are_two_keys_of_one_field(self):
        raw = {'type': 'pamMachine', 'host': 'h2'}
        change, = diff(raw, vault_machine()).changes
        self.assertEqual((change.path, change.old, change.new), ('pamHostname.hostName', 'h1', 'h2'))

    def test_title_and_notes(self):
        raw = {'type': 'pamMachine', 'title': 'Renamed', 'notes': 'new note'}
        result = diff(raw, vault_machine(notes='old note'))
        self.assertEqual(paths(result), ['notes', 'title'])

    def test_notes_are_hidden_but_the_title_is_not(self):
        raw = {'type': 'pamMachine', 'title': 'Renamed', 'notes': 'secret note'}
        result = diff(raw, vault_machine(notes='old'))
        by_path = {c.path: c for c in result.changes}
        self.assertEqual(by_path['notes'].shown(), (ud.HIDDEN, ud.HIDDEN))
        self.assertEqual(by_path['title'].shown(), ('M1', 'Renamed'))

    def test_checkbox_difference(self):
        raw = {'type': 'pamMachine', 'title': 'M1', 'ssl_verification': False}
        change, = diff(raw, vault_machine()).changes
        self.assertEqual((change.op, change.old, change.new), (ud.OP_CHANGE, True, False))

    def test_ssl_verification_stored_as_a_custom_field_is_compared(self):
        # a pamMachine record type has no sslVerification field: the import stores it as a custom checkbox
        current = vault_machine()
        current['fields'] = [f for f in current['fields'] if f.get('label') != 'sslVerification']
        current['custom'] = [{'type': 'checkbox', 'label': 'sslVerification', 'value': [False]}]
        same = diff({'type': 'pamMachine', 'title': 'M1', 'ssl_verification': False}, current)
        self.assertEqual((same.changes, same.warnings), ([], []))
        change, = diff({'type': 'pamMachine', 'title': 'M1', 'ssl_verification': True}, current).changes
        self.assertEqual((change.op, change.old, change.new), (ud.OP_CHANGE, False, True))

    def test_a_field_the_record_type_does_not_have_is_skipped_with_a_warning(self):
        # neither a typed nor a custom field (a vault imported by the older batch code, which dropped the value)
        current = vault_machine()
        current['fields'] = [f for f in current['fields'] if f.get('label') != 'sslVerification']
        raw = {'type': 'pamMachine', 'title': 'M1', 'ssl_verification': False}
        result = diff(raw, current)
        self.assertEqual(result.changes, [])
        self.assertEqual(result.warnings, ['"M1": "ssl_verification" is not a field of the record (type "pamMachine") - skipped'])

    def test_an_empty_field_of_the_type_is_still_a_normal_add(self):
        raw = {'type': 'pamMachine', 'instance_name': 'i-1'}              # the fixture lists instanceName with no value
        self.assertEqual([c.op for c in diff(raw, vault_machine()).changes], [ud.OP_ADD])

    def test_pamsettings_is_found_as_a_typed_field(self):
        raw = {'type': 'pamMachine', 'pam_settings': {'connection': {'protocol': 'ssh', 'port': '2222'}}}
        self.assertEqual(diff(raw, vault_machine()).changes, [])

    def test_unknown_key_is_a_warning_and_not_a_change(self):
        raw = {'type': 'pamMachine', 'colour': 'red', 'pam_settings': {'connection': {'protocol': 'ssh', 'nope': 1}}}
        result = diff(raw, vault_machine())
        self.assertEqual(result.changes, [])
        self.assertEqual(len(result.warnings), 2)
        self.assertTrue(all('is not handled by update' in w for w in result.warnings))

    def test_a_value_the_parser_rejects_is_a_warning(self):
        raw = {'type': 'pamMachine', 'pam_settings': {'connection': {'protocol': 'rdp', 'width': 'abc'}}}
        result = diff(raw, vault_machine())
        self.assertTrue(any('was not accepted by the import parser' in w and 'width' in w for w in result.warnings))

    def test_default_is_explained_as_unset_not_as_a_rejected_value(self):
        raw = {'type': 'pamMachine', 'title': 'M1',
               'pam_settings': {'connection': {'protocol': 'telnet', 'clipboard_buffer_size': 'default'}}}
        result = diff(raw, vault_machine())
        warnings = [w for w in result.warnings if 'clipboard_buffer_size' in w]
        self.assertEqual(len(warnings), 1)
        self.assertIn('"default" = unset', warnings[0])
        self.assertIn('leaves the value in the vault as it is', warnings[0])
        self.assertNotIn('not accepted', warnings[0])

    def test_rbi_record(self):
        raw = {'type': 'pamRemoteBrowser', 'url': 'https://b',
               'pam_settings': {'connection': {'protocol': 'http', 'allow_url_manipulation': True}}}
        obj = PamRemoteBrowserObject.load(raw)
        current = {'title': 'R', 'notes': '', 'type': 'pamRemoteBrowser',
                   'fields': [_field('rbiUrl', 'https://a'),
                              _field('pamRemoteBrowserSettings',
                                     {'connection': {'protocol': 'http', 'allowUrlManipulation': False}})],
                   'custom': []}
        result = ud.diff_record(raw, 'pamRemoteBrowser', obj, current)
        by_path = {c.path: c for c in result.changes}
        self.assertEqual(by_path['rbiUrl'].new, 'https://b')
        self.assertEqual(by_path['pamRemoteBrowserSettings.connection.allowUrlManipulation'].new, True)


class TestPasswords(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        self.raw = {'type': 'pamUser', 'title': 'u1', 'login': 'root', 'password': 'NEW-SECRET'}
        self.obj = PamUserObject.load(self.raw)
        self.current = {'title': 'u1', 'notes': '', 'type': 'pamUser',
                        'fields': [_field('login', 'root'), _field('password', 'OLD-SECRET')], 'custom': []}

    def run_diff(self, **kw):
        return ud.diff_record(self.raw, 'pamUser', self.obj, self.current, **kw)

    def test_a_differing_password_is_only_counted_by_default(self):
        result = self.run_diff()
        self.assertEqual(result.changes, [])
        self.assertEqual((result.passwords_skipped, result.passwords_to_write), (1, 0))

    def test_with_the_flag_it_is_written_hidden_and_counted(self):
        result = self.run_diff(include_passwords=True, rotating=True)
        change, = result.changes
        self.assertTrue(change.secret and change.hidden)
        self.assertEqual(change.shown(), (ud.HIDDEN, ud.HIDDEN))
        self.assertNotIn('SECRET', repr(change.shown()))
        self.assertEqual((result.passwords_to_write, result.passwords_on_rotating, result.passwords_skipped), (1, 1, 0))

    def test_an_equal_password_is_not_counted(self):
        self.current['fields'][1] = _field('password', 'NEW-SECRET')
        result = self.run_diff(include_passwords=True)
        self.assertEqual((result.changes, result.passwords_to_write, result.passwords_skipped), ([], 0, 0))

    def test_omission_never_wipes_a_password_even_in_overwrite(self):
        raw = {'type': 'pamUser', 'title': 'u1', 'login': 'root'}
        obj = PamUserObject.load(raw)
        result = ud.diff_record(raw, 'pamUser', obj, self.current, mode=ud.MODE_OVERWRITE, include_passwords=True)
        self.assertEqual([c for c in result.changes if 'password' in c.path], [])


class TestOverwrite(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)

    def test_extra_keys_in_the_settings_object_are_removed_and_defaults_added(self):
        raw = {'type': 'pamMachine', 'host': 'h1', 'port': '22', 'operating_system': 'linux', 'ssl_verification': True,
               'pam_settings': {'connection': {'protocol': 'ssh', 'port': '2222'}}}
        result = diff(raw, vault_machine(), mode=ud.MODE_OVERWRITE)
        removed = [c.path for c in result.changes if c.op == ud.OP_REMOVE]
        self.assertEqual(removed, ['pamSettings.connection.recordingIncludeKeys'])
        self.assertEqual(result.changes[0].old, True)

    def test_an_empty_desired_object_is_not_a_change_only_its_extra_keys_are_removals(self):
        current = vault_machine()
        current['fields'][-1]['value'][0]['portForward'] = {'port': '2222'}
        raw = {'type': 'pamMachine', 'pam_settings': {'connection': {'protocol': 'ssh', 'port': '2222'}}}
        changes = diff(raw, current, mode=ud.MODE_OVERWRITE).changes
        self.assertEqual([(c.op, c.path) for c in changes if 'portForward' in c.path],
                         [(ud.OP_REMOVE, 'pamSettings.portForward.port')])    # no "~ portForward: {...} -> {}"

    def test_a_key_added_by_a_newer_vault_is_removed(self):
        current = vault_machine()
        current['fields'][-1]['value'][0]['connection']['futureKey'] = 'x'
        raw = {'type': 'pamMachine', 'pam_settings': {'connection': {'protocol': 'ssh', 'port': '2222'}}}
        removed = {c.path for c in diff(raw, current, mode=ud.MODE_OVERWRITE).changes if c.op == ud.OP_REMOVE}
        self.assertIn('pamSettings.connection.futureKey', removed)

    def test_protected_and_reference_keys_are_never_removed(self):
        current = vault_machine()
        conn = current['fields'][-1]['value'][0]['connection']
        conn.update({'locked': True, 'service_names': ['a'], 'userRecords': ['UID1'], 'launchRecordUid': 'UID2'})
        raw = {'type': 'pamMachine', 'pam_settings': {'connection': {'protocol': 'ssh', 'port': '2222'}}}
        removed = {c.path for c in diff(raw, current, mode=ud.MODE_OVERWRITE).changes if c.op == ud.OP_REMOVE}
        for key in ('locked', 'service_names', 'userRecords', 'launchRecordUid'):
            self.assertNotIn(f'pamSettings.connection.{key}', removed)

    def test_a_known_field_the_json_does_not_set_is_removed_but_not_title_or_host(self):
        raw = {'type': 'pamMachine'}
        removed = {c.path for c in diff(raw, vault_machine(), mode=ud.MODE_OVERWRITE).changes if c.op == ud.OP_REMOVE}
        self.assertEqual(removed, {'text "operatingSystem"', 'checkbox "sslVerification"'})

    def test_without_pam_settings_in_the_json_the_settings_object_is_left_alone(self):
        raw = {'type': 'pamMachine', 'host': 'h1'}
        removed = {c.path for c in diff(raw, vault_machine(), mode=ud.MODE_OVERWRITE).changes if c.op == ud.OP_REMOVE}
        self.assertFalse(any(p.startswith('pamSettings') for p in removed))

    def test_merge_never_removes(self):
        raw = {'type': 'pamMachine', 'pam_settings': {'connection': {'protocol': 'ssh', 'port': '2222'}}}
        self.assertEqual([c for c in diff(raw, vault_machine()).changes if c.op == ud.OP_REMOVE], [])


class TestCustomFields(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        self.raw = {'type': 'pamUser', 'title': 'u', 'login': 'l',
                    'custom': [{'label': 'Owner', 'value': 'ops'}, {'label': 'Team', 'value': 'x'}]}
        self.obj = PamUserObject.load(self.raw)
        self.current = {'title': 'u', 'notes': '', 'type': 'pamUser', 'fields': [_field('login', 'l')],
                        'custom': [_field('text', 'old', 'Owner'), _field('text', 'keep', 'Other'),
                                   _field('secret', 'tok', 'Token')]}

    def test_merge_changes_adds_and_keeps_the_rest(self):
        result = ud.diff_record(self.raw, 'pamUser', self.obj, self.current)
        self.assertEqual({(c.op, c.path) for c in result.changes},
                         {(ud.OP_CHANGE, 'custom "Owner"'), (ud.OP_ADD, 'custom "Team"')})

    def test_overwrite_removes_unlisted_custom_fields_but_not_secrets(self):
        result = ud.diff_record(self.raw, 'pamUser', self.obj, self.current, mode=ud.MODE_OVERWRITE)
        removed = [c.path for c in result.changes if c.op == ud.OP_REMOVE]
        self.assertEqual(removed, ['custom "Other"'])

    def test_labels_match_without_regard_to_case(self):
        self.current['custom'][0]['label'] = 'owner'
        self.current['custom'][0]['value'] = ['ops']
        result = ud.diff_record(self.raw, 'pamUser', self.obj, self.current)
        self.assertEqual([c.path for c in result.changes], ['custom "Team"'])


class TestSecretsAreNeverPrinted(unittest.TestCase):
    """KC-1571 review item 3: custom secret fields, connection.client_key and preconnection_blob."""

    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)

    def user_diff(self, custom, current_custom, **kw):
        raw = {'type': 'pamUser', 'title': 'u', 'login': 'l', 'custom': custom}
        current = {'title': 'u', 'notes': '', 'type': 'pamUser', 'fields': [_field('login', 'l')],
                   'custom': current_custom}
        return ud.diff_record(raw, 'pamUser', PamUserObject.load(raw), current, **kw)

    def test_custom_secret_types_are_skipped_without_the_flag(self):
        for type_ in ('password', 'secret', 'oneTimeCode', 'pinCode', 'Password', 'hidden', 'keyPair'):
            with self.subTest(type=type_):
                result = self.user_diff([{'type': type_, 'label': 'Tok', 'value': 'NEW-VALUE'}],
                                        [_field(type_, 'OLD-VALUE', 'Tok')])
                self.assertEqual(result.changes, [])
                self.assertEqual((result.passwords_skipped, result.passwords_to_write), (1, 0))

    def test_new_custom_secret_is_skipped_without_the_flag(self):
        result = self.user_diff([{'type': 'secret', 'label': 'Tok', 'value': 'NEW-VALUE'}], [])
        self.assertEqual((result.changes, result.passwords_skipped), ([], 1))

    def test_custom_secret_with_the_flag_is_written_but_never_printed(self):
        result = self.user_diff([{'type': 'secret', 'label': 'Tok', 'value': 'NEW-VALUE'}],
                                [_field('secret', 'OLD-VALUE', 'Tok')], include_passwords=True)
        change, = result.changes
        self.assertTrue(change.secret and change.hidden)
        self.assertEqual(change.new, 'NEW-VALUE')          # the writer still gets the value
        self.assertEqual(change.shown(), (ud.HIDDEN, ud.HIDDEN))
        self.assertNotIn('VALUE', repr(change.shown()))
        self.assertEqual((result.passwords_to_write, result.passwords_skipped), (1, 0))

    def test_custom_text_field_is_still_printed(self):
        result = self.user_diff([{'label': 'Owner', 'value': 'ops'}], [_field('text', 'old', 'Owner')])
        change, = result.changes
        self.assertFalse(change.hidden or change.secret)
        self.assertEqual(change.shown(), ('old', 'ops'))

    def test_custom_note_field_is_hidden_but_not_gated(self):
        result = self.user_diff([{'type': 'note', 'label': 'N', 'value': 'new text'}], [_field('note', 'old text', 'N')])
        change, = result.changes
        self.assertTrue(change.hidden)
        self.assertFalse(change.secret)
        self.assertEqual(change.shown(), (ud.HIDDEN, ud.HIDDEN))

    def test_equal_custom_secret_is_not_counted(self):
        result = self.user_diff([{'type': 'secret', 'label': 'Tok', 'value': 'SAME'}], [_field('secret', 'SAME', 'Tok')],
                                include_passwords=True)
        self.assertEqual((result.changes, result.passwords_to_write, result.passwords_skipped), ([], 0, 0))

    def test_overwrite_never_removes_custom_secrets_of_any_secret_type(self):
        raw = {'type': 'pamUser', 'title': 'u', 'login': 'l', 'custom': [{'label': 'Owner', 'value': 'ops'}]}
        current = {'title': 'u', 'notes': '', 'type': 'pamUser', 'fields': [_field('login', 'l')],
                   'custom': [_field('oneTimeCode', 'otp://x', 'Otp'), _field('pinCode', '1234', 'Pin'),
                              _field('text', 'keep', 'Other')]}
        result = ud.diff_record(raw, 'pamUser', PamUserObject.load(raw), current, mode=ud.MODE_OVERWRITE)
        self.assertEqual([c.path for c in result.changes if c.op == ud.OP_REMOVE], ['custom "Other"'])

    def test_schema_marks_the_connection_secrets(self):
        for path in ('pam_settings.connection.client_key', 'pam_settings.connection.preconnection_blob'):
            with self.subTest(path=path):
                self.assertTrue(us.resolve(path, 'pamMachine', 'rdp').secret)
        self.assertFalse(us.resolve('pam_settings.connection.client_certificate', 'pamMachine', 'rdp').secret)
        self.assertFalse(us.resolve('pam_settings.connection.port', 'pamMachine', 'rdp').secret)
        self.assertTrue(us.is_secret_sub('connection.clientKey'))
        self.assertTrue(us.is_secret_sub('connection.preconnectionBlob'))
        self.assertFalse(us.is_secret_sub('connection.clientCert'))

    def connection_diff(self, protocol, key, vault_key, **kw):
        raw = {'type': 'pamMachine', 'title': 'M1', 'host': 'h1', 'operating_system': 'linux',
               'pam_settings': {'connection': {'protocol': protocol, key: 'NEW-SECRET-VALUE'}}}
        current = vault_machine()
        current['fields'][4] = _field('pamSettings', {'allowSupplyHost': False, 'portForward': {},
                                                      'connection': {'protocol': protocol, vault_key: 'OLD-SECRET-VALUE'}})
        return diff(raw, current, **kw)

    def test_connection_secrets_are_skipped_without_the_flag(self):
        for protocol, key, vault_key in (('kubernetes', 'client_key', 'clientKey'),
                                         ('rdp', 'preconnection_blob', 'preconnectionBlob')):
            with self.subTest(key=key):
                result = self.connection_diff(protocol, key, vault_key)
                self.assertEqual([c for c in result.changes if vault_key in c.path or key in c.path], [])
                self.assertEqual(result.passwords_skipped, 1)

    def test_connection_secrets_with_the_flag_are_hidden(self):
        for protocol, key, vault_key in (('kubernetes', 'client_key', 'clientKey'),
                                         ('rdp', 'preconnection_blob', 'preconnectionBlob')):
            with self.subTest(key=key):
                result = self.connection_diff(protocol, key, vault_key, include_passwords=True)
                change, = [c for c in result.changes if c.target and c.target.secret]
                self.assertTrue(change.hidden and change.secret)
                self.assertEqual(change.shown(), (ud.HIDDEN, ud.HIDDEN))
                self.assertNotIn('SECRET-VALUE', repr(change.shown()))
                self.assertEqual(result.passwords_to_write, 1)

    def test_overwrite_neither_prints_nor_removes_a_connection_secret(self):
        raw = {'type': 'pamMachine', 'title': 'M1', 'host': 'h1', 'operating_system': 'linux',
               'pam_settings': {'connection': {'protocol': 'ssh'}}}
        current = vault_machine()
        current['fields'][4] = _field('pamSettings', {'allowSupplyHost': False, 'portForward': {},
                                                      'connection': {'protocol': 'ssh', 'clientKey': 'OLD-SECRET-VALUE'}})
        result = diff(raw, current, mode=ud.MODE_OVERWRITE, include_passwords=True)
        self.assertEqual([c for c in result.changes if 'clientKey' in c.path], [])
        for change in result.changes:
            self.assertNotIn('SECRET-VALUE', repr(change.shown()))


class TestMeta(unittest.TestCase):
    CURRENT = {'version': 1, 'rotateOnTermination': False, 'locked': True,
               'allowedSettings': {'connections': True, 'portForwards': False, 'rotation': True}}

    def test_flags_map_to_the_meta_keys(self):
        changes, warnings = ud.diff_meta({'connections': 'off', 'tunneling': 'on', 'graphical_session_recording': 'on'},
                                         None, self.CURRENT)
        self.assertEqual(warnings, [])
        got = {(c.op, c.path, c.new) for c in changes}
        self.assertEqual(got, {(ud.OP_CHANGE, 'meta.allowedSettings.connections', False),
                               (ud.OP_CHANGE, 'meta.allowedSettings.portForwards', True),
                               (ud.OP_ADD, 'meta.allowedSettings.sessionRecording', True)})

    def test_an_equal_flag_is_no_change_and_a_bool_is_on_or_off(self):
        self.assertEqual(ud.diff_meta({'connections': True, 'rotation': 'on'}, None, self.CURRENT), ([], []))

    def test_default_cannot_be_applied_through_the_router_so_it_is_a_warning_not_a_change(self):
        changes, warnings = ud.diff_meta({'rotation': 'default'}, None, self.CURRENT)
        self.assertEqual(changes, [])
        self.assertEqual(len(warnings), 1)
        self.assertIn('meta.allowedSettings.rotation', warnings[0])
        self.assertIn('through the router', warnings[0])
        # a flag that is not set in the vault has nothing to reset: no warning
        self.assertEqual(ud.diff_meta({'sessionRecording': 'default'}, None, self.CURRENT), ([], []))

    def test_update_services_is_stored_inverted(self):
        (change,), _ = ud.diff_meta({'update_services': 'off'}, None, self.CURRENT)
        self.assertEqual((change.path, change.new), ('meta.no_update_services', True))
        self.assertEqual(ud.diff_meta({'update_services': 'on'}, None, {'no_update_services': False}), ([], []))

    def test_rotate_creds_on_session_termination(self):
        (change,), _ = ud.diff_meta({}, {'rotate_creds_on_session_termination': True}, self.CURRENT)
        self.assertEqual((change.path, change.old, change.new), ('meta.rotateOnTermination', False, True))

    def test_the_graph_side_of_overwrite_is_off_unless_asked_for(self):
        raw = {'connections': 'on'}
        self.assertEqual(ud.diff_meta(raw, None, self.CURRENT, mode=ud.MODE_OVERWRITE), ([], []))
        changes, warnings = ud.diff_meta(raw, None, self.CURRENT, mode=ud.MODE_OVERWRITE, graph_overwrite=True)
        self.assertEqual(changes, [])      # removals are not changes: the router cannot remove meta keys
        text = ' '.join(warnings)
        for key in ('portForwards', 'rotation', 'rotateOnTermination'):
            self.assertIn(key, text)
        self.assertNotIn('version', text)  # version, locked stay

    # ---- jit_settings.default_elevation_time = meta.defaultElevationTime (ms) ----
    ELEVATE = {'jit_settings': {'elevate': True}}

    def _jit(self, value, **extra):
        return {'jit_settings': {'elevate': True, 'default_elevation_time': value, **extra}}

    def test_default_elevation_time_is_added_to_meta_in_milliseconds(self):
        (change,), warnings = ud.diff_meta(self._jit('1d12h30m'), None, self.CURRENT)
        self.assertEqual((change.op, change.path, change.old, change.new), (ud.OP_ADD, 'meta.defaultElevationTime', None, 131_400_000))
        self.assertEqual(change.note, '1 day 12 hours 30 minutes')
        self.assertEqual(warnings, [])

    def test_default_elevation_time_change_and_no_change(self):
        current = dict(self.CURRENT, defaultElevationTime=1_800_000)
        (change,), _ = ud.diff_meta(self._jit('1h'), None, current)
        self.assertEqual((change.op, change.old, change.new), (ud.OP_CHANGE, 1_800_000, 3_600_000))
        self.assertEqual(ud.diff_meta(self._jit('30m'), None, current), ([], []))
        self.assertEqual(ud.diff_meta(self._jit('30'), None, current), ([], []))      # a bare number = minutes

    def test_default_elevation_time_absent_or_blank_changes_nothing(self):
        current = dict(self.CURRENT, defaultElevationTime=1_800_000)
        for raw in ({}, {'jit_settings': {'elevate': True}}, self._jit(''), self._jit(None)):
            self.assertEqual(ud.diff_meta(raw, None, current), ([], []))

    def test_default_elevation_time_invalid_is_skipped_with_the_import_warning(self):
        for bad in ('1h60m', '4m', '366d', 'abc'):
            changes, warnings = ud.diff_meta(self._jit(bad), None, self.CURRENT)
            self.assertEqual(changes, [])
            self.assertEqual(len(warnings), 1)
            self.assertTrue(warnings[0].startswith('jit_settings.default_elevation_time skipped: '), warnings[0])

    def test_default_elevation_time_without_elevate_is_not_written_with_a_warning(self):
        changes, warnings = ud.diff_meta({'jit_settings': {'default_elevation_time': '2h'}}, None, self.CURRENT)
        self.assertEqual(changes, [])
        self.assertEqual(warnings, [ud.NOT_ELEVATE_WARNING])

    def test_elevation_off_clears_a_stored_expiry_with_zero(self):
        # KC-1568: KRouter reads a positive defaultElevationTime as a timed launch whatever `elevate` says; 0 = not set
        current = dict(self.CURRENT, defaultElevationTime=1_800_000)
        for raw, stored in (({'jit_settings': {'elevate': False}}, None),
                            ({'jit_settings': {'elevate': 'false', 'use_idp_elevation': False}}, None),
                            ({'jit_settings': {'create_ephemeral': True}}, {'elevate': False}),
                            ({'jit_settings': {'elevate': False, 'default_elevation_time': '2h'}}, None)):
            (change,), _ = ud.diff_meta(raw, None, current, current_jit=stored)
            self.assertEqual((change.op, change.path, change.old, change.new),
                             (ud.OP_CHANGE, 'meta.defaultElevationTime', 1_800_000, 0), raw)
            self.assertEqual(change.note, 'cleared (elevation is off)')

    def test_elevation_off_clear_is_idempotent_and_needs_a_stored_expiry(self):
        raw = {'jit_settings': {'elevate': False}}
        self.assertEqual(ud.diff_meta(raw, None, self.CURRENT), ([], []))                                 # never had one
        self.assertEqual(ud.diff_meta(raw, None, dict(self.CURRENT, defaultElevationTime=0)), ([], []))   # already cleared

    def test_elevation_stays_on_with_idp_or_a_stored_flag_so_the_expiry_is_kept(self):
        current = dict(self.CURRENT, defaultElevationTime=1_800_000)
        self.assertEqual(ud.diff_meta({'jit_settings': {'use_idp_elevation': True, 'elevate': False}}, None, current), ([], []))
        self.assertEqual(ud.diff_meta({'jit_settings': {'create_ephemeral': True}}, None, current,
                                      current_jit={'elevate': True}), ([], []))
        self.assertEqual(ud.diff_meta({'jit_settings': {'create_ephemeral': True}}, None, current,
                                      current_jit={'useIDPElevation': True}), ([], []))

    def test_a_file_without_jit_settings_never_clears_the_expiry(self):
        current = dict(self.CURRENT, defaultElevationTime=1_800_000)
        self.assertEqual(ud.diff_meta({'connections': 'on'}, None, current, current_jit={'elevate': False})[0], [])

    def test_graph_overwrite_replaces_the_stored_flags(self):
        # overwrite drops stored jit keys the file does not name, so a stored elevate=true no longer counts
        current = dict(self.CURRENT, defaultElevationTime=1_800_000)
        raw = {'jit_settings': {'create_ephemeral': True}}
        (change,), _ = ud.diff_meta(raw, None, current, mode=ud.MODE_OVERWRITE, graph_overwrite=True,
                                    current_jit={'elevate': True})
        self.assertEqual(change.new, 0)
        self.assertEqual(ud.diff_meta(raw, None, current, mode=ud.MODE_OVERWRITE, current_jit={'elevate': True}), ([], []))

    def test_the_elevate_rule_looks_at_the_stored_jit_settings_and_idp_elevation(self):
        raw = {'jit_settings': {'default_elevation_time': '2h'}}
        for stored in ({'elevate': True}, {'useIDPElevation': True}):
            self.assertEqual(ud.diff_meta(raw, None, self.CURRENT, current_jit=stored)[1], [])
        self.assertEqual(ud.diff_meta(dict(raw, jit_settings={'default_elevation_time': '2h', 'use_idp_elevation': True}),
                                      None, self.CURRENT)[1], [])
        self.assertEqual(ud.diff_meta(raw, None, self.CURRENT, current_jit={'elevate': False})[1], [ud.NOT_ELEVATE_WARNING])
        self.assertEqual(ud.diff_meta(raw, None, self.CURRENT, current_jit={'elevate': False})[0], [])

    def test_default_elevation_time_is_never_removed(self):
        current = dict(self.CURRENT, defaultElevationTime=1_800_000)
        changes, warnings = ud.diff_meta({'connections': 'on'}, None, current, mode=ud.MODE_OVERWRITE, graph_overwrite=True)
        self.assertNotIn('defaultElevationTime', ' '.join(warnings))

    def test_no_current_meta(self):
        changes, warnings = ud.diff_meta({'connections': 'on'}, None, None)
        self.assertEqual(([(c.op, c.new) for c in changes], warnings), ([(ud.OP_ADD, True)], []))


class TestJit(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)

    def test_only_the_written_keys_are_compared(self):
        raw = {'create_ephemeral': True, 'elevation_method': 'group'}
        wanted = DagJitSettingsObject.load(raw).to_dag_dict()
        current = {'createEphemeral': False, 'elevate': True, 'elevationMethod': 'group', 'baseDistinguishedName': 'dc=x'}
        changes, warnings = ud.diff_jit(raw, wanted, current)
        self.assertEqual([(c.op, c.path, c.old, c.new) for c in changes],
                         [(ud.OP_CHANGE, 'jit_settings.createEphemeral', False, True)])
        self.assertEqual(warnings, [])

    def test_unknown_key_warns_and_other_homes_do_not(self):
        raw = {'elevate': True, 'bogus': 1, 'default_elevation_time': '1h'}
        _, warnings = ud.diff_jit(raw, {'elevate': True}, {'elevate': True})
        self.assertEqual(len(warnings), 1)
        self.assertIn('bogus', warnings[0])

    def test_pam_directory_record_is_not_a_blob_key(self):
        """KC-1571 review item 14: the domain link is a LINK edge, compared read-only by the plan (diff_domain_directory)."""
        raw = {'elevate': True, 'ephemeral_account_type': 'domain', 'pam_directory_record': 'Dir1'}
        changes, warnings = ud.diff_jit(raw, {'elevate': True, 'ephemeralAccountType': 'domain'},
                                        {'elevate': True, 'ephemeralAccountType': 'domain'})
        self.assertEqual((changes, warnings), ([], []))
        self.assertIn('pam_directory_record', ud.JIT_COMPARED_ELSEWHERE)

    def test_an_unclassified_jit_key_is_never_silent(self):
        """JIT_NOT_COMPARED is the place for a key without a comparator: it warns when the JSON gives a value."""
        with unittest.mock.patch.dict(ud.JIT_NOT_COMPARED, {'future_key': 'is not compared yet'}):
            for value, expect in (('x', 1), (None, 0), ('  ', 0)):
                _, warnings = ud.diff_jit({'future_key': value}, {}, {})
                self.assertEqual(len(warnings), expect, repr(value))
            _, warnings = ud.diff_jit({'future_key': 'x'}, {}, {})
            self.assertEqual(warnings, ['jit_settings.future_key: is not compared yet'])

    def test_every_jit_key_the_loader_reads_is_classified(self):
        """A new key in DagJitSettingsObject.load must be compared (JIT_RAW_TO_DAG), compared elsewhere, or reported."""
        import inspect
        import re
        read = set(re.findall(r'data\.get\("(\w+)"', inspect.getsource(DagJitSettingsObject.load)))
        self.assertTrue(read)
        classified = set(ud.JIT_RAW_TO_DAG) | set(ud.JIT_COMPARED_ELSEWHERE) | set(ud.JIT_NOT_COMPARED)
        self.assertEqual(read - classified, set(), 'unclassified jit key: decide how update treats it')
        self.assertEqual(classified - read, set(), 'classified key the loader no longer reads')
        self.assertFalse(set(ud.JIT_RAW_TO_DAG) & set(ud.JIT_COMPARED_ELSEWHERE))
        self.assertFalse(set(ud.JIT_NOT_COMPARED) & (set(ud.JIT_RAW_TO_DAG) | set(ud.JIT_COMPARED_ELSEWHERE)))

    def test_every_key_compared_elsewhere_really_is(self):
        """default_elevation_time is not in the jit blob: diff_meta must produce its change."""
        # a new entry needs its own check here (pam_directory_record: TestJitKeysInThePlan in test_update_plan.py)
        self.assertEqual(set(ud.JIT_COMPARED_ELSEWHERE), {'default_elevation_time', 'pam_directory_record'})
        changes, _ = ud.diff_meta({'jit_settings': {'elevate': True, 'default_elevation_time': '2h'}}, None,
                                  {'version': 1})
        self.assertEqual([(c.path, c.new) for c in changes], [('meta.defaultElevationTime', 7_200_000)])

    def test_nothing_without_a_jit_section(self):
        self.assertEqual(ud.diff_jit(None, {}, {}), ([], []))


class TestNotComparedYet(unittest.TestCase):
    RAW = {'type': 'pamMachine', 'title': 'M',
           'pam_settings': {'options': {'ai_settings': {'risk_levels': {}}, 'workflow': {'a': 1}},
                            'connection': {'protocol': 'rdp', 'administrative_credentials': 'u',
                                           'launch_credentials': 'u'}}}

    def test_every_setting_has_a_comparator_now(self):
        self.assertEqual(ud.NOT_COMPARED_YET, {})
        self.assertEqual(ud.not_compared_warnings(self.RAW, 'pamMachine', 'M'), [])

    def test_the_mechanism_reports_once_per_kind_while_a_comparator_is_missing(self):
        registry = {'ai_settings': 'KeeperAI settings', 'workflow': 'workflow',
                    'admin_credential': 'administrative credential', 'launch_credential': 'launch credential'}
        with unittest.mock.patch.dict(ud.NOT_COMPARED_YET, registry):
            warnings = ud.not_compared_warnings(self.RAW, 'pamMachine', 'M')
        text = ' | '.join(warnings)
        for word in ('KeeperAI', 'workflow', 'administrative credential', 'launch credential'):
            self.assertIn(word, text)
        self.assertEqual(len(warnings), 4)

    def test_no_such_settings_no_warnings(self):
        self.assertEqual(ud.not_compared_warnings({'type': 'pamMachine', 'host': 'h'}, 'pamMachine'), [])


class TestDesiredValuesFollowTheBuilders(unittest.TestCase):
    """The desired value of every top-level record row equals what the record builder writes."""

    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)

    def test_machine_rows_match_build_record_add_kwargs(self):
        raw = {'type': 'pamMachine', 'title': 'M', 'notes': 'n', 'host': ' h ', 'port': '22', 'ssl_verification': True,
               'operating_system': 'linux', 'instance_name': 'i', 'instance_id': 'id', 'provider_group': 'g',
               'provider_region': 'r', 'otp': 'otpauth://totp/x?secret=ABC',
               'pam_settings': {'allow_supply_host': True, 'port_forward': {'port': '2200'},
                                'connection': {'protocol': 'ssh', 'port': '22', 'command': 'ls'}}}
        obj = load_machine(raw)
        kwargs = build_record_add_kwargs(obj, 'FOLDER')
        _apply_pam_settings_fields(kwargs, obj, inserted_uids=set())
        written = {}
        for item in kwargs['fields']:
            name, _, value = item.partition('=')
            written[name] = value
        family = us.family_of('pamMachine')
        container = ud.settings_container(obj, family)
        checks = {
            'operating_system': 'f.text.operatingSystem', 'instance_name': 'f.text.instanceName',
            'instance_id': 'f.text.instanceId', 'provider_group': 'f.text.providerGroup',
            'provider_region': 'f.text.providerRegion', 'otp': 'f.oneTimeCode',
        }
        for path, key in checks.items():
            ok, value = ud.desired_value(obj, path, us.resolve(path, 'pamMachine'), family, container)
            self.assertTrue(ok, path)
            self.assertEqual(value, written[key], path)
        hostname = json.loads(written['f.pamHostname'].split('$JSON:', 1)[1])
        for path, key in (('host', 'hostName'), ('port', 'port')):
            ok, value = ud.desired_value(obj, path, us.resolve(path, 'pamMachine'), family, container)
            self.assertEqual(value, hostname[key], path)
        ok, value = ud.desired_value(obj, 'ssl_verification', us.resolve('ssl_verification', 'pamMachine'), family, container)
        self.assertEqual(str(value).lower(), written['checkbox.sslVerification'])     # no "f.": see _machine_kwargs
        self.assertNotIn('f.checkbox.sslVerification', written)
        settings = json.loads(written['c.pamSettings'].split('$JSON:', 1)[1])
        self.assertEqual(container, settings)


if __name__ == '__main__':
    unittest.main()
