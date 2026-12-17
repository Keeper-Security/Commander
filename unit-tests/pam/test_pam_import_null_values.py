"""KC-1571 review item 4: a JSON `null` is "not given", never the text "None" (import, extend and update)."""
import inspect
import logging
import re
import unittest

from keepercommander.commands.pam_import import base, update_diff as ud
from keepercommander.commands.pam_import.base import (
    LoginUserObject,
    PamCloudResourceObject,
    PamDatabaseObject,
    PamDirectoryObject,
    PamMachineObject,
    PamRemoteBrowserObject,
    PamUserObject,
)

CLASSES = (PamUserObject, LoginUserObject, PamMachineObject, PamDatabaseObject, PamDirectoryObject,
           PamRemoteBrowserObject, PamCloudResourceObject)


def _field(type_, value, label=None):
    item = {'type': type_, 'value': [value] if value is not None else []}
    if label is not None:
        item['label'] = label
    return item


class TestParsersReadNullAsNotGiven(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)

    def test_no_bare_str_of_a_json_value_is_left_in_the_object_loaders(self):
        # the pattern that turned null into the text "None"
        source = inspect.getsource(base)
        self.assertEqual(re.findall(r'str\(data\["\w+"\]\) if "\w+" in data else None', source), [])

    def test_every_string_key_read_by_a_loader_gives_none_for_null(self):
        for cls in CLASSES:
            source = inspect.getsource(cls.load)
            if cls not in (PamUserObject, LoginUserObject):         # the resources read the shared keys there
                source += inspect.getsource(base.PamBaseMachineParser.load)
            keys = sorted(set(re.findall(r'_opt_str\(data, "(\w+)"\)', source)))
            self.assertTrue(keys, cls.__name__)
            with self.subTest(cls=cls.__name__):
                obj = cls.load({key: None for key in keys})
                bad = {name: value for name, value in vars(obj).items() if value == 'None'}
                self.assertEqual(bad, {})

    def test_a_given_value_is_still_read(self):
        obj = PamMachineObject.load({'type': 'pamMachine', 'title': 'M', 'host': 'h', 'port': 22, 'notes': 'n',
                                     'operating_system': 'linux'})
        self.assertEqual((obj.title, obj.host, obj.port, obj.notes, obj.operatingSystem),
                         ('M', 'h', '22', 'n', 'linux'))
        user = PamUserObject.load({'type': 'pamUser', 'title': 'U', 'login': 'root', 'password': 'p'})
        self.assertEqual((user.login, user.password), ('root', 'p'))

    def test_null_login_does_not_name_the_user_none(self):
        user = PamUserObject.load({'type': 'pamUser', 'login': None, 'title': None})
        self.assertIsNone(user.login)
        self.assertIsNone(user.title)


class TestUpdateDoesNotWriteNullOrBlankValues(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)

    def user(self, raw, **kw):
        current = {'title': 'u1', 'notes': 'vault notes', 'type': 'pamUser',
                   'fields': [_field('login', 'root'), _field('password', 'OLD-SECRET')], 'custom': []}
        return ud.diff_record(raw, 'pamUser', PamUserObject.load(raw), current, **kw)

    def machine(self, raw, **kw):
        current = {'title': 'M1', 'notes': 'vault notes', 'type': 'pamMachine',
                   'fields': [_field('pamHostname', {'hostName': 'h1', 'port': '22'}),
                              _field('text', 'linux', 'operatingSystem')], 'custom': []}
        return ud.diff_record(raw, 'pamMachine', PamMachineObject.load(raw), current, **kw)

    def test_null_values_change_nothing_and_are_reported_once(self):
        result = self.user({'type': 'pamUser', 'title': 'u1', 'login': None, 'notes': None, 'password': None},
                           include_passwords=True)
        self.assertEqual(result.changes, [])
        self.assertEqual((result.passwords_skipped, result.passwords_to_write), (0, 0))
        warnings = [w for w in result.warnings if 'null in the JSON' in w]
        self.assertEqual(len(warnings), 1)
        for key in ('login', 'notes', 'password'):
            self.assertIn(key, warnings[0])

    def test_null_machine_values_change_nothing(self):
        result = self.machine({'type': 'pamMachine', 'title': 'M1', 'host': None, 'notes': None,
                               'operating_system': None})
        self.assertEqual(result.changes, [])
        self.assertTrue(any('null in the JSON' in w for w in result.warnings))

    def test_nothing_is_ever_written_as_the_text_none(self):
        for raw in ({'type': 'pamUser', 'title': 'u1', 'login': None, 'notes': None, 'password': None,
                     'otp': None, 'private_pem_key': None},):
            result = self.user(raw, include_passwords=True)
            for change in result.changes:
                self.assertNotEqual(change.new, 'None')

    def test_an_empty_string_does_not_blank_a_vault_value_in_merge(self):
        result = self.user({'type': 'pamUser', 'title': 'u1', 'notes': '', 'password': ''}, include_passwords=True)
        self.assertEqual(result.changes, [])
        self.assertEqual((result.passwords_skipped, result.passwords_to_write), (0, 0))
        warnings = [w for w in result.warnings if 'empty value' in w]
        self.assertEqual(len(warnings), 1)
        self.assertIn('notes', warnings[0])
        self.assertIn('password', warnings[0])

    def test_an_empty_string_for_a_machine_host_keeps_the_vault_host(self):
        result = self.machine({'type': 'pamMachine', 'title': 'M1', 'host': '', 'notes': ''})
        self.assertEqual(result.changes, [])

    def test_a_real_value_still_changes(self):
        result = self.user({'type': 'pamUser', 'title': 'u1', 'notes': 'new notes'})
        change, = result.changes
        self.assertEqual((change.op, change.new), (ud.OP_CHANGE, 'new notes'))

    def test_an_empty_value_adds_nothing_when_the_vault_is_empty_too(self):
        current = {'title': 'u1', 'notes': '', 'type': 'pamUser', 'fields': [_field('login', 'root')], 'custom': []}
        raw = {'type': 'pamUser', 'title': 'u1', 'notes': ''}
        result = ud.diff_record(raw, 'pamUser', PamUserObject.load(raw), current)
        self.assertEqual(result.changes, [])
        self.assertEqual([w for w in result.warnings if 'empty value' in w], [])

    def test_overwrite_mode_keeps_its_rule_an_empty_value_blanks(self):
        raw = {'type': 'pamUser', 'title': 'u1', 'notes': ''}
        current = {'title': 'u1', 'notes': 'vault notes', 'type': 'pamUser', 'fields': [_field('login', 'root')],
                   'custom': []}
        result = ud.diff_record(raw, 'pamUser', PamUserObject.load(raw), current, mode=ud.MODE_OVERWRITE)
        self.assertTrue([c for c in result.changes if c.path == 'notes'])


if __name__ == '__main__':
    unittest.main()
