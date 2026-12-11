"""Tests for the ``keyValuePairs`` field type and the ``propertyFile`` record type."""

import io
import json
import os
import tempfile
from contextlib import redirect_stdout
from unittest import TestCase, mock

from data_vault import get_synced_params
from test_nested_share_folder import _make_params

from keepercommander import key_value_pairs, record_types, utils, vault, vault_extensions
from keepercommander.commands import record_edit
from keepercommander.importer import imp_exp
from keepercommander.importer.importer import BaseImporter
from keepercommander.importer.json.json import KeeperJsonMixin
from keepercommander.record import Record
from keepercommander.recordv3 import RecordV3

# Record type definition returned by `rti -lr propertyFile` on the dev server.
PROPERTY_FILE_SCHEMA = [
    {'$ref': 'keyValuePairs'},
    {'$ref': 'oneTimeCode'},
    {'$ref': 'fileRef'},
]

# keyValuePairs value of a record created in the Vault UI (record Yj_uTQX3lXW1Ci14VnPGxg)
UI_GROUPS = [
    {'id': 'VoVyrG2KzPVdDN1W0OhQuw', 'name': 'Variables1',
     'pairs': [{'key': 'Name1', 'value': 'UK', 'notes': ''}, {'key': 'company', 'value': 'MT', 'notes': ''}]},
    {'id': '9sJaCtDzMMc9-M4GVvw1QA', 'name': 'Variables2',
     'pairs': [{'key': 'Name2', 'value': 'Ujjwal', 'notes': ''}, {'key': 'Location', 'value': 'MH', 'notes': ''}]},
]


def _pair(key, value='', notes=''):
    return {'key': key, 'value': value, 'notes': notes}


def _named(groups):
    """Groups without their generated ids: [(name, pairs), ...]"""
    for group in groups:
        assert set(group) == {'id', 'name', 'pairs'} and len(group['id']) == 22, group
    return [(x['name'], x['pairs']) for x in groups]


def _display(value):
    rec = Record()
    rec.load({'type': 'propertyFile', 'title': 'P', 'fields': [{'type': 'keyValuePairs', 'value': value}]},
             version=3)
    out = io.StringIO()
    with redirect_stdout(out):
        rec.display()
    return out.getvalue()


class _TempFiles:
    def __init__(self):
        self.dir = tempfile.TemporaryDirectory()

    def write(self, name, content):
        path = os.path.join(self.dir.name, name)
        with open(path, 'w', encoding='utf-8') as f:
            f.write(content)
        return path

    def cleanup(self):
        self.dir.cleanup()


class TestKeyValuePairParsers(TestCase):
    def setUp(self):
        self.files = _TempFiles()

    def tearDown(self):
        self.files.cleanup()

    def test_field_type_registered(self):
        self.assertIn('keyValuePairs', record_types.FieldTypes)
        rf = record_types.RecordFields['keyValuePairs']
        self.assertEqual(rf.type, 'keyValuePairs')
        self.assertNotEqual(rf.multiple, record_types.Multiple.Never)
        self.assertEqual(record_types.FieldTypes['keyValuePairs'].value, {'id': '', 'name': '', 'pairs': []})

    def test_rti_field_type_and_sample(self):
        ft = RecordV3.get_field_type('keyValuePairs')
        self.assertEqual(ft['valueType'], 'object')
        self.assertEqual(ft['sample'], {'id': 'text', 'name': 'text', 'pairs': []})
        self.assertTrue(any(row[0] == 'keyValuePairs' for row in RecordV3.get_field_types()))
        self.assertEqual(RecordV3.is_valid_field_data({'type': 'keyValuePairs', 'value': UI_GROUPS}), [])
        self.assertNotEqual(RecordV3.is_valid_field_data(
            {'type': 'keyValuePairs', 'value': [{'id': '', 'name': '', 'pairs': 'a=1'}]}), [])

    def test_parse_text(self):
        self.assertEqual(
            key_value_pairs.parse_text('connections=on; connections-override-port=443\nurl=a=b'),
            [_pair('connections', 'on'), _pair('connections-override-port', '443'), _pair('url', 'a=b')])
        self.assertEqual(key_value_pairs.parse_text('flag'), [_pair('flag')])
        with self.assertRaises(ValueError):
            key_value_pairs.parse_text('=value')

    def test_from_object_shapes(self):
        self.assertEqual(key_value_pairs.from_object({'key': 'a', 'value': 'b'}), [_pair('a', 'b')])
        self.assertEqual(key_value_pairs.from_object([{'key': 'a', 'value': 'b', 'notes': 'n'}]),
                         [_pair('a', 'b', 'n')])
        self.assertEqual(key_value_pairs.from_object({'a': 1, 'b': True, 'c': None, 'd': {'x': 1}}),
                         [_pair('a', '1'), _pair('b', 'true'), _pair('c', ''), _pair('d.x', '1')])
        self.assertEqual(key_value_pairs.from_object({'tags': ['a', 'b'], 'empty': {}, 'none': []}),
                         [_pair('tags[0]', 'a'), _pair('tags[1]', 'b'), _pair('empty', ''), _pair('none', '')])
        with self.assertRaises(ValueError):
            key_value_pairs.from_object([{'name': 'a'}])
        with self.assertRaises(ValueError):
            key_value_pairs.from_object('text')

    def test_to_groups(self):
        self.assertEqual(_named(key_value_pairs.to_groups({'a': 1}, 'Vars')), [('Vars', [_pair('a', '1')])])
        groups = key_value_pairs.to_groups(UI_GROUPS, 'ignored')
        self.assertEqual(groups, UI_GROUPS)
        self.assertEqual(_named(key_value_pairs.to_groups({'name': 'V', 'pairs': [{'key': 'k', 'value': 'v'}]})),
                         [('V', [_pair('k', 'v')])])
        with self.assertRaises(ValueError):
            key_value_pairs.to_groups([{'name': 'x', 'pairs': [{'name': 'y'}]}])

    def test_normalize_groups(self):
        self.assertEqual(key_value_pairs.normalize_groups(UI_GROUPS), UI_GROUPS)
        self.assertEqual(_named(key_value_pairs.normalize_groups([_pair('x', 'y')] + UI_GROUPS[:1])),
                         [('', [_pair('x', 'y')]), ('Variables1', UI_GROUPS[0]['pairs'])])
        self.assertEqual(_named(key_value_pairs.normalize_groups(_pair('x'))), [('', [_pair('x')])])
        self.assertEqual(key_value_pairs.normalize_groups([]), [])

    def test_parse_env_file(self):
        path = self.files.write('app.env',
                                '# comment\n'
                                'export DB_HOST=localhost\n'
                                'DB_PORT=5432 # inline comment\n'
                                'GREETING="hello # not a comment"\n'
                                "SINGLE='a b'\n"
                                'EMPTY=\n'
                                'TABBED=x\t# tab comment\n'
                                'HASH=a#b\n'
                                'not a pair\n')
        self.assertEqual(_named(key_value_pairs.parse_file(path)), [('app.env', [
            _pair('DB_HOST', 'localhost'), _pair('DB_PORT', '5432'),
            _pair('GREETING', 'hello # not a comment'), _pair('SINGLE', 'a b'), _pair('EMPTY', ''),
            _pair('TABBED', 'x'), _pair('HASH', 'a#b')])])
        dot_env = self.files.write('.env', 'A=1\n')
        self.assertEqual(_named(key_value_pairs.parse_file(dot_env, 'Env')), [('Env', [_pair('A', '1')])])

    def test_parse_properties_file(self):
        path = self.files.write('app.properties',
                                '# comment\n! comment\n'
                                'server.port=8080\n'
                                'server.host : example.com\n'
                                'long.value = first \\\n    second\n'
                                'key\\=with\\=equals=v\n'
                                'path=C:\\\\new\\\\temp\n'
                                'unicode=caf\\u00e9\n'
                                'escaped=a\\=b\\:c\\#d\\!e\\tf\\rg\n'
                                'key\\ with\\ space\\:x = v\n')
        self.assertEqual(key_value_pairs.parse_file(path)[0]['pairs'], [
            _pair('server.port', '8080'), _pair('server.host', 'example.com'),
            _pair('long.value', 'first second'), _pair('key=with=equals', 'v'),
            _pair('path', 'C:\\new\\temp'), _pair('unicode', 'caf\u00e9'),
            _pair('escaped', 'a=b:c#d!e\tf\rg'), _pair('key with space:x', 'v')])

    def test_parse_json_file(self):
        path = self.files.write('connections.json', json.dumps({
            'connections': 'on', 'connections-recording': 'on', 'connections-override-port': 443}))
        self.assertEqual(_named(key_value_pairs.parse_file(path)), [('connections.json', [
            _pair('connections', 'on'), _pair('connections-recording', 'on'),
            _pair('connections-override-port', '443')])])
        grouped = self.files.write('grouped.json', json.dumps(UI_GROUPS))
        self.assertEqual(key_value_pairs.parse_file(grouped), UI_GROUPS)
        bad = self.files.write('bad.json', '{not json')
        with self.assertRaises(ValueError):
            key_value_pairs.parse_file(bad)

    def test_parse_yaml_file(self):
        try:
            import yaml  # noqa: F401
        except ImportError:
            self.skipTest('PyYAML not installed')
        for name in ('app.yaml', 'app.yml'):
            path = self.files.write(name, 'connections: on\nport: 443\nname: test\n')
            # YAML 1.1 reads bare "on" as boolean true
            self.assertEqual(key_value_pairs.parse_file(path)[0]['pairs'],
                             [_pair('connections', 'true'), _pair('port', '443'), _pair('name', 'test')])

    def test_parse_toml_file(self):
        try:
            import tomllib  # noqa: F401
        except ImportError:
            try:
                import tomli  # noqa: F401
            except ImportError:
                self.skipTest('No TOML parser available')
        path = self.files.write('app.toml', 'title = "demo"\nport = 443\n[db]\nhost = "x"\n')
        self.assertEqual(key_value_pairs.parse_file(path)[0]['pairs'],
                         [_pair('title', 'demo'), _pair('port', '443'), _pair('db.host', 'x')])

    def test_password_keys(self):
        for key in ('password', 'DB_PASSWORD', 'db-pass', 'pwd', 'apiKey', 'API_KEY', 'client_secret',
                    'secretKey', 'auth.token', 'PRIVATE_KEY', 'aws_access_key_id', 'passphrase'):
            self.assertTrue(key_value_pairs.is_password_key(key), key)
        for key in ('connections', 'key-events', 'connections-override-port', 'name', 'email',
                    'isActive', 'passport', 'bypass', 'keyboard', 'address.city', 'monkey'):
            self.assertFalse(key_value_pairs.is_password_key(key), key)
        plain, passwords = key_value_pairs.split_password_pairs(
            [_pair('host', 'db'), _pair('DB_PASSWORD', 's3cr3t')])
        self.assertEqual(plain, [_pair('host', 'db')])
        self.assertEqual(passwords, [_pair('DB_PASSWORD', 's3cr3t')])

    def test_parse_file_errors(self):
        with self.assertRaises(ValueError):
            key_value_pairs.parse_file(os.path.join(self.files.dir.name, 'missing.env'))
        with self.assertRaises(ValueError):
            key_value_pairs.parse_file(self.files.write('notes.txt', 'A=1'))

    def test_export_and_display(self):
        field = vault.TypedField.new_field('keyValuePairs', UI_GROUPS)
        self.assertEqual(list(field.get_external_value()), ['Name1=UK; company=MT', 'Name2=Ujjwal; Location=MH'])

        text = _display(UI_GROUPS)
        self.assertIn('Key Value Pairs:', text)
        self.assertIn('Variables1:', text)
        self.assertIn('Name1: UK', text)
        self.assertIn('Location: MH', text)
        self.assertNotIn("'pairs'", text)

        # records saved with the earlier flat layout still display
        text = _display([_pair('connections', 'on'), _pair('port', '443', 'https')])
        self.assertIn('connections: on', text)
        self.assertIn('port: 443  (https)', text)
        self.assertNotIn("{'key'", text)

    def test_csv_import_field(self):
        self.assertEqual(BaseImporter.import_field('keyValuePairs', 'a=1\nb=2'), [_pair('a', '1'), _pair('b', '2')])
        self.assertEqual(BaseImporter.import_field('keyValuePairs', 'a=1'), _pair('a', '1'))
        # import data must never be treated as a local file reference
        self.assertEqual(BaseImporter.import_field('keyValuePairs', '@/etc/passwd'), _pair('@/etc/passwd'))

    def test_json_import_stores_groups_like_vault_ui(self):
        pairs = [_pair('connections', 'on'), _pair('config', '@/etc/passwd')]
        for main_value, expected in ((pairs, [('', pairs)]), (UI_GROUPS, _named(UI_GROUPS))):
            record = KeeperJsonMixin.json_to_record({
                'title': 'PF', '$type': 'propertyFile',
                'schema': ['$keyValuePairs', '$oneTimeCode', '$fileRef'],
                'custom_fields': {'$keyValuePairs': main_value, '$keyValuePairs:Extra': [_pair('x', 'y')]}})
            data = imp_exp._construct_record_v3_data(record)
            self.assertEqual([f['type'] for f in data['fields']], ['keyValuePairs', 'oneTimeCode', 'fileRef'])
            self.assertEqual(_named(data['fields'][0]['value']), expected)
            self.assertEqual([(f['type'], f.get('label'), _named(f['value'])) for f in data['custom']],
                             [('keyValuePairs', 'Extra', [('', [_pair('x', 'y')])])])


class TestPropertyFileRecordAdd(TestCase):
    """Classic ``record-add`` with record type ``propertyFile``."""

    def setUp(self):
        mock.patch('keepercommander.api.communicate').start()
        mock.patch('keepercommander.api.communicate_rest').start()
        self.files = _TempFiles()

    def tearDown(self):
        mock.patch.stopall()
        self.files.cleanup()

    def _run_add(self, fields, **kwargs):
        params = get_synced_params()
        captured = {}
        with mock.patch.object(record_edit.RecordAddCommand, 'get_record_type_fields',
                               return_value=list(PROPERTY_FILE_SCHEMA)), \
                mock.patch('keepercommander.api.sync_down'), \
                mock.patch('keepercommander.record_management.add_record_to_folder') as ar:
            def artf(p, r, f):
                captured['record'] = r
                r.record_uid = utils.generate_uid()
            ar.side_effect = artf
            record_edit.RecordAddCommand().execute(
                params, title='UK-P01', record_type='propertyFile', fields=fields, **kwargs)
        return captured.get('record')

    def _groups(self, record):
        """Groups as the Vault UI stores them: in the main keyValuePairs field, nothing in custom."""
        self.assertFalse(any(f.type == 'keyValuePairs' and not f.label for f in record.custom))
        return _named(next(f for f in record.fields if f.type == 'keyValuePairs').value)

    @staticmethod
    def _assign(record, specs):
        command = record_edit.RecordUpdateCommand()
        command.assign_typed_fields(record, [command.parse_field(x) for x in specs])

    def _property_file_record(self, value):
        record = vault.TypedRecord()
        record.type_name = 'propertyFile'
        record.fields.extend([vault.TypedField.new_field('keyValuePairs', value),
                              vault.TypedField.new_field('oneTimeCode', None),
                              vault.TypedField.new_field('fileRef', None)])
        return record

    def test_inline_pairs_stored_like_vault_ui(self):
        for labels in (None, 'on', 'off'):
            kwargs = {'force': True}
            if labels:
                kwargs['labels'] = labels
            record = self._run_add(['keyValuePairs=connections=on; key-events=on'], **kwargs)
            self.assertIsNotNone(record, labels)
            self.assertEqual(record.type_name, 'propertyFile')
            self.assertEqual(self._groups(record), [('', [_pair('connections', 'on'), _pair('key-events', 'on')])])
            self.assertEqual(record.custom, [])

    def test_json_value(self):
        record = self._run_add([
            'keyValuePairs=$JSON:[{"key": "connections", "value": "on", "notes": ""},'
            ' {"key": "typescript-recording", "value": "off"}]'], force=True)
        self.assertEqual(self._groups(record),
                         [('', [_pair('connections', 'on'), _pair('typescript-recording', 'off')])])

        record = self._run_add(['keyValuePairs=$JSON:{"connections": "on"}'], force=True)
        self.assertEqual(self._groups(record), [('', [_pair('connections', 'on')])])

        record = self._run_add([f'keyValuePairs=$JSON:{json.dumps(UI_GROUPS)}'], force=True)
        self.assertEqual(next(f for f in record.fields if f.type == 'keyValuePairs').value, UI_GROUPS)

    def test_load_from_file(self):
        path = self.files.write('connections.env', 'connections=on\nconnections-override-port=443\n')
        record = self._run_add([f'keyValuePairs=@{path}'], force=True)
        self.assertEqual(self._groups(record),
                         [('connections.env', [_pair('connections', 'on'), _pair('connections-override-port', '443')])])

    def test_named_groups(self):
        env = self.files.write('app.env', 'Name1=UK\ncompany=MT\n')
        record = self._run_add([f'f.keyValuePairs.Variables1=@{env}', 'f.keyValuePairs.Variables2=Name2=Ujjwal; Location=MH',
                                'keyValuePairs=city=pune'], force=True)
        self.assertEqual(self._groups(record), _named(UI_GROUPS) + [('', [_pair('city', 'pune')])])

        data = vault_extensions.extract_typed_record_data(record)
        self.assertEqual(_named(data['fields'][0]['value']), self._groups(record))
        self.assertEqual(data['custom'], [])

    def test_update_replaces_group_by_name(self):
        record = self._property_file_record(json.loads(json.dumps(UI_GROUPS)))
        self._assign(record, ['f.keyValuePairs.Variables1=Name1=KR', 'f.keyValuePairs.Variables3=city=pune'])
        value = next(f for f in record.fields if f.type == 'keyValuePairs').value
        self.assertEqual(_named(value), [('Variables1', [_pair('Name1', 'KR')]), _named(UI_GROUPS)[1],
                                         ('Variables3', [_pair('city', 'pune')])])
        self.assertEqual(value[0]['id'], UI_GROUPS[0]['id'])

        self._assign(record, ['f.keyValuePairs.Variables2='])
        self.assertEqual([x['name'] for x in record.fields[0].value], ['Variables1', 'Variables3'])
        self._assign(record, ['keyValuePairs='])
        self.assertEqual(record.fields[0].value, [])

    def test_update_legacy_flat_pairs(self):
        record = self._property_file_record([_pair('a', '1')])
        self._assign(record, ['f.keyValuePairs.Vars=b=2'])
        self.assertEqual(_named(record.fields[0].value), [('', [_pair('a', '1')]), ('Vars', [_pair('b', '2')])])

    def test_labeled_custom_pairs_and_totp(self):
        record = self._run_add(['keyValuePairs=a=1', 'keyValuePairs.Extra=b=2', 'oneTimeCode=$GEN',
                                'text.Owner=ops'], force=True)
        self.assertEqual(self._groups(record), [('', [_pair('a', '1')])])
        extra = record.get_typed_field('keyValuePairs', 'Extra')
        self.assertIn(extra, record.custom)
        self.assertEqual(_named(extra.value), [('', [_pair('b', '2')])])
        self.assertTrue(record.get_typed_field('oneTimeCode').get_default_value(str).startswith('otpauth://'))
        self.assertEqual(record.get_typed_field('text', 'Owner').get_default_value(str), 'ops')

    def test_nested_json_file_is_flattened(self):
        path = self.files.write('example.json', json.dumps({
            'name': 'John Doe', 'email': 'john.doe@example.com',
            'address': {'street': '123 Maple Street', 'city': 'New York'},
            'isActive': True}))
        record = self._run_add([f'keyValuePairs=@{path}'], force=True)
        self.assertEqual(self._groups(record), [('example.json', [
            _pair('name', 'John Doe'), _pair('email', 'john.doe@example.com'),
            _pair('address.street', '123 Maple Street'), _pair('address.city', 'New York'),
            _pair('isActive', 'true')])])

    def test_password_pairs_become_password_fields(self):
        path = self.files.write('db.env', 'DB_HOST=localhost\nDB_PASSWORD=s3cr3t\nAPI_KEY=abc123\n')
        record = self._run_add([f'keyValuePairs=@{path}', 'keyValuePairs=token=t0k; mode=on'], force=True)
        self.assertEqual(self._groups(record), [('db.env', [_pair('DB_HOST', 'localhost')]),
                                                ('', [_pair('mode', 'on')])])
        for label, secret in (('db.env.DB_PASSWORD', 's3cr3t'), ('db.env.API_KEY', 'abc123'), ('token', 't0k')):
            field = record.get_typed_field('password', label)
            self.assertIsNotNone(field, label)
            self.assertIn(field, record.custom)
            self.assertEqual(field.value, [secret])

    def test_password_fields_are_masked_in_get(self):
        rec = Record()
        rec.load({'type': 'propertyFile', 'title': 'P', 'fields': [], 'custom': [
            {'type': 'password', 'label': 'DB_PASSWORD', 'value': ['s3cr3t']},
            {'type': 'password', 'label': 'API_KEY', 'value': ['abc123']}]}, version=3)
        for unmask, visible in ((False, False), (True, True)):
            out = io.StringIO()
            with redirect_stdout(out):
                rec.display(unmask=unmask)
            text = out.getvalue()
            self.assertIn('DB_PASSWORD', text)
            self.assertIn('API_KEY', text)
            self.assertEqual('s3cr3t' in text, visible)
            self.assertEqual('abc123' in text, visible)

    def test_key_value_pairs_option(self):
        args = record_edit.record_add_parser.parse_args(
            ['-t', 'T', '-rt', 'propertyFile', '--key-value-pairs', 'a=1;b=2', '-kv', 'c=3', 'text.Owner=ops'])
        self.assertEqual(record_edit.get_field_specs(vars(args)),
                         ['text.Owner=ops', 'keyValuePairs=a=1;b=2', 'keyValuePairs=c=3'])
        self.assertEqual(record_edit.record_update_parser.parse_args(['-kv', '']).key_value_pairs, [''])
        self.assertEqual(record_edit.get_field_specs({'key_value_pairs': ''}), ['keyValuePairs='])
        self.assertEqual(record_edit.get_field_specs({'fields': ['x=1']}), ['x=1'])

        path = self.files.write('app.env', 'DB_HOST=localhost\n')
        for kvp, expected in (('connections=on; key-events=on', [('', [_pair('connections', 'on'), _pair('key-events', 'on')])]),
                              ('$JSON:{"name": "John Doe"}', [('', [_pair('name', 'John Doe')])]),
                              (f'@{path}', [('app.env', [_pair('DB_HOST', 'localhost')])])):
            record = self._run_add([], force=True, key_value_pairs=kvp)
            self.assertEqual(self._groups(record), expected, kvp)

    def test_key_value_file_option(self):
        env = self.files.write('app.env', 'DB_HOST=localhost\n')
        props = self.files.write('app.properties', 'port=443\n')
        args = record_edit.record_add_parser.parse_args(
            ['-t', 'T', '-rt', 'propertyFile', '--key-value-file', env, '-kvf', f'Server={props}', '-kv', 'a=1'])
        self.assertEqual(record_edit.get_field_specs(vars(args)),
                         ['keyValuePairs=a=1', f'keyValuePairs=@{env}', f'f.keyValuePairs.Server=@{props}'])
        self.assertEqual(record_edit.record_update_parser.parse_args(['-kvf', env]).key_value_file, [env])

        record = self._run_add([], force=True, key_value_file=[env, f'Server={props}'])
        self.assertEqual(self._groups(record), [('app.env', [_pair('DB_HOST', 'localhost')]),
                                                ('Server', [_pair('port', '443')])])

    def test_no_auto_mask_option(self):
        self.assertTrue(record_edit.record_add_parser.parse_args(['--no-auto-mask']).no_auto_mask)
        self.assertFalse(record_edit.record_update_parser.parse_args([]).no_auto_mask)
        record = self._run_add(['keyValuePairs=DB_PASSWORD=s3cr3t; TOKEN_URL=https://x', 'c.password.API_KEY=k'],
                               force=True, no_auto_mask=True)
        self.assertEqual(self._groups(record), [('', [_pair('DB_PASSWORD', 's3cr3t'), _pair('TOKEN_URL', 'https://x')])])
        self.assertEqual([(f.type, f.label) for f in record.custom if f.type == 'password'], [('password', 'API_KEY')])

    def test_missing_file_aborts(self):
        with self.assertLogs(level='WARNING'):
            record = self._run_add(['keyValuePairs=@/nonexistent/dir/app.env'], force=True)
        self.assertIsNone(record)

    def test_invalid_json_aborts(self):
        with self.assertLogs(level='WARNING'):
            record = self._run_add(['keyValuePairs=$JSON:[{"name": "x"}]'], force=True)
        self.assertIsNone(record)


class TestPropertyFileNsfRecordAdd(TestCase):
    """``nsf-record-add`` with record type ``propertyFile``."""

    def setUp(self):
        mock.patch('keepercommander.api.communicate_rest').start()
        mock.patch('keepercommander.api.communicate').start()

    def tearDown(self):
        mock.patch.stopall()

    @staticmethod
    def _nsf_add(**kwargs):
        from keepercommander.commands.nested_share_folder import NestedShareRecordAddCommand
        with mock.patch('keepercommander.commands.nested_share_folder.record_commands._nsf.create_record_v3') \
                as mock_create, \
                mock.patch.object(NestedShareRecordAddCommand, 'get_record_type_fields',
                                  return_value=list(PROPERTY_FILE_SCHEMA)):
            mock_create.return_value = {'record_uid': utils.generate_uid(), 'status': 'SUCCESS',
                                        'message': '', 'success': True, 'revision': 1}
            NestedShareRecordAddCommand().execute(
                _make_params(record_type_cache={}), record_type='propertyFile', force=True, **kwargs)
        mock_create.assert_called_once()
        return mock_create.call_args.kwargs['record_data']

    def test_nsf_add_property_file(self):
        data = self._nsf_add(title='UK-P01', fields=[
            'f.keyValuePairs.Variables1=connections=on; connections-recording=on; admin_password=pw1',
            'keyValuePairs.Extra=x=y'])
        self.assertEqual(data['type'], 'propertyFile')
        self.assertEqual([f['type'] for f in data['fields']], ['keyValuePairs', 'oneTimeCode', 'fileRef'])
        self.assertEqual(_named(data['fields'][0]['value']), [
            ('Variables1', [_pair('connections', 'on'), _pair('connections-recording', 'on')])])
        self.assertEqual([(f['type'], f['label']) for f in data['custom']],
                         [('password', 'Variables1.admin_password'), ('keyValuePairs', 'Extra')])
        self.assertEqual(data['custom'][0]['value'], ['pw1'])

    def test_nsf_key_value_pairs_option(self):
        from keepercommander.commands.nested_share_folder.parsers import (
            nested_share_record_add_parser, nested_share_record_update_parser)
        args = nested_share_record_add_parser.parse_args(
            ['-t', 'T', '-rt', 'propertyFile', '--folder', 'W8I37IrHUBPzKuAyRPYRlQ', '-kv', 'a=1;b=2'])
        self.assertEqual(args.key_value_pairs, ['a=1;b=2'])
        self.assertEqual(nested_share_record_update_parser.parse_args(
            ['-r', 'x', '--key-value-pairs', 'c=3']).key_value_pairs, ['c=3'])
        self.assertEqual(nested_share_record_add_parser.parse_args(
            ['-t', 'T', '--key-value-file', 'example.json', '-kvf', 'Vars=app.env']).key_value_file,
            ['example.json', 'Vars=app.env'])
        self.assertEqual(nested_share_record_update_parser.parse_args(
            ['-r', 'x', '-kvf', 'app.env']).key_value_file, ['app.env'])

        data = self._nsf_add(title='T', key_value_pairs=['name=JohnDoe;email=john.doe@example.com',
                                                         '$JSON:' + json.dumps(UI_GROUPS)])
        self.assertEqual(_named(data['fields'][0]['value']),
                         [('', [_pair('name', 'JohnDoe'), _pair('email', 'john.doe@example.com')])] + _named(UI_GROUPS))
        self.assertEqual(data['custom'], [])
