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
from keepercommander.importer.importer import BaseImporter
from keepercommander.record import Record
from keepercommander.recordv3 import RecordV3

# Record type definition returned by `rti -lr propertyFile` on the dev server.
PROPERTY_FILE_SCHEMA = [
    {'$ref': 'keyValuePairs'},
    {'$ref': 'oneTimeCode'},
    {'$ref': 'fileRef'},
]


def _pair(key, value='', notes=''):
    return {'key': key, 'value': value, 'notes': notes}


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
        self.assertEqual(record_types.FieldTypes['keyValuePairs'].value, _pair(''))

    def test_rti_field_type_and_sample(self):
        ft = RecordV3.get_field_type('keyValuePairs')
        self.assertEqual(ft['valueType'], 'object')
        self.assertEqual(ft['sample'], {'key': 'text', 'value': 'text', 'notes': 'text'})
        self.assertTrue(any(row[0] == 'keyValuePairs' for row in RecordV3.get_field_types()))
        errors = RecordV3.is_valid_field_data(
            {'type': 'keyValuePairs', 'value': [_pair('a', '1'), _pair('b', '', '')]})
        self.assertEqual(errors, [])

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
                         [_pair('a', '1'), _pair('b', 'true'), _pair('c', ''), _pair('d', '{"x":1}')])
        with self.assertRaises(ValueError):
            key_value_pairs.from_object([{'name': 'a'}])
        with self.assertRaises(ValueError):
            key_value_pairs.from_object('text')

    def test_parse_env_file(self):
        path = self.files.write('app.env',
                                '# comment\n'
                                'export DB_HOST=localhost\n'
                                'DB_PORT=5432 # inline comment\n'
                                'GREETING="hello # not a comment"\n'
                                "SINGLE='a b'\n"
                                'EMPTY=\n'
                                'not a pair\n')
        self.assertEqual(key_value_pairs.parse_file(path), [
            _pair('DB_HOST', 'localhost'), _pair('DB_PORT', '5432'),
            _pair('GREETING', 'hello # not a comment'), _pair('SINGLE', 'a b'), _pair('EMPTY', '')])
        dot_env = self.files.write('.env', 'A=1\n')
        self.assertEqual(key_value_pairs.parse_file(dot_env), [_pair('A', '1')])

    def test_parse_properties_file(self):
        path = self.files.write('app.properties',
                                '# comment\n! comment\n'
                                'server.port=8080\n'
                                'server.host : example.com\n'
                                'long.value = first \\\n    second\n'
                                'key\\=with\\=equals=v\n')
        self.assertEqual(key_value_pairs.parse_file(path), [
            _pair('server.port', '8080'), _pair('server.host', 'example.com'),
            _pair('long.value', 'first second'), _pair('key=with=equals', 'v')])

    def test_parse_json_file(self):
        path = self.files.write('connections.json', json.dumps({
            'connections': 'on', 'connections-recording': 'on', 'connections-override-port': 443}))
        self.assertEqual(key_value_pairs.parse_file(path), [
            _pair('connections', 'on'), _pair('connections-recording', 'on'),
            _pair('connections-override-port', '443')])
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
            self.assertEqual(key_value_pairs.parse_file(path),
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
        self.assertEqual(key_value_pairs.parse_file(path),
                         [_pair('title', 'demo'), _pair('port', '443'), _pair('db', '{"host":"x"}')])

    def test_parse_file_errors(self):
        with self.assertRaises(ValueError):
            key_value_pairs.parse_file(os.path.join(self.files.dir.name, 'missing.env'))
        with self.assertRaises(ValueError):
            key_value_pairs.parse_file(self.files.write('notes.txt', 'A=1'))

    def test_export_and_display(self):
        pairs = [_pair('connections', 'on'), _pair('port', '443', 'https')]
        field = vault.TypedField.new_field('keyValuePairs', pairs)
        self.assertEqual(list(field.get_external_value()), ['connections=on', 'port=443'])

        rec = Record()
        rec.load({'type': 'propertyFile', 'title': 'P', 'fields': [{'type': 'keyValuePairs', 'value': pairs}]},
                 version=3)
        out = io.StringIO()
        with redirect_stdout(out):
            rec.display()
        text = out.getvalue()
        self.assertIn('Key Value Pairs:', text)
        self.assertIn('connections: on', text)
        self.assertIn('port: 443  (https)', text)
        self.assertNotIn("{'key'", text)

    def test_csv_import_field(self):
        self.assertEqual(BaseImporter.import_field('keyValuePairs', 'a=1\nb=2'), [_pair('a', '1'), _pair('b', '2')])
        self.assertEqual(BaseImporter.import_field('keyValuePairs', 'a=1'), _pair('a', '1'))
        # import data must never be treated as a local file reference
        self.assertEqual(BaseImporter.import_field('keyValuePairs', '@/etc/passwd'), _pair('@/etc/passwd'))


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

    @staticmethod
    def _main_pairs(record):
        return next(f for f in record.fields if f.type == 'keyValuePairs').value

    def test_inline_pairs_go_to_main_field(self):
        for labels in (None, 'on', 'off'):
            kwargs = {'force': True}
            if labels:
                kwargs['labels'] = labels
            record = self._run_add(['keyValuePairs=connections=on; key-events=on'], **kwargs)
            self.assertIsNotNone(record, labels)
            self.assertEqual(record.type_name, 'propertyFile')
            self.assertEqual(self._main_pairs(record), [_pair('connections', 'on'), _pair('key-events', 'on')])
            self.assertEqual(record.custom, [])

    def test_json_value(self):
        record = self._run_add([
            'keyValuePairs=$JSON:[{"key": "connections", "value": "on", "notes": ""},'
            ' {"key": "typescript-recording", "value": "off"}]'], force=True)
        self.assertEqual(self._main_pairs(record),
                         [_pair('connections', 'on'), _pair('typescript-recording', 'off')])

        record = self._run_add(['keyValuePairs=$JSON:{"connections": "on"}'], force=True)
        self.assertEqual(self._main_pairs(record), [_pair('connections', 'on')])

    def test_load_from_file(self):
        path = self.files.write('connections.env', 'connections=on\nconnections-override-port=443\n')
        record = self._run_add([f'keyValuePairs=@{path}'], force=True)
        self.assertEqual(self._main_pairs(record),
                         [_pair('connections', 'on'), _pair('connections-override-port', '443')])

    def test_labeled_custom_pairs_and_totp(self):
        record = self._run_add(['keyValuePairs=a=1', 'keyValuePairs.Extra=b=2', 'oneTimeCode=$GEN',
                                'text.Owner=ops'], force=True)
        self.assertEqual(self._main_pairs(record), [_pair('a', '1')])
        extra = record.get_typed_field('keyValuePairs', 'Extra')
        self.assertIn(extra, record.custom)
        self.assertEqual(extra.value, [_pair('b', '2')])
        self.assertTrue(record.get_typed_field('oneTimeCode').get_default_value(str).startswith('otpauth://'))
        self.assertEqual(record.get_typed_field('text', 'Owner').get_default_value(str), 'ops')

        data = vault_extensions.extract_typed_record_data(record)
        kvp = next(x for x in data['fields'] if x['type'] == 'keyValuePairs')
        self.assertEqual(kvp['value'], [_pair('a', '1')])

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

    def test_nsf_add_property_file(self):
        from keepercommander.commands.nested_share_folder import NestedShareRecordAddCommand
        with mock.patch('keepercommander.commands.nested_share_folder.record_commands._nsf.create_record_v3') \
                as mock_create, \
                mock.patch.object(NestedShareRecordAddCommand, 'get_record_type_fields',
                                  return_value=list(PROPERTY_FILE_SCHEMA)):
            mock_create.return_value = {'record_uid': utils.generate_uid(), 'status': 'SUCCESS',
                                        'message': '', 'success': True, 'revision': 1}
            NestedShareRecordAddCommand().execute(
                _make_params(record_type_cache={}), title='UK-P01', record_type='propertyFile', force=True,
                fields=['keyValuePairs=connections=on; connections-recording=on', 'keyValuePairs.Extra=x=y'])

        mock_create.assert_called_once()
        data = mock_create.call_args.kwargs['record_data']
        self.assertEqual(data['type'], 'propertyFile')
        self.assertEqual([f['type'] for f in data['fields']], ['keyValuePairs', 'oneTimeCode', 'fileRef'])
        self.assertEqual(data['fields'][0]['value'],
                         [_pair('connections', 'on'), _pair('connections-recording', 'on')])
        self.assertEqual(data['custom'], [{'type': 'keyValuePairs', 'label': 'Extra', 'value': [_pair('x', 'y')]}])
