"""Property File (propertyFile / keyValuePairs) data model, parsers, record-add integration, the
``property-file`` commands and the Universal Secret Sync skipped-record reporting (KC-1599)."""

import io
import json
import os
import tempfile
from contextlib import redirect_stdout
from unittest import TestCase, mock

from keepercommander import property_file as pf
from keepercommander import record_types, utils, vault, vault_extensions
from keepercommander.commands import property_file as pf_cmd
from keepercommander.commands import record_edit
from keepercommander.commands.universalsecretsync import (PAMUniversalSyncRunCommand, format_skipped_record,
                                                          get_skipped_records)
from keepercommander.error import CommandError
from keepercommander.record import Record

from data_vault import get_synced_params
from property_file_parity_cases import CASES
from property_file_duplicate_cases import CASES as DUPLICATE_CASES


def make_record(value=None, custom=None, record_type='propertyFile', extra_fields=None):
    record = vault.TypedRecord()
    record.type_name = record_type
    record.title = 'PF'
    record.record_uid = utils.generate_uid()
    record.revision = 7
    if value is not None:
        record.fields.append(vault.TypedField.new_field('keyValuePairs', value, ''))
    for field in extra_fields or []:
        record.fields.append(field)
    for field in custom or []:
        record.custom.append(field)
    return record


def block(block_id, name='', *pairs):
    return {'id': block_id, 'name': name, 'pairs': [pf.new_pair(k, v, n) for k, v, n in pairs]}


class TestDataModel(TestCase):
    def test_parse_blocks_keeps_well_formed_and_fills_defaults(self):
        stored = json.loads(json.dumps([
            {'id': 'a', 'name': 'Prod', 'pairs': [{'key': 'K', 'value': 'v', 'notes': 'n'}]},
            {'id': 'b', 'pairs': [{'key': 'K'}]},
        ]))
        self.assertEqual(pf.parse_blocks(stored), [
            {'id': 'a', 'name': 'Prod', 'pairs': [{'key': 'K', 'value': 'v', 'notes': 'n'}]},
            {'id': 'b', 'name': '', 'pairs': [{'key': 'K', 'value': '', 'notes': ''}]},
        ])

    def test_parse_blocks_drops_malformed_and_repeated_ids(self):
        stored = [None, 'text', [], {'name': 'no id', 'pairs': []}, {'id': '', 'pairs': []},
                  {'id': 'x', 'pairs': 'nope'},
                  {'id': 'a', 'pairs': [None, {'value': 'no key'}, {'key': 'K', 'value': 1}]},
                  {'id': 'a', 'pairs': []}]
        self.assertEqual(pf.parse_blocks(stored), [{'id': 'a', 'name': '', 'pairs': [pf.new_pair('K', '', '')]}])
        self.assertEqual(pf.parse_blocks(None), [])
        self.assertEqual(pf.parse_blocks({'id': 'a', 'pairs': []}), [])

    def test_has_data_counts_malformed_elements(self):
        self.assertFalse(pf.has_data([]))
        self.assertFalse(pf.has_data([{'id': 'a', 'name': '', 'pairs': []}]))
        self.assertTrue(pf.has_data([{'id': 'a', 'name': 'x', 'pairs': []}]))
        self.assertTrue(pf.has_data([{'key': 'legacy', 'value': 'v'}]))

    def test_find_field_prefers_fields_over_custom(self):
        record = make_record([block('f')], custom=[vault.TypedField.new_field('keyValuePairs', [block('c')])])
        self.assertEqual([b['id'] for b in pf.get_record_blocks(record)], ['f'])
        record = make_record(custom=[vault.TypedField.new_field('keyValuePairs', [block('c')])])
        self.assertEqual([b['id'] for b in pf.get_record_blocks(record)], ['c'])

    def test_ensure_field_adds_default_block(self):
        record = make_record()
        field = pf.ensure_field(record)
        self.assertIs(record.fields[0], field)
        self.assertEqual(len(field.value), 1)
        self.assertEqual(field.value[0]['pairs'], [])
        self.assertTrue(field.value[0]['id'])
        self.assertNotIn('#', field.value[0]['id'])

    def test_ensure_field_moves_custom_field_and_keeps_content(self):
        legacy = [{'key': 'OLD', 'value': '1'}]
        record = make_record(custom=[vault.TypedField.new_field('keyValuePairs', legacy, 'x')])
        field = pf.ensure_field(record)
        self.assertEqual(record.custom, [])
        self.assertEqual(field.value, legacy)    # never rewritten
        self.assertEqual(field.label, '')

    def test_ensure_field_on_other_types_drops_only_empty_custom_fields(self):
        empty = vault.TypedField.new_field('keyValuePairs', [block('e')])
        full = vault.TypedField.new_field('keyValuePairs', [block('f', '', ('K', 'v', ''))])
        record = make_record(record_type='login', custom=[empty, full])
        self.assertIsNone(pf.ensure_field(record))
        self.assertEqual(record.custom, [full])

    def test_legacy_detection_and_editing_refused(self):
        text_field = vault.TypedField.new_field('text', ['[{"label": "A", "value": "1"}]', 'BARE'], 'keyValuePairs')
        record = make_record([block('a'), {'key': 'FLAT', 'value': 'x'}], custom=[text_field])
        legacy = pf.find_legacy_data(record)
        self.assertEqual([p['key'] for p in legacy.pairs], ['FLAT', 'A', 'BARE'])
        self.assertEqual(legacy.text_fields, [text_field])
        with self.assertRaises(pf.PropertyFileError):
            pf.require_editable_blocks(record)

    def test_migrate_legacy(self):
        text_field = vault.TypedField.new_field('text', ['{"label": "A", "value": "1"}'], 'keyValuePairs')
        record = make_record([block('a'), {'key': 'FLAT', 'value': 'x', 'notes': 'n'},
                              {'name': 'no id', 'pairs': [{'key': 'G', 'value': 'g'}]}, 42],
                             custom=[text_field])
        stats = pf.migrate_legacy(record)
        self.assertEqual(stats, {'variables': 2, 'groups': 1, 'text_fields': 1, 'dropped': 1})
        self.assertEqual(record.custom, [])
        blocks = pf.get_record_blocks(record)
        self.assertEqual(blocks[0]['id'], 'a')
        self.assertEqual([p['key'] for p in blocks[0]['pairs']], ['FLAT', 'A'])    # empty first group reused
        self.assertEqual(blocks[1]['name'], 'no id')
        self.assertTrue(pf.is_well_formed(record.fields[0].value))
        self.assertFalse(pf.find_legacy_data(record))

    def test_set_field_blocks_keeps_one_group(self):
        field = vault.TypedField.new_field('keyValuePairs', [block('a')])
        pf.set_field_blocks(field, [])
        self.assertEqual(len(field.value), 1)
        self.assertNotEqual(field.value[0]['id'], 'a')

    def test_extract_typed_field_stores_value_as_written(self):
        value = [block('a', 'n', ('K', 'v', '')), {'key': 'legacy'}]
        field = vault.TypedField.new_field('keyValuePairs', value)
        self.assertEqual(vault_extensions.extract_typed_field(field), {'type': 'keyValuePairs', 'value': value})
        self.assertIn('keyValuePairs', record_types.RecordFields)


class TestOperations(TestCase):
    def test_upsert_keeps_existing_variables(self):
        # KC-1590: adding a variable must not overwrite the existing ones
        pairs = [pf.new_pair('A', '1', 'note a'), pf.new_pair('B', '2')]
        result, updated, added = pf.upsert_pairs(pairs, [{'key': 'C', 'value': '3'}])
        self.assertEqual([(p['key'], p['value']) for p in result], [('A', '1'), ('B', '2'), ('C', '3')])
        self.assertEqual((updated, added), (0, 1))

    def test_upsert_updates_in_place_and_keeps_notes(self):
        pairs = [pf.new_pair('A', '1', 'keep'), pf.new_pair('B', '2', 'old')]
        result, updated, added = pf.upsert_pairs(pairs, [{'key': ' A ', 'value': 'x', 'notes': None},
                                                        {'key': 'B', 'notes': 'new'}])
        self.assertEqual(result, [pf.new_pair('A', 'x', 'keep'), pf.new_pair('B', '2', 'new')])
        self.assertEqual((updated, added), (2, 0))

    def test_remove_and_rename(self):
        pairs = [pf.new_pair('A', '1'), pf.new_pair('B', '2', 'n')]
        result, missing = pf.remove_pairs(pairs, ['A', 'Z'])
        self.assertEqual(result, [pf.new_pair('B', '2', 'n')])
        self.assertEqual(missing, ['Z'])
        self.assertEqual(pf.rename_pair(pairs, 'B', 'C')[1], pf.new_pair('C', '2', 'n'))
        with self.assertRaises(pf.PropertyFileError):
            pf.rename_pair(pairs, 'B', 'A')
        with self.assertRaises(pf.PropertyFileError):
            pf.rename_pair(pairs, 'Z', 'Y')
        with self.assertRaises(pf.PropertyFileError):
            pf.rename_pair(pairs, 'A', '  ')

    def test_imported_variables_matches_vault(self):
        existing = [pf.new_pair('A', '1'), pf.new_pair('B', '2'), pf.new_pair('C', '3')]
        incoming = [pf.new_pair('B', 'b'), pf.new_pair('D', 'd')]
        self.assertEqual(pf.imported_variables(existing, incoming, 'replace'), incoming)
        merged = pf.imported_variables(existing, incoming, 'merge', ['C'])
        self.assertEqual([(p['key'], p['value']) for p in merged], [('A', '1'), ('B', 'b'), ('D', 'd')])

    def test_find_block_index(self):
        blocks = [block('id1', 'Prod'), block('id2', 'dev'), block('id3', 'Dup'), block('id4', 'Dup')]
        self.assertEqual(pf.find_block_index(blocks, None), 0)
        self.assertEqual(pf.find_block_index(blocks, 'id2'), 1)
        self.assertEqual(pf.find_block_index(blocks, 'Prod'), 0)
        self.assertEqual(pf.find_block_index(blocks, 'DEV'), 1)
        with self.assertRaises(pf.PropertyFileError) as ctx:
            pf.find_block_index(blocks, 'Dup')
        self.assertIn('id3', str(ctx.exception))
        with self.assertRaises(pf.PropertyFileError):
            pf.find_block_index(blocks, 'missing')

    def test_check_pairs(self):
        pf.check_pairs([pf.new_pair('A', '1'), pf.new_pair('B', '1')])
        with self.assertRaises(pf.PropertyFileError):
            pf.check_pairs([pf.new_pair('A', '1'), pf.new_pair('A', '2')])
        with self.assertRaises(pf.PropertyFileError):
            pf.check_pairs([pf.new_pair(' ', '1')])

    def test_collapse_identical(self):
        self.assertEqual(pf.collapse_identical([{'key': ' A ', 'value': '1'}, {'key': 'A', 'value': '1'},
                                                {'key': 'A', 'value': '2'}, {'key': '', 'value': 'x'}]),
                         [pf.new_pair('A', '1'), pf.new_pair('A', '2')])

    def test_collapse_compares_with_the_first_value_like_the_vault(self):
        # collapseIdenticalKeyDuplicates only drops a repeat equal to the FIRST value of that name
        pairs = [pf.new_pair('A', '1'), pf.new_pair('A', '2'), pf.new_pair('A', '2'), pf.new_pair('A', '1', 'n')]
        self.assertEqual(pf.collapse_identical(pairs), [pf.new_pair('A', '1'), pf.new_pair('A', '2'), pf.new_pair('A', '2')])
        # values are compared exactly here; "1 " is a different value (the dialogs compare trimmed values)
        self.assertEqual(len(pf.collapse_identical([pf.new_pair('A', '1'), pf.new_pair('A', '1 ')])), 2)


class TestVaultDuplicateHandling(TestCase):
    """Golden output of the Vault's KVPDuplicateModal functions on random inputs (see the fixture header)."""

    def test_matches_vault_on_every_case(self):
        for i, case in enumerate(DUPLICATE_CASES):
            with self.subTest(case=i):
                existing, imported = case['existing'], case['imported']
                _, conflicts = pf.detect_import_conflicts(imported, existing)
                self.assertEqual([c['key'] for c in conflicts], case['conflict_keys'])
                self.assertEqual([c['key'] for c in pf.build_inline_conflicts(pf.collapse_identical(existing))],
                                 case['inline_conflict_keys'])
                self.assertEqual(pf.import_like_vault_ui(existing, imported, 'keep-existing'), case['import_keep_existing'])
                self.assertEqual(pf.import_like_vault_ui(existing, imported, 'keep-imported'), case['import_keep_imported'])
                self.assertEqual(pf.resolve_inline_duplicates(existing, 'first')[0], case['resolve_first'])
                self.assertEqual(pf.resolve_inline_duplicates(existing, 'last')[0], case['resolve_last'])

    def test_fixture_covers_the_interesting_cases(self):
        self.assertGreater(sum(1 for c in DUPLICATE_CASES if c['conflict_keys']), 100)
        self.assertGreater(sum(1 for c in DUPLICATE_CASES if c['inline_conflict_keys']), 50)

    def test_import_dialog_rules(self):
        existing = [pf.new_pair('A', '1', 'keep me'), pf.new_pair('B', '2')]
        # same value (even with trailing spaces) as an existing variable: nothing asked, existing kept with its note
        self.assertEqual(pf.import_like_vault_ui(existing, [pf.new_pair('A', '1 ', 'other')]), existing)
        # repeated in the file with the same value and new to the group: one copy added
        self.assertEqual(pf.import_like_vault_ui(existing, [pf.new_pair('C', '3'), pf.new_pair('C', '3')]),
                         existing + [pf.new_pair('C', '3')])
        # different value: the Vault asks; Commander fails unless a policy is given, naming keys only
        with self.assertRaises(pf.PropertyFileError) as ctx:
            pf.import_like_vault_ui(existing, [pf.new_pair('A', 'secret-new')])
        self.assertIn('A', str(ctx.exception))
        self.assertNotIn('secret-new', str(ctx.exception))
        # a resolved variable moves to the end, then the non-conflicting imports follow
        self.assertEqual(pf.import_like_vault_ui(existing, [pf.new_pair('A', '9', 'n9'), pf.new_pair('D', '4')], 'keep-imported'),
                         [pf.new_pair('B', '2'), pf.new_pair('A', '9', 'n9'), pf.new_pair('D', '4')])
        self.assertEqual(pf.import_like_vault_ui(existing, [pf.new_pair('A', '9')], 'keep-existing'),
                         [pf.new_pair('B', '2'), pf.new_pair('A', '1', 'keep me')])

    def test_persist_refuses_conflicting_repeats(self):
        self.assertEqual(pf.persist_pairs([pf.new_pair(' A ', '1'), pf.new_pair('A', '1'), pf.new_pair('', 'x')]),
                         [pf.new_pair('A', '1')])
        with self.assertRaises(pf.PropertyFileError) as ctx:
            pf.persist_pairs([pf.new_pair('A', 'secret-1'), pf.new_pair('A', 'secret-2')])
        self.assertIn('resolve-duplicates', str(ctx.exception))
        self.assertNotIn('secret', str(ctx.exception).replace('resolve-duplicates', ''))

    def test_lenient_reader(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: [os.remove(os.path.join(tmp, f)) for f in os.listdir(tmp)] and os.rmdir(tmp))

        def write(name, content):
            path = os.path.join(tmp, name)
            with open(path, 'w') as f:
                f.write(content)
            return path

        pairs, warnings, fmt = pf.read_file_lenient(write('a.env', 'A=1\nnot a line\nA=2\n'))
        self.assertEqual((fmt, [p['value'] for p in pairs]), ('env', ['1', '2']))    # repeats kept for the dialog
        self.assertEqual(len(warnings), 1)
        self.assertIn('Line 2', warnings[0])
        for name, content in (('e.env', '  \n'), ('m.json', '<html><body>'), ('j.json', '{bad')):
            with self.subTest(name=name), self.assertRaises(pf.PropertyFileError):
                pf.read_file_lenient(write(name, content))

    def test_blocks_from_json_value(self):
        blocks = pf.blocks_from_json_value([{'name': ' prod ', 'pairs': [{'key': 'PORT', 'value': 443}]},
                                            {'id': 'keep', 'pairs': []}])
        self.assertEqual(blocks[0]['name'], 'prod')
        self.assertEqual(blocks[0]['pairs'], [pf.new_pair('PORT', '443')])
        self.assertTrue(blocks[0]['id'])
        self.assertEqual(blocks[1]['id'], 'keep')

        [single] = pf.blocks_from_json_value({'PORT': 443, 'db': {'host': 'h'}, 'on': True})
        self.assertEqual(single['pairs'], [pf.new_pair('PORT', '443'), pf.new_pair('db.host', 'h'),
                                           pf.new_pair('on', 'true')])
        [single] = pf.blocks_from_json_value([{'key': 'A', 'value': 'x', 'notes': 'n'}])
        self.assertEqual(single['pairs'], [pf.new_pair('A', 'x', 'n')])

        [single] = pf.blocks_from_json_value([{'key': 'A', 'value': '1'}, {'key': ' A', 'value': '1'}])
        self.assertEqual(single['pairs'], [pf.new_pair('A', '1')])     # identical repeat collapses, as on Vault save

        for bad in ([{'id': 'x', 'pairs': []}, {'id': 'x', 'pairs': []}],
                    [{'id': 'a#b', 'pairs': []}],
                    {'A': [1, 2]},
                    [{'key': 'A', 'value': '1'}, {'key': 'A', 'value': '2'}]):
            with self.subTest(bad=bad), self.assertRaises(pf.PropertyFileError):
                pf.blocks_from_json_value(bad)


class TestParserParity(TestCase):
    """Output of the Python parsers must match the Vault's, case for case."""

    def test_parity_with_vault_parsers(self):
        for case in CASES:
            with self.subTest(fmt=case['fmt'], source=case['source'], content=case['content'][:40]):
                result = pf.parse_content(case['fmt'], case['content'])
                if case['lenient']['ok']:
                    self.assertTrue(result.ok)
                    self.assertEqual([{'key': p['key'], 'value': p['value'], 'notes': p.get('notes', '')}
                                      for p in result.pairs], case['lenient']['pairs'])
                else:
                    self.assertFalse(result.ok)
                self.assertEqual([i['code'] for i in result.issues], case['lenient']['issues'])

                expected = case['strict']
                try:
                    actual = {'ok': True, 'variables': pf.parse_strict(case['fmt'], case['content'])}
                except pf.PropertyFileContentError as e:
                    actual = {'ok': False, 'errors': [{k: v for k, v in (('code', x['code']), ('line', x.get('line')),
                                                                         ('index', x.get('index'))) if v is not None}
                                                      for x in e.errors]}
                if case['fmt'] == 'toml' and not expected['ok']:
                    # TOML syntax-error line numbers are specific to each parser library
                    strip = lambda r: [{'code': e['code']} for e in r['errors']]
                    self.assertEqual(strip(actual), strip(expected))
                else:
                    self.assertEqual(actual, expected)

    def test_import_keeps_secret_looking_keys_in_the_group(self):
        # KC-1589: the same file must produce the same variables as the Vault, nothing moved elsewhere
        variables = pf.parse_strict('env', 'DB_PASSWORD=s3cret\nAPI_KEY=k\nHOST=h\n')
        self.assertEqual([v['key'] for v in variables], ['DB_PASSWORD', 'API_KEY', 'HOST'])

    def test_strict_errors_carry_positions_not_values(self):
        with self.assertRaises(pf.PropertyFileContentError) as ctx:
            pf.parse_strict('env', 'A=secret-one\nnot a pair secret-two\nA=secret-three\n')
        self.assertEqual([(e['code'], e.get('line')) for e in ctx.exception.errors],
                         [('missing_separator', 2), ('duplicate_key', 3)])
        self.assertNotIn('secret', str(ctx.exception))

    def test_strict_limits(self):
        for content, code in (('A=' + 'x' * (pf.MAX_IMPORT_CONTENT_BYTES + 1), 'too_large'),
                              ('A=\u0000', 'binary_content'), ('A=\ufffd', 'binary_content'),
                              ('<!DOCTYPE html>\n<html>', 'markup_content'), ('# only\n', 'empty_content')):
            with self.subTest(code=code), self.assertRaises(pf.PropertyFileContentError) as ctx:
                pf.parse_strict('env', content)
            self.assertEqual(ctx.exception.errors[0]['code'], code)

    def test_format_for_file(self):
        self.assertEqual(pf.format_for_file('/x/.env'), 'env')
        self.assertEqual(pf.format_for_file('/x/.env.local'), 'env')
        self.assertEqual(pf.format_for_file('app.yml'), 'yaml')
        self.assertEqual(pf.format_for_file('APP.TOML'), 'toml')
        self.assertIsNone(pf.format_for_file('notes.txt'))

    def test_read_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'app.properties')
            with open(path, 'wb') as f:
                f.write(b'\xef\xbb\xbf# note\nkey = value\n')
            variables, fmt = pf.read_file(path)
            self.assertEqual(fmt, 'properties')
            self.assertEqual(variables, [pf.new_pair('key', 'value', 'note')])
            with self.assertRaises(pf.PropertyFileError):
                pf.read_file(os.path.join(tmp, 'unknown.txt'))
            with self.assertRaises(pf.PropertyFileError):
                pf.read_file(os.path.join(tmp, 'missing.env'))


class TestOutputRoundTrip(TestCase):
    PAIRS = [pf.new_pair('PLAIN', 'value'), pf.new_pair('SPACED', ' a b ', 'two\nlines'),
             pf.new_pair('QUOTES', 'say "hi" #not-a-comment'), pf.new_pair('PATH', 'C:\\dir\\new'),
             pf.new_pair('MULTI', 'l1\nl2\tt'), pf.new_pair('EMPTY', ''), pf.new_pair('B64PAD', '=='),
             pf.new_pair('EQ', '=x'), pf.new_pair('COLON', ':x'), pf.new_pair('URL', 'a=b&c=d')]

    def test_env_round_trip(self):
        self.assertEqual(pf.parse_strict('env', pf.to_env(self.PAIRS)), self.PAIRS)

    def test_properties_round_trip(self):
        pairs = self.PAIRS + [pf.new_pair('key with=:chars', ' lead')]
        self.assertEqual(pf.parse_strict('properties', pf.to_properties(pairs)), pairs)

    def test_json_round_trip(self):
        self.assertEqual(pf.parse_strict('json', pf.to_json_pairs(self.PAIRS)), self.PAIRS)

    def test_display_masks_values(self):
        lines = pf.display_lines([block('id1', 'prod', ('A', 'secret', 'a note'), ('B', '', ''))])
        text = '\n'.join(lines)
        self.assertIn('prod', text)
        self.assertIn('id1', text)
        self.assertNotIn('secret', text)
        self.assertIn(pf.MASK, text)
        self.assertIn('# a note', text)
        self.assertIn('secret', '\n'.join(pf.display_lines([block('id1', '', ('A', 'secret', ''))], unmask=True)))

    def test_record_display(self):
        record = Record('uid')
        record.load({'type': 'propertyFile', 'title': 'PF', 'fields': [
            {'type': 'keyValuePairs', 'value': [block('g1', 'prod', ('A', 'secret', ''))]}]}, version=3)
        out = io.StringIO()
        with redirect_stdout(out):
            record.display(unmask=False)
        self.assertIn('Variables', out.getvalue())
        self.assertIn('g1', out.getvalue())
        self.assertNotIn('secret', out.getvalue())


class _Mixin(record_edit.RecordEditMixin):
    def __init__(self):
        record_edit.RecordEditMixin.__init__(self)


class TestRecordEditIntegration(TestCase):
    TEMPLATE = [{'$ref': 'keyValuePairs'}, {'$ref': 'oneTimeCode'}, {'$ref': 'fileRef'}]

    def _add(self, fields, record_type='propertyFile', template=None):
        captured = {}
        cmd = record_edit.RecordAddCommand()
        with mock.patch.object(record_edit.RecordAddCommand, 'get_record_type_fields',
                               return_value=list(template or self.TEMPLATE)), \
                mock.patch('keepercommander.commands.record_edit.RecordTypeEnforcer.enforce'), \
                mock.patch('keepercommander.commands.record_edit.FolderMixin.resolve_folder', return_value=''), \
                mock.patch('keepercommander.api.sync_down'), \
                mock.patch('keepercommander.record_management.add_record_to_folder') as add:
            add.side_effect = lambda p, r, f: captured.setdefault('record', r)
            cmd.execute(get_synced_params(), title='PF', record_type=record_type, fields=fields, force=True,
                        labels='off')
        return captured.get('record'), cmd

    def test_record_add_creates_default_group(self):
        record, _ = self._add([])
        blocks = pf.get_record_blocks(record)
        self.assertEqual(len(blocks), 1)
        self.assertEqual(blocks[0]['pairs'], [])
        self.assertEqual(record.fields[0].type, 'keyValuePairs')

    def test_record_add_without_template_field_still_gets_one(self):
        record, _ = self._add([], template=[{'$ref': 'oneTimeCode'}])
        self.assertEqual(record.fields[0].type, 'keyValuePairs')
        self.assertEqual(len(pf.get_record_blocks(record)), 1)

    def test_record_add_json_groups(self):
        value = json.dumps([{'name': 'prod', 'pairs': [{'key': 'PORT', 'value': '443'}]}])
        record, _ = self._add([f'keyValuePairs=$JSON:{value}'])
        [group] = pf.get_record_blocks(record)
        self.assertEqual(group['name'], 'prod')
        self.assertEqual(group['pairs'], [pf.new_pair('PORT', '443')])
        self.assertEqual([x.type for x in record.custom], [])      # never a legacy text field

    def test_record_add_json_map_becomes_one_group(self):
        record, _ = self._add(['keyValuePairs=$JSON:{"a": "on"}'])
        self.assertEqual(pf.get_record_blocks(record)[0]['pairs'], [pf.new_pair('a', 'on')])

    def test_record_add_json_keeps_number_source_text(self):
        record, _ = self._add(['keyValuePairs=$JSON:{"n": 1e2, "f": 1.50, "big": 12345678901234567890}'])
        self.assertEqual([p['value'] for p in pf.get_record_blocks(record)[0]['pairs']],
                         ['1e2', '1.50', '12345678901234567890'])

    def test_record_add_json_object_is_a_map_like_the_vault(self):
        record, _ = self._add(['keyValuePairs=$JSON:{"key": "A", "value": "1"}'])
        self.assertEqual(pf.get_record_blocks(record)[0]['pairs'], [pf.new_pair('key', 'A'), pf.new_pair('value', '1')])

    def test_record_add_rejects_plain_text_and_other_types(self):
        record, cmd = self._add(['keyValuePairs=A=1'])
        self.assertIsNone(record)
        record, cmd = self._add(['keyValuePairs=$JSON:{"a": "1"}'], record_type='login',
                                template=[{'$ref': 'login'}])
        self.assertIsNone(record)

    def test_update_clear_leaves_default_group(self):
        record = make_record([block('a', '', ('K', 'v', ''))])
        mixin = _Mixin()
        mixin.assign_typed_fields(record, [record_edit.RecordEditMixin.parse_field('keyValuePairs=')])
        [group] = pf.get_record_blocks(record)
        self.assertNotEqual(group['id'], 'a')
        self.assertEqual(group['pairs'], [])

    def test_update_other_fields_keeps_legacy_value(self):
        legacy = [{'key': 'FLAT', 'value': 'x'}]
        record = make_record(legacy)
        mixin = _Mixin()
        mixin.assign_typed_fields(record, [record_edit.RecordEditMixin.parse_field('text.Other=1')])
        self.assertEqual(record.fields[0].value, legacy)


class TestPropertyFileCommands(TestCase):
    def setUp(self):
        self.params = mock.MagicMock()
        self.params.sync_data = False
        self.record = make_record([block('g1', 'prod', ('A', '1', 'note a'), ('B', '2', '')),
                                   block('g2', 'dev', ('A', 'x', ''))])
        self.saved = []
        target = pf_cmd._Target(self.record.record_uid, False)
        patches = [
            mock.patch.object(pf_cmd, '_resolve', return_value=target),
            mock.patch.object(pf_cmd, '_load', side_effect=lambda *a: self.record),
            mock.patch.object(pf_cmd, '_save', side_effect=self._save),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def _save(self, params, target, record, revision=None):
        self.saved.append(json.loads(json.dumps(record.fields[0].value)))
        return True, ''

    def blocks(self):
        return pf.get_record_blocks(self.record)

    def run_cmd(self, verb, **kwargs):
        cls = type(pf_cmd.PropertyFileCommand()._commands[verb])
        return cls().execute(self.params, record='PF', **kwargs)

    def test_set_adds_without_overwriting(self):
        self.run_cmd('set', variables=['C=3'])
        self.assertEqual([(p['key'], p['value'], p['notes']) for p in self.blocks()[0]['pairs']],
                         [('A', '1', 'note a'), ('B', '2', ''), ('C', '3', '')])
        self.assertEqual(self.blocks()[1]['pairs'], [pf.new_pair('A', 'x')])
        self.assertTrue(self.params.sync_data)

    def test_command_line_allows_options_between_arguments(self):
        self.params.environment_variables = {}
        pf_cmd.PropertyFileCommand().execute_args(self.params, 'set PF --group dev A=y --note A=n "SP= x "')
        self.assertEqual(self.blocks()[1]['pairs'], [pf.new_pair('A', 'y', 'n'), pf.new_pair('SP', ' x ')])

    def test_set_by_group_and_notes(self):
        self.run_cmd('set', group='dev', variables=['A=y', 'NEW=$BASE64:' + 'IHNwYWNlZCA='],
                     notes_for=['A=changed'])
        self.assertEqual(self.blocks()[1]['pairs'], [pf.new_pair('A', 'y', 'changed'), pf.new_pair('NEW', ' spaced ')])
        with self.assertRaises(CommandError):
            self.run_cmd('set', notes_for=['MISSING=n'])

    def test_unset_and_rename(self):
        self.run_cmd('unset', keys=['A'])
        self.assertEqual([p['key'] for p in self.blocks()[0]['pairs']], ['B'])
        self.run_cmd('rename-key', old_key='B', new_key='C')
        self.assertEqual(self.blocks()[0]['pairs'], [pf.new_pair('C', '2')])
        with self.assertRaises(CommandError):
            self.run_cmd('unset', keys=['NOPE'])

    def test_group_add_rename_remove(self):
        new_id = self.run_cmd('group-add', name='stage', variables=['S=1'], notes_for=['S=n'])
        self.assertEqual(self.blocks()[2], {'id': new_id, 'name': 'stage', 'pairs': [pf.new_pair('S', '1', 'n')]})
        self.run_cmd('group-rename', group=new_id, name='staging')
        self.assertEqual(self.blocks()[2]['name'], 'staging')
        self.run_cmd('group-remove', group='g1')
        self.assertEqual([b['id'] for b in self.blocks()], ['g2', new_id])
        self.run_cmd('group-remove', all=True)
        [default] = self.blocks()
        self.assertEqual((default['name'], default['pairs']), ('', []))
        self.assertNotIn(default['id'], ('g1', 'g2', new_id))

    def test_group_ids_never_change(self):
        self.run_cmd('set', group='prod', variables=['Z=1'])
        self.run_cmd('group-rename', group='g2', name='other')
        self.assertEqual([b['id'] for b in self.blocks()], ['g1', 'g2'])

    def _file(self, name, content):
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: [os.remove(os.path.join(tmp, f)) for f in os.listdir(tmp)] and os.rmdir(tmp))
        path = os.path.join(tmp, name)
        with open(path, 'w') as f:
            f.write(content)
        return path

    def test_import_replace_merge_and_new_group(self):
        path = self._file('app.env', '# b note\nB=bb\nD=dd\n')
        self.run_cmd('import', files=[path], mode='merge', remove_keys=['A'])
        self.assertEqual(self.blocks()[0]['pairs'], [pf.new_pair('B', 'bb', 'b note'), pf.new_pair('D', 'dd')])
        self.run_cmd('import', files=[path], group='dev')
        self.assertEqual([p['key'] for p in self.blocks()[1]['pairs']], ['B', 'D'])
        group_id = self.run_cmd('import', files=[path], new_group='from file')
        self.assertEqual(self.blocks()[2]['id'], group_id)
        with self.assertRaises(CommandError):
            self.run_cmd('import', files=[path], remove_keys=['A'])           # replace mode
        with self.assertRaises(CommandError):
            self.run_cmd('import', files=[path], mode='merge', remove_keys=['B'])   # imported and removed

    def test_import_append_like_the_vault_dialog(self):
        first = self._file('one.env', 'A=1\nC=3\ngarbage line\n')
        second = self._file('two.properties', 'D=4\n')
        with self.assertLogs(level='WARNING') as logs:
            self.run_cmd('import', files=[first, second], mode='append')
        self.assertTrue(any('Line 3' in m for m in logs.output))
        self.assertEqual([(p['key'], p['value']) for p in self.blocks()[0]['pairs']],
                         [('A', '1'), ('B', '2'), ('C', '3'), ('D', '4')])
        self.assertEqual(self.blocks()[0]['pairs'][0]['notes'], 'note a')      # identical value: existing kept

        conflict = self._file('three.env', 'B=changed\n')
        with self.assertRaises(CommandError):
            self.run_cmd('import', files=[conflict], mode='append')
        self.run_cmd('import', files=[conflict], mode='append', on_conflict='keep-imported')
        self.assertEqual(self.blocks()[0]['pairs'][-1], pf.new_pair('B', 'changed'))

    def test_import_option_rules(self):
        path = self._file('a.env', 'A=1\n')
        for kwargs in ({'files': [path, path]}, {'files': [path], 'on_conflict': 'keep-existing'},
                       {'files': [path], 'mode': 'merge', 'new_group': 'x'}, {'files': []}):
            with self.subTest(kwargs=kwargs), self.assertRaises(CommandError):
                self.run_cmd('import', **kwargs)
        self.assertEqual(self.saved, [])

    def test_strict_merge_saves_like_the_programmatic_import(self):
        # The Vault's programmatic import saves the merged list as computed (no editor normalization)
        self.record.fields[0].value[0]['pairs'].append({'key': 'B', 'value': 'other', 'notes': ''})
        self.run_cmd('import', files=[self._file('a.env', 'A=new\n')], mode='merge')
        self.assertEqual([(p['key'], p['value']) for p in self.blocks()[0]['pairs']],
                         [('A', 'new'), ('B', '2'), ('B', 'other')])

    def test_resolve_duplicates(self):
        self.record.fields[0].value[0]['pairs'] += [{'key': 'A', 'value': 'other', 'notes': 'x'},
                                                    {'key': 'B', 'value': '2', 'notes': ''}]
        self.record.fields[0].value[1]['pairs'] += [{'key': 'A', 'value': 'y', 'notes': ''}]
        with self.assertRaises(CommandError):
            self.run_cmd('set', group='prod', variables=['Z=1'])              # the Vault would not save this group
        self.run_cmd('resolve-duplicates', group='prod', keep='last')
        self.assertEqual(self.blocks()[0]['pairs'], [pf.new_pair('B', '2'), pf.new_pair('A', 'other', 'x')])
        self.assertEqual(len(self.blocks()[1]['pairs']), 2)                   # other group untouched
        self.run_cmd('resolve-duplicates', keep='first')
        self.assertEqual(self.blocks()[1]['pairs'], [pf.new_pair('A', 'x')])
        with self.assertRaises(CommandError):
            self.run_cmd('resolve-duplicates', keep='first')                   # nothing left to resolve

    def test_set_on_a_repeated_name_resolves_it(self):
        self.record.fields[0].value[0]['pairs'].append({'key': ' A', 'value': 'other', 'notes': ''})
        self.run_cmd('set', variables=['A=final'], notes_for=['A=  trimmed note  '])
        self.assertEqual(self.blocks()[0]['pairs'], [pf.new_pair('A', 'final', 'trimmed note'), pf.new_pair('B', '2')])

    def test_import_invalid_file_saves_nothing(self):
        path = self._file('bad.env', 'A=1\nA=2\n')
        with self.assertRaises(CommandError) as ctx:
            self.run_cmd('import', files=[path])
        self.assertIn('repeated', str(ctx.exception))
        self.assertEqual(self.saved, [])

    def test_expected_revision(self):
        with self.assertRaises(CommandError):
            self.run_cmd('set', variables=['A=2'], expected_revision=1)
        self.assertEqual(self.saved, [])
        self.run_cmd('set', variables=['A=2'], expected_revision=7)
        self.assertEqual(len(self.saved), 1)

    def test_legacy_record_requires_migration(self):
        self.record.fields[0].value.append({'key': 'FLAT', 'value': 'v'})
        with self.assertRaises(CommandError) as ctx:
            self.run_cmd('set', variables=['A=2'])
        self.assertIn('migrate', str(ctx.exception))
        self.run_cmd('migrate')
        self.assertEqual([b['id'] for b in self.blocks()][:2], ['g1', 'g2'])
        self.assertEqual(self.blocks()[2]['pairs'], [pf.new_pair('FLAT', 'v')])
        self.run_cmd('set', variables=['A=2'])

    def test_get_env_json_and_table(self):
        env = self.run_cmd('get', format='env')
        self.assertEqual(env, '# note a\nA=1\nB=2\nA=x')
        data = json.loads(self.run_cmd('get', format='json', group='dev'))
        self.assertEqual(data['groups'], [block('g2', 'dev', ('A', 'x', ''))])
        out = io.StringIO()
        with redirect_stdout(out):
            self.run_cmd('get')
        self.assertNotIn('note a\nA=1', out.getvalue())
        self.assertIn(pf.MASK, out.getvalue())

    def test_get_output_file_is_private(self):
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, 'out.env')
        try:
            self.assertIsNone(self.run_cmd('get', format='env', group='prod', output=path))
            with open(path) as f:
                self.assertEqual(f.read(), '# note a\nA=1\nB=2\n')
            if os.name == 'posix':
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        finally:
            os.remove(path)
            os.rmdir(tmp)

    def test_list_json(self):
        data = json.loads(self.run_cmd('list', format='json'))
        self.assertEqual(data['groups'], [{'id': 'g1', 'name': 'prod', 'variables': 2},
                                          {'id': 'g2', 'name': 'dev', 'variables': 1}])

    def test_create_builds_one_group(self):
        with mock.patch('keepercommander.commands.record_edit.RecordAddCommand.execute') as add:
            def fake_add(params, **kwargs):
                params.environment_variables[pf_cmd.LAST_RECORD_UID] = 'NEWUID'
            add.side_effect = fake_add
            self.params.environment_variables = {}
            self.params.nested_share_folders = {}
            uid = pf_cmd.PropertyFileCreateCommand().execute(self.params, title='New', group_name='prod',
                                                              variables=['A=1'], notes_for=['A=n'])
        self.assertEqual(uid, 'NEWUID')
        fields = add.call_args.kwargs['fields']
        [group] = json.loads(fields[0].split('$JSON:', 1)[1])
        self.assertEqual((group['name'], group['pairs']), ('prod', [pf.new_pair('A', '1', 'n')]))
        self.assertEqual(add.call_args.kwargs['record_type'], 'propertyFile')
        self.assertEqual(add.call_args.kwargs['labels'], 'off')


class TestUniversalSecretSync(TestCase):
    SKIPPED = [{'record_title': 'App env', 'record_uid': 'uid1', 'reason': 'The keyValuePairs field is missing',
                'reason_code': 'gateway_kdnrm_uss_invalid_property_file_json'}]

    def test_skipped_records_from_result_and_edge(self):
        self.assertEqual(get_skipped_records({'skipped_records': self.SKIPPED}), self.SKIPPED)
        edge = {'lastSynced': 1, 'success': True, 'data': json.dumps({'skipped_records': self.SKIPPED})}
        self.assertEqual(get_skipped_records(edge), self.SKIPPED)
        self.assertEqual(get_skipped_records({'data': 'not json'}), [])
        self.assertEqual(get_skipped_records(None), [])
        self.assertIn('gateway_kdnrm_uss_invalid_property_file_json', format_skipped_record(self.SKIPPED[0]))

    def test_dry_run_prints_skipped(self):
        out = io.StringIO()
        with redirect_stdout(out):
            PAMUniversalSyncRunCommand._print_dry_run_results(
                {'new_secrets': [], 'updated_secrets': [], 'unchanged_secrets': [], 'skipped_records': self.SKIPPED})
        self.assertIn('SKIPPED: 1', out.getvalue())
        self.assertIn('App env (uid1)', out.getvalue())


class TestServiceMode(TestCase):
    def test_host_paths_are_blocked(self):
        from keepercommander.service.util.verified_command import Verifycommand
        for command in ('property-file import PF --file /etc/passwd', 'pf import PF --file=/etc/hosts',
                        'property-file get PF --format env --output /tmp/leak.env',
                        'property-file create T --file ~/secrets.env', 'property-file group-add PF --file ./x.env'):
            with self.subTest(command=command):
                tokens = Verifycommand.tokenize_service_command(command)
                self.assertIsNotNone(Verifycommand.validate_service_mode_host_path_args(tokens))
        tokens = Verifycommand.tokenize_service_command('property-file set PF A=1')
        self.assertIsNone(Verifycommand.validate_service_mode_host_path_args(tokens))


class TestExportImportAndTypeChange(TestCase):
    GROUPS = [{'id': 'g1', 'name': 'prod', 'pairs': [{'key': 'A', 'value': ' 1 ', 'notes': 'n'}]},
              {'id': 'g2', 'name': '', 'pairs': []},
              {'key': 'LEGACY', 'value': 'kept as written'}]

    def test_keeper_json_round_trip_is_lossless(self):
        from keepercommander.importer import imp_exp
        from keepercommander.importer.json.json import KeeperJsonExporter, KeeperJsonImporter
        for value in (self.GROUPS, self.GROUPS[:1]):
            with self.subTest(groups=len(value)):
                data = {'type': 'propertyFile', 'title': 'PF', 'notes': '', 'custom': [],
                        'fields': [{'type': 'keyValuePairs', 'value': value}, {'type': 'oneTimeCode', 'value': []},
                                   {'type': 'fileRef', 'value': []}]}
                record = imp_exp.convert_keeper_record({'record_uid': utils.generate_uid(), 'version': 3, 'revision': 1,
                                                        'data_unencrypted': json.dumps(data).encode()})
                tmp = tempfile.mkdtemp()
                path = os.path.join(tmp, 'export.json')
                try:
                    KeeperJsonExporter().do_export(path, [record])
                    imported = [r for r in KeeperJsonImporter().do_import(path) if hasattr(r, 'fields')]
                finally:
                    os.remove(path)
                    os.rmdir(tmp)
                rebuilt = imp_exp._construct_record_v3_data(imported[0])
                fields = [f for f in rebuilt['fields'] + rebuilt['custom'] if f['type'] == 'keyValuePairs']
                self.assertEqual(fields, [{'type': 'keyValuePairs', 'value': value}])

    def test_type_change_keeps_variables_and_back(self):
        record = make_record([block('g1', 'prod', ('A', '1', ''))])
        mixin = _Mixin()
        record.type_name = 'login'
        mixin.adjust_typed_record_fields(record, [{'$ref': 'login'}, {'$ref': 'password'}])
        mixin.assign_typed_fields(record, [])
        self.assertEqual([f.type for f in record.custom], ['keyValuePairs'])     # survives in custom
        record.type_name = 'propertyFile'
        mixin.adjust_typed_record_fields(record, TestRecordEditIntegration.TEMPLATE)
        mixin.assign_typed_fields(record, [])
        self.assertEqual(record.custom, [])
        self.assertEqual(pf.get_record_blocks(record), [block('g1', 'prod', ('A', '1', ''))])

    def test_type_change_drops_an_empty_field(self):
        record = make_record([block('g1')])
        mixin = _Mixin()
        record.type_name = 'login'
        mixin.adjust_typed_record_fields(record, [{'$ref': 'login'}])
        mixin.assign_typed_fields(record, [])
        self.assertEqual(record.custom, [])
