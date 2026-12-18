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

"""Property File (``propertyFile``) records and their ``keyValuePairs`` field.

The data model mirrors the Keeper Vault (``release_18.7.0``,
``vault/js/lib/record-types/property-file-variables-blocks.ts``)::

    {"type": "keyValuePairs",
     "value": [{"id": "<uid>", "name": "Production",
                "pairs": [{"key": "DB_HOST", "value": "db.example.com", "notes": ""}]}]}

* A *variable group* (Vault code: *block*) is ``{id, name, pairs}``. The ``id`` is its identity:
  Keeper Desktop mounts reference groups by id, so an id must never change once written.
  Names are free text, may be empty and are not unique.
* A *variable* (Vault code: *pair*) is ``{key, value, notes}``; all strings.
* Group and variable order is significant.
* A property file always holds at least one group.

The parsers port the Vault's property-file parsers (``vault/js/lib/property-file-parsers``) and the
strict, all-or-nothing import (``strict-import.ts`` / ``property-file-import.ts``) so that a file
imported with Commander produces the same variables as the Vault.

Error and warning text never includes a variable's value or a source line, since either may be secret.
"""

import collections
import json
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import utils

PROPERTY_FILE_RECORD_TYPE = 'propertyFile'
FIELD_TYPE = 'keyValuePairs'

# strict-import.ts: half the 1 MiB broker frame limit
MAX_IMPORT_CONTENT_BYTES = 512 * 1024
MAX_VARIABLES = 10_000
MAX_IMPORT_ERRORS = 50
# parse-yaml.ts: bounds alias expansion while flattening
_MAX_FLATTENED_NODES = 100_000

FORMATS = ('env', 'properties', 'json', 'yaml', 'toml')
_EXTENSIONS = {
    '.env': 'env',
    '.properties': 'properties',
    '.json': 'json',
    '.yml': 'yaml',
    '.yaml': 'yaml',
    '.toml': 'toml',
}

Pair = Dict[str, str]
Block = Dict[str, Any]


class PropertyFileError(ValueError):
    """A property-file operation that cannot be applied. The message never carries a value."""


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

def new_block(name='', pairs=None, block_id=None):   # type: (str, Optional[List[Pair]], Optional[str]) -> Block
    return {'id': block_id or utils.generate_uid(), 'name': name or '', 'pairs': list(pairs or [])}


def new_pair(key, value='', notes=''):   # type: (str, str, str) -> Pair
    return {'key': key, 'value': value, 'notes': notes}


def _to_pair(obj):   # type: (Any) -> Optional[Pair]
    if not isinstance(obj, dict) or not isinstance(obj.get('key'), str):
        return None
    value = obj.get('value')
    notes = obj.get('notes')
    return new_pair(obj['key'], value if isinstance(value, str) else '', notes if isinstance(notes, str) else '')


def _to_block(obj):   # type: (Any) -> Optional[Block]
    if not isinstance(obj, dict):
        return None
    block_id = obj.get('id')
    if not isinstance(block_id, str) or not block_id or not isinstance(obj.get('pairs'), list):
        return None
    name = obj.get('name')
    pairs = [p for p in (_to_pair(x) for x in obj['pairs']) if p is not None]
    return {'id': block_id, 'name': name if isinstance(name, str) else '', 'pairs': pairs}


def parse_blocks(value):   # type: (Any) -> List[Block]
    """Well-formed groups from a stored field value, as the Vault reads them.

    Malformed elements (including legacy flat ``{key, value, notes}`` entries) and repeated ids are dropped.
    """
    if not isinstance(value, list):
        return []
    seen = set()
    blocks = []
    for element in value:
        block = _to_block(element)
        if block is None or block['id'] in seen:
            continue
        seen.add(block['id'])
        blocks.append(block)
    return blocks


def is_well_formed(value):   # type: (Any) -> bool
    """True when every element of the stored value is a well-formed group with a unique id and valid pairs."""
    if not isinstance(value, list):
        return False
    seen = set()
    for element in value:
        block = _to_block(element)
        if block is None or block['id'] in seen or len(block['pairs']) != len(element['pairs']):
            return False
        seen.add(block['id'])
    return True


def has_data(value):   # type: (Any) -> bool
    """Mirror of ``hasPropertyFileVariablesData``: False only when every element is an empty, unnamed group.

    Malformed elements count as data so they are never discarded silently.
    """
    if not isinstance(value, list):
        return False
    for element in value:
        block = _to_block(element)
        if block is None or block['name'] or element.get('pairs'):
            return True
    return False


def _is_typed_field(field):   # type: (Any) -> bool
    return getattr(field, 'type', None) == FIELD_TYPE


def _is_legacy_text_field(field):   # type: (Any) -> bool
    return getattr(field, 'type', None) == 'text' and getattr(field, 'label', None) == FIELD_TYPE


def find_field(record):   # type: (Any) -> Optional[Any]
    """The record's ``keyValuePairs`` field: the one in ``fields``, otherwise the one in ``custom``."""
    for section in (getattr(record, 'fields', None) or [], getattr(record, 'custom', None) or []):
        field = next((x for x in section if _is_typed_field(x)), None)
        if field is not None:
            return field
    return None


def get_record_blocks(record):   # type: (Any) -> List[Block]
    field = find_field(record)
    return parse_blocks(field.value) if field is not None else []


def is_property_file(record):   # type: (Any) -> bool
    return getattr(record, 'record_type', None) == PROPERTY_FILE_RECORD_TYPE or \
        getattr(record, 'type_name', None) == PROPERTY_FILE_RECORD_TYPE


# ---------------------------------------------------------------------------
# Legacy shapes
# ---------------------------------------------------------------------------

def _legacy_pair_from_object(obj):   # type: (Any) -> Optional[Pair]
    if not isinstance(obj, dict):
        return None
    key = obj.get('key') if 'key' in obj else obj.get('label', obj.get('name'))
    if key is None or isinstance(key, (dict, list)):
        return None
    value = obj.get('value')
    notes = obj.get('notes')
    return new_pair(_scalar_str(key).strip(), '' if value is None else _scalar_str(value),
                    notes if isinstance(notes, str) else '')


def decode_legacy_entries(values):   # type: (Iterable[Any]) -> Tuple[List[Pair], int]
    """Pairs from legacy values: flat ``{key|label, value, notes}`` objects, JSON strings of those (or of
    arrays of those), and bare labels. Returns (pairs, number of elements that could not be read)."""
    pairs = []    # type: List[Pair]
    unreadable = 0
    for value in values:
        if isinstance(value, str):
            text = value.strip()
            if text[:1] in ('[', '{'):
                try:
                    parsed = json.loads(text)
                except ValueError:
                    unreadable += 1
                    continue
                items = parsed if isinstance(parsed, list) else [parsed]
                for item in items:
                    pair = _legacy_pair_from_object(item)
                    if pair and pair['key']:
                        pairs.append(pair)
                    else:
                        unreadable += 1
            elif text:
                pairs.append(new_pair(text, ''))
            continue
        pair = _legacy_pair_from_object(value)
        if pair and pair['key']:
            pairs.append(pair)
        else:
            unreadable += 1
    return pairs, unreadable


class LegacyData:
    """Variables a record holds outside well-formed groups: data the Vault 18.7 does not show."""

    def __init__(self):
        self.pairs = []             # type: List[Pair]
        self.idless_blocks = []     # type: List[dict]
        self.unreadable = 0
        self.text_fields = []       # type: list

    def __bool__(self):
        return bool(self.pairs or self.idless_blocks or self.unreadable or self.text_fields)


def find_legacy_data(record):   # type: (Any) -> LegacyData
    legacy = LegacyData()
    field = find_field(record)
    if field is not None and isinstance(field.value, list):
        seen = set()
        for element in field.value:
            block = _to_block(element)
            if block is not None:
                if block['id'] in seen:
                    legacy.idless_blocks.append(element)
                seen.add(block['id'])
                continue
            if isinstance(element, dict) and isinstance(element.get('pairs'), list):
                legacy.idless_blocks.append(element)
                continue
            pairs, unreadable = decode_legacy_entries([element])
            legacy.pairs.extend(pairs)
            legacy.unreadable += unreadable
    for section in (getattr(record, 'fields', None) or [], getattr(record, 'custom', None) or []):
        for text_field in section:
            if _is_legacy_text_field(text_field) and text_field.value:
                legacy.text_fields.append(text_field)
                pairs, unreadable = decode_legacy_entries(text_field.value)
                legacy.pairs.extend(pairs)
                legacy.unreadable += unreadable
    return legacy


# ---------------------------------------------------------------------------
# Record-level helpers
# ---------------------------------------------------------------------------

def ensure_field(record, create_default_block=True):   # type: (Any, bool) -> Optional[Any]
    """Give a property file record its ``keyValuePairs`` field in ``fields``, as the Vault does on save.

    * A field that only sits in ``custom`` (after a type change away and back) moves to ``fields``.
    * A missing field is added at the front; an empty one gets one empty group.
    * Existing content is never rewritten, so legacy data is kept until it is migrated explicitly.

    For any other record type, ``keyValuePairs`` fields without data are dropped from ``custom``, like the
    Vault does on a type change; fields with data are kept so they survive a change back.
    """
    if not is_property_file(record):
        record.custom[:] = [x for x in record.custom if not (_is_typed_field(x) and not has_data(x.value))]
        return None

    field = next((x for x in record.fields if _is_typed_field(x)), None)
    if field is None:
        field = next((x for x in record.custom if _is_typed_field(x)), None)
        if field is not None:
            record.custom.remove(field)
            field.label = ''
            field.required = False
        else:
            from . import vault
            field = vault.TypedField.new_field(FIELD_TYPE, None, '')
        record.fields.insert(0, field)
    if create_default_block and not field.value:
        field.value = [new_block()]
    return field


def require_editable_blocks(record):   # type: (Any) -> Tuple[Any, List[Block]]
    """The field and its groups, ready to modify. Refuses records whose field holds data the Vault would drop."""
    if not is_property_file(record):
        raise PropertyFileError('The record is not a property file (record type "propertyFile").')
    field = ensure_field(record)
    legacy = find_legacy_data(record)
    if legacy.pairs or legacy.idless_blocks or legacy.unreadable:
        raise PropertyFileError(
            'The record holds variables in a legacy format that the Keeper Vault does not show. '
            'Run "property-file migrate" on the record first.')
    return field, parse_blocks(field.value)


def set_field_blocks(field, blocks):   # type: (Any, List[Block]) -> None
    """Store groups, keeping at least one (an empty default group), like the Vault."""
    field.value = [{'id': b['id'], 'name': b['name'],
                    'pairs': [new_pair(p['key'], p['value'], p['notes']) for p in b['pairs']]}
                   for b in blocks] or [new_block()]


def migrate_legacy(record):   # type: (Any) -> Dict[str, int]
    """Convert legacy variable data on a property file record into groups the Vault shows.

    * Groups that lack an id (or repeat one) get a new id.
    * Flat pairs and the legacy ``text`` field labelled ``keyValuePairs`` become variables of one group:
      the first group when it is empty and unnamed, otherwise a new group.
    * Elements that cannot be read are dropped and counted.
    """
    if not is_property_file(record):
        raise PropertyFileError('The record is not a property file (record type "propertyFile").')
    field = ensure_field(record, create_default_block=False)
    legacy = find_legacy_data(record)
    blocks = parse_blocks(field.value)
    used_ids = {b['id'] for b in blocks}
    for element in legacy.idless_blocks:
        name = element.get('name')
        pairs, unreadable = decode_legacy_entries(element.get('pairs') or [])
        legacy.unreadable += unreadable
        block_id = element.get('id')
        if not isinstance(block_id, str) or not block_id or block_id in used_ids:
            block_id = None
        block = new_block(name if isinstance(name, str) else '', pairs, block_id)
        used_ids.add(block['id'])
        blocks.append(block)
    legacy_pairs = collapse_identical(legacy.pairs)
    if legacy_pairs:
        if blocks and not blocks[0]['name'] and not blocks[0]['pairs']:
            blocks[0]['pairs'] = legacy_pairs
        else:
            blocks.append(new_block('', legacy_pairs))
    for text_field in legacy.text_fields:
        for section in (record.fields, record.custom):
            if text_field in section:
                section.remove(text_field)
    set_field_blocks(field, blocks)
    return {
        'variables': len(legacy.pairs),
        'groups': len(legacy.idless_blocks),
        'text_fields': len(legacy.text_fields),
        'dropped': legacy.unreadable,
    }


# ---------------------------------------------------------------------------
# Group and variable operations
# ---------------------------------------------------------------------------

def find_block_index(blocks, selector, required=True):   # type: (List[Block], Optional[str], bool) -> int
    """Index of the group named by id or by a unique name; the first group when ``selector`` is empty."""
    if not selector:
        if blocks:
            return 0
        if required:
            raise PropertyFileError('The record has no variable groups.')
        return -1
    for i, block in enumerate(blocks):
        if block['id'] == selector:
            return i
    matches = [i for i, b in enumerate(blocks) if b['name'] == selector]
    if not matches:
        lowered = selector.casefold()
        matches = [i for i, b in enumerate(blocks) if b['name'].casefold() == lowered]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        ids = ', '.join(blocks[i]['id'] for i in matches)
        raise PropertyFileError(f'More than one variable group is named "{selector}". Use the group id: {ids}')
    if required:
        raise PropertyFileError(f'Variable group "{selector}" was not found.')
    return -1


def normalize_key(key):   # type: (Any) -> str
    key = _scalar_str(key).strip() if key is not None else ''
    if not key:
        raise PropertyFileError('A variable name cannot be empty.')
    return key


def duplicate_keys(pairs):   # type: (Sequence[Pair]) -> List[str]
    """Names that appear more than once, compared after trimming."""
    seen = set()
    duplicates = []
    for pair in pairs:
        key = (pair.get('key') or '').strip()
        if key in seen and key not in duplicates:
            duplicates.append(key)
        seen.add(key)
    return duplicates


def check_pairs(pairs, context='the group'):   # type: (Sequence[Pair], str) -> None
    """Rules for variables that Commander builds itself (new groups, records and strict imports):
    names are non-blank and unique, and a group holds at most MAX_VARIABLES."""
    for pair in pairs:
        if not pair['key'].strip():
            raise PropertyFileError(f'A variable in {context} has an empty name.')
    duplicates = duplicate_keys(pairs)
    if duplicates:
        raise PropertyFileError(f'Variable names must be unique in {context}. Repeated: {", ".join(duplicates)}')
    if len(pairs) > MAX_VARIABLES:
        raise PropertyFileError(f'A variable group can hold at most {MAX_VARIABLES} variables.')


def collapse_identical(pairs):   # type: (Sequence[Pair]) -> List[Pair]
    """The Vault's save normalization (``toPersistablePairs`` / ``collapseIdenticalKeyDuplicates``).

    Names are trimmed and rows without a name are dropped. A later row is dropped when its name was seen
    before *with the same value as the first row of that name*; any other repeat is kept (it is a conflict).
    Values and notes are kept as written.
    """
    first_value = {}   # type: Dict[str, str]
    result = []    # type: List[Pair]
    for pair in pairs:
        key = (pair.get('key') or '').strip()
        if not key:
            continue
        value = pair.get('value') or ''
        if key in first_value and first_value[key] == value:
            continue
        first_value.setdefault(key, value)
        result.append(new_pair(key, value, pair.get('notes') or ''))
    return result


def _dedupe_by_value(occurrences):   # type: (List[dict]) -> List[dict]
    """``dedupeOccurrencesByValue``: first occurrence of each distinct value, compared after trimming."""
    seen = set()
    result = []
    for occurrence in occurrences:
        marker = (occurrence['value'] or '').strip()
        if marker in seen:
            continue
        seen.add(marker)
        result.append(occurrence)
    return result


def build_inline_conflicts(pairs):   # type: (Sequence[Pair]) -> List[dict]
    """``buildInlineConflicts``: names repeated with values that differ (after trimming).

    Each conflict is ``{"key", "occurrences": [{"value", "notes", "index"}]}`` in order of first appearance.
    """
    occurrences = collections.OrderedDict()   # type: collections.OrderedDict
    for i, pair in enumerate(pairs):
        key = (pair.get('key') or '').strip()
        if key:
            occurrences.setdefault(key, []).append(
                {'value': pair.get('value') or '', 'notes': pair.get('notes') or '', 'index': i})
    conflicts = []
    for key, occs in occurrences.items():
        if len(occs) > 1:
            unique = _dedupe_by_value(occs)
            if len(unique) > 1:
                conflicts.append({'key': key, 'occurrences': unique, 'all': occs})
    return conflicts


def detect_import_conflicts(imported, existing):   # type: (Sequence[Pair], Sequence[Pair]) -> Tuple[List[Pair], List[dict]]
    """``detectConflicts``: split imported variables into those that can be added as they are and conflicts.

    A name is a conflict when its occurrences (existing first, then imported) hold more than one distinct
    value (compared after trimming). When every value is the same, nothing is asked: the imported copies
    are dropped, except one copy of a name that is new to the group.
    """
    def by_key(pairs):
        result = collections.OrderedDict()   # type: collections.OrderedDict
        for i, pair in enumerate(pairs):
            key = (pair.get('key') or '').strip()
            if key:
                result.setdefault(key, []).append(i)
        return result

    existing_by_key = by_key(existing)
    imported_by_key = by_key(imported)
    consumed = set()
    conflicts = []
    for key, imported_indices in imported_by_key.items():
        existing_indices = existing_by_key.get(key, [])
        if not existing_indices and len(imported_indices) < 2:
            continue
        occs = [{'value': existing[i].get('value') or '', 'notes': existing[i].get('notes') or '', 'index': i,
                 'imported': False} for i in existing_indices]
        occs += [{'value': imported[i].get('value') or '', 'notes': imported[i].get('notes') or '', 'index': i,
                  'imported': True} for i in imported_indices]
        unique = _dedupe_by_value(occs)
        consumed.update(imported_indices)
        if len(unique) > 1:
            conflicts.append({'key': key, 'occurrences': unique, 'all': occs})
        elif not existing_indices:
            consumed.discard(imported_indices[0])
    non_conflicting = [dict(p) for i, p in enumerate(imported) if i not in consumed]
    return non_conflicting, conflicts


def apply_resolutions(pairs, resolutions):   # type: (Sequence[Pair], collections.OrderedDict) -> List[Pair]
    """``applyResolutions`` (keep mode): every row of a resolved name is removed and the chosen variable is
    appended at the end, in resolution order."""
    result = [dict(p) for p in pairs if not ((p.get('key') or '').strip() in resolutions)]
    for key, (value, notes) in resolutions.items():
        result.append(new_pair(key, value, notes))
    return result


CONFLICT_POLICIES = ('fail', 'keep-existing', 'keep-imported')


def resolve_conflicts(conflicts, policy):   # type: (List[dict], str) -> collections.OrderedDict
    """Non-interactive stand-in for the Vault's duplicate dialog.

    ``keep-existing`` / ``first`` keep the first occurrence (the group's value, or the first one in the file);
    ``keep-imported`` / ``last`` keep the last occurrence (the file's last value for that name).
    """
    if conflicts and policy == 'fail':
        raise PropertyFileError(
            'These variable names already hold a different value, or repeat with different values: '
            f'{", ".join(c["key"] for c in conflicts)}. Choose which value to keep with --on-conflict '
            '(keep-existing or keep-imported), or change the variables first.')
    resolutions = collections.OrderedDict()   # type: collections.OrderedDict
    for conflict in conflicts:
        if policy in ('keep-existing', 'first'):
            chosen = conflict['occurrences'][0]
        else:
            chosen = conflict['all'][-1]
        resolutions[conflict['key']] = (chosen['value'], chosen['notes'])
    return resolutions


def import_like_vault_ui(existing, imported, policy='fail'):   # type: (List[Pair], List[Pair], str) -> List[Pair]
    """The Vault's import dialog into a group: imported variables are added after the existing ones,
    conflicts are resolved by ``policy`` (the Vault asks), and the group is saved with the Vault's
    normalization (:func:`collapse_identical`)."""
    if not imported:
        return [dict(p) for p in existing]
    non_conflicting, conflicts = detect_import_conflicts(imported, existing)
    resolutions = resolve_conflicts(conflicts, policy)
    rows = (apply_resolutions(existing, resolutions) if resolutions else [dict(p) for p in existing]) + non_conflicting
    return collapse_identical(rows)


def resolve_inline_duplicates(pairs, keep='first'):   # type: (List[Pair], str) -> Tuple[List[Pair], List[str]]
    """The Vault's duplicate dialog for one group (``onResolveInlineConflicts``). Returns (pairs, keys resolved)."""
    working = collapse_identical(pairs)
    conflicts = build_inline_conflicts(working)
    resolutions = resolve_conflicts(conflicts, keep)
    return collapse_identical(apply_resolutions(working, resolutions)), [c['key'] for c in conflicts]


def persist_pairs(pairs, context='the group'):   # type: (Sequence[Pair], str) -> List[Pair]
    """Save a group the way the Vault editor does: normalize, then refuse names repeated with different values."""
    result = collapse_identical(pairs)
    conflicts = build_inline_conflicts(result)
    if conflicts:
        raise PropertyFileError(
            f'Variable names repeat with different values in {context}: {", ".join(c["key"] for c in conflicts)}. '
            'The Keeper Vault does not save a group like this. Run "property-file resolve-duplicates" to keep '
            'one value per name.')
    return result


def upsert_pairs(pairs, updates):   # type: (List[Pair], Sequence[Pair]) -> Tuple[List[Pair], int, int]
    """Set variables by name (compared after trimming). Every row of an existing name gets the new value
    (and new notes when given), so setting a repeated name also resolves it; a new name is appended.
    Returns (pairs, updated count, added count)."""
    result = [dict(p) for p in pairs]
    updated = added = 0
    for update in updates:
        key = normalize_key(update['key'])
        matches = [p for p in result if (p.get('key') or '').strip() == key]
        if matches:
            for existing in matches:
                if 'value' in update:
                    existing['value'] = update['value'] if update['value'] is not None else ''
                if update.get('notes') is not None:
                    existing['notes'] = update['notes']
            updated += 1
        else:
            result.append(new_pair(key, update.get('value') or '', update.get('notes') or ''))
            added += 1
    return result, updated, added


def remove_pairs(pairs, keys):   # type: (List[Pair], Iterable[str]) -> Tuple[List[Pair], List[str]]
    """Remove every row of the given names (compared after trimming). Returns (pairs, names not found)."""
    wanted = [normalize_key(k) for k in keys]
    present = {(p.get('key') or '').strip() for p in pairs}
    missing = [k for k in wanted if k not in present]
    remove = set(wanted)
    return [dict(p) for p in pairs if (p.get('key') or '').strip() not in remove], missing


def rename_pair(pairs, old_key, new_key):   # type: (List[Pair], str, str) -> List[Pair]
    old_key = normalize_key(old_key)
    new_key = normalize_key(new_key)
    present = {(p.get('key') or '').strip() for p in pairs}
    if old_key not in present:
        raise PropertyFileError(f'Variable "{old_key}" was not found.')
    if old_key != new_key and new_key in present:
        raise PropertyFileError(f'Variable "{new_key}" already exists in the group.')
    return [dict(p, key=new_key) if (p.get('key') or '').strip() == old_key else dict(p) for p in pairs]


def imported_variables(existing, incoming, mode='replace', remove_keys=None):
    # type: (List[Pair], List[Pair], str, Optional[Sequence[str]]) -> List[Pair]
    """Mirror of ``importedBlockVariables``: replace takes the content as is; merge overwrites by key
    (keeping position) and appends new keys; ``remove_keys`` (merge only) deletes keys."""
    if mode == 'replace':
        return [dict(p) for p in incoming]
    removed = set(remove_keys or [])
    incoming_by_key = {p['key']: p for p in incoming}
    existing_keys = {p['key'] for p in existing}
    result = [dict(incoming_by_key.get(p['key'], p)) for p in existing if p['key'] not in removed]
    result.extend(dict(p) for p in incoming if p['key'] not in existing_keys)
    return result


def pairs_from_json_value(value):   # type: (Any) -> List[Pair]
    """Variables from a parsed JSON value, read like a Vault JSON import: a list of
    ``{key|label|name, value, notes}`` objects, or an object of name to value (nested objects as ``a.b``)."""
    content = json.dumps(value)
    result = parse_content('json', content)
    if not result.ok:
        raise PropertyFileError(result.reason)
    if result.issues:
        raise PropertyFileError(describe_errors([dict(x) for x in result.issues]))
    return [new_pair(p['key'], p['value'], p.get('notes', '')) for p in result.pairs]


def loads_json_text(text):   # type: (str) -> Any
    """Parse JSON keeping numbers as their source text (1e2 stays "1e2"), as the Vault does."""
    try:
        return json.loads(text, parse_int=str, parse_float=str, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise PropertyFileError('The value is not valid JSON.')


def blocks_from_json_value(value):   # type: (Any) -> List[Block]
    """Groups from a ``$JSON:`` field value.

    Accepts a list of groups (``{id?, name?, pairs}``; a missing id is generated), a single group, or any
    shape accepted by :func:`pairs_from_json_value` (one unnamed group).
    """
    def is_group(obj):
        return isinstance(obj, dict) and isinstance(obj.get('pairs'), list) and \
            set(obj.keys()).issubset({'id', 'name', 'pairs'})

    if is_group(value):
        value = [value]
    if isinstance(value, list) and value and all(is_group(x) for x in value):
        blocks = []
        seen = set()
        for i, element in enumerate(value):
            block_id = element.get('id')
            if block_id is not None and (not isinstance(block_id, str) or not block_id or '#' in block_id):
                raise PropertyFileError(f'Variable group {i + 1}: "id" must be a non-empty string without "#".')
            if block_id in seen:
                raise PropertyFileError(f'Variable group {i + 1}: id "{block_id}" is repeated.')
            name = element.get('name')
            if name is not None and not isinstance(name, str):
                raise PropertyFileError(f'Variable group {i + 1}: "name" must be a string.')
            pairs = pairs_from_json_value(element['pairs']) if element['pairs'] else []
            # saved like the Vault editor saves a group: identical repeats collapse, differing ones are refused
            block = new_block((name or '').strip(), persist_pairs(pairs, f'variable group {i + 1}'), block_id)
            check_pairs(block['pairs'], f'variable group {i + 1}')
            seen.add(block['id'])
            blocks.append(block)
        return blocks
    pairs = persist_pairs(pairs_from_json_value(value))
    check_pairs(pairs)
    return [new_block('', pairs)]


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

MASK = '********'


def _env_value(value):   # type: (str) -> str
    # A bare "==" would be read back as a base64 token, not a value
    if value and re.fullmatch(r'[^\s"\'`#\\]+', value) and not re.fullmatch(r'=+', value):
        return value
    escaped = value.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n').replace('\r', '\\r') \
        .replace('\t', '\\t')
    return f'"{escaped}"'


def _comment_lines(notes, marker='#'):   # type: (str, str) -> List[str]
    return [f'{marker} {line}'.rstrip() for line in notes.splitlines()] if notes else []


def to_env(pairs):   # type: (Sequence[Pair]) -> str
    """A .env document that the Vault's .env parser reads back to the same variables and notes."""
    lines = []
    for pair in pairs:
        lines.extend(_comment_lines(pair.get('notes') or ''))
        lines.append(f'{pair["key"]}={_env_value(pair.get("value") or "")}')
    return '\n'.join(lines) + ('\n' if lines else '')


def _properties_escape(text, is_key):   # type: (str, bool) -> str
    out = []
    for i, ch in enumerate(text):
        if ch == '\\':
            out.append('\\\\')
        elif ch == '\n':
            out.append('\\n')
        elif ch == '\r':
            out.append('\\r')
        elif ch == '\t':
            out.append('\\t')
        elif ch == '\f':
            out.append('\\f')
        elif is_key and ch in '=: #!':
            out.append('\\' + ch)
        elif not is_key and i == 0 and ch in ' #!=:':
            # leading "=" or ":" would be read as a second separator (or "==" as a base64 token)
            out.append('\\' + ch)
        elif ord(ch) < 0x20:
            out.append('\\u%04x' % ord(ch))
        else:
            out.append(ch)
    return ''.join(out)


def to_properties(pairs):   # type: (Sequence[Pair]) -> str
    lines = []
    for pair in pairs:
        lines.extend(_comment_lines(pair.get('notes') or ''))
        lines.append(f'{_properties_escape(pair["key"], True)}={_properties_escape(pair.get("value") or "", False)}')
    return '\n'.join(lines) + ('\n' if lines else '')


def to_json_pairs(pairs):   # type: (Sequence[Pair]) -> str
    """A JSON array the Vault's JSON parser reads back to the same variables and notes."""
    items = []
    for pair in pairs:
        item = {'key': pair['key'], 'value': pair.get('value') or ''}
        if pair.get('notes'):
            item['notes'] = pair['notes']
        items.append(item)
    return json.dumps(items, indent=2, ensure_ascii=False) + '\n'


def masked_blocks(blocks, unmask=False):   # type: (Sequence[Block], bool) -> List[Block]
    return [{'id': b['id'], 'name': b['name'],
             'pairs': [new_pair(p['key'], p['value'] if unmask or not p['value'] else MASK, p['notes'])
                       for p in b['pairs']]}
            for b in blocks]


def display_lines(blocks, unmask=False, key_width=28):   # type: (Sequence[Block], bool, int) -> List[str]
    """Lines for the text view of a record: each group, then its variables in order."""
    lines = []
    for block in blocks:
        title = block['name'] or '(unnamed)'
        count = len(block['pairs'])
        lines.append('{0:>{w}s}: {1}  [{2}; {3} variable{4}]'.format(
            'Group', title, block['id'], count, '' if count == 1 else 's', w=key_width - 4))
        for pair in block['pairs']:
            value = pair['value'] if unmask or not pair['value'] else MASK
            line = '{0:>{w}s}: {1}'.format(pair['key'], value, w=key_width)
            lines.append(line)
            for note in (pair['notes'] or '').splitlines():
                lines.append('{0:>{w}s}  # {1}'.format('', note, w=key_width))
    return lines


# ---------------------------------------------------------------------------
# Parsing (ports of vault/js/lib/property-file-parsers)
# ---------------------------------------------------------------------------

class ParseResult:
    def __init__(self, ok, pairs=None, positions=None, issues=None, warnings=None, reason=''):
        self.ok = ok
        self.pairs = pairs or []            # type: List[Dict[str, str]]
        self.positions = positions or []    # type: List[Dict[str, int]]
        self.issues = issues or []          # type: List[Dict[str, Any]]
        self.warnings = warnings or []      # type: List[str]
        self.reason = reason


def _failure(reason, issues=None):   # type: (str, Optional[list]) -> ParseResult
    return ParseResult(False, issues=issues, reason=reason)


def _with_notes(key, value, comments):   # type: (str, str, List[str]) -> Dict[str, str]
    pair = {'key': key, 'value': value}
    if comments:
        pair['notes'] = '\n'.join(comments)
    return pair


def _scalar_str(value):   # type: (Any) -> str
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, float):
        return repr(value)
    return str(value)


def looks_like_markup(content):   # type: (str) -> bool
    return re.match(r'^<(!DOCTYPE|[?!]xml|/?html[\s>])', content.lstrip(), re.IGNORECASE) is not None


_LINE_SPLIT = re.compile(r'\r\n|\r|\n')


# -- .env -------------------------------------------------------------------

_ENV_ESCAPES = {'n': '\n', 'r': '\r', 't': '\t', '"': '"', '\\': '\\'}


def _env_read_quoted(lines, start, first, quote):   # type: (List[str], int, str, str) -> Optional[Tuple[str, int]]
    text = first
    begin = 0
    line = start
    while True:
        k = begin
        while k < len(text):
            if quote == '"' and text[k] == '\\':
                k += 2
                continue
            if text[k] == quote:
                return text[:k], line
            k += 1
        if line + 1 >= len(lines):
            return None
        begin = len(text)
        text += '\n' + lines[line + 1]
        line += 1


def parse_env(content):   # type: (str) -> ParseResult
    """KEY=value lines; ``export`` is stripped; quotes may span lines; ``#`` lines are notes for the next key."""
    pairs, positions, warnings, issues = [], [], [], []
    pending = []   # type: List[str]
    lines = _LINE_SPLIT.split(content)

    def skip(line_no, code, warning):
        warnings.append(f'Line {line_no}: {warning}')
        issues.append({'code': code, 'line': line_no})
        pending.clear()

    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if line == '':
            pending.clear()
            i += 1
            continue
        if line.startswith('#'):
            pending.append(line[1:].strip())
            i += 1
            continue
        stripped = re.sub(r'^export\s+', '', line)
        eq = stripped.find('=')
        if eq == -1:
            skip(i + 1, 'missing_separator', 'not a KEY=value line - skipped.')
            i += 1
            continue
        key = stripped[:eq].strip()
        if not key:
            skip(i + 1, 'empty_key', 'empty key - skipped.')
            i += 1
            continue
        rest = stripped[eq + 1:].lstrip()
        if re.fullmatch(r'=+', rest):
            skip(i + 1, 'missing_separator', 'not a KEY=value line - skipped.')
            i += 1
            continue
        quote = rest[:1]
        if quote in ('"', "'", '`'):
            quoted = _env_read_quoted(lines, i, rest[1:], quote)
            if quoted is None:
                skip(i + 1, 'invalid_value', f'the quoted value of "{key}" is never closed - skipped.')
                i += 1
                continue
            value, last_line = quoted
            if quote == '"':
                value = re.sub(r'\\([nrt"\\])', lambda m: _ENV_ESCAPES[m.group(1)], value)
            pairs.append(_with_notes(key, value, pending))
            positions.append({'line': i + 1})
            pending.clear()
            i = last_line + 1
            continue
        value = re.sub(r'\s+#.*$', '', rest).strip()
        pairs.append(_with_notes(key, value, pending))
        positions.append({'line': i + 1})
        pending.clear()
        i += 1

    if not pairs:
        return _failure('No key=value pairs found in .env file.', issues)
    return ParseResult(True, pairs, positions, issues, warnings)


# -- .properties --------------------------------------------------------------

_PROPERTIES_ESCAPES = {'t': '\t', 'n': '\n', 'r': '\r', 'f': '\f'}


def _ends_with_continuation(line):   # type: (str) -> bool
    count = len(line) - len(line.rstrip('\\'))
    return count % 2 == 1


def _properties_logical_lines(content):   # type: (str) -> List[Tuple[str, int, bool]]
    physical = _LINE_SPLIT.split(content)
    result = []
    i = 0
    while i < len(physical):
        start = i
        text = physical[i].lstrip()
        if text.startswith('#') or text.startswith('!'):
            result.append((text.rstrip(), start + 1, True))
            i += 1
            continue
        while _ends_with_continuation(text) and i + 1 < len(physical):
            i += 1
            text = text[:-1] + physical[i].lstrip()
        if _ends_with_continuation(text):
            text = text[:-1]
        result.append(('' if text.strip() == '' else text, start + 1, False))
        i += 1
    return result


def _properties_split(text):   # type: (str) -> Tuple[str, str, Optional[str]]
    whitespace = ' \t\f'
    k = 0
    while k < len(text):
        ch = text[k]
        if ch == '\\':
            k += 2
            continue
        if ch in '=:' or ch in whitespace:
            break
        k += 1
    raw_key = text[:min(k, len(text))]
    v = k
    while v < len(text) and text[v] in whitespace:
        v += 1
    separator = None
    if v < len(text) and text[v] in '=:':
        separator = text[v]
        v += 1
    while v < len(text) and text[v] in whitespace:
        v += 1
    return raw_key, text[v:], separator


def _properties_decode(text):   # type: (str) -> str
    def repl(match):
        escaped = match.group(1)
        if len(escaped) == 5:
            return chr(int(escaped[1:], 16))
        return _PROPERTIES_ESCAPES.get(escaped, escaped)
    return re.sub(r'\\(u[0-9a-fA-F]{4}|[\s\S])', repl, text)


def parse_properties(content):   # type: (str) -> ParseResult
    """java.util.Properties rules; ``#``/``!`` comment lines are notes for the next key."""
    pairs, positions, warnings, issues = [], [], [], []
    pending = []   # type: List[str]
    for text, line, comment in _properties_logical_lines(content):
        if text == '':
            pending.clear()
            continue
        if comment:
            pending.append(text[1:].strip())
            continue
        raw_key, raw_value, separator = _properties_split(text)
        if separator == '=' and re.fullmatch(r'=+', raw_value):
            warnings.append(f'Line {line}: not a key=value line - skipped.')
            issues.append({'code': 'missing_separator', 'line': line})
            pending.clear()
            continue
        key = _properties_decode(raw_key)
        if not key:
            warnings.append(f'Line {line}: empty key - skipped.')
            issues.append({'code': 'empty_key', 'line': line})
            pending.clear()
            continue
        pairs.append(_with_notes(key, _properties_decode(raw_value), pending))
        positions.append({'line': line})
        pending.clear()
    if not pairs:
        if warnings:
            return _failure('No key-value pairs found in .properties file.', issues)
        return _failure('The .properties file appears to be empty or contains only comments.', issues)
    return ParseResult(True, pairs, positions, issues, warnings)


# -- JSON ---------------------------------------------------------------------

def _strip_jsonc_comments(src):   # type: (str) -> str
    out = []
    i = 0
    in_string = False
    n = len(src)
    while i < n:
        ch = src[i]
        if in_string:
            if ch == '\\':
                out.append(src[i:i + 2])
                i += 2
                continue
            if ch == '"':
                in_string = False
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == '/' and src[i + 1:i + 2] == '/':
            while i < n and src[i] != '\n':
                i += 1
            continue
        if ch == '/' and src[i + 1:i + 2] == '*':
            i += 2
            while i < n and not (src[i] == '*' and src[i + 1:i + 2] == '/'):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return ''.join(out)


def _reject_constant(name):   # type: (str) -> Any
    raise ValueError('non-standard JSON constant')


def _json_scalar(value):   # type: (Any) -> Optional[str]
    # Numbers are parsed as their source text (parse_int / parse_float), so they arrive as strings
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return 'true' if value else 'false'
    return None


def _json_flatten(obj, prefix, out):   # type: (dict, str, ParseResult) -> None
    for key, val in obj.items():
        full_key = f'{prefix}.{key}' if prefix else key
        if not key.strip():
            out.warnings.append('A key is empty - skipped.')
            out.issues.append({'code': 'empty_key'})
            continue
        if isinstance(val, dict):
            if not val:
                out.warnings.append(f'Key "{full_key}" is an empty object - skipped.')
                out.issues.append({'code': 'unsupported_value'})
            else:
                _json_flatten(val, full_key, out)
            continue
        if isinstance(val, list):
            out.warnings.append(f'Key "{full_key}" is an array - skipped (only scalar values are imported).')
            out.issues.append({'code': 'unsupported_value'})
            continue
        value = _json_scalar(val)
        if value is None:
            out.warnings.append(f'Key "{full_key}" has a null value - skipped.')
            out.issues.append({'code': 'unsupported_value'})
            continue
        out.pairs.append({'key': full_key, 'value': value})
        out.positions.append({})


def _json_array(items):   # type: (list) -> ParseResult
    out = ParseResult(True)
    for i, item in enumerate(items):
        if not isinstance(item, dict):
            out.warnings.append(f'Item at index {i} is not an object - skipped.')
            out.issues.append({'code': 'unsupported_syntax', 'index': i})
            continue
        key = None
        for name in ('key', 'label', 'name'):
            key = _json_scalar(item.get(name))
            if key is not None:
                break
        key = (key or '').strip()
        if not key:
            out.warnings.append(f'Item at index {i} has no "key", "label", or "name" field - skipped.')
            out.issues.append({'code': 'empty_key', 'index': i})
            continue
        raw = item.get('value')
        value = '' if raw is None else _json_scalar(raw)
        if value is None:
            out.warnings.append(f'Item at index {i} has an object or array value - skipped.')
            out.issues.append({'code': 'unsupported_value', 'index': i})
            continue
        pair = {'key': key, 'value': value}
        notes = item.get('notes')
        if isinstance(notes, str) and notes:
            pair['notes'] = notes
        out.pairs.append(pair)
        out.positions.append({'index': i})
    if not out.pairs:
        return _failure('JSON array contained no valid { key/label, value } objects.', out.issues)
    return out


def parse_json(content):   # type: (str) -> ParseResult
    """An object of name to value (nested objects flattened as ``a.b``; arrays and nulls skipped) or an
    array of ``{key|label|name, value, notes?}`` objects. JSONC comments are allowed."""
    try:
        parsed = json.loads(_strip_jsonc_comments(content), parse_int=str, parse_float=str,
                            parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        return _failure('Invalid JSON - the file could not be parsed.', [{'code': 'invalid_syntax'}])
    if isinstance(parsed, list):
        if not parsed:
            return _failure('JSON array is empty - no pairs to import.')
        return _json_array(parsed)
    if isinstance(parsed, dict):
        if not parsed:
            return _failure('JSON object is empty - no pairs to import.')
        out = ParseResult(True)
        _json_flatten(parsed, '', out)
        if not out.pairs:
            return _failure('No importable key-value pairs found in JSON object.', out.issues)
        return out
    return _failure('JSON root must be an object or array, not a primitive value.', [{'code': 'invalid_syntax'}])


# -- YAML ---------------------------------------------------------------------

def _yaml_is_merge_key(node):   # type: (Any) -> bool
    import yaml
    return isinstance(node, yaml.ScalarNode) and \
        (node.tag == 'tag:yaml.org,2002:merge' or (node.value == '<<' and node.style is None))


def _yaml_entries(node, budget):
    # type: (Any, List[int]) -> collections.OrderedDict
    """The mapping's resolved entries, key -> (value node, 1-based key line), with ``<<`` merges applied
    the way js-yaml does: merged keys are inserted where the merge appears unless already present, and an
    explicit key always sets the value."""
    import yaml
    entries = collections.OrderedDict()    # type: collections.OrderedDict
    explicit = set()
    for key_node, value_node in node.value:
        budget[0] += 1
        if budget[0] > _MAX_FLATTENED_NODES:
            raise OverflowError()
        line = key_node.start_mark.line + 1
        if _yaml_is_merge_key(key_node):
            sources = value_node.value if isinstance(value_node, yaml.SequenceNode) else [value_node]
            for source in sources:
                if not isinstance(source, yaml.MappingNode):
                    continue
                for merged_key, (merged_value, _line) in _yaml_entries(source, budget).items():
                    if merged_key not in entries:
                        entries[merged_key] = (merged_value, line)
            continue
        if not isinstance(key_node, yaml.ScalarNode):
            key = None
        else:
            key = key_node.value
        if key is None:
            continue
        if key in explicit:
            # js-yaml refuses a mapping that repeats a key
            raise _YamlDuplicateKey(line)
        explicit.add(key)
        entries[key] = (value_node, line)
    return entries


class _YamlDuplicateKey(Exception):
    def __init__(self, line):   # type: (int) -> None
        super().__init__(line)
        self.line = line


def _yaml_notes_above(lines, line):   # type: (List[str], int) -> List[str]
    if not line or line > len(lines):
        return []
    target = lines[line - 1]
    indent = len(target) - len(target.lstrip())
    notes = []
    i = line - 2
    while i >= 0:
        text = lines[i].strip()
        if not text.startswith('#') or len(lines[i]) - len(lines[i].lstrip()) != indent:
            break
        notes.insert(0, text[1:].strip())
        i -= 1
    return notes


def parse_yaml(content):   # type: (str) -> ParseResult
    """The first document's mapping; nested mappings flatten as ``a.b``; every scalar is kept as written;
    lists and empty values are skipped; ``#`` lines directly above a key, at its indentation, are notes."""
    try:
        import yaml
    except ImportError:
        return _failure('YAML support requires the PyYAML package (pip install pyyaml).')

    loader = yaml.SafeLoader(content)
    try:
        root = loader.get_node() if loader.check_node() else None
    except yaml.YAMLError as e:
        mark = getattr(e, 'problem_mark', None)
        issue = {'code': 'invalid_syntax'}
        if mark is not None:
            issue['line'] = mark.line + 1
        return _failure('Invalid YAML - the file could not be parsed.', [issue])
    finally:
        loader.dispose()

    out = ParseResult(True)
    lines = _LINE_SPLIT.split(content)

    def skip(line, warning):
        out.warnings.append(f'Line {line}: {warning}' if line else warning)
        out.issues.append({'code': 'unsupported_value', 'line': line} if line else {'code': 'unsupported_value'})

    budget = [0]

    def walk(node, prefix, ancestors):
        for key, (value, line) in _yaml_entries(node, budget).items():
            full_key = f'{prefix}.{key}' if prefix else key
            if isinstance(value, yaml.ScalarNode):
                if value.value == '' and value.style is None:
                    skip(line, f'Key "{full_key}" has no value - skipped.')
                    continue
                out.pairs.append(_with_notes(full_key, value.value, _yaml_notes_above(lines, line)))
                out.positions.append({'line': line})
            elif isinstance(value, yaml.SequenceNode):
                skip(line, f'Key "{full_key}" is a list - skipped (only single values are imported).')
            elif not value.value:
                skip(line, f'Key "{full_key}" has no value - skipped.')
            elif any(value is a for a in ancestors):
                skip(line, f'Key "{full_key}" refers to itself - skipped.')
            else:
                walk(value, full_key, ancestors + [value])

    try:
        if isinstance(root, yaml.MappingNode):
            walk(root, '', [root])
        elif isinstance(root, yaml.SequenceNode) or (isinstance(root, yaml.ScalarNode) and root.value != ''):
            skip(1, 'The YAML file is not a mapping of keys to values.')
    except OverflowError:
        return _failure('The YAML file expands to too many values.', [{'code': 'invalid_value'}])
    except _YamlDuplicateKey as e:
        return _failure('Invalid YAML - the file could not be parsed.', [{'code': 'invalid_syntax', 'line': e.line}])

    out.issues.sort(key=lambda x: x.get('line') or 0)
    if not out.pairs:
        if out.warnings:
            return _failure('No key-value pairs found in YAML file.', out.issues)
        return _failure('The YAML file appears to be empty or contains only comments.', out.issues)
    return out


# -- TOML ---------------------------------------------------------------------

_TOML_BARE_KEY = re.compile(r'[A-Za-z0-9_-]+')


def _toml_read_key(text, pos):   # type: (str, int) -> Tuple[Optional[List[str]], int]
    """Parse a dotted key starting at ``pos``; returns (parts, position after the key) or (None, pos)."""
    parts = []
    i = pos
    n = len(text)
    while True:
        while i < n and text[i] in ' \t':
            i += 1
        if i >= n:
            return None, pos
        ch = text[i]
        if ch == '"':
            j = i + 1
            buf = []
            while j < n and text[j] != '"':
                if text[j] == '\\' and j + 1 < n:
                    buf.append(text[j:j + 2])
                    j += 2
                    continue
                buf.append(text[j])
                j += 1
            if j >= n:
                return None, pos
            try:
                parts.append(json.loads('"' + ''.join(buf) + '"'))
            except ValueError:
                parts.append(''.join(buf))
            i = j + 1
        elif ch == "'":
            j = text.find("'", i + 1)
            if j == -1:
                return None, pos
            parts.append(text[i + 1:j])
            i = j + 1
        else:
            m = _TOML_BARE_KEY.match(text, i)
            if not m:
                return None, pos
            parts.append(m.group(0))
            i = m.end()
        while i < n and text[i] in ' \t':
            i += 1
        if i < n and text[i] == '.':
            i += 1
            continue
        return parts, i


def _toml_scan(content):   # type: (str) -> Tuple[Dict[tuple, Tuple[int, Optional[str]]], Dict[int, str]]
    """Source facts the TOML library does not keep: the line of each key, the source text of single-line
    non-string scalars, and the text of comments that are alone on their line."""
    facts = {}       # type: Dict[tuple, Tuple[int, Optional[str]]]
    comments = {}    # type: Dict[int, str]
    lines = _LINE_SPLIT.split(content)
    prefix = []      # type: List[str]
    in_multiline = None    # type: Optional[str]
    depth = 0
    for index, raw in enumerate(lines):
        line_no = index + 1
        if in_multiline:
            if in_multiline in raw:
                in_multiline = None
            continue
        if depth > 0:
            depth += _toml_bracket_delta(raw)
            continue
        stripped = raw.strip()
        if not stripped:
            continue
        if stripped.startswith('#'):
            comments[line_no] = stripped[1:].strip()
            continue
        if stripped.startswith('['):
            is_array = stripped.startswith('[[')
            parts, end = _toml_read_key(stripped, 2 if is_array else 1)
            if parts is not None:
                prefix = parts
                facts.setdefault(tuple(parts), (line_no, None))
            continue
        parts, end = _toml_read_key(raw, 0)
        if parts is None or end >= len(raw) or raw[end] != '=':
            continue
        path = tuple(prefix + parts)
        rest = raw[end + 1:].strip()
        text = None    # type: Optional[str]
        if rest.startswith('"""') or rest.startswith("'''"):
            delimiter = rest[:3]
            if rest[3:].count(delimiter) == 0:
                in_multiline = delimiter
        elif rest.startswith('['):
            depth = _toml_bracket_delta(rest)
        elif rest.startswith('{'):
            _toml_inline_facts(rest, list(path), line_no, facts)
        elif rest[:1] not in ('"', "'"):
            scalar = rest.split('#', 1)[0].strip()
            if scalar:
                text = scalar.replace('_', '') if re.match(r'^[+-]?(\d|inf|nan)', scalar) and \
                    not re.match(r'^\d{4}-\d{2}-\d{2}', scalar) and not re.match(r'^\d{2}:\d{2}', scalar) \
                    else scalar
        facts[path] = (line_no, text)
    return facts, comments


def _toml_bracket_delta(text):   # type: (str) -> int
    depth = 0
    in_string = None
    i = 0
    while i < len(text):
        ch = text[i]
        if in_string:
            if ch == '\\' and in_string == '"':
                i += 2
                continue
            if ch == in_string:
                in_string = None
        elif ch in ('"', "'"):
            in_string = ch
        elif ch == '#':
            break
        elif ch == '[':
            depth += 1
        elif ch == ']':
            depth -= 1
        i += 1
    return depth


def _toml_inline_facts(text, prefix, line_no, facts):
    # type: (str, List[str], int, Dict[tuple, Tuple[int, Optional[str]]]) -> None
    """Record the line of keys inside a single-line inline table; values come from the TOML library."""
    for match in re.finditer(r'(?:\{|,)\s*([A-Za-z0-9_\-."\' ]+?)\s*=', text):
        parts, _ = _toml_read_key(match.group(1), 0)
        if parts:
            facts.setdefault(tuple(prefix + parts), (line_no, None))


def _toml_scalar_text(value):   # type: (Any) -> str
    import datetime
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, datetime.datetime):
        text = value.isoformat()
        return text[:-6] + 'Z' if text.endswith('+00:00') else text
    if isinstance(value, (datetime.date, datetime.time)):
        return value.isoformat()
    if isinstance(value, float):
        return repr(value)
    return str(value)


def parse_toml(content):   # type: (str) -> ParseResult
    """Tables, dotted keys and inline tables flatten as ``a.b``; scalars keep their source text; arrays and
    ``[[array tables]]`` are skipped; comment lines directly above a key are notes."""
    try:
        import tomllib    # type: ignore
    except ImportError:
        try:
            import tomli as tomllib    # type: ignore
        except ImportError:
            return _failure('TOML support requires Python 3.11 or later, or the tomli package (pip install tomli).')
    try:
        data = tomllib.loads(content)
    except tomllib.TOMLDecodeError as e:
        issue = {'code': 'invalid_syntax'}
        m = re.search(r'line (\d+)', str(e))
        if m:
            issue['line'] = int(m.group(1))
        return _failure('Invalid TOML - the file could not be parsed.', [issue])

    facts, comments = _toml_scan(content)
    out = ParseResult(True)

    def skip(line, warning):
        out.warnings.append(f'Line {line}: {warning}' if line else warning)
        out.issues.append({'code': 'unsupported_value', 'line': line} if line else {'code': 'unsupported_value'})

    def notes_above(line):
        notes = []
        above = (line or 0) - 1
        while above > 0 and above in comments:
            notes.insert(0, comments[above])
            above -= 1
        return notes

    def walk(table, prefix):
        for key, value in table.items():
            path = prefix + [key]
            full_key = '.'.join(path)
            fact = facts.get(tuple(path))
            line = fact[0] if fact else None
            if isinstance(value, list):
                skip(line, f'Key "{full_key}" is an array - skipped (only single values are imported).')
            elif isinstance(value, dict):
                if not value:
                    skip(line, f'Table "{full_key}" has no values - skipped.')
                else:
                    walk(value, path)
            else:
                text = value if isinstance(value, str) else (fact[1] if fact and fact[1] else _toml_scalar_text(value))
                out.pairs.append(_with_notes(full_key, text, notes_above(line)))
                out.positions.append({'line': line} if line else {})

    walk(data, [])
    out.issues.sort(key=lambda x: x.get('line') or 0)
    if not out.pairs:
        if out.warnings:
            return _failure('No key-value pairs found in TOML file.', out.issues)
        return _failure('The TOML file appears to be empty or contains only comments.', out.issues)
    return out


_PARSERS = {
    'env': parse_env,
    'properties': parse_properties,
    'json': parse_json,
    'yaml': parse_yaml,
    'toml': parse_toml,
}


def parse_content(fmt, content):   # type: (str, str) -> ParseResult
    parser = _PARSERS.get(fmt)
    if parser is None:
        raise PropertyFileError(f'Unsupported format "{fmt}". Supported: {", ".join(FORMATS)}')
    # The Vault's String.trim() drops a byte order mark; Python's strip() does not
    if content.startswith('\ufeff'):
        content = content[1:]
    return parser(content)


def format_for_file(path):   # type: (str) -> Optional[str]
    name = os.path.basename(path).lower()
    if name == '.env' or name.startswith('.env.'):
        return 'env'
    return _EXTENSIONS.get(os.path.splitext(name)[1])


# ---------------------------------------------------------------------------
# Strict import (strict-import.ts)
# ---------------------------------------------------------------------------

_ERROR_TEXT = {
    'missing_separator': 'not a key/value line',
    'empty_key': 'empty variable name',
    'unsupported_syntax': 'unsupported syntax',
    'unsupported_value': 'value is not a single value (list, empty or nested)',
    'invalid_value': 'invalid value',
    'invalid_syntax': 'the content could not be parsed',
    'duplicate_key': 'variable name repeated',
    'empty_content': 'no variables found',
    'too_large': 'content is too large',
    'too_many_variables': 'too many variables',
    'binary_content': 'content is not UTF-8 text',
    'markup_content': 'content looks like HTML or XML',
}


class PropertyFileContentError(PropertyFileError):
    def __init__(self, errors, error_count):   # type: (List[Dict[str, Any]], int) -> None
        self.errors = errors
        self.error_count = error_count
        super().__init__(describe_errors(errors, error_count))


def _describe_error(error):   # type: (Dict[str, Any]) -> str
    text = _ERROR_TEXT.get(error.get('code'), error.get('code') or 'error')
    if error.get('code') == 'duplicate_key':
        first = error.get('first_line') or error.get('first_index')
        if first is not None:
            text += f' (first seen at {"line" if error.get("first_line") else "item"} {first})'
    if error.get('limit'):
        text += f' (limit: {error["limit"]})'
    if error.get('line'):
        return f'line {error["line"]}: {text}'
    if error.get('index') is not None:
        return f'item {error["index"]}: {text}'
    return text


def describe_errors(errors, error_count=None):   # type: (List[Dict[str, Any]], Optional[int]) -> str
    count = error_count if error_count is not None else len(errors)
    lines = [f'The content is not a valid property file ({count} error{"" if count == 1 else "s"}):']
    lines.extend(f'  {_describe_error(e)}' for e in errors)
    if count > len(errors):
        lines.append(f'  ... and {count - len(errors)} more')
    return '\n'.join(lines)


def _content_failure(errors):   # type: (List[Dict[str, Any]]) -> PropertyFileContentError
    return PropertyFileContentError(errors[:MAX_IMPORT_ERRORS], len(errors))


def parse_strict(fmt, content):   # type: (str, str) -> List[Pair]
    """All-or-nothing parse: anything the lenient parser would skip, and any repeated name, fails the import.

    Raises :class:`PropertyFileContentError` with positions only (never keys, values or line text).
    """
    if len(content.encode('utf-8', errors='surrogatepass')) > MAX_IMPORT_CONTENT_BYTES:
        raise _content_failure([{'code': 'too_large', 'limit': MAX_IMPORT_CONTENT_BYTES}])
    if '\u0000' in content or '\ufffd' in content:
        raise _content_failure([{'code': 'binary_content'}])
    if looks_like_markup(content):
        raise _content_failure([{'code': 'markup_content'}])

    result = parse_content(fmt, content)
    if not result.ok:
        raise _content_failure(list(result.issues) or [{'code': 'empty_content'}])

    errors = list(result.issues)
    first_seen = {}   # type: Dict[str, Dict[str, int]]
    for i, pair in enumerate(result.pairs):
        position = result.positions[i] if i < len(result.positions) else {}
        first = first_seen.get(pair['key'])
        if first is None:
            first_seen[pair['key']] = position
            continue
        error = {'code': 'duplicate_key'}
        error.update(position)
        if first.get('line') is not None:
            error['first_line'] = first['line']
        if first.get('index') is not None:
            error['first_index'] = first['index']
        errors.append(error)
    if len(result.pairs) > MAX_VARIABLES:
        errors.append({'code': 'too_many_variables', 'limit': MAX_VARIABLES})
    if not result.pairs:
        errors.append({'code': 'empty_content'})
    if errors:
        errors.sort(key=lambda e: e.get('line') if e.get('line') is not None else
                    e.get('index') if e.get('index') is not None else float('inf'))
        raise _content_failure(errors)
    return [new_pair(p['key'], p['value'], p.get('notes') or '') for p in result.pairs]


def decode_content(data):   # type: (bytes) -> str
    """UTF-8 text with a leading BOM removed; undecodable bytes become U+FFFD (rejected as binary)."""
    text = data.decode('utf-8', errors='replace')
    return text[1:] if text.startswith('\ufeff') else text


def read_file(path, fmt=None):   # type: (str, Optional[str]) -> Tuple[List[Pair], str]
    """Strictly parse a local property file. Returns (variables, format)."""
    path = os.path.expanduser(path)
    fmt = fmt or format_for_file(path)
    if not fmt:
        raise PropertyFileError(f'Cannot tell the format of "{os.path.basename(path)}" from its name. '
                                f'Use --format with one of: {", ".join(FORMATS)}')
    if not os.path.isfile(path):
        raise PropertyFileError(f'File "{path}" does not exist or is not a regular file.')
    if os.path.getsize(path) > MAX_IMPORT_CONTENT_BYTES:
        raise _content_failure([{'code': 'too_large', 'limit': MAX_IMPORT_CONTENT_BYTES}])
    with open(path, 'rb') as f:
        data = f.read(MAX_IMPORT_CONTENT_BYTES + 1)
    return parse_strict(fmt, decode_content(data)), fmt


# Safety cap for the Vault-UI-style import, which has no size limit of its own
MAX_LENIENT_IMPORT_BYTES = 10 * 1024 * 1024


def read_file_lenient(path, fmt=None):   # type: (str, Optional[str]) -> Tuple[List[Pair], List[str], str]
    """Read a local property file the way the Vault import dialog does (``KVPImportModal``).

    Lines the parser cannot use are skipped and reported as warnings (which name lines and keys, never
    values); repeated names are kept for :func:`import_like_vault_ui`. A file that is empty, looks like
    HTML/XML, or has nothing importable is an error. Returns (variables, warnings, format).
    """
    path = os.path.expanduser(path)
    fmt = fmt or format_for_file(path)
    if not fmt:
        raise PropertyFileError(f'Cannot tell the format of "{os.path.basename(path)}" from its name. '
                                f'Use --format with one of: {", ".join(FORMATS)}')
    if not os.path.isfile(path):
        raise PropertyFileError(f'File "{path}" does not exist or is not a regular file.')
    if os.path.getsize(path) > MAX_LENIENT_IMPORT_BYTES:
        raise PropertyFileError(f'File "{os.path.basename(path)}" is larger than {MAX_LENIENT_IMPORT_BYTES} bytes.')
    with open(path, 'rb') as f:
        content = decode_content(f.read(MAX_LENIENT_IMPORT_BYTES + 1))
    name = os.path.basename(path)
    if not content.strip():
        raise PropertyFileError(f'"{name}": the file is empty.')
    if looks_like_markup(content):
        raise PropertyFileError(f'"{name}": the file appears to be HTML or XML, not a key-value config file.')
    result = parse_content(fmt, content)
    if not result.ok:
        raise PropertyFileError(f'"{name}": {result.reason}')
    pairs = [new_pair(p['key'], p['value'], p.get('notes') or '') for p in result.pairs]
    return pairs, [f'"{name}": {w}' for w in result.warnings], fmt
