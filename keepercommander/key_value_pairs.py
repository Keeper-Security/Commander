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

"""Helpers for the ``keyValuePairs`` field type (used by the ``propertyFile`` record type).

A ``keyValuePairs`` field stores a list of named groups; every group holds its own pairs::

    [{"id": "<uid>", "name": "Variables1", "pairs": [{"key": "connections", "value": "on", "notes": ""}]}, ...]

Pairs can be supplied as inline text, as JSON, or loaded from a property file
(.env, .properties, .json, .yaml/.yml, .toml). Each source becomes one group.
"""

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from . import utils

Pair = Dict[str, str]
Group = Dict[str, Any]

_PAIR_PROPERTIES = ('key', 'value', 'notes')
_GROUP_PROPERTIES = ('id', 'name', 'pairs')
_ENV_INLINE_COMMENT = re.compile(r'\s#')
_PROPERTIES_ESCAPES = {'t': '\t', 'n': '\n', 'r': '\r', 'f': '\f'}

_PASSWORD_WORDS = frozenset((
    'password', 'passwd', 'pwd', 'pass', 'passphrase', 'secret', 'token', 'apikey',
    'credential', 'credentials', 'privatekey', 'secretkey', 'accesskey',
))
_PASSWORD_WORD_PAIRS = frozenset((
    ('api', 'key'), ('private', 'key'), ('secret', 'key'), ('access', 'key'), ('client', 'secret'),
))


def _to_str(value):   # type: (Any) -> str
    if value is None:
        return ''
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, str):
        return value
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, separators=(',', ':'), default=str)
    return str(value)


def _new_pair(key, value='', notes=''):   # type: (Any, Any, Any) -> Pair
    return {'key': _to_str(key).strip(), 'value': _to_str(value), 'notes': _to_str(notes)}


def _is_pair_object(obj):   # type: (Any) -> bool
    return isinstance(obj, dict) and 'key' in obj and set(obj.keys()).issubset(_PAIR_PROPERTIES)


def is_group(obj):   # type: (Any) -> bool
    return isinstance(obj, dict) and isinstance(obj.get('pairs'), list) and set(obj.keys()).issubset(_GROUP_PROPERTIES)


def new_group(pairs, name='', group_id=None):   # type: (List[Pair], Any, Optional[str]) -> Group
    return {'id': group_id or utils.generate_uid(), 'name': _to_str(name).strip(), 'pairs': pairs}


def _flatten(prefix, value, pairs):   # type: (str, Any, List[Pair]) -> None
    """{"address": {"city": "NY"}, "tags": ["a"]} -> address.city=NY, tags[0]=a"""
    if isinstance(value, dict) and value:
        for k, v in value.items():
            _flatten(f'{prefix}.{k}' if prefix else str(k), v, pairs)
    elif isinstance(value, (list, tuple)) and value:
        for i, v in enumerate(value):
            _flatten(f'{prefix}[{i}]', v, pairs)
    elif prefix:
        pairs.append(_new_pair(prefix, '' if isinstance(value, (dict, list, tuple)) else value))


def from_object(obj):   # type: (Any) -> List[Pair]
    """Convert parsed JSON/YAML/TOML content into a list of pairs.

    Accepted shapes:
      * a pair object:             {"key": "k", "value": "v", "notes": ""}
      * a list of pair objects:    [{"key": "k", "value": "v"}, ...]
      * a mapping of key -> value: {"k1": "v1", "k2": {"nested": "v"}}  (nested keys are flattened)
    """
    if _is_pair_object(obj):
        obj = [obj]
    if isinstance(obj, list):
        invalid = next((x for x in obj if not _is_pair_object(x)), None)
        if invalid is not None:
            raise ValueError(f'Invalid key/value pair: {json.dumps(invalid, default=str)}. '
                             'Expected an object like {"key": "...", "value": "..."}')
        return [_new_pair(x.get('key'), x.get('value'), x.get('notes')) for x in obj]
    if isinstance(obj, dict):
        pairs = []
        _flatten('', obj, pairs)
        return pairs
    raise ValueError('Expected an object or an array of {"key": "...", "value": "..."} objects')


def to_groups(obj, name=''):   # type: (Any, str) -> List[Group]
    """Convert parsed content into groups.

    Group objects ({"name": "...", "pairs": [...]}) or a list of them are kept as separate groups;
    any other shape accepted by ``from_object`` becomes a single group called ``name``.
    """
    if is_group(obj):
        obj = [obj]
    if isinstance(obj, list) and obj and all(is_group(x) for x in obj):
        return [new_group(from_object(x['pairs']), x.get('name'), x.get('id')) for x in obj]
    return [new_group(from_object(obj), name)]


def normalize_groups(value):   # type: (Any) -> List[Group]
    """Stored field value -> groups. Legacy flat pairs are wrapped into one unnamed group."""
    values = value if isinstance(value, list) else [value]
    groups = [x for x in values if is_group(x)]
    legacy = [x for x in values if _is_pair_object(x)]
    if legacy:
        groups.insert(0, new_group(legacy))
    return groups


def parse_text(text):   # type: (str) -> List[Pair]
    """Parse inline ``KEY=VALUE`` entries separated by ``;`` or new lines."""
    pairs = []
    for line in text.splitlines():
        for entry in line.split(';'):
            entry = entry.strip()
            if not entry:
                continue
            key, sep, value = entry.partition('=')
            if not key.strip():
                raise ValueError(f'Invalid key/value pair "{entry}": key cannot be empty')
            pairs.append(_new_pair(key, value.strip() if sep else ''))
    return pairs


def _unquote(value):   # type: (str) -> str
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        inner = value[1:-1]
        if value[0] == '"':
            inner = inner.replace('\\n', '\n').replace('\\"', '"').replace('\\\\', '\\')
        return inner
    return value


def _parse_env(text):   # type: (str) -> List[Pair]
    """dotenv: ``KEY=VALUE`` lines, ``#`` comments, optional ``export`` prefix.
    In unquoted values ``#`` starts a comment only after whitespace: ``A=x#y`` -> ``x#y``, ``A=x #y`` -> ``x``."""
    pairs = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('export '):
            line = line[len('export '):].lstrip()
        key, sep, value = line.partition('=')
        if not sep or not key.strip():
            continue
        value = value.strip()
        if value[:1] in ('"', "'"):
            quote = value[0]
            end = value.find(quote, 1)
            while end > 0 and quote == '"' and value[end - 1] == '\\':
                end = value.find(quote, end + 1)
            if end > 0:
                value = _unquote(value[:end + 1])
        else:
            comment = _ENV_INLINE_COMMENT.search(value)
            if comment:
                value = value[:comment.start()].rstrip()
        pairs.append(_new_pair(key, value))
    return pairs


def _join_continued_lines(text):   # type: (str) -> List[str]
    """Skip comments and join lines ending with an odd number of backslashes."""
    lines = []
    buffer = ''
    for raw in text.splitlines():
        line = raw.strip() if buffer else raw.lstrip()
        if not buffer and (not line or line[0] in ('#', '!')):
            continue
        trailing = len(line) - len(line.rstrip('\\'))
        if trailing % 2 == 1:
            buffer += line[:-1]
            continue
        lines.append(buffer + line)
        buffer = ''
    if buffer:
        lines.append(buffer)
    return lines


def _unescape_property(text):   # type: (str) -> str
    """Decode Java .properties escapes: \\t \\n \\r \\f, \\uXXXX; any other \\X is X."""
    chars = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch != '\\' or i + 1 >= len(text):
            chars.append(ch)
            i += 1
            continue
        escaped = text[i + 1]
        code = text[i + 2:i + 6]
        if escaped == 'u' and len(code) == 4 and all(c in '0123456789abcdefABCDEF' for c in code):
            chars.append(chr(int(code, 16)))
            i += 6
        else:
            chars.append(_PROPERTIES_ESCAPES.get(escaped, escaped))
            i += 2
    return ''.join(chars)


def _parse_properties(text):   # type: (str) -> List[Pair]
    """Java .properties: ``=``, ``:`` or whitespace separators, ``#``/``!`` comments, line continuation."""
    pairs = []
    for line in _join_continued_lines(text):
        key_end = len(line)
        i = 0
        while i < len(line):
            ch = line[i]
            if ch == '\\':
                i += 2
                continue
            if ch in ('=', ':') or ch.isspace():
                key_end = i
                break
            i += 1
        rest = line[key_end:].lstrip()
        if rest[:1] in ('=', ':'):
            rest = rest[1:].lstrip()
        key = _unescape_property(line[:key_end])
        if key:
            pairs.append(_new_pair(key, _unescape_property(rest)))
    return pairs


def _parse_json(text):   # type: (str) -> Any
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f'Invalid JSON: {e}')


def _parse_yaml(text):   # type: (str) -> Any
    try:
        import yaml
    except ImportError:
        raise ValueError('YAML files require the PyYAML package: pip install pyyaml')
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise ValueError(f'Invalid YAML: {e}')
    return data if data is not None else []


def _parse_toml(text):   # type: (str) -> Any
    try:
        import tomllib as toml_parser
    except ImportError:
        try:
            import tomli as toml_parser
        except ImportError:
            raise ValueError('TOML files require Python 3.11+ or the tomli package: pip install tomli')
    try:
        return toml_parser.loads(text)
    except toml_parser.TOMLDecodeError as e:
        raise ValueError(f'Invalid TOML: {e}')


_FILE_PARSERS = {
    '.env': _parse_env,
    '.properties': _parse_properties,
    '.json': _parse_json,
    '.yaml': _parse_yaml,
    '.yml': _parse_yaml,
    '.toml': _parse_toml,
}


def parse_file(file_name, name=None):   # type: (str, Optional[str]) -> List[Group]
    """Load a property file as groups; the format is selected by file extension.
    The group is named ``name`` or, when omitted, after the file."""
    path = os.path.expanduser(file_name)
    if not os.path.isfile(path):
        raise ValueError(f'Property file "{file_name}" not found')
    _, extension = os.path.splitext(path)
    if not extension and os.path.basename(path).lower() == '.env':
        extension = '.env'
    parser = _FILE_PARSERS.get(extension.lower())
    if parser is None:
        raise ValueError(f'Property file "{file_name}": unsupported type "{extension or "(none)"}". '
                         f'Supported: {", ".join(_FILE_PARSERS)}')
    with open(path, 'r', encoding='utf-8-sig') as f:
        content = f.read()
    try:
        return to_groups(parser(content), os.path.basename(path) if name is None else name)
    except ValueError as e:
        raise ValueError(f'Property file "{file_name}": {e}')


def _key_words(key):   # type: (str) -> List[str]
    """Split a key on non-alphanumerics and camelCase: 'dbAdmin_PASSWORD' -> ['db', 'admin', 'password']"""
    words = []
    current = ''
    prev = ''
    for ch in key:
        if not ch.isalnum():
            if current:
                words.append(current)
            current = ''
        elif ch.isupper() and prev.islower() and current:
            words.append(current)
            current = ch
        else:
            current += ch
        prev = ch
    if current:
        words.append(current)
    return [w.lower() for w in words]


def is_password_key(key):   # type: (str) -> bool
    """True when the key names a password-type value, e.g. DB_PASSWORD, apiKey, client-secret."""
    words = _key_words(key)
    return (any(w in _PASSWORD_WORDS for w in words) or
            any(pair in _PASSWORD_WORD_PAIRS for pair in zip(words, words[1:])))


def split_password_pairs(pairs):   # type: (List[Pair]) -> Tuple[List[Pair], List[Pair]]
    """Split pairs into (plain pairs, password pairs) based on the key name."""
    plain = []
    passwords = []
    for pair in pairs:
        (passwords if is_password_key(pair['key']) else plain).append(pair)
    return plain, passwords


def export_pair(pair):   # type: (Any) -> str
    if is_group(pair):
        return '; '.join(x for x in (export_pair(p) for p in pair['pairs']) if x)
    if isinstance(pair, dict):
        key = _to_str(pair.get('key'))
        value = _to_str(pair.get('value'))
        if key or value:
            return f'{key}={value}'
    return ''
