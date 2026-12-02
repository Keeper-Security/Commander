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

A ``keyValuePairs`` field stores its entries as a list of objects::

    [{"key": "connections", "value": "on", "notes": ""}, ...]

Values can be supplied as inline text, as JSON, or loaded from a property file
(.env, .properties, .json, .yaml/.yml, .toml).
"""

import json
import os
from typing import Any, Dict, List

PAIR_PROPERTIES = ('key', 'value', 'notes')
SUPPORTED_FILE_EXTENSIONS = ('.env', '.properties', '.json', '.yaml', '.yml', '.toml')


def new_pair(key, value='', notes=''):   # type: (Any, Any, Any) -> Dict[str, str]
    return {'key': _to_str(key).strip(), 'value': _to_str(value), 'notes': _to_str(notes)}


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


def _is_pair_object(obj):   # type: (Any) -> bool
    return isinstance(obj, dict) and 'key' in obj and set(obj.keys()).issubset(PAIR_PROPERTIES)


def from_object(obj):   # type: (Any) -> List[Dict[str, str]]
    """Convert parsed JSON/YAML/TOML content into a list of pairs.

    Accepted shapes:
      * a pair object:            {"key": "k", "value": "v", "notes": ""}
      * a list of pair objects:   [{"key": "k", "value": "v"}, ...]
      * a mapping of key -> value: {"k1": "v1", "k2": "v2"}
    Nested values (objects/arrays) are stored as compact JSON text.
    """
    if _is_pair_object(obj):
        return [new_pair(obj.get('key'), obj.get('value'), obj.get('notes'))]
    if isinstance(obj, dict):
        return [new_pair(k, v) for k, v in obj.items()]
    if isinstance(obj, list):
        pairs = []
        for item in obj:
            if _is_pair_object(item):
                pairs.append(new_pair(item.get('key'), item.get('value'), item.get('notes')))
            else:
                raise ValueError(
                    f'Invalid key/value pair: {json.dumps(item, default=str)}. '
                    'Expected an object like {"key": "...", "value": "..."}')
        return pairs
    raise ValueError('Expected an object or an array of {"key": "...", "value": "..."} objects')


def parse_text(text):   # type: (str) -> List[Dict[str, str]]
    """Parse inline ``KEY=VALUE`` entries separated by ``;`` or new lines."""
    pairs = []
    if not isinstance(text, str):
        return pairs
    for line in text.splitlines():
        for entry in line.split(';'):
            entry = entry.strip()
            if not entry:
                continue
            key, sep, value = entry.partition('=')
            key = key.strip()
            if not key:
                raise ValueError(f'Invalid key/value pair "{entry}": key cannot be empty')
            pairs.append(new_pair(key, value.strip() if sep else ''))
    return pairs


def _unquote(value):   # type: (str) -> str
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        inner = value[1:-1]
        if value[0] == '"':
            inner = inner.replace('\\n', '\n').replace('\\"', '"').replace('\\\\', '\\')
        return inner
    return value


def parse_env(text):   # type: (str) -> List[Dict[str, str]]
    """Parse dotenv content: ``KEY=VALUE`` lines, ``#`` comments, optional ``export`` prefix."""
    pairs = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('export '):
            line = line[len('export '):].lstrip()
        key, sep, value = line.partition('=')
        key = key.strip()
        if not sep or not key:
            continue
        value = value.strip()
        if value[:1] in ('"', "'"):
            quote = value[0]
            end = value.find(quote, 1)
            while end > 0 and quote == '"' and value[end - 1] == '\\':
                end = value.find(quote, end + 1)
            value = _unquote(value[:end + 1]) if end > 0 else value
        else:
            comment = value.find(' #')
            if comment >= 0:
                value = value[:comment].rstrip()
        pairs.append(new_pair(key, value))
    return pairs


def parse_properties(text):   # type: (str) -> List[Dict[str, str]]
    """Parse Java-style .properties content (``=`` or ``:`` separators, ``#``/``!`` comments,
    trailing-backslash line continuation)."""
    logical_lines = []
    buffer = ''
    for raw in text.splitlines():
        line = raw.lstrip() if not buffer else raw.strip()
        if not buffer and (not line or line[0] in ('#', '!')):
            continue
        trailing = len(line) - len(line.rstrip('\\'))
        if trailing % 2 == 1:
            buffer += line[:-1]
            continue
        logical_lines.append(buffer + line)
        buffer = ''
    if buffer:
        logical_lines.append(buffer)

    pairs = []
    for line in logical_lines:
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
        key = line[:key_end]
        rest = line[key_end:].lstrip()
        if rest[:1] in ('=', ':'):
            rest = rest[1:].lstrip()
        key = key.replace('\\=', '=').replace('\\:', ':').replace('\\ ', ' ')
        value = rest.replace('\\n', '\n').replace('\\t', '\t')
        if key:
            pairs.append(new_pair(key, value))
    return pairs


def parse_content(content, extension):   # type: (str, str) -> List[Dict[str, str]]
    extension = (extension or '').lower()
    if extension == '.env':
        return parse_env(content)
    if extension == '.properties':
        return parse_properties(content)
    if extension == '.json':
        try:
            data = json.loads(content)
        except json.JSONDecodeError as e:
            raise ValueError(f'Invalid JSON: {e}')
        return from_object(data)
    if extension in ('.yaml', '.yml'):
        try:
            import yaml
        except ImportError:
            raise ValueError('YAML files require the PyYAML package: pip install pyyaml')
        try:
            data = yaml.safe_load(content)
        except yaml.YAMLError as e:
            raise ValueError(f'Invalid YAML: {e}')
        return from_object(data) if data is not None else []
    if extension == '.toml':
        try:
            import tomllib as toml_parser
        except ImportError:
            try:
                import tomli as toml_parser
            except ImportError:
                raise ValueError('TOML files require Python 3.11+ or the tomli package: pip install tomli')
        try:
            data = toml_parser.loads(content)
        except Exception as e:
            raise ValueError(f'Invalid TOML: {e}')
        return from_object(data)
    raise ValueError(f'Unsupported property file type "{extension or "(none)"}". '
                     f'Supported: {", ".join(SUPPORTED_FILE_EXTENSIONS)}')


def parse_file(file_name):   # type: (str) -> List[Dict[str, str]]
    """Load key/value pairs from a property file; the format is selected by file extension."""
    path = os.path.expanduser(file_name)
    if not os.path.isfile(path):
        raise ValueError(f'Property file "{file_name}" not found')
    _, extension = os.path.splitext(path)
    if not extension and os.path.basename(path).lower() == '.env':
        extension = '.env'
    with open(path, 'r', encoding='utf-8-sig') as f:
        content = f.read()
    try:
        return parse_content(content, extension)
    except ValueError as e:
        raise ValueError(f'Property file "{file_name}": {e}')


def export_pair(pair):   # type: (Any) -> str
    if isinstance(pair, dict):
        key = _to_str(pair.get('key'))
        value = _to_str(pair.get('value'))
        if key or value:
            return f'{key}={value}'
    return ''
