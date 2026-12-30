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

"""``pam cloud entitlement list|add|edit|remove``: entitlement definitions on a PAM Cloud record."""

import argparse
import json
import os
from typing import Any, Dict, List, Optional

from ..base import Command, GroupCommand, dump_report_data
from ...display import bcolors
from ...error import CommandError
from .entitlement_definitions import (
    ACCESS_LEVELS,
    AI_AGENT_ACCESS_VALUES,
    default_ai_agent_access,
    find_entitlement_definition,
    load_entitlement_definitions,
    resolve_pam_cloud_record,
    update_entitlement_definitions,
)

AI_AGENT_ACCESS_CHOICES = AI_AGENT_ACCESS_VALUES + ('default',)
TABLE_NAME_LIMIT = 5
TABLE_TEXT_LIMIT = 60

FILE_HELP = ('JSON file with entitlement definitions: a list, {"entitlements": [...]}, or one definition. '
             'Each definition has id, name, service, accessLevel, resourceSelector {allResources, tags, names, '
             'exclude}, aiAgentAccess and aiContext.')


class PAMCloudEntitlementCommand(GroupCommand):
    def __init__(self):
        super().__init__()
        self.register_command('list', PAMCloudEntitlementListCommand(),
                              'List the entitlement definitions of a PAM cloud resource', 'l')
        self.register_command('add', PAMCloudEntitlementAddCommand(),
                              'Add entitlement definitions to a PAM cloud resource', 'a')
        self.register_command('edit', PAMCloudEntitlementEditCommand(),
                              'Edit an entitlement definition, or replace them all from a JSON file', 'e')
        self.register_command('remove', PAMCloudEntitlementRemoveCommand(),
                              'Remove entitlement definitions from a PAM cloud resource', 'rm')


def _add_record_argument(parser):
    parser.add_argument('record', help='PAM cloud resource (pamCloudResource) UID, title, or folder path')


def _add_field_arguments(parser, edit):
    parser.add_argument('--name', '-n', dest='name',
                        help='Display name shown to requesters and approvers' + ('; "" removes it' if edit else ''))
    parser.add_argument('--service', '-s', dest='service',
                        help='AWS service prefix, for example s3, ec2 or dynamodb')
    parser.add_argument('--access-level', '-l', dest='access_level', choices=ACCESS_LEVELS, type=str.lower,
                        help='Highest access level a request can be approved at')
    parser.add_argument('--all-resources', '-a', dest='all_resources', action='store_true',
                        help='Select every resource of the service' + (' (replaces tags and resources)' if edit else ''))
    parser.add_argument('--tag', '-t', dest='tags', action='append', metavar='KEY[=VALUE]',
                        help='Select resources carrying this tag; repeat for more tags or values. KEY alone matches '
                             'any value' + ('. Replaces the tags' if edit else ''))
    parser.add_argument('--resource', '-r', dest='resources', action='append', metavar='NAME_OR_ARN',
                        help='Select a resource by name or ARN; repeat for more' +
                             ('. Replaces the resources' if edit else ''))
    parser.add_argument('--exclude', '-x', dest='exclude', action='append', metavar='NAME_OR_ARN',
                        help='Leave out a resource by name or ARN; repeat for more' +
                             ('. Replaces the exclusions' if edit else ''))
    parser.add_argument('--ai-agent-access', dest='ai_agent_access', choices=AI_AGENT_ACCESS_CHOICES, type=str.lower,
                        help='Whether a request made by an AI agent may be granted this entitlement. '
                             '"default": read is allowed, write and admin are blocked')
    parser.add_argument('--ai-context', dest='ai_context',
                        help='Guidance for the AI agent; it grants nothing' + ('. "" removes it' if edit else ''))


def _parse_tags(prog, specs):  # type: (str, List[str]) -> List[Dict[str, Any]]
    """``KEY`` (any value) and ``KEY=VALUE`` options as resourceSelector tags; values of the same key are merged."""
    tags = {}   # type: Dict[str, List[str]]
    any_value = set()
    for spec in specs:
        key, sep, value = spec.partition('=')
        key = key.strip()
        if not key:
            raise CommandError(prog, f'Tag "{spec}" has no key. Use --tag KEY or --tag KEY=VALUE.')
        values = tags.setdefault(key, [])
        if sep:
            if value not in values:
                values.append(value)
        else:
            any_value.add(key)
    both = sorted(k for k in any_value if tags[k])
    if both:
        raise CommandError(prog, f'Tag "{both[0]}" is given both with and without a value.')
    return [{'key': key, 'values': values} for key, values in tags.items()]


def _unique(values):  # type: (List[str]) -> List[str]
    result = []
    for value in values:
        if value not in result:
            result.append(value)
    return result


def _has_field_options(kwargs):  # type: (Dict[str, Any]) -> bool
    return any(kwargs.get(k) is not None for k in ('name', 'service', 'access_level', 'tags', 'resources', 'exclude',
                                                   'ai_agent_access', 'ai_context')) or bool(kwargs.get('all_resources'))


def _check_selector_options(prog, kwargs):
    if kwargs.get('all_resources') and (kwargs.get('tags') or kwargs.get('resources')):
        raise CommandError(prog, '--all-resources cannot be combined with --tag or --resource.')


def _read_definitions_file(prog, filename):  # type: (str, str) -> List[Dict[str, Any]]
    path = os.path.expanduser(filename)
    if not os.path.isfile(path):
        raise CommandError(prog, f'File "{filename}" not found.')
    try:
        with open(path, 'r', encoding='utf-8') as f:
            content = json.load(f)
    except ValueError as e:
        raise CommandError(prog, f'File "{filename}" is not valid JSON: {e}') from None
    if isinstance(content, dict) and 'entitlements' in content:
        content = content['entitlements']
    elif isinstance(content, dict):
        content = [content]
    if not isinstance(content, list):
        raise CommandError(prog, f'File "{filename}" must hold a list of entitlement definitions.')
    return content


def _apply_ai_options(definition, kwargs):
    ai_agent_access = kwargs.get('ai_agent_access')
    if ai_agent_access == 'default':
        definition.pop('aiAgentAccess', None)
    elif ai_agent_access:
        definition['aiAgentAccess'] = ai_agent_access
    ai_context = kwargs.get('ai_context')
    if ai_context is not None:
        if ai_context.strip():
            definition['aiContext'] = ai_context
        else:
            definition.pop('aiContext', None)


def build_definition(prog, entitlement_id, kwargs):  # type: (str, str, Dict[str, Any]) -> Dict[str, Any]
    """A definition from the ``add`` options. Validation of the result is left to the shared validator."""
    _check_selector_options(prog, kwargs)
    missing = [option for option, key in (('--id', 'entitlement_id'), ('--service', 'service'),
                                          ('--access-level', 'access_level')) if not kwargs.get(key)]
    if not (kwargs.get('all_resources') or kwargs.get('tags') or kwargs.get('resources')):
        missing.append('--all-resources, --tag or --resource')
    if missing:
        raise CommandError(prog, f'Missing {", ".join(missing)} (or use --file).')

    definition = {'id': entitlement_id.strip()}   # type: Dict[str, Any]
    if kwargs.get('name'):
        definition['name'] = kwargs['name']
    definition['service'] = kwargs['service'].strip().lower()
    definition['accessLevel'] = kwargs['access_level']
    selector = {}   # type: Dict[str, Any]
    if kwargs.get('all_resources'):
        selector['allResources'] = True
    if kwargs.get('tags'):
        selector['tags'] = _parse_tags(prog, kwargs['tags'])
    if kwargs.get('resources'):
        selector['names'] = _unique(kwargs['resources'])
    if kwargs.get('exclude'):
        selector['exclude'] = _unique(kwargs['exclude'])
    definition['resourceSelector'] = selector
    _apply_ai_options(definition, kwargs)
    return definition


def apply_edit_options(prog, definition, kwargs):  # type: (str, Dict[str, Any], Dict[str, Any]) -> Dict[str, Any]
    """A copy of *definition* with the ``edit`` options applied."""
    _check_selector_options(prog, kwargs)
    edited = json.loads(json.dumps(definition))
    name = kwargs.get('name')
    if name is not None:
        if name.strip():
            edited['name'] = name
        else:
            edited.pop('name', None)
    if kwargs.get('service'):
        edited['service'] = kwargs['service'].strip().lower()
    if kwargs.get('access_level'):
        edited['accessLevel'] = kwargs['access_level']

    selector = edited.get('resourceSelector')
    if not isinstance(selector, dict):
        selector = {}
    if kwargs.get('all_resources'):
        selector.pop('tags', None)
        selector.pop('names', None)
        selector['allResources'] = True
    if kwargs.get('tags') is not None or kwargs.get('resources') is not None:
        selector.pop('allResources', None)
    if kwargs.get('clear_tags'):
        selector.pop('tags', None)
    if kwargs.get('clear_resources'):
        selector.pop('names', None)
    if kwargs.get('clear_exclude'):
        selector.pop('exclude', None)
    if kwargs.get('tags'):
        selector['tags'] = _parse_tags(prog, kwargs['tags'])
    if kwargs.get('resources'):
        selector['names'] = _unique(kwargs['resources'])
    if kwargs.get('exclude'):
        selector['exclude'] = _unique(kwargs['exclude'])
    edited['resourceSelector'] = selector
    _apply_ai_options(edited, kwargs)
    return edited


def _limited(values, limit):  # type: (List[str], int) -> List[str]
    if len(values) <= limit + 1:
        return list(values)
    return list(values[:limit]) + [f'+{len(values) - limit} more']


def _quoted(values):  # type: (List[str]) -> str
    return ', '.join(f'"{v}"' for v in values)


def _short(text, limit=TABLE_TEXT_LIMIT):  # type: (Optional[str], int) -> str
    text = (text or '').replace('\n', ' ')
    return text if len(text) <= limit else text[:limit - 3] + '...'


def describe_resources(selector):  # type: (Any) -> List[str]
    if not isinstance(selector, dict):
        return []
    lines = []
    if selector.get('allResources') is True:
        lines.append('All resources')
    for tag in selector.get('tags') or []:
        if not isinstance(tag, dict):
            continue
        values = tag.get('values') or []
        lines.append(f'tag {tag.get("key")}=' + '|'.join(str(v) for v in values) if values
                     else f'tag {tag.get("key")} (any value)')
    lines.extend(str(n) for n in (selector.get('names') or []))
    return _limited(lines, TABLE_NAME_LIMIT)


def describe_ai_agent_access(definition):  # type: (Dict[str, Any]) -> str
    value = default_ai_agent_access(definition)
    return value if definition.get('aiAgentAccess') else f'{value} (default)'


class PAMCloudEntitlementListCommand(Command):
    parser = argparse.ArgumentParser(prog='pam cloud entitlement list',
                                     description='List the entitlement definitions of a PAM cloud resource: the cloud '
                                                 'service, the highest access level, which resources, and whether '
                                                 'AI agents may be granted it.')
    _add_record_argument(parser)
    parser.add_argument('--format', dest='format', choices=['table', 'json'], default='table',
                        help='Output format (default: table). json prints the definitions as stored on the record')

    def get_parser(self):
        return PAMCloudEntitlementListCommand.parser

    def execute(self, params, **kwargs):
        record = resolve_pam_cloud_record(params, kwargs['record'])
        definitions = load_entitlement_definitions(params, record.record_uid)

        if kwargs.get('format') == 'json':
            return json.dumps(definitions, indent=2, ensure_ascii=False)

        if not definitions:
            print(f'No entitlements are defined on "{record.title}".')
            return

        headers = ['ID', 'Name', 'Service', 'Access Level', 'Resources', 'Exclude', 'AI Agents', 'AI Context']
        table = []
        for definition in definitions:
            selector = definition.get('resourceSelector')
            exclude = selector.get('exclude') if isinstance(selector, dict) else None
            table.append([
                definition.get('id', ''),
                definition.get('name') or '',
                definition.get('service', ''),
                definition.get('accessLevel', ''),
                describe_resources(selector),
                _limited([str(x) for x in exclude or []], TABLE_NAME_LIMIT),
                describe_ai_agent_access(definition),
                _short(definition.get('aiContext')),
            ])
        return dump_report_data(table, headers, title=f'Entitlements of "{record.title}"', fmt='table')


class PAMCloudEntitlementAddCommand(Command):
    parser = argparse.ArgumentParser(prog='pam cloud entitlement add',
                                     description='Add an entitlement definition to a PAM cloud resource, or every '
                                                 'definition in a JSON file. Ids must be unique on the record.')
    _add_record_argument(parser)
    parser.add_argument('--id', '-i', dest='entitlement_id',
                        help='Entitlement id: 1 to 64 characters, unique on the record. Requests and approvals use it')
    _add_field_arguments(parser, edit=False)
    parser.add_argument('--file', dest='file', help=FILE_HELP)

    def get_parser(self):
        return PAMCloudEntitlementAddCommand.parser

    def execute(self, params, **kwargs):
        prog = self.get_parser().prog
        record = resolve_pam_cloud_record(params, kwargs['record'])

        if kwargs.get('file'):
            if kwargs.get('entitlement_id') or _has_field_options(kwargs):
                raise CommandError(prog, '--file cannot be combined with the definition options.')
            new_definitions = _read_definitions_file(prog, kwargs['file'])
            if not new_definitions:
                raise CommandError(prog, f'File "{kwargs["file"]}" has no entitlement definitions.')
        else:
            new_definitions = [build_definition(prog, kwargs.get('entitlement_id') or '', kwargs)]

        def change(current):
            for definition in new_definitions:
                entitlement_id = definition.get('id') if isinstance(definition, dict) else None
                if entitlement_id and find_entitlement_definition(current, entitlement_id):
                    raise CommandError(prog, f'Entitlement "{entitlement_id}" is already defined on '
                                               f'"{record.title}". Use "pam cloud entitlement edit" to change it.')
            return current + new_definitions

        update_entitlement_definitions(params, record.record_uid, change)
        noun = 'Entitlement' if len(new_definitions) == 1 else 'Entitlements'
        print(f'{bcolors.OKGREEN}{noun} {_quoted([d["id"] for d in new_definitions])} added to '
              f'"{record.title}".{bcolors.ENDC}')


class _NothingChanged(Exception):
    pass


class PAMCloudEntitlementEditCommand(Command):
    parser = argparse.ArgumentParser(prog='pam cloud entitlement edit',
                                     description='Change one entitlement definition of a PAM cloud resource, or '
                                                 'replace all its definitions with the ones in a JSON file. Options '
                                                 'that are not given keep their values.')
    _add_record_argument(parser)
    parser.add_argument('entitlement_id', nargs='?', help='Id of the entitlement to change')
    _add_field_arguments(parser, edit=True)
    parser.add_argument('--clear-tags', dest='clear_tags', action='store_true', help='Remove the tag selection')
    parser.add_argument('--clear-resources', dest='clear_resources', action='store_true',
                        help='Remove the resources selected by name or ARN')
    parser.add_argument('--clear-exclude', dest='clear_exclude', action='store_true', help='Remove the exclusions')
    parser.add_argument('--file', dest='file',
                        help='Replace every definition on the record with the ones in this file. ' + FILE_HELP)

    def get_parser(self):
        return PAMCloudEntitlementEditCommand.parser

    def execute(self, params, **kwargs):
        prog = self.get_parser().prog
        record = resolve_pam_cloud_record(params, kwargs['record'])
        clear_options = any(kwargs.get(k) for k in ('clear_tags', 'clear_resources', 'clear_exclude'))

        if kwargs.get('file'):
            if kwargs.get('entitlement_id') or _has_field_options(kwargs) or clear_options:
                raise CommandError(prog, '--file replaces every definition and cannot be combined with an '
                                           'entitlement id or the definition options.')
            replacement = _read_definitions_file(prog, kwargs['file'])
            summary = {}

            def replace(current):
                old_ids = {d.get('id') for d in current}
                new_ids = {d.get('id') for d in replacement if isinstance(d, dict)}
                summary['added'] = len(new_ids - old_ids)
                summary['removed'] = len(old_ids - new_ids)
                summary['changed'] = sum(1 for d in replacement if isinstance(d, dict) and d.get('id') in old_ids
                                         and d != find_entitlement_definition(current, d.get('id')))
                return replacement

            update_entitlement_definitions(params, record.record_uid, replace)
            print(f'{bcolors.OKGREEN}Saved {len(replacement)} entitlement definition(s) on "{record.title}": '
                  f'{summary["added"]} added, {summary["changed"]} changed, {summary["removed"]} removed.'
                  f'{bcolors.ENDC}')
            return

        entitlement_id = kwargs.get('entitlement_id')
        if not entitlement_id:
            raise CommandError(prog, 'Give the id of the entitlement to change, or --file to replace them all.')
        if not _has_field_options(kwargs) and not clear_options:
            raise CommandError(prog, 'Nothing to change. Give at least one option.')

        def change(current):
            definition = find_entitlement_definition(current, entitlement_id)
            if definition is None:
                ids = ', '.join(d.get('id', '') for d in current) or 'none'
                raise CommandError(prog, f'Entitlement "{entitlement_id}" is not defined on "{record.title}". '
                                           f'Defined: {ids}.')
            edited = apply_edit_options(prog, definition, kwargs)
            if edited == definition:
                raise _NothingChanged()
            return [edited if d is definition else d for d in current]

        try:
            update_entitlement_definitions(params, record.record_uid, change)
        except _NothingChanged:
            print(f'Entitlement "{entitlement_id}" already has these values. Nothing was saved.')
            return
        print(f'{bcolors.OKGREEN}Entitlement "{entitlement_id}" on "{record.title}" updated.{bcolors.ENDC}')


class PAMCloudEntitlementRemoveCommand(Command):
    parser = argparse.ArgumentParser(prog='pam cloud entitlement remove',
                                     description='Remove entitlement definitions from a PAM cloud resource. A request '
                                                 'for a removed id is denied; access granted from it ends when its '
                                                 'workflow ends.')
    _add_record_argument(parser)
    parser.add_argument('entitlement_ids', nargs='+', metavar='entitlement_id', help='Id of an entitlement to remove')

    def get_parser(self):
        return PAMCloudEntitlementRemoveCommand.parser

    def execute(self, params, **kwargs):
        prog = self.get_parser().prog
        record = resolve_pam_cloud_record(params, kwargs['record'])
        ids = _unique(kwargs['entitlement_ids'])

        def change(current):
            missing = [i for i in ids if find_entitlement_definition(current, i) is None]
            if missing:
                raise CommandError(prog, f'Entitlement "{missing[0]}" is not defined on "{record.title}". '
                                           f'Nothing was removed.')
            return [d for d in current if d.get('id') not in ids]

        update_entitlement_definitions(params, record.record_uid, change)
        noun = 'Entitlement' if len(ids) == 1 else 'Entitlements'
        print(f'{bcolors.OKGREEN}{noun} {_quoted(ids)} removed from "{record.title}".{bcolors.ENDC}')
