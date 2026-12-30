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

"""`pam project update` - bring EXISTING PAM records in line with an import JSON.

Phases: options -> JSON -> scope of the KSM app -> match every JSON item to a vault record -> read the current
state -> compare -> report -> (confirm) -> apply. This module does the I/O and the orchestration; the matching and
the comparison are pure (``update_plan``, ``update_diff``, ``update_compare``), the output is ``update_report``.

A write run (no `-d` / `--estimate`) asks for confirmation (`-y` skips it) and writes through ``update_apply`` (graph
settings), ``update_records``, ``update_files`` and ``update_rotation``.
"""

from __future__ import annotations

import argparse
import json
import logging
import os.path
import sys
import time
from typing import Any, Dict, List, Optional

from .eta import print_total_took
from .import_items import KIND_RESOURCE, load_items
from .ksm_scope import collect_ksm_scope
from .nsf_helpers import find_pam_configuration, get_ksm_app_folders, nsf_record_can_edit, refresh_stale_nsf_records
from .port_forward_validation import preflight_port_forward
from .record_matcher import RecordIndex, remove_record_uids
from .service_files import require_service_input_file, service_mode_files_warning, strip_files
from .update_apply import _comparator as change_comparator, apply_graph
from .update_records import apply_records
from .update_files import apply_files
from .update_rotation import apply_rotations
from . import update_diff as ud
from . import update_plan as up
from . import update_report as report
from .update_report import print_report
from .vault_reader import read_vault_state
from .workflow_apply import approver_warnings
from ..base import Command
from ..workflow.helpers import can_configure_workflow_settings
from ..pam import gateway_helper
from ..pam.config_helper import configuration_controller_get
from ... import api, utils, vault
from ...display import bcolors
from ...error import CommandError
from ...proto import pam_pb2

PROG = 'pam project update'

SYNTAX_HELP = '''\
pam project update - bring EXISTING PAM records in line with an import JSON

WHAT IT DOES
  Reads the same JSON as `pam project import` and `pam project extend`, compares it with the records and the
  graph settings (connection, JIT, KeeperAI, rotation, workflow ...) that are already in the vault and changes
  only what differs. It never creates and never removes records:
    in the JSON but not in the vault -> error: run `pam project extend` first (nothing is written)
    in the vault but not in the JSON -> counted and left alone
  Only the "pam_data" part of the JSON is used (the "project", "pam_configuration" ... parts are ignored).
  Only the keys you WROTE in the JSON are compared. A key you did not write is never reset to a default.

WHICH RECORDS
  -c is the PAM configuration (UID or title). Its KSM application decides what is in scope: the records in the
  folders shared to that application. A JSON item is matched by `uid`, else by `folder_path` + title, else by
  title. `--ignore-uids` skips the JSON `uid` and matches by title (use this with an export from another vault).
  These are plan ERRORS (everything is listed, nothing is written): the record is not found, it is in a
  folder that is not shared to the application, the title matches several records, two JSON items match one
  record, the type differs, the record belongs to another configuration or is not linked to this one, you have
  no write permission, or a file named in the JSON is missing on this computer.

HOW IT MERGES
  `update` only MERGES the JSON into what is already in the vault: keep everything the JSON does not mention;
  where both set a value the JSON wins; AI tags, custom fields and workflow approvers are added to the existing
  ones (union); the workflow allowed_days and time_ranges are replaced by the JSON as a whole. Nothing that the
  JSON does not write is removed or reset (a workflow approver that is only in the vault is kept and reported).
  A null or an empty value in the JSON is "not given": it never changes or blanks a vault value (one warning per
  record names the keys).
  Never touched: record uid / type / folder, locked, service_names.

WHAT IS WRITTEN (in this order)
  1. graph settings: connection options, JIT, KeeperAI, admin / launch credentials, workflow
  2. record fields (a record changed in the vault meanwhile is read again and sent once more)
  3. attachment and script files, compared by name and size: a new name is uploaded and added, the same name with
     another size is uploaded and replaces the old reference, the same name and size is left alone; files are
     never removed
  4. rotations: enabled, schedule and password_complexity of a user that has one; a user that has none gets it
     (a general rotation needs the machine and an administrative credential on it)
  Reported as NOT WRITTEN YET (they stay differences on the next run): a nested iam_user / scripts_only / saas
  user (put it in the top-level users or use `pam rotation edit`), a change of such a rotation whose profile
  differs from the one in the vault, a saas rotation without exactly one SaaS configuration record.

PASSWORDS (--include-passwords)
  By default passwords are skipped (rotation may have changed them in the vault). If some differ you get one
  warning with the count. With --include-passwords the vault passwords are REPLACED by the JSON ones. Omitting a
  password from the JSON never removes it. Passwords, secrets and notes are never printed. Secrets are the user
  password, private key and one-time-code seed, custom fields of a secret type (password, secret, oneTimeCode,
  pinCode, keyPair ...), and the connection keys client_key and preconnection_blob.

ERRORS, SERVICE MODE
  Plan errors stop the run before anything is written. An error while writing is reported for that record and the
  run goes on; run the same command again to finish. In Service Mode and when input is not a terminal -y is
  required; in Service Mode attachment / script files are skipped with a warning (--skip-attachments skips them
  in any mode) and a request whose FILEDATA names such a file is refused with HTTP 403.
  --format json needs -y, -d or --estimate. In Service Mode a plan error is answered with status "error" (HTTP
  400, the list is in data.errors); a failure while writing stays "success": check data.summary.failed.

READING THE REPORT
  Record = changed record fields    Graph = changed graph / rotation / workflow settings
  ~ changed   + added                                    -v lists every change and the identical records
  --estimate only counts the records that differ.

NO UNDO
  Record fields can be restored from the record history in the Web Vault; graph settings cannot be restored with
  Commander. Run with -d first.

EXAMPLES
  1. See what would change (nothing is written):      pam project update -c "Prod Config" -f import.json -d
  2. The same, field by field:                        pam project update -c "Prod Config" -f import.json -d -v
  3. Apply it (shows the plan, asks to continue):     pam project update -c "Prod Config" -f import.json
  4. Apply without the question (scripts, Service Mode): ... -y
  5. Also replace the vault passwords with the JSON:  ... --include-passwords -d
  6. Quick count of what differs:                     ... --estimate
  7. Match an export from another vault by title:     ... --ignore-uids -d
'''

# EXPERIMENTAL (use at your own risk): `--mode overwrite`. The option is NOT offered any more - `update` always merges
# (MODE_MERGE). The overwrite code is kept (update_diff / update_compare / update_plan / update_apply / update_schema
# still take `mode`, and the unit tests still run it) so it can be switched on again by un-commenting the three
# places marked "EXPERIMENTAL --mode" in this file (the parser option, `execute` and `_OTHER_OPTIONS`) and by adding
# this text back to SYNTAX_HELP:
#
# MODES (--mode)
#   merge      (default) ... as in HOW IT MERGES above
#   overwrite            the record becomes what the JSON describes:
#                          - the settings object (pamSettings / pamRemoteBrowserSettings) is acted on ONLY when the
#                            JSON item has a `pam_settings` section; keys not part of it are REMOVED
#                          - custom fields are acted on ONLY when the JSON item has a `custom` list
#                          - known fields the JSON does not set are removed (never title, host, port, URL, secrets)
#                          - graph settings are not removed yet (graph_overwrite is internal and off)
#   (example: ... --mode overwrite -d, review, then add -y; it REMOVES keys and cannot be reverted by Commander)

# options that make `--syntax-help` an error when combined with it: name -> value that means "not given"
_OTHER_OPTIONS = {'config': None, 'file_name': None, 'output_format': 'text', 'dry_run': False, 'verbose': False,
                  'yes': False, 'include_passwords': False, 'skip_attachments': False,
                  'estimate': False, 'ignore_uids': False}   # EXPERIMENTAL --mode: add  'mode': 'merge'  here when the option is switched on


def load_import_json(file_name: str) -> Dict[str, Any]:
    """The JSON of ``--filename``: a file, or the JSON text itself."""
    data: Any = {}
    if not (file_name != '' and os.path.isfile(file_name)):
        try:
            data = json.loads(file_name)
        except ValueError:
            raise CommandError(PROG, f'''PAM Import JSON file not found: "{file_name}" ''')
    if not data:
        try:
            with open(file_name, encoding='utf-8') as f:
                data = json.load(f)
        except Exception as e:
            raise CommandError(PROG, f'''Unable to read file "{file_name}": {e}''')
    if not isinstance(data, dict):
        raise CommandError(PROG, 'The import JSON must be an object like {"pam_data": {"resources": [], "users": []}}')
    return data


def check_options(params, kwargs: Dict[str, Any], stdin_is_tty: Optional[bool] = None) -> None:
    """Argument errors (raised, never returned as plan errors)."""
    if kwargs.get('syntax_help'):
        given = [name for name, default in _OTHER_OPTIONS.items() if kwargs.get(name) not in (None, '', default)]
        if given:
            raise CommandError(PROG, '--syntax-help cannot be combined with other options')
        return
    if not kwargs.get('config') or not kwargs.get('file_name'):
        raise CommandError(PROG, '--config and --filename are required (except with --syntax-help)')
    dry = bool(kwargs.get('dry_run') or kwargs.get('estimate'))
    if kwargs.get('output_format') == 'json' and not (kwargs.get('yes') or dry):
        # a confirmation prompt would be mixed into the JSON on stdout
        raise CommandError(PROG, '--format json needs -y, -d or --estimate')
    if not dry and not kwargs.get('yes'):
        # Same explicit-consent rule as `nsf-convert` (needs -f/--force in Service Mode) and `universalsecretsync`
        # (never applies in Service Mode): a command that can overwrite or remove data is not confirmed implicitly.
        # In Service Mode, or whenever stdin is not a terminal, there is nobody to answer a prompt.
        tty = sys.stdin.isatty() if stdin_is_tty is None else stdin_is_tty
        if getattr(params, 'service_mode', False) or not tty:
            raise CommandError(PROG, f'{PROG} needs -y (or -d) in Service Mode and when input is not a terminal')


def _config_of(params):
    """The configuration a record belongs to, where the vault says so: the rotation cache holds it for a user (or
    resource) with a rotation. None = unknown (the PAM graph check after reading covers the resources)."""
    def config_of(uid: str):
        entry = (getattr(params, 'record_rotation_cache', None) or {}).get(uid)
        return (entry or {}).get('configuration_uid') or None
    return config_of


def _can_write(params):
    def can_write(uid: str):
        nsf = nsf_record_can_edit(params, uid)       # Nested Share Folder record: the access rows of the sync
        if nsf is not None:
            return nsf
        if uid not in (params.record_cache or {}):
            return None                      # unknown (no access rows yet, not in the cache): allowed, the server decides
        return api.resolve_record_write_path(params, uid) is not None
    return can_write


def _find_ksm_app(params, configuration) -> tuple:
    controller = configuration_controller_get(params, utils.base64_url_decode(configuration.record_uid))
    if not (controller and isinstance(controller, pam_pb2.PAMController) and controller.controllerUid):   # pylint: disable=no-member
        raise CommandError(PROG, f'Gateway UID not found for configuration {configuration.record_uid}.')
    gateways = [g for g in gateway_helper.get_all_gateways(params) if g.controllerUid == controller.controllerUid]
    if not gateways:
        raise CommandError(PROG, f'KSM APP UID not found for Gateway {utils.base64_url_encode(controller.controllerUid)}.')
    app_uid = utils.base64_url_encode(gateways[0].applicationUid)
    app = vault.KeeperRecord.load(params, app_uid)
    if not (app and isinstance(app, vault.ApplicationRecord) and app.version == 5):
        raise CommandError(PROG, f'PAM KSM Application record not found: "{app_uid}"')
    return app_uid, app, controller


def _wants_workflow(item) -> bool:
    settings = item.raw.get('pam_settings') if isinstance(item.raw.get('pam_settings'), dict) else {}
    options = settings.get('options') if isinstance(settings.get('options'), dict) else {}
    return item.kind == KIND_RESOURCE and isinstance(options.get('workflow'), dict)


class PAMProjectUpdateCommand(Command):
    parser = argparse.ArgumentParser(
        prog=PROG, add_help=True,
        description='Bring existing PAM records in line with an import JSON: merge what the JSON sets into the vault, '
                    'never create or remove records. Use --dry-run first; --syntax-help prints the long help.')
    parser.add_argument('--config', '-c', dest='config', action='store', help='PAM Configuration UID or Title')
    parser.add_argument('--filename', '-f', dest='file_name', action='store',
                        help='JSON file (or JSON text) with the import data.')
    parser.add_argument('--format', dest='output_format', choices=['text', 'json'], default='text',
                        help='Output format. json needs -y, -d or --estimate.')
    parser.add_argument('--dry-run', '-d', dest='dry_run', action='store_true', default=False,
                        help='Show what would change; write nothing.')
    parser.add_argument('--verbose', '-v', dest='verbose', action='store_true', default=False,
                        help='Field-by-field report, identical records included.')
    parser.add_argument('--yes', '-y', dest='yes', action='store_true', default=False,
                        help='Do not ask for confirmation. Required in Service Mode and when input is not a '
                             'terminal (a write run is never confirmed implicitly).')
    # EXPERIMENTAL --mode (use at your own risk; NOT offered: `update` always merges). Un-comment to switch it on:
    # parser.add_argument('--mode', dest='mode', choices=[ud.MODE_MERGE, ud.MODE_OVERWRITE], default=ud.MODE_MERGE,
    #                     help='merge (default): keys the JSON sets win, everything else stays. overwrite: the record '
    #                          'becomes what the JSON describes (REMOVES keys; cannot be reverted by Commander).')
    parser.add_argument('--include-passwords', dest='include_passwords', action='store_true', default=False,
                        help='Replace the passwords in the vault with the passwords from the JSON. By default they '
                             'are skipped, because rotation may have changed them in the vault.')
    parser.add_argument('--skip-attachments', dest='skip_attachments', action='store_true', default=False,
                        help='Do not compare or upload attachment / script files.')
    parser.add_argument('--estimate', dest='estimate', action='store_true', default=False,
                        help='Only count the records that differ; never writes.')
    parser.add_argument('--ignore-uids', dest='ignore_uids', action='store_true', default=False,
                        help='Ignore record UIDs in the JSON and match by title. Use this with an export from '
                             'another vault or tenant.')
    parser.add_argument('--syntax-help', dest='syntax_help', action='store_true', default=False,
                        help='Long help: file format, how it merges and examples.')

    def get_parser(self):
        return PAMProjectUpdateCommand.parser

    # ------------------------------------------------------------------------------------------------------
    def execute(self, params, **kwargs):
        t_start = time.monotonic()
        try:
            return self._execute(params, **kwargs)
        finally:        # last line of a real run: "Update took 5m12s" (not for -d / --estimate, nor in Service Mode)
            print_total_took('Update', t_start, params, bool(kwargs.get('dry_run') or kwargs.get('estimate')))

    def _execute(self, params, **kwargs):
        check_options(params, kwargs)
        if kwargs.get('syntax_help'):
            print(SYNTAX_HELP)
            return None

        as_json = kwargs.get('output_format') == 'json'
        dry = bool(kwargs.get('dry_run') or kwargs.get('estimate'))
        verbose = bool(kwargs.get('verbose'))
        mode = ud.MODE_MERGE                 # update only merges
        # EXPERIMENTAL --mode (use at your own risk): mode = kwargs.get('mode') or ud.MODE_MERGE
        include_passwords = bool(kwargs.get('include_passwords'))

        plan = self.build_plan(params, kwargs, mode, include_passwords)

        if as_json and (dry or plan.errors or not plan.changed):
            # plan errors are RETURNED (not raised) so a service caller gets the whole list; nothing is written
            return json.dumps(report.to_dict(plan, verbose=verbose, estimate=bool(kwargs.get('estimate'))), indent=2)
        if as_json:
            pass                                    # a write run: -y is required (check_options), nothing to print first
        elif kwargs.get('estimate'):
            print(report.estimate_line(plan))
            for e in plan.errors:
                print(f'ERROR: {e}')
            for w in plan.warnings:
                print(f'WARNING: {w}')
            for line in report.password_summary(plan):
                print(line)
        else:
            print_report(report.format_text(plan, verbose=verbose))
        if plan.errors:
            raise CommandError(PROG, f'{len(plan.errors)} error(s); nothing was written.')
        if dry:
            if kwargs.get('dry_run'):
                if not verbose:
                    print('[DRY RUN] Run with -d -v to see every record, the identical ones too, and every change field by field.')
                print('[DRY RUN COMPLETE] No changes were made.')
            return None
        if not plan.changed:
            print('Nothing to update')
            return None
        if not kwargs.get('yes'):
            if plan.mode == ud.MODE_OVERWRITE:      # EXPERIMENTAL --mode: only reachable when the option is switched on
                print(f'{bcolors.WARNING}--mode overwrite REMOVES keys that are not in the JSON; Commander cannot '
                      f'revert it.{bcolors.ENDC}')
            if input('Continue? [y/N] ').strip().lower() not in ('y', 'yes'):
                print('Cancelled; nothing was written.')
                return None
        outcome = self.apply(params, plan, kwargs)
        if as_json:
            return json.dumps(report.to_dict(plan, verbose=verbose, outcome=outcome), indent=2)
        print_report(report.format_apply(outcome))
        if outcome.errors:
            raise CommandError(PROG, f'{len(outcome.errors)} error(s) while writing; run the same command again to finish.')
        return None

    # ------------------------------------------------------------------------------------------------------
    def build_plan(self, params, kwargs: Dict[str, Any], mode: str, include_passwords: bool) -> up.UpdatePlan:
        file_name = str(kwargs.get('file_name') or '')
        config_name = str(kwargs.get('config') or '')
        require_service_input_file(params, file_name, PROG)     # Service Mode: only this request's FILEDATA file
        api.sync_down(params)
        configuration = find_pam_configuration(params, config_name)
        if not (configuration and isinstance(configuration, vault.TypedRecord) and configuration.version == 6):
            raise CommandError(PROG, f'''PAM configuration not found: "{config_name}" ''')

        data = load_import_json(file_name)
        # Service Mode never reads the host disk: attachment / script entries are dropped before they are loaded
        # (the plan reports them as one warning, like `import` and `extend`)
        service_mode = bool(getattr(params, 'service_mode', False))
        removed_files = strip_files(data) if service_mode else 0
        pam_data = data.get('pam_data') if isinstance(data.get('pam_data'), dict) else {}
        if not (pam_data.get('resources') or pam_data.get('users')):
            raise CommandError(PROG, f'''PAM data missing - file "{file_name}" must be a valid JSON ex. '''
                                     '''{"pam_data": {"resources": [], "users":[]}} ''')
        if any(key != 'pam_data' for key in data):
            logging.warning(f'{bcolors.WARNING}WARNING: Import JSON contains extra data - `update` uses only '
                            f'"pam_data": {{ }} {bcolors.ENDC}')
        if not preflight_port_forward(pam_data, PROG, bcolors):
            raise CommandError(PROG, 'The JSON failed the port_forward checks; nothing was compared.')

        app_uid, _app, _controller = _find_ksm_app(params, configuration)
        folders = get_ksm_app_folders(params, app_uid)
        if not folders:
            raise CommandError(PROG, f' No shared folders found for KSM Application: "{app_uid}" ')
        scope = collect_ksm_scope(params, app_uid, folder_roots=folders)

        if kwargs.get('ignore_uids', False) is True:
            pam_data = remove_record_uids(pam_data)
        items, problems = load_items(pam_data, configuration.record_uid)
        index = RecordIndex(scope.match_records())
        errors, missing = up.match_items(
            items, index, config_uid=configuration.record_uid,
            path_to_folder_uid={f.path: f.uid for f in scope.folders.values() if f.path},
            config_of=_config_of(params), can_write=_can_write(params), vault_has_uid=lambda uid: uid in (params.record_cache or {}),
            describe_location=scope.describe_location, folder_label=scope.folder_label)

        matched = [i for i in items if i.uid]
        # an NSF record written earlier in this session (or by another client) keeps its OLD data in the classic cache
        # after an incremental sync: refresh it with a full sync before it is compared
        refresh_stale_nsf_records(params, [i.uid for i in matched])
        state = read_vault_state(params, configuration.record_uid, [i.uid for i in matched],
                                 workflow_uids=[i.uid for i in matched if _wants_workflow(i)])
        plan = up.assemble_plan(items, index, state, errors, missing, config_uid=configuration.record_uid,
                                mode=mode, include_passwords=include_passwords,
                                scope_records=scope.record_tuples(), problems=problems,
                                skip_files=bool(kwargs.get('skip_attachments')),
                                service_mode=service_mode)
        plan.errors.extend(state.errors)
        plan.errors.extend(self.workflow_permission_errors(params, plan))
        if removed_files:
            plan.warnings.append(service_mode_files_warning(removed_files))
        # a workflow approver who is not a Keeper user would make the workflow fail when it is written
        plan.warnings.extend(approver_warnings(params, [i.obj for i in matched if i.kind == KIND_RESOURCE
                                                        and _wants_workflow(i)]))
        # The scope lines carry their own "WARNING: " (``extend`` prints them with print(), so nothing else would mark
        # them); the report adds the prefix to every entry of plan.warnings, so it is taken off here.
        for line in scope.nsf_warnings(ignored=False):
            plan.warnings.append(line[len('WARNING: '):] if line.startswith('WARNING: ') else line)
        plan.warnings.extend(scope.readonly_warnings())
        return plan

    @staticmethod
    def workflow_permission_errors(params, plan: up.UpdatePlan) -> List[str]:
        """A plan error when the plan changes a workflow and the account may not manage workflow settings (the
        "Can manage workflow settings" role enforcement): checked ONCE here, before any write, so a user without the right
        does not get the graph writes of every resource followed by one workflow error each. The enforcement is read
        fresh (the same account-summary refresh `pam workflow` commands do)."""
        titles = [r.title or r.uid for r in plan.results
                  if any(change_comparator(c) == 'workflow' for c in r.changes)]
        if not titles or can_configure_workflow_settings(params, refresh=True):
            return []
        shown = ', '.join(f'"{t}"' for t in titles[:5]) + (f' and {len(titles) - 5} more' if len(titles) > 5 else '')
        return [f'You do not have permission to manage workflow settings, which the workflow changes of {len(titles)} '
                f'resource(s) need ({shown}): the "Can manage workflow settings" enforcement policy is not enabled for '
                'your role. Ask your Keeper administrator to enable it, or take the workflow section out of the JSON.']

    def apply(self, params, plan: up.UpdatePlan, kwargs: Dict[str, Any]):
        """Write the changes of *plan*: the graph side (router), then the record fields. Errors are collected per
        record and the run goes on (plan: error policy); the caller reports them and ``update`` is run again."""
        outcome = apply_graph(params, plan, plan.config_uid)
        records = apply_records(params, plan)
        outcome.applied.extend(records.applied)
        outcome.errors.extend(records.errors)
        outcome.warnings.extend(records.warnings)
        outcome.extend(apply_files(params, plan))           # it needs the record fields written and synced
        outcome.extend(apply_rotations(params, plan))
        return outcome
