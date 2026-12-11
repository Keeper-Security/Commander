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

"""Severity prefixes for the log lines of `pam project import` / `extend` (dry run and real run).

The parsers and the pre-flight checks report a problem with ``logging.warning`` / ``logging.error`` - the same call the
real run makes. In the console those lines carry no marker, so in a long run they cannot be told apart from the plan or
progress lines. While a command runs every warning gets ``[WARN]`` and every error ``[ERROR]`` in front of its text (the
level is the one of the call, nothing is guessed). The one exception is an error that STOPS the run: it is logged with
``extra={"bails_out": True}`` and keeps its text as it is - an error that skips something and goes on (to be fixed later
by ``extend`` / ``update``) is the one worth a marker.
"""

import logging
import re
from contextlib import contextmanager

_ANSI = re.compile(r'\x1b\[[0-9;]*m')
_ALREADY = re.compile(r'\s*(warning|error)\b', re.IGNORECASE)
_PREFIX = {logging.WARNING: '[WARN] ', logging.ERROR: '[ERROR] ', logging.CRITICAL: '[ERROR] '}


class SeverityPrefix(logging.Filter):
    """Put ``[WARN]`` / ``[ERROR]`` in front of warning and error records (once, and not when the text says it)."""

    def filter(self, record: logging.LogRecord) -> bool:
        prefix = _PREFIX.get(record.levelno)
        if prefix and getattr(record, 'bails_out', False):
            return True
        if prefix and not getattr(record, '_dry_run_prefixed', False):
            text = record.getMessage()
            record._dry_run_prefixed = True
            if not _ALREADY.match(_ANSI.sub('', text)):
                record.msg = prefix + text
                record.args = ()
        return True


@contextmanager
def log_severity_prefix(enabled: bool = True):
    """While the block runs (and *enabled*), the handlers of the root logger prefix warnings and errors."""
    if not enabled:
        yield
        return
    flt = SeverityPrefix()
    handlers = list(logging.getLogger().handlers)
    for handler in handlers:
        handler.addFilter(flt)
    try:
        yield
    finally:
        for handler in handlers:
            handler.removeFilter(flt)


dry_run_log_prefix = log_severity_prefix        # the first name of it


def plan_lines(plan: dict) -> list:
    """The dry-run plan of ``BatchPamImportEngine.simulate()`` as a few readable lines (counts, not one line per record)."""
    lines = []
    tiers = plan.get('tiers') or []
    lines.append('[DRY RUN] Plan - creation tiers (%d): %s' % (
        len(tiers), ', '.join(f"{t.get('name')} {t.get('count')}" for t in tiers) or 'none'))
    dispatch = plan.get('step2_dispatch') or []
    kinds = {}
    for item in dispatch:
        kinds[item.get('step2')] = kinds.get(item.get('step2'), 0) + 1
    new_users = sum(len(item.get('new_users') or []) for item in dispatch)
    lines.append('[DRY RUN] Plan - DAG setup (graph, rotation, JIT, KeeperAI, workflow): %d resource(s) in full, %d existing '
                 'resource(s) with %d new user(s), %d skipped' % (
                     kinds.get('run_step2_full', 0), kinds.get('run_step2_extend_existing', 0), new_users,
                     kinds.get('skip', 0)))
    refs = {}
    for ref in plan.get('deferred_refs') or []:
        refs[ref.get('settings_field')] = refs.get(ref.get('settings_field'), 0) + 1
    lines.append('[DRY RUN] Plan - deferred references patched after the records exist: %d%s' % (
        plan.get('deferred_ref_count', 0), (' (' + ', '.join(f'{k} {v}' for k, v in sorted(refs.items())) + ')') if refs else ''))
    links = {}
    for link in plan.get('deferred_links') or []:
        links[link.get('field_type')] = links.get(link.get('field_type'), 0) + 1
    lines.append('[DRY RUN] Plan - deferred record links: %d%s' % (
        plan.get('deferred_link_count', 0), (' (' + ', '.join(f'{k} {v}' for k, v in sorted(links.items())) + ')') if links else ''))
    warnings = plan.get('link_count_warnings') or []
    if warnings:
        lines.append('[DRY RUN] Plan - %d record(s) would exceed the typed record_links limit' % len(warnings))
    tail = plan.get('import_tail') or {}
    if tail.get('applies'):
        lines.append('[DRY RUN] Plan - import tail: PAM configuration scripts %s, domain admin link %s' % (
            'yes' if tail.get('pam_config_scripts') else 'no', 'yes' if tail.get('domain_admin_link') else 'no'))
    else:
        lines.append('[DRY RUN] Plan - import tail: not needed')
    lines.append('[DRY RUN] Plan - pre-flight: %d warning(s), %d error(s) (shown above)' % (
        len(plan.get('preflight_warnings') or []), len(plan.get('preflight_errors') or [])))
    return lines


def estimate_line(plan: dict) -> str:
    """The estimated run time of the plan (fixed placeholder rates), '' in Service Mode."""
    est = (plan or {}).get('estimate') or {}
    if not est:
        return ''
    from .eta import format_duration
    parts = est.get('parts') or {}
    return ('[DRY RUN] Estimated run time: ~%s (records and files %s, graph %s, %d rotation call(s) %s; initial estimate)'
            % (format_duration(est.get('seconds', 0)), format_duration(parts.get('records', 0)),
               format_duration(parts.get('graph', 0)), est.get('rotation_calls', 0),
               format_duration(parts.get('rotations', 0))))


def print_dry_run_plan(plan: dict, verbose: bool) -> None:
    """The estimated run time; ``-d -v``: also the plan; ``-d``: a reminder how to see it."""
    line = estimate_line(plan)
    if line:
        print(line)
    if verbose:
        for line in plan_lines(plan or {}):
            print(line)
    else:
        print('[DRY RUN] Run with -d -v to see the full dry-run plan (creation tiers, Step 2, deferred references, import tail).')
