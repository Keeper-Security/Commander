#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2026 Keeper Security Inc.
# Contact: commander@keepersecurity.com
#

"""Confirmation prompts that gate every record-driven side effect in the
``connect`` / ``ssh`` commands. Defaults are *deny* (EOF, Ctrl-C and any
non-``y``/``yes`` answer all return False). Record text is escaped before
display so a malicious record cannot rewrite the prompt with terminal
control sequences.
"""

from __future__ import annotations

import os
import sys
import unicodedata
from typing import Any, List, Optional


_BANNER_WIDTH = 72

_SHELL_INTERPRETERS = frozenset({
    'sh', 'bash', 'zsh', 'ksh', 'dash', 'ash', 'fish', 'tcsh', 'csh',
})

_OTHER_INTERPRETERS = frozenset({
    'python', 'python2', 'python3',
    'perl', 'ruby', 'node', 'nodejs', 'deno',
    'osascript', 'powershell', 'pwsh', 'cmd',
    'php', 'lua', 'tclsh', 'awk',
})

_DANGEROUS_ENV_NAMES = frozenset({
    'PATH', 'IFS',
    'LD_PRELOAD', 'LD_LIBRARY_PATH', 'LD_AUDIT',
    'DYLD_INSERT_LIBRARIES', 'DYLD_LIBRARY_PATH', 'DYLD_FRAMEWORK_PATH',
    'BASH_ENV', 'ENV', 'PROMPT_COMMAND', 'PS4',
    'PYTHONSTARTUP', 'PYTHONPATH', 'PYTHONHOME',
    'PERL5OPT', 'PERL5LIB',
    'RUBYOPT', 'RUBYLIB',
    'NODE_OPTIONS', 'NODE_PATH',
    'JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS',
    'GIT_SSH', 'GIT_SSH_COMMAND', 'GIT_EXEC_PATH',
    'SSH_ASKPASS', 'EDITOR', 'VISUAL', 'PAGER',
})

_DANGEROUS_ENV_PREFIXES = ('LD_', 'DYLD_')

# SSH -o options that cause local code execution via the SSH client itself.
_DANGEROUS_SSH_OPTIONS = frozenset({
    'proxycommand',
    'localcommand',
    'permitlocalcommand',
})

_INTERPRETER_DASH_C_FLAGS = (
    '-c', '-lc', '-ic', '-Command', '-EncodedCommand',
    '-e', '-E', '/c', '/C',
)

def _use_color() -> bool:
    isatty = getattr(sys.stderr, 'isatty', None)
    return bool(isatty and isatty()) and os.environ.get('NO_COLOR') is None


def _c(code: str, text: str) -> str:
    return f'\x1b[{code}m{text}\x1b[0m' if _use_color() else text


def _bold(s: str) -> str:        return _c('1', s)
def _dim(s: str) -> str:         return _c('2', s)
def _red(s: str) -> str:         return _c('31', s)
def _yellow(s: str) -> str:      return _c('33', s)
def _cyan(s: str) -> str:        return _c('36', s)
def _bold_red(s: str) -> str:    return _c('1;31', s)
def _bold_yellow(s: str) -> str: return _c('1;33', s)
def _bold_cyan(s: str) -> str:   return _c('1;36', s)


def _sanitize(text: Optional[str]) -> str:
    """Escape terminal control/format characters from general display text.

    Ordinary backslashes and printable Unicode (including record-title
    letters) are preserved. Unicode format controls, including bidirectional
    overrides, are escaped so record text cannot reorder or invisibly alter
    the prompt.
    """
    if not isinstance(text, str):
        return ''

    escaped = []
    for c in text:
        code = ord(c)
        if c == '\n':
            escaped.append('\\n')
        elif c == '\t':
            escaped.append('\\t')
        elif c == '\r':
            escaped.append('\\r')
        elif unicodedata.category(c) in ('Cc', 'Cf', 'Cs', 'Zl', 'Zp'):
            if code <= 0xff:
                escaped.append(f'\\x{code:02x}')
            elif code <= 0xffff:
                escaped.append(f'\\u{code:04x}')
            else:
                escaped.append(f'\\U{code:08x}')
        else:
            escaped.append(c)
    return ''.join(escaped)


def _quote_prompt_value(text: Optional[str]) -> str:
    """Quote an argv/value field and escape anything outside printable ASCII.

    A quoted representation makes leading/trailing blanks visible and
    distinguishes literal backslash sequences from escaped controls.
    """
    if not isinstance(text, str):
        text = ''

    escaped = ['"']
    for c in text:
        code = ord(c)
        if c == '\\':
            escaped.append('\\\\')
        elif c == '"':
            escaped.append('\\"')
        elif c == '\n':
            escaped.append('\\n')
        elif c == '\t':
            escaped.append('\\t')
        elif c == '\r':
            escaped.append('\\r')
        elif code < 0x20 or code == 0x7f:
            if code <= 0xff:
                escaped.append(f'\\x{code:02x}')
        elif code >= 0x7f:
            if code <= 0xffff:
                escaped.append(f'\\u{code:04x}')
            else:
                escaped.append(f'\\U{code:08x}')
        else:
            escaped.append(c)
    escaped.append('"')
    return ''.join(escaped)


def _is_interpreter(prog: Optional[str]) -> bool:
    if not prog:
        return False
    base = os.path.basename(prog).lower()
    if base.endswith('.exe'):
        base = base[:-4]
    return base in _SHELL_INTERPRETERS or base in _OTHER_INTERPRETERS


def _is_dangerous_env_name(name: Optional[str]) -> bool:
    upper = (name or '').upper()
    return upper in _DANGEROUS_ENV_NAMES or upper.startswith(_DANGEROUS_ENV_PREFIXES)


def _dangerous_ssh_option(argv: List[str]) -> Optional[str]:
    """Return the canonical option name if argv contains an SSH flag that causes
    local code execution (ProxyCommand, LocalCommand, PermitLocalCommand).
    Handles both merged (-oProxyCommand=…) and split (-o ProxyCommand=…) forms.
    Returns None if no dangerous option is found.
    """
    i = 0
    while i < len(argv):
        token = argv[i]
        # Merged form: -oProxyCommand=value  or  -OLocalCommand=value
        if len(token) > 2 and token[0] == '-' and token[1] in ('o', 'O'):
            opt_name = token[2:].split('=', 1)[0]
            if opt_name.lower() in _DANGEROUS_SSH_OPTIONS:
                return opt_name
        # Split form: -o ProxyCommand=value
        elif token in ('-o', '-O') and i + 1 < len(argv):
            opt_name = argv[i + 1].split('=', 1)[0]
            if opt_name.lower() in _DANGEROUS_SSH_OPTIONS:
                return opt_name
        i += 1
    return None


def read_yes_no(prompt: Optional[str] = None) -> bool:
    """Default-deny y/n reader."""
    if prompt is None:
        prompt = f'{_bold("Proceed? [y/n]")}{_dim(" (default: n): ")}'
    try:
        return input(prompt).strip().lower() in ('y', 'yes')
    except (EOFError, KeyboardInterrupt):
        sys.stderr.write(_dim('\n(aborted - treated as "no")\n'))
        return False


def _hr() -> str:
    return _dim('─' * _BANNER_WIDTH)


def _emit_header(stage: str) -> None:
    sys.stderr.write(f'\n{_hr()}\n')
    sys.stderr.write(
        f'  {_bold_cyan("Confirmation required")}  {_dim("·")}  '
        f'{_cyan(_sanitize(stage))}\n'
    )
    sys.stderr.write(f'{_hr()}\n')


def _emit_record_source(record: Any) -> None:
    if record is None:
        return
    title = _sanitize(getattr(record, 'title', '')) or '<untitled>'
    uid = _sanitize(getattr(record, 'record_uid', '')) or '<no-uid>'
    sys.stderr.write(f'\n  {_bold("Source record")}: "{title}"\n')
    sys.stderr.write(f'  {_bold("UID")}:           {uid}\n')


def _emit_warning(lines: List[str]) -> None:
    if not lines:
        return
    sys.stderr.write(f'\n  {_bold_red("WARNING")}\n')
    for line in lines:
        sys.stderr.write(f'    {_red(line)}\n')


def _emit_section(label: str, body: List[str]) -> None:
    sys.stderr.write(f'\n  {_bold_yellow(label)}\n')
    for line in body:
        sys.stderr.write(line + '\n')


def _argv_block(argv: List[str]) -> List[str]:
    if not argv:
        return [f'    {_dim("(empty argv)")}']

    is_dash_c = (
        len(argv) >= 3
        and _is_interpreter(argv[0])
        and argv[1] in _INTERPRETER_DASH_C_FLAGS
    )

    lines: List[str] = []
    for i, raw in enumerate(argv):
        label = _dim(f'argv[{i}]')
        if is_dash_c and i == 2:
            # Render the complete original interpreter argument. Do not try
            # to reconstruct the script with a shell statement splitter.
            lines.append(
                f'    {label}  script ({len(raw)} chars; quoted, non-ASCII escaped):'
            )
            lines.append(f'             {_quote_prompt_value(raw)}')
            lines.append(f'             [end argv[2] script; {len(raw)} chars]')
            continue
        lines.append(f'    {label}  {_quote_prompt_value(raw)}')
    return lines


def confirm_argv(stage: str, argv: List[str], record: Any = None) -> bool:
    """Prompt before running a subprocess. Default-deny."""
    _emit_header(stage)
    _emit_record_source(record)
    warning_lines = [
        'Runs an external program with your user privileges.',
        'Can modify files, settings, or reach the network.',
    ]
    if argv and _is_interpreter(argv[0]):
        warning_lines.append(
            'argv[0] is a shell/scripting interpreter - it can run any code.'
        )
    dangerous_opt = _dangerous_ssh_option(argv)
    if dangerous_opt is not None:
        warning_lines.append(
            f'{_sanitize(dangerous_opt)} is set — SSH will execute a local command'
            ' on this machine with your privileges.'
        )
    _emit_warning(warning_lines)
    _emit_section('Command to execute (arguments quoted; non-ASCII escaped):', _argv_block(argv))
    sys.stderr.write('\n')
    return read_yes_no(
        f'{_bold("Run this external command? [y/n]")}{_dim(" (default: n): ")}'
    )


def confirm_env(stage: str, name: str, value: str, record: Any = None) -> bool:
    """Prompt before setting an environment variable. Default-deny."""
    _emit_header(stage)
    _emit_record_source(record)
    if _is_dangerous_env_name(name):
        _emit_warning([
            f'{_quote_prompt_value(name)} can alter how subsequent programs load',
            'or execute code (loader hijack, init hook, runtime option).',
        ])
    _emit_section('Environment variable to set (values quoted; non-ASCII escaped):', [
        f'    {_quote_prompt_value(name)} {_dim("=")} {_quote_prompt_value(value)}',
    ])
    sys.stderr.write('\n')
    return read_yes_no(
        f'{_bold("Set this variable? [y/n]")}{_dim(" (default: n): ")}'
    )


def confirm_ssh_key(stage: str, key_name: str, record: Any = None,
                    hint: Optional[str] = None) -> bool:
    """Prompt before loading a private key into the local ssh-agent. Default-deny."""
    _emit_header(stage)
    _emit_record_source(record)
    _emit_warning([
        'An SSH private key will be added to your local ssh-agent.',
        'Once loaded it can authenticate as you to any host that',
        'trusts it (including via forwarded agent: ssh -A).',
    ])
    details = [f'    {_dim("Name:")}  {_quote_prompt_value(key_name) if key_name else "<unnamed>"}']
    if hint:
        details.append(f'    {_dim("Hint:")}  {_quote_prompt_value(hint)}')
    _emit_section('Key details (values quoted; non-ASCII escaped):', details)
    sys.stderr.write('\n')
    return read_yes_no(
        f'{_bold("Add this key to your agent? [y/n]")}{_dim(" (default: n): ")}'
    )
