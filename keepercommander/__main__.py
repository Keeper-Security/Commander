# -*- coding: utf-8 -*-
#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2018 Keeper Security Inc.
# Contact: ops@keepersecurity.com
#


import argparse
import json
import logging
import os
import re
import shlex
import stat
import sys

from pathlib import Path
from typing import Optional

from . import __version__
from . import cli, rest_api, utils
from .params import KeeperParams
from .config_storage import loader
from .constants import resolve_server, invalid_server_message


def is_trusted_cwd_config(file_path):    # type: (str) -> bool
    """config.json found in the current directory is used only if it is a regular file
    owned by the current user and not accessible by others."""
    if os.path.islink(file_path) or not os.path.isfile(file_path):
        logging.warning('Ignoring "%s": not a regular file', file_path)
        return False
    if sys.platform == 'win32':
        utils.ensure_config_permissions(file_path)
        return True

    file_stat = os.lstat(file_path)
    if file_stat.st_uid != os.getuid():
        logging.warning('Ignoring "%s": file is not owned by the current user', file_path)
        return False
    mode = stat.S_IMODE(file_stat.st_mode)
    if mode & 0o077:
        answer = ''
        if sys.stdin.isatty():
            try:
                answer = input(f'Configuration file "{file_path}" has insecure permissions {oct(mode)}.\n'
                               'Restrict permissions to 600 and use this file? (y/N): ')
            except EOFError:
                pass
        if answer.strip().lower() != 'y':
            logging.warning('Ignoring "%s": insecure file permissions %s', file_path, oct(mode))
            return False
        os.chmod(file_path, stat.S_IRUSR | stat.S_IWUSR)
    return True


def get_params_from_config(config_filename=None, launched_with_shortcut=False, data_dir=None):    # type: (Optional[str], bool, Optional[str]) -> KeeperParams
    if os.getenv("KEEPER_COMMANDER_DEBUG"):
        logging.getLogger().setLevel(logging.DEBUG)
        logging.info('Debug ON')

    def get_env_config():
        path = os.getenv('KEEPER_CONFIG_FILE')
        if path:
            logging.debug(f'Setting config file from KEEPER_CONFIG_FILE env variable {path}')
        return path

    config_filename = config_filename or get_env_config()
    if not config_filename:
        # Personal data folder first; config.json in the current directory only as a fallback
        config_filename = os.path.join(utils.get_default_path(data_dir), 'config.json')
        if not launched_with_shortcut and not os.path.isfile(config_filename):
            cwd_config = os.path.join(os.getcwd(), 'config.json')
            if os.path.lexists(cwd_config) and is_trusted_cwd_config(cwd_config):
                config_filename = cwd_config
    else:
        config_filename = os.path.expanduser(config_filename)

    params = KeeperParams()
    params.config_filename = config_filename
    if os.path.exists(config_filename):
        utils.ensure_config_permissions(config_filename)
        try:
            try:
                with open(params.config_filename) as config_file:
                    params.config = json.load(config_file)
                    loader.load_config_properties(params)
                    rest_api.load_server_keys(params.config)
                    if 'fail_on_throttle' in params.config:
                        params.rest_context.fail_on_throttle = params.config['fail_on_throttle'] is True
                    if 'certificate_check' in params.config:
                        params.rest_context.certificate_check = params.config['certificate_check'] is True
                    if 'commands' in params.config:
                        if params.config['commands']:
                            params.commands.extend(params.config['commands'])
                    if 'plugins' in params.config:
                        params.plugins = params.config['plugins']
                    if params.config.get('debug') is True:
                        params.debug = True
            except loader.SecureStorageException as sse:
                logging.error('Unable to load configuration from secure storage:\n%s',
                              '\033[1m' + str(sse) + '\033[0m')
                logging.error('Please check configuration file "%s" to make sure "%s" property is valid or deleted it.',
                              os.path.abspath(params.config_filename),
                              loader.CONFIG_STORAGE_URL)
                input('Press <Enter> to close Keeper Commander')
                sys.exit(1)
            except Exception as e:
                logging.error('Unable to parse JSON configuration file "%s"', os.path.abspath(params.config_filename))
                answer = input('Do you want to delete it (y/N): ')
                if answer in ['y', 'Y']:
                    os.remove(params.config_filename)
                else:
                    raise e
        except IOError as ioe:
            logging.warning('Error: Unable to open config file %s: %s', params.config_filename, ioe)

    if not params.server:
        params.server = 'keepersecurity.com'

    return params


def usage(m):
    """Show full help with all commands - used for 'keeper help' or 'keeper ?'"""
    print(m)
    parser.print_help()
    cli.display_command_help(show_enterprise=True, show_shell=True, show_legacy=False)
    sys.exit(1)


def show_brief_help():
    """Show brief help for 'keeper -h' - just global options and guidance"""
    print('')
    print('Keeper Commander - CLI-based vault and admin interface to the Keeper platform')
    print('')
    print('Usage: keeper [OPTIONS] [COMMAND] [COMMAND_OPTIONS]')
    print('')
    print('Global Options:')
    print('  --server, -ks SERVER     Keeper region or host')
    print('                           Regions: US, EU, AU, CA, JP, GOV')
    print('                           Dev/QA:  US_DEV, EU_DEV, GOV_QA, etc.')
    print('  --user, -ku USER         Email address for the account')
    print('  --password, -kp PASSWORD Master password for the account')
    print('  --config CONFIG          Config file to use')
    print('  --debug                  Turn on debug mode')
    print('  --silent                 Turn off all logging statements')
    print('  --batch-mode             Run in batch/non-interactive mode')
    print('  --skip-scan              Skip login-time BreachWatch/security scans and device registration')
    print('                           Vault and enterprise sync still run')
    print('  --proxy PROXY            Proxy server')
    print('  --new-login              Force full login (bypass persistent login)')
    print('  --version                Display version')
    print('')
    print('Getting Started:')
    print('  keeper shell             Open interactive command shell')
    print('  keeper supershell        Open full-screen vault browser (TUI)')
    print('  keeper login             Login to your Keeper account')
    print('')
    print('Getting Help:')
    print('  keeper help              Show hundreds of available commands')
    print('  keeper help <command>    Show help for a specific command')
    print('  keeper <command> -h      Show help for a specific command')
    print('')
    print('Examples:')
    print('  keeper shell                         # Start interactive shell')
    print('  keeper shell --file                  # Log the shell and its commands to ./keeper.log')
    print('  keeper shell --file=PATH             # Log the shell and its commands to PATH')
    print('  keeper --server EU login             # Login to EU region')
    print('  keeper login -h                      # Show login command help')
    print('  keeper search "github" --format=json # Search and output JSON')
    print('')
    print('User Guide: https://docs.keeper.io/en/keeperpam/commander-cli')
    print('')
    sys.exit(0)


HELP_FLAGS = ('-h', '--help')
SHELL_START_COMMANDS = {'shell', '-'}


def _wants_help(args):
    return any(arg in HELP_FLAGS for arg in args)


def _is_known_command(token):
    from .commands.base import aliases, commands, enterprise_commands, msp_commands
    name = token.lstrip('@')
    return (
        name == 'help'
        or name in SHELL_START_COMMANDS
        or name in commands
        or name in enterprise_commands
        or name in msp_commands
        or name in aliases
    )


def _shadows_command_name(token):
    """True if ``token`` names a Commander command, alias, shell built-in or login email.

    Used to stop a same-named file in the cwd (e.g. a downloaded attachment
    called ``sync-down``) from being run as a batch script in place of the
    command. Matches case-insensitively because macOS and Windows filesystems
    are case-insensitive by default.
    """
    from .commands.base import command_info
    # `keeper user@example.com` is the login shortcut handled in cli.do_command.
    return utils.is_email(token) or any(
        _is_known_command(name)
        or name in cli.INLINE_COMMANDS
        or name in cli.OPTIONAL_COMMANDS
        or name in command_info
        for name in {token, token.lower()}
    )


def _extract_shell_log_file(parser, argv):
    """Extract startup ``--file`` / ``--file=PATH`` when launching the shell.

    Returns ``(log_file, remaining_argv)``. Leaves tokens untouched for non-shell
    commands and anything after a shell sub-command or ``--``.
    """
    value_opts = {
        opt for opt, action in parser._option_string_actions.items()
        if action.nargs != 0
    }
    log_file = None
    remaining = []
    command = None
    i = 0
    while i < len(argv):
        token = argv[i]
        if token == '--':
            remaining.extend(argv[i:])
            break
        if token in value_opts:
            remaining.append(token)
            if i + 1 < len(argv):
                i += 1
                remaining.append(argv[i])
        elif token == '--file':
            next_token = argv[i + 1] if i + 1 < len(argv) else None
            if next_token and not next_token.startswith('-') and not _is_known_command(next_token):
                raise ValueError(
                    f'--file does not take a separate value. Use --file={next_token}, '
                    f'or a bare --file to write ./{cli.DEFAULT_LOG_FILE}'
                )
            log_file = cli.DEFAULT_LOG_FILE
        elif token.startswith('--file='):
            path = token.split('=', 1)[1].strip()
            if not path:
                raise ValueError(
                    f'--file= requires a file path. Use --file=PATH, '
                    f'or a bare --file to write ./{cli.DEFAULT_LOG_FILE}'
                )
            log_file = path
        elif token == '-' or not token.startswith('-'):
            if command is None:
                command = token
                if command not in SHELL_START_COMMANDS:
                    return None, list(argv)
                remaining.append(token)
            else:
                remaining.extend(argv[i:])
                break
        else:
            remaining.append(token)
        i += 1
    return log_file, remaining


parser = argparse.ArgumentParser(prog='keeper', add_help=False, allow_abbrev=False)
parser.add_argument('--server', '-ks', dest='server', action='store', help='Keeper Host address.')
parser.add_argument('--user', '-ku', dest='user', action='store', help='Email address for the account.')
parser.add_argument('--password', '-kp', dest='password', action='store', help='Master password for the account.')
parser.add_argument('--version', dest='version', action='store_true', help='Display version')
parser.add_argument('--config', dest='config', action='store', help='Config file to use')
parser.add_argument('--debug', dest='debug', action='store_true', help='Turn on debug mode')
parser.add_argument('--silent', dest='silent', action='store_true', help='Turn off all logging statements')
parser.add_argument('--batch-mode', dest='batch_mode', action='store_true', help='Run commander in batch or basic UI mode.')
parser.add_argument('--skip-scan', dest='skip_scan', action='store_true',
                    help='Skip login-time BreachWatch/security scans and device registration; '
                         'vault/enterprise sync still runs.')
parser.add_argument('--launched-with-shortcut', '-lwsc', dest='launched_with_shortcut', action='store',
                    help='Indicates that the app was launched using a shortcut, for example using Mac App or from '
                         'Windows Start Menu.')
parser.add_argument('--proxy', dest='proxy', action='store', help='Proxy server')
unmask_help = 'Disable default masking of sensitive information (e.g., passwords) in output'
parser.add_argument('--unmask-all', action='store_true', help=unmask_help)
fail_on_throttle_help = 'Disable default client-side pausing of command execution and re-sending of requests upon ' \
                        'server-side throttling'
parser.add_argument('--fail-on-throttle', action='store_true', help=fail_on_throttle_help)
parser.add_argument('--data-dir', dest='data_dir', action='store', help='Directory to use for Commander data (config, cache, etc.). Overrides environment variables.')
parser.add_argument('--new-login', dest='new_login', action='store_true', help='Force full login flow (bypass persistent login)')
parser.add_argument('--config-file', dest='config_file', action='store_true',
                    help='Store credentials in config.json instead of the OS-native keychain')
parser.add_argument('--batch-file', dest='batch_file', action='store', metavar='PATH',
                    help='Run Commander commands from a file (one per line); stops on the first error')
parser.add_argument('command', nargs='?', type=str, action='store', help='Command')
parser.add_argument('options', nargs='*', action='store', help='Options')
parser.error = usage


def handle_exceptions(exc_type, exc_value, exc_traceback):
    import traceback
    traceback.print_exception(exc_type, exc_value, exc_traceback)
    input('Press Enter to exit')
    sys.exit(-1)


def main(from_package=False):
    if sys.platform == 'win32':
        try:
            sys.stdout.reconfigure(encoding='utf-8')
            sys.stderr.reconfigure(encoding='utf-8')
        except:
            pass
    logging.basicConfig(format='%(message)s', force=True)
    logger = logging.getLogger()
    if logger:
        logger.name = 'keepercommander'

    ssl_cert_file = utils.get_ssl_cert_file()
    if ssl_cert_file:
        os.environ['SSL_CERT_FILE'] = ssl_cert_file

    errno = 0

    if from_package:
        sys.excepthook = handle_exceptions

    # Internal: background service mode for a frozen (PyInstaller) executable - see service_app.py.
    is_frozen = getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS')
    if is_frozen:
        from .service.core.service_app import SERVICE_MODE_FLAG, run_background_service
        if len(sys.argv) > 1 and sys.argv[1] == SERVICE_MODE_FLAG:
            run_background_service()
            return

    sys.argv[0] = re.sub(r'(-script\.pyw?|\.exe)?$', '', sys.argv[0])
    try:
        log_file, argv = _extract_shell_log_file(parser, sys.argv[1:])
    except ValueError as e:
        logging.error('Error: %s', e)
        sys.exit(1)
    opts, flags = parser.parse_known_args(argv)

    # Store the original command arguments for proper reconstruction
    if opts.command:
        # Find where the command starts in the original args and take everything after it
        try:
            # Use argv, which no longer holds the --file tokens.
            cmd_index = argv.index(opts.command)
            original_args_after_command = argv[cmd_index+1:]

            # Filter out arguments that were consumed by the main parser
            filtered_args = []
            skip_next = False
            for arg in original_args_after_command:
                if skip_next:
                    skip_next = False
                    continue

                # Skip arguments that were handled by main parser.
                # Value flags: skip the flag AND the following value argument.
                # Boolean flags: skip only the flag itself (no value follows).
                value_main_parser_args = ['--config', '--server', '--user', '--password',
                                          '--launched-with-shortcut', '--proxy',
                                          '--data-dir', '--batch-file', '-ks', '-ku', '-kp', '-lwsc']
                bool_main_parser_args = ['--version', '--debug', '--silent', '--batch-mode',
                                         '--unmask-all', '--fail-on-throttle',
                                         '--new-login', '--config-file', '--skip-scan']
                main_parser_args = value_main_parser_args + bool_main_parser_args

                is_main_parser_arg = False
                for main_arg in main_parser_args:
                    if arg.startswith(main_arg + '=') or arg == main_arg:
                        is_main_parser_arg = True
                        # Only skip the next token for flags that consume a value.
                        if arg == main_arg and main_arg in value_main_parser_args:
                            skip_next = True
                        break

                if is_main_parser_arg:
                    continue

                filtered_args.append(arg)

            original_args_after_command = filtered_args
        except ValueError:
            original_args_after_command = []
    else:
        original_args_after_command = []
    if opts.launched_with_shortcut:
        os.chdir(Path.home())

    if opts.silent:
        logging.disable(logging.CRITICAL)

    log_file_path = None
    wants_help = _wants_help(original_args_after_command if opts.command else flags)
    shell_will_start = (
        not wants_help and not opts.version
        and (opts.command in SHELL_START_COMMANDS or (from_package and not opts.command))
    )
    if shell_will_start and log_file and not opts.silent:
        log_file_path = cli.debug_manager.attach_log_file(log_file)

    params = get_params_from_config(opts.config, opts.launched_with_shortcut, opts.data_dir)

    if opts.batch_mode:
        params.batch_mode = True
    params.skip_scan = opts.skip_scan

    if opts.debug:
        params.debug = opts.debug

    logging.getLogger().setLevel(logging.WARNING if params.batch_mode else logging.DEBUG if opts.debug else logging.INFO)

    if log_file_path:
        logging.info('Logging to file: %s', log_file_path)

    # Log SSL certificate selection in debug mode (after logging is configured)
    if opts.debug:
        ssl_cert_from_env = os.environ.get('SSL_CERT_FILE')
        if ssl_cert_from_env:
            logging.debug(f"Using SSL certificate file: {ssl_cert_from_env}")

    if opts.proxy:
        params.proxy = opts.proxy

    if opts.server:
        resolved_server = resolve_server(opts.server)
        if not resolved_server:
            logging.error('\nError: %s\n', invalid_server_message(opts.server))
            sys.exit(1)
        params.server = resolved_server

    if opts.user is not None:
        params.user = opts.user

    if opts.unmask_all:
        params.unmask_all = opts.unmask_all

    if opts.fail_on_throttle:
        params.rest_context.fail_on_throttle = opts.fail_on_throttle

    if opts.password:
        params.password = opts.password
    else:
        pwd = os.getenv('KEEPER_PASSWORD')
        if pwd:
            params.password = pwd

    if opts.version:
        print(f'Keeper Commander, version {__version__}')
        return

    if opts.batch_file:
        if opts.command:
            logging.error('Error: --batch-file cannot be combined with a command')
            sys.exit(1)
        try:
            with open(opts.batch_file, 'r') as f:
                params.commands.extend(x.strip() for x in f)
        except OSError as e:
            logging.error('Error: cannot read batch file "%s": %s', opts.batch_file, e.strerror)
            sys.exit(1)

    # 'keeper -h' with no command → show brief help and exit.
    # 'keeper <command> -h' keeps -h in original_args_after_command for the command.
    if not opts.command and _wants_help(flags):
        show_brief_help()

    # Handle 'keeper help' and 'keeper help <command>'
    if opts.command == 'help':
        if len(opts.options) == 0:
            # 'keeper help' with no args → show full command list
            usage('')
        else:
            # 'keeper help <command>' → convert to '<command> --help'
            opts.command = opts.options[0]
            original_args_after_command = ['--help']

    # Handle 'keeper ?'
    if opts.command == '?':
        usage('')

    if not opts.command and from_package and not opts.batch_file:
        opts.command = 'shell'

    # If no command provided, show helpful welcome message
    if not opts.command and not params.commands:
        logging.warning('')
        logging.warning('Keeper Commander - CLI-based vault and admin interface to the Keeper platform')
        logging.warning('')
        logging.warning('To get started:')
        logging.warning('  keeper login          Authenticate to Keeper')
        logging.warning('  keeper shell          Open interactive command shell')
        logging.warning('  keeper supershell     Open full-screen vault browser (TUI)')
        logging.warning('  keeper -h             Show help and available options')
        logging.warning('')
        logging.warning('Learn more at https://docs.keeper.io/en/keeperpam/commander-cli/overview')
        logging.warning('')
        return

    if isinstance(params.timedelay, int) and params.timedelay >= 1 and params.commands:
        cli.runcommands(params)
    else:
        # Check if -h/--help is in the arguments for a command
        command_wants_help = _wants_help(original_args_after_command)

        if opts.command in SHELL_START_COMMANDS and not command_wants_help:
            # Special handling for shell/- when NOT asking for help
            if opts.command == '-':
                params.batch_mode = True
            # Pre-queue any sub-command passed after 'shell', or apply session-level
            # flags when no explicit sub-command is given.
            if original_args_after_command:
                sub_cmd = ' '.join([shlex.quote(x) for x in original_args_after_command])
                first_token = original_args_after_command[0]
                if first_token == 'login':
                    # Inject main-parser flags that were stripped from original_args_after_command
                    login_flags = ''
                    if opts.new_login:
                        login_flags += ' --new-login'
                    if opts.config_file:
                        login_flags += ' --config-file'
                    if login_flags:
                        rest = sub_cmd[len('login'):].strip()
                        sub_cmd = f'login{login_flags} {rest}'.strip()
                params.commands.insert(0, sub_cmd)
            elif opts.config_file:
                # `keeper shell --config-file` with no sub-command:
                # set the file sentinel for this session so any subsequent login
                # uses file-based storage, without forcing a re-login now.
                params.config[loader.CONFIG_STORAGE_URL] = 'file'
        elif opts.command and not _shadows_command_name(opts.command) and os.path.isfile(opts.command):
            logging.warning('Deprecated: running commands from a file without --batch-file will be removed '
                            'in a future release. Use: keeper --batch-file %s', shlex.quote(opts.command))
            with open(opts.command, 'r') as f:
                lines = f.readlines()
                params.commands.extend([x.strip() for x in lines])
            params.commands.append('q')
            params.batch_mode = True
        else:
            if opts.command:
                if os.path.isfile(opts.command):
                    # A command name always wins over a same-named file in the cwd.
                    logging.warning('File "%s" was not run as a batch file because the name is reserved '
                                    'for a Commander command. Use "keeper --batch-file %s" to run the file.',
                                    opts.command, shlex.quote(opts.command))
                # Use the filtered original argument order to preserve proper flag/value pairing
                options = ' '.join([shlex.quote(x) for x in original_args_after_command]) if original_args_after_command else ''
                # Inject --new-login / --config-file into login if main parser captured them
                if opts.command == 'login' and opts.new_login:
                    options = '--new-login ' + options if options else '--new-login'
                if opts.command == 'login' and opts.config_file:
                    options = '--config-file ' + options if options else '--config-file'
                command = ' '.join([opts.command or '', options]).strip()
                params.commands.append(command)
            params.commands.append('q')
            params.batch_mode = True

        errno = cli.loop(params, new_login=opts.new_login)

    sys.exit(errno)


if __name__ == '__main__':
    main()
