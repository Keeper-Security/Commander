import json
import getpass
import logging
import pyperclip
import re
import shutil
import subprocess
import sys
import webbrowser
from typing import Optional, List

from colorama import Fore, Style
from . import login_steps
from .. import utils
from ..error import KeeperApiError


def _mask_phone(phone):
    """Mask a phone number so at most the last 2 digits are shown."""
    if not phone:
        return ''
    digits = re.sub(r'\D', '', str(phone))
    if len(digits) <= 2:
        return str(phone)
    return f'****{digits[-2:]}'


def _stderr(msg=''):
    """Print interactive prompt text to stderr so it's always visible and never pollutes stdout."""
    print(msg, file=sys.stderr)


_HEADLESS_AUTH_MSG_SHOWN = False


def _is_interactive():
    try:
        return bool(sys.stdin) and sys.stdin.isatty()
    except Exception:
        return False


def _fail_headless_auth(step):
    """In headless/service mode, persistent login often needs a follow-up prompt
    (password, SSO, 2FA, device approval) that cannot be answered. Log once and
    cancel so the caller exits cleanly instead of looping or spamming getpass."""
    global _HEADLESS_AUTH_MSG_SHOWN
    if not _HEADLESS_AUTH_MSG_SHOWN:
        _HEADLESS_AUTH_MSG_SHOWN = True
        logging.error(
            'Persistent login is not working in this non-interactive environment '
            '(possibly due to an IP/location change). '
            'Re-run Commander/Docker setup from this network, then restart the service.'
        )
    step.cancel()


def _has_default_linux_browser() -> bool:
    """Return whether Linux has a configured default browser.

    On WSL, Python's ``webbrowser`` module can select ``xdg-open`` even when
    no Windows/Linux browser integration is configured.  Calling
    ``open_new_tab`` in that state can block indefinitely.  Keep the probe
    bounded and treat an unavailable ``xdg-settings`` executable as unknown,
    preserving the existing behavior on minimal non-WSL Linux installations.
    """
    if not sys.platform.startswith('linux'):
        return True

    xdg_settings = shutil.which('xdg-settings')
    if not xdg_settings:
        return True

    try:
        result = subprocess.run(
            [xdg_settings, 'get', 'default-web-browser'],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2,
            check=False,
        )
        return result.returncode == 0 and bool(result.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        return False


class ConsoleLoginUi(login_steps.LoginUi):
    def __init__(self):
        self._show_device_approval_help = True
        self._show_two_factor_help = True
        self._show_password_help = True
        self._show_sso_redirect_help = True
        self._show_sso_data_key_help = True
        self._failed_password_attempt = 0

    def on_device_approval(self, step):
        if not _is_interactive():
            _fail_headless_auth(step)
            return
        if self._show_device_approval_help:
            _stderr(f"\n{Fore.YELLOW}Device Approval Required{Fore.RESET}\n")
            _stderr(f"{Fore.CYAN}Select an approval method:{Fore.RESET}")
            _stderr(f"  {Fore.GREEN}1{Fore.RESET}. Email - Send an approval link/code to your email")
            _stderr(f"  {Fore.GREEN}2{Fore.RESET}. Keeper Push - Send an approval notification to an already approved Keeper device")
            _stderr(f"  {Fore.GREEN}3{Fore.RESET}. 2FA Push - Send a verification code via your configured 2FA method")
            _stderr("")
            _stderr(f"  {Fore.GREEN}c{Fore.RESET}. Enter Code - Enter a verification code from your email or 2FA method")
            _stderr(f"  {Fore.GREEN}q{Fore.RESET}. Cancel login")
            _stderr("")
            self._show_device_approval_help = False
        else:
            _stderr(f"\n{Fore.YELLOW}Waiting for device approval.{Fore.RESET}")
            _stderr(f"{Fore.CYAN}Check email, SMS, or push notification on the approved device.{Fore.RESET}")
            _stderr(f"Enter {Fore.GREEN}c <code>{Fore.RESET} to submit a verification code, or press Enter to check status.\n")

        try:
            selection = input(f'{Fore.GREEN}Selection{Fore.RESET} (1, 2, 3, c, q, or press Enter to check approval status): ').strip().lower()

            if selection == '1' or selection == 'email_send' or selection == 'es':
                step.send_push(login_steps.DeviceApprovalChannel.Email)
                _stderr(f"\n{Fore.GREEN}Email sent to {step.username}{Fore.RESET}")
                _stderr("Click the approval link in the email, then press Enter.\n")

            elif selection == '2' or selection == 'keeper_push' or selection == 'kp':
                step.send_push(login_steps.DeviceApprovalChannel.KeeperPush)
                _stderr(f"\n{Fore.GREEN}Push notification sent.{Fore.RESET}")
                _stderr("Approve on your device, then press Enter.\n")

            elif selection == '3' or selection == '2fa_send' or selection == '2fs':
                step.send_push(login_steps.DeviceApprovalChannel.TwoFactor)
                _stderr(f"\n{Fore.GREEN}2FA code sent.{Fore.RESET}")
                _stderr("Enter the code using option 'c'.\n")

            elif selection == 'c' or selection.startswith('c '):
                # Support both "c" (prompts for code) and "c <code>" (code inline)
                if selection == 'c':
                    code_input = input(f'{Fore.GREEN}Enter verification code: {Fore.RESET}').strip()
                else:
                    code_input = selection[2:].strip()  # Extract code after "c "

                if code_input:
                    # Try email code first, then 2FA
                    try:
                        step.send_code(login_steps.DeviceApprovalChannel.Email, code_input)
                        _stderr(f"{Fore.GREEN}Successfully verified email code.{Fore.RESET}")
                    except KeeperApiError:
                        try:
                            step.send_code(login_steps.DeviceApprovalChannel.TwoFactor, code_input)
                            _stderr(f"{Fore.GREEN}Successfully verified 2FA code.{Fore.RESET}")
                        except KeeperApiError as e:
                            logging.warning(f"{Fore.YELLOW}Invalid code. Please try again.{Fore.RESET}")

            elif selection.startswith("email_code="):
                code = selection.replace("email_code=", "")
                step.send_code(login_steps.DeviceApprovalChannel.Email, code)
                _stderr(f"{Fore.GREEN}Successfully verified email code.{Fore.RESET}")

            elif selection.startswith("2fa_code="):
                code = selection.replace("2fa_code=", "")
                step.send_code(login_steps.DeviceApprovalChannel.TwoFactor, code)
                _stderr(f"{Fore.GREEN}Successfully verified 2FA code.{Fore.RESET}")

            elif selection == 'q':
                step.cancel()

            elif selection == '':
                step.resume()

            else:
                logging.warning(f"{Fore.YELLOW}Invalid selection. Enter 1, 2, 3, c, q, or press Enter.{Fore.RESET}")

        except KeyboardInterrupt:
            step.cancel()
        except KeeperApiError as kae:
            logging.warning(f'{Fore.YELLOW}{kae.message}{Fore.RESET}')

    @staticmethod
    def two_factor_channel_to_desc(channel):   # type: (login_steps.TwoFactorChannel) -> str
        if channel == login_steps.TwoFactorChannel.Authenticator:
            return 'TOTP (Google and Microsoft Authenticator)'
        if channel == login_steps.TwoFactorChannel.TextMessage:
            return 'Send SMS Code'
        if channel == login_steps.TwoFactorChannel.DuoSecurity:
            return 'DUO'
        if channel == login_steps.TwoFactorChannel.RSASecurID:
            return 'RSA SecurID'
        if channel == login_steps.TwoFactorChannel.SecurityKey:
            return 'WebAuthN (FIDO2 Security Key)'
        if channel == login_steps.TwoFactorChannel.KeeperDNA:
            return 'Keeper DNA (Watch)'
        if channel == login_steps.TwoFactorChannel.Backup:
            return 'Backup Codes'

    def on_two_factor(self, step):
        if not _is_interactive():
            _fail_headless_auth(step)
            return
        channels = step.get_channels()

        if self._show_two_factor_help:
            _stderr(f"\n{Fore.YELLOW}Two-Factor Authentication Required{Fore.RESET}\n")
            _stderr(f"{Fore.CYAN}Select your 2FA method:{Fore.RESET}")
            for i in range(len(channels)):
                channel = channels[i]
                parts = [
                    ConsoleLoginUi.two_factor_channel_to_desc(channel.channel_type),
                    channel.channel_name,
                    _mask_phone(channel.phone),
                ]
                channel_label = ' '.join(str(p) for p in parts if p)
                _stderr(f"  {Fore.GREEN}{i+1}{Fore.RESET}. {channel_label}")
            _stderr(f"  {Fore.GREEN}q{Fore.RESET}. Cancel login")
            _stderr("")
            self._show_two_factor_help = False

        channel = None    # type: Optional[login_steps.TwoFactorChannelInfo]
        selection_range = f'1-{len(channels)}' if len(channels) > 1 else '1'
        selection_hint = f'{selection_range}, Enter for 1, or q to cancel' if len(channels) > 1 else 'Enter for 1, or q to cancel'
        while channel is None:
            try:
                selection = input(f'{Fore.GREEN}Selection{Fore.RESET} ({selection_hint}): ').strip().lower()
            except KeyboardInterrupt:
                step.cancel()
                return
            if selection == 'q':
                step.cancel()
                return
            if selection == '' and len(channels) > 0:
                selection = '1'

            if selection.isnumeric():
                idx = int(selection)
                if 1 <= idx <= len(channels):
                    channel = channels[idx-1]
                    logging.debug(f"Selected {idx}. {ConsoleLoginUi.two_factor_channel_to_desc(channel.channel_type)}")
                else:
                    logging.warning(f"Invalid selection. Enter a number ({selection_range}), or 'q' to cancel.")
            else:
                logging.warning(f"Invalid selection. Enter a number ({selection_range}), or 'q' to cancel.")

        mfa_prompt = False

        if channel.channel_type == login_steps.TwoFactorChannel.Other:
            pass
        elif channel.channel_type == login_steps.TwoFactorChannel.TextMessage:
            mfa_prompt = True
            try:
                step.send_push(channel.channel_uid, login_steps.TwoFactorPushAction.TextMessage)
                _stderr(f'\n{Fore.GREEN}SMS sent successfully.{Fore.RESET}\n')
            except KeeperApiError:
                logging.warning("Was unable to send SMS.")
        elif channel.channel_type == login_steps.TwoFactorChannel.SecurityKey:
            try:
                from ..yubikey.yubikey import yubikey_authenticate
                challenge = json.loads(channel.challenge)
                response = yubikey_authenticate(challenge)

                if response:
                    signature = {
                        "id": response.id,
                        "rawId": utils.base64_url_encode(response.raw_id),
                        "response": {
                            "authenticatorData": utils.base64_url_encode(response.response.authenticator_data),
                            "clientDataJSON": response.response.client_data.b64,
                            "signature": utils.base64_url_encode(response.response.signature),
                        },
                        "type": "public-key",
                        "clientExtensionResults": dict(response.client_extension_results) if response.client_extension_results else {}
                    }
                    step.duration = login_steps.TwoFactorDuration.EveryLogin
                    step.send_code(channel.channel_uid, json.dumps(signature))
                    _stderr(f'{Fore.GREEN}Security key verified.{Fore.RESET}')

            except ImportError as e:
                from ..yubikey import display_fido2_warning
                display_fido2_warning()
                logging.warning(e)
            except KeeperApiError:
                logging.error(f'{Fore.RED}Unable to verify security key.{Fore.RESET}')
            except Exception as e:
                logging.error(e)

        elif channel.channel_type in {login_steps.TwoFactorChannel.Authenticator,
                                      login_steps.TwoFactorChannel.DuoSecurity,
                                      login_steps.TwoFactorChannel.RSASecurID,
                                      login_steps.TwoFactorChannel.KeeperDNA,
                                      login_steps.TwoFactorChannel.Backup}:
            mfa_prompt = True
        else:
            raise NotImplementedError(f"Unhandled channel type {ConsoleLoginUi.two_factor_channel_to_desc(channel.channel_type)}")

        if mfa_prompt:
            config_expiration = step.get_max_duration()
            max_allowed = min(channel.max_expiration, config_expiration)
            mfa_expiration = min(step.duration, max_allowed)

            duration_options = [
                ('login', 'everylogin', login_steps.TwoFactorDuration.EveryLogin, 'Require Every Login'),
                ('12_hours', '12h', login_steps.TwoFactorDuration.Every12Hours, 'Ask Every 12 hours'),
                ('24_hours', '24h', login_steps.TwoFactorDuration.Every24Hours, 'Ask Every 24 hours'),
                ('30_days', '30d', login_steps.TwoFactorDuration.Every30Days, 'Ask Every 30 days'),
                ('forever', 'forever', login_steps.TwoFactorDuration.Forever, 'Save on this Device Forever'),
            ]
            allowed_options = [opt for opt in duration_options if opt[2] <= max_allowed]
            allowed_lookup = {}
            for canonical, short, dur_enum, _ in allowed_options:
                allowed_lookup[canonical] = dur_enum
                allowed_lookup[short] = dur_enum
            if login_steps.TwoFactorDuration.EveryLogin <= max_allowed:
                allowed_lookup['every_login'] = login_steps.TwoFactorDuration.EveryLogin
            duration_labels = {dur_enum: label for _, _, dur_enum, label in duration_options}
            duration_labels[login_steps.TwoFactorDuration.EveryDay] = 'Ask Every 24 hours'

            mfa_pattern = re.compile(r'2fa_duration\s*=\s*(.+)', re.IGNORECASE)

            def _parse_duration(raw_value):
                cleaned = raw_value.strip().lower()
                m_dur = re.match(mfa_pattern, cleaned)
                if m_dur:
                    cleaned = m_dur.group(1).strip().lower()
                return allowed_lookup.get(cleaned)

            current_label = duration_labels.get(mfa_expiration, 'Ask Every 30 days')
            _stderr(f'\n2FA duration for this device is currently set to: {current_label}')

            if len(allowed_options) > 1:
                short_choices = ', '.join(opt[1] for opt in allowed_options)
                while True:
                    try:
                        dur_answer = input(f'Change 2FA duration? Options are: {short_choices} (or press Enter to keep "{current_label}"): ').strip()
                    except KeyboardInterrupt:
                        step.cancel()
                        return
                    if not dur_answer:
                        break
                    parsed = _parse_duration(dur_answer)
                    if parsed is not None:
                        mfa_expiration = parsed
                        _stderr(f'2FA duration for this device set to: {duration_labels[mfa_expiration]}')
                        break
                    logging.warning(f'Invalid 2FA duration: {dur_answer}. Allowed: {short_choices}')

            otp_code = ''
            while not otp_code:
                try:
                    answer = input(f'\n{Fore.GREEN}Enter 2FA Code: {Fore.RESET}').strip()
                except KeyboardInterrupt:
                    step.cancel()
                    return

                if not answer:
                    continue

                m_duration = re.match(mfa_pattern, answer)
                if m_duration:
                    parsed = _parse_duration(answer)
                    if parsed is not None:
                        mfa_expiration = parsed
                        _stderr(f'2FA duration for this device set to: {duration_labels[mfa_expiration]}')
                    else:
                        logging.warning(f'Invalid 2FA Duration: {m_duration.group(1).strip()}')
                else:
                    otp_code = answer

            step.duration = mfa_expiration
            try:
                step.send_code(channel.channel_uid, otp_code)
                _stderr(f'{Fore.GREEN}2FA code verified.{Fore.RESET}')
            except KeeperApiError:
                logging.warning(f'{Fore.YELLOW}Invalid 2FA code. Please try again.{Fore.RESET}')

    def on_password(self, step):
        if not _is_interactive():
            _fail_headless_auth(step)
            return
        if self._show_password_help:
            _stderr(f'{Fore.CYAN}Enter master password for {Fore.WHITE}{step.username}{Fore.RESET}')
            _stderr('(Input is hidden — typed or pasted characters will not be displayed)')

        if self._failed_password_attempt > 0:
            _stderr(f'{Fore.YELLOW}Forgot password? Type "recover"<Enter>{Fore.RESET}')

        password = getpass.getpass(prompt=f'{Fore.GREEN}Password: {Fore.RESET}', stream=None)
        if not password:
            step.cancel()
        elif password == 'recover':
            step.forgot_password()
        else:
            try:
                step.verify_password(password)
            except KeeperApiError as kae:
                logging.warning(kae.message)
            except KeyboardInterrupt:
                step.cancel()

    def on_sso_redirect(self, step):
        if not _is_interactive():
            _fail_headless_auth(step)
            return
        try:
            wb = None if not _has_default_linux_browser() else webbrowser.get()
            wrappers = set('xdg-open|gvfs-open|gnome-open|x-www-browser|www-browser'.split('|'))
            browsers = set(webbrowser._browsers if hasattr(webbrowser, '_browsers') else {})
            standalones = browsers - wrappers
            if not wb or (browsers and not standalones):
                # Do not expose the option when only xdg-open is available
                # without a configured default browser.
                wb = None
        except Exception:
            wb = None

        sp_url = step.sso_login_url
        _stderr(f'\n{Fore.CYAN}SSO Login URL:{Fore.RESET}\n{sp_url}\n')
        if self._show_sso_redirect_help:
            _stderr(f'{Fore.CYAN}Navigate to the SSO Login URL in your browser and complete login.{Fore.RESET}')
            _stderr(f'{Fore.CYAN}Copy the returned SSO Login Token and paste it below.{Fore.RESET}')
            _stderr(f'{Fore.YELLOW}TIP: Click the "Copy login token" button on the SSO Connect page.{Fore.RESET}')
            _stderr('')
            _stderr(f'  {Fore.GREEN}a{Fore.RESET}. Master Password - Sign in with your Master Password instead of SSO')
            _stderr(f'  {Fore.GREEN}c{Fore.RESET}. Copy URL - Copy the SSO Login URL to your clipboard')
            if wb:
                _stderr(f'  {Fore.GREEN}o{Fore.RESET}. Open Browser - Open the SSO Login URL in your web browser')
            _stderr(f'  {Fore.GREEN}p{Fore.RESET}. Paste Token - Paste the SSO Login Token from your clipboard')
            _stderr(f'  {Fore.GREEN}q{Fore.RESET}. Cancel SSO login')
            _stderr('')
            self._show_sso_redirect_help = False

        while True:
            try:
                raw_input = input(f'{Fore.GREEN}Selection{Fore.RESET} (or paste SSO Token directly): ').strip()
            except KeyboardInterrupt:
                step.cancel()
                return
            cmd = raw_input.lower()
            token = raw_input
            if cmd == 'q':
                step.cancel()
                return
            if cmd == 'a':
                step.login_with_password()
                return
            if cmd == 'c':
                token = None
                try:
                    pyperclip.copy(sp_url)
                    _stderr('SSO Login URL copied to clipboard.')
                except:
                    logging.warning('Failed to copy SSO Login URL to clipboard.')
            elif cmd == 'o':
                token = None
                if wb:
                    try:
                        wb.open_new_tab(sp_url)
                    except:
                        logging.warning('Failed to open web browser.')
            elif cmd == 'p':
                try:
                    token = pyperclip.paste().strip()
                except:
                    token = ''
                if len(token) < 10:
                    try:
                        token = input(f'{Fore.GREEN}Paste SSO Token: {Fore.RESET}').strip()
                    except KeyboardInterrupt:
                        token = ''
            else:
                if len(token) < 10:
                    logging.warning(f'Unsupported menu option: {raw_input}')
                    token = None
            if token:
                step.set_sso_token(token)
                break

    def on_sso_data_key(self, step):
        if not _is_interactive():
            _fail_headless_auth(step)
            return
        if self._show_sso_data_key_help:
            _stderr(f'\n{Fore.YELLOW}Device Approval Required for SSO{Fore.RESET}\n')
            _stderr(f'{Fore.CYAN}Select an approval method:{Fore.RESET}')
            _stderr(f'  {Fore.GREEN}1{Fore.RESET}. Keeper Push - Send an approval notification to an already approved Keeper device')
            _stderr(f'  {Fore.GREEN}2{Fore.RESET}. Admin Approval - Request your Keeper Enterprise Admin to approve this device')
            _stderr('')
            _stderr(f'  {Fore.GREEN}r{Fore.RESET}. Resume - Check approval status and resume SSO login (or press Enter)')
            _stderr(f'  {Fore.GREEN}q{Fore.RESET}. Cancel SSO login')
            _stderr('')
            self._show_sso_data_key_help = False

        while True:
            try:
                answer = input(f'{Fore.GREEN}Selection{Fore.RESET} (1, 2, r, q, or press Enter to check approval status): ').strip().lower()
            except KeyboardInterrupt:
                answer = 'q'

            if answer == 'q':
                step.cancel()
                break
            elif answer in ('', 'r'):
                step.resume()
                break
            elif answer == '1':
                try:
                    step.request_data_key(login_steps.DataKeyShareChannel.KeeperPush)
                    _stderr(f'\n{Fore.GREEN}Push notification sent.{Fore.RESET}')
                    _stderr("Approve on your device, then press Enter or 'r' to resume.\n")
                except KeeperApiError as kae:
                    logging.warning(f'{Fore.YELLOW}{kae.message}{Fore.RESET}')
            elif answer == '2':
                try:
                    step.request_data_key(login_steps.DataKeyShareChannel.AdminApproval)
                    _stderr(f'\n{Fore.GREEN}Admin approval requested.{Fore.RESET}')
                    _stderr("Once approved by your admin, press Enter or 'r' to resume.\n")
                except KeeperApiError as kae:
                    logging.warning(f'{Fore.YELLOW}{kae.message}{Fore.RESET}')
            else:
                logging.warning(f'Invalid selection "{answer}". Enter 1, 2, r, q, or press Enter.')
