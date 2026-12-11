#  _  __  
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|            
#
# Keeper Commander 
# Contact: ops@keepersecurity.com
#

import datetime
import hashlib
import hmac
import itertools
from typing import Any, Tuple, Optional

from urllib import parse

from .base32hex import b32decode
from . import key_value_pairs


def get_totp_code(url, offset=None):   # type: (str, Optional[int]) -> Optional[Tuple[str, int, int]]
    comp = parse.urlparse(url)
    if comp.scheme == 'otpauth':
        secret = None
        algorithm = 'SHA1'
        digits = 6
        period = 30
        for k, v in parse.parse_qsl(comp.query):
            if k == 'secret':
                secret = v
            elif k == 'algorithm':
                algorithm = v
            elif k == 'digits':
                digits = int(v)
            elif k == 'period':
                period = int(v)
        if secret:
            tm_base = int(datetime.datetime.now().timestamp())
            tm = tm_base / period
            if isinstance(offset, int):
                tm += offset
            alg = algorithm.lower()
            if alg in hashlib.__dict__:
                reminder = len(secret) % 8
                if reminder in {2, 4, 5, 7}:
                    padding = '=' * (8 - reminder)
                    secret += padding
                key = bytes(b32decode(secret))
                msg = int(tm).to_bytes(8, byteorder='big')
                hash = hashlib.__dict__[alg]
                hm = hmac.new(key, msg=msg, digestmod=hash)
                digest = hm.digest()
                offset = digest[-1] & 0x0f
                base = bytearray(digest[offset:offset + 4])
                base[0] = base[0] & 0x7f
                code_int = int.from_bytes(base, byteorder='big')
                code = str(code_int % (10 ** digits))
                if len(code) < digits:
                    code = code.rjust(digits, '0')
                return code, period - (tm_base % period), period
            else:
                raise Exception(f'Unsupported hash algorithm: {algorithm}')


class Record:
    """Defines a user-friendly Keeper Record for display purposes"""

    @staticmethod
    def xstr(s):
        return str(s or '')

    def __init__(self, record_uid='', folder='', title='', login='', password='', login_url='', notes='',
                 custom_fields=None, revision=''):
        self.record_uid = record_uid
        self.record_type = ''
        self.folder = Record.xstr(folder)
        self.title = Record.xstr(title)
        self.login = Record.xstr(login)
        self.password = Record.xstr(password)
        self.login_url = Record.xstr(login_url)
        self.notes = Record.xstr(notes)
        self.custom_fields = custom_fields or []  # type: list
        self.attachments = None
        self.revision = revision
        self.unmasked_password = None
        self.totp = None
        self.version = 2
        self.password_label = ''  # custom label on the v3 password field (e.g. "Passphrase")
        self.login_label = ''     # custom label on the v3 login field
        self.url_label = ''       # custom label on the v3 url field
        self.totp_label = ''      # custom label on the v3 oneTimeCode field

    def load(self, data, **kwargs):
        self.version = kwargs.get('version', 2)
        if 'title' in data:
            self.title = Record.xstr(data['title']).strip()
        if 'notes' in data:
            self.notes = Record.xstr(data['notes'])

        if self.version in (1, 2):
            self.record_type = 'general'
            if 'secret1' in data:
                self.login = Record.xstr(data['secret1'])
            if 'secret2' in data:
                self.password = Record.xstr(data['secret2'])
            if 'link' in data:
                self.login_url = Record.xstr(data['link'])
            if 'custom' in data:
                self.custom_fields = data['custom'] or []
            if 'extra' in kwargs and kwargs['extra']:
                extra = kwargs['extra']
                self.attachments = extra.get('files')
                if 'fields' in extra:
                    for field in extra['fields']:
                        if field['field_type'] == 'totp':
                            self.totp = field['data']
        elif self.version in (3, 5, 6):
            self.record_type = data.get('type', 'login')
            for field in itertools.chain(data['fields'], data.get('custom') or []):
                field_label = field.get('label', '')
                field_type = field.get('type', '')
                field_value = field.get('value', '')
                if isinstance(field_value, list):
                    if len(field_value) == 1:
                        field_value = field_value[0]
                    elif len(field_value) == 0:
                        field_value = None
                if field_value:
                    if isinstance(field_value, str):
                        if field_type == 'login' and not self.login:
                            self.login = field_value
                            self.login_label = field_label
                            continue
                        if field_type == 'password' and not self.password:
                            self.password = field_value
                            self.password_label = field_label
                            continue
                        if field_type == 'url' and not self.login_url:
                            self.login_url = field_value
                            self.url_label = field_label
                            continue
                        if field_type == 'oneTimeCode' and not self.totp:
                            self.totp = field_value
                            self.totp_label = field_label
                            continue

                    if field_type:
                        # Only include colon separator if there's a label
                        field_name = f'{field_type}:{field_label}' if field_label else field_type
                    elif field_label:
                        field_name = field_label
                    else:
                        field_name = 'text'
                    self.append_field_value(field_name, field_value)

        elif self.version == 4:
            self.record_type = 'file'
            for field in ['size', 'name', 'type']:
                if field in data:
                    self.append_field_value(field, data[field])
        else:
            pass
        if 'revision' in kwargs:
            self.revision = kwargs['revision']

    def get(self, field):
        result = ''
        for c in self.custom_fields:
            if (c['name'] == field):
                result = c['value']
                break
        return result

    def append_field_value(self, name, value):
        if not value:
            return
        field = next((x for x in self.custom_fields if x.get('name', '') == name), None)
        if not field:
            field = {'type': 'text', 'name': name}
            self.custom_fields.append(field)
        field_value = field.get('value', None)
        if field_value:
            if not isinstance(field_value, list):
                field_value = [field_value]
            if isinstance(value, list):
                field_value.extend(value)
            else:
                field_value.append(value)
        else:
            field_value = value
        field['value'] = field_value

    def set_field(self, name, value):
        found = False
        for field in self.custom_fields:
            if field['name'] == name:
                field['value'] = value
                found = True
                break
        if not found:
            self.custom_fields.append({'type': 'text', 'name': name, 'value': value})

    def remove_field(self, name):
        if self.custom_fields:
            idxs = [i for i, x in enumerate(self.custom_fields) if x['name'] == name]
            if len(idxs) == 1:
                return self.custom_fields.pop(idxs[0])

    def get_unmasked_field_params(self):
        """Return unmasked field parameters (login, url, etc.)"""
        if self.login:
            yield 'login', self.login
        if self.login_url:
            yield 'login_url', self.login_url

    def get_masked_field_params(self):
        """Return masked field parameters (password, totp)"""
        if self.password:
            yield 'password', self.password
        if self.totp:
            yield 'totp', self.totp

    def get_typed_fields(self):
        """Return typed fields (for v3 records) - returns empty for legacy Record"""
        return []

    @staticmethod
    def _display_key_value_pairs(label, value):   # type: (str, Any) -> None
        groups = []
        for group in key_value_pairs.normalize_groups(value):
            pairs = [x for x in group['pairs'] if isinstance(x, dict) and (x.get('key') or x.get('value'))]
            if pairs:
                groups.append((group.get('name') or '', pairs))
        if not groups:
            return
        print('{0:>20s}:'.format(label or 'Key Value Pairs'))
        for name, pairs in groups:
            if name:
                print('{0:>24s}:'.format(name))
            for pair in pairs:
                line = str(pair.get('value') or '')
                if pair.get('notes'):
                    line += f'  ({pair["notes"]})'
                print('{0:>28s}: {1}'.format(str(pair.get('key') or ''), line))

    def display(self, unmask=False):
        print('')
        print('{0:>20s}: {1:<20s}'.format('UID', self.record_uid))
        print('{0:>20s}: {1:<20s}'.format('Type', self.record_type if self.record_type else ''))
        if self.title: print('{0:>20s}: {1:<20s}'.format('Title', self.title))
        if self.login:
            login_label = self.login_label or 'Login'
            print('{0:>20s}: {1:<20s}'.format(login_label, self.login))
        if self.password:
            display_password = (self.unmasked_password or self.password) if unmask else '********'
            password_label = self.password_label or 'Password'
            print('{0:>20s}: {1:<20s}'.format(password_label, display_password))
        if self.login_url:
            url_label = self.url_label or 'URL'
            print('{0:>20s}: {1:<20s}'.format(url_label, self.login_url))
        # print('{0:>20s}: https://keepersecurity.com/vault#detail/{1}'.format('Link',self.record_uid))

        if len(self.custom_fields) > 0:
            for c in self.custom_fields:
                if not 'value' in c: c['value'] = ''
                if not 'name' in c: c['name'] = c['type'] if 'type' in c else ''
                field_name = str(c['name'])
                # Skip fileRef fields - they're shown in Attachments section
                # Check for both 'fileRef' and 'fileRef:' (with trailing colon when no label)
                if field_name.rstrip(':') in ('fileRef', 'addressRef', 'cardRef'):
                    continue
                # Special handling for passkey fields - display nicely instead of raw JSON
                if field_name.rstrip(':').lower() == 'passkey':
                    pk_value = c['value']
                    # Handle both single passkey and list of passkeys
                    if isinstance(pk_value, list):
                        pk_value = pk_value[0] if pk_value else {}
                    if isinstance(pk_value, dict):
                        print('{0:>20s}:'.format('Passkey'))
                        # Format created date
                        created_ts = pk_value.get('createdDate', 0)
                        if created_ts:
                            created_dt = datetime.datetime.fromtimestamp(created_ts / 1000)
                            created_str = created_dt.strftime('%m/%d/%Y, %I:%M %p')
                            print('{0:>28s}: {1}'.format('Created', created_str))
                        username = pk_value.get('username', '')
                        if username:
                            print('{0:>28s}: {1}'.format('Username', username))
                        relying_party = pk_value.get('relyingParty', '')
                        if relying_party:
                            print('{0:>28s}: {1}'.format('Relying Party', relying_party))
                        continue
                kvp_type, _, kvp_label = field_name.partition(':')
                if kvp_type == 'keyValuePairs':
                    Record._display_key_value_pairs(kvp_label, c['value'])
                    continue
                # Strip type prefixes from field names (e.g., "text:Sign-In Address" -> "Sign-In Address")
                field_type_prefixes = ('text:', 'multiline:', 'url:', 'phone:', 'email:', 'secret:', 'password:', 'date:', 'name:', 'host:', 'address:')
                display_name = field_name
                # v2 records carry the real type in c['type']; v3 encode it as "type:label" in the name.
                # Keep this list in sync with _MASKED_FIELD_TYPES in commands/record.py.
                # 'note' = Secured Note — sensitive, masked by design.
                # 'passkey' omitted: early-exit handler above renders only non-sensitive sub-fields.
                _MASKED_TYPES = frozenset({
                    'password', 'secret', 'pinCode', 'note', 'json', 'oneTimeCode',
                    'paymentCard', 'bankAccount', 'keyPair', 'securityQuestion',
                })
                is_secret_field = c.get('type') in _MASKED_TYPES
                for prefix in field_type_prefixes:
                    if field_name.lower().startswith(prefix):
                        display_name = field_name[len(prefix):]
                        # If label was empty, use a friendly name based on type
                        if not display_name:
                            type_friendly_names = {
                                'text:': 'Text',
                                'multiline:': 'Note',
                                'url:': 'URL',
                                'phone:': 'Phone',
                                'email:': 'Email',
                                'secret:': 'Secret',
                                'password:': 'Password',
                                'date:': 'Date',
                                'name:': 'Name',
                                'host:': 'Host',
                                'address:': 'Address',
                            }
                            display_name = type_friendly_names.get(prefix, prefix.rstrip(':').title())
                        if prefix.rstrip(':') in _MASKED_TYPES:
                            is_secret_field = True
                        break
                # v3 custom fields without a label are stored as name='fieldType' (no colon)
                if not is_secret_field and field_name.split(':')[0] in _MASKED_TYPES:
                    is_secret_field = True
                if (field_name == 'securityQuestion' or
                        field_name.startswith('securityQuestion:') or
                        c.get('type') == 'securityQuestion'):
                    val = c['value']
                    entry = val[0] if (isinstance(val, list) and val) else val
                    if isinstance(entry, dict):
                        q = (entry.get('question') or '').rstrip('?').strip()
                        a = entry.get('answer') or ''
                        display_value = f'{q}? ' + (a if unmask else '********')
                    else:
                        display_value = str(c['value']) if unmask else '********'
                else:
                    display_value = str(c['value']) if (unmask or not is_secret_field) else '********'
                print('{0:>20s}: {1:<s}'.format(display_name, display_value))

        if self.notes:
            lines = self.notes.split('\n')
            for i in range(len(lines)):
                print('{0:>21s} {1}'.format('Notes:' if i == 0 else '', lines[i].strip()))

        if self.attachments:
            for i in range(len(self.attachments)):
                atta = self.attachments[i]
                size = atta.get('size') or 0
                scale = 'b'
                if size > 0:
                    if size > 1000:
                        size = size / 1024
                        scale = 'Kb'
                    if size > 1000:
                        size = size / 1024
                        scale = 'Mb'
                    if size > 1000:
                        size = size / 1024
                        scale = 'Gb'
                sz = '{0:.2f}'.format(size).rstrip('0').rstrip('.')
                print('{0:>21s} {1:<20s} {2:>6s}{3:<2s} {4:>6s}: {5}'.format(
                    'Attachments:' if i == 0 else '', atta.get('title') or atta.get('name'), sz, scale, 'ID', atta.get('id')))

        if self.totp:
            totp_label = self.totp_label or 'TOTP URL'
            print('{0:>20s}: {1}'.format(totp_label, self.totp if unmask else '********'))
            code, remain, _ = get_totp_code(self.totp)
            if code:
                print('{0:>20s}: {1:<20s} valid for {2} sec'.format('Two Factor Code', code, remain))

    def mask_password(self):
        if self.password != '******':
            self.unmasked_password = self.password
        self.password = '******'

    def to_string(self):
        target = self.record_uid + self.folder + self.title + \
                 self.login + self.password + self.notes + \
                 self.login_url + str(self.custom_fields)
        return target

    def to_lowerstring(self):
        return self.to_string().lower()

    def to_tab_delimited(self):

        def tabulate(*args):
            return '\t'.join(args)

        custom_fields = ''
        if self.custom_fields:
            for field in self.custom_fields:
                if ('name' in field) and ('value' in field):
                    custom_fields = '\t'.join([field['name'] + '\t' + \
                                               field['value'] for field in self.custom_fields])

        return tabulate(self.folder, self.title, self.login,
                        self.password, self.login_url, self.notes.replace('\n', '\\\\n'),
                        custom_fields)

    def to_dictionary(self):
        return {
            'uid': self.record_uid,
            'folder': self.folder,
            'title': self.title,
            'login': self.login,
            'password': self.password,
            'login_url': self.login_url,
            'notes': self.notes,
            'custom_fields': self.custom_fields,
        }

    @classmethod
    def validate_record_data(cls, data, extra, udata):
        # data - always present (UID, Title, ...)
        if data:
            data_types = {
                'folder': {'field': 'folder', 'name': 'folder', 'type': ''},
                'title': {'field': 'title', 'name': 'title', 'type': ''},
                'secret1': {'field': 'secret1', 'name': 'login', 'type': ''},
                'secret2': {'field': 'secret2', 'name': 'password', 'type': ''},
                'link': {'field': 'link', 'name': 'url', 'type': ''},
                'notes': {'field': 'notes', 'name': 'notes', 'type': ''},
                'custom': {'field': 'custom', 'name': 'custom', 'type': []}
            }

            for item in data_types:
                if item in data and type(data.get(item)) != type(data_types[item].get('type')):
                    raise ValueError('Error validating record data - "' + data_types[item].get('name') + '" is invalid!')

            if 'custom' in data and isinstance(data['custom'], list):
                invalid = [x for x in data['custom'] if not(x)]
                if invalid:
                    raise ValueError('Error validating record data - Invalid custom fields! ' + str(invalid))
        else:
            raise Exception('Record is empty!')

        # extra and udata sections are optional
        if extra:
            fields = extra.get('fields') or []
            invalid = [x for x in fields if not(x)]
            if invalid:
                raise ValueError('Error validating record extra data - Invalid extra fields! ' + str(invalid))
