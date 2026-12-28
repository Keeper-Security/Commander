import argparse
import logging

from .router_helper import router_link_pam_profile
from .vault_target import collect_pam_folder_uids, records_in_folder, resolve_pam_record, update_pam_record
from ..base import Command, GroupCommand, dump_report_data
from ... import utils, vault
from ...error import CommandError
from ...proto import pam_pb2

PAM_RECORD_TYPES = ('pamDatabase', 'pamDirectory', 'pamMachine', 'pamUser', 'pamRemoteBrowser')
# KRouter accepts at most 100 items in one link_pam_profile request
MAX_LINK_ITEMS = 100


class PAMProfileCommand(GroupCommand):

    def __init__(self):
        super(PAMProfileCommand, self).__init__()
        self.register_command('link', PAMProfileLinkCommand(), 'Link records to a PAM profile', 'l')
        self.register_command('unlink', PAMProfileUnlinkCommand(), 'Remove the PAM profile from records', 'u')


def add_record_arguments(parser):
    parser.add_argument('records', nargs='*', help='Record UID, path or title. Repeatable.')
    parser.add_argument('--folder', '-fd', dest='folder', action='store',
                        help='Folder UID or path: every PAM record in the folder and its subfolders')
    parser.add_argument('--format', dest='format', action='store', choices=['table', 'csv', 'json'],
                        default='table', help='Output format')


def collect_record_uids(params, records, folder, command):
    record_uids = []
    for identifier in records or []:
        record = resolve_pam_record(params, identifier)
        if record is None:
            raise CommandError(command, f'Record "{identifier}" not found')
        record_uids.append(record.record_uid)
    if folder:
        folder_uids = collect_pam_folder_uids(params, folder)
        if not folder_uids:
            raise CommandError(command, f'Folder "{folder}" not found')
        for folder_uid in folder_uids:
            for record_uid in sorted(records_in_folder(params, folder_uid)):
                record = vault.KeeperRecord.load(params, record_uid)
                if isinstance(record, vault.TypedRecord) and record.record_type in PAM_RECORD_TYPES:
                    record_uids.append(record_uid)
    unique_uids = list(dict.fromkeys(record_uids))
    if not unique_uids:
        raise CommandError(command, 'No records to process. Pass record UIDs, paths or --folder')
    return unique_uids


def build_link_requests(record_uids, profile_uid):
    requests = []
    for start in range(0, len(record_uids), MAX_LINK_ITEMS):
        rq = pam_pb2.PAMProfileLinksRequest()
        for record_uid in record_uids[start:start + MAX_LINK_ITEMS]:
            item = rq.items.add()
            item.recordUid = utils.base64_url_decode(record_uid)
            if profile_uid:
                item.profileUid = utils.base64_url_decode(profile_uid)
        requests.append(rq)
    return requests


def clear_pam_settings(params, record_uid, command):
    # The record's own pamSettings field is client-encrypted, so only a client can remove it after a link
    record = vault.KeeperRecord.load(params, record_uid)
    if not isinstance(record, vault.TypedRecord):
        return False
    field = record.get_typed_field('pamSettings')
    if field is None:
        return False
    if field in record.custom:
        record.custom.remove(field)
    else:
        field.value = []
    update_pam_record(params, record, command=command)
    return True


def record_title(params, record_uid):
    record = vault.KeeperRecord.load(params, record_uid)
    return record.title if record else ''


def run_link(params, record_uids, profile_uid, command, fmt):
    rows = []
    for rq in build_link_requests(record_uids, profile_uid):
        rs = router_link_pam_profile(params, rq)
        for result in (rs.results if rs else []):
            record_uid = utils.base64_url_encode(result.recordUid)
            status = pam_pb2.PAMProfileLinkStatus.Name(result.status)
            message = result.message
            if profile_uid and result.status == pam_pb2.PLS_OK:
                try:
                    if clear_pam_settings(params, record_uid, command):
                        message = 'pamSettings field cleared'
                except Exception as e:
                    logging.debug('pamSettings clear failed for %s', record_uid, exc_info=True)
                    message = f'linked, pamSettings field not cleared: {e}'
            rows.append([record_uid, record_title(params, record_uid), status, message])
    headers = ['record_uid', 'title', 'status', 'message']
    if fmt != 'json':
        headers = [field_to_title(x) for x in headers]
    return dump_report_data(rows, headers, fmt=fmt)


def field_to_title(name):
    return ' '.join(x.capitalize() for x in name.split('_'))


class PAMProfileLinkCommand(Command):
    parser = argparse.ArgumentParser(prog='pam profile link',
                                     description='Link records to a PAM profile. '
                                                 'A linked record uses the PAM settings of the profile, '
                                                 'and its own pamSettings field is cleared.')
    parser.add_argument('--profile', '-p', dest='profile', required=True, action='store',
                        help='PAM profile record UID, path or title')
    add_record_arguments(parser)

    def get_parser(self):
        return PAMProfileLinkCommand.parser

    def execute(self, params, **kwargs):
        command = 'pam profile link'
        profile = resolve_pam_record(params, kwargs.get('profile'))
        if profile is None:
            raise CommandError(command, f'Profile "{kwargs.get("profile")}" not found')
        record_uids = [x for x in collect_record_uids(params, kwargs.get('records'), kwargs.get('folder'), command)
                       if x != profile.record_uid]
        if not record_uids:
            raise CommandError(command, 'No records to link')
        return run_link(params, record_uids, profile.record_uid, command, kwargs.get('format'))


class PAMProfileUnlinkCommand(Command):
    parser = argparse.ArgumentParser(prog='pam profile unlink',
                                     description='Remove the PAM profile from records. '
                                                 'An unlinked record has no PAM settings until it is configured again.')
    add_record_arguments(parser)

    def get_parser(self):
        return PAMProfileUnlinkCommand.parser

    def execute(self, params, **kwargs):
        command = 'pam profile unlink'
        record_uids = collect_record_uids(params, kwargs.get('records'), kwargs.get('folder'), command)
        return run_link(params, record_uids, None, command, kwargs.get('format'))
