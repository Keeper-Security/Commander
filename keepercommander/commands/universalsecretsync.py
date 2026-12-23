#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Secrets Manager
# Copyright 2026 Keeper Security Inc.
# Contact: sm@keepersecurity.com

"""Universal Secret Sync (USS) commands for Keeper Commander."""

import argparse
import json
import logging

from keeper_secrets_manager_core.utils import url_safe_str_to_bytes, string_to_bytes

from .base import Command, GroupCommand, dump_report_data
from .pam import router_helper
from .pam.pam_dto import (
    GatewayAction,
    GatewayActionUniversalSyncRun,
    GatewayActionUniversalSyncRunInputs
)
from .pam.router_helper import router_send_action_to_gateway
from .tunnel.port_forward.tunnel_helpers import get_keeper_tokens
from .. import vault_extensions, crypto, vault, utils
from ..display import bcolors
from ..error import CommandError
from ..proto import pam_pb2


def get_skipped_records(sync_result):
    """Records the gateway skipped, as reported in a sync result or a universal_sync_complete edge.

    The edge content carries the gateway result as a JSON string under "data" (the Vault reads it the same way).
    Property File records whose variables cannot be synced are reported here, e.g. with reason_code
    "gateway_kdnrm_uss_invalid_property_file_json".
    """
    if not isinstance(sync_result, dict):
        return []
    skipped = sync_result.get('skipped_records')
    if skipped is None and sync_result.get('data'):
        data = sync_result.get('data')
        if isinstance(data, (str, bytes)):
            try:
                data = json.loads(data)
            except ValueError:
                data = None
        skipped = data.get('skipped_records') if isinstance(data, dict) else None
    if not isinstance(skipped, list):
        return []
    return [{
        'record_uid': x.get('record_uid') or '',
        'record_title': x.get('record_title') or '',
        'reason': x.get('reason') or '',
        'reason_code': x.get('reason_code') or '',
    } for x in skipped if isinstance(x, dict)]


def format_skipped_record(skipped):   # type: (dict) -> str
    name = skipped.get('record_title') or skipped.get('record_uid') or 'Unknown record'
    if skipped.get('record_title') and skipped.get('record_uid'):
        name = f'{skipped["record_title"]} ({skipped["record_uid"]})'
    reason = skipped.get('reason') or 'no reason given'
    code = skipped.get('reason_code')
    return f'{name}: {reason}' + (f' [{code}]' if code else '')


class PAMUniversalSyncConfigCommand(GroupCommand):

    def __init__(self):
        super(PAMUniversalSyncConfigCommand, self).__init__()
        self.register_command('list', PAMUniversalSyncConfigListCommand(), 'List all Universal Sync configurations', 'l')
        self.register_command('add', PAMUniversalSyncConfigAddCommand(), 'Add a new Universal Sync configuration', 'a')
        self.register_command('edit', PAMUniversalSyncConfigEditCommand(), 'Edit an existing Universal Sync configuration', 'e')
        self.register_command('remove', PAMUniversalSyncConfigRemoveCommand(), 'Remove a Universal Sync configuration', 'rm')
        self.default_verb = 'list'


class PAMUniversalSyncConfigListCommand(Command):
    parser = argparse.ArgumentParser(
        prog='pam universal-sync-config list',
        description='List Universal Secrets Sync (USS) configurations for external secret stores.')
    parser.add_argument('--network', '-n', required=False, dest='network', action='store',
                        help='Specific Network UID or name to show detailed view')
    parser.add_argument('--format', dest='format', action='store', choices=['table', 'json'], default='table',
                        help='Output format (table, json)')

    def get_parser(self):
        return PAMUniversalSyncConfigListCommand.parser

    def execute(self, params, **kwargs):
        network_uid = kwargs.get('network')
        format_type = kwargs.get('format', 'table')

        if not network_uid:
            # List view - show all configurations in summary table
            return self.print_uss_configurations_list(params, format_type)
        else:
            # Detailed view - show single configuration with folder sync status
            return self.print_uss_configuration_details(params, network_uid, format_type)

    @staticmethod
    def print_uss_configurations_list(params, format_type='table'):
        """Display summary list of all USS configurations"""
        from ..display import Spinner
        from ..keeper_dag import DAG
        from ..keeper_dag.connection.commander import Connection

        # Always fetch fresh data from DAG
        spinner = Spinner('Loading USS configurations...')
        spinner.start()
        try:
            # Get all configuration records (version 6)
            configurations = list(vault_extensions.find_records(params, record_version=6))

            # Only process these specific configuration types
            uss_supported_types = ('pamGcpConfiguration', 'pamAzureConfiguration', 'pamAwsConfiguration',
                                   'pamGitHubConfiguration', 'pamHashiCorpConfiguration')

            configs_data = []
            for record in configurations:
                if not isinstance(record, vault.TypedRecord):
                    continue

                # Skip if not a supported USS configuration type
                if record.record_type not in uss_supported_types:
                    continue

                try:
                    # Create DAG connection and load graph for this record
                    # history_level=1 means only load latest/active edges, not full history
                    conn = Connection(params=params)
                    dag = DAG(conn=conn, record=record, graph_id=0, logger=logging, history_level=1,
                              path_aware=True)
                    dag.load(sync_point=0)

                    # Get root vertex and check for universal_sync loop edge
                    root = dag.get_root

                    universal_sync_edge = None
                    for edge in root.edges:
                        if edge.path == 'universal_sync' and edge.head_uid == root.uid:
                            universal_sync_edge = edge
                            break

                    if not universal_sync_edge:
                        continue

                    # Get the configuration data
                    config_data = universal_sync_edge.content_as_dict or {}

                    # GitHub-specific fields are nested under the 'github' key.
                    github_data = config_data.get('github') or {}

                    # HashiCorp-specific fields are nested under the 'hashicorp' key.
                    hashicorp_data = config_data.get('hashicorp') or {}

                    # Decrypt HashiCorp vault_base_url if present
                    vault_base_url = 'N/A'
                    vault_base_url_encrypted = hashicorp_data.get('vaultBaseUrl')
                    if vault_base_url_encrypted:
                        try:
                            vault_base_url_bytes = crypto.decrypt_aes_v2(
                                utils.base64_url_decode(vault_base_url_encrypted), record.record_key)
                            vault_base_url = vault_base_url_bytes.decode('utf-8')
                        except Exception as e:
                            logging.debug(f"Failed to decrypt vault_base_url for record {record.record_uid}: {e}")
                            vault_base_url = 'N/A'

                    # Decrypt vault_name if present. The router stores it under the
                    # 'vaultName' key as a base64-url string of the encrypted bytes.
                    vault_name = 'N/A'
                    vault_name_encrypted = config_data.get('vaultName')
                    if vault_name_encrypted:
                        try:
                            vault_name_bytes = crypto.decrypt_aes_v2(
                                utils.base64_url_decode(vault_name_encrypted), record.record_key)
                            vault_name = vault_name_bytes.decode('utf-8')
                        except Exception as e:
                            logging.debug(f"Failed to decrypt vault_name for record {record.record_uid}: {e}")
                            vault_name = 'N/A'

                    # Decrypt object_storage_bucket if present. The router stores it under
                    # the 'objectStorageBucket' key as a base64-url string of the encrypted bytes.
                    object_storage_bucket = 'N/A'
                    object_storage_bucket_encrypted = config_data.get('objectStorageBucket')
                    if object_storage_bucket_encrypted:
                        try:
                            object_storage_bucket_bytes = crypto.decrypt_aes_v2(
                                utils.base64_url_decode(object_storage_bucket_encrypted), record.record_key)
                            object_storage_bucket = object_storage_bucket_bytes.decode('utf-8')
                        except Exception as e:
                            logging.debug(f"Failed to decrypt object_storage_bucket for record {record.record_uid}: {e}")
                            object_storage_bucket = 'N/A'

                    # Decrypt sync_identity if present. The router stores it under the
                    # 'syncIdentity' key as a base64-url string of the encrypted bytes; the
                    # decrypted value is the UID of the Identity record used for syncing.
                    sync_identity = 'N/A'
                    sync_identity_encrypted = config_data.get('syncIdentity')
                    if sync_identity_encrypted:
                        try:
                            sync_identity_bytes = crypto.decrypt_aes_v2(
                                utils.base64_url_decode(sync_identity_encrypted), record.record_key)
                            sync_identity_uid = sync_identity_bytes.decode('utf-8')
                            identity_record = vault.KeeperRecord.load(params, sync_identity_uid)
                            if identity_record and getattr(identity_record, 'title', None):
                                sync_identity = f'{identity_record.title} ({sync_identity_uid})'
                            else:
                                sync_identity = sync_identity_uid
                        except Exception as e:
                            logging.debug(f"Failed to decrypt sync_identity for record {record.record_uid}: {e}")
                            sync_identity = 'N/A'

                    # Decrypt owner if present. The router stores it under the
                    # 'github.owner' key as a base64-url string of the encrypted bytes.
                    owner = 'N/A'
                    owner_encrypted = github_data.get('owner')
                    if owner_encrypted:
                        try:
                            owner_bytes = crypto.decrypt_aes_v2(
                                utils.base64_url_decode(owner_encrypted), record.record_key)
                            owner = owner_bytes.decode('utf-8')
                        except Exception as e:
                            logging.debug(f"Failed to decrypt owner for record {record.record_uid}: {e}")
                            owner = 'N/A'

                    # scope/organizationVisibility are stored unencrypted (plain enum values)
                    scope_value = github_data.get('scope')
                    try:
                        scope_str = pam_pb2.GitHubScope.Name(scope_value) if scope_value is not None else 'N/A'
                    except ValueError:
                        scope_str = 'N/A'

                    org_visibility_value = github_data.get('organizationVisibility')
                    try:
                        org_visibility_str = pam_pb2.GitHubOrganizationVisibility.Name(org_visibility_value) \
                            if org_visibility_value is not None else 'N/A'
                    except ValueError:
                        org_visibility_str = 'N/A'

                    # Decrypt GitHub repository names if present. The router stores them under
                    # the 'github.repos' key as a list of base64-url strings of the encrypted bytes.
                    repo_names = []
                    for repo_encrypted in github_data.get('repos', []):
                        try:
                            repo_bytes = crypto.decrypt_aes_v2(
                                utils.base64_url_decode(repo_encrypted), record.record_key)
                            repo_names.append(repo_bytes.decode('utf-8'))
                        except Exception as e:
                            logging.debug(f"Failed to decrypt repo name for record {record.record_uid}: {e}")

                    # Get folder UIDs - folders connected via universal_sync_folder (simple count only)
                    folder_count = 0
                    for vertex in root.has_vertices():
                        for edge in vertex.edges:
                            if edge.path == 'universal_sync_folder' and edge.head_uid == root.uid:
                                folder_count += 1
                                break

                    configs_data.append({
                        'record_uid': record.record_uid,
                        'record_title': record.title if hasattr(record, 'title') else 'N/A',
                        'record_type': record.record_type if hasattr(record, 'record_type') else 'N/A',
                        'enabled': config_data.get('enabled', False),
                        'dry_run_enabled': config_data.get('dryRunEnabled', False),
                        'folder_count': folder_count,
                        'vault_name': vault_name,
                        'object_storage_bucket': object_storage_bucket,
                        'sync_identity': sync_identity,
                        'scope': scope_str,
                        'owner': owner,
                        'organization_visibility': org_visibility_str,
                        'repos': repo_names,
                        'vault_base_url': vault_base_url,
                    })
                except Exception as e:
                    # Skip records that fail to load or don't have USS config
                    logging.debug(f"Failed to load USS config for record {record.record_uid}: {e}")
                    continue
        finally:
            spinner.stop()

        # Check if any configurations were found
        if not configs_data:
            print(f"{bcolors.WARNING}No Universal Sync configurations found{bcolors.ENDC}")
            return

        # Build display data
        if format_type == 'json':
            print(json.dumps(configs_data, indent=2))
            return

        # Display as simple summary table
        table = []
        headers = ['Network UID', 'Title', 'Type', 'Enabled', 'Dry Run', 'Folders', 'Vault Name',
                   'Object Storage Bucket', 'Sync Identity', 'Scope', 'Owner', 'Org Visibility', 'Repos',
                   'Vault Base URL']

        for config in configs_data:
            enabled_str = f"{bcolors.OKGREEN}Yes{bcolors.ENDC}" if config['enabled'] else f"{bcolors.FAIL}No{bcolors.ENDC}"
            dry_run_str = f"{bcolors.WARNING}Yes{bcolors.ENDC}" if config['dry_run_enabled'] else "No"
            folder_count = config.get('folder_count', 0)
            folders_str = f"{folder_count} folder(s)" if folder_count > 0 else "None"
            repos = config.get('repos', [])
            repos_str = f"{len(repos)} repo(s)" if repos else "None"

            row = [
                config['record_uid'],
                config['record_title'],
                config['record_type'],
                enabled_str,
                dry_run_str,
                folders_str,
                config['vault_name'],
                config.get('object_storage_bucket', 'N/A'),
                config['sync_identity'],
                config.get('scope', 'N/A'),
                config.get('owner', 'N/A'),
                config.get('organization_visibility', 'N/A'),
                repos_str,
                config.get('vault_base_url', 'N/A')
            ]
            table.append(row)

        dump_report_data(table, headers, fmt='table', filename="", row_number=False, column_width=None)

    @staticmethod
    def print_uss_configuration_details(params, network_uid, format_type='table'):
        """Display detailed view of a single USS configuration with folder sync status"""
        from ..display import Spinner
        from ..keeper_dag import DAG
        from ..keeper_dag.connection.commander import Connection
        from datetime import datetime

        # Load the network record
        network = vault.KeeperRecord.load(params, network_uid)
        if not network:
            if format_type == 'json':
                return json.dumps({"error": f'Network "{network_uid}" not found'})
            else:
                raise CommandError('', f'{bcolors.FAIL}Network "{network_uid}" not found{bcolors.ENDC}')

        # Check if it's a supported USS configuration type
        uss_supported_types = ('pamGcpConfiguration', 'pamAzureConfiguration', 'pamAwsConfiguration',
                               'pamGitHubConfiguration', 'pamHashiCorpConfiguration')
        if not isinstance(network, vault.TypedRecord) or network.record_type not in uss_supported_types:
            if format_type == 'json':
                return json.dumps({"error": f'Record "{network_uid}" is not a USS configuration'})
            else:
                raise CommandError('', f'{bcolors.FAIL}Record "{network_uid}" is not a USS configuration{bcolors.ENDC}')

        spinner = Spinner('Loading USS configuration details...')
        spinner.start()
        try:
            # Create DAG connection and load graph
            conn = Connection(params=params)
            dag = DAG(conn=conn, record=network, graph_id=0, logger=logging, history_level=1,
                      path_aware=True)
            dag.load(sync_point=0)

            # Get root vertex and check for universal_sync loop edge
            root = dag.get_root

            universal_sync_edge = None
            for edge in root.edges:
                if edge.path == 'universal_sync' and edge.head_uid == root.uid:
                    universal_sync_edge = edge
                    break

            if not universal_sync_edge:
                spinner.stop()
                if format_type == 'json':
                    return json.dumps({"error": "No USS configuration found for this network"})
                else:
                    raise CommandError('', f'{bcolors.FAIL}No USS configuration found for this network{bcolors.ENDC}')

            # Get the configuration data
            config_data = universal_sync_edge.content_as_dict or {}

            # GitHub-specific fields are nested under the 'github' key.
            github_data = config_data.get('github') or {}

            # HashiCorp-specific fields are nested under the 'hashicorp' key.
            hashicorp_data = config_data.get('hashicorp') or {}

            # Decrypt HashiCorp vault_base_url if present
            vault_base_url = 'N/A'
            vault_base_url_encrypted = hashicorp_data.get('vaultBaseUrl')
            if vault_base_url_encrypted:
                try:
                    vault_base_url_bytes = crypto.decrypt_aes_v2(
                        utils.base64_url_decode(vault_base_url_encrypted), network.record_key)
                    vault_base_url = vault_base_url_bytes.decode('utf-8')
                except Exception as e:
                    logging.debug(f"Failed to decrypt vault_base_url for network {network.record_uid}: {e}")
                    vault_base_url = 'N/A'

            # Decrypt vault_name if present. The router stores it under the
            # 'vaultName' key as a base64-url string of the encrypted bytes.
            vault_name = 'N/A'
            vault_name_encrypted = config_data.get('vaultName')
            if vault_name_encrypted:
                try:
                    vault_name_bytes = crypto.decrypt_aes_v2(
                        utils.base64_url_decode(vault_name_encrypted), network.record_key)
                    vault_name = vault_name_bytes.decode('utf-8')
                except Exception as e:
                    logging.debug(f"Failed to decrypt vault_name for network {network.record_uid}: {e}")
                    vault_name = 'N/A'

            # Decrypt object_storage_bucket if present. The router stores it under
            # the 'objectStorageBucket' key as a base64-url string of the encrypted bytes.
            object_storage_bucket = 'N/A'
            object_storage_bucket_encrypted = config_data.get('objectStorageBucket')
            if object_storage_bucket_encrypted:
                try:
                    object_storage_bucket_bytes = crypto.decrypt_aes_v2(
                        utils.base64_url_decode(object_storage_bucket_encrypted), network.record_key)
                    object_storage_bucket = object_storage_bucket_bytes.decode('utf-8')
                except Exception as e:
                    logging.debug(f"Failed to decrypt object_storage_bucket for network {network.record_uid}: {e}")
                    object_storage_bucket = 'N/A'

            # Decrypt sync_identity if present. The router stores it under the
            # 'syncIdentity' key as a base64-url string of the encrypted bytes; the
            # decrypted value is the UID of the Identity record used for syncing.
            sync_identity = 'N/A'
            sync_identity_encrypted = config_data.get('syncIdentity')
            if sync_identity_encrypted:
                try:
                    sync_identity_bytes = crypto.decrypt_aes_v2(
                        utils.base64_url_decode(sync_identity_encrypted), network.record_key)
                    sync_identity_uid = sync_identity_bytes.decode('utf-8')
                    identity_record = vault.KeeperRecord.load(params, sync_identity_uid)
                    if identity_record and getattr(identity_record, 'title', None):
                        sync_identity = f'{identity_record.title} ({sync_identity_uid})'
                    else:
                        sync_identity = sync_identity_uid
                except Exception as e:
                    logging.debug(f"Failed to decrypt sync_identity for network {network.record_uid}: {e}")
                    sync_identity = 'N/A'

            # Decrypt owner if present. The router stores it under the
            # 'github.owner' key as a base64-url string of the encrypted bytes.
            owner = 'N/A'
            owner_encrypted = github_data.get('owner')
            if owner_encrypted:
                try:
                    owner_bytes = crypto.decrypt_aes_v2(
                        utils.base64_url_decode(owner_encrypted), network.record_key)
                    owner = owner_bytes.decode('utf-8')
                except Exception as e:
                    logging.debug(f"Failed to decrypt owner for network {network.record_uid}: {e}")
                    owner = 'N/A'

            # scope/organizationVisibility are stored unencrypted (plain enum values)
            scope_value = github_data.get('scope')
            try:
                scope_str = pam_pb2.GitHubScope.Name(scope_value) if scope_value is not None else 'N/A'
            except ValueError:
                scope_str = 'N/A'

            org_visibility_value = github_data.get('organizationVisibility')
            try:
                org_visibility_str = pam_pb2.GitHubOrganizationVisibility.Name(org_visibility_value) \
                    if org_visibility_value is not None else 'N/A'
            except ValueError:
                org_visibility_str = 'N/A'

            # Decrypt GitHub repository names if present. The router stores them under
            # the 'github.repos' key as a list of base64-url strings of the encrypted bytes.
            repo_names = []
            for repo_encrypted in github_data.get('repos', []):
                try:
                    repo_bytes = crypto.decrypt_aes_v2(
                        utils.base64_url_decode(repo_encrypted), network.record_key)
                    repo_names.append(repo_bytes.decode('utf-8'))
                except Exception as e:
                    logging.debug(f"Failed to decrypt repo name for network {network.record_uid}: {e}")

            # Get folder vertices with sync status
            folder_vertices = []
            for vertex in root.has_vertices():
                for edge in vertex.edges:
                    if edge.path == 'universal_sync_folder' and edge.head_uid == root.uid:
                        folder_vertices.append(vertex)
                        break

            # Collect folder information with sync status
            folder_details = []
            for folder_vertex in folder_vertices:
                folder_uid = folder_vertex.uid
                folder_name = None

                # Try to get folder from folder_cache
                if folder_uid in params.folder_cache:
                    folder = params.folder_cache[folder_uid]
                    folder_name = folder.name if hasattr(folder, 'name') else None
                # If not found, try subfolder_cache
                if not folder_name and folder_uid in params.subfolder_cache:
                    sf = params.subfolder_cache[folder_uid]
                    if 'data_unencrypted' in sf:
                        try:
                            data = json.loads(sf['data_unencrypted'].decode())
                            folder_name = data.get('name')
                        except Exception:
                            pass

                # Get universal_sync_complete loop edge for this folder
                sync_complete_data = None
                for edge in folder_vertex.edges:
                    if edge.path == 'universal_sync_complete' and edge.head_uid == folder_vertex.uid:
                        sync_complete_data = edge.content_as_dict
                        break

                folder_details.append({
                    'uid': folder_uid,
                    'name': folder_name or folder_uid,
                    'sync_complete_data': sync_complete_data
                })

        finally:
            spinner.stop()

        # Display results
        if format_type == 'json':
            result = {
                'record_uid': network.record_uid,
                'record_title': network.title if hasattr(network, 'title') else 'N/A',
                'record_type': network.record_type if hasattr(network, 'record_type') else 'N/A',
                'enabled': config_data.get('enabled', False),
                'dry_run_enabled': config_data.get('dryRunEnabled', False),
                'vault_name': vault_name,
                'object_storage_bucket': object_storage_bucket,
                'sync_identity': sync_identity,
                'scope': scope_str,
                'owner': owner,
                'organization_visibility': org_visibility_str,
                'repos': repo_names,
                'vault_base_url': vault_base_url,
                'folders': []
            }

            for folder in folder_details:
                sync_data = folder.get('sync_complete_data')
                folder_result = {
                    'uid': folder['uid'],
                    'name': folder['name'],
                    'last_synced': None,
                    'success': None
                }
                if sync_data:
                    folder_result['last_synced'] = sync_data.get('lastSynced')
                    folder_result['success'] = sync_data.get('success')
                    folder_result['not_accessible'] = sync_data.get('notAccessible', False)
                    folder_result['error_message'] = sync_data.get('errorMessage')
                    folder_result['skipped_records'] = get_skipped_records(sync_data)
                result['folders'].append(folder_result)

            return json.dumps(result, indent=2)
        else:
            # Display as name-value pairs (like PAM config detail view)
            table = []
            header = ['name', 'value']

            table.append(['UID', network.record_uid])
            table.append(['Name', network.title if hasattr(network, 'title') else 'N/A'])
            table.append(['Config Type', network.record_type])
            table.append(['Enabled', 'Yes' if config_data.get('enabled', False) else 'No'])
            table.append(['Dry Run', 'Yes' if config_data.get('dryRunEnabled', False) else 'No'])
            table.append(['Vault Name', vault_name])
            table.append(['Object Storage Bucket', object_storage_bucket])
            table.append(['Sync Identity', sync_identity])
            table.append(['Scope', scope_str])
            table.append(['Owner', owner])
            table.append(['Org Visibility', org_visibility_str])
            table.append(['Repos', ', '.join(repo_names) if repo_names else 'None'])
            table.append(['Vault Base URL', vault_base_url])
            table.append(['', ''])  # Blank row separator

            # Display folder sync details
            if folder_details:
                table.append([f'{bcolors.BOLD}Folders ({len(folder_details)}){bcolors.ENDC}', ''])
                for folder in folder_details:
                    sync_data = folder.get('sync_complete_data')

                    if sync_data:
                        # Get last synced timestamp
                        last_synced_ms = sync_data.get('lastSynced')
                        if last_synced_ms:
                            try:
                                dt = datetime.fromtimestamp(last_synced_ms / 1000)
                                last_synced_str = dt.strftime('%Y-%m-%d %H:%M:%S')
                            except Exception:
                                last_synced_str = str(last_synced_ms)
                        else:
                            last_synced_str = 'Never'

                        # Get success status
                        success = sync_data.get('success', False)
                        if success:
                            status_str = f"{bcolors.OKGREEN}Success{bcolors.ENDC}"
                        else:
                            status_str = f"{bcolors.FAIL}Failed{bcolors.ENDC}"
                    else:
                        last_synced_str = 'Never'
                        status_str = 'N/A'

                    table.append([f'  {folder["name"]}', ''])
                    table.append([f'    Last Synced', last_synced_str])
                    table.append([f'    Status', status_str])

                    # On failure, surface the reason the gateway reported.
                    if sync_data and not sync_data.get('success', False):
                        if sync_data.get('notAccessible'):
                            table.append(['    Error', 'Folder not accessible to the gateway'])
                        elif sync_data.get('errorMessage'):
                            table.append(['    Error', sync_data.get('errorMessage')])

                    # Records the gateway could not sync (shown in the Vault's folder sync header)
                    skipped_records = get_skipped_records(sync_data)
                    if skipped_records:
                        table.append(['    Skipped', f'{bcolors.WARNING}{len(skipped_records)}{bcolors.ENDC}'])
                        for skipped in skipped_records:
                            table.append(['', format_skipped_record(skipped)])
            else:
                table.append(['Folders', 'None'])

            dump_report_data(table, header, no_header=True, right_align=(0,))


class PAMUniversalSyncConfigAddCommand(Command):
    parser = argparse.ArgumentParser(
        prog='pam universal-sync-config add',
        description='Add a Universal Secrets Sync (USS) configuration to sync secrets to an external store.')

    parser.add_argument('--network', '-n', required=True, dest='network', action='store',
                        help='Network UID or name to configure universal sync')
    parser.add_argument('--enabled', '-e', dest='enabled', action='store',
                        choices=['true', 'false'], default='true', help='Enable or disable universal sync (default: true)')
    parser.add_argument('--dry-run', '-dr', dest='dry_run', action='store',
                        choices=['true', 'false'], default='false', help='Enable or disable dry run mode (default: false)')
    parser.add_argument('--folder', '-f', dest='folder', action='append',
                        help='Folder UID where synced records will be created (can be specified multiple times)')
    parser.add_argument('--sync-identity', '-si', dest='sync_identity', action='store',
                        help='Identity record UID to use for syncing')
    parser.add_argument('--vault-name', '-vn', dest='vault_name', action='store',
                        help='Vault name for universal sync')
    parser.add_argument('--object-storage-bucket', '-osb', dest='object_storage_bucket', action='store',
                        help='Object storage bucket for storing file reference content')
    parser.add_argument('--scope', '-sc', dest='scope', action='store',
                        choices=['repository', 'organization'],
                        help='GitHub sync scope: a single repository or an entire organization')
    parser.add_argument('--owner', '-o', dest='owner', action='store',
                        help='GitHub organization or user name that owns the repositories')
    parser.add_argument('--org-visibility', '-ov', dest='org_visibility', action='store',
                        choices=['all', 'private', 'selected'],
                        help='Repository visibility to sync when scope is organization')
    parser.add_argument('--repo', '-r', dest='repo', action='append',
                        help='GitHub repository name to sync (can be specified multiple times; scope must be repository)')
    parser.add_argument('--vault-base-url', '-vbu', dest='vault_base_url', action='store',
                        help='HashiCorp Vault Base URL (e.g., https://vault.company.com:8200)')
    parser.add_argument('--vault-token', '-vt', dest='vault_token', action='store',
                        help='HashiCorp Vault Token (optional; syncIdentity takes precedence)')
    parser.add_argument('--vault-namespace', '-vns', dest='vault_namespace', action='store',
                        help='HashiCorp Vault Namespace (optional; leave blank for Community Edition)')
    parser.add_argument('--vault-mount-path', '-vmp', dest='vault_mount_path', action='store',
                        help='HashiCorp Vault KV Mount Path (optional; defaults to "secret")')

    def get_parser(self):
        return PAMUniversalSyncConfigAddCommand.parser

    def execute(self, params, **kwargs):
        network_name = kwargs.get('network')
        if not network_name:
            raise CommandError('', f'{bcolors.FAIL}Network is required{bcolors.ENDC}')

        network = vault.KeeperRecord.load(params, network_name)
        if not network:
            raise CommandError('', f'{bcolors.FAIL}Network "{network_name}" not found{bcolors.ENDC}')

        rq = pam_pb2.PAMUniversalSyncConfig()
        rq.networkUid = url_safe_str_to_bytes(network.record_uid)

        enabled = kwargs.get('enabled')
        if enabled is not None:
            rq.enabled = enabled.lower() == 'true'

        dry_run = kwargs.get('dry_run')
        if dry_run is not None:
            rq.dryRunEnabled = dry_run.lower() == 'true'

        folders = kwargs.get('folder')
        if folders:
            for folder in folders:
                folder_uid = folder
                # Try to resolve folder by name if not a UID
                if len(folder_uid) != 22:
                    matching_folders = [f for f in params.folder_cache if params.folder_cache[f].name == folder]
                    if matching_folders:
                        folder_uid = matching_folders[0]

                folder_obj = pam_pb2.PAMUniversalSyncFolder()
                folder_obj.uid = url_safe_str_to_bytes(folder_uid)
                rq.folders.append(folder_obj)

        sync_identity = kwargs.get('sync_identity')
        if sync_identity:
            sync_identity_bytes = string_to_bytes(sync_identity)
            encrypted_sync_identity = crypto.encrypt_aes_v2(sync_identity_bytes, network.record_key)
            rq.syncIdentity = encrypted_sync_identity

        vault_name = kwargs.get('vault_name')
        if vault_name:
            vault_name_bytes = string_to_bytes(vault_name)
            encrypted_vault_name = crypto.encrypt_aes_v2(vault_name_bytes, network.record_key)
            rq.vaultName = encrypted_vault_name

        object_storage_bucket = kwargs.get('object_storage_bucket')
        if object_storage_bucket:
            object_storage_bucket_bytes = string_to_bytes(object_storage_bucket)
            encrypted_object_storage_bucket = crypto.encrypt_aes_v2(object_storage_bucket_bytes, network.record_key)
            rq.objectStorageBucket = encrypted_object_storage_bucket

        scope = kwargs.get('scope')
        if scope is not None:
            rq.github.scope = pam_pb2.ORGANIZATION if scope == 'organization' else pam_pb2.REPOSITORY

        owner = kwargs.get('owner')
        if owner:
            owner_bytes = string_to_bytes(owner)
            encrypted_owner = crypto.encrypt_aes_v2(owner_bytes, network.record_key)
            rq.github.owner = encrypted_owner

        org_visibility = kwargs.get('org_visibility')
        if org_visibility is not None:
            org_visibility_map = {'all': pam_pb2.ALL, 'private': pam_pb2.PRIVATE, 'selected': pam_pb2.SELECTED}
            rq.github.organizationVisibility = org_visibility_map[org_visibility]

        repos = kwargs.get('repo')
        if repos:
            for repo_name in repos:
                repo_bytes = string_to_bytes(repo_name)
                repo_obj = pam_pb2.GitHubRepository()
                repo_obj.name = crypto.encrypt_aes_v2(repo_bytes, network.record_key)
                rq.github.repos.append(repo_obj)

        vault_base_url = kwargs.get('vault_base_url')
        if vault_base_url:
            vault_base_url_bytes = string_to_bytes(vault_base_url)
            encrypted_vault_base_url = crypto.encrypt_aes_v2(vault_base_url_bytes, network.record_key)
            rq.hashicorp.vaultBaseUrl = encrypted_vault_base_url

        vault_token = kwargs.get('vault_token')
        if vault_token:
            vault_token_bytes = string_to_bytes(vault_token)
            encrypted_vault_token = crypto.encrypt_aes_v2(vault_token_bytes, network.record_key)
            rq.hashicorp.vaultToken = encrypted_vault_token

        vault_namespace = kwargs.get('vault_namespace')
        if vault_namespace:
            vault_namespace_bytes = string_to_bytes(vault_namespace)
            encrypted_vault_namespace = crypto.encrypt_aes_v2(vault_namespace_bytes, network.record_key)
            rq.hashicorp.vaultNamespace = encrypted_vault_namespace

        vault_mount_path = kwargs.get('vault_mount_path')
        if vault_mount_path:
            vault_mount_path_bytes = string_to_bytes(vault_mount_path)
            encrypted_vault_mount_path = crypto.encrypt_aes_v2(vault_mount_path_bytes, network.record_key)
            rq.hashicorp.vaultMountPath = encrypted_vault_mount_path

        encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(params)

        try:
            router_helper.router_configure_universal_sync(params, rq, transmission_key,
                                                         encrypted_transmission_key,
                                                         encrypted_session_token)
            print(f'{bcolors.OKGREEN}Universal sync configuration added for network: {network.title}{bcolors.ENDC}')
        except Exception as e:
            raise CommandError('', f'{bcolors.FAIL}Error adding universal sync configuration: {e}{bcolors.ENDC}')


class PAMUniversalSyncConfigEditCommand(Command):
    parser = argparse.ArgumentParser(
        prog='pam universal-sync-config edit',
        description='Update an existing Universal Secrets Sync (USS) configuration.')
    parser.add_argument('--network', '-n', required=True, dest='network', action='store',
                        help='Network UID or name to configure universal sync')
    parser.add_argument('--enabled', '-e', dest='enabled', action='store',
                        choices=['true', 'false'], help='Enable or disable universal sync')
    parser.add_argument('--dry-run', '-dr', dest='dry_run', action='store',
                        choices=['true', 'false'], help='Enable or disable dry run mode')
    parser.add_argument('--folder', '-f', dest='folder', action='append',
                        help='Folder UID where synced records will be created (can be specified multiple times)')
    parser.add_argument('--sync-identity', '-si', dest='sync_identity', action='store',
                        help='Identity record UID to use for syncing')
    parser.add_argument('--vault-name', '-vn', dest='vault_name', action='store',
                        help='Vault name for universal sync')
    parser.add_argument('--object-storage-bucket', '-osb', dest='object_storage_bucket', action='store',
                        help='Object storage bucket for storing file reference content')
    parser.add_argument('--scope', '-sc', dest='scope', action='store',
                        choices=['repository', 'organization'],
                        help='GitHub sync scope: a single repository or an entire organization')
    parser.add_argument('--owner', '-o', dest='owner', action='store',
                        help='GitHub organization or user name that owns the repositories')
    parser.add_argument('--org-visibility', '-ov', dest='org_visibility', action='store',
                        choices=['all', 'private', 'selected'],
                        help='Repository visibility to sync when scope is organization')
    parser.add_argument('--repo', '-r', dest='repo', action='append',
                        help='GitHub repository name to sync (can be specified multiple times; scope must be repository)')
    parser.add_argument('--vault-base-url', '-vbu', dest='vault_base_url', action='store',
                        help='HashiCorp Vault Base URL (e.g., https://vault.company.com:8200)')
    parser.add_argument('--vault-token', '-vt', dest='vault_token', action='store',
                        help='HashiCorp Vault Token (optional; syncIdentity takes precedence)')
    parser.add_argument('--vault-namespace', '-vns', dest='vault_namespace', action='store',
                        help='HashiCorp Vault Namespace (optional; leave blank for Community Edition)')
    parser.add_argument('--vault-mount-path', '-vmp', dest='vault_mount_path', action='store',
                        help='HashiCorp Vault KV Mount Path (optional; defaults to "secret")')

    def get_parser(self):
        return PAMUniversalSyncConfigEditCommand.parser

    def execute(self, params, **kwargs):
        from ..keeper_dag import DAG
        from ..keeper_dag.connection.commander import Connection

        network_name = kwargs.get('network')
        if not network_name:
            raise CommandError('', f'{bcolors.FAIL}Network is required{bcolors.ENDC}')

        network = vault.KeeperRecord.load(params, network_name)
        if not network:
            raise CommandError('', f'{bcolors.FAIL}Network "{network_name}" not found{bcolors.ENDC}')

        # Load existing config from DAG
        # history_level=1 means only load latest/active edges, not full history
        try:
            conn = Connection(params=params)
            dag = DAG(conn=conn, record=network, graph_id=0, logger=logging, history_level=1,
                      path_aware=True)
            dag.load(sync_point=0)
            root = dag.get_root

            # Look for universal_sync loop edge
            universal_sync_edge = None
            for edge in root.edges:
                if edge.path == 'universal_sync' and edge.head_uid == root.uid:
                    universal_sync_edge = edge
                    break

            existing_config = universal_sync_edge.content_as_dict if universal_sync_edge else {}
        except Exception:
            existing_config = {}

        rq = pam_pb2.PAMUniversalSyncConfig()
        rq.networkUid = url_safe_str_to_bytes(network.record_uid)

        # Use existing values if new values not provided
        enabled = kwargs.get('enabled')
        if enabled is not None:
            rq.enabled = enabled.lower() == 'true'
        elif 'enabled' in existing_config:
            rq.enabled = existing_config['enabled']

        dry_run = kwargs.get('dry_run')
        if dry_run is not None:
            rq.dryRunEnabled = dry_run.lower() == 'true'
        elif 'dryRunEnabled' in existing_config:
            rq.dryRunEnabled = existing_config['dryRunEnabled']

        # Handle folders - if provided, replace all; if not, keep existing
        folders = kwargs.get('folder')
        if folders:
            for folder in folders:
                folder_uid = folder
                # Try to resolve folder by name if not a UID
                if len(folder_uid) != 22:
                    matching_folders = [f for f in params.folder_cache if params.folder_cache[f].name == folder]
                    if matching_folders:
                        folder_uid = matching_folders[0]

                folder_obj = pam_pb2.PAMUniversalSyncFolder()
                folder_obj.uid = url_safe_str_to_bytes(folder_uid)
                rq.folders.append(folder_obj)
        else:
            # Keep existing folders by loading them from DAG
            try:
                for vertex in root.has_vertices():
                    for edge in vertex.edges:
                        if edge.path == 'universal_sync_folder' and edge.head_uid == root.uid:
                            folder_obj = pam_pb2.PAMUniversalSyncFolder()
                            folder_obj.uid = url_safe_str_to_bytes(vertex.uid)
                            rq.folders.append(folder_obj)
                            break
            except Exception:
                pass

        # The router rebuilds the whole config object from the request, so any field
        # not re-sent is dropped. Preserve existing encrypted values when not provided.
        sync_identity = kwargs.get('sync_identity')
        if sync_identity:
            sync_identity_bytes = string_to_bytes(sync_identity)
            encrypted_sync_identity = crypto.encrypt_aes_v2(sync_identity_bytes, network.record_key)
            rq.syncIdentity = encrypted_sync_identity
        elif existing_config.get('syncIdentity'):
            rq.syncIdentity = utils.base64_url_decode(existing_config['syncIdentity'])

        vault_name = kwargs.get('vault_name')
        if vault_name:
            vault_name_bytes = string_to_bytes(vault_name)
            encrypted_vault_name = crypto.encrypt_aes_v2(vault_name_bytes, network.record_key)
            rq.vaultName = encrypted_vault_name
        elif existing_config.get('vaultName'):
            rq.vaultName = utils.base64_url_decode(existing_config['vaultName'])

        object_storage_bucket = kwargs.get('object_storage_bucket')
        if object_storage_bucket:
            object_storage_bucket_bytes = string_to_bytes(object_storage_bucket)
            encrypted_object_storage_bucket = crypto.encrypt_aes_v2(object_storage_bucket_bytes, network.record_key)
            rq.objectStorageBucket = encrypted_object_storage_bucket
        elif existing_config.get('objectStorageBucket'):
            rq.objectStorageBucket = utils.base64_url_decode(existing_config['objectStorageBucket'])

        # GitHub-specific fields live under the nested 'github' object, both in the
        # request message (rq.github) and in the existing DAG edge content.
        existing_github = existing_config.get('github') or {}

        scope = kwargs.get('scope')
        if scope is not None:
            rq.github.scope = pam_pb2.ORGANIZATION if scope == 'organization' else pam_pb2.REPOSITORY
        elif 'scope' in existing_github:
            rq.github.scope = existing_github['scope']

        owner = kwargs.get('owner')
        if owner:
            owner_bytes = string_to_bytes(owner)
            encrypted_owner = crypto.encrypt_aes_v2(owner_bytes, network.record_key)
            rq.github.owner = encrypted_owner
        elif existing_github.get('owner'):
            rq.github.owner = utils.base64_url_decode(existing_github['owner'])

        org_visibility = kwargs.get('org_visibility')
        if org_visibility is not None:
            org_visibility_map = {'all': pam_pb2.ALL, 'private': pam_pb2.PRIVATE, 'selected': pam_pb2.SELECTED}
            rq.github.organizationVisibility = org_visibility_map[org_visibility]
        elif 'organizationVisibility' in existing_github:
            rq.github.organizationVisibility = existing_github['organizationVisibility']

        # Handle repos - if provided, replace all; if not, keep existing (re-encrypted values carried forward as-is)
        repos = kwargs.get('repo')
        if repos:
            for repo_name in repos:
                repo_bytes = string_to_bytes(repo_name)
                repo_obj = pam_pb2.GitHubRepository()
                repo_obj.name = crypto.encrypt_aes_v2(repo_bytes, network.record_key)
                rq.github.repos.append(repo_obj)
        else:
            for existing_repo in existing_github.get('repos', []):
                repo_obj = pam_pb2.GitHubRepository()
                repo_obj.name = utils.base64_url_decode(existing_repo)
                rq.github.repos.append(repo_obj)

        # HashiCorp-specific fields live under the nested 'hashicorp' object
        existing_hashicorp = existing_config.get('hashicorp') or {}

        vault_base_url = kwargs.get('vault_base_url')
        if vault_base_url:
            vault_base_url_bytes = string_to_bytes(vault_base_url)
            encrypted_vault_base_url = crypto.encrypt_aes_v2(vault_base_url_bytes, network.record_key)
            rq.hashicorp.vaultBaseUrl = encrypted_vault_base_url
        elif existing_hashicorp.get('vaultBaseUrl'):
            rq.hashicorp.vaultBaseUrl = utils.base64_url_decode(existing_hashicorp['vaultBaseUrl'])

        vault_token = kwargs.get('vault_token')
        if vault_token:
            vault_token_bytes = string_to_bytes(vault_token)
            encrypted_vault_token = crypto.encrypt_aes_v2(vault_token_bytes, network.record_key)
            rq.hashicorp.vaultToken = encrypted_vault_token
        elif existing_hashicorp.get('vaultToken'):
            rq.hashicorp.vaultToken = utils.base64_url_decode(existing_hashicorp['vaultToken'])

        vault_namespace = kwargs.get('vault_namespace')
        if vault_namespace:
            vault_namespace_bytes = string_to_bytes(vault_namespace)
            encrypted_vault_namespace = crypto.encrypt_aes_v2(vault_namespace_bytes, network.record_key)
            rq.hashicorp.vaultNamespace = encrypted_vault_namespace
        elif existing_hashicorp.get('vaultNamespace'):
            rq.hashicorp.vaultNamespace = utils.base64_url_decode(existing_hashicorp['vaultNamespace'])

        vault_mount_path = kwargs.get('vault_mount_path')
        if vault_mount_path:
            vault_mount_path_bytes = string_to_bytes(vault_mount_path)
            encrypted_vault_mount_path = crypto.encrypt_aes_v2(vault_mount_path_bytes, network.record_key)
            rq.hashicorp.vaultMountPath = encrypted_vault_mount_path
        elif existing_hashicorp.get('vaultMountPath'):
            rq.hashicorp.vaultMountPath = utils.base64_url_decode(existing_hashicorp['vaultMountPath'])

        encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(params)

        try:
            router_helper.router_configure_universal_sync(params, rq, transmission_key,
                                                         encrypted_transmission_key,
                                                         encrypted_session_token)
            print(f'{bcolors.OKGREEN}Universal sync configuration updated for network: {network.title}{bcolors.ENDC}')
        except Exception as e:
            raise CommandError('', f'{bcolors.FAIL}Error updating universal sync configuration: {e}{bcolors.ENDC}')


class PAMUniversalSyncConfigRemoveCommand(Command):
    parser = argparse.ArgumentParser(
        prog='pam universal-sync-config remove',
        description='Remove a Universal Secrets Sync (USS) configuration.')
    parser.add_argument('--network', '-n', required=True, dest='network', action='store',
                        help='Network UID or name to remove universal sync configuration')

    def get_parser(self):
        return PAMUniversalSyncConfigRemoveCommand.parser

    def execute(self, params, **kwargs):
        network_name = kwargs.get('network')
        if not network_name:
            raise CommandError('', f'{bcolors.FAIL}Network is required{bcolors.ENDC}')

        network = vault.KeeperRecord.load(params, network_name)
        if not network:
            raise CommandError('', f'{bcolors.FAIL}Network "{network_name}" not found{bcolors.ENDC}')

        # Create empty request to remove config
        rq = pam_pb2.PAMUniversalSyncConfig()
        rq.networkUid = url_safe_str_to_bytes(network.record_uid)
        # All other fields are left empty, which signals removal

        encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(params)

        try:
            router_helper.router_configure_universal_sync(params, rq, transmission_key,
                                                         encrypted_transmission_key,
                                                         encrypted_session_token)
            print(f'{bcolors.OKGREEN}Universal sync configuration removed for network: {network.title}{bcolors.ENDC}')
        except Exception as e:
            raise CommandError('', f'{bcolors.FAIL}Error removing universal sync configuration: {e}{bcolors.ENDC}')


class PAMUniversalSyncRunCommand(Command):
    parser = argparse.ArgumentParser(
        prog='pam universal-sync-run',
        description='Execute a Universal Secrets Sync (USS) job to push secrets to external stores.')
    parser.add_argument('--network', '-n', required=True, dest='network', action='store',
                        help='Network UID or name to run universal sync')

    def get_parser(self):
        return PAMUniversalSyncRunCommand.parser

    def execute(self, params, **kwargs):
        from keeper_secrets_manager_core.utils import url_safe_str_to_bytes
        from .pam.config_helper import configuration_controller_get
        from .pam.router_helper import router_get_connected_gateways

        network_name = kwargs.get('network')
        if not network_name:
            raise CommandError('', f'{bcolors.FAIL}Network is required{bcolors.ENDC}')

        network = vault.KeeperRecord.load(params, network_name)
        if not network:
            raise CommandError('', f'{bcolors.FAIL}Network "{network_name}" not found{bcolors.ENDC}')

        # Get the controller/gateway UID associated with this network configuration
        controller = configuration_controller_get(params, url_safe_str_to_bytes(network.record_uid))
        if not controller.controllerUid:
            raise CommandError('', f'{bcolors.FAIL}Gateway UID not found for network configuration '
                                   f'{network.record_uid}.{bcolors.ENDC}')

        # Find connected controllers
        enterprise_controllers_connected = router_get_connected_gateways(params)

        controller_from_config_bytes = controller.controllerUid
        gateway_uid = utils.base64_url_encode(controller.controllerUid)
        if enterprise_controllers_connected:
            router_controllers = {controller.controllerUid: controller for controller in
                                  list(enterprise_controllers_connected.controllers)}
            connected_controller = router_controllers.get(controller_from_config_bytes)

            if not connected_controller:
                print(f'{bcolors.WARNING}The Gateway "{gateway_uid}" is down.{bcolors.ENDC}')
                return
        else:
            print(f'{bcolors.WARNING}There are no connected gateways.{bcolors.ENDC}')
            return

        if not self._is_dry_run_enabled(params, network):
            self._run_real_sync(params, gateway_uid, network.record_uid)
            return

        data = self._run_dry_run(params, gateway_uid, network.record_uid)
        if data is None:
            return

        self._print_dry_run_results(data)

        if getattr(params, 'service_mode', False):
            # No interactive user to confirm; report the dry run results only.
            return

        try:
            answer = input('Sync now? (default: yes) ').strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if answer in ('', 'y', 'yes'):
            self._run_real_sync(params, gateway_uid, network.record_uid)

    @staticmethod
    def _find_dry_run_result(value, depth=0):
        """Locate the dict holding new_secrets/updated_secrets/unchanged_secrets anywhere in the response."""
        import ast
        keys = ('new_secrets', 'updated_secrets', 'unchanged_secrets')
        if isinstance(value, (str, bytes)) and depth < 6:
            for loader in (json.loads, ast.literal_eval):
                try:
                    value = loader(value)
                    break
                except (ValueError, SyntaxError):
                    continue
        if isinstance(value, dict):
            if any(k in value for k in keys):
                return value
            children = value.values()
        elif isinstance(value, list):
            children = value
        else:
            return None
        if depth >= 6:
            return None
        for child in children:
            found = PAMUniversalSyncRunCommand._find_dry_run_result(child, depth + 1)
            if found is not None:
                return found
        return None

    @staticmethod
    def _is_dry_run_enabled(params, network):
        from ..keeper_dag import DAG
        from ..keeper_dag.connection.commander import Connection

        try:
            conn = Connection(params=params)
            dag = DAG(conn=conn, record=network, graph_id=0, logger=logging, history_level=1,
                      path_aware=True)
            dag.load(sync_point=0)
            root = dag.get_root
            for edge in root.edges:
                if edge.path == 'universal_sync' and edge.head_uid == root.uid:
                    return bool((edge.content_as_dict or {}).get('dryRunEnabled', False))
        except Exception as e:
            logging.debug(f'Failed to read dry run setting for {network.record_uid}: {e}')
        return False

    @staticmethod
    def _run_dry_run(params, gateway_uid, network_uid):
        """Run a dry run and return the sync result dict, or None (after reporting why) if there isn't one.

        The gateway queues the job and replies over HTTP with only an ack; the result arrives later as a
        frame on the router WebSocket, so wait for it there (as the Vault web UI does).
        """
        from ..display import Spinner
        from .pam.router_helper import dispatch_streamed_gateway_action, make_uss_frame_parser

        timeout = 300
        conversation_id = GatewayAction.generate_conversation_id()
        action = GatewayActionUniversalSyncRun(
            inputs=GatewayActionUniversalSyncRunInputs(network_uid=network_uid, dry_run=True),
            conversation_id=conversation_id, gateway_destination=gateway_uid, is_scheduled=False)

        spinner = Spinner('Running dry run...')
        spinner.start()
        try:
            frame = dispatch_streamed_gateway_action(
                params, action, pam_pb2.CMT_USS, frame_parser=make_uss_frame_parser(conversation_id),
                destination_gateway_uid_str=gateway_uid, timeout=timeout)
        except Exception as e:
            raise CommandError('', f'{bcolors.FAIL}Error running universal sync dry run: {e}{bcolors.ENDC}')
        finally:
            spinner.stop()

        if frame is None:
            print(f'{bcolors.FAIL}Timed out after {timeout}s waiting for the dry run result. No changes were made '
                  f'by Commander; use "pam action job-info {conversation_id} --gateway={gateway_uid}" to check the job.'
                  f'{bcolors.ENDC}')
            return None
        if frame.get('error') or frame.get('success') is False:
            print(f'{bcolors.FAIL}Dry run failed: {frame.get("error") or json.dumps(frame, default=str)}'
                  f'{bcolors.ENDC}')
            return None

        if str(frame.get('status', '')).lower() == 'disabled':
            print(f'{bcolors.WARNING}{frame.get("message") or "Universal Secrets Sync is disabled."}{bcolors.ENDC}')
            return None

        data = PAMUniversalSyncRunCommand._find_dry_run_result(frame)
        if data is None:
            logging.debug('Unrecognized dry run response: %r', frame)
            print(f'{bcolors.FAIL}Dry run response did not contain results. Gateway response:{bcolors.ENDC}')
            print(json.dumps(frame, indent=4, default=str))
        return data

    @staticmethod
    def _send_sync(params, gateway_uid, network_uid):
        action_inputs = GatewayActionUniversalSyncRunInputs(network_uid=network_uid)

        encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(params)

        conversation_id = GatewayAction.generate_conversation_id()

        try:
            router_response = router_send_action_to_gateway(
                params=params,
                gateway_action=GatewayActionUniversalSyncRun(inputs=action_inputs, conversation_id=conversation_id,
                                                              gateway_destination=gateway_uid),
                message_type=pam_pb2.CMT_USS,
                is_streaming=False,
                transmission_key=transmission_key,
                encrypted_transmission_key=encrypted_transmission_key,
                encrypted_session_token=encrypted_session_token
            )
        except Exception as e:
            raise CommandError('', f'{bcolors.FAIL}Error running universal sync: {e}{bcolors.ENDC}')
        return router_response, conversation_id

    @staticmethod
    def _run_real_sync(params, gateway_uid, network_uid):
        from .pam.router_helper import print_router_response

        router_response, conversation_id = PAMUniversalSyncRunCommand._send_sync(
            params, gateway_uid, network_uid)

        if router_response is None:
            print(f'{bcolors.FAIL}The router returned a failure.{bcolors.ENDC}')
            return

        print_router_response(router_response, 'job_info', conversation_id, gateway_uid=gateway_uid)
        print(f"\nAfter action is finished, use: '{bcolors.OKGREEN}pam usc list -n {network_uid}{bcolors.ENDC}, to view sync results'")

    @staticmethod
    def _print_dry_run_results(data):
        def names(key):
            return ', '.join(str(e.get('secret_name')) for e in data.get(key) or [] if isinstance(e, dict)) or 'none'

        print('Dry Run Results:')
        print(f'NEW: {names("new_secrets")}')
        print(f'UPDATE: {names("updated_secrets")}')
        if 'unchanged_secrets' in data:
            print(f'UNCHANGED: {names("unchanged_secrets")}')
        else:
            # Gateways older than KDNRM 1.4.42 do not report unchanged secrets
            print('UNCHANGED: not reported (requires Gateway KDNRM 1.4.42 or later)')

        skipped_records = get_skipped_records(data)
        if skipped_records:
            print(f'{bcolors.WARNING}SKIPPED: {len(skipped_records)}{bcolors.ENDC}')
            for skipped in skipped_records:
                print(f'{bcolors.WARNING}  {format_skipped_record(skipped)}{bcolors.ENDC}')

        failures = [r for region in (data.get('results_by_region') or {}).values()
                    for r in region.get('results') or [] if not r.get('success', True)]
        if data.get('total_error_count') or failures:
            print(f'{bcolors.WARNING}Errors: {data.get("total_error_count", len(failures))}{bcolors.ENDC}')
            for r in failures:
                print(f'{bcolors.WARNING}  {r.get("aws_secret_name") or r.get("record_title")}: '
                      f'{r.get("error")}{bcolors.ENDC}')
