from __future__ import annotations
import argparse
import contextlib
import io
import re
from ..pam.pam_dto import GatewayAction
from ..discover import PAMGatewayActionDiscoverCommandBase, GatewayContext, MultiConfigurationException, multi_conf_msg
from ...display import bcolors
from . import get_plugins_map, make_script_signature, safe_temp_file, SaasCatalog, get_field_input
from ... import utils, vault, attachment
from ...api import sync_down
from tempfile import TemporaryDirectory
import json
import requests
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ...params import KeeperParams
    from ...vault import TypedRecord


class GatewayActionSaasConfigCommandInputs:

    def __init__(self,
                 configuration_uid: str,
                 plugin_code: str,
                 gateway_context: GatewayContext,
                 languages: list[str] | None = None,
                 ):

        if languages is None:
            languages = ["en_US"]

        self.configurationUid = configuration_uid
        self.pluginCodeEnv = gateway_context.encrypt_str(plugin_code)
        self.languages = languages

    def toJSON(self):
        return json.dumps(self, default=lambda o: o.__dict__, sort_keys=True, indent=4)


class GatewayActionSaasListCommand(GatewayAction):

    def __init__(self, inputs: GatewayActionSaasConfigCommandInputs, conversation_id=None):
        super().__init__('saas-list', inputs=inputs, conversation_id=conversation_id, is_scheduled=True)

    def toJSON(self):
        return json.dumps(self, default=lambda o: o.__dict__, sort_keys=True, indent=4)


class PAMActionSaasConfigCommand(PAMGatewayActionDiscoverCommandBase):

    parser = argparse.ArgumentParser(
        prog='pam action saas config',
        description='Create or configure a SaaS rotation plugin record for PAM.')

    parser.add_argument('--gateway', '-g', required=True, dest='gateway', action='store',
                        help='Gateway name of UID.')
    parser.add_argument('--configuration-uid', '-c', required=False, dest='configuration_uid',
                        action='store', help='PAM configuration UID, if gateway has multiple.')

    parser.add_argument('--list', '-l', required=False, dest='do_list', action='store_true',
                        help='List available SaaS rotations.')

    # parser.add_argument('--search', '-s', required=False, dest='search', action='store',
    #                    help='Search for plugin.')

    parser.add_argument('--plugin', '-p', required=False, dest='plugin', action='store',
                        help='Plugin name')

    parser.add_argument('--info', required=False, dest='do_info', action='store_true',
                        help='Get information about a plugin or plugins being used.')
    parser.add_argument('--create', required=False, dest='do_create', action='store_true',
                        help='Create a SaaS Plugin config record.')
    parser.add_argument('--update-config-uid', '-u', required=False, dest='do_update', action='store',
                        help='Update an existing SaaS configuration.')

    parser.add_argument('--shared-folder-uid', '-s', required=False, dest='shared_folder_uid',
                        action='store',
                        help='Shared folder or Nested Share Folder UID/name to store SaaS configuration.')

    parser.add_argument('--format', '-f', required=False, dest='format', action='store',
                        choices=['text', 'json'], default='text',
                        help='Output format: text (default) or json.')

    def get_parser(self):
        return PAMActionSaasConfigCommand.parser

    @staticmethod
    def _print_json_error(message: str, fallback: str) -> None:
        """Print a JSON error response without terminal color codes."""
        clean_message = re.sub(
            r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])',
            '',
            message or '',
        ).strip()
        print(json.dumps({"error": clean_message or fallback}))

    @staticmethod
    def _list_to_json(plugins: dict[str, SaasCatalog]) -> str:
        """Convert plugins list to JSON format."""
        result = []
        sorted_catalog = {}  # type: dict[str, SaasCatalog]
        if plugins:
            sorted_catalog = dict(sorted(plugins.items(), key=lambda i: i[1].name))

        for _, plugin in sorted_catalog.items():
            plugin_dict = {
                "name": plugin.name,
                "type": plugin.type,
                "summary": plugin.summary or "",
                "author": plugin.author or "",
                "email": plugin.email or "",
                "readme": plugin.readme or "",
                "installed": plugin.installed,
                "using": len(plugin.used_by) > 0,
                "used_by_count": len(plugin.used_by),
            }
            result.append(plugin_dict)

        return json.dumps(result, indent=2)

    @staticmethod
    def _show_list(plugins: dict[str, SaasCatalog]):

        sorted_catalog = {}  # type: dict[str, SaasCatalog]
        if plugins:
            sorted_catalog = dict(sorted(plugins.items(), key=lambda i: i[1].name))

        sort_results = {
            "custom": {"title": "Custom", "using": [], "not_using": [], "color": bcolors.WARNING},
            "catalog": {"title": "Catalog", "using": [], "not_using": [], "color": bcolors.OKGREEN},
            "builtin": {"title": "Builtin", "using": [], "not_using": [], "color": bcolors.OKBLUE},
        }

        print("")
        print(f"{bcolors.HEADER}Available SaaS Plugins{bcolors.ENDC}")
        for _, plugin in sorted_catalog.items():
            plugin_type = plugin.type
            status = "using" if len(plugin.used_by) is True else "not_using"
            sort_results[plugin_type][status].append(plugin)

        for plugin_type in ["custom", "catalog", "builtin"]:
            for status in ["not_using", "using"]:
                color = sort_results[plugin_type]["color"]
                title = sort_results[plugin_type]["title"]
                for plugin in sort_results[plugin_type][status]:
                    summary = plugin.summary or "No description available"
                    name = plugin.name
                    desc = f" ({color}{title}"
                    if status == "using":
                        desc += f"{bcolors.BOLD}, Using{color}"
                    desc += f"{bcolors.ENDC})"
                    row = f" * {name}{desc} - {summary}"
                    print(row)

    @staticmethod
    def _plugin_info_to_json(plugin: SaasCatalog) -> str:
        """Convert plugin info to JSON format."""
        required_fields = []
        optional_fields = []

        for field in plugin.fields:
            field_dict = {
                "label": field.label,
                "description": field.desc,
                # Match get --format json behavior: display type as "secret" for sensitive fields
                "type": "secret" if field.is_secret else (field.type or "text"),
                "required": field.required,
            }
            if field.default_value is not None:
                field_dict["default_value"] = field.default_value
            if field.enum_values:
                field_dict["enum_values"] = [
                    {"value": ev.value, "description": ev.desc or ""}
                    for ev in field.enum_values
                ]

            if field.required:
                required_fields.append(field_dict)
            else:
                optional_fields.append(field_dict)

        result = {
            "name": plugin.name,
            "type": plugin.type,
            "author": plugin.author or "",
            "email": plugin.email or "",
            "summary": plugin.summary or "",
            "readme": plugin.readme or "",
            "installed": plugin.installed,
            "allows_remote_management": plugin.allows_remote_management or False,
            "required_fields": required_fields,
            "optional_fields": optional_fields,
        }

        return json.dumps(result, indent=2)

    @staticmethod
    def _show_plugin_info(plugin: SaasCatalog):
        print("")
        print(f"{bcolors.HEADER}{plugin.name}{bcolors.ENDC}")
        print(f"{bcolors.BOLD}  Type{bcolors.ENDC}: {plugin.type}")
        if plugin.author and plugin.email:
            print(f"{bcolors.BOLD}  Author{bcolors.ENDC}: {plugin.author} ({plugin.email})")
        elif plugin.author:
            print(f"{bcolors.BOLD}  Author{bcolors.ENDC}: {plugin.author}")
        print(f"{bcolors.BOLD}  Summary{bcolors.ENDC}: {plugin.summary or 'No description available'}")
        if plugin.readme:
            print(f"{bcolors.BOLD}  Documents{bcolors.ENDC}: {plugin.readme}")
        print("")
        print(f"  {bcolors.HEADER}Fields{bcolors.ENDC}")
        req_field = []
        opt_field = []
        for field in plugin.fields:
            if field.required:
                req_field.append(f"   * {bcolors.FAIL}Required{bcolors.ENDC}: {field.label} - "
                                 f"{field.desc}")
            else:
                opt_field.append(f"   * Optional: {field.label} - {field.desc}")
        for item in req_field:
            print(item)
        for item in opt_field:
            print(item)
        print("")

    @staticmethod
    def _resolve_target_folder(params: KeeperParams,
                               gateway_context: GatewayContext,
                               shared_folder_uid: str | None) -> str | None:
        from ..pam.vault_target import resolve_pam_folder_uid, pam_folder_exists

        shared_folders = gateway_context.get_shared_folders(params)
        allowed_uids = {x.get('uid') for x in shared_folders if x.get('uid')}

        if shared_folder_uid is None:
            if len(shared_folders) == 1:
                return shared_folders[0].get('uid')
            print("")
            print(f"{bcolors.FAIL}Multiple shared folders found. "
                  f"Please use '-s' to select a shared folder.{bcolors.ENDC}")
            if shared_folders:
                print("Available folders:")
                for sf in shared_folders:
                    print(f"  * {sf.get('name') or sf.get('uid')} ({sf.get('uid')})")
            return None

        resolved = resolve_pam_folder_uid(params, shared_folder_uid, allow_legacy_user=True)
        if not resolved and pam_folder_exists(params, shared_folder_uid):
            resolved = shared_folder_uid
        if not resolved:
            print("")
            print(f"{bcolors.FAIL}Folder not found: {shared_folder_uid}{bcolors.ENDC}")
            return None

        if resolved not in allowed_uids:
            print("")
            print(f"{bcolors.FAIL}The shared folder is not part of the gateway application.{bcolors.ENDC}")
            return None
        return resolved

    @staticmethod
    def _create_config(params: KeeperParams,
                       plugin: SaasCatalog,
                       gateway_context: GatewayContext,
                       shared_folder_uid: str,
                       plugin_code_bytes: bytes | None = None):
        from ..pam.vault_target import (
            create_record_in_folder, update_pam_record, is_nested_share_folder,
            reload_pam_record_if_nsf_updated,
        )
        from ..pam_import.nsf_helpers import sync_down_preserving_nsf_keys

        custom_fields = [
            vault.TypedField.new_field(
                field_type="text",
                field_label="SaaS Type",
                field_value=[plugin.name]
            ),
            vault.TypedField.new_field(
                field_type="text",
                field_label="Active",
                field_value=["TRUE"]
            )
        ]

        for is_required in [True, False]:
            for item in plugin.fields:
                if item.required is is_required:
                    print("")
                    value = get_field_input(params=params, field=item, gateway_context=gateway_context)
                    if value is not None:
                        field_type = item.type
                        if field_type in ["int", "number", "bool", "enum"]:
                            field_type = "text"

                        field_args = {
                            "field_type": field_type,
                            "field_label": item.label,
                            "field_value": value
                        }
                        record_field = vault.TypedField.new_field(**field_args)
                        # if item.is_secret:
                        #    record_field.privacyScreen = True

                        record_field.required = True
                        custom_fields.append(record_field)

        print("")
        while True:
            title = input("Title for the SaaS configuration record> ")
            if title != "":
                break
            print(f"{bcolors.FAIL}Require a record title.")

        record = vault.TypedRecord()
        record.type_name = "saasConfiguration"
        record.record_uid = utils.generate_uid()
        record.record_key = utils.generate_aes_key()
        record.title = title

        for item in custom_fields:
            record.custom.append(item)

        create_record_in_folder(
            params, record, folder_uid=shared_folder_uid, command='pam action saas config',
        )

        # If this is not a built-in or custom script, we need to attach it to the config record.
        if plugin_code_bytes is not None and plugin.file_name:

            # Verify the signature before writing anything to disk. (The signature is an
            # integrity check, not an authentication boundary; see make_script_signature.)
            if plugin.file_sig:
                script_signature = make_script_signature(plugin_code_bytes)
                if script_signature != plugin.file_sig:
                    raise ValueError("The plugin signature in catalog does not match what was downloaded.")

            with TemporaryDirectory() as temp_dir:
                if is_nested_share_folder(params, shared_folder_uid):
                    sync_down_preserving_nsf_keys(params)
                else:
                    sync_down(params)

                existing_record = vault.TypedRecord.load(params, record.record_uid)  # type: TypedRecord
                if existing_record is None:
                    print(f"{bcolors.FAIL}Could not load the config record {record.record_uid} to attach script.")
                    return

                # Confine the script to the temporary directory; plugin.file_name may come
                # from an untrusted Gateway.
                temp_file = safe_temp_file(temp_dir, plugin.file_name)
                with open(temp_file, "wb") as fh:
                    fh.write(plugin_code_bytes)
                    fh.close()
                task = attachment.FileUploadTask(temp_file)
                task.title = f"{plugin.name} Script"
                task.mime_type = "text/x-python"

                attachment.upload_attachments(params, existing_record, [task])

                # upload_attachments updates fileRef on existing_record via facade
                was_nsf = update_pam_record(params, existing_record, command='pam action saas config')
                existing_record = reload_pam_record_if_nsf_updated(params,
                                                                   existing_record,
                                                                   existing_record.record_uid,
                                                                   was_nsf)

        print("")
        print(f"{bcolors.OKGREEN}Created SaaS configuration record with UID of {record.record_uid}{bcolors.ENDC}")
        print("")
        print("Assign this configuration to a user using the following command.")
        print(f"  {bcolors.OKGREEN}pam action saas set -sc {record.record_uid} -u <PAM User Record UID>{bcolors.ENDC}")
        print(f"  See {bcolors.OKGREEN}pam action saas set --help{bcolors.ENDC} for more information.")

        # We create a SaaS config record, need to reload in order to use `set` command.
        params.sync_data = True

    def execute(self, params: KeeperParams, **kwargs):

        do_list = kwargs.get("do_list", False)  # type: bool
        do_info = kwargs.get("do_info", False)  # type: bool
        do_create = kwargs.get("do_create", False)  # type: bool
        do_update = kwargs.get("do_update", False)  # type: bool
        shared_folder_uid = kwargs.get("shared_folder_uid")  # type: str
        format_option = kwargs.get("format", "text")  # type: str

        use_plugin = kwargs.get("plugin")  # type: str | None
        gateway = kwargs.get("gateway")  # type: str
        configuration_uid = kwargs.get('configuration_uid')  # type: str | None

        json_output = format_option == "json" and (do_list or (do_info and use_plugin is not None))
        gateway_output = io.StringIO()
        try:
            if json_output:
                with contextlib.redirect_stdout(gateway_output):
                    gateway_context = GatewayContext.from_gateway(
                        params=params,
                        gateway=gateway,
                        configuration_uid=configuration_uid,
                    )
            else:
                gateway_context = GatewayContext.from_gateway(
                    params=params,
                    gateway=gateway,
                    configuration_uid=configuration_uid,
                )
            if gateway_context is None:
                if json_output:
                    self._print_json_error(
                        gateway_output.getvalue(),
                        f"Could not find the gateway configuration for {gateway}.",
                    )
                else:
                    print(f"{bcolors.FAIL}Could not find the gateway configuration for {gateway}.{bcolors.ENDC}")
                return
        except MultiConfigurationException as err:
            if json_output:
                with contextlib.redirect_stdout(gateway_output):
                    multi_conf_msg(gateway, err)
                self._print_json_error(
                    gateway_output.getvalue() or str(err),
                    f"Multiple configurations found for gateway {gateway}.",
                )
            else:
                multi_conf_msg(gateway, err)
            return

        if json_output:
            plugin_output = io.StringIO()
            try:
                with contextlib.redirect_stdout(plugin_output):
                    plugins = get_plugins_map(
                        params=params,
                        gateway_context=gateway_context,
                    )
            except Exception as err:
                self._print_json_error(str(err), "Could not retrieve SaaS plugins.")
                return
            if plugins is None:
                self._print_json_error(
                    plugin_output.getvalue(),
                    "Could not retrieve SaaS plugins.",
                )
                return
        else:
            plugins = get_plugins_map(
                params=params,
                gateway_context=gateway_context,
            )

        if do_list:
            if format_option == "json":
                print(self._list_to_json(plugins))
            else:
                self._show_list(plugins)
        elif use_plugin is not None:

            if use_plugin not in plugins:
                if format_option == "json":
                    print(json.dumps({"error": f"Cannot find '{use_plugin}' in the catalog."}))
                else:
                    print("")
                    print(f"{bcolors.FAIL}Cannot find '{use_plugin}' in the catalog.{bcolors.ENDC}")
                return

            plugin = plugins[use_plugin]

            if do_info:
                if format_option == "json":
                    print(self._plugin_info_to_json(plugin=plugin))
                else:
                    self._show_plugin_info(plugin=plugin)

            elif do_create:

                shared_folder_uid = self._resolve_target_folder(
                    params, gateway_context, shared_folder_uid,
                )
                if not shared_folder_uid:
                    return

                # For catalog plugins, we need to download the Python file from GitHub.
                plugin_code_bytes = None
                if plugin.type == "catalog" and plugin.file:
                    res = requests.get(plugin.file, verify=utils.resolve_external_ssl_verify())
                    if not res.ok:
                        print("")
                        print(f"{bcolors.FAIL}Could download the script from GitHub.{bcolors.ENDC}")
                        return
                    plugin_code_bytes = res.content

                try:
                    self._create_config(
                        params=params,
                        plugin=plugin,
                        gateway_context=gateway_context,
                        shared_folder_uid=shared_folder_uid,
                        plugin_code_bytes=plugin_code_bytes)
                except Exception as err:
                    print(f"{bcolors.FAIL}{err}{bcolors.ENDC}")

            elif do_update:
                pass
            else:
                PAMActionSaasConfigCommand.parser.print_help()
        else:
            if do_update:
                pass
            else:
                PAMActionSaasConfigCommand.parser.print_help()
