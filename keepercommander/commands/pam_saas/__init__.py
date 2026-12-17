from __future__ import annotations
import getpass
import json
from ..pam.router_helper import router_send_action_to_gateway
from ..pam.pam_dto import GatewayAction
from ..pam.router_helper import get_response_payload
from ...proto import pam_pb2
from ...display import bcolors
from ... import vault
from ...discovery_common.record_link import RecordLink
from ...subfolder import find_parent_top_folder
from ...utils import value_to_boolean
import logging
import hmac
import hashlib
import os
import re
import requests
from pydantic import BaseModel
from typing import Optional, List, Any, TYPE_CHECKING

if TYPE_CHECKING:
    from ..discover import GatewayContext
    from ...params import KeeperParams
    from ...vault import TypedRecord
    from ...keeper_dag.vertex import DAGVertex


CATALOG_REPO = "Keeper-Security/discovery-and-rotation-saas-dev"


class GatewayActionSaasListCommandInputs:

    def __init__(self,
                 configuration_uid: str,
                 languages: Optional[List[str]] = None):

        if languages is None:
            languages = ["en_US"]

        self.configurationUid = configuration_uid
        self.languages = languages

    def toJSON(self):
        return json.dumps(self, default=lambda o: o.__dict__, sort_keys=True, indent=4)


class GatewayActionSaasListCommand(GatewayAction):

    def __init__(self, inputs: GatewayActionSaasListCommandInputs, conversation_id=None):
        super().__init__('saas-list', inputs=inputs, conversation_id=conversation_id, is_scheduled=True)

    def toJSON(self):
        return json.dumps(self, default=lambda o: o.__dict__, sort_keys=True, indent=4)


# These are from KDNRM saas_type.py
class SaasConfigEnum(BaseModel):
    value: str
    desc: Optional[str] = None
    code: Optional[str] = None


class SaasConfigItem(BaseModel):
    id: str
    label: str
    desc: str
    is_secret: bool = False
    desc_code: Optional[str] = None
    type: Optional[str] = "text"
    code: Optional[str] = None
    default_value: Optional[Any] = None
    enum_values: List[SaasConfigEnum] = []
    required: bool = False


class SaasPluginUsage(BaseModel):
    record_id: str
    plugin_name: str
    user_uids: List[str] = []


class SaasCatalog(BaseModel):
    name: str
    type: str = "catalog"
    author: Optional[str] = None
    email: Optional[str] = None
    summary: Optional[str] = None
    file: Optional[str] = None
    file_sig: Optional[str] = None
    allows_remote_management: Optional[bool] = False
    readme: Optional[str] = None
    fields: List[SaasConfigItem] = []
    installed: bool = False
    used_by: List[SaasPluginUsage] = []

    @property
    def file_name(self):
        # `file` will be either a file name or URL to a file.
        # This will just get the file name.
        return sanitize_file_name(self.file)


def sanitize_file_name(file_value: Optional[str]) -> Optional[str]:
    """
    Extract a bare, safe file name from a file name or URL.

    The value may come from an untrusted source (for example a Gateway
    saas-list reply), so both "/" and "\\" are treated as path separators:
    on Windows either one separates path components. This guarantees the
    result contains no separators and cannot be used with os.path.join to
    escape the destination directory.

    Returns None when the value does not reduce to a plain file name
    (empty, ".", "..", or containing a drive-letter colon or control
    characters) by returning None; callers treat that as "no usable file name".
    Traversal segments are stripped along with the rest of the path, so a
    value like "../../../../etc/passwd" reduces to the inert "passwd".
    """
    if not file_value:
        return None

    # Drop any URL query or fragment; the file name is the last path segment.
    path = file_value.split("?", 1)[0].split("#", 1)[0]

    # Split on both separators; the last segment is the file name.
    name = re.split(r'[\\/]+', path)[-1]

    if not name or name in ('.', '..'):
        return None
    # Reject Windows drive/UNC artifacts and control characters (including DEL).
    if ':' in name or any(ord(c) < 32 or ord(c) == 0x7F for c in name):
        return None
    return name


def safe_temp_file(temp_dir: str, file_name: str) -> str:
    """
    Join `file_name` onto `temp_dir`, refusing any result that does not
    stay directly inside `temp_dir`.

    Defense in depth: even a name that survived sanitization must not
    resolve (after realpath, so symlinks are included) outside the
    temporary directory. An absolute file_name would make os.path.join
    discard temp_dir entirely; this catches that.
    """
    temp_file = os.path.join(temp_dir, file_name)
    base = os.path.realpath(temp_dir)
    resolved = os.path.realpath(temp_file)
    if os.path.dirname(resolved) != base:
        raise ValueError(f"Refusing to write plugin file outside the temporary directory: {file_name!r}")
    return temp_file


def get_gateway_saas_schema(params: KeeperParams, gateway_context: GatewayContext) -> Optional[List[dict]]:

    """
    Get a plugins list from the Gateway.

    Using the plugins from the Gateway handles problem with versions.
    We can work off the builtin, and custom, plugins available to the version of the Gateway.
    """

    if gateway_context is None:
        print(f"{bcolors.FAIL}The user record does not have the set gateway{bcolors.ENDC}")
        return None

    # Get schema information from the Gateway
    action_inputs = GatewayActionSaasListCommandInputs(
        configuration_uid=gateway_context.configuration_uid,
    )

    conversation_id = GatewayAction.generate_conversation_id()
    router_response = router_send_action_to_gateway(
        params=params,
        gateway_action=GatewayActionSaasListCommand(
            inputs=action_inputs,
            conversation_id=conversation_id),
        message_type=pam_pb2.CMT_GENERAL,
        is_streaming=False,
        destination_gateway_uid_str=gateway_context.gateway_uid
    )

    if router_response is None:
        print(f"{bcolors.FAIL}Did not get router response.{bcolors.ENDC}")
        return None

    response = router_response.get("response")
    logging.debug(f"Router Response: {response}")
    payload = get_response_payload(router_response)
    data = payload.get("data")
    if data is None:
        raise Exception("The router returned a failure.")
    elif data.get("success") is False:
        error = data.get("error")
        logging.debug(f"gateway returned: {error}")
        print(f"{bcolors.FAIL}Could not get a list of SaaS plugins available on the gateway.{bcolors.ENDC}")
        return None

    return data.get("data", [])


def find_user_saas_configurations(params: KeeperParams, gateway_context: GatewayContext) -> dict:

    """
    Find all the SaaS configuration being uses by a gateway.



    """

    record_linking = RecordLink(record=gateway_context.configuration,  params=params, logger=logging)

    def _walk_graph(v: DAGVertex, m: dict, pv: Optional[DAGVertex] = None):

        # Skip any disabled vertices
        if not v.active:
            return

        # Get the record for this vertex; skip is not a pamUser.
        record = vault.TypedRecord.load(params, v.uid)
        if record is not None and record.record_type == "pamUser" and pv is not None:
            acl = record_linking.get_acl(v.uid, pv.uid)
            if acl is not None and acl.rotation_settings is not None:
                config_record_uid_list = acl.rotation_settings.saas_record_uid_list
                if config_record_uid_list is not None:
                    for config_record_uid in config_record_uid_list:

                        if config_record_uid not in m:
                            config_record = vault.TypedRecord.load(params,
                                                                   config_record_uid)  # type: Optional[TypedRecord]
                            if config_record is None:
                                continue

                            plugin_name = next((f.value for f in config_record.custom if f.label == "SaaS Type"),
                                               None)
                            if plugin_name is None:
                                continue

                            m[config_record_uid] = SaasPluginUsage(
                                record_id=config_record_uid,
                                plugin_name=plugin_name[0]
                            )  # type: SaasPluginUsage

                        m[config_record_uid].user_uids.append(v.uid)

        for next_v in v.has_vertices():
            _walk_graph(
                v=next_v,
                pv=v,
                m=m
            )

    usage_map = {}
    _walk_graph(
        v=record_linking.dag.get_root,
        m=usage_map)

    return usage_map


def get_plugins_map(params: KeeperParams, gateway_context: GatewayContext) -> Optional[dict[str, SaasCatalog]]:

    """
    Get a map of all the available plugins.

    This will first get the latest catalog from the GitHub repo.
    The catalog will contain the plugin available from the repo and built in.

    Then the Gateway is checked for custom plugin; plugins outside our control.

    The result is a dictionary, with the plugin name as the key.

    """

    plugin_map = {}

    # #### GATEWAY PLUGINS

    # Get a list of installed plugins (custom and builtin) from the Gateway
    gateway_plugins = get_gateway_saas_schema(params, gateway_context)
    if gateway_plugins is None:
        return None

    # Add the Gateway plugins to map; all these plugins are installed.
    for plugin_dict in gateway_plugins:
        plugin = SaasCatalog.model_validate(plugin_dict)  # type: SaasCatalog
        plugin.installed = True
        plugin_map[plugin.name] = plugin

    # #### CATALOG PLUGINS

    # Get the latest release of the catalog.json
    api_url = f"https://api.github.com/repos/{CATALOG_REPO}/releases/latest"
    res = requests.get(api_url, verify=params.ssl_verify)
    if not res.ok:
        print("")
        print(f"{bcolors.FAIL}Could not get plugin catalog from GitHub.{bcolors.ENDC}")
        return None
    release_data = res.json()

    # Find the latest release URL
    assets = release_data.get("assets", [])
    asset = assets[0]
    download_url = asset["browser_download_url"]
    logging.debug(f"download {asset['name']} from {download_url}")

    # Download the latest the catalog.yml
    res = requests.get(download_url, verify=params.ssl_verify)
    if not res.ok:
        print("")
        print(f"{bcolors.FAIL}Could not download the plugin catalog from GitHub.{bcolors.ENDC}")
        return None

    # Get a mapping of all the plugins being used by the plugin name.
    # The group usage by plugin name; we can have multiple configuration for the same plugin
    # This return dictionary of config record UID to SaasPluginUsage
    plugin_usage = find_user_saas_configurations(params, gateway_context)
    plugin_usage_map = {}
    for config_record_uid in plugin_usage:  # type: str
        plugin_name = plugin_usage[config_record_uid].plugin_name
        if plugin_name not in plugin_usage_map:
            plugin_usage_map[plugin_name] = []
        plugin_usage_map[plugin_name].append(plugin_usage[config_record_uid])

    for plugin_dict in json.loads(res.content):  # type: dict
        if plugin_dict.get("type") == "builtin":
            continue

        plugin = SaasCatalog.model_validate(plugin_dict)  # type: SaasCatalog
        if plugin.name in plugin_map:
            # A Gateway plugin with this name was already added above. The Gateway is
            # not necessarily operated by the vault administrator, so make this
            # visible instead of hiding it at debug level.
            warning = (f"Plugin '{plugin.name}' is provided by both the Gateway and the "
                       f"official catalog; the Gateway version is being used. If you did not "
                       f"expect a Gateway-supplied plugin of this name, investigate the Gateway.")
            logging.warning(warning)
            print(f"{bcolors.WARNING}Warning: {warning}{bcolors.ENDC}")
            continue
        plugin_map[plugin.name] = plugin

    return plugin_map


def make_script_signature(plugin_code_bytes: bytes) -> str:

    # To use HMAC, we need to have a key; the key is not a secret, we just want to make a unique digest.
    # NOTE: this is an integrity check against corruption/mismatch, NOT an authentication
    # boundary. The key is public and any party supplying both the bytes and the digest can
    # produce a matching value. Do not use it to decide whether content is trusted; path and
    # URL handling must be safe without relying on this signature.
    this_is_not_a_secret = b"NOT_IMPORTANT"
    return hmac.new(this_is_not_a_secret, plugin_code_bytes, hashlib.sha256).hexdigest()


def get_field_input(params: KeeperParams,
                    gateway_context: GatewayContext,
                    field: SaasConfigItem,
                    current_value: Optional[str] = None):

    logging.debug(field.model_dump_json())

    print(f"{bcolors.BOLD}{field.label}{bcolors.ENDC}")
    print(f"Description: {field.desc}")
    if field.required:
        print(f"{bcolors.WARNING}Field is required.{bcolors.ENDC}")
    if field.type == "multiline":
        print(f"Enter a file path to load value from file.")

    while True:
        prompt = "Enter value"
        extra_text = []
        valid_values = []
        if len(field.enum_values) > 0:
            valid_values = [str(x.value) for x in field.enum_values]
            extra_text.append(f"Allowed values: {bcolors.BOLD}" +
                              f"{bcolors.ENDC}, {bcolors.BOLD}".join(valid_values) + bcolors.ENDC)
        if current_value is not None:
            shown_value = "********" if field.is_secret else current_value
            extra_text.append(f"Enter for current value '{bcolors.OKGREEN}{shown_value}{bcolors.ENDC}'")
        if field.default_value is not None:
            extra_text.append(f"Enter for default value '{bcolors.OKBLUE}{field.default_value}{bcolors.ENDC}'")
        if len(extra_text) > 0:
            prompt += f" (" + "; ".join(extra_text) + ")"
        prompt += " > "
        value = (getpass.getpass(prompt) if field.is_secret else input(prompt)).strip()
        if value == "":
            if current_value is not None:
                value = current_value
            elif field.default_value is not None:
                value = field.default_value
        elif os.path.exists(value):
            with open(value, "r") as fh:
                value = fh.read()
                fh.close()

        if value is not None and value != "":
            if len(valid_values) > 0 and value not in valid_values:
                print(f"{bcolors.FAIL}{value} is not a valid value.{bcolors.ENDC}")
                continue
            if field.type == "record":
                if len(str(value)) != 22:
                    print(f"{bcolors.FAIL}The record UID is not the correct length.{bcolors.ENDC}")
                    continue

                record = vault.TypedRecord.load(params, value)
                if record is None:
                    print(f"{bcolors.FAIL}Could not find the record UID in the Vault.{bcolors.ENDC}")
                    continue

                record_shared_folders_uids = [x.uid for x in find_parent_top_folder(params, record.record_uid)]
                shared_folder_valid = False
                for shared_folder in gateway_context.get_shared_folders(params):
                    shared_folder_valid = shared_folder.get("uid", "") in record_shared_folders_uids
                    if shared_folder_valid:
                        break
                if not shared_folder_valid:
                    print(f"{bcolors.FAIL}The record is not in the shared folders "
                          f"used by the gateway.{bcolors.ENDC}")
                    continue
            elif field.type == "url":
                found = re.match(r"^http.*://", value, re.IGNORECASE)
                if found is None:
                    print(f"{bcolors.FAIL}The value is not a URL.{bcolors.ENDC}")
                    continue
            elif field.type == "int":
                try:
                    _ = int(value)
                except (Exception,):
                    print(f"{bcolors.FAIL}The value is not an integer/whole number.{bcolors.ENDC}")
                    continue
            elif field.type == "number":
                try:
                    _ = float(value)
                except (Exception,):
                    print(f"{bcolors.FAIL}The value is not a number.{bcolors.ENDC}")
                    continue
            elif field.type == "bool":
                test_value = value_to_boolean(value)
                if test_value is None:
                    print(f"{bcolors.FAIL}The value is not a boolean value.{bcolors.ENDC}")
                    continue
            break

        if not field.required:
            break

        print(f"{bcolors.FAIL}This field is required.{bcolors.ENDC}")

    return [value]


def get_record_field_value(record: TypedRecord, label: str) -> Optional[str]:

    field = next((f for f in record.custom if f.label == label), None)
    if field is None or field.value is None or len(field.value) == 0 or field.value[0] is None or field.value[0] == "":
        return None
    return field.value[0]


def set_record_field_value(record: TypedRecord, label: str, value: str, field_type: Optional[str] = "text"):

    if value is not None and isinstance(value, list):
        value = value[0]

    field = next((f for f in record.custom if f.label == label), None)
    if field is None or field.value is None or len(field.value) == 0 or field.value[0] is None or field.value[0] == "":
        if value is not None:
            record.custom.append(
                vault.TypedField.new_field(
                    field_label=label,
                    field_type=str(field_type),
                    field_value=[value]
                )
            )
    elif value is not None:
        field.value = [value]
    else:
        field.value = []
