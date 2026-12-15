#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2024 Keeper Security Inc.
# Contact: ops@keepersecurity.com
#

from ..service.commands.create_service import CreateService
from ..service.commands.config_operation import AddConfigService
from ..service.commands.handle_service import StartService, StopService, ServiceStatus
from ..service.commands.service_docker_setup import ServiceDockerSetupCommand
from ..service.commands.terraform_app_setup import TerraformAppSetupCommand
from ..service.commands.service_now_app_setup import ServiceNowAppSetupCommand
from ..service.commands.integrations import (
    GChatAppSetupCommand,
    SlackAppSetupCommand,
    TeamsAppSetupCommand,
    SailPointAppSetupCommand,
    ZoomAppSetupCommand,
)

def register_commands(commands):
    commands['service-create'] = CreateService()
    commands['service-config-add'] = AddConfigService()
    commands['service-start'] = StartService()
    commands['service-stop'] = StopService()
    commands['service-status'] = ServiceStatus()
    commands['service-docker-setup'] = ServiceDockerSetupCommand()
    commands['terraform-app-setup'] = TerraformAppSetupCommand()
    commands['service-now-app-setup'] = ServiceNowAppSetupCommand()
    commands['slack-app-setup'] = SlackAppSetupCommand()
    commands['teams-app-setup'] = TeamsAppSetupCommand()
    commands['sailpoint-app-setup'] = SailPointAppSetupCommand()
    commands['gchat-app-setup'] = GChatAppSetupCommand()
    commands['zoom-app-setup'] = ZoomAppSetupCommand()

def register_command_info(aliases, command_info):
    service_classes = [
        CreateService,
        AddConfigService,
        StartService,
        StopService,
        ServiceStatus,
        ServiceDockerSetupCommand,
        TerraformAppSetupCommand,
        ServiceNowAppSetupCommand,
        SlackAppSetupCommand,
        TeamsAppSetupCommand,
        SailPointAppSetupCommand,
        GChatAppSetupCommand,
        ZoomAppSetupCommand,
    ]
    
    for service_class in service_classes:
        parser = service_class()
        p = parser.get_parser()
        command_info[p.prog] = p.description
