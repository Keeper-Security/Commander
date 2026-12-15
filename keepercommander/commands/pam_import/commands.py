#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2025 Keeper Security Inc.
# Contact: ops@keepersecurity.com
#

from .edit import PAMProjectImportCommand
from .export import PAMProjectExportCommand
from .extend import PAMProjectExtendCommand
from .update import PAMProjectUpdateCommand
from .kcm_import import PAMProjectKCMImportCommand, PAMProjectKCMCleanupCommand
from .cyberark_import import CyberArkPAMImportCommand, CyberArkPAMCleanupCommand
from .delinea_import import DelineaPAMImportCommand
from ..base import GroupCommand

class PAMProjectCommand(GroupCommand):
    def __init__(self):
        super(PAMProjectCommand, self).__init__()
        self.register_command("import", PAMProjectImportCommand(), "Import PAM Project", "i")
        self.register_command("export", PAMProjectExportCommand(), "Export PAM project to JSON for re-import", "x")
        self.register_command("extend", PAMProjectExtendCommand(), "Extend PAM Project by importing additional data", "e")
        self.register_command("update", PAMProjectUpdateCommand(),
                              "Update existing PAM records from an import JSON", "u")
        self.register_command("kcm-import", PAMProjectKCMImportCommand(), "Import from KCM/Guacamole database", "k")
        self.register_command("kcm-cleanup", PAMProjectKCMCleanupCommand(), "Remove a KCM-imported project", "K")
        self.register_command("cyberark-import", CyberArkPAMImportCommand(), "Import CyberArk accounts as PAM records", "ci")
        self.register_command("cyberark-cleanup", CyberArkPAMCleanupCommand(), "Remove a CyberArk-imported project", "cc")
        self.register_command("delinea-import", DelineaPAMImportCommand(), "Import Delinea Secret Server secrets as PAM records", "di")
