#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2026 Keeper Security Inc.
# Contact: ops@keepersecurity.com
#
"""Built-in Secret Server password changers (Admin > RPC > Configure RPC).

``protocol`` is a pam_settings connection protocol. None means Keeper has no
connection for that changer, so the secret is stored as a login when
``record_type`` is login, or as a resource without a connection block.
``rotation`` None means Keeper has no built-in rotation.

SSH defaults to 22 and Telnet to 23; both are the changer setting and can be
overridden by customPort. Windows management is WinRM over TLS (5986). The
RDP connection stays on connection_port 3389: Delinea changes the password
over Windows RPC, which is not the connection port.

Keys in ``DEFAULT_CROSSWALK`` are casefolded changer names. A tenant CSV
overlays these defaults; a port of ``-1`` keeps the port stored here.
"""

from __future__ import annotations

from typing import Dict, Iterable, Optional, Tuple

from .models import ChangerMapping


def _row(
    name: str,
    record_type: str,
    rotation: Optional[str],
    protocol: Optional[str],
    port: str,
    **extra: str,
) -> ChangerMapping:
    return ChangerMapping(
        changer_name=name,
        record_type=record_type,
        rotation=rotation,
        protocol=protocol,
        port=port,
        **extra,
    )


def _ssh(
    name: str,
    rotation: Optional[str] = None,
    operating_system: str = '',
) -> ChangerMapping:
    return _row(name, 'pamMachine', rotation, 'ssh', '22', operating_system=operating_system)


def _telnet(name: str, operating_system: str = '') -> ChangerMapping:
    return _row(name, 'pamMachine', None, 'telnet', '23', operating_system=operating_system)


def _directory(name: str, directory_type: str) -> ChangerMapping:
    """636 is LDAPS. A non-zero customPort on the password type replaces it."""
    return _row(name, 'pamDirectory', 'general', None, '636', directory_type=directory_type)


def _database(name: str, protocol: str, port: str, database_type: str) -> ChangerMapping:
    return _row(name, 'pamDatabase', 'general', protocol, port, database_type=database_type)


def _login(name: str, port: str = '') -> ChangerMapping:
    return _row(name, 'login', None, None, port)


def _index(mappings: Iterable[ChangerMapping]) -> Dict[str, ChangerMapping]:
    indexed: Dict[str, ChangerMapping] = {}
    for mapping in mappings:
        key = mapping.changer_name.casefold()
        if key in indexed:
            raise ValueError(f'Duplicate password changer name: {mapping.changer_name}')
        indexed[key] = mapping
    return indexed


_BUILTIN_CHANGERS: Tuple[ChangerMapping, ...] = (
    _row('Windows Account', 'pamMachine', 'general', 'rdp', '5986', connection_port='3389', operating_system='windows'),
    _row('Windows Account (Powershell)', 'pamMachine', 'general', 'rdp', '5986', connection_port='3389',
         operating_system='windows'),
    _directory('Microsoft AD Secret Template for RPC', 'active_directory'),
    _directory('Active Directory Account', 'active_directory'),
    _directory('Active Directory LDS', 'active_directory'),
    _directory('AD LDS', 'active_directory'),
    _directory('LDAP (Active Directory)', 'active_directory'),
    _directory('LDAP (OpenLDAP)', 'openldap'),
    _directory('OpenLDAP Account', 'openldap'),
    _directory('LDAP (DSEE)', 'openldap'),

    _ssh('Unix Account (SSH)', rotation='general', operating_system='linux'),
    _ssh('Unix Account Custom (SSH)', rotation='general', operating_system='linux'),
    _ssh('Unix Account SU Takeover (SSH)', rotation='general', operating_system='linux'),
    _ssh('Unix Account SUDO Takeover (SSH)', rotation='general', operating_system='linux'),
    _ssh('Unix Root Account Custom (SSH)', rotation='general', operating_system='linux'),
    _ssh('Unix Account (SSH Key Rotation)', rotation='general', operating_system='linux'),
    _ssh('SSH Key Rotation', rotation='general', operating_system='linux'),
    _ssh('SSH Key Rotation (No Password)', rotation='general', operating_system='linux'),
    _ssh('SSH Key Rotation Privileged Account', rotation='general', operating_system='linux'),
    _ssh('SSH Key Rotation Privileged Account (No Password)', rotation='general', operating_system='linux'),
    _ssh('Nutanix CVM Account', rotation='general', operating_system='linux'),
    _telnet('Unix Account (Telnet)', operating_system='linux'),
    _telnet('Unix Account Custom (Telnet)', operating_system='linux'),

    _ssh('Cisco Account Custom (SSH)'),
    _ssh('Cisco Account (SSH)'),
    _ssh('Cisco Enable Secret Custom (SSH)'),
    _ssh('New Cisco PW Changer'),
    _telnet('Cisco Account Custom (Telnet)'),
    _telnet('Cisco Enable Secret Custom (Telnet)'),
    _ssh('Blue Coat Account Custom (SSH)'),
    _ssh('Blue Coat Enable Password Custom (SSH)'),
    _ssh('F5 BIG-IP Root Account (SSH)'),
    _ssh('HP iLO Account Custom (SSH)'),
    _ssh('Juniper Account Custom (SSH)'),
    _ssh('WatchGuard Custom (SSH)'),
    _ssh('Check Point'),
    _ssh('Enterasys'),
    _ssh('Dell DRAC'),
    _telnet('AS/400 IBM iSystem'),
    _telnet('IBM iSeries Mainframe'),

    _database('SQL Server Account', 'sql-server', '1433', 'mssql'),
    _database('Generic ODBC (SQL DataSource)', 'sql-server', '1433', 'mssql'),
    _database('MySQL Account', 'mysql', '3306', 'mysql'),
    _database('PostgreSQL Account', 'postgresql', '5432', 'postgresql'),
    _database('PostgreSQL Account (x64)', 'postgresql', '5432', 'postgresql'),
    _database('Generic ODBC (PostgreSQL DataSource)', 'postgresql', '5432', 'postgresql'),
    _database('Oracle Account', 'oracle', '1521', 'oracle'),
    _database('Oracle Account (AS SYS)', 'oracle', '1521', 'oracle'),
    _database('Oracle Account (DataSource)', 'oracle', '1521', 'oracle'),
    _database('Oracle Account (Template Ver 2)', 'oracle', '1521', 'oracle'),
    _database('Oracle Account (TCPS)', 'oracle', '2484', 'oracle'),

    # No Keeper connection protocol. Port is recorded so the CSV lists it.
    _login('AliCloud RAM Access Key', '443'),
    _login('AliCloud RAM Console Password Privileged Account', '443'),
    _login('Amazon IAM Console Password Privileged Account', '443'),
    _login('Amazon IAM Key', '443'),
    _login('Azure AD', '443'),
    _login('Entra ID', '443'),
    _login('Entra ID Password', '443'),
    _login('Azure Application Registrations (Account Client Secret Rotation)', '443'),
    _login('Azure Application Registrations (Privileged Account Client Secret Rotation)', '443'),
    _login('GCP Console User', '443'),
    _login('Google IAM Service Account Key', '443'),
    _login('Web User Account', '443'),
    _login('Web Password', '443'),
    _login('Okta Account', '443'),
    _login('Okta Secret Template for RPC', '443'),
    _login('ServiceNow Account', '443'),
    _login('ServiceNow Template for RPC', '443'),
    _login('Workday', '443'),
    _login('Workday ISU/Implementer Account', '443'),
    _login('SailpointIIQ Account', '443'),
    _login('SailPoint IIQ Secret Template for RPC', '443'),
    _login('Salesforce Account', '443'),
    _login('Snowflake account', '443'),
    _login('Snowflake Secret Template for RPC', '443'),
    _login('Snowflake Key Pair Auth', '443'),
    _login('Snowflake Key Pair Auth Secret Template for RPC', '443'),
    _login('Jamf Account', '443'),
    _login('Jamf Privileged Account', '443'),
    _login('Jamf Pro Secret Template for RPC', '443'),
    _login('SonicWall NSA Web Admin Account', '443'),
    _login('SonicWall NSA Web Local User Account', '443'),
    _login('ESX/ESXi (API)', '443'),
    _login('Nutanix CVM AHV', '9440'),
    _login('Nutanix Prism Central Account', '9440'),
    _login('Nutanix Prism Central Template for RPC', '9440'),
    _login('Nutanix Service Account API Key', '9440'),
    _login('Splunk account', '8089'),
    _login('Splunk Enterprise Secret Template for RPC', '8089'),
    _login('Oracle Cloud Infrastructure Account', '443'),
    _login('Oracle Cloud Infrastructure API Key', '443'),
    _login('Oracle Fusion Cloud (IDCS) Account', '443'),
    _login('Oracle Fusion Cloud (IDCS) Application', '443'),
    _login('SAP Cloud Identity Account', '443'),
    _login('SAP SNC Account'),
    _login('Sybase Account', '5000'),
    _login('Teradata', '1025'),
    _login('TeraDataDB account', '1025'),
    _login('Generic ODBC (DataSource)'),
    _login('z/OS Mainframe', '23'),
    _login('z/OS Mainframe (Priv Account)', '23'),
    _login('SAP Account'),
    _login('Websphere Account'),
    _login('Powershell Secret Template for RPC'),
    _login('PowerShell Script'),
    _login('Dummy PowerShell Changer'),
    _login('Generic Discovery-Only Credentials'),
    _login('New PW Changer'),
)

DEFAULT_CROSSWALK: Dict[str, ChangerMapping] = _index(_BUILTIN_CHANGERS)

FALLBACK_MAPPING = ChangerMapping(
    changer_name='',
    record_type='login',
    rotation=None,
    protocol=None,
)
