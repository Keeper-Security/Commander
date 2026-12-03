## PAM Project Import Commands
PAM Import command helps customers with thousands of managed companies to automate the creation of folders, gateways, machines, users, connections, tunnels and (optionally) rotations.

### Command line options

Initial Import.  
`pam project import --name=project1 --filename=/path/to/import.json [--dry-run]`

- `--name`, `-n` → Project name _(overrides `"project":""` from JSON)_
- `--filename`, `-f` → JSON file to load import data from.
- `--dry-run`, `-d` → Test import without modifying vault.


### Sample data (Discovery Playground)

Generate a ready-to-run PAM project that matches the [discovery-playground](https://github.com/Keeper-Security) docker stack — folders, KSM app, gateway, PAM configuration, sample records **and** a matching `docker-compose.yaml`.
`pam project import --sample-data [--name "My Playground"] [--dry-run]`

- `--sample-data`, `-s` → Generate sample data _(default project name: `Discovery Playground`)_.

What it creates:
- Vault records for MySQL, PostgreSQL, MariaDB, MSSQL, MongoDB, SSH (password + key), VNC, RDP, Telnet, OpenLDAP and a Remote Browser (RBI) resource.
- A `docker-compose.yaml` in the current directory (falls back to the OS temp dir if the cwd is not writable). If a `docker-compose.yaml` already exists it is written with a timestamp/random suffix instead of overwriting.
- A `docker-seccomp.json` next to the compose file (required by the gateway's `security_opt: seccomp:docker-seccomp.json`). It is written only if absent — the profile is identical for every run and is never overwritten.

All credentials are generated fresh per run and stored **both** in the vault records and in the generated compose — no secrets are hard-coded. They satisfy your enterprise password-complexity policy (a random password built to the policy's length / character-class / special-set rules, matching the Web Vault) and prefer characters that need no escaping in a shell, JSON or YAML — falling back to the policy's own special set when it requires one. On success the command prints exactly two lines: the absolute path of the compose file and the canonical seccomp URL.

The generated gateway uses `image: keeper/gateway:latest` and `security_opt: [seccomp:docker-seccomp.json, apparmor=unconfined]`, with its `GATEWAY_CONFIG` set to the base64 config of the gateway created during the import. Start the stack with `docker compose up -d`.

To re-download the seccomp profile manually:
```sh
curl -O https://raw.githubusercontent.com/Keeper-Security/KeeperPAM/refs/heads/main/gateway/docker-seccomp.json
```

Notes:
- **RBI** (Remote Browser) is a Keeper record only — it has no compose service.
- **OpenLDAP** (`server-openldap-1`, image `rroemhild/test-openldap`) uses image-fixed demo credentials (`cn=admin` / `GoodNewsEveryone`, domain `planetexpress.com`); the compose block carries no secrets and the demo users reset on container restart.
- **Telnet** (`server-telnet`, `ddhhz/nyancat-server`) has no authentication; the Keeper pamUser exists only for rotation/discovery testing.


Adding new PAM resources and users to an existing PAM configuration from an import file. The command validates folders and records, then creates only new items (match by title, existing records are skipped). The import JSON format is the same.  
`pam project extend --config=<uid_or_title> --filename=/path/to/import.json [--resources-folder=<uid_or_path>] [--users-folder=<uid_or_path>] [--dry-run]`

- `--config`, `-c` → PAM Configuration record UID or title.
- `--filename`, `-f` → JSON file to load import data from.
- `--resources-folder` → Existing folder (UID or folder path) for new resources. Overrides `folder_path` of resources in the JSON (a warning is printed).
- `--users-folder` → Existing folder (UID or folder path) for new users, incl. users nested in resources. Overrides `folder_path` of users in the JSON (a warning is printed).
- `--dry-run`, `-d` → Test import without modifying vault.

> **Notes:**
- Folder for new records: 1) `--resources-folder`/`--users-folder`, 2) `folder_path` in the JSON, 3) autodetect — folders named `<project> - Resources`/`<project> - Users`, otherwise the folder where existing resources (pamMachine, pamDatabase, pamDirectory, pamRemoteBrowser) or users (pamUser, login) live. If autodetect is ambiguous or finds nothing the command fails; add `folder_path` or use the options above.
- Use **`--dry-run`** to preview what would be created and to see detailed validation output without changing the vault.
- If the command reports errors, run it again with **`--dry-run`** for more detailed error messages.


Import directly from a KCM/Guacamole database. Connects to the KCM database, extracts connections/users/groups, maps 130+ parameters, and feeds the result into the existing import engine.
`pam project kcm-import --db-host=HOST [OPTIONS]`

**Database (one of `--db-host` or `--docker-detect` required):**
- `--db-host HOST` → KCM database hostname.
- `--docker-detect` → Auto-detect credentials from Docker container. Discovers the KCM database container automatically, detects database type (mysql/postgresql), and resolves the container IP.
- `--docker-container NAME` → Specify Docker container name _(auto-discovered if omitted)_.
- `--db-port PORT` → Database port _(default: 3306 mysql, 5432 postgresql)_.
- `--db-name NAME` → Database name _(default: guacamole\_db)_.
- `--db-type {mysql,postgresql}` → Database type _(auto-detected with `--docker-detect`)_.
- `--db-user USER` → Database username _(default: guacamole\_user)_.
- `--db-password-record UID` → Keeper record UID or title containing DB password. If omitted, searches vault for candidates or prompts interactively.
- `--db-ssl` → Require SSL/TLS for database connection.
- `--allow-cleartext` → Allow unencrypted connection to remote database _(not recommended; required when connecting to a remote host without `--db-ssl`)_.

**Import:**
- `--name`, `-n` → Project name _(default: KCM-Import-TIMESTAMP)_.
- `--config`, `-c` → Existing PAM config UID or name to extend (skip project creation).
- `--folder-mode {ksm,exact,flat}` → Connection group mapping _(default: ksm)_.
- `--output`, `-o` → Save JSON to file for review before importing.
- `--gateway`, `-g` → Existing gateway UID or name _(interactive picker if omitted)_.
- `--max-instances N` → Set gateway pool size _(0 = skip, requires new gateway)_.

**Group Filtering:**
- `--list-groups` → List available KCM connection groups with resource/user counts, then exit.
- `--groups "Pattern1,Pattern2"` → Import only connections in matching groups. Supports fnmatch wildcards (`*`, `?`). Matches group name, full path, or any path segment.
- `--exclude-groups "Pattern1,Pattern2"` → Exclude connections in matching groups. Same wildcard support.

**Flags:**
- `--dry-run`, `-d` → Preview without vault changes (credentials redacted).
- `--skip-users` → Import connections only.
- `--include-disabled` → Include disabled KCM connections.
- `--include-credentials` → Include passwords in `--output` JSON _(redacted by default)_.
- `--yes`, `-y` → Skip confirmation prompt.
- `--estimate` → Show migration size estimate without importing.

**Throttling:**
- `--auto-throttle` / `--no-auto-throttle` → Enable/disable adaptive throttling with probe _(default: on)_.
- `--batch-size N` → Override records per batch.
- `--batch-delay N` → Override seconds between batches.

**Examples:**
```bash
# Full auto-detect from Docker (discovers container, db type, IP, credentials)
pam project kcm-import --docker-detect --dry-run

# List available connection groups before importing
pam project kcm-import --docker-detect --list-groups

# Import only specific connection groups
pam project kcm-import --docker-detect --groups "Production*,Staging*" --name "Prod Migration"

# Exclude groups from import
pam project kcm-import --db-host 10.0.0.5 --exclude-groups "Incomplete*,Test*"

# Import using password from vault record
pam project kcm-import --db-host db.example.com --db-password-record RECORD_UID --name "Prod KCM"

# Extend existing PAM config from PostgreSQL
pam project kcm-import --db-host pg.example.com --db-type postgresql --config "Existing Config"

# Auto-detect from Docker and save JSON for review
pam project kcm-import --docker-detect --output /tmp/kcm-review.json

# Specify Docker container and save with credentials
pam project kcm-import --docker-detect --docker-container kcm-db-1 --output /tmp/full.json --include-credentials
```

**Security:** DB passwords are never accepted as CLI arguments. Use `--db-password-record` (vault) or respond to the interactive prompt. Dry-run output redacts all credentials.

**Interactive Features:** When running interactively (no `--yes`):
- **Group picker** — shows connection groups with counts, lets you select by number
- **Gateway picker** — shows online gateways or create new
- **Password search** — searches vault for records matching "guacamole"/"kcm"
- **Import confirmation** — shows summary before proceeding

**Import Report:** After import, a structured report is printed to console and saved as a vault record at the project's top-level folder (alongside Resources/Users). The record includes:
- **Copyable custom fields**: `Deploy Gateway (copy & paste)` with full docker command, Gateway Token, Config UID, Gateway UID, KSM App UID, folder names
- `KCM-Import-Report.md` file attachment with the full report
- Per-record pass/fail breakdown by type (including nested users)
- Failed/skipped records with reasons
- Throttle statistics
- Redacted CLI command for reproducibility


### JSON format details
Text UI (TUI) elements (a.k.a. JSON Keys) match their Web UI counterparts so you can create the correponding record type in your web vault to help you visualize all options and possible values.

<details>
  <summary>General Import JSON Format</summary>

  ### Overview
  This only shows global JSON structure and each sub section is explained below _(expand by clicking on its heading)_
  > **Note:** Command line option `--name` overrides `"project"` key in JSON.
  ```json
{
	"project": "Project1",

	"shared_folder_users": {},
	"shared_folder_resources": {},

	"pam_configuration": {},
	"pam_data": {
		"resources": [
			{"type": "pamDatabase"},
			{"type": "pamDirectory"},
			{"type": "pamMachine"},
			{"type": "pamRemoteBrowser"}
		],
		"users": [
			{"type": "pamUser"},
			{"type": "login"}
		]
	}
}
```
</details>
<details>
  <summary>Shared Folders Format</summary>

  The format is similar for both `shared_folder_users` and `shared_folder_resources`
  > **Note:** Users and Teams must exist in your vault for import to succeed.  
```json
{
	"shared_folder_users": {
		"manage_users": true,
		"manage_records": true,
		"can_edit": true,
		"can_share": true,
		"permissions": [
			{ "name": "IT Team", "manage_users": false, "manage_records": false },
			{ "name": "user1@example.com", "manage_users": true, "manage_records": true }
		]
	},
	"shared_folder_resources": {
		"permissions": [{ "name": "Shared Folder Admins Team", "manage_users": true, "manage_records": true }]
	},
}
```
</details>

#### PAM Configurations:
_You can have only one `pam_configuration` section and the only required parameter is `environment` (`"local"`, `"aws"`, `"azure"`, `"domain"`, `"gcp"`, or `"oci"`) Expand the corresponding section below to see specific details._
  > **Note:** Full details are shown on `pam_configuration: local` but the common section on top is the same across all configuration types. _(ex. local specific configuration starts with `network_id`/`network_cidr`)_  
<details>
<summary>pam_configuration: local</summary>

```json
{
	"pam_configuration": {
		"environment": "local",

		"title": "Project1 Local PAM Configuration",
		"gateway_name": "Project1 Gateway",

		"connections": "on",
		"rotation": "on",
		"tunneling": "on",
		"ai_threat_detection": "off",
		"ai_terminate_session_on_detection": "off",
		"remote_browser_isolation": "on",
		"graphical_session_recording": "off",
		"text_session_recording": "off",

		"port_mapping": ["2222=ssh", "33306=mysql"],
		"default_rotation_schedule": { "type": "CRON", "cron": "30 18 * * *" },
		"scripts": [
			{ "file": "/path/to/script1.ps1", "script_command": "pwsh", "additional_credentials": "user2"] },
			{ "file": "/path/to/script2.ps1", "script_command": "pwsh" },
			{ "file": "/path/to/script2.sh" }
		],
		"attachments": ["/path/to/file1.txt", "/path/to/file2.bin"],

		"network_id": "project1-net",
		"network_cidr": "192.168.1.0/28"
	}
}
```
</details>
<details>
<summary>pam_configuration: aws</summary>

```json
{
	"pam_configuration": {
		"environment": "aws",
		"title": "Project1 AWS PAM Configuration",

		"aws_id": "my-aws_id",
		"aws_access_key_id": "my-aws_access_key_id",
		"aws_secret_access_key": "my-aws_secret_access_key",
		"aws_region_names": ["us-east-1", "us-west-2"]
	}
}
```
</details>
<details>
<summary>pam_configuration: azure</summary>

```json
{
	"pam_configuration": {
		"environment": "azure",
		"title": "Project1 Azure PAM Configuration",

		"az_entra_id": "my-az_entra_id",
		"az_client_id": "my-az_client_id",
		"az_client_secret": "my-az_client_secret",
		"az_subscription_id": "my-az_subscription_id",
		"az_tenant_id": "my-az_tenant_id",
		"az_resource_groups": ["rg-WebApp1-Dev", "rg-WebApp1-Prod"]
	}
}
```
</details>
<details>
<summary>pam_configuration: domain</summary>

```json
{
	"pam_configuration": {
		"environment": "domain",
		"title": "Project1 Domain PAM Configuration",

		"dom_domain_id": "my-domain_id",
		"dom_hostname": "my-hostname",
		"dom_port": "my-port",
		"dom_use_ssl": true,
		"dom_scan_dc_cidr": true,
		"dom_network_cidr": "192.168.1.0/28",
		"dom_user_match": "OU=Office Users,DC=example,DC=com",
		"dom_administrative_credential": "admin1"
	}
}
```
</details>
<details>
<summary>pam_configuration: gcp</summary>

```json
{
	"pam_configuration": {
		"environment": "gcp",
		"title": "Project1 GCP PAM Configuration",

		"gcp_id": "my-gcp_id",
		"gcp_service_account_key": "my-gcp_service_account_key",
		"gcp_google_admin_email": "my-gcp_google_admin_email",
		"gcp_region_names": ["us-east1", "us-central1"]
	}
}
```
</details>
<details>
<summary>pam_configuration: oci</summary>

```json
{
	"pam_configuration": {
		"environment": "oci",
		"title": "Project1 OCI PAM Configuration",

		"oci_id": "my-oci_id",
		"oci_admin_id": "my-oci_admin_id",
		"oci_admin_public_key": "my-oci_admin_public_key",
		"oci_admin_private_key": "my-oci_admin_private_key",
		"oci_tenancy": "my-oci_tenancy",
		"oci_region": "my-oci_region"
	}
}
```
</details>

#### Resources (users, machines etc.):
Each Machine (pamMachine, pamDatabase, pamDirectory) can specify **Administrative Credentials** (admin user) and **Launch Credentials** (the credentials used to establish the protocol connection). Both are identified by title or login/username of a pamUser (e.g. `"administrative_credentials": "admin1"`, `"launch_credentials": "user1"`). pamUser and pamRemoteBrowser do not have launch credentials; pamRemoteBrowser uses `pam_settings.connection.autofill_credentials` for RBI login.
- **Machines** are defined in `pam_data.resources` where each machine can have its own list of `"users": []` one of which is the admin user for that machine. Users that don't belong to a single machine are into global `pam_data.users` section (record type: `login`, `pamUser` for NOOP rotation or shared across multiple machines /ex. same user for ssh, vnc, rdp etc./)
  > **Note 1:** `pam_settings` _(options, connection)_ are explained only in pamMachine section below (per protocol) but they are present in all machine types.  
  > **Note 2:** `attachments` and `scripts` examples are in `pam_configuration: local` section.  
  > **Note 3:** Post rotation scripts (a.k.a. `scripts`) are executed in following order: `pamUser` scripts after any **successful** rotation for that user, `pamMachine` scripts after any **successful** rotation on the machine and `pamConfiguration` scripts after any rotation using that configuration.
  > **Note 4:** Post-rotation scripts can only be attached by the **record owner**. Non-owners will see an upload error during import or when using `pam rotate script add`.
  > **Note 5:** When `allow_supply_user` is false and JIT ephemeral is not used, vault may require a launch credential; import can provide it via `launch_credentials` in the resource's `connection` block.

JIT and KeeperAI settings below are shared across all resource types (pamMachine, pamDatabase, pamDirectory) except User and RBI (pamRemoteBrowser) records. **Workflow** (approvals / checkout / temporal restrictions) is supported on all four resource types: pamMachine, pamDatabase, pamDirectory, **and** pamRemoteBrowser.

<details>
<summary>Just-In-Time Access (JIT)</summary>

[Just-In-Time Access (JIT)](https://docs.keeper.io/en/keeperpam/privileged-access-manager/getting-started/just-in-time-access-jit) - By implementing JIT access controls, organizations can significantly reduce their attack surface by ensuring that privileged access is only granted when needed, for the duration required, and with appropriate approvals.

**How to Configure:** Import JSON follows Keeper Vault web UI (JIT tab on resource records). Configure the elevation settings (Ephemeral account or Group/Role elevation) using `pam_settings.options.jit_settings`. Use `pam_directory_record` to reference a pamDirectory by its `title` from `pam_data.resources[]` (for domain account type):

```json
{
    "jit_settings": {
        "create_ephemeral": true,
        "elevate": true,
        "_comment_method": "elevation methods: <group|role>",
        "elevation_method": "group",
        "elevation_string": "arn:aws:iam::12345:role/Admin",
        "_comment_default_elevation_time": "Expire privilege after: <n>d<n>h<n>m or a whole number of minutes, 5m..365d; omit to leave unset",
        "default_elevation_time": "1d",
        "base_distinguished_name": "OU=Users,DC=example,DC=net",
        "_comment_ephemeral_account_types": "<linux|mac|windows|domain>",
        "ephemeral_account_type": "linux",
        "_comment_pam_directory_record": "by title, requried if ephemeral_account_type: domain",
        "pam_directory_record": "PAM AD1"
    }
}
```

`default_elevation_time` is the Web Vault's "Expire privilege after" (same setting as `pam connection jit --elevation-expiry`): a duration written as `<n>d<n>h<n>m` (units in that order, no spaces, no seconds) or as a whole number of minutes, from `5m` to `365d`, e.g. `30`, `30m`, `2h`, `1d`, `1d12h30m`, `364d23h59m`. Only the leading unit may exceed the next unit's size: minutes must be 0-59 and hours following days 0-23 (`36h36m` is valid, `36h60m` and `1d25h` are not). An invalid or out-of-range value is skipped with a warning and the import continues. Without `"elevate": true` the value is ignored (not saved), with a warning, because KRouter would otherwise end every session on the resource when the time runs out. When omitted, nothing is set. It is stored in milliseconds on the resource meta (not in the encrypted JIT settings) and is read by the Gateway for elevation. When a Workflow is configured, the workflow access time takes precedence for privilege elevation.
</details>
<details>
<summary>KeeperAI</summary>

[KeeperAI](https://docs.keeper.io/en/keeperpam/privileged-access-manager/keeperai) - AI-powered threat detection for KeeperPAM privileged sessions. KeeperAI is an Agentic AI-powered threat detection system that automatically monitors and analyzes KeeperPAM privileged sessions to identify suspicious or malicious behavior.

**PAM Configuration Settings** (in `pam_configuration`):
- `ai_threat_detection`
- `ai_terminate_session_on_detection`

**Activating Threat Detection on a Resource:** Import JSON follows Keeper Vault web UI (AI tab on resource records). Session recordings (graphical and/or text) must be enabled for KeeperAI to work. Edit PAM Settings for your selected resource: enable `ai_threat_detection` and `ai_terminate_session_on_detection` in `pam_settings.options`, then add `pam_settings.options.ai_settings` with your risk-level rules:

```json
{
    "pam_settings": {
        "options": {
            "graphical_session_recording": "on",
            "text_session_recording": "on",
            "ai_threat_detection": "on",
            "ai_terminate_session_on_detection": "on",
            "ai_settings": {
                "risk_levels": {
                    "critical": {
                        "ai_session_terminate": true,
                        "activities": {
                            "allow": [
                                {"tag": "mount"},
                                {"tag": "umount"}
                            ],
                            "deny": [
                                {"tag": "iptables"},
                                {"tag": "wget | sh"}
                            ]
                        }
                    },
                    "high": {
                        "ai_session_terminate": true,
                        "activities": {
                            "allow": [
                                {"tag": "\\bmount\\b"},
                                {"tag": "\\bumount\\b"}
                            ],
                            "deny": [
                                {"tag": "kill -9"},
                                {"tag": "\\bkill\\s+-9\\b.*"}
                            ]
                        }
                    },
                    "medium": {
                        "ai_session_terminate": true,
                        "activities": {
                            "allow": [
                                {"tag": "chmod"},
                                {"tag": "chown"}
                            ],
                            "deny": [
                                {"tag": "bash"},
                                {"tag": "dash"}
                            ]
                        }
                    },
                    "low": {
                        "ai_session_terminate": false,
                        "activities": {
                            "allow": [
                                {"tag": "\\bwget\\b"},
                                {"tag": "\\bchmod\\b"}
                            ]
                        }
                    }
                }
            }
        }
    }
}
```
</details>
<details>
<summary>Workflow (Approvals, Checkout, Temporal Access)</summary>

Workflow controls how privileged access to a resource is gated: how many approvals are needed, whether sessions require check-out, MFA, reason/ticket, what time windows access is allowed in, and who can approve (with optional escalation). Workflow is applied via the Keeper Router **after** the resource record and DAG/JIT/AI steps are complete and is not stored on the record itself.

**How to Configure:** Add `pam_settings.options.workflow` to any pamMachine, pamDatabase, pamDirectory, or pamRemoteBrowser. The workflow object maps directly to the Web Vault's "Workflow" tab on a resource record.

```json
{
    "pam_settings": {
        "options": {
            "workflow": {
                "approvals_needed": 2,
                "checkout_needed": true,
                "start_access_on_approval": false,
                "require_reason": true,
                "require_ticket": false,
                "require_mfa": true,
                "access_duration": "8h",
                "allowed_times": {
                    "allowed_days": ["mon", "tue", "wed", "thu", "fri"],
                    "time_ranges": [
                        { "start": "09:00", "end": "17:30" }
                    ],
                    "timezone": "America/New_York"
                },
                "approvers": [
                    {
                        "principal": { "type": "user", "email": "primary.approver@example.com" },
                        "escalation": false
                    },
                    {
                        "principal": { "type": "user", "email": "second.approver@example.com" },
                        "escalation": false
                    },
                    {
                        "principal": {
                            "type": "team",
                            "team_uid_base64url": "REPLACE_TEAM_UID_BASE64URL"
                        },
                        "escalation": true,
                        "escalation_after": "45m"
                    }
                ]
            }
        }
    }
}
```

**Field reference:**
- `approvals_needed` *(int, default `0`)* — number of approvals required to grant access.
- `checkout_needed` *(bool, default `false`)* — require explicit check-out before launching a session.
- `start_access_on_approval` *(bool, default `false`)* — start the access window the moment approval is granted (rather than at session launch).
- `require_reason` / `require_ticket` *(bool, default `false`)* — prompt the user for a reason / ticket reference at request time.
- `require_mfa` *(bool, default `false`)* — require MFA at session launch.
- `access_duration` *(string, default `"1d"`)* — how long approved access remains valid. Accepts `Xm` / `Xh` / `Xd` (e.g. `"30m"`, `"8h"`, `"2d"`); a bare integer is interpreted as minutes. Must be positive.
- `allowed_times.allowed_days` *(list of strings)* — restrict access to these weekdays. Accepts 3-letter (`mon`..`sun`) or full names (`monday`..`sunday`), case-insensitive.
- `allowed_times.time_ranges` *(list of `{start, end}` objects)* — one or more allowed daily time windows in `HH:MM` (24-hour) format. **Multiple ranges per day are supported.** A single range whose `end` is earlier than its `start` (e.g. an overnight `22:00–06:00`) **should be split into two ranges** that both fall inside one day (e.g. `22:00–23:59` and `00:00–06:00`)
- `allowed_times.timezone` *(string)* — IANA timezone name (e.g. `"UTC"`, `"America/New_York"`). **Required when `time_ranges` is non-empty.**
- `approvers[]` — list of approver entries.
  - `principal.type` — `"user"` or `"team"`.
  - For users: `principal.email` (must exist in the enterprise).
  - For teams: `principal.team_uid_base64url` (the team's vault UID, base64url-encoded; validated against the local team cache during import — unknown UIDs fail in dry-run).
  - `escalation` *(bool)* — whether this approver is in the escalation chain.
  - `escalation_after` *(duration string, optional)* — wait this long before escalating to this approver. **Requires `escalation: true`.**

**Behavior notes:**
- **Trivial workflow is a no-op.** If none of `approvals_needed > 0`, `checkout_needed`, `require_mfa`, `start_access_on_approval`, `allowed_times.allowed_days`, or `allowed_times.time_ranges` is set, the workflow block is treated as absent and no Router call is made.
- **Pre-flight validation runs in `--dry-run`.** Bad durations, malformed `HH:MM`, missing timezone, escalation rule violations, and unknown team UIDs are reported during dry-run before any vault writes.
- **Dry-run skips the Router calls.** Workflow is applied (Router create/update + approver reconcile) only on a real run.
- **`extend` only applies workflow to newly created resources** (existing resources are not touched).
</details>
<details>
<summary>pam_data.resources.pamMachine (RDP)</summary>

```json
{
    "type": "pamMachine",
    "title": "PAM RDP Machine",
    "notes": "RDP Machine1",
    "host": "127.0.0.1",
    "port": "3389",
    "_comment_port": "administrative port",
    "ssl_verification" : true,
    "operating_system": "Windows",
    "instance_name": "InstanceName",
    "instance_id": "InstanceId",
    "provider_group": "ProviderGroup",
    "provider_region": "us-east1",
    "otp": "otpauth://totp/Example:alice3@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ExampleApp3",
    "attachments": [],
    "scripts": [],
    "pam_settings": {
        "options" : {
            "rotation": "on",
            "connections": "on",
            "tunneling": "on",
            "remote_browser_isolation": "on",
            "graphical_session_recording": "on",
            "ai_threat_detection": "off",
            "ai_terminate_session_on_detection": "off",
            "jit_settings": {},
            "ai_settings": {},
            "workflow": {}
        },
        "allow_supply_host": false,
        "port_forward": {
            "_comment": "Tunneling settings",
            "_comment_port": "remote tunneling port",
            "port": "2222",
            "reuse_port": true
        },
        "connection" : {
            "_comment": "Connections settings per protocol - RDP",
            "protocol": "rdp",
            "_comment_port": "connection port",
            "port": "2222",
            "allow_supply_user": true,
            "administrative_credentials": "admin1",
            "launch_credentials": "user1",
            "recording_include_keys": true,
            "disable_copy": true,
            "disable_paste": true,
            "_comment_security": "any|nla|tls|vmconnect|rdp",
            "security": "any",
            "disable_authentication": true,
            "ignore_server_cert": true,
            "load_balance_info": "<LB Info/Cookie>",
            "preconnection_id": "<RDP Source ID>",
            "preconnection_blob": "Preconnection BLOB: <VM ID>",
            "sftp": {
                "enable_sftp": true,
                "sftp_resource": "Machine2",
                "sftp_user_credentials": "sftp user2",
                "sftp_root_directory": "/opt/sftp",
                "sftp_upload_directory": "/opt/uploads",
                "sftp_keepalive_interval": 12
            },
            "disable_audio": true,
            "disable_dynamic_resizing": false,
            "enable_full_window_drag": true,
            "enable_wallpaper": true,
            "_comment_drive_redirection_path": "none|user|resource",
            "drive_redirection_path": "resource"
        }
    }
}
```
</details>
<details>
<summary>pam_data.resources.pamMachine (SSH)</summary>

```json
{
	"type": "pamMachine",
	"title": "PAM SSH Machine",
	"notes": "SSH Machine1",
	"host": "127.0.0.1",
	"port": "3389",
	"ssl_verification" : true,
	"operating_system": "Windows",
	"instance_name": "InstanceName",
	"instance_id": "InstanceId",
	"provider_group": "ProviderGroup",
	"provider_region": "us-east1",
	"otp": "otpauth://totp/Example:alice3@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ExampleApp3",
	"attachments": [],
	"scripts": [],
	"pam_settings": {
		"options" : {
			"rotation": "on",
			"connections": "on",
			"tunneling": "on",
			"remote_browser_isolation": "on",
			"graphical_session_recording": "on",
			"text_session_recording": "on",
			"ai_threat_detection": "off",
			"ai_terminate_session_on_detection": "off"
		},
		"allow_supply_host": false,
		"port_forward": {
			"_comment": "Tunneling settings",
			"port": "2222",
			"reuse_port": true
		},
		"connection" : {
			"_comment": "Connections settings per protocol - SSH",
			"protocol": "ssh",
			"port": "2222",
			"allow_supply_user": true,
			"administrative_credentials": "admin1",
			"launch_credentials": "user1",
			"recording_include_keys": true,
			"disable_copy": true,
			"disable_paste": true,
			"color_scheme": "gray-black",
			"font_size": "18",
			"scrollback": 5000,
			"public_host_key": "<Public Host Key (Base64)>",
			"command": "/bin/bash",
			"sftp": {
			  "enable_sftp": true,
			  "sftp_root_directory": "/tmp"
			}
		}
	}
}
```
</details>
<details>
<summary>pam_data.resources.pamMachine (VNC)</summary>

```json
{
	"type": "pamMachine",
	"title": "PAM VNC Machine",
	"notes": "VNC Machine1",
	"host": "127.0.0.1",
	"port": "3389",
	"ssl_verification" : true,
	"operating_system": "Windows",
	"instance_name": "InstanceName",
	"instance_id": "InstanceId",
	"provider_group": "ProviderGroup",
	"provider_region": "us-east1",
	"otp": "otpauth://totp/Example:alice3@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ExampleApp3",
	"attachments": [],
	"scripts": [],
	"pam_settings": {
		"options" : {
			"rotation": "on",
			"connections": "on",
			"tunneling": "on",
			"remote_browser_isolation": "on",
			"graphical_session_recording": "on",
		},
		"allow_supply_host": false,
		"port_forward": {
			"_comment": "Tunneling settings",
			"port": "2222",
			"reuse_port": true
		},
		"connection" : {
			"_comment": "Connections settings per protocol - VNC",
			"protocol": "vnc",
			"port": "2222",
			"allow_supply_user": true,
			"administrative_credentials": "admin1",
			"launch_credentials": "user1",
			"recording_include_keys": true,
			"disable_copy": true,
			"disable_paste": true,
			"destination_host": "127.0.0.2",
			"destination_port": "2121",
			"sftp": {
			  "enable_sftp": true,
			  "sftp_resource": "Machine2",
			  "sftp_user_credentials": "sftp user2",
			  "sftp_root_directory": "/opt/sftp",
			  "sftp_upload_directory": "/opt/uploads",
			  "sftp_keepalive_interval": 12
			}
		}
	}
}
```
</details>
<details>
<summary>pam_data.resources.pamMachine (Telnet)</summary>

```json
{
	"type": "pamMachine",
	"title": "PAM Telnet Machine",
	"notes": "Telnet Machine1",
	"host": "127.0.0.1",
	"port": "3389",
	"ssl_verification" : true,
	"operating_system": "Windows",
	"instance_name": "InstanceName",
	"instance_id": "InstanceId",
	"provider_group": "ProviderGroup",
	"provider_region": "us-east1",
	"otp": "otpauth://totp/Example:alice3@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ExampleApp3",
	"attachments": [],
	"scripts": [],
	"pam_settings": {
		"options" : {
			"rotation": "on",
			"connections": "on",
			"tunneling": "on",
			"remote_browser_isolation": "on",
			"graphical_session_recording": "on",
			"text_session_recording": "on"
		},
		"allow_supply_host": false,
		"port_forward": {
			"_comment": "Tunneling settings",
			"port": "2222",
			"reuse_port": true
		},
		"connection" : {
			"_comment": "Connections settings per protocol - RDP",
			"protocol": "telnet",
			"port": "2222",
			"allow_supply_user": true,
			"administrative_credentials": "admin1",
			"launch_credentials": "user1",
			"recording_include_keys": true,
			"disable_copy": true,
			"disable_paste": true,
			"color_scheme": "gray-black",
			"font_size": "18",
			"scrollback": 5000,
			"username_regex": "regex: username",
			"password_regex": "regex: password",
			"login_success_regex": "regex: login success",
			"login_failure_regex": "regex: login failure"
		}
	}
}
```
</details>
<details>
<summary>pam_data.resources.pamMachine (Kubernetes)</summary>

```json
{
	"type": "pamMachine",
	"title": "PAM K8S Machine",
	"notes": "K8S Machine1",
	"host": "127.0.0.1",
	"port": "3389",
	"ssl_verification" : true,
	"operating_system": "Windows",
	"instance_name": "InstanceName",
	"instance_id": "InstanceId",
	"provider_group": "ProviderGroup",
	"provider_region": "us-east1",
	"otp": "otpauth://totp/Example:alice3@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ExampleApp3",
	"attachments": [],
	"scripts": [],
	"pam_settings": {
		"options" : {
			"rotation": "on",
			"connections": "on",
			"tunneling": "on",
			"remote_browser_isolation": "on",
			"graphical_session_recording": "on",
			"text_session_recording": "on"
		},
		"allow_supply_host": false,
		"port_forward": {
			"_comment": "Tunneling settings",
			"port": "2222",
			"reuse_port": true
		},
		"connection" : {
			"_comment": "Connections settings per protocol - K8S",
			"protocol": "kubernetes",
			"port": "2222",
			"allow_supply_user": true,
			"administrative_credentials": "admin1",
			"launch_credentials": "user1",
			"recording_include_keys": true,
			"color_scheme": "gray-black",
			"font_size": "18",
			"scrollback": 5000,
			"namespace": "namespace",
			"pod_name": "pod name",
			"container": "container name",
			"ignore_server_cert": true,
			"ca_certificate": "cert authority certificate\nline2",
			"client_certificate": "client certificate\nline2\n",
			"client_key": "client key\nline2"
		}
	}
}
```
</details>
<details>
<summary>pam_data.resources.pamDatabase</summary>

```json
{
	"pam_data": {
		"resources": [
			{
				"type": "pamDatabase",
				"title": "PAM MySQL Machine",
				"notes": "DB Machine1",
				"host": "127.0.0.1",
				"port": "13306",
				"use_ssl" : true,
				"database_id": "DatabaseId",
				"database_type": "mysql",
				"_comment": "database types: <postgresql|postgresql-flexible|mysql|mysql-flexible|mariadb|mariadb-flexible|mssql|oracle|mongodb>",
				"provider_group": "ProviderGroup",
				"provider_region": "us-east1",
				"otp": "otpauth://totp/Example:alice3@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ExampleApp3",
				"attachments": [],
				"scripts": [],
				"pam_settings": {
					"options" : {
						"rotation": "on",
						"connections": "on",
						"tunneling": "on",
						"remote_browser_isolation": "on",
						"graphical_session_recording": "on",
						"text_session_recording": "on",
						"ai_threat_detection": "off",
						"ai_terminate_session_on_detection": "off"
					},
					"allow_supply_host": false,
					"port_forward": {
						"port": "2222",
						"reuse_port": true
					},
					"connection" : {
						"protocol": "mysql",
						"_comment": "DB protocol types: <sql-server|postgresql|mysql|mariadb|oracle|mongodb|redis|elasticsearch|clickhouse|dynamodb>",
						"port": "2222",
						"allow_supply_user": true,
						"administrative_credentials": "admin1",
						"launch_credentials": "user1",
						"recording_include_keys": true,
						"disable_copy": true,
						"disable_paste": true,
						"color_scheme": "gray-black",
						"font_size": "18",
						"scrollback": 5000,
						"disable_csv_import": true,
						"disable_csv_export": true,
						"default_database": "db1"
					}
				},
				"users": []
			},
			{
				"type": "pamDatabase",
				"title": "PAM MongoDB Machine",
				"database_type": "mongodb",
				"host": "127.0.0.8",
				"port": "27017",
				"use_ssl": true,
				"users": [{"type": "pamUser","login": "pamuser2","password": "*****"}]
			}
		]
	}
}
```
</details>
<details>
<summary>pam_data.resources.pamDirectory</summary>

```json
{
	"pam_data": {
		"resources": [
			{
				"type": "pamDirectory",
				"title": "PAM Directory Machine",
				"notes": "Directory Machine1",
				"host": "127.0.0.1",
				"port": "3389",
				"use_ssl" : true,
				"domain_name": "MyDomain",
				"alternative_ips": ["127.0.0.1", "127.0.0.2"],
				"directory_id": "DirectoryId",
				"directory_type": "active_directory",
				"user_match": "UserMatch1",
				"provider_group": "ProviderGroup",
				"provider_region": "us-east1",
				"otp": "otpauth://totp/Example:alice3@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ExampleApp3",
				"attachments": [],
				"scripts": [],
				"pam_settings": {
					"options" : {
						"rotation": "on",
						"connections": "on",
						"tunneling": "on",
						"remote_browser_isolation": "on",
						"graphical_session_recording": "on",
						"text_session_recording": "on"
					},
					"allow_supply_host": false,
					"port_forward": {
						"port": "2222",
						"reuse_port": true
					},
					"connection" : {
						"_comment": "Connections settings per protocol - RDP",
						"protocol": "ssh",
						"port": "2222",
						"allow_supply_user": true,
						"administrative_credentials": "admin1",
						"launch_credentials": "user1",
						"recording_include_keys": true,
						"disable_copy": true,
						"disable_paste": true,
						"color_scheme": "gray-black",
						"font_size": "18",
						"scrollback": 5000,
						"public_host_key": "<Public Host Key (Base64)>",
						"command": "/bin/bash",
						"sftp": {
							"enable_sftp": true,
							"sftp_root_directory": "/tmp"
						}
					}
				},
				"users": []
			},
			{
				"type": "pamDirectory",
				"directory_type": "openldap",
				"host": "127.0.0.8",
				"port": "636",
				"use_ssl": true,
				"users": [{"type": "pamUser","login": "pamuser2","password": "*****"}]
			}
		]
	}
}
```
</details>
<details>
<summary>pam_data.resources.pamRemoteBrowser</summary>

```json
{
	"pam_data": {
		"resources": [
			{
				"type": "pamRemoteBrowser",
				"title": "RBI Hotmail",
				"notes": "PAM RBI User",
				"url": "https://bing.com",
				"otp": "otpauth://totp/Example:alice3@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ExampleApp3",
				"attachments": [],
				"pam_settings": {
					"options" : {
						"remote_browser_isolation": "on",
						"graphical_session_recording": "on"
					},
					"connection" : {
						"protocol": "http",
						"_comment": "RBI runs only on 'http' protocol",
						"recording_include_keys": true,
						"disable_copy": true,
						"disable_paste": true,
						"autofill_credentials": "rbi_hotmail_user1",
						"allow_url_manipulation": true,
						"allowed_url_patterns": "*.com\n*.org",
						"allowed_resource_url_patterns": "*.org\n*.gov",
						"autofill_targets": "autofil_target1\nautofil_target2",
						"ignore_server_cert": true,
						"session_persistence": "none",
						"_comment_session_persistence": "none | user | resource",
						"allow_file_uploads": true,
						"allow_file_downloads": true,
						"disable_audio": false,
						"audio_channels": 2,
						"_comment_audio_channels": "1 (mono) or 2 (stereo)",
						"audio_bps": 16,
						"_comment_audio_bps": "8 or 16",
						"audio_sample_rate": 44100
					}
				}
			},
			{
				"type": "pamRemoteBrowser",
				"title": "website1",
				"url": "https://127.0.0.1",
				"pam_settings": {
					"options" : { "remote_browser_isolation": "on" },
					"connection" : { "protocol": "http" }
				}
			}
		]
	}
}
```
</details>

- **Users** are defiend in `pam_data.users` - users that do not belong to a single machine are defined in `pam_data.users` These are records type: `login` or `pamUser` for NOOP rotation or shared across multiple machines _(ex. same user for ssh, vnc, rdp etc.)_
<details>
<summary>pam_data.users.login</summary>

```json
{
	"pam_data": {
		"users": [
			{
				"type": "login",
				"title": "rbi_hotmail_user1",
				"login": "user1@hotmail.com",
				"password": "*****",
				"otp": "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ExampleApp"
			}
		]
	}
}
```
</details>
<details>
<summary>pam_data.users.pamUser</summary>

```json
{
	"pam_data": {
		"users": [
			{
				"type": "pamUser",
				"title": "PAM User1 - general rotation",
				"notes": "PAM User1 Notes",
				"login": "pamuser1",
				"password": "*****",
				"private_pem_key": "-----BEGIN RSA PRIVATE KEY-----\n-----END RSA PRIVATE KEY-----",
				"distinguished_name": "User1 Distinguished Name",
				"connect_database": "user1_connect_db1",
				"managed" : true,
				"otp": "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ExampleApp",
				"attachments": ["/path/to/file1.txt", "/path/to/file.xls"],
				"scripts": [{"script_command": "pwsh.exe","file": "/path/to/script1.ps1","additional_credentials": ["admin2"]}],
				"rotation_settings": {
					"rotation": "general",
					"enabled": "on",
					"schedule": {"type": "on-demand"},
					"password_complexity": "32,5,5,5,5"
				}
			},
			{
				"type": "pamUser",
				"title": "PAM User2 - iam_user rotation",
				"login": "pamuser2",
				"password": "*****",
				"rotation_settings": {
					"rotation": "iam_user",
					"enabled": "on",
					"schedule": {"type": "CRON", "cron": "30 18 * * *" },
					"password_complexity": "32,5,5,5,5"
				}
			},
			{
				"type": "pamUser",
				"title": "PAM User3 - scripts_only rotation (NOOP)",
				"login": "pamuser3",
				"password": "*****",
				"rotation_settings": {
					"rotation": "scripts_only",
					"enabled": "on",
					"schedule": {"type": "on-demand"},
					"password_complexity": "32,5,5,5,5"
				}
			}
		]
	}
}
```
</details>
