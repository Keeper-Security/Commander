# Commander support for Thycotic (Delinea) Secret Server

Commander supports importing secrets from Thycotic Secret Server (now known as Delinea Secret Server) into Keeper, with advanced features for permissions, team management, user provisioning, and NSF ACL support.

## Features

- **Nested Share Folders (NSF) with ACL**: Delinea folder and secret-level permissions map to documented NSF roles (viewer, share-manager, content-manager, full-manager)
- **Restricted Secrets Support**: Automatically handles restricted secrets that require checkout permissions
- **User Migration**: Optional user provisioning from Thycotic to Keeper enterprise
- **Team Creation and Assignment**: Create Keeper teams and assign users from Thycotic groups
- **Secret-Level Permissions**: Map Thycotic secret permissions to Keeper shared records with full permission mapping
- **Selective Import**: Choose specific folders to import or import all secrets
- **Interactive Folder Selection**: Browse and select folders interactively during import
- **Bulk Permission Loading**: Efficient loading of secret permissions with worker pool for parallel processing
- **Rate Limit Handling**: Automatic retry on rate limits (HTTP 429) with exponential backoff
- **Error Handling**: Comprehensive error reporting and skipped records summary
- **Group Lookup**: Handles missing groups and complex group hierarchies
- **Domain Rewriting**: Optional email domain migration (--old-domain/--new-domain)

## Installation

Install Commander from the [repository root README](../../../README.md#linux--python-using-pip) (pip package or source with `requirements.txt`).

## Starting Commander

Commands below are run from the **Keeper Commander interactive shell**, not from your OS shell directly.

1. Install and log in to Commander (see [Starting Commander](../../../README.md#starting-commander)).
2. Launch the shell:

```bash
keeper shell
```

3. At the vault prompt (for example `My Vault>`), run `import`, `download-membership`, and related commands.

For a list of all Commander commands: `keeper help`.

## Environment variables (optional)

You can pre-set Delinea connection details instead of typing them at prompts. Environment variables are used when the import command does not supply a URL or when `download-membership` / other Thycotic plugins connect without inline credentials:

| Variable | Description |
|----------|-------------|
| `KEEPER_THYCOTIC_URL` | Secret Server base URL or tenant (for example `https://tenant.secretservercloud.com/` or `tenant`) |
| `KEEPER_THYCOTIC_USER` | Delinea username |
| `KEEPER_THYCOTIC_PASSWORD` | Delinea password |

If variables are unset, Commander prompts for URL, username, and password. Two-factor authentication still prompts interactively for a **Time-based One-Time Password (TOTP)** code when required.

## Usage

### Basic Import

Import all secrets from Thycotic Secret Server:

```bash
My Vault> import --format=thycotic https://<tenant>.secretservercloud.com
```

This will prompt for:

- **Username**: Your Thycotic username (unless `KEEPER_THYCOTIC_USER` is set)
- **Password**: Your Thycotic password (unless `KEEPER_THYCOTIC_PASSWORD` is set)
- **TOTP code**: If two-factor authentication is enabled

### Import to Nested Share Folders (NSF) with Full ACL

Import Delinea folders and secrets into Keeper NSF with automatic permission mapping:

```bash
My Vault> import --format=thycotic --nsf user@https://delinea.company.com/ --add-users --add-teams
```

This creates:
- NSF folder structure matching Delinea
- NSF folder-level permissions from Delinea folder ACL
- Direct record shares for secret-level permission overrides
- Team membership from Delinea groups

**With domain rewriting:**

```bash
My Vault> import --format=thycotic --nsf user@https://delinea.company.com/ --add-users --add-teams \
  --old-domain=delinea.com --new-domain=keeper.com
```

### Import Specific Folders

Import secrets from **one** folder, matched by **folder name** (case-insensitive). This flag does not accept a comma-separated list of multiple folders.

```bash
My Vault> import --format=thycotic --filter-folder=finance https://<tenant>.secretservercloud.com
```

Use [interactive folder selection](#interactive-folder-selection) or run separate imports if you need multiple folders.

### Interactive Folder Selection

Browse and select folders interactively:

```bash
My Vault> import --format=thycotic https://<tenant>.secretservercloud.com
# Then choose folders from the interactive menu
```

### Import with User Migration

Provision Thycotic users as Keeper enterprise users before importing secrets:

```bash
My Vault> import --format=thycotic --add-users https://<tenant>.secretservercloud.com
```

**Dry run**: Preview users to be created without creating them. This step only lists users; it does **not** read secret values and does **not** perform Delinea checkout.

```bash
My Vault> import --format=thycotic --add-users --dry-run https://<tenant>.secretservercloud.com
```

### Import with Team Creation

Create Keeper teams based on Thycotic groups and assign users:

```bash
My Vault> import --format=thycotic --add-users --add-teams https://<tenant>.secretservercloud.com
```

**Dry run**: Preview teams and user assignments without creating them:

```bash
My Vault> import --format=thycotic --add-users --add-teams --dry-run https://<tenant>.secretservercloud.com
```

### Import with Secret-Level Permissions

Import secret permissions as Keeper shared records:

**Prerequisite**: Thycotic users must already exist in Keeper before permissions can be applied. Provision them first (see [Import with User Migration](#import-with-user-migration)).

```bash
My Vault> import --format=thycotic https://<tenant>.secretservercloud.com
My Vault> download-membership --source=thycotic shared_folder_membership.json
My Vault> apply-membership shared_folder_membership.json
```

Download membership and apply permissions separately (parallel permission reads; see [Worker pool for permission loading](#worker-pool-for-permission-loading)):

```bash
My Vault> download-membership --source=thycotic --workers=4 shared_folder_membership.json
My Vault> apply-membership --full-sync shared_folder_membership.json
```

When `--workers` is omitted, **`download-membership` defaults to 4 workers** (valid range 1–16).

### Advanced Options

| Option | Description |
|--------|-------------|
| `--secret-ids` | Comma-separated list of specific secret IDs to import |
| `--folder` | Import into a separate Keeper folder |
| `--show-skipped` | Display records that could not be imported (always enabled for Thycotic imports) |
| `--add-users` | Provision Thycotic users as Keeper enterprise users |
| `--add-teams` | Create Keeper teams based on Thycotic groups and assign users |
| `--dry-run` | Preview changes without making them |
| `--old-domain` / `--new-domain` | Rewrite email domains in permission data |
| `--nsf` | Import into Nested Share Folders with ACL support |

The `import` command does **not** define `--verbose` or `--debug`. For detailed API traces, configure Python logging (for example `logging.DEBUG` on the `keepercommander` logger) before starting Commander.

## Features in Detail

### Restricted Secrets

Thycotic Secret Server restricts access to certain secrets. To import restricted secrets:

1. Your Thycotic user account must have the **"View Restricted Secret"** permission
2. During **secret import** (not during `--add-users` dry run), Commander reads each secret as follows:
   - Try a normal `GET` of the secret (and sensitive fields)
   - If that fails, **retry the same request with checkout query parameters** (`autoCheckout`, `autoCheckIn`, `autoComment`) so Delinea checks the secret out for the API read, then checks it back in

This checkout behavior applies only when loading secret content for import.
Membership export uses `GET /api/v2/secrets` to list secret summaries (name, folder, inheritsPermissions) without reading secret values.

No extra flags are required on the import command.

### User Migration

Use `--add-users` flag to:

1. Fetch Thycotic users from the tenant
2. Create matching Keeper enterprise users (pre-activated)
3. Then proceed with secret import

Users are matched by email address. Existing Keeper users are skipped.

Features:

- Automatic email extraction from multiple sources
- Name fallback to username if not available
- Inactive user handling
- Application account filtering

### Team Creation

Use `--add-teams` flag to:

1. Create Keeper teams from Thycotic groups
2. Assign users to teams based on group membership
3. Handle nested groups and complex hierarchies

Features:

- Automatic team naming from group names
- User assignment based on group membership
- Duplicate prevention (case-insensitive)
- Missing group handling

### Secret-Level Permissions

Create shared records with proper permissions mapping:

1. Import secrets normally
2. Run `download-membership --source=thycotic` to export permission mappings
3. Run `apply-membership` to create shared records with proper permissions

Supported permissions:

- View
- Manage Records
- Manage Users
- Transfer Records (owner only)

Features:

- Folder path normalization (both `/` and `\` separators)
- Record deduplication in multiple folders
- User detail caching for efficiency
- Graceful handling of missing roles (logs which roles cannot be mapped)
- Per-user result reporting (created, existing, invalid, failed)

### NSF ACL Support

When importing with `--nsf`, Delinea permissions are intelligently mapped to NSF roles:

#### Role Mapping

Delinea roles map to documented Keeper NSF roles only (no requestor, which has no UI equivalent). The folder role and the record role are mapped separately.

**Folder role** (from the Delinea *Folder Permissions* column only):

| Delinea Folder | NSF Folder Role |
|---|---|
| Owner | full-manager |
| Edit | content-manager |
| Add Secret | content-manager |
| View | viewer |

**Record role** (from the Delinea *Secret Permissions* column):

| Delinea Secret | NSF Record Role |
|---|---|
| Owner | full-manager |
| Edit | content-manager |
| View | viewer |
| List | viewer |

Where the record role comes from:
- **Secret inherits permissions** (`enableInheritPermissions: true` on `/v1/secrets/{id}` or `/v2/secrets/{id}`): the secret role on the folder's ACL (the folder that grants access, or its nearest ancestor with its own permissions)
- **Secret does not inherit** (`enableInheritPermissions: false`): the secret's own permissions (`/v1/secret-permissions`). If the flag is missing, the secret is treated as not inheriting.
- **Secret with no folder**: the secret's own permissions

**Direct record shares** are created only when a user's record role differs from the role they get on the record's Keeper folder, or when the user has no folder role (not on the folder, or the secret has no folder). The record stays in its folder; Keeper applies the record-level role over the folder role. Group members covered by a team folder grant are compared at the team's role, and the importing user is never shared to.

**Narrowed secret ACL (auto-isolated):** Keeper NSF cannot deny or lower access on a single record while the principal still has the folder role. If a secret **removes** a folder principal, **lowers** their role, or its permissions cannot be read, the importer moves that secret into a top-level shared folder named `<original folder> - Restricted` (with ` #2`, ` #3` suffixes when needed). That includes inherit-on folder rows such as Owner/View, where the folder role stays higher than the secret role. The Restricted folder is granted only the effective secret ACL. Secrets that only add access stay in the original folder with direct record shares. Secrets that share the same narrowed ACL reuse one Restricted folder. The import report lists each isolated secret and its Restricted folder.

Example: folder Edit + secret Edit gives content-manager on the folder and no record share. Folder View + secret Edit stays in the original folder and gets a content-manager record share.

**Note:** The Keeper web vault also lists a directly shared record at the root of the recipient's My Vault when they can see its folder too.

#### What Gets Created

1. **Folder-level permissions**: Delinea folder permissions become NSF folder role grants
2. **Record-level permissions**: Direct record shares where the secret role differs from the folder role
3. **Team expansion**: Delinea groups expand to Keeper team membership
4. **Domain rewriting**: Optional email domain migration for all permissions

### Performance Optimization

#### Worker Pool for Permission Loading

Reading permissions from Delinea (`download-membership`) can use a configurable worker pool for parallel fetches. The **`import` command does not use this worker pool**—only membership download (and related permission bulk loading in that flow).

```bash
My Vault> download-membership --source=thycotic --workers=4 memberships.json
```

- **Default**: 4 workers when `--workers` is omitted
- **Range**: 1–16 workers
- **`--workers=1`**: Sequential (no parallelization)
- **Queue limit**: At most `workers * 2` requests queued at a time
- **Results order**: Preserved in output

See also [Import with Secret-Level Permissions](#import-with-secret-level-permissions) for a typical `--workers` example.

#### Bulk Permission Endpoint

Efficient permission loading:

- One bulk GET to `/v1/secret-permissions` (no secretId filter)
- Groups results by secretId
- Falls back to per-secret requests if bulk call fails

#### Rate Limit Handling

Automatic retry on rate limits:

- Exponential backoff (5s base: 5s, 10s, 20s) is **always** applied on HTTP 429
- If a `Retry-After` header is present (capped at 300s), the wait uses the **longer** of `Retry-After` and the current backoff delay
- Maximum 3 retry attempts per request

## Error Handling

The import process continues even if individual items fail. Summary reports show:

**Skipped Secrets**: Secrets that could not be imported (with error details)

**Skipped Fields**: Individual fields that could not be imported (with specific reasons)

**Skipped Users**: Users that could not be created (with error details)

**Unmapped Roles**: Thycotic roles that don't map to Keeper (logged with affected secret count)

Use `--show-skipped` to display error tables after import completes.

## Troubleshooting

### Connection Errors

If you see connection timeouts:

- Verify Thycotic URL is accessible from your network
- Check firewall/proxy settings
- Verify authentication credentials
- Check network latency to Thycotic server

### Permission Denied

Ensure your Thycotic user has:

- "View Secret" permission on secrets to import
- "View Restricted Secret" permission for restricted secrets
- "View Group" permission if using `--add-users` or `--add-teams`
- API access enabled

### 2FA Failures

If TOTP authentication fails:

- Ensure your authenticator app is synchronized with server time
- Verify the TOTP code is entered within 30 seconds
- Re-run the import command if the code expires

### Rate Limiting

If you see "HTTP 429" errors:

- Import is automatically retrying with backoff
- Consider reducing `--workers` if downloading memberships
- Spread imports across multiple runs if needed

### Missing Groups

If groups don't appear in team creation:

- Verify the Thycotic user has "View Group" permission
- Check that groups contain members
- Review error logs for specific missing groups

### NSF Permissions Not Applied

- Verify `--nsf` flag is used in import command
- Check that users exist in Keeper before importing with `--add-users`
- Run `--dry-run` to preview what permissions would be granted
- Check logs for "Granted N NSF folder permission(s)" success message

## Performance Notes

- Import speed depends on:
  - Number of secrets being imported
  - Number of users and groups (if using `--add-users` or `--add-teams`)
  - Number of permission mappings (if downloading membership)
  - Network latency to Thycotic server
  - File attachment sizes
  - Whether restricted secrets require retry with checkout
  - Worker pool size (for membership download only; default 4)
- Large imports may take several minutes
- The import process logs progress every 10 secrets
- Permission loading uses bulk endpoints for efficiency
- NSF permission grants are batched (100 folder grants per API call, 1000 record grants per call)

## Supported Delinea Secret Server Versions

Tested with Delinea Secret Server 10.x and later versions.

## Limitations

- **Secrets with Approval or Double Lock Policies**: Secrets requiring approval or protected by double lock policies cannot be imported. Request approval in Thycotic Secret Server or disable the double lock policy before importing.

- **Custom Secret Roles**: Custom Thycotic roles cannot be auto-mapped to Keeper permissions. Only standard roles are supported.

- **User and Team Creation with Reserved Domain**: Users and teams can only be created with email addresses from a reserved domain configured in Keeper. Emails with other domains will be skipped during `--add-users` or `--add-teams` operations.

## API Endpoints Used

The import uses the following Thycotic Secret Server API endpoints:

- `GET /api/v1/users` - List users
- `GET /api/v1/users/{id}` - Get user details
- `GET /api/v1/groups` - List groups
- `GET /api/v1/groups/{id}/users` - Get group members
- `GET /api/v1/secrets/lookup` - Secret ids for import (with folder/restriction filters)
- `GET /api/v2/secrets` - Secret summaries for membership (name, folder, inheritsPermissions; no checkout)
- `GET /api/v1/secrets/{id}` - Get secret (with checkout parameters if needed)
- `GET /api/v1/secrets/{id}/fields/{slug}` - Get secret field (with checkout parameters if needed)
- `GET /api/v1/secret-permissions` - Get permissions (bulk or per-secret)
