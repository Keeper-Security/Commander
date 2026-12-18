# `property-file` — Property File records (variable groups and variables)

A **Property File** (`propertyFile`) record stores configuration variables, such as the contents of a `.env`
file, as **variable groups**, each holding ordered **variables** (a name, a value and an optional note). Keeper
Desktop can mount a property file as a real file on disk, and Universal Secret Sync can push it to a cloud
secret store.

Commander reads and writes these records in exactly the format the Keeper Vault (18.7.0 and later) uses, so a
record edited in Commander and one edited in the Vault are identical.

- **Alias:** `pf`
- **Related:** `record-add -rt propertyFile`, `nsf-record-add -rt propertyFile`, `get`, `pam universal-sync-run`

---

## Table of Contents

1. [Data model](#data-model)
2. [Commands](#commands)
3. [Importing files](#importing-files)
4. [Reading and exporting](#reading-and-exporting)
5. [record-add / record-update](#record-add--record-update)
6. [Legacy formats and `migrate`](#legacy-formats-and-migrate)
7. [Universal Secret Sync](#universal-secret-sync)
8. [Service Mode](#service-mode)

---

## Data model

The variables live in the record's single `keyValuePairs` field (in `fields`). Its value is a list of groups:

```json
{
  "type": "keyValuePairs",
  "value": [
    {
      "id": "Xk3sVb0mQ2mJ1pTqfL9e4A",
      "name": "Production",
      "pairs": [
        { "key": "DB_HOST", "value": "db.example.com", "notes": "primary" },
        { "key": "DB_PORT", "value": "5432", "notes": "" }
      ]
    }
  ]
}
```

| Element | Property | Rules |
|---|---|---|
| Group (the Vault code calls it a *block*) | `id` | Required, unique, generated once and **never changed**. Keeper Desktop mounts refer to groups by id. |
| | `name` | Free text, may be empty, **not unique**. |
| | `pairs` | Ordered list of variables. |
| Variable (*pair*) | `key` | Trimmed, non-empty, **unique within its group** (may repeat across groups). |
| | `value` | Any string, kept exactly (spaces included); may be empty. |
| | `notes` | Optional string. |

- A property file always holds **at least one group**; removing the last group leaves one empty group.
- The order of groups and of variables is significant (a Desktop mount writes them in record order).
- Other template fields are `oneTimeCode` and `fileRef` (attachments).
- Mount settings (file path, enabled, which groups) are stored by Keeper Desktop on the device, **not** in the
  record, so Commander does not manage them. Because Commander never changes a group id, existing mounts keep working.
- When a record changes from `propertyFile` to another type, the field moves to `custom` (so the variables
  survive a change back), as in the Vault.

## Commands

Groups are selected with `-g/--group`, by **id** or by a **name that is unique** in the record. Without
`--group` the first group is used, as in the Vault import. An ambiguous name is an error that lists the
matching ids. `--expected-revision` makes an edit fail without changes if the record changed in the meantime.

| Command | What it does |
|---|---|
| `property-file list RECORD [--format json]` | Groups with their id, name and variable count |
| `property-file get RECORD [-g GROUP] [--format table\|json\|env\|properties] [--unmask] [--output FILE]` | Show or export variables |
| `property-file create TITLE [--folder F] [--group-name N] [--file PATH] [KEY=VALUE ...] [--note KEY=NOTE]` | New record with one group (classic or Nested Share folder) |
| `property-file set RECORD [-g GROUP] KEY=VALUE ... [--note KEY=NOTE]` | Add variables or change values/notes; other variables are untouched, new ones go last |
| `property-file unset RECORD [-g GROUP] KEY ...` | Delete variables |
| `property-file rename-key RECORD [-g GROUP] OLD NEW` | Rename a variable, keeping value, note and position |
| `property-file group-add RECORD [--name N] [--file PATH] [KEY=VALUE ...]` | Add a group (prints its id) |
| `property-file group-rename RECORD -g GROUP --name N` | Rename a group (id unchanged) |
| `property-file group-remove RECORD (-g GROUP \| --all)` | Delete groups |
| `property-file import RECORD --file PATH [-g GROUP \| --new-group [N]] [--mode replace\|merge\|append] [--remove-key K] [--on-conflict P]` | Import local files |
| `property-file resolve-duplicates RECORD [-g GROUP] --keep first\|last` | Keep one value per name that repeats with different values |
| `property-file migrate RECORD [--dry-run]` | Convert legacy-format variables into groups |

Values may be given as `$BASE64:<base64>` for characters that are awkward on a command line.

```bash
property-file create "Payments API" --folder Shared/Apps --group-name production --file ./prod.env
property-file group-add "Payments API" --name staging --file ./staging.env
property-file set "Payments API" -g staging LOG_LEVEL=debug --note LOG_LEVEL="temporary"
property-file unset "Payments API" -g staging FEATURE_X
property-file get "Payments API" -g production --format env --output ./prod.env
```

## Importing files

`import`, `create --file` and `group-add --file` read `.env`, `.properties`, `.json`, `.yaml`/`.yml` and `.toml`
files (format from the file name or `--format`) using the same rules as the Keeper Vault:

| Format | Rules |
|---|---|
| `.env` | `KEY=value`; `export` is stripped; quoted values may span lines; `#` lines directly above a key become its note |
| `.properties` | `java.util.Properties` rules (`=`, `:` or space separator, `\` continuation, escapes); `#`/`!` lines become notes |
| `.json` | An object (nested objects become `a.b`; arrays and `null` are not imported) or an array of `{key\|label\|name, value, notes}`; `//` and `/* */` comments allowed |
| `.yaml` | First document only; nested mappings become `a.b`; every value kept as written (`007` stays `007`); lists not imported; comments directly above a key become its note |
| `.toml` | Tables and dotted keys become `a.b`; values kept as written; arrays and `[[array tables]]` not imported; comments directly above a key become its note |

The Keeper Vault imports in two ways, and Commander offers both. No variable is ever moved out of its group
or masked differently because of its name.

**`--mode replace` / `--mode merge`: the Vault's programmatic import** (used by Keeper Desktop / keeper-mcp).
All-or-nothing: if any line cannot be imported or a name repeats, nothing is saved and the errors are listed by
line (never with values). Limits: 512 KiB per file, 10,000 variables per group. One file.

- `replace` (default): the group holds exactly the file's variables.
- `merge`: variables with the same name are updated in place and new names are added at the end;
  `--remove-key` also deletes names (a name cannot be both imported and removed).

**`--mode append`: the Vault's import dialog.** `--file` may be repeated; files are read in order. Lines the
parser cannot use are skipped and reported (by line, never with values); a file that is empty, looks like
HTML/XML or has nothing importable fails the import. The variables are added after the group's existing ones:

- A name that already holds the same value (compared ignoring surrounding spaces), or that repeats in the
  files with the same value, is added once and nothing is asked; an existing variable keeps its note.
- A name with a different value is a conflict. The Vault asks; Commander fails and lists the names unless
  `--on-conflict keep-existing` (the group's value, or the first one in the files) or `--on-conflict
  keep-imported` (the last value in the files) is given. A resolved variable moves to the end of the group,
  as in the Vault.

### Repeated names

The Vault editor saves a group only when no name repeats with a different value; a repeat with the same value
as the first one is dropped on save, names are trimmed and rows without a name are removed. Commander applies
the same rules whenever it edits a group (`set`, `unset`, `rename-key`, `import --mode append`,
`keyValuePairs=$JSON:`). A group that already holds conflicting repeats (for example written by another tool) can
be fixed with `property-file resolve-duplicates --keep first|last`, or by `set NAME=VALUE` (which sets every row
of that name) or `unset NAME`.

## Reading and exporting

- `get RECORD` (text) shows each group and its variables, with values masked unless `--unmask` (as in the Vault).
  `get --format json` returns the stored groups including ids.
- `property-file get --format json` prints the groups as JSON; `--format env` or `--format properties`
  produces a file the Vault parsers read back to the same variables and notes. Without `--group`, env and
  properties output combines every group in record order, like a Keeper Desktop mount.
- `--output FILE` writes the export to a file readable only by the current user.

## record-add / record-update

`record-add -rt propertyFile` (and `nsf-record-add`) creates the `keyValuePairs` field with one empty group.
The field can be set as a whole with JSON:

```bash
record-add -rt propertyFile -t "App" keyValuePairs='$JSON:[{"name": "prod", "pairs": [{"key": "PORT", "value": "443"}]}]'
record-add -rt propertyFile -t "App" keyValuePairs='$JSON:{"PORT": "443", "db": {"host": "h"}}'
record-update -r "App" keyValuePairs=      # clears every group (one empty group remains)
```

`keyValuePairs=$JSON:` **replaces every group**; groups given without an `id` get a new one (which breaks any
Desktop mount of the old group). Use the `property-file` commands to change single groups or variables.

## Legacy formats and `migrate`

Earlier tools stored property file variables in formats the Vault 18.7 does not show:

1. A `text` field labelled `keyValuePairs` holding JSON text (written by earlier Commander builds).
2. A `keyValuePairs` field holding flat `{key, value, notes}` entries instead of groups.

Commander never rewrites or drops this data on its own. `get` and `list` point it out, and the `property-file`
edit commands refuse to change such a record until `property-file migrate RECORD` converts the legacy
variables into a group (use `--dry-run` to see what would change).

## Universal Secret Sync

The Keeper Gateway builds the cloud secret from a property file's variables; how it does so is defined by the
gateway. Records the gateway cannot sync are reported as skipped. `pam universal-sync-run` (dry run) and
`pam universal-sync-config list -n` show each skipped record with its reason and reason code, for example
`gateway_kdnrm_uss_invalid_property_file_json`.

## Service Mode

Local file paths are not accepted in Service Mode: `--file` must be an uploaded request file and `--output`
cannot name a host path, as with every other command.
