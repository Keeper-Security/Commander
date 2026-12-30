# `pam cloud entitlement` — Entitlement Definitions on PAM Cloud Records

An entitlement is configured on a PAM Cloud record (`pamCloudResource`): a cloud service, the highest access level a request can be approved at, which of the service's resources, and whether a request made by an AI agent may be granted it. When an entitlement workflow on the record starts, the Gateway grants the approved entitlements by id, at the approved levels, reading what each one grants from the record. Entitlements are granted on AWS.

- **Alias:** `pam cloud e`
- **Sub-commands:** `list` (`l`), `add` (`a`), `edit` (`e`), `remove` (`rm`)
- **Record:** a PAM Cloud record linked to a PAM Configuration (`pam rbi edit --record <record> --configuration <config>`). Any other record type is refused.

---

## Table of Contents

1. [Definition Format](#definition-format)
2. [Rules](#rules)
3. [list](#list)
4. [add](#add)
5. [edit](#edit)
6. [remove](#remove)
7. [Storage](#storage)

---

## Definition Format

```json
{
  "id": "s3-builds",
  "name": "Build bucket",
  "service": "s3",
  "accessLevel": "write",
  "resourceSelector": {
    "tags": [{"key": "env", "values": ["dev"]}],
    "names": ["builds", "arn:aws:s3:::logs-*"],
    "exclude": ["builds-secret"]
  },
  "aiAgentAccess": "blocked",
  "aiContext": "CI build artifacts"
}
```

| Field | Meaning |
|---|---|
| `id` | 1 to 64 characters, unique on the record. Requests and approvals name the entitlement by its id. |
| `name` | Display name. Optional. |
| `service` | AWS service prefix (`s3`, `ec2`, `dynamodb`, ...). |
| `accessLevel` | `read`, `write` or `admin`: the highest level a request can be approved at. Levels are cumulative. `admin` includes permissions management (bucket policies, KMS grants), which can leave access behind after the grant ends. |
| `resourceSelector.allResources` | `true` for every resource of the service. Cannot be combined with `tags` or `names`. |
| `resourceSelector.tags` | Resources carrying **all** of these tags, each with one of its `values` (any value when `values` is empty). |
| `resourceSelector.names` | Resource names or ARNs. IAM wildcards are allowed. For EC2, select by the `Name` tag. |
| `resourceSelector.exclude` | Names or ARNs taken out of the selection. |
| `aiAgentAccess` | `allowed` or `blocked`: whether a request an AI agent made may be granted this entitlement. Without it, `read` is allowed and `write` and `admin` are blocked. |
| `aiContext` | Guidance for the AI agent. It grants nothing. |

## Rules

Commander refuses a definition the Gateway would refuse when it grants it, so the error shows up when the definition is saved:

- `resourceSelector` must choose: `allResources: true`, or `tags` and/or `names`. An empty selector, `exclude` alone, or `allResources` with `tags` or `names` is refused.
- Unknown fields are refused, in the definition, in `resourceSelector` and in a tag, so a misspelt `exclude`, `values` or `aiAgentAccess` cannot widen a grant.
- `iam`, `sts`, `organizations`, `account`, `sso`, `sso-directory`, `identitystore` and `rolesanywhere` are refused. User directories (`cognito-idp`, `cognito-identity`, `cognito-sync`, `ds`, `ds-data`, `identitystore-auth`, `license-manager-user-subscriptions`, `signin`, `sso-oauth`, `workmail`) take only `read`.
- At most 50 tags, each with at most 20 values of up to 256 characters (tag keys up to 128); at most 200 `names` and 200 `exclude` entries of up to 1,024 characters each.
- All definitions of a record are stored together in one graph edge of at most 65,507 bytes of JSON, which can be less than the per-field limits allow.

## list

```
pam cloud entitlement list <record> [--format table|json]
```

Shows the definitions. The table shortens long selections and the AI context; `--format json` prints the definitions as stored on the record.

```
My Vault> pam cloud entitlement list "AWS Prod"
```

## add

```
pam cloud entitlement add <record> --id ID --service SERVICE --access-level read|write|admin
                              (--all-resources | --tag KEY[=VALUE] ... | --resource NAME_OR_ARN ...)
                              [--exclude NAME_OR_ARN ...] [--name NAME]
                              [--ai-agent-access allowed|blocked|default] [--ai-context TEXT]
pam cloud entitlement add <record> --file FILE
```

| Option | Field |
|---|---|
| `--id`, `-i` | `id` |
| `--name`, `-n` | `name` |
| `--service`, `-s` | `service` (stored in lower case) |
| `--access-level`, `-l` | `accessLevel` |
| `--all-resources`, `-a` | `resourceSelector.allResources` |
| `--tag`, `-t` | `resourceSelector.tags`. `KEY` matches any value; `KEY=VALUE` repeated for the same key adds values. |
| `--resource`, `-r` | `resourceSelector.names` |
| `--exclude`, `-x` | `resourceSelector.exclude` |
| `--ai-agent-access` | `aiAgentAccess`; `default` leaves it out |
| `--ai-context` | `aiContext` |
| `--file` | A JSON file with a list of definitions, `{"entitlements": [...]}`, or one definition. Every definition in it is added. |

An id that is already on the record is refused.

```
My Vault> pam cloud entitlement add "AWS Prod" --id s3-builds --name "Build bucket" --service s3 \
            --access-level write --resource builds --resource "arn:aws:s3:::logs-*" --tag env=dev \
            --exclude builds-secret --ai-context "CI build artifacts"
My Vault> pam cloud entitlement add "AWS Prod" -i ec2-read -s ec2 -l read --all-resources
My Vault> pam cloud entitlement add "AWS Prod" --file entitlements.json
```

## edit

```
pam cloud entitlement edit <record> <id> [options]
pam cloud entitlement edit <record> --file FILE
```

Changes one definition. Options that are not given keep their values. The options are those of `add`, with these differences:

- `--tag`, `--resource` and `--exclude` replace that part of the selection. `--tag` or `--resource` turns `allResources` off; `--all-resources` removes the tags and names.
- `--clear-tags`, `--clear-resources` and `--clear-exclude` remove that part of the selection.
- `--name ""` and `--ai-context ""` remove the field; `--ai-agent-access default` removes `aiAgentAccess`.
- The id cannot be changed: remove the definition and add it with the other id.

With `--file`, the definitions in the file replace every definition on the record; definitions that are not in the file are removed.

```
My Vault> pam cloud entitlement edit "AWS Prod" s3-builds --access-level read --ai-agent-access allowed
My Vault> pam cloud entitlement edit "AWS Prod" s3-builds --resource builds --clear-tags
My Vault> pam cloud entitlement edit "AWS Prod" --file entitlements.json
```

## remove

```
pam cloud entitlement remove <record> <id> [<id> ...]
```

Removes the definitions. An id that is not on the record is refused and nothing is removed. A request for a removed id is denied; access granted from it ends when its workflow ends.

```
My Vault> pam cloud entitlement remove "AWS Prod" s3-builds
```

## Storage

The definitions are stored in the PAM graph, on the record's vertex, in a DATA edge at path `entitlements`, as a JSON list encrypted with the record key (AES-256-GCM), the same way as the record's JIT settings. The Gateway reads them from there. Writing them sends only that edge, and the record's `meta` edge again with its content unchanged, so it stays the newest DATA edge; JIT settings, KeeperAI settings, links and access rules are not touched.

`pam project import` and `pam project extend` take the same definitions in `pam_settings.options.entitlements` of a `pamCloudResource` (see the PAM import README, Note 21).
