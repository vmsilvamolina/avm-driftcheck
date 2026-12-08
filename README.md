# avm-driftcheck

Detects when Bicep code overrides an [Azure Verified Module (AVM)](https://azure.github.io/Azure-Verified-Modules/)'s security defaults with a less secure value.

AVM modules ship with reasonable security defaults (e.g. `minimumTlsVersion = 'TLS1_2'`, `allowBlobPublicAccess = false` on the storage-account module). Nothing today flags it when a caller silently overrides one of those defaults with something less secure. Existing scanners (Checkov, tfsec, PSRule.Rules.Azure) don't do this specific diff — they check the deployed/compiled template against fixed rules, not against the *module's own declared defaults* at the pinned version.

## Install

Requires the [Bicep CLI](https://learn.microsoft.com/en-us/azure/azure-resource-manager/bicep/install) (`bicep`) or the Azure CLI with the Bicep extension (`az bicep`) on your `PATH`.

```sh
go install github.com/vmsilvamolina/avm-driftcheck/cmd/avm-driftcheck@latest
```

## Usage

```sh
avm-driftcheck path/to/main.bicep        # one file
avm-driftcheck infra/                    # every *.bicep under a directory
avm-driftcheck main.bicep modules/       # any mix of files and directories
```

Directories are searched recursively, skipping hidden directories (such as `.git`) and `node_modules`. A file that fails to compile is reported and the remaining files are still checked.

Given a file that overrides `avm/res/storage/storage-account`'s `allowBlobPublicAccess` default:

```bicep
module sa 'br/public:avm/res/storage/storage-account:0.14.3' = {
  name: 'saDeployment'
  params: {
    name: 'mystorageacct01'
    allowBlobPublicAccess: true
  }
}
```

```
$ avm-driftcheck main.bicep
[DRIFT] main.bicep:1 saDeployment (avm/res/storage/storage-account): allowBlobPublicAccess = true, module default is false - allows anonymous public read access to blobs
error: 1 drift finding(s)
```

Exit code is non-zero when drift is found or a file could not be checked, so it can gate CI. Pass `--format sarif` to get a [SARIF 2.1.0](https://sarifweb.azurewebsites.net/) report instead, for PR annotations via GitHub code scanning.

## GitHub Action

```yaml
- uses: vmsilvamolina/avm-driftcheck@v0
  with:
    path: infra   # files or directories, space/newline-separated; defaults to the repo root
```

Runs the check, uploads the SARIF output, and fails the job if drift is found — annotations show up directly on the PR diff. See `action.yml`.

## Scope (v1)

- Bicep only (Terraform support is a later milestone).
- Curated list of security-relevant parameters per module type. Currently covered: `avm/res/storage/storage-account`, `avm/res/key-vault/vault`, `avm/res/sql/server`, `avm/res/container-registry/registry`, `avm/res/web/site`, `avm/res/document-db/database-account`, `avm/res/container-service/managed-cluster`, `avm/res/db-for-postgre-sql/flexible-server`, `avm/res/db-for-my-sql/flexible-server`, `avm/res/event-hub/namespace`, `avm/res/service-bus/namespace`, `avm/res/api-management/service`. See `internal/rules`.
- Does not judge whether an AVM module's own default is secure enough — only flags when a caller's value is less secure than the module's declared default.
- Object parameters can be checked per field (e.g. `authConfig.passwordAuth` on PostgreSQL). Because a caller's object replaces the module default wholesale, leaving a field out is also flagged when Azure's own default for it is insecure.
- Only modules referenced via the public Bicep registry alias (`br/public:avm/...`). Plain, conditional (`if`), and loop (`for`) module declarations are supported, with or without an explicit `name:`. For loops, only parameter values that are literal across all iterations can be checked.

## How it works

`avm-driftcheck` compiles your Bicep file with the official Bicep CLI, which inlines each referenced AVM module's full template — including its declared parameter defaults — into the resulting ARM JSON. It matches that against the module declarations in your source to see which AVM module + version each compiled resource came from, then checks your explicit parameter values against a curated list of security-relevant defaults for that module. See `internal/analyze` for the pipeline.

## Development

```sh
go test ./...
go vet ./...
```
