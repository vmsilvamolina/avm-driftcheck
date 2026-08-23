# avm-driftcheck

Detects when Bicep/Terraform code overrides an [Azure Verified Module (AVM)](https://azure.github.io/Azure-Verified-Modules/)'s security defaults with a less secure value — or when a pinned module version has drifted from current guidance.

AVM modules ship with reasonable security defaults (e.g. `minimumTlsVersion = 'TLS1_2'`, `allowBlobPublicAccess = false` on the storage-account module). Nothing today flags it when a caller silently overrides one of those defaults with something less secure. Existing scanners (Checkov, tfsec, PSRule.Rules.Azure) don't do this specific diff — they check the deployed/compiled template against fixed rules, not against the *module's own declared defaults* at the pinned version.

## Status

Early development. Currently: a parser that extracts top-level parameter declarations (name, type, default) from an AVM module's `main.bicep` source. See `internal/avmparser`.

## Scope (v1)

- Bicep only (Terraform support is a later milestone).
- Curated list of security-relevant parameters per module type, starting with `avm/res/storage/storage-account`, `avm/res/key-vault/vault`, `avm/res/sql/server`.
- Does not judge whether an AVM module's own default is secure enough — only flags when a caller's value is less secure than the module's declared default.

## Development

```sh
go test ./...
go vet ./...
```
