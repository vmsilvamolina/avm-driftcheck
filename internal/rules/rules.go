// Package rules holds the curated list of security-relevant AVM module
// parameters this tool knows how to check, and the drift evaluation logic.
package rules

import (
	"encoding/json"

	"github.com/vmsilvamolina/avm-driftcheck/internal/compiled"
)

// Rule defines, for one security-relevant parameter of one AVM module,
// which raw JSON-encoded value(s) count as insecure.
type Rule struct {
	ModulePath string
	Param      string
	Insecure   []string // JSON-encoded values, e.g. "true", `"Enabled"`
	Why        string
}

// Curated is the current list of known security-relevant parameters.
// Starting coverage: storage-account, key-vault, sql-server - expand as
// more modules get reviewed.
var Curated = []Rule{
	{ModulePath: "avm/res/storage/storage-account", Param: "allowBlobPublicAccess", Insecure: []string{"true"}, Why: "allows anonymous public read access to blobs"},
	{ModulePath: "avm/res/storage/storage-account", Param: "requireInfrastructureEncryption", Insecure: []string{"false"}, Why: "disables the second layer of platform-managed encryption at rest"},
	{ModulePath: "avm/res/storage/storage-account", Param: "publicNetworkAccess", Insecure: []string{`"Enabled"`}, Why: "opens the storage account to the public internet"},
	{ModulePath: "avm/res/key-vault/vault", Param: "enableRbacAuthorization", Insecure: []string{"false"}, Why: "falls back to legacy access policies instead of Azure RBAC"},
	{ModulePath: "avm/res/key-vault/vault", Param: "enablePurgeProtection", Insecure: []string{"false"}, Why: "allows permanent deletion of vault secrets/keys during the soft-delete retention window"},
	{ModulePath: "avm/res/key-vault/vault", Param: "publicNetworkAccess", Insecure: []string{`"Enabled"`}, Why: "opens the key vault to the public internet"},
	{ModulePath: "avm/res/sql/server", Param: "publicNetworkAccess", Insecure: []string{`"Enabled"`}, Why: "opens the SQL logical server to the public internet"},
}

// Finding is a detected drift: the caller explicitly set a security-relevant
// parameter to a value less secure than the module's own declared default.
type Finding struct {
	ModulePath     string
	DeploymentName string
	Param          string
	UserValue      string
	DefaultValue   string
	Why            string
}

// Evaluate compares a deployment resource's user-supplied parameter values
// against the curated rules for modulePath. A finding is only reported when
// the caller explicitly passed an insecure value AND the module's own
// default was not already that value - this tool flags regressions
// introduced by the caller, not pre-existing insecure defaults in AVM
// itself.
func Evaluate(modulePath string, res compiled.DeploymentResource) []Finding {
	var findings []Finding
	for _, rule := range Curated {
		if rule.ModulePath != modulePath {
			continue
		}

		userRaw, set := res.UserParams[rule.Param]
		if !set || !isInsecure(userRaw, rule.Insecure) {
			continue
		}

		def := res.ModuleParams[rule.Param]
		if isInsecure(def.DefaultValue, rule.Insecure) {
			continue
		}

		findings = append(findings, Finding{
			ModulePath:     modulePath,
			DeploymentName: res.Name,
			Param:          rule.Param,
			UserValue:      string(userRaw),
			DefaultValue:   string(def.DefaultValue),
			Why:            rule.Why,
		})
	}
	return findings
}

func isInsecure(raw json.RawMessage, insecureValues []string) bool {
	if raw == nil {
		return false
	}
	got := string(raw)
	for _, v := range insecureValues {
		if got == v {
			return true
		}
	}
	return false
}
