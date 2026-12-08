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

	// Field, if set, checks one property of an object-typed parameter
	// (e.g. Param "authConfig", Field "passwordAuth") instead of the whole
	// value.
	Field string
	// Omitted is the JSON-encoded value Azure applies when the caller's
	// object leaves Field out. Object parameters replace the module default
	// wholesale, so omitting a field can silently fall back to an insecure
	// service default. Empty means omission is never reported.
	Omitted string
}

// Curated is the current list of known security-relevant parameters.
// Expand as more modules get reviewed; README "Scope" lists covered modules.
var Curated = append([]Rule{
	{ModulePath: "avm/res/storage/storage-account", Param: "allowBlobPublicAccess", Insecure: []string{"true"}, Why: "allows anonymous public read access to blobs"},
	{ModulePath: "avm/res/storage/storage-account", Param: "requireInfrastructureEncryption", Insecure: []string{"false"}, Why: "disables the second layer of platform-managed encryption at rest"},
	{ModulePath: "avm/res/storage/storage-account", Param: "publicNetworkAccess", Insecure: []string{`"Enabled"`}, Why: "opens the storage account to the public internet"},
	{ModulePath: "avm/res/key-vault/vault", Param: "enableRbacAuthorization", Insecure: []string{"false"}, Why: "falls back to legacy access policies instead of Azure RBAC"},
	{ModulePath: "avm/res/key-vault/vault", Param: "enablePurgeProtection", Insecure: []string{"false"}, Why: "allows permanent deletion of vault secrets/keys during the soft-delete retention window"},
	{ModulePath: "avm/res/key-vault/vault", Param: "publicNetworkAccess", Insecure: []string{`"Enabled"`}, Why: "opens the key vault to the public internet"},
	{ModulePath: "avm/res/sql/server", Param: "publicNetworkAccess", Insecure: []string{`"Enabled"`}, Why: "opens the SQL logical server to the public internet"},
	{ModulePath: "avm/res/container-registry/registry", Param: "anonymousPullEnabled", Insecure: []string{"true"}, Why: "allows anyone to pull images without authentication"},
	{ModulePath: "avm/res/web/site", Param: "httpsOnly", Insecure: []string{"false"}, Why: "allows unencrypted HTTP traffic to the app"},
	{ModulePath: "avm/res/document-db/database-account", Param: "disableLocalAuthentication", Insecure: []string{"false"}, Why: "re-enables key-based local authentication instead of requiring Azure AD"},
	{ModulePath: "avm/res/document-db/database-account", Param: "disableKeyBasedMetadataWriteAccess", Insecure: []string{"false"}, Why: "allows metadata writes via account keys instead of requiring Azure AD"},
	{ModulePath: "avm/res/container-service/managed-cluster", Param: "enableRBAC", Insecure: []string{"false"}, Why: "disables Kubernetes RBAC on the cluster"},
	{ModulePath: "avm/res/container-service/managed-cluster", Param: "disableLocalAccounts", Insecure: []string{"false"}, Why: "re-enables static local admin credentials instead of requiring Entra ID"},
	{ModulePath: "avm/res/container-service/managed-cluster", Param: "publicNetworkAccess", Insecure: []string{`"Enabled"`}, Why: "exposes the cluster API server to the public internet"},
	{ModulePath: "avm/res/container-service/managed-cluster", Param: "azurePolicyEnabled", Insecure: []string{"false"}, Why: "disables the Azure Policy add-on that enforces in-cluster guardrails"},
	{ModulePath: "avm/res/container-service/managed-cluster", Param: "kubeDashboardEnabled", Insecure: []string{"true"}, Why: "enables the deprecated Kubernetes dashboard add-on"},
	{ModulePath: "avm/res/db-for-postgre-sql/flexible-server", Param: "publicNetworkAccess", Insecure: []string{`"Enabled"`}, Why: "opens the PostgreSQL server to the public internet"},
	{ModulePath: "avm/res/db-for-postgre-sql/flexible-server", Param: "serverThreatProtection", Insecure: []string{`"Disabled"`}, Why: "turns off Defender threat protection for the server"},
	{ModulePath: "avm/res/db-for-postgre-sql/flexible-server", Param: "enableAdvancedThreatProtection", Insecure: []string{"false"}, Why: "skips deploying advanced threat protection settings for the server"},
	{ModulePath: "avm/res/db-for-postgre-sql/flexible-server", Param: "authConfig", Field: "passwordAuth", Insecure: []string{`"Enabled"`}, Omitted: `"Enabled"`, Why: "enables password authentication instead of requiring Entra ID"},
	{ModulePath: "avm/res/db-for-my-sql/flexible-server", Param: "publicNetworkAccess", Insecure: []string{`"Enabled"`}, Why: "opens the MySQL server to the public internet"},
	{ModulePath: "avm/res/db-for-my-sql/flexible-server", Param: "advancedThreatProtection", Insecure: []string{`"Disabled"`}, Why: "turns off Defender threat protection for the server"},
	{ModulePath: "avm/res/event-hub/namespace", Param: "disableLocalAuth", Insecure: []string{"false"}, Why: "re-enables SAS key authentication instead of requiring Entra ID"},
	{ModulePath: "avm/res/event-hub/namespace", Param: "minimumTlsVersion", Insecure: []string{`"1.0"`, `"1.1"`}, Why: "allows deprecated TLS versions"},
	{ModulePath: "avm/res/service-bus/namespace", Param: "disableLocalAuth", Insecure: []string{"false"}, Why: "re-enables SAS key authentication instead of requiring Entra ID"},
	{ModulePath: "avm/res/service-bus/namespace", Param: "minimumTlsVersion", Insecure: []string{`"1.0"`, `"1.1"`}, Why: "allows deprecated TLS versions"},
	{ModulePath: "avm/res/service-bus/namespace", Param: "requireInfrastructureEncryption", Insecure: []string{"false"}, Why: "disables the second layer of platform-managed encryption at rest"},
}, apimWeakCipherRules()...)

// apimWeakCipherRules flags re-enabling any of the gateway ciphers the
// api-management/service module disables by default via customProperties.
func apimWeakCipherRules() []Rule {
	ciphers := []string{
		"TripleDes168",
		"TLS_RSA_WITH_AES_128_CBC_SHA",
		"TLS_RSA_WITH_AES_256_CBC_SHA",
		"TLS_RSA_WITH_AES_128_CBC_SHA256",
		"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
		"TLS_RSA_WITH_AES_256_CBC_SHA256",
		"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
		"TLS_RSA_WITH_AES_128_GCM_SHA256",
	}
	rules := make([]Rule, 0, len(ciphers))
	for _, c := range ciphers {
		rules = append(rules, Rule{
			ModulePath: "avm/res/api-management/service",
			Param:      "customProperties",
			Field:      "Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Ciphers." + c,
			Insecure:   []string{`"True"`, `"true"`},
			Why:        "re-enables the weak " + c + " cipher on the API gateway",
		})
	}
	return rules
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
	Line           int    // 1-indexed source line of the module declaration; set by the caller, 0 if unknown
	File           string // path of the Bicep file the finding is in; set by the caller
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
		if !set {
			continue
		}
		defRaw := res.ModuleParams[rule.Param].DefaultValue
		param := rule.Param
		omitted := false
		if rule.Field != "" {
			param = rule.Param + "." + rule.Field
			var ok bool
			if userRaw, omitted, ok = field(userRaw, rule.Field, rule.Omitted); !ok {
				continue
			}
			defRaw, _, _ = field(defRaw, rule.Field, rule.Omitted)
		}
		if !isInsecure(userRaw, rule.Insecure) || isInsecure(defRaw, rule.Insecure) {
			continue
		}

		findings = append(findings, Finding{
			ModulePath:     modulePath,
			DeploymentName: res.Name,
			Param:          param,
			UserValue:      userValue(userRaw, omitted),
			DefaultValue:   string(defRaw),
			Why:            rule.Why,
		})
	}
	return findings
}

// field extracts the named property from a JSON object literal. When the
// object lacks it, omittedValue (if non-empty) stands in for the value and
// wasOmitted is true. ok is false when raw is not an object literal (e.g. an
// ARM expression string), so the value cannot be checked.
func field(raw json.RawMessage, name, omittedValue string) (v json.RawMessage, wasOmitted, ok bool) {
	var obj map[string]json.RawMessage
	if raw == nil || json.Unmarshal(raw, &obj) != nil || obj == nil {
		return nil, false, false
	}
	if v, found := obj[name]; found {
		return v, false, true
	}
	if omittedValue == "" {
		return nil, false, false
	}
	return json.RawMessage(omittedValue), true, true
}

func userValue(raw json.RawMessage, omitted bool) string {
	if omitted {
		return string(raw) + " (omitted, Azure default)"
	}
	return string(raw)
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
