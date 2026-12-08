package analyze

import (
	"os"
	"testing"
)

func TestAnalyze_Drift(t *testing.T) {
	src := mustRead(t, "testdata/drift.bicep")
	armJSON := mustRead(t, "testdata/drift.json")

	findings, warnings, err := Analyze(src, armJSON)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %+v", warnings)
	}

	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Param != "allowBlobPublicAccess" {
		t.Errorf("finding param = %q, want allowBlobPublicAccess", f.Param)
	}
	if f.UserValue != "true" || f.DefaultValue != "false" {
		t.Errorf("finding values = user=%q default=%q, want user=true default=false", f.UserValue, f.DefaultValue)
	}
	if f.DeploymentName != "saDeployment" {
		t.Errorf("finding deployment name = %q, want saDeployment", f.DeploymentName)
	}
}

func TestAnalyze_Drift_ContainerRegistry(t *testing.T) {
	src := mustRead(t, "testdata/acr-drift.bicep")
	armJSON := mustRead(t, "testdata/acr-drift.json")

	findings, warnings, err := Analyze(src, armJSON)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %+v", warnings)
	}
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Param != "anonymousPullEnabled" || f.UserValue != "true" || f.DefaultValue != "false" {
		t.Errorf("finding = %+v, want anonymousPullEnabled true/false", f)
	}
}

func TestAnalyze_Drift_MultiParam(t *testing.T) {
	cases := []struct {
		fixture string
		want    map[string][2]string // param -> {user value, module default}
	}{
		{"aks-drift", map[string][2]string{
			"enableRBAC":           {"false", "true"},
			"disableLocalAccounts": {"false", "true"},
			"publicNetworkAccess":  {`"Enabled"`, `"Disabled"`},
			"azurePolicyEnabled":   {"false", "true"},
			"kubeDashboardEnabled": {"true", "false"},
		}},
		{"pg-drift", map[string][2]string{
			"publicNetworkAccess":            {`"Enabled"`, `"Disabled"`},
			"serverThreatProtection":         {`"Disabled"`, `"Enabled"`},
			"enableAdvancedThreatProtection": {"false", "true"},
		}},
		{"mysql-drift", map[string][2]string{
			"publicNetworkAccess":      {`"Enabled"`, `"Disabled"`},
			"advancedThreatProtection": {`"Disabled"`, `"Enabled"`},
		}},
		{"eh-drift", map[string][2]string{
			"disableLocalAuth":  {"false", "true"},
			"minimumTlsVersion": {`"1.0"`, `"1.2"`},
		}},
		{"sb-drift", map[string][2]string{
			"disableLocalAuth":                {"false", "true"},
			"minimumTlsVersion":               {`"1.1"`, `"1.2"`},
			"requireInfrastructureEncryption": {"false", "true"},
		}},
		{"apim-drift", map[string][2]string{
			"customProperties.Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Ciphers.TripleDes168": {`"True"`, `"False"`},
		}},
	}
	for _, c := range cases {
		t.Run(c.fixture, func(t *testing.T) {
			src := mustRead(t, "testdata/"+c.fixture+".bicep")
			armJSON := mustRead(t, "testdata/"+c.fixture+".json")

			findings, warnings, err := Analyze(src, armJSON)
			if err != nil {
				t.Fatalf("Analyze: %v", err)
			}
			if len(warnings) != 0 {
				t.Fatalf("unexpected warnings: %+v", warnings)
			}
			if len(findings) != len(c.want) {
				t.Fatalf("got %d findings, want %d: %+v", len(findings), len(c.want), findings)
			}
			for _, f := range findings {
				want, ok := c.want[f.Param]
				if !ok {
					t.Errorf("unexpected finding for %q", f.Param)
					continue
				}
				if f.UserValue != want[0] || f.DefaultValue != want[1] {
					t.Errorf("%s: user=%s default=%s, want user=%s default=%s", f.Param, f.UserValue, f.DefaultValue, want[0], want[1])
				}
			}
		})
	}
}

func TestAnalyze_Clean(t *testing.T) {
	src := mustRead(t, "testdata/clean.bicep")
	armJSON := mustRead(t, "testdata/clean.json")

	findings, warnings, err := Analyze(src, armJSON)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %+v", warnings)
	}
	if len(findings) != 0 {
		t.Fatalf("got %d findings, want 0 (no security params overridden): %+v", len(findings), findings)
	}
}

// TestAnalyze_DeclarationShapes covers module declarations whose compiled
// form can't be matched by a literal deployment name: an omitted `name:`
// (Bicep then emits a languageVersion 2.0 template with resources keyed by
// symbol), a `for` loop (matched via copy.name), and a conditional module.
func TestAnalyze_DeclarationShapes(t *testing.T) {
	cases := []struct {
		fixture        string
		wantParam      string
		wantDeployment string
		wantLine       int
	}{
		{"noname-drift", "allowBlobPublicAccess", "sa", 1},
		{"loop-drift", "allowBlobPublicAccess", "sa", 6},
		{"conditional-drift", "anonymousPullEnabled", "acrDeployment", 3},
	}
	for _, c := range cases {
		t.Run(c.fixture, func(t *testing.T) {
			src := mustRead(t, "testdata/"+c.fixture+".bicep")
			armJSON := mustRead(t, "testdata/"+c.fixture+".json")

			findings, warnings, err := Analyze(src, armJSON)
			if err != nil {
				t.Fatalf("Analyze: %v", err)
			}
			if len(warnings) != 0 {
				t.Fatalf("unexpected warnings: %+v", warnings)
			}
			if len(findings) != 1 {
				t.Fatalf("got %d findings, want 1: %+v", len(findings), findings)
			}
			f := findings[0]
			if f.Param != c.wantParam || f.UserValue != "true" || f.DefaultValue != "false" {
				t.Errorf("finding = %+v, want %s true/false", f, c.wantParam)
			}
			if f.DeploymentName != c.wantDeployment {
				t.Errorf("deployment name = %q, want %q", f.DeploymentName, c.wantDeployment)
			}
			if f.Line != c.wantLine {
				t.Errorf("line = %d, want %d", f.Line, c.wantLine)
			}
		})
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	return b
}
