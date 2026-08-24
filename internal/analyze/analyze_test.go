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

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	return b
}
