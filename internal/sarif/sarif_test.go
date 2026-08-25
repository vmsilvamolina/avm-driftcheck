package sarif

import (
	"encoding/json"
	"testing"

	"github.com/vmsilvamolina/avm-driftcheck/internal/rules"
)

func TestMarshal(t *testing.T) {
	findings := []rules.Finding{
		{
			ModulePath:     "avm/res/storage/storage-account",
			DeploymentName: "saDeployment",
			Param:          "allowBlobPublicAccess",
			UserValue:      "true",
			DefaultValue:   "false",
			Why:            "allows anonymous public read access to blobs",
			Line:           5,
		},
		{
			ModulePath:     "avm/res/storage/storage-account",
			DeploymentName: "saDeployment2",
			Param:          "allowBlobPublicAccess",
			UserValue:      "true",
			DefaultValue:   "false",
			Why:            "allows anonymous public read access to blobs",
			Line:           20,
		},
	}

	out, err := Marshal(findings, "main.bicep")
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	var l log
	if err := json.Unmarshal(out, &l); err != nil {
		t.Fatalf("unmarshaling produced SARIF: %v", err)
	}

	if l.Version != "2.1.0" {
		t.Errorf("version = %q, want 2.1.0", l.Version)
	}
	if len(l.Runs) != 1 {
		t.Fatalf("got %d runs, want 1", len(l.Runs))
	}
	run := l.Runs[0]

	if len(run.Tool.Driver.Rules) != 1 {
		t.Errorf("got %d rule defs, want 1 (both findings share the same rule)", len(run.Tool.Driver.Rules))
	}
	if len(run.Results) != 2 {
		t.Fatalf("got %d results, want 2", len(run.Results))
	}

	r0 := run.Results[0]
	if r0.RuleID != "avm-drift/avm/res/storage/storage-account/allowBlobPublicAccess" {
		t.Errorf("ruleId = %q", r0.RuleID)
	}
	loc := r0.Locations[0].PhysicalLocation
	if loc.ArtifactLocation.URI != "main.bicep" {
		t.Errorf("artifact URI = %q, want main.bicep", loc.ArtifactLocation.URI)
	}
	if loc.Region == nil || loc.Region.StartLine != 5 {
		t.Errorf("region = %+v, want startLine 5", loc.Region)
	}
}

func TestMarshal_NoFindings(t *testing.T) {
	out, err := Marshal(nil, "main.bicep")
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var l log
	if err := json.Unmarshal(out, &l); err != nil {
		t.Fatalf("unmarshaling: %v", err)
	}
	if len(l.Runs[0].Results) != 0 {
		t.Errorf("got %d results, want 0", len(l.Runs[0].Results))
	}
}
