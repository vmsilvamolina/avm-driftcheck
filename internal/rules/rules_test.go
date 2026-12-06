package rules

import (
	"encoding/json"
	"testing"

	"github.com/vmsilvamolina/avm-driftcheck/internal/compiled"
)

const pgModule = "avm/res/db-for-postgre-sql/flexible-server"

func pgDeployment(authConfig string) compiled.DeploymentResource {
	return compiled.DeploymentResource{
		Name:       "pgDeployment",
		UserParams: map[string]json.RawMessage{"authConfig": json.RawMessage(authConfig)},
		ModuleParams: map[string]compiled.ModuleParam{
			"authConfig": {
				DefaultValue: json.RawMessage(`{"activeDirectoryAuth":"Enabled","passwordAuth":"Disabled"}`),
				HasDefault:   true,
			},
		},
	}
}

func TestEvaluate_ObjectField(t *testing.T) {
	cases := []struct {
		name      string
		user      string
		wantValue string // "" means no finding expected
	}{
		{"explicitly enabled", `{"activeDirectoryAuth":"Enabled","passwordAuth":"Enabled"}`, `"Enabled"`},
		{"omitted falls back to service default", `{"activeDirectoryAuth":"Enabled"}`, `"Enabled" (omitted, Azure default)`},
		{"explicitly disabled", `{"activeDirectoryAuth":"Enabled","passwordAuth":"Disabled"}`, ""},
		{"non-literal expression", `"[parameters('auth')]"`, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			findings := Evaluate(pgModule, pgDeployment(c.user))
			if c.wantValue == "" {
				if len(findings) != 0 {
					t.Fatalf("got findings %+v, want none", findings)
				}
				return
			}
			if len(findings) != 1 {
				t.Fatalf("got %d findings, want 1: %+v", len(findings), findings)
			}
			f := findings[0]
			if f.Param != "authConfig.passwordAuth" || f.UserValue != c.wantValue || f.DefaultValue != `"Disabled"` {
				t.Errorf("finding = %+v, want authConfig.passwordAuth %s / \"Disabled\"", f, c.wantValue)
			}
		})
	}
}
