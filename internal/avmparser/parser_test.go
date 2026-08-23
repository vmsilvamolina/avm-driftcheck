package avmparser

import (
	"os"
	"testing"
)

func TestParseParams_StorageAccount(t *testing.T) {
	params := mustParseFixture(t, "testdata/storage-account.bicep")

	cases := []struct {
		name       string
		wantType   string
		wantDef    string
		hasDefault bool
	}{
		{"minimumTlsVersion", "string", "'TLS1_2'", true},
		{"allowBlobPublicAccess", "bool", "false", true},
		{"allowSharedKeyAccess", "bool", "true", true},
		{"requireInfrastructureEncryption", "bool", "true", true},
		{"publicNetworkAccess", "string?", "", false},
	}
	for _, c := range cases {
		p := findParam(t, params, c.name)
		if p.Type != c.wantType {
			t.Errorf("%s: type = %q, want %q", c.name, p.Type, c.wantType)
		}
		if p.HasDefault != c.hasDefault {
			t.Errorf("%s: hasDefault = %v, want %v", c.name, p.HasDefault, c.hasDefault)
		}
		if p.Default != c.wantDef {
			t.Errorf("%s: default = %q, want %q", c.name, p.Default, c.wantDef)
		}
	}
}

func TestParseParams_KeyVault(t *testing.T) {
	params := mustParseFixture(t, "testdata/key-vault.bicep")

	cases := []struct {
		name       string
		wantDef    string
		hasDefault bool
	}{
		{"enableRbacAuthorization", "true", true},
		{"enableSoftDelete", "true", true},
		{"enablePurgeProtection", "true", true},
		{"sku", "'premium'", true},
		{"publicNetworkAccess", "''", true},
		{"networkAcls", "", false},
	}
	for _, c := range cases {
		p := findParam(t, params, c.name)
		if p.HasDefault != c.hasDefault {
			t.Errorf("%s: hasDefault = %v, want %v", c.name, p.HasDefault, c.hasDefault)
		}
		if p.Default != c.wantDef {
			t.Errorf("%s: default = %q, want %q", c.name, p.Default, c.wantDef)
		}
	}
}

func TestParseParams_SQLServer(t *testing.T) {
	params := mustParseFixture(t, "testdata/sql-server.bicep")

	p := findParam(t, params, "publicNetworkAccess")
	if !p.HasDefault || p.Default != "''" {
		t.Errorf("publicNetworkAccess: got default=%q hasDefault=%v, want default=\"''\" hasDefault=true", p.Default, p.HasDefault)
	}

	p = findParam(t, params, "restrictOutboundNetworkAccess")
	if p.HasDefault {
		t.Errorf("restrictOutboundNetworkAccess: got hasDefault=true, want false (nullable, no default)")
	}
}

func mustParseFixture(t *testing.T, path string) []Param {
	t.Helper()
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading fixture %s: %v", path, err)
	}
	params, err := ParseParams(src)
	if err != nil {
		t.Fatalf("ParseParams(%s): %v", path, err)
	}
	if len(params) == 0 {
		t.Fatalf("ParseParams(%s): got 0 params, fixture or parser is broken", path)
	}
	return params
}

func findParam(t *testing.T, params []Param, name string) Param {
	t.Helper()
	for _, p := range params {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("param %q not found among %d parsed params", name, len(params))
	return Param{}
}
