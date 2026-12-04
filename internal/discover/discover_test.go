package discover

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestBicepFiles(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{
		"main.bicep",
		"main.bicepparam",
		"README.md",
		"modules/storage.bicep",
		"modules/nested/kv.BICEP",
		".git/hooks/x.bicep",
		".github/fixtures/y.bicep",
		"node_modules/pkg/z.bicep",
	} {
		p := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	got, err := BicepFiles([]string{root, filepath.Join(root, "main.bicep"), filepath.Join(root, "README.md")})
	if err != nil {
		t.Fatalf("BicepFiles: %v", err)
	}
	want := []string{
		filepath.Join(root, "README.md"), // explicit file: kept regardless of extension
		filepath.Join(root, "main.bicep"),
		filepath.Join(root, "modules/nested/kv.BICEP"),
		filepath.Join(root, "modules/storage.bicep"),
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestBicepFiles_HiddenRootIsWalked(t *testing.T) {
	root := filepath.Join(t.TempDir(), ".infra")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.bicep"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := BicepFiles([]string{root})
	if err != nil {
		t.Fatalf("BicepFiles: %v", err)
	}
	if len(got) != 1 {
		t.Errorf("got %q, want main.bicep under an explicitly given hidden dir", got)
	}
}

func TestBicepFiles_Missing(t *testing.T) {
	if _, err := BicepFiles([]string{filepath.Join(t.TempDir(), "nope")}); err == nil {
		t.Error("want error for missing path")
	}
}
