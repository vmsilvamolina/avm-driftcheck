// Command avm-driftcheck checks a Bicep file for AVM module security
// defaults that have been overridden with a less secure value.
package main

import (
	"fmt"
	"os"
	"os/exec"

	"github.com/vmsilvamolina/avm-driftcheck/internal/analyze"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: avm-driftcheck <file.bicep>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(path string) error {
	src, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}

	armJSON, err := compileBicep(path)
	if err != nil {
		return err
	}

	findings, warnings, err := analyze.Analyze(src, armJSON)
	if err != nil {
		return err
	}

	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "warning: module %s: %s\n", w.Symbol, w.Reason)
	}

	if len(findings) == 0 {
		fmt.Println("no drift found")
		return nil
	}
	for _, f := range findings {
		fmt.Printf("[DRIFT] %s (%s): %s = %s, module default is %s - %s\n",
			f.DeploymentName, f.ModulePath, f.Param, f.UserValue, f.DefaultValue, f.Why)
	}
	return fmt.Errorf("%d drift finding(s)", len(findings))
}

// compileBicep shells out to the Bicep compiler to produce ARM JSON,
// preferring the standalone `bicep` CLI and falling back to the `az bicep`
// extension.
func compileBicep(path string) ([]byte, error) {
	candidates := [][]string{
		{"bicep", "build", "--file", path, "--stdout"},
		{"az", "bicep", "build", "--file", path, "--stdout"},
	}

	var lastErr error
	for _, args := range candidates {
		out, err := exec.Command(args[0], args[1:]...).Output()
		if err == nil {
			return out, nil
		}
		if _, ok := err.(*exec.Error); ok {
			lastErr = err
			continue
		}
		if ee, ok := err.(*exec.ExitError); ok {
			return nil, fmt.Errorf("%s: %w\n%s", args[0], err, ee.Stderr)
		}
		return nil, err
	}
	return nil, fmt.Errorf("neither 'bicep' nor 'az bicep' found on PATH: %w", lastErr)
}
