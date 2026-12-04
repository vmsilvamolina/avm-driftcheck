// Command avm-driftcheck checks a Bicep file for AVM module security
// defaults that have been overridden with a less secure value.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"

	"github.com/vmsilvamolina/avm-driftcheck/internal/analyze"
	"github.com/vmsilvamolina/avm-driftcheck/internal/sarif"
)

func main() {
	format := flag.String("format", "text", "output format: text or sarif")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: avm-driftcheck [--format text|sarif] <file.bicep>")
		flag.PrintDefaults()
	}
	flag.Parse()

	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	if *format != "text" && *format != "sarif" {
		fmt.Fprintf(os.Stderr, "error: unknown --format %q, want text or sarif\n", *format)
		os.Exit(2)
	}

	if err := run(flag.Arg(0), *format); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(path, format string) error {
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

	if format == "sarif" {
		out, err := sarif.Marshal(findings, path)
		if err != nil {
			return fmt.Errorf("rendering SARIF: %w", err)
		}
		fmt.Println(string(out))
	} else {
		if len(findings) == 0 {
			fmt.Println("no drift found")
		}
		for _, f := range findings {
			fmt.Printf("[DRIFT] %s (%s): %s = %s, module default is %s - %s\n",
				f.DeploymentName, f.ModulePath, f.Param, f.UserValue, f.DefaultValue, f.Why)
		}
	}

	if len(findings) > 0 {
		return fmt.Errorf("%d drift finding(s)", len(findings))
	}
	return nil
}

// compileBicep shells out to the Bicep compiler to produce ARM JSON,
// preferring the standalone `bicep` CLI and falling back to the `az bicep`
// extension. The two take the input file differently: the standalone CLI
// wants it as a positional argument, `az bicep` wants `--file`.
func compileBicep(path string) ([]byte, error) {
	candidates := [][]string{
		{"bicep", "build", path, "--stdout"},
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
