// Command avm-driftcheck checks a Bicep file for AVM module security
// defaults that have been overridden with a less secure value.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/vmsilvamolina/avm-driftcheck/internal/analyze"
	"github.com/vmsilvamolina/avm-driftcheck/internal/discover"
	"github.com/vmsilvamolina/avm-driftcheck/internal/rules"
	"github.com/vmsilvamolina/avm-driftcheck/internal/sarif"
)

func main() {
	format := flag.String("format", "text", "output format: text or sarif")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: avm-driftcheck [--format text|sarif] <file.bicep|dir>...")
		fmt.Fprintln(os.Stderr, "Directories are searched recursively for *.bicep files.")
		flag.PrintDefaults()
	}
	flag.Parse()

	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}
	if *format != "text" && *format != "sarif" {
		fmt.Fprintf(os.Stderr, "error: unknown --format %q, want text or sarif\n", *format)
		os.Exit(2)
	}

	if err := run(flag.Args(), *format); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(paths []string, format string) error {
	files, err := discover.BicepFiles(paths)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no .bicep files found in %s", strings.Join(paths, ", "))
	}

	var findings []rules.Finding
	failed := 0
	for _, file := range files {
		fs, err := checkFile(file)
		if err != nil {
			// Keep going: one file that doesn't compile shouldn't hide
			// drift in the others. It still fails the run.
			fmt.Fprintf(os.Stderr, "error: %s: %v\n", file, err)
			failed++
			continue
		}
		findings = append(findings, fs...)
	}

	if format == "sarif" {
		out, err := sarif.Marshal(findings)
		if err != nil {
			return fmt.Errorf("rendering SARIF: %w", err)
		}
		fmt.Println(string(out))
	} else {
		if len(findings) == 0 && failed == 0 {
			fmt.Printf("no drift found in %d file(s)\n", len(files))
		}
		for _, f := range findings {
			fmt.Printf("[DRIFT] %s:%d %s (%s): %s = %s, module default is %s - %s\n",
				f.File, f.Line, f.DeploymentName, f.ModulePath, f.Param, f.UserValue, f.DefaultValue, f.Why)
		}
	}

	switch {
	case len(findings) > 0 && failed > 0:
		return fmt.Errorf("%d drift finding(s), %d file(s) could not be checked", len(findings), failed)
	case len(findings) > 0:
		return fmt.Errorf("%d drift finding(s)", len(findings))
	case failed > 0:
		return fmt.Errorf("%d file(s) could not be checked", failed)
	}
	return nil
}

// checkFile compiles and analyzes one Bicep file.
func checkFile(path string) ([]rules.Finding, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	armJSON, err := compileBicep(path)
	if err != nil {
		return nil, err
	}

	findings, warnings, err := analyze.Analyze(src, armJSON)
	if err != nil {
		return nil, err
	}
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "warning: %s: module %s: %s\n", path, w.Symbol, w.Reason)
	}
	for i := range findings {
		findings[i].File = path
	}
	return findings, nil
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
