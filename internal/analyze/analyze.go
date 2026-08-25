// Package analyze wires together module-declaration scanning, compiled ARM
// template parsing, and rule evaluation into the tool's core check.
package analyze

import (
	"fmt"

	"github.com/vmsilvamolina/avm-driftcheck/internal/avmparser"
	"github.com/vmsilvamolina/avm-driftcheck/internal/compiled"
	"github.com/vmsilvamolina/avm-driftcheck/internal/rules"
)

// Warning describes a module declaration that could not be checked, e.g.
// because it could not be matched to the compiled output.
type Warning struct {
	Symbol string
	Reason string
}

// Analyze finds AVM module references in src (raw Bicep source), matches
// them to their compiled form in armJSON (the output of `bicep build
// --stdout` for the same file), and returns any security drift findings.
func Analyze(src, armJSON []byte) ([]rules.Finding, []Warning, error) {
	decls, err := avmparser.FindModuleDeclarations(src)
	if err != nil {
		return nil, nil, fmt.Errorf("scanning module declarations: %w", err)
	}

	resources, err := compiled.FindDeploymentResources(armJSON)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing compiled template: %w", err)
	}
	byName := make(map[string]compiled.DeploymentResource, len(resources))
	for _, r := range resources {
		byName[r.Name] = r
	}

	var findings []rules.Finding
	var warnings []Warning
	for _, decl := range decls {
		res, ok := byName[decl.DeploymentName]
		if !ok {
			warnings = append(warnings, Warning{
				Symbol: decl.Symbol,
				Reason: fmt.Sprintf("could not match deployment name %q in compiled output", decl.DeploymentName),
			})
			continue
		}
		for _, f := range rules.Evaluate(decl.ModulePath, res) {
			f.Line = decl.Line
			findings = append(findings, f)
		}
	}
	return findings, warnings, nil
}
