// Package analyze wires together module-declaration scanning, compiled ARM
// template parsing, and rule evaluation into the tool's core check.
package analyze

import (
	"fmt"
	"strings"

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
	bySymbol := make(map[string]compiled.DeploymentResource, len(resources))
	byName := make(map[string]compiled.DeploymentResource, len(resources))
	for _, r := range resources {
		if r.Symbol != "" {
			bySymbol[r.Symbol] = r
		}
		if !isExpression(r.Name) {
			byName[r.Name] = r
		}
	}

	var findings []rules.Finding
	var warnings []Warning
	for _, decl := range decls {
		res, ok := bySymbol[decl.Symbol]
		if !ok && decl.DeploymentName != "" {
			res, ok = byName[decl.DeploymentName]
		}
		if !ok {
			warnings = append(warnings, Warning{
				Symbol: decl.Symbol,
				Reason: "could not match module to a deployment in compiled output",
			})
			continue
		}
		for _, f := range rules.Evaluate(decl.ModulePath, res) {
			if isExpression(f.DeploymentName) {
				// Omitted, interpolated, or per-iteration name: the
				// symbol is what the user will recognize.
				f.DeploymentName = decl.Symbol
			}
			f.Line = decl.Line
			findings = append(findings, f)
		}
	}
	return findings, warnings, nil
}

// isExpression reports whether an ARM string value is a template
// expression (`[...]`) rather than a literal.
func isExpression(s string) bool {
	return strings.HasPrefix(s, "[") && !strings.HasPrefix(s, "[[")
}
