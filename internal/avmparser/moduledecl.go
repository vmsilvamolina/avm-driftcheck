package avmparser

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"strings"
)

// ModuleDeclaration is a `module <symbol> '<registryRef>' = { ... }`
// statement in Bicep source that references an Azure Verified Module.
type ModuleDeclaration struct {
	Symbol         string
	ModulePath     string // e.g. "avm/res/storage/storage-account"
	Version        string
	DeploymentName string // literal value of the module's own top-level `name:` property; empty if omitted or not a plain string
	Loop           bool   // declared with `[for ...]`
	Line           int    // 1-indexed line of the `module ... = {` header
}

var (
	// Matches plain, conditional (`= if (cond) {`), and loop
	// (`= [for x in xs: {`, optionally with a filter) module headers.
	moduleHeaderRe = regexp.MustCompile(`^module\s+(\w+)\s+'([^']+)'\s*=\s*(\[\s*for\b.*?:\s*)?(?:if\s*\(.*\)\s*)?\{\s*$`)
	avmRefRe       = regexp.MustCompile(`^br/public:(avm/[^:]+):([^:]+)$`)
	nameLineRe     = regexp.MustCompile(`^name:\s*'([^']*)'\s*,?\s*$`)
)

// FindModuleDeclarations scans raw Bicep source for AVM module declarations
// referenced via the public Bicep registry alias (`br/public:avm/...`).
// Modules from other registries or with non-literal refs are skipped.
func FindModuleDeclarations(src []byte) ([]ModuleDeclaration, error) {
	var decls []ModuleDeclaration

	scanner := &lineScanner{Scanner: bufio.NewScanner(bytes.NewReader(src))}
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		m := moduleHeaderRe.FindStringSubmatch(strings.TrimSpace(scanner.Text()))
		if m == nil {
			continue
		}
		symbol, ref, loop := m[1], m[2], m[3] != ""
		headerLine := scanner.line

		refMatch := avmRefRe.FindStringSubmatch(ref)
		if refMatch == nil {
			if _, err := scanModuleBody(scanner); err != nil {
				return nil, err
			}
			continue
		}

		deploymentName, err := scanModuleBody(scanner)
		if err != nil {
			return nil, fmt.Errorf("module %s: %w", symbol, err)
		}

		decls = append(decls, ModuleDeclaration{
			Symbol:         symbol,
			ModulePath:     refMatch[1],
			Version:        refMatch[2],
			DeploymentName: deploymentName,
			Loop:           loop,
			Line:           headerLine,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return decls, nil
}

// lineScanner wraps bufio.Scanner to track the current 1-indexed line
// number, so callers can attach source locations to what they find.
type lineScanner struct {
	*bufio.Scanner
	line int
}

func (s *lineScanner) Scan() bool {
	ok := s.Scanner.Scan()
	if ok {
		s.line++
	}
	return ok
}

// scanModuleBody consumes lines up to and including the closing brace of a
// module declaration body (the opening `{` was already consumed by the
// header line, so depth starts at 1). It returns the literal value of the
// `name:` property found at the module's own top level (depth 1), ignoring
// any `name:` keys nested inside `params: { ... }` or similar.
func scanModuleBody(scanner *lineScanner) (string, error) {
	depth := 1
	name := ""
	for depth > 0 {
		if !scanner.Scan() {
			return "", fmt.Errorf("unterminated module body")
		}
		line := strings.TrimSpace(scanner.Text())

		if depth == 1 {
			if m := nameLineRe.FindStringSubmatch(line); m != nil && !strings.Contains(m[1], "${") {
				name = m[1]
			}
		}

		depth += strings.Count(line, "{") - strings.Count(line, "}")
	}
	return name, nil
}
