// Package avmparser extracts top-level parameter declarations from Azure
// Verified Modules (AVM) Bicep source, so their declared defaults can be
// compared against what a caller actually passes in.
package avmparser

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"
)

// Param is a top-level `param` declaration in an AVM module's main.bicep.
type Param struct {
	Name       string
	Type       string
	Default    string // raw source expression; empty when HasDefault is false
	HasDefault bool
}

// ParseParams extracts top-level param declarations from AVM module Bicep
// source. It does not evaluate expressions - Default holds the raw source
// text of the default value expression, unparsed.
func ParseParams(src []byte) ([]Param, error) {
	var params []Param

	scanner := bufio.NewScanner(bytes.NewReader(src))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		trimmed := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(trimmed, "param ") {
			continue
		}

		stmt := trimmed
		for !balanced(stmt) && scanner.Scan() {
			stmt += "\n" + scanner.Text()
		}

		p, err := parseParamStatement(stmt)
		if err != nil {
			return nil, fmt.Errorf("parsing %q: %w", firstLine(stmt), err)
		}
		params = append(params, p)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return params, nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// balanced reports whether brackets/braces/parens are balanced in s,
// ignoring characters inside single-quoted strings.
func balanced(s string) bool {
	depth := 0
	inString := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\'' && (i == 0 || s[i-1] != '\\'):
			inString = !inString
		case inString:
			continue
		case c == '{' || c == '[' || c == '(':
			depth++
		case c == '}' || c == ']' || c == ')':
			depth--
		}
	}
	return depth <= 0
}

// parseParamStatement parses a (possibly multi-line) `param NAME TYPE[ =
// DEFAULT]` statement.
func parseParamStatement(stmt string) (Param, error) {
	rest := strings.TrimSpace(strings.TrimPrefix(stmt, "param"))
	fields := strings.SplitN(rest, " ", 2)
	if len(fields) < 2 || fields[0] == "" {
		return Param{}, fmt.Errorf("malformed param statement: %q", stmt)
	}

	p := Param{Name: fields[0]}
	remainder := strings.TrimSpace(fields[1])

	i := strings.IndexAny(remainder, " \t")
	if i < 0 {
		p.Type = remainder
		return p, nil
	}
	p.Type = remainder[:i]

	after := strings.TrimSpace(remainder[i:])
	if !strings.HasPrefix(after, "=") {
		return p, nil
	}
	p.HasDefault = true
	p.Default = strings.TrimSpace(strings.TrimPrefix(after, "="))
	return p, nil
}
