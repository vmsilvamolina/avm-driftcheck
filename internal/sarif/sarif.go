// Package sarif renders drift findings as a SARIF 2.1.0 log, so CI systems
// (GitHub code scanning, Azure DevOps) can annotate the offending line
// directly on a pull request.
package sarif

import (
	"encoding/json"
	"fmt"
	"path/filepath"

	"github.com/vmsilvamolina/avm-driftcheck/internal/rules"
)

const schemaURI = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

type log struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []run  `json:"runs"`
}

type run struct {
	Tool    tool     `json:"tool"`
	Results []result `json:"results"`
}

type tool struct {
	Driver driver `json:"driver"`
}

type driver struct {
	Name           string `json:"name"`
	InformationURI string `json:"informationUri"`
	Rules          []rule `json:"rules"`
}

type rule struct {
	ID               string      `json:"id"`
	ShortDescription textMessage `json:"shortDescription"`
	FullDescription  textMessage `json:"fullDescription"`
	DefaultConfig    ruleConfig  `json:"defaultConfiguration"`
}

type ruleConfig struct {
	Level string `json:"level"`
}

type textMessage struct {
	Text string `json:"text"`
}

type result struct {
	RuleID    string      `json:"ruleId"`
	Level     string      `json:"level"`
	Message   textMessage `json:"message"`
	Locations []location  `json:"locations"`
}

type location struct {
	PhysicalLocation physicalLocation `json:"physicalLocation"`
}

type physicalLocation struct {
	ArtifactLocation artifactLocation `json:"artifactLocation"`
	Region           *region          `json:"region,omitempty"`
}

type artifactLocation struct {
	URI string `json:"uri"`
}

type region struct {
	StartLine int `json:"startLine"`
}

// ruleID identifies a SARIF rule by module + parameter, so the same
// parameter on different modules gets distinct, stable rule IDs.
func ruleID(f rules.Finding) string {
	return fmt.Sprintf("avm-drift/%s/%s", f.ModulePath, f.Param)
}

// Marshal renders findings as an indented SARIF 2.1.0 JSON document. Each
// result's artifact URI is its finding's File, with forward slashes; pass
// paths relative to the repository root for code scanning to place them.
func Marshal(findings []rules.Finding) ([]byte, error) {
	seen := map[string]bool{}
	// Non-nil so they encode as [] rather than null, which SARIF consumers
	// such as GitHub code scanning reject.
	ruleDefs := []rule{}
	results := []result{}

	for _, f := range findings {
		id := ruleID(f)
		if !seen[id] {
			seen[id] = true
			ruleDefs = append(ruleDefs, rule{
				ID:               id,
				ShortDescription: textMessage{Text: fmt.Sprintf("%s overridden with a less secure value", f.Param)},
				FullDescription:  textMessage{Text: f.Why},
				DefaultConfig:    ruleConfig{Level: "error"},
			})
		}

		loc := physicalLocation{ArtifactLocation: artifactLocation{URI: filepath.ToSlash(f.File)}}
		if f.Line > 0 {
			loc.Region = &region{StartLine: f.Line}
		}

		results = append(results, result{
			RuleID: id,
			Level:  "error",
			Message: textMessage{Text: fmt.Sprintf(
				"%s: %s = %s, module default is %s - %s",
				f.DeploymentName, f.Param, f.UserValue, f.DefaultValue, f.Why,
			)},
			Locations: []location{{PhysicalLocation: loc}},
		})
	}

	l := log{
		Schema:  schemaURI,
		Version: "2.1.0",
		Runs: []run{{
			Tool: tool{Driver: driver{
				Name:           "avm-driftcheck",
				InformationURI: "https://github.com/vmsilvamolina/avm-driftcheck",
				Rules:          ruleDefs,
			}},
			Results: results,
		}},
	}
	return json.MarshalIndent(l, "", "  ")
}
