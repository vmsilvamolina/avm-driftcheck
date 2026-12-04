// Package compiled reads the ARM JSON produced by `bicep build --stdout`
// and extracts the nested-deployment resources that correspond to AVM
// module references - each one carries both the caller's supplied
// parameter values and the module's own declared parameter defaults.
package compiled

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
)

// ModuleParam is a parameter declared by a nested module's own compiled
// template, i.e. the ARM JSON form of its `param x type = default`.
type ModuleParam struct {
	Type         string
	DefaultValue json.RawMessage
	HasDefault   bool
}

// DeploymentResource is a Microsoft.Resources/deployments resource in a
// compiled ARM template - the compiled form of one Bicep module reference.
type DeploymentResource struct {
	// Symbol is the Bicep symbolic name of the module, when the compiled
	// output records it: the resource key in a languageVersion 2.0 template
	// (`resources` is an object), or `copy.name` for a `for` loop module.
	// Empty otherwise.
	Symbol       string
	Name         string                     // deployment name; may be an ARM expression like "[format(...)]"
	UserParams   map[string]json.RawMessage // properties.parameters[x].value
	ModuleParams map[string]ModuleParam     // properties.template.parameters[x]
}

type armTemplate struct {
	// Resources is an array in classic templates and an object keyed by
	// symbolic name in languageVersion 2.0 templates, which Bicep emits
	// e.g. when a module omits `name:` or the file uses user-defined types.
	Resources json.RawMessage `json:"resources"`
}

type deploymentResourceJSON struct {
	Type string `json:"type"`
	Name string `json:"name"`
	Copy *struct {
		Name string `json:"name"`
	} `json:"copy"`
	Properties struct {
		Parameters map[string]struct {
			Value json.RawMessage `json:"value"`
		} `json:"parameters"`
		Template struct {
			Parameters map[string]struct {
				Type         string          `json:"type"`
				DefaultValue json.RawMessage `json:"defaultValue"`
			} `json:"parameters"`
		} `json:"template"`
	} `json:"properties"`
}

// FindDeploymentResources extracts every Microsoft.Resources/deployments
// resource from a compiled ARM JSON template.
func FindDeploymentResources(armJSON []byte) ([]DeploymentResource, error) {
	var tmpl armTemplate
	if err := json.Unmarshal(armJSON, &tmpl); err != nil {
		return nil, fmt.Errorf("parsing ARM template: %w", err)
	}

	type entry struct {
		symbol string
		raw    json.RawMessage
	}
	var entries []entry

	trimmed := bytes.TrimSpace(tmpl.Resources)
	switch {
	case len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")):
		return nil, nil
	case trimmed[0] == '[':
		var list []json.RawMessage
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, fmt.Errorf("parsing resources array: %w", err)
		}
		for _, raw := range list {
			entries = append(entries, entry{raw: raw})
		}
	case trimmed[0] == '{':
		var byName map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &byName); err != nil {
			return nil, fmt.Errorf("parsing resources object: %w", err)
		}
		keys := make([]string, 0, len(byName))
		for k := range byName {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			entries = append(entries, entry{symbol: k, raw: byName[k]})
		}
	default:
		return nil, fmt.Errorf("unexpected resources value: %.20s", trimmed)
	}

	var out []DeploymentResource
	for _, e := range entries {
		var res deploymentResourceJSON
		if err := json.Unmarshal(e.raw, &res); err != nil {
			return nil, fmt.Errorf("parsing resource: %w", err)
		}
		if res.Type != "Microsoft.Resources/deployments" {
			continue
		}

		symbol := e.symbol
		if symbol == "" && res.Copy != nil {
			symbol = res.Copy.Name
		}

		dr := DeploymentResource{
			Symbol:       symbol,
			Name:         res.Name,
			UserParams:   map[string]json.RawMessage{},
			ModuleParams: map[string]ModuleParam{},
		}
		for k, v := range res.Properties.Parameters {
			dr.UserParams[k] = v.Value
		}
		for k, v := range res.Properties.Template.Parameters {
			dr.ModuleParams[k] = ModuleParam{
				Type:         v.Type,
				DefaultValue: v.DefaultValue,
				HasDefault:   v.DefaultValue != nil,
			}
		}
		out = append(out, dr)
	}
	return out, nil
}
