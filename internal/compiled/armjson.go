// Package compiled reads the ARM JSON produced by `bicep build --stdout`
// and extracts the nested-deployment resources that correspond to AVM
// module references - each one carries both the caller's supplied
// parameter values and the module's own declared parameter defaults.
package compiled

import (
	"encoding/json"
	"fmt"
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
	Name         string
	UserParams   map[string]json.RawMessage // properties.parameters[x].value
	ModuleParams map[string]ModuleParam     // properties.template.parameters[x]
}

type armTemplate struct {
	Resources []json.RawMessage `json:"resources"`
}

type deploymentResourceJSON struct {
	Type       string `json:"type"`
	Name       string `json:"name"`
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

	var out []DeploymentResource
	for _, raw := range tmpl.Resources {
		var res deploymentResourceJSON
		if err := json.Unmarshal(raw, &res); err != nil {
			return nil, fmt.Errorf("parsing resource: %w", err)
		}
		if res.Type != "Microsoft.Resources/deployments" {
			continue
		}

		dr := DeploymentResource{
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
