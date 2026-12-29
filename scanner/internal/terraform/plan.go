package terraform

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"

	"github.com/Nishan3411/cloudshield/scanner/internal/expr"
)

type planModule struct {
	Resources []struct {
		Address string         `json:"address"`
		Mode    string         `json:"mode"`
		Type    string         `json:"type"`
		Name    string         `json:"name"`
		Values  map[string]any `json:"values"`
	} `json:"resources"`
	ChildModules []planModule `json:"child_modules"`
}

type configModule struct {
	Resources []struct {
		Address     string                     `json:"address"`
		Expressions map[string]json.RawMessage `json:"expressions"`
	} `json:"resources"`
	ModuleCalls map[string]struct {
		Module configModule `json:"module"`
	} `json:"module_calls"`
}

type planFile struct {
	FormatVersion string `json:"format_version"`
	PlannedValues struct {
		RootModule planModule `json:"root_module"`
	} `json:"planned_values"`
	ResourceChanges []struct {
		Address string `json:"address"`
		Change  struct {
			AfterUnknown map[string]any `json:"after_unknown"`
		} `json:"change"`
	} `json:"resource_changes"`
	Configuration struct {
		RootModule configModule `json:"root_module"`
	} `json:"configuration"`
}

var index = regexp.MustCompile(`\[[^\]]*\]`)

// LoadPlan reads the output of "terraform show -json". If the configuration is given as well, findings point
// at the .tf files; otherwise they point at the resource inside the plan file.
func LoadPlan(path string, source *Result) (*Result, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var plan planFile
	if err := json.Unmarshal(raw, &plan); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if plan.FormatVersion == "" {
		return nil, fmt.Errorf("%s is not a Terraform plan in JSON form (create one with: terraform show -json plan.out)", path)
	}
	unknowns := map[string]map[string]any{}
	for _, change := range plan.ResourceChanges {
		unknowns[change.Address] = change.Change.AfterUnknown
	}
	references := map[string]map[string][]string{}
	collectReferences(plan.Configuration.RootModule, "", references)
	declared := map[string]*Resource{}
	if source != nil {
		for _, r := range source.Resources {
			declared[index.ReplaceAllString(r.Address, "")] = r
		}
	}
	result := &Result{Files: []string{path}}
	var walk func(planModule)
	walk = func(m planModule) {
		for _, r := range m.Resources {
			if r.Mode != "managed" {
				continue
			}
			attrs := map[string]any{}
			for key, value := range r.Values {
				if value != nil {
					attrs[key] = whole(value)
				}
			}
			plain := index.ReplaceAllString(r.Address, "")
			for key, state := range unknowns[r.Address] {
				if state == true {
					attrs[key] = expr.MakeUnknown("known only after apply")
				}
			}
			for key, target := range references[plain] {
				_, present := attrs[key]
				if (!present || expr.IsUnknown(attrs[key])) && len(target) == 1 {
					attrs[key] = Ref{Address: target[0], Attr: "id"}
				}
			}
			resource := &Resource{Address: r.Address, Type: r.Type, Name: r.Name, Attrs: attrs, Ranges: map[string]Location{}, Range: inPlan(path, raw, r.Address)}
			if d := declared[plain]; d != nil {
				resource.Range, resource.Ranges, resource.Ignores = d.Range, d.Ranges, d.Ignores
			}
			result.Resources = append(result.Resources, resource)
		}
		for _, child := range m.ChildModules {
			walk(child)
		}
	}
	walk(plan.PlannedValues.RootModule)
	return result, nil
}

// collectReferences records, per resource and argument, which resources the argument refers to.
func collectReferences(m configModule, prefix string, into map[string]map[string][]string) {
	for _, r := range m.Resources {
		for key, raw := range r.Expressions {
			var e struct {
				References []string `json:"references"`
			}
			if json.Unmarshal(raw, &e) != nil {
				continue // a nested block
			}
			seen := map[string]bool{}
			var targets []string
			for _, reference := range e.References {
				if parts := resourceAddress.FindString(reference); parts != "" && !seen[parts] {
					seen[parts] = true
					targets = append(targets, prefix+parts)
				}
			}
			address := prefix + r.Address
			if into[address] == nil {
				into[address] = map[string][]string{}
			}
			into[address][key] = targets
		}
	}
	for name, call := range m.ModuleCalls {
		collectReferences(call.Module, prefix+"module."+name+".", into)
	}
}

var resourceAddress = regexp.MustCompile(`^(aws|azurerm|google)_[a-z0-9_]+\.[A-Za-z0-9_-]+`)

func inPlan(path string, raw []byte, address string) Location {
	quoted, _ := json.Marshal(address)
	line := 1
	if at := bytes.Index(raw, quoted); at >= 0 {
		line += bytes.Count(raw[:at], []byte("\n"))
	}
	return Location{File: filepath.ToSlash(path), Line: line, EndLine: line}
}

// whole gives JSON numbers the same types the HCL reader produces, and drops nulls inside blocks.
func whole(v any) any {
	switch t := v.(type) {
	case float64:
		if t == math.Trunc(t) && math.Abs(t) < 1<<53 {
			return int(t)
		}
	case []any:
		for i := range t {
			t[i] = whole(t[i])
		}
	case map[string]any:
		for key, item := range t {
			if item == nil {
				delete(t, key)
			} else {
				t[key] = whole(item)
			}
		}
	}
	return v
}
