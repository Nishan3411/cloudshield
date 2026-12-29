// Package policy loads the YAML policy pack shared with the Python backend.
package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/Nishan3411/cloudshield/scanner/internal/expr"
	"gopkg.in/yaml.v3"
)

// Policy is one check. Only the fields the scanner needs are decoded.
type Policy struct {
	ID          string              `yaml:"id"`
	Title       string              `yaml:"title"`
	Resource    string              `yaml:"resource"`
	Severity    string              `yaml:"severity"`
	Category    string              `yaml:"category"`
	Rationale   string              `yaml:"rationale"`
	Remediation map[string]string   `yaml:"remediation"`
	Frameworks  map[string][]string `yaml:"frameworks"`
	When        map[string]any      `yaml:"when"`
	Check       map[string]any      `yaml:"check"`
	Tests       struct {
		Pass map[string]any `yaml:"pass"`
		Fail map[string]any `yaml:"fail"`
	} `yaml:"tests"`
}

// Outcome of one policy on one resource.
type Outcome string

const (
	Pass          Outcome = "pass"
	Fail          Outcome = "fail"
	Undetermined  Outcome = "unknown"
	NotApplicable Outcome = "not_applicable"
)

// Rank orders severities, highest first.
var Rank = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}

// Evaluate applies the policy to normalised facts and returns the paths that failed.
func (p *Policy) Evaluate(facts map[string]any) (Outcome, []string, error) {
	gate := expr.True
	if p.When != nil {
		var err error
		if gate, err = expr.Evaluate(p.When, facts); err != nil {
			return Undetermined, nil, fmt.Errorf("%s: %w", p.ID, err)
		}
	}
	if gate == expr.False {
		return NotApplicable, nil, nil
	}
	result, err := expr.Evaluate(p.Check, facts)
	switch {
	case err != nil:
		return Undetermined, nil, fmt.Errorf("%s: %w", p.ID, err)
	case result == expr.True:
		return Pass, nil, nil
	case gate == expr.Unknown || result == expr.Unknown:
		return Undetermined, nil, nil
	}
	return Fail, expr.FailingPaths(p.Check, facts), nil
}

// Load reads every policy under dir/{aws,azure,gcp}.
func Load(dir string) ([]*Policy, error) {
	var out []*Policy
	for _, provider := range []string{"aws", "azure", "gcp"} {
		files, err := filepath.Glob(filepath.Join(dir, provider, "*.yaml"))
		if err != nil {
			return nil, err
		}
		sort.Strings(files)
		for _, file := range files {
			raw, err := os.ReadFile(file)
			if err != nil {
				return nil, err
			}
			var pack struct {
				Policies []*Policy `yaml:"policies"`
			}
			if err := yaml.Unmarshal(raw, &pack); err != nil {
				return nil, fmt.Errorf("%s: %w", file, err)
			}
			for _, p := range pack.Policies {
				if p.ID == "" || p.Resource == "" || Rank[p.Severity] == 0 || p.Check == nil {
					return nil, fmt.Errorf("%s: policy %q is incomplete", file, p.ID)
				}
				if err := expr.Validate(p.Check); err != nil {
					return nil, fmt.Errorf("%s: %s: %w", file, p.ID, err)
				}
				if p.When != nil {
					if err := expr.Validate(p.When); err != nil {
						return nil, fmt.Errorf("%s: %s: %w", file, p.ID, err)
					}
				}
				out = append(out, p)
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no policies found under %s", dir)
	}
	return out, nil
}
