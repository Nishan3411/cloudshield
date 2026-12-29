// Package report runs the policies over mapped resources and writes the result as text, JSON or SARIF.
package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Nishan3411/cloudshield/scanner/internal/mapping"
	"github.com/Nishan3411/cloudshield/scanner/internal/policy"
	"github.com/Nishan3411/cloudshield/scanner/internal/terraform"
)

// Finding is one failed policy on one resource.
type Finding struct {
	Policy      string              `json:"policy"`
	Title       string              `json:"title"`
	Severity    string              `json:"severity"`
	Resource    string              `json:"resource"`
	Location    terraform.Location  `json:"location"`
	Evidence    []string            `json:"evidence"`
	Rationale   string              `json:"rationale"`
	Remediation map[string]string   `json:"remediation"`
	Frameworks  map[string][]string `json:"frameworks,omitempty"`
	Suppressed  bool                `json:"suppressed"`
	Reason      string              `json:"suppression_reason,omitempty"`
	Until       string              `json:"suppression_until,omitempty"`
	Note        string              `json:"note,omitempty"`
}

// Undetermined is a policy that could not be decided from the code alone.
type Undetermined struct {
	Policy   string             `json:"policy"`
	Resource string             `json:"resource"`
	Location terraform.Location `json:"location"`
}

// Summary counts what happened.
type Summary struct {
	Files        int            `json:"files"`
	Resources    int            `json:"resources"`
	Checks       int            `json:"checks"`
	Passed       int            `json:"passed"`
	Failed       map[string]int `json:"failed"`
	Suppressed   int            `json:"suppressed"`
	Undetermined int            `json:"undetermined"`
}

// Report is the full result of one run.
type Report struct {
	Tool         string         `json:"tool"`
	Version      string         `json:"version"`
	Summary      Summary        `json:"summary"`
	Findings     []Finding      `json:"findings"`
	Undetermined []Undetermined `json:"undetermined"`
	NotCovered   map[string]int `json:"resource_types_not_covered"`
	Warnings     []string       `json:"warnings"`
	rules        []*policy.Policy
}

// Build evaluates every policy. Paths in the report are relative to base where possible.
func Build(policies []*policy.Policy, in *terraform.Result, version, base string, now time.Time) (*Report, error) {
	resources, uncovered := mapping.Map(in.Resources)
	r := &Report{Tool: "cloudshield-iac", Version: version, Findings: []Finding{}, Undetermined: []Undetermined{}, NotCovered: uncovered, Warnings: in.Warnings, rules: policies}
	if r.Warnings == nil {
		r.Warnings = []string{}
	}
	r.Summary = Summary{Files: len(in.Files), Resources: len(in.Resources), Failed: map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}}
	for _, resource := range resources {
		for _, p := range policies {
			if p.Resource != resource.Type {
				continue
			}
			outcome, evidence, err := p.Evaluate(resource.Facts)
			if err != nil {
				return nil, err
			}
			at := relative(locate(resource, evidence), base)
			switch outcome {
			case policy.Pass:
				r.Summary.Checks++
				r.Summary.Passed++
			case policy.Undetermined:
				r.Undetermined = append(r.Undetermined, Undetermined{p.ID, resource.Address, relative(resource.Range, base)})
			case policy.Fail:
				r.Summary.Checks++
				f := Finding{Policy: p.ID, Title: p.Title, Severity: p.Severity, Resource: resource.Address, Location: at, Evidence: evidence, Rationale: strings.TrimSpace(p.Rationale), Remediation: p.Remediation, Frameworks: p.Frameworks}
				suppress(&f, resource.Ignores, now)
				if f.Suppressed {
					r.Summary.Suppressed++
				} else {
					r.Summary.Failed[f.Severity]++
				}
				r.Findings = append(r.Findings, f)
			}
		}
	}
	r.Summary.Undetermined = len(r.Undetermined)
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.Suppressed != b.Suppressed {
			return !a.Suppressed
		}
		if policy.Rank[a.Severity] != policy.Rank[b.Severity] {
			return policy.Rank[a.Severity] > policy.Rank[b.Severity]
		}
		if a.Location.File != b.Location.File {
			return a.Location.File < b.Location.File
		}
		if a.Location.Line != b.Location.Line {
			return a.Location.Line < b.Location.Line
		}
		return a.Policy < b.Policy
	})
	return r, nil
}

func suppress(f *Finding, ignores []terraform.Ignore, now time.Time) {
	for _, ignore := range ignores {
		if ignore.Policy != f.Policy {
			continue
		}
		until := ""
		if ignore.Until != nil {
			until = ignore.Until.Format("2006-01-02")
		}
		if ignore.Active(now) {
			f.Suppressed, f.Reason, f.Until, f.Note = true, ignore.Reason, until, ""
			return
		}
		f.Note = "The inline exception for this finding expired on " + until + "."
	}
}

// locate picks the most specific place: the setting that failed, or else the resource.
func locate(r *mapping.Resource, evidence []string) terraform.Location {
	for _, path := range evidence {
		for key := path; key != ""; key = key[:max(strings.LastIndex(key, "."), 0)] {
			if at, ok := r.Ranges[key]; ok && at.Line > 0 {
				return at
			}
		}
	}
	return r.Range
}

func relative(at terraform.Location, base string) terraform.Location {
	full, err := filepath.Abs(at.File)
	if err != nil {
		return at
	}
	if rel, err := filepath.Rel(base, full); err == nil && !strings.HasPrefix(rel, "..") {
		at.File = filepath.ToSlash(rel)
	}
	return at
}

// Fails reports whether an unsuppressed finding is at or above the threshold.
func (r *Report) Fails(threshold string) bool {
	for _, f := range r.Findings {
		if !f.Suppressed && threshold != "none" && policy.Rank[f.Severity] >= policy.Rank[threshold] {
			return true
		}
	}
	return false
}

// JSON writes the report as indented JSON.
func (r *Report) JSON(w io.Writer) error { return encode(w, r) }

func encode(w io.Writer, v any) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	e.SetEscapeHTML(false)
	return e.Encode(v)
}

// Text writes the report for people.
func (r *Report) Text(w io.Writer) error {
	var b strings.Builder
	for _, f := range r.Findings {
		if f.Suppressed {
			continue
		}
		fmt.Fprintf(&b, "%s:%d: %s %s %s\n    %s\n    fix: %s\n", f.Location.File, f.Location.Line, strings.ToUpper(f.Severity), f.Policy, f.Title, f.Resource, strings.TrimSpace(f.Remediation["summary"]))
		if f.Note != "" {
			fmt.Fprintf(&b, "    note: %s\n", f.Note)
		}
	}
	for _, f := range r.Findings {
		if f.Suppressed {
			fmt.Fprintf(&b, "%s:%d: suppressed %s %s (%s)\n", f.Location.File, f.Location.Line, f.Policy, f.Resource, orDefault(f.Reason, "no reason given"))
		}
	}
	for _, warning := range r.Warnings {
		fmt.Fprintf(&b, "warning: %s\n", warning)
	}
	if len(r.Findings) > 0 || len(r.Warnings) > 0 {
		b.WriteString("\n")
	}
	s := r.Summary
	fmt.Fprintf(&b, "%d resources in %d files, %d checks: %d passed, %d failed (%d critical, %d high, %d medium, %d low), %d suppressed, %d could not be decided before apply\n",
		s.Resources, s.Files, s.Checks, s.Passed, s.Checks-s.Passed-s.Suppressed, s.Failed["critical"], s.Failed["high"], s.Failed["medium"], s.Failed["low"], s.Suppressed, s.Undetermined)
	_, err := io.WriteString(w, b.String())
	return err
}

func orDefault(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

type object = map[string]any

// security-severity is GitHub's 0 to 10 scale for sorting code scanning alerts.
var levels = map[string][2]string{"critical": {"error", "9.5"}, "high": {"error", "8.0"}, "medium": {"warning", "5.5"}, "low": {"note", "2.0"}}

// SARIF writes SARIF 2.1.0, the format GitHub code scanning reads.
func (r *Report) SARIF(w io.Writer) error {
	rules, position := []object{}, map[string]int{}
	used := map[string]bool{}
	for _, f := range r.Findings {
		used[f.Policy] = true
	}
	for _, p := range r.rules {
		if !used[p.ID] {
			continue
		}
		position[p.ID] = len(rules)
		tags := []string{"security", p.Category}
		for framework, controls := range p.Frameworks {
			for _, control := range controls {
				tags = append(tags, framework+"/"+control)
			}
		}
		sort.Strings(tags[2:])
		fix := strings.TrimSpace(p.Remediation["summary"])
		help := fix
		if snippet := p.Remediation["terraform"]; snippet != "" {
			help += "\n\n```hcl\n" + strings.TrimSpace(snippet) + "\n```"
		}
		rules = append(rules, object{
			"id": p.ID, "shortDescription": object{"text": p.Title}, "fullDescription": object{"text": strings.TrimSpace(p.Rationale)},
			"help": object{"text": fix, "markdown": help}, "defaultConfiguration": object{"level": levels[p.Severity][0]},
			"properties": object{"tags": tags, "security-severity": levels[p.Severity][1]},
		})
	}
	results := []object{}
	for _, f := range r.Findings {
		// The fingerprint leaves out the line so that moving code does not open a new alert.
		sum := sha256.Sum256([]byte(f.Policy + "\x00" + f.Resource + "\x00" + f.Location.File))
		result := object{
			"ruleId": f.Policy, "ruleIndex": position[f.Policy], "level": levels[f.Severity][0],
			"message": object{"text": f.Title + ": " + f.Resource + ". " + strings.TrimSpace(f.Remediation["summary"])},
			"locations": []object{{
				"physicalLocation": object{"artifactLocation": object{"uri": f.Location.File}, "region": object{"startLine": f.Location.Line, "endLine": max(f.Location.EndLine, f.Location.Line)}},
				"logicalLocations": []object{{"fullyQualifiedName": f.Resource, "kind": "resource"}},
			}},
			"partialFingerprints": object{"cloudshieldResource/v1": hex.EncodeToString(sum[:16])},
		}
		if f.Suppressed {
			result["suppressions"] = []object{{"kind": "inSource", "justification": orDefault(f.Reason, "no reason given")}}
		}
		results = append(results, result)
	}
	return encode(w, object{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
		"runs": []object{{"tool": object{"driver": object{"name": r.Tool, "version": r.Version, "rules": rules}}, "results": results, "columnKind": "utf16CodeUnits"}},
	})
}
