package mapping

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Nishan3411/cloudshield/scanner/internal/exposure"
	"github.com/Nishan3411/cloudshield/scanner/internal/policy"
	"github.com/Nishan3411/cloudshield/scanner/internal/terraform"
)

func pack(t *testing.T) []*policy.Policy {
	t.Helper()
	policies, err := policy.Load("../../../policies")
	if err != nil {
		t.Fatal(err)
	}
	return policies
}

func scan(t *testing.T, code string) []*Resource {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := terraform.LoadDir(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	resources, _ := Map(result.Resources)
	return resources
}

func outcomes(t *testing.T, p *policy.Policy, resources []*Resource) map[policy.Outcome]int {
	t.Helper()
	seen := map[policy.Outcome]int{}
	for _, r := range resources {
		if r.Type == p.Resource {
			got, _, err := p.Evaluate(r.Facts)
			if err != nil {
				t.Fatal(err)
			}
			seen[got]++
		}
	}
	return seen
}

// Types only a live account can answer for (a key's age, whether MFA is on) are never mapped from code.
var liveOnly = map[string]bool{"aws.guardduty.detector": true, "aws.region": true, "azure.subscription": true, "gcp.project": true, "gcp.iam.service_account": true}

// Each policy carries a passing and a failing configuration. Python runs them too, so both engines agree.
func TestPolicyExamples(t *testing.T) {
	ran := 0
	for _, p := range pack(t) {
		for name, facts := range map[string]map[string]any{"pass": p.Tests.Pass, "fail": p.Tests.Fail} {
			if needsClock(facts) {
				continue
			}
			ran++
			t.Run(p.ID+"/"+name, func(t *testing.T) {
				for _, key := range []string{"ingress", "rules"} {
					if rules, ok := facts[key]; ok {
						facts[ruleKey] = ruleList(rules)
					}
				}
				if facts["account_id"] == nil {
					facts["account_id"] = "111122223333"
				}
				Derive(p.Resource, facts)
				got, _, err := p.Evaluate(facts)
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != name {
					t.Errorf("got %s, want %s", got, name)
				}
			})
		}
	}
	if ran < 100 {
		t.Errorf("only %d examples ran", ran)
	}
}

// Key ages need today's date and live data; the scanner has neither.
func needsClock(facts map[string]any) bool {
	return facts["access_keys"] != nil || facts["user_managed_keys"] != nil || facts["project_roles"] != nil
}

func ruleList(items any) []located {
	out := []located{}
	for _, item := range exposure.List(items) {
		m := item.(map[string]any)
		sources, _ := texts(m["sources"])
		access, _ := m["access"].(string)
		if access == "" {
			access = "allow"
		}
		protocol, _ := m["protocol"].(string)
		priority, _ := number(m["priority"])
		from, okFrom := number(m["from_port"])
		to, okTo := number(m["to_port"])
		if !okFrom || !okTo {
			from, to = -1, -1
		}
		out = append(out, located{exposure.Rule{Access: access, Priority: priority, Protocol: protocol, From: from, To: to, Sources: sources}, terraform.Location{}})
	}
	return out
}

// The fix we show must satisfy the policy it is shown for.
func TestEveryTerraformRemediationPassesItsOwnPolicy(t *testing.T) {
	checked := 0
	for _, p := range pack(t) {
		snippet := p.Remediation["terraform"]
		if snippet == "" {
			continue
		}
		t.Run(p.ID, func(t *testing.T) {
			seen := outcomes(t, p, scan(t, snippet))
			if seen[policy.Fail] > 0 || seen[policy.Undetermined] > 0 {
				t.Errorf("outcomes %v for\n%s", seen, snippet)
			}
			if seen[policy.Pass] == 0 {
				t.Logf("the snippet has no resource this policy applies to")
				if !liveOnly[p.Resource] {
					t.Errorf("no %s in the snippet", p.Resource)
				}
			}
		})
		checked++
	}
	if checked < 40 {
		t.Errorf("only %d snippets checked", checked)
	}
}
