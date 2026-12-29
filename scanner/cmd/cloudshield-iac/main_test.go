package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Nishan3411/cloudshield/scanner/internal/report"
)

var now = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

const demo = "../../../demo/terraform/"

func cli(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errs bytes.Buffer
	code := run(args, &out, &errs, now)
	return code, out.String(), errs.String()
}

func scanJSON(t *testing.T, args ...string) report.Report {
	t.Helper()
	code, out, errs := cli(t, append([]string{"scan", "--format", "json", "--fail-on", "none"}, args...)...)
	if code != exitClean {
		t.Fatalf("exit %d: %s", code, errs)
	}
	var r report.Report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestExitCodes(t *testing.T) {
	empty := t.TempDir()
	broken := filepath.Join(t.TempDir(), "x")
	_ = os.Mkdir(broken, 0o700)
	_ = os.WriteFile(filepath.Join(broken, "main.tf"), []byte("resource {"), 0o600)
	for _, c := range []struct {
		name string
		args []string
		want int
	}{
		{"findings", []string{"scan", demo + "insecure"}, exitFindings},
		{"fixed", []string{"scan", "--fail-on", "low", demo + "fixed"}, exitClean},
		{"report only", []string{"scan", "--fail-on", "none", demo + "insecure"}, exitClean},
		{"both directories", []string{"scan", demo + "fixed", demo + "insecure"}, exitFindings},
		{"missing path", []string{"scan", demo + "nope"}, exitError},
		{"nothing to scan", []string{"scan", empty}, exitError},
		{"syntax error", []string{"scan", broken}, exitError},
		{"bad threshold", []string{"scan", "--fail-on", "severe", demo + "fixed"}, exitError},
		{"bad format", []string{"scan", "--format", "xml", demo + "fixed"}, exitError},
		{"unknown flag", []string{"scan", "--nope", demo + "fixed"}, exitError},
		{"no policies", []string{"scan", "--policies", empty, demo + "fixed"}, exitError},
		{"not a plan", []string{"scan", "../../../policies/conformance/exposure.json"}, exitError},
		{"no command", nil, exitError},
		{"version", []string{"version"}, exitClean},
	} {
		t.Run(c.name, func(t *testing.T) {
			if code, out, errs := cli(t, c.args...); code != c.want {
				t.Errorf("exit %d, want %d\n%s%s", code, c.want, out, errs)
			}
		})
	}
}

func TestFindingsPointAtTheOffendingLine(t *testing.T) {
	source, err := os.ReadFile(demo + "insecure/main.tf")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(source), "\n")
	want := map[string]string{
		"CS-AWS-S3-001":  `resource "aws_s3_bucket_policy" "customer_documents"`,
		"CS-AWS-S3-003":  `resource "aws_s3_bucket_public_access_block" "customer_documents"`,
		"CS-AWS-S3-005":  `resource "aws_s3_bucket" "customer_documents"`,
		"CS-AWS-EC2-001": `ingress {`,
		"CS-AWS-RDS-001": `publicly_accessible = true`,
		"CS-AWS-IAM-007": `policy = jsonencode({`,
	}
	seen := 0
	for _, f := range scanJSON(t, demo+"insecure").Findings {
		expected, ok := want[f.Policy]
		if !ok {
			continue
		}
		seen++
		if got := lines[f.Location.Line-1]; !strings.Contains(got, expected) {
			t.Errorf("%s points at line %d %q, want %q", f.Policy, f.Location.Line, got, expected)
		}
		if f.Policy == "CS-AWS-EC2-001" && !strings.Contains(lines[f.Location.Line], "SSH") {
			t.Errorf("the finding is on the HTTPS rule, not the SSH rule (line %d)", f.Location.Line)
		}
	}
	if seen != len(want) {
		t.Errorf("saw %d of %d expected findings", seen, len(want))
	}
}

func failures(r report.Report) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Policy+" "+f.Resource)
	}
	sort.Strings(out)
	return out
}

func TestPlanAndSourceGiveTheSameFindings(t *testing.T) {
	const source, plan = "testdata/parity", "testdata/parity.plan.json"
	fromCode := scanJSON(t, source)
	fromPlan := scanJSON(t, plan)
	if a, b := failures(fromCode), failures(fromPlan); !reflect.DeepEqual(a, b) || len(a) == 0 {
		t.Errorf("source: %v\nplan:   %v", a, b)
	}
	for _, f := range fromPlan.Findings {
		if !strings.HasSuffix(f.Location.File, "parity.plan.json") || f.Location.Line == 0 {
			t.Errorf("plan location %+v", f.Location)
		}
	}
	for _, f := range scanJSON(t, "--source", source, plan).Findings {
		if !strings.HasSuffix(f.Location.File, "main.tf") {
			t.Errorf("with --source the finding should point at code, got %+v", f.Location)
		}
	}
}

func TestSuppressionNeedsToBeCurrent(t *testing.T) {
	code := `resource "aws_ebs_volume" "scratch" {
  # cloudshield:ignore CS-AWS-EC2-006 until=%s reason=scratch space
  size = 10
}`
	for until, suppressed := range map[string]bool{"2026-06-30": true, "2026-05-01": false} {
		dir := t.TempDir()
		_ = os.WriteFile(filepath.Join(dir, "main.tf"), []byte(fmt.Sprintf(strings.Replace(code, "CS-AWS-EC2-006", volumePolicy(t), 1), until)), 0o600)
		r := scanJSON(t, dir)
		if len(r.Findings) != 1 || r.Findings[0].Suppressed != suppressed {
			t.Fatalf("until %s: %+v", until, r.Findings)
		}
		if !suppressed && !strings.Contains(r.Findings[0].Note, "expired on 2026-05-01") {
			t.Errorf("note %q", r.Findings[0].Note)
		}
		want := exitFindings
		if suppressed {
			want = exitClean
		}
		if got, _, _ := cli(t, "scan", "--fail-on", "low", dir); got != want {
			t.Errorf("until %s: exit %d, want %d", until, got, want)
		}
	}
}

func volumePolicy(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "main.tf"), []byte(`resource "aws_ebs_volume" "v" { size = 1 }`), 0o600)
	r := scanJSON(t, dir)
	if len(r.Findings) != 1 {
		t.Fatalf("%+v", r.Findings)
	}
	return r.Findings[0].Policy
}

func TestUnknownValuesAreNotReportedAsPassOrFail(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "main.tf"), []byte(`
variable "public" {}
resource "aws_db_instance" "d" {
  publicly_accessible     = var.public
  storage_encrypted       = true
  backup_retention_period = 7
}`), 0o600)
	r := scanJSON(t, dir)
	if len(r.Findings) != 0 || len(r.Undetermined) != 1 || r.Undetermined[0].Policy != "CS-AWS-RDS-001" {
		t.Errorf("findings %v undetermined %v", r.Findings, r.Undetermined)
	}
}

func TestSARIF(t *testing.T) {
	file := filepath.Join(t.TempDir(), "out.sarif")
	if code, _, errs := cli(t, "scan", "--format", "sarif", "--output", file, demo+"insecure", demo+"fixed"); code != exitFindings {
		t.Fatalf("exit %d %s", code, errs)
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Version string
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string
					Rules []struct{ ID string }
				}
			}
			Results []struct {
				RuleID       string
				RuleIndex    int
				Level        string
				Fingerprints map[string]string `json:"partialFingerprints"`
				Suppressions []struct{ Kind, Justification string }
				Locations    []struct {
					Physical struct {
						Artifact struct{ URI string } `json:"artifactLocation"`
						Region   struct{ StartLine, EndLine int }
					} `json:"physicalLocation"`
				}
			}
		}
	}
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 || len(log.Runs[0].Results) == 0 {
		t.Fatalf("not a usable SARIF log: %.200s", raw)
	}
	run, suppressed, prints := log.Runs[0], 0, map[string]bool{}
	for _, r := range run.Results {
		if run.Tool.Driver.Rules[r.RuleIndex].ID != r.RuleID {
			t.Errorf("ruleIndex of %s points at %s", r.RuleID, run.Tool.Driver.Rules[r.RuleIndex].ID)
		}
		if !regexp.MustCompile(`^(error|warning|note)$`).MatchString(r.Level) {
			t.Errorf("level %q", r.Level)
		}
		region := r.Locations[0].Physical.Region
		if region.StartLine < 1 || region.EndLine < region.StartLine {
			t.Errorf("region %+v", region)
		}
		key := r.Fingerprints["cloudshieldResource/v1"]
		if key == "" || prints[key] {
			t.Errorf("fingerprint of %s is missing or not unique", r.RuleID)
		}
		prints[key] = true
		suppressed += len(r.Suppressions)
	}
	if suppressed != 1 {
		t.Errorf("%d suppressions, want 1", suppressed)
	}
}

func TestTextOutputIsClickable(t *testing.T) {
	_, out, _ := cli(t, "scan", demo+"insecure")
	if !regexp.MustCompile(`(?m)main\.tf:\d+: CRITICAL CS-AWS-S3-001 `).MatchString(out) {
		t.Errorf("no file:line prefix in\n%s", out)
	}
}
