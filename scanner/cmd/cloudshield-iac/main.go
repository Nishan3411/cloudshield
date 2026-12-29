// Command cloudshield-iac checks Terraform configuration and plan files against the CloudShield policies.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Nishan3411/cloudshield/scanner/internal/policy"
	"github.com/Nishan3411/cloudshield/scanner/internal/report"
	"github.com/Nishan3411/cloudshield/scanner/internal/terraform"
)

const version = "1.0.0"

const usage = `cloudshield-iac checks Terraform against the CloudShield policies. It never runs Terraform.

Usage:
  cloudshield-iac scan [options] PATH...

PATH is a directory with .tf files, or a plan made with: terraform show -json plan.out > plan.json

Options:
  --policies DIR      policy pack (default: $CLOUDSHIELD_POLICY_DIR, or "policies" here or above)
  --format FORMAT     text, json or sarif (default text)
  --output FILE       write the report to a file instead of standard output
  --fail-on LEVEL     lowest severity that fails the run: critical, high, medium, low, none (default medium)
  --var-file FILE     extra .tfvars file, repeatable
  --source DIR        with a plan: the .tf files it was made from, so findings point at code

Exit codes: 0 nothing at or above --fail-on, 1 findings, 2 the scan could not run.
`

const (
	exitClean    = 0
	exitFindings = 1
	exitError    = 2
)

type repeated []string

func (r *repeated) String() string     { return strings.Join(*r, ",") }
func (r *repeated) Set(v string) error { *r = append(*r, v); return nil }

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, time.Now())) }

func run(args []string, stdout, stderr io.Writer, now time.Time) int {
	if len(args) == 1 && (args[0] == "version" || args[0] == "--version") {
		fmt.Fprintln(stdout, "cloudshield-iac", version)
		return exitClean
	}
	if len(args) == 1 && (args[0] == "help" || args[0] == "--help" || args[0] == "-h") {
		fmt.Fprint(stdout, usage)
		return exitClean
	}
	if len(args) == 0 || args[0] != "scan" {
		fmt.Fprint(stderr, usage)
		return exitError
	}
	failed, err := scan(args[1:], stdout, stderr, now)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return exitClean
	case err != nil:
		fmt.Fprintln(stderr, "error:", err)
		return exitError
	case failed:
		return exitFindings
	}
	return exitClean
}

func scan(args []string, stdout, stderr io.Writer, now time.Time) (bool, error) {
	flags := flag.NewFlagSet("scan", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { fmt.Fprint(stderr, usage) }
	policyDir := flags.String("policies", "", "")
	format := flags.String("format", "text", "")
	output := flags.String("output", "", "")
	failOn := flags.String("fail-on", "medium", "")
	source := flags.String("source", "", "")
	var varFiles repeated
	flags.Var(&varFiles, "var-file", "")
	if err := flags.Parse(args); err != nil {
		return false, err
	}
	if flags.NArg() == 0 {
		return false, errors.New("give at least one directory or plan file")
	}
	if policy.Rank[*failOn] == 0 && *failOn != "none" {
		return false, fmt.Errorf("--fail-on %q: use critical, high, medium, low or none", *failOn)
	}
	if *format != "text" && *format != "json" && *format != "sarif" {
		return false, fmt.Errorf("--format %q: use text, json or sarif", *format)
	}
	dir, err := findPolicies(*policyDir)
	if err != nil {
		return false, err
	}
	policies, err := policy.Load(dir)
	if err != nil {
		return false, err
	}
	all := &terraform.Result{}
	for _, path := range flags.Args() {
		result, err := load(path, *source, varFiles)
		if err != nil {
			return false, err
		}
		all.Resources = append(all.Resources, result.Resources...)
		all.Warnings = append(all.Warnings, result.Warnings...)
		all.Files = append(all.Files, result.Files...)
	}
	if len(all.Files) == 0 {
		return false, errors.New("no Terraform files found") // a typo in the path must not look like a clean scan
	}
	base, err := os.Getwd()
	if err != nil {
		return false, err
	}
	result, err := report.Build(policies, all, version, base, now)
	if err != nil {
		return false, err
	}
	w := stdout
	if *output != "" {
		file, err := os.Create(*output)
		if err != nil {
			return false, err
		}
		defer file.Close()
		w = file
	}
	write := map[string]func(io.Writer) error{"text": result.Text, "json": result.JSON, "sarif": result.SARIF}[*format]
	return result.Fails(*failOn), write(w)
}

func load(path, source string, varFiles []string) (*terraform.Result, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return terraform.LoadDir(path, varFiles)
	}
	if !strings.HasSuffix(path, ".json") {
		return nil, fmt.Errorf("%s: give a directory, or a plan as .json", path)
	}
	var declared *terraform.Result
	if source != "" {
		if declared, err = terraform.LoadDir(source, varFiles); err != nil {
			return nil, err
		}
	}
	return terraform.LoadPlan(path, declared)
}

func findPolicies(given string) (string, error) {
	if given == "" {
		given = os.Getenv("CLOUDSHIELD_POLICY_DIR")
	}
	if given != "" {
		return given, nil
	}
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		candidate := filepath.Join(dir, "policies")
		if info, err := os.Stat(filepath.Join(candidate, "aws")); err == nil && info.IsDir() {
			return candidate, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("policy pack not found, use --policies DIR")
		}
		dir = parent
	}
}
