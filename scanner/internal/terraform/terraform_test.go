package terraform

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nishan3411/cloudshield/scanner/internal/expr"
)

func write(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func read(t *testing.T, files map[string]string, varFiles ...string) (map[string]*Resource, *Result) {
	t.Helper()
	dir := write(t, files)
	for i, v := range varFiles {
		varFiles[i] = filepath.Join(dir, v)
	}
	result, err := LoadDir(dir, varFiles)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*Resource{}
	for _, r := range result.Resources {
		out[r.Address] = r
	}
	return out, result
}

func TestVariablesLocalsAndFunctions(t *testing.T) {
	r, _ := read(t, map[string]string{
		"main.tf": `
variable "days" { default = 3 }
variable "env" {}
variable "secret_name" {}
locals { name = "halden-${var.env}" }
resource "aws_db_instance" "a" {
  identifier              = upper(local.name)
  backup_retention_period = var.days
  db_name                 = var.secret_name
}`,
		"terraform.tfvars": `env = "prod"`,
		"extra.tfvars":     `days = 14`,
	}, "extra.tfvars")
	a := r["aws_db_instance.a"].Attrs
	if a["identifier"] != "HALDEN-PROD" {
		t.Errorf("identifier = %v", a["identifier"])
	}
	if a["backup_retention_period"] != 14 && a["backup_retention_period"] != 14.0 {
		t.Errorf("--var-file must win over the default, got %v", a["backup_retention_period"])
	}
	if !expr.IsUnknown(Plain(a["db_name"])) {
		t.Errorf("a variable without a value must be unknown, got %v", a["db_name"])
	}
}

func TestCountForEachAndDynamicBlocks(t *testing.T) {
	r, _ := read(t, map[string]string{"main.tf": `
resource "aws_ebs_volume" "none" { count = 0 }
resource "aws_ebs_volume" "two" { 
  count = 2
  size  = count.index + 10
}
resource "aws_s3_bucket" "each" {
  for_each = toset(["a", "b"])
  bucket   = "halden-${each.key}"
}
resource "aws_security_group" "web" {
  dynamic "ingress" {
    for_each = [80, 443]
    content {
      from_port = ingress.value
      to_port   = ingress.value
    }
  }
}`})
	if len(r) != 5 {
		t.Fatalf("got %d resources: %v", len(r), r)
	}
	if r[`aws_s3_bucket.each["b"]`].Attrs["bucket"] != "halden-b" {
		t.Errorf("each.key was not applied: %v", r[`aws_s3_bucket.each["b"]`].Attrs)
	}
	if blocks := r["aws_security_group.web"].Attrs["ingress"].([]any); len(blocks) != 2 {
		t.Errorf("dynamic block gave %d blocks", len(blocks))
	}
}

func TestLocalModuleGetsItsInputs(t *testing.T) {
	r, result := read(t, map[string]string{
		"main.tf": `
module "store" {
  source = "./modules/store"
  public = true
}
module "elsewhere" { source = "terraform-aws-modules/s3-bucket/aws" }
resource "aws_s3_bucket_policy" "p" { bucket = module.store.id }`,
		"modules/store/main.tf": `
variable "public" { default = false }
resource "aws_db_instance" "db" { publicly_accessible = var.public }
resource "aws_s3_bucket" "b" {}
output "id" { value = aws_s3_bucket.b.id }`,
	})
	db := r["module.store.aws_db_instance.db"]
	if db == nil || db.Attrs["publicly_accessible"] != true {
		t.Fatalf("module input was not applied: %+v", db)
	}
	if !strings.HasSuffix(db.Range.File, "modules/store/main.tf") || db.Range.Line != 3 {
		t.Errorf("location %+v", db.Range)
	}
	if ref, ok := FirstRef(r["aws_s3_bucket_policy.p"].Attrs["bucket"]); !ok || ref.Address != "module.store.aws_s3_bucket.b" {
		t.Errorf("the module output should lead to the bucket, got %v", ref)
	}
	if len(result.Warnings) != 1 || !strings.Contains(result.Warnings[0], "elsewhere") {
		t.Errorf("a remote module must be reported as not scanned, got %v", result.Warnings)
	}
}

func TestModuleOutsideTheRootIsNotRead(t *testing.T) {
	_, result := read(t, map[string]string{"main.tf": `module "x" { source = "../../../../etc" }`})
	if len(result.Warnings) != 1 {
		t.Errorf("warnings: %v", result.Warnings)
	}
}

func TestIgnoreComments(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	r, _ := read(t, map[string]string{"main.tf": `
resource "aws_s3_bucket" "a" {
  # cloudshield:ignore CS-AWS-S3-001 until=2026-06-01 reason=public website
  # cloudshield:ignore CS-AWS-S3-005 until=2026-05-31 reason=was temporary
  # cloudshield:ignore CS-AWS-S3-006
}`})
	ignores := r["aws_s3_bucket.a"].Ignores
	if len(ignores) != 3 {
		t.Fatalf("got %+v", ignores)
	}
	if ignores[0].Reason != "public website" || !ignores[0].Active(now) || ignores[1].Active(now) || !ignores[2].Active(now) {
		t.Errorf("got %+v", ignores)
	}
}

func TestSyntaxErrorIsReportedWithItsPlace(t *testing.T) {
	_, err := LoadDir(write(t, map[string]string{"main.tf": "resource \"a\" {\n  x = \n"}), nil)
	if err == nil || !strings.Contains(err.Error(), "main.tf:") {
		t.Errorf("err = %v", err)
	}
}

func TestSelfReferenceTerminates(t *testing.T) {
	read(t, map[string]string{
		"main.tf":   "locals {\n a = local.b\n b = local.a\n}\nmodule \"m\" { source = \"./m\" }",
		"m/main.tf": `module "again" { source = "../m" }`,
	})
}

func FuzzLoadDir(f *testing.F) {
	f.Add(`resource "aws_s3_bucket" "a" { bucket = "${var.x}-${local.y}" }`)
	f.Add(`resource "aws_iam_policy" "a" { policy = jsonencode({ Statement = [{ Action = aws_x.y.z }] }) }`)
	f.Fuzz(func(t *testing.T, code string) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(code), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _ = LoadDir(dir, nil) // must not panic or hang
	})
}
