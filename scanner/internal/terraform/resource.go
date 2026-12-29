// Package terraform reads Terraform configuration and plan files into a common resource form.
//
// It is a static reader: no providers, no state, no network. What cannot be known before apply is carried
// as an explicit unknown, and references between resources are kept as references.
package terraform

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Nishan3411/cloudshield/scanner/internal/expr"
)

// Location is a place in a file. Line numbers start at 1.
type Location struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	EndLine int    `json:"end_line"`
}

// Ref is a reference to an attribute of another resource, for example aws_s3_bucket.logs.arn.
type Ref struct {
	Address string
	Attr    string
}

// Ignore is an inline suppression comment.
type Ignore struct {
	Policy string
	Until  *time.Time
	Reason string
}

// Active reports whether the suppression has not expired.
func (i Ignore) Active(now time.Time) bool {
	return i.Until == nil || now.Before(i.Until.AddDate(0, 0, 1))
}

// Resource is one resource instance. Nested blocks are lists of maps under the block name.
type Resource struct {
	Address string
	Type    string
	Name    string
	Attrs   map[string]any
	Range   Location
	Ranges  map[string]Location // by top-level attribute or block name
	Ignores []Ignore
}

// BlockRange is the key under which a nested block remembers its own location.
const BlockRange = "$range"

// Result is everything read from the inputs.
type Result struct {
	Resources []*Resource
	Warnings  []string
	Files     []string
}

const refOpen, refClose = "${ref:", "}"

func refToken(address, attr string) string { return refOpen + address + "#" + attr + refClose }

// parseRef recognises a string that is exactly one reference token.
func parseRef(s string) (Ref, bool) {
	if !strings.HasPrefix(s, refOpen) || !strings.HasSuffix(s, refClose) || strings.Count(s, refOpen) != 1 {
		return Ref{}, false
	}
	address, attr, ok := strings.Cut(s[len(refOpen):len(s)-1], "#")
	return Ref{address, attr}, ok
}

var refPattern = regexp.MustCompile(`\$\{ref:([^#}]+)#([^}]*)\}`)

// FirstRef finds a reference anywhere in a value, such as inside "${aws_s3_bucket.x.arn}/*".
func FirstRef(v any) (Ref, bool) {
	switch t := v.(type) {
	case Ref:
		return t, true
	case string:
		if m := refPattern.FindStringSubmatch(t); m != nil {
			return Ref{m[1], m[2]}, true
		}
	}
	return Ref{}, false
}

// Plain returns the value without references: a reference is unknown until apply.
func Plain(v any) any {
	switch t := v.(type) {
	case Ref:
		return expr.MakeUnknown(fmt.Sprintf("%s.%s is known only after apply", t.Address, t.Attr))
	case string:
		if strings.Contains(t, refOpen) {
			return expr.MakeUnknown("depends on a value known only after apply")
		}
	}
	return v
}

var ignorePattern = regexp.MustCompile(`cloudshield:ignore\s+(CS-[A-Z0-9-]+)(?:\s+until=(\d{4}-\d{2}-\d{2}))?(?:\s+(.*))?`)

func parseIgnore(line string) (Ignore, bool) {
	m := ignorePattern.FindStringSubmatch(line)
	if m == nil {
		return Ignore{}, false
	}
	ignore := Ignore{Policy: m[1], Reason: strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(m[3]), "reason="))}
	if m[2] != "" {
		until, err := time.Parse("2006-01-02", m[2])
		if err != nil {
			return Ignore{}, false
		}
		ignore.Until = &until
	}
	return ignore, true
}
