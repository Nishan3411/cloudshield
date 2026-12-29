// Package expr evaluates the check expressions in policies/*.yaml.
//
// It is the Go counterpart of backend/cloudshield/policy/expr.py. Both must agree on every vector in
// policies/conformance/expressions.json.
package expr

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
)

// Tri is a Kleene truth value. Terraform often leaves values open until apply, so a check can end in
// Unknown instead of guessing.
type Tri int

const (
	False Tri = iota
	Unknown
	True
)

func (t Tri) String() string { return [...]string{"FALSE", "UNKNOWN", "TRUE"}[t] }

// Not maps True to False and back, and keeps Unknown.
func (t Tri) Not() Tri { return 2 - t }

func of(b bool) Tri {
	if b {
		return True
	}
	return False
}

// UnknownKey marks a value that exists but cannot be determined.
const UnknownKey = "$unknown"

// MakeUnknown builds the marker.
func MakeUnknown(reason string) map[string]any { return map[string]any{UnknownKey: reason} }

// IsUnknown reports whether v is the marker.
func IsUnknown(v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	_, marked := m[UnknownKey]
	return marked
}

// lookup follows a dotted path. The second result is false when the value is missing or unknown.
func lookup(data any, path string) (any, bool) {
	if path == "." || path == "@" {
		return data, !IsUnknown(data)
	}
	current := data
	for _, step := range strings.Split(path, ".") {
		if IsUnknown(current) {
			return nil, false
		}
		if current == nil {
			return nil, true
		}
		m, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		if current, ok = m[step]; !ok {
			return nil, false
		}
	}
	return current, !IsUnknown(current)
}

var regexes sync.Map

func compiled(pattern string) (*regexp.Regexp, error) {
	if re, ok := regexes.Load(pattern); ok {
		return re.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile(pattern)
	if err == nil {
		regexes.Store(pattern, re)
	}
	return re, err
}

func number(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case float64:
		return n, true
	}
	return 0, false
}

func equal(a, b any) bool {
	if x, ok := number(a); ok {
		y, ok := number(b)
		return ok && x == y
	}
	switch a.(type) {
	case nil, string, bool:
		return a == b
	}
	return fmt.Sprint(a) == fmt.Sprint(b)
}

func contains(list, item any) bool {
	items, _ := list.([]any)
	for _, i := range items {
		if equal(i, item) {
			return true
		}
	}
	return false
}

func empty(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return t == ""
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	}
	return false
}

func compare(op string, actual, want any) (bool, error) {
	switch op {
	case "eq":
		return equal(actual, want), nil
	case "ne":
		return !equal(actual, want), nil
	case "in":
		return contains(want, actual), nil
	case "not_in":
		return !contains(want, actual), nil
	case "gt", "gte", "lt", "lte":
		a, okA := number(actual)
		b, okB := number(want)
		if !okA || !okB {
			return false, nil
		}
		return map[string]bool{"gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[op], nil
	case "contains", "not_contains":
		found := contains(actual, want)
		if s, ok := actual.(string); ok {
			sub, isText := want.(string)
			found = isText && strings.Contains(s, sub)
		}
		return found == (op == "contains"), nil
	case "matches":
		s, ok := actual.(string)
		pattern, _ := want.(string)
		re, err := compiled(pattern)
		return ok && err == nil && re.MatchString(s), err
	case "empty":
		return empty(actual) == want, nil
	case "exists":
		return (actual != nil) == want, nil
	}
	return false, fmt.Errorf("unknown operator %q", op)
}

var operators = map[string]bool{"eq": true, "ne": true, "in": true, "not_in": true, "gt": true, "gte": true, "lt": true, "lte": true, "contains": true, "not_contains": true, "matches": true, "exists": true, "empty": true, "every": true, "some": true}

// Validate rejects malformed expressions when the policy is loaded, before a missing field could hide them.
func Validate(e map[string]any) error {
	for _, key := range []string{"all", "any"} {
		if raw, ok := e[key]; ok {
			children, isList := raw.([]any)
			if !isList || len(children) == 0 || len(e) != 1 {
				return fmt.Errorf("%q needs a list of expressions and nothing beside it", key)
			}
			for _, child := range children {
				m, ok := child.(map[string]any)
				if !ok {
					return fmt.Errorf("expected an expression, got %v", child)
				}
				if err := Validate(m); err != nil {
					return err
				}
			}
			return nil
		}
	}
	if raw, ok := e["not"]; ok {
		child, isMap := raw.(map[string]any)
		if !isMap || len(e) != 1 {
			return fmt.Errorf("\"not\" needs one expression and nothing beside it")
		}
		return Validate(child)
	}
	if path, _ := e["path"].(string); path == "" || len(e) != 2 {
		return fmt.Errorf("expected a path and one operator, got %v", e)
	}
	for op, want := range e {
		if op == "path" {
			continue
		}
		if !operators[op] {
			return fmt.Errorf("unknown operator %q", op)
		}
		if inner, ok := want.(map[string]any); ok && (op == "every" || op == "some") {
			return Validate(inner)
		}
	}
	return nil
}

// Evaluate returns the truth value of an expression.
func Evaluate(e map[string]any, data any) (Tri, error) {
	if children, ok := e["all"].([]any); ok {
		return fold(children, data, True, func(a, b Tri) Tri { return min(a, b) })
	}
	if children, ok := e["any"].([]any); ok {
		return fold(children, data, False, func(a, b Tri) Tri { return max(a, b) })
	}
	if child, ok := e["not"].(map[string]any); ok {
		t, err := Evaluate(child, data)
		return t.Not(), err
	}
	path, _ := e["path"].(string)
	value, known := lookup(data, path)
	if !known {
		return Unknown, nil
	}
	for _, quantifier := range []string{"every", "some"} {
		inner, ok := e[quantifier].(map[string]any)
		if !ok {
			continue
		}
		if value == nil {
			value = []any{}
		}
		items, isList := value.([]any)
		if !isList {
			return False, nil
		}
		result := of(quantifier == "every")
		for _, item := range items {
			t := Unknown
			if !IsUnknown(item) {
				var err error
				if t, err = Evaluate(inner, item); err != nil {
					return Unknown, err
				}
			}
			if quantifier == "every" {
				result = min(result, t)
			} else {
				result = max(result, t)
			}
		}
		return result, nil
	}
	for op, want := range e {
		if op != "path" {
			ok, err := compare(op, value, want)
			return of(ok), err
		}
	}
	return Unknown, fmt.Errorf("no operator in %v", e)
}

func fold(children []any, data any, start Tri, join func(a, b Tri) Tri) (Tri, error) {
	result := start
	for _, child := range children {
		m, ok := child.(map[string]any)
		if !ok {
			return Unknown, fmt.Errorf("expected an expression, got %v", child)
		}
		t, err := Evaluate(m, data)
		if err != nil {
			return Unknown, err
		}
		result = join(result, t)
	}
	return result, nil
}

// FailingPaths lists the config paths whose comparisons made the expression false.
func FailingPaths(e map[string]any, data any) []string {
	if t, err := Evaluate(e, data); err != nil || t != False {
		return nil
	}
	var out []string
	for _, key := range []string{"all", "any"} {
		if children, ok := e[key].([]any); ok {
			for _, child := range children {
				out = append(out, FailingPaths(child.(map[string]any), data)...)
			}
			return out
		}
	}
	if path, ok := e["path"].(string); ok {
		return []string{path}
	}
	return nil
}
