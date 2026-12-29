// Package exposure decides whether policies, ACLs and firewall rules open something to the internet.
// It is a port of backend/cloudshield/analysis/{exposure,network}.py; policies/conformance/exposure.json
// holds both to the same answers.
package exposure

import (
	"net/netip"
	"sort"
	"strings"

	"github.com/Nishan3411/cloudshield/scanner/internal/expr"
)

const (
	allUsers           = "http://acs.amazonaws.com/groups/global/AllUsers"
	authenticatedUsers = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
	maxPort            = 65535
)

var pabKeys = []string{"block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"}

// List returns v as a slice. IAM documents allow a single value where a list is expected.
func List(v any) []any {
	switch t := v.(type) {
	case nil:
		return nil
	case []any:
		return t
	}
	return []any{v}
}

func texts(v any) []string {
	var out []string
	for _, item := range List(v) {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func text(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

// Glob reports whether pattern (with * and ?) matches s.
func Glob(pattern, s string) bool {
	p, i, star, mark := 0, 0, -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, i
			p++
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == s[i]):
			p++
			i++
		case star >= 0:
			mark++
			p, i = star+1, mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// WorldCIDR is true for the whole internet and for ranges so wide that they amount to it.
func WorldCIDR(cidr string) bool {
	switch cidr {
	case "*", "Internet", "internet", "Any", "any":
		return true
	}
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}
	if prefix.Addr().Is4() {
		return prefix.Bits() < 8
	}
	return prefix.Bits() < 16
}

var restrictingKeys = map[string]bool{
	"aws:sourcevpc": true, "aws:sourcevpce": true, "aws:principalorgid": true, "aws:principalorgpaths": true, "aws:principalaccount": true,
	"aws:principalarn": true, "aws:sourceaccount": true, "aws:sourcearn": true, "aws:sourceowner": true, "aws:sourceorgid": true, "aws:userid": true,
	"s3:dataaccesspointaccount": true, "s3:dataaccesspointarn": true,
}

var positiveOperators = map[string]bool{"stringequals": true, "stringequalsignorecase": true, "stringlike": true, "arnequals": true, "arnlike": true}

func conditionRestricts(condition any) bool {
	operators, _ := condition.(map[string]any)
	for operator, block := range operators {
		op := strings.ToLower(operator[strings.LastIndex(operator, ":")+1:])
		keys, _ := block.(map[string]any)
		for key, values := range keys {
			fixed := texts(values)
			if len(fixed) == 0 {
				continue
			}
			key = strings.ToLower(key)
			if positiveOperators[op] && restrictingKeys[key] && every(fixed, func(v string) bool { return strings.Trim(v, "*?") != "" }) {
				return true
			}
			if op == "ipaddress" && key == "aws:sourceip" && every(fixed, func(v string) bool { return !WorldCIDR(v) }) {
				return true
			}
		}
	}
	return false
}

func every(items []string, ok func(string) bool) bool {
	for _, i := range items {
		if !ok(i) {
			return false
		}
	}
	return true
}

func some(items []string, ok func(string) bool) bool {
	return !every(items, func(s string) bool { return !ok(s) })
}

func namesEveryone(st map[string]any) bool {
	if st["NotPrincipal"] != nil {
		return text(st, "Effect") == "Allow"
	}
	if st["Principal"] == "*" {
		return true
	}
	principal, _ := st["Principal"].(map[string]any)
	return some(texts(principal["AWS"]), func(s string) bool { return s == "*" })
}

func coversAction(st map[string]any, action string) bool {
	matches := func(pattern string) bool { return Glob(strings.ToLower(pattern), action) }
	if st["Action"] != nil {
		return some(texts(st["Action"]), matches)
	}
	return st["NotAction"] != nil && !some(texts(st["NotAction"]), matches)
}

// Statements returns the statements of a policy document.
func Statements(document any) []map[string]any {
	doc, _ := document.(map[string]any)
	var out []map[string]any
	for _, raw := range List(doc["Statement"]) {
		if st, ok := raw.(map[string]any); ok {
			out = append(out, st)
		}
	}
	return out
}

// Public reports whether anyone on the internet may perform at least one of the actions.
func Public(document any, actions ...string) bool {
	statements := Statements(document)
	for _, action := range actions {
		allowed := false
		denied := false
		for _, st := range statements {
			if !namesEveryone(st) || !coversAction(st, action) {
				continue
			}
			switch {
			case text(st, "Effect") == "Deny" && st["NotPrincipal"] == nil && st["Condition"] == nil:
				denied = true
			case text(st, "Effect") == "Allow" && !conditionRestricts(st["Condition"]):
				allowed = true
			}
		}
		if allowed && !denied {
			return true
		}
	}
	return false
}

// RequiresTLS looks for a Deny for everyone when aws:SecureTransport is false.
func RequiresTLS(document any) bool {
	for _, st := range Statements(document) {
		condition, _ := st["Condition"].(map[string]any)
		if text(st, "Effect") != "Deny" || !namesEveryone(st) || !(coversAction(st, "s3:getobject") || coversAction(st, "s3:getobjectversion")) {
			continue
		}
		for operator, block := range condition {
			keys, _ := block.(map[string]any)
			for key, value := range keys {
				values := List(value)
				if strings.HasPrefix(strings.ToLower(operator), "bool") && strings.EqualFold(key, "aws:SecureTransport") && len(values) == 1 && (values[0] == false || values[0] == "false") {
					return true
				}
			}
		}
	}
	return false
}

// GrantsAdmin is true for an unconditional Allow of every action on every resource.
func GrantsAdmin(document any) bool {
	star := func(s string) bool { return s == "*" }
	for _, st := range Statements(document) {
		if text(st, "Effect") == "Allow" && st["Condition"] == nil && some(texts(st["Action"]), star) && some(texts(st["Resource"]), star) {
			return true
		}
	}
	return false
}

func get(config map[string]any, key string) any {
	if v, ok := config[key]; ok {
		return v
	}
	return expr.MakeUnknown("not collected")
}

func publicAccessBlock(bucket, account any) map[string]any {
	out := map[string]any{}
	for _, key := range pabKeys {
		anyTrue, anyUnknown := false, false
		for _, block := range []any{bucket, account} {
			if expr.IsUnknown(block) {
				anyUnknown = true
				continue
			}
			settings, _ := block.(map[string]any)
			value := settings[key]
			anyUnknown = anyUnknown || expr.IsUnknown(value)
			anyTrue = anyTrue || value == true
		}
		switch {
		case anyTrue:
			out[key] = true
		case anyUnknown:
			out[key] = expr.MakeUnknown("public access block not readable")
		default:
			out[key] = false
		}
	}
	return out
}

// S3 combines the ACL, the bucket policy and both levels of public access block.
func S3(config map[string]any) map[string]any {
	acl, policy := get(config, "acl"), get(config, "policy")
	block := publicAccessBlock(get(config, "public_access_block"), get(config, "account_public_access_block"))
	aclsDisabled := config["object_ownership"] == "BucketOwnerEnforced"
	grants := map[string]map[string]bool{"list": {}, "read": {}, "write": {}}
	var unread []string

	if expr.IsUnknown(acl) {
		if !aclsDisabled {
			unread = append(unread, "acl")
		}
	} else if !aclsDisabled {
		for _, raw := range List(acl) {
			grant, _ := raw.(map[string]any)
			if g := text(grant, "grantee"); g != allUsers && g != authenticatedUsers {
				continue
			}
			switch text(grant, "permission") {
			case "READ":
				grants["list"]["acl"] = true
			case "WRITE", "WRITE_ACP":
				grants["write"]["acl"] = true
			case "FULL_CONTROL":
				grants["list"]["acl"], grants["write"]["acl"] = true, true
			}
		}
	}
	if expr.IsUnknown(policy) {
		unread = append(unread, "policy")
	} else {
		for kind, actions := range map[string][]string{
			"list":  {"s3:listbucket", "s3:listbucketversions"},
			"read":  {"s3:getobject", "s3:getobjectversion"},
			"write": {"s3:putobject", "s3:deleteobject", "s3:putobjectacl", "s3:putbucketpolicy", "s3:putbucketacl", "s3:deletebucket"},
		} {
			if Public(policy, actions...) {
				grants[kind]["policy"] = true
			}
		}
	}

	gate := map[string]any{"acl": block["ignore_public_acls"], "policy": block["restrict_public_buckets"]}
	via, blocked, undecided := map[string]bool{}, map[string]bool{}, map[string]bool{}
	live := map[string]bool{}
	for kind, sources := range grants {
		for source := range sources {
			switch gate[source] {
			case false:
				via[source], live[kind] = true, true
			case true:
				blocked[source] = true
			default:
				undecided[source] = true
			}
		}
	}
	for _, source := range unread {
		if gate[source] != true {
			undecided[source] = true
		}
	}
	out := map[string]any{
		"public_list": live["list"], "public_read": live["read"], "public_write": live["write"], "public": len(via) > 0,
		"via": sorted(via), "blocked_grants": sorted(blocked), "effective_block": block,
	}
	if len(via) == 0 && len(undecided) > 0 {
		names := make([]string, 0, len(undecided))
		for _, n := range sorted(undecided) {
			names = append(names, n.(string))
		}
		marker := expr.MakeUnknown("could not read " + strings.Join(names, ", ") + " or the public access block")
		for _, key := range []string{"public", "public_list", "public_read", "public_write"} {
			out[key] = marker
		}
	}
	return out
}

func sorted(set map[string]bool) []any {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]any, len(keys))
	for i, k := range keys {
		out[i] = k
	}
	return out
}

// Rule is a firewall rule for one protocol and one port range.
type Rule struct {
	Access   string
	Priority int
	Protocol string
	From, To int // From is negative when the rule has no port range
	Sources  []string
	// Undetermined is set when a port or source is only known after apply.
	Undetermined bool
}

func (r Rule) ports() (int, int) {
	everything := r.Protocol == "-1" || r.Protocol == "all" || r.Protocol == "*"
	if r.From < 0 || everything && r.From == 0 && r.To == 0 {
		return 0, maxPort
	}
	return r.From, r.To
}

func (r Rule) reaches(family string) bool {
	return some(r.Sources, func(s string) bool {
		if !WorldCIDR(s) {
			return false
		}
		switch {
		case family == "", s == "*", s == "Internet", s == "Any":
			return true
		case family == "ipv6":
			return strings.Contains(s, ":")
		}
		return !strings.Contains(s, ":")
	})
}

type span [2]int

func openRanges(rules []Rule, family string) map[string][]span {
	var relevant []Rule
	for _, r := range rules {
		if r.reaches(family) {
			relevant = append(relevant, r)
		}
	}
	sort.SliceStable(relevant, func(i, j int) bool {
		if relevant[i].Priority != relevant[j].Priority {
			return relevant[i].Priority < relevant[j].Priority
		}
		return relevant[i].Access == "deny" && relevant[j].Access != "deny"
	})
	out := map[string][]span{}
	for _, protocol := range []string{"tcp", "udp"} {
		var applicable []Rule
		cuts := map[int]bool{0: true, maxPort + 1: true}
		for _, r := range relevant {
			if p := strings.ToLower(r.Protocol); p == protocol || p == "all" || p == "-1" || p == "*" {
				applicable = append(applicable, r)
				low, high := r.ports()
				cuts[low], cuts[high+1] = true, true
			}
		}
		points := make([]int, 0, len(cuts))
		for c := range cuts {
			points = append(points, c)
		}
		sort.Ints(points)
		var ranges []span
		for i := 0; i+1 < len(points); i++ {
			start, end := points[i], points[i+1]-1
			allowed := false
			for _, r := range applicable {
				if low, high := r.ports(); low <= start && start <= high {
					allowed = r.Access != "deny"
					break
				}
			}
			if !allowed {
				continue
			}
			if n := len(ranges); n > 0 && ranges[n-1][1] == start-1 {
				ranges[n-1][1] = end
			} else {
				ranges = append(ranges, span{start, end})
			}
		}
		if ranges != nil {
			out[protocol] = ranges
		}
	}
	return out
}

func holds(ranges map[string][]span, port int) bool {
	for _, s := range ranges["tcp"] {
		if s[0] <= port && port <= s[1] {
			return true
		}
	}
	return false
}

var databasePorts = []int{1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017}

// Network summarises what a rule set opens to the internet.
func Network(rules []Rule) map[string]any {
	ranges, v4, v6 := openRanges(rules, ""), openRanges(rules, "ipv4"), openRanges(rules, "ipv6")
	databases := []any{}
	for _, p := range databasePorts {
		if holds(ranges, p) {
			databases = append(databases, p)
		}
	}
	allPorts := false
	spans := map[string]any{}
	for protocol, list := range ranges {
		var items []any
		for _, s := range list {
			allPorts = allPorts || s[0] <= 1 && s[1] >= maxPort
			items = append(items, []any{s[0], s[1]})
		}
		spans[protocol] = items
	}
	out := map[string]any{
		"open_ranges": spans, "ssh": holds(ranges, 22), "rdp": holds(ranges, 3389), "any": len(ranges) > 0, "all_ports": allPorts, "database_ports": databases,
		"admin_ipv4": holds(v4, 22) || holds(v4, 3389), "admin_ipv6": holds(v6, 22) || holds(v6, 3389),
	}
	for _, r := range rules {
		if r.Undetermined {
			// An open rule can only add exposure, so "true" stands and "false" becomes unknown.
			for _, key := range []string{"ssh", "rdp", "any", "all_ports", "admin_ipv4", "admin_ipv6"} {
				if out[key] == false {
					out[key] = expr.MakeUnknown("a rule uses a value that is known only after apply")
				}
			}
			if len(databases) == 0 {
				out["database_ports"] = expr.MakeUnknown("a rule uses a value that is known only after apply")
			}
		}
	}
	return out
}

// ExternalTrust lists whole foreign accounts that may assume a role with no condition attached.
func ExternalTrust(document any, account string) []any {
	found := map[string]bool{}
	for _, st := range Statements(document) {
		principal, ok := st["Principal"].(map[string]any)
		if !ok || text(st, "Effect") != "Allow" {
			continue
		}
		conditioned := conditionRestricts(st["Condition"])
		if operators, ok := st["Condition"].(map[string]any); ok {
			for _, block := range operators {
				keys, _ := block.(map[string]any)
				for key := range keys {
					conditioned = conditioned || strings.EqualFold(key, "sts:ExternalId")
				}
			}
		}
		for _, value := range texts(principal["AWS"]) {
			other := value
			if parts := strings.Split(value, ":"); len(parts) >= 6 && parts[5] == "root" {
				other = parts[4]
			}
			if len(other) == 12 && strings.Trim(other, "0123456789") == "" && other != account && !conditioned {
				found[other] = true
			}
		}
	}
	return sorted(found)
}
