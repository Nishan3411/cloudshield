// Package mapping translates Terraform resources into the normalised types the policies are written for, and
// adds the derived facts. A setting that Terraform leaves out gets the provider's documented default; a
// setting the code does not decide stays missing, which the policy engine reads as unknown.
package mapping

import (
	"encoding/json"
	"math"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Nishan3411/cloudshield/scanner/internal/exposure"
	"github.com/Nishan3411/cloudshield/scanner/internal/expr"
	"github.com/Nishan3411/cloudshield/scanner/internal/terraform"
)

// Resource is a normalised resource with the places in the code its settings come from.
type Resource struct {
	Address string
	Type    string
	Facts   map[string]any
	Range   terraform.Location
	Ranges  map[string]terraform.Location // by top-level fact
	Ignores []terraform.Ignore
}

type config = map[string]any

type mapper struct {
	in  []*terraform.Resource
	out []*Resource
	// owners maps "aws_s3_bucket.x" and literal names to resources that satellites attach to.
	owners map[string]*Resource
}

// Map converts everything it knows and reports how many resources have a type it does not cover.
func Map(resources []*terraform.Resource) ([]*Resource, map[string]int) {
	m := &mapper{in: resources, owners: map[string]*Resource{}}
	unsupported := map[string]int{}
	satellites := map[string]func(*terraform.Resource){
		"aws_s3_bucket_acl": m.bucketACL, "aws_s3_bucket_policy": m.bucketPolicy, "aws_s3_bucket_public_access_block": m.bucketBlock,
		"aws_s3_bucket_ownership_controls": m.bucketOwnership, "aws_s3_bucket_server_side_encryption_configuration": m.bucketEncryption,
		"aws_s3_bucket_versioning": m.bucketVersioning, "aws_s3_bucket_logging": m.bucketLogging, "aws_s3_account_public_access_block": m.accountBlock,
		"aws_security_group_rule": m.groupRule, "aws_vpc_security_group_ingress_rule": m.groupIngress,
		"aws_iam_role_policy": m.rolePolicy, "aws_iam_user_policy": m.userPolicy, "aws_iam_user_policy_attachment": m.userAttachment, "aws_flow_log": m.flowLog,
		"aws_lambda_function_url": m.functionURL, "aws_lambda_permission": m.functionPermission, "aws_secretsmanager_secret_policy": m.secretPolicy, "aws_secretsmanager_secret_rotation": m.secretRotation,
		"azurerm_storage_container": m.container, "azurerm_network_security_rule": m.nsgRule, "azurerm_mssql_firewall_rule": m.sqlFirewall,
		"google_storage_bucket_iam_member": m.bucketMember, "google_storage_bucket_iam_binding": m.bucketMember, "google_storage_bucket_access_control": m.bucketAccess,
	}
	primaries := map[string]func(*terraform.Resource) (string, config){
		"aws_s3_bucket": bucket, "aws_security_group": securityGroup, "aws_default_security_group": defaultGroup, "aws_instance": instance, "aws_ebs_volume": volume,
		"aws_ebs_encryption_by_default": ebsDefault, "aws_db_instance": database, "aws_cloudtrail": trail, "aws_kms_key": kmsKey, "aws_iam_policy": iamPolicy,
		"aws_iam_role": iamRole, "aws_iam_user": iamUser, "aws_iam_account_password_policy": passwordPolicy, "aws_lambda_function": function, "aws_secretsmanager_secret": secret, "aws_vpc": vpc,
		"azurerm_storage_account": storageAccount, "azurerm_network_security_group": nsg, "azurerm_mssql_server": sqlServer, "azurerm_key_vault": keyVault, "azurerm_role_definition": roleDefinition,
		"google_storage_bucket": gcsBucket, "google_compute_firewall": gcpFirewall, "google_compute_instance": gcpInstance, "google_compute_network": gcpNetwork,
		"google_sql_database_instance": gcpSQL, "google_kms_crypto_key": gcpKMS,
	}
	for _, r := range resources {
		if build, ok := primaries[r.Type]; ok {
			kind, facts := build(r)
			mapped := &Resource{Address: r.Address, Type: kind, Facts: facts, Range: r.Range, Ranges: map[string]terraform.Location{}, Ignores: r.Ignores}
			for key, at := range r.Ranges {
				mapped.Ranges[key] = at
			}
			m.out = append(m.out, mapped)
			m.owners[r.Address] = mapped
			for _, key := range []string{"bucket", "name", "function_name"} {
				if name, ok := r.Attrs[key].(string); ok {
					m.owners[r.Type+"/"+name] = mapped
				}
			}
		} else if satellites[r.Type] == nil {
			unsupported[r.Type]++
		}
	}
	for _, r := range resources {
		if attach := satellites[r.Type]; attach != nil {
			attach(r)
		}
	}
	for _, r := range m.out {
		Derive(r.Type, r.Facts)
		locate(r)
	}
	return m.out, unsupported
}

// owner finds the resource that a satellite such as aws_s3_bucket_policy belongs to.
func (m *mapper) owner(r *terraform.Resource, attr, kind string) *Resource {
	value := r.Attrs[attr]
	if ref, ok := terraform.FirstRef(value); ok {
		if o := m.owners[ref.Address]; o != nil {
			o.Ignores = append(o.Ignores, r.Ignores...)
			return o
		}
	}
	if name, ok := value.(string); ok {
		if o := m.owners[kind+"/"+name]; o != nil {
			o.Ignores = append(o.Ignores, r.Ignores...)
			return o
		}
	}
	return nil
}

// Settings of a resource defined elsewhere (another stack, a data source) are checked on their own: what the
// satellite says is known, everything else about the owner is unknown.
func (m *mapper) attach(r *terraform.Resource, attr, ownerType, kind, fact string, value any) {
	o := m.owner(r, attr, ownerType)
	if o == nil {
		o = &Resource{Address: r.Address, Type: kind, Facts: config{}, Range: r.Range, Ranges: map[string]terraform.Location{}, Ignores: r.Ignores}
		m.out = append(m.out, o)
	}
	o.Facts[fact] = value
	o.Ranges[fact] = r.Range
}

// --- reading attributes ----------------------------------------------------------------------------------

func value(attrs config, key string, fallback any) any {
	v, ok := attrs[key]
	if !ok || v == nil {
		return fallback
	}
	return terraform.Plain(v)
}

// present is for optional references such as a KMS key: a reference counts as set.
func present(attrs config, key string) any {
	switch v := attrs[key].(type) {
	case nil:
		return nil
	case terraform.Ref:
		return v.Address
	case string:
		if v == "" {
			return nil
		}
		return v
	default:
		return v
	}
}

func blocks(attrs config, key string) []config {
	var out []config
	for _, item := range exposure.List(attrs[key]) {
		if b, ok := item.(config); ok && !expr.IsUnknown(b) {
			out = append(out, b)
		}
	}
	return out
}

func block(attrs config, key string) config {
	if all := blocks(attrs, key); len(all) > 0 {
		return all[0]
	}
	return config{}
}

// document parses a JSON policy given as text.
func document(attrs config, key string) any {
	v, ok := attrs[key]
	if !ok || v == nil {
		return nil
	}
	s, ok := v.(string)
	if !ok {
		return expr.MakeUnknown("the policy document is known only after apply")
	}
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out any
	if json.Unmarshal([]byte(s), &out) != nil {
		return expr.MakeUnknown("the policy document could not be parsed")
	}
	return out
}

// texts returns the known strings of a list and whether all of it was known.
func texts(v any) ([]string, bool) {
	if v == nil {
		return nil, true
	}
	if expr.IsUnknown(v) {
		return nil, false
	}
	var out []string
	complete := true
	for _, item := range exposure.List(v) {
		if s, ok := terraform.Plain(item).(string); ok {
			out = append(out, s)
		} else {
			complete = false
		}
	}
	return out, complete
}

func number(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case float64:
		return int(n), true
	case string:
		i, err := strconv.Atoi(n)
		return i, err == nil
	}
	return 0, false
}

func anys(items []string) []any {
	out := make([]any, len(items))
	for i, s := range items {
		out[i] = s
	}
	return out
}

// --- AWS -------------------------------------------------------------------------------------------------

func bucket(r *terraform.Resource) (string, config) {
	a := r.Attrs
	facts := config{
		"acl": []any{}, "policy": document(a, "policy"), "public_access_block": nil, "account_public_access_block": nil, "object_ownership": nil,
		"encryption": config{"algorithm": "AES256"}, "versioning": config{"status": "Off"}, "logging": config{"enabled": false},
	}
	// Arguments of AWS provider version 3 and older.
	if acl, ok := a["acl"]; ok {
		facts["acl"] = cannedACL(terraform.Plain(acl))
	}
	if v := blocks(a, "versioning"); len(v) > 0 {
		status := "Off"
		if v[0]["enabled"] == true {
			status = "Enabled"
		}
		facts["versioning"] = config{"status": status}
	}
	if v := blocks(a, "server_side_encryption_configuration"); len(v) > 0 {
		facts["encryption"] = encryption(v[0])
	}
	if len(blocks(a, "logging")) > 0 {
		facts["logging"] = config{"enabled": true}
	}
	return "aws.s3.bucket", facts
}

func cannedACL(v any) any {
	const all = "http://acs.amazonaws.com/groups/global/AllUsers"
	grant := func(who, permission string) any { return config{"grantee": who, "permission": permission} }
	switch v {
	case nil, "private", "log-delivery-write", "bucket-owner-read", "bucket-owner-full-control", "aws-exec-read":
		return []any{}
	case "public-read", "website":
		return []any{grant(all, "READ")}
	case "public-read-write":
		return []any{grant(all, "READ"), grant(all, "WRITE")}
	case "authenticated-read":
		return []any{grant("http://acs.amazonaws.com/groups/global/AuthenticatedUsers", "READ")}
	}
	return expr.MakeUnknown("the ACL is known only after apply")
}

func (m *mapper) bucketACL(r *terraform.Resource) {
	acl := cannedACL(value(r.Attrs, "acl", nil))
	if policy := blocks(r.Attrs, "access_control_policy"); len(policy) > 0 {
		var grants []any
		for _, g := range blocks(policy[0], "grant") {
			grants = append(grants, config{"grantee": value(block(g, "grantee"), "uri", ""), "permission": value(g, "permission", "")})
		}
		acl = grants
	}
	m.attach(r, "bucket", "aws_s3_bucket", "aws.s3.bucket", "acl", acl)
}

func (m *mapper) bucketPolicy(r *terraform.Resource) {
	m.attach(r, "bucket", "aws_s3_bucket", "aws.s3.bucket", "policy", document(r.Attrs, "policy"))
}

func blockSettings(a config) config {
	out := config{}
	for _, key := range []string{"block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"} {
		out[key] = value(a, key, false)
	}
	return out
}

func (m *mapper) bucketBlock(r *terraform.Resource) {
	m.attach(r, "bucket", "aws_s3_bucket", "aws.s3.bucket", "public_access_block", blockSettings(r.Attrs))
}

func (m *mapper) accountBlock(r *terraform.Resource) {
	settings := blockSettings(r.Attrs)
	for _, o := range m.out {
		if o.Type == "aws.s3.bucket" {
			o.Facts["account_public_access_block"] = settings
		}
	}
}

func (m *mapper) bucketOwnership(r *terraform.Resource) {
	m.attach(r, "bucket", "aws_s3_bucket", "aws.s3.bucket", "object_ownership", value(block(r.Attrs, "rule"), "object_ownership", nil))
}

func encryption(a config) config {
	settings := block(block(a, "rule"), "apply_server_side_encryption_by_default")
	return config{"algorithm": value(settings, "sse_algorithm", "AES256"), "kms_key_id": present(settings, "kms_master_key_id")}
}

func (m *mapper) bucketEncryption(r *terraform.Resource) {
	m.attach(r, "bucket", "aws_s3_bucket", "aws.s3.bucket", "encryption", encryption(r.Attrs))
}

func (m *mapper) bucketVersioning(r *terraform.Resource) {
	m.attach(r, "bucket", "aws_s3_bucket", "aws.s3.bucket", "versioning", config{"status": value(block(r.Attrs, "versioning_configuration"), "status", "Off")})
}

func (m *mapper) bucketLogging(r *terraform.Resource) {
	m.attach(r, "bucket", "aws_s3_bucket", "aws.s3.bucket", "logging", config{"enabled": true})
}

// ruleKey holds the parsed firewall rules between mapping and derivation. It is removed from the facts.
const ruleKey = "$rules"

type located struct {
	exposure.Rule
	at terraform.Location
}

func at(a config, fallback terraform.Location) terraform.Location {
	if l, ok := a[terraform.BlockRange].(terraform.Location); ok {
		return l
	}
	return fallback
}

func awsRule(a config, where terraform.Location) located {
	rule := exposure.Rule{Access: "allow", Protocol: "-1", From: -1, To: -1}
	if p, ok := value(a, "protocol", "-1").(string); ok {
		rule.Protocol = p
	} else {
		rule.Undetermined = true
	}
	from, okFrom := number(value(a, "from_port", 0))
	to, okTo := number(value(a, "to_port", 0))
	if okFrom && okTo {
		rule.From, rule.To = from, to
	} else {
		rule.Undetermined = true
	}
	for _, key := range []string{"cidr_blocks", "ipv6_cidr_blocks"} {
		known, complete := texts(a[key])
		rule.Sources = append(rule.Sources, known...)
		rule.Undetermined = rule.Undetermined || !complete
	}
	if !okFrom || !okTo {
		rule.Sources = nil // an open source on unknown ports is unknown, not open
	}
	return located{rule, at(a, where)}
}

func ingressRules(r *terraform.Resource) []located {
	if expr.IsUnknown(r.Attrs["ingress"]) {
		return []located{{exposure.Rule{Undetermined: true}, r.Range}}
	}
	rules := []located{}
	for _, b := range blocks(r.Attrs, "ingress") {
		rules = append(rules, awsRule(b, r.Range))
	}
	return rules
}

func groupFacts(r *terraform.Resource, isDefault bool) config {
	return config{"is_default": isDefault, "ingress": exposure.List(r.Attrs["ingress"]), "egress": exposure.List(r.Attrs["egress"]), ruleKey: ingressRules(r)}
}

func securityGroup(r *terraform.Resource) (string, config) {
	return "aws.ec2.security_group", groupFacts(r, false)
}

func defaultGroup(r *terraform.Resource) (string, config) {
	return "aws.ec2.security_group", groupFacts(r, true)
}

func (m *mapper) addRule(r *terraform.Resource, attr, ownerType, kind string, rules ...located) {
	o := m.owner(r, attr, ownerType)
	if o == nil {
		o = &Resource{Address: r.Address, Type: kind, Facts: config{}, Range: r.Range, Ranges: map[string]terraform.Location{}, Ignores: r.Ignores}
		m.out = append(m.out, o)
	}
	existing, _ := o.Facts[ruleKey].([]located)
	o.Facts[ruleKey] = append(existing, rules...)
}

func (m *mapper) groupRule(r *terraform.Resource) {
	if value(r.Attrs, "type", "ingress") == "ingress" {
		m.addRule(r, "security_group_id", "aws_security_group", "aws.ec2.security_group", awsRule(r.Attrs, r.Range))
	}
}

func (m *mapper) groupIngress(r *terraform.Resource) {
	a := config{"protocol": r.Attrs["ip_protocol"], "from_port": r.Attrs["from_port"], "to_port": r.Attrs["to_port"]}
	for from, to := range map[string]string{"cidr_ipv4": "cidr_blocks", "cidr_ipv6": "ipv6_cidr_blocks"} {
		if v := r.Attrs[from]; v != nil {
			a[to] = []any{v}
		}
	}
	m.addRule(r, "security_group_id", "aws_security_group", "aws.ec2.security_group", awsRule(a, r.Range))
}

func instance(r *terraform.Resource) (string, config) {
	options := block(r.Attrs, "metadata_options")
	tokens := value(options, "http_tokens", "optional")
	var required any = tokens == "required"
	if expr.IsUnknown(tokens) {
		required = tokens
	}
	if expr.IsUnknown(r.Attrs["metadata_options"]) {
		required = r.Attrs["metadata_options"]
	}
	return "aws.ec2.instance", config{"imds": config{"enabled": value(options, "http_endpoint", "enabled") != "disabled", "tokens_required": required}}
}

func volume(r *terraform.Resource) (string, config) {
	return "aws.ec2.volume", config{"encrypted": value(r.Attrs, "encrypted", false)}
}

func ebsDefault(r *terraform.Resource) (string, config) {
	return "aws.ec2.region_settings", config{"ebs_encryption_by_default": value(r.Attrs, "enabled", true)}
}

func database(r *terraform.Resource) (string, config) {
	a := r.Attrs
	return "aws.rds.instance", config{
		"publicly_accessible": value(a, "publicly_accessible", false), "storage_encrypted": value(a, "storage_encrypted", false),
		"backup_retention_days": value(a, "backup_retention_period", 0), "auto_minor_version_upgrade": value(a, "auto_minor_version_upgrade", true),
	}
}

func trail(r *terraform.Resource) (string, config) {
	return "aws.cloudtrail.trail", config{"log_file_validation": value(r.Attrs, "enable_log_file_validation", false), "kms_key_id": present(r.Attrs, "kms_key_id"), "multi_region": value(r.Attrs, "is_multi_region_trail", false)}
}

func kmsKey(r *terraform.Resource) (string, config) {
	return "aws.kms.key", config{"manager": "CUSTOMER", "spec": value(r.Attrs, "customer_master_key_spec", "SYMMETRIC_DEFAULT"), "rotation_enabled": value(r.Attrs, "enable_key_rotation", false)}
}

func iamPolicy(r *terraform.Resource) (string, config) {
	return "aws.iam.policy", config{"document": document(r.Attrs, "policy"), "aws_managed": false}
}

func inline(name string, doc any) any { return config{"name": name, "document": doc} }

func iamRole(r *terraform.Resource) (string, config) {
	policies := []any{}
	for _, b := range blocks(r.Attrs, "inline_policy") {
		policies = append(policies, inline("inline", document(b, "policy")))
	}
	return "aws.iam.role", config{"trust_policy": document(r.Attrs, "assume_role_policy"), "inline_policies": policies}
}

func (m *mapper) rolePolicy(r *terraform.Resource) {
	if o := m.owner(r, "role", "aws_iam_role"); o != nil {
		o.Facts["inline_policies"] = append(exposure.List(o.Facts["inline_policies"]), inline(r.Name, document(r.Attrs, "policy")))
		o.Ranges["inline_policies"] = r.Range
	} else {
		m.attach(r, "role", "aws_iam_role", "aws.iam.role", "inline_policies", []any{inline(r.Name, document(r.Attrs, "policy"))})
	}
}

func iamUser(*terraform.Resource) (string, config) {
	return "aws.iam.user", config{"attached_policies": []any{}, "inline_policies": []any{}}
}

func (m *mapper) userPolicy(r *terraform.Resource) {
	m.attach(r, "user", "aws_iam_user", "aws.iam.user", "inline_policies", []any{inline(r.Name, nil)})
}

func (m *mapper) userAttachment(r *terraform.Resource) {
	m.attach(r, "user", "aws_iam_user", "aws.iam.user", "attached_policies", []any{r.Address})
}

func passwordPolicy(r *terraform.Resource) (string, config) {
	return "aws.account", config{"password_policy": config{"min_length": value(r.Attrs, "minimum_password_length", 6), "reuse_prevention": value(r.Attrs, "password_reuse_prevention", 0)}}
}

func function(*terraform.Resource) (string, config) {
	return "aws.lambda.function", config{"policy": nil, "url_auth": nil}
}

func (m *mapper) functionURL(r *terraform.Resource) {
	m.attach(r, "function_name", "aws_lambda_function", "aws.lambda.function", "url_auth", value(r.Attrs, "authorization_type", nil))
}

func (m *mapper) functionPermission(r *terraform.Resource) {
	principal, _ := value(r.Attrs, "principal", "").(string)
	var who any = config{"Service": principal}
	if principal == "*" {
		who = "*"
	}
	st := config{"Effect": "Allow", "Principal": who, "Action": value(r.Attrs, "action", "lambda:InvokeFunction"), "Resource": "*"}
	for attr, key := range map[string]string{"source_arn": "aws:SourceArn", "source_account": "aws:SourceAccount", "principal_org_id": "aws:PrincipalOrgID"} {
		if v := present(r.Attrs, attr); v != nil {
			st["Condition"] = config{"StringEquals": config{key: v}}
		}
	}
	statements := []any{st}
	if o := m.owner(r, "function_name", "aws_lambda_function"); o != nil {
		if existing, ok := o.Facts["policy"].(config); ok {
			statements = append(exposure.List(existing["Statement"]), st)
		}
	}
	m.attach(r, "function_name", "aws_lambda_function", "aws.lambda.function", "policy", config{"Statement": statements})
}

func secret(r *terraform.Resource) (string, config) {
	return "aws.secretsmanager.secret", config{"policy": document(r.Attrs, "policy"), "rotation_enabled": false}
}

func (m *mapper) secretPolicy(r *terraform.Resource) {
	m.attach(r, "secret_arn", "aws_secretsmanager_secret", "aws.secretsmanager.secret", "policy", document(r.Attrs, "policy"))
}

func (m *mapper) secretRotation(r *terraform.Resource) {
	m.attach(r, "secret_id", "aws_secretsmanager_secret", "aws.secretsmanager.secret", "rotation_enabled", true)
}

func vpc(*terraform.Resource) (string, config) {
	return "aws.ec2.vpc", config{"flow_logs_enabled": false}
}

func (m *mapper) flowLog(r *terraform.Resource) {
	if o := m.owner(r, "vpc_id", "aws_vpc"); o != nil {
		o.Facts["flow_logs_enabled"] = true
	}
}

// --- Azure -----------------------------------------------------------------------------------------------

func storageAccount(r *terraform.Resource) (string, config) {
	a := r.Attrs
	httpsOnly := value(a, "https_traffic_only_enabled", value(a, "enable_https_traffic_only", true)) // renamed in provider version 4
	facts := config{
		"https_only": httpsOnly, "min_tls": value(a, "min_tls_version", "TLS1_2"), "allow_blob_public_access": value(a, "allow_nested_items_to_be_public", true),
		"network_default_action": "Allow", "public_network_access": enabled(value(a, "public_network_access_enabled", true)), "containers": []any{}, "soft_delete_days": 0,
	}
	if rules := blocks(a, "network_rules"); len(rules) > 0 {
		facts["network_default_action"] = value(rules[0], "default_action", nil)
	}
	if retention := blocks(block(a, "blob_properties"), "delete_retention_policy"); len(retention) > 0 {
		facts["soft_delete_days"] = value(retention[0], "days", 7)
	}
	return "azure.storage.account", facts
}

func enabled(v any) any {
	switch v {
	case true:
		return "Enabled"
	case false:
		return "Disabled"
	}
	return v
}

func (m *mapper) container(r *terraform.Resource) {
	key := "storage_account_id"
	if r.Attrs[key] == nil {
		key = "storage_account_name"
	}
	if o := m.owner(r, key, "azurerm_storage_account"); o != nil {
		access := value(r.Attrs, "container_access_type", "private")
		if access == "private" {
			access = "None"
		}
		o.Facts["containers"] = append(exposure.List(o.Facts["containers"]), config{"name": r.Name, "public_access": access})
		if access != "None" {
			o.Ranges["containers"] = r.Range
		}
	}
}

func azureRules(a config, where terraform.Location) []located {
	if value(a, "direction", "Inbound") != "Inbound" {
		return nil
	}
	access, _ := value(a, "access", "Allow").(string)
	protocol, _ := value(a, "protocol", "*").(string)
	priority, okPriority := number(value(a, "priority", 0))
	sources, okSources := texts(a["source_address_prefixes"])
	if one, ok := a["source_address_prefix"]; ok && one != nil {
		known, complete := texts(one)
		sources, okSources = append(sources, known...), okSources && complete
	}
	ports, okPorts := texts(a["destination_port_ranges"])
	if one, ok := a["destination_port_range"]; ok && one != nil {
		known, complete := texts(one)
		ports, okPorts = append(ports, known...), okPorts && complete
	}
	undetermined := !okPriority || !okSources || !okPorts
	var out []located
	for _, p := range ports {
		low, high, isRange := strings.Cut(p, "-")
		if p == "*" {
			low, high, isRange = "0", "65535", true
		}
		if !isRange {
			high = low
		}
		from, errFrom := strconv.Atoi(low)
		to, errTo := strconv.Atoi(high)
		if errFrom == nil && errTo == nil {
			out = append(out, located{exposure.Rule{Access: strings.ToLower(access), Priority: priority, Protocol: strings.ToLower(protocol), From: from, To: to, Sources: sources, Undetermined: undetermined}, at(a, where)})
		}
	}
	if undetermined && len(out) == 0 {
		out = append(out, located{exposure.Rule{Undetermined: true}, at(a, where)})
	}
	return out
}

func nsg(r *terraform.Resource) (string, config) {
	rules := []located{}
	for _, b := range blocks(r.Attrs, "security_rule") {
		rules = append(rules, azureRules(b, r.Range)...)
	}
	if expr.IsUnknown(r.Attrs["security_rule"]) {
		rules = append(rules, located{exposure.Rule{Undetermined: true}, r.Range})
	}
	return "azure.network.nsg", config{ruleKey: rules}
}

func (m *mapper) nsgRule(r *terraform.Resource) {
	m.addRule(r, "network_security_group_name", "azurerm_network_security_group", "azure.network.nsg", azureRules(r.Attrs, r.Range)...)
}

func sqlServer(r *terraform.Resource) (string, config) {
	return "azure.sql.server", config{"public_network_access": enabled(value(r.Attrs, "public_network_access_enabled", true)), "firewall_rules": []any{}}
}

func (m *mapper) sqlFirewall(r *terraform.Resource) {
	if o := m.owner(r, "server_id", "azurerm_mssql_server"); o != nil {
		o.Facts["firewall_rules"] = append(exposure.List(o.Facts["firewall_rules"]), config{"start": value(r.Attrs, "start_ip_address", nil), "end": value(r.Attrs, "end_ip_address", nil)})
		o.Ranges["firewall_rules"] = r.Range
	}
}

func keyVault(r *terraform.Resource) (string, config) {
	facts := config{"soft_delete": true, "purge_protection": value(r.Attrs, "purge_protection_enabled", false), "network_default_action": "Allow", "public_network_access": enabled(value(r.Attrs, "public_network_access_enabled", true))}
	if acls := blocks(r.Attrs, "network_acls"); len(acls) > 0 {
		facts["network_default_action"] = value(acls[0], "default_action", nil)
	}
	return "azure.keyvault.vault", facts
}

func roleDefinition(r *terraform.Resource) (string, config) {
	permissions := block(r.Attrs, "permissions")
	facts := config{"is_custom": true}
	actions, okActions := texts(permissions["actions"])
	scopes, okScopes := texts(r.Attrs["assignable_scopes"])
	if len(scopes) == 0 {
		scopes, okScopes = texts(r.Attrs["scope"])
	}
	if okActions && okScopes {
		denied, _ := texts(permissions["not_actions"])
		facts["actions"], facts["not_actions"], facts["scopes"] = anys(actions), anys(denied), anys(scopes)
	}
	return "azure.authorization.role_definition", facts
}

// --- GCP -------------------------------------------------------------------------------------------------

func gcsBucket(r *terraform.Resource) (string, config) {
	a := r.Attrs
	return "gcp.storage.bucket", config{
		"iam_bindings": []any{}, "acl": []any{}, "uniform_access": value(a, "uniform_bucket_level_access", false),
		"public_access_prevention": value(a, "public_access_prevention", "inherited"), "versioning": value(block(a, "versioning"), "enabled", false),
	}
}

func (m *mapper) bucketMember(r *terraform.Resource) {
	members, _ := texts(r.Attrs["members"])
	if one, ok := value(r.Attrs, "member", "").(string); ok && one != "" {
		members = append(members, one)
	}
	binding := config{"role": value(r.Attrs, "role", ""), "members": anys(members)}
	o := m.owner(r, "bucket", "google_storage_bucket")
	if o == nil {
		m.attach(r, "bucket", "google_storage_bucket", "gcp.storage.bucket", "iam_bindings", []any{binding})
		return
	}
	o.Facts["iam_bindings"] = append(exposure.List(o.Facts["iam_bindings"]), binding)
	if publicMember(members) {
		o.Ranges["iam_bindings"] = r.Range
	}
}

func publicMember(members []string) bool {
	for _, m := range members {
		if m == "allUsers" || m == "allAuthenticatedUsers" {
			return true
		}
	}
	return false
}

func (m *mapper) bucketAccess(r *terraform.Resource) {
	if o := m.owner(r, "bucket", "google_storage_bucket"); o != nil {
		entity, _ := value(r.Attrs, "entity", "").(string)
		o.Facts["acl"] = append(exposure.List(o.Facts["acl"]), config{"entity": entity, "role": value(r.Attrs, "role", "")})
		if publicMember([]string{entity}) {
			o.Ranges["iam_bindings"] = r.Range
		}
	}
}

func gcpFirewall(r *terraform.Resource) (string, config) {
	a := r.Attrs
	priority, _ := number(value(a, "priority", 1000))
	sources, complete := texts(a["source_ranges"])
	if a["source_ranges"] == nil && a["source_tags"] == nil && a["source_service_accounts"] == nil {
		sources = []string{"0.0.0.0/0"}
	}
	rules := []located{}
	for _, access := range []string{"allow", "deny"} {
		for _, b := range blocks(a, access) {
			protocol, okProtocol := value(b, "protocol", "all").(string)
			ports, okPorts := texts(b["ports"])
			undetermined := !complete || !okProtocol || !okPorts
			if len(ports) == 0 && okPorts {
				ports = []string{"0-65535"}
			}
			for _, p := range ports {
				low, high, isRange := strings.Cut(p, "-")
				if !isRange {
					high = low
				}
				from, _ := strconv.Atoi(low)
				to, _ := strconv.Atoi(high)
				rules = append(rules, located{exposure.Rule{Access: access, Priority: priority, Protocol: protocol, From: from, To: to, Sources: sources, Undetermined: undetermined}, at(b, r.Range)})
			}
			if len(ports) == 0 {
				rules = append(rules, located{exposure.Rule{Undetermined: true}, at(b, r.Range)})
			}
		}
	}
	return "gcp.compute.firewall", config{"direction": value(a, "direction", "INGRESS"), "disabled": value(a, "disabled", false), ruleKey: rules}
}

func gcpInstance(r *terraform.Resource) (string, config) {
	a := r.Attrs
	facts := config{"serial_port_enabled": false, "has_external_ip": false}
	for _, n := range blocks(a, "network_interface") {
		if len(blocks(n, "access_config")) > 0 || len(blocks(n, "ipv6_access_config")) > 0 {
			facts["has_external_ip"] = true
		}
	}
	metadata, _ := a["metadata"].(config)
	if expr.IsUnknown(a["metadata"]) {
		facts["serial_port_enabled"] = a["metadata"]
	} else if v := value(metadata, "serial-port-enable", "false"); expr.IsUnknown(v) {
		facts["serial_port_enabled"] = v
	} else {
		text, _ := v.(string)
		facts["serial_port_enabled"] = v == true || v == 1 || strings.EqualFold(text, "true") || text == "1"
	}
	if account := blocks(a, "service_account"); len(account) > 0 {
		scopes, _ := texts(account[0]["scopes"])
		email, given := account[0]["email"]
		switch v := email.(type) {
		case string:
			facts["service_account"] = v
		case terraform.Ref:
			if strings.Contains(v.Address, "google_service_account.") {
				facts["service_account"] = v.Address // an account created in this code is not the default one
			}
		}
		if !given {
			facts["service_account"] = "-compute@developer.gserviceaccount.com" // the default account
		}
		facts["scopes"] = anys(scopes)
	} else {
		facts["service_account"], facts["scopes"] = "", []any{}
	}
	return "gcp.compute.instance", facts
}

func gcpNetwork(r *terraform.Resource) (string, config) {
	return "gcp.compute.network", config{"name": value(r.Attrs, "name", nil)}
}

func gcpSQL(r *terraform.Resource) (string, config) {
	settings := block(r.Attrs, "settings")
	ip := block(settings, "ip_configuration")
	mode := value(ip, "ssl_mode", nil)
	var tls any = mode == "ENCRYPTED_ONLY" || mode == "TRUSTED_CLIENT_CERTIFICATE_REQUIRED" || value(ip, "require_ssl", false) == true
	if expr.IsUnknown(mode) {
		tls = mode
	}
	networks := []any{}
	for _, n := range blocks(ip, "authorized_networks") {
		networks = append(networks, value(n, "value", ""))
	}
	facts := config{"public_ip": value(ip, "ipv4_enabled", true), "authorized_networks": networks, "require_tls": tls, "backups_enabled": value(block(settings, "backup_configuration"), "enabled", false)}
	if expr.IsUnknown(ip["authorized_networks"]) {
		facts["authorized_networks"] = ip["authorized_networks"]
	}
	return "gcp.sql.instance", facts
}

func gcpKMS(r *terraform.Resource) (string, config) {
	facts := config{"purpose": value(r.Attrs, "purpose", "ENCRYPT_DECRYPT"), "rotation_period_days": nil}
	switch period := value(r.Attrs, "rotation_period", nil).(type) {
	case string:
		if seconds, err := strconv.ParseFloat(strings.TrimSuffix(period, "s"), 64); err == nil {
			facts["rotation_period_days"] = seconds / 86400
		}
	case config:
		facts["rotation_period_days"] = period
	}
	return "gcp.kms.key", facts
}

// --- derived facts ---------------------------------------------------------------------------------------

// Derive adds the computed facts, mirroring backend/cloudshield/analysis/derive.py.
func Derive(kind string, f config) {
	known := func(key string) (any, bool) {
		v, ok := f[key]
		return v, ok && !expr.IsUnknown(v)
	}
	// pass copies the "unknown" marker of an input to a derived fact.
	pass := func(from, to string) {
		if v, ok := f[from]; ok && expr.IsUnknown(v) {
			f[to] = v
		}
	}
	switch kind {
	case "aws.s3.bucket":
		f["exposure"] = exposure.S3(f)
		if policy, ok := known("policy"); ok {
			f["requires_tls"] = exposure.RequiresTLS(policy)
		}
	case "aws.ec2.security_group", "azure.network.nsg", "gcp.compute.firewall":
		rules, ok := f[ruleKey].([]located)
		if !ok {
			break
		}
		plain := make([]exposure.Rule, len(rules))
		for i, r := range rules {
			plain[i] = r.Rule
		}
		f["network"] = exposure.Network(plain)
	case "aws.iam.policy":
		if doc, ok := known("document"); ok {
			f["grants_admin"] = exposure.GrantsAdmin(doc)
		}
	case "aws.iam.role":
		if trust, ok := known("trust_policy"); ok {
			f["trust_public"] = exposure.Public(trust, "sts:assumerole", "sts:assumerolewithsaml", "sts:assumerolewithwebidentity")
			if account, ok := f["account_id"].(string); ok {
				f["trust_external_unconditioned"] = exposure.ExternalTrust(trust, account)
			}
		}
		if policies, ok := known("inline_policies"); ok {
			admins, unknown := []any{}, false
			for _, p := range exposure.List(policies) {
				entry, _ := p.(config)
				unknown = unknown || expr.IsUnknown(entry["document"])
				if exposure.GrantsAdmin(entry["document"]) {
					admins = append(admins, entry["name"])
				}
			}
			f["inline_admin_policies"] = admins
			if unknown && len(admins) == 0 {
				f["inline_admin_policies"] = expr.MakeUnknown("an inline policy is known only after apply")
			}
		}
	case "aws.lambda.function":
		_, hasPolicy := f["policy"]
		auth, hasURL := f["url_auth"]
		switch {
		case auth == "NONE":
			f["public_invoke"] = true
		case hasPolicy && !expr.IsUnknown(f["policy"]) && exposure.Public(f["policy"], "lambda:invokefunction", "lambda:invokefunctionurl"):
			f["public_invoke"] = true
		case hasPolicy && hasURL && !expr.IsUnknown(f["policy"]) && !expr.IsUnknown(auth):
			f["public_invoke"] = false
		}
	case "aws.secretsmanager.secret":
		if policy, ok := known("policy"); ok {
			f["public"] = exposure.Public(policy, "secretsmanager:getsecretvalue")
		}
	case "azure.storage.account":
		public := []any{}
		undecided := false
		for _, c := range exposure.List(f["containers"]) {
			entry, _ := c.(config)
			access, isText := entry["public_access"].(string)
			undecided = undecided || !isText
			if isText && !strings.EqualFold(access, "none") {
				public = append(public, entry["name"])
			}
		}
		allowed, given := f["allow_blob_public_access"]
		_, listed := known("containers")
		switch {
		case allowed == false:
			f["exposure"] = config{"public": false}
		case !given || !listed || expr.IsUnknown(allowed) || undecided && len(public) == 0:
			f["exposure"] = config{"public": expr.MakeUnknown("container access is known only after apply")}
		default:
			f["exposure"] = config{"public": len(public) > 0, "containers": public}
		}
	case "azure.sql.server":
		if f["public_network_access"] == "Disabled" {
			f["open_to_internet"] = false
		} else if rules, ok := known("firewall_rules"); ok {
			f["open_to_internet"] = wideRange(exposure.List(rules))
		}
	case "azure.authorization.role_definition":
		if f["actions"] != nil && f["scopes"] != nil {
			wide := false
			for _, s := range exposure.List(f["scopes"]) {
				scope, _ := s.(string)
				wide = wide || scope == "/" || strings.HasPrefix(scope, "/subscriptions/") && strings.Count(scope, "/") == 2
			}
			all := false
			for _, a := range exposure.List(f["actions"]) {
				all = all || a == "*"
			}
			f["subscription_wide_admin"] = wide && all && len(exposure.List(f["not_actions"])) == 0
		}
	case "gcp.storage.bucket":
		roles := []any{}
		for _, b := range exposure.List(f["iam_bindings"]) {
			entry, _ := b.(config)
			if members, _ := texts(entry["members"]); publicMember(members) {
				roles = append(roles, entry["role"])
			}
		}
		if f["uniform_access"] != true {
			for _, a := range exposure.List(f["acl"]) {
				entry, _ := a.(config)
				if entity, _ := entry["entity"].(string); publicMember([]string{entity}) {
					roles = append(roles, entry["role"])
				}
			}
		}
		_, listed := known("iam_bindings")
		switch {
		case f["public_access_prevention"] == "enforced":
			f["exposure"] = config{"public": false}
		case !listed || expr.IsUnknown(f["public_access_prevention"]) && len(roles) > 0:
			f["exposure"] = config{"public": expr.MakeUnknown("bucket access is known only after apply")}
		default:
			f["exposure"] = config{"public": len(roles) > 0, "roles": roles}
		}
	case "gcp.compute.instance":
		if email, ok := f["service_account"].(string); ok {
			isDefault := strings.HasSuffix(email, "-compute@developer.gserviceaccount.com")
			full := false
			for _, s := range exposure.List(f["scopes"]) {
				full = full || s == "cloud-platform" || s == "https://www.googleapis.com/auth/cloud-platform"
			}
			f["uses_default_service_account"], f["default_account_full_access"] = isDefault, isDefault && full
		}
	case "gcp.sql.instance":
		if f["public_ip"] == false {
			f["open_to_internet"] = false
		} else if networks, ok := known("authorized_networks"); ok {
			open := false
			unknown := false
			for _, n := range exposure.List(networks) {
				s, isText := n.(string)
				unknown = unknown || !isText
				open = open || exposure.WorldCIDR(s)
			}
			f["open_to_internet"] = open
			if unknown && !open {
				f["open_to_internet"] = expr.MakeUnknown("a network is known only after apply")
			}
		}
	}
	pass("policy", "requires_tls")
}

func wideRange(rules []any) any {
	unknown := false
	for _, r := range rules {
		entry, _ := r.(config)
		start, okStart := entry["start"].(string)
		end, okEnd := entry["end"].(string)
		if !okStart || !okEnd {
			unknown = true
			continue
		}
		a, errA := netip.ParseAddr(start)
		b, errB := netip.ParseAddr(end)
		if errA != nil || errB != nil || !a.Is4() || !b.Is4() {
			continue
		}
		if span := asNumber(b) - asNumber(a); span >= math.Pow(2, 24) {
			return true
		}
	}
	if unknown {
		return expr.MakeUnknown("a firewall rule is known only after apply")
	}
	return false
}

func asNumber(a netip.Addr) float64 {
	b := a.As4()
	return float64(b[0])*(1<<24) + float64(b[1])*(1<<16) + float64(b[2])*(1<<8) + float64(b[3])
}

// sources says which Terraform arguments a derived or renamed fact comes from, most specific first.
var sources = map[string][]string{
	"requires_tls": {"policy"}, "public": {"policy"}, "public_invoke": {"url_auth", "policy"}, "grants_admin": {"policy"}, "trust_public": {"assume_role_policy"},
	"trust_external_unconditioned": {"assume_role_policy"}, "inline_admin_policies": {"inline_policies", "inline_policy"}, "rotation_enabled": {"enable_key_rotation"},
	"imds": {"metadata_options"}, "backup_retention_days": {"backup_retention_period"}, "log_file_validation": {"enable_log_file_validation"},
	"https_only": {"https_traffic_only_enabled", "enable_https_traffic_only"}, "min_tls": {"min_tls_version"}, "network_default_action": {"network_rules", "network_acls"},
	"soft_delete_days": {"blob_properties"}, "purge_protection": {"purge_protection_enabled"}, "open_to_internet": {"firewall_rules", "settings"}, "require_tls": {"settings"},
	"backups_enabled": {"settings"}, "uniform_access": {"uniform_bucket_level_access"}, "has_external_ip": {"network_interface"}, "serial_port_enabled": {"metadata"},
	"uses_default_service_account": {"service_account"}, "default_account_full_access": {"service_account"}, "rotation_period_days": {"rotation_period"},
	"subscription_wide_admin": {"permissions"}, "password_policy": {"minimum_password_length"},
}

// locate points derived facts at the code that decides them.
func locate(r *Resource) {
	for fact, from := range sources {
		if _, ok := r.Facts[fact]; !ok {
			continue
		}
		for _, key := range from {
			if at, ok := r.Ranges[key]; ok {
				r.Ranges[fact] = at
				break
			}
		}
	}
	if e, ok := r.Facts["exposure"].(config); ok {
		candidates := []string{"containers", "iam_bindings", "allow_nested_items_to_be_public"}
		for _, via := range exposure.List(e["via"]) {
			candidates = append([]string{via.(string)}, candidates...)
		}
		if r.Type == "aws.s3.bucket" {
			r.Ranges["exposure.effective_block"] = r.Range
			if at, ok := r.Ranges["public_access_block"]; ok {
				r.Ranges["exposure.effective_block"] = at
			}
		}
		for _, key := range candidates {
			if at, ok := r.Ranges[key]; ok {
				r.Ranges["exposure"] = at
				break
			}
		}
	}
	if rules, ok := r.Facts[ruleKey].([]located); ok {
		delete(r.Facts, ruleKey)
		for _, rule := range rules {
			alone := exposure.Network([]exposure.Rule{rule.Rule})
			if alone["any"] != true {
				continue
			}
			// Each network fact points at the first rule that would cause it on its own.
			for fact, v := range alone {
				ports, isList := v.([]any)
				if _, taken := r.Ranges["network."+fact]; !taken && (v == true || isList && len(ports) > 0) {
					r.Ranges["network."+fact] = rule.at
				}
			}
			if _, taken := r.Ranges["network"]; !taken {
				r.Ranges["network"] = rule.at
			}
		}
	}
}
