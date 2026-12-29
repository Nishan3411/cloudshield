package terraform

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Nishan3411/cloudshield/scanner/internal/expr"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	ctyjson "github.com/zclconf/go-cty/cty/json"
)

const (
	maxModuleDepth = 6
	maxInstances   = 100
	rounds         = 3 // locals and resources may refer to each other; a few passes settle ordinary code
)

// LoadDir reads every Terraform directory under root. Directories used as local modules are evaluated with
// the inputs of their caller instead of on their own.
func LoadDir(root string, varFiles []string) (*Result, error) {
	l := &loader{parser: hclparse.NewParser(), root: filepath.Clean(root), result: &Result{}, called: map[string]bool{}}
	var dirs []string
	err := filepath.WalkDir(l.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); path != l.root && (strings.HasPrefix(name, ".") || name == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".tf.json") {
			l.warn("%s: Terraform JSON syntax is not supported, file skipped", path)
		}
		if strings.HasSuffix(path, ".tf") {
			if dir := filepath.Dir(path); len(dirs) == 0 || dirs[len(dirs)-1] != dir {
				dirs = append(dirs, dir)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, dir := range dirs {
		if err := l.findCalls(dir); err != nil {
			return nil, err
		}
	}
	for _, dir := range dirs {
		if l.called[dir] {
			continue
		}
		inputs, err := l.readVars(dir, varFiles)
		if err != nil {
			return nil, err
		}
		resources, _, err := l.module(dir, "", inputs, 0)
		if err != nil {
			return nil, err
		}
		l.result.Resources = append(l.result.Resources, resources...)
	}
	for name := range l.parser.Files() {
		l.result.Files = append(l.result.Files, name)
	}
	sort.Strings(l.result.Files)
	return l.result, nil
}

type loader struct {
	parser *hclparse.Parser
	root   string
	result *Result
	called map[string]bool
	warned map[string]bool
}

func (l *loader) warn(format string, args ...any) {
	message := fmt.Sprintf(format, args...)
	if l.warned == nil {
		l.warned = map[string]bool{}
	}
	if !l.warned[message] {
		l.warned[message] = true
		l.result.Warnings = append(l.result.Warnings, message)
	}
}

func (l *loader) parse(dir string) ([]*hcl.File, error) {
	names, err := filepath.Glob(filepath.Join(dir, "*.tf"))
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	var files []*hcl.File
	for _, name := range names {
		file, diags := l.parser.ParseHCLFile(name)
		if diags.HasErrors() {
			return nil, fmt.Errorf("%s", diags.Error())
		}
		files = append(files, file)
	}
	return files, nil
}

// localModule resolves a module source to a directory inside the scanned root.
func (l *loader) localModule(dir, source string) (string, bool) {
	if !strings.HasPrefix(source, "./") && !strings.HasPrefix(source, "../") {
		return "", false
	}
	target := filepath.Clean(filepath.Join(dir, source))
	if rel, err := filepath.Rel(l.root, target); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	info, err := os.Stat(target)
	return target, err == nil && info.IsDir()
}

func (l *loader) findCalls(dir string) error {
	files, err := l.parse(dir)
	if err != nil {
		return err
	}
	for _, block := range blocksOf(files, "module") {
		if source := literal(block.Body, "source"); source != "" {
			if target, ok := l.localModule(dir, source); ok && target != dir {
				l.called[target] = true
			}
		}
	}
	return nil
}

func literal(body *hclsyntax.Body, name string) string {
	attr := body.Attributes[name]
	if attr == nil {
		return ""
	}
	v, diags := attr.Expr.Value(nil)
	if diags.HasErrors() || v.Type() != cty.String || !v.IsKnown() || v.IsNull() {
		return ""
	}
	return v.AsString()
}

func blocksOf(files []*hcl.File, kind string) []*hclsyntax.Block {
	var out []*hclsyntax.Block
	for _, file := range files {
		for _, block := range file.Body.(*hclsyntax.Body).Blocks {
			if block.Type == kind {
				out = append(out, block)
			}
		}
	}
	return out
}

// readVars collects terraform.tfvars, *.auto.tfvars and files named on the command line.
func (l *loader) readVars(dir string, extra []string) (map[string]cty.Value, error) {
	names := []string{filepath.Join(dir, "terraform.tfvars")}
	auto, _ := filepath.Glob(filepath.Join(dir, "*.auto.tfvars"))
	sort.Strings(auto)
	values := map[string]cty.Value{}
	for i, name := range append(append(names, auto...), extra...) {
		if _, err := os.Stat(name); err != nil {
			if i > len(auto) {
				return nil, err
			}
			continue
		}
		file, diags := l.parser.ParseHCLFile(name)
		if diags.HasErrors() {
			return nil, fmt.Errorf("%s", diags.Error())
		}
		for key, attr := range file.Body.(*hclsyntax.Body).Attributes {
			values[key] = l.eval(attr.Expr, &hcl.EvalContext{})
		}
	}
	return values, nil
}

// eval never fails: whatever cannot be computed statically is unknown.
func (l *loader) eval(e hcl.Expression, ctx *hcl.EvalContext) cty.Value {
	v, diags := e.Value(ctx)
	if diags.HasErrors() {
		return cty.DynamicVal
	}
	v, _ = v.UnmarkDeep()
	return v
}

type scope struct {
	l         *loader
	path      string // "" or "module.name."
	vars      map[string]cty.Value
	locals    map[string]cty.Value
	resources map[string]map[string]cty.Value // type, name
	data      map[string]map[string]cty.Value
	modules   map[string]cty.Value
	wanted    map[string]map[string]bool // "type.name" to attributes that other code refers to
}

func object(m map[string]cty.Value) cty.Value {
	if len(m) == 0 {
		return cty.EmptyObjectVal
	}
	return cty.ObjectVal(m)
}

func (s *scope) context() *hcl.EvalContext {
	root := map[string]cty.Value{
		"var": object(s.vars), "local": object(s.locals), "module": object(s.modules),
		"path":      cty.ObjectVal(map[string]cty.Value{"module": cty.StringVal("."), "root": cty.StringVal("."), "cwd": cty.StringVal(".")}),
		"terraform": cty.ObjectVal(map[string]cty.Value{"workspace": cty.StringVal("default")}),
		"each":      cty.DynamicVal, "count": cty.DynamicVal, "self": cty.DynamicVal,
	}
	data := map[string]cty.Value{}
	for kind, names := range s.data {
		data[kind] = object(names)
	}
	root["data"] = object(data)
	for kind, names := range s.resources {
		root[kind] = object(names)
	}
	return &hcl.EvalContext{Variables: root, Functions: functions}
}

func (l *loader) module(dir, path string, inputs map[string]cty.Value, depth int) ([]*Resource, map[string]cty.Value, error) {
	files, err := l.parse(dir)
	if err != nil {
		return nil, nil, err
	}
	s := &scope{l: l, path: path, vars: map[string]cty.Value{}, locals: map[string]cty.Value{}, resources: map[string]map[string]cty.Value{}, data: map[string]map[string]cty.Value{}, modules: map[string]cty.Value{}, wanted: wantedAttributes(files)}
	for _, block := range blocksOf(files, "variable") {
		name := block.Labels[0]
		if v, ok := inputs[name]; ok {
			s.vars[name] = v
		} else if attr := block.Body.Attributes["default"]; attr != nil {
			s.vars[name] = l.eval(attr.Expr, &hcl.EvalContext{Functions: functions})
		} else {
			s.vars[name] = cty.DynamicVal
		}
	}
	resourceBlocks, dataBlocks := blocksOf(files, "resource"), blocksOf(files, "data")
	calls := blocksOf(files, "module")
	var fromModules []*Resource
	for round := 0; round < rounds; round++ {
		for _, block := range blocksOf(files, "locals") {
			for name, attr := range block.Body.Attributes {
				s.locals[name] = l.eval(attr.Expr, s.context())
			}
		}
		for _, block := range resourceBlocks {
			s.define(s.resources, block, "")
		}
		for _, block := range dataBlocks {
			s.define(s.data, block, "data.")
		}
		if round == 0 {
			continue // module inputs need the values from the first pass
		}
		fromModules = nil
		for _, call := range calls {
			resources, outputs, err := s.call(dir, call, depth)
			if err != nil {
				return nil, nil, err
			}
			fromModules = append(fromModules, resources...)
			s.modules[call.Labels[0]] = outputs
		}
	}
	var out []*Resource
	for _, block := range resourceBlocks {
		out = append(out, s.instances(block)...)
	}
	outputs := map[string]cty.Value{}
	for _, block := range blocksOf(files, "output") {
		if attr := block.Body.Attributes["value"]; attr != nil {
			outputs[block.Labels[0]] = l.eval(attr.Expr, s.context())
		}
	}
	return append(out, fromModules...), outputs, nil
}

func (s *scope) call(dir string, block *hclsyntax.Block, depth int) ([]*Resource, cty.Value, error) {
	name, source := block.Labels[0], literal(block.Body, "source")
	target, ok := s.l.localModule(dir, source)
	if !ok || depth >= maxModuleDepth || target == dir {
		s.l.warn("module.%s: source %q is not a local directory inside the scanned path, module skipped", s.path+name, source)
		return nil, cty.DynamicVal, nil
	}
	if s.l.zero(block, s.context()) {
		return nil, cty.DynamicVal, nil
	}
	// Repeated modules are read once, with each and count unknown.
	inputs := map[string]cty.Value{}
	for key, attr := range block.Body.Attributes {
		if key != "source" && key != "version" && key != "count" && key != "for_each" && key != "providers" && key != "depends_on" {
			inputs[key] = s.l.eval(attr.Expr, s.context())
		}
	}
	resources, outputs, err := s.l.module(target, s.path+"module."+name+".", inputs, depth+1)
	return resources, object(outputs), err
}

func (l *loader) zero(block *hclsyntax.Block, ctx *hcl.EvalContext) bool {
	attr := block.Body.Attributes["count"]
	if attr == nil {
		return false
	}
	v := l.eval(attr.Expr, ctx)
	return v.IsKnown() && !v.IsNull() && v.Type() == cty.Number && v.RawEquals(cty.NumberIntVal(0))
}

// wantedAttributes finds which attributes of which resources are referred to anywhere.
func wantedAttributes(files []*hcl.File) map[string]map[string]bool {
	wanted := map[string]map[string]bool{}
	for _, file := range files {
		_ = hclsyntax.VisitAll(file.Body.(*hclsyntax.Body), func(node hclsyntax.Node) hcl.Diagnostics {
			e, ok := node.(*hclsyntax.ScopeTraversalExpr)
			var names []string
			if ok {
				for _, step := range e.Traversal {
					switch t := step.(type) {
					case hcl.TraverseRoot:
						names = append(names, t.Name)
					case hcl.TraverseAttr:
						names = append(names, t.Name)
					}
				}
			}
			if len(names) > 0 && names[0] == "data" {
				names = append([]string{"data." + strings.Join(names[1:min(2, len(names))], "")}, names[min(2, len(names)):]...)
			}
			if len(names) >= 3 {
				key := names[0] + "." + names[1]
				if wanted[key] == nil {
					wanted[key] = map[string]bool{}
				}
				wanted[key][names[2]] = true
			}
			// References through an index or splat keep their attribute in a separate node, so any
			// attribute read relative to something else is offered on every resource.
			if rel, ok := node.(*hclsyntax.RelativeTraversalExpr); ok {
				for _, step := range rel.Traversal {
					if t, ok := step.(hcl.TraverseAttr); ok {
						if wanted["*"] == nil {
							wanted["*"] = map[string]bool{}
						}
						wanted["*"][t.Name] = true
					}
				}
			}
			return nil
		})
	}
	return wanted
}

type instance struct {
	suffix string
	ctx    *hcl.EvalContext
	key    cty.Value
}

// expand works out the instances that count or for_each produce. The bool is false when they are unknown.
func (s *scope) expand(block *hclsyntax.Block) ([]instance, bool) {
	ctx := s.context()
	if attr := block.Body.Attributes["count"]; attr != nil {
		v := s.l.eval(attr.Expr, ctx)
		if !v.IsKnown() || v.IsNull() || v.Type() != cty.Number {
			return []instance{{"", ctx, cty.NilVal}}, false
		}
		n, _ := v.AsBigFloat().Int64()
		var out []instance
		for i := int64(0); i < min(n, maxInstances); i++ {
			child := ctx.NewChild()
			child.Variables = map[string]cty.Value{"count": cty.ObjectVal(map[string]cty.Value{"index": cty.NumberIntVal(i)})}
			out = append(out, instance{fmt.Sprintf("[%d]", i), child, cty.NumberIntVal(i)})
		}
		return out, true
	}
	if attr := block.Body.Attributes["for_each"]; attr != nil {
		v := s.l.eval(attr.Expr, ctx)
		if !v.IsKnown() || v.IsNull() || !v.CanIterateElements() {
			return []instance{{"", ctx, cty.NilVal}}, false
		}
		var out []instance
		for it := v.ElementIterator(); it.Next() && len(out) < maxInstances; {
			key, value := it.Element()
			if v.Type().IsSetType() || v.Type().IsTupleType() || v.Type().IsListType() {
				key = value
			}
			if !key.IsKnown() || key.Type() != cty.String {
				return []instance{{"", ctx, cty.NilVal}}, false
			}
			child := ctx.NewChild()
			child.Variables = map[string]cty.Value{"each": cty.ObjectVal(map[string]cty.Value{"key": key, "value": value})}
			out = append(out, instance{fmt.Sprintf("[%q]", key.AsString()), child, key})
		}
		return out, true
	}
	return []instance{{"", ctx, cty.NilVal}}, true
}

// define publishes what other expressions may read from a resource or data source.
func (s *scope) define(into map[string]map[string]cty.Value, block *hclsyntax.Block, prefix string) {
	if len(block.Labels) != 2 {
		return
	}
	kind, name := block.Labels[0], block.Labels[1]
	if into[kind] == nil {
		into[kind] = map[string]cty.Value{}
	}
	instances, known := s.expand(block)
	repeated := block.Body.Attributes["count"] != nil || block.Body.Attributes["for_each"] != nil
	if !known {
		into[kind][name] = cty.DynamicVal
		return
	}
	attrs := map[string]bool{"id": true, "arn": true, "name": true, "bucket": true}
	for _, key := range []string{prefix + kind + "." + name, "*"} {
		for attr := range s.wanted[key] {
			attrs[attr] = true
		}
	}
	var values []cty.Value
	keyed := map[string]cty.Value{}
	for _, in := range instances {
		address := s.path + prefix + kind + "." + name + in.suffix
		fields := map[string]cty.Value{}
		for attr := range attrs {
			fields[attr] = cty.StringVal(refToken(address, attr))
			if source := block.Body.Attributes[attr]; source != nil && attr != "id" && attr != "arn" {
				if v := s.l.eval(source.Expr, in.ctx); v.IsWhollyKnown() {
					fields[attr] = v
				}
			}
		}
		if kind == "aws_iam_policy_document" && prefix != "" {
			if document, ok := s.policyDocument(block.Body, in.ctx); ok {
				fields["json"], fields["minified_json"] = cty.StringVal(document), cty.StringVal(document)
			} else {
				fields["json"], fields["minified_json"] = cty.UnknownVal(cty.String), cty.UnknownVal(cty.String)
			}
		}
		value := cty.ObjectVal(fields)
		values = append(values, value)
		if in.key != cty.NilVal && in.key.Type() == cty.String {
			keyed[in.key.AsString()] = value
		}
	}
	switch {
	case !repeated:
		into[kind][name] = values[0]
	case block.Body.Attributes["for_each"] != nil:
		into[kind][name] = object(keyed)
	case len(values) == 0:
		into[kind][name] = cty.EmptyTupleVal
	default:
		into[kind][name] = cty.TupleVal(values)
	}
}

// policyDocument renders the aws_iam_policy_document data source, which exists only inside Terraform.
func (s *scope) policyDocument(body *hclsyntax.Body, ctx *hcl.EvalContext) (string, bool) {
	attrs, _ := s.body(body, ctx)
	for _, key := range []string{"source_policy_documents", "override_policy_documents", "source_json", "override_json"} {
		if _, ok := attrs[key]; ok {
			return "", false
		}
	}
	blocks, ok := attrs["statement"].([]any)
	if !ok {
		return "", false
	}
	rename := map[string]string{"sid": "Sid", "effect": "Effect", "actions": "Action", "not_actions": "NotAction", "resources": "Resource", "not_resources": "NotResource"}
	var statements []any
	for _, raw := range blocks {
		block, _ := raw.(map[string]any)
		st := map[string]any{"Effect": "Allow"}
		for from, to := range rename {
			if v, ok := block[from]; ok {
				if hasUnknown(v) {
					return "", false
				}
				st[to] = restoreTokens(v)
			}
		}
		for from, to := range map[string]string{"principals": "Principal", "not_principals": "NotPrincipal"} {
			principal := map[string]any{}
			for _, p := range list(block[from]) {
				entry, _ := p.(map[string]any)
				kind, isText := entry["type"].(string)
				if !isText || hasUnknown(entry["identifiers"]) {
					return "", false
				}
				if kind == "*" {
					kind = "AWS"
				}
				existing, _ := principal[kind].([]any)
				principal[kind] = append(existing, list(restoreTokens(entry["identifiers"]))...)
			}
			if len(principal) > 0 {
				st[to] = principal
			}
		}
		conditions := map[string]any{}
		for _, c := range list(block["condition"]) {
			entry, _ := c.(map[string]any)
			test, okTest := entry["test"].(string)
			variable, okVariable := entry["variable"].(string)
			if !okTest || !okVariable || hasUnknown(entry["values"]) {
				return "", false
			}
			keys, _ := conditions[test].(map[string]any)
			if keys == nil {
				keys = map[string]any{}
				conditions[test] = keys
			}
			keys[variable] = restoreTokens(entry["values"])
		}
		if len(conditions) > 0 {
			st["Condition"] = conditions
		}
		statements = append(statements, st)
	}
	out, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": statements})
	return string(out), err == nil
}

func list(v any) []any {
	items, _ := v.([]any)
	return items
}

func hasUnknown(v any) bool {
	if expr.IsUnknown(v) {
		return true
	}
	for _, item := range list(v) {
		if hasUnknown(item) {
			return true
		}
	}
	return false
}

func restoreTokens(v any) any {
	switch t := v.(type) {
	case Ref:
		return refToken(t.Address, t.Attr)
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = restoreTokens(item)
		}
		return out
	}
	return v
}

func (s *scope) instances(block *hclsyntax.Block) []*Resource {
	if len(block.Labels) != 2 {
		return nil
	}
	expanded, _ := s.expand(block)
	ignores := s.l.ignoresFor(block)
	var out []*Resource
	for _, in := range expanded {
		attrs, ranges := s.body(block.Body, in.ctx)
		out = append(out, &Resource{
			Address: s.path + block.Labels[0] + "." + block.Labels[1] + in.suffix, Type: block.Labels[0], Name: block.Labels[1],
			Attrs: attrs, Ranges: ranges, Range: location(hcl.RangeBetween(block.DefRange(), block.CloseBraceRange)), Ignores: ignores,
		})
	}
	return out
}

func location(r hcl.Range) Location {
	return Location{File: filepath.ToSlash(r.Filename), Line: r.Start.Line, EndLine: r.End.Line}
}

var metaArguments = map[string]bool{"count": true, "for_each": true, "provider": true, "depends_on": true, "lifecycle": true, "provisioner": true, "connection": true}

// body turns a block body into plain values. Repeated blocks, including dynamic ones, become lists.
func (s *scope) body(body *hclsyntax.Body, ctx *hcl.EvalContext) (map[string]any, map[string]Location) {
	attrs, ranges := map[string]any{}, map[string]Location{}
	for name, attr := range body.Attributes {
		if !metaArguments[name] {
			attrs[name] = fromCty(s.l.eval(attr.Expr, ctx))
			ranges[name] = location(attr.SrcRange)
		}
	}
	add := func(name string, value map[string]any, at hcl.Range) {
		value[BlockRange] = location(at)
		if _, exists := ranges[name]; !exists {
			ranges[name] = location(at)
		}
		if existing := attrs[name]; !expr.IsUnknown(existing) {
			attrs[name] = append(list(existing), value)
		}
	}
	for _, block := range body.Blocks {
		if metaArguments[block.Type] {
			continue
		}
		at := hcl.RangeBetween(block.DefRange(), block.CloseBraceRange)
		if block.Type != "dynamic" || len(block.Labels) != 1 {
			nested, _ := s.body(block.Body, ctx)
			add(block.Type, nested, at)
			continue
		}
		name := block.Labels[0]
		content := (*hclsyntax.Body)(nil)
		for _, inner := range block.Body.Blocks {
			if inner.Type == "content" {
				content = inner.Body
			}
		}
		each := block.Body.Attributes["for_each"]
		if content == nil || each == nil {
			continue
		}
		items := s.l.eval(each.Expr, ctx)
		if !items.IsKnown() || items.IsNull() || !items.CanIterateElements() {
			attrs[name], ranges[name] = expr.MakeUnknown("for_each is known only after apply"), location(at)
			continue
		}
		iterator := name
		if attr := block.Body.Attributes["iterator"]; attr != nil {
			if keyword := hcl.ExprAsKeyword(attr.Expr); keyword != "" {
				iterator = keyword
			}
		}
		for it := items.ElementIterator(); it.Next(); {
			key, value := it.Element()
			child := ctx.NewChild()
			child.Variables = map[string]cty.Value{iterator: cty.ObjectVal(map[string]cty.Value{"key": key, "value": value})}
			nested, _ := s.body(content, child)
			add(name, nested, at)
		}
	}
	return attrs, ranges
}

// ignoresFor collects suppression comments inside a block and directly above it.
func (l *loader) ignoresFor(block *hclsyntax.Block) []Ignore {
	file := l.parser.Files()[block.DefRange().Filename]
	lines := strings.Split(string(file.Bytes), "\n")
	start, end := block.DefRange().Start.Line-1, min(block.CloseBraceRange.End.Line, len(lines))
	for start > 0 && (strings.HasPrefix(strings.TrimSpace(lines[start-1]), "#") || strings.HasPrefix(strings.TrimSpace(lines[start-1]), "//")) {
		start--
	}
	var out []Ignore
	for _, line := range lines[start:end] {
		_, comment, found := strings.Cut(line, "#")
		if !found {
			_, comment, found = strings.Cut(line, "//")
		}
		if found {
			if ignore, ok := parseIgnore(comment); ok {
				out = append(out, ignore)
			}
		}
	}
	return out
}

func fromCty(v cty.Value) any {
	if !v.IsKnown() {
		return expr.MakeUnknown("known only after apply, or a variable without a value")
	}
	if v.IsNull() {
		return nil
	}
	t := v.Type()
	switch {
	case t == cty.String:
		if ref, ok := parseRef(v.AsString()); ok {
			return ref
		}
		return v.AsString()
	case t == cty.Bool:
		return v.True()
	case t == cty.Number:
		f := v.AsBigFloat()
		if f.IsInt() {
			n, _ := f.Int64()
			return int(n)
		}
		n, _ := f.Float64()
		return n
	case t.IsListType() || t.IsSetType() || t.IsTupleType():
		out := []any{}
		for it := v.ElementIterator(); it.Next(); {
			_, item := it.Element()
			out = append(out, fromCty(item))
		}
		return out
	case t.IsMapType() || t.IsObjectType():
		out := map[string]any{}
		for it := v.ElementIterator(); it.Next(); {
			key, item := it.Element()
			out[key.AsString()] = fromCty(item)
		}
		return out
	}
	raw, err := ctyjson.Marshal(v, t)
	if err != nil {
		return expr.MakeUnknown("unsupported value")
	}
	var out any
	_ = json.Unmarshal(raw, &out)
	return out
}
