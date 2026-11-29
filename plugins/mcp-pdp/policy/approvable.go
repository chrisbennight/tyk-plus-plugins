package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/go-json-experiment/json/jsontext"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/toolcall"
)

// ErrUnapprovable reports a tool that no policy set may approve: one whose
// approval could never take effect, or whose definition another reader could
// take differently from the reviewer.
var ErrUnapprovable = errors.New("this tool cannot be approved")

// toolMembers are the members the MCP schema defines for a tool.
var toolMembers = []string{"name", "title", "description", "icons", "inputSchema", "outputSchema", "annotations", "_meta"}

// annotationNames are the annotations the MCP schema defines for a tool.
// Rules read the hints as facts.
var annotationNames = []string{"title", "readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"}

// schemaKeywords are the JSON Schema 2020-12 keywords, the draft-07 keywords
// MCP also accepts when a schema declares that dialect, and MCP's own
// x-mcp-header annotation.
var schemaKeywords = []string{
	"$schema", "$id", "$ref", "$anchor", "$dynamicRef", "$dynamicAnchor", "$vocabulary", "$comment", "$defs",
	"allOf", "anyOf", "oneOf", "not", "if", "then", "else", "dependentSchemas", "prefixItems", "items", "contains",
	"properties", "patternProperties", "additionalProperties", "propertyNames", "unevaluatedItems", "unevaluatedProperties",
	"type", "enum", "const", "multipleOf", "maximum", "exclusiveMaximum", "minimum", "exclusiveMinimum",
	"maxLength", "minLength", "pattern", "maxItems", "minItems", "uniqueItems", "maxContains", "minContains",
	"maxProperties", "minProperties", "required", "dependentRequired",
	"title", "description", "default", "deprecated", "readOnly", "writeOnly", "examples",
	"format", "contentEncoding", "contentMediaType", "contentSchema",
	"definitions", "dependencies", "additionalItems",
	"x-mcp-header",
}

// Keywords whose value is one schema, an array of schemas, or an object
// whose member values are schemas.
var (
	oneSchema = []string{"additionalProperties", "unevaluatedProperties", "propertyNames", "contains", "not", "if", "then", "else",
		"contentSchema", "unevaluatedItems", "additionalItems", "items"}
	schemaArrays = []string{"allOf", "anyOf", "oneOf", "prefixItems", "items"}
	schemaMaps   = []string{"properties", "patternProperties", "$defs", "definitions", "dependentSchemas", "dependencies"}
)

// Unapprovable returns an error wrapping ErrUnapprovable when no policy set
// may approve a tool with this name and definition, and nil otherwise. A nil
// definition checks the name alone.
//
// A name starting with toolcall.ReservedPrefix is refused: the gateway never
// lists or calls an upstream tool with one, so its approval would do nothing.
// A definition is refused when a member name holds a control character, at
// any level, or differs only by letter case from a name with a meaning in MCP
// or JSON Schema: a tool member, an annotation, or a schema keyword. JSON-RPC
// and MCP compare names exactly, but some parsers match names regardless of
// case or drop control characters, and could read such a member in place of
// the one the reviewer read.
func Unapprovable(name string, definition []byte) error {
	_, refusal := review(name, definition, false)
	return refusal
}

// unapprovableApproved is Unapprovable for a definition a policy set already
// approves. Approving through drift review leaves out the top-level _meta,
// but a set written by hand may keep it, and gateways send it to clients, so
// its member names are checked too.
func unapprovableApproved(name string, definition []byte) error {
	if err := Unapprovable(name, definition); err != nil || definition == nil {
		return err
	}
	tool, _ := parse(definition)
	r := &reviewer{}
	if _, ok := tool.members["_meta"]; ok {
		r.control(tool, "_meta")
	}
	return r.refusal
}

// ReviewDefinition returns a note when the definition's input schema
// declares properties for one object whose names differ only by letter case,
// naming the first such group and counting the rest. Such properties are
// valid, as JSON Schema compares names exactly, but the gateway refuses a
// call when one object in it holds more than one of them, and an upstream
// that matches names regardless of case reads them as one. It also returns Unapprovable's refusal, and then no
// note. The top-level _meta is not part of a definition's fingerprint and is
// never approved, so it is not checked.
func ReviewDefinition(name string, definition []byte) ([]string, error) {
	return review(name, definition, true)
}

// review is ReviewDefinition. Without notes it only looks for a refusal, as
// compiling a policy set needs, and skips comparing property names.
func review(name string, definition []byte, notes bool) ([]string, error) {
	if strings.HasPrefix(name, toolcall.ReservedPrefix) {
		return nil, fmt.Errorf("%w: names starting with %q are reserved for the gateway's own Code Mode tools on every proxy, so the gateway never lists or calls an upstream tool with one; the upstream must rename the tool", ErrUnapprovable, toolcall.ReservedPrefix)
	}
	if definition == nil {
		return nil, nil
	}
	tool, err := parse(definition)
	if err != nil || tool.kind != '{' {
		return nil, fmt.Errorf("%w: the definition is not a JSON object with unique member names", ErrUnapprovable)
	}
	r := &reviewer{notes: notes, root: none, spare: len(definition)}
	if root := tool.member("inputSchema"); notes && !nestedID(root) {
		r.root = root
	}
	r.object(tool, toolMembers)
	if annotations := tool.member("annotations"); annotations.kind == '{' {
		r.object(annotations, annotationNames)
	}
	r.schema(tool.member("inputSchema"), true)
	r.schema(tool.member("outputSchema"), false)
	for _, member := range tool.names {
		if member != "_meta" {
			r.control(tool, member)
		}
	}
	if r.refusal != nil {
		return nil, r.refusal
	}
	if r.groups == 0 {
		return nil, nil
	}
	note := r.note
	if r.groups > 1 {
		note += fmt.Sprintf(" (and %d more such group(s))", r.groups-1)
	}
	return []string{note}, nil
}

// node is one value of a definition, read once. Scalars keep only their kind,
// so numbers of any size are never converted. Each node knows its parent, so
// its location is worked out only when it is reported.
type node struct {
	kind   jsontext.Kind
	parent *node
	key    string
	// ref is the text of a string under a "$ref" member, which twins
	// follows within the input schema.
	ref   string
	names []string
	// folds and bytes cache what twins reads of an object's names.
	folds   []string
	bytes   int
	members map[string]*node
	items   []*node
}

// none stands for a member a definition does not have.
var none = &node{}

// member returns the member called name, or none.
func (n *node) member(name string) *node {
	if m, ok := n.members[name]; ok {
		return m
	}
	return none
}

// pointer names a node's location as a JSON Pointer (RFC 6901), with the
// definition's root as "/".
func (n *node) pointer() string {
	var keys []string
	for ; n != nil && n.parent != nil; n = n.parent {
		keys = append(keys, strings.ReplaceAll(strings.ReplaceAll(n.key, "~", "~0"), "/", "~1"))
	}
	if len(keys) == 0 {
		return "/"
	}
	slices.Reverse(keys)
	return "/" + strings.Join(keys, "/")
}

// parse reads a definition in one pass. The decoder refuses repeated names,
// invalid UTF-8 and trailing data, as the definition's fingerprint does.
func parse(definition []byte) (*node, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(definition))
	root, err := read(dec, nil, "")
	if err != nil {
		return nil, err
	}
	if _, err := dec.ReadToken(); err != io.EOF {
		return nil, errors.New("the definition has data after its value")
	}
	return root, nil
}

func read(dec *jsontext.Decoder, parent *node, key string) (*node, error) {
	tok, err := dec.ReadToken()
	if err != nil {
		return nil, err
	}
	n := &node{kind: tok.Kind(), parent: parent, key: key}
	switch n.kind {
	case '{':
		n.members = map[string]*node{}
		for dec.PeekKind() != '}' {
			name, err := dec.ReadToken()
			if err != nil {
				return nil, err
			}
			child, err := read(dec, n, name.String())
			if err != nil {
				return nil, err
			}
			n.names = append(n.names, child.key)
			n.members[child.key] = child
		}
	case '[':
		for dec.PeekKind() != ']' {
			child, err := read(dec, n, strconv.Itoa(len(n.items)))
			if err != nil {
				return nil, err
			}
			n.items = append(n.items, child)
		}
	default:
		if n.kind == '"' && key == "$ref" {
			n.ref = tok.String()
		}
		return n, nil
	}
	_, err = dec.ReadToken()
	return n, err
}

// reviewer collects the first refusal, and the first group of properties
// differing only by letter case with a count of all such groups, while
// walking a definition. Keeping one description keeps the note no larger than
// the definition.
type reviewer struct {
	notes   bool
	refusal error
	note    string
	groups  int
	// root is the input schema, against which "$ref" values are resolved,
	// or none when references are not followed.
	root *node
	// spare is how many more bytes of property names twins may read from
	// other subschemas. It starts at the definition's size, so the review
	// stays linear in it even when many schemas refer to one large
	// definition.
	spare int
}

// object refuses a member of obj whose name differs from one of known only by
// letter case.
func (r *reviewer) object(obj *node, known []string) {
	for _, member := range obj.names {
		for _, k := range known {
			if member != k && strings.EqualFold(member, k) && r.refusal == nil {
				r.refusal = fmt.Errorf("%w: the member %q at %q differs only by letter case from %q, which has a meaning in MCP or JSON Schema; a parser that matches names regardless of case could read it in place of %q",
					ErrUnapprovable, member, obj.pointer(), k, k)
			}
		}
	}
}

// schema checks a schema's keywords and the schemas inside it. Property
// names are compared only in the input schema, whose properties are the
// arguments of a call.
func (r *reviewer) schema(s *node, input bool) {
	if s.kind != '{' {
		// Boolean and missing schemas have no member names.
		return
	}
	r.object(s, schemaKeywords)
	if input && r.notes {
		r.twins(s)
	}
	for _, k := range oneSchema {
		r.schema(s.member(k), input)
	}
	for _, k := range schemaArrays {
		for _, sub := range s.member(k).items {
			r.schema(sub, input)
		}
	}
	for _, k := range schemaMaps {
		m := s.member(k)
		if m.kind != '{' {
			continue
		}
		for _, name := range m.names {
			r.schema(m.members[name], input)
		}
	}
}

// composed are the keywords whose subschemas describe the same object as the
// schema that holds them.
var composed = []string{"allOf", "anyOf", "oneOf"}

// twins notes property names that are equal under case folding among those
// declared for the object a schema describes: in its own properties, in the
// properties of its allOf, anyOf and oneOf branches, and in the properties of
// a schema in the same document that it or one of those branches names with
// "$ref". That covers inheritance written as allOf of a "$ref" and the
// schema's own properties. A group found entirely within a branch or a
// referenced schema is left to the review of that schema, so it is counted
// once. References are followed one step, within the input schema, and are
// not checked against a nested "$id".
func (r *reviewer) twins(s *node) {
	own := s.member("properties")
	// unit says whose review covers each source: 0 for this schema's own
	// properties, and otherwise one number for its own reference target and
	// one for each branch together with that branch's reference target, as
	// the branch's own review compares those two. Every source but the
	// schema's own is charged to the allowance, but only once there are
	// two sources to compare, so a schema that just names a shared model
	// costs nothing.
	type source struct {
		p    *node
		unit int
	}
	var sources []source
	if own.kind == '{' {
		sources = append(sources, source{own, 0})
	}
	add := func(sub *node, unit int) {
		p := sub.member("properties")
		if sub.kind != '{' || p.kind != '{' || p == own {
			return
		}
		if n := len(sources); n > 0 && sources[n-1].unit == unit && sources[n-1].p == p {
			return
		}
		sources = append(sources, source{p, unit})
	}
	unit := 1
	add(r.resolve(s.member("$ref")), unit)
	for _, k := range composed {
		for _, branch := range s.member(k).items {
			unit++
			add(branch, unit)
			add(r.resolve(branch.member("$ref")), unit)
		}
	}
	if len(sources) == 0 || (own.kind != '{' && len(sources) == 1) {
		// A group within one branch or referenced schema is noted by that
		// schema's own review.
		return
	}
	kept := sources[:0]
	for _, src := range sources {
		if src.unit == 0 || src.p.size() <= r.spare {
			if src.unit != 0 {
				r.spare -= src.p.size()
			}
			kept = append(kept, src)
		}
	}
	sources = kept
	// first and more hold each folded key's distinct names in the order
	// read. most is, for each key, the largest group one unit other than
	// this schema's own declares by itself, so that unit's review notes it.
	// The maps hold only names read here, which the allowance bounds.
	first, more := map[string]string{}, map[string][]string{}
	most, count := map[string]int{}, map[string]int{}
	seen, inUnit := map[string]bool{}, map[string]bool{}
	var order []string
	// A map keeps its size after its entries are deleted, so each unit gets
	// new ones, and reading them costs only that unit's names.
	flush := func() {
		for key, n := range count {
			most[key] = max(most[key], n)
		}
		count, inUnit = map[string]int{}, map[string]bool{}
	}
	for i, src := range sources {
		if i > 0 && src.unit != sources[i-1].unit {
			flush()
		}
		for j, name := range src.p.names {
			key := src.p.folded()[j]
			if !seen[name] {
				seen[name] = true
				if _, ok := first[key]; !ok {
					first[key] = name
				} else {
					if more[key] == nil {
						order = append(order, key)
					}
					more[key] = append(more[key], name)
				}
			}
			if src.unit != 0 && !inUnit[name] {
				inUnit[name] = true
				count[key]++
			}
		}
	}
	flush()
	for _, key := range order {
		g := append([]string{first[key]}, more[key]...)
		if most[key] == len(g) {
			continue
		}
		if r.groups++; r.groups == 1 {
			quoted := make([]string, len(g))
			ownOnly := true
			for i, name := range g {
				quoted[i] = fmt.Sprintf("%q", name)
				_, declared := own.members[name]
				ownOnly = ownOnly && declared
			}
			if ownOnly {
				r.note = fmt.Sprintf("properties %s at %q differ only by letter case", strings.Join(quoted, ", "), own.pointer())
			} else {
				r.note = fmt.Sprintf("properties %s, declared in different subschemas for the object at %q, differ only by letter case", strings.Join(quoted, ", "), s.pointer())
			}
		}
	}
}

// size is what reading an object's member names costs twins: their bytes,
// and one for the object.
func (n *node) size() int {
	if n.bytes == 0 {
		n.bytes = 1
		for _, name := range n.names {
			n.bytes += len(name)
		}
	}
	return n.bytes
}

// nestedID reports whether any object inside a schema, below its root, has
// an "$id" member. That starts another schema resource, against which a
// "$ref" inside it resolves, so references are then not followed at all
// rather than resolved against the wrong schema. A property named "$id"
// counts too, which only turns following off.
func nestedID(root *node) bool {
	stack := []*node{root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if _, ok := n.members["$id"]; ok && n != root {
			return true
		}
		for _, name := range n.names {
			stack = append(stack, n.members[name])
		}
		stack = append(stack, n.items...)
	}
	return false
}

// folded returns the case-folded keys of an object's member names, worked out
// once however many schemas refer to the object.
func (n *node) folded() []string {
	if n.folds == nil {
		n.folds = make([]string, len(n.names))
		for i, name := range n.names {
			n.folds[i] = toolcall.FoldName(name)
		}
	}
	return n.folds
}

// resolve returns the schema a "$ref" value names within the input schema,
// as a JSON Pointer in a URI fragment, or none for any other reference.
func (r *reviewer) resolve(ref *node) *node {
	fragment, ok := strings.CutPrefix(ref.ref, "#")
	if ref.kind != '"' || !ok {
		return none
	}
	pointer, err := url.PathUnescape(fragment)
	if err != nil || (pointer != "" && !strings.HasPrefix(pointer, "/")) {
		return none
	}
	n := r.root
	for _, token := range strings.Split(pointer, "/")[1:] {
		// "~" only starts the escapes "~0" and "~1".
		if strings.Count(token, "~") != strings.Count(token, "~0")+strings.Count(token, "~1") {
			return none
		}
		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		switch n.kind {
		case '{':
			n = n.member(token)
		case '[':
			// JSON Pointer writes an index in its shortest decimal form.
			i, err := strconv.Atoi(token)
			if err != nil || strconv.Itoa(i) != token || i < 0 || i >= len(n.items) {
				return none
			}
			n = n.items[i]
		default:
			return none
		}
	}
	return n
}

// control refuses member of n, or any member name inside its value, that
// holds a control character.
func (r *reviewer) control(n *node, member string) {
	if toolcall.HoldsControl(member) && r.refusal == nil {
		r.refusal = fmt.Errorf("%w: the member %q at %q holds a control character, which some parsers drop or replace", ErrUnapprovable, member, n.pointer())
	}
	r.controls(n.members[member])
}

// controls refuses a member name holding a control character anywhere in n.
func (r *reviewer) controls(n *node) {
	for _, member := range n.names {
		r.control(n, member)
	}
	for _, item := range n.items {
		r.controls(item)
	}
}
