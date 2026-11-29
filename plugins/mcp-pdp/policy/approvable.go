package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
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
	_, refusal := ReviewDefinition(name, definition)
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
// declares properties whose names differ only by letter case, naming the
// first such group and counting the rest. Such properties are valid, as JSON
// Schema compares names exactly, but the gateway refuses any call that sends
// more than one of them, and an upstream that matches names regardless of
// case reads them as one. It also returns Unapprovable's refusal, and then no
// note. The top-level _meta is not part of a definition's fingerprint and is
// never approved, so it is not checked.
func ReviewDefinition(name string, definition []byte) ([]string, error) {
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
	r := &reviewer{}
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
	note := r.first
	if r.groups > 1 {
		note += fmt.Sprintf(" (and %d more such group(s))", r.groups-1)
	}
	return []string{note}, nil
}

// node is one value of a definition, read once. Scalars keep only their kind,
// so numbers of any size are never converted. Each node knows its parent, so
// its location is worked out only when it is reported.
type node struct {
	kind    jsontext.Kind
	parent  *node
	key     string
	names   []string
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
	refusal error
	first   string
	groups  int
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
		if k == "properties" && input {
			r.twins(m)
		}
		for _, name := range m.names {
			r.schema(m.members[name], input)
		}
	}
}

// twins notes property names of properties that are equal under case
// folding.
func (r *reviewer) twins(properties *node) {
	groups := map[string][]string{}
	var order []string
	for _, name := range properties.names {
		key := toolcall.FoldName(name)
		if groups[key] == nil {
			order = append(order, key)
		}
		groups[key] = append(groups[key], name)
	}
	for _, key := range order {
		g := groups[key]
		if len(g) < 2 {
			continue
		}
		if r.groups++; r.groups == 1 {
			quoted := make([]string, len(g))
			for i, name := range g {
				quoted[i] = fmt.Sprintf("%q", name)
			}
			r.first = fmt.Sprintf("properties %s at %q differ only by letter case", strings.Join(quoted, ", "), properties.pointer())
		}
	}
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
