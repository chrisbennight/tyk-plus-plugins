package policy

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	jsonv2 "github.com/go-json-experiment/json"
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

// ReviewDefinition describes each object
// in the definition's schemas that declares properties whose names differ
// only by letter case. Such properties are valid, as JSON Schema compares
// names exactly, but the gateway refuses any call that sends more than one of
// them, and an upstream that matches names regardless of case reads them as
// one. It also returns Unapprovable's refusal, and then no notes.
func ReviewDefinition(name string, definition []byte) ([]string, error) {
	if strings.HasPrefix(name, toolcall.ReservedPrefix) {
		return nil, fmt.Errorf("%w: names starting with %q are reserved for the gateway's own Code Mode tools on every proxy, so the gateway never lists or calls an upstream tool with one; the upstream must rename the tool", ErrUnapprovable, toolcall.ReservedPrefix)
	}
	if definition == nil {
		return nil, nil
	}
	tool, ok := object(definition)
	if !ok {
		return nil, fmt.Errorf("%w: the definition is not a JSON object with unique member names", ErrUnapprovable)
	}
	r := &reviewer{}
	r.object(tool, "", toolMembers)
	if annotations, ok := object(tool["annotations"]); ok {
		r.object(annotations, "/annotations", annotationNames)
	}
	for _, member := range []string{"inputSchema", "outputSchema"} {
		r.schema(tool[member], "/"+member)
	}
	r.controls(jsontext.Value(definition), "")
	if r.refusal != nil {
		return nil, r.refusal
	}
	return r.notes, nil
}

// reviewer collects the first refusal and every note while walking a
// definition.
type reviewer struct {
	refusal error
	notes   []string
}

// object refuses a member of obj, at path, whose name differs from one of
// known only by letter case.
func (r *reviewer) object(obj map[string]jsontext.Value, path string, known []string) {
	for _, member := range slices.Sorted(maps.Keys(obj)) {
		for _, k := range known {
			if member != k && strings.EqualFold(member, k) && r.refusal == nil {
				r.refusal = fmt.Errorf("%w: the member %q at %q differs only by letter case from %q, which has a meaning in MCP or JSON Schema; a parser that matches names regardless of case could read it in place of %q",
					ErrUnapprovable, member, pointer(path), k, k)
			}
		}
	}
}

// schema checks a schema's keywords and the schemas inside it.
func (r *reviewer) schema(value jsontext.Value, path string) {
	s, ok := object(value)
	if !ok {
		// Boolean and missing schemas have no member names.
		return
	}
	r.object(s, path, schemaKeywords)
	for _, k := range oneSchema {
		r.schema(s[k], path+"/"+escape(k))
	}
	for _, k := range schemaArrays {
		if list, ok := array(s[k]); ok {
			for i, sub := range list {
				r.schema(sub, fmt.Sprintf("%s/%s/%d", path, escape(k), i))
			}
		}
	}
	for _, k := range schemaMaps {
		m, ok := object(s[k])
		if !ok {
			continue
		}
		names := slices.Sorted(maps.Keys(m))
		if k == "properties" {
			r.twins(names, path+"/properties")
		}
		for _, name := range names {
			r.schema(m[name], path+"/"+escape(k)+"/"+escape(name))
		}
	}
}

// twins notes property names that are equal under case folding.
func (r *reviewer) twins(names []string, path string) {
	groups := map[string][]string{}
	var order []string
	for _, name := range names {
		key := toolcall.FoldName(name)
		if groups[key] == nil {
			order = append(order, key)
		}
		groups[key] = append(groups[key], name)
	}
	for _, key := range order {
		if g := groups[key]; len(g) > 1 {
			quoted := make([]string, len(g))
			for i, name := range g {
				quoted[i] = fmt.Sprintf("%q", name)
			}
			r.notes = append(r.notes, fmt.Sprintf("properties %s at %q differ only by letter case", strings.Join(quoted, ", "), pointer(path)))
		}
	}
}

// controls refuses a member name holding a control character anywhere in
// value.
func (r *reviewer) controls(value jsontext.Value, path string) {
	if obj, ok := object(value); ok {
		for _, member := range slices.Sorted(maps.Keys(obj)) {
			if toolcall.HoldsControl(member) && r.refusal == nil {
				r.refusal = fmt.Errorf("%w: the member %q at %q holds a control character, which some parsers drop or replace", ErrUnapprovable, member, pointer(path))
			}
			r.controls(obj[member], path+"/"+escape(member))
		}
	} else if list, ok := array(value); ok {
		for i, item := range list {
			r.controls(item, fmt.Sprintf("%s/%d", path, i))
		}
	}
}

// object reads value as an object, keeping its member values as written, so
// numbers of any size are never converted. Repeated names fail to read.
func object(value jsontext.Value) (map[string]jsontext.Value, bool) {
	if len(value) == 0 || value.Kind() != '{' {
		return nil, false
	}
	var obj map[string]jsontext.Value
	return obj, jsonv2.Unmarshal(value, &obj) == nil
}

// array reads value as an array, keeping its items as written.
func array(value jsontext.Value) ([]jsontext.Value, bool) {
	if len(value) == 0 || value.Kind() != '[' {
		return nil, false
	}
	var list []jsontext.Value
	return list, jsonv2.Unmarshal(value, &list) == nil
}

// escape writes a member name as a JSON Pointer reference token (RFC 6901).
func escape(name string) string {
	return strings.ReplaceAll(strings.ReplaceAll(name, "~", "~0"), "/", "~1")
}

// pointer names the definition's root as "/".
func pointer(path string) string {
	if path == "" {
		return "/"
	}
	return path
}
