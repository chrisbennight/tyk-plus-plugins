// Package argschema reads a tool's input schema to find the arguments the
// tool declares, so the gateway can refuse a call carrying members the tool
// does not declare.
//
// An object schema that declares properties is treated as closed, at every
// level reachable from the root through a chain of "properties" keys, even
// when the schema does not set "additionalProperties": false. JSON Schema
// leaves such objects open, and every public MCP tool schema surveyed in
// "Oops!... I Parsed It Again" (arXiv 2611.30624) accepts undeclared
// members, so a gateway that waited for the upstream to close its schema
// would almost never refuse one. Objects that declare no properties are maps
// whose keys the author left free, and stay open, as do objects whose
// "additionalProperties" is a schema.
//
// Objects built with composition keywords stay open, with a warning, since
// their declared members are spread over branches this package does not
// merge. So do objects with "patternProperties", whose ECMA-262 patterns Go's
// regexp does not match the same way, and objects inside another schema
// resource started by a nested "$id". A "$ref" to a JSON Pointer within the
// same schema is followed, so that nested models placed under "$defs", as
// Pydantic writes them, are closed too. Each reference target is compiled
// once and shared, so compiling is linear in the size of the schema.
package argschema

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"
)

// composed are the keywords whose objects stay open: an object using one
// may declare members in places this package does not read.
var composed = []string{"allOf", "anyOf", "oneOf", "not", "if", "then", "else", "dependentSchemas", "unevaluatedProperties", "$dynamicRef"}

// Shape is what a tool's input schema declares, for the objects the gateway
// closes.
type Shape struct {
	root *object
}

// object is one object of a tool's arguments that declares properties.
type object struct {
	// closed is set when members it does not declare are refused.
	closed bool
	// properties maps each declared member to its own object, or to nil
	// when its value is not an object the gateway closes.
	properties map[string]*object
}

// Warning describes part of a schema the gateway leaves open because it
// cannot tell which members it declares.
type Warning struct {
	// Path names the object, as property names joined by ".", or "" for the
	// top level.
	Path   string
	Reason string
}

func (w Warning) String() string {
	if w.Path == "" {
		return "the arguments: " + w.Reason
	}
	return w.Path + ": " + w.Reason
}

// Compile reads a tool's inputSchema. With forwardUndeclared set, an object
// is closed only when its schema sets "additionalProperties": false, as for
// a tool a reviewer opted out. A schema that is not a JSON object closes
// nothing, with a warning.
func Compile(inputSchema []byte, forwardUndeclared bool) (*Shape, []Warning) {
	var root map[string]jsontext.Value
	if len(inputSchema) == 0 || jsonv2.Unmarshal(inputSchema, &root) != nil || root == nil {
		return &Shape{}, []Warning{{Reason: "the input schema is not a JSON object, so no argument is refused as undeclared"}}
	}
	c := compiler{root: root, forward: forwardUndeclared, refs: map[string]*refState{}}
	return &Shape{root: c.walk(root, "", true)}, c.warnings
}

type compiler struct {
	root     map[string]jsontext.Value
	forward  bool
	warnings []Warning
	// refs holds each reference target once it has been read, so a target
	// shared by many properties is compiled once: compiling stays linear in
	// the size of the schema, however its references are arranged.
	refs map[string]*refState
}

// refState is a reference target being compiled, or compiled.
type refState struct {
	done   bool
	object *object
}

func (c *compiler) warn(path, format string, args ...any) {
	c.warnings = append(c.warnings, Warning{Path: path, Reason: fmt.Sprintf(format, args...)})
}

// walk reads one schema at path; root is set for the input schema itself.
func (c *compiler) walk(schema map[string]jsontext.Value, path string, root bool) *object {
	// Composition keywords apply beside a reference too, so they are checked
	// first: the object they build is not the reference's target alone.
	for _, keyword := range composed {
		if _, ok := schema[keyword]; ok {
			c.warn(path, "%q may declare members this gateway does not read, so the object is left open", keyword)
			return nil
		}
	}
	if _, ok := schema["$id"]; ok && !root {
		// A nested $id starts another schema resource, against which the
		// references inside it resolve.
		c.warn(path, "%q starts another schema resource, so the object is left open", "$id")
		return nil
	}
	if raw, ok := schema["$ref"]; ok {
		var ref string
		_ = jsonv2.Unmarshal(raw, &ref)
		for _, own := range []string{"properties", "patternProperties", "additionalProperties"} {
			if _, ok := schema[own]; ok {
				c.warn(path, "%q beside %q applies both, so the object is left open", "$ref", own)
				return nil
			}
		}
		if !strings.HasPrefix(ref, "#/") {
			c.warn(path, "the reference %q is not within this schema, so the object is left open", ref)
			return nil
		}
		state, seen := c.refs[ref]
		if seen {
			// A target still being compiled is a recursive schema, left
			// open at its repetition; a compiled one is shared.
			return state.object
		}
		state = &refState{}
		c.refs[ref] = state
		target, ok := c.resolve(ref)
		if !ok {
			c.warn(path, "the reference %q does not name a schema this gateway can follow, so the object is left open", ref)
			state.done = true
			return nil
		}
		state.object, state.done = c.walk(target, path, false), true
		return state.object
	}
	if _, ok := schema["patternProperties"]; ok {
		// JSON Schema patterns are ECMA-262 regular expressions, which Go's
		// regexp does not match the same way, such as for \s.
		c.warn(path, "%q uses regular expressions this gateway does not evaluate, so the object is left open", "patternProperties")
		return nil
	}
	rawProperties, ok := schema["properties"]
	if !ok {
		// A map whose keys the author left free.
		return nil
	}
	var properties map[string]jsontext.Value
	if jsonv2.Unmarshal(rawProperties, &properties) != nil {
		c.warn(path, "%q is not an object, so the object is left open", "properties")
		return nil
	}
	o := &object{properties: map[string]*object{}}
	switch additional := strings.TrimSpace(string(schema["additionalProperties"])); additional {
	case "false":
		o.closed = true
	case "", "true":
		o.closed = !c.forward
	default:
		// A schema for further members: the author allows them.
		o.closed = false
	}
	for _, name := range slices.Sorted(maps.Keys(properties)) {
		var sub map[string]jsontext.Value
		if jsonv2.Unmarshal(properties[name], &sub) != nil || sub == nil {
			o.properties[name] = nil
			continue
		}
		o.properties[name] = c.walk(sub, join(path, name), false)
	}
	return o
}

// resolve follows a URI fragment holding a JSON Pointer (RFC 6901) from the
// schema's root, through objects and arrays. It does not follow a pointer
// whose path or target sets $id, since references there resolve against
// another schema resource.
func (c *compiler) resolve(ref string) (map[string]jsontext.Value, bool) {
	fragment, err := url.PathUnescape(strings.TrimPrefix(ref, "#"))
	if err != nil || !strings.HasPrefix(fragment, "/") {
		return nil, false
	}
	current := jsontext.Value(nil)
	object := c.root
	for _, token := range strings.Split(fragment[1:], "/") {
		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		if object != nil {
			raw, ok := object[token]
			if !ok {
				return nil, false
			}
			current = raw
		} else {
			var items []jsontext.Value
			index, err := strconv.Atoi(token)
			if jsonv2.Unmarshal(current, &items) != nil || err != nil || index < 0 || index >= len(items) || token != strconv.Itoa(index) {
				return nil, false
			}
			current = items[index]
		}
		object = nil
		var next map[string]jsontext.Value
		if jsonv2.Unmarshal(current, &next) == nil && next != nil {
			if _, ok := next["$id"]; ok {
				return nil, false
			}
			object = next
		}
	}
	return object, object != nil
}

// Undeclared returns a message naming the members of arguments that the
// tool does not declare, in the objects the gateway closes, and the members
// each such object accepts. It returns "" when there are none, including
// when arguments are not a JSON object, which the upstream checks itself.
// The message depends only on the call and the schema, so the same call
// always gets the same message.
func (s *Shape) Undeclared(arguments json.RawMessage) string {
	if s == nil || s.root == nil {
		return ""
	}
	var findings []string
	s.root.check(arguments, "", &findings)
	return strings.Join(findings, " ")
}

func (o *object) check(value json.RawMessage, path string, findings *[]string) {
	var members map[string]jsontext.Value
	if jsonv2.Unmarshal(value, &members) != nil || members == nil {
		return
	}
	// The object's own members are reported first, then each declared
	// member's, in name order, so the same call always gets the same message.
	names := slices.Sorted(maps.Keys(members))
	var undeclared []string
	for _, name := range names {
		if _, declared := o.properties[name]; !declared && o.closed {
			undeclared = append(undeclared, name)
		}
	}
	if len(undeclared) > 0 {
		where := ""
		if path != "" {
			where = " in " + path
		}
		accepted := "none"
		if len(o.properties) > 0 {
			accepted = strings.Join(slices.Sorted(maps.Keys(o.properties)), ", ")
		}
		*findings = append(*findings, fmt.Sprintf("Arguments the tool does not declare%s: %s. Arguments it accepts%s: %s.",
			where, strings.Join(undeclared, ", "), where, accepted))
	}
	for _, name := range names {
		if child := o.properties[name]; child != nil {
			child.check(json.RawMessage(members[name]), join(path, name), findings)
		}
	}
}

func join(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}
