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
// merge. A "$ref" to a JSON Pointer within the same schema is followed, so
// that nested models placed under "$defs", as Pydantic writes them, are
// closed too.
package argschema

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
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
	patterns   []*regexp.Regexp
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
	c := compiler{root: root, forward: forwardUndeclared}
	return &Shape{root: c.walk(root, "", nil)}, c.warnings
}

type compiler struct {
	root     map[string]jsontext.Value
	forward  bool
	warnings []Warning
}

func (c *compiler) warn(path, format string, args ...any) {
	c.warnings = append(c.warnings, Warning{Path: path, Reason: fmt.Sprintf(format, args...)})
}

// walk reads one schema at path. refs holds the references followed to
// reach it, so a recursive schema is left open past its first repetition.
func (c *compiler) walk(schema map[string]jsontext.Value, path string, refs []string) *object {
	if raw, ok := schema["$ref"]; ok {
		var ref string
		_ = jsonv2.Unmarshal(raw, &ref)
		for _, own := range []string{"properties", "patternProperties", "additionalProperties"} {
			if _, ok := schema[own]; ok {
				c.warn(path, "%q beside %q applies both, so the object is left open", "$ref", own)
				return nil
			}
		}
		switch {
		case !strings.HasPrefix(ref, "#/"):
			c.warn(path, "the reference %q is not within this schema, so the object is left open", ref)
			return nil
		case slices.Contains(refs, ref):
			// A recursive schema: the first repetition is left open.
			return nil
		}
		target, ok := c.resolve(ref)
		if !ok {
			c.warn(path, "the reference %q does not name an object schema in this schema, so the object is left open", ref)
			return nil
		}
		return c.walk(target, path, append(slices.Clone(refs), ref))
	}
	for _, keyword := range composed {
		if _, ok := schema[keyword]; ok {
			c.warn(path, "%q may declare members this gateway does not read, so the object is left open", keyword)
			return nil
		}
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
	if rawPatterns, ok := schema["patternProperties"]; ok {
		var patterns map[string]jsontext.Value
		if jsonv2.Unmarshal(rawPatterns, &patterns) != nil {
			c.warn(path, "%q is not an object, so the object is left open", "patternProperties")
			o.closed = false
		}
		for _, p := range slices.Sorted(maps.Keys(patterns)) {
			re, err := regexp.Compile(p)
			if err != nil {
				c.warn(path, "the pattern %q cannot be read here, so the object is left open", p)
				o.closed = false
				continue
			}
			o.patterns = append(o.patterns, re)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(properties)) {
		var sub map[string]jsontext.Value
		if jsonv2.Unmarshal(properties[name], &sub) != nil || sub == nil {
			o.properties[name] = nil
			continue
		}
		o.properties[name] = c.walk(sub, join(path, name), refs)
	}
	return o
}

// resolve follows a JSON Pointer (RFC 6901) from the schema's root.
func (c *compiler) resolve(ref string) (map[string]jsontext.Value, bool) {
	current := c.root
	for _, token := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		raw, ok := current[token]
		if !ok {
			return nil, false
		}
		var next map[string]jsontext.Value
		if jsonv2.Unmarshal(raw, &next) != nil || next == nil {
			return nil, false
		}
		current = next
	}
	return current, true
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
		if _, declared := o.properties[name]; !declared && !o.matches(name) && o.closed {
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

func (o *object) matches(name string) bool {
	for _, re := range o.patterns {
		if re.MatchString(name) {
			return true
		}
	}
	return false
}

func join(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}
