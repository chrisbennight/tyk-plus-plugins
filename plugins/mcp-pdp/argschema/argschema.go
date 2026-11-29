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
// once and shared, however many properties refer to it.
package argschema

import (
	"bytes"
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

// dictionaries are the keywords whose value maps names to schemas.
var dictionaries = []string{"$defs", "definitions", "properties", "patternProperties", "dependentSchemas"}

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
	// accepted lists the declared members in name order.
	accepted []string
	// link, set on the object of a reference, is the object its target
	// compiled to; Compile shortens every link to one step.
	link *object
}

// target returns the object a reference's object stands for.
func (o *object) target() *object {
	if o.link != nil {
		return o.link
	}
	return o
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
	c := compiler{root: root, forward: forwardUndeclared, refs: map[string]*object{}, decoded: map[string]map[string]jsontext.Value{}}
	shape := &Shape{root: c.walk(root, "", true)}
	// Shorten every reference's link to the object it finally stands for,
	// so checking a call follows at most one link. A chain of references
	// that loops back on itself stands for nothing, and is left open.
	for _, o := range c.refs {
		end, steps := o, 0
		for end.link != nil && steps <= len(c.refs) {
			end, steps = end.link, steps+1
		}
		if end.link != nil {
			o.link = &object{properties: map[string]*object{}}
			continue
		}
		if end != o {
			o.link = end
		}
	}
	return shape, c.warnings
}

// Limits on a refusal message, so that a call cannot make the gateway build
// a message larger than a few kilobytes, however many objects it repeats.
const (
	maxFindings  = 5
	maxNames     = 20
	maxNameBytes = 64
	maxPathNames = 8
	// maxDepth bounds how deeply nested schemas are read, so compiling a
	// definition costs at most this many passes over it; deeper objects
	// are left open, with a warning. No tool schema in practice nests so
	// deeply.
	maxDepth = 64
)

type compiler struct {
	root     map[string]jsontext.Value
	forward  bool
	warnings []Warning
	// refs holds the object for each reference target, created before the
	// target is read, so every reference to it, including a recursive one,
	// shares one object: compiling is linear in the size of the schema, and
	// a recursive schema is closed at every depth.
	refs map[string]*object
	// decoded holds each object a pointer passed through, by pointer prefix,
	// so references into one large map decode it once.
	decoded map[string]map[string]jsontext.Value
	// depth counts the schemas being read, one inside another.
	depth int
}

func (c *compiler) warn(path, format string, args ...any) {
	c.warnings = append(c.warnings, Warning{Path: path, Reason: fmt.Sprintf(format, args...)})
}

// walk reads one schema at path; root is set for the input schema itself.
// It returns nil for a schema whose members the gateway leaves open.
func (c *compiler) walk(schema map[string]jsontext.Value, path string, root bool) *object {
	if c.depth >= maxDepth {
		c.warn(path, "the schema nests more than %d levels deep, so the objects below are left open", maxDepth)
		return nil
	}
	c.depth++
	defer func() { c.depth-- }()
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
		if o, seen := c.refs[ref]; seen {
			return o
		}
		// The object exists before its target is read, so a reference back
		// to it from inside the target shares it, and it links to what the
		// target compiles to, which may itself be another reference's object.
		// An object left open has no declared members and is not closed, so
		// it refuses nothing.
		o := &object{properties: map[string]*object{}}
		c.refs[ref] = o
		target, ok := c.resolve(ref)
		if !ok {
			c.warn(ref, "the reference does not name a schema this gateway can follow, so the object is left open")
			return o
		}
		// A target's warnings name its place in the schema, once, rather
		// than whichever argument reached it first.
		o.link = c.walk(target, ref, false)
		return o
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
	if jsonv2.Unmarshal(rawProperties, &properties) != nil || properties == nil {
		c.warn(path, "%q is not an object, so the object is left open", "properties")
		return nil
	}
	o := &object{properties: map[string]*object{}, accepted: slices.Sorted(maps.Keys(properties))}
	switch additional := strings.TrimSpace(string(schema["additionalProperties"])); additional {
	case "false":
		o.closed = true
	case "", "true":
		o.closed = !c.forward
	default:
		// A schema for further members: the author allows them.
		o.closed = false
	}
	for _, name := range o.accepted {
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
	prefix := ""
	// dictionary is set while the pointer is inside a map of named schemas,
	// such as $defs, whose keys are names rather than schema keywords.
	dictionary := false
	for _, token := range strings.Split(fragment[1:], "/") {
		prefix += "/" + token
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
		next, cached := c.decoded[prefix]
		if !cached {
			if jsonv2.Unmarshal(current, &next) != nil {
				next = nil
			}
			c.decoded[prefix] = next
		}
		// A map entered through a keyword such as $defs maps names to
		// schemas; a map entered through one of its names is a schema.
		dictionary = !dictionary && slices.Contains(dictionaries, token)
		if _, ok := next["$id"]; ok && !dictionary {
			return nil, false
		}
		object = next
	}
	return object, object != nil
}

// Undeclared returns a message naming the members of arguments that the
// tool does not declare, in the objects the gateway closes, and the members
// each such object accepts. It returns "" when there are none, including
// when arguments are not a JSON object, which the upstream checks itself.
//
// It reads the arguments once and stops at the maxFindings-th object with
// undeclared members, so its time and memory are bounded by the size of the
// call and its message by the limits below. Objects are reported in the
// order they end in the call, so the same call always gets the same message.
func (s *Shape) Undeclared(arguments json.RawMessage) string {
	if s == nil || s.root == nil {
		return ""
	}
	type frame struct {
		object *object
		parent *frame
		name   string
		// undeclared holds the first maxNames undeclared names, and count
		// all of them.
		undeclared []string
		count      int
	}
	// path names an object by at most its last maxPathNames members.
	path := func(f *frame) string {
		var parts []string
		for ; f.parent != nil; f = f.parent {
			if len(parts) == maxPathNames {
				parts = append(parts, "…")
				break
			}
			parts = append(parts, quote(f.name))
		}
		slices.Reverse(parts)
		return strings.Join(parts, ".")
	}
	dec := jsontext.NewDecoder(bytes.NewReader(arguments))
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '{' {
		return ""
	}
	stack := []*frame{{object: s.root.target()}}
	var findings []string
	for len(stack) > 0 {
		top := stack[len(stack)-1]
		tok, err := dec.ReadToken()
		if err != nil {
			return ""
		}
		if tok.Kind() == '}' {
			stack = stack[:len(stack)-1]
			if top.count > 0 {
				findings = append(findings, top.object.describe(path(top), top.undeclared, top.count))
				if len(findings) == maxFindings {
					findings = append(findings, "Further arguments were not checked.")
					break
				}
			}
			continue
		}
		name := tok.String()
		child, declared := top.object.properties[name]
		if !declared && top.object.closed {
			if top.count < maxNames {
				top.undeclared = append(top.undeclared, name)
			}
			top.count++
		}
		if child != nil && dec.PeekKind() == '{' {
			if _, err := dec.ReadToken(); err != nil {
				return ""
			}
			stack = append(stack, &frame{object: child.target(), parent: top, name: name})
			continue
		}
		if dec.SkipValue() != nil {
			return ""
		}
	}
	return strings.Join(findings, " ")
}

// describe writes one object's finding: at most maxNames names in each
// list, each quoted and cut to maxNameBytes, so names holding punctuation
// cannot be read as several names or a different path.
func (o *object) describe(path string, undeclared []string, count int) string {
	where := ""
	if path != "" {
		where = " in " + path
	}
	slices.Sort(undeclared)
	accepted := "none"
	if len(o.accepted) > 0 {
		accepted = names(o.accepted, len(o.accepted))
	}
	return fmt.Sprintf("Arguments the tool does not declare%s: %s. Arguments it accepts%s: %s.", where, names(undeclared, count), where, accepted)
}

// names quotes up to maxNames names, noting how many of count are left out.
func names(list []string, count int) string {
	shown := list[:min(len(list), maxNames)]
	quoted := make([]string, len(shown))
	for i, n := range shown {
		quoted[i] = quote(n)
	}
	text := strings.Join(quoted, ", ")
	if count > len(shown) {
		text += fmt.Sprintf(" and %d more", count-len(shown))
	}
	return text
}

// quote writes a name as a JSON string, cut to maxNameBytes.
func quote(name string) string {
	if len(name) > maxNameBytes {
		name = strings.ToValidUTF8(name[:maxNameBytes], "") + "…"
	}
	return strconv.Quote(name)
}

func join(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}
