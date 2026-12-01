// Package argschema reads a tool's input schema to find the arguments the
// tool declares, so the gateway can refuse a call carrying members the tool
// does not declare, check the JSON type of each member whose schema declares
// one, and read JSON strings sent where the schema does not allow a string;
// see types.go.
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
// same schema, or to the whole schema as "#", is followed, so that nested
// models placed under "$defs", as Pydantic writes them, and recursive roots,
// as Zod writes them, are closed too. Each place in the schema is compiled
// once and shared, however many references and properties reach it.
package argschema

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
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
	// filling is set when some object the gateway checks has a default to
	// fill in.
	filling bool
	// headers holds the arguments annotated with x-mcp-header, and
	// headerNames the canonical names of their Mcp-Param headers, in name
	// order.
	headers     *headerNode
	headerNames []string
	// typed is set when some member the gateway checks has types it
	// checks, and reading when some member reads a string as JSON text; see
	// Mistyped and ReadStrings.
	typed, reading bool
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
	// defaults lists, in name order, the defaults filled in when the call
	// leaves out the member.
	defaults []defaultValue
	// types holds the JSON types each declared member's schema allows, for
	// the members whose types the gateway knows. It is empty for a tool
	// opted out of refusing undeclared arguments.
	types map[string]types
}

// target returns the object a reference's object stands for.
func (o *object) target() *object {
	if o.link != nil {
		return o.link
	}
	return o
}

// Kind says what a Warning reports.
type Kind int

const (
	// Open is a part of the schema the gateway leaves open, because it
	// cannot tell which members it declares, so undeclared members there are
	// not refused.
	Open Kind = iota
	// Unfilled is a default the gateway does not fill in.
	Unfilled
	// Refusing is a default the gateway fills in, but whose Mcp-Param
	// headers would pass the limits it sends, so a call that leaves the
	// member out is refused.
	Refusing
	kinds
)

// Counts holds how many warnings of each kind a list reports.
type Counts struct {
	Open, Unfilled, Refusing int
}

// Warning describes part of a schema the gateway leaves open because it
// cannot tell which members it declares, or a default it does not fill in
// or that refuses calls.
type Warning struct {
	Kind Kind
	// Path names the object, as property names joined by ".", or "" for the
	// top level.
	Path   string
	Reason string
	// More is set only on the summary that ends a list past maxWarnings: it
	// counts the warnings of its Kind left out of the list.
	More int
}

// Count returns how many warnings of each kind a list from Compile reports,
// including those its summaries count.
func Count(warnings []Warning) Counts {
	var counts [kinds]int
	for _, w := range warnings {
		counts[w.Kind] += max(w.More, 1)
	}
	return Counts{Open: counts[Open], Unfilled: counts[Unfilled], Refusing: counts[Refusing]}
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
	// The schema is decoded once into a tree, which the compiler and the
	// pointers it follows then read without decoding again.
	var root map[string]any
	if len(inputSchema) == 0 || jsonv2.Unmarshal(inputSchema, &root) != nil || root == nil {
		return &Shape{}, []Warning{{Kind: Open, Reason: "the input schema is not a JSON object, so no argument is refused as undeclared"}}
	}
	c := compiler{root: root, forward: forwardUndeclared, refs: map[string]*object{}, names: map[*object]string{}, refDefaults: map[string]string{}, graph: newGraph(root), compiled: map[uintptr]compiled{}, building: map[uintptr]*object{}}
	headerNames := map[string]bool{}
	headers := headerTree(root, headerNames)
	shape := &Shape{root: c.walk(root, "", "", headers, true), headers: headers, headerNames: slices.Sorted(maps.Keys(headerNames))}
	for _, o := range c.rootRefs {
		o.link = shape.root
	}
	c.markExternal()
	c.shortenLinks()
	shape.filling = c.checkDefaults(inputSchema)
	shape.typed, shape.reading = c.typed, c.reading
	if n := c.dropped[Open]; n > 0 {
		reason := fmt.Sprintf("%d more parts of the schema are left open", n)
		if m := c.droppedRefusing; m > 0 {
			reason = fmt.Sprintf("%d more parts of the schema are left open or refuse calls, %d of them members that refuse every value sent", n, m)
		}
		c.warnings = append(c.warnings, Warning{Kind: Open, Reason: reason, More: n})
	}
	if n := c.dropped[Unfilled]; n > 0 {
		reason := fmt.Sprintf("%d more defaults are not filled in", n)
		if m := c.droppedUndeclared; m > 0 {
			reason += fmt.Sprintf(", %d of them only when undeclared arguments are refused (the default)", m)
		}
		c.warnings = append(c.warnings, Warning{Kind: Unfilled, Reason: reason, More: n})
	}
	if n := c.dropped[Refusing]; n > 0 {
		c.warnings = append(c.warnings, Warning{Kind: Refusing, Reason: fmt.Sprintf("%d more defaults refuse calls of MCP 2026-07-28 or later that leave them out, under the %s header limits", n, limitsName()), More: n})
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
	// maxWarnings and maxPathBytes bound the warnings shown to a reviewer.
	maxWarnings  = 20
	maxPathBytes = 512
	// maxDepth bounds how deeply objects nest within one schema the
	// compiler reads, counting from the input schema or a reference's
	// target; deeper objects are left open, with a warning. No tool schema
	// in practice nests so deeply.
	maxDepth = 64
)

type compiler struct {
	root     map[string]any
	forward  bool
	warnings []Warning
	// refs holds the object for each reference target, by its decoded JSON
	// Pointer, so every spelling of one target shares one object. The object
	// is created before its target is read, so a reference back to it from
	// inside the target shares it too.
	refs map[string]*object
	// depth counts the objects being read, one inside another, within the
	// input schema or the reference target being compiled.
	depth int
	// dropped counts the warnings of each kind past maxWarnings, and
	// droppedUndeclared those of them about defaults holding undeclared
	// members, which a tool opted out fills.
	dropped           [kinds]int
	droppedUndeclared int
	// names holds the reference each reference object was made for, to name
	// it in a warning.
	names map[*object]string
	// candidates are the defaults found, checked once every object is
	// compiled.
	candidates []candidate
	// refDefaults holds, by reference target as refs keys them, the JSON
	// Pointer of the default each reference leads to, or "" for none.
	refDefaults map[string]string
	// requiredBeside holds each reference whose schema also lists
	// "required", with the names it lists. Those members are never filled
	// in the object the reference names, wherever that object is used: the
	// object is shared by every reference to it.
	requiredBeside []requiredReference
	// compiled holds the object each schema reached away from the input
	// schema's own path compiled to; see walk. rootRefs are the objects of
	// references to the input schema itself, linked to its object once it
	// is compiled.
	compiled map[uintptr]compiled
	building map[uintptr]*object
	rootRefs []*object
	// cuts counts the places the depth limit left open, and quiet is
	// above zero while a copy of the input schema is compiled, whose
	// warnings would repeat its own.
	cuts, quiet int
	// graph is the input schema read as a graph, from which the types of
	// members and their dependence on other documents are read; members
	// holds the members to search for such dependence once the whole
	// schema is compiled. droppedRefusing counts the warnings past
	// maxWarnings about members that refuse every value.
	graph           *graph
	members         []member
	droppedRefusing int
	// typed and reading are set as Shape's are.
	typed, reading bool
}

// shortenLinks points every reference's object straight at the object it
// finally stands for, so checking a call follows at most one link. Each
// object's end is found once and recorded, so the work is linear in the
// number of references. A chain of references that loops back on itself
// stands for nothing, and is left open with a warning naming where the loop
// was found.
func (c *compiler) shortenLinks() {
	end := map[*object]*object{}
	for _, key := range slices.Sorted(maps.Keys(c.refs)) {
		var chain []*object
		inChain := map[*object]bool{}
		current := c.refs[key]
		for current.link != nil && end[current] == nil && !inChain[current] {
			inChain[current] = true
			chain = append(chain, current)
			current = current.link
		}
		var target *object
		switch {
		case end[current] != nil:
			target = end[current]
		case current.link == nil:
			target = current
		default:
			c.warn(Open, c.names[current], "a chain of references loops back on itself, so the object it names is left open")
			target = &object{properties: map[string]*object{}}
		}
		for _, o := range chain {
			end[o] = target
			o.link = target
		}
	}
}

// warn records a warning of the given kind. At most maxWarnings are kept,
// and the rest counted, so a definition cannot make its review page hold an
// unbounded list.
func (c *compiler) warn(kind Kind, path, format string, args ...any) {
	if c.quiet > 0 {
		return
	}
	if len(c.warnings) >= maxWarnings {
		c.dropped[kind]++
		return
	}
	c.warnings = append(c.warnings, Warning{Kind: kind, Path: path, Reason: fmt.Sprintf(format, args...)})
}

// walk reads one schema at path, whose JSON Pointer within the input schema
// is at; headers holds the annotated arguments of the object it describes,
// when it is reached from the input schema through "properties" keys
// alone, and root is set for the input schema itself. It returns nil for a
// schema whose members the gateway leaves open.
func (c *compiler) walk(schema map[string]any, path, at string, headers *headerNode, root bool) *object {
	// A schema reached again, through a reference to a place inside another
	// target or through two targets holding it, shares the object compiled
	// for it, unless that compile stopped at the depth limit with fewer
	// levels left than this one has. Objects on the input schema's own path
	// that carry header annotations are compiled where they are.
	if root || headers != nil {
		return c.compile(schema, path, at, headers, root)
	}
	key := identity(schema)
	if o, ok := c.building[key]; ok {
		// A schema holding a reference back to itself shares the object
		// being built for it.
		return o
	}
	if done, ok := c.compiled[key]; ok && (!done.cut || done.depth <= c.depth) {
		return done.object
	}
	depth, cuts := c.depth, c.cuts
	o := c.compile(schema, path, at, headers, root)
	c.compiled[key] = compiled{object: o, depth: depth, cut: c.cuts != cuts}
	return o
}

// compiled is the object a schema compiled to, the depth it was compiled
// at, and whether the depth limit left part of it open.
type compiled struct {
	object *object
	depth  int
	cut    bool
}

// compile reads one schema as walk describes.
func (c *compiler) compile(schema map[string]any, path, at string, headers *headerNode, root bool) *object {
	// Composition keywords apply beside a reference too, so they are checked
	// first: the object they build is not the reference's target alone.
	for _, keyword := range composed {
		if _, ok := schema[keyword]; ok {
			c.warn(Open, path, "%q may declare members this gateway does not read, so the object is left open", keyword)
			return nil
		}
	}
	// Draft-07 "dependencies" holds either lists of required names or, like
	// "dependentSchemas", schemas that may declare more members.
	if deps, ok := schema["dependencies"].(map[string]any); ok {
		for _, value := range deps {
			if _, isSchema := value.(map[string]any); isSchema {
				c.warn(Open, path, "%q may declare members this gateway does not read, so the object is left open", "dependencies")
				return nil
			}
		}
	}
	if v := c.graph.vertexOf(schema); !root && v.resource == v {
		// A nested identifier ("$id", or "id" in drafts 3 and 4) starts
		// another schema resource, against which the references inside it
		// resolve.
		c.warn(Open, path, "%q starts another schema resource, so the object is left open", v.dialect.id)
		return nil
	}
	if raw, ok := schema["$ref"]; ok {
		o := c.reference(schema, raw, path)
		if names := requiredNames(schema); o != nil && len(names) > 0 {
			c.requiredBeside = append(c.requiredBeside, requiredReference{object: o, names: names})
		}
		return o
	}
	if c.depth >= maxDepth {
		c.cuts++
		c.warn(Open, path, "the schema nests more than %d levels deep, so the objects below are left open", maxDepth)
		return nil
	}
	if _, ok := schema["patternProperties"]; ok {
		// JSON Schema patterns are ECMA-262 regular expressions, which Go's
		// regexp does not match the same way, such as for \s.
		c.warn(Open, path, "%q uses regular expressions this gateway does not evaluate, so the object is left open", "patternProperties")
		return nil
	}
	rawProperties, ok := schema["properties"]
	if !ok {
		// A map whose keys the author left free.
		return nil
	}
	properties, ok := rawProperties.(map[string]any)
	if !ok {
		c.warn(Open, path, "%q is not an object, so the object is left open", "properties")
		return nil
	}
	o := &object{properties: map[string]*object{}, accepted: slices.Sorted(maps.Keys(properties))}
	// A reference target compiled inside its own compile restores the
	// outer compile's entry when it is done.
	key := identity(schema)
	outer, nested := c.building[key]
	c.building[key] = o
	defer func() {
		if nested {
			c.building[key] = outer
		} else {
			delete(c.building, key)
		}
	}()
	switch additional := schema["additionalProperties"]; additional {
	case false:
		o.closed = true
	case nil, true:
		o.closed = !c.forward
	default:
		// A schema for further members: the author allows them.
		o.closed = false
	}
	// A required member is never filled: a call leaving it out is an error
	// for the upstream to report, and a default does not satisfy "required".
	required := requiredNames(schema)
	c.depth++
	defer func() { c.depth-- }()
	for _, name := range o.accepted {
		sub, ok := properties[name].(map[string]any)
		if !ok {
			o.properties[name] = nil
			continue
		}
		subPath, subAt := schemaPath(path, name), at+"/properties/"+escapeToken(name)
		// A tool opted out of refusing undeclared arguments is neither type
		// checked nor has strings read: its upstream reads its own way.
		if !c.forward {
			// References to other documents are settled by markExternal,
			// once the whole schema is compiled.
			m := member{object: o, name: name, path: subPath, vertex: c.graph.vertexOf(sub), quiet: c.quiet > 0}
			c.members = append(c.members, m)
			switch t := c.graph.types(m.vertex); t {
			case 0:
			case typeNone:
				c.refuseMember(m, typeNone, "the member's schema allows no value, so a call that sends it is refused")
			default:
				if o.types == nil {
					o.types = map[string]types{}
				}
				o.types[name] = t
				c.typed = true
				c.reading = c.reading || t.readsString()
			}
		}
		o.properties[name] = c.walk(sub, subPath, subAt, headers.child(name), false)
		if required[name] {
			continue
		}
		if _, ok := sub["default"]; ok {
			c.candidates = append(c.candidates, candidate{object: o, name: name, path: subPath, at: subAt, value: subAt + "/default", headers: headers})
		} else if value, ok := c.referencedDefault(sub); ok {
			c.candidates = append(c.candidates, candidate{object: o, name: name, path: subPath, at: subAt, value: value, headers: headers})
		}
	}
	return o
}

// requiredReference is a reference whose schema also lists "required".
type requiredReference struct {
	object *object
	names  map[string]bool
}

// requiredNames returns the members a schema lists as "required".
func requiredNames(schema map[string]any) map[string]bool {
	list, _ := schema["required"].([]any)
	names := map[string]bool{}
	for _, name := range list {
		if name, ok := name.(string); ok {
			names[name] = true
		}
	}
	return names
}

// referencedDefault returns the JSON Pointer of the default a member's
// schema takes from the schema its reference names, following a chain of
// references within this schema, as JSON Schema applies the annotations of
// a reference's target to the same value. Each reference's answer is kept,
// so many references into one chain follow it once, and a chain that loops
// back on itself has no default.
func (c *compiler) referencedDefault(schema map[string]any) (string, bool) {
	ref, ok := schema["$ref"].(string)
	if !ok {
		return "", false
	}
	tokens, ok := c.graph.rootPointer(ref)
	if !ok {
		return "", false
	}
	key := fmt.Sprintf("%q", tokens)
	if found, seen := c.refDefaults[key]; seen {
		return found, found != ""
	}
	// Recorded before following the chain, so a loop ends here.
	c.refDefaults[key] = ""
	target, ok := c.resolve(tokens)
	if !ok {
		return "", false
	}
	found := ""
	if _, ok := target["default"]; ok {
		found = tokensPointer(tokens) + "/default"
	} else {
		found, _ = c.referencedDefault(target)
	}
	c.refDefaults[key] = found
	return found, found != ""
}

// reference reads a schema holding "$ref". A target within this schema is
// compiled once, with its own depth count, and every reference to it, from
// any depth and in any spelling, shares the result.
func (c *compiler) reference(schema map[string]any, raw any, path string) *object {
	ref, _ := raw.(string)
	for _, own := range []string{"properties", "patternProperties", "additionalProperties"} {
		if _, ok := schema[own]; ok {
			c.warn(Open, path, "%q beside %q applies both, so the object is left open", "$ref", own)
			return nil
		}
	}
	tokens, ok := c.graph.rootPointer(ref)
	if !ok {
		external, local := c.graph.external(ref)
		switch {
		case external && !c.forward && path != "":
			// Every member depending on it refuses calls that send it, and
			// says so itself.
		case local:
			c.warn(Open, path, "the reference %s names an anchor or another schema resource, which this gateway follows only to check types, so the object is left open", quote(ref))
		default:
			c.warn(Open, path, "the reference %s is not within this schema, so the object is left open", quote(ref))
		}
		return nil
	}
	// Each token is quoted, so no two pointers share a key.
	key := fmt.Sprintf("%q", tokens)
	required := len(requiredNames(schema)) > 0
	if len(tokens) == 0 && required {
		// "required" beside a reference applies to the object it names, so
		// such references to the input schema share their own copy of it
		// rather than the input schema's object.
		key += " required"
	}
	if o, seen := c.refs[key]; seen {
		return o
	}
	// An object left open has no declared members and is not closed, so it
	// refuses nothing.
	o := &object{properties: map[string]*object{}}
	c.refs[key], c.names[o] = o, cut(ref)
	if len(tokens) == 0 {
		// "#" names the input schema itself, as generators write a
		// recursive root; its object is linked once it is compiled.
		if !required {
			c.rootRefs = append(c.rootRefs, o)
			return o
		}
		// The copy's warnings and refusals would repeat the input
		// schema's, so it records none of its own.
		saved := c.depth
		c.depth = 0
		c.quiet++
		o.link = c.compile(c.root, cut(ref), "", nil, true)
		c.quiet--
		c.depth = saved
		return o
	}
	target, ok := c.resolve(tokens)
	if !ok {
		c.warn(Open, cut(ref), "the reference does not name a schema this gateway can follow, so the object is left open")
		return o
	}
	// The target's warnings name its place in the schema, once, rather than
	// whichever argument reached it first.
	// The target's own object is the references' alone: "required" beside
	// any of them applies to it, so it is not the object of the member whose
	// schema the target is. The objects below it are shared as usual.
	saved := c.depth
	c.depth = 0
	o.link = c.compile(target, cut(ref), tokensPointer(tokens), nil, false)
	c.depth = saved
	return o
}

// resolve follows a pointer's tokens from the schema's root, through objects
// and arrays. It does not follow a pointer whose path or target is a schema
// that sets $id, since references there resolve against another schema
// resource.
func (c *compiler) resolve(tokens []string) (map[string]any, bool) {
	var current any = c.root
	// dictionary is set while the pointer is inside a map of named schemas,
	// such as $defs, whose keys are names rather than schema keywords.
	dictionary := false
	for _, token := range tokens {
		switch node := current.(type) {
		case map[string]any:
			next, ok := node[token]
			if !ok {
				return nil, false
			}
			current = next
		case []any:
			index, err := strconv.Atoi(token)
			if err != nil || index < 0 || index >= len(node) || token != strconv.Itoa(index) {
				return nil, false
			}
			current = node[index]
		default:
			return nil, false
		}
		// A map entered through a keyword such as $defs maps names to
		// schemas; a map entered through one of its names is a schema.
		dictionary = !dictionary && slices.Contains(dictionaries, token)
		if schema, ok := current.(map[string]any); ok && !dictionary {
			if _, ok := schema["$id"]; ok {
				return nil, false
			}
		}
	}
	target, ok := current.(map[string]any)
	return target, ok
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
	return strconv.Quote(cut(name))
}

// schemaPath names a property's place in the schema for a warning: each
// name cut to maxNameBytes, and the path to its last maxPathBytes, so a
// deep or wide schema cannot make its warnings large.
func schemaPath(path, name string) string {
	name = cut(name)
	if name == "" || strings.ContainsAny(name, ".:\"\\ ") || !strconv.CanBackquote(name) {
		// Quoted, a name holding a separator cannot read as a path of
		// several names.
		name = strconv.Quote(name)
	}
	path = join(path, name)
	if len(path) > maxPathBytes {
		path = "…" + strings.ToValidUTF8(path[len(path)-maxPathBytes:], "")
	}
	return path
}

// cut shortens text to maxNameBytes.
func cut(text string) string {
	if len(text) > maxNameBytes {
		return strings.ToValidUTF8(text[:maxNameBytes], "") + "…"
	}
	return text
}

func join(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}
