package argschema

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"strconv"
	"strings"

	"github.com/go-json-experiment/json/jsontext"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// candidate is a default found while compiling, checked once every object
// is compiled.
type candidate struct {
	object *object
	name   string
	// path names the member in a warning, at is its schema's JSON Pointer
	// within the input schema, and value the pointer of its default, beside
	// it or in the schema its reference names.
	path, at, value string
	// headers holds the annotated arguments of object, when it is reached
	// from the input schema through "properties" keys alone.
	headers *headerNode
}

// defaultValue is one default the gateway fills in.
type defaultValue struct {
	name string
	// value is the default as the schema writes it.
	value jsontext.Value
}

// Filled is one member the gateway filled in.
type Filled struct {
	// Path names the member, as a Warning names an object.
	Path string
}

// ErrTooLarge reports a call that filling its defaults would make larger
// than maxFilledBytes.
var ErrTooLarge = errors.New("the call with its defaults filled in is too large")

// maxFilledBytes bounds a call's arguments once defaults are filled in, at
// the pinned Tyk gateway's MCP request limit, so a small call naming many
// objects cannot make the gateway build or forward a much larger one.
const maxFilledBytes = 1 << 20

// schemaLocation is where the validator places the input schema. A
// reference to another document resolves against it to a URL the validator
// is never allowed to load.
const schemaLocation = "https://input-schema.invalid/schema.json"

// checkDefaults decides which of the defaults found are filled in, warning
// about each one that is not, and reports whether any is. A default is
// filled only when it is valid against its member's whole schema, as JSON
// Schema recommends, and, for an object, declares only members the gateway
// would accept from the caller.
func (c *compiler) checkDefaults(inputSchema []byte) bool {
	if len(c.candidates) == 0 {
		return false
	}
	// A member listed in "required" beside a reference is never filled in
	// the object the reference names.
	required := map[*object]map[string]bool{}
	for _, r := range c.requiredBeside {
		target := r.object.target()
		if required[target] == nil {
			required[target] = map[string]bool{}
		}
		maps.Copy(required[target], r.names)
	}
	if len(inputSchema) > maxCheckedSchemaBytes {
		// One warning for each default, so their total is counted.
		for _, d := range c.candidates {
			if !required[d.object][d.name] {
				c.warn(Unfilled, d.path, "the input schema is larger than this gateway checks defaults in, so it is not filled in")
			}
		}
		return false
	}
	wanted := make([]string, len(c.candidates))
	for i, d := range c.candidates {
		wanted[i] = d.value
	}
	texts := defaultTexts(inputSchema, wanted)
	checker := newDefaultChecker(inputSchema)
	// budget bounds the bytes of defaults checked, since many members may
	// share one default the schema writes once.
	budget := checkBudget(len(inputSchema))
	filling := false
	for _, d := range c.candidates {
		if required[d.object][d.name] {
			continue
		}
		value, ok := texts[d.value]
		if !ok {
			c.warn(Unfilled, d.path, "its default cannot be read, so it is not filled in")
			continue
		}
		if budget -= len(value); budget < 0 {
			c.warn(Unfilled, d.path, "the schema has more defaults than this gateway checks, so it is not filled in")
			continue
		}
		if reason := checker.check(d.at, value); reason != "" {
			c.warn(Unfilled, d.path, "%s, so it is not filled in", reason)
			continue
		}
		// A filled-in default reaches the upstream with the Mcp-Param
		// headers of the annotated values in it, which the gateway writes
		// from the call it forwards.
		carried, tooLong := defaultHeaders(d.headers, d.name, value)
		if !carried {
			c.warn(Unfilled, d.path, "its default holds an annotated value no Mcp-Param header can carry, so it is not filled in")
			continue
		}
		// A default with members its schema closes with "additionalProperties":
		// false failed the check above, so this one only finds members of
		// objects closed because undeclared members are refused, which a tool
		// opted out accepts. It runs after every check that keeps a default
		// from being filled, so its warning, which says so, is given only
		// when nothing else does.
		if child := d.object.properties[d.name]; child != nil && (&Shape{root: child}).Undeclared(json.RawMessage(value)) != "" {
			if len(c.warnings) >= maxWarnings {
				c.droppedUndeclared++
			}
			c.warn(Unfilled, d.path, "its default holds members the schema does not declare, so it is not filled in when undeclared arguments are refused (the default)")
			continue
		}
		if tooLong {
			// Filled in, but a call that leaves it out is refused, so the
			// default never takes effect: reported with the defaults not
			// filled in.
			c.warn(Unfilled, d.path, "its default's Mcp-Param headers would pass the limits this gateway sends, so a call that leaves it out is refused")
		}
		// Candidates are found in each object's name order.
		d.object.defaults = append(d.object.defaults, defaultValue{name: d.name, value: value})
		filling = true
	}
	return filling
}

// maxCheckedSchemaBytes bounds the input schemas whose defaults are checked
// and filled in. The validator reads a whole schema on its first check, in
// time that grows faster than the schema, and tool schemas are a few
// kilobytes.
const maxCheckedSchemaBytes = 128 << 10

// checkBudget returns how many bytes of defaults a schema of this size may
// have checked: a few times its own size, so a schema that writes each
// default once is always checked in full.
func checkBudget(schemaBytes int) int {
	return 4*schemaBytes + 64<<10
}

// pointerTokens splits a JSON Pointer (RFC 6901) into its decoded tokens.
func pointerTokens(at string) []string {
	if at == "" {
		return nil
	}
	tokens := strings.Split(at[1:], "/")
	for i, token := range tokens {
		tokens[i] = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
	}
	return tokens
}

// pointerTrie holds JSON Pointers by their tokens.
type pointerTrie struct {
	children map[string]*pointerTrie
	// end is set where a pointer ends.
	end bool
}

// defaultTexts returns the text of the value at each of the wanted JSON
// Pointers, so a filled-in default keeps its number text exactly. It reads
// the schema once, skipping every part no wanted pointer enters, so its work
// is linear in the schema's size.
func defaultTexts(schema []byte, wanted []string) map[string]jsontext.Value {
	root := &pointerTrie{}
	for _, at := range wanted {
		node := root
		for _, token := range pointerTokens(at) {
			if node.children == nil {
				node.children = map[string]*pointerTrie{}
			}
			next := node.children[token]
			if next == nil {
				next = &pointerTrie{}
				node.children[token] = next
			}
			node = next
		}
		node.end = true
	}
	texts := map[string]jsontext.Value{}
	type frame struct {
		node  *pointerTrie
		array bool
		index int
		at    string
	}
	dec := jsontext.NewDecoder(bytes.NewReader(schema))
	// read reads the value at node, whose pointer is at.
	read := func(node *pointerTrie, at string, stack []frame) ([]frame, bool) {
		if node == nil {
			return stack, dec.SkipValue() == nil
		}
		if node.end {
			value, err := dec.ReadValue()
			if err != nil {
				return stack, false
			}
			texts[at] = bytes.Clone(value)
			return stack, true
		}
		tok, err := dec.ReadToken()
		if err != nil {
			return stack, false
		}
		switch tok.Kind() {
		case '{':
			stack = append(stack, frame{node: node, at: at})
		case '[':
			stack = append(stack, frame{node: node, array: true, at: at})
		}
		return stack, true
	}
	stack, ok := read(root, "", nil)
	for ok && len(stack) > 0 {
		top := &stack[len(stack)-1]
		if kind := dec.PeekKind(); kind == '}' || kind == ']' {
			if _, err := dec.ReadToken(); err != nil {
				break
			}
			stack = stack[:len(stack)-1]
			continue
		}
		token := ""
		if top.array {
			token = strconv.Itoa(top.index)
			top.index++
		} else {
			tok, err := dec.ReadToken()
			if err != nil {
				break
			}
			token = tok.String()
		}
		node, at := top.node.children[token], top.at+"/"+escapeToken(token)
		stack, ok = read(node, at, stack)
	}
	return texts
}

// defaultChecker validates defaults against the input schema.
type defaultChecker struct {
	compiler *jsonschema.Compiler
	// unreadable is set when the validator cannot read the schema.
	unreadable bool
	// pattern is set when the schema last compiled holds a regular
	// expression.
	pattern bool
}

// errNoRegexp refuses every regular expression: JSON Schema patterns are
// ECMA-262 expressions, which Go's regexp does not match the same way.
var errNoRegexp = errors.New("regular expressions are not evaluated")

// refuseLoader loads no document, so a schema cannot make the gateway read
// a file or the network.
type refuseLoader struct{}

func (refuseLoader) Load(string) (any, error) {
	return nil, errors.New("only references within the schema are followed")
}

func newDefaultChecker(inputSchema []byte) *defaultChecker {
	k := &defaultChecker{compiler: jsonschema.NewCompiler()}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(inputSchema))
	if err != nil {
		k.unreadable = true
		return k
	}
	// MCP reads a schema without $schema as JSON Schema 2020-12.
	k.compiler.DefaultDraft(jsonschema.Draft2020)
	k.compiler.UseLoader(refuseLoader{})
	k.compiler.UseRegexpEngine(func(string) (jsonschema.Regexp, error) {
		k.pattern = true
		return nil, errNoRegexp
	})
	k.unreadable = k.compiler.AddResource(schemaLocation, doc) != nil
	return k
}

// check returns why the default value of the member whose schema is at
// cannot be filled in, or "" when it can.
func (k *defaultChecker) check(at string, value jsontext.Value) string {
	if k.unreadable {
		return "its default cannot be checked, because the schema cannot be read"
	}
	k.pattern = false
	schema, err := k.compiler.Compile(schemaLocation + "#" + fragment(at))
	switch {
	case k.pattern:
		return "its default is checked by a regular expression this gateway does not evaluate"
	case err != nil:
		return "its default cannot be checked against its schema"
	}
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(value))
	if err != nil || schema.Validate(instance) != nil {
		return "its default does not match its schema"
	}
	return ""
}

// fragment writes a JSON Pointer as a URI fragment.
func fragment(at string) string {
	tokens := strings.Split(at, "/")
	for i, token := range tokens {
		tokens[i] = url.PathEscape(token)
	}
	return strings.Join(tokens, "/")
}

// escapeToken writes a name as a JSON Pointer token (RFC 6901).
func escapeToken(name string) string {
	return strings.ReplaceAll(strings.ReplaceAll(name, "~", "~0"), "/", "~1")
}

// tokensPointer writes decoded tokens as a JSON Pointer.
func tokensPointer(tokens []string) string {
	var b strings.Builder
	for _, token := range tokens {
		b.WriteString("/" + escapeToken(token))
	}
	return b.String()
}

// isToken reports whether name is an HTTP field-name token (RFC 9110,
// section 5.1), as MCP requires of x-mcp-header.
func isToken(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		alnum := b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
		if !alnum && !strings.ContainsRune("!#$%&'*+-.^_`|~", rune(b)) {
			return false
		}
	}
	return true
}

// Fill returns the arguments with each default filled in where the call
// leaves out a member of an object the gateway checks, and the members
// filled, in the order the call's objects end. Arguments the call leaves out
// are read as an empty object. Arguments that are null, not an object, or
// not valid JSON are returned as they are, with nothing filled: the
// upstream reports them itself. A member the call sends, even as null, is
// kept, and nothing is filled inside a filled-in default, so a recursive
// schema cannot make filling endless. It returns ErrTooLarge when the
// filled arguments would exceed maxFilledBytes.
func (s *Shape) Fill(arguments json.RawMessage) (json.RawMessage, []Filled, error) {
	if s == nil || !s.filling {
		return arguments, nil, nil
	}
	in := arguments
	if len(bytes.TrimSpace(in)) == 0 {
		in = json.RawMessage("{}")
	}
	type frame struct {
		object *object
		// path names the object, bounded as schemaPath bounds it, so naming
		// each filled member takes the same work however deep it is.
		path string
		// seen holds the members the call sends, when the object has
		// defaults.
		seen map[string]bool
	}
	open := func(o *object, path string) *frame {
		f := &frame{object: o.target(), path: path}
		if len(f.object.defaults) > 0 {
			f.seen = map[string]bool{}
		}
		return f
	}
	dec := jsontext.NewDecoder(bytes.NewReader(in))
	var out bytes.Buffer
	enc := jsontext.NewEncoder(&out)
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '{' || enc.WriteToken(tok) != nil {
		return arguments, nil, nil
	}
	stack := []*frame{open(s.root, "")}
	var filled []Filled
	for len(stack) > 0 {
		if out.Len() > maxFilledBytes {
			return arguments, nil, ErrTooLarge
		}
		top := stack[len(stack)-1]
		tok, err := dec.ReadToken()
		if err != nil {
			return arguments, nil, nil
		}
		if tok.Kind() == '}' {
			for _, d := range top.object.defaults {
				if top.seen[d.name] {
					continue
				}
				if enc.WriteToken(jsontext.String(d.name)) != nil || enc.WriteValue(d.value) != nil {
					return arguments, nil, nil
				}
				// Checked after each default, since one object may hold many.
				if out.Len() > maxFilledBytes {
					return arguments, nil, ErrTooLarge
				}
				filled = append(filled, Filled{Path: schemaPath(top.path, d.name)})
			}
			if enc.WriteToken(tok) != nil {
				return arguments, nil, nil
			}
			stack = stack[:len(stack)-1]
			continue
		}
		name := tok.String()
		if enc.WriteToken(tok) != nil {
			return arguments, nil, nil
		}
		if top.seen != nil {
			top.seen[name] = true
		}
		if child := top.object.properties[name]; child != nil && dec.PeekKind() == '{' {
			tok, err := dec.ReadToken()
			if err != nil || enc.WriteToken(tok) != nil {
				return arguments, nil, nil
			}
			stack = append(stack, open(child, schemaPath(top.path, name)))
			continue
		}
		value, err := dec.ReadValue()
		if err != nil || enc.WriteValue(value) != nil {
			return arguments, nil, nil
		}
	}
	if len(filled) == 0 {
		return arguments, nil, nil
	}
	if out.Len() > maxFilledBytes {
		return arguments, nil, ErrTooLarge
	}
	return json.RawMessage(bytes.TrimRight(out.Bytes(), "\n")), filled, nil
}
