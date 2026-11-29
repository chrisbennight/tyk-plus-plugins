package argschema

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"strconv"
	"strings"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// candidate is a default found while compiling, checked once every object
// is compiled.
type candidate struct {
	object *object
	name   string
	// path names the member in a warning, and at is its schema's JSON
	// Pointer within the input schema.
	path, at string
	// plain is set when the member is reached from the input schema through
	// "properties" keys alone, where MCP allows x-mcp-header.
	plain  bool
	header any
}

// defaultValue is one default the gateway fills in.
type defaultValue struct {
	name string
	// value is the default as the schema writes it.
	value jsontext.Value
	// header and headerValue are the Mcp-Param header carrying the member,
	// or "" when it has none.
	header, headerValue string
}

// Filled is one member the gateway filled in.
type Filled struct {
	// Path names the member, as a Warning names an object.
	Path string
	// Header and Value are the HTTP header that carries the member on calls
	// of MCP 2026-07-28 and later, or "" when it has none.
	Header, Value string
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
	texts := defaultTexts(inputSchema)
	checker := newDefaultChecker(inputSchema)
	filling := false
	for _, d := range c.candidates {
		value, ok := texts[d.at+"/default"]
		if !ok {
			continue
		}
		if reason := checker.check(d.at, value); reason != "" {
			c.warn(d.path, "%s, so it is not filled in", reason)
			continue
		}
		if child := d.object.properties[d.name]; child != nil && (&Shape{root: child}).Undeclared(json.RawMessage(value)) != "" {
			c.warn(d.path, "its default holds members the schema does not declare, so it is not filled in")
			continue
		}
		fill := defaultValue{name: d.name, value: value}
		if d.plain {
			fill.header, fill.headerValue = paramHeader(d.header, value)
		}
		// Candidates are found in each object's name order.
		d.object.defaults = append(d.object.defaults, fill)
		filling = true
	}
	return filling
}

// defaultTexts returns the text of every "default" member in the schema, by
// the JSON Pointer of the member, so a filled-in default keeps its number
// text exactly.
func defaultTexts(schema []byte) map[string]jsontext.Value {
	texts := map[string]jsontext.Value{}
	dec := jsontext.NewDecoder(bytes.NewReader(schema))
	for {
		kind, length := dec.StackIndex(dec.StackDepth())
		if kind == '{' && length%2 == 0 && dec.PeekKind() == '"' {
			tok, err := dec.ReadToken()
			if err != nil {
				return texts
			}
			if tok.String() == "default" {
				at := string(dec.StackPointer())
				value, err := dec.ReadValue()
				if err != nil {
					return texts
				}
				texts[at] = bytes.Clone(value)
			}
			continue
		}
		if _, err := dec.ReadToken(); err != nil {
			return texts
		}
	}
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

// maxSafeInteger is the largest integer MCP allows in an Mcp-Param header:
// 2^53-1, the largest JavaScript represents exactly.
const maxSafeInteger = 1<<53 - 1

// paramHeader returns the Mcp-Param header carrying a member's value, as
// MCP 2026-07-28 writes it, or "" when the member's x-mcp-header annotation
// is not a valid header name or its value has no header form: only strings,
// integers in the safe range and booleans do.
func paramHeader(annotation any, value jsontext.Value) (string, string) {
	name, ok := annotation.(string)
	if !ok || !isToken(name) {
		return "", ""
	}
	header := "Mcp-Param-" + name
	switch value.Kind() {
	case 't':
		return header, "true"
	case 'f':
		return header, "false"
	case '"':
		var text string
		if jsonv2.Unmarshal(value, &text) != nil {
			return "", ""
		}
		return header, headerText(text)
	case '0':
		if n, err := strconv.ParseInt(string(value), 10, 64); err == nil && n >= -maxSafeInteger && n <= maxSafeInteger {
			return header, strconv.FormatInt(n, 10)
		}
		// An integer may be written with a fraction or exponent, as 2.0 or
		// 2e3.
		f, err := strconv.ParseFloat(string(value), 64)
		if err == nil && f == math.Trunc(f) && math.Abs(f) <= maxSafeInteger {
			return header, strconv.FormatInt(int64(f), 10)
		}
	}
	return "", ""
}

// headerText writes a string as an Mcp-Param value: as it is when it is
// visible ASCII or spaces, without leading or trailing whitespace, and does
// not look like an encoded value, and otherwise Base64-encoded between the
// markers MCP defines.
func headerText(text string) string {
	plain := !strings.HasPrefix(text, " ") && !strings.HasSuffix(text, " ") &&
		!(strings.HasPrefix(text, "=?base64?") && strings.HasSuffix(text, "?="))
	for i := 0; plain && i < len(text); i++ {
		plain = text[i] >= 0x20 && text[i] <= 0x7e
	}
	if plain {
		return text
	}
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(text)) + "?="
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
		parent *frame
		name   string
		// seen holds the members the call sends, when the object has
		// defaults.
		seen map[string]bool
	}
	open := func(o *object, parent *frame, name string) *frame {
		f := &frame{object: o.target(), parent: parent, name: name}
		if len(f.object.defaults) > 0 {
			f.seen = map[string]bool{}
		}
		return f
	}
	path := func(f *frame, name string) string {
		var names []string
		for ; f.parent != nil; f = f.parent {
			names = append(names, f.name)
		}
		p := ""
		for i := len(names) - 1; i >= 0; i-- {
			p = schemaPath(p, names[i])
		}
		return schemaPath(p, name)
	}
	dec := jsontext.NewDecoder(bytes.NewReader(in))
	var out bytes.Buffer
	enc := jsontext.NewEncoder(&out)
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '{' || enc.WriteToken(tok) != nil {
		return arguments, nil, nil
	}
	stack := []*frame{open(s.root, nil, "")}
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
				filled = append(filled, Filled{Path: path(top, d.name), Header: d.header, Value: d.headerValue})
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
			stack = append(stack, open(child, top, name))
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
