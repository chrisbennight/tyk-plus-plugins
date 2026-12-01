package argschema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"
)

// types is a set of JSON types a member's schema allows, as bits. The zero
// set means the gateway does not know them, and checks nothing.
type types uint8

const (
	typeNull types = 1 << iota
	typeBoolean
	typeObject
	typeArray
	// typeNumber allows every number, and typeInteger only those with a
	// zero fractional part, which JSON Schema 2020-12 counts as integers
	// however they are written, such as 1.0 or 1e2.
	typeNumber
	typeInteger
	typeString
	allTypes = typeNull | typeBoolean | typeObject | typeArray | typeNumber | typeInteger | typeString
	// typeExternal alone marks a member whose types depend on a schema in
	// another document, which the gateway does not fetch. MCP says a schema
	// with a "$ref" it cannot resolve should be rejected rather than treated
	// as allowing anything, so every value sent for it is refused.
	typeExternal types = 1 << 7
)

// typeNames maps the names JSON Schema gives types to their bits.
var typeNames = map[string]types{
	"null": typeNull, "boolean": typeBoolean, "object": typeObject, "array": typeArray,
	"number": typeNumber | typeInteger, "integer": typeInteger, "string": typeString,
}

// readsString reports whether a string sent for a member with these types
// is read as the JSON text of a value: the gateway knows the types and they
// do not include a string, so a string can never be a valid value there and
// reading it guesses nothing.
func (t types) readsString() bool {
	return t != 0 && t != typeExternal && t&typeString == 0
}

// schemaTypes returns the types a schema allows, or 0 when the gateway
// cannot tell. What it returns always includes every type the schema
// allows, so the gateway never refuses a value the schema accepts: it reads
// "type", "const" and "enum", follows "$ref" within the schema, narrows by
// each branch of "allOf", and widens to every branch of "anyOf" or "oneOf"
// when the types of all of them are known. Other keywords can only narrow
// what a schema allows, so leaving them out keeps the result a superset.
func (c *compiler) schemaTypes(raw any, depth int) types {
	schema, ok := raw.(map[string]any)
	if !ok || depth > maxDepth {
		return 0
	}
	if _, ok := schema["$id"]; ok {
		// References inside another schema resource resolve against it.
		return 0
	}
	allowed, known := allTypes, false
	narrow := func(t types) {
		if t != 0 {
			allowed &= t
			known = true
		}
	}
	if t := typeKeyword(schema["type"]); t != 0 {
		// OpenAPI 3.0 writes a nullable type as "nullable": true beside
		// "type". JSON Schema does not, but allowing null as well keeps the
		// result a superset either way.
		if nullable, _ := schema["nullable"].(bool); nullable {
			t |= typeNull
		}
		narrow(t)
	}
	if value, ok := schema["const"]; ok {
		narrow(valueType(value))
	}
	if values, ok := schema["enum"].([]any); ok && len(values) > 0 {
		var t types
		for _, v := range values {
			t |= valueType(v)
		}
		narrow(t)
	}
	if ref, ok := schema["$ref"].(string); ok {
		t := c.referenceTypes(ref)
		if c.refAlone {
			// In an older dialect the other keywords do not apply, so the
			// target alone decides.
			return t
		}
		narrow(t)
	}
	if branches, ok := schema["allOf"].([]any); ok {
		for _, branch := range branches {
			narrow(c.schemaTypes(branch, depth+1))
		}
	}
	for _, keyword := range []string{"anyOf", "oneOf"} {
		branches, ok := schema[keyword].([]any)
		if !ok || len(branches) == 0 {
			continue
		}
		var union types
		unknown := false
		for _, branch := range branches {
			t := c.schemaTypes(branch, depth+1)
			unknown = unknown || t == 0
			union |= t
		}
		if !unknown {
			narrow(union)
		}
	}
	if !known || allowed == 0 {
		// A schema whose keywords allow no type at all is left to the
		// upstream to refuse.
		return 0
	}
	return allowed
}

// refAlone reports whether a schema's "$schema" names a dialect in which
// keywords beside "$ref" are ignored: drafts 3 to 7. MCP reads a schema
// without "$schema" as JSON Schema 2020-12, where they apply too. A dialect
// the gateway does not know is read as an older one, since the types a
// reference's target allows include those it allows with more keywords, so
// no value either dialect accepts is refused.
func refAlone(root map[string]any) bool {
	dialect, ok := root["$schema"].(string)
	if !ok {
		return false
	}
	switch strings.TrimSuffix(dialect, "#") {
	case "https://json-schema.org/draft/2020-12/schema", "https://json-schema.org/draft/2019-09/schema":
		return false
	}
	return true
}

// referenceTypes returns the types a reference's target allows. Each target
// is read once, with its own depth count, so the result does not depend on
// where the target was first reached; a reference reached again while its
// target is being read loops, and allows types the gateway does not know.
func (c *compiler) referenceTypes(ref string) types {
	tokens, ok := pointer(ref)
	if !ok {
		return 0
	}
	key := fmt.Sprintf("%q", tokens)
	if t, seen := c.refTypes[key]; seen {
		return t
	}
	c.refTypes[key] = 0
	target, ok := c.resolve(tokens)
	if !ok {
		return 0
	}
	t := c.schemaTypes(target, 0)
	c.refTypes[key] = t
	return t
}

// externalScan is what one schema says about other documents, without
// following references: whether it holds a "$ref" to another document
// itself, and the reference targets within the input schema it names.
type externalScan struct {
	direct bool
	refs   []string
}

// externalMember is a member whose schema is searched for references to
// other documents once every schema it may reach has been read.
type externalMember struct {
	object     *object
	name, path string
	scan       externalScan
}

// skipExternal lists keywords whose values are data or annotations, not
// schemas a value must satisfy, so a reference in them constrains nothing.
var skipExternal = map[string]bool{"const": true, "enum": true, "default": true, "examples": true, "contentSchema": true}

// scanExternal records into out what a schema says about other documents,
// as externalScan describes, reading each reference target it names once.
// In an older dialect the keywords beside "$ref" do not apply and are not
// read.
func (c *compiler) scanExternal(raw any, base *url.URL, out *externalScan) {
	switch v := raw.(type) {
	case []any:
		for _, item := range v {
			c.scanExternal(item, base, out)
		}
	case map[string]any:
		if id, ok := v["$id"].(string); ok {
			// A nested schema resource resolves references against its own
			// identifier.
			base = resolveID(base, id)
		}
		if ref, ok := v["$ref"].(string); ok {
			if c.external(ref, base) {
				out.direct = true
			} else if tokens, ok := pointer(ref); ok && base == c.base {
				key := fmt.Sprintf("%q", tokens)
				out.refs = append(out.refs, key)
				if _, seen := c.targets[key]; !seen {
					// Recorded before reading, so a loop ends here.
					scan := &externalScan{}
					c.targets[key] = scan
					if target, ok := c.resolve(tokens); ok {
						c.scanExternal(target, c.base, scan)
					}
				}
			}
			if c.refAlone {
				return
			}
		}
		for keyword, sub := range v {
			if !skipExternal[keyword] {
				c.scanExternal(sub, base, out)
			}
		}
	}
}

// markExternal gives typeExternal to every member whose schema reaches a
// reference to another document, directly or through reference targets
// within the input schema, and tells the reviewer. Which targets reach one
// is settled for all of them together first, so a loop of references
// cannot hide one.
func (c *compiler) markExternal() {
	// Each target that holds such a reference itself is marked, and the mark
	// spreads back along the references to it, each target once, so the
	// work is in proportion to the number of references.
	namedBy := map[string][]string{}
	reaches := map[string]bool{}
	var queue []string
	for key, scan := range c.targets {
		for _, ref := range scan.refs {
			namedBy[ref] = append(namedBy[ref], key)
		}
		if scan.direct {
			reaches[key] = true
			queue = append(queue, key)
		}
	}
	for len(queue) > 0 {
		key := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		for _, from := range namedBy[key] {
			if !reaches[from] {
				reaches[from] = true
				queue = append(queue, from)
			}
		}
	}
	for _, m := range c.members {
		found := m.scan.direct
		for _, ref := range m.scan.refs {
			found = found || reaches[ref]
		}
		if !found {
			continue
		}
		if m.object.types == nil {
			m.object.types = map[string]types{}
		}
		m.object.types[m.name] = typeExternal
		c.typed = true
		if len(c.warnings) >= maxWarnings {
			c.droppedRefusing++
		}
		c.warn(Open, m.path, "the member depends on a schema in another document, which this gateway does not fetch, so a call that sends it is refused")
	}
}

// external reports whether a reference names a schema in another document:
// resolved against the base URI of the schema holding it, as RFC 3986
// resolves a relative reference, it names a document that is not the input
// schema or a schema resource inside it, identified by its "$id". Without
// a base, any reference with a part before "#" is external. A reference
// within the schema that the gateway does not follow, such as to an anchor
// or a nested resource, is not external, and leaves the types unknown.
func (c *compiler) external(ref string, base *url.URL) bool {
	document, _, _ := strings.Cut(ref, "#")
	if document == "" {
		return false
	}
	if base == nil {
		return true
	}
	target, err := url.Parse(ref)
	if err != nil {
		return true
	}
	return !c.documents[withoutFragment(base.ResolveReference(target))]
}

// collectDocuments records the URI of every schema resource in the input
// schema, from each "$id" resolved against the one enclosing it.
func (c *compiler) collectDocuments(raw any, base *url.URL) {
	switch v := raw.(type) {
	case []any:
		for _, item := range v {
			c.collectDocuments(item, base)
		}
	case map[string]any:
		if id, ok := v["$id"].(string); ok {
			if base = resolveID(base, id); base != nil {
				c.documents[withoutFragment(base)] = true
			}
		}
		for keyword, sub := range v {
			if !skipExternal[keyword] {
				c.collectDocuments(sub, base)
			}
		}
	}
}

// withoutFragment returns a URI as text without its fragment.
func withoutFragment(u *url.URL) string {
	plain := *u
	plain.Fragment, plain.RawFragment = "", ""
	return plain.String()
}

// resolveID returns the base URI a schema's "$id" sets, resolved against
// the enclosing base, or nil when it cannot be read as a URI.
func resolveID(base *url.URL, id string) *url.URL {
	parsed, err := url.Parse(id)
	if err != nil {
		return nil
	}
	if base != nil {
		parsed = base.ResolveReference(parsed)
	}
	if !parsed.IsAbs() {
		return nil
	}
	return parsed
}

// typeKeyword reads "type", a name or a list of names, and returns 0 when
// it holds a name JSON Schema does not define.
func typeKeyword(raw any) types {
	var list []any
	switch v := raw.(type) {
	case string:
		list = []any{v}
	case []any:
		list = v
	default:
		return 0
	}
	var t types
	for _, item := range list {
		name, _ := item.(string)
		bit, ok := typeNames[name]
		if !ok {
			return 0
		}
		t |= bit
	}
	return t
}

// valueType returns the type of a value the schema holds, as "const" or
// "enum" lists it.
func valueType(v any) types {
	switch v.(type) {
	case nil:
		return typeNull
	case bool:
		return typeBoolean
	case string:
		return typeString
	case float64:
		// The schema's numbers were decoded as float64, which can round a
		// value with a fraction, such as 1.0000000000000001, to an integer,
		// so every number allows both.
		return typeNumber | typeInteger
	case map[string]any:
		return typeObject
	case []any:
		return typeArray
	}
	return 0
}

// Read is one member the gateway read from a JSON string as a value of a
// type its schema allows.
type Read struct {
	// Path names the member, as a Warning names an object.
	Path string
	// More is set only on an entry that ends a list past maxReadPaths: it
	// counts the members read that the list leaves out, so a call reading
	// many members keeps only a few paths in memory.
	More int
}

// maxReadPaths bounds the members a list of reads names.
const maxReadPaths = 20

// reads collects the members read, naming at most maxReadPaths of them.
type reads struct {
	list []Read
	more int
}

// ReadStrings returns the arguments with each string sent for a member whose
// schema does not allow a string replaced by the value its text holds, and
// the members read. Some clients send arguments of other types as JSON text,
// such as an object as "{...}" or a number as "12", and some upstreams parse
// such text themselves, so the gateway reads it first, with the same strict
// reading as the call: a string holding a repeated member name, invalid
// UTF-8, or anything but one JSON value of a type the schema allows is left
// as it was, for Mistyped to refuse. A value read is the client's own
// spelling of it: "1e2" stays 1e2, and "true" becomes true, never "yes". A value read is read again in turn, at the levels its
// schema declares, so the result is what the client would have sent as
// JSON. The members of objects the gateway leaves open are not read.
//
// Each string's text is read once, and text inside it, escaped again, is
// shorter than the text holding it, so the time and memory taken are
// bounded by the size of the call.
func (s *Shape) ReadStrings(arguments json.RawMessage) (json.RawMessage, []Read, error) {
	if s == nil || !s.reading || s.root == nil || !s.root.target().holdsText(arguments) {
		return arguments, nil, nil
	}
	var out bytes.Buffer
	enc := jsontext.NewEncoder(&out)
	var read reads
	ok, err := readObject(s.root, arguments, "", enc, &out, &read)
	if err != nil {
		return arguments, nil, err
	}
	if !ok || len(read.list) == 0 {
		return arguments, nil, nil
	}
	if read.more > 0 {
		read.list = append(read.list, Read{More: read.more})
	}
	return json.RawMessage(bytes.TrimRight(out.Bytes(), "\n")), read.list, nil
}

// holdsText reports whether the object in sends a string for some member
// that reads strings, at the levels readObject reads, so a call with none,
// as most are, is read without being written again.
func (o *object) holdsText(in []byte) bool {
	dec := jsontext.NewDecoder(bytes.NewReader(in))
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '{' {
		return false
	}
	stack := []*object{o.target()}
	for len(stack) > 0 {
		top := stack[len(stack)-1]
		tok, err := dec.ReadToken()
		if err != nil {
			return false
		}
		if tok.Kind() == '}' {
			stack = stack[:len(stack)-1]
			continue
		}
		name := tok.String()
		kind := dec.PeekKind()
		if kind == '"' && top.types[name].readsString() {
			return true
		}
		if child := top.properties[name]; child != nil && kind == '{' {
			if _, err := dec.ReadToken(); err != nil {
				return false
			}
			stack = append(stack, child.target())
			continue
		}
		if dec.SkipValue() != nil {
			return false
		}
	}
	return false
}

// readObject writes the object in, as ReadStrings reads it, to enc, and
// reports false when in is not one valid JSON object, which is left as it
// is. out is enc's buffer, whose size is bounded by maxFilledBytes.
func readObject(root *object, in []byte, path string, enc *jsontext.Encoder, out *bytes.Buffer, read *reads) (bool, error) {
	type frame struct {
		object *object
		path   string
	}
	dec := jsontext.NewDecoder(bytes.NewReader(in))
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '{' || enc.WriteToken(tok) != nil {
		return false, nil
	}
	stack := []frame{{object: root.target(), path: path}}
	for len(stack) > 0 {
		if out.Len() > maxFilledBytes {
			return false, ErrTooLarge
		}
		top := stack[len(stack)-1]
		tok, err := dec.ReadToken()
		if err != nil {
			return false, nil
		}
		if tok.Kind() == '}' {
			if enc.WriteToken(tok) != nil {
				return false, nil
			}
			stack = stack[:len(stack)-1]
			continue
		}
		name := tok.String()
		if enc.WriteToken(tok) != nil {
			return false, nil
		}
		child := top.object.properties[name]
		if child != nil && dec.PeekKind() == '{' {
			tok, err := dec.ReadToken()
			if err != nil || enc.WriteToken(tok) != nil {
				return false, nil
			}
			stack = append(stack, frame{object: child.target(), path: schemaPath(top.path, name)})
			continue
		}
		value, err := dec.ReadValue()
		if err != nil {
			return false, nil
		}
		if t := top.object.types[name]; t.readsString() && value.Kind() == '"' {
			if text, ok := jsonText(value, t); ok {
				// Past the list's limit, members are only counted, and no
				// path is built for them or the members read inside them.
				memberPath := ""
				if len(read.list) < maxReadPaths {
					memberPath = schemaPath(top.path, name)
					read.list = append(read.list, Read{Path: memberPath})
				} else {
					read.more++
				}
				if child != nil && text.Kind() == '{' {
					ok, err := readObject(child, text, memberPath, enc, out, read)
					if err != nil || !ok {
						return false, err
					}
					continue
				}
				value = text
			}
		}
		if enc.WriteValue(value) != nil {
			return false, nil
		}
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return false, nil
	}
	return true, nil
}

// jsonText reads the text of a JSON string as one JSON value, strictly, and
// reports whether its type is one t allows. A string inside the string is
// never read, since t does not allow strings.
func jsonText(value jsontext.Value, t types) (jsontext.Value, bool) {
	var text string
	if jsonv2.Unmarshal(value, &text) != nil {
		return nil, false
	}
	dec := jsontext.NewDecoder(strings.NewReader(text))
	inner, err := dec.ReadValue()
	if err != nil {
		return nil, false
	}
	// The value read is valid only until the decoder reads again.
	inner = inner.Clone()
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	if !allows(t, inner.Kind(), inner) {
		return nil, false
	}
	return inner, true
}

// Mistyped returns a message naming the members of arguments whose JSON type
// their schema does not allow, at the levels the gateway checks undeclared
// members, or "" when there are none, including when arguments are not a
// JSON object, which the upstream checks itself. Members whose schema allows
// types the gateway cannot tell, such as those without "type", are not
// checked. Arrays are checked to be arrays; their items are not checked.
//
// It reads the arguments once and stops at the maxFindings-th member, so its
// time and memory are bounded by the size of the call and its message by
// the limits Undeclared keeps.
func (s *Shape) Mistyped(arguments json.RawMessage) string {
	if s == nil || !s.typed || s.root == nil {
		return ""
	}
	type frame struct {
		object *object
		parent *frame
		name   string
	}
	path := func(f *frame, name string) string {
		parts := []string{quote(name)}
		for ; f.parent != nil; f = f.parent {
			if len(parts) == maxPathNames {
				parts = append(parts, "…")
				break
			}
			parts = append(parts, quote(f.name))
		}
		var b strings.Builder
		for i := len(parts) - 1; i >= 0; i-- {
			b.WriteString(parts[i])
			if i > 0 {
				b.WriteString(".")
			}
		}
		return b.String()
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
			continue
		}
		name := tok.String()
		if t := top.object.types[name]; t != 0 {
			kind := dec.PeekKind()
			var number jsontext.Value
			if kind == '0' {
				if number, err = dec.ReadValue(); err != nil {
					return ""
				}
			}
			if sent := sentType(kind, number); sent != "" && !allows(t, kind, number) {
				findings = append(findings, describeType(path(top, name), t, sent))
				if len(findings) == maxFindings {
					findings = append(findings, "Further arguments were not checked.")
					break
				}
			}
			if kind == '0' {
				continue
			}
		}
		if child := top.object.properties[name]; child != nil && dec.PeekKind() == '{' {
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

// allows reports whether a value of the given kind, and number text when it
// is a number, has a type t allows.
func allows(t types, kind jsontext.Kind, number jsontext.Value) bool {
	if t == typeExternal {
		return false
	}
	switch kind {
	case 'n':
		return t&typeNull != 0
	case 't', 'f':
		return t&typeBoolean != 0
	case '"':
		return t&typeString != 0
	case '{':
		return t&typeObject != 0
	case '[':
		return t&typeArray != 0
	case '0':
		return t&typeNumber != 0 || (t&typeInteger != 0 && integral(number))
	}
	return true
}

// sentType names the type of the value sent, for a refusal.
func sentType(kind jsontext.Kind, number jsontext.Value) string {
	switch kind {
	case 'n':
		return "null"
	case 't', 'f':
		return "a boolean"
	case '"':
		return "a string"
	case '{':
		return "an object"
	case '[':
		return "an array"
	case '0':
		if integral(number) {
			return "an integer"
		}
		return "a number with a fractional part"
	}
	return ""
}

// describeType writes one member's finding.
func describeType(path string, t types, sent string) string {
	if t == typeExternal {
		return fmt.Sprintf("Argument %s depends on a schema in another document, which the gateway does not fetch, so no value can be sent for it.", path)
	}
	var allowed []string
	for _, n := range []struct {
		bit  types
		name string
	}{{typeObject, "an object"}, {typeArray, "an array"}, {typeString, "a string"}, {typeNumber, "a number"}, {typeInteger, "an integer"}, {typeBoolean, "a boolean"}, {typeNull, "null"}} {
		// "a number" covers integers too.
		if t&n.bit != 0 && (n.bit != typeInteger || t&typeNumber == 0) {
			allowed = append(allowed, n.name)
		}
	}
	text := fmt.Sprintf("Argument %s must be %s, but the call sent %s.", path, orList(allowed), sent)
	if t.readsString() && sent == "a string" {
		text += " A string is accepted here only when it holds the JSON text of one such value, with no repeated member names."
	}
	return text
}

// orList joins names with commas and a final "or".
func orList(names []string) string {
	switch len(names) {
	case 0:
		return "nothing"
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

// integral reports whether number text has a zero fractional part, reading
// the text itself, so that no exponent, however large, makes the check
// slow. The text is a valid JSON number, as the decoder read it.
func integral(number jsontext.Value) bool {
	text := string(number)
	text = strings.TrimPrefix(text, "-")
	mantissa, exponent, _ := strings.Cut(strings.ToLower(text), "e")
	whole, fraction, _ := strings.Cut(mantissa, ".")
	fraction = strings.TrimRight(fraction, "0")
	if fraction == "" {
		// A negative exponent can still leave a fraction, as in 15e-1.
		if exponent == "" || !strings.HasPrefix(exponent, "-") {
			return true
		}
		digits := strings.TrimLeft(whole, "0")
		if digits == "" {
			return true
		}
		zeros := len(digits) - len(strings.TrimRight(digits, "0"))
		shift, err := strconv.Atoi(exponent[1:])
		return err == nil && shift <= zeros
	}
	// Digits after the point, the last of them not zero, are covered only by
	// a positive exponent at least as long as they are.
	if exponent == "" || strings.HasPrefix(exponent, "-") {
		return false
	}
	shift, err := strconv.Atoi(strings.TrimPrefix(exponent, "+"))
	if err != nil {
		// More digits than an int holds: far longer than any fraction a
		// call could carry.
		return true
	}
	return shift >= len(fraction)
}
