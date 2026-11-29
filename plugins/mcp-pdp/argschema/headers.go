package argschema

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math"
	"net/textproto"
	"strconv"
	"strings"
	"unicode/utf8"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"
)

// Header is an Mcp-Param header carrying an argument annotated with
// x-mcp-header, as MCP 2026-07-28 defines it.
type Header struct {
	// Name is the header's canonical name, and Value its value as a client
	// writes it.
	Name, Value string
	param       paramValue
}

// paramValue is an annotated argument's value in the form headers compare.
type paramValue struct {
	// kind is '"' for a string, '0' for an integer and 't' for a boolean.
	kind byte
	// text is the string, the integer in decimal, or "true" or "false".
	text string
}

// maxSafeInteger is the largest integer MCP allows in an Mcp-Param header:
// 2^53-1, the largest JavaScript represents exactly.
const maxSafeInteger = 1<<53 - 1

// maxHeaderBytes bounds an Mcp-Param header the gateway reads, before it is
// decoded. MCP sets no limit and lets each party set its own.
const maxHeaderBytes = 8 << 10

// headerName returns the canonical name of the header carrying an argument
// annotated with x-mcp-header name.
func headerName(name string) string {
	return textproto.CanonicalMIMEHeaderKey("Mcp-Param-" + name)
}

// paramOf reads an annotated argument's value. It returns present false for
// null, which has no header, and ok false for a value no header can carry:
// MCP allows only strings, integers in the safe range and booleans.
func paramOf(value jsontext.Value) (param paramValue, present, ok bool) {
	switch value.Kind() {
	case 'n':
		return paramValue{}, false, true
	case 't', 'f':
		return paramValue{kind: 't', text: value.String()}, true, true
	case '"':
		var text string
		if jsonv2.Unmarshal(value, &text) != nil {
			return paramValue{}, false, false
		}
		return paramValue{kind: '"', text: text}, true, true
	case '0':
		if n, err := strconv.ParseInt(string(value), 10, 64); err == nil && n >= -maxSafeInteger && n <= maxSafeInteger {
			return paramValue{kind: '0', text: strconv.FormatInt(n, 10)}, true, true
		}
		// An integer may be written with a fraction or exponent, as 2.0 or
		// 2e3.
		f, err := strconv.ParseFloat(string(value), 64)
		if err == nil && f == math.Trunc(f) && math.Abs(f) <= maxSafeInteger {
			return paramValue{kind: '0', text: strconv.FormatInt(int64(f), 10)}, true, true
		}
	}
	return paramValue{}, false, false
}

// encode writes a value as a client writes it in an Mcp-Param header: text
// as it is when it is visible ASCII or spaces, without leading or trailing
// spaces, and does not look like an encoded value, and otherwise
// Base64-encoded between the markers MCP defines.
func (p paramValue) encode() string {
	text := p.text
	plain := !strings.HasPrefix(text, " ") && !strings.HasSuffix(text, " ") && !encoded(text)
	for i := 0; plain && i < len(text); i++ {
		plain = text[i] >= 0x20 && text[i] <= 0x7e
	}
	if plain {
		return text
	}
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(text)) + "?="
}

// encoded reports whether a header value is Base64-encoded between MCP's
// markers, which are case-sensitive.
func encoded(value string) bool {
	return len(value) >= len("=?base64??=") && strings.HasPrefix(value, "=?base64?") && strings.HasSuffix(value, "?=")
}

// matches reports whether a header a client sent carries value. The header
// is decoded first, strictly: Base64 must be padded and hold valid UTF-8,
// and a plain value may hold only visible ASCII and spaces. Integers compare
// by value, written in plain decimal; strings and booleans compare exactly.
func (p paramValue) matches(header string) bool {
	if len(header) > maxHeaderBytes {
		return false
	}
	text := header
	if encoded(header) {
		decoded, err := base64.StdEncoding.Strict().DecodeString(header[len("=?base64?") : len(header)-len("?=")])
		if err != nil || !utf8.Valid(decoded) {
			return false
		}
		text = string(decoded)
	} else {
		for i := 0; i < len(header); i++ {
			if header[i] < 0x20 || header[i] > 0x7e {
				return false
			}
		}
	}
	if p.kind != '0' {
		return text == p.text
	}
	if text == "" || strings.HasPrefix(text, "+") {
		return false
	}
	got, err := strconv.ParseInt(text, 10, 64)
	want, _ := strconv.ParseInt(p.text, 10, 64)
	return err == nil && got == want
}

// paramHeaders returns the Mcp-Param headers a client writes for arguments
// held in objects of root, reading them once. It returns false when an
// annotated argument holds a value no header can carry, and, with strict
// set, when the arguments hold members of an object the gateway does not
// read, whose annotations it cannot know. Arguments that are not an object
// carry no headers.
func paramHeaders(root *object, arguments []byte, strict bool) ([]Header, bool) {
	dec := jsontext.NewDecoder(bytes.NewReader(arguments))
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '{' {
		return nil, true
	}
	var headers []Header
	stack := []*object{root.target()}
	for len(stack) > 0 {
		top := stack[len(stack)-1]
		tok, err := dec.ReadToken()
		if err != nil {
			return nil, false
		}
		if tok.Kind() == '}' {
			stack = stack[:len(stack)-1]
			continue
		}
		name := tok.String()
		if header, annotated := top.headers[name]; annotated {
			value, err := dec.ReadValue()
			if err != nil {
				return nil, false
			}
			param, present, ok := paramOf(value)
			if !ok {
				return nil, false
			}
			if present {
				headers = append(headers, Header{Name: header, Value: param.encode(), param: param})
			}
			continue
		}
		if dec.PeekKind() == '{' {
			if child := top.properties[name]; child != nil {
				if _, err := dec.ReadToken(); err != nil {
					return nil, false
				}
				stack = append(stack, child.target())
				continue
			}
			if strict {
				value, err := dec.ReadValue()
				if err != nil || !bytes.Equal(bytes.Join(bytes.Fields(value), nil), []byte("{}")) {
					return nil, false
				}
				continue
			}
		}
		if dec.SkipValue() != nil {
			return nil, false
		}
	}
	return headers, true
}

// defaultCarriesHeaders reports whether a default for member name of o can
// be filled in with the headers it needs: every annotated value in it has a
// header form, and it holds no members of an object the gateway does not
// read, whose annotations it cannot know.
func defaultCarriesHeaders(o *object, name string, value jsontext.Value) bool {
	quoted, err := jsonv2.Marshal(name)
	if err != nil {
		return false
	}
	doc := make([]byte, 0, len(quoted)+len(value)+3)
	doc = append(append(append(append(doc, '{'), quoted...), ':'), value...)
	_, ok := paramHeaders(&object{properties: map[string]*object{name: o.properties[name]}, headers: o.headers}, append(doc, '}'), true)
	return ok
}

// ParamHeaders returns the Mcp-Param headers a client writes for a call's
// arguments, in the order the call holds them, and false when an annotated
// argument holds a value no header can carry. Only arguments reached from
// the input schema through "properties" keys alone are annotated, as MCP
// requires.
func (s *Shape) ParamHeaders(arguments json.RawMessage) ([]Header, bool) {
	if s == nil || s.root == nil || len(s.headerNames) == 0 {
		return nil, true
	}
	return paramHeaders(s.root, arguments, false)
}

// CheckHeaders reports whether the Mcp-Param headers of a call, which values
// returns by canonical name, are those a client writes for its arguments:
// each annotated argument present and not null has exactly one header
// carrying its value, and every other header the schema declares is
// absent. Headers the schema does not declare are not checked.
func (s *Shape) CheckHeaders(arguments json.RawMessage, values func(string) []string) bool {
	if s == nil || s.root == nil || len(s.headerNames) == 0 {
		return true
	}
	headers, ok := s.ParamHeaders(arguments)
	if !ok {
		return false
	}
	want := make(map[string]paramValue, len(headers))
	for _, h := range headers {
		if _, repeated := want[h.Name]; repeated {
			// Two arguments share a header name, so no header can carry
			// both.
			return false
		}
		want[h.Name] = h.param
	}
	for _, name := range s.headerNames {
		got := values(name)
		param, expected := want[name]
		switch {
		case !expected && len(got) != 0:
			return false
		case expected && (len(got) != 1 || !param.matches(got[0])):
			return false
		}
	}
	return true
}

// HeaderNames returns the canonical names of the Mcp-Param headers the
// schema declares, in name order.
func (s *Shape) HeaderNames() []string {
	if s == nil {
		return nil
	}
	return s.headerNames
}
