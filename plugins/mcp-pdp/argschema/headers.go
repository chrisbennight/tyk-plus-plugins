// Package argschema reads the arguments a tool's input schema annotates
// with x-mcp-header, so the gateway can check that the Mcp-Param headers of
// a call of MCP 2026-07-28 or later match its body, and write the headers
// forwarded with it.
//
// The gateway does not otherwise validate arguments against the schema:
// the upstream server does, as MCP requires of servers.
package argschema

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"
)

// Shape holds the arguments a tool's input schema annotates with
// x-mcp-header.
type Shape struct {
	// headers holds the annotated arguments, and headerNames the canonical
	// names of their Mcp-Param headers, in name order.
	headers     *headerNode
	headerNames []string
}

// Compile reads the x-mcp-header annotations of a tool's inputSchema. A
// schema that is not a JSON object annotates nothing.
func Compile(inputSchema []byte) *Shape {
	var root map[string]any
	if len(inputSchema) == 0 || jsonv2.Unmarshal(inputSchema, &root) != nil || root == nil {
		return &Shape{}
	}
	names := map[string]bool{}
	headers := headerTree(root, names)
	return &Shape{headers: headers, headerNames: slices.Sorted(maps.Keys(names))}
}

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

// HeaderLimits bounds the Mcp-Param headers the gateway forwards with a
// call. MCP sets no limit and asks each server to document its own, and an
// upstream refuses headers larger than its HTTP server accepts.
type HeaderLimits struct {
	// Line bounds one header line: its name, ": " and its value.
	Line int
	// Total bounds the lines of all of a call's Mcp-Param headers together.
	Total int
}

// DefaultHeaderLimits fits the smallest common limits: nginx and Apache
// httpd refuse a header line over about 8 KiB, and Node.js and uvicorn
// accept 16 KiB of headers in all, which leaves room for the others.
var DefaultHeaderLimits = HeaderLimits{Line: 8000, Total: 12 << 10}

// headerLimits holds the limits in force, nil for the defaults.
var headerLimits atomic.Pointer[HeaderLimits]

// SetHeaderLimits sets the limits on forwarded headers. A limit that is not
// positive keeps its default.
func SetHeaderLimits(l HeaderLimits) {
	if l.Line <= 0 {
		l.Line = DefaultHeaderLimits.Line
	}
	if l.Total <= 0 {
		l.Total = DefaultHeaderLimits.Total
	}
	headerLimits.Store(&l)
}

// CurrentHeaderLimits returns the limits in force.
func CurrentHeaderLimits() HeaderLimits {
	if l := headerLimits.Load(); l != nil {
		return *l
	}
	return DefaultHeaderLimits
}

// lineBytes is the length of a header's line, without its line ending.
func lineBytes(h Header) int {
	return len(h.Name) + len(": ") + len(h.Value)
}

// Exceeded returns a message, for the caller to correct the call, naming
// the first header whose line is longer than the limits allow, or the total
// when the lines together are, and "" when the headers fit.
func (l HeaderLimits) Exceeded(headers []Header) string {
	total := 0
	for _, h := range headers {
		n := lineBytes(h)
		if n > l.Line {
			return fmt.Sprintf("The call was not sent: the value carried in its %s header makes that header %d bytes long, and this gateway sends at most %d bytes per Mcp-Param header. Send a shorter value.",
				h.Name, n, l.Line)
		}
		total += n
	}
	if total > l.Total {
		return fmt.Sprintf("The call was not sent: the values carried in its Mcp-Param headers make them %d bytes long together, and this gateway sends at most %d bytes of them per call. Send shorter values.",
			total, l.Total)
	}
	return ""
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
		if n, ok := exactInteger(string(value)); ok {
			return paramValue{kind: '0', text: strconv.FormatInt(n, 10)}, true, true
		}
	}
	return paramValue{}, false, false
}

// exactInteger returns the integer a JSON number's text writes, when it is
// exactly an integer in the safe range. An integer may be written with a
// fraction or exponent, as 2.0 or 2e3; the text is read exactly, so
// 42.0000000000000001, which rounds to 42 as a float, is not one.
func exactInteger(text string) (int64, bool) {
	negative := strings.HasPrefix(text, "-")
	text = strings.TrimPrefix(text, "-")
	mantissa, exponent, hasExponent := strings.Cut(strings.ToLower(text), "e")
	whole, fraction, _ := strings.Cut(mantissa, ".")
	shift := 0
	if hasExponent {
		// An exponent past this many digits cannot leave a safe integer.
		const maxExponentDigits = 4
		digits := strings.TrimLeft(strings.TrimPrefix(strings.TrimPrefix(exponent, "+"), "-"), "0")
		if len(digits) > maxExponentDigits {
			return 0, false
		}
		n, err := strconv.Atoi(strings.TrimPrefix(exponent, "+"))
		if err != nil {
			return 0, false
		}
		shift = n
	}
	digits := whole + fraction
	// The value is digits times ten to the power of point.
	point := shift - len(fraction)
	if point < 0 {
		cut := len(digits) + point
		if cut < 0 {
			cut = 0
		}
		if strings.Trim(digits[cut:], "0") != "" {
			return 0, false
		}
		digits = digits[:cut]
		point = 0
	}
	digits = strings.TrimLeft(digits, "0")
	if digits == "" {
		return 0, true
	}
	// 2^53-1 has 16 digits.
	if len(digits)+point > 16 {
		return 0, false
	}
	n, err := strconv.ParseInt(digits+strings.Repeat("0", point), 10, 64)
	if err != nil || n > maxSafeInteger {
		return 0, false
	}
	if negative {
		n = -n
	}
	return n, true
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

// headerNode holds the arguments of one object annotated with
// x-mcp-header, and the objects inside it that hold more.
type headerNode struct {
	// headers maps each annotated member to its canonical header name.
	headers map[string]string
	// children holds the members whose objects hold annotated members.
	children map[string]*headerNode
}

// child returns the node of member name, or nil.
func (n *headerNode) child(name string) *headerNode {
	if n == nil {
		return nil
	}
	return n.children[name]
}

// headerTree returns the annotated arguments of a schema, reached through
// "properties" keys alone as MCP requires, whatever else the objects on
// the way declare, and adds their header names to names. It returns nil
// when there are none. An annotation that is not a header name is not one.
func headerTree(schema map[string]any, names map[string]bool) *headerNode {
	properties, _ := schema["properties"].(map[string]any)
	var node *headerNode
	for name, raw := range properties {
		sub, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		header, annotated := sub["x-mcp-header"].(string)
		annotated = annotated && isToken(header)
		child := headerTree(sub, names)
		if !annotated && child == nil {
			continue
		}
		if node == nil {
			node = &headerNode{headers: map[string]string{}, children: map[string]*headerNode{}}
		}
		if annotated {
			node.headers[name] = headerName(header)
			names[node.headers[name]] = true
		}
		if child != nil {
			node.children[name] = child
		}
	}
	return node
}

// paramHeaders returns the Mcp-Param headers a client writes for arguments
// of an object whose annotated members root holds, reading them once. It
// returns false when an annotated argument holds a value no header can
// carry. Arguments that are not an object carry no headers.
func paramHeaders(root *headerNode, arguments []byte) ([]Header, bool) {
	if root == nil {
		return nil, true
	}
	dec := jsontext.NewDecoder(bytes.NewReader(arguments))
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '{' {
		return nil, true
	}
	var headers []Header
	stack := []*headerNode{root}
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
		if child := top.child(name); child != nil && dec.PeekKind() == '{' {
			if _, err := dec.ReadToken(); err != nil {
				return nil, false
			}
			stack = append(stack, child)
			continue
		}
		if dec.SkipValue() != nil {
			return nil, false
		}
	}
	return headers, true
}

// ParamHeaders returns the Mcp-Param headers a client writes for a call's
// arguments, in the order the call holds them, and false when an annotated
// argument holds a value no header can carry, or two annotated arguments
// present share a header name, so no single header can carry both. Only
// arguments reached from the input schema through "properties" keys alone
// are annotated, as MCP requires.
func (s *Shape) ParamHeaders(arguments json.RawMessage) ([]Header, bool) {
	if s == nil || s.headers == nil {
		return nil, true
	}
	headers, ok := paramHeaders(s.headers, arguments)
	seen := make(map[string]bool, len(headers))
	for _, h := range headers {
		if seen[h.Name] {
			return nil, false
		}
		seen[h.Name] = true
	}
	return headers, ok
}

// CheckHeaders reports whether the Mcp-Param headers of a call, which values
// returns by canonical name, are those a client writes for its arguments:
// each annotated argument present and not null has exactly one header
// carrying its value, and every other header the schema declares is
// absent. Headers the schema does not declare are not checked.
func (s *Shape) CheckHeaders(arguments json.RawMessage, values func(string) []string) bool {
	if s == nil || s.headers == nil {
		return true
	}
	headers, ok := s.ParamHeaders(arguments)
	if !ok {
		return false
	}
	want := make(map[string]paramValue, len(headers))
	for _, h := range headers {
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
