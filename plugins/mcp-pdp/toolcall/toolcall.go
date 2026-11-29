// Package toolcall reads an MCP request the one way the plug-in uses it: a
// tools/call with Parse, and any other request with ReadEnvelope.
//
// A permitted call to an upstream tool reaches the upstream as Encode writes
// it, and any other request as the client sent it. The upstream parses either
// with its own JSON parser, which may match member names regardless of letter
// case or drop control characters from them, and writing a request again
// keeps such members apart. So a request is refused when it holds a member
// such a parser could read in place of the one the plug-in read, and both
// read the same request.
package toolcall

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"
)

// ErrAmbiguous reports a member whose name differs from a name the gateway
// reads only by letter case, such as "Params" or "Arguments", or whose name
// holds a control character, such as "name\u0000". From Encode and
// CheckNames, it also reports two members of one object, at any level, whose
// names are equal under case folding.
var ErrAmbiguous = errors.New("a member name differs from a name the gateway reads only by letter case or holds a control character")

// Call is a tools/call request as the plug-in reads it.
type Call struct {
	ID        json.RawMessage
	Method    string
	Name      string
	Arguments json.RawMessage
	Meta      json.RawMessage
}

// The members Tyk or the plug-in read, at the top level and in params.
var (
	envelopeNames = []string{"jsonrpc", "id", "method", "params"}
	paramsNames   = []string{"name", "arguments", "_meta"}
)

// Parse reads a tools/call request with exact member names, rejecting
// duplicate names and invalid UTF-8. It returns ErrAmbiguous for an envelope
// or params that another parser could read differently, and then the call
// holds what was read, including the ID for the refusal. On any other error
// the call is empty: a reading that stopped part way cannot show that the
// body holds only one ID, so the refusal carries a null ID, as JSON-RPC 2.0
// section 5 requires when the ID could not be detected.
func Parse(body []byte) (Call, error) {
	var envelope struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params *struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
			Meta      json.RawMessage `json:"_meta"`
		} `json:"params"`
	}
	if err := jsonv2.Unmarshal(body, &envelope); err != nil {
		return Call{}, err
	}
	c := Call{ID: envelope.ID, Method: envelope.Method}
	if envelope.Params != nil {
		c.Name, c.Arguments, c.Meta = envelope.Params.Name, envelope.Params.Arguments, envelope.Params.Meta
	}
	var members map[string]json.RawMessage
	if err := jsonv2.Unmarshal(body, &members); err != nil {
		return Call{}, err
	}
	if Ambiguous(members, envelopeNames) {
		return c, ErrAmbiguous
	}
	if envelope.Params != nil {
		var params map[string]json.RawMessage
		if err := jsonv2.Unmarshal(members["params"], &params); err != nil {
			return Call{}, err
		}
		if Ambiguous(params, paramsNames) {
			return c, ErrAmbiguous
		}
	}
	return c, nil
}

// Encode writes a tools/call request from the strict reading, as the
// upstream receives it when the call is permitted, so that the upstream
// cannot read a different call: every member kept in order, each string and
// name in its shortest escaping, and number text unchanged. It returns
// ErrAmbiguous when CheckNames finds names an upstream could read
// differently, and another error when body is not valid JSON. Calls the
// plug-in answers itself reach no upstream and are not encoded.
func Encode(body []byte) ([]byte, error) {
	if err := CheckNames(body); err != nil {
		return nil, err
	}
	// Format leaves its input as it was when it fails.
	encoded := jsontext.Value(bytes.Clone(body))
	if err := encoded.Format(); err != nil {
		return nil, err
	}
	return encoded, nil
}

// CheckNames walks every object in a JSON value, at every level, and returns
// ErrAmbiguous when two members of one object have names that are equal
// under Unicode case folding, as strings.EqualFold compares them, or when a
// member name holds a control character. A re-encoding keeps such members
// apart, so an upstream that matches names regardless of case, or drops a
// trailing NUL, could still read one in place of the other.
func CheckNames(body []byte) error {
	type frame struct {
		object     bool
		expectName bool
		names      map[string]struct{}
	}
	var stack []*frame
	dec := jsontext.NewDecoder(bytes.NewReader(body))
	for {
		tok, err := dec.ReadToken()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		kind := tok.Kind()
		if kind == '}' || kind == ']' {
			stack = stack[:len(stack)-1]
			continue
		}
		if n := len(stack); n > 0 && stack[n-1].object {
			top := stack[n-1]
			if top.expectName {
				name := tok.String()
				if strings.ContainsFunc(name, isControl) {
					return ErrAmbiguous
				}
				key := FoldName(name)
				if _, seen := top.names[key]; seen {
					return ErrAmbiguous
				}
				top.names[key] = struct{}{}
				top.expectName = false
				continue
			}
			top.expectName = true
		}
		switch kind {
		case '{':
			stack = append(stack, &frame{object: true, expectName: true, names: map[string]struct{}{}})
		case '[':
			stack = append(stack, &frame{})
		}
	}
}

// FoldName maps a name to a key that is the same for, and only for, names
// strings.EqualFold reports equal: each character is replaced by the
// smallest character it folds to. Comparing keys keeps a check linear in the
// number of names.
func FoldName(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	for _, r := range name {
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		b.WriteRune(least)
	}
	return b.String()
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

// HoldsControl reports whether a member name holds a control character
// (below U+0020, or U+007F), which some parsers drop or replace, so that
// "name\u0000" can stand in for "name".
func HoldsControl(name string) bool { return strings.ContainsFunc(name, isControl) }

// ReservedPrefix starts the name of every tool the plug-in answers itself,
// on every proxy. An upstream tool with such a name is never listed or
// called, so no policy set may approve one.
const ReservedPrefix = "codemode."

// Envelope is the top level of a request other than a tools/call, as the
// plug-in reads it.
type Envelope struct {
	// ID is the request's JSON-RPC ID, or nil when it has none.
	ID json.RawMessage
	// Params is the params member as sent, or nil when it has none.
	Params json.RawMessage
}

// ReadEnvelope reads the top level of any MCP request body, whatever its
// method, once and with the settings Parse uses. Tyk routes a request on its
// own reading of the method, and the plug-in decides only what Tyk reads as a
// tools/call, so an upstream that read "method\u0000" as the method could run
// a call Cedar never decided. It returns ErrAmbiguous when a top-level member
// name holds a control character, and then the envelope holds what was read.
// It returns another error, with an empty envelope, when the body is not an
// object with unique member names and valid UTF-8, since a repeated name
// could otherwise carry a second reading past the check.
func ReadEnvelope(body []byte) (Envelope, error) {
	var members map[string]json.RawMessage
	if err := jsonv2.Unmarshal(body, &members); err != nil {
		return Envelope{}, err
	}
	if members == nil {
		return Envelope{}, errors.New("the request is not a JSON object")
	}
	e := Envelope{ID: members["id"], Params: members["params"]}
	if Ambiguous(members, nil) {
		return e, ErrAmbiguous
	}
	return e, nil
}

// Ambiguous reports whether a member name is not exactly a known name but
// equals one under Unicode case folding, which also matches "ſ" to "s" and
// the Kelvin sign to "k", or whether any member name holds a control
// character (below U+0020, or U+007F). Some parsers drop a trailing NUL from
// a name, so "name\u0000" can replace "name" there. A parser matching names
// regardless of case could read such a member in place of the known one.
func Ambiguous(members map[string]json.RawMessage, known []string) bool {
	for name := range members {
		if strings.ContainsFunc(name, isControl) {
			return true
		}
		for _, k := range known {
			if name != k && strings.EqualFold(name, k) {
				return true
			}
		}
	}
	return false
}

// WithArguments returns a tools/call request read by Parse with
// params.arguments replaced by arguments, or added at the end of params
// when the call has none. Every other member is kept as it was. Parse has
// already refused member names another parser could read differently, so
// the exact names are matched here.
func WithArguments(body, arguments []byte) ([]byte, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(body))
	var out bytes.Buffer
	enc := jsontext.NewEncoder(&out)
	// copyToken moves one token from the request to the result.
	copyToken := func() (jsontext.Token, error) {
		tok, err := dec.ReadToken()
		if err != nil {
			return tok, err
		}
		return tok, enc.WriteToken(tok)
	}
	copyValue := func() error {
		value, err := dec.ReadValue()
		if err != nil {
			return err
		}
		return enc.WriteValue(value)
	}
	if tok, err := copyToken(); err != nil || tok.Kind() != '{' {
		return nil, errors.New("the request is not a JSON object")
	}
	replaced := false
	for dec.PeekKind() != '}' {
		name, err := copyToken()
		if err != nil {
			return nil, err
		}
		if name.String() != "params" || dec.PeekKind() != '{' {
			if err := copyValue(); err != nil {
				return nil, err
			}
			continue
		}
		if _, err := copyToken(); err != nil {
			return nil, err
		}
		for dec.PeekKind() != '}' {
			member, err := copyToken()
			if err != nil {
				return nil, err
			}
			if member.String() == "arguments" {
				if err := dec.SkipValue(); err != nil {
					return nil, err
				}
				if err := enc.WriteValue(arguments); err != nil {
					return nil, err
				}
				replaced = true
				continue
			}
			if err := copyValue(); err != nil {
				return nil, err
			}
		}
		if !replaced {
			if err := enc.WriteToken(jsontext.String("arguments")); err != nil {
				return nil, err
			}
			if err := enc.WriteValue(arguments); err != nil {
				return nil, err
			}
			replaced = true
		}
		if _, err := copyToken(); err != nil {
			return nil, err
		}
	}
	if _, err := copyToken(); err != nil {
		return nil, err
	}
	if !replaced {
		return nil, errors.New("the request has no params object")
	}
	return bytes.TrimRight(out.Bytes(), "\n"), nil
}
