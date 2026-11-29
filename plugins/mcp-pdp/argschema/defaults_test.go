package argschema

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func fill(t *testing.T, schema, args string) (string, []Filled, []Warning) {
	t.Helper()
	shape, warnings := Compile([]byte(schema), false)
	var raw json.RawMessage
	if args != "" {
		raw = json.RawMessage(args)
	}
	out, filled, err := shape.Fill(raw)
	if err != nil {
		t.Fatalf("%s %s: %v", schema, args, err)
	}
	return string(out), filled, warnings
}

// A default is filled in where the call leaves out an optional member of an
// object the gateway checks, and nowhere else.
func TestFillDefaults(t *testing.T) {
	const schema = `{"type": "object", "required": ["q"], "properties": {
	  "q": {"type": "string", "default": "x"},
	  "limit": {"type": "integer", "default": 10},
	  "big": {"type": "integer", "default": 12345678901234567890},
	  "filter": {"type": "object", "properties": {"team": {"type": "string", "default": "all"}}},
	  "tags": {"type": "array", "items": {"type": "object", "properties": {"n": {"default": 1}}}}}}`
	for _, c := range []struct{ args, want string }{
		// The required member is not filled; number text is kept exactly.
		{`{"q": "a"}`, `{"q":"a","big":12345678901234567890,"limit":10}`},
		// A member the call sends, even as null, is kept.
		{`{"q": "a", "limit": null, "big": 1}`, `{"q": "a", "limit": null, "big": 1}`},
		// Nested objects are filled too, but not objects inside arrays.
		{`{"q": "a", "limit": 1, "big": 1, "filter": {}, "tags": [{}]}`, `{"q":"a","limit":1,"big":1,"filter":{"team":"all"},"tags":[{}]}`},
		// Arguments the call leaves out are read as an empty object.
		{``, `{"big":12345678901234567890,"limit":10}`},
		// Null and other values are the upstream's to report.
		{`null`, `null`},
		{`[1]`, `[1]`},
	} {
		got, _, warnings := fill(t, schema, c.args)
		if got != c.want {
			t.Errorf("%s: got %s, want %s", c.args, got, c.want)
		}
		if len(warnings) != 0 {
			t.Errorf("warnings %v", warnings)
		}
	}
	// Filling again adds nothing, so a decision and the call forwarded agree.
	once, _, _ := fill(t, schema, `{"q": "a"}`)
	if twice, filled, _ := fill(t, schema, once); twice != once || len(filled) != 0 {
		t.Errorf("second fill changed %s to %s", once, twice)
	}
}

// A default that does not match its member's whole schema is not filled,
// and the reviewer is told why.
func TestInvalidDefaultsAreNotFilled(t *testing.T) {
	for _, c := range []struct{ property, warning string }{
		{`{"type": "integer", "default": "ten"}`, "does not match its schema"},
		{`{"enum": ["a", "b"], "default": "c"}`, "does not match its schema"},
		{`{"type": "integer", "maximum": 5, "default": 10}`, "does not match its schema"},
		{`{"type": "string", "pattern": "^a", "default": "abc"}`, "regular expression"},
		{`{"type": "object", "properties": {"a": {}}, "default": {"b": 1}}`, "does not declare"},
		{`{"type": "object", "properties": {"a": {"type": "string"}}, "default": {"a": 1}}`, "does not match its schema"},
		{`{"$ref": "other.json#/T", "default": 1}`, "cannot be checked"},
	} {
		schema := `{"type": "object", "properties": {"p": ` + c.property + `}}`
		got, _, warnings := fill(t, schema, `{}`)
		if got != `{}` {
			t.Errorf("%s: filled %s", c.property, got)
		}
		found := false
		for _, w := range warnings {
			found = found || (w.Path == "p" && strings.Contains(w.Reason, c.warning))
		}
		if !found {
			t.Errorf("%s: warnings %v, want one on p containing %q", c.property, warnings, c.warning)
		}
	}
}

// A default beside a reference is checked against the reference's target,
// in either dialect MCP accepts, and names needing escapes in a pointer are
// filled too.
func TestDefaultsCheckedThroughReferences(t *testing.T) {
	for _, schema := range []string{
		`{"type": "object", "properties": {"mode": {"$ref": "#/$defs/Mode", "default": "fast"}, "a/b ~c": {"type": "integer", "default": 1}}, "$defs": {"Mode": {"enum": ["fast", "slow"]}}}`,
		`{"$schema": "http://json-schema.org/draft-07/schema#", "type": "object", "properties": {"mode": {"$ref": "#/definitions/Mode", "default": "fast"}, "a/b ~c": {"type": "integer", "default": 1}}, "definitions": {"Mode": {"enum": ["fast", "slow"]}}}`,
	} {
		got, _, warnings := fill(t, schema, `{}`)
		if got != `{"a/b ~c":1,"mode":"fast"}` || len(warnings) != 0 {
			t.Errorf("%s: got %s, warnings %v", schema, got, warnings)
		}
	}
	got, _, warnings := fill(t, `{"type": "object", "properties": {"mode": {"$ref": "#/$defs/Mode", "default": "medium"}}, "$defs": {"Mode": {"enum": ["fast", "slow"]}}}`, `{}`)
	if got != `{}` || len(warnings) != 1 {
		t.Errorf("an invalid default behind a reference: got %s, warnings %v", got, warnings)
	}
}

// Defaults inside objects the gateway leaves open, such as composed ones,
// are not filled.
func TestDefaultsInOpenObjectsAreNotFilled(t *testing.T) {
	got, _, warnings := fill(t, `{"type": "object", "properties": {"o": {"allOf": [{"properties": {"a": {"default": 1}}}]}}}`, `{"o": {}}`)
	if got != `{"o": {}}` || len(warnings) != 1 {
		t.Errorf("got %s, warnings %v", got, warnings)
	}
}

// A recursive schema fills each level the call sends, but nothing inside a
// filled-in default.
func TestRecursiveDefaults(t *testing.T) {
	const schema = `{"$ref": "#/$defs/N", "$defs": {"N": {"type": "object", "properties": {"n": {"default": 0}, "next": {"$ref": "#/$defs/N", "default": {}}}}}}`
	got, filled, warnings := fill(t, schema, `{"next": {"next": {}}}`)
	if got != `{"next":{"next":{"n":0,"next":{}},"n":0},"n":0}` || len(warnings) != 0 {
		t.Errorf("got %s, warnings %v", got, warnings)
	}
	if len(filled) != 4 || filled[0].Path != "next.next.n" {
		t.Errorf("filled %v", filled)
	}
}

// Filling cannot make a call much larger than the one sent.
func TestFillIsBounded(t *testing.T) {
	schema := `{"type": "object", "properties": {"pad": {"type": "string", "default": "` + strings.Repeat("x", 4096) + `"}, "next": {"type": "array", "items": {}}, "o": {"$ref": "#/$defs/O"}}, "$defs": {"O": {"type": "object", "properties": {"pad": {"type": "string", "default": "` + strings.Repeat("x", 4096) + `"}, "o": {"$ref": "#/$defs/O"}}}}}`
	shape, _ := Compile([]byte(schema), false)
	args := strings.Repeat(`{"o": `, 300) + `{}` + strings.Repeat(`}`, 300)
	if _, _, err := shape.Fill(json.RawMessage(args)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("got %v", err)
	}
}

// A filled member annotated with x-mcp-header, reached through "properties"
// keys alone, carries its Mcp-Param header, written as MCP 2026-07-28
// requires.
func TestFilledHeaders(t *testing.T) {
	for _, c := range []struct{ value, header string }{
		{`"us-west1"`, "us-west1"},
		{`"Hello, 世界"`, "=?base64?SGVsbG8sIOS4lueVjA==?="},
		{`" padded "`, "=?base64?IHBhZGRlZCA=?="},
		{`"line1\nline2"`, "=?base64?bGluZTEKbGluZTI=?="},
		{`"=?base64?literal?="`, "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?="},
		{`42`, "42"},
		{`2.0`, "2"},
		{`true`, "true"},
		{`1.5`, ""},
		{`9007199254740992`, ""},
	} {
		schema := `{"type": "object", "properties": {"o": {"type": "object", "properties": {"v": {"x-mcp-header": "Region", "default": ` + c.value + `}}}}}`
		_, filled, warnings := fill(t, schema, `{"o": {}}`)
		if len(filled) != 1 || len(warnings) != 0 {
			t.Fatalf("%s: filled %v, warnings %v", c.value, filled, warnings)
		}
		want := Filled{Path: "o.v", Header: "Mcp-Param-Region", Value: c.header}
		if c.header == "" {
			want.Header = ""
		}
		if filled[0] != want {
			t.Errorf("%s: got %+v, want %+v", c.value, filled[0], want)
		}
	}
	// Not through a reference, and not with a name that is not a header name.
	for _, schema := range []string{
		`{"type": "object", "properties": {"o": {"$ref": "#/$defs/O"}}, "$defs": {"O": {"type": "object", "properties": {"v": {"x-mcp-header": "Region", "default": "a"}}}}}`,
		`{"type": "object", "properties": {"o": {"type": "object", "properties": {"v": {"x-mcp-header": "Re gion", "default": "a"}}}}}`,
	} {
		_, filled, _ := fill(t, schema, `{"o": {}}`)
		if len(filled) != 1 || filled[0].Header != "" {
			t.Errorf("%s: filled %v", schema, filled)
		}
	}
}
