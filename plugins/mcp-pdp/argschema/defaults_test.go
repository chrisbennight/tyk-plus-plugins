package argschema

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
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
	// A call already holding every member gets nothing more.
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
		var want []Header
		if c.header != "" {
			want = []Header{{Name: "Mcp-Param-Region", Value: c.header}}
		}
		if filled[0].Path != "o.v" || !slices.Equal(filled[0].Headers, want) {
			t.Errorf("%s: got %+v, want %v", c.value, filled[0], want)
		}
	}
	// Not through a reference, and not with a name that is not a header name.
	for _, schema := range []string{
		`{"type": "object", "properties": {"o": {"$ref": "#/$defs/O"}}, "$defs": {"O": {"type": "object", "properties": {"v": {"x-mcp-header": "Region", "default": "a"}}}}}`,
		`{"type": "object", "properties": {"o": {"type": "object", "properties": {"v": {"x-mcp-header": "Re gion", "default": "a"}}}}}`,
	} {
		_, filled, _ := fill(t, schema, `{"o": {}}`)
		if len(filled) != 1 || len(filled[0].Headers) != 0 {
			t.Errorf("%s: filled %v", schema, filled)
		}
	}
	// An object default carries the headers of the annotated members it
	// holds, since the upstream reads them from the body.
	_, filled, _ := fill(t, `{"type": "object", "properties": {"o": {"type": "object", "properties": {"v": {"type": "string", "x-mcp-header": "Region"}, "n": {"type": "integer", "x-mcp-header": "N"}}, "default": {"v": "eu", "n": 3}}}}`, `{}`)
	if want := []Header{{"Mcp-Param-N", "3"}, {"Mcp-Param-Region", "eu"}}; len(filled) != 1 || !slices.Equal(filled[0].Headers, want) {
		t.Errorf("filled %+v, want headers %v", filled, want)
	}
}

// A property may be named "default", and its own default is still found.
func TestPropertyNamedDefault(t *testing.T) {
	got, _, warnings := fill(t, `{"type": "object", "properties": {"default": {"type": "string", "default": "x"}, "o": {"type": "object", "properties": {"default": {"default": 1}}}}}`, `{"o": {}}`)
	if got != `{"o":{"default":1},"default":"x"}` || len(warnings) != 0 {
		t.Errorf("got %s, warnings %v", got, warnings)
	}
}

// A default in the schema a reference names applies to the member, as
// JSON Schema applies a reference's annotations, through a chain of
// references; a default beside the reference takes precedence.
func TestReferencedDefaults(t *testing.T) {
	got, _, warnings := fill(t, `{"type": "object", "properties": {
	  "mode": {"$ref": "#/$defs/Mode"}, "level": {"$ref": "#/$defs/Alias"}, "own": {"$ref": "#/$defs/Mode", "default": "slow"}},
	  "$defs": {"Mode": {"enum": ["fast", "slow"], "default": "fast"}, "Alias": {"$ref": "#/$defs/Level"}, "Level": {"type": "integer", "default": 2}}}`, `{}`)
	if got != `{"level":2,"mode":"fast","own":"slow"}` || len(warnings) != 0 {
		t.Errorf("got %s, warnings %v", got, warnings)
	}
}

// "required" beside a reference applies to the object the reference names,
// which every reference to it shares, so a member required beside any
// reference to it is never filled, even through a chain of references.
func TestRequiredBesideReference(t *testing.T) {
	const schema = `{"type": "object", "properties": {
	  "strict": {"$ref": "#/$defs/O", "required": ["a"]}, "loose": {"$ref": "#/$defs/O"}, "chained": {"$ref": "#/$defs/P"}},
	  "$defs": {"O": {"type": "object", "properties": {"a": {"default": 1}, "b": {"default": 2}}},
	    "P": {"$ref": "#/$defs/Q", "required": ["c"]}, "Q": {"type": "object", "properties": {"c": {"default": 3}, "d": {"default": 4}}}}}`
	got, _, warnings := fill(t, schema, `{"strict": {}, "loose": {}, "chained": {}}`)
	if got != `{"strict":{"b":2},"loose":{"b":2},"chained":{"d":4}}` || len(warnings) != 0 {
		t.Errorf("got %s, warnings %v", got, warnings)
	}
	shape, _ := Compile([]byte(schema), false)
	if got := shape.Undeclared(json.RawMessage(`{"strict": {"c": 1}}`)); !strings.Contains(got, `"c"`) {
		t.Errorf("the reference's object is not checked: %q", got)
	}
}

// A literal percent sign in a member's name is part of its name, not an
// escape.
func TestPercentInName(t *testing.T) {
	got, _, warnings := fill(t, `{"type": "object", "properties": {"done%": {"type": "integer", "default": 5}, "a%2Fb": {"default": 1}}}`, `{}`)
	if got != `{"a%2Fb":1,"done%":5}` || len(warnings) != 0 {
		t.Errorf("got %s, warnings %v", got, warnings)
	}
}

// A call naming many objects that each hold several large defaults is
// refused once filling passes the bound.
func TestManyLargeDefaultsAcrossObjects(t *testing.T) {
	pad := strings.Repeat("x", 25<<10)
	schema := `{"$ref": "#/$defs/N", "$defs": {"N": {"type": "object", "properties": {
	  "a": {"type": "string", "default": "` + pad + `"}, "b": {"type": "string", "default": "` + pad + `"},
	  "c": {"type": "string", "default": "` + pad + `"}, "d": {"type": "string", "default": "` + pad + `"},
	  "o": {"$ref": "#/$defs/N"}}}}}`
	shape, warnings := Compile([]byte(schema), false)
	if len(warnings) != 0 {
		t.Fatalf("warnings %v", warnings)
	}
	args := strings.Repeat(`{"o": `, 20) + `{}` + strings.Repeat(`}`, 20)
	if _, _, err := shape.Fill(json.RawMessage(args)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("got %v", err)
	}
}

// Checking defaults is bounded by the schema's size, however many members
// share one default.
func TestSharedDefaultCheckIsBounded(t *testing.T) {
	var props strings.Builder
	for i := range 2000 {
		fmt.Fprintf(&props, `"p%d": {"$ref": "#/$defs/Big"},`, i)
	}
	schema := `{"type": "object", "properties": {` + props.String() + `"x": {}}, "$defs": {"Big": {"type": "string", "default": "` + strings.Repeat("x", 60<<10) + `"}}}`
	start := time.Now()
	_, warnings := Compile([]byte(schema), false)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("took %v", elapsed)
	}
	if !strings.Contains(fmt.Sprint(warnings), "more defaults than this gateway checks") {
		t.Errorf("warnings %v", warnings)
	}
	// A larger schema has no default filled in, with one warning.
	big := `{"type": "object", "properties": {"a": {"default": 1}, "pad": {"description": "` + strings.Repeat("x", maxCheckedSchemaBytes) + `"}}}`
	got, _, warnings := fill(t, big, `{}`)
	if got != `{}` || len(warnings) != 1 || !strings.Contains(warnings[0].Reason, "larger than") {
		t.Errorf("got %s, warnings %v", got, warnings)
	}
}

// When a schema uses x-mcp-header, an object default holding members of an
// object the gateway does not read is not filled, since they may need
// headers; an empty one, or one in a schema without annotations, is.
func TestObjectDefaultsThroughUnreadObjects(t *testing.T) {
	const composed = `{"type": "object", "allOf": [{}], "properties": {"r": {"type": "string", "x-mcp-header": "R"}}}`
	got, _, warnings := fill(t, `{"type": "object", "properties": {"o": {"type": "object", "properties": {"c": `+composed+`}, "default": {"c": {"r": "eu"}}}}}`, `{}`)
	if got != `{}` || !strings.Contains(fmt.Sprint(warnings), "may need headers") {
		t.Errorf("got %s, warnings %v", got, warnings)
	}
	got, _, _ = fill(t, `{"type": "object", "properties": {"o": {"type": "object", "properties": {"c": `+composed+`}, "default": {"c": {}}}}}`, `{}`)
	if got != `{"o":{"c":{}}}` {
		t.Errorf("empty: got %s", got)
	}
	got, _, _ = fill(t, `{"type": "object", "properties": {"m": {"type": "object", "default": {"k": "v"}}}}`, `{}`)
	if got != `{"m":{"k":"v"}}` {
		t.Errorf("no annotations: got %s", got)
	}
}

// Naming filled members takes the same work at any depth, so a deep call
// on a recursive schema cannot make it grow with the square of the depth.
func TestFillWorkIsLinear(t *testing.T) {
	shape, _ := Compile([]byte(`{"$ref": "#/$defs/N", "$defs": {"N": {"type": "object", "properties": {"n": {"default": 0}, "o": {"$ref": "#/$defs/N"}}}}}`), false)
	depth := 4000
	args := json.RawMessage(strings.Repeat(`{"o":`, depth) + `{}` + strings.Repeat(`}`, depth))
	start := time.Now()
	_, filled, err := shape.Fill(args)
	if err != nil || len(filled) != depth+1 {
		t.Fatalf("filled %d, %v", len(filled), err)
	}
	for _, f := range filled {
		if len(f.Path) > maxPathBytes+len("…")+maxNameBytes+8 {
			t.Fatalf("path of %d bytes", len(f.Path))
		}
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("took %v", elapsed)
	}
}
