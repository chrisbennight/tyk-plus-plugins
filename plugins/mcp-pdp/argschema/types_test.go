package argschema

import (
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/go-json-experiment/json/jsontext"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/internal/growth"
)

const typedSchema = `{
  "type": "object",
  "properties": {
    "query": {"type": "string"},
    "count": {"type": "integer"},
    "ratio": {"type": "number"},
    "verbose": {"type": "boolean"},
    "maybe": {"type": ["integer", "null"]},
    "filter": {"type": "object", "properties": {"path": {"type": "string"}, "depth": {"type": "integer"}}},
    "metadata": {"type": "object"},
    "tags": {"type": "array", "items": {"type": "string"}},
    "parent": {"$ref": "#/$defs/Parent"},
    "optional": {"anyOf": [{"$ref": "#/$defs/Parent"}, {"type": "null"}]},
    "target": {"$ref": "#/$defs/Target"},
    "either": {"anyOf": [{"type": "string"}, {"type": "object"}]},
    "loose": {"anyOf": [{"type": "object"}, {"description": "anything"}]},
    "free": {},
    "mode": {"enum": ["fast", "slow"]},
    "limit": {"const": 10},
    "both": {"allOf": [{"type": ["object", "string"]}, {"type": "object"}]},
    "nullable": {"type": "object", "nullable": true}
  },
  "$defs": {
    "Parent": {"type": "object", "properties": {"id": {"type": "string"}}},
    "Target": {"oneOf": [
      {"type": "object", "properties": {"page_id": {"type": "string"}}},
      {"type": "object", "properties": {"database_id": {"type": "string"}}}
    ]}
  }
}`

func compileTyped(t *testing.T) *Shape {
	t.Helper()
	shape, _ := Compile([]byte(typedSchema), false)
	return shape
}

// Each member whose schema declares its types is checked at every level the
// gateway checks undeclared members; members whose types it cannot tell are
// not.
func TestMistyped(t *testing.T) {
	shape := compileTyped(t)
	for args, want := range map[string]string{
		`{"query": "x", "count": 3, "ratio": 0.5, "verbose": true, "maybe": null}`: "",
		`{"count": 1.0, "ratio": 2}`: "",
		`{"count": 1e2}`:             "",
		`{"count": 1.5}`:             `Argument "count" must be an integer, but the call sent a number with a fractional part.`,
		`{"count": "12"}`:            `Argument "count" must be an integer, but the call sent a string. A string is accepted here only when it holds the JSON text of one such value, with no repeated member names.`,
		`{"verbose": "yes"}`:         `Argument "verbose" must be a boolean, but the call sent a string. A string is accepted here only when it holds the JSON text of one such value, with no repeated member names.`,
		`{"query": null}`:            `Argument "query" must be a string, but the call sent null.`,
		`{"maybe": "null"}`:          `Argument "maybe" must be an integer or null, but the call sent a string. A string is accepted here only when it holds the JSON text of one such value, with no repeated member names.`,
		`{"query": 1}`:               `Argument "query" must be a string, but the call sent an integer.`,
		`{"tags": "a"}`:              `Argument "tags" must be an array, but the call sent a string. A string is accepted here only when it holds the JSON text of one such value, with no repeated member names.`,
		// Array items are not checked.
		`{"tags": [1, {}]}`: "",
		// Nested declared objects and reference targets are checked.
		`{"filter": {"depth": "2"}}`: `Argument "filter"."depth" must be an integer, but the call sent a string. A string is accepted here only when it holds the JSON text of one such value, with no repeated member names.`,
		`{"parent": {"id": 7}}`:      `Argument "parent"."id" must be a string, but the call sent an integer.`,
		`{"parent": []}`:             `Argument "parent" must be an object, but the call sent an array.`,
		// A union is checked when the types of all its branches are known,
		// through a reference too.
		`{"optional": null, "target": {"page_id": "p"}}`: "",
		`{"optional": 3}`:             `Argument "optional" must be an object or null, but the call sent an integer.`,
		`{"target": "x"}`:             `Argument "target" must be an object, but the call sent a string. A string is accepted here only when it holds the JSON text of one such value, with no repeated member names.`,
		`{"either": "x", "loose": 1}`: "",
		`{"either": 1}`:               `Argument "either" must be an object or a string, but the call sent an integer.`,
		// "enum", "const" and "allOf" narrow the types; "nullable" widens them.
		`{"mode": 1}`: `Argument "mode" must be a string, but the call sent an integer.`,
		`{"limit": 10.0, "both": {}, "nullable": null}`: "",
		`{"limit": "ten"}`: `Argument "limit" must be a number, but the call sent a string. A string is accepted here only when it holds the JSON text of one such value, with no repeated member names.`,
		`{"both": "x"}`:    `Argument "both" must be an object, but the call sent a string. A string is accepted here only when it holds the JSON text of one such value, with no repeated member names.`,
		`{"free": 1, "metadata": {"anything": [1]}}`: "",
		`{"metadata": 1}`: `Argument "metadata" must be an object, but the call sent an integer.`,
		`{"filter": {"depth": 2.5}, "count": [1], "query": 2}`: `Argument "filter"."depth" must be an integer, but the call sent a number with a fractional part. ` +
			`Argument "count" must be an integer, but the call sent an array. Argument "query" must be a string, but the call sent an integer.`,
		// Values that are not objects are left to the upstream to check.
		`[1]`: "",
		``:    "",
	} {
		if got := shape.Mistyped([]byte(args)); got != want {
			t.Errorf("%s:\n got %q\nwant %q", args, got, want)
		}
	}
}

// A JSON string sent where the schema does not allow a string is read as the
// value its text holds, which the other checks then see; a string that does
// not hold one value of an allowed type, strictly read, is left for Mistyped
// to refuse.
func TestReadStrings(t *testing.T) {
	shape := compileTyped(t)
	for _, c := range []struct{ args, want, read string }{
		{`{"filter": "{\"path\": \"a.txt\"}"}`, `{"filter":{"path":"a.txt"}}`, "filter"},
		{`{"tags": "[\"a\", \"b\"]", "query": "[1]"}`, `{"tags":["a","b"],"query":"[1]"}`, "tags"},
		// Through a reference, a union of objects and an optional object.
		{`{"target": "{\"page_id\": \"p\"}", "optional": "{\"id\": \"x\"}"}`, `{"target":{"page_id":"p"},"optional":{"id":"x"}}`, "target optional"},
		// The members of a value read are read again, at declared levels.
		{`{"parent": {"id": "x"}, "filter": "{\"path\": \"p\", \"depth\": 1}"}`, `{"parent":{"id":"x"},"filter":{"path":"p","depth":1}}`, "filter"},
		{`{"both": " {} "}`, `{"both":{}}`, "both"},
		// Scalars, written as the client wrote them: number text is kept, and
		// null is read only where null is allowed.
		{`{"count": "12", "maybe": "null", "verbose": "true", "ratio": "2.50"}`, `{"count":12,"maybe":null,"verbose":true,"ratio":2.50}`, "count maybe verbose ratio"},
		{`{"count": "1e2", "limit": "10.0"}`, `{"count":1e2,"limit":10.0}`, "count limit"},
		{`{"filter": "{\"depth\": \"2\"}"}`, `{"filter":{"depth":2}}`, "filter filter.depth"},
		// Left as sent: a string is allowed, or the types are unknown.
		{`{"either": "{}", "loose": "{}", "free": "{}", "query": "{}"}`, ``, ""},
		// Left as sent, for Mistyped to refuse: a repeated member name,
		// invalid JSON, more than one value, or a type the schema does not
		// allow.
		{`{"filter": "{\"path\": \"a.txt\", \"path\": \"credentials.txt\"}"}`, ``, ""},
		{`{"filter": "{\"path\": "}`, ``, ""},
		{`{"filter": "{} {}"}`, ``, ""},
		{`{"filter": "[1]", "tags": "{}"}`, ``, ""},
		{`{"filter": "\"{}\""}`, ``, ""},
		{`{"count": "1.5", "verbose": "True", "maybe": "012", "ratio": "0x10", "metadata": "null"}`, ``, ""},
		{`{"count": "", "verbose": "yes", "mode": "1"}`, ``, ""},
	} {
		got, read, err := shape.ReadStrings([]byte(c.args))
		if err != nil {
			t.Fatalf("%s: %v", c.args, err)
		}
		var paths []string
		for _, r := range read {
			paths = append(paths, r.Path)
		}
		want := c.want
		if want == "" {
			want = c.args
		}
		if string(got) != want || strings.Join(paths, " ") != c.read {
			t.Errorf("%s:\n got %s read %q\nwant %s read %q", c.args, got, paths, want, c.read)
		}
		// What is left as a string where a string is not allowed is refused.
		if c.want == "" && strings.Contains(c.args, `"filter"`) && shape.Mistyped(got) == "" {
			t.Errorf("%s: left unrefused", c.args)
		}
	}
	// A value read is checked as if the client had sent it.
	got, _, _ := shape.ReadStrings([]byte(`{"filter": "{\"path\": \"a.txt\", \"extra\": 1, \"depth\": \"deep\"}"}`))
	if msg := shape.Undeclared(got); !strings.Contains(msg, `"extra"`) {
		t.Errorf("undeclared member not refused: %q", msg)
	}
	if msg := shape.Mistyped(got); !strings.Contains(msg, `"filter"."depth"`) {
		t.Errorf("nested type not refused: %q", msg)
	}
}

// A string sent for a member whose read value holds further JSON text is
// read at every level its schema declares.
func TestReadStringsNested(t *testing.T) {
	shape, _ := Compile([]byte(`{"type": "object", "properties": {"outer": {"type": "object", "properties": {
	  "inner": {"type": "object", "properties": {"n": {"type": "integer"}}}}}}}`), false)
	got, read, err := shape.ReadStrings([]byte(`{"outer": "{\"inner\": \"{\\\"n\\\": 1}\"}"}`))
	if err != nil || string(got) != `{"outer":{"inner":{"n":1}}}` || len(read) != 2 || read[1].Path != "outer.inner" {
		t.Fatalf("got %s %v %v", got, read, err)
	}
	// Nothing to read leaves the bytes as they were.
	in := []byte(`{ "outer" : { "inner" : { "n" : 1 } } }`)
	if got, read, _ := shape.ReadStrings(in); string(got) != string(in) || read != nil {
		t.Errorf("got %s %v", got, read)
	}
}

// A tool opted out of refusing undeclared arguments is neither type checked
// nor has its strings read.
func TestTypesOptedOut(t *testing.T) {
	shape, _ := Compile([]byte(typedSchema), true)
	args := []byte(`{"count": "12", "filter": "{\"path\": \"a\"}"}`)
	if msg := shape.Mistyped(args); msg != "" {
		t.Errorf("mistyped: %q", msg)
	}
	if got, read, _ := shape.ReadStrings(args); string(got) != string(args) || read != nil {
		t.Errorf("read: %s %v", got, read)
	}
}

// Types the gateway cannot tell leave a member unchecked: a reference within
// the schema to nothing it holds or that loops, or a name JSON Schema does not
// define.
func TestUnknownTypesAreNotChecked(t *testing.T) {
	shape, _ := Compile([]byte(`{"$id": "https://example.com/tool", "type": "object", "properties": {
	  "anchor": {"$ref": "#name"},
	  "own": {"$ref": "https://example.com/tool#/$defs/A"},
	  "loop": {"$ref": "#/$defs/A"},
	  "missing": {"$ref": "#/$defs/Missing"},
	  "odd": {"type": "date"},
	  "deep": {"anyOf": [{"anyOf": [{"$ref": "#/$defs/A"}]}]}},
	  "$defs": {"A": {"$ref": "#/$defs/B"}, "B": {"anyOf": [{"$ref": "#/$defs/A"}]}}}`), false)
	args := []byte(`{"anchor": 1, "own": 1, "loop": 1, "missing": 1, "odd": 1, "deep": 1}`)
	if msg := shape.Mistyped(args); msg != "" {
		t.Errorf("got %q", msg)
	}
	if shape.typed || shape.reading {
		t.Errorf("typed %v reading %v", shape.typed, shape.reading)
	}
}

// References resolve against the base URI of the schema resource holding
// them, as RFC 3986 resolves a relative reference: through the input
// schema's own absolute URI, to a resource bundled under "$defs" with or
// without a root "$id", into a nested resource by its own relative
// references, and to anchors, so the types of each target are checked.
func TestReferencesResolveAcrossResources(t *testing.T) {
	for _, schema := range []string{
		`{"$id": "https://example.com/tool.json", "type": "object", "properties": {"v": {"$ref": "https://example.com/tool.json#/$defs/A"}},
		  "$defs": {"A": {"type": "integer"}}}`,
		`{"type": "object", "properties": {"v": {"$ref": "https://example.com/a.json"}},
		  "$defs": {"A": {"$id": "https://example.com/a.json", "type": "integer"}}}`,
		`{"$id": "https://example.com/tools/tool.json", "type": "object", "properties": {"v": {"$ref": "a.json#/$defs/I"}},
		  "$defs": {"A": {"$id": "a.json", "$ref": "#/$defs/I", "$defs": {"I": {"type": "integer"}}}}}`,
		`{"type": "object", "properties": {"v": {"$id": "https://example.com/v.json", "$ref": "#/$defs/I", "$defs": {"I": {"type": "integer"}}}}}`,
		`{"type": "object", "properties": {"v": {"$ref": "#int"}}, "$defs": {"A": {"$anchor": "int", "type": "integer"}}}`,
		`{"$schema": "http://json-schema.org/draft-07/schema#", "type": "object", "properties": {"v": {"$ref": "#int"}},
		  "definitions": {"A": {"$id": "#int", "type": "integer"}}}`,
		`{"$schema": "http://json-schema.org/draft-04/schema#", "id": "https://example.com/tool.json", "type": "object",
		  "properties": {"v": {"$ref": "b.json"}}, "definitions": {"B": {"id": "b.json", "type": "integer"}}}`,
	} {
		shape, _ := Compile([]byte(schema), false)
		if got := shape.Mistyped([]byte(`{"v": true}`)); got != `Argument "v" must be an integer, but the call sent a boolean.` {
			t.Errorf("%s\n got %q", schema, got)
		}
	}
}

// A reference to another document is found however the schema reaches it:
// through the input schema's own absolute URI, an anchor, or a resource
// bundled without a root "$id"; and one to a document the schema only
// appears to hold, behind an identifier in an extension keyword, is still
// another document.
func TestExternalReferencesAcrossResources(t *testing.T) {
	for _, schema := range []string{
		`{"$id": "https://example.com/tool.json", "type": "object", "properties": {"v": {"$ref": "https://example.com/tool.json#/$defs/A"}},
		  "$defs": {"A": {"type": "object", "properties": {"x": {"$ref": "https://example.com/s.json"}}}}}`,
		`{"type": "object", "properties": {"v": {"$ref": "#a"}}, "$defs": {"A": {"$anchor": "a", "allOf": [{"$ref": "https://example.com/s.json"}]}}}`,
		`{"type": "object", "properties": {"v": {"$ref": "https://example.com/a.json"}},
		  "$defs": {"A": {"$id": "https://example.com/a.json", "$ref": "other.json"}}}`,
		`{"type": "object", "properties": {"v": {"$ref": "https://example.com/x.json"}},
		  "x-bundle": {"$id": "https://example.com/x.json", "type": "string"}}`,
	} {
		shape, _ := Compile([]byte(schema), false)
		if got := shape.Mistyped([]byte(`{"v": {}}`)); !strings.Contains(got, "another document") {
			t.Errorf("%s\n got %q", schema, got)
		}
	}
}

// Only schemas that apply to a value are searched for references to other
// documents: not definitions no reference uses, nor extension keywords.
func TestExternalReferencesOnlyWhereTheyApply(t *testing.T) {
	shape, _ := Compile([]byte(`{"type": "object", "properties": {
	  "unused": {"type": "object", "$defs": {"R": {"$ref": "https://example.com/s.json"}}},
	  "used": {"type": "object", "properties": {"r": {"$ref": "#/properties/used/$defs/R"}}, "$defs": {"R": {"$ref": "https://example.com/s.json"}}},
	  "extension": {"type": "object", "x-source": {"$ref": "https://example.com/s.json"}}}}`), false)
	for args, want := range map[string]bool{`{"unused": {}}`: false, `{"extension": {}}`: false, `{"used": {}}`: true} {
		if got := strings.Contains(shape.Mistyped([]byte(args)), "another document"); got != want {
			t.Errorf("%s: refused %v, want %v", args, got, want)
		}
	}
}

// Many references to places nested within one large definition read each
// schema in it once: a definition holding n members and k levels, with a
// reference to each level, takes work in proportion to the schema, not to k
// times n.
func TestOverlappingTargetsAreLinear(t *testing.T) {
	schema := func(n int) []byte {
		k := int(math.Sqrt(float64(n)))
		var members []string
		for i := range n {
			members = append(members, `"m`+strconv.Itoa(i)+`": {"$ref": "#/$defs/E"}`)
		}
		nested := `{"type": "object", "properties": {` + strings.Join(members, ", ") + `}}`
		var props []string
		for i := range k {
			nested = `{"items": ` + nested + `}`
			props = append(props, `"p`+strconv.Itoa(i)+`": {"$ref": "#/$defs/D`+strings.Repeat("/items", i)+`"}`)
		}
		return []byte(`{"type": "object", "properties": {` + strings.Join(props, ", ") + `}, "$defs": {"E": {"type": "integer"}, "D": ` + nested + `}}`)
	}
	growth.Linear(t, 4000, func(n int) func() {
		s := schema(n)
		return func() { Compile(s, false) }
	})
}

// "const" narrows the types from draft 6 on; drafts 3 and 4 do not define
// it, and neither does a dialect the gateway does not know.
func TestConstByDialect(t *testing.T) {
	const body = `"type": "object", "properties": {"v": {"type": ["string", "number"], "const": 5}}}`
	for dialect, refused := range map[string]bool{
		``: true,
		`"$schema": "http://json-schema.org/draft-07/schema#",`: true,
		`"$schema": "http://json-schema.org/draft-06/schema#",`: true,
		`"$schema": "http://json-schema.org/draft-04/schema#",`: false,
		`"$schema": "http://json-schema.org/draft-03/schema#",`: false,
		`"$schema": "https://example.com/own-dialect",`:         false,
	} {
		shape, _ := Compile([]byte(`{`+dialect+body), false)
		if got := shape.Mistyped([]byte(`{"v": true}`)) != "" && shape.Mistyped([]byte(`{"v": null}`)) != ""; !got {
			t.Errorf("%s: other types were not refused", dialect)
		}
		if got := shape.Mistyped([]byte(`{"v": "x"}`)) != ""; got != refused {
			t.Errorf("%s: a string refused %v, want %v", dialect, got, refused)
		}
	}
}

// A member whose schema allows no value at all refuses every value sent
// for it, with a message the model can act on, and tells the reviewer;
// leaving it out is still allowed.
func TestSchemaAllowingNothingRefuses(t *testing.T) {
	shape, warnings := Compile([]byte(`{"type": "object", "properties": {
	  "both": {"allOf": [{"type": "string"}, {"type": "integer"}]},
	  "union": {"anyOf": [{"allOf": [{"type": "string"}, {"type": "null"}]}, {"type": "boolean", "enum": [1]}]},
	  "query": {"type": "string"}}}`), false)
	for _, name := range []string{"both", "union"} {
		for _, value := range []string{`null`, `1`, `"x"`, `"1"`, `{}`} {
			args := []byte(`{"` + name + `": ` + value + `}`)
			if got, read, _ := shape.ReadStrings(args); read != nil || string(got) != string(args) {
				t.Errorf("%s: read %s", args, got)
			}
			if want := `Argument "` + name + `" allows no value: its schema requires types that exclude each other, so leave it out.`; shape.Mistyped(args) != want {
				t.Errorf("%s: got %q", args, shape.Mistyped(args))
			}
		}
	}
	if got := shape.Mistyped([]byte(`{"query": "q"}`)); got != "" {
		t.Errorf("left out: got %q", got)
	}
	var refused []string
	for _, w := range warnings {
		if strings.Contains(w.Reason, "allows no value") {
			refused = append(refused, w.Path)
		}
	}
	if strings.Join(refused, " ") != "both union" {
		t.Errorf("warnings %v", warnings)
	}
}

// A member whose schema depends anywhere on a schema in another document,
// which the gateway does not fetch, refuses every value, as MCP asks of a
// schema with a reference it cannot resolve; leaving it out is still
// allowed. The reviewer is told for each such member.
func TestExternalReferencesRefuse(t *testing.T) {
	shape, warnings := Compile([]byte(`{"type": "object", "properties": {
	  "remote": {"$ref": "https://example.com/s.json"},
	  "relative": {"$ref": "other.json#/$defs/A"},
	  "chained": {"$ref": "#/$defs/Remote"},
	  "union": {"anyOf": [{"type": "null"}, {"$ref": "https://example.com/s.json"}]},
	  "both": {"allOf": [{"type": "object"}, {"$ref": "https://example.com/s.json"}]},
	  "nested": {"type": "object", "properties": {"inner": {"$ref": "https://example.com/s.json"}}},
	  "query": {"type": "string"}},
	  "$defs": {"Remote": {"$ref": "https://example.com/s.json#/x"}}}`), false)
	for _, name := range []string{"remote", "relative", "chained", "union", "both"} {
		for _, value := range []string{`null`, `1`, `"x"`, `"{}"`, `{}`} {
			args := []byte(`{"` + name + `": ` + value + `}`)
			if got, read, _ := shape.ReadStrings(args); read != nil || string(got) != string(args) {
				t.Errorf("%s: read %s", args, got)
			}
			if want := `Argument "` + name + `" depends on a schema in another document, which the gateway does not fetch, so no value can be sent for it.`; shape.Mistyped(args) != want {
				t.Errorf("%s: got %q", args, shape.Mistyped(args))
			}
		}
	}
	// A reference anywhere in an argument's schema refuses the whole
	// argument, even a value leaving out the member that holds it.
	if got := shape.Mistyped([]byte(`{"nested": {}}`)); !strings.Contains(got, `Argument "nested" depends on`) {
		t.Errorf("nested: got %q", got)
	}
	if got := shape.Mistyped([]byte(`{"query": "q"}`)); got != "" {
		t.Errorf("left out: got %q", got)
	}
	var refused []string
	for _, w := range warnings {
		if strings.Contains(w.Reason, "is refused") {
			refused = append(refused, w.Path)
		}
	}
	if want := "both chained nested nested.inner relative remote union"; strings.Join(refused, " ") != want {
		t.Errorf("warnings name %q, want %q", refused, want)
	}
	// A tool opted out checks nothing, and is told the object is left open.
	shape, warnings = Compile([]byte(`{"type": "object", "properties": {"remote": {"$ref": "https://example.com/s.json"}}}`), true)
	if got := shape.Mistyped([]byte(`{"remote": 1}`)); got != "" || len(warnings) != 1 || !strings.Contains(warnings[0].Reason, "left open") {
		t.Errorf("opted out: %q %v", got, warnings)
	}
}

// A reference resolves against the schema's own "$id" as RFC 3986 resolves
// it, so one naming the schema's own document is not external, and a
// reference in any keyword, such as "then", "items" or "not", counts.
func TestExternalReferencesResolve(t *testing.T) {
	shape, _ := Compile([]byte(`{"$id": "https://example.com/tools/tool.json", "type": "object", "properties": {
	  "own": {"$ref": "tool.json#/$defs/F"},
	  "sibling": {"$ref": "other.json#/$defs/F"},
	  "branch": {"type": "object", "if": {"required": ["a"]}, "then": {"$ref": "https://example.com/s.json"}},
	  "list": {"type": "array", "items": {"$ref": "../s.json"}},
	  "data": {"type": "object", "default": {"$ref": "https://example.com/s.json"}}},
	  "$defs": {"F": {"type": "object"}}}`), false)
	for args, want := range map[string]bool{
		`{"own": {}}`: false, `{"data": {}}`: false,
		`{"sibling": {}}`: true, `{"branch": {}}`: true, `{"list": []}`: true,
	} {
		if got := strings.Contains(shape.Mistyped([]byte(args)), "another document"); got != want {
			t.Errorf("%s: refused %v, want %v", args, got, want)
		}
	}
}

// A loop of references cannot hide one to another document: a target
// read while another in the loop is still being read is settled with it.
func TestExternalReferencesThroughLoops(t *testing.T) {
	shape, _ := Compile([]byte(`{"type": "object", "properties": {"a": {"$ref": "#/$defs/A"}, "b": {"$ref": "#/$defs/B"}},
	  "$defs": {"A": {"allOf": [{"$ref": "#/$defs/B"}, {"$ref": "https://example.com/s.json"}]}, "B": {"$ref": "#/$defs/A"}}}`), false)
	for _, name := range []string{"a", "b"} {
		if got := shape.Mistyped([]byte(`{"` + name + `": {}}`)); !strings.Contains(got, "another document") {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

// Settling which targets reach another document takes work in proportion
// to the references, however long a chain of them is.
func TestExternalChainIsLinear(t *testing.T) {
	schema := func(n int) []byte {
		defs := []string{`"D0": {"$ref": "https://example.com/s.json"}`}
		for i := 1; i < n; i++ {
			defs = append(defs, `"D`+strconv.Itoa(i)+`": {"$ref": "#/$defs/D`+strconv.Itoa(i-1)+`"}`)
		}
		return []byte(`{"type": "object", "properties": {"v": {"$ref": "#/$defs/D` + strconv.Itoa(n-1) + `"}}, "$defs": {` + strings.Join(defs, ", ") + `}}`)
	}
	if shape, _ := Compile(schema(50), false); !strings.Contains(shape.Mistyped([]byte(`{"v": 1}`)), "another document") {
		t.Fatal("chain not followed")
	}
	growth.Linear(t, 500, func(n int) func() {
		s := schema(n)
		return func() { Compile(s, false) }
	})
}

// What constrains no value is not searched: annotations such as
// "contentSchema", keywords an older dialect ignores beside "$ref", and a
// reference to a schema resource embedded in the input schema.
func TestExternalReferencesThatConstrainNothing(t *testing.T) {
	for _, schema := range []string{
		`{"type": "object", "properties": {"v": {"type": "string", "contentMediaType": "application/json", "contentSchema": {"$ref": "https://example.com/s.json"}}}}`,
		`{"$schema": "http://json-schema.org/draft-07/schema#", "type": "object", "properties": {"v": {"$ref": "#/definitions/S", "not": {"$ref": "https://example.com/s.json"}}},
		  "definitions": {"S": {"type": "string"}}}`,
		`{"$id": "https://example.com/tool", "type": "object", "properties": {"v": {"$ref": "https://example.com/inner#/x"}},
		  "$defs": {"I": {"$id": "https://example.com/inner", "x": {"type": "string"}}}}`,
	} {
		shape, _ := Compile([]byte(schema), false)
		if got := shape.Mistyped([]byte(`{"v": "x"}`)); got != "" {
			t.Errorf("%s\n got %q", schema, got)
		}
	}
}

// Past the warnings kept, the summary counts members that refuse every
// value apart from parts left open.
func TestRefusingWarningsPastTheLimit(t *testing.T) {
	var props []string
	for i := range maxWarnings + 3 {
		props = append(props, `"m`+strconv.Itoa(i)+`": {"$ref": "https://example.com/s.json"}`)
	}
	_, warnings := Compile([]byte(`{"type": "object", "properties": {`+strings.Join(props, ", ")+`}}`), false)
	last := warnings[len(warnings)-1]
	if last.More != 3 || !strings.Contains(last.Reason, "3 of them members that refuse every value sent") {
		t.Errorf("got %+v", last)
	}
}

// A reference reached first at the depth limit, through nested unions, is
// still read in full where another member names it directly.
func TestReferenceTypesIgnoreWhereFirstReached(t *testing.T) {
	deep := strings.Repeat(`{"anyOf": [`, maxDepth) + `{"$ref": "#/$defs/N"}` + strings.Repeat(`]}`, maxDepth)
	shape, _ := Compile([]byte(`{"type": "object", "properties": {"a": `+deep+`, "b": {"$ref": "#/$defs/N"}},
	  "$defs": {"N": {"type": "integer"}}}`), false)
	if got := shape.Mistyped([]byte(`{"b": "x"}`)); !strings.Contains(got, `"b" must be an integer`) {
		t.Errorf("got %q", got)
	}
}

// Keywords beside "$ref" narrow its types in JSON Schema 2019-09 and later,
// the default, and are ignored in the older drafts a schema can name, so
// the gateway never refuses a value the upstream's dialect accepts.
func TestRefSiblingsByDialect(t *testing.T) {
	const body = `"type": "object", "properties": {"v": {"$ref": "#/definitions/V", "type": "string"}},
	  "definitions": {"V": {"type": ["string", "null"]}}}`
	for dialect, want := range map[string]string{
		``: `Argument "v" must be a string, but the call sent null.`,
		`"$schema": "https://json-schema.org/draft/2020-12/schema",`:  `Argument "v" must be a string, but the call sent null.`,
		`"$schema": "https://json-schema.org/draft/2019-09/schema",`:  `Argument "v" must be a string, but the call sent null.`,
		`"$schema": "http://json-schema.org/draft-07/schema#",`:       "",
		`"$schema": "http://json-schema.org/draft-04/schema#",`:       "",
		`"$schema": "https://example.com/own-dialect",`:               "",
		`"$schema": "https://example.com/draft/2020-12/custom",`:      "",
		`"$schema": "https://json-schema.org/draft/2020-12/schema#",`: `Argument "v" must be a string, but the call sent null.`,
	} {
		shape, _ := Compile([]byte(`{`+dialect+body), false)
		if got := shape.Mistyped([]byte(`{"v": null}`)); got != want {
			t.Errorf("%s\n got %q\nwant %q", dialect, got, want)
		}
		if got := shape.Mistyped([]byte(`{"v": 1}`)); got == "" {
			t.Errorf("%s: an integer was not refused", dialect)
		}
	}
}

// The integer check reads number text exactly, however it is written.
func TestIntegral(t *testing.T) {
	for text, want := range map[string]bool{
		"0": true, "-0": true, "12": true, "1.0": true, "1.000": true, "-3.0": true, "1e2": true, "1E+2": true,
		"1.5e1": true, "100e-2": true, "0.0e-5": true, "1.25e2": true, "1e99999999999999999999": true,
		"1.5": false, "15e-1": false, "1.25e1": false, "1.05e1": false, "1e-1": false, "1e-99999999999999999999": false, "0.1": false,
	} {
		if got := integral(jsontext.Value(text)); got != want {
			t.Errorf("%s: got %v", text, got)
		}
	}
}

// The refusal stays bounded however many members a call mistypes, and both
// checks take time and memory in proportion to the call.
func TestTypeChecksAreBounded(t *testing.T) {
	shape, _ := Compile([]byte(`{"type": "object", "properties": {"n": {"$ref": "#/$defs/N"}},
	  "$defs": {"N": {"type": "object", "properties": {"n": {"$ref": "#/$defs/N"}, "k": {"type": "integer"}, "o": {"type": "object"}}}}}`), false)
	nested := func(depth int) []byte {
		return []byte(`{"n": ` + strings.Repeat(`{"k": "x", "o": "{\"a\": [1, 2, 3]}", "n": `, depth) + `{}` + strings.Repeat(`}`, depth) + `}`)
	}
	const depth = 5000
	got := shape.Mistyped(nested(depth))
	if len(got) > 32<<10 || strings.Count(got, "must be") != maxFindings || !strings.HasSuffix(got, "Further arguments were not checked.") {
		t.Fatalf("message of %d bytes: %.300s", len(got), got)
	}
	// A deep member is named by the last names of its path.
	deep := `{"n": ` + strings.Repeat(`{"n": `, depth) + `{"k": "x"}` + strings.Repeat(`}`, depth) + `}`
	if got := shape.Mistyped([]byte(deep)); len(got) > 1<<10 || !strings.HasPrefix(got, `Argument …."n"."n".`) || !strings.HasSuffix(got, `"k" must be an integer, but the call sent a string. A string is accepted here only when it holds the JSON text of one such value, with no repeated member names.`) {
		t.Fatalf("message of %d bytes: %.300s", len(got), got)
	}
	growth.Linear(t, depth/4, func(depth int) func() {
		args := nested(depth)
		return func() { shape.Mistyped(args) }
	})
	growth.Linear(t, depth/4, func(depth int) func() {
		args := nested(depth)
		return func() {
			if _, read, err := shape.ReadStrings(args); err != nil || readCount(read) != depth || len(read) > maxReadPaths+1 {
				t.Fatalf("read %d of %d in %d entries: %v", readCount(read), depth, len(read), err)
			}
		}
	})
}

// readCount returns how many members a list of reads stands for.
func readCount(read []Read) int {
	n := 0
	for _, r := range read {
		n += max(r.More, 1)
	}
	return n
}

// Reading text held in text reads each string once: a call whose one
// member holds many members that each hold text again takes work in
// proportion to its size.
func TestNestedTextIsBounded(t *testing.T) {
	shape, _ := Compile([]byte(`{"type": "object", "properties": {"m": {"type": "object", "properties": {"o": {"type": "object"}},
	  "additionalProperties": {"type": "object"}}}}`), false)
	call := func(n int) []byte {
		var members []string
		for i := range n {
			members = append(members, `"k`+strconv.Itoa(i)+`": "{\"a\": [1, 2]}"`)
		}
		quoted, _ := jsontext.AppendQuote(nil, `{"o": "{\"b\": 1}", `+strings.Join(members, ", ")+`}`)
		return []byte(`{"m": ` + string(quoted) + `}`)
	}
	if got, read, err := shape.ReadStrings(call(3)); err != nil || len(read) != 2 || !strings.Contains(string(got), `"o":{"b":1}`) || !strings.Contains(string(got), `"k2":"{\"a\": [1, 2]}"`) {
		t.Fatalf("got %s %v %v", got, read, err)
	}
	growth.Linear(t, 2000, func(n int) func() {
		args := call(n)
		return func() { shape.ReadStrings(args) }
	})
}

// A dynamic reference is dynamic only in 2020-12 and only when the schema it
// names carries the same dynamic anchor; then any schema with that anchor
// may stand in for it, and a reference to another document in one makes the
// argument refuse values.
func TestDynamicReferences(t *testing.T) {
	const other = `"Other": {"$id": "https://example.com/other.json", "$dynamicAnchor": "node", "$ref": "https://example.com/s.json"}`
	for schema, refused := range map[string]bool{
		// Bookended: the target carries "$dynamicAnchor": "node".
		`{"type": "object", "properties": {"v": {"$dynamicRef": "#node"}}, "$defs": {"N": {"$dynamicAnchor": "node", "type": "object"}, ` + other + `}}`: true,
		// The target has only a plain anchor, so the reference is static.
		`{"type": "object", "properties": {"v": {"$dynamicRef": "#node"}}, "$defs": {"N": {"$anchor": "node", "type": "object"}, ` + other + `}}`: false,
		// Draft 7 does not define "$dynamicRef".
		`{"$schema": "http://json-schema.org/draft-07/schema#", "type": "object", "properties": {"v": {"type": "object", "$dynamicRef": "https://example.com/s.json"}}}`: false,
		// An escaped name is compared decoded.
		`{"type": "object", "properties": {"v": {"$dynamicRef": "#n%6Fde"}}, "$defs": {"N": {"$dynamicAnchor": "node", "type": "object"}, ` + other + `}}`: true,
	} {
		shape, _ := Compile([]byte(schema), false)
		if got := strings.Contains(shape.Mistyped([]byte(`{"v": {}}`)), "another document"); got != refused {
			t.Errorf("%s\n refused %v, want %v", schema, got, refused)
		}
	}
}

// Many dynamic references and many schemas with their anchor share one
// edge each, so the work stays in proportion to the schema.
func TestDynamicReferencesAreLinear(t *testing.T) {
	schema := func(n int) []byte {
		var props, defs []string
		for i := range n {
			props = append(props, `"p`+strconv.Itoa(i)+`": {"$dynamicRef": "#node"}`)
			defs = append(defs, `"D`+strconv.Itoa(i)+`": {"$id": "https://example.com/d`+strconv.Itoa(i)+`.json", "$dynamicAnchor": "node", "type": "object"}`)
		}
		return []byte(`{"$id": "https://example.com/tool.json", "type": "object", "properties": {` + strings.Join(props, ", ") + `}, "$defs": {"N": {"$dynamicAnchor": "node", "type": "object"}, ` + strings.Join(defs, ", ") + `}}`)
	}
	growth.Linear(t, 500, func(n int) func() {
		s := schema(n)
		return func() { Compile(s, false) }
	})
}

// Draft 3 places schemas in "extends", so a reference to another document
// there makes the argument refuse values; later drafts do not.
func TestDraft3Extends(t *testing.T) {
	for dialect, refused := range map[string]bool{
		`"$schema": "http://json-schema.org/draft-03/schema#",`: true,
		`"$schema": "http://json-schema.org/draft-04/schema#",`: false,
	} {
		shape, _ := Compile([]byte(`{`+dialect+` "type": "object", "properties": {"v": {"type": "object", "extends": {"$ref": "https://example.com/s.json"}}}}`), false)
		if got := strings.Contains(shape.Mistyped([]byte(`{"v": {}}`)), "another document"); got != refused {
			t.Errorf("%s refused %v, want %v", dialect, got, refused)
		}
	}
}

// Types are read the same way whichever argument reaches a schema first,
// through a loop of references or a chain of any length.
func TestTypesDoNotDependOnOrder(t *testing.T) {
	const defs = `"$defs": {"A": {"type": "object", "allOf": [{"$ref": "#/$defs/B"}]}, "B": {"$ref": "#/$defs/A"}}`
	for _, order := range []string{`"a": {"$ref": "#/$defs/A"}, "b": {"$ref": "#/$defs/B"}`, `"z": {"$ref": "#/$defs/A"}, "b": {"$ref": "#/$defs/B"}`} {
		shape, _ := Compile([]byte(`{"type": "object", "properties": {`+order+`}, `+defs+`}`), false)
		if got := shape.Mistyped([]byte(`{"b": 1}`)); got != "" {
			t.Errorf("%s: b got %q", order, got)
		}
	}
	chain := func(n int) []byte {
		defs := []string{`"D0": {"type": "integer"}`}
		for i := 1; i < n; i++ {
			defs = append(defs, `"D`+strconv.Itoa(i)+`": {"$ref": "#/$defs/D`+strconv.Itoa(i-1)+`"}`)
		}
		return []byte(`{"type": "object", "properties": {"v": {"$ref": "#/$defs/D` + strconv.Itoa(n-1) + `"}}, "$defs": {` + strings.Join(defs, ", ") + `}}`)
	}
	if shape, _ := Compile(chain(5000), false); shape.Mistyped([]byte(`{"v": true}`)) == "" {
		t.Error("a long chain of references left the types unknown")
	}
}

// Keywords a dialect does not define constrain nothing in it: "prefixItems"
// in draft 7, "allOf" in draft 3.
func TestKeywordsByDialect(t *testing.T) {
	for schema, refused := range map[string]bool{
		`{"$schema": "http://json-schema.org/draft-07/schema#", "type": "object", "properties": {"v": {"type": "array", "prefixItems": [{"$ref": "https://example.com/s.json"}]}}}`: false,
		`{"type": "object", "properties": {"v": {"type": "array", "prefixItems": [{"$ref": "https://example.com/s.json"}]}}}`:                                                       true,
		`{"$schema": "http://json-schema.org/draft-07/schema#", "type": "object", "properties": {"v": {"type": "array", "items": [{"$ref": "https://example.com/s.json"}]}}}`:       true,
		`{"type": "object", "properties": {"v": {"type": "array", "items": [{"$ref": "https://example.com/s.json"}]}}}`:                                                             false,
	} {
		shape, _ := Compile([]byte(schema), false)
		if got := strings.Contains(shape.Mistyped([]byte(`{"v": []}`)), "another document"); got != refused {
			t.Errorf("%s\n refused %v, want %v", schema, got, refused)
		}
	}
	shape, _ := Compile([]byte(`{"$schema": "http://json-schema.org/draft-03/schema#", "type": "object", "properties": {"v": {"type": "string", "allOf": [{"type": "integer"}]}}}`), false)
	if got := shape.Mistyped([]byte(`{"v": "x"}`)); got != "" {
		t.Errorf("draft 3 allOf narrowed the types: %q", got)
	}
}

// Anchors are kept by their schema resource, not by its URI, so many
// anchors in a resource with a long identifier take memory in proportion to
// the schema.
func TestAnchorsAreLinear(t *testing.T) {
	schema := func(n int) []byte {
		var defs []string
		for i := range n {
			defs = append(defs, `"D`+strconv.Itoa(i)+`": {"$anchor": "a`+strconv.Itoa(i)+`", "type": "string"}`)
		}
		return []byte(`{"$id": "https://example.com/` + strings.Repeat("x", 8*n) + `", "type": "object", "properties": {"v": {"$ref": "#a0"}}, "$defs": {` + strings.Join(defs, ", ") + `}}`)
	}
	growth.Linear(t, 2000, func(n int) func() {
		s := schema(n)
		return func() { Compile(s, false) }
	})
}

// Draft 4 does not define "$defs", so an identifier only under it does not
// bundle a schema resource, and a reference to it is to another document.
func TestDefsByDialect(t *testing.T) {
	for dialect, refused := range map[string]bool{
		`"$schema": "http://json-schema.org/draft-04/schema#",`: true,
		``: false,
	} {
		shape, _ := Compile([]byte(`{`+dialect+` "type": "object", "properties": {"v": {"$ref": "https://example.com/x.json"}},
		  "$defs": {"X": {"id": "https://example.com/x.json", "$id": "https://example.com/x.json", "type": "string"}}}`), false)
		if got := strings.Contains(shape.Mistyped([]byte(`{"v": "x"}`)), "another document"); got != refused {
			t.Errorf("%s refused %v, want %v", dialect, got, refused)
		}
	}
}

// References that are only a fragment resolve within their resource without
// writing out its URI, so many of them under a long identifier take work in
// proportion to the schema.
func TestFragmentReferencesAreLinear(t *testing.T) {
	schema := func(n int) []byte {
		var props []string
		for i := range n {
			props = append(props, `"p`+strconv.Itoa(i)+`": {"$ref": "#/$defs/D"}`)
		}
		return []byte(`{"$id": "https://example.com/` + strings.Repeat("x", 8*n) + `", "type": "object", "properties": {` + strings.Join(props, ", ") + `}, "$defs": {"D": {"type": "string"}}}`)
	}
	growth.Linear(t, 2000, func(n int) func() {
		s := schema(n)
		return func() { Compile(s, false) }
	})
}

// A schema without an identifier is not named by any relative reference,
// even one resolving to the address the gateway uses for it internally.
func TestRelativeReferencesFromAnAnonymousSchema(t *testing.T) {
	for _, ref := range []string{"schema.json", "https://input-schema.invalid/schema.json", "schema.json#/properties/q"} {
		shape, _ := Compile([]byte(`{"type": "object", "properties": {"q": {"type": "string"}, "v": {"$ref": "`+ref+`"}}}`), false)
		if got := shape.Mistyped([]byte(`{"v": {}}`)); !strings.Contains(got, "another document") {
			t.Errorf("%s: got %q", ref, got)
		}
	}
}
