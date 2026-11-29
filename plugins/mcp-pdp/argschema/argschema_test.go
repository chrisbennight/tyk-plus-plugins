package argschema

import (
	"strings"
	"testing"
)

const schema = `{
  "type": "object",
  "properties": {
    "count": {"type": "integer"},
    "options": {"type": "object", "properties": {"mode": {"type": "string"}, "verbose": {"type": "boolean"}}},
    "metadata": {"type": "object"},
    "labels": {"type": "object", "properties": {"team": {"type": "string"}}, "additionalProperties": {"type": "string"}},
    "items": {"type": "array", "items": {"type": "object", "properties": {"k": {}}}},
    "address": {"$ref": "#/$defs/Address"},
    "strict": {"type": "object", "properties": {"x": {}}, "additionalProperties": false},
    "env": {"type": "object", "properties": {}, "patternProperties": {"^X_": {}}}
  },
  "$defs": {"Address": {"type": "object", "properties": {"city": {"type": "string"}}}}
}`

// Objects that declare properties are closed at every level reachable
// through "properties", and the refusal names the undeclared and accepted
// members of each object.
func TestUndeclared(t *testing.T) {
	shape, warnings := Compile([]byte(schema), false)
	if len(warnings) != 0 {
		t.Fatalf("warnings %v", warnings)
	}
	for args, want := range map[string]string{
		`{"count": 1}`:                            "",
		`{"count": 1, "Count": 2}`:                "Arguments the tool does not declare: Count. Arguments it accepts: address, count, env, items, labels, metadata, options, strict.",
		`{"options": {"mode": "a", "Mode": "b"}}`: "Arguments the tool does not declare in options: Mode. Arguments it accepts in options: mode, verbose.",
		`{"extra": 1, "options": {"z": 1}}`: "Arguments the tool does not declare: extra. Arguments it accepts: address, count, env, items, labels, metadata, options, strict. " +
			"Arguments the tool does not declare in options: z. Arguments it accepts in options: mode, verbose.",
		// A map whose keys the author left free stays open.
		`{"metadata": {"anything": 1}}`: "",
		// An object whose additionalProperties is a schema allows more.
		`{"labels": {"team": "a", "owner": "b"}}`: "",
		// Arrays are not followed: only chains of "properties" keys are.
		`{"items": [{"k": 1, "other": 2}]}`: "",
		// A $ref within the schema is followed.
		`{"address": {"city": "x", "zip": "y"}}`: "Arguments the tool does not declare in address: zip. Arguments it accepts in address: city.",
		// Members matching patternProperties are declared.
		`{"env": {"X_A": 1}}`: "",
		`{"env": {"Y": 1}}`:   "Arguments the tool does not declare in env: Y. Arguments it accepts in env: none.",
		// Values that are not objects are left to the upstream to check.
		`{"options": 3}`: "",
		`[1]`:            "",
		``:               "",
	} {
		if got := shape.Undeclared([]byte(args)); got != want {
			t.Errorf("%s:\n got %q\nwant %q", args, got, want)
		}
	}
}

// With the opt-out, only objects the schema itself closes refuse members.
func TestUndeclaredOptedOut(t *testing.T) {
	shape, _ := Compile([]byte(schema), true)
	for args, want := range map[string]string{
		`{"count": 1, "extra": 2}`:             "",
		`{"options": {"z": 1}}`:                "",
		`{"strict": {"x": 1, "y": 2}}`:         "Arguments the tool does not declare in strict: y. Arguments it accepts in strict: x.",
		`{"address": {"city": "x", "zip": 1}}`: "",
	} {
		if got := shape.Undeclared([]byte(args)); got != want {
			t.Errorf("%s:\n got %q\nwant %q", args, got, want)
		}
	}
}

// Objects whose members may be declared in places this package does not
// read stay open, and each such place is reported once as a warning.
func TestComposedSchemasStayOpen(t *testing.T) {
	for _, c := range []struct {
		schema, args, warning string
	}{
		{`{"type": "object", "allOf": [{"properties": {"a": {}}}], "properties": {"b": {}}}`, `{"c": 1}`, `"allOf"`},
		{`{"type": "object", "properties": {"o": {"anyOf": [{"properties": {"a": {}}}]}}}`, `{"o": {"c": 1}}`, `o: "anyOf"`},
		{`{"type": "object", "properties": {"o": {"oneOf": [{}]}}}`, `{"o": {"c": 1}}`, `o: "oneOf"`},
		{`{"type": "object", "properties": {"o": {"type": "object", "properties": {"a": {}}, "unevaluatedProperties": false}}}`, `{"o": {"c": 1}}`, `o: "unevaluatedProperties"`},
		{`{"type": "object", "properties": {"o": {"if": {}, "then": {}}}}`, `{"o": {"c": 1}}`, `o: "if"`},
		{`{"type": "object", "properties": {"o": {"$ref": "other.json#/A"}}}`, `{"o": {"c": 1}}`, `not within this schema`},
		{`{"type": "object", "properties": {"o": {"$ref": "#/$defs/Missing"}}}`, `{"o": {"c": 1}}`, `does not name an object schema`},
		{`{"type": "object", "properties": {"o": {"$ref": "#/$defs/A", "properties": {"b": {}}}}, "$defs": {"A": {"properties": {"a": {}}}}}`, `{"o": {"c": 1}}`, `"$ref" beside "properties"`},
		{`{"type": "object", "properties": {"o": {"properties": {}, "patternProperties": {"^(?=a)": {}}}}}`, `{"o": {"c": 1}}`, `cannot be read here`},
		{`[]`, `{"c": 1}`, `not a JSON object`},
	} {
		shape, warnings := Compile([]byte(c.schema), false)
		if got := shape.Undeclared([]byte(c.args)); got != "" {
			t.Errorf("%s: refused %q", c.schema, got)
		}
		if len(warnings) != 1 || !strings.Contains(warnings[0].String(), c.warning) {
			t.Errorf("%s: warnings %v, want one containing %q", c.schema, warnings, c.warning)
		}
	}
}

// A recursive schema is closed down to its first repetition and open below,
// without a warning or an endless walk.
func TestRecursiveReference(t *testing.T) {
	shape, warnings := Compile([]byte(`{"type": "object", "properties": {"node": {"$ref": "#/$defs/Node"}},
	  "$defs": {"Node": {"type": "object", "properties": {"name": {}, "child": {"$ref": "#/$defs/Node"}}}}}`), false)
	if len(warnings) != 0 {
		t.Fatalf("warnings %v", warnings)
	}
	if got := shape.Undeclared([]byte(`{"node": {"name": "a", "x": 1, "child": {"name": "b", "y": 2}}}`)); got !=
		"Arguments the tool does not declare in node: x. Arguments it accepts in node: child, name." {
		t.Errorf("got %q", got)
	}
}

// JSON Pointer escapes in a reference are decoded (RFC 6901).
func TestReferencePointerEscapes(t *testing.T) {
	shape, warnings := Compile([]byte(`{"type": "object", "properties": {"o": {"$ref": "#/$defs/a~1b~0c"}},
	  "$defs": {"a/b~c": {"properties": {"k": {}}}}}`), false)
	if len(warnings) != 0 {
		t.Fatalf("warnings %v", warnings)
	}
	if got := shape.Undeclared([]byte(`{"o": {"z": 1}}`)); !strings.Contains(got, "in o: z.") {
		t.Errorf("got %q", got)
	}
}
