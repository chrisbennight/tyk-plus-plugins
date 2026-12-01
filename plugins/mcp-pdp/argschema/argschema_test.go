package argschema

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/internal/growth"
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
	if len(warnings) != 1 || !strings.Contains(warnings[0].String(), `env: "patternProperties"`) {
		t.Fatalf("warnings %v", warnings)
	}
	for args, want := range map[string]string{
		`{"count": 1}`:                            "",
		`{"count": 1, "Count": 2}`:                "Arguments the tool does not declare: \"Count\". Arguments it accepts: \"address\", \"count\", \"env\", \"items\", \"labels\", \"metadata\", \"options\", \"strict\".",
		`{"options": {"mode": "a", "Mode": "b"}}`: "Arguments the tool does not declare in \"options\": \"Mode\". Arguments it accepts in \"options\": \"mode\", \"verbose\".",
		`{"extra": 1, "options": {"z": 1}}`: "Arguments the tool does not declare in \"options\": \"z\". Arguments it accepts in \"options\": \"mode\", \"verbose\". " +
			"Arguments the tool does not declare: \"extra\". Arguments it accepts: \"address\", \"count\", \"env\", \"items\", \"labels\", \"metadata\", \"options\", \"strict\".",
		// A map whose keys the author left free stays open.
		`{"metadata": {"anything": 1}}`: "",
		// An object whose additionalProperties is a schema allows more.
		`{"labels": {"team": "a", "owner": "b"}}`: "",
		// Arrays are not followed: only chains of "properties" keys are.
		`{"items": [{"k": 1, "other": 2}]}`: "",
		// A $ref within the schema is followed.
		`{"address": {"city": "x", "zip": "y"}}`: "Arguments the tool does not declare in \"address\": \"zip\". Arguments it accepts in \"address\": \"city\".",
		// Objects with patternProperties stay open: JSON Schema patterns are
		// ECMA-262 expressions, which Go's regexp does not match the same way.
		`{"env": {"X_A": 1}}`: "",
		`{"env": {"Y": 1}}`:   "",
		// Values that are not objects have nothing undeclared; Mistyped
		// refuses those whose type the schema does not allow.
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
		`{"strict": {"x": 1, "y": 2}}`:         "Arguments the tool does not declare in \"strict\": \"y\". Arguments it accepts in \"strict\": \"x\".",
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
		{`{"type": "object", "properties": {"o": {"$ref": "other.json#/A"}}}`, `{"o": {"c": 1}}`, `in another document`},
		{`{"type": "object", "properties": {"o": {"$ref": "#anchor"}}}`, `{"o": {"c": 1}}`, `not within this schema`},
		{`{"type": "object", "properties": {"o": {"$ref": "#/$defs/Missing"}}}`, `{"o": {"c": 1}}`, `does not name a schema this gateway can follow`},
		{`{"type": "object", "properties": {"o": {"$ref": "#/$defs/A", "properties": {"b": {}}}}, "$defs": {"A": {"properties": {"a": {}}}}}`, `{"o": {"c": 1}}`, `"$ref" beside "properties"`},
		{`{"type": "object", "properties": {"o": {"properties": {}, "patternProperties": {"^a": {}}}}}`, `{"o": {"c": 1}}`, `regular expressions`},
		// Composition beside a reference builds more than the target.
		{`{"type": "object", "properties": {"o": {"$ref": "#/$defs/A", "allOf": [{"properties": {"b": {}}}]}}, "$defs": {"A": {"properties": {"a": {}}}}}`, `{"o": {"b": 1}}`, `o: "allOf"`},
		// A nested $id starts another schema resource.
		{`{"type": "object", "properties": {"o": {"$id": "https://x.example/o", "properties": {"a": {}}}}}`, `{"o": {"c": 1}}`, `o: "$id"`},
		{`{"type": "object", "properties": {"o": {"$ref": "#/$defs/A"}}, "$defs": {"A": {"$id": "https://x.example/a", "properties": {"a": {}}}}}`, `{"o": {"c": 1}}`, `#/$defs/A: `},
		{`[]`, `{"c": 1}`, `not a JSON object`},
		// Draft-07 dependencies may hold schemas declaring more members.
		{`{"type": "object", "properties": {"o": {"properties": {"a": {}}, "dependencies": {"a": {"properties": {"b": {}}}}}}}`, `{"o": {"a": 1, "b": 2}}`, `o: "dependencies"`},
		// A name holding a separator is quoted, so it cannot read as a path.
		{`{"type": "object", "properties": {"a.b": {"allOf": [{}]}}}`, `{"a.b": {"c": 1}}`, `"a.b": "allOf"`},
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

// Draft-07 dependencies listing only required names declare no members, so
// the object stays closed.
func TestRequiredDependenciesStayClosed(t *testing.T) {
	shape, warnings := Compile([]byte(`{"type": "object", "properties": {"a": {}}, "dependencies": {"a": ["a"]}}`), false)
	if len(warnings) != 0 {
		t.Errorf("warnings %v", warnings)
	}
	if got := shape.Undeclared([]byte(`{"a": 1, "b": 2}`)); !strings.Contains(got, `"b"`) {
		t.Errorf("got %q", got)
	}
}

// A recursive schema is closed at every depth, without a warning or an
// endless walk.
func TestRecursiveReference(t *testing.T) {
	shape, warnings := Compile([]byte(`{"type": "object", "properties": {"node": {"$ref": "#/$defs/Node"}},
	  "$defs": {"Node": {"type": "object", "properties": {"name": {}, "child": {"$ref": "#/$defs/Node"}}}}}`), false)
	if len(warnings) != 0 {
		t.Fatalf("warnings %v", warnings)
	}
	if got := shape.Undeclared([]byte(`{"node": {"name": "a", "x": 1, "child": {"name": "b", "y": 2}}}`)); got !=
		"Arguments the tool does not declare in \"node\".\"child\": \"y\". Arguments it accepts in \"node\".\"child\": \"child\", \"name\". "+
			"Arguments the tool does not declare in \"node\": \"x\". Arguments it accepts in \"node\": \"child\", \"name\"." {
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
	if got := shape.Undeclared([]byte(`{"o": {"z": 1}}`)); !strings.Contains(got, `in "o": "z".`) {
		t.Errorf("got %q", got)
	}
}

// References are URI fragments: they are percent-decoded, and may step
// through arrays of subschemas.
func TestReferenceFragments(t *testing.T) {
	for _, c := range []struct{ schema, args string }{
		{`{"type": "object", "properties": {"o": {"$ref": "#/$defs/a%20b"}}, "$defs": {"a b": {"properties": {"k": {}}}}}`, `{"o": {"z": 1}}`},
		{`{"type": "object", "properties": {"o": {"$ref": "#/$defs/list/1"}}, "$defs": {"list": [{}, {"properties": {"k": {}}}]}}`, `{"o": {"z": 1}}`},
	} {
		shape, warnings := Compile([]byte(c.schema), false)
		if len(warnings) != 0 {
			t.Errorf("%s: warnings %v", c.schema, warnings)
		}
		if got := shape.Undeclared([]byte(c.args)); !strings.Contains(got, `in "o": "z".`) {
			t.Errorf("%s: got %q", c.schema, got)
		}
	}
}

// A target shared by many references is compiled once, so a small schema
// whose definitions each refer twice to the next one compiles quickly
// rather than in time exponential in its depth.
func TestSharedReferencesCompileOnce(t *testing.T) {
	var b strings.Builder
	const depth = 60
	b.WriteString(`{"type": "object", "properties": {"root": {"$ref": "#/$defs/d0"}}, "$defs": {`)
	for i := range depth {
		if i > 0 {
			b.WriteString(",")
		}
		next := fmt.Sprintf(`{"$ref": "#/$defs/d%d"}`, i+1)
		if i == depth-1 {
			next = `{"type": "string"}`
		}
		fmt.Fprintf(&b, `"d%d": {"type": "object", "properties": {"a": %s, "b": %s}}`, i, next, next)
	}
	b.WriteString(`}}`)
	done := make(chan *Shape, 1)
	go func() {
		shape, _ := Compile([]byte(b.String()), false)
		done <- shape
	}()
	select {
	case shape := <-done:
		if got := shape.Undeclared([]byte(`{"root": {"a": {"b": {"x": 1}}}}`)); !strings.Contains(got, `in "root"."a"."b": "x".`) {
			t.Errorf("got %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("compiling a schema with shared references took more than 5 seconds")
	}
}

// Mutually recursive definitions are closed whichever root property is read
// first.
func TestMutualRecursionIsClosedInEveryOrder(t *testing.T) {
	shape, warnings := Compile([]byte(`{"type": "object", "properties": {"a": {"$ref": "#/$defs/A"}, "b": {"$ref": "#/$defs/B"}},
	  "$defs": {"A": {"type": "object", "properties": {"b": {"$ref": "#/$defs/B"}}}, "B": {"type": "object", "properties": {"a": {"$ref": "#/$defs/A"}}}}}`), false)
	if len(warnings) != 0 {
		t.Fatalf("warnings %v", warnings)
	}
	for args, want := range map[string]string{
		`{"a": {"b": {"a": {"z": 1}}}}`: `in "a"."b"."a": "z".`,
		`{"b": {"a": {"b": {"z": 1}}}}`: `in "b"."a"."b": "z".`,
	} {
		if got := shape.Undeclared([]byte(args)); !strings.Contains(got, want) {
			t.Errorf("%s: got %q", args, got)
		}
	}
}

// A definition shared by several properties is reported once, at its place
// in the schema.
func TestSharedDefinitionWarnsOnce(t *testing.T) {
	_, warnings := Compile([]byte(`{"type": "object", "properties": {"x": {"$ref": "#/$defs/U"}, "y": {"$ref": "#/$defs/U"}},
	  "$defs": {"U": {"anyOf": [{}]}}}`), false)
	if len(warnings) != 1 || warnings[0].Path != "#/$defs/U" {
		t.Fatalf("warnings %v", warnings)
	}
}

// The refusal message stays small however many objects and names a call
// repeats, and checking deeply nested arguments is linear in their size.
func TestRefusalIsBounded(t *testing.T) {
	var props strings.Builder
	for i := range 500 {
		if i > 0 {
			props.WriteString(",")
		}
		fmt.Fprintf(&props, `"p%d": {}`, i)
	}
	shape, _ := Compile([]byte(`{"type": "object", "properties": {"n": {"$ref": "#/$defs/N"}},
	  "$defs": {"N": {"type": "object", "properties": {"n": {"$ref": "#/$defs/N"}, `+props.String()+`}}}}`), false)
	nested := func(depth int) []byte {
		return []byte(`{"n": ` + strings.Repeat(`{"extra": 1, "n": `, depth) + `{}` + strings.Repeat(`}`, depth) + `}`)
	}
	const depth = 5000
	got := shape.Undeclared(nested(depth))
	if len(got) > 32<<10 || !strings.Contains(got, "Further arguments were not checked.") || !strings.Contains(got, " and 481 more") || !strings.Contains(got, `in ….`) {
		t.Fatalf("message of %d bytes: %.300s", len(got), got)
	}
	growth.Linear(t, depth/4, func(depth int) func() {
		args := nested(depth)
		return func() { shape.Undeclared(args) }
	})
}

// A reference that only names another reference is an alias: every alias
// shares the final schema's object, so a recursive schema reached through
// one is closed too.
func TestReferenceAliasesShareTheirTarget(t *testing.T) {
	shape, warnings := Compile([]byte(`{"type": "object", "properties": {"x": {"$ref": "#/$defs/A"}},
	  "$defs": {"A": {"$ref": "#/$defs/B"}, "B": {"type": "object", "properties": {"a": {"$ref": "#/$defs/A"}}}}}`), false)
	if len(warnings) != 0 {
		t.Fatalf("warnings %v", warnings)
	}
	if got := shape.Undeclared([]byte(`{"x": {"a": {"a": {"z": 1}}}}`)); !strings.Contains(got, `in "x"."a"."a": "z".`) {
		t.Errorf("got %q", got)
	}
}

// A definition named "$id" in $defs is a name, not a schema resource, so
// references through $defs still resolve.
func TestDefinitionNamedID(t *testing.T) {
	shape, warnings := Compile([]byte(`{"type": "object", "properties": {"o": {"$ref": "#/$defs/A"}},
	  "$defs": {"$id": {"type": "string"}, "A": {"type": "object", "properties": {"k": {}}}}}`), false)
	if len(warnings) != 0 {
		t.Fatalf("warnings %v", warnings)
	}
	if got := shape.Undeclared([]byte(`{"o": {"z": 1}}`)); !strings.Contains(got, `in "o": "z".`) {
		t.Errorf("got %q", got)
	}
}

// An alias carrying an annotation beside its reference, inside a recursive
// schema, stands for its target too, so the branch it names is closed.
func TestAnnotatedRecursiveAlias(t *testing.T) {
	shape, warnings := Compile([]byte(`{"type": "object", "properties": {"x": {"$ref": "#/$defs/A"}},
	  "$defs": {"A": {"$ref": "#/$defs/B", "description": "an alias"}, "B": {"type": "object", "properties": {"a": {"$ref": "#/$defs/A"}}}}}`), false)
	if len(warnings) != 0 {
		t.Fatalf("warnings %v", warnings)
	}
	for _, args := range []string{`{"x": {"z": 1}}`, `{"x": {"a": {"a": {"z": 1}}}}`} {
		if got := shape.Undeclared([]byte(args)); !strings.Contains(got, `: "z".`) {
			t.Errorf("%s: got %q", args, got)
		}
	}
}

// A chain of references that loops back on itself stands for no schema,
// and is left open rather than looping.
func TestReferenceLoopIsOpen(t *testing.T) {
	shape, warnings := Compile([]byte(`{"type": "object", "properties": {"x": {"$ref": "#/$defs/A"}},
	  "$defs": {"A": {"$ref": "#/$defs/B"}, "B": {"$ref": "#/$defs/A"}}}`), false)
	if got := shape.Undeclared([]byte(`{"x": {"z": 1}}`)); got != "" {
		t.Errorf("got %q", got)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0].Reason, "loops back on itself") || !strings.HasPrefix(warnings[0].Path, "#/$defs/") {
		t.Errorf("warnings %v", warnings)
	}
}

// Schemas nested deeper than maxDepth are left open below that depth, with
// a warning, so a deeply nested definition stays cheap to compile.
func TestDeepSchemaIsBounded(t *testing.T) {
	nested := func(depth int) []byte {
		return []byte(`{"type": "object", "properties": {"a": ` + strings.Repeat(`{"type": "object", "properties": {"a": `, depth) + `{}` + strings.Repeat(`}}`, depth) + `}}`)
	}
	const depth = 3000
	shape, warnings := Compile(nested(depth), false)
	if len(warnings) != 1 || !strings.Contains(warnings[0].Reason, "nests more than") {
		t.Fatalf("warnings %v", warnings)
	}
	if got := shape.Undeclared([]byte(`{"z": 1}`)); !strings.Contains(got, `"z"`) {
		t.Errorf("the top level is no longer closed: %q", got)
	}
	// The schema is still read in full below the depth limit, in work
	// proportional to its size.
	growth.Linear(t, depth/4, func(depth int) func() {
		schema := nested(depth)
		return func() { Compile(schema, false) }
	})
}

// A null "properties" is not a declaration: the object stays open, with a
// warning, rather than refusing every member.
func TestNullPropertiesIsOpen(t *testing.T) {
	shape, warnings := Compile([]byte(`{"type": "object", "properties": {"o": {"type": "object", "properties": null}}}`), false)
	if len(warnings) != 1 || !strings.Contains(warnings[0].String(), `o: "properties" is not an object`) {
		t.Fatalf("warnings %v", warnings)
	}
	if got := shape.Undeclared([]byte(`{"o": {"z": 1}}`)); got != "" {
		t.Errorf("got %q", got)
	}
}

// Every spelling of one pointer shares one compiled target, so a shared
// target is compiled, and warned about, once.
func TestPointerSpellingsShareOneTarget(t *testing.T) {
	_, warnings := Compile([]byte(`{"type": "object", "properties": {"x": {"$ref": "#/$defs/a b"}, "y": {"$ref": "#/$defs/a%20b"}},
	  "$defs": {"a b": {"anyOf": [{}]}}}`), false)
	if len(warnings) != 1 {
		t.Fatalf("warnings %v", warnings)
	}
}

// References into one large array index it without decoding it again.
func TestManyReferencesIntoOneArray(t *testing.T) {
	build := func(n int) []byte {
		var props, items strings.Builder
		for i := range n {
			if i > 0 {
				props.WriteString(",")
				items.WriteString(",")
			}
			fmt.Fprintf(&props, `"p%d": {"$ref": "#/$defs/list/%d"}`, i, i)
			fmt.Fprintf(&items, `{"type": "object", "properties": {"k%d": {}}}`, i)
		}
		return []byte(`{"type": "object", "properties": {` + props.String() + `}, "$defs": {"list": [` + items.String() + `]}}`)
	}
	const n = 5000
	shape, warnings := Compile(build(n), false)
	if len(warnings) != 0 {
		t.Fatalf("warnings %v", warnings)
	}
	if got := shape.Undeclared([]byte(`{"p4999": {"z": 1}}`)); !strings.Contains(got, `in "p4999": "z".`) {
		t.Errorf("got %q", got)
	}
	growth.Linear(t, n/4, func(n int) func() {
		schema := build(n)
		return func() { Compile(schema, false) }
	})
}

// A definition first reached at the depth limit is still compiled in full,
// since each target counts depth from itself, so a shallow use stays
// checked.
func TestDeepFirstReferenceStaysChecked(t *testing.T) {
	deep := strings.Repeat(`{"type": "object", "properties": {"a": `, maxDepth) + `{"$ref": "#/$defs/T"}` + strings.Repeat(`}}`, maxDepth)
	shape, _ := Compile([]byte(`{"type": "object", "properties": {"a": `+deep+`, "z": {"$ref": "#/$defs/T"}},
	  "$defs": {"T": {"type": "object", "properties": {"k": {}}}}}`), false)
	if got := shape.Undeclared([]byte(`{"z": {"q": 1}}`)); !strings.Contains(got, `in "z": "q".`) {
		t.Errorf("got %q", got)
	}
}

// A definition with many open parts, nested deep under long names, gets a
// bounded list of short warnings.
func TestWarningsAreBounded(t *testing.T) {
	long := strings.Repeat("n", 10000)
	var props strings.Builder
	for i := range 200 {
		if i > 0 {
			props.WriteString(",")
		}
		fmt.Fprintf(&props, `"%s%d": {"anyOf": [{}]}`, long, i)
	}
	nested := strings.Repeat(`{"type": "object", "properties": {"`+long+`": `, 40) + `{"type": "object", "properties": {` + props.String() + `}}` + strings.Repeat(`}}`, 40)
	_, warnings := Compile([]byte(`{"type": "object", "properties": {"a": `+nested+`}}`), false)
	if last := warnings[len(warnings)-1]; len(warnings) != maxWarnings+1 || last.Kind != Open || last.More == 0 ||
		!strings.Contains(last.Reason, "more parts of the schema are left open") {
		t.Fatalf("%d warnings, last %v", len(warnings), last)
	}
	if counts := Count(warnings); counts != (Counts{Open: 200}) {
		t.Errorf("counted %+v, want 200 parts left open", counts)
	}
	for _, w := range warnings {
		if len(w.Path) > maxPathBytes+8 {
			t.Fatalf("a warning path of %d bytes", len(w.Path))
		}
	}
}

// The pointer tokens ["$defs", "a\x00b"] and ["$defs", "a", "b"] are
// different pointers, and compile separately.
func TestReferenceKeysDoNotCollide(t *testing.T) {
	shape, _ := Compile([]byte(`{"type": "object", "properties": {"x": {"$ref": "#/$defs/a%00b"}, "y": {"$ref": "#/$defs/a/b"}},
	  "$defs": {"a\u0000b": {"type": "object", "properties": {"k": {}}}, "a": {"b": {"type": "object", "properties": {"m": {}}}}}}`), false)
	if got := shape.Undeclared([]byte(`{"y": {"m": 1}}`)); got != "" {
		t.Errorf("y: got %q", got)
	}
	if got := shape.Undeclared([]byte(`{"x": {"k": 1}}`)); got != "" {
		t.Errorf("x: got %q", got)
	}
}

// Many references leading into one loop are resolved in linear time, and
// the loop is reported once.
func TestManyReferencesIntoOneLoop(t *testing.T) {
	build := func(n int) []byte {
		var props, defs strings.Builder
		for i := range n {
			if i > 0 {
				props.WriteString(",")
			}
			fmt.Fprintf(&props, `"p%d": {"$ref": "#/$defs/R%d"}`, i, i)
			fmt.Fprintf(&defs, `"R%d": {"$ref": "#/$defs/R%d"},`, i, i+1)
		}
		fmt.Fprintf(&defs, `"R%d": {"$ref": "#/$defs/L1"}, "L1": {"$ref": "#/$defs/L2"}, "L2": {"$ref": "#/$defs/L1"}`, n)
		return []byte(`{"type": "object", "properties": {` + props.String() + `}, "$defs": {` + defs.String() + `}}`)
	}
	const n = 20000
	shape, warnings := Compile(build(n), false)
	if len(warnings) != 1 || !strings.Contains(warnings[0].Reason, "loops back on itself") {
		t.Fatalf("warnings %v", warnings)
	}
	if got := shape.Undeclared([]byte(`{"p0": {"z": 1}}`)); got != "" {
		t.Errorf("got %q", got)
	}
	growth.Linear(t, n/4, func(n int) func() {
		schema := build(n)
		return func() { Compile(schema, false) }
	})
}

// A reference to the input schema itself, as Zod writes a recursive root,
// and one through the schema's own absolute URI close the objects they name
// as "#/..." references do. One to an anchor or another schema resource is
// left open, and the warning says so.
func TestRootAndAbsoluteReferencesClose(t *testing.T) {
	shape, warnings := Compile([]byte(`{"type": "object", "properties": {"name": {"type": "string"}, "friend": {"$ref": "#"}}, "required": ["name"], "additionalProperties": false}`), false)
	if len(warnings) != 0 {
		t.Errorf("warnings %v", warnings)
	}
	if got := shape.Undeclared([]byte(`{"name": "a", "friend": {"name": "b", "friend": {"extra": 1}}}`)); !strings.Contains(got, `in "friend"."friend": "extra"`) {
		t.Errorf("recursive root: got %q", got)
	}
	shape, warnings = Compile([]byte(`{"$id": "https://example.com/tool.json", "type": "object", "properties": {
	  "a": {"$ref": "https://example.com/tool.json#/$defs/A"}, "b": {"$ref": "#b"}},
	  "$defs": {"A": {"type": "object", "properties": {"k": {}}}, "B": {"$anchor": "b", "type": "object", "properties": {"k": {}}}}}`), false)
	if got := shape.Undeclared([]byte(`{"a": {"extra": 1}}`)); !strings.Contains(got, `in "a": "extra"`) {
		t.Errorf("absolute: got %q", got)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0].Reason, "names an anchor or another schema resource") {
		t.Errorf("warnings %v", warnings)
	}
}

// References to places nested within other members' schemas, as generators
// write them for reused types (such as "#/properties/a/properties/b"), share
// the objects compiled below those places, so compiling takes work in
// proportion to the schema, not to the references times the shared part.
func TestNestedReferencesShareObjects(t *testing.T) {
	schema := func(n int) []byte {
		k := min(int(math.Sqrt(float64(n))), maxDepth-4)
		var members []string
		for i := range n {
			members = append(members, `"m`+strconv.Itoa(i)+`": {"type": "string"}`)
		}
		nested := `{"type": "object", "properties": {` + strings.Join(members, ", ") + `}}`
		var props []string
		for i := range k {
			nested = `{"type": "object", "properties": {"n": ` + nested + `}}`
			props = append(props, `"p`+strconv.Itoa(i)+`": {"$ref": "#/properties/root`+strings.Repeat("/properties/n", i)+`"}`)
		}
		return []byte(`{"type": "object", "properties": {"root": ` + nested + `, ` + strings.Join(props, ", ") + `}}`)
	}
	shape, _ := Compile(schema(100), false)
	if got := shape.Undeclared([]byte(`{"p3": {"n": {"zz": 1}}}`)); !strings.Contains(got, `"zz"`) {
		t.Fatalf("got %q", got)
	}
	place := shape.root.properties["root"]
	for range 3 {
		place = place.properties["n"]
	}
	// The target's own object belongs to the references, since "required"
	// beside one applies to it; everything below it is shared.
	if got := shape.root.properties["p3"].target(); got == place || got.properties["n"] != place.properties["n"] {
		t.Error("the reference compiled the places below its target again rather than sharing them")
	}
	growth.Linear(t, 2000, func(n int) func() {
		s := schema(n)
		return func() { Compile(s, false) }
	})
}

// In drafts 3 and 4 "id" starts a schema resource, which the
// undeclared-argument check leaves open as it does one started by "$id".
func TestLegacyIDStartsAResource(t *testing.T) {
	_, warnings := Compile([]byte(`{"$schema": "http://json-schema.org/draft-04/schema#", "type": "object", "properties": {
	  "o": {"id": "https://example.com/o.json", "type": "object", "properties": {"k": {}}}}}`), false)
	if len(warnings) != 1 || !strings.Contains(warnings[0].String(), `o: "id" starts another schema resource`) {
		t.Errorf("warnings %v", warnings)
	}
}

// A reference to the whole schema, compiled before another member, does not
// hide that member's warnings.
func TestRootReferenceKeepsWarnings(t *testing.T) {
	_, warnings := Compile([]byte(`{"type": "object", "properties": {"a": {"$ref": "#"}, "b": {"type": "object", "anyOf": [{}], "properties": {"k": {}}}}}`), false)
	if len(warnings) != 1 || !strings.HasPrefix(warnings[0].String(), `b: "anyOf"`) {
		t.Errorf("warnings %v", warnings)
	}
}

// An empty reference names the document holding it, as "#" does, in a
// schema without an identifier too.
func TestEmptyReferenceIsTheRoot(t *testing.T) {
	shape, warnings := Compile([]byte(`{"type": "object", "properties": {"name": {"type": "string"}, "next": {"$ref": ""}}}`), false)
	if len(warnings) != 0 {
		t.Errorf("warnings %v", warnings)
	}
	if got := shape.Mistyped([]byte(`{"next": {"name": "x"}}`)); got != "" {
		t.Errorf("mistyped: %q", got)
	}
	if got := shape.Undeclared([]byte(`{"next": {"extra": 1}}`)); !strings.Contains(got, `in "next": "extra"`) {
		t.Errorf("undeclared: %q", got)
	}
}

// A reference to the whole schema, reached before a reference whose target
// is left open, does not hide that target's warning.
func TestRootReferenceKeepsReferenceWarnings(t *testing.T) {
	_, warnings := Compile([]byte(`{"type": "object", "properties": {"a": {"$ref": "#"}, "b": {"$ref": "#/$defs/P"}},
	  "$defs": {"P": {"type": "object", "patternProperties": {"^x": {}}}}}`), false)
	if len(warnings) != 1 || !strings.Contains(warnings[0].String(), `"patternProperties"`) {
		t.Errorf("warnings %v", warnings)
	}
}
