package argschema

import (
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/internal/growth"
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
// keys alone, gets its Mcp-Param header from the filled-in call, written as
// MCP 2026-07-28 requires. A default no header can carry is not filled.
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
		shape, warnings := Compile([]byte(schema), false)
		got, filled, err := shape.Fill(json.RawMessage(`{"o": {}}`))
		if c.header == "" {
			if len(filled) != 0 || !strings.Contains(fmt.Sprint(warnings), "header can carry") {
				t.Errorf("%s: filled %v, warnings %v", c.value, filled, warnings)
			}
			continue
		}
		headers, ok := shape.ParamHeaders(got)
		if err != nil || len(filled) != 1 || len(warnings) != 0 || !ok || len(headers) != 1 ||
			headers[0].Name != "Mcp-Param-Region" || headers[0].Value != c.header {
			t.Errorf("%s: filled %v, warnings %v, headers %+v", c.value, filled, warnings, headers)
		}
	}
	// An object default carries the headers of the annotated members it
	// holds, since the upstream reads them from the body.
	shape, _ := Compile([]byte(`{"type": "object", "properties": {"o": {"type": "object", "properties": {"v": {"type": "string", "x-mcp-header": "Region"}, "n": {"type": "integer", "x-mcp-header": "N"}}, "default": {"v": "eu", "n": 3}}}}`), false)
	got, _, _ := shape.Fill(json.RawMessage(`{}`))
	if headers, _ := shape.ParamHeaders(got); len(headers) != 2 || headers[0].Value != "eu" || headers[1].Value != "3" {
		t.Errorf("headers %+v", headers)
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
// share one default: the defaults that fit the budget are checked and every
// one past it is left unfilled with a warning. Counting those warnings
// measures the work exactly, so the test does not depend on how fast the
// machine runs it.
func TestSharedDefaultCheckIsBounded(t *testing.T) {
	const members = 2000
	var props strings.Builder
	for i := range members {
		fmt.Fprintf(&props, `"p%d": {"$ref": "#/$defs/Big"},`, i)
	}
	value := `"` + strings.Repeat("x", 60<<10) + `"`
	schema := `{"type": "object", "properties": {` + props.String() + `"x": {}}, "$defs": {"Big": {"type": "string", "default": ` + value + `}}}`
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, warnings := Compile([]byte(schema), false)
	runtime.ReadMemStats(&after)
	// Checking the budget's worth of defaults allocates a few hundred times
	// the schema's size, since the validator compiles the schema once.
	// Checking every member's copy of the default, as happens when a check
	// runs before the budget is consulted, allocates thousands of times its
	// size.
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1000*uint64(len(schema)) {
		t.Errorf("compiling a %d-byte schema allocated %d bytes", len(schema), allocated)
	}
	for _, w := range warnings {
		// Warnings past the first few are counted in a summary.
		if w.Kind != Unfilled || (w.More == 0 && !strings.Contains(w.Reason, "more defaults than this gateway checks")) {
			t.Errorf("unexpected warning %v", w)
		}
	}
	counts := Count(warnings)
	open, unchecked := counts.Open, counts.Unfilled
	if open != 0 || counts.Refusing != 0 {
		t.Errorf("%d parts left open, want none", open)
	}
	// The defaults checked fit the budget exactly, and the budget is a few
	// times the schema's own size.
	checked := members - unchecked
	if want := checkBudget(len(schema)) / len(value); checked != want || checked*len(value) > 8*len(schema) {
		t.Errorf("checked %d defaults of %d bytes in a %d-byte schema, want %d", checked, len(value), len(schema), want)
	}
	// A larger schema has no default filled in, with one warning for each,
	// so they are counted.
	big := `{"type": "object", "properties": {"a": {"default": 1}, "b": {"default": 2}, "pad": {"description": "` + strings.Repeat("x", maxCheckedSchemaBytes) + `"}}}`
	got, _, warnings := fill(t, big, `{}`)
	if got != `{}` || Count(warnings).Unfilled != 2 || warnings[0].Path != "a" || !strings.Contains(warnings[0].Reason, "larger than") {
		t.Errorf("got %s, warnings %v", got, warnings)
	}
}

// An object default reaching an object the gateway leaves open is filled,
// and its annotated values there get their headers, since annotations are
// found wherever "properties" keys alone reach them.
func TestObjectDefaultsThroughUnreadObjects(t *testing.T) {
	const composed = `{"type": "object", "allOf": [{}], "properties": {"r": {"type": "string", "x-mcp-header": "R"}}}`
	shape, _ := Compile([]byte(`{"type": "object", "properties": {"o": {"type": "object", "properties": {"c": `+composed+`}, "default": {"c": {"r": "eu"}}}}}`), false)
	got, _, _ := shape.Fill(json.RawMessage(`{}`))
	headers, ok := shape.ParamHeaders(got)
	if string(got) != `{"o":{"c":{"r":"eu"}}}` || !ok || len(headers) != 1 || headers[0].Name != "Mcp-Param-R" || headers[0].Value != "eu" {
		t.Errorf("got %s, headers %v %v", got, headers, ok)
	}
	got2, _, _ := fill(t, `{"type": "object", "properties": {"m": {"type": "object", "default": {"k": "v"}}}}`, `{}`)
	if got2 != `{"m":{"k":"v"}}` {
		t.Errorf("no annotations: got %s", got2)
	}
}

// Naming filled members takes the same work at any depth, so a deep call
// on a recursive schema cannot make it grow with the square of the depth.
func TestFillWorkIsLinear(t *testing.T) {
	shape, _ := Compile([]byte(`{"$ref": "#/$defs/N", "$defs": {"N": {"type": "object", "properties": {"n": {"default": 0}, "o": {"$ref": "#/$defs/N"}}}}}`), false)
	growth.Linear(t, 2000, func(depth int) func() {
		args := json.RawMessage(strings.Repeat(`{"o":`, depth) + `{}` + strings.Repeat(`}`, depth))
		return func() {
			_, filled, err := shape.Fill(args)
			if err != nil || len(filled) != depth+1 {
				t.Fatalf("filled %d, %v", len(filled), err)
			}
			for _, f := range filled {
				if len(f.Path) > maxPathBytes+len("…")+maxNameBytes+8 {
					t.Fatalf("path of %d bytes", len(f.Path))
				}
			}
		}
	})
}

// Whether a default holding members its schema does not declare is filled
// depends only on the tool's opt-out: its warning says so, and a tool opted
// out fills it. An object whose own schema refuses those members makes the
// default invalid instead, whatever the opt-out.
func TestUndeclaredMembersInADefaultDependOnTheOptOut(t *testing.T) {
	schema := []byte(`{"type": "object", "properties": {"o": {"type": "object", "properties": {"a": {}}, "default": {"a": 1, "b": 2}}}}`)
	shape, warnings := Compile(schema, false)
	if len(warnings) != 1 || warnings[0].Kind != Unfilled || !strings.Contains(warnings[0].Reason, "when undeclared arguments are refused (the default)") {
		t.Fatalf("warnings %v", warnings)
	}
	if got, _, _ := shape.Fill([]byte(`{}`)); string(got) != `{}` {
		t.Errorf("refusing: got %s", got)
	}
	shape, warnings = Compile(schema, true)
	if got, _, _ := shape.Fill([]byte(`{}`)); len(warnings) != 0 || string(got) != `{"o":{"a":1,"b":2}}` {
		t.Errorf("opted out: got %s, warnings %v", got, warnings)
	}
	// Another reason not to fill the default is reported instead, since
	// opting out would not fill it.
	annotated := []byte(`{"type": "object", "properties": {"o": {"type": "object", "properties": {"r": {"type": "number", "x-mcp-header": "R"}}, "default": {"r": 1.5, "b": 2}}}}`)
	if _, warnings := Compile(annotated, false); len(warnings) != 1 || !strings.Contains(warnings[0].Reason, "header can carry") {
		t.Errorf("annotated: warnings %v", warnings)
	}
	closed := []byte(`{"type": "object", "properties": {"o": {"type": "object", "properties": {"a": {}}, "additionalProperties": false, "default": {"a": 1, "b": 2}}}}`)
	for _, forward := range []bool{false, true} {
		_, warnings := Compile(closed, forward)
		if len(warnings) != 1 || strings.Contains(warnings[0].Reason, "undeclared arguments are refused") {
			t.Errorf("closed by its schema, opted out %v: warnings %v", forward, warnings)
		}
	}
}

// Past the limit, each kind of warning is counted in its own summary, so
// the totals of both kinds stay exact.
func TestWarningsOfBothKindsAreCountedPastTheLimit(t *testing.T) {
	var props strings.Builder
	for i := range 25 {
		fmt.Fprintf(&props, `"open%02d": {"anyOf": [{}]},`, i)
	}
	for i := range 5 {
		fmt.Fprintf(&props, `"mode%d": {"enum": ["fast"], "default": "slow"},`, i)
	}
	_, warnings := Compile([]byte(`{"type": "object", "properties": {`+props.String()+`"x": {}}}`), false)
	if len(warnings) != maxWarnings+2 {
		t.Fatalf("%d warnings: %v", len(warnings), warnings)
	}
	summaries := warnings[maxWarnings:]
	if summaries[0].Kind != Open || summaries[0].More != 5 || summaries[0].Reason != "5 more parts of the schema are left open" ||
		summaries[1].Kind != Unfilled || summaries[1].More != 5 || summaries[1].Reason != "5 more defaults are not filled in" {
		t.Errorf("summaries %+v", summaries)
	}
	if counts := Count(warnings); counts != (Counts{Open: 25, Unfilled: 5}) {
		t.Errorf("counted %+v, want 25 parts left open and 5 defaults not filled in", counts)
	}
}

// Past the limit, the summary of defaults keeps the condition of those not
// filled in only because undeclared arguments are refused.
func TestTheSummaryKeepsTheOptOutCondition(t *testing.T) {
	var props strings.Builder
	for i := range maxWarnings {
		fmt.Fprintf(&props, `"open%02d": {"anyOf": [{}]},`, i)
	}
	props.WriteString(`"mode": {"enum": ["fast"], "default": "slow"},`)
	props.WriteString(`"o": {"type": "object", "properties": {"a": {}}, "default": {"a": 1, "b": 2}}`)
	_, warnings := Compile([]byte(`{"type": "object", "properties": {`+props.String()+`}}`), false)
	last := warnings[len(warnings)-1]
	if last.Kind != Unfilled || last.More != 2 || last.Reason != "2 more defaults are not filled in, 1 of them only when undeclared arguments are refused (the default)" {
		t.Errorf("summary %+v", last)
	}
}

// A default whose Mcp-Param headers would pass the header limits in force
// is still filled in, so rules decide on the value an upstream applying the
// same default would use, and the reviewer is warned that a call leaving it
// out is refused when it is forwarded. The limits in force when a schema is
// compiled apply to the warning, never to what is filled in.
func TestDefaultHeaderTooLong(t *testing.T) {
	schema := func(valueBytes int) string {
		return `{"type": "object", "properties": {"region": {"type": "string", "x-mcp-header": "Region", "default": "` +
			strings.Repeat("u", valueBytes) + `"}}}`
	}
	// The warning names the limits it was checked against, and the calls
	// that carry Mcp-Param headers.
	tooLong := func(warnings []Warning, limits string) bool {
		return len(warnings) == 1 && warnings[0].Path == "region" && warnings[0].Kind == Refusing &&
			warnings[0].Reason == "its default's Mcp-Param headers would pass the "+limits+" header limits, so a call of MCP 2026-07-28 or later that leaves it out is refused"
	}
	// "Mcp-Param-Region: " is 18 bytes of the line.
	limit := DefaultHeaderLimits.Line - 18
	if _, filled, warnings := fill(t, schema(limit), `{}`); len(filled) != 1 || len(warnings) != 0 {
		t.Errorf("a default at the limit: filled %v, warnings %v", filled, warnings)
	}
	got, filled, warnings := fill(t, schema(limit+1), `{}`)
	if len(filled) != 1 || !tooLong(warnings, "default") {
		t.Errorf("a default over the limit: filled %v, warnings %v", filled, warnings)
	}
	// The call it is filled into carries headers the gateway refuses to send.
	shape, _ := Compile([]byte(schema(limit+1)), false)
	headers, ok := shape.ParamHeaders(json.RawMessage(got))
	if !ok || CurrentHeaderLimits().Exceeded(headers) == "" {
		t.Errorf("the filled call's headers fit: %v", headers)
	}
	withHeaderLimits(t, HeaderLimits{Line: 100})
	if _, filled, warnings := fill(t, schema(83), `{}`); len(filled) != 1 || !tooLong(warnings, "configured") {
		t.Errorf("a lowered limit: filled %v, warnings %v", filled, warnings)
	}
	// An object default is checked against the total of the headers it
	// carries.
	withHeaderLimits(t, HeaderLimits{Line: 100, Total: 150})
	_, filled, warnings = fill(t, `{"type": "object", "properties": {"o": {"type": "object", "properties": {
	  "a": {"type": "string", "x-mcp-header": "A"}, "b": {"type": "string", "x-mcp-header": "B"}},
	  "default": {"a": "`+strings.Repeat("u", 70)+`", "b": "`+strings.Repeat("u", 70)+`"}}}}`, `{}`)
	if len(filled) != 1 || len(warnings) != 1 || warnings[0].Kind != Refusing || !strings.Contains(warnings[0].Reason, "would pass the configured header limits") {
		t.Errorf("an object default over the total: filled %v, warnings %v", filled, warnings)
	}
}

// Past the limit, the summary of defaults that refuse calls names the same
// limits and calls as each warning.
func TestTheRefusingSummaryNamesItsLimits(t *testing.T) {
	var props strings.Builder
	for i := range maxWarnings {
		fmt.Fprintf(&props, `"open%02d": {"anyOf": [{}]},`, i)
	}
	props.WriteString(`"region": {"type": "string", "x-mcp-header": "Region", "default": "` + strings.Repeat("u", DefaultHeaderLimits.Line) + `"}`)
	_, warnings := Compile([]byte(`{"type": "object", "properties": {`+props.String()+`}}`), false)
	last := warnings[len(warnings)-1]
	if last.Kind != Refusing || last.More != 1 ||
		last.Reason != "1 more defaults refuse calls of MCP 2026-07-28 or later that leave them out, under the default header limits" {
		t.Errorf("summary %+v", last)
	}
}

// "required" beside a reference to another member's schema does not stop
// that member's own defaults being filled, and a reference back to an
// enclosing schema is checked.
func TestRequiredBesideReferenceToAMember(t *testing.T) {
	got, _, warnings := fill(t, `{"type": "object", "properties": {
	  "own": {"type": "object", "properties": {"a": {"default": 1}}},
	  "strict": {"$ref": "#/properties/own", "required": ["a"]}}}`, `{"own": {}, "strict": {}}`)
	if got != `{"own":{"a":1},"strict":{}}` || len(warnings) != 0 {
		t.Errorf("got %s, warnings %v", got, warnings)
	}
	shape, _ := Compile([]byte(`{"type": "object", "properties": {
	  "own": {"type": "object", "properties": {"x": {"type": "object", "properties": {"back": {"$ref": "#/properties/own"}}}}}}}`), false)
	if got := shape.Undeclared([]byte(`{"own": {"x": {"back": {"x": {"extra": 1}}}}}`)); !strings.Contains(got, `"extra"`) {
		t.Errorf("the reference back to an enclosing schema is not checked: %q", got)
	}
}

// "required" beside a reference to the whole input schema applies to the
// object it names there, not to the input schema's own object, whose
// defaults are still filled.
func TestRequiredBesideRootReference(t *testing.T) {
	got, _, _ := fill(t, `{"type": "object", "properties": {"a": {"default": 1}, "child": {"$ref": "#/$defs/R", "required": ["a"]}}, "$defs": {"R": {"$ref": "#"}}}`, `{}`)
	if got != `{"a":1}` {
		t.Errorf("through another reference: got %s", got)
	}
	const schema = `{"type": "object", "properties": {"a": {"default": 1}, "child": {"$ref": "#", "required": ["a"]}}}`
	for call, want := range map[string]string{`{}`: `{"a":1}`, `{"child": {}}`: `{"child":{},"a":1}`, `{"child": {"child": {}}}`: `{"child":{"child":{}},"a":1}`} {
		got, _, warnings := fill(t, schema, call)
		if got != want || len(warnings) != 0 {
			t.Errorf("%s: got %s, warnings %v", call, got, warnings)
		}
	}
	shape, _ := Compile([]byte(schema), false)
	if got := shape.Undeclared([]byte(`{"child": {"extra": 1}}`)); !strings.Contains(got, `in "child": "extra"`) {
		t.Errorf("got %q", got)
	}
}
