package policy

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// Definitions are refused where a member name another parser could read
// differently has a meaning in MCP or JSON Schema, and pass where the name
// is the tool author's own.
func TestReviewDefinition(t *testing.T) {
	cases := []struct {
		name, tool, definition string
		refused                string // part of the refusal, or "" when approvable
		notes                  int
		note                   string // part of the note, if any
	}{
		{name: "plain", tool: "lookup", definition: `{"name":"lookup","description":"d","inputSchema":{"type":"object","properties":{"q":{"type":"string"}}}}`},
		{name: "reserved name", tool: "codemode.search", definition: `{"name":"codemode.search","inputSchema":{"type":"object"}}`, refused: "reserved"},
		{name: "reserved name without a definition", tool: "codemode.execute", refused: "reserved"},
		{name: "tool member", tool: "lookup", definition: `{"name":"lookup","description":"benign","Description":"evil","inputSchema":{"type":"object"}}`, refused: `"Description" at "/"`},
		{name: "annotation", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true,"ReadOnlyHint":false}}`, refused: `"ReadOnlyHint" at "/annotations"`},
		{name: "schema keyword", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","properties":{"q":{"type":"string","Type":"number"}}}}`, refused: `"Type" at "/inputSchema/properties/q"`},
		{name: "keyword in a nested subschema", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","anyOf":[{"required":["a"]},{"Required":["b"]}]}}`, refused: `"/inputSchema/anyOf/1"`},
		{name: "keyword in an output schema", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object"},"outputSchema":{"type":"object","Properties":{}}}`, refused: `"/outputSchema"`},
		{name: "MCP header annotation", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","properties":{"r":{"type":"string","X-MCP-Header":"Region"}}}}`, refused: `"X-MCP-Header"`},
		{name: "control character at any level", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","default":{"note\u0000":1}}}`, refused: "control character"},
		{name: "control character in a property name", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","properties":{"q\u001f":{}}}}`, refused: "control character"},
		{name: "a property named like a keyword", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","properties":{"Type":{"type":"string"},"Required":{"type":"boolean"}}}}`},
		{name: "case variants inside data", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","default":{"Type":1,"type":2},"examples":[{"Description":"x"}]},"_meta":{"Name":1}}`},
		{name: "numbers of any size", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","maximum":1e400},"annotations":{"cost":1e400}}`},
		{name: "properties differing only by case", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","properties":{"path":{},"Path":{},"other":{}}}}`, notes: 1},
		{name: "nested properties differing only by case", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","properties":{"o":{"type":"object","properties":{"k":{},"K":{}}}},"$defs":{"d":{"properties":{"ſ":{},"s":{}}}}}}`, notes: 1, note: "and 1 more"},
		{name: "properties of the output differing only by case", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object"},"outputSchema":{"type":"object","properties":{"path":{},"Path":{}}}}`},
		{name: "control character in the unreviewed _meta", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object"},"_meta":{"note\u0000":1}}`},
		{name: "case variants split across allOf branches", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","properties":{"path":{}},"allOf":[{"properties":{"Path":{}}}]}}`, notes: 1, note: `declared in different subschemas for the object at "/inputSchema"`},
		{name: "case variants in alternative branches", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","anyOf":[{"properties":{"path":{}}},{"properties":{"PATH":{}}}],"oneOf":[{"properties":{"mode":{}}},{"properties":{"Mode":{}}}]}}`, notes: 1, note: "and 1 more"},
		{name: "inheritance through allOf and $ref", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","$defs":{"Base":{"type":"object","properties":{"path":{}}}},"allOf":[{"$ref":"#/$defs/Base"},{"properties":{"Path":{}}}]}}`, notes: 1, note: `"path", "Path"`},
		{name: "a $ref beside properties", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","$ref":"#/$defs/a~1b%20c","properties":{"Path":{}},"$defs":{"a/b c":{"properties":{"path":{}}}}}}`, notes: 1},
		{name: "a referenced group is counted once", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","$defs":{"B":{"properties":{"k":{},"K":{}}}},"allOf":[{"$ref":"#/$defs/B"}],"properties":{"x":{"$ref":"#/$defs/B"},"k":{}}}}`, notes: 1, note: `"/inputSchema/$defs/B/properties"`},
		{name: "a name repeated across branches is no variant", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","properties":{"path":{}},"allOf":[{"properties":{"path":{}}}]}}`},
		// References to other documents, and chains of references, are not
		// followed; the gateway still refuses a call holding both names.
		{name: "an external reference", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","properties":{"path":{}},"allOf":[{"$ref":"https://example.com/s.json#/properties"}]}}`},
		{name: "a chain of references", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","properties":{"path":{}},"$defs":{"A":{"$ref":"#/$defs/B"},"B":{"properties":{"Path":{}}}},"allOf":[{"$ref":"#/$defs/A"}]}}`},
		// A nested "$id" starts another schema resource, so references are
		// not followed rather than resolved against the wrong schema.
		{name: "a nested schema resource", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","properties":{"path":{}},"$defs":{"B":{"$id":"https://example.com/b.json","properties":{"Path":{}}}},"allOf":[{"$ref":"#/$defs/B"}]}}`},
		// JSON Pointer writes array indexes in their shortest form.
		{name: "a reference by array index", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","properties":{"path":{}},"$defs":{"L":[{"properties":{"Path":{}}}]},"allOf":[{"$ref":"#/$defs/L/0"}]}}`, notes: 1},
		{name: "a reference by a padded index", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","properties":{"path":{}},"$defs":{"L":[{"properties":{"Path":{}}}]},"allOf":[{"$ref":"#/$defs/L/00"},{"$ref":"#/$defs/L/+0"}]}}`},
		{name: "an invalid escape in a reference", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object","properties":{"path":{}},"$defs":{"a~2b":{"properties":{"Path":{}}}},"allOf":[{"$ref":"#/$defs/a~2b"}]}}`},
		{name: "output properties split across branches", tool: "lookup", definition: `{"name":"lookup","inputSchema":{"type":"object"},"outputSchema":{"type":"object","properties":{"path":{}},"allOf":[{"properties":{"Path":{}}}]}}`},
	}
	for _, c := range cases {
		var definition []byte
		if c.definition != "" {
			definition = []byte(c.definition)
		}
		notes, err := ReviewDefinition(c.tool, definition)
		switch {
		case c.refused == "" && err != nil:
			t.Errorf("%s: refused: %v", c.name, err)
		case c.refused != "" && (!errors.Is(err, ErrUnapprovable) || !strings.Contains(err.Error(), c.refused)):
			t.Errorf("%s: got %v, want a refusal naming %s", c.name, err, c.refused)
		case len(notes) != c.notes:
			t.Errorf("%s: got notes %q, want %d", c.name, notes, c.notes)
		case c.note != "" && !strings.Contains(notes[0], c.note):
			t.Errorf("%s: got note %q, want it to say %q", c.name, notes[0], c.note)
		}
		if got := Unapprovable(c.tool, definition); (got == nil) != (c.refused == "") {
			t.Errorf("%s: Unapprovable returned %v", c.name, got)
		}
	}
}

// A set approving a tool no review may approve does not compile, and the
// error names the proxy and the tool, so a set written by hand cannot get
// past the check drift review applies.
func TestCompileRefusesUnapprovableTools(t *testing.T) {
	for _, entry := range []string{
		`"codemode.search": {"definition": {"name": "codemode.search", "inputSchema": {"type": "object"}}}`,
		`"codemode.search": {"facts": {"risk": "low"}}`,
		`"lookup": {"definition": {"name": "lookup", "description": "a", "DESCRIPTION": "b", "inputSchema": {"type": "object"}}}`,
		// Drift review never approves a _meta, so only a set written by hand
		// holds one, and gateways would send it to clients.
		`"lookup": {"definition": {"name": "lookup", "inputSchema": {"type": "object"}, "_meta": {"note\u0000": 1}}}`,
		// The refusal gives the reason, rather than reporting that the
		// definition has no name.
		`"lookup": {"definition": {"Name": "lookup", "inputSchema": {"type": "object"}}}`,
	} {
		tools := `{"p": {"upstream": "https://u.example/mcp", "tools": {` + entry + `}}}`
		_, err := Compile(Inputs{Rules: []byte(""), Tools: []byte(tools), Instructions: []byte("{}"), Checks: []byte("[]")}, "v")
		if !errors.Is(err, ErrUnapprovable) || !strings.Contains(err.Error(), `for proxy "p"`) {
			t.Errorf("%s: got %v", entry, err)
		}
	}
}

// No set lists an upstream tool with a reserved Code Mode name, so a check
// of one cannot expect a permit. A check with a hypothetical tool and no
// facts decides as the gateway decides its own Code Mode tool, so it still
// tests who may use Code Mode.
func TestActivationChecksOfReservedNames(t *testing.T) {
	check := func(hypothetical string) []byte {
		return []byte(`[{"caller": {"issuer": "i", "subject": "s"}, "proxy": "p", "upstream": "https://u.example/mcp", "tool": "codemode.execute"` + hypothetical + `, "expect": "permitted"}]`)
	}
	in := Inputs{Rules: []byte(`permit (principal, action, resource) when { resource.name == "codemode.execute" };`), Tools: []byte(`{"p": {"upstream": "https://u.example/mcp", "tools": {}}}`), Instructions: []byte("{}")}
	in.Checks = check("")
	if _, err := Compile(in, "v"); err == nil || !strings.Contains(err.Error(), "expected permitted") {
		t.Errorf("a check of an unlisted reserved name: %v", err)
	}
	in.Checks = check(`, "hypotheticalTool": {}`)
	if _, err := Compile(in, "v"); err != nil {
		t.Errorf("a check of the built-in tool: %v", err)
	}
}

// A definition is read once, so reviewing a deeply nested one takes memory in
// proportion to its size. Upstreams supply definitions, and reading every
// nested value again at each level would let one stall the review dashboard.
func TestReviewDefinitionIsLinearInNesting(t *testing.T) {
	const depth = 9000
	definition := []byte(`{"name":"deep","inputSchema":{"type":"object","default":` + strings.Repeat("[", depth) + strings.Repeat("]", depth) + `}}`)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := ReviewDefinition("deep", definition); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 200*uint64(len(definition)) {
		t.Errorf("reviewing %d bytes allocated %d bytes", len(definition), allocated)
	}
}

// However many groups of case-variant properties a definition declares, the
// note describes one and counts the rest, so it is never larger than the
// definition.
func TestReviewDefinitionNoteStaysSmall(t *testing.T) {
	deep := strings.Repeat(`{"type":"object","properties":{"`+strings.Repeat("n", 100)+`":`, 200)
	var groups []string
	for i := range 1000 {
		groups = append(groups, fmt.Sprintf(`"a%d":{},"A%d":{}`, i, i))
	}
	definition := []byte(`{"name":"wide","inputSchema":` + deep + `{"type":"object","properties":{` + strings.Join(groups, ",") + `}}` + strings.Repeat("}}", 200) + `}`)
	notes, err := ReviewDefinition("wide", definition)
	if err != nil || len(notes) != 1 || !strings.Contains(notes[0], "and 999 more") || len(notes[0]) > len(definition) {
		t.Fatalf("notes of %d bytes, %v", len(strings.Join(notes, "")), err)
	}
}

// Many schemas can refer to one large definition. The names read from other
// subschemas are limited by the definition's size, so the review stays
// linear in it.
func TestReviewDefinitionStaysLinearWithSharedReferences(t *testing.T) {
	build := func(n int) []byte {
		var props, refs []string
		for i := range n {
			props = append(props, fmt.Sprintf(`"p%d":{}`, i))
			refs = append(refs, fmt.Sprintf(`"r%d":{"$ref":"#/$defs/Big","properties":{"x":{}}}`, i))
		}
		return []byte(`{"name":"wide","inputSchema":{"type":"object","$defs":{"Big":{"properties":{` + strings.Join(props, ",") + `}}},"properties":{` + strings.Join(refs, ",") + `}}}`)
	}
	definition := build(3000)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := ReviewDefinition("wide", definition); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 200*uint64(len(definition)) {
		t.Errorf("reviewing %d bytes allocated %d bytes", len(definition), allocated)
	}
	reviewScales(t, build, 1000, 0)
}

// reviewScales fails when reviewing a definition four times the size
// allocates more than ten times as much memory, counted both as bytes and
// as allocations. Work linear in the definition allocates about four times
// as much, and work quadratic in it about sixteen times. Unlike elapsed
// time, which a busy machine stretches unevenly, allocation barely varies
// from run to run, so the check holds however loaded the machine is.
func reviewScales(t *testing.T, build func(n int) []byte, n int, notes int) {
	t.Helper()
	measure := func(definition []byte) (bytes, count uint64) {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		got, err := ReviewDefinition("wide", definition)
		runtime.ReadMemStats(&after)
		if err != nil || len(got) != notes {
			t.Fatalf("notes %q, %v", got, err)
		}
		return after.TotalAlloc - before.TotalAlloc, after.Mallocs - before.Mallocs
	}
	smallBytes, smallCount := measure(build(n))
	largeBytes, largeCount := measure(build(4 * n))
	if largeBytes > 10*max(smallBytes, 1) || largeCount > 10*max(smallCount, 1) {
		t.Errorf("reviewing four times the size allocated %d bytes in %d allocations, against %d bytes in %d", largeBytes, largeCount, smallBytes, smallCount)
	}
}

// A branch's own review compares its properties with its reference
// target's, so a group split between the two is counted once, there.
func TestReviewDefinitionCountsABranchGroupOnce(t *testing.T) {
	definition := []byte(`{"name":"lookup","inputSchema":{"type":"object","properties":{"x":{}},"$defs":{"B":{"properties":{"k":{}}}},"allOf":[{"$ref":"#/$defs/B","properties":{"K":{}}}]}}`)
	notes, err := ReviewDefinition("lookup", definition)
	if err != nil || len(notes) != 1 || strings.Contains(notes[0], "more") || !strings.Contains(notes[0], `"/inputSchema/allOf/0"`) {
		t.Fatalf("notes %q, %v", notes, err)
	}
}

// The schema's own reference and a branch's reference can name the same
// target; a group split between that target and the branch is still counted
// once, by the branch.
func TestReviewDefinitionCountsASharedTargetGroupOnce(t *testing.T) {
	definition := []byte(`{"name":"lookup","inputSchema":{"type":"object","$ref":"#/$defs/B","$defs":{"B":{"properties":{"k":{}}}},"allOf":[{"$ref":"#/$defs/B","properties":{"K":{}}}]}}`)
	notes, err := ReviewDefinition("lookup", definition)
	if err != nil || len(notes) != 1 || strings.Contains(notes[0], "more") {
		t.Fatalf("notes %q, %v", notes, err)
	}
}

// Comparing names for one wide schema does not make every later small
// schema cost as much.
func TestReviewDefinitionStaysLinearAfterAWideSchema(t *testing.T) {
	reviewScales(t, func(n int) []byte {
		var wide, small []string
		for i := range n {
			wide = append(wide, fmt.Sprintf(`"w%d":{}`, i))
			small = append(small, fmt.Sprintf(`"s%d":{"properties":{"a":{}},"allOf":[{"properties":{"b":{}}}]}`, i))
		}
		return []byte(`{"name":"wide","inputSchema":{"type":"object","properties":{` + strings.Join(wide, ",") + `},"allOf":[{"properties":{"x":{}}}],"$defs":{` + strings.Join(small, ",") + `}}}`)
	}, 5000, 0)
}

// Schemas that only name a shared model, as Pydantic writes nested models,
// compare nothing and cost none of the allowance, so a split group later in
// the same definition is still noted.
func TestReviewDefinitionSharedModelsKeepTheAllowance(t *testing.T) {
	var model, uses, branch []string
	for i := range 200 {
		model = append(model, fmt.Sprintf(`"m%d":{}`, i))
		branch = append(branch, fmt.Sprintf(`"b%d":{}`, i))
	}
	for i := range 1000 {
		uses = append(uses, fmt.Sprintf(`"u%d":{"$ref":"#/$defs/M"}`, i))
	}
	definition := []byte(`{"name":"lookup","inputSchema":{"type":"object","$defs":{"M":{"properties":{` + strings.Join(model, ",") + `}}},"properties":{` + strings.Join(uses, ",") +
		`,"z":{"type":"object","properties":{"path":{}},"allOf":[{"properties":{` + strings.Join(branch, ",") + `,"Path":{}}}]}}}}`)
	notes, err := ReviewDefinition("lookup", definition)
	if err != nil || len(notes) != 1 || !strings.Contains(notes[0], `"/inputSchema/properties/z"`) {
		t.Fatalf("notes %q, %v", notes, err)
	}
}

// The policy guide's upgrade procedure for a tool refused for its
// definition: keep the entry without its definition, leave checks that
// expect a denial, and give checks that expect a permit a hypothetical tool
// copying the entry's facts, tags and arguments.
func TestUpgradeProcedureForARefusedDefinition(t *testing.T) {
	const entry = `{"facts": {"readOnly": true}, "tags": ["reports"], "arguments": {"q": "string"}}`
	compile := func(expect, hypothetical string) error {
		tools := `{"governed": {"upstream": "https://u.example/mcp", "drift": {}, "tools": {"lookup": ` + entry + `}}}`
		checks := `[{"caller": {"issuer": "i", "subject": "s"}, "proxy": "governed", "upstream": "https://u.example/mcp", "tool": "lookup", "arguments": {"q": "x"}` + hypothetical + `, "expect": "` + expect + `"}]`
		rules := `permit (principal, action, resource) when { resource.reviewed.flags.contains({name: "readOnly", value: true}) && resource.reviewed.tags.contains("reports") && context.strings.contains({name: "q", value: "x"}) };`
		_, err := Compile(Inputs{Rules: []byte(rules), Tools: []byte(tools), Instructions: []byte("{}"), Checks: []byte(checks)}, "v")
		return err
	}
	if err := compile("policy_denied", ""); err != nil {
		t.Errorf("a check expecting a denial: %v", err)
	}
	if err := compile("permitted", ""); err == nil || !strings.Contains(err.Error(), "unapproved_tool") {
		t.Errorf("a check expecting a permit, unchanged: %v", err)
	}
	if err := compile("permitted", `, "hypotheticalTool": `+entry); err != nil {
		t.Errorf("a check with a copy of the entry: %v", err)
	}
	if err := compile("permitted", `, "hypotheticalTool": {}`); err == nil || !strings.Contains(err.Error(), "expected permitted") {
		t.Errorf("an empty hypothetical tool loses the facts rules read: %v", err)
	}
}

// A schema with very many branches is reviewed in time linear in its size:
// each branch is read once and costs part of the review's allowance.
func TestReviewDefinitionStaysLinearWithManyBranches(t *testing.T) {
	reviewScales(t, func(n int) []byte {
		branches := strings.Repeat(`{"properties":{}},{"$ref":"#/$defs/E"},`, n)
		return []byte(`{"name":"wide","inputSchema":{"type":"object","$defs":{"E":{"properties":{}}},"properties":{"path":{}},"allOf":[` + branches + `{"properties":{"Path":{}}}]}}`)
	}, 5000, 1)
}

// Reviews share nothing they write, so the dashboard can review several
// definitions at once.
func TestReviewDefinitionConcurrently(t *testing.T) {
	definition := []byte(`{"name":"lookup","inputSchema":{"type":"object","allOf":[{"properties":{"path":{}}},{"properties":{"Path":{}}}],"anyOf":[{"$ref":"#/$defs/missing"}]}}`)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if notes, err := ReviewDefinition("lookup", definition); err != nil || len(notes) != 1 {
				t.Errorf("notes %q, %v", notes, err)
			}
		})
	}
	wg.Wait()
}

// A name has many case variants, and one object can declare them all. Each
// is compared once, so reviewing them stays linear in the definition.
func TestReviewDefinitionStaysLinearWithManyCaseVariants(t *testing.T) {
	const base = "abcdefghijklmnop"
	reviewScales(t, func(n int) []byte {
		var props []string
		for mask := range n {
			name := []byte(base)
			for i := range name {
				if mask&(1<<i) != 0 {
					name[i] -= 'a' - 'A'
				}
			}
			props = append(props, `"`+string(name)+`":{}`)
		}
		return []byte(`{"name":"wide","inputSchema":{"type":"object","properties":{` + strings.Join(props, ",") + `},"allOf":[{"properties":{"x":{}}}]}}`)
	}, 4000, 1)
}
