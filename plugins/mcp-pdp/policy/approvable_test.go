package policy

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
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
