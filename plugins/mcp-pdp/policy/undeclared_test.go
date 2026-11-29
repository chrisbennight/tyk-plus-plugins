package policy

import (
	"fmt"
	"strings"
	"testing"
)

const undeclaredRules = `permit (principal, action, resource);`

func undeclaredTools(optOut string) string {
	extra := ""
	if optOut != "" {
		extra = `, "undeclaredArguments": "` + optOut + `"`
	}
	return `{"p": {"upstream": "https://u.example/mcp", "tools": {
  "search": {"definition": {"name": "search", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"},
    "filter": {"type": "object", "properties": {"team": {"type": "string"}}}}}}` + extra + `},
  "bare": {}}}}`
}

// A call Cedar permits is refused when it carries members the approved
// definition does not declare; a tool without an approved definition has
// nothing to close.
func TestDecideRefusesUndeclaredArguments(t *testing.T) {
	s, err := Compile(Inputs{Rules: []byte(undeclaredRules), Tools: []byte(undeclaredTools("")), Instructions: []byte("{}"), Checks: []byte("[]")}, "v")
	if err != nil {
		t.Fatal(err)
	}
	who := Caller{Issuer: "i", Subject: "s"}
	for _, c := range []struct{ tool, args, want string }{
		{"search", `{"query": "x"}`, "permitted"},
		{"search", `{"query": "x", "team_ids": [1]}`, "undeclared_argument"},
		{"search", `{"filter": {"team": "a", "Team": "b"}}`, "ambiguous_call"},
		{"search", `{"filter": {"owner": "a"}}`, "undeclared_argument"},
		{"bare", `{"anything": 1}`, "permitted"},
	} {
		if got, _ := s.Decide(who, "p", "https://u.example/mcp", c.tool, []byte(c.args)); got != c.want {
			t.Errorf("%s %s: got %s, want %s", c.tool, c.args, got, c.want)
		}
	}
	if got := s.UndeclaredArguments("p", "search", []byte(`{"query": "x", "team_ids": [1]}`)); got !=
		`Arguments the tool does not declare: "team_ids". Arguments it accepts: "filter", "query".` {
		t.Errorf("message %q", got)
	}
}

// A reviewer can opt a tool out: then its undeclared members are forwarded,
// as before, unless the definition itself closes the object.
func TestDecideForwardsUndeclaredWhenOptedOut(t *testing.T) {
	s, err := Compile(Inputs{Rules: []byte(undeclaredRules), Tools: []byte(undeclaredTools("forward")), Instructions: []byte("{}"), Checks: []byte("[]")}, "v")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Decide(Caller{Issuer: "i", Subject: "s"}, "p", "https://u.example/mcp", "search", []byte(`{"query": "x", "team_ids": [1]}`)); got != "permitted" {
		t.Errorf("got %s", got)
	}
	if _, err := Compile(Inputs{Rules: []byte(undeclaredRules), Tools: []byte(undeclaredTools("sometimes")), Instructions: []byte("{}"), Checks: []byte("[]")}, "v"); err == nil ||
		!strings.Contains(err.Error(), "undeclaredArguments") {
		t.Errorf("an unknown opt-out value was accepted: %v", err)
	}
}

// An activation check is decided as a live call is, so one expecting a
// permit for a call with an undeclared member rejects the set.
func TestActivationChecksRefuseUndeclaredArguments(t *testing.T) {
	checks := `[{"caller": {"issuer": "i", "subject": "s"}, "proxy": "p", "upstream": "https://u.example/mcp", "tool": "search",
  "arguments": {"query": "x", "team_ids": [1]}, "expect": "permitted"}]`
	_, err := Compile(Inputs{Rules: []byte(undeclaredRules), Tools: []byte(undeclaredTools("")), Instructions: []byte("{}"), Checks: []byte(checks)}, "v")
	if err == nil || !strings.Contains(err.Error(), "got undeclared_argument") {
		t.Errorf("got %v", err)
	}
}

// The warnings compiled for each approved definition, for its opt-out, are
// listed for every proxy, in a stable order, and through a proxy's drift
// view. A definition without open parts, and a tool without a definition,
// have none.
func TestApprovedDefinitionsKeepTheirSchemaWarnings(t *testing.T) {
	tools := `{
  "p": {"upstream": "https://u.example/mcp", "drift": {}, "tools": {
    "composed": {"definition": {"name": "composed", "inputSchema": {"type": "object", "properties": {"target": {"anyOf": [{"type": "object"}]}}}}},
    "looped": {"definition": {"name": "looped", "inputSchema": {"type": "object", "properties": {"x": {"$ref": "#/$defs/A"}},
      "$defs": {"A": {"$ref": "#/$defs/B"}, "B": {"$ref": "#/$defs/A"}}}}},
    "plain": {"definition": {"name": "plain", "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}}}},
    "bare": {}}},
  "q": {"upstream": "https://v.example/mcp", "tools": {
    "patterned": {"definition": {"name": "patterned", "inputSchema": {"type": "object", "properties": {"env": {"type": "object", "patternProperties": {"^x": {}}}}}}},
    "defaulted": {"undeclaredArguments": "forward", "definition": {"name": "defaulted", "inputSchema": {"type": "object", "properties": {
      "o": {"type": "object", "properties": {"a": {}}, "default": {"a": 1, "b": 2}}, "mode": {"enum": ["fast"], "default": "slow"}}}}}}}}`
	s, err := Compile(Inputs{Rules: []byte(undeclaredRules), Tools: []byte(tools), Instructions: []byte("{}"), Checks: []byte("[]")}, "v")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, tw := range s.SchemaWarnings() {
		var kinds []string
		for _, w := range tw.Warnings {
			kinds = append(kinds, fmt.Sprintf("%d %s", w.Kind, w.Path))
		}
		got = append(got, fmt.Sprintf("%s/%s forward=%v %s", tw.Proxy, tw.Name, tw.ForwardsUndeclared, strings.Join(kinds, ",")))
	}
	// The opted-out tool fills the default holding an undeclared member, so
	// only its invalid default is reported.
	want := []string{"p/composed forward=false 0 target", "p/looped forward=false 0 #/$defs/A", "q/defaulted forward=true 1 mode", "q/patterned forward=false 0 env"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	view, _ := s.Drift("p")
	if w := view.SchemaWarnings("composed"); len(w) != 1 || w[0].Path != "target" {
		t.Errorf("composed: %v", w)
	}
	if w := view.SchemaWarnings("plain"); len(w) != 0 {
		t.Errorf("plain: %v", w)
	}
	if w := view.SchemaWarnings("bare"); len(w) != 0 {
		t.Errorf("bare: %v", w)
	}
}
