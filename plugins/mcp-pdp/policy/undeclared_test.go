package policy

import (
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
