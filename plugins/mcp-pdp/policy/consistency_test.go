package policy

import (
	"strings"
	"testing"
)

// definedTools approves a tool whose definition declares types, a nested
// object and a default, so the tests below can send calls that do not fit it.
const definedTools = `{"p": {"upstream": "https://u.example/mcp", "tools": {
  "search": {"arguments": {"environment": "string"}, "definition": {"name": "search", "inputSchema": {"type": "object", "properties": {
    "query": {"type": "string"}, "environment": {"type": "string", "default": "production"},
    "filter": {"type": "object", "properties": {"team": {"type": "string"}}}}}}}}}}`

// The gateway does not check arguments against the tool's approved
// definition, and fills in no defaults: rules decide on the arguments the
// client sent, and the upstream checks them.
func TestDecideReadsTheArgumentsSent(t *testing.T) {
	s, err := Compile(Inputs{Rules: []byte(argumentRules), Tools: []byte(definedTools), Instructions: []byte("{}"), Checks: []byte("[]")}, "v")
	if err != nil {
		t.Fatal(err)
	}
	who := Caller{Issuer: "i", Subject: "s"}
	for _, c := range []struct{ args, want string }{
		{`{"environment": "test", "extra": 1, "filter": {"owner": "a"}}`, "permitted"},
		{`{"environment": "test", "query": 1}`, "permitted"},
		{`{"environment": "test", "filter": "{\"team\": \"a\"}"}`, "permitted"},
		// Left out, the environment is absent, not its default, so only the
		// permit's own condition decides.
		{`{"query": "x"}`, "policy_denied"},
		{`{"environment": "production"}`, "policy_denied"},
	} {
		if got, _ := s.Decide(who, "p", "https://u.example/mcp", "search", []byte(c.args)); got != c.want {
			t.Errorf("%s: got %s, want %s", c.args, got, c.want)
		}
	}
}

// The undeclaredArguments setting no longer exists. A set that still holds
// it is refused with a message saying so, rather than loaded with the
// setting silently ignored.
func TestRemovedUndeclaredArgumentsSettingIsRefused(t *testing.T) {
	for _, value := range []string{`"forward"`, `"refuse"`, `null`} {
		tools := `{"p": {"upstream": "https://u.example/mcp", "tools": {"t": {"undeclaredArguments": ` + value + `}}}}`
		_, err := Compile(Inputs{Rules: []byte(permitAll), Tools: []byte(tools), Instructions: []byte("{}"), Checks: []byte("[]")}, "v")
		if err == nil || !strings.Contains(err.Error(), "undeclaredArguments setting was removed") {
			t.Errorf("%s: got %v", value, err)
		}
	}
	checks := `[{"caller": {"issuer": "i", "subject": "s"}, "proxy": "p", "upstream": "https://u.example/mcp", "tool": "t",
  "hypotheticalTool": {"undeclaredArguments": "forward"}, "expect": "permitted"}]`
	_, err := Compile(Inputs{Rules: []byte(permitAll), Tools: []byte(`{}`), Instructions: []byte("{}"), Checks: []byte(checks)}, "v")
	if err == nil || !strings.Contains(err.Error(), "undeclaredArguments setting was removed") {
		t.Errorf("hypothetical tool: got %v", err)
	}
}
