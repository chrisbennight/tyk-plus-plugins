package policy

import (
	"strings"
	"testing"
)

// The tool's approved definition defaults environment to production, which
// the rules forbid.
const defaultTools = `{"p": {"upstream": "https://u.example/mcp", "tools": {"refund": {"arguments": {"environment": "string", "amount": "long"},
  "definition": {"name": "refund", "inputSchema": {"type": "object", "properties": {
    "environment": {"type": "string", "default": "production"}, "amount": {"type": "integer"}}}}}}}}`

// Rules decide on the call the upstream receives, so a call leaving out an
// argument is decided with its default, as live calls and activation checks.
func TestDecideReadsFilledDefaults(t *testing.T) {
	s, err := Compile(Inputs{Rules: []byte(argumentRules), Tools: []byte(defaultTools), Instructions: []byte("{}"), Checks: []byte("[]")}, "v")
	if err != nil {
		t.Fatal(err)
	}
	who := Caller{Issuer: "i", Subject: "s"}
	for _, c := range []struct{ args, want string }{
		{`{"environment": "test", "amount": 5}`, "permitted"},
		// Left out, the environment is production.
		{`{"amount": 5}`, "policy_denied"},
		{``, "policy_denied"},
	} {
		if got, _ := s.Decide(who, "p", "https://u.example/mcp", "refund", []byte(c.args)); got != c.want {
			t.Errorf("%s: got %s, want %s", c.args, got, c.want)
		}
	}
	filled, members, err := s.FillDefaults("p", "refund", []byte(`{"amount": 5}`))
	if err != nil || string(filled) != `{"amount":5,"environment":"production"}` || len(members) != 1 || members[0].Path != "environment" {
		t.Errorf("filled %s %v %v", filled, members, err)
	}
	checks := `[{"caller": {"issuer": "i", "subject": "s"}, "proxy": "p", "upstream": "https://u.example/mcp", "tool": "refund",
  "arguments": {"amount": 5}, "expect": "permitted"}]`
	_, err = Compile(Inputs{Rules: []byte(argumentRules), Tools: []byte(defaultTools), Instructions: []byte("{}"), Checks: []byte(checks)}, "v")
	if err == nil || !strings.Contains(err.Error(), "got policy_denied") {
		t.Errorf("got %v", err)
	}
}
