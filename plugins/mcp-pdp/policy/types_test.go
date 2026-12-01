package policy

import (
	"strings"
	"testing"
)

// A call Cedar permits is refused when a member's JSON type is one the
// approved definition does not allow; a JSON string sent where only an
// object is allowed is read first and decided as the object it holds.
func TestDecideChecksArgumentTypes(t *testing.T) {
	s, err := Compile(Inputs{Rules: []byte(undeclaredRules), Tools: []byte(undeclaredTools("")), Instructions: []byte("{}"), Checks: []byte("[]")}, "v")
	if err != nil {
		t.Fatal(err)
	}
	who := Caller{Issuer: "i", Subject: "s"}
	for _, c := range []struct{ tool, args, want string }{
		{"search", `{"query": 1}`, "mistyped_argument"},
		{"search", `{"filter": {"team": 7}}`, "mistyped_argument"},
		{"search", `{"filter": "{\"team\": \"a\"}"}`, "permitted"},
		// The value read gets every other check.
		{"search", `{"filter": "{\"team\": \"a\", \"owner\": \"b\"}"}`, "undeclared_argument"},
		{"search", `{"filter": "{\"team\": \"a\", \"Team\": \"b\"}"}`, "ambiguous_call"},
		{"search", `{"filter": "{\"team\": 7}"}`, "mistyped_argument"},
		// A string that does not strictly hold an object stays a string.
		{"search", `{"filter": "{\"team\": \"a\", \"team\": \"b\"}"}`, "mistyped_argument"},
		{"search", `{"filter": "not json"}`, "mistyped_argument"},
		// A mistyped member is reported ahead of an undeclared one.
		{"search", `{"query": 1, "extra": 2}`, "mistyped_argument"},
		{"bare", `{"query": 1}`, "permitted"},
	} {
		if got, _ := s.Decide(who, "p", "https://u.example/mcp", c.tool, []byte(c.args)); got != c.want {
			t.Errorf("%s %s: got %s, want %s", c.tool, c.args, got, c.want)
		}
	}
	if got := s.MistypedArguments("p", "search", []byte(`{"query": 1}`)); got != `Argument "query" must be a string, but the call sent an integer.` {
		t.Errorf("message %q", got)
	}
	read, members, err := s.ReadStrings("p", "search", []byte(`{"filter": "{\"team\": \"a\"}"}`))
	if err != nil || string(read) != `{"filter":{"team":"a"}}` || len(members) != 1 || members[0].Path != "filter" {
		t.Errorf("read %s %v %v", read, members, err)
	}
}

// Types are checked only once the rules permit a call, so a caller they
// refuse learns nothing about the tool's schema.
func TestTypesAreCheckedAfterRules(t *testing.T) {
	s, err := Compile(Inputs{Rules: []byte(`forbid (principal, action, resource);`), Tools: []byte(undeclaredTools("")), Instructions: []byte("{}"), Checks: []byte("[]")}, "v")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Decide(Caller{Issuer: "i", Subject: "s"}, "p", "https://u.example/mcp", "search", []byte(`{"query": 1}`)); got != "policy_denied" {
		t.Errorf("got %s", got)
	}
}

// A tool opted out of refusing undeclared arguments is neither type checked
// nor has its strings read.
func TestTypesForwardedWhenOptedOut(t *testing.T) {
	s, err := Compile(Inputs{Rules: []byte(undeclaredRules), Tools: []byte(undeclaredTools("forward")), Instructions: []byte("{}"), Checks: []byte("[]")}, "v")
	if err != nil {
		t.Fatal(err)
	}
	args := []byte(`{"query": 1, "filter": "{\"team\": \"a\"}"}`)
	if got, _ := s.Decide(Caller{Issuer: "i", Subject: "s"}, "p", "https://u.example/mcp", "search", args); got != "permitted" {
		t.Errorf("got %s", got)
	}
	if read, members, _ := s.ReadStrings("p", "search", args); string(read) != string(args) || members != nil {
		t.Errorf("read %s %v", read, members)
	}
}

// Activation checks are decided as live calls are: one expecting a permit
// for a mistyped call rejects the set, and one sending an object as JSON
// text is decided on the object.
func TestActivationChecksCheckTypes(t *testing.T) {
	check := func(args, expect string) error {
		checks := `[{"caller": {"issuer": "i", "subject": "s"}, "proxy": "p", "upstream": "https://u.example/mcp", "tool": "search",
  "arguments": ` + args + `, "expect": "` + expect + `"}]`
		_, err := Compile(Inputs{Rules: []byte(undeclaredRules), Tools: []byte(undeclaredTools("")), Instructions: []byte("{}"), Checks: []byte(checks)}, "v")
		return err
	}
	if err := check(`{"query": 1}`, "permitted"); err == nil || !strings.Contains(err.Error(), "got mistyped_argument") {
		t.Errorf("got %v", err)
	}
	if err := check(`{"filter": "{\"team\": \"a\"}"}`, "permitted"); err != nil {
		t.Errorf("got %v", err)
	}
}

// A number sent as a string where the definition allows only an integer is
// decided on as the number: a rule reading it as long sees the value the
// upstream receives, with the same limit as a number the client sent.
func TestDecideOnNumbersReadFromStrings(t *testing.T) {
	tools := `{"p": {"upstream": "https://u.example/mcp", "tools": {"refund": {"arguments": {"amount": "long"},
	  "definition": {"name": "refund", "inputSchema": {"type": "object", "properties": {"amount": {"type": "integer"}}}}}}}}`
	rules := `permit (principal, action, resource) when { context.numbers.contains({name: "amount", value: 5}) };`
	s, err := Compile(Inputs{Rules: []byte(rules), Tools: []byte(tools), Instructions: []byte("{}"), Checks: []byte("[]")}, "v")
	if err != nil {
		t.Fatal(err)
	}
	for args, want := range map[string]string{
		`{"amount": "5"}`:                "permitted",
		`{"amount": "500"}`:              "policy_denied",
		`{"amount": "9007199254740993"}`: "ambiguous_call",
		`{"amount": "five"}`:             "invalid_argument",
	} {
		if got, _ := s.Decide(Caller{Issuer: "i", Subject: "s"}, "p", "https://u.example/mcp", "refund", []byte(args)); got != want {
			t.Errorf("%s: got %s, want %s", args, got, want)
		}
	}
}
