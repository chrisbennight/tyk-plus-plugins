package policy

import (
	"strings"
	"testing"
)

// The example refund rule: a permit for the test environment and a forbid
// for production, each read from the same declared argument.
const argumentRules = `
@id("refund-test") permit (principal, action, resource) when { context.strings.contains({name: "environment", value: "test"}) };
@id("no-production") forbid (principal, action, resource) when { context.strings.contains({name: "environment", value: "production"}) };
`

const argumentTools = `{"p": {"upstream": "https://u.example/mcp", "tools": {"refund": {"arguments": {"environment": "string", "amount": "long"}}}}}`

func TestArgumentNamesMustBeUnambiguous(t *testing.T) {
	s, err := Compile(Inputs{Rules: []byte(argumentRules), Tools: []byte(argumentTools), Instructions: []byte("{}"), Checks: []byte("[]")}, "v")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args, want string
	}{
		{`{"environment": "test", "amount": 5}`, "permitted"},
		{`{"environment": "production"}`, "policy_denied"},
		{`{"environment": "staging"}`, "policy_denied"},
		// Names that merely share letters or a prefix are distinct.
		{`{"environment": "test", "env": "production", "environments": "production"}`, "permitted"},
		// Undeclared names are not read, but must not collide either.
		{`{"environment": "test", "note": "a", "Notes": "b"}`, "permitted"},
		{`{"environment": "test", "note": "a", "NOTE": "b"}`, "ambiguous_call"},
		// A case-insensitive parser could read production from these.
		{`{"environment": "test", "Environment": "production"}`, "ambiguous_call"},
		{`{"Environment": "production", "environment": "test"}`, "ambiguous_call"},
		{`{"environment": "test", "ENVIRONMENT": "production"}`, "ambiguous_call"},
		{`{"Environment": "production"}`, "ambiguous_call"},
		{`{"environment": "test", "amount": 5, "AMOUNT": 500}`, "ambiguous_call"},
		// Go's encoding/json folds the Kelvin sign to k and the long s to s.
		{`{"environment": "test", "environmentſ": "x", "environmentS": "y"}`, "ambiguous_call"},
		{`{"environment": "test", "amount": 5, "amountK": 1, "amountk": 2}`, "ambiguous_call"},
		// Values are compared exactly, and a name differing in a letter is
		// another name.
		{`{"environment": "teſt", "environmenK": 1}`, "policy_denied"},
		// A control character in a name is refused; some parsers drop it.
		{`{"environment": "test", "environment\u0000": "production"}`, "ambiguous_call"},
		{`{"environment": "test", "other\u001f": 1}`, "ambiguous_call"},
		{`{"environment": "test", "other\u007f": 1}`, "ambiguous_call"},
		// The upstream receives every level of the arguments, so names
		// inside nested objects must not collide either.
		{`{"environment": "test", "options": {"mode": "a", "Mode": "b"}}`, "ambiguous_call"},
		{`{"environment": "test", "list": [{"k": 1, "K": 2}]}`, "ambiguous_call"},
		{`{"environment": "test", "options": {"mode\u0000": "a"}}`, "ambiguous_call"},
		{`{"environment": "test", "a": {"x": 1}, "b": {"x": 2}}`, "permitted"},
		// Beyond 2^53-1 neighbouring integers share a double: a JavaScript
		// upstream reads 9007199254740993 as 9007199254740992.
		{`{"environment": "test", "amount": 9007199254740991}`, "permitted"},
		{`{"environment": "test", "amount": -9007199254740991}`, "permitted"},
		{`{"environment": "test", "amount": 9007199254740992}`, "ambiguous_call"},
		{`{"environment": "test", "amount": -9007199254740992}`, "ambiguous_call"},
		{`{"environment": "test", "amount": 9007199254740993}`, "ambiguous_call"},
		{`{"environment": "test", "amount": 9223372036854775807}`, "ambiguous_call"},
		// An undeclared argument is not read, so its range is not checked.
		{`{"environment": "test", "other": 9007199254740993}`, "permitted"},
		// Beyond 64 bits, and numbers that are not integers, stay invalid.
		{`{"environment": "test", "amount": 9223372036854775808}`, "invalid_argument"},
		{`{"environment": "test", "amount": 1.0}`, "invalid_argument"},
		// Exact duplicates, invalid UTF-8 and non-objects remain invalid.
		{`{"environment": "test", "environment": "production"}`, "invalid_argument"},
		{"{\"environment\": \"test\", \"x\": \"\xff\"}", "invalid_argument"},
		{`["environment", "test"]`, "invalid_argument"},
		{`"test"`, "invalid_argument"},
		{`{"environment": 1}`, "invalid_argument"},
	} {
		got, _ := s.Decide(Caller{Issuer: "i", Subject: "s"}, "p", "https://u.example/mcp", "refund", []byte(c.args))
		if got != c.want {
			t.Errorf("%s: got %s, want %s", c.args, got, c.want)
		}
	}
	// A call with no arguments, or null, supplies no facts.
	for _, args := range []string{"", "null", "{}"} {
		if got, _ := s.Decide(Caller{Issuer: "i", Subject: "s"}, "p", "https://u.example/mcp", "refund", []byte(args)); got != "policy_denied" {
			t.Errorf("%q: got %s", args, got)
		}
	}
}

// An activation check is decided as a live call, so one with ambiguous
// arguments rejects the set whatever it expects.
func TestActivationChecksRefuseAmbiguousArguments(t *testing.T) {
	for _, expect := range []string{"permitted", "policy_denied"} {
		checks := `[{"caller": {"issuer": "i", "subject": "s"}, "proxy": "p", "upstream": "https://u.example/mcp", "tool": "refund",
  "arguments": {"environment": "test", "Environment": "production"}, "expect": "` + expect + `"}]`
		_, err := Compile(Inputs{Rules: []byte(argumentRules), Tools: []byte(argumentTools), Instructions: []byte("{}"), Checks: []byte(checks)}, "v")
		if err == nil || !strings.Contains(err.Error(), "got ambiguous_call") {
			t.Errorf("expecting %s: got %v", expect, err)
		}
	}
}

// Activation checks refuse names that collide inside nested objects, as live
// calls do.
func TestActivationChecksRefuseNestedAmbiguousNames(t *testing.T) {
	checks := `[{"caller": {"issuer": "i", "subject": "s"}, "proxy": "p", "upstream": "https://u.example/mcp", "tool": "refund",
  "arguments": {"environment": "test", "options": {"mode": "a", "Mode": "b"}}, "expect": "permitted"}]`
	_, err := Compile(Inputs{Rules: []byte(argumentRules), Tools: []byte(argumentTools), Instructions: []byte("{}"), Checks: []byte(checks)}, "v")
	if err == nil || !strings.Contains(err.Error(), "got ambiguous_call") {
		t.Errorf("got %v", err)
	}
}

// An ambiguous value is reported ahead of a mistyped one in any read order,
// so the same call always gets the same reason.
func TestAmbiguousValueOutranksMistypedArgument(t *testing.T) {
	tools := `{"p": {"upstream": "https://u.example/mcp", "tools": {"t": {"arguments": {"a": "long", "b": "string", "c": "long", "d": "boolean"}}}}}`
	s, err := Compile(Inputs{Rules: []byte(`permit (principal, action, resource);`), Tools: []byte(tools), Instructions: []byte("{}"), Checks: []byte("[]")}, "v")
	if err != nil {
		t.Fatal(err)
	}
	for range 100 {
		for args, want := range map[string]string{
			`{"a": 9007199254740993, "b": 1, "c": "x", "d": "y"}`: "ambiguous_call",
			`{"a": 1, "b": 1}`: "invalid_argument",
		} {
			if got, _ := s.Decide(Caller{Issuer: "i", Subject: "s"}, "p", "https://u.example/mcp", "t", []byte(args)); got != want {
				t.Fatalf("%s: got %s, want %s", args, got, want)
			}
		}
	}
}

// An activation check with an integer beyond 2^53-1 fails like a live call,
// and one at the boundary is decided.
func TestActivationChecksRefuseInexactIntegers(t *testing.T) {
	check := func(amount, expect string) string {
		return `[{"caller": {"issuer": "i", "subject": "s"}, "proxy": "p", "upstream": "https://u.example/mcp", "tool": "refund",
  "arguments": {"environment": "test", "amount": ` + amount + `}, "expect": "` + expect + `"}]`
	}
	for _, expect := range []string{"permitted", "policy_denied"} {
		_, err := Compile(Inputs{Rules: []byte(argumentRules), Tools: []byte(argumentTools), Instructions: []byte("{}"), Checks: []byte(check("9007199254740993", expect))}, "v")
		if err == nil || !strings.Contains(err.Error(), "got ambiguous_call") {
			t.Errorf("expecting %s: got %v", expect, err)
		}
	}
	if _, err := Compile(Inputs{Rules: []byte(argumentRules), Tools: []byte(argumentTools), Instructions: []byte("{}"), Checks: []byte(check("9007199254740991", "permitted"))}, "v"); err != nil {
		t.Errorf("boundary value: %v", err)
	}
}

// A name matching two declared arguments under case folding is ambiguous
// even when it spells one of them exactly.
func TestCaseEquivalentDeclarations(t *testing.T) {
	tools := `{"p": {"upstream": "https://u.example/mcp", "tools": {"t": {"arguments": {"id": "string", "Id": "string", "other": "string"}}}}}`
	rules := `permit (principal, action, resource) when { !context.strings.contains({name: "Id", value: "secret"}) };`
	s, err := Compile(Inputs{Rules: []byte(rules), Tools: []byte(tools), Instructions: []byte("{}"), Checks: []byte("[]")}, "v")
	if err != nil {
		t.Fatal(err)
	}
	for args, want := range map[string]string{
		`{"other": "x"}`:   "permitted",
		`{"id": "secret"}`: "ambiguous_call",
		`{"Id": "secret"}`: "ambiguous_call",
		`{"ID": "secret"}`: "ambiguous_call",
	} {
		if got, _ := s.Decide(Caller{Issuer: "i", Subject: "s"}, "p", "https://u.example/mcp", "t", []byte(args)); got != want {
			t.Errorf("%s: got %s, want %s", args, got, want)
		}
	}
}

// Drift review turns a check of an unapproved tool into the denial it
// expects, but never one whose arguments are ambiguous.
func TestDriftReviewKeepsAmbiguousChecksFailing(t *testing.T) {
	tools := `{"governed": {"upstream": "https://u.example/mcp", "drift": {}, "tools": {"lookup": {}}}}`
	checks := `[{"caller": {"issuer": "i", "subject": "s"}, "proxy": "governed", "upstream": "https://u.example/mcp", "tool": "lookup",
  "arguments": {"note": "a", "NOTE": "b"}, "expect": "policy_denied"}]`
	_, err := Compile(Inputs{Rules: []byte(`permit (principal, action, resource);`), Tools: []byte(tools), Instructions: []byte("{}"), Checks: []byte(checks)}, "v")
	if err == nil || !strings.Contains(err.Error(), "got ambiguous_call") {
		t.Fatalf("got %v", err)
	}
}
