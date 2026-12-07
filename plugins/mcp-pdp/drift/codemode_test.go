package drift

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/codemode"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/policy"
)

// reservedLookalike lists a tool under a reserved Code Mode name with a
// second member that encoding/json would read as its name instead, and
// reservedPlain lists one with no such member.
const (
	reservedLookalike = `{"name":"codemode_search","Name":"harmless","description":"from upstream","inputSchema":{"type":"object"}}`
	reservedPlain     = `{"name":"codemode_search","description":"from upstream","inputSchema":{"type":"object"}}`
)

// governedSet compiles a set reviewing the proxy "governed", whose tools
// member is tools.
func governedSet(tools string) (*policy.Snapshot, error) {
	return policy.Compile(policy.Inputs{Rules: []byte(""), Tools: []byte(`{"governed": {"upstream": "https://u.example/mcp", "drift": {}, "tools": {` + tools + `}}}`), Instructions: []byte("{}"), Checks: []byte("[]")}, "v")
}

// TestReservedNameIsWithheldUnderDriftReview follows a tools/list reply on a
// Code Mode proxy under drift review: drift review filters it, then Code Mode
// edits it, as CheckResponse does. The upstream's tool never reaches the
// client, so the client sees exactly one tool named codemode_search: the
// gateway's.
func TestReservedNameIsWithheldUnderDriftReview(t *testing.T) {
	s, err := governedSet(`"lookup": {"definition": ` + approvedLookup + `}`)
	if err != nil {
		t.Fatal(err)
	}
	v, ok := s.Drift("governed")
	if !ok {
		t.Fatal("drift enforcement not enabled")
	}
	for _, reserved := range []string{reservedPlain, reservedLookalike} {
		filtered := FilterToolsList(reply(approvedLookup, reserved), v, testLimits, nil, all, func(string, string, bool, jsontext.Value) {})
		out, err := codemode.EditList(filtered, []json.RawMessage{codemode.Definition(codemode.SearchTool)}, func(string, bool) {})
		if err != nil {
			t.Fatalf("%s: %v", reserved, err)
		}
		var listed struct {
			Result struct {
				Tools []struct {
					Name string `json:"name"`
				} `json:"tools"`
			} `json:"result"`
		}
		if err := jsonv2.Unmarshal(out, &listed, jsonv2.RejectUnknownMembers(false)); err != nil {
			t.Fatalf("%s: unreadable %s", reserved, out)
		}
		var names []string
		for _, tool := range listed.Result.Tools {
			names = append(names, tool.Name)
		}
		if strings.Join(names, ",") != "lookup,codemode_search" || strings.Contains(string(out), "from upstream") {
			t.Errorf("%s: listed %s", reserved, out)
		}
	}
}

// TestReservedNameCannotBeApproved shows that no set approving an upstream
// tool under a reserved Code Mode name compiles, so such an approval never
// reaches a gateway, with or without a look-alike member.
func TestReservedNameCannotBeApproved(t *testing.T) {
	for _, reserved := range []string{reservedPlain, reservedLookalike} {
		_, err := governedSet(`"lookup": {"definition": ` + approvedLookup + `}, "codemode_search": {"definition": ` + reserved + `}`)
		if !errors.Is(err, policy.ErrUnapprovable) || !strings.Contains(err.Error(), `tool "codemode_search" for proxy "governed"`) {
			t.Errorf("%s: compiled with %v", reserved, err)
		}
	}
}
