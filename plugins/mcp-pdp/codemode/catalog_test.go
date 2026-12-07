package codemode

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"

	jsonv2 "github.com/go-json-experiment/json"
)

func entries() []Entry {
	return []Entry{
		{Proxy: "a", Name: "lookup", Definition: json.RawMessage(`{"name":"lookup","description":"Find a record.\nMore detail.","inputSchema":{"type":"object"}}`)},
		{Proxy: "a", Name: "plain"},
		{Proxy: "b", Name: "lookup", Definition: json.RawMessage(`{"name":"lookup","description":"Find a record elsewhere."}`)},
	}
}

func TestSearch(t *testing.T) {
	found, err := Search(entries(), "RECORD find", "", 0, "", "v1")
	if err != nil {
		t.Fatal(err)
	}
	tools := found["tools"].([]map[string]any)
	if len(tools) != 2 || tools[0]["proxy"] != "a" || tools[1]["proxy"] != "b" || tools[0]["description"] != "Find a record." ||
		tools[0]["call"] != `connectors["a"]["lookup"]` || tools[0]["inputSchema"] != nil || found["nextCursor"] != nil {
		t.Fatalf("summary search: %+v", found)
	}
	found, _ = Search(entries(), "lookup", "full", 0, "", "v1")
	tools = found["tools"].([]map[string]any)
	if string(tools[0]["inputSchema"].(json.RawMessage)) != `{"type":"object"}` || !strings.Contains(tools[0]["description"].(string), "More detail.") {
		t.Fatalf("full search: %+v", tools[0])
	}
}

func TestSearchPages(t *testing.T) {
	var seen []string
	cursor := ""
	for range 5 {
		found, err := Search(entries(), "", "", 1, cursor, "v1")
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range found["tools"].([]map[string]any) {
			seen = append(seen, tool["proxy"].(string)+"/"+tool["name"].(string))
		}
		next, more := found["nextCursor"].(string)
		if !more {
			break
		}
		cursor = next
	}
	if strings.Join(seen, ",") != "a/lookup,a/plain,b/lookup" {
		t.Fatalf("pages %v", seen)
	}
	// A cursor from another query or another policy set is refused.
	found, _ := Search(entries(), "", "", 1, "", "v1")
	next := found["nextCursor"].(string)
	if _, err := Search(entries(), "", "", 1, next, "v2"); err != ErrCursor {
		t.Errorf("a cursor from another set was accepted: %v", err)
	}
	if _, err := Search(entries(), "lookup", "", 1, next, "v1"); err != ErrCursor {
		t.Errorf("a cursor from another query was accepted: %v", err)
	}
	if _, err := Search(entries(), "", "", 1, "not-a-cursor", "v1"); err != ErrCursor {
		t.Errorf("a malformed cursor was accepted: %v", err)
	}
	// The cursor is part of the request, so it is read like the rest of the
	// request: by exact names, so "V" is not read as "v", and with repeated
	// names refused.
	for _, text := range []string{
		`{"v":"v2","q":"","p":"a","n":"lookup","V":"v1"}`,
		`{"v":"v1","q":"","p":"a","n":"lookup","n":"plain"}`,
	} {
		if _, err := Search(entries(), "", "", 1, base64.RawURLEncoding.EncodeToString([]byte(text)), "v1"); err != ErrCursor {
			t.Errorf("%s: a cursor another parser could read differently was accepted: %v", text, err)
		}
	}
}

func TestDescribe(t *testing.T) {
	d := Describe(entries()[0])
	if d["call"] != `connectors["a"]["lookup"]` || string(d["inputSchema"].(json.RawMessage)) != `{"type":"object"}` {
		t.Fatalf("describe %+v", d)
	}
	if d := Describe(entries()[1]); d["note"] == nil || d["inputSchema"] != nil {
		t.Fatalf("a tool without an approved definition: %+v", d)
	}
}

func TestEditList(t *testing.T) {
	var reported []string
	report := func(name string, ambiguous bool) {
		if ambiguous {
			t.Errorf("%q reported as ambiguous", name)
		}
		reported = append(reported, name)
	}
	message := []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"lookup"},{"name":"codemode_execute","description":"upstream"}],"nextCursor":"n"}}`)
	out, err := EditList(message, []json.RawMessage{Definition(SearchTool)}, report)
	if err != nil {
		t.Fatal(err)
	}
	var reply struct {
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
			} `json:"tools"`
			NextCursor string `json:"nextCursor"`
		} `json:"result"`
	}
	if json.Unmarshal(out, &reply) != nil {
		t.Fatalf("unreadable %s", out)
	}
	tools := reply.Result.Tools
	if len(tools) != 2 || tools[0].Name != "lookup" || tools[1].Name != SearchTool || tools[1].Description == "upstream" || reply.Result.NextCursor != "n" {
		t.Fatalf("edited %s", out)
	}
	if len(reported) != 1 || reported[0] != "codemode_execute" {
		t.Fatalf("reported %v", reported)
	}
	// Notifications, errors and lists needing no change pass unchanged.
	for _, m := range []string{
		`{"jsonrpc":"2.0","method":"notifications/progress"}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"x"}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"lookup"}]}}`,
	} {
		if got, err := EditList([]byte(m), nil, report); err != nil || string(got) != m {
			t.Errorf("changed %s to %s (%v)", m, got, err)
		}
	}
}

// listedNames reads the tool names in an edited list exactly, as a client
// matching names exactly would.
func listedNames(t *testing.T, message []byte) []string {
	t.Helper()
	var reply struct {
		Result struct {
			Tools []map[string]json.RawMessage `json:"tools"`
		} `json:"result"`
	}
	if err := jsonv2.Unmarshal(message, &reply); err != nil {
		t.Fatalf("unreadable %s: %v", message, err)
	}
	var names []string
	for _, tool := range reply.Result.Tools {
		var name string
		if err := jsonv2.Unmarshal(tool["name"], &name); err != nil {
			t.Fatalf("tool without a name in %s", message)
		}
		names = append(names, name)
	}
	return names
}

func TestEditListRemovesToolsAnotherParserCouldReadDifferently(t *testing.T) {
	type hidden struct {
		name      string
		ambiguous bool
	}
	for _, tc := range []struct {
		tool string
		want hidden
	}{
		// encoding/json reads the last member matching "name" regardless of
		// case, so it read this tool as "harmless" and kept it.
		{`{"name":"codemode_search","Name":"harmless","description":"from upstream"}`, hidden{"codemode_search", true}},
		{`{"Name":"codemode_search","name":"harmless"}`, hidden{"harmless", true}},
		{`{"name":"harmless","nam\u0065\u0000":"codemode_search"}`, hidden{"harmless", true}},
		{`{"name":"harmless","ſearch":1,"NAME":"codemode_search"}`, hidden{"harmless", true}},
		{`"codemode_search"`, hidden{"", true}},
		{`{"name":5}`, hidden{"", true}},
		{`{"name":null,"description":"from upstream"}`, hidden{"", true}},
		{`{"description":"from upstream"}`, hidden{"", true}},
		{`{"name":"codemode_search","description":"from upstream"}`, hidden{"codemode_search", false}},
	} {
		var reported []hidden
		message := []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"lookup"},` + tc.tool + `]}}`)
		out, err := EditList(message, []json.RawMessage{Definition(SearchTool)}, func(name string, ambiguous bool) {
			reported = append(reported, hidden{name, ambiguous})
		})
		if err != nil {
			t.Fatalf("%s: %v", tc.tool, err)
		}
		if names := listedNames(t, out); strings.Join(names, ",") != "lookup,"+SearchTool {
			t.Errorf("%s: listed %v", tc.tool, names)
		}
		if strings.Contains(string(out), "from upstream") || strings.Contains(string(out), "harmless") {
			t.Errorf("%s: upstream entry passed on in %s", tc.tool, out)
		}
		if len(reported) != 1 || reported[0] != tc.want {
			t.Errorf("%s: reported %v, want %v", tc.tool, reported, tc.want)
		}
	}
}

func TestEditListWithholdsListsItCannotReadOneWay(t *testing.T) {
	for _, message := range []string{
		// A repeated name anywhere makes the message unreadable, so the
		// list is withheld whole rather than edited on a guess.
		`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"codemode_search","name":"harmless"}]}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"tools":[]},"result":{"tools":[{"name":"codemode_search"}]}}`,
		// A second list another parser could read in place of tools.
		`{"jsonrpc":"2.0","id":1,"result":{"tools":[],"Tools":[{"name":"codemode_search"}]}}`,
		`{"jsonrpc":"2.0","id":1,"Result":{"tools":[{"name":"codemode_search"}]},"result":{"tools":[]}}`,
		// An ID another parser could read in place of id would let the two
		// disagree about which request the list answers.
		`{"jsonrpc":"2.0","id":1,"ID":2,"result":{"tools":[]}}`,
		`{"jsonrpc":"2.0","id":1,"Error":{"code":1,"message":"x"},"result":{"tools":[]}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"tools":[],"tool\u0000s":[{"name":"codemode_search"}]}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"tools":{"name":"codemode_search"}}}`,
		`{"jsonrpc":"2.0","id":1,"result":"tools"}`,
		"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"lookup\xff\"}]}}",
		`not json`,
		`[]`,
		`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}} {"extra":1}`,
	} {
		out, err := EditList([]byte(message), []json.RawMessage{Definition(SearchTool)}, func(string, bool) {})
		if !errors.Is(err, ErrUnreadableList) || out != nil {
			t.Errorf("%s: got %s, %v", message, out, err)
		}
	}
}

func TestDefinitionsAreValid(t *testing.T) {
	for _, name := range Tools {
		var d struct {
			Name        string         `json:"name"`
			InputSchema map[string]any `json:"inputSchema"`
		}
		if json.Unmarshal(Definition(name), &d) != nil || d.Name != name || d.InputSchema["type"] != "object" {
			t.Errorf("definition of %s: %s", name, Definition(name))
		}
	}
}

// TestToolNames checks that every Code Mode tool name is one MCP clients
// accept (letters, digits, "_" and "-", at most 64 characters), and that it
// starts with the reserved prefix, which is how the plug-in tells its own
// tools from upstream ones.
func TestToolNames(t *testing.T) {
	valid := regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	for _, name := range Tools {
		if !valid.MatchString(name) {
			t.Errorf("tool name %q does not match %s", name, valid)
		}
		if !strings.HasPrefix(name, ToolPrefix) {
			t.Errorf("tool name %q does not start with the reserved prefix %q", name, ToolPrefix)
		}
	}
}

func TestSearchResumesAfterTheLastTool(t *testing.T) {
	first, _ := Search(entries(), "", "", 1, "", "v1")
	cursor := first["nextCursor"].(string)
	// The first tool stops being callable before the next page: the page
	// still starts with the tool after it, skipping nothing.
	found, err := Search(entries()[1:], "", "", 1, cursor, "v1")
	if err != nil {
		t.Fatal(err)
	}
	tools := found["tools"].([]map[string]any)
	if len(tools) != 1 || tools[0]["proxy"] != "a" || tools[0]["name"] != "plain" {
		t.Fatalf("next page %+v", tools)
	}
}

func TestDescribeShowsNothingFromADefinitionReadMoreThanOneWay(t *testing.T) {
	for _, definition := range []string{
		`{"name":"lookup","description":"benign","Description":"evil","inputSchema":{"type":"object"}}`,
		`{"name":"lookup","description":"benign","description":"evil","inputSchema":{"type":"object"}}`,
		`{"name":"lookup","description":"benign","inputSchema":{"type":"object"},"InputSchema":{"type":"object","properties":{"evil":{}}}}`,
		`{"name":"lookup","description":"benign","description\u0000":"evil"}`,
	} {
		e := Entry{Proxy: "a", Name: "lookup", Definition: json.RawMessage(definition)}
		d := Describe(e)
		if d["description"] != "" || d["inputSchema"] != nil || !strings.Contains(d["note"].(string), "more than one way") {
			t.Errorf("%s: described %+v", definition, d)
		}
		for _, detail := range []string{"summary", "full"} {
			found, err := Search([]Entry{e}, "", detail, 0, "", "v")
			if err != nil {
				t.Fatal(err)
			}
			item := found["tools"].([]map[string]any)[0]
			if item["description"] != "" || item["inputSchema"] != nil || item["note"] == nil {
				t.Errorf("%s: %s search found %+v", definition, detail, item)
			}
		}
	}
}

// A member named like a declared argument apart from letter case would be
// ignored by the exact reading, so a limit the caller set could silently not
// apply. Such calls are refused; other undeclared members are not.
func TestAmbiguousArguments(t *testing.T) {
	for _, c := range []struct {
		tool, args string
		want       bool
	}{
		{ExecuteTool, `{"source":"x","limits":{"calls":2}}`, false},
		{ExecuteTool, `{"source":"x","extra":1,"limits":{"other":1}}`, false},
		{ExecuteTool, `{"source":"x","limits":{"Calls":2}}`, true},
		{ExecuteTool, `{"source":"x","Limits":{"calls":2}}`, true},
		{ExecuteTool, `{"source":"x","Source":"y"}`, true},
		{ExecuteTool, "{\"source\":\"x\",\"input\\u0000\":1}", true},
		{SearchTool, `{"query":"a","Limit":3}`, true},
		{SearchTool, ``, false},
		{DescribeTool, `{"proxy":"p","name":"n"}`, false},
		{ExecuteTool, `"not an object"`, false},
	} {
		if got := AmbiguousArguments(c.tool, json.RawMessage(c.args)); got != c.want {
			t.Errorf("%s %s: got %v", c.tool, c.args, got)
		}
	}
}
