package codemode

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/toolcall"
)

// The tools the plug-in answers on a Code Mode proxy, in the order they are
// listed.
const (
	SearchTool   = "codemode.search"
	DescribeTool = "codemode.describe"
	LimitsTool   = "codemode.limits"
)

// Tools lists the Code Mode tools in the order they are listed.
var Tools = []string{SearchTool, DescribeTool, LimitsTool, ExecuteTool}

// IsTool reports whether a name is one of the tools the plug-in answers.
func IsTool(name string) bool {
	for _, t := range Tools {
		if t == name {
			return true
		}
	}
	return false
}

// definitions are the Code Mode tools as clients see them. They ship with the
// plug-in, so they are not drift reviewed.
var definitions = map[string]any{
	SearchTool: map[string]any{
		"name": SearchTool,
		"description": "Find tools you can call from a Code Mode program, on this proxy and the other proxies where Code Mode is on. " +
			"Every word of the query must appear in a tool's name or description; leave it out to list every tool you can use. " +
			"detail \"summary\" returns names and the first line of each description; \"full\" adds each input schema.",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{
			"query":  map[string]any{"type": "string"},
			"detail": map[string]any{"type": "string", "enum": []string{"summary", "full"}},
			"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": maxSearchLimit},
			"cursor": map[string]any{"type": "string", "description": "The nextCursor of an earlier search with the same query."},
		}},
		"annotations": map[string]any{"readOnlyHint": true},
	},
	DescribeTool: map[string]any{
		"name":        DescribeTool,
		"description": "Describe one tool you can call from a Code Mode program: its approved input schema and the exact form to call it with.",
		"inputSchema": map[string]any{"type": "object", "required": []string{"proxy", "name"}, "properties": map[string]any{
			"proxy": map[string]any{"type": "string"},
			"name":  map[string]any{"type": "string"},
		}},
		"annotations": map[string]any{"readOnlyHint": true},
	},
	LimitsTool: map[string]any{
		"name":        LimitsTool,
		"description": "Report the limits on Code Mode runs on this gateway. A run may lower any of them with codemode.execute's limits or timeout_seconds, but not raise them.",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		"annotations": map[string]any{"readOnlyHint": true},
	},
	ExecuteTool: map[string]any{
		"name": ExecuteTool,
		"description": "Run a JavaScript program that calls tools and returns one result, so intermediate results stay out of your context. " +
			"source is the body of an async function; input is available as `input`. " +
			"Call a tool with `await connectors[\"proxy\"][\"tool\"](arguments)`, using the call form codemode.describe gives; " +
			"it resolves to the tool's result, or rejects with an error carrying the code and message a direct call would get. " +
			"Calls may run in parallel with Promise.all. console.log output is returned with the result. " +
			"Every call is authorized as if you made it directly. See codemode.limits for the limits on a run.",
		"inputSchema": map[string]any{"type": "object", "required": []string{"source"}, "properties": map[string]any{
			"source":          map[string]any{"type": "string"},
			"input":           map[string]any{},
			"timeout_seconds": map[string]any{"type": "number", "exclusiveMinimum": 0},
			"limits": map[string]any{"type": "object", "properties": map[string]any{
				"run_ms": map[string]any{"type": "integer"}, "call_ms": map[string]any{"type": "integer"},
				"memory_bytes": map[string]any{"type": "integer"}, "calls": map[string]any{"type": "integer"},
				"calls_at_once": map[string]any{"type": "integer"}, "program_bytes": map[string]any{"type": "integer"},
				"console_bytes": map[string]any{"type": "integer"}, "value_bytes": map[string]any{"type": "integer"},
			}},
		}},
	},
}

// AmbiguousArguments reports whether a Code Mode tool's arguments hold a
// member whose name differs from one its input schema declares only by letter
// case, such as "Calls" inside "limits", or holds a control character. The
// arguments are read by exact name, so such a member would be ignored and a
// limit the caller meant to set would silently not apply; the call is
// refused instead, as a call to an upstream tool would be. Members inside
// declared objects are checked the same way. Arguments that are not an
// object are left to the tool's own reading, which reports them.
func AmbiguousArguments(tool string, arguments json.RawMessage) bool {
	definition, _ := definitions[tool].(map[string]any)
	schema, _ := definition["inputSchema"].(map[string]any)
	return ambiguousMembers(schema, arguments)
}

func ambiguousMembers(schema map[string]any, raw json.RawMessage) bool {
	var members map[string]json.RawMessage
	if len(raw) == 0 || jsonv2.Unmarshal(raw, &members) != nil {
		return false
	}
	properties, _ := schema["properties"].(map[string]any)
	names := make([]string, 0, len(properties))
	for name := range properties {
		names = append(names, name)
	}
	if toolcall.Ambiguous(members, names) {
		return true
	}
	for name, property := range properties {
		if nested, ok := property.(map[string]any); ok && nested["type"] == "object" && ambiguousMembers(nested, members[name]) {
			return true
		}
	}
	return false
}

// Definition returns a Code Mode tool's definition as clients see it.
func Definition(name string) json.RawMessage {
	data, _ := json.Marshal(definitions[name])
	return data
}

// Entry is one tool a caller can call from a program.
type Entry struct {
	Proxy, Name string
	// Definition is the approved upstream definition, or nil when the tool
	// was approved without one.
	Definition json.RawMessage
}

// CallForm is the expression a program uses to call a tool.
func CallForm(proxy, name string) string {
	p, _ := json.Marshal(proxy)
	n, _ := json.Marshal(name)
	return fmt.Sprintf("connectors[%s][%s]", p, n)
}

type approved struct {
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
	// unreadable is set when the approved definition could be read more than
	// one way, so neither its description nor its schema is shown.
	unreadable bool
}

// approvedNames are the members of an approved definition Code Mode shows.
var approvedNames = []string{"description", "inputSchema"}

// approved reads the description and input schema of the approved
// definition, with the strict settings the plug-in uses for requests: names
// match exactly, and a repeated name or invalid UTF-8 is an error. A
// definition that cannot be read that way, or that holds a member another
// parser could read as description or inputSchema, is not described at all,
// so the model is never shown text an exact reading does not contain.
func (e Entry) approved() approved {
	if len(e.Definition) == 0 {
		return approved{}
	}
	var members map[string]json.RawMessage
	var a approved
	if jsonv2.Unmarshal(e.Definition, &members) != nil || members == nil || toolcall.Ambiguous(members, approvedNames) ||
		jsonv2.Unmarshal(e.Definition, &a) != nil {
		return approved{unreadable: true}
	}
	return a
}

// note explains a tool shown without an input schema.
func (a approved) note() string {
	if a.unreadable {
		return "The approved definition of this tool could be read more than one way, so its description and input schema are not shown."
	}
	return "No input schema was approved for this tool."
}

// Describe returns what codemode.describe reports for a tool.
func Describe(e Entry) map[string]any {
	a := e.approved()
	out := map[string]any{"proxy": e.Proxy, "name": e.Name, "call": CallForm(e.Proxy, e.Name), "description": a.Description}
	if len(a.InputSchema) > 0 {
		out["inputSchema"] = a.InputSchema
	} else {
		out["note"] = a.note()
	}
	return out
}

// Search limits.
const (
	defaultSearchLimit = 20
	maxSearchLimit     = 100
)

// ErrCursor reports a cursor from another query or policy set.
var ErrCursor = errors.New("the cursor is not from this search; search again without it")

// cursor records the last tool a page returned, so the next page resumes
// after it in proxy and name order even if tools became callable or stopped
// being callable in between.
type cursor struct {
	Version string `json:"v"`
	Query   string `json:"q"`
	Proxy   string `json:"p"`
	Name    string `json:"n"`
}

// after reports whether e comes after the tool a cursor names.
func (c cursor) after(e Entry) bool {
	return e.Proxy > c.Proxy || e.Proxy == c.Proxy && e.Name > c.Name
}

// Search returns what codemode.search reports: the entries matching query,
// one page at a time. Entries must be in proxy and name order. version
// identifies the policy set, so a cursor from another set is refused.
func Search(entries []Entry, query, detail string, limit int, after, version string) (map[string]any, error) {
	if limit <= 0 {
		limit = defaultSearchLimit
	}
	limit = min(limit, maxSearchLimit)
	full := detail == "full"
	if detail != "" && detail != "summary" && !full {
		return nil, errors.New(`detail must be "summary" or "full"`)
	}
	var resume *cursor
	if after != "" {
		data, err := base64.RawURLEncoding.DecodeString(after)
		var c cursor
		if err != nil || jsonv2.Unmarshal(data, &c) != nil || c.Version != version || c.Query != query {
			return nil, ErrCursor
		}
		resume = &c
	}
	terms := strings.Fields(strings.ToLower(query))
	var matched []Entry
	for _, e := range entries {
		text := strings.ToLower(e.Name + "\n" + e.approved().Description)
		all := true
		for _, term := range terms {
			if !strings.Contains(text, term) {
				all = false
				break
			}
		}
		if all && (resume == nil || resume.after(e)) {
			matched = append(matched, e)
		}
	}
	tools := []map[string]any{}
	for i := 0; i < len(matched) && len(tools) < limit; i++ {
		e := matched[i]
		a := e.approved()
		item := map[string]any{"proxy": e.Proxy, "name": e.Name, "call": CallForm(e.Proxy, e.Name)}
		if full {
			item["description"] = a.Description
			if len(a.InputSchema) > 0 {
				item["inputSchema"] = a.InputSchema
			}
		} else {
			item["description"], _, _ = strings.Cut(a.Description, "\n")
		}
		if a.unreadable {
			item["note"] = a.note()
		}
		tools = append(tools, item)
	}
	out := map[string]any{"tools": tools}
	if len(tools) < len(matched) {
		last := matched[len(tools)-1]
		data, _ := json.Marshal(cursor{Version: version, Query: query, Proxy: last.Proxy, Name: last.Name})
		out["nextCursor"] = base64.RawURLEncoding.EncodeToString(data)
	}
	return out, nil
}

// LimitsReport returns what codemode.limits reports.
func LimitsReport(s *Settings) map[string]any {
	return map[string]any{
		"run_ms": s.Max.RunMillis, "call_ms": s.Max.CallMillis, "memory_bytes": s.Max.MemoryBytes,
		"calls": s.Max.Calls, "calls_at_once": s.Max.CallsAtOnce, "program_bytes": s.Max.ProgramBytes,
		"console_bytes": s.Max.ConsoleBytes, "value_bytes": s.Max.ValueBytes, "runs_at_once": s.Runs,
		"note": "Every limit except runs_at_once is a maximum for one run, which a run may lower with codemode.execute's limits or timeout_seconds but not raise. runs_at_once is this gateway's limit on runs at the same time.",
	}
}

// ErrUnreadableList is returned by EditList for a message it cannot read
// one way only. Such a message must not be passed on.
var ErrUnreadableList = errors.New("the tool list could be read more than one way")

// The members of a tools/list reply EditList reads or that decide what the
// reply answers: the envelope's JSON-RPC members, the result's tools, and
// each tool's name.
var (
	envelopeNames = []string{"jsonrpc", "id", "method", "result", "error"}
	resultNames   = []string{"tools"}
	toolNames     = []string{"name"}
)

// EditList edits one tools/list result: it removes upstream tools whose names
// start with the reserved prefix, reporting each, and appends add. A message
// that is not a tools/list result, such as an error or a notification, is
// returned unchanged.
//
// Clients read the list with their own parsers, which usually match names
// exactly, so the list is read with the strict settings the plug-in uses for
// requests: names match exactly, and a repeated name or invalid UTF-8 is an
// error. EditList never acts on a guess about how a client will read a
// message:
//   - A message that cannot be read that way, or whose envelope holds a
//     member another parser could read as one of its JSON-RPC members, such
//     as "ID" beside "id", or whose result holds one it could read as
//     "tools", or whose tools are not an array, returns ErrUnreadableList.
//   - A tool that is not an object, whose name is missing or not a string, or
//     that holds a member another parser could read as "name" is removed and
//     reported with ambiguous set, as a reserved name is.
//
// Members differing only by letter case, or holding a control character, are
// those toolcall.Ambiguous reports.
func EditList(message []byte, add []json.RawMessage, report func(name string, ambiguous bool)) ([]byte, error) {
	var envelope map[string]json.RawMessage
	if jsonv2.Unmarshal(message, &envelope) != nil || envelope == nil || toolcall.Ambiguous(envelope, envelopeNames) {
		return nil, ErrUnreadableList
	}
	raw, ok := envelope["result"]
	if !ok {
		return message, nil
	}
	var result map[string]json.RawMessage
	if jsonv2.Unmarshal(raw, &result) != nil || toolcall.Ambiguous(result, resultNames) {
		return nil, ErrUnreadableList
	}
	listed, ok := result["tools"]
	if !ok {
		return message, nil
	}
	var tools []json.RawMessage
	if jsontext.Value(listed).Kind() != '[' || jsonv2.Unmarshal(listed, &tools) != nil {
		return nil, ErrUnreadableList
	}
	kept := make([]json.RawMessage, 0, len(tools)+len(add))
	changed := len(add) > 0
	for _, tool := range tools {
		var members map[string]json.RawMessage
		var name string
		readable := jsonv2.Unmarshal(tool, &members) == nil && members != nil
		if raw := jsontext.Value(members["name"]); readable {
			readable = raw.Kind() == '"' && jsonv2.Unmarshal(raw, &name) == nil
		}
		if !readable || toolcall.Ambiguous(members, toolNames) {
			report(name, true)
			changed = true
			continue
		}
		if strings.HasPrefix(name, ToolPrefix) {
			report(name, false)
			changed = true
			continue
		}
		kept = append(kept, tool)
	}
	if !changed {
		return message, nil
	}
	var err error
	if result["tools"], err = jsonv2.Marshal(append(kept, add...)); err != nil {
		return nil, err
	}
	if envelope["result"], err = jsonv2.Marshal(result, jsonv2.Deterministic(true)); err != nil {
		return nil, err
	}
	return jsonv2.Marshal(envelope, jsonv2.Deterministic(true))
}
