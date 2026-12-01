package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// sdkRules permit every call but one whose region is us, the default of
// the locate tool, so a call leaving region out is refused only when the
// gateway decides on the default the server would use.
const sdkRules = `
@id("sdk-permit") permit (principal, action, resource);
@id("sdk-no-us") forbid (principal, action, resource) when { context.strings.contains({name: "region", value: "us"}) };
`

// sdkSuite checks the gateway against an upstream built with an official
// MCP SDK, tests/upstream-ts or tests/upstream-py, as UPSTREAM_TARGET names
// it: a member the approved definition does not declare never reaches the
// server, the server receives the defaults the rules decided on, and the
// Mcp-Param headers the gateway writes pass the SDK's own check. Each tool
// echoes the arguments the SDK hands it.
func sdkSuite() {
	for i := 0; !healthy("gateway") || !apiLoaded(gateway) || !sdkUpstreamUp(); i++ {
		check(i < 60, "gateway or SDK upstream did not become ready")
		time.Sleep(time.Second)
	}
	pointer := readJSON(filepath.Join(policyDir, "active"))
	for _, name := range files {
		data, err := os.ReadFile(filepath.Join(policyDir, "sets", pointer["set"].(string), name))
		must(err)
		staged[name] = string(data)
	}
	operator := keyCred(key("operator"))
	typescript := os.Getenv("UPSTREAM_TARGET") == "upstream-ts"
	for _, version := range []string{olderProtocol, newerProtocol} {
		c := connect(operator, version)
		check(c.version == version, "the SDK upstream should speak %s, got %s", version, c.version)
		catalog := catalogOf(c, operator)
		// Only the TypeScript server has strict, so a job wired to the other
		// server fails here rather than reporting its coverage.
		check((catalog["strict"] != nil) == typescript, "%s: %s lists %v", version, os.Getenv("UPSTREAM_TARGET"), catalog)
		names := []string{"plain", "fill", "locate", "find", "item"}
		if typescript {
			names = append(names, "strict", "loose")
		}
		tools := map[string]any{}
		for _, name := range names {
			check(catalog[name] != nil, "%s: the SDK upstream does not list %s: %v", version, name, catalog)
			tools[name] = map[string]any{"definition": catalog[name]}
		}
		// The fill check relies on the SDK advertising zone's annotation,
		// so the gateway writes, and the SDK checks, its header.
		zone, _ := catalog["fill"]["inputSchema"].(map[string]any)["properties"].(map[string]any)["zone"].(map[string]any)
		check(zone["x-mcp-header"] == "Zone", "%s: fill does not annotate zone: %v", version, catalog["fill"])
		tools["locate"].(map[string]any)["arguments"] = args("region", "string")
		if typescript {
			// strict is opted out, so only the schema the SDK advertises,
			// with additionalProperties false, makes the gateway refuse an
			// undeclared member.
			tools["strict"].(map[string]any)["undeclaredArguments"] = "forward"
		}
		publishInventory(tools, upstream, "activated")
		publish("activated", map[string]string{"rules.cedar": sdkRules})

		// What a plain object declares reaches the server; a member it does
		// not declare is refused before the server, whatever the server would
		// do with it.
		sdkEcho(c, operator, "plain", args("text", "x"), nil, args("text", "x"))
		// The gateway forwards members other software adds to a call, which
		// the server accepts: a _meta key of its own and task, on either
		// protocol, and inputResponses on the newer one.
		extras := args("_meta", args("example.com/trace", "t1"), "task", args("ttl", 60000))
		if version == newerProtocol {
			extras["inputResponses"] = args("q1", args("action", "accept", "content", args()))
		}
		sdkEchoWith(c, operator, "plain", args("text", "x"), extras, nil, args("text", "x"))
		if version == newerProtocol {
			// requestState reaches the server as sent: the TypeScript server
			// ignores one it did not issue, and the Python server refuses it
			// itself, as its request state protection requires.
			state := args("requestState", "opaque")
			if typescript {
				sdkEchoWith(c, operator, "plain", args("text", "x"), state, nil, args("text", "x"))
			} else {
				r := c.rpc(operator, "tools/call", with(with(state, "name", "plain"), "arguments", args("text", "x")))
				check(r.Status == http.StatusBadRequest && r.Error != nil && r.Error.Code == -32602 && r.Error.Message == "Invalid or expired requestState",
					"requestState: expected the Python server's own refusal, got %v", r)
			}
		}
		sdkRefused(c, operator, "plain", args("text", "x", "extra", 1))
		// Defaults are filled in before the rules decide: the server receives
		// them, and on the newer protocol the header of the annotated one
		// passes the SDK's own check. The schema advertises defaults other than
		// the ones the SDK applies itself, server and a, so only the gateway's
		// filling makes the server receive gateway and b.
		sdkEcho(c, operator, "fill", args(), nil, args("mode", "gateway", "zone", "b"))
		// Left out, locate's region is us, which the rules refuse.
		denied := c.rpc(operator, "tools/call", map[string]any{"name": "locate", "arguments": args("count", 1)})
		check(denied.Status == http.StatusForbidden && denied.Error != nil && denied.Error.Code == -32002,
			"locate without region: expected the gateway's denial, got %v", denied)
		var region http.Header
		if version == newerProtocol {
			region = http.Header{"Mcp-Param-Region": {"eu"}}
			// A call whose header does not match its body never reaches the
			// server.
			headerRefusedBy(c, operator, "locate", args("count", 1, "region", "eu"), nil)
		}
		sdkEcho(c, operator, "locate", args("count", 1, "region", "eu"), region, args("count", 1, "region", "eu"))
		// A value sent as JSON text, as some clients send it, reaches the
		// server as the value, an object through a reference and through a
		// union of objects alike, and an integer at the top level or inside
		// an object, as Claude Desktop's bridge sent one; text holding a
		// repeated member or an undeclared one is refused before the server,
		// which would otherwise read it its own way. Text that holds no value
		// of an allowed type, and a value of another type, are refused too.
		filter := args("path", "a.txt")
		sdkEcho(c, operator, "find", args("filter", `{"path": "a.txt"}`), nil, args("filter", filter))
		sdkEcho(c, operator, "find", args("filter", filter, "target", `{"database_id": "d"}`), nil,
			args("filter", filter, "target", args("database_id", "d")))
		sdkEcho(c, operator, "item", args("target", args("item_id", "33554433", "limit", 5)), nil,
			args("target", args("item_id", 33554433, "limit", 5)))
		sdkEcho(c, operator, "locate", args("count", "1", "region", "eu"), region, args("count", 1, "region", "eu"))
		sdkRefusedWith(c, operator, "item", args("target", args("item_id", "0x10", "limit", 5)),
			`Argument "target"."item_id" must be an integer, but the call sent a string. A string is accepted here only when it holds the JSON text of one such value, with no repeated member names.`)
		sdkRefusedWith(c, operator, "find", args("filter", `{"path": "a.txt", "path": "credentials.txt"}`),
			`Argument "filter" must be an object, but the call sent a string. A string is accepted here only when it holds the JSON text of one such value, with no repeated member names.`)
		sdkRefusedWith(c, operator, "find", args("filter", `{"path": "a.txt", "extra": 1}`),
			`Arguments the tool does not declare in "filter": "extra". Arguments it accepts in "filter": "path".`)
		sdkRefusedWith(c, operator, "plain", args("text", 1), `Argument "text" must be a string, but the call sent an integer.`)
		// Where the schema allows a string as well as a list, the gateway
		// forwards a string as sent, and rules see it as text. The Python SDK
		// still parses one holding a JSON list, so the server acts on a list
		// the rules never saw: the limit the policy guide describes under
		// argument types. The TypeScript SDK keeps the string.
		listText := `["a.txt", "credentials.txt"]`
		var paths any = listText
		if !typescript {
			paths = []any{"a.txt", "credentials.txt"}
		}
		sdkEcho(c, operator, "find", args("filter", filter, "paths", listText), nil, args("filter", filter, "paths", paths))
		if typescript {
			// A schema refusing undeclared members is refused before the
			// server, even for a tool opted out; one passing them through is
			// open, and the server receives them.
			sdkRefused(c, operator, "strict", args("text", "x", "extra", 1))
			sdkEcho(c, operator, "loose", args("text", "x", "extra", 1), nil, args("text", "x", "extra", 1))
		}
		fmt.Printf("Verified the gateway against the %s upstream for a %s client.\n", os.Getenv("UPSTREAM_TARGET"), version)
	}
}

// upstreamName returns the server name the upstream of this job reports.
func upstreamName() string {
	switch target := os.Getenv("UPSTREAM_TARGET"); target {
	case "upstream-ts", "upstream-py":
		return "test-" + target
	default:
		return "test-upstream"
	}
}

// sdkUpstreamUp reports whether the SDK upstream answers HTTP at all.
func sdkUpstreamUp() bool {
	res, err := httpClient.Get("http://upstream:8000/mcp")
	if err != nil {
		return false
	}
	res.Body.Close()
	return true
}

// sdkEcho calls a tool of the SDK upstream, with the headers sent, and
// checks that the arguments it echoes are received.
func sdkEcho(c *conn, cred credential, name string, arguments map[string]any, sent http.Header, received map[string]any) {
	sdkEchoWith(c, cred, name, arguments, nil, sent, received)
}

// sdkEchoWith calls a tool as sdkEcho does, with further params members.
func sdkEchoWith(c *conn, cred credential, name string, arguments, extras map[string]any, sent http.Header, received map[string]any) {
	params := map[string]any{"name": name, "arguments": arguments}
	for k, v := range extras {
		params[k] = v
	}
	r := c.rpcWith(cred, "tools/call", params, sent)
	var result struct {
		IsError bool `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	check(r.Status == http.StatusOK && r.Error == nil && json.Unmarshal(r.Result, &result) == nil && !result.IsError && len(result.Content) > 0,
		"%s %v: expected the tool's echo, got %v", name, arguments, r)
	var echoed map[string]any
	check(json.Unmarshal([]byte(result.Content[0].Text), &echoed) == nil, "%s: echo %q", name, result.Content[0].Text)
	check(sameJSON(echoed, received), "%s %v: the server received %v, want %v", name, arguments, echoed, received)
}

// sdkRefused checks that a call carrying an undeclared member gets the
// gateway's own tool result naming it, not the server's.
func sdkRefused(c *conn, cred credential, name string, arguments map[string]any) {
	sdkRefusedWith(c, cred, name, arguments, `Arguments the tool does not declare: "extra". Arguments it accepts: "text".`)
}

// sdkRefusedWith checks that a call gets the gateway's own tool result with
// the text given, not the server's.
func sdkRefusedWith(c *conn, cred credential, name string, arguments map[string]any, want string) {
	r := c.rpc(cred, "tools/call", map[string]any{"name": name, "arguments": arguments})
	var result struct {
		IsError bool `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	check(r.Status == http.StatusOK && json.Unmarshal(r.Result, &result) == nil && result.IsError && len(result.Content) == 1,
		"%s %v: expected the gateway's refusal, got %v", name, arguments, r)
	check(result.Content[0].Text == want, "%s: refusal %q, want %q", name, result.Content[0].Text, want)
}

// headerRefusedBy checks that the gateway refuses a call whose Mcp-Param
// headers do not match its body, as MCP requires.
func headerRefusedBy(c *conn, cred credential, name string, arguments map[string]any, sent http.Header) {
	r := c.rpcWith(cred, "tools/call", map[string]any{"name": name, "arguments": arguments}, sent)
	check(r.Status == http.StatusBadRequest && r.Error != nil && r.Error.Code == -32020 && r.Error.Message == "Header mismatch",
		"%s %v %v: expected the gateway's header mismatch refusal, got %v", name, arguments, sent, r)
}
