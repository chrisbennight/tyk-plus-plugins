package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// sdkRules permit every call but one whose region is us, the default of
// the locate tool. The gateway fills in no defaults, so a call leaving
// region out is permitted and the server uses us: the reason the policy
// guide advises permitting known-safe values rather than forbidding unsafe
// ones.
const sdkRules = `
@id("sdk-permit") permit (principal, action, resource);
@id("sdk-no-us") forbid (principal, action, resource) when { context.strings.contains({name: "region", value: "us"}) };
`

// sdkSuite checks the gateway against an upstream built with an official
// MCP SDK, tests/upstream-ts or tests/upstream-py, as UPSTREAM_TARGET names
// it: the server receives the arguments the client sent, and checks them
// itself, applying its own defaults, and the Mcp-Param headers the gateway
// writes pass the SDK's own check. Each tool echoes the arguments the SDK
// hands it.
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
		names := []string{"plain", "fill", "locate"}
		if typescript {
			names = append(names, "strict", "loose")
		}
		tools := map[string]any{}
		for _, name := range names {
			check(catalog[name] != nil, "%s: the SDK upstream does not list %s: %v", version, name, catalog)
			tools[name] = map[string]any{"definition": catalog[name]}
		}
		// The fill checks rely on the SDK advertising zone's annotation, so
		// the gateway checks and writes, and the SDK checks, its header.
		zone, _ := catalog["fill"]["inputSchema"].(map[string]any)["properties"].(map[string]any)["zone"].(map[string]any)
		check(zone["x-mcp-header"] == "Zone", "%s: fill does not annotate zone: %v", version, catalog["fill"])
		tools["locate"].(map[string]any)["arguments"] = args("region", "string")
		publishInventory(tools, upstream, "activated")
		publish("activated", map[string]string{"rules.cedar": sdkRules})

		// What a plain object declares reaches the server.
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
		// A member the definition does not declare, and a value of another
		// type, reach the server, which drops or refuses them itself.
		sdkEcho(c, operator, "plain", args("text", "x", "extra", 1), nil, args("text", "x"))
		sdkServerRefused(c, operator, "plain", args("text", 1))
		// Defaults are not filled in: the server applies its own, server and
		// a, not the other ones its schema advertises. On the newer protocol
		// a call leaving zone out carries no header for it, and one sending
		// zone carries a header that passes the SDK's own check.
		sdkEcho(c, operator, "fill", args(), nil, args("mode", "server", "zone", "a"))
		var zoneHeader http.Header
		if version == newerProtocol {
			zoneHeader = http.Header{"Mcp-Param-Zone": {"b"}}
		}
		sdkEcho(c, operator, "fill", args("zone", "b"), zoneHeader, args("mode", "server", "zone", "b"))
		// Left out, locate's region is absent to the rules, which permit
		// the call, and the server uses its default, us.
		sdkEcho(c, operator, "locate", args("count", 1), nil, args("count", 1, "region", "us"))
		denied := c.rpc(operator, "tools/call", map[string]any{"name": "locate", "arguments": args("count", 1, "region", "us")})
		check(denied.Status == http.StatusForbidden && denied.Error != nil && denied.Error.Code == -32002,
			"locate with region us: expected the gateway's denial, got %v", denied)
		var region http.Header
		if version == newerProtocol {
			region = http.Header{"Mcp-Param-Region": {"eu"}}
			// A call whose header does not match its body never reaches the
			// server.
			headerRefusedBy(c, operator, "locate", args("count", 1, "region", "eu"), nil)
		}
		sdkEcho(c, operator, "locate", args("count", 1, "region", "eu"), region, args("count", 1, "region", "eu"))
		if typescript {
			// A schema refusing undeclared members makes the server refuse
			// them; one passing them through lets the server receive them.
			sdkServerRefused(c, operator, "strict", args("text", "x", "extra", 1))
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

// sdkServerRefused checks that a call is permitted by the gateway and
// refused by the server itself, as a tool result marked isError or a
// JSON-RPC error of its own, not one the gateway writes. A tool result must
// carry the SDK's own input validation message, which both SDKs word as a
// "validation error", and a JSON-RPC error must be the invalid-params error
// (-32602) servers answer with, which the gateway never sends, so a refusal
// written by the gateway cannot pass for the server's.
func sdkServerRefused(c *conn, cred credential, name string, arguments map[string]any) {
	r := c.rpc(cred, "tools/call", map[string]any{"name": name, "arguments": arguments})
	var result struct {
		IsError bool `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	byServer := r.Status == http.StatusOK && r.Error != nil && r.Error.Code == -32602
	if r.Error == nil {
		byServer = r.Status == http.StatusOK && json.Unmarshal(r.Result, &result) == nil && result.IsError && len(result.Content) > 0 &&
			strings.Contains(strings.ToLower(result.Content[0].Text), "validation error")
	}
	check(r.Status != http.StatusForbidden && byServer, "%s %v: expected the server's own refusal, got %v", name, arguments, r)
}

// headerRefusedBy checks that the gateway refuses a call whose Mcp-Param
// headers do not match its body, as MCP requires.
func headerRefusedBy(c *conn, cred credential, name string, arguments map[string]any, sent http.Header) {
	r := c.rpcWith(cred, "tools/call", map[string]any{"name": name, "arguments": arguments}, sent)
	check(r.Status == http.StatusBadRequest && r.Error != nil && r.Error.Code == -32020 && r.Error.Message == "Header mismatch",
		"%s %v %v: expected the gateway's header mismatch refusal, got %v", name, arguments, sent, r)
}
