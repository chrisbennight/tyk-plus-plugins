package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-json-experiment/json/jsontext"
)

// The policy store holds immutable sets and an active pointer, and the gateway
// reports the set it enforces. The probe publishes sets in the documented store
// format and waits for that report, so every outcome is observed, not assumed.
const (
	policyDir  = "/policy"
	statusFile = "/status/status.json"
	upstream   = "http://upstream:8000/mcp"
)

var files = []string{"rules.cedar", "approved_tools.json", "approved_instructions.json", "checks.json"}

// legacyFiles are the files of a format-1 set, published by earlier builds.
var legacyFiles = []string{"rules.cedar", "tools.json", "checks.json"}

// staged holds the files of the set the probe will publish next.
var staged = map[string]string{}

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func writeSet(contents map[string]string, manifestFiles map[string]string) string {
	return writeSetFormat(2, files, contents, manifestFiles)
}

// writeSetFormat stores a set of the given format and returns its fingerprint.
func writeSetFormat(format int, files []string, contents map[string]string, manifestFiles map[string]string) string {
	hashes := map[string]string{}
	var joined strings.Builder
	for _, name := range files {
		hashes[name] = digest(contents[name])
		fmt.Fprintf(&joined, "%s\n%s\n", name, hashes[name])
	}
	set := digest(joined.String())
	final := filepath.Join(policyDir, "sets", set)
	if _, err := os.Stat(final); err == nil {
		return set
	}
	staging := filepath.Join(policyDir, "sets", ".staging-"+set)
	must(os.Mkdir(staging, 0o755))
	for _, name := range files {
		must(os.WriteFile(filepath.Join(staging, name), []byte(contents[name]), 0o644))
	}
	if manifestFiles == nil {
		manifestFiles = hashes
	}
	manifest, _ := json.Marshal(map[string]any{"format": format, "files": manifestFiles})
	must(os.WriteFile(filepath.Join(staging, "manifest.json"), manifest, 0o644))
	must(os.Rename(staging, final))
	return set
}

func pointTo(set, expect string) map[string]any {
	next := filepath.Join(policyDir, ".active-next")
	pointer, _ := json.Marshal(map[string]string{"set": set})
	must(os.WriteFile(next, pointer, 0o644))
	must(os.Rename(next, filepath.Join(policyDir, "active")))
	return awaitReport(set, expect)
}

func readReport() map[string]any {
	report := map[string]any{}
	if data, err := os.ReadFile(statusFile); err == nil {
		json.Unmarshal(data, &report)
	}
	return report
}

func awaitReport(set, expect string) map[string]any {
	deadline := time.Now().Add(10 * time.Second)
	var report map[string]any
	for time.Now().Before(deadline) {
		report = readReport()
		if report["active"] == set && report["outcome"] == expect {
			if expect == "activated" {
				check(report["enforcing"] == set, "activated set not enforced: %v", report)
			}
			return report
		}
		time.Sleep(50 * time.Millisecond)
	}
	panic(fmt.Sprintf("set %s was not %s: %v", set, expect, report))
}

// publish stages the given files over the current ones and activates the set.
func publish(expect string, changes map[string]string) map[string]any {
	for name, text := range changes {
		staged[name] = text
	}
	return pointTo(writeSet(staged, nil), expect)
}

func publishInventory(tools map[string]any, upstreamURL, expect string) {
	data, _ := json.Marshal(map[string]any{"governed": map[string]any{"upstream": upstreamURL, "tools": tools}})
	publish(expect, map[string]string{"approved_tools.json": string(data)})
}

// observed reports how many requests reached the upstream, other than those
// that opened a caller's own session on a shared connection, and the
// arguments of the last tool it ran.
func observed() (int, any) {
	res, err := httpClient.Get("http://upstream:8000/requests")
	check(err == nil, "upstream: %v", err)
	defer res.Body.Close()
	var body struct {
		Requests  int `json:"requests"`
		Arguments any `json:"arguments"`
	}
	check(json.NewDecoder(res.Body).Decode(&body) == nil, "upstream reply")
	return body.Requests - handshakeRequests, body.Arguments
}

func key(role string) string {
	body, _ := json.Marshal(map[string]any{"org_id": "default",
		"access_rights": map[string]any{
			"governed":  map[string]any{"api_id": "governed", "versions": []string{"Default"}},
			"governed2": map[string]any{"api_id": "governed2", "versions": []string{"Default"}},
			"governed3": map[string]any{"api_id": "governed3", "versions": []string{"Default"}},
			"governed4": map[string]any{"api_id": "governed4", "versions": []string{"Default"}},
			// governed5 is an exchange proxy, so Code Mode on another proxy
			// must hide its tools from key callers, who could not call them.
			"governed5": map[string]any{"api_id": "governed5", "versions": []string{"Default"}},
		},
		// Tyk's default rate limiter divides a key's rate among the gateways
		// sharing Redis, and this stack runs several, so the rate is set well
		// above any burst a test sends to one gateway. No test checks it.
		"quota_max": -1, "rate": 1000, "per": 1,
		"meta_data": map[string]any{"cedar": map[string]any{"issuer": "integration", "subject": role, "roles": []string{role}}}})
	req, _ := http.NewRequest(http.MethodPost, "http://gateway:9696/tyk/keys/create", bytes.NewReader(body))
	req.Header.Set("X-Tyk-Authorization", os.Getenv("TYK_GW_SECRET"))
	req.Header.Set("Content-Type", "application/json")
	res, err := httpClient.Do(req)
	check(err == nil && res.StatusCode == http.StatusOK, "creating key: %v", err)
	defer res.Body.Close()
	var created struct{ Key string }
	check(json.NewDecoder(res.Body).Decode(&created) == nil, "key reply")
	return created.Key
}

// token asks the test issuer to sign claims. A nil value removes a claim.
func token(signingKey string, claims map[string]any) string {
	all := map[string]any{"iss": "https://issuer.test", "aud": "governed-mcp", "sub": "alice", "exp": time.Now().Add(5 * time.Minute).Unix()}
	for k, v := range claims {
		if v == nil {
			delete(all, k)
		} else {
			all[k] = v
		}
	}
	body, _ := json.Marshal(all)
	res, err := httpClient.Post("http://issuer:8000/token?key="+signingKey, "application/json", bytes.NewReader(body))
	check(err == nil && res.StatusCode == http.StatusOK, "issuing token: %v", err)
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	return string(data)
}

// call makes a tool call and checks where it went. With no expected text the
// call must be refused before reaching the upstream; otherwise it must reach
// the upstream exactly once with these arguments and return that text.
func call(c *conn, cred credential, name string, arguments map[string]any, expected ...string) response {
	before, _ := observed()
	r := c.rpc(cred, "tools/call", map[string]any{"name": name, "arguments": arguments})
	after, args := observed()
	check(len(r.ID) > 0, "%s: reply has no ID: %v", name, r)
	if len(expected) == 0 {
		// Refused tool calls carry the plug-in's denial, whatever the reason.
		check(r.Status == http.StatusForbidden && r.Error != nil && r.Error.Code == -32002 && r.Error.Message == "Tool call denied" && after == before,
			"%s: expected the plug-in's refusal with no dispatch, got %v (requests %d -> %d)", name, r, before, after)
		return r
	}
	var result struct {
		Content []map[string]any `json:"content"`
	}
	check(r.Status == http.StatusOK && json.Unmarshal(r.Result, &result) == nil, "%s: expected success, got %v", name, r)
	check(reflect.DeepEqual(result.Content, []map[string]any{{"type": "text", "text": expected[0]}}), "%s: content %v", name, result.Content)
	check(after == before+1, "%s: expected one dispatch, requests %d -> %d", name, before, after)
	check(sameJSON(args, arguments), "%s: upstream saw %v, sent %v", name, args, arguments)
	return r
}

// unchangedCall makes a tool call and checks that it reaches the upstream
// once with exactly the arguments sent, whatever the tool's approved
// definition declares: the gateway does not check arguments against it, and
// fills in no defaults, so the upstream checks them itself. The upstream's
// answer is not checked.
func unchangedCall(c *conn, cred credential, name string, arguments map[string]any) {
	before, _ := observed()
	r := c.rpc(cred, "tools/call", map[string]any{"name": name, "arguments": arguments})
	after, _ := observed()
	check(r.Status == http.StatusOK, "%s: expected the upstream's answer, got %v", name, r)
	check(after == before+1, "%s: expected one dispatch, requests %d -> %d", name, before, after)
	var received struct {
		Params struct {
			Arguments any `json:"arguments"`
		} `json:"params"`
	}
	check(json.Unmarshal([]byte(lastCall()), &received) == nil, "%s: upstream received %s", name, lastCall())
	check(sameJSON(received.Params.Arguments, arguments), "%s: upstream received %v, sent %v", name, received.Params.Arguments, arguments)
}

// headerTooLarge makes a tool call on the newer protocol with the Mcp-Param
// headers sent, and checks that the gateway answers it with a tool result
// marked isError naming the header too long to forward, without calling the
// upstream, rather than with the header mismatch a client would answer by
// listing tools and retrying.
func headerTooLarge(c *conn, cred credential, name string, arguments map[string]any, sent http.Header, header string) {
	before, _ := observed()
	r := c.rpcWith(cred, "tools/call", map[string]any{"name": name, "arguments": arguments}, sent)
	after, _ := observed()
	var result struct {
		IsError bool             `json:"isError"`
		Content []map[string]any `json:"content"`
	}
	check(r.Status == http.StatusOK && r.Error == nil && json.Unmarshal(r.Result, &result) == nil, "%s: expected a tool result, got %v", name, r)
	text := ""
	if len(result.Content) == 1 {
		text, _ = result.Content[0]["text"].(string)
	}
	check(result.IsError && strings.Contains(text, "its "+header+" header") && strings.Contains(text, "Send a shorter value"),
		"%s: result %v %v", name, result.IsError, result.Content)
	check(after == before, "%s: a header too long to forward reached the upstream (requests %d -> %d)", name, before, after)
}

// refusedRequest sends a tools/call whose top-level members the caller
// supplies, beside the usual jsonrpc, id and method, and checks that it never
// reached the upstream. Tyk itself refuses case variants of some members it
// routes on, so only a call Tyk passes on must carry the plug-in's refusal.
func refusedRequest(c *conn, cred credential, name string, members map[string]any, byPlugin bool) {
	before, _ := observed()
	c.lastID++
	id := c.lastID
	body := map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call"}
	for k, v := range members {
		body[k] = v
	}
	data, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, c.url, bytes.NewReader(data))
	req.Header = c.headers(cred, "tools/call", name)
	res, err := httpClient.Do(req)
	check(err == nil, "%s: %v", data, err)
	defer res.Body.Close()
	r := decode(res, id)
	after, _ := observed()
	check(after == before, "%s: reached the upstream (requests %d -> %d)", data, before, after)
	if byPlugin {
		check(r.Status == http.StatusForbidden && r.Error != nil && r.Error.Code == -32002 && r.Error.Message == "Tool call denied" && string(r.ID) == strconv.Itoa(id),
			"%s: expected the plug-in's refusal with the request's ID, got %s", data, r.Raw)
		return
	}
	check(r.Status >= 400 && r.Error != nil, "%s: expected a refusal, got %v", data, r)
}

// encodedCall sends a permitted tools/call whose arguments are the given JSON
// text, inside an envelope with extra spaces, and checks that it reached the
// upstream once, written from the gateway's reading rather than as sent.
func encodedCall(c *conn, cred credential, name, arguments, expected string) {
	before, _ := observed()
	c.lastID++
	id := c.lastID
	params, err := json.Marshal(c.params(map[string]any{"name": name, "arguments": json.RawMessage(arguments)}))
	check(err == nil, "%s: %v", arguments, err)
	sent := fmt.Sprintf("{ \"jsonrpc\" : \"2.0\" ,\n  \"id\" : %d , \"method\" : \"tools/call\" , \"params\" : %s }", id, params)
	req, _ := http.NewRequest(http.MethodPost, c.url, strings.NewReader(sent))
	req.Header = c.headers(cred, "tools/call", name)
	res, err := httpClient.Do(req)
	check(err == nil, "%s: %v", sent, err)
	defer res.Body.Close()
	r := decode(res, id)
	var result struct {
		Content []map[string]any `json:"content"`
	}
	check(r.Status == http.StatusOK && json.Unmarshal(r.Result, &result) == nil, "%s: expected success, got %v", sent, r)
	check(reflect.DeepEqual(result.Content, []map[string]any{{"type": "text", "text": expected}}), "%s: content %v", sent, result.Content)
	after, _ := observed()
	check(after == before+1, "%s: expected one dispatch, requests %d -> %d", sent, before, after)
	want := jsontext.Value(sent)
	check(want.Format() == nil, "%s: not valid JSON", sent)
	got := lastCall()
	check(got == string(want), "%s: upstream received\n%s\nwant\n%s", sent, got, want)
}

// forwardedCall makes a tool call, with the headers sent on the newer
// protocol, and checks that it reaches the upstream once with the arguments
// sent, and, on the newer protocol, with header as its only Mcp-Param
// header, Mcp-Param-Region.
func forwardedCall(c *conn, cred credential, name string, arguments map[string]any, sent http.Header, header string) {
	if c.version != newerProtocol {
		sent = nil
	}
	before, _ := observed()
	r := c.rpcWith(cred, "tools/call", map[string]any{"name": name, "arguments": arguments}, sent)
	after, args := observed()
	check(r.Status == http.StatusOK && r.Error == nil, "%s: expected success, got %v", name, r)
	check(after == before+1, "%s: expected one dispatch, requests %d -> %d", name, before, after)
	check(sameJSON(args, arguments), "%s: upstream saw %v, sent %v", name, args, arguments)
	if c.version != newerProtocol {
		header = ""
	}
	res, err := httpClient.Get("http://upstream:8000/requests")
	check(err == nil, "upstream: %v", err)
	defer res.Body.Close()
	var body struct {
		RegionHeader string   `json:"regionHeader"`
		ParamHeaders []string `json:"paramHeaders"`
	}
	check(json.NewDecoder(res.Body).Decode(&body) == nil, "upstream reply")
	check(body.RegionHeader == header, "%s: Mcp-Param-Region %q, want %q", name, body.RegionHeader, header)
	want := []string{}
	if header != "" {
		want = []string{"Mcp-Param-Region"}
	}
	check(slices.Equal(body.ParamHeaders, want), "%s: upstream received Mcp-Param headers %v, want %v", name, body.ParamHeaders, want)
}

// headerRefused makes a tool call on the newer protocol with the Mcp-Param
// headers sent, and checks that the gateway refuses it as MCP requires of a
// header that does not match the body, without calling the upstream.
func headerRefused(c *conn, cred credential, name string, arguments map[string]any, sent http.Header) {
	before, _ := observed()
	r := c.rpcWith(cred, "tools/call", map[string]any{"name": name, "arguments": arguments}, sent)
	after, _ := observed()
	check(r.Status == http.StatusBadRequest && r.Error != nil && r.Error.Code == -32020 && r.Error.Message == "Header mismatch" && after == before,
		"%s %v %v: expected the header mismatch refusal with no dispatch, got %v (requests %d -> %d)", name, arguments, sent, r, before, after)
}

// lastCall returns the exact body of the last tools/call the upstream received.
func lastCall() string {
	res, err := httpClient.Get("http://upstream:8000/requests")
	check(err == nil, "upstream: %v", err)
	defer res.Body.Close()
	var body struct {
		LastCall string `json:"lastCall"`
	}
	check(json.NewDecoder(res.Body).Decode(&body) == nil, "upstream reply")
	return body.LastCall
}

// refusedEnvelope sends a request that Tyk routes as method, with extra
// top-level members, and checks that the plug-in refuses it before the
// upstream sees it.
func refusedEnvelope(c *conn, cred credential, method string, members map[string]any) {
	before, _ := observed()
	c.lastID++
	id := c.lastID
	body := map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": c.params(map[string]any{})}
	for k, v := range members {
		body[k] = v
	}
	data, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, c.url, bytes.NewReader(data))
	req.Header = c.headers(cred, method, "")
	res, err := httpClient.Do(req)
	check(err == nil, "%s: %v", data, err)
	defer res.Body.Close()
	r := decode(res, id)
	after, _ := observed()
	check(r.Status == http.StatusForbidden && r.Error != nil && r.Error.Code == -32002 && r.Error.Message == "Request denied" && string(r.ID) == strconv.Itoa(id) && after == before,
		"%s: expected the plug-in's refusal with the request's ID and no dispatch, got %s (requests %d -> %d)", data, r.Raw, before, after)
}

// refusedUnreadable sends a request whose body repeats a member Tyk does not
// read, so Tyk passes it on and the plug-in's strict reading rejects it. The
// refusal carries a null ID: a reading that stopped part way cannot show that
// the body holds only one ID, and JSON-RPC 2.0 section 5 requires a null ID
// when the ID could not be detected.
func refusedUnreadable(c *conn, cred credential, method, name, message string) {
	before, _ := observed()
	c.lastID++
	id := c.lastID
	params := map[string]any{}
	if name != "" {
		params = map[string]any{"name": name, "arguments": map[string]any{}}
	}
	data, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": c.params(params)})
	data = append(data[:len(data)-1], `,"x":1,"x":2}`...)
	req, _ := http.NewRequest(http.MethodPost, c.url, bytes.NewReader(data))
	req.Header = c.headers(cred, method, name)
	res, err := httpClient.Do(req)
	check(err == nil, "%s: %v", data, err)
	defer res.Body.Close()
	r := decode(res, id)
	after, _ := observed()
	check(r.Status == http.StatusForbidden && r.Error != nil && r.Error.Code == -32002 && r.Error.Message == message && string(r.ID) == "null" && after == before,
		"%s: expected the plug-in's refusal with a null ID and no dispatch, got %s (requests %d -> %d)", data, r.Raw, before, after)
}

// mismatchedName sends a tools/call for one tool whose Mcp-Name header names
// another, and checks that Tyk refuses it with HTTP 400 and -32020 before it
// reaches the upstream. Tyk makes this check before any plug-in runs, so the
// header, Tyk's reading and Cedar's reading always name the same tool; this
// keeps a Tyk upgrade from dropping it unnoticed.
func mismatchedName(c *conn, cred credential, name, header string) {
	before, _ := observed()
	c.lastID++
	id := c.lastID
	data, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call",
		"params": c.params(map[string]any{"name": name, "arguments": map[string]any{}})})
	req, _ := http.NewRequest(http.MethodPost, c.url, bytes.NewReader(data))
	req.Header = c.headers(cred, "tools/call", header)
	res, err := httpClient.Do(req)
	check(err == nil, "%s: %v", data, err)
	defer res.Body.Close()
	r := decode(res, id)
	after, _ := observed()
	check(r.Status == http.StatusBadRequest && r.Error != nil && r.Error.Code == -32020 && after == before,
		"tools/call %s with Mcp-Name %s: expected 400 and -32020 with no dispatch, got %v (requests %d -> %d)", name, header, r, before, after)
}

func sameJSON(a, b any) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	var x, y any
	json.Unmarshal(ja, &x)
	json.Unmarshal(jb, &y)
	return reflect.DeepEqual(x, y)
}

// refused checks that the gateway refuses a call before the upstream sees it.
func refused(c *conn, cred credential) {
	before, _ := observed()
	r := c.rpc(cred, "tools/call", map[string]any{"name": "lookup", "arguments": map[string]any{}})
	after, _ := observed()
	check((r.Status == http.StatusUnauthorized || r.Status == http.StatusForbidden) && after == before, "expected refusal, got %v", r)
}

// sameRefusal reports whether two refusals are indistinguishable to a client:
// the same status and the same reply body apart from the echoed request ID.
func sameRefusal(a, b response) bool {
	body := func(r response) map[string]any {
		var m map[string]any
		if json.Unmarshal(r.Raw, &m) != nil {
			return nil
		}
		delete(m, "id")
		return m
	}
	ab, bb := body(a), body(b)
	return a.Error != nil && b.Error != nil && ab != nil && a.Status == b.Status && reflect.DeepEqual(ab, bb)
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

// upstreamVersion reports the protocol version the gateway sent upstream on
// the last request that reached it.
func upstreamVersion() string {
	res, err := httpClient.Get("http://upstream:8000/requests")
	check(err == nil, "upstream: %v", err)
	defer res.Body.Close()
	var body struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	check(json.NewDecoder(res.Body).Decode(&body) == nil, "upstream reply")
	return body.ProtocolVersion
}

// upstreamRejectsNewer asks the upstream directly, bypassing the gateway,
// whether it refuses the newer protocol version: an older-only server
// rejects the request and lists only older versions.
func upstreamRejectsNewer() (bool, string) {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": map[string]any{"_meta": map[string]any{
		"io.modelcontextprotocol/protocolVersion": newerProtocol, "io.modelcontextprotocol/clientCapabilities": map[string]any{}}}})
	req, _ := http.NewRequest(http.MethodPost, upstream, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", newerProtocol)
	req.Header.Set("Mcp-Method", "server/discover")
	res, err := httpClient.Do(req)
	check(err == nil, "upstream discovery: %v", err)
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	text := string(data)
	return res.StatusCode == http.StatusBadRequest && strings.Contains(text, "Unsupported protocol version") &&
		strings.Contains(text, olderProtocol) && !strings.Contains(text, newerProtocol), text
}
