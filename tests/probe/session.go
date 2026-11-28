package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

// sessionSuite checks that a session on the older protocol belongs to the
// caller, OAuth client and proxy that opened it. Requests carrying a session
// ID that does not belong to them get 404, as for an unknown session, and
// never reach the upstream, while the owner's own requests keep working
// through any gateway sharing the key. Only an upstream that keeps sessions
// issues session IDs, so the suite runs only against one.
func sessionSuite(k keys) {
	if os.Getenv("UPSTREAM_SESSIONS") == "" {
		return
	}
	inventory, _ := json.Marshal(map[string]any{"governed": map[string]any{"upstream": upstream, "tools": map[string]any{
		"lookup": map[string]any{"facts": args("readOnly", true), "arguments": args("count", "long")},
	}}})
	publish("activated", map[string]string{"rules.cedar": exampleRules, "approved_tools.json": string(inventory), "approved_instructions.json": "{}", "checks.json": "[]"})

	a := connect(k.operator, olderProtocol)
	a.fixed = true
	// The client receives the upstream's session ID followed by the
	// gateway's tag.
	const tagged = 1 + 43
	check(len(a.session) > tagged && a.session[len(a.session)-tagged] == '.', "the session ID %q carries no tag", a.session)
	upstreamID := a.session[:len(a.session)-tagged]
	call(a, k.operator, "lookup", args("count", 1), "found")

	lookup, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "lookup", "arguments": args("count", 1)}})
	refused := func(what string, c *conn, cred credential, method string, body []byte, session string, extra http.Header) {
		before, _ := observed()
		status := sessionRequest(c, cred, method, body, session, extra)
		after, _ := observed()
		check(status == http.StatusNotFound && after == before, "%s: got %d (requests %d -> %d)", what, status, before, after)
	}
	// Another caller cannot use the session, for any request.
	refused("another caller's tool call", a, k.support, http.MethodPost, lookup, a.session, nil)
	refused("another caller's event stream", a, k.support, http.MethodGet, nil, a.session, nil)
	refused("another caller resuming the event stream", a, k.support, http.MethodGet, nil, a.session, http.Header{"Last-Event-ID": {"1"}})
	refused("another caller's session teardown", a, k.support, http.MethodDelete, nil, a.session, nil)
	// The teardown did not reach the upstream, so the session still works.
	call(a, k.operator, "lookup", args("count", 1), "found")
	// The owner cannot use it through another proxy, nor send the upstream's
	// own ID, which no gateway handed out.
	second := &conn{url: secondGateway, version: olderProtocol, fixed: true}
	refused("the session through another proxy", second, k.operator, http.MethodPost, lookup, a.session, nil)
	refused("the upstream's untagged session ID", a, k.operator, http.MethodPost, lookup, upstreamID, nil)
	refused("a changed tag", a, k.operator, http.MethodPost, lookup, a.session[:len(a.session)-1]+flip(a.session[len(a.session)-1]), nil)
	// A gateway sharing the key accepts the session from its owner.
	peer := &conn{url: peerGateway, version: olderProtocol, session: a.session, fixed: true}
	call(peer, k.operator, "lookup", args("count", 1), "found")

	// A session opened by a token naming an OAuth client in client_id belongs
	// to that client too: the same person through another client is refused,
	// and through the same client, with a new token, is not.
	byClient := func(client, jti string) credential {
		return bearerCred(token("published", args("sub", "carol", "app_roles", []string{"support"}, "client_id", client, "jti", jti)))
	}
	own := byClient("app-one", "session-1")
	c := connect(own, olderProtocol)
	c.fixed = true
	call(c, own, "lookup", args("count", 1), "found")
	refused("the same person through another client", c, byClient("app-two", "session-2"), http.MethodPost, lookup, c.session, nil)
	call(c, byClient("app-one", "session-3"), "lookup", args("count", 1), "found")
	fmt.Println("Verified that sessions belong to the caller, client and proxy that opened them.")
}

// sessionRequest sends one request carrying the given session ID, without
// opening another session when it is refused, and returns its status.
func sessionRequest(c *conn, cred credential, method string, body []byte, session string, extra http.Header) int {
	req, _ := http.NewRequest(method, c.url, bytes.NewReader(body))
	req.Header = c.headers(cred, "", "")
	req.Header.Set("Mcp-Session-Id", session)
	if method == http.MethodGet {
		req.Header.Set("Accept", "text/event-stream")
	}
	for k, v := range extra {
		req.Header[k] = v
	}
	res, err := httpClient.Do(req)
	check(err == nil, "%s: %v", method, err)
	defer res.Body.Close()
	if !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	}
	return res.StatusCode
}

// flip returns a different base64url character.
func flip(c byte) string {
	if c == 'A' {
		return "B"
	}
	return "A"
}
