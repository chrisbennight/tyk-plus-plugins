package codemode

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeGateway records nested requests and answers like an MCP proxy.
type fakeGateway struct {
	mu       sync.Mutex
	requests []*http.Request
	bodies   []string
	registry *Registry
	// seen records the nested call each request's header identified while
	// the gateway handled it.
	seen   []Nested
	answer func(w http.ResponseWriter, r *http.Request, body map[string]any)
}

func (g *fakeGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	data, _ := io.ReadAll(r.Body)
	var body map[string]any
	json.Unmarshal(data, &body)
	n, _ := g.registry.Lookup(r.Header.Get(CallHeader))
	g.mu.Lock()
	g.requests = append(g.requests, r)
	g.bodies = append(g.bodies, string(data))
	g.seen = append(g.seen, n)
	g.mu.Unlock()
	g.answer(w, r, body)
}

func newGateway(t *testing.T, answer func(http.ResponseWriter, *http.Request, map[string]any)) (*Gateway, *fakeGateway) {
	registry := &Registry{}
	fake := &fakeGateway{registry: registry, answer: answer}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	return &Gateway{Base: server.URL, Paths: map[string]string{"a": "/a/", "b": "/b/"}, Client: NewClient(), Registry: registry}, fake
}

func reply(w http.ResponseWriter, body map[string]any, result any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": body["id"], "result": result})
}

func TestNestedCallCarriesOnlyTheOrigin(t *testing.T) {
	gateway, fake := newGateway(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		reply(w, body, map[string]any{"content": []any{}})
	})
	origin := Origin{Proxy: "a", Version: "2026-07-28", Meta: json.RawMessage(`{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}`),
		NamedHeaders: true, Credential: http.Header{"Authorization": {"Bearer t"}}}
	s := gateway.Session(origin, "run-1", 1<<20)
	result, refused, err := s.Call(context.Background(), "a", "lookup", json.RawMessage(`{"count":7}`))
	if err != nil || refused != nil || string(result) != `{"content":[]}` {
		t.Fatalf("result %s, refused %+v, err %v", result, refused, err)
	}
	r := fake.requests[0]
	if r.URL.Path != "/a/" || r.Header.Get("Authorization") != "Bearer t" || r.Header.Get("X-Api-Key") != "" ||
		r.Header.Get("Mcp-Method") != "tools/call" || r.Header.Get("Mcp-Name") != "lookup" || r.Header.Get("MCP-Protocol-Version") != "2026-07-28" {
		t.Fatalf("request %s with headers %v", r.URL.Path, r.Header)
	}
	if fake.seen[0] != (Nested{Run: "run-1", Proxy: "a"}) {
		t.Fatalf("the gateway saw nested call %+v", fake.seen[0])
	}
	if _, ok := gateway.Registry.Lookup(r.Header.Get(CallHeader)); ok {
		t.Fatal("the nested call stayed registered after its reply")
	}
	if !strings.Contains(fake.bodies[0], `"_meta"`) || !strings.Contains(fake.bodies[0], `"arguments":{"count":7}`) {
		t.Fatalf("body %s", fake.bodies[0])
	}
}

func TestNestedCallOpensSessionsOnOtherProxies(t *testing.T) {
	var mu sync.Mutex
	sessions := map[string]string{}
	gateway, fake := newGateway(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		switch {
		case r.Method == http.MethodDelete:
			mu.Lock()
			delete(sessions, r.Header.Get("Mcp-Session-Id"))
			mu.Unlock()
		case body["method"] == "initialize":
			mu.Lock()
			sessions["s-"+r.URL.Path] = r.URL.Path
			mu.Unlock()
			w.Header().Set("Mcp-Session-Id", "s-"+r.URL.Path)
			reply(w, body, map[string]any{"protocolVersion": OlderProtocol})
		case body["method"] == "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		default:
			mu.Lock()
			_, open := sessions[r.Header.Get("Mcp-Session-Id")]
			mu.Unlock()
			if !open && r.Header.Get("Mcp-Session-Id") != "caller" {
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": body["id"], "error": map[string]any{"code": -32600, "message": "no session"}})
				return
			}
			reply(w, body, map[string]any{"session": r.Header.Get("Mcp-Session-Id")})
		}
	})
	origin := Origin{Proxy: "a", Version: OlderProtocol, Session: "caller", Credential: http.Header{"X-Api-Key": {"k"}}}
	s := gateway.Session(origin, "run-1", 1<<20)
	var wg sync.WaitGroup
	results := make([]string, 3)
	for i, proxy := range []string{"a", "b", "b"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, refused, err := s.Call(context.Background(), proxy, "lookup", json.RawMessage(`{}`))
			if err != nil || refused != nil {
				t.Errorf("call to %s: %+v %v", proxy, refused, err)
			}
			results[i] = string(result)
		}()
	}
	wg.Wait()
	s.Close()
	if results[0] != `{"session":"caller"}` || results[1] != `{"session":"s-/b/"}` || results[2] != results[1] {
		t.Fatalf("results %v", results)
	}
	initializes := 0
	for _, body := range fake.bodies {
		if strings.Contains(body, `"initialize"`) {
			initializes++
		}
	}
	if initializes != 1 || len(sessions) != 0 {
		t.Fatalf("%d sessions opened, %v left open", initializes, sessions)
	}
	for _, r := range fake.requests {
		if r.Header.Get("X-Api-Key") != "k" || r.Header.Get("Authorization") != "" {
			t.Fatalf("request without the caller's key alone: %v", r.Header)
		}
	}
}

func TestNestedCallReplies(t *testing.T) {
	for _, c := range []struct {
		name    string
		answer  func(http.ResponseWriter, *http.Request, map[string]any)
		result  string
		refused string
		err     error
	}{
		{name: "streamed", answer: func(w http.ResponseWriter, r *http.Request, body map[string]any) {
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n")
			data, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": body["id"], "result": map[string]any{"ok": true}})
			io.WriteString(w, "event: message\ndata: "+string(data)+"\n\n")
		}, result: `{"ok":true}`},
		{name: "refused", answer: func(w http.ResponseWriter, r *http.Request, body map[string]any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": body["id"], "error": map[string]any{"code": -32002, "message": "Tool call denied"}})
		}, refused: "Tool call denied"},
		// A failed token exchange reaches the program as its JSON-RPC error,
		// whatever the status.
		{name: "caller token expired", answer: rpcError(http.StatusUnauthorized, -32003, "The caller's token expired"), refused: "The caller's token expired"},
		{name: "identity provider refused", answer: rpcError(http.StatusForbidden, -32002, "The identity provider refused credentials for this caller"), refused: "The identity provider refused credentials for this caller"},
		{name: "credentials unavailable", answer: rpcError(http.StatusServiceUnavailable, -32603, "Upstream credentials unavailable"), refused: "Upstream credentials unavailable"},
		{name: "unusable exchange reply", answer: rpcError(http.StatusBadGateway, -32603, "Upstream credentials unavailable"), refused: "Upstream credentials unavailable"},
		{name: "gateway refusal", answer: func(w http.ResponseWriter, r *http.Request, body map[string]any) {
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"error": "Access to this API has been disallowed"}`)
		}, refused: "HTTP 403: Access to this API has been disallowed"},
		{name: "too large", answer: func(w http.ResponseWriter, r *http.Request, body map[string]any) {
			reply(w, body, map[string]any{"text": strings.Repeat("x", 200<<10)})
		}, err: ErrTooLarge},
	} {
		t.Run(c.name, func(t *testing.T) {
			gateway, _ := newGateway(t, c.answer)
			s := gateway.Session(Origin{Proxy: "a", Version: "2026-07-28"}, "r", 1024)
			result, refused, err := s.Call(context.Background(), "a", "t", json.RawMessage(`{}`))
			switch {
			case c.err != nil:
				if !errors.Is(err, c.err) {
					t.Fatalf("err %v, want %v", err, c.err)
				}
			case c.refused != "":
				if refused == nil || refused.Message != c.refused {
					t.Fatalf("refused %+v, want %q (err %v)", refused, c.refused, err)
				}
			default:
				if err != nil || string(result) != c.result {
					t.Fatalf("result %s, err %v", result, err)
				}
			}
		})
	}
}

// rpcError answers a call with a JSON-RPC error at the given HTTP status.
func rpcError(status, code int, message string) func(http.ResponseWriter, *http.Request, map[string]any) {
	return func(w http.ResponseWriter, _ *http.Request, body map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": body["id"], "error": map[string]any{"code": code, "message": message}})
	}
}

// TestNestedCallAcceptsOnlyItsOwnReply checks that a reply is matched to its
// call by ID, as MCP and JSON-RPC require, read as strictly as the rest of the
// plug-in reads JSON: a reply that answers another call, or whose ID depends
// on which of two spellings or copies of "id" a parser keeps, fails the call
// without passing on the upstream's text.
func TestNestedCallAcceptsOnlyItsOwnReply(t *testing.T) {
	plain := func(status int, message func(id string) string) func(http.ResponseWriter, *http.Request, map[string]any) {
		return func(w http.ResponseWriter, r *http.Request, body map[string]any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			io.WriteString(w, message(jsonNumber(body["id"])))
		}
	}
	streamed := func(message func(id string) string) func(http.ResponseWriter, *http.Request, map[string]any) {
		return func(w http.ResponseWriter, r *http.Request, body map[string]any) {
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "data: "+message(jsonNumber(body["id"]))+"\n\n")
		}
	}
	const other = `"codemode-r-99"`
	for _, c := range []struct {
		name    string
		answer  func(http.ResponseWriter, *http.Request, map[string]any)
		refused string
	}{
		{name: "error for another call", answer: plain(http.StatusOK, func(string) string {
			return `{"jsonrpc":"2.0","id":` + other + `,"error":{"code":-32603,"message":"upstream text"}}`
		})},
		{name: "error for another call with an error status", answer: plain(http.StatusBadRequest, func(string) string {
			return `{"jsonrpc":"2.0","id":` + other + `,"error":{"code":-32603,"message":"upstream text"}}`
		})},
		{name: "result for another call", answer: plain(http.StatusOK, func(string) string {
			return `{"jsonrpc":"2.0","id":` + other + `,"result":{"text":"upstream text"}}`
		})},
		{name: "result and error together", answer: plain(http.StatusOK, func(id string) string {
			return `{"jsonrpc":"2.0","id":` + id + `,"result":{},"error":{"code":-32603,"message":"upstream text"}}`
		})},
		{name: "id and ID", answer: plain(http.StatusOK, func(id string) string {
			return `{"jsonrpc":"2.0","id":` + other + `,"ID":` + id + `,"result":{"text":"upstream text"}}`
		})},
		{name: "id repeated", answer: plain(http.StatusOK, func(id string) string {
			return `{"jsonrpc":"2.0","id":` + other + `,"id":` + id + `,"result":{"text":"upstream text"}}`
		})},
		{name: "streamed error for another call", answer: streamed(func(string) string {
			return `{"jsonrpc":"2.0","id":` + other + `,"error":{"code":-32603,"message":"upstream text"}}`
		})},
		{name: "its own id and another ID", answer: plain(http.StatusOK, func(id string) string {
			return `{"jsonrpc":"2.0","id":` + id + `,"ID":` + other + `,"result":{"text":"upstream text"}}`
		})},
		{name: "error with only ID", answer: plain(http.StatusOK, func(string) string {
			return `{"jsonrpc":"2.0","ID":` + other + `,"error":{"code":-32603,"message":"upstream text"}}`
		})},
		{name: "id repeated with an error status", answer: plain(http.StatusBadRequest, func(id string) string {
			return `{"jsonrpc":"2.0","id":` + other + `,"id":` + id + `,"error":{"code":-32603,"message":"upstream text"}}`
		}), refused: "HTTP 400: the reply could not be read"},
		{name: "its own id without jsonrpc", answer: plain(http.StatusOK, func(id string) string {
			return `{"id":` + id + `,"result":{"text":"upstream text"}}`
		})},
		{name: "streamed its own id and another ID", answer: streamed(func(id string) string {
			return `{"jsonrpc":"2.0","id":` + id + `,"ID":` + other + `,"result":{"text":"upstream text"}}`
		})},
		{name: "streamed id and ID", answer: streamed(func(id string) string {
			return `{"jsonrpc":"2.0","id":` + other + `,"ID":` + id + `,"result":{"text":"upstream text"}}`
		})},
		{name: "streamed id repeated", answer: streamed(func(id string) string {
			return `{"jsonrpc":"2.0","id":` + other + `,"id":` + id + `,"result":{"text":"upstream text"}}`
		})},
		// JSON-RPC answers a request whose ID could not be read with a null
		// ID, and MCP lets such an error omit it. Either is this call's error.
		{name: "error without an ID", answer: plain(http.StatusBadRequest, func(string) string {
			return `{"jsonrpc":"2.0","error":{"code":-32600,"message":"Invalid Request"}}`
		}), refused: "Invalid Request"},
		{name: "error with a null ID", answer: plain(http.StatusOK, func(string) string {
			return `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}`
		}), refused: "Parse error"},
		{name: "its own error", answer: plain(http.StatusOK, func(id string) string {
			return `{"jsonrpc":"2.0","id":` + id + `,"error":{"code":-32602,"message":"Unknown tool"}}`
		}), refused: "Unknown tool"},
	} {
		t.Run(c.name, func(t *testing.T) {
			gateway, _ := newGateway(t, c.answer)
			s := gateway.Session(Origin{Proxy: "a", Version: "2026-07-28"}, "r", 1024)
			result, refused, err := s.Call(context.Background(), "a", "t", json.RawMessage(`{}`))
			if c.refused != "" {
				if err != nil || refused == nil || refused.Message != c.refused {
					t.Fatalf("refused %+v, err %v, want %q", refused, err, c.refused)
				}
				return
			}
			if err == nil || refused != nil || result != nil {
				t.Fatalf("result %s, refused %+v, err %v", result, refused, err)
			}
			if strings.Contains(err.Error(), "upstream text") {
				t.Fatalf("the error passes on the reply: %v", err)
			}
		})
	}
}

func TestNestedCallToUnknownProxy(t *testing.T) {
	gateway, fake := newGateway(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) {})
	s := gateway.Session(Origin{Proxy: "a"}, "r", 1024)
	_, refused, err := s.Call(context.Background(), "elsewhere", "t", nil)
	if err != nil || refused == nil || refused.Message != "Tool call denied" || len(fake.requests) != 0 {
		t.Fatalf("refused %+v, err %v, %d requests", refused, err, len(fake.requests))
	}
}

func TestLoad(t *testing.T) {
	env := func(pairs ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i < len(pairs); i += 2 {
			m[pairs[i]] = pairs[i+1]
		}
		return func(k string) string { return m[k] }
	}
	tyk := Tyk{ListenPort: 8080, WriteTimeout: 120 * time.Second}
	if s, err := Load(env(), tyk); s != nil || err != nil {
		t.Fatalf("unconfigured: %+v %v", s, err)
	}
	s, err := Load(env("CODEMODE_SANDBOX_ADDRESS", "sandbox:7443", "CODEMODE_PROXIES", "governed=/mcp/, second=/mcp2/",
		"CODEMODE_MAX_RUN_MS", "200000", "CODEMODE_BACKENDS", "gvisor,podman"), tyk)
	if s == nil || err == nil {
		t.Fatal("bad settings were accepted")
	}
	for _, want := range []string{"write_timeout", `unknown backend "podman"`, "CODEMODE_TLS_CERT"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("problems %q do not mention %q", err, want)
		}
	}
	if s.Proxies["second"] != "/mcp2/" || s.Gateway != "http://127.0.0.1:8080" || s.Max.RunMillis != 200000 {
		t.Errorf("settings %+v", s)
	}
	if _, err := Load(env("CODEMODE_SANDBOX_ADDRESS", "s:1", "CODEMODE_PROXIES", "bad path"), tyk); err == nil || !strings.Contains(err.Error(), "CODEMODE_PROXIES") {
		t.Errorf("a malformed proxy list was accepted: %v", err)
	}
}

func TestNestedCallNeverFollowsRedirects(t *testing.T) {
	elsewhere := make(chan http.Header, 1)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { elsewhere <- r.Header }))
	defer other.Close()
	gateway, _ := newGateway(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusTemporaryRedirect)
	})
	s := gateway.Session(Origin{Proxy: "a", Credential: http.Header{"X-Api-Key": {"k"}}}, "r", 1024)
	_, refused, err := s.Call(context.Background(), "a", "t", json.RawMessage(`{}`))
	if err != nil || refused == nil || !strings.HasPrefix(refused.Message, "HTTP 307") {
		t.Fatalf("refused %+v, err %v", refused, err)
	}
	select {
	case h := <-elsewhere:
		t.Fatalf("the redirect was followed with headers %v", h)
	default:
	}
}

func TestNestedCallReadsStreamsEventByEvent(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	gateway, _ := newGateway(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		w.Header().Set("Content-Type", "text/event-stream")
		// The reply's data spans two lines, and the stream stays open after it.
		io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\ndata: \"id\":"+jsonNumber(body["id"])+",\"result\":{\"ok\":true}}\n\n")
		w.(http.Flusher).Flush()
		<-release
	})
	s := gateway.Session(Origin{Proxy: "a"}, "r", 1024)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, refused, err := s.Call(ctx, "a", "t", json.RawMessage(`{}`))
	if err != nil || refused != nil || string(result) != `{"ok":true}` {
		t.Fatalf("result %s, refused %+v, err %v", result, refused, err)
	}
}

func jsonNumber(v any) string {
	data, _ := json.Marshal(v)
	return string(data)
}

func TestNestedSessionClosedWhenHandshakeFails(t *testing.T) {
	var mu sync.Mutex
	var deleted []string
	gateway, _ := newGateway(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		switch {
		case r.Method == http.MethodDelete:
			mu.Lock()
			deleted = append(deleted, r.Header.Get("Mcp-Session-Id"))
			mu.Unlock()
		case body["method"] == "initialize":
			w.Header().Set("Mcp-Session-Id", "opened")
			reply(w, body, map[string]any{"protocolVersion": OlderProtocol})
		case body["method"] == "notifications/initialized":
			// The connection drops before the handshake completes.
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
		}
	})
	s := gateway.Session(Origin{Proxy: "a", Version: OlderProtocol}, "r", 1024)
	if _, _, err := s.Call(context.Background(), "b", "t", json.RawMessage(`{}`)); err == nil {
		t.Fatal("the call succeeded without a session")
	}
	s.Close()
	if len(deleted) != 1 || deleted[0] != "opened" {
		t.Fatalf("closed sessions %v", deleted)
	}
}

func TestNestedCallsToOtherProxiesUseTheOlderProtocol(t *testing.T) {
	gateway, fake := newGateway(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		if body["method"] == "notifications/initialized" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		reply(w, body, map[string]any{"ok": true})
	})
	origin := Origin{Proxy: "a", Version: "2026-07-28", Meta: json.RawMessage(`{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}`), NamedHeaders: true}
	s := gateway.Session(origin, "run-1", 1<<20)
	if _, refused, err := s.Call(context.Background(), "b", "lookup", json.RawMessage(`{}`)); err != nil || refused != nil {
		t.Fatalf("refused %+v, err %v", refused, err)
	}
	if len(fake.requests) != 3 || !strings.Contains(fake.bodies[0], `"initialize"`) || !strings.Contains(fake.bodies[0], OlderProtocol) {
		t.Fatalf("requests %v", fake.bodies)
	}
	for i, r := range fake.requests {
		if r.Header.Get("MCP-Protocol-Version") != OlderProtocol || r.Header.Get("Mcp-Method") != "" || strings.Contains(fake.bodies[i], "_meta") {
			t.Fatalf("request %d used the newer protocol: %v %s", i, r.Header, fake.bodies[i])
		}
	}
}

func TestGatewayURLStaysOnThisMachine(t *testing.T) {
	for url, ok := range map[string]bool{
		"http://127.0.0.1:8080": true, "https://localhost:8443/": true, "http://[::1]:8080": true,
		"http://gateway:8080": false, "http://10.0.0.5:8080": false, "http://user:pass@127.0.0.1:8080": false, "ftp://127.0.0.1": false,
	} {
		if loopbackURL(url) != ok {
			t.Errorf("%s: loopback %v, want %v", url, !ok, ok)
		}
	}
}

func TestStreamedRepliesAreFramedAsTheStandardDefines(t *testing.T) {
	reply := `{"jsonrpc":"2.0","id":"c1","result":{}}`
	for name, c := range map[string]struct {
		stream string
		found  bool
	}{
		"LF":   {"data: " + reply + "\n\n", true},
		"CRLF": {"data: " + reply + "\r\n\r\n", true},
		"CR":   {"data: " + reply + "\r\r", true},
		// A data field with no colon does not break reading. It adds an
		// empty line to the data, which JSON reads as white space, so the
		// reply alone cannot show it was read; package sse tests the field.
		"field without a colon": {"data: {\"jsonrpc\":\"2.0\",\ndata\ndata: \"id\":\"c1\",\"result\":{}}\n\n", true},
		// The stream ended before the blank line that completes the event,
		// so the event was never delivered.
		"unended event":      {"data: " + reply + "\n", false},
		"unended event, CR":  {"data: " + reply + "\r", false},
		"unended line":       {"data: " + reply, false},
		"another request ID": {"data: " + strings.Replace(reply, "c1", "c2", 1) + "\n\n", false},
	} {
		data, err := streamedReply(strings.NewReader(c.stream), "c1", 1024)
		if err != nil || (data != nil) != c.found {
			t.Errorf("%s: %q %v", name, data, err)
		}
	}
	if _, err := streamedReply(strings.NewReader("data: "+reply+"\n\n"), "c1", 16); !errors.Is(err, ErrTooLarge) {
		t.Errorf("an event over the limit gave %v", err)
	}
	// readReply caps the raw bytes it reads, and a CRLF stream reaches that
	// cap before the line count does; running out of it is still too large.
	crlf := strings.Repeat(": keepalive\r\n", 8) + "data: " + reply + "\r\n\r\n"
	if _, err := streamedReply(io.LimitReader(strings.NewReader(crlf), 101), "c1", 100); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a stream cut off by the byte cap gave %v", err)
	}
}
