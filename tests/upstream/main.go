package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type arguments struct {
	Count *int `json:"count,omitempty"`
	// Region is only ever sent in the test of Mcp-Param headers.
	Region string `json:"region,omitempty"`
}

func main() {
	// The server declares instructions, so the gateway's check of them can be
	// tested against approved text that differs.
	server := mcp.NewServer(&mcp.Implementation{Name: "test-upstream", Version: "1"},
		&mcp.ServerOptions{Instructions: "Use lookup for records."})
	var lastArgs atomic.Pointer[arguments]
	// codemode.spoof uses the prefix the gateway reserves for Code Mode, so the
	// gateway must hide it and refuse calls to it.
	for name, reply := range map[string]string{"lookup": "found", "change": "updated", "codemode.spoof": "spoofed"} {
		tool := &mcp.Tool{Name: name, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}
		mcp.AddTool(server, tool, func(_ context.Context, _ *mcp.CallToolRequest, args arguments) (*mcp.CallToolResult, any, error) {
			lastArgs.Store(&args)
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: reply}}}, nil, nil
		})
	}

	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		// UPSTREAM_STREAM selects streamed replies and UPSTREAM_SESSIONS the
		// older protocol's sessions, so the gateway is tested against each kind
		// of upstream. A server that keeps sessions accepts only the older protocol.
		&mcp.StreamableHTTPOptions{Stateless: os.Getenv("UPSTREAM_SESSIONS") == "", JSONResponse: os.Getenv("UPSTREAM_STREAM") == ""})
	var requests atomic.Uint64
	// lastVersion records the protocol version the gateway used on the last
	// request, so tests can confirm it matches what the client negotiated.
	var lastVersion atomic.Value
	lastVersion.Store("")
	// lastCall records the exact body of the last tools/call request, so
	// tests can confirm the upstream receives the gateway's encoding.
	var lastCall atomic.Value
	lastCall.Store("")
	// regionHeader records the Mcp-Param-Region headers of the last
	// tools/call request, joined, so tests can confirm the header the
	// gateway sends.
	var regionHeader atomic.Value
	regionHeader.Store("")
	// paramHeaders records the names of every Mcp-Param header of the last
	// tools/call request, so tests can confirm which ones the gateway
	// forwards.
	var paramHeaders atomic.Value
	paramHeaders.Store([]string{})
	// Token exchange: requests to the identity provider's token endpoint pass
	// through here to the example issuer unchanged, so the probe can count
	// exchange attempts for each target.
	exchanges := newExchangeCounter(os.Getenv("UPSTREAM_ISSUER_URL"))
	http.Handle("/oauth/token", exchanges)
	tokens := newTokenChecker(os.Getenv("UPSTREAM_ISSUER_URL"), os.Getenv("UPSTREAM_TOKEN_ISSUER"), strings.Split(os.Getenv("UPSTREAM_TOKEN_AUDIENCES"), ","))
	var tokenLog requestLog
	http.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		lastVersion.Store(r.Header.Get("MCP-Protocol-Version"))
		// Proxies without token exchange forward no credential; a token must
		// have been issued for this server, as MCP requires of a server.
		entry := tokens.check(r.Header.Values("Authorization"))
		entry.Method, entry.Count = describe(r)
		tokenLog.add(entry)
		if entry.Refused != "" {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			http.Error(w, "token refused: "+entry.Refused, http.StatusUnauthorized)
			return
		}
		if r.Header.Get("X-API-Key") != "" {
			http.Error(w, "unexpected caller credential", http.StatusBadRequest)
			return
		}
		// The gateway removes the header that marks Code Mode's nested calls.
		if r.Header.Get("X-Code-Mode-Call") != "" {
			http.Error(w, "unexpected Code Mode header", http.StatusBadRequest)
			return
		}
		if r.Method == http.MethodPost {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "unreadable body", http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			var envelope struct {
				Method string `json:"method"`
			}
			if json.Unmarshal(body, &envelope) == nil && envelope.Method == "tools/call" {
				lastCall.Store(string(body))
				regionHeader.Store(strings.Join(r.Header.Values("Mcp-Param-Region"), ","))
				names := []string{}
				for name := range r.Header {
					if strings.HasPrefix(name, "Mcp-Param-") {
						names = append(names, name)
					}
				}
				slices.Sort(names)
				paramHeaders.Store(names)
			}
		}
		if cutReply(w, r) {
			return
		}
		handler.ServeHTTP(w, r)
	})
	http.HandleFunc("/requests", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"requests": requests.Load(), "arguments": lastArgs.Load(), "protocolVersion": lastVersion.Load(), "lastCall": lastCall.Load(), "regionHeader": regionHeader.Load(), "paramHeaders": paramHeaders.Load(),
			"exchanges": exchanges.outcomes()})
	})
	// /tokens lists what each request to /mcp carried, from the given index
	// on, so the probe can check every request a step sent.
	http.HandleFunc("/tokens", func(w http.ResponseWriter, r *http.Request) {
		since, _ := strconv.Atoi(r.URL.Query().Get("since"))
		json.NewEncoder(w).Encode(tokenLog.since(since))
	})
	log.Fatal(http.ListenAndServe(":8000", nil))
}

// describe names a request to /mcp for the log of tokens: its JSON-RPC method,
// or the HTTP method of a request without a body, and the count argument of a
// tool call, so tests can tell which call carried which token. It leaves the
// body for the MCP server to read.
func describe(r *http.Request) (string, *int) {
	if r.Method != http.MethodPost {
		return r.Method, nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), r.Body))
	var request struct {
		Method string `json:"method"`
		Params struct {
			Arguments arguments `json:"arguments"`
		} `json:"params"`
	}
	if err != nil || json.Unmarshal(body, &request) != nil {
		return "", nil
	}
	return request.Method, request.Params.Arguments.Count
}

// cutReply answers a tools/list whose cursor names a way to cut the reply
// short, so the gateway's handling of a reply that ends early can be tested,
// and reports whether it did. Any other request is left to the MCP server.
func cutReply(w http.ResponseWriter, r *http.Request) bool {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	// The MCP server reads the body whole: the bytes read here, then the rest.
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), r.Body))
	var request struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Cursor string `json:"cursor"`
		} `json:"params"`
	}
	if err != nil || json.Unmarshal(body, &request) != nil || request.Method != "tools/list" || !strings.HasPrefix(request.Params.Cursor, "cut-") {
		return false
	}
	reply := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"lookup","description":"Find a record","inputSchema":{"type":"object"}}]}}`, request.ID)
	notification := `{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"working"}}`
	stream := func(text string) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, text)
		w.(http.Flusher).Flush()
	}
	switch request.Params.Cursor {
	case "cut-inside-event":
		// The stream ends partway through the reply's data.
		stream("data: " + reply[:len(reply)/2])
	case "cut-before-reply":
		// A complete notification, then the stream ends with no reply.
		stream("data: " + notification + "\n\n")
	case "cut-unended-event":
		// The whole reply, but the stream ends before the blank line that
		// completes its event, so the event is never delivered.
		stream("data: " + reply + "\n")
	case "cut-connection":
		// Part of the reply, then the connection drops without ending the
		// stream.
		stream("data: " + reply[:len(reply)/2])
		// Aborting the handler drops the connection without ending the
		// response.
		panic(http.ErrAbortHandler)
	case "cut-plain":
		// A plain reply shorter than its declared length.
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", fmt.Sprint(len(reply)))
		io.WriteString(w, reply[:len(reply)/2])
	default:
		return false
	}
	return true
}
