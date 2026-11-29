// Command echo is a test upstream that records exactly what the gateway
// forwarded: the body bytes, the length the request declared and how it was
// framed. It answers a JSON-RPC request with that record, as a JSON reply or,
// when the request carries X-Forwarding-Reply: sse, as an event stream sent
// in two parts.
package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"sync"
)

// Received is what the upstream saw of one request.
type Received struct {
	Body             string   `json:"body"`
	ReadError        string   `json:"readError,omitempty"`
	ContentLength    int64    `json:"contentLength"`
	LengthHeader     string   `json:"lengthHeader"`
	TransferEncoding []string `json:"transferEncoding"`
	Passes           []string `json:"passes"`
	// Digest is the SHA-256 the test plug-in reported for the body it set,
	// and Key the probe's tag for the request.
	Digest   string `json:"digest"`
	Key      string `json:"key"`
	Received string `json:"received"`
}

func main() {
	var mu sync.Mutex
	var last *Received
	http.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		got := Received{Body: string(body), ContentLength: r.ContentLength, LengthHeader: r.Header.Get("Content-Length"),
			TransferEncoding: r.TransferEncoding, Passes: r.Header.Values("X-Forwarding-Pass"),
			Digest: r.Header.Get("X-Forwarding-Digest"), Key: r.Header.Get("X-Forwarding-Key"),
			Received: r.Header.Get("X-Forwarding-Received")}
		if err != nil {
			got.ReadError = err.Error()
		}
		mu.Lock()
		last = &got
		mu.Unlock()
		var envelope struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.Unmarshal(body, &envelope)
		reply, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": envelope.ID, "result": got})
		if r.Header.Get("X-Forwarding-Reply") != "sse" {
			w.Header().Set("Content-Type", "application/json")
			w.Write(reply)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		half := len(reply) / 2
		io.WriteString(w, "event: message\ndata: ")
		w.Write(reply[:half])
		w.(http.Flusher).Flush()
		w.Write(reply[half:])
		io.WriteString(w, "\n\n")
	})
	// The last request whose body was read to its end or to an error, for a
	// case whose reply never reaches the client.
	http.HandleFunc("/last", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(last)
	})
	log.Fatal(http.ListenAndServe(":8000", nil))
}
