// Command probe checks that Tyk forwards the request body a post plug-in sets,
// including a body whose length differs from the client's, and a client body
// sent chunked, for JSON and event-stream replies.
//
// With TRACING_ENABLED=true, Tyk writes its trace context into the body before the
// plug-in runs, so the body the plug-in replaces is Tyk's rewrite of the
// client's. The checks then compare what the arguments say, not the bytes of
// the whole body.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-json-experiment/json/jsontext"
)

var (
	gateway  = env("GATEWAY_URL", "http://gateway:8080")
	upstream = env("UPSTREAM_URL", "http://echo:8000")
	tracing  = os.Getenv("TRACING_ENABLED") == "true"
)

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

type received struct {
	Body             string   `json:"body"`
	ReadError        string   `json:"readError"`
	ContentLength    int64    `json:"contentLength"`
	LengthHeader     string   `json:"lengthHeader"`
	TransferEncoding []string `json:"transferEncoding"`
	Passes           []string `json:"passes"`
}

// arguments holds numbers whose text a re-encoding must keep, escapes it may
// rewrite, and characters Tyk's own rewrite escapes for HTML.
const arguments = `{ "a" : 1e2 , "b" : -0 , "c" : 1.0 , "d" : 9007199254740993 , "e" : 1E+02 , "f" : 0.10 ,
  "s" : "x\/y é <&>" , "nested" : { "list" : [ 1 , 2.50 , true , null ] } %s}`

func body(id int, padding string) []byte {
	return []byte(fmt.Sprintf(`{ "jsonrpc" : "2.0" , "id" : %d , "method" : "tools/call" ,
  "params" : { "name" : "lookup" , "arguments" : `+arguments+` } }`, id, padding))
}

func main() {
	// Tyk answers /hello before it has loaded its proxies, so the probe waits
	// for the proxy itself.
	waitFor(gateway+"/forwarding/", http.StatusNotFound)
	waitFor(upstream+"/last", 0)
	failed := false
	id := 0
	for _, size := range []string{"small", "large"} {
		padding := ""
		if size == "large" {
			// Close to Tyk's 1 MiB limit, with whitespace the minimal form drops.
			padding = `, "pad" : "` + strings.Repeat("a", 500_000) + `"` + strings.Repeat(" ", 500_000)
		}
		for _, framing := range []string{"length", "chunked"} {
			for _, reply := range []string{"json", "sse"} {
				for _, kind := range []string{"same", "shorter", "longer", "stale"} {
					if size == "large" && kind == "longer" {
						continue // the indented form of a body this size exceeds no limit worth testing
					}
					id++
					name := fmt.Sprintf("tracing=%v size=%s framing=%s reply=%s case=%s", tracing, size, framing, reply, kind)
					if err := run(id, body(id, padding), framing, reply, kind); err != nil {
						failed = true
						fmt.Printf("FAIL %s: %v\n", name, err)
						continue
					}
					fmt.Printf("ok   %s\n", name)
				}
			}
		}
	}
	if failed {
		os.Exit(1)
	}
	fmt.Println("all cases passed")
}

func run(id int, sent []byte, framing, reply, kind string) error {
	var reader io.Reader = bytes.NewReader(sent)
	if framing == "chunked" {
		// A reader of unknown length makes the client send the body chunked.
		reader = io.NopCloser(bytes.NewReader(sent))
	}
	req, _ := http.NewRequest(http.MethodPost, gateway+"/forwarding/", reader)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2025-11-25")
	req.Header.Set("X-Forwarding-Case", kind)
	req.Header.Set("X-Forwarding-Reply", reply)
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	var status int
	var replyBody []byte
	if err == nil {
		status = resp.StatusCode
		replyBody, err = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	if kind == "stale" && framing == "length" {
		// A body shorter than the length the request still declares must not
		// reach the upstream as a complete request. A chunked client body has
		// no length to go stale, so that case is checked like the others.
		last := lastReceived()
		delivered := last != nil && last.ReadError == "" && isID(last.Body, id)
		fmt.Printf("     stale: status=%d clientErr=%v upstreamSaw=%s\n", status, err, describe(last, id))
		if delivered {
			return fmt.Errorf("a body with a stale length reached the upstream intact")
		}
		if status < 500 {
			return fmt.Errorf("a body with a stale length was answered with %d, want a server error", status)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("request: %v", err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("status %d: %s", status, truncate(replyBody))
	}
	if reply == "sse" {
		if replyBody, err = eventData(replyBody); err != nil {
			return err
		}
	}
	var envelope struct {
		ID     int      `json:"id"`
		Result received `json:"result"`
	}
	if err := json.Unmarshal(replyBody, &envelope); err != nil {
		return fmt.Errorf("reply: %v: %s", err, truncate(replyBody))
	}
	got := envelope.Result
	if envelope.ID != id {
		return fmt.Errorf("reply has id %d, want %d", envelope.ID, id)
	}
	if got.ReadError != "" {
		return fmt.Errorf("upstream read error: %s", got.ReadError)
	}
	if int64(len(got.Body)) != got.ContentLength && !(got.ContentLength == -1 && len(got.TransferEncoding) > 0) {
		return fmt.Errorf("upstream got %d bytes with declared length %d", len(got.Body), got.ContentLength)
	}
	if (kind == "shorter" || kind == "longer") && (got.ContentLength != int64(len(got.Body)) || len(got.TransferEncoding) > 0) {
		return fmt.Errorf("replaced body not sent with its own length: length %d, transfer encoding %v", got.ContentLength, got.TransferEncoding)
	}
	// The gateway's plug-in replaces the body once, so it must run once.
	if len(got.Passes) != 1 {
		return fmt.Errorf("post plug-in ran %d times: %v", len(got.Passes), got.Passes)
	}
	fmt.Printf("     sent=%d received=%d length=%d header=%q te=%v passes=%v\n", len(sent), len(got.Body), got.ContentLength, got.LengthHeader, got.TransferEncoding, got.Passes)
	return check([]byte(got.Body), sent, kind)
}

// check compares the forwarded body with what the plug-in should have sent.
func check(forwarded, sent []byte, kind string) error {
	if !tracing {
		want := transform(sent, kind)
		if !bytes.Equal(forwarded, want) {
			return fmt.Errorf("forwarded body differs:\n got %s\nwant %s", truncate(forwarded), truncate(want))
		}
		return nil
	}
	// Tyk's rewrite came first, so the forwarded body is the plug-in's form
	// of Tyk's body: applying the same form again must change nothing.
	if kind != "same" && !bytes.Equal(transform(forwarded, kind), forwarded) {
		return fmt.Errorf("forwarded body is not in the plug-in's form: %s", truncate(forwarded))
	}
	var doc struct {
		Params struct {
			Meta      map[string]any `json:"_meta"`
			Arguments jsontext.Value `json:"arguments"`
		} `json:"params"`
	}
	if err := json.Unmarshal(forwarded, &doc); err != nil {
		return fmt.Errorf("forwarded body: %v", err)
	}
	if _, ok := doc.Params.Meta["traceparent"]; !ok {
		return fmt.Errorf("forwarded body lacks Tyk's trace context: %s", truncate(forwarded))
	}
	var want struct {
		Params struct {
			Arguments jsontext.Value `json:"arguments"`
		} `json:"params"`
	}
	_ = json.Unmarshal(sent, &want)
	a, b := jsontext.Value(bytes.Clone(doc.Params.Arguments)), jsontext.Value(bytes.Clone(want.Params.Arguments))
	if a.Format() != nil || b.Format() != nil || !bytes.Equal(a, b) {
		return fmt.Errorf("arguments changed:\n got %s\nwant %s", truncate(a), truncate(b))
	}
	return nil
}

func transform(body []byte, kind string) []byte {
	v := jsontext.Value(bytes.Clone(body))
	switch kind {
	case "shorter", "stale":
		_ = v.Format()
	case "longer":
		_ = v.Format(jsontext.WithIndent("    "))
	}
	return v
}

func eventData(stream []byte) ([]byte, error) {
	var data []string
	scanner := bufio.NewScanner(bytes.NewReader(stream))
	scanner.Buffer(nil, 4<<20)
	for scanner.Scan() {
		if v, ok := strings.CutPrefix(scanner.Text(), "data:"); ok {
			data = append(data, strings.TrimPrefix(v, " "))
		}
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("event stream has no data: %s", truncate(stream))
	}
	return []byte(strings.Join(data, "\n")), nil
}

func lastReceived() *received {
	resp, err := http.Get(upstream + "/last")
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	var got *received
	_ = json.NewDecoder(resp.Body).Decode(&got)
	return got
}

func isID(body string, id int) bool {
	var envelope struct {
		ID int `json:"id"`
	}
	return json.Unmarshal([]byte(body), &envelope) == nil && envelope.ID == id
}

func describe(got *received, id int) string {
	if got == nil || !strings.Contains(got.Body, fmt.Sprintf(`"id":%d`, id)) && !strings.Contains(got.Body, fmt.Sprintf(`"id" : %d`, id)) {
		return "nothing for this request"
	}
	return fmt.Sprintf("%d bytes, length %d, readError=%q", len(got.Body), got.ContentLength, got.ReadError)
}

// waitFor waits until url answers with a status below 500 other than
// notYet.
func waitFor(url string, notYet int) {
	for range 120 {
		if resp, err := http.Get(url); err == nil {
			resp.Body.Close()
			if resp.StatusCode < 500 && resp.StatusCode != notYet {
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	fmt.Printf("FAIL %s did not become ready\n", url)
	os.Exit(1)
}

func truncate(b []byte) string {
	if len(b) > 400 {
		return string(b[:400]) + "..."
	}
	return string(b)
}
