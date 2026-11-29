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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"
)

var (
	gateway  = env("GATEWAY_URL", "http://gateway:8080")
	upstream = env("UPSTREAM_URL", "http://echo:8000")
	tracing  = os.Getenv("TRACING_ENABLED") == "true"
	// client bounds every request, so a stalled connection fails the run
	// instead of holding it until the CI job times out.
	client = &http.Client{Timeout: 20 * time.Second}
	// traceparent is the W3C trace context header format Tyk writes into
	// params._meta when tracing is on.
	traceparent = regexp.MustCompile(`^[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`)
)

// numbers are the arguments whose text a re-encoding must keep exactly. They
// are checked by their literal text, not through the formatter the plug-in
// uses, so a formatter that rewrote them would fail the run.
var numbers = map[string]string{"a": "1e2", "b": "-0", "c": "1.0", "d": "9007199254740993", "e": "1E+02", "f": "0.10"}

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
	Digest           string   `json:"digest"`
	Key              string   `json:"key"`
	Received         string   `json:"received"`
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
	key := strconv.Itoa(id)
	req.Header.Set("X-Forwarding-Key", key)
	resp, err := client.Do(req)
	var status int
	var replyBody []byte
	var contentType string
	if err == nil {
		status = resp.StatusCode
		contentType = resp.Header.Get("Content-Type")
		replyBody, err = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	if kind == "stale" && framing == "length" {
		// A body shorter than the length the request still declares must not
		// reach the upstream as a complete request. A chunked client body has
		// no length to go stale, so that case is checked like the others.
		// Either outcome is safe: the upstream read a cut-off body, or nothing
		// of this request reached it. The upstream records a request once its
		// read ends, so the probe waits briefly for this request's record.
		last, readErr := waitReceived(key)
		if readErr != nil {
			return fmt.Errorf("reading what the upstream saw: %v", readErr)
		}
		fmt.Printf("     stale: status=%d clientErr=%v upstreamSaw=%s\n", status, err, describe(last))
		if last != nil && last.ReadError == "" {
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
	wantType := map[string]string{"json": "application/json", "sse": "text/event-stream"}[reply]
	if contentType != wantType {
		return fmt.Errorf("reply has content type %q, want %q", contentType, wantType)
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
	// The upstream received exactly the bytes the plug-in set, whatever Tyk
	// did to the body before the plug-in ran.
	if sum := sha256.Sum256([]byte(got.Body)); got.Digest == "" || hex.EncodeToString(sum[:]) != got.Digest {
		return fmt.Errorf("upstream received other bytes than the plug-in set: digest %s, plug-in %q", hex.EncodeToString(sum[:]), got.Digest)
	}
	if int64(len(got.Body)) != got.ContentLength && !(got.ContentLength == -1 && len(got.TransferEncoding) > 0) {
		return fmt.Errorf("upstream got %d bytes with declared length %d", len(got.Body), got.ContentLength)
	}
	// The cases are named for what they do to the length of the body the
	// plug-in was given, which with tracing on is Tyk's rewrite.
	given, err := strconv.Atoi(got.Received)
	if err != nil {
		return fmt.Errorf("plug-in did not report the length it was given: %q", got.Received)
	}
	if (kind == "shorter" && len(got.Body) >= given) || (kind == "longer" && len(got.Body) <= given) || (kind == "same" && len(got.Body) != given) {
		return fmt.Errorf("case %s forwarded %d bytes for %d given to the plug-in", kind, len(got.Body), given)
	}
	if (kind == "shorter" || kind == "longer") && (got.ContentLength != int64(len(got.Body)) || len(got.TransferEncoding) > 0) {
		return fmt.Errorf("replaced body not sent with its own length: length %d, transfer encoding %v", got.ContentLength, got.TransferEncoding)
	}
	// The gateway's plug-in replaces the body once, so it must run once, on
	// the listen path rather than one of Tyk's internal per-method routes.
	if len(got.Passes) != 1 || got.Passes[0] != "/forwarding/" {
		return fmt.Errorf("post plug-in ran on %v, want once on /forwarding/", got.Passes)
	}
	fmt.Printf("     sent=%d received=%d length=%d header=%q te=%v passes=%v\n", len(sent), len(got.Body), got.ContentLength, got.LengthHeader, got.TransferEncoding, got.Passes)
	return check([]byte(got.Body), sent, kind)
}

// check compares the forwarded body with what the plug-in should have sent.
func check(forwarded, sent []byte, kind string) error {
	if err := checkNumbers(forwarded); err != nil {
		return err
	}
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
	if tp, _ := doc.Params.Meta["traceparent"].(string); !traceparent.MatchString(tp) {
		return fmt.Errorf("forwarded body lacks Tyk's trace context: %s", truncate(forwarded))
	}
	if err := sameEnvelope(forwarded, sent); err != nil {
		return err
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

// sameEnvelope checks that the forwarded call is the call sent, apart from
// the _meta member Tyk adds to params when tracing is on: the same members at
// the top level and in params, and the same jsonrpc, id, method and tool name.
func sameEnvelope(forwarded, sent []byte) error {
	type params struct {
		Name    string                    `json:"name"`
		Members map[string]jsontext.Value `json:",inline"`
	}
	type envelope struct {
		JSONRPC string                    `json:"jsonrpc"`
		ID      jsontext.Value            `json:"id"`
		Method  string                    `json:"method"`
		Params  params                    `json:"params"`
		Members map[string]jsontext.Value `json:",inline"`
	}
	var got, want envelope
	if err := jsonv2.Unmarshal(forwarded, &got); err != nil {
		return fmt.Errorf("forwarded body: %v", err)
	}
	if err := jsonv2.Unmarshal(sent, &want); err != nil {
		return fmt.Errorf("sent body: %v", err)
	}
	delete(got.Params.Members, "_meta")
	if got.JSONRPC != want.JSONRPC || string(got.ID) != string(want.ID) || got.Method != want.Method || got.Params.Name != want.Params.Name ||
		!sameNames(got.Members, want.Members) || !sameNames(got.Params.Members, want.Params.Members) {
		return fmt.Errorf("forwarded call is not the call sent:\n got %s\nsent %s", truncate(forwarded), truncate(sent))
	}
	return nil
}

func sameNames(a, b map[string]jsontext.Value) bool {
	if len(a) != len(b) {
		return false
	}
	for name := range a {
		if _, ok := b[name]; !ok {
			return false
		}
	}
	return true
}

// checkNumbers reads the forwarded arguments and checks that each number in
// numbers kept its exact text.
func checkNumbers(forwarded []byte) error {
	var doc struct {
		Params struct {
			Arguments map[string]jsontext.Value `json:"arguments"`
		} `json:"params"`
	}
	if err := jsonv2.Unmarshal(forwarded, &doc); err != nil {
		return fmt.Errorf("forwarded body: %v", err)
	}
	for name, text := range numbers {
		if got := strings.TrimSpace(string(doc.Params.Arguments[name])); got != text {
			return fmt.Errorf("argument %s arrived as %q, sent as %q", name, got, text)
		}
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

// eventData returns the data of the first event the stream completes. An
// event is complete at the blank line after it, so data the stream ends
// before completing is not an event, as for any event-stream client.
func eventData(stream []byte) ([]byte, error) {
	var data []string
	scanner := bufio.NewScanner(bytes.NewReader(stream))
	scanner.Buffer(nil, 4<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" && len(data) > 0 {
			return []byte(strings.Join(data, "\n")), nil
		}
		if v, ok := strings.CutPrefix(line, "data:"); ok {
			data = append(data, strings.TrimPrefix(v, " "))
		}
	}
	return nil, fmt.Errorf("event stream has no complete event: %s", truncate(stream))
}

// lastReceived returns the last request the upstream received, or nil when it
// has received none.
func lastReceived() (*received, error) {
	resp, err := client.Get(upstream + "/last")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	var got *received
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		return nil, err
	}
	return got, nil
}

// waitReceived returns the upstream's record of the request tagged key, or
// nil when none appears within a few seconds.
func waitReceived(key string) (*received, error) {
	for range 20 {
		last, err := lastReceived()
		if err != nil {
			return nil, err
		}
		if last != nil && last.Key == key {
			return last, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, nil
}

func describe(got *received) string {
	if got == nil {
		return "nothing for this request"
	}
	return fmt.Sprintf("%d bytes, length %d, readError=%q", len(got.Body), got.ContentLength, got.ReadError)
}

// waitFor waits until url answers with a status below 500 other than
// notYet.
func waitFor(url string, notYet int) {
	for range 120 {
		if resp, err := client.Get(url); err == nil {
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
