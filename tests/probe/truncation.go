package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"
)

// truncationSuite checks what the gateway does with a request body or an
// upstream reply that is cut short: a cut request never reaches the upstream,
// and a cut reply the gateway reads never reaches the client in part; the
// request is answered with the gateway's error instead.
func truncationSuite(k keys) {
	cutRequests(k)
	// Outside drift review the plug-in edits tools/list replies; under it,
	// the response hook checks them. Both rewrite the reply stream.
	cutReplies(k, "edited")
	before := copyStaged()
	defer func() { publish("activated", before) }()
	data, _ := json.Marshal(map[string]any{"governed": map[string]any{"upstream": upstream, "drift": map[string]any{}, "tools": map[string]any{
		"lookup": map[string]any{"facts": args("readOnly", true), "arguments": args("count", "long")},
		"change": map[string]any{"arguments": args("count", "long")},
	}}})
	publish("activated", map[string]string{"approved_tools.json": string(data)})
	cutReplies(k, "checked under drift review")
}

// cutRequests sends a permitted tools/call through Tyk and the plug-in with
// its body cut short in each way an HTTP body can end early. Each carries the
// whole, valid JSON document and is cut only in its HTTP framing, so only the
// framing can stop it. None may reach the upstream. What the client gets back, if anything, is printed: a client
// that has stopped sending its body may already have stopped listening, so
// the answer is not part of the contract.
func cutRequests(k keys) {
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{"count":12}}}`
	header := func(framing string) string {
		return "POST /mcp/ HTTP/1.1\r\nHost: gateway\r\nContent-Type: application/json\r\n" +
			"Accept: application/json, text/event-stream\r\nMCP-Protocol-Version: " + olderProtocol + "\r\n" +
			"X-API-Key: " + k.support["X-API-Key"] + "\r\n" + framing + "\r\n"
	}
	length := "Content-Length: " + strconv.Itoa(len(body)) + "\r\n"
	// A declared length longer than the body that follows.
	longer := "Content-Length: " + strconv.Itoa(len(body)+16) + "\r\n"
	chunk := func(s string) string { return fmt.Sprintf("%x\r\n%s\r\n", len(s), s) }

	// The same request sent whole on a raw connection reaches the upstream,
	// so the checks below would see a request that got through.
	before, _ := observed()
	status := rawExchange(header(length)+body, keepOpen)
	after, _ := observed()
	check(status != 0 && after == before+1, "a whole raw request got HTTP %d and reached the upstream %d times", status, after-before)

	// A request forwarded between two cases is counted too.
	start, _ := observed()
	for _, c := range []struct {
		name, send string
		end        connectionEnd
	}{
		{"shorter than its Content-Length", header(longer) + body, halfClose},
		{"chunked without a final chunk", header("Transfer-Encoding: chunked\r\n") + chunk(body), halfClose},
		{"closed mid-body", header(longer) + body, closeNow},
	} {
		before, _ := observed()
		status := rawExchange(c.send, c.end)
		settle()
		after, _ := observed()
		check(after == before, "a request %s reached the upstream", c.name)
		fmt.Printf("A request %s was not forwarded; the client got HTTP %d (0: no answer).\n", c.name, status)
	}

	// A body that stops arriving while the connection stays open is not
	// forwarded while the gateway waits for the rest, nor once the client
	// gives up.
	before, _ = observed()
	conn, err := net.Dial("tcp", "gateway:8080")
	check(err == nil, "dial: %v", err)
	_, err = io.WriteString(conn, header(longer)+body)
	check(err == nil, "write: %v", err)
	time.Sleep(2 * time.Second)
	during, _ := observed()
	conn.Close()
	settle()
	after, _ = observed()
	check(during == before && after == before, "a stalled request reached the upstream")
	check(after == start, "a cut request reached the upstream")
	fmt.Println("Verified that cut request bodies never reach the upstream.")
}

// connectionEnd is what the client does with its connection after writing.
type connectionEnd int

const (
	// keepOpen waits for the answer on the open connection.
	keepOpen connectionEnd = iota
	// halfClose closes only the client's sending side, so the gateway sees
	// the body end, and then waits for any answer.
	halfClose
	// closeNow closes the connection outright.
	closeNow
)

// rawExchange writes request bytes to the gateway and returns the status of
// its answer, or 0 when there was none.
func rawExchange(request string, end connectionEnd) int {
	conn, err := net.Dial("tcp", "gateway:8080")
	check(err == nil, "dial: %v", err)
	defer conn.Close()
	_, err = io.WriteString(conn, request)
	check(err == nil, "write: %v", err)
	switch end {
	case closeNow:
		return 0
	case halfClose:
		check(conn.(*net.TCPConn).CloseWrite() == nil, "half-close")
	}
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0
	}
	defer res.Body.Close()
	io.Copy(io.Discard, res.Body)
	return res.StatusCode
}

// settle gives the gateway time to finish with a request it has stopped
// reading, so a late forward would be counted.
func settle() { time.Sleep(500 * time.Millisecond) }

// cutReplies has the upstream cut a tools/list reply short in each way a
// reply can end early. The plug-in reads every tools/list reply, so in each
// case the client must get no part of the cut reply and exactly one answer to
// its request: the gateway's "could not be checked" error, as the last event
// of a stream or as a plain reply.
func cutReplies(k keys, path string) {
	c := connect(k.support, olderProtocol)
	for _, cut := range []string{"cut-inside-event", "cut-before-reply", "cut-unended-event", "cut-connection", "cut-plain"} {
		streamed := cut != "cut-plain"
		c.lastID++
		id := c.lastID
		body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/list", "params": c.params(map[string]any{"cursor": cut})})
		req, _ := http.NewRequest(http.MethodPost, c.url, bytes.NewReader(body))
		req.Header = c.headers(k.support, "tools/list", "")
		res, err := httpClient.Do(req)
		check(err == nil, "%s: %v", cut, err)
		data, err := io.ReadAll(res.Body)
		res.Body.Close()
		check(err == nil, "%s: the gateway's reply was itself cut: %v", cut, err)
		// No text of the cut reply reaches the client, in a complete event or
		// in any fragment after one.
		// The cut point is mid-reply, so look for words from its first half,
		// unquoted so that escaping cannot hide them.
		check(!strings.Contains(string(data), "tools") && !strings.Contains(string(data), "lookup"), "%s: part of the cut reply reached the client: %q", cut, data)
		check(strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") == streamed, "%s: answered as %q: %q", cut, res.Header.Get("Content-Type"), data)
		messages := []string{string(data)}
		if streamed {
			// The stream ends with a complete event.
			check(strings.HasSuffix(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n\n"), "%s: the stream did not end with a complete event: %q", cut, data)
			messages = eventData(data)
		}
		if cut == "cut-before-reply" {
			// The upstream's complete notification is passed on before the error.
			check(len(messages) > 0 && strings.Contains(messages[0], "notifications/message"), "%s: the notification was not passed on: %q", cut, data)
		}
		var answers []response
		for _, m := range messages {
			var r response
			check(json.Unmarshal([]byte(m), &r) == nil, "%s: unreadable message %q in %q", cut, m, data)
			if r.Result != nil || r.Error != nil {
				answers = append(answers, r)
			}
		}
		// The last message is exactly the gateway's error for this request,
		// with nothing else in it.
		var last, want any
		failure := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"error":{"code":-32603,"message":"Upstream reply could not be checked"}}`, id)
		check(len(messages) > 0 && json.Unmarshal([]byte(messages[len(messages)-1]), &last) == nil && json.Unmarshal([]byte(failure), &want) == nil && reflect.DeepEqual(last, want),
			"%s (%s): the last message is not the gateway's error: %q", cut, path, data)
		check(len(answers) == 1 && answers[0].Error != nil && answers[0].Error.Code == -32603 &&
			strings.Contains(answers[0].Error.Message, "could not be checked") && string(answers[0].ID) == strconv.Itoa(id),
			"%s (%s): the client got %q", cut, path, data)
	}
}

// eventData returns the data of each complete event in a stream, read as the
// event-stream standard defines it. Events without data are skipped.
func eventData(stream []byte) []string {
	var events []string
	var data []string
	hasData := false
	normalized := strings.ReplaceAll(strings.ReplaceAll(string(stream), "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(normalized, "\n")
	// The text after the last line ending is not a complete line.
	for _, line := range lines[:len(lines)-1] {
		if line == "" {
			if hasData {
				events = append(events, strings.Join(data, "\n"))
			}
			data, hasData = nil, false
			continue
		}
		field, value, _ := strings.Cut(line, ":")
		if field == "data" {
			data = append(data, strings.TrimPrefix(value, " "))
			hasData = true
		}
	}
	return events
}
