package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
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
	cutReplies(k)
}

// cutRequests sends a permitted tools/call through Tyk and the plug-in with
// its body cut short in each way an HTTP body can end early.
func cutRequests(k keys) {
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{"count":12}}}`
	header := func(framing string) string {
		return "POST /mcp/ HTTP/1.1\r\nHost: gateway\r\nContent-Type: application/json\r\n" +
			"Accept: application/json, text/event-stream\r\nMCP-Protocol-Version: " + olderProtocol + "\r\n" +
			"X-API-Key: " + k.support["X-API-Key"] + "\r\n" + framing + "\r\n"
	}
	half := body[:len(body)/2]
	chunk := func(s string) string { return fmt.Sprintf("%x\r\n%s\r\n", len(s), s) }

	// The same request sent whole reaches the upstream, so the checks below
	// would see a request that got through.
	before, _ := observed()
	status, _ := rawExchange(header("Content-Length: "+strconv.Itoa(len(body))+"\r\n")+body, true, 10*time.Second)
	after, _ := observed()
	check(status != 0 && after == before+1, "a whole raw request got HTTP %d and reached the upstream %d times", status, after-before)

	for name, c := range map[string]struct {
		send string
		// halfClose ends the client's side of the connection and waits for
		// the gateway's answer; otherwise the connection is closed outright.
		halfClose bool
	}{
		"shorter than Content-Length":   {header("Content-Length: "+strconv.Itoa(len(body))+"\r\n") + half, true},
		"chunked without a final chunk": {header("Transfer-Encoding: chunked\r\n") + chunk(half), true},
		"connection closed mid-body":    {header("Content-Length: "+strconv.Itoa(len(body))+"\r\n") + half, false},
	} {
		before, _ := observed()
		status, _ := rawExchange(c.send, c.halfClose, 10*time.Second)
		if c.halfClose {
			check(status >= 400, "a request %s got HTTP %d", name, status)
		}
		settle()
		after, _ := observed()
		check(after == before, "a request %s reached the upstream", name)
	}

	// A body that stops arriving while the connection stays open is not
	// forwarded while the gateway waits for the rest, nor once the client
	// gives up.
	before, _ = observed()
	conn, err := net.Dial("tcp", "gateway:8080")
	check(err == nil, "dial: %v", err)
	_, err = io.WriteString(conn, header("Content-Length: "+strconv.Itoa(len(body))+"\r\n")+half)
	check(err == nil, "write: %v", err)
	time.Sleep(2 * time.Second)
	during, _ := observed()
	conn.Close()
	settle()
	after, _ = observed()
	check(during == before && after == before, "a stalled request reached the upstream")
}

// rawExchange writes request bytes to the gateway and returns the status of
// its answer, or 0 when there was none. With halfClose the client's side of
// the connection is closed first, so the gateway sees the body end.
func rawExchange(request string, halfClose bool, wait time.Duration) (int, []byte) {
	conn, err := net.Dial("tcp", "gateway:8080")
	check(err == nil, "dial: %v", err)
	defer conn.Close()
	_, err = io.WriteString(conn, request)
	check(err == nil, "write: %v", err)
	if !halfClose {
		return 0, nil
	}
	check(conn.(*net.TCPConn).CloseWrite() == nil, "half-close")
	conn.SetReadDeadline(time.Now().Add(wait))
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0, nil
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	return res.StatusCode, data
}

// settle gives the gateway time to finish with a request it has stopped
// reading, so a late forward would be counted.
func settle() { time.Sleep(500 * time.Millisecond) }

// cutReplies has the upstream cut a tools/list reply short in each way a
// reply can end early. The plug-in reads every tools/list reply, so in each
// case the client must get no part of the cut reply and exactly one answer to
// its request: the gateway's "could not be checked" error.
func cutReplies(k keys) {
	c := connect(k.support, olderProtocol)
	for _, cut := range []string{"cut-inside-event", "cut-before-reply", "cut-unended-event", "cut-connection", "cut-plain"} {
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
		messages := []string{string(data)}
		if strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
			messages = eventData(data)
		}
		var answers []response
		for _, m := range messages {
			var r response
			check(json.Unmarshal([]byte(m), &r) == nil, "%s: unreadable message %q in %q", cut, m, data)
			if r.Result != nil || r.Error != nil {
				answers = append(answers, r)
			}
		}
		check(len(answers) == 1 && answers[0].Error != nil && answers[0].Error.Code == -32603 &&
			strings.Contains(answers[0].Error.Message, "could not be checked") && string(answers[0].ID) == strconv.Itoa(id),
			"%s: the client got %q", cut, data)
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
