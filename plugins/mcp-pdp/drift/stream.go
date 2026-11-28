package drift

import (
	"bytes"
	"errors"
	"io"
	"log/slog"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/sse"
)

// EventRewriter applies a transform to the data of each event in a
// server-sent event stream, read with the plug-in's one event-stream reader
// (package sse). Data spanning several lines is joined before the transform,
// and each line of its result is written as its own data line. An event
// larger than the limit cannot be checked, so it is replaced with the failure
// message and the stream ends. A stream that ends, or fails to read, before
// any reply has been passed on also ends with the failure message, so the
// client gets an answer to its request instead of waiting for one that will
// not come.
type EventRewriter struct {
	lines     *sse.Lines
	body      io.Closer
	transform func([]byte) []byte
	request   jsontext.Value
	failure   []byte
	limit     int
	pending   []byte
	answered  bool
	done      bool
}

// NewEventRewriter wraps the streamed reply to request, the request's ID, or
// nil when it is unknown. limit bounds the bytes of one event. The failure
// sent in place of an event that exceeds it, or of a reply the stream ended
// without, is the gateway's "could not be checked" error for the request.
func NewEventRewriter(body io.ReadCloser, limit int, request jsontext.Value, transform func([]byte) []byte) *EventRewriter {
	return &EventRewriter{lines: sse.NewLines(body), body: body, transform: transform, request: request, failure: Failed(request), limit: limit}
}

var errEventTooLarge = errors.New("event too large")

func (r *EventRewriter) Read(p []byte) (int, error) {
	for len(r.pending) == 0 {
		if r.done {
			return 0, io.EOF
		}
		event, err := r.readEvent()
		switch {
		case errors.Is(err, errEventTooLarge):
			event, r.done = r.failed(), true
		case err != nil && r.answered && err != io.EOF:
			return 0, err
		case err != nil:
			// The event being read is discarded, as clients discard an event
			// the stream ended before completing. A request still waiting
			// for its reply is answered with the failure.
			event, r.done = nil, true
			if !r.answered {
				slog.Warn("An upstream stream ended before its reply; the request is answered with an error", "error", err)
				event = r.failed()
			}
		}
		r.pending = event
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

// failed is the failure message as an event, which answers the request.
func (r *EventRewriter) failed() []byte {
	r.answered = true
	return append(dataLines(r.failure), '\n')
}

// readEvent reads lines up to and including the blank line that ends an
// event, and returns the event with its data transformed. Only the fields the
// event-stream format defines are passed on, except event IDs, and comments;
// clients ignore any other field, so dropping it changes nothing for them and no line the
// rewriter did not recognize reaches a client. A comment outside an event is
// passed on at once, so keepalives are not held back. Nothing of an event the
// stream ended before completing is returned.
func (r *EventRewriter) readEvent() ([]byte, error) {
	var out bytes.Buffer
	var data [][]byte
	size := 0
	for {
		line, n, err := r.lines.Next(r.limit - size)
		size += n
		if errors.Is(err, sse.ErrTooLong) {
			return nil, errEventTooLarge
		}
		if err != nil {
			return nil, err
		}
		if len(line) == 0 {
			switch joined := bytes.Join(data, []byte("\n")); {
			case data == nil:
			case len(joined) == 0:
				// An event with empty data carries no message; servers send
				// one to prime a stream for resumption, and clients skip it.
				// Its ID is dropped like any other.
				out.WriteString("data:\n")
			default:
				transformed := r.transform(joined)
				r.answered = r.answered || Answers(transformed, r.request)
				out.Write(dataLines(transformed))
			}
			out.WriteString("\n")
			return out.Bytes(), nil
		}
		field, value := sse.Field(line)
		switch string(field) {
		case "data":
			data = append(data, value)
		case "":
			out.Write(line)
			out.WriteString("\n")
			if data == nil && out.Len() == len(line)+1 {
				return out.Bytes(), nil
			}
		case "event", "retry":
			out.Write(line)
			out.WriteString("\n")
		case "id":
			// Event IDs are dropped, so a client cannot resume a checked list
			// on another request whose reply the gateway does not check. A
			// client that loses the stream lists again, through the check.
		}
	}
}

// Answers reports whether a message the rewriter passes on is the reply to
// request: a JSON-RPC response, with no method and exactly one of a result or
// an error, carrying the request's ID. With no known request ID, any message
// that is not a request or notification answers.
func Answers(message []byte, request jsontext.Value) bool {
	if request == nil {
		return !CarriesMethod(message)
	}
	var envelope struct {
		ID     jsontext.Value `json:"id"`
		Method jsontext.Value `json:"method"`
		Result jsontext.Value `json:"result"`
		Error  jsontext.Value `json:"error"`
	}
	return jsonv2.Unmarshal(message, &envelope) == nil && envelope.Method == nil &&
		(envelope.Result == nil) != (envelope.Error == nil) && SameID(envelope.ID, request)
}

// dataLines writes a message as data lines, one per line of the message.
func dataLines(message []byte) []byte {
	var out bytes.Buffer
	normalized := bytes.ReplaceAll(bytes.ReplaceAll(message, []byte("\r\n"), []byte("\n")), []byte("\r"), []byte("\n"))
	for _, line := range bytes.Split(normalized, []byte("\n")) {
		out.WriteString("data: ")
		out.Write(line)
		out.WriteString("\n")
	}
	return out.Bytes()
}

// End makes the event being transformed the last one passed on.
func (r *EventRewriter) End() { r.done = true }

// Close closes the wrapped body.
func (r *EventRewriter) Close() error { return r.body.Close() }

// UntilReview passes a stream through unchanged until reviewed reports that
// its proxy has come under drift review, then ends it. A client discards the
// event it was receiving and lists again, through the check, so a stream
// opened before review started cannot deliver an unchecked list after.
func UntilReview(body io.ReadCloser, reviewed func() bool) io.ReadCloser {
	return &untilReview{body: body, reviewed: reviewed}
}

type untilReview struct {
	body     io.ReadCloser
	reviewed func() bool
}

func (u *untilReview) Read(p []byte) (int, error) {
	if u.reviewed() {
		return 0, io.EOF
	}
	n, err := u.body.Read(p)
	// A read may block across the change, so what it returns is checked too.
	if u.reviewed() {
		return 0, io.EOF
	}
	return n, err
}

func (u *untilReview) Close() error { return u.body.Close() }
