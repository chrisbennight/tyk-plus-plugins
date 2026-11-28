// Package main is a test-only Tyk plug-in. It replaces the request body as a
// post plug-in, as the gateway's own plug-in would to forward its encoding of
// a tool call, so the tests can confirm which body Tyk sends upstream.
//
// The X-Forwarding-Case request header selects the replacement:
//
//   - same: the body is put back unchanged and its length left as it was, as
//     the gateway's plug-in does today.
//   - shorter: the body is written in its minimal form.
//   - longer: the body is written indented, so it is longer than the client's.
//   - stale: the minimal form, but the request keeps the client's length. This
//     shows what a plug-in that forgets to update the length sends.
//
// Each run of the hook adds the request's path to X-Forwarding-Pass, so the
// tests can see how often Tyk runs a post plug-in for one MCP request, and
// sets X-Forwarding-Digest to the SHA-256 of the body it leaves on the
// request, so the tests can check the upstream received exactly those bytes,
// and X-Forwarding-Received to the length of the body it was given, which
// with tracing on is Tyk's rewrite rather than the client's body.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strconv"

	"github.com/go-json-experiment/json/jsontext"
)

// Rewrite is the post plug-in.
func Rewrite(w http.ResponseWriter, r *http.Request) {
	r.Header.Add("X-Forwarding-Pass", r.URL.Path)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "unreadable body", http.StatusBadRequest)
		return
	}
	r.Header.Set("X-Forwarding-Received", strconv.Itoa(len(body)))
	out := jsontext.Value(bytes.Clone(body))
	switch r.Header.Get("X-Forwarding-Case") {
	case "shorter", "stale":
		err = out.Format()
	case "longer":
		err = out.Format(jsontext.WithIndent("    "))
	default:
		// As the gateway's plug-in does today: the same bytes, length untouched.
		setDigest(r, body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		return
	}
	if err != nil {
		// A body the strict reading refuses is never forwarded.
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	setDigest(r, out)
	if r.Header.Get("X-Forwarding-Case") == "stale" {
		r.Body = io.NopCloser(bytes.NewReader(out))
		return
	}
	replaceBody(r, out)
}

func setDigest(r *http.Request, body []byte) {
	sum := sha256.Sum256(body)
	r.Header.Set("X-Forwarding-Digest", hex.EncodeToString(sum[:]))
}

// replaceBody sets the body the upstream receives. Go's HTTP client sends
// the length in r.ContentLength, and sends a body of unknown length chunked;
// the Content-Length header is set as well for any middleware that reads it,
// as Tyk's own body rewrite does.
func replaceBody(r *http.Request, body []byte) {
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	r.Header.Del("Transfer-Encoding")
	r.TransferEncoding = nil
}

func main() {}
