package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// tokenEntry is what one request to /mcp carried. A request without a token
// records only Token false. Refused says why the server refused the token; the
// claims are recorded whenever the signature verified, refused or not.
type tokenEntry struct {
	Token    bool     `json:"token"`
	Aud      []string `json:"aud,omitempty"`
	Sub      string   `json:"sub,omitempty"`
	ClientID string   `json:"clientId,omitempty"`
	Typ      string   `json:"typ,omitempty"`
	Refused  string   `json:"refused,omitempty"`
	// Method is the request's JSON-RPC method, or its HTTP method when it
	// has no body, and Count a tool call's count argument.
	Method string `json:"method,omitempty"`
	Count  *int   `json:"count,omitempty"`
}

// tokenChecker validates bearer tokens as an MCP server must: signed with a
// key the issuer publishes, from the expected issuer, unexpired, and issued
// for this server as the audience. The type header is recorded, not checked,
// so a refused caller token shows that the audience check refused it.
type tokenChecker struct {
	jwksURL   string
	issuer    string
	audiences []string

	mu   sync.Mutex
	keys jose.JSONWebKeySet
}

func newTokenChecker(issuerURL, issuer string, audiences []string) *tokenChecker {
	return &tokenChecker{jwksURL: strings.TrimSuffix(issuerURL, "/") + "/jwks", issuer: issuer,
		audiences: slices.DeleteFunc(audiences, func(a string) bool { return a == "" })}
}

// check validates the Authorization headers of one request.
func (c *tokenChecker) check(headers []string) tokenEntry {
	if len(headers) == 0 {
		return tokenEntry{}
	}
	entry := tokenEntry{Token: true}
	raw, ok := strings.CutPrefix(headers[0], "Bearer ")
	switch {
	case len(headers) > 1:
		entry.Refused = "more than one Authorization header"
		return entry
	case !ok:
		entry.Refused = "not a bearer token"
		return entry
	}
	token, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(token.Headers) != 1 {
		entry.Refused = "not a signed JWT"
		return entry
	}
	key, err := c.key(token.Headers[0].KeyID)
	if err != nil {
		entry.Refused = err.Error()
		return entry
	}
	var claims jwt.Claims
	var extra struct {
		ClientID string `json:"client_id"`
	}
	if err := token.Claims(key, &claims, &extra); err != nil {
		entry.Refused = "signature"
		return entry
	}
	entry.Aud, entry.Sub, entry.ClientID = claims.Audience, claims.Subject, extra.ClientID
	entry.Typ, _ = token.Headers[0].ExtraHeaders["typ"].(string)
	switch {
	case claims.Expiry == nil || claims.ValidateWithLeeway(jwt.Expected{Issuer: c.issuer, Time: time.Now()}, 0) != nil:
		entry.Refused = "issuer or expiry"
	case claims.Subject == "":
		entry.Refused = "no subject"
	case !slices.ContainsFunc(c.audiences, claims.Audience.Contains):
		entry.Refused = "audience"
	}
	return entry
}

// key returns the issuer's published key with the given ID, reading the key
// set again when the ID is not in the copy held.
func (c *tokenChecker) key(id string) (*jose.JSONWebKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if keys := c.keys.Key(id); len(keys) == 1 {
		return &keys[0], nil
	}
	res, err := keySetClient.Get(c.jwksURL)
	if err != nil {
		return nil, fmt.Errorf("key set: %v", err)
	}
	defer res.Body.Close()
	var set jose.JSONWebKeySet
	if res.StatusCode != http.StatusOK || json.NewDecoder(res.Body).Decode(&set) != nil {
		return nil, fmt.Errorf("key set: HTTP %d", res.StatusCode)
	}
	c.keys = set
	if keys := c.keys.Key(id); len(keys) == 1 {
		return &keys[0], nil
	}
	return nil, fmt.Errorf("unknown key")
}

// keySetClient fetches the issuer's key set, giving up rather than holding a
// request open if the issuer does not answer.
var keySetClient = &http.Client{Timeout: 5 * time.Second}

// requestLog holds what every request to /mcp carried, in order.
type requestLog struct {
	mu      sync.Mutex
	entries []tokenEntry
}

func (l *requestLog) add(e tokenEntry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, e)
}

// since returns the number of requests logged so far and the entries from
// index i on.
func (l *requestLog) since(i int) map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	i = min(max(i, 0), len(l.entries))
	return map[string]any{"total": len(l.entries), "entries": slices.Clone(l.entries[i:])}
}

// exchangeCounter passes token requests through to the issuer unchanged, and
// records each one by the target it names, with the issuer's answer, so tests
// can check how many exchanges the gateway attempted and why each failed.
type exchangeCounter struct {
	proxy *httputil.ReverseProxy

	mu sync.Mutex
	// byTarget holds, for each target, the outcome of every exchange in
	// order: empty while it is in progress, then the issuer's HTTP status and
	// any error code, or noAnswer.
	byTarget map[string][]string
}

// noAnswer is the outcome of an exchange the issuer did not answer before the
// gateway gave up on it.
const noAnswer = "no answer"

// subjectTokenReturned is the outcome of an exchange the issuer answered with
// the subject token it was sent.
const subjectTokenReturned = "200 subject token returned"

// scopeWider is the outcome of an exchange the issuer answered with a scope
// value the request did not ask for.
const scopeWider = "200 scope wider than requested"

// exchangeSlot identifies one recorded exchange, and holds the subject token
// it sent, in memory only, so a reply handing that token back is recognised,
// and the scope it requested, so a wider reply is recognised.
type exchangeSlot struct {
	target  string
	index   int
	subject string
	scope   string
}

type slotKey struct{}

func newExchangeCounter(issuerURL string) *exchangeCounter {
	target, err := url.Parse(issuerURL)
	if err != nil || !target.IsAbs() {
		log.Fatalf("UPSTREAM_ISSUER_URL %q is not an absolute URL", issuerURL)
	}
	e := &exchangeCounter{proxy: httputil.NewSingleHostReverseProxy(target), byTarget: map[string][]string{}}
	e.proxy.ModifyResponse = func(res *http.Response) error {
		body, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
		res.Body.Close()
		if err != nil {
			return err
		}
		res.Body = io.NopCloser(bytes.NewReader(body))
		var reply struct {
			Error       string `json:"error"`
			AccessToken string `json:"access_token"`
			Scope       string `json:"scope"`
		}
		json.Unmarshal(body, &reply)
		outcome := strings.TrimSpace(fmt.Sprintf("%d %s", res.StatusCode, reply.Error))
		if slot, ok := res.Request.Context().Value(slotKey{}).(exchangeSlot); ok && res.StatusCode == http.StatusOK &&
			reply.AccessToken != "" && reply.AccessToken == slot.subject {
			outcome = subjectTokenReturned
		}
		// Only a request that named a scope can be answered with a wider
		// one, so a probe expecting this outcome also proves the scope was
		// sent.
		if slot, ok := res.Request.Context().Value(slotKey{}).(exchangeSlot); ok && res.StatusCode == http.StatusOK &&
			reply.AccessToken != "" && slot.scope != "" && widerThan(reply.Scope, slot.scope) {
			outcome = scopeWider
		}
		e.record(res.Request, outcome)
		return nil
	}
	// Only a request the gateway gave up on had no answer; any other failure
	// to reach the issuer is recorded as such, so a test cannot mistake it
	// for a timeout.
	e.proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, _ error) {
		if r.Context().Err() != nil {
			e.record(r, noAnswer)
		} else {
			e.record(r, "issuer unreachable")
		}
		w.WriteHeader(http.StatusBadGateway)
	}
	return e
}

func (e *exchangeCounter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// A request is passed on whole or not at all: one larger than the
	// issuer's own limit is refused here rather than cut short.
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		http.Error(w, "request too large or unreadable", http.StatusRequestEntityTooLarge)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	form, _ := url.ParseQuery(string(body))
	// The gateway names its target with one of these, never both.
	target := form.Get("resource")
	if target == "" {
		target = form.Get("audience")
	}
	e.mu.Lock()
	slot := exchangeSlot{target, len(e.byTarget[target]), form.Get("subject_token"), form.Get("scope")}
	e.byTarget[target] = append(e.byTarget[target], "")
	e.mu.Unlock()
	e.proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), slotKey{}, slot)))
}

// record sets the outcome of the exchange a request carries.
func (e *exchangeCounter) record(r *http.Request, outcome string) {
	slot, ok := r.Context().Value(slotKey{}).(exchangeSlot)
	if !ok {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.byTarget[slot.target][slot.index] = outcome
}

// outcomes returns the outcome of every exchange so far, by target.
func (e *exchangeCounter) outcomes() map[string][]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string][]string, len(e.byTarget))
	for target, list := range e.byTarget {
		out[target] = slices.Clone(list)
	}
	return out
}

// widerThan reports whether a granted scope holds a value the requested
// scope does not. Values are separated by single spaces only, empty values
// from repeated spaces are skipped, and any other whitespace stays part of a
// value, as the gateway reads them (RFC 6749 section 3.3).
func widerThan(granted, requested string) bool {
	asked := strings.Split(requested, " ")
	for _, value := range strings.Split(granted, " ") {
		if value != "" && !slices.Contains(asked, value) {
			return true
		}
	}
	return false
}
