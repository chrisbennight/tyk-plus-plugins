package main

import (
	"bytes"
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
// counts them by the target they name, so tests can check how many exchanges
// the gateway attempted.
type exchangeCounter struct {
	proxy *httputil.ReverseProxy

	mu       sync.Mutex
	byTarget map[string]int
}

func newExchangeCounter(issuerURL string) *exchangeCounter {
	target, err := url.Parse(issuerURL)
	if err != nil || !target.IsAbs() {
		log.Fatalf("UPSTREAM_ISSUER_URL %q is not an absolute URL", issuerURL)
	}
	return &exchangeCounter{proxy: httputil.NewSingleHostReverseProxy(target), byTarget: map[string]int{}}
}

func (e *exchangeCounter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		http.Error(w, "unreadable body", http.StatusBadRequest)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	form, _ := url.ParseQuery(string(body))
	e.mu.Lock()
	// The gateway names its target with one of these, never both.
	target := form.Get("resource")
	if target == "" {
		target = form.Get("audience")
	}
	e.byTarget[target]++
	e.mu.Unlock()
	e.proxy.ServeHTTP(w, r)
}

// counts returns the number of exchange requests for each target so far.
func (e *exchangeCounter) counts() map[string]int {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]int, len(e.byTarget))
	for target, n := range e.byTarget {
		out[target] = n
	}
	return out
}
