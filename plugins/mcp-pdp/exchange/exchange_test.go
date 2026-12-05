package exchange

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	callerToken = "caller.token.value"
	secret      = "client:secret/+ value%"
)

// endpoint is a fake token endpoint. reply writes the response for each
// request it records.
type endpoint struct {
	t        *testing.T
	server   *httptest.Server
	caFile   string
	requests atomic.Int32
	mu       sync.Mutex
	forms    []url.Values
	auth     []string
	reply    func(w http.ResponseWriter, form url.Values)
}

func newEndpoint(t *testing.T, reply func(w http.ResponseWriter, form url.Values)) *endpoint {
	e := &endpoint{t: t, reply: reply}
	e.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.requests.Add(1)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Errorf("request %s with content type %q", r.Method, r.Header.Get("Content-Type"))
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		e.mu.Lock()
		e.forms = append(e.forms, r.PostForm)
		e.auth = append(e.auth, r.Header.Get("Authorization"))
		e.mu.Unlock()
		e.reply(w, r.PostForm)
	}))
	t.Cleanup(e.server.Close)
	e.caFile = filepath.Join(t.TempDir(), "ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.server.Certificate().Raw})
	if err := os.WriteFile(e.caFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return e
}

func issued(token string, expiresIn string) func(http.ResponseWriter, url.Values) {
	return func(w http.ResponseWriter, _ url.Values) {
		w.Header().Set("Content-Type", "application/json")
		body := `{"access_token":"` + token + `","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer"`
		if expiresIn != "" {
			body += `,"expires_in":` + expiresIn
		}
		w.Write([]byte(body + "}"))
	}
}

func settings(t *testing.T, e *endpoint, extra map[string]string) *Settings {
	t.Helper()
	env := map[string]string{
		"EXCHANGE_TOKEN_URL":        e.server.URL + "/token",
		"EXCHANGE_TLS_CA":           e.caFile,
		"EXCHANGE_CLIENT_ID":        "gateway client",
		"EXCHANGE_CLIENT_SECRET":    secret,
		"EXCHANGE_PROXIES":          "governed=https://mcp.example.com/mcp tools:read tools:write,other=https://other.example.com/mcp",
		"EXCHANGE_TARGET_PARAMETER": ParameterResource,
	}
	for k, v := range extra {
		env[k] = v
	}
	s, err := Load(func(name string) string { return env[name] })
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRequestShape(t *testing.T) {
	e := newEndpoint(t, issued("issued-token", "300"))
	c := New(settings(t, e, nil))
	token, err := c.Exchange(context.Background(), "governed", callerToken, time.Now().Add(time.Hour))
	if err != nil || token != "issued-token" {
		t.Fatalf("got %q, %v", token, err)
	}
	if _, err := c.Exchange(context.Background(), "other", callerToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	want := []url.Values{
		{"grant_type": {grantType}, "subject_token": {callerToken}, "subject_token_type": {accessTokenType},
			"resource": {"https://mcp.example.com/mcp"}, "scope": {"tools:read tools:write"}},
		{"grant_type": {grantType}, "subject_token": {callerToken}, "subject_token_type": {accessTokenType},
			"resource": {"https://other.example.com/mcp"}},
	}
	for i, form := range e.forms {
		if form.Has("audience") {
			t.Errorf("request %d sent audience", i)
		}
		if form.Encode() != want[i].Encode() {
			t.Errorf("request %d: got %v, want %v", i, form, want[i])
		}
		// Basic authentication with the form-encoded client ID and secret.
		r := &http.Request{Header: http.Header{"Authorization": {e.auth[i]}}}
		// Both parts are form-encoded before Basic encoding, so a server
		// form-decodes them (RFC 6749 section 2.3.1).
		rawID, rawPass, ok := r.BasicAuth()
		id, idErr := url.QueryUnescape(rawID)
		pass, passErr := url.QueryUnescape(rawPass)
		if !ok || idErr != nil || passErr != nil || id != "gateway client" || pass != secret {
			t.Errorf("request %d: client authentication %q %q %v", i, id, pass, ok)
		}
	}
}

func TestPlainHTTPBypassesProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://proxy.invalid:3128")
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
	plain, _ := http.NewRequest(http.MethodPost, "http://idp.internal/token", nil)
	if proxy, err := proxyFor(plain); err != nil || proxy != nil {
		t.Fatalf("a plain-HTTP endpoint went through %v, %v", proxy, err)
	}
}

func TestTrust(t *testing.T) {
	e := newEndpoint(t, issued("issued-token", "300"))
	// Without EXCHANGE_TLS_CA only the system's certificate authorities are
	// trusted, and they do not include the test endpoint's.
	c := New(settings(t, e, map[string]string{"EXCHANGE_TLS_CA": ""}))
	_, err := c.Exchange(context.Background(), "governed", callerToken, time.Now().Add(time.Hour))
	var failure *Error
	if !errors.As(err, &failure) || failure.Kind != KindUnavailable || e.requests.Load() != 0 {
		t.Fatalf("an untrusted endpoint gave %v after %d requests", err, e.requests.Load())
	}
	// With it, that authority alone is trusted: the configured pool is
	// exactly the file's certificates, not the system's with them added.
	configured := settings(t, e, nil)
	want := x509.NewCertPool()
	want.AddCert(e.server.Certificate())
	if configured.TLS.RootCAs == nil || !configured.TLS.RootCAs.Equal(want) {
		t.Fatal("EXCHANGE_TLS_CA did not replace the system's certificate authorities")
	}
	if _, err := New(configured).Exchange(context.Background(), "governed", callerToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
}

func TestCache(t *testing.T) {
	e := newEndpoint(t, issued("issued-token", "600"))
	c := New(settings(t, e, map[string]string{"EXCHANGE_EXPIRY_MARGIN": "60s"}))
	now := time.Now()
	c.now = func() time.Time { return now }
	exchange := func(proxy, caller string, expiry time.Time) {
		t.Helper()
		if _, err := c.Exchange(context.Background(), proxy, caller, expiry); err != nil {
			t.Fatal(err)
		}
	}
	far := now.Add(time.Hour)
	exchange("governed", "a", far)
	exchange("governed", "a", far)
	if n := e.requests.Load(); n != 1 {
		t.Fatalf("a cached token was exchanged again: %d requests", n)
	}
	// Another caller or another proxy is another entry.
	exchange("governed", "b", far)
	exchange("other", "a", far)
	if n := e.requests.Load(); n != 3 {
		t.Fatalf("got %d requests, want 3", n)
	}
	// The entry lasts expires_in minus the margin: 600s - 60s.
	now = now.Add(539 * time.Second)
	exchange("governed", "a", far)
	if n := e.requests.Load(); n != 3 {
		t.Fatalf("an entry expired early: %d requests", n)
	}
	now = now.Add(2 * time.Second)
	exchange("governed", "a", far)
	if n := e.requests.Load(); n != 4 {
		t.Fatalf("an expired entry was used: %d requests", n)
	}
}

func TestSlowReplyOutlivesIssuedToken(t *testing.T) {
	start := time.Now()
	var elapsed atomic.Int64
	reply := issued("issued-token", "60")
	// The reply arrives after the issued token's 60-second lifetime, counted
	// from when the request was sent, has run out.
	e := newEndpoint(t, func(w http.ResponseWriter, form url.Values) {
		elapsed.Store(int64(61 * time.Second))
		reply(w, form)
	})
	c := New(settings(t, e, nil))
	c.now = func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
	_, err := c.Exchange(context.Background(), "governed", callerToken, start.Add(time.Hour))
	var failure *Error
	if !errors.As(err, &failure) || failure.Kind != KindUnavailable {
		t.Fatalf("an issued token whose lifetime ran out during the exchange gave %v", err)
	}
}

func TestCacheNeverOutlivesCallerToken(t *testing.T) {
	e := newEndpoint(t, issued("issued-token", "3600"))
	c := New(settings(t, e, map[string]string{"EXCHANGE_EXPIRY_MARGIN": "10s"}))
	now := time.Now()
	c.now = func() time.Time { return now }
	callerExpiry := now.Add(100 * time.Second)
	for range 2 {
		if _, err := c.Exchange(context.Background(), "governed", "a", callerExpiry); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(91 * time.Second)
	if _, err := c.Exchange(context.Background(), "governed", "a", callerExpiry); err != nil {
		t.Fatal(err)
	}
	if n := e.requests.Load(); n != 2 {
		t.Fatalf("got %d requests, want 2: the entry must end 10s before the caller's token", n)
	}
	// A caller token expiring within the margin is exchanged but not cached.
	soon := now.Add(5 * time.Second)
	for range 2 {
		if _, err := c.Exchange(context.Background(), "governed", "b", soon); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.requests.Load(); n != 4 {
		t.Fatalf("got %d requests, want 4", n)
	}
}

func TestNoExpiresInIsNotCached(t *testing.T) {
	for _, expiresIn := range []string{"", `"600"`, "1.5"} {
		e := newEndpoint(t, issued("issued-token", expiresIn))
		c := New(settings(t, e, nil))
		for range 2 {
			if token, err := c.Exchange(context.Background(), "governed", "a", time.Now().Add(time.Hour)); err != nil || token != "issued-token" {
				t.Fatalf("expires_in %q: %q, %v", expiresIn, token, err)
			}
		}
		if n := e.requests.Load(); n != 2 {
			t.Errorf("expires_in %q: got %d requests, want 2", expiresIn, n)
		}
	}
}

func TestEviction(t *testing.T) {
	e := newEndpoint(t, issued("issued-token", "600"))
	c := New(settings(t, e, map[string]string{"EXCHANGE_CACHE_MAX_ENTRIES": "2"}))
	far := time.Now().Add(time.Hour)
	for _, caller := range []string{"a", "b", "a", "c", "a", "b"} {
		if _, err := c.Exchange(context.Background(), "governed", caller, far); err != nil {
			t.Fatal(err)
		}
	}
	// a, b cached; a used again; c evicts b, the least recently used; a is
	// still cached; b must be exchanged again.
	if n := e.requests.Load(); n != 4 {
		t.Fatalf("got %d requests, want 4", n)
	}
}

func TestConcurrentMissesShareOneExchange(t *testing.T) {
	release := make(chan struct{})
	e := newEndpoint(t, func(w http.ResponseWriter, form url.Values) {
		<-release
		issued("issued-token", "600")(w, form)
	})
	c := New(settings(t, e, nil))
	var wg sync.WaitGroup
	results := make(chan string, 10)
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			token, err := c.Exchange(context.Background(), "governed", "a", time.Now().Add(time.Hour))
			if err != nil {
				t.Error(err)
			}
			results <- token
		}()
	}
	time.Sleep(200 * time.Millisecond)
	close(release)
	wg.Wait()
	close(results)
	for token := range results {
		if token != "issued-token" {
			t.Errorf("got %q", token)
		}
	}
	if n := e.requests.Load(); n != 1 {
		t.Fatalf("got %d requests, want 1", n)
	}
}

func TestFailsClosed(t *testing.T) {
	refusal := func(status int, body string) func(http.ResponseWriter, url.Values) {
		return func(w http.ResponseWriter, _ url.Values) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			w.Write([]byte(body))
		}
	}
	ok := `"access_token":"t","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer"`
	for _, c := range []struct {
		name  string
		reply func(http.ResponseWriter, url.Values)
		kind  string
		code  string
	}{
		// A refusal of this caller: the provider understood and said no.
		{"invalid_request", refusal(400, `{"error":"invalid_request","error_description":"bad subject"}`), KindRefused, "invalid_request"},
		{"invalid_grant", refusal(400, `{"error":"invalid_grant"}`), KindRefused, "invalid_grant"},
		// Providers also use these for a decision about one caller: Keycloak
		// answers invalid_scope for a user's missing consent and RFC 8693
		// uses invalid_target when the server is unwilling.
		{"invalid_target", refusal(400, `{"error":"invalid_target"}`), KindRefused, "invalid_target"},
		{"invalid_scope", refusal(400, `{"error":"invalid_scope"}`), KindRefused, "invalid_scope"},
		{"access_denied", refusal(403, `{"error":"access_denied"}`), KindRefused, "access_denied"},
		{"unknown code", refusal(400, `{"error":"no_such_code"}`), KindRefused, "other"},
		{"4xx with no body", refusal(400, ``), KindRefused, ""},
		// Only an exactly named, single error member gives a code.
		{"case-variant error member", refusal(400, `{"ERROR":"invalid_grant"}`), KindRefused, ""},
		{"repeated error member", refusal(400, `{"error":"invalid_grant","error":"invalid_target"}`), KindRefused, ""},
		// The provider rejects the gateway's own client.
		{"401", refusal(401, `{"error":"invalid_client"}`), KindMisconfigured, "invalid_client"},
		{"401 with no body", refusal(401, ``), KindMisconfigured, ""},
		{"invalid_client at 400", refusal(400, `{"error":"invalid_client"}`), KindMisconfigured, "invalid_client"},
		{"unauthorized_client", refusal(400, `{"error":"unauthorized_client"}`), KindMisconfigured, "unauthorized_client"},
		{"unsupported_grant_type", refusal(400, `{"error":"unsupported_grant_type"}`), KindMisconfigured, "unsupported_grant_type"},
		{"redirect", func(w http.ResponseWriter, _ url.Values) {
			http.Redirect(w, &http.Request{}, "https://elsewhere.example/", 302)
		}, KindMisconfigured, ""},
		// The provider could not answer for now.
		{"server error", refusal(500, `oops`), KindUnavailable, ""},
		{"empty 502", refusal(502, ``), KindUnavailable, ""},
		{"429", refusal(429, `{"error":"invalid_request"}`), KindUnavailable, "invalid_request"},
		{"408", refusal(408, ``), KindUnavailable, ""},
		{"temporarily_unavailable at 400", refusal(400, `{"error":"temporarily_unavailable"}`), KindUnavailable, "temporarily_unavailable"},
		{"server_error at 400", refusal(400, `{"error":"server_error"}`), KindUnavailable, "server_error"},
		{"oversized error page", refusal(503, strings.Repeat("x", maxResponseBytes+1)), KindUnavailable, ""},
		{"oversized refusal", refusal(400, `{"error":"invalid_grant","padding":"`+strings.Repeat("x", maxResponseBytes)+`"}`), KindRefused, ""},
		// Error codes count only outside 200-299: a successful reply without
		// a usable token is an invalid reply, whatever it says.
		{"outage reported at 200", refusal(200, `{"error":"temporarily_unavailable"}`), KindInvalidReply, ""},
		{"not JSON", refusal(200, `access_token=t`), KindInvalidReply, ""},
		{"JSON array", refusal(200, `[1]`), KindInvalidReply, ""},
		{"no access_token", refusal(200, `{"issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer"}`), KindInvalidReply, ""},
		{"no issued_token_type", refusal(200, `{"access_token":"t","token_type":"Bearer"}`), KindInvalidReply, ""},
		{"no token_type", refusal(200, `{"access_token":"t","issued_token_type":"urn:ietf:params:oauth:token-type:access_token"}`), KindInvalidReply, ""},
		{"N_A token type", refusal(200, `{"access_token":"t","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"N_A"}`), KindInvalidReply, ""},
		{"other token type", refusal(200, `{"access_token":"t","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"DPoP"}`), KindInvalidReply, ""},
		{"id token issued", refusal(200, `{"access_token":"t","issued_token_type":"urn:ietf:params:oauth:token-type:id_token","token_type":"Bearer"}`), KindInvalidReply, ""},
		{"token with a line break", refusal(200, `{"access_token":"t\r\nX-Injected: 1","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer"}`), KindInvalidReply, ""},
		{"expired on issue", refusal(200, `{`+ok+`,"expires_in":0}`), KindInvalidReply, ""},
		{"negative lifetime", refusal(200, `{`+ok+`,"expires_in":-5}`), KindInvalidReply, ""},
		{"empty token", refusal(200, `{"access_token":"","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer"}`), KindInvalidReply, ""},
		{"oversized", refusal(200, `{`+ok+`,"padding":"`+strings.Repeat("x", maxResponseBytes)+`"}`), KindInvalidReply, ""},
		{"timeout", func(w http.ResponseWriter, _ url.Values) { time.Sleep(700 * time.Millisecond) }, KindUnavailable, ""},
		{"caller's own token handed back", refusal(200, `{"access_token":"`+callerToken+`","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer"}`), KindInvalidReply, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEndpoint(t, c.reply)
			client := New(settings(t, e, map[string]string{"EXCHANGE_TIMEOUT": "300ms"}))
			token, err := client.Exchange(context.Background(), "governed", callerToken, time.Now().Add(time.Hour))
			var failure *Error
			if token != "" || !errors.As(err, &failure) || failure.Kind != c.kind || failure.Code != c.code {
				t.Fatalf("got %q, %#v", token, err)
			}
			// A failure is never cached.
			client.Exchange(context.Background(), "governed", callerToken, time.Now().Add(time.Hour))
			if n := e.requests.Load(); n != 2 {
				t.Fatalf("got %d requests, want 2", n)
			}
		})
	}
	// An unreachable endpoint.
	e := newEndpoint(t, issued("t", "60"))
	s := settings(t, e, nil)
	e.server.Close()
	if _, err := New(s).Exchange(context.Background(), "governed", callerToken, time.Now().Add(time.Hour)); err == nil {
		t.Fatal("a closed endpoint gave a token")
	}
	// A proxy without exchange, or no caller token, is never exchanged.
	for _, c := range []struct{ proxy, subject string }{{"unlisted", callerToken}, {"governed", ""}} {
		e := newEndpoint(t, issued("t", "60"))
		if _, err := New(settings(t, e, nil)).Exchange(context.Background(), c.proxy, c.subject, time.Now().Add(time.Hour)); err == nil || e.requests.Load() != 0 {
			t.Errorf("%+v: %v after %d requests", c, err, e.requests.Load())
		}
	}
}

func TestLogsHoldNoSecrets(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(previous)
	description := "subject " + callerToken + " was rejected"
	e := newEndpoint(t, func(w http.ResponseWriter, _ url.Values) {
		w.WriteHeader(400)
		w.Write([]byte(`{"error":"invalid_grant","error_description":"` + description + `"}`))
	})
	_, err := New(settings(t, e, nil)).Exchange(context.Background(), "governed", callerToken, time.Now().Add(time.Hour))
	if err == nil {
		t.Fatal("a refusal gave a token")
	}
	out := logs.String() + err.Error()
	for _, leak := range []string{callerToken, secret, description, "error_description"} {
		if strings.Contains(out, leak) {
			t.Errorf("logs or error contain %q: %s", leak, out)
		}
	}
	if !strings.Contains(logs.String(), "proxy=governed") || !strings.Contains(logs.String(), "error_code=invalid_grant") {
		t.Errorf("the log should name the proxy and the error code: %s", logs.String())
	}
}

func TestLoad(t *testing.T) {
	secretFile := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secretFile, []byte("from-file\n"), 0o600)
	emptyCA := filepath.Join(t.TempDir(), "empty.pem")
	os.WriteFile(emptyCA, []byte("not a certificate"), 0o600)
	base := map[string]string{
		"EXCHANGE_TOKEN_URL":        "https://idp.example.com/token",
		"EXCHANGE_CLIENT_ID":        "gateway",
		"EXCHANGE_CLIENT_SECRET":    "from-env",
		"EXCHANGE_PROXIES":          "governed=https://mcp.example.com/mcp",
		"EXCHANGE_TARGET_PARAMETER": ParameterResource,
	}
	load := func(changes map[string]string) (*Settings, error) {
		env := map[string]string{}
		for k, v := range base {
			env[k] = v
		}
		for k, v := range changes {
			env[k] = v
		}
		return Load(func(name string) string { return env[name] })
	}
	if s, err := Load(func(string) string { return "" }); s != nil || err != nil {
		t.Fatalf("unconfigured: %v, %v", s, err)
	}
	s, err := load(map[string]string{"EXCHANGE_CLIENT_SECRET_FILE": secretFile})
	if err != nil || s.Parameter != ParameterResource || s.ClientSecret != "from-file" || s.Timeout != DefaultTimeout || s.CacheEntries != DefaultCacheEntries || s.ExpiryMargin != DefaultExpiryMargin {
		t.Fatalf("got %+v, %v", s, err)
	}
	if !s.On("governed") || s.On("other") {
		t.Fatal("On reports the wrong proxies")
	}
	if s, err := load(map[string]string{"EXCHANGE_TOKEN_URL": "http://idp:8080/token", "EXCHANGE_ALLOW_INSECURE_HTTP": "true"}); err != nil || s.TokenURL != "http://idp:8080/token" {
		t.Fatalf("an allowed http endpoint was refused: %v", err)
	}
	for name, changes := range map[string]map[string]string{
		"http without the flag":        {"EXCHANGE_TOKEN_URL": "http://idp.example.com/token"},
		"relative token URL":           {"EXCHANGE_TOKEN_URL": "/token"},
		"no client ID":                 {"EXCHANGE_CLIENT_ID": ""},
		"no secret":                    {"EXCHANGE_CLIENT_SECRET": ""},
		"unreadable secret file":       {"EXCHANGE_CLIENT_SECRET_FILE": filepath.Join(t.TempDir(), "missing")},
		"relative resource":            {"EXCHANGE_PROXIES": "governed=/mcp"},
		"resource with fragment":       {"EXCHANGE_PROXIES": "governed=https://mcp.example.com/mcp#x"},
		"no resource":                  {"EXCHANGE_PROXIES": "governed="},
		"resource with credentials":    {"EXCHANGE_PROXIES": "governed=https://user:from-env@mcp.example.com/mcp"},
		"unreadable credential entry":  {"EXCHANGE_PROXIES": "governed https://user:from-env@mcp.example.com/mcp"},
		"repeated proxy":               {"EXCHANGE_PROXIES": "governed=https://a.example/mcp,governed=https://b.example/mcp"},
		"no proxies":                   {"EXCHANGE_PROXIES": ""},
		"bad timeout":                  {"EXCHANGE_TIMEOUT": "15"},
		"zero margin":                  {"EXCHANGE_EXPIRY_MARGIN": "0s"},
		"bad cache size":               {"EXCHANGE_CACHE_MAX_ENTRIES": "-1"},
		"unreadable CA":                {"EXCHANGE_TLS_CA": filepath.Join(t.TempDir(), "missing.pem")},
		"CA without certs":             {"EXCHANGE_TLS_CA": emptyCA},
		"no target parameter":          {"EXCHANGE_TARGET_PARAMETER": ""},
		"unknown target parameter":     {"EXCHANGE_TARGET_PARAMETER": "both"},
		"credential as parameter":      {"EXCHANGE_TARGET_PARAMETER": "from-env"},
		"credential as proxy":          {"EXCHANGE_TARGET_PARAMETER": ParameterAudience, "EXCHANGE_AUDIENCES": "governed=a,from-env=b"},
		"repeated credential as proxy": {"EXCHANGE_TARGET_PARAMETER": ParameterAudience, "EXCHANGE_AUDIENCES": "governed=a,from-env=b,from-env=c"},
		"audiences in resource mode":   {"EXCHANGE_AUDIENCES": "governed=governed-api"},
		"blank audiences, resource":    {"EXCHANGE_AUDIENCES": " "},
		"tab before audience":          {"EXCHANGE_TARGET_PARAMETER": ParameterAudience, "EXCHANGE_AUDIENCES": "governed=\ta"},
		"newline after audience":       {"EXCHANGE_TARGET_PARAMETER": ParameterAudience, "EXCHANGE_AUDIENCES": "governed=a\n"},
		"audience mode, no audiences":  {"EXCHANGE_TARGET_PARAMETER": ParameterAudience},
		"empty audience":               {"EXCHANGE_TARGET_PARAMETER": ParameterAudience, "EXCHANGE_AUDIENCES": "governed="},
		"audience with control":        {"EXCHANGE_TARGET_PARAMETER": ParameterAudience, "EXCHANGE_AUDIENCES": "governed=a\tb"},
		"repeated audience":            {"EXCHANGE_TARGET_PARAMETER": ParameterAudience, "EXCHANGE_AUDIENCES": "governed=a,governed=b"},
		"audience for unlisted proxy":  {"EXCHANGE_TARGET_PARAMETER": ParameterAudience, "EXCHANGE_AUDIENCES": "governed=a,other=b"},
		"unreadable audience entry":    {"EXCHANGE_TARGET_PARAMETER": ParameterAudience, "EXCHANGE_AUDIENCES": "governed a"},
		"credential in audience":       {"EXCHANGE_TARGET_PARAMETER": ParameterAudience, "EXCHANGE_AUDIENCES": "governed=from-env\x00"},
	} {
		if _, err := load(changes); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "from-env") {
			t.Errorf("%s: the error shows the secret: %v", name, err)
		}
	}
	// A proxy named with an invalid target still has exchange on, so its
	// calls are refused; an unreadable entry turns it on for every proxy.
	if s, err := load(map[string]string{"EXCHANGE_PROXIES": "governed=/mcp"}); err == nil || !s.On("governed") {
		t.Fatal("a proxy with an invalid target must stay on")
	}
	if s, err := load(map[string]string{"EXCHANGE_PROXIES": "governed https://mcp.example.com/mcp"}); err == nil || !s.On("anything") {
		t.Fatal("an unreadable entry must turn exchange on for every proxy")
	}
	// A proxy without an audience in audience mode also stays on.
	if s, err := load(map[string]string{"EXCHANGE_TARGET_PARAMETER": ParameterAudience}); err == nil || !s.On("governed") {
		t.Fatal("a proxy without an audience must stay on")
	}
	s, err = load(map[string]string{"EXCHANGE_TARGET_PARAMETER": ParameterAudience, "EXCHANGE_AUDIENCES": " governed = https://mcp.example.com/mcp "})
	if err != nil || s.Parameter != ParameterAudience || s.Proxies["governed"].Audience != "https://mcp.example.com/mcp" {
		t.Fatalf("audience mode: %+v, %v", s, err)
	}
}

func TestAudienceRequestShape(t *testing.T) {
	e := newEndpoint(t, issued("issued-token", "300"))
	c := New(settings(t, e, map[string]string{
		"EXCHANGE_TARGET_PARAMETER": ParameterAudience,
		"EXCHANGE_AUDIENCES":        "governed=governed-api,other=https://other.example.com/mcp",
	}))
	for _, proxy := range []string{"governed", "other"} {
		if _, err := c.Exchange(context.Background(), proxy, callerToken, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	want := []url.Values{
		{"grant_type": {grantType}, "subject_token": {callerToken}, "subject_token_type": {accessTokenType},
			"audience": {"governed-api"}, "scope": {"tools:read tools:write"}},
		{"grant_type": {grantType}, "subject_token": {callerToken}, "subject_token_type": {accessTokenType},
			"audience": {"https://other.example.com/mcp"}},
	}
	if len(e.forms) != len(want) {
		t.Fatalf("%d requests, want %d", len(e.forms), len(want))
	}
	for i, form := range e.forms {
		if form.Has("resource") {
			t.Errorf("request %d sent resource", i)
		}
		if form.Encode() != want[i].Encode() {
			t.Errorf("request %d: got %v, want %v", i, form, want[i])
		}
	}
}

func TestCacheKeySeparatesTargets(t *testing.T) {
	base := Target{Resource: "https://mcp.example.com/mcp", Audience: "governed-api", Scope: "read"}
	key := cacheKey(ParameterAudience, base, callerToken)
	if cacheKey(ParameterAudience, base, callerToken) != key {
		t.Fatal("the same request has two keys")
	}
	for name, other := range map[string][32]byte{
		"another mode":     cacheKey(ParameterResource, base, callerToken),
		"another audience": cacheKey(ParameterAudience, Target{Resource: base.Resource, Audience: "other-api", Scope: base.Scope}, callerToken),
		"another resource": cacheKey(ParameterAudience, Target{Resource: "https://other.example.com/mcp", Audience: base.Audience, Scope: base.Scope}, callerToken),
		"another scope":    cacheKey(ParameterAudience, Target{Resource: base.Resource, Audience: base.Audience, Scope: "write"}, callerToken),
		"another caller":   cacheKey(ParameterAudience, base, callerToken+"x"),
		// Values that would run together without length prefixes.
		"shifted parts": cacheKey(ParameterAudience, Target{Resource: base.Resource + "governed", Audience: "-api", Scope: base.Scope}, callerToken),
	} {
		if other == key {
			t.Errorf("%s shares the key", name)
		}
	}
}

func TestNeverUsedAfterCallerTokenExpires(t *testing.T) {
	// The caller's token expires while the exchange is under way.
	e := newEndpoint(t, func(w http.ResponseWriter, form url.Values) {
		time.Sleep(300 * time.Millisecond)
		issued("issued-token", "600")(w, form)
	})
	c := New(settings(t, e, map[string]string{"EXCHANGE_EXPIRY_MARGIN": "1ms"}))
	token, err := c.Exchange(context.Background(), "governed", callerToken, time.Now().Add(100*time.Millisecond))
	var failure *Error
	if token != "" || !errors.As(err, &failure) || failure.Kind != KindCallerExpired {
		t.Fatalf("got %q, %v", token, err)
	}
}

func TestCallerExpiryIsReportedFirst(t *testing.T) {
	// The issuer refuses only after the caller's token has expired: the
	// caller is told to sign in again, not that it was refused.
	e := newEndpoint(t, func(w http.ResponseWriter, _ url.Values) {
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(400)
		w.Write([]byte(`{"error":"invalid_grant"}`))
	})
	c := New(settings(t, e, nil))
	token, err := c.Exchange(context.Background(), "governed", callerToken, time.Now().Add(100*time.Millisecond))
	var failure *Error
	if token != "" || !errors.As(err, &failure) || failure.Kind != KindCallerExpired {
		t.Fatalf("got %q, %v", token, err)
	}
}

func TestReplyMembersAreExact(t *testing.T) {
	for name, body := range map[string]string{
		"upper case":       `{"ACCESS_TOKEN":"t","ISSUED_TOKEN_TYPE":"urn:ietf:params:oauth:token-type:access_token","TOKEN_TYPE":"Bearer"}`,
		"mixed case":       `{"Access_Token":"t","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer"}`,
		"repeated member":  `{"access_token":"t","access_token":"u","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer"}`,
		"invalid encoding": "{\"access_token\":\"t\xff\",\"issued_token_type\":\"urn:ietf:params:oauth:token-type:access_token\",\"token_type\":\"Bearer\"}",
	} {
		e := newEndpoint(t, func(w http.ResponseWriter, _ url.Values) { w.Write([]byte(body)) })
		_, err := New(settings(t, e, nil)).Exchange(context.Background(), "governed", callerToken, time.Now().Add(time.Hour))
		var failure *Error
		if !errors.As(err, &failure) || failure.Kind != KindInvalidReply {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestLifetimeCountsFromRequest(t *testing.T) {
	var mu sync.Mutex
	now := time.Now()
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	// The reply takes 50 seconds of the clock to arrive.
	e := newEndpoint(t, func(w http.ResponseWriter, form url.Values) {
		advance(50 * time.Second)
		issued("issued-token", "100")(w, form)
	})
	c := New(settings(t, e, map[string]string{"EXCHANGE_EXPIRY_MARGIN": "30s"}))
	c.now = clock
	far := now.Add(time.Hour)
	if _, err := c.Exchange(context.Background(), "governed", "a", far); err != nil {
		t.Fatal(err)
	}
	// Issued at the request, so the entry ends 70 seconds after it, not 120.
	advance(21 * time.Second)
	if _, err := c.Exchange(context.Background(), "governed", "a", far); err != nil {
		t.Fatal(err)
	}
	if n := e.requests.Load(); n != 2 {
		t.Fatalf("an entry outlived its token: %d requests", n)
	}
}

func TestUnknownErrorCodesAreNotLogged(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	echoed := "echoed-credential-7"
	e := newEndpoint(t, func(w http.ResponseWriter, _ url.Values) {
		w.WriteHeader(400)
		w.Write([]byte(`{"error":"` + echoed + `"}`))
	})
	_, err := New(settings(t, e, nil)).Exchange(context.Background(), "governed", callerToken, time.Now().Add(time.Hour))
	var failure *Error
	if !errors.As(err, &failure) || failure.Code != "other" || strings.Contains(logs.String()+err.Error(), echoed) {
		t.Fatalf("got %v; logs %s", err, logs.String())
	}
}

func TestUnreadableProxyListTurnsExchangeOnEverywhere(t *testing.T) {
	for _, proxies := range []string{"", " , ,", ","} {
		env := map[string]string{"EXCHANGE_TOKEN_URL": "https://idp.example.com/token", "EXCHANGE_CLIENT_ID": "g", "EXCHANGE_CLIENT_SECRET": "s", "EXCHANGE_PROXIES": proxies, "EXCHANGE_TARGET_PARAMETER": ParameterResource}
		s, err := Load(func(name string) string { return env[name] })
		if err == nil || !s.On("governed") || !s.On("anything") {
			t.Errorf("EXCHANGE_PROXIES %q: %v, on %v", proxies, err, s.On("governed"))
		}
	}
}

func TestTokenWithoutLifetimeServesOneRequest(t *testing.T) {
	release := make(chan struct{})
	e := newEndpoint(t, func(w http.ResponseWriter, form url.Values) {
		<-release
		issued("issued-token", "")(w, form)
	})
	c := New(settings(t, e, nil))
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.Exchange(context.Background(), "governed", "a", time.Now().Add(time.Hour)); err != nil {
				t.Error(err)
			}
		}()
	}
	time.Sleep(200 * time.Millisecond)
	close(release)
	wg.Wait()
	// One shared exchange, then one more for each request that only waited.
	if n := e.requests.Load(); n != 3 {
		t.Fatalf("got %d requests, want 3", n)
	}
}

func TestCacheHitHonoursCallerExpiry(t *testing.T) {
	e := newEndpoint(t, issued("issued-token", "600"))
	c := New(settings(t, e, nil))
	if _, err := c.Exchange(context.Background(), "governed", "a", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	token, err := c.Exchange(context.Background(), "governed", "a", time.Now().Add(-time.Second))
	if token != "" || err == nil {
		t.Fatalf("an expired caller got %q, %v", token, err)
	}
}

func TestHugeLifetimeIsUnknown(t *testing.T) {
	raw := json.RawMessage("9223372036854775807")
	if lifetime(&raw) != 0 {
		t.Fatal("an unrepresentable lifetime was accepted")
	}
}

func TestPortWithoutHostIsRefused(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"token URL": {"EXCHANGE_TOKEN_URL": "https://:443/token", "EXCHANGE_PROXIES": "governed=https://mcp.example.com/mcp"},
		"resource":  {"EXCHANGE_TOKEN_URL": "https://idp.example.com/token", "EXCHANGE_PROXIES": "governed=https://:8443/mcp"},
	} {
		env["EXCHANGE_CLIENT_ID"], env["EXCHANGE_CLIENT_SECRET"], env["EXCHANGE_TARGET_PARAMETER"] = "g", "s", ParameterResource
		if _, err := Load(func(name string) string { return env[name] }); err == nil {
			t.Errorf("%s with a port and no host was accepted", name)
		}
	}
}

// scoped answers each exchange with a token and the given raw scope member,
// or none when scope is empty.
func scoped(scope string) func(http.ResponseWriter, url.Values) {
	return func(w http.ResponseWriter, _ url.Values) {
		w.Header().Set("Content-Type", "application/json")
		body := `{"access_token":"issued-token","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":300`
		if scope != "" {
			body += `,"scope":` + scope
		}
		w.Write([]byte(body + "}"))
	}
}

func TestGrantedScopeIsNeverWider(t *testing.T) {
	// governed requests "tools:read tools:write"; other requests no scope.
	for _, c := range []struct {
		name, proxy, scope string
		kind               string // empty when the token is used
		unrequested        int
	}{
		{"absent, so identical", "governed", ``, "", 0},
		{"equal", "governed", `"tools:read tools:write"`, "", 0},
		{"equal in another order", "governed", `"tools:write tools:read"`, "", 0},
		{"narrower", "governed", `"tools:read"`, "", 0},
		{"nothing granted", "governed", `""`, "", 0},
		{"repeated spaces", "governed", `"  tools:read   tools:write "`, "", 0},
		{"a value repeated", "governed", `"tools:read tools:read"`, "", 0},
		{"one extra value", "governed", `"tools:read tools:write admin"`, KindScopeWider, 1},
		{"a provider's default scopes", "governed", `"profile email tools:read"`, KindScopeWider, 2},
		// Scope values are case-sensitive, so these are different values.
		{"differs only in case", "governed", `"Tools:Read"`, KindScopeWider, 1},
		// Only spaces separate values, so a tab makes one unrequested value.
		{"tab-separated", "governed", `"tools:read\ttools:write"`, KindScopeWider, 1},
		{"extra value repeated", "governed", `"admin admin"`, KindScopeWider, 1},
		{"null", "governed", `null`, KindInvalidReply, 0},
		{"array", "governed", `["tools:read"]`, KindInvalidReply, 0},
		{"number", "governed", `1`, KindInvalidReply, 0},
		// Without a requested scope there is nothing to compare with.
		{"no scope requested", "other", `"admin"`, "", 0},
		{"no scope requested, non-string scope", "other", `["admin"]`, "", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEndpoint(t, scoped(c.scope))
			client := New(settings(t, e, nil))
			token, err := client.Exchange(context.Background(), c.proxy, callerToken, time.Now().Add(time.Hour))
			if c.kind == "" {
				if err != nil || token != "issued-token" {
					t.Fatalf("got %q, %v", token, err)
				}
				return
			}
			var failure *Error
			if token != "" || !errors.As(err, &failure) || failure.Kind != c.kind || failure.Unrequested != c.unrequested {
				t.Fatalf("got %q, %#v", token, err)
			}
			// A refusal is never cached.
			client.Exchange(context.Background(), c.proxy, callerToken, time.Now().Add(time.Hour))
			if n := e.requests.Load(); n != 2 {
				t.Fatalf("got %d requests, want 2", n)
			}
		})
	}
}

func TestWiderScopeLogsOnlyACount(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(previous)
	// A faulty provider could echo a credential into the scope, so no
	// reported value is logged, whatever form it takes.
	const clientSecret = "short secret/+"
	e := newEndpoint(t, scoped(`"admin issued-token x`+callerToken+`y `+clientSecret+` `+url.QueryEscape(clientSecret)+`"`))
	client := New(settings(t, e, map[string]string{"EXCHANGE_CLIENT_SECRET": clientSecret}))
	_, err := client.Exchange(context.Background(), "governed", callerToken, time.Now().Add(time.Hour))
	var failure *Error
	if !errors.As(err, &failure) || failure.Kind != KindScopeWider || failure.Unrequested != 6 {
		t.Fatalf("got %#v", err)
	}
	out := logs.String()
	if !strings.Contains(out, "kind=scope_wider") || !strings.Contains(out, "unrequested_scope_values=6") || !strings.Contains(out, "proxy=governed") {
		t.Errorf("log: %s", out)
	}
	for _, leak := range []string{"admin", "issued-token", callerToken, "secret", url.QueryEscape(clientSecret)} {
		if strings.Contains(out, leak) {
			t.Errorf("%q was logged: %s", leak, out)
		}
	}
}

func TestConfiguredScopeSyntax(t *testing.T) {
	load := func(proxies string) (*Settings, error) {
		env := map[string]string{
			"EXCHANGE_TOKEN_URL":        "https://idp.example.com/token",
			"EXCHANGE_CLIENT_ID":        "gateway",
			"EXCHANGE_CLIENT_SECRET":    "secret",
			"EXCHANGE_TARGET_PARAMETER": "resource",
			"EXCHANGE_PROXIES":          proxies,
		}
		return Load(func(name string) string { return env[name] })
	}
	if s, err := load("governed=https://mcp.example.com/mcp tools:read  profile"); err != nil || s.Proxies["governed"].Scope != "tools:read profile" {
		t.Fatalf("got %+v, %v", s, err)
	}
	for _, scope := range []string{`tools"read`, `tools\read`, "tools:réad"} {
		s, err := load("governed=https://mcp.example.com/mcp " + scope)
		if err == nil || !s.On("governed") {
			t.Errorf("%q: accepted, or the proxy was turned off: %v", scope, err)
		}
	}
}

func TestReplyFor(t *testing.T) {
	for _, c := range []struct {
		err       error
		status    int
		code      int
		message   string
		challenge string
	}{
		{&Error{Kind: KindRefused, Status: 400, Code: "invalid_grant"}, 403, -32002, "The identity provider refused credentials for this caller", ""},
		{&Error{Kind: KindCallerExpired}, 401, -32003, "The caller's token expired", `Bearer error="invalid_token"`},
		{&Error{Kind: KindInvalidReply, Status: 200}, 502, -32603, "Upstream credentials unavailable", ""},
		// A wider scope than requested is an unusable reply too.
		{&Error{Kind: KindScopeWider, Status: 200, Unrequested: 1}, 502, -32603, "Upstream credentials unavailable", ""},
		{&Error{Kind: KindUnavailable, Status: 503}, 503, -32603, "Upstream credentials unavailable", ""},
		{&Error{Kind: KindMisconfigured, Status: 401}, 503, -32603, "Upstream credentials unavailable", ""},
		// A request its own caller gave up on was not refused by anyone.
		{context.Canceled, 503, -32603, "Upstream credentials unavailable", ""},
	} {
		got := ReplyFor(c.err)
		if got.Status != c.status || got.Code != c.code || got.Message != c.message || got.Challenge != c.challenge {
			t.Errorf("%v: got %+v", c.err, got)
		}
		// A refusal must not ask the client for more scopes.
		if strings.Contains(got.Challenge, "insufficient_scope") {
			t.Errorf("%v: challenge %q", c.err, got.Challenge)
		}
	}
}

func TestCallerGivingUpDuringAnExchange(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	started, release := make(chan struct{}), make(chan struct{})
	e := newEndpoint(t, func(w http.ResponseWriter, form url.Values) {
		close(started)
		<-release
		issued("issued-token", "60")(w, form)
	})
	// The issuer is always released, so a failed check cannot leave the
	// test server waiting for its handler.
	releaseOnce := sync.OnceFunc(func() { close(release) })
	defer releaseOnce()
	c := New(settings(t, e, nil))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := c.Exchange(ctx, "governed", callerToken, time.Now().Add(time.Hour))
		done <- err
	}()
	<-started
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	// The exchange finishes for whoever asks next, and the caller giving up
	// was never logged as a failure.
	releaseOnce()
	token, err := c.Exchange(context.Background(), "governed", callerToken, time.Now().Add(time.Hour))
	if token != "issued-token" || err != nil || strings.Contains(logs.String(), "Token exchange failed") {
		t.Fatalf("got %q, %v; logs %s", token, err, logs.String())
	}
}

func TestCallerWhoGaveUpGetsNoCredential(t *testing.T) {
	// The exchange has already finished when a caller that has given up
	// asks: it gets no token, even from the cache.
	e := newEndpoint(t, issued("issued-token", "60"))
	c := New(settings(t, e, nil))
	if _, err := c.Exchange(context.Background(), "governed", callerToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, subject := range []string{callerToken, "another.caller.token"} {
		token, err := c.Exchange(ctx, "governed", subject, time.Now().Add(time.Hour))
		if token != "" || !errors.Is(err, context.Canceled) {
			t.Fatalf("%s: got %q, %v", subject, token, err)
		}
	}
}
