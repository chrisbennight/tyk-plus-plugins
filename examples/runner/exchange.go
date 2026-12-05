package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// tokenProblem describes what is wrong with the token a server behind a proxy
// with token exchange on saw on a caller's permitted call, or returns "" when
// it is right or the proxy has no exchange. The token must name the caller as
// its subject, the proxy's audience, the gateway as the client that obtained
// it, and the gateway as the party acting for the caller.
func (r *runner) tokenProblem(caller, server string, o observed) string {
	x := r.e.expected.TokenExchange
	if !r.e.exchanges(server) {
		return ""
	}
	id, err := r.e.identity(caller)
	if err != nil {
		return err.Error()
	}
	t := o.Token
	switch {
	case t == nil:
		return "the server reported no token"
	case t.Sub != id.Subject:
		return fmt.Sprintf("the server's token names %q, not the caller %q", t.Sub, id.Subject)
	case t.Aud != x.Proxies[server].Audience:
		return fmt.Sprintf("the server's token was issued for %v, not %q", t.Aud, x.Proxies[server].Audience)
	case t.ClientID != x.Actor:
		return fmt.Sprintf("the server's token was obtained by %q, not the gateway %q", t.ClientID, x.Actor)
	case t.Act == nil || t.Act.Sub != x.Actor || t.Act.Iss != r.e.deck.Issuer:
		return fmt.Sprintf("the server's token does not name the gateway %q as the party acting for the caller", x.Actor)
	}
	return ""
}

// tokenExchange checks the proxies with token exchange on, beyond the calls
// and tool lists every proxy has: key callers are refused, a person whose
// token does not authorize the gateway gets nothing from the server, the
// servers refuse every token but one issued for them that names the gateway,
// and codemode.search finds these proxies' tools for token callers only.
func (r *runner) tokenExchange() {
	x := r.e.expected.TokenExchange
	if x == nil {
		return
	}
	proxies := sortedKeys(x.Proxies)
	for _, proxy := range proxies {
		// A key caller has no token to exchange.
		for _, name := range sortedKeys(r.e.keys) {
			cred, err := r.creds.of(name)
			if err != nil {
				fail(err)
			}
			r.refusedOn(name+" (a key caller)", cred, proxy, http.StatusForbidden)
			r.keyCallerRefusal(name, cred, proxy)
		}
		for _, person := range x.WithoutMayAct {
			r.withoutMayAct(person, proxy)
		}
		r.serverChecksTokens(proxy, proxies)
	}
	r.codeModeSearch()
}

// withoutMayAct checks that a person whose token does not authorize the gateway
// to act for them cannot use a proxy with token exchange on: the issuer names
// no actor in the token it issues, and the server refuses that token without
// running anything.
func (r *runner) withoutMayAct(person, proxy string) {
	cred, err := r.creds.of(person)
	if err != nil {
		fail(err)
	}
	for _, version := range versions {
		what := fmt.Sprintf("%s, whose token does not authorize the gateway to act for them, is refused by the server behind %s with a %s client", person, proxy, version)
		before, err := observe(proxy)
		if err != nil {
			r.fail(what, err.Error())
			continue
		}
		s, connectErr := connect(cred, version, proxy, nil)
		if connectErr == nil {
			s.Close()
		}
		after, err := observe(proxy)
		switch {
		case err != nil:
			r.fail(what, err.Error())
		case connectErr == nil:
			r.fail(what, "connected")
		case after.Refused == before.Refused:
			r.fail(what, "the server refused no token, so something else stopped the connection: "+connectErr.Error())
		case after.Calls != before.Calls:
			r.fail(what, fmt.Sprintf("the server ran %d tool calls", after.Calls-before.Calls))
		default:
			r.pass(what)
		}
	}
}

// serverChecksTokens presents tokens to the server behind a proxy directly,
// as anyone who could reach it might. It must accept a token issued for it
// that names the gateway as the actor, and refuse with 401 the caller's own
// token, a token issued for another exchange proxy's server, a token issued
// for it that names no actor or another actor, and a plain JWT with every
// right claim. Each refused token but the caller's own differs from the
// accepted one in one way, so each refusal shows one check working.
func (r *runner) serverChecksTokens(proxy string, proxies []string) {
	x := r.e.expected.TokenExchange
	own, err := r.creds.of(x.Caller)
	if err != nil {
		fail(err)
	}
	ownToken := strings.TrimPrefix(own["Authorization"], "Bearer ")
	type attempt struct {
		what   string
		token  func() (string, error)
		status int
	}
	attempts := []attempt{
		{fmt.Sprintf("a token issued for %s's server, naming the gateway as the actor", proxy),
			func() (string, error) { return r.exchangeAt(ownToken, proxy, x.Actor) }, http.StatusOK},
		{fmt.Sprintf("%s's own token, issued for the gateway", x.Caller),
			func() (string, error) { return ownToken, nil }, http.StatusUnauthorized},
	}
	for _, other := range proxies {
		if other != proxy {
			attempts = append(attempts, attempt{fmt.Sprintf("a token issued for %s's server instead", other),
				func() (string, error) { return r.exchangeAt(ownToken, other, x.Actor) }, http.StatusUnauthorized})
		}
	}
	for _, person := range x.WithoutMayAct {
		attempts = append(attempts, attempt{fmt.Sprintf("a token issued for %s's server for %s, naming no actor", proxy, person),
			func() (string, error) {
				cred, err := r.creds.of(person)
				if err != nil {
					return "", err
				}
				token, err := r.exchangeAt(strings.TrimPrefix(cred["Authorization"], "Bearer "), proxy, x.Actor)
				if err != nil {
					return "", err
				}
				// The runner, unlike the gateway, may read the token, to show
				// that the issuer named no actor.
				if claims, err := tokenClaims(token); err != nil {
					return "", err
				} else if _, ok := claims["act"]; ok {
					return "", fmt.Errorf("the issuer named an actor, %v, for %s, whose token has no may_act", claims["act"], person)
				}
				return token, nil
			}, http.StatusUnauthorized})
	}
	// Issued for it, but naming another client as the actor: the runner signs
	// a subject token whose may_act names that client, and exchanges it as
	// that client.
	attempts = append(attempts, attempt{fmt.Sprintf("a token issued for %s's server naming %s as the actor", proxy, x.OtherActor),
		func() (string, error) {
			id, err := r.e.identity(x.Caller)
			if err != nil {
				return "", err
			}
			subject, err := signed(map[string]any{"iss": r.e.deck.Issuer, "aud": r.e.deck.Audience, "sub": id.Subject,
				"may_act": map[string]any{"sub": x.OtherActor}, "exp": time.Now().Add(time.Hour).Unix()}, false)
			if err != nil {
				return "", err
			}
			token, err := r.exchangeAt(strings.TrimPrefix(subject["Authorization"], "Bearer "), proxy, x.OtherActor)
			if err != nil {
				return "", err
			}
			// Confirm the token names the other client, so its refusal shows
			// the server comparing the actor rather than finding none.
			claims, err := tokenClaims(token)
			if err != nil {
				return "", err
			}
			if act, _ := claims["act"].(map[string]any); act["sub"] != x.OtherActor {
				return "", fmt.Errorf("the issuer did not name %s as the actor: act is %v", x.OtherActor, claims["act"])
			}
			return token, nil
		}, http.StatusUnauthorized})
	// Right in every claim, but a plain JWT rather than a JWT access token,
	// as a sign-in ID token would be.
	attempts = append(attempts, attempt{fmt.Sprintf("a token right in every claim for %s's server, but signed as a plain JWT rather than at+jwt", proxy),
		func() (string, error) {
			id, err := r.e.identity(x.Caller)
			if err != nil {
				return "", err
			}
			cred, err := signed(map[string]any{"iss": r.e.deck.Issuer, "sub": id.Subject, "aud": x.Proxies[proxy].Audience,
				"client_id": x.Actor, "act": map[string]any{"iss": r.e.deck.Issuer, "sub": x.Actor},
				"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}, false)
			if err != nil {
				return "", err
			}
			return strings.TrimPrefix(cred["Authorization"], "Bearer "), nil
		}, http.StatusUnauthorized})
	for _, a := range attempts {
		token, err := a.token()
		for _, version := range versions {
			what := fmt.Sprintf("the server behind %s answers %d to %s, sent to it directly with a %s request", proxy, a.status, a.what, version)
			if err != nil {
				r.fail(what, err.Error())
				continue
			}
			before, observeErr := observe(proxy)
			if observeErr != nil {
				r.fail(what, observeErr.Error())
				continue
			}
			status, challenge, sendErr := openDirectly(proxy, token, version)
			after, observeErr := observe(proxy)
			refused := 0
			if status == http.StatusUnauthorized {
				refused = 1
			}
			switch {
			case sendErr != nil:
				r.fail(what, sendErr.Error())
			case observeErr != nil:
				r.fail(what, observeErr.Error())
			case status != a.status:
				r.fail(what, fmt.Sprintf("answered %d", status))
			// An authentication scheme's name is case-insensitive (RFC 9110
			// section 11.1).
			case status == http.StatusUnauthorized && !(len(challenge) > 7 && strings.EqualFold(challenge[:7], "Bearer ")):
				r.fail(what, fmt.Sprintf("a 401 must carry a Bearer challenge, not %q", challenge))
			case after.Refused-before.Refused != refused:
				r.fail(what, fmt.Sprintf("the server counted %d refused tokens", after.Refused-before.Refused))
			case after.Calls != before.Calls:
				r.fail(what, fmt.Sprintf("the server ran %d tool calls", after.Calls-before.Calls))
			default:
				r.pass(what)
			}
		}
	}
}

// exchangeAt obtains a token for a proxy's server from the issuer, as a
// client, the way the gateway serving that proxy names it.
func (r *runner) exchangeAt(subjectToken, proxy, client string) (string, error) {
	x := r.e.expected.TokenExchange
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {subjectToken},
		"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"}}
	if p := x.Proxies[proxy]; p.ByAudience {
		form.Set("audience", p.Audience)
	} else {
		form.Set("resource", p.Audience)
	}
	req, _ := http.NewRequest(http.MethodPost, setting("ISSUER_URL", "http://issuer:8000")+"/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(client), url.QueryEscape(r.e.deck.Clients[client].Secret))
	res, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	var issued struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if err := json.NewDecoder(res.Body).Decode(&issued); err != nil || res.StatusCode != http.StatusOK || issued.AccessToken == "" {
		return "", fmt.Errorf("the issuer did not exchange the token for %s: %s %s", proxy, res.Status, issued.Error)
	}
	return issued.AccessToken, nil
}

// openDirectly sends the first request a client of a protocol version sends,
// initialize for 2025-11-25 and server/discover for 2026-07-28, with a bearer
// token straight to a mock server, not through the gateway. It returns the
// status and any WWW-Authenticate challenge.
func openDirectly(server, token, version string) (int, string, error) {
	message := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{
		"protocolVersion": version, "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "examples-runner", "version": "1"}}}
	if version != versions[0] {
		message["method"] = "server/discover"
		message["params"] = map[string]any{"_meta": map[string]any{
			"io.modelcontextprotocol/protocolVersion":    version,
			"io.modelcontextprotocol/clientCapabilities": map[string]any{},
			"io.modelcontextprotocol/clientInfo":         map[string]any{"name": "examples-runner", "version": "1"},
		}}
	}
	body, _ := json.Marshal(message)
	req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf(setting("SERVER_URL", "http://%s:8000"), server)+"/mcp", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	if version != versions[0] {
		req.Header.Set("MCP-Protocol-Version", version)
		req.Header.Set("Mcp-Method", "server/discover")
	}
	res, err := httpClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	res.Body.Close()
	return res.StatusCode, res.Header.Get("WWW-Authenticate"), nil
}

// codeModeSearch checks that codemode.search finds a token caller the tools
// of the proxies with token exchange on that share its gateway, and never
// finds them for a key caller, who could not call them.
func (r *runner) codeModeSearch() {
	cm := r.e.expected.CodeMode
	if cm == nil {
		return
	}
	// Search on a proxy without exchange, on the default gateway, where the
	// other proxies are.
	var on string
	for _, proxy := range cm.Proxies {
		if !r.e.exchanges(proxy) {
			on = proxy
			break
		}
	}
	if on == "" {
		r.fail("codemode.search on a proxy without token exchange", "no proxy in codeMode.proxies is without token exchange")
		return
	}
	searched := false
	defer func() {
		if !searched {
			r.fail("codemode.search finds the tools of a proxy with token exchange on "+on+"'s gateway", "no such proxy shares that gateway")
		}
	}()
	for _, caller := range []string{r.e.expected.TokenExchange.Caller, r.firstKeyCaller()} {
		if caller == "" {
			continue
		}
		cred, err := r.creds.of(caller)
		if err != nil {
			fail(err)
		}
		for _, version := range versions {
			for _, proxy := range sortedKeys(r.e.expected.TokenExchange.Proxies) {
				if gateways[proxy] != gateways[on] {
					continue
				}
				searched = true
				found := !r.e.isKey(caller)
				what := fmt.Sprintf("codemode.search on %s %s %s's tools for %s with a %s client", on, map[bool]string{true: "finds", false: "does not find"}[found], proxy, caller, version)
				session, err := r.session(caller, cred, version, on)
				if err != nil {
					r.fail(what, "could not connect: "+err.Error())
					continue
				}
				proxies, err := searchProxies(session)
				switch {
				case err != nil:
					r.fail(what, err.Error())
				case slices.Contains(proxies, proxy) != found:
					r.fail(what, fmt.Sprintf("it found tools on %v", proxies))
				default:
					r.pass(what)
				}
			}
		}
	}
}

func (r *runner) firstKeyCaller() string {
	if keys := sortedKeys(r.e.keys); len(keys) > 0 {
		return keys[0]
	}
	return ""
}

// searchProxies returns, sorted, the proxies of every tool codemode.search
// finds for a session's caller, page by page.
func searchProxies(session *mcp.ClientSession) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var proxies []string
	args := map[string]any{}
	for range 100 {
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "codemode.search", Arguments: args})
		if err != nil {
			return nil, fmt.Errorf("codemode.search failed: %w", err)
		}
		var page struct {
			Tools []struct {
				Proxy string `json:"proxy"`
			} `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		raw, _ := json.Marshal(res.StructuredContent)
		if json.Unmarshal(raw, &page) != nil || res.IsError {
			return nil, fmt.Errorf("codemode.search answered %s", raw)
		}
		for _, t := range page.Tools {
			if !slices.Contains(proxies, t.Proxy) {
				proxies = append(proxies, t.Proxy)
			}
		}
		if page.NextCursor == "" {
			slices.Sort(proxies)
			return proxies, nil
		}
		args = map[string]any{"cursor": page.NextCursor}
	}
	return nil, fmt.Errorf("codemode.search did not finish within 100 pages")
}

// tokenClaims reads a JWT's claims without checking its signature, which the
// server under test does.
func tokenClaims(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("the issued token is not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("the issued token's claims are not base64url: %w", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("the issued token's claims are not JSON: %w", err)
	}
	return claims, nil
}

// keyCallerRefusal checks that a key caller's request on a proxy with token
// exchange on is refused by the plug-in because the caller has no token, not
// for some other reason: the reply is the plug-in's JSON-RPC error saying the
// proxy accepts token callers only.
func (r *runner) keyCallerRefusal(name string, cred credential, proxy string) {
	const message = "This proxy accepts token callers only"
	what := fmt.Sprintf("%s (a key caller) is told %q on %s", name, message, proxy)
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{
		"protocolVersion": versions[0], "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "examples-runner", "version": "1"}}})
	req, _ := http.NewRequest(http.MethodPost, endpoint(proxy), bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range cred {
		req.Header.Set(k, v)
	}
	res, err := httpClient.Do(req)
	if err != nil {
		r.fail(what, err.Error())
		return
	}
	defer res.Body.Close()
	var reply struct {
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	switch {
	case res.StatusCode != http.StatusForbidden:
		r.fail(what, fmt.Sprintf("answered %d", res.StatusCode))
	case json.NewDecoder(res.Body).Decode(&reply) != nil || reply.Error == nil:
		r.fail(what, "the reply is not a JSON-RPC error")
	case reply.Error.Message != message:
		r.fail(what, fmt.Sprintf("the reply says %q", reply.Error.Message))
	default:
		r.pass(what)
	}
}
