package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
)

// The proxies with token exchange on, on the gateway with Code Mode on.
// governed3 and governed5 each name their own upstream audience, which the
// issuer issues tokens for; the issuer answers governed6 too slowly, does not
// list governed7's resource, hands back the caller's own token for governed8,
// and adds a default scope governed9 does not request, as Keycloak does.
const (
	exchangeGateway       = "http://gateway:8080/mcp3/"
	secondExchangeGateway = "http://gateway:8080/mcp5/"
	slowExchangeGateway   = "http://gateway:8080/mcp6/"
	unknownTargetGateway  = "http://gateway:8080/mcp7/"
	handedBackGateway     = "http://gateway:8080/mcp8/"
	widerScopeGateway     = "http://gateway:8080/mcp9/"
)

// unlistedGateway leaves credential stripping off like the exchange proxy,
// but is missing from the exchange settings, as a mistyped proxy ID would
// leave it, so it must refuse to forward rather than pass the caller's
// credential on.
const unlistedGateway = "http://gateway:8080/mcp4/"

// peerExchangeGateway is the exchange proxy on the peer gateway, which has
// Code Mode off, so exchange there cannot rely on Code Mode keeping the
// caller's token.
const (
	peerExchangeGateway       = "http://gateway-peer:8080/mcp3/"
	peerSecondExchangeGateway = "http://gateway-peer:8080/mcp5/"
)

// wrongSecretGateway is the exchange proxy on a gateway whose client secret
// the issuer refuses.
const wrongSecretGateway = "http://gateway-wrong-secret:8080/mcp3/"

// The exchange proxies on the gateway that names each upstream with
// audience, which has Code Mode off.
const (
	audienceExchangeGateway       = "http://gateway-audience:8080/mcp3/"
	audienceSecondExchangeGateway = "http://gateway-audience:8080/mcp5/"
)

// noModeGateway is the exchange proxy on a gateway that names no target
// parameter, so it must refuse every request it would forward.
const noModeGateway = "http://gateway-no-mode:8080/mcp3/"

// resourceOf is the upstream resource URI a test proxy names in its exchanges
// in resource mode, which the issued token's aud then carries.
func resourceOf(proxy string) string { return "https://upstream.test/" + proxy }

// audienceOf is the audience name gateway-audience, in audience mode, names a
// test proxy's upstream by, which the issued token's aud then carries
// (tests/issuer-deck.json).
func audienceOf(proxy string) string { return proxy + "-api" }

// The subjects the issuer issues governed3's tokens for, and one it refuses.
const (
	allowedSubject      = "alice"
	otherAllowedSubject = "bob"
	refusedSubject      = "mallory"
)

// tokenEntry is what the upstream recorded about one request it received.
type tokenEntry struct {
	Token    bool     `json:"token"`
	Aud      []string `json:"aud"`
	Sub      string   `json:"sub"`
	ClientID string   `json:"clientId"`
	Typ      string   `json:"typ"`
	Refused  string   `json:"refused"`
	Method   string   `json:"method"`
	Count    *int     `json:"count"`
}

// tokensSince returns how many requests the upstream has recorded, and the
// entries from index i on.
func tokensSince(i int) (int, []tokenEntry) {
	res, err := httpClient.Get(fmt.Sprintf("http://upstream:8000/tokens?since=%d", i))
	check(err == nil, "upstream: %v", err)
	defer res.Body.Close()
	var body struct {
		Total   int          `json:"total"`
		Entries []tokenEntry `json:"entries"`
	}
	check(json.NewDecoder(res.Body).Decode(&body) == nil, "upstream reply")
	return body.Total, body.Entries
}

// exchangeOutcomes reports every exchange the gateways asked the issuer for,
// by the resource each named, with the issuer's answer: its HTTP status and
// any error code, noAnswer when the gateway gave up first, or empty while the
// exchange is in progress.
func exchangeOutcomes() map[string][]string {
	res, err := httpClient.Get("http://upstream:8000/requests")
	check(err == nil, "upstream: %v", err)
	defer res.Body.Close()
	var body struct {
		Exchanges map[string][]string `json:"exchanges"`
	}
	check(json.NewDecoder(res.Body).Decode(&body) == nil, "upstream reply")
	return body.Exchanges
}

// noAnswer is the outcome of an exchange the issuer did not answer before the
// gateway gave up on it.
const noAnswer = "no answer"

// exchangeCounts reports how many exchanges the gateways asked the issuer
// for, by the resource each named.
func exchangeCounts() map[string]int {
	counts := map[string]int{}
	for resource, outcomes := range exchangeOutcomes() {
		counts[resource] = len(outcomes)
	}
	return counts
}

// outcomeOf waits for the outcome of one exchange, which the upstream records
// as the issuer answers or the gateway gives up.
func outcomeOf(resource string, index int) string {
	for range 50 {
		if outcomes := exchangeOutcomes()[resource]; index < len(outcomes) && outcomes[index] != "" {
			return outcomes[index]
		}
		time.Sleep(100 * time.Millisecond)
	}
	return ""
}

// settled waits until the upstream has received no request for a whole
// second, so requests a gateway sends after replying, such as a Code Mode
// run closing its sessions, are not counted in the next step.
func settled() {
	last, _ := tokensSince(0)
	for unchanged := 0; unchanged < 5; {
		time.Sleep(200 * time.Millisecond)
		now, _ := tokensSince(0)
		if now == last {
			unchanged++
		} else {
			last, unchanged = now, 0
		}
	}
}

// totalExchanges adds up exchange counts.
func totalExchanges(counts map[string]int) int {
	total := 0
	for _, n := range counts {
		total += n
	}
	return total
}

// issued checks one request's entry: a token the upstream accepted, issued
// for aud and naming sub.
func (e tokenEntry) issued(aud, sub string) bool {
	return e.Token && e.Refused == "" && slices.Equal(e.Aud, []string{aud}) && e.Sub == sub
}

// issuedFor checks that every request a step sent upstream carried a token
// issued for aud, naming sub, and that the step sent at least one.
func issuedFor(what, aud, sub string, step func()) {
	before, _ := tokensSince(0)
	step()
	_, entries := tokensSince(before)
	check(len(entries) > 0, "%s sent nothing upstream", what)
	for _, e := range entries {
		check(e.issued(aud, sub), "%s: a request upstream carried %+v, want a token for %s naming %s", what, e, aud, sub)
	}
}

// credentialsUnavailable reports whether a JSON-RPC reply is the refusal a
// request gets when no upstream credential can be had for now.
func credentialsUnavailable(r response) bool { return unavailableReply.answered(r) }

// failedReply is what the gateway answers when an exchange fails: an HTTP
// status, and a JSON-RPC error for a request with an ID.
type failedReply struct {
	status  int
	code    int
	message string
}

var (
	// unavailableReply answers an issuer that gave no answer, or one that
	// rejected the gateway's own client.
	unavailableReply = failedReply{http.StatusServiceUnavailable, -32603, "Upstream credentials unavailable"}
	// refusedReply answers an issuer that refused this caller. It is a 403
	// like the gateway's other refusals, so clients do not retry it.
	refusedReply = failedReply{http.StatusForbidden, -32002, "The identity provider refused credentials for this caller"}
	// invalidReply answers an issuer whose successful reply cannot be used.
	invalidReply = failedReply{http.StatusBadGateway, -32603, "Upstream credentials unavailable"}
)

func (f failedReply) answered(r response) bool {
	return r.Status == f.status && r.Error != nil && r.Error.Code == f.code && r.Error.Message == f.message
}

// failedExchange checks that a request whose exchange for resource fails is
// refused as refusal reports, after exactly one exchange attempt, which the
// issuer answered as want, with nothing forwarded.
func failedExchange(version, what, resource, want string, refusal func() (bool, string)) {
	tokensBefore, _ := tokensSince(0)
	requestsBefore, _ := observed()
	countsBefore := exchangeCounts()
	ok, got := refusal()
	tokensAfter, _ := tokensSince(0)
	requestsAfter, _ := observed()
	countsAfter := exchangeCounts()
	check(ok && tokensAfter == tokensBefore && requestsAfter == requestsBefore &&
		countsAfter[resource] == countsBefore[resource]+1 && totalExchanges(countsAfter) == totalExchanges(countsBefore)+1,
		"%s: %s after a failed exchange: %s (requests %d -> %d, exchanges for %s %d -> %d, in all %d -> %d)",
		version, what, got, requestsBefore, requestsAfter, resource, countsBefore[resource], countsAfter[resource],
		totalExchanges(countsBefore), totalExchanges(countsAfter))
	got = outcomeOf(resource, countsBefore[resource])
	check(got == want, "%s: %s: the issuer answered the exchange %q, want %q", version, what, got, want)
}

// failedRPC checks a request with an ID whose exchange fails, and the reply
// it gets.
func failedRPC(version, what, resource, want string, reply failedReply, send func() response) {
	failedExchange(version, what, resource, want, func() (bool, string) {
		r := send()
		return reply.answered(r), r.String()
	})
}

// exchangeSuite checks token exchange end to end against the example issuer.
// A token caller's requests reach the upstream with a token the issuer
// issued for that proxy's upstream, naming the caller, never the caller's
// own; a Code Mode program calling two exchange proxies sends each its own
// audience; when the exchange fails, nothing is forwarded; a call the rules
// refuse is refused before any exchange; and key callers are refused every
// request, even for Code Mode's own tools, and do not find the proxy's tools
// through Code Mode on another proxy.
func exchangeSuite(k keys, version string) {
	tools := map[string]any{
		"lookup": map[string]any{"facts": args("readOnly", true), "arguments": args("count", "long")},
		"change": map[string]any{"arguments": args("count", "long")},
	}
	inventory, _ := json.Marshal(map[string]any{
		"governed":  map[string]any{"upstream": upstream, "tools": tools},
		"governed3": map[string]any{"upstream": upstream, "tools": tools},
		"governed5": map[string]any{"upstream": upstream, "tools": tools},
	})
	report := publish("activated", map[string]string{"rules.cedar": codeModeRules, "approved_tools.json": string(inventory), "checks.json": "[]"})
	// The peer refreshes on its own, and decides with this set below.
	awaitPeerSet(report["active"])

	// Each caller's token is distinct for each version, so neither finds the
	// other's exchanged token cached.
	callerToken := func(sub, name string) credential {
		return bearerCred(token("published", args("sub", sub, "app_roles", []string{"support"}, "jti", name+"-"+version)))
	}
	first, second := resourceOf("governed3"), resourceOf("governed5")
	tok := callerToken(allowedSubject, "exchange")
	exchangesBefore := exchangeCounts()
	// Every kind of request forwarded on an exchange proxy carries a token
	// issued for it: the handshake, tools/list, a permitted call and, in
	// 2025-11-25, the event stream. The session teardown is checked with
	// teardown, after any other use of the session.
	session := func(name, url, aud string, cred credential) *conn {
		var c *conn
		issuedFor(version+": the handshake on "+name, aud, allowedSubject, func() { c = connectAt(url, cred, version) })
		// The exchange proxy negotiates what the upstream offers, as the
		// baseline does on a proxy without exchange.
		want, discovery := version, os.Getenv("UPSTREAM_DISCOVERY")
		if version == newerProtocol && discovery != discoveryNewer {
			want = olderProtocol
		}
		check(c.version == want && (version != newerProtocol || c.discovery == discovery),
			"%s client on %s negotiated %s after discovery %q, want %s after %q", version, name, c.version, c.discovery, want, discovery)
		issuedFor(version+": tools/list on "+name, aud, allowedSubject, func() {
			catalog := catalogOf(c, cred)
			check(catalog["lookup"] != nil, "%s: %s listed %v", version, name, catalog)
		})
		issuedFor(version+": a permitted call on "+name, aud, allowedSubject, func() { call(c, cred, "lookup", args("count", 1), "found") })
		if version == olderProtocol {
			// The handshake's notification is forwarded with a token too, and
			// the upstream must see that exact request. 2026-07-28 has no
			// initialize handshake, so no notification follows its discovery.
			issuedFor(version+": a notification on "+name, aud, allowedSubject, func() {
				before, _ := tokensSince(0)
				c.notify(cred, "notifications/initialized")
				_, entries := tokensSince(before)
				check(len(entries) == 1 && entries[0].Method == "notifications/initialized",
					"%s: a notification on %s reached the upstream as %+v", version, name, entries)
			})
			issuedFor(version+": the event stream on "+name, aud, allowedSubject, func() { c.bare(cred, http.MethodGet, nil, c.sessionFor(cred)) })
		}
		return c
	}
	teardown := func(name, aud string, c *conn, cred credential) {
		if version == olderProtocol {
			issuedFor(version+": the session teardown on "+name, aud, allowedSubject, func() { c.bare(cred, http.MethodDelete, nil, c.sessionFor(cred)) })
		}
	}
	c := session("governed3", exchangeGateway, first, tok)
	// One exchange serves the caller's requests while its token is cached.
	check(exchangeCounts()[first]-exchangesBefore[first] == 1, "%s: exchanges for one caller %v -> %v", version, exchangesBefore, exchangeCounts())

	// Another caller on the same proxy gets a token naming them, never the
	// first caller's cached one.
	other := callerToken(otherAllowedSubject, "exchange-other")
	issuedFor(version+": a second caller", first, otherAllowedSubject, func() {
		c2 := connectAt(exchangeGateway, other, version)
		call(c2, other, "lookup", args("count", 1), "found")
	})

	// The second exchange proxy names its own audience.
	teardown("governed5", second, session("governed5", secondExchangeGateway, second, tok), tok)

	// The upstream refuses a caller's own token, which was issued for the
	// gateway: the same issuer signed it with the same key, so only its
	// audience tells it apart from an issued token.
	direct, _ := http.NewRequest(http.MethodPost, upstream, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	direct.Header.Set("Authorization", "Bearer "+token("published", nil))
	direct.Header.Set("Content-Type", "application/json")
	direct.Header.Set("Accept", "application/json, text/event-stream")
	logged, _ := tokensSince(0)
	res, err := httpClient.Do(direct)
	check(err == nil, "upstream: %v", err)
	res.Body.Close()
	_, entries := tokensSince(logged)
	check(res.StatusCode == http.StatusUnauthorized && len(entries) == 1 && entries[0].Refused == "audience" && slices.Equal(entries[0].Aud, []string{"governed-mcp"}),
		"%s: the upstream answered a caller's own token %d, recording %+v", version, res.StatusCode, entries)

	// A Code Mode program calling both exchange proxies sends each call with
	// its own proxy's audience. The count argument tells the calls apart.
	before, _ := tokensSince(0)
	both := execute(c, tok, `
const [a, b] = await Promise.all([connectors.governed3.lookup({ count: 3 }), connectors.governed5.lookup({ count: 5 })]);
return [a.content[0].text, b.content[0].text];`, nil, nil)
	both.succeeded(version+" a program calling both exchange proxies", []string{"found", "found"})
	// The run opens and closes a session on governed5, closing it after it
	// replies.
	settled()
	_, entries = tokensSince(before)
	// The call on the run's own proxy uses the caller's connection, so it is
	// the only request for governed3; every other request, the call on
	// governed5 and its session's handshake and teardown, is for governed5.
	var calls []string
	ownProxy := 0
	for _, e := range entries {
		want := second
		if e.Method == "tools/call" && e.Count != nil && *e.Count == 3 {
			want = first
			ownProxy++
		}
		check(e.issued(want, allowedSubject), "%s: a request from a program carried %+v, want a token for %s", version, e, want)
		if e.Method == "tools/call" && e.Count != nil {
			calls = append(calls, fmt.Sprint(*e.Count))
		}
	}
	slices.Sort(calls)
	check(ownProxy == 1 && slices.Equal(calls, []string{"3", "5"}), "%s: a program's calls reached the upstream as %v", version, calls)

	teardown("governed3", first, c, tok)

	// The rules refuse this call, so it is refused like any other, without
	// an exchange. The caller's token is new, so an exchange attempt could
	// not be hidden by the cache.
	fresh := callerToken(allowedSubject, "exchange-refused")
	countsBefore := exchangeCounts()
	call(c, fresh, "change", args("count", 2))
	countsAfter := exchangeCounts()
	check(totalExchanges(countsAfter) == totalExchanges(countsBefore), "%s: a refused call was exchanged: %v -> %v", version, countsBefore, countsAfter)

	// The issuer refuses a caller governed3's target does not list, so
	// nothing is forwarded, and each request makes exactly one attempt.
	refused := callerToken(refusedSubject, "exchange-mallory")
	failed := &conn{url: exchangeGateway, version: version}
	handshake := "initialize"
	if version == newerProtocol {
		handshake = "server/discover"
	}
	failedRPC(version, handshake+" for a caller the issuer refuses", first, "400 invalid_request", refusedReply, func() response {
		return failed.rpc(refused, handshake, map[string]any{"protocolVersion": olderProtocol, "capabilities": map[string]any{},
			"clientInfo": map[string]any{"name": "probe", "version": "1"}})
	})
	failedRPC(version, "tools/list for a caller the issuer refuses", first, "400 invalid_request", refusedReply, func() response { return failed.rpc(refused, "tools/list", map[string]any{}) })
	failedRPC(version, "a permitted tool call for a caller the issuer refuses", first, "400 invalid_request", refusedReply, func() response {
		return failed.rpc(refused, "tools/call", map[string]any{"name": "lookup", "arguments": args("count", 1)})
	})
	// The refusal carries no challenge: an insufficient_scope one would send
	// MCP clients to ask for more scopes, which cannot change the issuer's
	// policy.
	failedExchange(version, "a refusal's challenge", first, "400 invalid_request", func() (bool, string) {
		body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": failed.params(map[string]any{})})
		req, _ := http.NewRequest(http.MethodPost, failed.url, bytes.NewReader(body))
		req.Header = failed.headers(refused, "tools/list", "")
		res, err := httpClient.Do(req)
		check(err == nil, "tools/list: %v", err)
		res.Body.Close()
		challenge := res.Header.Get("WWW-Authenticate")
		return res.StatusCode == refusedReply.status && challenge == "", fmt.Sprintf("%d, WWW-Authenticate %q", res.StatusCode, challenge)
	})
	if version == olderProtocol {
		// A notification, the event stream and the session teardown carry
		// no ID for a JSON-RPC error, so they get the status alone.
		notification, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized", "params": map[string]any{}})
		for _, request := range []struct {
			what, method string
			body         []byte
		}{{"notification", http.MethodPost, notification}, {"event stream", http.MethodGet, nil}, {"session teardown", http.MethodDelete, nil}} {
			failedExchange(version, request.what+" for a caller the issuer refuses", first, "400 invalid_request", func() (bool, string) {
				// No session: a session ID this caller did not open would be
				// refused before the exchange this checks.
				status, body := failed.bare(refused, request.method, request.body, "")
				return status == refusedReply.status && strings.TrimSpace(body) == "", fmt.Sprintf("%d %q", status, body)
			})
		}
	}

	// The same caller's token is valid: governed5's target lists no subjects,
	// so the issuer exchanges it there, and the refusals above came from
	// governed3's policy, not from a fault in the token or the request.
	var elsewhere *conn
	issuedFor(version+": the refused caller on governed5", second, refusedSubject, func() {
		elsewhere = connectAt(secondExchangeGateway, refused, version)
		call(elsewhere, refused, "lookup", args("count", 1), "found")
	})
	// A program the refused caller runs on governed5 sees the same refusal
	// when it calls governed3, and nothing reaches the upstream.
	countsBefore = exchangeCounts()
	seen, forwarded := programCall(elsewhere, refused, "governed3", "lookup", args("count", 1))
	check(forwarded == 0 && seen["code"] == float64(refusedReply.code) && seen["message"] == refusedReply.message &&
		exchangeCounts()[first] == countsBefore[first]+1,
		"%s: a program's call to governed3 for a caller the issuer refuses saw %v, with %d requests forwarded", version, seen, forwarded)

	// Exchanges that fail for other reasons forward nothing either.
	// Each is checked against the issuer's answer, so it fails for its own
	// reason: the gateway gives up on the slow issuer before it answers, and
	// refuses the token the issuer hands back, and the token whose reported
	// scope is wider than requested, although the issuer accepted the
	// exchange.
	// Each tells the caller what happened: invalid_target can be a decision
	// about one caller, so it is a refusal; no answer, or the issuer
	// rejecting the gateway's own client, leaves the credential unavailable;
	// and a successful reply the gateway cannot use is a bad gateway.
	for _, tc := range []struct {
		what, url, resource, outcome string
		reply                        failedReply
	}{
		{"a resource the issuer does not list", unknownTargetGateway, resourceOf("governed7"), "400 invalid_target", refusedReply},
		{"an issuer slower than the exchange timeout", slowExchangeGateway, resourceOf("governed6"), noAnswer, unavailableReply},
		{"the caller's own token handed back", handedBackGateway, resourceOf("governed8"), "200 subject token returned", invalidReply},
		{"a scope wider than requested", widerScopeGateway, resourceOf("governed9"), "200 scope wider than requested", invalidReply},
		{"a client secret the issuer refuses", wrongSecretGateway, first, "401 invalid_client", unavailableReply},
	} {
		// A fresh caller each time, so no cached token can answer.
		cred := callerToken(allowedSubject, "exchange-"+tc.resource+"-"+tc.url)
		failedRPC(version, "tools/list with "+tc.what, tc.resource, tc.outcome, tc.reply, func() response {
			return (&conn{url: tc.url, version: version}).rpc(cred, "tools/list", map[string]any{})
		})
	}

	// Exchange works the same on the peer, which has Code Mode off.
	peerToken := callerToken(allowedSubject, "exchange-peer")
	peerBefore := exchangeCounts()
	teardown("the peer's governed3", first, session("the peer's governed3", peerExchangeGateway, first, peerToken), peerToken)
	teardown("the peer's governed5", second, session("the peer's governed5", peerSecondExchangeGateway, second, peerToken), peerToken)
	check(exchangeCounts()[first]-peerBefore[first] == 1, "%s: the peer made %d exchanges for one caller", version, exchangeCounts()[first]-peerBefore[first])

	// A gateway that names each upstream with audience gets tokens issued for
	// the audience name, which the token's aud then carries, and never names
	// the resource URI.
	audienceToken := callerToken(allowedSubject, "exchange-audience")
	byName, secondByName := audienceOf("governed3"), audienceOf("governed5")
	audienceBefore := exchangeCounts()
	teardown("governed3 by audience", byName, session("governed3 by audience", audienceExchangeGateway, byName, audienceToken), audienceToken)
	teardown("governed5 by audience", secondByName, session("governed5 by audience", audienceSecondExchangeGateway, secondByName, audienceToken), audienceToken)
	audienceAfter := exchangeCounts()
	check(audienceAfter[byName]-audienceBefore[byName] == 1 && audienceAfter[secondByName]-audienceBefore[secondByName] == 1 &&
		audienceAfter[first] == audienceBefore[first] && audienceAfter[second] == audienceBefore[second],
		"%s: exchanges by audience for one caller went %v -> %v", version, audienceBefore, audienceAfter)

	// A gateway that names no target parameter refuses its exchange proxies'
	// requests without asking the issuer, and forwards nothing. Exchange is
	// still on for the proxy there, not off: a key caller gets the refusal
	// for proxies with exchange on, not the one for stripping left off.
	{
		keyBefore, _ := observed()
		keyReply := (&conn{url: noModeGateway, version: version}).rpc(k.support, "tools/list", map[string]any{})
		keyAfter, _ := observed()
		check(keyReply.Status == http.StatusForbidden && keyReply.Error != nil && keyReply.Error.Message == "This proxy accepts token callers only" && keyAfter == keyBefore,
			"%s: key caller on a gateway without a target parameter: %v (requests %d -> %d)", version, keyReply, keyBefore, keyAfter)
		cred := callerToken(allowedSubject, "exchange-no-mode")
		requestsBefore, _ := observed()
		countsBefore := exchangeCounts()
		r := (&conn{url: noModeGateway, version: version}).rpc(cred, "tools/list", map[string]any{})
		requestsAfter, _ := observed()
		countsAfter := exchangeCounts()
		check(credentialsUnavailable(r) && requestsAfter == requestsBefore && totalExchanges(countsAfter) == totalExchanges(countsBefore),
			"%s: a gateway without a target parameter: %v (requests %d -> %d, exchanges %v -> %v)", version, r, requestsBefore, requestsAfter, countsBefore, countsAfter)
	}

	// A proxy that leaves stripping off without exchange forwards nothing,
	// for token and key callers alike, and makes no exchange.
	unlisted := &conn{url: unlistedGateway, version: version}
	for name, cred := range map[string]credential{"token": tok, "key": k.support} {
		before, _ := observed()
		countsBefore := exchangeCounts()
		r := unlisted.rpc(cred, "tools/list", map[string]any{})
		after, _ := observed()
		countsAfter := exchangeCounts()
		check(credentialsUnavailable(r) && after == before && totalExchanges(countsAfter) == totalExchanges(countsBefore),
			"%s: %s caller on a proxy with stripping off and no exchange: %v (requests %d -> %d, exchanges %v -> %v)",
			version, name, r, before, after, countsBefore, countsAfter)
	}

	// A key caller has no token to exchange, so it is refused every request,
	// including Code Mode's tools, which the plug-in answers itself.
	tokenOnly := func(what string, send func() response) {
		before, _ := observed()
		r := send()
		after, _ := observed()
		check(r.Status == http.StatusForbidden && r.Error != nil && r.Error.Message == "This proxy accepts token callers only" && after == before,
			"%s: key caller's %s on the exchange proxy: %v (requests %d -> %d)", version, what, r, before, after)
	}
	tokenOnly("tools/list", func() response { return failed.rpc(k.support, "tools/list", map[string]any{}) })
	tokenOnly("codemode.search", func() response {
		return failed.rpc(k.support, "tools/call", map[string]any{"name": "codemode.search", "arguments": map[string]any{"query": "lookup"}})
	})
	// Through Code Mode on another proxy, a key caller does not find the
	// exchange proxies' tools, which it could not call.
	found := searchNames(connect(k.support, version), k.support, "lookup")
	check(slices.Contains(found, "governed/lookup") && !slices.ContainsFunc(found, func(n string) bool {
		return strings.HasPrefix(n, "governed3/") || strings.HasPrefix(n, "governed5/")
	}), "%s: key caller's search found %v", version, found)
	// Once its approved tools name another upstream, as after the proxy was
	// retargeted, the proxy sends no exchanged token to its current one.
	retargeted, _ := json.Marshal(map[string]any{
		"governed":  map[string]any{"upstream": upstream, "tools": tools},
		"governed3": map[string]any{"upstream": "https://elsewhere.invalid/mcp", "tools": tools},
	})
	publish("activated", map[string]string{"approved_tools.json": string(retargeted)})
	requestsBefore, _ := observed()
	countsBefore = exchangeCounts()
	r := c.rpc(tok, "tools/list", map[string]any{})
	requestsAfter, _ := observed()
	countsAfter = exchangeCounts()
	check(credentialsUnavailable(r) && requestsAfter == requestsBefore && totalExchanges(countsAfter) == totalExchanges(countsBefore),
		"%s: a proxy retargeted since review: %v (requests %d -> %d, exchanges %v -> %v)", version, r, requestsBefore, requestsAfter, countsBefore, countsAfter)
	fmt.Printf("Verified token exchange for a %s client.\n", version)
}

// bare sends a request of the older protocol that has no JSON-RPC ID, in the
// given session, and returns its status and body. An event stream's body is
// not read, as it stays open.
func (c *conn) bare(cred credential, method string, body []byte, session string) (int, string) {
	req, _ := http.NewRequest(method, c.url, bytes.NewReader(body))
	req.Header = c.headers(cred, "", "")
	req.Header.Del("Mcp-Session-Id")
	if session != "" {
		req.Header.Set("Mcp-Session-Id", session)
	}
	if method == http.MethodGet {
		req.Header.Set("Accept", "text/event-stream")
	}
	res, err := httpClient.Do(req)
	check(err == nil, "%s: %v", method, err)
	defer res.Body.Close()
	if strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		return res.StatusCode, ""
	}
	data, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
	return res.StatusCode, string(data)
}
