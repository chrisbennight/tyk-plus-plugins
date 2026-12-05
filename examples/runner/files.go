package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// expectations is expected.json: what an equivalent gateway must do for each
// example caller. It names callers, servers and tools only, so it can describe
// another gateway under an equivalent policy.
type expectations struct {
	// OlderProtocolOnly lists servers that speak only the older protocol
	// version; every other server must be reached with the version the
	// client asks for.
	OlderProtocolOnly []string `json:"olderProtocolOnly"`
	Calls             []call   `json:"calls"`
	// Listed gives, for each caller and server, the tools the caller's
	// tools/list shows: every approved tool it could call with some
	// arguments, and no other.
	Listed         map[string]map[string][]string `json:"listed"`
	RefusedCallers []string                       `json:"refusedCallers"`
	// Drift walks a server through changes to what it declares.
	Drift *driftWalk `json:"drift"`
	// CodeMode states what callers' Code Mode programs get.
	CodeMode *codeMode `json:"codeMode"`
	// TokenExchange names the proxies with token exchange on and what their
	// servers must see.
	TokenExchange *tokenExchange `json:"tokenExchange"`
}

// tokenExchange describes the proxies that forward a token the issuer
// issued for their server, in place of the caller's own. Every permitted call
// on them must reach the server with a token naming the caller as its subject,
// the proxy's audience, and the gateway as the party acting for the caller.
type tokenExchange struct {
	// Actor is the gateway's client ID at the issuer, which each server
	// requires as the act claim's sub.
	Actor string `json:"actor"`
	// OtherActor is another client at the issuer. A token it obtains for a
	// subject token whose may_act names it names it as act, which each
	// server must refuse.
	OtherActor string `json:"otherActor"`
	// KeyCallerRefusal is the JSON-RPC error message a key caller gets on a
	// proxy with token exchange on, which says why it was refused.
	KeyCallerRefusal string `json:"keyCallerRefusal"`
	// Caller is the person whose own token is checked against each server
	// directly.
	Caller string `json:"caller"`
	// WithoutMayAct are people whose token does not authorize the gateway to
	// act for them, so the issuer names no actor and the server refuses the
	// token the gateway obtains.
	WithoutMayAct []string                 `json:"withoutMayAct"`
	Proxies       map[string]exchangeProxy `json:"proxies"`
}

type exchangeProxy struct {
	// Audience is the aud the issued token must carry: the server's resource
	// URI, or its audience name at the issuer.
	Audience string `json:"audience"`
	// ByAudience is true for a proxy on the gateway that names the upstream
	// by its audience name; the others are on the gateway that names it by
	// its resource URI. Each gateway serves only its own exchange proxy.
	ByAudience bool `json:"byAudience"`
}

// driftWalk is what a caller should see while a server changes what it
// declares. Every step switches the server to a version through its control
// path, outside MCP, and states what the caller then sees.
type driftWalk struct {
	Server string `json:"server"`
	Caller string `json:"caller"`
	// Instructions are the approved instructions, which the caller must be
	// given at every step, whatever the server sends.
	Instructions string `json:"instructions"`
	// Arguments are the arguments each tool is called with.
	Arguments map[string]map[string]any `json:"arguments"`
	Steps     []driftStep               `json:"steps"`
}

type driftStep struct {
	Version int    `json:"version"`
	Why     string `json:"why"`
	// Listed is every tool the caller is shown. Permitted tools must work,
	// and refused ones must be refused without reaching the server.
	Listed    []string `json:"listed"`
	Permitted []string `json:"permitted"`
	Refused   []string `json:"refused"`
}

// codeMode is what Code Mode programs get. A program's tool calls must get
// exactly the outcomes the same caller's direct calls get, so every call in a
// program repeats a row of calls.
type codeMode struct {
	// Proxies are those where Code Mode is on. Their tool lists include the
	// Code Mode tools a caller may call, which no upstream declares.
	Proxies  []string      `json:"proxies"`
	Programs []codeProgram `json:"programs"`
}

type codeProgram struct {
	Caller string `json:"caller"`
	// Server is the proxy the program is run on.
	Server string `json:"server"`
	Why    string `json:"why"`
	// Expect is whether the caller may run programs at all.
	Expect string `json:"expect"`
	Calls  []call `json:"calls"`
}

type call struct {
	Caller    string         `json:"caller"`
	Server    string         `json:"server"`
	Tool      string         `json:"tool"`
	Arguments map[string]any `json:"arguments"`
	Expect    string         `json:"expect"`
	Why       string         `json:"why"`
}

// deck is the issuer's list of example people, callers/people.json.
type deck struct {
	Issuer          string                    `json:"issuer"`
	Audience        string                    `json:"audience"`
	LifetimeSeconds int64                     `json:"lifetimeSeconds"`
	People          map[string]map[string]any `json:"people"`
	// Clients are the issuer's OAuth clients. The runner uses the gateway's
	// to obtain the tokens it presents to the servers behind exchange proxies.
	Clients map[string]struct {
		Secret string `json:"secret"`
	} `json:"clients"`
}

// identity is a caller as the policy sees it.
type identity struct {
	Issuer  string   `json:"issuer"`
	Subject string   `json:"subject"`
	Roles   []string `json:"roles,omitempty"`
	Groups  []string `json:"groups,omitempty"`
	Scopes  []string `json:"scopes,omitempty"`
}

// approvedTools is the part of policy/approved_tools.json the runner reads.
type approvedTools map[string]struct {
	Upstream string `json:"upstream"`
	Tools    map[string]struct {
		Arguments map[string]string `json:"arguments"`
		// Definition is the approved definition. On a proxy under drift
		// review, a tool without one is never listed or called.
		Definition json.RawMessage `json:"definition"`
	} `json:"tools"`
}

type examples struct {
	expected expectations
	deck     deck
	keys     map[string]identity
	tools    approvedTools
	// committedChecks is policy/checks.json as committed.
	committedChecks []byte
}

func load(dir string) (*examples, error) {
	var e examples
	for _, f := range []struct {
		path string
		into any
	}{
		{"expected.json", &e.expected},
		{"callers/people.json", &e.deck},
		{"callers/keys.json", &e.keys},
		{"policy/approved_tools.json", &e.tools},
	} {
		data, err := os.ReadFile(filepath.Join(dir, f.path))
		if err != nil {
			return nil, err
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if err := dec.Decode(f.into); err != nil {
			return nil, fmt.Errorf("%s: %w", f.path, err)
		}
	}
	var err error
	if e.committedChecks, err = os.ReadFile(filepath.Join(dir, "policy/checks.json")); err != nil {
		return nil, err
	}
	// Caller names become shell variable names in "runner env", so they must
	// stay within the issuer's own rule for names.
	for name := range e.deck.People {
		if !callerName.MatchString(name) {
			return nil, fmt.Errorf("callers/people.json: %q is not a valid caller name", name)
		}
	}
	for name := range e.keys {
		if !callerName.MatchString(name) {
			return nil, fmt.Errorf("callers/keys.json: %q is not a valid caller name", name)
		}
	}
	for i, c := range e.expected.Calls {
		if c.Expect != "permitted" && c.Expect != "refused" {
			return nil, fmt.Errorf("expected.json call %d: expect must be permitted or refused", i)
		}
		if _, err := e.identity(c.Caller); err != nil {
			return nil, fmt.Errorf("expected.json call %d: %w", i, err)
		}
	}
	if err := e.checkListed(); err != nil {
		return nil, err
	}
	if err := e.checkDrift(); err != nil {
		return nil, err
	}
	if err := e.checkCodeMode(); err != nil {
		return nil, err
	}
	if err := e.checkTokenExchange(); err != nil {
		return nil, err
	}
	return &e, nil
}

// checkTokenExchange reports an error when the token exchange section names an
// unknown proxy, person or client.
func (e *examples) checkTokenExchange() error {
	x := e.expected.TokenExchange
	if x == nil {
		return nil
	}
	for _, client := range []string{x.Actor, x.OtherActor} {
		if _, ok := e.deck.Clients[client]; !ok || client == "" {
			return fmt.Errorf("expected.json tokenExchange: the actor %q is not a client in callers/people.json", client)
		}
	}
	if x.KeyCallerRefusal == "" {
		return fmt.Errorf("expected.json tokenExchange: keyCallerRefusal needs the message a key caller is refused with")
	}
	if x.OtherActor == x.Actor {
		return fmt.Errorf("expected.json tokenExchange: otherActor must differ from actor")
	}
	for _, person := range append([]string{x.Caller}, x.WithoutMayAct...) {
		if _, ok := e.deck.People[person]; !ok {
			return fmt.Errorf("expected.json tokenExchange: %q is not a person in callers/people.json", person)
		}
	}
	for proxy, p := range x.Proxies {
		if _, ok := e.tools[proxy]; !ok {
			return fmt.Errorf("expected.json tokenExchange: there is no proxy named %q", proxy)
		}
		if p.Audience == "" {
			return fmt.Errorf("expected.json tokenExchange: %s needs the audience its server expects", proxy)
		}
	}
	return nil
}

// exchanges reports whether a proxy has token exchange on.
func (e *examples) exchanges(proxy string) bool {
	if e.expected.TokenExchange == nil {
		return false
	}
	_, ok := e.expected.TokenExchange.Proxies[proxy]
	return ok
}

// gatewayURL is the address of the gateway that serves a proxy.
func (e *examples) gatewayURL(proxy string) string {
	if e.exchanges(proxy) && e.expected.TokenExchange.Proxies[proxy].ByAudience {
		return setting("AUDIENCE_GATEWAY_URL", "http://gateway-audience:8080")
	}
	return setting("GATEWAY_URL", "http://gateway:8080")
}

// checkCodeMode reports an error when a program names an unknown caller or a
// proxy without Code Mode, or makes a call that does not repeat a row of calls
// for the same caller with the same expected outcome.
func (e *examples) checkCodeMode() error {
	cm := e.expected.CodeMode
	if cm == nil {
		return nil
	}
	for i, p := range cm.Programs {
		if _, err := e.identity(p.Caller); err != nil {
			return fmt.Errorf("expected.json codeMode program %d: %w", i, err)
		}
		if !slices.Contains(cm.Proxies, p.Server) {
			return fmt.Errorf("expected.json codeMode program %d runs on %s, where Code Mode is not on", i, p.Server)
		}
		if p.Expect != "permitted" && p.Expect != "refused" {
			return fmt.Errorf("expected.json codeMode program %d: expect must be permitted or refused", i)
		}
		for j, c := range p.Calls {
			if !slices.ContainsFunc(e.expected.Calls, func(direct call) bool {
				return direct.Caller == p.Caller && direct.Server == c.Server && direct.Tool == c.Tool &&
					direct.Expect == c.Expect && sameJSON(direct.Arguments, c.Arguments)
			}) {
				return fmt.Errorf("expected.json codeMode program %d call %d: no row of calls has %s calling %s.%s with these arguments and expecting %s", i, j, p.Caller, c.Server, c.Tool, c.Expect)
			}
		}
	}
	return nil
}

// codeModeTools are the tools the gateway answers itself where Code Mode is on.
var codeModeTools = []string{"codemode.describe", "codemode.execute", "codemode.limits", "codemode.search"}

// isCodeModeTool reports whether a tool is one the gateway answers itself on
// a proxy where Code Mode is on.
func (e *examples) isCodeModeTool(server, tool string) bool {
	return e.expected.CodeMode != nil && slices.Contains(e.expected.CodeMode.Proxies, server) && slices.Contains(codeModeTools, tool)
}

// checkDrift reports an error when the drift walk names an unknown caller or
// proxy, expects an unapproved tool to be listed or to work, or calls a tool
// it gives no arguments for.
func (e *examples) checkDrift() error {
	d := e.expected.Drift
	if d == nil {
		return nil
	}
	if _, err := e.identity(d.Caller); err != nil {
		return fmt.Errorf("expected.json drift: %w", err)
	}
	inv, ok := e.tools[d.Server]
	if !ok {
		return fmt.Errorf("expected.json drift: there is no proxy named %q", d.Server)
	}
	for i, step := range d.Steps {
		for _, tool := range append(slices.Clone(step.Listed), step.Permitted...) {
			if t, approved := inv.Tools[tool]; !approved || len(t.Definition) == 0 {
				return fmt.Errorf("expected.json drift step %d: %s.%s is expected to be listed or to work, but it has no approved definition", i, d.Server, tool)
			}
		}
		for _, tool := range append(slices.Clone(step.Permitted), step.Refused...) {
			if _, ok := d.Arguments[tool]; !ok {
				return fmt.Errorf("expected.json drift step %d: no arguments for %s", i, tool)
			}
		}
	}
	return nil
}

// checkListed reports an error when expected.json's listed tools leave out a
// caller that calls uses or a proxy for a caller they name, so no check is
// dropped by deleting a row; or when they name an unknown caller or proxy, or
// a tool without an approved definition, which is never listed.
func (e *examples) checkListed() error {
	for _, c := range e.expected.Calls {
		if _, ok := e.expected.Listed[c.Caller]; !ok {
			return fmt.Errorf("expected.json listed: %s makes calls but its tool list is not given", c.Caller)
		}
	}
	for caller, servers := range e.expected.Listed {
		if _, err := e.identity(caller); err != nil {
			return fmt.Errorf("expected.json listed: %w", err)
		}
		// A key caller cannot use a proxy with token exchange on, so it has no
		// tool list there; tokenExchange checks that it is refused.
		for server := range e.tools {
			_, given := servers[server]
			switch {
			case e.isKey(caller) && e.exchanges(server) && given:
				return fmt.Errorf("expected.json listed: %s is a key caller, which a proxy with token exchange on refuses, so it has no tool list on %s", caller, server)
			case !given && !(e.isKey(caller) && e.exchanges(server)):
				return fmt.Errorf("expected.json listed: %s's tool list on %s is not given", caller, server)
			}
		}
		for server, tools := range servers {
			inv, ok := e.tools[server]
			if !ok {
				return fmt.Errorf("expected.json listed: there is no proxy named %q", server)
			}
			for _, tool := range tools {
				if e.isCodeModeTool(server, tool) {
					continue
				}
				if t, approved := inv.Tools[tool]; !approved || len(t.Definition) == 0 {
					return fmt.Errorf("expected.json listed: %s should see %s.%s, but that tool has no approved definition", caller, server, tool)
				}
			}
		}
	}
	return nil
}

// callerName is the issuer's rule for a person's name, applied to every caller.
var callerName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// approved reports whether the policy evaluates a call to tool on server with
// these arguments: the tool is approved and its arguments have their declared types.
func (e *examples) approved(server, tool string, args map[string]any) bool {
	inv, ok := e.tools[server]
	t, approved := inv.Tools[tool]
	return ok && approved && argumentsMatch(t.Arguments, args)
}

// identity returns how the policy sees a named caller: a person from the deck
// presenting a token, or a service presenting a key.
func (e *examples) identity(name string) (identity, error) {
	if id, ok := e.keys[name]; ok {
		return id, nil
	}
	claims, ok := e.deck.People[name]
	if !ok {
		return identity{}, fmt.Errorf("no caller named %q in callers/people.json or callers/keys.json", name)
	}
	id := identity{Issuer: e.deck.Issuer, Subject: name}
	if sub, ok := claims["sub"].(string); ok {
		id.Subject = sub
	}
	id.Roles, id.Groups, id.Scopes = list(claims["roles"]), list(claims["groups"]), list(claims["scope"])
	return id, nil
}

// list reads a claim that is a list of strings or one space-separated string,
// the two shapes the gateway accepts.
func list(claim any) []string {
	switch v := claim.(type) {
	case string:
		return strings.Fields(v)
	case []any:
		var out []string
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func (e *examples) isKey(name string) bool {
	_, ok := e.keys[name]
	return ok
}
