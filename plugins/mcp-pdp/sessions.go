package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"strings"

	"github.com/TykTechnologies/tyk/ctx"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/identity"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/policy"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/session"
)

// sessionKeys tie session IDs to callers. It is nil when no usable key is
// set, and then every request carrying a session ID is refused and no
// session is opened, so no session is ever handed out untied.
var sessionKeys *session.Keys

func init() {
	keys, err := session.Load(os.Getenv)
	switch {
	case err != nil:
		slog.Error("Session binding is unavailable; MCP sessions on the older protocol versions are refused", "reason", err.Error())
	case keys == nil:
		slog.Error("Session binding is unavailable; MCP sessions on the older protocol versions are refused", "reason", session.KeySetting+" is not set")
	default:
		sessionKeys = keys
	}
}

// sessionHeader carries a session on the older protocol versions. Tyk removes
// it from requests on the newer one, which has no sessions.
const sessionHeader = "Mcp-Session-Id"

// sessionOwner is who a session opened by this caller belongs to.
func sessionOwner(who policy.Caller, data map[string]any) session.Owner {
	return session.Owner{Issuer: who.Issuer, Subject: who.Subject, ClientID: identity.ClientID(data)}
}

// clientSessionKey keys the session ID the client sent, after openSession has
// put the upstream's in the request header.
type clientSessionKey struct{}

// clientSession returns the session ID the client sent with a request.
func clientSession(r *http.Request) string {
	if id, ok := r.Context().Value(clientSessionKey{}).(string); ok {
		return id
	}
	return r.Header.Get(sessionHeader)
}

// sessionOwnerKey keys the owner of an initialize request, so the response
// hook can tie the session the upstream opens to it.
type sessionOwnerKey struct{}

// openSession checks the session ID an identified caller's request carries.
// A session ID tied to this caller and proxy is replaced with the upstream's
// own before the request goes on. Any other is refused with 404, the answer
// for an unknown session, after which clients start a new session; the
// request goes no further. It returns false when it refused the request.
func openSession(w http.ResponseWriter, r *http.Request, owner session.Owner, method identity.Method) bool {
	values := r.Header.Values(sessionHeader)
	if len(values) == 1 && strings.TrimSpace(values[0]) == "" {
		// Tyk treats an empty session ID as none, and so does the plug-in.
		r.Header.Del(sessionHeader)
		values = nil
	}
	if len(values) == 0 {
		if ctx.GetMCPMethod(r) == "initialize" {
			*r = *r.WithContext(context.WithValue(r.Context(), sessionOwnerKey{}, owner))
		}
		return true
	}
	reason := "session_not_owned"
	switch {
	case len(values) > 1:
		reason = "several_session_ids"
	case sessionKeys == nil:
		reason = "session_binding_unavailable"
	default:
		if upstreamID, ok := sessionKeys.Open(owner, proxyOf(r), values[0]); ok {
			// The upstream gets its own ID; a tool the plug-in answers itself
			// keeps the client's, as Code Mode sends it back through the
			// gateway on the caller's nested calls.
			*r = *r.WithContext(context.WithValue(r.Context(), clientSessionKey{}, values[0]))
			r.Header.Set(sessionHeader, upstreamID)
			return true
		}
	}
	slog.Info("Session refused", "identity", method, "issuer", owner.Issuer, "subject", owner.Subject,
		"method", ctx.GetMCPMethod(r), "proxy", proxyOf(r), "session", sessionHash(values[0]), "reason", reason)
	http.Error(w, "Session not found", http.StatusNotFound)
	return false
}

// sessionHash identifies a session ID in logs without recording it, so
// refusals for one session can be told apart from another's.
func sessionHash(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:8])
}

// bindSession ties the session an upstream opens in its initialize reply to
// the caller and proxy, by giving the client a tagged session ID in place of
// the upstream's. A session ID on any other reply is removed, since sessions
// are only opened by initialize. When the session cannot be tied, the reply is
// replaced with an error, so no client is given a session the gateway would
// refuse. It returns true when it replaced the reply.
func bindSession(res *http.Response, req *http.Request) bool {
	upstreamIDs := res.Header.Values(sessionHeader)
	if len(upstreamIDs) == 0 {
		return false
	}
	res.Header.Del(sessionHeader)
	if ctx.GetMCPMethod(req) != "initialize" {
		return false
	}
	owner, known := req.Context().Value(sessionOwnerKey{}).(session.Owner)
	reason := "invalid_session_id"
	switch {
	case sessionKeys == nil:
		reason = "session_binding_unavailable"
	case !known:
		reason = "caller_unknown"
	case len(upstreamIDs) > 1:
		reason = "several_session_ids"
	default:
		if bound, ok := sessionKeys.Bind(owner, proxyOf(req), upstreamIDs[0]); ok {
			res.Header.Set(sessionHeader, bound)
			return false
		}
	}
	slog.Warn("Session not opened", "proxy", proxyOf(req), "reason", reason)
	res.Body.Close()
	res.Header.Del("Content-Encoding")
	res.StatusCode, res.Status = http.StatusServiceUnavailable, "503 Service Unavailable"
	id := json.RawMessage(requestID(req))
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": -32603, "message": "Session unavailable"}})
	replaceBody(res, body)
	return true
}
