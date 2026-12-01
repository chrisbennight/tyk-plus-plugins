package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/textproto"
	"slices"
	"strconv"
	"strings"

	"github.com/TykTechnologies/tyk/ctx"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/argschema"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/codemode"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/drift"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/identity"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/policy"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/toolcall"
)

func Authorize(w http.ResponseWriter, r *http.Request) {
	var metadata map[string]any
	if session := ctx.GetSession(r); session != nil {
		metadata = session.MetaData
	}
	// The context also holds the raw credential, so only claims are read from it.
	data, _ := r.Context().Value(ctx.ContextData).(map[string]any)
	who, method, callerErr := identity.Resolve(data, metadata, claimNames)
	// A nested call from a Code Mode run carries the plug-in's own header,
	// which is removed here so it never reaches an upstream.
	nested, isNested := takeNested(r)
	req := readRequest(r)
	if isNested {
		// Every nested request, including a session's handshake and teardown,
		// must arrive at the proxy the plug-in sent it to. Otherwise the listen
		// path Code Mode was given for that proxy leads elsewhere.
		if oas := ctx.GetOASDefinition(r); oas == nil || oas.GetTykExtension() == nil || oas.GetTykExtension().Info.ID != nested.Proxy {
			slog.Warn("Code Mode request refused", "code_mode_run", nested.Run, "method", ctx.GetMCPMethod(r), "reason", "code_mode_wrong_proxy")
			refuse(w, req.id, "Tool call denied")
			return
		}
	}
	// A session belongs to the caller and proxy that opened it, so a caller
	// cannot use another's session, even through a tool the plug-in answers
	// itself, such as Code Mode, whose nested calls use the caller's session.
	// A request whose caller is not identified is refused below anyway.
	if callerErr == nil && !openSession(w, r, sessionOwner(who, data), method) {
		return
	}
	// A key caller has no token to exchange, so a proxy with exchange on
	// refuses every request it makes, including calls to the tools the
	// plug-in answers itself.
	if callerErr == nil && method != identity.Token && exchangeOn(r) {
		slog.Info("Caller refused", "identity", method, "method", ctx.GetMCPMethod(r), "proxy", proxyOf(r), "reason", "token_required")
		refuse(w, req.id, "This proxy accepts token callers only")
		return
	}
	// Every request needs an identifiable caller, not only tool calls, so a
	// credential the plug-in rejects cannot reach any other MCP method. Tool
	// calls are refused below, through the logged decision. Other requests
	// are not decided, so only their envelope is read.
	if !req.toolCall {
		if callerErr != nil {
			slog.Info("Caller refused", "identity", method, "method", ctx.GetMCPMethod(r), "reason", "invalid_caller")
			refuse(w, req.id, "Caller not identified")
			return
		}
		// Tyk routes on its own reading of the method. An upstream reading
		// another, such as "method\u0000", could run a tool call that was
		// never decided, so a body another parser could read differently is
		// refused. Requests without a body, such as a stream's GET, have no
		// method to misread.
		if req.readErr != nil || (len(req.body) > 0 && req.envelopeErr != nil) {
			slog.Info("Request refused", "identity", method, "method", ctx.GetMCPMethod(r), "proxy", proxyOf(r), "reason", "ambiguous_request")
			refuse(w, req.id, "Request denied")
			return
		}
		// CheckResponse reads some replies on proxies under drift
		// review, so there the client's request for compression is not
		// passed upstream. A Go HTTP client that asks for compression on its
		// own also decompresses the reply itself.
		if checkedMethods[ctx.GetMCPMethod(r)] {
			// Drift review can start before the reply arrives, so the ID of
			// every request whose reply may be checked is kept for the
			// gateway's own errors.
			rememberRequestID(r, req.envelope)
			rememberCaller(r, who)
			// Every tools/list reply is read, to keep reserved names out
			// and add Code Mode's tools.
			if underDriftReview(r) || ctx.GetMCPMethod(r) == "tools/list" {
				r.Header.Del("Accept-Encoding")
			}
		}
		// The request is forwarded, so it carries the upstream's own
		// credential, or is refused.
		upstreamCredential(w, r, data, req.id)
		return
	}
	// builtIn is set when the plug-in answers the call itself.
	builtIn := false
	// forwarded is the call as the upstream receives it when permitted,
	// filled the defaults filled into it, and paramHeaders its Mcp-Param
	// headers when governed is set.
	var forwarded []byte
	var filled []argschema.Filled
	// read lists the members read from JSON strings as the values they hold.
	var read []argschema.Read
	var paramHeaders []argschema.Header
	governed := false
	// tooLarge tells the caller which Mcp-Param header is too long to send.
	tooLarge := ""
	// Calls of MCP 2026-07-28 and later carry Mcp-Param headers. Tyk refuses
	// a protocol version that is not a date, so revisions compare as text.
	headerCall := r.Header.Get("Mcp-Protocol-Version") >= headerVersion
	// The call is read once, and the decision and any built-in tool use only
	// this reading.
	call, parseErr := req.call, req.callErr
	validBody := req.readErr == nil && parseErr == nil
	name := ctx.GetMCPPrimitiveName(r)
	oas := ctx.GetOASDefinition(r)
	state := current()
	var rules []string
	version, label, reason := "", "", "unavailable"
	if state != nil {
		version, label = state.Version, state.Label
	}
	switch {
	case state == nil:
	case callerErr != nil:
		reason = "invalid_caller"
	case oas == nil || oas.GetTykExtension() == nil:
		reason = "missing_proxy"
	case req.readErr == nil && errors.Is(parseErr, toolcall.ErrAmbiguous):
		// An upstream matching names regardless of letter case, or dropping
		// control characters from them, could read another member in place
		// of the one decided on.
		reason = "ambiguous_call"
	case isNested && isCodeModeTool(name):
		reason = "code_mode_recursion"
	case codeModeOn(oas.GetTykExtension().Info.ID) && isCodeModeTool(name):
		// Code Mode tools ship with the plug-in, so they are not drift
		// reviewed, but the caller's rules must permit them like any tool.
		reason = "unknown_tool"
		if validBody && call.Method == "tools/call" && call.Name == name && codemode.IsTool(name) {
			builtIn = true
			reason, rules = state.DecideBuiltIn(who, oas.GetTykExtension().Info.ID, oas.GetTykExtension().Upstream.URL, name)
		}
	case isCodeModeTool(name):
		// The prefix is reserved for the plug-in's own tools, so an upstream
		// tool with it is never called, and rules naming Code Mode tools can
		// only ever refer to the plug-in's.
		reason = "unknown_tool"
	default:
		reason = "invalid_call"
		proxy := oas.GetTykExtension().Info.ID
		if validBody && call.Method == "tools/call" && call.Name == name {
			// JSON strings sent where the tool's approved definition does
			// not allow a string are read first, as the client meant them,
			// and then its defaults are filled in, so the decision, the
			// checks of types and undeclared members and the upstream all
			// read the same call. A call reading or filling would make too
			// large stays an invalid call. The Mcp-Param headers the client
			// sent are checked against the arguments it sent, before
			// strings are read or defaults filled: a client sending an
			// object as JSON text sends no header for a member inside it.
			clientArguments := call.Arguments
			sent, reads, fillErr := state.ReadStrings(proxy, name, clientArguments)
			arguments, fills := sent, []argschema.Filled(nil)
			if fillErr == nil {
				arguments, fills, fillErr = state.FillDefaults(proxy, name, sent)
			}
			body := req.body
			var encodeErr error
			if fillErr == nil && (len(fills) > 0 || len(reads) > 0) {
				body, encodeErr = toolcall.WithArguments(req.body, arguments)
			}
			// The upstream receives every level of the call, so names an
			// upstream could read differently are refused at every level.
			if fillErr == nil && encodeErr == nil {
				forwarded, encodeErr = toolcall.Encode(body)
			}
			switch {
			case fillErr != nil:
			case errors.Is(encodeErr, toolcall.ErrAmbiguous):
				reason = "ambiguous_call"
			case encodeErr != nil:
			default:
				call.Arguments, filled, read = arguments, fills, reads
				reason = driftReason(state, proxy, name)
				if reason == "" {
					reason, rules = state.DecideFilled(who, proxy, oas.GetTykExtension().Upstream.URL, name, call.Arguments)
				}
				if reason == "permitted" && headerCall {
					reason, paramHeaders, governed, tooLarge = paramHeadersFor(r, state, proxy, name, clientArguments, call.Arguments, isNested)
				}
			}
		}
	}
	attrs := []any{"identity", method, "issuer", who.Issuer, "subject", who.Subject, "tool", name, "allowed", reason == "permitted", "reason", reason, "policy_version", version, "policy_label", label, "rules", rules}
	if isNested {
		attrs = append(attrs, "code_mode_run", nested.Run)
	}
	if len(filled) > 0 {
		attrs = append(attrs, "filled", filledPaths(filled))
	}
	if len(read) > 0 {
		attrs = append(attrs, "read_from_strings", readPaths(read))
	}
	slog.Info("Cedar authorization", attrs...)
	if reason == "header_mismatch" {
		// MCP 2026-07-28 answers a header that does not match the body with
		// 400 and HeaderMismatch.
		refuseWith(w, req.id, http.StatusBadRequest, -32020, "Header mismatch")
		return
	}
	if reason == "header_too_large" {
		// The header and body agree, so this is not HeaderMismatch, which
		// a client answers by listing tools and retrying. The value is too
		// long to send; like an input validation error (SEP-1303), the
		// model is told so and can send a shorter one. The upstream is not
		// called.
		writeResult(w, req.id, map[string]any{"isError": true, "content": []map[string]any{
			{"type": "text", "text": tooLarge}}})
		return
	}
	if reason == "mistyped_argument" {
		// An input validation error too (SEP-1303): the model is told which
		// members have a type the tool does not allow, and can correct the
		// call. The upstream is not called.
		writeResult(w, req.id, map[string]any{"isError": true, "content": []map[string]any{
			{"type": "text", "text": state.MistypedArguments(oas.GetTykExtension().Info.ID, name, call.Arguments)}}})
		return
	}
	if reason == "undeclared_argument" {
		// MCP treats input validation errors as tool execution errors
		// (SEP-1303), so the model is told which members to drop and can
		// correct the call. The upstream is not called.
		writeResult(w, req.id, map[string]any{"isError": true, "content": []map[string]any{
			{"type": "text", "text": state.UndeclaredArguments(oas.GetTykExtension().Info.ID, name, call.Arguments)}}})
		return
	}
	if reason == "permitted" && builtIn {
		answerCodeMode(w, r, call.ID, name, call.Arguments, call.Meta, who, method, oas.GetTykExtension().Info.ID)
		return
	}
	if reason == "permitted" {
		// The upstream receives the call as the plug-in read and decided it,
		// not the client's bytes, so its own JSON parser cannot read a
		// different call.
		setRequestBody(r, forwarded)
		if headerCall && governed {
			setParamHeaders(r, paramHeaders)
		}
		// Only a permitted call reaches the identity provider.
		upstreamCredential(w, r, data, req.id)
		return
	}
	refuse(w, req.id, "Tool call denied")
}

// setRequestBody replaces the body forwarded upstream. Go's HTTP client sends
// the length in r.ContentLength, and a body of unknown length chunked, so
// both are set to the new body; the header is set too, for any middleware
// that reads it.
func setRequestBody(r *http.Request, body []byte) {
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	r.Header.Del("Transfer-Encoding")
	r.TransferEncoding = nil
}

// headerVersion is the first MCP revision whose calls carry Mcp-Param
// headers.
const headerVersion = "2026-07-28"

// paramHeadersFor checks the Mcp-Param headers of a permitted call of MCP
// 2026-07-28 or later against the arguments the client sent, and returns
// the headers the upstream receives with the arguments forwarded. It
// returns "header_mismatch" when they differ, as a server reading the body
// must refuse such a call, or when no header can carry an annotated value,
// and "header_too_large" when the headers forwarded would exceed the limits
// the gateway sends, with a message for the caller to correct the call.
// The size is checked first, so a header too long to forward is reported
// as such even when the client sent it, rather than as a mismatch a client
// would answer by listing tools again. They are checked only once rules
// permit the call, so a caller they refuse learns nothing about the tool's
// headers. Code Mode's nested calls are written by the plug-in, which sends
// no such headers, so only the headers forwarded with them are written.
// governed is false for a tool without an approved definition, whose
// headers are forwarded as the client sent them.
func paramHeadersFor(r *http.Request, state *policy.Snapshot, proxy, name string, sent, forwarded json.RawMessage, nested bool) (reason string, headers []argschema.Header, governed bool, tooLarge string) {
	headers, ok, governed := state.ParamHeaders(proxy, name, forwarded)
	if !ok {
		return "header_mismatch", nil, false, ""
	}
	if message := argschema.CurrentHeaderLimits().Exceeded(headers); governed && message != "" {
		return "header_too_large", nil, false, message
	}
	if !nested && !state.CheckParamHeaders(proxy, name, sent, r.Header.Values) {
		return "header_mismatch", nil, false, ""
	}
	return "permitted", headers, governed, ""
}

// setParamHeaders replaces the Mcp-Param headers forwarded upstream with
// those written from the call the plug-in forwards, including any defaults
// it filled in, so the upstream reads the same values as the body. Headers
// the tool's definition does not declare are dropped: nothing checked them.
func setParamHeaders(r *http.Request, headers []argschema.Header) {
	for name := range r.Header {
		if strings.HasPrefix(textproto.CanonicalMIMEHeaderKey(name), "Mcp-Param-") {
			delete(r.Header, name)
		}
	}
	for _, h := range headers {
		r.Header.Set(h.Name, h.Value)
	}
}

// maxLoggedFills bounds the filled-in members named in one log entry.
const maxLoggedFills = 20

// filledPaths names the filled-in members for the log, at most
// maxLoggedFills of them.
func filledPaths(filled []argschema.Filled) []string {
	paths := make([]string, len(filled))
	for i, f := range filled {
		paths[i] = f.Path
	}
	return loggedPaths(paths)
}

// readPaths names the members read from JSON strings for the log, as
// filledPaths names those filled in.
func readPaths(read []argschema.Read) []string {
	var paths []string
	more := 0
	for _, r := range read {
		if r.More > 0 {
			more += r.More
			continue
		}
		paths = append(paths, r.Path)
	}
	logged := loggedPaths(paths)
	if more > 0 {
		logged = append(logged, fmt.Sprintf("and %d more", more))
	}
	return logged
}

// loggedPaths keeps at most maxLoggedFills paths, noting how many more there
// were.
func loggedPaths(all []string) []string {
	paths := slices.Clone(all[:min(len(all), maxLoggedFills)])
	if len(all) > maxLoggedFills {
		paths = append(paths, fmt.Sprintf("and %d more", len(all)-maxLoggedFills))
	}
	return paths
}

// request is one reading of a request body. The body is read once, with the
// strict settings of package toolcall: a tools/call, as Tyk routed it, with
// toolcall.Parse, and any other request with toolcall.ReadEnvelope. Every use
// of the request in a hook, including the ID a refusal echoes, comes from
// this reading.
type request struct {
	toolCall bool
	body     []byte
	readErr  error
	call     toolcall.Call
	callErr  error
	envelope toolcall.Envelope
	// envelopeErr is set only for a request other than a tools/call that
	// has a body.
	envelopeErr error
	// id is the request's JSON-RPC ID from the reading, or nil when it has
	// none or the body could not be read: a reading that failed part way
	// cannot show that the body holds only one ID, and JSON-RPC 2.0
	// section 5 requires a null ID when the ID could not be detected.
	id json.RawMessage
}

// readRequest reads the request body once. Requests without a body, such as
// a stream's GET, are read as having no envelope and no ID.
func readRequest(r *http.Request) request {
	req := request{toolCall: ctx.GetMCPMethod(r) == "tools/call"}
	req.body, req.readErr = readBody(r)
	switch {
	case req.toolCall:
		req.call, req.callErr = toolcall.Parse(req.body)
		req.id = req.call.ID
	case len(req.body) > 0:
		req.envelope, req.envelopeErr = toolcall.ReadEnvelope(req.body)
		req.id = req.envelope.ID
	}
	if req.readErr != nil {
		req.id = nil
	}
	return req
}

// driftReason returns why a tool on a proxy under drift enforcement may not
// be called, or "" when Cedar decides: the tool must be approved, and the
// definition its upstream last declared must be the approved one.
func driftReason(state *policy.Snapshot, proxy, name string) string {
	view, enforcing := state.Drift(proxy)
	if !enforcing {
		return ""
	}
	// What this gateway saw, and what any gateway shared, from the reviewed
	// upstream; declarations from another upstream say nothing about its
	// tools.
	observedProxy := drift.ObservedProxy(proxy, view.Upstream())
	latest, at, seen := observed.LatestAt(observedProxy, name)
	current, d, ok := shared.Lookup(state.Version, proxy, name, view.Upstream(), seen)
	if ok && (!seen || d.SeenAt.After(at)) {
		latest, seen = d.Fingerprint, true
	}
	if !current {
		// The shared declarations were not read for this set, after a set
		// change or a failed read; calls wait for a read that succeeds.
		return drift.UnapprovedDefinition
	}
	return drift.CallReason(view, name, latest, seen, observed.Complete(observedProxy))
}

// readBody reads the request body up to the MCP ingress limit of the pinned
// Tyk gateway and puts it back for the upstream.
func readBody(r *http.Request) ([]byte, error) {
	const maxBody = 1 << 20
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	r.Body = io.NopCloser(bytes.NewReader(body))
	if err == nil && len(body) > maxBody {
		err = errors.New("request body exceeds the MCP limit")
	}
	return body, err
}

func refuse(w http.ResponseWriter, id json.RawMessage, message string) {
	refuseWith(w, id, http.StatusForbidden, -32002, message)
}

// refuseWith answers a request with a JSON-RPC error and an HTTP status.
func refuseWith(w http.ResponseWriter, id json.RawMessage, status, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": message}})
}

func main() {}
