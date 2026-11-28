// Package drift keeps unapproved upstream text away from clients. It checks
// tools/list replies against the approved definitions in the active policy
// set and server instructions against the approved instructions, and it
// decides whether a tool may be called given what the upstream last declared
// for it.
package drift

import (
	"strconv"
	"strings"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/policy"
)

// Reasons a call to a tool is refused before Cedar decides it. Clients see the
// same refusal as for an unknown tool; the decision log records the reason.
const (
	UnapprovedTool       = "unapproved_tool"
	UnapprovedDefinition = "unapproved_definition"
)

// CallReason returns why a tool may not be called on a proxy under drift
// enforcement, or "" if Cedar should decide. latest is the fingerprint of the
// definition the upstream last declared for the tool, if any was seen.
// complete reports whether the gateway records every tool the proxy's
// upstream declares; when it does not, an unseen tool may have been dropped
// at the limit, so it is refused until a list shows its definition.
func CallReason(view policy.DriftView, name, latest string, seen, complete bool) string {
	approved, _, ok := view.Approved(name)
	switch {
	case !ok:
		return UnapprovedTool
	case seen && latest != approved, !seen && !complete:
		return UnapprovedDefinition
	}
	return ""
}

// Limits bound the work and memory of checking upstream lists.
type Limits struct {
	// MaxDefinitionBytes is the largest upstream definition the gateway
	// fingerprints. A larger one counts as a changed definition.
	MaxDefinitionBytes int
	// MaxUnapprovedPerProxy bounds how many tools without approval the
	// gateway remembers for each proxy.
	MaxUnapprovedPerProxy int
}

// FilterToolsList checks one JSON-RPC message answering tools/list. A tool
// whose upstream definition matches the approved one is sent as approved, so
// even its unfingerprinted _meta is reviewed text. A changed tool is left
// out, or shown with its approved definition when the proxy serves approved
// definitions. New tools are left out, and each tool is listed at most once.
// observe receives the fingerprint the upstream declared for each tool, ""
// when it cannot be fingerprinted or one reply declared it more than once
// with different definitions, and whether the tool is approved. A message
// that cannot be checked is replaced with an error, so unchecked upstream
// text never reaches the client.
//
// request is the ID of the tools/list request being answered, when known. A
// reply answering any other ID is not a reply to this request: it is
// refused and nothing it declares is recorded. The gateway's own errors then
// answer the request, so the client is not left waiting.
//
// visible reports whether the caller could ever call a tool. A tool it could
// not is left out of the list, so the caller's model does not spend its
// context on it, but what the upstream declared for it is still recorded.
func FilterToolsList(message []byte, view policy.DriftView, limits Limits, request jsontext.Value, visible func(name string) bool, observe func(name, fingerprint string, approved bool, definition jsontext.Value)) []byte {
	return checkReply(message, request, "Upstream could not list tools", func(result map[string]jsontext.Value) (map[string]jsontext.Value, bool) {
		listed, ok := result["tools"]
		if !ok || len(listed) == 0 || listed[0] != '[' {
			// A tools/list result must carry its tools as an array.
			return nil, false
		}
		var tools []jsontext.Value
		if err := jsonv2.Unmarshal(listed, &tools); err != nil {
			return nil, false
		}
		if cursor, ok := result["nextCursor"]; ok && (len(cursor) == 0 || cursor[0] != '"') {
			return nil, false
		}
		var order []string
		declared := map[string]string{}
		definitions := map[string]jsontext.Value{}
		for _, definition := range tools {
			var named struct {
				Name string `json:"name"`
			}
			// Names match exactly, as the policy set reads them.
			if jsonv2.Unmarshal(definition, &named) != nil || named.Name == "" {
				continue
			}
			fingerprint := ""
			if len(definition) <= limits.MaxDefinitionBytes {
				fingerprint, _ = policy.DefinitionFingerprint(definition)
			}
			previous, repeated := declared[named.Name]
			switch {
			case !repeated:
				order = append(order, named.Name)
				declared[named.Name] = fingerprint
				definitions[named.Name] = definition
			case previous != fingerprint:
				// Conflicting definitions of one tool match nothing.
				declared[named.Name] = ""
			}
		}
		kept := make([]jsontext.Value, 0, len(order))
		for _, name := range order {
			fingerprint := declared[name]
			approved, approvedDefinition, ok := view.Approved(name)
			observe(name, fingerprint, ok, definitions[name])
			if ok && (fingerprint == approved || view.ServeApproved()) && visible(name) {
				kept = append(kept, jsontext.Value(approvedDefinition))
			}
		}
		// Result metadata is upstream text no one reviewed, so only the
		// cursor that pages the list is kept.
		rebuilt := keep(result, "nextCursor")
		rebuilt["tools"], _ = jsonv2.Marshal(kept)
		return rebuilt, true
	})
}

// FilterInstructions checks one JSON-RPC message answering initialize or
// server/discover, whose result may carry the server's instructions. The
// instructions pass on only when they are the approved text. Otherwise they
// are replaced with the approved text, or removed when strip is set or none
// is approved; an empty approved text also means none. Other members of the
// result pass unchanged. When discovery is set the message answers
// server/discover, and a result the gateway changed is marked private with a
// cache lifetime of at most a minute, so a client asks again soon after a
// reviewer approves the upstream's text.
//
// request is the ID of the request being answered, when known, as for
// FilterToolsList. report, when set, receives instructions the upstream
// declared that are not the approved text, empty when it declared none.
func FilterInstructions(message []byte, approved string, strip, discovery bool, request jsontext.Value, report func(declared string)) []byte {
	return checkReply(message, request, "Upstream could not start the session", func(result map[string]jsontext.Value) (map[string]jsontext.Value, bool) {
		changed := dropVariants(result, "instructions")
		declared := ""
		if raw, ok := result["instructions"]; ok {
			if jsonv2.Unmarshal(raw, &declared) != nil {
				return nil, false
			}
		}
		if declared != approved {
			if report != nil {
				report(declared)
			}
			changed = true
			delete(result, "instructions")
			if !strip && approved != "" {
				result["instructions"], _ = jsonv2.Marshal(approved)
			}
		} else if declared == "" {
			// Empty instructions are no instructions.
			delete(result, "instructions")
		}
		if changed && discovery {
			dropVariants(result, "ttlMs", "cacheScope")
			ttl := float64(changedInstructionsTTL)
			if raw, ok := result["ttlMs"]; ok {
				var ms float64
				if jsonv2.Unmarshal(raw, &ms) != nil || ms < 0 {
					return nil, false
				}
				ttl = min(ms, ttl)
			}
			result["ttlMs"], _ = jsonv2.Marshal(ttl)
			result["cacheScope"], _ = jsonv2.Marshal("private")
		}
		return result, true
	})
}

// dropVariants removes members whose names differ from the given ones only
// in case. Some clients match member names without regard to case, so a
// variant would reach them in place of the checked member. It reports whether it removed any.
func dropVariants(result map[string]jsontext.Value, names ...string) bool {
	dropped := false
	for member := range result {
		for _, name := range names {
			if member != name && strings.EqualFold(member, name) {
				delete(result, member)
				dropped = true
			}
		}
	}
	return dropped
}

// changedInstructionsTTL is the cache lifetime, in milliseconds, of a
// server/discover result whose instructions the gateway changed.
const changedInstructionsTTL = 60000

// keep copies the named members, so a rebuilt message carries only members
// spelled exactly as JSON-RPC and MCP define them, and a client that matches
// names loosely cannot find unchecked text under a variant spelling.
func keep(from map[string]jsontext.Value, names ...string) map[string]jsontext.Value {
	out := map[string]jsontext.Value{}
	for _, name := range names {
		if value, ok := from[name]; ok {
			out[name] = value
		}
	}
	return out
}

// checkReply checks one JSON-RPC message on a reply the gateway reads and
// rebuilds it. check receives a result answering the request and returns the
// result to send, or false when the result cannot be checked. An upstream
// error keeps only its code, with errorText as its message. Requests and
// notifications sharing a stream keep their method and params. A message
// that cannot be checked is replaced with an error answering the request.
func checkReply(message []byte, request jsontext.Value, errorText string, check func(result map[string]jsontext.Value) (map[string]jsontext.Value, bool)) []byte {
	var envelope map[string]jsontext.Value
	failed := func() []byte {
		if len(request) > 0 {
			return checkFailed(request)
		}
		return checkFailed(envelope["id"])
	}
	if err := jsonv2.Unmarshal(message, &envelope); err != nil {
		envelope = nil
		return failed()
	}
	if string(envelope["jsonrpc"]) != `"2.0"` || !validID(envelope["id"]) {
		return failed()
	}
	encode := func(rebuilt map[string]jsontext.Value) []byte {
		out, err := jsonv2.Marshal(rebuilt, jsonv2.Deterministic(true))
		if err != nil {
			return failed()
		}
		return out
	}
	raw, ok := envelope["result"]
	if !ok {
		// Error replies, and requests and notifications sharing the stream,
		// carry no checked text. Anything else is not a valid message.
		switch {
		case envelope["error"] != nil:
			if len(request) > 0 && !SameID(envelope["id"], request) {
				return failed()
			}
			// Only the error code passes on. The upstream's message and data
			// are text no one reviewed, so a fixed message replaces them.
			var failure struct {
				Code    *int64  `json:"code"`
				Message *string `json:"message"`
			}
			if jsonv2.Unmarshal(envelope["error"], &failure) != nil || failure.Code == nil || failure.Message == nil {
				return failed()
			}
			rebuilt := keep(envelope, "jsonrpc", "id")
			rebuilt["error"], _ = jsonv2.Marshal(map[string]any{"code": *failure.Code, "message": errorText})
			return encode(rebuilt)
		case envelope["method"] != nil:
			if method := envelope["method"]; method[0] != '"' {
				return failed()
			}
			return encode(keep(envelope, "jsonrpc", "id", "method", "params"))
		default:
			return failed()
		}
	}
	if len(request) > 0 && !SameID(envelope["id"], request) {
		return failed()
	}
	var result map[string]jsontext.Value
	if err := jsonv2.Unmarshal(raw, &result); err != nil || result == nil {
		return failed()
	}
	checked, ok := check(result)
	if !ok {
		return failed()
	}
	rebuilt := keep(envelope, "jsonrpc", "id")
	rebuilt["result"], _ = jsonv2.Marshal(checked, jsonv2.Deterministic(true))
	return encode(rebuilt)
}

// CarriesMethod reports whether a message is a request or notification
// rather than a reply.
func CarriesMethod(message []byte) bool {
	var envelope map[string]jsontext.Value
	return jsonv2.Unmarshal(message, &envelope) == nil && envelope["method"] != nil
}

// CheckFailed replaces a whole reply the gateway cannot check, keeping its
// request ID when the reply is readable enough to have one.
func CheckFailed(message []byte) []byte {
	var envelope struct {
		ID jsontext.Value `json:"id"`
	}
	_ = jsonv2.Unmarshal(message, &envelope)
	return checkFailed(envelope.ID)
}

// Failed is the gateway's error reply for a list it could not check,
// answering the request with this ID ("null" when it is unknown).
func Failed(request jsontext.Value) []byte { return checkFailed(request) }

// SameID reports whether two JSON-RPC IDs are the same value, as JSON-RPC
// requires of a reply and its request. Strings match when their decoded text
// is equal. Numbers match when their exact decimal values are equal, so 1 and
// 1.0 match, but integers beyond 2^53 are not rounded to the nearest double:
// 9007199254740993 does not match 9007199254740992. Tyk reads request IDs
// without rounding for the same reason. Anything else matches nothing.
func SameID(a, b jsontext.Value) bool {
	x, ok := idValue(a)
	if !ok {
		return false
	}
	y, ok := idValue(b)
	return ok && x == y
}

// maxIDExponent bounds the exponent of a nonzero numeric ID. An ID written
// with a larger one is not one any sender uses, and it matches nothing, so
// its exponent never makes a comparison expensive.
const maxIDExponent = 1 << 20

// idValue returns a string that is the same for, and only for, IDs of equal
// value: "s" and the decoded text of a string, or "n" and the exact value of
// a number as its significant digits and a power of ten.
func idValue(id jsontext.Value) (string, bool) {
	switch id.Kind() {
	case '"':
		var text string
		if jsonv2.Unmarshal(id, &text) != nil {
			return "", false
		}
		return "s" + text, true
	case '0':
		return exactNumber(string(id))
	}
	return "", false
}

// exactNumber writes a JSON number as its sign, significant digits and
// exponent, with no leading or trailing zeros, without converting it to a
// binary floating-point value. Zero is written the same whatever its sign.
func exactNumber(number string) (string, bool) {
	sign := ""
	if strings.HasPrefix(number, "-") {
		sign, number = "-", number[1:]
	}
	mantissa, exponentText, _ := strings.Cut(strings.ToLower(number), "e")
	whole, fraction, _ := strings.Cut(mantissa, ".")
	digits := strings.TrimLeft(whole+fraction, "0")
	if digits == "" {
		return "n0", true
	}
	exponent := 0
	if exponentText != "" {
		e, err := strconv.Atoi(exponentText)
		if err != nil || e > maxIDExponent || e < -maxIDExponent {
			return "", false
		}
		exponent = e
	}
	exponent -= len(fraction)
	trimmed := strings.TrimRight(digits, "0")
	exponent += len(digits) - len(trimmed)
	return "n" + sign + trimmed + "e" + strconv.Itoa(exponent), true
}

// checkFailed is the error reply that replaces unchecked upstream text.
// validID reports whether a message's ID is absent, as for a
// notification, or a string, number or null, as JSON-RPC allows.
func validID(id jsontext.Value) bool {
	return len(id) == 0 || id[0] == '"' || id[0] == '-' || id[0] >= '0' && id[0] <= '9' || string(id) == "null"
}

func checkFailed(id jsontext.Value) []byte {
	// Only a valid ID is kept, so no other upstream content can ride along
	// in the gateway's own error.
	if len(id) == 0 || !validID(id) {
		id = jsontext.Value("null")
	}
	out, _ := jsonv2.Marshal(map[string]any{"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": -32603, "message": "Upstream reply could not be checked"}})
	return out
}
