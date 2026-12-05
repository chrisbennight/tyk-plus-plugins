package exchange

import (
	"errors"
	"net/http"
)

// Reply is what the gateway answers a request it cannot forward because the
// exchange failed. Messages state what happened and never suggest a next
// step: a hint at another route can lead an agent to finish a refused action
// some other way.
type Reply struct {
	// Status is the HTTP status.
	Status int
	// Code and Message are the JSON-RPC error, for requests with an ID.
	Code    int
	Message string
	// Challenge is the WWW-Authenticate header value, or empty for none.
	Challenge string
}

// Unavailable is the reply when the gateway has no usable credential for the
// upstream for now, or its own exchange set-up is wrong.
var Unavailable = Reply{Status: http.StatusServiceUnavailable, Code: -32603, Message: "Upstream credentials unavailable"}

// ReplyFor returns the reply for a failed exchange. A refusal is a 403 with
// the code the gateway uses for its other refusals, and without an
// insufficient_scope challenge, which would send MCP clients to ask for more
// scopes. An expired caller token is a 401, the status MCP requires for
// expired tokens, so the client signs in again. An unusable successful reply,
// including one granting a wider scope than requested, is a 502. Everything
// else, including a request its own caller gave up on, is unavailable.
func ReplyFor(err error) Reply {
	var e *Error
	if !errors.As(err, &e) {
		return Unavailable
	}
	switch e.Kind {
	case KindRefused:
		return Reply{Status: http.StatusForbidden, Code: -32002, Message: "The identity provider refused credentials for this caller"}
	case KindCallerExpired:
		// RFC 9110 requires a challenge with every 401, and RFC 6750 names
		// an expired token invalid_token.
		return Reply{Status: http.StatusUnauthorized, Code: -32003, Message: "The caller's token expired", Challenge: `Bearer error="invalid_token"`}
	case KindInvalidReply, KindScopeWider:
		// A wider scope than requested is an unusable reply too; its own
		// kind only keeps the cause visible in the log.
		return Reply{Status: http.StatusBadGateway, Code: -32603, Message: "Upstream credentials unavailable"}
	}
	return Unavailable
}
