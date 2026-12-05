package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/ctx"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/exchange"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/identity"
)

// Token exchange state, set once when the plug-in loads.
var (
	// exchangeSettings is nil when token exchange is not configured.
	exchangeSettings *exchange.Settings
	// exchangeProblem explains why configured token exchange cannot run;
	// every proxy with exchange on then refuses requests it would forward.
	exchangeProblem string
	exchanger       *exchange.Client
	// insecureHTTP allows a plain-HTTP upstream on a proxy with exchange on,
	// as EXCHANGE_ALLOW_INSECURE_HTTP allows a plain-HTTP token endpoint.
	insecureHTTP = os.Getenv("EXCHANGE_ALLOW_INSECURE_HTTP") == "true"
)

func init() {
	settings, err := exchange.Load(os.Getenv)
	if settings == nil {
		return
	}
	exchangeSettings = settings
	if err != nil {
		exchangeProblem = err.Error()
		slog.Error("Token exchange is unavailable", "reason", exchangeProblem)
		return
	}
	exchanger = exchange.New(settings)
	slog.Info("Token exchange is on", "proxies", len(settings.Proxies), "target_parameter", settings.Parameter)
	if settings.Parameter == exchange.ParameterAudience {
		// The MCP specification asks MCP clients to send resource; this mode
		// trades that for identity providers that do not accept it.
		slog.Warn("Token exchange names each upstream with audience instead of resource. The MCP specification asks clients to send resource; each upstream must check that the issued token's aud names it alone")
	}
	// Without a requested scope there is nothing to compare the granted
	// scope with, so the issued token's scope is whatever the provider
	// chose.
	for _, proxy := range slices.Sorted(maps.Keys(settings.Proxies)) {
		if settings.Proxies[proxy].Scope == "" {
			slog.Warn("Token exchange requests no scope for this proxy, so the issued token's scope is not checked", "proxy", proxy)
		}
	}
}

// exchangeOn reports whether a request's proxy forwards exchanged tokens.
func exchangeOn(r *http.Request) bool {
	return exchangeSettings.On(proxyOf(r))
}

func proxyOf(r *http.Request) string {
	if def := ctx.GetOASDefinition(r); def != nil && def.GetTykExtension() != nil {
		return def.GetTykExtension().Info.ID
	}
	return ""
}

// upstreamCredential sets the credential a permitted request carries to its
// upstream. On a proxy with exchange on, that is a token the identity
// provider issued to the upstream for the caller, who Authorize has already
// checked is a token caller; on failure it writes the refusal and returns
// false, and the request must not be forwarded. id is the request's JSON-RPC
// ID when it has already been read, or nil.
func upstreamCredential(w http.ResponseWriter, r *http.Request, data map[string]any, id json.RawMessage) bool {
	if !exchangeOn(r) {
		// A proxy that leaves Tyk's credential stripping off must have
		// exchange on, which replaces the credential. Otherwise, as with a
		// proxy meant for exchange but missing from EXCHANGE_PROXIES or on a
		// gateway without the exchange settings, it would forward the
		// caller's own credential, which MCP forbids.
		if !credentialStripped(r) {
			slog.Warn("Upstream credential unavailable", "proxy", proxyOf(r), "method", ctx.GetMCPMethod(r), "reason", "exchange_off_and_stripping_off")
			unavailable(w, id)
			return false
		}
		return true
	}
	proxy := proxyOf(r)
	reason := ""
	def := ctx.GetOASDefinition(r)
	switch {
	case exchangeProblem != "":
		reason = "exchange_unavailable"
	case stripsAuthorization(def):
		reason = "strip_authorization_data_on"
	case conflictingUpstreamAuth(def):
		reason = "conflicting_upstream_credential"
	case !tokenOnlyInAuthorization(def):
		reason = "token_not_in_authorization_header"
	case !secureUpstream(def):
		reason = "upstream_not_https"
	case reviewedUpstreamDiffers(proxy, def):
		reason = "unreviewed_upstream"
	}
	if reason != "" {
		slog.Warn("Upstream credential unavailable", "proxy", proxy, "method", ctx.GetMCPMethod(r), "reason", reason)
		unavailable(w, id)
		return false
	}
	bearer, _ := r.Context().Value(bearerKey{}).(string)
	subject := bearerToken(bearer)
	expiry, ok := identity.Expiry(data)
	if subject == "" || !ok {
		slog.Warn("Upstream credential unavailable", "proxy", proxy, "method", ctx.GetMCPMethod(r), "reason", "no_caller_token")
		unavailable(w, id)
		return false
	}
	token, err := exchanger.Exchange(r.Context(), proxy, subject, expiry)
	if err != nil {
		// The exchange logged why, without the tokens. A provider that hands
		// back the caller's own token is one of the failures it reports.
		writeReply(w, id, exchange.ReplyFor(err))
		return false
	}
	r.Header.Set("Authorization", "Bearer "+token)
	return true
}

// bearerToken returns the token of an Authorization header using the Bearer
// scheme, whose name is case-insensitive, and empty otherwise.
func bearerToken(header string) string {
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

// stripsAuthorization reports whether Tyk strips the caller's credential
// from the request. On an MCP proxy Tyk strips it again on each internal pass
// of a request, where the plug-in's hooks do not run, so it would also remove
// the exchanged token. A proxy with exchange on must leave stripping to the
// plug-in, which replaces the caller's token or refuses the request.
func stripsAuthorization(def *oas.OAS) bool {
	if def == nil || def.GetTykExtension() == nil {
		return false
	}
	auth := def.GetTykExtension().Server.Authentication
	return auth != nil && auth.StripAuthorizationData
}

// reviewedUpstreamDiffers reports whether a proxy now points at an upstream
// other than the one its approved tools were reviewed for. The issued token
// names the upstream in EXCHANGE_PROXIES, so a proxy retargeted since its
// review must not send it to the new one; tool calls there are refused for
// the same reason. A proxy with no approved tools is not bound.
func reviewedUpstreamDiffers(proxy string, def *oas.OAS) bool {
	state := current()
	if state == nil || def == nil || def.GetTykExtension() == nil {
		return false
	}
	reviewed := state.ReviewedUpstream(proxy)
	return reviewed != "" && reviewed != def.GetTykExtension().Upstream.URL
}

// secureUpstream reports whether the issued token may be sent to the proxy's
// upstream: over HTTPS, or over plain HTTP where that is explicitly allowed.
func secureUpstream(def *oas.OAS) bool {
	if def == nil || def.GetTykExtension() == nil {
		return false
	}
	upstream, err := url.Parse(def.GetTykExtension().Upstream.URL)
	return err == nil && (upstream.Scheme == "https" || (upstream.Scheme == "http" && insecureHTTP))
}

// credentialStripped reports whether Tyk strips the caller's credential on a
// request's proxy, from its OAS or classic definition.
func credentialStripped(r *http.Request) bool {
	if def := ctx.GetOASDefinition(r); def != nil {
		return stripsAuthorization(def)
	}
	if def := ctx.GetDefinition(r); def != nil {
		return def.StripAuthData
	}
	return false
}

// tokenOnlyInAuthorization reports whether Tyk reads a caller's token from
// the Authorization header alone. The plug-in exchanges the token in that
// header and replaces it, so a token Tyk read from another header, a query
// parameter or a cookie would be validated as one caller while another
// credential was exchanged, and would be forwarded with stripping off.
func tokenOnlyInAuthorization(def *oas.OAS) bool {
	if def == nil {
		return false
	}
	// Tyk's JWT check reads the classic definition's settings, which Tyk
	// derives from the OAS definition the same way. The definition is the
	// request's own copy, so extracting from it changes nothing shared.
	var api apidef.APIDefinition
	def.ExtractTo(&api)
	// Tyk falls back to the definition's general settings when it has none
	// for JWT.
	config, ok := api.AuthConfigs[apidef.JWTType]
	if !ok {
		config = api.Auth
	}
	if config.DisableHeader || config.UseParam || config.UseCookie ||
		(config.AuthHeaderName != "" && !strings.EqualFold(config.AuthHeaderName, "Authorization")) {
		return false
	}
	// Tyk leaves stripping to the plug-in here, and the plug-in replaces
	// only Authorization, so no credential, a key included, may come in a
	// query parameter or a cookie, where it would be forwarded.
	for _, other := range api.AuthConfigs {
		if other.UseParam || other.UseCookie {
			return false
		}
	}
	return !api.Auth.UseParam && !api.Auth.UseCookie
}

// conflictingUpstreamAuth reports whether Tyk itself is configured to set the
// upstream's credential, through upstream authentication or an Authorization
// header added to or removed from every request. Each could replace,
// contradict or drop the exchanged token, so such a proxy refuses its
// requests instead.
func conflictingUpstreamAuth(def *oas.OAS) bool {
	if def == nil || def.GetTykExtension() == nil {
		return false
	}
	ext := def.GetTykExtension()
	if auth := ext.Upstream.Authentication; auth != nil && auth.Enabled {
		return true
	}
	if ext.Middleware != nil && ext.Middleware.Global != nil {
		if headers := ext.Middleware.Global.TransformRequestHeaders; headers != nil && headers.Enabled {
			for _, h := range headers.Add {
				if strings.EqualFold(h.Name, "Authorization") {
					return true
				}
			}
			for _, name := range headers.Remove {
				if strings.EqualFold(name, "Authorization") {
					return true
				}
			}
		}
	}
	return false
}

// unavailable answers a request the gateway cannot forward because it has no
// credential for the upstream: 503, with a JSON-RPC error when the request
// has an ID.
func unavailable(w http.ResponseWriter, id json.RawMessage) {
	writeReply(w, id, exchange.Unavailable)
}

// writeReply answers a request that is not forwarded with the reply's status
// and challenge, and its JSON-RPC error when the request has an ID. id comes
// from Authorize's one reading of the body. Notifications, and the GET and
// DELETE requests of the older protocol, carry no ID, so they get the status
// alone.
func writeReply(w http.ResponseWriter, id json.RawMessage, reply exchange.Reply) {
	if reply.Challenge != "" {
		w.Header().Set("WWW-Authenticate", reply.Challenge)
	}
	if len(bytes.TrimSpace(id)) == 0 || string(id) == "null" {
		w.WriteHeader(reply.Status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(reply.Status)
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": reply.Code, "message": reply.Message}})
}
