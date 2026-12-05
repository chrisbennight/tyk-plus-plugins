package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// The token-exchange grant (RFC 8693) lets a client, such as the gateway,
// trade an access token this issuer signed for the gateway's audience for a
// token issued to one of the deck's targets. The issued token names the
// subject token's sub. It also names the client as the actor (act, RFC 8693
// section 4.1) when the subject token authorizes that client to act for its
// subject with may_act (RFC 8693 section 4.4); otherwise it names no actor.

// The token types the grant accepts and issues (RFC 8693 section 3).
const (
	tokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"
	tokenTypeJWT         = "urn:ietf:params:oauth:token-type:jwt"
)

// exchangeToken handles a token-exchange request from an authenticated
// client, whose parameters the token endpoint has already checked do not
// repeat. A request it cannot accept is answered with the error code RFC 8693
// section 2.2.2 requires: invalid_request for an invalid request or subject
// token, invalid_target for a target the issuer cannot issue for. A scope the
// target does not allow is answered with invalid_scope (RFC 6749 section 5.2).
func (s *server) exchangeToken(w http.ResponseWriter, r *http.Request, clientID string) {
	form := r.PostForm
	// The issuer accepts no actor tokens, so any actor token is unacceptable
	// by policy.
	if form.Has("actor_token") || form.Has("actor_token_type") {
		tokenError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if subjectType := form.Get("subject_token_type"); form.Get("subject_token") == "" ||
		(subjectType != tokenTypeAccessToken && subjectType != tokenTypeJWT) {
		tokenError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if requested := form.Get("requested_token_type"); requested != "" && requested != tokenTypeAccessToken {
		tokenError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	aud, t, ok := s.target(form)
	if !ok {
		tokenError(w, http.StatusBadRequest, "invalid_target")
		return
	}
	subject, ok := s.verifySubject(form.Get("subject_token"))
	// A subject the target does not list is unacceptable by policy, which
	// RFC 8693 section 2.2.2 also answers with invalid_request.
	if !ok || (t.Subjects != nil && !slices.Contains(t.Subjects, subject.sub)) {
		tokenError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	scope, ok := grantedScope(form.Get("scope"), t.Scopes, t.DefaultScopes)
	if !ok {
		tokenError(w, http.StatusBadRequest, "invalid_scope")
		return
	}
	if t.DelayMilliseconds > 0 {
		if s.sleep(r.Context(), time.Duration(t.DelayMilliseconds)*time.Millisecond) != nil {
			return // The caller gave up; there is no one to answer.
		}
	}
	if t.ReturnSubjectToken {
		writeTokens(w, map[string]any{"access_token": form.Get("subject_token"), "issued_token_type": tokenTypeAccessToken,
			"token_type": "Bearer", "expires_in": s.deck.LifetimeSeconds})
		return
	}
	jti, err := randomID()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// The issued token follows the JWT access token profile (RFC 9068
	// section 2.2). Its aud is the value the request named the target by
	// (RFC 9068 section 3), and client_id names the client that requested it
	// (RFC 8693 section 4.3).
	now := s.now()
	claims := map[string]any{"iss": s.deck.Issuer, "sub": subject.sub, "aud": aud, "client_id": clientID,
		"iat": now.Unix(), "exp": now.Unix() + s.deck.LifetimeSeconds, "jti": jti}
	if scope != "" {
		claims["scope"] = scope
	}
	// The actor is the client this request authenticated, never a value the
	// request names, and only when the subject token's may_act names that
	// client. The issuer registered every client, so it is act's iss.
	if subject.mayAct(clientID, s.deck.Issuer) {
		claims["act"] = map[string]string{"iss": s.deck.Issuer, "sub": clientID}
	}
	body, err := json.Marshal(claims)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	token, err := sign(s.published, s.keyID, typAccessJWT, body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	response := map[string]any{"access_token": token, "issued_token_type": tokenTypeAccessToken,
		"token_type": "Bearer", "expires_in": s.deck.LifetimeSeconds}
	if scope != "" {
		response["scope"] = scope
	}
	writeTokens(w, response)
}

// target returns the one target a request names, by resource URI or by
// audience name, and the value the issued token's aud carries: the name the
// request used, as providers that take a client ID as the audience put that
// client ID in aud. A
// request that names no target, more than one, or one the deck does not list
// names none the issuer can issue for. resource and audience together name
// two targets (RFC 8693 section 2.1.1).
func (s *server) target(form url.Values) (string, target, bool) {
	resources, audiences := form["resource"], form["audience"]
	if len(resources)+len(audiences) != 1 {
		return "", target{}, false
	}
	if len(resources) == 1 {
		t, ok := s.deck.Targets[resources[0]]
		return resources[0], t, ok && validResource(resources[0])
	}
	for _, t := range s.deck.Targets {
		if t.Audience != "" && t.Audience == audiences[0] {
			return t.Audience, t, true
		}
	}
	return "", target{}, false
}

// subjectToken is what the issuer uses from a valid subject token.
type subjectToken struct {
	sub string
	// mayActIss and mayActSub are the may_act claim's members, when the
	// token carries a may_act object whose members are strings.
	mayActIss, mayActSub string
	hasMayAct            bool
}

// mayAct reports whether the subject token authorizes client, registered by
// issuer, to act for its subject. A may_act without iss names a party known to
// the subject token's issuer, which is this issuer.
func (t subjectToken) mayAct(client, issuer string) bool {
	return t.hasMayAct && t.mayActSub == client && (t.mayActIss == "" || t.mayActIss == issuer)
}

// verifySubject returns a subject token this issuer signed with its published
// key for the deck's audience, which is the gateway's. Any other token,
// including a valid one for another audience, is unacceptable. So is a token
// that already names an actor: the issuer does not carry a chain of actors
// forward, and must not drop one it was given.
func (s *server) verifySubject(raw string) (subjectToken, bool) {
	token, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(token.Headers) != 1 || token.Headers[0].KeyID != s.keyID {
		return subjectToken{}, false
	}
	var claims jwt.Claims
	// Read by exact name, as every other claim is.
	var others map[string]json.RawMessage
	if err := token.Claims(&s.published.PublicKey, &claims, &others); err != nil {
		return subjectToken{}, false
	}
	_, hasAct := others["act"]
	now := s.now()
	// The current time must be before exp (RFC 7519 section 4.1.4).
	if claims.Subject == "" || claims.Expiry == nil || !now.Before(claims.Expiry.Time()) || hasAct {
		return subjectToken{}, false
	}
	expected := jwt.Expected{Issuer: s.deck.Issuer, AnyAudience: jwt.Audience{s.deck.Audience}, Time: now}
	if claims.ValidateWithLeeway(expected, 0) != nil {
		return subjectToken{}, false
	}
	subject := subjectToken{sub: claims.Subject}
	// A may_act that is not an object whose sub, and iss if present, are
	// non-empty strings authorizes no one.
	var mayAct map[string]any
	if json.Unmarshal(others["may_act"], &mayAct) == nil && mayAct != nil {
		sub, subOK := mayAct["sub"].(string)
		iss, issOK := mayAct["iss"].(string)
		if _, present := mayAct["iss"]; subOK && sub != "" && (!present || (issOK && iss != "")) {
			subject.hasMayAct, subject.mayActSub, subject.mayActIss = true, sub, iss
		}
	}
	return subject, true
}

// grantedScope returns the scope to grant: exactly the requested scope values,
// if the target allows all of them, followed by the target's default scope
// values not already requested. A request without a scope is granted only
// the defaults.
func grantedScope(requested string, allowed, defaults []string) (string, bool) {
	var granted []string
	if requested != "" {
		for _, value := range strings.Split(requested, " ") {
			if !slices.Contains(allowed, value) && !slices.Contains(defaults, value) {
				return "", false
			}
		}
		granted = strings.Split(requested, " ")
	}
	for _, value := range defaults {
		if !slices.Contains(granted, value) {
			granted = append(granted, value)
		}
	}
	return strings.Join(granted, " "), true
}

// randomID returns a random value for a token's jti.
func randomID() (string, error) {
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	return b64(random), nil
}

// sleepContext waits for d, or until ctx is done.
func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
