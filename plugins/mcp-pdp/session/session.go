// Package session ties the MCP session IDs that upstreams issue on the older
// protocol versions to the caller and proxy that opened each session.
//
// The specification says servers SHOULD bind session IDs to user-specific
// information, so that a caller holding another caller's session ID cannot
// use that session. Without token exchange an upstream never learns who the
// caller is, so the gateway does it: it hands the client the upstream's
// session ID followed by an HMAC-SHA256 tag over the caller, the proxy and
// that ID, and accepts a session ID only when the tag matches the caller and
// proxy presenting it. Nothing is stored, so every gateway with the same key
// gives the same answer at once.
package session

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// Owner is who opened a session: the caller's issuer and subject, and the
// OAuth client named by a token's client_id claim when it carries one.
type Owner struct {
	Issuer, Subject, ClientID string
}

// Keys holds the key that tags new session IDs and, while keys are being
// changed, the previous key, whose tags are still accepted.
type Keys struct {
	current, previous []byte
}

// MinKeyBytes is the shortest key accepted, the length of the HMAC-SHA256
// output.
const MinKeyBytes = 32

// Settings names the environment variables that hold the keys, as hex.
const (
	KeySetting         = "SESSION_BINDING_KEY"
	PreviousKeySetting = "SESSION_BINDING_PREVIOUS_KEY"
)

// Load reads the keys from the environment. It returns nil keys when no key
// is set, and an error when a key is set but unusable; either way session IDs
// cannot be tied to callers, and the caller must refuse sessions.
func Load(getenv func(string) string) (*Keys, error) {
	current, err := decodeKey(KeySetting, getenv(KeySetting))
	if err != nil || current == nil {
		if current == nil && err == nil && getenv(PreviousKeySetting) != "" {
			err = fmt.Errorf("%s is set without %s", PreviousKeySetting, KeySetting)
		}
		return nil, err
	}
	previous, err := decodeKey(PreviousKeySetting, getenv(PreviousKeySetting))
	if err != nil {
		return nil, err
	}
	return &Keys{current: current, previous: previous}, nil
}

func decodeKey(name, value string) ([]byte, error) {
	if value == "" {
		return nil, nil
	}
	key, err := hex.DecodeString(strings.TrimSpace(value))
	if err != nil || len(key) < MinKeyBytes {
		return nil, fmt.Errorf("%s must be at least %d random bytes written as hex, such as the output of openssl rand -hex %d", name, MinKeyBytes, MinKeyBytes)
	}
	return key, nil
}

// tagLength is the length of a tag as unpadded base64url text, and
// separator comes before it.
const (
	tagLength = 43
	separator = '.'
)

// maxSessionID bounds the session IDs accepted, from upstreams and clients.
const maxSessionID = 1024

// Bind returns the session ID to give the client for a session the upstream
// opened with upstreamID for owner on proxy. It reports false when the
// upstream's ID is not one the specification allows: visible ASCII only.
func (k *Keys) Bind(owner Owner, proxy, upstreamID string) (string, bool) {
	if !visibleASCII(upstreamID) || len(upstreamID)+1+tagLength > maxSessionID {
		return "", false
	}
	return upstreamID + string(separator) + tag(k.current, owner, proxy, upstreamID), true
}

// Open returns the upstream's session ID from a session ID a client sent,
// when it was bound to owner on proxy with the current or the previous key.
func (k *Keys) Open(owner Owner, proxy, presented string) (string, bool) {
	if len(presented) > maxSessionID || len(presented) < 2+tagLength || !visibleASCII(presented) ||
		presented[len(presented)-tagLength-1] != separator {
		return "", false
	}
	upstreamID, got := presented[:len(presented)-tagLength-1], presented[len(presented)-tagLength:]
	for _, key := range [][]byte{k.current, k.previous} {
		if key != nil && hmac.Equal([]byte(got), []byte(tag(key, owner, proxy, upstreamID))) {
			return upstreamID, true
		}
	}
	return "", false
}

// tag is the HMAC-SHA256 of the owner, proxy and upstream session ID, encoded
// as a JSON array so no two different inputs share an encoding.
func tag(key []byte, owner Owner, proxy, upstreamID string) string {
	input, _ := json.Marshal([]string{"tyk-plus-session-v1", owner.Issuer, owner.Subject, owner.ClientID, proxy, upstreamID})
	mac := hmac.New(sha256.New, key)
	mac.Write(input)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// visibleASCII reports whether a session ID uses only the characters the
// specification allows, 0x21 to 0x7E.
func visibleASCII(id string) bool {
	if id == "" {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x21 || id[i] > 0x7E {
			return false
		}
	}
	return true
}
