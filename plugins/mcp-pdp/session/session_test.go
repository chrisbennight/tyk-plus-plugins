package session

import (
	"strings"
	"testing"
)

const (
	keyA = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	keyB = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
)

func load(t *testing.T, settings map[string]string) *Keys {
	t.Helper()
	keys, err := Load(func(name string) string { return settings[name] })
	if err != nil || keys == nil {
		t.Fatalf("keys %v, err %v", keys, err)
	}
	return keys
}

func TestLoad(t *testing.T) {
	for _, c := range []struct {
		name     string
		settings map[string]string
		problem  string
	}{
		{name: "unset", settings: map[string]string{}},
		{name: "not hex", settings: map[string]string{KeySetting: "not-hex"}, problem: KeySetting},
		{name: "too short", settings: map[string]string{KeySetting: keyA[:62]}, problem: KeySetting},
		{name: "bad previous", settings: map[string]string{KeySetting: keyA, PreviousKeySetting: "zz"}, problem: PreviousKeySetting},
		{name: "previous alone", settings: map[string]string{PreviousKeySetting: keyB}, problem: KeySetting},
	} {
		t.Run(c.name, func(t *testing.T) {
			keys, err := Load(func(name string) string { return c.settings[name] })
			if keys != nil {
				t.Fatalf("keys loaded: %v", keys)
			}
			if c.problem == "" && err != nil || c.problem != "" && (err == nil || !strings.Contains(err.Error(), c.problem)) {
				t.Fatalf("err %v, want one naming %q", err, c.problem)
			}
			// The problem never repeats a key.
			if err != nil && (strings.Contains(err.Error(), keyA[:16]) || strings.Contains(err.Error(), keyB[:16])) {
				t.Fatalf("the error shows the key: %v", err)
			}
		})
	}
	load(t, map[string]string{KeySetting: keyA, PreviousKeySetting: keyB})
}

func TestSessionOpensOnlyForItsOwnerAndProxy(t *testing.T) {
	keys := load(t, map[string]string{KeySetting: keyA})
	alice := Owner{Issuer: "https://issuer.test", Subject: "alice", ClientID: "app-one"}
	bound, ok := keys.Bind(alice, "governed", "upstream-session.1")
	if !ok || !strings.HasPrefix(bound, "upstream-session.1.") || len(bound) != len("upstream-session.1.")+tagLength {
		t.Fatalf("bound %q, %v", bound, ok)
	}
	if id, ok := keys.Open(alice, "governed", bound); !ok || id != "upstream-session.1" {
		t.Fatalf("its owner got %q, %v", id, ok)
	}
	for name, attempt := range map[string]struct {
		owner     Owner
		proxy, id string
	}{
		"another subject":         {Owner{Issuer: alice.Issuer, Subject: "bob", ClientID: alice.ClientID}, "governed", bound},
		"another issuer":          {Owner{Issuer: "https://other.test", Subject: "alice", ClientID: alice.ClientID}, "governed", bound},
		"another client":          {Owner{Issuer: alice.Issuer, Subject: "alice", ClientID: "app-two"}, "governed", bound},
		"no client":               {Owner{Issuer: alice.Issuer, Subject: "alice"}, "governed", bound},
		"another proxy":           {alice, "governed2", bound},
		"the upstream's own ID":   {alice, "governed", "upstream-session.1"},
		"another upstream ID":     {alice, "governed", "upstream-session.2" + bound[len("upstream-session.1"):]},
		"a changed tag":           {alice, "governed", bound[:len(bound)-1] + "A"},
		"no separator":            {alice, "governed", strings.Replace(bound, "1."+bound[len(bound)-tagLength:], "1x"+bound[len(bound)-tagLength:], 1)},
		"empty":                   {alice, "governed", ""},
		"not visible ASCII":       {alice, "governed", "upstream session" + bound[len("upstream-session.1"):]},
		"tag alone":               {alice, "governed", bound[len(bound)-tagLength-1:]},
		"fields shifted":          {Owner{Issuer: alice.Issuer + "alice", Subject: "", ClientID: alice.ClientID}, "governed", bound},
		"too long to be one sent": {alice, "governed", strings.Repeat("x", maxSessionID) + bound},
	} {
		if id, ok := keys.Open(attempt.owner, attempt.proxy, attempt.id); ok {
			t.Errorf("%s: opened %q", name, id)
		}
	}
}

func TestUpstreamSessionIDsMustBeVisibleASCII(t *testing.T) {
	keys := load(t, map[string]string{KeySetting: keyA})
	for _, id := range []string{"", "has space", "tab\t", "café", "\x7f", strings.Repeat("x", maxSessionID)} {
		if bound, ok := keys.Bind(Owner{Issuer: "i", Subject: "s"}, "p", id); ok {
			t.Errorf("bound %q as %q", id, bound)
		}
	}
	// Every visible ASCII character is allowed, including the separator.
	all := ""
	for c := byte(0x21); c <= 0x7E; c++ {
		all += string(c)
	}
	bound, ok := keys.Bind(Owner{Issuer: "i", Subject: "s"}, "p", all)
	if id, opened := keys.Open(Owner{Issuer: "i", Subject: "s"}, "p", bound); !ok || !opened || id != all {
		t.Fatalf("bound %v, opened %q %v", ok, id, opened)
	}
}

func TestKeyChange(t *testing.T) {
	owner := Owner{Issuer: "i", Subject: "s"}
	old := load(t, map[string]string{KeySetting: keyA})
	boundBefore, _ := old.Bind(owner, "p", "u")
	// During the change, tags made with either key are accepted, and new
	// tags use the new key.
	changing := load(t, map[string]string{KeySetting: keyB, PreviousKeySetting: keyA})
	if id, ok := changing.Open(owner, "p", boundBefore); !ok || id != "u" {
		t.Fatalf("a tag made with the previous key was refused: %q %v", id, ok)
	}
	boundDuring, _ := changing.Bind(owner, "p", "u")
	if boundDuring == boundBefore {
		t.Fatal("new tags still use the previous key")
	}
	// Once the previous key is removed, its tags are refused.
	after := load(t, map[string]string{KeySetting: keyB})
	if _, ok := after.Open(owner, "p", boundBefore); ok {
		t.Fatal("a tag made with a removed key was accepted")
	}
	if id, ok := after.Open(owner, "p", boundDuring); !ok || id != "u" {
		t.Fatalf("a tag made with the current key was refused: %q %v", id, ok)
	}
}
