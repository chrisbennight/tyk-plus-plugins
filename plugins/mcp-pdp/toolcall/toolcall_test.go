package toolcall

import (
	"errors"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	c, err := Parse([]byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"refund","arguments":{"environment":"test"},"_meta":{"k":1}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if string(c.ID) != "7" || c.Method != "tools/call" || c.Name != "refund" || string(c.Arguments) != `{"environment":"test"}` || string(c.Meta) != `{"k":1}` {
		t.Fatalf("parsed %+v", c)
	}
	// Members the gateway does not read are accepted, and the encoding keeps
	// them.
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"name":1,"label":2},"task":{}},"extra":1}`
	if _, err := Parse([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if encoded, err := Encode([]byte(body)); err != nil || string(encoded) != body {
		t.Fatalf("encoded %s, %v", encoded, err)
	}
}

// The upstream receives the call written from the gateway's reading: every
// member kept in order, whitespace dropped, each string and name in its
// shortest escaping, and number text exactly as sent. The expected bytes are
// written out here, not produced by the formatter Encode uses, so escaped
// member names such as "name" must arrive as plain names.
func TestEncode(t *testing.T) {
	body := `{ "jsonrpc" : "2.0" , "id" : "1" , "method" : "tools/call" ,
	  "params" : { "\u006eame" : "t" , "arguments" : { "\u0063ount" : 3 , "a" : 1e2 , "b" : -0 , "c" : 1.0 , "d" : 9007199254740993 ,
	  "e" : 1E+02 , "f" : 0.10 , "g" : 123456789012345678901234567890 , "s" : "x\/y é <&>" ,
	  "nested" : { "list" : [ 1 , 2.50 , true , null , { "k" : "v" } ] } } ,
	  "_meta" : { "traceparent" : "00-x" } , "task" : { } } , "extra" : [ ] }`
	encoded, err := Encode([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"jsonrpc":"2.0","id":"1","method":"tools/call","params":{"name":"t","arguments":{"count":3,"a":1e2,"b":-0,"c":1.0,"d":9007199254740993,` +
		`"e":1E+02,"f":0.10,"g":123456789012345678901234567890,"s":"x/y é <&>","nested":{"list":[1,2.50,true,null,{"k":"v"}]}},` +
		`"_meta":{"traceparent":"00-x"},"task":{}},"extra":[]}`
	if string(encoded) != want {
		t.Fatalf("encoded\n got %s\nwant %s", encoded, want)
	}
	// Writing the encoding again changes nothing.
	again, err := Encode(encoded)
	if err != nil || string(again) != want {
		t.Fatalf("encoding again: %s, %v", again, err)
	}
}

// Names that differ only by letter case, or that hold a control character,
// survive a re-encoding as separate members, so Encode refuses them at every
// level: the envelope, params, _meta, and any object inside the arguments,
// declared or not. Parse reads them, so a call the plug-in answers itself,
// whose arguments reach no upstream, is not refused for them.
func TestEncodeRefusesAmbiguousNamesAtEveryLevel(t *testing.T) {
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"Name":1,"name":2}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"target":{"region":"eu","Region":"us"}}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"list":[{"k":1,"K":2}]}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"claſſ":1,"class":2}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"K":1,"k":2}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","_meta":{"a":1,"A":2}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","task":{"ttl":1,"TTL":2}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t"},"extra":{"x":1,"X":2}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"x\u0000":1}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"deep":{"y\u007f":1}}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","_meta":{"k\u0000":1}}}`,
	} {
		if encoded, err := Encode([]byte(body)); !errors.Is(err, ErrAmbiguous) || encoded != nil {
			t.Errorf("%s: got %s, %v", body, encoded, err)
		}
		if c, err := Parse([]byte(body)); err != nil || string(c.ID) != "1" {
			t.Errorf("%s: parsed %+v, %v", body, c, err)
		}
	}
	// Names that differ in more than case, the same name in different
	// objects, and control characters in values are accepted.
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"env":1,"environment":2,"a":{"env":1},"b":{"env":2}}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"note":"a\u0000b","list":[{"k":1},{"k":2}]}}}`,
	} {
		if _, err := Encode([]byte(body)); err != nil {
			t.Errorf("%s: got %v", body, err)
		}
	}
}

// A repeated name or invalid text at any level is not valid JSON, which is
// another refusal than an ambiguous name.
func TestEncodeRefusesNestedInvalidJSON(t *testing.T) {
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"deep":{"k":1,"k":2}}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"s":"\ud800"}}}`,
	} {
		if encoded, err := Encode([]byte(body)); err == nil || errors.Is(err, ErrAmbiguous) || encoded != nil {
			t.Errorf("%s: got %s, %v", body, encoded, err)
		}
	}
}

func TestParseRefusesCaseVariants(t *testing.T) {
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{}},"Params":{"name":"t","arguments":{"x":1}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{}},"paramſ":{"name":"t"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{},"Arguments":{"x":1}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","NAME":"u"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","_META":{}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","Method":"tools/list","params":{"name":"t"}}`,
		`{"jsonrpc":"2.0","id":1,"ID":2,"method":"tools/call","params":{"name":"t"}}`,
		`{"jsonrpc":"2.0","JSONRPC":"1.0","id":1,"method":"tools/call","params":{"name":"t"}}`,
	} {
		c, err := Parse([]byte(body))
		if !errors.Is(err, ErrAmbiguous) {
			t.Errorf("%s: got %v", body, err)
		}
		if string(c.ID) != "1" {
			t.Errorf("%s: the refusal needs the request ID, got %q", body, c.ID)
		}
	}
}

// Some parsers drop a trailing NUL from a member name, so "name\u0000" can
// replace "name" there. Every envelope and params member name is checked,
// not only the names the gateway reads.
func TestParseRefusesControlCharactersInNames(t *testing.T) {
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"safe","name\u0000":"evil","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","method\u0000":"x","params":{"name":"safe","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"safe","arguments":{},"arguments\u001f":{"a":1}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"safe","task\u007f":{}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"safe"},"\u0000":1}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"safe","na\u0009me":1}}`,
	} {
		c, err := Parse([]byte(body))
		if !errors.Is(err, ErrAmbiguous) {
			t.Errorf("%s: got %v", body, err)
		}
		if string(c.ID) != "1" {
			t.Errorf("%s: the refusal needs the request ID, got %q", body, c.ID)
		}
	}
	// Control characters in values are not names.
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"safe","arguments":{"note":"a\u0000b"}}}`,
	} {
		if _, err := Parse([]byte(body)); err != nil {
			t.Errorf("%s: got %v", body, err)
		}
	}
}

// Every request is checked, whatever method Tyk read: an upstream reading
// "method\u0000" as the method could otherwise run an undecided tool call.
// The same reading gives the ID a refusal echoes.
func TestReadEnvelope(t *testing.T) {
	e, err := ReadEnvelope([]byte(`{"jsonrpc":"2.0","id":"a","method":"tools/list","params":{"cursor":"c"}}`))
	if err != nil || string(e.ID) != `"a"` || string(e.Params) != `{"cursor":"c"}` {
		t.Fatalf("read %+v, %v", e, err)
	}
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"a\u0000b"}}`,
	} {
		if _, err := ReadEnvelope([]byte(body)); err != nil {
			t.Errorf("%s: got %v", body, err)
		}
	}
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","method\u0000":"tools/call","params":{"name":"t","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params\u001f":{}}`,
	} {
		e, err := ReadEnvelope([]byte(body))
		if !errors.Is(err, ErrAmbiguous) {
			t.Errorf("%s: got %v", body, err)
		}
		if string(e.ID) != "1" {
			t.Errorf("%s: the refusal needs the request ID, got %q", body, e.ID)
		}
	}
	// A repeated name could hide a second reading, so it is refused too. A
	// reading that stopped part way cannot show the body holds one ID, so
	// none is returned, whatever was read before the error.
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","x":1,"x":2}`,
		`{"x":1,"x":2,"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/list"}`,
		"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"m\xff\":1}",
		`null`,
		`[]`,
		`not json`,
	} {
		e, err := ReadEnvelope([]byte(body))
		if err == nil || errors.Is(err, ErrAmbiguous) {
			t.Errorf("%s: got %v", body, err)
		}
		if e.ID != nil {
			t.Errorf("%s: a rejected body gave the ID %q", body, e.ID)
		}
	}
}

func TestParseRejectsMalformed(t *testing.T) {
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"a":1,"a":2}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t"},"params":{"name":"u"}}`,
		"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"t\",\"arguments\":{\"a\":\"\xff\"}}}",
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":[]}`,
		`not json`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t"},"x":1,"x":2}`,
		`{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/call","params":{"name":"t"}}`,
	} {
		c, err := Parse([]byte(body))
		if err == nil || errors.Is(err, ErrAmbiguous) {
			t.Errorf("%s: got %v", body, err)
		}
		// The ID read before the error is not trusted: the refusal carries
		// a null ID.
		if c.ID != nil {
			t.Errorf("%s: a rejected body gave the ID %q", body, c.ID)
		}
	}
}

func TestFoldNameMatchesEqualFold(t *testing.T) {
	names := []string{"k", "K", "K", "s", "S", "ſ", "environment", "ENVIRONMENT", "Environment", "env", "ǅ", "ǆ", "Ǆ", "σ", "ς", "Σ", "ß", "ẞ", "i", "İ", "ı"}
	for _, a := range names {
		for _, b := range names {
			if (FoldName(a) == FoldName(b)) != strings.EqualFold(a, b) {
				t.Errorf("%q and %q: folded %q and %q, EqualFold %v", a, b, FoldName(a), FoldName(b), strings.EqualFold(a, b))
			}
		}
	}
}

// Filled-in arguments replace a call's own, or are added when it sends none,
// and every other member is kept.
func TestWithArguments(t *testing.T) {
	for _, c := range []struct{ body, want string }{
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"a":1},"_meta":{"k":2}}}`,
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"a":1,"b":2},"_meta":{"k":2}}}`},
		{`{"params":{"name":"t"},"jsonrpc":"2.0","id":1,"method":"tools/call"}`,
			`{"params":{"name":"t","arguments":{"a":1,"b":2}},"jsonrpc":"2.0","id":1,"method":"tools/call"}`},
	} {
		got, err := WithArguments([]byte(c.body), []byte(`{"a":1,"b":2}`))
		if err != nil || string(got) != c.want {
			t.Errorf("%s: got %s, %v", c.body, got, err)
		}
	}
	if _, err := WithArguments([]byte(`{"method":"tools/call"}`), []byte(`{}`)); err == nil {
		t.Error("a call without params was accepted")
	}
}
