package toolcall

import (
	"errors"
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
	// Members the gateway does not read, and arguments with any names, are
	// left to the arguments check.
	if _, err := Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"Name":1,"name":2},"task":{}},"extra":1}`)); err != nil {
		t.Fatal(err)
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
	// Control characters in values, and names the arguments check owns, are
	// not envelope names.
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"safe","arguments":{"note":"a\u0000b"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"safe","arguments":{"x\u0000":1}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"safe","_meta":{"k\u0000":1}}}`,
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
