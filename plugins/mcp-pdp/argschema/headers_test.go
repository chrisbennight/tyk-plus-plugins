package argschema

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
)

const headerSchema = `{"type": "object", "properties": {
  "region": {"type": "string", "x-mcp-header": "Region"},
  "n": {"type": "integer", "x-mcp-header": "N"},
  "b": {"type": "boolean", "x-mcp-header": "B"},
  "o": {"type": "object", "properties": {"z": {"type": "string", "x-mcp-header": "Zone"}}},
  "r": {"$ref": "#/$defs/R"}},
  "$defs": {"R": {"type": "object", "properties": {"x": {"type": "string", "x-mcp-header": "X"}}}}}`

// Only annotations reached through "properties" keys alone declare headers,
// as MCP requires.
func TestHeaderNames(t *testing.T) {
	shape, _ := Compile([]byte(headerSchema), false)
	if got := shape.HeaderNames(); !slices.Equal(got, []string{"Mcp-Param-B", "Mcp-Param-N", "Mcp-Param-Region", "Mcp-Param-Zone"}) {
		t.Errorf("got %v", got)
	}
}

// A call's Mcp-Param headers must be those a client writes for its body, as
// MCP 2026-07-28 requires a server to check, read strictly.
func TestCheckHeaders(t *testing.T) {
	shape, _ := Compile([]byte(headerSchema), false)
	const all = `{"region": "us", "n": 42, "b": true, "o": {"z": "a"}}`
	full := map[string][]string{"Region": {"us"}, "N": {"42"}, "B": {"true"}, "Zone": {"a"}}
	with := func(name string, values ...string) map[string][]string {
		h := map[string][]string{}
		for k, v := range full {
			h[k] = v
		}
		if values == nil {
			delete(h, name)
		} else {
			h[name] = values
		}
		return h
	}
	for _, c := range []struct {
		name    string
		args    string
		headers map[string][]string
		want    bool
	}{
		{"every header matches", all, full, true},
		{"Base64 for a plain value", all, with("Region", "=?base64?dXM=?="), true},
		{"non-ASCII in Base64", `{"region": "世界"}`, map[string][]string{"Region": {"=?base64?5LiW55WM?="}}, true},
		{"non-ASCII written plain", `{"region": "世界"}`, map[string][]string{"Region": {"世界"}}, false},
		{"another value", all, with("Region", "eu"), false},
		{"header missing for a value", all, with("Region"), false},
		{"header for a missing value", `{"n": 42, "b": true, "o": {"z": "a"}}`, full, false},
		{"header for a null value", `{"region": null, "n": 42, "b": true, "o": {"z": "a"}}`, full, false},
		{"header sent twice", all, with("Region", "us", "us"), false},
		{"integer written with a fraction in the body", `{"n": 42.0}`, map[string][]string{"N": {"42"}}, true},
		{"integer with a sign", all, with("N", "+42"), false},
		{"fraction that rounds to an integer", `{"n": 42.0000000000000001}`, map[string][]string{"N": {"42"}}, false},
		{"integer with an exponent", all, with("N", "4.2e1"), false},
		{"boolean in another case", all, with("B", "True"), false},
		{"Base64 without padding", all, with("Region", "=?base64?dXM?="), false},
		{"marker in another case", all, with("Region", "=?BASE64?dXM=?="), false},
		{"control character", all, with("Region", "u\x01s"), false},
		{"oversized header", all, with("Region", strings.Repeat("u", maxHeaderBytes+1)), false},
		{"undeclared header", all, with("Other", "x"), true},
		{"annotation behind a reference", `{"r": {"x": "a"}}`, map[string][]string{"X": {"a"}}, true},
		{"value no header can carry", `{"n": 1.5}`, map[string][]string{"N": {"1.5"}}, false},
		{"arguments not an object", `null`, map[string][]string{"Region": {"us"}}, false},
		{"no arguments, no headers", ``, map[string][]string{}, true},
	} {
		h := http.Header{}
		for k, values := range c.headers {
			for _, v := range values {
				h.Add("Mcp-Param-"+k, v)
			}
		}
		if got := shape.CheckHeaders(json.RawMessage(c.args), h.Values); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// The headers forwarded are written from the call, in its order.
func TestParamHeaders(t *testing.T) {
	shape, _ := Compile([]byte(headerSchema), false)
	headers, ok := shape.ParamHeaders(json.RawMessage(`{"o": {"z": " a"}, "region": "us", "n": null, "r": {"x": "y"}}`))
	if !ok || len(headers) != 2 || headers[0] != (Header{Name: "Mcp-Param-Zone", Value: "=?base64?IGE=?=", param: paramValue{'"', " a"}}) ||
		headers[1].Name != "Mcp-Param-Region" || headers[1].Value != "us" {
		t.Errorf("got %+v, %v", headers, ok)
	}
	// A schema without annotations declares no headers.
	plain, _ := Compile([]byte(`{"type": "object", "properties": {"a": {}}}`), false)
	if headers, ok := plain.ParamHeaders(json.RawMessage(`{"a": 1}`)); !ok || headers != nil {
		t.Errorf("got %v, %v", headers, ok)
	}
}

// Annotations count wherever "properties" keys alone reach them, even in
// objects whose undeclared members the gateway does not refuse, so a
// matching header is checked and kept there too.
func TestAnnotationsInOpenObjects(t *testing.T) {
	shape, _ := Compile([]byte(`{"type": "object", "patternProperties": {"^x": {}}, "allOf": [{}], "properties": {
	  "region": {"type": "string", "x-mcp-header": "Region"},
	  "o": {"type": "object", "anyOf": [{}], "properties": {"z": {"type": "string", "x-mcp-header": "Zone"}}}}}`), false)
	if got := shape.HeaderNames(); !slices.Equal(got, []string{"Mcp-Param-Region", "Mcp-Param-Zone"}) {
		t.Errorf("names %v", got)
	}
	args := json.RawMessage(`{"region": "us", "o": {"z": "a"}}`)
	h := http.Header{"Mcp-Param-Region": {"us"}, "Mcp-Param-Zone": {"a"}}
	if headers, ok := shape.ParamHeaders(args); !shape.CheckHeaders(args, h.Values) || !ok || len(headers) != 2 {
		t.Errorf("headers %v %v", headers, ok)
	}
	if shape.CheckHeaders(args, http.Header{"Mcp-Param-Region": {"us"}}.Values) {
		t.Error("a missing header passed")
	}
}

// Two annotated arguments sharing a header name cannot both be carried, so
// a call holding both, including through a filled-in default, has no
// headers to forward.
func TestSharedHeaderName(t *testing.T) {
	shape, _ := Compile([]byte(`{"type": "object", "properties": {
	  "a": {"type": "string", "x-mcp-header": "Region"}, "b": {"type": "string", "x-mcp-header": "region", "default": "eu"}}}`), false)
	filled, _, _ := shape.Fill(json.RawMessage(`{"a": "us"}`))
	if _, ok := shape.ParamHeaders(filled); ok {
		t.Error("two values for one header were accepted")
	}
	if headers, ok := shape.ParamHeaders(json.RawMessage(`{"a": "us", "b": null}`)); !ok || len(headers) != 1 {
		t.Errorf("one value: %v %v", headers, ok)
	}
}

// Whether a number is an integer is read from its text exactly.
func TestExactInteger(t *testing.T) {
	for _, c := range []struct {
		text string
		want int64
		ok   bool
	}{
		{"42", 42, true}, {"-7", -7, true}, {"0", 0, true}, {"-0", 0, true},
		{"42.0", 42, true}, {"2e3", 2000, true}, {"2E+3", 2000, true}, {"4200e-2", 42, true}, {"1.50e1", 15, true},
		{"42.0000000000000001", 0, false}, {"1.5", 0, false}, {"1e-400", 0, false},
		{"9007199254740991", 9007199254740991, true}, {"9007199254740992", 0, false}, {"-9007199254740991", -9007199254740991, true},
		{"1e16", 0, false}, {"1e99999", 0, false},
	} {
		n, ok := exactInteger(c.text)
		if ok != c.ok || (ok && n != c.want) {
			t.Errorf("%s: got %d %v, want %d %v", c.text, n, ok, c.want, c.ok)
		}
	}
}

// withHeaderLimits sets the limits on forwarded headers for one test.
func withHeaderLimits(t *testing.T, l HeaderLimits) {
	t.Helper()
	before := CurrentHeaderLimits()
	SetHeaderLimits(l)
	t.Cleanup(func() { SetHeaderLimits(before) })
}

// A forwarded header's line, name and value together, must fit the line
// limit, and a call's lines together the total, so an upstream behind a
// common HTTP server does not refuse them. The message names the header,
// its length and the limit, for the caller to send a shorter value.
func TestHeaderLimits(t *testing.T) {
	limits := DefaultHeaderLimits
	header := func(name string, valueBytes int) Header {
		return Header{Name: "Mcp-Param-" + name, Value: strings.Repeat("u", valueBytes)}
	}
	// "Mcp-Param-Region: " is 18 bytes of the line.
	fits := header("Region", limits.Line-18)
	if got := limits.Exceeded([]Header{fits}); got != "" {
		t.Errorf("a line of exactly the limit: %s", got)
	}
	over := header("Region", limits.Line-17)
	if got := limits.Exceeded([]Header{fits, over}); !strings.Contains(got, "Mcp-Param-Region header") ||
		!strings.Contains(got, "8001 bytes") || !strings.Contains(got, "at most 8000 bytes per Mcp-Param header") {
		t.Errorf("a line one byte over: %q", got)
	}
	// Two lines each within the line limit can pass the total together.
	half := header("A", limits.Total/2)
	if got := limits.Exceeded([]Header{half, header("B", limits.Total/2)}); !strings.Contains(got, "at most 12288 bytes of them per call") {
		t.Errorf("two lines over the total: %q", got)
	}
	if got := limits.Exceeded([]Header{header("A", 100), header("B", 100)}); got != "" {
		t.Errorf("small lines: %s", got)
	}
	if got := limits.Exceeded(nil); got != "" {
		t.Errorf("no headers: %s", got)
	}
}

// The limits can be set, and a limit that is not positive keeps its
// default.
func TestSetHeaderLimits(t *testing.T) {
	withHeaderLimits(t, HeaderLimits{Line: 100, Total: 0})
	if got := CurrentHeaderLimits(); got != (HeaderLimits{Line: 100, Total: DefaultHeaderLimits.Total}) {
		t.Errorf("got %+v", got)
	}
	SetHeaderLimits(HeaderLimits{Line: -1, Total: 300})
	if got := CurrentHeaderLimits(); got != (HeaderLimits{Line: DefaultHeaderLimits.Line, Total: 300}) {
		t.Errorf("got %+v", got)
	}
}

// The limits count the value as it is sent: a value that must be
// Base64-encoded is about a third longer than its text.
func TestHeaderLimitsCountEncodedValues(t *testing.T) {
	shape, _ := Compile([]byte(headerSchema), false)
	text := strings.Repeat("é", 2500) // 5,000 bytes of UTF-8, about 6,700 encoded
	args, _ := json.Marshal(map[string]any{"region": text})
	headers, ok := shape.ParamHeaders(args)
	if !ok || len(headers) != 1 || !strings.HasPrefix(headers[0].Value, "=?base64?") {
		t.Fatalf("headers %+v, %v", headers, ok)
	}
	if got := (HeaderLimits{Line: 6000, Total: 1 << 20}).Exceeded(headers); got == "" {
		t.Errorf("an encoded value longer than the line limit fit")
	}
}
