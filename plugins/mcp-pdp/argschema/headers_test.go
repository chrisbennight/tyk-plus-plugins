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
