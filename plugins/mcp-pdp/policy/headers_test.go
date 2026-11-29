package policy

import (
	"net/http"
	"testing"
)

const headerTools = `{"p": {"upstream": "https://u.example/mcp", "tools": {
  "locate": {"definition": {"name": "locate", "inputSchema": {"type": "object", "properties": {
    "region": {"type": "string", "x-mcp-header": "Region", "default": "eu"}}}}},
  "bare": {}}}}`

// A tool's approved definition decides which Mcp-Param headers a call must
// carry and which the upstream receives; a tool without one is not
// governed, and its headers pass as the client sent them.
func TestParamHeaders(t *testing.T) {
	s, err := Compile(Inputs{Rules: []byte(undeclaredRules), Tools: []byte(headerTools), Instructions: []byte("{}"), Checks: []byte("[]")}, "v")
	if err != nil {
		t.Fatal(err)
	}
	region := http.Header{"Mcp-Param-Region": {"us"}}
	if !s.CheckParamHeaders("p", "locate", []byte(`{"region": "us"}`), region.Values) ||
		s.CheckParamHeaders("p", "locate", []byte(`{"region": "eu"}`), region.Values) ||
		s.CheckParamHeaders("p", "locate", []byte(`{}`), region.Values) {
		t.Error("headers checked wrongly")
	}
	filled, _, _ := s.FillDefaults("p", "locate", []byte(`{}`))
	headers, ok, governed := s.ParamHeaders("p", "locate", filled)
	if !ok || !governed || len(headers) != 1 || headers[0].Name != "Mcp-Param-Region" || headers[0].Value != "eu" {
		t.Errorf("got %+v %v %v", headers, ok, governed)
	}
	if !s.CheckParamHeaders("p", "bare", []byte(`{}`), region.Values) {
		t.Error("a tool without a definition had its headers checked")
	}
	if _, _, governed := s.ParamHeaders("p", "bare", []byte(`{}`)); governed {
		t.Error("a tool without a definition is governed")
	}
}
