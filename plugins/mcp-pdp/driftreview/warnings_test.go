package driftreview

import (
	"testing"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/argschema"
)

// A summary counts each kind, including the warnings a list's summaries
// count, and is empty without warnings.
func TestWarningSummaryCountsEachKind(t *testing.T) {
	for _, c := range []struct {
		warnings []argschema.Warning
		want     string
	}{
		{nil, ""},
		{[]argschema.Warning{{Kind: argschema.Open, Path: "a"}}, "1 part not checked"},
		{[]argschema.Warning{{Kind: argschema.Unfilled, Path: "a"}}, "1 default not filled in"},
		{[]argschema.Warning{{Kind: argschema.Open, Path: "a"}, {Kind: argschema.Open, More: 7}, {Kind: argschema.Unfilled, Path: "b"}, {Kind: argschema.Unfilled, More: 2}},
			"8 parts not checked · 3 defaults not filled in"},
		{[]argschema.Warning{{Kind: argschema.Refusing, Path: "r"}}, "1 default refuses calls"},
		{[]argschema.Warning{{Kind: argschema.Unfilled, Path: "a"}, {Kind: argschema.Refusing, Path: "r"}, {Kind: argschema.Refusing, More: 2}},
			"1 default not filled in · 3 defaults refuse calls"},
	} {
		if got := WarningSummary(c.warnings); got != c.want {
			t.Errorf("%v: got %q, want %q", c.warnings, got, c.want)
		}
	}
}

// A refused definition is reported with its refusal alone; otherwise its
// letter-case notes and schema warnings are kept apart.
func TestReviewDefinitionKeepsItsPartsApart(t *testing.T) {
	if r := ReviewDefinition("codemode.search", []byte(`{"name":"codemode.search","inputSchema":{"type":"object","properties":{"t":{"anyOf":[{}]}}}}`)); r.Refusal == nil || len(r.Warnings) != 0 || len(r.CaseNotes) != 0 {
		t.Errorf("reserved: %+v", r)
	}
	r := ReviewDefinition("x", []byte(`{"name":"x","inputSchema":{"type":"object","properties":{"id":{},"ID":{},"t":{"anyOf":[{}]}}}}`))
	if r.Refusal != nil || len(r.CaseNotes) != 1 || len(r.Warnings) != 1 || r.Warnings[0].Kind != argschema.Open || r.Warnings[0].Path != "t" {
		t.Errorf("got %+v", r)
	}
}

// Each kind of warning has its own label, so a default that is filled in but
// refuses calls is never labelled as one not filled in.
func TestWarningFlagsLabelEachKind(t *testing.T) {
	flags := WarningFlags([]argschema.Warning{{Kind: argschema.Open, Path: "a"}, {Kind: argschema.Unfilled, Path: "b"}, {Kind: argschema.Refusing, Path: "c"}})
	want := []string{"Arguments not checked", "Default not filled in", "Default refuses calls"}
	for i, f := range flags {
		if f.Name != want[i] {
			t.Errorf("flag %d: %q, want %q", i, f.Name, want[i])
		}
	}
}
