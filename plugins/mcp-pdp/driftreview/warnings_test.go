package driftreview

import "testing"

// A refused definition is reported with its refusal alone; otherwise its
// letter-case notes are reported.
func TestReviewDefinitionKeepsItsPartsApart(t *testing.T) {
	if r := ReviewDefinition("codemode.search", []byte(`{"name":"codemode.search","inputSchema":{"type":"object","properties":{"id":{},"ID":{}}}}`)); r.Refusal == nil || len(r.CaseNotes) != 0 {
		t.Errorf("reserved: %+v", r)
	}
	r := ReviewDefinition("x", []byte(`{"name":"x","inputSchema":{"type":"object","properties":{"id":{},"ID":{},"t":{"anyOf":[{}]}}}}`))
	if r.Refusal != nil || len(r.CaseNotes) != 1 {
		t.Errorf("got %+v", r)
	}
}
