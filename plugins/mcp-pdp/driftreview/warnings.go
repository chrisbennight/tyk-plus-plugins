package driftreview

import (
	"github.com/go-json-experiment/json/jsontext"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/policy"
)

// DefinitionReview is what a reviewer is told about a tool definition before
// approving it. Its parts are kept apart, so each is worded for what it is.
type DefinitionReview struct {
	// Refusal, when set, is why no review may approve the definition; the
	// other parts are then empty.
	Refusal error
	// CaseNotes name input properties whose names differ only by letter
	// case.
	CaseNotes []string
}

// ReviewDefinition returns what a reviewer is told about a tool definition
// before approving it, wherever it is reviewed.
func ReviewDefinition(tool string, definition jsontext.Value) DefinitionReview {
	notes, refusal := policy.ReviewDefinition(tool, definition)
	if refusal != nil {
		return DefinitionReview{Refusal: refusal}
	}
	return DefinitionReview{CaseNotes: notes}
}
