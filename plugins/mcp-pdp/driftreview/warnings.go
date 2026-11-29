package driftreview

import (
	"fmt"
	"strings"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/argschema"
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
	// Warnings are the definition's SchemaWarnings.
	Warnings []argschema.Warning
}

// ReviewDefinition returns what a reviewer is told about a tool definition
// before approving it, wherever it is reviewed.
func ReviewDefinition(tool string, definition jsontext.Value) DefinitionReview {
	notes, refusal := policy.ReviewDefinition(tool, definition)
	if refusal != nil {
		return DefinitionReview{Refusal: refusal}
	}
	return DefinitionReview{CaseNotes: notes, Warnings: SchemaWarnings(definition)}
}

// SchemaWarnings names the parts of a tool definition's input schema that
// the gateway leaves open, because it cannot tell which members they
// declare, and the defaults it does not fill in, so a reviewer knows where
// undeclared members are not refused and where rules decide without a
// default. They are compiled as for a tool that refuses undeclared members,
// the default, since a reviewer may set the opt-out with the approval; the
// one warning that depends on it says so.
func SchemaWarnings(definition jsontext.Value) []argschema.Warning {
	var d struct {
		InputSchema jsontext.Value `json:"inputSchema"`
	}
	if jsonv2.Unmarshal(definition, &d) != nil {
		return nil
	}
	_, warnings := argschema.Compile(d.InputSchema, false)
	return warnings
}

// WarningText words a warning for a reviewer, with hidden characters
// written out, as schemas come from upstreams.
func WarningText(w argschema.Warning) string {
	return ShownName(w.String())
}

// WarningLabel names a kind of warning for a reviewer.
func WarningLabel(kind argschema.Kind) string {
	switch kind {
	case argschema.Unfilled:
		return "Default not filled in"
	case argschema.Refusing:
		return "Default refuses calls"
	}
	return "Arguments not checked"
}

// WarningSummary counts warnings by kind for a reviewer, such as "3 parts
// not checked · 1 default not filled in", including those a list's summary
// counts, or returns "" for none.
func WarningSummary(warnings []argschema.Warning) string {
	counts := argschema.Count(warnings)
	var parts []string
	if counts.Open > 0 {
		parts = append(parts, plural(counts.Open, "part", "parts")+" not checked")
	}
	if counts.Unfilled > 0 {
		parts = append(parts, plural(counts.Unfilled, "default", "defaults")+" not filled in")
	}
	if counts.Refusing > 0 {
		parts = append(parts, plural(counts.Refusing, "default refuses", "defaults refuse")+" calls")
	}
	return strings.Join(parts, " · ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// WarningFlags words warnings for a reviewer, each under its kind's label.
func WarningFlags(warnings []argschema.Warning) []Flag {
	flags := make([]Flag, 0, len(warnings))
	for _, w := range warnings {
		flags = append(flags, Flag{Name: WarningLabel(w.Kind), Detail: WarningText(w)})
	}
	return flags
}
