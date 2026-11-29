package main

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/argschema"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/driftreview"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/policy"
)

// toolWarnings is one approved tool in show's list of schema warnings. Its
// proxy and tool are named exactly, to match the inventory; its warnings
// are worded for people, with hidden characters written out.
type toolWarnings struct {
	Proxy              string `json:"proxy"`
	Tool               string `json:"tool"`
	ForwardsUndeclared bool   `json:"forwardsUndeclared"`
	// PartsNotChecked, DefaultsNotFilled and DefaultsRefusingCalls count
	// every warning of each kind, including those past the list's limit.
	PartsNotChecked       int            `json:"partsNotChecked"`
	DefaultsNotFilled     int            `json:"defaultsNotFilled"`
	DefaultsRefusingCalls int            `json:"defaultsRefusingCalls"`
	Warnings              []shownWarning `json:"warnings"`
}

type shownWarning struct {
	Kind    string `json:"kind"`
	Warning string `json:"warning"`
}

// showActive prints the active pointer, even when its set cannot be loaded,
// so the previous fingerprint is available for a rollback. With warnings it
// also lists every approved tool whose input schema has warnings, as
// compiled for the tool's undeclaredArguments setting.
func showActive(store string, warnings bool, out io.Writer) error {
	pointer, err := policy.ReadPointer(store)
	if err != nil {
		return err
	}
	view := struct {
		policy.Pointer
		Label          string          `json:"label,omitempty"`
		Error          string          `json:"error,omitempty"`
		SchemaWarnings *[]toolWarnings `json:"schemaWarnings,omitempty"`
	}{Pointer: pointer}
	snapshot, manifest, err := policy.LoadSet(store, pointer.Set)
	if err != nil {
		view.Error = err.Error()
	} else {
		view.Label = manifest.Label
		if warnings {
			list := []toolWarnings{}
			for _, t := range snapshot.SchemaWarnings() {
				counts := argschema.Count(t.Warnings)
				shown := make([]shownWarning, 0, len(t.Warnings))
				for _, flag := range driftreview.WarningFlags(t.Warnings) {
					shown = append(shown, shownWarning{Kind: flag.Name, Warning: flag.Detail})
				}
				list = append(list, toolWarnings{Proxy: t.Proxy, Tool: t.Name, ForwardsUndeclared: t.ForwardsUndeclared,
					PartsNotChecked: counts.Open, DefaultsNotFilled: counts.Unfilled, DefaultsRefusingCalls: counts.Refusing, Warnings: shown})
			}
			view.SchemaWarnings = &list
		}
	}
	data, err := json.MarshalIndent(view, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, string(data))
	return err
}
