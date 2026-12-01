package main

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/policy"
)

// showActive prints the active pointer, even when its set cannot be loaded,
// so the previous fingerprint is available for a rollback.
func showActive(store string, out io.Writer) error {
	pointer, err := policy.ReadPointer(store)
	if err != nil {
		return err
	}
	view := struct {
		policy.Pointer
		Label string `json:"label,omitempty"`
		Error string `json:"error,omitempty"`
	}{Pointer: pointer}
	_, manifest, err := policy.LoadSet(store, pointer.Set)
	if err != nil {
		view.Error = err.Error()
	} else {
		view.Label = manifest.Label
	}
	data, err := json.MarshalIndent(view, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, string(data))
	return err
}
