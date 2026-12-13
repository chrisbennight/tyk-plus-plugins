package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/policy"
)

func seedSource(t *testing.T, rules string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range map[string]string{"rules.cedar": rules, "approved_tools.json": "{}", "checks.json": "[]"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestSeedReportsEachOutcomeWithoutFailing(t *testing.T) {
	store := t.TempDir()
	var out, errOut strings.Builder
	runSeed(store, seedSource(t, ""), "", &out, &errOut)
	if !strings.HasPrefix(out.String(), "seeded the store") || errOut.Len() != 0 {
		t.Fatalf("first run: %q, %q", out.String(), errOut.String())
	}
	if log, err := policy.ReadLog(store); err != nil || len(log) != 1 || log[0].Label != "seed" {
		t.Fatalf("log %+v, %v", log, err)
	}
	out.Reset()
	runSeed(store, seedSource(t, ""), "", &out, &errOut)
	if !strings.Contains(out.String(), "nothing to do") {
		t.Fatalf("second run: %q", out.String())
	}
	damaged := t.TempDir()
	os.WriteFile(filepath.Join(damaged, "active"), []byte("not json"), 0o644)
	out.Reset()
	runSeed(damaged, seedSource(t, ""), "", &out, &errOut)
	if out.Len() != 0 || !strings.Contains(errOut.String(), "was not seeded") {
		t.Fatalf("damaged store: %q, %q", out.String(), errOut.String())
	}
}
