package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

var editor = Actor{Issuer: "https://issuer.test", Subject: "alice"}

func TestEditRepairsASetThatNoLongerCompiles(t *testing.T) {
	store := t.TempDir()
	// An intact set that does not compile, as a set an older build accepted
	// looks to a newer build that refuses it.
	broken := map[string][]byte{"rules.cedar": []byte("not cedar"), "approved_tools.json": []byte("{}"),
		"approved_instructions.json": []byte("{}"), "checks.json": []byte("[]")}
	hashes := hashFiles(Files, broken)
	brokenSet := Fingerprint(FormatVersion, hashes)
	dir := filepath.Join(store, "sets", brokenSet)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range broken {
		os.WriteFile(filepath.Join(dir, name), data, 0o644)
	}
	manifest, _ := json.Marshal(Manifest{Format: FormatVersion, Files: hashes})
	os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o644)
	pointer, _ := json.Marshal(Pointer{Set: brokenSet})
	os.WriteFile(filepath.Join(store, "active"), pointer, 0o644)
	if _, err := Revise(store, "", editor, epoch, func(string, *Snapshot, map[string][]byte) ([]LogEntry, error) { return nil, nil }); err == nil {
		t.Fatal("Revise accepted an active set that does not compile")
	}
	editor := Actor{Issuer: "https://issuer.test", Subject: "alice"}
	set, err := Edit(store, "fix rules", editor, epoch, func(_ Pointer, files map[string][]byte) ([]LogEntry, error) {
		files["rules.cedar"] = []byte("forbid (principal, action, resource);\n")
		return []LogEntry{{Action: "repair"}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_, files, err := ReadFiles(store, set)
	if err != nil || string(files["rules.cedar"]) != "forbid (principal, action, resource);\n" {
		t.Fatalf("ReadFiles = %q, %v", files["rules.cedar"], err)
	}
	log, _ := ReadLog(store)
	if len(log) != 1 || log[0].Action != "repair" || log[0].Actor != editor || log[0].Label != "fix rules" {
		t.Fatalf("log %+v", log)
	}
}

func TestEditMustRecordADecision(t *testing.T) {
	store := t.TempDir()
	first, err := Promote(store, writeSource(t, permitAll, "{}", "[]"), "", epoch)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Edit(store, "", editor, epoch, func(_ Pointer, files map[string][]byte) ([]LogEntry, error) {
		files["rules.cedar"] = nil
		return nil, nil
	})
	if err == nil {
		t.Fatal("an edit without a decision was published")
	}
	if pointer, _ := ReadPointer(store); pointer.Set != first {
		t.Fatalf("the active set moved to %s", pointer.Set)
	}
}

func TestRollbackToASetThatCannotLoadIsNotLogged(t *testing.T) {
	store := t.TempDir()
	first, err := Promote(store, writeSource(t, permitAll, "{}", "[]"), "", epoch)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Promote(store, writeSource(t, "", "{}", "[]"), "", epoch); err != nil {
		t.Fatal(err)
	}
	pointer, _ := ReadPointer(store)
	// The previous set no longer loads, as after a repair of a set a newer
	// build refuses.
	os.WriteFile(filepath.Join(store, "sets", first, "rules.cedar"), []byte("not cedar"), 0o644)
	if _, err := Rollback(store, pointer.Set, first, pointer.PromotedAt, editor, epoch); err == nil {
		t.Fatal("rolled back to a set that cannot load")
	}
	if log, _ := ReadLog(store); len(log) != 0 {
		t.Fatalf("a rollback that did not happen was logged: %+v", log)
	}
}

func TestEditCreatesTheFirstSetOfAnEmptyStore(t *testing.T) {
	store := t.TempDir()
	set, err := Edit(store, "first rules", editor, epoch, func(pointer Pointer, files map[string][]byte) ([]LogEntry, error) {
		if pointer.Set != "" || string(files["approved_tools.json"]) != "{}\n" || string(files["checks.json"]) != "[]\n" {
			t.Errorf("an empty store was not edited as the empty policy: %+v %q", pointer, files)
		}
		files["rules.cedar"] = []byte(permitAll + "\n")
		return []LogEntry{{Action: "edit-rules"}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if pointer, err := ReadPointer(store); err != nil || pointer.Set != set {
		t.Fatalf("pointer %+v, %v", pointer, err)
	}
	log, _ := ReadLog(store)
	if len(log) != 1 || log[0].Base != "" || log[0].Set != set || log[0].Actor != editor {
		t.Fatalf("log %+v", log)
	}
	// A pointer that exists but cannot be read is not an empty store.
	damaged := t.TempDir()
	os.WriteFile(filepath.Join(damaged, "active"), []byte("not json"), 0o644)
	if _, err := Edit(damaged, "", editor, epoch, func(Pointer, map[string][]byte) ([]LogEntry, error) {
		return []LogEntry{{Action: "edit-rules"}}, nil
	}); err == nil {
		t.Fatal("a damaged store was edited as empty")
	}
}
