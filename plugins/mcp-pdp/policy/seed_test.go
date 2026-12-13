package policy

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
)

var seeder = Actor{Issuer: "local", Subject: "seed"}

func TestSeedGivesAnEmptyStoreItsFirstSetOnce(t *testing.T) {
	store := filepath.Join(t.TempDir(), "store")
	source := writeSource(t, permitAll, "{}", "[]")
	set, seeded, err := Seed(store, source, "starting policy", seeder, epoch)
	if err != nil || !seeded {
		t.Fatalf("Seed = %q, %v, %v", set, seeded, err)
	}
	if pointer, err := ReadPointer(store); err != nil || pointer.Set != set {
		t.Fatalf("pointer %+v, %v", pointer, err)
	}
	log, err := ReadLog(store)
	if err != nil || len(log) != 1 || log[0].Action != SeedAction || log[0].Set != set || log[0].Actor != seeder || log[0].Label != "starting policy" {
		t.Fatalf("log %+v, %v", log, err)
	}
	// A seed of other files leaves a store with an active set alone.
	again, seeded, err := Seed(store, writeSource(t, "", "{}", "[]"), "other", seeder, epoch)
	if err != nil || seeded || again != set {
		t.Fatalf("second Seed = %q, %v, %v", again, seeded, err)
	}
	if log, _ := ReadLog(store); len(log) != 1 {
		t.Fatalf("a second seed was logged: %+v", log)
	}
}

func TestSeedsStartedTogetherPublishOnce(t *testing.T) {
	store := t.TempDir()
	source := writeSource(t, permitAll, "{}", "[]")
	var wg sync.WaitGroup
	results := make([]bool, 8)
	for i := range results {
		wg.Go(func() {
			_, seeded, err := Seed(store, source, "", seeder, epoch)
			if err != nil {
				t.Error(err)
			}
			results[i] = seeded
		})
	}
	wg.Wait()
	count := 0
	for _, seeded := range results {
		if seeded {
			count++
		}
	}
	if log, _ := ReadLog(store); count != 1 || len(log) != 1 {
		t.Fatalf("%d seeds published, log %+v", count, log)
	}
}

func TestSeedRefusesAnInvalidSet(t *testing.T) {
	store := t.TempDir()
	if _, _, err := Seed(store, writeSource(t, "not cedar", "{}", "[]"), "", seeder, epoch); err == nil {
		t.Fatal("an invalid seed was accepted")
	}
	if _, err := ReadPointer(store); err == nil {
		t.Fatal("an invalid seed was made active")
	}
}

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
	if _, err := Revise(store, "", seeder, epoch, func(string, *Snapshot, map[string][]byte) ([]LogEntry, error) { return nil, nil }); err == nil {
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
	_, err = Edit(store, "", seeder, epoch, func(_ Pointer, files map[string][]byte) ([]LogEntry, error) {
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

func TestSeedChecksTheActiveSetBeforeTheSource(t *testing.T) {
	store := t.TempDir()
	set, _, err := Seed(store, writeSource(t, permitAll, "{}", "[]"), "", seeder, epoch)
	if err != nil {
		t.Fatal(err)
	}
	// A seed source removed after the first start does not matter.
	if again, seeded, err := Seed(store, filepath.Join(t.TempDir(), "gone"), "", seeder, epoch); err != nil || seeded || again != set {
		t.Fatalf("Seed with no source = %q, %v, %v", again, seeded, err)
	}
	// An active pointer naming a set that cannot be read is reported.
	os.RemoveAll(filepath.Join(store, "sets", set))
	if _, _, err := Seed(store, filepath.Join(t.TempDir(), "gone"), "", seeder, epoch); err == nil {
		t.Fatal("a pointer to a missing set was reported as nothing to do")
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
	if _, err := Rollback(store, pointer.Set, first, pointer.PromotedAt, seeder, epoch); err == nil {
		t.Fatal("rolled back to a set that cannot load")
	}
	if log, _ := ReadLog(store); len(log) != 0 {
		t.Fatalf("a rollback that did not happen was logged: %+v", log)
	}
}

func TestSeedLeavesAnActiveStoreAloneWhateverElseItHolds(t *testing.T) {
	store := t.TempDir()
	source := writeSource(t, permitAll, "{}", "[]")
	set, err := Promote(store, source, "", epoch)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(store, "backup.tar"), []byte("x"), 0o644)
	if again, seeded, err := Seed(store, source, "", seeder, epoch); err != nil || seeded || again != set {
		t.Fatalf("Seed = %q, %v, %v", again, seeded, err)
	}
}

func TestASeedThatLosesARaceReportsTheActiveSet(t *testing.T) {
	store := t.TempDir()
	first, _, err := Seed(store, writeSource(t, permitAll, "{}", "[]"), "", seeder, epoch)
	if err != nil {
		t.Fatal(err)
	}
	// A later seed, of other files, finds the active set and reports it,
	// as one that compiled while the first published does on its recheck.
	if set, seeded, err := Seed(store, writeSource(t, "", "{}", "[]"), "", seeder, epoch); err != nil || seeded || set != first {
		t.Fatalf("Seed = %q, %v, %v", set, seeded, err)
	}
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	var out []string
	for _, e := range entries {
		if e.Name() != ".lock" {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestSeedRefusesAnyStoreThatIsNotNew(t *testing.T) {
	source := writeSource(t, permitAll, "{}", "[]")
	interrupted := t.TempDir()
	if _, _, err := Seed(interrupted, source, "", seeder, epoch); err != nil {
		t.Fatal(err)
	}
	for name, prepare := range map[string]func(store string){
		// What an interrupted seed leaves: no policy was ever active, so
		// the operator empties the directory rather than the seed guessing.
		"an interrupted seed's log and set": func(store string) {
			os.CopyFS(store, os.DirFS(interrupted))
			os.Remove(filepath.Join(store, "active"))
		},
		"a log only":           func(store string) { os.WriteFile(filepath.Join(store, "decisions.log"), []byte("{}\n"), 0o644) },
		"an empty log":         func(store string) { os.WriteFile(filepath.Join(store, "decisions.log"), nil, 0o644) },
		"an empty sets folder": func(store string) { os.Mkdir(filepath.Join(store, "sets"), 0o755) },
		"a staging directory":  func(store string) { os.MkdirAll(filepath.Join(store, "sets", ".staging-0123456789abcdef"), 0o700) },
		"a prepared pointer": func(store string) {
			os.WriteFile(filepath.Join(store, ".active-0123456789abcdef"), []byte("{}"), 0o644)
		},
		"a prepared log": func(store string) {
			os.WriteFile(filepath.Join(store, ".decisions.log-0123456789abcdef"), []byte("{}\n"), 0o644)
		},
		"a prepared sets folder": func(store string) { os.Mkdir(filepath.Join(store, ".sets-new-0123456789abcdef"), 0o700) },
		"a lock file with content": func(store string) {
			os.WriteFile(filepath.Join(store, ".lock"), []byte("x"), 0o644)
		},
		"an unreadable active pointer": func(store string) {
			os.WriteFile(filepath.Join(store, "active"), []byte("not json"), 0o644)
		},
		"a pipe for the lock file": func(store string) {
			if err := syscall.Mkfifo(filepath.Join(store, ".lock"), 0o644); err != nil {
				t.Skip("no named pipes here:", err)
			}
		},
		"a pipe for the active pointer": func(store string) {
			if err := syscall.Mkfifo(filepath.Join(store, "active"), 0o644); err != nil {
				t.Skip("no named pipes here:", err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			store := t.TempDir()
			prepare(store)
			before, _ := os.ReadDir(store)
			if _, _, err := Seed(store, source, "", seeder, epoch); !errors.Is(err, ErrNotEmpty) {
				t.Fatalf("Seed = %v, want ErrNotEmpty", err)
			}
			// Not even the lock file is created in a refused store.
			if after, _ := os.ReadDir(store); len(after) != len(before) {
				t.Fatalf("the refused store changed: %v, was %v", after, before)
			}
		})
	}
}

func TestARefusedSeedLeavesAForeignDirectoryUnchanged(t *testing.T) {
	for _, name := range []string{"rules.cedar", "backup.tar"} {
		store := t.TempDir()
		os.WriteFile(filepath.Join(store, name), []byte(permitAll), 0o644)
		if _, _, err := Seed(store, writeSource(t, permitAll, "{}", "[]"), "", seeder, epoch); !errors.Is(err, ErrNotEmpty) {
			t.Fatalf("%s: Seed = %v, want ErrNotEmpty", name, err)
		}
		// Not even the lock file is created.
		if entries, _ := os.ReadDir(store); len(entries) != 1 {
			t.Fatalf("%s: the refused directory changed: %v", name, entries)
		}
	}
}

func TestSeedAcceptsAStoreHoldingOnlyItsLock(t *testing.T) {
	store := t.TempDir()
	os.WriteFile(filepath.Join(store, ".lock"), nil, 0o644)
	if _, seeded, err := Seed(store, writeSource(t, permitAll, "{}", "[]"), "", seeder, epoch); err != nil || !seeded {
		t.Fatalf("Seed = %v, %v", seeded, err)
	}
}

func TestSeedNeverReadsASpecialFile(t *testing.T) {
	source := writeSource(t, permitAll, "{}", "[]")
	active := t.TempDir()
	set, _, err := Seed(active, source, "", seeder, epoch)
	if err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(active, "sets", set, "manifest.json")
	os.Remove(manifest)
	if err := syscall.Mkfifo(manifest, 0o644); err != nil {
		t.Skip("no named pipes here:", err)
	}
	if _, _, err := Seed(active, source, "", seeder, epoch); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("a pipe in the active set: %v", err)
	}
	pipedSource := t.TempDir()
	syscall.Mkfifo(filepath.Join(pipedSource, "rules.cedar"), 0o644)
	if _, _, err := Seed(t.TempDir(), pipedSource, "", seeder, epoch); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("a pipe in the seed directory: %v", err)
	}
}
