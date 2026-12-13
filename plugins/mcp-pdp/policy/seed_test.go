package policy

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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

func TestSeedNeverOverwritesAStoreThatHoldsSomething(t *testing.T) {
	source := writeSource(t, permitAll, "{}", "[]")
	for name, prepare := range map[string]func(t *testing.T, store string){
		"files of the earlier layout": func(t *testing.T, store string) {
			os.WriteFile(filepath.Join(store, "rules.cedar"), []byte(permitAll), 0o644)
		},
		"another set": func(t *testing.T, store string) {
			other, err := Promote(t.TempDir(), writeSource(t, "", "{}", "[]"), "", epoch)
			if err != nil {
				t.Fatal(err)
			}
			os.MkdirAll(filepath.Join(store, "sets", other), 0o755)
		},
		"an unreadable pointer": func(t *testing.T, store string) {
			os.WriteFile(filepath.Join(store, "active"), []byte("not json"), 0o644)
		},
		"a log of other decisions": func(t *testing.T, store string) {
			os.WriteFile(filepath.Join(store, "decisions.log"), []byte(`{"action":"approve","set":"x"}`+"\n"), 0o644)
		},
	} {
		t.Run(name, func(t *testing.T) {
			store := t.TempDir()
			prepare(t, store)
			if _, _, err := Seed(store, source, "", seeder, epoch); !errors.Is(err, ErrNotEmpty) {
				t.Fatalf("Seed = %v, want ErrNotEmpty", err)
			}
			if _, err := os.Stat(filepath.Join(store, "decisions.log")); name != "a log of other decisions" && err == nil {
				t.Fatal("a refused seed wrote the decision log")
			}
		})
	}
}

func TestSeedFinishesAnUnfinishedSeed(t *testing.T) {
	store := t.TempDir()
	source := writeSource(t, permitAll, "{}", "[]")
	set, _, err := Seed(store, source, "", seeder, epoch)
	if err != nil {
		t.Fatal(err)
	}
	// A seed that stopped after logging, before making its set active.
	if err := os.Remove(filepath.Join(store, "active")); err != nil {
		t.Fatal(err)
	}
	again, seeded, err := Seed(store, source, "", seeder, epoch)
	if err != nil || !seeded || again != set {
		t.Fatalf("Seed = %q, %v, %v", again, seeded, err)
	}
	if log, _ := ReadLog(store); len(log) != 1 {
		t.Fatalf("the finished seed was logged again: %+v", log)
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

func TestSeedRefusesStoresAnUnfinishedSeedCannotExplain(t *testing.T) {
	source := writeSource(t, permitAll, "{}", "[]")
	set, _, err := Seed(t.TempDir(), source, "", seeder, epoch)
	if err != nil {
		t.Fatal(err)
	}
	for name, prepare := range map[string]func(store string){
		"a hidden directory": func(store string) { os.Mkdir(filepath.Join(store, ".backup"), 0o755) },
		// Only the store's own temporary names, a prefix and 16 hex digits.
		"a file named like a temporary one": func(store string) { os.WriteFile(filepath.Join(store, ".active-backup"), nil, 0o644) },
		// A seed writes its set before its log.
		"a lock file with content": func(store string) { os.WriteFile(filepath.Join(store, ".lock"), []byte("x"), 0o644) },
		"a prepared lock with content": func(store string) {
			os.WriteFile(filepath.Join(store, ".lock-new-0123456789abcdef"), []byte("x"), 0o644)
		},
		"a file named like a prepared directory": func(store string) {
			os.WriteFile(filepath.Join(store, ".sets-new-0123456789abcdef"), nil, 0o644)
		},
		"a cut-short entry that is not this seed's": func(store string) {
			os.WriteFile(filepath.Join(store, "decisions.log"), []byte(`{"time":"1970-01-01T00:00:00Z","actor":{"issuer":"someone`), 0o644)
		},
		// A directory under the seed set's name that is not an intact copy
		// of it is someone's damaged set, which a seed must not replace.
		"a damaged set under the seed's name": func(store string) {
			os.MkdirAll(filepath.Join(store, "sets", set), 0o755)
			os.WriteFile(filepath.Join(store, "sets", set, "rules.cedar"), []byte("kept"), 0o644)
		},
	} {
		t.Run(name, func(t *testing.T) {
			store := t.TempDir()
			prepare(store)
			if _, _, err := Seed(store, source, "", seeder, epoch); !errors.Is(err, ErrNotEmpty) {
				t.Fatalf("Seed = %v, want ErrNotEmpty", err)
			}
			if name == "a damaged set under the seed's name" {
				if data, _ := os.ReadFile(filepath.Join(store, "sets", set, "rules.cedar")); string(data) != "kept" {
					t.Fatal("the damaged set was replaced")
				}
			}
		})
	}
}

func TestSeedLeavesALogWithACutShortLineAlone(t *testing.T) {
	store := t.TempDir()
	source := writeSource(t, permitAll, "{}", "[]")
	set, _, err := Seed(store, source, "", seeder, epoch)
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(store, "active"))
	os.WriteFile(filepath.Join(store, "decisions.log"), []byte(`{"time":"1970`), 0o644)
	if _, _, err := Seed(store, source, "", seeder, epoch); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("Seed = %v, want ErrNotEmpty", err)
	}
	if _, err := os.Stat(filepath.Join(store, "active")); err == nil {
		t.Fatalf("a store with an unreadable log was made active (set %s)", set)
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

func TestSeedAcceptsTheStoresOwnTemporaryNames(t *testing.T) {
	store := t.TempDir()
	os.WriteFile(filepath.Join(store, ".lock"), nil, 0o644)
	os.WriteFile(filepath.Join(store, ".decisions.log-0123456789abcdef"), []byte("{"), 0o644)
	if _, seeded, err := Seed(store, writeSource(t, permitAll, "{}", "[]"), "", seeder, epoch); err != nil || !seeded {
		t.Fatalf("Seed = %v, %v", seeded, err)
	}
}

func TestSeedRefusesALogWithUnreadableCompleteLines(t *testing.T) {
	store := t.TempDir()
	source := writeSource(t, permitAll, "{}", "[]")
	if _, _, err := Seed(store, source, "", seeder, epoch); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(store, "active"))
	log, _ := os.ReadFile(filepath.Join(store, "decisions.log"))
	os.WriteFile(filepath.Join(store, "decisions.log"), append([]byte("garbage\n"), log...), 0o644)
	if _, _, err := Seed(store, source, "", seeder, epoch); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("Seed = %v, want ErrNotEmpty", err)
	}
}

func TestSeedLeavesALogWithAnyUnfinishedLineAlone(t *testing.T) {
	store := t.TempDir()
	// Even the start of a seed entry: a seed writes its log whole, by
	// renaming a finished file into place, so it never leaves one.
	os.WriteFile(filepath.Join(store, "decisions.log"), []byte(`{"time":"1970-01-01T00:00:0`), 0o644)
	if _, _, err := Seed(store, writeSource(t, permitAll, "{}", "[]"), "", seeder, epoch); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("Seed = %v, want ErrNotEmpty", err)
	}
	if entries, _ := os.ReadDir(store); len(entries) != 1 {
		t.Fatalf("the refused store changed: %v", entries)
	}
}

func TestSeedRefusesAStagingDirectoryNoSeedRecorded(t *testing.T) {
	store := t.TempDir()
	// What a promote interrupted while writing its set leaves.
	os.MkdirAll(filepath.Join(store, "sets", ".staging-0123456789abcdef"), 0o700)
	if _, _, err := Seed(store, writeSource(t, permitAll, "{}", "[]"), "", seeder, epoch); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("Seed = %v, want ErrNotEmpty", err)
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

func TestSeedRefusesASetNoSeedRecorded(t *testing.T) {
	store := t.TempDir()
	source := writeSource(t, permitAll, "{}", "[]")
	// A store one promote made, which then lost its active pointer, holds
	// the same set with no log.
	if _, err := Promote(store, source, "", epoch); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(store, "active"))
	if _, _, err := Seed(store, source, "", seeder, epoch); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("Seed = %v, want ErrNotEmpty", err)
	}
}

func TestARefusedSeedLeavesAForeignDirectoryUnchanged(t *testing.T) {
	store := t.TempDir()
	os.WriteFile(filepath.Join(store, "rules.cedar"), []byte(permitAll), 0o644)
	if _, _, err := Seed(store, writeSource(t, permitAll, "{}", "[]"), "", seeder, epoch); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("Seed = %v, want ErrNotEmpty", err)
	}
	if entries, _ := os.ReadDir(store); len(entries) != 1 {
		t.Fatalf("the refused directory changed: %v", entries)
	}
}

func TestSeedRefusesWhatOnlyAnotherWriterLeaves(t *testing.T) {
	source := writeSource(t, permitAll, "{}", "[]")
	set, _, err := Seed(t.TempDir(), source, "", seeder, epoch)
	if err != nil {
		t.Fatal(err)
	}
	seedLine, _ := json.Marshal(LogEntry{Time: "t", Actor: seeder, Action: SeedAction, Set: set})
	noActor, _ := json.Marshal(LogEntry{Action: SeedAction, Set: set})
	for name, prepare := range map[string]func(store string){
		"an empty sets directory":     func(store string) { os.Mkdir(filepath.Join(store, "sets"), 0o755) },
		"a prepared sets directory":   func(store string) { os.Mkdir(filepath.Join(store, ".sets-new-0123456789abcdef"), 0o700) },
		"an empty log":                func(store string) { os.WriteFile(filepath.Join(store, "decisions.log"), nil, 0o644) },
		"a log of blank lines":        func(store string) { os.WriteFile(filepath.Join(store, "decisions.log"), []byte("\n\n"), 0o644) },
		"a seed entry with no author": func(store string) { os.WriteFile(filepath.Join(store, "decisions.log"), append(noActor, '\n'), 0o644) },
		"two seed entries": func(store string) {
			os.WriteFile(filepath.Join(store, "decisions.log"), []byte(string(seedLine)+"\n"+string(seedLine)+"\n"), 0o644)
		},
		"a prepared lock with content": func(store string) {
			os.WriteFile(filepath.Join(store, ".lock-new-0123456789abcdef"), []byte("x"), 0o644)
		},
		"a prepared pointer with no log or set": func(store string) {
			os.WriteFile(filepath.Join(store, ".active-0123456789abcdef"), []byte("{}"), 0o644)
		},
		"a seed entry with a base": func(store string) {
			line, _ := json.Marshal(LogEntry{Time: "1970-01-01T00:00:00Z", Actor: seeder, Action: SeedAction, Set: set, Base: "x"})
			os.WriteFile(filepath.Join(store, "decisions.log"), append(line, '\n'), 0o644)
		},
		"a seed entry with a malformed time": func(store string) {
			line, _ := json.Marshal(LogEntry{Time: "yesterday", Actor: seeder, Action: SeedAction, Set: set})
			os.WriteFile(filepath.Join(store, "decisions.log"), append(line, '\n'), 0o644)
		},
		"the seed set linked from outside the store": func(store string) {
			outside := t.TempDir()
			if _, _, err := Seed(outside, source, "", seeder, epoch); err != nil {
				t.Fatal(err)
			}
			line, _ := json.Marshal(LogEntry{Time: "1970-01-01T00:00:00Z", Actor: seeder, Action: SeedAction, Set: set})
			os.WriteFile(filepath.Join(store, "decisions.log"), append(line, '\n'), 0o644)
			os.Mkdir(filepath.Join(store, "sets"), 0o755)
			os.Symlink(filepath.Join(outside, "sets", set), filepath.Join(store, "sets", set))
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
			if after, _ := os.ReadDir(store); len(after) != len(before) {
				t.Fatalf("the refused store changed: %v", after)
			}
		})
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
