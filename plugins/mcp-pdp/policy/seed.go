package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// SeedAction is the decision-log action recorded when a store gets its first
// set.
const SeedAction = "seed"

// ErrNotEmpty reports a store that holds something other than the remains
// of an unfinished seed, so seeding leaves it alone.
var ErrNotEmpty = errors.New("the policy store is not empty")

// Seed gives an empty store its first policy set, so a new deployment starts
// with its policy and no one has to run a command. It validates the policy
// files in source, stores them, records the decision with SeedAction, and
// makes the set active.
//
// A store that already has an active set is left as it is: Seed returns that
// set and false. A store holding anything except the remains of an
// unfinished seed of the same files is refused with ErrNotEmpty, so a
// damaged store, or one in an earlier layout, is never overwritten. Running
// Seed again finishes an unfinished seed. The check and the publish happen
// under the store's lock, so seeds started together publish once.
func Seed(root, source, label string, actor Actor, now func() time.Time) (string, bool, error) {
	store, err := openStore(root)
	if err != nil {
		return "", false, err
	}
	defer store.unlock()
	// A store that has an active set needs nothing from the seed source,
	// which may since have changed or gone.
	if pointer, err := ReadPointer(root); err == nil {
		if _, _, err := ReadSet(root, pointer.Set); err != nil {
			return pointer.Set, false, fmt.Errorf("the active pointer names set %s, which cannot be read: %w", pointer.Set, err)
		}
		return pointer.Set, false, nil
	} else if _, statErr := store.dir.Lstat(pointerFile); !errors.Is(statErr, fs.ErrNotExist) {
		return "", false, fmt.Errorf("%w: its active pointer cannot be read: %v", ErrNotEmpty, err)
	}
	contents, err := readSource(source)
	if err != nil {
		return "", false, err
	}
	hashes := hashFiles(Files, contents)
	set := Fingerprint(FormatVersion, hashes)
	if _, err := Compile(InputsOf(FormatVersion, contents), set); err != nil {
		return "", false, fmt.Errorf("the seed policy set is rejected: %w", err)
	}
	logged, err := store.unfinishedSeed(set)
	if err != nil {
		return "", false, err
	}
	if err := store.writeSet(set, Manifest{Format: FormatVersion, Label: label, Files: hashes}, contents); err != nil {
		return "", false, err
	}
	if !logged {
		entry := LogEntry{Time: now().UTC().Format(time.RFC3339Nano), Actor: actor, Action: SeedAction, Set: set, Label: label}
		if err := store.appendLog([]LogEntry{entry}); err != nil {
			return "", false, fmt.Errorf("the decision log could not be written, so the store was not seeded: %w", err)
		}
	}
	if err := store.activate(set, now); err != nil {
		return "", false, err
	}
	return set, true, nil
}

// unfinishedSeed checks that a store with no active pointer holds nothing
// but what a seed of set leaves behind if it stops early: the lock, the
// store's own temporary files, set itself, and a log of seeding set. It
// reports whether that seed was already logged. The caller holds the lock.
func (s *store) unfinishedSeed(set string) (bool, error) {
	root, err := s.dir.Open(".")
	if err != nil {
		return false, err
	}
	entries, err := root.ReadDir(-1)
	root.Close()
	if err != nil {
		return false, err
	}
	logged, hasLog, hasSet := false, false, false
	for _, e := range entries {
		name := e.Name()
		switch {
		// The lock and the files the store prepares before renaming them
		// into place are empty regular files, and a prepared directory is
		// empty; anything else under such a name is not the store's.
		case name == lockFile || isStoreTemp(name, ".lock-new-", "."+pointerFile+"-", "."+logFile+"-"):
			if info, err := e.Info(); err != nil || !info.Mode().IsRegular() || (info.Size() != 0 && name == lockFile) {
				return false, fmt.Errorf("%w: it holds %q, which is not a file the store left", ErrNotEmpty, name)
			}
		case isStoreTemp(name, "."+setsDir+"-new-"):
			if !e.IsDir() || !s.emptyDir(name) {
				return false, fmt.Errorf("%w: it holds %q, which is not a directory the store left", ErrNotEmpty, name)
			}
		case name == setsDir && e.IsDir():
			var err error
			if hasSet, err = s.onlySet(set); err != nil {
				return false, err
			}
		case name == logFile && e.Type().IsRegular():
			var err error
			if logged, err = s.seedLog(set); err != nil {
				return false, err
			}
			hasLog = true
		default:
			return false, fmt.Errorf("%w: it holds %q but no active pointer", ErrNotEmpty, name)
		}
	}
	// A seed stores its set before it writes the log, so a log without the
	// set is not one a seed left.
	if hasLog && !hasSet {
		return false, fmt.Errorf("%w: it has a decision log but no policy set", ErrNotEmpty)
	}
	return logged, nil
}

// emptyDir reports whether a store directory can be read and is empty.
func (s *store) emptyDir(name string) bool {
	dir, err := s.dir.Open(name)
	if err != nil {
		return false
	}
	defer dir.Close()
	_, err = dir.Readdirnames(1)
	return errors.Is(err, io.EOF)
}

// seedLog checks that the decision log records only seeds of set, and
// reports whether it records one. Only its last line may be unreadable, and
// only when the log does not end with a line break: that is the seed's own
// entry, cut short by a crash, and the seed is then logged again.
func (s *store) seedLog(set string) (bool, error) {
	data, err := os.ReadFile(filepath.Join(s.root, logFile))
	if err != nil {
		return false, err
	}
	lines := strings.Split(string(data), "\n")
	logged := false
	for i, line := range lines {
		if line == "" {
			continue
		}
		var entry LogEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			if i == len(lines)-1 {
				continue
			}
			return false, fmt.Errorf("%w: its decision log holds an unreadable line but it has no active pointer", ErrNotEmpty)
		}
		if entry.Action != SeedAction || entry.Set != set {
			return false, fmt.Errorf("%w: its decision log records decisions but it has no active pointer", ErrNotEmpty)
		}
		logged = true
	}
	return logged, nil
}

// isStoreTemp reports whether a name is one of the temporary names the
// store gives files it is writing: a prefix and 16 hexadecimal digits, as
// tempName makes them.
func isStoreTemp(name string, prefixes ...string) bool {
	for _, prefix := range prefixes {
		suffix, ok := strings.CutPrefix(name, prefix)
		if ok && len(suffix) == 16 && strings.Trim(suffix, "0123456789abcdef") == "" {
			return true
		}
	}
	return false
}

// onlySet checks that the sets directory holds nothing but set and
// temporary directories, and reports whether it holds set.
func (s *store) onlySet(set string) (bool, error) {
	dir, err := s.dir.Open(setsDir)
	if err != nil {
		return false, err
	}
	entries, err := dir.ReadDir(-1)
	dir.Close()
	if err != nil {
		return false, err
	}
	found := false
	for _, e := range entries {
		switch name := e.Name(); {
		case isStoreTemp(name, ".staging-"):
		case name == set:
			// Only an intact copy of the seed set itself is kept; anything
			// else under its name is someone's damaged set, never replaced.
			if _, _, err := ReadSet(s.root, set); err != nil {
				return false, fmt.Errorf("%w: it holds a damaged copy of policy set %s: %v", ErrNotEmpty, set, err)
			}
			found = true
		default:
			return false, fmt.Errorf("%w: it holds %q in its sets but no active pointer", ErrNotEmpty, name)
		}
	}
	return found, nil
}
