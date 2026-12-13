package policy

import (
	"bytes"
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

// ErrNotEmpty reports a store with no active set that holds something other
// than the remains of an unfinished seed, so seeding leaves it alone.
var ErrNotEmpty = errors.New("the policy store is not empty")

// Seed gives an empty store its first policy set, so a new deployment starts
// with its policy and no one has to run a command. It validates the policy
// files in source, records the decision with SeedAction, stores the set, and
// makes it active, in that order. The log entry is written as a complete
// file renamed into place, so a seed never leaves a partial log line.
//
// A store that already has an active set is left as it is, whatever else it
// holds: Seed returns that set and false. A store with no active set that
// holds anything except the remains of an unfinished seed of the same files
// is refused with ErrNotEmpty and left unchanged: it is inspected read-only
// before the store's lock file is created, and again under the lock, so
// seeds started together publish once. Running Seed again finishes an
// unfinished seed.
func Seed(root, source, label string, actor Actor, now func() time.Time) (string, bool, error) {
	if set, done, err := activeSet(root); done || err != nil {
		return set, false, err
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
	if _, err := inspectSeed(root, set, false); err != nil {
		return "", false, err
	}
	store, err := openStore(root)
	if err != nil {
		return "", false, err
	}
	defer store.unlock()
	// Another seed may have finished while this one waited for the lock.
	if active, done, err := activeSet(root); done || err != nil {
		return active, false, err
	}
	logged, err := inspectSeed(root, set, true)
	if err != nil {
		return "", false, err
	}
	if !logged {
		entry := LogEntry{Time: now().UTC().Format(time.RFC3339Nano), Actor: actor, Action: SeedAction, Set: set, Label: label}
		if err := store.replaceLog([]LogEntry{entry}); err != nil {
			return "", false, fmt.Errorf("the decision log could not be written, so the store was not seeded: %w", err)
		}
	}
	if err := store.writeSet(set, Manifest{Format: FormatVersion, Label: label, Files: hashes}, contents); err != nil {
		return "", false, err
	}
	if err := store.activate(set, now); err != nil {
		return "", false, err
	}
	return set, true, nil
}

// activeSet reports, without changing anything, whether the store at root
// already has an active set, which Seed leaves alone. A pointer that cannot
// be read, or that names a set that cannot be read, is an error: the gateway
// cannot enforce it, and seeding over it could replace someone's policy.
func activeSet(root string) (string, bool, error) {
	pointer, err := ReadPointer(root)
	if err == nil {
		if _, _, err := ReadSet(root, pointer.Set); err != nil {
			return pointer.Set, false, fmt.Errorf("the active pointer names set %s, which cannot be read: %w", pointer.Set, err)
		}
		return pointer.Set, true, nil
	}
	if _, statErr := os.Lstat(filepath.Join(root, pointerFile)); !errors.Is(statErr, fs.ErrNotExist) {
		return "", false, fmt.Errorf("%w: its active pointer cannot be read: %v", ErrNotEmpty, err)
	}
	return "", false, nil
}

// inspectSeed checks, without changing anything, that a store with no
// active pointer holds nothing but what a seed of set leaves behind if it
// stops early: the lock, the store's own temporary files, a log recording
// only that seed, and, once the log records it, the set or its staging
// directory. It reports whether the log records the seed. A store that does
// not exist yet is empty. Before the lock is held, another seed may be
// writing the store's own temporary files, so those are judged by name
// only; locked, their contents are checked too.
func inspectSeed(root, set string, locked bool) (bool, error) {
	entries, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	logged, hasSets := false, false
	for _, e := range entries {
		name := e.Name()
		path := filepath.Join(root, name)
		switch {
		case !locked && (name == lockFile || isStoreTemp(name, ".lock-new-", "."+pointerFile+"-", "."+logFile+"-", "."+setsDir+"-new-")):
		// The lock and a prepared lock are empty regular files; the files
		// the store prepares before renaming them into place are regular
		// files, and a prepared directory is empty. Anything else under
		// such a name is not the store's.
		case name == lockFile || isStoreTemp(name, ".lock-new-"):
			// Seeds waiting for the lock prepare and remove .lock-new
			// files even while it is held, so one may vanish meanwhile.
			info, err := e.Info()
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil || !info.Mode().IsRegular() || info.Size() != 0 {
				return false, fmt.Errorf("%w: it holds %q, which is not a file the store left", ErrNotEmpty, name)
			}
		case isStoreTemp(name, "."+pointerFile+"-", "."+logFile+"-"):
			if !e.Type().IsRegular() {
				return false, fmt.Errorf("%w: it holds %q, which is not a file the store left", ErrNotEmpty, name)
			}
		case isStoreTemp(name, "."+setsDir+"-new-"):
			if !e.IsDir() || !emptyDir(path) {
				return false, fmt.Errorf("%w: it holds %q, which is not a directory the store left", ErrNotEmpty, name)
			}
		case name == setsDir && e.IsDir():
			if hasSets, err = onlySet(root, set); err != nil {
				return false, err
			}
		case name == logFile && e.Type().IsRegular():
			if logged, err = seedLog(path, set); err != nil {
				return false, err
			}
		default:
			return false, fmt.Errorf("%w: it holds %q but no active pointer", ErrNotEmpty, name)
		}
	}
	// A seed records itself in the log before it writes anything under
	// sets, so anything there without that record is someone else's.
	if hasSets && !logged {
		return false, fmt.Errorf("%w: it holds a policy set, or one being written, that no seed recorded", ErrNotEmpty)
	}
	return logged, nil
}

// emptyDir reports whether a directory can be read and is empty.
func emptyDir(path string) bool {
	dir, err := os.Open(path)
	if err != nil {
		return false
	}
	defer dir.Close()
	_, err = dir.Readdirnames(1)
	return errors.Is(err, io.EOF)
}

// seedLog checks that a decision log records only seeds of set, each on a
// complete line, and reports whether it records one. A seed writes its log
// whole, so an unreadable or unfinished line is damage, and the store is
// left alone.
func seedLog(path, set string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		return false, fmt.Errorf("%w: its decision log ends with an unfinished line but it has no active pointer", ErrNotEmpty)
	}
	logged := false
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if line == "" {
			continue
		}
		var recorded LogEntry
		if err := json.Unmarshal([]byte(line), &recorded); err != nil {
			return false, fmt.Errorf("%w: its decision log holds an unreadable line but it has no active pointer", ErrNotEmpty)
		}
		if recorded.Action != SeedAction || recorded.Set != set {
			return false, fmt.Errorf("%w: its decision log records decisions but it has no active pointer", ErrNotEmpty)
		}
		logged = true
	}
	return logged, nil
}

// replaceLog replaces the decision log with entries by renaming a completed,
// synced file over it. Only Seed uses it, for a store no set was ever active
// in, whose log is empty or records only that seed.
func (s *store) replaceLog(entries []LogEntry) error {
	var buf bytes.Buffer
	for _, e := range entries {
		line, err := json.Marshal(e)
		if err != nil {
			return err
		}
		buf.Write(append(line, '\n'))
	}
	prepared := tempName("." + logFile + "-")
	defer s.dir.Remove(prepared)
	if err := s.writeFile(prepared, buf.Bytes(), s.fileMode); err != nil {
		return err
	}
	if err := s.dir.Rename(prepared, logFile); err != nil {
		return err
	}
	return s.sync(".")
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

// onlySet checks that the sets directory holds nothing but set and its
// staging directories, and reports whether it holds anything.
func onlySet(root, set string) (bool, error) {
	entries, err := os.ReadDir(filepath.Join(root, setsDir))
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		switch name := e.Name(); {
		case isStoreTemp(name, ".staging-") && e.IsDir():
		case name == set:
			// Only an intact copy of the seed set itself is kept; anything
			// else under its name is someone's damaged set, never replaced.
			if _, _, err := ReadSet(root, set); err != nil {
				return false, fmt.Errorf("%w: it holds a damaged copy of policy set %s: %v", ErrNotEmpty, set, err)
			}
		default:
			return false, fmt.Errorf("%w: it holds %q in its sets but no active pointer", ErrNotEmpty, name)
		}
	}
	return len(entries) > 0, nil
}
