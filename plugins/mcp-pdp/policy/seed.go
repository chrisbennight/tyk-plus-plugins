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

// ErrNotEmpty reports a store that holds something other than the remains
// of an unfinished seed, so seeding leaves it alone.
var ErrNotEmpty = errors.New("the policy store is not empty")

// Seed gives an empty store its first policy set, so a new deployment starts
// with its policy and no one has to run a command. It validates the policy
// files in source, records the decision with SeedAction, stores the set, and
// makes it active, in that order.
//
// A store that already has an active set is left as it is: Seed returns that
// set and false. A store holding anything except the remains of an
// unfinished seed of the same files is refused with ErrNotEmpty, so a
// damaged store, or one in an earlier layout, is never overwritten; a
// directory holding files a store never holds is refused before the store's
// lock file is created in it. Running Seed again finishes an unfinished
// seed. The check and the publish happen under the store's lock, so seeds
// started together publish once.
func Seed(root, source, label string, actor Actor, now func() time.Time) (string, bool, error) {
	if err := foreignContents(root); err != nil {
		return "", false, err
	}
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
	entry := LogEntry{Time: now().UTC().Format(time.RFC3339Nano), Actor: actor, Action: SeedAction, Set: set, Label: label}
	logged, err := store.unfinishedSeed(set, entry)
	if err != nil {
		return "", false, err
	}
	// The seed is logged before its set is stored, so a set without a seed
	// in the log is never one a seed left. No set was ever active, so the
	// log holds no decision anyone relied on: a log a crash cut short is
	// replaced whole, in one rename, by the seed's entry.
	if !logged {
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

// foreignContents refuses a directory that holds a name a policy store never
// holds, or an active pointer that cannot be read, without changing it.
// Whatever else a store with no active set holds is checked under the lock.
func foreignContents(root string) error {
	entries, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	for _, e := range entries {
		switch name := e.Name(); {
		case name == pointerFile:
			if _, err := ReadPointer(root); err != nil {
				return fmt.Errorf("%w: its active pointer cannot be read: %v", ErrNotEmpty, err)
			}
		case name == lockFile, name == logFile, name == setsDir,
			isStoreTemp(name, ".lock-new-", "."+pointerFile+"-", "."+logFile+"-", "."+setsDir+"-new-"):
		default:
			return fmt.Errorf("%w: it holds %q, which a policy store never holds", ErrNotEmpty, name)
		}
	}
	return nil
}

// unfinishedSeed checks that a store with no active pointer holds nothing
// but what a seed of set leaves behind if it stops early: the lock, the
// store's own temporary files, a log of seeding set, and, once that log is
// complete, set itself. It reports whether the log already records the seed
// completely. The caller holds the lock.
func (s *store) unfinishedSeed(set string, entry LogEntry) (bool, error) {
	root, err := s.dir.Open(".")
	if err != nil {
		return false, err
	}
	entries, err := root.ReadDir(-1)
	root.Close()
	if err != nil {
		return false, err
	}
	logged, cutShort, hasSet := false, false, false
	for _, e := range entries {
		name := e.Name()
		switch {
		// The lock and the files the store prepares before renaming them
		// into place are regular files, the lock and a prepared lock empty,
		// and a prepared directory is empty; anything else under such a
		// name is not the store's.
		case name == lockFile || isStoreTemp(name, ".lock-new-", "."+pointerFile+"-", "."+logFile+"-"):
			if info, err := e.Info(); err != nil || !info.Mode().IsRegular() || (info.Size() != 0 && !strings.HasPrefix(name, "."+pointerFile+"-") && !strings.HasPrefix(name, "."+logFile+"-")) {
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
			if logged, cutShort, err = s.seedLog(set, entry); err != nil {
				return false, err
			}
		default:
			return false, fmt.Errorf("%w: it holds %q but no active pointer", ErrNotEmpty, name)
		}
	}
	// A seed completes its log entry before it stores its set.
	if hasSet && (!logged || cutShort) {
		return false, fmt.Errorf("%w: it holds a policy set that no seed recorded", ErrNotEmpty)
	}
	return logged && !cutShort, nil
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
// reports whether it records one and whether its last line was cut short.
// Every complete line must be a seed of set. A last line without its line
// break may be cut short only where a seed writing entry would have been
// cut: anything else cannot be told apart from damage, so the store is left
// alone.
func (s *store) seedLog(set string, entry LogEntry) (logged, cutShort bool, err error) {
	data, err := os.ReadFile(filepath.Join(s.root, logFile))
	if err != nil {
		return false, false, err
	}
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		if line == "" {
			continue
		}
		var recorded LogEntry
		if err := json.Unmarshal([]byte(line), &recorded); err != nil {
			if i == len(lines)-1 && seedFragment(line, entry) {
				cutShort = true
				continue
			}
			return false, false, fmt.Errorf("%w: its decision log holds an unreadable line but it has no active pointer", ErrNotEmpty)
		}
		if recorded.Action != SeedAction || recorded.Set != set {
			return false, false, fmt.Errorf("%w: its decision log records decisions but it has no active pointer", ErrNotEmpty)
		}
		logged = true
		// A complete entry missing only its line break is rewritten too.
		cutShort = cutShort || i == len(lines)-1
	}
	return logged, cutShort, nil
}

// seedFragment reports whether fragment is the start of entry as the log
// writes it, whatever its time, so only a seed's own entry, cut short, is
// accepted.
func seedFragment(fragment string, entry LogEntry) bool {
	const placeholder = "TIME"
	entry.Time = placeholder
	data, err := json.Marshal(entry)
	if err != nil {
		return false
	}
	before, after, _ := strings.Cut(string(data), placeholder)
	const timeChars = "0123456789-:.TZ+"
	if strings.HasPrefix(before, fragment) {
		return true
	}
	rest, ok := strings.CutPrefix(fragment, before)
	if !ok {
		return false
	}
	i := strings.IndexByte(rest, '"')
	if i < 0 {
		return strings.Trim(rest, timeChars) == ""
	}
	return strings.Trim(rest[:i], timeChars) == "" && strings.HasPrefix(after, rest[i:])
}

// replaceLog replaces the decision log with entries by renaming a completed,
// synced file over it. Only Seed uses it, for a store no set was ever active
// in.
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
		case isStoreTemp(name, ".staging-") && e.IsDir():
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
