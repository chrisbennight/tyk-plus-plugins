package policy

import (
	"errors"
	"fmt"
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
// makes it active.
//
// A store that already has an active set is left as it is, whatever else it
// holds: Seed returns that set and false. Any other store must be empty
// apart from its lock file, or it is refused with ErrNotEmpty and left
// alone: that includes one a seed interrupted part way, which, since no
// policy was ever active in it, can simply be emptied and seeded again. A
// directory holding names a policy store never uses is refused before the
// lock file is created in it. The checks and the publish happen under the
// store's lock, so seeds started together publish once.
func Seed(root, source, label string, actor Actor, now func() time.Time) (string, bool, error) {
	if set, done, err := activeSet(root); done || err != nil {
		return set, false, err
	}
	if err := regularFiles(source); err != nil {
		return "", false, fmt.Errorf("the seed directory: %w", err)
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
	if err := foreignNames(root); err != nil {
		return "", false, err
	}
	// Opening the store creates its lock file, so a store that holds
	// anything besides it is refused first. Only when the lock file already
	// exists, so another writer, such as a seed in progress, may be at work,
	// is the decision left to the check under the lock.
	if err := onlyTheLock(root); err != nil {
		if active, done, activeErr := activeSet(root); done || activeErr != nil {
			return active, false, activeErr
		}
		if _, statErr := os.Lstat(filepath.Join(root, lockFile)); statErr != nil {
			return "", false, err
		}
	}
	store, err := openStore(root)
	if err != nil {
		return "", false, err
	}
	defer store.unlock()
	// Another seed may have published while this one waited for the lock.
	if active, done, err := activeSet(root); done || err != nil {
		return active, false, err
	}
	if err := onlyTheLock(root); err != nil {
		return "", false, err
	}
	entry := LogEntry{Time: now().UTC().Format(time.RFC3339Nano), Actor: actor, Action: SeedAction, Set: set, Label: label}
	if err := store.appendLog([]LogEntry{entry}); err != nil {
		return "", false, fmt.Errorf("the decision log could not be written, so the store was not seeded: %w", err)
	}
	if err := store.writeSet(set, Manifest{Format: FormatVersion, Label: label, Files: hashes}, contents); err != nil {
		return "", false, err
	}
	if err := store.activate(set, now); err != nil {
		// The pointer is replaced before the final sync, so the set may be
		// active even though activating reported an error.
		if pointer, readErr := ReadPointer(root); readErr == nil && pointer.Set == set {
			return set, true, fmt.Errorf("set %s is active, but finishing the seed failed: %w", set, err)
		}
		return "", false, err
	}
	return set, true, nil
}

// activeSet reports, without changing anything, whether the store at root
// already has an active set, which Seed leaves alone. A pointer that is not
// a regular file, cannot be read, or names a set that cannot be read is an
// error: the gateway cannot enforce it, and seeding over it could replace
// someone's policy. A store this user cannot read is reported as such.
func activeSet(root string) (string, bool, error) {
	path := filepath.Join(root, pointerFile)
	for attempt := 0; ; attempt++ {
		info, err := os.Lstat(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return "", false, nil
		case errors.Is(err, fs.ErrPermission):
			return "", false, fmt.Errorf("the store cannot be read: %w", err)
		case err != nil:
			return "", false, err
		case !info.Mode().IsRegular():
			// Only a regular file is read, so a special file in its place,
			// such as a pipe no one writes, cannot hang the seed.
			return "", false, fmt.Errorf("%w: its active pointer is not a regular file", ErrNotEmpty)
		}
		pointer, err := ReadPointer(root)
		switch {
		case errors.Is(err, fs.ErrNotExist) && attempt == 0:
			// Removed between the two reads; look again.
			continue
		case errors.Is(err, fs.ErrPermission):
			return "", false, fmt.Errorf("the store cannot be read: %w", err)
		case err != nil:
			return "", false, fmt.Errorf("%w: its active pointer cannot be read: %v", ErrNotEmpty, err)
		}
		if err := regularFiles(filepath.Join(root, setsDir, pointer.Set)); err != nil {
			return pointer.Set, false, fmt.Errorf("the active set %s: %w", pointer.Set, err)
		}
		if _, _, err := ReadSet(root, pointer.Set); err != nil {
			return pointer.Set, false, fmt.Errorf("the active pointer names set %s, which cannot be read: %w", pointer.Set, err)
		}
		return pointer.Set, true, nil
	}
}

// policyFileNames are the files a set or a seed directory may hold, in
// either format.
var policyFileNames = []string{manifestFile, "rules.cedar", "approved_tools.json", "approved_instructions.json", "checks.json", "tools.json"}

// regularFiles checks that each policy file in dir that exists is a regular
// file, following links, before anything reads it, so a special file in its
// place, such as a pipe no one writes, cannot hang the seed.
func regularFiles(dir string) error {
	for _, name := range policyFileNames {
		info, err := os.Stat(filepath.Join(dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", name)
		}
	}
	return nil
}

// foreignNames refuses, without changing anything, a directory that holds a
// name a policy store never uses, such as policy files in an earlier layout
// or a backup, so the lock file is not created in it.
func foreignNames(root string) error {
	entries, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	for _, e := range entries {
		switch name := e.Name(); {
		case name == lockFile && !e.Type().IsRegular():
			// Opening a special file, such as a pipe, to lock it could hang.
			return fmt.Errorf("%w: its lock file is not a regular file", ErrNotEmpty)
		case name == lockFile, name == pointerFile, name == logFile, name == setsDir,
			isStoreTemp(name, ".lock-new-", "."+pointerFile+"-", "."+logFile+"-", "."+setsDir+"-new-"):
		default:
			return fmt.Errorf("%w: it holds %q, which a policy store never holds", ErrNotEmpty, name)
		}
	}
	return nil
}

// onlyTheLock checks, under the lock and once no active set is found, that
// the store holds nothing but its lock file. Seeds waiting for the lock
// prepare and remove .lock-new files even while it is held, so an empty one,
// or one that vanishes while checked, is skipped.
func onlyTheLock(root string) error {
	entries, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if name == lockFile || isStoreTemp(name, ".lock-new-") {
			info, err := e.Info()
			if errors.Is(err, fs.ErrNotExist) || (err == nil && info.Mode().IsRegular() && info.Size() == 0) {
				continue
			}
		}
		return fmt.Errorf("%w: it holds %q but no active set, so it is not a new store; if no policy was ever active in it, as after an interrupted seed, empty the directory and start again", ErrNotEmpty, name)
	}
	return nil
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
