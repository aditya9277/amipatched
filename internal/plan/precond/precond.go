// Package precond checks a plan's preconditions against the machine: the
// files a step will change must still have the hashes they had when the plan
// was made, and the package-manager binaries must still be the exact files
// that were resolved and hashed then. It is shared by the planner
// (plan.CheckPreconditions) and the executor, which re-checks every step
// right before running it.
package precond

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/amipatched/amipatched/internal/model"
)

// Precondition kinds.
const (
	FileSHA256   = "file-sha256"   // Target: absolute file path; Expected: hex SHA-256
	FileAbsent   = "file-absent"   // Target: absolute path that must not exist
	BinarySHA256 = "binary-sha256" // Target: absolute program path; Expected: hex SHA-256
	ItemVersion  = "item-version"  // Target: item name; Expected: installed version (checked by the executor's Verifier)
)

// Absent is the "hash" used in Known for a file that doesn't exist.
const Absent = ""

// Known overrides the expected state of files that amipatched itself changed
// earlier in the same apply (or in an earlier approval batch of the same
// plan): absolute path -> SHA-256, or Absent. Without it, the second of two
// steps touching the same lockfile would always look stale.
type Known map[string]string

// Check verifies file and binary preconditions of the given steps.
// Item-version preconditions are skipped here: only a re-inventory can answer
// them, so the executor checks them through its Verifier.
// The error lists everything that changed, one item per line.
func Check(steps []model.Step, known Known) error {
	var problems []string
	seen := map[string]bool{}
	for _, s := range steps {
		for _, pc := range s.Preconditions {
			key := pc.Kind + "\x00" + pc.Target + "\x00" + pc.Expected
			if seen[key] {
				continue
			}
			seen[key] = true
			if msg := checkOne(pc, known); msg != "" {
				problems = append(problems, msg)
			}
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func checkOne(pc model.Precondition, known Known) string {
	switch pc.Kind {
	case FileSHA256, FileAbsent:
		want, wantAbsent := pc.Expected, pc.Kind == FileAbsent
		if k, ok := known[pc.Target]; ok {
			want, wantAbsent = k, k == Absent
		}
		got, err := FileHash(pc.Target)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if !wantAbsent {
				return pc.Target + " was removed"
			}
		case err != nil:
			return pc.Target + ": " + err.Error()
		case wantAbsent:
			return pc.Target + " now exists"
		case got != want:
			return pc.Target + " changed"
		}
	case BinarySHA256:
		got, err := FileHash(pc.Target)
		if errors.Is(err, fs.ErrNotExist) {
			return "the program " + pc.Target + " is gone"
		}
		if err != nil {
			return pc.Target + ": " + err.Error()
		}
		if got != pc.Expected {
			return "the program " + pc.Target + " was replaced or updated"
		}
	case ItemVersion:
		// Checked by the executor through the Verifier (a targeted re-inventory).
	default:
		return fmt.Sprintf("unknown precondition kind %q", pc.Kind)
	}
	return ""
}

// FileHash returns the hex SHA-256 of a regular file. Symlinks are refused
// (Lstat): a lockfile or program that became a symlink is a change we don't
// follow.
func FileHash(path string) (string, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", errors.New("is not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
