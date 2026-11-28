package projects

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/aditya9277/amipatched/internal/fsafe"
)

// maxGitLog caps how much of .git/logs/HEAD we read. Larger logs fall back to
// the file's modification time, which git updates on every HEAD change.
const maxGitLog = 4 << 20

// hasGit reports whether dir has a .git directory or a .git file (worktrees
// and submodules use a file containing "gitdir: <path>").
func hasGit(dir string) bool {
	return fsafe.Exists(filepath.Join(dir, ".git"))
}

// gitLastActivity returns the time of the newest entry in the repository's
// HEAD reflog, without running git.
//
// Reflog lines look like
//
//	<old-sha> <new-sha> <name> <<email>> <unix-seconds> <+hhmm>\t<message>
//
// (git source: refs/files-backend.c, show_one_reflog_ent; documented in
// gitrepository-layout(5) under "logs/"). Names may contain spaces, so we
// parse from the closing '>' of the email.
func gitLastActivity(home, dir string) time.Time {
	gitDir := resolveGitDir(home, dir)
	if gitDir == "" {
		return time.Time{}
	}
	logPath := filepath.Join(gitDir, "logs", "HEAD")
	data, err := fsafe.ReadFile(home, logPath, maxGitLog)
	if errors.Is(err, fsafe.ErrTooLarge) {
		if st, err := os.Lstat(logPath); err == nil {
			return st.ModTime()
		}
	}
	if err != nil {
		return time.Time{}
	}
	return lastReflogTime(data)
}

// resolveGitDir returns the git directory for a working tree: dir/.git, or
// the target of a "gitdir:" line when .git is a file.
func resolveGitDir(home, dir string) string {
	dotGit := filepath.Join(dir, ".git")
	st, err := os.Lstat(dotGit)
	if err != nil {
		return ""
	}
	if st.IsDir() {
		return dotGit
	}
	if !st.Mode().IsRegular() {
		return ""
	}
	data, err := fsafe.ReadFile(home, dotGit, 4096)
	if err != nil {
		return ""
	}
	target, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "gitdir:")
	if !ok {
		return ""
	}
	target = strings.TrimSpace(target)
	if !filepath.IsAbs(target) {
		target = filepath.Join(dir, target)
	}
	return filepath.Clean(target)
}

// lastReflogTime parses the timestamp of the last well-formed reflog line.
func lastReflogTime(data []byte) time.Time {
	lines := bytes.Split(bytes.TrimRight(data, "\n"), []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		if t, ok := reflogTime(string(lines[i])); ok {
			return t
		}
	}
	return time.Time{}
}

func reflogTime(line string) (time.Time, bool) {
	head, _, _ := strings.Cut(line, "\t")
	end := strings.LastIndex(head, ">")
	if end < 0 {
		return time.Time{}, false
	}
	fields := strings.Fields(head[end+1:])
	if len(fields) < 1 {
		return time.Time{}, false
	}
	secs, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil || secs <= 0 {
		return time.Time{}, false
	}
	return time.Unix(secs, 0).UTC(), true
}
