package update

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/amipatched/amipatched/internal/plan/precond"
)

// The journal: before a step changes anything, every file it may change is
// copied to
//
//	<JournalDir>/<change-id>/<step-id>/files/<path relative to the project>
//
// with a manifest.json recording each file's SHA-256 (or that it didn't
// exist). Directories are 0700 and files 0600; all writes into the journal go
// through os.Root, so a crafted relative path can't escape it. Rollback and
// undo verify every journaled copy against the manifest before restoring
// anything.

const manifestName = "manifest.json"

type journalFile struct {
	Path    string      `json:"path"` // absolute path in the project
	Rel     string      `json:"rel"`  // path relative to the project directory
	Existed bool        `json:"existed"`
	SHA256  string      `json:"sha256,omitempty"`
	Mode    fs.FileMode `json:"mode,omitempty"`
}

type manifest struct {
	ChangeID string        `json:"change_id"`
	StepID   string        `json:"step_id"`
	Project  string        `json:"project"`
	Files    []journalFile `json:"files"`
	// After holds each file's hash once the step succeeded ("" = absent), so
	// a later approval batch of the same plan can tell our own changes from
	// someone else's.
	After map[string]string `json:"after,omitempty"`
}

// journal is one change's journal directory.
type journal struct {
	root     *os.Root // opened on Options.JournalDir
	baseDir  string   // Options.JournalDir (absolute)
	changeID string
}

func openJournal(journalDir, changeID string) (*journal, error) {
	if journalDir == "" || !filepath.IsAbs(journalDir) {
		return nil, errors.New("the journal directory must be an absolute path")
	}
	if err := os.MkdirAll(journalDir, 0o700); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(journalDir)
	if err != nil {
		return nil, err
	}
	if err := root.MkdirAll(changeID, 0o700); err != nil {
		root.Close()
		return nil, err
	}
	return &journal{root: root, baseDir: filepath.Clean(journalDir), changeID: changeID}, nil
}

func (j *journal) close() { j.root.Close() }

// dir is the absolute journal directory of the change.
func (j *journal) dir() string { return filepath.Join(j.baseDir, j.changeID) }

// stepRel is a step's directory relative to the journal root.
func (j *journal) stepRel(stepID string) string { return filepath.Join(j.changeID, stepID) }

// record copies files (absolute paths inside project) into the step's journal.
func (j *journal) record(stepID, project string, files []string) (*manifest, error) {
	m := &manifest{ChangeID: j.changeID, StepID: stepID, Project: project}
	dir := j.stepRel(stepID)
	if err := j.root.MkdirAll(filepath.Join(dir, "files"), 0o700); err != nil {
		return nil, err
	}
	for _, abs := range files {
		rel, err := relInside(project, abs)
		if err != nil {
			return nil, err
		}
		jf := journalFile{Path: abs, Rel: rel}
		st, err := os.Lstat(abs)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			// Recorded as absent: rollback moves a newly created file aside.
		case err != nil:
			return nil, err
		case !st.Mode().IsRegular():
			return nil, fmt.Errorf("%s is not a regular file; refusing to journal it", abs)
		default:
			b, err := os.ReadFile(abs)
			if err != nil {
				return nil, err
			}
			dst := filepath.Join(dir, "files", rel)
			if err := j.root.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				return nil, err
			}
			if err := j.root.WriteFile(dst, b, 0o600); err != nil {
				return nil, err
			}
			jf.Existed, jf.SHA256, jf.Mode = true, sum(b), st.Mode().Perm()
		}
		m.Files = append(m.Files, jf)
	}
	return m, j.writeManifest(m)
}

func (j *journal) writeManifest(m *manifest) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return j.root.WriteFile(filepath.Join(j.stepRel(m.StepID), manifestName), b, 0o600)
}

// readManifest loads a manifest from a step journal directory, which must be
// inside the journal root.
func readManifest(root *os.Root, baseDir, stepDir string) (*manifest, string, error) {
	rel, err := relInside(baseDir, stepDir)
	if err != nil {
		return nil, "", fmt.Errorf("journal %s is outside amipatched's journal directory", stepDir)
	}
	b, err := root.ReadFile(filepath.Join(rel, manifestName))
	if err != nil {
		return nil, "", err
	}
	var m manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, "", fmt.Errorf("journal manifest %s: %w", stepDir, err)
	}
	return &m, rel, nil
}

// restore puts the journaled files back. only, if non-empty, limits which
// files (absolute paths) are restored. Every journaled copy is verified
// against its manifest hash before any project file is touched.
//
// A file that didn't exist before the step is moved into the journal
// ("created/<rel>") rather than deleted: amipatched never deletes files.
func restore(root *os.Root, baseDir, stepDir string, only []string) error {
	m, rel, err := readManifest(root, baseDir, stepDir)
	if err != nil {
		return err
	}
	want := map[string]bool{}
	for _, p := range only {
		want[p] = true
	}
	var files []journalFile
	contents := map[string][]byte{}
	for _, f := range m.Files {
		if len(want) > 0 && !want[f.Path] {
			continue
		}
		if r, err := relInside(m.Project, f.Path); err != nil || r != f.Rel {
			return fmt.Errorf("journal entry %s doesn't match its project", f.Path)
		}
		if f.Existed {
			b, err := root.ReadFile(filepath.Join(rel, "files", f.Rel))
			if err != nil {
				return fmt.Errorf("journal copy of %s: %w", f.Path, err)
			}
			if sum(b) != f.SHA256 {
				return fmt.Errorf("the journal copy of %s doesn't match its recorded hash; not restoring", f.Path)
			}
			contents[f.Path] = b
		}
		files = append(files, f)
	}
	for _, p := range only {
		found := false
		for _, f := range files {
			found = found || f.Path == p
		}
		if !found {
			return fmt.Errorf("%s isn't in the journal %s", p, stepDir)
		}
	}
	proj, err := os.OpenRoot(m.Project)
	if err != nil {
		return err
	}
	defer proj.Close()
	var problems []string
	for _, f := range files {
		if f.Existed {
			if err := writeAtomic(proj, f.Rel, contents[f.Path], f.Mode); err != nil {
				problems = append(problems, f.Path+": "+err.Error())
				continue
			}
			if h, err := precond.FileHash(f.Path); err != nil || h != f.SHA256 {
				problems = append(problems, f.Path+": restored file doesn't match the journal")
			}
			continue
		}
		// The file was created by the step: move it into the journal.
		if _, err := os.Lstat(f.Path); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		dst := filepath.Join(rel, "created", f.Rel)
		if err := root.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			problems = append(problems, f.Path+": "+err.Error())
			continue
		}
		// os.Root has no cross-root rename; both paths are validated above
		// (f.Rel is local to the project, dst is inside the journal root).
		if err := os.Rename(f.Path, filepath.Join(baseDir, dst)); err != nil {
			problems = append(problems, f.Path+" was created by the change and couldn't be moved aside: "+err.Error())
		}
	}
	if len(problems) > 0 {
		return errors.New(joinLines(problems))
	}
	return nil
}

// writeAtomic writes a project file through os.Root (temp file + rename).
func writeAtomic(proj *os.Root, rel string, b []byte, mode fs.FileMode) error {
	if mode == 0 {
		mode = 0o644
	}
	tmp := rel + ".amipatched-restore"
	if err := proj.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	if err := proj.Chmod(tmp, mode); err != nil {
		return err
	}
	return proj.Rename(tmp, rel)
}

// relInside returns path relative to dir, refusing anything outside it.
func relInside(dir, path string) (string, error) {
	if dir == "" || !filepath.IsAbs(dir) || !filepath.IsAbs(path) {
		return "", fmt.Errorf("%s: paths must be absolute", path)
	}
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(path))
	if err != nil || !filepath.IsLocal(rel) {
		return "", fmt.Errorf("%s is outside %s", path, dir)
	}
	return rel, nil
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func joinLines(xs []string) string {
	var b bytes.Buffer
	for i, x := range xs {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(x)
	}
	return b.String()
}
