package globals

import (
	"debug/buildinfo"
	"os"
	"path/filepath"
	"strconv"

	"github.com/aditya9277/amipatched/internal/fsafe"
	"github.com/aditya9277/amipatched/internal/model"
)

// maxGoBinary caps the size of a binary we parse for Go build info.
const maxGoBinary = 512 << 20

// goBinaries reads the build info embedded in `go install`ed binaries with
// the standard library's debug/buildinfo. It parses the executable's
// sections as data; the binary is never run.
func (c *collector) goBinaries() {
	dirs := []string{envDir("GOBIN")}
	if gopath := getenv("GOPATH"); gopath != "" {
		if first := filepath.SplitList(gopath)[0]; filepath.IsAbs(first) {
			dirs = append(dirs, filepath.Join(first, "bin"))
		}
	}
	dirs = append(dirs, c.home("go", "bin"))
	for _, dir := range dirs {
		if dir == "" || !isDir(dir) || !c.firstVisit(dir) {
			continue
		}
		for _, name := range c.list(dir) {
			c.readGoBinary(dir, name)
		}
	}
}

// readGoBinary adds a binary item if dir/name is a Go executable. The file is
// opened through os.Root so it can't escape dir, and symlinks are skipped.
func (c *collector) readGoBinary(dir, name string) {
	path := filepath.Join(dir, name)
	if fsafe.IsDenied(c.env.Home, path) {
		return
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return
	}
	defer root.Close()
	st, err := root.Lstat(name)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxGoBinary {
		return
	}
	f, err := root.Open(name)
	if err != nil {
		return
	}
	defer f.Close()
	bi, err := buildinfo.Read(f)
	if err != nil {
		return // not a Go binary
	}
	c.res.Items = append(c.res.Items, goBinaryItem(path, name, bi))
}

// goBinaryItem describes a Go binary by its main module. The Go toolchain
// version matters on its own: binaries built with an old toolchain carry its
// standard-library bugs (matched in package match via go_toolchain).
func goBinaryItem(path, file string, bi *buildinfo.BuildInfo) model.Item {
	name := bi.Main.Path
	if name == "" {
		name = bi.Path
	}
	if name == "" {
		name = file
	}
	ver := bi.Main.Version
	return model.Item{
		ID:         model.NewItemID(model.KindBinary, "Go", name, ver, path),
		Kind:       model.KindBinary,
		Name:       name,
		Version:    ver,
		Ecosystem:  "Go",
		PURL:       purl("golang", "", name, ver),
		Location:   path,
		Manager:    "go",
		Direct:     true,
		Evidence:   []model.Evidence{{Path: path, Note: "Go build info embedded in the binary"}},
		Confidence: model.Confirmed,
		Meta: map[string]string{
			"go_toolchain": bi.GoVersion,
			"main_module":  bi.Main.Path,
			"package_path": bi.Path,
			"binary":       file,
			"deps":         strconv.Itoa(len(bi.Deps)),
		},
	}
}
