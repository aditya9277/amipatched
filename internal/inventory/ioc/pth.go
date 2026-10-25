package ioc

import (
	"bufio"
	"bytes"
	"path/filepath"
	"strings"

	"github.com/amipatched/amipatched/internal/fsafe"
	"github.com/amipatched/amipatched/internal/inventory/invenv"
)

// maxPth caps how much of a .pth file we read; bigger ones count as unknown.
const maxPth = 64 << 10

// knownPth are well-known .pth files that do contain an import line.
// Kept deliberately small: anything else with code is "unknown".
var knownPth = map[string]bool{
	"distutils-precedence.pth": true, // setuptools
	"_virtualenv.pth":          true, // virtualenv
	"easy-install.pth":         true, // old setuptools installs
	"pywin32.pth":              true, // pywin32
}

// benignPth reports whether a .pth file is harmless or well known.
//
// Python's site module executes only lines that start with "import" followed
// by a space or tab; every other line is a path added to sys.path
// (https://docs.python.org/3/library/site.html). So a .pth file with no such
// line can't run code. Files that do are accepted only when they are on the
// allowlist, are setuptools editable-install hooks ("__editable__.*"), or are
// legacy namespace-package hooks ("*-nspkg.pth").
func benignPth(env invenv.Env, dir, name string) bool {
	if knownPth[name] || strings.HasPrefix(name, "__editable__") || strings.HasSuffix(name, "-nspkg.pth") {
		return true
	}
	data, err := fsafe.ReadFile(env.Home, filepath.Join(dir, name), maxPth)
	if err != nil {
		return false
	}
	return !hasImportLine(data)
}

func hasImportLine(data []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), maxPth)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "import ") || strings.HasPrefix(line, "import\t") {
			return true
		}
	}
	return sc.Err() != nil // an unreadable line is treated as code
}
