package runtimes

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"github.com/amipatched/amipatched/internal/fsafe"
	"github.com/amipatched/amipatched/internal/model"
)

// Byte-pattern fingerprints identify a runtime's version from strings
// compiled into its binary, without running it. The patterns follow Syft's
// binary classifiers (Apache-2.0, credited):
// https://github.com/anchore/syft/blob/main/syft/pkg/cataloger/binary/classifiers.go
//
// Each fingerprint has a literal anchor that bytes.Index can find quickly,
// and a regexp applied just after the anchor. Scanning a 100 MB binary this
// way takes well under a second and never loads the whole file into memory.
type fingerprint struct {
	anchor  []byte
	pattern *regexp.Regexp // must match at the anchor position; group 1 is the version
}

var fingerprints = map[string][]fingerprint{
	// Syft "deno-binary": `Deno/(?P<version>[0-9]+\.[0-9]+\.[0-9]+)`
	model.RuntimeDeno: {
		{[]byte("Deno/"), regexp.MustCompile(`^Deno/([0-9]+\.[0-9]+\.[0-9]+)`)},
	},
	// Syft "bun-binary": `[Bb]un v?(?P<version>…)` and `bun-(?P<version>…)`
	model.RuntimeBun: {
		{[]byte("Bun v"), regexp.MustCompile(`^Bun v([0-9]+\.[0-9]+\.[0-9]+)`)},
		{[]byte("bun-v"), regexp.MustCompile(`^bun-v([0-9]+\.[0-9]+\.[0-9]+)`)},
	},
	// Syft "nodejs-binary": `node\.js\/v(?P<version>[0-9]+\.[0-9]+\.[0-9]+)`
	model.RuntimeNode: {
		{[]byte("node.js/v"), regexp.MustCompile(`^node\.js/v([0-9]+\.[0-9]+\.[0-9]+)`)},
	},
}

const (
	scanChunk   = 1 << 20   // bytes read per step
	scanOverlap = 64        // bytes carried between chunks so a match can't be split
	scanMax     = 512 << 20 // never scan more than this much of one file
)

// fingerprintBinary scans the binary at path for an embedded version string
// of the given runtime. It opens the file through os.Root (no symlink
// escapes), honours the sensitive-path denylist and reads in chunks.
func fingerprintBinary(home, runtime, path string) (string, error) {
	fps := fingerprints[runtime]
	if len(fps) == 0 {
		return "", errors.New("no fingerprint for " + runtime)
	}
	if fsafe.IsDenied(home, path) {
		return "", fsafe.ErrDenied
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	defer root.Close()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return "", err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	return scanForVersion(io.LimitReader(f, scanMax), fps)
}

// scanForVersion streams r and returns the first version found by the
// fingerprints, trying them in priority order within each chunk.
func scanForVersion(r io.Reader, fps []fingerprint) (string, error) {
	buf := make([]byte, scanOverlap+scanChunk)
	carry := 0
	for {
		n, err := io.ReadFull(r, buf[carry:])
		window := buf[:carry+n]
		if v := matchWindow(window, fps); v != "" {
			return v, nil
		}
		if err != nil { // io.EOF or io.ErrUnexpectedEOF: end of file
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return "", errors.New("no version string found")
			}
			return "", err
		}
		carry = copy(buf, window[len(window)-scanOverlap:])
	}
}

// matchWindow looks for each fingerprint's anchor in window and applies its
// pattern at every anchor occurrence.
func matchWindow(window []byte, fps []fingerprint) string {
	for _, fp := range fps {
		rest := window
		for {
			i := bytes.Index(rest, fp.anchor)
			if i < 0 {
				break
			}
			end := min(len(rest), i+scanOverlap)
			if m := fp.pattern.FindSubmatch(rest[i:end]); m != nil {
				return string(m[1])
			}
			rest = rest[i+len(fp.anchor):]
		}
	}
	return ""
}
