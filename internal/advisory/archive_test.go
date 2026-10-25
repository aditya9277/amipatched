package advisory

import (
	"archive/zip"
	"bytes"
	"errors"
	"io/fs"
	"strings"
	"testing"
)

// zipOf builds an in-memory archive. Entries named "link:..." become symlinks.
func zipOf(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		hdr := &zip.FileHeader{Name: name, Method: zip.Deflate}
		if target, ok := strings.CutPrefix(name, "link:"); ok {
			hdr.Name = target
			hdr.SetMode(fs.ModeSymlink | 0o777)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestEachZipJSONRejectsHostileArchives(t *testing.T) {
	tests := []struct {
		name    string
		entries map[string]string
	}{
		{"parent traversal", map[string]string{"../evil.json": "{}"}},
		{"nested traversal", map[string]string{"a/../../evil.json": "{}"}},
		{"absolute path", map[string]string{"/etc/evil.json": "{}"}},
		{"backslash", map[string]string{`a\..\evil.json`: "{}"}},
		{"drive letter", map[string]string{"C:evil.json": "{}"}},
		{"symlink", map[string]string{"link:x.json": "/etc/passwd"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := zipOf(t, tt.entries)
			_, err := eachZipJSON(bytes.NewReader(data), int64(len(data)), dumpLimits, func(string, []byte) error {
				t.Fatal("callback must not run for a hostile archive")
				return nil
			})
			if !errors.Is(err, errHostileArchive) {
				t.Fatalf("want errHostileArchive, got %v", err)
			}
		})
	}
}

func TestEachZipJSONLimits(t *testing.T) {
	big := strings.Repeat("a", 2000)
	data := zipOf(t, map[string]string{
		"ok.json":           `{"id":"A"}`,
		"RHSA-2024:01.json": `{"id":"B"}`, // colons are fine (Red Hat IDs)
		"readme.txt":        "ignored",
		"dir/":              "",
		"big.json":          big,
	})
	lim := zipLimits{MaxEntries: 10, MaxEntryBytes: 1000, MaxTotalBytes: 1 << 20, MaxRatio: 100}
	var names []string
	stats, err := eachZipJSON(bytes.NewReader(data), int64(len(data)), lim, func(name string, b []byte) error {
		names = append(names, name)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Entries != 2 || stats.Oversized != 1 || len(names) != 2 {
		t.Fatalf("stats %+v names %v", stats, names)
	}

	// Too many entries.
	lim.MaxEntries = 2
	if _, err := eachZipJSON(bytes.NewReader(data), int64(len(data)), lim, func(string, []byte) error { return nil }); !errors.Is(err, errHostileArchive) {
		t.Fatalf("entry cap: %v", err)
	}

	// Compression-ratio bomb: 1 MB of zeros compresses to ~1 KB.
	bomb := zipOf(t, map[string]string{"bomb.json": strings.Repeat("0", 1<<20)})
	lim = zipLimits{MaxEntries: 10, MaxEntryBytes: 8 << 20, MaxTotalBytes: 1 << 30, MaxRatio: 100}
	if _, err := eachZipJSON(bytes.NewReader(bomb), int64(len(bomb)), lim, func(string, []byte) error { return nil }); !errors.Is(err, errHostileArchive) {
		t.Fatalf("ratio cap: %v", err)
	}
}
