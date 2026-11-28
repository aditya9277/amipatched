package advisory

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"github.com/aditya9277/amipatched/internal/fetch"
)

// Rule D-4: archives are hostile input. Trivy's GHSA-mcj4-mphf-j9ff (June
// 2026) was path traversal through a crafted vulnerability database.
//
// We never extract to disk. A downloaded zip is streamed to a private temp
// file (0600, removed afterwards) and read entry by entry in memory, with
// caps on entry count, entry size, total size and compression ratio. Entry
// names with "..", absolute paths, backslashes or symlink modes reject the
// whole archive: a genuine OSV dump never contains them.

// zipLimits bounds what we are willing to read from one archive.
type zipLimits struct {
	MaxEntries    int   // number of entries in the central directory
	MaxEntryBytes int64 // uncompressed size of one entry; larger entries are skipped
	MaxTotalBytes int64 // uncompressed bytes read in total
	MaxRatio      int64 // total uncompressed / compressed archive size
}

// dumpLimits fit every OSV dump measured on 2026-10-26 (the biggest record
// is ~30 KB; npm all.zip has ~230k entries) with a wide margin.
var dumpLimits = zipLimits{
	MaxEntries:    2_000_000,
	MaxEntryBytes: 8 << 20,
	MaxTotalBytes: 32 << 30,
	MaxRatio:      100,
}

// zipStats reports what eachZipJSON saw.
type zipStats struct {
	Entries   int // JSON entries handed to the callback
	Oversized int // entries skipped for exceeding MaxEntryBytes
}

// errHostileArchive marks an archive we refuse to read.
var errHostileArchive = errors.New("refusing suspicious archive")

// downloadToTemp streams a download into a new private temp file in
// os.TempDir() (CreateTemp uses mode 0600) and returns it rewound, with its
// size. The caller must removeTemp it. Nothing is held in memory, so a
// 209 MB npm dump costs disk, not RAM.
func downloadToTemp(ctx context.Context, fc *fetch.Client, req fetch.Request) (*os.File, int64, *fetch.Response, error) {
	f, err := os.CreateTemp("", "amipatched-dump-*.zip")
	if err != nil {
		return nil, 0, nil, err
	}
	resp, n, err := fc.Download(ctx, req, f)
	if err != nil {
		removeTemp(f)
		return nil, 0, nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		removeTemp(f)
		return nil, 0, nil, err
	}
	return f, n, resp, nil
}

// removeTemp closes and deletes a temp file from downloadToTemp.
func removeTemp(f *os.File) {
	f.Close()
	os.Remove(f.Name())
}

// eachZipJSON calls fn for every *.json entry in the archive, enforcing lim.
// fn errors stop the walk and are returned as-is.
func eachZipJSON(r io.ReaderAt, size int64, lim zipLimits, fn func(name string, data []byte) error) (zipStats, error) {
	var stats zipStats
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return stats, fmt.Errorf("opening archive: %w", err)
	}
	if len(zr.File) > lim.MaxEntries {
		return stats, fmt.Errorf("%w: %d entries (limit %d)", errHostileArchive, len(zr.File), lim.MaxEntries)
	}
	maxTotal := lim.MaxTotalBytes
	if byRatio := size * lim.MaxRatio; size > 0 && byRatio < maxTotal {
		maxTotal = byRatio
	}
	var total int64
	for _, f := range zr.File {
		if err := checkEntryName(f); err != nil {
			return stats, err
		}
		if f.FileInfo().IsDir() || !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		// The header size can lie, so we check it and also cap the read.
		if f.UncompressedSize64 > uint64(lim.MaxEntryBytes) {
			stats.Oversized++
			continue
		}
		data, err := readEntry(f, lim.MaxEntryBytes)
		if errors.Is(err, errEntryTooBig) {
			stats.Oversized++
			continue
		}
		if err != nil {
			return stats, fmt.Errorf("reading %s: %w", f.Name, err)
		}
		total += int64(len(data))
		if total > maxTotal {
			return stats, fmt.Errorf("%w: expands beyond %d bytes (possible zip bomb)", errHostileArchive, maxTotal)
		}
		stats.Entries++
		if err := fn(f.Name, data); err != nil {
			return stats, err
		}
	}
	return stats, nil
}

// checkEntryName rejects traversal tricks and links.
func checkEntryName(f *zip.File) error {
	name := f.Name
	switch {
	// Colons are allowed (Red Hat IDs look like "RHSA-2024:0001"), but not
	// a Windows drive prefix such as "C:".
	case name == "", strings.Contains(name, "\\"), strings.HasPrefix(name, "/"),
		len(name) >= 2 && name[1] == ':', strings.ContainsRune(name, 0):
		return fmt.Errorf("%w: entry name %q", errHostileArchive, truncate(name, 60))
	}
	for _, part := range strings.Split(name, "/") {
		if part == ".." {
			return fmt.Errorf("%w: entry name %q", errHostileArchive, truncate(name, 60))
		}
	}
	if path.Clean(name) != strings.TrimSuffix(name, "/") {
		return fmt.Errorf("%w: entry name %q", errHostileArchive, truncate(name, 60))
	}
	if !f.Mode().IsRegular() && !f.Mode().IsDir() {
		return fmt.Errorf("%w: entry %q is not a regular file", errHostileArchive, truncate(name, 60))
	}
	return nil
}

var errEntryTooBig = errors.New("entry too big")

// readEntry reads one entry, refusing more than max bytes.
func readEntry(f *zip.File, max int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, errEntryTooBig
	}
	return data, nil
}
