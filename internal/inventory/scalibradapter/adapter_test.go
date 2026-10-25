package scalibradapter

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/amipatched/amipatched/internal/fsafe"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestGuardedFS(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "proj")
	write(t, filepath.Join(root, "go.sum"), "ok")
	write(t, filepath.Join(root, ".env"), "SECRET=1")
	write(t, filepath.Join(root, "big.txt"), string(make([]byte, 2048)))
	write(t, filepath.Join(home, "outside.txt"), "outside")
	if err := os.Symlink(filepath.Join(root, ".env"), filepath.Join(root, "innocent.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "outside.txt"), filepath.Join(root, "escape.txt")); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		allowLinks bool
		path       string
		wantErr    error // nil means the open must succeed
	}{
		{"regular file", false, "go.sum", nil},
		{".env is denied", false, ".env", fsafe.ErrDenied},
		{"link to .env refused", false, "innocent.txt", errSymlink},
		{"link outside refused", false, "escape.txt", errSymlink},
		{"link outside unreachable even when links allowed", true, "escape.txt", errAny},
		{"parent traversal invalid", false, "../outside.txt", fs.ErrInvalid},
		{"over size cap", false, "big.txt", fsafe.ErrTooLarge},
		{"missing file", false, "nope", fs.ErrNotExist},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g, err := newGuardedFS(home, root, 1024, tc.allowLinks)
			if err != nil {
				t.Fatal(err)
			}
			defer g.close()
			f, err := g.Open(tc.path)
			if f != nil {
				f.Close()
			}
			switch {
			case tc.wantErr == nil && err != nil:
				t.Errorf("unexpected error %v", err)
			case tc.wantErr == errAny && err == nil:
				t.Error("expected an error")
			case tc.wantErr != nil && tc.wantErr != errAny && !errors.Is(err, tc.wantErr):
				t.Errorf("error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

var errAny = errors.New("any error")

func TestRunExtractsLockfile(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "proj")
	write(t, filepath.Join(root, "composer.lock"), `{"packages": [{"name": "monolog/monolog", "version": "3.5.0"}]}`)
	pkgs, warns, err := Run(context.Background(), Request{Home: home, Root: root, Files: []File{{Path: filepath.Join(root, "composer.lock"), Extractor: ComposerLock}}})
	if err != nil || len(warns) != 0 {
		t.Fatalf("err %v warns %v", err, warns)
	}
	if len(pkgs) != 1 {
		t.Fatalf("pkgs = %+v", pkgs)
	}
	p := pkgs[0]
	if p.Name != "monolog/monolog" || p.Version != "3.5.0" || p.Ecosystem != "Packagist" || p.Location != filepath.Join(root, "composer.lock") || p.Extractor != ComposerLock {
		t.Errorf("package = %+v", p)
	}
}

func TestRunRejects(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "proj")
	write(t, filepath.Join(root, "a.lock"), "x")
	tests := []struct {
		name string
		req  Request
	}{
		{"unknown extractor", Request{Home: home, Root: root, Files: []File{{Path: filepath.Join(root, "a.lock"), Extractor: "secrets/awsaccesskey"}}}},
		{"file outside root", Request{Home: home, Root: root, Files: []File{{Path: filepath.Join(home, "x.lock"), Extractor: NPMLock}}}},
		{"relative root", Request{Home: home, Root: "proj", Files: []File{{Path: "proj/a.lock", Extractor: NPMLock}}}},
	}
	for _, tc := range tests {
		if _, _, err := Run(context.Background(), tc.req); err == nil {
			t.Errorf("%s: expected an error", tc.name)
		}
	}
}

func TestSplitSourceRPM(t *testing.T) {
	tests := []struct{ in, name, ver string }{
		{"openssl-3.0.7-27.el9.src.rpm", "openssl", "3.0.7-27.el9"},
		{"python3-pip-21.3.1-1.fc36.src.rpm", "python3-pip", "21.3.1-1.fc36"},
		{"bad", "", ""},
	}
	for _, tc := range tests {
		if n, v := splitSourceRPM(tc.in); n != tc.name || v != tc.ver {
			t.Errorf("%s: got %q %q", tc.in, n, v)
		}
	}
}
