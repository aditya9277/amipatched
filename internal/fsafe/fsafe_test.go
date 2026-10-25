package fsafe

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"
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

func TestIsDenied(t *testing.T) {
	home := "/home/u"
	denied := []string{
		"/home/u/.ssh/id_ed25519", "/home/u/.ssh", "/home/u/.aws/credentials",
		"/home/u/.config/gcloud/application_default_credentials.json",
		"/home/u/code/app/.env", "/home/u/code/app/.env.production",
		"/home/u/code/app/../../.ssh/config", // traversal is cleaned first
		"/home/u/.kube/config", "/home/u/Library/Keychains/login.keychain-db",
		"/somewhere/else/id_rsa",
	}
	for _, p := range denied {
		if !IsDenied(home, p) {
			t.Errorf("expected denied: %s", p)
		}
	}
	allowed := []string{"/home/u/code/app/package-lock.json", "/home/u/.nvm/versions/node/v20.1.0/include/node/node_version.h", "/home/u/code/app/.envrc.example2"}
	for _, p := range allowed {
		if IsDenied(home, p) {
			t.Errorf("expected allowed: %s", p)
		}
	}
}

func TestWalkConfinesSymlinksAndSkips(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on windows")
	}
	home := t.TempDir()
	root := filepath.Join(home, "code")
	outside := filepath.Join(home, "outside")
	write(t, filepath.Join(root, "app", "package.json"), "{}")
	write(t, filepath.Join(root, "app", "node_modules", "x", "package.json"), "{}")
	write(t, filepath.Join(root, "app", ".env"), "SECRET=1")
	write(t, filepath.Join(outside, "secret.txt"), "nope")
	if err := os.Symlink(outside, filepath.Join(root, "app", "escape")); err != nil {
		t.Fatal(err)
	}
	var files, links []string
	err := Walk(home, root, DefaultLimits, func(e Entry) error {
		switch {
		case e.Info.Mode()&os.ModeSymlink != 0:
			links = append(links, e.Rel)
		case e.Info.Mode().IsRegular():
			files = append(files, e.Rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	if len(files) != 1 || files[0] != filepath.Join("app", "package.json") {
		t.Fatalf("files = %v (node_modules and .env must be skipped)", files)
	}
	if len(links) != 1 {
		t.Fatalf("symlink should be reported once and not followed: %v", links)
	}
}

func TestWalkEntryLimit(t *testing.T) {
	home := t.TempDir()
	for i := 0; i < 20; i++ {
		write(t, filepath.Join(home, "r", "d", string(rune('a'+i))), "x")
	}
	err := Walk(home, filepath.Join(home, "r"), Limits{MaxEntries: 5}, func(Entry) error { return nil })
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("want ErrLimit, got %v", err)
	}
}

func TestReadFile(t *testing.T) {
	home := t.TempDir()
	p := filepath.Join(home, "a.json")
	write(t, p, `{"a":1}`)
	b, err := ReadFile(home, p, 100)
	if err != nil || string(b) != `{"a":1}` {
		t.Fatalf("read: %q %v", b, err)
	}
	if _, err := ReadFile(home, p, 3); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
	env := filepath.Join(home, "proj", ".env")
	write(t, env, "TOKEN=x")
	if _, err := ReadFile(home, env, 100); !errors.Is(err, ErrDenied) {
		t.Fatalf("want ErrDenied for .env, got %v", err)
	}
	if runtime.GOOS != "windows" {
		target := filepath.Join(home, "outside.txt")
		write(t, target, "x")
		link := filepath.Join(home, "proj", "link.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadFile(home, link, 100); err == nil {
			t.Fatal("symlink escaping its directory must not be readable")
		}
	}
}

func TestResolveLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	dir := t.TempDir()
	real := filepath.Join(dir, "versions", "20.1.0", "bin", "node")
	write(t, real, "")
	link := filepath.Join(dir, "bin", "node")
	os.MkdirAll(filepath.Dir(link), 0o755)
	if err := os.Symlink("../versions/20.1.0/bin/node", link); err != nil {
		t.Fatal(err)
	}
	got, err := ResolveLink(link, 10)
	if err != nil || got != real {
		t.Fatalf("got %q %v want %q", got, err, real)
	}
}

func TestReadFileSymlinkToDeniedFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	home := t.TempDir()
	write(t, filepath.Join(home, ".aws", "credentials"), "aws_secret_access_key=x")
	if err := os.Symlink(filepath.Join(".aws", "credentials"), filepath.Join(home, ".npmrc")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(home, filepath.Join(home, ".npmrc"), 1000); !errors.Is(err, ErrDenied) {
		t.Fatalf("symlink to a denied file must be refused, got %v", err)
	}
}

func TestIsDeniedIgnoresCaseOnCaseInsensitiveDisks(t *testing.T) {
	if !caseInsensitiveFS() {
		t.Skip("case-sensitive platform")
	}
	if !IsDenied("/Users/me", "/users/me/.SSH/id_ed25519") || !IsDenied("/Users/me", "/USERS/ME/.Aws/config") {
		t.Fatal("case variants of denied paths must be denied")
	}
}
