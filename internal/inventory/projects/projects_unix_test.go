//go:build !windows

package projects

import (
	"context"
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/amipatched/amipatched/internal/fsafe"
)

// TestEnvFileNeverOpened makes .env a FIFO: opening a FIFO for reading blocks
// until a writer appears, so if anything in discovery (our code or a SCALIBR
// extractor) opened it, Discover would hang and this test would time out.
func TestEnvFileNeverOpened(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "code")
	writeTree(t, root, map[string]string{
		"app/package.json":       `{"name": "app"}`,
		"app/package-lock.json":  packageLockV3,
		"app/docker-compose.yml": "services:\n  db:\n    image: \"postgres:${PG_VERSION}\"\n    env_file: .env\n",
		"app/Dockerfile":         "FROM node:20\n",
	})
	envFile := filepath.Join(root, "app", ".env")
	if err := syscall.Mkfifo(envFile, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}

	done := make(chan Result, 1)
	go func() {
		done <- Discover(context.Background(), testEnv(home), Options{Roots: []string{root}, Packages: true, ContainerRefs: true})
	}()
	select {
	case res := <-done:
		if len(res.Projects) != 1 {
			t.Errorf("projects = %d", len(res.Projects))
		}
		for _, it := range res.Items {
			if it.Location == envFile {
				t.Errorf("item points at .env: %+v", it)
			}
		}
	case <-time.After(20 * time.Second):
		t.Fatal("discovery blocked: something opened the .env FIFO")
	}

	if _, err := fsafe.ReadFile(home, envFile, 1024); !errors.Is(err, fsafe.ErrDenied) {
		t.Errorf("fsafe.ReadFile(.env) error = %v, want ErrDenied", err)
	}
}
