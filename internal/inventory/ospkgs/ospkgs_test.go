package ospkgs

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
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

const dpkgStatus = `Package: openssl
Status: install ok installed
Architecture: amd64
Version: 3.0.2-0ubuntu1.15

Package: libssl3
Status: install ok installed
Architecture: amd64
Source: openssl (3.0.2-0ubuntu1.15)
Version: 3.0.2-0ubuntu1.15

Package: old-thing
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0
`

func TestLinuxDpkg(t *testing.T) {
	tests := []struct {
		name    string
		hostEco string
		wantEco string
	}{
		{"host ecosystem wins", "Ubuntu:22.04:LTS", "Ubuntu:22.04:LTS"},
		{"falls back to SCALIBR's", "", "Ubuntu:22.04"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sys := t.TempDir()
			write(t, filepath.Join(sys, "var/lib/dpkg/status"), dpkgStatus)
			write(t, filepath.Join(sys, "usr/lib/os-release"), "ID=ubuntu\nVERSION_ID=\"22.04\"\nVERSION_CODENAME=jammy\n")
			// /etc/os-release is usually a link into /usr/lib; SystemRoot mode must follow it.
			if err := os.MkdirAll(filepath.Join(sys, "etc"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("../usr/lib/os-release", filepath.Join(sys, "etc/os-release")); err != nil {
				t.Fatal(err)
			}

			env := invenv.Env{Home: filepath.Join(sys, "home"), GOOS: "linux", Root: sys}
			res := Discover(context.Background(), env, model.HostInfo{OSVEcosystem: tc.hostEco})
			got := map[string]model.Item{}
			for _, it := range res.Items {
				got[it.Name] = it
			}
			if len(got) != 2 {
				t.Fatalf("items = %+v warnings %v", res.Items, res.Warnings)
			}
			lib := got["libssl3"]
			if lib.Kind != model.KindOSPackage || lib.Manager != "dpkg" || lib.Ecosystem != tc.wantEco ||
				lib.Meta["source_name"] != "openssl" || lib.Meta["source_version"] != "3.0.2-0ubuntu1.15" {
				t.Errorf("libssl3 = %+v", lib)
			}
			if o := got["openssl"]; o.Meta["source_name"] != "openssl" || o.Meta["source_version"] != o.Version {
				t.Errorf("openssl source defaults = %+v", o.Meta)
			}
		})
	}
}

func TestDarwinHasNoOSPackages(t *testing.T) {
	res := Discover(context.Background(), invenv.Env{GOOS: "darwin", Root: t.TempDir()}, model.HostInfo{})
	if len(res.Items) != 0 || len(res.Warnings) != 0 {
		t.Errorf("got %+v", res)
	}
}
