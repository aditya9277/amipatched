package ioc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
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

func TestCheckSitePackages(t *testing.T) {
	tests := []struct {
		name        string
		files       map[string]string
		wantCodes   []string
		wantUnknown []string
	}{
		{
			name:      "litellm 1.107.0 payload",
			files:     map[string]string{"cook.pth": "import cook\n", "cook.py": "", "litellm-1.107.0.dist-info/METADATA": ""},
			wantCodes: []string{"AMP-2026-0001", "AMP-2026-0001"}, wantUnknown: []string{"cook.pth"},
		},
		{
			name:      "sitecustomize.py alone is not an IoC",
			files:     map[string]string{"sitecustomize.py": "", "requests-2.32.0.dist-info/METADATA": ""},
			wantCodes: nil,
		},
		{
			name:      "sitecustomize.py next to litellm is",
			files:     map[string]string{"sitecustomize.py": "", "litellm-1.107.0.dist-info/METADATA": ""},
			wantCodes: []string{"AMP-2026-0001"},
		},
		{
			name: "benign .pth files",
			files: map[string]string{
				"distutils-precedence.pth":         "import os; var = 1\n",
				"__editable__.mypkg-0.1.pth":       "import __editable___mypkg_finder\n",
				"google_auth-2.0-py3.12-nspkg.pth": "import sys, types\n",
				"paths.pth":                        "/opt/lib\n# importlib is fine in a comment\n",
			},
		},
		{
			name:        "unknown code hook",
			files:       map[string]string{"zzz.pth": "import\tbase64\n"},
			wantUnknown: []string{"zzz.pth"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			site := filepath.Join(home, "venv", "lib", "python3.12", "site-packages")
			for rel, content := range tc.files {
				write(t, filepath.Join(site, rel), content)
			}
			rep := CheckSitePackages(invenv.Env{Home: home}, site)
			var codes []string
			for _, o := range rep.Observations {
				codes = append(codes, o.Code)
				if o.Kind != model.ObsIoC || o.Impact != model.ImpactHigh || !strings.HasPrefix(o.Detail, "Found ") {
					t.Errorf("observation = %+v", o)
				}
			}
			if strings.Join(codes, ",") != strings.Join(tc.wantCodes, ",") {
				t.Errorf("codes = %v, want %v", codes, tc.wantCodes)
			}
			if strings.Join(rep.UnknownPth, ",") != strings.Join(tc.wantUnknown, ",") {
				t.Errorf("unknown pth = %v, want %v", rep.UnknownPth, tc.wantUnknown)
			}
			if (len(tc.wantUnknown) > 0) != (len(rep.Warnings) > 0) {
				t.Errorf("warnings = %v", rep.Warnings)
			}
		})
	}
}

func TestSweep(t *testing.T) {
	home := t.TempDir()
	sys := filepath.Join(home, "sysroot")
	env := invenv.Env{Home: home, Root: sys}
	write(t, filepath.Join(home, ".local/share/uv/tools/proxy/lib/python3.12/site-packages/litellm_init.pth"), "import x\n")
	write(t, filepath.Join(sys, "/opt/homebrew/lib/python3.13/site-packages/ok.pth"), "/a\n")
	write(t, filepath.Join(sys, "/tmp/remote_code_loader.lock"), "")

	dirs := GlobalSitePackages(env)
	if len(dirs) != 2 {
		t.Fatalf("site dirs = %v", dirs)
	}
	res := Sweep(env)
	got := map[string]bool{}
	for _, o := range res.Observations {
		got[o.Code+" "+filepath.Base(o.Evidence[0].Path)] = true
	}
	for _, want := range []string{"AMP-2026-0003 litellm_init.pth", "AMP-2026-0001 remote_code_loader.lock"} {
		if !got[want] {
			t.Errorf("missing %q in %v", want, got)
		}
	}
	if len(res.Warnings) != 1 {
		t.Errorf("warnings = %v", res.Warnings)
	}
}
