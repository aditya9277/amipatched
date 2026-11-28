package hostinfo

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
)

const macPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>BuildID</key>
	<string>ABC123</string>
	<key>ProductBuildVersion</key>
	<string>25F71</string>
	<key>ProductName</key>
	<string>macOS</string>
	<key>ProductVersion</key>
	<string>26.5</string>
</dict>
</plist>
`

// writeFile creates path under root with content.
func writeFile(t *testing.T, root, path, content string) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fakeEnv replaces getenv and hostname for the duration of a test.
func fakeEnv(t *testing.T, vars map[string]string) {
	t.Helper()
	oldEnv, oldHost := getenv, hostname
	getenv = func(k string) string { return vars[k] }
	hostname = func() (string, error) { return "student-laptop", nil }
	t.Cleanup(func() { getenv, hostname = oldEnv, oldHost })
}

func TestDetect(t *testing.T) {
	tests := []struct {
		name          string
		goos          string
		files         map[string]string
		wantDistro    string
		wantVersion   string
		wantEcosystem string
		wantItemName  string
		wantEvidence  string // path relative to root, "" for none
	}{
		{
			name:         "macos plist",
			goos:         "darwin",
			files:        map[string]string{macVersionPlist: macPlist},
			wantDistro:   "macos",
			wantVersion:  "26.5",
			wantItemName: "macos",
			wantEvidence: macVersionPlist,
		},
		{
			name:          "ubuntu 22.04 is LTS",
			goos:          "linux",
			files:         map[string]string{etcOSRelease: "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"22.04\"\n"},
			wantDistro:    "ubuntu",
			wantVersion:   "22.04",
			wantEcosystem: "Ubuntu:22.04:LTS",
			wantItemName:  "ubuntu",
			wantEvidence:  etcOSRelease,
		},
		{
			name:          "ubuntu 24.10 is not LTS",
			goos:          "linux",
			files:         map[string]string{etcOSRelease: "ID=ubuntu\nVERSION_ID=\"24.10\"\n"},
			wantDistro:    "ubuntu",
			wantVersion:   "24.10",
			wantEcosystem: "Ubuntu:24.10",
			wantItemName:  "ubuntu",
			wantEvidence:  etcOSRelease,
		},
		{
			name:          "debian 12 from /usr/lib fallback",
			goos:          "linux",
			files:         map[string]string{usrOSRelease: "# comment\nID=debian\nVERSION_ID='12'\n"},
			wantDistro:    "debian",
			wantVersion:   "12",
			wantEcosystem: "Debian:12",
			wantItemName:  "debian",
			wantEvidence:  usrOSRelease,
		},
		{
			name:          "alpine keeps major.minor with v prefix",
			goos:          "linux",
			files:         map[string]string{etcOSRelease: "ID=alpine\nVERSION_ID=3.20.3\n"},
			wantDistro:    "alpine",
			wantVersion:   "3.20.3",
			wantEcosystem: "Alpine:v3.20",
			wantItemName:  "alpine",
			wantEvidence:  etcOSRelease,
		},
		{
			name:          "rocky uses major release",
			goos:          "linux",
			files:         map[string]string{etcOSRelease: "ID=\"rocky\"\nVERSION_ID=\"9.4\"\n"},
			wantDistro:    "rocky",
			wantVersion:   "9.4",
			wantEcosystem: "Rocky Linux:9",
			wantItemName:  "rocky",
			wantEvidence:  etcOSRelease,
		},
		{
			name:         "fedora has no OSV ecosystem",
			goos:         "linux",
			files:        map[string]string{etcOSRelease: "ID=fedora\nVERSION_ID=41\n"},
			wantDistro:   "fedora",
			wantVersion:  "41",
			wantItemName: "fedora",
			wantEvidence: etcOSRelease,
		},
		{
			name:         "linux without os-release",
			goos:         "linux",
			wantItemName: "linux",
		},
		{
			name:         "macos without plist",
			goos:         "darwin",
			wantDistro:   "macos",
			wantItemName: "macos",
		},
		{
			name:         "windows",
			goos:         "windows",
			wantDistro:   "windows",
			wantItemName: "windows",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fakeEnv(t, map[string]string{"DISPLAY": ":0"})
			root := t.TempDir()
			for p, c := range tc.files {
				writeFile(t, root, p, c)
			}
			env := invenv.Env{Home: t.TempDir(), Root: root, GOOS: tc.goos}
			h := Detect(env)
			if h.OS != tc.goos || h.Distro != tc.wantDistro || h.DistroVersion != tc.wantVersion || h.OSVEcosystem != tc.wantEcosystem {
				t.Fatalf("Detect = %+v, want distro %q version %q ecosystem %q", h, tc.wantDistro, tc.wantVersion, tc.wantEcosystem)
			}
			item := OSItem(env, h)
			if item.Kind != model.KindOS || item.Name != tc.wantItemName || item.Version != tc.wantVersion || item.ID == "" {
				t.Fatalf("OSItem = %+v", item)
			}
			if tc.wantEvidence == "" {
				if item.Confidence != model.Likely || item.Location != "" {
					t.Errorf("want Likely with no location, got %q at %q", item.Confidence, item.Location)
				}
				return
			}
			wantPath := filepath.Join(root, filepath.FromSlash(tc.wantEvidence))
			if item.Confidence != model.Confirmed || item.Location != wantPath || item.Evidence[0].Path != wantPath {
				t.Errorf("evidence = %q %+v, want Confirmed at %q", item.Confidence, item.Evidence, wantPath)
			}
			if item.Meta["osv_ecosystem"] != tc.wantEcosystem {
				t.Errorf("meta osv_ecosystem = %q", item.Meta["osv_ecosystem"])
			}
		})
	}
}

func TestOSVEcosystem(t *testing.T) {
	tests := []struct{ id, version, want string }{
		{"ubuntu", "20.04", "Ubuntu:20.04:LTS"},
		{"ubuntu", "23.04", "Ubuntu:23.04"},
		{"ubuntu", "", ""},
		{"debian", "", ""},
		{"alpine", "3", ""},
		{"almalinux", "9.3", "AlmaLinux:9"},
		{"rhel", "9.4", "Red Hat"},
		{"mageia", "9", "Mageia:9"},
		{"azurelinux", "3.0", "Azure Linux:3"},
		{"wolfi", "20230201", "Wolfi"},
		{"opensuse-leap", "15.5", "openSUSE:Leap 15.5"},
		{"opensuse-tumbleweed", "20261020", "openSUSE:Tumbleweed"},
		{"arch", "", ""},
	}
	for _, tc := range tests {
		if got := osvEcosystem(tc.id, tc.version); got != tc.want {
			t.Errorf("osvEcosystem(%q, %q) = %q, want %q", tc.id, tc.version, got, tc.want)
		}
	}
}

func TestHeadless(t *testing.T) {
	tests := []struct {
		name string
		goos string
		vars map[string]string
		want bool
	}{
		{"linux without display", "linux", nil, true},
		{"linux with X11", "linux", map[string]string{"DISPLAY": ":0"}, false},
		{"linux with wayland", "linux", map[string]string{"WAYLAND_DISPLAY": "wayland-0"}, false},
		{"linux desktop over ssh", "linux", map[string]string{"DISPLAY": ":0", "SSH_CONNECTION": "1.2.3.4 5 6.7.8.9 22"}, true},
		{"mac local", "darwin", nil, false},
		{"mac over ssh tty", "darwin", map[string]string{"SSH_TTY": "/dev/ttys001"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fakeEnv(t, tc.vars)
			env := invenv.Env{Home: t.TempDir(), Root: t.TempDir(), GOOS: tc.goos}
			if got := Detect(env).Headless; got != tc.want {
				t.Errorf("Headless = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestHostHash(t *testing.T) {
	fakeEnv(t, nil)
	env := invenv.Env{Home: t.TempDir(), Root: t.TempDir(), GOOS: "darwin"}
	a, b := Detect(env).HostHash, Detect(env).HostHash
	if len(a) != 12 || a != b {
		t.Fatalf("HostHash %q / %q: want stable 12 hex chars", a, b)
	}
	if a == "student-laptop"[:12] {
		t.Fatal("hostname stored in clear")
	}
	hostname = func() (string, error) { return "", errors.New("no hostname") }
	if h := Detect(env).HostHash; h != "" {
		t.Errorf("HostHash without hostname = %q, want empty", h)
	}
}
