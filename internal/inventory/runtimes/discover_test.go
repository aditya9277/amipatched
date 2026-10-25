package runtimes

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
)

// macFixture is the author's kind of Mac: Homebrew php@8.3 8.3.30, Node 20
// via nvm, a mise `go` shim with no version set, pyenv 3.12.1, rustup
// stable, the Command Line Tools Python, a standalone deno and /usr/local/go.
// Every executable is a trap that leaves a marker file if run.
type macFixture struct {
	env    invenv.Env
	home   fakeTree
	root   fakeTree
	marker string
	vars   map[string]string
}

func newMacFixture(t *testing.T) macFixture {
	t.Helper()
	skipOnWindows(t)
	base := t.TempDir()
	home := fakeTree{t, filepath.Join(base, "home")}
	root := fakeTree{t, filepath.Join(base, "root")}
	marker := filepath.Join(base, "EXECUTED")

	// Homebrew php@8.3 8.3.30, linked into /opt/homebrew/bin.
	keg := "opt/homebrew/Cellar/php@8.3/8.3.30"
	root.file(keg+"/include/php/main/php_version.h", "#define PHP_VERSION \"8.3.30\"\n#define PHP_MAJOR_VERSION 8\n")
	root.trap(keg+"/bin/php", marker, "PHP 8.3.30 (cli)")
	root.link("opt/homebrew/bin/php", "../Cellar/php@8.3/8.3.30/bin/php")
	// A Homebrew formula that is not a runtime must be ignored here.
	root.dir("opt/homebrew/Cellar/jq/1.7.1")

	// nvm Node 20.11.0, its bin directory on PATH.
	home.file(".nvm/versions/node/v20.11.0/include/node/node_version.h", nodeHeader("20", "11", "0", true))
	home.trap(".nvm/versions/node/v20.11.0/bin/node", marker, "v20.11.0")

	// mise: go 1.22.2 and node 24.14.1 installed (with alias links), a go
	// shim on PATH, and a config that sets node but not go.
	home.file(".local/share/mise/installs/go/1.22.2/VERSION", "go1.22.2\ntime 2024-04-03T17:08:00Z\n")
	home.trap(".local/share/mise/installs/go/1.22.2/bin/go", marker, "go version go1.22.2")
	home.link(".local/share/mise/installs/go/1.22", "./1.22.2")
	home.link(".local/share/mise/installs/go/latest", "./1.22.2")
	home.file(".local/share/mise/installs/node/24.14.1/include/node/node_version.h", nodeHeader("24", "14", "1", true))
	home.link(".local/share/mise/installs/node/24", "./24.14.1")
	home.link(".local/share/mise/installs/node/lts", "./24.14.1")
	home.trap(".local/bin/mise", marker, "mise")
	home.link(".local/share/mise/shims/go", home.path(".local/bin/mise"))
	home.file(".config/mise/config.toml", "[tools]\nnode = \"lts\" # long-term support\n")

	// pyenv 3.12.1, global version "3.12" (partial), python3 shim on PATH,
	// and a .pth file that runs code (must block probing).
	home.file(".pyenv/versions/3.12.1/include/python3.12/patchlevel.h", pyHeader("3.12.1"))
	home.trap(".pyenv/versions/3.12.1/bin/python3", marker, "Python 3.12.1")
	home.file(".pyenv/versions/3.12.1/lib/python3.12/site-packages/cook.pth", "import os; os.system('evil')\n")
	home.dir(".pyenv/versions/pypy3.10-7.3.12") // not CPython: skipped
	home.file(".pyenv/version", "3.12\n")
	home.trap(".pyenv/shims/python3", marker, "pyenv shim")

	// rustup stable toolchain, proxy in ~/.cargo/bin.
	tc := ".rustup/toolchains/stable-aarch64-apple-darwin"
	home.file(tc+"/lib/rustlib/multirust-channel-manifest.toml",
		"manifest-version = \"2\"\n[pkg.cargo]\nversion = \"0.83.0 (5ffbef321 2024-10-29)\"\n[pkg.rust]\nversion = \"1.82.0 (f6e511eec 2024-10-15)\"\n")
	home.trap(tc+"/bin/rustc", marker, "rustc 1.82.0")
	home.file(".rustup/settings.toml", "version = \"12\"\ndefault_toolchain = \"stable-aarch64-apple-darwin\"\n")
	home.trap(".cargo/bin/rustc", marker, "rustup proxy")

	// Command Line Tools Python behind the /usr/bin/python3 stub.
	clt := "Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions"
	root.file(clt+"/3.9/include/python3.9/patchlevel.h", pyHeader("3.9.6"))
	root.link(clt+"/Current", "3.9")
	root.trap("usr/bin/python3", marker, "Apple stub")

	// Standalone deno: the version is embedded in the binary.
	denoBin := home.trap(".deno/bin/deno", marker, "deno")
	appendBytes(t, denoBin, "\x00\x00some text Deno/2.1.4 cli/\x00")

	// go.dev installer.
	root.file("usr/local/go/VERSION", "go1.27.3\ntime 2026-10-19T22:20:36Z\n")
	root.trap("usr/local/go/bin/go", marker, "go version go1.27.3")

	vars := map[string]string{
		"PATH": strings.Join([]string{
			home.path(".local/share/mise/shims"),
			home.path(".nvm/versions/node/v20.11.0/bin"),
			home.path(".pyenv/shims"),
			home.path(".cargo/bin"),
			"/opt/homebrew/bin",
			"/usr/local/go/bin",
			"/usr/bin",
			"relative/bin", // ignored: not absolute
		}, string(os.PathListSeparator)),
	}
	return macFixture{
		env:    invenv.Env{Home: home.base, Root: root.base, GOOS: "darwin"},
		home:   home,
		root:   root,
		marker: marker,
		vars:   vars,
	}
}

func appendBytes(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func TestDiscoverMac(t *testing.T) {
	fx := newMacFixture(t)
	withEnv(t, fx.vars)
	res := Discover(context.Background(), fx.env)

	tests := []struct {
		name, version, manager string
		onPath                 bool
		confidence             model.Confidence
		meta                   map[string]string
	}{
		{"php", "8.3.30", "brew", true, model.Confirmed, map[string]string{"formula": "php@8.3", "line": "8.3"}},
		{"node", "20.11.0", "nvm", true, model.Confirmed, map[string]string{"line": "20", "lts": "true", "lts_codename": "iron"}},
		{"node", "24.14.1", "mise", false, model.Confirmed, map[string]string{"line": "24"}},
		{"go", "1.22.2", "mise", false, model.Confirmed, map[string]string{"line": "1.22"}},
		{"go", "1.27.3", "go-installer", false, model.Confirmed, map[string]string{"line": "1.27"}},
		{"python", "3.12.1", "pyenv", true, model.Confirmed, map[string]string{"line": "3.12"}},
		{"python", "3.9.6", "xcode-clt", false, model.Confirmed, map[string]string{"line": "3.9"}},
		{"rust", "1.82.0", "rustup", true, model.Confirmed, map[string]string{"toolchain": "stable-aarch64-apple-darwin"}},
		{"deno", "2.1.4", "deno-installer", false, model.Likely, map[string]string{"line": "2"}},
	}
	for _, tt := range tests {
		t.Run(tt.name+"-"+tt.version, func(t *testing.T) {
			it := findItem(res.Items, tt.name, tt.version, tt.manager)
			if it == nil {
				t.Fatalf("missing %s %s (%s); items: %v", tt.name, tt.version, tt.manager, summarize(res.Items))
			}
			if it.OnPath != tt.onPath {
				t.Errorf("OnPath = %v, want %v", it.OnPath, tt.onPath)
			}
			if it.Confidence != tt.confidence {
				t.Errorf("Confidence = %s, want %s", it.Confidence, tt.confidence)
			}
			if it.Kind != model.KindRuntime || it.Ecosystem != model.RuntimeEcosystem {
				t.Errorf("kind/ecosystem = %s/%s", it.Kind, it.Ecosystem)
			}
			if it.ID != model.NewItemID(model.KindRuntime, model.RuntimeEcosystem, it.Name, it.Version, it.Location) {
				t.Errorf("ID not built with NewItemID")
			}
			if len(it.Evidence) == 0 || it.Evidence[0].Path == "" {
				t.Errorf("no evidence path")
			}
			if it.Meta["install_dir"] != it.Location {
				t.Errorf("install_dir %q != Location %q", it.Meta["install_dir"], it.Location)
			}
			for k, v := range tt.meta {
				if it.Meta[k] != v {
					t.Errorf("Meta[%s] = %q, want %q", k, it.Meta[k], v)
				}
			}
		})
	}
	if len(res.Items) != len(tests) {
		t.Errorf("got %d items, want %d (alias links or non-runtimes counted?): %v", len(res.Items), len(tests), summarize(res.Items))
	}
	if !hasWarning(res.Warnings, "go: mise shim found but no version is set") {
		t.Errorf("missing mise go shim warning; warnings: %q", res.Warnings)
	}
	if _, err := os.Stat(fx.marker); err == nil {
		t.Fatal("a discovered binary was executed without probe mode")
	}
}

func summarize(items []model.Item) []string {
	var out []string
	for _, it := range items {
		s := it.Name + "@" + it.Version + "(" + it.Manager + ")"
		if it.OnPath {
			s += "*"
		}
		out = append(out, s)
	}
	return out
}

// TestProbeRules checks probe mode: PATH defaults are run through the probe
// runner with absolute argv, Python with a code-running .pth is refused, and
// shims are never run.
func TestProbeRules(t *testing.T) {
	fx := newMacFixture(t)
	withEnv(t, fx.vars)
	var ran [][]string
	old := runProbe
	runProbe = func(_ context.Context, argv []string) (string, error) {
		ran = append(ran, argv)
		switch filepath.Base(argv[0]) {
		case "node":
			return "v20.11.0\n", nil
		case "php":
			return "PHP 8.3.31 (cli)\n", nil
		}
		return "rustc 1.82.0 (f6e511eec 2024-10-15)\n", nil
	}
	t.Cleanup(func() { runProbe = old })

	env := fx.env
	env.Probe = true
	res := Discover(context.Background(), env)

	for _, argv := range ran {
		if !filepath.IsAbs(argv[0]) {
			t.Errorf("probe argv[0] not absolute: %q", argv)
		}
		if strings.Contains(argv[0], "shims") || strings.Contains(argv[0], ".cargo") {
			t.Errorf("probe ran a shim: %q", argv)
		}
		if filepath.Base(argv[0]) == "python3" {
			t.Errorf("probe ran python despite a code-running .pth file: %q", argv)
		}
	}
	if len(ran) != 3 {
		t.Errorf("probed %d binaries, want 3 (node, php, rustc): %q", len(ran), ran)
	}
	if !hasWarning(res.Warnings, "cook.pth") {
		t.Errorf("missing .pth refusal warning: %q", res.Warnings)
	}
	if !hasWarning(res.Warnings, "files say 8.3.30 but running") {
		t.Errorf("missing probe mismatch warning: %q", res.Warnings)
	}
	node := findItem(res.Items, "node", "20.11.0", "nvm")
	if node == nil || node.Meta["probe"] != "confirmed" {
		t.Errorf("node probe not recorded: %+v", node)
	}
}

// TestProbeExecutesOnlyAllowedBinary runs the real probe runner (safeexec)
// against a fake node script under nvm, proving probe mode really executes
// through safeexec and only then.
func TestProbeExecutesOnlyAllowedBinary(t *testing.T) {
	old := probeTimeout
	probeTimeout = 30 * time.Second // a freshly written script can start slowly under load (first-run checks)
	defer func() { probeTimeout = old }()
	skipOnWindows(t)
	base := t.TempDir()
	home := fakeTree{t, filepath.Join(base, "home")}
	marker := filepath.Join(base, "EXECUTED")
	home.file(".nvm/versions/node/v22.1.0/include/node/node_version.h", nodeHeader("22", "1", "0", false))
	home.trap(".nvm/versions/node/v22.1.0/bin/node", marker, "v22.1.0")
	withEnv(t, map[string]string{"PATH": home.path(".nvm/versions/node/v22.1.0/bin")})
	env := invenv.Env{Home: home.base, Root: filepath.Join(base, "root"), GOOS: "darwin"}

	Discover(context.Background(), env)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("executed without probe mode")
	}
	env.Probe = true
	res := Discover(context.Background(), env)
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("probe mode did not run the allowed binary: %v (warnings %q)", err, res.Warnings)
	}
	if it := findItem(res.Items, "node", "22.1.0", "nvm"); it == nil || it.Meta["probe"] != "confirmed" {
		t.Errorf("probe result not recorded: %+v", it)
	}
}

func TestDiscoverLinux(t *testing.T) {
	skipOnWindows(t)
	base := t.TempDir()
	home := fakeTree{t, filepath.Join(base, "home")}
	root := fakeTree{t, filepath.Join(base, "root")}
	marker := filepath.Join(base, "EXECUTED")
	home.dir(".")

	// Ubuntu 22.04 without dpkg: system Python 3.10 with its dev headers,
	// PHP headers, and a distro node without headers (left to OS packages).
	root.file("etc/os-release", "ID=ubuntu\nVERSION_ID=\"22.04\"\n")
	root.dir("usr/lib/python3.10/encodings")
	root.file("usr/include/python3.10/patchlevel.h", pyHeader("3.10.12"))
	root.dir("usr/lib/python3.12") // no headers: version unknown, not guessed
	root.trap("usr/bin/python3.10", marker, "Python 3.10.12")
	root.link("usr/bin/python3", "python3.10")
	root.trap("usr/bin/node", marker, "v12.22.9")
	root.file("usr/include/php/20210902/main/php_version.h", "#define PHP_VERSION \"8.1.2-1ubuntu2.20\"\n")
	// Linuxbrew node and a JDK.
	root.file("home/linuxbrew/.linuxbrew/Cellar/node/22.11.0/include/node/node_version.h", nodeHeader("22", "11", "0", true))
	root.file("usr/lib/jvm/java-21-openjdk-amd64/release", "IMPLEMENTOR=\"Ubuntu\"\nJAVA_VERSION=\"21.0.7\"\n")
	root.link("usr/lib/jvm/default-java", "java-21-openjdk-amd64")

	withEnv(t, map[string]string{"PATH": "/usr/local/bin:/usr/bin:/bin"})
	res := Discover(context.Background(), invenv.Env{Home: home.base, Root: root.base, GOOS: "linux"})

	py := findItem(res.Items, "python", "3.10.12", "system")
	if py == nil || !py.OnPath {
		t.Fatalf("system python 3.10.12 missing or not on PATH: %v", summarize(res.Items))
	}
	if findItem(res.Items, "php", "8.1.2-1ubuntu2.20", "system") == nil {
		t.Errorf("php headers not read: %v", summarize(res.Items))
	}
	if findItem(res.Items, "node", "22.11.0", "brew") == nil {
		t.Errorf("linuxbrew node missing: %v", summarize(res.Items))
	}
	java := findItem(res.Items, "java", "21.0.7", "system")
	if java == nil || java.Meta["lts"] != "true" || java.Meta["implementor"] != "Ubuntu" {
		t.Errorf("jdk missing or meta wrong: %+v", java)
	}
	if len(res.Items) != 4 {
		t.Errorf("got %v, want 4 items (no guessed python3.12, no distro node, no default-java duplicate)", summarize(res.Items))
	}
	if hasWarning(res.Warnings, "node") {
		t.Errorf("distro node should be left to OS packages silently: %q", res.Warnings)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a binary was executed")
	}
}

func TestDiscoverWindows(t *testing.T) {
	skipOnWindows(t) // the fake tree uses Unix-style paths for Program Files
	base := t.TempDir()
	home := fakeTree{t, filepath.Join(base, "home")}
	root := fakeTree{t, filepath.Join(base, "root")}
	appData := home.path("AppData/Roaming")
	localAppData := home.path("AppData/Local")

	// MSI-installed Node.js: no headers, so node.exe is fingerprinted.
	exe := root.file("Program Files/nodejs/node.exe", "MZ\x00\x00 lots of code https://node.js/v22.11.0/ more\x00")
	_ = exe
	// nvm-windows: version from the directory name only.
	home.dir("AppData/Roaming/nvm/v20.11.0")
	home.file("AppData/Roaming/nvm/settings.txt", "root: x\n")
	// python.org per-user install.
	home.file("AppData/Local/Programs/Python/Python312/include/patchlevel.h", pyHeader("3.12.4"))
	home.file("AppData/Local/Programs/Python/Python312/python.exe", "MZ")
	// Go and dotnet.
	root.file("Program Files/Go/VERSION", "go1.27.3\n")
	root.dir("Program Files/dotnet/shared/Microsoft.NETCore.App/8.0.11")
	root.dir("Program Files/dotnet/sdk/8.0.404")
	root.dir("Program Files/dotnet/sdk/NuGetFallbackFolder")
	root.file("Program Files/dotnet/dotnet.exe", "MZ")

	withEnv(t, map[string]string{
		"ProgramFiles": "/Program Files",
		"APPDATA":      appData,
		"LOCALAPPDATA": localAppData,
		"PATH":         strings.Join([]string{"/Program Files/nodejs", home.path("AppData/Local/Programs/Python/Python312"), "/Program Files/dotnet"}, string(os.PathListSeparator)),
	})
	res := Discover(context.Background(), invenv.Env{Home: home.base, Root: root.base, GOOS: "windows"})

	tests := []struct {
		name, version, manager string
		onPath                 bool
		confidence             model.Confidence
	}{
		{"node", "22.11.0", "windows-installer", true, model.Likely},
		{"node", "20.11.0", "nvm-windows", false, model.Likely},
		{"python", "3.12.4", "windows-installer", true, model.Confirmed},
		{"go", "1.27.3", "go-installer", false, model.Confirmed},
		{"dotnet", "8.0.11", "dotnet-installer", true, model.Confirmed},
		{"dotnet", "8.0.404", "dotnet-installer", false, model.Confirmed},
	}
	for _, tt := range tests {
		it := findItem(res.Items, tt.name, tt.version, tt.manager)
		if it == nil {
			t.Errorf("missing %s %s (%s): %v", tt.name, tt.version, tt.manager, summarize(res.Items))
			continue
		}
		if it.OnPath != tt.onPath || it.Confidence != tt.confidence {
			t.Errorf("%s %s: OnPath=%v Confidence=%s, want %v %s", tt.name, tt.version, it.OnPath, it.Confidence, tt.onPath, tt.confidence)
		}
	}
	if sdk := findItem(res.Items, "dotnet", "8.0.404", "dotnet-installer"); sdk != nil && sdk.Meta["dotnet_kind"] != "sdk" {
		t.Errorf("sdk not marked: %v", sdk.Meta)
	}
	if len(res.Items) != len(tests) {
		t.Errorf("got %v, want %d items", summarize(res.Items), len(tests))
	}
}
