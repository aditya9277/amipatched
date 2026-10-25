package runtimes

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
)

func TestVersionFromDirName(t *testing.T) {
	tests := []struct{ in, want string }{
		{"v20.11.0", "20.11.0"},
		{"8.3.30", "8.3.30"},
		{"3.12.7_1", "3.12.7"},
		{"go1.27.3", "1.27.3"},
		{"3.13.0rc2", "3.13.0rc2"},
		{"21.0.7+6", "21.0.7+6"},
		{"latest", ""},
		{"lts", ""},
		{"system", ""},
		{"", ""},
		{"../etc", ""},
	}
	for _, tt := range tests {
		if got := versionFromDirName(tt.in); got != tt.want {
			t.Errorf("versionFromDirName(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestDirNameParsers(t *testing.T) {
	tests := []struct {
		name string
		fn   func(string) string
		in   string
		want string
	}{
		{"sdkman", sdkmanVersion, "21.0.7-tem", "21.0.7"},
		{"sdkman zulu", sdkmanVersion, "17.0.13-zulu", "17.0.13"},
		{"rust versioned", rustToolchainVersion, "1.82.0-aarch64-apple-darwin", "1.82.0"},
		{"rust channel", rustToolchainVersion, "stable-aarch64-apple-darwin", ""},
		{"cpython", cpythonVersion, "3.12.1", "3.12.1"},
		{"pypy", cpythonVersion, "pypy3.10-7.3.12", ""},
		{"mise java", pluginVersion(model.RuntimeJava), "temurin-21.0.7+6.0.LTS", "21.0.7+6.0.LTS"},
		{"go sdk", goSDKVersion, "go1.22.2", "1.22.2"},
		{"go sdk other", goSDKVersion, "android", ""},
	}
	for _, tt := range tests {
		if got := tt.fn(tt.in); got != tt.want {
			t.Errorf("%s: %q → %q, want %q", tt.name, tt.in, got, tt.want)
		}
	}
}

func TestJavaLTS(t *testing.T) {
	tests := map[string]string{"1.8.0": "true", "8.0.452": "true", "11.0.27": "true", "17.0.15": "true",
		"21.0.7": "true", "25": "true", "22.0.2": "false", "24": "false", "x": ""}
	for in, want := range tests {
		if got := javaLTS(in); got != want {
			t.Errorf("javaLTS(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTOMLString(t *testing.T) {
	tests := []struct{ raw, want string }{
		{`"20"`, "20"},
		{`'3.12' # comment`, "3.12"},
		{`["20", "18"]`, "20"},
		{`{ version = "1.27.3", os = ["macos"] }`, "1.27.3"},
		{`latest`, "latest"},
		{``, ""},
	}
	for _, tt := range tests {
		if got := tomlString(tt.raw); got != tt.want {
			t.Errorf("tomlString(%q) = %q, want %q", tt.raw, got, tt.want)
		}
	}
	doc := []byte("default_toolchain = \"stable\"\n[tools]\n\"npm:prettier\" = \"3\"\ngo = \"1.27\"\n[env]\ngo = \"no\"\n")
	if got := tomlValue(doc, "tools", "go"); got != "1.27" {
		t.Errorf("tools.go = %q", got)
	}
	if got := tomlValue(doc, "", "default_toolchain"); got != "stable" {
		t.Errorf("top-level = %q", got)
	}
}

// TestScanForVersionAcrossChunks puts the version string across the 1 MiB
// chunk boundary to check the overlap logic.
func TestScanForVersionAcrossChunks(t *testing.T) {
	needle := "Deno/2.1.4 "
	tests := []struct {
		name   string
		offset int
		want   string
	}{
		{"start", 0, "2.1.4"},
		{"across boundary", scanChunk - 4, "2.1.4"},
		{"second chunk", scanChunk + 1000, "2.1.4"},
		{"absent", -1, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := bytes.Repeat([]byte{0}, 3*scanChunk)
			if tt.offset >= 0 {
				copy(data[tt.offset:], needle)
			}
			got, _ := scanForVersion(bytes.NewReader(data), fingerprints[model.RuntimeDeno])
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
	bun, _ := scanForVersion(strings.NewReader("xx Bun v1.1.38 (darwin)"), fingerprints[model.RuntimeBun])
	if bun != "1.1.38" {
		t.Errorf("bun = %q", bun)
	}
}

// TestManagerLayouts checks each version manager's directory layout on its own.
func TestManagerLayouts(t *testing.T) {
	skipOnWindows(t)
	tests := []struct {
		name    string
		build   func(home, root fakeTree)
		vars    map[string]string
		want    string // name@version(manager)
		wantLen int
	}{
		{"fnm xdg", func(h, r fakeTree) {
			h.file(".local/share/fnm/node-versions/v18.20.4/installation/include/node/node_version.h", nodeHeader("18", "20", "4", true))
		}, nil, "node@18.20.4(fnm)", 1},
		{"fnm macOS", func(h, r fakeTree) {
			h.dir("Library/Application Support/fnm/node-versions/v22.3.0/installation")
		}, nil, "node@22.3.0(fnm)", 1},
		{"volta", func(h, r fakeTree) {
			h.dir(".volta/tools/image/node/20.11.0")
		}, nil, "node@20.11.0(volta)", 1},
		{"n", func(h, r fakeTree) {
			r.dir("usr/local/n/versions/node/16.20.2")
		}, nil, "node@16.20.2(n)", 1},
		{"NVM_DIR override", func(h, r fakeTree) {
			h.dir("custom-nvm/versions/node/v21.7.3")
		}, map[string]string{"NVM_DIR": "HOME/custom-nvm"}, "node@21.7.3(nvm)", 1},
		{"asdf", func(h, r fakeTree) {
			h.file(".asdf/installs/nodejs/20.11.0/include/node/node_version.h", nodeHeader("20", "11", "0", true))
			h.dir(".asdf/installs/golang/1.22.2/go")
		}, nil, "node@20.11.0(asdf)", 2},
		{"rbenv ruby pkg-config", func(h, r fakeTree) {
			h.file(".rbenv/versions/3.3.6/lib/pkgconfig/ruby-3.3.pc", "ruby_version=3.3.0\nRUBY_PROGRAM_VERSION=3.3.6\nVersion: ${RUBY_PROGRAM_VERSION}\n")
		}, nil, "ruby@3.3.6(rbenv)", 1},
		{"sdkman", func(h, r fakeTree) {
			h.file(".sdkman/candidates/java/21.0.7-tem/release", "JAVA_VERSION=\"21.0.7\"\n")
			h.link(".sdkman/candidates/java/current", "21.0.7-tem")
		}, nil, "java@21.0.7(sdkman)", 1},
		{"goenv", func(h, r fakeTree) {
			h.file(".goenv/versions/1.21.13/VERSION", "go1.21.13\n")
		}, nil, "go@1.21.13(goenv)", 1},
		{"go sdk", func(h, r fakeTree) {
			h.file("sdk/go1.22.2/VERSION", "go1.22.2\n")
		}, nil, "go@1.22.2(go-sdk)", 1},
		{"brew python framework", func(h, r fakeTree) {
			r.file("opt/homebrew/Cellar/python@3.12/3.12.7_1/Frameworks/Python.framework/Versions/3.12/include/python3.12/patchlevel.h", pyHeader("3.12.7"))
		}, nil, "python@3.12.7(brew)", 1},
		{"brew go libexec", func(h, r fakeTree) {
			r.file("opt/homebrew/Cellar/go/1.27.3/libexec/VERSION", "go1.27.3\n")
		}, nil, "go@1.27.3(brew)", 1},
		{"brew openjdk", func(h, r fakeTree) {
			r.file("opt/homebrew/Cellar/openjdk@21/21.0.7/libexec/openjdk.jdk/Contents/Home/release", "JAVA_VERSION=\"21.0.7\"\n")
		}, nil, "java@21.0.7(brew)", 1},
		{"brew dotnet", func(h, r fakeTree) {
			r.dir("opt/homebrew/Cellar/dotnet/8.0.11/libexec/shared/Microsoft.NETCore.App/8.0.11")
		}, nil, "dotnet@8.0.11(brew)", 1},
		{"brew deno dir name", func(h, r fakeTree) {
			r.dir("opt/homebrew/Cellar/deno/2.9.7/bin")
		}, nil, "deno@2.9.7(brew)", 1},
		{"macOS JDK", func(h, r fakeTree) {
			r.file("Library/Java/JavaVirtualMachines/temurin-17.jdk/Contents/Home/release", "JAVA_VERSION=\"17.0.15\"\n")
		}, nil, "java@17.0.15(system)", 1},
		{"python.org framework", func(h, r fakeTree) {
			r.file("Library/Frameworks/Python.framework/Versions/3.13/include/python3.13/patchlevel.h", pyHeader("3.13.1"))
		}, nil, "python@3.13.1(python.org)", 1},
		{"usr/local node tarball", func(h, r fakeTree) {
			r.file("usr/local/include/node/node_version.h", nodeHeader("22", "23", "4", true))
		}, nil, "node@22.23.4(manual)", 1},
		{"usr/local brew links ignored", func(h, r fakeTree) {
			r.file("usr/local/Cellar/node/22.23.4/include/node/node_version.h", nodeHeader("22", "23", "4", true))
			r.link("usr/local/include/node", "../Cellar/node/22.23.4/include/node")
		}, nil, "node@22.23.4(brew)", 1},
		{"bun standalone", func(h, r fakeTree) {
			h.file(".bun/bin/bun", "\x7fELF ... Bun v1.1.38 ...")
		}, nil, "bun@1.1.38(bun-installer)", 1},
		{"dotnet user", func(h, r fakeTree) {
			h.dir(".dotnet/shared/Microsoft.NETCore.App/9.0.0")
		}, nil, "dotnet@9.0.0(dotnet-installer)", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := t.TempDir()
			home := fakeTree{t, filepath.Join(base, "home")}
			root := fakeTree{t, filepath.Join(base, "root")}
			home.dir(".")
			tt.build(home, root)
			vars := map[string]string{}
			for k, v := range tt.vars {
				vars[k] = strings.Replace(v, "HOME", home.base, 1)
			}
			withEnv(t, vars)
			res := Discover(context.Background(), invenv.Env{Home: home.base, Root: root.base, GOOS: "darwin"})
			got := summarize(res.Items)
			if len(got) != tt.wantLen || !contains(got, tt.want) {
				t.Errorf("got %v, want %s among %d items", got, tt.want, tt.wantLen)
			}
		})
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// TestShimResolution covers shim and link edge cases on PATH.
func TestShimResolution(t *testing.T) {
	skipOnWindows(t)
	tests := []struct {
		name        string
		build       func(home, root fakeTree)
		path        []string // "HOME/..." or system paths
		wantOnPath  string   // name@version(manager) expected OnPath, "" for none
		wantWarning string
	}{
		{"mise node alias lts", func(h, r fakeTree) {
			h.dir(".local/share/mise/installs/node/24.14.1")
			h.link(".local/share/mise/installs/node/lts", "./24.14.1")
			h.file(".local/share/mise/shims/node", "")
			h.file(".config/mise/config.toml", "[tools]\nnode = [\"lts\", \"20\"]\n")
		}, []string{"HOME/.local/share/mise/shims"}, "node@24.14.1(mise)", ""},
		{"mise reads tool-versions", func(h, r fakeTree) {
			h.file(".local/share/mise/installs/python/3.11.8/include/python3.11/patchlevel.h", pyHeader("3.11.8"))
			h.file(".local/share/mise/shims/python3", "")
			h.file(".tool-versions", "# tools\npython 3.11.8\n")
		}, []string{"HOME/.local/share/mise/shims"}, "python@3.11.8(mise)", ""},
		{"mise version not installed", func(h, r fakeTree) {
			h.dir(".local/share/mise/installs/node/20.1.0")
			h.file(".local/share/mise/shims/node", "")
			h.file(".config/mise/config.toml", "[tools]\nnode = \"22.0.0\"\n")
		}, []string{"HOME/.local/share/mise/shims"}, "", `node: mise shim selects version "22.0.0"`},
		{"asdf system falls through", func(h, r fakeTree) {
			h.dir(".asdf/installs/nodejs/20.11.0")
			h.file(".asdf/shims/node", "#!/usr/bin/env bash\nexec asdf exec node\n")
			h.file(".tool-versions", "nodejs system\n")
			h.dir(".nvm/versions/node/v18.20.4")
			h.file(".nvm/versions/node/v18.20.4/bin/node", "")
		}, []string{"HOME/.asdf/shims", "HOME/.nvm/versions/node/v18.20.4/bin"}, "node@18.20.4(nvm)", ""},
		{"asdf version", func(h, r fakeTree) {
			h.dir(".asdf/installs/nodejs/20.11.0")
			h.file(".asdf/shims/node", "")
			h.file(".tool-versions", "nodejs 20.11.0 18.0.0\n")
		}, []string{"HOME/.asdf/shims"}, "node@20.11.0(asdf)", ""},
		{"pyenv nothing set", func(h, r fakeTree) {
			h.dir(".pyenv/versions/3.12.1")
			h.file(".pyenv/shims/python", "")
		}, []string{"HOME/.pyenv/shims"}, "", "python: pyenv shim found but no version is set"},
		{"volta platform", func(h, r fakeTree) {
			h.dir(".volta/tools/image/node/20.11.0")
			h.dir(".volta/tools/image/node/22.3.0")
			h.trap(".volta/bin/volta-shim", "/dev/null", "")
			h.link(".volta/bin/node", "volta-shim")
			h.file(".volta/tools/user/platform.json", `{"node":{"runtime":"22.3.0","npm":null}}`)
		}, []string{"HOME/.volta/bin"}, "node@22.3.0(volta)", ""},
		{"homebrew opt link", func(h, r fakeTree) {
			r.file("opt/homebrew/Cellar/node/25.9.0_1/include/node/node_version.h", nodeHeader("25", "9", "0", false))
			r.file("opt/homebrew/Cellar/node/25.9.0_1/bin/node", "")
			r.link("opt/homebrew/opt/node", "../Cellar/node/25.9.0_1")
			r.link("opt/homebrew/bin/node", "../opt/node/bin/node")
		}, []string{"/opt/homebrew/bin"}, "node@25.9.0(brew)", ""},
		{"unknown binary on PATH", func(h, r fakeTree) {
			r.file("opt/tools/bin/php", "")
		}, []string{"/opt/tools/bin"}, "", "php: found"},
		{"adopted tarball", func(h, r fakeTree) {
			h.file("apps/node-v22.1.0/include/node/node_version.h", nodeHeader("22", "1", "0", false))
			h.file("apps/node-v22.1.0/bin/node", "")
		}, []string{"HOME/apps/node-v22.1.0/bin"}, "node@22.1.0(path)", ""},
		{"rustup no default", func(h, r fakeTree) {
			h.dir(".rustup/toolchains/1.82.0-aarch64-apple-darwin")
			h.file(".cargo/bin/rustc", "")
		}, []string{"HOME/.cargo/bin"}, "", "rustc: rustup proxy found but no default toolchain"},
		{"rustup versioned toolchain", func(h, r fakeTree) {
			h.dir(".rustup/toolchains/1.82.0-aarch64-apple-darwin")
			h.file(".rustup/settings.toml", "default_toolchain = \"1.82.0\"\n")
			h.file(".cargo/bin/rustc", "")
		}, []string{"HOME/.cargo/bin"}, "rust@1.82.0(rustup)", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := t.TempDir()
			home := fakeTree{t, filepath.Join(base, "home")}
			root := fakeTree{t, filepath.Join(base, "root")}
			home.dir(".")
			tt.build(home, root)
			var path []string
			for _, p := range tt.path {
				path = append(path, strings.Replace(p, "HOME", home.base, 1))
			}
			withEnv(t, map[string]string{"PATH": strings.Join(path, string(os.PathListSeparator))})
			res := Discover(context.Background(), invenv.Env{Home: home.base, Root: root.base, GOOS: "darwin"})
			var onPath []string
			for _, s := range summarize(res.Items) {
				if strings.HasSuffix(s, "*") {
					onPath = append(onPath, strings.TrimSuffix(s, "*"))
				}
			}
			switch {
			case tt.wantOnPath == "" && len(onPath) != 0:
				t.Errorf("unexpected OnPath %v", onPath)
			case tt.wantOnPath != "" && (len(onPath) != 1 || onPath[0] != tt.wantOnPath):
				t.Errorf("OnPath %v, want %s (items %v, warnings %q)", onPath, tt.wantOnPath, summarize(res.Items), res.Warnings)
			}
			if tt.wantWarning != "" && !hasWarning(res.Warnings, tt.wantWarning) {
				t.Errorf("missing warning %q in %q", tt.wantWarning, res.Warnings)
			}
			if tt.wantWarning == "" && len(res.Warnings) > 0 {
				t.Errorf("unexpected warnings %q", res.Warnings)
			}
		})
	}
}

// TestDeniedPathsNotRead makes sure a metadata reader can't be pointed at a
// sensitive file through a manager override variable.
func TestDeniedPathsNotRead(t *testing.T) {
	skipOnWindows(t)
	base := t.TempDir()
	home := fakeTree{t, filepath.Join(base, "home")}
	home.file(".ssh/versions/node/v20.0.0/include/node/node_version.h", nodeHeader("20", "0", "0", false))
	withEnv(t, map[string]string{"NVM_DIR": home.path(".ssh")})
	res := Discover(context.Background(), invenv.Env{Home: home.base, Root: filepath.Join(base, "root"), GOOS: "darwin"})
	if len(res.Items) != 0 {
		t.Errorf("read under ~/.ssh: %v", summarize(res.Items))
	}
}
