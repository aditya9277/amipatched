package globals

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
)

// fake is a synthetic machine: a home directory and a root that stands in
// for "/" (env.Sys maps system paths under it).
type fake struct {
	t    *testing.T
	home string
	root string
	tmp  string
}

func newFake(t *testing.T) *fake {
	tmp := t.TempDir()
	f := &fake{t: t, tmp: tmp, home: filepath.Join(tmp, "home"), root: filepath.Join(tmp, "root")}
	for _, d := range []string{f.home, f.root} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// write creates an absolute path with content.
func (f *fake) write(path, content string) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fake) symlink(target, link string) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fake) h(rel string) string { return filepath.Join(f.home, filepath.FromSlash(rel)) }
func (f *fake) r(rel string) string { return filepath.Join(f.root, filepath.FromSlash(rel)) }

func pkgJSON(name, ver string) string {
	return `{"name":"` + name + `","version":"` + ver + `","description":"x"}`
}

func metadata(name, ver string) string {
	return "Metadata-Version: 2.1\nName: " + name + "\nVersion: " + ver + "\n\nName: not-this\nVersion: 0.0.0\n"
}

func runtimeItem(name, version, loc, manager string, meta map[string]string) model.Item {
	return model.Item{
		ID:   model.NewItemID(model.KindRuntime, model.RuntimeEcosystem, name, version, loc),
		Kind: model.KindRuntime, Name: name, Version: version, Ecosystem: model.RuntimeEcosystem,
		Location: loc, Manager: manager, Meta: meta,
	}
}

// want describes one item that must be found.
type want struct {
	manager, name, version string
	kind                   model.ItemKind // default global-package
	eco, purl              string
	direct                 bool
	conf                   model.Confidence // default confirmed
	meta                   map[string]string
}

func TestDiscover(t *testing.T) {
	cases := []struct {
		name   string
		goos   string
		envs   func(f *fake) map[string]string
		setup  func(f *fake) []model.Item // returns runtime items
		want   []want
		absent []string // item names that must not be reported
		secret string   // text that must not appear anywhere in the result
		warn   string   // text that must appear in a warning
	}{
		{
			name: "npm globals under an nvm node install",
			goos: "darwin",
			setup: func(f *fake) []model.Item {
				loc := f.h(".nvm/versions/node/v20.11.0")
				f.write(filepath.Join(loc, "lib/node_modules/npm/package.json"), pkgJSON("npm", "10.8.2"))
				f.write(filepath.Join(loc, "lib/node_modules/@scope/pkg/package.json"), pkgJSON("@scope/pkg", "1.0.0"))
				f.write(filepath.Join(loc, "lib/node_modules/.package-lock.json"), "{}")
				f.write(filepath.Join(loc, "lib/node_modules/broken/package.json"), "{not json")
				return []model.Item{runtimeItem("node", "20.11.0", loc, "nvm", nil)}
			},
			warn: "npm: could not parse",
			want: []want{
				{manager: "npm", name: "npm", version: "10.8.2", eco: "npm", purl: "pkg:npm/npm@10.8.2", direct: true,
					meta: map[string]string{"runtime_item": model.NewItemID(model.KindRuntime, model.RuntimeEcosystem, "node", "20.11.0", "")}},
				{manager: "npm", name: "@scope/pkg", version: "1.0.0", eco: "npm", purl: "pkg:npm/%40scope/pkg@1.0.0", direct: true},
			},
		},
		{
			name: "Homebrew prefix and ~/.npmrc prefix, without reading tokens",
			goos: "darwin",
			setup: func(f *fake) []model.Item {
				f.write(f.r("opt/homebrew/lib/node_modules/typescript/package.json"), pkgJSON("typescript", "5.4.5"))
				f.write(f.h(".npmrc"), "//registry.npmjs.org/:_authToken=SECRET-TOKEN-123\nprefix = ~/.npm-custom\n")
				f.write(f.h(".npm-custom/lib/node_modules/eslint/package.json"), pkgJSON("eslint", "9.0.0"))
				f.write(f.h(".npm-global/lib/node_modules/vercel/package.json"), pkgJSON("vercel", "33.0.0"))
				return nil
			},
			want: []want{
				{manager: "npm", name: "typescript", version: "5.4.5", eco: "npm", direct: true},
				{manager: "npm", name: "eslint", version: "9.0.0", eco: "npm", direct: true},
				{manager: "npm", name: "vercel", version: "33.0.0", eco: "npm", direct: true},
			},
			secret: "SECRET-TOKEN-123",
		},
		{
			name: "pnpm global links stay inside the global dir",
			goos: "darwin",
			setup: func(f *fake) []model.Item {
				nm := f.h("Library/pnpm/global/5/node_modules")
				f.write(filepath.Join(nm, ".pnpm/left-pad@1.3.0/node_modules/left-pad/package.json"), pkgJSON("left-pad", "1.3.0"))
				f.symlink(".pnpm/left-pad@1.3.0/node_modules/left-pad", filepath.Join(nm, "left-pad"))
				outside := filepath.Join(f.tmp, "outside/evil")
				f.write(filepath.Join(outside, "package.json"), pkgJSON("evil", "6.6.6"))
				f.symlink(outside, filepath.Join(nm, "evil"))
				return nil
			},
			want:   []want{{manager: "pnpm", name: "left-pad", version: "1.3.0", eco: "npm", purl: "pkg:npm/left-pad@1.3.0", direct: true}},
			absent: []string{"evil"},
		},
		{
			name: "yarn classic global reports only direct packages",
			goos: "linux",
			setup: func(f *fake) []model.Item {
				dir := f.h(".config/yarn/global")
				f.write(filepath.Join(dir, "package.json"), `{"dependencies":{"serve":"^14.0.0"}}`)
				f.write(filepath.Join(dir, "node_modules/serve/package.json"), pkgJSON("serve", "14.2.1"))
				f.write(filepath.Join(dir, "node_modules/dep-only/package.json"), pkgJSON("dep-only", "1.0.0"))
				return nil
			},
			want:   []want{{manager: "yarn", name: "serve", version: "14.2.1", eco: "npm", direct: true}},
			absent: []string{"dep-only"},
		},
		{
			name: "pipx venvs in old and new locations, all dists",
			goos: "darwin",
			setup: func(f *fake) []model.Item {
				sp := f.h(".local/pipx/venvs/black/lib/python3.12/site-packages")
				f.write(filepath.Join(sp, "black-24.1.0.dist-info/METADATA"), metadata("black", "24.1.0"))
				f.write(filepath.Join(sp, "click-8.1.7.dist-info/METADATA"), metadata("click", "8.1.7"))
				sp2 := f.h(".local/share/pipx/venvs/httpie/lib/python3.11/site-packages")
				f.write(filepath.Join(sp2, "httpie-3.2.2.dist-info/METADATA"), metadata("httpie", "3.2.2"))
				return nil
			},
			want: []want{
				{manager: "pipx", name: "black", version: "24.1.0", eco: "PyPI", purl: "pkg:pypi/black@24.1.0", direct: true, meta: map[string]string{"tool": "black"}},
				{manager: "pipx", name: "click", version: "8.1.7", eco: "PyPI", direct: false, meta: map[string]string{"tool": "black"}},
				{manager: "pipx", name: "httpie", version: "3.2.2", eco: "PyPI", direct: true},
			},
		},
		{
			name: "uv tools, with a compromised dependency and name normalization",
			goos: "linux",
			setup: func(f *fake) []model.Item {
				sp := f.h(".local/share/uv/tools/aider-chat/lib/python3.12/site-packages")
				f.write(filepath.Join(sp, "aider_chat-0.60.0.dist-info/METADATA"), metadata("aider_chat", "0.60.0"))
				f.write(filepath.Join(sp, "litellm-1.107.0.dist-info/METADATA"), metadata("litellm", "1.107.0"))
				return nil
			},
			want: []want{
				{manager: "uv", name: "aider_chat", version: "0.60.0", eco: "PyPI", purl: "pkg:pypi/aider-chat@0.60.0", direct: true, meta: map[string]string{"tool": "aider-chat"}},
				{manager: "uv", name: "litellm", version: "1.107.0", eco: "PyPI", purl: "pkg:pypi/litellm@1.107.0", meta: map[string]string{"tool": "aider-chat"}},
			},
		},
		{
			name: "pip user site on macOS",
			goos: "darwin",
			setup: func(f *fake) []model.Item {
				f.write(f.h("Library/Python/3.9/lib/python/site-packages/requests-2.31.0.dist-info/METADATA"), metadata("requests", "2.31.0"))
				f.write(f.h(".local/lib/python3.12/site-packages/Six-1.16.0.dist-info/METADATA"), metadata("Six", "1.16.0"))
				return nil
			},
			want: []want{
				{manager: "pip", name: "requests", version: "2.31.0", eco: "PyPI", meta: map[string]string{"site": "user"}},
				{manager: "pip", name: "Six", version: "1.16.0", eco: "PyPI", purl: "pkg:pypi/six@1.16.0", meta: map[string]string{"site": "user"}},
			},
		},
		{
			name: "pip user site on Linux, egg-info file",
			goos: "linux",
			setup: func(f *fake) []model.Item {
				sp := f.h(".local/lib/python3.10/site-packages")
				f.write(filepath.Join(sp, "urllib3-2.0.0.dist-info/METADATA"), metadata("urllib3", "2.0.0"))
				f.write(filepath.Join(sp, "oldpkg-1.0-py3.10.egg-info"), metadata("oldpkg", "1.0"))
				return nil
			},
			want: []want{
				{manager: "pip", name: "urllib3", version: "2.0.0", eco: "PyPI"},
				{manager: "pip", name: "oldpkg", version: "1.0", eco: "PyPI"},
			},
		},
		{
			name: "pyenv interpreter site-packages and Linux system dist-packages",
			goos: "linux",
			setup: func(f *fake) []model.Item {
				loc := f.h(".pyenv/versions/3.12.1")
				sp := filepath.Join(loc, "lib/python3.12/site-packages")
				f.write(filepath.Join(sp, "pip-24.0.dist-info/METADATA"), metadata("pip", "24.0"))
				// No METADATA: fall back to the directory name with lower confidence.
				if err := os.MkdirAll(filepath.Join(sp, "certifi-2026.10.19.dist-info"), 0o755); err != nil {
					f.t.Fatal(err)
				}
				f.write(f.r("usr/local/lib/python3.10/dist-packages/flask-3.0.0.dist-info/METADATA"), metadata("Flask", "3.0.0"))
				f.write(f.r("usr/lib/python3/dist-packages/apt_pkg-2.4.0.dist-info/METADATA"), metadata("apt_pkg", "2.4.0"))
				return []model.Item{
					runtimeItem("python", "3.12.1", loc, "pyenv", map[string]string{"line": "3.12"}),
					runtimeItem("python", "3.10.12", f.r("usr/lib/python3.10"), "system", map[string]string{"line": "3.10"}),
				}
			},
			want: []want{
				{manager: "pip", name: "pip", version: "24.0", eco: "PyPI", meta: map[string]string{"site": "interpreter"}},
				{manager: "pip", name: "certifi", version: "2026.10.19", eco: "PyPI", conf: model.Likely},
				{manager: "pip", name: "Flask", version: "3.0.0", eco: "PyPI", purl: "pkg:pypi/flask@3.0.0"},
			},
			absent: []string{"apt_pkg"},
		},
		{
			name: "cargo .crates2.json with registry and git crates",
			goos: "linux",
			envs: func(f *fake) map[string]string { return map[string]string{"CARGO_HOME": f.h("cargo-home")} },
			setup: func(f *fake) []model.Item {
				f.write(f.h("cargo-home/.crates2.json"), `{"installs":{
					"ripgrep 14.1.0 (registry+https://github.com/rust-lang/crates.io-index)":{"bins":["rg"]},
					"mytool 0.1.0 (git+https://github.com/me/mytool#abc123)":{"bins":["mytool"]}}}`)
				return nil
			},
			want: []want{
				{manager: "cargo", name: "ripgrep", version: "14.1.0", eco: "crates.io", purl: "pkg:cargo/ripgrep@14.1.0", direct: true},
				{manager: "cargo", name: "mytool", version: "0.1.0", eco: "", direct: true, meta: map[string]string{"source": "git+https://github.com/me/mytool#abc123"}},
			},
		},
		{
			name: "cargo .crates.toml fallback",
			goos: "darwin",
			setup: func(f *fake) []model.Item {
				f.write(f.h(".cargo/.crates.toml"), "[v1]\n\"bat 0.24.0 (sparse+https://index.crates.io/)\" = [\"bat\"]\n")
				return nil
			},
			want: []want{{manager: "cargo", name: "bat", version: "0.24.0", eco: "crates.io", direct: true}},
		},
		{
			name: "gems from a ruby install and the user gem dir",
			goos: "darwin",
			setup: func(f *fake) []model.Item {
				loc := f.h(".rbenv/versions/3.3.0")
				specs := filepath.Join(loc, "lib/ruby/gems/3.3.0/specifications")
				f.write(filepath.Join(specs, "nokogiri-1.16.0-arm64-darwin.gemspec"), "raise 'never read'")
				f.write(filepath.Join(specs, "aws-sdk-s3-1.2.0.gemspec"), "")
				f.write(filepath.Join(specs, "default/json-2.7.1.gemspec"), "")
				f.write(f.h(".gem/ruby/3.3.0/specifications/foo-2fa-1.0.0.gemspec"), "")
				f.write(f.r("opt/homebrew/lib/ruby/gems/3.3.0/specifications/rails-7.1.3.gemspec"), "")
				return []model.Item{runtimeItem("ruby", "3.3.0", loc, "rbenv", map[string]string{"line": "3.3"})}
			},
			want: []want{
				{manager: "gem", name: "nokogiri", version: "1.16.0", eco: "RubyGems", purl: "pkg:gem/nokogiri@1.16.0", direct: true, meta: map[string]string{"platform": "arm64-darwin"}},
				{manager: "gem", name: "aws-sdk-s3", version: "1.2.0", eco: "RubyGems", direct: true},
				{manager: "gem", name: "json", version: "2.7.1", eco: "RubyGems", direct: true, meta: map[string]string{"default": "true"}},
				{manager: "gem", name: "foo-2fa", version: "1.0.0", eco: "RubyGems", direct: true},
				{manager: "gem", name: "rails", version: "7.1.3", eco: "RubyGems", direct: true},
			},
		},
		{
			name: "composer 2 and composer 1 formats",
			goos: "linux",
			setup: func(f *fake) []model.Item {
				f.write(f.h(".composer/vendor/composer/installed.json"),
					`{"packages":[{"name":"laravel/installer","version":"v5.8.3"},{"name":"symfony/console","version":"7.1.0"}],"dev":true}`)
				f.write(f.h(".composer/composer.json"), `{"require":{"laravel/installer":"^5.8"}}`)
				f.write(f.h(".config/composer/vendor/composer/installed.json"), `[{"name":"phpunit/phpunit","version":"10.5.0"}]`)
				return nil
			},
			want: []want{
				{manager: "composer", name: "laravel/installer", version: "5.8.3", eco: "Packagist", purl: "pkg:composer/laravel/installer@5.8.3", direct: true},
				{manager: "composer", name: "symfony/console", version: "7.1.0", eco: "Packagist", direct: false},
				{manager: "composer", name: "phpunit/phpunit", version: "10.5.0", eco: "Packagist"},
			},
		},
		{
			name: "npm under a Windows node install",
			goos: "windows",
			envs: func(f *fake) map[string]string { return map[string]string{"APPDATA": f.h("AppData/Roaming")} },
			setup: func(f *fake) []model.Item {
				loc := f.r("Program Files/nodejs")
				f.write(filepath.Join(loc, "node_modules/npm/package.json"), pkgJSON("npm", "10.9.0"))
				f.write(f.h("AppData/Roaming/npm/node_modules/pnpm/package.json"), pkgJSON("pnpm", "9.12.0"))
				return []model.Item{runtimeItem("node", "22.11.0", loc, "windows", nil)}
			},
			want: []want{
				{manager: "npm", name: "npm", version: "10.9.0", eco: "npm", direct: true},
				{manager: "npm", name: "pnpm", version: "9.12.0", eco: "npm", direct: true},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t)
			envs := map[string]string{}
			if tc.envs != nil {
				envs = tc.envs(f)
			}
			fakeEnv(t, envs)
			runtimes := tc.setup(f)
			// Fix the expected runtime_item IDs, which depend on temp paths.
			for i := range tc.want {
				if _, ok := tc.want[i].meta["runtime_item"]; ok && len(runtimes) > 0 {
					tc.want[i].meta["runtime_item"] = runtimes[0].ID
				}
			}
			res := Discover(context.Background(), invenv.Env{Home: f.home, Root: f.root, GOOS: tc.goos}, runtimes)
			for _, w := range tc.want {
				checkItem(t, res.Items, w)
			}
			for _, name := range tc.absent {
				for _, it := range res.Items {
					if it.Name == name {
						t.Errorf("item %q must not be reported (location %s)", name, it.Location)
					}
				}
			}
			if tc.warn != "" && !strings.Contains(strings.Join(res.Warnings, "\n"), tc.warn) {
				t.Errorf("warnings %q do not mention %q", res.Warnings, tc.warn)
			}
			if tc.secret != "" {
				b, _ := json.Marshal(res)
				if strings.Contains(string(b), tc.secret) {
					t.Errorf("secret from config leaked into the result")
				}
			}
		})
	}
}

func TestGoBinary(t *testing.T) {
	f := newFake(t)
	fakeEnv(t, map[string]string{})
	self, err := os.Executable()
	if err != nil {
		t.Skip("cannot locate test binary:", err)
	}
	copyFile(t, self, f.h("go/bin/mytool"))
	// A non-Go executable that would leave a marker if anything ran it.
	marker := filepath.Join(f.tmp, "ran")
	f.write(f.h("go/bin/script.sh"), "#!/bin/sh\ntouch "+marker+"\n")
	if err := os.Chmod(f.h("go/bin/script.sh"), 0o755); err != nil {
		t.Fatal(err)
	}

	res := Discover(context.Background(), invenv.Env{Home: f.home, Root: f.root, GOOS: "linux"}, nil)
	var bins []model.Item
	for _, it := range res.Items {
		if it.Kind == model.KindBinary {
			bins = append(bins, it)
		}
	}
	if len(bins) != 1 {
		t.Fatalf("want 1 Go binary, got %d: %+v", len(bins), bins)
	}
	b := bins[0]
	if !strings.HasPrefix(b.Meta["go_toolchain"], "go") {
		t.Errorf("go_toolchain = %q, want go prefix", b.Meta["go_toolchain"])
	}
	if b.Meta["binary"] != "mytool" || b.Ecosystem != "Go" || b.Manager != "go" || b.Name == "" {
		t.Errorf("unexpected binary item: %+v", b)
	}
	if !strings.HasPrefix(b.PURL, "pkg:golang/") {
		t.Errorf("PURL = %q", b.PURL)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a scanned file was executed")
	}
}

func TestParseGemFileName(t *testing.T) {
	cases := []struct{ in, name, ver, platform string }{
		{"rails-7.1.3", "rails", "7.1.3", ""},
		{"aws-sdk-s3-1.2.0", "aws-sdk-s3", "1.2.0", ""},
		{"nokogiri-1.16.0-arm64-darwin", "nokogiri", "1.16.0", "arm64-darwin"},
		{"foo-2fa-1.0.0", "foo-2fa", "1.0.0", ""},
		{"rack-3.0.0.beta1", "rack", "3.0.0.beta1", ""},
		{"noversion", "", "", ""},
	}
	for _, c := range cases {
		n, v, p := parseGemFileName(c.in)
		if n != c.name || v != c.ver || p != c.platform {
			t.Errorf("parseGemFileName(%q) = %q %q %q, want %q %q %q", c.in, n, v, p, c.name, c.ver, c.platform)
		}
	}
}

func TestSmallHelpers(t *testing.T) {
	cases := []struct{ got, want string }{
		{normalizePyName("Foo.Bar__baz"), "foo-bar-baz"},
		{npmPURL("@types/node", "20.0.0"), "pkg:npm/%40types/node@20.0.0"},
		{npmPURL("lodash", "4.17.21"), "pkg:npm/lodash@4.17.21"},
		{trimVersionV("v1.2.3"), "1.2.3"},
		{trimVersionV("dev-main"), "dev-main"},
		{majorMinor("3.12.1"), "3.12"},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
	n, v := distFromDirName("requests-2.31.0.dist-info")
	if n != "requests" || v != "2.31.0" {
		t.Errorf("distFromDirName = %q %q", n, v)
	}
}

// fakeEnv replaces the process environment seen by the package.
func fakeEnv(t *testing.T, vars map[string]string) {
	t.Helper()
	old := getenv
	getenv = func(k string) string { return vars[k] }
	t.Cleanup(func() { getenv = old })
}

func checkItem(t *testing.T, items []model.Item, w want) {
	t.Helper()
	kind := w.kind
	if kind == "" {
		kind = model.KindGlobalPackage
	}
	conf := w.conf
	if conf == "" {
		conf = model.Confirmed
	}
	for _, it := range items {
		if it.Manager != w.manager || it.Name != w.name || it.Version != w.version {
			continue
		}
		if it.Kind != kind || it.Ecosystem != w.eco || it.Direct != w.direct || it.Confidence != conf {
			t.Errorf("%s %s: kind=%s eco=%q direct=%v conf=%s; want %s %q %v %s",
				w.name, w.version, it.Kind, it.Ecosystem, it.Direct, it.Confidence, kind, w.eco, w.direct, conf)
		}
		if w.purl != "" && it.PURL != w.purl {
			t.Errorf("%s: PURL = %q, want %q", w.name, it.PURL, w.purl)
		}
		for k, v := range w.meta {
			if it.Meta[k] != v {
				t.Errorf("%s: Meta[%s] = %q, want %q", w.name, k, it.Meta[k], v)
			}
		}
		if it.ID == "" || len(it.Evidence) == 0 || it.Evidence[0].Path == "" || it.Location == "" {
			t.Errorf("%s: missing ID, evidence or location: %+v", w.name, it)
		}
		return
	}
	t.Errorf("item %s %s (%s) not found; got %s", w.name, w.version, w.manager, summarize(items))
}

func summarize(items []model.Item) string {
	var parts []string
	for _, it := range items {
		parts = append(parts, it.Manager+":"+it.Name+"@"+it.Version)
	}
	return strings.Join(parts, ", ")
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
}
