package registry

import (
	"strings"
	"testing"
)

// hostile inputs must be rejected for every ecosystem: each of them could turn
// into a flag, a path, a URL or a second command if it reached an argv.
var hostile = []string{
	"",
	"-rf",
	"--registry=https://evil",
	"--ignore-scripts=false",
	"-",
	"../x",
	"..",
	"a/../b",
	"@scope/../x",
	"a b",
	"a\tb",
	"a\nb",
	"foo;rm",
	"foo&&rm",
	"foo|sh",
	"$(id)",
	"`id`",
	"foo>out",
	"file:../x",
	"git+ssh://git@github.com/x/y",
	"https://evil.example/x.tgz",
	"http:x",
	"x\x00y",
	"/abs/path",
	"./rel",
	".hidden",
	"lоdash", // Cyrillic "о": a unicode confusable
	"ｌodash", // fullwidth
	"a'b",
	`a"b`,
	`a\b`,
	"a*",
	"a?",
	strings.Repeat("a", 215),
}

var ecosystems = []string{"npm", "PyPI", "Packagist", "Go", "crates.io", "RubyGems", "NuGet", "runtime", "Homebrew", "Debian:12", "Ubuntu:22.04:LTS", "Alpine:v3.20", "Red Hat"}

func TestValidNameRejectsHostileEverywhere(t *testing.T) {
	for _, eco := range ecosystems {
		for _, h := range hostile {
			if validName(eco, h) {
				t.Errorf("%s: accepted hostile name %q", eco, h)
			}
		}
	}
}

func TestValidName(t *testing.T) {
	tests := []struct {
		eco  string
		name string
		want bool
	}{
		{"npm", "lodash", true},
		{"npm", "@types/node", true},
		{"npm", "@babel/core", true},
		{"npm", "left-pad", true},
		{"npm", "socket.io", true},
		{"npm", "a_b", true},
		{"npm", "Lodash", false},     // new npm names are lowercase
		{"npm", "_private", false},   // no leading underscore
		{"npm", "@scope/", false},    // empty name
		{"npm", "@/x", false},        // empty scope
		{"npm", "@scope/a/b", false}, // one slash only
		{"npm", "a/b", false},        // slash only with a scope
		{"npm", "a@1.0.0", false},    // a version smuggled into the name
		{"PyPI", "requests", true},
		{"PyPI", "Django", true},
		{"PyPI", "zope.interface", true},
		{"PyPI", "typing_extensions", true},
		{"PyPI", "a", true},
		{"PyPI", "trailing-", false},
		{"PyPI", "pkg[extra]", false},
		{"PyPI", "pkg==1.0", false},
		{"PyPI", "a/b", false},
		{"Packagist", "monolog/monolog", true},
		{"Packagist", "symfony/http-kernel", true},
		{"Packagist", "laravel/framework", true},
		{"Packagist", "monolog", false},
		{"Packagist", "Monolog/Monolog", false},
		{"Packagist", "a/b/c", false},
		{"Go", "github.com/BurntSushi/toml", true},
		{"Go", "golang.org/x/net", true},
		{"Go", "gopkg.in/yaml.v3", true},
		{"Go", "example.com/m/v2", true},
		{"Go", "std", false},
		{"Go", "local/thing", false},
		{"Go", "github.com/a/b@v1", false},
		{"crates.io", "serde", true},
		{"crates.io", "serde_json", true},
		{"crates.io", "tokio-util", true},
		{"crates.io", "1password", false},
		{"crates.io", strings.Repeat("a", 65), false},
		{"RubyGems", "rack", true},
		{"RubyGems", "aws-sdk-s3", true},
		{"RubyGems", "net_http", true},
		{"NuGet", "Newtonsoft.Json", true},
		{"NuGet", "System.Text.Json", true},
		{"NuGet", "trailing.", false},
		{"runtime", "node", true},
		{"runtime", "python", true},
		{"runtime", "php@8.3", true},
		{"runtime", "node@lts", false},
		{"Homebrew", "php@8.3", true},
		{"Homebrew", "openssl@3", true},
		{"Homebrew", "shivammathur/php/php@8.1", true},
		{"Homebrew", "gtk+3", true},
		{"Debian:12", "libssl3", true},
		{"Debian:12", "g++", true},
		{"Debian:12", "libstdc++6", true},
		{"Debian:12", "Libssl", false},
		{"Alpine:v3.20", "openssl", true},
		{"Alpine:v3.20", "py3-pip", true},
		{"Red Hat", "openssl-libs", true},
		{"Hackage", "text", false}, // no grammar, so nothing is valid
	}
	for _, tt := range tests {
		if got := validName(tt.eco, tt.name); got != tt.want {
			t.Errorf("validName(%q, %q) = %v, want %v", tt.eco, tt.name, got, tt.want)
		}
	}
}

func TestValidVersion(t *testing.T) {
	tests := []struct {
		v    string
		want bool
	}{
		{"1.2.3", true},
		{"0.0.1", true},
		{"v1.2.3", true},
		{"1.2.3-beta.1", true},
		{"1.2.3+build.5", true},
		{"2026.10.19", true},
		{"1.0.0rc1", true},
		{"1.0.post1", true},
		{"v0.0.0-20240101120000-abcdef123456", true},
		{"1:2.3-4ubuntu1", true},
		{"1.2~rc1", true},
		{"22.23.4", true},
		{"", false},
		{"-1.0.0", false},
		{"--registry=https://evil", false},
		{"^1.2.3", false},
		{"~1.2.3", false},
		{">=1.2.3", false},
		{"<2", false},
		{"=1.2.3", false},
		{"1.2.3 - 2.0.0", false},
		{"1.2.3 || 2.0.0", false},
		{"1.2.3||2.0.0", false},
		{"1.x", false},
		{"1.2.X", false},
		{"*", false},
		{"latest", false},
		{"next", false},
		{"file:../x", false},
		{"git+ssh://git@github.com/x", false},
		{"http://evil/x.tgz", false},
		{"1.2.3;rm", false},
		{"1.2.3 ", false},
		{"1..2", false},
		{"1.2.3/../../x", false},
		{"1.2.3\x00", false},
		{"１.2.3", false},
		{strings.Repeat("1", 129), false},
	}
	for _, tt := range tests {
		if got := validVersion(tt.v); got != tt.want {
			t.Errorf("validVersion(%q) = %v, want %v", tt.v, got, tt.want)
		}
	}
}

func FuzzValidName(f *testing.F) {
	for _, h := range hostile {
		f.Add("npm", h)
	}
	f.Add("Go", "github.com/x/y")
	f.Fuzz(func(t *testing.T, eco, name string) {
		if !validName(eco, name) {
			return
		}
		// Whatever is accepted must never look like a flag, a path escape or
		// contain whitespace, NUL or non-ASCII.
		if strings.HasPrefix(name, "-") || strings.Contains(name, "..") || strings.ContainsAny(name, " \t\n\x00;|&$`") {
			t.Fatalf("accepted %q for %q", name, eco)
		}
		for _, r := range name {
			if r > 0x7e {
				t.Fatalf("accepted non-ASCII %q", name)
			}
		}
	})
}
