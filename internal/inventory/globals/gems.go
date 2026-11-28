package globals

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aditya9277/amipatched/internal/model"
)

// gems reads installed Ruby gems from the file names in specifications
// directories ("name-version[-platform].gemspec"). Gemspec files are Ruby
// code, so their contents are never read.
func (c *collector) gems(runtimes []model.Item) {
	var gemRoots []string // directories like .../gems/3.3.0 that hold specifications/
	for _, rt := range runtimesNamed(runtimes, model.RuntimeRuby) {
		gemRoots = append(gemRoots, c.children(filepath.Join(runtimeDir(rt), "lib", "ruby", "gems"))...)
	}
	gemRoots = append(gemRoots, c.children(c.home(".gem", "ruby"))...)
	gemRoots = append(gemRoots, c.children(c.home(".local", "share", "gem", "ruby"))...)
	gemRoots = append(gemRoots, c.children(c.env.Sys("/opt/homebrew/lib/ruby/gems"))...)
	gemRoots = append(gemRoots, c.children(c.env.Sys("/usr/local/lib/ruby/gems"))...)
	for _, root := range gemRoots {
		specs := filepath.Join(root, "specifications")
		c.readSpecDir(root, specs, false)
		c.readSpecDir(root, filepath.Join(specs, "default"), true)
	}
}

// children returns the subdirectory paths of dir.
func (c *collector) children(dir string) []string {
	var out []string
	for _, name := range c.list(dir) {
		if p := filepath.Join(dir, name); !strings.HasPrefix(name, ".") && isDir(p) {
			out = append(out, p)
		}
	}
	return out
}

// readSpecDir reports one item per *.gemspec file name.
func (c *collector) readSpecDir(gemRoot, specs string, defaultGems bool) {
	if !isDir(specs) || !c.firstVisit(specs) {
		return
	}
	for _, file := range c.list(specs) {
		base, ok := strings.CutSuffix(file, ".gemspec")
		if !ok {
			continue
		}
		name, ver, platform := parseGemFileName(base)
		if name == "" {
			continue
		}
		it := pkgItem("RubyGems", name, ver, purl("gem", "", name, ver),
			filepath.Join(gemRoot, "gems", base), "gem", filepath.Join(specs, file), "gemspec file name")
		it.Direct = true
		if platform != "" {
			it.Meta["platform"] = platform
		}
		if defaultGems {
			it.Meta["default"] = "true"
		}
		c.res.Items = append(c.res.Items, it)
	}
}

var gemVersionToken = regexp.MustCompile(`^[0-9]+(\.[0-9A-Za-z]+)*`)

// parseGemFileName splits "nokogiri-1.16.0-arm64-darwin" into name, version
// and platform. Gem names may contain "-" and digits ("aws-sdk-s3",
// "foo-2fa"), so the version starts at the first "-" followed by a version
// token that ends the string or is followed by "-".
func parseGemFileName(base string) (name, ver, platform string) {
	for i := 0; i < len(base); i++ {
		if base[i] != '-' || i == 0 {
			continue
		}
		rest := base[i+1:]
		tok := gemVersionToken.FindString(rest)
		if tok == "" {
			continue
		}
		after := rest[len(tok):]
		if after != "" && after[0] != '-' {
			continue
		}
		return base[:i], tok, strings.TrimPrefix(after, "-")
	}
	return "", "", ""
}
