package globals

import (
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/aditya9277/amipatched/internal/fsafe"
)

// composerPackage is one entry of vendor/composer/installed.json.
type composerPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// composerGlobals reads `composer global require` packages from
// <COMPOSER_HOME>/vendor/composer/installed.json.
// Format: https://getcomposer.org/doc/07-runtime.md#installed-versions
func (c *collector) composerGlobals() {
	homes := []string{envDir("COMPOSER_HOME"), c.home(".composer"), filepath.Join(c.xdgConfig(), "composer")}
	if c.goos() == "windows" {
		homes = append(homes, filepath.Join(c.appData(), "Composer"))
	}
	for _, home := range homes {
		if home == "" || !c.firstVisit(home) {
			continue
		}
		c.readComposerHome(home)
	}
}

// readComposerHome reports the packages installed in one composer home.
func (c *collector) readComposerHome(home string) {
	path := filepath.Join(home, "vendor", "composer", "installed.json")
	data, err := fsafe.ReadFile(c.env.Home, path, 16*maxMetadataFile)
	if err != nil {
		return
	}
	pkgs, err := parseInstalledJSON(data)
	if err != nil {
		c.res.Warnf("composer: could not parse %s", path)
		return
	}
	direct := c.composerRequires(filepath.Join(home, "composer.json"))
	for _, p := range pkgs {
		vendor, name, ok := strings.Cut(p.Name, "/")
		if !ok || p.Version == "" {
			continue
		}
		ver := trimVersionV(p.Version)
		it := pkgItem("Packagist", p.Name, ver, purl("composer", vendor, name, ver),
			filepath.Join(home, "vendor", filepath.FromSlash(p.Name)), "composer", path, "composer installed.json")
		it.Direct = direct[p.Name]
		c.res.Items = append(c.res.Items, it)
	}
}

// parseInstalledJSON accepts Composer 2's {"packages": [...]} and Composer
// 1's top-level array.
func parseInstalledJSON(data []byte) ([]composerPackage, error) {
	var v2 struct {
		Packages []composerPackage `json:"packages"`
	}
	if err := json.Unmarshal(data, &v2); err == nil {
		return v2.Packages, nil
	}
	var v1 []composerPackage
	err := json.Unmarshal(data, &v1)
	return v1, err
}

// composerRequires returns the package names required directly by the
// global composer.json (best effort; a missing file means none are known).
func (c *collector) composerRequires(path string) map[string]bool {
	out := map[string]bool{}
	data, err := fsafe.ReadFile(c.env.Home, path, maxMetadataFile)
	if err != nil {
		return out
	}
	var cj struct {
		Require map[string]string `json:"require"`
	}
	if json.Unmarshal(data, &cj) == nil {
		for name := range cj.Require {
			out[name] = true
		}
	}
	return out
}

// trimVersionV turns "v1.2.3" into "1.2.3"; other strings are unchanged.
func trimVersionV(v string) string {
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9' {
		return v[1:]
	}
	return v
}
