package globals

import (
	"bufio"
	"bytes"
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"

	"github.com/amipatched/amipatched/internal/fsafe"
)

// cargoInstalls reads `cargo install` records. Cargo keeps them in
// $CARGO_HOME/.crates2.json (current format) and .crates.toml (older), keyed
// by "name version (source)".
// Format: https://github.com/rust-lang/cargo/blob/master/src/cargo/ops/common_for_install_and_uninstall.rs
func (c *collector) cargoInstalls() {
	home := envDir("CARGO_HOME")
	if home == "" {
		home = c.home(".cargo")
	}
	keys, evidence := c.cargoKeysJSON(filepath.Join(home, ".crates2.json"))
	if evidence == "" {
		keys, evidence = c.cargoKeysTOML(filepath.Join(home, ".crates.toml"))
	}
	for _, key := range keys {
		c.addCrate(key, home, evidence)
	}
}

// cargoKeysJSON returns the install keys of .crates2.json.
func (c *collector) cargoKeysJSON(path string) ([]string, string) {
	data, err := fsafe.ReadFile(c.env.Home, path, maxMetadataFile)
	if err != nil {
		return nil, ""
	}
	var doc struct {
		Installs map[string]json.RawMessage `json:"installs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		c.res.Warnf("cargo: could not parse %s", path)
		return nil, ""
	}
	keys := make([]string, 0, len(doc.Installs))
	for k := range doc.Installs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, path
}

// cargoKeysTOML returns the quoted keys of .crates.toml lines such as
// "ripgrep 13.0.0 (registry+https://github.com/rust-lang/crates.io-index)" = ["rg"].
func (c *collector) cargoKeysTOML(path string) ([]string, string) {
	data, err := fsafe.ReadFile(c.env.Home, path, maxMetadataFile)
	if err != nil {
		return nil, ""
	}
	var keys []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		rest, ok := strings.CutPrefix(line, `"`)
		if !ok {
			continue
		}
		if key, _, ok := strings.Cut(rest, `"`); ok {
			keys = append(keys, key)
		}
	}
	return keys, path
}

// addCrate turns one install key into an item. Only crates from crates.io get
// the crates.io ecosystem; git and path installs keep their source in Meta.
func (c *collector) addCrate(key, cargoHome, evidence string) {
	name, rest, ok := strings.Cut(key, " ")
	if !ok {
		return
	}
	ver, source, _ := strings.Cut(rest, " ")
	source = strings.TrimSuffix(strings.TrimPrefix(source, "("), ")")
	if name == "" || ver == "" {
		return
	}
	eco, p := "", ""
	if strings.Contains(source, "crates.io-index") || strings.Contains(source, "index.crates.io") {
		eco, p = "crates.io", purl("cargo", "", name, ver)
	}
	it := pkgItem(eco, name, ver, p, cargoHome, "cargo", evidence, "cargo install record")
	it.Direct = true
	if eco == "" {
		it.Meta["source"] = source
	}
	c.res.Items = append(c.res.Items, it)
}
