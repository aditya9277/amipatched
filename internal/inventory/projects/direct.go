package projects

import (
	"encoding/json"
	"path"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/aditya9277/amipatched/internal/inventory/ioc"
)

// directNames collects the dependency names a project declares directly, per
// OSV ecosystem, from its manifests. SCALIBR's lockfile extractors don't say
// which packages are direct, so we cross-check package names against the
// manifest. Best effort: npm, PyPI, Packagist, Go, crates.io and RubyGems.
// Names are compared after normalizeDep.
type directNames map[string]map[string]bool

func (d directNames) add(eco, name string) {
	if name == "" {
		return
	}
	if d[eco] == nil {
		d[eco] = map[string]bool{}
	}
	d[eco][normalizeDep(eco, name)] = true
}

func (d directNames) has(eco, name string) bool {
	return d[eco][normalizeDep(eco, name)]
}

// normalizeDep makes names comparable: PyPI names use PEP 503
// normalization; other ecosystems compare case-insensitively.
func normalizeDep(eco, name string) string {
	if eco == "PyPI" {
		return ioc.NormalizeName(name)
	}
	return strings.ToLower(name)
}

// addManifest records the direct dependencies declared in one manifest.
func (d directNames) addManifest(rel string, data []byte) {
	name := path.Base(rel)
	switch {
	case name == "package.json":
		d.addJSONKeys("npm", data, "dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
	case name == "composer.json":
		d.addJSONKeys("Packagist", data, "require", "require-dev")
	case name == "go.mod":
		d.addGoMod(data)
	case name == "Cargo.toml":
		d.addCargo(data)
	case name == "pyproject.toml":
		d.addPyproject(data)
	case name == "Pipfile":
		d.addPipfile(data)
	case strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt"):
		d.addRequirements(data)
	case name == "Gemfile" || name == "gems.rb":
		d.addGemfile(data)
	}
}

func (d directNames) addJSONKeys(eco string, data []byte, keys ...string) {
	var doc map[string]json.RawMessage
	if json.Unmarshal(data, &doc) != nil {
		return
	}
	for _, k := range keys {
		var deps map[string]any
		if json.Unmarshal(doc[k], &deps) != nil {
			continue
		}
		for dep := range deps {
			d.add(eco, dep)
		}
	}
}

// addGoMod records require lines not marked "// indirect"
// (https://go.dev/ref/mod#go-mod-file-require).
func (d directNames) addGoMod(data []byte) {
	inBlock := false
	for _, line := range meaningfulLines(data) {
		switch {
		case strings.HasPrefix(line, "require ("):
			inBlock = true
			continue
		case inBlock && line == ")":
			inBlock = false
			continue
		}
		spec, ok := strings.CutPrefix(line, "require ")
		if !ok && !inBlock {
			continue
		}
		if !ok {
			spec = line
		}
		if strings.Contains(spec, "// indirect") {
			continue
		}
		if f := strings.Fields(spec); len(f) >= 2 {
			d.add("Go", f[0])
		}
	}
}

func (d directNames) addCargo(data []byte) {
	var doc map[string]map[string]any
	if _, err := toml.Decode(string(data), &doc); err != nil {
		return
	}
	for _, table := range []string{"dependencies", "dev-dependencies", "build-dependencies"} {
		for dep := range doc[table] {
			d.add("crates.io", dep)
		}
	}
}

func (d directNames) addPyproject(data []byte) {
	var doc struct {
		Project struct {
			Dependencies         []string            `toml:"dependencies"`
			OptionalDependencies map[string][]string `toml:"optional-dependencies"`
		} `toml:"project"`
		DependencyGroups map[string][]any `toml:"dependency-groups"`
		Tool             struct {
			Poetry struct {
				Dependencies map[string]any `toml:"dependencies"`
				Group        map[string]struct {
					Dependencies map[string]any `toml:"dependencies"`
				} `toml:"group"`
			} `toml:"poetry"`
		} `toml:"tool"`
	}
	if _, err := toml.Decode(string(data), &doc); err != nil {
		return
	}
	for _, req := range doc.Project.Dependencies {
		d.add("PyPI", requirementName(req))
	}
	for _, reqs := range doc.Project.OptionalDependencies {
		for _, req := range reqs {
			d.add("PyPI", requirementName(req))
		}
	}
	for _, reqs := range doc.DependencyGroups {
		for _, req := range reqs {
			if s, ok := req.(string); ok {
				d.add("PyPI", requirementName(s))
			}
		}
	}
	for dep := range doc.Tool.Poetry.Dependencies {
		if dep != "python" {
			d.add("PyPI", dep)
		}
	}
	for _, g := range doc.Tool.Poetry.Group {
		for dep := range g.Dependencies {
			d.add("PyPI", dep)
		}
	}
}

func (d directNames) addPipfile(data []byte) {
	var doc map[string]map[string]any
	if _, err := toml.Decode(string(data), &doc); err != nil {
		return
	}
	for _, table := range []string{"packages", "dev-packages"} {
		for dep := range doc[table] {
			d.add("PyPI", dep)
		}
	}
}

func (d directNames) addRequirements(data []byte) {
	for _, line := range meaningfulLines(data) {
		if strings.HasPrefix(line, "-") {
			continue // options such as -r, -e, --hash
		}
		d.add("PyPI", requirementName(line))
	}
}

// requirementPrefix matches the distribution name at the start of a PEP 508
// requirement ("requests[socks]>=2.0; python_version>'3'").
var requirementPrefix = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)`)

func requirementName(req string) string {
	if m := requirementPrefix.FindStringSubmatch(req); m != nil {
		return m[1]
	}
	return ""
}

var gemLine = regexp.MustCompile(`^\s*gem\s+["']([^"']+)["']`)

func (d directNames) addGemfile(data []byte) {
	for _, line := range meaningfulLines(data) {
		if m := gemLine.FindStringSubmatch(line); m != nil {
			d.add("RubyGems", m[1])
		}
	}
}
