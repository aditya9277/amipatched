package brew

import (
	"context"
	"encoding/json"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/amipatched/amipatched/internal/fsafe"
	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
)

// Ecosystem is the ecosystem name used for Homebrew items. Homebrew is not an
// OSV ecosystem; matching is delegated to `brew vulns`.
const Ecosystem = model.HomebrewEcosystem

// Manager is the manager name recorded on Homebrew items.
const Manager = "brew"

// Prefixes are the standard Homebrew install prefixes: Apple Silicon macOS,
// Intel macOS, and Linuxbrew. See https://docs.brew.sh/Installation.
var Prefixes = []string{"/opt/homebrew", "/usr/local", "/home/linuxbrew/.linuxbrew"}

// maxReceipt caps INSTALL_RECEIPT.json reads. Real receipts are a few KB.
const maxReceipt = 1 << 20

// receipt is the part of INSTALL_RECEIPT.json we read. Formula receipts keep
// the version in source.versions.stable; cask receipts in source.version.
// Format: https://github.com/Homebrew/brew/blob/main/Library/Homebrew/tab.rb
// (checked against real formula and cask receipts written by Homebrew 5.1).
type receipt struct {
	InstalledOnRequest bool `json:"installed_on_request"`
	Source             struct {
		Tap      string `json:"tap"`
		Version  string `json:"version"` // casks
		Versions struct {
			Stable string `json:"stable"` // formulae
		} `json:"versions"`
	} `json:"source"`
}

func discover(ctx context.Context, env invenv.Env) invenv.Result {
	var res invenv.Result
	for _, prefix := range Prefixes {
		if ctx.Err() != nil {
			break
		}
		discoverFormulae(env, prefix, &res)
		discoverCasks(env, prefix, &res)
	}
	sort.Slice(res.Items, func(i, j int) bool {
		a, b := res.Items[i], res.Items[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Location < b.Location
	})
	return res
}

// discoverFormulae reads <prefix>/Cellar/<formula>/<pkg_version>/.
func discoverFormulae(env invenv.Env, prefix string, res *invenv.Result) {
	cellar := env.Sys(prefix + "/Cellar")
	for _, name := range listDirs(env, cellar) {
		for _, pkgVersion := range listDirs(env, filepath.Join(cellar, name)) {
			res.Items = append(res.Items, formulaItem(env, prefix, name, pkgVersion, res))
		}
	}
}

func formulaItem(env invenv.Env, prefix, name, pkgVersion string, res *invenv.Result) model.Item {
	dir := filepath.Join(env.Sys(prefix+"/Cellar"), name, pkgVersion)
	item := model.Item{
		Kind:       model.KindBrewFormula,
		Name:       name,
		Version:    stripRevision(pkgVersion),
		Ecosystem:  Ecosystem,
		Location:   dir,
		Manager:    Manager,
		Confidence: model.Likely,
		Evidence:   []model.Evidence{{Path: dir, Note: "Homebrew Cellar directory name"}},
		Meta:       map[string]string{"pkg_version": pkgVersion, "prefix": prefix},
	}
	receiptPath := filepath.Join(dir, "INSTALL_RECEIPT.json")
	if rc, ok := readReceipt(env, receiptPath, res); ok {
		if rc.Source.Versions.Stable != "" {
			item.Version = rc.Source.Versions.Stable
		}
		applyReceipt(&item, rc, receiptPath)
	}
	if fsafe.Exists(env.Sys(prefix + "/var/homebrew/pinned/" + name)) {
		// `brew pin` records pins as symlinks in HOMEBREW_PINNED_KEGS
		// (<prefix>/var/homebrew/pinned), see Library/Homebrew/formula_pin.rb.
		item.Meta["pinned"] = "true"
	}
	if rt := UpstreamRuntime(name); rt != "" {
		item.Meta["upstream_runtime"] = rt
	}
	item.ID = model.NewItemID(item.Kind, Ecosystem, item.Name, item.Version, item.Location)
	return item
}

// discoverCasks reads <prefix>/Caskroom/<token>/<version>/ and the cask's
// .metadata/INSTALL_RECEIPT.json.
func discoverCasks(env invenv.Env, prefix string, res *invenv.Result) {
	caskroom := env.Sys(prefix + "/Caskroom")
	for _, token := range listDirs(env, caskroom) {
		tokenDir := filepath.Join(caskroom, token)
		receiptPath := filepath.Join(tokenDir, ".metadata", "INSTALL_RECEIPT.json")
		rc, haveReceipt := readReceipt(env, receiptPath, res)
		for _, ver := range listDirs(env, tokenDir) {
			dir := filepath.Join(tokenDir, ver)
			item := model.Item{
				Kind:       model.KindBrewCask,
				Name:       token,
				Version:    ver,
				Ecosystem:  Ecosystem,
				Location:   dir,
				Manager:    Manager,
				Confidence: model.Likely,
				Evidence:   []model.Evidence{{Path: dir, Note: "Homebrew Caskroom directory name"}},
				Meta:       map[string]string{"prefix": prefix},
			}
			if haveReceipt {
				applyReceipt(&item, rc, receiptPath)
			}
			item.ID = model.NewItemID(item.Kind, Ecosystem, item.Name, item.Version, item.Location)
			res.Items = append(res.Items, item)
		}
	}
}

// applyReceipt copies receipt facts onto an item and upgrades its confidence.
func applyReceipt(item *model.Item, rc receipt, path string) {
	item.Confidence = model.Confirmed
	item.Evidence = []model.Evidence{{Path: path, Note: "Homebrew install receipt"}}
	if rc.InstalledOnRequest {
		item.Meta["installed_on_request"] = "true"
	} else {
		item.Meta["installed_on_request"] = "false"
	}
	if tap := cleanTap(rc.Source.Tap); tap != "" {
		item.Meta["tap"] = tap
	}
}

// readReceipt parses a receipt. A missing receipt is normal (very old installs);
// a malformed one is worth a warning.
func readReceipt(env invenv.Env, path string, res *invenv.Result) (receipt, bool) {
	var rc receipt
	b, err := fsafe.ReadFile(env.Home, path, maxReceipt)
	if err != nil {
		return rc, false
	}
	if err := json.Unmarshal(b, &rc); err != nil {
		res.Warnf("brew: could not parse %s; using the directory name as the version", path)
		return rc, false
	}
	return rc, true
}

// listDirs returns the visible subdirectory names of dir, sorted. Dot entries
// (like a cask's .metadata) and symlinks are skipped.
func listDirs(env invenv.Env, dir string) []string {
	names, err := fsafe.ReadDirNames(env.Home, dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, n := range names {
		if strings.HasPrefix(n, ".") {
			continue
		}
		if isRealDir(filepath.Join(dir, n)) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

var revisionSuffix = regexp.MustCompile(`_\d+$`)

// stripRevision turns a Homebrew pkg_version like "3.12.7_1" into the
// upstream version "3.12.7". The "_N" suffix is Homebrew's own rebuild counter.
func stripRevision(pkgVersion string) string {
	return revisionSuffix.ReplaceAllString(pkgVersion, "")
}

var tapPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}/[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// cleanTap accepts only "user/repo" shaped tap names, since receipts are
// files on disk that anything running as the user could have written.
func cleanTap(tap string) string {
	if tapPattern.MatchString(tap) {
		return tap
	}
	return ""
}

// runtimeFormulae maps Homebrew formula base names (before any "@") to the
// canonical runtime they install.
var runtimeFormulae = map[string]string{
	"node":    model.RuntimeNode,
	"php":     model.RuntimePHP,
	"python":  model.RuntimePython,
	"go":      model.RuntimeGo,
	"ruby":    model.RuntimeRuby,
	"openjdk": model.RuntimeJava,
	"rust":    model.RuntimeRust,
	"deno":    model.RuntimeDeno,
	"bun":     model.RuntimeBun,
	"dotnet":  model.RuntimeDotnet,
}

// UpstreamRuntime returns the canonical runtime name for a runtime formula
// ("php@8.3" -> "php", "openjdk@21" -> "java", "oven-sh/bun/bun" -> "bun"),
// or "" for other formulae.
func UpstreamRuntime(formula string) string {
	base := formula
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	if i := strings.Index(base, "@"); i >= 0 {
		base = base[:i]
	}
	return runtimeFormulae[base]
}
