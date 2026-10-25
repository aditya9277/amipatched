package extensions

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/amipatched/amipatched/internal/fsafe"
	"github.com/amipatched/amipatched/internal/inventory/invenv"
	sa "github.com/amipatched/amipatched/internal/inventory/scalibradapter"
	"github.com/amipatched/amipatched/internal/model"
)

// vscodeEcosystem is the OSV ecosystem for VS Code extensions
// (osv-schema osvconstants.EcosystemVSCode).
const vscodeEcosystem = "VSCode"

// vscodeDirs are extension directories of VS Code and its forks, relative to home.
var vscodeDirs = []struct{ dir, editor string }{
	{".vscode/extensions", "vscode"},
	{".vscode-insiders/extensions", "vscode-insiders"},
	{".vscode-oss/extensions", "vscodium"},
	{".vscode-server/extensions", "vscode-server"},
	{".cursor/extensions", "cursor"},
	{".cursor-server/extensions", "cursor-server"},
	{".windsurf/extensions", "windsurf"},
}

const maxManifestJSON = 1 << 20

// vscodeFamily reads each editor's extensions.json with SCALIBR. Editors
// without a readable extensions.json (older versions) fall back to reading
// each extension folder's package.json.
func vscodeFamily(ctx context.Context, env invenv.Env) invenv.Result {
	var res invenv.Result
	for _, d := range vscodeDirs {
		dir := filepath.Join(env.Home, filepath.FromSlash(d.dir))
		if !isDir(dir) {
			continue // editor not installed
		}
		items, warns := fromExtensionsJSON(ctx, env, dir, d.editor)
		res.Warnings = append(res.Warnings, warns...)
		if len(items) == 0 {
			items = fromPackageJSONs(env, dir, d.editor)
		}
		res.Items = append(res.Items, items...)
	}
	return res
}

func fromExtensionsJSON(ctx context.Context, env invenv.Env, dir, editor string) ([]model.Item, []string) {
	index := filepath.Join(dir, "extensions.json")
	if !fsafe.Exists(index) {
		return nil, nil
	}
	pkgs, warns, err := sa.Run(ctx, sa.Request{Home: env.Home, Root: dir, Files: []sa.File{{Path: index, Extractor: sa.VSCodeExt}}})
	if err != nil {
		return nil, append(warns, editor+" extensions: "+err.Error())
	}
	var items []model.Item
	for _, p := range pkgs {
		loc := p.Location
		if loc == "" {
			loc = dir
		}
		items = append(items, vscodeItem(p.Name, p.Version, loc, editor, index))
	}
	return items, warns
}

// fromPackageJSONs reads <dir>/<publisher.name-version>/package.json.
func fromPackageJSONs(env invenv.Env, dir, editor string) []model.Item {
	var items []model.Item
	for _, ext := range realDirs(dir) {
		manifest := filepath.Join(ext, "package.json")
		data, err := fsafe.ReadFile(env.Home, manifest, maxManifestJSON)
		if err != nil {
			continue
		}
		var pkg struct {
			Name      string `json:"name"`
			Publisher string `json:"publisher"`
			Version   string `json:"version"`
		}
		if json.Unmarshal(data, &pkg) != nil || pkg.Name == "" || pkg.Publisher == "" || pkg.Version == "" {
			continue
		}
		id := strings.ToLower(pkg.Publisher + "." + pkg.Name)
		items = append(items, vscodeItem(id, pkg.Version, ext, editor, manifest))
	}
	return items
}

func vscodeItem(id, version, location, editor, evidence string) model.Item {
	id = cleanName(id)
	return model.Item{
		ID:         model.NewItemID(model.KindExtension, vscodeEcosystem, id, version, location),
		Kind:       model.KindExtension,
		Name:       id,
		Version:    version,
		Ecosystem:  vscodeEcosystem,
		Location:   location,
		Manager:    editor,
		Evidence:   []model.Evidence{{Path: evidence, Note: "installed " + editor + " extension"}},
		Confidence: model.Confirmed,
		Meta:       map[string]string{"editor": editor},
	}
}
