package extensions

import (
	"archive/zip"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/amipatched/amipatched/internal/fsafe"
	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
)

// jetbrainsRoots is where JetBrains IDEs keep per-product directories,
// relative to home ("Directories used by the IDE", JetBrains docs). On macOS
// and Windows plugins live in <product>/plugins; on Linux directly in
// <product>.
var jetbrainsRoots = map[string]string{
	"darwin":  "Library/Application Support/JetBrains",
	"linux":   ".local/share/JetBrains",
	"windows": "AppData/Roaming/JetBrains",
}

// Caps for reading plugin jars: we only read the zip directory and the one
// META-INF/plugin.xml entry.
const (
	maxJarSize       = 256 << 20
	maxPluginXML     = 1 << 20
	maxJarsPerPlugin = 64
)

// jetbrains inventories installed plugins. Best effort: plugins whose
// plugin.xml can't be found are skipped.
func jetbrains(env invenv.Env) invenv.Result {
	var res invenv.Result
	rel, ok := jetbrainsRoots[env.GOOS]
	if !ok {
		return res
	}
	for _, product := range realDirs(filepath.Join(env.Home, filepath.FromSlash(rel))) {
		pluginsDir := filepath.Join(product, "plugins")
		if !isDir(pluginsDir) {
			pluginsDir = product
		}
		for _, plugin := range pluginCandidates(pluginsDir) {
			if it, ok := jetbrainsItem(env, filepath.Base(product), plugin); ok {
				res.Items = append(res.Items, it)
			}
		}
	}
	return res
}

// pluginCandidates returns plugin directories (with a lib/ folder) and
// single-jar plugins in a plugins directory.
func pluginCandidates(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		switch {
		case e.Type().IsDir() && isDir(filepath.Join(p, "lib")):
			out = append(out, p)
		case e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".jar"):
			out = append(out, p)
		}
	}
	return out
}

func jetbrainsItem(env invenv.Env, product, plugin string) (model.Item, bool) {
	jars := []string{plugin}
	if isDir(plugin) {
		jars = pluginJars(filepath.Join(plugin, "lib"), filepath.Base(plugin))
	}
	for _, jar := range jars {
		desc, err := readPluginXML(env, jar)
		if err != nil {
			continue
		}
		id := cleanName(desc.ID)
		if id == "" {
			id = cleanName(desc.Name)
		}
		if id == "" || desc.Version == "" {
			return model.Item{}, false
		}
		return model.Item{
			ID:         model.NewItemID(model.KindExtension, "", id, desc.Version, plugin),
			Kind:       model.KindExtension,
			Name:       id,
			Version:    cleanName(desc.Version),
			Location:   plugin,
			Manager:    "jetbrains",
			Evidence:   []model.Evidence{{Path: jar, Note: "JetBrains plugin installed in " + product}},
			Confidence: model.Confirmed,
			Meta:       map[string]string{"ide": "jetbrains", "product": product, "display_name": cleanName(desc.Name)},
		}, true
	}
	return model.Item{}, false
}

// pluginJars lists jars in lib/, the one named after the plugin first
// (that's where plugin.xml usually is).
func pluginJars(lib, pluginName string) []string {
	entries, err := os.ReadDir(lib)
	if err != nil {
		return nil
	}
	var jars []string
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".jar") {
			jars = append(jars, filepath.Join(lib, e.Name()))
		}
	}
	lower := strings.ToLower(pluginName)
	sort.SliceStable(jars, func(i, j int) bool {
		return strings.Contains(strings.ToLower(filepath.Base(jars[i])), lower) &&
			!strings.Contains(strings.ToLower(filepath.Base(jars[j])), lower)
	})
	if len(jars) > maxJarsPerPlugin {
		jars = jars[:maxJarsPerPlugin]
	}
	return jars
}

type pluginDescriptor struct {
	ID      string `xml:"id"`
	Name    string `xml:"name"`
	Version string `xml:"version"`
}

var errNoPluginXML = errors.New("no META-INF/plugin.xml")

// readPluginXML reads META-INF/plugin.xml from a jar. The jar is opened
// through os.Root (no symlink escape) and only that entry is decompressed,
// with a size cap.
func readPluginXML(env invenv.Env, jar string) (pluginDescriptor, error) {
	var desc pluginDescriptor
	if fsafe.IsDenied(env.Home, jar) {
		return desc, fsafe.ErrDenied
	}
	root, err := os.OpenRoot(filepath.Dir(jar))
	if err != nil {
		return desc, err
	}
	defer root.Close()
	if st, err := root.Lstat(filepath.Base(jar)); err != nil || !st.Mode().IsRegular() || st.Size() > maxJarSize {
		return desc, errors.New("not a regular jar within size limits")
	}
	f, err := root.Open(filepath.Base(jar))
	if err != nil {
		return desc, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return desc, err
	}
	zr, err := zip.NewReader(f, st.Size())
	if err != nil {
		return desc, err
	}
	for _, entry := range zr.File {
		if entry.Name != "META-INF/plugin.xml" {
			continue
		}
		if entry.UncompressedSize64 > maxPluginXML {
			return desc, fsafe.ErrTooLarge
		}
		rc, err := entry.Open()
		if err != nil {
			return desc, err
		}
		data, err := io.ReadAll(io.LimitReader(rc, maxPluginXML))
		rc.Close()
		if err != nil {
			return desc, err
		}
		err = xml.Unmarshal(data, &desc)
		return desc, err
	}
	return desc, errNoPluginXML
}
