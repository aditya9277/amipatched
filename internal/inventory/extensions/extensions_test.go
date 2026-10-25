package extensions

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeJar(t *testing.T, path string, entries map[string]string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(content))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
}

const chromeID = "aapocclcgogkmnckokdopfmhonfmgoek"

func TestDiscover(t *testing.T) {
	home := t.TempDir()
	write(t, filepath.Join(home, ".vscode/extensions/extensions.json"),
		`[{"identifier":{"id":"ms-python.python"},"version":"2026.1.0","location":{"path":"`+filepath.ToSlash(filepath.Join(home, ".vscode/extensions/ms-python.python-2026.1.0"))+`"},"metadata":{"publisherDisplayName":"Microsoft"}}]`)
	write(t, filepath.Join(home, ".cursor/extensions/esbenp.prettier-vscode-11.0.0/package.json"),
		`{"name":"prettier-vscode","publisher":"esbenp","version":"11.0.0"}`)
	ext := filepath.Join(home, ".config/google-chrome/Default/Extensions", chromeID, "1.2.3_0")
	write(t, filepath.Join(ext, "manifest.json"), `{"name":"__MSG_appName__","version":"1.2.3","default_locale":"en"}`)
	write(t, filepath.Join(ext, "_locales/en/messages.json"), `{"appname":{"message":"Slides"}}`)
	write(t, filepath.Join(home, ".config/google-chrome/Default/Cookies"), "never read")
	write(t, filepath.Join(home, ".mozilla/firefox/abc.default/extensions.json"),
		`{"addons":[{"id":"uBlock0@raymondhill.net","version":"1.60.0","type":"extension","location":"app-profile","defaultLocale":{"name":"uBlock Origin"}},{"id":"builtin@mozilla.org","version":"1.0","type":"extension","location":"app-builtin"}]}`)
	writeJar(t, filepath.Join(home, ".local/share/JetBrains/IntelliJIdea2026.2/rainbow/lib/rainbow.jar"),
		map[string]string{"META-INF/plugin.xml": `<idea-plugin><id>com.example.rainbow</id><name>Rainbow</name><version>3.1</version></idea-plugin>`})
	writeJar(t, filepath.Join(home, ".local/share/JetBrains/IntelliJIdea2026.2/broken/lib/other.jar"),
		map[string]string{"README": "no descriptor"})

	res := Discover(context.Background(), invenv.Env{Home: home, GOOS: "linux"})
	got := map[string]model.Item{}
	for _, it := range res.Items {
		got[it.Manager+" "+it.Name+"@"+it.Version] = it
	}
	want := []string{
		"chrome " + chromeID + "@1.2.3",
		"cursor esbenp.prettier-vscode@11.0.0",
		"firefox uBlock0@raymondhill.net@1.60.0",
		"jetbrains com.example.rainbow@3.1",
		"vscode ms-python.python@2026.1.0",
	}
	var keys []string
	for k := range got {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if !slices.Equal(keys, want) {
		t.Fatalf("items = %v\nwant %v\nwarnings %v", keys, want, res.Warnings)
	}
	if it := got["vscode ms-python.python@2026.1.0"]; it.Ecosystem != "VSCode" || it.Kind != model.KindExtension {
		t.Errorf("vscode item = %+v", it)
	}
	if it := got["chrome "+chromeID+"@1.2.3"]; it.Meta["display_name"] != "Slides" || it.Ecosystem != "" {
		t.Errorf("chrome item = %+v", it)
	}
	if it := got["jetbrains com.example.rainbow@3.1"]; it.Meta["ide"] != "jetbrains" || it.Meta["product"] != "IntelliJIdea2026.2" {
		t.Errorf("jetbrains item = %+v", it)
	}
}
