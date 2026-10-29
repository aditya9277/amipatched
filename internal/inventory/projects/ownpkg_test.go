package projects

import (
	"path/filepath"
	"testing"

	sa "github.com/amipatched/amipatched/internal/inventory/scalibradapter"
	"github.com/amipatched/amipatched/internal/model"
)

// The user's own packages must never become items: they would be matched
// against unrelated public packages and, in online mode, their (possibly
// private) names would be sent to api.osv.dev. The first real scan sent
// "acme-tools-v2" because pyproject said "acme_tools_v2".
func TestKeepPackageDropsOwnAndLocalPackages(t *testing.T) {
	local := map[string]bool{"acme_tools_v2": true, "web": true}
	cases := []struct {
		pkg  sa.Package
		keep bool
	}{
		{sa.Package{Name: "acme-tools-v2", Version: "0.1.0", Ecosystem: "PyPI"}, false}, // PEP 503 spelling
		{sa.Package{Name: "web", Version: "1.0.0", Ecosystem: "npm"}, false},
		{sa.Package{Name: "shared", Version: "1.0.0", Ecosystem: "npm", Meta: map[string]string{"npm_source": "LOCAL"}}, false},
		{sa.Package{Name: "lodash", Version: "4.17.11", Ecosystem: "npm", Meta: map[string]string{"npm_source": "PUBLIC_REGISTRY"}}, true},
		{sa.Package{Name: "acme-tools", Version: "1.0.0", Ecosystem: "PyPI"}, true}, // a different name
	}
	for _, tc := range cases {
		if got := keepPackage(tc.pkg, local); got != tc.keep {
			t.Errorf("%s %s: keep=%v, want %v", tc.pkg.Ecosystem, tc.pkg.Name, got, tc.keep)
		}
	}
}

func TestPrivateRegistryPackagesAreMarked(t *testing.T) {
	it := packageItem(sa.Package{Name: "@acme/ui", Version: "2.0.0", Ecosystem: "npm", Location: "/p/package-lock.json",
		Meta: map[string]string{"npm_source": "OTHER"}}, "pr_1", directNames{})
	if it.Meta[model.MetaPrivateSource] != "true" {
		t.Errorf("meta = %v", it.Meta)
	}
	pub := packageItem(sa.Package{Name: "react", Version: "19.0.0", Ecosystem: "npm", Location: "/p/package-lock.json",
		Meta: map[string]string{"npm_source": "PUBLIC_REGISTRY"}}, "pr_1", directNames{})
	if pub.Meta[model.MetaPrivateSource] != "" {
		t.Errorf("public package marked private: %v", pub.Meta)
	}
}

func TestLocalInstallDetectsEditableAndFileInstalls(t *testing.T) {
	home := t.TempDir()
	site := filepath.Join(home, "code", "app", ".venv", "lib", "python3.12", "site-packages")
	writeTree(t, site, map[string]string{
		"app-0.1.0.dist-info/METADATA":        "Name: app\nVersion: 0.1.0\n",
		"app-0.1.0.dist-info/direct_url.json": `{"url": "file:///home/u/code/app", "dir_info": {"editable": true}}`,
		"lib-1.0.dist-info/METADATA":          "Name: lib\nVersion: 1.0\n",
		"lib-1.0.dist-info/direct_url.json":   `{"url": "https://files.pythonhosted.org/lib-1.0.whl", "archive_info": {}}`,
		"req-2.0.dist-info/METADATA":          "Name: req\nVersion: 2.0\n",
	})
	env := testEnv(home)
	for name, want := range map[string]bool{"app-0.1.0": true, "lib-1.0": false, "req-2.0": false} {
		if got := localInstall(env, filepath.Join(site, name+".dist-info", "METADATA")); got != want {
			t.Errorf("%s: localInstall=%v, want %v", name, got, want)
		}
	}
}
