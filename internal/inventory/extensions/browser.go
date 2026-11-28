package extensions

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aditya9277/amipatched/internal/fsafe"
	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
)

// chromiumUserData lists each Chromium-based browser's user-data directory,
// relative to home, per OS (Chromium docs: user_data_dir.md).
var chromiumUserData = map[string][]struct{ dir, browser string }{
	"darwin": {
		{"Library/Application Support/Google/Chrome", "chrome"},
		{"Library/Application Support/Google/Chrome Beta", "chrome-beta"},
		{"Library/Application Support/Chromium", "chromium"},
		{"Library/Application Support/Microsoft Edge", "edge"},
		{"Library/Application Support/BraveSoftware/Brave-Browser", "brave"},
		{"Library/Application Support/Vivaldi", "vivaldi"},
	},
	"linux": {
		{".config/google-chrome", "chrome"},
		{".config/google-chrome-beta", "chrome-beta"},
		{".config/chromium", "chromium"},
		{".config/microsoft-edge", "edge"},
		{".config/BraveSoftware/Brave-Browser", "brave"},
		{".config/vivaldi", "vivaldi"},
	},
	"windows": {
		{"AppData/Local/Google/Chrome/User Data", "chrome"},
		{"AppData/Local/Chromium/User Data", "chromium"},
		{"AppData/Local/Microsoft/Edge/User Data", "edge"},
		{"AppData/Local/BraveSoftware/Brave-Browser/User Data", "brave"},
	},
}

// extensionID is Chromium's extension ID format: 32 letters a-p.
var extensionID = regexp.MustCompile(`^[a-p]{32}$`)

// chromiumBrowsers reads <user-data>/<profile>/Extensions/<id>/<version>/manifest.json
// for the "Default" and "Profile N" profiles. Nothing else in a profile is opened.
func chromiumBrowsers(env invenv.Env) invenv.Result {
	var res invenv.Result
	for _, b := range chromiumUserData[env.GOOS] {
		userData := filepath.Join(env.Home, filepath.FromSlash(b.dir))
		for _, profile := range realDirs(userData) {
			name := filepath.Base(profile)
			if name != "Default" && !strings.HasPrefix(name, "Profile ") {
				continue
			}
			for _, ext := range realDirs(filepath.Join(profile, "Extensions")) {
				if !extensionID.MatchString(filepath.Base(ext)) {
					continue
				}
				for _, verDir := range realDirs(ext) {
					if it, ok := chromiumItem(env, b.browser, filepath.Base(ext), verDir); ok {
						res.Items = append(res.Items, it)
					}
				}
			}
		}
	}
	return res
}

func chromiumItem(env invenv.Env, browser, id, dir string) (model.Item, bool) {
	manifest := filepath.Join(dir, "manifest.json")
	data, err := fsafe.ReadFile(env.Home, manifest, maxManifestJSON)
	if err != nil {
		return model.Item{}, false
	}
	var m struct {
		Name          string `json:"name"`
		Version       string `json:"version"`
		DefaultLocale string `json:"default_locale"`
	}
	if json.Unmarshal(data, &m) != nil || m.Version == "" {
		return model.Item{}, false
	}
	display := localizedName(env, dir, m.Name, m.DefaultLocale)
	return browserItem(browser, id, m.Version, dir, manifest, display), true
}

// localizedName resolves "__MSG_appName__" from
// _locales/<default_locale>/messages.json (Chrome extension i18n docs).
func localizedName(env invenv.Env, dir, name, locale string) string {
	key, ok := strings.CutPrefix(name, "__MSG_")
	if !ok || locale == "" || strings.ContainsAny(locale, `/\.`) {
		return cleanName(name)
	}
	key = strings.TrimSuffix(key, "__")
	data, err := fsafe.ReadFile(env.Home, filepath.Join(dir, "_locales", locale, "messages.json"), maxManifestJSON)
	if err != nil {
		return ""
	}
	var msgs map[string]struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(data, &msgs) != nil {
		return ""
	}
	for k, v := range msgs {
		if strings.EqualFold(k, key) {
			return cleanName(v.Message)
		}
	}
	return ""
}

// firefoxProfiles lists Firefox profile parents, relative to home.
var firefoxProfiles = map[string]string{
	"darwin":  "Library/Application Support/Firefox/Profiles",
	"linux":   ".mozilla/firefox",
	"windows": "AppData/Roaming/Mozilla/Firefox/Profiles",
}

const maxFirefoxIndex = 16 << 20

// firefox reads each profile's extensions.json (the add-on database; it holds
// no credentials) and keeps user-installed extensions.
func firefox(env invenv.Env) invenv.Result {
	var res invenv.Result
	parent, ok := firefoxProfiles[env.GOOS]
	if !ok {
		return res
	}
	for _, profile := range realDirs(filepath.Join(env.Home, filepath.FromSlash(parent))) {
		index := filepath.Join(profile, "extensions.json")
		data, err := fsafe.ReadFile(env.Home, index, maxFirefoxIndex)
		if err != nil {
			continue
		}
		var db struct {
			Addons []struct {
				ID            string `json:"id"`
				Version       string `json:"version"`
				Type          string `json:"type"`
				Location      string `json:"location"`
				DefaultLocale struct {
					Name string `json:"name"`
				} `json:"defaultLocale"`
			} `json:"addons"`
		}
		if json.Unmarshal(data, &db) != nil {
			res.Warnf("could not read Firefox add-ons in %s", profile)
			continue
		}
		for _, a := range db.Addons {
			// "app-profile" is the user's own installs; built-in and system add-ons ship with Firefox.
			if a.Type != "extension" || a.Location != "app-profile" || a.ID == "" || a.Version == "" {
				continue
			}
			res.Items = append(res.Items, browserItem("firefox", cleanName(a.ID), a.Version, profile, index, cleanName(a.DefaultLocale.Name)))
		}
	}
	return res
}

// browserItem builds an extension item. Browser extensions have no OSV
// ecosystem, so Ecosystem is empty; curated data can still match them by ID.
func browserItem(browser, id, version, location, evidence, display string) model.Item {
	meta := map[string]string{"browser": browser}
	if display != "" {
		meta["display_name"] = display
	}
	return model.Item{
		ID:         model.NewItemID(model.KindExtension, "", id, version, location),
		Kind:       model.KindExtension,
		Name:       id,
		Version:    version,
		Location:   location,
		Manager:    browser,
		Evidence:   []model.Evidence{{Path: evidence, Note: "installed " + browser + " extension"}},
		Confidence: model.Confirmed,
		Meta:       meta,
	}
}
