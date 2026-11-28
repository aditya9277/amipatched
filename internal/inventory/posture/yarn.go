package posture

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aditya9277/amipatched/internal/fsafe"
	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
)

// Yarn (berry) added npmMinimalAgeGate in 4.10.0 and made "1d" the default in
// 4.15.0; enableScripts:false is the default since 4.14.0.
// Source: https://yarnpkg.com/configuration/yarnrc#npmMinimalAgeGate
const (
	yarnBerryMin       = "2.0.0"
	yarnSafeDefault    = "4.15.0"
	yarnAgeGateSetting = "npmMinimalAgeGate"
)

// yarnPathRE pulls the version out of a checked-in release like
// ".yarn/releases/yarn-4.5.0.cjs".
var yarnPathRE = regexp.MustCompile(`yarn-([0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.-]*?)\.c?js$`)

// checkYarn reports yarn berry projects that install fresh releases at once.
func checkYarn(env invenv.Env, inv *model.Inventory) []model.Observation {
	globalRC := filepath.Join(env.Home, ".yarnrc.yml")
	global := yarnGateSetting(env, globalRC)
	var out []model.Observation
	for _, p := range inv.Projects {
		if !hasLockfile(p, "yarn.lock") {
			continue
		}
		rc := filepath.Join(p.Path, ".yarnrc.yml")
		if !fsafe.Exists(rc) {
			continue // no .yarnrc.yml: yarn classic, which has no age gate at all
		}
		if o, ok := yarnProject(env, p, rc, global); ok {
			out = append(out, o)
		}
	}
	return out
}

// yarnProject decides whether one berry project needs an observation.
func yarnProject(env invenv.Env, p model.Project, rc string, global releaseAgeSetting) (model.Observation, bool) {
	setting := yarnGateSetting(env, rc)
	if !setting.Found {
		setting = global
	}
	if setting.Found && setting.Positive {
		return model.Observation{}, false
	}
	ver, verPath := yarnProjectVersion(env, p, rc)
	explicitZero := setting.Found && !setting.Positive
	oldBerry := ver != "" && !olderThan(ver, yarnBerryMin) && olderThan(ver, yarnSafeDefault)
	if !explicitZero && !oldBerry {
		return model.Observation{}, false
	}
	o := newObservation(CodeYarnNoAgeGate, p.Name, model.ImpactMedium)
	o.Title = "Yarn installs brand-new package releases the moment they appear"
	o.Detail = "Fresh releases are where poisoned versions live: axios 1.14.1 was malicious " +
		"for about 3 hours in March 2026, and anyone who waited a day never got it. " +
		"Yarn's npmMinimalAgeGate makes it wait before using a new release. " +
		"Yarn 4.15 waits one day by default; older Yarn doesn't wait unless you set it."
	if explicitZero {
		o.Detail += " Here it is set to 0, which turns the wait off."
	}
	o.Advice = []string{
		"Upgrade Yarn in this project: `yarn set version stable` (4.15 or later).",
		"Or add `npmMinimalAgeGate: 1d` to .yarnrc.yml.",
	}
	o.Projects = []string{p.ID}
	o.Evidence = []model.Evidence{{Path: rc, Note: "no non-zero npmMinimalAgeGate"}}
	if ver != "" {
		o.Evidence = append(o.Evidence, model.Evidence{Path: verPath, Note: "uses Yarn " + ver})
	}
	o.Refs = []model.Reference{{Type: "WEB", URL: "https://yarnpkg.com/configuration/yarnrc#npmMinimalAgeGate"}}
	return o, true
}

// yarnGateSetting reads npmMinimalAgeGate from a .yarnrc.yml. That file can
// hold npmAuthToken, so only this one key is extracted.
func yarnGateSetting(env invenv.Env, path string) releaseAgeSetting {
	lines, ok := readLines(env, path)
	if !ok {
		return releaseAgeSetting{}
	}
	v, found := yamlTopValue(lines, yarnAgeGateSetting)
	if !found {
		return releaseAgeSetting{}
	}
	return releaseAgeSetting{Path: path, Found: true, Positive: isPositiveSetting(v)}
}

// yarnProjectVersion finds the Yarn version a project uses: the checked-in
// release named by yarnPath, else package.json's packageManager field.
func yarnProjectVersion(env invenv.Env, p model.Project, rc string) (ver, evidence string) {
	if lines, ok := readLines(env, rc); ok {
		if yp, found := yamlTopValue(lines, "yarnPath"); found {
			if m := yarnPathRE.FindStringSubmatch(yp); m != nil {
				return m[1], rc
			}
		}
	}
	pkg := filepath.Join(p.Path, "package.json")
	b, err := fsafe.ReadFile(env.Home, pkg, maxConfigBytes)
	if err != nil {
		return "", ""
	}
	var manifest struct {
		PackageManager string `json:"packageManager"`
	}
	if json.Unmarshal(b, &manifest) != nil {
		return "", ""
	}
	name, v, ok := strings.Cut(manifest.PackageManager, "@")
	if !ok || name != "yarn" {
		return "", ""
	}
	v, _, _ = strings.Cut(v, "+") // drop the "+sha512.…" integrity suffix
	return v, pkg
}
