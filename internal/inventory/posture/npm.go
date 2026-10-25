package posture

import (
	"path/filepath"
	"strings"

	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
)

// npm 12.0.0 (released 2026-07-08) stopped running dependency install
// scripts by default; older versions run them unless ignore-scripts is set.
const npmScriptsSafeVersion = "12.0.0"

// checkNpm reports old npm versions that still run install scripts.
func checkNpm(env invenv.Env, inv *model.Inventory) []model.Observation {
	old := selectOlder(toolVersions(env, inv, "npm"), "", npmScriptsSafeVersion)
	if len(old) == 0 {
		return nil
	}
	npmrc := filepath.Join(env.Home, ".npmrc")
	if npmIgnoresScripts(env, npmrc) {
		return nil
	}
	o := newObservation(CodeNpmInstallScripts, subjectFor("npm", old), model.ImpactMedium)
	o.Title = "Your npm runs install scripts from every package you install"
	o.Detail = "npm versions before 12 run a package's install scripts automatically. " +
		"That is how most npm attacks get onto laptops: the malicious axios 1.14.1 " +
		"(live for about 3 hours on 31 March 2026) used a postinstall script to drop a " +
		"remote-access trojan, and the Shai-Hulud worm spread the same way. " +
		"npm 12 (July 2026) blocks dependency install scripts by default and lets you " +
		"approve the few packages that really need them with `npm approve-scripts`."
	o.Advice = []string{
		"Upgrade npm: `npm install -g npm@12` (or update Node.js, which ships a newer npm).",
		"Or, on your current npm, add `ignore-scripts=true` to ~/.npmrc.",
	}
	o.Items = itemIDs(old)
	o.Evidence = append(toolEvidence("npm", old), model.Evidence{Path: npmrc, Note: "no ignore-scripts=true setting found"})
	o.Refs = []model.Reference{{Type: "WEB", URL: "https://docs.npmjs.com/cli/v11/using-npm/config#ignore-scripts"}}
	return []model.Observation{o}
}

// npmIgnoresScripts reports whether ignore-scripts is turned on in ~/.npmrc
// or the environment. Only that one key is read from ~/.npmrc.
func npmIgnoresScripts(env invenv.Env, npmrc string) bool {
	for _, k := range []string{"npm_config_ignore_scripts", "NPM_CONFIG_IGNORE_SCRIPTS"} {
		if strings.EqualFold(strings.TrimSpace(getenv(k)), "true") {
			return true
		}
	}
	lines, ok := readLines(env, npmrc)
	if !ok {
		return false
	}
	v, found := iniValue(lines, "ignore-scripts")
	return found && strings.EqualFold(v, "true")
}
