package posture

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/aditya9277/amipatched/internal/fsafe"
	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
)

// checkLockfiles reports projects that declare dependencies but don't lock them.
func checkLockfiles(env invenv.Env, inv *model.Inventory) []model.Observation {
	var out []model.Observation
	for _, p := range inv.Projects {
		if len(p.Manifests) == 0 || len(p.Lockfiles) > 0 || onlyRequirementsFiles(p.Manifests) {
			continue
		}
		o := newObservation(CodeProjectNoLockfile, p.Name, model.ImpactLow)
		o.Title = "This project has no lockfile, so every install can pull different versions"
		o.Detail = "A lockfile records the exact version of every dependency. Without one, " +
			"each install picks whatever is newest that day, including a release that was " +
			"published (or hijacked) an hour ago. It also means amipatched can only guess " +
			"which versions you really run."
		o.Advice = []string{"Run your package manager's install once and commit the lockfile it creates (package-lock.json, pnpm-lock.yaml, uv.lock, poetry.lock, Cargo.lock, composer.lock, Gemfile.lock, go.sum)."}
		o.Projects = []string{p.ID}
		for _, m := range p.Manifests {
			o.Evidence = append(o.Evidence, model.Evidence{Path: filepath.Join(p.Path, m), Note: "manifest without a lockfile"})
		}
		out = append(out, o)
	}
	return out
}

// onlyRequirementsFiles: requirements*.txt usually pins versions itself, so a
// project that only has those isn't "missing a lockfile" in a useful sense.
func onlyRequirementsFiles(manifests []string) bool {
	for _, m := range manifests {
		base := strings.ToLower(filepath.Base(m))
		if !strings.HasPrefix(base, "requirements") || !strings.HasSuffix(base, ".txt") {
			return false
		}
	}
	return true
}

// checkEnvFiles reports .env files in git projects that git would not ignore.
// The .env files themselves are never opened: we only list the directory.
func checkEnvFiles(env invenv.Env, inv *model.Inventory) []model.Observation {
	var out []model.Observation
	global := globalIgnoreRules(env)
	for _, p := range inv.Projects {
		if !p.Git {
			continue
		}
		envFiles := envFilesIn(env, p.Path)
		if len(envFiles) == 0 {
			continue
		}
		gitignore := filepath.Join(p.Path, ".gitignore")
		rules := append(append([]ignoreRule{}, global...), ignoreRulesFrom(env, filepath.Join(p.Path, ".git", "info", "exclude"))...)
		rules = append(rules, ignoreRulesFrom(env, gitignore)...)
		var exposed []string
		for _, name := range envFiles {
			if !isIgnored(rules, name) {
				exposed = append(exposed, name)
			}
		}
		if len(exposed) > 0 {
			out = append(out, envObservation(p, exposed, gitignore))
		}
	}
	return out
}

func envObservation(p model.Project, exposed []string, gitignore string) model.Observation {
	o := newObservation(CodeEnvNotIgnored, p.Name, model.ImpactHigh)
	o.Title = "A .env file in this git project isn't ignored, so it can be committed by accident"
	o.Detail = ".env files usually hold API keys and passwords. If git doesn't ignore them, " +
		"one `git add .` puts them in your history, and one push puts them on GitHub, where " +
		"bots scan new commits for keys within minutes. amipatched only noticed that the " +
		"file exists; it never reads what is inside."
	o.Advice = []string{
		"Add `.env*` and then `!.env.example` to .gitignore.",
		"If the file was ever committed, rotate (replace) every key in it. Deleting it from history isn't enough once it has been pushed.",
	}
	o.Projects = []string{p.ID}
	for _, name := range exposed {
		o.Evidence = append(o.Evidence, model.Evidence{Path: filepath.Join(p.Path, name), Note: "present, not ignored by git (contents not read)"})
	}
	note := "no rule ignores the .env file"
	if !fsafe.Exists(gitignore) {
		note = "no .gitignore file"
	}
	o.Evidence = append(o.Evidence, model.Evidence{Path: gitignore, Note: note})
	o.Refs = []model.Reference{{Type: "WEB", URL: "https://git-scm.com/docs/gitignore"}}
	return o
}

// envFilesIn lists .env and .env.* regular files in dir, skipping templates
// that are meant to be committed (.env.example and friends).
func envFilesIn(env invenv.Env, dir string) []string {
	names, err := fsafe.ReadDirNames(env.Home, dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, name := range names {
		if !isEnvFileName(name) || isEnvTemplate(name) {
			continue
		}
		st, err := os.Lstat(filepath.Join(dir, name)) // metadata only, never opened
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func isEnvFileName(name string) bool {
	lower := strings.ToLower(name)
	return lower == ".env" || strings.HasPrefix(lower, ".env.")
}

var envTemplateSuffixes = []string{".example", ".sample", ".template", ".dist", ".defaults"}

func isEnvTemplate(name string) bool {
	lower := strings.ToLower(name)
	for _, s := range envTemplateSuffixes {
		if strings.HasSuffix(lower, s) {
			return true
		}
	}
	return false
}

// globalIgnoreRules reads git's default global excludes file
// ($XDG_CONFIG_HOME/git/ignore or ~/.config/git/ignore). A custom
// core.excludesFile is not followed.
func globalIgnoreRules(env invenv.Env) []ignoreRule {
	path := filepath.Join(env.Home, ".config", "git", "ignore")
	if x := getenv("XDG_CONFIG_HOME"); x != "" {
		path = filepath.Join(x, "git", "ignore")
	}
	return ignoreRulesFrom(env, path)
}

func ignoreRulesFrom(env invenv.Env, path string) []ignoreRule {
	lines, ok := readLines(env, path)
	if !ok {
		return nil
	}
	return parseIgnore(lines)
}
