package ioc

import (
	"os"
	"path/filepath"
	"sort"

	"github.com/aditya9277/amipatched/internal/fsafe"
	"github.com/aditya9277/amipatched/internal/inventory/invenv"
)

// globalSitePatterns are glob patterns (relative to home) for Python
// environments outside projects: user site-packages, pipx and uv tool venvs,
// pyenv/mise/asdf installs and conda.
var globalSitePatterns = []string{
	".local/lib/python*/site-packages",                              // Linux user site (PEP 370)
	"Library/Python/*/lib/python/site-packages",                     // macOS user site
	".local/pipx/venvs/*/lib/python*/site-packages",                 // pipx (older default)
	".local/share/pipx/venvs/*/lib/python*/site-packages",           // pipx (XDG default)
	".local/share/uv/tools/*/lib/python*/site-packages",             // uv tool install
	".pyenv/versions/*/lib/python*/site-packages",                   // pyenv versions
	".pyenv/versions/*/envs/*/lib/python*/site-packages",            // pyenv-virtualenv
	".local/share/mise/installs/python/*/lib/python*/site-packages", // mise
	".asdf/installs/python/*/lib/python*/site-packages",             // asdf
	"miniconda3/lib/python*/site-packages",
	"anaconda3/lib/python*/site-packages",
	"miniforge3/lib/python*/site-packages",
	"AppData/Roaming/Python/Python*/site-packages", // Windows user site
	"AppData/Roaming/uv/tools/*/Lib/site-packages", // Windows uv tools
}

// systemSitePatterns are absolute patterns resolved through env.Sys.
var systemSitePatterns = []string{
	"/opt/homebrew/lib/python3*/site-packages", // Homebrew (Apple silicon)
	"/usr/local/lib/python3*/site-packages",    // Homebrew (Intel) and source installs
	"/usr/local/lib/python3*/dist-packages",    // Debian/Ubuntu pip installs
	"/usr/lib/python3/dist-packages",           // Debian/Ubuntu system packages
}

// GlobalSitePackages returns existing site-packages directories outside
// projects. Symlinked directories are skipped (they point at one of the
// others, and we never follow links into unknown places).
func GlobalSitePackages(env invenv.Env) []string {
	var patterns []string
	for _, p := range globalSitePatterns {
		patterns = append(patterns, filepath.Join(env.Home, filepath.FromSlash(p)))
	}
	for _, p := range systemSitePatterns {
		patterns = append(patterns, env.Sys(filepath.FromSlash(p)))
	}
	seen := map[string]bool{}
	var out []string
	for _, pat := range patterns {
		matches, _ := filepath.Glob(pat)
		for _, m := range matches {
			st, err := os.Lstat(m)
			if err != nil || !st.IsDir() || seen[m] || fsafe.IsDenied(env.Home, m) {
				continue
			}
			seen[m] = true
			out = append(out, m)
		}
	}
	sort.Strings(out)
	return out
}

// Sweep checks every global site-packages directory and the curated absolute
// paths. Project virtualenvs are checked by package projects.
func Sweep(env invenv.Env) invenv.Result {
	var res invenv.Result
	for _, dir := range GlobalSitePackages(env) {
		rep := CheckSitePackages(env, dir)
		res.Observations = append(res.Observations, rep.Observations...)
		res.Warnings = append(res.Warnings, rep.Warnings...)
	}
	res.Observations = append(res.Observations, CheckAbsPaths(env)...)
	return res
}
