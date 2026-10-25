package managers

import (
	"strings"
	"testing"

	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/safeexec"
)

func req(name, ver, from string, direct bool, present ...string) Request {
	return Request{Name: name, Version: ver, From: from, Dir: "/p", Direct: direct, Exists: func(rel string) bool {
		for _, p := range present {
			if p == rel {
				return true
			}
		}
		return false
	}}
}

func argvs(cmds []Cmd) []string {
	var out []string
	for _, c := range cmds {
		out = append(out, strings.Join(c.Argv, " "))
	}
	return out
}

func TestTemplates(t *testing.T) {
	berry := req("lodash", "4.17.21", "4.17.20", true, "node_modules")
	berry.YarnBerry = true
	tests := []struct {
		name     string
		spec     Spec
		commands []string
		undo     []string
		files    []string
		rev      model.Reversibility
		risk     model.RiskClass
		skip     bool
	}{
		{"npm direct, lockfile only", npmProject(req("lodash", "4.17.21", "4.17.20", true)),
			[]string{"npm install lodash@4.17.21 --package-lock-only --ignore-scripts --no-audit --no-fund"}, nil,
			[]string{"package.json", "package-lock.json"}, model.Reversible, "", false},
		{"npm direct with node_modules", npmProject(req("@types/node", "22.1.1", "22.1.0", true, "node_modules")),
			[]string{"npm install @types/node@22.1.1 --package-lock-only --ignore-scripts --no-audit --no-fund", "npm ci --ignore-scripts --no-audit --no-fund"},
			[]string{"npm ci --ignore-scripts --no-audit --no-fund"}, []string{"package.json", "package-lock.json"}, model.ReversibleOnline, "", false},
		{"npm transitive", npmProject(req("minimist", "1.2.8", "1.2.5", false)),
			[]string{"npm update minimist --package-lock-only --ignore-scripts --no-audit --no-fund"}, nil,
			[]string{"package.json", "package-lock.json"}, model.Reversible, "", false},
		{"npm global", npmGlobal(req("typescript", "5.6.3", "5.6.2", false)),
			[]string{"npm install -g typescript@5.6.3 --ignore-scripts --no-audit --no-fund"},
			[]string{"npm install -g typescript@5.6.2 --ignore-scripts --no-audit --no-fund"}, nil, model.ReversibleOnline, "", false},
		{"pnpm direct", pnpmProject(req("vite", "5.4.6", "5.4.5", true, "node_modules")),
			[]string{"pnpm update vite@5.4.6 --lockfile-only --ignore-scripts --ignore-pnpmfile", "pnpm install --frozen-lockfile --ignore-scripts --ignore-pnpmfile"},
			[]string{"pnpm install --frozen-lockfile --ignore-scripts --ignore-pnpmfile"}, []string{"package.json", "pnpm-lock.yaml"}, model.ReversibleOnline, "", false},
		{"pnpm transitive has no version", pnpmProject(req("cookie", "0.7.0", "0.6.0", false)),
			[]string{"pnpm update cookie --lockfile-only --ignore-scripts --ignore-pnpmfile"}, nil, []string{"package.json", "pnpm-lock.yaml"}, model.Reversible, "", false},
		{"yarn berry", yarnProject(berry),
			[]string{"yarn up lodash@4.17.21 --mode=update-lockfile", "yarn install --immutable --mode=skip-build"},
			[]string{"yarn install --immutable --mode=skip-build"}, []string{"package.json", "yarn.lock"}, model.ReversibleOnline, "", false},
		{"yarn classic direct", yarnProject(req("lodash", "4.17.21", "4.17.20", true)),
			[]string{"yarn upgrade lodash@4.17.21 --ignore-scripts"}, []string{"yarn install --frozen-lockfile --ignore-scripts"},
			[]string{"package.json", "yarn.lock"}, model.ReversibleOnline, "", false},
		{"yarn classic transitive is manual", yarnProject(req("minimist", "1.2.8", "1.2.5", false)), nil, nil, nil, "", "", true},
		{"bun", bunProject(req("hono", "4.6.5", "4.6.4", true, "bun.lock")),
			[]string{"bun update hono@4.6.5 --lockfile-only --ignore-scripts"}, nil, []string{"package.json", "bun.lock"}, model.Reversible, "", false},
		{"uv with venv", uvProject(req("jinja2", "3.1.5", "3.1.4", true, ".venv")),
			[]string{"uv lock --upgrade-package jinja2==3.1.5 --no-build", "uv sync --frozen --no-build"},
			[]string{"uv sync --frozen --no-build"}, []string{"pyproject.toml", "uv.lock"}, model.ReversibleOnline, "", false},
		{"uv tool", uvToolGlobal(req("ruff", "0.7.1", "0.7.0", false)),
			[]string{"uv tool install ruff==0.7.1 --force --no-build"}, []string{"uv tool install ruff==0.7.0 --force --no-build"}, nil, model.ReversibleOnline, "", false},
		{"poetry minor", poetryProject(req("django", "5.1.3", "5.0.9", true)),
			[]string{"poetry update django --lock --no-interaction"}, nil, []string{"pyproject.toml", "poetry.lock"}, model.Reversible, "", false},
		{"poetry major is manual", poetryProject(req("django", "6.0.0", "5.0.9", true)), nil, nil, nil, "", "", true},
		{"pipenv is manual", pipenvProject(req("requests", "2.32.3", "2.31.0", true)), nil, nil, nil, "", "", true},
		{"requirements.txt is manual", pipProject(req("requests", "2.32.3", "2.31.0", true)), nil, nil, nil, "", "", true},
		{"pipx", pipxGlobal(req("black", "24.10.0", "24.8.0", false)),
			[]string{"pipx install --force black==24.10.0 --pip-args=--only-binary=:all:"},
			[]string{"pipx install --force black==24.8.0 --pip-args=--only-binary=:all:"}, nil, model.ReversibleOnline, "", false},
		{"composer pinned", composerProject(req("monolog/monolog", "3.8.1", "3.8.0", true, "vendor")),
			[]string{"composer update monolog/monolog:3.8.1 --with-dependencies --no-scripts --no-plugins --no-interaction"},
			[]string{"composer install --no-scripts --no-plugins --no-interaction"}, []string{"composer.json", "composer.lock"}, model.ReversibleOnline, "", false},
		{"go adds v prefix", goProject(req("golang.org/x/net", "0.33.0", "0.30.0", true)),
			[]string{"go get golang.org/x/net@v0.33.0", "go mod tidy"}, nil, []string{"go.mod", "go.sum"}, model.Reversible, "", false},
		{"cargo", cargoProject(req("openssl", "0.10.70", "0.10.66", false)),
			[]string{"cargo update openssl --precise 0.10.70"}, nil, []string{"Cargo.lock"}, model.Reversible, "", false},
		{"cargo install", cargoInstallGlobal(req("ripgrep", "14.1.1", "14.1.0", false)),
			[]string{"cargo install ripgrep --version 14.1.1 --locked"}, []string{"cargo install ripgrep --version 14.1.0 --locked"}, nil, model.ReversibleOnline, "", false},
		{"bundler patch", bundlerProject(req("rack", "3.1.8", "3.1.7", true)),
			[]string{"bundle lock --update rack --patch --strict"}, nil, []string{"Gemfile", "Gemfile.lock"}, model.Reversible, "", false},
		{"gem", gemGlobal(req("rails", "7.2.2", "7.2.1", false)),
			[]string{"gem install rails -v 7.2.2 --no-document"}, nil, nil, model.Irreversible, "", false},
		{"fnm", fnmInstall(req("node", "22.23.4", "22.1.0", false)),
			[]string{"fnm install 22.23.4 --progress never"}, nil, nil, model.Reversible, model.RiskRuntime, false},
		{"volta switches default", voltaInstall(req("node", "22.23.4", "22.1.0", false)),
			[]string{"volta install node@22.23.4"}, []string{"volta install node@22.1.0"}, nil, model.Reversible, model.RiskSwitch, false},
		{"mise", miseInstall(req("python", "3.12.8", "3.12.1", false)),
			[]string{"mise install python@3.12.8"}, nil, nil, model.Reversible, model.RiskRuntime, false},
		{"asdf plugin name", asdfInstall(req("node", "22.23.4", "22.1.0", false)),
			[]string{"asdf install nodejs 22.23.4"}, nil, nil, model.Reversible, model.RiskRuntime, false},
		{"pyenv skip-existing", pyenvInstall(req("python", "3.12.8", "3.12.1", false)),
			[]string{"pyenv install -s 3.12.8"}, nil, nil, model.Reversible, model.RiskRuntime, false},
		{"rbenv skip-existing", rbenvInstall(req("ruby", "3.3.6", "3.3.5", false)),
			[]string{"rbenv install -s 3.3.6"}, nil, nil, model.Reversible, model.RiskRuntime, false},
		{"nvm is manual", nvmInstall(req("node", "22.23.4", "22.1.0", false)), nil, nil, nil, "", "", true},
		{"fnm doesn't do python", fnmInstall(req("python", "3.12.8", "3.12.1", false)), nil, nil, nil, "", "", true},
		{"brew", brewUpgrade(req("php@8.3", "8.3.36", "8.3.30", false)),
			[]string{"brew upgrade --formula -y php@8.3"}, nil, nil, model.ReversibleOnline, "", false},
		{"brew update", BrewUpdate(), []string{"brew update"}, nil, nil, model.Reversible, model.RiskPatch, false},
		{"apt", aptUpgrade(req("openssl", "3.0.13", "3.0.2", false)),
			[]string{"sudo DEBIAN_FRONTEND=noninteractive apt-get install --only-upgrade -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold openssl"},
			nil, nil, model.Irreversible, model.RiskSystem, false},
		{"dnf", dnfUpgrade(req("openssl", "3.0.13", "3.0.2", false)), []string{"sudo dnf upgrade -y openssl"}, nil, nil, model.Irreversible, model.RiskSystem, false},
		{"apk", apkUpgrade(req("openssl", "3.3.2-r1", "3.3.2-r0", false)), []string{"sudo apk upgrade openssl"}, nil, nil, model.Irreversible, model.RiskSystem, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := tt.spec
			if tt.skip {
				if s.Skip == "" || len(s.Manual) == 0 || len(s.Commands) != 0 {
					t.Fatalf("want a manual-only spec, got %+v", s)
				}
				return
			}
			if s.Skip != "" {
				t.Fatalf("unexpected skip: %s", s.Skip)
			}
			if got := argvs(s.Commands); strings.Join(got, "\n") != strings.Join(tt.commands, "\n") {
				t.Errorf("commands\n got %q\nwant %q", got, tt.commands)
			}
			if got := argvs(s.Undo); strings.Join(got, "\n") != strings.Join(tt.undo, "\n") {
				t.Errorf("undo\n got %q\nwant %q", got, tt.undo)
			}
			if strings.Join(s.ChangesFiles, ",") != strings.Join(tt.files, ",") {
				t.Errorf("files %v, want %v", s.ChangesFiles, tt.files)
			}
			if s.Reversibility != tt.rev {
				t.Errorf("reversibility %s, want %s", s.Reversibility, tt.rev)
			}
			if s.Risk != tt.risk {
				t.Errorf("risk %q, want %q", s.Risk, tt.risk)
			}
		})
	}
}

// TestTemplateRules checks the rules every template must follow, over every
// table entry, including with hostile-looking (but already validated) input.
func TestTemplateRules(t *testing.T) {
	shells := map[string]bool{"sh": true, "bash": true, "zsh": true, "fish": true, "cmd": true, "powershell": true, "pwsh": true, "env": true, "rm": true, "xargs": true}
	r := req("pkg", "1.2.4", "1.2.3", true, "node_modules", ".venv", "vendor", "bun.lock")
	r.PinFile = "mise.toml"
	type entry struct {
		table, name string
		t           Template
	}
	var all []entry
	for n, tm := range Project {
		all = append(all, entry{"project", n, tm})
	}
	for n, tm := range Global {
		all = append(all, entry{"global", n, tm})
	}
	for n, tm := range Runtime {
		all = append(all, entry{"runtime", n, tm})
	}
	for n, tm := range System {
		all = append(all, entry{"system", n, tm})
	}
	all = append(all, entry{"runtime", "mise-use", MiseUse}, entry{"runtime", "brew-update", func(Request) Spec { return BrewUpdate() }})
	for _, e := range all {
		for _, direct := range []bool{true, false} {
			rr := r
			rr.Direct = direct
			if e.table == "runtime" {
				rr.Name = "node"
			}
			s := e.t(rr)
			cmds := append(append([]Cmd{}, s.Commands...), s.Undo...)
			for _, c := range cmds {
				prog := c.Argv[0]
				if shells[prog] {
					t.Errorf("%s/%s runs %s", e.table, e.name, prog)
				}
				if _, ok := Binaries[prog]; !ok {
					t.Errorf("%s/%s runs %q, which isn't in Binaries", e.table, e.name, prog)
				}
				if prog == "sudo" {
					if e.table != "system" || s.Risk != model.RiskSystem {
						t.Errorf("%s/%s uses sudo outside a system template", e.table, e.name)
					}
					target := ""
					for _, a := range c.Argv[1:] {
						if !strings.Contains(a, "=") {
							target = a
							break
						}
					}
					if !SudoTargets[target] {
						t.Errorf("%s/%s: sudo runs %q", e.table, e.name, target)
					}
				} else if e.table == "system" {
					t.Errorf("%s/%s: system templates must use sudo", e.table, e.name)
				}
				for _, a := range c.Argv {
					if a == "rm" || strings.Contains(a, " ") || strings.ContainsAny(a, ";|&`$") {
						t.Errorf("%s/%s: suspicious argv element %q", e.table, e.name, a)
					}
				}
				// The package name never comes first after the program (it
				// can't be mistaken for a subcommand or flag position).
				if len(c.Argv) > 1 && c.Argv[1] == rr.Name {
					t.Errorf("%s/%s: name in subcommand position", e.table, e.name)
				}
				for _, kv := range c.Env {
					k, _, _ := strings.Cut(kv, "=")
					if !safeexec.FixedEnvAllowed(k) && !safeexec.EnvAllowed(k) {
						t.Errorf("%s/%s sets %s, which the executor would drop", e.table, e.name, k)
					}
				}
			}
			if s.Skip == "" && len(s.Commands) == 0 {
				t.Errorf("%s/%s: no commands and no skip", e.table, e.name)
			}
			if s.Skip == "" && s.Reversibility == "" {
				t.Errorf("%s/%s: reversibility not stated", e.table, e.name)
			}
		}
	}
}

// Install scripts must be off in every project update where the manager allows it.
func TestScriptsOff(t *testing.T) {
	r := req("pkg", "1.2.4", "1.2.3", true, "node_modules", ".venv", "vendor")
	berry := r
	berry.YarnBerry = true
	tests := []struct {
		name string
		spec Spec
		flag string
	}{
		{"npm", npmProject(r), "--ignore-scripts"},
		{"pnpm", pnpmProject(r), "--ignore-scripts"},
		{"yarn classic", yarnProject(r), "--ignore-scripts"},
		{"bun", bunProject(r), "--ignore-scripts"},
		{"composer", composerProject(r), "--no-scripts"},
		{"uv", uvProject(r), "--no-build"},
		{"npm -g", npmGlobal(r), "--ignore-scripts"},
		{"pipx", pipxGlobal(r), "--pip-args=--only-binary=:all:"},
		{"uv tool", uvToolGlobal(r), "--no-build"},
	}
	for _, tt := range tests {
		for _, c := range tt.spec.Commands {
			if !contains(c.Argv, tt.flag) {
				t.Errorf("%s: %q lacks %s", tt.name, c.Argv, tt.flag)
			}
		}
	}
	// Yarn berry: the install step skips builds.
	if s := yarnProject(berry); !contains(s.Commands[1].Argv, "--mode=skip-build") {
		t.Errorf("berry install: %q", s.Commands[1].Argv)
	}
	if s := composerProject(r); !contains(s.Commands[0].Argv, "--no-plugins") {
		t.Error("composer must run without plugins")
	}
}

func TestAllowedBasename(t *testing.T) {
	for base, want := range map[string]string{"npm-cli.js": "npm", "pnpm.cjs": "pnpm", "dnf5": "dnf", "mise": "mise"} {
		if got, ok := AllowedBasename(base); !ok || got != want {
			t.Errorf("%s: %s %v", base, got, ok)
		}
	}
	for _, base := range []string{"rm", "sh", "bash", "python", "node", "curl", "volta-shim"} {
		if _, ok := AllowedBasename(base); ok {
			t.Errorf("%s must not be runnable", base)
		}
	}
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// A Yarn project that ships its own Yarn release or plugins must never be run.
func TestYarnBerryProjectCodeIsManual(t *testing.T) {
	s := yarnProject(Request{Name: "left-pad", Version: "1.3.1", Dir: "/p", Direct: true, YarnBerry: true, YarnProjectCode: true, Exists: func(string) bool { return false }})
	if s.Skip == "" || len(s.Commands) != 0 || len(s.Manual) == 0 {
		t.Fatalf("expected a manual step, got %+v", s)
	}
}
