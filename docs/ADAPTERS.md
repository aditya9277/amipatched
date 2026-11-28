# Adding to amipatched: adapter guides

amipatched is built from small adapters, so most contributions are one file plus one test. This page walks through the four common ones:

1. [A runtime reader](#1-a-runtime-reader): find a runtime installed by a version manager we don't know yet.
2. [An advisory source](#2-an-advisory-source): sync a new upstream feed.
3. [A package-manager template](#3-a-package-manager-template): teach amipatched how to apply a fix with a new tool.
4. [A posture check](#4-a-posture-check): detect a risky setting.

The skeletons show the shape of the code as of this writing. The packages evolve, so open the neighbouring files (named in each section) and copy their style. Read [ARCHITECTURE.md](ARCHITECTURE.md) first if you haven't.

Rules that apply to every adapter (they come from [THREAT_MODEL.md](THREAT_MODEL.md)):

- **Never execute what you inspect.** Readers read files; they don't run `node --version`.
- **Read through `internal/fsafe`**, which confines paths, caps sizes and refuses the sensitive-path denylist.
- **Network only through `internal/fetch`**, HTTPS, allowlisted hosts. Only advisory sources use the network.
- **Commands only from `internal/update/managers` templates**, as argv slices. No shell.
- **Link the official docs** for every file format or command you rely on, with the date you checked.
- **Test with fixtures**, including malicious ones. Never against your real home directory.

---

## 1. A runtime reader

**Where:** `internal/inventory/runtimes`. Start with `managers.go` (where version-manager directories live) and `install.go` (version parsing).

**What it produces:** one `model.Item` per installed runtime version, with `Kind: runtime`, `Ecosystem: "runtime"`, a canonical `Name` from `model.RuntimeNames` (`node`, `python`, `php`, ...), the `Manager`, the install `Location`, and `Evidence` saying which file proved it.

### Case A: the manager keeps one directory per version

Most do (`~/.nvm/versions/node/v20.11.0`, `~/.pyenv/versions/3.12.1`). Then you only add a `versionRoot` entry:

```go
// managers.go

// Data directory for "nodeman", honouring its override variable.
// Layout (docs: https://example.org/nodeman#layout, checked 2026-10-26):
//   ~/.nodeman/installs/node/20.11.0/bin/node
func nodemanDir(env invenv.Env) string { return homeDir(env, "NODEMAN_HOME", ".nodeman") }

func versionRoots(env invenv.Env) []versionRoot {
	roots := []versionRoot{
		// ... existing roots ...

		// nodeman: ~/.nodeman/installs/node/20.11.0
		{model.RuntimeNode, "nodeman", filepath.Join(nodemanDir(env), "installs", "node"), "", versionFromDirName},
	}
	// ...
}
```

The fields are: canonical runtime, manager name (shown to users and used to pick an update template), the parent directory, an optional sub-path inside each version directory, and a function that turns a directory name into a version (or `""` to skip it). Reuse `versionFromDirName` if names look like `20.11.0` or `v20.11.0`; write your own if they don't, and **return `""` for anything you don't recognize** instead of guessing.

### Case B: anything else

Add a `scanX` method on the collector and call it from `discover()` in `discover.go`. Read metadata files with `fsafe.ReadFile(env.Home, path, maxBytes)` and list directories with `fsafe.ReadDirNames`. Use `env.Sys("/usr/local/...")` for absolute system paths so tests can point them into a fixture tree.

### Shims

If the manager puts shims on `PATH` (like mise, asdf, volta), resolve them **statically**: read the manager's config to find which version the shim points at. See `shims.go`. Never run the shim.

### Test

Build a fixture home in a temp dir with the manager's real layout, including junk entries that must be skipped:

```go
func TestNodeman(t *testing.T) {
	home := t.TempDir()
	mkdir(t, home, ".nodeman/installs/node/20.11.0/bin")
	mkdir(t, home, ".nodeman/installs/node/not-a-version") // must be ignored
	res := Discover(context.Background(), invenv.Env{Home: home, GOOS: "linux", Root: t.TempDir()})
	// assert exactly one node 20.11.0 item with Manager "nodeman" and evidence
}
```

If amipatched should also *update* runtimes installed by this manager, add a template (section 3).

---

## 2. An advisory source

**Where:** `internal/advisory`, one file per feed: `source_<name>.go` plus `source_<name>_test.go` and recorded fixtures in `testdata/`. `source_kev.go` is a short, complete example.

**The interface** (`sync.go`):

```go
type Source interface {
	Name() string            // stable: shown in freshness tables and `amipatched sync --source`
	MaxAge() time.Duration   // older than this = "stale" warning at the top of reports (Rule D-5)
	Sync(ctx context.Context, d *deps) (syncResult, error)
}
```

### Skeleton

```go
package advisory

// exampleSource syncs Example Runtime's security advisories.
// Format (https://example.org/security.json, checked 2026-10-26):
//   {"advisories": [{"id": "EX-2026-1", "line": "4.2", "fixed": "4.2.9", "cve": "CVE-..."}]}
type exampleSource struct{ url string }

func newExampleSource() *exampleSource {
	return &exampleSource{url: "https://example.org/security.json"}
}

func (s *exampleSource) Name() string          { return "example" }
func (s *exampleSource) MaxAge() time.Duration { return 7 * 24 * time.Hour }

func (s *exampleSource) Sync(ctx context.Context, d *deps) (syncResult, error) {
	// Conditional GET: unchanged upstream costs one 304.
	resp, notModified, err := d.get(ctx, fetch.Request{URL: s.url, MaxBody: 8 << 20},
		validator{ETag: d.prev.ETag, LastModified: d.prev.LastModified})
	if err != nil {
		return syncResult{}, err
	}
	if notModified {
		return syncResult{NotModified: true}, nil
	}
	advs, err := parseExample(resp.Body)
	if err != nil {
		return syncResult{}, err // a parse failure is a visible error, never "no vulnerabilities"
	}
	// Fetch first, write after: the store has one SQLite connection.
	w := newBatchWriter(ctx, d.store) // helpers.go: writes in batches of 5000
	for i := range advs {
		if err := w.put(&advs[i]); err != nil {
			return syncResult{}, err
		}
	}
	if err := w.commit(); err != nil {
		return syncResult{}, err
	}
	return syncResult{Records: len(advs), ETag: resp.ETag, LastModified: resp.LastModified}, nil
}

// parseExample is a pure function so it can be fuzzed and tested on fixtures.
func parseExample(body []byte) ([]model.Advisory, error) {
	// Decode only the fields you need; ignore the rest (feeds drift).
	// Validate IDs and versions; skip malformed entries and count them.
	// Return an error if NOTHING usable came out: an empty result must
	// never silently replace real data (guarantee G7).
	// Summary/Details are untrusted text: store them, never interpret them.
	return nil, nil
}
```

Then register it in `defaultSources()` in `sync.go`.

### Checklist

- **Host allowlist.** If the feed's host isn't in `fetch.AllowedHosts`, add it in the same PR. That's a security-sensitive change: say why the host is trustworthy and primary.
- **Data can't act** (G6). Take version strings and IDs, never commands or URLs to fetch and run.
- **Archives** (zip/tar) go through the helpers in `archive.go`, which cap sizes and entry counts and reject `..`, absolute paths and symlinks.
- **Runtime feeds** that say "fixed in 8.3.36 and 8.4.27" can use `runtimeAffected` in `runtime.go` to build per-line ranges.
- **Tests:** a recorded real response in `testdata/`, a drifted one (renamed field), an empty one (must error), and malicious strings (ANSI escapes, prompt-injection text in summaries). Add a fuzz test for the parser.

---

## 3. A package-manager template

**Where:** `internal/update/managers`. Read the package comment in `managers.go` first; `cargo.go` and `npm.go` are good examples. This is a **security-sensitive path**: two maintainer approvals.

A template is a pure function from a validated `Request` to a `Spec`. It never runs anything; the executor does, after a human approves the plan.

### Skeleton

```go
package managers

import "github.com/aditya9277/amipatched/internal/model"

// widget: update one dependency in widget.lock without running build scripts.
//
// Docs (checked 2026-10-26):
//   widget update <name> --to <version> --lockfile-only   https://example.org/widget/update
//   --no-scripts turns off install scripts                https://example.org/widget/scripts
var widgetEnv = []string{"WIDGET_NO_TELEMETRY=1"} // fixed safety settings only

func widgetProject(r Request) Spec {
	return Spec{
		// argv slices; program's bare name first (the planner resolves it to an
		// absolute path and records its hash). Name and Version are already
		// validated, but never put them first in argv.
		Commands: []Cmd{cmd(widgetEnv, "widget", "update", r.Name, "--to", r.Version, "--lockfile-only", "--no-scripts")},
		// Journaled before the step runs, restored on failure or undo.
		ChangesFiles:  []string{"widget.lock"},
		Reversibility: model.Reversible,
		UndoNote:      "Undo restores widget.lock.",
	}
}
```

Then:

1. Register it: `Project["widget"] = widgetProject` (or `Global`, `Runtime`, `System`).
2. Add the program to `Binaries` with every file name its resolved path may have. The planner refuses anything else (a mise shim pointing at mise itself, say).
3. If the manager installs from a registry, map it in `RegistryEcosystem` so cooldown and provenance checks run.
4. If it can't be automated safely, return `Spec{Skip: "why", Manual: []string{"what a human can run"}}`. Manual steps are shown, never executed. (nvm is the classic case: it's a shell function.)

### Rules (tests check these)

- argv only; no shell, no `sh -c`, no command strings.
- No `rm` or deletion of any kind.
- `sudo` only in `System` templates (risk class `system`), and only for programs in `SudoTargets`.
- Turn install/build scripts off when the manager allows it, and say how in a comment with a docs link. If a build step is unavoidable, set `NeedsBuild` and a warning.
- List every file the command changes, and say how undo works and whether it needs the network (`ReversibleOnline`) or isn't possible (`Irreversible`).

### Test

Add a table test in `managers_test.go` checking the exact argv, changed files and reversibility, plus the malicious-input cases. For project managers, add a fake-run test in package `update` (scan, plan, apply with a fake executor, verify, undo).

---

## 4. A posture check

**Where:** `internal/inventory/posture`. Each check is a function `func(invenv.Env, *model.Inventory) []model.Observation`, listed in `check.go`. `pnpm.go` and `gitignore.go` are good examples.

### Skeleton

```go
package posture

// CodeWidgetNoAgeGate is stable: reports, agents and history refer to it.
const CodeWidgetNoAgeGate = "widget-no-age-gate"

// checkWidget reports widget projects that install brand-new releases
// immediately. widget's "minAge" setting (https://example.org/widget/config,
// checked 2026-10-26) delays new versions; it defaults to off.
func checkWidget(env invenv.Env, inv *model.Inventory) []model.Observation {
	var out []model.Observation
	for _, p := range inv.Projects {
		if !hasLockfile(p, "widget.lock") {
			continue
		}
		// Read config with fsafe (size-capped, denylist-checked). Never run widget.
		// If the file can't be read, say nothing rather than guess.
		// ...
		o := newObservation(CodeWidgetNoAgeGate, p.Name, model.ImpactMedium)
		o.Title = "widget installs package releases the moment they're published"
		o.Detail = "Attackers who steal a maintainer's token publish a bad release and hope it's installed before anyone notices. A short delay gives the registry time to pull it."
		o.Advice = []string{"Set minAge: 3d in widget.toml"}
		o.Projects = []string{p.ID}
		out = append(out, o)
	}
	return out
}
```

Add it to the `readers` list in `check.go`.

### Guidelines

- **Write for a student.** `Title` is one plain sentence; `Detail` explains why it matters; `Advice` is the one change to make. All three are written by us, never copied from upstream.
- **Low noise.** Report a setting only when it's clearly risky and the fix is small. When in doubt, use a lower `Impact`.
- **Advice is text, not a command amipatched runs.** If amipatched should be able to fix it, that's a separate, reviewed template.
- **Evidence:** point at the file (and line, if useful) that proves the setting. Never read secrets: `.env` files are checked for *presence and git-ignore status* only.
- **Test** with fixture projects: setting absent, set safely, set unsafely, unreadable file, and a config file full of garbage.
