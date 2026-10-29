# Project Spec v2: Machine-Wide Vulnerability Scanner, Explainer and Consented Updater

Name: `amipatched` ("am I patched?"). The v1 working name `patchwatch` was dropped because it collides with `originsec/patchwatch`, an active security tool. See `docs/DECISIONS.md` D1.

Status: v2, 2026-10-26. This version replaces the original brief (`~/Downloads/PROJECT_SPEC.md`). Every external fact used here was checked against primary sources on 2026-10-26; the evidence is in `docs/RESEARCH.md`. The threat model is in `docs/THREAT_MODEL.md`. Decisions that need the owner's sign-off are in `docs/DECISIONS.md`.

---

## 0. What changed from v1, and why

| v1 said | v2 says | Why |
|---|---|---|
| Shell out to OSV-Scanner and Trivy as downloaded, pinned binaries | Import **OSV-SCALIBR** as a Go library. Drop Trivy from the default path. | SCALIBR already inventories OS packages, Homebrew, global pip/npm/gem, Go/Rust binaries, VS Code and browser extensions, containers and SBOMs, and does OSV matching. Trivy's own release pipeline shipped a malicious v0.69.4 in March 2026 (CVE-2026-33634), and a pinned tag would not have saved anyone. Every downloaded binary is attack surface we don't need. |
| Every fix is "update X" | Six **finding kinds**: vulnerable, no-fix, end-of-life, compromised, trust, posture | LiteLLM (21 Oct 2026) needed incident response (check IoCs, rotate credentials), not an upgrade. eMudhra needed CA-bundle and toolchain updates. The safety settings of npm 12, pnpm 11 and yarn 4.15 are themselves worth reporting. |
| Inventory may run `node --version`, `pip list` | **Never execute what you inspect.** Read metadata from disk. | LiteLLM's payload ran on *every* Python start, including `pip`. Running `pip list` on an infected venv would set the malware off. Your own mise `go` shim also fails when executed. |
| Re-implement Homebrew vulnerability checks | **Delegate** to `brew vulns --json` / `brew upgrade --vulnerable` | Homebrew shipped both natively (July and October 2026). Re-implementing them would be worse and would go stale. |
| Rank by KEV > EPSS > CVSS > exposure > age | **Decision tree** (SSVC-style): exploitation × exposure × impact, giving 4 buckets | Strict ordering puts a KEV bug in an unused archive project above an RCE in your deployed app. NVD scoring is unreliable since April 2026. |
| Approval: "the CLI requires approval regardless of what Claude says" | **Agents can request an apply, but only a human can approve it**, in a native OS dialog that amipatched itself shows (or a typed code at a terminal when there's no GUI). No `--yes`. | An agent with shell can pass `--yes`, and "the user said yes" in chat passes through the model, which injected text can steer. The approval must come through a channel the agent's output can't produce, yet stay one click for a student. |
| Cooldown: N hours | Respect the package manager's **own** cooldown, add ours (3 days) on top, and make security bypasses explicit and visible | pnpm 11 and yarn 4.15 now default to a 1-day release-age gate, and Dependabot to 3 days. Emergency fixes must be able to get through, visibly. |
| Hardening is build stage 8 | Release signing, provenance and the threat model land **with the first release** | You cannot add signing to a tool people already trust. |
| Laptop only | Laptop first, **plus headless Linux** (the student's VPS) in propose-only mode for system packages | The original prompt for this idea was a team asking about PHP on DigitalOcean servers. |
| Signed community "fix map" | Data can be wrong but can **never act**. Commands come only from code templates. Curated data ships inside the signed binary. | This removes a central, project-run feed from the trust path, which is the pattern behind the Trivy and LiteLLM compromises. |

---

## 1. The problem

When a big vulnerability drops, a student or solo developer can't answer three questions quickly:
1. **Am I affected?** What's installed on this laptop or VPS, in which versions, and through which manager.
2. **Where?** Which of my projects, and whether any of them are actually deployed or internet-facing.
3. **What do I do?** The exact, safe action, and whether it can be undone.

A real week, 17–23 Oct 2026 (verified, see `docs/RESEARCH.md`):
- **PHP:** two critical RCEs (CVE-2026-109618/109619, CVSS 4.0 9.2), fixed in 8.5.12 / 8.4.27 / 8.3.36 / 8.2.35. The release was **pre-announced** on 20 Oct for 21 Oct 14:00 UTC.
- **Node.js:** 10 vulnerabilities (4 high), fixed in 22.23.4 / 24.22.1 / 26.12.1. Node 20 has been EOL since 30 Apr 2026, gets no fix, and is affected.
- **eMudhra:** private keys of 8 intermediate CAs were compromised. Fixes went out as Go 1.27.3/1.26.10 (CVE-2026-111943, an x509 denylist), the Node CA bundle, certifi 2026.10.19, uv 0.13.4 and distro ca-certificates. *One incident, five different update paths.*
- **LiteLLM 1.107.0:** malicious wheels on PyPI and images on Docker Hub/GHCR. A `.pth` and `sitecustomize.py` payload steals credentials on every Python start. The fix is incident response, not an upgrade.

Existing scanners read lockfiles. Most of that week was about **runtimes, toolchains, CA bundles and compromised artifacts**, which lockfile scanners don't see.

### Who it's for
- **Primary:** students, hobbyists, solo developers on their own Mac/Linux/Windows laptop, often with many half-finished projects and several runtime managers.
- **Secondary:** the same people's cheap VPS (a DigitalOcean droplet running their project), scanned headless over SSH.
- **Also:** people who fork it for their own setup. Code readability and adapter simplicity are features.
- **Not for:** enterprises, fleets, compliance programmes.

### Product principles (ranked; earlier wins when they conflict)
1. **Safe by default, because nobody reads the config.** Read-only unless `apply`. Never execute what you inspect.
2. **Low noise beats completeness.** The default report fits on one screen: what matters, why, what to do. Everything else goes behind `--all`.
3. **Every claim has a source, a date and a confidence level.** "Affected (high confidence: version 8.3.12 < 8.3.36, php.net GHSA-w8hw…)" vs "Possibly affected (Bitnami data, lags 1–3 weeks)".
4. **Consent can't be forged by software, but it's easy for a human.** Anyone (the user, Claude, a script) can *ask* for a change. Only a human can approve it, with one click in a dialog amipatched owns.
5. **Delegate to the owning tool.** brew upgrades brew things, uv upgrades uv projects. We plan, journal, verify and undo.
6. **Useful in 60 seconds, no account, no API key. Agent-first, but works without any agent.** Most users will never type a command: their AI agent (any vendor) scans, explains and requests fixes; the human reads and clicks.
7. **Teach.** Explain what an RCE is, why EOL matters, and why we waited 72 hours before installing a fresh release.

### Non-goals
SAST or code-flaw scanning; enterprise vuln management; telemetry (none, not even opt-in in v1); malware removal (we detect and guide, the user removes); mutating running containers; secrets scanning of file *contents* (SCALIBR can, but reading secrets breaks principle 1 for this audience; reconsider later as opt-in).

---

## 2. Landscape (verified 2026-10-26) and positioning

| Tool | What it covers | What it lacks for this use |
|---|---|---|
| **OSV-SCALIBR** v0.5.3 (Go lib, Apache-2.0) | Broad inventory, OSV matching, VEX, Go reachability, guided-remediation package | Runtimes: only reads `.nvmrc`/`.tool-versions`, not installed binaries. No JetBrains. Pre-1.0 API; macOS/Windows "experimental". |
| **OSV-Scanner** v2.7.0 | CLI over SCALIBR; `fix` (experimental) | `fix` handles **npm and Maven only**, no rollback |
| **Homebrew** 7.0.10 | `brew vulns`, `brew upgrade --vulnerable` (with confirmation) | Formulae only; nothing outside brew |
| **Syft** v1.55 | Best on-disk runtime fingerprinting (binary classifiers for node, python, go, ruby, ~15 JDKs, deno, bun, php…) | No vuln loop. Grype matching of binaries is CPE-based and noisy. |
| **devscan** (Go, MIT, 4★) | Runtimes + global packages + brew inventory, OSV matching | Runtimes only checked for "outdated", not CVEs; `fix` only suggests |
| **Socket CLI** | `socket fix` across many ecosystems with restore | Needs an account/token; projects only |
| **dev-machine-guard**, **ideviewer-oss** | IDE extensions, AI agents/MCP servers (incl. JetBrains) | No runtime or update loop |
| **CVE Lite CLI** (OWASP) | JS lockfiles, copy-paste fixes | JS projects only |

**The defensible core, which nobody does:**
1. CVE matching for runtimes **actually installed** via nvm/fnm/volta/pyenv/rbenv/asdf/mise/sdkman/rustup/brew/system.
2. Cross-manager **consented updates with a journal and undo**.
3. **Plain-language impact** tied to *your* projects and *your* deploys.
4. **Incident playbooks** for compromised artifacts and trust-store events.

Everything else is reused.

---

## 3. Architecture

```
                 ┌──────────────── advisory store (local, synced) ───────────────┐
 feeds ─► Sync ─►│ OSV dumps (per ecosystem in use) · Go vulndb · vendor runtime  │
 (pull-only,     │ feeds · KEV · EPSS · endoflife.date · curated data (embedded) │
  ETag, TLS)     └───────────────────────────────┬───────────────────────────────┘
                                                 │
 Inventory ──────────────────────────────► Matcher ──► Findings ──► Prioritizer ──► Reporter (term/MD/JSON)
  ├ SCALIBR (in-process library)                 │                                        │
  ├ runtime discovery (ours, static)       Exposure & usage                          Planner ──► plan file (hashed)
  ├ project + deploy-signal detection       (ours)                                        │
  ├ delegates: brew vulns --json                                                Human approval (OS dialog | TTY code)
  └ posture readers (npm/pnpm/yarn/uv/pip config)                                         │
                                                                    Executor (argv-only, clean env) ──► Verify ──► Journal / Undo
 Claude skill · MCP (stdio) ─► read, plan, request_apply ──► (human clicks in amipatched's dialog) ─┘
```

Process model:
- One static Go binary, CGO-free. Use pure-Go SQLite (`modernc.org/sqlite`) so cross-compiling and reproducible builds stay easy.
- Scanning and parsing never need the network. The network is used only by `sync`, and `sync` never parses project files. Keeping the two apart makes "a malicious lockfile exfiltrates data" structurally hard.
- No daemon. The watcher is a scheduled `amipatched watch --tick` run by launchd, systemd or Task Scheduler as the **user**, never root.

### 3.1 Inventory

**Rule I-1: never execute what you inspect.** Versions come from on-disk metadata: install-dir names, `package.json` of the node install, Go buildinfo, `dist-info/METADATA`, PE/Mach-O/ELF version strings, manager state files, Syft-style byte-pattern fingerprints. Executing a binary is allowed **only** with `--probe`, only for binaries under a known manager root or a system path, with a cleaned environment (no `NODE_OPTIONS`, `PYTHONSTARTUP`, `PYTHONPATH`, `DYLD_*`, `LD_*`, `RUBYOPT`, `PERL5OPT`, `JAVA_TOOL_OPTIONS`, `BASH_ENV`), `-I`/isolated flags where they exist, a 3s timeout, and never for Python environments that contain unknown `.pth` files.

**Rule I-2: traversal-safe walking.** Use Go's `os.Root` (Go ≥1.24) so every walk is confined to its root. Symlinks are never followed out of the root. Cap depth, file count, file size and total bytes. Detect and skip loops and FIFOs/devices.

**Rule I-3: sensitive-path denylist, enforced in code, not config.** Never open `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.config/gcloud`, `~/.kube`, `~/.docker/config.json`, `~/Library/Keychains`, `~/Library/Messages`, `~/Library/Mail`, password-manager directories, browser profile data (only extension *manifests* are read), or `.env*` files (presence is recorded, contents never read).

**Rule I-4: macOS privacy (TCC).** Walking `~/Desktop`, `~/Documents`, `~/Downloads` or iCloud Drive triggers OS permission prompts and erodes trust. Default roots are common dev dirs (`~/code`, `~/dev`, `~/src`, `~/Projects`, `~/Developer`, `~/work`, `~/go/src`, `~/repos`), plus any git repo under `$HOME` found within depth 3 outside TCC-protected folders. The first run prints the roots it used and how to add more.

What is inventoried:

| Category | How | Source |
|---|---|---|
| Projects | Manifests and lockfiles: Node (npm/pnpm/yarn/bun), Python (pip/poetry/uv/pipenv/pdm/pylock), PHP, Go, Rust, Ruby, Java, .NET, Dart, Elixir, R, Haskell, C/C++ (conan) | SCALIBR extractors |
| Runtimes and toolchains | Walk manager roots: Homebrew Cellar, nvm, fnm, volta, n, pyenv, rbenv, asdf, mise, sdkman, rustup, jenv, goenv, `/usr/local/go`, system paths, Windows Program Files. **Resolve shims statically** (mise/asdf/pyenv/volta) to the install they point at. Fingerprint unknown binaries on PATH. | **Ours** (Syft classifiers as reference, credited) |
| Runtime pins | `.nvmrc`, `.node-version`, `.python-version`, `.tool-versions`, `mise.toml`, `engines`, `go.mod` `go`/`toolchain`, `rust-toolchain.toml`, `global.json`, `Dockerfile FROM` | SCALIBR + ours |
| Global packages | npm/pnpm/yarn global, pip user/system, pipx, uv tools, cargo install, gem, `go install` binaries (buildinfo) | SCALIBR + ours (pipx/uv tools) |
| Homebrew | Formulae and casks | `brew vulns --json` delegate (no exec of brew during plain inventory: read Cellar/Caskroom via SCALIBR; call `brew vulns` only in matching, it's a trusted system tool) |
| Containers | Local images (Docker/Podman/containerd stores), compose files, Dockerfiles | SCALIBR |
| Editor extensions | VS Code family (incl. Cursor, Windsurf, VSCodium), browser extensions; JetBrains plugins (ours) | SCALIBR + ours |
| OS | Version, build, distro packages (dpkg/rpm/apk/pacman), Windows installed software | SCALIBR |
| Trust material | System trust store vs distrusted roots/intermediates; bundled CA stores: certifi, Node's embedded bundle (by Node version), Go toolchain version (x509 denylist), Java cacerts | **Ours** |
| Posture | npm/pnpm/yarn/bun/uv/pip safety settings, package manager versions | **Ours** |
| Exposure signals | See 3.5 | **Ours** |

Inventory output: a normalized, versioned schema (`inventory/v1`, JSON Schema in `/data/schemas`). Each item records: kind, name, version, purl, location, install method/manager, owner projects, evidence (which file proved it), and confidence.

### 3.2 Advisory data and sync

**Rule D-1: data can be wrong, but never act.** No data source, curated or remote, can contain commands, URLs to fetch and run, or anything else that widens what the executor may do. The worst a poisoned feed can do is cause a false positive or negative. The executor's command set lives in code.

**Rule D-2: pull from primary sources, not from a project-run server.** v1 runs no infrastructure. Each client fetches from upstream over TLS with system roots, using ETag/If-Modified-Since, and records the fetch time per source.

**Rule D-3: the user picks the privacy mode; online is the default.** *Online* (default) sends package names, versions and ecosystems, and nothing else, to `api.osv.dev` querybatch, then fetches each advisory by ID (cached by its `modified` time). No OSV dumps are downloaded, so the first scan takes seconds. *Local* (`online: false`, or `--local` / MCP `local: true` for one scan) syncs OSV per-ecosystem `all.zip` **only for ecosystems present in the inventory**, incrementally via `modified_id.csv`, and sends nothing about the machine. Every online check says so (stderr line, `match_mode` in the report, `privacy_note` for agents), and agents are told to mention it after the first scan. Agents can move a user to local mode, never back to online. If an online check fails, the last successful result is reused from the cache and the failure shows in freshness (D-5). (Decision D4, revised 2026-10-30.)

**Rule D-4: archive safety.** Extraction uses size, entry-count and compression-ratio caps, rejects absolute paths, `..` and symlinks, and writes through `os.Root`. Trivy's GHSA-mcj4-mphf-j9ff (June 2026) was path traversal via a crafted vulnerability DB; we treat our own DB downloads as hostile input.

**Rule D-5: staleness is a finding.** If any source hasn't synced within its expected window (KEV 2d, OSV 2d, vendor 7d), reports say so at the top ("Advisory data is 9 days old: results may miss new issues"). This defends against freeze attacks and silent outages.

Sources (authority order per runtime; detail in `docs/RESEARCH.md` §3):

| Target | Primary | Fallback / cross-check |
|---|---|---|
| Packages (all ecosystems) | Online: `api.osv.dev` querybatch. Local: OSV dumps. Both include GHSA, PyPA, RustSec, Go and `MAL-` malicious. | The other mode |
| Go toolchain | `vuln.go.dev` modules `stdlib` + `toolchain` | Bitnami `golang` |
| Node | `nodejs/security-wg` `vuln/core/index.json` (semver ranges) + `dist/index.json` `security` flag | Bitnami `node` |
| Python (CPython) | PSF advisories via OSV `GIT` + `github.com/python/cpython` tag query | Bitnami `python` |
| PHP | `php/php-src` repo GHSAs (per-branch `patched_versions`) + releases API `tags:["security"]` | Bitnami `php` |
| .NET | `releases-index.json` → per-channel `releases.json` (`security`, `cve-list`) | dotnet/runtime GHSAs |
| Ruby | rubysec `rubies/ruby/*.yml` | CVE.org CNA records, Bitnami `ruby` |
| Java | "Behind the latest update for this LTS line after the last CPU date" (Adoptium API + Oracle CPU schedule) | Bitnami `java`; Oracle CVE "this and earlier" lists |
| Rust toolchain | rustsec `rust/` + rust-lang/rust GHSAs; otherwise "behind latest stable" | |
| Deno / Bun | OSV crates.io `deno` / npm `bun` | |
| Homebrew | `brew vulns --json` | Map formula to upstream runtime feed |
| Distro packages | OSV Debian/Ubuntu/Alpine/RHEL… by **source package** with distro version ordering. **Never upstream comparison** (backports). | |
| EOL | endoflife.date v1 `/products/full`, overridden by vendor schedules (Node `schedule.json`, PEP release-cycle.json, PHP `states.php`, .NET index, Adoptium, ruby `branches.yml`) | |
| Exploitation | CISA KEV JSON; Vulnrichment SSVC `Exploitation` (poc/active) | |
| Probability | EPSS daily CSV (one download, not per-CVE API calls) | |
| Severity | CNA CVSS (CVE JSON 5 / OSV) → CISA Vulnrichment ADP → GHSA → NVD last | |
| Heads-up (pre-announcements) | php.net Atom feed, Node vulnerability RSS, golang-announce, OpenSSL | Titles and links only; never parsed for versions |
| Curated | Distrusted CAs, compromise IoCs (file names, hashes, lock files), manager metadata, normalization overrides | **Embedded in the signed binary** under `/data/curated`, reviewed by 2 maintainers |

Each runtime source is an adapter implementing one interface, with recorded fixtures. A parser that fails on schema drift degrades to "unknown" with a visible warning. It never silently reports "no vulnerabilities".

### 3.3 Matcher and finding kinds

A `Finding` has: id (stable hash of kind+item+advisory), kind, item(s), advisories (with aliases deduped: PSF/CVE/GHSA/BIT), affected/fixed ranges, evidence, confidence (`confirmed` | `likely` | `possible`), sources with fetch dates.

| Kind | Example | Action shape |
|---|---|---|
| `vulnerable` | PHP 8.3.30 < 8.3.36 | Update within line (planner) |
| `vulnerable-nofix` | No patched version yet | Mitigation text; watcher re-checks |
| `eol` | Node 20.x | Migration plan (always major/high-risk; never automatic) |
| `compromised` | litellm 1.107.0 in a venv; axios 1.14.1 in a lockfile; `MAL-` match | **Incident playbook**, not an upgrade (see 3.7) |
| `trust` | Go binary built with go < 1.26.10; certifi < 2026.10.19; system store contains a distrusted root | Rebuild/update the bundle; explain |
| `posture` | pnpm `minimumReleaseAge: 0`; npm < 12 (install scripts on); no lockfile; `.env` committed in a git repo | One-line config change, explained |

Matching quirks the code must handle (each one gets a unit test): Go `go` prefix and `-0` pre-release encoding; Node `||` ranges; PSF commit ranges (let OSV expand them); PHP free-form GHSA ecosystem; Oracle "last affected only" lists; Bitnami `introduced: 0` over-reach; distro epochs and backports; KEV schema drift; NVD "Deferred"/"Not Scheduled" CVEs with no CVSS.

Go reachability: SCALIBR's govulncheck enrichers mark Go findings `reachable` / `not-called`.

### 3.4 Prioritization (decision tree, not a sort)

Inputs per finding:
- **Exploitation:** `active` (KEV, or `MAL-`/compromised) · `poc` (Vulnrichment) · `none`
- **Exposure:** `internet-facing` (deploy evidence) · `in-use` (project touched in the last 90 days, or a runtime pinned by such a project or on PATH) · `dormant` (only old projects, or installed but unused)
- **Impact:** `high` (RCE, auth bypass, credential theft, CVSS ≥ 9) · `medium` · `low`

Buckets:
- **Act now:** any `compromised`; `active` × not-dormant; `poc` × internet-facing × high.
- **This week:** `active` × dormant; `poc` × in-use; high impact × internet-facing; EOL runtime that is internet-facing.
- **When convenient:** the rest of the in-use findings, and EOL in-use.
- **FYI** (hidden by default): dormant × no exploitation; `not-called` Go findings.

EPSS breaks ties inside a bucket. Each finding states **why it's in its bucket in one sentence** ("In 'Act now' because CISA lists it as actively exploited and `shop-api` looks deployed (fly.toml)").

### 3.5 Exposure and usage heuristics (always shown with evidence)

- **Deploy evidence:** `fly.toml`, `vercel.json`, `netlify.toml`, `render.yaml`, `Procfile`, `app.yaml`, DigitalOcean `.do/app.yaml`, `railway.json`, `serverless.yml`, Dockerfile `EXPOSE`, compose `ports:`, k8s manifests, nginx/Caddy configs, `.github/workflows/*` with a deploy step.
- **Listening sockets on this machine:** read via OS APIs (`/proc/net/*` on Linux, `sysctl`/libproc on macOS) where possible without exec. Fallback to `lsof` at an absolute system path with fixed argv.
- **Usage:** last git commit date / mtime of the manifest; whether the runtime is the PATH default or pinned by an active project.
- The report never says "safe". It says "no deploy evidence found".

### 3.6 Reporter

- Formats: terminal (default), Markdown, JSON (`report/v1` schema; this is our stable contract, unlike SCALIBR's or OSV-Scanner's JSON).
- Default terminal output (≤ 1 screen):
  ```
  2 things need attention (data synced 2h ago)

  ACT NOW  PHP 8.3.30 (Homebrew) has 2 critical remote-code-execution bugs
           Used by: shop-api (looks deployed: .do/app.yaml), blog
           Fix: update to 8.3.36. Low risk (patch release). Reversible.
           → amipatched plan php

  THIS WEEK  Node 20.19.1 (nvm) is end-of-life: it gets no security fixes, including last week's 4 high-severity ones
           Used by: 3 projects (.nvmrc). Default node on your PATH.
           Fix: move to Node 24 LTS. Major upgrade: test your projects.
           → amipatched plan node

  + 14 lower-priority findings (amipatched report --all)
  ```
- The Markdown report adds: headline; "Act now"; per-finding cards (plain-language explanation, affected projects/paths, fixed version, exact planned commands, update risk class, reversibility, sources with dates); EOL; no-fix with mitigations; compromised playbooks; posture tips; diff since last scan; data freshness per source.
- **Redaction:** `$HOME` → `~` always. `--share` additionally hashes project names and strips usernames and hostnames, for pasting into Slack or GitHub issues.
- Untrusted text (advisory descriptions, package summaries) is rendered as quoted data, truncated, with control characters and ANSI escapes stripped (terminal-injection defence).

### 3.7 Compromised-artifact playbooks

When a finding is `compromised` the tool switches from "update" mode to "incident" mode:
1. **Don't run the infected thing.** Say so first ("Don't run python or pip in this environment").
2. **Check IoCs** from curated data: files (`litellm_init.pth`, `cook.pth`, `sitecustomize.py` in site-packages, `/tmp/remote_code_loader.lock`), persistence (launchd/systemd units, cron), and lockfile history (`git log -p` on lockfiles: *was* the bad version ever installed?), plus npm/pip caches containing the bad tarball hash.
3. **List what was likely exposed.** Credential **paths** only (env vars in shell rc, `~/.aws`, `~/.ssh`, cloud CLIs, `.env` files in affected projects). Contents are never read.
4. **Rotation checklist** with vendor links.
5. **Clean-up commands** are shown, never executed by the tool (e.g. recreate the venv from a pinned lockfile at a safe version).

### 3.8 Planner, consent and executor

**Plans:**
- `amipatched plan [target…]` produces a plan: a list of steps, each with exact argv, working directory, files expected to change, risk class, reversibility, preconditions (hashes of the lockfile/manifest, current version, manager binary path and hash), cooldown status, and provenance status.
- The plan is written to the store and hashed. `apply` executes **only** a stored plan by id. If any precondition no longer holds (lockfile changed, version changed, manager binary changed), apply aborts and replans. This prevents TOCTOU and "approve one thing, run another".

**Risk classes:** `patch` (same line, low) · `minor` (medium) · `major` / EOL migration (high, never automatic, always per-item) · `runtime-install` (side-by-side) · `system` (needs sudo; on Linux, propose-only by default).

**Reversibility** (shown before approval):
- `reversible`: journaled lockfile/manifest restore, or switching a runtime pin back when the old version stays installed.
- `reversible-online`: the restore needs a network re-install.
- `irreversible`: e.g. `brew upgrade` without a bottle of the old version, or system packages. Stated plainly.

**Consent (the core security property): anyone can request, only a human approves.**

The design goal is that a student chatting with Claude can say "fix it", click one button, and be done, while a prompt-injected or over-eager agent can't make the change happen on its own.

Rule: **the approval must travel through a channel that amipatched controls and the agent's output cannot produce.** Text in the chat ("the user said yes") doesn't qualify, because it passes through the model. Neither does a CLI flag, because an agent can type it.

Approval channels, chosen automatically in this order:
1. **Native OS dialog** (default on a desktop). `amipatched apply <plan-id>` itself opens a system dialog: macOS via `osascript` (fixed argv), Linux via `zenity`/`kdialog` (absolute system paths), Windows via a native MessageBox. It shows:
   - amipatched's own plain-language summary of the plan (never text supplied by the caller or the agent), for example "Update PHP 8.3.30 → 8.3.36 (Homebrew). Low risk. Can be undone.";
   - a "Show exact commands" disclosure listing every argv;
   - the plan's short id;
   - two buttons: **"Update"** and **"Cancel"**, with Cancel as the default button, so pressing Enter cancels.

   amipatched reads the dialog's result directly from the child process. It works the same whether the user ran the command or Claude ran it for them, so a student only ever clicks one button.
2. **TTY code** (no GUI, e.g. a VPS over SSH, or `--tty`). amipatched prints the plan on `/dev/tty` (not stdin) and a random 4-character code, and the human types it.
3. **Nothing else by default.** No `--yes`, no env var, no approve-over-MCP. If neither channel is available (no display and no TTY, e.g. inside a sandboxed agent shell), apply refuses and prints: "Approval needed. Run `amipatched apply <id>` in your own terminal."

**Opt-in consent mode `agent` (owner decision, 2026-10-26: "both, user picks").** Some users want their AI agent's own permission prompt (for example Claude Code's "allow this command?") to be the only approval, with no amipatched popup. Setting `consent: agent` in the config does this, under three rules:
- Turning it on needs a one-time human approval through the same popup or TTY code (`amipatched config approve`). amipatched stores a hash of the approved setting, so an agent that edits the config file gets the popup back, not the bypass.
- While it's on, `doctor`, every report and every MCP `status` response show a warning. Changes are journaled with `approval.channel = "agent"`.
- It doesn't widen anything else: the same plans, preconditions, cooldown, provenance checks, journal and undo apply. High-risk steps still go one per request.

The README explains the trade-off plainly: in auto/YOLO modes of agents (Codex full-auto, Cursor YOLO, Claude auto mode and others), nobody is asked at all.

Agent flow (Claude skill or MCP):
- Claude explains the finding, calls `plan`, and can then call the MCP tool `request_apply(plan_id)` or run `amipatched apply <id>` (Claude Code will show its usual permission prompt first).
- amipatched pops its own dialog. The human clicks Update or Cancel. Claude receives the outcome (`approved` / `declined` / `timed_out` after 5 minutes) and the verification result, and explains them.
- The skill tells Claude to describe the plan *before* requesting the apply, so the dialog never comes as a surprise. It also tells Claude never to say "click Update" as an instruction: "the user decides" is the stance.

Hardening of the dialog path:
- One approval covers exactly one plan hash. Plan preconditions are re-checked *after* the click and before the first command (TOCTOU).
- Rate limit: at most one pending dialog at a time, and after 2 declines in 10 minutes, further requests are refused for 10 minutes. This prevents an agent from nagging a user into clicking.
- Dialog text is generated from the plan model by amipatched, sanitized, and length-capped. Package names are shown verbatim in a monospace "commands" section so confusables are visible.
- `major`, `eol`, `runtime-switch` and `system` classes show a second, explicit line ("This is a major upgrade and may break your project") and never bundle with low-risk items in one click.
- Policies (`auto_apply: {class: patch, ecosystems: [npm, pypi], require_tests: true}`) are honoured only by the scheduled watcher, listed by `doctor`, and changing them requires re-approval through the same dialog. We store a hash of the approved policy block, so an agent editing the config disables policies instead of widening them.

*Honest limits*:
- An agent with unrestricted shell can run `npm install` itself without us. We guarantee that **amipatched** is never the path by which an agent changes the machine without a human click.
- An agent with computer-use (screen control) could click the dialog. The README tells users not to grant screen control while approving changes. Detecting synthetic clicks is out of scope for v1.

**Executor:**
- `exec.Command` with an argv slice. Never a shell, never string concatenation.
- The command set is a closed list of Go templates per manager (`/internal/update/managers/*`). Each template validates its inputs: package names against ecosystem grammar, versions as exact strings that exist in the registry metadata, paths inside the project root.
- Manager binaries are resolved to absolute paths at plan time and re-verified at apply time.
- Clean environment: an allowlist of variables (PATH, HOME, registry config, proxy vars), with the injection vectors from I-1 stripped.
- **Install scripts off** for the update step where the manager supports it (npm `--ignore-scripts` on npm < 12, default on 12; pnpm/yarn defaults; pip `--only-binary=:all:` where wheels exist; uv `--no-build` where possible). If a package needs a build step, the plan says so and that step needs its own approval.
- No `sudo` except in an explicitly approved `system` step, shown with the full command. No `rm`, ever. Deletion is never part of a template.

**Cooldown and provenance:**
- Respect the manager's configured gate (pnpm `minimumReleaseAge`, yarn `npmMinimalAgeGate`, bun `minimumReleaseAge`, npm `min-release-age`, uv `exclude-newer`, pip `--uploaded-prior-to`). Never silently override it.
- Our own default: don't propose versions published < 72h ago (configurable), except when the version is the fix for an `active`/`poc` finding. The bypass is shown: "Published 6h ago. Proposed anyway because it fixes an actively exploited bug."
- **Attestation-downgrade check:** if previous releases of a package had npm provenance or PyPI attestations and the proposed one doesn't, block it with an explanation (cf. pnpm `trustPolicy: no-downgrade`). This catches the token-theft publishing pattern (axios, LiteLLM).

**Safety rails per apply:**
1. Git: refuse if the lockfile or manifest is dirty; offer `--branch` to create `amipatched/<plan-id>`. Never auto-commit or push.
2. Journal: copy every file that will change into `$STATE/journal/<change-id>/` with hashes before running anything.
3. Run steps. On any failure, roll back automatically from the journal.
4. Verify: re-inventory the item, confirm the finding is resolved, confirm nothing new appeared (a diff).
5. Tests/build: if detected (`npm test`, `pytest`, `go test ./...`, `cargo test`, composer scripts), **ask** before running them, because that runs project code. On failure, offer revert (automatic revert under policies).
6. Record before/after versions, argv, exit codes, durations and hashes in SQLite. `undo <change-id>` restores.

**Per-target strategies:**
- Project packages: the project's own manager, lockfile-first (`npm install pkg@x --package-lock-only` then `npm ci --ignore-scripts`; `uv lock --upgrade-package`; `poetry update pkg`; `composer update vendor/pkg --with-dependencies`; `go get mod@v && go mod tidy`; `cargo update -p`). Reuse SCALIBR's guided-remediation for npm/Maven transitive resolution.
- Runtimes: install side-by-side via the owning manager (`nvm install`, `mise install`, `pyenv install`, `brew upgrade php@8.3`). Switch the pin only for projects the user selects. The old version stays installed until the user removes it, so undo means switching back.
- Homebrew: `brew upgrade --vulnerable` scoped to the selected formulae, with brew's confirmation.
- Containers: never mutate. Propose a `FROM` bump plus rebuild and redeploy steps.
- Linux system packages (VPS): propose `apt-get install --only-upgrade <pkg>` etc. Execution needs an explicit `system` approval. Also check that `unattended-upgrades` / `dnf-automatic` is enabled (posture).

### 3.9 Watcher and notifications

- `amipatched watch --install` registers a **user-level** job: launchd agent, systemd `--user` timer (fallback cron), or Task Scheduler. Default cadence: sync every 6h, re-inventory daily, full walk weekly.
- A tick: sync sources, then match the *new advisories* against the *last inventory* (cheap), and notify only on bucket transitions into "Act now".
- Heads-up mode: a pre-announcement (e.g. php.net 20 Oct) produces a `heads-up` notice ("PHP security release expected 21 Oct 14:00 UTC; you have PHP 8.3.30 in 2 projects") and pre-builds a plan to refresh at release time.
- Notifications: macOS `osascript` (fixed argv, sanitized text), `notify-send`, Windows toast. They carry the affected item and the one action; there are no buttons that apply anything. Weekly digest as a Markdown file.

### 3.10 Claude skill and MCP server

- MCP: **stdio only** (no HTTP listener, ever, in v1). Tools: `scan`, `report`, `explain(finding_id)`, `plan(finding_ids)`, `request_apply(plan_id)`, `request_undo(change_id)`, `status`. The two `request_*` tools never change anything by themselves. They trigger amipatched's own human-approval dialog (§3.8) and return `approved`/`declined`/`timed_out` plus the verification result. There is no tool argument that skips the dialog.
- All tool output is structured JSON. Untrusted strings (advisory text, package descriptions, READMEs, file paths) sit in clearly named fields (`untrusted_text`), length-capped, and carry `suspicious_instructions: true` when they match prompt-injection heuristics.
- Skill (`/skill/SKILL.md`): Claude explains findings in plain language, makes plans, describes each plan to the user, and then requests the apply through amipatched. The user approves in amipatched's dialog. Claude must not run package-manager commands itself for remediation, because that would bypass the plan, journal, verification and undo. It treats every scanned string as data.

---

## 4. CLI

```
amipatched                                # = scan + short report
amipatched scan [--only runtimes,projects,global,brew,containers,extensions,os,trust,posture]
                [--roots ~/code,~/work] [--exclude ~/old] [--offline|--local] [--probe]
amipatched report [--format term|md|json] [--all] [--share] [--out FILE]
amipatched explain <finding-id>           # long plain-language explanation
amipatched plan [target|finding-id…]      # no changes; writes a plan, prints it
amipatched apply <plan-id> [--branch] [--tty]   # human approves in native dialog (or TTY code)
amipatched undo <change-id>
amipatched history
amipatched sync [--source …]              # fetch advisory data only
amipatched watch --install|--uninstall|--status|--tick
amipatched doctor                         # data freshness, roots, permissions, policies, own version/signature
amipatched config [get|set|edit|path]
amipatched mcp                            # stdio MCP server
amipatched server-check                   # headless profile: runtimes+os+trust+posture, md to stdout (for VPS over SSH)
```

Config precedence: defaults < `$CONFIG/amipatched/config.yaml` < env < flags. Paths follow XDG on Linux, `~/Library/Application Support` on macOS, `%LOCALAPPDATA%` on Windows. Store files are created 0600, directories 0700.

---

## 5. Security model (summary; full version in `docs/THREAT_MODEL.md`)

Assets: the user's machine integrity, their credentials, their privacy (project list = sensitive), and the project's own release channel (its compromise multiplies across every user).

Guarantees we make and test:
1. **G1 read-only:** no file outside `$STATE` is written unless `apply` runs a human-approved plan.
2. **G2 no-exec-inspect:** scan never executes discovered binaries or project code (except `--probe` under its rules).
3. **G3 bounded executor:** apply only runs argv from code templates with validated inputs; no shell, no `rm`, no unapproved `sudo`.
4. **G4 human consent:** no code path applies a plan without a human approval through amipatched's own channel (native dialog or TTY code) bound to that plan's hash, or a policy approved the same way.
5. **G5 privacy is the user's choice:** in online mode (default) the only inventory data that leaves the machine is package name, version and ecosystem, sent to `api.osv.dev`, and every run says so. In local mode nothing about the inventory leaves the machine. All other outbound requests are fetches of public data with no identifying payload. No agent-facing input can switch local mode to online.
6. **G6 data can't act:** no remote or curated data can add commands, paths or hosts to the executor.
7. **G7 honest failure:** unknown or failed sources show up as visible degradation, never as "all clear".

Release integrity (from the first release, not a later stage):
- GoReleaser, reproducible flags (`-trimpath`, `-buildvcs`, `SOURCE_DATE_EPOCH`), built with a Go toolchain ≥ 1.27.3 / 1.26.10.
- Sigstore keyless signatures (`.sigstore.json` bundles) with documented certificate identity; SLSA L3 provenance (slsa-github-generator); GitHub artifact attestations; **immutable releases** enabled.
- Release workflow in a protected environment needing approval from a second maintainer, triggered only from a signed tag. All actions pinned by commit SHA; `zizmor` + `actionlint` in CI; no `pull_request_target`; short-lived OIDC only, no long-lived tokens; StepSecurity harden-runner egress policy.
- Go module dependencies minimal and reviewed. `go.sum` committed, `govulncheck` and `amipatched scan` on the repo in CI, OpenSSF Scorecard.
- `doctor` verifies its own binary against the release attestation when online.
- No self-update mechanism. Updates come through brew/scoop/`go install`/GitHub releases, which users verify with documented `cosign verify-blob` / `gh attestation verify` commands.

---

## 6. Repository layout

```
/cmd/amipatched            CLI entrypoint (thin)
/internal/inventory        orchestrates sources; os.Root walker; denylist
  /scalibr                 adapter around the SCALIBR library (the only package importing it)
  /runtimes                manager readers (nvm, fnm, volta, pyenv, mise, asdf, brew, sdkman, rustup, system) + fingerprints
  /projects                project grouping, pins, usage dates
  /exposure                deploy signals, listening sockets
  /trust                   trust stores and bundled CA detection
  /posture                 package manager settings readers
/internal/advisory         store + sync framework (ETag, freshness, archive safety)
  /sources/{osv,govulndb,node,php,python,dotnet,ruby,java,rust,kev,epss,eol,vulnrichment,headsup}
/internal/match            matchers per kind; version schemes; alias dedupe
/internal/prioritize       decision tree
/internal/report           term, md, json; redaction; untrusted-text sanitizer
/internal/plan             plan model, preconditions, risk + reversibility
/internal/consent          native dialog (macOS/Linux/Windows) + TTY code flow, rate limiting, policy approval hashes
/internal/update           executor, journal, verify, undo
  /managers/{npm,pnpm,yarn,bun,pip,uv,poetry,composer,gomod,cargo,bundler,nvm,mise,pyenv,asdf,brew,apt,dnf}
/internal/store            sqlite schema + migrations
/internal/notify           notifications + scheduler installers
/internal/mcp              stdio MCP server (read, plan, request_apply/undo via consent)
/data/curated              distrusted CAs, IoCs, manager metadata (embedded via go:embed)
/data/schemas              inventory/v1, report/v1, plan/v1 JSON Schemas
/skill                     SKILL.md
/docs                      ARCHITECTURE, THREAT_MODEL, DECISIONS, RESEARCH, ADAPTERS (how to add a manager), CONTRIBUTING
/test/fixtures             fake homes (macOS/Linux/Windows layouts), recorded feeds, malicious inputs
SECURITY.md  LICENSE  CODEOWNERS
```

`CODEOWNERS` requires two maintainer approvals for `/internal/update/managers`, `/internal/consent`, `/data/curated` and `.github/workflows`.

---

## 7. Testing

- **Unit:** every version scheme, range evaluator, source parser (against recorded fixtures), template validator, and decision-tree branch.
- **Fixture homes:** synthetic `$HOME` trees per OS with nvm/pyenv/mise/brew layouts, broken shims, multiple versions, and the author's real-world case (mise shim with no version set).
- **Golden incident fixtures:** Oct 2026 PHP, Node, Go/eMudhra and LiteLLM 1.107.0; March 2026 LiteLLM 1.82.7/8 and Trivy 0.69.4; axios 1.14.1; nx s1ngularity; chalk/debug. Each asserts the right kind, bucket and plan.
- **E2E in a sandbox** (temp HOME + container): scan → plan → apply → verify → undo, for npm, uv, composer, nvm and mise at minimum.
- **Failure injection:** step fails midway, tests fail after update, feed down, schema drift, stale data, lockfile changed between plan and apply, manager binary swapped.
- **Security tests:** path traversal and symlink escape in walks and archives; zip bombs; malicious package names (`../`, `-rf`, `--registry=…`, unicode confusables); ANSI escape and prompt-injection strings in advisory text and READMEs; `.pth` presence leads to refusal to probe; no `--yes` path exists (static test over the command tree); G1 checked with a filesystem-write audit during scan.
- **Fuzzing:** Go native fuzzing on every parser and the range evaluator; run in CI nightly.
- CI matrix: macOS (arm64), Linux, Windows.

---

## 8. Build plan (milestones; each one ships, has docs and tests, and is safe on its own)

The order is chosen so the tool is useful (read-only) long before it can change anything.

| M | Deliverable | Answers |
|---|---|---|
| **M0** | Skeleton: config, store, schemas, `doctor`, CI with signing/provenance pipeline dry-run, SECURITY.md, threat model | |
| **M1** | Read-only scan + report for **runtimes** (ours) + **projects** (SCALIBR) + EOL + Go/Node/PHP/Python/.NET sources + KEV/EPSS + decision tree + term/MD/JSON | "Am I affected by the PHP bug, where?" |
| **M2** | Global packages, Homebrew delegate, extensions, containers, OS + distro-native matching, `server-check` (VPS) | "…on my VPS too?" |
| **M3** | `compromised`, `trust`, `posture` kinds + playbooks; Ruby/Java/Rust sources | "LiteLLM / eMudhra: what do I do?" |
| **M4** | Watcher, notifications, heads-up mode | "Tell me before I read it on Slack" |
| **M5** | Planner + consent + executor + journal/undo for **project lockfiles** (npm, pnpm, yarn, uv, pip, poetry, composer, go, cargo) | "Fix it safely" |
| **M6** | Runtime updates via managers (nvm, fnm, volta, mise, asdf, pyenv, brew), side-by-side + pin switching; container proposals; apt/dnf propose-only | |
| **M7** | MCP server + Claude skill (read, plan, request_apply via the human-approval dialog) | "Claude, fix it", then one click |
| **M8** | Packaging: Homebrew tap, scoop, docs site; first public release (signing has been live since M0) | |

**The first public release (v1.0) is the complete loop: M0–M8.** Read-only scanning and the consented updater ship together. We still *build* in this order, so read-only is solid before anything can write. Pre-release tags (`v0.x`, published as GitHub pre-releases and not on Homebrew) can go out from M3 onward for early testers, such as the team whose Slack thread inspired this, with the updater commands hidden behind `AMIPATCHED_EXPERIMENTAL_APPLY=1` until M6 passes its E2E and failure-injection suite.

---

## 9. Decisions

See `docs/DECISIONS.md`. Each has a recommendation; none is implemented until the owner confirms.

## 10. Instruction to Claude Code

Read this file, `docs/THREAT_MODEL.md`, `docs/DECISIONS.md` and `docs/RESEARCH.md` first. Implement milestones in order. Don't start a decision marked "open" without the owner's answer. Never weaken a guarantee in §5 for convenience; if one blocks progress, stop and ask. Re-verify external facts (versions, endpoints, schemas) against primary sources when implementing each adapter, because they drift.
