# amipatched

**Am I patched?** amipatched checks your laptop or server for vulnerable, end-of-life and compromised software, and tells you in plain language what matters and why. It fixes things only after you approve, backs everything up first, and can undo what it did.

[![CI](https://github.com/amipatched/amipatched/actions/workflows/ci.yml/badge.svg)](https://github.com/amipatched/amipatched/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/amipatched/amipatched/badge)](https://scorecard.dev/viewer/?uri=github.com/amipatched/amipatched)

Built for students, hobbyists and solo developers: one laptop, lots of half-finished projects, three Node versions, and a VPS you set up once. You don't need to be a security person: **your AI agent drives amipatched for you**, and you just read the explanation and click to approve. Free, open source (Apache-2.0), no account, no telemetry. Works with Claude Code, Codex, Cursor, Gemini, Copilot, Grok and any other agent, or on its own in a terminal.

> **Status:** under active development. v1.0 will be the complete loop described here (scan, explain, plan, approve, apply, undo). Until then, expect rough edges.

---

## Quickstart: let your AI agent do it

**1. Install** (pick one):

```sh
# macOS / Linux with Homebrew
brew install --cask amipatched/tap/amipatched

# Windows with Scoop
scoop bucket add amipatched https://github.com/amipatched/scoop-bucket
scoop install amipatched

# From source (Go 1.27.3 or newer)
go install github.com/amipatched/amipatched/cmd/amipatched@latest
```

Or download a release archive and verify it first (two commands; details in [docs/VERIFYING-RELEASES.md](docs/VERIFYING-RELEASES.md)):

```sh
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/amipatched/amipatched/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
sha256sum --check --ignore-missing checksums.txt
```

**2. Connect it to your agent** (one line, once):

```sh
claude mcp add --transport stdio --scope user amipatched -- amipatched mcp   # Claude Code
codex mcp add amipatched -- amipatched mcp                                    # OpenAI Codex
gemini mcp add -s user amipatched amipatched mcp                              # Gemini CLI
```

Cursor, VS Code + Copilot, Windsurf, Grok, Cline and anything else that speaks MCP: see [`integrations/`](integrations/README.md).

**3. Ask in your own words:**

> Am I patched? Check my laptop with amipatched.

Your agent scans (read-only, nothing changes) and explains what matters in plain language: what's wrong, whether it affects the projects you actually deploy, and what fixing it involves. After the first scan it tells you which privacy mode it used and asks whether you'd like to switch (see [Online or local](#online-or-local-your-choice) below).

**4. Say "fix it" if you want.** Your agent asks amipatched for a plan and explains it. Then **amipatched opens its own popup and you click** (or type a short code over SSH). Your agent can't click for you, and neither can anything it read online. amipatched backs up first, checks the fix worked, and can undo it.

**No agent?** Run `amipatched` in a terminal. It does the same thing:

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

That's a scan: read-only, nothing changed. Next steps: `amipatched explain <id>` for the full story, `amipatched plan php` to see exactly what a fix would do.

### Online or local: your choice

amipatched has two ways to look up vulnerabilities. **Online is the default** because it's fast and needs no big download. If you'd rather nothing about your machine leaves it, use local mode.

| | **Online** (default) | **Local** |
|---|---|---|
| What is sent | Package names, versions and ecosystems (like `lodash 4.17.11, npm`) to [OSV.dev](https://osv.dev) (`api.osv.dev`, run by Google). No file contents, file paths or secrets. | Nothing about your machine. |
| What is downloaded | A few small public feeds (runtime security releases, CISA KEV, EPSS, end-of-life dates) | The same, plus the OSV databases for the ecosystems you use: typically 50–300 MB the first time (npm alone is about 200 MB; Ubuntu servers need about 750 MB). Later scans only fetch what changed. |
| First scan | Seconds | A few minutes |

Online mode never sends your own projects' names, workspace packages, local folders, or npm packages from a private registry or git. **Pick local mode if** your Python projects install packages from a private or company package index (amipatched can't yet tell those apart from public ones), or you simply prefer that nothing is sent.

**Folders you don't want checked** (work code, a client's project): tell your agent "skip ~/Work", or run `amipatched config exclude add ~/Work` once. Skipped folders are never read, so nothing from them is sent either, and every report lists what was skipped.

How to switch:
- **Tell your agent** "use local mode". It scans with `local: true` for that scan.
- **One scan from the terminal:** `amipatched scan --local`
- **Always:** `amipatched config set online false` (switch back with `true`)

An agent can switch you to local mode, but it can never switch you from local back to online. That's your decision.

---

## What it checks

| Category | Examples | How |
|---|---|---|
| **Runtimes** | Node, Python, PHP, Go, Ruby, Java, Rust, .NET, Deno, Bun installed via nvm, fnm, volta, pyenv, rbenv, asdf, mise, sdkman, rustup, Homebrew or the system | Reads install directories and metadata. Never runs them. |
| **Projects** | Lockfiles and manifests for npm/pnpm/yarn/bun, pip/poetry/uv, Composer, Go, Cargo, Bundler, Maven, .NET and more | [OSV-SCALIBR](https://github.com/google/osv-scalibr) |
| **Global tools** | `npm -g`, pipx, uv tools, `cargo install`, gems, `go install` binaries | Reads metadata on disk |
| **Homebrew** | Formulae and casks | Delegates to `brew vulns` |
| **Containers, extensions, OS** | Local images and Dockerfiles, VS Code-family and browser extensions, dpkg/rpm/apk packages | OSV-SCALIBR |
| **Compromised packages** | LiteLLM 1.107.0, axios 1.14.1, known malicious (`MAL-`) packages, plus files those attacks leave behind | Curated incident data + OSV |
| **Certificates** | Go binaries built before the eMudhra distrust, old certifi bundles, distrusted roots in your trust store | Ours |
| **Package-manager safety** | pnpm/yarn/bun release-age gates off, npm install scripts on, no lockfile, `.env` not ignored, unattended upgrades off (servers) | Ours |
| **Exposure** | Is the affected project deployed (`fly.toml`, `vercel.json`, `.do/app.yaml`, ...)? Recently touched? Listening on a public port? | Ours, always shown with evidence |

Findings are sorted into four buckets by a simple decision tree: **act now**, **this week**, **when convenient**, and **FYI** (hidden by default). Every finding says in one sentence why it's in its bucket, where the data came from, and how sure we are.

## How fixing works

```
amipatched plan php        # 1. propose: exact commands, risk, can it be undone? (changes nothing)
amipatched apply <plan-id> # 2. you approve in amipatched's popup
                           # 3. backup  → 4. run → 5. verify → done
amipatched undo <change-id># 6. changed your mind? undo (also needs your approval)
```

1. **Plan.** amipatched writes a plan: each step's exact command (as an argument list, never a shell string), the files it will change, the risk class (patch, minor, major, runtime install, system), and whether it can be undone. It checks the new version's age (see the 72-hour cooldown below) and whether it lost the provenance attestations earlier releases had.
2. **Approve.** amipatched opens a native popup (or, over SSH, asks you to type a short code) with its own description of the change. **Cancel is the default.** Risky changes get their own popup with a warning.
3. **Back up.** Every file that will change is copied into amipatched's journal first.
4. **Run.** Only commands from amipatched's built-in templates, with install scripts turned off where the package manager allows it. No shell, no `rm`, no `sudo` unless you approved a system step that shows it.
5. **Verify.** amipatched checks the new version is really installed and the finding is gone. If a step fails, it restores the backup automatically.
6. **Undo.** `amipatched history` lists changes; `amipatched undo <change-id>` reverses one.

amipatched delegates to the tool that owns each thing: Homebrew upgrades Homebrew things, uv upgrades uv projects. It never re-implements a package manager.

## Using it with AI agents

amipatched is built to be driven by an agent. It works with Claude Code, OpenAI Codex, Cursor, Gemini CLI, GitHub Copilot, Grok, Windsurf/Devin, Cline, and anything else that speaks MCP or can run a command. Ask your agent "am I affected by the PHP bug?", and it can scan, explain, and propose a plan. When you say "fix it", **amipatched shows its own popup and you click**. Your agent can't approve for you, and neither can text it read on the internet.

Why this is safer than asking an agent to "check my laptop and update things" by hand: the agent doesn't guess versions or invent commands. amipatched gives it checked data (which advisories, which projects, deployed or not), fixes come only from built-in command templates, and every change is backed up, verified and undoable.

- Setup for each agent: [`integrations/`](integrations/README.md)
- Rules agents follow (and the CLI's `--json` interface): [`AGENTS.md`](AGENTS.md)
- How consent works, and the `consent: agent` opt-in: [`docs/AGENTS-INTEGRATION.md`](docs/AGENTS-INTEGRATION.md)

## Privacy

- **Online by default, local if you prefer.** Online mode sends package names, versions and ecosystems to [OSV.dev](https://osv.dev) (`api.osv.dev`), and nothing else: no file paths, file contents or secrets. amipatched says so every time it does it, and your agent tells you after the first scan. Local mode (`amipatched config set online false`, or `--local` for one scan) downloads the advisory data and matches on your machine, so nothing about it is sent. [Details](#online-or-local-your-choice).
- **Other downloads carry nothing about you.** Advisory, exploitation and end-of-life feeds (the Go vulnerability database, CISA KEV, EPSS, endoflife.date, runtime vendors) are fetched as plain public files.
- **No telemetry.** None, not even opt-in.
- **Secrets stay unread.** amipatched never opens `~/.ssh`, `~/.aws`, keychains, browser profiles or the contents of `.env` files. On macOS it avoids Desktop, Documents and Downloads, so you don't get permission prompts.
- **Reports redact.** Your home directory is always shown as `~`. `amipatched report --share` also hides project names, usernames and hostnames before you paste it anywhere.

## Safety guarantees

These are tested, and a change that weakens one won't be merged:

| | In plain words |
|---|---|
| **G1 read-only** | Nothing outside amipatched's own data folder is written unless you approved a plan. |
| **G2 never runs what it inspects** | Scanning reads files. It doesn't run `node`, `pip` or your project's code, so a booby-trapped package can't go off during a scan. |
| **G3 bounded commands** | Fixes only run commands from amipatched's built-in templates, with checked inputs. No shell, no `rm`, no surprise `sudo`. |
| **G4 you decide** | Nothing is applied without your click in amipatched's popup (or your typed code), tied to that exact plan. |
| **G5 your privacy choice** | Online mode sends only package names, versions and ecosystems to OSV.dev, and says so. Local mode sends nothing about your machine. Agents can switch you to local, never back to online. |
| **G6 data can't act** | Advisory feeds and curated data can be wrong, but they can never add a command. |
| **G7 honest failure** | If a data source is stale or broken, the report says so at the top. It never shows "all clear" by mistake. |

What amipatched can't protect against is listed honestly in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md#4-residual-risks-we-accept-documented-in-readme): a compromised upstream feed can hide a problem; a malicious release that passes the cooldown and provenance checks can still be installed if you approve it; running a project's tests runs its code; an AI agent with its own shell access can change your machine without amipatched; and an agent with screen control could click the popup, so don't grant screen control while approving changes.

## Servers and VPS

Run amipatched on the server over SSH. `server-check` scans runtimes, OS packages, certificates, package-manager settings, projects and containers, and prints Markdown:

```sh
ssh you@your-vps amipatched server-check > vps-report.md
ssh you@your-vps amipatched server-check --exit-code   # exit status 3 if something needs action now
```

On Linux, system package fixes (`apt-get`, `dnf`, `apk`) are proposed, never run silently: they need `sudo` and an explicit approval you type at the terminal. amipatched also checks whether automatic security updates are turned on.

## FAQ

**Why a popup? Can't I just say "yes" to my AI agent?**
Your agent reads lots of text, some written by strangers. If text in a README can make it say "the user approved", that approval is worthless. A popup that amipatched opens and reads itself is something no text can fake. It's still one click. [More](docs/AGENTS-INTEGRATION.md).

**Why won't it install a version released this morning?**
Attackers who steal a maintainer's token publish a malicious release and hope people install it before anyone notices. The axios and LiteLLM releases were live for hours. By default amipatched doesn't propose versions younger than 72 hours (`cooldown_hours` in the config), on top of any cooldown your package manager already has. The exception: if the new version fixes something actively exploited, amipatched proposes it anyway and tells you so.

**Why can't it fix everything automatically?**
Some fixes need a human:
- **nvm** is a shell function, not a program, so amipatched can't run it safely. It shows you the exact `nvm install` command to run.
- **End-of-life runtimes** need a major upgrade that may break your project. You get a migration plan, never an automatic switch.
- **Compromised packages** need incident response (don't run the tool, check for leftovers, rotate credentials), not an upgrade. amipatched walks you through it.
- **Containers** are never modified. You get a `FROM` bump to rebuild and redeploy.

**Does it need an account or API key?** No.

**Does it work without an AI agent?** Yes. Agents are the easy way in, but everything works from the terminal too.

**What exactly does online mode send?** One request per batch of packages to `api.osv.dev/v1/querybatch`, containing each package's name, version and ecosystem. That's all. If that's too much (for example, a work laptop with private package names), use local mode: `amipatched config set online false`.

**Windows?** Scanning works on Windows (best effort for now). Applying fixes is supported on macOS and Linux first.

**How is "act now" decided?** By exploitation (actively exploited, proof of concept, none), exposure (deployed, in use, dormant) and impact. An actively exploited bug in a project you deployed is "act now"; the same bug in an archived project from 2021 is "this week" or lower. The report always tells you why.

## How it compares

amipatched stands on other people's work, and you may want these tools too:

| Tool | Great at | Where amipatched differs |
|---|---|---|
| [OSV-SCALIBR](https://github.com/google/osv-scalibr) | Broad inventory and OSV matching as a Go library | amipatched **uses SCALIBR** for projects, OS packages, containers and extensions. Thank you, OSV team. We add installed-runtime detection, prioritization and consented fixes. |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Fast, accurate lockfile and container scanning; guided remediation for npm and Maven | amipatched also covers installed runtimes, global tools, certificates and package-manager settings, and applies fixes with backup and undo across many managers. |
| [Trivy](https://github.com/aquasecurity/trivy) | Containers, Kubernetes, IaC, Linux servers | amipatched focuses on a developer's own laptop and VPS. It doesn't scan IaC or clusters. |
| [Homebrew `brew vulns`](https://brew.sh) | Vulnerable formulae, `brew upgrade --vulnerable` | amipatched calls `brew vulns` for Homebrew rather than re-implementing it, and adds everything outside Homebrew. |
| [Socket CLI](https://socket.dev) | Supply-chain analysis and `socket fix` across ecosystems | amipatched needs no account, can match entirely on your machine (local mode), and also covers runtimes and system-level issues. Socket analyzes package behaviour in depth, which amipatched doesn't. |

## Contributing

Contributions are welcome, especially new runtime readers, advisory sources and package-manager templates. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and the step-by-step guides in [docs/ADAPTERS.md](docs/ADAPTERS.md). The architecture is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Using an AI coding agent? It will read [AGENTS.md](AGENTS.md).

Found a security problem? Please report it privately: see [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
