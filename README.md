<div align="center">

# amipatched

**Ask your AI agent "am I patched?" Get a straight answer in plain English, and fixes you approve with one click and can undo.**

[![CI](https://github.com/amipatched/amipatched/actions/workflows/ci.yml/badge.svg)](https://github.com/amipatched/amipatched/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go 1.27.3+](https://img.shields.io/badge/go-1.27.3%2B-00ADD8.svg)](go.mod)
[![Status: preview](https://img.shields.io/badge/status-preview-orange.svg)](#status)

[Quickstart](#quickstart) · [How it works](#how-it-works) · [Safety](#safety-promises) · [Privacy](#privacy-online-or-local) · [FAQ](#faq)

</div>

---

<sub>An example conversation:</sub>

```text
you    › Am I affected by that PHP bug everyone's talking about? Check with amipatched.

agent  › Yes. PHP 8.3.30 (installed with Homebrew) has 2 critical remote-code-execution bugs,
         and CISA says one is being exploited right now. Your shop-api project uses it and
         looks deployed (it has a .do/app.yaml). Updating to 8.3.36 fixes both: it's a patch
         release, so it's low risk, and amipatched can undo it.
         Want me to prepare the fix? You'll approve it in amipatched's own window.

you    › yes

         ┌──────────────────────────────────────────────────────────────┐
         │ amipatched wants to update 1 thing                           │
         │ • Update PHP 8.3.30 → 8.3.36 (Homebrew). Low risk.           │
         │   Can be undone.                                             │
         │ Requested by: your AI agent, through amipatched              │
         │                       [Show commands]  [Cancel]  [Update]    │
         └──────────────────────────────────────────────────────────────┘

agent  › Done. PHP is now 8.3.36 and amipatched checked it took effect.
         Say "undo that" if anything breaks.
```

## The problem

A big vulnerability hits the news. In a team chat somewhere, someone asks the question everyone is thinking:

> *"We use PHP… should we do something?"*

Nobody is sure. Most people's machines look like this:

- three Node versions (nvm, Homebrew and one you forgot about), each default in a different terminal
- a dozen half-finished projects, each with its own lockfile
- global tools installed with `npm -g`, `pipx`, `cargo install` and `go install`
- five different Pythons, and no idea which one holds what
- a VPS you set up once and never touched again

Security tools exist, but they answer narrower questions in a language most people don't speak. They scan *one project's* lockfile, list CVE numbers, and leave you to work out whether it matters and how to fix it without breaking anything. So most people just don't check. Students, hobbyists and solo developers, the people with the least time for security, end up the most exposed.

## The solution

amipatched checks your **whole machine**, tells you **what actually matters** in plain words, and **fixes it only when you say so**: with a backup, a check that the fix worked, and an undo.

It's built for AI agents. Your agent (Claude Code, Codex, Cursor, Gemini, Copilot, Grok, or anything that speaks MCP) does the work; you read the explanation and click. And it works on its own in a terminal too.

|  | What you get |
|---|---|
| 🔎 **Finds everything** | Installed runtimes (Node, Python, PHP, Go, Ruby, Java, Rust, .NET, Deno, Bun) from every version manager, every project's dependencies, global tools, Homebrew, editor extensions, OS packages, and known-malicious packages like the 2026 LiteLLM and axios releases |
| 🧠 **Explains it** | One sentence on what it is, whether it affects a project you actually deploy, and how risky the fix is. Sorted into **act now**, **this week**, **when convenient** and **FYI** |
| ✅ **Fixes it with your click** | Exact commands shown up front. A popup amipatched opens itself, with **Cancel** as the default. Backup first, verify after |
| ↩️ **Undoes it** | "undo that" restores the exact files from before |

## Quickstart

**1. Install**

```sh
go install github.com/amipatched/amipatched/cmd/amipatched@latest   # Go 1.27.3 or newer
```

Or download a binary from [Releases](https://github.com/amipatched/amipatched/releases) and [verify it](docs/VERIFYING-RELEASES.md) (signed with Sigstore, with SLSA provenance).

**2. Connect it to your agent** (once)

```sh
claude mcp add --transport stdio --scope user amipatched -- amipatched mcp   # Claude Code
codex mcp add amipatched -- amipatched mcp                                    # OpenAI Codex
gemini mcp add -s user amipatched amipatched mcp                              # Gemini CLI
```

Cursor, VS Code + Copilot, Windsurf, Grok, Cline and others: see [`integrations/`](integrations/README.md).

**3. Ask in your own words**

> *Check my laptop with amipatched.*
> *Am I affected by the axios compromise?*
> *Scan my projects but skip ~/Work, and fix what matters.*

**No agent?** Just run `amipatched`.

```text
2 things need attention (data synced 2h ago)

ACT NOW    PHP 8.3.30 (Homebrew) has 2 critical remote-code-execution bugs
           Used by: shop-api (looks deployed: .do/app.yaml), blog
           Fix: update to 8.3.36 or newer. Low risk (patch release). Reversible.
           → amipatched plan php

THIS WEEK  Node 20.19.1 (nvm) is end-of-life: it gets no security fixes
           Used by: 3 projects (.nvmrc). Default node on your PATH.
           Fix: move to Node 24 LTS. Major upgrade: test your projects.
           → amipatched plan node

+ 14 lower-priority findings (amipatched report --all)
```

## How it works

```mermaid
flowchart LR
    A["🔎 Scan<br/>read-only"] --> B["🧠 Match & prioritize<br/>OSV, CISA KEV, EPSS,<br/>vendor feeds, end-of-life"]
    B --> C["📋 Plan<br/>exact commands,<br/>risk, undo"]
    C --> D{"🧑 You approve<br/>in amipatched's<br/>own popup"}
    D -- Cancel --> E["Nothing changes"]
    D -- Update --> F["💾 Back up → ▶️ Run → ✔️ Verify"]
    F -- "fails" --> G["↩️ Automatic rollback"]
    F -- "later: undo that" --> G
```

1. **Scan** reads files on disk (lockfiles, install folders, package metadata). It never runs your projects or runtimes, so a booby-trapped package can't go off during a scan.
2. **Match** against public vulnerability data, then **prioritize** with a simple decision tree: Is it actively exploited (CISA KEV)? Is the project deployed? How bad is the impact? Every finding says *why* it's in its bucket.
3. **Plan** writes down each step's exact command as an argument list (never a shell string), the files it will change, the risk class, and whether it can be undone. It skips releases younger than 72 hours (poisoned releases live there), releases that lost their build provenance, and releases their publisher withdrew.
4. **You approve** in a native popup amipatched opens itself (or by typing a short code over SSH). Your agent can ask, but it can't click for you, and neither can text it read on the internet.
5. **Apply**: amipatched backs up every file, runs the built-in command template through the tool that owns the thing (Homebrew for Homebrew, uv for uv projects), checks the new version really is installed, and rolls back if anything fails.

## Safety promises

These are tested, and a change that weakens one won't be merged.

| | In plain words |
|---|---|
| **Read-only by default** | Nothing outside amipatched's own folder changes unless you approved a plan. |
| **Never runs what it inspects** | Scanning reads files. It doesn't run `node`, `pip` or your project's code. |
| **Bounded commands** | Fixes only run commands from amipatched's built-in templates, with checked inputs. No shell, no `rm`, no surprise `sudo`. Install scripts stay off. |
| **You decide** | Nothing is applied without your click in amipatched's popup (or your typed code), tied to that exact plan. There is no `--yes`. |
| **Your privacy choice** | Online mode sends only package names and versions; local mode sends nothing. Agents can switch you to local, never back. |
| **Data can't act** | Vulnerability feeds can be wrong, but they can never add a command. |
| **Honest failure** | If data is stale or a source failed, the report says so at the top. It never shows "all clear" by mistake. |

What amipatched *can't* protect against is written down plainly in the [threat model](docs/THREAT_MODEL.md): a compromised upstream feed can hide a problem; a malicious release that passes every check can still be installed if you approve it; running a project's tests runs its code; and an agent with its own shell can change your machine without amipatched.

## Privacy: online or local

amipatched has two ways to look up vulnerabilities. **Online is the default** because it's fast and needs no big download.

| | **Online** (default) | **Local** |
|---|---|---|
| Sent | Package names, versions and ecosystems (like `lodash 4.17.20, npm`) to [OSV.dev](https://osv.dev), run by Google. No file contents, paths or secrets. | Nothing about your machine. |
| Downloaded | A few small public feeds | The same, plus OSV's databases for the ecosystems you use: 50–300 MB the first time, then only changes |
| First scan | Seconds | A few minutes |

Online mode never sends your own projects' names, workspace packages, local folders, or npm packages from private registries or git. Pick **local mode** if your Python projects use a private package index, or if you'd simply rather nothing is sent:

```sh
amipatched config set online false     # always local
amipatched scan --local                # local for one scan
amipatched config exclude add ~/Work   # never read this folder at all
```

Your agent says which mode it used after the first scan and offers to switch. No telemetry, ever. amipatched never opens `~/.ssh`, `~/.aws`, keychains, browser profiles or the contents of `.env` files, and `report --share` redacts project names and paths before you paste a report anywhere.

## What it checks

| | Examples |
|---|---|
| **Runtimes** | Node, Python, PHP, Go, Ruby, Java, Rust, .NET, Deno, Bun, from nvm, fnm, volta, pyenv, rbenv, asdf, mise, sdkman, rustup, Homebrew, python.org and the system |
| **Projects** | npm, pnpm, yarn, bun, pip, poetry, uv, Composer, Go, Cargo, Bundler, Maven, .NET and more, via [OSV-SCALIBR](https://github.com/google/osv-scalibr) |
| **Global tools** | `npm -g`, pipx, uv tools, `cargo install`, gems, `go install` binaries, and the packages inside each Python |
| **Homebrew** | Formulae and casks, through Homebrew's own `brew vulns` |
| **Compromised packages** | Known-malicious releases (OSV `MAL-` and curated incidents) plus the files those attacks leave behind |
| **Certificates & trust** | Go binaries built before the eMudhra distrust, stale certifi bundles, distrusted roots |
| **Package-manager safety** | Release-age gates off, npm install scripts on, `.env` not git-ignored, unattended upgrades off on servers |
| **Exposure** | Is the affected project deployed (`fly.toml`, `vercel.json`, `.do/app.yaml`, Dockerfile, k8s)? Listening on a public port? |

**On a server:** `ssh you@vps amipatched server-check > report.md` gives a Markdown report. System package fixes (`apt-get`, `dnf`, `apk`) need `sudo` and an approval you type at the terminal.

## FAQ

**Why a popup? Can't I just tell my agent "yes"?**
Your agent reads a lot of text, some of it written by strangers. If a sentence in a README can make it say "the user approved", that approval is worthless. A popup that amipatched draws and reads itself is something no text can fake, and it's still one click. ([More](docs/AGENTS-INTEGRATION.md).)

**Why not just ask my agent to check my laptop and run the updates?**
You can, and it'll do its best. But it has to guess where things are installed, which version is "fixed", and what's safe to run, and if something breaks there's no undo. amipatched gives your agent checked facts and a closed set of safe commands, and keeps a backup of everything it changes.

**Why won't it install a version released this morning?**
When attackers steal a maintainer's token, they publish a poisoned release and hope people install it before anyone notices; the axios and LiteLLM releases were live for hours. By default amipatched waits 72 hours (`cooldown_hours`). The exception: if the release fixes something actively exploited, it's proposed anyway, and amipatched tells you so.

**Why can't it fix everything automatically?**
Some fixes need a person. nvm is a shell function amipatched can't run safely, so you get the exact command. End-of-life runtimes need a major upgrade, so you get a migration plan. Compromised packages need incident response (don't run it, check for leftovers, rotate credentials), and amipatched walks you through it. Containers are never modified; you get the `FROM` line to change.

**Does it need an account or an API key?** No.

**Does it work on Windows?** Scanning works (best effort for now). Applying fixes is supported on macOS and Linux first.

## How it compares

amipatched stands on other people's work; you may want these tools too.

| Tool | Great at | amipatched adds |
|---|---|---|
| [OSV-Scanner](https://github.com/google/osv-scanner) | Fast, accurate lockfile and container scanning | Installed runtimes and global tools, plain-language priorities, and consented fixes with undo across many package managers |
| [OSV-SCALIBR](https://github.com/google/osv-scalibr) | Broad inventory as a Go library | amipatched **uses SCALIBR** for projects, OS packages and extensions. Thank you, OSV team |
| [Trivy](https://github.com/aquasecurity/trivy) | Containers, Kubernetes, IaC | A focus on a developer's own laptop and VPS |
| [`brew vulns`](https://brew.sh) | Vulnerable Homebrew formulae | amipatched calls it for Homebrew and covers everything outside Homebrew |
| [Socket](https://socket.dev) | Deep supply-chain analysis | No account, a fully local mode, and runtimes and system-level checks |

## Status

**v0.1 is a preview.** The complete loop (scan, explain, plan, approve, apply, verify, undo) works, is covered by a test suite that runs against fake machines, and has been tried end to end with a real agent on macOS. Expect rough edges, and please [open an issue](https://github.com/amipatched/amipatched/issues) when you hit one.

Next up: ignoring a finding for a while (with a reason and an expiry), a Homebrew tap, and wider Linux and Windows testing.

## Contributing

Contributions are welcome, especially new runtime readers, advisory sources and package-manager templates. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and the step-by-step guides in [docs/ADAPTERS.md](docs/ADAPTERS.md); the design is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Using an AI coding agent? It will read [AGENTS.md](AGENTS.md).

Found a security problem? Please report it privately: see [SECURITY.md](SECURITY.md).

## Acknowledgements

amipatched is only possible because of public data and open-source work: [OSV.dev](https://osv.dev) and [OSV-SCALIBR](https://github.com/google/osv-scalibr), the [Go vulnerability database](https://vuln.go.dev), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [FIRST EPSS](https://www.first.org/epss/), [endoflife.date](https://endoflife.date), and the security teams of Node.js, PHP, Python, Ruby, Rust, .NET and Adoptium.

## License

[Apache License 2.0](LICENSE).
