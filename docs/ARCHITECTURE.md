# Architecture

amipatched is one CGO-free Go binary. It has no daemon, no server and no account. This page explains how the pieces fit, how data flows through them, and where the trust boundaries are. The requirements are in [SPEC.md](../SPEC.md); the threats and mitigations are in [THREAT_MODEL.md](THREAT_MODEL.md).

## The big picture

```
                    ┌──────────────── public feeds (HTTPS, allowlisted hosts) ────────────────┐
                    │ OSV dumps · Go vulndb · Node/PHP/Python/.NET/Ruby/Java/Rust · KEV ·    │
                    │ EPSS · endoflife.date · Vulnrichment · pre-announcements              │
                    └───────────────────────────────┬─────────────────────────────────────────┘
                                          (B1)      │  sync (only step that uses the network)
                                                    ▼
  your files ──(B2)──► inventory ──► inventory/v1 ──► match ──► prioritize ──► report/v1 ──► terminal / Markdown / JSON
  (read-only,          readers          (stored)        ▲   (decision tree)        │
   never executed)                                      │                          │
                                         advisory store + curated data             ▼
                                         (local SQLite)   (in the binary)        plan ──► plan/v1 (stored, hashed)
                                                                                   │
  CLI ──────────────────────────────┐                                              │ apply <plan-id>
                                    ├──► internal/app ─────────────────────────────┤
  AI agent ──(B3)──► MCP (stdio) ───┘                                              ▼
                                                                    consent (B4): native popup or typed code,
                                                                    bound to the plan hash, rate-limited
                                                                                   │ approved
                                                                                   ▼
                                                    update: re-check preconditions → journal (backup) →
                                                    run argv templates (B5: npm, uv, brew, ...) → verify →
                                                    record change (undo-able); roll back on failure

  our repo + CI ──(B6)──► release workflow ──► signed, reproducible, attested binary on your machine
```

Two rules shape everything:

- **Reading the disk never uses the network, and the network never parses your files.** `sync` downloads public data; inventory reads your disk. The one crossing is online matching, which sends only (ecosystem, name, version) tuples built from the parsed inventory to `api.osv.dev`, never file contents or paths. Local mode removes even that. Keeping them apart makes "a malicious lockfile exfiltrates data" structurally hard.
- **Anyone can ask for a change; only a human can approve it.** The CLI, the MCP server and the watcher all go through `internal/app`, and every apply goes through `internal/consent`.

## Package map

| Package | Responsibility |
|---|---|
| `cmd/amipatched` | Entry point. Calls `cli.Main`, nothing else. |
| `internal/cli` | Commands and flags (cobra), `--json` output, exit codes. No business logic. |
| `internal/mcp` | MCP server over stdio. Translates tool calls to `internal/app`, sanitizes everything it returns, labels untrusted text. |
| `internal/app` | The operations: scan, report, explain, plan, apply, undo, history, sync, doctor, watcher tick. Both front ends call only this. |
| `internal/config`, `internal/paths` | YAML config with safe defaults; per-OS config/state/cache directories (0700/0600). |
| `internal/store` | Local SQLite (`modernc.org/sqlite`, pure Go): advisories, inventories, reports, plans, changes, consent records. |
| `internal/inventory` | Orchestrates the readers below and the walk roots. |
| `internal/inventory/scalibradapter` | The only package that imports OSV-SCALIBR (projects, OS packages, containers, extensions). |
| `internal/inventory/runtimes` | Installed runtimes from version-manager directories and metadata; static shim resolution. |
| `internal/inventory/projects` | Project grouping, runtime pins, deploy signals, last activity. |
| `internal/inventory/globals`, `brew` | Global tools (npm -g, pipx, cargo, gems, go install); Homebrew (delegates to `brew vulns`). |
| `internal/inventory/posture`, `trust`, `exposure`, `ioc`, `hostinfo` | Package-manager safety settings; CA bundles and trust stores; listening ports; indicators of compromise; OS facts. |
| `internal/fsafe` | Confined, size-capped file reads and walks; the sensitive-path denylist; macOS privacy-folder avoidance. |
| `internal/advisory` | Advisory sources (`source_*.go`) and sync: conditional GETs, archive safety, freshness. |
| `internal/fetch` | The only HTTP client: HTTPS, system roots, host allowlist, generic User-Agent. |
| `internal/curated` | Hand-reviewed incident data embedded in the binary (compromised releases, IoCs, trust floors). |
| `internal/version` | Version schemes and range evaluation (semver, PEP 440, Go, distro). |
| `internal/match` | Turns inventory + advisories into findings of six kinds. |
| `internal/prioritize` | The decision tree: act now / this week / when convenient / FYI, with a one-sentence reason. |
| `internal/report` | Terminal, Markdown and JSON renderers; home redaction and `--share`. |
| `internal/textsafe` | Strips control characters and escapes from untrusted text; flags prompt-injection phrasing. |
| `internal/plan` | Builds plans: argv from templates, preconditions, risk, reversibility, cooldown, provenance. |
| `internal/registry` | Registry metadata (publish times, attestations) and package-name/version validation. |
| `internal/consent` | Human approval: native dialog, TTY code, rate limits, approval of elevated config. |
| `internal/update` | Executor: journal, run, verify, roll back, undo. `managers/` is the closed list of command templates. |
| `internal/safeexec` | Starts processes: argv only, absolute paths, allowlisted environment. |
| `internal/notify`, `internal/schedule` | Desktop notifications; user-level launchd/systemd/Task Scheduler jobs for the watcher. |

## Data flow

1. **Inventory.** Readers walk the configured roots and known manager directories through `fsafe`. They read metadata (`package.json` of a Node install, `dist-info/METADATA`, Go build info, lockfiles) and never execute anything (G2). The result is an `amipatched.inventory/v1` document: items, projects, observations, listening ports, delegated advisories ([schema](../data/schemas/inventory.v1.schema.json)).
2. **Sync.** For the ecosystems present in the inventory, each advisory source downloads its feed with conditional requests and writes normalized advisories to the store, recording freshness per source. A failing source is recorded, never hidden (G7).
3. **Match.** Each item is compared with advisories using the right version scheme (distro packages by distro version, never upstream). Curated data adds compromised releases and IoCs. Findings get a kind (`vulnerable`, `vulnerable-nofix`, `eol`, `compromised`, `trust`, `posture`, `heads-up`), evidence, sources and a confidence.
4. **Prioritize.** Exploitation × exposure × impact gives a bucket and a one-sentence reason. EPSS breaks ties.
5. **Report.** `amipatched.report/v1` ([schema](../data/schemas/report.v1.schema.json)) is stored and rendered. Untrusted text is sanitized on the way out.
6. **Plan.** Selected findings become steps built from manager templates, with exact argv, files to change, preconditions (file hashes, versions, manager binary hash), risk, reversibility, cooldown and provenance status. The plan is sealed with a hash and stored: `amipatched.plan/v1` ([schema](../data/schemas/plan.v1.schema.json)).
7. **Approve.** `apply <plan-id>` splits steps into risk batches and asks a human for each through `consent`. The approval is bound to the plan hash.
8. **Execute.** Preconditions are re-checked after the click. Files are journaled, commands run, the result is verified by a targeted re-inventory, and failures roll back. Every change is recorded and can be undone with another approved plan.

## Trust boundaries

| | Boundary | What crosses it | Main defences |
|---|---|---|---|
| **B1** | Upstream feeds → sync | Advisory JSON, archives, CSVs | Host allowlist, TLS, archive caps, parse failures visible, data can't act (G6) |
| **B2** | Your files → inventory | Lockfiles, metadata, file names | Never execute (G2), `fsafe` confinement and denylist, size caps, sanitized output |
| **B3** | AI agent → MCP / CLI | Tool calls and arguments; results going back | Agents can only request; strict input grammars; `untrusted_*` labelling and `suspicious_instructions` flag; home redaction |
| **B4** | Human → consent | One click or a typed code | Popup text from amipatched, Cancel default, plan-hash binding, rate limits, no `--yes` |
| **B5** | Executor → package managers | Argv from templates | Closed template set, validated names/versions, resolved and hashed binaries, clean environment, scripts off |
| **B6** | Our repo → your binary | Releases | Signed tags, protected environment, SHA-pinned actions, reproducible rebuild gate, Sigstore, SLSA L3, attestations |

Details, tests and residual risks per boundary: [THREAT_MODEL.md](THREAT_MODEL.md).

## The MCP server in one paragraph

`amipatched mcp` speaks MCP over stdin/stdout (stdout carries only protocol messages; logs go to stderr). It exposes eight tools: `scan`, `report`, `explain`, `plan`, `history`, `status` (read-only for your environment) and `request_apply`, `request_undo` (which call `app.Apply`/`app.Undo` and therefore the consent flow). Tool inputs are validated against narrow grammars before anything else happens, so error messages never echo raw arguments. Every output is copied, sanitized with `textsafe`, length-capped and home-redacted, and the server sets `suspicious_instructions` when text looks like it addresses an AI. One tool call uses the app at a time. Agent-facing behaviour is documented in [AGENTS-INTEGRATION.md](AGENTS-INTEGRATION.md).

## Public JSON formats

The JSON field names in `internal/model` are a stable contract described by JSON Schemas (draft 2020-12) in [`data/schemas/`](../data/schemas/): `report.v1`, `inventory.v1`, `plan.v1`. A test in `internal/mcp` fails if a Go struct and its schema disagree, so changing a field means changing the schema in the same PR (and bumping the version for incompatible changes).
