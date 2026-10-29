# Decisions

Status values: **open** (needs the owner), **proposed** (recommended, awaiting OK), **accepted**.

| # | Decision | Recommendation | Status |
|---|---|---|---|
| D1 | Name | **`amipatched`**. `patchwatch` collided with `originsec/patchwatch`. No GitHub/Homebrew collision found for `amipatched` on 2026-10-26; still check Go module path and npm/PyPI squats before publishing. | **accepted** (2026-10-26) |
| D2 | License | **Apache-2.0**: patent grant, matches SCALIBR/OSV-Scanner, fork-friendly. | **accepted** (2026-10-26) |
| D3 | Reuse strategy | Import **OSV-SCALIBR as a library**, isolated behind `/internal/inventory/scalibr`. Don't shell out to OSV-Scanner. **No Trivy.** Delegate brew to `brew vulns`. Build runtime detection ourselves, using Syft's classifiers as reference (not importing Syft). | **accepted** (2026-10-26) |
| D4 | Matching: local vs online | **Online by default, local on request** (revised 2026-10-30; was local-first). Users are mostly driven by an agent and expect a fast first answer; a 50–300 MB first download hurts that. Online sends only package name, version and ecosystem to api.osv.dev and says so every time; agents relay a `privacy_note` after the first scan and offer local mode. Local mode (`online: false`, `--local`, MCP `local: true`) syncs OSV dumps only for ecosystems in use and sends nothing. Agents can switch to local, never to online. | **accepted** (2026-10-30, owner: "online as first preference") |
| D5 | Curated data distribution | Embedded in the signed binary only (no project-run feed server). Revisit a signed TUF-style data channel only if release cadence can't keep up with incidents. | proposed |
| D6 | Consent mechanism | **Anyone can request, only a human approves.** Default: amipatched's own native OS popup (Cancel default, plan-hash bound) or a TTY code when headless. No `--yes`, no chat-based approval. Rate-limited. **Opt-in `consent: agent`** trusts the calling agent's own approval prompt instead; enabling it needs a one-time human approval (hash-bound, so edits by an agent revert to the popup) and it is warned about in doctor/reports/MCP status. | **accepted** (2026-10-26, owner chose "both, user picks") |
| D7 | Scope of first public release | **Complete loop in v1.0** (M0–M8: read-only scan *and* consented updater with undo). Build order unchanged; v0.x pre-releases for testers from M3, with apply behind an experimental env flag until M6 passes E2E + failure injection. | **accepted** (2026-10-26) |
| D8 | Windows depth | Best-effort in M1–M3 (scoop, choco, winget, nvm-windows, pyenv-win readers); executor support for Windows after macOS/Linux. | proposed |
| D9 | SQLite driver | `modernc.org/sqlite` (pure Go, CGO-free, static, reproducible). | proposed |
| D10 | Telemetry | None in v1, not even opt-in. | proposed |
| D11 | Secrets scanning | Off (we never read file contents of secrets). Revisit as opt-in later. | proposed |
| D12 | Go toolchain floor | ≥ 1.27.3 / 1.26.10 (eMudhra x509 denylist) and ≥ 1.24 for `os.Root`. | accepted |
