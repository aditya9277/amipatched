# Threat Model

Version 1, 2026-10-26. Revisit at every milestone and whenever a trust boundary changes.

## 1. What we protect

| Asset | Why it matters |
|---|---|
| **A1. Integrity of the user's machine** | We can install software. A bug or compromise in us is code execution on every user's laptop. |
| **A2. User credentials** | Dev laptops hold cloud keys, SSH keys, tokens. Every recent supply-chain payload (Trivy, LiteLLM, axios, Shai-Hulud) went for these first. |
| **A3. Privacy of the inventory** | A list of projects, versions and vulnerable services is a targeting map. Paths leak usernames and client names. |
| **A4. Our release channel** | Compromising it multiplies across every user. It's the highest-value target we own. |
| **A5. Correctness of findings** | False "all clear" leaves users exposed. Floods of false alarms train them to ignore us. |

## 2. Trust boundaries

```
 [Upstream feeds] ──TLS──► (B1) sync ──► advisory store
 [User's files]  ─────────► (B2) inventory parsers ──► inventory
 [AI agent]      ──stdio──► (B3) MCP / skill ──► read, plan, request (approval stays with B4)
 [Human at TTY]  ─────────► (B4) consent ──► executor ──► (B5) package managers / registries
 [Our repo + CI] ─────────► (B6) release pipeline ──► user's binary
```

Everything that crosses B1, B2 or B3 is untrusted. B4 is the only place where authority enters. B5 is where we hand control to third-party tools. B6 is where we could hurt everyone at once.

## 3. Threats and mitigations

### B1: advisory feeds

| Threat | Mitigation | Test |
|---|---|---|
| Feed injects commands or URLs to run | **G6**: data has no command channel. The executor's command set is code-only. | Static check: no executor input is derived from advisory fields other than version strings, which are validated against the registry. |
| Crafted archive: path traversal, zip bomb (cf. Trivy GHSA-mcj4-mphf-j9ff) | Extraction through `os.Root`, entry/size/ratio caps, reject `..`, absolute paths, symlinks | Fuzz + malicious archive fixtures |
| Freeze/staleness: attacker or outage stops updates and the user thinks they're safe | Per-source freshness tracked; stale data is a top-of-report warning (**G7**) | Fixture with old timestamps |
| Schema drift leads to silent "no vulns" | Parser errors degrade to `unknown` with a warning; never an empty result | Drifted fixtures |
| MITM | TLS with system roots; hostname allowlist per source in code | Unit test: source URLs are constants |
| Poisoned curated data via PR | Curated data lives in the repo, needs 2-maintainer CODEOWNERS review, and ships inside the signed binary. It can only produce findings. | CODEOWNERS check in CI |

### B2: scanning untrusted files

| Threat | Mitigation | Test |
|---|---|---|
| Executing malware while inspecting (LiteLLM `.pth` runs on any Python start, including `pip`) | **G2**: never execute what you inspect; `--probe` rules; refuse to probe envs with unknown `.pth` | E2E: scan with a booby-trapped fake `python` and `.pth`; assert it never ran |
| Symlink escape / path traversal during walk | `os.Root`; no following symlinks out of the root; device/FIFO skip | Fixture tree with escaping links |
| Reading secrets | Hard-coded denylist (`~/.ssh`, `~/.aws`, keychains, `.env*` contents, browser data) | Filesystem-access audit in tests: no opens under denied paths |
| Parser DoS (huge lockfile, deep JSON) | Size/depth caps, timeouts per file | Fuzz |
| Terminal injection via package descriptions (ANSI/OSC sequences) | Sanitizer strips control characters in every renderer | Fixtures with OSC 8/52 sequences |
| macOS TCC prompts erode trust | Default roots avoid protected folders | Manual check per release |

### B3: AI agents

| Threat | Mitigation | Test |
|---|---|---|
| Prompt injection in a README or advisory makes the agent "fix" things | Agents can only *request* an apply. The change happens only after a human clicks "Update" in amipatched's own dialog, which shows amipatched's own summary (not agent text). Untrusted fields are labelled and flagged. | Static: no MCP tool or CLI flag skips the consent package; injection fixtures produce the `suspicious_instructions` flag |
| Agent claims "the user approved" in chat, or runs `amipatched apply --yes` | Chat text never counts as approval. There is **no** `--yes`. Approval only comes from the dialog's process result or a TTY code. | Static test over the command tree; E2E with no display and no TTY refuses |
| Agent nags the user into clicking (approval fatigue) | One pending dialog at a time; Cancel is the default button; 2 declines in 10 minutes leads to a 10-minute refusal; high-risk classes are never bundled with low-risk ones | E2E on rate limiter |
| Dialog shows one thing, apply runs another | Approval is bound to the plan hash; preconditions re-checked after the click | E2E: mutate the lockfile while the dialog is open |
| Agent edits config to add an auto-apply policy | Policy block hash is stored at human approval; a changed hash disables policies until a human re-approves through the dialog | E2E |
| Agent with computer-use clicks the dialog itself | **Accepted residual risk in v1.** Documented: don't grant screen control while approving changes. | n/a |
| Agent with unrestricted shell bypasses us entirely | **Out of scope, stated plainly.** We guarantee we aren't the path; we can't stop other paths. | n/a |

### B4/B5: executing updates

| Threat | Mitigation | Test |
|---|---|---|
| Argument/command injection via package names or versions (`--registry=evil`, `;rm`, `../`) | argv-only exec; per-ecosystem name grammar; exact versions confirmed in registry metadata; reject leading `-` | Malicious-name fixtures for every manager template |
| Installing a freshly poisoned release (axios 1.14.1, LiteLLM 1.107.0 were live for hours) | Respect manager cooldowns plus our 72h default; security bypass only for active/poc findings, shown to the user; **attestation-downgrade block** | Fixtures with publish times and provenance metadata |
| Install scripts run malware during the update | Scripts off for the update step; build steps need separate approval | E2E: package with postinstall marker file; assert not created |
| TOCTOU between plan and apply | Plan preconditions (file hashes, versions, manager binary path and hash) re-checked at apply | E2E: modify the lockfile between plan and apply |
| Environment hijack (`NODE_OPTIONS`, `DYLD_INSERT_LIBRARIES`, `PYTHONPATH`) | Allowlisted env for child processes | Unit test on env builder |
| Partial failure leaves the project broken | Journal before change, auto-rollback on failure, verify after | Failure-injection tests |
| Privilege escalation | Never run as root; `sudo` only for an approved `system` step shown in full; watcher runs as the user | Static: no `sudo` in templates except `system` class |
| Running project tests executes project code | Tests run only on explicit approval (or an approved policy) | E2E |

### B6: our release channel (the Trivy lesson)

The March 2026 Trivy compromise came from a leaked privileged token whose rotation was "not atomic". The attacker swapped `actions/checkout` for an imposter commit, skipped goreleaser validation, published a signed-by-pipeline malicious release, and force-pushed action tags. **A signature from our own pipeline proves where a build came from, not that it's safe.** Defences:

- No long-lived tokens anywhere. OIDC only; release credentials scoped to a protected environment.
- Release needs a signed tag **and** approval from a second maintainer on the environment.
- Every action pinned by full commit SHA; `zizmor` and `actionlint` gate workflow changes; no `pull_request_target`; workflow changes need 2-maintainer CODEOWNERS review.
- Harden-runner egress allowlist on the release job, so the build can't fetch from a typosquat domain.
- Reproducible builds, so anyone can rebuild and compare hashes. A second, independent rebuild job (different runner) must match before publishing.
- Immutable GitHub releases; Sigstore bundles with a documented certificate identity; SLSA L3 provenance; GitHub attestations.
- Hardware-key 2FA for all maintainers; branch protection; signed commits.
- Incident runbook: revoke, publish advisory, pin known-good version in docs, rotate **atomically** (all credentials in one change window, verified).
- We do not publish Docker images or a GitHub Action in v1. Each is another channel to defend.

### Privacy (A3)

- Default matching is online (**G5**, decision D4): package names, versions and ecosystems go to `api.osv.dev`, nothing else, and every run says so (stderr, the report's `match_mode`, the agent's `privacy_note`). Never sent: the projects' own packages and workspace members (names compared per ecosystem, so PyPI's `a_b` and `a-b` match), editable or local-folder installs (PEP 610 `direct_url.json`), and npm packages from private registries or git. Residual risk: Python packages from a private index look like public ones and are sent; README tells such users to pick local mode.
- Local mode (`online: false`, `--local`) sends nothing about the machine. The MCP `scan` tool can request local mode but has no input that enables online, so an injected instruction can't widen what is sent.
- No telemetry in v1, opt-in or otherwise.
- Store and reports are 0600. `--share` redacts paths, usernames, hostnames and project names.
- Feed requests carry a generic User-Agent with no machine identifiers.

## 4. Residual risks we accept (documented in README)

1. A compromised upstream feed can cause false negatives. We mitigate with multiple sources, but can't eliminate it.
2. A malicious package version that passes cooldown and provenance checks can still be installed if the user approves it.
3. Running project tests runs project code.
4. An AI agent with its own shell access can change the machine without us.
5. SCALIBR is a large dependency (pre-1.0). A bug in it is a bug in us. We pin it, review upgrades, and fuzz our adapter boundary.
