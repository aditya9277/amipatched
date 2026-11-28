# Contributing to amipatched

Thanks for helping. amipatched is meant to be read, forked and extended by students, so clear code and good explanations matter as much as features.

## Development setup

You need Go 1.27.3 or newer and git. That's it: amipatched is one CGO-free Go binary.

```sh
git clone https://github.com/aditya9277/amipatched
cd amipatched
make test     # go test ./...
make race     # go test -race ./...
make lint     # gofmt check + go vet (+ actionlint and zizmor if you have them)
make build    # ./bin/amipatched
```

Run `make help` for the rest. Every target is a one-line wrapper you can read in the [Makefile](Makefile).

**Test against fakes, not your machine.** Inventory readers take an `invenv.Env` with a fake home and a `Root` prefix for system paths; use fixture trees. Tests must never show a real approval popup, run a real package manager, or touch your real home directory.

Using an AI coding agent? It will read [AGENTS.md](AGENTS.md), which has the same rules in a form agents follow well.

## How changes get merged

1. Open an issue first for anything bigger than a small fix, so we can agree on the approach.
2. Keep pull requests focused: one reader, one source, one fix.
3. CI must pass on macOS, Linux and Windows: `gofmt`, `go vet`, `go test -race`, `govulncheck`, and the workflow linters.
4. Write tests, including **malicious input** for anything that parses files or builds commands (`../`, names starting with `-`, ANSI escapes, unicode look-alikes, huge files).
5. Comments explain *why*. Link the official docs for any external format you parse.
6. Sign off every commit (see DCO below).

### Security-sensitive paths: two maintainer approvals

Changes to these paths need review from `@amipatched/security` and **two maintainer approvals** ([.github/CODEOWNERS](.github/CODEOWNERS)):

| Path | Why |
|---|---|
| `internal/update/**` | The executor and the command templates: what amipatched runs on people's machines |
| `internal/consent/**` | Human approval: the core security property |
| `internal/plan/**` | What goes into a plan, preconditions, cooldown and provenance checks |
| `internal/curated/**` | Incident data compiled into every binary |
| `internal/fetch/**` | The network allowlist |
| `internal/safeexec/**` | How processes are started (argv only, clean environment) |
| `internal/fsafe/**` | Confined file reads and the sensitive-path denylist |
| `.github/workflows/**` | The release pipeline: compromising it compromises every user |

Also owned by the security team: `internal/textsafe`, `internal/mcp`, `.goreleaser.yaml`, `go.mod`/`go.sum` and `.github/dependabot.yml`.

Rules that apply everywhere, and that reviewers enforce:

- **No shell.** argv slices through `internal/safeexec`; never `sh -c` or string-built commands.
- **Never execute what you inspect.** Read versions from files on disk.
- **File reads through `internal/fsafe`**; network through `internal/fetch` (HTTPS, allowlisted hosts).
- **No `--yes`** and no other way to skip human approval, in the CLI, config, environment or MCP.
- **Untrusted text through `internal/textsafe`**, and into `untrusted_*` fields for agents.
- **No new dependencies** without discussion. Each one ships to every user.
- **JSON tags in `internal/model` are a public contract.** Change them together with `data/schemas/` (a test checks they match).

## Adding things

Step-by-step guides with code skeletons are in [docs/ADAPTERS.md](docs/ADAPTERS.md):

- a **runtime reader** (a new version manager or install location),
- an **advisory source** (a new upstream feed),
- a **package-manager template** (a new way to apply fixes),
- a **posture check** (a new risky-setting detector).

## Curated data rules

`internal/curated/data/*.json` holds hand-reviewed incident data (compromised releases, indicators of compromise, trust-store fix floors) that is compiled into the binary.

- **One primary source per entry.** Link the maintainer's advisory, the vendor's post, or the registry's notice in `refs`. A news article alone isn't enough.
- **Data only.** Never commands, scripts, download URLs or anything the executor could act on (guarantee G6). Advice is plain-language text for humans.
- **Indicators are matched, never executed.** File names and paths only, with a note on what they mean.
- **Explain your sources in the PR**, including what you couldn't confirm.
- Curated changes need two maintainer approvals, like the paths above.

## Developer Certificate of Origin (DCO)

We use the [Developer Certificate of Origin](https://developercertificate.org/) instead of a CLA. By signing off a commit you state that you wrote it, or otherwise have the right to submit it under the project's license. Add the sign-off with `-s`:

```sh
git commit -s -m "runtimes: read sdkman candidates"
```

That adds `Signed-off-by: Your Name <you@example.com>` to the message. Commits without it can't be merged. If you forgot, `git commit --amend -s` (one commit) or `git rebase --signoff main` (several) fixes it.

## Releases (maintainers)

Releases run from [`.github/workflows/release.yml`](.github/workflows/release.yml) when a maintainer pushes a `v*` tag on a commit that is already on `main`:

```sh
git tag -a v1.2.3 -m "amipatched v1.2.3"   # or -s to sign it
git push origin v1.2.3
```

The workflow checks the commit is on `main`, builds, has an independent rebuild on another OS confirm the binaries are byte-identical, and then **waits for a reviewer to approve the run on GitHub**. Only after that approval does it sign with Sigstore, attach SLSA provenance and publish. Tags with a `-` (like `v1.0.0-rc.1`) become GitHub pre-releases.

After publishing, a last job lists the release in the official MCP Registry as `io.github.aditya9277/amipatched`. GoReleaser builds one MCP bundle (`.mcpb`) per target with [`scripts/mcpb.sh`](scripts/mcpb.sh); the bundles are release assets covered by the signed `checksums.txt`. The job fills in the version and bundle hashes in [`server.json`](server.json) (the `version` and `packages` in the repo copy are placeholders) and publishes with GitHub OIDC, so no registry secret exists. Pre-releases are not listed.

One-time repository setup the workflow depends on:

1. **Public repository.** Artifact attestations and Sigstore's public transparency log are for public code; a release from a private repository fails at the attestation step.
2. **Environment `release`** (Settings, Environments): add **required reviewers**, restrict deployments to tags matching `v*`, and turn off "Allow administrators to bypass". With one maintainer, that maintainer is the reviewer (leave "Prevent self-review" off); with two or more, turn it on so the person tagging can't approve their own release. Without required reviewers, the gate does nothing.
3. **Immutable releases**: turn on in Settings, General, Releases.
4. **Tag protection**: a tag ruleset for `v*` that limits who can create tags and blocks updates and deletions.
5. **Maintainer accounts**: two-factor authentication, ideally with a passkey or hardware key.

Optional, as the project grows:

- **Signed tags only**: set the repository variable `REQUIRE_SIGNED_TAGS` to `true` and register a GPG or SSH *signing* key on GitHub. The workflow then refuses tags GitHub can't verify.
- **Homebrew and Scoop**: create `homebrew-tap` and `scoop-bucket` repositories under the same owner, install a GitHub App only on those two with Contents read/write, put its client id in the `release` environment's variable `TAP_APP_CLIENT_ID` and its private key in the environment secret `TAP_APP_PRIVATE_KEY` (never repository-wide), and set the repository variable `PUBLISH_TAPS` to `true`.
- **Branch protection on `main`** once there are other maintainers: require pull requests, approvals, review from code owners and passing CI.

To try the release config locally without publishing anything: `make snapshot` (needs GoReleaser installed).
