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

Releases run from [`.github/workflows/release.yml`](.github/workflows/release.yml) when a maintainer pushes a signed tag:

```sh
git tag -s v1.2.3 -m "amipatched v1.2.3"
git push origin v1.2.3
```

The workflow builds, has an independent rebuild on another OS confirm the binaries are byte-identical, waits for a second maintainer's approval, signs with Sigstore, attaches SLSA provenance, publishes, and then updates the Homebrew tap and Scoop bucket. Tags with a `-` (like `v1.0.0-rc.1`) become GitHub pre-releases and skip Homebrew and Scoop.

One-time repository setup the workflow depends on:

1. **Environment `release`** (Settings, Environments): add **required reviewers** (at least one maintainer other than the person tagging), turn on "Prevent self-review", and restrict deployments to tags matching `v*`. Without required reviewers, the protected-environment gate does nothing.
2. **Immutable releases**: turn on in Settings, General, Releases.
3. **Tag protection**: a tag ruleset for `v*` that limits who can create tags and blocks updates and deletions. The workflow itself refuses tags GitHub can't verify as signed.
4. **Branch protection on `main`**: require pull requests, **two approvals**, review from code owners, passing CI, and signed commits. (GitHub can't require a different number of approvals per path, so two applies to every PR.)
5. **Tap and bucket token**: a GitHub App installed only on `amipatched/homebrew-tap` and `amipatched/scoop-bucket` with Contents read/write. Put its client id in the `release` environment's variable `TAP_APP_CLIENT_ID` and its private key in the environment secret `TAP_APP_PRIVATE_KEY`. Never as a repository-wide secret.
6. **Maintainer accounts**: hardware-key 2FA.

To try the release config locally without publishing anything: `make snapshot` (needs GoReleaser installed).
