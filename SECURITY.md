# Security policy

amipatched can install software on people's machines, so we take reports seriously and answer quickly. Thank you for helping keep its users safe.

## Report a vulnerability privately

Please **don't open a public issue** for security problems.

1. Go to the repository's **Security** tab and click **Report a vulnerability** ([direct link](https://github.com/aditya9277/amipatched/security/advisories/new)). This opens a private GitHub Security Advisory that only maintainers can see.
2. Tell us what you found, how to reproduce it, which version you used (`amipatched version`), and what an attacker could do with it.

If you can't use GitHub advisories, open a public issue that says only "please contact me about a security issue", with no details, and a maintainer will reach out.

## What we promise

| Step | Target |
|---|---|
| Acknowledge your report | within 3 days |
| First assessment (is it a vulnerability, how severe) | within 7 days |
| Fix released for critical/high issues | within 30 days, usually much sooner |
| Public advisory | when the fix is released, crediting you unless you'd rather stay anonymous |

We'll keep you updated in the advisory thread and agree a disclosure date with you. If we can't meet a target, we'll say so and explain why.

## Scope

In scope, especially:

- Anything that makes amipatched **change the machine without a human approval** through its own popup or typed code: approval bypasses, a way for an AI agent or a script to forge consent, plan-hash or precondition (TOCTOU) bypasses.
- **Command or argument injection** through package names, versions, paths, advisory data or curated data.
- amipatched **executing something it inspects** during a scan, or reading files on its denylist (`~/.ssh`, `~/.aws`, keychains, `.env` contents, browser profiles).
- **Path traversal or archive attacks** (zip bombs, symlink escapes) through advisory downloads or scanned files.
- **Prompt-injection paths** that get untrusted text to an agent without the `untrusted_*` labelling or the `suspicious_instructions` flag.
- **Terminal escape injection** in reports, popups or notifications.
- Leaking inventory or other private data off the machine beyond what online mode documents (package name, version and ecosystem to `api.osv.dev`), or anything at all in local mode.
- Weaknesses in our **release pipeline**, signing, provenance or the Homebrew tap and Scoop bucket.

Out of scope:

- Vulnerabilities in third-party tools amipatched delegates to (npm, pip, brew, ...). Report those upstream; tell us too if amipatched makes them worse.
- An AI agent with its own unrestricted shell, or with screen control, changing the machine without amipatched. This is a documented residual risk ([docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)).
- Wrong or missing findings caused by upstream advisory data. Please open a normal issue for those.
- Problems that need an attacker who already controls your user account.

## Safe harbor

We won't pursue or support legal action against anyone who researches and reports in good faith under this policy. Good faith means: you only test against your own machines and accounts, you don't access or change other people's data, you don't degrade our services or other users' systems, and you give us a reasonable chance to fix the problem before telling others. If in doubt, ask in your report.

## Supported versions

| Version | Security fixes |
|---|---|
| Latest release | Yes |
| Previous minor release | Yes, for 90 days after the next minor release |
| Older releases and pre-releases (v0.x) | No; please upgrade |

amipatched has no self-update mechanism by design. Update through `go install` or a verified release download (Homebrew and Scoop are planned).

## How releases are signed

Every release is built by our GitHub Actions release workflow from a tag on `main`, only after a maintainer approves the run in a protected environment. Before publishing, an independent rebuild on a different operating system must produce byte-identical binaries. Each release carries:

- **Sigstore signature** (keyless): `checksums.txt.sigstore.json`, a bundle tying `checksums.txt` to our release workflow's identity, `https://github.com/aditya9277/amipatched/.github/workflows/release.yml@refs/tags/<tag>`, issued via `https://token.actions.githubusercontent.com`.
- **SLSA Build Level 3 provenance**: `amipatched.intoto.jsonl`, from the official SLSA GitHub generator.
- **GitHub artifact attestations**, checkable with `gh attestation verify`.
- **SBOMs** (SPDX JSON) for every archive.
- **Immutable releases**: assets can't be changed after publication.

How to verify a download: [docs/VERIFYING-RELEASES.md](docs/VERIFYING-RELEASES.md).

If we ever have to revoke a release, we'll publish a GitHub Security Advisory, mark the release as bad in its notes, and name the last known-good version in the README.
