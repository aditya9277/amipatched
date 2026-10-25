# Verifying a release

amipatched can install software on your machine, so it's worth checking that the copy you downloaded is the one our release workflow built from our source. Each check below is independent; doing any one of them is far better than none. Homebrew and Scoop users get the checksum check automatically; the rest is for release-archive downloads.

Every release has these files next to the archives:

| File | What it is |
|---|---|
| `checksums.txt` | SHA-256 of every archive |
| `checksums.txt.sigstore.json` | Sigstore bundle: a signature over `checksums.txt` by our release workflow |
| `amipatched.intoto.jsonl` | SLSA Build Level 3 provenance for every archive |
| `*.sbom.json` | SPDX software bill of materials for each archive |

Throughout, replace `v1.2.3` with the version you downloaded.

## 1. Checksum (always)

```sh
sha256sum --check --ignore-missing checksums.txt
# macOS without coreutils:
shasum -a 256 --check --ignore-missing checksums.txt
```

This proves the archive matches `checksums.txt`. On its own it doesn't prove who wrote `checksums.txt`; the next step does.

## 2. Sigstore signature (cosign)

Install [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) v2 or newer, then:

```sh
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity 'https://github.com/amipatched/amipatched/.github/workflows/release.yml@refs/tags/v1.2.3' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  checksums.txt
```

Expected output: `Verified OK`. Then run the checksum check from step 1.

What this proves: `checksums.txt` was signed by a short-lived certificate issued to **our release workflow file, running for that exact tag**, and the signature is recorded in the public Rekor transparency log. There's no long-lived key that could leak.

To accept any release tag rather than one specific version:

```sh
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/amipatched/amipatched/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  checksums.txt
```

## 3. GitHub artifact attestation (gh)

With the [GitHub CLI](https://cli.github.com/) (2.49 or newer):

```sh
gh attestation verify amipatched_1.2.3_darwin_arm64.tar.gz \
  --repo amipatched/amipatched \
  --signer-workflow amipatched/amipatched/.github/workflows/release.yml
```

This checks GitHub's build-provenance attestation for that exact file. `--signer-workflow` makes sure it was our release workflow, not some other workflow in the repository.

## 4. SLSA provenance (slsa-verifier)

Install [slsa-verifier](https://github.com/slsa-framework/slsa-verifier) v2.7.1 or newer (`go install github.com/slsa-framework/slsa-verifier/v2/cli/slsa-verifier@v2.7.1`), then:

```sh
slsa-verifier verify-artifact amipatched_1.2.3_darwin_arm64.tar.gz \
  --provenance-path amipatched.intoto.jsonl \
  --source-uri github.com/amipatched/amipatched \
  --source-tag v1.2.3
```

Expected output ends with `PASSED: SLSA verification passed`. This checks the provenance was produced by the official SLSA generator (a separate, isolated workflow we don't control) and that the archive came from our repository at that tag.

## 5. Rebuild it yourself (optional)

Releases are reproducible: building the same tag with the same Go version gives byte-identical binaries. Our release workflow already does this on a second operating system and refuses to publish on any mismatch, but you don't have to trust that.

```sh
git clone https://github.com/amipatched/amipatched && cd amipatched
git checkout v1.2.3
git verify-tag v1.2.3        # optional: needs the maintainer's public key
go version                   # must match the "go" line in go.mod exactly
CGO_ENABLED=0 GOTOOLCHAIN=local GOOS=darwin GOARCH=arm64 \
  go build -trimpath -buildvcs=true \
  -ldflags "-s -w -X github.com/amipatched/amipatched/internal/app.Version=1.2.3" \
  -o amipatched ./cmd/amipatched
shasum -a 256 amipatched
```

Compare the result with the binary inside the release archive (`tar -xzf amipatched_1.2.3_darwin_arm64.tar.gz amipatched && shasum -a 256 amipatched`). Note the version in `-ldflags` has no leading `v`. Build from a clean checkout: uncommitted changes alter the embedded VCS information and therefore the hash.

## Also

- `amipatched doctor` reports the Go toolchain your binary was built with and warns if it predates the eMudhra certificate fix.
- amipatched has **no self-update**. Updates come only through Homebrew, Scoop, `go install` or a release you download and verify.
- If a check fails, don't run the binary. Please tell us through [SECURITY.md](../SECURITY.md).

Sources (checked 2026-10-26): [GoReleaser cosign signing](https://goreleaser.com/customization/sign/sign/#signing-with-cosign), [cosign verify-blob](https://github.com/sigstore/cosign/blob/main/doc/cosign_verify-blob.md), [Fulcio OIDC identities](https://github.com/sigstore/fulcio/blob/main/docs/oidc.md), [gh attestation verify](https://cli.github.com/manual/gh_attestation_verify), [slsa-verifier](https://github.com/slsa-framework/slsa-verifier).
