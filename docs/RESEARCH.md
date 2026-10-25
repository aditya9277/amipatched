# Research Notes (verified 2026-10-26)

Primary sources were checked by fetching them on 2026-10-25/26. Facts drift: re-verify when implementing each adapter.

## 1. Example incidents (test fixtures)

| Incident | Verified facts | Corrections to v1 spec | Sources |
|---|---|---|---|
| PHP RCEs | CVE-2026-109618 (RCE via OOM corruption), CVE-2026-109619 (RCE via stale global state), CVSS 4.0 9.2. Fixed in 8.5.12 / 8.4.27 / 8.3.36 / 8.2.35 on 21 Oct. Pre-announced 20 Oct for 21 Oct 14:00 UTC. Source-only backports for 7.4/8.0/8.1. A follow-up CVE-2026-115560 is expected next release. 8.2 EOL 31 Dec 2026. | None; CVE ids are real (PHP is CNA) | php.net news 20/21/23 Oct; github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w, GHSA-6wmf-4rv5-p3rp |
| Node.js | 10 vulns (4 high / 3 medium / 3 low). v22.23.4 + v24.22.1 dated 20 Oct, v26.12.1 dated 21 Oct. Node 20 EOL 2026-04-30 (last release 20.20.2). The release also updated CA certs for eMudhra. | "Node 20 gets no fix" is implied (EOL lines are always affected), not stated | nodejs.org/en/blog/vulnerability/october-2026-security-releases; nodejs/Release schedule.json |
| Go | 1.27.3 / 1.26.10 released **19 Oct** (announced 20 Oct). CVE-2026-111943 = x509 denylist for the compromised eMudhra intermediates, GO-2026-6809. | Date is 19 Oct, not 21. It's the eMudhra incident, not a separate x509 bug. | go.dev/doc/devel/release; openwall oss-security 2026/10/20/29; pkg.go.dev/vuln/GO-2026-6809 |
| LiteLLM (Oct) | v1.107.0: 7 malicious wheels on PyPI (11:39–13:23 UTC 21 Oct) + Docker Hub/GHCR tags. Root cause: a master key leaked in May and never revoked, leading to stolen GitHub tokens and a release run from a lookalike fork. Payload: `cook.pth`, `cook.py`, `sitecustomize.py`, runs on every Python start including pip; steals credentials; daemon with `/tmp/remote_code_loader.lock`. Last safe: 1.106.2. | Correct as stated | docs.litellm.ai/blog/security-incident-oct-21-2026 (+ -attack-chain) |
| LiteLLM (Mar) | v1.82.7/1.82.8 on 24 Mar 2026 (TeamPCP, via Trivy in their CI). `litellm_init.pth`. Credential stealer to `models.litellm.cloud`. Clean: ≤1.82.6, 1.83.0. | Separate earlier incident | docs.litellm.ai/blog/security-update-march-2026 |
| eMudhra | 8 intermediates' keys compromised (6 TLS, 2 code-signing); reported 17 Oct; Chrome CRLSet and Firefox OneCRL blocks on 17 Oct; Mozilla removed one root in NSS 3.131.1 (20 Oct); Chrome plans to remove the upstream root in CRS v43. No full distrust of eMudhra. Downstream: Go 1.26.10/1.27.3, Node CA update, certifi 2026.10.19, uv 0.13.4, Debian/Ubuntu ca-certificates. | "Distrusted its root" applies to one root only. The "weak keys" cause is secondary-sourced. | blog.mozilla.org/security/2026/10/20/…; openwall 2026/10/20/1; dev-security-policy thread |
| Trivy | CVE-2026-33634 / GHSA-69fq-xp46-6x23. Leaked token (late Feb), non-atomic rotation. On 19 Mar a malicious v0.69.4 (binaries, deb/rpm, images, homebrew-trivy tap) was published; 76/77 trivy-action tags and all setup-trivy tags force-pushed. Docker Hub 0.69.5/0.69.6 on 22 Mar with separately stolen creds. Safe: v0.69.2/0.69.3, digest-pinned images, homebrew-core formula. Later: GHSA-mcj4-mphf-j9ff path traversal via crafted DB (15 Jun). | New, and a reason to drop Trivy | github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23 |
| axios | 1.14.1 / 0.30.4 malicious (31 Mar 2026, ~3h), via a `plain-crypto-js` postinstall RAT. Account takeover; attributed to UNC1069. Safe: 1.14.0 / 0.30.3. | Secondary sources only | tenable.com blog (no maintainer post-mortem found) |
| nx s1ngularity | 26 Aug 2025; nx 20.9.0–20.12.0, 21.5.0–21.8.0; malicious postinstall exfiltrated secrets. CVE-2025-10894. | | github.com/nrwl/nx/security/advisories/GHSA-cxm3-wv7p-598c |
| chalk/debug | 8 Sep 2025; phished maintainer; 18 packages; wallet hijacker | | github.com/debug-js/debug/issues/1005 |
| Shai-Hulud | npm worm, 14 Sep 2025 (500+ pkgs); 2.0 ~21–24 Nov 2025 (preinstall, wiper) | 2.0 secondary only | cisa.gov alert 2025/09/23 |

## 2. Prior art

- **OSV-SCALIBR** v0.5.3 (2026-09-22), Apache-2.0, Go library, pre-1.0, macOS/Windows "experimental". Extractors: OS (dpkg, rpm, apk, pacman, portage, nix, snap, flatpak, Homebrew, MacPorts, macOS apps, Chocolatey, Windows), Go/Rust/.NET binaries, Java archives, Electron ASAR, VS Code + browser extensions, containers, disk images, SBOMs, global pip/npm/gem/R/CPAN/Lua, secrets, WordPress, GitHub Actions. Runtimes: **only `runtime/asdf|mise|nvm` config files**, no installed binaries. No JetBrains. Enrichers: `vulnmatch/osvdev`, deps.dev, VEX, Go/Java/Rust reachability. Has `guidedremediation/`. Inventory docs: github.com/google/osv-scalibr/blob/main/docs/supported_inventory_types.md
- **OSV-Scanner** v2.7.0 (2026-10-12): the CLI over SCALIBR. `fix` is experimental, npm + Maven only, no reinstall, no rollback. Offline DB mode. SLSA L3 provenance, no cosign bundles. Go library at `pkg/osvscanner`.
- **Trivy** v0.76.1: Linux-distro oriented; no Homebrew/macOS targets. Cosign bundles since v0.68.1; immutable releases now.
- **govulncheck** v1.9.0: symbol reachability (source); binary mode without call stacks; JSON format internal/unstable. Wrapped by SCALIBR.
- **Syft** v1.55 / **Grype** v0.121: Syft's binary classifiers are the best reference for on-disk runtime detection (`syft/pkg/cataloger/binary/classifiers.go`). Grype binary matching uses CPEs (noisy).
- **Homebrew**: `brew vulns` (merged July 2026) checks formulae via OSV GIT + registries; `brew upgrade --vulnerable [--severity]` in 7.0.10 (2026-10-19), with confirmation. `Homebrew/advisory-database` (BREW-*) is an early demo, not in osv.dev.
- **devscan** (DevShedLabs, Go, MIT): runtimes + globals + brew, OSV; runtimes checked for "outdated" only; suggest-only fix.
- **Socket CLI**: `socket fix` across many ecosystems, needs a token.
- **dev-machine-guard** (StepSecurity), **ideviewer-oss**: IDE extensions (incl. JetBrains), AI agents, MCP servers.
- **CVE Lite CLI** (OWASP, v1.40.0): JS lockfiles only.
- **Supply Chain Scanner** (DevInder1): Python, project + system + IDE, KEV/EPSS, no apply. **VulScan MCP**, **Guardian Scan (DeepScan)**: small, project-only.
- **OWASP dep-scan** v6.3.0: CI-oriented, reachability, VEX.

## 3. Feed endpoints

| Source | Endpoint | Format / notes | Incremental | Stable |
|---|---|---|---|---|
| CISA KEV | cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | JSON; `cveID`, `dateAdded`, `knownRansomwareCampaignUse`, new `forensicTriage`; no version ranges | ETag/LM | Yes (drifts) |
| EPSS | epss.empiricalsecurity.com/epss_scores-current.csv.gz (~2.7 MB); api.first.org/data/v1/epss | daily; API beta, 1000 req/min | ETag/LM | Yes |
| OSV | osv-vulnerabilities.storage.googleapis.com/{ECO}/all.zip + modified_id.csv; api.osv.dev/v1/querybatch | OSV JSON; Homebrew **not** an ecosystem; Bitnami covers node/php/python/ruby/dotnet/golang/java (lags 1–3 weeks) | modified_id.csv | Yes |
| GHSA | api.github.com/advisories; github/advisory-database | 60/h anon, 5000/h token; already in OSV | ETag | Yes |
| Go | vuln.go.dev/index/modules.json, /ID/GO-….json | modules `stdlib`, `toolchain`; strip `go`; `-0` pre-releases | modules.json ETag | Yes |
| Node | nodejs.org/dist/index.json (`security` bool); raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json (`vulnerable`/`patched` semver); nodejs/Release schedule.json; /en/feed/vulnerability.xml (RSS titles) | custom formats | ETag | De facto / partial |
| PHP | php.net/releases/?json&version=8.3 (`tags:["security"]`); /releases/states.php; /releases/feed.php; php/php-src repo GHSAs | undocumented; no ETag; repo GHSAs **not** in OSV/global GHSA | No | Partial |
| Python | python.org/api/v2/downloads/release/; peps.python.org/api/release-cycle.json (moved from devguide); psf/advisory-database (OSV, GIT commit ranges) via OSV `GIT` + cpython tag query | | release-cycle ETag | Partial |
| .NET | builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json → {ver}/releases.json (`security`, `cve-list`) | signed, documented | ETag/LM | Yes |
| Java | api.adoptium.net/v3/… (releases); Oracle CPU RSS (titles only); OpenJDK advisories HTML only | no structured vuln ranges except Bitnami `java` | ETag | Releases yes, vulns no |
| Ruby | rubysec/ruby-advisory-db `rubies/ruby/*.yml`; ruby/www.ruby-lang.org `_data/branches.yml` | YAML in git | git | Partial |
| Rust | static.rust-lang.org/dist/channel-rust-stable.toml; rustsec `rust/` (sparse) | | ETag | Partial |
| Deno / Bun | OSV crates.io `deno`, npm `bun`; dl.deno.land/release-latest.txt | | | Partial |
| Homebrew | formulae.brew.sh/api/formula.json (32 MB) | versions only | ETag | Partial |
| endoflife.date | endoflife.date/api/v1/products/full (~3 MB) | MIT, OpenAPI; Go `eolFrom` null (derive from "two newest minors") | ETag | Yes |
| NVD | services.nvd.nist.gov/rest/json/cves/2.0 | 5 req/30s anon; since 2026-04-15 enriches only KEV/federal/critical; ~half of Sept 2026 CVEs "Deferred" | lastMod dates | API yes, data unreliable |
| CVE.org / Vulnrichment | cveawg.mitre.org/api/cve/{id}; CVEProject/cvelistV5; cisagov/vulnrichment (SSVC) | CNA ranges often semver | deltaLog | Yes |

## 4. Package-manager safety features (for `posture` and the executor)

| Feature | Detail |
|---|---|
| pnpm `minimumReleaseAge` | minutes; added 10.16.0; **default 1440 since v11** (2026-04-28); `trustPolicy: no-downgrade` (10.21); `allowBuilds` + `strictDepBuilds` default true |
| yarn `npmMinimalAgeGate` | added 4.10.0; **default "1d" since 4.15.0**; `enableScripts: false` default since 4.14.0 |
| bun `install.minimumReleaseAge` | **seconds**; Bun 1.3; default off; `ignoreScripts` default false |
| npm `min-release-age` | days, default null; 11.10.0; `--before` wins. **npm 12 (2026-07-08) blocks dependency install scripts by default** (`npm approve-scripts`) |
| uv `exclude-newer` | timestamp or relative ("7 days", `P7D`) since 0.9.17; `exclude-newer-package` |
| pip `--uploaded-prior-to` | 26.0; `P<n>D` since 26.1; needs index upload-time metadata |
| Dependabot `cooldown` | 3-day default since 2026-07-14; never applies to security updates |
| Renovate `minimumReleaseAge` | `config:best-practices` gives 3 days for npm/crates/PyPI |
| npm publishing | trusted publishing GA 2025-07-31; classic tokens revoked 2025-12-09; staged publishing GA 2026-05-22; GitHub package firewall preview 2026-10-20 |

## 5. Distro backports

Ubuntu 22.04 fixed CVE-2024-11233 in `php8.1 8.1.2-1ubuntu2.20` while upstream says "before 8.1.31". Naive comparison flags every patched system. Match source packages against distro ecosystems with distro version ordering (Debian security FAQ).
