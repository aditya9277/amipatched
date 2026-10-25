package trust

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/amipatched/amipatched/internal/curated"
	"github.com/amipatched/amipatched/internal/fsafe"
	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/textsafe"
)

// ObsDistrustedCA is the observation code for a distrusted CA found in the
// system trust store.
const ObsDistrustedCA = "trust-store-distrusted-ca"

// maxBundle caps the trust bundle read. Real bundles are around 200 KB.
const maxBundle = 16 << 20

// linuxBundles are the PEM bundle locations Go's crypto/x509 checks on Linux,
// in the same order:
// https://github.com/golang/go/blob/master/src/crypto/x509/root_linux.go
var linuxBundles = []string{
	"/etc/ssl/certs/ca-certificates.crt",                // Debian, Ubuntu, Gentoo, Arch
	"/etc/pki/tls/certs/ca-bundle.crt",                  // Fedora, RHEL 6
	"/etc/ssl/ca-bundle.pem",                            // openSUSE
	"/etc/pki/tls/cacert.pem",                           // OpenELEC
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // CentOS, RHEL 7+
	"/etc/ssl/cert.pem",                                 // Alpine
}

// macBundles: /etc/ssl/cert.pem is the bundle used by the system's OpenSSL/
// LibreSSL tools (curl, git, Python builds that link them). The roots that
// Safari and most Mac apps use live in the Keychain, which is not a readable
// file; we don't check it.
var macBundles = []string{"/etc/ssl/cert.pem"}

// distrustedCAs returns the curated list of distrusted CA certificates. It is
// a variable so tests can supply a fake entry.
var distrustedCAs = func() ([]curated.DistrustedCA, error) {
	d, err := curated.Load()
	if err != nil {
		return nil, err
	}
	return d.Trust.Distrusted, nil
}

func check(ctx context.Context, env invenv.Env) invenv.Result {
	var res invenv.Result
	candidates := bundleCandidates(env)
	if len(candidates) == 0 {
		// Windows keeps roots in the registry-backed certificate store, which
		// we can't read without extra dependencies.
		return res
	}
	path, pemData, err := readFirstBundle(env, candidates)
	if err != nil {
		res.Warnf("trust store: %v", err)
		return res
	}
	certs, parseErrors := parseBundle(pemData)
	item := bundleItem(path, len(certs), parseErrors)
	res.Items = append(res.Items, item)
	if len(certs) == 0 {
		res.Warnf("trust store: no certificates found in %s", path)
	}
	distrusted, err := distrustedCAs()
	if err != nil {
		res.Warnf("trust store: curated distrust list unavailable: %v", err)
		return res
	}
	for _, hit := range findDistrusted(certs, distrusted) {
		res.Observations = append(res.Observations, distrustObservation(env, path, item.ID, hit))
	}
	return res
}

func goos(env invenv.Env) string {
	if env.GOOS != "" {
		return env.GOOS
	}
	return runtime.GOOS
}

// bundleCandidates lists the system bundle paths to try, mapped under env.Root.
func bundleCandidates(env invenv.Env) []string {
	var paths []string
	switch goos(env) {
	case "linux":
		paths = linuxBundles
	case "darwin":
		paths = macBundles
	}
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, env.Sys(p))
	}
	return out
}

// readFirstBundle reads the first candidate that exists. Some distros make
// the bundle a symlink to another file (Alpine's cert.pem), so a link is
// resolved and its target read when the direct read fails.
func readFirstBundle(env invenv.Env, candidates []string) (string, []byte, error) {
	for _, p := range candidates {
		if !fsafe.Exists(p) {
			continue
		}
		b, err := fsafe.ReadFile(env.Home, p, maxBundle)
		if err == nil {
			return p, b, nil
		}
		if target, lerr := fsafe.ResolveLink(p, 8); lerr == nil && target != p {
			if b, err := fsafe.ReadFile(env.Home, target, maxBundle); err == nil {
				return p, b, nil
			}
		}
		return "", nil, fmt.Errorf("could not read %s: %w", p, err)
	}
	return "", nil, fmt.Errorf("no system CA bundle found (looked in %s)", strings.Join(candidates, ", "))
}

// bundleCert is one certificate from the bundle.
type bundleCert struct {
	sha256  string // uppercase hex of the DER encoding
	subject string // empty when the certificate didn't parse
}

// parseBundle returns every CERTIFICATE block's fingerprint and subject. A
// block that x509 can't parse is still fingerprinted (the fingerprint covers
// the DER bytes, not the parsed form) and counted as a parse error.
func parseBundle(data []byte) ([]bundleCert, int) {
	var certs []bundleCert
	parseErrors := 0
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		sum := sha256.Sum256(block.Bytes)
		c := bundleCert{sha256: strings.ToUpper(hex.EncodeToString(sum[:]))}
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			c.subject = cert.Subject.String()
		} else {
			parseErrors++
		}
		certs = append(certs, c)
	}
	return certs, parseErrors
}

// bundleItem describes the trust store itself. Its version is the file's
// modification date: a bundle last changed before an incident can't contain
// that incident's fix.
func bundleItem(path string, count, parseErrors int) model.Item {
	version := "unknown"
	if st, err := os.Stat(path); err == nil {
		version = st.ModTime().UTC().Format("2006-01-02")
	}
	item := model.Item{
		Kind:       model.KindCABundle,
		Name:       "system-trust-store",
		Version:    version,
		Location:   path,
		Manager:    "system",
		Evidence:   []model.Evidence{{Path: path, Note: "system CA bundle; version is the file's last-modified date"}},
		Confidence: model.Confirmed,
		Meta:       map[string]string{"certificates": strconv.Itoa(count)},
	}
	if parseErrors > 0 {
		item.Meta["parse_errors"] = strconv.Itoa(parseErrors)
	}
	item.ID = model.NewItemID(item.Kind, "", item.Name, item.Version, path)
	return item
}

// distrustHit pairs a bundle certificate with the curated entry it matched.
type distrustHit struct {
	cert  bundleCert
	entry curated.DistrustedCA
}

// findDistrusted returns bundle certificates whose fingerprint is on the
// curated list. Curated fingerprints may be written with colons or spaces.
func findDistrusted(certs []bundleCert, distrusted []curated.DistrustedCA) []distrustHit {
	byFingerprint := map[string]curated.DistrustedCA{}
	for _, d := range distrusted {
		byFingerprint[normalizeFingerprint(d.SHA256)] = d
	}
	var hits []distrustHit
	for _, c := range certs {
		if d, ok := byFingerprint[c.sha256]; ok {
			hits = append(hits, distrustHit{cert: c, entry: d})
		}
	}
	return hits
}

func normalizeFingerprint(s string) string {
	s = strings.NewReplacer(":", "", " ", "").Replace(s)
	return strings.ToUpper(strings.TrimSpace(s))
}

// distrustObservation explains a distrusted CA in plain language.
func distrustObservation(env invenv.Env, path, itemID string, hit distrustHit) model.Observation {
	subject := hit.cert.subject
	if subject == "" {
		subject = hit.entry.Subject
	}
	subject = textsafe.Clean(subject, 200)
	obs := model.Observation{
		Kind:    model.ObsTrust,
		Code:    ObsDistrustedCA,
		Subject: subject,
		Title:   "Your computer still trusts a certificate authority that has been distrusted",
		Detail: fmt.Sprintf("The system's list of trusted certificate authorities includes %q. "+
			"Browsers and root programs stopped trusting it: %s "+
			"Tools that use this list (curl, git, Python, many command-line apps) would still accept "+
			"certificates it issued, so whoever holds its keys could impersonate websites to them.",
			subject, sentence(textsafe.Clean(hit.entry.Reason, 400))),
		Advice:   distrustAdvice(goos(env)),
		Impact:   model.ImpactHigh,
		Evidence: []model.Evidence{{Path: path, Note: "SHA-256 " + hit.cert.sha256}},
		Items:    []string{itemID},
		Meta:     map[string]string{"sha256": hit.cert.sha256},
	}
	if hit.entry.Ref != "" {
		obs.Refs = []model.Reference{{Type: "ADVISORY", URL: hit.entry.Ref}}
	}
	return obs
}

// sentence makes sure curated text ends with a full stop before more text follows.
func sentence(s string) string {
	if s == "" || strings.HasSuffix(s, ".") {
		return s
	}
	return s + "."
}

func distrustAdvice(osName string) []string {
	if osName == "darwin" {
		return []string{
			"Install the latest macOS update (System Settings > General > Software Update); it refreshes /etc/ssl/cert.pem.",
			"If you installed curl or OpenSSL with Homebrew, run `brew upgrade ca-certificates` too.",
		}
	}
	return []string{
		"Update your CA certificates package: on Debian/Ubuntu `sudo apt update && sudo apt install --only-upgrade ca-certificates`, on Fedora/RHEL `sudo dnf upgrade ca-certificates`.",
		"Then rerun amipatched to confirm the certificate is gone.",
	}
}
