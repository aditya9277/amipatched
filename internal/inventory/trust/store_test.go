package trust

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aditya9277/amipatched/internal/curated"
	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
)

// newCertPEM creates a self-signed CA certificate and returns its PEM
// encoding and colon-separated SHA-256 fingerprint.
func newCertPEM(t *testing.T, cn string) ([]byte, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Test CA"}},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	var parts []string
	for _, b := range sum {
		parts = append(parts, strings.ToLower(hex.EncodeToString([]byte{b})))
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), strings.Join(parts, ":")
}

func writeBundle(t *testing.T, root, path string, data []byte) string {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, 0o644); err != nil {
		t.Fatal(err)
	}
	mtime := time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)
	if err := os.Chtimes(full, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	return full
}

func fakeDistrusted(t *testing.T, list []curated.DistrustedCA, err error) {
	t.Helper()
	old := distrustedCAs
	distrustedCAs = func() ([]curated.DistrustedCA, error) { return list, err }
	t.Cleanup(func() { distrustedCAs = old })
}

func TestCheck(t *testing.T) {
	badPEM, badFP := newCertPEM(t, "Compromised Root CA")
	goodPEM, _ := newCertPEM(t, "Fine Root CA")
	garbageCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not DER")})
	privateKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("ignored")})
	distrusted := []curated.DistrustedCA{{
		SHA256: badFP, Subject: "CN=Compromised Root CA", Reason: "its intermediates' keys were compromised",
		Ref: "https://example.org/distrust",
	}}

	tests := []struct {
		name          string
		goos          string
		bundlePath    string // relative to root; "" means no bundle
		bundle        []byte
		distrustErr   error
		wantItem      bool
		wantCerts     string
		wantParseErr  string
		wantHits      int
		wantWarning   string
		wantEvidenceP string
	}{
		{
			name:       "linux bundle with distrusted CA",
			goos:       "linux",
			bundlePath: "/etc/ssl/certs/ca-certificates.crt",
			bundle:     append(append([]byte{}, goodPEM...), badPEM...),
			wantItem:   true, wantCerts: "2", wantHits: 1,
		},
		{
			name:       "rhel bundle without distrusted CA",
			goos:       "linux",
			bundlePath: "/etc/pki/tls/certs/ca-bundle.crt",
			bundle:     goodPEM,
			wantItem:   true, wantCerts: "1",
		},
		{
			name:       "macos cert.pem",
			goos:       "darwin",
			bundlePath: "/etc/ssl/cert.pem",
			bundle:     badPEM,
			wantItem:   true, wantCerts: "1", wantHits: 1,
		},
		{
			name:        "missing bundle",
			goos:        "linux",
			wantWarning: "no system CA bundle found",
		},
		{
			name:       "garbage and non-certificate blocks",
			goos:       "linux",
			bundlePath: "/etc/ssl/certs/ca-certificates.crt",
			bundle:     append(append([]byte("junk\n"), privateKey...), garbageCert...),
			wantItem:   true, wantCerts: "1", wantParseErr: "1",
		},
		{
			name:        "no PEM at all",
			goos:        "linux",
			bundlePath:  "/etc/ssl/certs/ca-certificates.crt",
			bundle:      []byte("this is not a certificate bundle"),
			wantItem:    true,
			wantCerts:   "0",
			wantWarning: "no certificates found",
		},
		{
			name:        "curated data unavailable",
			goos:        "linux",
			bundlePath:  "/etc/ssl/certs/ca-certificates.crt",
			bundle:      badPEM,
			distrustErr: errors.New("broken"),
			wantItem:    true, wantCerts: "1",
			wantWarning: "curated distrust list unavailable",
		},
		{
			name: "windows has no file store",
			goos: "windows",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fakeDistrusted(t, distrusted, tc.distrustErr)
			root := t.TempDir()
			var full string
			if tc.bundlePath != "" {
				full = writeBundle(t, root, tc.bundlePath, tc.bundle)
			}
			env := invenv.Env{Home: t.TempDir(), Root: root, GOOS: tc.goos}
			res := Check(context.Background(), env)

			if tc.wantWarning == "" && len(res.Warnings) > 0 {
				t.Fatalf("unexpected warnings: %v", res.Warnings)
			}
			if tc.wantWarning != "" && (len(res.Warnings) == 0 || !strings.Contains(strings.Join(res.Warnings, "\n"), tc.wantWarning)) {
				t.Fatalf("warnings = %v, want one containing %q", res.Warnings, tc.wantWarning)
			}
			if !tc.wantItem {
				if len(res.Items) != 0 {
					t.Fatalf("items = %+v, want none", res.Items)
				}
				return
			}
			if len(res.Items) != 1 {
				t.Fatalf("items = %+v, want 1", res.Items)
			}
			it := res.Items[0]
			if it.Kind != model.KindCABundle || it.Name != "system-trust-store" || it.Version != "2026-10-20" ||
				it.Location != full || it.Confidence != model.Confirmed || it.ID == "" {
				t.Errorf("item = %+v", it)
			}
			if it.Meta["certificates"] != tc.wantCerts || it.Meta["parse_errors"] != tc.wantParseErr {
				t.Errorf("meta = %v, want certificates %q parse_errors %q", it.Meta, tc.wantCerts, tc.wantParseErr)
			}
			if len(res.Observations) != tc.wantHits {
				t.Fatalf("observations = %+v, want %d", res.Observations, tc.wantHits)
			}
			for _, o := range res.Observations {
				if o.Kind != model.ObsTrust || o.Code != ObsDistrustedCA || o.Impact != model.ImpactHigh ||
					!strings.Contains(o.Subject, "Compromised Root CA") || len(o.Advice) == 0 ||
					len(o.Items) != 1 || o.Items[0] != it.ID || o.Evidence[0].Path != full ||
					len(o.Refs) != 1 || o.Refs[0].URL != "https://example.org/distrust" {
					t.Errorf("observation = %+v", o)
				}
				if !strings.Contains(o.Detail, "compromised.") {
					t.Errorf("detail should include the curated reason: %q", o.Detail)
				}
			}
		})
	}
}

func TestBundleOrder(t *testing.T) {
	// The Debian path wins over the Alpine one when both exist, as in Go's crypto/x509.
	fakeDistrusted(t, nil, nil)
	pemA, _ := newCertPEM(t, "A")
	root := t.TempDir()
	debian := writeBundle(t, root, "/etc/ssl/certs/ca-certificates.crt", pemA)
	writeBundle(t, root, "/etc/ssl/cert.pem", []byte("garbage"))
	res := Check(context.Background(), invenv.Env{Home: t.TempDir(), Root: root, GOOS: "linux"})
	if len(res.Items) != 1 || res.Items[0].Location != debian {
		t.Fatalf("items = %+v, want the Debian bundle", res.Items)
	}
}

func TestCuratedLoads(t *testing.T) {
	// The real embedded list (empty today) must load without error.
	if _, err := distrustedCAs(); err != nil {
		t.Fatal(err)
	}
}

func TestNormalizeFingerprint(t *testing.T) {
	if got := normalizeFingerprint(" ab:cd ef "); got != "ABCDEF" {
		t.Errorf("normalizeFingerprint = %q", got)
	}
}
