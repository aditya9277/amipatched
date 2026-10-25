package fetch

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAllowlistAndScheme(t *testing.T) {
	c := New()
	ctx := context.Background()
	if _, err := c.Get(ctx, "https://evil.example.com/x"); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("want ErrHostNotAllowed, got %v", err)
	}
	if _, err := c.Get(ctx, "http://api.osv.dev/v1"); err == nil || !strings.Contains(err.Error(), "non-https") {
		t.Fatalf("plain http must be refused: %v", err)
	}
	c.Offline = true
	if _, err := c.Get(ctx, "https://api.osv.dev/v1"); !errors.Is(err, ErrOffline) {
		t.Fatalf("want ErrOffline, got %v", err)
	}
}

func testClient(t *testing.T, h http.HandlerFunc) (*Client, string) {
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	c := New()
	c.AllowHTTP = true
	c.Extra = map[string]bool{u.Host: true}
	return c, srv.URL
}

func TestConditionalAndCaps(t *testing.T) {
	c, base := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != UserAgent {
			t.Errorf("UA = %q", r.Header.Get("User-Agent"))
		}
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.Write([]byte(strings.Repeat("x", 100)))
	})
	ctx := context.Background()
	r, err := c.Do(ctx, Request{URL: base + "/a"})
	if err != nil || r.ETag != `"v1"` || len(r.Body) != 100 {
		t.Fatalf("first fetch: %v %+v", err, r)
	}
	if _, err := c.Do(ctx, Request{URL: base + "/a", ETag: `"v1"`}); !errors.Is(err, ErrNotModified) {
		t.Fatalf("want ErrNotModified, got %v", err)
	}
	if _, err := c.Do(ctx, Request{URL: base + "/a", MaxBody: 10}); err == nil {
		t.Fatal("body cap not enforced")
	}
}

func TestRedirectToDisallowedHostIsRefused(t *testing.T) {
	c, base := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example.com/payload", http.StatusFound)
	})
	if _, err := c.Get(context.Background(), base+"/r"); err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("redirect to non-allowlisted host must fail: %v", err)
	}
}

func TestNotFound(t *testing.T) {
	c, base := testClient(t, func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	_, err := c.Get(context.Background(), base+"/missing")
	if !IsNotFound(err) {
		t.Fatalf("want 404, got %v", err)
	}
}

func TestDownloadStreams(t *testing.T) {
	c, base := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"z"`)
		w.Write([]byte(strings.Repeat("y", 1000)))
	})
	var buf strings.Builder
	r, n, err := c.Download(context.Background(), Request{URL: base + "/big"}, &buf)
	if err != nil || n != 1000 || r.ETag != `"z"` || buf.Len() != 1000 || r.Body != nil {
		t.Fatalf("download: %v n=%d", err, n)
	}
	if _, _, err := c.Download(context.Background(), Request{URL: base + "/big", MaxBody: 10}, &strings.Builder{}); err == nil {
		t.Fatal("cap not enforced")
	}
}
