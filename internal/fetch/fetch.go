// Package fetch is the only way amipatched talks to the network.
//
// Rules: HTTPS only, system trust roots, hosts on an allowlist compiled into the
// binary, response size caps, conditional requests (ETag / If-Modified-Since),
// and a generic User-Agent with no machine identifiers (guarantee G5).
package fetch

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// AllowedHosts are the only hosts amipatched contacts. Adding a host is a
// security-relevant change and needs two-maintainer review (CODEOWNERS).
var AllowedHosts = map[string]bool{
	"osv-vulnerabilities.storage.googleapis.com": true,
	"api.osv.dev":                          true, // public ID/package lookups; inventory data is sent only in online mode
	"vuln.go.dev":                          true,
	"go.dev":                               true,
	"raw.githubusercontent.com":            true,
	"api.github.com":                       true,
	"nodejs.org":                           true,
	"www.php.net":                          true,
	"www.python.org":                       true,
	"peps.python.org":                      true,
	"builds.dotnet.microsoft.com":          true,
	"api.adoptium.net":                     true,
	"static.rust-lang.org":                 true,
	"www.ruby-lang.org":                    true,
	"endoflife.date":                       true,
	"www.cisa.gov":                         true,
	"epss.empiricalsecurity.com":           true,
	"api.first.org":                        true,
	"cveawg.mitre.org":                     true,
	"registry.npmjs.org":                   true,
	"pypi.org":                             true,
	"repo.packagist.org":                   true,
	"crates.io":                            true,
	"index.crates.io":                      true,
	"rubygems.org":                         true,
	"proxy.golang.org":                     true,
	"api.nuget.org":                        true,
	"formulae.brew.sh":                     true,
	"dl.deno.land":                         true,
	"github.com":                           true, // GitHub release redirects only
	"objects.githubusercontent.com":        true,
	"release-assets.githubusercontent.com": true,
}

// UserAgent is deliberately generic.
const UserAgent = "amipatched (+https://github.com/amipatched/amipatched)"

// ErrNotModified is returned when the server answers 304.
var ErrNotModified = errors.New("not modified")

// ErrHostNotAllowed is returned for hosts outside the allowlist.
var ErrHostNotAllowed = errors.New("host not on the amipatched allowlist")

// Client is a hardened HTTP client.
type Client struct {
	HTTP    *http.Client
	MaxBody int64 // default response cap
	// Offline disables all network access (returns ErrOffline).
	Offline bool
	// Extra lets tests allow additional hosts (e.g. httptest servers). Never set in production.
	Extra map[string]bool
	// AllowHTTP permits plain http for test servers only.
	AllowHTTP bool
}

// ErrOffline is returned when the client is in offline mode.
var ErrOffline = errors.New("offline mode: network disabled")

// New returns a client with sane timeouts.
func New() *Client {
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 15 * time.Second,
		IdleConnTimeout:     60 * time.Second,
		MaxIdleConnsPerHost: 4,
		ForceAttemptHTTP2:   true,
	}
	c := &Client{MaxBody: 64 << 20}
	c.HTTP = &http.Client{
		Transport: tr,
		Timeout:   10 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return c.checkURL(req.URL)
		},
	}
	return c
}

// errPolicy marks refusals by our own rules (scheme, allowlist). They are never retried.
var errPolicy = errors.New("policy")

func (c *Client) checkURL(u *url.URL) error {
	if u.Scheme != "https" && !(c.AllowHTTP && u.Scheme == "http") {
		return fmt.Errorf("%w: refusing non-https URL %s", errPolicy, u.Redacted())
	}
	host := strings.ToLower(u.Hostname())
	if !AllowedHosts[host] && !c.Extra[u.Host] && !c.Extra[host] {
		return fmt.Errorf("%w: %w: %s", errPolicy, ErrHostNotAllowed, host)
	}
	return nil
}

// Request describes a fetch.
type Request struct {
	URL          string
	Method       string // GET (default) or POST
	Body         []byte
	ContentType  string
	ETag         string // send If-None-Match
	LastModified string // send If-Modified-Since
	MaxBody      int64  // overrides client default
	Accept       string
	Headers      map[string]string // extra headers (e.g. GitHub API version); never credentials unless the caller owns them
}

// Response is a fetched body with cache validators.
type Response struct {
	Body         []byte
	ETag         string
	LastModified string
	Status       int
	FinalURL     string
}

// Get fetches a URL.
func (c *Client) Get(ctx context.Context, url string) (*Response, error) {
	return c.Do(ctx, Request{URL: url})
}

// Do performs a request and returns the body in memory. A 304 returns
// ErrNotModified. Use Download for large files.
func (c *Client) Do(ctx context.Context, r Request) (*Response, error) {
	resp, u, err := c.open(ctx, r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	max := c.limit(r)
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("response from %s exceeds %d bytes", u.Host, max)
	}
	return responseFrom(resp, b), nil
}

// Download streams the body to w (e.g. a temp file) instead of memory, with
// the same allowlist, caps and conditional-request handling as Do. The
// returned Response has a nil Body.
func (c *Client) Download(ctx context.Context, r Request, w io.Writer) (*Response, int64, error) {
	resp, u, err := c.open(ctx, r)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	max := c.limit(r)
	n, err := io.Copy(w, io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, n, err
	}
	if n > max {
		return nil, n, fmt.Errorf("response from %s exceeds %d bytes", u.Host, max)
	}
	return responseFrom(resp, nil), n, nil
}

func (c *Client) limit(r Request) int64 {
	if r.MaxBody > 0 {
		return r.MaxBody
	}
	return c.MaxBody
}

func responseFrom(resp *http.Response, body []byte) *Response {
	return &Response{Body: body, ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified"), Status: resp.StatusCode, FinalURL: resp.Request.URL.String()}
}

// open sends the request (with retries for 429/5xx and network errors) and
// returns a 2xx response whose body the caller must close.
func (c *Client) open(ctx context.Context, r Request) (*http.Response, *url.URL, error) {
	if c.Offline {
		return nil, nil, ErrOffline
	}
	u, err := url.Parse(r.URL)
	if err != nil {
		return nil, nil, err
	}
	if err := c.checkURL(u); err != nil {
		return nil, nil, err
	}
	method := r.Method
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	if r.Body != nil {
		body = bytes.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	if r.Accept != "" {
		req.Header.Set("Accept", r.Accept)
	}
	if r.ContentType != "" {
		req.Header.Set("Content-Type", r.ContentType)
	}
	if r.ETag != "" {
		req.Header.Set("If-None-Match", r.ETag)
	}
	if r.LastModified != "" {
		req.Header.Set("If-Modified-Since", r.LastModified)
	}
	for k, v := range r.Headers {
		req.Header.Set(k, v)
	}
	var resp *http.Response
	for attempt := 0; ; attempt++ {
		resp, err = c.HTTP.Do(req)
		if err == nil && resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
			break
		}
		if err != nil && (errors.Is(err, errPolicy) || ctx.Err() != nil) {
			return nil, nil, err
		}
		if attempt >= 2 {
			if err != nil {
				return nil, nil, err
			}
			break
		}
		if resp != nil {
			resp.Body.Close()
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(time.Duration(1<<attempt) * 2 * time.Second):
		}
		if r.Body != nil {
			req.Body = io.NopCloser(bytes.NewReader(r.Body))
		}
	}
	if resp.StatusCode == http.StatusNotModified {
		resp.Body.Close()
		return nil, nil, ErrNotModified
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		resp.Body.Close()
		return nil, nil, &StatusError{Code: resp.StatusCode, URL: u.Redacted()}
	}
	return resp, u, nil
}

// StatusError is a non-2xx response.
type StatusError struct {
	Code int
	URL  string
}

func (e *StatusError) Error() string { return fmt.Sprintf("GET %s: HTTP %d", e.URL, e.Code) }

// IsNotFound reports a 404.
func IsNotFound(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Code == http.StatusNotFound
}
