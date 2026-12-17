package npmcache

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"time"

	"github.com/ironsh/iron-proxy/internal/dnsguard"
)

// Registry hands anonymous public npm reads to an operator's registry cache
// on a local socket: packuments and release archives from registry.npmjs.org.
// The cache answers with npmjs's own bytes, so npm's integrity check still
// guards every archive. A request that carries credentials, or any header
// npm, pnpm, Yarn, Bun or Corepack do not send for a public read, goes to
// npmjs directly, and
// so does a request the cache does not answer with 200 (or 304 to a
// conditional request) before the header timeout.
type Registry struct{ transport *http.Transport }

const (
	npmName = `[A-Za-z0-9_~][A-Za-z0-9._~-]*`
	// A packument path names a package; npm escapes a scope's slash.
	maxRegistryPath = 512
)

var (
	packumentPath = regexp.MustCompile(`^/(?:@` + npmName + `(?:%2[fF]|/))?` + npmName + `$`)
	// Only these reach the cache: they choose the document and its encoding,
	// and whether the cache may answer from its stored copy. A read asking
	// for fresh metadata (Cache-Control no-cache or max-age=0, Pragma
	// no-cache) makes the cache fetch npmjs's current document and store it,
	// so a version published a moment ago reaches every box on the host.
	registryForwarded = []string{"Accept", "Accept-Encoding", "If-None-Match", "If-Modified-Since", "Cache-Control", "Pragma"}
	// Sent by package managers on public reads; those not forwarded are
	// dropped before the cache. Authorization, Cookie and Npm-Otp are absent
	// on purpose. pnpm sends Accept-Language on every read, and Node's fetch
	// (Corepack fetching a package manager) adds Sec-Fetch-Mode; npmjs's
	// answer depends on neither.
	registryTolerated = map[string]bool{
		"Accept": true, "Accept-Encoding": true, "If-None-Match": true, "If-Modified-Since": true,
		"Cache-Control": true, "Pragma": true,
		"User-Agent": true, "Connection": true, "Npm-Auth-Type": true, "Npm-Command": true,
		"Npm-Session": true, "Npm-Scope": true, "Npm-In-Ci": true, "Pacote-Version": true,
		"Pacote-Req-Type": true, "Pacote-Pkg-Id": true, "Pacote-Integrity": true,
		"Accept-Language": true, "Sec-Fetch-Mode": true,
	}
	// The cache's answer reaches the client with these headers only.
	registryReturned = []string{"Cache-Control", "Content-Encoding", "Content-Length", "Content-Type", "Date", "Age", "ETag", "Last-Modified", "Vary"}
)

// registryPath is the escaped path the cache is asked for, or "" when the
// request is not an anonymous public read.
func registryPath(r *http.Request) string {
	u := r.URL
	if r.Method != http.MethodGet || u.Scheme != "https" || (u.Host != origin && u.Host != origin+":443") || (r.Host != "" && r.Host != u.Host) ||
		u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 {
		return ""
	}
	path := u.EscapedPath()
	if len(path) > maxRegistryPath || !(packumentPath.MatchString(path) || (u.RawPath == "" && validPath(u.Path))) {
		return ""
	}
	for name, values := range r.Header {
		if !registryTolerated[name] || len(values) != 1 || len(values[0]) > 1024 {
			return ""
		}
	}
	return path
}

// NewRegistry returns nil unless path is absolute and the cache refuses every
// address the proxy refuses (cacheKeepsPolicy), as for the archive client.
func NewRegistry(path string, guard *dnsguard.Guard) *Registry {
	if !filepath.IsAbs(path) || !cacheKeepsPolicy(guard, hostAddresses()) {
		return nil
	}
	dialer := net.Dialer{Timeout: 50 * time.Millisecond}
	return &Registry{transport: &http.Transport{
		DialContext:         func(ctx context.Context, _, _ string) (net.Conn, error) { return dialer.DialContext(ctx, "unix", path) },
		DisableCompression:  true,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     30 * time.Second,
		// A revalidation with npmjs takes tens of milliseconds; a cache that
		// has not answered by now is not going to beat npmjs.
		ResponseHeaderTimeout: 10 * time.Second,
	}}
}

// Lookup returns nil, without touching the original request, when npmjs
// must be asked directly. A returned response stays on the audit path.
func (c *Registry) Lookup(r *http.Request) *http.Response {
	if c == nil {
		return nil
	}
	path := registryPath(r)
	if path == "" {
		return nil
	}
	q, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://cache"+path, nil)
	if err != nil {
		return nil
	}
	q.Header.Set("User-Agent", "iron-proxy")
	conditional := false
	for _, name := range registryForwarded {
		if value := r.Header.Get(name); value != "" {
			q.Header.Set(name, value)
			conditional = conditional || name == "If-None-Match" || name == "If-Modified-Since"
		}
	}
	resp, err := c.transport.RoundTrip(q)
	if err != nil {
		return nil
	}
	if resp.StatusCode != http.StatusOK && (resp.StatusCode != http.StatusNotModified || !conditional) {
		resp.Body.Close()
		return nil
	}
	headers := http.Header{}
	for _, name := range registryReturned {
		if value := resp.Header.Get(name); value != "" {
			headers.Set(name, value)
		}
	}
	resp.Header = headers
	resp.Trailer = nil
	resp.Request = r
	return resp
}
