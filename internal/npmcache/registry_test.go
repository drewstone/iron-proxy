package npmcache

import (
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ironsh/iron-proxy/internal/dnsguard"
	"github.com/stretchr/testify/require"
)

// npmRead is a request as npm 10 and 11 send it for a public read.
func npmRead(t *testing.T, url string) *http.Request {
	t.Helper()
	r := get(t, url)
	for name, value := range map[string]string{
		"User-Agent":      "npm/10.9.4 node/v22.11.0 linux x64 workspaces/false",
		"Accept":          "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*",
		"Accept-Encoding": "gzip,deflate",
		"Connection":      "keep-alive",
		"Npm-Auth-Type":   "web",
		"Npm-Command":     "install",
		"Npm-Session":     "0123456789abcdef",
		"Pacote-Version":  "18.0.6",
		"Pacote-Req-Type": "packument",
		"Pacote-Pkg-Id":   "registry:@types/node",
	} {
		r.Header.Set(name, value)
	}
	return r
}

func TestRegistryAnonymousPublicReads(t *testing.T) {
	cases := []struct {
		name string
		url  string
		edit func(*http.Request)
		path string
	}{
		{"packument", registry + "/zod", nil, "/zod"},
		{"scoped packument as npm escapes it", registry + "/@types%2fnode", nil, "/@types%2fnode"},
		{"scoped packument with a plain slash", registry + "/@types/node", nil, "/@types/node"},
		{"archive", registry + archive, nil, archive},
		{"default port", registry + ":443/zod", nil, "/zod"},
		{"revalidation from npm's own cache", registry + "/zod", func(r *http.Request) { r.Header.Set("If-None-Match", `W/"abc"`) }, "/zod"},
		{"asking for fresh metadata", registry + "/zod", func(r *http.Request) { r.Header.Set("Cache-Control", "no-cache") }, "/zod"},
		{"asking for fresh metadata the HTTP/1.0 way", registry + "/zod", func(r *http.Request) { r.Header.Set("Pragma", "no-cache") }, "/zod"},
		// Each client's own header set, read from a registry stand-in in a sandbox (17 Dec 2026).
		{"pnpm", registry + "/zod", clientHeaders(map[string]string{
			"User-Agent": "pnpm/11.27.0 npm/? node/v22.24.0 linux x64", "Accept": "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*",
			"Accept-Language": "*", "Accept-Encoding": "gzip, deflate", "Connection": "keep-alive",
		}), "/zod"},
		{"pnpm archive", registry + archive, clientHeaders(map[string]string{
			"User-Agent": "pnpm/11.27.0 npm/? node/v22.24.0 linux x64", "Accept": "*/*",
			"Accept-Language": "*", "Accept-Encoding": "gzip, deflate", "Connection": "keep-alive",
		}), archive},
		{"Corepack, through Node's fetch", registry + "/pnpm", clientHeaders(map[string]string{
			"User-Agent": "node", "Accept": "*/*", "Accept-Language": "*", "Sec-Fetch-Mode": "cors",
			"Accept-Encoding": "gzip, deflate", "Connection": "keep-alive",
		}), "/pnpm"},
		{"Bun", registry + "/zod", clientHeaders(map[string]string{
			"User-Agent": "Bun/1.3.13", "Accept": "application/vnd.npm.install-v1+json", "Accept-Encoding": "gzip, deflate, br, zstd", "Connection": "keep-alive",
		}), "/zod"},
		{"token", registry + "/zod", func(r *http.Request) { r.Header.Set("Authorization", "Bearer npm_x") }, ""},
		{"basic auth", registry + "/zod", func(r *http.Request) { r.Header.Set("Authorization", "Basic eDp5") }, ""},
		{"one-time password", registry + "/zod", func(r *http.Request) { r.Header.Set("Npm-Otp", "123456") }, ""},
		{"cookie", registry + "/zod", func(r *http.Request) { r.Header.Set("Cookie", "a=b") }, ""},
		{"proxy credentials", registry + "/zod", func(r *http.Request) { r.Header.Set("Proxy-Authorization", "Basic eDp5") }, ""},
		{"unfamiliar header", registry + "/zod", func(r *http.Request) { r.Header.Set("X-Custom", "1") }, ""},
		{"range", registry + archive, func(r *http.Request) { r.Header.Set("Range", "bytes=0-1") }, ""},
		{"repeated header", registry + "/zod", func(r *http.Request) { r.Header.Add("Accept", "application/json") }, ""},
		{"write", registry + "/zod", func(r *http.Request) { r.Method = http.MethodPut }, ""},
		{"query", registry + "/zod?write=true", nil, ""},
		{"empty query", registry + "/zod?", nil, ""},
		{"user info", "https://u@registry.npmjs.org/zod", nil, ""},
		{"plain http", "http://registry.npmjs.org/zod", nil, ""},
		{"other registry", "https://npm.pkg.github.com/zod", nil, ""},
		{"other port", registry + ":8443/zod", nil, ""},
		{"registry API", registry + "/-/v1/search", nil, ""},
		{"dist-tags", registry + "/-/package/zod/dist-tags", nil, ""},
		{"parent segment", registry + "/../zod", nil, ""},
		{"escaped archive", registry + "/@types%2fnode/-/node-24.2.1.tgz", nil, ""},
		{"too long", registry + "/" + strings.Repeat("a", maxRegistryPath), nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := npmRead(t, tc.url)
			if tc.edit != nil {
				tc.edit(r)
			}
			require.Equal(t, tc.path, registryPath(r))
		})
	}
}

// clientHeaders replaces a read's headers with one client's own set.
func clientHeaders(headers map[string]string) func(*http.Request) {
	return func(r *http.Request) {
		r.Header = http.Header{}
		for name, value := range headers {
			r.Header.Set(name, value)
		}
	}
}

// cacheServer is a registry cache on a real Unix socket.
func cacheServer(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "npm-registry-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) }) // a leftover temp directory fails nothing
	socket := filepath.Join(dir, "registry.sock")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	server := &http.Server{Handler: handler}
	go func() { _ = server.Serve(listener) }() // Serve returns ErrServerClosed at cleanup
	t.Cleanup(func() { _ = server.Close() })   // closing a test server cannot fail usefully
	return socket
}

func newRegistry(t *testing.T, socket string) *Registry {
	t.Helper()
	guard, err := dnsguard.New(dnsguard.DefaultDenyCIDRs)
	require.NoError(t, err)
	client := NewRegistry(socket, guard)
	require.NotNil(t, client)
	return client
}

func TestRegistryNeedsAnAbsoluteSocketAndAStrictPolicy(t *testing.T) {
	guard, err := dnsguard.New(dnsguard.DefaultDenyCIDRs)
	require.NoError(t, err)
	require.NotNil(t, NewRegistry("/run/tangle-npm-registry/registry.sock", guard))
	require.Nil(t, NewRegistry("", guard))
	require.Nil(t, NewRegistry("registry.sock", guard))
	lax, err := dnsguard.New([]string{"8.8.8.8/32"})
	require.NoError(t, err)
	require.Nil(t, NewRegistry("/run/tangle-npm-registry/registry.sock", lax))
	var none *Registry
	require.Nil(t, none.Lookup(npmRead(t, registry+"/zod")))
}

func TestRegistryAnswersWithTheCachesBytesAndOnlyPublicHeaders(t *testing.T) {
	const doc = `{"name":"@types/node","dist-tags":{"latest":"24.2.1"}}`
	var mu sync.Mutex
	var seen []*http.Request
	socket := cacheServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Clone(r.Context()))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/vnd.npm.install-v1+json")
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Set-Cookie", "edge=1")
		w.Header().Set("X-Npm-Cache", "HIT")
		_, _ = io.WriteString(w, doc) // the client reads the body below
	})
	client := newRegistry(t, socket)

	req := npmRead(t, registry+"/@types%2fnode")
	resp := client.Lookup(req)
	require.NotNil(t, resp)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, doc, string(body))
	require.Same(t, req, resp.Request)
	require.Equal(t, `"v1"`, resp.Header.Get("ETag"))
	require.Equal(t, "application/vnd.npm.install-v1+json", resp.Header.Get("Content-Type"))
	require.Empty(t, resp.Header.Get("Set-Cookie"))
	require.Empty(t, resp.Header.Get("X-Npm-Cache"))

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, seen, 1)
	got := seen[0]
	require.Equal(t, "/@types%2fnode", got.RequestURI)
	require.Equal(t, req.Header.Get("Accept"), got.Header.Get("Accept"))
	require.Equal(t, "gzip,deflate", got.Header.Get("Accept-Encoding"))
	require.Equal(t, "iron-proxy", got.Header.Get("User-Agent"))
	for _, name := range []string{"Npm-Session", "Npm-Command", "Npm-Auth-Type", "Pacote-Pkg-Id"} {
		require.Empty(t, got.Header.Get(name), name)
	}
}

// A read that asks for fresh metadata reaches the cache with that ask, so the
// cache fetches npmjs's current document and stores it for every box.
func TestRegistryCarriesAFreshReadToTheCache(t *testing.T) {
	var mu sync.Mutex
	var seen []*http.Request
	socket := cacheServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Clone(r.Context()))
		mu.Unlock()
		_, _ = io.WriteString(w, `{"name":"zod"}`) // the client reads the body below
	})
	client := newRegistry(t, socket)

	req := npmRead(t, registry+"/zod")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	resp := client.Lookup(req)
	require.NotNil(t, resp)
	_, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, seen, 1)
	require.Equal(t, "no-cache", seen[0].Header.Get("Cache-Control"))
	require.Equal(t, "no-cache", seen[0].Header.Get("Pragma"))
}

func TestRegistryFallsBackToNpmjs(t *testing.T) {
	var mu sync.Mutex
	status, calls := http.StatusOK, 0
	socket := cacheServer(t, func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		calls++
		code := status
		mu.Unlock()
		w.WriteHeader(code)
	})
	client := newRegistry(t, socket)

	withToken := npmRead(t, registry+"/zod")
	withToken.Header.Set("Authorization", "Bearer npm_x")
	require.Nil(t, client.Lookup(withToken))
	mu.Lock()
	require.Zero(t, calls, "a request with credentials never reaches the cache")
	mu.Unlock()

	for _, code := range []int{http.StatusNotFound, http.StatusBadGateway, http.StatusNotModified} {
		mu.Lock()
		status = code
		mu.Unlock()
		require.Nil(t, client.Lookup(npmRead(t, registry+"/zod")), code)
	}
	conditional := npmRead(t, registry+"/zod")
	conditional.Header.Set("If-None-Match", `"v1"`)
	resp := client.Lookup(conditional)
	require.NotNil(t, resp)
	require.Equal(t, http.StatusNotModified, resp.StatusCode)
	require.NoError(t, resp.Body.Close())

	require.Nil(t, newRegistry(t, filepath.Join(t.TempDir(), "absent.sock")).Lookup(npmRead(t, registry+"/zod")))
}
