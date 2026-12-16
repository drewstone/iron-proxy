package npmcache

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ironsh/iron-proxy/internal/dnsguard"
	"github.com/stretchr/testify/require"
)

const archive = "/@types/node/-/node-24.2.1.tgz"

func TestHostClientsRequireDedicatedMount(t *testing.T) {
	parent := t.TempDir()
	path := filepath.Join(parent, "cache.sock")
	mode, err := socketMode(path, false)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), mode)
	for _, perm := range []os.FileMode{0700, 0710, 0770, 0777} {
		require.NoError(t, os.Chmod(parent, perm))
		_, err := socketMode(path, true)
		require.Error(t, err)
	}
}

const registry = "https://registry.npmjs.org"

func get(t *testing.T, url string) *http.Request {
	t.Helper()
	r, err := http.NewRequest("GET", url, nil)
	require.NoError(t, err)
	return r
}

func TestOnlyAnonymousDownloads(t *testing.T) {
	for _, path := range []string{archive, "/is-number/-/is-number-7.0.0.tgz"} {
		r := get(t, registry+path)
		r.Header.Set("Accept-Encoding", "gzip, deflate, br")
		require.True(t, eligible(r))
	}
	for _, url := range []string{"http://registry.npmjs.org" + archive, "https://other.invalid" + archive, registry + ":8443" + archive, registry + "/foo", registry + archive + "?token=no", registry + archive + "?", registry + "/@types%2fnode/-/node-24.2.1.tgz", registry + "/../-/a.tgz", "https://u@registry.npmjs.org" + archive} {
		require.False(t, eligible(get(t, url)), url)
	}
	for _, name := range []string{"Authorization", "Cookie", "Range", "X-Custom", "Cache-Control", "If-None-Match", "Proxy-Authorization", "Forwarded", "Npm-Session"} {
		r := get(t, registry+archive)
		r.Header.Set(name, "present")
		require.False(t, eligible(r), name)
	}
	r := get(t, registry+archive)
	r.Header.Set("Accept-Encoding", "identity;q=0")
	require.False(t, eligible(r))
	r = get(t, registry+archive)
	r.Method = "POST"
	require.False(t, eligible(r))
}

func reply(content string) *http.Response {
	return &http.Response{
		StatusCode: 200, ContentLength: int64(len(content)),
		Header: http.Header{"Cache-Control": {"public, immutable, max-age=31557600"}, "Content-Type": {"application/octet-stream"}, "Date": {time.Now().UTC().Format(http.TimeFormat)}},
		TLS:    &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}}}},
		Body:   io.NopCloser(strings.NewReader(content)),
	}
}
func TestOriginRequirements(t *testing.T) {
	now := time.Now()
	r := reply("abc")
	r.Header.Set("Set-Cookie", "__cf_bm=sample; HttpOnly; Secure")
	require.True(t, cacheable(r, now))
	r.Header.Set("Cache-Control", "public, must-revalidate, max-age=31557600")
	require.True(t, cacheable(r, now))
	for _, tc := range []struct {
		name   string
		change func(*http.Response)
	}{
		{"unverified TLS", func(r *http.Response) { r.TLS = nil }},
		{"no size", func(r *http.Response) { r.ContentLength = -1 }},
		{"too big", func(r *http.Response) { r.ContentLength = maxBody + 1 }},
		{"non-200", func(r *http.Response) { r.StatusCode = 206 }},
		{"encoding", func(r *http.Response) { r.Header.Set("Content-Encoding", "gzip") }},
		{"vary", func(r *http.Response) { r.Header.Set("Vary", "Cookie") }},
		{"age", func(r *http.Response) { r.Header.Set("Age", "31557599") }},
		{"private", func(r *http.Response) { r.Header.Set("Cache-Control", "private, max-age=31557600") }},
		{"mixed", func(r *http.Response) { r.Header.Add("Cache-Control", "no-store") }},
		{"cookie", func(r *http.Response) { r.Header.Add("Set-Cookie", "session=a") }},
	} {
		t.Run(tc.name, func(t *testing.T) { r := reply("abc"); tc.change(r); require.False(t, cacheable(r, now)) })
	}
}

type originFunc func(*http.Request) (*http.Response, error)

func (f originFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSocketEndToEnd(t *testing.T) {
	dir := t.TempDir()
	var calls atomic.Int64
	const payload = "original bytes"
	var leaked atomic.Bool
	rt := originFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		if r.URL.String() != registry+archive || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("User-Agent") == "customer" {
			leaked.Store(true)
		}
		resp := reply(payload)
		resp.Header.Set("Set-Cookie", "__cf_bm=abc; Secure")
		return resp, nil
	})
	h, err := openStore(dir, rt)
	require.NoError(t, err)
	defer h.close()
	_, err = openStore(dir, rt)
	require.Error(t, err, "one cache writer per directory")
	temp, err := os.MkdirTemp("", "npm-socket-")
	require.NoError(t, err)
	defer os.RemoveAll(temp)
	socket := filepath.Join(temp, "p.sock")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	server := &http.Server{Handler: h}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	guard, err := dnsguard.New(dnsguard.DefaultDenyCIDRs)
	require.NoError(t, err)
	client := NewClient(socket, guard)
	require.NotNil(t, client)
	// The production client gives up on a 50 ms dial or a 1.5 s first byte and
	// goes direct to the origin: right for an install, wrong for a test that
	// counts what the cache served on a builder running other jobs.
	client.transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "unix", socket)
	}
	client.transport.ResponseHeaderTimeout = 10 * time.Second
	strict, err := dnsguard.New([]string{"8.8.8.8/32"})
	require.NoError(t, err)
	require.Nil(t, NewClient(socket, strict))
	require.Nil(t, NewClient("", guard))
	req := get(t, registry+archive)
	req.Header.Set("User-Agent", "customer")
	download := func() string {
		r := client.Lookup(req)
		if r == nil {
			return "missing"
		}
		defer r.Body.Close()
		b, err := io.ReadAll(r.Body)
		if err != nil || r.Request != req || r.Header.Get("Set-Cookie") != "" || r.ContentLength != int64(len(b)) {
			return "invalid"
		}
		return string(b)
	}
	require.Equal(t, payload, download())
	// A disconnected client must release its request slot even if every
	// file operation is blocked. Exercise the real Unix socket timeout.
	for range cap(h.disk) {
		h.disk <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	require.Nil(t, client.Lookup(req.Clone(ctx)))
	require.ErrorIs(t, ctx.Err(), context.DeadlineExceeded)
	require.Eventually(t, func() bool { return len(h.active) == 0 }, time.Second, time.Millisecond)
	for range cap(h.disk) {
		<-h.disk
	}
	// Name every outcome: a bare boolean hid whether a reader was refused,
	// fell back to the origin or read a bad record.
	var wg sync.WaitGroup
	var mu sync.Mutex
	outcomes := map[string]int{}
	for range 32 {
		wg.Go(func() {
			got := download()
			mu.Lock()
			outcomes[got]++
			mu.Unlock()
		})
	}
	wg.Wait()
	require.Equal(t, map[string]int{payload: 32}, outcomes)
	require.False(t, leaked.Load(), "the origin saw a customer header or another URL")
	require.Equal(t, int64(1), calls.Load())
	credentialed := req.Clone(context.Background())
	credentialed.Header.Set("Authorization", "Bearer do-not-share")
	require.Nil(t, client.Lookup(credentialed))
	require.Equal(t, int64(1), calls.Load())
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, files, 1)
	filename := filepath.Join(dir, files[0].Name())
	require.NoError(t, os.WriteFile(filename, []byte("torn record"), 0600))
	require.Equal(t, payload, download())
	require.Equal(t, int64(2), calls.Load())
	full, err := os.ReadFile(filename)
	require.NoError(t, err)
	full[len(full)-1] ^= 1
	require.NoError(t, os.WriteFile(filename, full, 0600))
	require.Equal(t, payload, download())
	require.Equal(t, int64(3), calls.Load())
	// Only the 32 warm transfers came from complete, verified records.
	// The interrupted read, two repairs and credentialed path are not hits.
	status, err := client.transport.RoundTrip(get(t, "http://cache/healthz"))
	require.NoError(t, err)
	require.NoError(t, status.Body.Close())
	require.Equal(t, http.StatusNoContent, status.StatusCode)
	require.Equal(t, "32", status.Header.Get("X-Npm-Cache-Hits"))
	require.Equal(t, strconv.Itoa(32*len(payload)), status.Header.Get("X-Npm-Cache-Hit-Bytes"))
	require.NoError(t, server.Close())
	require.Nil(t, client.Lookup(req))
}

func TestInterruptedFillIsNotServed(t *testing.T) {
	var calls int
	store, err := openStore(t.TempDir(), originFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		resp := reply("payload")
		if calls == 1 {
			resp.ContentLength++
		}
		return resp, nil
	}))
	require.NoError(t, err)
	defer store.close()
	for range 3 {
		w := httptest.NewRecorder()
		store.ServeHTTP(w, httptest.NewRequest("GET", archive, nil))
		require.Equal(t, "payload", w.Body.String())
	}
	require.Equal(t, 2, calls)
	for _, path := range []string{"/bad", "/?any", "https://other.invalid" + archive} {
		w := httptest.NewRecorder()
		store.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		require.NotEqual(t, 200, w.Code)
	}
	require.Equal(t, 2, calls)
}

func TestCapacityCountsRecordsIncludingRounding(t *testing.T) {
	var ceiling int64
	for i, tier := range tiers {
		ceiling += int64(tier.count) * ((tier.limit + headerSize + 4095) / 4096 * 4096)
		require.True(t, tier.limit > 0, strconv.Itoa(i))
	}
	require.Less(t, ceiling, int64(4<<30))
}

func TestSparseStoreRetainsEverySmallPackageAfterRestart(t *testing.T) {
	dir := t.TempDir()
	calls := 0
	rt := originFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		return reply(r.URL.Path), nil
	})
	for range 2 {
		store, err := openStore(dir, rt)
		require.NoError(t, err)
		for i := range 512 {
			path := "/example/-/example-1.0." + strconv.Itoa(i) + ".tgz"
			w := httptest.NewRecorder()
			store.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
			require.Equal(t, path, w.Body.String())
		}
		store.close()
	}
	require.Equal(t, 512, calls)
}
