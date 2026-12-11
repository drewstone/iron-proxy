package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/ironsh/iron-proxy/internal/transform"
	"github.com/ironsh/iron-proxy/internal/transform/allowlist"
	"github.com/stretchr/testify/require"
)

// Run the normal transform and audit pipeline for both an allowed and a
// denied identical URL. The host cache has no authority to grant access.
func TestNPMCacheHonorsPolicyAndAudit(t *testing.T) {
	dir, err := os.MkdirTemp("", "audit-sock-")
	require.NoError(t, err)
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "proxy.sock")
	listener, err := net.Listen("unix", path)
	require.NoError(t, err)
	var received atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", "7")
		_, _ = io.WriteString(w, "archive")
	})}
	go func() { _ = srv.Serve(listener) }()
	defer srv.Close()
	const target = "https://registry.npmjs.org/a/-/a-1.0.1.tgz"
	for _, tc := range []struct {
		name     string
		domain   string
		auth     bool
		upstream bool
		status   int
		hits     int32
	}{
		{"public", "registry.npmjs.org", false, false, 200, 1},
		{"not admitted", "example.org", false, false, 403, 0},
		{"credentials", "registry.npmjs.org", true, false, 502, 0},
		{"explicit upstream", "registry.npmjs.org", false, true, 502, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule, err := allowlist.New([]string{tc.domain}, nil)
			require.NoError(t, err)
			pl := transform.NewPipeline([]transform.Transformer{rule}, transform.BodyLimits{}, testLogger())
			var log []transform.PipelineResult
			pl.SetAuditFunc(func(rec *transform.PipelineResult) { log = append(log, *rec) })
			opts := Options{HTTPAddr: "127.0.0.1:0", Pipeline: transform.NewPipelineHolder(pl), Logger: testLogger(), NPMCacheSocket: path}
			if tc.upstream {
				opts.UpstreamProxy = func(*http.Request) (*url.URL, error) { return url.Parse("http://proxy.test") }
			}
			p := New(opts)
			p.transport.DialContext = func(context.Context, string, string) (net.Conn, error) {
				return nil, errors.New("direct origin is offline")
			}
			old := received.Load()
			req := httptest.NewRequest(http.MethodGet, target, nil)
			req.RequestURI = req.URL.RequestURI()
			if tc.auth {
				req.Header.Set("Authorization", "Bearer example")
			}
			w := httptest.NewRecorder()
			p.handleHTTP(w, req, nil)
			require.Equal(t, tc.status, w.Code, w.Body.String())
			require.Equal(t, tc.hits, received.Load()-old)
			require.Len(t, log, 1)
			require.NotEmpty(t, log[0].RequestTransforms)
			if tc.status == 200 {
				require.Equal(t, "archive", w.Body.String())
			}
		})
	}
}
