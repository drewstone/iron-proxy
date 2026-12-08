package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ironsh/iron-proxy/internal/certcache"
	"github.com/ironsh/iron-proxy/internal/transform"
)

// The refused destination in these tests; every other CONNECT is allowed.
const refusedTarget = "ms-feed-25.pkgs.visualstudio.com:443"

type refuseOneHost struct{}

func (refuseOneHost) Name() string { return "allowlist" }

func (refuseOneHost) TransformRequest(_ context.Context, _ *transform.TransformContext, req *http.Request) (*transform.TransformResult, error) {
	if req.Method == http.MethodConnect && req.Host == refusedTarget {
		return &transform.TransformResult{Action: transform.ActionReject}, nil
	}
	return &transform.TransformResult{Action: transform.ActionContinue}, nil
}

func (refuseOneHost) TransformResponse(_ context.Context, _ *transform.TransformContext, _ *http.Request, _ *http.Response) (*transform.TransformResult, error) {
	return &transform.TransformResult{Action: transform.ActionContinue}, nil
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// lines are the JSON log records written so far.
func (b *lockedBuffer) lines(t *testing.T) []map[string]any {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []map[string]any
	for _, raw := range strings.Split(strings.TrimSpace(b.buf.String()), "\n") {
		if raw == "" {
			continue
		}
		var line map[string]any
		require.NoError(t, json.Unmarshal([]byte(raw), &line))
		out = append(out, line)
	}
	return out
}

// startRefusalProxy serves the tunnel listener with refuseOneHost, audit as
// the pipeline's audit function, and opts; adjust runs before the first
// connection is accepted.
func startRefusalProxy(t *testing.T, opts Options, audit transform.AuditFunc, adjust func(*Proxy)) (*Proxy, string) {
	t.Helper()
	caCert, caKey := generateTestCA(t)
	cache, err := certcache.NewFromCA(caCert, caKey, 100, 72*time.Hour)
	require.NoError(t, err)
	pipeline := transform.NewPipeline([]transform.Transformer{refuseOneHost{}}, transform.BodyLimits{}, testLogger())
	pipeline.SetAuditFunc(audit)
	opts.HTTPAddr, opts.HTTPSAddr, opts.TunnelAddr = "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"
	opts.CertCache = cache
	opts.Pipeline = transform.NewPipelineHolder(pipeline)
	opts.Logger = testLogger()
	p := New(opts)
	if adjust != nil {
		adjust(p)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	p.tunnelListener = ln
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go p.handleTunnel(conn)
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		close(p.tunnelDone)
		p.shutdownCancel()
	})
	return p, ln.Addr().String()
}

// dialConnect sends one CONNECT and returns the open connection and a reader
// positioned at its answer.
func dialConnect(t *testing.T, addr, target string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	require.NoError(t, err)
	_, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	require.NoError(t, err)
	return conn, bufio.NewReader(conn)
}

// connect sends one CONNECT and returns the proxy's answer status.
func connect(t *testing.T, addr, target string) int {
	t.Helper()
	conn, br := dialConnect(t, addr, target)
	defer conn.Close()
	resp, err := http.ReadResponse(br, nil)
	require.NoError(t, err)
	_ = resp.Body.Close()
	return resp.StatusCode
}

func upstreamTarget(t *testing.T) string {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	t.Cleanup(upstream.Close)
	return upstream.Listener.Addr().String()
}

func refusalLines(lines []map[string]any) (requests, repeats []map[string]any) {
	for _, line := range lines {
		audit, _ := line["audit"].(map[string]any)
		if audit == nil || audit["host"] != refusedTarget || audit["action"] != "reject" {
			continue
		}
		switch line["msg"] {
		case "request":
			requests = append(requests, line)
		case transform.RepeatMsg:
			repeats = append(repeats, line)
		}
	}
	return requests, repeats
}

// refusalCount is what a reader counts: one per request line plus each repeat.
func refusalCount(requests, repeats []map[string]any) int {
	total := len(requests)
	for _, line := range repeats {
		total += int(line["repeat"].(float64))
	}
	return total
}

func TestRefusalRepeat_BurstOfIdenticalRefusalsIsOneLineAndOneCount(t *testing.T) {
	var out lockedBuffer
	audit := transform.NewRefusalAuditLogger(slog.New(slog.NewJSONHandler(&out, nil)), time.Hour)
	_, addr := startRefusalProxy(t, Options{RefusalTarpitDelay: -1}, audit.Audit, nil)
	allowed := upstreamTarget(t)

	const n = 50
	for i := 0; i < n; i++ {
		require.Equal(t, http.StatusForbidden, connect(t, addr, refusedTarget), "refusal %d", i)
	}
	// Collapsing changes no decision: the allowed host is still allowed.
	require.Equal(t, http.StatusOK, connect(t, addr, allowed))
	audit.Flush()

	lines := out.lines(t)
	requests, repeats := refusalLines(lines)
	require.Len(t, requests, 1, "the first refusal keeps its own line")
	require.Len(t, repeats, 1, "the other refusals are one counted line")
	repeat := repeats[0]
	require.Equal(t, "WARN", repeat["level"])
	require.Equal(t, float64(n-1), repeat["repeat"])
	require.Equal(t, "allowlist", repeat["rejected_by"])
	audit0 := repeat["audit"].(map[string]any)
	require.Equal(t, http.MethodConnect, audit0["method"])
	require.Equal(t, float64(http.StatusForbidden), audit0["status_code"])
	require.Equal(t, n, refusalCount(requests, repeats), "lines plus repeats are the exact refusal count")

	var allowedLines int
	for _, line := range lines {
		if a, _ := line["audit"].(map[string]any); a != nil && a["host"] == allowed && a["action"] == "allow" {
			allowedLines++
		}
	}
	require.Equal(t, 1, allowedLines, "an allowed request keeps its own line")
}

func TestRefusalRepeat_WindowEndWritesItsCountAndTheNextRefusalOpensANewLine(t *testing.T) {
	var out lockedBuffer
	audit := transform.NewRefusalAuditLogger(slog.New(slog.NewJSONHandler(&out, nil)), 50*time.Millisecond)
	_, addr := startRefusalProxy(t, Options{RefusalTarpitDelay: -1}, audit.Audit, nil)

	for i := 0; i < 5; i++ {
		require.Equal(t, http.StatusForbidden, connect(t, addr, refusedTarget))
	}
	require.Eventually(t, func() bool {
		requests, repeats := refusalLines(out.lines(t))
		return len(repeats) > 0 && refusalCount(requests, repeats) == 5
	}, 5*time.Second, 10*time.Millisecond, "a closed window writes its count without another refusal")

	require.Equal(t, http.StatusForbidden, connect(t, addr, refusedTarget))
	audit.Flush()
	requests, repeats := refusalLines(out.lines(t))
	require.GreaterOrEqual(t, len(requests), 2, "a refusal after the window has its own line")
	require.Equal(t, 6, refusalCount(requests, repeats))
}

func TestRefusalTarpit_RepeatedRefusalIsAnsweredLateAndAllowedIsNot(t *testing.T) {
	p, addr := startRefusalProxy(t, Options{RefusalTarpitAfter: 2, RefusalTarpitDelay: time.Hour}, nil, nil)
	allowed := upstreamTarget(t)

	require.Equal(t, http.StatusForbidden, connect(t, addr, refusedTarget))
	require.Equal(t, http.StatusForbidden, connect(t, addr, refusedTarget))

	conn, br := dialConnect(t, addr, refusedTarget)
	defer conn.Close()
	held := make(chan int, 1)
	go func() {
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			held <- 0
			return
		}
		_ = resp.Body.Close()
		held <- resp.StatusCode
	}()
	require.Eventually(t, func() bool { return len(p.connectTarpit.slots) == 1 }, 5*time.Second, 5*time.Millisecond,
		"the third identical refusal is held")

	// An allowed CONNECT is answered while the refusal is held.
	require.Equal(t, http.StatusOK, connect(t, addr, allowed))
	select {
	case status := <-held:
		t.Fatalf("the held refusal was answered early with %d", status)
	default:
	}

	// Released (here by shutdown), it is still the pipeline's refusal.
	p.shutdownCancel()
	select {
	case status := <-held:
		require.Equal(t, http.StatusForbidden, status)
	case <-time.After(5 * time.Second):
		t.Fatal("the held refusal was never answered")
	}
}

func TestRefusalTarpit_FullSlotsAnswerAtOnce(t *testing.T) {
	p, addr := startRefusalProxy(t, Options{}, nil, func(p *Proxy) {
		p.connectTarpit = newRefusalTarpit(time.Hour, 0, time.Hour, 1)
	})

	conn, br := dialConnect(t, addr, refusedTarget)
	defer conn.Close()
	held := make(chan int, 1)
	go func() {
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			held <- 0
			return
		}
		_ = resp.Body.Close()
		held <- resp.StatusCode
	}()
	require.Eventually(t, func() bool { return len(p.connectTarpit.slots) == 1 }, 5*time.Second, 5*time.Millisecond)

	// The one slot is taken, so the next refusal is answered at once.
	require.Equal(t, http.StatusForbidden, connect(t, addr, refusedTarget))

	// The held client leaving releases its slot.
	require.NoError(t, conn.Close())
	require.Eventually(t, func() bool { return len(p.connectTarpit.slots) == 0 }, 5*time.Second, 5*time.Millisecond)
}
