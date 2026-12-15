package integration_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestSendBudget boots the built proxy with a send_budget authorization in
// front of a fake OpenAI-compatible model upstream, tests both limit modes,
// reads and closes the authorization through the management API, then kills
// and restarts the proxy: the restarted process continues the same ledger,
// and one whose ledger is gone stays fenced.
func TestSendBudget(t *testing.T) {
	tmpDir := t.TempDir()
	binary := proxyBinary(t)
	const apiKey = "send-budget-itest-api-key"
	t.Setenv("IRON_SEND_BUDGET_ITEST_API_KEY", apiKey)

	var received atomic.Int64
	var streamError, holdStream atomic.Bool
	var special atomic.Pointer[http.HandlerFunc]
	const running = "data: " + `{"usage":{"prompt_tokens":1000,"completion_tokens":550,"total_tokens":1550}}` + "\n\n" +
		"data: " + `{"usage":{"prompt_tokens":1000,"completion_tokens":600,"total_tokens":1600}}` + "\n\n"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // the request content does not matter here
		received.Add(1)
		if handler := special.Load(); handler != nil {
			(*handler)(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		if holdStream.Load() {
			_, _ = io.WriteString(w, running)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		if streamError.Load() {
			// Keep the same HTTP 200 and valid terminal total as a full stream.
			_, _ = fmt.Fprint(w, "data: {\"error\":{\"message\":\"interrupted\"}}\n\n")
		}
		_, _ = fmt.Fprint(w, "data: {\"model\":\"glm-5.3-flash\",\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n"+
			"data: {\"model\":\"glm-5.3-flash\",\"choices\":[],\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":500,\"total_tokens\":1500,"+
			"\"prompt_tokens_details\":{\"cached_tokens\":200}}}\n\ndata: [DONE]\n\n")
	}))
	t.Cleanup(upstream.Close)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(upstream.URL, "http://"))
	require.NoError(t, err)
	modelHost := "host-a.test:" + port
	dnsAddr := startTestDNSResolver(t)
	ledger := filepath.Join(tmpDir, "send-budget", "itest-authorization.jsonl")

	digest := "sha256:" + strings.Repeat("a", 64)
	var tokens map[string]int64
	start := func(mustExist bool) (*proxyInstance, string) {
		cfg := renderConfig(t, tmpDir, "send_budget.yaml", map[string]any{
			"TestDNSAddr": dnsAddr, "Ledger": ledger, "MustExist": mustExist, "Tokens": tokens, "Digest": digest,
		})
		p := startProxy(t, binary, cfg, nil)
		return p, p.AddrFor(t, "management server starting")
	}
	post := func(p *proxyInstance) (int, string) {
		req, err := http.NewRequest(http.MethodPost, "http://"+p.HTTPAddr+"/api/coding/paas/v4/chat/completions",
			strings.NewReader(`{"model":"glm-5.3-flash","stream":true}`))
		require.NoError(t, err)
		req.Host = modelHost
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		if resp.StatusCode >= 500 {
			t.Logf("HTTP %d from the local gateway: %.120s", resp.StatusCode, body)
		}
		return resp.StatusCode, string(body)
	}
	type receipt struct {
		Terms struct {
			RequestDigest string `json:"request_digest"`
		} `json:"terms"`
		Authorization  string `json:"authorization"`
		ProvenMicros   int64  `json:"proven_micros"`
		UnknownMicros  int64  `json:"unknown_micros"`
		ProvenTokens   int64  `json:"proven_tokens"`
		UnknownTokens  int64  `json:"unknown_tokens"`
		ReservedTokens int64  `json:"reserved_tokens"`
		Fenced         bool   `json:"fenced"`
		FenceReason    string `json:"fence_reason"`
		CrossingSend   int64  `json:"crossing_send"`
		InFlight       int    `json:"in_flight"`
		Quiescent      bool   `json:"quiescent"`
		Sends          []struct {
			Send  int64  `json:"send"`
			State string `json:"state"`
			Usage *struct {
				Input int64 `json:"input"`
			} `json:"usage"`
		} `json:"sends"`
	}
	management := func(mgmt, method, path, body string) (int, []byte) {
		req, err := http.NewRequest(method, "http://"+mgmt+path, bytes.NewBufferString(body))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+apiKey)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		out, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, out
	}
	receipts := func(mgmt string) []receipt {
		status, body := management(mgmt, http.MethodGet, "/v1/send-budgets", "")
		require.Equal(t, http.StatusOK, status, string(body))
		var out struct {
			Budgets []receipt `json:"budgets"`
		}
		require.NoError(t, json.Unmarshal(body, &out))
		return out.Budgets
	}

	p, mgmt := start(false)
	stop := func() {
		require.NoError(t, p.cmd.Process.Kill())
		_ = p.cmd.Wait() // the kill is the exit being waited for
	}
	// Each send costs (1000-200)*1 + 200*0.1 + 500*2 = 1820 micro-USD against a 3000 limit.
	var statuses []int
	for range 3 {
		status, body := post(p)
		statuses = append(statuses, status)
		if status == http.StatusForbidden {
			require.Contains(t, body, `"fence_reason":"limit"`)
		}
	}
	require.Equal(t, []int{200, 200, 403}, statuses)
	require.EqualValues(t, 2, received.Load())

	got := receipts(mgmt)
	require.Len(t, got, 1)
	require.Equal(t, "itest-authorization", got[0].Authorization)
	require.EqualValues(t, 3640, got[0].ProvenMicros)
	require.EqualValues(t, 2, got[0].CrossingSend)
	require.True(t, got[0].Quiescent)

	status, fenced := management(mgmt, http.MethodPost, "/v1/send-budgets/fence", `{"authorization":"itest-authorization","wait_ms":5000}`)
	require.Equal(t, http.StatusOK, status, string(fenced))
	var closed receipt
	require.NoError(t, json.Unmarshal(fenced, &closed))
	require.True(t, closed.Quiescent)
	require.Equal(t, "limit", closed.FenceReason) // the first fence's reason stands
	status, _ = management(mgmt, http.MethodPost, "/v1/send-budgets/fence", `{"authorization":"other","wait_ms":0}`)
	require.Equal(t, http.StatusNotFound, status)

	// A crash and a restart that continues the authorization keep its spend and fence.
	stop()
	p, mgmt = start(true)
	got = receipts(mgmt)
	require.Len(t, got, 1)
	require.EqualValues(t, 3640, got[0].ProvenMicros)
	require.True(t, got[0].Fenced)
	require.Len(t, got[0].Sends, 2)
	status, _ = post(p)
	require.Equal(t, http.StatusForbidden, status)
	require.EqualValues(t, 2, received.Load())

	// A continued authorization whose ledger this host lost never starts afresh.
	stop()
	require.NoError(t, os.Remove(ledger))
	p, mgmt = start(true)
	status, refusal := post(p)
	require.Equal(t, http.StatusForbidden, status)
	require.Contains(t, refusal, `"fence_reason":"ledger_missing"`)
	got = receipts(mgmt)
	require.Equal(t, "ledger_missing", got[0].FenceReason)
	require.EqualValues(t, 2, received.Load())

	// The same binary and wire response under a token authorization.
	// 1,000 input - 200 cache hits + 500 output leaves 1,499, one
	// token short of the next request's maximum liability.
	stop()
	ledger = filepath.Join(tmpDir, "tokens.jsonl")
	tokens = map[string]int64{"limit": 2799, "bound": 1500}
	p, mgmt = start(false)
	status, body := post(p)
	require.Equal(t, http.StatusOK, status, body)
	status, body = post(p)
	require.Equal(t, http.StatusForbidden, status, body)
	require.Contains(t, body, `"fence_reason":"token_limit"`)
	require.EqualValues(t, 3, received.Load())
	got = receipts(mgmt)
	require.Len(t, got, 1)
	require.EqualValues(t, 1300, got[0].ProvenTokens)
	require.Zero(t, got[0].ReservedTokens)
	require.True(t, got[0].Quiescent)
	stop()
	p, mgmt = start(true)
	status, _ = post(p)
	require.Equal(t, http.StatusForbidden, status)
	continued := receipts(mgmt)[0]
	require.EqualValues(t, 1300, continued.ProvenTokens)
	require.Equal(t, digest, continued.Terms.RequestDigest)

	// Identical limits, authorization and route cannot stand in for a
	// different issuer request on restart.
	stop()
	digest = "sha256:" + strings.Repeat("b", 64)
	p, mgmt = start(true)
	status, _ = post(p)
	require.Equal(t, http.StatusForbidden, status)
	got = receipts(mgmt)
	require.Len(t, got, 1)
	require.Contains(t, got[0].FenceReason, "ledger belongs to other terms")
	require.False(t, got[0].Quiescent)
	require.Empty(t, got[0].Terms.RequestDigest)

	// A route that contradicts its stated bound must preserve actual usage
	// and stop immediately, even with enough room for another reservation.
	stop()
	ledger = filepath.Join(tmpDir, "violated.jsonl")
	tokens["bound"] = 1299
	p, mgmt = start(false)
	status, _ = post(p)
	require.Equal(t, http.StatusOK, status)
	got = receipts(mgmt)
	require.Len(t, got, 1)
	require.Equal(t, "token_bound_exceeded", got[0].FenceReason)
	require.EqualValues(t, 1300, got[0].ProvenTokens)
	stop()
	p, mgmt = start(true)
	status, _ = post(p)
	require.Equal(t, http.StatusForbidden, status)
	require.EqualValues(t, 4, received.Load())

	// An error followed by usage and [DONE] still has unknown liability.
	streamError.Store(true)
	for _, bound := range []int64{1500, 1299} {
		stop()
		ledger = filepath.Join(tmpDir, fmt.Sprintf("error-%d.jsonl", bound))
		tokens["bound"] = bound
		p, mgmt = start(false)
		status, body = post(p)
		require.Equal(t, http.StatusOK, status, body)
		require.Contains(t, body, "interrupted")
		got = receipts(mgmt)
		require.Len(t, got, 1)
		require.Len(t, got[0].Sends, 1)
		send := got[0].Sends[0]
		require.Equal(t, "unknown", send.State)
		require.NotNil(t, send.Usage)
		require.EqualValues(t, 1000, send.Usage.Input)
		require.Zero(t, got[0].ProvenTokens)
		require.Equal(t, max(bound, 1300), got[0].UnknownTokens)
		require.True(t, got[0].Quiescent)
		if bound < 1300 {
			require.Equal(t, "token_bound_exceeded", got[0].FenceReason)
		}
	}
	streamError.Store(false)

	// The downstream may close after seeing a running total. Even killing
	// the proxy at that point cannot restore the lower reservation.
	holdStream.Store(true)
	for _, how := range []string{"disconnect", "crash"} {
		stop()
		ledger = filepath.Join(tmpDir, how+".jsonl")
		tokens["limit"], tokens["bound"] = 5000, 1500
		p, mgmt = start(false)
		req, err := http.NewRequest(http.MethodPost, "http://"+p.HTTPAddr+"/api/coding/paas/v4/chat/completions", strings.NewReader("{}"))
		require.NoError(t, err)
		req.Host = modelHost
		resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		require.NoError(t, err)
		observed, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(running))))
		require.NoError(t, err)
		require.Equal(t, running, string(observed))
		live := receipts(mgmt)[0]
		require.Equal(t, "token_bound_exceeded", live.FenceReason)
		require.False(t, live.Quiescent)
		if how == "crash" {
			stop()
			p, mgmt = start(true)
		}
		require.NoError(t, resp.Body.Close())
		for deadline := time.Now().Add(5 * time.Second); !receipts(mgmt)[0].Quiescent; time.Sleep(10 * time.Millisecond) {
			require.True(t, time.Now().Before(deadline), "waiting for a terminated stream to settle")
		}
		require.EqualValues(t, 1600, receipts(mgmt)[0].UnknownTokens)
		status, _ = post(p)
		require.Equal(t, http.StatusForbidden, status)
	}
	holdStream.Store(false)

	// The terminal split must agree with all earlier cumulative counters.
	// Reopen each ledger to check the charge seen by the next process.
	const small = `{"prompt_tokens":100,"completion_tokens":100,"total_tokens":200}`
	const partial = `{"completion_tokens":600}`
	const grown = `{"prompt_tokens":100,"completion_tokens":700,"total_tokens":800}`
	tests := []struct {
		name            string
		first, last     string
		proven, unknown int64
	}{
		{"partial_last", small, partial, 0, 1500},
		{"partial_then_smaller", partial, small, 0, 1500},
		{"partial_then_larger", partial, grown, 800, 0},
		{"output_regressed", grown, `{"prompt_tokens":900,"completion_tokens":50,"total_tokens":950}`, 0, 1500},
		{"input_regressed", `{"prompt_tokens":250}`, grown, 0, 1500},
		{"fresh_regressed", small, `{"prompt_tokens":200,"prompt_tokens_details":{"cached_tokens":150},"completion_tokens":300,"total_tokens":500}`, 0, 1500},
		{"partial_over_bound", `{"completion_tokens":1650}`, small, 0, 1650},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stop()
			ledger = filepath.Join(tmpDir, tc.name+".jsonl")
			reply := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				for _, u := range []string{tc.first, tc.last} {
					_, _ = fmt.Fprintf(w, "data: {\"usage\":%s}\n\n", u) // the client checks delivery
					w.(http.Flusher).Flush()
				}
				_, _ = io.WriteString(w, "data: [DONE]\n\n") // the client checks the terminator
			})
			special.Store(&reply)
			p, mgmt = start(false)
			status, body := post(p)
			require.Equal(t, http.StatusOK, status, body)
			for _, part := range []string{tc.first, tc.last, "[DONE]"} {
				require.Contains(t, body, part)
			}
			stop()
			p, mgmt = start(true)
			row := receipts(mgmt)[0]
			require.Len(t, row.Sends, 1)
			require.Equal(t, tc.proven, row.ProvenTokens)
			require.Equal(t, tc.unknown, row.UnknownTokens)
		})
	}

	// An unsuccessful response may still show usage. A partial report
	// proves only a floor, never the missing half of the split.
	cases := []struct {
		name   string
		status int
		data   string
		want   int64
	}{
		{"full_error", 429, `{"usage":{"prompt_tokens":1000,"completion_tokens":800,"total_tokens":1800}}`, 1800},
		{"output_only", 503, `{"usage":{"completion_tokens":1650}}`, 1650},
		{"input_only", 200, `{"usage":{"prompt_tokens":2000,"prompt_tokens_details":{"cached_tokens":250}}}`, 1750},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stop()
			ledger = filepath.Join(tmpDir, tc.name+".jsonl")
			reply := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.data) // the client below checks the complete body
			})
			special.Store(&reply)
			p, mgmt = start(false)
			status, body := post(p)
			require.Equal(t, tc.status, status)
			require.JSONEq(t, tc.data, body)
			stop()
			p, mgmt = start(true)
			row := receipts(mgmt)[0]
			require.True(t, row.Quiescent)
			require.Equal(t, "token_bound_exceeded", row.FenceReason)
			require.Zero(t, row.ProvenTokens)
			require.Equal(t, tc.want, row.UnknownTokens)
			require.Equal(t, "unknown", row.Sends[0].State)
			if tc.name != "full_error" {
				require.Nil(t, row.Sends[0].Usage)
			}
		})
	}
	// Limit just this test process's child, after the send has reached the
	// gateway. The next ledger append must fail before the client sees it.
	if runtime.GOOS == "linux" {
		stop()
		ledger = filepath.Join(tmpDir, "full-ledger.jsonl")
		p, mgmt = start(false)
		pid := fmt.Sprint(p.cmd.Process.Pid)
		limited := make(chan error, 1)
		reply := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			info, err := os.Stat(ledger)
			if err == nil {
				err = exec.CommandContext(r.Context(), "prlimit", "--pid", pid, fmt.Sprintf("--fsize=%d", info.Size())).Run()
			}
			limited <- err
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, running+"data: [DONE]\n\n") // the client must not receive these bytes
		})
		special.Store(&reply)
		req, err := http.NewRequest(http.MethodPost, "http://"+p.HTTPAddr+"/api/coding/paas/v4/chat/completions", strings.NewReader("{}"))
		require.NoError(t, err)
		req.Host = modelHost
		resp, sendErr := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		select {
		case err := <-limited:
			require.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Fatal("request never reached the local gateway")
		}
		if sendErr == nil {
			b, readErr := io.ReadAll(resp.Body)
			require.NoError(t, resp.Body.Close())
			t.Logf("failed ledger response status %d, read error %v", resp.StatusCode, readErr)
			require.NotContains(t, string(b), "prompt_tokens")
			require.NotContains(t, string(b), "[DONE]")
		}
		_, wire := management(mgmt, http.MethodGet, "/v1/send-budgets", "")
		require.NotContains(t, string(wire), "proven_tokens")
		stop()
		p, mgmt = start(true)
		recovered := receipts(mgmt)[0]
		require.Equal(t, "interrupted_admission", recovered.FenceReason)
		require.EqualValues(t, 1500, recovered.UnknownTokens)
		require.True(t, recovered.Quiescent)
		status, _ = post(p)
		require.Equal(t, http.StatusForbidden, status)
	}
	special.Store(nil)

	// Two incomplete HTTP bodies keep both admissions alive. Kill the
	// actual process and verify both liabilities survive in full.
	stop()
	ledger = filepath.Join(tmpDir, "interrupted.jsonl")
	tokens["limit"], tokens["bound"] = 3000, 1500
	p, mgmt = start(false)
	for range 2 {
		conn, err := net.DialTimeout("tcp", p.HTTPAddr, 5*time.Second)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, conn.Close()) })
		_, err = fmt.Fprintf(conn, "POST /api/coding/paas/v4/chat/completions HTTP/1.1\r\nHost: %s\r\nContent-Length: 2\r\n\r\n{", modelHost)
		require.NoError(t, err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		got = receipts(mgmt)
		require.Len(t, got, 1)
		if got[0].InFlight == 2 {
			break
		}
		require.True(t, time.Now().Before(deadline), "waiting for two admissions")
	}
	require.EqualValues(t, 3000, got[0].ReservedTokens)
	stop()
	p, mgmt = start(true)
	status, _ = post(p)
	require.Equal(t, http.StatusForbidden, status)
	got = receipts(mgmt)
	require.Len(t, got, 1)
	require.Len(t, got[0].Sends, 2)
	require.EqualValues(t, 3000, got[0].UnknownTokens)
	require.Zero(t, got[0].ReservedTokens)
	require.True(t, got[0].Quiescent)

	// An empty continuation ledger cannot certify zero spend.
	stop()
	require.NoError(t, os.Truncate(ledger, 0))
	p, mgmt = start(true)
	status, _ = post(p)
	require.Equal(t, http.StatusForbidden, status)
	got = receipts(mgmt)
	require.Len(t, got, 1)
	require.Equal(t, "ledger_missing", got[0].FenceReason)
	require.False(t, got[0].Quiescent)
	_, raw := management(mgmt, http.MethodGet, "/v1/send-budgets", "")
	require.NotContains(t, string(raw), "proven_tokens")
}
