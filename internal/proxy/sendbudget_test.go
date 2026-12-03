package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ironsh/iron-proxy/internal/transform"
	"github.com/ironsh/iron-proxy/internal/transform/sendbudget"
)

// These scenarios drive the send_budget transform through the proxy against a
// fake OpenAI-compatible model upstream, the only faked process boundary.
// Each one states the issuer's bound: once a settled send brings the
// authorization's spend to its limit, the proxy admits no further send, and
// the sends outstanding from the crossing one until quiet number at most
// max_in_flight.

// modelUpstream answers chat completions as an event stream whose usage costs
// a fixed number of tokens. Requests whose path names a gate wait for it.
type modelUpstream struct {
	*httptest.Server
	received atomic.Int64
	mu       sync.Mutex
	gates    map[string]chan struct{}
	arrived  chan string
}

func newModelUpstream(t *testing.T, input, cached, output int64) *modelUpstream {
	m := &modelUpstream{gates: map[string]chan struct{}{}, arrived: make(chan string, 64)}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // the whole request arrived; its content does not matter here
		m.received.Add(1)
		name := r.URL.Query().Get("gate")
		m.arrived <- name
		if name == "drop" {
			// Accept the request, then vanish: the client cannot know whether it was processed.
			conn, _, err := w.(http.Hijacker).Hijack()
			require.NoError(t, err)
			_ = conn.Close() // the drop is the point of this branch
			return
		}
		if name != "" {
			m.mu.Lock()
			gate := m.gates[name]
			m.mu.Unlock()
			<-gate
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		chunk := func(v map[string]any) {
			b, _ := json.Marshal(v) // a literal map of strings and numbers always encodes
			_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
			flusher.Flush()
		}
		chunk(map[string]any{"model": "glm-5.3-flash-250930", "choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": "ok"}}}})
		// A running total first, then the final one: the meter must keep the last.
		chunk(map[string]any{"model": "glm-5.3-flash-250930", "choices": []any{}, "usage": map[string]any{"prompt_tokens": 1, "completion_tokens": 1}})
		chunk(map[string]any{"model": "glm-5.3-flash-250930", "choices": []any{}, "usage": map[string]any{
			"prompt_tokens": input, "completion_tokens": output, "prompt_tokens_details": map[string]any{"cached_tokens": cached},
		}})
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	t.Cleanup(m.Close)
	return m
}

func (m *modelUpstream) gate(name string) chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	g := make(chan struct{})
	m.gates[name] = g
	return g
}

// budgetProxy starts a proxy whose only transform is one send_budget authorization.
func budgetProxy(t *testing.T, authorization, ledger string, limit, unknown int64, maxInFlight int, extra string) string {
	t.Helper()
	factory, err := transform.Lookup("send_budget")
	require.NoError(t, err)
	node := mustYAMLNode(t, fmt.Sprintf(`
budgets:
  - authorization: %s
    rules:
      - host: "127.0.0.1"
        methods: [POST]
        paths: ["/api/coding/paas/v4/*"]
    limit_micros: %d
    unknown_send_micros: %d
    max_in_flight: %d
    models:
      glm-5.3-flash: {input: 1000000, cached_input: 100000, output: 2000000}
    ledger: %s
%s`, authorization, limit, unknown, maxInFlight, ledger, extra))
	tr, err := factory(node, testLogger())
	require.NoError(t, err)
	_, httpAddr, _, _ := startProxyWithTransforms(t, []transform.Transformer{tr})
	return httpAddr
}

type sendResult struct {
	status int
	body   string
	err    error
}

func send(proxyAddr, upstream, gate string) sendResult {
	target := strings.Replace(upstream, "http://", "", 1)
	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://%s/api/coding/paas/v4/chat/completions?gate=%s", proxyAddr, gate), strings.NewReader(`{"model":"glm-5.3-flash","stream":true}`))
	if err != nil {
		return sendResult{err: err}
	}
	req.Host = target
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return sendResult{err: err}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return sendResult{status: resp.StatusCode, body: string(body), err: err}
}

func receiptFor(t *testing.T, authorization string) sendbudget.Receipt {
	t.Helper()
	for _, r := range sendbudget.Receipts() {
		if r.Authorization == authorization {
			return r
		}
	}
	t.Fatalf("no receipt for %s", authorization)
	return sendbudget.Receipt{}
}

// authorizations are process-wide, so each run of a test names its own.
var authorizationRun atomic.Int64

func authorizationID(name string) string {
	return fmt.Sprintf("%s-%d", name, authorizationRun.Add(1))
}

// One send costs (1000-200)*1 + 200*0.1 + 500*2 = 1820 micro-USD.
const sendCost = 1820

func TestSendBudget_SequentialStepsStopAtTheCrossingSend(t *testing.T) {
	up := newModelUpstream(t, 1000, 200, 500)
	ledger := filepath.Join(t.TempDir(), "a.jsonl")
	id := authorizationID("seq-crossing")
	proxyAddr := budgetProxy(t, id, ledger, 3*sendCost+1, 100_000, 1, "")

	var statuses []int
	for i := 0; i < 6; i++ {
		r := send(proxyAddr, up.URL, "")
		require.NoError(t, r.err)
		statuses = append(statuses, r.status)
		if r.status == http.StatusForbidden {
			require.Contains(t, r.body, "MODEL_SEND_BUDGET_REFUSED")
		}
	}
	// Three sends leave 1 micro-USD; the fourth crosses; nothing after it leaves the proxy.
	require.Equal(t, []int{200, 200, 200, 200, 403, 403}, statuses)
	require.EqualValues(t, 4, up.received.Load())

	r := receiptFor(t, id)
	require.True(t, r.Fenced)
	require.True(t, r.Quiescent)
	require.Equal(t, "limit", r.FenceReason)
	require.EqualValues(t, 4, r.CrossingSend)
	require.EqualValues(t, 4*sendCost, r.ProvenMicros)
	require.Len(t, r.Sends, 4)
	for _, s := range r.Sends {
		require.Equal(t, sendbudget.StateSettled, s.State)
		require.Equal(t, "glm-5.3-flash-250930", s.Model)
		require.Equal(t, &sendbudget.Usage{Input: 1000, CachedInput: 200, Output: 500}, s.Usage)
	}
}

func TestSendBudget_ChildRacingTheCutoffIsTheOnlyOutstandingSend(t *testing.T) {
	up := newModelUpstream(t, 1000, 200, 500)
	ledger := filepath.Join(t.TempDir(), "a.jsonl")
	id := authorizationID("child-race")
	proxyAddr := budgetProxy(t, id, ledger, sendCost, 100_000, 2, "")

	child := up.gate("child")
	childDone := make(chan sendResult, 1)
	go func() { childDone <- send(proxyAddr, up.URL, "child") }()
	require.Equal(t, "child", <-up.arrived)

	// A third request waits for a slot while two are in flight.
	parent := up.gate("parent")
	parentDone := make(chan sendResult, 1)
	go func() { parentDone <- send(proxyAddr, up.URL, "parent") }()
	require.Equal(t, "parent", <-up.arrived)
	waiting := make(chan sendResult, 1)
	go func() { waiting <- send(proxyAddr, up.URL, "") }()
	require.Eventually(t, func() bool { return receiptFor(t, id).InFlight == 2 }, 5*time.Second, 10*time.Millisecond)

	// The parent's step settles and crosses the limit while the child is still in flight.
	close(parent)
	require.Equal(t, 200, (<-parentDone).status)
	waited := <-waiting
	require.Equal(t, http.StatusForbidden, waited.status, "the waiting request is refused once the crossing settles")
	require.Equal(t, http.StatusForbidden, send(proxyAddr, up.URL, "").status, "an automatic next step after the crossing is refused")

	r := receiptFor(t, id)
	require.True(t, r.Fenced)
	require.False(t, r.Quiescent, "the child admitted before the crossing is still outstanding")
	require.Equal(t, 1, r.InFlight)

	close(child)
	require.Equal(t, 200, (<-childDone).status)
	r = receiptFor(t, id)
	require.True(t, r.Quiescent)
	require.EqualValues(t, 2, up.received.Load())
	// From the crossing send through quiescence: the crossing send and one child, max_in_flight = 2.
	require.Len(t, r.Sends, 2)
	require.EqualValues(t, 2, r.CrossingSend)
	require.EqualValues(t, 2*sendCost, r.ProvenMicros)
}

func TestSendBudget_AmbiguousFailureKeepsItsLiabilityAndTheRetryIsAdmitted(t *testing.T) {
	up := newModelUpstream(t, 1000, 200, 500)
	ledger := filepath.Join(t.TempDir(), "a.jsonl")
	id := authorizationID("ambiguous-retry")
	proxyAddr := budgetProxy(t, id, ledger, 1_000_000, 50_000, 1, "")

	dropped := send(proxyAddr, up.URL, "drop")
	require.NoError(t, dropped.err)
	require.Equal(t, http.StatusBadGateway, dropped.status)
	retried := send(proxyAddr, up.URL, "")
	require.Equal(t, 200, retried.status)

	r := receiptFor(t, id)
	require.Len(t, r.Sends, 2)
	require.Equal(t, sendbudget.StateUnknown, r.Sends[0].State, "a request the upstream received without answering stays unknown")
	require.EqualValues(t, 50_000, r.Sends[0].CostMicros)
	require.Equal(t, sendbudget.StateSettled, r.Sends[1].State)
	require.EqualValues(t, 50_000, r.UnknownMicros)
	require.EqualValues(t, sendCost, r.ProvenMicros)
	require.EqualValues(t, 2, up.received.Load())
}

func TestSendBudget_AmbiguousFailuresAloneReachTheLimit(t *testing.T) {
	up := newModelUpstream(t, 1000, 200, 500)
	id := authorizationID("ambiguous-limit")
	proxyAddr := budgetProxy(t, id, filepath.Join(t.TempDir(), "a.jsonl"), 100_000, 50_000, 1, "")
	for i := 0; i < 2; i++ {
		require.Equal(t, http.StatusBadGateway, send(proxyAddr, up.URL, "drop").status)
	}
	require.Equal(t, http.StatusForbidden, send(proxyAddr, up.URL, "").status)
	require.EqualValues(t, 2, up.received.Load())
	require.EqualValues(t, 2, receiptFor(t, id).CrossingSend)
}

func TestSendBudget_ARequestThatNeverLeftCostsNothing(t *testing.T) {
	id := authorizationID("not-sent")
	proxyAddr := budgetProxy(t, id, filepath.Join(t.TempDir(), "a.jsonl"), sendCost, 100_000, 1, "")
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := dead.Addr().String()
	require.NoError(t, dead.Close())

	r := send(proxyAddr, "http://"+addr, "")
	require.Equal(t, http.StatusBadGateway, r.status)
	receipt := receiptFor(t, id)
	require.Len(t, receipt.Sends, 1)
	require.Equal(t, sendbudget.StateNotSent, receipt.Sends[0].State)
	require.False(t, receipt.Fenced)
	require.Zero(t, receipt.ProvenMicros+receipt.UnknownMicros)
}

func TestSendBudget_ClientCancelMidStreamIsUnknown(t *testing.T) {
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "data: {\"model\":\"glm-5.3-flash\",\"choices\":[]}\n\n")
		w.(http.Flusher).Flush()
		<-release
	}))
	t.Cleanup(upstream.Close)
	t.Cleanup(func() { close(release) })
	id := authorizationID("cancel-mid-stream")
	proxyAddr := budgetProxy(t, id, filepath.Join(t.TempDir(), "a.jsonl"), 1_000_000, 70_000, 1, "")

	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("http://%s/api/coding/paas/v4/chat/completions", proxyAddr), strings.NewReader("{}"))
	require.NoError(t, err)
	req.Host = strings.TrimPrefix(upstream.URL, "http://")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	require.NoError(t, err)
	require.Contains(t, line, "glm-5.3-flash")
	cancel()
	_ = resp.Body.Close() // the cancel is the point

	require.Eventually(t, func() bool { return receiptFor(t, id).InFlight == 0 }, 5*time.Second, 10*time.Millisecond)
	r := receiptFor(t, id)
	require.Equal(t, sendbudget.StateUnknown, r.Sends[0].State)
	require.EqualValues(t, 70_000, r.UnknownMicros)
}

func TestSendBudget_ARestartKeepsTheLedgerAndChargesAnUnsettledSend(t *testing.T) {
	up := newModelUpstream(t, 1000, 200, 500)
	ledger := filepath.Join(t.TempDir(), "a.jsonl")
	id := authorizationID("restart")
	// The ledger a process left when it stopped after admitting send 7 and before settling it.
	terms := `{"limit_micros":200000,"unknown_send_micros":100000,"max_in_flight":1,"models":{"glm-5.3-flash":{"input":1000000,"cached_input":100000,"output":2000000}}}`
	require.NoError(t, os.WriteFile(ledger, []byte(
		`{"type":"open","authorization":"`+id+`","terms":`+terms+`,"at":"2026-12-03T00:00:00Z"}`+"\n"+
			`{"type":"admit","send":7,"at":"2026-12-03T00:00:01Z"}`+"\n"+
			`{"type":"settle","send":`), 0o600)) // a torn final line: its write never returned
	// A later proxy for the same authorization requires the ledger it continues.
	proxyAddr := budgetProxy(t, id, ledger, 200_000, 100_000, 1, "    ledger_must_exist: true")

	r := receiptFor(t, id)
	require.Equal(t, sendbudget.StateUnknown, r.Sends[0].State)
	require.Equal(t, "proxy_restarted", r.Sends[0].Reason)
	require.EqualValues(t, 100_000, r.UnknownMicros)

	require.Equal(t, 200, send(proxyAddr, up.URL, "").status)
	r = receiptFor(t, id)
	require.EqualValues(t, 8, r.Sends[1].Send, "numbering continues after the restart")
	raw, err := os.ReadFile(ledger)
	require.NoError(t, err)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		require.True(t, json.Valid([]byte(line)), line)
	}
}

func TestSendBudget_AReloadSharesTheAuthorizationAndNeverGrantsNewAuthority(t *testing.T) {
	up := newModelUpstream(t, 1000, 200, 500)
	ledger := filepath.Join(t.TempDir(), "a.jsonl")
	id := authorizationID("replay")
	first := budgetProxy(t, id, ledger, sendCost, 100_000, 1, "")
	require.Equal(t, 200, send(first, up.URL, "").status)

	// The same authorization configured again, as a reload or a replayed create builds it.
	again := budgetProxy(t, id, ledger, sendCost, 100_000, 1, "")
	require.Equal(t, http.StatusForbidden, send(again, up.URL, "").status)

	// Other terms under the same authorization fence it instead of starting a budget.
	termsID := authorizationID("replay-terms")
	changed := budgetProxy(t, termsID, filepath.Join(t.TempDir(), "b.jsonl"), 10*sendCost, 100_000, 1, "")
	require.Equal(t, 200, send(changed, up.URL, "").status)
	wider := budgetProxy(t, termsID, filepath.Join(t.TempDir(), "b.jsonl"), 100*sendCost, 100_000, 1, "")
	require.Equal(t, http.StatusForbidden, send(wider, up.URL, "").status)
	require.Equal(t, "terms_changed", receiptFor(t, termsID).FenceReason)
	require.EqualValues(t, 2, up.received.Load())
}

func TestSendBudget_TheCallersFenceIsPermanent(t *testing.T) {
	up := newModelUpstream(t, 1000, 200, 500)
	ledger := filepath.Join(t.TempDir(), "a.jsonl")
	id := authorizationID("caller-fence")
	budgetProxy(t, id, ledger, 1_000_000, 100_000, 1, "    fenced: true")
	proxyAddr := budgetProxy(t, id, ledger, 1_000_000, 100_000, 1, "")
	require.Equal(t, http.StatusForbidden, send(proxyAddr, up.URL, "").status)
	r := receiptFor(t, id)
	require.Equal(t, "caller", r.FenceReason)
	require.True(t, r.Quiescent)
	require.Zero(t, up.received.Load())
}

// The crossing settles before the client can see the stream finish: a client
// that starts its next step the moment it reads [DONE], while the upstream
// still holds the connection open, is refused.
func TestSendBudget_TheCrossingSettlesBeforeTheClientReadsDone(t *testing.T) {
	hold := make(chan struct{})
	var received atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // the request content does not matter here
		received.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "data: {\"model\":\"glm-5.3-flash\",\"choices\":[],\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":500,\"prompt_tokens_details\":{\"cached_tokens\":200}}}\n\ndata: [DONE]\n\n")
		w.(http.Flusher).Flush()
		<-hold
	}))
	t.Cleanup(upstream.Close)
	t.Cleanup(func() { close(hold) }) // runs first: the held handler returns before Close waits on it
	id := authorizationID("settle-before-done")
	proxyAddr := budgetProxy(t, id, filepath.Join(t.TempDir(), "a.jsonl"), sendCost, 100_000, 2, "")

	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://%s/api/coding/paas/v4/chat/completions", proxyAddr), strings.NewReader("{}"))
	require.NoError(t, err)
	req.Host = strings.TrimPrefix(upstream.URL, "http://")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)
	for {
		line, err := reader.ReadString('\n')
		require.NoError(t, err)
		if strings.TrimSpace(line) == "data: [DONE]" {
			break
		}
	}
	// The first response's body has not ended, and a slot is free; only the settled crossing refuses.
	require.Equal(t, http.StatusForbidden, send(proxyAddr, upstream.URL, "").status)
	require.EqualValues(t, 1, received.Load())
	require.Equal(t, sendbudget.StateSettled, receiptFor(t, id).Sends[0].State)
}

// A JSON response is held whole and settled before its first byte reaches the client.
func TestSendBudget_AJSONResponseSettlesBeforeItIsReleased(t *testing.T) {
	var received atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // the request content does not matter here
		received.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"model":"glm-5.3-flash","choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":1000,"completion_tokens":500,"prompt_tokens_details":{"cached_tokens":200}}}`)
	}))
	t.Cleanup(upstream.Close)
	id := authorizationID("json-settles")
	proxyAddr := budgetProxy(t, id, filepath.Join(t.TempDir(), "a.jsonl"), sendCost, 100_000, 1, "")

	first := send(proxyAddr, upstream.URL, "")
	require.Equal(t, 200, first.status)
	require.Contains(t, first.body, `"content":"ok"`)
	require.Equal(t, http.StatusForbidden, send(proxyAddr, upstream.URL, "").status)
	r := receiptFor(t, id)
	require.EqualValues(t, sendCost, r.ProvenMicros)
	require.EqualValues(t, 1, r.CrossingSend)
	require.EqualValues(t, 1, received.Load())
}

// The caller's stop fences at once, then certifies the send still outstanding:
// Fence returns only when that send has settled, and the receipt says so.
func TestSendBudget_ACallerFenceCertifiesTheOutstandingSend(t *testing.T) {
	up := newModelUpstream(t, 1000, 200, 500)
	id := authorizationID("caller-close")
	proxyAddr := budgetProxy(t, id, filepath.Join(t.TempDir(), "a.jsonl"), 1_000_000, 100_000, 2, "")

	held := up.gate("held")
	outstanding := make(chan sendResult, 1)
	go func() { outstanding <- send(proxyAddr, up.URL, "held") }()
	require.Equal(t, "held", <-up.arrived)

	type fenced struct {
		receipt sendbudget.Receipt
		found   bool
		err     error
	}
	done := make(chan fenced, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		r, found, err := sendbudget.Fence(ctx, id)
		done <- fenced{r, found, err}
	}()
	require.Eventually(t, func() bool { return receiptFor(t, id).Fenced }, 5*time.Second, 5*time.Millisecond)
	select {
	case <-done:
		t.Fatal("the fence certified quiet while a send was in flight")
	default: // in_flight is 1 until the held send settles, so Fence cannot have returned
	}
	refused := send(proxyAddr, up.URL, "")
	require.Equal(t, http.StatusForbidden, refused.status)
	require.Contains(t, refused.body, `"fence_reason":"caller"`)

	close(held)
	require.Equal(t, 200, (<-outstanding).status)
	got := <-done
	require.True(t, got.found)
	require.NoError(t, got.err)
	require.True(t, got.receipt.Quiescent)
	require.Equal(t, "caller", got.receipt.FenceReason)
	require.Len(t, got.receipt.Sends, 1)
	require.Equal(t, sendbudget.StateSettled, got.receipt.Sends[0].State)
	require.EqualValues(t, sendCost, got.receipt.ProvenMicros)
	require.EqualValues(t, 1, up.received.Load())

	_, found, err := sendbudget.Fence(context.Background(), "no-such-authorization")
	require.False(t, found)
	require.NoError(t, err)
}

// An authorization opened before, whose ledger this host no longer holds,
// never starts a fresh budget: the route stays fenced and nothing leaves.
func TestSendBudget_AContinuedAuthorizationWithoutItsLedgerStaysFenced(t *testing.T) {
	up := newModelUpstream(t, 1000, 200, 500)
	id := authorizationID("ledger-missing")
	ledger := filepath.Join(t.TempDir(), "gone", "a.jsonl")
	proxyAddr := budgetProxy(t, id, ledger, 1_000_000, 100_000, 1, "    ledger_must_exist: true")

	refused := send(proxyAddr, up.URL, "")
	require.Equal(t, http.StatusForbidden, refused.status)
	require.Contains(t, refused.body, `"fence_reason":"ledger_missing"`)
	require.EqualValues(t, 0, up.received.Load())
	_, err := os.Stat(ledger)
	require.ErrorIs(t, err, os.ErrNotExist)
	r := receiptFor(t, id)
	require.True(t, r.Fenced)
	require.True(t, r.Quiescent)
}

// A budgeted host is reached only by metered sends: any other request to it,
// which the proxy would otherwise let carry the credential, is refused.
func TestSendBudget_ABudgetedHostIsReachedOnlyByMeteredSends(t *testing.T) {
	up := newModelUpstream(t, 1000, 200, 500)
	id := authorizationID("guarded-host")
	proxyAddr := budgetProxy(t, id, filepath.Join(t.TempDir(), "a.jsonl"), 1_000_000, 100_000, 1, "")
	request := func(method, path string, header http.Header) sendResult {
		req, err := http.NewRequest(method, "http://"+proxyAddr+path, strings.NewReader("{}"))
		require.NoError(t, err)
		req.Host = strings.TrimPrefix(up.URL, "http://")
		for k, v := range header {
			req.Header[k] = v
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return sendResult{err: err}
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		return sendResult{status: resp.StatusCode, body: string(body), err: err}
	}
	for _, c := range []struct{ method, path, reason string }{
		{http.MethodGet, "/api/coding/paas/v4/models", "unmetered_request"},
		{http.MethodPost, "/api/paas/v4/chat/completions", "unmetered_request"},
		{http.MethodPost, "//api/coding/paas/v4/chat/completions", "unmetered_request"},
	} {
		r := request(c.method, c.path, nil)
		require.NoError(t, r.err)
		require.Equal(t, http.StatusForbidden, r.status, c.path)
		require.Contains(t, r.body, `"reason":"`+c.reason+`"`, c.path)
	}
	ws := request(http.MethodGet, "/api/coding/paas/v4/realtime", http.Header{
		"Connection": {"Upgrade"}, "Upgrade": {"websocket"},
		"Sec-Websocket-Version": {"13"}, "Sec-Websocket-Key": {"dGhlIHNhbXBsZSBub25jZQ=="},
	})
	require.NoError(t, ws.err)
	require.Equal(t, http.StatusForbidden, ws.status)
	require.Contains(t, ws.body, `"reason":"unmetered_transport"`)
	require.EqualValues(t, 0, up.received.Load())
	require.Empty(t, receiptFor(t, id).Sends)
}

// A client that ends its turn on finish_reason cannot see it before the send
// settles: the stream's tail from that chunk on is held until [DONE].
func TestSendBudget_TheTailFromFinishReasonIsHeldUntilTheSendSettles(t *testing.T) {
	gate := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // the request content does not matter here
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		f := w.(http.Flusher)
		_, _ = fmt.Fprint(w, "data: {\"model\":\"glm-5.3-flash\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":null}]}\n\n")
		f.Flush()
		_, _ = fmt.Fprint(w, "data: {\"model\":\"glm-5.3-flash\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n")
		f.Flush()
		<-gate
		_, _ = fmt.Fprint(w, "data: {\"model\":\"glm-5.3-flash\",\"choices\":[],\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":500,\"prompt_tokens_details\":{\"cached_tokens\":200}}}\n\ndata: [DONE]\n\n")
	}))
	t.Cleanup(upstream.Close)
	id := authorizationID("finish-reason-tail")
	proxyAddr := budgetProxy(t, id, filepath.Join(t.TempDir(), "a.jsonl"), sendCost, 100_000, 2, "")

	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://%s/api/coding/paas/v4/chat/completions", proxyAddr), strings.NewReader("{}"))
	require.NoError(t, err)
	req.Host = strings.TrimPrefix(upstream.URL, "http://")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)
	first, err := reader.ReadString('\n')
	require.NoError(t, err)
	require.Contains(t, first, `"content":"ok"`)

	finish := make(chan sendbudget.Receipt, 1)
	go func() {
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				close(finish)
				return
			}
			if strings.Contains(line, "finish_reason\":\"stop") {
				finish <- receiptFor(t, id) // the receipt at the moment the client could end its turn
				return
			}
		}
	}()
	select {
	case <-finish:
		t.Fatal("the client read finish_reason while its send was unsettled")
	case <-time.After(300 * time.Millisecond): // an absence check: a correct proxy never delivers it before the gate opens
	}
	close(gate)
	r, ok := <-finish
	require.True(t, ok)
	require.Equal(t, sendbudget.StateSettled, r.Sends[0].State)
	require.True(t, r.Fenced, "the crossing settled before the client could act on it")
	require.Equal(t, http.StatusForbidden, send(proxyAddr, upstream.URL, "").status)
}

// A stream that breaks after showing usage costs at least that usage, even
// when it exceeds the flat unknown-send charge.
func TestSendBudget_ABrokenStreamCostsAtLeastTheUsageItShowed(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // the request content does not matter here
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "data: {\"model\":\"glm-5.3-flash\",\"choices\":[],\"usage\":{\"prompt_tokens\":100000,\"completion_tokens\":10000}}\n\n")
		w.(http.Flusher).Flush()
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close() // the break is the point
		}
	}))
	t.Cleanup(upstream.Close)
	id := authorizationID("broken-floor")
	proxyAddr := budgetProxy(t, id, filepath.Join(t.TempDir(), "a.jsonl"), 10_000_000, 1_000, 1, "")
	_ = send(proxyAddr, upstream.URL, "") // the relay ends early; the receipt is the result
	require.Eventually(t, func() bool { return receiptFor(t, id).InFlight == 0 }, 5*time.Second, 10*time.Millisecond)
	r := receiptFor(t, id)
	require.Equal(t, sendbudget.StateUnknown, r.Sends[0].State)
	// 100000*1 + 10000*2 = 120000 micro-USD, above the 1000 flat charge.
	require.EqualValues(t, 120_000, r.Sends[0].CostMicros)
}

// A body the upstream codes against the proxy's request cannot be priced: it
// settles as unknown before any of it reaches the client.
func TestSendBudget_ACodedBodySettlesBeforeItIsRelayed(t *testing.T) {
	var asked atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // the request content does not matter here
		asked.Store(r.Header.Get("Accept-Encoding"))
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write([]byte{0x1f, 0x8b})
	}))
	t.Cleanup(upstream.Close)
	id := authorizationID("coded-body")
	proxyAddr := budgetProxy(t, id, filepath.Join(t.TempDir(), "a.jsonl"), 10_000_000, 40_000, 1, "")
	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://%s/api/coding/paas/v4/chat/completions", proxyAddr), strings.NewReader("{}"))
	require.NoError(t, err)
	req.Host = strings.TrimPrefix(upstream.URL, "http://")
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := http.DefaultTransport.RoundTrip(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	r := receiptFor(t, id) // headers are here; the body is not yet read
	require.Equal(t, sendbudget.StateUnknown, r.Sends[0].State)
	require.Equal(t, "unreadable_body", r.Sends[0].Reason)
	require.EqualValues(t, 40_000, r.UnknownMicros)
	require.Equal(t, "identity", asked.Load())
}
