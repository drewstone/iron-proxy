// Package sendbudget admits each billable upstream send against an
// authorization's spending limit, at the one place every send passes.
//
// A sandbox's model credential reaches the upstream only through this proxy,
// so every request that could be billed to it, from any process in the box,
// passes here: a harness's automatic next step, its native child sessions,
// its retries and a restarted harness alike. The transform gives each matched
// request a durable send number before any byte leaves, follows the exchange
// to its end, prices the upstream's own usage at the authorization's rates,
// and fences the authorization once its spend reaches the limit.
//
// The bound it keeps: the settlement that reaches the limit happens before the
// client can read the end of that response, so no request that depends on it
// is admitted, and at most max_in_flight sends, the crossing one included,
// are outstanding from that point until the route is quiet.
package sendbudget

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/ironsh/iron-proxy/internal/hostmatch"
	"github.com/ironsh/iron-proxy/internal/transform"
)

func init() {
	transform.Register("send_budget", factory)
}

type budgetConfig struct {
	Authorization     string                 `yaml:"authorization"`
	Rules             []hostmatch.RuleConfig `yaml:"rules"`
	LimitMicros       int64                  `yaml:"limit_micros"`
	UnknownSendMicros int64                  `yaml:"unknown_send_micros"`
	MaxInFlight       int                    `yaml:"max_in_flight"`
	Models            map[string]Rate        `yaml:"models"`
	Ledger            string                 `yaml:"ledger"`
	// Fenced is the caller's stop: the authorization admits no further send.
	// A fence is permanent; a later config without it does not lift it.
	Fenced bool `yaml:"fenced"`
	// LedgerMustExist says this authorization was opened before, so a missing
	// ledger fences it (ledger_missing) instead of starting a fresh budget.
	LedgerMustExist bool `yaml:"ledger_must_exist"`
}

type config struct {
	Budgets []budgetConfig `yaml:"budgets"`
}

type budget struct {
	rules   []hostmatch.Rule
	account *account
}

// SendBudget is the transform.
type SendBudget struct {
	budgets []budget
}

func factory(node yaml.Node, _ *slog.Logger) (transform.Transformer, error) {
	var c config
	if err := node.Decode(&c); err != nil {
		return nil, fmt.Errorf("parsing send_budget config: %w", err)
	}
	return newFromConfig(c, time.Now)
}

func newFromConfig(c config, now func() time.Time) (*SendBudget, error) {
	if len(c.Budgets) == 0 {
		return nil, errors.New("send_budget: at least one budget is required")
	}
	seen := map[string]bool{}
	out := &SendBudget{}
	for i, b := range c.Budgets {
		prefix := fmt.Sprintf("send_budget budgets[%d]", i)
		if !validID(b.Authorization) {
			return nil, fmt.Errorf("%s: authorization must be 1-128 characters of [A-Za-z0-9._:-]", prefix)
		}
		if seen[b.Authorization] {
			return nil, fmt.Errorf("%s: authorization %q is listed twice", prefix, b.Authorization)
		}
		seen[b.Authorization] = true
		if len(b.Rules) == 0 {
			return nil, fmt.Errorf("%s: at least one rule is required", prefix)
		}
		rules, err := hostmatch.CompileRules(b.Rules, prefix)
		if err != nil {
			return nil, err
		}
		if b.LimitMicros <= 0 || b.UnknownSendMicros <= 0 || b.MaxInFlight <= 0 {
			return nil, fmt.Errorf("%s: limit_micros, unknown_send_micros and max_in_flight must be positive", prefix)
		}
		if len(b.Models) == 0 {
			return nil, fmt.Errorf("%s: at least one model rate is required", prefix)
		}
		models := make(map[string]Rate, len(b.Models))
		for id, rate := range b.Models {
			if id == "" || rate.Input < 0 || rate.CachedInput < 0 || rate.Output < 0 ||
				rate.Input > maxRate || rate.CachedInput > maxRate || rate.Output > maxRate {
				return nil, fmt.Errorf("%s: model %q has an invalid rate", prefix, id)
			}
			models[strings.ToLower(id)] = rate
		}
		if !strings.HasPrefix(b.Ledger, "/") {
			return nil, fmt.Errorf("%s: ledger must be an absolute path", prefix)
		}
		terms := Terms{LimitMicros: b.LimitMicros, UnknownSendMicros: b.UnknownSendMicros, MaxInFlight: b.MaxInFlight, Models: models}
		a := openAccount(b.Authorization, b.Ledger, terms, b.LedgerMustExist, now)
		if b.Fenced {
			_ = a.fence("caller") // the config keeps this fence, so every rebuild applies it again
		}
		out.budgets = append(out.budgets, budget{rules: rules, account: a})
	}
	return out, nil
}

// maxRate caps a rate at 10^12 micro-USD per million tokens ($1M per token),
// which keeps a priced response well inside int64.
const maxRate = 1_000_000_000_000

func validID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._:-", r)) {
			return false
		}
	}
	return true
}

// Name implements transform.Transformer.
func (t *SendBudget) Name() string { return "send_budget" }

// TransformRequest admits a matched request as a send, or refuses it.
func (t *SendBudget) TransformRequest(ctx context.Context, tctx *transform.TransformContext, req *http.Request) (*transform.TransformResult, error) {
	if tctx.TunnelAdmission {
		// The CONNECT carries no request yet; the requests inside it are admitted one by one.
		return &transform.TransformResult{Action: transform.ActionContinue}, nil
	}
	for _, b := range t.budgets {
		if !hostmatch.MatchAnyRule(b.rules, req) {
			continue
		}
		a := b.account
		if tctx.Mode != transform.ModeMITM || isWebSocketUpgrade(req) {
			// The proxy cannot see this exchange's requests or usage, so it cannot count them.
			return refuse(tctx, req, a, "unmetered_transport"), nil
		}
		s, err := a.admit(ctx)
		if err != nil {
			if errors.Is(err, errFenced) {
				return refuse(tctx, req, a, "fenced"), nil
			}
			if ctx.Err() != nil {
				return nil, err
			}
			return refuse(tctx, req, a, "ledger_unavailable"), nil
		}
		tctx.Annotate("authorization", a.id)
		tctx.Annotate("send", s.Send)
		// The meter reads the response as text. Asking for no coding keeps an
		// upstream from compressing a body this proxy would then fail to price.
		req.Header.Set("Accept-Encoding", "identity")
		tctx.Upstream = append(tctx.Upstream, &exchange{account: a, send: s})
		// One send per request: a request matched by two budgets is counted by the first.
		return &transform.TransformResult{Action: transform.ActionContinue}, nil
	}
	return &transform.TransformResult{Action: transform.ActionContinue}, nil
}

// TransformResponse follows an admitted send's response to its end.
func (t *SendBudget) TransformResponse(_ context.Context, tctx *transform.TransformContext, _ *http.Request, resp *http.Response) (*transform.TransformResult, error) {
	var ex *exchange
	for _, o := range tctx.Upstream {
		if e, ok := o.(*exchange); ok {
			ex = e
		}
	}
	if ex == nil {
		return &transform.TransformResult{Action: transform.ActionContinue}, nil
	}
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 500:
		ex.settle(StateRefused, resp.StatusCode, "", nil, "upstream_refused")
	case resp.StatusCode >= 500 || resp.StatusCode < 200:
		ex.settle(StateUnknown, resp.StatusCode, "", nil, "upstream_error")
	default:
		ex.status = resp.StatusCode
		body := transform.RequireBufferedBody(resp.Body)
		m := newMeter(body.StreamingReader(), body, ex, isEventStream(resp), encoded(resp))
		resp.Body = transform.NewBufferedBody(m, 0)
	}
	tctx.Annotate("send", ex.send.Send)
	return &transform.TransformResult{Action: transform.ActionContinue}, nil
}

// exchange is one admitted send as the proxy follows it.
type exchange struct {
	account *account
	send    *SendReceipt
	status  int

	mu    sync.Mutex
	wrote bool
}

func (e *exchange) WroteRequest() {
	e.mu.Lock()
	e.wrote = true
	e.mu.Unlock()
}

func (e *exchange) written() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.wrote
}

// Failed settles a send whose exchange ended without a relayed response: one
// the upstream never received is proven free, one it received is unknown.
func (e *exchange) Failed() { e.end("exchange_failed") }

// Done settles whatever is still open when the handler returns.
func (e *exchange) Done() { e.end("exchange_ended") }

func (e *exchange) end(reason string) {
	if e.written() {
		e.settle(StateUnknown, e.status, "", nil, reason)
		return
	}
	e.settle(StateNotSent, 0, "", nil, "not_written")
}

func (e *exchange) settle(state string, status int, model string, usage *Usage, reason string) {
	e.account.settle(e.send, state, status, model, usage, reason)
}

func isWebSocketUpgrade(req *http.Request) bool {
	return strings.EqualFold(req.Header.Get("Upgrade"), "websocket")
}

func isEventStream(resp *http.Response) bool {
	return strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
}

func encoded(resp *http.Response) bool {
	for _, v := range resp.Header.Values("Content-Encoding") {
		for _, c := range strings.Split(v, ",") {
			if c = strings.TrimSpace(c); c != "" && !strings.EqualFold(c, "identity") {
				return true
			}
		}
	}
	return false
}

// refuse answers a request the authorization does not admit. The proxy sends
// nothing upstream, and 403 is a status OpenAI-compatible clients do not retry.
func refuse(tctx *transform.TransformContext, req *http.Request, a *account, reason string) *transform.TransformResult {
	r := a.receipt()
	tctx.Annotate("authorization", a.id)
	tctx.Annotate("refused", reason)
	body, _ := json.Marshal(map[string]any{ // a map of strings and integers always encodes
		"code":           "MODEL_SEND_BUDGET_REFUSED",
		"reason":         reason,
		"authorization":  a.id,
		"limit_micros":   r.Terms.LimitMicros,
		"spent_micros":   r.ProvenMicros + r.UnknownMicros,
		"unknown_micros": r.UnknownMicros,
		"fence_reason":   r.FenceReason,
		"policy":         "send_budget",
		"nextStep":       "This sandbox's model spending authorization admits no further request; the caller reads its receipt.",
	})
	return &transform.TransformResult{
		Action: transform.ActionReject,
		Response: &http.Response{
			StatusCode:    http.StatusForbidden,
			Status:        "403 Forbidden",
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        http.Header{"Content-Type": {"application/json"}},
			Body:          transform.NewBufferedBodyFromBytes(body),
			ContentLength: int64(len(body)),
			Request:       req,
		},
	}
}

// Receipts returns every authorization this process has opened.
func Receipts() []Receipt {
	registryMu.Lock()
	accounts := make([]*account, 0, len(registry))
	for _, a := range registry {
		accounts = append(accounts, a)
	}
	registryMu.Unlock()
	out := make([]Receipt, 0, len(accounts))
	for _, a := range accounts {
		out = append(out, a.receipt())
	}
	return out
}
