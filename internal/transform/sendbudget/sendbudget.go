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
// A budget's rules name the metered requests. Every other request to a host
// those rules name is refused, as is any request to such a host that the
// proxy cannot read (a tunnel it does not terminate, a WebSocket), so the
// credential reaches the upstream only on a metered send. Put the transform
// after every transform that may refuse a request or set Accept-Encoding.
//
// Token terms reserve a route-wide maximum per send under the account lock.
// The proxy only releases the unused part against a complete usage receipt.
//
// For monetary terms a send settles before the client can read the end of
// its response, and an event stream's tail from its first finish_reason on is
// held until then, so no request that depends on the crossing response is
// admitted; at most max_in_flight sends, the crossing one included, are
// outstanding from that point until the route is quiet. A send whose cost the
// proxy cannot prove (a broken stream, an unreadable body, a 5xx) is charged
// unknown_send_micros, which the caller sets to at least the most one send
// can cost (see Terms).
package sendbudget

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	RequestDigest     string                 `yaml:"request_digest"`
	Tokens            *TokenTerms            `yaml:"tokens"`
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
	rules   []hostmatch.Rule // the metered requests
	hosts   []hostmatch.Rule // every request to a host the rules name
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
	type opening struct {
		b     budgetConfig
		rules []hostmatch.Rule
		hosts []hostmatch.Rule
		terms Terms
	}
	// Validate every budget before opening any, so a refused config writes no ledger.
	var openings []opening
	for i, b := range c.Budgets {
		prefix := fmt.Sprintf("send_budget budgets[%d]", i)
		if !validID(b.Authorization) {
			return nil, fmt.Errorf("%s: authorization must be 1-128 characters of [A-Za-z0-9._:-]", prefix)
		}
		if b.RequestDigest != "" {
			value, err := hex.DecodeString(strings.TrimPrefix(b.RequestDigest, "sha256:"))
			if err != nil || len(value) != sha256.Size || b.RequestDigest != "sha256:"+hex.EncodeToString(value) {
				return nil, fmt.Errorf("%s: request_digest must be a sha256 digest", prefix)
			}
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
		hostOnly := make([]hostmatch.RuleConfig, len(b.Rules))
		for j, r := range b.Rules {
			hostOnly[j] = hostmatch.RuleConfig{Host: r.Host, CIDR: r.CIDR}
		}
		hosts, err := hostmatch.CompileRules(hostOnly, prefix)
		if err != nil {
			return nil, err
		}
		if b.MaxInFlight <= 0 {
			return nil, fmt.Errorf("%s: max_in_flight must be positive", prefix)
		}
		var routeHash string
		if t := b.Tokens; t != nil {
			// Exclusive units also make token configs fail on old proxies,
			// which require a positive monetary limit and model prices.
			if b.LimitMicros != 0 || b.UnknownSendMicros != 0 || b.Models != nil {
				return nil, fmt.Errorf("%s: tokens cannot be combined with monetary terms", prefix)
			}
			if b.MaxInFlight > 64 {
				return nil, fmt.Errorf("%s: max_in_flight exceeds 64 for token reservations", prefix)
			}
			if t.Limit <= 0 || t.Limit > (1<<53)-1 || t.MaxPerSend <= 0 || t.MaxPerSend > 2*maxTokens {
				return nil, fmt.Errorf("%s: tokens requires a positive safe limit and max_per_send up to %d", prefix, 2*maxTokens)
			}
			if t.MaxPerSend > t.Limit {
				return nil, fmt.Errorf("%s: token limit cannot cover even one max_per_send reservation", prefix)
			}
			data, _ := json.Marshal(b.Rules) // RuleConfig contains only strings, slices and booleans.
			routeHash = fmt.Sprintf("%x", sha256.Sum256(data))
		} else {
			if b.LimitMicros <= 0 || b.UnknownSendMicros <= 0 {
				return nil, fmt.Errorf("%s: limit_micros and unknown_send_micros must be positive", prefix)
			}
			if len(b.Models) == 0 {
				return nil, fmt.Errorf("%s: at least one model rate is required", prefix)
			}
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
		terms := Terms{
			RequestDigest: b.RequestDigest, Tokens: b.Tokens, RouteHash: routeHash,
			LimitMicros: b.LimitMicros, UnknownSendMicros: b.UnknownSendMicros,
			MaxInFlight: b.MaxInFlight, Models: models,
		}
		openings = append(openings, opening{b: b, rules: rules, hosts: hosts, terms: terms})
	}
	out := &SendBudget{}
	for _, o := range openings {
		a := openAccount(o.b.Authorization, o.b.Ledger, o.terms, o.b.LedgerMustExist, now)
		if o.b.Fenced {
			_ = a.fence("caller") // the config keeps this fence, so every rebuild applies it again
		}
		out.budgets = append(out.budgets, budget{rules: o.rules, hosts: o.hosts, account: a})
	}
	return out, nil
}

// maxRate caps a rate at 10^9 micro-USD per million tokens ($1,000 per
// million tokens, far above any model's price); with maxTokens it keeps a
// priced response inside int64.
const maxRate = 1_000_000_000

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
	for _, o := range tctx.Upstream {
		if _, ok := o.(*exchange); ok {
			// One send per request: an earlier send_budget entry admitted it.
			return &transform.TransformResult{Action: transform.ActionContinue}, nil
		}
	}
	for _, b := range t.budgets {
		if !hostmatch.MatchAnyRule(b.hosts, req) {
			continue
		}
		a := b.account
		if tctx.Mode != transform.ModeMITM || isWebSocketUpgrade(req) {
			// The proxy cannot see this exchange's requests or usage, so it cannot count them.
			return refuse(tctx, req, a, "unmetered_transport"), nil
		}
		if !hostmatch.MatchAnyRule(b.rules, req) {
			// The credential for this host reaches it only on a metered send.
			return refuse(tctx, req, a, "unmetered_request"), nil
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
		// One send per request: a request to hosts of two budgets is counted by the first.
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
	case resp.StatusCode >= 300 && resp.StatusCode < 500 && ex.account.terms.Tokens == nil:
		ex.settle(StateRefused, resp.StatusCode, "", nil, "upstream_refused")
	case ex.account.terms.Tokens == nil && (resp.StatusCode >= 300 || resp.StatusCode < 200):
		ex.settle(StateUnknown, resp.StatusCode, "", nil, "upstream_error")
	case encoded(resp):
		// A coded body cannot be priced; it settles before any of it reaches the client.
		ex.settle(StateUnknown, resp.StatusCode, "", nil, "unreadable_body")
	default:
		ex.status = resp.StatusCode
		body := transform.RequireBufferedBody(resp.Body)
		m := newMeter(body.StreamingReader(), body, ex, isEventStream(resp))
		// An error body can still report billable work. It can never
		// establish a final token count.
		m.uncertain = resp.StatusCode < 200 || resp.StatusCode >= 300
		resp.Body = transform.NewBufferedBody(m, body.Limit())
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

func (e *exchange) RequestStarted() {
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
// whose request never started upstream is proven free, any other is unknown.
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

func (e *exchange) settle(state string, status int, model string, usage *Usage, reason string) error {
	return e.account.settle(e.send, state, status, model, usage, reason)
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
	tctx.Annotate("authorization", a.id)
	tctx.Annotate("refused", reason)
	a.mu.Lock()
	fields := map[string]any{
		"code":          "MODEL_SEND_BUDGET_REFUSED",
		"reason":        reason,
		"authorization": a.id,
		"fence_reason":  a.reason,
		"policy":        "send_budget",
		"nextStep":      "This sandbox's model spending authorization admits no further request; the caller reads its receipt.",
	}
	if t := a.terms.Tokens; t != nil {
		fields["limit_tokens"] = t.Limit
		if !a.broken {
			fields["spent_tokens"], fields["unknown_tokens"] = a.spent(), a.unknown
			fields["reserved_tokens"] = int64(a.inFlight) * t.MaxPerSend
		}
	} else {
		fields["limit_micros"], fields["spent_micros"], fields["unknown_micros"] = a.terms.LimitMicros, a.spent(), a.unknown
	}
	a.mu.Unlock()
	body, _ := json.Marshal(fields) // String keys with integer and string values always encode.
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
