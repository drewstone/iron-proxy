package sendbudget

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Send states. A send is in flight from admission until it settles into one of
// the other four, and it settles exactly once.
const (
	StateInFlight = "in_flight"
	// StateNotSent: the proxy never wrote the whole request upstream, so the
	// upstream had nothing it could bill.
	StateNotSent = "not_sent"
	// StateRefused: the upstream answered 3xx or 4xx, a refusal it does not bill.
	StateRefused = "refused"
	// StateSettled: the response carried the upstream's own usage, priced
	// with the authorization's rates.
	StateSettled = "settled"
	// StateUnknown: the request reached the upstream and its cost is not
	// proven (no usage, a 5xx, a broken stream, an unpriced model, or a proxy
	// restart). It keeps the authorization's unknown-send liability.
	StateUnknown = "unknown"
)

// Rate is a model's price in micro-USD per million tokens.
type Rate struct {
	Input       int64 `json:"input" yaml:"input"`
	CachedInput int64 `json:"cached_input" yaml:"cached_input"`
	Output      int64 `json:"output" yaml:"output"`
}

// TokenTerms authorize newly presented input plus completion (including
// reasoning). MaxPerSend must cover every valid request on every metered
// route, including one for which no usage can be recovered.
type TokenTerms struct {
	Limit      int64 `json:"limit" yaml:"limit"`
	MaxPerSend int64 `json:"max_per_send" yaml:"max_per_send"`
}

// Terms are what an authorization allows. They are fixed when its ledger
// opens: a later config naming the same authorization with other terms
// fences it instead of granting new authority.
//
// UnknownSendMicros is the liability of a send whose cost the proxy cannot
// prove. The limit bounds real spend only when it is at least the most one
// send can cost on the route (a full context priced at the input rate plus a
// full answer at the output rate): an unknown send is charged the larger of
// it and the cost of the usage the response had already shown.
type Terms struct {
	// The issuer can bind the public request, including its selected plan.
	// Omission preserves the identity of existing ledgers.
	RequestDigest     string          `json:"request_digest,omitempty"`
	Tokens            *TokenTerms     `json:"tokens,omitempty"`
	RouteHash         string          `json:"route_hash,omitempty"`
	LimitMicros       int64           `json:"limit_micros,omitempty"`
	UnknownSendMicros int64           `json:"unknown_send_micros,omitempty"`
	MaxInFlight       int             `json:"max_in_flight"`
	Models            map[string]Rate `json:"models,omitempty"`
}

func (t Terms) equal(o Terms) bool {
	a, _ := json.Marshal(t) // Terms contains only plain JSON data.
	b, _ := json.Marshal(o) // As above.
	return string(a) == string(b)
}

// Usage is the upstream's own token count for one response.
type Usage struct {
	Input       int64 `json:"input"`
	CachedInput int64 `json:"cached_input"`
	Output      int64 `json:"output"`
}

// record is one ledger line. The ledger is append-only JSON lines, fsynced
// line by line, so a send is durable before its bytes leave the proxy.
type record struct {
	ChargedTokens int64  `json:"charged_tokens,omitempty"`
	Type          string `json:"type"`
	Authorization string `json:"authorization,omitempty"`
	Terms         *Terms `json:"terms,omitempty"`
	Send          int64  `json:"send,omitempty"`
	State         string `json:"state,omitempty"`
	Status        int    `json:"status,omitempty"`
	Model         string `json:"model,omitempty"`
	Usage         *Usage `json:"usage,omitempty"`
	CostMicros    int64  `json:"cost_micros,omitempty"`
	Reason        string `json:"reason,omitempty"`
	At            string `json:"at"`
}

// SendReceipt is one physical send as the issuer knows it.
type SendReceipt struct {
	overrun       *record // highest observed violation while a stream is still open
	ChargedTokens int64   `json:"charged_tokens,omitempty"`
	Send          int64   `json:"send"`
	State         string  `json:"state"`
	AdmittedAt    string  `json:"admitted_at"`
	SettledAt     string  `json:"settled_at,omitempty"`
	Status        int     `json:"status,omitempty"`
	Model         string  `json:"model,omitempty"`
	Usage         *Usage  `json:"usage,omitempty"`
	CostMicros    int64   `json:"cost_micros"`
	Reason        string  `json:"reason,omitempty"`
}

// TokenTotals keeps reserved liability distinct from settled amounts. The
// fields are all present, including zeroes, only for a readable token ledger.
type TokenTotals struct {
	ProvenTokens   int64 `json:"proven_tokens"`
	UnknownTokens  int64 `json:"unknown_tokens"`
	ReservedTokens int64 `json:"reserved_tokens"`
}

// Receipt is an authorization's ledger: every send it admitted and what each
// one is known to have cost. Quiescent is true once the authorization is
// fenced and no send is in flight, so no further billable send can start.
type Receipt struct {
	*TokenTotals
	Authorization string        `json:"authorization"`
	Terms         Terms         `json:"terms"`
	ProvenMicros  int64         `json:"proven_micros"`
	UnknownMicros int64         `json:"unknown_micros"`
	Fenced        bool          `json:"fenced"`
	FenceReason   string        `json:"fence_reason,omitempty"`
	CrossingSend  int64         `json:"crossing_send,omitempty"`
	InFlight      int           `json:"in_flight"`
	Quiescent     bool          `json:"quiescent"`
	Sends         []SendReceipt `json:"sends"`
}

// account is one authorization's live state. Every pipeline built from a
// config that names the authorization shares it, so a reload neither resets
// its counts nor loses the sends still in flight under the old pipeline.
type account struct {
	id         string
	terms      Terms
	ledgerPath string
	now        func() time.Time

	mu       sync.Mutex
	changed  chan struct{} // closed and replaced on every state change
	ledger   *os.File
	next     int64
	sends    map[int64]*SendReceipt
	inFlight int
	// Amounts use exactly one unit for the life of this account.
	proven   int64
	exceeded int64 // first send to disprove the authorized maximum
	unknown  int64
	fenced   bool
	reason   string
	crossing int64
	// fenceRecorded is false while a fence the ledger should hold is not yet written.
	fenceRecorded bool
	// broken is set once a ledger write fails: the file may end in a partial
	// line, so nothing more is written after it and no send is admitted.
	broken bool
}

var (
	registryMu sync.Mutex
	registry   = map[string]*account{}
)

// errLedgerMissing fences an authorization whose ledger had to exist already.
var errLedgerMissing = errors.New("ledger_missing")

// openAccount returns the process's account for id, opening its ledger on
// first use. A ledger it cannot read, one written under other terms, or a
// missing ledger that mustExist says was opened before, fences the account:
// the route refuses every send instead of starting a fresh budget.
func openAccount(id, ledgerPath string, terms Terms, mustExist bool, now func() time.Time) *account {
	registryMu.Lock()
	defer registryMu.Unlock()
	if a, ok := registry[id]; ok {
		if !a.terms.equal(terms) || a.ledgerPath != ledgerPath {
			_ = a.fence("terms_changed") // the fence holds in memory; the restarted process refuses the changed terms again
		}
		return a
	}
	a := &account{id: id, terms: terms, ledgerPath: ledgerPath, now: now, changed: make(chan struct{}), next: 1, sends: map[int64]*SendReceipt{}}
	if err := a.load(ledgerPath, mustExist); err != nil {
		a.fenced, a.fenceRecorded = true, true
		a.broken = true
		a.reason = "ledger_unavailable: " + err.Error()
		if errors.Is(err, errLedgerMissing) {
			a.reason = errLedgerMissing.Error()
		}
		// A send replayed from a ledger this process cannot trust is in
		// nobody's flight: it is charged as unknown and the account is quiet.
		for _, s := range a.sends {
			if s.State == StateInFlight {
				r := &record{State: StateUnknown, CostMicros: a.terms.UnknownSendMicros, Reason: "ledger_unreadable"}
				if t := a.terms.Tokens; t != nil {
					t.chargeRecord(s, r)
				}
				a.applySettle(s, r)
			}
		}
		a.inFlight = 0
	}
	registry[id] = a
	return a
}

// load replays the ledger, or starts one. A send admitted before a restart and
// never settled may have reached the upstream, so it settles as unknown. A
// torn final line is the last write, which failed, and nothing was written
// after it (see broken). A torn admission never released its request; a torn
// settlement leaves its send unsettled, so it settles as unknown here; a torn
// fence is fenced again by the replayed spend or by the caller. The ledger is
// held under an exclusive lock, so a second process cannot write it too.
func (a *account) load(path string, mustExist bool) error {
	// Read the locked descriptor. Another process may still be appending
	// as this one starts, then exit between an unlocked read and lockFile.
	flags := os.O_RDWR | os.O_APPEND
	if !mustExist {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		flags |= os.O_CREATE
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if mustExist && errors.Is(err, os.ErrNotExist) {
		return errLedgerMissing
	}
	if err != nil {
		return err
	}
	if err := lockFile(f); err != nil {
		_ = f.Close() // the lock error is the one returned
		return fmt.Errorf("ledger is held by another process: %w", err)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		_ = f.Close() // report the read error
		return err
	}
	complete := bytes.LastIndexByte(data, '\n') + 1
	if complete < len(data) {
		if err := f.Truncate(int64(complete)); err != nil {
			_ = f.Close() // the truncate error is the one returned
			return err
		}
	}
	a.ledger = f
	opened := false
	for _, line := range bytes.Split(data[:complete], []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var r record
		if err := json.Unmarshal(line, &r); err != nil {
			return fmt.Errorf("ledger line: %w", err)
		}
		switch r.Type {
		case "open":
			if opened || r.Authorization != a.id || r.Terms == nil || !r.Terms.equal(a.terms) {
				return errors.New("ledger belongs to other terms")
			}
			opened = true
		case "admit":
			if a.terms.Tokens != nil && (!opened || a.fenced || r.Send != a.next || !a.canReserve()) {
				return fmt.Errorf("ledger admission %d has no reservation", r.Send)
			}
			if _, seen := a.sends[r.Send]; seen || r.Send <= 0 {
				return fmt.Errorf("ledger admits send %d twice", r.Send)
			}
			a.sends[r.Send] = &SendReceipt{Send: r.Send, State: StateInFlight, AdmittedAt: r.At}
			a.inFlight++
			if r.Send >= a.next {
				a.next = r.Send + 1
			}
		case "overrun":
			s, t := a.sends[r.Send], a.terms.Tokens
			if s == nil || s.State != StateInFlight || t == nil {
				return fmt.Errorf("ledger violation %d has no outstanding reservation", r.Send)
			}
			// Earlier entries with both counters carried just usage.
			if r.ChargedTokens == 0 {
				r.ChargedTokens = t.charge(StateSettled, r.Usage)
			}
			if !r.validFloor() || r.ChargedTokens <= s.liability(t) {
				return fmt.Errorf("ledger violation %d has no increased liability", r.Send)
			}
			a.applyOverrun(s, &r)
		case "settle":
			s := a.sends[r.Send]
			if s == nil || s.State != StateInFlight {
				return fmt.Errorf("ledger settles send %d it never admitted", r.Send)
			}
			if t := a.terms.Tokens; t != nil && (!t.validRecord(&r) || r.CostMicros != 0 ||
				s.overrun != nil && r.ChargedTokens < s.overrun.ChargedTokens ||
				r.ChargedTokens > t.MaxPerSend && r.Usage == nil &&
					(s.overrun == nil || s.overrun.Reason != r.Reason || s.overrun.ChargedTokens != r.ChargedTokens)) {
				return fmt.Errorf("ledger settlement %d has invalid token usage", r.Send)
			}
			a.applySettle(s, &r)
			a.inFlight--
		case "fence":
			a.fenced, a.reason, a.fenceRecorded = true, r.Reason, true
			if r.Send > 0 {
				a.crossing = r.Send
			}
		default:
			return fmt.Errorf("ledger record type %q", r.Type)
		}
	}
	if !opened {
		if mustExist && a.terms.Tokens != nil {
			return errLedgerMissing
		}
		if len(a.sends) > 0 || a.fenced {
			return errors.New("ledger has no open record")
		}
		if err := a.appendRecord(&record{Type: "open", Authorization: a.id, Terms: &a.terms}); err != nil {
			return err
		}
	}
	if a.terms.Tokens != nil {
		// A file sync alone need not persist a newly created directory entry.
		dir, err := os.Open(filepath.Dir(path))
		if err != nil {
			return err
		}
		err = dir.Sync()
		if closeErr := dir.Close(); err != nil || closeErr != nil {
			return errors.Join(err, closeErr)
		}
	}
	// An interrupted token admission could also be a failed write of an
	// observed overrun. Its last durable amount is a floor. Do not use the
	// apparent remainder to authorize new work, even after another restart.
	if a.terms.Tokens != nil && a.inFlight != 0 && !a.fenced {
		reason := "interrupted_admission"
		if a.exceeded != 0 {
			reason = "token_bound_exceeded"
		}
		if err := a.fenceLocked(reason, a.exceeded); err != nil {
			return err
		}
	}
	for _, s := range a.sortedSends() {
		if s.State == StateInFlight {
			if err := a.settleLocked(s, StateUnknown, 0, "", nil, "proxy_restarted"); err != nil {
				return err
			}
		}
	}
	if a.terms.Tokens != nil {
		a.checkLimit(0)
	}
	return nil
}

// appendRecord stamps r and writes it durably. After a failed write the
// ledger may end in a partial line, so it takes no further record: a replay
// drops that torn line, and nothing valid follows it.
func (a *account) appendRecord(r *record) error {
	r.At = a.now().UTC().Format(time.RFC3339Nano)
	if a.ledger == nil {
		return errors.New("no ledger")
	}
	if a.broken {
		return errors.New("ledger write failed earlier")
	}
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if _, err := a.ledger.Write(append(line, '\n')); err != nil {
		a.broken = true
		return err
	}
	if err := a.ledger.Sync(); err != nil {
		a.broken = true
		return err
	}
	return nil
}

func (a *account) spent() int64 { return a.proven + a.unknown }

// maxTokens bounds a priced token count. With rates at most maxRate, each of
// the three terms of a price stays below 10^18, so their sum fits an int64.
const maxTokens = 1_000_000_000

func (a *account) signal() {
	close(a.changed)
	a.changed = make(chan struct{})
}

// errFenced is the admission outcome the transform turns into a refusal.
var errFenced = errors.New("fenced")

// canReserve runs under the account lock, also during ledger replay.
// Outstanding sends each own their full liability until settlement.
func (a *account) canReserve() bool {
	t := a.terms.Tokens
	if a.inFlight >= a.terms.MaxInFlight || a.exceeded != 0 {
		return false
	}
	return t == nil || int64(a.inFlight) < (t.Limit-a.spent())/t.MaxPerSend
}

// checkLimit only fences permanently when even releasing all outstanding
// reservations for free would leave too little for the next send.
func (a *account) checkLimit(send int64) {
	if a.fenced {
		return
	}
	if t := a.terms.Tokens; t != nil {
		switch {
		case a.exceeded != 0:
			_ = a.fenceLocked("token_bound_exceeded", a.exceeded) // replay re-derives the violation
		case t.Limit-a.spent() < t.MaxPerSend:
			_ = a.fenceLocked("token_limit", 0) // replay re-checks the remaining headroom
		}
	} else if a.spent() >= a.terms.LimitMicros {
		_ = a.fenceLocked("limit", send) // replay fences again at the limit
	}
}

// admit reserves the next send, or reports why none may start. It waits for an
// in-flight slot until ctx ends. The admission is durable before it returns.
func (a *account) admit(ctx context.Context) (*SendReceipt, error) {
	for {
		a.mu.Lock()
		a.checkLimit(0)
		if a.fenced {
			a.mu.Unlock()
			return nil, errFenced
		}
		if a.broken {
			a.mu.Unlock()
			return nil, errors.New("ledger: an earlier write failed")
		}
		if a.canReserve() {
			r := &record{Type: "admit", Send: a.next}
			// A failed write still burns the number: the line may have
			// reached the file, and a replay must never see one send twice.
			a.next++
			if err := a.appendRecord(r); err != nil {
				a.mu.Unlock()
				return nil, fmt.Errorf("ledger: %w", err)
			}
			s := &SendReceipt{Send: r.Send, State: StateInFlight, AdmittedAt: r.At}
			a.sends[s.Send] = s
			a.inFlight++
			a.mu.Unlock()
			return s, nil
		}
		wait := a.changed
		a.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (s *SendReceipt) liability(t *TokenTerms) int64 {
	if s.overrun != nil {
		return s.overrun.ChargedTokens
	}
	return t.MaxPerSend
}

// A partial count establishes a floor, never a complete usage split.
func (r *record) validFloor() bool {
	if r.Usage != nil {
		return r.Usage.valid() && r.ChargedTokens == r.Usage.Input-r.Usage.CachedInput+r.Usage.Output
	}
	return (r.Reason == "input_floor" || r.Reason == "output_floor") &&
		r.ChargedTokens > 0 && r.ChargedTokens <= maxTokens
}

// An overrun stays in flight until settlement. Persist each increase
// before releasing the bytes that reported it.
func (a *account) observeOverrun(s *SendReceipt, floor *record) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.State != StateInFlight || a.broken {
		return errors.New("token liability cannot be recorded")
	}
	if floor.ChargedTokens <= s.liability(a.terms.Tokens) {
		return nil
	}
	floor.Type, floor.Send = "overrun", s.Send
	if err := a.appendRecord(floor); err != nil {
		a.signal()
		return err
	}
	a.applyOverrun(s, floor)
	a.checkLimit(s.Send)
	return nil
}

func (a *account) applyOverrun(s *SendReceipt, floor *record) {
	s.overrun = floor
	if a.exceeded == 0 {
		a.exceeded = s.Send
	}
}

func (t TokenTerms) chargeRecord(s *SendReceipt, r *record) {
	if prior := s.overrun; prior != nil && t.charge(StateSettled, r.Usage) < prior.ChargedTokens {
		r.State, r.Usage, r.ChargedTokens = StateUnknown, prior.Usage, prior.ChargedTokens
		if prior.Usage == nil {
			r.Reason = prior.Reason
		}
		return
	}
	if r.State == StateSettled && !r.Usage.valid() {
		r.State, r.Reason = StateUnknown, "invalid_usage"
	}
	r.ChargedTokens = t.charge(r.State, r.Usage)
}

// settle records how a send ended. The first settlement wins.
func (a *account) settle(s *SendReceipt, state string, status int, model string, usage *Usage, reason string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.State != StateInFlight {
		return nil
	}
	return a.settleLocked(s, state, status, model, usage, reason)
}

func (a *account) settleLocked(s *SendReceipt, state string, status int, model string, usage *Usage, reason string) error {
	r := &record{Type: "settle", Send: s.Send, State: state, Status: status, Model: model, Usage: usage, Reason: reason}
	if t := a.terms.Tokens; t != nil {
		t.chargeRecord(s, r)
	} else if state == StateSettled {
		cost, ok := a.price(model, usage)
		if ok {
			r.CostMicros = cost
		} else {
			r.State, r.Reason = StateUnknown, "unpriced_model"
		}
	}
	if r.State == StateUnknown && a.terms.Tokens == nil {
		// The usage a broken response had already shown is a floor on its cost.
		r.CostMicros = a.terms.UnknownSendMicros
		if cost, ok := a.price(model, usage); ok && cost > r.CostMicros {
			r.CostMicros = cost
		}
	}
	// A failed write makes this ledger unavailable. Recovery will find
	// either the full settlement or the outstanding admission.
	err := a.appendRecord(r)
	a.applySettle(s, r)
	a.inFlight--
	a.checkLimit(s.Send)
	a.signal()
	return err
}

func (a *account) applySettle(s *SendReceipt, r *record) {
	s.State, s.SettledAt, s.Status, s.Model, s.Usage, s.CostMicros, s.Reason =
		r.State, r.At, r.Status, r.Model, r.Usage, r.CostMicros, r.Reason
	s.overrun = nil
	amount := r.CostMicros
	if t := a.terms.Tokens; t != nil {
		amount, s.ChargedTokens = r.ChargedTokens, r.ChargedTokens
		if amount > t.MaxPerSend && a.exceeded == 0 {
			a.exceeded = s.Send
		}
	}
	if r.State == StateUnknown {
		a.unknown += amount
	} else {
		a.proven += amount
	}
}

// price returns a response's cost at the authorization's rates, rounded up.
// A model is priced by its exact id or, for a served snapshot such as
// glm-5.3-flash-250930, by the id it extends with a dated suffix.
func (a *account) price(model string, usage *Usage) (int64, bool) {
	if !usage.valid() {
		return 0, false
	}
	rate, ok := rateFor(a.terms.Models, model)
	if !ok {
		return 0, false
	}
	units := (usage.Input-usage.CachedInput)*rate.Input + usage.CachedInput*rate.CachedInput + usage.Output*rate.Output
	return (units + 999_999) / 1_000_000, true
}

// fence stops the account admitting sends. It reports a fence the open ledger
// could not record, retrying the write of an earlier unrecorded one.
func (a *account) fence(reason string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.fenced {
		return a.fenceLocked(reason, 0)
	}
	if !a.fenceRecorded {
		if err := a.appendRecord(&record{Type: "fence", Reason: a.reason, Send: a.crossing}); err != nil {
			return err
		}
		a.fenceRecorded = true
	}
	return nil
}

// fenceLocked fences the account in memory at once and records the fence. A
// limit fence whose line is lost fences again at the next admission after a
// restart, because the replayed spend still reaches the limit; a caller's
// fence that is not recorded is reported, so the caller can fence again.
func (a *account) fenceLocked(reason string, crossing int64) error {
	a.fenced, a.reason, a.crossing = true, reason, crossing
	err := a.appendRecord(&record{Type: "fence", Reason: reason, Send: crossing})
	a.fenceRecorded = err == nil
	a.signal()
	return err
}

// Fence is the caller's stop for an authorization this process holds: it
// admits no further send, durably, and Fence then waits until no send is in
// flight or ctx ends. found is false when no config of this process named
// the authorization; err reports a fence the ledger could not record.
func Fence(ctx context.Context, id string) (r Receipt, found bool, err error) {
	registryMu.Lock()
	a := registry[id]
	registryMu.Unlock()
	if a == nil {
		return Receipt{}, false, nil
	}
	err = a.fence("caller")
	for {
		a.mu.Lock()
		quiet, wait := a.inFlight == 0, a.changed
		a.mu.Unlock()
		if quiet {
			break
		}
		select {
		case <-wait:
		case <-ctx.Done():
			return a.receipt(), true, err
		}
	}
	return a.receipt(), true, err
}

func (a *account) sortedSends() []*SendReceipt {
	out := make([]*SendReceipt, 0, len(a.sends))
	for _, s := range a.sends {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Send < out[j].Send })
	return out
}

// receipt snapshots the account.
func (a *account) receipt() Receipt {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := Receipt{
		Authorization: a.id, Terms: a.terms,
		Fenced: a.fenced, FenceReason: a.reason, CrossingSend: a.crossing, InFlight: a.inFlight,
		Quiescent: a.fenced && a.inFlight == 0, Sends: []SendReceipt{},
	}
	if a.broken {
		// The config alone cannot attest to a ledger that failed validation.
		r.Terms.RequestDigest = ""
	}
	r.Terms.Models = maps.Clone(a.terms.Models)
	if t := a.terms.Tokens; t != nil {
		detached := *t
		r.Terms.Tokens = &detached
		if a.broken {
			// A missing, contested or partially written ledger cannot
			// certify a balance or prove another writer is quiescent.
			r.Quiescent = false
		} else {
			r.TokenTotals = &TokenTotals{ProvenTokens: a.proven, UnknownTokens: a.unknown, ReservedTokens: int64(a.inFlight) * t.MaxPerSend}
		}
	} else {
		r.ProvenMicros, r.UnknownMicros = a.proven, a.unknown
	}
	for _, s := range a.sortedSends() {
		send := *s
		send.overrun = nil
		if s.Usage != nil {
			detached := *s.Usage
			send.Usage = &detached
		}
		r.Sends = append(r.Sends, send)
	}
	return r
}
