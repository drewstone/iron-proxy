package sendbudget

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
)

// maxLine bounds one event-stream line and one JSON body the meter parses.
// Larger input passes through unparsed and its send settles as unknown.
const maxLine = 4 << 20

func (u *Usage) valid() bool {
	return u != nil && u.Input >= 0 && u.Output >= 0 && u.Input <= maxTokens && u.Output <= maxTokens && u.CachedInput >= 0 && u.CachedInput <= u.Input
}

// Only the upstream's reported cache hits get credit. A missing split
// charges the whole prompt. An incomplete exchange retains at least its
// full reservation, including on replay.
func (t TokenTerms) charge(state string, u *Usage) int64 {
	if state == StateNotSent {
		return 0
	}
	var n int64
	if u.valid() {
		n = u.Input - u.CachedInput + u.Output
	}
	if state == StateUnknown {
		return max(n, t.MaxPerSend)
	}
	return n
}

func (t TokenTerms) validRecord(r *record) bool {
	switch r.State {
	case StateSettled:
		if !r.Usage.valid() || r.Status < 200 || r.Status >= 300 {
			return false
		}
	case StateNotSent:
		if r.Status != 0 || r.Usage != nil {
			return false
		}
	case StateUnknown:
		if r.Usage == nil && r.ChargedTokens > t.MaxPerSend {
			return r.validFloor()
		}
	default:
		return false
	}
	return r.ChargedTokens == t.charge(r.State, r.Usage)
}

// meter relays a response body and prices it from the upstream's own usage.
//
// Its ordering is the transform's bound: the send settles before the client
// can see the response finish. An event stream is released whole lines at a
// time after the meter has read them, and from the first chunk that carries a
// finish_reason on, its tail is held: the send settles from the last usage the
// stream carried (a provider may repeat a running total) at the stream's
// "data: [DONE]" line, or at the end of a stream without one, and only then is
// the tail released. A JSON body is held whole and settled before any of it is
// released. A body that breaks before its end, or ends without usage, settles
// as unknown; so does one the meter cannot read (a line or body over maxLine),
// at the moment it finds that out, before it releases the bytes it holds.
type meter struct {
	src    io.Reader
	closer io.Closer
	ex     *exchange
	sse    bool

	held       []byte // read from upstream, not yet released
	scanned    int    // bytes of held already observed, whole lines only
	out        []byte // released to the client
	model      string
	usage      *Usage
	finishing  bool // a chunk carried a finish_reason: hold the tail
	done       bool // the stream sent its terminating [DONE]
	uncertain  bool // a stream error cannot be cleared by a later usage chunk
	finalUsage bool // the last complete chunk supplied a matching token total
	opaque     bool // a line or body was too long to read; the send has settled
	err        error

	// Cumulative floors include partial reports. Never add counters
	// from different chunks to invent a terminal split.
	promptFloor, freshFloor, outputFloor int64
}

func newMeter(src io.Reader, closer io.Closer, ex *exchange, sse bool) *meter {
	return &meter{src: src, closer: closer, ex: ex, sse: sse}
}

func (m *meter) Read(p []byte) (int, error) {
	for len(m.out) == 0 {
		if m.err != nil {
			return 0, m.err
		}
		m.fill()
	}
	n := copy(p, m.out)
	m.out = m.out[n:]
	return n, nil
}

func (m *meter) Close() error { return m.closer.Close() }

// fill reads once from upstream and moves whatever it may release to out.
func (m *meter) fill() {
	buf := make([]byte, 32*1024)
	n, err := m.src.Read(buf)
	m.held = append(m.held, buf[:n]...)
	switch {
	case m.opaque || m.done:
		m.release(len(m.held))
	case m.sse:
		m.releaseLines()
	case len(m.held) > maxLine:
		m.giveUp()
	}
	if err == nil || m.err != nil {
		return
	}
	switch {
	case m.done || m.opaque:
	case errors.Is(err, io.EOF):
		if m.sse {
			m.observeLine(m.held[m.scanned:])
		} else {
			m.observeJSON(m.held)
		}
		if m.err != nil {
			return
		}
		m.finish("")
	default:
		m.finish("stream_broken")
	}
	if m.err == nil {
		m.release(len(m.held))
		m.err = err
	}
}

// releaseLines observes each complete line it has not yet read and releases
// it, until a finish_reason starts the held tail. At the stream's [DONE] the
// usage is final: the send settles, and only then is the tail released.
func (m *meter) releaseLines() {
	for {
		nl := bytes.IndexByte(m.held[m.scanned:], '\n')
		if nl < 0 {
			break
		}
		end := m.scanned + nl
		m.observeLine(m.held[m.scanned:end])
		if m.err != nil {
			return
		}
		m.scanned = end + 1
		if m.done {
			m.finish("")
			m.release(len(m.held))
			return
		}
		if !m.finishing {
			m.release(m.scanned)
		}
	}
	if len(m.held) > maxLine {
		m.giveUp()
	}
}

// giveUp settles a body the meter cannot read before releasing what it holds.
func (m *meter) giveUp() {
	m.opaque = true
	m.finish("unreadable_body")
	m.release(len(m.held))
}

// release moves the first n held bytes to out.
func (m *meter) release(n int) {
	if m.err != nil {
		return
	}
	m.out = append(m.out, m.held[:n]...)
	m.held = append([]byte(nil), m.held[n:]...)
	m.scanned = max(m.scanned-n, 0)
}

// finish settles the send from what the body showed.
func (m *meter) finish(reason string) {
	state := StateUnknown
	switch {
	case reason != "":
	case m.ex.account.terms.Tokens != nil && (m.uncertain || (!m.done && m.sse) || !m.finalUsage):
		reason = "unconfirmed_usage"
	case m.usage != nil:
		state = StateSettled
	default:
		reason = "no_usage"
	}
	if err := m.ex.settle(state, m.ex.status, m.model, m.usage, reason); err != nil {
		m.err = errMeterWrite
	}
}

// Do not return filesystem details to a client or relay bytes whose charge
// could not be made durable.
var errMeterWrite = errors.New("model usage could not be recorded")

type chunk struct {
	Error   json.RawMessage `json:"error"`
	Model   string          `json:"model"`
	Usage   *wireUsage      `json:"usage"`
	Choices []struct {
		FinishReason *string `json:"finish_reason"`
	} `json:"choices"`
}

// wireUsage is the OpenAI-compatible usage object; prompt_tokens includes the
// cached tokens, and completion_tokens includes reasoning.
type wireUsage struct {
	TotalTokens         json.RawMessage `json:"total_tokens"`
	PromptTokens        *int64          `json:"prompt_tokens"`
	CompletionTokens    *int64          `json:"completion_tokens"`
	PromptTokensDetails *struct {
		CachedTokens int64 `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
}

func (m *meter) observeLine(line []byte) {
	line = bytes.TrimSpace(line)
	if event, ok := bytes.CutPrefix(line, []byte("event:")); ok && bytes.Equal(bytes.TrimSpace(event), []byte("error")) {
		m.uncertain = true
	}
	data, ok := bytes.CutPrefix(line, []byte("data:"))
	if !ok {
		return
	}
	data = bytes.TrimSpace(data)
	if bytes.Equal(data, []byte("[DONE]")) {
		m.done = true
		return
	}
	m.observeJSON(data)
}

func (m *meter) observeJSON(data []byte) {
	m.finalUsage = false
	var c chunk
	if json.Unmarshal(data, &c) != nil {
		m.uncertain = true
		return
	}
	// Some compatible endpoints send an error envelope inside HTTP 200.
	// Its usage is evidence of work, never proof that the count is final.
	if len(c.Error) > 0 && !bytes.Equal(c.Error, []byte("null")) {
		m.uncertain = true
	}
	if c.Model != "" {
		m.model = c.Model
	}
	for _, choice := range c.Choices {
		if choice.FinishReason != nil && *choice.FinishReason != "" {
			m.finishing = true
			if *choice.FinishReason == "error" {
				m.uncertain = true
			}
		}
	}
	u := c.Usage
	if u == nil {
		return
	}
	t := m.ex.account.terms.Tokens
	if t != nil {
		// Even when a total grows, a component may have regressed.
		in, out, cache := u.PromptTokens, u.CompletionTokens, u.cached()
		inputOK := in != nil && *in <= maxTokens && cache >= 0 && cache <= *in
		outputOK := out != nil && *out >= 0 && *out <= maxTokens
		if inputOK {
			m.observeCounter(&m.promptFloor, *in)
			m.observeCounter(&m.freshFloor, *in-cache)
		}
		if outputOK {
			m.observeCounter(&m.outputFloor, *out)
		}
		if !inputOK || !outputOK {
			if (in != nil && !inputOK) || (out != nil && !outputOK) {
				m.uncertain = true
			}
			// One valid counter may exceed the maximum on its own.
			if outputOK {
				m.observeFloor(&record{ChargedTokens: *out, Reason: "output_floor"})
			} else if inputOK {
				m.observeFloor(&record{ChargedTokens: *in - cache, Reason: "input_floor"})
			}
			return
		}
	} else if u.PromptTokens == nil || u.CompletionTokens == nil {
		return
	}
	usage := &Usage{Input: *u.PromptTokens, Output: *u.CompletionTokens, CachedInput: u.cached()}
	if t != nil {
		n := t.charge(StateSettled, usage)
		m.observeFloor(&record{ChargedTokens: n, Usage: usage})
		var total *int64
		m.finalUsage = json.Unmarshal(u.TotalTokens, &total) == nil && total != nil && *total == usage.Input+usage.Output
		if t.charge(StateSettled, m.usage) > n {
			// Do not release a reservation against a regressing usage snapshot.
			m.uncertain = true
			return
		}
	}
	m.usage = usage
}

func (u *wireUsage) cached() int64 {
	if u.PromptTokensDetails == nil {
		return 0
	}
	return u.PromptTokensDetails.CachedTokens
}

func (m *meter) observeCounter(floor *int64, n int64) {
	if n < *floor {
		m.uncertain = true
		return
	}
	*floor = n
}

func (m *meter) observeFloor(r *record) {
	if r.ChargedTokens > m.ex.account.terms.Tokens.MaxPerSend {
		if err := m.ex.account.observeOverrun(m.ex.send, r); err != nil {
			m.err = errMeterWrite
		}
	}
}

// snapshot matches a dated suffix a provider adds to a served model id, such
// as glm-5.3-flash-250930 or gpt-4o-2024-08-06.
var snapshot = regexp.MustCompile(`^(.+?)-(\d{4,8}|\d{4}-\d{2}-\d{2})$`)

func rateFor(models map[string]Rate, model string) (Rate, bool) {
	id := strings.ToLower(strings.TrimSpace(model))
	if r, ok := models[id]; ok {
		return r, true
	}
	if m := snapshot.FindStringSubmatch(id); m != nil {
		r, ok := models[m[1]]
		return r, ok
	}
	return Rate{}, false
}
