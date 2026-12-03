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

// meter relays a response body and prices it from the upstream's own usage.
//
// Its ordering is the transform's bound: the send settles before the client
// can see the response finish. An event stream is released whole lines at a
// time after the meter has read them. The send settles from the last usage the
// stream carried (a provider may repeat a running total) when the stream's
// "data: [DONE]" line arrives, before that line is released, or, for a stream
// without one, when the body ends, before the end is released. A JSON body is
// held whole and settled before any of it is released. A body that breaks
// before its end, or ends without usage, settles as unknown.
type meter struct {
	src    io.Reader
	closer io.Closer
	ex     *exchange
	sse    bool

	held   []byte // read from upstream, not yet released
	out    []byte // released to the client
	model  string
	usage  *Usage
	done   bool // the stream sent its terminating [DONE]
	opaque bool // the body cannot be read as text, or a line was too long
	err    error
}

func newMeter(src io.Reader, closer io.Closer, ex *exchange, sse, opaque bool) *meter {
	return &meter{src: src, closer: closer, ex: ex, sse: sse, opaque: opaque}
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
		m.out, m.held = m.held, nil
	case m.sse:
		m.releaseLines()
	case len(m.held) > maxLine:
		m.opaque = true
		m.out, m.held = m.held, nil
	}
	if err == nil {
		return
	}
	switch {
	case m.done:
	case errors.Is(err, io.EOF):
		if !m.opaque && m.sse {
			m.observeLine(m.held)
		} else if !m.opaque {
			m.observeJSON(m.held)
		}
		m.finish("")
	default:
		m.finish("stream_broken")
	}
	m.out, m.held = append(m.out, m.held...), nil
	m.err = err
}

// releaseLines moves every complete line to out after reading it. At the
// stream's [DONE] the usage is final: the send settles, and only then is the
// [DONE] line released.
func (m *meter) releaseLines() {
	end := bytes.LastIndexByte(m.held, '\n')
	if end < 0 {
		if len(m.held) > maxLine {
			m.opaque = true
			m.out, m.held = m.held, nil
		}
		return
	}
	for start := 0; start <= end; {
		next := start + bytes.IndexByte(m.held[start:], '\n')
		m.observeLine(m.held[start:next])
		if m.done {
			m.finish("")
			m.out, m.held = append(m.out, m.held...), nil
			return
		}
		start = next + 1
	}
	m.out = append(m.out, m.held[:end+1]...)
	m.held = append([]byte(nil), m.held[end+1:]...)
}

// finish settles the send from what the body showed.
func (m *meter) finish(broken string) {
	switch {
	case broken != "":
		m.ex.settle(StateUnknown, m.ex.status, m.model, m.usage, broken)
	case m.usage != nil:
		m.ex.settle(StateSettled, m.ex.status, m.model, m.usage, "")
	case m.opaque:
		m.ex.settle(StateUnknown, m.ex.status, m.model, nil, "unreadable_body")
	default:
		m.ex.settle(StateUnknown, m.ex.status, m.model, nil, "no_usage")
	}
}

type chunk struct {
	Model string     `json:"model"`
	Usage *wireUsage `json:"usage"`
}

// wireUsage is the OpenAI-compatible usage object; prompt_tokens includes the
// cached tokens, and completion_tokens includes reasoning.
type wireUsage struct {
	PromptTokens        *int64 `json:"prompt_tokens"`
	CompletionTokens    *int64 `json:"completion_tokens"`
	PromptTokensDetails *struct {
		CachedTokens int64 `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
}

func (m *meter) observeLine(line []byte) {
	line = bytes.TrimSpace(line)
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
	var c chunk
	if json.Unmarshal(data, &c) != nil {
		return
	}
	if c.Model != "" {
		m.model = c.Model
	}
	if u := c.Usage; u != nil && u.PromptTokens != nil && u.CompletionTokens != nil {
		usage := &Usage{Input: *u.PromptTokens, Output: *u.CompletionTokens}
		if u.PromptTokensDetails != nil {
			usage.CachedInput = u.PromptTokensDetails.CachedTokens
		}
		m.usage = usage
	}
}

// snapshot matches a dated suffix a provider adds to a served model id.
var snapshot = regexp.MustCompile(`^(.+)-\d{4,8}$`)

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
