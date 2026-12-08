package transform

import (
	"log/slog"
	"sync"
	"time"
)

// DefaultRefusalRepeatWindow is how long identical refusals collapse into
// one counted line.
const DefaultRefusalRepeatWindow = 10 * time.Second

// maxRepeatRuns bounds the open runs one logger tracks. A refusal past it is
// written on its own line, as without collapsing, so the count stays exact.
const maxRepeatRuns = 4096

// RepeatMsg is the message of the line that counts collapsed refusals.
const RepeatMsg = "request repeated"

// RefusalAuditLogger writes the audit line NewAuditLogger writes for every
// request, except that identical refusals collapse. Two refusals are identical
// when they share method, host, path, refusing transform, its reject_reason
// annotation and status. The first
// refusal of a run is written when it happens; each identical one inside the
// window after it is counted, and the window's end writes one "request
// repeated" line whose repeat field is that count. The "request" lines plus
// the repeat fields are the exact number of refusals. One sandbox's retry loop
// against a refused host therefore writes two lines per window, not one per
// attempt (us1, 7 Dec 2026: one box wrote 1.4M refusal lines in 23 minutes).
type RefusalAuditLogger struct {
	write  AuditFunc
	logger *slog.Logger
	window time.Duration

	mu     sync.Mutex
	runs   map[refusalKey]*refusalRun
	closed bool
}

type refusalKey struct {
	method, host, path, rejectedBy, reason string
	status                                 int
}

type refusalRun struct {
	sni   string
	mode  Mode
	count int
	timer *time.Timer
}

// NewRefusalAuditLogger returns a logger that collapses identical refusals
// seen inside window. Flush writes the counts still open.
func NewRefusalAuditLogger(logger *slog.Logger, window time.Duration) *RefusalAuditLogger {
	return &RefusalAuditLogger{
		write:  NewAuditLogger(logger),
		logger: logger,
		window: window,
		runs:   make(map[refusalKey]*refusalRun),
	}
}

// Audit is the AuditFunc.
func (l *RefusalAuditLogger) Audit(result *PipelineResult) {
	if result.Action != ActionReject || result.Err != nil || result.ClientCanceled {
		l.write(result)
		return
	}
	by, reason := refusingTransform(result)
	key := refusalKey{
		method:     result.Method,
		host:       result.Host,
		path:       result.Path,
		rejectedBy: by,
		reason:     reason,
		status:     result.StatusCode,
	}
	l.mu.Lock()
	if run, ok := l.runs[key]; ok {
		run.count++
		l.mu.Unlock()
		return
	}
	if !l.closed && len(l.runs) < maxRepeatRuns {
		run := &refusalRun{sni: result.SNI, mode: result.Mode}
		run.timer = time.AfterFunc(l.window, func() { l.end(key, run) })
		l.runs[key] = run
	}
	l.mu.Unlock()
	l.write(result)
}

// Flush writes every open run's count and stops collapsing, so refusals after
// it are written one line each. A proxy calls it as it shuts down.
func (l *RefusalAuditLogger) Flush() {
	l.mu.Lock()
	runs := l.runs
	l.runs = make(map[refusalKey]*refusalRun)
	l.closed = true
	l.mu.Unlock()
	for key, run := range runs {
		run.timer.Stop()
		l.writeRepeat(key, run.sni, run.mode, run.count)
	}
}

// end closes a run its window outlived, unless Flush already took it.
func (l *RefusalAuditLogger) end(key refusalKey, run *refusalRun) {
	l.mu.Lock()
	if l.runs[key] != run {
		l.mu.Unlock()
		return
	}
	delete(l.runs, key)
	count := run.count
	l.mu.Unlock()
	l.writeRepeat(key, run.sni, run.mode, count)
}

func (l *RefusalAuditLogger) writeRepeat(key refusalKey, sni string, mode Mode, count int) {
	if count == 0 {
		return
	}
	attrs := []any{
		slog.Group("audit",
			slog.String("host", key.host),
			slog.String("method", key.method),
			slog.String("path", key.path),
			slog.String("sni", sni),
			slog.String("mode", mode.String()),
			slog.String("action", "reject"),
			slog.Int("status_code", key.status),
		),
	}
	if key.rejectedBy != "" {
		attrs = append(attrs, slog.String("rejected_by", key.rejectedBy))
	}
	if key.reason != "" {
		attrs = append(attrs, slog.String("reject_reason", key.reason))
	}
	attrs = append(attrs,
		slog.Int("repeat", count),
		slog.Int64("window_ms", l.window.Milliseconds()),
	)
	l.logger.Warn(RepeatMsg, attrs...)
}

// refusingTransform names the first transform that refused the request and
// the reject_reason it annotated, if any.
func refusingTransform(result *PipelineResult) (name, reason string) {
	for _, tr := range result.RequestTransforms {
		if tr.Action == ActionReject {
			annotated, _ := tr.Annotations["reject_reason"].(string)
			return tr.Name, annotated
		}
	}
	return "", ""
}
