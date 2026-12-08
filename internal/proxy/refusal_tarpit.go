package proxy

import (
	"context"
	"sync"
	"time"
)

// Refusal tarpit defaults: past 10 identical refused CONNECTs in 10 s, each
// further one is answered 1 s late, at most 32 at once. A client retrying in a
// tight loop then makes about one attempt a second instead of a thousand.
const (
	defaultTarpitWindow = 10 * time.Second
	defaultTarpitAfter  = 10
	defaultTarpitDelay  = time.Second
	defaultTarpitSlots  = 32
	maxTarpitTargets    = 4096
)

// refusalTarpit delays the answer to a CONNECT the pipeline already refused
// when the same target and status were refused more than `after` times inside
// `window`. It holds an answer `delay` long, never more than `slots` answers
// at once (past that it answers at once), and lets go early when the client
// leaves or the proxy shuts down. It only times the answer: the decision is
// the pipeline's, and an allowed CONNECT never reaches it.
type refusalTarpit struct {
	window time.Duration
	after  int
	delay  time.Duration
	slots  chan struct{}

	mu   sync.Mutex
	runs map[tarpitKey]*tarpitRun
}

type tarpitKey struct {
	target string
	status int
}

type tarpitRun struct {
	start time.Time
	count int
}

// newConnectTarpit builds the proxy's CONNECT tarpit from its options.
func newConnectTarpit(delay time.Duration, after int) *refusalTarpit {
	if delay < 0 {
		return nil
	}
	if delay == 0 {
		delay = defaultTarpitDelay
	}
	if after <= 0 {
		after = defaultTarpitAfter
	}
	return newRefusalTarpit(defaultTarpitWindow, after, delay, defaultTarpitSlots)
}

func newRefusalTarpit(window time.Duration, after int, delay time.Duration, slots int) *refusalTarpit {
	return &refusalTarpit{
		window: window,
		after:  after,
		delay:  delay,
		slots:  make(chan struct{}, slots),
		runs:   make(map[tarpitKey]*tarpitRun),
	}
}

// hold blocks while this refusal is tarpitted and reports whether it was. It
// returns early when ctx ends (the client left) or stop closes (shutdown).
func (t *refusalTarpit) hold(ctx context.Context, stop <-chan struct{}, target string, status int) bool {
	if t == nil || t.delay <= 0 {
		return false
	}
	if !t.repeated(tarpitKey{target: target, status: status}, time.Now()) {
		return false
	}
	select {
	case t.slots <- struct{}{}:
	default:
		return false
	}
	defer func() { <-t.slots }()
	timer := time.NewTimer(t.delay)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	case <-stop:
	}
	return true
}

// repeated counts one refusal and reports whether its run passed `after`.
func (t *refusalTarpit) repeated(key tarpitKey, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	run, ok := t.runs[key]
	if ok && now.Sub(run.start) >= t.window {
		ok = false
	}
	if !ok {
		if len(t.runs) >= maxTarpitTargets {
			for k, r := range t.runs {
				if now.Sub(r.start) >= t.window {
					delete(t.runs, k)
				}
			}
			if len(t.runs) >= maxTarpitTargets {
				return false
			}
		}
		run = &tarpitRun{start: now}
		t.runs[key] = run
	}
	run.count++
	return run.count > t.after
}
