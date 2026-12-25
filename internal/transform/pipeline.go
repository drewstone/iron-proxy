package transform

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
)

// AuditFunc is called after every request completes with the full pipeline result.
type AuditFunc func(result *PipelineResult)

// BodyLimits holds the global max body sizes for request and response buffering.
type BodyLimits struct {
	MaxRequestBodyBytes  int64
	MaxResponseBodyBytes int64
}

// Pipeline executes a sequence of transforms on requests and responses.
type Pipeline struct {
	transforms []Transformer
	bodyLimits BodyLimits
	onComplete AuditFunc
	logger     *slog.Logger
}

// NewPipeline creates a Pipeline from the given transforms.
func NewPipeline(transforms []Transformer, bodyLimits BodyLimits, logger *slog.Logger) *Pipeline {
	return &Pipeline{
		transforms: transforms,
		bodyLimits: bodyLimits,
		logger:     logger,
	}
}

// SetAuditFunc registers a callback that fires after every request completes.
func (p *Pipeline) SetAuditFunc(f AuditFunc) {
	p.onComplete = f
}

// ProcessRequest runs all request transforms in order. Returns a non-nil
// *http.Response if the pipeline short-circuits the request (ActionReject or
// ActionStub). Callers can use ShortCircuitAction(traces) to tell which.
// Returns an error if any transform fails, which the caller should treat as 502.
// The traces slice is appended to with each transform's result.
func (p *Pipeline) ProcessRequest(ctx context.Context, tctx *TransformContext, req *http.Request, traces *[]TransformTrace) (*http.Response, error) {
	for _, t := range p.transforms {
		start := time.Now()
		result, err := t.TransformRequest(ctx, tctx, req)
		dur := time.Since(start)

		// Reset body for the next transform.
		RequireBufferedBody(req.Body).Reset()

		trace := TransformTrace{
			Name:        t.Name(),
			Duration:    dur,
			Annotations: tctx.DrainAnnotations(),
		}

		if err != nil {
			trace.Err = err
			*traces = append(*traces, trace)
			return nil, fmt.Errorf("transform %s request: %w", t.Name(), err)
		}

		trace.Action = result.Action
		*traces = append(*traces, trace)

		if result.Action == ActionReject || result.Action == ActionStub {
			if result.Response != nil {
				return result.Response, nil
			}
			return forbiddenResponse(req, t.Name()), nil
		}
	}
	return nil, nil
}

// ProcessResponse runs all response transforms in order (same order as request).
// Returns a replacement *http.Response if any transform short-circuits
// (ActionReject or ActionStub). Returns an error if any transform fails.
func (p *Pipeline) ProcessResponse(ctx context.Context, tctx *TransformContext, req *http.Request, resp *http.Response, traces *[]TransformTrace) (*http.Response, error) {
	for _, t := range p.transforms {
		start := time.Now()
		result, err := t.TransformResponse(ctx, tctx, req, resp)
		dur := time.Since(start)

		// Reset bodies for the next transform.
		RequireBufferedBody(req.Body).Reset()
		RequireBufferedBody(resp.Body).Reset()

		trace := TransformTrace{
			Name:        t.Name(),
			Duration:    dur,
			Annotations: tctx.DrainAnnotations(),
		}

		if err != nil {
			trace.Err = err
			*traces = append(*traces, trace)
			return nil, fmt.Errorf("transform %s response: %w", t.Name(), err)
		}

		trace.Action = result.Action
		*traces = append(*traces, trace)

		if result.Action == ActionReject || result.Action == ActionStub {
			if result.Response != nil {
				return result.Response, nil
			}
			return forbiddenResponse(req, t.Name()), nil
		}
	}
	return resp, nil
}

// EmitAudit calls the registered audit callback if one is set.
func (p *Pipeline) EmitAudit(result *PipelineResult) {
	if p.onComplete != nil {
		p.onComplete(result)
	}
}

// RejectReasonHeader carries a refusal's machine-readable code, and
// RejectMessageHeader its one plain sentence: the refused host (never a path,
// query or credential) and why it was refused.
const (
	RejectReasonHeader  = "X-Egress-Reject-Reason"
	RejectMessageHeader = "X-Egress-Reject-Message"
)

// forbiddenResponse names the refused host and the refusing transform, the
// same pair the audit line records as host and rejected_by, so the sandbox
// sees the cause in-band instead of a 403 identical to an upstream one.
func forbiddenResponse(req *http.Request, policy string) *http.Response {
	host := refusedHost(req)
	code, nextStep := "EGRESS_REQUEST_REFUSED", "The "+policy+" policy refused this request; box.egress.denials() lists every refusal."
	message := "This sandbox's egress " + policy + " policy refused this request (" + code + "); box.egress.denials() lists every refusal"
	if policy == "allowlist" {
		code, nextStep = "EGRESS_DOMAIN_NOT_ALLOWED", "Add "+host+" to egressPolicy.allowDomains (box.egress.update); a listed host is refused only for a method or path outside its rule."
		message = host + " is not on this sandbox's egress allowlist (" + code + "); its owner can add it with: tangle sandbox egress <sandbox> --allow-domain " + host
	}
	return refusal(req, host, policy, code, nextStep, message)
}

// OutsideRuleResponse is the allowlist's refusal of a request to a host one of
// its rules lists, for a method and path no rule admits. Allowing the host
// would change nothing, so it says the request is outside the host's rule.
func OutsideRuleResponse(req *http.Request) *http.Response {
	host := refusedHost(req)
	code := "EGRESS_REQUEST_REFUSED"
	return refusal(req, host, "allowlist", code,
		"The allowlist admits "+host+" only for the methods and paths its rule names; box.egress.denials() lists this refusal.",
		host+" is on this sandbox's egress allowlist, but this method and path are outside its rule ("+code+")")
}

// EndedLoginResponse refuses a request whose login has ended and cannot be
// renewed. It is a 400 with the message where model clients read one: Codex
// repeats a 401, 403 or 409 before it stops, and Grok and Kimi show a person
// only error.message.
func EndedLoginResponse(req *http.Request, message string) *http.Response {
	const code = "STORED_LOGIN_ENDED"
	return refusalWith(req, http.StatusBadRequest, code, message, map[string]any{
		"error": map[string]string{"type": "login_ended", "code": code, "message": message},
	})
}

func refusedHost(req *http.Request) string {
	if h, _, err := net.SplitHostPort(req.Host); err == nil {
		return h
	}
	return req.Host
}

func refusal(req *http.Request, host, policy, code, nextStep, message string) *http.Response {
	return refusalWith(req, http.StatusForbidden, code, message, map[string]string{"code": code, "host": host, "policy": policy, "nextStep": nextStep})
}

func refusalWith(req *http.Request, status int, code, message string, content any) *http.Response {
	body, _ := json.Marshal(content)
	// A CONNECT refusal's body reaches no client: these headers, and the status
	// line the tunnel writes from the message, are what clients show.
	header := http.Header{"Content-Type": {"application/json"}}
	header.Set(RejectReasonHeader, code)
	header.Set(RejectMessageHeader, message)
	return &http.Response{
		StatusCode:    status,
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        header,
		Body:          io.NopCloser(strings.NewReader(string(body))),
		Request:       req,
		ContentLength: int64(len(body)),
	}
}

// AuditFunc returns the registered audit callback, or nil.
func (p *Pipeline) AuditFunc() AuditFunc {
	return p.onComplete
}

// BodyLimits returns the global body size limits.
func (p *Pipeline) BodyLimits() BodyLimits {
	return p.bodyLimits
}

// Empty returns true if the pipeline has no transforms.
func (p *Pipeline) Empty() bool {
	return len(p.transforms) == 0
}

// Close closes any transforms that implement io.Closer (e.g. to stop background
// goroutines or release connections). Should be called when a pipeline is being
// replaced.
func (p *Pipeline) Close() error {
	var firstErr error
	for _, t := range p.transforms {
		if c, ok := t.(io.Closer); ok {
			if err := c.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// Names returns the names of all transforms in the pipeline, for logging.
func (p *Pipeline) Names() string {
	names := make([]string, len(p.transforms))
	for i, t := range p.transforms {
		names[i] = t.Name()
	}
	return strings.Join(names, " → ")
}
