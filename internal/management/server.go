// Package management provides iron-proxy's authenticated operator HTTP API.
package management

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
)

// ReloadFunc rebuilds the running pipeline from the on-disk config. ctx is
// the server's process-scoped context (configured via Options.Ctx) so a
// reload survives an HTTP client disconnect: a partially-applied swap of
// pipeline, MCP, and postgres listeners would leave the proxy in a
// half-reloaded state. Returning a *ValidationError signals that the
// supplied config could not be parsed or built; the server maps that to
// HTTP 422.
type ReloadFunc func(context.Context) error

// ValidationError marks an error as the result of bad on-disk configuration
// rather than an internal failure. Reload handlers translate this to a 422.
type ValidationError struct{ Err error }

// Error returns the wrapped error message.
func (e *ValidationError) Error() string { return e.Err.Error() }

// Unwrap exposes the underlying error to errors.Is / errors.As.
func (e *ValidationError) Unwrap() error { return e.Err }

// errorResponse is the JSON body sent for any non-2xx response.
type errorResponse struct {
	Error string `json:"error"`
}

// statusResponse is the JSON body sent for successful operations.
type statusResponse struct {
	Status string `json:"status"`
}

// Options configures Server.
type Options struct {
	Addr   string
	APIKey string
	// Reload rebuilds the pipeline from the on-disk config. Standalone mode
	// only; nil disables /v1/reload (managed proxies have no file to re-read).
	Reload ReloadFunc
	// Status returns a JSON-encodable snapshot of the applied control-plane
	// state. Managed mode only; nil disables /v1/status.
	Status func() any
	// SyncNow requests an immediate control-plane sync. Managed mode only;
	// nil disables /v1/sync.
	SyncNow func()
	// SendBudgets returns every send-budget receipt the process holds; nil
	// disables /v1/send-budgets.
	SendBudgets func() any
	// FenceSendBudget is the caller's stop for one authorization: it fences
	// it, waits until no send is in flight or ctx ends, and returns its
	// receipt. found is false for an authorization the process does not hold;
	// err reports a fence its ledger could not record.
	FenceSendBudget func(ctx context.Context, authorization string) (receipt any, found bool, err error)
	Logger          *slog.Logger

	// Ctx is the process-scoped context passed to Reload. It must outlive
	// individual HTTP requests so a client disconnect cannot abort a reload
	// after pipeline/MCP have been swapped but before postgres listeners
	// have been recycled. If nil, context.Background() is used.
	Ctx context.Context
}

// Server serves the management API.
type Server struct {
	server  *http.Server
	apiKey  string
	reload  ReloadFunc
	status  func() any
	syncNow func()
	budgets func() any
	fence   func(context.Context, string) (any, bool, error)
	logger  *slog.Logger
	ctx     context.Context
}

// New creates a Server bound to opts.Addr. The caller starts it with
// ListenAndServe and stops it with Shutdown.
func New(opts Options) *Server {
	mux := http.NewServeMux()
	ctx := opts.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	s := &Server{
		apiKey:  opts.APIKey,
		reload:  opts.Reload,
		status:  opts.Status,
		syncNow: opts.SyncNow,
		budgets: opts.SendBudgets,
		fence:   opts.FenceSendBudget,
		logger:  opts.Logger,
		ctx:     ctx,
	}
	mux.HandleFunc("/v1/reload", s.handleReload)
	mux.HandleFunc("/v1/status", s.handleStatus)
	mux.HandleFunc("/v1/sync", s.handleSync)
	mux.HandleFunc("/v1/send-budgets", s.handleSendBudgets)
	mux.HandleFunc("/v1/send-budgets/fence", s.handleFenceSendBudget)
	s.server = &http.Server{
		Addr:    opts.Addr,
		Handler: mux,
	}
	return s
}

// ListenAndServe starts the server. It blocks until the server is shut down.
func (s *Server) ListenAndServe() error {
	ln, err := net.Listen("tcp", s.server.Addr)
	if err != nil {
		return err
	}
	s.logger.Info("management server starting", slog.String("addr", ln.Addr().String()))
	return s.server.Serve(ln)
}

// Shutdown gracefully stops the server.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.server.Shutdown(ctx)
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(r) {
		writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "unauthorized"})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, errorResponse{Error: "method not allowed"})
		return
	}
	if s.reload == nil {
		writeJSON(w, http.StatusNotFound, errorResponse{Error: "reload is unavailable in managed mode"})
		return
	}

	// Use the server-scoped context, not r.Context(): reload mutates
	// process-wide state and must not be cut short by a client disconnect.
	err := s.reload(s.ctx)
	if err == nil {
		s.logger.Info("management reload succeeded")
		writeJSON(w, http.StatusOK, statusResponse{Status: "ok"})
		return
	}

	var vErr *ValidationError
	if errors.As(err, &vErr) {
		s.logger.Warn("management reload rejected invalid config", slog.String("error", vErr.Error()))
		writeJSON(w, http.StatusUnprocessableEntity, errorResponse{Error: vErr.Error()})
		return
	}

	s.logger.Error("management reload failed", slog.String("error", err.Error()))
	writeJSON(w, http.StatusInternalServerError, errorResponse{Error: "internal error"})
}

// handleStatus serves the applied control-plane state (managed mode).
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(r) {
		writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "unauthorized"})
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSON(w, http.StatusMethodNotAllowed, errorResponse{Error: "method not allowed"})
		return
	}
	if s.status == nil {
		writeJSON(w, http.StatusNotFound, errorResponse{Error: "status is unavailable in standalone mode"})
		return
	}
	writeJSON(w, http.StatusOK, s.status())
}

// handleSync requests an immediate control-plane sync (managed mode). The
// sync itself is asynchronous: callers poll /v1/status to observe the
// applied result.
func (s *Server) handleSync(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(r) {
		writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "unauthorized"})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, errorResponse{Error: "method not allowed"})
		return
	}
	if s.syncNow == nil {
		writeJSON(w, http.StatusNotFound, errorResponse{Error: "sync is unavailable in standalone mode"})
		return
	}
	s.syncNow()
	writeJSON(w, http.StatusAccepted, statusResponse{Status: "sync requested"})
}

// handleSendBudgets serves every send-budget receipt the process holds.
func (s *Server) handleSendBudgets(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(r) {
		writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "unauthorized"})
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSON(w, http.StatusMethodNotAllowed, errorResponse{Error: "method not allowed"})
		return
	}
	if s.budgets == nil {
		writeJSON(w, http.StatusNotFound, errorResponse{Error: "send budgets are unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"budgets": s.budgets()})
}

// maxFenceWait bounds how long one fence call waits for in-flight sends.
const maxFenceWait = 60 * time.Second

type fenceRequest struct {
	Authorization string `json:"authorization"`
	WaitMS        int64  `json:"wait_ms"`
}

// handleFenceSendBudget fences one authorization and answers with its
// receipt once no send is in flight, or when the requested wait ends; the
// receipt's quiescent field says which. A fence the ledger could not record
// answers 503 with the receipt, and the caller fences again.
func (s *Server) handleFenceSendBudget(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(r) {
		writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "unauthorized"})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, errorResponse{Error: "method not allowed"})
		return
	}
	if s.fence == nil {
		writeJSON(w, http.StatusNotFound, errorResponse{Error: "send budgets are unavailable"})
		return
	}
	var req fenceRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.Authorization == "" || req.WaitMS < 0 {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: "body must be {\"authorization\": <id>, \"wait_ms\": <non-negative>}"})
		return
	}
	wait := min(time.Duration(req.WaitMS)*time.Millisecond, maxFenceWait)
	ctx, cancel := context.WithTimeout(r.Context(), wait)
	defer cancel()
	receipt, found, err := s.fence(ctx, req.Authorization)
	switch {
	case !found:
		writeJSON(w, http.StatusNotFound, errorResponse{Error: "no such authorization"})
	case err != nil:
		s.logger.Error("send budget fence not recorded", slog.String("authorization", req.Authorization), slog.String("error", err.Error()))
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "fence not recorded", "receipt": receipt})
	default:
		writeJSON(w, http.StatusOK, receipt)
	}
}

func (s *Server) authorize(r *http.Request) bool {
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, prefix) {
		return false
	}
	got := []byte(strings.TrimPrefix(h, prefix))
	want := []byte(s.apiKey)
	return subtle.ConstantTimeCompare(got, want) == 1
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
