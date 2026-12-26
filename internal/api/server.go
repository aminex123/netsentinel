package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aminex123/netsentinel/internal/config"
	"github.com/aminex123/netsentinel/internal/detection"
	"github.com/aminex123/netsentinel/internal/metrics"
	"github.com/aminex123/netsentinel/internal/model"
	"github.com/aminex123/netsentinel/internal/report"
	"github.com/aminex123/netsentinel/internal/store"
)

type StatusProvider interface {
	Mode() string
	Running() bool
	Warnings() []string
}

type Server struct {
	cfg       *config.Config
	store     *store.Store
	metrics   *metrics.Metrics
	status    StatusProvider
	rules     []model.RuleInfo
	logger    *slog.Logger
	staticFS  fs.FS
	authToken string
	csrfToken string
	reqSeq    atomic.Uint64

	sseMu      sync.Mutex
	sseClients map[chan sseMessage]struct{}
	sseID      atomic.Uint64
}

type sseMessage struct {
	id   uint64
	kind string
	data []byte
}

func NewServer(
	cfg *config.Config,
	st *store.Store,
	m *metrics.Metrics,
	sp StatusProvider,
	staticFS fs.FS,
	logger *slog.Logger,
) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	token, err := loadOrCreateToken(cfg.Server.TokenFile)
	if err != nil {
		return nil, err
	}
	csrf, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	engine := detection.NewEngine(cfg)
	return &Server{
		cfg:        cfg,
		store:      st,
		metrics:    m,
		status:     sp,
		rules:      engine.ListRules(),
		logger:     logger,
		staticFS:   staticFS,
		authToken:  token,
		csrfToken:  csrf,
		sseClients: make(map[chan sseMessage]struct{}),
	}, nil
}

func (s *Server) AuthToken() string { return s.authToken }

// Broadcast publishes a live event to all connected SSE clients without blocking.
// Clients with overflowing buffers are disconnected so they perform a clean REST resync.
func (s *Server) Broadcast(kind string, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	msg := sseMessage{
		id:   s.sseID.Add(1),
		kind: kind,
		data: raw,
	}
	s.sseMu.Lock()
	defer s.sseMu.Unlock()
	for ch := range s.sseClients {
		select {
		case ch <- msg:
		default:
			close(ch)
			delete(s.sseClients, ch)
		}
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /readyz", s.handleReadyz)

	mux.HandleFunc("GET /api/v1/status", s.handleStatus)
	mux.HandleFunc("GET /api/v1/devices", s.handleListDevices)
	mux.HandleFunc("GET /api/v1/devices/{id}", s.handleGetDevice)
	mux.HandleFunc("GET /api/v1/events", s.handleListEvents)
	mux.HandleFunc("GET /api/v1/incidents", s.handleListIncidents)
	mux.HandleFunc("GET /api/v1/incidents/{id}", s.handleGetIncident)
	mux.HandleFunc("PATCH /api/v1/incidents/{id}", s.handlePatchIncident)
	mux.HandleFunc("GET /api/v1/topology", s.handleTopology)
	mux.HandleFunc("GET /api/v1/stats", s.handleStats)
	mux.HandleFunc("GET /api/v1/rules", s.handleRules)
	mux.HandleFunc("GET /api/v1/stream", s.handleStream)
	mux.HandleFunc("GET /api/v1/export", s.handleExport)
	mux.HandleFunc("POST /api/v1/session", s.handleCreateSession)

	if s.staticFS != nil {
		fileServer := http.FileServer(http.FS(s.staticFS))
		mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				s.writeError(w, r, http.StatusNotFound, "not_found", "API endpoint not found")
				return
			}
			// SPA fallback: serve index.html for unknown client routes
			p := strings.TrimPrefix(filepath.Clean(r.URL.Path), "/")
			if p == "" || p == "." {
				p = "index.html"
			}
			if _, err := fs.Stat(s.staticFS, p); err != nil {
				r2 := r.Clone(r.Context())
				r2.URL.Path = "/"
				fileServer.ServeHTTP(w, r2)
				return
			}
			fileServer.ServeHTTP(w, r)
		})
	}

	return s.securityMiddleware(mux)
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := fmt.Sprintf("req-%d", s.reqSeq.Add(1))
		w.Header().Set("X-Request-ID", reqID)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")

		// Origin check for mutating API requests (never wildcard CORS)
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if origin := r.Header.Get("Origin"); origin != "" && !s.isAllowedOrigin(origin, r.Host) {
				s.writeError(w, r, http.StatusForbidden, "forbidden_origin", "Origin not allowed")
				return
			}
		}

		// Require authentication for non-loopback bindings on /api/v1/* (except /session)
		if strings.HasPrefix(r.URL.Path, "/api/v1/") && r.URL.Path != "/api/v1/session" {
			if !s.cfg.IsLoopbackBind() {
				if !s.isAuthenticated(r) {
					s.writeError(w, r, http.StatusUnauthorized, "unauthorized", "Authentication required")
					return
				}
				// Enforce CSRF token on cookie-authenticated mutating requests
				if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
					if c, err := r.Cookie("netsentinel_session"); err == nil && c.Value != "" && !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
						got := r.Header.Get("X-CSRF-Token")
						if subtle.ConstantTimeCompare([]byte(got), []byte(s.csrfToken)) != 1 {
							s.writeError(w, r, http.StatusForbidden, "csrf_invalid", "Missing or invalid X-CSRF-Token header")
							return
						}
					}
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) isAllowedOrigin(origin, host string) bool {
	if origin == "http://"+host || origin == "https://"+host {
		return true
	}
	for _, allowed := range s.cfg.Server.AllowedOrigins {
		if origin == allowed {
			return true
		}
	}
	return false
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	if c, err := r.Cookie("netsentinel_session"); err == nil && c.Value != "" {
		if subtle.ConstantTimeCompare([]byte(c.Value), []byte(s.authToken)) == 1 {
			return true
		}
	}
	authz := r.Header.Get("Authorization")
	if strings.HasPrefix(authz, "Bearer ") {
		tok := strings.TrimPrefix(authz, "Bearer ")
		if subtle.ConstantTimeCompare([]byte(tok), []byte(s.authToken)) == 1 {
			return true
		}
	}
	return false
}

func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var body struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "bad_request", "Invalid JSON body")
		return
	}
	if subtle.ConstantTimeCompare([]byte(body.Token), []byte(s.authToken)) != 1 {
		s.writeError(w, r, http.StatusUnauthorized, "unauthorized", "Invalid access token")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "netsentinel_session",
		Value:    s.authToken,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "csrf_token": s.csrfToken})
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		s.writeError(w, r, http.StatusServiceUnavailable, "not_ready", "Database unavailable")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	mode := "serve"
	running := false
	var warnings []string
	if s.status != nil {
		mode = s.status.Mode()
		running = s.status.Running()
		warnings = s.status.Warnings()
	}
	if warnings == nil {
		warnings = []string{}
	}
	snap := s.metrics.Snapshot()
	s.writeJSON(w, http.StatusOK, map[string]any{
		"mode":            mode,
		"capture_running": running,
		"interface":       s.cfg.Capture.Interface,
		"sensor_id":       s.cfg.Sensor.ID,
		"sensor_name":     s.cfg.Sensor.Name,
		"promiscuous":     s.cfg.Capture.Promiscuous,
		"snaplen":         s.cfg.Capture.Snaplen,
		"metrics":         snap,
		"warnings":        warnings,
		"db_path":         s.store.Path(),
		"db_size_bytes":   s.store.DBSizeBytes(),
		"privacy": map[string]bool{
			"collect_dns_names":  s.cfg.Privacy.CollectDNSNames,
			"collect_hostnames":  s.cfg.Privacy.CollectHostnames,
			"redact_dns_in_export": s.cfg.Privacy.RedactDNSInExport,
		},
	})
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	search := strings.TrimSpace(q.Get("search"))
	limit := parseIntParam(q.Get("limit"), 50, 1, 200)
	cursor := parseInt64Param(q.Get("cursor"))
	devices, next, err := s.store.ListDevices(r.Context(), search, limit, cursor)
	if err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "db_error", "Failed to list devices")
		return
	}
	if devices == nil {
		devices = []model.Device{}
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"items": devices, "next_cursor": next})
}

func (s *Server) handleGetDevice(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.writeError(w, r, http.StatusBadRequest, "invalid_id", "Invalid device ID")
		return
	}
	dev, err := s.store.GetDevice(r.Context(), id)
	if err != nil {
		s.writeError(w, r, http.StatusNotFound, "not_found", "Device not found")
		return
	}
	s.writeJSON(w, http.StatusOK, dev)
}

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	sev := strings.TrimSpace(q.Get("severity"))
	if sev != "" && !model.ValidSeverity(model.Severity(sev)) {
		s.writeError(w, r, http.StatusBadRequest, "invalid_severity", "Invalid severity filter")
		return
	}
	filter := store.EventFilter{
		Severity: sev,
		RuleID:   strings.TrimSpace(q.Get("rule")),
		From:     strings.TrimSpace(q.Get("from")),
		To:       strings.TrimSpace(q.Get("to")),
		Limit:    parseIntParam(q.Get("limit"), 50, 1, 200),
		Cursor:   parseInt64Param(q.Get("cursor")),
	}
	events, next, err := s.store.ListEvents(r.Context(), filter)
	if err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "db_error", "Failed to list events")
		return
	}
	if events == nil {
		events = []model.DetectionEvent{}
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"items": events, "next_cursor": next})
}

func (s *Server) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state := strings.TrimSpace(q.Get("state"))
	if state != "" && !model.ValidIncidentState(model.IncidentState(state)) {
		s.writeError(w, r, http.StatusBadRequest, "invalid_state", "Invalid state filter")
		return
	}
	sev := strings.TrimSpace(q.Get("severity"))
	if sev != "" && !model.ValidSeverity(model.Severity(sev)) {
		s.writeError(w, r, http.StatusBadRequest, "invalid_severity", "Invalid severity filter")
		return
	}
	limit := parseIntParam(q.Get("limit"), 50, 1, 200)
	cursor := parseInt64Param(q.Get("cursor"))
	items, next, err := s.store.ListIncidents(r.Context(), state, sev, limit, cursor)
	if err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "db_error", "Failed to list incidents")
		return
	}
	if items == nil {
		items = []model.Incident{}
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"items": items, "next_cursor": next})
}

func (s *Server) handleGetIncident(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.writeError(w, r, http.StatusBadRequest, "invalid_id", "Invalid incident ID")
		return
	}
	inc, events, err := s.store.GetIncident(r.Context(), id)
	if err != nil {
		s.writeError(w, r, http.StatusNotFound, "not_found", "Incident not found")
		return
	}
	if events == nil {
		events = []model.DetectionEvent{}
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"incident": inc, "events": events})
}

func (s *Server) handlePatchIncident(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.writeError(w, r, http.StatusBadRequest, "invalid_id", "Invalid incident ID")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var body struct {
		State string `json:"state"`
		Note  string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "bad_request", "Invalid JSON body")
		return
	}
	next := model.IncidentState(strings.TrimSpace(body.State))
	if !model.ValidIncidentState(next) {
		s.writeError(w, r, http.StatusBadRequest, "invalid_state", "State must be open, acknowledged, resolved, or dismissed")
		return
	}
	if len(body.Note) > 500 {
		body.Note = body.Note[:500]
	}
	inc, err := s.store.UpdateIncidentState(r.Context(), id, next, "local-operator", body.Note)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, "transition_failed", err.Error())
		return
	}
	s.Broadcast("incident", inc)
	s.writeJSON(w, http.StatusOK, inc)
}

func (s *Server) handleTopology(w http.ResponseWriter, r *http.Request) {
	gwMap := make(map[string]string, len(s.cfg.Network.TrustedGateways))
	for _, gw := range s.cfg.Network.TrustedGateways {
		gwMap[gw.IP] = gw.MAC
	}
	g, err := s.store.Topology(r.Context(), gwMap)
	if err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "db_error", "Failed to load topology")
		return
	}
	s.writeJSON(w, http.StatusOK, g)
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	st, err := s.store.Stats(r.Context())
	if err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "db_error", "Failed to load stats")
		return
	}
	s.writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleRules(w http.ResponseWriter, _ *http.Request) {
	s.writeJSON(w, http.StatusOK, map[string]any{"items": s.rules})
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	switch format {
	case "json":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\"netsentinel-export.json\"")
		if err := report.WriteJSON(r.Context(), w, s.store); err != nil {
			s.logger.Error("json export failed", "err", err)
		}
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\"netsentinel-events.csv\"")
		if err := report.WriteCSV(r.Context(), w, s.store); err != nil {
			s.logger.Error("csv export failed", "err", err)
		}
	default:
		s.writeError(w, r, http.StatusBadRequest, "invalid_format", "format must be json or csv")
	}
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		s.writeError(w, r, http.StatusInternalServerError, "stream_unsupported", "Streaming unsupported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch := make(chan sseMessage, 64)
	s.sseMu.Lock()
	s.sseClients[ch] = struct{}{}
	s.sseMu.Unlock()
	defer func() {
		s.sseMu.Lock()
		if _, exists := s.sseClients[ch]; exists {
			delete(s.sseClients, ch)
			close(ch)
		}
		s.sseMu.Unlock()
	}()

	_, _ = fmt.Fprintf(w, "event: connected\ndata: {\"resync\":true}\n\n")
	flusher.Flush()

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			_, _ = fmt.Fprintf(w, ": heartbeat %d\n\n", time.Now().UTC().Unix())
			flusher.Flush()
		case msg, open := <-ch:
			if !open {
				_, _ = fmt.Fprintf(w, "event: resync\ndata: {\"reason\":\"buffer_overflow\"}\n\n")
				flusher.Flush()
				return
			}
			_, _ = fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", msg.id, msg.kind, msg.data)
			flusher.Flush()
		}
	}
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	s.writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":       code,
			"message":    message,
			"request_id": w.Header().Get("X-Request-ID"),
		},
	})
}

func parseIntParam(s string, def, min, max int) int {
	if s == "" {
		return def
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}

func parseInt64Param(s string) int64 {
	if s == "" {
		return 0
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

func loadOrCreateToken(path string) (string, error) {
	if path == "" {
		return randomHex(32)
	}
	if raw, err := os.ReadFile(filepath.Clean(path)); err == nil {
		tok := strings.TrimSpace(string(raw))
		if len(tok) >= 32 {
			return tok, nil
		}
	}
	tok, err := randomHex(32)
	if err != nil {
		return "", err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o700)
	}
	_ = os.WriteFile(path, []byte(tok+"\n"), 0o600)
	return tok, nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
