package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aminex123/netsentinel/internal/config"
	"github.com/aminex123/netsentinel/internal/metrics"
	"github.com/aminex123/netsentinel/internal/model"
	"github.com/aminex123/netsentinel/internal/store"
)

type stubStatus struct{}

func (stubStatus) Mode() string       { return "test" }
func (stubStatus) Running() bool      { return false }
func (stubStatus) Warnings() []string { return nil }

func newRemoteTestServer(t *testing.T) (*Server, *store.Store, http.Handler) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.Bind = "0.0.0.0:8080"
	cfg.Server.RequireAuth = true
	cfg.Server.TokenFile = filepath.Join(dir, "api.token")
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(cfg, st, metrics.New(), stubStatus{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return srv, st, srv.Handler()
}

func TestRemoteAuthCSRFAndSSEProtection(t *testing.T) {
	srv, st, h := newRemoteTestServer(t)
	defer st.Close()

	// Seed one incident
	_, err := st.UpsertIncident(context.Background(), model.Incident{
		CorrelationKey: "k1",
		Title:          "Test Incident",
		Severity:       model.SeverityMedium,
		State:          model.StateOpen,
		FirstSeen:      time.Now().UTC(),
		LastSeen:       time.Now().UTC(),
		Count:          1,
	}, 0)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Health endpoints stay accessible without sensitive details
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz expected 200, got %d", rec.Code)
	}

	// 2. Unauthenticated API & SSE must return 401 on non-loopback bind
	for _, path := range []string{"/api/v1/status", "/api/v1/devices", "/api/v1/events", "/api/v1/incidents", "/api/v1/stream"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s expected 401 without auth, got %d", path, rec.Code)
		}
	}

	// 3. Query-string secret must NOT authenticate SSE
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/stream?token="+srv.AuthToken(), nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("SSE with query-string token expected 401, got %d", rec.Code)
	}

	// 4. Create session returns HttpOnly SameSite cookie + csrf_token
	sessReq := httptest.NewRequest(http.MethodPost, "/api/v1/session", strings.NewReader(`{"token":"`+srv.AuthToken()+`"}`))
	sessReq.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, sessReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("session login expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var sessResp struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &sessResp); err != nil || sessResp.CSRFToken == "" {
		t.Fatalf("expected csrf_token in session response")
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected HttpOnly SameSite=Strict cookie, got %+v", cookies)
	}
	sessionCookie := cookies[0]

	// 5. Cookie-authenticated PATCH without CSRF token must return 403
	patchNoCSRF := httptest.NewRequest(http.MethodPatch, "/api/v1/incidents/1", strings.NewReader(`{"state":"acknowledged"}`))
	patchNoCSRF.AddCookie(sessionCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, patchNoCSRF)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without X-CSRF-Token, got %d", rec.Code)
	}

	// 6. Disallowed Origin must return 403
	badOrigin := httptest.NewRequest(http.MethodPatch, "/api/v1/incidents/1", strings.NewReader(`{"state":"acknowledged"}`))
	badOrigin.AddCookie(sessionCookie)
	badOrigin.Header.Set("X-CSRF-Token", sessResp.CSRFToken)
	badOrigin.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, badOrigin)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed Origin, got %d", rec.Code)
	}

	// 7. Valid cookie + CSRF token succeeds
	patchOK := httptest.NewRequest(http.MethodPatch, "/api/v1/incidents/1", strings.NewReader(`{"state":"acknowledged","note":"verified"}`))
	patchOK.AddCookie(sessionCookie)
	patchOK.Header.Set("X-CSRF-Token", sessResp.CSRFToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, patchOK)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid cookie+CSRF, got %d: %s", rec.Code, rec.Body.String())
	}

	// 8. Check security headers present & no wildcard CORS
	if rec.Header().Get("Access-Control-Allow-Origin") == "*" {
		t.Fatal("must not set wildcard CORS header")
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("missing security headers")
	}

	// 9. Pagination clamping (limit > 200 should not error)
	pageReq := httptest.NewRequest(http.MethodGet, "/api/v1/events?limit=99999", nil)
	pageReq.Header.Set("Authorization", "Bearer "+srv.AuthToken())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, pageReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for clamped limit, got %d", rec.Code)
	}
}

func TestSSEBufferOverflowDoesNotBlock(t *testing.T) {
	srv, st, _ := newRemoteTestServer(t)
	defer st.Close()

	ch := make(chan sseMessage, 2)
	srv.sseMu.Lock()
	srv.sseClients[ch] = struct{}{}
	srv.sseMu.Unlock()

	for i := 0; i < 10; i++ {
		srv.Broadcast("event", map[string]int{"i": i})
	}

	srv.sseMu.Lock()
	_, stillPresent := srv.sseClients[ch]
	srv.sseMu.Unlock()
	if stillPresent {
		t.Fatal("expected overflowing SSE client to be evicted")
	}
}
