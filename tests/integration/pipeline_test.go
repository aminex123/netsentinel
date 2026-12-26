package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aminex123/netsentinel/internal/api"
	"github.com/aminex123/netsentinel/internal/capture"
	"github.com/aminex123/netsentinel/internal/config"
	"github.com/aminex123/netsentinel/internal/detection"
	"github.com/aminex123/netsentinel/internal/fixtures"
	"github.com/aminex123/netsentinel/internal/metrics"
	"github.com/aminex123/netsentinel/internal/model"
	"github.com/aminex123/netsentinel/internal/pipeline"
	"github.com/aminex123/netsentinel/internal/report"
	"github.com/aminex123/netsentinel/internal/store"
)

func replayFixture(t *testing.T, fixtureName string, cfg *config.Config) (*store.Store, *metrics.Metrics) {
	t.Helper()
	dir := t.TempDir()
	if _, err := fixtures.GenerateAll(dir); err != nil {
		t.Fatalf("generate fixtures: %v", err)
	}
	dbPath := filepath.Join(dir, "test.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	src, err := capture.OpenPCAP(filepath.Join(dir, fixtureName))
	if err != nil {
		t.Fatalf("open pcap: %v", err)
	}
	defer src.Close()

	m := metrics.New()
	p := pipeline.New(cfg, src, st, m, nil, "offline", true, nil)
	if err := p.Run(context.Background()); err != nil {
		t.Fatalf("pipeline run: %v", err)
	}
	return st, m
}

func testConfig() *config.Config {
	cfg := config.Default()
	cfg.Network.ExpectedCIDRs = []string{"192.0.2.0/24"}
	cfg.Network.TrustedGateways = []config.TrustedGateway{{IP: "192.0.2.1", MAC: "00:53:00:00:00:01"}}
	cfg.Network.TrustedDHCPServers = []string{"192.0.2.1"}
	cfg.Network.HAPairs = []config.HAPair{{IP: "192.0.2.254", MACs: []string{"00:00:5e:00:01:01", "02:00:5e:00:01:02"}}}
	if err := cfg.Validate(); err != nil {
		panic(err)
	}
	return cfg
}

func TestNormalARPNoFalsePositives(t *testing.T) {
	st, _ := replayFixture(t, "normal_arp.pcap", testConfig())
	defer st.Close()

	incs, _, err := st.ListIncidents(context.Background(), "", "", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(incs) != 0 {
		t.Fatalf("expected 0 incidents for normal_arp.pcap, got %d: %+v", len(incs), incs)
	}
}

func TestRetryAndUnexpectedSubnetScenario(t *testing.T) {
	st, _ := replayFixture(t, "arp_retry_and_subnet.pcap", testConfig())
	defer st.Close()

	events, _, err := st.ListEvents(context.Background(), store.EventFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	ruleCounts := map[string]int{}
	for _, ev := range events {
		ruleCounts[ev.RuleID]++
	}
	if ruleCounts[detection.RuleARPRetry] == 0 {
		t.Fatalf("expected ARP_RETRY event, got %v", ruleCounts)
	}
	if ruleCounts[detection.RuleUnexpectedSubnet] == 0 {
		t.Fatalf("expected UNEXPECTED_SUBNET event, got %v", ruleCounts)
	}
	if ruleCounts[detection.RuleGatewayMACChange] != 0 {
		t.Fatalf("did not expect GATEWAY_MAC_CHANGE on normal gateway reply")
	}
}

func TestConflictAndGatewayChangeCorrelation(t *testing.T) {
	st, _ := replayFixture(t, "arp_conflict_and_gateway.pcap", testConfig())
	defer st.Close()

	events, _, err := st.ListEvents(context.Background(), store.EventFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, ev := range events {
		seen[ev.RuleID] = true
	}
	for _, want := range []string{
		detection.RuleGatewayMACChange,
		detection.RuleARPBindingChange,
		detection.RuleARPMACMismatch,
		detection.RuleIPConflict,
	} {
		if !seen[want] {
			t.Fatalf("expected rule %s to fire, saw %v", want, seen)
		}
	}
}

func TestDHCPTrustedAndUntrusted(t *testing.T) {
	st, _ := replayFixture(t, "dhcp_trusted_untrusted.pcap", testConfig())
	defer st.Close()

	events, _, err := st.ListEvents(context.Background(), store.EventFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, ev := range events {
		seen[ev.RuleID] = true
	}
	if !seen[detection.RuleDHCPUntrustedServer] || !seen[detection.RuleDHCPMultipleServers] {
		t.Fatalf("expected DHCP untrusted & multiple server rules, got %v", seen)
	}
}

func TestHAPairExcludedAndLocalMACInformational(t *testing.T) {
	st, _ := replayFixture(t, "ha_and_random_mac.pcap", testConfig())
	defer st.Close()

	incs, _, err := st.ListIncidents(context.Background(), "", "", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(incs) != 0 {
		t.Fatalf("expected 0 incidents for authorized HA pair + random MAC, got %+v", incs)
	}
}

func TestAPIPersistenceTransitionsAndExports(t *testing.T) {
	dir := t.TempDir()
	if _, err := fixtures.GenerateAll(dir); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "persist.db")
	cfg := testConfig()
	cfg.Server.TokenFile = filepath.Join(dir, "api.token")

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	src, err := capture.OpenPCAP(filepath.Join(dir, "demo_scenario.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	m := metrics.New()
	p := pipeline.New(cfg, src, st, m, nil, "demo", true, nil)
	if err := p.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Re-open to verify restart persistence
	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	srv, err := api.NewServer(cfg, st2, m, p, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	handler := srv.Handler()

	// Check /healthz
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /healthz, got %d", rec.Code)
	}

	// Check /api/v1/incidents
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/incidents", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /api/v1/incidents, got %d", rec.Code)
	}
	var incResp struct {
		Items []model.Incident `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &incResp); err != nil {
		t.Fatal(err)
	}
	if len(incResp.Items) == 0 {
		t.Fatal("expected incidents after restart persistence")
	}

	// Transition first incident to acknowledged
	targetID := incResp.Items[0].ID
	patchReq := httptest.NewRequest(http.MethodPatch, "/api/v1/incidents/"+itoa(targetID), strings.NewReader(`{"state":"acknowledged","note":"triaging"}`))
	patchReq.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, patchReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from PATCH incident, got %d: %s", rec.Code, rec.Body.String())
	}

	// Verify CSV export is valid
	var csvBuf bytes.Buffer
	if err := report.WriteCSV(context.Background(), &csvBuf, st2); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(csvBuf.String(), "id,rule_id,severity") {
		t.Fatalf("unexpected CSV header: %s", csvBuf.String()[:min(len(csvBuf.String()), 40)])
	}
}

func itoa(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
