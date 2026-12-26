package report

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/aminex123/netsentinel/internal/model"
	"github.com/aminex123/netsentinel/internal/store"
)

type ExportPayload struct {
	GeneratedAt time.Time              `json:"generated_at"`
	Stats       store.StatsResponse    `json:"stats"`
	Devices     []model.Device         `json:"devices"`
	Incidents   []model.Incident       `json:"incidents"`
	Events      []model.DetectionEvent `json:"events"`
	Notes       []string               `json:"notes"`
}

func WriteJSON(ctx context.Context, w io.Writer, st *store.Store) error {
	stats, err := st.Stats(ctx)
	if err != nil {
		return err
	}
	devices, _, err := st.ListDevices(ctx, "", 200, 0)
	if err != nil {
		return err
	}
	incidents, _, err := st.ListIncidents(ctx, "", "", 200, 0)
	if err != nil {
		return err
	}
	events, _, err := st.ListEvents(ctx, store.EventFilter{Limit: 200})
	if err != nil {
		return err
	}
	payload := ExportPayload{
		GeneratedAt: time.Now().UTC(),
		Stats:       stats,
		Devices:     devices,
		Incidents:   incidents,
		Events:      events,
		Notes: []string{
			"Payload-free metadata export from NetSentinel.",
			"Events represent anomalies/observations requiring verification, not confirmed attacks.",
		},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(payload)
}

func WriteCSV(ctx context.Context, w io.Writer, st *store.Store) error {
	events, _, err := st.ListEvents(ctx, store.EventFilter{Limit: 200})
	if err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"id", "rule_id", "severity", "confidence", "scope_key", "subject", "first_seen", "last_seen", "count", "explanation"}); err != nil {
		return err
	}
	for _, ev := range events {
		row := []string{
			strconv.FormatInt(ev.ID, 10),
			sanitizeCSV(ev.RuleID),
			sanitizeCSV(string(ev.Severity)),
			fmt.Sprintf("%.2f", ev.Confidence),
			sanitizeCSV(ev.ScopeKey),
			sanitizeCSV(ev.Subject),
			ev.FirstSeen.UTC().Format(time.RFC3339),
			ev.LastSeen.UTC().Format(time.RFC3339),
			strconv.FormatInt(ev.Count, 10),
			sanitizeCSV(ev.Explanation),
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// sanitizeCSV mitigates CSV formula injection (=, +, -, @, tab, CR).
func sanitizeCSV(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return strings.ReplaceAll(s, "\n", " ")
}
