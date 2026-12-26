package store

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/aminex123/netsentinel/internal/model"
	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Store wraps SQLite with WAL mode, busy timeout, parameterized SQL, and versioned migrations.
type Store struct {
	db   *sql.DB
	path string
}

func Open(path string) (*Store, error) {
	if path != ":memory:" {
		dir := filepath.Dir(path)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("create db dir %q: %w", dir, err)
			}
		}
	}

	dsn := path
	if path != ":memory:" {
		dsn = fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)", path)
	} else {
		dsn = "file::memory:?cache=shared&_pragma=foreign_keys(ON)"
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", path, err)
	}
	// Single writer pool avoids SQLITE_BUSY contention cleanly.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	s := &Store{db: db, path: path}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Path() string { return s.path }

func (s *Store) Close() error {
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

func (s *Store) DBSizeBytes() int64 {
	if s.path == ":memory:" {
		return 0
	}
	st, err := os.Stat(s.path)
	if err != nil {
		return 0
	}
	return st.Size()
}

func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		return fmt.Errorf("read migrations: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		version := entry.Name()
		var exists int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, version).Scan(&exists); err != nil {
			return fmt.Errorf("check migration %q: %w", version, err)
		}
		if exists > 0 {
			continue
		}
		content, err := migrationFS.ReadFile("migrations/" + version)
		if err != nil {
			return fmt.Errorf("read migration %q: %w", version, err)
		}

		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, string(content)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("apply migration %q: %w", version, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`, version, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %q: %w", version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %q: %w", version, err)
		}
	}
	return nil
}

func (s *Store) UpsertSensor(ctx context.Context, id, name string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sensors (id, name, created_at)
		VALUES (?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET name = excluded.name
	`, id, name, time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

func (s *Store) UpsertDevice(ctx context.Context, d model.Device, binding *model.Binding) (int64, error) {
	tagsJSON, err := json.Marshal(d.Tags)
	if err != nil {
		tagsJSON = []byte("[]")
	}
	localInt := 0
	if d.LocalMAC {
		localInt = 1
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO devices (scope_key, mac, vendor, local_mac, first_seen, last_seen, hostname, evidence_source, confidence, observation_count, tags_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(scope_key, mac) DO UPDATE SET
			vendor = CASE WHEN excluded.vendor != '' THEN excluded.vendor ELSE devices.vendor END,
			last_seen = CASE WHEN excluded.last_seen > devices.last_seen THEN excluded.last_seen ELSE devices.last_seen END,
			first_seen = CASE WHEN excluded.first_seen < devices.first_seen THEN excluded.first_seen ELSE devices.first_seen END,
			hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE devices.hostname END,
			observation_count = MAX(devices.observation_count, excluded.observation_count),
			tags_json = excluded.tags_json
	`, d.ScopeKey, d.MAC, d.Vendor, localInt,
		d.FirstSeen.UTC().Format(time.RFC3339Nano),
		d.LastSeen.UTC().Format(time.RFC3339Nano),
		d.Hostname, d.EvidenceSource, d.Confidence, d.ObservationCount, string(tagsJSON),
	)
	if err != nil {
		return 0, err
	}

	var devID int64
	err = tx.QueryRowContext(ctx, `SELECT id FROM devices WHERE scope_key = ? AND mac = ?`, d.ScopeKey, d.MAC).Scan(&devID)
	if err != nil {
		return 0, err
	}

	if binding != nil && binding.IP != "" {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO bindings (device_id, ip, first_seen, last_seen, source, confidence)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(device_id, ip) DO UPDATE SET
				last_seen = CASE WHEN excluded.last_seen > bindings.last_seen THEN excluded.last_seen ELSE bindings.last_seen END,
				first_seen = CASE WHEN excluded.first_seen < bindings.first_seen THEN excluded.first_seen ELSE bindings.first_seen END,
				confidence = MAX(bindings.confidence, excluded.confidence)
		`, devID, binding.IP,
			binding.FirstSeen.UTC().Format(time.RFC3339Nano),
			binding.LastSeen.UTC().Format(time.RFC3339Nano),
			binding.Source, binding.Confidence,
		)
		if err != nil {
			return 0, err
		}
	}

	err = tx.Commit()
	return devID, err
}

func (s *Store) UpsertEdge(ctx context.Context, src, dst, kind, evidence string, count int64) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO observed_edges (source, target, kind, evidence, count)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(source, target, kind) DO UPDATE SET
			count = MAX(observed_edges.count, excluded.count),
			evidence = excluded.evidence
	`, src, dst, kind, evidence, count)
	return err
}

func (s *Store) UpsertEvent(ctx context.Context, ev model.DetectionEvent) (int64, error) {
	evJSON, err := json.Marshal(ev.Evidence)
	if err != nil {
		evJSON = []byte("[]")
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO events (rule_id, scope_key, subject, severity, confidence, first_seen, last_seen, count, evidence_json, explanation, investigation, dedup_key)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(dedup_key) DO UPDATE SET
			last_seen = CASE WHEN excluded.last_seen > events.last_seen THEN excluded.last_seen ELSE events.last_seen END,
			first_seen = CASE WHEN excluded.first_seen < events.first_seen THEN excluded.first_seen ELSE events.first_seen END,
			count = excluded.count,
			evidence_json = excluded.evidence_json,
			explanation = excluded.explanation,
			severity = excluded.severity
	`, ev.RuleID, ev.ScopeKey, ev.Subject, string(ev.Severity), ev.Confidence,
		ev.FirstSeen.UTC().Format(time.RFC3339Nano),
		ev.LastSeen.UTC().Format(time.RFC3339Nano),
		ev.Count, string(evJSON), ev.Explanation, ev.Investigation, ev.DedupKey,
	)
	if err != nil {
		return 0, err
	}
	var id int64
	if err := s.db.QueryRowContext(ctx, `SELECT id FROM events WHERE dedup_key = ?`, ev.DedupKey).Scan(&id); err != nil {
		return 0, err
	}
	return id, nil
}

func (s *Store) UpsertIncident(ctx context.Context, inc model.Incident, eventID int64) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	var existingID int64
	var existingSev string
	err = tx.QueryRowContext(ctx, `SELECT id, severity FROM incidents WHERE correlation_key = ?`, inc.CorrelationKey).Scan(&existingID, &existingSev)
	if err == sql.ErrNoRows {
		err = nil
		res, ierr := tx.ExecContext(ctx, `
			INSERT INTO incidents (correlation_key, title, severity, state, first_seen, last_seen, count, summary)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		`, inc.CorrelationKey, inc.Title, string(inc.Severity), string(model.StateOpen),
			inc.FirstSeen.UTC().Format(time.RFC3339Nano),
			inc.LastSeen.UTC().Format(time.RFC3339Nano),
			inc.Count, inc.Summary,
		)
		if ierr != nil {
			err = ierr
			return 0, err
		}
		existingID, err = res.LastInsertId()
		if err != nil {
			return 0, err
		}
	} else if err != nil {
		return 0, err
	} else {
		newSev := existingSev
		if model.SeverityRank(inc.Severity) > model.SeverityRank(model.Severity(existingSev)) {
			newSev = string(inc.Severity)
		}
		_, err = tx.ExecContext(ctx, `
			UPDATE incidents
			SET last_seen = CASE WHEN ? > last_seen THEN ? ELSE last_seen END,
			    first_seen = CASE WHEN ? < first_seen THEN ? ELSE first_seen END,
			    severity = ?,
			    count = count + 1
			WHERE id = ?
		`, inc.LastSeen.UTC().Format(time.RFC3339Nano),
			inc.LastSeen.UTC().Format(time.RFC3339Nano),
			inc.FirstSeen.UTC().Format(time.RFC3339Nano),
			inc.FirstSeen.UTC().Format(time.RFC3339Nano),
			newSev, existingID,
		)
		if err != nil {
			return 0, err
		}
	}

	if eventID > 0 {
		if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO incident_events (incident_id, event_id) VALUES (?, ?)`, existingID, eventID); err != nil {
			return 0, err
		}
	}

	err = tx.Commit()
	return existingID, err
}

func (s *Store) ListDevices(ctx context.Context, search string, limit int, cursor int64) ([]model.Device, int64, error) {
	limit = clampLimit(limit)
	var args []any
	q := `SELECT id, scope_key, mac, vendor, local_mac, first_seen, last_seen, hostname, evidence_source, confidence, observation_count, tags_json FROM devices WHERE 1=1`
	if search != "" {
		like := "%" + strings.ToLower(search) + "%"
		q += ` AND (LOWER(mac) LIKE ? OR LOWER(vendor) LIKE ? OR LOWER(hostname) LIKE ? OR id IN (SELECT device_id FROM bindings WHERE LOWER(ip) LIKE ?))`
		args = append(args, like, like, like, like)
	}
	if cursor > 0 {
		q += ` AND id < ?`
		args = append(args, cursor)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit+1)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var devices []model.Device
	for rows.Next() {
		var d model.Device
		var localInt int
		var fs, ls, tagsJSON string
		if err := rows.Scan(&d.ID, &d.ScopeKey, &d.MAC, &d.Vendor, &localInt, &fs, &ls, &d.Hostname, &d.EvidenceSource, &d.Confidence, &d.ObservationCount, &tagsJSON); err != nil {
			return nil, 0, err
		}
		d.LocalMAC = localInt != 0
		d.FirstSeen, _ = time.Parse(time.RFC3339Nano, fs)
		d.LastSeen, _ = time.Parse(time.RFC3339Nano, ls)
		_ = json.Unmarshal([]byte(tagsJSON), &d.Tags)
		if d.Tags == nil {
			d.Tags = []string{}
		}
		devices = append(devices, d)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	var nextCursor int64
	if len(devices) > limit {
		nextCursor = devices[limit-1].ID
		devices = devices[:limit]
	}

	for i := range devices {
		bRows, err := s.db.QueryContext(ctx, `SELECT ip FROM bindings WHERE device_id = ? ORDER BY last_seen DESC`, devices[i].ID)
		if err == nil {
			for bRows.Next() {
				var ip string
				if bRows.Scan(&ip) == nil {
					devices[i].IPs = append(devices[i].IPs, ip)
				}
			}
			_ = bRows.Close()
		}
	}
	return devices, nextCursor, nil
}

func (s *Store) GetDevice(ctx context.Context, id int64) (*model.Device, error) {
	var d model.Device
	var localInt int
	var fs, ls, tagsJSON string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, scope_key, mac, vendor, local_mac, first_seen, last_seen, hostname, evidence_source, confidence, observation_count, tags_json
		FROM devices WHERE id = ?
	`, id).Scan(&d.ID, &d.ScopeKey, &d.MAC, &d.Vendor, &localInt, &fs, &ls, &d.Hostname, &d.EvidenceSource, &d.Confidence, &d.ObservationCount, &tagsJSON)
	if err != nil {
		return nil, err
	}
	d.LocalMAC = localInt != 0
	d.FirstSeen, _ = time.Parse(time.RFC3339Nano, fs)
	d.LastSeen, _ = time.Parse(time.RFC3339Nano, ls)
	_ = json.Unmarshal([]byte(tagsJSON), &d.Tags)

	rows, err := s.db.QueryContext(ctx, `SELECT id, device_id, ip, first_seen, last_seen, source, confidence FROM bindings WHERE device_id = ? ORDER BY last_seen DESC`, d.ID)
	if err != nil {
		return &d, nil
	}
	defer rows.Close()
	for rows.Next() {
		var b model.Binding
		var bfs, bls string
		if err := rows.Scan(&b.ID, &b.DeviceID, &b.IP, &bfs, &bls, &b.Source, &b.Confidence); err == nil {
			b.FirstSeen, _ = time.Parse(time.RFC3339Nano, bfs)
			b.LastSeen, _ = time.Parse(time.RFC3339Nano, bls)
			d.Bindings = append(d.Bindings, b)
			d.IPs = append(d.IPs, b.IP)
		}
	}
	return &d, nil
}

type EventFilter struct {
	Severity string
	RuleID   string
	From     string
	To       string
	Limit    int
	Cursor   int64
}

func (s *Store) ListEvents(ctx context.Context, f EventFilter) ([]model.DetectionEvent, int64, error) {
	limit := clampLimit(f.Limit)
	var args []any
	q := `SELECT id, rule_id, scope_key, subject, severity, confidence, first_seen, last_seen, count, evidence_json, explanation, investigation, dedup_key FROM events WHERE 1=1`
	if f.Severity != "" {
		q += ` AND severity = ?`
		args = append(args, f.Severity)
	}
	if f.RuleID != "" {
		q += ` AND rule_id = ?`
		args = append(args, f.RuleID)
	}
	if f.From != "" {
		q += ` AND last_seen >= ?`
		args = append(args, f.From)
	}
	if f.To != "" {
		q += ` AND last_seen <= ?`
		args = append(args, f.To)
	}
	if f.Cursor > 0 {
		q += ` AND id < ?`
		args = append(args, f.Cursor)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit+1)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []model.DetectionEvent
	for rows.Next() {
		var ev model.DetectionEvent
		var sev, fs, ls, evJSON string
		if err := rows.Scan(&ev.ID, &ev.RuleID, &ev.ScopeKey, &ev.Subject, &sev, &ev.Confidence, &fs, &ls, &ev.Count, &evJSON, &ev.Explanation, &ev.Investigation, &ev.DedupKey); err != nil {
			return nil, 0, err
		}
		ev.Severity = model.Severity(sev)
		ev.FirstSeen, _ = time.Parse(time.RFC3339Nano, fs)
		ev.LastSeen, _ = time.Parse(time.RFC3339Nano, ls)
		_ = json.Unmarshal([]byte(evJSON), &ev.Evidence)
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	var nextCursor int64
	if len(out) > limit {
		nextCursor = out[limit-1].ID
		out = out[:limit]
	}
	return out, nextCursor, nil
}

func (s *Store) ListIncidents(ctx context.Context, state, severity string, limit int, cursor int64) ([]model.Incident, int64, error) {
	limit = clampLimit(limit)
	var args []any
	q := `SELECT id, correlation_key, title, severity, state, first_seen, last_seen, count, summary FROM incidents WHERE 1=1`
	if state != "" {
		q += ` AND state = ?`
		args = append(args, state)
	}
	if severity != "" {
		q += ` AND severity = ?`
		args = append(args, severity)
	}
	if cursor > 0 {
		q += ` AND id < ?`
		args = append(args, cursor)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit+1)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []model.Incident
	for rows.Next() {
		var inc model.Incident
		var sev, st, fs, ls string
		if err := rows.Scan(&inc.ID, &inc.CorrelationKey, &inc.Title, &sev, &st, &fs, &ls, &inc.Count, &inc.Summary); err != nil {
			return nil, 0, err
		}
		inc.Severity = model.Severity(sev)
		inc.State = model.IncidentState(st)
		inc.FirstSeen, _ = time.Parse(time.RFC3339Nano, fs)
		inc.LastSeen, _ = time.Parse(time.RFC3339Nano, ls)
		out = append(out, inc)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	var nextCursor int64
	if len(out) > limit {
		nextCursor = out[limit-1].ID
		out = out[:limit]
	}
	return out, nextCursor, nil
}

func (s *Store) GetIncident(ctx context.Context, id int64) (*model.Incident, []model.DetectionEvent, error) {
	var inc model.Incident
	var sev, st, fs, ls string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, correlation_key, title, severity, state, first_seen, last_seen, count, summary
		FROM incidents WHERE id = ?
	`, id).Scan(&inc.ID, &inc.CorrelationKey, &inc.Title, &sev, &st, &fs, &ls, &inc.Count, &inc.Summary)
	if err != nil {
		return nil, nil, err
	}
	inc.Severity = model.Severity(sev)
	inc.State = model.IncidentState(st)
	inc.FirstSeen, _ = time.Parse(time.RFC3339Nano, fs)
	inc.LastSeen, _ = time.Parse(time.RFC3339Nano, ls)

	rows, err := s.db.QueryContext(ctx, `
		SELECT e.id, e.rule_id, e.scope_key, e.subject, e.severity, e.confidence, e.first_seen, e.last_seen, e.count, e.evidence_json, e.explanation, e.investigation, e.dedup_key
		FROM events e
		JOIN incident_events ie ON ie.event_id = e.id
		WHERE ie.incident_id = ?
		ORDER BY e.last_seen DESC
	`, id)
	if err != nil {
		return &inc, nil, nil
	}
	defer rows.Close()

	var events []model.DetectionEvent
	for rows.Next() {
		var ev model.DetectionEvent
		var esev, efs, els, evJSON string
		if err := rows.Scan(&ev.ID, &ev.RuleID, &ev.ScopeKey, &ev.Subject, &esev, &ev.Confidence, &efs, &els, &ev.Count, &evJSON, &ev.Explanation, &ev.Investigation, &ev.DedupKey); err == nil {
			ev.Severity = model.Severity(esev)
			ev.FirstSeen, _ = time.Parse(time.RFC3339Nano, efs)
			ev.LastSeen, _ = time.Parse(time.RFC3339Nano, els)
			_ = json.Unmarshal([]byte(evJSON), &ev.Evidence)
			inc.EventIDs = append(inc.EventIDs, ev.ID)
			events = append(events, ev)
		}
	}
	return &inc, events, nil
}

func (s *Store) UpdateIncidentState(ctx context.Context, id int64, next model.IncidentState, actor, note string) (*model.Incident, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	var curState string
	err = tx.QueryRowContext(ctx, `SELECT state FROM incidents WHERE id = ?`, id).Scan(&curState)
	if err != nil {
		return nil, err
	}
	if !model.CanTransitionIncident(model.IncidentState(curState), next) {
		err = fmt.Errorf("invalid state transition from %q to %q", curState, next)
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE incidents SET state = ? WHERE id = ?`, string(next), id); err != nil {
		return nil, err
	}
	details, _ := json.Marshal(map[string]any{"from": curState, "to": string(next), "note": note})
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log (actor, action, target, timestamp, details_json) VALUES (?, ?, ?, ?, ?)`,
		actor, "incident_state_change", strconv.FormatInt(id, 10), time.Now().UTC().Format(time.RFC3339Nano), string(details),
	); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	inc, _, err := s.GetIncident(ctx, id)
	return inc, err
}

func (s *Store) Topology(ctx context.Context, trustedGateways map[string]string) (model.TopologyGraph, error) {
	g := model.TopologyGraph{
		Nodes: []model.TopologyNode{},
		Edges: []model.TopologyEdge{},
		Notes: []string{
			"Logical observed graph only: physical switch ports and unseen links cannot be inferred from passive capture.",
			"Edges reflect observed unicast L2/L3 packet exchanges captured by the sensor.",
		},
	}

	devs, _, err := s.ListDevices(ctx, "", 200, 0)
	if err != nil {
		return g, err
	}
	for _, d := range devs {
		kind := "device"
		for _, ip := range d.IPs {
			if trustedMAC, ok := trustedGateways[ip]; ok && trustedMAC == d.MAC {
				kind = "gateway"
				break
			}
		}
		label := d.MAC
		if len(d.IPs) > 0 {
			label = d.IPs[0]
		}
		g.Nodes = append(g.Nodes, model.TopologyNode{
			ID:       d.ScopeKey + "|" + d.MAC,
			Label:    label,
			Kind:     kind,
			MAC:      d.MAC,
			IPs:      d.IPs,
			Vendor:   d.Vendor,
			LocalMAC: d.LocalMAC,
			ScopeKey: d.ScopeKey,
		})
	}

	rows, err := s.db.QueryContext(ctx, `SELECT source, target, kind, evidence, count FROM observed_edges ORDER BY count DESC LIMIT 300`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var e model.TopologyEdge
			if rows.Scan(&e.Source, &e.Target, &e.Kind, &e.Evidence, &e.Count) == nil {
				g.Edges = append(g.Edges, e)
			}
		}
	}
	return g, nil
}

type StatsResponse struct {
	DeviceCount       int            `json:"device_count"`
	EventCount        int            `json:"event_count"`
	IncidentCounts    map[string]int `json:"incidents_by_severity"`
	OpenIncidents     int            `json:"open_incidents"`
	EventsByRule      map[string]int `json:"events_by_rule"`
	DBSizeBytes       int64          `json:"db_size_bytes"`
}

func (s *Store) Stats(ctx context.Context) (StatsResponse, error) {
	st := StatsResponse{
		IncidentCounts: map[string]int{},
		EventsByRule:   map[string]int{},
		DBSizeBytes:    s.DBSizeBytes(),
	}
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM devices`).Scan(&st.DeviceCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM events`).Scan(&st.EventCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM incidents WHERE state = 'open'`).Scan(&st.OpenIncidents)

	iRows, err := s.db.QueryContext(ctx, `SELECT severity, COUNT(1) FROM incidents GROUP BY severity`)
	if err == nil {
		for iRows.Next() {
			var sev string
			var cnt int
			if iRows.Scan(&sev, &cnt) == nil {
				st.IncidentCounts[sev] = cnt
			}
		}
		_ = iRows.Close()
	}

	rRows, err := s.db.QueryContext(ctx, `SELECT rule_id, COUNT(1) FROM events GROUP BY rule_id ORDER BY COUNT(1) DESC LIMIT 20`)
	if err == nil {
		for rRows.Next() {
			var rule string
			var cnt int
			if rRows.Scan(&rule, &cnt) == nil {
				st.EventsByRule[rule] = cnt
			}
		}
		_ = rRows.Close()
	}
	return st, nil
}

// RunRetention deletes expired events and devices according to configured retention days.
func (s *Store) RunRetention(ctx context.Context, eventDays, deviceDays int) (int64, int64, error) {
	now := time.Now().UTC()
	evCutoff := now.AddDate(0, 0, -eventDays).Format(time.RFC3339Nano)
	devCutoff := now.AddDate(0, 0, -deviceDays).Format(time.RFC3339Nano)

	res1, err := s.db.ExecContext(ctx, `DELETE FROM events WHERE last_seen < ?`, evCutoff)
	if err != nil {
		return 0, 0, fmt.Errorf("prune events: %w", err)
	}
	evDeleted, _ := res1.RowsAffected()

	res2, err := s.db.ExecContext(ctx, `DELETE FROM devices WHERE last_seen < ?`, devCutoff)
	if err != nil {
		return evDeleted, 0, fmt.Errorf("prune devices: %w", err)
	}
	devDeleted, _ := res2.RowsAffected()
	return evDeleted, devDeleted, nil
}

func clampLimit(limit int) int {
	if limit <= 0 {
		return 50
	}
	if limit > 200 {
		return 200
	}
	return limit
}

// PersistRecord holds one normalized state update to persist inside a batch transaction.
type PersistRecord struct {
	Device    *model.Device
	Binding   *model.Binding
	EdgeSrc   string
	EdgeDst   string
	EdgeKind  string
	EdgeEv    string
	EdgeCount int64
	Events    []model.DetectionEvent
	Incidents []model.Incident // parallel to Events (nil/empty CorrelationKey skips incident)
}

// PersistBatch atomically commits a bounded batch of devices, bindings, edges, events, and incidents
// inside a single SQLite transaction, deduplicating redundant device/edge writes within the batch.
func (s *Store) PersistBatch(ctx context.Context, records []PersistRecord) ([]model.Incident, error) {
	if len(records) == 0 {
		return nil, nil
	}

	// Deduplicate redundant device & edge writes within the batch while preserving latest state.
	type devKey struct{ scope, mac string }
	type bindKey struct {
		dev devKey
		ip  string
	}
	type edgeKey struct{ src, dst, kind string }

	devMap := make(map[devKey]model.Device, len(records)/4+1)
	bindMap := make(map[bindKey]model.Binding, len(records)/4+1)
	edgeMap := make(map[edgeKey]PersistRecord, len(records)/4+1)
	var evPairs []struct {
		ev  model.DetectionEvent
		inc *model.Incident
	}

	for _, r := range records {
		if r.Device != nil {
			dk := devKey{r.Device.ScopeKey, r.Device.MAC}
			if prev, ok := devMap[dk]; !ok || r.Device.ObservationCount >= prev.ObservationCount {
				devMap[dk] = *r.Device
			}
			if r.Binding != nil && r.Binding.IP != "" {
				bk := bindKey{dev: dk, ip: r.Binding.IP}
				if prev, ok := bindMap[bk]; !ok || r.Binding.LastSeen.After(prev.LastSeen) {
					bindMap[bk] = *r.Binding
				}
			}
		}
		if r.EdgeSrc != "" && r.EdgeDst != "" {
			ek := edgeKey{r.EdgeSrc, r.EdgeDst, r.EdgeKind}
			if prev, ok := edgeMap[ek]; !ok || r.EdgeCount > prev.EdgeCount {
				edgeMap[ek] = r
			}
		}
		for i, ev := range r.Events {
			var incPtr *model.Incident
			if i < len(r.Incidents) && r.Incidents[i].CorrelationKey != "" {
				cp := r.Incidents[i]
				incPtr = &cp
			}
			evPairs = append(evPairs, struct {
				ev  model.DetectionEvent
				inc *model.Incident
			}{ev: ev, inc: incPtr})
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	devIDCache := make(map[devKey]int64, len(devMap))

	if len(devMap) > 0 {
		upsertDevStmt, serr := tx.PrepareContext(ctx, `
			INSERT INTO devices (scope_key, mac, vendor, local_mac, first_seen, last_seen, hostname, evidence_source, confidence, observation_count, tags_json)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(scope_key, mac) DO UPDATE SET
				vendor = CASE WHEN excluded.vendor != '' THEN excluded.vendor ELSE devices.vendor END,
				last_seen = CASE WHEN excluded.last_seen > devices.last_seen THEN excluded.last_seen ELSE devices.last_seen END,
				first_seen = CASE WHEN excluded.first_seen < devices.first_seen THEN excluded.first_seen ELSE devices.first_seen END,
				hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE devices.hostname END,
				observation_count = MAX(devices.observation_count, excluded.observation_count),
				tags_json = excluded.tags_json
		`)
		if serr != nil {
			err = serr
			return nil, err
		}
		defer upsertDevStmt.Close()

		getDevIDStmt, serr := tx.PrepareContext(ctx, `SELECT id FROM devices WHERE scope_key = ? AND mac = ?`)
		if serr != nil {
			err = serr
			return nil, err
		}
		defer getDevIDStmt.Close()

		for dk, d := range devMap {
			tagsJSON, merr := json.Marshal(d.Tags)
			if merr != nil {
				tagsJSON = []byte("[]")
			}
			localInt := 0
			if d.LocalMAC {
				localInt = 1
			}
			if _, err = upsertDevStmt.ExecContext(ctx, d.ScopeKey, d.MAC, d.Vendor, localInt,
				d.FirstSeen.UTC().Format(time.RFC3339Nano),
				d.LastSeen.UTC().Format(time.RFC3339Nano),
				d.Hostname, d.EvidenceSource, d.Confidence, d.ObservationCount, string(tagsJSON),
			); err != nil {
				return nil, err
			}
			var devID int64
			if err = getDevIDStmt.QueryRowContext(ctx, dk.scope, dk.mac).Scan(&devID); err != nil {
				return nil, err
			}
			devIDCache[dk] = devID
		}
	}

	if len(bindMap) > 0 {
		bindStmt, serr := tx.PrepareContext(ctx, `
			INSERT INTO bindings (device_id, ip, first_seen, last_seen, source, confidence)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(device_id, ip) DO UPDATE SET
				last_seen = CASE WHEN excluded.last_seen > bindings.last_seen THEN excluded.last_seen ELSE bindings.last_seen END,
				first_seen = CASE WHEN excluded.first_seen < bindings.first_seen THEN excluded.first_seen ELSE bindings.first_seen END,
				confidence = MAX(bindings.confidence, excluded.confidence)
		`)
		if serr != nil {
			err = serr
			return nil, err
		}
		defer bindStmt.Close()

		for bk, b := range bindMap {
			devID, ok := devIDCache[bk.dev]
			if !ok {
				continue
			}
			if _, err = bindStmt.ExecContext(ctx, devID, b.IP,
				b.FirstSeen.UTC().Format(time.RFC3339Nano),
				b.LastSeen.UTC().Format(time.RFC3339Nano),
				b.Source, b.Confidence,
			); err != nil {
				return nil, err
			}
		}
	}

	if len(edgeMap) > 0 {
		edgeStmt, serr := tx.PrepareContext(ctx, `
			INSERT INTO observed_edges (source, target, kind, evidence, count)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(source, target, kind) DO UPDATE SET
				count = MAX(observed_edges.count, excluded.count),
				evidence = excluded.evidence
		`)
		if serr != nil {
			err = serr
			return nil, err
		}
		defer edgeStmt.Close()

		for _, e := range edgeMap {
			if _, err = edgeStmt.ExecContext(ctx, e.EdgeSrc, e.EdgeDst, e.EdgeKind, e.EdgeEv, e.EdgeCount); err != nil {
				return nil, err
			}
		}
	}

	var updatedIncidents []model.Incident
	if len(evPairs) > 0 {
		evStmt, serr := tx.PrepareContext(ctx, `
			INSERT INTO events (rule_id, scope_key, subject, severity, confidence, first_seen, last_seen, count, evidence_json, explanation, investigation, dedup_key)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(dedup_key) DO UPDATE SET
				last_seen = CASE WHEN excluded.last_seen > events.last_seen THEN excluded.last_seen ELSE events.last_seen END,
				first_seen = CASE WHEN excluded.first_seen < events.first_seen THEN excluded.first_seen ELSE events.first_seen END,
				count = excluded.count,
				evidence_json = excluded.evidence_json,
				explanation = excluded.explanation,
				severity = excluded.severity
		`)
		if serr != nil {
			err = serr
			return nil, err
		}
		defer evStmt.Close()

		getEvIDStmt, serr := tx.PrepareContext(ctx, `SELECT id FROM events WHERE dedup_key = ?`)
		if serr != nil {
			err = serr
			return nil, err
		}
		defer getEvIDStmt.Close()

		for _, pair := range evPairs {
			ev := pair.ev
			evJSON, merr := json.Marshal(ev.Evidence)
			if merr != nil {
				evJSON = []byte("[]")
			}
			if _, err = evStmt.ExecContext(ctx, ev.RuleID, ev.ScopeKey, ev.Subject, string(ev.Severity), ev.Confidence,
				ev.FirstSeen.UTC().Format(time.RFC3339Nano),
				ev.LastSeen.UTC().Format(time.RFC3339Nano),
				ev.Count, string(evJSON), ev.Explanation, ev.Investigation, ev.DedupKey,
			); err != nil {
				return nil, err
			}
			var evID int64
			if err = getEvIDStmt.QueryRowContext(ctx, ev.DedupKey).Scan(&evID); err != nil {
				return nil, err
			}
			if pair.inc != nil {
				inc := *pair.inc
				var existingID int64
				var existingSev string
				qerr := tx.QueryRowContext(ctx, `SELECT id, severity FROM incidents WHERE correlation_key = ?`, inc.CorrelationKey).Scan(&existingID, &existingSev)
				if qerr == sql.ErrNoRows {
					res, ierr := tx.ExecContext(ctx, `
						INSERT INTO incidents (correlation_key, title, severity, state, first_seen, last_seen, count, summary)
						VALUES (?, ?, ?, ?, ?, ?, ?, ?)
					`, inc.CorrelationKey, inc.Title, string(inc.Severity), string(model.StateOpen),
						inc.FirstSeen.UTC().Format(time.RFC3339Nano),
						inc.LastSeen.UTC().Format(time.RFC3339Nano),
						inc.Count, inc.Summary,
					)
					if ierr != nil {
						err = ierr
						return nil, err
					}
					existingID, err = res.LastInsertId()
					if err != nil {
						return nil, err
					}
				} else if qerr != nil {
					err = qerr
					return nil, err
				} else {
					newSev := existingSev
					if model.SeverityRank(inc.Severity) > model.SeverityRank(model.Severity(existingSev)) {
						newSev = string(inc.Severity)
					}
					if _, err = tx.ExecContext(ctx, `
						UPDATE incidents
						SET last_seen = CASE WHEN ? > last_seen THEN ? ELSE last_seen END,
						    first_seen = CASE WHEN ? < first_seen THEN ? ELSE first_seen END,
						    severity = ?,
						    count = count + 1
						WHERE id = ?
					`, inc.LastSeen.UTC().Format(time.RFC3339Nano),
						inc.LastSeen.UTC().Format(time.RFC3339Nano),
						inc.FirstSeen.UTC().Format(time.RFC3339Nano),
						inc.FirstSeen.UTC().Format(time.RFC3339Nano),
						newSev, existingID,
					); err != nil {
						return nil, err
					}
				}
				if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO incident_events (incident_id, event_id) VALUES (?, ?)`, existingID, evID); err != nil {
					return nil, err
				}
				inc.ID = existingID
				updatedIncidents = append(updatedIncidents, inc)
			}
		}
	}

	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return updatedIncidents, nil
}
