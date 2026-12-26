package metrics

import (
	"sync/atomic"
	"time"
)

// Metrics tracks bounded, thread-safe operational counters using monotonic timing.
type Metrics struct {
	startTime time.Time

	PacketsCaptured    atomic.Uint64
	PacketsParsed      atomic.Uint64
	ParserErrors       atomic.Uint64
	QueueDrops         atomic.Uint64
	PersistQueueDrops  atomic.Uint64
	PersistErrors      atomic.Uint64
	KernelDrops        atomic.Uint64
	KernelIfDrops      atomic.Uint64
	EventsEmitted      atomic.Uint64
	IncidentsUpdated   atomic.Uint64
	QueueDepth         atomic.Int64
	PersistQueueDepth  atomic.Int64
	LastProcessingLagN atomic.Int64
	LastObservationNS  atomic.Int64
}

type Snapshot struct {
	UptimeSeconds      float64 `json:"uptime_seconds"`
	PacketsCaptured    uint64  `json:"packets_captured"`
	PacketsParsed      uint64  `json:"packets_parsed"`
	ParserErrors       uint64  `json:"parser_errors"`
	QueueDrops         uint64  `json:"queue_drops"`
	PersistQueueDrops  uint64  `json:"persist_queue_drops"`
	PersistErrors      uint64  `json:"persist_errors"`
	KernelDrops        uint64  `json:"kernel_drops"`
	KernelIfDrops      uint64  `json:"kernel_if_drops"`
	EventsEmitted      uint64  `json:"events_emitted"`
	IncidentsUpdated   uint64  `json:"incidents_updated"`
	QueueDepth         int64   `json:"queue_depth"`
	PersistQueueDepth  int64   `json:"persist_queue_depth"`
	ProcessingLagMS    float64 `json:"processing_lag_ms"`
	LastObservationUTC string  `json:"last_observation_utc,omitempty"`
}

func New() *Metrics {
	return &Metrics{
		startTime: time.Now(), // carries monotonic clock reading
	}
}

func (m *Metrics) RecordObservation(obsTime time.Time) {
	if !obsTime.IsZero() {
		m.LastObservationNS.Store(obsTime.UTC().UnixNano())
	}
}

func (m *Metrics) RecordProcessingLag(d time.Duration) {
	if d < 0 {
		d = 0
	}
	m.LastProcessingLagN.Store(int64(d))
}

func (m *Metrics) Snapshot() Snapshot {
	snap := Snapshot{
		UptimeSeconds:     time.Since(m.startTime).Seconds(),
		PacketsCaptured:   m.PacketsCaptured.Load(),
		PacketsParsed:     m.PacketsParsed.Load(),
		ParserErrors:      m.ParserErrors.Load(),
		QueueDrops:        m.QueueDrops.Load(),
		PersistQueueDrops: m.PersistQueueDrops.Load(),
		PersistErrors:     m.PersistErrors.Load(),
		KernelDrops:       m.KernelDrops.Load(),
		KernelIfDrops:     m.KernelIfDrops.Load(),
		EventsEmitted:     m.EventsEmitted.Load(),
		IncidentsUpdated:  m.IncidentsUpdated.Load(),
		QueueDepth:        m.QueueDepth.Load(),
		PersistQueueDepth: m.PersistQueueDepth.Load(),
		ProcessingLagMS:   float64(m.LastProcessingLagN.Load()) / float64(time.Millisecond),
	}
	if ns := m.LastObservationNS.Load(); ns > 0 {
		snap.LastObservationUTC = time.Unix(0, ns).UTC().Format(time.RFC3339Nano)
	}
	return snap
}
