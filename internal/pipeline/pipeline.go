package pipeline

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aminex123/netsentinel/internal/capture"
	"github.com/aminex123/netsentinel/internal/config"
	"github.com/aminex123/netsentinel/internal/correlation"
	"github.com/aminex123/netsentinel/internal/detection"
	"github.com/aminex123/netsentinel/internal/inventory"
	"github.com/aminex123/netsentinel/internal/metrics"
	"github.com/aminex123/netsentinel/internal/model"
	"github.com/aminex123/netsentinel/internal/protocol"
	"github.com/aminex123/netsentinel/internal/store"
)

// EventHandler receives newly emitted events/incidents for live SSE streaming.
type EventHandler func(kind string, payload any)

type persistItem struct {
	device   *model.Device
	binding  *model.Binding
	edge     *inventory.EdgeObservation
	events   []model.DetectionEvent
	incident *model.Incident
}

// Pipeline orchestrates bounded passive packet processing without blocking capture on UI or DB.
type Pipeline struct {
	cfg        *config.Config
	source     capture.Source
	store      *store.Store
	tracker    *inventory.Tracker
	engine     *detection.Engine
	correlator *correlation.Correlator
	metrics    *metrics.Metrics
	logger     *slog.Logger
	onEvent    EventHandler
	mode       string
	offline    bool

	running atomic.Bool
	warnings []string
}

func New(
	cfg *config.Config,
	src capture.Source,
	st *store.Store,
	m *metrics.Metrics,
	logger *slog.Logger,
	mode string,
	offline bool,
	onEvent EventHandler,
) *Pipeline {
	if logger == nil {
		logger = slog.Default()
	}
	var warnings []string
	if src != nil && cfg.Capture.BPFFilter == "" && mode == "live" {
		warnings = append(warnings, "Default BPF filter may miss 802.1Q VLAN-tagged frames on some libpcap builds; configure capture.bpf_filter explicitly if VLAN monitoring is required.")
	}
	if mode == "offline" || mode == "demo" {
		warnings = append(warnings, "Offline replay mode: observations do not contaminate the live baseline database.")
	}
	return &Pipeline{
		cfg:        cfg,
		source:     src,
		store:      st,
		tracker:    inventory.NewTracker(inventory.NewOUIDB(), 16384),
		engine:     detection.NewEngine(cfg),
		correlator: correlation.NewCorrelator(cfg.Correlation.WindowSeconds),
		metrics:    m,
		logger:     logger,
		onEvent:    onEvent,
		mode:       mode,
		offline:    offline,
		warnings:   warnings,
	}
}

func (p *Pipeline) Mode() string      { return p.mode }
func (p *Pipeline) Running() bool     { return p.running.Load() }
func (p *Pipeline) Warnings() []string { return p.warnings }
func (p *Pipeline) Rules() []model.RuleInfo { return p.engine.ListRules() }

// Run executes the pipeline until EOF (for offline) or context cancellation.
func (p *Pipeline) Run(ctx context.Context) error {
	if p.source == nil {
		return nil
	}
	p.running.Store(true)
	defer p.running.Store(false)

	if err := p.store.UpsertSensor(ctx, p.cfg.Sensor.ID, p.cfg.Sensor.Name); err != nil {
		p.logger.Error("upsert sensor failed", "err", err)
	}

	pktCh := make(chan capture.RawPacket, p.cfg.Capture.QueueSize)
	persistCh := make(chan persistItem, 4096)

	var wg sync.WaitGroup

	// 1. Batched persistence worker (single writer to SQLite, bounded batch size + flush interval)
	const (
		maxBatchSize  = 256
		flushInterval = 50 * time.Millisecond
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		batch := make([]store.PersistRecord, 0, maxBatchSize)
		ticker := time.NewTicker(flushInterval)
		defer ticker.Stop()

		flush := func() {
			if len(batch) == 0 {
				return
			}
			p.flushBatch(batch)
			batch = batch[:0]
			p.metrics.PersistQueueDepth.Store(int64(len(persistCh)))
		}

		for {
			select {
			case item, ok := <-persistCh:
				if !ok {
					flush()
					p.metrics.PersistQueueDepth.Store(0)
					return
				}
				batch = append(batch, p.toPersistRecord(item))
				if len(batch) >= maxBatchSize {
					flush()
				}
			case <-ticker.C:
				flush()
			}
		}
	}()

	// 2. Single ordered state processor (parse -> inventory -> detection -> correlation)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(persistCh)

		iface := p.cfg.Capture.Interface
		if iface == "" {
			iface = p.source.Description()
		}
		opts := protocol.ParserOptions{
			SensorID:         p.cfg.Sensor.ID,
			Interface:        iface,
			CollectDNSNames:  p.cfg.Privacy.CollectDNSNames,
			CollectHostnames: p.cfg.Privacy.CollectHostnames,
			Offline:          p.offline,
		}

		for pkt := range pktCh {
			start := time.Now()
			p.metrics.QueueDepth.Store(int64(len(pktCh)))

			obs, err := protocol.ParseFrame(pkt.Data, pkt.Timestamp, pkt.WireLength, opts)
			if err != nil {
				p.metrics.ParserErrors.Add(1)
				continue
			}
			p.metrics.PacketsParsed.Add(1)
			p.metrics.RecordObservation(obs.Timestamp)

			invRes := p.tracker.Observe(obs, p.cfg.Privacy.CollectHostnames)
			events := p.engine.Evaluate(obs, invRes)
			if len(events) > 0 {
				p.metrics.EventsEmitted.Add(uint64(len(events)))
			}

			var firstInc *model.Incident
			for _, ev := range events {
				if inc, ok := p.correlator.Correlate(ev); ok {
					cp := inc
					firstInc = &cp
					p.metrics.IncidentsUpdated.Add(1)
				}
				if p.onEvent != nil {
					p.onEvent("event", ev)
				}
			}

			item := persistItem{
				device:   invRes.Device,
				binding:  invRes.Binding,
				edge:     invRes.EdgeDelta,
				events:   events,
				incident: firstInc,
			}

			if p.offline {
				// For deterministic offline replay, do not drop persistence items.
				persistCh <- item
			} else {
				select {
				case persistCh <- item:
				default:
					p.metrics.PersistQueueDrops.Add(1)
				}
			}
			p.metrics.PersistQueueDepth.Store(int64(len(persistCh)))
			p.metrics.RecordProcessingLag(time.Since(start))
		}
		p.metrics.QueueDepth.Store(0)
	}()

	// 3. Capture loop
	err := p.source.ReadPackets(ctx, pktCh, func() {
		p.metrics.QueueDrops.Add(1)
	})
	// Update kernel drops if available
	st := p.source.Stats()
	p.metrics.KernelDrops.Store(st.KernelDrops)
	p.metrics.KernelIfDrops.Store(st.KernelIfDrops)
	p.metrics.PacketsCaptured.Store(p.metrics.PacketsParsed.Load() + p.metrics.ParserErrors.Load())

	close(pktCh)
	wg.Wait()
	return err
}

func (p *Pipeline) toPersistRecord(item persistItem) store.PersistRecord {
	rec := store.PersistRecord{
		Device:  item.device,
		Binding: item.binding,
		Events:  item.events,
	}
	if item.edge != nil {
		rec.EdgeSrc = item.edge.Source
		rec.EdgeDst = item.edge.Target
		rec.EdgeKind = item.edge.Kind
		rec.EdgeEv = item.edge.Evidence
		rec.EdgeCount = item.edge.Count
	}
	if len(item.events) > 0 {
		rec.Incidents = make([]model.Incident, len(item.events))
		for i, ev := range item.events {
			if inc, ok := p.correlator.Correlate(ev); ok {
				rec.Incidents[i] = inc
			}
		}
	}
	return rec
}

func (p *Pipeline) flushBatch(batch []store.PersistRecord) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	updated, err := p.store.PersistBatch(ctx, batch)
	if err != nil {
		p.metrics.PersistErrors.Add(uint64(len(batch)))
		p.logger.Error("persist batch failed", "size", len(batch), "err", err)
		return
	}
	if p.onEvent != nil {
		for _, inc := range updated {
			p.onEvent("incident", inc)
		}
	}
}
