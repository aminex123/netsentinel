package inventory

import (
	"fmt"
	"time"

	"github.com/aminex123/netsentinel/internal/model"
)

const (
	defaultMaxDevices = 16384
	defaultMaxEdges   = 32768
)

// UpdateResult captures changes produced by ingesting a single observation.
type UpdateResult struct {
	Device    *model.Device
	IsNewMAC  bool
	IsLocal   bool
	Binding   *model.Binding
	EdgeDelta *EdgeObservation
}

type EdgeObservation struct {
	Source   string
	Target   string
	Kind     string
	Evidence string
	Count    int64
}

type deviceEntry struct {
	device   model.Device
	bindings map[string]model.Binding
}

// Tracker maintains bounded, scoped in-memory inventory state.
// Single-writer design: called exclusively from the ordered state processor.
type Tracker struct {
	oui        *OUIDB
	maxDevices int
	maxEdges   int
	devices    map[string]*deviceEntry
	edges      map[string]*EdgeObservation
}

func NewTracker(oui *OUIDB, maxDevices int) *Tracker {
	if oui == nil {
		oui = NewOUIDB()
	}
	if maxDevices <= 0 {
		maxDevices = defaultMaxDevices
	}
	return &Tracker{
		oui:        oui,
		maxDevices: maxDevices,
		maxEdges:   defaultMaxEdges,
		devices:    make(map[string]*deviceEntry),
		edges:      make(map[string]*EdgeObservation),
	}
}

// Observe updates scoped MAC inventory and IP bindings strictly from evidence-bearing fields.
// Requested ARP target MAC/IP fields are NOT treated as verified device identity.
func (t *Tracker) Observe(obs model.Observation, collectHostnames bool) UpdateResult {
	var res UpdateResult
	scope := obs.ScopeKey()

	// Determine the authoritative source MAC/IP for this frame
	srcMAC := obs.SrcMAC
	srcIP := obs.SrcIP
	source := string(obs.Protocol)
	confidence := 0.7

	if obs.Protocol == model.ProtoARP {
		// Use ARP sender fields for identity claim, not target fields.
		if !model.IsZeroOrMulticastMAC(obs.ARPSenderMAC) {
			srcMAC = obs.ARPSenderMAC
		}
		if !model.IsZeroIP(obs.ARPSenderIP) {
			srcIP = obs.ARPSenderIP
		} else {
			srcIP = "" // Do not bind 0.0.0.0 ARP probes
		}
		source = "arp_sender"
		confidence = 0.8
	}

	if srcMAC == "" || model.IsZeroOrMulticastMAC(srcMAC) {
		return res
	}

	key := scope + "|" + srcMAC
	entry, exists := t.devices[key]
	if !exists {
		if len(t.devices) >= t.maxDevices {
			t.evictOldest()
		}
		local := model.IsLocallyAdministeredMAC(srcMAC)
		vendor := t.oui.Lookup(srcMAC)
		tags := []string{}
		if local {
			tags = append(tags, "local_mac")
		}
		if obs.Offline {
			tags = append(tags, "offline")
		}
		entry = &deviceEntry{
			device: model.Device{
				ScopeKey:         scope,
				MAC:              srcMAC,
				Vendor:           vendor,
				LocalMAC:         local,
				FirstSeen:        obs.Timestamp,
				LastSeen:         obs.Timestamp,
				EvidenceSource:   source,
				Confidence:       confidence,
				ObservationCount: 0,
				Tags:             tags,
			},
			bindings: make(map[string]model.Binding),
		}
		t.devices[key] = entry
		res.IsNewMAC = true
		res.IsLocal = local
	}

	if obs.Timestamp.Before(entry.device.FirstSeen) {
		entry.device.FirstSeen = obs.Timestamp
	}
	if obs.Timestamp.After(entry.device.LastSeen) {
		entry.device.LastSeen = obs.Timestamp
	}
	entry.device.ObservationCount++

	if collectHostnames && obs.DHCPHostname != "" {
		entry.device.Hostname = obs.DHCPHostname
	}

	if srcIP != "" && !model.IsZeroIP(srcIP) {
		b, bExists := entry.bindings[srcIP]
		if !bExists {
			if len(entry.bindings) < 32 {
				b = model.Binding{
					IP:         srcIP,
					FirstSeen:  obs.Timestamp,
					LastSeen:   obs.Timestamp,
					Source:     source,
					Confidence: confidence,
				}
				entry.bindings[srcIP] = b
				res.Binding = &b
			}
		} else {
			if obs.Timestamp.After(b.LastSeen) {
				b.LastSeen = obs.Timestamp
			}
			entry.bindings[srcIP] = b
			res.Binding = &b
		}
	}

	// Copy device snapshot
	devCopy := entry.device
	ips := make([]string, 0, len(entry.bindings))
	for ip := range entry.bindings {
		ips = append(ips, ip)
	}
	devCopy.IPs = ips
	res.Device = &devCopy

	// Record observed unicast L2/L3 edge evidence
	if obs.DstMAC != "" && !model.IsZeroOrMulticastMAC(obs.DstMAC) && obs.DstMAC != srcMAC {
		eKind := "observed_traffic"
		if obs.Protocol == model.ProtoARP {
			eKind = "arp_exchange"
		} else if obs.Protocol == model.ProtoDHCPv4 {
			eKind = "dhcp_exchange"
		}
		eKey := fmt.Sprintf("%s|%s->%s|%s", scope, srcMAC, obs.DstMAC, eKind)
		edge, ok := t.edges[eKey]
		if !ok {
			if len(t.edges) < t.maxEdges {
				edge = &EdgeObservation{
					Source:   scope + "|" + srcMAC,
					Target:   scope + "|" + obs.DstMAC,
					Kind:     eKind,
					Evidence: fmt.Sprintf("Observed %s frame", obs.Protocol),
				}
				t.edges[eKey] = edge
			}
		}
		if edge != nil {
			edge.Count++
			cp := *edge
			res.EdgeDelta = &cp
		}
	}

	return res
}

// Edges returns a snapshot of observed evidence-backed edges.
func (t *Tracker) Edges() []EdgeObservation {
	out := make([]EdgeObservation, 0, len(t.edges))
	for _, e := range t.edges {
		out = append(out, *e)
	}
	return out
}

func (t *Tracker) DeviceCount() int { return len(t.devices) }

func (t *Tracker) evictOldest() {
	var (
		oldestKey string
		oldestTS  time.Time
	)
	for k, e := range t.devices {
		if oldestKey == "" || e.device.LastSeen.Before(oldestTS) {
			oldestKey = k
			oldestTS = e.device.LastSeen
		}
	}
	if oldestKey != "" {
		delete(t.devices, oldestKey)
	}
}
