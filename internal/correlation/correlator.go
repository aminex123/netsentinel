package correlation

import (
	"fmt"
	"time"

	"github.com/aminex123/netsentinel/internal/detection"
	"github.com/aminex123/netsentinel/internal/model"
)

// Correlator groups related detection events into bounded incidents.
type Correlator struct {
	window time.Duration
}

func NewCorrelator(windowSeconds int) *Correlator {
	if windowSeconds <= 0 {
		windowSeconds = 120
	}
	return &Correlator{window: time.Duration(windowSeconds) * time.Second}
}

// IncidentCandidate describes how a detection event maps to an incident.
// Informational events (NEW_DEVICE, LOCAL_MAC) do not open incidents.
func (c *Correlator) Correlate(ev model.DetectionEvent) (model.Incident, bool) {
	if ev.Severity == model.SeverityInfo {
		return model.Incident{}, false
	}

	var key, title, summary string
	switch ev.RuleID {
	case detection.RuleGatewayMACChange, detection.RuleARPBindingChange, detection.RuleARPMACMismatch:
		// Group gateway changes, binding changes, and MAC mismatches within the correlation time bucket.
		bucket := ev.LastSeen.Truncate(c.window).Unix()
		key = fmt.Sprintf("l2-identity|%s|%d", ev.ScopeKey, bucket)
		title = "Potential L2 identity / ARP binding anomaly"
		summary = "Correlated ARP binding change, gateway claim change, or Ethernet/ARP MAC mismatch within the correlation window. Requires verification before concluding spoofing."
	case detection.RuleARPRetry:
		key = fmt.Sprintf("arp-retry|%s|%s", ev.ScopeKey, ev.Subject)
		title = fmt.Sprintf("Repeated ARP requests: %s", ev.Subject)
		summary = ev.Explanation
	case detection.RuleDHCPUntrustedServer, detection.RuleDHCPMultipleServers:
		bucket := ev.LastSeen.Truncate(c.window).Unix()
		key = fmt.Sprintf("dhcp|%s|%d", ev.ScopeKey, bucket)
		title = "DHCP server anomaly"
		summary = ev.Explanation
	default:
		key = fmt.Sprintf("%s|%s|%s", ev.RuleID, ev.ScopeKey, ev.Subject)
		title = fmt.Sprintf("%s: %s", ev.RuleID, ev.Subject)
		summary = ev.Explanation
	}

	return model.Incident{
		CorrelationKey: key,
		Title:          title,
		Severity:       ev.Severity,
		State:          model.StateOpen,
		FirstSeen:      ev.FirstSeen,
		LastSeen:       ev.LastSeen,
		Count:          1,
		Summary:        summary,
		EventIDs:       []int64{ev.ID},
	}, true
}
