package detection

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/aminex123/netsentinel/internal/config"
	"github.com/aminex123/netsentinel/internal/inventory"
	"github.com/aminex123/netsentinel/internal/model"
)

const (
	RuleARPBindingChange    = "ARP_BINDING_CHANGE"
	RuleGatewayMACChange    = "GATEWAY_MAC_CHANGE"
	RuleIPConflict          = "IP_CONFLICT"
	RuleARPRate             = "ARP_RATE"
	RuleARPRetry            = "ARP_RETRY"
	RuleUnexpectedSubnet    = "UNEXPECTED_SUBNET"
	RuleARPMACMismatch      = "ARP_MAC_MISMATCH"
	RuleDHCPUntrustedServer = "DHCP_UNTRUSTED_SERVER"
	RuleDHCPMultipleServers = "DHCP_MULTIPLE_SERVERS"
	RuleNewDevice           = "NEW_DEVICE"
	RuleLocalMAC            = "LOCAL_MAC"
	RulePortPattern         = "PORT_PATTERN"
	RuleDNSConflict         = "DNS_CONFLICT"

	maxStateEntries = 16384
)

type bindingClaim struct {
	mac       string
	firstSeen time.Time
	lastSeen  time.Time
	count     int
}

type timeStampedItem struct {
	ts  time.Time
	val string
}

// Engine executes bounded, evidence-based passive detection rules.
// Single-writer design: invoked from the ordered state processor.
type Engine struct {
	cfg *config.Config

	// Bounded rolling state maps
	ipBindings  map[string][]bindingClaim
	arpRate     map[string][]time.Time
	arpRetry    map[string][]time.Time
	dhcpTx      map[string]map[string]time.Time
	seenDHCP    map[string]struct{}
	portScans   map[string]map[uint16]time.Time
	dnsAnswers  map[string]map[string]time.Time
	activeDedup map[string]*model.DetectionEvent
}

func NewEngine(cfg *config.Config) *Engine {
	return &Engine{
		cfg:         cfg,
		ipBindings:  make(map[string][]bindingClaim),
		arpRate:     make(map[string][]time.Time),
		arpRetry:    make(map[string][]time.Time),
		dhcpTx:      make(map[string]map[string]time.Time),
		seenDHCP:    make(map[string]struct{}),
		portScans:   make(map[string]map[uint16]time.Time),
		dnsAnswers:  make(map[string]map[string]time.Time),
		activeDedup: make(map[string]*model.DetectionEvent),
	}
}

// Evaluate processes one normalized observation and returns newly created or updated events.
func (e *Engine) Evaluate(obs model.Observation, inv inventory.UpdateResult) []model.DetectionEvent {
	var events []model.DetectionEvent
	scope := obs.ScopeKey()
	ts := obs.Timestamp

	// Inventory-backed rules
	if inv.IsNewMAC && inv.Device != nil && e.cfg.Rules.NewDevice.IsEnabled(true) {
		sev := ruleSeverity(e.cfg.Rules.NewDevice.Severity, model.SeverityInfo)
		ev := e.emit(
			RuleNewDevice, scope, inv.Device.MAC, sev, 0.9, ts,
			fmt.Sprintf("new:%s:%s", scope, inv.Device.MAC),
			model.EvidenceSample{Timestamp: ts, Summary: "First observation of scoped MAC", SrcMAC: inv.Device.MAC, SrcIP: obs.SrcIP, Protocol: string(obs.Protocol)},
			fmt.Sprintf("Previously unseen MAC %s appeared in scope %s.", inv.Device.MAC, scope),
			"Verify whether this device is authorized on the segment. Private/randomized MAC rotation on phones and laptops is normal.",
		)
		if ev != nil {
			events = append(events, *ev)
		}
	}

	if inv.IsNewMAC && inv.IsLocal && inv.Device != nil && e.cfg.Rules.LocalMAC.IsEnabled(true) {
		sev := ruleSeverity(e.cfg.Rules.LocalMAC.Severity, model.SeverityInfo)
		ev := e.emit(
			RuleLocalMAC, scope, inv.Device.MAC, sev, 1.0, ts,
			fmt.Sprintf("localmac:%s:%s", scope, inv.Device.MAC),
			model.EvidenceSample{Timestamp: ts, Summary: "Locally administered unicast MAC bit set", SrcMAC: inv.Device.MAC, Protocol: string(obs.Protocol)},
			fmt.Sprintf("MAC %s has the locally administered bit set. This is informational only and not proof of spoofing.", inv.Device.MAC),
			"Expect randomized MAC addresses on modern mobile OSes, VMs, and containers; correlate with DHCP/inventory if unexpected.",
		)
		if ev != nil {
			events = append(events, *ev)
		}
	}

	switch obs.Protocol {
	case model.ProtoARP:
		events = append(events, e.evalARP(obs)...)
	case model.ProtoDHCPv4:
		events = append(events, e.evalDHCP(obs)...)
	case model.ProtoTCP:
		events = append(events, e.evalTCP(obs)...)
	case model.ProtoDNS:
		events = append(events, e.evalDNS(obs)...)
	}

	return events
}

func (e *Engine) evalARP(obs model.Observation) []model.DetectionEvent {
	var events []model.DetectionEvent
	scope := obs.ScopeKey()
	ts := obs.Timestamp
	senderMAC := obs.ARPSenderMAC
	senderIP := obs.ARPSenderIP

	// 1. ARP_MAC_MISMATCH: Ethernet source differs from ARP sender hardware address
	if e.cfg.Rules.ARPMACMismatch.IsEnabled(true) && obs.SrcMAC != "" && senderMAC != "" && obs.SrcMAC != senderMAC {
		sev := ruleSeverity(e.cfg.Rules.ARPMACMismatch.Severity, model.SeverityMedium)
		ev := e.emit(
			RuleARPMACMismatch, scope, senderMAC, sev, 0.75, ts,
			fmt.Sprintf("arpmismatch:%s:%s:%s", scope, obs.SrcMAC, senderMAC),
			model.EvidenceSample{
				Timestamp: ts,
				Summary:   fmt.Sprintf("Ethernet src %s != ARP sender %s", obs.SrcMAC, senderMAC),
				SrcMAC:    obs.SrcMAC,
				DstMAC:    obs.DstMAC,
				SrcIP:     senderIP,
				DstIP:     obs.ARPTargetIP,
				Protocol:  "arp",
			},
			fmt.Sprintf("Frame Ethernet source MAC (%s) does not match ARP sender hardware address (%s).", obs.SrcMAC, senderMAC),
			"Check for virtualization bridges, proxy ARP, or relay appliances before escalating.",
		)
		if ev != nil {
			events = append(events, *ev)
		}
	}

	// 2. ARP_RATE: frames per source in rolling window
	if e.cfg.Rules.ARPRate.IsEnabled(true) && !e.cfg.IsAuthorizedScanner(senderIP, senderMAC) {
		threshold := positiveOr(e.cfg.Rules.ARPRate.Threshold, 100)
		win := time.Duration(positiveOr(e.cfg.Rules.ARPRate.WindowSeconds, 10)) * time.Second
		key := scope + "|" + senderMAC
		if len(e.arpRate) >= maxStateEntries {
			delete(e.arpRate, key)
		}
		list := appendTrimTimes(e.arpRate[key], ts, win)
		e.arpRate[key] = list
		if len(list) > threshold {
			sev := ruleSeverity(e.cfg.Rules.ARPRate.Severity, model.SeverityMedium)
			ev := e.emit(
				RuleARPRate, scope, senderMAC, sev, 0.8, ts,
				fmt.Sprintf("arprate:%s:%s", scope, senderMAC),
				model.EvidenceSample{
					Timestamp: ts,
					Summary:   fmt.Sprintf("%d ARP frames in %s window", len(list), win),
					SrcMAC:    senderMAC,
					SrcIP:     senderIP,
					DstIP:     obs.ARPTargetIP,
					Protocol:  "arp",
				},
				fmt.Sprintf("Source %s sent %d ARP frames within %s (threshold %d).", senderMAC, len(list), win, threshold),
				"Verify whether an authorized scanner, network discovery job, or misconfigured host is generating ARP bursts.",
			)
			if ev != nil {
				events = append(events, *ev)
			}
		}
	}

	// 3. ARP_RETRY: repeated requests for same source/target pair within window
	if e.cfg.Rules.ARPRetry.IsEnabled(true) && obs.ARPOpcode == 1 && !model.IsZeroIP(obs.ARPTargetIP) {
		threshold := positiveOr(e.cfg.Rules.ARPRetry.Threshold, 5)
		win := time.Duration(positiveOr(e.cfg.Rules.ARPRetry.WindowSeconds, 30)) * time.Second
		key := fmt.Sprintf("%s|%s->%s", scope, senderMAC, obs.ARPTargetIP)
		if len(e.arpRetry) >= maxStateEntries {
			delete(e.arpRetry, key)
		}
		list := appendTrimTimes(e.arpRetry[key], ts, win)
		e.arpRetry[key] = list
		if len(list) >= threshold {
			sev := ruleSeverity(e.cfg.Rules.ARPRetry.Severity, model.SeverityLow)
			ev := e.emit(
				RuleARPRetry, scope, fmt.Sprintf("%s->%s", senderIPOrMAC(senderIP, senderMAC), obs.ARPTargetIP), sev, 0.7, ts,
				fmt.Sprintf("arpretry:%s:%s->%s", scope, senderMAC, obs.ARPTargetIP),
				model.EvidenceSample{
					Timestamp: ts,
					Summary:   fmt.Sprintf("Repeated ARP request #%d for %s", len(list), obs.ARPTargetIP),
					SrcMAC:    senderMAC,
					SrcIP:     senderIP,
					DstIP:     obs.ARPTargetIP,
					Protocol:  "arp",
				},
				fmt.Sprintf("Source %s (%s) sent %d ARP requests for %s within %s. Capture alone cannot prove the target sent no reply.", senderIPOrMAC(senderIP, senderMAC), senderMAC, len(list), obs.ARPTargetIP, win),
				"Check if target host is offline, sleeping, firewalled, or on another VLAN/subnet.",
			)
			if ev != nil {
				events = append(events, *ev)
			}
		}
	}

	// Ignore ARP probes (0.0.0.0 sender IP) for subnet, gateway, binding, and conflict claims.
	if model.IsZeroIP(senderIP) || model.IsZeroOrMulticastMAC(senderMAC) {
		return events
	}

	// 4. UNEXPECTED_SUBNET: sender IPv4 outside configured expected CIDRs
	if e.cfg.Rules.UnexpectedSubnet.IsEnabled(true) && len(e.cfg.ExpectedPrefixes()) > 0 && !e.cfg.IsExpectedIPv4(senderIP) {
		sev := ruleSeverity(e.cfg.Rules.UnexpectedSubnet.Severity, model.SeverityLow)
		ev := e.emit(
			RuleUnexpectedSubnet, scope, senderIP, sev, 0.85, ts,
			fmt.Sprintf("unexpsubnet:%s:%s:%s", scope, senderIP, senderMAC),
			model.EvidenceSample{
				Timestamp: ts,
				Summary:   fmt.Sprintf("ARP sender IP %s outside expected CIDRs", senderIP),
				SrcMAC:    senderMAC,
				SrcIP:     senderIP,
				DstIP:     obs.ARPTargetIP,
				Protocol:  "arp",
			},
			fmt.Sprintf("ARP sender %s (%s) uses an IPv4 address outside configured expected_cidrs.", senderIP, senderMAC),
			"Confirm whether multiple subnets intentionally share this L2 segment (e.g., secondary subnet, guest router, or misconfigured static IP).",
		)
		if ev != nil {
			events = append(events, *ev)
		}
	}

	// 5. GATEWAY_MAC_CHANGE: observed claim differs from EXPLICITLY configured trusted gateway MAC
	if e.cfg.Rules.GatewayMACChange.IsEnabled(true) {
		if trustedMAC, ok := e.cfg.TrustedGatewayMAC(senderIP); ok && senderMAC != trustedMAC && !e.cfg.IsAuthorizedHA(senderIP, senderMAC) {
			sev := ruleSeverity(e.cfg.Rules.GatewayMACChange.Severity, model.SeverityHigh)
			ev := e.emit(
				RuleGatewayMACChange, scope, senderIP, sev, 0.9, ts,
				fmt.Sprintf("gwchange:%s:%s:%s", scope, senderIP, senderMAC),
				model.EvidenceSample{
					Timestamp: ts,
					Summary:   fmt.Sprintf("Gateway %s claimed by %s (trusted: %s)", senderIP, senderMAC, trustedMAC),
					SrcMAC:    senderMAC,
					SrcIP:     senderIP,
					DstIP:     obs.ARPTargetIP,
					Protocol:  "arp",
				},
				fmt.Sprintf("High suspicion: IP %s is configured as trusted gateway (%s) but was claimed via ARP by %s. Anomaly alone does not confirm an attack.", senderIP, trustedMAC, senderMAC),
				"Verify gateway hardware replacement, HA failover, or switch MAC table immediately.",
			)
			if ev != nil {
				events = append(events, *ev)
			}
		}
	}

	// 6. ARP_BINDING_CHANGE & IP_CONFLICT (skip configured HA pairs)
	if !e.cfg.IsAuthorizedHA(senderIP, senderMAC) {
		bindWin := time.Duration(positiveOr(e.cfg.Rules.ARPBindingChange.WindowSeconds, 600)) * time.Second
		conflictWin := time.Duration(positiveOr(e.cfg.Rules.IPConflict.WindowSeconds, 60)) * time.Second
		conflictMin := positiveOr(e.cfg.Rules.IPConflict.Threshold, 2)

		bindKey := scope + "|" + senderIP
		if len(e.ipBindings) >= maxStateEntries {
			delete(e.ipBindings, bindKey)
		}
		claims := e.ipBindings[bindKey]
		// Trim expired claims
		kept := claims[:0]
		for _, c := range claims {
			if ts.Sub(c.lastSeen) <= bindWin {
				kept = append(kept, c)
			}
		}
		claims = kept

		found := false
		for i := range claims {
			if claims[i].mac == senderMAC {
				claims[i].lastSeen = ts
				claims[i].count++
				found = true
				break
			}
		}
		if !found {
			claims = append(claims, bindingClaim{mac: senderMAC, firstSeen: ts, lastSeen: ts, count: 1})
		}
		e.ipBindings[bindKey] = claims

		if e.cfg.Rules.ARPBindingChange.IsEnabled(true) && len(claims) >= 2 && !found {
			prev := claims[len(claims)-2].mac
			sev := ruleSeverity(e.cfg.Rules.ARPBindingChange.Severity, model.SeverityMedium)
			ev := e.emit(
				RuleARPBindingChange, scope, senderIP, sev, 0.7, ts,
				fmt.Sprintf("bindchg:%s:%s:%s->%s", scope, senderIP, prev, senderMAC),
				model.EvidenceSample{
					Timestamp: ts,
					Summary:   fmt.Sprintf("IP %s claimed by %s (previously %s)", senderIP, senderMAC, prev),
					SrcMAC:    senderMAC,
					SrcIP:     senderIP,
					Protocol:  "arp",
				},
				fmt.Sprintf("Scoped IPv4 %s was claimed by %s after being claimed by %s within %s.", senderIP, senderMAC, prev, bindWin),
				"Check DHCP lease reassignment, VM migration, or HA failover before treating as ARP spoofing.",
			)
			if ev != nil {
				events = append(events, *ev)
			}
		}

		if e.cfg.Rules.IPConflict.IsEnabled(true) {
			var active []bindingClaim
			for _, c := range claims {
				if ts.Sub(c.lastSeen) <= conflictWin && c.count >= conflictMin {
					active = append(active, c)
				}
			}
			if len(active) >= 2 {
				macs := make([]string, len(active))
				for i, a := range active {
					macs[i] = a.mac
				}
				sort.Strings(macs)
				sev := ruleSeverity(e.cfg.Rules.IPConflict.Severity, model.SeverityMedium)
				ev := e.emit(
					RuleIPConflict, scope, senderIP, sev, 0.8, ts,
					fmt.Sprintf("ipconflict:%s:%s:%s", scope, senderIP, strings.Join(macs, ",")),
					model.EvidenceSample{
						Timestamp: ts,
						Summary:   fmt.Sprintf("Multiple MACs repeatedly claiming %s: %s", senderIP, strings.Join(macs, ", ")),
						SrcMAC:    senderMAC,
						SrcIP:     senderIP,
						Protocol:  "arp",
					},
					fmt.Sprintf("Two or more distinct MACs (%s) repeatedly claimed %s within %s.", strings.Join(macs, ", "), senderIP, conflictWin),
					"Investigate duplicate static IP assignment, rogue device, or unconfigured HA pair.",
				)
				if ev != nil {
					events = append(events, *ev)
				}
			}
		}
	}

	return events
}

func (e *Engine) evalDHCP(obs model.Observation) []model.DetectionEvent {
	var events []model.DetectionEvent
	// Only inspect server OFFER (2) and ACK (5) messages
	if obs.DHCPType != 2 && obs.DHCPType != 5 {
		return events
	}
	serverID := obs.DHCPServerID
	if serverID == "" {
		serverID = obs.SrcIP
	}
	if serverID == "" || model.IsZeroIP(serverID) {
		return events
	}
	scope := obs.ScopeKey()
	ts := obs.Timestamp

	// DHCP_UNTRUSTED_SERVER
	if e.cfg.Rules.DHCPUntrustedServer.IsEnabled(true) {
		if e.cfg.HasTrustedDHCPServers() {
			if !e.cfg.IsTrustedDHCPServer(serverID) {
				sev := ruleSeverity(e.cfg.Rules.DHCPUntrustedServer.Severity, model.SeverityHigh)
				ev := e.emit(
					RuleDHCPUntrustedServer, scope, serverID, sev, 0.9, ts,
					fmt.Sprintf("dhcputrust:%s:%s", scope, serverID),
					model.EvidenceSample{
						Timestamp: ts,
						Summary:   fmt.Sprintf("DHCP msg type %d from untrusted server %s", obs.DHCPType, serverID),
						SrcMAC:    obs.SrcMAC,
						SrcIP:     serverID,
						Protocol:  "dhcpv4",
						Detail:    fmt.Sprintf("tx_id=0x%08x", obs.DHCPTxID),
					},
					fmt.Sprintf("High suspicion: DHCP OFFER/ACK observed from %s (%s), which is not in trusted_dhcp_servers.", serverID, obs.SrcMAC),
					"Confirm whether a rogue router, lab VM, or authorized backup DHCP server is active on the segment.",
				)
				if ev != nil {
					events = append(events, *ev)
				}
			}
		} else {
			// No allowlist configured: report new server informationally
			sKey := scope + "|" + serverID
			if _, seen := e.seenDHCP[sKey]; !seen {
				if len(e.seenDHCP) < maxStateEntries {
					e.seenDHCP[sKey] = struct{}{}
				}
				ev := e.emit(
					RuleDHCPUntrustedServer, scope, serverID, model.SeverityInfo, 0.6, ts,
					fmt.Sprintf("dhcpnew:%s:%s", scope, serverID),
					model.EvidenceSample{
						Timestamp: ts,
						Summary:   fmt.Sprintf("DHCP server %s observed (no allowlist configured)", serverID),
						SrcMAC:    obs.SrcMAC,
						SrcIP:     serverID,
						Protocol:  "dhcpv4",
					},
					fmt.Sprintf("DHCP server %s (%s) observed; no trusted_dhcp_servers allowlist is configured, so this is informational.", serverID, obs.SrcMAC),
					"Add verified DHCP server IPs to network.trusted_dhcp_servers to enable untrusted server alerting.",
				)
				if ev != nil {
					events = append(events, *ev)
				}
			}
		}
	}

	// DHCP_MULTIPLE_SERVERS for same client transaction ID
	if e.cfg.Rules.DHCPMultipleServers.IsEnabled(true) && obs.DHCPTxID != 0 {
		win := time.Duration(positiveOr(e.cfg.Rules.DHCPMultipleServers.WindowSeconds, 30)) * time.Second
		txKey := fmt.Sprintf("%s|%08x", scope, obs.DHCPTxID)
		if len(e.dhcpTx) >= maxStateEntries {
			delete(e.dhcpTx, txKey)
		}
		servers := e.dhcpTx[txKey]
		if servers == nil {
			servers = make(map[string]time.Time)
			e.dhcpTx[txKey] = servers
		}
		servers[serverID] = ts
		for s, seenAt := range servers {
			if ts.Sub(seenAt) > win {
				delete(servers, s)
			}
		}
		if len(servers) >= 2 {
			list := make([]string, 0, len(servers))
			for s := range servers {
				list = append(list, s)
			}
			sort.Strings(list)
			sev := ruleSeverity(e.cfg.Rules.DHCPMultipleServers.Severity, model.SeverityMedium)
			ev := e.emit(
				RuleDHCPMultipleServers, scope, fmt.Sprintf("tx:0x%08x", obs.DHCPTxID), sev, 0.8, ts,
				fmt.Sprintf("dhcpmulti:%s:%s", scope, strings.Join(list, ",")),
				model.EvidenceSample{
					Timestamp: ts,
					Summary:   fmt.Sprintf("Multiple DHCP servers for tx 0x%08x: %s", obs.DHCPTxID, strings.Join(list, ", ")),
					SrcMAC:    obs.SrcMAC,
					SrcIP:     serverID,
					Protocol:  "dhcpv4",
				},
				fmt.Sprintf("Multiple DHCP server identifiers (%s) responded to transaction 0x%08x.", strings.Join(list, ", "), obs.DHCPTxID),
				"Verify if redundant DHCP servers are expected; otherwise inspect the unexpected server.",
			)
			if ev != nil {
				events = append(events, *ev)
			}
		}
	}

	return events
}

func (e *Engine) evalTCP(obs model.Observation) []model.DetectionEvent {
	if !e.cfg.Rules.PortPattern.IsEnabled(false) {
		return nil
	}
	// SYN without ACK
	if obs.TCPFlags&model.TCPFlagSYN == 0 || obs.TCPFlags&model.TCPFlagACK != 0 {
		return nil
	}
	if e.cfg.IsAuthorizedScanner(obs.SrcIP, obs.SrcMAC) {
		return nil
	}
	scope := obs.ScopeKey()
	ts := obs.Timestamp
	threshold := positiveOr(e.cfg.Rules.PortPattern.Threshold, 20)
	win := time.Duration(positiveOr(e.cfg.Rules.PortPattern.WindowSeconds, 60)) * time.Second

	key := scope + "|" + obs.SrcIP
	if len(e.portScans) >= maxStateEntries {
		delete(e.portScans, key)
	}
	ports := e.portScans[key]
	if ports == nil {
		ports = make(map[uint16]time.Time)
		e.portScans[key] = ports
	}
	ports[obs.DstPort] = ts
	for p, seenAt := range ports {
		if ts.Sub(seenAt) > win {
			delete(ports, p)
		}
	}
	if len(ports) >= threshold {
		sev := ruleSeverity(e.cfg.Rules.PortPattern.Severity, model.SeverityMedium)
		ev := e.emit(
			RulePortPattern, scope, obs.SrcIP, sev, 0.75, ts,
			fmt.Sprintf("portpat:%s:%s", scope, obs.SrcIP),
			model.EvidenceSample{
				Timestamp: ts,
				Summary:   fmt.Sprintf("TCP SYN to %d distinct destination ports in %s", len(ports), win),
				SrcMAC:    obs.SrcMAC,
				SrcIP:     obs.SrcIP,
				DstIP:     obs.DstIP,
				Protocol:  "tcp",
				Detail:    fmt.Sprintf("dst_port=%d", obs.DstPort),
			},
			fmt.Sprintf("Visible source %s attempted TCP SYN to %d distinct destination ports within %s.", obs.SrcIP, len(ports), win),
			"Confirm whether this host is performing authorized vulnerability scanning or monitoring.",
		)
		if ev != nil {
			return []model.DetectionEvent{*ev}
		}
	}
	return nil
}

func (e *Engine) evalDNS(obs model.Observation) []model.DetectionEvent {
	if !e.cfg.Rules.DNSConflict.IsEnabled(false) || !e.cfg.Privacy.CollectDNSNames {
		return nil
	}
	if !obs.DNSIsResp || obs.DNSQuery == "" || len(obs.DNSAnswers) == 0 {
		return nil
	}
	scope := obs.ScopeKey()
	ts := obs.Timestamp
	win := time.Duration(positiveOr(e.cfg.Rules.DNSConflict.WindowSeconds, 60)) * time.Second

	ansKey := strings.Join(sortedCopy(obs.DNSAnswers), ",")
	key := scope + "|" + obs.DNSQuery
	if len(e.dnsAnswers) >= maxStateEntries {
		delete(e.dnsAnswers, key)
	}
	seen := e.dnsAnswers[key]
	if seen == nil {
		seen = make(map[string]time.Time)
		e.dnsAnswers[key] = seen
	}
	seen[ansKey] = ts
	for a, seenAt := range seen {
		if ts.Sub(seenAt) > win {
			delete(seen, a)
		}
	}
	if len(seen) >= 2 {
		sev := ruleSeverity(e.cfg.Rules.DNSConflict.Severity, model.SeverityLow)
		ev := e.emit(
			RuleDNSConflict, scope, obs.DNSQuery, sev, 0.5, ts,
			fmt.Sprintf("dnsconflict:%s:%s", scope, obs.DNSQuery),
			model.EvidenceSample{
				Timestamp: ts,
				Summary:   fmt.Sprintf("Conflicting visible DNS answer sets for %s", obs.DNSQuery),
				SrcIP:     obs.SrcIP,
				Protocol:  "dns",
			},
			fmt.Sprintf("Different DNS answer sets were observed for %s within %s. CDN/load-balancing rotation is common.", obs.DNSQuery, win),
			"Verify resolver consistency only if internal domains unexpectedly change answers.",
		)
		if ev != nil {
			return []model.DetectionEvent{*ev}
		}
	}
	return nil
}

func (e *Engine) emit(
	ruleID, scope, subject string,
	sev model.Severity,
	confidence float64,
	ts time.Time,
	dedupKey string,
	sample model.EvidenceSample,
	explanation, investigation string,
) *model.DetectionEvent {
	if e.cfg.IsSuppressed(ruleID, subject, ts) {
		return nil
	}
	maxSamples := e.cfg.Correlation.MaxEvidenceSamples
	if maxSamples <= 0 {
		maxSamples = 20
	}

	if existing, ok := e.activeDedup[dedupKey]; ok {
		if ts.After(existing.LastSeen) {
			existing.LastSeen = ts
		}
		if ts.Before(existing.FirstSeen) {
			existing.FirstSeen = ts
		}
		existing.Count++
		if len(existing.Evidence) < maxSamples {
			existing.Evidence = append(existing.Evidence, sample)
		}
		existing.Explanation = explanation
		cp := *existing
		return &cp
	}

	if len(e.activeDedup) >= maxStateEntries {
		// Simple bounded eviction
		for k := range e.activeDedup {
			delete(e.activeDedup, k)
			break
		}
	}

	ev := &model.DetectionEvent{
		RuleID:        ruleID,
		ScopeKey:      scope,
		Subject:       subject,
		Severity:      sev,
		Confidence:    confidence,
		FirstSeen:     ts,
		LastSeen:      ts,
		Count:         1,
		Evidence:      []model.EvidenceSample{sample},
		Explanation:   explanation,
		Investigation: investigation,
		DedupKey:      dedupKey,
	}
	e.activeDedup[dedupKey] = ev
	cp := *ev
	return &cp
}

// ListRules returns effective configuration and limitations for all 13 rules.
func (e *Engine) ListRules() []model.RuleInfo {
	r := e.cfg.Rules
	return []model.RuleInfo{
		{ID: RuleARPBindingChange, Enabled: r.ARPBindingChange.IsEnabled(true), Severity: ruleSeverity(r.ARPBindingChange.Severity, model.SeverityMedium), WindowSeconds: positiveOr(r.ARPBindingChange.WindowSeconds, 600), Description: "Same scoped IPv4 claimed by a different MAC within window.", Limitations: "DHCP reassignment, VM migration, and failover can look identical."},
		{ID: RuleGatewayMACChange, Enabled: r.GatewayMACChange.IsEnabled(true), Severity: ruleSeverity(r.GatewayMACChange.Severity, model.SeverityHigh), Description: "Observed gateway ARP claim differs from explicitly configured trusted MAC.", Limitations: "Requires explicit trusted_gateways; never auto-trusts first observed MAC."},
		{ID: RuleIPConflict, Enabled: r.IPConflict.IsEnabled(true), Severity: ruleSeverity(r.IPConflict.Severity, model.SeverityMedium), Threshold: positiveOr(r.IPConflict.Threshold, 2), WindowSeconds: positiveOr(r.IPConflict.WindowSeconds, 60), Description: "Two distinct MACs repeatedly claim the same nonzero IPv4.", Limitations: "Excludes 0.0.0.0 probes and configured HA pairs."},
		{ID: RuleARPRate, Enabled: r.ARPRate.IsEnabled(true), Severity: ruleSeverity(r.ARPRate.Severity, model.SeverityMedium), Threshold: positiveOr(r.ARPRate.Threshold, 100), WindowSeconds: positiveOr(r.ARPRate.WindowSeconds, 10), Description: "ARP frame burst per source MAC within window.", Limitations: "Suppress authorized scanners to reduce noise."},
		{ID: RuleARPRetry, Enabled: r.ARPRetry.IsEnabled(true), Severity: ruleSeverity(r.ARPRetry.Severity, model.SeverityLow), Threshold: positiveOr(r.ARPRetry.Threshold, 5), WindowSeconds: positiveOr(r.ARPRetry.WindowSeconds, 30), Description: "Repeated ARP requests for the same target/source pair.", Limitations: "Reports repeated requests only; cannot prove target sent no reply."},
		{ID: RuleUnexpectedSubnet, Enabled: r.UnexpectedSubnet.IsEnabled(true), Severity: ruleSeverity(r.UnexpectedSubnet.Severity, model.SeverityLow), Description: "ARP sender IPv4 outside configured expected_cidrs.", Limitations: "Ignores 0.0.0.0 probes; secondary subnets may be legitimate."},
		{ID: RuleARPMACMismatch, Enabled: r.ARPMACMismatch.IsEnabled(true), Severity: ruleSeverity(r.ARPMACMismatch.Severity, model.SeverityMedium), Description: "Ethernet source MAC differs from ARP sender hardware address.", Limitations: "Proxy ARP, relays, and virtual bridges can cause mismatches."},
		{ID: RuleDHCPUntrustedServer, Enabled: r.DHCPUntrustedServer.IsEnabled(true), Severity: ruleSeverity(r.DHCPUntrustedServer.Severity, model.SeverityHigh), Description: "DHCP OFFER/ACK from server not in trusted_dhcp_servers.", Limitations: "If allowlist is empty, reports servers informationally."},
		{ID: RuleDHCPMultipleServers, Enabled: r.DHCPMultipleServers.IsEnabled(true), Severity: ruleSeverity(r.DHCPMultipleServers.Severity, model.SeverityMedium), WindowSeconds: positiveOr(r.DHCPMultipleServers.WindowSeconds, 30), Description: "Multiple DHCP server IDs seen for the same client transaction.", Limitations: "Redundant DHCP topologies legitimately trigger this."},
		{ID: RuleNewDevice, Enabled: r.NewDevice.IsEnabled(true), Severity: ruleSeverity(r.NewDevice.Severity, model.SeverityInfo), Description: "Previously unseen scoped MAC address observed.", Limitations: "Private/randomized MAC rotation is normal."},
		{ID: RuleLocalMAC, Enabled: r.LocalMAC.IsEnabled(true), Severity: ruleSeverity(r.LocalMAC.Severity, model.SeverityInfo), Description: "Locally administered unicast MAC bit set.", Limitations: "Informational only; not proof of spoofing."},
		{ID: RulePortPattern, Enabled: r.PortPattern.IsEnabled(false), Severity: ruleSeverity(r.PortPattern.Severity, model.SeverityMedium), Threshold: positiveOr(r.PortPattern.Threshold, 20), WindowSeconds: positiveOr(r.PortPattern.WindowSeconds, 60), Description: "Visible source attempts TCP SYN to many distinct destination ports.", Limitations: "Optional and off by default; only sees traffic visible to the sensor."},
		{ID: RuleDNSConflict, Enabled: r.DNSConflict.IsEnabled(false), Severity: ruleSeverity(r.DNSConflict.Severity, model.SeverityLow), WindowSeconds: positiveOr(r.DNSConflict.WindowSeconds, 60), Description: "Conflicting visible DNS answers for the same query.", Limitations: "Optional, off by default; requires privacy.collect_dns_names=true; CDNs trigger rotation."},
	}
}

func ruleSeverity(configured, fallback model.Severity) model.Severity {
	if model.ValidSeverity(configured) {
		return configured
	}
	return fallback
}

func positiveOr(val, fallback int) int {
	if val > 0 {
		return val
	}
	return fallback
}

func appendTrimTimes(list []time.Time, ts time.Time, win time.Duration) []time.Time {
	list = append(list, ts)
	kept := list[:0]
	for _, t := range list {
		if ts.Sub(t) <= win {
			kept = append(kept, t)
		}
	}
	if len(kept) > 1024 {
		kept = kept[len(kept)-1024:]
	}
	return kept
}

func senderIPOrMAC(ip, mac string) string {
	if ip != "" && !model.IsZeroIP(ip) {
		return ip
	}
	return mac
}

func sortedCopy(in []string) []string {
	cp := make([]string, len(in))
	copy(cp, in)
	sort.Strings(cp)
	return cp
}
