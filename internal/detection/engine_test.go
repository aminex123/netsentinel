package detection

import (
	"testing"
	"time"

	"github.com/aminex123/netsentinel/internal/config"
	"github.com/aminex123/netsentinel/internal/inventory"
	"github.com/aminex123/netsentinel/internal/model"
)

func boolPtr(v bool) *bool { return &v }

func baseCfg() *config.Config {
	cfg := config.Default()
	cfg.Network.ExpectedCIDRs = []string{"192.0.2.0/24"}
	cfg.Network.TrustedGateways = []config.TrustedGateway{{IP: "192.0.2.1", MAC: "00:53:00:00:00:01"}}
	cfg.Network.TrustedDHCPServers = []string{"192.0.2.1"}
	cfg.Network.HAPairs = []config.HAPair{{IP: "192.0.2.254", MACs: []string{"00:00:5e:00:01:01", "02:00:5e:00:01:02"}}}
	cfg.Network.AuthorizedScanners = []string{"192.0.2.200"}
	if err := cfg.Validate(); err != nil {
		panic(err)
	}
	return cfg
}

func arpObs(ts time.Time, ethSrc, senderMAC, senderIP, targetIP string, op uint16) model.Observation {
	return model.Observation{
		SchemaVersion: 1,
		Timestamp:     ts,
		SensorID:      "s1",
		Interface:     "eth0",
		VLANStack:     []uint16{},
		Protocol:      model.ProtoARP,
		SrcMAC:        ethSrc,
		DstMAC:        "ff:ff:ff:ff:ff:ff",
		ARPOpcode:     op,
		ARPSenderMAC:  senderMAC,
		ARPSenderIP:   senderIP,
		ARPTargetIP:   targetIP,
	}
}

func hasRule(events []model.DetectionEvent, ruleID string) bool {
	for _, ev := range events {
		if ev.RuleID == ruleID {
			return true
		}
	}
	return false
}

func TestAll13RulesAndFalsePositives(t *testing.T) {
	t0 := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)

	t.Run("ARP_BINDING_CHANGE positive and HA exclusion", func(t *testing.T) {
		cfg := baseCfg()
		eng := NewEngine(cfg)
		tr := inventory.NewTracker(nil, 100)

		o1 := arpObs(t0, "00:53:00:00:00:10", "00:53:00:00:00:10", "192.0.2.10", "192.0.2.1", 1)
		o2 := arpObs(t0.Add(30*time.Second), "00:53:00:00:00:11", "00:53:00:00:00:11", "192.0.2.10", "192.0.2.1", 1)
		_ = eng.Evaluate(o1, tr.Observe(o1, false))
		evs := eng.Evaluate(o2, tr.Observe(o2, false))
		if !hasRule(evs, RuleARPBindingChange) {
			t.Fatalf("expected %s", RuleARPBindingChange)
		}

		// Outside 10 min window should not trigger
		o3 := arpObs(t0.Add(15*time.Minute), "00:53:00:00:00:12", "00:53:00:00:00:12", "192.0.2.10", "192.0.2.1", 1)
		if hasRule(eng.Evaluate(o3, tr.Observe(o3, false)), RuleARPBindingChange) {
			t.Fatalf("unexpected %s outside window", RuleARPBindingChange)
		}

		// Authorized HA pair must not trigger
		ha1 := arpObs(t0, "00:00:5e:00:01:01", "00:00:5e:00:01:01", "192.0.2.254", "192.0.2.1", 1)
		ha2 := arpObs(t0.Add(2*time.Second), "02:00:5e:00:01:02", "02:00:5e:00:01:02", "192.0.2.254", "192.0.2.1", 1)
		_ = eng.Evaluate(ha1, tr.Observe(ha1, false))
		if hasRule(eng.Evaluate(ha2, tr.Observe(ha2, false)), RuleARPBindingChange) {
			t.Fatalf("HA pair should not trigger %s", RuleARPBindingChange)
		}
	})

	t.Run("GATEWAY_MAC_CHANGE positive, normal reply, and unconfigured gateway", func(t *testing.T) {
		cfg := baseCfg()
		eng := NewEngine(cfg)
		tr := inventory.NewTracker(nil, 100)

		okReply := arpObs(t0, "00:53:00:00:00:01", "00:53:00:00:00:01", "192.0.2.1", "192.0.2.10", 2)
		if hasRule(eng.Evaluate(okReply, tr.Observe(okReply, false)), RuleGatewayMACChange) {
			t.Fatalf("trusted gateway reply must not trigger %s", RuleGatewayMACChange)
		}

		badReply := arpObs(t0.Add(time.Second), "00:53:00:00:00:99", "00:53:00:00:00:99", "192.0.2.1", "192.0.2.10", 2)
		if !hasRule(eng.Evaluate(badReply, tr.Observe(badReply, false)), RuleGatewayMACChange) {
			t.Fatalf("expected %s", RuleGatewayMACChange)
		}

		// When no trusted gateway is configured, never auto-trust first MAC
		cfgNone := config.Default()
		_ = cfgNone.Validate()
		engNone := NewEngine(cfgNone)
		if hasRule(engNone.Evaluate(badReply, tr.Observe(badReply, false)), RuleGatewayMACChange) {
			t.Fatalf("unconfigured gateway must not trigger %s", RuleGatewayMACChange)
		}
	})

	t.Run("IP_CONFLICT positive and probe ignored", func(t *testing.T) {
		eng := NewEngine(baseCfg())
		tr := inventory.NewTracker(nil, 100)

		// 0.0.0.0 probe must not trigger conflict or unexpected subnet
		probe := arpObs(t0, "00:53:00:00:00:20", "00:53:00:00:00:20", "0.0.0.0", "192.0.2.50", 1)
		evs := eng.Evaluate(probe, tr.Observe(probe, false))
		if hasRule(evs, RuleIPConflict) || hasRule(evs, RuleUnexpectedSubnet) {
			t.Fatalf("ARP probe must not trigger conflict/subnet: %+v", evs)
		}

		a := arpObs(t0.Add(1*time.Second), "00:53:00:00:00:21", "00:53:00:00:00:21", "192.0.2.50", "192.0.2.1", 1)
		b := arpObs(t0.Add(2*time.Second), "00:53:00:00:00:22", "00:53:00:00:00:22", "192.0.2.50", "192.0.2.1", 1)
		_ = eng.Evaluate(a, tr.Observe(a, false))
		_ = eng.Evaluate(b, tr.Observe(b, false))
		_ = eng.Evaluate(arpObs(t0.Add(3*time.Second), "00:53:00:00:00:21", "00:53:00:00:00:21", "192.0.2.50", "192.0.2.1", 1), tr.Observe(a, false))
		evs = eng.Evaluate(arpObs(t0.Add(4*time.Second), "00:53:00:00:00:22", "00:53:00:00:00:22", "192.0.2.50", "192.0.2.1", 1), tr.Observe(b, false))
		if !hasRule(evs, RuleIPConflict) {
			t.Fatalf("expected %s", RuleIPConflict)
		}
	})

	t.Run("ARP_RATE positive and authorized scanner exclusion", func(t *testing.T) {
		cfg := baseCfg()
		cfg.Rules.ARPRate.Threshold = 5
		cfg.Rules.ARPRate.WindowSeconds = 10
		eng := NewEngine(cfg)
		tr := inventory.NewTracker(nil, 100)

		var fired bool
		for i := 0; i < 7; i++ {
			o := arpObs(t0.Add(time.Duration(i)*100*time.Millisecond), "00:53:00:00:00:30", "00:53:00:00:00:30", "192.0.2.30", "192.0.2.1", 1)
			if hasRule(eng.Evaluate(o, tr.Observe(o, false)), RuleARPRate) {
				fired = true
			}
		}
		if !fired {
			t.Fatalf("expected %s", RuleARPRate)
		}

		// Authorized scanner 192.0.2.200 must be excluded
		for i := 0; i < 10; i++ {
			o := arpObs(t0.Add(time.Duration(i)*100*time.Millisecond), "00:53:00:00:00:c8", "00:53:00:00:00:c8", "192.0.2.200", "192.0.2.1", 1)
			if hasRule(eng.Evaluate(o, tr.Observe(o, false)), RuleARPRate) {
				t.Fatalf("authorized scanner must not trigger %s", RuleARPRate)
			}
		}
	})

	t.Run("ARP_RETRY threshold boundary", func(t *testing.T) {
		eng := NewEngine(baseCfg())
		tr := inventory.NewTracker(nil, 100)
		for i := 0; i < 4; i++ {
			o := arpObs(t0.Add(time.Duration(i)*time.Second), "00:53:00:00:00:40", "00:53:00:00:00:40", "192.0.2.40", "192.0.2.70", 1)
			if hasRule(eng.Evaluate(o, tr.Observe(o, false)), RuleARPRetry) {
				t.Fatalf("4 retries should not trigger %s", RuleARPRetry)
			}
		}
		o5 := arpObs(t0.Add(4*time.Second), "00:53:00:00:00:40", "00:53:00:00:00:40", "192.0.2.40", "192.0.2.70", 1)
		if !hasRule(eng.Evaluate(o5, tr.Observe(o5, false)), RuleARPRetry) {
			t.Fatalf("5th retry should trigger %s", RuleARPRetry)
		}
	})

	t.Run("UNEXPECTED_SUBNET and ARP_MAC_MISMATCH", func(t *testing.T) {
		eng := NewEngine(baseCfg())
		tr := inventory.NewTracker(nil, 100)

		sub := arpObs(t0, "00:53:00:00:03:22", "00:53:00:00:03:22", "198.51.100.22", "198.51.100.1", 1)
		if !hasRule(eng.Evaluate(sub, tr.Observe(sub, false)), RuleUnexpectedSubnet) {
			t.Fatalf("expected %s", RuleUnexpectedSubnet)
		}

		mm := arpObs(t0, "00:53:00:00:00:aa", "00:53:00:00:00:bb", "192.0.2.15", "192.0.2.1", 2)
		if !hasRule(eng.Evaluate(mm, tr.Observe(mm, false)), RuleARPMACMismatch) {
			t.Fatalf("expected %s", RuleARPMACMismatch)
		}
	})

	t.Run("DHCP_UNTRUSTED_SERVER and DHCP_MULTIPLE_SERVERS", func(t *testing.T) {
		eng := NewEngine(baseCfg())
		tr := inventory.NewTracker(nil, 100)

		trusted := model.Observation{SchemaVersion: 1, Timestamp: t0, SensorID: "s1", Interface: "eth0", VLANStack: []uint16{}, Protocol: model.ProtoDHCPv4, SrcMAC: "00:53:00:00:00:01", SrcIP: "192.0.2.1", DHCPType: 2, DHCPServerID: "192.0.2.1", DHCPTxID: 0xabc}
		if hasRule(eng.Evaluate(trusted, tr.Observe(trusted, false)), RuleDHCPUntrustedServer) {
			t.Fatalf("trusted DHCP server must not trigger %s", RuleDHCPUntrustedServer)
		}
		rogue := model.Observation{SchemaVersion: 1, Timestamp: t0.Add(time.Second), SensorID: "s1", Interface: "eth0", VLANStack: []uint16{}, Protocol: model.ProtoDHCPv4, SrcMAC: "00:53:00:00:00:ee", SrcIP: "192.0.2.250", DHCPType: 2, DHCPServerID: "192.0.2.250", DHCPTxID: 0xabc}
		evs := eng.Evaluate(rogue, tr.Observe(rogue, false))
		if !hasRule(evs, RuleDHCPUntrustedServer) || !hasRule(evs, RuleDHCPMultipleServers) {
			t.Fatalf("expected both DHCP rules, got %+v", evs)
		}

		// Empty allowlist => informational severity only
		cfgEmpty := config.Default()
		_ = cfgEmpty.Validate()
		engEmpty := NewEngine(cfgEmpty)
		evsInfo := engEmpty.Evaluate(rogue, tr.Observe(rogue, false))
		for _, ev := range evsInfo {
			if ev.RuleID == RuleDHCPUntrustedServer && ev.Severity != model.SeverityInfo {
				t.Fatalf("expected info severity without allowlist, got %s", ev.Severity)
			}
		}
	})

	t.Run("NEW_DEVICE and LOCAL_MAC", func(t *testing.T) {
		eng := NewEngine(baseCfg())
		tr := inventory.NewTracker(nil, 100)

		randMAC := arpObs(t0, "da:a1:19:00:00:01", "da:a1:19:00:00:01", "192.0.2.90", "192.0.2.1", 1)
		evs := eng.Evaluate(randMAC, tr.Observe(randMAC, false))
		if !hasRule(evs, RuleNewDevice) || !hasRule(evs, RuleLocalMAC) {
			t.Fatalf("expected NEW_DEVICE and LOCAL_MAC, got %+v", evs)
		}
		// Burned-in MAC should not trigger LOCAL_MAC
		globalMAC := arpObs(t0.Add(time.Second), "00:53:00:00:00:91", "00:53:00:00:00:91", "192.0.2.91", "192.0.2.1", 1)
		if hasRule(eng.Evaluate(globalMAC, tr.Observe(globalMAC, false)), RuleLocalMAC) {
			t.Fatalf("global MAC should not trigger LOCAL_MAC")
		}
	})

	t.Run("PORT_PATTERN optional and deduped", func(t *testing.T) {
		// Disabled by default
		engOff := NewEngine(baseCfg())
		tr := inventory.NewTracker(nil, 100)
		for p := uint16(1); p <= 25; p++ {
			o := model.Observation{SchemaVersion: 1, Timestamp: t0, SensorID: "s1", Interface: "eth0", VLANStack: []uint16{}, Protocol: model.ProtoTCP, SrcMAC: "00:53:00:00:00:60", SrcIP: "192.0.2.60", DstIP: "192.0.2.10", DstPort: p, TCPFlags: model.TCPFlagSYN}
			if hasRule(engOff.Evaluate(o, tr.Observe(o, false)), RulePortPattern) {
				t.Fatalf("PORT_PATTERN must be disabled by default")
			}
		}

		// Enabled
		cfgOn := baseCfg()
		cfgOn.Rules.PortPattern.Enabled = boolPtr(true)
		engOn := NewEngine(cfgOn)
		// 25 retransmissions to same port must NOT trigger
		for i := 0; i < 25; i++ {
			o := model.Observation{SchemaVersion: 1, Timestamp: t0, SensorID: "s1", Interface: "eth0", VLANStack: []uint16{}, Protocol: model.ProtoTCP, SrcMAC: "00:53:00:00:00:61", SrcIP: "192.0.2.61", DstIP: "192.0.2.10", DstPort: 80, TCPFlags: model.TCPFlagSYN}
			if hasRule(engOn.Evaluate(o, tr.Observe(o, false)), RulePortPattern) {
				t.Fatalf("retransmissions to one port must not trigger PORT_PATTERN")
			}
		}
		var fired bool
		for p := uint16(1); p <= 20; p++ {
			o := model.Observation{SchemaVersion: 1, Timestamp: t0, SensorID: "s1", Interface: "eth0", VLANStack: []uint16{}, Protocol: model.ProtoTCP, SrcMAC: "00:53:00:00:00:62", SrcIP: "192.0.2.62", DstIP: "192.0.2.10", DstPort: p, TCPFlags: model.TCPFlagSYN}
			if hasRule(engOn.Evaluate(o, tr.Observe(o, false)), RulePortPattern) {
				fired = true
			}
		}
		if !fired {
			t.Fatalf("expected PORT_PATTERN to fire at 20 distinct ports")
		}
	})

	t.Run("DNS_CONFLICT optional and privacy-gated", func(t *testing.T) {
		cfg := baseCfg()
		cfg.Rules.DNSConflict.Enabled = boolPtr(true)
		cfg.Privacy.CollectDNSNames = true
		eng := NewEngine(cfg)
		tr := inventory.NewTracker(nil, 100)

		q1 := model.Observation{SchemaVersion: 1, Timestamp: t0, SensorID: "s1", Interface: "eth0", VLANStack: []uint16{}, Protocol: model.ProtoDNS, SrcMAC: "00:53:00:00:00:01", SrcIP: "192.0.2.1", DNSIsResp: true, DNSQuery: "internal.example", DNSAnswers: []string{"192.0.2.10"}}
		q2 := model.Observation{SchemaVersion: 1, Timestamp: t0.Add(time.Second), SensorID: "s1", Interface: "eth0", VLANStack: []uint16{}, Protocol: model.ProtoDNS, SrcMAC: "00:53:00:00:00:01", SrcIP: "192.0.2.1", DNSIsResp: true, DNSQuery: "internal.example", DNSAnswers: []string{"192.0.2.99"}}
		if hasRule(eng.Evaluate(q1, tr.Observe(q1, false)), RuleDNSConflict) {
			t.Fatalf("single DNS answer should not conflict")
		}
		if !hasRule(eng.Evaluate(q2, tr.Observe(q2, false)), RuleDNSConflict) {
			t.Fatalf("expected %s", RuleDNSConflict)
		}
	})
}
