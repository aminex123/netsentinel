package model

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

const ObservationSchemaVersion = 1

// Protocol represents a normalized high-level protocol tag on an observation.
type Protocol string

const (
	ProtoEthernet Protocol = "ethernet"
	ProtoARP      Protocol = "arp"
	ProtoIPv4     Protocol = "ipv4"
	ProtoIPv6     Protocol = "ipv6"
	ProtoTCP      Protocol = "tcp"
	ProtoUDP      Protocol = "udp"
	ProtoICMP     Protocol = "icmp"
	ProtoICMPv6   Protocol = "icmpv6"
	ProtoDHCPv4   Protocol = "dhcpv4"
	ProtoDNS      Protocol = "dns"
)

// Observation is the normalized, payload-free representation of a captured frame.
// VLANStack distinguishes unknown (nil) from explicitly untagged (empty non-nil slice).
type Observation struct {
	SchemaVersion int       `json:"schema_version"`
	Timestamp     time.Time `json:"timestamp"`
	SensorID      string    `json:"sensor_id"`
	Interface     string    `json:"interface"`
	VLANStack     []uint16  `json:"vlan_stack"` // nil = unknown, [] = untagged
	Protocol      Protocol  `json:"protocol"`

	SrcMAC string `json:"src_mac,omitempty"`
	DstMAC string `json:"dst_mac,omitempty"`
	SrcIP  string `json:"src_ip,omitempty"`
	DstIP  string `json:"dst_ip,omitempty"`

	SrcPort  uint16 `json:"src_port,omitempty"`
	DstPort  uint16 `json:"dst_port,omitempty"`
	TCPFlags uint8  `json:"tcp_flags,omitempty"`

	ICMPType uint8 `json:"icmp_type,omitempty"`
	ICMPCode uint8 `json:"icmp_code,omitempty"`

	ARPOpcode    uint16 `json:"arp_opcode,omitempty"`
	ARPSenderMAC string `json:"arp_sender_mac,omitempty"`
	ARPSenderIP  string `json:"arp_sender_ip,omitempty"`
	ARPTargetMAC string `json:"arp_target_mac,omitempty"`
	ARPTargetIP  string `json:"arp_target_ip,omitempty"`

	DHCPType     uint8  `json:"dhcp_type,omitempty"`
	DHCPServerID string `json:"dhcp_server_id,omitempty"`
	DHCPTxID     uint32 `json:"dhcp_tx_id,omitempty"`
	DHCPClientIP string `json:"dhcp_client_ip,omitempty"`
	DHCPYourIP   string `json:"dhcp_your_ip,omitempty"`
	DHCPHostname string `json:"dhcp_hostname,omitempty"` // populated only when enabled

	DNSQueryID uint16   `json:"dns_query_id,omitempty"`
	DNSIsResp  bool     `json:"dns_is_response,omitempty"`
	DNSQuery   string   `json:"dns_query,omitempty"`   // populated only when enabled
	DNSAnswers []string `json:"dns_answers,omitempty"` // populated only when enabled

	CapturedLength int `json:"captured_length"`
	WireLength     int `json:"wire_length,omitempty"`

	// Operational metadata (not used for baseline contamination decisions directly)
	Offline bool `json:"offline,omitempty"`
}

const (
	TCPFlagFIN uint8 = 1 << 0
	TCPFlagSYN uint8 = 1 << 1
	TCPFlagRST uint8 = 1 << 2
	TCPFlagPSH uint8 = 1 << 3
	TCPFlagACK uint8 = 1 << 4
	TCPFlagURG uint8 = 1 << 5
)

// ScopeKey returns the canonical isolation key for sensor/interface/VLAN.
func (o *Observation) ScopeKey() string {
	return FormatScopeKey(o.SensorID, o.Interface, o.VLANStack)
}

// FormatScopeKey encodes sensor, interface, and VLAN stack consistently.
// nil vlanStack encodes as "unknown"; empty non-nil encodes as "untagged".
func FormatScopeKey(sensorID, iface string, vlanStack []uint16) string {
	vlanPart := "untagged"
	if vlanStack == nil {
		vlanPart = "unknown"
	} else if len(vlanStack) > 0 {
		parts := make([]string, len(vlanStack))
		for i, v := range vlanStack {
			parts[i] = fmt.Sprintf("%d", v)
		}
		vlanPart = strings.Join(parts, ".")
	}
	return fmt.Sprintf("%s|%s|vlan:%s", sensorID, iface, vlanPart)
}

// NormalizeMAC formats a 6-byte hardware address as lowercase colon-separated hex.
func NormalizeMAC(b []byte) (string, bool) {
	if len(b) != 6 {
		return "", false
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5]), true
}

// ParseNormalizeMAC validates and normalizes a string MAC address.
func ParseNormalizeMAC(s string) (string, error) {
	s = strings.TrimSpace(s)
	hw, err := net.ParseMAC(s)
	if err != nil {
		return "", fmt.Errorf("invalid MAC %q: %w", s, err)
	}
	if len(hw) != 6 {
		return "", fmt.Errorf("unsupported MAC length %d for %q (expected 6)", len(hw), s)
	}
	norm, _ := NormalizeMAC(hw)
	return norm, nil
}

// IsLocallyAdministeredMAC returns true if the MAC is unicast with the U/L bit set.
func IsLocallyAdministeredMAC(mac string) bool {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 {
		return false
	}
	// Bit 0 (LSB) = multicast/group bit (must be 0 for unicast)
	// Bit 1 = locally administered bit (must be 1)
	return (hw[0]&0x01 == 0) && (hw[0]&0x02 != 0)
}

// IsZeroOrMulticastMAC reports whether a MAC is zeroed or multicast/broadcast.
func IsZeroOrMulticastMAC(mac string) bool {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 {
		return true
	}
	allZero := true
	for _, b := range hw {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return true
	}
	return hw[0]&0x01 != 0
}

// NormalizeIPv4 converts 4 bytes to canonical dotted-quad string.
func NormalizeIPv4(b []byte) (string, bool) {
	if len(b) != 4 {
		return "", false
	}
	addr := netip.AddrFrom4([4]byte{b[0], b[1], b[2], b[3]})
	return addr.String(), true
}

// NormalizeIPv6 converts 16 bytes to canonical RFC 5952 string.
func NormalizeIPv6(b []byte) (string, bool) {
	if len(b) != 16 {
		return "", false
	}
	var a [16]byte
	copy(a[:], b)
	addr := netip.AddrFrom16(a)
	return addr.String(), true
}

// ParseNormalizeIP parses and canonicalizes an IPv4 or IPv6 string.
func ParseNormalizeIP(s string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid IP %q: %w", s, err)
	}
	return addr.Unmap(), nil
}

// IsZeroIP reports whether the IP string is empty or unspecified (0.0.0.0 / ::).
func IsZeroIP(s string) bool {
	if s == "" || s == "0.0.0.0" || s == "::" {
		return true
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return true
	}
	return addr.IsUnspecified()
}

// Severity levels for events and incidents.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

func ValidSeverity(s Severity) bool {
	switch s {
	case SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	default:
		return false
	}
}

func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// IncidentState represents valid lifecycle states for an incident.
type IncidentState string

const (
	StateOpen         IncidentState = "open"
	StateAcknowledged IncidentState = "acknowledged"
	StateResolved     IncidentState = "resolved"
	StateDismissed    IncidentState = "dismissed"
)

func ValidIncidentState(s IncidentState) bool {
	switch s {
	case StateOpen, StateAcknowledged, StateResolved, StateDismissed:
		return true
	default:
		return false
	}
}

// CanTransitionIncident enforces valid incident state transitions.
func CanTransitionIncident(from, to IncidentState) bool {
	if !ValidIncidentState(from) || !ValidIncidentState(to) {
		return false
	}
	if from == to {
		return true
	}
	switch from {
	case StateOpen:
		return to == StateAcknowledged || to == StateResolved || to == StateDismissed
	case StateAcknowledged:
		return to == StateOpen || to == StateResolved || to == StateDismissed
	case StateResolved:
		return to == StateOpen
	case StateDismissed:
		return to == StateOpen
	default:
		return false
	}
}

// DetectionEvent is an evidence-backed event produced by a detection rule.
type DetectionEvent struct {
	ID            int64            `json:"id"`
	RuleID        string           `json:"rule_id"`
	ScopeKey      string           `json:"scope_key"`
	Subject       string           `json:"subject"`
	Severity      Severity         `json:"severity"`
	Confidence    float64          `json:"confidence"`
	FirstSeen     time.Time        `json:"first_seen"`
	LastSeen      time.Time        `json:"last_seen"`
	Count         int64            `json:"count"`
	Evidence      []EvidenceSample `json:"evidence"`
	Explanation   string           `json:"explanation"`
	Investigation string           `json:"recommended_investigation"`
	DedupKey      string           `json:"dedup_key"`
}

// EvidenceSample is a compact, payload-free evidence record attached to an event.
type EvidenceSample struct {
	Timestamp time.Time `json:"timestamp"`
	Summary   string    `json:"summary"`
	SrcMAC    string    `json:"src_mac,omitempty"`
	DstMAC    string    `json:"dst_mac,omitempty"`
	SrcIP     string    `json:"src_ip,omitempty"`
	DstIP     string    `json:"dst_ip,omitempty"`
	Protocol  string    `json:"protocol,omitempty"`
	Detail    string    `json:"detail,omitempty"`
}

// Incident groups correlated detection events.
type Incident struct {
	ID             int64         `json:"id"`
	CorrelationKey string        `json:"correlation_key"`
	Title          string        `json:"title"`
	Severity       Severity      `json:"severity"`
	State          IncidentState `json:"state"`
	FirstSeen      time.Time     `json:"first_seen"`
	LastSeen       time.Time     `json:"last_seen"`
	Count          int64         `json:"count"`
	Summary        string        `json:"summary,omitempty"`
	EventIDs       []int64       `json:"event_ids,omitempty"`
}

// Device represents an observed scoped MAC entity.
type Device struct {
	ID               int64     `json:"id"`
	ScopeKey         string    `json:"scope_key"`
	MAC              string    `json:"mac"`
	Vendor           string    `json:"vendor"`
	LocalMAC         bool      `json:"local_mac"`
	FirstSeen        time.Time `json:"first_seen"`
	LastSeen         time.Time `json:"last_seen"`
	Hostname         string    `json:"hostname,omitempty"`
	EvidenceSource   string    `json:"evidence_source"`
	Confidence       float64   `json:"confidence"`
	ObservationCount int64     `json:"observation_count"`
	Tags             []string  `json:"tags"`
	IPs              []string  `json:"ips,omitempty"`
	Bindings         []Binding `json:"bindings,omitempty"`
}

// Binding represents a historical many-to-many IP-to-device association.
type Binding struct {
	ID         int64     `json:"id"`
	DeviceID   int64     `json:"device_id"`
	IP         string    `json:"ip"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	Source     string    `json:"source"`
	Confidence float64   `json:"confidence"`
}

// AuditRecord records user or system actions on incidents, rules, or suppressions.
type AuditRecord struct {
	ID        int64          `json:"id"`
	Actor     string         `json:"actor"`
	Action    string         `json:"action"`
	Target    string         `json:"target"`
	Timestamp time.Time      `json:"timestamp"`
	Details   map[string]any `json:"details,omitempty"`
}

// RuleInfo describes an effective rule configuration for the API/UI.
type RuleInfo struct {
	ID            string   `json:"id"`
	Enabled       bool     `json:"enabled"`
	Severity      Severity `json:"severity"`
	Threshold     int      `json:"threshold,omitempty"`
	WindowSeconds int      `json:"window_seconds,omitempty"`
	Description   string   `json:"description"`
	Limitations   string   `json:"limitations"`
}

// TopologyGraph contains strictly evidence-backed observed nodes and edges.
type TopologyGraph struct {
	Nodes []TopologyNode `json:"nodes"`
	Edges []TopologyEdge `json:"edges"`
	Notes []string       `json:"notes"`
}

type TopologyNode struct {
	ID       string   `json:"id"`
	Label    string   `json:"label"`
	Kind     string   `json:"kind"` // sensor, device, gateway, dhcp_server, unknown_link
	MAC      string   `json:"mac,omitempty"`
	IPs      []string `json:"ips,omitempty"`
	Vendor   string   `json:"vendor,omitempty"`
	LocalMAC bool     `json:"local_mac,omitempty"`
	ScopeKey string   `json:"scope_key,omitempty"`
}

type TopologyEdge struct {
	Source   string `json:"source"`
	Target   string `json:"target"`
	Kind     string `json:"kind"` // arp_exchange, dhcp_exchange, observed_traffic
	Evidence string `json:"evidence"`
	Count    int64  `json:"count"`
}
