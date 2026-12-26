package capture

import (
	"context"
	"net"
	"time"
)

// DefaultBPFFilter captures ARP, DHCPv4, DNS, ICMP, and IP headers needed for enabled rules.
// NOTE: VLAN-tagged frames require "vlan and (...)" on many libpcap builds; documented in ops docs.
const DefaultBPFFilter = "arp or (udp and (port 67 or port 68 or port 53)) or icmp or icmp6 or tcp[tcpflags] & (tcp-syn) != 0"

// RawPacket carries a captured link-layer frame and capture metadata.
type RawPacket struct {
	Data       []byte
	Timestamp  time.Time
	WireLength int
	LinkType   uint32
}

// Stats reports capture-layer drop counters where supported by the source.
type Stats struct {
	KernelDrops   uint64
	KernelIfDrops uint64
}

// Source represents a passive packet source (live interface or offline PCAP/PCAPNG).
type Source interface {
	// ReadPackets pushes packets into out until EOF, context cancellation, or fatal error.
	// Callers should use a bounded channel; live capture must drop rather than block if full.
	ReadPackets(ctx context.Context, out chan<- RawPacket, onDrop func()) error
	Stats() Stats
	LinkType() uint32
	Close() error
	Description() string
}

// InterfaceInfo describes a network interface available for listing/selection.
type InterfaceInfo struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Addresses   []string `json:"addresses,omitempty"`
	Flags       string   `json:"flags,omitempty"`
	IsUp        bool     `json:"is_up"`
	IsLoopback  bool     `json:"is_loopback"`
}

// ListInterfacesStdlib lists local interfaces using Go stdlib without requiring libpcap/root.
func ListInterfacesStdlib() ([]InterfaceInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]InterfaceInfo, 0, len(ifaces))
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		addrStrs := make([]string, 0, len(addrs))
		for _, a := range addrs {
			addrStrs = append(addrStrs, a.String())
		}
		out = append(out, InterfaceInfo{
			Name:       iface.Name,
			Addresses:  addrStrs,
			Flags:      iface.Flags.String(),
			IsUp:       iface.Flags&net.FlagUp != 0,
			IsLoopback: iface.Flags&net.FlagLoopback != 0,
		})
	}
	return out, nil
}
