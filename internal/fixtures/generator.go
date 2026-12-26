package fixtures

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// FixtureSet describes the generated synthetic PCAP files.
type FixtureSet struct {
	Dir   string
	Files []string
}

// GenerateAll writes deterministic, anonymized synthetic PCAP fixtures to dir.
func GenerateAll(dir string) (*FixtureSet, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir %q: %w", dir, err)
	}

	base := time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)
	fs := &FixtureSet{Dir: dir}

	generators := []struct {
		name string
		fn   func(base time.Time) []rawFrame
	}{
		{"normal_arp.pcap", buildNormalARP},
		{"arp_retry_and_subnet.pcap", buildRetryAndUnexpectedSubnet},
		{"arp_conflict_and_gateway.pcap", buildConflictAndGatewayChange},
		{"dhcp_trusted_untrusted.pcap", buildDHCPScenarios},
		{"ha_and_random_mac.pcap", buildHAAndRandomMAC},
		{"malformed_and_vlan.pcap", buildMalformedAndVLAN},
		{"demo_scenario.pcap", buildDemoScenario},
	}

	for _, g := range generators {
		path := filepath.Join(dir, g.name)
		frames := g.fn(base)
		if err := writePCAP(path, frames); err != nil {
			return nil, fmt.Errorf("write fixture %q: %w", path, err)
		}
		fs.Files = append(fs.Files, path)
	}
	return fs, nil
}

type rawFrame struct {
	ts   time.Time
	data []byte
}

func writePCAP(path string, frames []rawFrame) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		return err
	}
	for _, fr := range frames {
		ci := gopacket.CaptureInfo{
			Timestamp:     fr.ts,
			CaptureLength: len(fr.data),
			Length:        len(fr.data),
		}
		if err := w.WritePacket(ci, fr.data); err != nil {
			return err
		}
	}
	return nil
}

func mustMAC(s string) net.HardwareAddr {
	hw, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return hw
}

func mustIP4(s string) net.IP {
	ip := net.ParseIP(s).To4()
	if ip == nil {
		panic(s)
	}
	return ip
}

func makeARPFrame(ethSrc, ethDst, senderMAC, targetMAC, senderIP, targetIP string, op uint16, vlanID uint16) []byte {
	ethLen := 14
	if vlanID > 0 {
		ethLen = 18
	}
	buf := make([]byte, ethLen+28)
	copy(buf[0:6], mustMAC(ethDst))
	copy(buf[6:12], mustMAC(ethSrc))
	off := 12
	if vlanID > 0 {
		binary.BigEndian.PutUint16(buf[off:off+2], 0x8100)
		binary.BigEndian.PutUint16(buf[off+2:off+4], vlanID&0x0FFF)
		off += 4
	}
	binary.BigEndian.PutUint16(buf[off:off+2], 0x0806)
	off += 2

	binary.BigEndian.PutUint16(buf[off:off+2], 1)      // Ethernet
	binary.BigEndian.PutUint16(buf[off+2:off+4], 0x0800) // IPv4
	buf[off+4] = 6
	buf[off+5] = 4
	binary.BigEndian.PutUint16(buf[off+6:off+8], op)
	copy(buf[off+8:off+14], mustMAC(senderMAC))
	copy(buf[off+14:off+18], mustIP4(senderIP))
	copy(buf[off+18:off+24], mustMAC(targetMAC))
	copy(buf[off+24:off+28], mustIP4(targetIP))
	return buf
}

func makeDHCPv4Frame(ethSrc, ethDst, srcIP, dstIP string, txID uint32, msgType uint8, serverID, hostname string) []byte {
	opts := make([]byte, 0, 64)
	opts = append(opts, 53, 1, msgType)
	if serverID != "" {
		opts = append(opts, 54, 4)
		opts = append(opts, mustIP4(serverID)...)
	}
	if hostname != "" {
		opts = append(opts, 12, byte(len(hostname)))
		opts = append(opts, []byte(hostname)...)
	}
	opts = append(opts, 255) // end

	dhcp := make([]byte, 240+len(opts))
	if msgType == 2 || msgType == 5 || msgType == 6 {
		dhcp[0] = 2 // BOOTREPLY
	} else {
		dhcp[0] = 1 // BOOTREQUEST
	}
	dhcp[1] = 1 // Ethernet
	dhcp[2] = 6
	binary.BigEndian.PutUint32(dhcp[4:8], txID)
	binary.BigEndian.PutUint32(dhcp[236:240], 0x63825363)
	copy(dhcp[240:], opts)

	udpLen := 8 + len(dhcp)
	ipLen := 20 + udpLen
	frame := make([]byte, 14+ipLen)
	copy(frame[0:6], mustMAC(ethDst))
	copy(frame[6:12], mustMAC(ethSrc))
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)

	// IPv4 header
	frame[14] = 0x45
	binary.BigEndian.PutUint16(frame[16:18], uint16(ipLen))
	frame[22] = 64
	frame[23] = 17 // UDP
	copy(frame[26:30], mustIP4(srcIP))
	copy(frame[30:34], mustIP4(dstIP))

	// UDP header
	if dhcp[0] == 2 {
		binary.BigEndian.PutUint16(frame[34:36], 67)
		binary.BigEndian.PutUint16(frame[36:38], 68)
	} else {
		binary.BigEndian.PutUint16(frame[34:36], 68)
		binary.BigEndian.PutUint16(frame[36:38], 67)
	}
	binary.BigEndian.PutUint16(frame[38:40], uint16(udpLen))
	copy(frame[42:], dhcp)
	return frame
}

func makeTCPSYNFrame(ethSrc, ethDst, srcIP, dstIP string, srcPort, dstPort uint16) []byte {
	frame := make([]byte, 14+20+20)
	copy(frame[0:6], mustMAC(ethDst))
	copy(frame[6:12], mustMAC(ethSrc))
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	frame[14] = 0x45
	binary.BigEndian.PutUint16(frame[16:18], 40)
	frame[22] = 64
	frame[23] = 6 // TCP
	copy(frame[26:30], mustIP4(srcIP))
	copy(frame[30:34], mustIP4(dstIP))
	binary.BigEndian.PutUint16(frame[34:36], srcPort)
	binary.BigEndian.PutUint16(frame[36:38], dstPort)
	frame[46] = 0x50
	frame[47] = 0x02 // SYN
	return frame
}

// buildNormalARP generates normal ARP traffic and unicast gateway refresh with NO anomalies.
func buildNormalARP(base time.Time) []rawFrame {
	return []rawFrame{
		{base.Add(0 * time.Second), makeARPFrame("00:53:00:00:00:10", "00:53:00:00:00:01", "00:53:00:00:00:10", "00:53:00:00:00:01", "192.0.2.10", "192.0.2.1", 1, 0)},
		{base.Add(100 * time.Millisecond), makeARPFrame("00:53:00:00:00:01", "00:53:00:00:00:10", "00:53:00:00:00:01", "00:53:00:00:00:10", "192.0.2.1", "192.0.2.10", 2, 0)},
		// ARP probe (0.0.0.0 sender IP) should NOT trigger UNEXPECTED_SUBNET or IP_CONFLICT
		{base.Add(2 * time.Second), makeARPFrame("00:53:00:00:00:20", "ff:ff:ff:ff:ff:ff", "00:53:00:00:00:20", "00:00:00:00:00:00", "0.0.0.0", "192.0.2.20", 1, 0)},
		// Single request to peer
		{base.Add(3 * time.Second), makeARPFrame("00:53:00:00:00:20", "ff:ff:ff:ff:ff:ff", "00:53:00:00:00:20", "00:00:00:00:00:00", "192.0.2.20", "192.0.2.10", 1, 0)},
		{base.Add(3100 * time.Millisecond), makeARPFrame("00:53:00:00:00:10", "00:53:00:00:00:20", "00:53:00:00:00:10", "00:53:00:00:00:20", "192.0.2.10", "192.0.2.20", 2, 0)},
	}
}

// buildRetryAndUnexpectedSubnet simulates repeated ARP requests and a host on an unexpected subnet
// (anonymized equivalent of Section 12).
func buildRetryAndUnexpectedSubnet(base time.Time) []rawFrame {
	var out []rawFrame
	// Host A unicast refresh to trusted gateway -> normal reply
	out = append(out, rawFrame{base, makeARPFrame("00:53:00:00:00:19", "00:53:00:00:00:01", "00:53:00:00:00:19", "00:53:00:00:00:01", "192.0.2.19", "192.0.2.1", 1, 0)})
	out = append(out, rawFrame{base.Add(50 * time.Millisecond), makeARPFrame("00:53:00:00:00:01", "00:53:00:00:00:19", "00:53:00:00:00:01", "00:53:00:00:00:19", "192.0.2.1", "192.0.2.19", 2, 0)})

	// Host B sends 6 repeated ARP requests for an unresponsive address
	for i := 0; i < 6; i++ {
		out = append(out, rawFrame{
			base.Add(time.Duration(i+1) * time.Second),
			makeARPFrame("00:53:00:00:00:16", "ff:ff:ff:ff:ff:ff", "00:53:00:00:00:16", "00:00:00:00:00:00", "192.0.2.16", "192.0.2.70", 1, 0),
		})
	}

	// Host C on unexpected subnet 198.51.100.0/24 sends 6 repeated requests
	for i := 0; i < 6; i++ {
		out = append(out, rawFrame{
			base.Add(time.Duration(i+2) * time.Second),
			makeARPFrame("00:53:00:00:03:22", "ff:ff:ff:ff:ff:ff", "00:53:00:00:03:22", "00:00:00:00:00:00", "198.51.100.22", "198.51.100.1", 1, 0),
		})
	}
	return out
}

// buildConflictAndGatewayChange triggers GATEWAY_MAC_CHANGE, ARP_BINDING_CHANGE, IP_CONFLICT, and ARP_MAC_MISMATCH.
func buildConflictAndGatewayChange(base time.Time) []rawFrame {
	return []rawFrame{
		// Legitimate gateway reply
		{base, makeARPFrame("00:53:00:00:00:01", "00:53:00:00:00:10", "00:53:00:00:00:01", "00:53:00:00:00:10", "192.0.2.1", "192.0.2.10", 2, 0)},
		// Conflicting MAC claims gateway IP (with Ethernet src mismatch on second frame)
		{base.Add(2 * time.Second), makeARPFrame("00:53:00:00:00:99", "00:53:00:00:00:10", "00:53:00:00:00:99", "00:53:00:00:00:10", "192.0.2.1", "192.0.2.10", 2, 0)},
		{base.Add(3 * time.Second), makeARPFrame("00:53:00:00:00:88", "00:53:00:00:00:10", "00:53:00:00:00:99", "00:53:00:00:00:10", "192.0.2.1", "192.0.2.10", 2, 0)},
		// Repeated conflicting claims for .50
		{base.Add(4 * time.Second), makeARPFrame("00:53:00:00:00:51", "ff:ff:ff:ff:ff:ff", "00:53:00:00:00:51", "00:00:00:00:00:00", "192.0.2.50", "192.0.2.1", 1, 0)},
		{base.Add(5 * time.Second), makeARPFrame("00:53:00:00:00:52", "ff:ff:ff:ff:ff:ff", "00:53:00:00:00:52", "00:00:00:00:00:00", "192.0.2.50", "192.0.2.1", 1, 0)},
		{base.Add(6 * time.Second), makeARPFrame("00:53:00:00:00:51", "ff:ff:ff:ff:ff:ff", "00:53:00:00:00:51", "00:00:00:00:00:00", "192.0.2.50", "192.0.2.1", 1, 0)},
		{base.Add(7 * time.Second), makeARPFrame("00:53:00:00:00:52", "ff:ff:ff:ff:ff:ff", "00:53:00:00:00:52", "00:00:00:00:00:00", "192.0.2.50", "192.0.2.1", 1, 0)},
	}
}

func buildDHCPScenarios(base time.Time) []rawFrame {
	txID := uint32(0x11223344)
	return []rawFrame{
		{base, makeDHCPv4Frame("00:53:00:00:00:30", "ff:ff:ff:ff:ff:ff", "0.0.0.0", "255.255.255.255", txID, 1, "", "lab-client")},
		// Trusted server offer
		{base.Add(100 * time.Millisecond), makeDHCPv4Frame("00:53:00:00:00:01", "ff:ff:ff:ff:ff:ff", "192.0.2.1", "255.255.255.255", txID, 2, "192.0.2.1", "")},
		// Untrusted server offer for same transaction
		{base.Add(200 * time.Millisecond), makeDHCPv4Frame("00:53:00:00:00:ee", "ff:ff:ff:ff:ff:ff", "192.0.2.250", "255.255.255.255", txID, 2, "192.0.2.250", "")},
		{base.Add(300 * time.Millisecond), makeDHCPv4Frame("00:53:00:00:00:ee", "ff:ff:ff:ff:ff:ff", "192.0.2.250", "255.255.255.255", txID, 5, "192.0.2.250", "")},
	}
}

func buildHAAndRandomMAC(base time.Time) []rawFrame {
	return []rawFrame{
		// VRRP/HA pair for 192.0.2.254 (configured as allowed HA pair)
		{base, makeARPFrame("00:00:5e:00:01:01", "ff:ff:ff:ff:ff:ff", "00:00:5e:00:01:01", "00:00:00:00:00:00", "192.0.2.254", "192.0.2.1", 1, 0)},
		{base.Add(2 * time.Second), makeARPFrame("02:00:5e:00:01:02", "ff:ff:ff:ff:ff:ff", "02:00:5e:00:01:02", "00:00:00:00:00:00", "192.0.2.254", "192.0.2.1", 1, 0)},
		// Locally administered unicast MAC (randomized mobile device)
		{base.Add(4 * time.Second), makeARPFrame("da:a1:19:00:00:42", "ff:ff:ff:ff:ff:ff", "da:a1:19:00:00:42", "00:00:00:00:00:00", "192.0.2.42", "192.0.2.1", 1, 0)},
	}
}

func buildMalformedAndVLAN(base time.Time) []rawFrame {
	return []rawFrame{
		// Truncated ethernet frame
		{base, []byte{0x01, 0x02, 0x03, 0x04}},
		// Truncated ARP frame
		{base.Add(100 * time.Millisecond), []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x53, 0x00, 0x00, 0x00, 0x10, 0x08, 0x06, 0x00, 0x01}},
		// Valid 802.1Q VLAN 20 ARP frame
		{base.Add(200 * time.Millisecond), makeARPFrame("00:53:00:00:20:10", "ff:ff:ff:ff:ff:ff", "00:53:00:00:20:10", "00:00:00:00:00:00", "192.0.2.20", "192.0.2.1", 1, 20)},
		// Same MAC untagged (separate VLAN scope!)
		{base.Add(300 * time.Millisecond), makeARPFrame("00:53:00:00:20:10", "ff:ff:ff:ff:ff:ff", "00:53:00:00:20:10", "00:00:00:00:00:00", "192.0.2.20", "192.0.2.1", 1, 0)},
	}
}

// buildDemoScenario combines anonymized normal, retry, unexpected subnet, DHCP, VLAN,
// and conflict events to populate a rich, honest offline demo dashboard.
func buildDemoScenario(base time.Time) []rawFrame {
	var out []rawFrame
	out = append(out, buildRetryAndUnexpectedSubnet(base)...)
	out = append(out, buildDHCPScenarios(base.Add(10*time.Second))...)
	out = append(out, buildHAAndRandomMAC(base.Add(15*time.Second))...)
	out = append(out, buildConflictAndGatewayChange(base.Add(20*time.Second))...)
	out = append(out, buildMalformedAndVLAN(base.Add(30*time.Second))...)
	// Optional port pattern sample (visible TCP SYNs to 22 distinct ports)
	for p := uint16(20); p < 42; p++ {
		out = append(out, rawFrame{
			base.Add(35*time.Second + time.Duration(p)*50*time.Millisecond),
			makeTCPSYNFrame("00:53:00:00:00:44", "00:53:00:00:00:01", "192.0.2.44", "192.0.2.10", 40000+p, p),
		})
	}
	return out
}
