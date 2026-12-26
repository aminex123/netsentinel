package protocol

import (
	"time"

	"github.com/aminex123/netsentinel/internal/model"
)

type ParserOptions struct {
	SensorID         string
	Interface        string
	CollectDNSNames  bool
	CollectHostnames bool
	Offline          bool
}

// ParseFrame decodes a raw Ethernet frame into a normalized, payload-free Observation.
// It never panics on arbitrary malformed input.
func ParseFrame(data []byte, ts time.Time, wireLen int, opts ParserOptions) (model.Observation, error) {
	eth, err := ParseEthernet(data)
	if err != nil {
		return model.Observation{}, err
	}

	obs := model.Observation{
		SchemaVersion:  model.ObservationSchemaVersion,
		Timestamp:      ts.UTC(),
		SensorID:       opts.SensorID,
		Interface:      opts.Interface,
		VLANStack:      eth.VLANStack,
		Protocol:       model.ProtoEthernet,
		SrcMAC:         eth.SrcMAC,
		DstMAC:         eth.DstMAC,
		CapturedLength: len(data),
		WireLength:     wireLen,
		Offline:        opts.Offline,
	}

	switch eth.EtherType {
	case EtherTypeARP:
		arp, err := ParseARP(eth.Payload)
		if err != nil {
			return obs, err
		}
		obs.Protocol = model.ProtoARP
		obs.ARPOpcode = arp.Opcode
		obs.ARPSenderMAC = arp.SenderMAC
		obs.ARPSenderIP = arp.SenderIP
		obs.ARPTargetMAC = arp.TargetMAC
		obs.ARPTargetIP = arp.TargetIP
		return obs, nil

	case EtherTypeIPv4:
		ip, err := ParseIPv4(eth.Payload)
		if err != nil {
			return obs, err
		}
		obs.Protocol = model.ProtoIPv4
		obs.SrcIP = ip.SrcIP
		obs.DstIP = ip.DstIP
		parseTransport(&obs, ip.Protocol, ip.Payload, opts)
		return obs, nil

	case EtherTypeIPv6:
		ip, err := ParseIPv6(eth.Payload)
		if err != nil {
			return obs, err
		}
		obs.Protocol = model.ProtoIPv6
		obs.SrcIP = ip.SrcIP
		obs.DstIP = ip.DstIP
		parseTransport(&obs, ip.Protocol, ip.Payload, opts)
		return obs, nil

	default:
		return obs, ErrUnsupportedL2
	}
}

func parseTransport(obs *model.Observation, proto uint8, payload []byte, opts ParserOptions) {
	switch proto {
	case IPProtoTCP:
		tcp, err := ParseTCP(payload)
		if err != nil {
			return
		}
		obs.Protocol = model.ProtoTCP
		obs.SrcPort = tcp.SrcPort
		obs.DstPort = tcp.DstPort
		obs.TCPFlags = tcp.Flags

	case IPProtoUDP:
		udp, err := ParseUDP(payload)
		if err != nil {
			return
		}
		obs.Protocol = model.ProtoUDP
		obs.SrcPort = udp.SrcPort
		obs.DstPort = udp.DstPort

		// DHCPv4 detection
		if (udp.SrcPort == 67 && udp.DstPort == 68) || (udp.SrcPort == 68 && udp.DstPort == 67) || (udp.SrcPort == 67 && udp.DstPort == 67) {
			if dhcp, err := ParseDHCPv4(udp.Payload, opts.CollectHostnames); err == nil {
				obs.Protocol = model.ProtoDHCPv4
				obs.DHCPType = dhcp.MessageType
				obs.DHCPServerID = dhcp.ServerID
				if obs.DHCPServerID == "" && dhcp.ServerIP != "0.0.0.0" {
					obs.DHCPServerID = dhcp.ServerIP
				}
				obs.DHCPTxID = dhcp.TxID
				obs.DHCPClientIP = dhcp.ClientIP
				obs.DHCPYourIP = dhcp.YourIP
				if opts.CollectHostnames {
					obs.DHCPHostname = dhcp.Hostname
				}
				return
			}
		}

		// DNS metadata detection
		if udp.SrcPort == 53 || udp.DstPort == 53 {
			if dns, err := ParseDNS(udp.Payload, opts.CollectDNSNames); err == nil {
				obs.Protocol = model.ProtoDNS
				obs.DNSQueryID = dns.ID
				obs.DNSIsResp = dns.IsResponse
				if opts.CollectDNSNames {
					obs.DNSQuery = dns.QueryName
					obs.DNSAnswers = dns.Answers
				}
			}
		}

	case IPProtoICMP:
		if icmp, err := ParseICMP(payload); err == nil {
			obs.Protocol = model.ProtoICMP
			obs.ICMPType = icmp.Type
			obs.ICMPCode = icmp.Code
		}

	case IPProtoICMPv6:
		if icmp, err := ParseICMP(payload); err == nil {
			obs.Protocol = model.ProtoICMPv6
			obs.ICMPType = icmp.Type
			obs.ICMPCode = icmp.Code
		}
	}
}
