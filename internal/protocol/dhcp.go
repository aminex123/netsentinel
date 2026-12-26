package protocol

import (
	"encoding/binary"
	"errors"
	"strings"

	"github.com/aminex123/netsentinel/internal/model"
)

const (
	DHCPMagicCookie uint32 = 0x63825363

	DHCPMsgDiscover uint8 = 1
	DHCPMsgOffer    uint8 = 2
	DHCPMsgRequest  uint8 = 3
	DHCPMsgDecline  uint8 = 4
	DHCPMsgACK      uint8 = 5
	DHCPMsgNAK      uint8 = 6
	DHCPMsgRelease  uint8 = 7
	DHCPMsgInform   uint8 = 8
)

var (
	ErrTruncatedDHCP = errors.New("truncated dhcp packet")
	ErrInvalidDHCP   = errors.New("invalid dhcp magic cookie")
)

type DHCPPacket struct {
	Op          uint8
	TxID        uint32
	ClientIP    string
	YourIP      string
	ServerIP    string
	MessageType uint8
	ServerID    string
	Hostname    string
}

// ParseDHCPv4 parses BOOTP/DHCPv4 metadata safely with bounded option parsing.
// Hostname is only extracted when collectHostname is true.
func ParseDHCPv4(data []byte, collectHostname bool) (DHCPPacket, error) {
	if len(data) < 240 {
		return DHCPPacket{}, ErrTruncatedDHCP
	}
	cookie := binary.BigEndian.Uint32(data[236:240])
	if cookie != DHCPMagicCookie {
		return DHCPPacket{}, ErrInvalidDHCP
	}

	ciaddr, _ := model.NormalizeIPv4(data[12:16])
	yiaddr, _ := model.NormalizeIPv4(data[16:20])
	siaddr, _ := model.NormalizeIPv4(data[20:24])

	pkt := DHCPPacket{
		Op:       data[0],
		TxID:     binary.BigEndian.Uint32(data[4:8]),
		ClientIP: ciaddr,
		YourIP:   yiaddr,
		ServerIP: siaddr,
	}

	// Parse DHCP options with strict bounds (max 128 options to prevent abuse).
	offset := 240
	for i := 0; i < 128 && offset < len(data); i++ {
		opt := data[offset]
		offset++
		if opt == 0 { // pad
			continue
		}
		if opt == 255 { // end
			break
		}
		if offset >= len(data) {
			break
		}
		optLen := int(data[offset])
		offset++
		if offset+optLen > len(data) {
			break
		}
		val := data[offset : offset+optLen]
		offset += optLen

		switch opt {
		case 53: // Message Type
			if optLen == 1 {
				pkt.MessageType = val[0]
			}
		case 54: // Server Identifier
			if optLen == 4 {
				if ip, ok := model.NormalizeIPv4(val); ok {
					pkt.ServerID = ip
				}
			}
		case 12: // Host Name
			if collectHostname && optLen > 0 && optLen <= 64 {
				pkt.Hostname = sanitizeLabel(string(val))
			}
		}
	}

	return pkt, nil
}

func sanitizeLabel(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r >= 0x20 && r <= 0x7E {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}
