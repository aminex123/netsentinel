package protocol

import (
	"encoding/binary"
	"errors"

	"github.com/aminex123/netsentinel/internal/model"
)

const (
	MaxVLANNesting = 4

	EtherTypeIPv4   uint16 = 0x0800
	EtherTypeARP    uint16 = 0x0806
	EtherType8021Q  uint16 = 0x8100
	EtherTypeIPv6   uint16 = 0x86DD
	EtherTypeQinQ   uint16 = 0x88A8
	EtherTypeQinQ91 uint16 = 0x9100
)

var (
	ErrTruncatedFrame = errors.New("truncated ethernet frame")
	ErrTooManyVLANs   = errors.New("vlan nesting exceeds maximum bound")
	ErrUnsupportedL2  = errors.New("unsupported link-layer ethertype")
)

type EthernetFrame struct {
	SrcMAC    string
	DstMAC    string
	VLANStack []uint16 // non-nil empty slice for explicitly untagged Ethernet II
	EtherType uint16
	Payload   []byte
}

// ParseEthernet decodes Ethernet II and up to MaxVLANNesting 802.1Q/QinQ tags.
func ParseEthernet(data []byte) (EthernetFrame, error) {
	if len(data) < 14 {
		return EthernetFrame{}, ErrTruncatedFrame
	}
	srcMAC, ok := model.NormalizeMAC(data[6:12])
	if !ok {
		return EthernetFrame{}, ErrTruncatedFrame
	}
	dstMAC, ok := model.NormalizeMAC(data[0:6])
	if !ok {
		return EthernetFrame{}, ErrTruncatedFrame
	}

	etherType := binary.BigEndian.Uint16(data[12:14])
	offset := 14
	vlans := make([]uint16, 0, 2)

	for etherType == EtherType8021Q || etherType == EtherTypeQinQ || etherType == EtherTypeQinQ91 {
		if len(vlans) >= MaxVLANNesting {
			return EthernetFrame{}, ErrTooManyVLANs
		}
		if offset+4 > len(data) {
			return EthernetFrame{}, ErrTruncatedFrame
		}
		tci := binary.BigEndian.Uint16(data[offset : offset+2])
		vlans = append(vlans, tci&0x0FFF)
		etherType = binary.BigEndian.Uint16(data[offset+2 : offset+4])
		offset += 4
	}

	return EthernetFrame{
		SrcMAC:    srcMAC,
		DstMAC:    dstMAC,
		VLANStack: vlans,
		EtherType: etherType,
		Payload:   data[offset:],
	}, nil
}
