package protocol

import (
	"encoding/binary"
	"errors"

	"github.com/aminex123/netsentinel/internal/model"
)

const (
	ARPHardwareEthernet uint16 = 1
	ARPOpRequest        uint16 = 1
	ARPOpReply          uint16 = 2
)

var (
	ErrTruncatedARP   = errors.New("truncated arp payload")
	ErrUnsupportedARP = errors.New("unsupported arp hardware or protocol format")
)

type ARPPacket struct {
	Opcode    uint16
	SenderMAC string
	SenderIP  string
	TargetMAC string
	TargetIP  string
}

// ParseARP parses Ethernet/IPv4 ARP frames strictly.
func ParseARP(data []byte) (ARPPacket, error) {
	if len(data) < 28 {
		return ARPPacket{}, ErrTruncatedARP
	}
	htype := binary.BigEndian.Uint16(data[0:2])
	ptype := binary.BigEndian.Uint16(data[2:4])
	hlen := data[4]
	plen := data[5]
	opcode := binary.BigEndian.Uint16(data[6:8])

	if htype != ARPHardwareEthernet || ptype != EtherTypeIPv4 || hlen != 6 || plen != 4 {
		return ARPPacket{}, ErrUnsupportedARP
	}

	senderMAC, ok := model.NormalizeMAC(data[8:14])
	if !ok {
		return ARPPacket{}, ErrTruncatedARP
	}
	senderIP, ok := model.NormalizeIPv4(data[14:18])
	if !ok {
		return ARPPacket{}, ErrTruncatedARP
	}
	targetMAC, ok := model.NormalizeMAC(data[18:24])
	if !ok {
		return ARPPacket{}, ErrTruncatedARP
	}
	targetIP, ok := model.NormalizeIPv4(data[24:28])
	if !ok {
		return ARPPacket{}, ErrTruncatedARP
	}

	return ARPPacket{
		Opcode:    opcode,
		SenderMAC: senderMAC,
		SenderIP:  senderIP,
		TargetMAC: targetMAC,
		TargetIP:  targetIP,
	}, nil
}
