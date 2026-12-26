package protocol

import (
	"encoding/binary"
	"errors"

	"github.com/aminex123/netsentinel/internal/model"
)

const (
	IPProtoICMP   uint8 = 1
	IPProtoTCP    uint8 = 6
	IPProtoUDP    uint8 = 17
	IPProtoICMPv6 uint8 = 58
)

var (
	ErrTruncatedIP   = errors.New("truncated ip header")
	ErrInvalidIP     = errors.New("invalid ip header")
	ErrTruncatedL4   = errors.New("truncated transport header")
	ErrTruncatedICMP = errors.New("truncated icmp header")
)

type IPHeader struct {
	Version  uint8
	Protocol uint8
	SrcIP    string
	DstIP    string
	Payload  []byte
}

func ParseIPv4(data []byte) (IPHeader, error) {
	if len(data) < 20 {
		return IPHeader{}, ErrTruncatedIP
	}
	version := data[0] >> 4
	if version != 4 {
		return IPHeader{}, ErrInvalidIP
	}
	ihl := int(data[0]&0x0F) * 4
	if ihl < 20 || ihl > len(data) {
		return IPHeader{}, ErrInvalidIP
	}
	totalLen := int(binary.BigEndian.Uint16(data[2:4]))
	end := len(data)
	if totalLen >= ihl && totalLen < end {
		end = totalLen
	}
	srcIP, ok := model.NormalizeIPv4(data[12:16])
	if !ok {
		return IPHeader{}, ErrInvalidIP
	}
	dstIP, ok := model.NormalizeIPv4(data[16:20])
	if !ok {
		return IPHeader{}, ErrInvalidIP
	}
	return IPHeader{
		Version:  4,
		Protocol: data[9],
		SrcIP:    srcIP,
		DstIP:    dstIP,
		Payload:  data[ihl:end],
	}, nil
}

func ParseIPv6(data []byte) (IPHeader, error) {
	if len(data) < 40 {
		return IPHeader{}, ErrTruncatedIP
	}
	version := data[0] >> 4
	if version != 6 {
		return IPHeader{}, ErrInvalidIP
	}
	payloadLen := int(binary.BigEndian.Uint16(data[4:6]))
	nextHdr := data[6]
	srcIP, ok := model.NormalizeIPv6(data[8:24])
	if !ok {
		return IPHeader{}, ErrInvalidIP
	}
	dstIP, ok := model.NormalizeIPv6(data[24:40])
	if !ok {
		return IPHeader{}, ErrInvalidIP
	}
	offset := 40
	end := len(data)
	if payloadLen > 0 && offset+payloadLen < end {
		end = offset + payloadLen
	}

	// Skip bounded common extension headers safely (max 4 hops).
	for i := 0; i < 4; i++ {
		if nextHdr != 0 && nextHdr != 43 && nextHdr != 60 {
			break
		}
		if offset+2 > end {
			return IPHeader{}, ErrTruncatedIP
		}
		nh := data[offset]
		extLen := (int(data[offset+1]) + 1) * 8
		if extLen < 8 || offset+extLen > end {
			return IPHeader{}, ErrTruncatedIP
		}
		nextHdr = nh
		offset += extLen
	}

	return IPHeader{
		Version:  6,
		Protocol: nextHdr,
		SrcIP:    srcIP,
		DstIP:    dstIP,
		Payload:  data[offset:end],
	}, nil
}

type TCPHeader struct {
	SrcPort uint16
	DstPort uint16
	Flags   uint8
}

func ParseTCP(data []byte) (TCPHeader, error) {
	if len(data) < 14 {
		return TCPHeader{}, ErrTruncatedL4
	}
	return TCPHeader{
		SrcPort: binary.BigEndian.Uint16(data[0:2]),
		DstPort: binary.BigEndian.Uint16(data[2:4]),
		Flags:   data[13],
	}, nil
}

type UDPHeader struct {
	SrcPort uint16
	DstPort uint16
	Payload []byte
}

func ParseUDP(data []byte) (UDPHeader, error) {
	if len(data) < 8 {
		return UDPHeader{}, ErrTruncatedL4
	}
	udpLen := int(binary.BigEndian.Uint16(data[4:6]))
	end := len(data)
	if udpLen >= 8 && udpLen < end {
		end = udpLen
	}
	return UDPHeader{
		SrcPort: binary.BigEndian.Uint16(data[0:2]),
		DstPort: binary.BigEndian.Uint16(data[2:4]),
		Payload: data[8:end],
	}, nil
}

type ICMPHeader struct {
	Type uint8
	Code uint8
}

func ParseICMP(data []byte) (ICMPHeader, error) {
	if len(data) < 2 {
		return ICMPHeader{}, ErrTruncatedICMP
	}
	return ICMPHeader{
		Type: data[0],
		Code: data[1],
	}, nil
}
