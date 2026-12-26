package protocol

import (
	"encoding/binary"
	"errors"
	"strings"

	"github.com/aminex123/netsentinel/internal/model"
)

var ErrTruncatedDNS = errors.New("truncated dns packet")

type DNSMetadata struct {
	ID         uint16
	IsResponse bool
	QueryName  string
	Answers    []string
}

// ParseDNS extracts DNS header metadata safely. Query names and answer strings
// are only populated when collectNames is true.
func ParseDNS(data []byte, collectNames bool) (DNSMetadata, error) {
	if len(data) < 12 {
		return DNSMetadata{}, ErrTruncatedDNS
	}
	id := binary.BigEndian.Uint16(data[0:2])
	flags := binary.BigEndian.Uint16(data[2:4])
	isResp := (flags & 0x8000) != 0
	qdCount := int(binary.BigEndian.Uint16(data[4:6]))
	anCount := int(binary.BigEndian.Uint16(data[6:8]))

	meta := DNSMetadata{
		ID:         id,
		IsResponse: isResp,
	}
	if !collectNames {
		return meta, nil
	}

	offset := 12
	if qdCount > 0 && offset < len(data) {
		name, next, ok := readDNSName(data, offset, 0)
		if ok {
			meta.QueryName = name
			offset = next + 4 // skip QTYPE + QCLASS
		} else {
			return meta, nil
		}
	}
	if !isResp || anCount == 0 || offset >= len(data) {
		return meta, nil
	}

	// Cap parsed answers to keep metadata bounded.
	limit := anCount
	if limit > 8 {
		limit = 8
	}
	for i := 0; i < limit && offset < len(data); i++ {
		_, next, ok := readDNSName(data, offset, 0)
		if !ok || next+10 > len(data) {
			break
		}
		qtype := binary.BigEndian.Uint16(data[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(data[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdlen
		if rdataEnd > len(data) {
			break
		}
		if qtype == 1 && rdlen == 4 { // A
			if ip, ok := model.NormalizeIPv4(data[rdataStart:rdataEnd]); ok {
				meta.Answers = append(meta.Answers, ip)
			}
		} else if qtype == 28 && rdlen == 16 { // AAAA
			if ip, ok := model.NormalizeIPv6(data[rdataStart:rdataEnd]); ok {
				meta.Answers = append(meta.Answers, ip)
			}
		}
		offset = rdataEnd
	}
	return meta, nil
}

// readDNSName safely reads a compressed DNS name with strict recursion and length bounds.
func readDNSName(data []byte, offset int, depth int) (string, int, bool) {
	if depth > 8 || offset < 0 || offset >= len(data) {
		return "", 0, false
	}
	var parts []string
	cur := offset
	jumped := false
	endOffset := offset
	totalLen := 0

	for step := 0; step < 64; step++ {
		if cur >= len(data) {
			return "", 0, false
		}
		length := int(data[cur])
		if length == 0 {
			if !jumped {
				endOffset = cur + 1
			}
			break
		}
		if length&0xC0 == 0xC0 { // pointer
			if cur+1 >= len(data) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(data[cur:cur+2]) & 0x3FFF)
			if ptr >= len(data) || ptr == cur {
				return "", 0, false
			}
			if !jumped {
				endOffset = cur + 2
				jumped = true
			}
			sub, _, ok := readDNSName(data, ptr, depth+1)
			if !ok {
				return "", 0, false
			}
			if sub != "" {
				parts = append(parts, sub)
			}
			break
		}
		if length > 63 || cur+1+length > len(data) {
			return "", 0, false
		}
		totalLen += length + 1
		if totalLen > 255 {
			return "", 0, false
		}
		parts = append(parts, sanitizeLabel(string(data[cur+1:cur+1+length])))
		cur += 1 + length
		if !jumped {
			endOffset = cur
		}
	}
	return strings.ToLower(strings.Join(parts, ".")), endOffset, true
}
