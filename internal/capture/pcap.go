package capture

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

const (
	pcapngMagic uint32 = 0x0A0D0D0A
)

// PCAPSource reads offline PCAP or PCAPNG files in pure Go without CGO or root.
type PCAPSource struct {
	path     string
	file     *os.File
	reader   *bufio.Reader
	isNG     bool
	pcapR    *pcapgo.Reader
	ngR      *pcapgo.NgReader
	linkType layers.LinkType
}

// OpenPCAP opens a PCAP or PCAPNG file for deterministic offline replay.
func OpenPCAP(path string) (*PCAPSource, error) {
	clean := filepath.Clean(path)
	f, err := os.Open(clean)
	if err != nil {
		return nil, fmt.Errorf("open pcap %q: %w", path, err)
	}
	br := bufio.NewReaderSize(f, 64*1024)
	magicBytes, err := br.Peek(4)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("read pcap magic %q: %w", path, err)
	}

	magic := binary.LittleEndian.Uint32(magicBytes)
	src := &PCAPSource{
		path:   clean,
		file:   f,
		reader: br,
	}

	if magic == pcapngMagic {
		ngR, err := pcapgo.NewNgReader(br, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("open pcapng reader %q: %w", path, err)
		}
		src.isNG = true
		src.ngR = ngR
		src.linkType = ngR.LinkType()
	} else {
		pR, err := pcapgo.NewReader(br)
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("open pcap reader %q: %w", path, err)
		}
		src.pcapR = pR
		src.linkType = pR.LinkType()
	}

	return src, nil
}

func (s *PCAPSource) LinkType() uint32 {
	return uint32(s.linkType)
}

func (s *PCAPSource) Stats() Stats { return Stats{} }

func (s *PCAPSource) Description() string {
	kind := "pcap"
	if s.isNG {
		kind = "pcapng"
	}
	return fmt.Sprintf("%s:%s", kind, s.path)
}

func (s *PCAPSource) ReadPackets(ctx context.Context, out chan<- RawPacket, _ func()) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		var (
			data []byte
			ci   interface{}
			err  error
		)
		if s.isNG {
			var ngCI struct {
				data []byte
			}
			d, info, rerr := s.ngR.ReadPacketData()
			err = rerr
			if err == nil {
				copied := make([]byte, len(d))
				copy(copied, d)
				pkt := RawPacket{
					Data:       copied,
					Timestamp:  info.Timestamp.UTC(),
					WireLength: info.Length,
					LinkType:   uint32(s.linkType),
				}
				select {
				case out <- pkt:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			_ = ngCI
			_ = data
			_ = ci
		} else {
			d, info, rerr := s.pcapR.ReadPacketData()
			err = rerr
			if err == nil {
				copied := make([]byte, len(d))
				copy(copied, d)
				pkt := RawPacket{
					Data:       copied,
					Timestamp:  info.Timestamp.UTC(),
					WireLength: info.Length,
					LinkType:   uint32(s.linkType),
				}
				select {
				case out <- pkt:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		}

		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("read packet from %q: %w", s.path, err)
		}
	}
}

func (s *PCAPSource) Close() error {
	if s.file != nil {
		return s.file.Close()
	}
	return nil
}
