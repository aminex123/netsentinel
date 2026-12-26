//go:build cgo && (linux || darwin)

package capture

import (
	"context"
	"fmt"
	"time"

	"github.com/gopacket/gopacket/pcap"
)

type LiveOptions struct {
	Interface   string
	Snaplen     int32
	Promiscuous bool
	BPFFilter   string
	Timeout     time.Duration
}

// LiveSource captures packets passively from a network interface via libpcap.
type LiveSource struct {
	opts   LiveOptions
	handle *pcap.Handle
}

// OpenLive opens an interface explicitly selected by the user.
// Never uses promiscuous mode unless explicitly requested.
func OpenLive(opts LiveOptions) (*LiveSource, error) {
	if opts.Interface == "" {
		return nil, fmt.Errorf("live capture requires an explicit interface name")
	}
	if opts.Snaplen <= 0 {
		opts.Snaplen = 512
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 250 * time.Millisecond
	}

	h, err := pcap.OpenLive(opts.Interface, opts.Snaplen, opts.Promiscuous, opts.Timeout)
	if err != nil {
		return nil, fmt.Errorf("open live interface %q: %w (hint: check privileges/CAP_NET_RAW and interface name)", opts.Interface, err)
	}

	filter := opts.BPFFilter
	if filter == "" {
		filter = DefaultBPFFilter
	}
	if err := h.SetBPFFilter(filter); err != nil {
		h.Close()
		return nil, fmt.Errorf("set BPF filter %q on %q: %w", filter, opts.Interface, err)
	}

	return &LiveSource{
		opts:   opts,
		handle: h,
	}, nil
}

func (s *LiveSource) LinkType() uint32 {
	return uint32(s.handle.LinkType())
}

func (s *LiveSource) Stats() Stats {
	st, err := s.handle.Stats()
	if err != nil {
		return Stats{}
	}
	return Stats{
		KernelDrops:   uint64(st.PacketsDropped),
		KernelIfDrops: uint64(st.PacketsIfDropped),
	}
}

func (s *LiveSource) Description() string {
	return fmt.Sprintf("live:%s", s.opts.Interface)
}

func (s *LiveSource) ReadPackets(ctx context.Context, out chan<- RawPacket, onDrop func()) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		data, ci, err := s.handle.ReadPacketData()
		if err != nil {
			if err == pcap.NextErrorTimeoutExpired {
				continue
			}
			return fmt.Errorf("live capture read on %q: %w", s.opts.Interface, err)
		}

		copied := make([]byte, len(data))
		copy(copied, data)
		pkt := RawPacket{
			Data:       copied,
			Timestamp:  ci.Timestamp.UTC(),
			WireLength: ci.Length,
			LinkType:   uint32(s.handle.LinkType()),
		}

		// Non-blocking send: capture must never stall waiting on downstream processing or UI.
		select {
		case out <- pkt:
		default:
			if onDrop != nil {
				onDrop()
			}
		}
	}
}

func (s *LiveSource) Close() error {
	if s.handle != nil {
		s.handle.Close()
	}
	return nil
}
