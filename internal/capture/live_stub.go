//go:build !cgo || (!linux && !darwin)

package capture

import (
	"fmt"
	"time"
)

type LiveOptions struct {
	Interface   string
	Snaplen     int32
	Promiscuous bool
	BPFFilter   string
	Timeout     time.Duration
}

// OpenLive returns a clear error when built without CGO/libpcap support.
func OpenLive(_ LiveOptions) (Source, error) {
	return nil, fmt.Errorf("live capture requires a build with CGO_ENABLED=1 and libpcap development headers; offline PCAP replay remains available")
}
