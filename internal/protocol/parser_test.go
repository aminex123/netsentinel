package protocol

import (
	"testing"
	"time"
)

func TestParseFrameMalformedAndBounds(t *testing.T) {
	opts := ParserOptions{SensorID: "s1", Interface: "eth0", Offline: true}
	now := time.Now().UTC()

	cases := []struct {
		name string
		data []byte
	}{
		{"empty", []byte{}},
		{"too_short_eth", []byte{1, 2, 3, 4}},
		{"truncated_vlan", []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 1, 2, 3, 4, 5, 0x81, 0x00, 0x00}},
		{"too_many_vlans", func() []byte {
			b := make([]byte, 14+5*4+28)
			for i := 0; i < 5; i++ {
				off := 12 + i*4
				b[off] = 0x81
				b[off+1] = 0x00
				b[off+2] = 0x00
				b[off+3] = byte(i + 1)
			}
			b[12+5*4] = 0x08
			b[12+5*4+1] = 0x06
			return b
		}()},
		{"truncated_arp", []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 1, 2, 3, 4, 5, 0x08, 0x06, 0x00, 0x01}},
		{"truncated_ipv4", []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 1, 2, 3, 4, 5, 0x08, 0x00, 0x45, 0x00}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseFrame(tc.data, now, len(tc.data), opts); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestParseEthernetVLANScope(t *testing.T) {
	// Untag vs VLAN 100
	untagged := make([]byte, 14+28)
	untagged[12] = 0x08
	untagged[13] = 0x06
	eth, err := ParseEthernet(untagged)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if eth.VLANStack == nil || len(eth.VLANStack) != 0 {
		t.Fatalf("expected non-nil empty VLANStack for untagged frame, got %#v", eth.VLANStack)
	}

	tagged := make([]byte, 18+28)
	tagged[12] = 0x81
	tagged[13] = 0x00
	tagged[14] = 0x00
	tagged[15] = 0x64 // VLAN 100
	tagged[16] = 0x08
	tagged[17] = 0x06
	eth2, err := ParseEthernet(tagged)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if len(eth2.VLANStack) != 1 || eth2.VLANStack[0] != 100 {
		t.Fatalf("expected VLAN [100], got %#v", eth2.VLANStack)
	}
}

func FuzzParseFrame(f *testing.F) {
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x53, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x53, 0x00, 0x00, 0x00, 0x01, 0x81, 0x00, 0x00, 0x0a, 0x08, 0x00, 0x45})
	opts := ParserOptions{SensorID: "fuzz", Interface: "lo", CollectDNSNames: true, CollectHostnames: true, Offline: true}
	ts := time.Unix(1700000000, 0).UTC()
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseFrame(data, ts, len(data), opts)
	})
}
